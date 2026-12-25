// Two capture gaps, both proven end-to-end through the real CLI because both were invisible from
// inside the orchestrator — the coverage ledger rode along intact in each case, so the output read
// as an honest, complete export.
//
// #1061: findings capture was gated on --findings-out ALONE, so `run-audit --sarif-out` exported a
// SARIF built from whatever happened to survive on stdout. MEASURED 2026-07-25 on
// targets/calibration: 15 results vs 503, all 51 Critical dropped, both runs exit 0 with
// COVERAGE PASS.
//
// #1062: the M7 code tier shelled out to detect-static with no --out, so the M7 row asserted the
// tier ran while carrying zero findings. On a single-app target M9's unfiltered per-app sweep
// incidentally re-collected them; on a MONOREPO, M9 runs per app, so a code-tier finding outside an
// enumerated package (here shared/Widget.tsx) was lost from the deliverable outright. Hence the
// two-workspace fixture: it is the only shape in which the loss is observable.

import { spawn } from "node:child_process";
import { once } from "node:events";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { discoverReadinessPlan, type ReadinessPlanV1 } from "../audit-readiness.js";
import { bindReadinessPlanV1 } from "../audit-readiness-authority.js";
import { parseReadinessArtifactsV1 } from "../audit-readiness-artifacts.js";
import { validateReadinessDeliveryV1 } from "../audit-readiness-delivery.js";
import { captureSourceSentinel } from "../disposable-target.js";
import { GroupCpuMeter } from "../process-group-cpu.js";
import { watchCpuBound } from "./cpu-bound-child-test-support.js";
import { readNamesSafe, readRecursiveSafe, statSafe } from "../fs-walk.js";
import { createReadinessReceiptContext, validateReadinessExecutionV1, type ReadinessExecutionV1 } from "../audit-readiness-receipts.js";
import { createAuditReplayBinding, writeAuditReplayBundle, type AuditEvidenceInput } from "../audit-replay.js";
import type { Finding, FindingsDocument, ReportMeta } from "../findings.js";
import { planTickets } from "../trackers/findings-to-tickets.js";
import type { ReadinessContainmentConfig } from "../readiness-process-containment.js";
import { loadValidatedSemgrepRegistryInput, loadValidatedSemgrepRegistryReceipt } from "../semgrep-registry-input.js";
import { semgrepPackReceipt } from "../corpus-mechanical-readiness.js";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";

const readinessContainment: ReadinessContainmentConfig | undefined = process.env.HARVEY_READINESS_DOCKER_SOCKET && process.env.HARVEY_READINESS_DOCKER_IMAGE ? {
  kind: "docker-local", socketPath: process.env.HARVEY_READINESS_DOCKER_SOCKET, imageId: process.env.HARVEY_READINESS_DOCKER_IMAGE,
} : undefined;

// #1470: a valid meta to mutate one field of, for the refused-export negative control below.
const m1470Meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-07-28", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "run-audit.ts");

const REGISTRY_CANARY = "Frozen audit CLI registry canary";
let registryRoot: string;
let frozenRegistryDir: string;
let frozenRegistryIdentity: string;

function restoreRegistryFixture(directory: string, canary = REGISTRY_CANARY): string {
  const original = loadValidatedSemgrepRegistryReceipt(join(REPO_ROOT, "src", "scan", "__fixtures__", "dry-run-semgrep-registry-receipt.json"));
  const bodies = original.receipt.files.map((file, ordinal) => {
    let body = Buffer.from(file.bodyBase64, "base64").toString("utf8");
    if (ordinal === 0) {
      const config = parseYaml(body) as { rules: unknown[] };
      config.rules.push({ id: "harvey-test-frozen-audit-cli", languages: ["typescript"], message: canary, severity: "WARNING", pattern: "<img ... />" });
      body = stringifyYaml(config);
    }
    return { pack: REGISTRY_PACKS[ordinal]!, body };
  });
  const identity = registryPackIdentity(bodies);
  const packDir = join(directory, "registry-packs", identity);
  mkdirSync(packDir, { recursive: true });
  const files = bodies.map(({ body }, ordinal) => {
    const file = join(packDir, original.receipt.files[ordinal]!.name);
    writeFileSync(file, body, { flag: "wx" });
    return file;
  });
  writeFileSync(join(directory, "registry-packs", "current.json"), JSON.stringify({ schema: 1, identity }));
  writeFileSync(join(directory, "receipt.json"), JSON.stringify(semgrepPackReceipt(files, identity)));
  expect(loadValidatedSemgrepRegistryInput(directory).identity).toBe(identity);
  return identity;
}

let scratch: string;
let sarifOnly: { runs: { results: unknown[]; properties: { harveyAuditContext?: FindingsDocument["auditContext"] } }[] };
let engagement: FindingsDocument;

// A two-workspace monorepo with one M7-detectable `<img>` INSIDE an enumerated app and one OUTSIDE
// any of them. Deliberately tiny: the point is the capture wiring, not detector breadth.
function buildMonorepo(root: string): void {
  mkdirSync(join(root, "apps", "web", "app"), { recursive: true });
  mkdirSync(join(root, "apps", "api"), { recursive: true });
  mkdirSync(join(root, "apps", "scratch"), { recursive: true });
  mkdirSync(join(root, "shared"), { recursive: true });
  writeFileSync(join(root, "pnpm-workspace.yaml"), 'packages:\n  - "apps/*"\n  - "!apps/scratch"\n');
  writeFileSync(join(root, "package.json"), '{"name":"mono-root","private":true}\n');
  writeFileSync(join(root, "apps", "web", "package.json"), '{"name":"web","dependencies":{"next":"14.0.0"}}\n');
  writeFileSync(join(root, "apps", "api", "package.json"), '{"name":"api"}\n');
  writeFileSync(join(root, "apps", "scratch", "package.json"), '{"name":"scratch"}\n');
  writeFileSync(join(root, "apps", "web", "app", "page.tsx"), 'export default function Page() {\n  return <img src="/hero.png" alt="hero" />;\n}\n');
  writeFileSync(join(root, "apps", "web", "schema.sql"), "CREATE TABLE public.people (\n  id uuid PRIMARY KEY,\n  email text\n);\n");
  writeFileSync(join(root, "shared", "Widget.tsx"), 'export function Widget() {\n  return <img src="/w.png" alt="w" />;\n}\n');
}

// #1970: each hook/test owns ONE audit. Four unrelated exports in one 300s beforeAll
// exhausted that shared budget on main even though the worker was awaiting its children.
// A child deadline is shorter than its Vitest deadline so the process tree has exited before
// fixture teardown. Awaited spawn still preserves the worker's RPC-ack window (#1120).
//
// #2269: the child was bounded by a 120 s wall deadline, which measures host load. On the nightly
// 2026-11-26 heavy run this test's child hit it where it takes 42-58 s on the other hosted runs
// (2026-11-23 to 2026-11-27). A child is now bounded by CPU progress (docs/runbooks/flaky-test-policy.md,
// "Child processes"): a group that gains no CPU for CHILD_STALL_MS is hung, and the wall ceiling only
// ends one that spins.
const CHILD_STALL_MS = 60_000;
const CHILD_WALL_CEILING_MS = 300_000;
const CASE_TIMEOUT_MS = CHILD_WALL_CEILING_MS + 30_000;
const OUTPUT_TAIL_LENGTH = 128 * 1024;

// Compare real audit behavior against one complete input. A real-engine canary proves the pin
// reached M1 rather than merely making two unbound live downloads happen to agree.
beforeAll(() => {
  registryRoot = mkdtempSync(join(tmpdir(), "harvey-audit-registry-test-"));
  frozenRegistryDir = join(registryRoot, "snapshot-a");
  frozenRegistryIdentity = restoreRegistryFixture(frozenRegistryDir);
}, CASE_TIMEOUT_MS);
afterAll(() => { if (registryRoot) rmSync(registryRoot, { recursive: true, force: true }); });

type ChildResult = { code: number; out: string };

function killChildGroup(pid: number | undefined): void {
  if (pid === undefined) return;
  try {
    process.kill(-pid, "SIGKILL");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
  }
}

interface ChildBound { stallMs: number; wallCeilingMs: number; sampleMs: number }
const DEFAULT_CHILD_BOUND: ChildBound = { stallMs: CHILD_STALL_MS, wallCeilingMs: CHILD_WALL_CEILING_MS, sampleMs: 1_000 };

function startChild(command: string, args: string[], env: Record<string, string> = {}, bound: ChildBound = DEFAULT_CHILD_BOUND) {
  // tsx -> run-audit -> pnpm -> scanner all belong to this group. Killing only tsx leaves
  // scanners writing into a fixture after its suite has failed and begun removing it.
  const child = spawn(command, args, { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env } });
  const completion = new Promise<ChildResult>((res, rej) => {
    let out = "";
    let timedOut = false;
    let boundCause = "";
    const stopWatching = watchCpuBound({
      limits: { budgetMs: Number.POSITIVE_INFINITY, stallMs: bound.stallMs, wallCeilingMs: bound.wallCeilingMs },
      meter: new GroupCpuMeter(child.pid ?? 0),
      sampleMs: bound.sampleMs,
      onBound: (kind, why) => {
        timedOut = true;
        boundCause = `${kind}: ${why}`;
        try {
          killChildGroup(child.pid);
        } catch (error) {
          rej(error);
        }
      },
    });
    // Decode across chunk boundaries (#1759), and retain both streams even for successful runs.
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    const capture = (chunk: string) => { out = (out + chunk).slice(-OUTPUT_TAIL_LENGTH); };
    child.stdout.on("data", capture);
    child.stderr.on("data", capture);
    child.once("error", (error) => {
      stopWatching();
      rej(new Error(`${command} ${args.join(" ")} failed to start: ${error.message}`));
    });
    child.once("close", (code, signal) => {
      stopWatching();
      // close, not exit: inherited pipes must also have closed before teardown may proceed.
      if (timedOut) rej(new Error(`${command} ${args.join(" ")} ended by its CPU bound (${boundCause}) (signal ${signal})\n${out}`));
      else res({ code: code ?? -1, out });
    });
  });
  return { child, completion };
}

async function runCapturing(args: string[], env: Record<string, string> = {}): Promise<ChildResult> {
  const started = performance.now();
  const pinnedArgs = args.includes("--assemble") ? args : [...args, "--semgrep-registry-dir", frozenRegistryDir];
  const result = await startChild("node_modules/.bin/tsx", [CLI, ...pinnedArgs], env).completion;
  console.info(`run-audit ${args.filter((arg) => arg.startsWith("--")).join(" ")}: exit ${result.code} in ${Math.round(performance.now() - started)}ms`);
  return result;
}

async function run(args: string[]): Promise<void> {
  const result = await runCapturing(args);
  if (result.code !== 0) throw new Error(`run-audit ${args.join(" ")} exited ${result.code}\n${result.out}`);
}

describe("run-audit child lifecycle", () => {
  it("retains diagnostics and a nonzero exit without treating it as a timeout", async () => {
    const result = await startChild(process.execPath, ["-e", 'process.stdout.write("stdout evidence\\n"); process.stderr.write("stderr evidence\\n"); process.exitCode = 7;']).completion;
    expect(result.code).toBe(7);
    expect(result.out).toContain("stdout evidence");
    expect(result.out).toContain("stderr evidence");
  });

  it("kills a timed-out child and its pipe-holding descendant before rejecting", async () => {
    const running = startChild(process.execPath, ["-e", `
      const { spawn } = require("node:child_process");
      const descendant = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: ["ignore", "inherit", "inherit"] });
      descendant.once("spawn", () => process.stdout.write("child-ready\\n"));
      setInterval(() => {}, 1000);
    `], {}, { stallMs: 1_500, wallCeilingMs: 60_000, sampleMs: 100 });
    const settled = running.completion.then((value) => ({ value, error: undefined }), (error: unknown) => ({ value: undefined, error }));
    try {
      // Await the child's first byte so startup speed does not decide whether the control reached
      // its intended hanging state (#1768); the stall bound then ends it on CPU progress alone.
      const [firstByte] = await once(running.child.stdout, "data", { signal: AbortSignal.timeout(5000) });
      expect(firstByte).toContain("child-ready");
      await once(running.child, "close", { signal: AbortSignal.timeout(30_000) });
      const result = await settled;
      expect(result.error).toHaveProperty("message", expect.stringContaining("ended by its CPU bound (cpu-stall"));
      expect(result.error).toHaveProperty("message", expect.stringContaining("child-ready"));
      expect(running.child.signalCode).toBe("SIGKILL");
    } finally {
      // The negative control must clean up even when the deadline's group kill is
      // deliberately removed: otherwise its inherited pipe would leave this test pending.
      killChildGroup(running.child.pid);
      await settled;
    }
  });
});

describe("frozen Semgrep registry CLI admission", () => {
  it.each(["run-audit", "quick-scan"] as const)("%s rejects missing, nonexistent and corrupt requested snapshots before exporting", async (entry) => {
    const target = join(registryRoot, "admission-target");
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "package.json"), '{"name":"admission","private":true}\n');
    const corrupt = join(registryRoot, `corrupt-${entry}`);
    cpSync(frozenRegistryDir, corrupt, { recursive: true });
    writeFileSync(join(corrupt, "receipt.json"), "not a receipt\n");
    for (const value of [undefined, join(registryRoot, "missing"), corrupt]) {
      const out = join(registryRoot, `refused-${entry}-${value === undefined ? "empty" : value === corrupt ? "corrupt" : "missing"}.json`);
      const targetArgs = entry === "run-audit" ? [target] : ["--dir", target];
      const option = value === undefined ? ["--semgrep-registry-dir"] : ["--semgrep-registry-dir", value];
      const result = await startChild("node_modules/.bin/tsx", [join(REPO_ROOT, "src", "cli", `${entry}.ts`), ...targetArgs, "--findings-out", out, ...option]).completion;
      expect(result.code).not.toBe(0);
      expect(result.out).toMatch(/semgrep|registry|snapshot/i);
      expect(existsSync(out)).toBe(false);
    }
  }, CASE_TIMEOUT_MS);

  it("quick-scan rejects an independently valid A-to-B substitution and an identity without its directory", async () => {
    const directoryB = join(registryRoot, "snapshot-b");
    const identityB = restoreRegistryFixture(directoryB, "Different frozen audit CLI registry canary");
    expect(identityB).not.toBe(frozenRegistryIdentity);
    const target = join(registryRoot, "identity-target");
    mkdirSync(target); writeFileSync(join(target, "application.ts"), "export const value = 1;\n");
    for (const directory of [undefined, directoryB]) {
      const out = join(registryRoot, directory ? "substituted.json" : "unbound.json");
      const result = await startChild("node_modules/.bin/tsx", [join(REPO_ROOT, "src", "cli", "quick-scan.ts"), "--dir", target, "--findings-out", out, ...(directory ? ["--semgrep-registry-dir", directory] : []), "--semgrep-registry-identity", frozenRegistryIdentity]).completion;
      expect(result.code).not.toBe(0);
      expect(result.out).toMatch(/identity|semgrep-registry-dir/i);
      expect(existsSync(out)).toBe(false);
    }
  }, CASE_TIMEOUT_MS);
});

describe("run-audit CLI export capture", () => {
  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), "harvey-run-audit-test-"));
    buildMonorepo(join(scratch, "target"));
  });

  beforeAll(async () => {
    await run([join(scratch, "target"), "--sarif-out", join(scratch, "only.sarif")]);
    sarifOnly = JSON.parse(readFileSync(join(scratch, "only.sarif"), "utf8"));
  }, CASE_TIMEOUT_MS);

  beforeAll(async () => {
    await run([join(scratch, "target"), "--findings-out", join(scratch, "engagement.json"), "--retain-artifacts", join(scratch, "fresh-bundle")]);
    engagement = JSON.parse(readFileSync(join(scratch, "engagement.json"), "utf8")) as FindingsDocument;
  }, CASE_TIMEOUT_MS);

  afterAll(() => rmSync(scratch, { recursive: true, force: true }));

  it("the fresh export carries the effectiveness section, each produced row delivered or withheld (GitLab #1168)", () => {
    expect(engagement.effectiveness).toMatchObject({ schemaVersion: 1, kind: "harvey-effectiveness" });
    const section = engagement.effectiveness!;
    const { rows, cells } = section.accounting;
    expect(rows.produced).toBe(rows.delivered + rows.withheld);
    expect(cells.produced).toBe(cells.delivered + cells.withheld);
    if (section.state === "delivered") expect(section.rows).toHaveLength(rows.produced);
  });

  it("executes the supplied complete registry through M1 in both export paths", () => {
    expect(engagement.findings.some((finding) => finding.evidence === REGISTRY_CANARY)).toBe(true);
    expect(sarifOnly.runs[0]!.results.some((result) => (result as { message: { text: string } }).message.text.includes(REGISTRY_CANARY))).toBe(true);
  });

  it("--sarif-out alone exports the same result count as a --findings-out run (#1061)", () => {
    expect(engagement.findings.length).toBeGreaterThan(0); // sanity: the fixture DOES produce findings
    expect(sarifOnly.runs[0]!.results).toHaveLength(engagement.findings.length);
  });

  it("--sarif-out alone carries the classes only capture can produce, not just the stdout fallback (#1061)", () => {
    const ruleIds = new Set(sarifOnly.runs[0]!.results.map((r) => (r as { ruleId: string }).ruleId));
    expect([...ruleIds].some((id) => id.startsWith("M7 — "))).toBe(true);
  });

  it("a code-tier M7 finding outside every enumerated workspace reaches the deliverable (#1062)", () => {
    const m7 = engagement.findings.filter((f) => f.taxonomy.startsWith("M7 — "));
    expect(m7.map((f) => f.location).some((l) => l.includes("shared/Widget.tsx"))).toBe(true);
    expect(m7.map((f) => f.location).some((l) => l.includes("page.tsx"))).toBe(true);
  });

  it("the M7 coverage row still names the code tier it ran", () => {
    const m7 = (engagement.coverage ?? []).filter((r) => r.module === "M7");
    expect(m7).not.toHaveLength(0);
    expect(m7.some((r) => /detect-static \(code tier\)/.test(r.detail ?? ""))).toBe(true);
  });

  it("passes the target root into baseline identity matching", async () => {
    // Fresh-run documents from before receipt-bound retention are intentionally unbound. Keep
    // accepting them as historical input, but never turn their unmatched rows into remediation.
    const unboundBaselinePath = join(scratch, "unbound-baseline.json");
    const unbound = structuredClone(engagement);
    delete unbound.auditContext;
    delete unbound.meta.auditContext;
    writeFileSync(unboundBaselinePath, JSON.stringify(unbound));
    await run([
      join(scratch, "target"), "--findings-out", join(scratch, "unbound-comparison.json"),
      "--baseline", unboundBaselinePath,
    ]);
    const unboundComparison = JSON.parse(readFileSync(join(scratch, "unbound-comparison.json"), "utf8")) as FindingsDocument;
    expect(unboundComparison.baseline?.comparison?.kind).toBe("incompatible");
    expect(unboundComparison.baseline?.counts).toMatchObject({ resolved: 0, new: 0, persistent: 0 });
    expect(unboundComparison.baseline?.comparison?.denominators.unresolvedCurrent).toBe(unboundComparison.findings.length);
    expect(unboundComparison.baseline?.comparison?.limitations.join(" ")).toContain("Missing engagement");
    expect(new Set(unboundComparison.findings.map((finding) => finding.baselineStatus))).toEqual(new Set(["incompatible"]));

    // Retained assembly independently derives producer/scope provenance from bound receipts.
    // Exercise the shipping assembly path, which derives that provenance from bound receipts,
    // and make only one prior location absolute so omitting target root breaks this exact match.
    const bundle = join(scratch, "baseline-bundle");
    const raw = join(scratch, "baseline-raw.json");
    const sbom = join(scratch, "baseline-sbom.json");
    writeFileSync(raw, '{"source":"baseline identity fixture"}\n');
    writeFileSync(sbom, '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n');
    const passes: AuditEvidenceInput[] = AUDIT_MODULES.map((module): AuditEvidenceInput => {
      const finding: Finding = {
        id: `${module}-BASELINE`, title: `${module} baseline identity`, severity: "Low",
        confidence: "Review", category: "Maintainability", taxonomy: `${module} — baseline identity`,
        location: module === "M7" ? "shared/Widget.tsx:1" : `src/${module}.ts:1`, status: "Open",
        evidence: "Bound fixture evidence", impact: "Measured impact", fix: "Repair", value: 1, ease: 1, safety: 1,
      };
      return {
        scope: { module, workspace: ".", tier: "source", surface: "module", wholeModule: true },
        generatedAt: new Date().toISOString(), producer: { name: module, version: "fixture" },
        rawArtifacts: [raw], result: { kind: "examined", unitsExamined: 1, scope: "fixture source", detail: "Bound fixture source", findings: [finding] },
      };
    });
    writeAuditReplayBundle(bundle, {
      binding: createAuditReplayBinding(join(scratch, "target"), { network: false }),
      scopes: passes.map((pass) => pass.scope), passes, sbomPath: sbom, meta: m1470Meta,
    });
    const baselinePath = join(scratch, "baseline.json");
    await run([join(scratch, "target"), "--assemble", bundle, "--findings-out", baselinePath]);
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as FindingsDocument;
    const baselineFinding = baseline.findings.find((finding) => finding.id === "M7-BASELINE")!;
    writeFileSync(baselinePath, JSON.stringify({
      ...baseline,
      findings: baseline.findings.map((finding) => finding.id === baselineFinding.id
        ? { ...finding, location: join(scratch, "target", finding.location) }
        : finding),
    }));
    await run([
      join(scratch, "target"),
      "--assemble", bundle,
      "--findings-out", join(scratch, "baseline-engagement.json"),
      "--baseline", baselinePath,
    ]);
    const baselineEngagement = JSON.parse(readFileSync(join(scratch, "baseline-engagement.json"), "utf8")) as FindingsDocument;
    expect(baselineEngagement.findings.find((finding) => finding.id === baselineFinding.id)?.baselineStatus).toBe("checkpoint");
    expect(baselineEngagement.findings.find((finding) => finding.id === baselineFinding.id)?.baselineReason).toContain("normalized location");
    expect(baselineEngagement.baseline?.counts.persistent).toBeGreaterThan(0);
    expect(baselineEngagement.baseline?.counts.resolved).toBe(0);

    // Require explicit incompatibility when strict provenance is absent.
    delete baseline.auditContext;
    writeFileSync(baselinePath, JSON.stringify(baseline));
    await run([
      join(scratch, "target"), "--assemble", bundle,
      "--findings-out", join(scratch, "incompatible-baseline-engagement.json"),
      "--baseline", baselinePath,
    ]);
    const incompatible = JSON.parse(readFileSync(join(scratch, "incompatible-baseline-engagement.json"), "utf8")) as FindingsDocument;
    expect(incompatible.baseline?.comparison?.kind).toBe("incompatible");
    expect(incompatible.baseline?.counts).toMatchObject({ resolved: 0, new: 0, persistent: 0 });
  }, CASE_TIMEOUT_MS);

  it("binds fresh exports and later comparisons while preserving the verified retained engagement identity", async () => {
    expect(engagement.auditContext?.kind).toBe("client-audit");
    expect(engagement.auditContext?.target.revision).toMatch(/^content:[a-f0-9]{64}$/);
    expect(engagement.auditContext?.provenance?.moduleObservations).toContainEqual(expect.objectContaining({ module: "M7", status: "examined", unitsExamined: expect.any(Number) }));
    expect(engagement.auditContext?.scopeComplete).toBe(false);
    expect(Object.keys(engagement.auditContext?.producerAssignments ?? {}).sort()).toEqual(engagement.auditContext?.assessedScope);
    expect(sarifOnly.runs[0]?.properties.harveyAuditContext?.target).toEqual(engagement.auditContext?.target);
    expect(sarifOnly.runs[0]?.properties.harveyAuditContext?.engagementId).not.toBe(engagement.auditContext?.engagementId);
    const meta = join(scratch, "forged-context-meta.json");
    writeFileSync(meta, JSON.stringify({ ...m1470Meta, auditContext: { ...engagement.auditContext, engagementId: "operator-forged", scopeComplete: true } }));
    const later = join(scratch, "fresh-later.json");
    await run([join(scratch, "target"), "--findings-out", later, "--baseline", join(scratch, "engagement.json"), "--meta", meta]);
    const current = JSON.parse(readFileSync(later, "utf8")) as FindingsDocument;
    expect(current.auditContext?.engagementId).not.toBe("operator-forged");
    expect(current.auditContext?.engagementId).not.toBe(engagement.auditContext?.engagementId);
    expect(current.auditContext?.target).toEqual(engagement.auditContext?.target);
    expect(current.baseline?.comparison?.kind).toBe("scope-change");
    expect(current.baseline?.comparison?.limitations.join(" ")).toContain("nested scanner");
    expect(current.baseline?.counts.new).toBe(0);
    expect(current.baseline?.counts.resolved).toBe(0);
    expect(current.baseline?.counts.persistent).toBeGreaterThan(0);
    const replay = join(scratch, "fresh-replay.json");
    await run([join(scratch, "target"), "--assemble", join(scratch, "fresh-bundle"), "--findings-out", replay, "--meta", meta, "--baseline", join(scratch, "engagement.json")]);
    const assembled = JSON.parse(readFileSync(replay, "utf8")) as FindingsDocument;
    expect(assembled.auditContext).toEqual(engagement.auditContext);
    expect(assembled.baseline?.comparison?.kind).toBe("same-run-checkpoint");
    expect(assembled.conservation?.ok).toBe(true);
    const evidence = assembled as FindingsDocument & { auditEvidence: { current: { rawArtifacts: { path: string; sourcePath?: string }[] }[] } };
    const raw = evidence.auditEvidence.current.flatMap((receipt) => receipt.rawArtifacts);
    expect(raw.some((artifact) => /M10-datamap.*invocation-/.test(artifact.sourcePath ?? ""))).toBe(true);
    const m4 = raw.find((artifact) => artifact.sourcePath?.endsWith("M4-owning-run.json"))!;
    const owner = JSON.parse(readFileSync(join(scratch, "fresh-bundle", m4.path), "utf8")) as { commandExecutionReceipts: { artifacts: { path: string }[] }[] };
    const paths = owner.commandExecutionReceipts.flatMap((receipt) => receipt.artifacts.map((artifact) => artifact.path));
    expect(paths.length).toBeGreaterThan(1);
    expect(new Set(paths).size).toBe(paths.length);
  }, CASE_TIMEOUT_MS);

  it("emits readiness from the same app inventory without changing M1-M10 execution", async () => {
    await run([
      join(scratch, "target"),
      "--findings-out", join(scratch, "readiness-engagement.json"),
      // Keep this inside the target: emitting the optional artifact must not perturb the scan that
      // is running beside it, even when downstream source discovery accepts JSON files.
      "--readiness-plan-out", join(scratch, "target", "readiness-plan.json"),
    ]);
    const readinessEngagement = JSON.parse(readFileSync(join(scratch, "readiness-engagement.json"), "utf8")) as FindingsDocument;
    const readinessPlan = JSON.parse(readFileSync(join(scratch, "target", "readiness-plan.json"), "utf8")) as ReadinessPlanV1;
    rmSync(join(scratch, "target", "readiness-plan.json"));
    expect(readinessPlan.schemaVersion).toBe(1);
    expect(readinessPlan.workspaceInventory.applicationWorkspaceIds).toEqual([
      "workspace:apps/api",
      "workspace:apps/web",
    ]);
    expect(readinessPlan.workspaces.map((workspace) => workspace.id)).not.toContain("workspace:apps/scratch");
    expect(readinessPlan.workspaceInventory.observations).toContainEqual(expect.objectContaining({
      kind: "excluded", path: "apps/scratch/package.json", reason: "negative-workspace-glob",
    }));
    const auditedApps = [...new Set((readinessEngagement.coverage ?? [])
      .filter((row) => row.module === "M4" && row.instance)
      .map((row) => `workspace:${row.instance}`))].sort();
    expect(auditedApps).toEqual(readinessPlan.workspaceInventory.applicationWorkspaceIds);
    expect(readinessEngagement.coverage).toEqual(engagement.coverage);
    expect(readinessEngagement.findings).toEqual(engagement.findings);
    const delivered = validateReadinessDeliveryV1(readinessEngagement.readiness);
    expect(delivered.state).toBe("available");
    if (delivered.state !== "available") throw new Error("Missing plan-only readiness delivery");
    expect(delivered.unitsExamined).toMatchObject({ workspaces: 3, uniqueStages: 16, workspaceStageEdges: 18, receiptOccurrences: 16, processReceipts: 0, notRunReceipts: 16 });
    expect(delivered.execution.stages.every((stage) => stage.status === "not-assessed" && stage.diagnostic.reasonCode === "execution-not-requested")).toBe(true);
    expect(delivered.execution.cleanup).toMatchObject({ status: "not-required", root: null });
    expect(delivered.descriptor.workspaces.map((row) => row.id).sort()).toEqual(readinessPlan.workspaces.map((row) => row.id).sort());
    expect(delivered.conservation.ok).toBe(true);
  }, CASE_TIMEOUT_MS);
});

describe("run-audit readiness continuity through real CLI children (#1897)", () => {
  let root: string, target: string, authority: string;
  let plan: ReadinessPlanV1;
  let baseline: FindingsDocument;
  let source: Awaited<ReturnType<typeof captureSourceSentinel>>;
  const approvedEnvNames = ["READINESS_MODE", "READINESS_TOKEN"];
  const environment = (mode: string) => ({ READINESS_MODE: mode, READINESS_TOKEN: "cli-readiness-secret-canary" });

  beforeAll(async () => {
    root = mkdtempSync(join(process.env.HARVEY_READINESS_SHARED_PARENT ?? tmpdir(), "harvey-readiness-cli-"));
    target = join(root, "source");
    const tools = join(root, "tools");
    mkdirSync(target); mkdirSync(tools);
    const scripts = { codegen: "node generator.cjs", build: "node builder.cjs", typecheck: "node checker.cjs", lint: "node linter.cjs", test: "node tester.cjs" };
    const pkg = { name: "readiness-cli", version: "1.0.0", private: true, packageManager: "npm@10.9.2", scripts };
    writeFileSync(join(target, "package.json"), JSON.stringify(pkg));
    writeFileSync(join(target, "package-lock.json"), JSON.stringify({ name: pkg.name, version: pkg.version, lockfileVersion: 3, packages: { "": pkg } }));
    writeFileSync(join(target, "application.ts"), "export const sourceCanary = 'unchanged';\n");
    for (const [kind, command] of Object.entries(scripts)) {
      writeFileSync(join(target, command.split(" ")[1]!), `const fs = require('node:fs');
fs.writeFileSync('${kind}.marker', process.cwd());
process.stdout.write('${kind} ' + process.env.READINESS_TOKEN + '\\n');
if (!process.env.READINESS_TOKEN) process.exitCode = 8;
if ('${kind}' === 'codegen' && process.env.READINESS_MODE === 'failed') process.exitCode = 7;
`);
    }
    const npm = join(tools, "npm");
    writeFileSync(npm, `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] === 'ci' || args[0] === 'install') { fs.writeFileSync('install.marker', process.cwd()); process.stdout.write('install complete\\n'); }
else {
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  const file = pkg.scripts[args[1]].split(' ')[1];
  const result = require('node:child_process').spawnSync(process.execPath, [file], { stdio: 'inherit', env: process.env });
  process.exitCode = result.status === null ? 9 : result.status;
}
`);
    chmodSync(npm, 0o755);
    source = await captureSourceSentinel(target);
    plan = discoverReadinessPlan(target);
    const binding = bindReadinessPlanV1(plan, source);
    authority = join(root, "authority.json");
    writeFileSync(authority, JSON.stringify({
      schemaVersion: 1, planSha256: binding.planSha256, approvedEnvNames, containment: readinessContainment, disposableTempParent: root, timeoutMs: 5_000,
      stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
        stageId: stage.id, effect: stage.kind === "install" ? "target-install" : "disposable-local",
        source: "reviewed CLI fixture", reason: "These commands write only disposable markers.",
        falsifier: "A command writes in the original source or reaches a service.",
      })),
    }));
  });
  afterAll(() => { if (root) rmSync(root, { recursive: true, force: true }); });

  it("retains the disabled audit's exact module population, findings and conservation", async () => {
    const out = join(root, "disabled.json");
    const result = await runCapturing([target, "--allow-target-install", "--findings-out", out], environment("success"));
    expect(result.code, result.out).toBe(0);
    baseline = JSON.parse(readFileSync(out, "utf8")) as FindingsDocument;
    expect(new Set(baseline.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    expect(baseline.findings.length).toBeGreaterThan(0);
    expect(baseline.conservation?.ok).toBe(true);
    expect(validateReadinessDeliveryV1(baseline.readiness)).toMatchObject({ state: "not-assessed", reasonCode: "not-requested" });
    expect(baseline.readiness).not.toHaveProperty("execution");
    expect(baseline.readiness).not.toHaveProperty("unitsExamined");
    expect(await captureSourceSentinel(target)).toEqual(source);
  }, CASE_TIMEOUT_MS);

  it.skipIf(!readinessContainment)("readiness-only installation stays contained and never grants M8 source installation", async () => {
    const out = join(root, "readiness-only-install.json");
    const bundle = join(root, "readiness-only-retained");
    const receiptPath = join(root, "readiness-only-execution.json");
    const argv = [target, "--readiness-allow-target-install", "--findings-out", out,
      "--retain-artifacts", bundle, "--readiness-execute-out", receiptPath,
      "--readiness-authorizations", authority];
    const result = await runCapturing(argv, environment("success"));
    const evidenceRoot = process.env.HARVEY_READINESS_INSTALL_SCOPE_EVIDENCE_DIR;
    if (evidenceRoot) {
      // Preserve original carrier, paired artifacts and M8 command receipts before
      // fixture cleanup, including refusals in physical failing-direction runs.
      const evidence = mkdtempSync(join(evidenceRoot, "install-scope-"));
      cpSync(root, join(evidence, "fixture"), { recursive: true });
      writeFileSync(join(evidence, "producer.json"), JSON.stringify({
        argv, code: result.code, output: result.out, sourceBefore: source,
        sourceAfter: await captureSourceSentinel(target),
      }, null, 2));
    }
    expect(result.code, result.out).toBe(0);
    const document = JSON.parse(readFileSync(out, "utf8")) as FindingsDocument;
    const delivery = validateReadinessDeliveryV1(document.readiness);
    if (delivery.state !== "available") throw new Error("Missing actual readiness carrier");
    const install = delivery.execution.stages.find((row) => row.kind === "install");
    expect(install).toMatchObject({ status: "passed", execution: { kind: "process", process: { succeeded: true, containment: { kind: "docker-pid-namespace", namespace: "terminated", targetWork: "begun", cleanup: "removed" } } } });
    const manifest = JSON.parse(readFileSync(join(bundle, "audit-replay.json"), "utf8"));
    expect(manifest.binding.effectiveConfig).toMatchObject({ allowTargetInstall: false, readinessAllowTargetInstall: true });
    const commands: { command: { argv: string[] } }[] = [];
    for (const ref of manifest.receipts as { path: string }[]) {
      const retained = JSON.parse(readFileSync(join(bundle, ref.path), "utf8"));
      if (retained.scope.module !== "M8") continue;
      for (const raw of retained.rawArtifacts as { path: string }[]) {
        const owning = JSON.parse(readFileSync(join(bundle, raw.path), "utf8"));
        if (Array.isArray(owning.commandExecutionReceipts)) commands.push(...owning.commandExecutionReceipts);
      }
    }
    const mutationInvocations = commands.filter((row) => row.command.argv.includes("mutation-scan"));
    expect(mutationInvocations.length).toBeGreaterThan(0);
    expect(mutationInvocations.every((row) => !row.command.argv.includes("--install"))).toBe(true);
    expect(document.conservation?.ok).toBe(true);
    expect(new Set(document.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    expect(await captureSourceSentinel(target)).toEqual(source);
    expect(existsSync(join(target, "install.marker"))).toBe(false);
  }, CASE_TIMEOUT_MS);

  it.skipIf(!readinessContainment).each(["success", "failed"])("preserves every module after %s readiness and delivers bounded independent receipts", async (mode) => {
    const out = join(root, `${mode}-findings.json`);
    // Emitting into the source tests the production ordering as well as disposable isolation.
    const receiptPath = join(target, "readiness-execution.json");
    const planPath = join(target, "readiness-plan.json");
    const result = await runCapturing([target, "--allow-target-install", "--findings-out", out,
      "--readiness-plan-out", planPath, "--readiness-execute-out", receiptPath,
      "--readiness-authorizations", authority], environment(mode));
    const bytes = readFileSync(receiptPath, "utf8");
    const execution: ReadinessExecutionV1 = validateReadinessExecutionV1(
      createReadinessReceiptContext(plan, { approvedEnvNames, environment: environment(mode) }), JSON.parse(bytes),
    );
    const descriptorPath = `${receiptPath}.validation.json`;
    expect(parseReadinessArtifactsV1({ descriptorJson: readFileSync(descriptorPath, "utf8"), executionJson: bytes }).execution).toEqual(execution);
    expect(JSON.parse(readFileSync(planPath, "utf8"))).toEqual(plan);
    rmSync(receiptPath); rmSync(planPath); rmSync(descriptorPath);
    expect(result.code, result.out).toBe(mode === "success" ? 0 : 1);
    const engagement = JSON.parse(readFileSync(out, "utf8")) as FindingsDocument;
    expect(engagement.coverage).toEqual(baseline.coverage);
    expect(engagement.findings).toEqual(baseline.findings);
    expect(engagement.conservation).toEqual(baseline.conservation);
    expect(engagement.auditContext?.provenance?.moduleObservations).toEqual(baseline.auditContext?.provenance?.moduleObservations);
    const delivered = validateReadinessDeliveryV1(engagement.readiness);
    expect(delivered.state).toBe("available");
    if (delivered.state !== "available") throw new Error("Missing executed readiness delivery");
    expect(delivered.artifacts.executionJson).toBe(bytes);
    expect(delivered.execution).toEqual(execution);
    expect(delivered.unitsExamined.receiptOccurrences).toBe(plan.stages.length);
    expect(result.out).toContain("READINESS LEDGER PASS");
    expect(execution.stages.map((stage) => stage.stageId).sort()).toEqual(plan.stages.map((stage) => stage.id).sort());
    expect(execution.cleanup).toMatchObject({ status: "passed", removal: { status: "removed" }, source: { status: "passed" } });
    expect(bytes).not.toContain(environment(mode).READINESS_TOKEN);
    expect(await captureSourceSentinel(target)).toEqual(source);
    const row = (kind: string) => execution.stages.find((stage) => stage.kind === kind)!;
    expect(row("install"), JSON.stringify(row("install"))).toMatchObject({ status: "passed", execution: { kind: "process", process: { containment: { kind: "docker-pid-namespace", imageId: readinessContainment!.imageId, namespace: "terminated", cleanup: "removed", targetWork: "begun", metadata: "verified" } } } });
    expect(row("lint")).toMatchObject({ status: "passed", execution: { kind: "process" } });
    if (mode === "success") {
      expect(execution.status).toBe("passed");
      expect(execution.stages.every((stage) => stage.status === "passed")).toBe(true);
    } else {
      expect(execution.status).toBe("failed");
      expect(row("codegen")).toMatchObject({ status: "failed", execution: { kind: "process", process: { exit: { code: 7 }, close: { code: 7 } } } });
      for (const kind of ["build", "typecheck", "test"]) expect(row(kind)).toMatchObject({ status: "not-assessed", diagnostic: { reasonCode: "prerequisite-not-passed" } });
      expect(result.out).toContain("READINESS FAIL");
    }
  }, CASE_TIMEOUT_MS);

  it("withholds a secret-bearing raw plan even when every stage is denied and an old export exists", async () => {
    const canary = "plan-export-private-value-1897";
    const manifestPath = join(target, "package.json");
    const originalManifest = readFileSync(manifestPath, "utf8");
    const manifest = JSON.parse(originalManifest) as { scripts: Record<string, string> };
    manifest.scripts.build = `node -e 'console.log("${canary}")'`;
    writeFileSync(manifestPath, JSON.stringify(manifest));
    try {
      const before = await captureSourceSentinel(target);
      const deniedPlan = discoverReadinessPlan(target);
      const binding = bindReadinessPlanV1(deniedPlan, before);
      const deniedAuthority = join(root, "denied-authority.json");
      writeFileSync(deniedAuthority, JSON.stringify({ schemaVersion: 1, planSha256: binding.planSha256, approvedEnvNames: ["PROOF_TOKEN"], stageAuthorizations: [] }));
      const planPath = join(root, "withheld-plan.json");
      const receiptPath = join(root, "denied-execution.json");
      const findingsPath = join(root, "denied-findings.json");
      writeFileSync(planPath, "previous export must be preserved\n");
      const result = await runCapturing([target, "--findings-out", findingsPath,
        "--readiness-plan-out", planPath, "--readiness-execute-out", receiptPath,
        "--readiness-authorizations", deniedAuthority], { PROOF_TOKEN: canary });
      const executionJson = readFileSync(receiptPath, "utf8");
      const descriptorJson = readFileSync(`${receiptPath}.validation.json`, "utf8");
      const artifacts = parseReadinessArtifactsV1({ descriptorJson, executionJson }, { originalPlanSha256: binding.planSha256, sourceContentSha256: before.contentSha256 });
      expect(result.code, result.out).toBe(1);
      expect(result.out).toContain("READINESS PLAN EXPORT WITHHELD");
      expect(result.out).toContain("DELIVERY FAIL");
      expect(result.out).not.toContain(canary);
      expect(executionJson).not.toContain(canary);
      expect(descriptorJson).not.toContain(canary);
      expect(readFileSync(planPath, "utf8")).toBe("previous export must be preserved\n");
      expect(artifacts.execution.stages.every((stage) => stage.status === "not-assessed" && stage.execution.kind === "not-run")).toBe(true);
      const engagement = JSON.parse(readFileSync(findingsPath, "utf8")) as FindingsDocument;
      expect(new Set(engagement.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
      expect(engagement.conservation?.ok).toBe(true);
      const delivered = validateReadinessDeliveryV1(engagement.readiness);
      expect(delivered.state).toBe("available");
      if (delivered.state !== "available") throw new Error("Missing safely redacted readiness delivery");
      expect(delivered.artifacts).toEqual({ descriptorJson, executionJson });
      expect(delivered.execution).toEqual(artifacts.execution);
      expect(delivered.bindings).toMatchObject({ originalPlanSha256: binding.planSha256, sourceContentSha256: before.contentSha256 });
      expect(delivered.rawPlanExport).toMatchObject({ status: "withheld", reasonCode: "approved-value-in-plan", falsifier: expect.any(String) });
      expect(JSON.stringify(delivered)).not.toContain(canary);
      expect(result.out).toContain("READINESS LEDGER PASS");
      expect(await captureSourceSentinel(target)).toEqual(before);
    } finally {
      writeFileSync(manifestPath, originalManifest);
    }
  }, CASE_TIMEOUT_MS);

  it("redacts an approved value from source/output paths when unsupported grant fields force a not-run disclosure", async () => {
    const canary = "cli-approved-path-canary-1897";
    const sourceAlias = join(root, canary);
    if (!existsSync(sourceAlias)) symlinkSync(target, sourceAlias);
    const invalidAuthority = join(root, "unsupported-authority.json");
    writeFileSync(invalidAuthority, JSON.stringify({
      schemaVersion: 1,
      planSha256: bindReadinessPlanV1(plan, source).planSha256,
      approvedEnvNames: ["READINESS_TOKEN"],
      stageAuthorizations: [],
      unsupportedOption: true,
    }));
    const outputDir = join(root, `outputs-${canary}`);
    mkdirSync(outputDir);
    const findingsPath = join(outputDir, "findings.json");
    const executionPath = join(outputDir, "execution.json");
    const result = await runCapturing([sourceAlias, "--findings-out", findingsPath,
      "--readiness-execute-out", executionPath, "--readiness-authorizations", invalidAuthority], {
      READINESS_TOKEN: canary,
    });
    expect(result.code, result.out).toBe(1);
    expect(result.out).not.toContain(canary);
    const executionJson = readFileSync(executionPath, "utf8");
    const descriptorJson = readFileSync(`${executionPath}.validation.json`, "utf8");
    const artifacts = parseReadinessArtifactsV1({ descriptorJson, executionJson });
    expect(artifacts.execution.stages.every((stage) => stage.status === "not-assessed" && stage.execution.kind === "not-run")).toBe(true);
    expect(artifacts.execution.stages.every((stage) => stage.environment.approvedNames.length === 0 && stage.environment.presentNames.length === 0)).toBe(true);
    expect(executionJson).not.toContain(canary);
    expect(descriptorJson).not.toContain(canary);
    const engagement = JSON.parse(readFileSync(findingsPath, "utf8")) as FindingsDocument;
    expect(new Set(engagement.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    expect(engagement.conservation?.ok).toBe(true);
    const delivered = validateReadinessDeliveryV1(engagement.readiness);
    expect(delivered.state).toBe("available");
    if (delivered.state !== "available") throw new Error("Missing setup-failure readiness delivery");
    expect(delivered.artifacts).toEqual({ descriptorJson, executionJson });
    expect(delivered.execution).toEqual(artifacts.execution);
    expect(delivered.execution.stages.every((row) => row.status === "not-assessed" && row.diagnostic.reasonCode === "execution-configuration-invalid")).toBe(true);
  }, CASE_TIMEOUT_MS);

  it("redacts an approved value from a readiness export write failure", async () => {
    const canary = "cli-write-error-canary-1897";
    const invalidAuthority = join(root, "write-error-authority.json");
    writeFileSync(invalidAuthority, JSON.stringify({
      schemaVersion: 1,
      planSha256: bindReadinessPlanV1(plan, source).planSha256,
      approvedEnvNames: ["READINESS_TOKEN"],
      stageAuthorizations: [],
      unsupportedOption: true,
    }));
    const findingsPath = join(root, "write-error-findings.json");
    const executionPath = join(root, `missing-${canary}`, "execution.json");
    const result = await runCapturing([target, "--findings-out", findingsPath,
      "--readiness-execute-out", executionPath, "--readiness-authorizations", invalidAuthority], {
      READINESS_TOKEN: canary,
    });
    expect(result.code, result.out).toBe(1);
    expect(result.out).not.toContain(canary);
    expect(result.out).toContain("--readiness-execute-out export failed at the public CLI boundary");
    expect(result.out).toContain("DELIVERY FAIL");
    const engagement = JSON.parse(readFileSync(findingsPath, "utf8")) as FindingsDocument;
    expect(new Set(engagement.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    expect(engagement.conservation?.ok).toBe(true);
    expect(engagement.readiness?.state).toBe("available");
  }, CASE_TIMEOUT_MS);

  it("reads the authorization file once before discovery", async () => {
    const capturedAuthority = join(root, "single-capture-authority.json");
    writeFileSync(capturedAuthority, readFileSync(authority));
    const executionPath = join(root, "single-capture-execution.json");
    const running = startChild("node_modules/.bin/tsx", [CLI, target, "--allow-target-install",
      "--readiness-execute-out", executionPath, "--readiness-authorizations", capturedAuthority], environment("success"));
    await once(running.child.stdout, "data", { signal: AbortSignal.timeout(10_000) });
    writeFileSync(capturedAuthority, "{\"changedAfterCapture\":true}\n");
    const result = await running.completion;
    expect(result.code, result.out).toBe(0);
    const captured = parseReadinessArtifactsV1({
      executionJson: readFileSync(executionPath, "utf8"),
      descriptorJson: readFileSync(`${executionPath}.validation.json`, "utf8"),
    });
    expect(captured.execution.status).toBe(readinessContainment ? "passed" : "not-assessed");
    expect(captured.descriptor.environment.approvedNames).toEqual([...approvedEnvNames].sort());
  }, CASE_TIMEOUT_MS);

  it("withholds identity-colliding readiness artifacts after rejected authorization while M1–M10 deliver", async () => {
    const canary = "identity-collision-canary-1897";
    const isolated = join(root, "identity-source");
    const workspace = join(isolated, "apps", canary);
    mkdirSync(workspace, { recursive: true });
    writeFileSync(join(isolated, "package.json"), JSON.stringify({ name: "identity-root", private: true, workspaces: ["apps/*"] }));
    writeFileSync(join(workspace, "package.json"), JSON.stringify({ name: "identity-app", private: true, scripts: { build: "node builder.cjs" } }));
    writeFileSync(join(workspace, "application.ts"), "export const value = 1;\n");
    const before = await captureSourceSentinel(isolated);
    const binding = bindReadinessPlanV1(discoverReadinessPlan(isolated), before);
    const rejected = join(root, "identity-authority.json");
    writeFileSync(rejected, JSON.stringify({ schemaVersion: 1, planSha256: binding.planSha256, approvedEnvNames: ["PROOF_TOKEN"], stageAuthorizations: [], unsupportedOption: true }));
    const executionPath = join(root, "identity-execution.json");
    const descriptorPath = `${executionPath}.validation.json`;
    const findingsPath = join(root, "identity-findings.json");
    writeFileSync(executionPath, "old execution\n"); writeFileSync(descriptorPath, "old descriptor\n");
    const result = await runCapturing([isolated, "--findings-out", findingsPath, "--readiness-execute-out", executionPath,
      "--readiness-authorizations", rejected], { PROOF_TOKEN: canary });
    expect(result.code, result.out).toBe(1);
    expect(result.out).not.toContain(canary);
    expect(result.out).toContain("DELIVERY FAIL");
    expect(readFileSync(executionPath, "utf8")).toBe("old execution\n");
    expect(readFileSync(descriptorPath, "utf8")).toBe("old descriptor\n");
    const engagement = JSON.parse(readFileSync(findingsPath, "utf8")) as FindingsDocument;
    expect(new Set(engagement.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    expect(engagement.conservation?.ok).toBe(true);
    expect(validateReadinessDeliveryV1(engagement.readiness)).toMatchObject({ state: "not-assessed", reasonCode: "execution-evidence-unavailable" });
    expect(await captureSourceSentinel(isolated)).toEqual(before);
  }, CASE_TIMEOUT_MS);

  it("does not read unsafe authorization names or replace old files with an unproven safe artifact", async () => {
    const canary = "unsafe-name-value-must-remain-unread-1897";
    const unsafeAuthority = join(root, "unsafe-name-authority.json");
    writeFileSync(unsafeAuthority, JSON.stringify({
      schemaVersion: 1,
      planSha256: bindReadinessPlanV1(plan, source).planSha256,
      approvedEnvNames: ["unsafe_name"],
      stageAuthorizations: [],
    }));
    const executionPath = join(root, "unsafe-name-execution.json");
    const descriptorPath = `${executionPath}.validation.json`;
    writeFileSync(executionPath, "old execution\n");
    writeFileSync(descriptorPath, "old descriptor\n");
    const result = await runCapturing([target, "--readiness-execute-out", executionPath,
      "--readiness-authorizations", unsafeAuthority], { unsafe_name: canary });
    expect(result.code, result.out).toBe(1);
    expect(result.out).not.toContain(canary);
    expect(result.out).toContain("DELIVERY FAIL");
    expect(readFileSync(executionPath, "utf8")).toBe("old execution\n");
    expect(readFileSync(descriptorPath, "utf8")).toBe("old descriptor\n");
  }, CASE_TIMEOUT_MS);

  it("refuses aliased requested destinations before writing either artifact", async () => {
    const alias = join(root, "aliased-readiness.json");
    writeFileSync(alias, "old artifact must survive\n");
    const result = await runCapturing([target, "--readiness-plan-out", alias, "--readiness-execute-out", alias]);
    expect(result.code, result.out).toBe(2);
    expect(result.out).toMatch(/Requested artifact destinations.*alias/);
    expect(readFileSync(alias, "utf8")).toBe("old artifact must survive\n");
    expect(existsSync(`${alias}.validation.json`)).toBe(false);
  }, CASE_TIMEOUT_MS);

  it("does not let old execution files satisfy a run whose readiness producer emitted no current bytes", async () => {
    // Unix-domain socket paths are tightly bounded on macOS, so this one uses its own short root.
    const isolatedRoot = mkdtempSync(join(tmpdir(), "h1897-"));
    const isolated = join(isolatedRoot, "t");
    mkdirSync(isolated);
    writeFileSync(join(isolated, "package.json"), JSON.stringify({ name: "sentinel-refusal", private: true }));
    const socketPath = join(isolated, "unsupported.sock");
    const server = createServer();
    await new Promise<void>((resolveListen, reject) => {
      server.once("error", reject);
      server.listen(socketPath, resolveListen);
    });
    const executionPath = join(root, "stale-execution.json");
    const descriptorPath = `${executionPath}.validation.json`;
    writeFileSync(executionPath, "old execution\n");
    writeFileSync(descriptorPath, "old descriptor\n");
    try {
      const result = await runCapturing([isolated, "--readiness-execute-out", executionPath]);
      expect(result.code, result.out).toBe(1);
      expect(result.out).toContain("DELIVERY FAIL");
      expect(result.out).toContain("--readiness-execute-out");
      expect(readFileSync(executionPath, "utf8")).toBe("old execution\n");
      expect(readFileSync(descriptorPath, "utf8")).toBe("old descriptor\n");
      for (const module of AUDIT_MODULES) expect(result.out).toContain(module);
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      rmSync(isolatedRoot, { recursive: true, force: true });
    }
  }, CASE_TIMEOUT_MS);
});

// #1470 — the run that produced 589 findings and exported nothing.
//
// MEASURED 2026-07-28 on JakeLeoDev/proposit @ 82838cef with main @ e7e3d1e: all ten modules ran,
// `produced 589 = delivered_from_produced 589 + … + UNACCOUNTED 0`, `LEDGER PASS`, and then
// `Assembled findings document is invalid — refusing to export it` on two duplicate ids. Exit 1,
// no findings.json, no SARIF. Every ledger green, nothing delivered.
//
// Two properties are proven here, both through the real CLI because both were invisible from inside
// the orchestrator: (1) the tree that used to export NOTHING now exports BOTH formats, and (2) on a
// run whose export is refused, the last word is never a PASS — the DELIVERED NOTHING banner
// contradicts the ledger explicitly, and the delivery gate leaves no file behind to be mistaken for
// a deliverable.
describe("run-audit never exits having delivered nothing (#1470)", () => {
  let dupScratch: string;
  let target: string;
  let ok: { code: number; out: string };
  let refused: { code: number; out: string };

  // proposit's exact shape: one SECURITY DEFINER function declared in an initial schema and
  // redefined by a later migration. Under the signature-only id both rows carried ONE id.
  beforeAll(async () => {
    dupScratch = mkdtempSync(join(tmpdir(), "harvey-1470-"));
    target = join(dupScratch, "target");
    mkdirSync(join(target, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(target, "package.json"), '{"name":"dup-definer","dependencies":{"next":"14.0.0","@supabase/supabase-js":"2.45.0"}}\n');
    // Real application source, or the M1 probe reports NotAssessed ("0 application files measured",
    // #1109) and drops its capture — the definer rows would never reach the deliverable at all.
    mkdirSync(join(target, "app"), { recursive: true });
    writeFileSync(join(target, "app", "page.tsx"), 'export default function Page() {\n  return <img src="/hero.png" alt="hero" />;\n}\n');
    const secdef = `create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, role) values (new.id, 'member');
  return new;
end;
$$;`;
    writeFileSync(join(target, "supabase", "migrations", "0001_initial_schema.sql"), secdef);
    writeFileSync(join(target, "supabase", "migrations", "0002_fix_handle_new_user.sql"), secdef);
    ok = await runCapturing([target, "--findings-out", join(dupScratch, "eng.json"), "--sarif-out", join(dupScratch, "out.sarif")]);
  }, CASE_TIMEOUT_MS);

  beforeAll(async () => {
    // The negative control: an assembled document that genuinely fails the report schema, via
    // a --meta the operator supplied with a non-string field. Without one, "the banner exists" is a
    // claim about a branch nobody has watched execute.
    writeFileSync(join(dupScratch, "bad-meta.json"), JSON.stringify({ ...m1470Meta, client: 42 }));
    refused = await runCapturing([target, "--meta", join(dupScratch, "bad-meta.json"), "--findings-out", join(dupScratch, "never.json"), "--sarif-out", join(dupScratch, "never.sarif")]);
  }, CASE_TIMEOUT_MS);

  afterAll(() => rmSync(dupScratch, { recursive: true, force: true }));

  it("exports BOTH formats on the tree that used to export neither", () => {
    expect(ok.code, ok.out).toBe(0);
    const doc = JSON.parse(readFileSync(join(dupScratch, "eng.json"), "utf8")) as FindingsDocument;
    const definer = doc.findings.filter((f) => f.id.startsWith("SB-DEFINER-AUTHZ-"));
    expect(definer).toHaveLength(2); // both migrations reported — disambiguated, not de-duplicated
    expect(new Set(doc.findings.map((f) => f.id)).size).toBe(doc.findings.length);
    expect(JSON.parse(readFileSync(join(dupScratch, "out.sarif"), "utf8")).runs[0].results.length).toBe(doc.findings.length);
  });

  it("on a run that cannot export, the last word is DELIVERED NOTHING, not a ledger PASS", () => {
    expect(refused.code).toBe(1);
    expect(refused.out).toContain("LEDGER PASS");
    expect(refused.out).not.toContain("LEDGER FAIL");
    expect(refused.out).toMatch(/DELIVERED NOTHING/);
    expect(refused.out).toMatch(/nothing reached the client/);
    // The banner has to come AFTER the ledger, or the reassuring line is still the one left on screen.
    expect(refused.out.lastIndexOf("DELIVERED NOTHING")).toBeGreaterThan(refused.out.lastIndexOf("LEDGER PASS"));
  });

  it("writes no partial deliverable on that run — neither export exists", () => {
    expect(existsSync(join(dupScratch, "never.json"))).toBe(false);
    expect(existsSync(join(dupScratch, "never.sarif"))).toBe(false);
  });
});

// GitLab #1699/#1700/#1710/#1711 at the real CLI: each assertion reads what run-audit printed or left behind.
describe("run-audit symlinked targets, boundary diagnosis and scratch cleanup", () => {
  let base: string;
  const tinyTarget = (name: string): string => {
    const dir = join(base, name);
    mkdirSync(join(dir, ".agents"), { recursive: true });
    writeFileSync(join(dir, "index.ts"), "export const answer = 42;\n");
    writeFileSync(join(dir, ".agents", "AGENTS.md"), "instructions\n");
    return dir;
  };
  beforeAll(() => { base = mkdtempSync(join(tmpdir(), "harvey-run-audit-symlink-")); });
  afterAll(() => rmSync(base, { recursive: true, force: true }));

  it("--retain-artifacts completes on a target whose only symlink resolves inside it (#1710)", async () => {
    const dir = tinyTarget("internal");
    symlinkSync(".agents/AGENTS.md", join(dir, "AGENTS.md"));
    const bundle = join(base, "internal-bundle");
    const result = await runCapturing([dir, "--findings-out", join(base, "internal.json"), "--retain-artifacts", bundle]);
    expect(result.code, result.out).toBe(0);
    expect(result.out).toContain("Bound module evidence retained");
  }, CASE_TIMEOUT_MS);

  it("a symlink leaving the target is refused with a line that names the path and the phase, not the generic boundary text (#1710/#1711)", async () => {
    const dir = tinyTarget("escaping");
    writeFileSync(join(base, "outside.md"), "elsewhere\n");
    symlinkSync("../outside.md", join(dir, "ESCAPE.md"));
    const result = await runCapturing([dir, "--findings-out", join(base, "escaping.json"), "--retain-artifacts", join(base, "escaping-bundle")]);
    expect(result.code, result.out).toBe(1);
    expect(result.out).toContain("during replay-binding: Replay refuses symlink ESCAPE.md -> ../outside.md");
    expect(result.out).not.toContain("an operation failed at the public CLI boundary");
  }, CASE_TIMEOUT_MS);

  it("delivers a finding recorded for the target under a link's spelling (GitLab #3423)", async () => {
    const real = tinyTarget("linked-real");
    const link = join(base, "linked-name");
    symlinkSync(real, link);
    const artifacts = join(base, "linked-artifacts");
    const recorded = join(base, "linked-findings.json");
    writeFileSync(recorded, JSON.stringify([{ id: "M2-LINKED-01", title: "recorded through a link", severity: "Info", confidence: "Review", category: "Security", taxonomy: "M2 — recorded probe", location: "index.ts", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 }]));
    const written = await startChild("node_modules/.bin/tsx", ["src/cli/record-pass.ts", "--module", "M2", "--target", link, "--pass", "dynamic", "--findings", recorded, "--out", artifacts]).completion;
    expect(written.code, written.out).toBe(0);
    const findings = join(base, "linked.json");
    const result = await runCapturing([link, "--dynamic", "--artifacts-dir", artifacts, "--findings-out", findings]);
    expect(result.code, result.out).toBe(0);
    expect(result.out).not.toContain("covers a different folder from the audited one");
    expect((JSON.parse(readFileSync(findings, "utf8")) as { findings: { title: string }[] }).findings.map((f) => f.title)).toContain("recorded through a link");
  }, CASE_TIMEOUT_MS);

  // GitLab #1848: a module child inherits the environment, so it can print an engagement cookie or a value the operator
  // declared through --readiness-authorizations into a coverage reason. A stand-in `pnpm` first on PATH makes every
  // module child fail and print both; the ledger run-audit writes carries neither. Made-up values.
  // GitLab #2411 (402-R1-1): the stand-in also prints HARVEY_REDACTION_NAMES, which run-audit sets to the declared
  // variables' names so a Harvey child holds their values; the parent's stale value shows that run-audit wrote it.
  it("keeps an engagement cookie and a declared readiness value out of the coverage ledger (GitLab #1848)", async () => {
    const dir = tinyTarget("credentials");
    const bin = join(base, "credentials-bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "pnpm"), '#!/bin/sh\nprintf "login %s refused; session %s rejected; names %s\\n" "$APP_LOGIN_VALUE" "$HARVEY_APP_COOKIE_A" "$HARVEY_REDACTION_NAMES" >&2\nexit 1\n');
    chmodSync(join(bin, "pnpm"), 0o755);
    writeFileSync(join(base, "credentials-auth.json"), JSON.stringify({ approvedEnvNames: ["APP_LOGIN_VALUE"] }));
    const ledger = join(base, "credentials-coverage.json");
    const result = await runCapturing([dir, "--readiness-authorizations", join(base, "credentials-auth.json"), "--out", ledger], {
      PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, APP_LOGIN_VALUE: "Zq9declaredLoginValue", HARVEY_APP_COOKIE_A: "base64-Zq9plainCookieBodyTenantA", HARVEY_REDACTION_NAMES: "ZQ9_STALE_PARENT",
    });
    const text = readFileSync(ledger, "utf8");
    expect(text, result.out).toContain("login [REDACTED] refused; session [REDACTED] rejected; names APP_LOGIN_VALUE");
    expect(text).not.toContain("Zq9declaredLoginValue");
    expect(text).not.toContain("Zq9plainCookieBody");
  }, CASE_TIMEOUT_MS);

  // GitLab #3222: a target whose M5 row reads "ran" from its runner but holds a core-not-run notice (the unused-CSS
  // classifier left an escaped selector unjudged). The ledger run-audit prints, the one it writes with --out and the
  // document it assembles all read M5 Partial.
  it("prints and writes the Partial status the document derives from a core-not-run notice (GitLab #3222)", async () => {
    const dir = tinyTarget("core-not-run");
    mkdirSync(join(dir, "node_modules", "left-pad"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "left-pad", "package.json"), '{"name":"left-pad","version":"1.3.0"}\n');
    writeFileSync(join(dir, "package.json"), '{"name":"t","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n');
    writeFileSync(join(dir, "index.ts"), 'import "./s.css";\nexport const cls = "a";\n');
    writeFileSync(join(dir, "s.css"), ".a{color:red}\n.md\\:x{color:blue}\n.unused-thing{color:green}\n");
    const ledger = join(base, "core-not-run-ledger.json");
    const findings = join(base, "core-not-run.json");
    const bundle = join(base, "core-not-run-bundle");
    const result = await runCapturing([dir, "--out", ledger, "--findings-out", findings, "--retain-artifacts", bundle]);
    expect(result.code, result.out).toBe(0);
    const doc = JSON.parse(readFileSync(findings, "utf8")) as FindingsDocument;
    const m5 = doc.coverage!.filter((row) => row.module === "M5");
    expect(m5.map((row) => row.status), "the fixture must hold a core-not-run notice on M5").toEqual(["partial"]);
    expect(m5[0]!.notices!.some((notice) => notice.class === "core-not-run")).toBe(true);
    expect(result.out).toMatch(/^ {2}PART {2}M5 /m);
    expect(JSON.parse(readFileSync(ledger, "utf8")).filter((row: { module: string }) => row.module === "M5").map((row: { status: string }) => row.status)).toEqual(["partial"]);
    // The assembly of the saved evidence writes the same --out ledger as the run that retained it.
    const assembledLedger = join(base, "core-not-run-assembled-ledger.json");
    const assembled = await runCapturing([dir, "--assemble", bundle, "--out", assembledLedger, "--findings-out", join(base, "core-not-run-assembled.json")]);
    expect(assembled.code, assembled.out).toBe(0);
    expect(JSON.parse(readFileSync(assembledLedger, "utf8"))).toEqual(JSON.parse(readFileSync(ledger, "utf8")));
  }, CASE_TIMEOUT_MS);

  // GitLab #2449 (438-R6-1): run-audit takes --checkout-root, as quality-scan and mutation-scan do, and passes it to every
  // module child that takes one: M8's mutation-scan (its --install copy of a member's workspace root) and M4/M5's
  // quality-scan. A stand-in `pnpm` first on PATH records each module child's arguments and fails it. The flag and its
  // value come before the target, so the member, not the root, is the target. Without the flag no child gets one, and a
  // folder that does not hold the target is refused before any module runs.
  it("passes --checkout-root to mutation-scan and quality-scan, and refuses one that does not hold the target (438-R6-1)", async () => {
    const root = join(base, "checkout-root");
    const member = join(root, "apps", "web");
    mkdirSync(member, { recursive: true });
    writeFileSync(join(member, "index.ts"), "export const answer = 42;\n");
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    const bin = join(base, "checkout-root-bin");
    mkdirSync(bin);
    const calls = join(base, "checkout-root-calls.txt");
    writeFileSync(join(bin, "pnpm"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${calls}'\nexit 1\n`);
    chmodSync(join(bin, "pnpm"), 0o755);
    const childArgs = (module: string): string[] => readFileSync(calls, "utf8").split("\n").filter((line) => line.startsWith(`${module} `));
    const literal = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    // run-audit hands each child the target's real path (GitLab#3163); on macOS the temporary folder is a link.
    const audited = realpathSync(member);
    const rooted = await runCapturing(["--checkout-root", root, member, "--allow-target-install", "--out", join(base, "checkout-root-coverage.json")], { PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` });
    expect(rooted.code, rooted.out).not.toBe(2);
    expect(childArgs("mutation-scan")).toEqual([expect.stringMatching(new RegExp(`^mutation-scan ${literal(audited)} --install --checkout-root ${literal(root)}( |$)`))]);
    expect(childArgs("quality-scan").length).toBeGreaterThan(0);
    for (const line of childArgs("quality-scan")) expect(line).toMatch(new RegExp(`^quality-scan ${literal(audited)} (.* )?--checkout-root ${literal(root)}( |$)`));
    rmSync(calls);
    const alone = await runCapturing([member, "--allow-target-install", "--out", join(base, "checkout-root-alone.json")], { PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` });
    expect(alone.code, alone.out).not.toBe(2);
    expect(childArgs("mutation-scan")).toEqual([expect.stringMatching(new RegExp(`^mutation-scan ${literal(audited)} --install( --out |$)`))]);
    expect(readFileSync(calls, "utf8")).not.toContain("--checkout-root");
    rmSync(calls);
    const elsewhere = await runCapturing([member, "--checkout-root", join(base, "checkout-root-bin")], { PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` });
    expect(elsewhere.code, elsewhere.out).toBe(2);
    expect(elsewhere.out).toContain("--checkout-root must be a folder that holds the target");
    expect(existsSync(calls)).toBe(false);
  }, CASE_TIMEOUT_MS);

  // GitLab #3459: the CLI's flag reaches M8's runner, which starts the stub check beside the mutation scan.
  it("starts the stub check with --stub-check and its --test-cmd, and refuses --test-cmd alone (GitLab#3459)", async () => {
    const dir = tinyTarget("stub-check-flag");
    const bin = join(base, "stub-check-bin");
    mkdirSync(bin);
    const calls = join(base, "stub-check-calls.txt");
    writeFileSync(join(bin, "pnpm"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${calls}'\nexit 1\n`);
    chmodSync(join(bin, "pnpm"), 0o755);
    const scans = (): string[] => readFileSync(calls, "utf8").split("\n").filter((line) => line.startsWith("mutation-scan "));
    const env = { PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` };
    // The flag's value comes before the target and is not taken for it.
    const asked = await runCapturing(["--stub-check", "--test-cmd", "node --test", dir, "--out", join(base, "stub-check-coverage.json")], env);
    expect(asked.code, asked.out).not.toBe(2);
    expect(scans().filter((line) => line.includes("--stub-check"))).toEqual([expect.stringMatching(/ --stub-check --test-cmd node --test --out .*M8-stub\.json$/)]);
    rmSync(calls);
    const alone = await runCapturing([dir, "--test-cmd", "node --test"], env);
    expect(alone.code, alone.out).toBe(2);
    expect(alone.out).toContain("--test-cmd requires --stub-check");
    expect(existsSync(calls)).toBe(false);
    // The retained receipt of the child keeps its arguments: a credential typed into the test command is not among them,
    // and neither is a value the run holds that no pattern recognises.
    const key = ["made", "up", "key", "4417"].join("");
    const held = ["marigold", "lantern"].join("");
    const bundle = join(base, "stub-check-bundle");
    const retained = await runCapturing([dir, "--stub-check", "--test-cmd", `env API_KEY=${key} FOO=${held} npm test`, "--findings-out", join(base, "stub-check-findings.json"), "--retain-artifacts", bundle], { ...env, ACME_DB_PASSWORD: held });
    expect(retained.code, retained.out).not.toBe(2);
    const kept = readRecursiveSafe(bundle).map((path) => join(bundle, path)).filter((path) => statSafe(path)?.isFile()).map((path) => readFileSync(path, "utf8"));
    expect(kept.filter((text) => text.includes("--stub-check")).length).toBeGreaterThan(0);
    expect(kept.filter((text) => text.includes(key) || text.includes(held))).toEqual([]);
  }, CASE_TIMEOUT_MS * 2);

  // GitLab #1910 criterion 3: a graded run and a grant to start a new one contradict each other.
  it("refuses --journey-run together with --journey-authorization with exit 2 and runs no module (#1910)", async () => {
    const dir = tinyTarget("journey-flags");
    const result = await runCapturing([dir, "--journey-run", join(base, "no-such-run"), "--journey-authorization", join(base, "no-such-grant.json")]);
    expect(result.code, result.out).toBe(2);
    expect(result.out).toContain("--journey-run grades a run that already happened; --journey-authorization authorizes a new one");
    expect(result.out).not.toContain("LEDGER");
  }, CASE_TIMEOUT_MS);

  it("a non-retained --findings-out run removes the capture directory it created (#1700)", async () => {
    const dir = tinyTarget("cleanup");
    const tmp = join(base, "tmp"); mkdirSync(tmp);
    const result = await runCapturing([dir, "--findings-out", join(base, "cleanup.json")], { TMPDIR: tmp });
    expect(result.code, result.out).toBe(0);
    expect(existsSync(join(base, "cleanup.json"))).toBe(true);
    expect(readNamesSafe(tmp).filter((name) => name.startsWith("harvey-audit-"))).toEqual([]);
  }, CASE_TIMEOUT_MS);
});

// GitLab #2538, #2303, #2358: the client reads the document, the report, the SARIF file, the SBOM and the tickets, and the
// folders above the audited folder are the operator's own layout (an engagement or a client name). A target nested under a
// folder with a distinctive name, in a checkout whose root declares workspaces and a knip configuration, is audited end to
// end through the real CLI, so a producer in any module that prints an absolute path fails here. Heavy lane only.
describe("run-audit client documents name no folder above the target (GitLab #2538, #2303, #2358)", () => {
  const CANARY = "opco-private-ZQCANARY";
  let area: string;
  const documents: Record<string, string> = {};
  let fresh: FindingsDocument;
  let assembled: FindingsDocument;

  beforeAll(async () => {
    area = mkdtempSync(join(tmpdir(), "harvey-run-audit-paths-"));
    const checkout = join(area, "client-checkout");
    const target = join(checkout, CANARY, "acme");
    mkdirSync(join(target, "src"), { recursive: true });
    mkdirSync(join(checkout, ".git"));
    writeFileSync(join(checkout, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(checkout, "package.json"), JSON.stringify({ name: "outer", private: true, workspaces: ["packages/*", `!${CANARY}/acme`] }));
    writeFileSync(join(checkout, "knip.json"), JSON.stringify({ ignoreDependencies: ["outer-only"] }));
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "acme", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }));
    writeFileSync(join(target, "src", "index.ts"), "export const a = 1;\nexport const b = 2;\n");
    writeFileSync(join(target, "schema.sql"), "CREATE TABLE public.people (\n  id uuid PRIMARY KEY,\n  email text\n);\n");
    const bundle = join(area, "bundle");
    await run([target, "--checkout-root", checkout, "--findings-out", join(area, "fresh.json"), "--sarif-out", join(area, "fresh.sarif"), "--sbom-out", join(area, "sbom.json"), "--retain-artifacts", bundle]);
    await run([target, "--assemble", bundle, "--findings-out", join(area, "assembled.json"), "--sarif-out", join(area, "assembled.sarif"), "--html-out", join(area, "report.html")]);
    for (const name of ["fresh.json", "fresh.sarif", "sbom.json", "assembled.json", "assembled.sarif", "report.html"]) documents[name] = readFileSync(join(area, name), "utf8");
    fresh = JSON.parse(documents["fresh.json"]!) as FindingsDocument;
    assembled = JSON.parse(documents["assembled.json"]!) as FindingsDocument;
    documents["fresh-tickets"] = JSON.stringify(planTickets(fresh.findings));
    documents["assembled-tickets"] = JSON.stringify(planTickets(assembled.findings));
  }, CASE_TIMEOUT_MS * 2);

  afterAll(() => { if (area) rmSync(area, { recursive: true, force: true }); });

  it.each(["fresh.json", "fresh.sarif", "sbom.json", "assembled.json", "assembled.sarif", "report.html", "fresh-tickets", "assembled-tickets"])("%s holds no folder above the target", (name) => {
    expect(documents[name]).toBeDefined();
    expect(documents[name]).not.toContain(CANARY);
    expect(documents[name]).not.toContain(area);
  });

  it("the assembled document carries the fresh run's effectiveness section unchanged (GitLab #3336)", () => {
    expect(fresh.effectiveness?.state).toBeDefined();
    expect(assembled.effectiveness).toEqual(fresh.effectiveness);
  });

  it("accounts for every module, and says what was examined with the target and checkout named by placeholder", () => {
    for (const document of [fresh, assembled]) {
      const rows = document.coverage ?? [];
      for (const module of AUDIT_MODULES) expect(rows.some((row) => row.module === module), module).toBe(true);
    }
    // Where knip ran from the checkout, its M5-00 sentence gives the reason in fixed words, never the outer file's pattern.
    expect(fresh.findings.find((finding) => finding.id === "M5-00")?.evidence ?? "").not.toContain("declares");
    expect(JSON.stringify(fresh.coverage)).toContain("--checkout-root <checkout>");
    expect(fresh.auditContext?.target.id).toMatch(/^target:[0-9a-f]{16}$/);
  });
});
