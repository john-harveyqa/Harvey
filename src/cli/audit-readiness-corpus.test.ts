import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan, serializeReadinessPlanV1 } from "../audit-readiness.js";
import { bindReadinessPlanV1 } from "../audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "../audit-readiness-artifacts.js";
import { assembleReadinessDelivery } from "../audit-readiness-delivery.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext } from "../audit-readiness-receipts.js";
import { createAuditReadinessCorpusPreparationV1, retainCorpusBytesV1, type AuditReadinessCorpusManifestV1, type AuditReadinessCorpusObservationsV1 } from "../audit-readiness-corpus.js";
import type { SourceSentinelV1 } from "../disposable-target.js";

const cli = join(import.meta.dirname, "audit-readiness-corpus.ts");
const tsx = createRequire(import.meta.url).resolve("tsx");
const roots: string[] = [];
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const retained = (value: unknown) => retainCorpusBytesV1(Buffer.from(JSON.stringify(value) + "\n"));
const diagnostic = { reasonCode: "synthetic-no-execution", reason: "Synthetic importer fixture; no target process was executed.", provenance: ["audit-readiness-corpus CLI test"], falsifier: "Retain an actual independently authorized cold attempt." };
const identity = { harveyRevision: "a".repeat(40), harveySourceSha256: hash("synthetic tool"), gitStatusSha256: hash(""), entrypointSha256: hash("synthetic entrypoint"), controller: { node: "v22.18.0", platform: "linux", arch: "x64" } };
const timing = { startedAt: "2026-09-26T00:00:00.000Z", endedAt: "2026-09-26T00:01:00.000Z" };
function temporary(): string { const root = mkdtempSync(join(tmpdir(), "harvey-corpus-cli-")); roots.push(root); return root; }
afterEach(() => { roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })); });
function run(args: string[], cwd: string): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", tsx, cli, ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk)); child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, stdout: Buffer.concat(stdout).toString(), stderr: Buffer.concat(stderr).toString() }));
  });
}
// Each spawn is a tsx cold start (about 4 s unloaded, #1698), and a test that chains several of them
// measures the machine against vitest's 30 s window. Only the entry-point test spawns; every other
// case re-evaluates the CLI module in this process, so it reads argv, files and the exit code exactly
// as the entry point does, without a cold start. The query string makes each import a fresh evaluation.
let evaluations = 0;
async function runInProcess(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const stdout: string[] = [], stderr: string[] = [];
  const argv = process.argv, exitCode = process.exitCode;
  const log = vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { stdout.push(parts.join(" ")); });
  const error = vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => { stderr.push(parts.join(" ")); });
  process.argv = [process.execPath, cli, ...args]; process.exitCode = undefined;
  try {
    await import(`${pathToFileURL(cli).href}?evaluation=${++evaluations}`);
    return { code: typeof process.exitCode === "number" ? process.exitCode : 0, stdout: stdout.join("\n"), stderr: stderr.join("\n") };
  } finally { process.argv = argv; process.exitCode = exitCode; log.mockRestore(); error.mockRestore(); }
}
function fixture(root: string) {
  writeFileSync(join(root, "package.json"), '{"packageManager":"npm@10.9.2","scripts":{"build":"node build.cjs"}}');
  writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
  const plan = discoverReadinessPlan(root);
  const manifest: AuditReadinessCorpusManifestV1 = structuredClone(createAuditReadinessCorpusPreparationV1());
  manifest.state = "frozen"; manifest.tool = identity;
  const observations: AuditReadinessCorpusObservationsV1 = { schemaVersion: 1, kind: "harvey-audit-readiness-corpus-observations", manifestSha256: "", interval: timing, attempts: [] };
  for (const target of manifest.targets) {
    const evidence = retained({ ...diagnostic, slug: target.slug });
    target.admission = { state: "unavailable", ...diagnostic, evidence };
    observations.attempts.push({ slug: target.slug, state: "not-assessed", tool: identity, interval: timing,
      producer: { argv: ["git", "clone", target.repo], cwd: "/synthetic/harvey", interval: timing, outcome: { kind: "not-started", ...diagnostic }, stdout: retained("original acquisition record"), stderr: retained("") },
      ...diagnostic, evidence, retained: { sourceAfter: null, descriptor: null, execution: null, carrier: null } });
  }
  const target = manifest.targets[0]!;
  const source: SourceSentinelV1 = { schemaVersion: 1, sourceRoot: `/synthetic/${target.slug}`, contentSha256: hash("synthetic source"), entries: 2, bytes: 100, git: { status: "present", head: target.revision, statusSha256: hash("") } };
  const binding = bindReadinessPlanV1(plan, source);
  const context = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
  const receipts = plan.stages.map((stage) => createReadinessNotAssessedReceipt(context, stage.id, { ...diagnostic, assessedAt: "2026-09-26T00:00:30.000Z", blockedByStageIds: stage.prerequisiteStageIds }));
  const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: { status: "not-required", root: null, reason: diagnostic.reason } });
  const pair = createReadinessArtifactsV1(context, { binding, execution });
  const delivery = assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: source.contentSha256, sourceGitHead: target.revision }, rawPlanExport: { status: "ready" } });
  const argv = ["node", "--import", "tsx", "src/cli/run-audit.ts", source.sourceRoot, "--readiness-execute-out", "/synthetic/execution.json", "--findings-out", "/synthetic/engagement.json"];
  target.admission = { state: "prepared", admittedAt: timing.startedAt, source: retained(source), plan: retainCorpusBytesV1(Buffer.from(serializeReadinessPlanV1(plan))),
    cold: retained({ sourceRoot: source.sourceRoot, sourceContentSha256: source.contentSha256, freshSource: true, reusedReadinessOutputs: false, reusedDependencyOutputs: false, targetNetwork: "none", packageCache: "empty", acquisitionNetwork: "disabled", limitations: [diagnostic.reason], provenance: diagnostic.provenance }),
    toolchain: { status: "not-assessed", ...diagnostic, evidence: retained(diagnostic) }, command: { argv, cwd: "/synthetic/harvey" } };
  const capture = { slug: target.slug, state: "delivered", tool: identity, interval: timing,
    producer: { argv, cwd: "/synthetic/harvey", interval: timing, outcome: { kind: "exited", code: 0 }, stdout: retained("original producer log"), stderr: retained("") } };
  const meta = { client: "fixture", subtitle: "", date: "2026-09-26", commit: target.revision, auditor: "fixture", tenantIsolation: "", authModel: "", headline: "", scope: "", methodology: "", outOfScope: "", confidential: true, overallHealth: 0 };
  const files = { "source-after": JSON.stringify(source), descriptor: pair.descriptorJson, execution: pair.executionJson, carrier: JSON.stringify({ meta, findings: [], readiness: delivery }) };
  for (const [name, content] of Object.entries(files)) writeFileSync(join(root, `${name}.json`), content);
  const manifestJson = JSON.stringify(manifest, null, 2) + "\n", captureJson = JSON.stringify(capture) + "\n";
  const manifestSha256 = hash(manifestJson);
  writeFileSync(join(root, "manifest.json"), manifestJson); writeFileSync(join(root, "capture.json"), captureJson);
  observations.manifestSha256 = manifestSha256;
  return { manifest, observations, manifestSha256, captureSha256: hash(captureJson), sourceFlags: Object.keys(files).flatMap((name) => [`--${name}`, join(root, `${name}.json`)]) };
}

describe("readiness corpus CLI file boundary", () => {
  it("writes the complete deterministic preparation population and a truthful output digest", async () => {
    const root = temporary(), out = join(root, "preparation.json");
    const result = await run(["prepare", "--out", out], root);
    expect(result.code, result.stderr).toBe(0); expect(result.signal).toBeNull();
    const raw = readFileSync(out, "utf8");
    expect(JSON.parse(raw)).toEqual(createAuditReadinessCorpusPreparationV1());
    expect(JSON.parse(result.stdout)).toMatchObject({ mode: "prepare", output: out, sha256: hash(raw), bytes: Buffer.byteLength(raw) });
  });

  it("collects real input files, measures every attempt, and independently validates the emitted result", async () => {
    const root = temporary(); const f = fixture(root);
    const attemptFile = join(root, "attempt.json");
    const collect = await runInProcess(["collect", "--manifest", join(root, "manifest.json"), "--manifest-sha256", f.manifestSha256,
      "--capture", join(root, "capture.json"), "--capture-sha256", f.captureSha256, ...f.sourceFlags, "--out", attemptFile]);
    expect(collect.code, collect.stderr).toBe(0);
    f.observations.attempts[0] = JSON.parse(readFileSync(attemptFile, "utf8"));
    const observationsJson = JSON.stringify(f.observations, null, 2) + "\n";
    writeFileSync(join(root, "observations.json"), observationsJson);
    const out = join(root, "result.json"), observationsSha256 = hash(observationsJson);
    const measured = await runInProcess(["measure", "--manifest", join(root, "manifest.json"), "--manifest-sha256", f.manifestSha256,
      "--observations", join(root, "observations.json"), "--observations-sha256", observationsSha256, "--out", out]);
    expect(measured.code, measured.stderr).toBe(0);
    const actual = JSON.parse(readFileSync(out, "utf8"));
    expect(actual.summary.attemptedTargets).toBe(f.manifest.targets.length);
    expect(actual.summary.targets["not-assessed"]).toBe(f.manifest.targets.length);
    expect(actual.summary.planCoverage).toEqual({ numerator: 1, denominator: f.manifest.targets.length });
    const validated = join(root, "validated.json");
    const checked = await runInProcess(["validate", "--result", out, "--manifest-sha256", f.manifestSha256, "--observations-sha256", observationsSha256, "--out", validated]);
    expect(checked.code, checked.stderr).toBe(0);
    expect(readFileSync(validated)).toEqual(readFileSync(out));
    f.observations.attempts.pop();
    const omitted = JSON.stringify(f.observations); writeFileSync(join(root, "observations.json"), omitted);
    const failed = await runInProcess(["measure", "--manifest", join(root, "manifest.json"), "--manifest-sha256", f.manifestSha256,
      "--observations", join(root, "observations.json"), "--observations-sha256", hash(omitted), "--out", join(root, "missing-result.json")]);
    expect(failed.code).not.toBe(0); expect(failed.stderr).toMatch(/omitted/); expect(existsSync(join(root, "missing-result.json"))).toBe(false);
  });

  it("refuses changed manifest pins, unknown arguments, missing files and existing/symlink output", async () => {
    const root = temporary(), out = join(root, "output.json");
    const f = fixture(root);
    for (const args of [
      ["freeze", "--input", join(root, "manifest.json"), "--input-sha256", "0".repeat(64), "--out", out],
      ["prepare", "--target", "successful-only", "--out", out],
      ["prepare", "--out", out, "--out", out],
      ["freeze", "--input", join(root, "missing.json"), "--input-sha256", f.manifestSha256, "--out", out],
    ]) { const result = await runInProcess(args); expect(result.code).not.toBe(0); expect(existsSync(out)).toBe(false); }
    writeFileSync(out, "original bytes");
    expect((await runInProcess(["prepare", "--out", out])).code).not.toBe(0);
    expect(readFileSync(out, "utf8")).toBe("original bytes");
    const alias = join(root, "alias.json"); symlinkSync(out, alias);
    expect((await runInProcess(["prepare", "--out", alias])).code).not.toBe(0);
    expect(readFileSync(out, "utf8")).toBe("original bytes");
  });
});
