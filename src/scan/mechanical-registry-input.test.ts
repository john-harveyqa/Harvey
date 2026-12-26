import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredSemgrepEngines } from "./mechanical-semgrep-registry.js";
import { runMechanicalScanDetailed } from "./mechanical.js";
import { REGISTRY_PACKS, registryPackIdentity } from "./semgrep.js";
import { bindSemgrepRegistryInput, loadValidatedSemgrepRegistryReceipt, loadValidatedSemgrepRegistryInput, materializeSemgrepRegistryExecution, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import { digestParts, executeMechanicalPhase, MECHANICAL_PHASES, type MechanicalPhaseCacheOptions } from "./mechanical-phase-cache.js";

const calls = vi.hoisted(() => [] as string[][]);
const effects = vi.hoisted(() => ({ onExecution: undefined as (() => void) | undefined, results: [] as ({ path: string } & Record<string, unknown>)[] }));
vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFileSync: vi.fn((file: string, args: string[]) => {
    // The shape a real launch of a missing binary throws (GitLab #2439 reads the syscall to tell it from another ENOENT).
    if (file !== "semgrep") throw Object.assign(new Error("offline fixture"), { code: "ENOENT", syscall: `spawnSync ${file}`, path: file });
    calls.push(args);
    if (args.includes("--time")) effects.onExecution?.();
    if (args.includes("--version")) return "1.173.0";
    return JSON.stringify({ version: "1.173.0", results: effects.results, errors: [], skipped_rules: [], paths: { scanned: effects.results.map((r) => r.path), skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } });
  }),
}));
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: () => [], resolveBundleScan: () => ({}) }));

const temporary: string[] = [];
afterEach(() => { effects.onExecution = undefined; effects.results = []; calls.length = 0; temporary.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true })); });

function fixture(): { root: string; target: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-input-"));
  temporary.push(root);
  const target = join(root, "target");
  mkdirSync(target);
  writeFileSync(join(target, "fixture.ts"), "export const fixture = true;\n");
  return { root, target };
}

function snapshot(root: string, label: string): ValidatedSemgrepRegistryInput {
  const dir = join(root, label);
  const bodies = REGISTRY_PACKS.map((pack, ordinal) => ({ pack, body: `rules:\n  - id: fixture-${ordinal}\n    message: ${label}\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n` }));
  const identity = registryPackIdentity(bodies);
  const packDir = join(dir, "registry-packs", identity);
  mkdirSync(packDir, { recursive: true });
  const files = bodies.map(({ pack, body }, ordinal) => {
    const name = `${ordinal}-${pack.replaceAll("/", "-")}.yml`;
    writeFileSync(join(packDir, name), body);
    return { ordinal, name, bytes: Buffer.byteLength(body), sha256: createHash("sha256").update(body).digest("hex"), bodyBase64: Buffer.from(body).toString("base64") };
  });
  writeFileSync(join(dir, "registry-packs", "current.json"), JSON.stringify({ schema: 1, identity }));
  writeFileSync(join(dir, "receipt.json"), JSON.stringify({ schema: 1, aggregateSha256: identity, files }));
  return loadValidatedSemgrepRegistryInput(dir);
}

function carrier(root: string, label: string): ValidatedSemgrepRegistryInput {
  const restored = snapshot(root, label);
  const path = join(root, `${label}-receipt.json`);
  writeFileSync(path, JSON.stringify(restored.receipt));
  return loadValidatedSemgrepRegistryReceipt(path);
}

function cache(root: string, input: ValidatedSemgrepRegistryInput): MechanicalPhaseCacheOptions {
  return {
    dir: join(root, "cache"), mode: "read-write", targetRevision: "fixture", targetTree: "fixture",
    implementation: { semgrep: "fixture-source" }, externalInputs: { semgrep: { registryPacks: digestParts([input.identity]), semgrep: "1.173.0" } },
    materializedInputs: input.files.length ? { semgrep: input.files } : undefined,
    disabled: Object.fromEntries(MECHANICAL_PHASES.filter((phase) => phase !== "semgrep").map((phase) => [phase, "outside this registry control"])),
  };
}

async function direct(target: string, input: ValidatedSemgrepRegistryInput, phaseCache?: MechanicalPhaseCacheOptions) {
  const context = new MechanicalScanContext(target);
  try { return await runRegisteredSemgrepEngines({ context, unitsExamined: context.paths.length, semgrepRegistry: input, phaseCache }); }
  finally { context.dispose(); }
}

describe("explicit Semgrep registry inputs", () => {
  it("materializes exact carrier bytes in private files and removes them", () => {
    const { root } = fixture(); const input = carrier(root, "carrier");
    expect(input.source.kind).toBe("receipt-carrier");
    expect(input.files).toEqual([]);
    const owned = materializeSemgrepRegistryExecution(input);
    try {
      expect(owned.files).toHaveLength(6);
      for (const [ordinal, path] of owned.files.entries()) {
        expect(createHash("sha256").update(readFileSync(path)).digest("hex")).toBe(input.receipt.files[ordinal]!.sha256);
      }
    } finally { owned.cleanup(); }
    expect(owned.files.every((path) => !existsSync(path))).toBe(true);
  });

  it.each(["mutate", "delete", "reorder", "noncanonical", "invalid-yaml"] as const)("refuses a %s carrier before a warm cache return", async (change) => {
    const { root, target } = fixture(); const input = carrier(root, "carrier");
    const phaseCache = cache(root, input);
    const produced = await direct(target, input);
    await executeMechanicalPhase("semgrep", phaseCache, () => ({
      findings: produced.findings, producers: produced.records, scope: { unitsExamined: 1, description: "carrier fixture examined" },
      evidence: { semgrepDiagnostics: produced.diagnostics },
    }));
    const path = input.source.path; const before = readFileSync(path);
    const receipt = structuredClone(input.receipt);
    if (change === "mutate") writeFileSync(path, `${before.toString()}\n`);
    if (change === "delete") rmSync(path);
    if (change === "reorder") { receipt.files.reverse(); writeFileSync(path, JSON.stringify(receipt)); }
    if (change === "noncanonical") { receipt.files[0]!.bodyBase64 += "\n"; writeFileSync(path, JSON.stringify(receipt)); }
    if (change === "invalid-yaml") {
      const body = "not-rules: true\n";
      for (const file of receipt.files) {
        file.bodyBase64 = Buffer.from(body).toString("base64"); file.bytes = Buffer.byteLength(body);
        file.sha256 = createHash("sha256").update(body).digest("hex");
      }
      receipt.aggregateSha256 = registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body })));
      writeFileSync(path, JSON.stringify(receipt));
    }
    calls.length = 0;
    await expect(runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, semgrepRegistry: input, phaseCache })).rejects.toThrow();
    expect(calls.some((args) => args.includes("--time"))).toBe(false);
    writeFileSync(path, before);
    const warm = await runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, semgrepRegistry: input, phaseCache });
    expect(warm.phases.find((phase) => phase.phase === "semgrep")?.cache).toBe("hit");
  });

  it("rejects conflicts before a warm cache hit in the production scan orchestration", async () => {
    const { root, target } = fixture();
    const a = snapshot(root, "A"), b = snapshot(root, "B");
    const phaseCache = cache(root, a);
    const scan = (input: ValidatedSemgrepRegistryInput) => runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, semgrepRegistry: input, phaseCache });
    // This schema-valid legacy seed has no optional family outcome. It proves admission
    // before the warm return; direct producer controls below bind current runtime outcomes.
    const produced = await direct(target, a);
    const seed = await executeMechanicalPhase("semgrep", phaseCache, () => ({
      findings: produced.findings, producers: produced.records, scope: { unitsExamined: 1, description: "registry A fixture examined" },
      evidence: { semgrepDiagnostics: produced.diagnostics },
    }));
    expect(seed.cache).toBe("miss");
    calls.length = 0;
    const warm = await scan(a);
    expect(warm.phases.find((phase) => phase.phase === "semgrep")?.cache).toBe("hit");
    expect(calls.some((args) => args.includes("--time"))).toBe(false);
    await expect(scan(b)).rejects.toThrow("conflicts with the phase-cache registry identity");
    expect(calls.some((args) => args.includes("--time"))).toBe(false);
  });

  it.each(["off", "read-write", "verify"] as const)("rejects conflicting declared and materialized inputs in %s mode", async (mode) => {
    const { root, target } = fixture(); const a = snapshot(root, "A"), b = snapshot(root, "B");
    await expect(direct(target, b, { ...cache(root, a), mode })).rejects.toThrow("conflicts");
    expect(() => bindSemgrepRegistryInput(b, { ...cache(root, a), mode, materializedInputs: undefined })).toThrow("conflicts");
  });

  it.each(["unresolved", "", "wrong"])("refuses an existing %j declaration rather than silently replacing it", (declared) => {
    const { root } = fixture(); const a = snapshot(root, "A");
    expect(() => bindSemgrepRegistryInput(a, { ...cache(root, a), externalInputs: { semgrep: { registryPacks: declared } } })).toThrow("conflicts");
  });

  it("binds absent cache keys without changing the caller or disabled policy", () => {
    const { root } = fixture(); const a = snapshot(root, "A"); const c = cache(root, a);
    c.externalInputs.semgrep = { semgrep: "1.173.0" }; c.disabled!.semgrep = "deliberate nonreusable input";
    const bound = bindSemgrepRegistryInput(a, c)!;
    expect(bound.externalInputs.semgrep?.registryPacks).toBe(digestParts([a.identity]));
    expect(c.externalInputs.semgrep?.registryPacks).toBeUndefined();
    expect(bound.disabled).toBe(c.disabled);
  });

  it("executes owned receipt bytes when the caller changes its paths during engine work", async () => {
    const { root, target } = fixture(); const a = snapshot(root, "A"); const file = a.files[0]!; const before = readFileSync(file);
    effects.onExecution = () => { writeFileSync(file, "rules: []\n"); effects.onExecution = undefined; };
    const result = await direct(target, a);
    expect(readFileSync(file)).not.toEqual(before);
    expect(result.executionPlan!.families.find((family) => family.sourceId === REGISTRY_PACKS[0])?.sourceConfigSha256).toBe(a.receipt.files[0]!.sha256);
    expect(() => loadValidatedSemgrepRegistryInput(a.directory)).toThrow();
    writeFileSync(file, before);
  });

  it.each(["mutate", "delete", "reorder"] as const)("refuses %s after admission and restores exact execution provenance", async (change) => {
    const { root, target } = fixture(); const a = snapshot(root, "A"); const file = a.files[0]!; const before = readFileSync(file);
    let changed = a;
    if (change === "mutate") writeFileSync(file, "rules: []\n");
    if (change === "delete") rmSync(file);
    if (change === "reorder") changed = { ...a, files: [...a.files].reverse() };
    calls.length = 0;
    await expect(direct(target, changed)).rejects.toThrow();
    expect(calls.some((args) => args.includes("--time"))).toBe(false);
    writeFileSync(file, before);
    const result = await direct(target, a);
    expect(result.executionPlan).toBeDefined();
    for (const [ordinal, pack] of REGISTRY_PACKS.entries()) {
      expect(result.executionPlan!.families.find((family) => family.sourceId === pack)?.sourceConfigSha256).toBe(a.receipt.files[ordinal]!.sha256);
    }
  });

  // GitLab #2355: discoverAuthGuards is handed the reader that knows a getSession-only helper is no guard.
  it("reports a route whose guard helper only reads Supabase auth.getSession(), and clears its getUser twin", async () => {
    const { root, target } = fixture();
    const guard = (method: string) => `import { createServerClient } from "@supabase/ssr";\nexport async function mustBeMember() {\n  const { data } = await createServerClient("u", "k", { cookies: {} }).auth.${method}();\n  if (!data) throw new Error("no");\n}\n`;
    const route = join(target, "handler.ts");
    writeFileSync(route, `import { mustBeMember } from "./guard";\nexport async function DELETE() {\n  await mustBeMember();\n}\n`);
    effects.results = [{ check_id: "src.scan.rules.semgrep.harvey-route-noauth", path: route, start: { line: 2, col: 1 }, end: { line: 4, col: 2 }, extra: { message: "m", severity: "WARNING", metadata: { confidence: "MEDIUM" } } }];
    const reported = async (method: string) => {
      writeFileSync(join(target, "guard.ts"), guard(method));
      return (await direct(target, carrier(root, method))).findings.filter((f) => f.location.includes("handler.ts") && JSON.stringify(f).includes("route-noauth")).length;
    };
    expect(await reported("getSession")).toBe(1);
    expect(await reported("getUser")).toBe(0);
  });
});
