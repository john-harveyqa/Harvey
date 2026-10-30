import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assertSemgrepPackReceipt, type SemgrepPackReceipt } from "../corpus-mechanical-readiness.js";
import { assertSemgrepExecutionOutcomeReceipt, buildSemgrepCommandSemanticReceipt } from "../scan/semgrep-family-cache.js";
import { SEMGREP_TIMEOUT_POLICY } from "../scan/semgrep-time.js";
import { REGISTRY_PACKS } from "../scan/semgrep.js";
import type { ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";

function stableReceipt(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableReceipt).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stableReceipt(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function receiptSha(value: unknown): string {
  return createHash("sha256").update(stableReceipt(value)).digest("hex");
}

const EMPTY_SEMGREP_RESULT = { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } };

// The suite owns OSV completion, not Semgrep parser admission. Retain the committed carrier's
// exact bytes/order/hashes here and inject it after that separately tested admission boundary.
// The real retained-input execution guard below still checks every materialized family hash.
const registryCarrierPath = resolve(import.meta.dirname, "../scan/__fixtures__/dry-run-semgrep-registry-receipt.json");
const registryCarrierBytes = readFileSync(registryCarrierPath);
const registryCarrierReceipt = JSON.parse(registryCarrierBytes.toString("utf8")) as SemgrepPackReceipt;
assertSemgrepPackReceipt(registryCarrierReceipt, "OSV completion Semgrep carrier fixture");
registryCarrierReceipt.files.forEach(Object.freeze);
Object.freeze(registryCarrierReceipt.files);
Object.freeze(registryCarrierReceipt);
const registryCarrierInput: ValidatedSemgrepRegistryInput = Object.freeze({
  source: Object.freeze({
    kind: "receipt-carrier" as const,
    path: registryCarrierPath,
    sha256: createHash("sha256").update(registryCarrierBytes).digest("hex"),
  }),
  directory: dirname(registryCarrierPath),
  identity: registryCarrierReceipt.aggregateSha256,
  files: Object.freeze([] as string[]),
  receipt: registryCarrierReceipt,
});

// Package-manifest fixtures have an empty Semgrep target population. Model that population
// with a validated schema-10 not-applicable receipt.
function fixtureSemgrepExecutionPlan(target: string, registryConfigs: readonly string[]) {
  // This mock models an empty target population only. It binds every registry family to the
  // supplied owned config bytes so the real retained-input guard continues to run unchanged.
  if (registryConfigs.length !== REGISTRY_PACKS.length) throw new Error("fixture requires all six retained Semgrep configs");
  const families = REGISTRY_PACKS.map((pack, ordinal) => {
    const configSha256 = createHash("sha256").update(readFileSync(registryConfigs[ordinal]!)).digest("hex");
    const ownedRuleIds = [`fixture-rule-${ordinal}`];
    const populationBody = {
      policy: "owned-rule-language-extension-candidates-v1" as const,
      configSha256,
      ownedRuleIds,
      rules: [{ ruleId: ownedRuleIds[0]!, languages: ["typescript"] }],
      candidatePaths: [],
      unresolvedLanguages: [],
      resolution: "resolved" as const,
    };
    const applicabilityPopulation = { ...populationBody, sha256: receiptSha(populationBody) };
    const attempt = buildSemgrepCommandSemanticReceipt(
      EMPTY_SEMGREP_RESULT, target, ["semgrep"], 1, [], undefined, "raw", [], undefined, undefined, applicabilityPopulation,
    );
    return {
      ordinal,
      id: `fixture-${ordinal}`,
      familyId: `fixture-${ordinal}`,
      sourceKind: "registry-pack" as const,
      sourceId: pack,
      sourceConfigSha256: configSha256,
      configSha256,
      ruleIds: ownedRuleIds,
      ownedRuleIds,
      ownedTaintRuleIds: [],
      loadedRuleIds: [],
      loadedTaintRuleIds: [],
      taintCoverage: "no-timeout-observed" as const,
      excludedRuleIds: [],
      applicabilityPopulation,
      argv: ["semgrep"],
      topology: "single-command-v1" as const,
      mergeAlgorithm: "single-command-v1" as const,
      partitions: [],
      verification: "single" as const,
      status: "not-applicable" as const,
      reusable: true,
      applicability: attempt.applicability,
      attempts: [attempt],
    };
  });
  const ownership = families.map((family) => ({
    ordinal: family.ordinal,
    id: family.id,
    sourceKind: family.sourceKind,
    sourceId: family.sourceId,
    sourceConfigSha256: family.sourceConfigSha256,
    configSha256: family.configSha256,
    ownedRuleIds: family.ownedRuleIds,
    ownedTaintRuleIds: family.ownedTaintRuleIds,
    excludedRuleIds: family.excludedRuleIds,
    semanticObjectSha256: undefined,
    selector: undefined,
    routingManifest: undefined,
    topology: family.topology,
    mergeAlgorithm: family.mergeAlgorithm,
    partitions: family.partitions,
    verification: family.verification,
    applicabilityPopulation: family.applicabilityPopulation,
  }));
  const plan = {
    schema: 10 as const,
    timeoutPolicy: SEMGREP_TIMEOUT_POLICY,
    status: "partial" as const,
    strategy: "globally-owned-partitioned-families" as const,
    ownershipSha256: receiptSha(ownership),
    families,
  };
  assertSemgrepExecutionOutcomeReceipt(plan);
  return plan;
}

const providerPaths: string[] = [];
let providerFailure: "none" | "missing" | "invalid" | "omitted" = "none";
// GitLab #1036: what the fake advisory database says about `chosen` today. Changing it between two
// runs is the "database moved" arm; leaving it is the "database did not move" arm.
let providerAdvisory: { id: string; summary: string } | undefined;
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], options: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, options as never);
    if (args[0] === "--version") return "osv-scanner version: fake";
    const path = args.at(-1)!;
    providerPaths.push(path);
    if (path.includes("nested") && providerFailure === "missing") throw Object.assign(new Error("missing binary"), { code: "ENOENT" });
    if (path.includes("nested") && providerFailure === "invalid") return "not JSON";
    const advisory = providerAdvisory ? {
      groups: [{ ids: [providerAdvisory.id], max_severity: "7.5" }],
      vulnerabilities: [{ id: providerAdvisory.id, summary: providerAdvisory.summary, details: `${providerAdvisory.summary}.`, aliases: [], affected: [{ package: { name: "chosen", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }], references: [], database_specific: { severity: "HIGH" } }],
    } : {};
    return JSON.stringify({ results: [{ source: { path }, packages: [
      { package: { name: "chosen", version: "1.0.0", ecosystem: "npm" }, ...advisory },
      ...(path.includes("nested") && providerFailure === "omitted" ? [] : [{ package: { name: "other", version: "2.0.0", ecosystem: "npm" } }]),
    ] }] });
  }) };
});
vi.mock("../scan/secrets.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../scan/secrets.js")>();
  return { ...actual, scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) };
});
vi.mock("../semgrep-registry-input.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../semgrep-registry-input.js")>();
  return {
    ...actual,
    loadValidatedSemgrepRegistryReceipt: vi.fn((path: string) => {
      if (resolve(path) !== registryCarrierPath) throw new Error(`unexpected Semgrep carrier ${path}`);
      return registryCarrierInput;
    }),
    bindSemgrepRegistryInput: vi.fn((input: ValidatedSemgrepRegistryInput, cache: Parameters<typeof actual.bindSemgrepRegistryInput>[1]) => {
      actual.semgrepRegistryProvenance(input);
      return cache;
    }),
  };
});
vi.mock("../scan/semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../scan/semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn((target: string, registryConfigs?: readonly string[]) => ({ result: EMPTY_SEMGREP_RESULT, executionPlan: fixtureSemgrepExecutionPlan(target, registryConfigs ?? []) })) };
});
const { generateDryRun } = await import("./dry-run.js");
const { validateDryRunFamily } = await import("../dry-run-artifacts.js");
const { writeDryRunAdvisorySnapshot } = await import("../dry-run-advisory-snapshot.js");
const { runOsvScanner } = await import("../scan/dependencies.js");
let root: string;
let target: string;
let out: string;
const resolved = { lockfileVersion: 3, packages: { "node_modules/chosen": { version: "1.0.0" }, "node_modules/other": { version: "2.0.0" } } };
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-dry-run-osv-completion-"));
  target = join(root, "target"); out = join(root, "out"); providerFailure = "none"; providerPaths.length = 0; providerAdvisory = undefined;
  mkdirSync(join(target, "nested"), { recursive: true });
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", dependencies: { chosen: "1.0.0", other: "2.0.0" } }));
  writeFileSync(join(target, "package-lock.json"), JSON.stringify(resolved));
  writeFileSync(join(target, "nested/package-lock.json"), JSON.stringify(resolved));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe("owning dry-run live OSV completion", () => {
  it("publishes explicit static input gaps from the actual mechanical producer and preserves them in the report", async () => {
    mkdirSync(join(target, "declarations"));
    writeFileSync(join(target, "declarations/package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { chosen: "^1.0.0" } } } }));
    mkdirSync(join(target, "manifest-only"));
    writeFileSync(join(target, "manifest-only/package.json"), JSON.stringify({ dependencies: { chosen: "^1.0.0" } }));
    await generateDryRun(target, out);
    expect(providerPaths).toHaveLength(2);
    expect(providerPaths.some((path) => path.includes("declarations"))).toBe(false);
    const raw = JSON.parse(readFileSync(join(out, "findings.json"), "utf8")) as { id: string; evidence: string }[];
    const report = JSON.parse(readFileSync(join(out, "findings-report.json"), "utf8")) as { findings: unknown[] };
    expect(raw.find((finding) => finding.id === "DEP-OSV-00")?.evidence).toContain("declarations/package-lock.json");
    expect(raw.find((finding) => finding.id === "DEP-OSV-00")?.evidence).toContain("manifest-only/package.json");
    expect(report.findings).toEqual(raw);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it("retains the manifest-only boundary without inventing a provider invocation", async () => {
    rmSync(join(target, "package-lock.json"));
    rmSync(join(target, "nested/package-lock.json"));
    await generateDryRun(target, out);
    expect(providerPaths).toHaveLength(0);
    const raw = JSON.parse(readFileSync(join(out, "findings.json"), "utf8")) as { id: string; evidence: string }[];
    expect(raw.find((finding) => finding.id === "DEP-OSV-00")?.evidence).toContain("no selected supported lockfile");
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it.each(["missing", "invalid", "omitted"] as const)("preserves the previous family when one required nested query is %s despite a successful root query", async (failure) => {
    await generateDryRun(target, out);
    const files = ["findings.json", "pii-data-map.json", "scorecard.json", "findings-report.json", "artifact-family.json"];
    const before = files.map((name) => readFileSync(join(out, name), "utf8"));
    providerFailure = failure;
    await expect(generateDryRun(target, out)).rejects.toThrow(/OSV required live execution/);
    expect(files.map((name) => readFileSync(join(out, name), "utf8"))).toEqual(before);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });
});

// GitLab #1036: the lockfile OSV input replayed from a committed capture, and the live observation
// that measures the database against it, both driven through the real mechanical producer.
describe("pinned lockfile OSV input and live observation (GitLab #1036)", () => {
  // The calibration target carries a planted EMPTY lockfile (fixtures/supported-app, 68ab18ab4): a
  // static input gap the provider never sees, recorded in every capture's assessment as not-assessed.
  // The observation must read the same gap on both sides as "not drift", or the daily job is red
  // every day for a reason that is not the database (acceptance verifier of MR !100, 2026-10-29).
  beforeEach(() => {
    mkdirSync(join(target, "planted-empty"), { recursive: true });
    writeFileSync(join(target, "planted-empty/package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {} }));
  });
  const FAMILY = ["findings.json", "pii-data-map.json", "scorecard.json", "findings-report.json", "artifact-family.json"];
  const read = (dir: string): string[] => FAMILY.map((name) => readFileSync(join(dir, name), "utf8"));
  const ids = (dir: string): string[] => (JSON.parse(readFileSync(join(dir, "findings.json"), "utf8")) as { id: string }[]).map((finding) => finding.id);
  // Capture through the same runner the CLI uses, against whatever the fake database says now.
  const snapshot = (): string => {
    const run = runOsvScanner(target);
    const manifestPath = join(root, "osv-snapshot", "snapshot.json");
    writeDryRunAdvisorySnapshot(manifestPath, { target: "fixture", result: run.result, assessment: run.assessment, execution: run.execution, osvScannerVersion: "osv-scanner version: fake", capturedAt: new Date() });
    return manifestPath;
  };

  it("replays the snapshot without one provider call and reproduces the rows a live run at capture time produced", async () => {
    providerAdvisory = { id: "GHSA-aaaa-bbbb-cccc", summary: "chosen leaks the tenant" };
    const live = join(root, "live");
    await generateDryRun(target, live);
    expect(ids(live)).toContain("DEP-OSV-GHSA-aaaa-bbbb-cccc-chosen@1.0.0");
    const manifestPath = snapshot();
    providerPaths.length = 0;
    await generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath });
    expect(providerPaths).toEqual([]);
    expect(readFileSync(join(out, "findings.json"), "utf8")).toBe(readFileSync(join(live, "findings.json"), "utf8"));
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it("database did not move: the observation is equal and the live family is byte-identical to the pinned one", async () => {
    providerAdvisory = { id: "GHSA-aaaa-bbbb-cccc", summary: "chosen leaks the tenant" };
    const manifestPath = snapshot();
    await generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath });
    const receipt = join(root, "observe", "observation.json");
    const observed = join(root, "observed");
    const { advisoryObservation } = await generateDryRun(target, observed, undefined, undefined, { snapshot: manifestPath, observeLive: receipt });
    expect(providerPaths.length).toBeGreaterThan(0);
    expect(advisoryObservation?.comparison.status).toBe("equal");
    expect(advisoryObservation?.snapshot.digest).toMatch(/^[a-f0-9]{64}$/);
    expect((JSON.parse(readFileSync(receipt, "utf8")) as { schema: string; comparison: { status: string } }).comparison.status).toBe("equal");
    // Same rows and same scorecard; the receipt and report differ only in saying which input was used.
    for (const name of ["findings.json", "pii-data-map.json", "scorecard.json"]) expect(readFileSync(join(observed, name), "utf8")).toBe(readFileSync(join(out, name), "utf8"));
    const methodology = (dir: string): string => (JSON.parse(readFileSync(join(dir, "findings-report.json"), "utf8")) as { meta: { methodology: string } }).meta.methodology;
    expect(methodology(out)).toMatch(/replayed from the committed osv-scanner capture [a-f0-9]{64}/);
    expect(methodology(observed)).not.toMatch(/replayed from the committed/);
  });

  it("database moved: the observation names the advisory that would change a delivered row, and the live family differs", async () => {
    providerAdvisory = { id: "GHSA-aaaa-bbbb-cccc", summary: "chosen leaks the tenant" };
    const manifestPath = snapshot();
    await generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath });
    providerAdvisory = { id: "GHSA-dddd-eeee-ffff", summary: "chosen executes attacker code" };
    const receipt = join(root, "observe", "observation.json");
    const observed = join(root, "observed");
    const { advisoryObservation } = await generateDryRun(target, observed, undefined, undefined, { snapshot: manifestPath, observeLive: receipt });
    expect(advisoryObservation?.comparison.status).toBe("finding-change");
    expect(advisoryObservation?.comparison.semantic.added.map((finding) => finding.id)).toContain("DEP-OSV-GHSA-dddd-eeee-ffff-chosen@1.0.0");
    expect(advisoryObservation?.comparison.semantic.removed.map((finding) => finding.id)).toContain("DEP-OSV-GHSA-aaaa-bbbb-cccc-chosen@1.0.0");
    expect(ids(observed)).toContain("DEP-OSV-GHSA-dddd-eeee-ffff-chosen@1.0.0");
    expect(ids(out)).not.toContain("DEP-OSV-GHSA-dddd-eeee-ffff-chosen@1.0.0");
    // The pinned family is unmoved by the same database change.
    const before = read(out);
    await generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath });
    expect(read(out)).toEqual(before);
  });

  it("refuses an expired snapshot or one captured for other lockfiles before any producer runs, retaining the previous family", async () => {
    providerAdvisory = { id: "GHSA-aaaa-bbbb-cccc", summary: "chosen leaks the tenant" };
    const manifestPath = snapshot();
    await generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath });
    const before = read(out);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { capturedAt: string; expiresAt: string };
    const expired = join(root, "osv-snapshot", "expired.json");
    writeFileSync(expired, JSON.stringify({ ...manifest, capturedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-31T00:00:00.000Z" }));
    providerPaths.length = 0;
    await expect(generateDryRun(target, out, undefined, undefined, { snapshot: expired })).rejects.toThrow(/expired at 2026-01-31/);
    writeFileSync(join(target, "nested/package-lock.json"), JSON.stringify({ ...resolved, packages: { ...resolved.packages, "node_modules/third": { version: "3.0.0" } } }));
    await expect(generateDryRun(target, out, undefined, undefined, { snapshot: manifestPath })).rejects.toThrow(/OSV input inventory differs/);
    expect(providerPaths).toEqual([]);
    expect(read(out)).toEqual(before);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it("observation tolerates the planted static gap recorded in the capture, but stops on a live call that did not complete", async () => {
    providerAdvisory = { id: "GHSA-aaaa-bbbb-cccc", summary: "chosen leaks the tenant" };
    const manifestPath = snapshot();
    // The capture itself is partial: the planted empty lockfile is a recorded not-assessed input.
    const { loadDryRunAdvisorySnapshot } = await import("../dry-run-advisory-snapshot.js");
    const loaded = loadDryRunAdvisorySnapshot(manifestPath);
    expect(loaded.assessment.status).toBe("partial");
    expect(loaded.assessment.invocations.find((row) => row.path === "planted-empty/package-lock.json")?.status).toBe("not-assessed");
    const receipt = join(root, "observe", "observation.json");
    const { advisoryObservation } = await generateDryRun(target, join(root, "observed"), undefined, undefined, { snapshot: manifestPath, observeLive: receipt });
    expect(advisoryObservation?.comparison.status).toBe("equal");
    // A live provider failure on a lockfile the capture assessed is not the recorded gap: red, naming
    // the lockfile, at the required-execution guard that precedes the comparison.
    providerFailure = "missing";
    await expect(generateDryRun(target, join(root, "observed-2"), undefined, undefined, { snapshot: manifestPath, observeLive: join(root, "observe", "observation-2.json") }))
      .rejects.toThrow(/OSV required live execution failed for nested\/package-lock\.json/);
    expect(existsSync(join(root, "observe", "observation-2.json"))).toBe(false);
  });
});
