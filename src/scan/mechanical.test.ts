// Intent: runMechanicalScan's skipNetworkChecks option (added alongside the dry-run harness's
// network-independence fix) must actually gate the two live npm-registry calls
// (checkSlopsquat, checkLicenseCompliance) — the assertion is "never invoked", not "returned no
// findings" (which a network hiccup could also produce and wrongly pass). The other sub-scanners
// (secrets, semgrep) shell out to real binaries and are mocked here purely so this test stays
// fast and offline like the rest of the suite (matching pnpm verify's own deterministic-offline
// convention) — they aren't what this test is about.
import { execFileSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const checkSlopsquat = vi.fn(async () => []);
const checkLicenseCompliance = vi.fn(async () => []);
const scanSecrets = vi.fn(() => []);
// #950: default mock matches runSemgrep's real { result, failure? } return shape — a bare ""
// (the pre-#950 shape this mock used to return) would make `semgrep.failure` silently undefined
// on a string rather than proving the wiring, since parseSemgrepFindings below is ALSO mocked to
// ignore its argument. Kept a well-formed no-failure result so the two describe blocks lower down
// (which override this per-test to exercise the failure branch) have an honest baseline to diff.
// GitLab #2483: a test that sets this answers the explicit-target Semgrep runs (Vite config, cross-file passes) itself.
const semgrepChild = vi.hoisted(() => ({ answer: undefined as undefined | ((args: string[]) => string) }));
const runSemgrep = vi.fn(() => ({
  result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } },
}) as { result: object; executionPlan?: object; failure?: string });

// OSV networking is outside this suite's registry/manifest seam; its real invocation is
// exercised by osv-crash.test.ts and the all-target live corpus verification.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
    if (bin === "semgrep" && semgrepChild.answer) return semgrepChild.answer(args);
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});

vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat, checkLicenseCompliance };
});
vi.mock("./secrets.js", () => ({ scanSecrets, resolveBundleScan: vi.fn(() => ({})) }));
// Only runSemgrep is faked (it's the one that shells out to the real binary); parseSemgrepFindings/
// checkMissingCsp/checkPublicDirSensitive/semgrepUnavailableFinding stay real so the #950 failure-
// wiring test below exercises mechanical.ts's actual branch, not a second layer of mocking.
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep };
});

const { discoverMechanicalCorpusOwnership, runMechanicalScan, runMechanicalScanDetailed } = await import("./mechanical.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");
const { assembleEngagementDocument } = await import("../audit-report.js");
const { pipelineWorkflowPopulation } = await import("../pipeline-security.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const META = { client: "C", subtitle: "s", date: "2026-07-26", commit: "abc", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
const { runRegisteredDependencyDetectors } = await import("./mechanical-dependency-registry.js");
const { MECHANICAL_REGISTRY } = await import("./mechanical-engine-registry.js");
const { executeMechanicalPhase, mechanicalExaminedUnitDigest } = await import("./mechanical-phase-cache.js");
const { buildSemgrepCommandSemanticReceipt } = await import("./semgrep-family-cache.js");
const { buildCoverageMatrix } = await import("./calibration.js");
const { b2DepsEntries } = await import("./calibration/b2-deps.entries.js");

// With no source injected, runMechanicalScan builds the live ones (api.osv.dev for lockfile-less
// manifests, registry.npmjs.org for lockfile integrity), and these fixtures reached the network
// only because every failed query degrades to a disclosure instead of an error: MEASURED 2026-10-24,
// nine requests to api.osv.dev per run of this file with the default path. So a default-path test
// injects these stubs, and a guard fails ANY test in this file that still reaches fetch.
const offlineAdvisories = {
  provenance: "an offline stub",
  attempted: "an offline stub that answers no query",
  advisories: async (name: string) => { throw new Error(`offline stub: no advisory lookup for ${name}`); },
  dependencySpecs: async (name: string, version: string) => { throw new Error(`offline stub: no registry lookup for ${name}@${version}`); },
};
const offlineRegistry = {
  provenance: "an offline stub",
  publishedIntegrity: async (name: string, version: string): Promise<string | null> => { throw new Error(`offline stub: no registry lookup for ${name}@${version}`); },
};
const offline = { manifestAdvisories: offlineAdvisories, registryIntegrity: offlineRegistry };

const networkRequests: string[] = [];
beforeEach(() => {
  networkRequests.length = 0;
  vi.stubGlobal("fetch", async (input: string | URL | Request) => {
    networkRequests.push(String(input));
    throw new TypeError(`network blocked in this suite: ${String(input)}`);
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect(networkRequests).toEqual([]);
});

function stableReceipt(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableReceipt).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stableReceipt(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function receiptSha(value: unknown): string {
  return createHash("sha256").update(stableReceipt(value)).digest("hex");
}

function partialSemgrepExecutionFixture() {
  const configSha256 = "9".repeat(64);
  const populationBody = {
    policy: "owned-rule-language-extension-candidates-v1" as const,
    configSha256,
    ownedRuleIds: ["harvey-receipt-control"],
    rules: [{ ruleId: "harvey-receipt-control", languages: ["typescript"] }],
    candidatePaths: ["src/control.ts"],
    unresolvedLanguages: [],
    resolution: "resolved" as const,
  };
  const applicabilityPopulation = { ...populationBody, sha256: receiptSha(populationBody) };
  const attempt = buildSemgrepCommandSemanticReceipt(
    { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } },
    "/target",
    ["semgrep", "--json", "<SEMGREP_TARGET_ROOT>"],
    1,
    [],
    undefined,
    "raw",
    [],
    undefined,
    undefined,
    applicabilityPopulation,
  );
  const family = {
    ordinal: 0,
    id: "local-receipt-control",
    familyId: "local-receipt-control",
    sourceKind: "local-config" as const,
    sourceId: "receipt-control.yml",
    sourceConfigSha256: configSha256,
    configSha256,
    ruleIds: ["harvey-receipt-control"],
    ownedRuleIds: ["harvey-receipt-control"],
    ownedTaintRuleIds: [],
    loadedRuleIds: [],
    loadedTaintRuleIds: [],
    taintCoverage: "no-timeout-observed" as const,
    excludedRuleIds: [],
    applicabilityPopulation,
    argv: attempt.argv,
    topology: "single-command-v1" as const,
    mergeAlgorithm: "single-command-v1" as const,
    partitions: [],
    verification: "single" as const,
    status: "not-assessed" as const,
    reusable: false,
    applicability: attempt.applicability,
    attempts: [attempt],
  };
  const ownership = [{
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
  }];
  return {
    schema: 10 as const,
    timeoutPolicy: "fixpoint-family-not-assessed-v1" as const,
    status: "partial" as const,
    strategy: "globally-owned-partitioned-families" as const,
    ownershipSha256: receiptSha(ownership),
    families: [family],
  };
}

describe("mechanical corpus ownership discovery", () => {
  it("projects every live registry producer and discovers a newly registered producer without another ID list", () => {
    const live = discoverMechanicalCorpusOwnership();
    expect(live.schema).toBe(1);
    expect(live.producers.map(({ phase, producer }) => `${phase}:${producer}`)).toEqual(
      MECHANICAL_REGISTRY.map(({ phase, id }) => `${phase}:${id}`),
    );

    const added = { ...MECHANICAL_REGISTRY[0]!, id: "fixture-newly-registered-producer", order: 999 };
    const before = discoverMechanicalCorpusOwnership(MECHANICAL_REGISTRY);
    const after = discoverMechanicalCorpusOwnership([...MECHANICAL_REGISTRY, added]);
    expect(before.producers.some(({ producer }) => producer === added.id)).toBe(false);
    expect(after.producers.at(-1)).toEqual({
      producer: added.id,
      phase: added.phase,
      order: added.order,
      module: added.module,
      registryFile: added.registryFile,
    });
    expect(Object.isFrozen(after)).toBe(true);
    expect(Object.isFrozen(after.producers)).toBe(true);
  });
});

describe("runMechanicalScan skipNetworkChecks", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-test-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture", dependencies: { react: "18.2.0" } }));
    checkSlopsquat.mockClear();
    checkLicenseCompliance.mockClear();
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("skips the live registry existence check when set", async () => {
    await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(checkSlopsquat).not.toHaveBeenCalled();
  });

  // #1213: the license check is no longer all-or-nothing. Classification off a lockfile needs no
  // network, so the tier still RUNS under skipNetworkChecks — only its registry fallback is pinned
  // off, which keeps the committed dry-run artifact deterministic while leaving the copyleft
  // detection exercised by the gate rather than silent.
  it("still classifies licenses under skipNetworkChecks, with only the registry fallback pinned off", async () => {
    await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(checkLicenseCompliance).toHaveBeenCalledWith(expect.objectContaining({ source: "package.json" }), expect.objectContaining({ skipRegistry: true, emitAssessment: true }));
  });

  it("still runs the live npm-registry checks by default", async () => {
    await runMechanicalScan({ dir, ...offline });
    expect(checkSlopsquat).toHaveBeenCalledWith(["react"]);
    // #1213: the candidate set is the resolved tree, not the manifest. This fixture has no
    // lockfile, so collectDependencies degrades to the manifest fallback — which is exactly why
    // the scope is `incomplete`, and why SUP-LICENSE-00 has to say the transitive tier was never
    // in scope rather than staying silent.
    expect(checkLicenseCompliance).toHaveBeenCalledWith(
      expect.objectContaining({ candidates: [{ name: "react", version: "18.2.0", section: "dependencies", direct: true }], completeness: "incomplete" }),
      expect.objectContaining({ skipRegistry: undefined, emitAssessment: true }),
    );
  });

  it("preserves real mechanical findings and examined scopes across a cold then warm faithful large fixture", async () => {
    const src = join(dir, "src");
    mkdirSync(src);
    for (let i = 0; i < 300; i++) writeFileSync(join(src, `route-${i}.ts`), `export function route${i}(tenantId: string) { return { tenantId, row: ${i} }; }\n`);
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-mechanical-cache-"));
    try {
      const phases = ["secrets-history", "dependency-advisory", "semgrep", "configuration", "structural-ast", "normalization"] as const;
      const phaseCache = {
        dir: cacheDir,
        mode: "read-write" as const,
        targetRevision: "large-fixture-revision",
        targetTree: "large-fixture-tree",
        implementation: Object.fromEntries(phases.map((phase) => [phase, `implementation:${phase}`])),
        externalInputs: Object.fromEntries(phases.map((phase) => [phase, { fixture: "v1" }])),
      };
      const cold = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true, phaseCache });
      const warm = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true, phaseCache });
      expect(warm.findings).toEqual(cold.findings);
      expect(warm.phases.map((phase) => phase.phase)).toEqual(cold.phases.map((phase) => phase.phase));
      expect(warm.phases.map((phase) => phase.scope)).toEqual(cold.phases.map((phase) => phase.scope));
      expect(warm.detectors.map((detector) => [detector.detector, detector.unitsExamined])).toEqual(
        cold.detectors.map((detector) => [detector.detector, detector.unitsExamined]),
      );
      expect(cold.detectors).toHaveLength(MECHANICAL_REGISTRY.length);
      expect(cold.detectors.map((detector) => detector.detector)).toContain("m5-unused-css");
      expect(new Set(cold.detectors.map((detector) => detector.phase))).toEqual(new Set(phases));
      expect(cold.detectors.every((detector) => detector.examinedUnitIdentities.length === detector.unitsExamined)).toBe(true);
      expect(cold.detectors.every((detector) => detector.examinedUnitIdentities.every((unit) => unit.producer === detector.detector))).toBe(true);
      expect(cold.detectors.every((detector) => detector.examinedUnitDigest === mechanicalExaminedUnitDigest(detector.examinedUnitIdentities))).toBe(true);
      expect(cold.detectors.find((detector) => detector.detector === "secrets-history-bundle")?.examinedUnitDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(warm.detectors.map((detector) => detector.examinedUnitIdentities)).toEqual(
        cold.detectors.map((detector) => detector.examinedUnitIdentities),
      );
      expect(cold.detectors.filter((detector) => detector.phase === "structural-ast").reduce((sum, detector) => sum + detector.findings, 0)).toBe(
        cold.phases.find((phase) => phase.phase === "structural-ast")?.findings.length,
      );
      expect(warm.detectors.filter((detector) => detector.phase === "structural-ast").reduce((sum, detector) => sum + detector.findings, 0)).toBe(
        warm.phases.find((phase) => phase.phase === "structural-ast")?.findings.length,
      );
      expect(cold.detectors.map((detector) => `${detector.phase}:${detector.detector}`).sort()).toEqual(
        MECHANICAL_REGISTRY.map((producer) => `${producer.phase}:${producer.id}`).sort(),
      );
      expect(new Set(cold.detectors.filter((detector) => detector.phase === "configuration").map((detector) => detector.unitsExamined)).size).toBeGreaterThan(1);
      expect(new Set(cold.detectors.filter((detector) => detector.phase === "dependency-advisory").map((detector) => detector.unitsExamined)).size).toBeGreaterThan(1);
      expect(warm.detectors.filter((detector) => detector.status === "cached").length).toBeGreaterThan(20);
      expect(cold.context.astsBuilt).toBeGreaterThanOrEqual(300);
      expect(cold.context.astCacheHits).toBeGreaterThan(0);
      expect(cold.context.avoidedFileReads).toBeGreaterThan(0);
      expect(cold.context.astCacheRejectedEntries).toBeGreaterThan(0);
      expect(cold.context.astCachePeakEntries).toBeLessThan(cold.context.filesParsed);
      expect(cold.context.astCachePeakEntries).toBeLessThanOrEqual(cold.context.astCacheMaxEntries);
      expect(cold.context.astCachePeakSourceBytes).toBeLessThanOrEqual(cold.context.astCacheMaxSourceBytes);
      expect(cold.context.astCacheEntriesAtRelease).toBeGreaterThan(0);
      expect(cold.context.astCacheEntriesAfterRelease).toBe(0);
      expect(cold.context.astWorkingSetReleased).toBe(true);
      expect(warm.phases.filter((phase) => phase.cache === "hit").map((phase) => phase.phase).sort()).toEqual([
        "configuration",
        "semgrep",
        "structural-ast",
      ]);
      expect(warm.phases.find((phase) => phase.phase === "structural-ast")?.scope.unitsExamined).toBeGreaterThanOrEqual(300);
    } finally {
      rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("fails the real forced-cold scanner path when an empty cache provides nothing to compare", async () => {
    writeFileSync(join(dir, "source.ts"), "export const phaseIdentityControl = true;\n");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-mechanical-verify-empty-"));
    const phases = ["secrets-history", "dependency-advisory", "semgrep", "configuration", "structural-ast", "normalization"] as const;
    try {
      await expect(runMechanicalScanDetailed({
        dir,
        skipNetworkChecks: true,
        phaseCache: {
          dir: cacheDir,
          mode: "verify",
          targetRevision: "empty-cache-revision",
          targetTree: "empty-cache-tree",
          implementation: Object.fromEntries(phases.map((phase) => [phase, `implementation:${phase}`])),
          externalInputs: Object.fromEntries(phases.map((phase) => [phase, { fixture: "v1" }])),
        },
      })).rejects.toThrow("forced-cold cache verification incomplete: semgrep=miss, configuration=miss, structural-ast=miss");
    } finally {
      rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  // #1344: a workspace member is resolved from inside the repo, so the registry 404s on its name
  // and SUP-SLOPSQUAT calls it hallucinated — 10 such High rows graded saas-lite F on the free
  // tier. Both declaration styles are covered: the `workspace:` protocol (pnpm/yarn-berry) and a
  // plain range on a name that is itself a workspace member (npm/yarn-classic).
  it("#1344: never asks the registry about a workspace-internal package", async () => {
    const ws = mkdtempSync(join(tmpdir(), "harvey-mechanical-ws-"));
    try {
      writeFileSync(join(ws, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { react: "18.2.0", "@kit/ui": "workspace:*", "@kit/auth": "1.0.0" } }));
      mkdirSync(join(ws, "packages", "auth"), { recursive: true });
      writeFileSync(join(ws, "packages", "auth", "package.json"), JSON.stringify({ name: "@kit/auth", dependencies: { zod: "3.0.0" } }));
      await runMechanicalScan({ dir: ws, ...offline });
      expect(checkSlopsquat).toHaveBeenCalledWith(["react", "zod"]);
      const scope = (await runMechanicalScan({ dir: ws, ...offline })).find((f) => f.id === "SUP-SCOPE-00");
      expect(scope?.evidence).toContain("@kit/ui, @kit/auth");
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  // #1213: `@img/sharp-*` are optionalDependencies of `sharp`, so even a DIRECT `sharp` would not
  // have surfaced its platform binaries — the manifest's optional/peer sections were never merged.
  it("submits optional and peer dependencies to the license check", async () => {
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "fixture", dependencies: { react: "18.2.0" }, optionalDependencies: { fsevents: "2.3.3" }, peerDependencies: { next: "14.2.5" } }),
    );
    await runMechanicalScan({ dir, ...offline });
    const [scope] = checkLicenseCompliance.mock.calls[0] as unknown as [{ candidates: { name: string }[] }];
    const names = scope.candidates.map((c) => c.name);
    expect(names).toEqual(["react", "fsevents", "next"]);
  });
});

// #1232: in a monorepo the root lockfile already resolves every member's packages, so widening the
// DECLARED set is not a coverage change — it is a labelling one, and the label is load-bearing
// twice over. It orders the capped registry-lookup budget (declared-first), and it decides whether
// a copyleft row tells the client "you chose this" or "something you depend on chose this". Before
// this, an app's own 200 dependencies were both.
describe("runMechanicalScan over a workspace monorepo (#1232)", () => {
  let dir: string;
  const member = (rel: string, body: object): void => {
    mkdirSync(join(dir, rel), { recursive: true });
    writeFileSync(join(dir, rel, "package.json"), JSON.stringify(body));
  };

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-monorepo-test-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "monorepo", devDependencies: { typescript: "5.8.0" } }));
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages:\n  - 'apps/*'\n");
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({
        packages: {
          "node_modules/typescript": { version: "5.8.0", license: "Apache-2.0" },
          "node_modules/react": { version: "18.2.0", license: "MIT" },
          "node_modules/tiny-transitive": { version: "1.0.0", license: "MIT" },
        },
      }),
    );
    // Declared by the member, not the root — the case the root-only read mislabelled.
    member("apps/web", { name: "web", dependencies: { react: "^18.2.0" } });
    // Not a workspace member: an unlisted fixture root whose pinned deps are deliberately wrong.
    member("examples/demo", { name: "demo", dependencies: { "flatmap-stream": "0.1.1" } });
    checkLicenseCompliance.mockClear();
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("labels a workspace member's own dependency declared, not transitive", async () => {
    await runMechanicalScan({ dir, skipNetworkChecks: true });
    const [scope] = checkLicenseCompliance.mock.calls[0] as unknown as [{ candidates: { name: string; direct: boolean }[] }];
    expect(scope.candidates.find((c) => c.name === "react")?.direct).toBe(true);
    expect(scope.candidates.find((c) => c.name === "tiny-transitive")?.direct).toBe(false);
  });

  it("flags the member's unpinned range, naming the member's manifest", async () => {
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const unpinned = findings.find((f) => f.id === "SUP-UNPINNED");
    expect(unpinned?.evidence).toContain(`react@^18.2.0 (${join("apps", "web", "package.json")})`);
  });

  // The trap #1232 names: a blind sweep for every package.json would read examples/demo and report
  // its IOC-feed dependency as one the application declared.
  it("does not read an unlisted examples/ manifest as the application's own", async () => {
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(findings.some((f) => f.id === "SUP-IOC-flatmap-stream")).toBe(false);
    expect(findings.find((f) => f.id === "SUP-SCOPE-00")?.evidence).toContain("2 manifests (pnpm-workspace.yaml)");
  });

  it("binds dependency-registry receipts to the sorted contained workspace population", async () => {
    const container = mkdtempSync(join(tmpdir(), "harvey-mechanical-workspace-boundary-"));
    try {
      const root = join(container, "repo");
      const outside = join(container, "outside");
      mkdirSync(join(root, "packages", "zeta"), { recursive: true });
      mkdirSync(join(root, "packages", "alpha"), { recursive: true });
      mkdirSync(outside);
      writeFileSync(join(root, "package.json"), JSON.stringify({
        name: "root",
        workspaces: ["./packages//*", "../outside", "linked"],
        dependencies: { rootdep: "1.0.0" },
      }));
      writeFileSync(join(root, "packages", "zeta", "package.json"), JSON.stringify({ name: "zeta", dependencies: { zetadep: "1.0.0" } }));
      writeFileSync(join(root, "packages", "alpha", "package.json"), JSON.stringify({ name: "alpha", dependencies: { alphadep: "1.0.0" } }));
      writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "escaped", dependencies: { escapeddep: "1.0.0" } }));
      symlinkSync(outside, join(root, "linked"), "dir");

      const context = new MechanicalScanContext(root);
      try {
        const result = await runRegisteredDependencyDetectors({
          context,
          pkg: { dependencies: { rootdep: "1.0.0" } },
          osv: { failure: "offline fixture" },
          skipNetworkChecks: true,
        }, "supply");
        expect(result.records.find((record) => record.detector === "manifest-install-scripts")?.examinedUnitIdentities).toEqual([
          { producer: "manifest-install-scripts", kind: "target-path", identity: "package.json" },
          { producer: "manifest-install-scripts", kind: "target-path", identity: "packages/alpha/package.json" },
          { producer: "manifest-install-scripts", kind: "target-path", identity: "packages/zeta/package.json" },
        ]);
        expect(result.records.find((record) => record.detector === "dependency-pinning")?.examinedUnitIdentities).toEqual([
          ["package.json", "root", "rootdep"],
          ["packages/alpha/package.json", "alpha", "alphadep"],
          ["packages/zeta/package.json", "zeta", "zetadep"],
        ].map(([source, owner, name]) => ({ producer: "dependency-pinning", kind: "declared-dependency",
          identity: JSON.stringify([1, source, "package-json", "unversioned", source, createHash("sha256").update(owner!).digest("hex"), null, "dependencies", name, createHash("sha256").update("1.0.0").digest("hex"), true]) })));
        expect(result.findings.find((finding) => finding.id === "SUP-SCOPE-00")?.evidence).toContain(
          "2 declared workspace glob(s) matched no package.json and were skipped: ../outside, linked",
        );
      } finally {
        context.dispose();
      }
    } finally {
      rmSync(container, { recursive: true, force: true });
    }
  });

  it("gives same-name local packages path-bound identities in every metadata-backed receipt", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-local-identities-"));
    try {
      for (const path of ["packages/first", "packages/second", "packages/consumer"]) mkdirSync(join(root, path), { recursive: true });
      const pkg = { name: "root", private: true, workspaces: ["packages/*"], dependencies: { "@local/shared": "file:packages/first" } };
      writeFileSync(join(root, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(root, "packages/first/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "MIT" }));
      writeFileSync(join(root, "packages/second/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "Apache-2.0" }));
      writeFileSync(join(root, "packages/consumer/package.json"), JSON.stringify({ name: "consumer", dependencies: { "@local/shared": "file:../second" } }));
      const context = new MechanicalScanContext(root);
      try {
        const input = { context, pkg, osv: { failure: "offline fixture" }, skipNetworkChecks: true };
        // GitLab #1509 moved curated-dependency-cves to the early stage, ahead of the OSV pass it
        // represents advisories for; its receipt is read from that stage.
        const early = await runRegisteredDependencyDetectors(input, "early");
        const result = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const records = [...early.records, ...result.records];
        for (const detector of ["curated-dependency-cves", "resolved-install-scripts", "dependency-license", "supply-chain-scope"]) {
          const record = records.find((candidate) => candidate.detector === detector)!;
          const local = record.examinedUnitIdentities.filter((unit) => unit.kind === "resolved-dependency" && unit.identity.startsWith("@local/shared@local:"));
          expect(local.map((unit) => unit.identity).sort(), detector).toEqual([
            "@local/shared@local:packages/first/package.json",
            "@local/shared@local:packages/second/package.json",
          ]);
          expect(new Set(record.examinedUnitIdentities.map((unit) => `${unit.kind}\0${unit.identity}`)).size, detector).toBe(record.examinedUnitIdentities.length);
        }
      } finally { context.dispose(); }
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it.each([
    ["unresolved local paths", { "@local/shared": "file:packages/first" }, { "@local/shared": "file:../second" }],
    ["different npm alias targets", { alias: "npm:react@^18.0.0" }, { alias: "npm:preact@^10.0.0" }],
  ])("keeps %s unique through all strict dependency receipts", async (_label, rootDependencies, memberDependencies) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-unresolved-identities-"));
    try {
      mkdirSync(join(root, "packages/consumer"), { recursive: true });
      const pkg = { name: "root", private: true, workspaces: ["packages/*"], dependencies: rootDependencies };
      writeFileSync(join(root, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(root, "packages/consumer/package.json"), JSON.stringify({ name: "consumer", dependencies: memberDependencies }));
      const context = new MechanicalScanContext(root);
      try {
        const input = { context, pkg, osv: { failure: "offline fixture" }, skipNetworkChecks: true };
        // GitLab #1509 moved curated-dependency-cves to the early stage, ahead of the OSV pass it
        // represents advisories for; its receipt is read from that stage.
        const early = await runRegisteredDependencyDetectors(input, "early");
        const result = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const records = [...early.records, ...result.records];
        for (const detector of ["curated-dependency-cves", "resolved-install-scripts", "dependency-license", "supply-chain-scope"]) {
          const record = records.find((candidate) => candidate.detector === detector)!;
          expect(new Set(record.examinedUnitIdentities.map((unit) => `${unit.kind}\0${unit.identity}`)).size, detector).toBe(record.examinedUnitIdentities.length);
        }
        await expect(executeMechanicalPhase("dependency-advisory", undefined, () => ({
          findings: result.findings,
          producers: result.records,
          scope: { unitsExamined: 2, description: "two unresolved dependency declarations" },
        }))).resolves.toBeDefined();
      } finally { context.dispose(); }
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});

describe("npm lockfile range edges (#1774)", () => {
  it("scores the natural calibration edge and synthetic twins through the shipping registry", async () => {
    const root = join(dirname(fileURLToPath(import.meta.url)), "../../targets/calibration");
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    const context = new MechanicalScanContext(root);
    try {
      const { findings } = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline range calibration fixture" }, skipNetworkChecks: true }, "supply");
      const entries = b2DepsEntries.filter((entry) => entry.location === "package-lock.json (third-party declaration ranges)");
      const matrix = buildCoverageMatrix(findings, entries);
      expect(matrix.rows.length).toBeGreaterThan(0);
      expect(matrix.rows.filter((row) => !row.pass)).toEqual([]);
      const unpinned = findings.find((finding) => finding.id === "SUP-UNPINNED-TREE");
      expect(unpinned?.dependencyRangeEvidence?.edges).toContainEqual(expect.objectContaining({
        ownerPath: "node_modules/@supabase/storage-js", name: "iceberg-js", range: "^0.8.1", section: "dependencies", direct: false,
      }));
    } finally { context.dispose(); }
  });

  it.each([
    ["npm v2", "package-lock.json", JSON.stringify({ lockfileVersion: 2, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^2.0.0" } } } }), "package-lock version 2, read", "1 admitted third-party range edges"],
    ["npm v1", "package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { parent: { version: "1.0.0", requires: { child: "^2.0.0" } } } }), "package-lock version 1, unsupported", "1 present/unread unit(s)"],
    ["pnpm v9", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      child:\n        specifier: ^2.0.0\n        version: 2.0.0\npackages:\n  child@2.0.0:\n", "pnpm version 9.0, partial", "1 admitted third-party range edges"],
    ["Yarn classic", "yarn.lock", 'child@^2.0.0:\n  version "2.0.0"\n', "yarn version classic v1, present-but-unread", "1 selector range(s)"],
    ["Yarn Berry", "yarn.lock", '__metadata:\n  version: 8\n\n"child@npm:^2.0.0":\n  version: 2.0.0\n', "yarn version Berry 8, present-but-unread", "1 selector range(s)"],
    ["shrinkwrap", "npm-shrinkwrap.json", JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^2.0.0" } } } }), "npm-shrinkwrap version 3, present-but-unread", "1 present/unread unit(s)"],
    ["unknown version", "package-lock.json", JSON.stringify({ lockfileVersion: 99, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^2.0.0" } } } }), "package-lock version 99, unsupported", "1 unsupported source schema(s)"],
    ["malformed", "package-lock.json", "{", "package-lock version unknown, unreadable", "1 present/unread unit(s)"],
  ])("propagates %s parser scope through the real registry disclosure", async (_label, filename, text, version, population) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-range-format-"));
    const pkg = { dependencies: { direct: "1.0.0" } };
    let context: InstanceType<typeof MechanicalScanContext> | undefined;
    try {
      writeFileSync(join(root, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(root, filename), text);
      context = new MechanicalScanContext(root);
      const result = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline format fixture" }, skipNetworkChecks: true }, "supply");
      const scope = result.findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
      expect(scope.evidence).toContain(version);
      expect(scope.evidence).toContain(population);
      expect(scope.evidence).not.toContain("tree cannot answer");
    } finally { context?.dispose(); rmSync(root, { recursive: true, force: true }); }
  });

  it("reaches both real registry consumers, preserves every owner receipt, and clears exact/registry and peer-only twins", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-lock-ranges-"));
    const pkg = { name: "root", workspaces: ["packages/*"], dependencies: { direct: "1.0.0" } };
    const lock = { lockfileVersion: 3, packages: {
      "": { version: "1.0.0", dependencies: { direct: "*" } },
      "node_modules/parent": { version: "1.0.0", dependencies: { loose: "^2.0.0", remote: "git+https://fixture-user:fixture-password@example.invalid/repo.git?token=fixture-token#0123456", malformed: 4 }, optionalDependencies: { fixed: "2.0.0" } },
      "node_modules/other": { version: "1.0.0", dependencies: { loose: "^2.0.0", fixed: "2.0.0" }, peerDependencies: { compatibility: "*" } },
      "node_modules/parent/node_modules/other": { version: "2.0.0", dependencies: { loose: "^2.0.0" } },
      "node_modules/member": { link: true, resolved: "packages/member" },
      "packages/member": { version: "1.0.0", dependencies: { memberdep: "*" } },
    } };
    const scan = async () => {
      writeFileSync(join(root, "package-lock.json"), JSON.stringify(lock));
      const context = new MechanicalScanContext(root);
      try { return await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline range fixture" }, skipNetworkChecks: true }, "supply"); }
      finally { context.dispose(); }
    };
    try {
      writeFileSync(join(root, "package.json"), JSON.stringify(pkg));
      mkdirSync(join(root, "packages/member"), { recursive: true });
      writeFileSync(join(root, "packages/member/package.json"), JSON.stringify({ name: "member", dependencies: { memberdep: "2.0.0" } }));
      const result = await scan();
      for (const detector of ["dependency-pinning", "non-registry-dependency"]) {
        const receipt = result.records.find((record) => record.detector === detector)!;
        expect(receipt.unitsExamined).toBe(8);
        expect(new Set(receipt.examinedUnitIdentities.map((unit) => unit.identity)).size).toBe(8);
        const identities = receipt.examinedUnitIdentities.map((unit) => JSON.parse(unit.identity) as unknown[]);
        expect(identities.filter((identity) => identity[10] === true)).toHaveLength(2);
        expect(identities.filter((identity) => identity[1] === "package-lock.json")).toHaveLength(6);
        expect(identities.some((identity) => identity[4] === "node_modules/parent/node_modules/other")).toBe(true);
      }
      const unpinned = result.findings.find((finding) => finding.id === "SUP-UNPINNED-TREE")!;
      const nonRegistry = result.findings.find((finding) => finding.id === "SUP-NON-REGISTRY-TREE")!;
      expect(unpinned?.dependencyRangeEvidence).toMatchObject({ examined: 6, matched: 3, distinctSpecifications: 1 });
      expect(unpinned.evidence).toContain("3 declarations across 3 owners");
      expect(unpinned.location).toContain("package-lock.json");
      expect(nonRegistry?.dependencyRangeEvidence).toMatchObject({ examined: 6, matched: 1 });
      expect(nonRegistry.dependencyRangeEvidence?.edges[0]).toMatchObject({ ownerPath: "node_modules/parent", section: "dependencies", direct: false, redacted: true });
      const serialized = JSON.stringify(result);
      for (const secret of ["fixture-user", "fixture-password", "fixture-token"]) expect(serialized).not.toContain(secret);
      const disclosure = result.findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
      expect(disclosure.evidence).toContain("6 admitted third-party range edges");
      expect(disclosure.evidence).toContain("1 present/unread unit(s)");
      expect(disclosure.evidence).toContain("peer 1");

      lock.packages["node_modules/parent"].dependencies.loose = "2.0.0";
      lock.packages["node_modules/parent"].dependencies.remote = "1.0.0";
      lock.packages["node_modules/other"].dependencies.loose = "2.0.0";
      lock.packages["node_modules/parent/node_modules/other"].dependencies.loose = "2.0.0";
      const benign = await scan();
      expect(benign.findings.filter((finding) => /^SUP-(?:UNPINNED|NON-REGISTRY)(?:-TREE)?$/.test(finding.id))).toEqual([]);
      expect(benign.findings.find((finding) => finding.id === "SUP-SCOPE-00")?.evidence).toContain("peer 1");
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});

// #757 (part of #756): on a Prisma/Postgres app the Supabase-specific migration/RLS detectors have
// no DB-level surface, so they must record N/A-by-architecture (the M1-ARCH-PRISMA disclosure) and
// never fire — while a real Supabase app's RLS detectors must still fire unchanged. secrets/semgrep
// are mocked above; the Supabase-static SQL parsers run for real (pure filesystem), which is what
// these assertions exercise.
describe("runMechanicalScan Prisma/Supabase architecture gating (#757)", () => {
  const PRISMA_FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "prisma-app");
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
  const tmp = (): string => {
    const d = mkdtempSync(join(tmpdir(), "harvey-orm-gate-"));
    dirs.push(d);
    return d;
  };
  const writeSupabaseTarget = (): string => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "supa", dependencies: { "@supabase/supabase-js": "^2.45.0" } }));
    mkdirSync(join(d, "supabase", "migrations"), { recursive: true });
    // A public table that never gets ENABLE RLS — checkMigrationRlsStatic fires SB-RLS-STATIC-*.
    writeFileSync(join(d, "supabase", "migrations", "0001_schema.sql"), "create table public.audit_logs (id uuid primary key);");
    return d;
  };

  it("records N/A-by-architecture and fires no Supabase (SB-*) detector on a Prisma app", async () => {
    const d = tmp();
    cpSync(PRISMA_FIXTURE, d, { recursive: true });
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    expect(findings.some((f) => f.id === "M1-ARCH-PRISMA")).toBe(true);
    expect(findings.some((f) => f.id.startsWith("SB-"))).toBe(false);
  });

  // GitLab#3276: the data layer is read from the root, so a Prisma root switches the database checks off for a Supabase
  // project deeper in the tree. The report has to say so, and never that there is no such project.
  it.each([
    ["prisma", { prisma: "6.0.0" }, "Prisma"],
    ["drizzle", { "drizzle-orm": "0.30.0" }, "Drizzle"],
    ["bare-driver", { pg: "8.12.0" }, "raw SQL"],
  ])("tells the rendered report what was not read for a nested Supabase project under a %s root", async (name, dependencies, label) => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ private: true, dependencies }));
    mkdirSync(join(d, "apps", "web", "supabase", "migrations"), { recursive: true });
    writeFileSync(join(d, "apps", "web", "supabase", "migrations", "0001_schema.sql"), "create table public.audit_logs (id uuid primary key);");
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    const html = buildHtml(assembleEngagementDocument([], { connected: false, llm: false, dynamic: false }, findings, META));
    expect(html).not.toContain("no Supabase project");
    expect(html).toContain(`The data layer is read from the audited root, which reads as ${label}.`);
    // 251-R1-2: the root layer's own tenant-scope limit stays beside the Supabase one.
    expect(html).toContain("were not assessed from its committed files.");
    if (name !== "prisma") {
      expect(html).toContain(name === "drizzle" ? "Mechanical tenant-scope coverage for this target is PARTIAL, not clean" : "Mechanical tenant-scope coverage for this target is INCOMPLETE, not clean");
      // The report prints no fix for a not-assessed row, so this one is read from the finding.
      expect(findings.find((finding) => finding.id.startsWith("M1-ARCH-"))?.fix).toContain("every read and write must filter on the tenant/owner column");
      expect(html).toContain(name === "drizzle" ? "Drizzle data layer: tenant-scope partially assessed; Supabase" : `Tenant-scope checks not assessed — ${label} data layer; Supabase database checks not run`);
    }
    expect(html).toContain("A Supabase project may also sit in this tree: apps/web/supabase is a folder named supabase.");
    expect(html).toContain("did not run on this target, so its migrations, schema files and config.toml were not judged by those checks.");
    expect(html).toContain("Read: its JavaScript and TypeScript files included in this scan go to the same source-code checks as the rest of the tree.");
  });

  // 251-R1-1: the scan reads a copy that leaves these out, and the row must still name them.
  const prismaRoot = (): string => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ private: true, dependencies: { prisma: "6.0.0" } }));
    mkdirSync(join(d, "apps", "web"), { recursive: true });
    return d;
  };
  const report = async (d: string): Promise<string> => buildHtml(assembleEngagementDocument([], { connected: false, llm: false, dynamic: false }, await runMechanicalScan({ dir: d, skipNetworkChecks: true }), META));
  const expectNotOpened = (html: string, sign: string): void => {
    expect(html).toContain(`Not followed or not understood by this search: ${sign}. Do not assume any check covered what that sentence lists.`);
    expect(html).not.toContain("No supabase folder or package declaration was found");
    expect(html).not.toContain("Read: its JavaScript and TypeScript files");
  };

  it("names a supabase link that leaves the audited tree as not opened", async () => {
    const d = prismaRoot();
    symlinkSync(tmp(), join(d, "apps", "web", "supabase"), "dir");
    expectNotOpened(await report(d), "apps/web/supabase is a link, which was not followed");
  });

  it("names a gitignored supabase folder in a git checkout as not opened", async () => {
    const d = prismaRoot();
    execFileSync("git", ["init", "-q", d]);
    writeFileSync(join(d, ".gitignore"), "apps/web/supabase/\n");
    mkdirSync(join(d, "apps", "web", "supabase"));
    writeFileSync(join(d, "apps", "web", "supabase", "config.toml"), "");
    execFileSync("git", ["-C", d, "add", "-A"]);
    expectNotOpened(await report(d), "apps/web/supabase is a folder named supabase");
  });

  // Root reads a mode-000 file, so this row says nothing where the suite runs as root.
  it.skipIf(process.getuid?.() === 0)("names an unreadable workspace manifest as not opened", async () => {
    const d = prismaRoot();
    const manifest = join(d, "apps", "web", "package.json");
    writeFileSync(manifest, "{}");
    chmodSync(manifest, 0o000);
    expectNotOpened(await report(d), "apps/web/package.json could not be read, so what it declares is not known");
  });

  it("still fires the Supabase RLS detectors on a Supabase app (no regression, no N/A record)", async () => {
    const findings = await runMechanicalScan({ dir: writeSupabaseTarget(), skipNetworkChecks: true });
    expect(findings.some((f) => f.id === "SB-RLS-STATIC-audit_logs")).toBe(true);
    expect(findings.some((f) => f.id === "M1-ARCH-PRISMA")).toBe(false);
    // GitLab #1866: a non-Semgrep finding carries the excerpt the scan read, not only Semgrep's.
    expect(findings.find((f) => f.id === "SB-RLS-STATIC-audit_logs")?.sourceSnippet).toEqual({
      startLine: 1, highlight: 1, lines: ["create table public.audit_logs (id uuid primary key);"],
    });
  });

  // #869/#901: a Drizzle target has no RLS surface. #901 ships a builder-chain tenant-scope detector,
  // so the note now records PARTIAL coverage (builder chain assessed; relational-query API / raw SQL
  // not) instead of "wholly unassessed" — still fail-loud, no longer "assessed and clean".
  it("discloses a Drizzle data layer with partial-coverage wording (builder chain now assessed)", async () => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "drizzle-app", dependencies: { "drizzle-orm": "^0.30.0", pg: "^8.12.0" } }));
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    const note = findings.find((f) => f.id === "M1-ARCH-DRIZZLE");
    expect(note).toBeDefined();
    expect(note).toMatchObject({ severity: "Info", confidence: "N/A", category: "Multi-tenant isolation" });
    expect(note?.evidence).toContain("Drizzle");
    expect(note?.evidence).toContain("drizzle-tenant-scope");
    expect(note?.impact).toContain("PARTIAL");
    expect(note?.impact).toContain("relational-query API");
    expect(findings.some((f) => f.id === "M1-ARCH-PRISMA")).toBe(false);
  });

  // #901: the detector itself — a Drizzle builder-chain read filtered by primary key alone gets a
  // REAL tenant-scope finding, not just the not-assessed row.
  it("flags a Drizzle query filtered by id alone and clears one scoped to the tenant column", async () => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "drizzle-app", dependencies: { "drizzle-orm": "^0.30.0", pg: "^8.12.0" } }));
    writeFileSync(
      join(d, "unsafe.ts"),
      `import { eq } from "drizzle-orm";\nimport { db } from "./db";\nimport { tasks } from "./schema";\nexport const get = (id: string) => db.select().from(tasks).where(eq(tasks.id, id));\n`,
    );
    writeFileSync(
      join(d, "safe.ts"),
      `import { and, eq } from "drizzle-orm";\nimport { db } from "./db";\nimport { tasks } from "./schema";\nexport const get = (id: string, org: string) => db.select().from(tasks).where(and(eq(tasks.id, id), eq(tasks.organizationId, org)));\n`,
    );
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    const scope = findings.filter((f) => f.taxonomy.includes("Drizzle query filtered by primary key"));
    expect(scope).toHaveLength(1);
    expect(scope[0]?.location).toContain("unsafe.ts");
    expect(scope[0]?.precisionTier).toBe("review");
  });

  it("discloses a raw-SQL data layer and says which app-layer detectors did cover it", async () => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "pg-app", dependencies: { pg: "^8.12.0" } }));
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    const note = findings.find((f) => f.id === "M1-ARCH-RAW-SQL");
    expect(note?.evidence).toContain("pg-idor");
  });

  it("emits no architecture note for a target with no recognised data layer at all", async () => {
    const d = tmp();
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "lib", dependencies: { lodash: "^4.17.21" } }));
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    expect(findings.some((f) => f.id.startsWith("M1-ARCH-"))).toBe(false);
  });

  it("keeps the Supabase RLS detectors active when BOTH Prisma and Supabase signatures are present", async () => {
    const d = writeSupabaseTarget();
    // Add Prisma signatures on top of the Supabase surface — Supabase must win so the real RLS
    // surface is never suppressed.
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: "hybrid", dependencies: { "@supabase/supabase-js": "^2.45.0", "@prisma/client": "^5.18.0" } }));
    mkdirSync(join(d, "prisma"), { recursive: true });
    writeFileSync(join(d, "prisma", "schema.prisma"), "model Note { id String @id }\n");
    const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
    expect(findings.some((f) => f.id === "SB-RLS-STATIC-audit_logs")).toBe(true);
    expect(findings.some((f) => f.id === "M1-ARCH-PRISMA")).toBe(false);
  });
});

// #950: a missing semgrep binary previously threw an uncaught ENOENT out of runMechanicalScan
// (propagating to quick-scan's main().catch() and hard-exiting the CLI), instead of degrading
// like osv-scanner already does (#512). This proves runMechanicalScan's own wiring — it must
// read runSemgrep's `failure` and substitute the SEM-00 disclosure instead of feeding a failed
// result into parseSemgrepFindings — using the REAL parseSemgrepFindings/semgrepUnavailableFinding
// (only runSemgrep itself is faked, see the mock above).
// GitLab #1705: an app whose only page is `app/admin/page.mdx` still has an app root, so its
// middleware must be named. The registry's mw-sole-authz invoke hands the pass the context's path
// inventory; its applicable files are JS/TS sources only, so without the inventory the `.mdx` page
// never reaches the pass and the middleware is dropped with no disclosure (a silent zero).
describe("runMechanicalScan names a middleware whose app is evidenced only by an .mdx page (#1705)", () => {
  it("emits M1-MWSOLE-01 naming middleware.ts through the registry seam", async () => {
    const d = mkdtempSync(join(tmpdir(), "harvey-mw-mdx-"));
    try {
      writeFileSync(join(d, "package.json"), JSON.stringify({ name: "mdx-app", dependencies: { next: "^15.5.0" } }));
      mkdirSync(join(d, "app", "admin"), { recursive: true });
      writeFileSync(join(d, "app", "admin", "page.mdx"), "# Admin\n");
      writeFileSync(join(d, "middleware.ts"), 'import { NextResponse } from "next/server";\nexport function middleware(req) { return NextResponse.next(); }\n');
      const findings = await runMechanicalScan({ dir: d, skipNetworkChecks: true });
      expect(findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("middleware.ts (not confirmed to block a caller with no session");
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });
});

describe("runMechanicalScan degrades when semgrep is unavailable (#950)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-semgrep-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    runSemgrep.mockReturnValueOnce({ result: {}, failure: "semgrep not found on PATH" });
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("does not throw, and substitutes the SEM-00 disclosure for the failed pass", async () => {
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const disclosure = scan.findings.find((f) => f.id === "SEM-00");
    expect(disclosure).toBeDefined();
    expect(disclosure?.severity).toBe("Info");
    expect(disclosure?.evidence).toContain("semgrep not found on PATH");
    expect(scan.semgrepExecution).toBeUndefined();
  });
});

describe("runMechanicalScan retains actual Semgrep outcome receipts", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-semgrep-outcome-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    writeFileSync(join(dir, "src", "control.ts"), "export const control = true;\n");
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("keeps a completed partial applicability outcome on the corpus execution path", async () => {
    const executionPlan = partialSemgrepExecutionFixture();
    runSemgrep.mockReturnValueOnce({
      result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } },
      executionPlan,
    });

    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });

    expect(scan.semgrepOutcome).toEqual(executionPlan);
    expect(scan.semgrepExecution).toBeUndefined();
    expect(scan.semgrepOutcome?.families).toMatchObject([{ status: "not-assessed", reusable: false }]);
  });
});

// #1077: a file semgrep errored on (or chose to skip) still counts as "scanned" for SEM-SCOPE-00's
// purposes, so that disclosure alone can't catch it — this proves runMechanicalScan actually reads
// `semgrep.result.errors`/`paths.skipped` and emits SEM-ERR-00, rather than the whole-tree path
// discarding them the way the fix-pipeline single-file re-run never did.
describe("runMechanicalScan surfaces semgrep parse errors and skipped files (#1077)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-semgrep-err-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    runSemgrep.mockReturnValueOnce({
      result: {
        errors: [{ type: "Syntax error", message: "Syntax error at line 1", path: join(dir, "broken.tsx") }],
        paths: { scanned: [join(dir, "broken.tsx")], skipped: [{ path: join(dir, "vendor", "huge.js"), reason: "too_big" }] },
        time: { rules: [], fixpoint_timeouts: [] },
      },
    });
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("emits SEM-ERR-00 naming the errored and skipped files, never reading them as clean", async () => {
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const disclosure = findings.find((f) => f.id === "SEM-ERR-00");
    expect(disclosure).toBeDefined();
    expect(disclosure?.evidence).toContain("broken.tsx");
    expect(disclosure?.evidence).toContain("huge.js");
  });
});

// GitLab #3499: M11 names its unread workflow files from the scan's structured records, so they must arrive as paths of the
// target and not of the scan copy. The mocked engine has no family receipt, which alone adds SEM-00; that row is another case.
it("hands M11 an errored workflow file as a path of the target, from the scan's own diagnostics", async () => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-m11-gap-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
    writeFileSync(join(dir, ".github", "workflows", "release.yml"), "on: push\njobs: {}\n");
    runSemgrep.mockImplementationOnce(((scanDir: string) => ({
      result: {
        errors: ["app/broken.tsx", ".github/workflows/release.yml"].map((path) => ({ type: "Syntax error", message: "m", path: join(scanDir, path) })),
        paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] },
      },
    })) as never);
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const receipt = pipelineWorkflowPopulation({ ...scan, findings: scan.findings.filter((f) => f.id !== "SEM-00") });
    expect(receipt?.workflowFiles.files).toBe(1);
    expect(receipt?.semgrepGap).toContain("1 path(s) that are or hold workflow files, so its workflow rules did not fully read them: .github/workflows/release.yml.");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// #1954: fixpoint timeout telemetry is intentionally excluded from SEM-ERR-00 because its raw
// rows are volatile. The stable replacement still has to cross the real registered-producer seam:
// execution receipt -> findingsFor companion -> phase result -> assembled client findings and the
// producer's conservation count. A unit test of semgrepTaintNotAssessedFindings alone would not
// prove that the disclosure ships.
describe("runMechanicalScan delivers stable Semgrep taint NotAssessed findings (#1954)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-semgrep-taint-na-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    const scanned = join(dir, "src", "route.ts");
    mkdirSync(dirname(scanned), { recursive: true });
    writeFileSync(scanned, "export const route = () => 'ok';\n");
    const raw = {
      results: [], errors: [], paths: { scanned: [scanned], skipped: [] },
      time: {
        rules: ["harvey-auth-taint"],
        fixpoint_timeouts: [{
          error_type: "Fixpoint timeout",
          severity: "warn",
          message: "volatile experimental timeout row",
          location: { path: scanned, start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
        }],
      },
    };
    const configSha256 = "1".repeat(64);
    const populationBody = { policy: "owned-rule-language-extension-candidates-v1" as const, configSha256, ownedRuleIds: ["harvey-auth-taint"], rules: [{ ruleId: "harvey-auth-taint", languages: ["typescript"] }], candidatePaths: ["src/route.ts"], unresolvedLanguages: [], resolution: "resolved" as const };
    const applicabilityPopulation = { ...populationBody, sha256: receiptSha(populationBody) };
    const attempt = buildSemgrepCommandSemanticReceipt(
      raw, dir, ["semgrep"], 1, ["harvey-auth-taint"], undefined, "raw", ["harvey-auth-taint"], undefined, undefined, applicabilityPopulation,
    );
    const family = {
      ordinal: 0,
      id: "local-auth",
      familyId: "local-auth",
      sourceKind: "local-config" as const,
      sourceId: "auth.yml",
      sourceConfigSha256: configSha256,
      configSha256,
      ruleIds: ["harvey-auth-taint"],
      ownedRuleIds: ["harvey-auth-taint"],
      ownedTaintRuleIds: ["harvey-auth-taint"],
      loadedRuleIds: ["harvey-auth-taint"],
      loadedTaintRuleIds: ["harvey-auth-taint"],
      taintCoverage: "not-assessed" as const,
      excludedRuleIds: [],
      applicabilityPopulation,
      argv: ["semgrep"],
      topology: "single-command-v1" as const,
      mergeAlgorithm: "single-command-v1" as const,
      partitions: [],
      verification: "single" as const,
      status: "succeeded" as const,
      attempts: [attempt],
    };
    const ownership = [{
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
    }];
    runSemgrep.mockReturnValueOnce({
      result: {
        results: [], errors: [], paths: { scanned: [scanned], skipped: [] },
        time: { rules: ["harvey-auth-taint"] },
      },
      executionPlan: {
        schema: 10,
        timeoutPolicy: "fixpoint-family-not-assessed-v1",
        status: "succeeded",
        strategy: "globally-owned-partitioned-families",
        ownershipSha256: receiptSha(ownership),
        families: [family],
      },
    });
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("ships one collision-free family row through assembly and producer conservation", async () => {
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const disclosure = scan.findings.find((finding) => finding.id === "SEM-TAINT-NA-local-auth");
    expect(disclosure).toBeDefined();
    expect(disclosure?.taxonomy).toBe("Next.js/web footgun — coverage not assessed");
    expect(disclosure?.evidence).toContain("One or more taint rules in this family did not complete");
    expect(disclosure?.evidence).toContain("harvey-auth-taint");
    expect(disclosure?.evidence).toContain("exact scope SHA-256");
    const semgrepProducer = scan.detectors.find((record) => record.detector === "semgrep-and-companion-config");
    expect(semgrepProducer).toBeDefined();
    expect(semgrepProducer?.findings).toBe(scan.phases.find((phase) => phase.phase === "semgrep")?.findings.length);
    expect(scan.findings.filter((finding) => finding.id.startsWith("SEM-TAINT-NA-"))).toEqual([disclosure]);
  });
});

// GitLab #1663: the refusal git reports while the scan scope is resolved must reach the secrets
// phase, whose SEC-TH-GH-00 row is the only place the working-tree fallback is delivered. A hand
// copy of the hand-off in another test would stay green if the pass-through itself were deleted.
describe("runMechanicalScan hands a git refusal from the scan scope to the secrets phase (#1663)", () => {
  const secretsOptions = (): Record<string, unknown> => (scanSecrets.mock.calls.at(-1) as unknown[])[3] as Record<string, unknown>;
  let dir: string;
  const hook = process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-refusal-"));
    execFileSync("git", ["init", "-q", dir]);
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture", dependencies: { react: "18.2.0" } }));
    scanSecrets.mockClear();
  });

  afterEach(() => {
    if (hook === undefined) delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
    else process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = hook;
    rmSync(dir, { recursive: true, force: true });
  });

  it("passes scopeGitRefusal to scanSecrets when git refuses to read the repository", async () => {
    process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = "1";
    await runMechanicalScanDetailed({ dir, skipNetworkChecks: true, ...offline });
    expect(secretsOptions().scopeGitRefusal).toMatch(/^fatal: detected dubious ownership in repository at '\(repo-wide\)'$/);
  });

  it("passes none when git reads the repository normally", async () => {
    delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
    await runMechanicalScanDetailed({ dir, skipNetworkChecks: true, ...offline });
    expect(secretsOptions()).not.toHaveProperty("scopeGitRefusal");
  });
});

// GitLab #2483: the cross-file path-builder re-check narrows the open redirects the directory scan reported. When it is
// refused or fails, those findings stay reported, and the client must be told the re-check did not run.
describe("runMechanicalScan discloses a cross-file open-redirect re-check that did not run (#2483)", () => {
  const OPEN_REDIRECT = "src.scan.rules.semgrep.harvey-open-redirect";
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mechanical-builder-recheck-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
    writeFileSync(join(dir, "paths.ts"), "export const path = { to: { a: (id: string) => `/x/${id}` } };\n");
    writeFileSync(join(dir, "use.ts"), 'import { path } from "./paths";\nexport const go = (v: string) => path.to.a(v);\n');
    runSemgrep.mockReturnValueOnce({
      result: {
        results: [{ check_id: OPEN_REDIRECT, path: "use.ts", start: { line: 2, col: 9 }, end: { line: 2, col: 30 } }],
        errors: [], paths: { scanned: ["use.ts", "paths.ts"], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] },
      },
    });
  });
  afterEach(() => {
    semgrepChild.answer = undefined;
    rmSync(dir, { recursive: true, force: true });
  });

  it("emits SEM-SCOPE-02 with the refusal's reason when the scan copy is shaped as a bare git repository", async () => {
    writeFileSync(join(dir, "HEAD"), "ref: refs/heads/main\n");
    mkdirSync(join(dir, "objects"));
    mkdirSync(join(dir, "refs"));
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline });
    const row = findings.find((f) => f.id === "SEM-SCOPE-02");
    expect(row).toBeDefined();
    expect(row?.evidence).toContain("use.ts");
    expect(row?.evidence).toContain("inside a git repository");
    expect(row?.confidence).toBe("N/A");
  });

  it("emits SEM-SCOPE-02 with the exit code when the re-check's Semgrep run fails, and none when it runs and clears the finding", async () => {
    semgrepChild.answer = () => { throw Object.assign(new Error("semgrep failed"), { status: 2 }); };
    const failed = (await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline })).find((f) => f.id === "SEM-SCOPE-02");
    expect(failed?.evidence).toContain("use.ts");
    expect(failed?.evidence).toContain("exited with code 2");
    runSemgrep.mockReturnValueOnce({
      result: {
        results: [{ check_id: OPEN_REDIRECT, path: "use.ts", start: { line: 2, col: 9 }, end: { line: 2, col: 30 } }],
        errors: [], paths: { scanned: ["use.ts", "paths.ts"], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] },
      },
    });
    semgrepChild.answer = () => JSON.stringify({ results: [], errors: [], paths: { scanned: [] } });
    expect((await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline })).some((f) => f.id === "SEM-SCOPE-02")).toBe(false);
  });

  it("names a Vite .mts config in SEM-SCOPE-00 when the explicit pass was refused, and not when it read it", async () => {
    writeFileSync(join(dir, "vite.config.mts"), "export default { envPrefix: '' };\n");
    // The explicit pass reads the config: Semgrep lists it as scanned and reports nothing.
    semgrepChild.answer = (args) => JSON.stringify({ results: [], errors: [], paths: { scanned: args.filter((arg) => arg.endsWith("vite.config.mts")) } });
    // beforeEach queued one directory-scan answer; the second run needs its own.
    const scoped = async (): Promise<string> => {
      return (await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline })).find((f) => f.id === "SEM-SCOPE-00")?.evidence ?? "";
    };
    expect(await scoped()).not.toContain("vite.config.mts");
    runSemgrep.mockReturnValueOnce({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } });
    writeFileSync(join(dir, "HEAD"), "ref: refs/heads/main\n");
    mkdirSync(join(dir, "objects"));
    mkdirSync(join(dir, "refs"));
    expect(await scoped()).toContain("vite.config.mts");
  });

  // 452-S1-1: Semgrep's own error line reaches the client row, so it names no path and quotes no credential.
  describe("a Semgrep failure's own text does not reach the client deliverable raw", () => {
    const TOKEN = "sk_live_4eC39HqLyjWDarjtT1zdp7dcAbCd";
    const delivered = async (findings: { id: string; evidence: string }[], ids: string[]): Promise<{ json: string; html: string }> => {
      const { assembleEngagementDocument } = await import("../audit-report.js");
      const { buildHtml } = await import("../../report-template/render.mjs");
      const rows = findings.filter((f) => ids.includes(f.id));
      expect(rows.map((f) => f.id).sort()).toEqual(ids.slice().sort());
      const doc = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, rows as never, {
        client: "Acme", subtitle: "Full audit", date: "2026-12-04", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 6,
        tenantIsolation: "Not verified", authModel: "none", headline: "audit", scope: "the app", methodology: "M1", outOfScope: "none",
      });
      return { json: JSON.stringify(doc.findings), html: buildHtml(doc) };
    };

    it("shortens the scan copy's and the generated config's absolute paths and redacts a credential in SEM-SCOPE-02", async () => {
      const paths: string[] = [];
      semgrepChild.answer = (args) => {
        const copy = args.find((arg) => isAbsolute(arg) && arg.endsWith("use.ts"));
        const config = args[args.indexOf("--config") + 1];
        if (copy === undefined || config === undefined || !isAbsolute(config)) return JSON.stringify({ results: [], errors: [], paths: { scanned: [] } });
        paths.push(copy, config);
        const messages = [`Invalid scanning root: ${copy}`, `Invalid YAML file ${config}:`, `bad value api_key=${TOKEN}`];
        throw Object.assign(new Error("semgrep failed"), { status: 2, stdout: JSON.stringify({ errors: messages.map((message) => ({ message })) }) });
      };
      const findings = await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline });
      const row = findings.find((f) => f.id === "SEM-SCOPE-02")!;
      const { json, html } = await delivered(findings, ["SEM-SCOPE-02"]);
      expect(paths.length).toBeGreaterThanOrEqual(2);
      expect(row.evidence).toContain("exited with code 2");
      for (const text of [row.evidence, json, html]) {
        for (const path of paths) expect(text).not.toContain(path);
        expect(text).not.toContain(tmpdir());
        expect(text).not.toContain(TOKEN);
      }
      expect(row.evidence).toContain("api_key=[REDACTED]");
      expect(row.evidence).toContain("<tmp>/harvey-");
    });

    it("does the same for the SEM-00 row a failed directory scan produces", async () => {
      runSemgrep.mockReset();
      const copy = join(tmpdir(), "harvey-scan-scope-AbC123", "src", "missing.ts");
      const config = join(tmpdir(), "harvey-cross-file-builder-AbC123", "bad.yml");
      runSemgrep.mockReturnValueOnce({ result: {}, failure: `semgrep run did not complete (exited with code 2): Invalid scanning root: ${copy}; Invalid YAML file ${config}:; bad value api_key=${TOKEN}` });
      const findings = await runMechanicalScan({ dir, skipNetworkChecks: true, ...offline });
      const row = findings.find((f) => f.id === "SEM-00")!;
      const { json, html } = await delivered(findings, ["SEM-00"]);
      for (const text of [row.evidence, json, html]) {
        expect(text).not.toContain(copy);
        expect(text).not.toContain(config);
        expect(text).not.toContain(tmpdir());
        expect(text).not.toContain(TOKEN);
      }
      expect(row.evidence).toContain("api_key=[REDACTED]");
      expect(row.evidence).toContain("exited with code 2");
    });
  });
});
