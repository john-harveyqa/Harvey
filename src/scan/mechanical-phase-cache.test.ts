import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import {
  CACHEABLE_MECHANICAL_PHASES,
  assertMechanicalCacheVerification,
  createMechanicalProducerRecord,
  executeMechanicalPhase,
  inspectMechanicalPhaseSeeds,
  MECHANICAL_PHASES,
  mechanicalExaminedUnitDigest,
  mechanicalPhasePayloadDigest,
  resolveGitTree,
  targetPathExaminedUnits,
  type MechanicalPhase,
  type MechanicalPhaseCacheOptions,
  type MechanicalPhaseRecord,
  type MechanicalPhaseValue,
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerNotAssessed,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import { semgrepDiagnosticEvidence } from "./semgrep-family-cache.js";

const semanticExecution = () => {
  const argv = ["--x-parmap", "-j", "9"];
  const stable = (value: unknown): string => Array.isArray(value) ? `[${value.map(stable).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}` : JSON.stringify(value);
  const populationBody = { policy: "owned-rule-language-extension-candidates-v1" as const, configSha256: "b".repeat(64), ownedRuleIds: ["fixture-rule"], rules: [{ ruleId: "fixture-rule", languages: ["typescript"] }], candidatePaths: ["a.ts"], unresolvedLanguages: [], resolution: "resolved" as const };
  const applicabilityPopulation = { ...populationBody, sha256: createHash("sha256").update(stable(populationBody)).digest("hex") };
  const semantic = { argv, loadedRuleIds: ["fixture-rule"], resultCount: 0, resultsSha256: "a".repeat(64), scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, applicability: { status: "examined" as const, evidence: "loaded-rules-and-scanned-paths" as const, population: applicabilityPopulation }, diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: ["fixture-rule"], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only" as const } };
  const family = { ordinal: 0, id: "fixture", familyId: "fixture", sourceKind: "local-config" as const, sourceId: "fixture.yml", sourceConfigSha256: "b".repeat(64), configSha256: "b".repeat(64), ruleIds: ["fixture-rule"], ownedRuleIds: ["fixture-rule"], ownedTaintRuleIds: [], loadedRuleIds: ["fixture-rule"], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, excludedRuleIds: [], applicabilityPopulation, argv, topology: "single-command-v1" as const, mergeAlgorithm: "single-command-v1" as const, partitions: [], verification: "single" as const, status: "succeeded" as const, attempts: [{ status: "succeeded" as const, attempt: 1, ...semantic, semanticSha256: createHash("sha256").update(stable(semantic)).digest("hex") }] };
  const ownership = [{ ordinal: 0, id: "fixture", sourceKind: "local-config", sourceId: "fixture.yml", sourceConfigSha256: "b".repeat(64), configSha256: "b".repeat(64), ownedRuleIds: ["fixture-rule"], ownedTaintRuleIds: [], excludedRuleIds: [], semanticObjectSha256: undefined, selector: undefined, routingManifest: undefined, topology: "single-command-v1", mergeAlgorithm: "single-command-v1", partitions: [], verification: "single", applicabilityPopulation }];
  return { schema: 10 as const, timeoutPolicy: "fixpoint-family-not-assessed-v1" as const, status: "succeeded" as const, strategy: "globally-owned-partitioned-families" as const, ownershipSha256: createHash("sha256").update(stable(ownership)).digest("hex"), families: [family] };
};

const partialSemanticExecution = () => {
  const successful = semanticExecution();
  const family = successful.families[0]!;
  const applicability = {
    status: "not-assessed" as const,
    evidence: "engine-empty-with-candidates" as const,
    population: family.applicabilityPopulation,
    reason: "Semgrep returned an empty examined-path envelope despite independently enumerated target candidates.",
    provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"],
    falsifier: "Rerun with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population.",
  };
  const stable = (value: unknown): string => Array.isArray(value) ? `[${value.map(stable).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}` : JSON.stringify(value);
  const semantic = { argv: family.argv, loadedRuleIds: [], resultCount: 0, resultsSha256: "a".repeat(64), scanned: [], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, applicability, diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: [], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only" as const } };
  return { ...successful, status: "partial" as const, families: [{ ...family, status: "not-assessed" as const, reusable: false, loadedRuleIds: [], applicability, attempts: [{ status: "succeeded" as const, attempt: 1, ...semantic, semanticSha256: createHash("sha256").update(stable(semantic)).digest("hex") }] }] };
};

const finding = (id: string): Finding => ({
  id,
  title: id,
  severity: "Low",
  confidence: "Likely",
  category: "test",
  taxonomy: "M1 — test",
  location: "fixture.ts:1",
  status: "Open",
  evidence: "fixture evidence",
  impact: "fixture impact",
  fix: "fixture fix",
  value: 1,
  ease: 1,
  safety: 1,
});

interface MutableReceiptArtifact {
  findings: Finding[];
  scope: MechanicalPhaseValue["scope"];
  producers: (Partial<MechanicalProducerRecord> & {
    unitsExamined: number;
    examinedUnitIdentities?: MechanicalExaminedUnitIdentity[];
  })[];
  payloadDigest: string;
}

describe("content-addressed mechanical phase cache (#1864)", () => {
  const dirs: string[] = [];
  afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  const options = (overrides: Partial<MechanicalPhaseCacheOptions> = {}): MechanicalPhaseCacheOptions => {
    const dir = overrides.dir ?? mkdtempSync(join(tmpdir(), "harvey-phase-cache-"));
    if (!overrides.dir) dirs.push(dir);
    const implementations = Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, `implementation:${phase}`])) as Record<MechanicalPhase, string>;
    const externalInputs = Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, { runtime: "fixture-v1" }])) as unknown as Record<MechanicalPhase, Record<string, string>>;
    return {
      dir,
      mode: "read-write",
      targetRevision: "commit-a",
      targetTree: "tree-a",
      implementation: implementations,
      externalInputs,
      ...overrides,
    };
  };

  const run = (phase: MechanicalPhase, cache: MechanicalPhaseCacheOptions, id: string = phase) =>
    executeMechanicalPhase(phase, cache, () => ({ findings: [finding(id)], scope: { unitsExamined: 1_000, description: "faithful large source fixture" }, ...(phase === "semgrep" ? { evidence: { semgrepDiagnostics: semgrepDiagnosticEvidence({ errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } }, tmpdir()), semgrepExecution: semanticExecution() } } : {}) }));

  const producerValue = (paths: readonly string[] = ["src/a.ts", "src/b.ts", "src/c.ts"]) => {
    const examinedUnitIdentities = targetPathExaminedUnits("owned-producer", paths);
    return {
      findings: [finding("owned-finding")],
      scope: { unitsExamined: paths.length, description: "exact producer-selected source population" },
      producers: [createMechanicalProducerRecord({ detector: "owned-producer", phase: "structural-ast", order: 10, module: "M1", examinedUnitIdentities, findings: 1, durationMs: 12.5, status: "ran" })],
    };
  };

  const notAssessedReceipt = (): MechanicalProducerNotAssessed => ({
    reason: "No source admitted by the exact JavaScript/TypeScript selector was examined.",
    provenance: "Broad inventory fixture plus exact JavaScript/TypeScript selector fixture.",
    falsifier: "Add an admitted JavaScript/TypeScript source and rerun the fixture.",
    inventory: {
      broadUnits: 2,
      selectedUnits: 0,
      pathSetDigest: "b".repeat(64),
      scope: "two tracked product-source paths before the exact selector",
    },
  });

  const notAssessedValue = () => ({
    findings: [finding("M5-HARDCODED-SOURCE-COVERAGE-00")],
    scope: { unitsExamined: 2, description: "broad source inventory retained by the structural phase" },
    producers: [createMechanicalProducerRecord({
      detector: "m5-hardcoded-deployment",
      phase: "structural-ast",
      order: 350,
      module: "M5",
      examinedUnitIdentities: [],
      findings: 1,
      durationMs: 4.25,
      status: "not-assessed",
      notAssessed: notAssessedReceipt(),
    })],
  });

  const zeroPhaseValue = (): MechanicalPhaseValue => {
    const value = notAssessedValue();
    const receipt = value.producers[0]!.notAssessed!;
    receipt.inventory = {
      broadUnits: 0,
      selectedUnits: 0,
      pathSetDigest: createHash("sha256").update("[]").digest("hex"),
      scope: "Complete admitted target inventory after configured source exclusions.",
    };
    return {
      ...value,
      scope: {
        unitsExamined: 0,
        description: "No admitted source or selected producer units in this phase.",
        notAssessed: {
          reason: "Configured source exclusions left no admitted input for this phase.",
          provenance: "Measured target inventory and exact empty producer-selected identities.",
          falsifier: "Admit an applicable target input and rerun the phase to record examined identities.",
        },
      },
    };
  };

  it.each(["read-write", "verify"] as const)("never seeds a typed zero-population phase in %s mode", async (mode) => {
    const cache = options({ mode });
    const execute = vi.fn(zeroPhaseValue);
    const cold = await executeMechanicalPhase("structural-ast", cache, execute);
    const repeated = await executeMechanicalPhase("structural-ast", cache, execute);
    expect([cold.cache, repeated.cache]).toEqual(["non-cacheable", "non-cacheable"]);
    expect(cold.scope).toEqual(zeroPhaseValue().scope);
    expect(cold.producers?.[0]).toMatchObject({ status: "not-assessed", unitsExamined: 0, examinedUnitIdentities: [] });
    expect(execute).toHaveBeenCalledTimes(2);
    expect(existsSync(join(cache.dir, "structural-ast"))).toBe(false);
  });

  it.each(["read-write", "verify"] as const)("bypasses a prior positive artifact before lookup for zero admitted input in %s mode", async (mode) => {
    const cache = options();
    const seeded = await executeMechanicalPhase("structural-ast", cache, producerValue);
    const artifactPath = join(cache.dir, "structural-ast", `${seeded.key}.json`);
    const before = readFileSync(artifactPath);
    const execute = vi.fn(zeroPhaseValue);
    const zero = await executeMechanicalPhase("structural-ast", { ...cache, mode }, execute, { inputUnits: 0 });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(zero).toMatchObject({ cache: "non-cacheable", scope: { unitsExamined: 0 } });
    expect(zero.producers?.[0]?.status).toBe("not-assessed");
    expect(readFileSync(artifactPath)).toEqual(before);
  });

  it.each([-1, 0.5, Number.NaN])("rejects invalid input admission %s before producer execution", async (inputUnits) => {
    const execute = vi.fn(zeroPhaseValue);
    await expect(executeMechanicalPhase("structural-ast", options(), execute, { inputUnits })).rejects.toThrow("input population must be a non-negative integer");
    expect(execute).not.toHaveBeenCalled();
  });

  it("rejects a synthetic positive scope after zero-input admission", async () => {
    const value = zeroPhaseValue();
    value.scope = { unitsExamined: 1, description: "A fabricated one-unit phase scope with no examined identity." };
    await expect(executeMechanicalPhase("structural-ast", options(), () => value, { inputUnits: 0 })).rejects.toThrow("empty input scope must equal the exact producer-selected unit population");
  });

  it("rejects malformed or contradictory zero-phase scope receipts", async () => {
    const corruptions: readonly [string, (value: MechanicalPhaseValue) => void, RegExp][] = [
      ["negative count", (value) => { value.scope.unitsExamined = -1; }, /phase examined scope must be a non-negative integer/],
      ["fractional count", (value) => { value.scope.unitsExamined = 0.5; }, /phase examined scope must be a non-negative integer/],
      ["missing reason", (value) => { delete value.scope.notAssessed; }, /complete typed not-assessed/],
      ["incomplete provenance", (value) => { value.scope.notAssessed!.provenance = "unknown"; }, /complete typed not-assessed/],
      ["unknown metadata", (value) => { Object.assign(value.scope.notAssessed!, { status: "ran" }); }, /complete typed not-assessed/],
      ["positive count with not-assessed reason", (value) => { value.scope.unitsExamined = 1; }, /only valid for zero examined units/],
      ["missing producer evidence", (value) => { value.producers = []; }, /zero examined identities from every/],
      ["examined producer work", (value) => { value.producers = producerValue().producers; }, /zero examined identities from every/],
    ];
    for (const [name, mutate, reason] of corruptions) {
      const value = zeroPhaseValue();
      mutate(value);
      await expect(executeMechanicalPhase("structural-ast", undefined, () => value), name).rejects.toThrow(reason);
    }
  });

  it("rejects a checksum-valid positive cache artifact carrying a typed zero-population reason", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    const cold = await executeMechanicalPhase("structural-ast", cache, producerValue);
    const artifactPath = join(cache.dir, "structural-ast", `${cold.key}.json`);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as MutableReceiptArtifact;
    artifact.scope.notAssessed = zeroPhaseValue().scope.notAssessed;
    artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, producers: artifact.producers as MechanicalProducerRecord[] });
    writeFileSync(artifactPath, JSON.stringify(artifact));
    const execute = vi.fn(producerValue);
    expect((await executeMechanicalPhase("structural-ast", cache, execute)).cache).toBe("miss");
    expect(execute).toHaveBeenCalledTimes(1);
    expect(events.some((event) => event.includes("typed not-assessed phase scope is only valid for zero examined units"))).toBe(true);
  });

  it("returns byte-equivalent normalized findings and examined scope on a real cold then warm large-fixture path", async () => {
    const cache = options();
    const cold = await run("structural-ast", cache);
    const execute = vi.fn(() => ({ findings: [finding("must-not-run")], scope: { unitsExamined: 1, description: "wrong" } }));
    const warm = await executeMechanicalPhase("structural-ast", cache, execute);
    expect(cold.cache).toBe("miss");
    expect(warm.cache).toBe("hit");
    expect(execute).not.toHaveBeenCalled();
    expect({ findings: warm.findings, scope: warm.scope }).toEqual({ findings: cold.findings, scope: cold.scope });
  });

  it("preflights every verification phase with the execution validator and excludes live providers (#2049)", async () => {
    const cache = options();
    const absent = inspectMechanicalPhaseSeeds(cache);
    expect(absent.map((seed) => seed.component)).toEqual(CACHEABLE_MECHANICAL_PHASES.map((phase) => `mechanical-phase:${phase}`));
    expect(absent.every((seed) => seed.status === "missing")).toBe(true);
    for (const phase of CACHEABLE_MECHANICAL_PHASES) expect((await run(phase, cache)).cache).toBe("miss");
    expect(inspectMechanicalPhaseSeeds(cache).every((seed) => seed.status === "ready")).toBe(true);
    const moved = inspectMechanicalPhaseSeeds({ ...cache, externalInputs: { ...cache.externalInputs, configuration: { runtime: "new-runtime" } } });
    expect(moved.find((seed) => seed.component === "mechanical-phase:configuration"))
      .toMatchObject({ status: "incompatible", reason: expect.stringContaining("identity.externalInputs.runtime") });
    const path = absent.find((seed) => seed.component === "mechanical-phase:structural-ast")!.path!;
    writeFileSync(path, "{broken");
    expect(inspectMechanicalPhaseSeeds(cache).find((seed) => seed.path === path)).toMatchObject({ status: "invalid" });
    expect(readFileSync(path, "utf8")).toBe("{broken");
    expect(inspectMechanicalPhaseSeeds({ ...cache, disabled: { semgrep: "registry unavailable" } }).find((seed) => seed.component === "mechanical-phase:semgrep"))
      .toMatchObject({ status: "unavailable", reason: "registry unavailable" });
    const reproducible = inspectMechanicalPhaseSeeds({ ...cache, reproducible: { "secrets-history": "immutable candidate input", "dependency-advisory": "immutable advisory snapshot" } });
    expect(reproducible.filter((seed) => seed.status === "missing").map((seed) => seed.component))
      .toEqual(["mechanical-phase:secrets-history", "mechanical-phase:dependency-advisory"]);
  });

  it("conserves errors/skips but excludes raw timeout telemetry from the reusable phase store", async () => {
    const cache = options();
    const errors = [
      { path: "<SEMGREP_TARGET_ROOT>/src/broken.ts", type: ["PartialParsing", [{ line: 42 }]], message: "first" },
      { path: "<SEMGREP_TARGET_ROOT>/src/broken.ts", type: ["PartialParsing", [{ line: 47 }]], message: "second" },
    ];
    const fixpointTimeouts = [
      { error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout while performing taint analysis" as const,
        location: { path: "<SEMGREP_TARGET_ROOT>/src/broken.ts", start: { line: 42, col: 1, offset: 0 }, end: { line: 42, col: 2, offset: 1 } } },
      { error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout while performing taint analysis" as const,
        location: { path: "<SEMGREP_TARGET_ROOT>/src/broken.ts", start: { line: 47, col: 1, offset: 0 }, end: { line: 47, col: 2, offset: 1 } } },
    ];
    const value = {
      findings: [finding("SEM-ERR-00")],
      scope: { unitsExamined: 1, description: "one Semgrep target" },
      evidence: { semgrepDiagnostics: semgrepDiagnosticEvidence({ errors, paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: fixpointTimeouts } }, tmpdir()), semgrepExecution: semanticExecution() },
    };
    const withoutTimeouts = {
      ...value,
      evidence: { semgrepDiagnostics: semgrepDiagnosticEvidence({ errors, paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } }, tmpdir()), semgrepExecution: semanticExecution() },
    };
    expect(mechanicalPhasePayloadDigest(value)).toBe(mechanicalPhasePayloadDigest(withoutTimeouts));
    const cold = await executeMechanicalPhase("semgrep", cache, () => value);
    const warm = await executeMechanicalPhase("semgrep", cache, () => ({ ...value, findings: [finding("must-not-run")] }));
    expect(cold.evidence?.semgrepDiagnostics.errors).toEqual(errors);
    expect(cold.evidence?.semgrepDiagnostics).not.toHaveProperty("fixpointTimeouts");
    expect(warm.cache).toBe("hit");
    expect(warm.evidence?.semgrepDiagnostics.errors).toEqual(errors);
    expect(warm.evidence?.semgrepDiagnostics).not.toHaveProperty("fixpointTimeouts");
  });

  it("persists the producer census deterministically and restores cache-hit status", async () => {
    const cache = options();
    const examinedUnitIdentities = targetPathExaminedUnits("owned-producer", Array.from({ length: 1_000 }, (_, index) => `src/unit-${index}.ts`));
    const value = {
      findings: [finding("owned-finding")],
      scope: { unitsExamined: 1_000, description: "faithful large source fixture" },
      producers: [createMechanicalProducerRecord({ detector: "owned-producer", phase: "structural-ast", order: 10, module: "M1", examinedUnitIdentities, findings: 1, durationMs: 12.5, status: "ran" })],
    };
    const cold = await executeMechanicalPhase("structural-ast", cache, () => value);
    const artifact = join(cache.dir, "structural-ast", `${cold.key}.json`);
    expect(JSON.parse(readFileSync(artifact, "utf8")).producers).toEqual([
      expect.objectContaining({ detector: "owned-producer", durationMs: 0, status: "ran", examinedUnitIdentities }),
    ]);

    const execute = vi.fn(() => value);
    const warm = await executeMechanicalPhase("structural-ast", cache, execute);
    expect(execute).not.toHaveBeenCalled();
    expect(warm.producers).toEqual([
      expect.objectContaining({ detector: "owned-producer", durationMs: 0, status: "cached", examinedUnitIdentities }),
    ]);
  });

  it("persists and restores a typed zero-unit NotAssessed receipt without laundering it into cached or not-applicable", async () => {
    const cache = options();
    const value = notAssessedValue();
    const cold = await executeMechanicalPhase("structural-ast", cache, () => value);
    const artifact = join(cache.dir, "structural-ast", `${cold.key}.json`);
    expect(JSON.parse(readFileSync(artifact, "utf8"))).toMatchObject({
      schema: 5,
      producers: [{
        detector: "m5-hardcoded-deployment",
        unitsExamined: 0,
        findings: 1,
        durationMs: 0,
        status: "not-assessed",
        notAssessed: notAssessedReceipt(),
      }],
    });

    const execute = vi.fn(() => notAssessedValue());
    const warm = await executeMechanicalPhase("structural-ast", cache, execute);
    expect(execute).not.toHaveBeenCalled();
    expect(warm.cache).toBe("hit");
    expect(warm.producers).toEqual([
      expect.objectContaining({
        detector: "m5-hardcoded-deployment",
        unitsExamined: 0,
        findings: 1,
        status: "not-assessed",
        notAssessed: notAssessedReceipt(),
      }),
    ]);
  });

  it("accepts a disclosed empty broad inventory without claiming an examined unit", () => {
    const input = notAssessedValue().producers[0]!;
    input.notAssessed!.inventory = {
      broadUnits: 0,
      selectedUnits: 0,
      pathSetDigest: createHash("sha256").update("[]").digest("hex"),
      scope: "Complete admitted target inventory after configured source exclusions.",
    };
    const producer = createMechanicalProducerRecord(input);
    expect(producer).toMatchObject({
      status: "not-assessed",
      unitsExamined: 0,
      examinedUnitIdentities: [],
      findings: 1,
      notAssessed: { inventory: { broadUnits: 0, selectedUnits: 0 } },
    });
    expect(() => createMechanicalProducerRecord({ ...input, findings: 0 })).toThrow("client-visible disclosure finding");
    expect(() => createMechanicalProducerRecord({ ...input, notAssessed: undefined })).toThrow("missing its typed reason receipt");
    expect(() => createMechanicalProducerRecord({ ...input, status: "partial" })).toThrow("empty not-assessed inventory must retain zero selected and examined units");
  });

  it("rejects checksum-valid cache artifacts that erase or corrupt the typed NotAssessed reason contract", async () => {
    const corruptions: readonly [string, (producer: Partial<MechanicalProducerRecord>) => void, RegExp][] = [
      ["missing", (producer) => { delete producer.notAssessed; }, /missing its typed reason receipt/],
      ["negative broad population", (producer) => { producer.notAssessed!.inventory.broadUnits = -1; }, /broad inventory must be a non-negative integer/],
      ["fractional broad population", (producer) => { producer.notAssessed!.inventory.broadUnits = 0.5; }, /broad inventory must be a non-negative integer/],
      ["empty broad population with a nonempty digest", (producer) => { producer.notAssessed!.inventory.broadUnits = 0; }, /canonical empty path-set digest/],
      ["positive broad population with an empty digest", (producer) => { producer.notAssessed!.inventory.pathSetDigest = createHash("sha256").update("[]").digest("hex"); }, /positive not-assessed inventory cannot carry the canonical empty path-set digest/],
      ["selected work claimed", (producer) => { (producer.notAssessed!.inventory as { selectedUnits: number }).selectedUnits = 1; }, /selected inventory must equal examined units/],
      ["local path instead of digest", (producer) => { producer.notAssessed!.inventory.pathSetDigest = "/private/tmp/checkout"; }, /path-set digest is malformed/],
    ];
    for (const [name, mutate, reason] of corruptions) {
      const events: string[] = [];
      const cache = options({ onEvent: (message) => events.push(message) });
      const cold = await executeMechanicalPhase("structural-ast", cache, notAssessedValue);
      const artifactPath = join(cache.dir, "structural-ast", `${cold.key}.json`);
      const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as MutableReceiptArtifact;
      mutate(artifact.producers[0]!);
      artifact.payloadDigest = mechanicalPhasePayloadDigest({
        findings: artifact.findings,
        scope: artifact.scope,
        producers: artifact.producers as MechanicalProducerRecord[],
      });
      writeFileSync(artifactPath, JSON.stringify(artifact));
      expect((await executeMechanicalPhase("structural-ast", cache, notAssessedValue)).cache, name).toBe("miss");
      expect(events.some((event) => reason.test(event)), name).toBe(true);
    }
  });

  it("rejects missing, duplicate, noncanonical, count-inconsistent, wrong-producer, and wrong-order cached receipts", async () => {
    const corruptions: readonly [string, (artifact: MutableReceiptArtifact) => void, RegExp][] = [
      ["missing", (artifact) => { delete artifact.producers[0]!.examinedUnitIdentities; }, /identities are missing/],
      ["duplicate", (artifact) => {
        artifact.producers[0]!.examinedUnitIdentities![1] = artifact.producers[0]!.examinedUnitIdentities![0]!;
        artifact.producers[0]!.examinedUnitDigest = mechanicalExaminedUnitDigest(artifact.producers[0]!.examinedUnitIdentities!);
      }, /duplicates an earlier unit/],
      ["noncanonical", (artifact) => {
        artifact.producers[0]!.examinedUnitIdentities![0]!.identity = "/private/tmp/checkout/src/a.ts";
        artifact.producers[0]!.examinedUnitDigest = mechanicalExaminedUnitDigest(artifact.producers[0]!.examinedUnitIdentities!);
      }, /not a canonical target-relative path/],
      ["count", (artifact) => { artifact.producers[0]!.unitsExamined += 1; }, /count differs/],
      ["producer", (artifact) => {
        artifact.producers[0]!.examinedUnitIdentities![0]!.producer = "another-producer";
        artifact.producers[0]!.examinedUnitDigest = mechanicalExaminedUnitDigest(artifact.producers[0]!.examinedUnitIdentities!);
      }, /wrong producer/],
      ["order", (artifact) => {
        const second = createMechanicalProducerRecord({ detector: "second-producer", phase: "structural-ast", order: 5, module: "M1", examinedUnitIdentities: [], findings: 0, durationMs: 0, status: "not-applicable" });
        artifact.producers.push(second);
      }, /out of sequence/],
    ];
    for (const [name, mutate, reason] of corruptions) {
      const events: string[] = [];
      const cache = options({ onEvent: (message) => events.push(message) });
      const value = producerValue();
      const cold = await executeMechanicalPhase("structural-ast", cache, () => value);
      const artifactPath = join(cache.dir, "structural-ast", `${cold.key}.json`);
      const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as MutableReceiptArtifact;
      mutate(artifact);
      if (artifact.producers.every((producer) => Array.isArray(producer.examinedUnitIdentities))) {
        artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, producers: artifact.producers as MechanicalProducerRecord[] });
      }
      writeFileSync(artifactPath, JSON.stringify(artifact));
      expect((await executeMechanicalPhase("structural-ast", cache, () => value)).cache, name).toBe("miss");
      expect(events.some((event) => reason.test(event)), name).toBe(true);
    }
  });

  it("forced-cold comparison rejects same-count substitution and reordering even with self-consistent digests", async () => {
    for (const paths of [["src/a.ts", "src/replaced.ts", "src/c.ts"], ["src/b.ts", "src/a.ts", "src/c.ts"]]) {
      const cache = options();
      const authentic = producerValue();
      const cold = await executeMechanicalPhase("structural-ast", cache, () => authentic);
      const artifactPath = join(cache.dir, "structural-ast", `${cold.key}.json`);
      const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as MutableReceiptArtifact;
      artifact.producers = producerValue(paths).producers;
      artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, producers: artifact.producers as MechanicalProducerRecord[] });
      writeFileSync(artifactPath, JSON.stringify(artifact));
      await expect(executeMechanicalPhase("structural-ast", { ...cache, mode: "verify" }, () => authentic)).rejects.toThrow("forced-cold result differs");
    }
  });

  it("rejects a corrupt artifact, recomputes it, and emits a visible reason", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    const cold = await run("semgrep", cache);
    const artifact = join(cache.dir, "semgrep", `${cold.key}.json`);
    writeFileSync(artifact, JSON.stringify({ schema: 1, phase: "semgrep", key: cold.key, findings: [] }));
    const recomputed = await run("semgrep", cache, "fresh");
    expect(recomputed.cache).toBe("miss");
    expect(recomputed.findings[0]?.id).toBe("fresh");
    expect(events.some((event) => event.includes("CACHE REJECT semgrep") && event.includes("recomputing"))).toBe(true);
    expect(JSON.parse(readFileSync(artifact, "utf8"))).toMatchObject({ targetRevision: "commit-a", targetTree: "tree-a" });
  });

  it("rejects a checksum-valid current-readiness Semgrep phase artifact with only legacy diagnostics", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    cache.semgrepFamilies = {
      dir: cache.dir, mode: cache.mode, targetRevision: cache.targetRevision, targetTree: cache.targetTree,
      implementation: "family-implementation", externalInputs: { runtime: "fixture" },
    };
    const cold = await run("semgrep", cache);
    const artifactPath = join(cache.dir, "semgrep", `${cold.key}.json`);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as {
      findings: Finding[];
      scope: { unitsExamined: number; description: string };
      evidence: { semgrepDiagnostics: ReturnType<typeof semgrepDiagnosticEvidence>; semgrepExecution?: ReturnType<typeof semanticExecution> };
      payloadDigest: string;
    };
    delete artifact.evidence.semgrepExecution;
    artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, evidence: artifact.evidence });
    writeFileSync(artifactPath, JSON.stringify(artifact));
    expect((await run("semgrep", cache, "fresh-after-legacy-receipt")).cache).toBe("miss");
    expect(events.some((event) => event.includes("successful Semgrep semantic execution receipt is missing"))).toBe(true);
  });

  // #1368: the replay consumer. The retained Semgrep execution receipt inside a phase artifact is
  // tampered, its attempt hash and the artifact payload digest rebuilt, and the warm read must refuse
  // it before reuse with the shared validator's reason — not a checksum mismatch.
  it.each([
    ["empty timeout message", { message: "" }, "no-timeout-observed", /timeout record is malformed/],
    ["zero-line timeout span", { location: { path: "<SEMGREP_TARGET_ROOT>/a.ts", start: { line: 0, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } } }, "no-timeout-observed", /timeout record is malformed/],
    ["unknown timeout key", { unexpected: "unclassified evidence" }, "no-timeout-observed", /timeout record is malformed/],
    ["timeout rows declared complete", {}, "no-timeout-observed", /timeout census differs from its declared taint coverage assessment/],
    ["no timeout rows declared not-assessed", null, "not-assessed", /timeout census differs from its declared taint coverage assessment/],
  ] as const)("refuses a rehashed replay artifact: %s", async (_label, rowPatch, coverage, reason) => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    cache.semgrepFamilies = { dir: cache.dir, mode: cache.mode, targetRevision: cache.targetRevision, targetTree: cache.targetTree, implementation: "family-implementation", externalInputs: { runtime: "fixture" } };
    const cold = await run("semgrep", cache);
    const artifactPath = join(cache.dir, "semgrep", `${cold.key}.json`);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8"));
    const family = artifact.evidence.semgrepExecution.families[0];
    const attempt = family.attempts[0];
    const row = { error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout [rules: 1, first: fixture-rule]", location: { path: "<SEMGREP_TARGET_ROOT>/a.ts", start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } }, ...rowPatch };
    attempt.diagnosticCensus.fixpointTimeoutRecords = rowPatch === null ? [] : [row];
    attempt.diagnosticCensus.fixpointTimeoutPaths = rowPatch === null ? [] : [row.location.path];
    attempt.taintCoverage = coverage;
    family.taintCoverage = coverage;
    const semantic = Object.fromEntries(Object.entries(attempt).filter(([key]) => !["status", "attempt", "semanticSha256"].includes(key)));
    const stable = (value: unknown): string => Array.isArray(value) ? `[${value.map(stable).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}` : JSON.stringify(value);
    attempt.semanticSha256 = createHash("sha256").update(stable(semantic)).digest("hex");
    artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, evidence: artifact.evidence });
    writeFileSync(artifactPath, JSON.stringify(artifact));
    const replay = await run("semgrep", cache, "fresh-after-rejected-replay");
    expect(replay.cache).toBe("miss");
    expect(replay.findings[0]?.id).toBe("fresh-after-rejected-replay");
    expect(events.some((event) => reason.test(event))).toBe(true);
  });

  it("retains a partial Semgrep outcome for the client but never writes or reuses a phase artifact", async () => {
    const cache = options();
    cache.semgrepFamilies = { dir: cache.dir, mode: cache.mode, targetRevision: cache.targetRevision, targetTree: cache.targetTree, implementation: "family-implementation", externalInputs: { runtime: "fixture" } };
    const execute = vi.fn(() => ({ findings: [finding("SEM-APPLICABILITY-UNRESOLVED-FIXTURE")], scope: { unitsExamined: 1, description: "one target candidate retained despite unresolved Semgrep applicability" }, evidence: { semgrepDiagnostics: semgrepDiagnosticEvidence({ errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } }, tmpdir()), semgrepExecution: partialSemanticExecution() } }));
    const cold = await executeMechanicalPhase("semgrep", cache, execute);
    const repeated = await executeMechanicalPhase("semgrep", cache, execute);
    expect(cold.cache).toBe("non-cacheable");
    expect(repeated.cache).toBe("non-cacheable");
    expect(cold.evidence?.semgrepExecution?.status).toBe("partial");
    expect(execute).toHaveBeenCalledTimes(2);
    expect(existsSync(join(cache.dir, "semgrep", `${cold.key}.json`))).toBe(false);
  });

  it.each([true, false])("rejects partial Semgrep artifacts at preflight and warm-read boundaries (family cache: %s)", async (familyCache) => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    cache.semgrepFamilies = { dir: cache.dir, mode: cache.mode, targetRevision: cache.targetRevision, targetTree: cache.targetTree, implementation: "family-implementation", externalInputs: { runtime: "fixture" } };
    if (!familyCache) delete cache.semgrepFamilies;
    const cold = await run("semgrep", cache);
    const artifactPath = join(cache.dir, "semgrep", `${cold.key}.json`);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as {
      findings: Finding[];
      scope: { unitsExamined: number; description: string };
      evidence: { semgrepDiagnostics: ReturnType<typeof semgrepDiagnosticEvidence>; semgrepExecution: ReturnType<typeof partialSemanticExecution> };
      payloadDigest: string;
    };
    artifact.evidence.semgrepExecution = partialSemanticExecution();
    artifact.payloadDigest = mechanicalPhasePayloadDigest({ findings: artifact.findings, scope: artifact.scope, evidence: artifact.evidence });
    writeFileSync(artifactPath, JSON.stringify(artifact));

    expect(inspectMechanicalPhaseSeeds(cache).find((seed) => seed.component === "mechanical-phase:semgrep"))
      .toMatchObject({ status: "invalid", reason: expect.stringContaining("partial Semgrep applicability outcome is nonreusable") });
    const execute = vi.fn(() => ({
      findings: [finding("fresh-after-partial-seed")],
      scope: { unitsExamined: 1, description: "fresh successful Semgrep execution" },
      evidence: { semgrepDiagnostics: artifact.evidence.semgrepDiagnostics, semgrepExecution: semanticExecution() },
    }));
    const repaired = await executeMechanicalPhase("semgrep", cache, execute);
    expect(execute).toHaveBeenCalledTimes(1);
    expect(repaired.cache).toBe("miss");
    expect(repaired.findings[0]?.id).toBe("fresh-after-partial-seed");
    expect(events.some((event) => event.includes("partial Semgrep applicability outcome is nonreusable"))).toBe(true);
  });

  it("rejects a well-shaped artifact whose finding payload was tampered with", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    const cold = await run("semgrep", cache);
    const artifact = join(cache.dir, "semgrep", `${cold.key}.json`);
    const parsed = JSON.parse(readFileSync(artifact, "utf8")) as { findings: { id: string }[] };
    parsed.findings[0]!.id = "tampered-but-well-shaped";
    writeFileSync(artifact, JSON.stringify(parsed));
    const recomputed = await run("semgrep", cache, "authentic");
    expect(recomputed.cache).toBe("miss");
    expect(recomputed.findings[0]?.id).toBe("authentic");
    expect(events.some((event) => event.includes("payload checksum mismatch"))).toBe(true);
  });

  it("rejects a checksum-valid finding missing required category and status fields", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    const cold = await run("semgrep", cache);
    const artifact = join(cache.dir, "semgrep", `${cold.key}.json`);
    const parsed = JSON.parse(readFileSync(artifact, "utf8")) as {
      findings: Record<string, unknown>[];
      scope: { unitsExamined: number; description: string };
      payloadDigest: string;
    };
    delete parsed.findings[0]!.category;
    delete parsed.findings[0]!.status;
    parsed.payloadDigest = mechanicalPhasePayloadDigest({ findings: parsed.findings as unknown as Finding[], scope: parsed.scope });
    writeFileSync(artifact, JSON.stringify(parsed));
    const recomputed = await run("semgrep", cache, "complete-finding");
    expect(recomputed.cache).toBe("miss");
    expect(recomputed.findings[0]?.id).toBe("complete-finding");
    expect(events.some((event) => event.includes("normalized Finding schema") && event.includes("category") && event.includes("status"))).toBe(true);
  });

  // GitLab #3147: the delivered schema refuses the field, so the cache checks it on its own.
  it.each([
    ["the finding's own line", "fixture.ts:7", 7, true],
    ["a later line", "fixture.ts:7", 12, true],
    ["an earlier line", "fixture.ts:7", 6, false],
    ["a fraction", "fixture.ts:7", 7.5, false],
    ["text", "fixture.ts:7", "12", false],
    ["null", "fixture.ts:7", null, false],
    ["a finding that names no line", "fixture.ts", 12, false],
  ])("reads back a credential match's last line only as a whole number from the finding's line on: %s", async (_label, location, credentialEndLine, accepted) => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    const cold = await run("configuration", cache);
    const artifact = join(cache.dir, "configuration", `${cold.key}.json`);
    const parsed = JSON.parse(readFileSync(artifact, "utf8")) as MechanicalPhaseValue & { payloadDigest: string };
    Object.assign(parsed.findings[0]!, { location, credentialEndLine });
    parsed.payloadDigest = mechanicalPhasePayloadDigest(parsed);
    writeFileSync(artifact, JSON.stringify(parsed));
    const warm = await run("configuration", cache);
    expect(warm.cache).toBe(accepted ? "hit" : "miss");
    expect(warm.findings[0]).toEqual(accepted ? { ...finding("configuration"), location, credentialEndLine } : finding("configuration"));
    expect(events.some((event) => event.includes("must be a whole number no smaller than the line"))).toBe(!accepted);
  });

  it("invalidates only Semgrep when its rules/implementation move", async () => {
    const cache = options();
    await run("semgrep", cache);
    await run("structural-ast", cache);
    const changed = options({ ...cache, implementation: { ...cache.implementation, semgrep: "rules-v2" } });
    expect((await run("semgrep", changed, "semgrep-v2")).cache).toBe("miss");
    expect((await run("structural-ast", changed)).cache).toBe("hit");
  });

  it("cannot reuse a stale artifact when another phase implementation changes", async () => {
    const cache = options();
    await run("structural-ast", cache);
    const changed = options({ ...cache, implementation: { ...cache.implementation, "structural-ast": "ast-v2" } });
    const result = await run("structural-ast", changed, "ast-v2");
    expect(result.cache).toBe("miss");
    expect(result.findings[0]?.id).toBe("ast-v2");
  });

  it("names the external identity component that moved instead of reporting an opaque miss", async () => {
    const events: string[] = [];
    const cache = options({ onEvent: (message) => events.push(message) });
    await run("configuration", cache);
    const changed = options({
      ...cache,
      externalInputs: { ...cache.externalInputs, configuration: { ...cache.externalInputs.configuration, node: "v24.19.0" } },
    });
    expect((await run("configuration", changed, "new-node")).cache).toBe("miss");
    expect(events).toContainEqual(expect.stringContaining("identity changed: externalInputs.node"));
  });

  it("invalidates every cacheable artifact when the pinned target tree changes", async () => {
    const cache = options();
    for (const phase of CACHEABLE_MECHANICAL_PHASES) await run(phase, cache);
    const changed = options({ ...cache, targetRevision: "commit-b", targetTree: "tree-b" });
    for (const phase of CACHEABLE_MECHANICAL_PHASES) {
      expect((await run(phase, changed, `${phase}-new-tree`)).cache).toBe("miss");
    }
  });

  it("never reuses live-provider-backed TruffleHog results", async () => {
    const cache = options();
    const execute = vi.fn(() => ({ findings: [finding("verified-secret")], scope: { unitsExamined: 1, description: "one source tree plus provider verification" } }));
    const first = await executeMechanicalPhase("secrets-history", cache, execute);
    const second = await executeMechanicalPhase("secrets-history", cache, execute);
    expect(first.cache).toBe("non-cacheable");
    expect(second.cache).toBe("non-cacheable");
    expect(first.reason).toContain("--only-verified");
    expect(first.reason).toContain("live provider state");
    expect(execute).toHaveBeenCalledTimes(2);
  });

  it("always reruns advisory/network work and names why it is non-cacheable", async () => {
    const cache = options();
    const execute = vi.fn(() => ({ findings: [finding("advisory")], scope: { unitsExamined: 1, description: "one lockfile" } }));
    const first = await executeMechanicalPhase("dependency-advisory", cache, execute);
    const second = await executeMechanicalPhase("dependency-advisory", cache, execute);
    expect(first.cache).toBe("non-cacheable");
    expect(second.cache).toBe("non-cacheable");
    expect(first.reason).toContain("no immutable response identity");
    expect(execute).toHaveBeenCalledTimes(2);
  });

  it("forced-cold mode re-earns a hit and fails if the result changes", async () => {
    const cache = options();
    await run("semgrep", cache);
    const verify = { ...cache, mode: "verify" as const };
    await expect(run("semgrep", verify, "changed-on-cold-run")).rejects.toThrow("forced-cold result differs");
    expect((await run("semgrep", verify)).cache).toBe("recomputed");
  });

  it("forced-cold verification fails loud when every deterministic phase is a new miss", async () => {
    const verify = options({ mode: "verify" });
    const records: MechanicalPhaseRecord[] = [];
    for (const phase of CACHEABLE_MECHANICAL_PHASES) records.push(await run(phase, verify));
    expect(records.every((record) => record.cache === "miss")).toBe(true);
    expect(() => assertMechanicalCacheVerification(records, verify)).toThrow(
      "A miss may seed a later run, but this run compared no restored artifact",
    );
  });

  it("a miss executes the phase; it can never be represented as assessed-clean", async () => {
    const cache = options();
    const execute = vi.fn(() => ({ findings: [finding("found-on-miss")], scope: { unitsExamined: 7, description: "seven files" } }));
    const result = await executeMechanicalPhase("configuration", cache, execute);
    expect(result.cache).toBe("miss");
    expect(execute).toHaveBeenCalledOnce();
    expect(result.findings.map((row) => row.id)).toEqual(["found-on-miss"]);
    expect(result.scope.unitsExamined).toBe(7);
  });

  it("fails loud when a pinned corpus target has no git tree instead of hashing a mutable install tree", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-no-git-tree-"));
    dirs.push(dir);
    expect(() => resolveGitTree(dir)).toThrow("pinned corpus target has no resolvable git tree");
  });
});
