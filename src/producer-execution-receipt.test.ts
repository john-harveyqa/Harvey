import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import {
  assertCommandExecutionReceipt,
  assertProducerAssessmentReceipt,
  assertProducerExecutionReceipt,
  commandReceiptSucceeded,
  createCommandExecutionReceipt,
  createProducerExecutionReceipt,
  extendProducerExecutionReceipt,
  LEGACY_COMMAND_EXECUTION_RECEIPT_SCHEMA,
  receiptHasRoute,
  semgrepProducerExecutionReceipts,
  semgrepProducerAssessmentReceipts,
} from "./producer-execution-receipt.js";

const canonical = (value: unknown): unknown => Array.isArray(value)
  ? value.map(canonical)
  : value && typeof value === "object"
    ? Object.fromEntries(Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => Buffer.compare(Buffer.from(left), Buffer.from(right)))
      .map(([key, item]) => [key, canonical(item)]))
    : value;

const digest = (value: unknown): string => createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex");

const runtime = () => createProducerExecutionReceipt({
  executionId: "run-1:dynamic.bola",
  producerId: "dynamic.bola",
  implementationId: "src/pentest/verify.ts#runVerify",
  module: "M2",
  tier: "dynamic",
  findingFamilyIds: ["M2-BOLA-*"],
  findingIds: ["M2-BOLA-1"],
  edges: [
    { kind: "registry-iteration", from: "registry:m2", to: "producer:dynamic.bola" },
    { kind: "callback", from: "producer:dynamic.bola", to: "finding:M2-BOLA-1" },
  ],
  evidence: { invoked: true },
});

const successfulSemgrep = () => {
  const argv = ["--x-parmap", "-j", "1"];
  const stable = (value: unknown): string => Array.isArray(value) ? `[${value.map(stable).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}` : JSON.stringify(value);
  const populationBody = { policy: "owned-rule-language-extension-candidates-v1" as const, configSha256: "b".repeat(64), ownedRuleIds: ["fixture-rule"], rules: [{ ruleId: "fixture-rule", languages: ["typescript"] }], candidatePaths: ["a.ts"], unresolvedLanguages: [], resolution: "resolved" as const };
  const applicabilityPopulation = { ...populationBody, sha256: createHash("sha256").update(stable(populationBody)).digest("hex") };
  const semantic = { argv, loadedRuleIds: ["fixture-rule"], resultCount: 0, resultsSha256: "a".repeat(64), scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, applicability: { status: "examined" as const, evidence: "loaded-rules-and-scanned-paths" as const, population: applicabilityPopulation }, diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: ["fixture-rule"], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only" as const } };
  const family = { ordinal: 0, id: "fixture", familyId: "fixture", sourceKind: "local-config" as const, sourceId: "fixture.yml", sourceConfigSha256: "b".repeat(64), configSha256: "b".repeat(64), ruleIds: ["fixture-rule"], ownedRuleIds: ["fixture-rule"], ownedTaintRuleIds: [], loadedRuleIds: ["fixture-rule"], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, excludedRuleIds: [], applicabilityPopulation, argv, topology: "single-command-v1" as const, mergeAlgorithm: "single-command-v1" as const, partitions: [], verification: "single" as const, status: "succeeded" as const, attempts: [{ status: "succeeded" as const, attempt: 1, ...semantic, semanticSha256: createHash("sha256").update(stable(semantic)).digest("hex") }] };
  const ownership = [{ ordinal: 0, id: "fixture", sourceKind: "local-config", sourceId: "fixture.yml", sourceConfigSha256: "b".repeat(64), configSha256: "b".repeat(64), ownedRuleIds: ["fixture-rule"], ownedTaintRuleIds: [], excludedRuleIds: [], semanticObjectSha256: undefined, selector: undefined, routingManifest: undefined, topology: "single-command-v1", mergeAlgorithm: "single-command-v1", partitions: [], verification: "single", applicabilityPopulation }];
  return { schema: 10 as const, timeoutPolicy: "fixpoint-family-not-assessed-v1" as const, status: "succeeded" as const, strategy: "globally-owned-partitioned-families" as const, ownershipSha256: createHash("sha256").update(stable(ownership)).digest("hex"), families: [family] };
};

const unresolvedSemgrep = () => {
  const receipt = structuredClone(successfulSemgrep());
  const family = receipt.families[0]!;
  const applicability = { status: "not-assessed" as const, evidence: "engine-empty-with-candidates" as const, population: family.applicabilityPopulation, reason: "Semgrep returned an empty examined-path envelope despite independently enumerated target candidates.", provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"], falsifier: "Rerun with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population." };
  const semanticBody = { argv: family.argv, loadedRuleIds: [], resultCount: 0, resultsSha256: "a".repeat(64), scanned: [], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, applicability, diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: [], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only" as const } };
  return { ...receipt, status: "partial" as const, families: [{ ...family, status: "not-assessed" as const, reusable: false, loadedRuleIds: [], attempts: [{ status: "succeeded" as const, attempt: 1, ...semanticBody, semanticSha256: digest(semanticBody) }], applicability }] };
};

describe("ProducerExecutionReceipt", () => {
  it("is deterministic and preserves producer-specific ordered multiplicity", () => {
    expect(runtime()).toEqual(runtime());
    expect(runtime().findingIds).toEqual(["M2-BOLA-1"]);
    expect(receiptHasRoute(runtime(), ["registry-iteration", "callback"])).toBe(true);
  });

  it("rejects reordered and tampered receipts", () => {
    const receipt = runtime();
    expect(() => assertProducerExecutionReceipt({ ...receipt, edges: [...receipt.edges].reverse() })).toThrow(/ordering|route|digest/);
    expect(() => assertProducerExecutionReceipt({ ...receipt, producerId: "forged" })).toThrow(/digest/);
  });

  it("requires a contiguous path when appending a consumer edge", () => {
    expect(() => extendProducerExecutionReceipt(runtime(), { kind: "client-delivery", from: "unrelated", to: "client" })).toThrow(/cannot continue/);
    expect(extendProducerExecutionReceipt(runtime(), { kind: "artifact-produce", from: "finding:M2-BOLA-1", to: "artifact:M2" }).edges.at(-1)?.kind).toBe("artifact-produce");
  });

  it("rejects a planned Semgrep receipt before adapting any producers", () => {
    expect(() => semgrepProducerExecutionReceipts({ schema: 8, strategy: "globally-owned-partitioned-families", families: [] })).toThrow(/Semgrep execution outcome/);
  });

  it("adapts only examined schema-10 Semgrep families and keeps assessment families separate", () => {
    const receipt = successfulSemgrep();
    expect(semgrepProducerExecutionReceipts(receipt)).toMatchObject([{ producerId: "semgrep:local:fixture-rule", findingFamilyIds: ["fixture-rule"] }]);
    expect(() => semgrepProducerExecutionReceipts({ ...receipt, ownershipSha256: "0".repeat(64) })).toThrow(/ownership digest/);
    expect(() => semgrepProducerExecutionReceipts({ ...receipt, status: "failed" })).toThrow(/Semgrep execution outcome/);
    const missingCensus = structuredClone(receipt) as unknown as { families: Array<{ attempts: Array<{ diagnosticCensus?: unknown }> }> };
    delete missingCensus.families[0]!.attempts[0]!.diagnosticCensus;
    expect(() => semgrepProducerExecutionReceipts(missingCensus)).toThrow(/diagnostic census/);
    const unresolved = unresolvedSemgrep();
    expect(semgrepProducerExecutionReceipts(unresolved)).toEqual([]);
    const assessments = semgrepProducerAssessmentReceipts(unresolved);
    expect(assessments).toMatchObject([{ status: "not-assessed", producerId: "semgrep:local:fixture-rule", findingFamilyIds: ["fixture-rule"], applicability: { candidatePaths: ["a.ts"] } }]);
    expect(() => assertProducerAssessmentReceipt({ ...assessments[0], producerId: "forged" })).toThrow(/digest/);
  });
});

describe("CommandExecutionReceipt", () => {
  it("redacts a value the run holds that no pattern recognises, in the argv it keeps (GitLab#3459)", () => {
    const held = ["marigold", "lantern"].join("");
    vi.stubEnv("ACME_DB_PASSWORD", held);
    const receipt = createCommandExecutionReceipt({
      invocationId: "test-command",
      command: { executable: process.execPath, argv: ["mutation-scan", "--test-cmd", `env FOO=${held} vitest run`], cwd: process.cwd() },
      target: { identity: "fixture", value: "fixture" },
      toolchain: [{ name: "node", version: process.version }],
      configuration: { identity: "fixture", value: "fixture" },
      startedAt: "2026-09-25T00:00:00.000Z",
      finishedAt: "2026-09-25T00:00:01.000Z",
      outcome: { state: "exited", exitCode: 0, signal: null },
      timeoutPolicy: { timeoutMs: null, killSignal: "SIGTERM" },
      cancellationPolicy: "pre-start-only",
      stdout: "",
      stderr: "",
    });
    vi.unstubAllEnvs();
    expect(receipt.command.argv[2]).not.toContain(held);
    expect(receipt.command.argv[2]).toContain("vitest run");
  });

  it("redacts a credential inside an argument that is a whole command line, in the argv it keeps (GitLab#3459)", () => {
    const key = ["made", "up", "key", "4417"].join("");
    const receipt = createCommandExecutionReceipt({
      invocationId: "test-command",
      command: { executable: process.execPath, argv: ["mutation-scan", "/target", "--test-cmd", `env API_KEY=${key} vitest run`], cwd: process.cwd() },
      target: { identity: "fixture", value: "fixture" },
      toolchain: [{ name: "node", version: process.version }],
      configuration: { identity: "fixture", value: "fixture" },
      startedAt: "2026-09-25T00:00:00.000Z",
      finishedAt: "2026-09-25T00:00:01.000Z",
      outcome: { state: "exited", exitCode: 0, signal: null },
    });
    expect(JSON.stringify(receipt)).not.toContain(key);
    expect(receipt.command.argv.slice(0, 3)).toEqual(["mutation-scan", "/target", "--test-cmd"]);
    expect(receipt.command.argv[3]).toContain("vitest run");
  });

  it("keeps historical overflow schema-2 receipts readable while schema 3 states hash scope", () => {
    const current = createCommandExecutionReceipt({
      invocationId: "legacy-control",
      command: { executable: process.execPath, argv: [], cwd: process.cwd() },
      target: { identity: "fixture", value: "fixture" },
      toolchain: [{ name: "node", version: process.version }],
      configuration: { identity: "fixture", value: "fixture" },
      startedAt: "2026-09-25T00:00:00.000Z",
      finishedAt: "2026-09-25T00:00:01.000Z",
      outcome: { state: "exited", exitCode: 0, signal: null },
    });
    expect(current.schema).toBe(3);
    expect(current.stdout).toMatchObject({ completeness: "complete", sha256Scope: "captured-bytes" });

    const legacyBody = structuredClone(current) as unknown as Record<string, unknown>;
    delete legacyBody.sha256;
    legacyBody.schema = LEGACY_COMMAND_EXECUTION_RECEIPT_SCHEMA;
    legacyBody.outcome = { state: "spawn-failed", exitCode: null, signal: "SIGTERM", errorCode: "ENOBUFS" };
    delete (legacyBody.stdout as Record<string, unknown>).completeness;
    delete (legacyBody.stdout as Record<string, unknown>).sha256Scope;
    delete (legacyBody.stderr as Record<string, unknown>).completeness;
    delete (legacyBody.stderr as Record<string, unknown>).sha256Scope;
    const signedLegacy = (outcome: Record<string, unknown>) => {
      const body = { ...structuredClone(legacyBody), outcome };
      return { ...body, sha256: digest(body) };
    };
    const succeeded = (receipt: unknown): boolean => {
      assertCommandExecutionReceipt(receipt);
      return commandReceiptSucceeded(receipt);
    };
    const legacy = signedLegacy({ state: "spawn-failed", exitCode: null, signal: "SIGTERM", errorCode: "ENOBUFS" });
    expect(() => assertCommandExecutionReceipt(legacy)).not.toThrow();

    const legacyWithObserved = signedLegacy({ state: "spawn-failed", exitCode: null, observedExitCode: 7, signal: "SIGTERM", errorCode: "ENOBUFS" });
    expect(() => assertCommandExecutionReceipt(legacyWithObserved)).toThrow(/schema-2.*observed exit code/i);

    const valid = [
      { state: "exited", exitCode: 0, signal: null },
      { state: "signaled", exitCode: null, signal: "SIGTERM" },
      { state: "timed-out", exitCode: null, signal: "SIGTERM", errorCode: "ETIMEDOUT" },
      { state: "spawn-failed", exitCode: null, signal: null, errorCode: "ENOENT" },
      { state: "spawn-failed", exitCode: null, signal: "SIGTERM", errorCode: "ETIMEDOUT" },
      { state: "policy-denied", exitCode: null, signal: null, errorCode: "POLICY_DENIED" },
      { state: "cancelled", exitCode: null, signal: null, errorCode: "ABORT_ERR" },
      { state: "unknown-exit", exitCode: null, signal: null },
    ];
    for (const outcome of valid) expect(() => assertCommandExecutionReceipt(signedLegacy(outcome))).not.toThrow();
    expect(succeeded(signedLegacy(valid[0]!))).toBe(true);
    for (const outcome of valid.slice(1)) expect(succeeded(signedLegacy(outcome))).toBe(false);

    const invalid = [
      { state: "exited", exitCode: 0, signal: null, errorCode: "ENOBUFS" },
      { state: "signaled", exitCode: null, signal: "SIGTERM", errorCode: "EIO" },
      { state: "timed-out", exitCode: null, signal: "SIGTERM", errorCode: "EIO" },
      { state: "spawn-failed", exitCode: null, signal: "SIGTERM", errorCode: "ENOENT" },
      { state: "policy-denied", exitCode: null, signal: "SIGTERM", errorCode: "POLICY_DENIED" },
      { state: "cancelled", exitCode: null, signal: null, errorCode: "EIO" },
      { state: "unknown-exit", exitCode: null, signal: null, errorCode: "EIO" },
    ];
    for (const outcome of invalid) {
      const receipt = signedLegacy(outcome);
      expect(() => assertCommandExecutionReceipt(receipt)).toThrow(/command receipt/);
      expect(() => succeeded(receipt)).toThrow(/command receipt/);
    }
  });
});
