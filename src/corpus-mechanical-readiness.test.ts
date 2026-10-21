import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readRecursiveSafe } from "./fs-walk.js";
import type { Finding } from "./findings.js";
import {
  compareCurrentMechanicalExecutions,
  assertSemgrepPackReceipt,
  assertPreparedTargetUnchanged,
  buildCurrentMechanicalPhasePlan,
  CURRENT_MECHANICAL_POPULATION,
  CURRENT_MECHANICAL_PREPARATION,
  currentMechanicalTargetProvenanceAdapter,
  currentTargetPinsSha256,
  currentHarnessReceipt,
  mergeCurrentMechanicalShards,
  prepareCurrentMechanicalTarget,
  type CurrentMechanicalExecutionArtifact,
} from "./corpus-mechanical-readiness.js";
import { digestParts, MECHANICAL_PHASES, mechanicalExaminedUnitDigest } from "./scan/mechanical-phase-cache.js";
import { assertSemgrepExecutionOutcomeReceipt, type SemgrepCommandSemanticReceipt, type SemgrepPartitionSemanticReceipt } from "./scan/semgrep-family-cache.js";
import type { SemgrepFixpointTimeout } from "./scan/semgrep-time.js";
import { shardTargets } from "./scan/corpus-shards.js";
import { REGISTRY_PACK_FETCH_POLICY, REGISTRY_PACKS, registryPackIdentity, semgrepTaintNotAssessedFindings } from "./scan/semgrep.js";

const digest = "a".repeat(64);
const packBody = Buffer.from("rules:\n  - id: fixture-rule\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n");
const packDigest = createHash("sha256").update(packBody).digest("hex");
const packAggregate = registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body: packBody.toString("utf8") })));
const diagnosticDigest = createHash("sha256").update('{"errors":[],"skipped":[]}').digest("hex");
const originalPath = process.env.PATH;
const validatorRoot = mkdtempSync(join(tmpdir(), "harvey-readiness-semgrep-validator-"));
const validator = join(validatorRoot, "semgrep");
writeFileSync(validator, `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
if (args.join(" ") === "--version --disable-version-check") { process.stdout.write("1.173.0\\n"); process.exit(0); }
if (args[0] !== "scan" || !args.includes("--strict") || !args.includes("--json") || !args.includes("--disable-version-check") || args[args.indexOf("--metrics") + 1] !== "off") process.exit(91);
const target = args.at(-1);
if (fs.realpathSync(target) !== fs.realpathSync(process.cwd()) || fs.readdirSync(target).length !== 0) process.exit(93);
const files = args.flatMap((arg, index) => arg === "--config" ? [args[index + 1]] : []);
if (files.length !== 6) process.exit(92);
for (const file of files) {
  const body = fs.readFileSync(file, "utf8");
  for (const field of ["id", "message", "severity", "languages"]) {
    if (!new RegExp("^\\\\s*[- ]*" + field + ":", "m").test(body)) process.exit(2);
  }
  if (!/^\\s*(pattern|mode):/m.test(body)) process.exit(2);
}
`);
chmodSync(validator, 0o755);

beforeAll(() => { process.env.PATH = `${validatorRoot}:${originalPath ?? ""}`; });
afterAll(() => {
  process.env.PATH = originalPath;
  rmSync(validatorRoot, { recursive: true, force: true });
});
const mixedRun = JSON.parse(readFileSync(new URL("./__fixtures__/current-mechanical-run-32334325227.json", import.meta.url), "utf8")) as {
  runId: number;
  commonRuntime: CurrentMechanicalExecutionArtifact["runtime"];
  producerShards: Array<{ index: number; gitVersion: string; targets: string[] }>;
  carbonCrossGit: {
    producer: { gitVersion: string; preparationSha256: string; executionPlanSha256: string; findingsSha256: string; normalizedProducersSha256: string; semgrepDiagnosticsSha256: string; findingCount: number; semgrepFindingCount: number };
    replay: { gitVersion: string; preparationSha256: string; executionPlanSha256: string; findingsSha256: string; normalizedProducersSha256: string; semgrepDiagnosticsSha256: string; findingCount: number; semgrepFindingCount: number; uniqueFinding: string };
  };
};
const target = { slug: "target", repo: "https://example.invalid/target.git", commit: "b".repeat(40), vendoredSubtrees: ["vendor/reference"] };
const finding: Finding = { id: "ROW-1", title: "row", severity: "Low", confidence: "Likely", category: "test", taxonomy: "test", location: "a.ts:1", status: "Open", evidence: "evidence", impact: "impact", fix: "fix", value: 1, ease: 1, safety: 1, mechanical: true };

function stableFixture(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableFixture).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stableFixture(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function semgrepExecutionFixture() {
  const population = (configSha256: string, ruleIds: string[]) => {
    const body = { policy: "owned-rule-language-extension-candidates-v1" as const, configSha256, ownedRuleIds: ruleIds, rules: ruleIds.map((ruleId) => ({ ruleId, languages: ["typescript"] })), candidatePaths: ["a.ts"], unresolvedLanguages: [], resolution: "resolved" as const };
    return { ...body, sha256: createHash("sha256").update(stableFixture(body)).digest("hex") };
  };
  const receiptEvidence = (loadedRuleIds: string[], applicabilityPopulation: ReturnType<typeof population>, loadedTaintRuleIds: string[] = []) => ({
    applicability: { status: "examined" as const, evidence: "loaded-rules-and-scanned-paths" as const, population: applicabilityPopulation },
    diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: loadedRuleIds, loadedTaintRuleCandidates: loadedTaintRuleIds, ruleAttribution: "unavailable-family-candidates-only" as const },
  });
  const family = (input: { ordinal: number; id: string; sourceKind: "registry-pack" | "local-config"; sourceId: string; configSha256: string; ruleIds: string[]; argv: string[] }) => {
    const applicabilityPopulation = population(input.configSha256, input.ruleIds);
    const semantic = { argv: input.argv, loadedRuleIds: input.ruleIds, resultCount: 1, resultsSha256: digest, scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, ...receiptEvidence(input.ruleIds, applicabilityPopulation) };
    const attempts = [{ status: "succeeded" as const, attempt: 1, ...semantic, semanticSha256: createHash("sha256").update(stableFixture(semantic)).digest("hex") }];
    return { ...input, familyId: input.id, sourceConfigSha256: input.configSha256, ownedRuleIds: input.ruleIds, ownedTaintRuleIds: [], loadedRuleIds: input.ruleIds, loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, excludedRuleIds: [], applicabilityPopulation, semanticObjectSha256: undefined as string | undefined, topology: "single-command-v1" as const, mergeAlgorithm: "single-command-v1" as const, partitions: [], verification: "single" as const, status: "succeeded" as const, attempts };
  };
  const injectionRuleIds = ["harvey-log-injection", ...Array.from({ length: 29 }, (_, index) => `harvey-injection-${index}`)].sort();
  const selector = { extensions: ["js", "jsx", "ts", "tsx"] as ["js", "jsx", "ts", "tsx"], lowerExclusiveBytes: 81920 as const, upperExclusiveBytes: 1000000 as const, excludedDirectories: [".git", "node_modules"] as [".git", "node_modules"], order: "posix-relative-path" as const };
  const routingManifest = { entries: [], sha256: createHash("sha256").update(stableFixture({ selector, entries: [] })).digest("hex") };
  const partitions = [
    { ordinal: 0, id: "log-remainder", component: "log-remainder" as const, target: "<SEMGREP_ROUTING_VIEW:remainder>" as const, configSha256: "c".repeat(64), ownedRuleIds: ["harvey-log-injection"], ownedTaintRuleIds: ["harvey-log-injection"], argv: ["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1", "--config", "log", "--timeout", "0"] },
    { ordinal: 1, id: "complement", component: "complement" as const, target: "<SEMGREP_TARGET_ROOT>" as const, configSha256: "d".repeat(64), ownedRuleIds: injectionRuleIds.filter((id) => id !== "harvey-log-injection"), ownedTaintRuleIds: [], argv: ["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1", "--config", "complement", "--timeout", "0"] },
  ];
  const injectionPopulation = population("b".repeat(64), injectionRuleIds);
  const injectionAttempts = [1, 2].map((attempt) => {
    const components = partitions.map((partition) => {
      const loadedTaintRuleIds = partition.ownedTaintRuleIds.filter((id) => partition.ownedRuleIds.includes(id));
      const semantic = { argv: partition.argv, loadedRuleIds: partition.ownedRuleIds, resultCount: 1, resultsSha256: digest, scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [], ...receiptEvidence(partition.ownedRuleIds, injectionPopulation, loadedTaintRuleIds) };
      return { status: "succeeded" as const, ordinal: partition.ordinal, id: partition.id, component: partition.component, target: partition.target, configSha256: partition.configSha256, ownedRuleIds: partition.ownedRuleIds, ownedTaintRuleIds: partition.ownedTaintRuleIds, ...semantic, semanticSha256: createHash("sha256").update(stableFixture(semantic)).digest("hex") };
    });
    const semantic = { argv: ["<SEMGREP_ROUTED_SEQUENCE:log-remainder,complement>", "<SEMGREP_MERGE:canonical-routed-semgrep-family-output-v1>"], loadedRuleIds: injectionRuleIds, resultCount: 1, resultsSha256: digest, scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: ["harvey-log-injection"], taintCoverage: "no-timeout-observed" as const, ...receiptEvidence(injectionRuleIds, injectionPopulation, ["harvey-log-injection"]), components };
    return { status: "succeeded" as const, attempt, ...semantic, semanticSha256: createHash("sha256").update(stableFixture(semantic)).digest("hex") };
  });
  const injection = { ordinal: 1, id: "local-injection", familyId: "local-injection", sourceKind: "local-config" as const, sourceId: "injection.yml", sourceConfigSha256: "b".repeat(64), configSha256: "b".repeat(64), ruleIds: injectionRuleIds, ownedRuleIds: injectionRuleIds, ownedTaintRuleIds: ["harvey-log-injection"], loadedRuleIds: injectionRuleIds, loadedTaintRuleIds: ["harvey-log-injection"], taintCoverage: "no-timeout-observed" as const, excludedRuleIds: [], applicabilityPopulation: injectionPopulation, semanticObjectSha256: undefined as string | undefined, selector, routingManifest, argv: ["<SEMGREP_ROUTED_SEQUENCE:log-remainder,complement>", "<SEMGREP_MERGE:canonical-routed-semgrep-family-output-v1>"], topology: "rule-and-size-routed-file-capsule-v2" as const, mergeAlgorithm: "canonical-routed-semgrep-family-output-v1" as const, partitions, verification: "paired-topology-exact" as const, status: "succeeded" as const, attempts: injectionAttempts };
  const families = [
    family({ ordinal: 0, id: "registry-0", sourceKind: "registry-pack", sourceId: "p/typescript", configSha256: digest, ruleIds: ["registry-rule"], argv: ["--x-parmap", "-j", "9", "--timeout", "0"] }),
    injection,
  ];
  const ownership = families.map((entry) => ({
    ordinal: entry.ordinal,
    id: entry.id,
    sourceKind: entry.sourceKind,
    sourceId: entry.sourceId,
    sourceConfigSha256: entry.sourceConfigSha256,
    configSha256: entry.configSha256,
    ownedRuleIds: entry.ownedRuleIds,
    ownedTaintRuleIds: entry.ownedTaintRuleIds,
    excludedRuleIds: entry.excludedRuleIds,
    semanticObjectSha256: entry.semanticObjectSha256,
    selector: "selector" in entry ? entry.selector : undefined,
    routingManifest: "routingManifest" in entry ? entry.routingManifest : undefined,
    topology: entry.topology,
    mergeAlgorithm: entry.mergeAlgorithm,
    partitions: entry.partitions,
    verification: entry.verification,
    applicabilityPopulation: entry.applicabilityPopulation,
  }));
  return { schema: 10 as const, timeoutPolicy: "fixpoint-family-not-assessed-v1" as const, status: "succeeded" as const, strategy: "globally-owned-partitioned-families" as const, ownershipSha256: createHash("sha256").update(stableFixture(ownership)).digest("hex"), families };
}

function semgrepPartialExecutionFixture() {
  const successful = semgrepExecutionFixture();
  const family = successful.families[0]!;
  const applicability = { status: "not-assessed" as const, evidence: "engine-empty-with-candidates" as const, population: family.applicabilityPopulation, reason: "Semgrep returned an empty examined-path envelope despite independently enumerated target candidates.", provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"], falsifier: "Rerun with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population." };
  const semantic = { argv: family.argv, loadedRuleIds: [], resultCount: 0, resultsSha256: digest, scanned: [], skipped: [], skippedRules: [], errors: [], loadedTaintRuleIds: [], taintCoverage: "no-timeout-observed" as const, applicability, diagnosticCensus: { errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [], fixpointTimeoutRecords: [], fixpointTimeoutPaths: [], loadedRuleCandidates: [], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only" as const } };
  const assessment = { ...family, status: "not-assessed" as const, reusable: false, loadedRuleIds: [], loadedTaintRuleIds: [], applicability, attempts: [{ status: "succeeded" as const, attempt: 1, ...semantic, semanticSha256: createHash("sha256").update(stableFixture(semantic)).digest("hex") }] };
  return { ...successful, status: "partial" as const, families: [assessment, ...successful.families.slice(1)] };
}

function artifact(side: CurrentMechanicalExecutionArtifact["side"]): CurrentMechanicalExecutionArtifact {
  return {
    schema: 3,
    kind: "current-mechanical-execution",
    population: CURRENT_MECHANICAL_POPULATION,
    side,
    executionId: `${side}:1/1:fixture`,
    headCommit: "c".repeat(40),
    harnessSha256: digest,
    commands: [side === "hosted-producer" ? "pnpm corpus-drift" : "pnpm replay:current-mechanical"],
    options: { skipNetworkChecks: true, skipBundleScan: true, advisoryMode: "snapshot", phaseCache: side === "hosted-producer" ? "hosted-content-addressed" : "off", bundleDir: null, handrolledIndicators: false, authGuards: [] },
    targetPinsSha256: currentTargetPinsSha256([target]),
    allTargets: [target],
    semgrepRegistry: { schema: 1, aggregateSha256: packAggregate, files: Array.from({ length: 6 }, (_, ordinal) => ({ ordinal, name: `${ordinal}-${REGISTRY_PACKS[ordinal]!.replaceAll("/", "-")}.yml`, bytes: packBody.byteLength, sha256: packDigest, bodyBase64: packBody.toString("base64") })) },
    runtime: { node: "v24", platform: "linux", arch: "x64", semgrep: "1", gitleaks: "1" },
    shard: { index: 1, count: 1 },
    targets: {
      target: {
        slug: "target", repo: target.repo, pin: target.commit, checkoutHead: target.commit, checkoutTree: digest,
        preparedTreeSha256: digest, gitVersion: "git version 2.54.0", preparation: CURRENT_MECHANICAL_PREPARATION, removedVendoredSubtrees: ["vendor/reference"],
        emptyGitlinks: [{ path: "apps/web/app/(marketing)", object: "f".repeat(40), representation: "empty-directory" }],
        captureBeforeInstall: true, installMutationAtCapture: false, skipBundleScan: true,
        bundleDigest: digestParts(["bundle-pinned-off-v1"]),
        advisorySha256: digest, advisoryVersion: "osv-1", secretCandidateIdentity: digest,
        findings: [structuredClone(finding)],
        producers: [{ detector: "producer", phase: "structural-ast", order: 1, module: "M1", unitsExamined: 1, examinedUnitIdentities: [{ producer: "producer", kind: "target-path", identity: "a.ts" }], examinedUnitDigest: mechanicalExaminedUnitDigest([{ producer: "producer", kind: "target-path", identity: "a.ts" }]), findings: 1, durationMs: 1, status: "ran" }],
        context: { filesPresent: 1 } as never,
        executionPlan: {
          schema: 1,
          phases: MECHANICAL_PHASES,
          implementation: { semgrep: digest },
          externalInputs: { semgrep: { semgrep: "1", node: "v24", options: "pinned" } },
          semgrep: semgrepExecutionFixture(),
        },
        cachePolicy: { schema: 1, mode: side === "hosted-producer" ? "hosted-content-addressed" : "independent-cold-off", namespaceSha256: side === "hosted-producer" ? "d".repeat(64) : "e".repeat(64), emptyNamespaceVerified: side === "independent-replay", producerArtifactsAllowed: side === "hosted-producer" },
        semgrepDiagnostics: { schema: 4, errors: [], skipped: [], sha256: diagnosticDigest },
      },
    },
  };
}

function expectDifference(mutate: (value: CurrentMechanicalExecutionArtifact) => void, message: RegExp): void {
  const producer = artifact("hosted-producer");
  const replay = structuredClone(artifact("independent-replay"));
  mutate(replay);
  expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(message);
}

function rehashAttempt(attempt: SemgrepCommandSemanticReceipt | SemgrepPartitionSemanticReceipt): void {
  const semantic = Object.fromEntries(Object.entries(attempt).filter(([key]) => ![
    "status", "attempt", "semanticSha256", "ordinal", "id", "component", "target", "configSha256", "ownedRuleIds", "ownedTaintRuleIds", "route", "capsule",
  ].includes(key)));
  attempt.semanticSha256 = createHash("sha256").update(stableFixture(semantic)).digest("hex");
}

function timeoutRow(path: string, namespace: string): SemgrepFixpointTimeout {
  return {
    error_type: "Fixpoint timeout", severity: "warn",
    message: `Fixpoint timeout while performing taint analysis at ${path}:1:0 [rules: 1, first: ${namespace}.harvey-log-injection]`,
    location: { path, start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
  };
}

function setTimeoutEvidence(attempt: SemgrepCommandSemanticReceipt | SemgrepPartitionSemanticReceipt, records: SemgrepFixpointTimeout[]): void {
  attempt.diagnosticCensus.fixpointTimeoutRecords = records;
  attempt.diagnosticCensus.fixpointTimeoutPaths = [...new Set(records.map((record) => record.location.path))].sort();
  if ("taintCoverage" in attempt) attempt.taintCoverage = records.length > 0 ? "not-assessed" : "no-timeout-observed";
  rehashAttempt(attempt);
}

function partialArtifactWithTimeouts(side: CurrentMechanicalExecutionArtifact["side"]): CurrentMechanicalExecutionArtifact {
  const value = artifact(side);
  value.targets.target!.executionPlan.semgrep = semgrepPartialExecutionFixture();
  const family = value.targets.target!.executionPlan.semgrep.families[1]!;
  family.taintCoverage = "not-assessed";
  // The retained hosted run had distinct config-root namespaces and one fewer timeout
  // path in the replay's routed component, while both sides disclosed incomplete taint.
  const namespace = side === "hosted-producer" ? "harvey-corpus-phase-cache.shard1.semgrep-owned-configs" : "tmp.harvey-current-replay-target.fixture.semgrep-owned-configs";
  const records = [timeoutRow("<SEMGREP_TARGET_ROOT>/a.ts", namespace)];
  if (side === "hosted-producer") records.push(timeoutRow("<SEMGREP_TARGET_ROOT>/b.ts", namespace));
  for (const attempt of family.attempts) {
    setTimeoutEvidence(attempt.components![0]!, records);
    setTimeoutEvidence(attempt, records);
  }
  value.targets.target!.findings.push(...semgrepTaintNotAssessedFindings(value.targets.target!.executionPlan.semgrep));
  value.targets.target!.producers[0]!.findings = value.targets.target!.findings.length;
  return value;
}

describe("fresh current mechanical producer ↔ replay readiness", () => {
  it("accepts only a complete canonical Semgrep pack receipt before byte decoding", () => {
    const valid = structuredClone(artifact("hosted-producer").semgrepRegistry);
    expect(() => assertSemgrepPackReceipt(valid, "valid fixture")).not.toThrow();

    const cases: Array<[string, unknown]> = [
      ["missing receipt object", null],
      ["non-array file population", { ...valid, files: {} }],
      ["short file population", { ...valid, files: valid.files.slice(0, -1) }],
      ["non-object file", { ...valid, files: [null, ...valid.files.slice(1)] }],
      ["array coerced by Buffer", { ...valid, files: [{ ...valid.files[0]!, bodyBase64: [...packBody] }, ...valid.files.slice(1)] }],
      ["Buffer-shaped JSON", { ...valid, files: [{ ...valid.files[0]!, bodyBase64: { type: "Buffer", data: [...packBody] } }, ...valid.files.slice(1)] }],
      ["noncanonical base64", { ...valid, files: [{ ...valid.files[0]!, bodyBase64: `${valid.files[0]!.bodyBase64}\n` }, ...valid.files.slice(1)] }],
      ["over-bound encoded body", { ...valid, files: [{ ...valid.files[0]!, bodyBase64: "A".repeat(Math.ceil(REGISTRY_PACK_FETCH_POLICY.maxResponseBytes / 3) * 4 + 1) }, ...valid.files.slice(1)] }],
      ["reordered file", { ...valid, files: [valid.files[1]!, valid.files[0]!, ...valid.files.slice(2)] }],
      ["duplicate file", { ...valid, files: [valid.files[0]!, valid.files[0]!, ...valid.files.slice(2)] }],
      ["wrong byte count", { ...valid, files: [{ ...valid.files[0]!, bytes: valid.files[0]!.bytes + 1 }, ...valid.files.slice(1)] }],
      ["wrong file digest", { ...valid, files: [{ ...valid.files[0]!, sha256: "0".repeat(64) }, ...valid.files.slice(1)] }],
      ["wrong aggregate", { ...valid, aggregateSha256: "0".repeat(64) }],
    ];
    for (const [label, receipt] of cases) expect(() => assertSemgrepPackReceipt(receipt, label)).toThrow();
  });

  it("retains a valid partial Semgrep family outcome instead of requiring a fabricated all-success execution", () => {
    const partial = artifact("hosted-producer");
    partial.targets.target!.executionPlan.semgrep = semgrepPartialExecutionFixture();
    expect(mergeCurrentMechanicalShards([partial], "partial producer").targets.target!.executionPlan.semgrep.status).toBe("partial");
  });

  it("requires schema 3 target-bound Git provenance and rejects legacy aggregate-only receipts", () => {
    const legacy = artifact("hosted-producer") as unknown as { schema: number; runtime: Record<string, string>; targets: Record<string, { gitVersion?: string }> };
    legacy.schema = 2;
    legacy.runtime.git = legacy.targets.target!.gitVersion!;
    delete legacy.targets.target!.gitVersion;
    expect(() => mergeCurrentMechanicalShards([legacy as unknown as CurrentMechanicalExecutionArtifact], "legacy producer")).toThrow(/not a current mechanical execution artifact/);

    const missing = artifact("hosted-producer");
    delete (missing.targets.target! as { gitVersion?: string }).gitVersion;
    expect(() => mergeCurrentMechanicalShards([missing], "missing provenance")).toThrow(/Git materialization provenance is missing/);
  });

  it("wires the required aggregate to shared bytes and two fresh sides without claiming historical proof", () => {
    const workflow = readFileSync(new URL("../.github/workflows/corpus-drift.yml", import.meta.url), "utf8");
    const producer = readFileSync(new URL("./cli/corpus-drift.ts", import.meta.url), "utf8");
    const replay = readFileSync(new URL("./cli/replay-current-mechanical.ts", import.meta.url), "utf8");
    expect(workflow).toContain("prepare-current-inputs:");
    expect(workflow).toContain("name: current-mechanical-semgrep-pack");
    expect(workflow).toContain("HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE: reuse");
    expect(workflow).toContain("current-replay:");
    expect(workflow).toContain("needs: [prepare-current-inputs, shard, current-replay]");
    expect(workflow).toContain("Current registry producer ↔ independent replay equivalence/readiness");
    expect(workflow).toContain("NOT #1851.6/.7 historical manual→registry proof");
    expect(workflow).not.toContain("Old orchestrator → registry");
    expect(workflow).not.toContain("validate:mechanical-corpus-parity");
    expect(producer).toContain("const scanDir = prepared.scanDir");
    expect(producer).toContain("targetMechanicalPlan(target, prepared!, targetPhaseCacheDir)");
    expect(producer.match(/scriptArgs: \[options\.targetDir(?:, "--detect-only")?\]/g)).toHaveLength(3);
    expect(producer).toContain("installTargetDeps(scanDir, target.m8?.installFlags ?? [], {");
    expect(producer).toContain("targetTree: targetTreeIdentity");
    expect(producer).toContain("dependencyPreparation }");
    expect(producer).toContain("runMutationScan(target.slug, scanDir, target.m8, dependencyPreparation)");
    expect(producer).toContain("join(scanDir, m5Root)");
    expect(producer).toContain("join(scanDir, target.schemaPath)");
    expect(producer).toContain("const semgrepOutcome = mechanicalRun.semgrepOutcome;");
    expect(producer).toContain("semgrep: semgrepOutcome");
    expect(producer).not.toContain("mechanicalRun.semgrepExecution");
    expect(replay).toContain("const semgrepOutcome = result.semgrepOutcome;");
    expect(replay).toContain("semgrep: semgrepOutcome");
    expect(replay).not.toContain("result.semgrepExecution");
  });

  it("accepts two distinct exact-head executions and ignores duration/cache status only", () => {
    const producer = artifact("hosted-producer");
    const replay = artifact("independent-replay");
    replay.targets.target!.gitVersion = "git version 2.55.0";
    replay.targets.target!.producers[0]!.durationMs = 99;
    replay.targets.target!.producers[0]!.status = "cached";
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).not.toThrow();
  });

  it("compares invocation-specific timeout evidence without changing either full partial outcome", () => {
    const producer = partialArtifactWithTimeouts("hosted-producer");
    const replay = partialArtifactWithTimeouts("independent-replay");
    const before = structuredClone({ producer, replay });
    expect(producer.targets.target!.executionPlan).not.toEqual(replay.targets.target!.executionPlan);
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).not.toThrow();
    expect({ producer, replay }).toEqual(before);
    for (const value of [producer, replay]) {
      const merged = mergeCurrentMechanicalShards([value], value.side);
      expect(merged.targets.target!.executionPlan.semgrep).toEqual(value.targets.target!.executionPlan.semgrep);
      expect(merged.targets.target!.executionPlan.semgrep.status).toBe("partial");
      expect(merged.targets.target!.executionPlan.semgrep.families[0]).toMatchObject({
        status: "not-assessed", reusable: false,
        applicability: {
          reason: "Semgrep returned an empty examined-path envelope despite independently enumerated target candidates.",
          provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"],
          falsifier: "Rerun with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population.",
        },
      });
    }
  });

  it("runs the shipping CLI with the explicit receipt-bound telemetry exception and retains raw artifacts", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-readiness-disclosure-cli-"));
    try {
      const paths = ["hosted-producer", "independent-replay"].map((side) => {
        const path = join(root, `${side}.json`);
        const bytes = JSON.stringify(partialArtifactWithTimeouts(side as CurrentMechanicalExecutionArtifact["side"]));
        writeFileSync(path, bytes);
        return { path, bytes };
      });
      const output = execFileSync(process.execPath, [
        "--import", "tsx", new URL("./cli/validate-current-mechanical-readiness.ts", import.meta.url).pathname,
        "--producer", paths[0]!.path, "--replay", paths[1]!.path,
      ], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      expect(output).toContain("EQUIVALENCE PASS");
      expect(output).toContain("Only raw timeout telemetry and its exactly receipt-bound generated taint-disclosure census may differ");
      expect(output).toContain("partial assessments remain partial");
      expect(output).not.toContain("match field-for-field");
      paths.forEach(({ path, bytes }) => { expect(readFileSync(path, "utf8")).toBe(bytes); });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("requires every generated taint disclosure to bind exactly to its own complete receipt", () => {
    const mutations: Array<[string, (row: Finding) => void]> = [
      ["arbitrary evidence", (row) => { row.evidence += " unbound additional assertion"; }],
      ["count without own receipt", (row) => { row.evidence = row.evidence.replace("1 raw fixpoint", "99 raw fixpoint"); }],
      ["path without own receipt", (row) => { row.evidence = row.evidence.replace("<SEMGREP_TARGET_ROOT>/a.ts", "<SEMGREP_TARGET_ROOT>/forged.ts"); }],
      ["assessment reason", (row) => { row.evidence = row.evidence.replace("did not complete", "completed successfully"); }],
      ["rule candidates", (row) => { row.evidence = row.evidence.replace("harvey-log-injection", "forged-rule"); }],
      ["scope digest", (row) => { row.evidence = row.evidence.replace(createHash("sha256").update(stableFixture(["<SEMGREP_TARGET_ROOT>/a.ts"])).digest("hex"), "f".repeat(64)); }],
      ["title", (row) => { row.title = "Taint analysis passed"; }],
      ["severity", (row) => { row.severity = "Low"; }],
      ["status", (row) => { row.status = "Fixed"; }],
      ["location", (row) => { row.location = "different.ts:1"; }],
      ["impact", (row) => { row.impact = "No coverage limitation"; }],
      ["fix", (row) => { row.fix = "No rerun required"; }],
      ["okWhen", (row) => { row.okWhen = "Timeouts are always acceptable"; }],
      ["notOkWhen", (row) => { row.notOkWhen = "Never"; }],
    ];
    for (const [label, mutate] of mutations) {
      const value = partialArtifactWithTimeouts("independent-replay");
      const row = value.targets.target!.findings[1]!;
      const before = structuredClone(row);
      mutate(row);
      expect(row, label).not.toEqual(before);
      expect(() => mergeCurrentMechanicalShards([value], label), label).toThrow(/receipt-bound taint disclosure/);
    }
  });

  it("rejects missing, duplicate, forged and relocated taint disclosure rows", () => {
    const mutations: Array<(value: CurrentMechanicalExecutionArtifact) => void> = [
      (value) => { value.targets.target!.findings.pop(); },
      (value) => { value.targets.target!.findings.push(structuredClone(value.targets.target!.findings[1]!)); },
      (value) => { value.targets.target!.findings[1]!.id = "SEM-TAINT-NA-unbound-family"; },
      (value) => { value.targets.target!.findings[0]!.id = "SEM-TAINT-NA-prefix-only-forgery"; },
    ];
    for (const mutate of mutations) {
      const value = partialArtifactWithTimeouts("independent-replay");
      mutate(value);
      expect(() => mergeCurrentMechanicalShards([value], "invalid taint population")).toThrow(/receipt-bound taint disclosure population\/order/);
    }
    const producer = partialArtifactWithTimeouts("hosted-producer");
    const replay = partialArtifactWithTimeouts("independent-replay");
    replay.targets.target!.findings.reverse();
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/ordered raw mechanical finding/);
  });

  it("binds multiple taint disclosure rows to the validated family order", () => {
    const value = artifact("independent-replay");
    const execution = value.targets.target!.executionPlan.semgrep;
    const registry = execution.families[0]!;
    registry.ownedTaintRuleIds = ["registry-rule"];
    registry.loadedTaintRuleIds = ["registry-rule"];
    for (const family of execution.families) {
      family.taintCoverage = "not-assessed";
      for (const attempt of family.attempts) {
        attempt.loadedTaintRuleIds = family.loadedTaintRuleIds;
        attempt.diagnosticCensus.loadedTaintRuleCandidates = family.loadedTaintRuleIds;
        const records = [timeoutRow("<SEMGREP_TARGET_ROOT>/a.ts", family.id)];
        if (attempt.components) setTimeoutEvidence(attempt.components[0]!, records);
        setTimeoutEvidence(attempt, records);
      }
    }
    const ownershipKeys = ["ordinal", "id", "sourceKind", "sourceId", "sourceConfigSha256", "configSha256", "ownedRuleIds", "ownedTaintRuleIds", "excludedRuleIds", "semanticObjectSha256", "selector", "routingManifest", "topology", "mergeAlgorithm", "partitions", "verification", "applicabilityPopulation"];
    execution.ownershipSha256 = createHash("sha256").update(stableFixture(execution.families.map((family) => Object.fromEntries(ownershipKeys.map((key) => [key, family[key as keyof typeof family]]))))).digest("hex");
    value.targets.target!.findings.push(...semgrepTaintNotAssessedFindings(execution));
    expect(value.targets.target!.findings).toHaveLength(3);
    expect(() => mergeCurrentMechanicalShards([value], "correct family order")).not.toThrow();
    value.targets.target!.findings = [finding, value.targets.target!.findings[2]!, value.targets.target!.findings[1]!];
    expect(() => mergeCurrentMechanicalShards([value], "reordered disclosures")).toThrow(/receipt-bound taint disclosure population\/order/);
  });

  it("rejects material taint receipt changes after coherently regenerating the own disclosure", () => {
    for (const field of ["result-digest", "result-count", "scanned", "errors", "skipped"]) {
      const producer = partialArtifactWithTimeouts("hosted-producer");
      const replay = partialArtifactWithTimeouts("independent-replay");
      for (const attempt of replay.targets.target!.executionPlan.semgrep.families[1]!.attempts) {
        if (field === "result-digest") attempt.resultsSha256 = "f".repeat(64);
        if (field === "result-count") attempt.resultCount += 1;
        if (field === "scanned") attempt.scanned = ["<SEMGREP_TARGET_ROOT>/different.ts"];
        if (field === "errors") {
          attempt.errors = [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", message: "different error" }];
          attempt.diagnosticCensus.errorRecords = attempt.errors;
          attempt.diagnosticCensus.errorPaths = ["<SEMGREP_TARGET_ROOT>/a.ts"];
        }
        if (field === "skipped") {
          attempt.skipped = [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", reason: "different skip" }];
          attempt.diagnosticCensus.skippedRecords = attempt.skipped;
          attempt.diagnosticCensus.skippedPaths = ["<SEMGREP_TARGET_ROOT>/a.ts"];
        }
        rehashAttempt(attempt);
      }
      replay.targets.target!.findings = [finding, ...semgrepTaintNotAssessedFindings(replay.targets.target!.executionPlan.semgrep)];
      expect(() => mergeCurrentMechanicalShards([replay], field)).not.toThrow();
      expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/execution-plan/);
    }
  });

  it("keeps ordinary findings strict beside valid receipt-bound taint disclosures", () => {
    const mutations: Array<(row: Finding) => void> = [
      (row) => { row.evidence = "different ordinary evidence"; },
      (row) => { row.title = "different ordinary title"; },
      (row) => { row.status = "Fixed"; },
      (row) => { row.severity = "High"; },
      (row) => { row.location = "different.ts:2"; },
    ];
    for (const mutate of mutations) {
      const producer = partialArtifactWithTimeouts("hosted-producer");
      const replay = partialArtifactWithTimeouts("independent-replay");
      mutate(replay.targets.target!.findings[0]!);
      expect(() => mergeCurrentMechanicalShards([replay], "valid ordinary row")).not.toThrow();
      expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/ordered raw mechanical finding/);
    }
  });

  it("keeps timeout presence material at both family and routed-component scope", () => {
    const producer = partialArtifactWithTimeouts("hosted-producer");
    const replay = partialArtifactWithTimeouts("independent-replay");
    const family = replay.targets.target!.executionPlan.semgrep.families[1]!;
    family.taintCoverage = "no-timeout-observed";
    for (const attempt of family.attempts) {
      setTimeoutEvidence(attempt.components![0]!, []);
      setTimeoutEvidence(attempt, []);
    }
    replay.targets.target!.findings = [finding];
    replay.targets.target!.producers[0]!.findings = 1;
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/execution-plan/);

    const componentReplay = partialArtifactWithTimeouts("independent-replay");
    for (const attempt of componentReplay.targets.target!.executionPlan.semgrep.families[1]!.attempts) {
      const records = attempt.diagnosticCensus.fixpointTimeoutRecords;
      setTimeoutEvidence(attempt.components![0]!, []);
      setTimeoutEvidence(attempt.components![1]!, records);
      rehashAttempt(attempt);
    }
    expect(() => compareCurrentMechanicalExecutions(producer, componentReplay)).toThrow(/execution-plan/);
  });

  it("validates raw attempt and component identities before projecting their timeout evidence", () => {
    for (const component of [false, true]) {
      const producer = partialArtifactWithTimeouts("hosted-producer");
      const replay = partialArtifactWithTimeouts("independent-replay");
      const attempt = replay.targets.target!.executionPlan.semgrep.families[1]!.attempts[0]!;
      const receipt = component ? attempt.components![0]! : attempt;
      receipt.diagnosticCensus.fixpointTimeoutRecords[0]!.message += " unbound evidence";
      expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/execution-plan/);
    }
  });

  it("requires well-formed timeout rows and truthful family coverage before comparison", () => {
    const mutations: Array<(attempt: SemgrepCommandSemanticReceipt) => void> = [
      (attempt) => { attempt.diagnosticCensus.fixpointTimeoutRecords[0]!.message = ""; },
      (attempt) => { attempt.diagnosticCensus.fixpointTimeoutRecords[0]!.location.start.line = 0; },
      (attempt) => { Object.assign(attempt.diagnosticCensus.fixpointTimeoutRecords[0]!, { unexpected: "unclassified evidence" }); },
      (attempt) => { attempt.taintCoverage = "no-timeout-observed"; },
      (attempt) => {
        setTimeoutEvidence(attempt.components![0]!, []);
        setTimeoutEvidence(attempt, []);
        attempt.taintCoverage = "not-assessed";
      },
      (attempt) => { setTimeoutEvidence(attempt, []); },
      (attempt) => { setTimeoutEvidence(attempt.components![0]!, []); },
    ];
    for (const mutate of mutations) {
      const value = partialArtifactWithTimeouts("independent-replay");
      const family = value.targets.target!.executionPlan.semgrep.families[1]!;
      for (const attempt of family.attempts) {
        mutate(attempt);
        attempt.components!.forEach(rehashAttempt);
        rehashAttempt(attempt);
      }
      family.taintCoverage = family.attempts[0]!.taintCoverage;
      expect(() => mergeCurrentMechanicalShards([value], "malformed timeout receipt")).toThrow(/timeout|coverage/);
    }
  });

  // #1368: the readiness consumer, held to the SHARED boundary. Readiness runs
  // assertSemgrepExecutionOutcomeReceipt before its own timeout projection, so these assert the
  // shared validator's reason — removing the shared validation turns every row red even where the
  // readiness-local check would still reject the receipt for a different reason.
  it.each([
    ["parent: empty message", (attempt: SemgrepCommandSemanticReceipt) => { attempt.diagnosticCensus.fixpointTimeoutRecords[0]!.message = ""; }, /timeout record is malformed/],
    ["parent: zero-line span", (attempt: SemgrepCommandSemanticReceipt) => { attempt.diagnosticCensus.fixpointTimeoutRecords[0]!.location.start.line = 0; }, /timeout record is malformed/],
    ["component: unknown key", (attempt: SemgrepCommandSemanticReceipt) => { Object.assign(attempt.components![0]!.diagnosticCensus.fixpointTimeoutRecords[0]!, { unexpected: "unclassified" }); }, /timeout record is malformed/],
    ["component: zero-offset end column", (attempt: SemgrepCommandSemanticReceipt) => { attempt.components![0]!.diagnosticCensus.fixpointTimeoutRecords[0]!.location.end.col = 0; }, /timeout record is malformed/],
    ["parent rows declared complete", (attempt: SemgrepCommandSemanticReceipt) => { attempt.taintCoverage = "no-timeout-observed"; }, /timeout census differs from its declared taint coverage assessment/],
    ["component rows dropped under a parent that keeps them", (attempt: SemgrepCommandSemanticReceipt) => { setTimeoutEvidence(attempt.components![0]!, []); }, /routed timeout census differs from the sum of its components/],
  ] as const)("the shared receipt boundary rejects a rehashed malformed or contradictory timeout census before comparison: %s", (_label, mutate, reason) => {
    const value = partialArtifactWithTimeouts("independent-replay");
    const family = value.targets.target!.executionPlan.semgrep.families[1]!;
    for (const attempt of family.attempts) {
      mutate(attempt);
      attempt.components!.forEach(rehashAttempt);
      rehashAttempt(attempt);
    }
    family.taintCoverage = family.attempts[0]!.taintCoverage;
    expect(() => assertSemgrepExecutionOutcomeReceipt(value.targets.target!.executionPlan.semgrep)).toThrow(reason);
    expect(() => mergeCurrentMechanicalShards([value], "malformed timeout receipt")).toThrow(reason);
    expect(() => compareCurrentMechanicalExecutions(partialArtifactWithTimeouts("hosted-producer"), value)).toThrow(reason);
  });

  it("CONTROL: valid generated partial receipts still pass the shared boundary and readiness merge", () => {
    const value = partialArtifactWithTimeouts("independent-replay");
    expect(() => assertSemgrepExecutionOutcomeReceipt(value.targets.target!.executionPlan.semgrep)).not.toThrow();
    expect(() => mergeCurrentMechanicalShards([value], "valid partial timeout receipt")).not.toThrow();
  });

  it("rejects material execution and partial-disclosure changes even with valid rebuilt receipt hashes", () => {
    const mutations: Array<(value: CurrentMechanicalExecutionArtifact) => void> = [
      (value) => { value.targets.target!.executionPlan.implementation.semgrep = "c".repeat(64); },
      (value) => { value.targets.target!.executionPlan.externalInputs.semgrep!.node = "different-node"; },
      (value) => {
        const family = value.targets.target!.executionPlan.semgrep.families[0]!;
        family.argv = [...family.argv, "--changed-flag"];
        family.attempts.forEach((attempt) => { attempt.argv = family.argv; rehashAttempt(attempt); });
      },
      ...["reason", "provenance", "falsifier"].map((key) => (value: CurrentMechanicalExecutionArtifact) => {
        const family = value.targets.target!.executionPlan.semgrep.families[0]!;
        if (family.status !== "not-assessed" || family.applicability.status !== "not-assessed") throw new Error("fixture must retain a not-assessed family");
        if (key === "reason") family.applicability.reason = "Changed assessment reason";
        if (key === "provenance") family.applicability.provenance = ["different evidence source"];
        if (key === "falsifier") family.applicability.falsifier = "Different rerun requirement";
        family.attempts.forEach((attempt) => { attempt.applicability = family.applicability; rehashAttempt(attempt); });
      }),
      ...["results", "scanned", "errors", "skipped", "skipped-rules"].map((field) => (value: CurrentMechanicalExecutionArtifact) => {
        for (const attempt of value.targets.target!.executionPlan.semgrep.families[0]!.attempts) {
          if (field === "results") attempt.resultsSha256 = "f".repeat(64);
          if (field === "scanned") attempt.scanned = ["<SEMGREP_TARGET_ROOT>/changed.ts"];
          if (field === "errors") {
            attempt.errors = [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", message: "changed error" }];
            attempt.diagnosticCensus.errorRecords = attempt.errors;
            attempt.diagnosticCensus.errorPaths = ["<SEMGREP_TARGET_ROOT>/a.ts"];
          }
          if (field === "skipped") {
            attempt.skipped = [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", reason: "changed skip" }];
            attempt.diagnosticCensus.skippedRecords = attempt.skipped;
            attempt.diagnosticCensus.skippedPaths = ["<SEMGREP_TARGET_ROOT>/a.ts"];
          }
          if (field === "skipped-rules") attempt.skippedRules = [{ ruleId: "registry-rule", reason: "changed skip" }];
          rehashAttempt(attempt);
        }
      }),
    ];
    for (const mutate of mutations) {
      const producer = partialArtifactWithTimeouts("hosted-producer");
      const replay = partialArtifactWithTimeouts("independent-replay");
      mutate(replay);
      expect(() => mergeCurrentMechanicalShards([replay], "individually valid replay")).not.toThrow();
      expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/execution-plan/);
    }
  });

  it("rejects same-count substitution, one-field mutation, reorder, add/remove, and duplicate", () => {
    expectDifference((value) => { value.targets.target!.findings[0] = { ...finding, id: "ROW-2", title: "ROW-2" }; }, /ordered raw mechanical finding/);
    expectDifference((value) => { value.targets.target!.findings[0]!.evidence = "one field changed"; }, /ordered raw mechanical finding/);
    expectDifference((value) => { value.targets.target!.findings.push({ ...finding, id: "ROW-2" }); value.targets.target!.findings.reverse(); }, /ordered raw mechanical finding/);
    expectDifference((value) => { value.targets.target!.findings.length = 0; }, /ordered raw mechanical finding/);
    expectDifference((value) => { value.targets.target!.findings.push(finding); }, /ordered raw mechanical finding/);
  });

  it("strictly compares the partition strategy, family order/membership, flags, and config bytes", () => {
    expectDifference((value) => { (value.targets.target!.executionPlan.semgrep as { schema: number }).schema = 4; }, /execution-plan|preparation/);
    expectDifference((value) => { (value.targets.target!.executionPlan.semgrep.families[1]! as unknown as { subpartitions: string[] }).subpartitions = ["invented-shard"]; }, /execution-plan|preparation/);
    expectDifference((value) => {
      const family = value.targets.target!.executionPlan.semgrep.families[0]!;
      value.targets.target!.executionPlan.semgrep.families = Array.from({ length: 22 }, (_, ordinal) => ({
        ...family,
        ordinal,
        id: `historical-subscan-${ordinal}`,
        familyId: `historical-subscan-${ordinal}`,
        sourceId: `historical-${ordinal}.yml`,
      }));
    }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.strategy = "monolithic" as "globally-owned-partitioned-families"; }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families.reverse().forEach((family, ordinal) => { family.ordinal = ordinal; }); }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families.pop(); }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[0]!.argv.push("--changed-flag"); }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.verification = "single"; }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[0]!.configSha256 = "c".repeat(64); }, /execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.topology = "single-command-v1"; }, /topology|execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.mergeAlgorithm = "single-command-v1"; }, /topology|execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.partitions[0]!.argv.push("--mutated"); }, /component|execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.partitions.pop(); }, /partition|execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.partitions[1]!.ownedRuleIds.push("harvey-log-injection"); }, /partition|execution-plan|preparation/);
    expectDifference((value) => { value.targets.target!.executionPlan.semgrep.families[1]!.attempts[0]!.components![0]!.resultsSha256 = "e".repeat(64); }, /semantic|execution-plan|preparation/);
  });

  it("requires actual successful semantics rather than a planned, failed, or population-swapped receipt", () => {
    expectDifference((value) => {
      const receipt = value.targets.target!.executionPlan.semgrep as unknown as { status?: string; families: Array<{ status?: string; attempts?: unknown[] }> };
      delete receipt.status;
      receipt.families.forEach((family) => { delete family.status; delete family.attempts; });
    }, /successful|execution-plan/);
    expectDifference((value) => {
      const family = value.targets.target!.executionPlan.semgrep.families[0]!;
      family.loadedRuleIds = ["substituted-rule"];
      family.attempts[0]!.loadedRuleIds = ["substituted-rule"];
      rehashAttempt(family.attempts[0]!);
    }, /successful|population|execution-plan/);
    const producer = artifact("hosted-producer");
    const replay = artifact("independent-replay");
    producer.targets.target!.executionPlan.semgrep.families[0]!.status = "failed" as "succeeded";
    replay.targets.target!.executionPlan.semgrep.families[0]!.status = "failed" as "succeeded";
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/successful|failed|execution-plan/);
  });

  it("strictly binds scanned, skipped-rule, result, and duplicate-error multiplicity in actual attempts", () => {
    expectDifference((value) => {
      const attempt = value.targets.target!.executionPlan.semgrep.families[0]!.attempts[0]!;
      attempt.scanned = ["<SEMGREP_TARGET_ROOT>/b.ts"];
      rehashAttempt(attempt);
    }, /execution-plan/);
    expectDifference((value) => {
      const attempt = value.targets.target!.executionPlan.semgrep.families[0]!.attempts[0]!;
      attempt.skippedRules = [{ ruleId: "registry-rule", reason: "not-applicable" }];
      rehashAttempt(attempt);
    }, /execution-plan/);
    expectDifference((value) => {
      const attempt = value.targets.target!.executionPlan.semgrep.families[0]!.attempts[0]!;
      attempt.resultsSha256 = "f".repeat(64);
      rehashAttempt(attempt);
    }, /execution-plan/);
    expectDifference((value) => {
      const attempt = value.targets.target!.executionPlan.semgrep.families[0]!.attempts[0]!;
      const duplicate = { path: "<SEMGREP_TARGET_ROOT>/a.ts", message: "same diagnostic twice" };
      attempt.errors = [duplicate, duplicate];
      rehashAttempt(attempt);
    }, /execution-plan/);
  });

  it("strictly compares complete ordered Semgrep errors and skipped paths", () => {
    const setDiagnostics = (value: CurrentMechanicalExecutionArtifact, errors: Array<{ path: string; message: string }>, skipped: Array<{ path: string; reason: string }>): void => {
      const payload = { errors, skipped };
      value.targets.target!.semgrepDiagnostics = { schema: 4, ...payload, sha256: createHash("sha256").update(stableFixture(payload)).digest("hex") };
    };
    expectDifference((value) => { setDiagnostics(value, [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", message: "substituted" }], []); }, /ordered Semgrep/);
    expectDifference((value) => { setDiagnostics(value, [], [{ path: "<SEMGREP_TARGET_ROOT>/a.ts", reason: "too large" }]); }, /ordered Semgrep/);
    const producer = artifact("hosted-producer");
    const replay = artifact("independent-replay");
    setDiagnostics(producer, [{ path: "a", message: "one" }, { path: "b", message: "two" }], []);
    setDiagnostics(replay, [{ path: "b", message: "two" }, { path: "a", message: "one" }], []);
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/ordered Semgrep/);
  });

  it("rejects cache namespace cross-use, producer artifact permission, and gitlink receipt drift", () => {
    expectDifference((value) => { value.targets.target!.cachePolicy.namespaceSha256 = "d".repeat(64); }, /cache namespaces overlap/);
    expectDifference((value) => { value.targets.target!.cachePolicy.producerArtifactsAllowed = true; }, /cache policy\/namespace/);
    expectDifference((value) => { value.targets.target!.emptyGitlinks = []; }, /empty-gitlink/);
    expectDifference((value) => { value.targets.target!.emptyGitlinks[0]!.object = "e".repeat(40); }, /empty-gitlink/);
    expectDifference((value) => { value.targets.target!.emptyGitlinks[0]!.path = "apps/web/other"; }, /empty-gitlink/);
    expectDifference((value) => { value.targets.target!.emptyGitlinks[0]!.representation = "missing" as "empty-directory"; }, /empty-gitlink/);
  });

  it("refuses a replay namespace containing any prior artifact", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-current-replay-namespace-"));
    try {
      const cacheDir = join(root, "cache");
      mkdirSync(cacheDir);
      writeFileSync(join(cacheDir, "producer-artifact.json"), "{}\n");
      expect(() => buildCurrentMechanicalPhasePlan({
        side: "independent-replay", repoRoot: new URL("..", import.meta.url).pathname, cacheDir,
        targetRevision: target.commit, targetTree: digest, advisoryDigest: digest, advisoryVersion: "osv-1", secretCandidateIdentity: digest,
        registry: { identity: digest, files: [] },
      })).toThrow(/namespace is not empty/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects examined-unit substitution/reorder and missing or duplicate producers", () => {
    expectDifference((value) => { value.targets.target!.producers[0]!.examinedUnitIdentities = [{ producer: "producer", kind: "target-path", identity: "b.ts" }]; value.targets.target!.producers[0]!.examinedUnitDigest = mechanicalExaminedUnitDigest(value.targets.target!.producers[0]!.examinedUnitIdentities); }, /exact examined-unit population/);
    expectDifference((value) => { value.targets.target!.producers[0]!.examinedUnitIdentities = [{ producer: "producer", kind: "semantic", identity: "b" }, { producer: "producer", kind: "semantic", identity: "a" }]; value.targets.target!.producers[0]!.unitsExamined = 2; value.targets.target!.producers[0]!.examinedUnitDigest = mechanicalExaminedUnitDigest(value.targets.target!.producers[0]!.examinedUnitIdentities); }, /exact examined-unit population/);
    expectDifference((value) => { value.targets.target!.producers.length = 0; }, /producer census is missing/);
    expectDifference((value) => { value.targets.target!.producers.push(structuredClone(value.targets.target!.producers[0]!)); }, /duplicate/);
  });

  it("rejects wrong head, pin, harness, missing target, changed Semgrep byte/tool, and self-comparison", () => {
    expectDifference((value) => { value.headCommit = "d".repeat(40); }, /different head/);
    expectDifference((value) => { value.harnessSha256 = "d".repeat(64); }, /different head/);
    expectDifference((value) => { value.allTargets[0]!.commit = "d".repeat(40); value.targetPinsSha256 = currentTargetPinsSha256(value.allTargets); value.targets.target!.pin = value.allTargets[0]!.commit; value.targets.target!.checkoutHead = value.allTargets[0]!.commit; }, /different head/);
    expectDifference((value) => { delete value.targets.target; }, /target population is empty/);
    expectDifference((value) => { value.semgrepRegistry.files[0]!.sha256 = "d".repeat(64); }, /bytes differ|different head/);
    expectDifference((value) => { value.runtime.semgrep = "changed"; }, /different head/);
    expectDifference((value) => { value.shard = { index: 1, count: 2 }; }, /different head/);
    const producer = artifact("hosted-producer");
    expect(() => compareCurrentMechanicalExecutions(producer, producer)).toThrow(/one real hosted producer/);
  });

  it("rejects dirty preparation: install-before-capture, retained vendored tree, or bundle-on", () => {
    expectDifference((value) => { value.targets.target!.captureBeforeInstall = false as true; }, /before install/);
    expectDifference((value) => { value.targets.target!.installMutationAtCapture = true as false; }, /before install/);
    expectDifference((value) => { value.targets.target!.removedVendoredSubtrees = []; }, /vendored-subtree/);
    expectDifference((value) => { value.targets.target!.skipBundleScan = false as true; }, /bundle input/);
  });

  it("rejects one-side, mixed, duplicate-index, and incomplete shard populations", () => {
    const left = artifact("hosted-producer");
    const second = structuredClone(left);
    left.shard = { index: 1, count: 2 };
    second.shard = { index: 1, count: 2 };
    second.executionId = "hosted-producer:1/2:second-fixture";
    expect(() => mergeCurrentMechanicalShards([left], "producer")).toThrow(/expected 2/);
    second.headCommit = "d".repeat(40);
    expect(() => mergeCurrentMechanicalShards([left, second], "producer")).toThrow(/mixed/);
    second.headCommit = left.headCommit;
    expect(() => mergeCurrentMechanicalShards([left, second], "producer")).toThrow(/index population/);
  });

  it("merges shards across hosted Git patch-level drift without weakening engine invariants", () => {
    const first = artifact("hosted-producer");
    const second = structuredClone(first);
    const otherTarget = { ...target, slug: "other", repo: "https://example.invalid/other.git", commit: "d".repeat(40) };
    const targetReceipts = {
      target: first.targets.target!,
      other: { ...structuredClone(first.targets.target!), slug: otherTarget.slug, repo: otherTarget.repo, pin: otherTarget.commit, checkoutHead: otherTarget.commit },
    };
    for (const [index, value] of [first, second].entries()) {
      value.allTargets = [target, otherTarget];
      value.targetPinsSha256 = currentTargetPinsSha256(value.allTargets);
      value.shard = { index: index + 1, count: 2 };
      value.executionId = `hosted-producer:${index + 1}/2:fixture`;
      value.targets = Object.fromEntries(
        shardTargets(value.allTargets.map((entry) => entry.slug), index + 1, 2)
          .map((slug) => [slug, targetReceipts[slug as keyof typeof targetReceipts]]),
      );
    }
    for (const receipt of Object.values(first.targets)) receipt.gitVersion = mixedRun.producerShards[0]!.gitVersion;
    for (const receipt of Object.values(second.targets)) receipt.gitVersion = mixedRun.producerShards[1]!.gitVersion;

    const merged = mergeCurrentMechanicalShards([first, second], "hosted receipts from run 32334325227");
    expect(Object.fromEntries(Object.entries(merged.targets).map(([slug, receipt]) => [slug, receipt.gitVersion]))).toEqual({
      other: "git version 2.54.0",
      target: "git version 2.55.0",
    });
    expect(Object.keys(merged.targets).sort()).toEqual(["other", "target"]);

    second.runtime.semgrep = "different-semgrep";
    expect(() => mergeCurrentMechanicalShards([first, second], "producer")).toThrow(/mixed engine\/input\/runtime/);
  });

  it("keeps exact mixed-run output drift fatal after accepting target-bound Git provenance", () => {
    const { producer: observedProducer, replay: observedReplay } = mixedRun.carbonCrossGit;
    expect(mixedRun.runId).toBe(32334325227);
    expect(mixedRun.commonRuntime).toEqual({
      node: "v24.19.0",
      platform: "linux",
      arch: "x64",
      semgrep: "1.164.0",
      gitleaks: "gitleaks version 8.30.1",
    });
    expect(mixedRun.producerShards.map(({ index, gitVersion }) => ({ index, gitVersion }))).toEqual([
      { index: 1, gitVersion: "git version 2.54.0" },
      { index: 2, gitVersion: "git version 2.55.0" },
      { index: 3, gitVersion: "git version 2.54.0" },
    ]);
    expect(mixedRun.producerShards.flatMap(({ targets }) => targets)).toEqual([
      "carbon",
      "proposit", "subscription-payments", "boxyhq", "launch-mvp", "saas-lite", "tanstack-com", "cravab", "flori-web",
      "multi-tenant-starter", "mvp-boilerplate", "ghostfolio", "rallly", "inbox-zero", "documenso", "supabase-security-labs", "effective",
    ]);
    expect(observedProducer.preparationSha256).toBe(observedReplay.preparationSha256);
    expect(observedProducer.executionPlanSha256).toBe(observedReplay.executionPlanSha256);
    expect(observedProducer.semgrepDiagnosticsSha256).toBe(observedReplay.semgrepDiagnosticsSha256);
    expect(observedProducer.findingsSha256).not.toBe(observedReplay.findingsSha256);
    expect(observedProducer.normalizedProducersSha256).not.toBe(observedReplay.normalizedProducersSha256);
    expect(observedReplay.findingCount - observedProducer.findingCount).toBe(1);
    expect(observedReplay.semgrepFindingCount - observedProducer.semgrepFindingCount).toBe(1);
    expect(observedReplay.uniqueFinding).toContain("harvey-log-injection@packages/database/supabase/functions/post-shipment/index.ts:1114");

    const producer = artifact("hosted-producer");
    const replay = artifact("independent-replay");
    producer.targets.target!.gitVersion = observedProducer.gitVersion;
    replay.targets.target!.gitVersion = observedReplay.gitVersion;
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).not.toThrow();
    replay.targets.target!.findings.push({ ...finding, id: "SEM-EXTRA", location: "packages/database/supabase/functions/post-shipment/index.ts:1114" });
    expect(() => compareCurrentMechanicalExecutions(producer, replay)).toThrow(/ordered raw mechanical finding/);
  });

  it("refuses dirty tracked or untracked harness inputs before producing an artifact", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-current-harness-"));
    try {
      mkdirSync(join(root, "src"));
      mkdirSync(join(root, "src", "nested"));
      mkdirSync(join(root, ".github", "workflows"), { recursive: true });
      writeFileSync(join(root, "src", "engine.ts"), "export const engine = 1;\n");
      writeFileSync(join(root, "src", "nested", "helper.ts"), "export const helper = 1;\n");
      writeFileSync(join(root, "package.json"), "{}\n");
      writeFileSync(join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
      writeFileSync(join(root, ".github", "workflows", "corpus-drift.yml"), "name: fixture\n");
      execFileSync("git", ["init", "-q"], { cwd: root });
      execFileSync("git", ["add", "."], { cwd: root });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture"], { cwd: root });
      expect(() => currentHarnessReceipt(root)).not.toThrow();
      writeFileSync(join(root, "src", "engine.ts"), "export const engine = 2;\n");
      expect(() => currentHarnessReceipt(root)).toThrow(/dirty or untracked/);
      execFileSync("git", ["checkout", "--", "src/engine.ts"], { cwd: root });
      writeFileSync(join(root, "src", "untracked.ts"), "export {};\n");
      expect(() => currentHarnessReceipt(root)).toThrow(/dirty or untracked/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("gives producer and replay the same manifest-pruned tree while retaining an empty inbox-zero gitlink", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-current-prepare-"));
    const source = join(root, "source");
    try {
      mkdirSync(join(source, "repos", "effect"), { recursive: true });
      writeFileSync(join(source, "package.json"), "{}\n");
      writeFileSync(join(source, "tracked.txt"), "pinned tracked content\n");
      writeFileSync(join(source, "run.sh"), "#!/bin/sh\nexit 0\n");
      chmodSync(join(source, "run.sh"), 0o755);
      symlinkSync("tracked.txt", join(source, "tracked-link"));
      writeFileSync(join(source, "malicious;$(touch should-not-exist)"), "safe filename\n");
      writeFileSync(join(source, "repos", "effect", "not-target.ts"), "export {};\n");
      execFileSync("git", ["init", "-q"], { cwd: source });
      execFileSync("git", ["add", "."], { cwd: source });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture"], { cwd: source });
      const gitlink = "8c92f838e2b4c6311c5b970d2b32635d36de9a24";
      const inboxZeroGitlink = "apps/web/app/(marketing)";
      execFileSync("git", ["update-index", "--add", "--cacheinfo", `160000,${gitlink},${inboxZeroGitlink}`], { cwd: source });
      execFileSync("git", ["update-index", "--add", "--cacheinfo", `160000,${gitlink},repos/reference-link`], { cwd: source });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "record uninitialized gitlinks"], { cwd: source });
      mkdirSync(join(source, inboxZeroGitlink), { recursive: true });
      mkdirSync(join(source, "repos", "reference-link"));
      const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: source, encoding: "utf8" }).trim();
      mkdirSync(join(root, "cache"));
      cpSync(source, join(root, "cache", "fixture__source"), { recursive: true, verbatimSymlinks: true });
      const producer = prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit, vendoredSubtrees: ["repos"] },
        checkoutDir: join(root, "checkout"),
        preparedDir: join(root, "prepared"),
        cloneCacheDir: join(root, "cache"),
        verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => {
          if (stage !== "checkout-validated") return;
          rmSync(join(checkoutDir, ".git", "objects", "pack"), { recursive: true, force: true });
          writeFileSync(join(checkoutDir, "repos", "reference-link", "unbound-but-excluded.ts"), "export {};\n");
        },
      });
      expect(producer.checkoutHead).toBe(commit);
      expect(producer.provenance.preparedExecutionRoot).toBe(realpathSync(producer.preparedDir));
      expect(producer.provenance.checkoutReceiptOnly).toMatchObject({ root: realpathSync(producer.checkoutDir), gitRoot: realpathSync(producer.checkoutDir), head: commit, clean: true });
      expect(existsSync(join(producer.preparedDir, "repos"))).toBe(false);
      expect(existsSync(join(producer.scanDir, "repos"))).toBe(false);
      expect(existsSync(join(producer.preparedDir, ".git"))).toBe(false);
      expect(existsSync(join(producer.preparedDir, inboxZeroGitlink))).toBe(true);
      expect(existsSync(join(producer.scanDir, inboxZeroGitlink))).toBe(true);
      expect(readRecursiveSafe(join(producer.preparedDir, inboxZeroGitlink))).toEqual([]);
      expect(readRecursiveSafe(join(producer.scanDir, inboxZeroGitlink))).toEqual([]);
      expect(readFileSync(join(producer.preparedDir, "tracked.txt"), "utf8")).toBe("pinned tracked content\n");
      expect(readlinkSync(join(producer.preparedDir, "tracked-link"))).toBe("tracked.txt");
      expect(lstatSync(join(producer.preparedDir, "run.sh")).mode & 0o111).not.toBe(0);
      expect(readFileSync(join(producer.preparedDir, "malicious;$(touch should-not-exist)"), "utf8")).toBe("safe filename\n");
      expect(existsSync(join(root, "should-not-exist"))).toBe(false);
      const replay = prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit, vendoredSubtrees: ["repos"] },
        checkoutDir: join(root, "checkout-second"),
        preparedDir: join(root, "prepared-second"),
        cloneCacheDir: join(root, "cache"),
        verifyRemote: false,
      });
      expect(replay.preparedTreeSha256).toBe(producer.preparedTreeSha256);
      expect(readRecursiveSafe(replay.preparedDir)).toEqual(readRecursiveSafe(producer.preparedDir));
      expect(existsSync(join(replay.scanDir, "repos"))).toBe(false);
      const absent = prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit, vendoredSubtrees: ["repos"] },
        checkoutDir: join(root, "checkout-absent-gitlink"),
        preparedDir: join(root, "prepared-absent-gitlink"),
        cloneCacheDir: join(root, "cache"),
        verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => {
          if (stage === "checkout-validated") rmSync(join(checkoutDir, inboxZeroGitlink), { recursive: true });
        },
      });
      expect(existsSync(join(absent.preparedDir, inboxZeroGitlink))).toBe(true);
      expect(existsSync(join(absent.scanDir, inboxZeroGitlink))).toBe(true);
      expect(readRecursiveSafe(join(absent.scanDir, inboxZeroGitlink))).toEqual([]);
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit, vendoredSubtrees: ["repos"] },
        checkoutDir: join(root, "checkout-materialized-gitlink"),
        preparedDir: join(root, "prepared-materialized-gitlink"),
        cloneCacheDir: join(root, "cache"),
        verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => {
          if (stage === "checkout-validated") writeFileSync(join(checkoutDir, inboxZeroGitlink, "outside-parent-pin.ts"), "export {};\n");
        },
      })).toThrow(/gitlink apps\/web\/app\/\(marketing\) has materialized content that is not bound/);
      expect(() => assertPreparedTargetUnchanged(producer)).not.toThrow();
      writeFileSync(join(producer.preparedDir, "package.json"), "{\"mutated\":true}\n");
      expect(() => assertPreparedTargetUnchanged(producer)).toThrow(/mutated/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps the prepared execution root separate from exact clean checkout history provenance", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-current-provenance-"));
    const checkoutDir = join(root, "checkout");
    const preparedDir = join(root, "prepared");
    try {
      mkdirSync(checkoutDir);
      writeFileSync(join(checkoutDir, "first.txt"), "first\n");
      execFileSync("git", ["init", "-q"], { cwd: checkoutDir });
      execFileSync("git", ["add", "."], { cwd: checkoutDir });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "first"], { cwd: checkoutDir });
      writeFileSync(join(checkoutDir, "second.txt"), "second\n");
      execFileSync("git", ["add", "."], { cwd: checkoutDir });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "second"], { cwd: checkoutDir });
      mkdirSync(preparedDir);
      cpSync(join(checkoutDir, "first.txt"), join(preparedDir, "first.txt"));
      cpSync(join(checkoutDir, "second.txt"), join(preparedDir, "second.txt"));
      const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkoutDir, encoding: "utf8" }).trim();
      const tree = execFileSync("git", ["rev-parse", "HEAD^{tree}"], { cwd: checkoutDir, encoding: "utf8" }).trim();
      const commits = execFileSync("git", ["rev-list", "HEAD"], { cwd: checkoutDir, encoding: "utf8" }).trim().split("\n").sort();
      const receipt = currentMechanicalTargetProvenanceAdapter({ checkoutDir, preparedDir, expectedHead: head, expectedTree: tree });
      expect(receipt).toEqual({
        schema: 1,
        preparedExecutionRoot: realpathSync(preparedDir),
        checkoutReceiptOnly: {
          root: realpathSync(checkoutDir),
          gitRoot: realpathSync(checkoutDir),
          head,
          tree,
          clean: true,
          reachableCommitPopulation: {
            count: 2,
            sha256: createHash("sha256").update(`${commits.join("\n")}\n`).digest("hex"),
          },
        },
      });
      expect(() => currentMechanicalTargetProvenanceAdapter({ checkoutDir: preparedDir, preparedDir: checkoutDir, expectedHead: head, expectedTree: tree })).toThrow(/realpath Git root/);
      expect(() => currentMechanicalTargetProvenanceAdapter({ checkoutDir, preparedDir, expectedHead: "f".repeat(40), expectedTree: tree })).toThrow(/HEAD .* differs/);
      expect(() => currentMechanicalTargetProvenanceAdapter({ checkoutDir, preparedDir, expectedHead: head, expectedTree: "e".repeat(40) })).toThrow(/tree .* differs/);
      writeFileSync(join(checkoutDir, "untracked.txt"), "dirty\n");
      expect(() => currentMechanicalTargetProvenanceAdapter({ checkoutDir, preparedDir, expectedHead: head, expectedTree: tree })).toThrow(/clean state/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails loud when the validated checkout revision or tracked working tree moves", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-current-prepare-invalid-"));
    const source = join(root, "source");
    try {
      mkdirSync(source);
      writeFileSync(join(source, "tracked.txt"), "pinned\n");
      execFileSync("git", ["init", "-q"], { cwd: source });
      execFileSync("git", ["add", "."], { cwd: source });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture"], { cwd: source });
      writeFileSync(join(source, "second.txt"), "second\n");
      execFileSync("git", ["add", "."], { cwd: source });
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "second"], { cwd: source });
      const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: source, encoding: "utf8" }).trim();
      mkdirSync(join(root, "cache"));
      cpSync(source, join(root, "cache", "fixture__source"), { recursive: true, verbatimSymlinks: true });
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit }, checkoutDir: join(root, "wrong-checkout"), preparedDir: join(root, "wrong-prepared"), cloneCacheDir: join(root, "cache"), verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => { if (stage === "checkout-cloned") execFileSync("git", ["-C", checkoutDir, "reset", "--hard", "HEAD^"], { stdio: "ignore" }); },
      })).toThrow(/differs from pin/);
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit }, checkoutDir: join(root, "dirty-checkout"), preparedDir: join(root, "dirty-prepared"), cloneCacheDir: join(root, "cache"), verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => { if (stage === "checkout-cloned") writeFileSync(join(checkoutDir, "tracked.txt"), "dirty\n"); },
      })).toThrow(/tracked checkout content differs/);
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit }, checkoutDir: join(root, "missing-checkout"), preparedDir: join(root, "missing-prepared"), cloneCacheDir: join(root, "cache"), verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => { if (stage === "checkout-validated") rmSync(join(checkoutDir, "tracked.txt")); },
      })).toThrow(/tracked file tracked.txt is missing/);
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit, vendoredSubtrees: ["../outside"] }, checkoutDir: join(root, "unsafe-checkout"), preparedDir: join(root, "unsafe-prepared"), cloneCacheDir: join(root, "cache"), verifyRemote: false,
      })).toThrow(/not a canonical target-relative path/);
      expect(() => prepareCurrentMechanicalTarget({
        target: { slug: "fixture", repo: "fixture/source", commit }, checkoutDir: join(root, "untracked-checkout"), preparedDir: join(root, "untracked-prepared"), cloneCacheDir: join(root, "cache"), verifyRemote: false,
        onPreparationStage: (stage, checkoutDir) => { if (stage === "checkout-validated") writeFileSync(join(checkoutDir, "untracked.ts"), "export {};\n"); },
      })).toThrow(/mutable scan tree differs from the pinned prepared population/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
