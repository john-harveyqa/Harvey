import { createHash } from "node:crypto";
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import childProcess from "node:child_process";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan, serializeReadinessPlanV1 } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import {
  closeReadinessExecutionV1, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt, createReadinessReceiptContext,
  type ReadinessProcessEvidenceV1, type StageReceiptV1,
} from "./audit-readiness-receipts.js";
import {
  createAuditReadinessCorpusPreparationV1, measureAuditReadinessCorpusV1, parseAuditReadinessCorpusManifestV1,
  parseAuditReadinessCorpusResultV1, retainCorpusBytesV1, validateAuditReadinessCorpusAttemptV1,
  type AuditReadinessCorpusManifestV1, type AuditReadinessCorpusObservationsV1, type CorpusBytesV1,
} from "./audit-readiness-corpus.js";
import type { SourceSentinelV1 } from "./disposable-target.js";

const roots: string[] = [];
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const retained = (value: unknown) => retainCorpusBytesV1(Buffer.from(JSON.stringify(value, null, 2) + "\n"));
const decode = (value: CorpusBytesV1): string => Buffer.from(value.data, "base64").toString("utf8");
const at = (ms: number) => new Date(Date.parse("2026-09-26T00:00:00.000Z") + ms).toISOString();
const interval = (start: number, end: number) => ({ startedAt: at(start), endedAt: at(end) });
const diagnostic = { reasonCode: "synthetic-fixture", reason: "Synthetic schema fixture, not an actual cold-target attempt.", provenance: ["audit-readiness-corpus.test.ts synthetic contract fixture"], falsifier: "Inspect an independently retained real cold-target attempt before claiming execution." };
const identity = {
  harveyRevision: "a".repeat(40), harveySourceSha256: hash("synthetic tool source"), gitStatusSha256: hash(""),
  entrypointSha256: hash("synthetic entrypoint"), controller: { node: "v22.18.0", platform: "linux", arch: "x64" },
};
const imageId = `sha256:${"b".repeat(64)}`;
const command = (argv: string[], start = 2_000, end = 50_000) => ({
  argv, cwd: "/synthetic/harvey", interval: interval(start, end), outcome: { kind: "exited" as const, code: 0 },
  stdout: retainCorpusBytesV1(Buffer.from("synthetic observation\n")), stderr: retainCorpusBytesV1(Buffer.alloc(0)),
});
afterEach(() => { vi.restoreAllMocks(); roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })); });

// Deliberately synthetic process metadata exercises an offline parser, never execution authenticity.
function processEvidence(start: number, end: number): ReadinessProcessEvidenceV1 {
  const stream = { bytes: 0, sha256: hash(""), head: "", tail: "", headBytes: 0, tailBytes: 0, omittedBytes: 0, truncated: false, redactionTruncated: false, complete: true };
  return {
    state: "exited", succeeded: true, pid: 2, queuedAt: at(start), startedAt: at(start), spawnedAt: at(start), firstByteAt: null,
    endedAt: at(end), queueDurationMs: 0, durationMs: 777.25, fromFirstByteMs: null,
    exit: { at: at(end - 2), code: 0, signal: null }, close: { at: at(end - 1), code: 0, signal: null }, errors: [],
    termination: { reason: null, attempts: [], tree: "absent", stdioForcedClosed: false }, stdout: { ...stream }, stderr: { ...stream },
    containment: {
      kind: "docker-pid-namespace", imageId, containerId: "c".repeat(64), leaseName: `harvey-readiness-${"d".repeat(32)}`,
      runtimeVersion: "28.0.0", apiVersion: "1.44", namespace: "terminated", targetWork: "begun", terminalObservation: { at: at(end), running: false, pid: 0 },
      metadata: "verified", cleanup: "removed", isolationVerified: true,
      isolation: { privatePidNamespace: true, network: "none", noNewPrivileges: true, capDrop: "ALL", observerCapabilities: ["SETUID", "SETGID"], targetUid: 65534, targetGid: 65534, mountScope: "disposable-root-only", rootfs: "private-writable-overlay" },
      targetIdentity: { uid: 65534, gid: 65534, capEff: "0000000000000000", noNewPrivileges: true }, observerNodeVersion: "v22.18.0",
    },
  };
}

function fixture(withProcesses = false, preparedCount = 1, unsupported = false) {
  const directory = mkdtempSync(join(tmpdir(), "harvey-readiness-corpus-test-")); roots.push(directory);
  writeFileSync(join(directory, "package.json"), JSON.stringify({ packageManager: unsupported ? "bun@1.0.0" : "npm@10.9.2", workspaces: ["apps/*"], scripts: { build: "node build.cjs", postinstall: "prisma generate" } }));
  writeFileSync(join(directory, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
  for (const name of ["a", "b"]) {
    mkdirSync(join(directory, "apps", name), { recursive: true });
    writeFileSync(join(directory, "apps", name, "package.json"), JSON.stringify({ name, scripts: { build: "node build.cjs" } }));
  }
  const plan = discoverReadinessPlan(directory);
  const manifest: AuditReadinessCorpusManifestV1 = structuredClone(createAuditReadinessCorpusPreparationV1());
  manifest.state = "frozen"; manifest.tool = identity;
  const observations: AuditReadinessCorpusObservationsV1 = { schemaVersion: 1, kind: "harvey-audit-readiness-corpus-observations", manifestSha256: "", interval: interval(0, 60_000), attempts: [] };
  for (const [index, target] of manifest.targets.entries()) {
    const evidence = retained({ ...diagnostic, slug: target.slug });
    target.admission = { state: "unavailable", ...diagnostic, evidence };
    if (index >= preparedCount) {
      observations.attempts.push({ slug: target.slug, state: "not-assessed", tool: identity, interval: interval(0, 1_000),
        producer: { ...command(["git", "clone", target.repo], 0, 1_000), outcome: { kind: "not-started", ...diagnostic } },
        ...diagnostic, evidence, retained: { sourceAfter: null, descriptor: null, execution: null, carrier: null } });
      continue;
    }
    const source: SourceSentinelV1 = { schemaVersion: 1, sourceRoot: `/synthetic/${target.slug}`, contentSha256: hash(`synthetic source ${target.slug}`), entries: 8, bytes: 100,
      git: { status: "present", head: target.revision, statusSha256: hash("") } };
    const binding = bindReadinessPlanV1(plan, source);
    const context = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
    const root = `/synthetic/disposable/${target.slug}`;
    let receipts = plan.stages.map((stage): StageReceiptV1 => {
      const withheld = createReadinessNotAssessedReceipt(context, stage.id, { ...diagnostic, assessedAt: at(40_000), blockedByStageIds: withProcesses ? [] : stage.prerequisiteStageIds });
      if (!withProcesses || stage.assessment !== "planned") return withheld;
      const base = Object.fromEntries(Object.entries(withheld).filter(([key]) => !["diagnostic", "blockedByStageIds"].includes(key))) as Omit<Extract<StageReceiptV1, { status: "not-assessed" }>, "diagnostic" | "blockedByStageIds">;
      const start = (stage.kind === "install" ? 4_000 : 10_000 + plan.stages.indexOf(stage) * 1_000) + index * 1_000;
      return {
        ...base, status: "passed", command: { ...base.command!, actualCwd: `${root}/${stage.command.cwd}` },
        authority: { stageId: stage.id, decision: "allowed", effect: stage.kind === "install" ? "target-install" : "disposable-local", source: "synthetic fixture",
          reasonCode: "fixture", reason: diagnostic.reason, falsifier: diagnostic.falsifier, requiredEnvNames: [], approvedEnvNames: [], lifecycle: [] },
        toolchain: { executable: "npm", searchPath: ["/usr/local/bin", "/usr/bin"], controller: identity.controller, requestedVersion: "10.9.2", observedVersion: { status: "not-assessed", ...diagnostic } },
        execution: { kind: "process", limits: { timeoutMs: 120_000, killGraceMs: 250, closeGraceMs: 1_000, headBytes: 4096, tailBytes: 4096 }, process: processEvidence(start, start + 2_000) },
      };
    });
    if (withProcesses) receipts = receipts.map((receipt) => {
      const stage = plan.stages.find((stage) => stage.id === receipt.stageId)!;
      return stage.assessment === "implicit" ? createReadinessImplicitReceipt(context, stage.id, receipts.find((candidate) => candidate.stageId === stage.fulfilledByStageId)!) : receipt;
    });
    const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: withProcesses
      ? { status: "passed", root, ...interval(45_000, 46_000), durationMs: 10, removal: { status: "removed" }, source: { status: "passed", before: source, after: source } }
      : { status: "not-required", root: null, reason: diagnostic.reason } });
    const pair = createReadinessArtifactsV1(context, { binding, execution });
    const delivery = assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson },
      bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: source.contentSha256, sourceGitHead: target.revision }, rawPlanExport: { status: "ready" } });
    const argv = ["node", "--import", "tsx", "src/cli/run-audit.ts", source.sourceRoot, "--readiness-execute-out", `/synthetic/output/${target.slug}/execution.json`, "--findings-out", `/synthetic/output/${target.slug}/engagement.json`];
    const probe = { ...command(["npm", "--version"], 0, 1_000), stdout: retainCorpusBytesV1(Buffer.from("10.9.2\n")) };
    const scope = { imageId, runtimeVersion: "28.0.0", apiVersion: "1.44", nodeVersion: "v22.18.0", searchPath: ["/usr/local/bin", "/usr/bin"], executable: "npm" as const, controller: identity.controller };
    target.admission = { state: "prepared", admittedAt: at(1_000), source: retained(source), plan: retainCorpusBytesV1(Buffer.from(serializeReadinessPlanV1(plan) + "\n\n")),
      cold: retained({ sourceRoot: source.sourceRoot, sourceContentSha256: source.contentSha256, freshSource: true, reusedReadinessOutputs: false, reusedDependencyOutputs: false,
        targetNetwork: "none", packageCache: "empty", acquisitionNetwork: "not-assessed", limitations: [diagnostic.reason], provenance: diagnostic.provenance }),
      toolchain: unsupported ? { status: "not-assessed", ...diagnostic, evidence } : { status: "observed", ...scope, version: "10.9.2", probe, scopeEvidence: retained({ ...scope, probeStdoutSha256: probe.stdout.sha256, probeStderrSha256: probe.stderr.sha256 }) },
      command: { argv, cwd: "/synthetic/harvey" } };
    const meta = { client: "synthetic", subtitle: "", date: "2026-09-26", commit: target.revision, auditor: "fixture", tenantIsolation: "", authModel: "", headline: "", scope: "", methodology: "", outOfScope: "", confidential: true, overallHealth: 0 };
    observations.attempts.push({ state: "delivered", slug: target.slug, tool: identity, interval: interval(1_000, 52_000), producer: command(argv), sourceAfter: retained(source),
      descriptor: retainCorpusBytesV1(Buffer.from(pair.descriptorJson)), execution: retainCorpusBytesV1(Buffer.from(pair.executionJson)), carrier: retained({ meta, findings: [], readiness: delivery }) });
  }
  return { manifest, observations, plan };
}
function input(f: ReturnType<typeof fixture>) {
  const manifestJson = JSON.stringify(f.manifest, null, 2) + "\n";
  const manifestSha256 = hash(manifestJson);
  const observationsJson = JSON.stringify({ ...f.observations, manifestSha256 }, null, 2) + "\n";
  return { manifestJson, manifestSha256, observationsJson, observationsSha256: hash(observationsJson) };
}
function firstAdmission(f: ReturnType<typeof fixture>) {
  const admission = f.manifest.targets[0]!.admission;
  if (admission.state !== "prepared") throw new Error("Expected prepared fixture.");
  return admission;
}
function firstAttempt(f: ReturnType<typeof fixture>) {
  const attempt = f.observations.attempts[0]!;
  if (attempt.state !== "delivered") throw new Error("Expected delivered fixture.");
  return attempt;
}

describe("complete-population readiness corpus", () => {
  it("binds the committed preparation to the owning generated population", () => {
    const raw = fs.readFileSync(new URL("./audit-readiness-corpus-manifest.json", import.meta.url), "utf8");
    expect(parseAuditReadinessCorpusManifestV1(raw, hash(raw))).toEqual(createAuditReadinessCorpusPreparationV1());
  });

  it("prepares all pins with unknown constraints and cannot present them as measurement", () => {
    const manifest = createAuditReadinessCorpusPreparationV1();
    const manifestJson = JSON.stringify(manifest);
    expect(parseAuditReadinessCorpusManifestV1(manifestJson, hash(manifestJson))).toEqual(manifest);
    expect(manifest.targets.length).toBeGreaterThan(0);
    expect(manifest.targets.every((target) => target.admission.state === "unprepared" && Object.keys(target.admission.constraints).length === 5)).toBe(true);
    expect(() => measureAuditReadinessCorpusV1({ manifestJson, manifestSha256: hash(manifestJson), observationsJson: "{}", observationsSha256: hash("{}") })).toThrow(/preparation/);
  });

  it("preserves exact source/plan/pair/carrier bytes and all populations without executing imports", () => {
    const f = fixture();
    const original = input(f);
    const refuse = () => { throw new Error("Offline corpus validation attempted external work"); };
    const spies = [vi.spyOn(fs, "readFileSync").mockImplementation(refuse), vi.spyOn(childProcess, "spawn").mockImplementation(refuse),
      vi.spyOn(childProcess, "execFile").mockImplementation(refuse), vi.spyOn(http, "request").mockImplementation(refuse), vi.spyOn(https, "request").mockImplementation(refuse)];
    const result = measureAuditReadinessCorpusV1(original);
    expect(parseAuditReadinessCorpusResultV1(JSON.stringify(result), { manifestSha256: original.manifestSha256, observationsSha256: original.observationsSha256 })).toEqual(result);
    expect(decode(result.manifest)).toBe(original.manifestJson);
    expect(decode(result.observations)).toBe(original.observationsJson);
    expect(result.summary.planCoverage).toEqual({ numerator: 1, denominator: f.manifest.targets.length });
    expect(result.summary.targets["not-assessed"]).toBe(f.manifest.targets.length);
    expect(result.summary.executableStageCoverage).toMatchObject({ numerator: 0, denominator: f.plan.stages.filter((stage) => stage.assessment === "planned").length });
    expect(result.summary.executableStageCoverage.targetsWithoutPlans).toEqual(f.manifest.targets.slice(1).map((target) => target.slug));
    expect(result.targets[0]!.populations!.workspaceStageEdges).toHaveLength(f.plan.workspaces.length * 6);
    expect(result.targets[0]!.populations!.receiptOccurrences).toHaveLength(f.plan.stages.length);
    expect(result.interpretation.executionAuthenticity).toBe("not-established");
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("independently sums actual intervals, unions overlap, and never charges implicit codegen twice", () => {
    const f = fixture(true, 2);
    const result = measureAuditReadinessCorpusV1(input(f));
    const executions = f.observations.attempts.flatMap((attempt) => attempt.state === "delivered" ? [JSON.parse(decode(attempt.execution)) as { stages: StageReceiptV1[] }] : []);
    const processes = executions.flatMap((execution) => execution.stages.flatMap((receipt) => receipt.execution.kind === "process" ? [receipt.execution.process] : []));
    const expectedRunner = processes.reduce((sum, process) => sum + Date.parse(process.endedAt) - Date.parse(process.startedAt), 0);
    const covered = new Set<number>();
    for (const process of processes) for (let ms = Date.parse(process.startedAt); ms < Date.parse(process.endedAt); ms += 1) covered.add(ms);
    expect(result.summary.readinessRunnerMs).toBe(expectedRunner);
    expect(result.summary.readinessWallUnionMs).toBe(covered.size);
    expect(result.summary.readinessWallUnionMs).toBeLessThan(result.summary.readinessRunnerMs);
    expect(result.summary.readinessRunnerMs).not.toBe(processes.reduce((sum, process) => sum + process.durationMs, 0));
    expect(result.summary.executableStageCoverage.numerator).toBe(processes.length);
    expect(result.summary.processAttempts).toBe(processes.length);
    expect(result.summary.installLifecycleReceipts).toBeGreaterThan(0);
    expect(result.summary.wallMs).toBe(60_000);
    expect(result.summary.producerRunnerMs).toBe(96_000);
    expect(result.summary.targetWallSumMs).toBe(102_000 + (f.manifest.targets.length - 2) * 1_000);
  });

  it("retains a failed producer and undelivered known plan instead of shrinking denominators", () => {
    const f = fixture();
    const delivered = firstAttempt(f);
    f.observations.attempts[0] = { slug: delivered.slug, tool: delivered.tool, interval: delivered.interval, producer: { ...delivered.producer, outcome: { kind: "exited", code: 1 } },
      state: "failed", ...diagnostic, evidence: retained({ error: "original failure" }), retained: { sourceAfter: delivered.sourceAfter, descriptor: delivered.descriptor, execution: null, carrier: null } };
    const result = measureAuditReadinessCorpusV1(input(f));
    expect(result.summary.targets.failed).toBe(1);
    expect(result.targets[0]!.plannedPopulation!.stageIds).toHaveLength(f.plan.stages.length);
    expect(result.targets[0]!.stages["not-assessed"]).toBe(f.plan.stages.length);
    expect(result.targets[0]!.diagnostic).toEqual(diagnostic);
    expect(result.targets[0]!.populations).toBeNull();
  });

  it("counts failed acquisition/producer exits even when the capture declares not-assessed", () => {
    const f = fixture();
    firstAttempt(f).producer.outcome = { kind: "exited", code: 1 };
    f.observations.attempts[1]!.producer.outcome = { kind: "signalled", signal: "SIGTERM" };
    const result = measureAuditReadinessCorpusV1(input(f));
    expect(result.summary.targets.failed).toBe(2);
    expect(result.targets[0]!.stages.failed).toBe(0);
    expect(result.targets[0]!.diagnostic!.reasonCode).toBe("producer-process-failed");
  });

  it.each(["revision", "duplicate", "omitted", "version", "empty"])("refuses %s manifest population", (mutation) => {
    const f = fixture();
    if (mutation === "revision") f.manifest.targets[0]!.revision = "main";
    if (mutation === "duplicate") f.manifest.targets[1] = f.manifest.targets[0]!;
    if (mutation === "omitted") f.manifest.targets.pop();
    if (mutation === "empty") f.manifest.targets = [];
    const candidate = { ...f.manifest, ...(mutation === "version" ? { schemaVersion: 2 } : {}) };
    const raw = JSON.stringify(candidate);
    expect(() => parseAuditReadinessCorpusManifestV1(raw, hash(raw))).toThrow(/readiness corpus/);
  });

  it("refuses moving pins before any attempt", () => {
    const manifest = structuredClone(createAuditReadinessCorpusPreparationV1());
    manifest.targets[0]!.revision = "main";
    const raw = JSON.stringify(manifest);
    expect(() => parseAuditReadinessCorpusManifestV1(raw, hash(raw))).toThrow(/moving/);
  });

  it.each(["omitted", "duplicate", "tool", "interval", "source", "carrier", "pair"])("refuses %s observations even with fresh declared digests", (mutation) => {
    const f = fixture();
    const attempt = firstAttempt(f);
    if (mutation === "omitted") f.observations.attempts.pop();
    if (mutation === "duplicate") f.observations.attempts[1] = attempt;
    if (mutation === "tool") attempt.tool = { ...identity, entrypointSha256: hash("different tool") };
    if (mutation === "interval") attempt.producer.interval.endedAt = at(100_000);
    if (mutation === "source") attempt.sourceAfter = retained({ ...JSON.parse(decode(attempt.sourceAfter)), contentSha256: hash("moving source") });
    if (mutation === "carrier") {
      const carrier = JSON.parse(decode(attempt.carrier)); carrier.readiness.populations.stages.pop(); attempt.carrier = retained(carrier);
    }
    if (mutation === "pair") {
      const execution = JSON.parse(decode(attempt.execution)); execution.stages.pop(); attempt.execution = retained(execution);
    }
    expect(() => measureAuditReadinessCorpusV1(input(f))).toThrow(/readiness/);
  });

  it.each(["probe", "scope", "dirty", "toolchain", "cold", "plan"])("refuses %s admission drift", (mutation) => {
    const f = fixture(true);
    const admission = firstAdmission(f);
    if (admission.toolchain.status !== "observed") throw new Error("Expected observed fixture toolchain.");
    if (mutation === "probe") admission.toolchain.probe.outcome = { kind: "exited", code: 1 };
    if (mutation === "scope") admission.toolchain.scopeEvidence = retained({ ...JSON.parse(decode(admission.toolchain.scopeEvidence)), imageId: `sha256:${"f".repeat(64)}` });
    if (mutation === "dirty") f.manifest.tool = { ...identity, gitStatusSha256: hash("dirty") };
    if (mutation === "toolchain") admission.toolchain = { status: "not-assessed", ...diagnostic, evidence: retained(diagnostic) };
    if (mutation === "cold") admission.cold = retained({ ...JSON.parse(decode(admission.cold)), reusedDependencyOutputs: true });
    if (mutation === "plan") { const plan = JSON.parse(decode(admission.plan)); plan.stages.find((stage: { assessment: string; kind: string }) => stage.assessment === "planned" && stage.kind === "build").command.args.push("--changed"); admission.plan = retained(plan); }
    expect(() => measureAuditReadinessCorpusV1(input(f))).toThrow(mutation === "plan" ? /command is not backed by its cited package script/ : /readiness/);
  });

  it("refuses zero denominators and externally changed input pins", () => {
    const f = fixture(false, 0);
    expect(() => measureAuditReadinessCorpusV1(input(f))).toThrow(/zero observed plan/);
    expect(() => measureAuditReadinessCorpusV1(input(fixture(false, 1, true)))).toThrow(/zero observed plan or executable-stage denominator/);
    const valid = input(fixture());
    expect(() => measureAuditReadinessCorpusV1({ ...valid, manifestJson: valid.manifestJson + " " })).toThrow(/changed manifest/);
    expect(() => measureAuditReadinessCorpusV1({ ...valid, observationsJson: valid.observationsJson + " " })).toThrow(/changed observation/);
  });

  it("recomputes the strict result instead of trusting supplied summaries or claim upgrades", () => {
    const original = input(fixture(true));
    const result = measureAuditReadinessCorpusV1(original);
    for (const mutate of [
      (value: Record<string, unknown>) => { (value.summary as { attemptedTargets: number }).attemptedTargets -= 1; },
      (value: Record<string, unknown>) => { (value.summary as { readinessRunnerMs: number }).readinessRunnerMs += 1; },
      (value: Record<string, unknown>) => { (value.targets as unknown[]).pop(); },
      (value: Record<string, unknown>) => { (value.interpretation as { executionAuthenticity: string }).executionAuthenticity = "verified"; },
    ]) {
      const changed = structuredClone(result) as unknown as Record<string, unknown>; mutate(changed);
      expect(() => parseAuditReadinessCorpusResultV1(JSON.stringify(changed), { manifestSha256: original.manifestSha256, observationsSha256: original.observationsSha256 })).toThrow(/changed result/);
    }
  });

  it("validates a single collected attempt and refuses malformed byte records", () => {
    const f = fixture();
    expect(validateAuditReadinessCorpusAttemptV1(f.manifest, firstAttempt(f))).toEqual(firstAttempt(f));
    firstAttempt(f).carrier.data += "=";
    expect(() => validateAuditReadinessCorpusAttemptV1(f.manifest, firstAttempt(f))).toThrow(/retained byte binding/);
  });
});

// GitLab #1916: since flori-web left the corpus (MR !230), no pinned target carries an operator-selected
// installation policy, so the branch that copies one into a preparation pin ran in no test and the
// weekly coverage ratchet counted it lost. A corpus with one policy-bearing target exercises it.
describe("a preparation pin carries its target's operator-selected installation policy", () => {
  afterEach(() => {
    vi.doUnmock("./scan/external-corpus.js");
    vi.resetModules();
  });

  it("copies the policy rather than sharing it, and records null for a target without one", async () => {
    vi.resetModules();
    vi.doMock("./scan/external-corpus.js", async (importOriginal) => {
      const actual = await importOriginal<typeof import("./scan/external-corpus.js")>();
      const [first, ...rest] = actual.EXTERNAL_CORPUS;
      const policy = {
        kind: "operator-selected" as const, targetSlug: first!.slug, targetRevision: first!.commit, sourceRoot: "." as const,
        packageManager: "pnpm" as const, packageManagerVersion: "11.1.3", lockfile: "pnpm-lock.yaml" as const,
        installConfigurationSha256: "0".repeat(64), provenance: "GitLab #1916 synthetic policy-bearing target",
      };
      return { ...actual, EXTERNAL_CORPUS: [{ ...first!, installationPolicy: policy }, ...rest] };
    });
    const corpus = await import("./scan/external-corpus.js");
    const { createAuditReadinessCorpusPreparationV1: prepare } = await import("./audit-readiness-corpus.js");
    const [withPolicy, without] = corpus.EXTERNAL_CORPUS;
    const pins = prepare().targets;
    const pinned = pins.find((pin) => pin.slug === withPolicy!.slug)!;
    expect(pinned.priorInstallationPolicy).toEqual(withPolicy!.installationPolicy);
    expect(pinned.priorInstallationPolicy).not.toBe(withPolicy!.installationPolicy);
    expect(pins.find((pin) => pin.slug === without!.slug)!.priorInstallationPolicy).toBeNull();
  });
});
