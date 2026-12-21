import { createHash } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverReadinessPlan, type ReadinessStageV1 } from "./audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission, type ReadinessSpawnRequest, type ReadinessStageAdmission } from "./audit-readiness-authority.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget } from "./disposable-target.js";
import { createReadinessArtifactsV1, parseReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { createBoundedProcessRunner } from "../test-fixtures/readiness-native-process-group.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import type { ReadinessDependencyPrefetchV1 } from "./audit-readiness-receipts.js";
import { toSarif } from "./sarif.js";
import { readinessSection, reconcileReadinessHtml } from "../report-template/sections.mjs";
import {
  closeReadinessExecutionV1, createReadinessFailureReceipt, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt,
  createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn, readinessStageOutputNote,
  serializeReadinessExecutionV1, validateReadinessExecutionV1,
  type ReadinessProcessEvidenceV1, type ReadinessProcessLimitsV1, type ReadinessReceiptContext, type StageReceiptV1,
} from "./audit-readiness-receipts.js";

const roots: string[] = [];
const limits: ReadinessProcessLimitsV1 = { timeoutMs: 3000, killGraceMs: 100, closeGraceMs: 100, headBytes: 256, tailBytes: 256 };
const secret = "dummy-receipt-canary-6dd7bd319f-not-a-live-credential";
type Admitted = Extract<ReadinessStageAdmission, { status: "admitted" }>;
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

async function fixture(mode: "success" | "failure" | "timeout" | "truncated" | "missing" | "boundary" = "success", implicit = false) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "harvey-receipt-test-")));
  roots.push(root);
  const source = join(root, "source");
  const scratch = join(root, "scratch");
  const tools = join(root, "tools");
  await Promise.all([mkdir(source), mkdir(scratch), mkdir(tools)]);
  await writeFile(join(source, "package.json"), JSON.stringify({ name: "receipt-fixture", version: "1.0.0", packageManager: "npm@10.9.2", scripts: {
    ...(implicit ? { postinstall: "prisma generate" } : { codegen: "node worker.cjs" }),
    build: "node worker.cjs", typecheck: "node worker.cjs", lint: "node worker.cjs", test: `node worker.cjs # ${secret}`,
  } }));
  await writeFile(join(source, "package-lock.json"), JSON.stringify({ name: "receipt-fixture", version: "1.0.0", lockfileVersion: 3, packages: {} }));
  await writeFile(join(source, "worker.cjs"), `
    const fs = require('node:fs');
    fs.writeFileSync('physical-stage-ran', 'spawned');
    const testing = true;
    if (testing && ${JSON.stringify(mode)} === 'boundary') {
      process.stdout.write('H'.repeat(244) + process.env.RECEIPT_TOKEN + 'M'.repeat(2048) + process.env.RECEIPT_TOKEN + 'Z'.repeat(233) + 'STDOUT-TAIL');
      process.stderr.write('H'.repeat(244) + process.env.RECEIPT_TOKEN + 'M'.repeat(2048) + process.env.RECEIPT_TOKEN + 'Z'.repeat(226) + 'FINAL-STDERR-TAIL');
    } else {
      process.stdout.write('BEGIN ' + process.env.RECEIPT_TOKEN + ' STDOUT-END\\n');
      process.stderr.write('ERROR ' + process.env.RECEIPT_TOKEN + ' ');
      if (testing && ${JSON.stringify(mode)} === 'truncated') {
        process.stdout.write('X'.repeat(2048) + process.env.RECEIPT_TOKEN + ' STDOUT-TAIL');
        process.stderr.write('Y'.repeat(2048) + process.env.RECEIPT_TOKEN + ' FINAL-STDERR-TAIL');
      } else process.stderr.write('FINAL-STDERR-TAIL');
    }
    if (testing && ${JSON.stringify(mode)} === 'failure') process.exitCode = 19;
    if (testing && ${JSON.stringify(mode)} === 'timeout') {
      process.on('SIGTERM', () => { process.stderr.write(' ' + process.env.RECEIPT_TOKEN + ' FINAL-TIMEOUT-TAIL'); process.exit(7); });
      setInterval(() => {}, 1000);
    }
  `);
  if (mode !== "missing") {
    await writeFile(join(tools, "npm"), `#!${process.execPath}\nrequire(require('node:path').join(process.cwd(), 'worker.cjs'));\n`);
    await chmod(join(tools, "npm"), 0o755);
  }
  const before = await captureSourceSentinel(source);
  const plan = discoverReadinessPlan(source);
  const binding = bindReadinessPlanV1(plan, before);
  const context = createReadinessReceiptContext(plan, { approvedEnvNames: ["RECEIPT_TOKEN"], environment: { RECEIPT_TOKEN: secret } });
  const admission = createReadinessAdmission(plan, binding, {
    allowTargetInstall: true,
    stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
      stageId: stage.id, effect: stage.kind === "install" ? "target-install" : "disposable-local",
      source: `operator fixture approval ${secret}`, reason: "Only the disposable fixture is touched.", falsifier: "The child touches an external service or original source.",
    })),
    approvedEnvNames: ["RECEIPT_TOKEN"], environment: { RECEIPT_TOKEN: secret }, toolchainPath: tools, registerSecret: context.registerSecret,
  });
  const created = await createDisposableTarget(source, { tempParent: scratch });
  if (created.status !== "ready") throw new Error("fixture target unavailable");
  return { root, source, plan, binding, context, admission, target: created.target, mode };
}

/** This physical native helper proves only its own process group, never readiness containment. */
async function observe(request: ReadinessSpawnRequest, context: ReadinessReceiptContext, outputLimits = limits): Promise<ReadinessProcessEvidenceV1> {
  return createBoundedProcessRunner().run(request, {
    ...outputLimits, output: { headBytes: outputLimits.headBytes, tailBytes: outputLimits.tailBytes }, redact: context.redact,
  });
}

async function execute(f: Awaited<ReturnType<typeof fixture>>, outputLimits = limits): Promise<StageReceiptV1[]> {
  const install = f.plan.stages.find((row) => row.kind === "install")!;
  const admission = await admitReadinessStage(f.admission, install.id, f.target);
  if (admission.status !== "admitted") throw new Error("fixture install admission missing");
  const result = await observe(prepareReadinessSpawn(f.context, admission), f.context, outputLimits);
  const receipt = createReadinessProcessReceipt(f.context, admission, result, outputLimits);
  return withheld(f).map((row) => row.stageId === install.id ? receipt : row);
}

/** SCHEMA ONLY: invented containment facts exercise validation; no container or target is run. */
function schemaOnlyContainedProcess(): ReadinessProcessEvidenceV1 {
  const at = new Date().toISOString();
  const stream = (head: string) => ({ bytes: Buffer.byteLength(head), sha256: createHash("sha256").update(head).digest("hex"), head, tail: "", headBytes: Buffer.byteLength(head), tailBytes: 0, omittedBytes: 0, truncated: false, redactionTruncated: false, complete: true });
  return {
    state: "exited", succeeded: true, pid: 2, queuedAt: at, startedAt: at, spawnedAt: at, firstByteAt: at, endedAt: at,
    queueDurationMs: 0, durationMs: 0, fromFirstByteMs: 0, exit: { at, code: 0, signal: null }, close: { at, code: 0, signal: null }, errors: [],
    termination: { reason: null, attempts: [], tree: "absent", stdioForcedClosed: false },
    stdout: stream("schema-only output"), stderr: stream("schema-only stderr"),
    containment: {
      kind: "docker-pid-namespace", imageId: `sha256:${"a".repeat(64)}`, containerId: "b".repeat(64), leaseName: `harvey-readiness-${"c".repeat(32)}`,
      runtimeVersion: "28.5.1", apiVersion: "1.51", namespace: "terminated", targetWork: "begun", terminalObservation: { at, running: false, pid: 0 },
      metadata: "verified", cleanup: "removed", isolationVerified: true,
      isolation: { privatePidNamespace: true, network: "none", noNewPrivileges: true, capDrop: "ALL", observerCapabilities: ["SETUID", "SETGID"], targetUid: 1000, targetGid: 1000, mountScope: "disposable-root-only", rootfs: "private-writable-overlay" },
      targetIdentity: { uid: 1000, gid: 1000, capEff: "0000000000000000", noNewPrivileges: true }, observerNodeVersion: "v24.13.0",
    },
  };
}

async function schemaOnlyReceipts(f: Awaited<ReturnType<typeof fixture>>): Promise<StageReceiptV1[]> {
  const receipts: StageReceiptV1[] = [];
  for (const kind of ["install", "codegen", "build", "typecheck", "lint", "test"] as const) {
    const stage = f.plan.stages.find((row) => row.kind === kind)!;
    if (stage.assessment === "implicit") receipts.push(createReadinessImplicitReceipt(f.context, stage.id, receipts.find((row) => row.stageId === stage.fulfilledByStageId)!));
    else {
      const admission = await admitReadinessStage(f.admission, stage.id, f.target);
      if (admission.status !== "admitted") throw new Error("schema fixture admission missing");
      prepareReadinessSpawn(f.context, admission);
      receipts.push(createReadinessProcessReceipt(f.context, admission, schemaOnlyContainedProcess(), limits));
    }
  }
  return receipts;
}

function withheld(f: Awaited<ReturnType<typeof fixture>>): StageReceiptV1[] {
  return f.plan.stages.map((stage) => createReadinessNotAssessedReceipt(f.context, stage.id, {
    reasonCode: "operator-withheld", reason: `Execution was withheld ${secret}.`, provenance: [`operator decision ${secret}`], falsifier: "Authorize the stage after reviewing its effects.",
  }));
}

function processStage(receipts: StageReceiptV1[], kind: ReadinessStageV1["kind"] = "install") {
  const receipt = receipts.find((row) => row.kind === kind)!;
  if (receipt.execution.kind !== "process") throw new Error("expected a physical process receipt");
  return receipt;
}

/** Rebind the file hash so malformed lifecycle facts must fail the shared evidence core itself. */
function importChanged(f: Awaited<ReturnType<typeof fixture>>, original: ReturnType<typeof closeReadinessExecutionV1>, changed = original) {
  const pair = createReadinessArtifactsV1(f.context, { binding: f.binding, execution: original });
  const executionJson = JSON.stringify(changed, null, 2) + "\n";
  const descriptor = structuredClone(pair.descriptor);
  descriptor.execution.sha256 = createHash("sha256").update(executionJson).digest("hex");
  descriptor.execution.bytes = Buffer.byteLength(executionJson);
  return parseReadinessArtifactsV1({ descriptorJson: JSON.stringify(descriptor), executionJson });
}

function docker(process: ReadinessProcessEvidenceV1) {
  if (process.containment.kind !== "docker-pid-namespace") throw new Error("expected schema-only Docker evidence");
  return process.containment;
}

function noTargetFacts(process: ReadinessProcessEvidenceV1): void {
  process.succeeded = false; process.pid = null; process.spawnedAt = null; process.exit = null; process.close = null;
  process.firstByteAt = null; process.fromFirstByteMs = null;
  for (const stream of [process.stdout, process.stderr]) Object.assign(stream, { bytes: 0, sha256: createHash("sha256").digest("hex"), head: "", tail: "", headBytes: 0, tailBytes: 0, omittedBytes: 0, truncated: false, redactionTruncated: false, complete: false });
}

describe("schema-only contained receipt guards (no container execution)", () => {
  it("requires complete exact containment proof in both live and offline validation", async () => {
    const f = await fixture();
    const receipts = await schemaOnlyReceipts(f);
    const original = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    expect(original.status).toBe("passed");
    expect(importChanged(f, original).execution).toEqual(original);
    const edits: [string, (p: ReadinessProcessEvidenceV1) => void][] = [
      ["missing containment", (p) => { delete (p as Partial<typeof p>).containment; }],
      ["native group cannot substitute for ownership", (p) => { p.containment = { kind: "native-process-group", descendantOwnership: "unproven", groupObservation: "absent" }; }],
      ["unknown arm", (p) => { Object.assign(p.containment, { kind: "imagined-sandbox" }); }],
      ["extra proof field", (p) => { Object.assign(p.containment, { ownershipGuaranteed: true }); }],
      ["mutable image tag", (p) => { docker(p).imageId = "node:latest"; }],
      ["partial container ID", (p) => { docker(p).containerId = "b".repeat(12); }],
      ["unowned lease", (p) => { docker(p).leaseName = "another-container"; }],
      ["missing lease", (p) => { docker(p).leaseName = null; }],
      ["invalid API", (p) => { docker(p).apiVersion = "old"; }],
      ["observer is not target pid", (p) => { p.pid = 1; }],
      ["unverified isolation", (p) => { docker(p).isolationVerified = false; }],
      ["missing terminal proof", (p) => { docker(p).terminalObservation = null; }],
      ["running namespace", (p) => { Object.assign(docker(p).terminalObservation!, { running: true }); }],
      ["nonzero namespace pid", (p) => { Object.assign(docker(p).terminalObservation!, { pid: 17 }); }],
      ["future namespace proof", (p) => { docker(p).terminalObservation!.at = "2099-01-01T00:00:00.000Z"; }],
      ["extra namespace field", (p) => { Object.assign(docker(p).terminalObservation!, { exitCode: 0 }); }],
      ["unknown work", (p) => { docker(p).targetWork = "unknown"; }],
      ["unverified metadata", (p) => { docker(p).metadata = "unavailable"; }],
      ["retained container cannot pass", (p) => { docker(p).cleanup = "retained"; }],
      ["missing target identity", (p) => { docker(p).targetIdentity = null; }],
      ["wrong target UID", (p) => { docker(p).targetIdentity!.uid++; }],
      ["wrong target GID", (p) => { docker(p).targetIdentity!.gid++; }],
      ["root UID", (p) => { docker(p).targetIdentity!.uid = docker(p).isolation.targetUid = 0; }],
      ["root GID", (p) => { docker(p).targetIdentity!.gid = docker(p).isolation.targetGid = 0; }],
      ["target capabilities", (p) => { Object.assign(docker(p).targetIdentity!, { capEff: "0000000000000001" }); }],
      ["target privileges", (p) => { Object.assign(docker(p).targetIdentity!, { noNewPrivileges: false }); }],
      ["missing observer version", (p) => { docker(p).observerNodeVersion = null; }],
      ["extra target identity", (p) => { Object.assign(docker(p).targetIdentity!, { user: "root" }); }],
      ["inconsistent Docker success flag", (p) => { p.succeeded = false; }],
    ];
    for (const key of Object.keys(docker(schemaOnlyContainedProcess()))) edits.push([`missing ${key}`, (p) => { delete (docker(p) as unknown as Record<string, unknown>)[key]; }]);
    for (const [key, bad] of Object.entries({ privatePidNamespace: false, network: "host", noNewPrivileges: false, capDrop: "NONE", observerCapabilities: ["SETUID", "SETGID", "SYS_ADMIN"], mountScope: "host", rootfs: "shared", targetUid: -1, targetGid: "1000" })) {
      edits.push([`altered isolation ${key}`, (p) => { Object.assign(docker(p).isolation, { [key]: bad }); }]);
      edits.push([`missing isolation ${key}`, (p) => { delete (docker(p).isolation as unknown as Record<string, unknown>)[key]; }]);
    }
    for (const [label, edit] of edits) {
      const changed = structuredClone(original);
      const stage = processStage(changed.stages, "test");
      if (stage.execution.kind !== "process") throw new Error("schema fixture process missing");
      edit(stage.execution.process);
      expect(() => validateReadinessExecutionV1(f.context, changed), label).toThrow(/Invalid readiness/);
      expect(() => importChanged(f, original, changed), label).toThrow(/Invalid readiness/);
    }
  });

  it("preserves factual failed, unconfirmed, retained and no-target-work evidence", async () => {
    const f = await fixture();
    const admission = await admitReadinessStage(f.admission, f.plan.stages.find((row) => row.kind === "install")!.id, f.target) as Admitted;
    prepareReadinessSpawn(f.context, admission);
    const variants: ((p: ReadinessProcessEvidenceV1) => void)[] = [
      (p) => { p.succeeded = false; docker(p).cleanup = "retained"; p.errors.push({ phase: "termination", code: "CONTAINER_REMOVAL_UNCONFIRMED" }); },
      (p) => {
        noTargetFacts(p); p.state = "observer-error"; docker(p).metadata = "unavailable"; docker(p).targetWork = "unknown"; docker(p).targetIdentity = null; docker(p).observerNodeVersion = null;
        p.errors.push({ phase: "observer", code: "OBSERVER_METADATA_UNVERIFIED" }); p.termination.stdioForcedClosed = true;
      },
      (p) => {
        noTargetFacts(p); p.state = "termination-unconfirmed";
        Object.assign(docker(p), { containerId: null, namespace: "unconfirmed", targetWork: "unknown", terminalObservation: null, metadata: "unavailable", targetIdentity: null, observerNodeVersion: null, cleanup: "retained" });
        p.termination.tree = "unconfirmed"; p.termination.stdioForcedClosed = true; p.errors.push({ phase: "termination", code: "NAMESPACE_TERMINATION_UNCONFIRMED" });
      },
      (p) => {
        noTargetFacts(p); p.state = "containment-unavailable";
        Object.assign(docker(p), { namespace: "not-started", targetWork: "not-started", metadata: "unavailable", targetIdentity: null, observerNodeVersion: null, isolationVerified: false });
        p.termination.tree = "not-started"; p.errors.push({ phase: "spawn", code: "ABORTED_BEFORE_START" });
      },
      (p) => {
        noTargetFacts(p); p.state = "containment-unavailable";
        p.containment = { kind: "unavailable", reasonCode: "containment-not-configured" }; p.termination.tree = "not-started";
      },
    ];
    const receipts = variants.map((edit) => { const p = schemaOnlyContainedProcess(); edit(p); return createReadinessProcessReceipt(f.context, admission, p, limits); });
    const cleanup = await cleanupDisposableTarget(f.target);
    for (const receipt of receipts) {
      expect(receipt.status).toBe("failed");
      const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: withheld(f).map((row) => row.kind === "install" ? receipt : row), cleanup });
      expect(importChanged(f, execution).execution).toEqual(execution);
      const forged = structuredClone(execution); const row = forged.stages.find((row) => row.kind === "install")!;
      Object.assign(row, { status: "passed" }); delete (row as Partial<Extract<StageReceiptV1, { status: "failed" }>>).diagnostic;
      expect(() => validateReadinessExecutionV1(f.context, forged)).toThrow(/process status mismatch/);
      expect(() => importChanged(f, execution, forged)).toThrow(/process status mismatch/);
    }
  });

  it("binds exact valid proof identities to pinned artifact bytes without claiming authenticity", async () => {
    const f = await fixture();
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: await schemaOnlyReceipts(f), cleanup: await cleanupDisposableTarget(f.target) });
    const pair = createReadinessArtifactsV1(f.context, { binding: f.binding, execution });
    expect(parseReadinessArtifactsV1({ descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, { executionSha256: pair.executionSha256, descriptorSha256: pair.descriptorSha256 }).proof).toBe("schema-and-declared-bindings");
    for (const edit of [
      (p: ReadinessProcessEvidenceV1) => { docker(p).imageId = `sha256:${"d".repeat(64)}`; },
      (p: ReadinessProcessEvidenceV1) => { docker(p).containerId = "e".repeat(64); },
      (p: ReadinessProcessEvidenceV1) => { docker(p).leaseName = `harvey-readiness-${"f".repeat(32)}`; },
      (p: ReadinessProcessEvidenceV1) => { docker(p).isolation.targetUid = docker(p).targetIdentity!.uid = 1001; },
    ]) {
      const changed = structuredClone(execution);
      const row = processStage(changed.stages);
      if (row.execution.kind !== "process") throw new Error("schema fixture process missing");
      edit(row.execution.process);
      const executionJson = JSON.stringify(changed, null, 2) + "\n";
      const descriptor = structuredClone(pair.descriptor);
      descriptor.execution.sha256 = createHash("sha256").update(executionJson).digest("hex");
      descriptor.execution.bytes = Buffer.byteLength(executionJson);
      const files = { descriptorJson: JSON.stringify(descriptor), executionJson };
      expect(parseReadinessArtifactsV1(files).proof).toBe("schema-and-declared-bindings");
      expect(() => parseReadinessArtifactsV1({ descriptorJson: pair.descriptorJson, executionJson })).toThrow(/digest\/bytes/);
      expect(() => parseReadinessArtifactsV1(files, { executionSha256: pair.executionSha256 })).toThrow(/caller expectation binding/);
      expect(() => parseReadinessArtifactsV1(files, { descriptorSha256: pair.descriptorSha256 })).toThrow(/caller expectation binding/);
    }
  });

  it("refuses late known-value collisions in exact containment identities at every public boundary", async () => {
    const f = await fixture();
    const install = f.plan.stages.find((row) => row.kind === "install")!;
    const admission = await admitReadinessStage(f.admission, install.id, f.target) as Admitted;
    const receipts = await schemaOnlyReceipts(f);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    const proof = docker(schemaOnlyContainedProcess());
    for (const value of [proof.imageId, proof.containerId!, proof.leaseName!, proof.runtimeVersion, proof.apiVersion, proof.observerNodeVersion!, proof.targetIdentity!.capEff]) {
      const context = createReadinessReceiptContext(f.plan, { approvedEnvNames: ["RECEIPT_TOKEN"], environment: { RECEIPT_TOKEN: secret } });
      context.registerSecret(value); prepareReadinessSpawn(context, admission);
      for (const attempt of [
        () => createReadinessProcessReceipt(context, admission, schemaOnlyContainedProcess(), limits),
        () => validateReadinessExecutionV1(context, execution),
        () => serializeReadinessExecutionV1(context, execution),
        () => closeReadinessExecutionV1(context, { binding: f.binding, receipts, cleanup: execution.cleanup }),
        () => createReadinessArtifactsV1(context, { binding: f.binding, execution }),
      ]) expect(attempt).toThrow(new Error("Invalid readiness execution evidence: producer-known value in identity."));
    }
  });
});

describe("versioned receipt closure", () => {
  it("retains real native lifecycle facts but refuses readiness success without containment", async () => {
    const f = await fixture();
    const receipts = await execute(f);
    const cleanup = await cleanupDisposableTarget(f.target);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: [...receipts].reverse(), cleanup });
    expect(execution.status).toBe("failed");
    expect(execution.stages.map((row) => row.stageId)).toEqual(f.plan.stages.map((row) => row.id).sort());
    expect(execution.stages).toHaveLength(6);
    for (const receipt of execution.stages) {
      if (receipt.kind !== "install") { expect(receipt.status).toBe("not-assessed"); continue; }
      expect(receipt).toMatchObject({ status: "failed", diagnostic: { reasonCode: "containment-unproven" } });
      expect(receipt.environment).toEqual({ approvedNames: ["RECEIPT_TOKEN"], presentNames: ["RECEIPT_TOKEN"] });
      expect(receipt.command?.actualCwd).toBe(f.target.targetRoot);
      expect(receipt.toolchain?.observedVersion.status).toBe("not-assessed");
      if (receipt.execution.kind !== "process") throw new Error("missing process evidence");
      expect(receipt.execution.process).toMatchObject({ state: "exited", succeeded: true, exit: { code: 0 }, close: { code: 0 }, termination: { tree: "absent" } });
      expect(receipt.execution.process.stderr.head + receipt.execution.process.stderr.tail).toContain("FINAL-STDERR-TAIL");
      expect(receipt.execution.process.stdout.sha256).toBe(createHash("sha256").update(`BEGIN ${secret} STDOUT-END\n`).digest("hex"));
    }
    const serialized = serializeReadinessExecutionV1(f.context, execution);
    expect(serialized).not.toContain(secret);
    expect(serialized).toContain("[REDACTED]");
    expect(serialized).not.toContain('"env":');
    expect(JSON.stringify(f.context)).toBe("{}");
    expect(validateReadinessExecutionV1(f.context, JSON.parse(serialized))).toEqual(execution);
    expect(importChanged(f, execution).execution).toEqual(execution);
    await expect(lstat(f.target.root)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(lstat(join(f.source, "physical-stage-ran"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each(["failure", "timeout", "truncated"] as const)("counts a physical %s and retains redacted final stderr", async (mode) => {
    const f = await fixture(mode);
    const receipts = await execute(f, mode === "timeout" ? { ...limits, timeoutMs: 400 } : limits);
    const cleanup = await cleanupDisposableTarget(f.target);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup });
    expect(importChanged(f, execution).execution).toEqual(execution);
    const test = processStage(execution.stages);
    expect(test.status).toBe("failed");
    expect(execution.status).toBe("failed");
    if (test.execution.kind !== "process") throw new Error("process missing");
    const stderr = test.execution.process.stderr;
    expect(stderr.head + stderr.tail).toContain(mode === "timeout" ? "FINAL-TIMEOUT-TAIL" : "FINAL-STDERR-TAIL");
    if (mode === "truncated") expect(stderr).toMatchObject({ truncated: true, complete: true });
    if (mode === "timeout") {
      // The timeout must open with SIGTERM. Whether the 100 ms grace then escalates to SIGKILL depends on
      // when the host schedules the child's exit, so escalation is allowed but bounded (GitLab #1408:
      // main pipeline 2955549944 appended the SIGKILL under runner load).
      const { termination } = test.execution.process;
      expect(test.execution.process).toMatchObject({ state: "timed-out", termination: { reason: "timeout" } });
      expect(termination.attempts[0]).toMatchObject({ signal: "SIGTERM", status: "sent" });
      expect(termination.attempts.slice(1).map((attempt) => attempt.signal)).toEqual(termination.attempts.length > 1 ? ["SIGKILL"] : []);
    }
    if (mode === "failure") expect(test.execution.process.exit?.code).toBe(19);
    expect(serializeReadinessExecutionV1(f.context, execution)).not.toContain(secret);
  });

  it("redacts physical secret fragments at both retained boundaries while preserving the final stderr bytes", async () => {
    const f = await fixture("boundary");
    const receipts = await execute(f);
    const test = processStage(receipts);
    if (test.execution.kind !== "process") throw new Error("missing process");
    for (const stream of [test.execution.process.stdout, test.execution.process.stderr]) {
      expect(stream.truncated).toBe(true);
      expect(stream.head).not.toContain(secret.slice(0, 12));
      expect(stream.tail).not.toContain(secret.slice(-12));
      expect(stream.head).toContain("[REDACTED]");
      expect(stream.tail).toContain("[REDACTED]");
    }
    expect(test.execution.process.stderr.tail.endsWith("FINAL-STDERR-TAIL")).toBe(true);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    expect(execution.status).toBe("failed");
    expect(serializeReadinessExecutionV1(f.context, execution)).not.toContain(secret);
  });

  it("turns a real missing executable into failed evidence with no invented spawn or exit", async () => {
    const f = await fixture("missing");
    const install = f.plan.stages.find((row) => row.kind === "install")!;
    const admission = await admitReadinessStage(f.admission, install.id, f.target) as Admitted;
    const result = await observe(prepareReadinessSpawn(f.context, admission), f.context);
    const receipt = createReadinessProcessReceipt(f.context, admission, result, limits);
    expect(receipt.status).toBe("failed");
    expect(result).toMatchObject({ state: "spawn-error", pid: null, spawnedAt: null, exit: null, errors: [{ phase: "spawn", code: "ENOENT" }] });
    const receipts = withheld(f).map((row) => row.stageId === install.id ? receipt : row);
    expect(closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) }).status).toBe("failed");
  });

  it("schema-only: binds lifecycle references to a contained install and rejects missing or failed fulfillment", async () => {
    const f = await fixture("success", true);
    const receipts = await schemaOnlyReceipts(f);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    const codegen = execution.stages.find((row) => row.kind === "codegen")!;
    expect(codegen.status).toBe("passed");
    expect(codegen.execution.kind).toBe("install-lifecycle");
    expect(codegen.execution).not.toHaveProperty("process");
    const changed = structuredClone(execution);
    changed.stages = changed.stages.filter((row) => row.kind !== "install");
    expect(() => validateReadinessExecutionV1(f.context, changed)).toThrow(/missing|duplicate/);
    expect(() => importChanged(f, execution, changed)).toThrow(/missing|duplicate/);
    expect(() => createReadinessImplicitReceipt(f.context, codegen.stageId, withheld(f).find((row) => row.kind === "install")!)).toThrow(/lifecycle/);
  });

  it("schema-only: rejects missing/duplicate/unknown stage IDs, raw fields and absent lifecycle observations", async () => {
    const f = await fixture();
    const receipts = await schemaOnlyReceipts(f);
    const cleanup = await cleanupDisposableTarget(f.target);
    for (const rows of [[...receipts, receipts[0]!], receipts.slice(1)]) {
      expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: rows, cleanup })).toThrow(/missing|duplicate/);
    }
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup });
    const mutate = (edit: (value: Record<string, unknown>) => void) => {
      const value = structuredClone(execution);
      const receipt = value.stages.find((row) => row.kind === "test")!;
      if (receipt.execution.kind !== "process") throw new Error("missing process");
      edit(receipt.execution.process as unknown as Record<string, unknown>);
      expect(() => validateReadinessExecutionV1(f.context, value)).toThrow(/Invalid readiness/);
      expect(() => importChanged(f, execution, value)).toThrow(/Invalid readiness/);
    };
    mutate((value) => { delete value.close; });
    mutate((value) => { value.close = null; });
    mutate((value) => { value.spawnedAt = null; });
    mutate((value) => { value.env = { RECEIPT_TOKEN: secret }; });
    mutate((value) => { value.rawError = new Error(secret); });
    mutate((value) => { (value.stdout as { complete: boolean }).complete = false; });
    mutate((value) => { (value.stderr as { truncated: boolean }).truncated = true; });
    mutate((value) => { (value.termination as { tree: string }).tree = "unconfirmed"; });
    mutate((value) => { value.queuedAt = "not-a-timestamp"; });
    mutate((value) => { value.queuedAt = "2099-01-01T00:00:00.000Z"; });
    mutate((value) => { value.durationMs = -1; });
    mutate((value) => { value.pid = 0; });
    mutate((value) => { value.fromFirstByteMs = null; });
    mutate((value) => { (value.exit as { signal: string | null }).signal = "NOT_A_SIGNAL"; });
    mutate((value) => { (value.close as { code: number }).code = 1; });
    mutate((value) => { (value.stdout as { omittedBytes: number }).omittedBytes++; });
    mutate((value) => { (value.stdout as { sha256: string }).sha256 = "not-a-digest"; });
    mutate((value) => { (value.stdout as { head: string }).head = "x".repeat(limits.headBytes + 1); });
    mutate((value) => { (value.termination as { stdioForcedClosed: boolean }).stdioForcedClosed = true; });
    const unknown = structuredClone(execution);
    unknown.stages[0]!.stageId = "stage:workspace:unknown:test";
    expect(() => validateReadinessExecutionV1(f.context, unknown)).toThrow(/identity/);
    expect(() => importChanged(f, execution, unknown)).toThrow(/identity/);
  });

  it("schema-only passed stages cannot override physical cleanup identity failure or source mutation", async () => {
    for (const failure of ["cleanup", "source"] as const) {
      const f = await fixture();
      const receipts = await schemaOnlyReceipts(f);
      if (failure === "cleanup") { await rename(f.target.root, f.target.root + "-moved"); await mkdir(f.target.root); }
      else await writeFile(join(f.source, "mutation-canary"), "changed");
      const cleanup = await cleanupDisposableTarget(f.target);
      expect(cleanup.status).toBe("failed");
      const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup });
      expect(execution.status).toBe("failed");
      const forged = structuredClone(execution); forged.status = "passed";
      expect(() => serializeReadinessExecutionV1(f.context, forged)).toThrow(/aggregate/);
      expect(() => importChanged(f, execution, forged)).toThrow(/aggregate/);
    }
  });

  it("requires reason/provenance/falsifier for withheld rows and redacts final serializer inputs", async () => {
    const f = await fixture();
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: withheld(f), cleanup: await cleanupDisposableTarget(f.target) });
    expect(execution.status).toBe("not-assessed");
    const unsafe = structuredClone(execution);
    const receipt = unsafe.stages[0]!;
    if (receipt.status !== "not-assessed") throw new Error("expected withheld receipt");
    receipt.diagnostic.reason = `withheld ${secret}`;
    receipt.diagnostic.provenance = [secret];
    receipt.diagnostic.falsifier = `supply ${secret}`;
    expect(serializeReadinessExecutionV1(f.context, unsafe)).not.toContain(secret);
    receipt.diagnostic.provenance = [];
    expect(() => serializeReadinessExecutionV1(f.context, unsafe)).toThrow(/provenance/);
  });

  it("counts adapter failures without inventing process facts or treating unknown execution as a skip", async () => {
    const f = await fixture();
    const stage = f.plan.stages.find((row) => row.kind === "test")!;
    const failure = createReadinessFailureReceipt(f.context, stage.id, {
      reasonCode: "runner-threw", reason: `The adapter failed ${secret}.`, provenance: ["scheduler runner boundary"], falsifier: "Retain a settled lifecycle receipt for this stage.",
    });
    expect(failure).toMatchObject({ status: "failed", execution: { kind: "unverified" } });
    expect(failure.execution).not.toHaveProperty("process");
    const receipts = withheld(f).map((row) => row.stageId === stage.id ? failure : row);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    expect(execution.status).toBe("failed");
    expect(serializeReadinessExecutionV1(f.context, execution)).not.toContain(secret);
    const forged = structuredClone(execution);
    (forged.stages.find((row) => row.kind === "test") as { status: string }).status = "passed";
    expect(() => validateReadinessExecutionV1(f.context, forged)).toThrow(/Invalid readiness/);
  });

  it("does not bless unprepared process facts and physically refuses short values in argv before spawn", async () => {
    const f = await fixture();
    const stage = f.plan.stages.find((row) => row.kind === "install")!;
    const admission = await admitReadinessStage(f.admission, stage.id, f.target) as Admitted;
    const result = await observe(admission.request, f.context);
    expect(() => createReadinessProcessReceipt(f.context, admission, result, limits)).toThrow(/unprepared/);
    await rm(join(f.target.targetRoot, "physical-stage-ran"));
    f.context.registerSecret("npm");
    await expect((async () => {
      const request = prepareReadinessSpawn(f.context, admission);
      await observe(request, f.context);
    })()).rejects.toThrow(/refusing to spawn/);
    await expect(readFile(join(f.target.targetRoot, "physical-stage-ran"))).rejects.toMatchObject({ code: "ENOENT" });
    await cleanupDisposableTarget(f.target);
  });
});

/** The client-facing delivery of a closed execution, as the report and SARIF read it. */
function deliver(f: Awaited<ReturnType<typeof fixture>>, execution: ReturnType<typeof closeReadinessExecutionV1>) {
  const artifacts = createReadinessArtifactsV1(f.context, { binding: f.binding, execution });
  const digest = (text: string) => createHash("sha256").update(text).digest("hex");
  return assembleReadinessDelivery({
    artifacts: { descriptorJson: artifacts.descriptorJson, executionJson: artifacts.executionJson },
    bindings: { descriptorSha256: digest(artifacts.descriptorJson), executionSha256: digest(artifacts.executionJson), originalPlanSha256: f.binding.planSha256, sourceContentSha256: f.binding.source.contentSha256 },
  });
}

// GitLab#3155: the install's dependency prefetch before containment is recorded beside the receipts, and no install may
// have run on a prefetch that did not pass. SCHEMA ONLY: no container or registry is reached.
describe("dependency prefetch record", () => {
  const prefetch = (f: Awaited<ReturnType<typeof fixture>>, change: Partial<ReadinessDependencyPrefetchV1> = {}): ReadinessDependencyPrefetchV1 => {
    const at = new Date().toISOString();
    return {
      stageId: f.plan.stages.find((row) => row.kind === "install")!.id, manager: "npm", status: "passed", reasonCode: "prefetch-verified",
      reason: "Harvey fetched the 2 package tarballs package-lock.json pins for linux/arm64 from registry.npmjs.org before containment, outside any stage, and checked each against the lockfile's sha512 integrity before storing it (10 bytes; 0 optional packages for other platforms left out), for the install stage to read offline.",
      falsifier: "An install that needed a package the store lacks stops with ENOTCACHED.", lockfile: "package-lock.json", registryHost: "registry.npmjs.org",
      platform: { os: "linux", cpu: "arm64" }, packages: { entries: 3, planned: 2, duplicates: 1, otherPlatform: 0, local: 0, verified: 2 }, bytes: 10,
      startedAt: at, endedAt: at, durationMs: 0, ...change,
    };
  };
  const refusedInstall = (f: Awaited<ReturnType<typeof fixture>>, reasonCode: string) => withheld(f).map((row) => row.kind !== "install" ? row
    : createReadinessNotAssessedReceipt(f.context, row.stageId, { reasonCode, reason: "The install was not run: a git dependency.", provenance: ["readiness dependency prefetch, before containment"], falsifier: "Pin registry tarballs." }));

  const RAN = "ran npm ci --offline from that store with no network";

  it("carries a passed prefetch beside a contained install into the artifact, the report's install edge and SARIF", async () => {
    const f = await fixture();
    const receipts = await schemaOnlyReceipts(f);
    const record = prefetch(f);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target), dependencyPrefetch: record });
    expect(execution.dependencyPrefetch).toEqual(record);
    expect(importChanged(f, execution).execution).toEqual(execution);
    const delivery = deliver(f, execution);
    const html = readinessSection(delivery);
    const install = /<article data-readiness-population="workspaceStageEdges"[^>]*>(?:(?!<\/article>)[\s\S])*?\/ install: Passed[\s\S]*?<\/article>/.exec(html)?.[0] ?? "";
    expect(install).toContain("from registry.npmjs.org before containment, outside any stage");
    expect(install).toContain(RAN);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    // The sentence on the install edge is bound: a summary without it is refused.
    const stripped = html.replace(install, install.replace(/<div class="readiness-field"><dt>dependency Prefetch<\/dt>[\s\S]*?<\/div>/, ""));
    expect(stripped).not.toBe(html);
    expect(reconcileReadinessHtml(delivery, stripped).ok).toBe(false);
    const sarif = JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery }));
    expect(sarif).toContain("Dependency prefetch (passed): Harvey fetched the 2 package tarballs");
    expect(sarif).toContain(RAN);
  });

  // 187-S1-1: the prefetch passes before the install's container exists, so its record says nothing of the install. Here the
  // stage container is refused at inspection (no target work begins): no output may say the install ran.
  it("never says the install ran when its container was refused at inspection after a passed prefetch", async () => {
    const f = await fixture();
    const install = f.plan.stages.find((row) => row.kind === "install")!;
    const admission = await admitReadinessStage(f.admission, install.id, f.target) as Admitted;
    prepareReadinessSpawn(f.context, admission);
    const refused = schemaOnlyContainedProcess();
    noTargetFacts(refused);
    Object.assign(refused, { state: "spawn-error", errors: [{ phase: "spawn", code: "CONTAINER_ISOLATION_UNVERIFIED" }] });
    refused.termination.tree = "not-started";
    Object.assign(docker(refused), { namespace: "not-started", targetWork: "not-started", metadata: "unavailable", isolationVerified: false, targetIdentity: null, observerNodeVersion: null });
    const receipt = createReadinessProcessReceipt(f.context, admission, refused, limits);
    expect(receipt.status).toBe("failed");
    const receipts = withheld(f).map((row) => row.stageId === install.id ? receipt : row);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target), dependencyPrefetch: prefetch(f) });
    const delivery = deliver(f, execution);
    const html = readinessSection(delivery);
    const sarif = JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery }));
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    for (const output of [html, sarif]) {
      expect(output).toContain("from registry.npmjs.org before containment, outside any stage");
      expect(output).not.toContain(RAN);
      expect(output).not.toMatch(/install stage then ran/i);
    }
  });

  it("refuses an install that ran on a prefetch that did not pass, and a prefetch diagnostic without its record", async () => {
    const f = await fixture();
    const ran = await schemaOnlyReceipts(f);
    const cleanup = await cleanupDisposableTarget(f.target);
    expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: ran, cleanup, dependencyPrefetch: prefetch(f, { status: "failed", reasonCode: "prefetch-integrity-mismatch", packages: { entries: 3, planned: 2, duplicates: 1, otherPlatform: 0, local: 0, verified: 1 } }) }))
      .toThrow(/install ran without a passed dependency prefetch/);
    const notRun = refusedInstall(f, "prefetch-entry-not-registry");
    const refused = prefetch(f, { status: "not-assessed", reasonCode: "prefetch-entry-not-registry", registryHost: null, packages: { entries: 1, planned: 0, duplicates: 0, otherPlatform: 0, local: 0, verified: 0 } });
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: notRun, cleanup, dependencyPrefetch: refused });
    expect(execution.stages.find((row) => row.kind === "install")).toMatchObject({ status: "not-assessed", diagnostic: { reasonCode: "prefetch-entry-not-registry" } });
    expect(execution.status).toBe("not-assessed");
    expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: notRun, cleanup })).toThrow(/prefetch diagnostic without its prefetch record/);
    expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: notRun, cleanup, dependencyPrefetch: { ...refused, reasonCode: "prefetch-fetch-failed" } })).toThrow(/dependency prefetch diagnostic binding/);
    expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: notRun, cleanup, dependencyPrefetch: prefetch(f) })).toThrow(/dependency prefetch diagnostic binding/);
  });

  // 187-R1-1: a store failure is Harvey's own disk, and the delivered row must say so, not blame the registry or the lockfile.
  it("closes and renders a prefetch-store-write-failed record as a storage failure", async () => {
    const f = await fixture();
    const reason = "Harvey could not write zod@1.0.0 in its own disposable store (a full disk, a quota or a file-size limit, not the registry or the lockfile)";
    const falsifier = "Free space under the disposable temp parent, then rerun; the registry and the lockfile were not shown to be at fault.";
    const notRun = withheld(f).map((row) => row.kind !== "install" ? row
      : createReadinessNotAssessedReceipt(f.context, row.stageId, { reasonCode: "prefetch-store-write-failed", reason: `The install was not run: ${reason}`, provenance: ["readiness dependency prefetch, before containment"], falsifier }));
    const record = prefetch(f, { status: "failed", reasonCode: "prefetch-store-write-failed", reason, falsifier, packages: { entries: 1, planned: 1, duplicates: 0, otherPlatform: 0, local: 0, verified: 0 } });
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: notRun, cleanup: await cleanupDisposableTarget(f.target), dependencyPrefetch: record });
    const delivery = deliver(f, execution);
    const html = readinessSection(delivery);
    const sarif = JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery }));
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("its own disposable store");
    expect(sarif).toContain("its own disposable store");
    expect(sarif).toContain("Dependency prefetch (failed)");
  });

  it.each([
    ["fewer verified than planned", { packages: { entries: 3, planned: 2, duplicates: 1, otherPlatform: 0, local: 0, verified: 1 } }, /accounting/],
    ["entries that do not add up", { packages: { entries: 9, planned: 2, duplicates: 1, otherPlatform: 0, local: 0, verified: 2 } }, /accounting/],
    ["a fetch with no registry host", { registryHost: null }, /accounting/],
    ["another stage", { stageId: "stage:workspace:root:build" }, /stage binding/],
    ["an unknown field", { secretToken: "x" } as Partial<ReadinessDependencyPrefetchV1>, /object fields/],
    ["a reason code outside the prefetch family", { reasonCode: "process-failed" }, /dependency prefetch status/],
  ])("refuses a passed prefetch record with %s", async (_label, change, error) => {
    const f = await fixture();
    const receipts = await schemaOnlyReceipts(f);
    expect(() => closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: { status: "not-required", root: null, reason: "schema only" }, dependencyPrefetch: prefetch(f, change) })).toThrow(error);
    await cleanupDisposableTarget(f.target);
  });
});

// GitLab#3182: a contained stage that failed after a network lookup or connection failed says so in its diagnostic, because the
// stage had no network by Harvey's design; any other failure stays the target's own `process-failed`. SCHEMA ONLY: no container runs.
describe("a contained stage failure on a withheld network", () => {
  /** A stage's receipt (the test stage unless named) for a contained run whose target exited 1 with this text on stderr (or stdout). */
  async function failed(text: string, options: { kind?: ReadinessStageV1["kind"]; stream?: "stdout" | "stderr"; code?: number; edit?: (process: ReadinessProcessEvidenceV1) => void } = {}) {
    const f = await fixture();
    const stage = f.plan.stages.find((row) => row.kind === (options.kind ?? "test"))!;
    const admission = await admitReadinessStage(f.admission, stage.id, f.target) as Admitted;
    prepareReadinessSpawn(f.context, admission);
    const process = schemaOnlyContainedProcess();
    const output = process[options.stream ?? "stderr"];
    Object.assign(output, { head: text, bytes: Buffer.byteLength(text), headBytes: Buffer.byteLength(text), sha256: createHash("sha256").update(text).digest("hex") });
    const code = options.code ?? 1;
    Object.assign(process, { succeeded: code === 0, exit: { ...process.exit!, code }, close: { ...process.close!, code } });
    options.edit?.(process);
    return { f, receipt: createReadinessProcessReceipt(f.context, admission, process, limits) };
  }

  it.each([
    ["Node's failed lookup", "stderr", "Startup Error\nError: getaddrinfo EAI_AGAIN localhost\n    at GetAddrInfoReqWrap.onlookupall", "getaddrinfo EAI_AGAIN"],
    ["Node's unreachable network", "stdout", "FetchError: request to https://api.example.test/ failed, reason: connect ENETUNREACH 192.0.2.1:443", "ENETUNREACH"],
    ["glibc's failed lookup", "stderr", "socket.gaierror: [Errno -3] Temporary failure in name resolution", "Temporary failure in name resolution"],
    ["glibc's unreachable network", "stderr", "OSError: [Errno 101] Network is unreachable", "Network is unreachable"],
  ] as const)("names the withheld network in the diagnostic for %s", async (_label, stream, text, sign) => {
    const { f, receipt } = await failed(text, { stream });
    expect(receipt).toMatchObject({ status: "failed", diagnostic: { reasonCode: "process-failed-network-withheld" } });
    if (receipt.status !== "failed") throw new Error("expected a failed receipt");
    expect(receipt.diagnostic.reason).toContain(`its output reads "${sign}"`);
    expect(receipt.diagnostic.reason).toContain("may come from that containment rather than from the target's own code");
    expect(receipt.diagnostic.provenance).toContain(`network failure sign in the stage's captured output: ${sign}`);
    await cleanupDisposableTarget(f.target);
  });

  it.each([
    ["an assertion failure", "AssertionError: expected 2 to be 3", {}],
    ["a refused loopback connection, a service the target did not start", "Error: connect ECONNREFUSED 127.0.0.1:5432", {}],
    ["a lookup failure in a run outside Harvey's container, where no network was withheld", "getaddrinfo EAI_AGAIN localhost",
      { edit: (p: ReadinessProcessEvidenceV1) => { p.containment = { kind: "native-process-group", descendantOwnership: "unproven", groupObservation: "absent" }; } }],
  ] as const)("keeps %s the target's own process-failed", async (_label, text, options) => {
    const { f, receipt } = await failed(text, options);
    if (receipt.status !== "failed") throw new Error("expected a failed receipt");
    expect(receipt.diagnostic.reasonCode).not.toBe("process-failed-network-withheld");
    await cleanupDisposableTarget(f.target);
  });

  // 194-S1-1: a network sign in the output of a run that failed one of Harvey's own checks says nothing about why it failed, so the
  // generic reason stays and the failed check stays the lead, whether the command exited 0 or not.
  const keptContainer = (p: ReadinessProcessEvidenceV1) => { p.succeeded = false; docker(p).cleanup = "retained"; p.errors.push({ phase: "termination", code: "CONTAINER_REMOVAL_UNCONFIRMED" }); };
  const forcedClose = (p: ReadinessProcessEvidenceV1) => { p.succeeded = false; p.termination.stdioForcedClosed = true; };
  it.each([
    ["exit 0, the container kept after the run", "connect ENETUNREACH 192.0.2.1:443", 0, keptContainer],
    ["exit 0, the output force-closed", "getaddrinfo EAI_AGAIN registry.npmjs.org", 0, forcedClose],
    ["exit 1, the container kept after the run", "connect ENETUNREACH 192.0.2.1:443", 1, keptContainer],
    ["exit 1, the output force-closed", "Temporary failure in name resolution", 1, forcedClose],
  ] as const)("keeps the generic reason for a run with %s, whatever network sign it printed", async (_label, text, code, edit) => {
    const { f, receipt } = await failed(text, { code, edit });
    expect(receipt).toMatchObject({ status: "failed", diagnostic: { reasonCode: "process-failed" } });
    if (receipt.status !== "failed") throw new Error("expected a failed receipt");
    expect(receipt.diagnostic.reason).not.toContain("network");
    await cleanupDisposableTarget(f.target);
  });

  it("passes a stage that printed a lookup failure and exited 0", async () => {
    const { f, receipt } = await failed("getaddrinfo EAI_AGAIN telemetry.example.test (ignored)", { code: 0 });
    expect(receipt.status).toBe("passed");
    await cleanupDisposableTarget(f.target);
  });

  it("carries the withheld-network diagnostic through closure into the report's install edge and SARIF", async () => {
    const { f, receipt } = await failed("npm error request to https://registry.npmjs.org/left-pad failed, reason: getaddrinfo EAI_AGAIN registry.npmjs.org", { kind: "install" });
    const receipts = withheld(f).map((row) => row.stageId === receipt.stageId ? receipt : row);
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts, cleanup: await cleanupDisposableTarget(f.target) });
    expect(importChanged(f, execution).execution).toEqual(execution);
    const delivery = deliver(f, execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("process-failed-network-withheld");
    expect(html).toContain("Readiness stages run with no network by design");
    expect(JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery }))).toContain("Readiness stages run with no network by design");
  });
});

// GitLab#3203: a contained stage that failed at Harvey's own memory or process limit says so in its diagnostic, from what the containment
// recorded (the daemon's out-of-memory flag, the kernel's count of refused process creations), never from the stage's output (194-S1-1).
// SCHEMA ONLY: no container runs; src/readiness-stage-limits.test.ts and the physical rows of src/readiness-process-containment.test.ts
// show the runner recording these values.
describe("a contained stage failure at Harvey's memory or process limit", () => {
  type StageLimits = NonNullable<Extract<ReadinessProcessEvidenceV1["containment"], { kind: "docker-pid-namespace" }>["stageLimits"]>;
  const GIB = 2 ** 30;
  const recorded = (change: Partial<StageLimits> = {}): StageLimits => ({ memoryBytes: 2 * GIB, pidsLimit: 512, oomKilled: false, pidsLimitHits: 0, ...change });

  /** The receipt of one stage of `f` for a contained run that ended with `end`, printed `text` on stderr and recorded `stageLimits`. */
  async function receiptFor(f: Awaited<ReturnType<typeof fixture>>, kind: ReadinessStageV1["kind"], stageLimits: StageLimits | undefined, end: { code: number | null; signal?: NodeJS.Signals | null }, text = "", edit?: (process: ReadinessProcessEvidenceV1) => void) {
    const stage = f.plan.stages.find((row) => row.kind === kind)!;
    const admission = await admitReadinessStage(f.admission, stage.id, f.target) as Admitted;
    prepareReadinessSpawn(f.context, admission);
    const process = schemaOnlyContainedProcess();
    Object.assign(process.stderr, { head: text, bytes: Buffer.byteLength(text), headBytes: Buffer.byteLength(text), sha256: createHash("sha256").update(text).digest("hex") });
    const signal = end.signal ?? null;
    Object.assign(process, { succeeded: end.code === 0 && signal === null, exit: { ...process.exit!, code: end.code, signal }, close: { ...process.close!, code: end.code, signal } });
    if (stageLimits) docker(process).stageLimits = stageLimits;
    edit?.(process);
    return createReadinessProcessReceipt(f.context, admission, process, limits);
  }
  async function limited(stageLimits: StageLimits | undefined, end: { code: number | null; signal?: NodeJS.Signals | null }, text = "", edit?: (process: ReadinessProcessEvidenceV1) => void) {
    const f = await fixture();
    try { return await receiptFor(f, "test", stageLimits, end, text, edit); } finally { await cleanupDisposableTarget(f.target); }
  }
  const diagnosticOf = (receipt: StageReceiptV1) => { if (receipt.status !== "failed") throw new Error(`expected a failed receipt, got ${receipt.status}`); return receipt.diagnostic; };

  it("says the memory limit most likely stopped the stage when its command ended on a SIGKILL Harvey did not send and the daemon reported an out-of-memory kill", async () => {
    const diagnostic = diagnosticOf(await limited(recorded({ oomKilled: true }), { code: null, signal: "SIGKILL" }));
    expect(diagnostic.reasonCode).toBe("process-failed-memory-limit-likely");
    expect(diagnostic.reason).toContain("while the kernel killed a process of the stage's container for exceeding Harvey's stage memory limit (2 GiB, no swap), so that limit most likely stopped the stage");
    expect(diagnostic.provenance).toContain("the daemon's inspection of the ended stage container: State.OOMKilled true at a 2147483648-byte memory limit");
  });

  // 199-S1-1: the daemon's flag is per container and the SIGKILL may be the target's own, so no memory-limit reading may state as fact
  // that Harvey's limit stopped the stage, nor clear the target's code of the failure.
  it.each([
    ["its command killed by a SIGKILL Harvey did not send", { code: null, signal: "SIGKILL" as const }],
    ["exit code 137", { code: 137 }],
    ["exit code 3", { code: 3 }],
  ])("attributes the failure to the memory limit only as likely or possible, never as fact, for %s", async (_label, end) => {
    const { reason } = diagnosticOf(await limited(recorded({ oomKilled: true }), end));
    expect(reason).toMatch(/most likely stopped the stage|may come from that limit/);
    expect(reason).not.toMatch(/\bwas stopped by\b|\bstopped by Harvey|not a failure the target|This is Harvey's containment limit/i);
  });

  it.each([
    ["exit code 3, a child killed", { code: 3 }, "with exit code 3"],
    ["exit code 137, as npm run reports a script's shell whose command the kernel killed", { code: 137 }, "with exit code 137, the code a shell reports for a command it ran that was killed by SIGKILL"],
    ["SIGTERM, from the target's own code", { code: null, signal: "SIGTERM" as const }, "on SIGTERM"],
  ])("says only that the failure may come from the memory limit when the daemon reported an out-of-memory kill and the command ended with %s", async (_label, end, ending) => {
    const diagnostic = diagnosticOf(await limited(recorded({ oomKilled: true }), end));
    expect(diagnostic.reasonCode).toBe("process-failed-memory-limit");
    expect(diagnostic.reason).toContain(`exceeding Harvey's stage memory limit (2 GiB, no swap), and the stage's command then ended ${ending}. This failure may come from that limit`);
  });

  it.each([
    [1, "refused a new process or thread in the stage's container at Harvey's stage process limit (512 processes)"],
    [7, "refused new processes or threads 7 times in the stage's container at Harvey's stage process limit (512 processes)"],
  ])("says the failure may come from the process limit when the kernel refused %i process creation(s) at it", async (hits, text) => {
    const diagnostic = diagnosticOf(await limited(recorded({ pidsLimitHits: hits }), { code: 4 }, "Error: spawn sleep EAGAIN"));
    expect(diagnostic.reasonCode).toBe("process-failed-process-limit");
    expect(diagnostic.reason).toContain(text);
    expect(diagnostic.reason).toContain("may come from that limit");
    expect(diagnostic.provenance).toContain(`the kernel's count of refused process creations in the stage container's own cgroup (pids.events max): ${hits}`);
  });

  // 194-S1-1: what the target prints selects nothing; only the containment's own record does.
  it.each([
    ["a printed process-creation failure", "Error: spawn EAGAIN\npthread_create: Resource temporarily unavailable"],
    ["a printed out-of-memory kill", "Killed\nFATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"],
  ])("keeps %s the target's own process-failed when the containment recorded no limit reached", async (_label, text) => {
    for (const end of [{ code: 1 }, { code: null, signal: "SIGKILL" as const }]) {
      expect(diagnosticOf(await limited(recorded(), end, text)).reasonCode).toBe("process-failed");
    }
  });

  it("keeps a delivery made before the record existed, with no stage limits on its evidence, the target's own process-failed", async () => {
    expect(diagnosticOf(await limited(undefined, { code: null, signal: "SIGKILL" }, "Killed")).reasonCode).toBe("process-failed");
  });

  it("keeps an unobserved memory flag and an unread process count from naming a limit", async () => {
    expect(diagnosticOf(await limited(recorded({ oomKilled: null, pidsLimitHits: null }), { code: null, signal: "SIGKILL" })).reasonCode).toBe("process-failed");
  });

  it("names the memory limit before the process limit and before a withheld network when the record shows both limits reached", async () => {
    const diagnostic = diagnosticOf(await limited(recorded({ oomKilled: true, pidsLimitHits: 2 }), { code: 1 }, "getaddrinfo EAI_AGAIN registry.npmjs.org"));
    expect(diagnostic.reasonCode).toBe("process-failed-memory-limit");
    expect(diagnosticOf(await limited(recorded({ pidsLimitHits: 2 }), { code: 1 }, "getaddrinfo EAI_AGAIN registry.npmjs.org")).reasonCode).toBe("process-failed-process-limit");
  });

  it.each([
    ["an out-of-memory kill", recorded({ oomKilled: true })],
    ["refused process creations", recorded({ pidsLimitHits: 5 })],
  ])("passes a stage that exited 0 after %s", async (_label, stageLimits) => {
    expect((await limited(stageLimits, { code: 0 })).status).toBe("passed");
  });

  // Harvey's own failed check or stop leads, as for the withheld network (194-S1-1).
  it.each([
    ["Harvey's timeout stopped it", (p: ReadinessProcessEvidenceV1) => { p.state = "timed-out"; p.termination.reason = "timeout"; p.termination.attempts.push({ at: p.exit!.at, signal: "SIGKILL", status: "sent", code: null }); }, "timed-out"],
    ["the container was kept after the run", (p: ReadinessProcessEvidenceV1) => { docker(p).cleanup = "retained"; p.errors.push({ phase: "termination", code: "CONTAINER_REMOVAL_UNCONFIRMED" }); }, "process-failed"],
    ["Harvey sent the SIGKILL, with no deadline recorded", (p: ReadinessProcessEvidenceV1) => { p.termination.attempts.push({ at: p.exit!.at, signal: "SIGKILL", status: "sent", code: null }); }, "process-failed"],
  ] as const)("keeps the generic reason for a run in which %s, whatever the memory flag", async (_label, edit, reasonCode) => {
    expect(diagnosticOf(await limited(recorded({ oomKilled: true, pidsLimitHits: 3 }), { code: null, signal: "SIGKILL" }, "", edit)).reasonCode).toBe(reasonCode);
  });

  it.each([
    ["a record of a container whose target was never started", (p: ReadinessProcessEvidenceV1) => { noTargetFacts(p); p.state = "spawn-error"; p.errors.push({ phase: "spawn", code: "ENOENT" }); const c = docker(p); c.namespace = "not-started"; c.targetWork = "not-started"; c.metadata = "unavailable"; c.targetIdentity = null; c.observerNodeVersion = null; p.termination.tree = "not-started"; }],
    ["a kernel count without the observer's verified record", (p: ReadinessProcessEvidenceV1) => { noTargetFacts(p); p.state = "observer-error"; p.errors.push({ phase: "observer", code: "OBSERVER_METADATA_UNVERIFIED" }); const c = docker(p); c.metadata = "unavailable"; c.targetWork = "unknown"; c.targetIdentity = null; c.observerNodeVersion = null; }],
    ["a negative count", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.pidsLimitHits = -1; }],
    ["a memory flag that is not a flag", (p: ReadinessProcessEvidenceV1) => { (docker(p).stageLimits as { oomKilled: unknown }).oomKilled = "true"; }],
    ["no memory limit", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.memoryBytes = 0; }],
    ["an unknown field", (p: ReadinessProcessEvidenceV1) => { (docker(p).stageLimits as Record<string, unknown>).diskBytes = 10; }],
  ])("refuses %s", async (_label, edit) => {
    await expect(limited(recorded({ oomKilled: true, pidsLimitHits: 1 }), { code: 1 }, "", edit)).rejects.toThrow(/stage limit|integer|object fields/);
  });

  /** One closure of `f` with these receipts in place of withheld ones, and the report section and SARIF of its delivery. */
  async function delivered(f: Awaited<ReturnType<typeof fixture>>, own: StageReceiptV1[]) {
    const byStage = new Map(own.map((row) => [row.stageId, row]));
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: withheld(f).map((row) => byStage.get(row.stageId) ?? row), cleanup: await cleanupDisposableTarget(f.target) });
    expect(importChanged(f, execution).execution).toEqual(execution);
    const delivery = deliver(f, execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    return { html, sarif: JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery })) };
  }

  it("carries each stage's own limit diagnostic through one closure into the report's stage edges and SARIF", async () => {
    // The install passed though a process of it was killed at the memory limit; of the stages after it, one failed after refused process
    // creations and one printed a process-creation failure the kernel never counted.
    const f = await fixture();
    const install = await receiptFor(f, "install", recorded({ oomKilled: true }), { code: 0 });
    const codegen = await receiptFor(f, "codegen", recorded(), { code: 0 });
    const test = await receiptFor(f, "test", recorded({ pidsLimitHits: 3 }), { code: 1 });
    const typecheck = await receiptFor(f, "typecheck", recorded(), { code: 2 }, "Error: spawn EAGAIN");
    expect([install.status, codegen.status, test.status, typecheck.status]).toEqual(["passed", "passed", "failed", "failed"]);
    const { html, sarif } = await delivered(f, [install, codegen, test, typecheck]);
    for (const text of ["process-failed-process-limit", "at Harvey's stage process limit (512 processes)", "(process-failed)"]) expect(html).toContain(text);
    expect(html).not.toMatch(/memory-limit/);
    for (const text of ["at Harvey's stage process limit (512 processes)", "The stage did not produce complete successful process evidence (process-failed)"]) expect(sarif).toContain(text);

    const stopped = await fixture();
    const { html: stoppedHtml, sarif: stoppedSarif } = await delivered(stopped, [await receiptFor(stopped, "install", recorded({ oomKilled: true }), { code: null, signal: "SIGKILL" })]);
    for (const text of ["process-failed-memory-limit-likely", "so that limit most likely stopped the stage"]) expect(stoppedHtml).toContain(text);
    expect(stoppedSarif).toContain("so that limit most likely stopped the stage");

    const possible = await fixture();
    const { html: possibleHtml } = await delivered(possible, [await receiptFor(possible, "install", recorded({ oomKilled: true }), { code: 3 })]);
    expect(possibleHtml).toContain("process-failed-memory-limit");
  });

  // GitLab#3205: the run's disposable copy sits on a filesystem Harvey required to be within its disk cap before any stage ran
  // (src/audit-readiness-clock.test.ts runs that through the plan); a stage that failed with it all but full may have been stopped by
  // the cap, read from the free space Harvey measured once the container ended and never from the output.
  const FULL = 64 * 1024 * 1024;
  // The size APFS gave a volume made with `-quota 10g` (MEASURED 2026-12-20): 10 GB rounded up to whole 4,096-byte blocks.
  const QUOTA_10G = 10_000_003_072;
  const disk = (availableBytes: number, capacityBytes = QUOTA_10G, blockBytes = 4_096) => ({ capacityBytes, availableBytes, blockBytes });

  it.each([
    ["nothing free", 0],
    ["one byte under the mark Harvey reads as full", FULL - 1],
  ])("says the failure may come from Harvey's disk cap when the stage left %s on the capped filesystem", async (_label, free) => {
    const diagnostic = diagnosticOf(await limited(recorded({ disk: disk(free) }), { code: 1 }, "npm error code ENOSPC"));
    expect(diagnostic.reasonCode).toBe("process-failed-disk-limit");
    expect(diagnostic.reason).toContain(`ended with exit code 1 with ${free} bytes left free on the 10000003072-byte filesystem that holds the run's disposable copy, which Harvey requires to be at most 10 GB so that the stages' writes there are held to its size`);
    expect(diagnostic.reason).toContain("this failure may come from the space Harvey's disk limit left, which the host's own free space can lower further, rather than from the target's own code");
    expect(diagnostic.reason).not.toContain("machine's disk");
    expect(diagnostic.provenance).toContain(`Harvey's reading of that filesystem (statfs) once the stage's container ended: ${free} of 10000003072 bytes free, below the ${FULL} bytes Harvey reads as full`);
  });

  it("keeps the target's own process-failed when the capped filesystem had room left, whatever the output says", async () => {
    for (const free of [FULL, 5_000_000_000]) {
      expect(diagnosticOf(await limited(recorded({ disk: disk(free) }), { code: 1 }, "npm error code ENOSPC\nENOSPC: no space left on device")).reasonCode).toBe("process-failed");
    }
  });

  it("names no disk cap for a full filesystem larger than the cap, which only a run that skipped the cap's check could record", async () => {
    expect(diagnosticOf(await limited(recorded({ disk: disk(0, 500_000_000_000) }), { code: 1 })).reasonCode).toBe("process-failed");
    // One 4,096-byte block past the cap rounded up to the block is past the cap.
    expect(diagnosticOf(await limited(recorded({ disk: disk(0, QUOTA_10G + 4_096) }), { code: 1 })).reasonCode).toBe("process-failed");
  });

  it("passes a stage that exited 0 on a full filesystem, and names the memory and process limits before the disk, and the disk before a withheld network", async () => {
    expect((await limited(recorded({ disk: disk(0) }), { code: 0 })).status).toBe("passed");
    expect(diagnosticOf(await limited(recorded({ oomKilled: true, disk: disk(0) }), { code: 1 })).reasonCode).toBe("process-failed-memory-limit");
    expect(diagnosticOf(await limited(recorded({ pidsLimitHits: 2, disk: disk(0) }), { code: 1 })).reasonCode).toBe("process-failed-process-limit");
    expect(diagnosticOf(await limited(recorded({ disk: disk(0) }), { code: 1 }, "getaddrinfo EAI_AGAIN registry.npmjs.org")).reasonCode).toBe("process-failed-disk-limit");
  });

  it.each([
    ["more free than its size", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.disk = disk(11, 10); }],
    ["a negative free space", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.disk = disk(-1); }],
    ["no size", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.disk = disk(0, 0); }],
    ["no block size", (p: ReadinessProcessEvidenceV1) => { docker(p).stageLimits!.disk = disk(0, QUOTA_10G, 0); }],
    ["no block size field", (p: ReadinessProcessEvidenceV1) => { const two: Partial<ReturnType<typeof disk>> = disk(0); delete two.blockBytes; docker(p).stageLimits!.disk = two as never; }],
    ["an unknown field", (p: ReadinessProcessEvidenceV1) => { Object.assign(docker(p).stageLimits!.disk!, { quotaBytes: 1 }); }],
  ])("refuses a disk reading with %s", async (_label, edit) => {
    await expect(limited(recorded({ disk: disk(0) }), { code: 1 }, "", edit)).rejects.toThrow(/stage disk observation|integer|object fields/);
  });

  // GitLab#3218: each stream keeps its first and last bytes; the byte count and SHA-256 cover all of it. A stream kept in part changes
  // no result and hides no reason: before, any such stage read "output-truncated", a stage that exited 0 and one a limit stopped alike.
  function longStream(stream: ReadinessProcessEvidenceV1["stdout"], text: string): void {
    const bytes = Buffer.from(text);
    Object.assign(stream, {
      bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), complete: true, truncated: true,
      head: bytes.subarray(0, limits.headBytes).toString("utf8"), tail: bytes.subarray(bytes.length - limits.tailBytes).toString("utf8"),
      headBytes: limits.headBytes, tailBytes: limits.tailBytes, omittedBytes: bytes.length - limits.headBytes - limits.tailBytes,
    });
  }
  const chatty = (last = "") => (p: ReadinessProcessEvidenceV1) => { longStream(p.stdout, "o".repeat(20_000)); longStream(p.stderr, "e".repeat(20_000) + last); };
  const NOTE = "The stage's output is shortened in this receipt (standard output: the first 256 and the last 256 of its 20000 bytes are kept; standard error: the first 256 and the last 256 of its 20000 bytes are kept). Each stream's byte count and SHA-256 cover all of it, and shortening it does not change the stage's result.";

  it("passes a contained stage that exited 0 though it printed past the kept head and tail, and notes that its output was shortened", async () => {
    const receipt = await limited(recorded(), { code: 0 }, "", chatty());
    if (receipt.execution.kind !== "process") throw new Error("expected a process receipt");
    expect({ status: receipt.status, succeeded: receipt.execution.process.succeeded, stdout: receipt.execution.process.stdout.truncated }).toEqual({ status: "passed", succeeded: true, stdout: true });
    expect(readinessStageOutputNote(receipt)).toBe(NOTE);
  });

  it.each([
    ["ended on a SIGKILL Harvey did not send after an out-of-memory kill", recorded({ oomKilled: true }), { code: null, signal: "SIGKILL" as const }, "", "process-failed-memory-limit-likely"],
    ["exited 1 after refused process creations", recorded({ pidsLimitHits: 4 }), { code: 1 }, "", "process-failed-process-limit"],
    ["exited 1 with the capped filesystem full", recorded({ disk: disk(0) }), { code: 1 }, "", "process-failed-disk-limit"],
    ["exited 1 after a lookup the stage's network withheld, printed last", recorded(), { code: 1 }, "\nnpm error getaddrinfo EAI_AGAIN registry.npmjs.org\n", "process-failed-network-withheld"],
    ["exited 1 with no limit or network sign", recorded(), { code: 1 }, "", "process-failed"],
  ])("gives a stage that %s and printed past the kept head and tail its own reason", async (_label, stageLimits, end, last, reasonCode) => {
    expect(diagnosticOf(await limited(stageLimits, end, "", chatty(last))).reasonCode).toBe(reasonCode);
  });

  it("carries the output note of a passed and of a failed stage to the report's stage edges, beside each stage's own result", async () => {
    const f = await fixture();
    const install = await receiptFor(f, "install", recorded(), { code: 0 }, "", chatty());
    const codegen = await receiptFor(f, "codegen", recorded(), { code: 0 });
    const test = await receiptFor(f, "test", recorded({ oomKilled: true }), { code: null, signal: "SIGKILL" }, "", chatty());
    expect([install.status, codegen.status, test.status]).toEqual(["passed", "passed", "failed"]);
    const { html } = await delivered(f, [install, codegen, test]);
    expect(html.split(NOTE).length - 1).toBe(2);
    expect(html).toContain("process-failed-memory-limit-likely");
    expect(html).not.toContain("output-truncated");
  });

  it("still validates, and still fails, a delivery made before GitLab#3218 that failed a contained stage on its shortened output alone", async () => {
    const f = await fixture();
    const own = [await receiptFor(f, "install", recorded(), { code: 0 }), await receiptFor(f, "codegen", recorded(), { code: 0 }), await receiptFor(f, "test", recorded(), { code: 0 }, "", chatty())];
    const byStage = new Map(own.map((row) => [row.stageId, row]));
    const execution = closeReadinessExecutionV1(f.context, { binding: f.binding, receipts: withheld(f).map((row) => byStage.get(row.stageId) ?? row), cleanup: await cleanupDisposableTarget(f.target) });
    const legacy = structuredClone(execution);
    const old = legacy.stages.find((row) => row.kind === "test")!;
    if (old.execution.kind !== "process") throw new Error("expected a process receipt");
    old.execution.process.succeeded = false;
    Object.assign(old, { status: "failed", diagnostic: { reasonCode: "output-truncated", reason: "The stage did not produce complete successful process evidence (output-truncated).", provenance: [`bounded process observation for ${old.stageId}`], falsifier: "Rerun the authorized stage." } });
    Object.assign(legacy, { status: "failed" });
    expect(importChanged(f, execution, legacy).execution).toEqual(legacy);
    // Its report and SARIF give the stage's old reason, without the note that says shortening changes no result.
    const delivery = deliver(f, legacy);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("output-truncated");
    expect(html).not.toContain("shortening it does not change the stage's result");
    const sarif = JSON.stringify(toSarif([], { coverage: [] }, { readiness: delivery }));
    expect(sarif).toContain("output-truncated");
    expect(sarif).not.toContain("shortening it does not change the stage's result");
    // That record may not claim to have passed.
    const claimed = structuredClone(legacy);
    const passed = claimed.stages.find((row) => row.kind === "test")!;
    delete (passed as { diagnostic?: unknown }).diagnostic;
    Object.assign(passed, { status: "passed" });
    Object.assign(claimed, { status: execution.status });
    expect(() => importChanged(f, execution, claimed)).toThrow(/process status mismatch/);
  });
});
