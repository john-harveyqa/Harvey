import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { discoverReadinessPlan, type ReadinessPlanV1, type ReadinessStageKind } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { parseReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { validateReadinessDeliveryV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import type { StageReceiptV1 } from "./audit-readiness-receipts.js";
import { captureSourceSentinel, type SourceSentinelV1 } from "./disposable-target.js";
import { validateFindings, type FindingsDocument } from "./findings.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(REPO_ROOT, "src", "__fixtures__", "audit-readiness");
const ENABLED = process.env.HARVEY_READINESS_E2E === "1";
// Each subprocess is awaited, leaving the worker's RPC channel free. One test may
// need a source-specific disabled audit before its executed audit; neither blocks JS.
const CHILD_TIMEOUT_MS = 180_000;
const CASE_TIMEOUT_MS = CHILD_TIMEOUT_MS * 2 + 30_000;
const STAGE_TIMEOUT_MS = 10_000;
const SCRIPT_KINDS = ["codegen", "build", "typecheck", "lint", "test"] as const;
const SHAPES = ["monorepo", "missing-scripts", "postinstall-codegen", "environment-dependent-tests", "failure-continuation", "unsupported-tooling"] as const;
const APPROVED_NAMES = ["READINESS_REQUIRED", "READINESS_TOKEN", "READINESS_TRIGGER"];
const CANARIES = {
  READINESS_TOKEN: "private-e2e-output-canary-1898-b8ae6df1",
  READINESS_REQUIRED: "private-e2e-required-value-1898-c3aed721",
  READINESS_TRIGGER: "private-e2e-failure-switch-1898-d2f6ac83",
};
type Shape = typeof SHAPES[number];
type ScriptKind = typeof SCRIPT_KINDS[number];
type Direction = "adverse" | "supported";
interface FixturePackage {
  dir: string;
  name: string;
  stages: ScriptKind[];
  workspaces?: string[];
  postinstall?: string;
  failureStage?: ScriptKind;
  requiresEnvironment?: boolean;
}
interface Fixture { shape: Shape; packageManager?: string; packages: FixturePackage[] }
interface Target {
  path: string;
  fixture: Fixture;
  plan: ReadinessPlanV1;
  source: SourceSentinelV1;
  authorityPath: string;
  baseline?: FindingsDocument;
}
interface ChildResult { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }

if (!ENABLED) console.warn("Audit Readiness E2E SKIPPED: set HARVEY_READINESS_E2E=1 plus HARVEY_READINESS_DOCKER_SOCKET and HARVEY_READINESS_DOCKER_IMAGE to run the six real orchestrator/contained-target/renderer fixture pairs. This opt-in is not part of the light suite.");

const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
const json = (value: unknown) => JSON.stringify(value, null, 2) + "\n";
const workspaceId = (dir: string) => `workspace:${dir === "." ? "root" : dir}`;
const stageId = (dir: string, kind: ReadinessStageKind) => `stage:${workspaceId(dir)}:${kind}`;

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, child]) => [key, canonical(child)]));
  return value;
}

function childEnvironment(direction: Direction, shape: Shape): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const name of APPROVED_NAMES) delete env[name];
  env.READINESS_TOKEN = CANARIES.READINESS_TOKEN;
  if (direction === "supported") env.READINESS_REQUIRED = CANARIES.READINESS_REQUIRED;
  if (direction === "adverse" && ["monorepo", "postinstall-codegen", "failure-continuation"].includes(shape)) env.READINESS_TRIGGER = CANARIES.READINESS_TRIGGER;
  return env;
}

async function runChild(command: string, args: string[], out: string, env: NodeJS.ProcessEnv): Promise<ChildResult> {
  await mkdir(out, { recursive: true });
  const startedAt = new Date().toISOString();
  const started = performance.now();
  let firstByteAt: string | null = null;
  let firstByte: number | null = null;
  let timedOut = false;
  let spawnError: string | null = null;
  const child = spawn(command, args, { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "pipe", "pipe"], env });
  const result = await new Promise<ChildResult>((resolveResult) => {
    let stdout = "", stderr = "";
    const deadline = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) {
        try { process.kill(-child.pid, "SIGKILL"); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") spawnError = String(error); }
      }
    }, CHILD_TIMEOUT_MS);
    const observe = () => {
      if (firstByte !== null) return;
      firstByte = performance.now();
      firstByteAt = new Date().toISOString();
    };
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => { observe(); stdout += chunk; });
    child.stderr.on("data", (chunk: string) => { observe(); stderr += chunk; });
    child.once("error", (error) => { spawnError = error.message; });
    child.once("close", (code, signal) => { clearTimeout(deadline); resolveResult({ code, signal, stdout, stderr }); });
  });
  const ended = performance.now();
  const invocation = {
    argv: [command, ...args], cwd: REPO_ROOT, controller: { node: process.version, platform: process.platform, arch: process.arch },
    startedAt, firstByteAt, endedAt: new Date().toISOString(), durationMs: ended - started,
    fromFirstByteMs: firstByte === null ? null : ended - firstByte,
    code: result.code, signal: result.signal, timedOut, spawnError,
    stdout: { bytes: Buffer.byteLength(result.stdout), sha256: sha256(result.stdout) },
    stderr: { bytes: Buffer.byteLength(result.stderr), sha256: sha256(result.stderr) },
  };
  await Promise.all([
    writeFile(join(out, "stdout.log"), result.stdout), writeFile(join(out, "stderr.log"), result.stderr),
    writeFile(join(out, "invocation.json"), json(invocation)),
  ]);
  for (const secret of Object.values(CANARIES)) expect(result.stdout + result.stderr + json(invocation)).not.toContain(secret);
  expect(spawnError, `${command} could not start`).toBeNull();
  expect(timedOut, `Child deadline; retained logs: ${out}`).toBe(false);
  console.info(`${dirname(out)}: ${command} exited ${result.code} after ${Math.round(ended - started)}ms; first byte ${firstByteAt ?? "absent"}`);
  return result;
}

async function materialize(shape: Shape, direction: Direction, root: string, evidence: string): Promise<Target> {
  const fixture = JSON.parse(await readFile(join(FIXTURES, shape, "target.json"), "utf8")) as Fixture;
  if (direction === "supported" && shape === "missing-scripts") fixture.packages[0]!.stages = [...SCRIPT_KINDS];
  if (direction === "supported" && shape === "unsupported-tooling") fixture.packageManager = "npm@10.9.2";
  const path = join(root, "source");
  const manifests: Record<string, unknown> = {};
  for (const pkg of fixture.packages) {
    const dir = join(path, pkg.dir);
    await mkdir(dir, { recursive: true });
    const scripts = Object.fromEntries(pkg.stages.map((kind) => [kind, `node stage.cjs ${kind}${kind === "test" && pkg.requiresEnvironment ? ' "$READINESS_REQUIRED"' : ""}`]));
    if (pkg.postinstall) scripts.postinstall = pkg.postinstall;
    const manifest = { name: pkg.name, version: "1.0.0", private: true, scripts,
      ...(pkg.dir === "." ? { packageManager: fixture.packageManager ?? "npm@10.9.2" } : {}),
      ...(pkg.workspaces ? { workspaces: pkg.workspaces } : {}),
    };
    manifests[pkg.dir === "." ? "" : pkg.dir] = manifest;
    await Promise.all([
      writeFile(join(dir, "package.json"), json(manifest)),
      writeFile(join(dir, "fixture.json"), json({ shape, workspace: pkg.dir, failureStage: pkg.failureStage ?? null,
        requiresEnvironment: pkg.requiresEnvironment ?? false, requiresGenerated: pkg.stages.includes("codegen") })),
      copyFile(join(FIXTURES, "stage.cjs.txt"), join(dir, "stage.cjs")),
      copyFile(join(FIXTURES, "application.ts.txt"), join(dir, "application.ts")),
      copyFile(join(FIXTURES, "schema.sql"), join(dir, "schema.sql")),
    ]);
  }
  const links = Object.fromEntries(fixture.packages.filter((pkg) => pkg.dir !== ".").map((pkg) => [`node_modules/${pkg.name}`, { resolved: pkg.dir, link: true }]));
  await writeFile(join(path, "package-lock.json"), json({ name: fixture.packages[0]!.name, version: "1.0.0", lockfileVersion: 3, requires: true, packages: { ...manifests, ...links } }));
  const source = await captureSourceSentinel(path);
  const plan = discoverReadinessPlan(path);
  const binding = bindReadinessPlanV1(plan, source);
  const authorityPath = join(root, "authority.json");
  // The fixture grant is derived from the exact source/plan and reviewed local
  // scripts. No public descriptor or invented receipt is used as execution authority.
  const stageAuthorizations = plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => {
    expect(stage.command.bin).toBe("npm");
    expect(stage.command.args).toEqual(stage.kind === "install" ? ["ci", "--offline", "--no-audit", "--no-fund"] : ["run", stage.kind]);
    expect(fixture.packages.map((pkg) => pkg.dir)).toContain(stage.command.cwd);
    return { stageId: stage.id, effect: stage.kind === "install" ? "target-install" : "disposable-local",
      source: "operator-reviewed #1898 dependency-free E2E fixture",
      reason: "The fixture performs only local generation and marker writes in the disposable target; npm has no third-party dependencies.",
      falsifier: "Any fixture command contacts an external service or changes the original source.",
    };
  });
  await writeFile(authorityPath, json({ schemaVersion: 1, planSha256: binding.planSha256, approvedEnvNames: APPROVED_NAMES,
    stageAuthorizations, containment: { kind: "docker-local", socketPath: process.env.HARVEY_READINESS_DOCKER_SOCKET, imageId: process.env.HARVEY_READINESS_DOCKER_IMAGE },
    disposableTempParent: root, timeoutMs: STAGE_TIMEOUT_MS,
  }));
  await mkdir(evidence, { recursive: true });
  await writeFile(join(evidence, "source-and-plan.json"), json({ fixture, source, plan, binding }));
  const expectedWorkspaces = fixture.packages.map((pkg) => workspaceId(pkg.dir)).sort();
  const expectedStages = [stageId(".", "install"), ...fixture.packages.flatMap((pkg) => SCRIPT_KINDS.map((kind) => stageId(pkg.dir, kind)))].sort();
  expect(plan.workspaces.map((row) => row.id).sort()).toEqual(expectedWorkspaces);
  expect(plan.stages.map((row) => row.id).sort()).toEqual(expectedStages);
  for (const workspace of plan.workspaces) expect(workspace.stageIds).toHaveLength(6);
  return { path, fixture, plan, source, authorityPath };
}

function assertOrdinaryModules(document: FindingsDocument, baseline?: FindingsDocument): void {
  const validation = validateFindings(document);
  expect(validation.ok, validation.errors.join("\n")).toBe(true);
  expect(new Set(document.coverage?.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
  expect(document.findings.length).toBeGreaterThan(0);
  expect(document.conservation?.ok).toBe(true);
  expect(document.auditContext?.provenance?.moduleObservations.length).toBeGreaterThan(0);
  if (baseline) {
    expect(document.findings).toEqual(baseline.findings);
    expect(document.coverage).toEqual(baseline.coverage);
    expect(document.populations).toEqual(baseline.populations);
    expect(document.conservation).toEqual(baseline.conservation);
    expect(document.auditContext?.provenance?.moduleObservations).toEqual(baseline.auditContext?.provenance?.moduleObservations);
  }
}

function assertPopulations(target: Target, delivery: ReadinessEvidenceDeliveryV1): void {
  const { plan } = target;
  // The upstream public descriptor orders references lexically; the executable
  // plan orders them by stage kind. Compare the exact projected bytes and all IDs.
  const workspaces = plan.workspaces.map((row) => ({ ...row, stageIds: [...row.stageIds].sort() }));
  expect(delivery.descriptor.workspaces).toEqual(workspaces);
  expect(delivery.descriptor.applicationWorkspaceIds).toEqual(plan.workspaceInventory.applicationWorkspaceIds);
  expect(delivery.descriptor.workspaceObservations).toEqual(plan.workspaceInventory.observations);
  expect(delivery.execution.stages.map((row) => row.stageId).sort()).toEqual(plan.stages.map((row) => row.id).sort());
  const produced = {
    workspaces: workspaces.map((row) => [row.id, row] as const),
    stages: delivery.descriptor.stages.map((row) => [row.id, row] as const),
    workspaceStageEdges: plan.workspaces.flatMap((row) => row.stageIds.map((id) => [JSON.stringify([row.id, id]), { workspaceId: row.id, stageId: id }] as const)),
    receiptOccurrences: delivery.execution.stages.map((row) => [`receipt:${row.stageId}:1`, row] as const),
    artifactReferences: delivery.artifactReferences.map((row) => [row.id, row] as const),
  };
  for (const name of Object.keys(produced) as (keyof typeof produced)[]) {
    const expected = produced[name].map(([id, content]) => ({ id, sha256: sha256(JSON.stringify(canonical(content))) })).sort((a, b) => a.id.localeCompare(b.id, "en"));
    expect(delivery.populations[name], name).toEqual(expected);
    expect(delivery.conservation.populations[name], name).toEqual({ produced: expected.length, delivered: expected.length, accountedFor: 0 });
  }
  expect(delivery.conservation).toMatchObject({ ok: true, dispositions: [], errors: [] });
  expect(delivery.unitsExamined).toEqual({
    workspaces: plan.workspaces.length, uniqueStages: plan.stages.length, workspaceStageEdges: plan.workspaces.length * 6,
    receiptOccurrences: plan.stages.length, artifactReferences: 2,
    processReceipts: delivery.execution.stages.filter((row) => row.execution.kind === "process").length,
    installLifecycleReceipts: delivery.execution.stages.filter((row) => row.execution.kind === "install-lifecycle").length,
    notRunReceipts: delivery.execution.stages.filter((row) => row.execution.kind === "not-run").length,
    unverifiedReceipts: 0,
  });
  expect(delivery.interpretation).toEqual({ executionAuthenticity: "not-established", executionAuthority: "none", qualityScore: "not-defined", targetTestAssertions: "not-measured" });
  expect(delivery.rawPlanExport).toEqual({ status: "ready" });
  expect(delivery.artifactReferences).toEqual([
    { id: "readiness-validation", kind: "harvey-audit-readiness-validation", schemaVersion: 1, encoding: "utf8",
      sha256: sha256(delivery.artifacts.descriptorJson), bytes: Buffer.byteLength(delivery.artifacts.descriptorJson), location: "artifacts.descriptorJson" },
    { id: "readiness-execution", kind: "harvey-audit-readiness-execution", schemaVersion: 1, encoding: "utf8",
      sha256: sha256(delivery.artifacts.executionJson), bytes: Buffer.byteLength(delivery.artifacts.executionJson), location: "artifacts.executionJson" },
  ]);
  for (const stage of plan.stages) {
    const projected = delivery.descriptor.stages.find((row) => row.id === stage.id)!;
    const receipt = delivery.execution.stages.find((row) => row.stageId === stage.id)!;
    expect(projected).toMatchObject({ id: stage.id, kind: stage.kind, workspaceId: stage.workspaceId, assessment: stage.assessment,
      prerequisiteStageIds: stage.prerequisiteStageIds, requiredEnvNames: stage.requiredEnvNames, provenance: stage.provenance });
    expect(receipt).toMatchObject({ stageId: stage.id, kind: stage.kind, workspaceId: stage.workspaceId,
      prerequisiteStageIds: stage.prerequisiteStageIds, requiredEnvNames: stage.requiredEnvNames, provenance: stage.provenance });
    if (stage.assessment === "planned") expect(projected).toMatchObject({ command: { bin: stage.command.bin, args: stage.command.args, plannedCwd: stage.command.cwd, source: stage.command.source } });
    else expect(projected).toMatchObject({ reason: stage.reason, falsifier: stage.falsifier });
  }
}

function output(receipt: StageReceiptV1): string {
  if (receipt.execution.kind !== "process") throw new Error(`${receipt.stageId} has no process output`);
  return receipt.execution.process.stdout.head + receipt.execution.process.stdout.tail + receipt.execution.process.stderr.head + receipt.execution.process.stderr.tail;
}

function assertOutcomes(shape: Shape, direction: Direction, delivery: ReadinessEvidenceDeliveryV1): void {
  const adverse = direction === "adverse";
  const receipt = (kind: ReadinessStageKind, dir = ".") => {
    const found = delivery.execution.stages.find((row) => row.stageId === stageId(dir, kind));
    if (!found) throw new Error(`Lost ${dir}/${kind}`);
    return found;
  };
  for (const row of delivery.execution.stages) {
    let status: StageReceiptV1["status"] = "passed";
    let reason: string | undefined;
    if (adverse && shape === "missing-scripts" && row.kind !== "install") { status = "not-assessed"; reason = "missing-script-and-config"; }
    if (adverse && shape === "unsupported-tooling") { status = "not-assessed"; reason = "package-manager-not-selected"; }
    if (adverse && shape === "environment-dependent-tests" && row.kind === "test") { status = "not-assessed"; reason = "required-environment-missing"; }
    if (adverse && shape === "monorepo" && row.workspaceId === "workspace:apps/web" && row.kind === "build") { status = "failed"; reason = "process-failed"; }
    if (adverse && shape === "postinstall-codegen") {
      status = row.kind === "install" ? "failed" : "not-assessed";
      reason = row.kind === "install" ? "process-failed" : "prerequisite-not-passed";
    }
    if (adverse && shape === "failure-continuation") {
      if (row.kind === "codegen") { status = "failed"; reason = "process-failed"; }
      if (["build", "typecheck", "test"].includes(row.kind)) { status = "not-assessed"; reason = "prerequisite-not-passed"; }
    }
    expect(row.status, row.stageId).toBe(status);
    if (row.status !== "passed") {
      expect(row.diagnostic.reasonCode, row.stageId).toBe(reason);
      expect(row.diagnostic.reason.trim().length).toBeGreaterThan(0);
      expect(row.diagnostic.provenance.length).toBeGreaterThan(0);
      expect(row.diagnostic.falsifier.trim().length).toBeGreaterThan(0);
    }
    if (row.status === "not-assessed") {
      expect(row.execution.kind).toBe("not-run");
      const blockers = row.prerequisiteStageIds.filter((id) => delivery.execution.stages.find((other) => other.stageId === id)?.status !== "passed");
      expect(row.blockedByStageIds).toEqual(reason === "prerequisite-not-passed" ? blockers : []);
    } else if (shape === "postinstall-codegen" && !adverse && row.kind === "codegen") {
      expect(row.execution).toMatchObject({ kind: "install-lifecycle", fulfilledByStageId: stageId(".", "install") });
      expect(row.authority).toBeNull();
    } else {
      expect(row.execution.kind, row.stageId).toBe("process");
      if (row.execution.kind !== "process") throw new Error(`Missing process evidence for ${row.stageId}`);
      const processEvidence = row.execution.process;
      expect(processEvidence).toMatchObject({ state: "exited", succeeded: status === "passed", exit: { code: status === "passed" ? 0 : 7 }, close: { code: status === "passed" ? 0 : 7 },
        containment: { kind: "docker-pid-namespace", imageId: process.env.HARVEY_READINESS_DOCKER_IMAGE,
          namespace: "terminated", cleanup: "removed", targetWork: "begun", metadata: "verified" } });
      expect(row.authority).toMatchObject({ decision: "allowed", effect: row.kind === "install" ? "target-install" : "disposable-local" });
      expect(row.command?.actualCwd).not.toBeNull();
      expect(row.execution.limits.timeoutMs).toBe(STAGE_TIMEOUT_MS);
      expect(processEvidence.firstByteAt).not.toBeNull();
      expect(processEvidence.fromFirstByteMs).toBeGreaterThanOrEqual(0);
      for (const stream of [processEvidence.stdout, processEvidence.stderr]) {
        expect(stream).toMatchObject({ complete: true, truncated: false, redactionTruncated: false, omittedBytes: 0 });
        expect(stream.sha256).toMatch(/^[a-f0-9]{64}$/);
      }
      if (row.kind !== "install") {
        const dir = row.workspaceId === "workspace:root" ? "." : row.workspaceId.slice("workspace:".length);
        expect(output(row)).toContain(`fixture ${shape}/${dir} ${row.kind} ${status === "passed" ? "completed" : "intentional failure"}`);
        expect(output(row)).toContain("approved canary:");
        if (status === "passed" && ["build", "typecheck", "test"].includes(row.kind)) expect(output(row)).toContain("consumed generation 1");
      }
    }
  }
  if (shape === "monorepo") {
    expect(delivery.unitsExamined).toMatchObject({ workspaces: 3, uniqueStages: 16, workspaceStageEdges: 18, receiptOccurrences: 16, processReceipts: 16 });
    expect(receipt("build", "apps/api").status).toBe("passed");
    expect(receipt("test", "apps/web").status).toBe("passed");
  }
  if (shape === "postinstall-codegen") {
    const installOutput = output(receipt("install"));
    expect(installOutput).toContain(`fixture ${shape}/. codegen ${adverse ? "intentional failure" : "generated exactly once"}`);
    expect(delivery.unitsExamined.installLifecycleReceipts).toBe(adverse ? 0 : 1);
    expect(delivery.unitsExamined.processReceipts).toBe(adverse ? 1 : 5);
  }
  if (shape === "environment-dependent-tests") {
    const test = receipt("test");
    expect(test.requiredEnvNames).toEqual(["READINESS_REQUIRED"]);
    expect(test.environment.presentNames.includes("READINESS_REQUIRED")).toBe(!adverse);
    if (adverse) {
      expect(test.authority).toMatchObject({ decision: "denied", reasonCode: "required-environment-missing" });
      if (test.status === "not-assessed") expect(test.diagnostic.reason).toContain("READINESS_REQUIRED");
    } else expect(output(test)).toContain("environment delivered:");
  }
  if (shape === "failure-continuation") {
    expect(receipt("lint").status).toBe("passed");
    const codegen = receipt("codegen"), lint = receipt("lint");
    if (codegen.execution.kind !== "process" || lint.execution.kind !== "process") throw new Error("Continuation requires two real processes");
    expect(Date.parse(lint.execution.process.startedAt)).toBeGreaterThanOrEqual(Date.parse(codegen.execution.process.endedAt));
  }
  if (shape === "unsupported-tooling" && adverse) {
    expect(delivery.unitsExamined).toMatchObject({ processReceipts: 0, notRunReceipts: 6 });
    const install = receipt("install");
    if (install.status !== "not-assessed") throw new Error("Unsupported tooling acquired an execution result");
    expect(install.diagnostic.reason).toContain("unsupported-manager");
    expect(install.diagnostic.reason).toContain("bun@1.2.0");
  }
}

function decode(value: string): string {
  return value.replace(/&(amp|lt|gt|quot|#39);/g, (_, entity: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'" })[entity]!);
}
function leaves(value: unknown, path: (string | number)[] = []): [string, unknown][] {
  if (value !== null && typeof value === "object" && Object.keys(value).length) return Object.entries(value).flatMap(([key, child]) => leaves(child, [...path, Array.isArray(value) ? Number(key) : key]));
  return [[JSON.stringify(path), value]];
}
function visibleFields(html: string): [string, unknown][] {
  return [...html.matchAll(/<span data-readiness-field="([^"]*)" data-readiness-type="([^"]*)">([^<]*)<\/span>/g)].map((match) => {
    const text = decode(match[3]!);
    return [decode(match[1]!), match[2] === "string" ? text : JSON.parse(text)];
  });
}
function assertFields(html: string, expected: unknown): void {
  const actual = visibleFields(html);
  const intended = leaves(expected);
  expect(actual.length).toBe(intended.length);
  expect(new Map(actual)).toEqual(new Map(intended));
}

function assertRendered(document: FindingsDocument, delivery: ReadinessEvidenceDeliveryV1, html: string): void {
  const rows = [...html.matchAll(/<article data-readiness-population="([^"]*)" data-readiness-id="([^"]*)">([\s\S]*?)<\/article>/g)];
  const expected = {
    workspaces: delivery.descriptor.workspaces.map((row) => [row.id, row] as const),
    stages: delivery.descriptor.stages.map((row) => [row.id, row] as const),
    workspaceStageEdges: delivery.descriptor.workspaces.flatMap((row) => row.stageIds.map((id) => [JSON.stringify([row.id, id]), { workspaceId: row.id, stageId: id }] as const)),
    receiptOccurrences: delivery.execution.stages.map((row) => [`receipt:${row.stageId}:1`, row] as const),
    artifactReferences: delivery.artifactReferences.map((row) => [row.id, row] as const),
  };
  expect(rows.length).toBe(Object.values(expected).reduce((sum, population) => sum + population.length, 0));
  for (const population of Object.keys(expected) as (keyof typeof expected)[]) {
    const actual = rows.filter((row) => row[1] === population);
    expect(actual.map((row) => decode(row[2]!)).sort(), population).toEqual(expected[population].map(([id]) => id).sort());
    for (const [id, content] of expected[population]) {
      const row = actual.find((candidate) => decode(candidate[2]!) === id)![3]!;
      const unit = /<dl data-readiness-unit>([\s\S]*?)<\/dl>/.exec(row)?.[1];
      expect(unit, id).toBeDefined();
      assertFields(unit!, content);
      if (population === "workspaceStageEdges") {
        const [workspace, stage] = JSON.parse(id) as [string, string];
        const receipt = delivery.execution.stages.find((candidate) => candidate.stageId === stage)!;
        const label = { passed: "Passed", failed: "Failed", "not-assessed": "Not assessed" }[receipt.status];
        expect(decode(row)).toContain(`${workspace} / ${receipt.kind}: ${label}`);
        const summary = new Map(visibleFields(/<dl data-readiness-summary>([\s\S]*?)<\/dl>/.exec(row)![1]!));
        expect(summary.get('["status"]')).toBe(receipt.status);
        expect(summary.get('["receiptReference"]')).toBe(`receipt:${stage}:1`);
        if (receipt.status !== "passed") {
          for (const [path, value] of leaves(receipt.diagnostic)) expect(summary.get(path), `${id} ${path}`).toEqual(value);
          if (receipt.status === "not-assessed") for (const [path, value] of leaves(receipt.blockedByStageIds, ["blockedByStageIds"])) expect(summary.get(path)).toEqual(value);
        }
      }
    }
  }
  const accounting = /<article data-readiness-accounting>[\s\S]*?<dl data-readiness-unit>([\s\S]*?)<\/dl><\/article>/.exec(html)?.[1];
  expect(accounting).toBeDefined();
  assertFields(accounting!, delivery.conservation);
  const metadata = /<article data-readiness-metadata>[\s\S]*?<dl data-readiness-unit>([\s\S]*?)<\/dl><\/article>/.exec(html)?.[1];
  expect(metadata).toBeDefined();
  const descriptor = Object.fromEntries(Object.entries(delivery.descriptor).filter(([key]) => key !== "workspaces" && key !== "stages"));
  const execution = Object.fromEntries(Object.entries(delivery.execution).filter(([key]) => key !== "stages"));
  assertFields(metadata!, {
    schemaVersion: delivery.schemaVersion, kind: delivery.kind, state: delivery.state, status: delivery.status,
    interpretation: delivery.interpretation, bindings: delivery.bindings, descriptor, execution,
    rawPlanExport: delivery.rawPlanExport, unitsExamined: delivery.unitsExamined,
  });
  for (const finding of document.findings) expect(html).toContain(finding.reviewFlagOnly ? finding.location.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;") : finding.id);
  expect(html).toContain("A passed process does not establish target test assertion counts.");
}

describe.skipIf(!ENABLED).each(SHAPES)("Audit Readiness E2E %s", (shape) => {
  let root: string, evidence: string;
  let ownedWorkSettled = true;
  const targets = new Map<string, Target>();
  beforeAll(async () => {
    expect(process.env.HARVEY_READINESS_DOCKER_SOCKET, "Opted-in E2E requires a real Docker socket").toBeTruthy();
    expect(process.env.HARVEY_READINESS_DOCKER_IMAGE, "Use an immutable local image, never a moving tag").toMatch(/^sha256:[a-f0-9]{64}$/);
    root = await mkdtemp(join(process.env.HARVEY_READINESS_SHARED_PARENT ?? tmpdir(), `harvey-readiness-e2e-${shape}-`));
    const evidenceParent = process.env.HARVEY_READINESS_E2E_EVIDENCE_DIR;
    if (evidenceParent) await mkdir(evidenceParent, { recursive: true });
    evidence = evidenceParent ? await mkdtemp(join(evidenceParent, `${shape}-`)) : join(root, "evidence");
  });
  afterAll(async () => {
    if (!root) return;
    if (ownedWorkSettled) await rm(root, { recursive: true, force: true });
    else console.warn(`Readiness fixture retained at ${root}: the last invoked workload has no validated terminal cleanup observation.`);
  });

  it.each(["adverse", "supported"] as const)("%s: shipping orchestrator → JSON → shipping HTML preserves every outcome and every module", async (direction) => {
    expect(ownedWorkSettled, "A prior workload needs explicit cleanup before another fixture can execute").toBe(true);
    const sourceKey = shape === "missing-scripts" || shape === "unsupported-tooling" ? direction : "same-source";
    let target = targets.get(sourceKey);
    if (!target) {
      const targetRoot = join(root, sourceKey);
      await mkdir(targetRoot, { recursive: true });
      target = await materialize(shape, direction, targetRoot, join(evidence, sourceKey));
      targets.set(sourceKey, target);
    }
    const cli = join(REPO_ROOT, "src", "cli", "run-audit.ts");
    const env = childEnvironment(direction, shape);
    if (!target.baseline) {
      const baselinePath = join(evidence, sourceKey, "disabled.json");
      const disabled = await runChild(join(REPO_ROOT, "node_modules", ".bin", "tsx"), [cli, target.path, "--findings-out", baselinePath], join(evidence, sourceKey, "disabled-cli"), env);
      expect(disabled.code, disabled.stderr + disabled.stdout).toBe(0);
      target.baseline = JSON.parse(await readFile(baselinePath, "utf8")) as FindingsDocument;
      assertOrdinaryModules(target.baseline);
      expect(validateReadinessDeliveryV1(target.baseline.readiness)).toMatchObject({ state: "not-assessed", reasonCode: "not-requested" });
      expect(await captureSourceSentinel(target.path)).toEqual(target.source);
    }
    const out = join(evidence, direction);
    await mkdir(out, { recursive: true });
    const findingsPath = join(out, "engagement.json"), planPath = join(out, "plan.json"), executionPath = join(out, "execution.json");
    ownedWorkSettled = false;
    const result = await runChild(join(REPO_ROOT, "node_modules", ".bin", "tsx"), [cli, target.path, "--readiness-allow-target-install", "--findings-out", findingsPath,
      "--readiness-plan-out", planPath, "--readiness-execute-out", executionPath, "--readiness-authorizations", target.authorityPath], join(out, "run-audit"), env);
    const shouldFail = direction === "adverse" && ["monorepo", "postinstall-codegen", "failure-continuation"].includes(shape);
    expect(result.code, result.stderr + result.stdout).toBe(shouldFail ? 1 : 0);
    expect(result.stdout + result.stderr).toContain("READINESS LEDGER PASS");
    const document = JSON.parse(await readFile(findingsPath, "utf8")) as FindingsDocument;
    assertOrdinaryModules(document, target.baseline);
    const artifacts = { descriptorJson: await readFile(`${executionPath}.validation.json`, "utf8"), executionJson: await readFile(executionPath, "utf8") };
    const bindings = { descriptorSha256: sha256(artifacts.descriptorJson), executionSha256: sha256(artifacts.executionJson),
      originalPlanSha256: bindReadinessPlanV1(target.plan, target.source).planSha256, sourceContentSha256: target.source.contentSha256,
      ...(target.source.git.status === "present" ? { sourceGitHead: target.source.git.head } : {}),
    };
    const pair = parseReadinessArtifactsV1(artifacts, { ...bindings, originalPlan: target.plan });
    expect(pair.execution.cleanup).toMatchObject({ status: "passed", removal: { status: "removed" }, source: { status: "passed", before: target.source, after: target.source } });
    if (pair.execution.cleanup.root !== null) expect(existsSync(pair.execution.cleanup.root)).toBe(false);
    expect(await captureSourceSentinel(target.path)).toEqual(target.source);
    ownedWorkSettled = true;
    const delivery = validateReadinessDeliveryV1(document.readiness, bindings);
    if (delivery.state !== "available") throw new Error("The shipping orchestrator lost readiness evidence");
    expect(delivery.artifacts).toEqual(artifacts);
    expect(delivery.execution).toEqual(pair.execution);
    expect(delivery.descriptor).toEqual(pair.descriptor);
    expect(JSON.parse(await readFile(planPath, "utf8"))).toEqual(target.plan);
    expect(delivery.status).toBe(shouldFail ? "failed" : direction === "adverse" ? "not-assessed" : "passed");
    assertPopulations(target, delivery);
    assertOutcomes(shape, direction, delivery);
    expect(delivery.execution.cleanup).toMatchObject({ status: "passed", removal: { status: "removed" }, source: { status: "passed", before: target.source, after: target.source } });
    if (delivery.execution.cleanup.root !== null) expect(existsSync(delivery.execution.cleanup.root)).toBe(false);
    expect(await captureSourceSentinel(target.path)).toEqual(target.source);
    const htmlPath = join(out, "report.html");
    const renderer = await runChild(process.execPath, [join(FIXTURES, "render.mjs"), join(REPO_ROOT, "report-template", "render.mjs"), findingsPath, htmlPath], join(out, "render"), childEnvironment("adverse", "missing-scripts"));
    expect(renderer.code, renderer.stderr + renderer.stdout).toBe(0);
    const html = await readFile(htmlPath, "utf8");
    assertRendered(document, delivery, html);
    for (const secret of Object.values(CANARIES)) expect(json(document) + html + artifacts.descriptorJson + artifacts.executionJson + await readFile(planPath, "utf8")).not.toContain(secret);
    await writeFile(join(out, "asserted-delivery.json"), json({ shape, direction, source: target.source, bindings,
      cliExit: result.code, renderExit: renderer.code, outcome: delivery.status, units: delivery.unitsExamined,
      originalModulesUnchanged: true, readinessConserved: delivery.conservation,
      html: { bytes: Buffer.byteLength(html), sha256: sha256(html) },
      interpretation: delivery.interpretation,
    }));
  }, CASE_TIMEOUT_MS);
});
