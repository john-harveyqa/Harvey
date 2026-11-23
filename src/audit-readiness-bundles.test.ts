import { createHash } from "node:crypto";
import fs from "node:fs";
import fsPromises, { access, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import childProcess from "node:child_process";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { createReadinessReceiptContext, readinessStageConfigurationSha256 } from "./audit-readiness-receipts.js";
import { discloseReadinessSetupFailure, executeBoundReadinessPlan } from "./audit-readiness-run.js";
import { captureSourceSentinel, createDisposableTarget } from "./disposable-target.js";
import { countListings, raceOnListing } from "./directory-race-test-support.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { openOwnedMechanicalScanSession, withOwnedMechanicalSourceScan, type OwnedMechanicalScanSession } from "./scan/mechanical-session.js";
import type { ReadinessContainmentConfig } from "./readiness-process-containment.js";
import {
  createReadinessBuiltBundleSession, parseReadinessBuiltBundleAssessmentV1, READINESS_BUNDLE_LIMITS,
  readinessBuiltBundleSelectionSha256, type ReadinessBuiltBundleAssessmentV1, type ReadinessBuiltBundleExpectationsV1,
  type ReadinessBuiltBundleSelectionV1,
} from "./audit-readiness-bundles.js";

// Only the #1602 test below sets this. The default is the real parser, so every other test in the file is untouched.
let artifactPair: ((real: typeof import("./audit-readiness-artifacts.js").parseReadinessArtifactsV1, ...args: Parameters<typeof import("./audit-readiness-artifacts.js").parseReadinessArtifactsV1>) => ReturnType<typeof import("./audit-readiness-artifacts.js").parseReadinessArtifactsV1>) | null = null;
vi.mock("./audit-readiness-artifacts.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./audit-readiness-artifacts.js")>();
  return { ...actual, parseReadinessArtifactsV1: (...args: Parameters<typeof actual.parseReadinessArtifactsV1>) => artifactPair ? artifactPair(actual.parseReadinessArtifactsV1, ...args) : actual.parseReadinessArtifactsV1(...args) };
});

const CANARY = `sb_secret_${"J7pQ9zL2".repeat(5)}`;
const STALE = `sb_secret_${"R3tV8xN4".repeat(5)}`;
const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const roots: string[] = [];
const retainedRoots = new Set<string>();
const contexts: MechanicalScanContext[] = [];
const ownedSessions: OwnedMechanicalScanSession[] = [];
const containment: ReadinessContainmentConfig | undefined = process.env.HARVEY_READINESS_DOCKER_SOCKET && process.env.HARVEY_READINESS_DOCKER_IMAGE ? {
  kind: "docker-local", socketPath: process.env.HARVEY_READINESS_DOCKER_SOCKET, imageId: process.env.HARVEY_READINESS_DOCKER_IMAGE,
} : undefined;
afterEach(async () => {
  vi.restoreAllMocks();
  for (const session of ownedSessions.splice(0)) {
    const cleanup = await session.close();
    if (cleanup.status !== "passed") throw new Error("Owned mechanical fixture cleanup failed.");
  }
  for (const context of contexts.splice(0)) context.dispose();
  const retained: string[] = [];
  for (const root of roots.splice(0)) {
    if (retainedRoots.has(root)) retained.push(root);
    else await rm(root, { recursive: true, force: true });
  }
  if (retained.length) throw new Error(`Fixture cleanup requires confirmed owned-work termination: ${retained.join(", ")}`);
});

type Mode = "positive" | "clean" | "server" | "failed" | "incomplete-zero" | "missing" | "empty" | "binary" | "symlink" | "hardlink" | "special" | "deep" | "maps" | "overwrite" | "identity" | "prefix-identity" | "wide";
async function fixture(options: { mode?: Mode; monorepo?: boolean; missingSecond?: boolean; staleCustom?: boolean; secret?: string } = {}) {
  const parent = process.env.HARVEY_READINESS_SHARED_TEMP_PARENT ?? process.env.HARVEY_READINESS_SHARED_PARENT ?? tmpdir();
  const root = await realpath(await mkdtemp(join(parent, "harvey-built-bundles-"))); roots.push(root);
  const source = join(root, "source");
  await mkdir(source);
  const mode = options.mode ?? "positive";
  const pkg = {
    name: "bundle-bridge-fixture", version: "1.0.0", private: true, packageManager: "npm@10.9.2",
    ...(options.monorepo ? { workspaces: ["apps/*"] } : {}),
    scripts: { build: "node builder.cjs", ...(mode === "overwrite" ? { test: "node overwrite.cjs" } : {}) },
  };
  await writeFile(join(source, "package.json"), JSON.stringify(pkg));
  const packages: Record<string, unknown> = { "": pkg };
  if (options.monorepo) for (const name of ["one", "two"]) {
    await mkdir(join(source, "apps", name), { recursive: true });
    const child = { name: `bundle-${name}`, version: "1.0.0", private: true };
    await writeFile(join(source, "apps", name, "package.json"), JSON.stringify(child));
    packages[`apps/${name}`] = child;
    packages[`node_modules/bundle-${name}`] = { resolved: `apps/${name}`, link: true };
  }
  await writeFile(join(source, "package-lock.json"), JSON.stringify({ name: pkg.name, version: pkg.version, lockfileVersion: 3, packages }));
  const outputRoots = options.monorepo ? ["apps/one/dist", "apps/two/dist"] : [options.staleCustom ? "custom-client" : "dist"];
  await writeFile(join(source, "builder.cjs"), `
const fs = require('node:fs');
const mode = ${JSON.stringify(mode)};
const roots = ${JSON.stringify(outputRoots)};
const secret = process.env.BUNDLE_TOKEN;
const client = 'globalThis.clientToken=' + JSON.stringify(mode === 'clean' || mode === 'server' ? 'public-value' : secret) + ';';
process.stdout.write(secret + '\\n');
process.stderr.write(secret + '\\n');
fs.mkdirSync('server', { recursive: true });
fs.writeFileSync('server/private.js', 'module.exports=' + JSON.stringify(secret) + ';');
if (mode !== 'missing') for (const [index, root] of roots.entries()) {
  if (${options.missingSecond === true} && index === 1) continue;
  if (mode === 'symlink') { fs.symlinkSync('/etc', root); continue; }
  fs.mkdirSync(root, { recursive: true });
  if (mode === 'empty') continue;
  if (mode === 'hardlink') { fs.linkSync('server/private.js', root + '/client.js'); continue; }
  if (mode === 'special') { const result = require('node:child_process').spawnSync('mkfifo', [root + '/pipe']); if (result.status !== 0) process.exit(9); continue; }
  const nested = mode === 'deep' ? '/nested/deep' : '';
  fs.mkdirSync(root + nested, { recursive: true });
  fs.writeFileSync(root + nested + '/' + (mode === 'identity' ? secret : mode === 'prefix-identity' ? secret.slice(0, 12) : 'client') + '.js', client);
  fs.writeFileSync(root + '/style.css', 'body{color:black}');
  if (mode === 'wide') for (let i = 0; i < 200; i++) fs.writeFileSync(root + '/w' + i + '.js', client);
  if (mode === 'binary') fs.writeFileSync(root + '/client.wasm', Buffer.from([0,97,115,109]));
  if (mode === 'maps') fs.writeFileSync(root + '/client.js.map', JSON.stringify({version:3,sourcesContent:[client]}));
}
if (mode === 'failed') process.exitCode = 7;
if (mode === 'incomplete-zero') {
  require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { detached: true, stdio: ['ignore', 'inherit', 'inherit'] }).unref();
  setTimeout(() => process.exit(0), 150);
}
`);
  if (mode === "overwrite") await writeFile(join(source, "overwrite.cjs"), "require('node:fs').writeFileSync('dist/client.js', 'globalThis.clientToken=\"later-output\";');");
  await mkdir(join(source, options.staleCustom ? "custom-client" : "dist"), { recursive: true });
  await writeFile(join(source, options.staleCustom ? "custom-client" : "dist", "stale.js"), `globalThis.stale=${JSON.stringify(STALE)};`);
  const sentinel = await captureSourceSentinel(source);
  const plan = discoverReadinessPlan(source);
  const binding = bindReadinessPlanV1(plan, sentinel);
  const context = new MechanicalScanContext(source); contexts.push(context);
  const build = plan.stages.find((stage) => stage.kind === "build" && stage.workspaceId === "workspace:root")!;
  const requestedWorkspaceIds = options.monorepo ? ["workspace:apps/one", "workspace:apps/two"] : ["workspace:root"];
  const selection: ReadinessBuiltBundleSelectionV1 = {
    schemaVersion: 1, kind: "harvey-readiness-built-bundle-selection", originalPlanSha256: binding.planSha256,
    requestedWorkspaceIds,
    outputPolicy: { sourceMaps: "include", archives: "not-assessed", freshness: "absent-before-build" },
    limits: { ...READINESS_BUNDLE_LIMITS },
    entries: requestedWorkspaceIds.map((workspaceId, index) => ({
      status: "selected", workspaceId, buildStageId: build.id,
      stageConfigurationSha256: readinessStageConfigurationSha256(plan, build), outputRoots: [outputRoots[index]!],
      productionMode: "operator-declared-production-build",
    })),
  };
  const stageAuthorizations = plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
    stageId: stage.id, effect: stage.kind === "install" ? "target-install" as const : "disposable-local" as const,
    source: "owned synthetic bundle bridge fixture", reason: "Install uses only local workspace packages; the build writes selected disposable outputs without network access.",
    falsifier: "The stage requires an external package, service, network, or original-source write.",
  }));
  const run = async (runtime: ReadinessContainmentConfig | null = containment ?? null) => {
    retainedRoots.add(root);
    const result = await executeBoundReadinessPlan({
      sourceRoot: source, plan, binding, allowTargetInstall: true, stageAuthorizations,
      approvedEnvNames: ["BUNDLE_TOKEN"], environment: { BUNDLE_TOKEN: options.secret ?? CANARY }, containment: runtime ?? undefined,
      disposableTempParent: root, limits: { timeoutMs: 10_000, headBytes: 8_192, tailBytes: 1_024 },
      builtBundles: { selection, context },
    });
    const cleanup = result.execution.cleanup;
    if (cleanup.status !== "failed" || ("removal" in cleanup && cleanup.removal.status === "removed")) retainedRoots.delete(root);
    const evidenceParent = process.env.HARVEY_BUNDLE_CAPTURE_EVIDENCE_DIR;
    if (evidenceParent) {
      const output = join(evidenceParent, basename(root));
      await mkdir(output, { recursive: true });
      await writeFile(join(output, "descriptor.json"), result.descriptorJson);
      await writeFile(join(output, "execution.json"), result.json);
      await writeFile(join(output, result.builtBundles?.status === "ready" ? "companion.json" : "companion-refusal.json"),
        result.builtBundles?.status === "ready" ? result.builtBundles.json : JSON.stringify(result.builtBundles, null, 2) + "\n");
      await writeFile(join(output, "fixture-identity.json"), JSON.stringify({
        mode, monorepo: options.monorepo === true, missingSecond: options.missingSecond === true, staleCustom: options.staleCustom === true,
        source: sentinel, buildStageId: build.id, planSha256: binding.planSha256,
        mechanicalContextSha256: context.identity.contentDigest, selectionSha256: readinessBuiltBundleSelectionSha256(selection),
        builderSha256: hash(await readFile(join(source, "builder.cjs"))),
        descriptorSha256: result.descriptorSha256, executionSha256: result.executionSha256,
        companionSha256: result.builtBundles?.status === "ready" ? result.builtBundles.sha256 : null,
      }, null, 2) + "\n");
    }
    return result;
  };
  return { source, root, sentinel, plan, binding, context, selection, run, build };
}

function parsed(result: Awaited<ReturnType<typeof executeBoundReadinessPlan>>) {
  if (result.builtBundles?.status !== "ready") throw new Error("Expected a ready value-free built-bundle companion.");
  const assessment = result.builtBundles.assessment;
  const input = { companionJson: result.builtBundles.json, descriptorJson: result.descriptorJson, executionJson: result.json };
  const expected: ReadinessBuiltBundleExpectationsV1 = {
    companionSha256: result.builtBundles.sha256, descriptorSha256: result.descriptorSha256, executionSha256: result.executionSha256,
    originalPlanSha256: assessment.originalPlanSha256, sourceContentSha256: assessment.source.contentSha256, sourceGitHead: assessment.source.gitHead,
    mechanicalContextSha256: assessment.source.mechanicalContextSha256, selectionSha256: assessment.selectionSha256,
    requestedWorkspaceIds: [...assessment.selection.requestedWorkspaceIds],
  };
  return { assessment, input, expected };
}
function mutation(pair: ReturnType<typeof parsed>, mutate: (draft: ReadinessBuiltBundleAssessmentV1) => void) {
  const draft = structuredClone(pair.assessment); mutate(draft);
  const companionJson = JSON.stringify(draft);
  return () => parseReadinessBuiltBundleAssessmentV1({ ...pair.input, companionJson }, { ...pair.expected, companionSha256: hash(companionJson) });
}
function expectPureImport(pair: ReturnType<typeof parsed>): void {
  const refuse = () => { throw new Error("Pure bundle import attempted external work."); };
  const spies = [
    vi.spyOn(fs, "readFileSync").mockImplementation(refuse), vi.spyOn(fs, "existsSync").mockImplementation(refuse),
    vi.spyOn(fsPromises, "readFile").mockImplementation(refuse), vi.spyOn(fsPromises, "realpath").mockImplementation(refuse),
    vi.spyOn(fsPromises, "lstat").mockImplementation(refuse), vi.spyOn(fsPromises, "open").mockImplementation(refuse),
    vi.spyOn(childProcess, "spawn").mockImplementation(refuse), vi.spyOn(childProcess, "execFile").mockImplementation(refuse),
    vi.spyOn(http, "request").mockImplementation(refuse), vi.spyOn(https, "request").mockImplementation(refuse),
  ];
  const environment = Object.getOwnPropertyDescriptor(process, "env")!;
  let assessment: ReadinessBuiltBundleAssessmentV1;
  try {
    Object.defineProperty(process, "env", { configurable: true, get: refuse });
    assessment = parseReadinessBuiltBundleAssessmentV1(pair.input, pair.expected);
  } finally { Object.defineProperty(process, "env", environment); }
  expect(assessment).toEqual(pair.assessment);
  expect(Object.isFrozen(assessment.selection.entries[0])).toBe(true);
  for (const spy of spies) { expect(spy).not.toHaveBeenCalled(); spy.mockRestore(); }
}

describe("strict built-bundle selection and offline companion", () => {
  it("retains every requested workspace when containment is unavailable without crediting source or stale outputs", async () => {
    const state = await fixture({ monorepo: true });
    const pair = parsed(await state.run(null));
    expect(pair.assessment.captures).toEqual([]);
    expect(pair.assessment.gaps.map((gap) => [gap.workspaceId, gap.targetRelativeOutputRoot, gap.reasonCode])).toEqual([
      ["workspace:apps/one", "apps/one/dist", "build-not-passed"], ["workspace:apps/two", "apps/two/dist", "build-not-passed"],
    ]);
    expect(pair.assessment.summary).toMatchObject({ status: "not-assessed", requestedWorkspaces: 2, examinedFiles: 0, capturedFiles: 0, unassessedEdges: 2 });
    expect(parseReadinessBuiltBundleAssessmentV1(pair.input, pair.expected)).toEqual(pair.assessment);
    expect(await captureSourceSentinel(state.source)).toEqual(state.sentinel);
  });

  it("requires exact source/plan/artifact/config pins and total requested identity closure", async () => {
    const state = await fixture({ monorepo: true });
    const pair = parsed(await state.run(null));
    for (const key of ["companionSha256", "descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256", "mechanicalContextSha256", "selectionSha256"] as const) {
      expect(() => parseReadinessBuiltBundleAssessmentV1(pair.input, { ...pair.expected, [key]: "0".repeat(64) })).toThrow();
    }
    expect(() => parseReadinessBuiltBundleAssessmentV1(pair.input, { ...pair.expected, requestedWorkspaceIds: ["workspace:apps/one"] })).toThrow();
    const missingPin = { ...pair.expected } as Partial<ReadinessBuiltBundleExpectationsV1>; delete missingPin.executionSha256;
    expect(() => parseReadinessBuiltBundleAssessmentV1(pair.input, missingPin as ReadinessBuiltBundleExpectationsV1)).toThrow();
    for (const mutate of [
      (value: ReadinessBuiltBundleAssessmentV1) => { value.gaps.pop(); },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.gaps.push(value.gaps[0]!); },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.gaps[0]!.workspaceId = "workspace:root"; },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.gaps[0]!.reasonCode = "output-missing"; },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.summary.examinedFiles = 1; },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.source, { contentSha256: "0".repeat(64) }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.proof, { executionAuthority: "granted" }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value, { schemaVersion: 2 }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value, { secret: CANARY }); },
    ]) expect(mutation(pair, mutate)).toThrow();
    expect(() => parseReadinessBuiltBundleAssessmentV1({ ...pair.input, descriptorJson: pair.input.descriptorJson + " " }, pair.expected)).toThrow();
    expect(() => parseReadinessBuiltBundleAssessmentV1({ ...pair.input, executionJson: pair.input.executionJson + " " }, pair.expected)).toThrow();
  });

  it("imports exact strings with filesystem, process, environment and network access forbidden", async () => {
    const pair = parsed(await (await fixture()).run(null));
    expectPureImport(pair);
  });

  it("rejects unresolved or borrowed selections and preserves declared unresolved workspaces", async () => {
    const state = await fixture({ monorepo: true });
    const evidence = createReadinessReceiptContext(state.plan, { approvedEnvNames: [], environment: {} });
    const scan = vi.fn(async () => { throw new Error("No selected build ran."); });
    const create = (selection: ReadinessBuiltBundleSelectionV1) => createReadinessBuiltBundleSession({ ...state, selection, evidence, scan });
    for (const mutate of [
      (selection: ReadinessBuiltBundleSelectionV1) => { selection.entries.pop(); },
      (selection: ReadinessBuiltBundleSelectionV1) => { selection.entries.push(selection.entries[0]!); },
      (selection: ReadinessBuiltBundleSelectionV1) => { Object.assign(selection.entries[0]!, { outputRoots: ["../outside"] }); },
      (selection: ReadinessBuiltBundleSelectionV1) => { Object.assign(selection.entries[0]!, { outputRoots: ["dist", "dist"] }); },
      (selection: ReadinessBuiltBundleSelectionV1) => { Object.assign(selection.entries[0]!, { buildStageId: state.plan.stages.find((stage) => stage.kind === "install")!.id }); },
      (selection: ReadinessBuiltBundleSelectionV1) => { Object.assign(selection.entries[0]!, { stageConfigurationSha256: "0".repeat(64) }); },
      (selection: ReadinessBuiltBundleSelectionV1) => { selection.limits.maxFileBytes = Number.MAX_SAFE_INTEGER; },
    ]) { const selection = structuredClone(state.selection); mutate(selection); await expect(create(selection)).rejects.toThrow(); }
    state.selection.entries[1] = { status: "not-assessed", workspaceId: "workspace:apps/two", reasonCode: "output-selection-unresolved" };
    const session = await create(state.selection);
    const readiness = discloseReadinessSetupFailure(state.plan, state.binding);
    const result = session.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.json });
    expect(result.status).toBe("ready");
    if (result.status === "ready") expect(result.assessment.gaps).toContainEqual(expect.objectContaining({ workspaceId: "workspace:apps/two", targetRelativeOutputRoot: null, buildStageId: null, reasonCode: "output-selection-unresolved" }));
    expect(scan).not.toHaveBeenCalled();
  });
});

describe("private owned projection admission for bundle capture", () => {
  async function owned(state: Awaited<ReturnType<typeof fixture>>, mode: "source-only" | "bound-readiness" = "bound-readiness") {
    const session = await openOwnedMechanicalScanSession(mode === "bound-readiness"
      ? { sourceRoot: state.source, bundleMode: mode, sourceBinding: state.binding }
      : { sourceRoot: state.source, bundleMode: mode });
    ownedSessions.push(session); return session;
  }

  it("keeps the strict root guard and admits the projection only with its exact genuine context capability", async () => {
    const state = await fixture(), owner = await owned(state);
    const evidence = createReadinessReceiptContext(state.plan, { approvedEnvNames: [], environment: {} });
    const scan = vi.fn(async () => { throw new Error("No passed contained build was supplied."); });
    const base = { selection: state.selection, plan: state.plan, binding: state.binding, evidence, scan };
    await expect(createReadinessBuiltBundleSession({ ...base, context: owner.context })).rejects.toThrow(/shared context source root/);
    await expect(createReadinessBuiltBundleSession({ ...base, context: owner.context, ownedSession: { ...owner } })).rejects.toThrow(/forged or cloned/);
    const different = new MechanicalScanContext(owner.context.identity.root); contexts.push(different);
    expect(different.identity.contentDigest).toBe(owner.context.identity.contentDigest);
    await expect(createReadinessBuiltBundleSession({ ...base, context: different, ownedSession: owner })).rejects.toThrow(/context instance/);
    const wrong = structuredClone(state.binding); wrong.source.bytes++;
    await expect(createReadinessBuiltBundleSession({ ...base, binding: wrong, context: owner.context, ownedSession: owner })).rejects.toThrow(/binding mismatch/);
    const capture = await createReadinessBuiltBundleSession({ ...base, context: owner.context, ownedSession: owner });
    await expect(createReadinessBuiltBundleSession({ ...base, context: owner.context, ownedSession: owner })).rejects.toThrow(/already used/);
    const readiness = discloseReadinessSetupFailure(state.plan, state.binding);
    const result = capture.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.json });
    expect(result.status).toBe("ready");
    if (result.status !== "ready") throw new Error("Expected an explicit unassessed companion.");
    expect(result.assessment.source).toEqual({
      contentSha256: state.binding.source.contentSha256,
      gitHead: state.binding.source.git.status === "present" ? state.binding.source.git.head : null,
      mechanicalContextSha256: owner.context.identity.contentDigest,
    });
    expect(result.assessment.summary).toMatchObject({ status: "not-assessed", capturedFiles: 0, examinedFiles: 0 });
    expect(await withOwnedMechanicalSourceScan(owner, async ({ context }) => context)).toBe(owner.context);
    expect(scan).not.toHaveBeenCalled();
    // Compatibility admission still uses the original root; it does not acquire a projected capability.
    const legacy = await createReadinessBuiltBundleSession({ ...base, context: state.context });
    expect(legacy.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.json }).status).toBe("ready");
  });

  it.each(["source-only", "disposed", "closed"])("refuses %s projected admission before any scanner work", async (kind) => {
    const state = await fixture(), owner = await owned(state, kind === "source-only" ? "source-only" : "bound-readiness");
    if (kind === "disposed") owner.context.dispose();
    if (kind === "closed") await owner.close();
    const evidence = createReadinessReceiptContext(state.plan, { approvedEnvNames: [], environment: {} });
    const scan = vi.fn(async () => { throw new Error("Must not scan through a rejected capability."); });
    await expect(createReadinessBuiltBundleSession({ ...state, context: owner.context, ownedSession: owner, evidence, scan })).rejects.toThrow(/source-only|lifetime ended|closing or closed/);
    expect(scan).not.toHaveBeenCalled();
  });

  it.each([false, true])("retains a requested untracked workspace as an exact outside-context gap (unresolved %s)", async (unresolved) => {
    const state = await fixture({ monorepo: true });
    childProcess.execFileSync("git", ["init", "-q", state.source]);
    childProcess.execFileSync("git", ["-C", state.source, "add", "package.json", "package-lock.json", "builder.cjs", "apps/one/package.json"]);
    state.sentinel = await captureSourceSentinel(state.source);
    state.binding = bindReadinessPlanV1(state.plan, state.sentinel);
    if (unresolved) state.selection.entries[1] = { status: "not-assessed", workspaceId: "workspace:apps/two", reasonCode: "output-selection-unresolved" };
    const owner = await owned(state), selectionBefore = structuredClone(state.selection);
    expect(owner.context.workspace.manifests.map((manifest) => manifest.label)).toEqual(["package.json", "apps/one/package.json"]);
    const evidence = createReadinessReceiptContext(state.plan, { approvedEnvNames: [], environment: {} });
    const scan = vi.fn(async () => { throw new Error("No build is claimed by this scope-gap test."); });
    const session = await createReadinessBuiltBundleSession({ ...state, context: owner.context, ownedSession: owner, evidence, scan });
    const readiness = discloseReadinessSetupFailure(state.plan, state.binding);
    const result = session.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.json });
    if (result.status !== "ready") throw new Error("Expected the complete requested edge population.");
    expect(result.assessment.selection).toEqual(selectionBefore);
    expect(result.assessment.gaps).toContainEqual(expect.objectContaining({
      workspaceId: "workspace:apps/two", reasonCode: "workspace-outside-mechanical-scope",
      buildStageId: unresolved ? null : state.build.id, targetRelativeOutputRoot: unresolved ? null : "apps/two/dist",
    }));
    expect(result.assessment.gaps).toContainEqual(expect.objectContaining({ workspaceId: "workspace:apps/one", reasonCode: "build-not-passed" }));
    expect(result.assessment.summary).toMatchObject({ status: "not-assessed", requestedWorkspaces: 2, unassessedEdges: 2, examinedFiles: 0 });
    const input = { companionJson: result.json, descriptorJson: readiness.descriptorJson, executionJson: readiness.json };
    const expected: ReadinessBuiltBundleExpectationsV1 = {
      companionSha256: result.sha256, descriptorSha256: readiness.descriptorSha256, executionSha256: readiness.executionSha256,
      originalPlanSha256: state.binding.planSha256, sourceContentSha256: state.sentinel.contentSha256,
      sourceGitHead: state.sentinel.git.status === "present" ? state.sentinel.git.head : null,
      mechanicalContextSha256: owner.context.identity.contentDigest, selectionSha256: readinessBuiltBundleSelectionSha256(selectionBefore),
      requestedWorkspaceIds: [...selectionBefore.requestedWorkspaceIds],
    };
    expect(parseReadinessBuiltBundleAssessmentV1(input, expected)).toEqual(result.assessment);
    const missing = structuredClone(result.assessment); missing.gaps = missing.gaps.filter((row) => row.workspaceId !== "workspace:apps/two");
    const changedJson = JSON.stringify(missing);
    expect(() => parseReadinessBuiltBundleAssessmentV1({ ...input, companionJson: changedJson }, { ...expected, companionSha256: hash(changedJson) })).toThrow(/omitted selected/);
    expect(() => parseReadinessBuiltBundleAssessmentV1(input, { ...expected, mechanicalContextSha256: "0".repeat(64) })).toThrow(/source\/plan binding/);
    expect(scan).not.toHaveBeenCalled();
    expect(owner.context.workspace.manifests.map((manifest) => manifest.label)).not.toContain("apps/two/package.json");
  });
});

describe("capture enumeration bound without a container (#1602)", () => {
  // #1442 criterion 3 / #1602 / GitLab #1841: the production run path creates its target with the default
  // per-directory limit, so the capture's listing bound is Math.min(DIRECTORY_ENTRY_LIMIT, selection maxEntries) and
  // the selection's maxEntries is the only bound that can stop it early. A directory already wider than that never
  // gets that far: the run-root verification at the top of snapshot() lists the tree under the target's (default)
  // bound and refuses only past 100000 names. The capture's own listing is therefore the one that stops at the bound
  // here, reached by a directory that grew after that verification, which raceOnListing reproduces (verifyRunRoot
  // lists each directory twice, a walk and a revalidation, so the capture's own listing is the third). The production
  // seam is driven directly (a real disposable target, a hand-built eligible build receipt) because the
  // Docker-contained build is not needed to exercise the capture's own enumeration.
  const driveCapture = async (limit: "maxEntries" | "maxFiles" | "maxDepth" | "maxFileBytes" | "maxTotalBytes", value: number, files: readonly string[], grow = 0) => {
    const state = await fixture();
    const entry = state.selection.entries[0]!;
    if (entry.status !== "selected") throw new Error("fixture selection must be selected");
    entry.outputRoots = ["fresh"];
    state.selection.limits[limit] = value;
    const created = await createDisposableTarget(state.source, { tempParent: state.root });
    if (created.status !== "ready") throw new Error(JSON.stringify(created));
    const target = created.target;
    const evidence = createReadinessReceiptContext(state.plan, { approvedEnvNames: [], environment: {} });
    const scan = vi.fn(async () => { throw new Error("A refused capture must not reach the scanner."); });
    const session = await createReadinessBuiltBundleSession({ ...state, evidence, scan });
    await session.beforeBuild(target, state.build.id);
    await mkdir(join(target.targetRoot, "fresh"), { recursive: true });
    for (const name of files) {
      await mkdir(join(target.targetRoot, "fresh", name, ".."), { recursive: true });
      await writeFile(join(target.targetRoot, "fresh", name), "xx");
    }
    const receipt = {
      stageId: state.build.id, kind: "build", status: "passed",
      execution: { kind: "process", process: { succeeded: true, containment: { kind: "docker-pid-namespace", namespace: "terminated", targetWork: "begun", metadata: "verified", cleanup: "removed", terminalObservation: { running: false, pid: 0 } } } },
    } as unknown as Parameters<typeof session.afterBuild>[1];
    const race = grow > 0 ? raceOnListing(join(target.targetRoot, "fresh"), 3, grow) : undefined;
    await session.afterBuild(target, receipt, true);
    const readiness = discloseReadinessSetupFailure(state.plan, state.binding);
    // Without a container no real passed-build execution artifact exists, so the parsed pair the session reads back
    // is the setup-failure pair with its build stage replaced by the receipt the capture was driven with.
    artifactPair = (real, ...args) => {
      const pair = structuredClone(real(...args));
      pair.execution.stages = pair.execution.stages.map((stage) => stage.stageId === state.build.id ? receipt as never : stage);
      return pair;
    };
    let result: ReturnType<typeof session.finish>;
    try { result = session.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.json }); }
    finally { artifactPair = null; }
    expect(result.status).toBe("ready");
    if (result.status !== "ready") throw new Error("finish must be ready");
    expect(result.assessment.captures).toEqual([]);
    expect(result.assessment.gaps).toEqual([expect.objectContaining({ targetRelativeOutputRoot: "fresh", reasonCode: "capture-resource-limit" })]);
    expect(result.assessment.summary).toMatchObject({ examinedFiles: 0, capturedFiles: 0 });
    expect(scan).not.toHaveBeenCalled();
    return { result, race };
  };

  it("stops capture at the selection's maxEntries, naming that bound in the client-visible reason", async () => {
    const BOUND = 20;
    const WIDE = 60;
    const { result, race } = await driveCapture("maxEntries", BOUND, Array.from({ length: BOUND }, (_, i) => `w${i}.js`), WIDE - BOUND);
    // The client-visible disclosure names the bound that fired, not only the code (GitLab #1841).
    expect(result.assessment.gaps[0]!.reason).toContain("traversal entry limit (maxEntries");
    expect(result.json).toContain("traversal entry limit (maxEntries");
    // The capture listing (the third) stopped at BOUND + 1 reads; without the clamp it would read all WIDE names.
    expect(race!.injected()).toBe(true);
    expect(race!.listings).toEqual([BOUND + 1, BOUND + 1, BOUND + 1]);
  });

  it.each([
    ["maxFiles", 1, ["a.js", "b.js"]],
    ["maxFileBytes", 1, ["a.js"]],
    ["maxTotalBytes", 3, ["a.js", "b.js"]],
    ["maxDepth", 1, ["d1/d2/a.js"]],
  ] as const)("a %s stop names that bound and no other in the client-visible reason (GitLab #1841)", async (limit, value, files) => {
    const { result } = await driveCapture(limit, value, files);
    const reason = result.assessment.gaps[0]!.reason;
    expect(reason).toContain(`(${limit}`);
    for (const other of ["maxEntries", "maxFiles", "maxDepth", "maxFileBytes", "maxTotalBytes"].filter((name) => name !== limit)) expect(reason).not.toContain(`(${other}`);
    expect(result.json).toContain(reason);
  });
});

describe.skipIf(!containment)("physical passed build to private bundle capture", () => {
  it("captures exact real minified bytes, excludes stale/server output and preserves final artifact bindings", async () => {
    const state = await fixture();
    expect(await readFile(join(state.source, "builder.cjs"), "utf8")).not.toContain(CANARY);
    const result = await state.run();
    const pair = parsed(result);
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed", execution: { kind: "process", process: { containment: { namespace: "terminated", metadata: "verified", cleanup: "removed" } } } });
    expect(pair.assessment.summary).toMatchObject({ status: "assessed", capturedFiles: 2, examinedFiles: 2, capturedRoots: 1, cleanupComplete: true });
    const capture = pair.assessment.captures[0]!;
    expect(capture.manifest.map((file) => file.path)).toEqual(["dist/client.js", "dist/style.css"]);
    const expectedBytes = `globalThis.clientToken=${JSON.stringify(CANARY)};`;
    expect(capture.manifest[0]).toMatchObject({ bytes: Buffer.byteLength(expectedBytes), sha256: hash(expectedBytes) });
    expect(capture.scan?.candidates).toContainEqual(expect.objectContaining({ path: "dist/client.js" }));
    expect(capture.snapshotCleanup).toEqual({ kind: "owned-memory-buffers", status: "zeroed", files: 2, bytes: capture.totalBytes });
    expect(result.execution.cleanup).toMatchObject({ status: "passed", removal: { status: "removed" }, source: { status: "passed" } });
    if (result.execution.cleanup.root) await expect(access(result.execution.cleanup.root)).rejects.toThrow();
    for (const text of [result.json, result.descriptorJson, pair.input.companionJson]) {
      expect(text).not.toContain(CANARY); expect(text).not.toContain(CANARY.slice(0, 12)); expect(text).not.toContain(STALE);
    }
    expect(await captureSourceSentinel(state.source)).toEqual(state.sentinel);
    expectPureImport(pair);
    for (const mutate of [
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.captures[0]!.manifest[0]!, { sha256: "0".repeat(64) }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.captures[0]!.manifest = value.captures[0]!.manifest.slice(1); },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.captures[0]!.manifest = [...value.captures[0]!.manifest, value.captures[0]!.manifest[0]!]; },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.captures[0]!.binding, { buildStageId: state.plan.stages.find((stage) => stage.kind === "install")!.id }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.captures[0]!.binding, { stageConfigurationSha256: "0".repeat(64) }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.captures[0]!.scan!.attempts[0]!, { inputSha256: "0".repeat(64) }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { Object.assign(value.captures[0]!.scan!.candidates[0]!, { path: "server/private.js" }); },
      (value: ReadinessBuiltBundleAssessmentV1) => { value.captures.length = 0; },
    ]) expect(mutation(pair, mutate)).toThrow();
  });

  it.each(["clean", "server"] as const)("does not infer a client secret from %s output", async (mode) => {
    const pair = parsed(await (await fixture({ mode })).run());
    expect(pair.assessment.summary).toMatchObject({ status: "assessed", examinedFiles: 2 });
    expect(pair.assessment.captures.flatMap((capture) => capture.scan?.candidates ?? [])).toEqual([]);
  });

  it("does not admit bytes written by a failed build even when a client secret exists", async () => {
    const state = await fixture({ mode: "failed" });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "failed", execution: { process: { close: { code: 7 } } } });
    expect(parsed(result).assessment).toMatchObject({ captures: [], summary: { examinedFiles: 0, status: "not-assessed" }, gaps: [{ reasonCode: "build-not-passed" }] });
  });

  it("rejects a raw zero exit when inherited descendants make the actual build receipt incomplete", async () => {
    const state = await fixture({ mode: "incomplete-zero" });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({
      status: "failed", execution: { process: { succeeded: false, state: "descendant-cleanup", exit: { code: 0 }, close: null,
        containment: { namespace: "terminated", metadata: "verified", cleanup: "removed", terminalObservation: { running: false, pid: 0 } } } },
    });
    expect(parsed(result).assessment).toMatchObject({ captures: [], summary: { examinedFiles: 0, status: "not-assessed" }, gaps: [{ reasonCode: "build-not-passed" }] });
    expect(result.execution.cleanup.status).toBe("passed");
  });

  it("keeps the real passed build when its separately required scanner is unavailable", async () => {
    const state = await fixture();
    const previousPath = process.env.PATH;
    let result: Awaited<ReturnType<typeof executeBoundReadinessPlan>>;
    try { process.env.PATH = join(state.root, "no-host-scanner"); result = await state.run(); }
    finally { if (previousPath === undefined) delete process.env.PATH; else process.env.PATH = previousPath; }
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    const pair = parsed(result);
    expect(pair.assessment.summary).toMatchObject({ status: "not-assessed", capturedFiles: 2, examinedFiles: 0 });
    expect(pair.assessment.captures[0]!.scan).toMatchObject({ counts: { notAttempted: 2, succeeded: 0 }, assessment: { reasonCode: "scanner-unavailable" } });
  });

  it("retains the first build bytes before a later test stage overwrites the same output", async () => {
    const state = await fixture({ mode: "overwrite" });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.kind === "test")).toMatchObject({ status: "passed" });
    const pair = parsed(result);
    expect(pair.assessment.captures[0]!.manifest[0]!.sha256).toBe(hash(`globalThis.clientToken=${JSON.stringify(CANARY)};`));
    expect(pair.assessment.captures[0]!.scan!.candidates).toContainEqual(expect.objectContaining({ path: "dist/client.js" }));
  });

  it.each([false, true])("maps one root build to every requested app with missing-second=%s", async (missingSecond) => {
    const state = await fixture({ monorepo: true, missingSecond });
    const pair = parsed(await state.run());
    expect(pair.assessment.summary).toMatchObject({ status: missingSecond ? "partial" : "assessed", requestedWorkspaces: 2, capturedRoots: missingSecond ? 1 : 2, capturedFiles: missingSecond ? 2 : 4, examinedFiles: missingSecond ? 2 : 4 });
    expect(pair.assessment.captures).toHaveLength(1);
    if (missingSecond) expect(pair.assessment.gaps).toContainEqual(expect.objectContaining({ workspaceId: "workspace:apps/two", reasonCode: "output-missing" }));
    else expect(pair.assessment.gaps).toEqual([]);
  });

  it("counts one captured file once when two explicit workspace edges share the same output root", async () => {
    const state = await fixture({ monorepo: true });
    Object.assign(state.selection.entries[1]!, { outputRoots: ["apps/one/dist"] });
    const pair = parsed(await state.run());
    expect(pair.assessment.summary).toMatchObject({ status: "assessed", requestedWorkspaces: 2, capturedRoots: 2, capturedFiles: 2, examinedFiles: 2 });
    expect(pair.assessment.captures[0]!.manifest.every((file) => file.workspaceReferences.length === 2)).toBe(true);
  });

  it("refuses physical case aliases rather than counting the same file twice", async () => {
    const state = await fixture();
    const caseAlias = await access(join(state.source, "DIST")).then(() => true, (error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
      return false;
    });
    Object.assign(state.selection.entries[0]!, { outputRoots: ["DIST", "dist"] });
    const pair = parsed(await state.run());
    if (caseAlias) {
      expect(pair.assessment.captures).toEqual([]);
      expect(pair.assessment.gaps.map((gap) => gap.reasonCode)).toEqual(["capture-confinement-failed", "capture-confinement-failed"]);
    } else {
      expect(pair.assessment.summary).toMatchObject({ status: "partial", capturedFiles: 2, examinedFiles: 2 });
      expect(pair.assessment.gaps).toContainEqual(expect.objectContaining({ targetRelativeOutputRoot: "DIST", reasonCode: "output-missing" }));
    }
  });

  it.each(["missing", "empty"] as const)("keeps a successful build's %s selected population not assessed", async (mode) => {
    const state = await fixture({ mode });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    expect(parsed(result).assessment).toMatchObject({ captures: [], gaps: [{ reasonCode: mode === "missing" ? "output-missing" : "output-empty" }], summary: { status: "not-assessed", examinedFiles: 0 } });
  });

  it("retains unsupported binary assets in the manifest without crediting them as examined", async () => {
    const pair = parsed(await (await fixture({ mode: "binary" })).run());
    expect(pair.assessment.summary).toMatchObject({ status: "partial", capturedFiles: 3, unsupportedFiles: 1, examinedFiles: 2 });
    expect(pair.assessment.captures[0]!.manifest.find((file) => file.path.endsWith(".wasm"))).toMatchObject({ bytes: 4, assessment: "not-assessed", reasonCode: "unsupported-format" });
  });

  it("refuses copied custom output roots instead of crediting stale bytes to a current build", async () => {
    const pair = parsed(await (await fixture({ staleCustom: true })).run());
    expect(pair.assessment).toMatchObject({ captures: [], gaps: [{ reasonCode: "output-preexisted" }], summary: { examinedFiles: 0 } });
  });

  it.each(["symlink", "hardlink", "special"] as const)("refuses a real build's %s output before examining any bytes", async (mode) => {
    const state = await fixture({ mode });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    expect(parsed(result).assessment).toMatchObject({ captures: [], gaps: [{ reasonCode: "capture-confinement-failed" }], summary: { examinedFiles: 0 } });
    expect(await captureSourceSentinel(state.source)).toEqual(state.sentinel);
  });

  it.each(["maxEntries", "maxFiles", "maxDepth", "maxFileBytes", "maxTotalBytes"] as const)("refuses the declared %s bound without a partial clean scan", async (limit) => {
    const state = await fixture({ mode: limit === "maxDepth" ? "deep" : "positive" });
    state.selection.limits[limit] = 1;
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    expect(parsed(result).assessment).toMatchObject({ captures: [], gaps: [{ reasonCode: "capture-resource-limit" }], summary: { examinedFiles: 0 } });
    // GitLab #1841: the client-visible reason names the bound that fired, one distinct sentence per bound.
    const reasons = parsed(result).assessment.gaps.map((item) => item.reason);
    expect(reasons).toHaveLength(1);
    expect(reasons[0]).toContain(`(${limit}`);
    for (const other of ["maxEntries", "maxFiles", "maxDepth", "maxFileBytes", "maxTotalBytes"].filter((name) => name !== limit)) expect(reasons[0]).not.toContain(`(${other}`);
  });

  // The capture enumeration of the output root is bounded by the traversal limit (#1441). The refusal alone
  // does not show that: a directory wider than maxEntries is refused after a full listing too, because
  // every child costs one entry. What the bound changes is how much of it was read first.
  it("stops reading a wide output directory at the declared entry bound instead of listing all of it", async () => {
    const LIMIT = 20;
    const state = await fixture({ mode: "wide" });
    state.selection.limits.maxEntries = LIMIT;
    const listings = countListings((path) => path.endsWith("/dist"));
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    expect(parsed(result).assessment).toMatchObject({ captures: [], gaps: [{ reasonCode: "capture-resource-limit" }], summary: { examinedFiles: 0 } });
    // 202 names exist. The run-root verification lists all of them (a different bound, 203 reads); the capture's
    // own listing is the one that stops at LIMIT + 1. Without the bound no listing is that short.
    expect(listings).toContain(LIMIT + 1);
  });

  it.each(["include", "exclude"] as const)("accounts for source maps under the exact %s policy", async (sourceMaps) => {
    const state = await fixture({ mode: "maps" });
    state.selection.outputPolicy.sourceMaps = sourceMaps;
    const pair = parsed(await state.run());
    expect(pair.assessment.summary).toMatchObject({ status: sourceMaps === "include" ? "assessed" : "partial", capturedFiles: 3, examinedFiles: sourceMaps === "include" ? 3 : 2, unsupportedFiles: sourceMaps === "include" ? 0 : 1 });
    if (sourceMaps === "exclude") expect(pair.assessment.captures[0]!.manifest.find((file) => file.path.endsWith(".map"))).toMatchObject({ assessment: "not-assessed", reasonCode: "policy-excluded-source-map" });
    expect(pair.assessment.selectionSha256).toBe(readinessBuiltBundleSelectionSha256(state.selection));
  });

  it.each(["long", "short", "prefix"])("withholds a %s value-bearing file identity without rewriting its binding", async (length) => {
    const secret = length === "short" ? "Qz" : CANARY;
    const state = await fixture({ mode: length === "prefix" ? "prefix-identity" : "identity", secret });
    const result = await state.run();
    expect(result.execution.stages.find((stage) => stage.stageId === state.build.id)).toMatchObject({ status: "passed" });
    expect(result.builtBundles).toMatchObject({ status: "withheld", reasonCode: "bundle-public-identity-collision" });
    expect(JSON.stringify(result.builtBundles)).not.toContain(secret);
    expect(JSON.stringify(result.builtBundles)).not.toContain(secret.slice(0, 12));
  });
});
