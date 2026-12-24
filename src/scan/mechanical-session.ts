import { AsyncLocalStorage } from "node:async_hooks";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import type { ReadinessPlanBindingV1 } from "../audit-readiness-authority.js";
import { captureSourceSentinel, type SourceSentinelV1 } from "../disposable-target.js";
import { assertVerifiedSourceProjection, type VerifiedSourceProjectionReceipt } from "../source-copy.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { resolveVerifiedScanScope, type VerifiedScanScope, type VerifiedScanScopeOptions } from "./scan-scope.js";

type BundleMode = "source-only" | "bound-readiness";
type SourceLimits = NonNullable<Parameters<typeof captureSourceSentinel>[1]>;
type SessionOptions = {
  sourceRoot: string;
  scopeLimits?: VerifiedScanScopeOptions;
  sentinelLimits?: SourceLimits;
} & ({ bundleMode: "source-only"; sourceBinding?: never } | { bundleMode: "bound-readiness"; sourceBinding: ReadinessPlanBindingV1 });

const sessionBrand: unique symbol = Symbol("owned mechanical scan session");
const contextMetrics = MechanicalScanContext.prototype.metrics;
const disposeContext = MechanicalScanContext.prototype.dispose;

/** Hash domains remain independent. This value carries provenance, never authority or source bytes. */
export interface OwnedMechanicalOriginV1 {
  readonly schemaVersion: 1;
  readonly kind: "harvey-owned-mechanical-origin";
  readonly bundleMode: BundleMode;
  readonly originalPlanSha256: string | null;
  readonly originalSource: Readonly<Omit<SourceSentinelV1, "sourceRoot">>;
  readonly originalRootIdentity: Readonly<Omit<VerifiedSourceProjectionReceipt["sourceRoot"], "realPath">>;
  readonly policy: {
    readonly sha256: string;
    readonly revision: string;
    readonly mode: "tree" | "tracked";
    readonly limitations: readonly string[];
  };
  readonly projection: Readonly<Pick<VerifiedSourceProjectionReceipt,
    "digestDomain" | "selection" | "directories" | "files" | "aliases" | "fileCount" | "byteCount" | "treeSha256">>;
  readonly mechanicalContextSha256: string;
  readonly workspaceManifestPaths: readonly string[];
}

export interface OwnedMechanicalSessionCleanup {
  readonly status: "passed" | "failed";
  readonly context: "disposed" | "failed";
  readonly projection: "removed" | "retained";
  readonly reasons: readonly string[];
}

/** Only the factory's exact process-local object is an admitted handle. */
export interface OwnedMechanicalScanSession {
  readonly [sessionBrand]: true;
  readonly context: MechanicalScanContext;
  readonly sourceRoot: string;
  readonly origin: OwnedMechanicalOriginV1;
  close(): Promise<OwnedMechanicalSessionCleanup>;
}

interface State {
  context: MechanicalScanContext;
  identity: MechanicalScanContext["identity"];
  workspace: MechanicalScanContext["workspace"];
  contextInputs: ReadonlyMap<string, unknown>;
  scope: VerifiedScanScope;
  source: SourceSentinelV1;
  sourceChain: { path: string; info: BigIntStats }[];
  binding: ReadinessPlanBindingV1 | null;
  mode: BundleMode;
  origin: OwnedMechanicalOriginV1;
  sentinelLimits: SourceLimits;
  phase: "open" | "closing" | "closed";
  invalid: boolean;
  sourceUsed: boolean;
  bundle: "unclaimed" | "claimed" | "finished";
  active: Set<Promise<void>>;
  closing?: Promise<OwnedMechanicalSessionCleanup>;
}

const sessions = new WeakMap<OwnedMechanicalScanSession, State>();
const activeOwner = new AsyncLocalStorage<State>();
const frozen = <T>(value: T): T => {
  if (value && typeof value === "object") { for (const item of Object.values(value)) frozen(item); Object.freeze(value); }
  return value;
};
function refuse(reason: string): never { throw new Error(`Owned mechanical session refused: ${reason}.`); }

function sameSource(left: SourceSentinelV1, right: SourceSentinelV1): boolean {
  return left.schemaVersion === right.schemaVersion && left.sourceRoot === right.sourceRoot && left.contentSha256 === right.contentSha256
    && left.entries === right.entries && left.bytes === right.bytes && left.git.status === right.git.status
    && (left.git.status === "absent" || (right.git.status === "present" && left.git.head === right.git.head && left.git.statusSha256 === right.git.statusSha256));
}

function bindingSnapshot(value: ReadinessPlanBindingV1): ReadinessPlanBindingV1 {
  const copy = structuredClone(value);
  if (!copy || Object.keys(copy).sort().join(",") !== "planSha256,schemaVersion,source" || copy.schemaVersion !== 1
    || !/^[a-f0-9]{64}$/.test(copy.planSha256) || !copy.source || !copy.source.git
    || Object.keys(copy.source).sort().join(",") !== "bytes,contentSha256,entries,git,schemaVersion,sourceRoot"
    || copy.source.schemaVersion !== 1 || !isAbsolute(copy.source.sourceRoot) || !/^[a-f0-9]{64}$/.test(copy.source.contentSha256)
    || !Number.isSafeInteger(copy.source.entries) || copy.source.entries <= 0 || !Number.isSafeInteger(copy.source.bytes) || copy.source.bytes < 0) refuse("invalid readiness origin binding");
  const git = copy.source.git;
  if (git.status === "present") {
    if (Object.keys(git).sort().join(",") !== "head,status,statusSha256" || !/^[a-f0-9]{64}$/.test(git.statusSha256)
      || (git.head !== null && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(git.head))) refuse("invalid readiness Git binding");
  } else if (git.status !== "absent" || Object.keys(git).join(",") !== "status") refuse("invalid readiness Git binding");
  return frozen(copy);
}

function sourceChain(root: string): State["sourceChain"] {
  const chain: State["sourceChain"] = [];
  for (let path = root;; path = dirname(path)) {
    const info = lstatSync(path, { bigint: true });
    if (!info.isDirectory() || info.isSymbolicLink()) refuse("original source has an unsafe directory ancestor");
    chain.push({ path, info });
    if (dirname(path) === path) return chain;
  }
}

function assertSourceIdentity(chain: State["sourceChain"]): void {
  for (const { path, info } of chain) {
    const current = lstatSync(path, { bigint: true });
    if (!current.isDirectory() || current.isSymbolicLink() || current.dev !== info.dev || current.ino !== info.ino
      || current.mode !== info.mode || current.birthtimeNs !== info.birthtimeNs) refuse("original source root or ancestor identity changed");
  }
  if (realpathSync.native(chain[0]!.path) !== chain[0]!.path) refuse("original source canonical root changed");
}

function stateFor(session: OwnedMechanicalScanSession): State {
  const state = sessions.get(session);
  if (!state) refuse("forged or cloned session handle");
  return state;
}

function live(state: State, context = state.context): void {
  if (state.phase !== "open") refuse("session is closing or closed");
  if (state.invalid) refuse("session integrity was invalidated");
  if (context !== state.context) refuse("context instance does not belong to this session");
  for (const [key, value] of state.contextInputs) {
    const descriptor = Object.getOwnPropertyDescriptor(context, key);
    if (!descriptor || !("value" in descriptor) || descriptor.value !== value) {
      state.invalid = true;
      refuse("owned context identity or input inventory changed");
    }
  }
  if (context.identity !== state.identity || context.workspace !== state.workspace
    || context.identity.contentDigest !== state.origin.mechanicalContextSha256 || context.identity.root !== state.scope.scanDir) refuse("owned context identity changed");
  contextMetrics.call(context);
  assertSourceIdentity(state.sourceChain);
}

function requireBinding(state: State, context: MechanicalScanContext, binding: ReadinessPlanBindingV1): void {
  live(state, context);
  if (state.mode !== "bound-readiness" || !state.binding) refuse("source-only session cannot acquire a readiness origin");
  const observed = bindingSnapshot(binding);
  if (observed.planSha256 !== state.binding.planSha256 || !sameSource(observed.source, state.source)) refuse("readiness source, Git or plan binding mismatch");
}

async function verify(state: State): Promise<void> {
  try {
    live(state);
    await state.scope.assertStable();
    live(state);
    const current = await captureSourceSentinel(state.source.sourceRoot, state.sentinelLimits);
    live(state);
    if (!sameSource(current, state.source)) refuse("original full source or Git sentinel changed");
    assertVerifiedSourceProjection(state.scope.receipt);
    live(state);
  } catch (error) { state.invalid = true; throw error; }
}

async function operation<T>(state: State, run: () => Promise<T>): Promise<T> {
  live(state);
  let release!: () => void;
  const settled = new Promise<void>((done) => { release = done; });
  state.active.add(settled);
  try { return await activeOwner.run(state, run); }
  finally { state.active.delete(settled); release(); }
}

async function observedOperation<T>(state: State, run: () => Promise<T>): Promise<T> {
  await verify(state);
  live(state);
  let result: T | undefined, failure: unknown, failed = false;
  try { result = await run(); }
  catch (error) { failed = true; failure = error; }
  try { await verify(state); live(state); }
  catch (error) {
    if (failed) throw new AggregateError([failure, error], "Owned mechanical consumer and final source verification failed");
    throw error;
  }
  if (failed) throw failure;
  return result as T;
}

function manifestPaths(context: MechanicalScanContext, receipt: VerifiedSourceProjectionReceipt): readonly string[] {
  const files = new Set(receipt.files.map((file) => file.path));
  const aliases = receipt.aliases.filter((alias) => alias.disposition === "rebased").sort((a, b) => b.path.length - a.path.length);
  const paths = context.workspace.manifests.map((manifest) => manifest.label);
  for (const path of paths) {
    if (isAbsolute(path) || path.includes("\\") || path.split("/").some((part) => !part || part === "." || part === "..")) refuse("context workspace has no verified projection origin");
    const alias = aliases.find((entry) => path === entry.path || path.startsWith(`${entry.path}/`));
    const origin = alias ? `${alias.originPath}${path.slice(alias.path.length)}` : path;
    if (!files.has(path) && !files.has(origin)) refuse("context workspace has no verified projection origin");
  }
  return Object.freeze([...new Set(paths)].sort());
}

/** Creates one context only after independent full-source and exact projection observations agree. */
export async function openOwnedMechanicalScanSession(options: SessionOptions): Promise<OwnedMechanicalScanSession> {
  const mode = options.bundleMode;
  if (mode !== "source-only" && mode !== "bound-readiness") refuse("unknown bundle mode");
  if (mode === "source-only" && options.sourceBinding !== undefined) refuse("source-only session cannot acquire a readiness origin");
  const binding = options.bundleMode === "bound-readiness" ? bindingSnapshot(options.sourceBinding) : null;
  const scopeLimits = frozen({ ...options.scopeLimits });
  const root = realpathSync.native(options.sourceRoot), chain = sourceChain(root);
  const limits = frozen({ ...options.sentinelLimits });
  const before = await captureSourceSentinel(root, limits);
  assertSourceIdentity(chain);
  if (binding && !sameSource(before, binding.source)) refuse("initial original full source or Git sentinel does not match the plan");
  let scope: VerifiedScanScope | undefined, context: MechanicalScanContext | undefined;
  try {
    scope = await resolveVerifiedScanScope(root, scopeLimits);
    assertSourceIdentity(chain);
    const identity = scope.receipt.sourceRoot, held = chain[0]!.info;
    if (identity.realPath !== root || identity.device !== String(held.dev) || identity.inode !== String(held.ino)
      || identity.birthtimeNs !== String(held.birthtimeNs)) refuse("projection belongs to another original root");
    const after = await captureSourceSentinel(root, limits);
    assertSourceIdentity(chain);
    if (!sameSource(before, after) || (binding && !sameSource(after, binding.source))) refuse("full source or Git changed during verified projection");
    assertVerifiedSourceProjection(scope.receipt);
    context = new MechanicalScanContext(scope.scanDir);
    assertVerifiedSourceProjection(scope.receipt);
    const { schemaVersion, contentSha256, entries, bytes, git } = before;
    const receipt = scope.receipt;
    const origin: OwnedMechanicalOriginV1 = frozen({
      schemaVersion: 1, kind: "harvey-owned-mechanical-origin", bundleMode: mode, originalPlanSha256: binding?.planSha256 ?? null,
      originalSource: { schemaVersion, contentSha256, entries, bytes, git },
      originalRootIdentity: { device: identity.device, inode: identity.inode, birthtimeNs: identity.birthtimeNs },
      policy: { sha256: scope.policy.sha256, revision: scope.policy.revision, mode: scope.policy.mode, limitations: scope.policy.inheritedConfiguration.limitations },
      projection: { digestDomain: receipt.digestDomain, selection: receipt.selection, directories: receipt.directories, files: receipt.files,
        aliases: receipt.aliases, fileCount: receipt.fileCount, byteCount: receipt.byteCount, treeSha256: receipt.treeSha256 },
      mechanicalContextSha256: context.identity.contentDigest, workspaceManifestPaths: manifestPaths(context, receipt),
    });
    const state: State = {
      context, identity: context.identity, workspace: context.workspace, contextInputs: new Map(Object.entries(context)),
      scope, source: before, sourceChain: chain, binding,
      mode, origin, sentinelLimits: limits, phase: "open", invalid: false, sourceUsed: false, bundle: "unclaimed", active: new Set(),
    };
    await verify(state);
    live(state);
    const session: OwnedMechanicalScanSession = Object.freeze({
      [sessionBrand]: true as const, context, sourceRoot: root, origin,
      close(this: OwnedMechanicalScanSession) { return closeSession(this); },
      toJSON() { return refuse("session capabilities are process-local and cannot be serialized"); },
    });
    sessions.set(session, state);
    return session;
  } catch (error) {
    const failures = [error];
    try { if (context) disposeContext.call(context); } catch (cause) { failures.push(cause); }
    try { scope?.cleanup(); } catch (cause) { failures.push(cause); }
    if (failures.length > 1) throw new AggregateError(failures, "Owned mechanical session creation and cleanup failed");
    throw error;
  }
}

/** Assertion grants no execution permission and cannot be satisfied by matching digests alone. */
// REASON: assertMechanicalSourceBinding, withOwnedMechanicalSourceScan and withOwnedMechanicalScanSession remain tested session APIs without shipping callers; the current finish-only scope excludes a new live build-to-M1 integration.
// KIND: decisional
// PROVENANCE: TRIED 2026-09-27 — the production-reachability gate identifies these three exports as uncalled; the fresh CLI does not acquire an owned session through these APIs.
// OWNER: primary supervisor
// DECISION: #2140 — retain the verified session component and leave its shipping integration criterion open under the operator's finish-only instruction.
export async function assertMechanicalSourceBinding(session: OwnedMechanicalScanSession, context: MechanicalScanContext,
  binding: ReadinessPlanBindingV1): Promise<void> {
  const state = stateFor(session);
  requireBinding(state, context, binding);
  await operation(state, () => verify(state));
  requireBinding(state, context, binding);
}

/** Capture owns one claim; its asynchronous consumers drain before context/scratch cleanup. */
export async function claimMechanicalSourceBinding(session: OwnedMechanicalScanSession, context: MechanicalScanContext,
  binding: ReadinessPlanBindingV1) {
  const state = stateFor(session);
  requireBinding(state, context, binding);
  if (state.bundle !== "unclaimed" || state.sourceUsed) refuse("readiness capability was already used or source execution has begun");
  state.bundle = "claimed";
  await operation(state, () => verify(state));
  requireBinding(state, context, binding);
  const asserted = (): void => {
    requireBinding(state, context, binding);
    if (state.bundle !== "claimed") refuse("readiness capability is finished");
  };
  return Object.freeze({
    async run<T>(run: () => Promise<T>): Promise<T> {
      asserted();
      return operation(state, () => observedOperation(state, async () => { asserted(); return run(); }));
    },
    finish(): void {
      asserted();
      if (state.active.size) refuse("readiness consumer is still active");
      assertVerifiedSourceProjection(state.scope.receipt);
      state.bundle = "finished";
    },
  });
}

/** The live mechanical core borrows this exact context once; no arbitrary-context override exists. */
export async function withOwnedMechanicalSourceScan<T>(session: OwnedMechanicalScanSession,
  run: (input: { context: MechanicalScanContext; sourceRoot: string; scanDir: string }) => Promise<T>): Promise<T> {
  const state = stateFor(session);
  live(state);
  if (state.sourceUsed) refuse("source scan was already used");
  if (state.bundle === "claimed") refuse("readiness capture has not finished");
  state.sourceUsed = true;
  return operation(state, () => observedOperation(state,
    () => run(Object.freeze({ context: state.context, sourceRoot: state.source.sourceRoot, scanDir: state.scope.scanDir }))));
}

function closeSession(session: OwnedMechanicalScanSession): Promise<OwnedMechanicalSessionCleanup> {
  const state = stateFor(session);
  if (activeOwner.getStore() === state) refuse("an active consumer cannot await its own cleanup");
  if (state.closing) return state.closing;
  state.phase = "closing";
  state.closing = (async () => {
    await Promise.all([...state.active]);
    const reasons: string[] = [];
    let context: OwnedMechanicalSessionCleanup["context"] = "disposed", projection: OwnedMechanicalSessionCleanup["projection"] = "removed";
    try { disposeContext.call(state.context); }
    catch { context = "failed"; reasons.push("The owned context could not be disposed."); }
    try { state.scope.cleanup(); }
    catch { projection = "retained"; reasons.push("Identity-verified projection cleanup failed; no foreign replacement was intentionally removed."); }
    state.phase = "closed";
    return frozen({ status: reasons.length ? "failed" as const : "passed" as const, context, projection, reasons });
  })();
  return state.closing;
}

/** Sole outer lifetime owner: waits for consumers and reports cleanup failures even when work throws. */
export async function withOwnedMechanicalScanSession<T>(options: SessionOptions, run: (session: OwnedMechanicalScanSession) => Promise<T>): Promise<T> {
  const session = await openOwnedMechanicalScanSession(options);
  let failure: unknown, failed = false, result: T | undefined;
  try { result = await run(session); }
  catch (error) { failed = true; failure = error; }
  const cleanup = await session.close();
  if (cleanup.status !== "passed") {
    const error = new Error("Owned mechanical session cleanup failed; its projection was retained.");
    if (failed) throw new AggregateError([failure, error], "Owned mechanical work and cleanup failed");
    throw error;
  }
  if (failed) throw failure;
  return result as T;
}
