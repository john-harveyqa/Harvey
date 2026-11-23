import { createHash } from "node:crypto";
import { constants, type Stats } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep, win32 } from "node:path";
import { type ReadinessPlanV1 } from "./audit-readiness.js";
import { type ReadinessPlanBindingV1 } from "./audit-readiness-authority.js";
import { parseReadinessArtifactsV1, type ReadinessValidationDescriptorV1 } from "./audit-readiness-artifacts.js";
import { readinessStageConfigurationSha256, type ReadinessReceiptContext, type StageReceiptV1 } from "./audit-readiness-receipts.js";
import { verifyRunRoot, type DisposableTarget } from "./disposable-target.js";
import { DIRECTORY_ENTRY_LIMIT, readNamesBounded } from "./fs-walk.js";
import type { MechanicalScanContext } from "./scan/mechanical-context.js";
import { claimMechanicalSourceBinding, type OwnedMechanicalScanSession } from "./scan/mechanical-session.js";
import {
  builtBundleManifestSha256, canonicalBuiltBundleManifest, classifyBuiltBundleAsset, validateBuiltBundleScanResult,
  type BuiltBundleManifestEntry, type BuiltBundleScanBinding, type BuiltBundleScanResult, type BuiltBundleScanner,
} from "./scan/built-bundle-secrets.js";

const SHA256 = /^[a-f0-9]{64}$/;
const CAPTURE_WINDOW = "after-owned-build-termination-before-stage-release" as const;
const PROOF = Object.freeze({
  kind: "schema-and-declared-bindings", executionAuthenticity: "not-established", executionAuthority: "none",
  providerVerification: "not-performed", deploymentEquivalence: "not-established", redaction: "producer-known-values",
} as const);
const SCAN_FAILURE = Object.freeze({
  reasonCode: "scanner-adapter-failed" as const,
  reason: "The scanner returned no valid complete result for this captured population; no file examination is credited and scanner cleanup is unconfirmed.",
  provenance: Object.freeze(["private built-output snapshot and built-bundle scanner result contract"]),
  falsifier: "Repeat the bounded scan and obtain a valid per-file completion result with confirmed scanner cleanup.",
});

export const READINESS_BUNDLE_LIMITS = Object.freeze({ maxEntries: 10_000, maxFiles: 4_096, maxDepth: 32, maxFileBytes: 8 * 1024 ** 2, maxTotalBytes: 64 * 1024 ** 2 });
type BundleLimits = { -readonly [Key in keyof typeof READINESS_BUNDLE_LIMITS]: number };
type WorkspaceReference = { workspaceId: string; targetRelativeOutputRoot: string };
type SelectedWorkspace = {
  status: "selected";
  workspaceId: string;
  buildStageId: string;
  stageConfigurationSha256: string;
  outputRoots: string[];
  productionMode: "operator-declared-production-build";
};
type UnresolvedWorkspace = { status: "not-assessed"; workspaceId: string; reasonCode: "output-selection-unresolved" | "build-stage-unavailable" };

/** A reviewed output selection is evidence scope, never a grant to execute its build. */
export interface ReadinessBuiltBundleSelectionV1 {
  schemaVersion: 1;
  kind: "harvey-readiness-built-bundle-selection";
  originalPlanSha256: string;
  requestedWorkspaceIds: string[];
  outputPolicy: { sourceMaps: "include" | "exclude"; archives: "not-assessed"; freshness: "absent-before-build" };
  limits: BundleLimits;
  entries: (SelectedWorkspace | UnresolvedWorkspace)[];
}

type SelectionExpectations = {
  originalPlanSha256: string;
  applicationWorkspaceIds: readonly string[];
  workspaces: readonly { id: string }[];
  stages: readonly Pick<ReadinessValidationDescriptorV1["stages"][number], "id" | "kind" | "assessment" | "workspaceId" | "configurationSha256">[];
};
type GapCode = "output-selection-unresolved" | "build-stage-unavailable" | "build-not-passed" | "capture-not-produced"
  | "output-preexisted" | "output-missing" | "output-empty" | "capture-confinement-failed" | "capture-resource-limit" | "capture-read-failed"
  | "workspace-outside-mechanical-scope";
interface BundleGap {
  workspaceId: string;
  targetRelativeOutputRoot: string | null;
  buildStageId: string | null;
  reasonCode: GapCode;
  reason: string;
  provenance: string[];
  falsifier: string;
}

function invalid(part: string): never { throw new Error(`Invalid built-bundle evidence: ${part}.`); }
function object(value: unknown, required: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("object shape");
  const row = value as Record<string, unknown>;
  if (required.some((key) => !Object.hasOwn(row, key)) || Object.keys(row).some((key) => !required.includes(key))) invalid("object fields");
  return row;
}
function text(value: unknown): asserts value is string {
  if (typeof value !== "string" || value.trim() === "" || value.length > 4096 || /\p{Cc}/u.test(value)
    || Buffer.from(value, "utf8").toString("utf8") !== value) invalid("text");
}
function sha(value: unknown): asserts value is string { if (typeof value !== "string" || !SHA256.test(value)) invalid("sha256"); }
function hash(value: string | Uint8Array): string { return createHash("sha256").update(value).digest("hex"); }
function compare(a: string, b: string): number { return Buffer.compare(Buffer.from(a), Buffer.from(b)); }
function sorted(values: readonly string[]): string[] { return [...values].sort(compare); }
function equal(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((value, index) => equal(value, b[index]));
  if (a && b && typeof a === "object" && typeof b === "object") {
    const keys = sorted(Object.keys(a));
    return equal(keys, sorted(Object.keys(b))) && keys.every((key) => equal((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]));
  }
  return a === b;
}
function uniqueOrdered(value: unknown): asserts value is string[] {
  if (!Array.isArray(value)) invalid("name population");
  for (const item of value) text(item);
  if (new Set(value).size !== value.length || !equal(value, sorted(value))) invalid("duplicate or unordered identities");
}
function path(value: unknown): asserts value is string {
  text(value);
  if (isAbsolute(value) || win32.isAbsolute(value) || /^[a-z]:/i.test(value) || value.includes("\\") || value.split("/").some((part) => part === "" || part === "." || part === "..")) invalid("relative output path");
}
function workspace(value: unknown): asserts value is string {
  text(value);
  if (!value.startsWith("workspace:")) invalid("workspace identity");
  path(value.slice("workspace:".length));
}
function immutable<T>(value: T): T {
  if (value && typeof value === "object") { for (const nested of Object.values(value)) immutable(nested); Object.freeze(value); }
  return value;
}
function referenceKey(value: WorkspaceReference): string { return JSON.stringify([value.workspaceId, value.targetRelativeOutputRoot]); }
function compareReference(a: WorkspaceReference, b: WorkspaceReference): number { return compare(a.workspaceId, b.workspaceId) || compare(a.targetRelativeOutputRoot, b.targetRelativeOutputRoot); }
function references(entries: readonly SelectedWorkspace[]): WorkspaceReference[] {
  return entries.flatMap((entry) => entry.outputRoots.map((root) => ({ workspaceId: entry.workspaceId, targetRelativeOutputRoot: root })))
    .sort(compareReference);
}

function selectionShape(input: unknown): ReadinessBuiltBundleSelectionV1 {
  const row = object(input, ["schemaVersion", "kind", "originalPlanSha256", "requestedWorkspaceIds", "outputPolicy", "limits", "entries"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-readiness-built-bundle-selection") invalid("selection version/kind");
  sha(row.originalPlanSha256); uniqueOrdered(row.requestedWorkspaceIds);
  if (row.requestedWorkspaceIds.length === 0) invalid("empty requested workspace population");
  row.requestedWorkspaceIds.forEach(workspace);
  const policy = object(row.outputPolicy, ["sourceMaps", "archives", "freshness"]);
  if (!["include", "exclude"].includes(policy.sourceMaps as string) || policy.archives !== "not-assessed" || policy.freshness !== "absent-before-build") invalid("output policy");
  const limits = object(row.limits, Object.keys(READINESS_BUNDLE_LIMITS));
  for (const [key, maximum] of Object.entries(READINESS_BUNDLE_LIMITS)) {
    if (!Number.isSafeInteger(limits[key]) || (limits[key] as number) < 1 || (limits[key] as number) > maximum) invalid("capture limits");
  }
  if (!Array.isArray(row.entries)) invalid("selection entries");
  const seen: string[] = [];
  for (const candidate of row.entries) {
    const entry = object(candidate, (candidate as SelectedWorkspace | null)?.status === "selected"
      ? ["status", "workspaceId", "buildStageId", "stageConfigurationSha256", "outputRoots", "productionMode"]
      : ["status", "workspaceId", "reasonCode"]);
    workspace(entry.workspaceId); seen.push(entry.workspaceId);
    if (entry.status === "selected") {
      text(entry.buildStageId); sha(entry.stageConfigurationSha256); uniqueOrdered(entry.outputRoots);
      if (entry.outputRoots.length === 0 || entry.productionMode !== "operator-declared-production-build") invalid("selected output declaration");
      entry.outputRoots.forEach(path);
    } else if (entry.status !== "not-assessed" || !["output-selection-unresolved", "build-stage-unavailable"].includes(entry.reasonCode as string)) invalid("unresolved output declaration");
  }
  if (!equal(seen, row.requestedWorkspaceIds)) invalid("requested workspace closure");
  return input as ReadinessBuiltBundleSelectionV1;
}

/** Pure validation against retained identities; no filesystem or execution authority is consulted. */
function validateReadinessBuiltBundleSelectionV1(input: unknown, expected: SelectionExpectations): ReadinessBuiltBundleSelectionV1 {
  const selection = selectionShape(input);
  if (selection.originalPlanSha256 !== expected.originalPlanSha256) invalid("selection plan binding");
  const known = new Set([...expected.workspaces.map((row) => row.id), ...expected.applicationWorkspaceIds]);
  if (selection.requestedWorkspaceIds.some((id) => !known.has(id as `workspace:${string}`))
    || expected.applicationWorkspaceIds.some((id) => !selection.requestedWorkspaceIds.includes(id))) invalid("selected application population");
  for (const entry of selection.entries) {
    if (entry.status !== "selected") continue;
    const stage = expected.stages.find((candidate) => candidate.id === entry.buildStageId);
    if (!stage || stage.kind !== "build" || stage.assessment !== "planned" || stage.configurationSha256 !== entry.stageConfigurationSha256
      || !expected.workspaces.some((candidate) => candidate.id === entry.workspaceId)
      || (stage.workspaceId !== entry.workspaceId && stage.workspaceId !== "workspace:root")) invalid("selected build identity/configuration");
  }
  return immutable(structuredClone(selection));
}

/** Fixed field order, UTF-8 JSON and bytewise identity order define the selector digest. */
export function readinessBuiltBundleSelectionSha256(input: ReadinessBuiltBundleSelectionV1): string {
  const selection = selectionShape(input);
  return hash(JSON.stringify({
    schemaVersion: 1, kind: selection.kind, originalPlanSha256: selection.originalPlanSha256,
    requestedWorkspaceIds: selection.requestedWorkspaceIds,
    outputPolicy: { sourceMaps: selection.outputPolicy.sourceMaps, archives: selection.outputPolicy.archives, freshness: selection.outputPolicy.freshness },
    limits: Object.fromEntries(Object.keys(READINESS_BUNDLE_LIMITS).map((key) => [key, selection.limits[key as keyof BundleLimits]])),
    entries: selection.entries.map((entry) => entry.status === "selected" ? {
      status: entry.status, workspaceId: entry.workspaceId, buildStageId: entry.buildStageId, stageConfigurationSha256: entry.stageConfigurationSha256,
      outputRoots: entry.outputRoots, productionMode: entry.productionMode,
    } : { status: entry.status, workspaceId: entry.workspaceId, reasonCode: entry.reasonCode }),
  }));
}

function selectionExpectations(plan: ReadinessPlanV1, binding: ReadinessPlanBindingV1): SelectionExpectations {
  return {
    originalPlanSha256: binding.planSha256, workspaces: plan.workspaces, applicationWorkspaceIds: plan.workspaceInventory.applicationWorkspaceIds,
    stages: plan.stages.map((stage) => ({ ...stage, configurationSha256: readinessStageConfigurationSha256(plan, stage) })),
  };
}

// GitLab #1841: one sentence per bound, so a client can tell which declared limit stopped capture. The
// numeric values are the `limits` of the same artifact (READINESS_BUNDLE_LIMITS), validated beside it.
type ResourceLimit = keyof typeof READINESS_BUNDLE_LIMITS;
const RESOURCE_LIMIT_REASONS: Record<ResourceLimit, string> = {
  maxEntries: "Output capture exceeded the traversal entry limit (maxEntries; every file, directory and each name of one directory's listing counts against it); no partial capture is credited.",
  maxFiles: "Output capture exceeded the captured file count limit (maxFiles); no partial capture is credited.",
  maxDepth: "Output capture exceeded the directory depth limit (maxDepth); no partial capture is credited.",
  maxFileBytes: "Output capture met a file larger than the single-file byte limit (maxFileBytes); no partial capture is credited.",
  maxTotalBytes: "Output capture exceeded the total byte limit across captured files (maxTotalBytes); no partial capture is credited.",
};
const RESOURCE_LIMIT_FALSIFIER = "Narrow the selected client outputs or reduce their size within the declared bounded capture policy.";
const GAP_DETAILS: Record<GapCode, readonly [string, string]> = {
  "output-selection-unresolved": ["No reviewed client-output roots were selected for this requested workspace.", "Select canonical client-output roots and bind them to the exact reviewed production build."],
  "build-stage-unavailable": ["No supported production build stage was selected for this requested workspace.", "Declare and authorize a supported production build and select its client-output roots."],
  "build-not-passed": ["The selected build has no complete passed contained-process receipt; its outputs were not captured.", "Complete the exact authorized build with verified containment termination and removal before capturing its outputs."],
  "capture-not-produced": ["The selected build produced no capture during its exclusive output lease.", "Capture the selected outputs after confirmed build termination and before releasing the stage output lease."],
  "output-preexisted": ["This selected output root existed before the build, so its bytes cannot be attributed solely to this build.", "Use an output root absent in the disposable target before the selected build starts."],
  "output-missing": ["The passed build did not create this selected client-output root.", "Make the selected production build emit this reviewed client-output root and rerun it."],
  "output-empty": ["This selected client-output root contained no files; no bundle-file examination is claimed.", "Produce nonempty client assets in the selected output root and rerun the build and scan."],
  "capture-confinement-failed": ["Output capture refused a replaced, linked, escaping or special filesystem entry.", "Produce only confined regular files with one link beneath unchanged selected output directories."],
  "capture-resource-limit": [RESOURCE_LIMIT_REASONS.maxEntries, RESOURCE_LIMIT_FALSIFIER],
  "capture-read-failed": ["Output capture could not retain a complete stable byte snapshot; no partial capture is credited.", "Rerun with stable readable client-output files throughout the bounded capture window."],
  "workspace-outside-mechanical-scope": ["This requested readiness workspace has no admitted manifest in the exact shared mechanical context; its bundle outputs were not captured or examined.", "Admit the workspace manifest through the reviewed original source scope, then create a new bound mechanical session and repeat the build and capture."],
};
/** The bound a parsed resource-limit gap names, recovered from its reason; anything else regenerates as the default and fails equality. */
function resourceLimitOf(item: BundleGap): ResourceLimit | undefined {
  return item.reasonCode === "capture-resource-limit" ? (Object.keys(RESOURCE_LIMIT_REASONS) as ResourceLimit[]).find((key) => RESOURCE_LIMIT_REASONS[key] === item.reason) : undefined;
}
function gap(reference: { workspaceId: string; targetRelativeOutputRoot: string | null }, buildStageId: string | null, reasonCode: GapCode, limit: ResourceLimit = "maxEntries"): BundleGap {
  const [defaultReason, falsifier] = GAP_DETAILS[reasonCode];
  const reason = reasonCode === "capture-resource-limit" ? RESOURCE_LIMIT_REASONS[limit] : defaultReason;
  const provenance = reasonCode === "workspace-outside-mechanical-scope"
    ? ["exact shared mechanical context workspace manifest census", "reviewed readiness output selection"]
    : ["authorized readiness build output capture"];
  return { ...reference, buildStageId, reasonCode, reason, provenance, falsifier };
}

class CaptureError extends Error {
  constructor(readonly code: GapCode, readonly limit?: ResourceLimit) { super("Built-bundle capture was withheld."); }
}
function same(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.mode === b.mode && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs && a.nlink === b.nlink;
}
function within(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
}

/** The target process is already terminal. Every ancestor is checked again before any file read. */
async function directoryChain(target: DisposableTarget, relativeDirectory: string): Promise<{ path: string; identity: Stats }[]> {
  const chain: { path: string; identity: Stats }[] = [];
  const parts = relativeDirectory === "" ? [] : relativeDirectory.split("/");
  let current = target.targetRoot;
  for (let index = 0; index <= parts.length; index++) {
    const identity = await lstat(current);
    if (!identity.isDirectory() || identity.isSymbolicLink() || !within(target.targetRoot, await realpath(current))) throw new CaptureError("capture-confinement-failed");
    chain.push({ path: current, identity });
    if (index < parts.length) current = join(current, parts[index]!);
  }
  return chain;
}
async function unchangedChain(chain: readonly { path: string; identity: Stats }[]): Promise<void> {
  for (const directory of chain) if (!same(directory.identity, await lstat(directory.path))) throw new CaptureError("capture-confinement-failed");
}

async function absentRoot(target: DisposableTarget, root: string): Promise<boolean> {
  const components = root.split("/");
  let current = target.targetRoot;
  for (const [index, component] of components.entries()) {
    current = join(current, component);
    let info: Stats;
    try { info = await lstat(current); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return true; throw error; }
    if (info.isSymbolicLink() || (index < components.length - 1 && !info.isDirectory())) throw new CaptureError("capture-confinement-failed");
  }
  return false;
}

interface SnapshotFile { path: string; bytes: Uint8Array; workspaceReferences: WorkspaceReference[] }
interface Snapshot { files: SnapshotFile[]; capturedReferences: WorkspaceReference[]; gaps: BundleGap[]; entriesVisited: number; maximumDepth: number }

async function snapshot(target: DisposableTarget, stageId: string, requested: readonly WorkspaceReference[], limits: BundleLimits): Promise<Snapshot> {
  if ((await verifyRunRoot(target)).status !== "verified") throw new CaptureError("capture-confinement-failed");
  const files = new Map<string, SnapshotFile>();
  const physicalFiles = new Set<string>();
  const gaps: BundleGap[] = [];
  const capturedReferences: WorkspaceReference[] = [];
  let entries = 0;
  let maximumDepth = 0;
  let totalBytes = 0;
  const visit = async (rel: string, depth: number, reference: WorkspaceReference): Promise<number> => {
    if (++entries > limits.maxEntries) throw new CaptureError("capture-resource-limit", "maxEntries");
    if (depth > limits.maxDepth) throw new CaptureError("capture-resource-limit", "maxDepth");
    maximumDepth = Math.max(maximumDepth, depth);
    const existing = files.get(rel);
    if (existing) { if (!existing.workspaceReferences.some((item) => referenceKey(item) === referenceKey(reference))) existing.workspaceReferences.push(reference); return 1; }
    const parent = rel.split("/").slice(0, -1).join("/");
    const chain = await directoryChain(target, parent);
    const absolute = join(target.targetRoot, rel);
    const info = await lstat(absolute);
    if (info.isSymbolicLink()) throw new CaptureError("capture-confinement-failed");
    if (info.isDirectory()) {
      chain.push({ path: absolute, identity: info });
      if (!within(target.targetRoot, await realpath(absolute))) throw new CaptureError("capture-confinement-failed");
      let count = 0;
      // Every child costs one traversal entry, so a directory wider than maxEntries can never be
      // captured: clamping the enumeration bound to it changes no outcome, only when the refusal lands.
      // The bound is Math.min(DIRECTORY_ENTRY_LIMIT, limits.maxEntries): the production run path creates its
      // target with the default per-directory limit (GitLab #1841), so the selection's maxEntries is the
      // only bound that can fire here, and a wider directory is reported as that bound.
      for (const name of readNamesBounded(absolute, Math.min(DIRECTORY_ENTRY_LIMIT, limits.maxEntries), () => new CaptureError("capture-resource-limit", "maxEntries")).sort(compare)) {
        path(name);
        count += await visit(`${rel}/${name}`, depth + 1, reference);
      }
      await unchangedChain(chain);
      return count;
    }
    if (!info.isFile() || info.nlink !== 1 || !within(target.targetRoot, await realpath(absolute))) throw new CaptureError("capture-confinement-failed");
    const physicalIdentity = `${info.dev}:${info.ino}`;
    if (physicalFiles.has(physicalIdentity)) throw new CaptureError("capture-confinement-failed");
    if (files.size >= limits.maxFiles) throw new CaptureError("capture-resource-limit", "maxFiles");
    if (info.size > limits.maxFileBytes) throw new CaptureError("capture-resource-limit", "maxFileBytes");
    if (totalBytes + info.size > limits.maxTotalBytes) throw new CaptureError("capture-resource-limit", "maxTotalBytes");
    const bytes = Buffer.alloc(info.size);
    const file = await open(absolute, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const opened = await file.stat();
      if (!same(info, opened) || !opened.isFile() || opened.nlink !== 1) throw new CaptureError("capture-confinement-failed");
      await unchangedChain(chain);
      let offset = 0;
      while (offset < bytes.length) {
        const read = await file.read(bytes, offset, bytes.length - offset, offset);
        if (read.bytesRead === 0) throw new CaptureError("capture-read-failed");
        offset += read.bytesRead;
      }
      const extra = Buffer.alloc(1);
      try { if ((await file.read(extra, 0, 1, bytes.length)).bytesRead !== 0) throw new CaptureError("capture-read-failed"); }
      finally { extra.fill(0); }
      if (!same(info, await file.stat()) || !same(info, await lstat(absolute))) throw new CaptureError("capture-read-failed");
      await unchangedChain(chain);
      files.set(rel, { path: rel, bytes, workspaceReferences: [reference] });
      physicalFiles.add(physicalIdentity);
      totalBytes += bytes.length;
    } catch (error) { bytes.fill(0); throw error; }
    finally { await file.close(); }
    return 1;
  };
  try {
    for (const reference of requested) {
      if (await absentRoot(target, reference.targetRelativeOutputRoot)) { gaps.push(gap(reference, stageId, "output-missing")); continue; }
      const chain = await directoryChain(target, reference.targetRelativeOutputRoot);
      const count = await visit(reference.targetRelativeOutputRoot, 0, reference);
      await unchangedChain(chain);
      if (count === 0) gaps.push(gap(reference, stageId, "output-empty"));
      else capturedReferences.push(reference);
    }
    if ((await verifyRunRoot(target)).status !== "verified") throw new CaptureError("capture-confinement-failed");
    for (const file of files.values()) file.workspaceReferences.sort(compareReference);
    return { files: [...files.values()].sort((a, b) => compare(a.path, b.path)), capturedReferences, gaps, entriesVisited: entries, maximumDepth };
  } catch (error) { for (const file of files.values()) file.bytes.fill(0); throw error; }
}

interface BundleCapture {
  binding: BuiltBundleScanBinding;
  captureWindow: typeof CAPTURE_WINDOW;
  manifest: readonly BuiltBundleManifestEntry[];
  totalFiles: number;
  totalBytes: number;
  entriesVisited: number;
  maximumDepth: number;
  scan: BuiltBundleScanResult | null;
  scanFailure: typeof SCAN_FAILURE | null;
  snapshotCleanup: { kind: "owned-memory-buffers"; status: "zeroed"; files: number; bytes: number };
}
interface BundleSummary {
  status: "assessed" | "partial" | "not-assessed";
  requestedWorkspaces: number;
  selectedRoots: number;
  capturedRoots: number;
  capturedFiles: number;
  capturedBytes: number;
  examinedFiles: number;
  unsupportedFiles: number;
  unassessedEdges: number;
  cleanupComplete: boolean;
}
interface ArtifactReference { encoding: "utf8"; sha256: string; bytes: number }

/** Value-free companion. Its one-way references are issued after final readiness serialization. */
export interface ReadinessBuiltBundleAssessmentV1 {
  schemaVersion: 1;
  kind: "harvey-readiness-built-bundle-assessment";
  producer: { implementation: "readiness-built-bundle-capture"; revision: 1 };
  originalPlanSha256: string;
  source: BuiltBundleScanBinding["source"];
  readiness: { descriptor: ArtifactReference; execution: ArtifactReference; cleanupStatus: "passed" | "failed" | "not-required" };
  selectionSha256: string;
  selection: ReadinessBuiltBundleSelectionV1;
  captures: BundleCapture[];
  gaps: BundleGap[];
  summary: BundleSummary;
  proof: typeof PROOF;
}

export type ReadinessBuiltBundleExport = {
  status: "ready";
  assessment: ReadinessBuiltBundleAssessmentV1;
  json: string;
  sha256: string;
} | {
  status: "withheld";
  reasonCode: "bundle-public-identity-collision";
  reason: string;
  provenance: string[];
  falsifier: string;
};

export interface ReadinessBuiltBundleExpectationsV1 {
  companionSha256: string;
  descriptorSha256: string;
  executionSha256: string;
  originalPlanSha256: string;
  sourceContentSha256: string;
  sourceGitHead: string | null;
  mechanicalContextSha256: string;
  selectionSha256: string;
  requestedWorkspaceIds: string[];
}

function gapKey(value: Pick<BundleGap, "workspaceId" | "buildStageId" | "targetRelativeOutputRoot">): string {
  return JSON.stringify([value.workspaceId, value.buildStageId, value.targetRelativeOutputRoot]);
}
function captureId(stageId: string, selectionSha256: string): string { return `bundle-capture:${hash(JSON.stringify([stageId, selectionSha256]))}`; }
function artifact(value: string): ArtifactReference { return { encoding: "utf8", sha256: hash(value), bytes: Buffer.byteLength(value, "utf8") }; }
function sourceOf(binding: ReadinessPlanBindingV1, context: MechanicalScanContext): BuiltBundleScanBinding["source"] {
  return { contentSha256: binding.source.contentSha256, gitHead: binding.source.git.status === "present" ? binding.source.git.head : null, mechanicalContextSha256: context.identity.contentDigest };
}
function summarize(assessment: Pick<ReadinessBuiltBundleAssessmentV1, "selection" | "captures" | "gaps" | "readiness">): BundleSummary {
  const examinedFiles = assessment.captures.reduce((sum, capture) => sum + (capture.scan?.counts.succeeded ?? 0), 0);
  const cleanupComplete = assessment.readiness.cleanupStatus !== "failed"
    && assessment.captures.every((capture) => capture.scan !== null && ["removed", "not-created"].includes(capture.scan.scanner.cleanup));
  const complete = cleanupComplete && assessment.gaps.length === 0 && assessment.captures.length > 0
    && assessment.captures.every((capture) => capture.scan?.assessment.kind === "examined");
  return {
    status: complete ? "assessed" : examinedFiles > 0 ? "partial" : "not-assessed",
    requestedWorkspaces: assessment.selection.requestedWorkspaceIds.length,
    selectedRoots: assessment.selection.entries.reduce((sum, entry) => sum + (entry.status === "selected" ? entry.outputRoots.length : 0), 0),
    capturedRoots: assessment.captures.reduce((sum, capture) => sum + capture.binding.workspaceReferences.length, 0),
    capturedFiles: assessment.captures.reduce((sum, capture) => sum + capture.totalFiles, 0),
    capturedBytes: assessment.captures.reduce((sum, capture) => sum + capture.totalBytes, 0),
    examinedFiles, unsupportedFiles: assessment.captures.reduce((sum, capture) => sum + capture.manifest.filter((file) => file.assessment === "not-assessed").length, 0),
    unassessedEdges: assessment.gaps.length, cleanupComplete,
  };
}

function eligibleBuildReceipt(receipt: StageReceiptV1, ownedWorkSettled: boolean): boolean {
  if (!ownedWorkSettled || receipt.kind !== "build" || receipt.status !== "passed" || receipt.execution.kind !== "process") return false;
  const process = receipt.execution.process;
  const containment = process.containment;
  return process.succeeded && containment.kind === "docker-pid-namespace" && containment.namespace === "terminated"
    && containment.targetWork === "begun" && containment.metadata === "verified" && containment.cleanup === "removed"
    && containment.terminalObservation?.running === false && containment.terminalObservation.pid === 0;
}

/** Private live session: the runner supplies actual receipts; scanners receive only copied bytes. */
export async function createReadinessBuiltBundleSession(options: {
  selection: ReadinessBuiltBundleSelectionV1;
  plan: ReadinessPlanV1;
  binding: ReadinessPlanBindingV1;
  context: MechanicalScanContext;
  ownedSession?: OwnedMechanicalScanSession;
  evidence: ReadinessReceiptContext;
  scan: BuiltBundleScanner;
}) {
  const context = options.context, planBinding = immutable(structuredClone(options.binding));
  const selection = validateReadinessBuiltBundleSelectionV1(options.selection, selectionExpectations(options.plan, planBinding));
  const owned = options.ownedSession === undefined ? null : await claimMechanicalSourceBinding(options.ownedSession, context, planBinding);
  if (!owned && await realpath(context.identity.root) !== planBinding.source.sourceRoot) invalid("shared context source root");
  sha(context.identity.contentDigest);
  const selectionSha256 = readinessBuiltBundleSelectionSha256(selection);
  const source = sourceOf(planBinding, context);
  const workspaceIds = new Set(context.workspace.manifests.map((manifest) => {
    const directory = dirname(manifest.label).replaceAll("\\", "/");
    return `workspace:${directory === "." ? "root" : directory}`;
  }));
  const captures: BundleCapture[] = [];
  const gaps: BundleGap[] = selection.entries.flatMap((entry) => workspaceIds.has(entry.workspaceId) ? [] : entry.status === "selected"
    ? references([entry]).map((reference) => gap(reference, entry.buildStageId, "workspace-outside-mechanical-scope"))
    : [gap({ workspaceId: entry.workspaceId, targetRelativeOutputRoot: null }, null, "workspace-outside-mechanical-scope")]);
  const prebuild = new Map<string, { target: DisposableTarget; available: WorkspaceReference[]; gaps: BundleGap[] }>();
  const completed = new Set<string>();
  let finalized = false;
  let privateIdentityCollision = false;
  const entriesFor = (stageId: string): SelectedWorkspace[] => selection.entries.filter((entry): entry is SelectedWorkspace => entry.status === "selected"
    && entry.buildStageId === stageId && workspaceIds.has(entry.workspaceId));
  const captureOperation = <T>(run: () => Promise<T>): Promise<T> => owned ? owned.run(run) : run();

  const callbacks = {
    async beforeBuild(target: DisposableTarget, stageId: string): Promise<void> {
      const requested = references(entriesFor(stageId));
      if (requested.length === 0) return;
      if (finalized || prebuild.has(stageId)) invalid("duplicate build capture preparation");
      const available: WorkspaceReference[] = [];
      const withheld: BundleGap[] = [];
      try {
        if ((await verifyRunRoot(target)).status !== "verified") throw new CaptureError("capture-confinement-failed");
        for (const reference of requested) {
          if (await absentRoot(target, reference.targetRelativeOutputRoot)) available.push(reference);
          else withheld.push(gap(reference, stageId, "output-preexisted"));
        }
      } catch (error) {
        available.length = 0; withheld.length = 0;
        const code = error instanceof CaptureError ? error.code : "capture-read-failed";
        withheld.push(...requested.map((reference) => gap(reference, stageId, code)));
      }
      prebuild.set(stageId, { target, available, gaps: withheld });
    },
    async afterBuild(target: DisposableTarget, receipt: StageReceiptV1, ownedWorkSettled: boolean): Promise<void> {
      const entries = entriesFor(receipt.stageId);
      if (entries.length === 0 || !eligibleBuildReceipt(receipt, ownedWorkSettled)) return;
      if (finalized || completed.has(receipt.stageId)) invalid("duplicate build capture");
      completed.add(receipt.stageId);
      const prepared = prebuild.get(receipt.stageId);
      if (!prepared || prepared.target !== target) {
        gaps.push(...references(entries).map((reference) => gap(reference, receipt.stageId, "capture-not-produced")));
        return;
      }
      gaps.push(...prepared.gaps);
      if (prepared.available.length === 0) return;
      let captured: Snapshot;
      try { captured = await snapshot(target, receipt.stageId, prepared.available, selection.limits); }
      catch (error) {
        const code = error instanceof CaptureError ? error.code : "capture-read-failed";
        const limit = error instanceof CaptureError ? error.limit : undefined;
        gaps.push(...prepared.available.map((reference) => gap(reference, receipt.stageId, code, limit)));
        return;
      }
      gaps.push(...captured.gaps);
      try {
        if (captured.files.length === 0) return;
        const manifest: BuiltBundleManifestEntry[] = captured.files.map((file) => ({
          path: file.path, bytes: file.bytes.byteLength, sha256: hash(file.bytes),
          ...(selection.outputPolicy.sourceMaps === "exclude" && /\.map$/i.test(file.path)
            ? { assessment: "not-assessed" as const, reasonCode: "policy-excluded-source-map" as const }
            : classifyBuiltBundleAsset(file.path, file.bytes)),
          workspaceReferences: file.workspaceReferences,
        }));
        const binding: BuiltBundleScanBinding = {
          captureId: captureId(receipt.stageId, selectionSha256), originalPlanSha256: planBinding.planSha256, selectionSha256,
          buildStageId: receipt.stageId, stageConfigurationSha256: entries[0]!.stageConfigurationSha256, source,
          workspaceReferences: captured.capturedReferences, manifestSha256: builtBundleManifestSha256(manifest),
        };
        let scan: BuiltBundleScanResult | null = null;
        let scanFailure: BundleCapture["scanFailure"] = null;
        try {
          const supported = new Set(manifest.filter((file) => file.assessment === "supported").map((file) => file.path));
          scan = validateBuiltBundleScanResult(await options.scan({
            binding, manifest, context,
            files: captured.files.filter((file) => supported.has(file.path)).map((file) => ({ path: file.path, bytes: file.bytes })),
            registerDiscoveredValues: (values) => { for (const value of values) options.evidence.registerSecret(value); },
          }), { binding, manifest });
        } catch (error) {
          if (error instanceof Error && error.message === "Built-bundle public identity collides with private evidence.") privateIdentityCollision = true;
          scanFailure = SCAN_FAILURE;
        }
        const totalBytes = manifest.reduce((sum, file) => sum + file.bytes, 0);
        captures.push({
          binding, captureWindow: CAPTURE_WINDOW, manifest, totalFiles: manifest.length, totalBytes,
          entriesVisited: captured.entriesVisited, maximumDepth: captured.maximumDepth, scan, scanFailure,
          snapshotCleanup: { kind: "owned-memory-buffers", status: "zeroed", files: manifest.length, bytes: totalBytes },
        });
      } catch {
        gaps.push(...captured.capturedReferences.map((reference) => gap(reference, receipt.stageId, "capture-read-failed")));
      } finally { for (const file of captured.files) file.bytes.fill(0); }
    },
    finish(artifacts: { descriptorJson: string; executionJson: string }): ReadinessBuiltBundleExport {
      if (finalized) invalid("already finalized capture session");
      owned?.finish();
      finalized = true;
      const pair = parseReadinessArtifactsV1(artifacts, { originalPlanSha256: planBinding.planSha256, sourceContentSha256: source.contentSha256 });
      const accounted = new Set(gaps.map(gapKey));
      for (const capture of captures) for (const reference of capture.binding.workspaceReferences) accounted.add(gapKey({ ...reference, buildStageId: capture.binding.buildStageId }));
      for (const entry of selection.entries) {
        if (entry.status === "not-assessed") {
          if (!accounted.has(gapKey({ workspaceId: entry.workspaceId, targetRelativeOutputRoot: null, buildStageId: null }))) {
            gaps.push(gap({ workspaceId: entry.workspaceId, targetRelativeOutputRoot: null }, null, entry.reasonCode));
          }
          continue;
        }
        const stage = pair.execution.stages.find((row) => row.stageId === entry.buildStageId);
        for (const reference of references([entry])) if (!accounted.has(gapKey({ ...reference, buildStageId: entry.buildStageId }))) {
          gaps.push(gap(reference, entry.buildStageId, stage?.status === "passed" ? "capture-not-produced" : "build-not-passed"));
        }
      }
      captures.sort((a, b) => compare(a.binding.buildStageId, b.binding.buildStageId));
      gaps.sort((a, b) => compare(gapKey(a), gapKey(b)));
      const body = {
        schemaVersion: 1 as const, kind: "harvey-readiness-built-bundle-assessment" as const,
        producer: { implementation: "readiness-built-bundle-capture" as const, revision: 1 as const },
        originalPlanSha256: planBinding.planSha256, source,
        readiness: { descriptor: artifact(artifacts.descriptorJson), execution: artifact(artifacts.executionJson), cleanupStatus: pair.execution.cleanup.status },
        selectionSha256, selection, captures, gaps, proof: PROOF,
      };
      const assessment: ReadinessBuiltBundleAssessmentV1 = { ...body, summary: summarize(body) };
      // Preserved identities and pinned text cannot be rewritten without breaking their bindings.
      // A collision with any known value withholds the companion using fixed, value-free prose.
      const collision = (value: unknown): boolean => typeof value === "string" ? options.evidence.redact(value) !== value
        : !!value && typeof value === "object" && Object.values(value).some(collision);
      if (privateIdentityCollision || collision(assessment)) return {
        status: "withheld", reasonCode: "bundle-public-identity-collision",
        reason: "The built-bundle companion was withheld because a preserved public identity or bound value collides with a producer-known secret.",
        provenance: ["producer known-value registry and final built-bundle companion"],
        falsifier: "Remove secret values from public identities or bound metadata, then rediscover and repeat the authorized build and scan.",
      };
      const json = JSON.stringify(assessment, null, 2) + "\n";
      const expected: ReadinessBuiltBundleExpectationsV1 = {
        companionSha256: hash(json), descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256,
        originalPlanSha256: planBinding.planSha256, sourceContentSha256: source.contentSha256, sourceGitHead: source.gitHead,
        mechanicalContextSha256: source.mechanicalContextSha256, selectionSha256, requestedWorkspaceIds: [...selection.requestedWorkspaceIds],
      };
      return immutable({ status: "ready", assessment: parseReadinessBuiltBundleAssessmentV1({ ...artifacts, companionJson: json }, expected), json, sha256: expected.companionSha256 });
    },
  };
  return {
    beforeBuild: (target: DisposableTarget, stageId: string) => captureOperation(() => callbacks.beforeBuild(target, stageId)),
    afterBuild: (target: DisposableTarget, receipt: StageReceiptV1, ownedWorkSettled: boolean) => captureOperation(() => callbacks.afterBuild(target, receipt, ownedWorkSettled)),
    finish: callbacks.finish,
  };
}

/** Pure import of exact already-read strings and independently pinned identities. No raw plan is accepted. */
export function parseReadinessBuiltBundleAssessmentV1(input: {
  companionJson: string;
  descriptorJson: string;
  executionJson: string;
}, expected: ReadinessBuiltBundleExpectationsV1): ReadinessBuiltBundleAssessmentV1 {
  object(input, ["companionJson", "descriptorJson", "executionJson"]);
  object(expected, ["companionSha256", "descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256", "sourceGitHead", "mechanicalContextSha256", "selectionSha256", "requestedWorkspaceIds"]);
  for (const key of ["companionSha256", "descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256", "mechanicalContextSha256", "selectionSha256"] as const) sha(expected[key]);
  uniqueOrdered(expected.requestedWorkspaceIds);
  if (expected.sourceGitHead !== null && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(expected.sourceGitHead)) invalid("expected source Git identity");
  if (typeof input.companionJson !== "string" || hash(input.companionJson) !== expected.companionSha256) invalid("companion byte binding");
  const pair = parseReadinessArtifactsV1({ descriptorJson: input.descriptorJson, executionJson: input.executionJson }, {
    descriptorSha256: expected.descriptorSha256, executionSha256: expected.executionSha256,
    originalPlanSha256: expected.originalPlanSha256, sourceContentSha256: expected.sourceContentSha256,
  });
  let value: unknown;
  try { value = JSON.parse(input.companionJson) as unknown; } catch { return invalid("companion JSON"); }
  const row = object(value, ["schemaVersion", "kind", "producer", "originalPlanSha256", "source", "readiness", "selectionSha256", "selection", "captures", "gaps", "summary", "proof"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-readiness-built-bundle-assessment"
    || !equal(row.producer, { implementation: "readiness-built-bundle-capture", revision: 1 }) || !equal(row.proof, PROOF)) invalid("companion version/producer/proof");
  const source = { contentSha256: expected.sourceContentSha256, gitHead: expected.sourceGitHead, mechanicalContextSha256: expected.mechanicalContextSha256 };
  const actualHead = pair.descriptor.source.git.status === "present" ? pair.descriptor.source.git.head : null;
  if (!equal(row.source, source) || actualHead !== expected.sourceGitHead || row.originalPlanSha256 !== expected.originalPlanSha256) invalid("companion source/plan binding");
  if (!equal(row.readiness, { descriptor: artifact(input.descriptorJson), execution: artifact(input.executionJson), cleanupStatus: pair.execution.cleanup.status })) invalid("final readiness byte/cleanup binding");
  const selection = validateReadinessBuiltBundleSelectionV1(row.selection, pair.descriptor);
  if (row.selectionSha256 !== expected.selectionSha256 || readinessBuiltBundleSelectionSha256(selection) !== expected.selectionSha256
    || !equal(selection.requestedWorkspaceIds, expected.requestedWorkspaceIds)) invalid("selection digest/population binding");
  if (!Array.isArray(row.captures) || !Array.isArray(row.gaps)) invalid("capture/gap populations");
  const required = new Map<string, SelectedWorkspace | UnresolvedWorkspace>();
  for (const entry of selection.entries) {
    if (entry.status === "not-assessed") required.set(gapKey({ workspaceId: entry.workspaceId, targetRelativeOutputRoot: null, buildStageId: null }), entry);
    else for (const reference of references([entry])) required.set(gapKey({ ...reference, buildStageId: entry.buildStageId }), entry);
  }
  const accounted = new Set<string>();
  const account = (key: string): void => {
    if (!required.has(key) || accounted.has(key)) invalid("missing/extra/duplicate selected edge");
    accounted.add(key);
  };
  const captureStages: string[] = [];
  for (const candidate of row.captures) {
    const capture = object(candidate, ["binding", "captureWindow", "manifest", "totalFiles", "totalBytes", "entriesVisited", "maximumDepth", "scan", "scanFailure", "snapshotCleanup"]);
    const binding = object(capture.binding, ["captureId", "originalPlanSha256", "selectionSha256", "buildStageId", "stageConfigurationSha256", "source", "workspaceReferences", "manifestSha256"]);
    text(binding.buildStageId); captureStages.push(binding.buildStageId);
    const stage = pair.execution.stages.find((item) => item.stageId === binding.buildStageId);
    const stageExpectation = pair.descriptor.stages.find((item) => item.id === binding.buildStageId);
    if (!stage || !eligibleBuildReceipt(stage, true) || stageExpectation?.configurationSha256 !== binding.stageConfigurationSha256
      || binding.captureId !== captureId(binding.buildStageId, expected.selectionSha256) || binding.originalPlanSha256 !== expected.originalPlanSha256
      || binding.selectionSha256 !== expected.selectionSha256 || !equal(binding.source, source) || capture.captureWindow !== CAPTURE_WINDOW) invalid("passed build/capture binding");
    if (!Array.isArray(binding.workspaceReferences) || binding.workspaceReferences.length === 0 || !Array.isArray(capture.manifest) || capture.manifest.length === 0) invalid("empty captured population");
    for (const reference of binding.workspaceReferences) {
      const edge = object(reference, ["workspaceId", "targetRelativeOutputRoot"]);
      workspace(edge.workspaceId); path(edge.targetRelativeOutputRoot);
      account(gapKey({ workspaceId: edge.workspaceId, targetRelativeOutputRoot: edge.targetRelativeOutputRoot, buildStageId: binding.buildStageId }));
    }
    if (!equal(binding.workspaceReferences, [...binding.workspaceReferences].sort(compareReference))) invalid("unordered captured edges");
    const manifest = capture.manifest as BuiltBundleManifestEntry[];
    if (!equal(manifest, JSON.parse(canonicalBuiltBundleManifest(manifest))) || binding.manifestSha256 !== builtBundleManifestSha256(manifest)) invalid("manifest digest/order");
    const edgeKeys = new Set((binding.workspaceReferences as WorkspaceReference[]).map(referenceKey));
    const seenEdges = new Set<string>();
    for (const file of manifest) {
      if (file.bytes > selection.limits.maxFileBytes) invalid("file byte bound");
      for (const reference of file.workspaceReferences) {
        if (!edgeKeys.has(referenceKey(reference))) invalid("manifest workspace edge");
        if (file.path.slice(reference.targetRelativeOutputRoot.length + 1).split("/").length > (capture.maximumDepth as number)) invalid("captured path depth");
        seenEdges.add(referenceKey(reference));
      }
      if (selection.outputPolicy.sourceMaps === "exclude" && /\.map$/i.test(file.path) && file.reasonCode !== "policy-excluded-source-map") invalid("source-map policy");
      if (file.reasonCode === "policy-excluded-source-map" && (selection.outputPolicy.sourceMaps !== "exclude" || !/\.map$/i.test(file.path))) invalid("source-map exclusion scope");
    }
    const totalBytes = manifest.reduce((sum, file) => sum + file.bytes, 0);
    if (seenEdges.size !== edgeKeys.size || capture.totalFiles !== manifest.length || capture.totalBytes !== totalBytes
      || manifest.length > selection.limits.maxFiles || totalBytes > selection.limits.maxTotalBytes) invalid("capture population/bounds");
    if (!Number.isSafeInteger(capture.entriesVisited) || (capture.entriesVisited as number) < manifest.length + 1 || (capture.entriesVisited as number) > selection.limits.maxEntries
      || !Number.isSafeInteger(capture.maximumDepth) || (capture.maximumDepth as number) < 1 || (capture.maximumDepth as number) > selection.limits.maxDepth) invalid("capture traversal bounds");
    if (!equal(capture.snapshotCleanup, { kind: "owned-memory-buffers", status: "zeroed", files: manifest.length, bytes: totalBytes })) invalid("snapshot cleanup accounting");
    if (capture.scan === null) { if (!equal(capture.scanFailure, SCAN_FAILURE)) invalid("missing scan failure"); }
    else {
      if (capture.scanFailure !== null) invalid("contradictory scan status");
      validateBuiltBundleScanResult(capture.scan, { binding: capture.binding as BuiltBundleScanBinding, manifest });
    }
  }
  uniqueOrdered(captureStages);
  const gapOrder: string[] = [];
  for (const candidate of row.gaps) {
    const parsed = object(candidate, ["workspaceId", "targetRelativeOutputRoot", "buildStageId", "reasonCode", "reason", "provenance", "falsifier"]);
    const item = parsed as unknown as BundleGap;
    const key = gapKey(item);
    const selected = required.get(key);
    if (!selected || !Object.hasOwn(GAP_DETAILS, item.reasonCode) || !equal(item, gap({ workspaceId: item.workspaceId, targetRelativeOutputRoot: item.targetRelativeOutputRoot }, item.buildStageId, item.reasonCode, resourceLimitOf(item)))) invalid("gap identity/reason");
    if (selected.status === "not-assessed" ? item.reasonCode !== selected.reasonCode && item.reasonCode !== "workspace-outside-mechanical-scope"
      : ["output-selection-unresolved", "build-stage-unavailable"].includes(item.reasonCode)) invalid("gap declaration mismatch");
    if (selected.status === "selected" && item.reasonCode !== "workspace-outside-mechanical-scope") {
      const receipt = pair.execution.stages.find((stage) => stage.stageId === selected.buildStageId)!;
      if ((item.reasonCode === "build-not-passed") === eligibleBuildReceipt(receipt, true)) invalid("gap build outcome");
    }
    gapOrder.push(key); account(key);
  }
  uniqueOrdered(gapOrder);
  if (accounted.size !== required.size) invalid("omitted selected workspace/output edge");
  const assessment = value as ReadinessBuiltBundleAssessmentV1;
  if (!equal(assessment.summary, summarize(assessment))) invalid("summary conservation");
  return immutable(assessment);
}
