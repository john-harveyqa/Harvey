import { createHash } from "node:crypto";
import { isDeepStrictEqual, TextDecoder } from "node:util";
import { createReadinessDisclosureV1, validateReadinessDeliveryV1, type ReadinessDeliveryBindingsV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readlinkSync, readSync, realpathSync, writeFileSync, type Stats } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { AUDIT_MODULES, type AuditModule, type EngagementEnv } from "./audit-coverage.js";
import { MAX_PASS_AGE_MS, MAX_PASS_FUTURE_SKEW_MS, shownTimestamp } from "./audit-pass-artifact.js";
import { runAudit, toOutcome, type AuditRunResult, type ModuleRunner, type ProbeReport, type ProbeResult } from "./audit-runner.js";
import { validateEffectivenessSectionV1, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import type { ReportMeta, TestQuality } from "./findings.js";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { assertCommandExecutionReceipt, type CommandExecutionReceipt } from "./producer-execution-receipt.js";
import { assembleReadinessBuiltBundleDocumentV1, assertReadinessBuiltBundlePreservedV1, parseReadinessBuiltBundleRetainedSourceV1, reconcileReadinessBuiltBundleFindingsV1, validateReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleRetainedSourceV1 } from "./audit-built-bundle-evidence.js";
import { validateReadinessBuiltBundleCatalogV1 } from "./audit-built-bundle-catalog.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";
import { pathSpellings, stripTerminalControls } from "./terminal-text.js";

/** Scope identity is independent of a pass's display name. One surface never replaces another. */
export interface AuditEvidenceScope {
  module: AuditModule;
  workspace: string;
  tier: string;
  surface: string;
  /** Only a producer's complete module assessment may carry this claim. */
  wholeModule: boolean;
}

interface FileReceipt { path: string; sha256: string; sourcePath?: string }
interface TreeIdentity { path: string; revision: string; sha256: string }
export interface AuditReplayBinding {
  target: TreeIdentity;
  engine: { revision: string; sha256: string };
  effectiveConfig: Record<string, unknown>;
  configSha256: string;
  /** SHA-256 of the retained effectiveness section (GitLab #3336). Every receipt seals the binding, so dropping or swapping the member of a bundle that declares it fails the replay. */
  effectivenessSha256?: string;
}

export interface AuditEvidenceInput {
  scope: AuditEvidenceScope;
  generatedAt: string;
  producer: { name: string; version: string };
  result: ProbeReport;
  /** Original outputs/logs, copied byte-for-byte; never amended to look like a combined run. */
  rawArtifacts: (string | { path: string; sourcePath?: string; sha256: string })[];
  /** Historical material may be delivered, but cannot establish current execution or coverage. */
  legacyReason?: string;
  historicalOrigin?: { target: string; revision: string; tree?: string; engine: string; configProvenance: string };
  /** Explicit corrections address a same-scope producer receipt, never a different surface. */
  supersedes?: { producer: string; generatedAt: string }[];
}

interface AuditEvidenceReceipt extends Omit<AuditEvidenceInput, "rawArtifacts"> {
  id: string;
  bindingSha256: string;
  rawArtifacts: FileReceipt[];
}

interface RetainedByteReference { path: string; sha256: string; bytes: number }
export interface AuditReplayReadinessInput {
  carrierJson: string;
  bindings?: ReadinessDeliveryBindingsV1;
}

/** Declared original lineage; neither an embedded digest nor a caller pin authenticates execution. */
export interface OriginalBundleProvenanceV1 {
  schemaVersion: 1;
  kind: "harvey-replay-built-bundle-import";
  manifestSha256: string;
  callerPinned: boolean;
  manifestGeneratedAt: string;
  bindingSha256: string;
  carrierSha256: string;
  companionSha256?: string;
  ownerReceipts: { id: string; generatedAt: string; producer: { name: string; version: string } }[];
  executionAuthenticity: "not-established";
}

export interface AuditReplayBuiltBundleInputV1 {
  /** Independent producer/retention record, never recovered from carrierJson. */
  original: ReadinessBuiltBundleDocumentV1;
  carrierJson: string;
  imports?: OriginalBundleProvenanceV1[];
}

interface RetainedBuiltBundleV1 {
  schemaVersion: 1;
  kind: "harvey-replay-built-bundle";
  carrier: RetainedByteReference;
  source: { availability: "available"; companion: RetainedByteReference; expected: Extract<ReadinessBuiltBundleRetainedSourceV1, { availability: "available" }>["expected"] }
    | Pick<Extract<ReadinessBuiltBundleRetainedSourceV1, { availability: "not-assessed" }>, "availability" | "reasonCode">;
  ownership: { module: "M1"; surface: "built-client-assets"; wholeModule: false; ownerReceiptIds: string[] };
  imports?: OriginalBundleProvenanceV1[];
}

interface AuditReplayManifest {
  schemaVersion: 1 | 2;
  binding: AuditReplayBinding;
  generatedAt: string;
  scopes: AuditEvidenceScope[];
  receipts: FileReceipt[];
  sbom?: FileReceipt;
  readiness?: { artifact: RetainedByteReference; bindings?: ReadinessDeliveryBindingsV1 };
  builtBundle?: RetainedBuiltBundleV1;
  effectiveness?: RetainedByteReference;
  meta?: ReportMeta;
  sha256: string;
}

export interface AuditEvidenceReconciliation {
  binding: AuditReplayBinding;
  current: AuditEvidenceReceipt[];
  history: { receipt: AuditEvidenceReceipt; supersededBy: string; reason: string }[];
  missing: AuditEvidenceScope[];
  findingOwners: { id: string; receipts: string[]; rawArtifacts: FileReceipt[] }[];
  testQualityByScope: { scope: AuditEvidenceScope; receipt: string; testQuality: TestQuality }[];
}

const engineRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const digest = (value: string | Buffer): string => createHash("sha256").update(value).digest("hex");
const canonical = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  return JSON.stringify(value) ?? "null";
};
const objectDigest = (value: unknown): string => digest(canonical(value));
const scopeKey = (scope: AuditEvidenceScope): string => canonical([scope.module, scope.workspace, scope.tier, scope.surface]);

// GitLab#3616: a scope's names are stored text (a legacy import builds a surface from a mutation artifact's file list), so
// they are printed only through this. Identity, selection, supersession and digests keep reading the raw scope.
function shownScopeText(value: string): string {
  const shown = redactSecrets(stripTerminalControls(value), heldCredentials());
  return shown.trim() ? shown : "[unprintable name]";
}
const shownScope = (scope: AuditEvidenceScope): AuditEvidenceScope => ({ ...scope, workspace: shownScopeText(scope.workspace), tier: shownScopeText(scope.tier), surface: shownScopeText(scope.surface) });

/**
 * `shownScope` over one run's scopes. A workspace names coverage rows and finding ids and a scope is a key in the audit
 * context, so names that differ only in what is hidden are numbered and stay apart. An unchanged name prints as stored.
 */
function scopePrinter(scopes: readonly AuditEvidenceScope[]): (scope: AuditEvidenceScope) => AuditEvidenceScope {
  const unique = (label: string, taken: Set<string>): string => {
    let next = label;
    for (let nth = 2; taken.has(next); nth++) next = `${label} (${nth})`;
    taken.add(next);
    return next;
  };
  const raw = [...new Set(scopes.map((scope) => scope.workspace))].sort();
  // Unchanged names are claimed first, so a number never lands on a name the run really has.
  const takenWorkspaces = new Set(raw.filter((name) => shownScopeText(name) === name));
  const workspaces = new Map(raw.map((name) => [name, takenWorkspaces.has(name) ? name : unique(shownScopeText(name), takenWorkspaces)]));
  const shown = new Map<string, AuditEvidenceScope>();
  const taken = new Set<string>();
  // A missing scope is also a planned one, so the callers' list can name one scope twice.
  for (const scope of [...new Map(scopes.map((row) => [scopeKey(row), row])).values()].sort((a, b) => scopeKey(a).localeCompare(scopeKey(b)))) {
    const base = { ...shownScope(scope), workspace: workspaces.get(scope.workspace)! };
    let next = base;
    for (let nth = 2; taken.has(scopeKey(next)); nth++) next = { ...base, surface: `${base.surface} (${nth})` };
    taken.add(scopeKey(next));
    shown.set(scopeKey(scope), next);
  }
  return (scope) => ({ ...shown.get(scopeKey(scope))!, wholeModule: scope.wholeModule });
}

function revision(root: string): string {
  const dotGit = join(root, ".git");
  if (!existsSync(dotGit)) return "unversioned";
  const gitDir = lstatSync(dotGit).isDirectory() ? dotGit : resolve(root, readFileSync(dotGit, "utf8").trim().replace(/^gitdir:\s*/, ""));
  const commonDir = existsSync(join(gitDir, "commondir")) ? resolve(gitDir, readFileSync(join(gitDir, "commondir"), "utf8").trim()) : gitDir;
  const head = readFileSync(join(gitDir, "HEAD"), "utf8").trim();
  if (/^[a-f0-9]{40,64}$/.test(head)) return head;
  const ref = head.replace(/^ref:\s*/, "");
  if (!/^refs\//.test(ref) || ref.split("/").includes("..")) throw new Error("Unsupported Git HEAD in replay binding");
  for (const dir of [gitDir, commonDir]) if (existsSync(join(dir, ref))) return readFileSync(join(dir, ref), "utf8").trim();
  const packed = join(commonDir, "packed-refs");
  const value = existsSync(packed) ? readFileSync(packed, "utf8").split(/\r?\n/).find((line) => line.endsWith(` ${ref}`))?.split(" ")[0] : undefined;
  if (!value) throw new Error("Cannot resolve target revision for replay binding");
  return value;
}

// GitLab #1710: a symlink whose destination resolves inside the tree is digested by the destination's
// content, with the link path and its text in the digest, so a changed destination changes the digest
// (hashing only the link text would miss it). One that dangles, loops or leaves the tree is refused by
// name: its content is not part of the snapshot the binding claims to describe.
function treeDigest(root: string, paths = ["."]): string {
  const realRoot = realpathSync.native(root);
  const walk = (path: string, files: [string, string, number][], through: readonly string[]): void => {
    const stat = lstatSync(path);
    const rel = relative(root, path).replaceAll("\\", "/");
    if (stat.isSymbolicLink()) {
      const link = readlinkSync(path);
      let destination: string;
      try { destination = realpathSync.native(path); }
      catch { throw new Error(`Replay refuses symlink ${rel} -> ${link}: it dangles or loops, so its content cannot be part of the snapshot. Remove it or point it at a file inside the target.`); }
      const inside = relative(realRoot, destination);
      if (inside === ".." || inside.startsWith(`..${sep}`) || isAbsolute(inside)) {
        throw new Error(`Replay refuses symlink ${rel} -> ${link}: it resolves outside the target root, so the snapshot cannot cover its content. Replace it with a copy inside the target.`);
      }
      if (through.includes(destination)) throw new Error(`Replay refuses symlink ${rel} -> ${link}: it points back into a directory that contains it.`);
      const content: [string, string, number][] = [];
      walk(destination, content, [...through, destination]);
      files.push([rel, objectDigest({ symlink: link, content }), 0]);
      return;
    }
    if (stat.isDirectory()) {
      for (const { name } of readEntriesLstatSafe(path).sort((a, b) => a.name.localeCompare(b.name))) {
        if ([".git", "node_modules", ".pnpm-store"].includes(name)) continue;
        walk(join(path, name), files, through);
      }
    } else if (stat.isFile()) files.push([rel, digest(readFileSync(path)), stat.mode & 0o111]);
    else throw new Error(`Unsupported source object in replay snapshot: ${rel}`);
  };
  const files: [string, string, number][] = [];
  for (const path of paths) if (existsSync(join(root, path))) walk(join(root, path), files, []);
  return objectDigest(files);
}

/** Pure filesystem read: replay never needs Git, a scanner, or a target command. */
/**
 * The spellings of the target and the checkout the run was handed (pathSpellings), kept in the bundle's effective
 * configuration so an assembly rewrites them by exact string, whatever characters the folders hold (GitLab #2538). The
 * delivered document does not carry this record.
 */
export function replayClientPaths(target: string, checkoutRoot?: string): { target: string[]; checkout: string[] } {
  return { target: pathSpellings(target), checkout: checkoutRoot === undefined ? [] : pathSpellings(checkoutRoot) };
}

export function createAuditReplayBinding(target: string, effectiveConfig: Record<string, unknown>): AuditReplayBinding {
  const path = realpathSync.native(target);
  return {
    target: { path, revision: revision(path), sha256: treeDigest(path) },
    engine: { revision: revision(engineRoot), sha256: treeDigest(engineRoot, ["src", "report-template", "briefs", "package.json", "pnpm-lock.yaml"]) },
    effectiveConfig,
    configSha256: objectDigest(effectiveConfig),
  };
}

function assertScope(scope: AuditEvidenceScope): void {
  if (!scope || !AUDIT_MODULES.includes(scope.module) || !scope.workspace?.trim() || !scope.tier?.trim() || !scope.surface?.trim() || typeof scope.wholeModule !== "boolean") {
    throw new Error("Evidence needs an explicit module, workspace, tier, surface and wholeModule scope");
  }
  if (isAbsolute(scope.workspace) || scope.workspace.split(/[\\/]/).includes("..")) throw new Error("Evidence workspace must be relative to the bound target");
}

function assertFresh(generatedAt: string, now: number): void {
  const timestamp = Date.parse(generatedAt);
  if (!Number.isFinite(timestamp) || timestamp > now + MAX_PASS_FUTURE_SKEW_MS || now - timestamp > MAX_PASS_AGE_MS) {
    throw new Error(`Stale or invalid evidence timestamp ${shownTimestamp(generatedAt)}; record a fresh pass for the bound target/configuration`);
  }
}

function assertResult(result: ProbeReport): void {
  if (!result || typeof result !== "object") throw new Error("Evidence result is missing");
  if (!("kind" in result) || !["examined", "not-assessed"].includes(result.kind)) throw new Error("Bound replay requires a typed examined/not-assessed result; use explicit legacy import for older evidence");
  if (result.kind === "examined" && (!Number.isFinite(result.unitsExamined) || result.unitsExamined <= 0 || !result.scope?.trim() || !Array.isArray(result.findings))) throw new Error("Examined evidence needs a positive measured unit count, scope and findings array");
  const outcome = "kind" in result ? toOutcome(result) : result;
  if (!["ran", "partial", "requires-live-run"].includes(outcome.status)) throw new Error("Evidence result has an invalid status");
  if (outcome.status !== "ran" && !outcome.reason?.trim()) throw new Error("Partial evidence needs its current limitation");
  if (outcome.findings !== undefined && !Array.isArray(outcome.findings)) throw new Error("Evidence findings must be an array regardless of assessment status");
  if (outcome.status !== "requires-live-run" && !outcome.detail?.trim()) throw new Error("Evidence needs a measured detail");
  if ("kind" in result && result.kind === "not-assessed" && (!result.falsifier?.trim() || !["MEASURED", "TRIED", "ASSUMED"].includes(result.provenance))) throw new Error("Unassessed evidence needs provenance and a rerun falsifier");
}

function sealManifest(manifest: Omit<AuditReplayManifest, "sha256">): AuditReplayManifest {
  return { ...manifest, sha256: objectDigest(manifest) };
}

/** Reads a raw artifact and derives its retained identity; nothing is written until the bundle has been fully validated. */
function stageRaw(source: string, pending: Map<string, Buffer>): { ref: FileReceipt; bytes: Buffer } {
  const bytes = readFileSync(source);
  const sha256 = digest(bytes);
  const ref: FileReceipt = { path: `raw/${sha256}`, sha256, sourcePath: resolve(source) };
  pending.set(ref.path, bytes);
  return { ref, bytes };
}

interface RawArtifactBytes { ref: FileReceipt; bytes: Buffer }

interface CommandReceiptCatalog {
  module: AuditModule;
  reports: ProbeReport[];
  commandExecution: { kind: "command" } | { kind: "in-process"; reason: string };
  receipts: CommandExecutionReceipt[];
  builtBundleEvidence?: unknown;
}

function commandReceiptsInArtifact(bytes: Buffer): CommandReceiptCatalog | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object" || !("commandExecutionReceipts" in parsed)) return undefined;
  const catalog = parsed as Record<string, unknown>;
  const receipts = catalog.commandExecutionReceipts;
  if (!Array.isArray(receipts)) throw new Error("Owning-run commandExecutionReceipts must be an array");
  if (!AUDIT_MODULES.includes(catalog.module as AuditModule) || !Array.isArray(catalog.reports)) throw new Error("Owning-run catalog needs its module and derived reports");
  const commandExecution = catalog.commandExecution as CommandReceiptCatalog["commandExecution"] | undefined;
  if (receipts.length === 0 && (commandExecution?.kind !== "in-process" || !commandExecution.reason?.trim())) throw new Error("Empty command receipt catalog needs explicit in-process execution provenance");
  if (receipts.length > 0 && commandExecution?.kind === "in-process") throw new Error("In-process provenance cannot contain command executions");
  for (const report of catalog.reports) assertResult(report as ProbeReport);
  const validated = receipts.map((receipt) => {
    assertCommandExecutionReceipt(receipt);
    return receipt;
  });
  return { module: catalog.module as AuditModule, reports: catalog.reports as ProbeReport[], commandExecution: commandExecution ?? { kind: "command" }, receipts: validated,
    ...(Object.hasOwn(catalog, "builtBundleEvidence") ? { builtBundleEvidence: catalog.builtBundleEvidence } : {}) };
}

function nestedCommandReceipts(bytes: Buffer): CommandExecutionReceipt[] {
  let parsed: unknown;
  try { parsed = JSON.parse(bytes.toString("utf8")); } catch { return []; }
  const receipts: CommandExecutionReceipt[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) { value.forEach(visit); return; }
    if (!value || typeof value !== "object") return;
    for (const [key, item] of Object.entries(value)) {
      if (key === "executionReceipt" || (key === "receipt" && item && typeof item === "object" && "invocationId" in item)) {
        assertCommandExecutionReceipt(item);
        receipts.push(item);
      } else if (key !== "commandExecutionReceipts") visit(item);
    }
  };
  visit(parsed);
  return receipts;
}

/** Bind nested invocation receipts to the exact raw files copied into this accepted pass. */
function assertCommandReceiptBindings(pass: Pick<AuditEvidenceInput, "scope" | "producer" | "result" | "legacyReason">, raw: readonly RawArtifactBytes[]): void {
  // Historical imports retain bytes without asserting that their embedded receipts
  // establish a current execution. Reconciliation always delivers these as partial.
  if (pass.legacyReason) return;
  const nestedReceipts = raw.flatMap((artifact) => nestedCommandReceipts(artifact.bytes));
  const owners = raw.flatMap((artifact) => {
    const catalog = commandReceiptsInArtifact(artifact.bytes);
    return catalog === undefined ? [] : [{ artifact, ...catalog }];
  });
  if (owners.length > 1) throw new Error("Accepted pass contains multiple owning-run command receipt catalogs");
  if (owners.length === 0) {
    if (pass.producer.name.startsWith("audit-runner:") || pass.scope.tier === "orchestrated" || nestedReceipts.length) throw new Error("Orchestrated pass is missing its owning-run command receipt catalog");
    return; // Interactive/manual evidence does not assert an orchestrated command attempt.
  }
  const owner = owners[0]!;
  if (owner.module !== pass.scope.module) throw new Error("Accepted pass is bound to another module's owning-run catalog");
  const reports = owner.reports.filter((report) => (report.instance ?? ".") === pass.scope.workspace);
  if (reports.length !== 1 || objectDigest(reports[0]) !== objectDigest(pass.result)) throw new Error("Accepted pass result differs from its owning-run derived report");
  if (owner.commandExecution.kind === "in-process" && raw.length !== 1) throw new Error("In-process provenance cannot claim additional command artifacts");
  const invocationIds = new Set<string>();
  const artifactOwners = new Map<string, string>();
  const receipts = [...owner.receipts, ...nestedReceipts];
  for (const receipt of receipts) {
    if (invocationIds.has(receipt.invocationId)) throw new Error(`Accepted pass repeats command invocation ${receipt.invocationId}`);
    invocationIds.add(receipt.invocationId);
    for (const artifact of receipt.artifacts) {
      if (artifact.sha256 === owner.artifact.ref.sha256) throw new Error(`Command receipt ${receipt.invocationId} creates a digest cycle through its owning-run catalog`);
      const matches = raw.filter((candidate) => candidate.ref.sourcePath === artifact.path && candidate.ref.sha256 === artifact.sha256 && candidate.bytes.byteLength === artifact.bytes);
      if (matches.length !== 1) throw new Error(`Command receipt ${receipt.invocationId} report ${artifact.path} is missing or mixed with another run`);
      const prior = artifactOwners.get(artifact.path);
      if (prior && prior !== receipt.invocationId) throw new Error(`Accepted report digest is ambiguously owned by invocations ${prior} and ${receipt.invocationId}`);
      artifactOwners.set(artifact.path, receipt.invocationId);
    }
  }
  for (const artifact of raw) if (artifact !== owner.artifact && !artifactOwners.has(artifact.ref.sourcePath ?? "")) throw new Error("Accepted command pass contains an artifact without an owning invocation");
}

const MAX_TYPED_ARTIFACT_BYTES = 64 * 1024 ** 2;
const sha = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
function closed(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Malformed retained bundle object");
  const row = value as Record<string, unknown>;
  if (required.some((key) => !Object.hasOwn(row, key)) || Object.keys(row).some((key) => !required.includes(key) && !optional.includes(key))) throw new Error("Malformed retained bundle fields");
  return row;
}
function sameFile(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.mode === b.mode && a.nlink === b.nlink && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}
function typedReference(value: unknown): RetainedByteReference {
  const row = closed(value, ["path", "sha256", "bytes"]);
  if (!sha(row.sha256) || row.path !== `raw/${row.sha256}` || !Number.isSafeInteger(row.bytes) || (row.bytes as number) <= 0 || (row.bytes as number) > MAX_TYPED_ARTIFACT_BYTES) throw new Error("Malformed or oversized retained typed byte reference");
  return row as unknown as RetainedByteReference;
}

/** New typed sidebands use bounded descriptor reads; generic historical raw files retain their older reader. */
function readTypedText(dir: string, value: unknown): string {
  const ref = typedReference(value);
  const root = realpathSync.native(dir);
  const parent = join(root, "raw");
  const parentBefore = lstatSync(parent);
  if (!parentBefore.isDirectory() || parentBefore.isSymbolicLink() || realpathSync.native(parent) !== parent) throw new Error("Escaping retained typed artifact directory");
  const path = join(root, ref.path);
  const before = lstatSync(path);
  if (!before.isFile() || before.nlink !== 1 || before.size !== ref.bytes || before.size > MAX_TYPED_ARTIFACT_BYTES) throw new Error("Retained typed artifact is not a bounded single-link regular file");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || opened.size !== ref.bytes || opened.size > MAX_TYPED_ARTIFACT_BYTES || !sameFile(before, opened) || !sameFile(parentBefore, lstatSync(parent))) throw new Error("Retained typed artifact identity changed before reading");
    const bytes = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (!count) throw new Error("Retained typed artifact ended before its declared length");
      offset += count;
    }
    if (readSync(fd, Buffer.alloc(1), 0, 1, bytes.length) !== 0 || !sameFile(opened, fstatSync(fd)) || !sameFile(opened, lstatSync(path)) || !sameFile(parentBefore, lstatSync(parent))) throw new Error("Retained typed artifact length or identity changed while reading");
    if (digest(bytes) !== ref.sha256) throw new Error("Tampered retained typed artifact");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } finally { closeSync(fd); }
}

/** The pure half of writeTypedText: validates the text and derives its reference without touching the filesystem. */
function typedTextReference(text: string): RetainedByteReference {
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") === 0 || Buffer.byteLength(text, "utf8") > MAX_TYPED_ARTIFACT_BYTES) throw new Error("Retained typed artifact needs bounded exact UTF-8 text");
  const bytes = Buffer.from(text, "utf8");
  if (new TextDecoder("utf-8", { fatal: true }).decode(bytes) !== text) throw new Error("Retained typed artifact is not exact UTF-8");
  const sha256 = digest(bytes);
  return { path: `raw/${sha256}`, sha256, bytes: bytes.length };
}

function writeTypedText(dir: string, text: string): RetainedByteReference {
  const ref = typedTextReference(text);
  const bytes = Buffer.from(text, "utf8");
  const root = realpathSync.native(dir);
  const parent = join(root, "raw");
  mkdirSync(parent, { recursive: true });
  if (!lstatSync(parent).isDirectory() || realpathSync.native(parent) !== parent) throw new Error("Escaping retained typed artifact directory");
  if (!existsSync(join(root, ref.path))) {
    const fd = openSync(join(root, ref.path), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
    try { writeFileSync(fd, bytes); } finally { closeSync(fd); }
  }
  if (readTypedText(root, ref) !== text) throw new Error("Retained typed artifact changed during write");
  return ref;
}

type RetainedPass = { receipt: AuditEvidenceReceipt; raw: RawArtifactBytes[] };

/** The existing genuine-command/in-process guard remains the authority for every owning raw catalog. */
function assertBuiltBundleOwnership(original: ReadinessBuiltBundleDocumentV1 | undefined, readiness: ReadinessDeliveryV1, passes: readonly RetainedPass[]): string[] {
  const owners: string[] = [];
  const candidateOwners = new Map<string, string[]>();
  for (const { receipt, raw } of passes) for (const artifact of raw) {
    let value: unknown;
    try { value = JSON.parse(artifact.bytes.toString("utf8")); } catch { continue; }
    if (!value || typeof value !== "object" || !Object.hasOwn(value, "builtBundleEvidence")) continue;
    const catalog = commandReceiptsInArtifact(artifact.bytes);
    if (!original || !catalog || catalog.module !== "M1" || receipt.scope.module !== "M1") throw new Error("Built-bundle evidence needs its original source and actual M1 owning-run catalog");
    // A historical label cannot exempt this new typed ownership claim from the command guard.
    assertCommandReceiptBindings({ ...receipt, legacyReason: undefined }, raw);
    const reference = validateReadinessBuiltBundleCatalogV1(catalog.builtBundleEvidence, { module: catalog.module, original, readiness, reports: catalog.reports });
    const reportIndices = catalog.reports.flatMap((report, index) => (report.instance ?? ".") === receipt.scope.workspace && objectDigest(report) === objectDigest(receipt.result) ? [index] : []);
    if (reportIndices.length !== 1 || owners.includes(receipt.id)) throw new Error("Ambiguous built-bundle owning report or receipt");
    owners.push(receipt.id);
    for (const candidate of reference.candidates.filter((row) => row.reportIndex === reportIndices[0])) {
      const key = canonical([candidate.captureId, candidate.occurrence, candidate.candidateId]);
      const prior = candidateOwners.get(key) ?? [];
      prior.push(receipt.id); candidateOwners.set(key, prior);
    }
  }
  if (original) {
    if (!owners.length) throw new Error("Built-bundle sideband has no retained M1 owning-run reference");
    for (const candidate of original.delivery.populations.candidateOccurrences) {
      const key = canonical([candidate.captureId, candidate.occurrence, candidate.candidateId]);
      if (candidateOwners.get(key)?.length !== 1) throw new Error("Built-bundle candidate must belong to exactly one retained owning report");
    }
  }
  return owners;
}

function validateImports(value: unknown, binding: AuditReplayBinding, generatedAt: string, member: ReadinessBuiltBundleDocumentV1, carrierSha256: string): OriginalBundleProvenanceV1[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 1024) throw new Error("Malformed built-bundle import lineage");
  const identities = new Set<string>();
  for (const item of value) {
    const row = closed(item, ["schemaVersion", "kind", "manifestSha256", "callerPinned", "manifestGeneratedAt", "bindingSha256", "carrierSha256", "ownerReceipts", "executionAuthenticity"], ["companionSha256"]);
    if (row.schemaVersion !== 1 || row.kind !== "harvey-replay-built-bundle-import" || !sha(row.manifestSha256) || typeof row.callerPinned !== "boolean" || typeof row.manifestGeneratedAt !== "string" || !Number.isFinite(Date.parse(row.manifestGeneratedAt)) || Date.parse(row.manifestGeneratedAt) > Date.parse(generatedAt)
      || row.bindingSha256 !== objectDigest(binding) || row.carrierSha256 !== carrierSha256 || row.executionAuthenticity !== "not-established") throw new Error("Misbound built-bundle original lineage");
    if (member.source.availability === "available" ? row.companionSha256 !== member.source.expected.companionSha256 : Object.hasOwn(row, "companionSha256")) throw new Error("Built-bundle import lineage belongs to another companion");
    if (!Array.isArray(row.ownerReceipts) || !row.ownerReceipts.length) throw new Error("Built-bundle import lineage needs original owning receipts");
    const ids = new Set<string>();
    for (const owner of row.ownerReceipts) {
      const receipt = closed(owner, ["id", "generatedAt", "producer"]);
      const producer = closed(receipt.producer, ["name", "version"]);
      if (!sha(receipt.id) || ids.has(receipt.id) || typeof receipt.generatedAt !== "string" || !Number.isFinite(Date.parse(receipt.generatedAt)) || Date.parse(receipt.generatedAt) > Date.parse(row.manifestGeneratedAt)
        || [producer.name, producer.version].some((part) => typeof part !== "string" || !part.trim())) throw new Error("Malformed built-bundle original receipt lineage");
      ids.add(receipt.id);
    }
    const identity = canonical(row);
    if (identities.has(identity)) throw new Error("Duplicate built-bundle import lineage");
    identities.add(identity);
  }
  return (structuredClone(value) as OriginalBundleProvenanceV1[]).map((row) => ({
    ...row,
    manifestGeneratedAt: shownTimestamp(row.manifestGeneratedAt),
    ownerReceipts: row.ownerReceipts.map((owner) => ({ ...owner, generatedAt: shownTimestamp(owner.generatedAt) })),
  }));
}

/** Create a portable bundle only after execution has stopped; raw owning-run outputs stay intact. */
function parseRetainedReadiness(carrierJson: string, bindings?: ReadinessDeliveryBindingsV1): ReadinessDeliveryV1 {
  const value = JSON.parse(carrierJson) as { state?: unknown };
  if (value?.state === "available" && bindings === undefined) throw new Error("Retained readiness needs independent producer bindings");
  const delivery = validateReadinessDeliveryV1(value, bindings);
  if (delivery.state === "not-assessed" && delivery.reasonCode === "integrity-refused") throw new Error("Integrity-refused readiness cannot become reusable evidence");
  return delivery;
}

function prepareReadiness(input: AuditReplayReadinessInput): { ref: NonNullable<AuditReplayManifest["readiness"]>; delivery: ReadinessDeliveryV1 } {
  if (typeof input.carrierJson !== "string") throw new Error("Retained readiness needs exact UTF-8 carrier text");
  const delivery = parseRetainedReadiness(input.carrierJson, input.bindings);
  return { delivery, ref: { artifact: typedTextReference(input.carrierJson), ...(Object.hasOwn(input, "bindings") ? { bindings: structuredClone(input.bindings) } : {}) } };
}

function readReadiness(dir: string, input: AuditReplayManifest["readiness"]): { delivery: ReadinessDeliveryV1; retained?: AuditReplayReadinessInput } {
  if (input === undefined) return { delivery: createReadinessDisclosureV1("legacy-evidence-unavailable") };
  if (!input || typeof input !== "object" || Array.isArray(input) || !Object.hasOwn(input, "artifact") || Object.keys(input).some((key) => !["artifact", "bindings"].includes(key))) throw new Error("Malformed retained readiness member");
  const carrierJson = readTypedText(dir, input.artifact);
  return { delivery: parseRetainedReadiness(carrierJson, input.bindings), retained: { carrierJson, ...(Object.hasOwn(input, "bindings") ? { bindings: structuredClone(input.bindings) } : {}) } };
}

interface PreparedBuiltBundle { retained: RetainedBuiltBundleV1; texts: string[] }

/** Every refusal in built-bundle retention, with no filesystem write: the texts to persist come back for the caller to write afterwards. */
function prepareBuiltBundle(input: AuditReplayBuiltBundleInputV1, readiness: ReadinessDeliveryV1, passes: readonly RetainedPass[], binding: AuditReplayBinding, generatedAt: string): PreparedBuiltBundle {
  closed(input, ["original", "carrierJson"], ["imports"]);
  const original = validateReadinessBuiltBundleDocumentV1(input.original, readiness);
  if (typeof input.carrierJson !== "string") throw new Error("Built-bundle retention needs exact carrier text");
  assertReadinessBuiltBundlePreservedV1(original, { delivery: JSON.parse(input.carrierJson), source: original.source }, readiness);
  const ownerReceiptIds = assertBuiltBundleOwnership(original, readiness, passes);
  const carrier = typedTextReference(input.carrierJson);
  const texts = [input.carrierJson];
  const source: RetainedBuiltBundleV1["source"] = original.source.availability === "available"
    ? { availability: "available", companion: typedTextReference(original.source.companionJson), expected: structuredClone(original.source.expected) }
    : { availability: "not-assessed", reasonCode: original.source.reasonCode };
  if (original.source.availability === "available") texts.push(original.source.companionJson);
  const retained: RetainedBuiltBundleV1 = { schemaVersion: 1, kind: "harvey-replay-built-bundle", carrier, source,
    ownership: { module: "M1", surface: "built-client-assets", wholeModule: false, ownerReceiptIds },
    ...(Object.hasOwn(input, "imports") ? { imports: validateImports(input.imports, binding, generatedAt, original, carrier.sha256) } : {}) };
  return { retained, texts };
}

function readBuiltBundle(dir: string, input: RetainedBuiltBundleV1 | undefined, readiness: ReadinessDeliveryV1, passes: readonly RetainedPass[], binding: AuditReplayBinding, generatedAt: string) {
  if (input === undefined) {
    assertBuiltBundleOwnership(undefined, readiness, passes);
    return { original: assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "companion-absent" }) };
  }
  closed(input, ["schemaVersion", "kind", "carrier", "source", "ownership"], ["imports"]);
  if (input.schemaVersion !== 1 || input.kind !== "harvey-replay-built-bundle") throw new Error("Unsupported retained built-bundle member");
  const row = closed(input.source, ["availability"], ["companion", "expected", "reasonCode"]);
  let source: ReadinessBuiltBundleRetainedSourceV1;
  const common = { schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source" } as const;
  if (row.availability === "available") {
    closed(row, ["availability", "companion", "expected"]);
    source = parseReadinessBuiltBundleRetainedSourceV1({ ...common, availability: "available", companionJson: readTypedText(dir, row.companion), expected: row.expected });
  } else {
    closed(row, ["availability", "reasonCode"]);
    source = parseReadinessBuiltBundleRetainedSourceV1({ ...common, availability: row.availability, reasonCode: row.reasonCode });
  }
  const carrierJson = readTypedText(dir, input.carrier);
  const original = validateReadinessBuiltBundleDocumentV1({ delivery: JSON.parse(carrierJson), source }, readiness);
  const ownership = closed(input.ownership, ["module", "surface", "wholeModule", "ownerReceiptIds"]);
  const ownerReceiptIds = assertBuiltBundleOwnership(original, readiness, passes);
  if (ownership.module !== "M1" || ownership.surface !== "built-client-assets" || ownership.wholeModule !== false || !isDeepStrictEqual(ownership.ownerReceiptIds, ownerReceiptIds)) throw new Error("Retained built-bundle ownership differs from its original M1 reports");
  const retained: AuditReplayBuiltBundleInputV1 = { original, carrierJson, ...(Object.hasOwn(input, "imports") ? { imports: validateImports(input.imports, binding, generatedAt, original, input.carrier.sha256) } : {}) };
  return { original, retained, ownership: { module: "M1" as const, surface: "built-client-assets" as const, wholeModule: false as const, ownerReceiptIds } };
}

/** The run's effectiveness section as the text a bundle retains. */
export const effectivenessCarrier = (section: EffectivenessSectionV1): string => `${JSON.stringify(section, null, 2)}\n`;
export const effectivenessCarrierSha256 = (carrierJson: string): string => digest(carrierJson);

function parseRetainedEffectiveness(carrierJson: string): EffectivenessSectionV1 {
  const section = JSON.parse(carrierJson) as unknown;
  const problems = validateEffectivenessSectionV1(section);
  if (problems.length) throw new Error(`Retained effectiveness section is invalid: ${problems.join("; ")}`);
  return section as EffectivenessSectionV1;
}

/** The member and the binding's declaration stand or fall together; only a bundle with neither predates the section. */
function assertEffectivenessDeclared(declared: string | undefined, member: string | undefined): void {
  if (declared === member) return;
  if (member === undefined) throw new Error("The retained effectiveness section was dropped: the bundle's binding declares one and no member holds it");
  if (declared === undefined) throw new Error("The retained effectiveness section is not the run's: the bundle's binding declares none");
  throw new Error("The retained effectiveness section was edited: it differs from the digest the bundle's binding declares");
}

export function writeAuditReplayBundle(dir: string, input: {
  binding: AuditReplayBinding;
  scopes: AuditEvidenceScope[];
  passes: AuditEvidenceInput[];
  meta?: ReportMeta;
  sbomPath?: string;
  readiness?: AuditReplayReadinessInput;
  /** The text `effectivenessCarrier` wrote; `binding.effectivenessSha256` declares its digest. */
  effectiveness?: string;
  /** Absent keeps the known v1 transport. Fresh callers supply an explicit available/NA member. */
  builtBundle?: AuditReplayBuiltBundleInputV1;
  now?: number;
}): string {
  const now = input.now ?? Date.now();
  const output = resolve(dir);
  if (output === input.binding.target.path || output.startsWith(`${input.binding.target.path}/`)) throw new Error("Retained evidence must be outside the bound target tree");
  if (existsSync(join(output, "audit-replay.json"))) throw new Error("Replay bundle already exists; use a new directory to preserve accepted evidence");
  input.scopes.forEach(assertScope);
  if (new Set(input.scopes.map(scopeKey)).size !== input.scopes.length) throw new Error("Replay plan repeats a scope identity");
  for (const scope of input.scopes) {
    const candidates = input.passes.filter((pass) => scopeKey(pass.scope) === scopeKey(scope));
    if (candidates.length) selectScope(candidates);
  }
  // Every refusal happens in this pure phase, so a refused bundle leaves no output path behind (#1438).
  // The write phase below only persists what was already validated.
  const rawWrites = new Map<string, Buffer>();
  const retainedPasses: RetainedPass[] = [];
  const receiptWrites: { path: string; bytes: string }[] = [];
  const receipts = input.passes.map((pass): FileReceipt => {
    assertScope(pass.scope);
    assertFresh(pass.generatedAt, now);
    assertResult(pass.result);
    if (pass.result.instance && pass.result.instance !== pass.scope.workspace) throw new Error("Pass workspace does not match its owning-run instance");
    if (!input.scopes.some((scope) => scopeKey(scope) === scopeKey(pass.scope) && scope.wholeModule === pass.scope.wholeModule)) throw new Error("Pass scope is not in the bound evidence plan");
    if (!pass.producer.name?.trim() || !pass.producer.version?.trim() || !pass.rawArtifacts.length) throw new Error("Pass needs a producer version and raw owning-run artifacts");
    const rawInputs = pass.rawArtifacts.map((artifact) => {
      const path = typeof artifact === "string" ? artifact : artifact.path;
      const { ref, bytes } = stageRaw(path, rawWrites);
      if (typeof artifact !== "string") {
        if (ref.sha256 !== artifact.sha256) throw new Error("Tampered retained raw artifact");
        if (artifact.sourcePath !== undefined) {
          if (!isAbsolute(artifact.sourcePath)) throw new Error("Retained raw artifact needs an absolute original identity");
          ref.sourcePath = artifact.sourcePath;
        } else delete ref.sourcePath;
      }
      return { ref, bytes };
    });
    assertCommandReceiptBindings(pass, rawInputs);
    const rawArtifacts = rawInputs.map(({ ref }) => ref);
    const body = { ...pass, rawArtifacts, bindingSha256: objectDigest(input.binding) };
    const id = objectDigest(body);
    const receipt: AuditEvidenceReceipt = { ...body, id };
    retainedPasses.push({ receipt, raw: rawInputs });
    const bytes = `${JSON.stringify(receipt, null, 2)}\n`;
    const path = `${pass.scope.module}-${id}.receipt.json`;
    receiptWrites.push({ path, bytes });
    return { path, sha256: digest(bytes) };
  });
  const prepared = Object.hasOwn(input, "readiness") ? prepareReadiness(input.readiness!) : undefined;
  const readinessRef = prepared?.ref;
  const readiness = prepared?.delivery ?? createReadinessDisclosureV1("legacy-evidence-unavailable");
  const generatedAt = new Date(now).toISOString();
  const preparedBuiltBundle = Object.hasOwn(input, "builtBundle") ? prepareBuiltBundle(input.builtBundle!, readiness, retainedPasses, input.binding, generatedAt) : undefined;
  const builtBundle = preparedBuiltBundle?.retained;
  if (builtBundle === undefined) assertBuiltBundleOwnership(undefined, readiness, retainedPasses);
  const sbom = input.sbomPath ? stageRaw(input.sbomPath, rawWrites).ref : undefined;
  if (input.effectiveness !== undefined) parseRetainedEffectiveness(input.effectiveness);
  const effectiveness = input.effectiveness === undefined ? undefined : typedTextReference(input.effectiveness);
  assertEffectivenessDeclared(input.binding.effectivenessSha256, effectiveness?.sha256);
  const manifest = sealManifest({
    schemaVersion: builtBundle === undefined ? 1 : 2, binding: input.binding, generatedAt, scopes: input.scopes, receipts,
    ...(input.meta ? { meta: input.meta } : {}),
    ...(sbom ? { sbom } : {}),
    ...(readinessRef === undefined ? {} : { readiness: readinessRef }),
    ...(builtBundle === undefined ? {} : { builtBundle }),
    ...(effectiveness === undefined ? {} : { effectiveness }),
  });
  const manifestBytes = `${JSON.stringify(manifest, null, 2)}\n`;
  if (builtBundle?.imports?.some((lineage) => lineage.manifestSha256 === digest(manifestBytes))) throw new Error("Built-bundle import lineage cannot reference its new manifest");

  mkdirSync(join(output, "raw"), { recursive: true });
  for (const [path, bytes] of rawWrites) writeFileSync(join(output, path), bytes);
  for (const { path, bytes } of receiptWrites) writeFileSync(join(output, path), bytes);
  if (readinessRef !== undefined) writeTypedText(output, input.readiness!.carrierJson);
  for (const text of preparedBuiltBundle?.texts ?? []) writeTypedText(output, text);
  if (input.effectiveness !== undefined) writeTypedText(output, input.effectiveness);
  const path = join(output, "audit-replay.json");
  writeFileSync(path, manifestBytes);
  return path;
}

function readRaw(dir: string, ref: FileReceipt): Buffer {
  if (!ref || typeof ref.path !== "string" || !/^[a-f0-9]{64}$/.test(ref.sha256)) throw new Error("Malformed raw artifact reference");
  const path = resolve(dir, ref.path);
  if (!path.startsWith(`${realpathSync.native(dir)}/`) || isAbsolute(ref.path) || !existsSync(path) || !realpathSync.native(path).startsWith(`${realpathSync.native(dir)}/`)) throw new Error(`Missing or escaping retained artifact: ${ref.path}`);
  const bytes = readFileSync(path);
  if (digest(bytes) !== ref.sha256) throw new Error(`Tampered retained artifact: ${ref.path}`);
  return bytes;
}

interface AuditReplayReadOptions { now?: number; effectiveConfig?: Record<string, unknown>; expectedManifestSha256?: string }

// GitLab#3545: Date.parse accepts text beside a date, so every time a bundle stored is replaced by the parsed one once it
// has passed its integrity check. Freshness, the replayed rows and the delivered receipts then all read that one value.
function shownReceiptTimes(stored: AuditEvidenceReceipt): AuditEvidenceReceipt {
  return {
    ...stored,
    generatedAt: shownTimestamp(stored.generatedAt),
    ...(stored.supersedes ? { supersedes: stored.supersedes.map((ref) => ({ ...ref, generatedAt: shownTimestamp(ref.generatedAt) })) } : {}),
  };
}

/** Validate the original transport before selecting current or historical receipts. No re-signing or execution. */
export function readAuditReplayBundle(dir: string, target: string, options: AuditReplayReadOptions = {}) {
  dir = realpathSync.native(dir);
  const manifestBytes = readFileSync(join(dir, "audit-replay.json"));
  if (options.expectedManifestSha256 !== undefined && (!/^[a-f0-9]{64}$/.test(options.expectedManifestSha256) || digest(manifestBytes) !== options.expectedManifestSha256)) throw new Error("Replay manifest differs from independently retained byte pin");
  const manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes)) as AuditReplayManifest;
  closed(manifest, ["schemaVersion", "binding", "generatedAt", "scopes", "receipts", "sha256", ...(manifest?.schemaVersion === 2 ? ["builtBundle"] : [])], ["sbom", "readiness", "meta", "effectiveness"]);
  const { sha256, ...body } = manifest;
  if (![1, 2].includes(manifest.schemaVersion) || objectDigest(body) !== sha256 || !Array.isArray(manifest.scopes) || !Array.isArray(manifest.receipts)) throw new Error("Tampered or unsupported replay manifest");
  if (Object.hasOwn(manifest, "meta") && (!manifest.meta || typeof manifest.meta !== "object" || Array.isArray(manifest.meta))) throw new Error("Malformed retained engagement metadata");
  const now = options.now ?? Date.now();
  assertFresh(manifest.generatedAt, now);
  const actual = createAuditReplayBinding(target, options.effectiveConfig ?? manifest.binding.effectiveConfig);
  if (objectDigest(actual.target) !== objectDigest(manifest.binding.target)) throw new Error("Replay target revision/tree mismatch; retain a new run for this exact source snapshot");
  if (actual.engine.sha256 !== manifest.binding.engine.sha256) throw new Error("Replay engine/producer version mismatch; use the producing engine or explicitly rebind verified raw evidence");
  if (actual.configSha256 !== manifest.binding.configSha256 || objectDigest(manifest.binding.effectiveConfig) !== manifest.binding.configSha256) throw new Error("Replay effective configuration mismatch");
  const { delivery: readiness, retained: retainedReadiness } = readReadiness(dir, manifest.readiness);
  assertEffectivenessDeclared(manifest.binding.effectivenessSha256, manifest.effectiveness?.sha256);
  const effectivenessJsonText = manifest.effectiveness === undefined ? undefined : readTypedText(dir, manifest.effectiveness);
  const effectiveness = effectivenessJsonText === undefined ? undefined : parseRetainedEffectiveness(effectivenessJsonText);
  manifest.scopes.forEach(assertScope);
  if (new Set(manifest.scopes.map(scopeKey)).size !== manifest.scopes.length) throw new Error("Replay plan repeats a scope identity");
  const retainedPasses: RetainedPass[] = [];
  const receipts = manifest.receipts.map((ref) => {
    const stored = JSON.parse(readRaw(dir, ref).toString("utf8")) as AuditEvidenceReceipt;
    const { id, ...payload } = stored;
    if (objectDigest(payload) !== id || stored.bindingSha256 !== objectDigest(manifest.binding)) throw new Error("Misbound or tampered pass receipt");
    const receipt = shownReceiptTimes(stored);
    assertFresh(receipt.generatedAt, now);
    assertScope(receipt.scope);
    assertResult(receipt.result);
    if (receipt.result.instance && receipt.result.instance !== receipt.scope.workspace) throw new Error("Pass workspace does not match its owning-run instance");
    if (!receipt.producer.name?.trim() || !receipt.producer.version?.trim() || !receipt.rawArtifacts.length) throw new Error("Pass lacks producer identity or raw evidence");
    if (!manifest.scopes.some((scope) => scopeKey(scope) === scopeKey(receipt.scope) && scope.wholeModule === receipt.scope.wholeModule)) throw new Error("Unexpected pass scope");
    const raw = receipt.rawArtifacts.map((artifact) => ({ ref: artifact, bytes: readRaw(dir, artifact) }));
    assertCommandReceiptBindings(receipt, raw);
    retainedPasses.push({ receipt, raw });
    return receipt;
  });
  if (new Set(receipts.map((receipt) => receipt.id)).size !== receipts.length) throw new Error("Replay repeats an owning-run receipt");
  const { original: builtBundle, retained: retainedBuiltBundle, ownership: builtBundleOwnership } = readBuiltBundle(dir, manifest.builtBundle, readiness, retainedPasses, manifest.binding, manifest.generatedAt);
  const manifestSha256 = digest(manifestBytes);
  if (retainedBuiltBundle?.imports?.some((lineage) => lineage.manifestSha256 === manifestSha256)) throw new Error("Built-bundle import lineage cannot reference its own manifest");
  const sbom = Object.hasOwn(manifest, "sbom") ? JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(readRaw(dir, manifest.sbom!))) as unknown : undefined;
  return { dir, manifest: { ...manifest, generatedAt: shownTimestamp(manifest.generatedAt) }, receipts, effectiveness, effectivenessCarrierJson: effectivenessJsonText, selection: selectReceipts(manifest, receipts), readiness, retainedReadiness, builtBundle, retainedBuiltBundle, builtBundleOwnership,
    retentionIntegrity: { manifestSha256, callerPinned: options.expectedManifestSha256 !== undefined, executionAuthenticity: "not-established" as const }, sbom };
}

type SupersessionCandidate = Pick<AuditEvidenceInput, "scope" | "producer" | "generatedAt" | "supersedes">;

function supersessionTargets<T extends SupersessionCandidate>(correction: T, pool: readonly T[]): T[] {
  return (correction.supersedes ?? []).map((ref) => {
    const matches = pool.filter((receipt) => receipt !== correction && scopeKey(receipt.scope) === scopeKey(correction.scope)
      && receipt.producer.name === ref.producer && shownTimestamp(receipt.generatedAt) === shownTimestamp(ref.generatedAt));
    if (matches.length !== 1) throw new Error("Supersession must name exactly one receipt for the same module/workspace/tier/surface");
    return matches[0]!;
  });
}

/** One scope's selection. Writers run it too, so a plan replay would reject is refused before any byte is written. */
function selectScope<T extends SupersessionCandidate>(candidates: readonly T[]): { ordered: T[]; superseded: Set<T>; selected: T } {
  const ordered = [...candidates].sort((a, b) => Date.parse(b.generatedAt) - Date.parse(a.generatedAt));
  const superseded = new Set(ordered.flatMap((candidate) => supersessionTargets(candidate, ordered)));
  const eligible = ordered.filter((receipt) => !superseded.has(receipt));
  if (!eligible.length) throw new Error("Cyclic evidence supersession");
  if (eligible.length > 1 && Date.parse(eligible[0]!.generatedAt) === Date.parse(eligible[1]!.generatedAt)) throw new Error(`Ambiguous simultaneous receipts for ${scopeKey(shownScope(ordered[0]!.scope))}`);
  return { ordered, superseded, selected: eligible[0]! };
}

/**
 * Every receipt a selected correction retires, transitively. Selecting a correction without
 * this history writes a bundle whose supersession names nothing, so replay rejects it (#1374).
 */
export function supersededHistory<T extends SupersessionCandidate>(selected: T, pool: readonly T[]): T[] {
  const history: T[] = [];
  const queue = [selected];
  while (queue.length) {
    for (const target of supersessionTargets(queue.shift()!, pool)) {
      if (target !== selected && !history.includes(target)) { history.push(target); queue.push(target); }
    }
  }
  return history;
}

function selectReceipts(manifest: AuditReplayManifest, receipts: readonly AuditEvidenceReceipt[]) {
  const current: AuditEvidenceReceipt[] = [];
  const history: AuditEvidenceReconciliation["history"] = [];
  const missing: AuditEvidenceScope[] = [];
  for (const scope of manifest.scopes) {
    const candidates = receipts.filter((receipt) => scopeKey(receipt.scope) === scopeKey(scope));
    if (!candidates.length) { missing.push(scope); continue; }
    const { ordered, superseded, selected } = selectScope(candidates);
    current.push(selected);
    history.push(...ordered.filter((receipt) => receipt.id !== selected.id).map((receipt) => ({ receipt, supersededBy: selected.id, reason: superseded.has(receipt) ? "Explicit correction for exactly the same module/workspace/tier/surface" : "Newer evidence for exactly the same module/workspace/tier/surface" })));
  }
  for (const module of AUDIT_MODULES) {
    if (!manifest.scopes.some((scope) => scope.module === module)) missing.push({ module, workspace: ".", tier: "unrecorded", surface: "module", wholeModule: false });
  }
  return { current, history, missing };
}

/** Replay has no execution capability in its API: its only inputs are a target and retained bytes. */
export async function replayAuditBundle(dir: string, target: string, options: AuditReplayReadOptions = {}) {
  const original = readAuditReplayBundle(dir, target, options);
  const { manifest, readiness, builtBundle, selection: { current, history, missing } } = original;
  const testQualityByScope: AuditEvidenceReconciliation["testQualityByScope"] = [];
  const findingSources: AuditEvidenceReceipt[] = [];
  const printedScope = scopePrinter([...manifest.scopes, ...missing]);
  const label = (scope: AuditEvidenceScope): string => `${printedScope(scope).tier}/${printedScope(scope).surface}`;
  const runners: ModuleRunner[] = AUDIT_MODULES.map((module) => ({
    module, producers: [], typed: true,
    run: (): ProbeResult[] => {
      const scopes = [...manifest.scopes.filter((scope) => scope.module === module), ...missing.filter((scope) => scope.module === module && scope.tier === "unrecorded")];
      const workspaces = [...new Set(scopes.map((scope) => scope.workspace))];
      return workspaces.map((workspace): ProbeResult => {
        const selected = current.filter((receipt) => receipt.scope.module === module && receipt.scope.workspace === workspace);
        const absent = missing.filter((scope) => scope.module === module && scope.workspace === workspace);
        const findings = selected.flatMap((receipt) => {
          const outcome = "kind" in receipt.result ? toOutcome(receipt.result) : receipt.result;
          if (outcome.status !== "requires-live-run" && outcome.testQuality) testQualityByScope.push({ scope: receipt.scope, receipt: receipt.id, testQuality: outcome.testQuality });
          findingSources.push(...(outcome.findings ?? []).map(() => receipt));
          return outcome.findings ?? [];
        });
        const outcomes = selected.map((receipt) => ({ receipt, outcome: "kind" in receipt.result ? toOutcome(receipt.result) : receipt.result }));
        const shownWorkspace = printedScope(scopes.find((scope) => scope.workspace === workspace)!).workspace;
        const instance = workspace !== "." ? { instance: shownWorkspace } : {};
        // An unchanged retained module assessment is already the authoritative typed result.
        // Preserve its examined units and reason byte-for-byte, including synthesized disclosures.
        if (selected.length === 1 && !absent.length && selected[0]!.scope.wholeModule && !selected[0]!.legacyReason && "kind" in selected[0]!.result) {
          return { ...selected[0]!.result, ...instance } as ProbeResult;
        }
        const reasons = [
          ...outcomes.flatMap(({ receipt, outcome }) => [
            ...(outcome.status !== "ran" ? [`${label(receipt.scope)}: ${outcome.reason}`] : []),
            ...(receipt.legacyReason ? [`Legacy evidence is not current execution proof: ${receipt.legacyReason}`] : []),
          ]),
          ...absent.map((scope) => `${label(scope)}: no retained evidence [MEASURED from bundle inventory; falsifier: record the missing ${scope.module} pass for workspace ${shownWorkspace}]`),
        ];
        if (!scopes.some((scope) => scope.workspace === workspace && scope.wholeModule)) reasons.push("Only the explicitly listed surfaces were assessed; full module coverage is unverified [ASSUMED; falsifier: record a complete module scope assessment]");
        const journeyCoverage = outcomes.flatMap(({ outcome }) => (outcome.journeyCoverage ? [outcome.journeyCoverage] : [])).at(-1);
        if (!outcomes.some(({ outcome }) => outcome.status !== "requires-live-run")) return { kind: "not-assessed", reason: reasons.join("; "), provenance: "MEASURED", falsifier: `record missing ${module} evidence for ${shownWorkspace}`, findings, ...instance, ...(journeyCoverage ? { journeyCoverage } : {}) };
        const detail = outcomes.map(({ receipt, outcome }) => `${label(receipt.scope)} — ${outcome.status === "requires-live-run" ? "not assessed" : outcome.detail} [receipt ${receipt.id}; producer ${receipt.producer.name}@${receipt.producer.version}; ${receipt.generatedAt}]`).join("; ");
        const measured = outcomes.filter(({ outcome }) => outcome.status !== "requires-live-run");
        const hotspots = measured.flatMap(({ outcome }) => outcome.status !== "requires-live-run" ? outcome.hotspots ?? [] : []);
        const maps = measured.flatMap(({ outcome }) => outcome.status !== "requires-live-run" && outcome.dataMap ? [outcome.dataMap] : []);
        const notes = measured.flatMap(({ outcome }) => (outcome.status !== "requires-live-run" ? outcome.notes ?? [] : []));
        const quality = testQualityByScope.filter((row) => row.scope.module === module && row.scope.workspace === workspace).at(-1)?.testQuality;
        return { kind: "examined", unitsExamined: selected.length, scope: "bound owning-run receipts (original examined units are stated per surface)", detail, findings, ...instance, ...(reasons.length ? { reason: reasons.join("; ") } : {}), ...(notes.length ? { notes } : {}), ...(hotspots.length ? { hotspots } : {}), ...(maps.length ? { dataMap: Object.assign({}, ...maps) } : {}), ...(quality ? { testQuality: quality } : {}), ...(journeyCoverage ? { journeyCoverage } : {}) };
      });
    },
  }));
  const env: EngagementEnv = { connected: false, dynamic: false, llm: false };
  const result: AuditRunResult = await runAudit(runners, { targetDir: target, retainedEvidence: true, recordedClientPaths: (manifest.binding.effectiveConfig as { clientPaths?: { target: string[]; checkout: string[] } }).clientPaths, env, exists: existsSync, exec: async () => { throw new Error("Replay cannot execute commands"); } });
  if (original.builtBundleOwnership && original.builtBundleOwnership.ownerReceiptIds.some((id) => !current.some((receipt) => receipt.id === id))) throw new Error("Current replay does not select every retained built-bundle owner; select compatible original receipts in a recipe");
  reconcileReadinessBuiltBundleFindingsV1(builtBundle, result.findings, readiness);
  // runAudit preserves production order while namespacing and disambiguating IDs. Associate
  // receipts with that final sequence, so colliding bodies retain their own raw evidence.
  if (result.findings.length !== findingSources.length) throw new Error("Replay finding ownership diverged from the produced union");
  const findingOwners = new Map<string, AuditEvidenceReconciliation["findingOwners"][number]>();
  result.findings.forEach((finding, index) => {
    const receipt = findingSources[index]!;
    const owner = findingOwners.get(finding.id) ?? { id: finding.id, receipts: [], rawArtifacts: [] };
    if (!owner.receipts.includes(receipt.id)) owner.receipts.push(receipt.id);
    for (const raw of receipt.rawArtifacts) if (!owner.rawArtifacts.some((prior) => prior.path === raw.path && prior.sha256 === raw.sha256)) owner.rawArtifacts.push(raw);
    findingOwners.set(finding.id, owner);
  });
  const evidence: AuditEvidenceReconciliation = { binding: manifest.binding, current, history, missing, findingOwners: [...findingOwners.values()], testQualityByScope };
  const printedReceipt = (receipt: AuditEvidenceReceipt): AuditEvidenceReceipt => {
    const scope = printedScope(receipt.scope);
    return { ...receipt, scope, ...(receipt.result.instance ? { result: { ...receipt.result, instance: scope.workspace } } : {}) };
  };
  // The reconciliation as a document carries it; `evidence` stays raw for the context check and its digests.
  const printed: AuditEvidenceReconciliation = { ...evidence, current: current.map(printedReceipt), history: history.map((row) => ({ ...row, receipt: printedReceipt(row.receipt) })),
    missing: missing.map(printedScope), testQualityByScope: testQualityByScope.map((row) => ({ ...row, scope: printedScope(row.scope) })) };
  return { result, evidence, printed, readiness, builtBundle,
    builtBundleRetention: original.builtBundleOwnership ? { ownership: original.builtBundleOwnership, imports: original.retainedBuiltBundle?.imports ?? [] } : undefined,
    retentionIntegrity: original.retentionIntegrity, meta: manifest.meta, sbom: original.sbom, effectiveness: original.effectiveness };
}
