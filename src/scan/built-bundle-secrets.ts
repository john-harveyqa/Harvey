import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { accessSync, constants, lstatSync, mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding } from "../findings.js";
import type { MechanicalScanContext } from "./mechanical-context.js";

export type BuiltBundleNotAssessedCode =
  | "empty-input" | "unsupported-format" | "invalid-utf8" | "file-size-limit"
  | "policy-excluded-source-map" | "scanner-unavailable" | "scanner-version-mismatch"
  | "scanner-integrity-failed" | "scanner-timeout" | "scanner-failed"
  | "scanner-signal" | "scanner-output-limit" | "scanner-report-invalid"
  | "scanner-input-incomplete" | "scanner-cleanup-failed" | "incomplete-population";

export interface BuiltBundleWorkspaceReference {
  readonly workspaceId: string;
  readonly targetRelativeOutputRoot: string;
}

export interface BuiltBundleManifestEntry {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly assessment: "supported" | "not-assessed";
  readonly reasonCode: BuiltBundleNotAssessedCode | null;
  readonly workspaceReferences: readonly BuiltBundleWorkspaceReference[];
}

export interface BuiltBundleScanBinding {
  readonly captureId: string;
  readonly originalPlanSha256: string;
  readonly selectionSha256: string;
  readonly buildStageId: string;
  readonly stageConfigurationSha256: string;
  readonly source: {
    readonly contentSha256: string;
    readonly gitHead: string | null;
    /** The shared context's census digest is not the readiness source-tree digest. */
    readonly mechanicalContextSha256: string;
  };
  readonly workspaceReferences: readonly BuiltBundleWorkspaceReference[];
  readonly manifestSha256: string;
}

interface BuiltBundleScanExpectation {
  readonly binding: BuiltBundleScanBinding;
  readonly manifest: readonly BuiltBundleManifestEntry[];
}

export interface BuiltBundleScanInput extends BuiltBundleScanExpectation {
  readonly context: MechanicalScanContext;
  readonly files: readonly { readonly path: string; readonly bytes: Uint8Array }[];
  /** Trusted producer registers private values before any public artifact is finalized. */
  readonly registerDiscoveredValues: (values: readonly string[]) => void;
}

export interface BuiltBundleScanAttempt {
  readonly path: string;
  readonly inputSha256: string;
  readonly inputBytes: number;
  readonly submittedBytes: number;
  readonly examinedBytes: number;
  readonly status: "succeeded" | "failed" | "not-attempted";
  readonly reasonCode: BuiltBundleNotAssessedCode | null;
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly durationMs: number;
  readonly stdoutBytes: number;
  readonly stderrBytes: number;
  readonly reportBytes: number;
  readonly reportSha256: string | null;
  readonly reportComplete: boolean;
  readonly candidateCount: number;
  readonly correlationMarkerCount: number;
}

export interface BuiltBundleSecretCandidate {
  readonly id: string;
  readonly path: string;
  readonly line: number;
  readonly ruleId: string;
}

export interface BuiltBundleScanResult {
  readonly schemaVersion: 1;
  readonly kind: "harvey-built-bundle-secret-scan";
  readonly binding: BuiltBundleScanBinding;
  readonly scanner: {
    readonly name: "gitleaks";
    readonly requiredVersion: "8.30.1";
    readonly binaryVersion: "8.30.1" | null;
    readonly binarySha256: string | null;
    readonly rulesSha256: string | null;
    readonly optionsSha256: string;
    readonly execution: "per-file-stdin";
    readonly cwd: "private-empty-directory";
    readonly environment: "scrubbed";
    readonly cleanup: "removed" | "not-created" | "failed";
  };
  readonly counts: {
    readonly selected: number;
    readonly supported: number;
    readonly unsupported: number;
    readonly attempted: number;
    readonly succeeded: number;
    readonly failed: number;
    readonly notAttempted: number;
  };
  readonly attempts: readonly BuiltBundleScanAttempt[];
  readonly candidates: readonly BuiltBundleSecretCandidate[];
  readonly findings: readonly Finding[];
  readonly assessment: {
    readonly kind: "examined" | "not-assessed";
    readonly unitsExamined: number;
    readonly scope: "built-client-assets";
    readonly reasonCode: BuiltBundleNotAssessedCode | null;
    readonly reason: string;
    readonly provenance: string;
    readonly falsifier: string;
  };
  readonly proof: {
    readonly executionAuthority: "none";
    readonly executionAuthenticity: "not-established";
    readonly passedBuildAuthority: "none";
    readonly providerVerification: "not-performed";
    readonly cache: "disabled";
  };
}

export type BuiltBundleScanner = (input: BuiltBundleScanInput) => Promise<BuiltBundleScanResult>;

export const BUILT_BUNDLE_SCAN_LIMITS = Object.freeze({
  files: 4096,
  fileBytes: 8 * 1024 * 1024,
  totalBytes: 64 * 1024 * 1024,
  fileTimeoutMs: 15_000,
  totalTimeoutMs: 120_000,
  stdoutBytes: 8 * 1024 * 1024,
  stderrBytes: 1024 * 1024,
});

const MANIFEST_CODES = new Set<BuiltBundleNotAssessedCode>([
  "empty-input", "unsupported-format", "invalid-utf8", "file-size-limit", "policy-excluded-source-map",
]);
const SHA256 = /^[a-f0-9]{64}$/;
const TEXT_ASSET = /\.(?:[cm]?js|map|json|html?|css|txt|svg|xml|webmanifest)$/i;

function rejectContract(): never {
  throw new Error("Built-bundle scan contract rejected.");
}

function byteOrder(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function safeIdentity(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 4096
    && !/\p{Cc}/u.test(value)
    && Buffer.from(value, "utf8").toString("utf8") === value;
}

function safeRelativePath(value: unknown): value is string {
  return safeIdentity(value) && !value.includes("\\") && !value.startsWith("/")
    && !/^[a-z]:/i.test(value) && !value.split("/").some((part) => part === "" || part === "." || part === "..");
}

function canonicalReferences(references: readonly BuiltBundleWorkspaceReference[], allowEmpty = false): BuiltBundleWorkspaceReference[] {
  if (!Array.isArray(references) || (!allowEmpty && references.length === 0)) rejectContract();
  const unique = new Set<string>();
  return references.map((reference) => {
    if (!reference || Object.keys(reference).sort().join(",") !== "targetRelativeOutputRoot,workspaceId"
      || !safeIdentity(reference.workspaceId) || !reference.workspaceId.startsWith("workspace:")
      || !safeRelativePath(reference.targetRelativeOutputRoot)) rejectContract();
    const key = JSON.stringify([reference.workspaceId, reference.targetRelativeOutputRoot]);
    if (unique.has(key)) rejectContract();
    unique.add(key);
    return { workspaceId: reference.workspaceId, targetRelativeOutputRoot: reference.targetRelativeOutputRoot };
  }).sort((a, b) => byteOrder(a.workspaceId, b.workspaceId) || byteOrder(a.targetRelativeOutputRoot, b.targetRelativeOutputRoot));
}

/** Only exact UTF-8 client text is supported. Archives, binary data and empty files stay explicit. */
export function classifyBuiltBundleAsset(path: string, bytes: Uint8Array): Pick<BuiltBundleManifestEntry, "assessment" | "reasonCode"> {
  if (!safeRelativePath(path) || !(bytes instanceof Uint8Array)) rejectContract();
  let reasonCode: BuiltBundleNotAssessedCode | null = null;
  if (bytes.byteLength === 0) reasonCode = "empty-input";
  else if (bytes.byteLength > BUILT_BUNDLE_SCAN_LIMITS.fileBytes) reasonCode = "file-size-limit";
  else if (!TEXT_ASSET.test(path)) reasonCode = "unsupported-format";
  else {
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      if (text.includes("\0")) reasonCode = "unsupported-format";
    } catch {
      reasonCode = "invalid-utf8";
    }
  }
  return { assessment: reasonCode === null ? "supported" : "not-assessed", reasonCode };
}

/** UTF-8 JSON; fixed fields; forward-slash paths; UTF-8 byte order for paths and edges. */
export function canonicalBuiltBundleManifest(manifest: readonly BuiltBundleManifestEntry[]): string {
  if (!Array.isArray(manifest) || manifest.length > BUILT_BUNDLE_SCAN_LIMITS.files) rejectContract();
  const unique = new Set<string>();
  const rows = manifest.map((row) => {
    if (!row || Object.keys(row).sort().join(",") !== "assessment,bytes,path,reasonCode,sha256,workspaceReferences"
      || !safeRelativePath(row.path) || unique.has(row.path)
      || !Number.isSafeInteger(row.bytes) || row.bytes < 0 || !SHA256.test(row.sha256)
      || (row.assessment !== "supported" && row.assessment !== "not-assessed")
      || (row.assessment === "supported" ? row.reasonCode !== null || row.bytes === 0 || row.bytes > BUILT_BUNDLE_SCAN_LIMITS.fileBytes
        : row.reasonCode === null || !MANIFEST_CODES.has(row.reasonCode))) rejectContract();
    unique.add(row.path);
    const references = canonicalReferences(row.workspaceReferences);
    if (references.some((reference) => !row.path.startsWith(`${reference.targetRelativeOutputRoot}/`))) rejectContract();
    return { path: row.path, bytes: row.bytes, sha256: row.sha256, assessment: row.assessment,
      reasonCode: row.reasonCode, workspaceReferences: references };
  }).sort((a, b) => byteOrder(a.path, b.path));
  const totalBytes = rows.reduce((sum, row) => sum + row.bytes, 0);
  if (!Number.isSafeInteger(totalBytes) || totalBytes > BUILT_BUNDLE_SCAN_LIMITS.totalBytes) rejectContract();
  return JSON.stringify(rows);
}

export function builtBundleManifestSha256(manifest: readonly BuiltBundleManifestEntry[]): string {
  return createHash("sha256").update(canonicalBuiltBundleManifest(manifest), "utf8").digest("hex");
}

const SCANNER_OPTIONS = Object.freeze({
  mode: "stdin", rules: "repository-gitleaks-supabase", ignore: "private-empty-file",
  ignoreGitleaksAllow: true, maxDecodeDepth: 2, maxArchiveDepth: 0, maxTargetMegabytes: 0,
  exitCode: 0, reportFormat: "json", reportPath: "stdout", verbose: false,
  limits: BUILT_BUNDLE_SCAN_LIMITS,
});
const OPTIONS_SHA256 = createHash("sha256").update(JSON.stringify(SCANNER_OPTIONS)).digest("hex");
const ATTEMPT_CODES = new Set<BuiltBundleNotAssessedCode>([
  "scanner-unavailable", "scanner-version-mismatch", "scanner-integrity-failed", "scanner-timeout",
  "scanner-failed", "scanner-signal", "scanner-output-limit", "scanner-report-invalid", "scanner-input-incomplete",
]);
const PROOF = Object.freeze({ executionAuthority: "none", executionAuthenticity: "not-established",
  passedBuildAuthority: "none", providerVerification: "not-performed", cache: "disabled" } as const);

function exactKeys(value: unknown, keys: string): boolean {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).sort().join(",") === keys.split(",").sort().join(",");
}

function sameValue(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((entry, index) => sameValue(entry, b[index]));
  if (a !== null && b !== null && typeof a === "object" && typeof b === "object") {
    const ak = Object.keys(a).sort();
    const bk = Object.keys(b).sort();
    return sameValue(ak, bk) && ak.every((key) => sameValue((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]));
  }
  return a === b;
}

function validateExpectation(expected: BuiltBundleScanExpectation): BuiltBundleManifestEntry[] {
  const manifest = JSON.parse(canonicalBuiltBundleManifest(expected.manifest)) as BuiltBundleManifestEntry[];
  const binding = expected.binding;
  if (!exactKeys(binding, "captureId,originalPlanSha256,selectionSha256,buildStageId,stageConfigurationSha256,source,workspaceReferences,manifestSha256")
    || !safeIdentity(binding.captureId) || !safeIdentity(binding.buildStageId)
    || ![binding.originalPlanSha256, binding.selectionSha256, binding.stageConfigurationSha256, binding.manifestSha256].every((hash) => typeof hash === "string" && SHA256.test(hash))
    || !exactKeys(binding.source, "contentSha256,gitHead,mechanicalContextSha256")
    || !SHA256.test(binding.source.contentSha256) || !SHA256.test(binding.source.mechanicalContextSha256)
    || (binding.source.gitHead !== null && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(binding.source.gitHead))
    || binding.manifestSha256 !== builtBundleManifestSha256(manifest)) rejectContract();
  const edges = canonicalReferences(binding.workspaceReferences, manifest.length === 0);
  const edgeKeys = new Set(edges.map((edge) => JSON.stringify(edge)));
  const present = new Set<string>();
  for (const row of manifest) {
    for (const edge of row.workspaceReferences) {
      const key = JSON.stringify(edge);
      if (!edgeKeys.has(key)) rejectContract();
      present.add(key);
    }
  }
  if (manifest.length > 0 && present.size !== edgeKeys.size) rejectContract();
  return manifest;
}

function candidateId(binding: BuiltBundleScanBinding, candidate: Omit<BuiltBundleSecretCandidate, "id">, index: number): string {
  return `SEC-BUILT-${createHash("sha256").update(JSON.stringify([binding.captureId, candidate.path, candidate.line, candidate.ruleId, index])).digest("hex").slice(0, 24)}`;
}

function candidateFinding(candidate: BuiltBundleSecretCandidate): Finding {
  return {
    id: candidate.id, title: `Client asset contains a secret candidate (${candidate.ruleId})`,
    severity: "High", confidence: "Review", category: "Secret exposure", taxonomy: "Client-inlined secret — pattern candidate",
    location: `[built-client-assets] ${candidate.path}:${candidate.line}`, status: "Open",
    evidence: `Pinned Gitleaks rule "${candidate.ruleId}" matched the exact captured client asset. Match values and snippets are withheld. No provider verification was performed.`,
    impact: "The selected client output may expose a credential to browsers. A pattern match does not establish that the credential is active or that this output was deployed.",
    fix: "Review the candidate privately. If it is a real credential, rotate it, move its use to server-only code, and rebuild the selected client output.",
    value: 4, ease: 3, safety: 4, mechanical: true, precisionTier: "review",
  };
}

function assessmentFor(result: Pick<BuiltBundleScanResult, "binding" | "scanner" | "attempts" | "counts">): BuiltBundleScanResult["assessment"] {
  const failed = result.attempts.find((attempt) => attempt.status !== "succeeded");
  const reasonCode = result.scanner.cleanup === "failed" ? "scanner-cleanup-failed"
    : result.counts.selected === 0 ? "empty-input"
    : failed?.reasonCode ?? (result.counts.unsupported > 0 || result.counts.succeeded === 0 ? "incomplete-population" : null);
  return {
    kind: reasonCode === null ? "examined" : "not-assessed", unitsExamined: result.counts.succeeded,
    scope: "built-client-assets", reasonCode,
    reason: reasonCode === null
      ? "Every selected nonempty supported client asset completed the pinned per-file pattern scan."
      : `Built-client-asset coverage is incomplete (${reasonCode}); completed file results remain separately accounted for.`,
    provenance: `Captured manifest SHA-256 ${result.binding.manifestSha256}; exact per-file input identities and process/report completion are retained. Build authority and deployment equivalence are not established by this scanner.`,
    falsifier: reasonCode === null
      ? "A selected file without a matching successful complete attempt, substituted input bytes, or a mismatched source/build/selection binding invalidates this assessment."
      : "Repeat the authorized build/capture and pinned scanner with every selected asset supported and every input/report fully completed; retain the exact manifest and per-file receipts.",
  };
}

/** Pure offline validation. It validates declared bindings; it grants no execution authority. */
export function validateBuiltBundleScanResult(value: unknown, expected: BuiltBundleScanExpectation): BuiltBundleScanResult {
  const manifest = validateExpectation(expected);
  if (!exactKeys(value, "schemaVersion,kind,binding,scanner,counts,attempts,candidates,findings,assessment,proof")) rejectContract();
  const result = value as unknown as BuiltBundleScanResult;
  if (result.schemaVersion !== 1 || result.kind !== "harvey-built-bundle-secret-scan"
    || !sameValue(result.binding, expected.binding) || !sameValue(result.proof, PROOF)
    || !exactKeys(result.scanner, "name,requiredVersion,binaryVersion,binarySha256,rulesSha256,optionsSha256,execution,cwd,environment,cleanup")) rejectContract();
  const scanner = result.scanner;
  if (scanner.name !== "gitleaks" || scanner.requiredVersion !== "8.30.1"
    || (scanner.binaryVersion !== null && scanner.binaryVersion !== "8.30.1")
    || (scanner.binarySha256 !== null && !SHA256.test(scanner.binarySha256))
    || (scanner.rulesSha256 !== null && !SHA256.test(scanner.rulesSha256))
    || scanner.optionsSha256 !== OPTIONS_SHA256 || scanner.execution !== "per-file-stdin"
    || scanner.cwd !== "private-empty-directory" || scanner.environment !== "scrubbed"
    || !["removed", "not-created", "failed"].includes(scanner.cleanup)
    || !Array.isArray(result.attempts) || !Array.isArray(result.candidates) || !Array.isArray(result.findings)) rejectContract();
  const supported = manifest.filter((row) => row.assessment === "supported");
  if (result.attempts.length !== supported.length) rejectContract();
  const succeededPaths = new Map<string, BuiltBundleScanAttempt>();
  for (const [index, attempt] of result.attempts.entries()) {
    const row = supported[index]!;
    if (!exactKeys(attempt, "path,inputSha256,inputBytes,submittedBytes,examinedBytes,status,reasonCode,exitCode,signal,durationMs,stdoutBytes,stderrBytes,reportBytes,reportSha256,reportComplete,candidateCount,correlationMarkerCount")
      || attempt.path !== row.path || attempt.inputSha256 !== row.sha256 || attempt.inputBytes !== row.bytes
      || ![attempt.submittedBytes, attempt.examinedBytes, attempt.durationMs, attempt.stdoutBytes, attempt.stderrBytes, attempt.reportBytes, attempt.candidateCount, attempt.correlationMarkerCount].every((n) => Number.isSafeInteger(n) && n >= 0)
      || attempt.submittedBytes > row.bytes || attempt.examinedBytes > row.bytes || typeof attempt.reportComplete !== "boolean"
      || (attempt.exitCode !== null && (!Number.isSafeInteger(attempt.exitCode) || attempt.exitCode < 0))
      || (attempt.signal !== null && !/^SIG[A-Z0-9]+$/.test(attempt.signal))
      || (attempt.reportSha256 !== null && !SHA256.test(attempt.reportSha256))) rejectContract();
    if (attempt.status === "succeeded") {
      if (attempt.reasonCode !== null || attempt.exitCode !== 0 || attempt.signal !== null
        || attempt.submittedBytes !== row.bytes || attempt.examinedBytes !== row.bytes || !attempt.reportComplete || attempt.reportBytes === 0
        || attempt.reportSha256 === null || attempt.stdoutBytes !== attempt.reportBytes
        || scanner.binaryVersion !== "8.30.1" || scanner.binarySha256 === null || scanner.rulesSha256 === null
        || scanner.cleanup === "not-created") rejectContract();
      succeededPaths.set(attempt.path, attempt);
    } else {
      if ((attempt.status !== "failed" && attempt.status !== "not-attempted") || attempt.reasonCode === null
        || !ATTEMPT_CODES.has(attempt.reasonCode) || attempt.examinedBytes !== 0 || attempt.reportComplete || attempt.candidateCount !== 0 || attempt.correlationMarkerCount !== 0) rejectContract();
      if (attempt.status === "not-attempted" && (attempt.submittedBytes !== 0 || attempt.exitCode !== null
        || attempt.signal !== null || attempt.stdoutBytes !== 0 || attempt.stderrBytes !== 0 || attempt.reportBytes !== 0 || attempt.reportSha256 !== null)) rejectContract();
    }
  }
  const counts = {
    selected: manifest.length, supported: supported.length, unsupported: manifest.length - supported.length,
    attempted: result.attempts.filter((attempt) => attempt.status !== "not-attempted").length,
    succeeded: succeededPaths.size, failed: result.attempts.filter((attempt) => attempt.status === "failed").length,
    notAttempted: result.attempts.filter((attempt) => attempt.status === "not-attempted").length,
  };
  if (!sameValue(result.counts, counts) || !sameValue(result.assessment, assessmentFor(result))) rejectContract();
  const candidatesPerPath = new Map<string, number>();
  const ids = new Set<string>();
  for (const [index, candidate] of result.candidates.entries()) {
    if (!exactKeys(candidate, "id,path,line,ruleId") || !succeededPaths.has(candidate.path)
      || !Number.isSafeInteger(candidate.line) || candidate.line < 1
      || !/^[a-z0-9][a-z0-9-]{0,127}$/.test(candidate.ruleId)
      || candidate.id !== candidateId(result.binding, candidate, index) || ids.has(candidate.id)) rejectContract();
    ids.add(candidate.id);
    candidatesPerPath.set(candidate.path, (candidatesPerPath.get(candidate.path) ?? 0) + 1);
  }
  if ([...succeededPaths.values()].some((attempt) => attempt.candidateCount !== (candidatesPerPath.get(attempt.path) ?? 0))
    || !sameValue(result.findings, result.candidates.map(candidateFinding))) rejectContract();
  return result;
}

interface ProcessResult {
  status: "succeeded" | "failed" | "not-attempted";
  reasonCode: BuiltBundleNotAssessedCode | null;
  submittedBytes: number;
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  stdout: Buffer;
  stderr: Buffer;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function privateEnvironment(cwd: string, binary: string): NodeJS.ProcessEnv {
  return { PATH: dirname(binary), HOME: cwd, TMPDIR: cwd, LANG: "C", LC_ALL: "C", NO_COLOR: "1" };
}

/** Child output stays private; even failed reports and diagnostics can contain credentials. */
function runBounded(binary: string, args: readonly string[], cwd: string, input: Buffer, timeoutMs: number): Promise<ProcessResult> {
  return new Promise((resolve) => {
    const started = performance.now();
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let submittedBytes = 0;
    let launched = false;
    let reasonCode: BuiltBundleNotAssessedCode | null = null;
    const child = spawn(binary, [...args], { cwd, env: privateEnvironment(cwd, binary), stdio: ["pipe", "pipe", "pipe"], shell: false });
    const stop = (reason: BuiltBundleNotAssessedCode): void => {
      reasonCode ??= reason;
      child.kill("SIGKILL");
    };
    const timer = setTimeout(() => stop("scanner-timeout"), timeoutMs);
    child.on("spawn", () => { launched = true; });
    child.on("error", () => { reasonCode ??= launched ? "scanner-failed" : "scanner-unavailable"; });
    child.stdin.on("error", () => { reasonCode ??= "scanner-input-incomplete"; });
    child.stdout.on("data", (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > BUILT_BUNDLE_SCAN_LIMITS.stdoutBytes) stop("scanner-output-limit");
      else stdout.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderrBytes += chunk.length;
      if (stderrBytes > BUILT_BUNDLE_SCAN_LIMITS.stderrBytes) stop("scanner-output-limit");
      else stderr.push(chunk);
    });
    child.stdin.end(input, () => { submittedBytes = input.byteLength; });
    child.on("close", (exitCode, signal) => {
      clearTimeout(timer);
      reasonCode ??= signal !== null ? "scanner-signal" : exitCode !== 0 ? "scanner-failed"
        : submittedBytes !== input.byteLength ? "scanner-input-incomplete" : null;
      resolve({ status: !launched ? "not-attempted" : reasonCode === null ? "succeeded" : "failed",
        reasonCode, submittedBytes: launched ? submittedBytes : 0, exitCode: launched ? exitCode : null,
        signal: launched ? signal : null, durationMs: Math.ceil(performance.now() - started), stdoutBytes, stderrBytes,
        stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr) });
    });
  });
}

function installedBinary(): string | undefined {
  for (const directory of (process.env.PATH ?? "").split(delimiter)) {
    if (!isAbsolute(directory)) continue;
    try {
      const binary = realpathSync.native(join(directory, "gitleaks"));
      const stat = lstatSync(binary);
      if (!stat.isFile() || stat.size <= 0 || stat.size > 256 * 1024 * 1024) continue;
      accessSync(binary, constants.X_OK);
      return binary;
    } catch { /* Only trusted host PATH is consulted; target directories/configuration are never loaded. */ }
  }
  return undefined;
}

function notAttempted(row: BuiltBundleManifestEntry, reasonCode: BuiltBundleNotAssessedCode): BuiltBundleScanAttempt {
  return { path: row.path, inputSha256: row.sha256, inputBytes: row.bytes, submittedBytes: 0, examinedBytes: 0,
    status: "not-attempted", reasonCode, exitCode: null, signal: null, durationMs: 0,
    stdoutBytes: 0, stderrBytes: 0, reportBytes: 0, reportSha256: null, reportComplete: false,
    candidateCount: 0, correlationMarkerCount: 0 };
}

interface PrivateMatch {
  ruleId: string;
  line: number;
  column: number;
  secret: string;
  match: string;
}

const CORRELATION_MARKERS = new Set(["supabase-demo-key-marker", "harvey-test-idp-marker"]);

function parsePrivateReport(bytes: Buffer, input: Buffer): PrivateMatch[] | undefined {
  try {
    const rows: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!Array.isArray(rows)) return undefined;
    const lines = input.reduce((count, byte) => count + (byte === 10 ? 1 : 0), 1);
    const matches: PrivateMatch[] = [];
    for (const row of rows) {
      if (!row || typeof row !== "object" || Array.isArray(row)) return undefined;
      const data = row as Record<string, unknown>;
      if (typeof data.RuleID !== "string" || !/^[a-z0-9][a-z0-9-]{0,127}$/.test(data.RuleID)
        || data.File !== "" || data.Commit !== "" || data.SymlinkFile !== ""
        || typeof data.Secret !== "string" || data.Secret.length === 0
        || typeof data.Match !== "string" || data.Match.length === 0
        || !Number.isSafeInteger(data.StartLine) || (data.StartLine as number) < 1 || (data.StartLine as number) > lines
        || !Number.isSafeInteger(data.EndLine) || (data.EndLine as number) < (data.StartLine as number) || (data.EndLine as number) > lines
        || !Number.isSafeInteger(data.StartColumn) || (data.StartColumn as number) < 1
        || !Number.isSafeInteger(data.EndColumn) || (data.EndColumn as number) < 1) return undefined;
      matches.push({ ruleId: data.RuleID, line: data.StartLine as number, column: data.StartColumn as number, secret: data.Secret, match: data.Match });
    }
    return matches.sort((a, b) => a.line - b.line || a.column - b.column || byteOrder(a.ruleId, b.ruleId) || byteOrder(a.secret, b.secret));
  } catch { return undefined; }
}

/** The pinned stdin engine reports an exact integer byte census, separately from its human size. */
function completeEngineCensus(stderr: Buffer, bytes: number, matches: number): boolean {
  try {
    const lines = new TextDecoder("utf-8", { fatal: true }).decode(stderr).trim().split(/\r?\n/u);
    if (lines.length !== 2) return false;
    const scanned = /^\S+ INF scanned ~([0-9]+) bytes \([^\r\n]+\) in [^\r\n]+$/u.exec(lines[0]!);
    const reported = /^\S+ (?:INF no leaks found|WRN leaks found: ([0-9]+))$/u.exec(lines[1]!);
    return scanned !== null && reported !== null && Number(scanned[1]) === bytes
      && Number(reported[1] ?? 0) === matches;
  } catch { return false; }
}

function identityStrings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(identityStrings);
  if (value !== null && typeof value === "object") return Object.values(value).flatMap(identityStrings);
  return [];
}

function registerPrivateMatches(input: BuiltBundleScanInput, binding: BuiltBundleScanBinding, manifest: readonly BuiltBundleManifestEntry[], matches: readonly PrivateMatch[]): void {
  const privateValues = [...new Set(matches.filter((match) => !CORRELATION_MARKERS.has(match.ruleId)).flatMap((match) => [match.secret, match.match]))];
  if (privateValues.length === 0) return;
  try { input.registerDiscoveredValues(privateValues); } catch { rejectContract(); }
  const identities = identityStrings({ binding, manifest, ruleIds: matches.map((match) => match.ruleId) });
  const protectedValues = [...privateValues, ...matches.filter((match) => !CORRELATION_MARKERS.has(match.ruleId) && match.secret.length > 12).map((match) => match.secret.slice(0, 12))];
  if (identities.some((identity) => protectedValues.some((secret) => identity.includes(secret)))) {
    throw new Error("Built-bundle public identity collides with private evidence.");
  }
}

function snapshotInput(input: BuiltBundleScanInput): { binding: BuiltBundleScanBinding; manifest: BuiltBundleManifestEntry[]; files: Map<string, Buffer> } {
  const manifest = validateExpectation(input);
  const binding = JSON.parse(JSON.stringify(input.binding)) as BuiltBundleScanBinding;
  if (input.context.identity.contentDigest !== binding.source.mechanicalContextSha256
    || typeof input.registerDiscoveredValues !== "function" || !Array.isArray(input.files)) rejectContract();
  // This asserts the shared context is still alive without rebuilding or mutating its census.
  input.context.metrics();
  const workspaces = new Set(input.context.workspace.manifests.map((manifest) => {
    const directory = dirname(manifest.label).replaceAll("\\", "/");
    return `workspace:${directory === "." ? "root" : directory}`;
  }));
  if (binding.workspaceReferences.some((edge) => !workspaces.has(edge.workspaceId))) rejectContract();
  const supported = new Map(manifest.filter((row) => row.assessment === "supported").map((row) => [row.path, row]));
  if (input.files.length !== supported.size) rejectContract();
  const files = new Map<string, Buffer>();
  try {
    for (const file of input.files) {
      const row = supported.get(file.path);
      if (!row || files.has(file.path) || !(file.bytes instanceof Uint8Array)
        || file.bytes.buffer instanceof SharedArrayBuffer || file.bytes.byteLength !== row.bytes) rejectContract();
      const bytes = Buffer.from(file.bytes);
      files.set(file.path, bytes);
      if (sha256(bytes) !== row.sha256 || classifyBuiltBundleAsset(file.path, bytes).assessment !== "supported") rejectContract();
    }
    return { binding, manifest, files };
  } catch {
    for (const bytes of files.values()) bytes.fill(0);
    rejectContract();
  }
}

/** Scans supplied immutable bytes only. Passed-build admission belongs to the capture producer. */
export async function scanBuiltBundleSecrets(input: BuiltBundleScanInput): Promise<BuiltBundleScanResult> {
  const { binding, manifest, files } = snapshotInput(input);
  const supported = manifest.filter((row) => row.assessment === "supported");
  const attempts: BuiltBundleScanAttempt[] = [];
  const candidates: BuiltBundleSecretCandidate[] = [];
  let scanner: BuiltBundleScanResult["scanner"] = { name: "gitleaks", requiredVersion: "8.30.1", binaryVersion: null,
    binarySha256: null, rulesSha256: null, optionsSha256: OPTIONS_SHA256, execution: "per-file-stdin",
    cwd: "private-empty-directory", environment: "scrubbed", cleanup: "not-created" };
  let scratch: string | undefined;
  const deadline = performance.now() + BUILT_BUNDLE_SCAN_LIMITS.totalTimeoutMs;
  let failure: BuiltBundleNotAssessedCode | null = null;
  try {
    if (supported.length > 0) {
      const originalBinary = installedBinary();
      if (!originalBinary) failure = "scanner-unavailable";
      else {
        scratch = mkdtempSync(join(tmpdir(), "harvey-built-bundle-"));
        const cwd = join(scratch, "cwd");
        mkdirSync(cwd, { mode: 0o700 });
        const binary = join(scratch, "gitleaks");
        const rules = join(scratch, "rules.toml");
        const ignore = join(scratch, "empty.ignore");
        const binaryBytes = readFileSync(originalBinary);
        const ruleBytes = readFileSync(fileURLToPath(new URL("./rules/gitleaks-supabase.toml", import.meta.url)));
        scanner = { ...scanner, binarySha256: sha256(binaryBytes), rulesSha256: sha256(ruleBytes) };
        writeFileSync(binary, binaryBytes, { flag: "wx", mode: 0o500 });
        writeFileSync(rules, ruleBytes, { flag: "wx", mode: 0o400 });
        writeFileSync(ignore, "", { flag: "wx", mode: 0o400 });
        const version = await runBounded(binary, ["version"], cwd, Buffer.alloc(0), 5000);
        if (version.status !== "succeeded") failure = version.reasonCode ?? "scanner-unavailable";
        else if (version.stdout.toString("utf8").trim() !== "8.30.1") failure = "scanner-version-mismatch";
        else scanner = { ...scanner, binaryVersion: "8.30.1" };
        version.stdout.fill(0);
        version.stderr.fill(0);
        for (const row of supported) {
          const remaining = Math.floor(deadline - performance.now());
          if (failure !== null || remaining <= 0) {
            attempts.push(notAttempted(row, failure ?? "scanner-timeout"));
            continue;
          }
          const bytes = files.get(row.path)!;
          const timeoutMs = Math.min(remaining, BUILT_BUNDLE_SCAN_LIMITS.fileTimeoutMs);
          const args = ["stdin", "--config", rules, "--gitleaks-ignore-path", ignore, "--ignore-gitleaks-allow",
            "--max-decode-depth", "2", "--max-archive-depth", "0", "--max-target-megabytes", "0",
            "--report-format", "json", "--report-path", "-", "--exit-code", "0",
            "--timeout", String(Math.ceil(timeoutMs / 1000)), "--no-banner", "--no-color", "--log-level", "info"];
          const processResult = await runBounded(binary, args, cwd, bytes, timeoutMs);
          try {
            const matches = parsePrivateReport(processResult.stdout, bytes);
            if (matches) registerPrivateMatches(input, binding, manifest, matches);
            const complete = processResult.status === "succeeded" && matches !== undefined
              && completeEngineCensus(processResult.stderr, row.bytes, matches.length);
            const reasonCode = processResult.reasonCode ?? (matches === undefined ? "scanner-report-invalid"
              : !complete ? "scanner-input-incomplete" : null);
            const emitted = complete ? matches!.filter((match) => !CORRELATION_MARKERS.has(match.ruleId)) : [];
            for (const match of emitted) {
              const candidate = { path: row.path, line: match.line, ruleId: match.ruleId };
              candidates.push({ id: candidateId(binding, candidate, candidates.length), ...candidate });
            }
            attempts.push({ path: row.path, inputSha256: row.sha256, inputBytes: row.bytes,
              submittedBytes: processResult.submittedBytes, examinedBytes: complete ? row.bytes : 0,
              status: complete ? "succeeded" : processResult.status === "not-attempted" ? "not-attempted" : "failed",
              reasonCode, exitCode: processResult.exitCode, signal: processResult.signal, durationMs: processResult.durationMs,
              stdoutBytes: processResult.stdoutBytes, stderrBytes: processResult.stderrBytes,
              reportBytes: processResult.stdout.length, reportSha256: processResult.stdout.length > 0 ? sha256(processResult.stdout) : null,
              reportComplete: complete, candidateCount: emitted.length,
              correlationMarkerCount: complete ? matches!.length - emitted.length : 0 });
          } finally {
            processResult.stdout.fill(0);
            processResult.stderr.fill(0);
          }
        }
        if (sha256(readFileSync(binary)) !== scanner.binarySha256 || sha256(readFileSync(rules)) !== scanner.rulesSha256) {
          throw new Error("Built-bundle scanner integrity changed.");
        }
      }
    }
  } catch (error) {
    if (error instanceof Error && (error.message === "Built-bundle public identity collides with private evidence." || error.message === "Built-bundle scan contract rejected.")) throw error;
    failure = "scanner-integrity-failed";
    candidates.length = 0;
    for (const [index, attempt] of attempts.entries()) {
      attempts[index] = { ...attempt, status: attempt.status === "not-attempted" ? "not-attempted" : "failed",
        reasonCode: "scanner-integrity-failed", examinedBytes: 0, reportComplete: false, candidateCount: 0, correlationMarkerCount: 0 };
    }
  } finally {
    for (const bytes of files.values()) bytes.fill(0);
    if (scratch) {
      try { rmSync(scratch, { recursive: true, force: true }); scanner = { ...scanner, cleanup: "removed" }; }
      catch { scanner = { ...scanner, cleanup: "failed" }; }
    }
  }
  for (const row of supported.slice(attempts.length)) attempts.push(notAttempted(row, failure ?? "scanner-unavailable"));
  const counts = { selected: manifest.length, supported: supported.length, unsupported: manifest.length - supported.length,
    attempted: attempts.filter((attempt) => attempt.status !== "not-attempted").length,
    succeeded: attempts.filter((attempt) => attempt.status === "succeeded").length,
    failed: attempts.filter((attempt) => attempt.status === "failed").length,
    notAttempted: attempts.filter((attempt) => attempt.status === "not-attempted").length };
  const common = { binding, scanner, attempts, counts };
  return validateBuiltBundleScanResult({ schemaVersion: 1, kind: "harvey-built-bundle-secret-scan", ...common,
    candidates, findings: candidates.map(candidateFinding), assessment: assessmentFor(common), proof: PROOF }, { binding, manifest });
}
