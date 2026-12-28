import { createHash } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import { buildQuickScanReport } from "./quick-scan.js";
import { EXTERNAL_CORPUS, FREE_TIER_EXPECTATIONS, fpFloorViolations, isMutationBaseline, isNotRun, scoreFreeTierExpectation } from "./scan/external-corpus.js";
import { SCHEDULED_ONLY_MODULES } from "./scan/corpus-module-classification.js";
import { readEntriesLstatSafe } from "./fs-walk.js";
import {
  assertPartitionCoversEveryTarget,
  compareUtf8Bytes,
  CORPUS_CACHE_PARTITION_POLICY,
  CORPUS_CACHE_SHARD_COUNT,
  CORPUS_SHARD_JOB_BUDGET_SECONDS,
  CORPUS_SHARD_OVERHEAD_SECONDS,
  DEFAULT_SCAN_SECONDS,
  partitionTargets,
  TARGET_SCAN_SECONDS,
} from "./scan/corpus-shards.js";

export const CORPUS_CACHE_MAX_PAYLOAD_BYTES = 6 * 1024 * 1024 * 1024;
export type CorpusCacheTransportFamily = "run" | "main";
const CORPUS_CACHE_ELIGIBILITY_POLICY = "completed-scoring-v1";

interface CorpusCacheProducer {
  event: string;
  ref: string;
  runId: string;
  runAttempt: string;
  headSha: string;
  runHeadSha: string;
  jobId: string;
  jobName: string;
}

interface CorpusCacheScoringSummary {
  policy: typeof CORPUS_CACHE_ELIGIBILITY_POLICY;
  receiptSha256: string;
  checks: number;
  targets: string[];
}

interface CorpusCacheScoringReceipt {
  schema: 1;
  policy: typeof CORPUS_CACHE_ELIGIBILITY_POLICY;
  producer: CorpusCacheProducer;
  scopeSha256: string;
  completedAt: string;
  scorecard: unknown;
}

interface CorpusCacheScopeTarget {
  slug: string;
  repo: string;
  commit: string;
  vendoredSubtrees?: readonly string[];
  scanRoots?: Readonly<Record<string, string>>;
  installFlags?: readonly string[];
}

export interface CorpusCacheOwnershipScope {
  schema: 1;
  policy: typeof CORPUS_CACHE_PARTITION_POLICY;
  shardCount: typeof CORPUS_CACHE_SHARD_COUNT;
  namespace: number;
  defaultWeightSeconds: number;
  executionBudgets: Array<{ namespace: number; jobSeconds: number; reservedSeconds: number }>;
  weights: Array<{ slug: string; seconds: number }>;
  partitions: Array<{ namespace: number; targets: string[] }>;
  population: Array<{
    slug: string;
    repo: string;
    commit: string;
    vendoredSubtrees: string[];
    scanRoots: Record<string, string>;
    installFlags: string[];
  }>;
  owners: string[];
}

interface CorpusCachePayloadClassReceipt {
  name: string;
  files: number;
  bytes: number;
}

interface CorpusCachePayloadReceipt {
  bytes: number;
  files: number;
  inventorySha256: string;
  classes: CorpusCachePayloadClassReceipt[];
  maxBytes: number;
  symlinks: 0;
}

export interface CorpusCacheTransportManifest extends CorpusCacheProducer {
  schema: 5;
  key: string;
  family: CorpusCacheTransportFamily;
  writtenAt: string;
  scope: CorpusCacheOwnershipScope;
  scopeSha256: string;
  payload: CorpusCachePayloadReceipt;
  scoring: CorpusCacheScoringSummary;
}

interface CorpusCacheRestoreContext {
  matchedKey: string;
  event: string;
  ref: string;
  runId: string;
  runAttempt: string;
  defaultRef: string;
  platform: string;
  namespace: string;
  headSha: string;
  runHeadSha: string;
  scope: CorpusCacheOwnershipScope;
}

interface CorpusCacheTransportDecision {
  accepted: boolean;
  reason: string;
  source?: CorpusCacheTransportManifest;
}

const MANIFEST = "transport-provenance.json";
const SCORING_RECEIPT = "scoring-complete.json";
const SHA256 = /^[0-9a-f]{64}$/;
const KEY = /^corpus-phase-(run|main)-v7-([A-Za-z0-9_.-]+)-shard([1-9]\d*)-scope([0-9a-f]{64})-(\d+)-(\d+)-([0-9a-f]{40})$/;
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort(compareUtf8Bytes).map((key) => `${JSON.stringify(key)}:${stable(object[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function corpusCacheOwnershipScope(
  targets: readonly CorpusCacheScopeTarget[],
  namespace: number,
  weights: Readonly<Record<string, number>> = TARGET_SCAN_SECONDS,
): CorpusCacheOwnershipScope {
  if (!Number.isInteger(namespace) || namespace < 1 || namespace > CORPUS_CACHE_SHARD_COUNT) {
    throw new Error(`corpus cache namespace must be within 1..${CORPUS_CACHE_SHARD_COUNT}, got ${namespace}`);
  }
  const slugs = targets.map((target) => target.slug);
  if (new Set(slugs).size !== slugs.length) throw new Error("corpus cache scope contains a duplicate target slug");
  const shards = partitionTargets(slugs, CORPUS_CACHE_SHARD_COUNT, weights);
  assertPartitionCoversEveryTarget(slugs, shards);
  const population = [...targets].sort((a, b) => compareUtf8Bytes(a.slug, b.slug)).map((target) => ({
    slug: target.slug,
    repo: target.repo,
    commit: target.commit,
    vendoredSubtrees: [...(target.vendoredSubtrees ?? [])].sort(compareUtf8Bytes),
    scanRoots: Object.fromEntries(Object.entries(target.scanRoots ?? {}).sort(([a], [b]) => compareUtf8Bytes(a, b))),
    installFlags: [...(target.installFlags ?? [])],
  }));
  return {
    schema: 1,
    policy: CORPUS_CACHE_PARTITION_POLICY,
    shardCount: CORPUS_CACHE_SHARD_COUNT,
    namespace,
    defaultWeightSeconds: DEFAULT_SCAN_SECONDS,
    executionBudgets: CORPUS_SHARD_JOB_BUDGET_SECONDS.map((jobSeconds, index) => ({
      namespace: index + 1,
      jobSeconds,
      reservedSeconds: CORPUS_SHARD_OVERHEAD_SECONDS,
    })),
    weights: Object.entries(weights)
      .sort(([a], [b]) => compareUtf8Bytes(a, b))
      .map(([slug, seconds]) => ({ slug, seconds })),
    partitions: shards.map((members, index) => ({ namespace: index + 1, targets: [...members] })),
    population,
    owners: [...shards[namespace - 1]!].sort(compareUtf8Bytes),
  };
}

export function corpusCacheScopeSha256(scope: CorpusCacheOwnershipScope): string {
  return createHash("sha256").update(stable(scope)).digest("hex");
}

export function corpusCacheTransportKey(input: {
  family: CorpusCacheTransportFamily;
  platform: string;
  namespace: string;
  scopeSha256: string;
  runId: string;
  runAttempt: string;
  headSha: string;
}): string {
  if (!/^[A-Za-z0-9_.-]+$/.test(input.platform)) throw new Error("transport provenance platform is invalid");
  if (!/^[1-9]\d*$/.test(input.namespace)) throw new Error("transport provenance namespace is invalid");
  if (!SHA256.test(input.scopeSha256)) throw new Error("transport provenance scopeSha256 is invalid");
  if (!/^\d+$/.test(input.runId) || !/^\d+$/.test(input.runAttempt)) throw new Error("transport provenance run identity is invalid");
  if (!/^[0-9a-f]{40}$/.test(input.headSha)) throw new Error("transport provenance headSha is not a 40-character lowercase commit SHA");
  return `corpus-phase-${input.family}-v7-${input.platform}-shard${input.namespace}-scope${input.scopeSha256}-${input.runId}-${input.runAttempt}-${input.headSha}`;
}

function fileSha256(path: string, buffer: Buffer): string {
  const hash = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    for (;;) {
      const length = readSync(fd, buffer, 0, buffer.length, null);
      if (length === 0) break;
      hash.update(buffer.subarray(0, length));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

function canonicalPayloadPath(root: string, path: string): string {
  const rel = relative(root, path);
  if (!rel || isAbsolute(rel) || rel === ".." || rel.startsWith("../") || rel.includes("\\") || rel.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new Error(`transport payload contains noncanonical path: ${rel || "(root)"}`);
  }
  if (/^dependency-preparation\/stores\/[^/]+\/pnpm\/v\d+\/(?:projects|links)(?:\/|$)/.test(rel)) {
    throw new Error(`transport payload contains path-bound pnpm data: ${rel}`);
  }
  return rel;
}

function payloadReceipt(dir: string): CorpusCachePayloadReceipt {
  const discovered: Array<{ path: string; type: "file"; bytes: number; diskPath: string }> = [];
  const symlinks: string[] = [];
  const specials: string[] = [];
  const walk = (current: string): void => {
    if (!existsSync(current)) return;
    for (const entry of readEntriesLstatSafe(current)) {
      const rel = canonicalPayloadPath(dir, entry.path);
      if (rel === MANIFEST) continue;
      if (entry.isSymbolicLink) symlinks.push(rel);
      else if (entry.isDirectory) walk(entry.path);
      else if (entry.isFile) discovered.push({ path: rel, type: "file", bytes: entry.size, diskPath: entry.path });
      else specials.push(rel);
    }
  };
  walk(dir);
  if (symlinks.length > 0) throw new Error(`transport payload contains path-bound link(s): ${symlinks.sort(compareUtf8Bytes).slice(0, 3).join(", ")}`);
  if (specials.length > 0) throw new Error(`transport payload contains unsupported special file(s): ${specials.sort(compareUtf8Bytes).slice(0, 3).join(", ")}`);
  discovered.sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const bytes = discovered.reduce((total, file) => total + file.bytes, 0);
  if (!Number.isSafeInteger(bytes)) throw new Error("transport payload byte count exceeds safe integer range");
  if (bytes > CORPUS_CACHE_MAX_PAYLOAD_BYTES) throw new Error(`transport payload ${bytes} bytes exceeds ${CORPUS_CACHE_MAX_PAYLOAD_BYTES}-byte ceiling`);
  // Bound first, then read bytes. An oversized sparse or corrupt transport must fail in the cheap
  // metadata pass instead of spending the remaining job timeout hashing data we will reject.
  // Hashing is synchronous: one scratch buffer can cover the entire inventory. Allocating it per
  // file turned the 188,927-file shard into 184.5 GiB of allocation on each restore and publication.
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  const files = discovered.map(({ diskPath, ...file }) => ({ ...file, sha256: fileSha256(diskPath, buffer) }));
  const classes = new Map<string, { files: number; bytes: number }>();
  for (const file of files) {
    const name = file.path.split("/")[0]!;
    const current = classes.get(name) ?? { files: 0, bytes: 0 };
    current.files += 1;
    current.bytes += file.bytes;
    classes.set(name, current);
  }
  return {
    bytes,
    files: files.length,
    inventorySha256: createHash("sha256").update(stable(files)).digest("hex"),
    classes: [...classes].sort(([a], [b]) => compareUtf8Bytes(a, b)).map(([name, value]) => ({ name, ...value })),
    maxBytes: CORPUS_CACHE_MAX_PAYLOAD_BYTES,
    symlinks: 0,
  };
}

function parseManifest(value: unknown): CorpusCacheTransportManifest {
  const manifest = value as Partial<CorpusCacheTransportManifest>;
  if (manifest.schema !== 5) throw new Error("unsupported transport provenance schema");
  for (const field of ["key", "event", "ref", "runId", "runAttempt", "headSha", "writtenAt", "family", "scopeSha256", "jobId", "jobName", "runHeadSha"] as const) {
    if (typeof manifest[field] !== "string" || manifest[field]!.length === 0) throw new Error(`transport provenance is missing ${field}`);
  }
  if (!/^\d{4}-\d{2}-\d{2}T/.test(manifest.writtenAt!)) throw new Error("transport provenance writtenAt is not an ISO timestamp");
  const key = KEY.exec(manifest.key!);
  if (!key) throw new Error("transport provenance key does not encode platform, namespace, scope, run, attempt, and headSha");
  const [, family, platform, namespace, scopeSha256, runId, runAttempt, headSha] = key;
  if (manifest.family !== "run" && manifest.family !== "main") throw new Error("transport provenance family is invalid");
  if (!manifest.scope || typeof manifest.scope !== "object") throw new Error("transport provenance ownership scope is missing");
  const recomputedScopeSha256 = corpusCacheScopeSha256(manifest.scope);
  if (manifest.scopeSha256 !== recomputedScopeSha256 || scopeSha256 !== recomputedScopeSha256) throw new Error("transport provenance ownership scope digest disagrees with scope");
  if (manifest.scope.schema !== 1 || manifest.scope.policy !== CORPUS_CACHE_PARTITION_POLICY || manifest.scope.shardCount !== CORPUS_CACHE_SHARD_COUNT || manifest.scope.namespace !== Number(namespace)) {
    throw new Error("transport provenance ownership scope policy, count, or namespace is invalid");
  }
  const expected = corpusCacheTransportKey({ family: manifest.family, platform: platform!, namespace: namespace!, scopeSha256: manifest.scopeSha256!, runId: manifest.runId!, runAttempt: manifest.runAttempt!, headSha: manifest.headSha! });
  if (manifest.key !== expected || family !== manifest.family || runId !== manifest.runId || runAttempt !== manifest.runAttempt || headSha !== manifest.headSha) {
    throw new Error("transport provenance key disagrees with its claimed scope, run, attempt, or headSha");
  }
  const payload = manifest.payload as Partial<CorpusCachePayloadReceipt> | undefined;
  if (payload?.maxBytes !== CORPUS_CACHE_MAX_PAYLOAD_BYTES || !Number.isSafeInteger(payload.bytes) || payload.bytes! < 0 || !Number.isSafeInteger(payload.files) || payload.files! < 0 || !SHA256.test(payload.inventorySha256 ?? "") || payload.symlinks !== 0 || !Array.isArray(payload.classes)) {
    throw new Error("transport provenance payload receipt is missing or invalid");
  }
  if (payload.classes.some((row) => !row || typeof row.name !== "string" || !Number.isSafeInteger(row.files) || row.files < 0 || !Number.isSafeInteger(row.bytes) || row.bytes < 0)) {
    throw new Error("transport provenance payload class census is invalid");
  }
  if (payload.classes.reduce((n, row) => n + row.files, 0) !== payload.files || payload.classes.reduce((n, row) => n + row.bytes, 0) !== payload.bytes) {
    throw new Error("transport provenance payload class census does not conserve files and bytes");
  }
  assertProducer(manifest as CorpusCacheProducer, manifest.scope);
  const scoring = manifest.scoring;
  if (scoring?.policy !== CORPUS_CACHE_ELIGIBILITY_POLICY || !SHA256.test(scoring.receiptSha256) || !Number.isSafeInteger(scoring.checks) || scoring.checks < 1 || stable(scoring.targets) !== stable(manifest.scope.owners)) {
    throw new Error("transport provenance completed-scoring receipt is missing or invalid");
  }
  return manifest as CorpusCacheTransportManifest;
}

export function decideCorpusCacheRestore(source: CorpusCacheTransportManifest, current: CorpusCacheRestoreContext): CorpusCacheTransportDecision {
  try {
    source = parseManifest(source);
  } catch (error) {
    return { accepted: false, source, reason: `invalid transport provenance: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (source.key !== current.matchedKey) return { accepted: false, source, reason: `matched key ${current.matchedKey} disagrees with provenance key ${source.key}` };
  const matched = KEY.exec(source.key);
  const expectedScopeSha256 = corpusCacheScopeSha256(current.scope);
  if (!matched || matched[2] !== current.platform || matched[3] !== current.namespace) return { accepted: false, source, reason: `source key ${source.key} is not for ${current.platform} shard${current.namespace}` };
  if (source.scopeSha256 !== expectedScopeSha256 || stable(source.scope) !== stable(current.scope)) {
    return { accepted: false, source, reason: `source ownership scope ${source.scopeSha256} is not current scope ${expectedScopeSha256}` };
  }
  if (source.family === "main" && source.ref === current.defaultRef && source.event === "push") return { accepted: true, source, reason: `trusted default-branch completed-scoring seed from ${source.event} ${source.ref}; final job success is not cache eligibility` };
  if (source.family === "run" && source.event === current.event && source.ref === current.ref && source.runId === current.runId && source.headSha === current.headSha && source.runHeadSha === current.runHeadSha && /^[1-9]\d*$/.test(current.runAttempt) && Number(source.runAttempt) < Number(current.runAttempt)) return { accepted: true, source, reason: `same-run completed-scoring retry from attempt ${source.runAttempt} into ${current.runAttempt}; final job success is not cache eligibility` };
  return { accepted: false, source, reason: `untrusted cache scope: ${source.event} ${source.ref} run ${source.runId} sha ${source.headSha} is neither ${current.defaultRef} nor current run ${current.runId} sha ${current.headSha} on ${current.ref}` };
}

export function validateCorpusCacheTransport(dir: string, current: CorpusCacheRestoreContext): CorpusCacheTransportDecision {
  if (current.matchedKey.length === 0) return { accepted: true, reason: "Actions cache miss; no transport artifact was restored" };
  const path = join(dir, MANIFEST);
  if (!existsSync(path)) return { accepted: false, reason: `restored key ${current.matchedKey} has no ${MANIFEST}` };
  try {
    const manifest = parseManifest(JSON.parse(readFileSync(path, "utf8")));
    const payload = payloadReceipt(dir);
    if (stable(payload) !== stable(manifest.payload)) return { accepted: false, source: manifest, reason: `transport payload inventory ${payload.inventorySha256}/${payload.files}/${payload.bytes} disagrees with receipt ${manifest.payload.inventorySha256}/${manifest.payload.files}/${manifest.payload.bytes}` };
    const scoring = readScoringReceipt(dir, manifest, manifest.scope);
    if (stable(scoring) !== stable(manifest.scoring)) return { accepted: false, source: manifest, reason: "completed-scoring receipt disagrees with transport provenance" };
    return decideCorpusCacheRestore(manifest, current);
  } catch (error) {
    return { accepted: false, reason: `invalid transport provenance: ${error instanceof Error ? error.message : String(error)}` };
  }
}

export function rejectCorpusCacheTransport(dir: string): void {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
}

export function writeCorpusCacheTransport(dir: string, manifest: Omit<CorpusCacheTransportManifest, "payload" | "scoring">, defaultRef: string): CorpusCacheTransportManifest {
  mkdirSync(dir, { recursive: true });
  if (manifest.family === "main" && (manifest.event !== "push" || manifest.ref !== defaultRef)) throw new Error("only a default-branch push may publish a main seed");
  const payload = payloadReceipt(dir);
  const scoring = readScoringReceipt(dir, manifest, manifest.scope);
  const complete = parseManifest({ ...manifest, scoring, payload });
  writeFileSync(join(dir, MANIFEST), `${JSON.stringify(complete, null, 2)}\n`);
  return complete;
}

function assertProducer(producer: CorpusCacheProducer, scope: CorpusCacheOwnershipScope): void {
  for (const field of ["runId", "runAttempt", "jobId"] as const) {
    if (!/^[1-9]\d*$/.test(producer[field])) throw new Error(`completed-scoring producer ${field} is invalid`);
  }
  if (!/^[0-9a-f]{40}$/.test(producer.headSha) || !/^[0-9a-f]{40}$/.test(producer.runHeadSha) || !producer.event || !producer.ref || producer.jobName !== `corpus shard ${scope.namespace}`) {
    throw new Error("completed-scoring producer event, ref, head, or job identity is invalid");
  }
}

function producerIdentity(source: CorpusCacheProducer): CorpusCacheProducer {
  return { event: source.event, ref: source.ref, runId: source.runId, runAttempt: source.runAttempt, headSha: source.headSha, runHeadSha: source.runHeadSha, jobId: source.jobId, jobName: source.jobName };
}

function scoringChecks(scorecard: unknown, scope: CorpusCacheOwnershipScope): number {
  if (!scorecard || typeof scorecard !== "object" || Array.isArray(scorecard)) throw new Error("completed-scoring scorecard is missing");
  const card = scorecard as Record<string, unknown>;
  const owners = scope.owners;
  const expected: string[] = [];
  for (const slug of owners) {
    const target = EXTERNAL_CORPUS.find((target) => target.slug === slug);
    if (!target) throw new Error(`completed-scoring owner ${slug} is not in the corpus`);
    for (const [module, baseline] of Object.entries(target.modules)) {
      if (!isNotRun(baseline) && !isMutationBaseline(baseline) && !Object.hasOwn(SCHEDULED_ONLY_MODULES, module)) expected.push(`${slug}\0${module} baseline`);
    }
    if (isMutationBaseline(target.modules.M8)) expected.push(`${slug}\0M8 mutation baseline`);
    const expectation = FREE_TIER_EXPECTATIONS.find((row) => row.slug === slug);
    if (expectation) expected.push(...scoreFreeTierExpectation(expectation, buildQuickScanReport([])).map((row) => `${slug}\0free tier: ${row.check}`));
  }
  if (!Array.isArray(card.rows) || card.rows.length === 0 || card.rows.some((row: unknown) => !row || typeof row !== "object" || (row as Record<string, unknown>).pass !== true || typeof (row as Record<string, unknown>).detail !== "string")) {
    throw new Error("completed-scoring requires nonempty, successful scoring rows");
  }
  const actual = card.rows.map((row: { slug: string; check: string }) => `${row.slug}\0${row.check}`).sort(compareUtf8Bytes);
  if (stable(actual) !== stable(expected.sort(compareUtf8Bytes))) throw new Error("completed-scoring check population is incomplete, duplicated, or unexpected");
  for (const field of ["findings", "detectors", "mechanicalContexts", "dependencyPreparations"]) {
    const evidence = card[field];
    if (!evidence || typeof evidence !== "object" || Array.isArray(evidence) || stable(Object.keys(evidence).sort(compareUtf8Bytes)) !== stable(owners)) {
      throw new Error(`completed-scoring ${field} target population is incomplete or unexpected`);
    }
    for (const value of Object.values(evidence)) {
      if (field === "mechanicalContexts" ? !value || typeof value !== "object" || Array.isArray(value) : !Array.isArray(value)) {
        throw new Error(`completed-scoring ${field} evidence has an invalid shape`);
      }
    }
  }
  if (fpFloorViolations().length > 0) throw new Error("completed-scoring false-positive floor checks failed");
  return actual.length;
}

function readScoringReceipt(dir: string, producer: CorpusCacheProducer, scope: CorpusCacheOwnershipScope): CorpusCacheScoringSummary {
  const path = join(dir, SCORING_RECEIPT);
  if (!existsSync(path)) throw new Error("completed-scoring receipt is missing; incomplete scoring cannot publish or restore a seed");
  const bytes = readFileSync(path);
  const receipt = JSON.parse(bytes.toString("utf8")) as CorpusCacheScoringReceipt;
  assertProducer(producer, scope);
  if (receipt.schema !== 1 || receipt.policy !== CORPUS_CACHE_ELIGIBILITY_POLICY || !receipt.producer || stable(receipt.producer) !== stable(producerIdentity(producer)) || receipt.scopeSha256 !== corpusCacheScopeSha256(scope) || !/^\d{4}-\d{2}-\d{2}T/.test(receipt.completedAt)) {
    throw new Error("completed-scoring receipt policy, producer identity, or ownership disagrees");
  }
  return { policy: CORPUS_CACHE_ELIGIBILITY_POLICY, receiptSha256: createHash("sha256").update(bytes).digest("hex"), checks: scoringChecks(receipt.scorecard, scope), targets: [...scope.owners] };
}

/** Invalidate the previous producer's proof before any scanner mutates its restored namespace. */
export function invalidateCorpusCacheScoring(dir: string): void {
  for (const file of [SCORING_RECEIPT, MANIFEST]) rmSync(join(dir, file), { force: true });
}

/** Called only at the scorer's successful exit, after every target and floor check completed. */
export function writeCorpusCacheScoringReceipt(dir: string, producer: CorpusCacheProducer, scope: CorpusCacheOwnershipScope, scorecard: unknown): void {
  assertProducer(producer, scope);
  scoringChecks(scorecard, scope);
  const receipt: CorpusCacheScoringReceipt = { schema: 1, policy: CORPUS_CACHE_ELIGIBILITY_POLICY, producer: producerIdentity(producer), scopeSha256: corpusCacheScopeSha256(scope), completedAt: new Date().toISOString(), scorecard };
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, SCORING_RECEIPT), `${JSON.stringify(receipt)}\n`);
}
