// GitLab #1378: inspect the COMPLETE object graph of a proposed history publication, including
// compressed blobs, before any ref leaves this machine. Migration review once relied on diff
// text, which never decodes a gzip or ZIP blob, and on commit subtraction, which does not show a blob
// is new. This module binds exact proposed refs, enumerates every reachable object, decodes
// gzip/ZIP payloads under explicit bounds, scans every textual payload with a pinned Gitleaks, and
// refuses anything left unclassified. It never prints a candidate value: findings are recorded by
// SHA-256 only, and the scanner's own output is withheld.
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { crc32, gunzipSync, inflateRawSync } from "node:zlib";

const run = promisify(execFile);
const sha256 = (bytes: Buffer | string): string => createHash("sha256").update(bytes).digest("hex");

interface InspectionBounds {
  /** Largest blob decoded or scanned; a larger blob is unsupported, never skipped silently. */
  maxBlobBytes: number;
  /** Largest output of any single decode step. */
  maxDecodedBytes: number;
  /** Sum of all decoded bytes across the publication. */
  maxTotalDecodedBytes: number;
  maxArchiveMembers: number;
  /** Nested container depth: a gzip inside a ZIP member is depth 2. */
  maxDepth: number;
  scannerTimeoutMs: number;
}

const DEFAULT_BOUNDS: InspectionBounds = Object.freeze({
  maxBlobBytes: 64 * 1024 * 1024,
  maxDecodedBytes: 64 * 1024 * 1024,
  maxTotalDecodedBytes: 512 * 1024 * 1024,
  maxArchiveMembers: 10_000,
  maxDepth: 3,
  scannerTimeoutMs: 600_000,
});

export interface ProposedRef { name: string; oid: string }
interface ScannerPin { path: string; version: string }
/** Narrow adjudication: one exact candidate in one exact original blob — never a path or rule. */
export interface Adjudication {
  candidateSha256: string;
  blobOid: string;
  ruleId: string;
  classification: "public-advisory-example" | "expired-signed-url" | "synthetic-fixture" | "non-credential";
  provenance: string;
  /** Required for expired-signed-url: the credential's own expiry, which must be in the past. */
  expiresAt?: string;
}

interface Payload { file: string; blobOid: string; chain: string[]; encoding: string; originalSha256: string; decodedSha256: string; bytes: number }
interface Candidate { candidateSha256: string; ruleId: string; blobOid: string; chain: string[]; decodedSha256: string; adjudication?: Omit<Adjudication, "candidateSha256" | "blobOid" | "ruleId"> }
interface InspectionReport {
  schema: 1;
  verdict: "publishable" | "refused";
  refusals: string[];
  refs: ProposedRef[];
  objects: { total: number; blobs: number; missing: string[] };
  payloads: Omit<Payload, "file">[];
  unsupported: { blobOid: string; chain: string[]; reason: string }[];
  scanner: { name: "gitleaks"; version: string; binarySha256: string } | null;
  candidates: Candidate[];
  bounds: InspectionBounds;
}

const OID = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
// Containers this module does not decode. Recording them keeps coverage claims honest.
const UNSUPPORTED_MAGIC: [string, Buffer][] = [
  ["bzip2", Buffer.from("BZh")],
  ["xz", Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])],
  ["zstd", Buffer.from([0x28, 0xb5, 0x2f, 0xfd])],
  ["7z", Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])],
  ["rar", Buffer.from("Rar!")],
];

async function git(repo: string, args: string[]): Promise<string> {
  return (await run("git", ["-C", repo, ...args], { maxBuffer: 1024 * 1024 * 1024, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", HOME: tmpdir() } })).stdout;
}

async function verifyRefs(repo: string, refs: readonly ProposedRef[]): Promise<string[]> {
  const refusals: string[] = [];
  for (const ref of refs) {
    let actual = "";
    try { actual = (await git(repo, ["rev-parse", "--verify", "--quiet", `${ref.name}^{object}`])).trim(); } catch { /* reported below */ }
    if (actual !== ref.oid) refusals.push(`proposed ref ${ref.name} resolves to ${actual || "nothing"}, not bound ${ref.oid}`);
  }
  return refusals;
}

/** Streams `git cat-file --batch` so every blob is read exactly once, whatever the history size. */
function readObjects(repo: string, oids: readonly string[], onObject: (oid: string, type: string, body: Buffer | null) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn("git", ["-C", repo, "cat-file", "--batch"], { stdio: ["pipe", "pipe", "ignore"], env: { PATH: process.env.PATH ?? "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", HOME: tmpdir() } });
    // Chunks are joined only once an object is complete, so a large blob is copied once, not per chunk.
    let parts: Buffer[] = [];
    let buffered = 0;
    let want: { oid: string; type: string; size: number } | null = null;
    let answered = 0;
    const flat = (): Buffer => { if (parts.length !== 1) parts = [Buffer.concat(parts)]; return parts[0]!; };
    child.stdout.on("data", (chunk: Buffer) => {
      parts.push(chunk);
      buffered += chunk.length;
      for (;;) {
        if (!want) {
          const pending = flat();
          const end = pending.indexOf(0x0a);
          if (end < 0) return;
          const header = pending.subarray(0, end).toString("utf8").split(" ");
          parts = [pending.subarray(end + 1)];
          buffered = parts[0]!.length;
          if (header[1] === "missing") { answered++; onObject(header[0]!, "missing", null); continue; }
          want = { oid: header[0]!, type: header[1]!, size: Number(header[2]) };
        }
        if (buffered < want.size + 1) return;
        const pending = flat();
        answered++;
        onObject(want.oid, want.type, want.type === "blob" ? Buffer.from(pending.subarray(0, want.size)) : null);
        parts = [pending.subarray(want.size + 1)];
        buffered = parts[0]!.length;
        want = null;
      }
    });
    child.once("error", reject);
    child.once("close", (code) => (code === 0 && want === null && buffered === 0 && answered === oids.length ? resolve() : reject(new Error(`git cat-file --batch exited ${code} with an incomplete object stream`))));
    // A git that dies before reading every id makes the write an unhandled EPIPE; the close status decides (GitLab #2423).
    child.stdin.on("error", () => {});
    child.stdin.end(oids.map((oid) => `${oid}\n`).join(""));
  });
}

function isText(bytes: Buffer): boolean {
  return !bytes.subarray(0, 8192).includes(0);
}

/** One ZIP archive's members. Throws on encryption, truncation, a bad CRC or a bound breach. */
function zipMembers(bytes: Buffer, bounds: InspectionBounds): { name: string; method: number; data: Buffer }[] {
  const eocd = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0 || eocd + 22 > bytes.length) throw new Error("truncated ZIP: no end-of-central-directory record");
  const count = bytes.readUInt16LE(eocd + 10);
  if (count === 0xffff || bytes.readUInt32LE(eocd + 16) === 0xffffffff) throw new Error("unsupported ZIP64 archive");
  if (count > bounds.maxArchiveMembers) throw new Error(`ZIP member bound breached: ${count} > ${bounds.maxArchiveMembers}`);
  const members: { name: string; method: number; data: Buffer }[] = [];
  let at = bytes.readUInt32LE(eocd + 16);
  for (let index = 0; index < count; index++) {
    if (at + 46 > bytes.length || bytes.readUInt32LE(at) !== 0x02014b50) throw new Error("truncated ZIP central directory");
    const flags = bytes.readUInt16LE(at + 8), method = bytes.readUInt16LE(at + 10), crc = bytes.readUInt32LE(at + 16);
    const compressed = bytes.readUInt32LE(at + 20), size = bytes.readUInt32LE(at + 24);
    const nameLength = bytes.readUInt16LE(at + 28), extraLength = bytes.readUInt16LE(at + 30), commentLength = bytes.readUInt16LE(at + 32), local = bytes.readUInt32LE(at + 42);
    const name = bytes.subarray(at + 46, at + 46 + nameLength).toString("utf8");
    at += 46 + nameLength + extraLength + commentLength;
    if (flags & 0x1) throw new Error(`encrypted ZIP member ${JSON.stringify(name)}`);
    if (size > bounds.maxDecodedBytes) throw new Error(`decompression bound breached: ZIP member ${JSON.stringify(name)} declares ${size} bytes`);
    if (local + 30 > bytes.length || bytes.readUInt32LE(local) !== 0x04034b50) throw new Error(`truncated ZIP member ${JSON.stringify(name)}`);
    const start = local + 30 + bytes.readUInt16LE(local + 26) + bytes.readUInt16LE(local + 28);
    if (start + compressed > bytes.length) throw new Error(`truncated ZIP member ${JSON.stringify(name)}`);
    const raw = bytes.subarray(start, start + compressed);
    if (method !== 0 && method !== 8) { members.push({ name, method, data: raw }); continue; }
    const data = method === 0 ? Buffer.from(raw) : inflateRawSync(raw, { maxOutputLength: bounds.maxDecodedBytes });
    if (data.length !== size || crc32(data) !== crc) throw new Error(`ZIP member ${JSON.stringify(name)} failed its size/CRC check`);
    members.push({ name, method, data });
  }
  return members;
}

export async function inspectHistoryPublication(options: {
  repo: string;
  refs: readonly ProposedRef[];
  scanner: ScannerPin;
  adjudications?: readonly Adjudication[];
  bounds?: Partial<InspectionBounds>;
  now?: Date;
}): Promise<InspectionReport> {
  const bounds: InspectionBounds = { ...DEFAULT_BOUNDS, ...options.bounds };
  const report: InspectionReport = { schema: 1, verdict: "refused", refusals: [], refs: [...options.refs], objects: { total: 0, blobs: 0, missing: [] }, payloads: [], unsupported: [], scanner: null, candidates: [], bounds };
  const refuse = (reason: string) => { report.refusals.push(reason); return report; };
  if (options.refs.length === 0) return refuse("no proposed refs were bound");
  for (const ref of options.refs) if (!OID.test(ref.oid) || !ref.name) return refuse(`proposed ref ${JSON.stringify(ref.name)} is not bound to an exact object id`);
  report.refusals.push(...await verifyRefs(options.repo, options.refs));
  if (report.refusals.length) return report;

  // The complete reachable graph of the proposed refs — nothing is subtracted for being reachable
  // from refs already published, because a published commit does not make a blob reviewed.
  const listed = (await git(options.repo, ["rev-list", "--objects", "--no-object-names", "--missing=print", ...options.refs.map((ref) => ref.oid)])).split("\n").filter(Boolean);
  report.objects.missing.push(...listed.filter((line) => line.startsWith("?")).map((line) => line.slice(1)));
  const present = [...new Set(listed.filter((line) => !line.startsWith("?")))];
  report.objects.total = present.length + report.objects.missing.length;

  const work = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-publication-inspection-")));
  const payloads: Payload[] = [];
  let decodedTotal = 0;
  const decode = (bytes: Buffer, blobOid: string, chain: string[], depth: number, originalSha256: string): void => {
    const unsupported = (reason: string) => { report.unsupported.push({ blobOid, chain, reason }); };
    const emit = (data: Buffer, encoding: string) => {
      const file = join(work, `${payloads.length}.payload`);
      writeFileSync(file, data);
      payloads.push({ file, blobOid, chain, encoding, originalSha256, decodedSha256: sha256(data), bytes: data.length });
    };
    if (bytes.length > bounds.maxBlobBytes) return unsupported(`payload of ${bytes.length} bytes exceeds the ${bounds.maxBlobBytes}-byte inspection bound`);
    const magic = bytes.length >= 4 ? bytes.readUInt32LE(0) : -1;
    const container = bytes[0] === 0x1f && bytes[1] === 0x8b ? "gzip" : magic === 0x04034b50 || magic === 0x06054b50 ? "zip" : undefined;
    if (!container) {
      const other = UNSUPPORTED_MAGIC.find(([, magic]) => bytes.subarray(0, magic.length).equals(magic));
      if (other) return unsupported(`${other[0]} container is not decoded by this inspection`);
      emit(bytes, isText(bytes) ? "text" : "binary-raw");
      return;
    }
    if (depth >= bounds.maxDepth) return unsupported(`${container} nested beyond the depth bound of ${bounds.maxDepth}`);
    if (container === "gzip") {
      let data: Buffer;
      // gunzipSync verifies each member's CRC/size trailer and throws on truncation (both cut
      // directions are pinned in the test file).
      try { data = gunzipSync(bytes, { maxOutputLength: bounds.maxDecodedBytes }); } catch (error) { throw new Error(`gzip decode failed in ${blobOid}${chain.length ? ` (${chain.join(" > ")})` : ""}: ${(error as Error).message}`); }
      decodedTotal += data.length;
      if (decodedTotal > bounds.maxTotalDecodedBytes) throw new Error(`total decompression bound breached at ${blobOid}`);
      decode(data, blobOid, [...chain, "gzip"], depth + 1, originalSha256);
      return;
    }
    let members: ReturnType<typeof zipMembers>;
    try { members = zipMembers(bytes, bounds); } catch (error) { throw new Error(`ZIP decode failed in ${blobOid}${chain.length ? ` (${chain.join(" > ")})` : ""}: ${(error as Error).message}`); }
    for (const member of members) {
      if (member.method !== 0 && member.method !== 8) { unsupported(`ZIP member ${JSON.stringify(member.name)} uses compression method ${member.method}`); continue; }
      decodedTotal += member.data.length;
      if (decodedTotal > bounds.maxTotalDecodedBytes) throw new Error(`total decompression bound breached at ${blobOid}`);
      decode(member.data, blobOid, [...chain, `zip:${member.name}`], depth + 1, originalSha256);
    }
  };

  try {
    await readObjects(options.repo, present, (oid, type, body) => {
      if (type === "missing") { report.objects.missing.push(oid); return; }
      if (type !== "blob" || !body) return;
      report.objects.blobs++;
      try { decode(body, oid, [], 0, sha256(body)); } catch (error) { report.refusals.push((error as Error).message); }
    });
    if (report.objects.missing.length) report.refusals.push(`${report.objects.missing.length} reachable object(s) are unavailable; publication stays offline until they are recovered`);
    if (report.unsupported.length) report.refusals.push(`${report.unsupported.length} payload(s) use an encoding this inspection cannot decode; coverage is not complete`);
    report.payloads = payloads.map(({ blobOid, chain, encoding, originalSha256, decodedSha256, bytes }) => ({ blobOid, chain, encoding, originalSha256, decodedSha256, bytes }));

    const scanned = await scan(work, payloads, options.scanner, bounds);
    if ("failure" in scanned) report.refusals.push(scanned.failure);
    else {
      report.scanner = scanned.identity;
      const now = (options.now ?? new Date()).getTime();
      for (const candidate of scanned.candidates) {
        const ruling = options.adjudications?.find((row) => row.candidateSha256 === candidate.candidateSha256 && row.blobOid === candidate.blobOid && row.ruleId === candidate.ruleId);
        if (ruling && ruling.provenance.trim().length >= 20 && (ruling.classification !== "expired-signed-url" || (ruling.expiresAt !== undefined && Date.parse(ruling.expiresAt) < now))) {
          report.candidates.push({ ...candidate, adjudication: { classification: ruling.classification, provenance: ruling.provenance, ...(ruling.expiresAt ? { expiresAt: ruling.expiresAt } : {}) } });
        } else {
          report.candidates.push(candidate);
          report.refusals.push(`unclassified ${candidate.ruleId} candidate ${candidate.candidateSha256} in blob ${candidate.blobOid}`);
        }
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  report.refusals.push(...await verifyRefs(options.repo, options.refs));
  report.verdict = report.refusals.length === 0 ? "publishable" : "refused";
  return report;
}

/**
 * The hash-bound adjudication is the only exemption path. Inline `gitleaks:allow` comments live in
 * the inspected bytes, so honouring them would let the payload exempt itself; a `.gitleaksignore`
 * would be read from the process cwd by default, so the ignore path and cwd are pinned to the
 * report's empty temp dir. Payload files in `dir` are written under numbered names, never `.gitleaks.toml`.
 */
function scannerArgs(dir: string, reportPath: string, emptyDir: string): string[] {
  return ["dir", dir, "--no-banner", "--exit-code", "0", "--ignore-gitleaks-allow", "--gitleaks-ignore-path", emptyDir, "--report-format", "json", "--report-path", reportPath];
}

async function scan(dir: string, payloads: readonly Payload[], pin: ScannerPin, bounds: InspectionBounds): Promise<{ failure: string } | { identity: NonNullable<InspectionReport["scanner"]>; candidates: Omit<Candidate, "adjudication">[] }> {
  // A scrubbed environment: GITLEAKS_CONFIG or a stray config must not change the pinned rules.
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir };
  let version: string;
  try { version = (await run(pin.path, ["version"], { env, timeout: 30_000 })).stdout.trim(); } catch (error) { return { failure: `scanner identity could not be read: ${(error as Error).message.split("\n")[0]}` }; }
  if (version !== pin.version) return { failure: `scanner identity ${JSON.stringify(version)} is not the pinned ${JSON.stringify(pin.version)}` };
  const identity = { name: "gitleaks" as const, version, binarySha256: sha256(readFileSync(pin.path)) };
  // The report holds raw values so each can be hashed; it lives in its own temp dir, is never
  // echoed, and is removed before this function returns. Scanner stdout/stderr are discarded.
  const reportDir = mkdtempSync(join(tmpdir(), "harvey-publication-report-"));
  try {
    const reportPath = join(reportDir, "report.json");
    try {
      await run(pin.path, scannerArgs(dir, reportPath, reportDir), { cwd: reportDir, env, timeout: bounds.scannerTimeoutMs, maxBuffer: 64 * 1024 * 1024 });
    } catch (error) { return { failure: `scanner failed (${(error as { code?: unknown }).code ?? "error"}); its output is withheld because it can quote candidate values` }; }
    let findings: { RuleID?: unknown; File?: unknown; Secret?: unknown }[];
    try {
      findings = JSON.parse(readFileSync(reportPath, "utf8"));
      if (!Array.isArray(findings)) throw new Error("not an array");
    } catch { return { failure: "scanner report missing or unreadable" }; }
    const byFile = new Map(payloads.map((payload) => [payload.file, payload]));
    const candidates: Omit<Candidate, "adjudication">[] = [];
    for (const finding of findings) {
      const payload = typeof finding.File === "string" ? byFile.get(finding.File) : undefined;
      if (!payload || typeof finding.RuleID !== "string" || typeof finding.Secret !== "string") return { failure: "scanner reported a finding outside the inspected payloads or without a rule and value" };
      candidates.push({ candidateSha256: sha256(`${finding.RuleID}\0${finding.Secret}`), ruleId: finding.RuleID, blobOid: payload.blobOid, chain: payload.chain, decodedSha256: payload.decodedSha256 });
    }
    return { identity, candidates };
  } finally {
    rmSync(reportDir, { recursive: true, force: true });
  }
}
