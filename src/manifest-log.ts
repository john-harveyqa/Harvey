import { createHash } from "node:crypto";

// GitLab #3877. GitHub serves an artifact download by redirecting to storage that a cloud session's network
// policy refuses, while a job's log is served. So a publishing run of main also prints the staged manifest
// into its `verify` job log, and a reader that cannot download the artifact rebuilds it from those lines.
// The log is transport only: the bytes are used only when their SHA-256 is the digest GitHub records for
// the artifact, and every provenance check on that artifact then runs as for a downloaded one.

const MARKER = "test-deps-manifest-log";
const CHUNK = 4000;
/** 16 MB of base64, over ten times the 880 KB gzipped manifest of 2026-12-28. */
const MAX_CHUNKS = 4096;
const MAX_LOG_BYTES = 64 * 1024 * 1024;

const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

/** The log lines that carry `bytes`, each naming the whole file's SHA-256 and its place. Throws past the reader's bound. */
export function manifestLogLines(bytes: Buffer): string[] {
  const text = bytes.toString("base64");
  const total = Math.ceil(text.length / CHUNK);
  if (total > MAX_CHUNKS) throw new Error(`the staged manifest needs ${total} log lines, over the ${MAX_CHUNKS} a reader accepts`);
  const sha = sha256(bytes);
  return Array.from({ length: total }, (_, i) => `${MARKER} ${sha} ${i + 1}/${total} ${text.slice(i * CHUNK, (i + 1) * CHUNK)}`);
}

/** The file with SHA-256 `sha` rebuilt from a job log, or why the log does not hold it. */
function manifestBytesFromLog(log: string, sha: string): Buffer | { reason: string } {
  const prefix = `${MARKER} ${sha} `;
  const chunks = new Map<number, string>();
  let total = 0;
  for (const line of log.split("\n")) {
    const at = line.indexOf(prefix);
    if (at === -1) continue;
    const [place = "", data = ""] = line.slice(at + prefix.length).trimEnd().split(" ");
    const [index, of] = place.split("/").map(Number);
    if (!Number.isInteger(index) || !Number.isInteger(of) || of! < 1 || of! > MAX_CHUNKS || index! < 1 || index! > of!) continue;
    total = of!;
    chunks.set(index!, data);
  }
  if (total === 0) return { reason: `it prints no copy of the file with SHA-256 ${sha}` };
  const parts = Array.from({ length: total }, (_, i) => chunks.get(i + 1));
  if (parts.includes(undefined)) return { reason: `it holds ${chunks.size} of the ${total} lines of the file` };
  const bytes = Buffer.from(parts.join(""), "base64");
  return sha256(bytes) === sha ? bytes : { reason: `the lines it holds do not rebuild a file with SHA-256 ${sha}` };
}

async function boundedText(response: Response): Promise<string> {
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const part of response.body ?? []) {
    size += part.byteLength;
    if (size > MAX_LOG_BYTES) throw new Error(`the job log is over ${MAX_LOG_BYTES} bytes`);
    parts.push(part);
  }
  return Buffer.concat(parts).toString("utf8");
}

const ARTIFACT_ZIP = /^(https?:\/\/[^?#]+\/repos\/[\w.-]+\/[\w.-]+)\/actions\/artifacts\/(\d+)\/zip$/;

async function fromJobLog(base: typeof fetch, repo: string, id: string, init: RequestInit | undefined): Promise<Buffer | { reason: string }> {
  const read = async (path: string): Promise<Response> => {
    const response = await base(`${repo}/${path}`, init);
    if (!response.ok) throw new Error(`GET ${repo}/${path} returned HTTP ${response.status}`);
    return response;
  };
  const artifact = (await (await read(`actions/artifacts/${id}`)).json()) as { digest?: unknown; workflow_run?: { id?: unknown } | null };
  const sha = typeof artifact.digest === "string" ? /^sha256:([0-9a-f]{64})$/.exec(artifact.digest)?.[1] : undefined;
  const run = artifact.workflow_run?.id;
  if (!sha || typeof run !== "number") return { reason: `GitHub records no SHA-256 digest and run for artifact ${id}` };
  const listed = (await (await read(`actions/runs/${run}/jobs?per_page=100`)).json()) as { jobs?: Array<{ id?: unknown; name?: unknown }> };
  const job = listed.jobs?.find((candidate) => candidate.name === "verify")?.id;
  if (typeof job !== "number") return { reason: `run ${run} lists no \`verify\` job` };
  const bytes = manifestBytesFromLog(await boundedText(await read(`actions/jobs/${job}/logs`)), sha);
  return "reason" in bytes ? { reason: `the log of job ${job} of run ${run} is no copy: ${bytes.reason}` } : bytes;
}

/**
 * `base`, except that an artifact download which fails is answered from the uploading run's job log when
 * that log holds the recorded bytes. `note` is told which happened; a log that cannot answer leaves the
 * download's own failure as the result.
 */
export function withJobLogFallback(base: typeof fetch, note: (line: string) => void): typeof fetch {
  return async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    const match = ARTIFACT_ZIP.exec(url);
    if (!match) return base(input, init);
    let response: Response | undefined;
    let failure: unknown;
    try {
      response = await base(input, init);
      if (response.ok) return response;
    } catch (error) {
      failure = error;
    }
    const why = response ? `HTTP ${response.status}` : failure instanceof Error ? failure.message : String(failure);
    let copy: Buffer | { reason: string };
    try {
      copy = await fromJobLog(base, match[1]!, match[2]!, init);
    } catch (error) {
      copy = { reason: error instanceof Error ? error.message : String(error) };
    }
    if (Buffer.isBuffer(copy)) {
      note(`manifest-log: the download of artifact ${match[2]} failed (${why}); using the copy its run printed in the job log, whose SHA-256 is the artifact's recorded digest`);
      return new Response(new Uint8Array(copy), { status: 200 });
    }
    note(`manifest-log: the download of artifact ${match[2]} failed (${why}) and the job log gave no copy: ${copy.reason}`);
    if (response) return response;
    throw failure;
  };
}
