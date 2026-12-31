// GitLab #2724: the acceptance gate for a GitHub pull request whose issues are on GitLab. After the move to
// GitHub (GitLab #2721) the change is a pull request on GitHub and every issue it names is a GitLab issue, so
// neither existing mode reads the whole: `--forge gitlab` reads a GitLab MR, `--forge github` reads GitHub issues.
// This module is the GitHub half and the host rule; the GitLab half is the unchanged src/acceptance-gitlab.ts
// tracker, served over HTTP here because a GitHub runner has no `glab`. Read-only on both hosts.
//
// THE HOST RULE. On GitHub a bare `#N` links to GitHub's own issue or pull request N, and so does `GitLab #N`
// with a space; `GitLab#N` with no space is left as text (MEASURED 2026-12-09 through GitHub's Markdown API in
// the context of john-harveyqa/Harvey: `ACCEPTANCE #1.1`, `ACCEPTANCE GitLab #1.1` and `gitlab:#1` linked
// pull request 1; `ACCEPTANCE GitLab#1.1`, `follow-up: GitLab#1` and `refs GitLab#1` did not). So in a pull
// request body every issue number in a grammar line (ACCEPTANCE, `remainder:`, `follow-up:`) is written
// `GitLab#N`, a number inside a backtick code span excepted, and a closing keyword is refused outright: GitHub
// acts on `Closes #N` against its own N. The gate rewrites `GitLab#N` to the `#N` the shared parser reads and
// fails every grammar line that still carries another `#N`.
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { checkAcceptance, pageNotes, parseBody, type EvidenceWorld, type IssueRecord, type LinkedChange } from "./acceptance-conservation.js";
import { dispositionedIssues, gateRetryBudget, GitLabReadError, type GlabApi, type GlabResult } from "./acceptance-gitlab.js";
import { fetchTransportFailure, retryOnRateLimitAsync, type RateLimitHooks, type RetrySource } from "./rate-limit-retry.js";

/** The venue label checkAcceptance gives the body under test; a parse error from any other venue quotes GitLab text. */
const BODY_VENUE = "the PR body";

/** `GitLab#N` and `GitLab #N`, so the second still parses and is then refused rather than dropped unread. */
const QUALIFIED = /\bGitLab\s*#(?=\d)/gi;

interface HostedBody {
  /** The body with `GitLab#N` rewritten to `#N`, and each refused grammar line blanked so nothing counts it. */
  body: string;
  /** One sentence per refused line. A non-empty list fails the gate. */
  problems: string[];
}

/** Every `#N` on a line that is not written `GitLab#N`, outside backtick code spans (GitHub does not link inside code). */
function unqualified(line: string): string[] {
  const text = line.replace(/(`+)[\s\S]*?\1/g, (span) => " ".repeat(span.length));
  const out: string[] = [];
  for (const m of text.matchAll(/#\d+/g)) {
    if (!/GitLab$/i.test(text.slice(0, m.index))) out.push(m[0]);
  }
  return out;
}

/**
 * A GitHub pull request body as the shared parser reads it. Only lines the parser counts (visible, outside
 * fences and HTML comments) are held to the host rule; a counted line with an unqualified number is refused and
 * blanked, so its number is never read as a GitLab issue. Line numbers are kept.
 */
export function gitLabReferencesOnGitHub(raw: string): HostedBody {
  const rawLines = raw.replace(/\r\n/g, "\n").split("\n");
  const lines = rawLines.map((l) => l.replace(QUALIFIED, "#"));
  const problems: string[] = [];
  const parsed = parseBody(lines.join("\n"));
  const counted = new Set([...parsed.dispositions, ...parsed.noCriteria, ...parsed.remainders].map((d) => d.line));
  for (const line of [...counted].sort((a, b) => a - b)) {
    const bare = unqualified(rawLines[line - 1]!);
    if (bare.length === 0) continue;
    problems.push(`${BODY_VENUE}, line ${line}: ${bare.join(", ")} is not written GitLab#N. On GitHub a bare #N (and GitLab #N with a space) links to GitHub's own issue or pull request N, so the line is ambiguous and NOT counted; write each issue as GitLab#N (GitLab #2724): ${rawLines[line - 1]!.trim()}`);
    lines[line - 1] = "";
  }
  // Read off the raw text: a closing keyword followed by a GitLab#N is not one GitHub acts on.
  for (const close of parseBody(raw).closes) {
    problems.push(`${BODY_VENUE}: closing reference ${close.ref} is refused: GitHub would close its own ${close.ref} on merge, not the GitLab issue. Write \`refs GitLab#N\` and an ACCEPTANCE GitLab#N line instead (GitLab #2724)`);
  }
  return { body: lines.join("\n"), problems };
}

/**
 * A GET that answers status and text. The CLI passes `httpGet`; tests serve fixtures. With `maxBytes`, a 200 answers
 * its body as `bytes`, and a longer body than that throws.
 */
export type HttpGet = (url: string, headers: Record<string, string>, maxBytes?: number) => Promise<{ status: number; text: string; bytes?: Buffer; retryAfter?: string }>;

const TIMEOUT_MS = 30_000;
/** For the head's archive (45 MB, 4 s measured 2026-12-30), the one large body this module reads. */
const ARCHIVE_TIMEOUT_MS = 120_000;

/** The one network read of this module: Harvey's own GitHub pull requests and GitLab issues, never a target. */
export const httpGet: HttpGet = async (url, headers, maxBytes) => {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(maxBytes === undefined ? TIMEOUT_MS : ARCHIVE_TIMEOUT_MS) });
  const retryAfter = response.headers.get("retry-after");
  const answer = { status: response.status, ...(retryAfter === null ? {} : { retryAfter }) };
  if (maxBytes === undefined || response.status !== 200) return { ...answer, text: await response.text() };
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.length;
    if (size > maxBytes) throw new GitHubReadError(`the archive is over ${maxBytes} bytes; refusing to read it`);
    chunks.push(chunk);
  }
  return { ...answer, text: "", bytes: Buffer.concat(chunks) };
};

const retryAfterLine = (value: string | undefined): string => (value !== undefined && /^\d+$/.test(value) ? `\nretry-after: ${value}` : "");

/**
 * `glab api <path>` over HTTP, answering as glab does: exit 0 with the body, or exit 1 with the body and the stderr
 * line `glab: HTTP <status>`, followed by a `retry-after:` line when GitLab sent that header. GitLab's own `message`
 * is never copied there (GitLab #3733): the hosted gate prints stderr into a public log, so a `retry-after` value is
 * copied only when it is all digits (GitLab #3899). The one exception to the message rule is the
 * fixed not-found line isGitLabNotFound reads (MEASURED 2026-12-06 in src/acceptance-gitlab.ts). A transport failure
 * throws GitLabReadError, carrying `transport` when retryingGitLabRead may read again (GitLab #3725).
 */
export function gitLabHttp(get: HttpGet, base: string, token: string | undefined): (path: string) => Promise<GlabResult> {
  // Bearer, which GitLab accepts for a personal or project token and for the OAuth token glab's login stores (src/cli/test-deps.ts).
  const headers: Record<string, string> = { Accept: "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  return async (path) => {
    let r: Awaited<ReturnType<HttpGet>>;
    try {
      r = await get(`${base.replace(/\/+$/, "")}/${path}`, headers);
    } catch (e) {
      const transport = fetchTransportFailure(e);
      throw Object.assign(new GitLabReadError(`GET ${path} on GitLab failed: ${transport ?? (e instanceof Error ? e.name : "error")}`), { transport });
    }
    if (r.status >= 200 && r.status < 300) return { status: 0, stdout: r.text, stderr: "" };
    let notFound = false;
    try {
      notFound = r.status === 404 && (JSON.parse(r.text) as { message?: unknown }).message === "404 Not found";
    } catch { /* a body that is not JSON keeps the status line */ }
    const line = notFound ? "404 Not found (HTTP 404)" : `HTTP ${r.status}`;
    return { status: 1, stdout: r.text, stderr: `glab: ${line}${retryAfterLine(r.retryAfter)}` };
  };
}

/** Thrown by a cache-served GlabApi for a path not read yet; `settle` reads it and runs the computation again. */
class PendingRead extends Error {
  constructor(readonly path: string) {
    super(`GitLab path ${path} not read yet`);
  }
}

const MAX_READS = 2000;

/** The largest head test file whose titles are read. */
const MAX_TEST_BYTES = 1024 * 1024;

/** The head's archive, compressed and unpacked: 45 MB and 148 MB measured 2026-12-30. */
const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const MAX_TAR_BYTES = 512 * 1024 * 1024;

/** Thrown by a title lookup that needs the head's other test files; `settle` reads them and scores again. */
class PendingTest extends Error {}

/**
 * The titles of the `wanted` test files in a gzipped tar of the head, by git blob id. Entry names are ignored and
 * nothing is written: a title is taken only from bytes that hash to a blob id the head's git tree names for a test
 * file, so an entry that is not that file adds nothing. An archive that does not read to its end marker throws.
 */
function titlesInArchive(archive: Buffer, wanted: ReadonlySet<string>): Map<string, string[]> {
  const unreadable = new GitHubReadError(`the head's archive is not a readable gzipped tar of at most ${MAX_TAR_BYTES} bytes; refusing to check evidence against it`);
  let tar: Buffer;
  try {
    tar = gunzipSync(archive, { maxOutputLength: MAX_TAR_BYTES });
  } catch {
    throw unreadable;
  }
  const found = new Map<string, string[]>();
  for (let at = 0; ; ) {
    const header = tar.subarray(at, at + 512);
    if (header.length < 512) throw unreadable;
    if (header.every((b) => b === 0)) return found;
    const octal = header.toString("latin1", 124, 136).replace(/[\0 ]+$/, "");
    const size = /^[0-7]+$/.test(octal) ? Number.parseInt(octal, 8) : Number.NaN;
    const end = at + 512 + size;
    if (!(end <= tar.length)) throw unreadable;
    const regular = header[156] === 0x30 || header[156] === 0;
    if (regular && size <= MAX_TEST_BYTES) {
      const data = tar.subarray(at + 512, end);
      const blob = gitBlobId(data);
      if (wanted.has(blob)) found.set(blob, testTitles(data.toString("utf8")));
    }
    at += 512 + Math.ceil(size / 512) * 512;
  }
}

/**
 * The synchronous GlabApi the tracker and checkAcceptance call, over an asynchronous reader. The computation is
 * pure, so it is run again after each missing path is read, until it completes with every read it needs served
 * from the cache. More than MAX_READS reads stops the run rather than scoring a partial read.
 */
export function asyncGitLab(read: (path: string) => Promise<GlabResult>, maxReads = MAX_READS): { api: GlabApi; settle: <T>(compute: () => T) => Promise<T> } {
  const cache = new Map<string, GlabResult>();
  const api: GlabApi = (path) => {
    const hit = cache.get(path);
    if (hit === undefined) throw new PendingRead(path);
    return hit;
  };
  const settle = async <T>(compute: () => T): Promise<T> => {
    for (;;) {
      try {
        return compute();
      } catch (e) {
        if (!(e instanceof PendingRead) || cache.has(e.path)) throw e;
        if (cache.size >= maxReads) throw new GitLabReadError(`more than ${maxReads} GitLab reads; refusing a partial read`);
        cache.set(e.path, await read(e.path));
      }
    }
  };
  return { api, settle };
}

export class GitHubReadError extends Error {}

interface PullRequestSnapshot {
  head: string;
  body: string;
  /** The merge time in ms, or undefined while the pull request is not merged. */
  mergedAt?: number;
}

/**
 * The GitHub answers read again (GitLab #3884): 502, 503, 504 and the transport failures fetchTransportFailure names.
 * A 500, a 4xx, GitHub's rate limits (403 or 429, which were not measured), a refused connection and a DNS failure
 * end the run at once.
 */
const RETRIED_GITHUB_STATUSES: ReadonlySet<number> = new Set([502, 503, 504]);

const GITHUB: RetrySource = {
  host: "GitHub",
  retried: (failure) => {
    const { status, transport } = failure as { status?: number; transport?: string };
    if (status !== undefined && RETRIED_GITHUB_STATUSES.has(status)) return `HTTP ${status}`;
    return transport === undefined ? undefined : `nothing (${transport})`;
  },
};

type GitHubRetry = Omit<RateLimitHooks, "sleep" | "source"> & { sleep?: (seconds: number) => Promise<void> };

const wait = (seconds: number): Promise<void> => new Promise((done) => setTimeout(done, seconds * 1000));

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** Reads one repository's pull requests through the REST API. Every read is a GET, retried as GITHUB says. */
export function gitHubPulls(get: HttpGet, api: string, repo: string, token: string | undefined, retry: GitHubRetry = { budget: gateRetryBudget(), onRetry: (s, answer) => console.error(`GitHub answered ${answer}; retrying in ${s} s`) }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new GitHubReadError(`--github-repo must be owner/name, got ${JSON.stringify(repo)}`);
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harvey-acceptance",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  const base = `${api.replace(/\/+$/, "")}/repos/${repo}`;
  const hooks = { ...retry, sleep: retry.sleep ?? wait, source: GITHUB };
  const read = async (path: string, maxBytes?: number) => {
    let r: Awaited<ReturnType<HttpGet>>;
    try {
      r = await get(`${base}${path}`, headers, maxBytes);
    } catch (e) {
      if (e instanceof GitHubReadError) throw e;
      const transport = fetchTransportFailure(e);
      throw Object.assign(new GitHubReadError(`GET ${path} on GitHub failed: ${transport ?? (e instanceof Error ? e.name : "error")}`), { transport });
    }
    if (r.status === 200) return r;
    // The header is carried only where the back-off reads it, so a failure that ends the run at once names status and path.
    const after = RETRIED_GITHUB_STATUSES.has(r.status) ? retryAfterLine(r.retryAfter) : "";
    throw Object.assign(new GitHubReadError(`GET ${path} on GitHub answered HTTP ${r.status}${after}`), { status: r.status });
  };
  const retried = (path: string, maxBytes?: number) =>
    retryOnRateLimitAsync(() => read(path, maxBytes), `GET ${path} on GitHub`, hooks).catch((e: unknown) => {
      throw e instanceof GitHubReadError || !(e instanceof Error) ? e : new GitHubReadError(e.message);
    });
  const json = async (path: string): Promise<unknown> => {
    const r = await retried(path);
    try {
      return JSON.parse(r.text);
    } catch {
      throw new GitHubReadError(`GET ${path} on GitHub returned output that is not JSON (${r.text.length} bytes)`);
    }
  };
  const snapshot = (raw: unknown, what: string): PullRequestSnapshot & { number: number } => {
    const head = isRecord(raw) && isRecord(raw.head) ? raw.head.sha : undefined;
    if (!isRecord(raw) || typeof raw.number !== "number" || typeof head !== "string" || !/^[a-f0-9]{40}$/i.test(head)
      || !(typeof raw.body === "string" || raw.body === null) || !(typeof raw.merged_at === "string" || raw.merged_at === null || raw.merged_at === undefined)) {
      throw new GitHubReadError(`${what} returned no number, 40-character head sha, body or merged_at`);
    }
    const merged = typeof raw.merged_at === "string" ? Date.parse(raw.merged_at) : Number.NaN;
    return { number: raw.number, head: head.toLowerCase(), body: raw.body ?? "", ...(Number.isFinite(merged) ? { mergedAt: merged } : {}) };
  };
  return {
    /** Never cached: the CLI reads it before and after scoring to catch an edit in between. */
    pullRequest: async (n: number): Promise<PullRequestSnapshot> => {
      const pr = snapshot(await json(`/pulls/${n}`), `pull request #${n}`);
      if (pr.number !== n) throw new GitHubReadError(`pull request #${n} answered as #${pr.number}`);
      return pr;
    },
    /** Every merged pull request, every page: a short page ends the read, a 51st page stops the run. */
    mergedPullRequests: async (): Promise<(PullRequestSnapshot & { number: number })[]> => {
      const out = new Map<number, PullRequestSnapshot & { number: number }>();
      for (let page = 1; page <= 50; page++) {
        const rows = await json(`/pulls?state=closed&sort=created&direction=asc&per_page=100&page=${page}`);
        if (!Array.isArray(rows)) throw new GitHubReadError(`closed pull requests page ${page} is not a list`);
        for (const row of rows) {
          const pr = snapshot(row, `a closed pull request on page ${page}`);
          if (pr.mergedAt !== undefined) out.set(pr.number, pr);
        }
        if (rows.length < 100) return [...out.values()];
      }
      throw new GitHubReadError("more than 50 pages of closed pull requests; refusing a partial read");
    },
    /** The commit `head` forked from `base` at; throws where GitHub names none. */
    mergeBase: async (base: string, head: string): Promise<string> => {
      const compared = await json(`/compare/${base}...${head}?per_page=1`);
      const sha = isRecord(compared) && isRecord(compared.merge_base_commit) ? compared.merge_base_commit.sha : undefined;
      if (typeof sha !== "string" || !/^[a-f0-9]{40}$/.test(sha)) throw new GitHubReadError(`no merge base of ${base} and ${head}; refusing to judge what the head adds without one`);
      return sha;
    },
    /**
     * One file at a commit or branch, read as data, or undefined where it holds no such path. The blob id comes
     * first and `text` reads the bytes only when asked, so two refs that hold the same file cost no download.
     */
    fileAt: async (ref: string, path: string): Promise<{ sha: string; text: () => Promise<string> } | undefined> => {
      let file: unknown;
      try {
        file = await json(`/contents/${path}?ref=${ref}`);
      } catch (e) {
        if ((e as { status?: number }).status === 404) return undefined;
        throw e;
      }
      if (!isRecord(file) || typeof file.sha !== "string" || !/^[a-f0-9]{40}$/.test(file.sha)) throw new GitHubReadError(`${path} at ${ref} has no blob id; refusing to read it`);
      const sha = file.sha;
      return {
        sha,
        // The contents route leaves out a file over 1 MB; the blob route holds up to 100 MB.
        text: async () => {
          const blob = await json(`/git/blobs/${sha}`);
          if (!isRecord(blob) || blob.encoding !== "base64" || typeof blob.content !== "string") throw new GitHubReadError(`${path} at ${ref} has no base64 content; refusing to judge it unread`);
          return Buffer.from(blob.content, "base64").toString("utf8");
        },
      };
    },
    /**
     * What `met` evidence is checked against: the pull request's head, read as data. In GitHub Actions the gate
     * runs the default branch's code (.github/workflows/acceptance.yml), so the checkout holds main's tree and not
     * the files the pull request adds. Paths and top-level entries come from the head's git tree, scripts from its
     * package.json, and test names from the head's test files. `checkout` holds the titles of the checkout's test
     * files by git blob id: a head file with one of those ids has the same bytes, so its titles are known with no
     * request. The other head test files are read from the head's archive, one request however many they are (GitLab
     * #4026), only when scoring asks for a title none of the known ones match. `settle` runs the scoring through it.
     */
    evidenceAt: async (head: string, checkout: ReadonlyMap<string, readonly string[]>): Promise<EvidenceWorld & { settle: <T>(score: () => Promise<T>) => Promise<T> }> => {
      if (!/^[a-f0-9]{40}$/.test(head)) throw new GitHubReadError(`evidence needs a 40-character head sha, got ${JSON.stringify(head)}`);
      const tree = await json(`/git/trees/${head}?recursive=1`);
      if (!isRecord(tree) || !Array.isArray(tree.tree) || tree.truncated !== false) throw new GitHubReadError(`the git tree of ${head} is missing or truncated; refusing to check evidence against part of it`);
      const paths = new Set<string>();
      const testBlobs = new Map<string, string>();
      for (const e of tree.tree) {
        if (!isRecord(e) || typeof e.path !== "string") continue;
        paths.add(e.path);
        // A symlink (mode 120000) holds a path, not tests, and the archive carries no content for it.
        if (!TEST_FILE.test(e.path) || e.type === "tree" || e.type === "commit" || e.mode === "120000") continue;
        if (typeof e.sha !== "string" || !/^[a-f0-9]{40}$/.test(e.sha)) throw new GitHubReadError(`the git tree of ${head} names no blob id for ${e.path}; refusing to check evidence without it`);
        if (!checkout.has(e.sha) && !(typeof e.size === "number" && e.size <= MAX_TEST_BYTES)) throw new GitHubReadError(`${e.path} at ${head} is over 1 MB, or the git tree names no size for it; refusing to read it`);
        testBlobs.set(e.sha, e.path);
      }
      const unread = [...testBlobs].filter(([blob]) => !checkout.has(blob));
      const decode = (file: unknown, what: string): string => {
        if (!isRecord(file) || file.encoding !== "base64" || typeof file.content !== "string") throw new GitHubReadError(`${what} at ${head} has no base64 content (a file over 1 MB, or not a file); refusing to check evidence without it`);
        return Buffer.from(file.content, "base64").toString("utf8");
      };
      const testNames = new Set<string>();
      for (const blob of testBlobs.keys()) for (const t of checkout.get(blob) ?? []) testNames.add(t);
      /** The differing test files the archive did not carry byte for byte; undefined until it is read. */
      let missing: string[] | undefined;
      const readArchive = async (): Promise<void> => {
        const r = await retried(`/tarball/${head}`, MAX_ARCHIVE_BYTES);
        if (r.bytes === undefined) throw new GitHubReadError(`GET /tarball/${head} on GitHub returned no bytes`);
        const found = titlesInArchive(r.bytes, new Set(unread.map(([blob]) => blob)));
        for (const titles of found.values()) for (const t of titles) testNames.add(t);
        missing = unread.filter(([blob]) => !found.has(blob)).map(([, path]) => path);
      };
      const settle = async <T>(score: () => Promise<T>): Promise<T> => {
        for (;;) {
          try {
            return await score();
          } catch (e) {
            if (!(e instanceof PendingTest)) throw e;
            await readArchive();
          }
        }
      };
      const text = async (path: string): Promise<string> => decode(await json(`/contents/${path}?ref=${head}`), path);
      let scripts: unknown;
      try {
        scripts = (JSON.parse(await text("package.json")) as { scripts?: unknown }).scripts;
      } catch (e) {
        if (e instanceof GitHubReadError) throw e;
        throw new GitHubReadError(`package.json at ${head} is not JSON`);
      }
      const clean = (p: string): string => p.replace(/^\.\//, "").replace(/\/+$/, "");
      return {
        topLevelEntries: new Set([...paths].filter((p) => !p.includes("/") && !p.startsWith("."))),
        pathExists: (p) => paths.has(clean(p)),
        pathsAt: "at the pull request's head",
        scripts: new Set(isRecord(scripts) ? Object.keys(scripts) : []),
        testNames,
        moreTests: () => {
          if (missing === undefined) {
            if (unread.length > 0) throw new PendingTest("the head's other test files are not read yet");
          } else if (missing.length > 0) {
            throw new GitHubReadError(`a quoted test title was not found, and the archive of ${head} does not hold ${missing.length} of the head's test files byte for byte (${missing[0]}; a .gitattributes export or line-ending rule does this), so the head is not shown to lack it; cite a path or a command`);
          }
        },
        settle,
      };
    },
  };
}

/** A test file whose titles `met` evidence may name: one under src/, as the CLI's own walk reads. */
const TEST_FILE = /^src\/.*\.test\.ts$/;
// The leading run stays on its line: `\s*` crossed line ends, so a run of blank lines cost its length squared.
const TITLE = /^[^\S\n\r\u2028\u2029]*(?:it|test|describe)(?:\.\w+)?\(\s*"([^"]{8,})"/gm;

/** git's object id of a file's bytes. */
export function gitBlobId(bytes: Buffer): string {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

/** The `it`/`test`/`describe` titles of one test file, as `met` evidence may name them. */
export function testTitles(source: string): string[] {
  return [...source.matchAll(TITLE)].map((m) => m[1]!);
}

/**
 * The tracker's lookup with the merged GitHub pull requests that disposition the issue added as linked venues,
 * beside the merged GitLab MRs the tracker reads. GitLab's related_merge_requests never lists a GitHub pull
 * request, so without this an earlier pull request's line would be invisible and a duplicate would pass. Each
 * contributes, as a merged MR does, only its dispositions of this issue, ordered by merge time.
 */
export function withGitHubVenues(
  lookup: (issue: number, repo?: string) => IssueRecord | undefined,
  merged: readonly (PullRequestSnapshot & { number: number })[],
  repo: string,
  self: number,
): (issue: number, repo?: string) => IssueRecord | undefined {
  const venues = merged.filter((pr) => pr.number !== self).map((pr) => ({ pr, body: gitLabReferencesOnGitHub(pr.body).body }));
  return (issue, other) => {
    const record = lookup(issue, other);
    if (record === undefined) return undefined;
    const github: LinkedChange[] = venues
      .filter((v) => dispositionedIssues(v.body).some((d) => d.number === issue))
      .map((v) => ({ ref: `${repo}#${v.pr.number}`, body: v.body, dispositionsOnly: true, ...(v.pr.mergedAt === undefined ? {} : { order: v.pr.mergedAt }) }));
    return { ...record, linkedPrs: [...(record.linkedPrs ?? []), ...github] };
  };
}

/**
 * The head and action a pull_request or pull_request_target event names, bound to this repository and number, or
 * undefined off such an event. A pull request whose head branch lives in another repository (a fork) is refused:
 * the workflow hands this run a GitLab credential, and it serves branches of this repository only. So is one into a
 * branch other than the repository's default branch (522-S2-1): the token job runs only the default branch's code, and
 * the gate holds that line itself.
 */
export function eventHead(env: NodeJS.ProcessEnv, readFile: (path: string) => string, repo: string, pr: number): { head: string; action: string } | undefined {
  if (env.GITHUB_EVENT_NAME !== "pull_request" && env.GITHUB_EVENT_NAME !== "pull_request_target") return undefined;
  let event: unknown;
  try {
    event = JSON.parse(readFile(env.GITHUB_EVENT_PATH ?? ""));
  } catch {
    throw new GitHubReadError(`the ${env.GITHUB_EVENT_NAME} event cannot be read; refusing an acceptance verdict without its source head`);
  }
  const headRef = isRecord(event) && isRecord(event.pull_request) && isRecord(event.pull_request.head) ? event.pull_request.head : undefined;
  const head = headRef?.sha;
  const headRepo = headRef && isRecord(headRef.repo) ? headRef.repo.full_name : undefined;
  const name = isRecord(event) && isRecord(event.repository) ? event.repository.full_name : undefined;
  if (!isRecord(event) || event.number !== pr || typeof event.action !== "string" || typeof name !== "string" || name.toLowerCase() !== repo.toLowerCase() || typeof head !== "string" || !/^[a-f0-9]{40}$/i.test(head)) {
    throw new GitHubReadError(`the ${env.GITHUB_EVENT_NAME} event does not name this repository, pull request and source head; refusing an unbound acceptance verdict`);
  }
  if (typeof headRepo !== "string" || headRepo.toLowerCase() !== repo.toLowerCase()) {
    throw new GitHubReadError(`pull request #${pr} comes from ${typeof headRepo === "string" ? JSON.stringify(headRepo) : "a repository the event does not name"}, not ${repo}: this gate holds a GitLab credential and runs only for a branch of ${repo}. Push the branch to ${repo} and open the pull request from there.`);
  }
  const base = isRecord(event.pull_request) && isRecord(event.pull_request.base) ? event.pull_request.base.ref : undefined;
  const defaultBranch = isRecord(event.repository) ? event.repository.default_branch : undefined;
  if (typeof base !== "string" || typeof defaultBranch !== "string" || base !== defaultBranch) {
    throw new GitHubReadError(`pull request #${pr} targets ${typeof base === "string" ? JSON.stringify(base) : "a base branch the event does not name"}, not the default branch ${typeof defaultBranch === "string" ? JSON.stringify(defaultBranch) : "(the event does not name it)"}: this gate holds a GitLab credential and runs only the default branch's code. Gate the pull request once it targets the default branch.`);
  }
  return { head: head.toLowerCase(), action: event.action };
}

type Report = ReturnType<typeof checkAcceptance>;

/**
 * The report for a public log. A GitHub Actions log of a public repository is public, and the GitLab project is
 * private: an issue's criterion text, its notes and any text quoted from them stay out. Kept: issue and criterion
 * numbers, dispositions, condition names and verdicts, and parse errors read from the pull request body, which is
 * public already. The full report is one local run away, and the last line says which.
 */
export function formatPublicAcceptance(report: Report, rerun: string): string {
  const out: string[] = [];
  const refs = report.closes.map((c) => `GitLab${c.ref}`);
  out.push(refs.length > 0 ? `● Gate 1 (acceptance criteria): ${refs.length} GitLab issue(s) — ${refs.join(", ")}.` : "○ Gate 1 (acceptance criteria): NO-OP — this pull request names no GitLab issue in an ACCEPTANCE line.");
  out.push(report.remainders.length > 0 ? `● Gate 2 (remainder liveness): ${report.remainders.map((r) => `${r.kind} GitLab#${r.remainder}`).join(", ")}.` : "○ Gate 2 (remainder liveness): NO-OP — no remainder, follow-up or split defers work.");
  out.push("");
  if (report.noop) return `${out.join("\n")}✓ nothing for either gate to assert on this pull request.`;
  const fromBody = report.parseErrors.filter((e) => e.startsWith(`${BODY_VENUE}`));
  for (const e of fromBody) out.push(`✗ ${e}`);
  const elsewhere = report.parseErrors.length - fromBody.length;
  if (elsewhere > 0) out.push(`✗ ${elsewhere} malformed or refused line(s) in GitLab venues (issue notes or merged changes); their text is not printed here`);
  for (const ref of [...report.unresolvedCloses, ...(report.foreignCloses ?? [])]) out.push(`ℹ NOT ASSESSED  closing reference ${ref} names no issue of the pinned GitLab project`);
  for (const issue of report.issues) {
    if (!issue.exists) {
      out.push(`✗ GitLab${issue.ref}: does not exist`);
      continue;
    }
    const mapped = issue.criteria.filter((c) => c.disposition).length;
    out.push(`${issue.ok ? "✓" : "✗"} GitLab${issue.ref}: ${mapped}/${issue.criteria.length} criteria dispositioned${issue.noStatedCriteria ? " (no-stated-criteria)" : ""}${issue.problems.length > 0 ? `, ${issue.problems.length} issue-level problem(s)` : ""}`);
    for (const c of issue.criteria) out.push(`    ${c.problems.length === 0 ? "✓" : "✗"} ${issue.issue}.${c.index} [${c.disposition ?? "UNMAPPED"}]${c.problems.length > 0 ? ` ${c.problems.length} problem(s)` : ""}`);
    for (const line of pageNotes(issue)) out.push(`    ${line}`);
  }
  for (const r of report.remainders) {
    out.push(`${r.ok ? "✓" : "✗"} ${r.kind} GitLab#${r.remainder}${r.original !== undefined ? ` (split out of GitLab#${r.original})` : ""}: ${r.conditions.map((c) => `${c.name} ${c.status}`).join(", ")}`);
  }
  out.push("");
  out.push(report.ok ? "✓ every acceptance criterion of every GitLab issue this pull request names is mapped, and every remainder is live." : "✗ acceptance conservation FAILED.");
  out.push(`ℹ GitLab issue text is not printed in a public log. For the full report run: ${rerun}`);
  return out.join("\n");
}
