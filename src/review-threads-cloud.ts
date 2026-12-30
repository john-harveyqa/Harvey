// Review threads over GitHub's REST routes, for a cloud session (GitLab #3269).
//
// WHY. `review-threads.ts` talks GraphQL, which a cloud session is refused: `gh api graphql` answers 403
// there, so a cloud supervisor answered reviewer findings by fix commits and posted no thread. The same
// session is served the REST routes and two routes of its own proxy that stand in for the GraphQL-only
// parts: `pulls/<n>/ccr/review_threads` (which comments form a thread, and whether it is resolved) and
// `pulls/<n>/ccr/comments/<id>/resolve`. Those two exist only behind that proxy: anywhere else they
// answer 404 and the run fails, which is the wanted outcome; the GraphQL route is the one to use there.
//
// HOW. This is an adapter, not a second implementation: it answers the documents of
// `review-threads-github.ts` in the shapes that module already reads, so planning, the public-egress
// check, the marker and trust rules and the counting stay in one place.
//
// One behaviour differs, and callers see it. GraphQL collects a run's threads in a pending review and
// publishes them together; REST publishes each thread as it is created, and nothing takes one back.
// A run that fails part-way therefore leaves its earlier threads public, and possibly the one whose
// call failed (GitHub may have stored it before the reply was lost). The error says so. Each thread
// carries its finding's marker, so running `post` again skips those and posts the rest.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HOST_ANSWER_TIMEOUT_SECONDS, killedRead } from "./rate-limit-retry.js";
import { deadlineOptions, killedWrite } from "./host-deadline.js";
import type { GhApi } from "./review-threads-github.js";

export type Rest = (method: "GET" | "POST", endpoint: string, body?: Record<string, unknown>) => unknown;

const PAGE = 100;
const REPO_RE = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
// The ids this adapter hands the module in place of GraphQL node ids. Each carries what its REST call
// needs, because the module's later calls pass only the id.
const REVIEW_ID = /^([A-Za-z0-9-]+\/[A-Za-z0-9._-]+)#([1-9]\d*)@([0-9a-f]{40})$/;
const THREAD_ID = /^([A-Za-z0-9-]+\/[A-Za-z0-9._-]+)#([1-9]\d*):([1-9]\d*)$/;

// `--hostname github.com` is fixed so a GH_HOST in the environment does not send the call elsewhere. An
// endpoint is built only from a validated owner/name and integers; a body travels in a JSON `--input`
// file, never in argv.
// A write killed at the deadline may have landed, so it is reported as unknown and not as a failed read.
export function ghRest(bin = "gh", timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS): Rest {
  const run = (args: string[], method: "GET" | "POST", endpoint: string): unknown => {
    let out: string;
    try {
      out = execFileSync(bin, ["api", "--hostname", "github.com", ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...deadlineOptions(timeoutSeconds) });
    } catch (e) {
      throw method === "GET" ? killedRead(e, `gh api ${endpoint}`, timeoutSeconds) : killedWrite(e, `gh api --method ${method} ${endpoint}`, timeoutSeconds, "Run the same command again: it reads the pull request's threads first and does not send a thread or reply that is already there.");
    }
    return out.trim() === "" ? undefined : JSON.parse(out);
  };
  return (method, endpoint, body) => {
    if (body === undefined) return run(["--method", method, endpoint], method, endpoint);
    const dir = mkdtempSync(join(tmpdir(), "review-threads-rest-"));
    try {
      const file = join(dir, "body.json");
      writeFileSync(file, JSON.stringify(body));
      return run(["--method", method, endpoint, "--input", file], method, endpoint);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
}

function repoPath(repo: unknown): string {
  if (typeof repo !== "string" || !REPO_RE.test(repo)) throw new Error(`refusing repository ${JSON.stringify(repo)}`);
  return `repos/${repo}`;
}
function positive(n: unknown, what: string): number {
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0) throw new Error(`refusing ${what} ${JSON.stringify(n)}`);
  return n;
}
function match(re: RegExp, id: unknown, what: string): RegExpExecArray {
  const m = typeof id === "string" ? re.exec(id) : null;
  if (!m) throw new Error(`refusing ${what} ${JSON.stringify(id)}: not an id this adapter issued`);
  return m;
}

interface RestComment { id: number; body: string | null; created_at: string; author_association: string; user: { login: string } | null; pull_request_review_id: number | null }
interface RestThread { resolved: boolean; comment_ids: number[] }

export function createGhRestApi(rest: Rest = ghRest()): GhApi {
  const all = <T>(endpoint: string): T[] => {
    const out: T[] = [];
    for (let page = 1; ; page++) {
      const rows = rest("GET", `${endpoint}${endpoint.includes("?") ? "&" : "?"}per_page=${PAGE}&page=${page}`) as T[];
      if (!Array.isArray(rows)) throw new Error(`GitHub REST ${endpoint}: expected a list`);
      out.push(...rows);
      if (rows.length < PAGE) return out;
    }
  };
  let viewer: string | undefined;
  const me = (): string => (viewer ??= (rest("GET", "user") as { login: string }).login);
  // Comment ids of the threads each unfinished run has created, to name them if the run fails.
  const created = new Map<string, number[]>();

  const threads = (repo: string, pr: number): unknown => {
    const base = `${repoPath(repo)}/pulls/${pr}`;
    // Read in one call. ASSUMED: the proxy's route returns every thread; its paging is not documented
    // (measured complete on 131 pull requests, the largest with 34 threads). A thread it left out would
    // be posted a second time by `post`, which shows as a duplicate marker; `count` would leave it out
    // of its totals, and `resolve` would report that its finding has no thread.
    const list = rest("GET", `${base}/ccr/review_threads`) as RestThread[];
    if (!Array.isArray(list)) throw new Error(`GitHub REST ${base}/ccr/review_threads: expected a list`);
    const comments = new Map(all<RestComment>(`${base}/comments`).map((c) => [c.id, c]));
    const states = new Map(all<{ id: number; state: string }>(`${base}/reviews`).map((r) => [r.id, r.state]));
    const login = me();
    const nodes = list.map((t) => {
      const first = t.comment_ids[0];
      if (first === undefined) throw new Error(`a review thread on #${pr} holds no comment`);
      return {
        id: `${repo}#${pr}:${first}`,
        isResolved: t.resolved === true,
        comments: {
          totalCount: t.comment_ids.length,
          nodes: t.comment_ids.map((id) => {
            const c = comments.get(id);
            if (!c) throw new Error(`comment ${id} of a review thread on #${pr} is not in the pull request's comment list`);
            return { body: c.body ?? "", createdAt: c.created_at, viewerDidAuthor: c.user?.login === login, authorAssociation: c.author_association, pullRequestReview: { state: (c.pull_request_review_id === null ? undefined : states.get(c.pull_request_review_id)) ?? "COMMENTED" } };
          }),
        },
      };
    });
    return { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes } } } };
  };

  return {
    graphql(document, variables) {
      const v = variables;
      switch (document) {
        case "threads": return threads(`${String(v.owner)}/${String(v.name)}`, positive(v.pr, "pull request number"));
        case "files": {
          const repo = `${String(v.owner)}/${String(v.name)}`;
          const pr = positive(v.pr, "pull request number");
          const base = `${repoPath(repo)}/pulls/${pr}`;
          const head = (rest("GET", base) as { head: { sha: string } }).head.sha;
          const login = me();
          const pending = all<{ state: string; user: { login: string } | null }>(`${base}/reviews`).filter((r) => r.state === "PENDING" && r.user?.login === login).length;
          const files = all<{ filename: string }>(`${base}/files`).map((f) => ({ path: f.filename }));
          return { repository: { pullRequest: { id: `${repo}#${pr}@${head}`, reviews: { totalCount: pending }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: files } } } };
        }
        case "pullRequests": {
          const page = v.after === null || v.after === undefined ? 1 : positive(Number(v.after), "page");
          const rows = rest("GET", `${repoPath(`${String(v.owner)}/${String(v.name)}`)}/pulls?state=all&sort=updated&direction=desc&per_page=${PAGE}&page=${page}`) as { number: number; updated_at: string }[];
          return { repository: { pullRequests: { pageInfo: { hasNextPage: rows.length === PAGE, endCursor: String(page + 1) }, nodes: rows.map((r) => ({ number: r.number, updatedAt: r.updated_at })) } } };
        }
        case "openReview": {
          const [id] = match(REVIEW_ID, v.pr, "pull request id");
          created.set(id, []);
          return { addPullRequestReview: { pullRequestReview: { id } } };
        }
        case "addThread": {
          const [id, repo, pr, sha] = match(REVIEW_ID, v.review, "review id");
          const before = created.get(id) ?? [];
          let made: number;
          try {
            // A success with no usable id (an empty reply) is read as a failure here, so the run names what it left.
            made = positive((rest("POST", `${repoPath(repo)}/pulls/${pr}/comments`, { body: v.body, commit_id: sha, path: v.path, subject_type: "file" }) as { id?: unknown } | undefined)?.id, "comment id in GitHub's reply");
          } catch (e) {
            throw new Error(`${e instanceof Error ? e.message : String(e)}; over REST a thread is public once created and is not taken back: ${before.length ? `review comment${before.length === 1 ? "" : "s"} ${before.join(", ")} of this run` : "no earlier thread of this run"} stay${before.length > 1 ? "" : "s"} on #${pr}, and the thread whose call failed may have been created too. Run post again: it skips the threads that exist and posts the rest`);
          }
          before.push(made);
          return { addPullRequestReviewThread: { thread: { id: `${repo}#${pr}:${made}` } } };
        }
        // Nothing is pending over REST, so there is nothing to submit and nothing to discard; a failed
        // run has already said, in addThread's error, what it left public.
        case "submitReview":
        case "discardReview":
          created.delete(match(REVIEW_ID, v.review, "review id")[0]);
          return {};
        case "reply": {
          const [, repo, pr, comment] = match(THREAD_ID, v.thread, "thread id");
          rest("POST", `${repoPath(repo)}/pulls/${pr}/comments/${comment}/replies`, { body: v.body });
          return {};
        }
        case "resolve": {
          const [, repo, pr, comment] = match(THREAD_ID, v.thread, "thread id");
          rest("POST", `${repoPath(repo)}/pulls/${pr}/ccr/comments/${comment}/resolve`);
          return {};
        }
        default: throw new Error(`refusing unexpected document ${String(document)}`);
      }
    },
  };
}
