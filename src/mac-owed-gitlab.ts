// GitLab for the shared-Mac queue (GitLab #4355, src/mac-owed.ts). One account is shared by every session and allowed
// 100 requests a minute, so the whole queue is read as one GraphQL query per page of issues, notes included, rather
// than one request per issue. An answer that is not complete throws: an unread issue must never read as nothing owed.
import { execFileSync } from "node:child_process";
import { MAC_OWED_LABEL, type IssueNote, type MacOwedStore, type QueueIssue } from "./mac-owed.js";
import { blockingSleep, HOST_ANSWER_TIMEOUT_SECONDS, isRateLimited, retryOnRateLimit, splitResponse, type RetrySource } from "./rate-limit-retry.js";

const PROJECT = "harvieux-enterprises-group/Harvey";
const REST_ISSUES = `projects/${encodeURIComponent(PROJECT)}/issues`;
/** 20 issues of 100 notes is inside GitLab's query complexity limit (MEASURED 2027-01-02). */
const ISSUES_PER_PAGE = 20;
export const MAX_PAGES = 50;

const NOTES = "notes(filter: ONLY_COMMENTS, first: 100, after: $notesAfter) { pageInfo { hasNextPage endCursor } nodes { id body createdAt } }";
const QUEUE_QUERY = `query($after: String, $notesAfter: String) { project(fullPath: "${PROJECT}") { issues(labelName: ["${MAC_OWED_LABEL}"], first: ${ISSUES_PER_PAGE}, after: $after) { pageInfo { hasNextPage endCursor } nodes { iid state ${NOTES} } } } }`;
const ISSUE_QUERY = `query($iid: String!, $notesAfter: String) { project(fullPath: "${PROJECT}") { issue(iid: $iid) { iid state ${NOTES} } } }`;

interface PageInfo { hasNextPage: boolean; endCursor: string | null }
interface RawIssue {
  iid: string;
  state: string;
  notes: { pageInfo: PageInfo; nodes: { id: string; body: string; createdAt: string }[] };
}
interface RawProject {
  issues?: { pageInfo: PageInfo; nodes: RawIssue[] };
  issue?: RawIssue | null;
}

/** `glab` with these arguments: the response, headers first, or a throw carrying `stderr`. */
type Exec = (args: string[]) => string;

const glab: Exec = (args) => execFileSync("glab", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024, timeout: HOST_ANSWER_TIMEOUT_SECONDS * 1000, killSignal: "SIGKILL", env: { ...process.env, GLAB_SEND_TELEMETRY: "false" } });

/** A write GitLab refused with 429 did not happen, so it is safe to send again; after any other failure it may have. */
const WRITE_REFUSED: RetrySource = { host: "GitLab", retried: (failure) => (isRateLimited(failure) ? "429 (rate limit)" : undefined) };

export function macOwedGitLab(exec: Exec = glab, sleep: (seconds: number) => void = blockingSleep): MacOwedStore {
  function call(args: string[], what: string, source?: RetrySource): string {
    return retryOnRateLimit(() => {
      try {
        return splitResponse(exec(["api", ...args, "--include"])).body;
      } catch (e) {
        const failed = e as { code?: string; stdout?: unknown; stderr?: unknown; message?: string };
        if (failed.code === "ETIMEDOUT") throw Object.assign(new Error(`no answer to ${what} within ${HOST_ANSWER_TIMEOUT_SECONDS} s, so the child was killed`), { transport: "timeout" });
        if (typeof failed.code === "string") throw e;
        const after = splitResponse(String(failed.stdout ?? "")).retryAfter;
        throw new Error(`${what} failed\n${String(failed.stderr || failed.message || "").trim()}${after === undefined ? "" : `\nretry-after: ${after}`}`);
      }
    }, what, { sleep, onRetry: (s, answer) => console.error(`mac-lane: GitLab answered ${answer}; retrying in ${s} s`), source });
  }

  function query(text: string, variables: Record<string, string | undefined>, what: string): RawProject {
    const args = ["graphql", "--raw-field", `query=${text}`];
    for (const [name, value] of Object.entries(variables)) if (value !== undefined) args.push("--raw-field", `${name}=${value}`);
    const answer = JSON.parse(call(args, what)) as { data?: { project?: RawProject | null }; errors?: { message: string }[] };
    if (answer.errors?.length) throw new Error(`${what} failed: ${answer.errors.map((e) => e.message).join("; ")}`);
    const project = answer.data?.project;
    if (!project) throw new Error(`${what} failed: GitLab showed no project ${PROJECT} to this token`);
    return project;
  }

  const notesOf = (raw: RawIssue): IssueNote[] => raw.notes.nodes.map((n) => ({ id: Number(n.id.slice(n.id.lastIndexOf("/") + 1)), body: n.body, createdAt: n.createdAt }));

  function issue(iid: number, first?: RawIssue): QueueIssue {
    const what = `the notes of #${iid}`;
    let raw = first;
    const notes: IssueNote[] = [];
    let after: string | undefined;
    for (let page = 1; page <= MAX_PAGES; page++) {
      raw ??= query(ISSUE_QUERY, { iid: String(iid), notesAfter: after }, what).issue ?? undefined;
      if (!raw) throw new Error(`${what}: ${PROJECT} has no issue #${iid}`);
      notes.push(...notesOf(raw));
      if (!raw.notes.pageInfo.hasNextPage) return { iid, state: raw.state, notes };
      after = raw.notes.pageInfo.endCursor ?? undefined;
      raw = undefined;
    }
    throw new Error(`${what} run past ${MAX_PAGES} pages, so they were not read`);
  }

  return {
    issue: (iid) => issue(iid),
    queue() {
      const found: QueueIssue[] = [];
      let after: string | undefined;
      for (let page = 1; page <= MAX_PAGES; page++) {
        const issues = query(QUEUE_QUERY, { after }, `page ${page} of the ${MAC_OWED_LABEL} issues`).issues;
        if (!issues) throw new Error(`page ${page} of the ${MAC_OWED_LABEL} issues holds no issue list`);
        // An issue whose notes run past the first page is read again on its own.
        found.push(...issues.nodes.map((raw) => issue(Number(raw.iid), raw.notes.pageInfo.hasNextPage ? undefined : raw)));
        if (!issues.pageInfo.hasNextPage) return found;
        after = issues.pageInfo.endCursor ?? undefined;
      }
      throw new Error(`the ${MAC_OWED_LABEL} issues run past ${MAX_PAGES} pages, so the queue was not read`);
    },
    postNote(iid, body) {
      call(["--method", "POST", `${REST_ISSUES}/${iid}/notes`, "--raw-field", `body=${body}`], `posting a note on #${iid}`, WRITE_REFUSED);
    },
    // GitLab creates a label it does not have when add_labels names it.
    addLabel(iid) {
      call(["--method", "PUT", `${REST_ISSUES}/${iid}`, "--raw-field", `add_labels=${MAC_OWED_LABEL}`], `labelling #${iid}`, WRITE_REFUSED);
    },
    removeLabel(iid) {
      call(["--method", "PUT", `${REST_ISSUES}/${iid}`, "--raw-field", `remove_labels=${MAC_OWED_LABEL}`], `unlabelling #${iid}`, WRITE_REFUSED);
    },
  };
}
