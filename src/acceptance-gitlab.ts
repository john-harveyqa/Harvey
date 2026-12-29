// The GitLab backend of the acceptance gate (GitLab #1385): the IssueLookup and merge-request reads that
// src/cli/validate-acceptance.ts hands the same checkAcceptance the GitHub backend uses. Read-only.
//
// The relation the gate needs is "this merge request is the change for issue N". GitLab's own closing
// relations do not carry it here: autoclose is off, `closes_issues` was [] for five merged MRs and
// `closed_by` was [] for four of their issues (MEASURED 2026-12-06), and `related_issues` /
// `related_merge_requests` list every MENTION, follow-ups and context references included. So the MR says
// it: an `ACCEPTANCE #N` line (or a closing keyword, which the parser already reads) puts N in the close
// set, and a merged MR of this project carrying such a line is one of N's linked venues, ordered by merge
// time and read for its dispositions of N (with their split remainders) only. Design note and review
// rounds on !478 and GitLab #1385.
// Only the pinned project is ever read: a path is `projects/:id`, `projects/<encoded --repo>` or
// `projects/<numeric id>/...`, or a GraphQL query naming the pinned project's own path (an issue's rendered
// page, GitLab #2716), never a project named by the text under test.
//
// Every failure but one stops the run: the only read that becomes "does not exist" is GitLab's exact
// not-found for an issue, never the text 404 somewhere in an error (GitLab #2602).
import { parseBody, type ClosingRef, type IssueRecord, type LinkedChange } from "./acceptance-conservation.js";
import { isRateLimited, retryOnRateLimit, retryOnRateLimitAsync, transientStatus, transportFailure, type RateLimitBudget, type RateLimitHooks, type GlabResult } from "./rate-limit-retry.js";

export type { GlabResult };

/** One `glab api <path>` call. The CLI spawns it; tests serve fixtures. */
export type GlabApi = (path: string) => GlabResult;

/** A read that failed for any reason other than a confirmed missing issue. The CLI exits 2 on it. */
export class GitLabReadError extends Error {}

const PER_PAGE = 100;
const MAX_PAGES = 50;

/**
 * GitLab's answer for a resource that does not exist in a project the token can read: exit non-zero,
 * the stderr line `glab: 404 Not found (HTTP 404)` and the body `{"message":"404 Not found"}`
 * (MEASURED 2026-12-06 with glab 1.122.0). A missing PROJECT answers `404 Project Not Found`, which is
 * not this. Takes the fields execFileSync's thrown error carries too.
 */
export function isGitLabNotFound(r: { status?: number | null; stdout?: unknown; stderr?: unknown }): boolean {
  if (r.status === 0 || typeof r.stderr !== "string" || typeof r.stdout !== "string") return false;
  if (!r.stderr.split("\n").some((line) => line.trim() === "glab: 404 Not found (HTTP 404)")) return false;
  try {
    return (JSON.parse(r.stdout) as { message?: unknown }).message === "404 Not found";
  } catch {
    return false;
  }
}

const describeFailure = (path: string, r: GlabResult): string =>
  `\`glab api ${path}\` failed (exit ${r.status}): ${r.stderr.trim() || r.stdout.trim() || "no output"}`;

/** Every wait of one gate run adds to at most this, well inside the hosted job's 20 minutes (GitLab #3441). */
const RETRY_BUDGET_SECONDS = 300;

export const gateRetryBudget = (): RateLimitBudget => ({ totalSeconds: RETRY_BUDGET_SECONDS, spentSeconds: 0 });

function refuseRateLimited(path: string, r: GlabResult): GlabResult {
  // glab's status line reads `glab: <message> (HTTP 429)` for a JSON body with a message and `glab: HTTP 429` otherwise.
  // A transient 502, 503 or 504 (GitLab #3658) and a transport failure (GitLab #3725) are thrown too, so the retry
  // sees them; any other status returns as before.
  if (r.status !== 0 && (r.stderr.split("\n").some((line) => line.startsWith("glab: ") && isRateLimited(line)) || transientStatus(r.stderr) !== undefined || transportFailure(r.stderr) !== undefined)) throw new Error(describeFailure(path, r));
  return r;
}

const unread = (e: unknown): never => {
  if (e instanceof GitLabReadError || !(e instanceof Error)) throw e;
  throw new GitLabReadError(`the gate could not read GitLab, so there is no acceptance verdict (this is not an acceptance failure): ${e.message}`);
};

/**
 * `api`, waiting and reading again while GitLab answers HTTP 429 (GitLab #3441), a transient 5xx or nothing at all.
 * A failure that does not clear throws GitLabReadError, so it is never an answer the gate scores.
 */
export function retryingGlabApi(api: GlabApi, hooks: RateLimitHooks): GlabApi {
  return (path) => {
    try {
      return retryOnRateLimit(() => refuseRateLimited(path, api(path)), `\`glab api ${path}\``, hooks);
    } catch (e) {
      return unread(e);
    }
  };
}

/** retryingGlabApi over the asynchronous HTTP reader the --github-pr gate uses. */
export function retryingGitLabRead(read: (path: string) => Promise<GlabResult>, hooks: Parameters<typeof retryOnRateLimitAsync>[2]): (path: string) => Promise<GlabResult> {
  return (path) => retryOnRateLimitAsync(async () => refuseRateLimited(path, await read(path)), `\`glab api ${path}\``, hooks).catch(unread);
}

function readJson(api: GlabApi, path: string): unknown {
  const r = api(path);
  if (r.status !== 0) throw new GitLabReadError(describeFailure(path, r));
  try {
    return JSON.parse(r.stdout);
  } catch {
    throw new GitLabReadError(`\`glab api ${path}\` returned output that is not JSON (${r.stdout.length} bytes)`);
  }
}

/** Every page of a list endpoint. A short page ends it; a page that is not an array, or a 51st page, stops the run. */
function readPages(api: GlabApi, path: string): unknown[] {
  const rows: unknown[] = [];
  const sep = path.includes("?") ? "&" : "?";
  for (let page = 1; page <= MAX_PAGES; page++) {
    const got = readJson(api, `${path}${sep}per_page=${PER_PAGE}&page=${page}`);
    if (!Array.isArray(got)) throw new GitLabReadError(`\`glab api ${path}\` page ${page} is not a list`);
    rows.push(...got);
    if (got.length < PER_PAGE) return rows;
  }
  throw new GitLabReadError(`\`glab api ${path}\` has more than ${MAX_PAGES} pages of ${PER_PAGE}; refusing a partial read`);
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

export interface GitLabProject {
  id: number;
  path: string;
}

/**
 * The project every later call is pinned to: `--repo <group/project>` when given, otherwise the remote
 * glab resolves `:id` from in the checkout it runs in.
 */
export function resolveProject(api: GlabApi, repo?: string): GitLabProject {
  if (repo !== undefined && !/^[\w.-]+(?:\/[\w.-]+)+$/.test(repo)) throw new GitLabReadError(`--repo must be a GitLab project path such as group/project, got ${JSON.stringify(repo)}`);
  const raw = readJson(api, `projects/${repo === undefined ? ":id" : encodeURIComponent(repo)}`);
  if (!isRecord(raw) || typeof raw.id !== "number" || !Number.isSafeInteger(raw.id) || typeof raw.path_with_namespace !== "string") {
    throw new GitLabReadError("the GitLab project read returned no numeric id and path_with_namespace");
  }
  return { id: raw.id, path: raw.path_with_namespace };
}

/** Issues the body names in a disposition or no-stated-criteria line: on GitLab, the issues this MR says it is the change for. */
export function dispositionedIssues(body: string, repo?: string): ClosingRef[] {
  const parsed = parseBody(body, repo);
  const numbers = [...new Set([...parsed.dispositions, ...parsed.noCriteria].map((d) => d.issue))].sort((a, b) => a - b);
  return numbers.map((number) => ({ number, ref: `#${number}` }));
}

/** Stands for "not merged yet": an open MR under test is later than every merged sibling. */
export const UNMERGED_ORDER = Number.MAX_SAFE_INTEGER;

export interface MergeRequestSnapshot {
  head: string;
  body: string;
  linkedCloses: ClosingRef[];
  /** The merge time in ms, or UNMERGED_ORDER: the MR's place among the merged MRs that disposition the same issue. */
  order: number;
}

/** A merged MR's merge time in ms, or undefined when GitLab gives none (its lines then keep the strict duplicate rule). */
function mergedAt(value: unknown): number | undefined {
  const ms = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isFinite(ms) ? ms : undefined;
}

/**
 * GitLab #2716: the issue page as GitLab renders it, which the criteria reader adds to its reading of the body. Read
 * over GraphQL by GET (`../graphql` from the REST root: glab and the HTTP reader both resolve it to `/api/graphql`,
 * MEASURED 2026-12-10), with the description it rendered, which must be the body the REST read returned: an edit
 * between the two reads, or a page GitLab did not render, stops the run rather than grading one body against
 * another's page.
 */
function renderedPage(api: GlabApi, project: GitLabProject, issue: number, body: string): string {
  const query = `{project(fullPath:${JSON.stringify(project.path)}){issue(iid:${JSON.stringify(String(issue))}){description descriptionHtml}}}`;
  const raw = readJson(api, `../graphql?query=${encodeURIComponent(query)}`);
  const found = isRecord(raw) && raw.errors === undefined && isRecord(raw.data) && isRecord(raw.data.project) ? raw.data.project.issue : undefined;
  if (!isRecord(found) || !(typeof found.description === "string" || found.description === null)) {
    throw new GitLabReadError(`the rendered page of #${issue} could not be read over GraphQL (no issue, or an error answer)`);
  }
  if ((found.description ?? "") !== body) throw new GitLabReadError(`#${issue} changed between its two reads (its description and its rendered page); run the gate again`);
  if (typeof found.descriptionHtml === "string") return found.descriptionHtml;
  if (body === "" && found.descriptionHtml === null) return "";
  throw new GitLabReadError(`GitLab returned no rendered page for #${issue}`);
}

export interface GitLabTracker {
  project: GitLabProject;
  lookup: (issue: number, repo?: string) => IssueRecord | undefined;
  mergeRequest: (iid: number) => MergeRequestSnapshot;
}

export function gitLabTracker(api: GlabApi, project: GitLabProject): GitLabTracker {
  const cache = new Map<string, IssueRecord | undefined>();

  // A merged MR of THIS project whose description dispositions this issue. Its description comes in the list
  // row, so no further read is made. An MR in another project is skipped (478-S1-2): its bare `#N` means
  // that project's issue N, not this one. It contributes only its dispositions of this issue and their split
  // remainders, ordered by merge time (LinkedChange in src/acceptance-conservation.ts).
  const linkedMrs = (issue: number): LinkedChange[] => {
    const rows = readPages(api, `projects/${project.id}/issues/${issue}/related_merge_requests`);
    const out: LinkedChange[] = [];
    for (const row of rows) {
      if (!isRecord(row) || typeof row.iid !== "number" || typeof row.state !== "string" || !(typeof row.description === "string" || row.description === null)) {
        throw new GitLabReadError(`a related merge request of #${issue} has no iid, state or description`);
      }
      if (row.state !== "merged" || row.project_id !== project.id) continue;
      const body = row.description ?? "";
      if (!dispositionedIssues(body).some((d) => d.number === issue)) continue;
      const order = mergedAt(row.merged_at);
      out.push({ ref: `!${row.iid}`, body, dispositionsOnly: true, ...(order === undefined ? {} : { order }) });
    }
    return out;
  };

  const lookup = (issue: number, repo?: string): IssueRecord | undefined => {
    // 478-S1-1: the text under test never chooses what the operator's token reads. checkAcceptance with
    // `localOnly` keeps another project's reference from reaching here; this refuses it if one ever does.
    if (repo !== undefined && repo.toLowerCase() !== project.path.toLowerCase()) {
      throw new GitLabReadError(`refusing to read ${JSON.stringify(repo)}#${issue}: this gate reads only ${project.path}`);
    }
    const key = `#${issue}`;
    if (cache.has(key)) return cache.get(key);
    const path = `projects/${project.id}/issues/${issue}`;
    const r = api(path);
    if (r.status !== 0) {
      if (isGitLabNotFound(r)) {
        cache.set(key, undefined);
        return undefined;
      }
      throw new GitLabReadError(`${describeFailure(path, r)}\n  An issue this gate cannot read is not an issue that does not exist, so the run stops rather than reporting it missing.`);
    }
    let raw: unknown;
    try {
      raw = JSON.parse(r.stdout);
    } catch {
      throw new GitLabReadError(`\`glab api ${path}\` returned output that is not JSON (${r.stdout.length} bytes)`);
    }
    if (!isRecord(raw) || raw.iid !== issue || (raw.state !== "opened" && raw.state !== "closed")
      || !(typeof raw.description === "string" || raw.description === null)
      || !Array.isArray(raw.labels) || !raw.labels.every((l) => typeof l === "string") || typeof raw.web_url !== "string") {
      throw new GitLabReadError(`\`glab api ${path}\` returned an issue without its iid, opened/closed state, description, labels or web_url`);
    }
    const webUrl = raw.web_url;
    const notes = readPages(api, `${path}/notes?sort=asc&order_by=created_at`);
    const comments = notes.flatMap((note) => {
      if (!isRecord(note) || typeof note.body !== "string" || typeof note.system !== "boolean") throw new GitLabReadError(`a note on #${issue} has no body or system flag`);
      // A system note is GitLab's own record ("mentioned in issue #X"); counting it would let the
      // remainder's mention of the original satisfy the original's cross-link, the reverse direction.
      return note.system ? [] : [{ body: note.body, url: typeof note.id === "number" ? `${webUrl}#note_${note.id}` : undefined }];
    });
    const body = raw.description ?? "";
    const record: IssueRecord = {
      number: issue,
      state: raw.state === "opened" ? "OPEN" : "CLOSED",
      body,
      bodyHtml: renderedPage(api, project, issue, body),
      comments,
      linkedPrs: linkedMrs(issue),
      labelNames: raw.labels as string[],
    };
    cache.set(key, record);
    return record;
  };

  // Never cached: the CLI reads the MR before and after scoring to catch an edit in between.
  const mergeRequest = (iid: number): MergeRequestSnapshot => {
    const raw = readJson(api, `projects/${project.id}/merge_requests/${iid}`);
    if (!isRecord(raw) || raw.iid !== iid || typeof raw.sha !== "string" || !/^[a-f0-9]{40}$/i.test(raw.sha)
      || !(typeof raw.description === "string" || raw.description === null)) {
      throw new GitLabReadError(`merge request !${iid} returned no iid, 40-character head sha or description`);
    }
    const body = raw.description ?? "";
    return { head: raw.sha.toLowerCase(), body, linkedCloses: dispositionedIssues(body, project.path), order: raw.state === "merged" ? mergedAt(raw.merged_at) ?? UNMERGED_ORDER : UNMERGED_ORDER };
  };

  return { project, lookup, mergeRequest };
}
