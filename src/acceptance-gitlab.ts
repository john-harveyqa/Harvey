// The GitLab backend of the acceptance gate (GitLab #1385): the IssueLookup and merge-request reads that
// src/cli/validate-acceptance.ts hands the same checkAcceptance the GitHub backend uses. Read-only.
//
// The relation the gate needs is "this merge request is the change for issue N". GitLab's own closing
// relations do not carry it here: autoclose is off, `closes_issues` was [] for five merged MRs and
// `closed_by` was [] for four of their issues (MEASURED 2026-12-06), and `related_issues` /
// `related_merge_requests` list every MENTION, follow-ups and context references included. So the MR says
// it: an `ACCEPTANCE #N` line (or a closing keyword, which the parser already reads) puts N in the close
// set, and a merged MR carrying such a line is one of N's linked venues. Design note on GitLab #1385.
//
// Every failure but one stops the run: the only read that becomes "does not exist" is GitLab's exact
// not-found for an issue, never the text 404 somewhere in an error (GitLab #2602).
import { parseBody, type ClosingRef, type IssueRecord } from "./acceptance-conservation.js";

export interface GlabResult {
  status: number;
  stdout: string;
  stderr: string;
}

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

export interface MergeRequestSnapshot {
  head: string;
  body: string;
  linkedCloses: ClosingRef[];
}

export interface GitLabTracker {
  project: GitLabProject;
  lookup: (issue: number, repo?: string) => IssueRecord | undefined;
  mergeRequest: (iid: number) => MergeRequestSnapshot;
}

export function gitLabTracker(api: GlabApi, project: GitLabProject): GitLabTracker {
  const cache = new Map<string, IssueRecord | undefined>();

  // A merged MR whose description dispositions this issue. Its description comes in the list row, so no
  // further read is made; an MR in another project keeps that project's reference.
  const linkedMrs = (projectPath: string, issue: number): { ref: string; body: string }[] => {
    const rows = readPages(api, `projects/${projectPath}/issues/${issue}/related_merge_requests`);
    const out: { ref: string; body: string }[] = [];
    for (const row of rows) {
      if (!isRecord(row) || typeof row.iid !== "number" || typeof row.state !== "string" || !(typeof row.description === "string" || row.description === null)) {
        throw new GitLabReadError(`a related merge request of #${issue} has no iid, state or description`);
      }
      if (row.state !== "merged") continue;
      const body = row.description ?? "";
      if (!dispositionedIssues(body).some((d) => d.number === issue)) continue;
      const full = isRecord(row.references) && typeof row.references.full === "string" ? row.references.full : undefined;
      out.push({ ref: row.project_id === project.id || full === undefined ? `!${row.iid}` : full, body });
    }
    return out;
  };

  const lookup = (issue: number, repo?: string): IssueRecord | undefined => {
    const other = repo !== undefined && repo.toLowerCase() !== project.path.toLowerCase();
    if (other && !/^[\w.-]+(?:\/[\w.-]+)+$/.test(repo)) throw new GitLabReadError(`unreadable project reference ${JSON.stringify(repo)}`);
    const key = `${other ? repo.toLowerCase() : ""}#${issue}`;
    if (cache.has(key)) return cache.get(key);
    const projectPath = other ? encodeURIComponent(repo) : String(project.id);
    const path = `projects/${projectPath}/issues/${issue}`;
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
    const record: IssueRecord = {
      number: issue,
      state: raw.state === "opened" ? "OPEN" : "CLOSED",
      body: raw.description ?? "",
      comments,
      linkedPrs: linkedMrs(projectPath, issue),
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
    return { head: raw.sha.toLowerCase(), body, linkedCloses: dispositionedIssues(body, project.path) };
  };

  return { project, lookup, mergeRequest };
}
