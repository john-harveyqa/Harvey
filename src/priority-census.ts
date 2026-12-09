// Priority census (GitLab #2592): the sweep-start count of open issues with no priority label
// (0 expected) and of open P1s. A caller supplies the GitLab reader; the CLI reads it.
import { checkAcceptance, PRIORITY_LABELS, type IssueRecord } from "./acceptance-conservation.js";
import { isGitLabNotFound } from "./acceptance-gitlab.js";

interface OpenIssue { iid: number; title: string; labels: string[] }

interface PriorityCensus {
  open: number;
  /** Open issues with no P1/P2/P3 label. */
  unrated: OpenIssue[];
  /** Open issues carrying more than one of them. */
  multiplyRated: OpenIssue[];
  p1: OpenIssue[];
}

const PAGE = 100;

export function collectPriorityCensus(api: (path: string) => unknown): PriorityCensus {
  const issues: OpenIssue[] = [];
  for (let page = 1; ; page++) {
    const rows = api(`projects/:id/issues?state=opened&per_page=${PAGE}&page=${page}`) as OpenIssue[];
    issues.push(...rows);
    if (rows.length < PAGE) break;
  }
  const rated = (i: OpenIssue): string[] => i.labels.filter((l) => PRIORITY_LABELS.includes(l));
  return {
    open: issues.length,
    unrated: issues.filter((i) => rated(i).length === 0),
    multiplyRated: issues.filter((i) => rated(i).length > 1),
    p1: issues.filter((i) => i.labels.includes("P1")),
  };
}

export function formatPriorityCensus(c: PriorityCensus): string[] {
  const row = (i: OpenIssue): string => `  #${i.iid} ${i.title}`;
  return [
    `Open issues: ${c.open}`,
    `Open issues with no priority label (0 expected): ${c.unrated.length}`,
    ...c.unrated.slice(0, 20).map(row),
    ...(c.unrated.length > 20 ? [`  ... and ${c.unrated.length - 20} more`] : []),
    `Open issues with more than one priority label (0 expected): ${c.multiplyRated.length}`,
    ...c.multiplyRated.map(row),
    `Open P1s (each is a candidate until checked against current main and for duplicates): ${c.p1.length}`,
    ...c.p1.map(row),
  ];
}

/**
 * A GitLab issue as `projects/:id/issues/<n>` serves it, as the acceptance gate's record. Only GitLab's
 * exact not-found (the thrown error's stderr and stdout, read by the acceptance gate's own classifier)
 * is an issue that does not exist; any other failure propagates, whatever digits the issue number has (GitLab #2602).
 */
function readIssueRecord(api: (path: string) => unknown, n: number): IssueRecord | undefined {
  try {
    const raw = api(`projects/:id/issues/${n}`) as { iid: number; state: string; labels: string[] };
    return { number: raw.iid, state: raw.state === "opened" ? "OPEN" : "CLOSED", body: "", comments: [], labelNames: raw.labels };
  } catch (e) {
    if (isGitLabNotFound(e as { status?: number; stdout?: unknown; stderr?: unknown })) return undefined;
    throw e;
  }
}

/**
 * The `follow-up: #N` lines of a merge request description, held to the acceptance gate's follow-up
 * check (exists, open, exactly one priority label). That gate reads GitHub through `gh`, so on
 * GitLab this is the live check. A reader that throws is not a pass: the caller exits non-zero.
 */
export function checkMrFollowUps(api: (path: string) => unknown, iid: number): { ok: boolean; lines: string[] } {
  const mr = api(`projects/:id/merge_requests/${iid}`) as { description: string | null };
  return checkFollowUps(api, `MR !${iid}`, mr.description ?? "");
}

/**
 * The same check over a description read elsewhere: a GitHub pull request's (GitLab #2724), after
 * gitLabReferencesOnGitHub has rewritten its `follow-up: GitLab#N` lines to the `#N` the parser reads.
 */
export function checkFollowUps(api: (path: string) => unknown, label: string, description: string): { ok: boolean; lines: string[] } {
  const report = checkAcceptance(description, (n, repo) => (repo ? undefined : readIssueRecord(api, n)));
  const followUps = report.remainders.filter((r) => r.kind === "follow-up");
  if (followUps.length === 0) return { ok: true, lines: [`${label}: 0 follow-ups declared, nothing to rate`] };
  const ok = followUps.every((f) => f.ok);
  if (ok) return { ok, lines: [`${label}: ${followUps.length} follow-ups, all rated`] };
  return { ok, lines: followUps.flatMap((f) => f.conditions.filter((c) => c.status === "fail").map((c) => `follow-up #${f.remainder}: ${c.name}: ${c.detail}`)) };
}
