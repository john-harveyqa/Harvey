// Priority census (GitLab #2592): the sweep-start count of open issues with no priority label
// (0 expected) and of open P1s. A caller supplies the GitLab reader; the CLI reads it.
import { PRIORITY_LABELS } from "./acceptance-conservation.js";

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
