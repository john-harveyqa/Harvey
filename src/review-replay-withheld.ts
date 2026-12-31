// Which issues may not have replay text in this public repository (GitLab#3526): an issue that is still open and
// is labelled `security`, is confidential, or asks in its description or notes for its detail to be withheld.
// Closing the issue is what releases it, since the supervisor closes one only after its fix is on main.
//
// Nothing here returns issue text.

/** One GitLab REST GET (`projects/:id/...`); throws on failure. */
type Api = (path: string) => unknown;

const PAGE = 100;

const WITHHOLD_REQUEST: readonly RegExp[] = [
  /\b(?:keeps?|kept|stays?|holds?|held|leaves?|left)\b.{0,100}?\b(?:off|out of) (?:of )?(?:the )?(?:public|GitHub)\b/i,
  /\bkeep\b.{0,100}?\b(?:off|out of) (?:the )?(?:PRs?|pull requests?)\b/i,
  /\b(?:do not|don't|must not|should not|never)\s+(?:be\s+)?(?:publish|post|push|quote|copy|name|describe|put|paste)\w*\b.{0,100}?\b(?:GitHub|public\w*)/i,
  /\b(?:do not|don't|must not|should not|never)\s+(?:be\s+)?disclos/i,
  /\bwith(?:hold|held)\w*\b.{0,80}?\b(?:GitHub|public\w*)/i,
  /\b(?:not|nothing)\b.{0,80}?\b(?:on|to) GitHub until\b/i,
  /\bkeep (?:this|the|its) (?:details?|issue|finding|text)\b.{0,60}?\b(?:private|on GitLab)\b/i,
  /\bprivate until\b.{0,40}?\bfix/i,
  /\bembargo/i,
];

/** Markup and wrapping an issue may put inside such a sentence: a link's address, emphasis, a quote mark, a curly apostrophe. */
const plain = (text: string): string => text.replace(/\[([^[\]]{0,300})\]\([^)]{0,2000}\)/g, "$1").replace(/’/g, "'").replace(/[\s>*_`]+/g, " ");

/** A request to withhold, read across line breaks: an issue wraps such a sentence wherever it likes. */
export const asksToWithhold = (texts: readonly string[]): boolean =>
  texts.some((text) => {
    const flat = plain(text);
    return WITHHOLD_REQUEST.some((re) => re.test(flat));
  });

/** `withheld` carries why; `unread` means GitLab did not return the issue, so nothing is known about it. */
export type IssueStatus = { state: "clear" } | { state: "withheld"; why: string } | { state: "unread" };

/** Reads state, labels and description in pages of 100, and the notes of each open issue the label does not already settle. A failed request throws. */
export function readIssueStatuses(api: Api, iids: readonly number[]): Map<number, IssueStatus> {
  const wanted = [...new Set(iids)];
  // A cases file is read as data: nothing but an issue number may reach the request path.
  if (wanted.some((n) => !Number.isSafeInteger(n) || n <= 0)) throw new Error("an issue number in the cases file is not a positive integer, so nothing was asked of GitLab");
  const statuses = new Map<number, IssueStatus>(wanted.map((iid) => [iid, { state: "unread" }]));
  for (let at = 0; at < wanted.length; at += PAGE) {
    const chunk = wanted.slice(at, at + PAGE);
    const rows = api(`projects/:id/issues?scope=all&per_page=${PAGE}&${chunk.map((iid) => `iids[]=${iid}`).join("&")}`) as IssueRow[];
    for (const row of rows) {
      // A row that does not say whether it is confidential is not one to judge: the issue stays unread.
      if (!statuses.has(row.iid) || typeof row.confidential !== "boolean") continue;
      statuses.set(row.iid, statusOf(api, row));
    }
  }
  return statuses;
}

interface IssueRow { iid: number; state: string; confidential: unknown; labels: string[]; description: string | null }

function statusOf(api: Api, issue: IssueRow): IssueStatus {
  if (issue.state === "closed") return { state: "clear" };
  if (issue.labels.includes("security")) return { state: "withheld", why: "open and labelled security" };
  if (issue.confidential) return { state: "withheld", why: "open and confidential" };
  const texts = [issue.description ?? ""];
  for (let page = 1; !asksToWithhold(texts); page++) {
    const notes = api(`projects/:id/issues/${issue.iid}/notes?per_page=${PAGE}&page=${page}`) as { body: string; system: boolean }[];
    texts.push(...notes.filter((n) => !n.system).map((n) => n.body));
    if (notes.length < PAGE) break;
  }
  return asksToWithhold(texts) ? { state: "withheld", why: "open and asks for its detail to be withheld" } : { state: "clear" };
}

interface Entries {
  about?: string;
  notReplayable?: readonly unknown[];
  cases: readonly { id: string; kind: string; issue: number; expected?: readonly { issue?: number; class?: string }[]; known?: readonly { issue?: number; note?: string }[] }[];
  escapeExclusions: readonly { issue: number; reason: string; falsifier?: string }[];
}

/**
 * GitLab issue numbers as free text writes them: a number after `#`, `issue`, `GitLab` or `work_items`, with each
 * further number of a list it starts. Reading one too many costs a GitLab read or a refusal. A `#` labelled
 * `PR`, `pull request` or `GitHub` is GitHub's.
 */
const ISSUE_RUN = /(?:(?<!\b(?:PRs?|pull requests?|GitHub)\s{0,8})#|\b(?:issues?(?: view| ===)?|GitLab|work_items)[\s#:/=]{0,8})\d+(?:(?:\s{0,8}(?:[,/&–—-]|and\b|or\b)){1,2}\s{0,8}(?:GitLab\s{0,8})?#?\d+)*/gi;

const textOf = (value: unknown): string[] => (typeof value === "string" ? [value] : value !== null && typeof value === "object" ? Object.values(value).flatMap(textOf) : []);
const namedIn = (entry: unknown): number[] => textOf(entry).flatMap((text) => [...text.matchAll(ISSUE_RUN)].flatMap((run) => (run[0].match(/\d+/g) ?? []).map(Number).filter((n) => Number.isSafeInteger(n) && n > 0)));

/** The one reason an exclusion of a withheld issue may give; it has no room for the change or the defect. */
const WITHHELD_REASON = /^MEASURED \d{4}-\d{2}-\d{2}: GitLab #(\d+) is withheld from this file\. Its replay case is owed once the fix is on main, tracked in GitLab #(\d+)\.$/;

/**
 * The two falsifiers such an exclusion may carry, with `ISSUE` standing for its number: the issue is closed, or its
 * positive case exists. They are compared as text and never run here, so each is one fixed literal.
 */
const WITHHELD_FALSIFIERS: readonly string[] = [
  String.raw`command -v glab >/dev/null || exit 127; out=$(glab issue view ISSUE -R harvieux-enterprises-group/Harvey 2>/dev/null) || exit 127; printf %s "$out" | grep -q '^state:[[:space:]]*closed' && exit 0; exit 1`,
  String.raw`command -v node >/dev/null || exit 127; [ -f src/review-replay-cases.json ] || exit 127; node -e 'process.exit(require("./src/review-replay-cases.json").cases.some((c) => c.issue === ISSUE && c.kind === "positive") ? 0 : 1)'`,
];
const withheldFalsifiers = (iid: number): string[] => WITHHELD_FALSIFIERS.map((text) => text.replace("ISSUE", String(iid)));

/** The tracking issue of an exclusion written in the fixed form, or undefined when any part of it is not. */
function fixedFormTracking(x: Entries["escapeExclusions"][number]): number | undefined {
  const m = WITHHELD_REASON.exec(x.reason);
  const extra = Object.keys(x).some((key) => !["issue", "reason", "falsifier"].includes(key));
  return m && !extra && Number(m[1]) === x.issue && withheldFalsifiers(x.issue).includes(x.falsifier ?? "") ? Number(m[2]) : undefined;
}

/** The versions of the cases file whose text is public already: none, one, or main's and each fork point's. */
type Published = Entries | readonly Entries[] | null;

/**
 * Each entry of the cases file, with the issues whose detail it records (`issues`) and, for an entry main does not hold
 * word for word, the issues its free text names beyond its own references (`named`). `onMain` entries are public already.
 */
function recordings(set: Entries, published: Published): { key: string; onMain: boolean; own: number; issues: number[]; named: number[]; exclusion?: Entries["escapeExclusions"][number] }[] {
  const all: readonly Entries[] = published === null ? [] : [published].flat();
  const held = new Set(all.flatMap((p) => [...p.cases, ...p.escapeExclusions, ...(p.notReplayable ?? [])]).map((e) => JSON.stringify(e)));
  // `about` is one long text that cites many issues, so only a number main's copy does not already name is read.
  const aboutHeld = namedIn(all.map((p) => p.about));
  const about = { key: "about", onMain: all.some((p) => set.about === p.about), own: 0, issues: [], named: [...new Set(namedIn(set.about))].filter((n) => !aboutHeld.includes(n)) };
  const row = (key: string, entry: unknown, own: number, issues: number[], allowed: readonly (number | undefined)[]) => {
    const onMain = held.has(JSON.stringify(entry));
    return { key, onMain, own, issues, named: onMain ? [] : [...new Set(namedIn(entry))].filter((n) => !allowed.includes(n) && !issues.includes(n)) };
  };
  return [
    ...set.cases.map((c) => {
      const cited = [...(c.expected ?? []), ...(c.known ?? [])].map((e) => e.issue).filter((n): n is number => Number.isInteger(n));
      return row(`case ${c.id}`, c, c.issue, [...new Set([...(c.kind === "positive" ? [c.issue] : []), ...cited])], [c.issue]);
    }),
    ...set.escapeExclusions.map((x) => ({ ...row(`escapeExclusions #${x.issue}`, x, x.issue, [], [x.issue, fixedFormTracking(x)]), exclusion: x })),
    ...(set.notReplayable ?? []).map((n, at) => row(`notReplayable[${at}]`, n, 0, [], [])),
    about,
  ];
}

/** The issues `withheldEntries` needs a status for. */
export const recordingIssues = (set: Entries, published: Published): number[] => [...new Set(recordings(set, published).flatMap((r) => [...r.issues, ...r.named, ...(r.exclusion ? [r.own] : [])]))];

interface WithheldEntries { refused: string[]; published: string[]; unread: number[] }

/**
 * `published` is the cases file as main holds it, or null after a failed read. An entry main already holds word
 * for word is public already, so it is listed apart; a new or edited one is refused.
 */
export function withheldEntries(set: Entries, statuses: ReadonlyMap<number, IssueStatus>, published: Published, { newOnly = false } = {}): WithheldEntries {
  const out: WithheldEntries = { refused: [], published: [], unread: [] };
  const whyOf = (iid: number): string | undefined => {
    const status = statuses.get(iid) ?? { state: "unread" };
    if (status.state === "unread" && !out.unread.includes(iid)) out.unread.push(iid);
    return status.state === "withheld" ? status.why : undefined;
  };
  for (const { key, onMain, own, issues, named, exclusion } of recordings(set, published)) {
    if (newOnly && onMain) continue;
    const add = (line: string): void => { (onMain ? out.published : out.refused).push(`${key}: ${line}`); };
    for (const iid of issues) {
      const why = whyOf(iid);
      if (why) add(`#${iid} is ${why}; publish no case text for it until its fix is on main (an escapeExclusions entry instead)`);
    }
    if (exclusion) {
      const why = whyOf(own);
      if (why && fixedFormTracking(exclusion) === undefined) add(`#${own} is ${why}, and the reason or falsifier is not the fixed form of rule (7)`);
    }
    for (const iid of named) {
      const why = whyOf(iid);
      if (why) add(`its text names #${iid}, which is ${why}; take the reference and what it says about that issue out`);
    }
  }
  return out;
}

/**
 * The entries no published version holds word for word, across several versions of the cases file, with GitLab read once
 * for all of them (GitLab#4064). An entry main holds is public already and costs no read, so a file that says
 * nothing new reaches GitLab not at all. A failed read throws.
 */
export function checkNewText(versions: readonly Entries[], published: Published, api: Api): { refused: string[]; unread: number[]; issuesRead: number } {
  const added = versions.map((set) => {
    const fresh = recordings(set, published).filter((r) => !r.onMain);
    return { set, issues: fresh.flatMap((r) => [...r.issues, ...r.named, ...(r.exclusion ? [r.own] : [])]) };
  });
  const wanted = [...new Set(added.flatMap((a) => a.issues))];
  const statuses = readIssueStatuses(api, wanted);
  const refused = new Set<string>();
  const unread = new Set<number>();
  for (const { set } of added) {
    // Entries main holds were never asked for, so only the new ones are judged.
    const found = withheldEntries(set, statuses, published, { newOnly: true });
    found.refused.forEach((line) => refused.add(line));
    found.unread.forEach((iid) => unread.add(iid));
  }
  return { refused: [...refused], unread: [...unread], issuesRead: wanted.length };
}
