// Issue claims that end (GitLab #4353). A claim is the `claimed` label plus a
// `CLAIMED <when> by <person>: <branch>` note on a GitLab issue. The rules, from the operator ruling of
// 2027-01-02: a claim expires CLAIM_WINDOW_HOURS after its newest CLAIMED note unless an open pull request
// holds it; a pull request holds it only while it has had a push or a HANDOFF comment from the repository's
// own account inside the same window; one session holds claims with no pull request on at most
// UNPULLED_BRANCH_LIMIT branches (amended the same day: one person runs several sessions at once, so the
// note names the session too).
//
// `judge` and `claimRefusal` decide, and take everything they decide on as arguments. The rest reads and
// writes the two hosts through readers the caller supplies. An issue whose own reads fail is `unread`, never
// expired or unclaimed, and a failed list ends the run.
//
// Note and pull-request text is data. The claim is the newest note that says `claim` in any form. One that does
// not open with the grammar `claim` writes is a claim of unknown owner, dated by that note, and lasts as long as
// any other claim: a note never renews one without end. A note's age is GitLab's `created_at`, never the date
// written in it.
import { blockingSleep, isRateLimited, retryOnRateLimit } from "./rate-limit-retry.js";
import type { GlabApi } from "./review-threads.js";
import type { GhRepo } from "./review-threads-github.js";
import { handoffTimes, type CommentsApi } from "./review-verdicts.js";

export const CLAIM_WINDOW_HOURS = 24;
export const UNPULLED_BRANCH_LIMIT = 2;

const WINDOW_MS = CLAIM_WINDOW_HOURS * 3_600_000;
const PAGE = 100;
/** The most pages of one GitLab or GitHub list this reads; a list that long ends the run. */
export const MAX_PAGES = 20;

// The project by path, not `:id`, which glab fills in from a GitLab remote that not every checkout has.
const ISSUES = "projects/harvieux-enterprises-group%2FHarvey/issues";
export const CLAIMS_PATHS = /^projects\/harvieux-enterprises-group%2FHarvey\/issues(\/\d+(\/notes)?)?(\?[\w=&.:%-]*)?$/;

interface ClaimNote {
  createdAt: number;
  person?: string;
  session?: string;
  branch?: string;
  /** The note is about claiming and does not open with the grammar, so who claimed is not known. */
  unparsed?: boolean;
  /** The newest grammar claim under an `unparsed` note, unless a RELEASED line came between them. */
  earlier?: ClaimNote;
}

// The whole of what is read from a note: it opens with this. A branch holds a `/`, so prose after the colon
// ("by X: one executor takes ...") is not read as one. A note written before the session was named has no
// `(session <id>)`, and counts toward no session's limit.
const GRAMMAR = /^CLAIMED \d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z)? by ([^:\p{Cc}]+?)(?: \(session ([A-Za-z0-9._-]{1,128})\))?: ([A-Za-z0-9._-]+\/[A-Za-z0-9._/-]*[A-Za-z0-9_-])/u;
/** The one line `release` and `expire` write: it ends a claim and says nothing about a new one. */
const RELEASE = /^RELEASED \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z by [^:\n]+: [^\n]*; branch \S+$/;

/**
 * What one note says about a claim, or undefined when it does not bear on one. Every note but a RELEASED line
 * that holds `claim` anywhere bears on it, however long the note and whatever its emphasis marks. The shapes
 * people write are not listed: what does not open with the grammar is `unparsed`.
 */
export function parseClaimNote(body: string, createdAt: string): ClaimNote | undefined {
  if (RELEASE.test(body) || !/claim/i.test(body.replace(/[*_~`]/g, ""))) return undefined;
  const at = Date.parse(createdAt);
  if (Number.isNaN(at)) throw new Error(`a claim note has no readable created_at: ${JSON.stringify(createdAt)}`);
  const m = GRAMMAR.exec(body);
  if (!m) return { createdAt: at, unparsed: true };
  return { createdAt: at, person: m[1]!.trim(), ...(m[2] === undefined ? {} : { session: m[2] }), branch: m[3]! };
}

export interface ClaimFacts {
  issue: number;
  closed: boolean;
  note?: ClaimNote;
  /** The open pull requests that name the issue or come from the claim's branch. */
  prs: readonly number[];
}

export interface JudgedClaim extends ClaimFacts {
  /** `unread` when a read for this issue failed. */
  state: "held" | "expired" | "no claimant" | "unread";
  reason?: string;
  /** The pull request shown for a held claim: one that is live, or any matched one while the claim is young. */
  pr?: number;
}

/** `lastActivity` is the newest push or HANDOFF time of a pull request; it is asked only for a claim past the window. */
export function judge(claim: ClaimFacts, now: number, lastActivity: (pr: number) => number): JudgedClaim {
  if (claim.closed) return { ...claim, state: "expired", reason: "the issue is closed" };
  if (!claim.note) return { ...claim, state: "no claimant", reason: "the label has no claim note" };
  const unparsed = claim.note.unparsed;
  const held = (pr: number | undefined): JudgedClaim => ({ ...claim, state: "held", pr, ...(unparsed ? { reason: UNPARSED_HELD } : {}) });
  if (now - claim.note.createdAt <= WINDOW_MS) return held(claim.prs[0]);
  const live = claim.prs.find((pr) => now - lastActivity(pr) <= WINDOW_MS);
  if (live !== undefined) return held(live);
  const reason = unparsed
    ? `a note of ${stamp(claim.note.createdAt)} mentions a claim in words the command could not read; it is more than ${CLAIM_WINDOW_HOURS} hours old and no open pull request holds the issue`
    : claim.prs.length
      ? `${claim.prs.map((n) => `GitHub PR ${n}`).join(", ")} has had no push and no HANDOFF comment for ${CLAIM_WINDOW_HOURS} hours`
      : `claimed more than ${CLAIM_WINDOW_HOURS} hours ago with no open pull request`;
  return { ...claim, state: "expired", reason };
}

const UNPARSED_HELD = "claim note not in the command's wording";
/** The claim in the grammar an issue's note gives: the note itself, or the newest one under it. */
const grammarClaim = (note: ClaimNote | undefined): ClaimNote | undefined => (note?.unparsed ? note.earlier : note);

/**
 * Why `claim` refuses, or undefined when the claim may be made. `claims` is every claimed issue that could
 * bear on the answer: the wanted one and those no open pull request names.
 */
export function claimRefusal(claims: readonly JudgedClaim[], want: { issue: number; session: string; branch: string }): string | undefined {
  const target = claims.find((c) => c.issue === want.issue);
  if (target?.state === "held") {
    const held = target.note!;
    if (held.unparsed) return `GitLab#${want.issue} carries an unexpired claim: a note of ${stamp(held.createdAt)} mentions a claim in words the command could not read`;
    return `GitLab#${want.issue} carries an unexpired claim by ${held.person} on branch ${held.branch}`;
  }
  const unread = claims.filter((c) => c.state === "unread");
  if (unread.length) return `${unread.map((c) => `GitLab#${c.issue}`).join(", ")} could not be read, so whether the claim is allowed is not known: ${unread[0]!.reason}`;
  const others = new Set<string>();
  for (const c of claims) {
    const claim = grammarClaim(c.note);
    if (c.state !== "held" || c.prs.length > 0 || claim?.session !== want.session || !claim.branch) continue;
    if (claim.branch !== want.branch) others.add(claim.branch);
  }
  if (others.size >= UNPULLED_BRANCH_LIMIT) {
    return `this session already holds claims without a pull request on ${others.size} other branches (${[...others].join(", ")}); the limit is ${UNPULLED_BRANCH_LIMIT}`;
  }
  return undefined;
}

export interface Hosts {
  gitlab: GlabApi;
  /** One GitHub REST GET. */
  github: (path: string) => unknown;
  comments: CommentsApi;
  repo: GhRepo;
  now: () => number;
  /** Blocks this many seconds, between the retries of a write GitLab answered 429. */
  sleep?: (seconds: number) => void;
}

interface Issue { iid: number; state: string; labels: string[]; user_notes_count?: number }
interface Pull { number: number; title: string; body: string | null; created_at: string; author_association: string; head: { ref: string; repo: { full_name: string } | null } }

function pages<T>(read: (page: number) => unknown, what: string, done?: (rows: T[]) => boolean): T[] {
  const out: T[] = [];
  for (let page = 1; page <= MAX_PAGES; page++) {
    const rows = read(page);
    if (!Array.isArray(rows)) throw new Error(`${what}: expected a list`);
    out.push(...(rows as T[]));
    // `done` first: it reads the page, so a short last page must reach it too.
    if (done?.(rows as T[]) || rows.length < PAGE) return out;
  }
  throw new Error(`${what}: still more after ${MAX_PAGES} pages of ${PAGE}, so it was not read whole`);
}

/**
 * What the newest note that bears on claiming says. Under an `unparsed` one it reads on to the newest grammar
 * claim, for its branch and session.
 */
function newestNote(gitlab: GlabApi, iid: number): ClaimNote | undefined {
  let found: ClaimNote | undefined;
  let settled = false;
  pages<{ body: string; system: boolean; created_at: string }>(
    (page) => gitlab.get(`${ISSUES}/${iid}/notes?sort=desc&order_by=created_at&per_page=${PAGE}&page=${page}`),
    `notes of GitLab#${iid}`,
    (rows) => {
      for (const n of rows) {
        if (settled || n.system) continue;
        // A released claim is not the one a later mention is about.
        if (found && RELEASE.test(n.body)) { settled = true; continue; }
        const read = parseClaimNote(n.body, n.created_at);
        if (!read) continue;
        if (!found) { found = read; settled = !read.unparsed; }
        else if (!read.unparsed) { found.earlier = read; settled = true; }
      }
      return settled;
    },
  );
  return found;
}

/**
 * The open pull requests the repository's own account opened from a branch of this repository. A title or body
 * naming an issue holds its claim, so text anyone else writes is left out: a fork's, and Dependabot's, which
 * quotes upstream release notes from a branch here.
 */
function openPulls(hosts: Hosts): { pr: Pull; names: Set<number> }[] {
  const full = `${hosts.repo.owner}/${hosts.repo.name}`;
  return pages<Pull>((page) => hosts.github(`repos/${full}/pulls?state=open&per_page=${PAGE}&page=${page}`), "open pull requests")
    .filter((pr) => pr.author_association === "OWNER" && pr.head.repo?.full_name === full)
    .map((pr) => ({ pr, names: new Set([...`${pr.title}\n${pr.body ?? ""}`.matchAll(/GitLab#(\d+)/g)].map((m) => Number(m[1]))) }));
}

/** Newest push to the pull request's branch, or newest trusted HANDOFF comment when the push is past the window. */
function activityReader(hosts: Hosts, pulls: readonly Pull[]): (n: number) => number {
  const seen = new Map<number, number>();
  return (n) => {
    const known = seen.get(n);
    if (known !== undefined) return known;
    const pr = pulls.find((p) => p.number === n)!;
    const rows = hosts.github(`repos/${hosts.repo.owner}/${hosts.repo.name}/activity?ref=${encodeURIComponent(`refs/heads/${pr.head.ref}`)}&per_page=${PAGE}`) as { timestamp: string; activity_type: string }[];
    const pushes = rows.filter((r) => r.activity_type !== "branch_deletion").map((r) => Date.parse(r.timestamp)).filter((t) => !Number.isNaN(t));
    // No recorded push: the pull request's own creation is the latest its branch can be known to have moved.
    let at = pushes.length ? Math.max(...pushes) : Date.parse(pr.created_at);
    if (hosts.now() - at > WINDOW_MS) at = Math.max(at, ...handoffTimes(hosts.comments, hosts.repo, n).map((t) => Date.parse(t)));
    seen.set(n, at);
    return at;
  };
}

interface Judger {
  (issue: Issue): JudgedClaim;
  named(iid: number): boolean;
}

function judger(hosts: Hosts): Judger {
  const pulls = openPulls(hosts);
  const activity = activityReader(hosts, pulls.map((p) => p.pr));
  // Set once a rate limit has outlasted its waits: asking for each remaining issue would wait it all again.
  let limited: string | undefined;
  const one = (issue: Issue): JudgedClaim => {
    const closed = issue.state === "closed";
    const unread = (reason: string): JudgedClaim => ({ issue: issue.iid, closed, prs: [], state: "unread", reason: `could not be read: ${reason}` });
    if (limited) return unread(limited);
    try {
      // An issue with no comment holds no CLAIMED note, so it costs no request.
      const note = issue.user_notes_count === 0 ? undefined : newestNote(hosts.gitlab, issue.iid);
      const branch = grammarClaim(note)?.branch;
      const prs = pulls.filter((p) => p.names.has(issue.iid) || (branch !== undefined && p.pr.head.ref === branch)).map((p) => p.pr.number);
      return judge({ issue: issue.iid, closed, note, prs }, hosts.now(), activity);
    } catch (e) {
      if (message(e).startsWith("GitLab rate limit")) limited = message(e);
      return unread(message(e));
    }
  };
  return Object.assign(one, { named: (iid: number) => pulls.some((p) => p.names.has(iid)) });
}

const claimedIssues = (gitlab: GlabApi): Issue[] =>
  pages<Issue>((page) => gitlab.get(`${ISSUES}?labels=claimed&scope=all&per_page=${PAGE}&page=${page}`), "claimed issues");

/** Every open and closed issue carrying `claimed`, judged. */
export function readClaims(hosts: Hosts): JudgedClaim[] {
  return claimedIssues(hosts.gitlab).map(judger(hosts)).sort((a, b) => a.issue - b.issue);
}

export function formatClaim(c: JudgedClaim, now: number): string {
  const age = c.note ? `${((now - c.note.createdAt) / 3_600_000).toFixed(1)} h` : "-";
  const pr = c.state === "held" && c.pr !== undefined ? `#${c.pr}` : "-";
  return `GitLab#${c.issue}  ${c.state}  claimant: ${c.note?.person ?? "-"}  branch: ${c.note?.branch ?? "-"}  note age: ${age}  pull request: ${pr}${c.reason ? `  (${c.reason})` : ""}`;
}

const stamp = (now: number): string => new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z");
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function checkPerson(person: string): string {
  const name = person.trim();
  if (!name || /\(session |[:\p{Cc}]/u.test(name)) throw new Error(`--person must be a name with no colon or control character: ${JSON.stringify(person)}`);
  return name;
}

// A write GitLab answered 429 was refused before it was applied, so it is sent again; no other failure is.
function write(hosts: Hosts, method: "POST" | "PUT", path: string, body: unknown): void {
  retryOnRateLimit(() => hosts.gitlab.send(method, path, body), `${method} ${path}`, {
    sleep: hosts.sleep ?? blockingSleep,
    onRetry: (seconds) => console.error(`claims: GitLab answered 429 to a write; sending it again in ${seconds} s`),
    source: { host: "GitLab", retried: (e) => (isRateLimited(e) ? "429 (rate limit)" : undefined) },
  });
}
const label = (hosts: Hosts, iid: number, change: "add_labels" | "remove_labels"): void => write(hosts, "PUT", `${ISSUES}/${iid}`, { [change]: "claimed" });
const note = (hosts: Hosts, iid: number, body: string): void => write(hosts, "POST", `${ISSUES}/${iid}/notes`, { body });

export function claimIssue(hosts: Hosts, want: { issue: number; person: string; session: string; branch: string }): string {
  const person = checkPerson(want.person);
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(want.session)) throw new Error(`--session must be a session id of letters, digits, dots, dashes or underscores: ${JSON.stringify(want.session)}`);
  const line = `CLAIMED ${stamp(hosts.now())} by ${person} (session ${want.session}): ${want.branch}`;
  if (parseClaimNote(line, new Date(hosts.now()).toISOString())?.branch !== want.branch) throw new Error(`--branch must be a branch name such as claude/<name> or feature/<name>: ${JSON.stringify(want.branch)}`);
  const target = hosts.gitlab.get(`${ISSUES}/${want.issue}`) as Issue;
  if (target.state === "closed") throw new Error(`refused: GitLab#${want.issue} is closed`);
  const one = judger(hosts);
  // Only claims with no pull request count toward the limit, so an issue a pull request names is not read.
  const claims = claimedIssues(hosts.gitlab).filter((i) => i.iid === want.issue || !one.named(i.iid)).map(one);
  const refusal = claimRefusal(claims, want);
  if (refusal) throw new Error(`refused: ${refusal}`);
  // The note goes first: a label with no note is what `expire` releases.
  note(hosts, want.issue, line);
  try {
    label(hosts, want.issue, "add_labels");
  } catch (e) {
    throw new Error(`GitLab#${want.issue}: the note "${line}" was written but the claimed label was not added: ${message(e)}`);
  }
  return line;
}

/** Removes the label, then writes the note. Returns what went wrong, naming the issue, or undefined. */
function writeRelease(hosts: Hosts, claim: { issue: number; note?: ClaimNote }, person: string, reason: string): string | undefined {
  const line = `RELEASED ${stamp(hosts.now())} by ${person}: ${reason}; branch ${grammarClaim(claim.note)?.branch ?? "unknown"}`;
  try {
    label(hosts, claim.issue, "remove_labels");
  } catch (e) {
    return `GitLab#${claim.issue} was not released: ${message(e)}`;
  }
  try {
    note(hosts, claim.issue, line);
  } catch (e) {
    return `GitLab#${claim.issue}: the claimed label was removed but the note "${line}" was not written: ${message(e)}`;
  }
  return undefined;
}

interface ExpireResult { expired: JudgedClaim[]; released: number[]; kept: JudgedClaim[]; failed: string[] }

const notReleased = (c: JudgedClaim): string => `GitLab#${c.issue} was not released: it ${c.reason}`;

/** Lists what has expired; with `act`, releases each, after reading it again so a claim made meanwhile stays. */
export function expireClaims(hosts: Hosts, by: string, act: boolean): ExpireResult {
  const person = checkPerson(by);
  const claims = readClaims(hosts);
  const expired = claims.filter((c) => c.state === "expired" || c.state === "no claimant");
  const result: ExpireResult = { expired, released: [], kept: [], failed: claims.filter((c) => c.state === "unread").map(notReleased) };
  if (!act || expired.length === 0) return result;
  const again = judger(hosts);
  for (const c of expired) {
    let fresh: JudgedClaim;
    try {
      const issue = hosts.gitlab.get(`${ISSUES}/${c.issue}`) as Issue;
      if (!issue.labels.includes("claimed")) continue;
      fresh = again(issue);
    } catch (e) {
      result.failed.push(`GitLab#${c.issue} was not released: it could not be read again: ${message(e)}`);
      continue;
    }
    if (fresh.state === "unread") { result.failed.push(notReleased(fresh)); continue; }
    if (fresh.state === "held") { result.kept.push(fresh); continue; }
    const problem = writeRelease(hosts, fresh, person, fresh.reason!);
    if (problem) result.failed.push(problem);
    else result.released.push(fresh.issue);
  }
  return result;
}

export function releaseClaim(hosts: Hosts, want: { issue: number; person: string; reason: string }): void {
  const person = checkPerson(want.person);
  // One line: GitLab runs a note line that opens with `/` as a command.
  const reason = want.reason.replace(/[\s\p{Cc}]+/gu, " ").trim();
  if (!reason) throw new Error("--reason must say why");
  const issue = hosts.gitlab.get(`${ISSUES}/${want.issue}`) as Issue;
  if (!issue.labels.includes("claimed")) throw new Error(`refused: GitLab#${want.issue} does not carry the claimed label`);
  const problem = writeRelease(hosts, { issue: want.issue, note: newestNote(hosts.gitlab, want.issue) }, person, reason);
  if (problem) throw new Error(problem);
}
