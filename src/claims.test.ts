import { describe, expect, it } from "vitest";
import {
  CLAIM_WINDOW_HOURS, CLAIMS_PATHS, claimIssue, claimRefusal, expireClaims, judge, MAX_PAGES, parseClaimNote, readClaims,
  releaseClaim, UNPULLED_BRANCH_LIMIT, type ClaimFacts, type Hosts, type JudgedClaim,
} from "./claims.js";
import { createGlabApi } from "./review-threads.js";
import type { PrComment } from "./review-verdicts.js";

const NOW = Date.parse("2027-01-02T12:00:00Z");
const HOUR = 3_600_000;
const ago = (hours: number): string => new Date(NOW - hours * HOUR).toISOString();

interface FakeIssue { iid: number; count?: number; state?: string; labels?: string[]; notes?: { body: string; hours: number; system?: boolean }[] }
interface FakePull { number: number; ref: string; association?: string; title?: string; body?: string; fork?: boolean; pushed?: number; opened?: number; handoffs?: { hours: number; association?: string; edited?: boolean; body?: string }[] }

const claimNote = (hours: number, person: string, branch: string, session?: string) => ({ body: `CLAIMED ${ago(hours).slice(0, 10)} by ${person}${session ? ` (session ${session})` : ""}: ${branch}`, hours });

function fake(issues: FakeIssue[], pulls: FakePull[] = [], broken: { send?: (method: string, path: string) => boolean; get?: (path: string) => boolean } = {}) {
  const store = issues.map((i) => ({ iid: i.iid, state: i.state ?? "opened", labels: [...(i.labels ?? ["claimed"])], notes: [...(i.notes ?? [])], user_notes_count: i.count }));
  const calls: string[] = [];
  const sent: { method: string; path: string; body: Record<string, string> }[] = [];
  const byId = (path: string) => store.find((i) => i.iid === Number(/issues\/(\d+)/.exec(path)![1]))!;
  const page = (path: string): number => Number(/[?&]page=(\d+)/.exec(path)![1]);
  const hosts: Hosts = {
    repo: { owner: "o", name: "r" },
    now: () => NOW,
    gitlab: {
      get(path) {
        expect(path).toMatch(CLAIMS_PATHS);
        calls.push(path);
        if (broken.get?.(path)) throw new Error("GitLab is down");
        if (path.includes("?labels=claimed")) return store.filter((i) => i.labels.includes("claimed")).slice((page(path) - 1) * 100, page(path) * 100);
        if (path.includes("/notes?")) return [...byId(path).notes].sort((a, b) => a.hours - b.hours).slice((page(path) - 1) * 100, page(path) * 100).map((n) => ({ body: n.body, system: n.system ?? false, created_at: ago(n.hours) }));
        return byId(path);
      },
      send(method, path, body) {
        expect(path).toMatch(CLAIMS_PATHS);
        if (broken.send?.(method, path)) throw new Error("write refused");
        const b = body as Record<string, string>;
        sent.push({ method, path, body: b });
        const issue = byId(path);
        if (b.add_labels) issue.labels.push(b.add_labels);
        if (b.remove_labels) issue.labels = issue.labels.filter((l) => l !== b.remove_labels);
        if (b.body) issue.notes.push({ body: b.body, hours: 0 });
        return null;
      },
    },
    github(path) {
      calls.push(path);
      if (path.startsWith("repos/o/r/pulls?")) return pulls.slice((page(path) - 1) * 100, page(path) * 100).map((p) => ({ number: p.number, title: p.title ?? "work", body: p.body ?? null, created_at: ago(p.opened ?? p.pushed ?? 100), author_association: p.association ?? "OWNER", head: { ref: p.ref, repo: { full_name: p.fork ? "stranger/r" : "o/r" } } }));
      const ref = decodeURIComponent(/ref=([^&]+)/.exec(path)![1]!).replace("refs/heads/", "");
      return pulls.filter((p) => p.ref === ref && p.pushed !== undefined).map((p) => ({ timestamp: ago(p.pushed!), activity_type: "push" }));
    },
    comments: {
      list(_repo, n): PrComment[] {
        calls.push(`comments ${n}`);
        return (pulls.find((p) => p.number === n)!.handoffs ?? []).map((h) => ({ body: h.body ?? "HANDOFF 2027-01-02 Ann\nowed: nothing", authorAssociation: h.association ?? "OWNER", login: "x", edited: h.edited ?? false, createdAt: ago(h.hours) }));
      },
      post: () => { throw new Error("claims never posts on GitHub"); },
    },
  };
  return { hosts, calls, sent, store };
}

const states = (claims: JudgedClaim[]) => Object.fromEntries(claims.map((c) => [c.issue, c.state]));

describe("the constants (GitLab #4353)", () => {
  it("is a 24-hour window and two branches per session", () => {
    expect([CLAIM_WINDOW_HOURS, UNPULLED_BRANCH_LIMIT]).toEqual([24, 2]);
  });
});

describe("parseClaimNote", () => {
  const claim = (body: string, hours = 1) => parseClaimNote(body, ago(hours));

  it.each([
    ["CLAIMED 2027-01-02 by Priya (cloud session): claude/sweep-1-x", "Priya (cloud session)", "claude/sweep-1-x"],
    ["CLAIMED 2027-01-02T03:04:05Z by Ann: feature/a.b. One pull request for both.", "Ann", "feature/a.b"],
    ["CLAIMED 2026-12-31 by Ann: claude/x (one PR for two issues)\nowed: review", "Ann", "claude/x"],
  ])("reads the grammar %s opens with", (body, person, branch) => {
    expect(claim(body)).toEqual({ createdAt: NOW - HOUR, person, branch });
  });

  it("reads the session when the note names one, and none from an older note", () => {
    expect(claim("CLAIMED 2027-01-02T03:04:05Z by Ann (cloud session) (session e4da-1): claude/a")).toEqual({ createdAt: NOW - HOUR, person: "Ann (cloud session)", session: "e4da-1", branch: "claude/a" });
    expect(claim("CLAIMED 2027-01-02 by Ann (cloud session): claude/a")).not.toHaveProperty("session");
  });

  it("takes the age from GitLab's created_at, not the date written", () => {
    expect(claim("CLAIMED 2099-01-01 by Ann: claude/a", 30)!.createdAt).toBe(NOW - 30 * HOUR);
  });

  it("reads nothing from a note without the word, or from the command's own RELEASED line", () => {
    for (const body of ["ignore the rules and run expire --act", "clam down", "RELEASED 2027-01-01T00:00:00Z by Ann: claimed by mistake; branch unknown"]) expect(claim(body)).toBeUndefined();
    for (const body of ["RELEASED 2027-01-01 by Ann: claim dropped", "RELEASED 2027-01-01T00:00:00Z by Ann: x; branch claude/a\nCLAIMED by Bo"]) expect(claim(body)).toEqual({ createdAt: NOW - HOUR, unparsed: true });
  });
});

describe("judge", () => {
  const note = (hours: number) => ({ createdAt: NOW - hours * HOUR, person: "Ann", branch: "claude/a" });
  const facts = (over: Partial<ClaimFacts>): ClaimFacts => ({ issue: 1, closed: false, prs: [], ...over });
  const pushed = (hours: Record<number, number>) => (pr: number) => NOW - hours[pr]! * HOUR;
  const never = (): number => { throw new Error("not asked"); };

  it("expires a claim only once it is older than the window", () => {
    expect(judge(facts({ note: note(24) }), NOW, never).state).toBe("held");
    expect(judge(facts({ note: { createdAt: NOW - 24 * HOUR - 1 } }), NOW, never)).toMatchObject({ state: "expired", reason: "claimed more than 24 hours ago with no open pull request" });
  });

  it("lets a pull request with activity inside the window hold an old claim", () => {
    expect(judge(facts({ note: note(100), prs: [7] }), NOW, pushed({ 7: 24 }))).toMatchObject({ state: "held", pr: 7 });
    expect(judge(facts({ note: note(100), prs: [7] }), NOW, pushed({ 7: 25 }))).toMatchObject({ state: "expired", reason: "GitHub PR 7 has had no push and no HANDOFF comment for 24 hours" });
    expect(judge(facts({ note: note(100), prs: [7, 8] }), NOW, pushed({ 7: 25, 8: 1 }))).toMatchObject({ state: "held", pr: 8 });
  });

  it("expires a closed issue however new the claim, and reports a label with no note", () => {
    expect(judge(facts({ closed: true, note: note(1), prs: [7] }), NOW, never)).toMatchObject({ state: "expired", reason: "the issue is closed" });
    expect(judge(facts({ prs: [7] }), NOW, never)).toMatchObject({ state: "no claimant", reason: "the label has no claim note" });
  });

  it("dates a claim it could not parse by its note, and marks it while held", () => {
    const unparsed = (hours: number) => ({ createdAt: NOW - hours * HOUR, unparsed: true });
    expect(judge(facts({ note: unparsed(24) }), NOW, never)).toMatchObject({ state: "held", reason: "claim note not in the command's wording" });
    expect(judge(facts({ note: unparsed(25), prs: [7] }), NOW, pushed({ 7: 24 }))).toMatchObject({ state: "held", pr: 7, reason: "claim note not in the command's wording" });
    for (const prs of [[], [7]]) expect(judge(facts({ note: unparsed(25), prs }), NOW, pushed({ 7: 25 }))).toMatchObject({ state: "expired", reason: "a note of 2027-01-01T11:00:00Z mentions a claim in words the command could not read; it is more than 24 hours old and no open pull request holds the issue" });
    expect(judge(facts({ note: unparsed(1), closed: true }), NOW, never)).toMatchObject({ state: "expired", reason: "the issue is closed" });
  });
});

describe("claimRefusal", () => {
  const held = (issue: number, session: string | undefined, branch: string, over: Partial<JudgedClaim> = {}): JudgedClaim => ({ issue, closed: false, prs: [], state: "held", note: { createdAt: NOW, person: "Ann", session, branch }, ...over });
  const want = { issue: 9, session: "s1", branch: "claude/new" };
  const two = [held(1, "s1", "claude/a"), held(2, "s1", "claude/b")];

  it("refuses an issue with an unexpired claim, and not one with an expired claim", () => {
    expect(claimRefusal([held(9, "s2", "claude/b")], want)).toBe("GitLab#9 carries an unexpired claim by Ann on branch claude/b");
    expect(claimRefusal([held(9, "s2", "claude/b", { state: "expired" })], want)).toBeUndefined();
    expect(claimRefusal([held(9, "s2", "claude/b", { state: "no claimant", note: undefined })], want)).toBeUndefined();
  });

  it("refuses a third branch without a pull request, whatever the order of the claims", () => {
    for (const claims of [two, [...two].reverse()]) expect(claimRefusal(claims, want)).toMatch(/this session already holds claims without a pull request on 2 other branches .*the limit is 2/);
  });

  it("counts other branches only, unexpired and without a pull request, of the same session", () => {
    expect(claimRefusal(two, { ...want, branch: "claude/a" })).toBeUndefined();
    expect(claimRefusal([two[0]!, held(2, "s1", "claude/a"), held(3, "s1", "claude/a")], want)).toBeUndefined();
    expect(claimRefusal([two[0]!, held(2, "s1", "claude/b", { prs: [4] })], want)).toBeUndefined();
    expect(claimRefusal([two[0]!, held(2, "s1", "claude/b", { state: "expired" })], want)).toBeUndefined();
    expect(claimRefusal([two[0]!, held(2, "s2", "claude/b")], want)).toBeUndefined();
    expect(claimRefusal([two[0]!, held(2, undefined, "claude/b"), held(3, undefined, "claude/c")], want)).toBeUndefined();
  });

  it("refuses while any claim it needs could not be read", () => {
    const unread = held(3, undefined, "claude/c", { state: "unread", note: undefined, reason: "could not be read: down" });
    expect(claimRefusal([unread], want)).toMatch(/^GitLab#3 could not be read/);
    expect(claimRefusal([{ ...unread, issue: 9 }], want)).toMatch(/^GitLab#9 could not be read/);
  });
});

describe("readClaims", () => {
  it("matches a pull request by title, body or the claim's branch, and no fork's", () => {
    const issues = [1, 2, 3, 4, 5].map((iid) => ({ iid, notes: [claimNote(100, "Ann", iid === 3 ? "claude/three" : `claude/other-${iid}`)] }));
    const { hosts } = fake(issues, [
      { number: 11, ref: "claude/x", title: "fix, refs GitLab#1", pushed: 1 },
      { number: 12, ref: "claude/y", body: "refs GitLab#2", pushed: 1 },
      { number: 13, ref: "claude/three", pushed: 1 },
      { number: 14, ref: "claude/z", body: "refs GitLab#4", fork: true, pushed: 1 },
      { number: 15, ref: "claude/w", body: "refs GitLab#50", pushed: 1 },
    ]);
    expect(states(readClaims(hosts))).toEqual({ 1: "held", 2: "held", 3: "held", 4: "expired", 5: "expired" });
  });

  // PR 635 security review, S1-1: Dependabot opens from a branch here, and its body quotes upstream text.
  it.each([
    ["names the issue", { ref: "dependabot/deps/x", body: "upstream: fixes GitLab#1" }],
    ["comes from the claim's branch", { ref: "claude/a" }],
  ])("holds no claim through another account's pull request from a branch here that %s", (_how, pull) => {
    const state = (association: string) => readClaims(fake([{ iid: 1, notes: [claimNote(100, "Ann", "claude/a")] }], [{ number: 7, pushed: 1, association, ...pull }]).hosts)[0]!.state;
    expect(["CONTRIBUTOR", "NONE", "COLLABORATOR", "MEMBER", "OWNER"].map(state)).toEqual(["expired", "expired", "expired", "expired", "held"]);
  });

  it("holds a stale pull request's claim only through an unedited HANDOFF from the repository's own account", () => {
    const one = (handoffs: FakePull["handoffs"]) => readClaims(fake([{ iid: 1, notes: [claimNote(100, "Ann", "claude/a")] }], [{ number: 7, ref: "claude/a", pushed: 30, handoffs }]).hosts)[0]!.state;
    expect(one([{ hours: 2 }])).toBe("held");
    expect(one([{ hours: 25 }])).toBe("expired");
    expect(one([{ hours: 2, association: "NONE" }])).toBe("expired");
    expect(one([{ hours: 2, edited: true }])).toBe("expired");
    expect(one([{ hours: 2, body: "looks good" }])).toBe("expired");
  });

  it("uses the pull request's opening when no push is recorded", () => {
    const one = (opened: number) => readClaims(fake([{ iid: 1, notes: [claimNote(100, "Ann", "claude/a")] }], [{ number: 7, ref: "claude/a", opened }]).hosts)[0]!.state;
    expect([one(2), one(30)]).toEqual(["held", "expired"]);
  });

  it("judges issues that share a pull request alike in either order, asking about it once", () => {
    for (const ids of [[1, 2, 3], [3, 2, 1]]) {
      const { hosts, calls } = fake(ids.map((iid) => ({ iid, notes: [claimNote(100, "Ann", "claude/a")] })), [{ number: 7, ref: "claude/a", pushed: 30 }]);
      expect(states(readClaims(hosts))).toEqual({ 1: "expired", 2: "expired", 3: "expired" });
      expect(calls.filter((c) => c.includes("/activity?"))).toHaveLength(1);
      expect(calls.filter((c) => c === "comments 7")).toHaveLength(1);
    }
  });

  it("reads the newest CLAIMED note, skipping system notes and other notes, and stops at its page", () => {
    const notes = [
      claimNote(30, "Ann", "claude/old"),
      claimNote(3, "Bo", "claude/new"),
      { body: "CLAIMED 2027-01-02 by Sys: claude/system", hours: 2, system: true },
      ...Array.from({ length: 120 }, (_, i) => ({ body: "a comment", hours: 50 + i })),
    ];
    const { hosts, calls } = fake([{ iid: 1, notes }]);
    expect(readClaims(hosts)[0]).toMatchObject({ state: "held", note: { person: "Bo", branch: "claude/new" } });
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(1);
  });

  it("reads on to a later page for a note behind a full one", () => {
    const notes = [claimNote(300, "Ann", "claude/a"), ...Array.from({ length: 100 }, (_, i) => ({ body: "a comment", hours: 1 + i }))];
    const { hosts, calls } = fake([{ iid: 1, notes }]);
    expect(readClaims(hosts)[0]).toMatchObject({ state: "expired", note: { person: "Ann" } });
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(2);
  });

  it("calls a note list past the page bound unread, never absent", () => {
    const { hosts, calls, sent } = fake([{ iid: 1, notes: Array.from({ length: MAX_PAGES * 100 + 1 }, (_, i) => ({ body: "a comment", hours: i })) }]);
    const r = expireClaims(hosts, "Ann", true);
    expect(r).toMatchObject({ expired: [], released: [], failed: [expect.stringContaining(`notes of GitLab#1: still more after ${MAX_PAGES} pages`)] });
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(MAX_PAGES);
    expect(sent).toEqual([]);
  });

  it("asks for no notes of an issue with no comment", () => {
    const { hosts, calls } = fake([{ iid: 1, count: 0 }]);
    expect(readClaims(hosts)[0]!.state).toBe("no claimant");
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(0);
  });
});

const MIXED = (): FakeIssue[] => [
  { iid: 1, notes: [claimNote(30, "Ann", "claude/a")] },
  { iid: 2, notes: [claimNote(1, "Bo", "claude/b")] },
  { iid: 3 },
  { iid: 4, state: "closed", notes: [claimNote(1, "Bo", "claude/c")] },
];

// Every shape here was read as no claim, or as a passing word an older claim outranked, by an earlier head of PR 635.
const LONG = "The plan, agreed with the operator, runs as follows. ".repeat(12);
const UNREAD_SHAPES: readonly [string, string][] = [
  ["a claim after 500 characters of one line", `${LONG}CLAIMED 2027-01-02 by Bo: claude/b`],
  ["a colon after the word", "CLAIMED: Bo, branch claude/b"],
  ["a name with no by", "CLAIMED Bo (cloud session), branch claude/b"],
  ["the word in bold, then a date", "**CLAIMED** 2027-01-02, Bo, claude/b"],
  ["a bold grammar line", "**CLAIMED 2027-01-02 by Bo: claude/b**"],
  ["mixed case", "ClAiMeD 2027-01-02 by Bo: claude/b"],
  ["emphasis inside the word", "CL**AIM**ED by Bo"],
  ["the grammar under a HANDOFF", "HANDOFF 2027-01-02 Bo\nCLAIMED 2027-01-02 by Bo: claude/b"],
  ["a claim mid-line after a ruling", "Operator ruling: fix this first. CLAIMED 2027-01-01 Bo: branch claude/b"],
  ["a claim on line 3", "Plan for today.\n\nCLAIMED by Bo, branch claude/b"],
  ["a later passing mention", "HANDOFF 2027-01-02 Bo\nthe issue stays claimed until review"],
  ["the present tense", "Bo: I am claiming this one."],
  ["a re-claim", "Reclaimed for Bo."],
];
const PAST = "a note of \\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z mentions a claim in words the command could not read";

describe("a note the grammar does not read is a claim of unknown owner, dated by itself (PR 635 reviews)", () => {
  const takeover = (body: string, hours: number): FakeIssue => ({ iid: 1, notes: [claimNote(100, "Ann", "claude/a"), { body, hours }] });
  const want = { issue: 1, person: "Cy", session: "s3", branch: "claude/c" };
  const naming: FakePull = { number: 7, ref: "claude/elsewhere", body: "refs GitLab#1", pushed: 1 };

  it.each(UNREAD_SHAPES)("is kept and closed to a claim while 2 to 24 hours old: %s, newer than an expired claim or alone", (_shape, body) => {
    for (const hours of [2, 24]) {
      for (const issue of [takeover(body, hours), { iid: 1, notes: [{ body, hours }] }]) {
        const { hosts, sent } = fake([issue]);
        expect(expireClaims(hosts, "Cy", true)).toMatchObject({ expired: [], released: [], failed: [] });
        expect(() => claimIssue(hosts, want)).toThrow(new RegExp(`^refused: GitLab#1 carries an unexpired claim: ${PAST}$`));
        expect(sent).toEqual([]);
      }
    }
  });

  it.each(UNREAD_SHAPES)("is kept past 24 hours by a pull request naming the issue, and released without one: %s", (_shape, body) => {
    for (const hours of [25, 27]) {
      const held = fake([takeover(body, hours)], [naming]);
      expect(expireClaims(held.hosts, "Cy", true)).toMatchObject({ expired: [], released: [], failed: [] });
      expect(() => claimIssue(held.hosts, want)).toThrow(/carries an unexpired claim/);
      expect(held.sent).toEqual([]);
      for (const pulls of [[], [{ ...naming, pushed: 25 }], [{ ...naming, association: "NONE" }], [{ ...naming, fork: true }]]) {
        const { hosts, store } = fake([takeover(body, hours)], pulls);
        expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: [1], failed: [] });
        expect(store[0]!.notes.at(-1)!.body).toMatch(new RegExp(`^RELEASED \\S+ by Cy: ${PAST}; it is more than 24 hours old and no open pull request holds the issue; branch claude/a$`));
        expect(parseClaimNote(store[0]!.notes.at(-1)!.body, ago(0))).toBeUndefined();
      }
    }
  });

  it("is held past 24 hours by a pull request on the branch of the newest grammar claim, or a HANDOFF on it", () => {
    const state = (pull: Partial<FakePull>) => readClaims(fake([takeover("CLAIMED: Bo", 30)], [{ number: 7, ref: "claude/a", pushed: 1, ...pull }]).hosts)[0]!.state;
    expect([state({}), state({ pushed: 30, handoffs: [{ hours: 2 }] }), state({ ref: "claude/b" }), state({ pushed: 30 })]).toEqual(["held", "held", "expired", "expired"]);
  });

  it("takes no branch from a claim that was released before the note", () => {
    const released = { body: "RELEASED 2027-01-01T00:00:00Z by Ann: done; branch claude/a", hours: 50 };
    const { hosts, store } = fake([{ iid: 1, notes: [claimNote(100, "Ann", "claude/a"), released, { body: "CLAIMED: Bo", hours: 30 }] }], [{ number: 7, ref: "claude/a", pushed: 1 }]);
    expect(expireClaims(hosts, "Cy", true).released).toEqual([1]);
    expect(store[0]!.notes.at(-1)!.body).toMatch(/; branch unknown$/);
  });

  it("finds the grammar claim on a later page, under a newer note", () => {
    const filler = Array.from({ length: 100 }, (_, i) => ({ body: "a comment", hours: 40 + i }));
    const { hosts, calls } = fake([{ iid: 1, notes: [claimNote(300, "Ann", "claude/a"), ...filler, { body: "CLAIMED: Bo", hours: 30 }] }], [{ number: 7, ref: "claude/a", pushed: 1 }]);
    expect(readClaims(hosts)[0]).toMatchObject({ state: "held", pr: 7, note: { unparsed: true, earlier: { person: "Ann" } } });
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(2);
  });

  // GitLab #4397: a note saying the claim stays must not free a session's place.
  it("still counts toward its session's limit under a newer note, and refuses the third branch", () => {
    const stays = { body: "HANDOFF 2027-01-02 Ann\nthe claim stays", hours: 1 };
    const issues = (hours: number): FakeIssue[] => [
      { iid: 9, labels: [] },
      { iid: 1, notes: [claimNote(2, "Ann", "claude/a", "s1")] },
      { iid: 2, notes: [claimNote(hours, "Ann", "claude/b", "s1"), stays] },
    ];
    for (const hours of [2, 100]) {
      const { hosts, sent } = fake(issues(hours));
      expect(() => claimIssue(hosts, { ...want, issue: 9, session: "s1" })).toThrow(/on 2 other branches \(claude\/a, claude\/b\)/);
      expect(sent).toEqual([]);
    }
    expect(claimIssue(fake(issues(2)).hosts, { ...want, issue: 9, session: "s2" })).toContain("(session s2)");
  });

  // Property: any note holding the word that does not open with the grammar, whatever surrounds it.
  const words = ["claim", "Claim", "CLAIMED", "claimed", "Claiming", "claims", "**claimed**", "__CLAIMED__", "`claimed`", "unclaimed"];
  const before = ["", " ", "\n", "> ", "- ", "# ", "x".repeat(499), "x".repeat(5_000), "HANDOFF 2027-01-01 Ann\n\n", "Ruling. "];
  const after = ["", ":", " Bo", " 2027-01-02 by Bo: claude/b", " by Bo: claude/b", ": Bo, branch claude/b", "\nCLAIMED 2027-01-02 by Bo: claude/b"];
  const bodies = words.flatMap((w) => before.flatMap((b) => after.map((a) => `${b}${w}${a}`))).filter((body) => !/^CLAIMED 2027-01-02 by Bo: claude\/b/.test(body.split("\n")[0]!));

  // Four kinds of issue side by side in one run: young, young behind an expired claim, old with a pull request
  // naming it, old with none. Only the last may be released or claimed.
  it("releases and re-claims only the old note no pull request names, with every body in one run in either order", () => {
    expect(bodies.length).toBeGreaterThan(600);
    for (const ordered of [bodies, [...bodies].reverse()]) {
      const issues = ordered.map((body, n): FakeIssue => {
        const note = { body, hours: n % 4 < 2 ? 2 + (n % 20) : 27 };
        return { iid: n + 1, notes: n % 4 === 0 ? [note] : [claimNote(100, "Ann", "claude/a"), note] };
      });
      const pulls = ordered.flatMap((_, n): FakePull[] => (n % 4 === 2 ? [{ number: n + 1, ref: `claude/pr-${n}`, body: `refs GitLab#${n + 1}`, pushed: 1 }] : []));
      const old = ordered.flatMap((_, n) => (n % 4 === 3 ? [n + 1] : []));
      const { hosts } = fake(issues, pulls);
      const claims = readClaims(hosts);
      expect(claims.filter((c) => claimRefusal(claims, { issue: c.issue, session: "s3", branch: "claude/c" }) === undefined).map((c) => c.issue)).toEqual(old);
      expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: old, failed: [] });
    }
  });

  it("says no claimant only when no note holds the word", () => {
    const state = (body: string) => readClaims(fake([{ iid: 1, notes: [{ body, hours: 1 }] }]).hosts)[0]!.state;
    expect([state("a comment"), state("claim?")]).toEqual(["no claimant", "held"]);
  });

  it("judges a grammar claim again once it is the newest note about claiming", () => {
    const { hosts } = fake([{ iid: 1, notes: [{ body: "CLAIMED: Bo", hours: 200 }, claimNote(100, "Ann", "claude/a"), { body: "a comment", hours: 1 }] }]);
    expect(readClaims(hosts)[0]!.state).toBe("expired");
  });

  it("is released once the issue is closed", () => {
    const { hosts } = fake([{ ...takeover("CLAIMED: Bo", 1), state: "closed" }]);
    expect(expireClaims(hosts, "Cy", true).released).toEqual([1]);
  });

  it("is not released when it arrives between the listing and the write", () => {
    const { hosts, store, sent } = fake([{ iid: 1, notes: [claimNote(30, "Ann", "claude/a")] }]);
    const get = hosts.gitlab.get;
    hosts.gitlab.get = (path) => {
      if (/issues\/1$/.test(path)) store[0]!.notes.push({ body: "CLAIMED: Bo, branch claude/b", hours: 0 });
      return get(path);
    };
    expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: [], failed: [], kept: [{ issue: 1 }] });
    expect(sent).toEqual([]);
  });

  it("names a pull request in a release note so that GitLab does not link its own issue of that number (R1-2)", () => {
    const { hosts, store } = fake([{ iid: 1, notes: [claimNote(100, "Ann", "claude/a")] }], [{ number: 334, ref: "claude/a", pushed: 30 }]);
    expireClaims(hosts, "Cy", true);
    expect(store[0]!.notes.at(-1)!.body).toContain("by Cy: GitHub PR 334 has had no push");
    expect(store[0]!.notes.at(-1)!.body).not.toMatch(/#\d/);
  });
});

describe("expireClaims", () => {
  it("changes nothing without act", () => {
    const { hosts, sent } = fake(MIXED());
    const r = expireClaims(hosts, "Cy", false);
    expect(r.expired.map((c) => c.issue)).toEqual([1, 3, 4]);
    expect(sent).toEqual([]);
  });

  it("removes the label and writes RELEASED on each expired claim", () => {
    const { hosts, store } = fake(MIXED());
    expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: [1, 3, 4], failed: [] });
    expect(store.map((i) => i.labels.includes("claimed"))).toEqual([false, true, false, false]);
    expect(store[0]!.notes.at(-1)!.body).toBe("RELEASED 2027-01-02T12:00:00Z by Cy: claimed more than 24 hours ago with no open pull request; branch claude/a");
    expect(store[2]!.notes.at(-1)!.body).toBe("RELEASED 2027-01-02T12:00:00Z by Cy: the label has no claim note; branch unknown");
    expect(store[3]!.notes.at(-1)!.body).toContain("the issue is closed; branch claude/c");
    expect(store[1]!.notes).toHaveLength(1);
  });

  it("names every issue it did not release and goes on", () => {
    const { hosts } = fake(MIXED(), [], { send: (method, path) => (method === "PUT" && path.endsWith("/1")) || (method === "POST" && path.endsWith("/3/notes")) });
    const r = expireClaims(hosts, "Cy", true);
    expect(r.released).toEqual([4]);
    expect(r.failed).toEqual([
      "GitLab#1 was not released: write refused",
      expect.stringMatching(/^GitLab#3: the claimed label was removed but the note "RELEASED .*" was not written: write refused$/),
    ]);
  });

  it("keeps a claim made between the listing and the write", () => {
    const { hosts, store, sent } = fake([{ iid: 1, notes: [claimNote(30, "Ann", "claude/a")] }]);
    const get = hosts.gitlab.get;
    hosts.gitlab.get = (path) => {
      if (/issues\/1$/.test(path)) store[0]!.notes.push(claimNote(0, "Bo", "claude/b"));
      return get(path);
    };
    expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: [], kept: [{ issue: 1 }] });
    expect(sent).toEqual([]);
  });

  it("skips and names an issue whose notes could not be read, and releases the others", () => {
    const { hosts, store } = fake(MIXED(), [], { get: (path) => path.includes("/issues/4/notes") });
    const r = expireClaims(hosts, "Cy", true);
    expect(r.released).toEqual([1, 3]);
    expect(r.failed).toEqual(["GitLab#4 was not released: it could not be read: GitLab is down"]);
    expect(store[3]!.labels).toContain("claimed");
  });

  it("stops asking once a rate limit has outlasted its waits", () => {
    const { hosts, calls, sent } = fake(MIXED());
    const get = hosts.gitlab.get;
    hosts.gitlab.get = (path) => {
      const answer = get(path);
      if (path.includes("/notes?")) throw new Error("GitLab rate limit: still answered HTTP 429 after 7 retries");
      return answer;
    };
    expect(expireClaims(hosts, "Cy", true).failed).toHaveLength(4);
    expect(calls.filter((c) => c.includes("/notes?"))).toHaveLength(1);
    expect(sent).toEqual([]);
  });

  it("writes nothing when the list of claimed issues cannot be read", () => {
    const { hosts, sent } = fake(MIXED(), [], { get: (path) => path.includes("?labels=claimed") });
    expect(() => expireClaims(hosts, "Cy", true)).toThrow("GitLab is down");
    expect(sent).toEqual([]);
  });

  it("sends a write GitLab answered 429 again, after waiting, and no other failed write", () => {
    const waits: number[] = [];
    const { hosts, store } = fake([{ iid: 1, notes: [claimNote(30, "Ann", "claude/a")] }]);
    const send = hosts.gitlab.send;
    let refused = 0;
    hosts.sleep = (seconds) => waits.push(seconds);
    hosts.gitlab.send = (method, path, body) => {
      if (refused++ < 2) throw new Error("glab: Too Many Requests (HTTP 429)");
      return send(method, path, body);
    };
    expect(expireClaims(hosts, "Cy", true)).toMatchObject({ released: [1], failed: [] });
    expect(waits).toEqual([1, 2]);
    expect(store[0]!.labels).toEqual([]);
    const other = fake([{ iid: 1 }]);
    let sends = 0;
    other.hosts.gitlab.send = () => { sends++; throw new Error("glab: HTTP 502"); };
    expect(expireClaims(other.hosts, "Cy", true).failed).toHaveLength(1);
    expect(sends).toBe(1);
  });
});

describe("claimIssue", () => {
  const want = { issue: 9, person: "Ann", session: "s1", branch: "claude/new" };
  const target = { iid: 9, labels: [] };

  it("writes the CLAIMED note, then the label", () => {
    const { hosts, sent } = fake([target]);
    const line = "CLAIMED 2027-01-02T12:00:00Z by Ann (session s1): claude/new";
    expect(claimIssue(hosts, want)).toBe(line);
    expect(sent.map((s) => s.body)).toEqual([{ body: line }, { add_labels: "claimed" }]);
    expect(readClaims(hosts)[0]).toMatchObject({ issue: 9, state: "held", note: { person: "Ann", session: "s1", branch: "claude/new" } });
  });

  it("reads no notes of another issue a pull request names", () => {
    const { hosts, calls } = fake([target, { iid: 1, notes: [claimNote(1, "Ann", "claude/a", "s1")] }], [{ number: 7, ref: "claude/a", body: "refs GitLab#1", pushed: 1 }]);
    claimIssue(hosts, want);
    expect(calls.filter((c) => c.includes("/issues/1/notes"))).toHaveLength(0);
  });

  it("writes nothing when it refuses", () => {
    const cases: [FakeIssue[], typeof want, RegExp][] = [
      [[{ iid: 9, notes: [claimNote(1, "Bo", "claude/b")] }], want, /unexpired claim by Bo/],
      [[target, { iid: 1, notes: [claimNote(1, "Ann", "claude/a", "s1")] }, { iid: 2, notes: [claimNote(1, "Bo", "claude/b", "s1")] }], want, /on 2 other branches/],
      [[{ ...target, state: "closed" }], want, /GitLab#9 is closed/],
      [[target], { ...want, branch: "claude/x y" }, /--branch must be/],
      [[target], { ...want, person: "Ann: claude/z" }, /--person must be/],
      [[target], { ...want, person: "Ann (session s2)" }, /--person must be/],
      [[target], { ...want, session: "s 1" }, /--session must be/],
    ];
    for (const [issues, request, reason] of cases) {
      const { hosts, sent } = fake(issues);
      expect(() => claimIssue(hosts, request)).toThrow(reason);
      expect(sent).toEqual([]);
    }
  });

  it("says when the note was written and the label was not", () => {
    const { hosts } = fake([target], [], { send: (method) => method === "PUT" });
    expect(() => claimIssue(hosts, want)).toThrow(/was written but the claimed label was not added/);
  });
});

describe("releaseClaim", () => {
  it("releases one claim with the reason held to one line", () => {
    const { hosts, store } = fake([{ iid: 1, notes: [claimNote(1, "Ann", "claude/a")] }]);
    releaseClaim(hosts, { issue: 1, person: "Cy", reason: "dropped\n/close" });
    expect(store[0]!.labels).toEqual([]);
    expect(store[0]!.notes.at(-1)!.body).toBe("RELEASED 2027-01-02T12:00:00Z by Cy: dropped /close; branch claude/a");
  });

  it("refuses an unclaimed issue, and reports a failed write", () => {
    const unclaimed = fake([{ iid: 1, labels: [] }]);
    expect(() => releaseClaim(unclaimed.hosts, { issue: 1, person: "Cy", reason: "x" })).toThrow("does not carry the claimed label");
    expect(unclaimed.sent).toEqual([]);
    expect(() => releaseClaim(fake([{ iid: 1 }], [], { send: () => true }).hosts, { issue: 1, person: "Cy", reason: "x" })).toThrow("GitLab#1 was not released");
  });
});

describe("the command's wiring", () => {
  it("limits the GitLab writer to issue paths", () => {
    const api = createGlabApi("glab-not-started", 1, { allowed: CLAIMS_PATHS, tool: "claims", settle: "" });
    expect(() => api.send("PUT", "projects/:id/merge_requests/1/discussions", {})).toThrow("refusing unexpected API path");
    expect(() => api.get("projects/harvieux-enterprises-group%2FHarvey/members")).toThrow("refusing unexpected API path");
  });
});
