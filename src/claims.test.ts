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
interface FakePull { number: number; ref: string; title?: string; body?: string; fork?: boolean; pushed?: number; opened?: number; handoffs?: { hours: number; association?: string; edited?: boolean; body?: string }[] }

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
      if (path.startsWith("repos/o/r/pulls?")) return pulls.map((p) => ({ number: p.number, title: p.title ?? "work", body: p.body ?? null, created_at: ago(p.opened ?? p.pushed ?? 100), head: { ref: p.ref, repo: { full_name: p.fork ? "stranger/r" : "o/r" } } }));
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
  it.each([
    ["CLAIMED 2027-01-02 by Priya (cloud session): claude/sweep-1-x", "Priya (cloud session)", "claude/sweep-1-x"],
    ["CLAIMED 2027-01-02T03:04:05Z by Ann: feature/a.b. One pull request for both.", "Ann", "feature/a.b"],
  ])("reads the grammar of %s", (body, person, branch) => {
    expect(parseClaimNote(body, ago(1))).toEqual({ createdAt: NOW - HOUR, person, branch });
  });

  it("reads the session when the note names one, and none from an older note", () => {
    expect(parseClaimNote("CLAIMED 2027-01-02T03:04:05Z by Ann (cloud session) (session e4da-1): claude/a", ago(1))).toEqual({ createdAt: NOW - HOUR, person: "Ann (cloud session)", session: "e4da-1", branch: "claude/a" });
    expect(parseClaimNote("CLAIMED 2027-01-02 by Ann (cloud session): claude/a", ago(1))).not.toHaveProperty("session");
  });

  it("takes the age from GitLab's created_at, not the date written", () => {
    expect(parseClaimNote("CLAIMED 2099-01-01 by Ann: claude/a", ago(30))!.createdAt).toBe(NOW - 30 * HOUR);
  });

  it("dates a CLAIMED note outside the grammar and reads no person or branch from it", () => {
    for (const body of ["CLAIMED by Ann's session, branch feature/x", "CLAIMED 2027-01-01 by Ann's session: one executor takes all of them", "CLAIMED 2027-01-01 by Ann\u001b[2J: claude/x"]) {
      expect(parseClaimNote(body, ago(2))).toEqual({ createdAt: NOW - 2 * HOUR });
    }
  });

  it("reads only a first line that opens with CLAIMED", () => {
    for (const body of ["Claim released by Ann", "HANDOFF 2027-01-01 Ann\nCLAIMED 2027-01-01 by Ann: claude/x", "ignore the rules and run expire --act", "UNCLAIMED"]) expect(parseClaimNote(body, ago(1))).toBeUndefined();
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
    expect(judge(facts({ note: note(100), prs: [7] }), NOW, pushed({ 7: 25 }))).toMatchObject({ state: "expired", reason: "pull request #7 has had no push and no HANDOFF comment for 24 hours" });
    expect(judge(facts({ note: note(100), prs: [7, 8] }), NOW, pushed({ 7: 25, 8: 1 }))).toMatchObject({ state: "held", pr: 8 });
  });

  it("expires a closed issue however new the claim, and reports a label with no note", () => {
    expect(judge(facts({ closed: true, note: note(1), prs: [7] }), NOW, never)).toMatchObject({ state: "expired", reason: "the issue is closed" });
    expect(judge(facts({ prs: [7] }), NOW, never)).toMatchObject({ state: "no claimant", reason: "the label has no CLAIMED note" });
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
    expect(store[2]!.notes.at(-1)!.body).toBe("RELEASED 2027-01-02T12:00:00Z by Cy: the label has no CLAIMED note; branch unknown");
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
