// GitLab#3526: replay text for an open security issue, or one that asks to be withheld, is refused before it is published.
import { describe, expect, it } from "vitest";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { asksToWithhold, readIssueStatuses, recordingIssues, checkNewText, withheldEntries, type IssueStatus } from "./review-replay-withheld.js";

describe("asksToWithhold", () => {
  it.each([
    "Keep this detail off GitHub until the fix is merged.",
    "#9 asks that its detail stay off the public repository until then",
    "please keep the details of this one off\n> GitHub",
    "Do not publish the reproduction on GitHub.",
    "This must not be quoted in a public pull request.",
    "Withheld from GitHub until fixed",
    "Nothing about it goes on GitHub until the fix lands",
    "Keep this finding private for now",
    "Under embargo until Friday",
    "Keep trigger detail out of public text until fixed.",
    "Keep this out of the public repository.",
    "Keep the trigger out of GitHub for now",
    "Keep it off the GitHub PR.",
    "Keep it off the GitHub repo until then",
    "Keep this off public GitHub",
    "Do not disclose until the fix lands",
    "Don\u2019t disclose this before the fix",
    "Keep this off [GitHub](https://github.example/x) until fixed",
    "Keep it out of pull requests until fixed",
    "Private until the fix is merged",
  ])("reads %j as a request", (text) => {
    expect(asksToWithhold(["an ordinary first paragraph", text])).toBe(true);
  });

  it.each([
    "The row withholds text holding the home directory.",
    "Refused names are withheld when a redactor would change them.",
    "The check reads GitHub and leaves the flag off.",
    "Do not push to the gitlab remote.",
    "Publish the report to the client.",
  ])("passes %j", (text) => {
    expect(asksToWithhold([text])).toBe(false);
  });

  /**
   * One coarse CPU ceiling per shape, as docs/runbooks/flaky-test-policy.md has it for work inside a regular
   * expression. MEASURED 2026-12-25 on the shared Mac: a link pattern with no bound took 7.7 s on the first shape.
   */
  it.each([
    ["a run of opening brackets", "[".repeat(50_000)],
    ["a run of unclosed link addresses", "[a](".repeat(12_500)],
  ])("reads %s under a CPU ceiling", (_name, text) => {
    expect(cpuMsPerPass(() => void asksToWithhold([text]))).toBeLessThan(1_000);
  });
});

describe("readIssueStatuses", () => {
  const issue = (iid: number, over: { state?: string; confidential?: unknown; labels?: string[]; description?: string | null } = {}) => ({ iid, state: "opened", confidential: false as unknown, labels: [] as string[], description: "" as string | null, ...over });
  const asking = "Keep this detail off GitHub.";

  /** Several issues in one read, in both orders: no status may be carried from one issue to the next. */
  it.each([false, true])("judges each issue on its own state, label, description and notes (reversed: %s)", (reversed) => {
    const rows = [
      issue(1, { labels: ["security"] }),
      issue(2, { labels: ["security"], state: "closed" }),
      issue(3, { description: asking }),
      issue(4),
      issue(5, { description: null }),
      issue(6, { state: "closed", description: asking }),
    ];
    const paths: string[] = [];
    const api = (path: string): unknown => {
      paths.push(path);
      if (path.includes("/issues/4/notes")) return path.endsWith("&page=1") ? Array.from({ length: 100 }, () => ({ body: "ok", system: false })) : [{ body: asking, system: false }];
      if (path.includes("/issues/5/notes")) return [{ body: asking, system: true }];
      return [...rows, issue(99, { labels: ["security"] })];
    };
    const asked = [1, 2, 3, 4, 5, 6, 7];
    const statuses = readIssueStatuses(api, reversed ? [...asked].reverse() : asked);
    expect(Object.fromEntries(statuses)).toEqual({
      1: { state: "withheld", why: "open and labelled security" },
      2: { state: "clear" },
      3: { state: "withheld", why: "open and asks for its detail to be withheld" },
      4: { state: "withheld", why: "open and asks for its detail to be withheld" },
      5: { state: "clear" },
      6: { state: "clear" },
      7: { state: "unread" },
    });
    expect(paths.filter((p) => /issues\/(1|2|3|6)\/notes/.test(p))).toEqual([]);
  });

  it("withholds an open confidential issue with no label and no request, and trusts no row that does not say", () => {
    const rows = [issue(1, { confidential: true }), issue(2, { confidential: true, state: "closed" }), issue(3, { confidential: undefined }), issue(4, { confidential: "false" })];
    expect(Object.fromEntries(readIssueStatuses((path) => (path.includes("/notes") ? [] : rows), [1, 2, 3, 4]))).toEqual({
      1: { state: "withheld", why: "open and confidential" },
      2: { state: "clear" },
      3: { state: "unread" },
      4: { state: "unread" },
    });
  });

  it("asks for at most 100 issues at a time, once each", () => {
    const paths: string[] = [];
    const iids = Array.from({ length: 150 }, (_, i) => i + 1);
    readIssueStatuses((path) => { paths.push(path); return []; }, [...iids, 1, 2]);
    expect(paths.map((p) => p.match(/iids\[\]=/g)!.length)).toEqual([100, 50]);
  });

  it("throws when a read fails", () => {
    expect(() => readIssueStatuses(() => { throw new Error("HTTP 429"); }, [1])).toThrow("HTTP 429");
  });
});

describe("withheldEntries", () => {
  const fixed = (iid: number, tracking: number): string => `MEASURED 2026-01-02: GitLab #${iid} is withheld from this file. Its replay case is owed once the fix is on main, tracked in GitLab #${tracking}.`;
  const closed = (iid: number): string => `command -v glab >/dev/null || exit 127; out=$(glab issue view ${iid} -R harvieux-enterprises-group/Harvey 2>/dev/null) || exit 127; printf %s "$out" | grep -q '^state:[[:space:]]*closed' && exit 0; exit 1`;
  const caseExists = (iid: number): string => `command -v node >/dev/null || exit 127; [ -f src/review-replay-cases.json ] || exit 127; node -e 'process.exit(require("./src/review-replay-cases.json").cases.some((c) => c.issue === ${iid} && c.kind === "positive") ? 0 : 1)'`;
  const withheld: IssueStatus = { state: "withheld", why: "open and labelled security" };
  const clear: IssueStatus = { state: "clear" };
  /** 1, 3 and 5 are withheld; 9 tracks an owed case. */
  const statuses = new Map<number, IssueStatus>([[1, withheld], [2, clear], [3, withheld], [4, clear], [5, withheld], [9, withheld]]);
  const names = (lines: string[]): string[] => lines.map((l) => l.slice(0, l.indexOf(":")));
  const none = { cases: [], escapeExclusions: [] };

  it("refuses a positive case and a cited issue of a withheld issue, and passes a negative and a clear issue", () => {
    const set = {
      cases: [
        { id: "pos-security", kind: "positive", issue: 1 },
        { id: "pos-clear", kind: "positive", issue: 2, known: [{ issue: 1 }] },
        { id: "neg-security", kind: "negative", issue: 1 },
        { id: "verifier", kind: "positive", issue: 2, expected: [{ issue: 3 }] },
      ],
      escapeExclusions: [],
    };
    const found = withheldEntries(set, statuses, null);
    expect(names(found.refused)).toEqual(["case pos-security", "case pos-clear", "case verifier"]);
    expect({ published: found.published, unread: found.unread }).toEqual({ published: [], unread: [] });
  });

  it.each([
    ["a known note", { known: [{ note: "A second gap, GitLab#5, at line 3." }] }],
    ["the intent", { intent: "Left, and filed apart: the other gap (GitLab #5)." }],
    ["the provenance", { provenance: "See #5 for the rest." }],
    ["an expected class", { expected: [{ class: "the same shape as #5" }] }],
  ])("refuses a case that names a withheld issue only in %s", (_name, fields) => {
    const set = { cases: [{ id: "c", kind: "positive", issue: 2, ...fields }], escapeExclusions: [] };
    expect(recordingIssues(set, null)).toContain(5);
    expect(withheldEntries(set, statuses, null).refused).toEqual(["case c: its text names #5, which is open and labelled security; take the reference and what it says about that issue out"]);
  });

  it.each([
    "issue 5",
    "Issue #5",
    "issues 2 and 5",
    "issues 2, and 5",
    "GitLab 5",
    "work_items 5",
    "work_items/5",
    "work_items/#5",
    "#2, 5",
    "#2/5",
    "#2-5",
    "#2 \u2013 5",
    "#2 or 5",
    "GitLab#2, GitLab 5",
    "issues 2, 3 and #5",
  ])("reads the withheld number written as %j", (intent) => {
    const set = { cases: [{ id: "c", kind: "positive", issue: 2, intent }], escapeExclusions: [] };
    expect(recordingIssues(set, null)).toContain(5);
  });

  it("leaves GitHub numbers alone, and reads no free text of an entry main holds", () => {
    const set = { cases: [{ id: "c", kind: "positive", issue: 2, intent: "GitHub PR #5, PR #5, pull request #5 and GitHub #5" }], escapeExclusions: [] };
    expect(recordingIssues(set, null)).toEqual([2]);
    const held = { cases: [{ id: "c", kind: "positive", issue: 2, intent: "see #5" }], escapeExclusions: [] };
    expect(recordingIssues(held, held)).toEqual([2]);
    expect(withheldEntries(held, statuses, held)).toEqual({ refused: [], published: [], unread: [] });
  });

  /** Several exclusions in one run: the tracking issue one of them may name is not allowed in another. */
  it.each([false, true])("takes only the fixed reason and falsifier for a withheld issue (reversed: %s)", (reversed) => {
    const rows = [
      { issue: 1, reason: fixed(1, 9), falsifier: closed(1) },
      { issue: 3, reason: fixed(3, 3), falsifier: caseExists(3) },
      { issue: 2, reason: "MEASURED: brought in by !12; nothing else.", falsifier: "true" },
      { issue: 4, reason: "MEASURED: the same gap as GitLab #9.", falsifier: "true" },
    ];
    const set = { cases: [], escapeExclusions: reversed ? [...rows].reverse() : rows };
    const found = withheldEntries(set, statuses, null);
    expect(found.refused).toEqual(["escapeExclusions #4: its text names #9, which is open and labelled security; take the reference and what it says about that issue out"]);
    expect(found.unread).toEqual([]);
  });

  it.each([
    ["a commit sha in the reason", { reason: `${fixed(1, 9)} Commit 0fedcba9.` }],
    ["a pull request URL in the reason", { reason: `${fixed(1, 9)} https://github.com/x/y/pull/7` }],
    ["a bare number in the reason", { reason: "MEASURED 2026-01-02: GitLab #1 is withheld from this file, from 127." }],
    ["a reason in other words", { reason: "Brought in by pull request number 127; a case is owed." }],
    ["another issue's number in the reason", { reason: fixed(3, 9) }],
    ["a falsifier naming the change", { falsifier: "git merge-base --is-ancestor 0fedcba9 HEAD" }],
    ["another issue's falsifier", { falsifier: closed(3) }],
    ["a further field", { note: "0fedcba9" }],
  ])("refuses %s", (_name, over) => {
    const set = { cases: [], escapeExclusions: [{ issue: 1, reason: fixed(1, 9), falsifier: closed(1), ...over }] };
    expect(withheldEntries(set, statuses, null).refused).toContain("escapeExclusions #1: #1 is open and labelled security, and the reason or falsifier is not the fixed form of rule (7)");
  });

  it("lists apart an entry main holds word for word, and refuses it again once edited", () => {
    const set = { cases: [{ id: "pos-security", kind: "positive", issue: 1 }], escapeExclusions: [{ issue: 3, reason: "Brought in by !12." }] };
    const found = withheldEntries(set, statuses, set);
    expect(names(found.published)).toEqual(["case pos-security", "escapeExclusions #3"]);
    expect(found.refused).toEqual([]);
    const edited = { cases: [{ ...set.cases[0]!, added: "more detail" }], escapeExclusions: [{ issue: 3, reason: "Brought in by !12 too." }] };
    expect(names(withheldEntries(edited, statuses, set).refused)).toEqual(["case pos-security", "escapeExclusions #3"]);
    expect(names(withheldEntries(set, statuses, none).refused)).toEqual(["case pos-security", "escapeExclusions #3"]);
  });

  it("reports an issue with no status, once, and never treats it as clear", () => {
    const set = { cases: [{ id: "a", kind: "positive", issue: 7, intent: "#8" }, { id: "b", kind: "positive", issue: 7, intent: "#8" }], escapeExclusions: [] };
    expect(withheldEntries(set, new Map(), null)).toEqual({ refused: [], published: [], unread: [7, 8] });
  });
});

describe("checkNewText (GitLab#4064)", () => {
  const api = (asked: string[]) => (path: string): unknown => {
    asked.push(path);
    return [...path.matchAll(/iids\[\]=(\d+)/g)].map((m) => ({ iid: Number(m[1]), state: Number(m[1]) >= 990000 ? "opened" : "closed", confidential: false, labels: ["security"], description: "" }));
  };
  const file = (more: object) => ({ cases: [], escapeExclusions: [], ...more });

  it("asks GitLab nothing for a file that says nothing main does not", () => {
    const set = file({ about: "rules, GitLab #990001", notReplayable: [{ source: "s", reason: "GitLab #990002", falsifier: "f" }] });
    const asked: string[] = [];
    expect(checkNewText([set], set, api(asked))).toEqual({ refused: [], unread: [], issuesRead: 0 });
    expect(asked).toEqual([]);
  });

  it("counts an entry any published version holds, and refuses a non-number before any request", () => {
    const old = file({ about: "rules", notReplayable: [{ source: "s", reason: "GitLab #990002", falsifier: "f" }] });
    const asked: string[] = [];
    expect(checkNewText([old], [file({ about: "rules" }), old], api(asked)).issuesRead).toBe(0);
    const injected = { cases: [{ id: "c", kind: "positive", issue: "1&x=y" as unknown as number }], escapeExclusions: [] };
    expect(() => checkNewText([injected], null, api(asked))).toThrow("is not a positive integer");
    expect(asked).toEqual([]);
  });

  it("reads a new notReplayable entry, and only the numbers an edited about adds", () => {
    const main = file({ about: "rules, GitLab #990001", notReplayable: [] });
    const set = file({ about: "rules, GitLab #990001 and #990003", notReplayable: [{ source: "s", reason: "GitLab #990002", falsifier: "f" }] });
    expect(checkNewText([set], main, api([])).refused).toEqual([
      "notReplayable[0]: its text names #990002, which is open and labelled security; take the reference and what it says about that issue out",
      "about: its text names #990003, which is open and labelled security; take the reference and what it says about that issue out",
    ]);
  });
});
