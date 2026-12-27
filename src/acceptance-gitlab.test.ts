// GitLab #1385: the acceptance gate's GitLab reader, driven through the production checkAcceptance against a
// stubbed `glab api`. Every read that is not GitLab's exact not-found must stop the run, never pass or count zero.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkAcceptance, checkClosedIssue, formatAcceptance } from "./acceptance-conservation.js";
import { dispositionedIssues, GitLabReadError, gitLabTracker, isGitLabNotFound, resolveProject, retryingGitLabRead, retryingGlabApi, type GlabApi, type GlabResult } from "./acceptance-gitlab.js";

const PROJECT = { id: 42, path: "acme/widgets" };
const HEAD = "a".repeat(40);
const ok = (value: unknown): GlabResult => ({ status: 0, stdout: JSON.stringify(value), stderr: "" });
// MEASURED 2026-12-06, glab 1.122.0: the body goes to stdout, the summary line to stderr, exit 1.
const NOT_FOUND: GlabResult = { status: 1, stdout: '{"message":"404 Not found"}', stderr: "glab: 404 Not found (HTTP 404)\n" };
const fail = (code: number, text: string): GlabResult => ({ status: 1, stdout: `{"message":"${code} ${text}"}`, stderr: `glab: ${code} ${text} (HTTP ${code})\n` });

interface IssueFixture {
  state?: "opened" | "closed";
  description?: string | null;
  labels?: string[];
  notes?: { body: string; system?: boolean }[];
  related?: { iid: number; state: string; description: string | null; project_id?: number; merged_at?: string }[];
  /** The rendered page GraphQL serves (GitLab #2716); an empty page by default, which adds no criterion. */
  html?: string;
}

/**
 * Serves issues, their notes and related merge requests, and one MR, the way GitLab pages them; anything
 * else is GitLab's not-found. `override` answers a path before the fixtures do. `calls` records every path.
 */
function world(issues: Record<number, IssueFixture>, mr: { iid: number; description: string; merged_at?: string } = { iid: 7, description: "" }, override?: (path: string) => GlabResult | undefined): { api: GlabApi; calls: string[] } {
  const calls: string[] = [];
  const api: GlabApi = (path) => {
    calls.push(path);
    const forced = override?.(path);
    if (forced) return forced;
    const [route, query = ""] = path.split("?");
    const page = Number(/(?:^|&)page=(\d+)/.exec(query)?.[1] ?? "1");
    const per = Number(/per_page=(\d+)/.exec(query)?.[1] ?? "20");
    const slice = (rows: unknown[]): GlabResult => ok(rows.slice((page - 1) * per, page * per));
    if (route === `projects/${PROJECT.id}/merge_requests/${mr.iid}`) return ok({ iid: mr.iid, sha: HEAD, description: mr.description, state: mr.merged_at ? "merged" : "opened", merged_at: mr.merged_at ?? null });
    if (route === "../graphql") {
      const q = decodeURIComponent(query.replace(/^query=/, ""));
      const wanted = /^\{project\(fullPath:"acme\/widgets"\)\{issue\(iid:"(\d+)"\)\{description descriptionHtml\}\}\}$/.exec(q);
      const found = wanted ? issues[Number(wanted[1])] : undefined;
      return ok({ data: { project: { issue: found ? { description: found.description ?? "", descriptionHtml: found.html ?? "" } : null } } });
    }
    const m = new RegExp(`^projects/${PROJECT.id}/issues/(\\d+)(/notes|/related_merge_requests)?$`).exec(route!);
    const issue = m ? issues[Number(m[1])] : undefined;
    if (!m || !issue) return NOT_FOUND;
    const n = Number(m[1]);
    if (m[2] === "/notes") return slice((issue.notes ?? []).map((note, i) => ({ id: i + 1, body: note.body, system: note.system ?? false })));
    if (m[2] === "/related_merge_requests") return slice((issue.related ?? []).map((r) => ({ project_id: PROJECT.id, ...r })));
    return ok({ iid: n, state: issue.state ?? "opened", description: issue.description ?? "", labels: issue.labels ?? ["P2"], web_url: `https://gitlab.example/acme/widgets/-/issues/${n}` });
  };
  return { api, calls };
}

const ISSUE = (criteria: number): IssueFixture => ({ description: `## Acceptance\n${Array.from({ length: criteria }, (_, i) => `- criterion ${i + 1} holds`).join("\n")}\n` });
const met = (issue: number, n: number): string => `ACCEPTANCE #${issue}.${n} met: \`src/acceptance-gitlab.test.ts\` covers criterion ${n}`;

/** The production path of `--forge gitlab --mr 7`, with the extras src/cli/validate-acceptance.ts passes on GitLab. */
function gate(api: GlabApi, iid = 7) {
  const tracker = gitLabTracker(api, PROJECT);
  const mr = tracker.mergeRequest(iid);
  return checkAcceptance(mr.body, tracker.lookup, PROJECT.path, undefined, { linkedCloses: mr.linkedCloses, selfPr: `!${iid}`, localOnly: true, bodyOrder: mr.order });
}

/** The production path of `--forge gitlab --closed-issue <n>`. */
function close(api: GlabApi, issue: number) {
  return checkClosedIssue({ issue, authorIsBot: false }, gitLabTracker(api, PROJECT).lookup, PROJECT.path);
}

describe("isGitLabNotFound (GitLab #1385, #2602)", () => {
  it("accepts only GitLab's exact not-found for a resource in a readable project", () => {
    expect(isGitLabNotFound(NOT_FOUND)).toBe(true);
    expect(isGitLabNotFound({ ...NOT_FOUND, stderr: `A new version of glab is available\n${NOT_FOUND.stderr}` })).toBe(true);
  });

  it.each([
    ["a missing project", fail(404, "Project Not Found")],
    ["a server error naming issue 2404", { status: 1, stdout: '{"message":"500 Internal Server Error"}', stderr: "glab: 500 Internal Server Error (HTTP 500) on projects/42/issues/2404\n" }],
    ["a rate limit", fail(429, "Too Many Requests")],
    ["the not-found line with an unreadable body", { ...NOT_FOUND, stdout: "" }],
    ["the not-found body without the line", { ...NOT_FOUND, stderr: "glab: HTTP 404\n" }],
    ["a success", { ...NOT_FOUND, status: 0 }],
  ])("refuses %s", (_name, r) => {
    expect(isGitLabNotFound(r)).toBe(false);
  });
});

describe("the GitLab close set and venues (GitLab #1385)", () => {
  it("puts an issue on trial only when the description dispositions it or carries a closing keyword", () => {
    expect(dispositionedIssues(`refs #10 #11\n${met(12, 1)}\nACCEPTANCE #13 no-stated-criteria: the bar was a clean census\n`).map((r) => r.number)).toEqual([12, 13]);
    expect(dispositionedIssues("```\nACCEPTANCE #14.1 met: quoted, not asserted\n```\n")).toEqual([]);
    const { api } = world({ 10: ISSUE(1) }, { iid: 7, description: "Does a thing. refs #10\n" });
    expect(gate(api).noop).toBe(true);
  });

  it("holds every stated criterion of a dispositioned issue, not only the dispositioned ones", () => {
    const { api } = world({ 10: ISSUE(2) }, { iid: 7, description: `refs #10\n${met(10, 1)}\n` });
    const report = gate(api);
    expect(report.ok).toBe(false);
    expect(report.issues[0]!.criteria[1]!.problems.join()).toContain("UNMAPPED");
  });

  it("reads non-system notes as the comment venue and leaves GitLab's system notes out", () => {
    const { api } = world({ 10: { ...ISSUE(1), notes: [{ body: "mentioned in issue #20", system: true }, { body: met(10, 1) }] } }, { iid: 7, description: "refs #10\nACCEPTANCE #10.1 split: to #20\n" });
    const record = gitLabTracker(api, PROJECT).lookup(10)!;
    expect(record.comments.map((c) => c.body)).toEqual([met(10, 1)]);
    expect(record.comments[0]!.url).toBe("https://gitlab.example/acme/widgets/-/issues/10#note_2");
  });

  it("fails cross-linked when only a system note mentions the remainder", () => {
    const issues = { 10: { ...ISSUE(1), notes: [{ body: "mentioned in issue #20", system: true }] }, 20: { labels: ["P2"] } };
    const report = gate(world(issues, { iid: 7, description: "refs #10\nACCEPTANCE #10.1 split: to #20\n" }).api);
    expect(report.remainders[0]!.conditions.find((c) => c.name === "cross-linked")!.status).toBe("fail");
    const linked = gate(world({ ...issues, 10: { ...issues[10], notes: [{ body: "split to #20" }] } }, { iid: 7, description: "refs #10\nACCEPTANCE #10.1 split: to #20\n" }).api);
    expect(linked.ok).toBe(true);
  });

  it("reads a merged MR that dispositions the issue as a venue, and no open, closed or unrelated one", () => {
    const related = [
      { iid: 3, state: "merged", description: met(10, 1) },
      { iid: 4, state: "opened", description: met(10, 1) },
      { iid: 5, state: "closed", description: met(10, 1) },
      { iid: 6, state: "merged", description: "refs #10, no disposition here\nfollow-up: #99\n" },
    ];
    const record = gitLabTracker(world({ 10: { ...ISSUE(1), related } }).api, PROJECT).lookup(10)!;
    expect(record.linkedPrs).toEqual([{ ref: "!3", body: met(10, 1), dispositionsOnly: true }]);
  });

  it("does not read the MR under test twice, and fails a second disposition from a sibling MR with no merge time", () => {
    const self = { iid: 7, state: "merged", description: `refs #10\n${met(10, 1)}\n` };
    expect(gate(world({ 10: { ...ISSUE(1), related: [self] } }, self).api).ok).toBe(true);
    const sibling = { iid: 3, state: "merged", description: met(10, 1) };
    const twice = gate(world({ 10: { ...ISSUE(1), related: [sibling, self] } }, self).api);
    expect(twice.ok).toBe(false);
    expect(twice.issues[0]!.criteria[0]!.problems.join()).toContain("mapped 2 times");
  });

  it("holds the close path to the same venues: no merged MR dispositions the issue, so every criterion is unmapped", () => {
    const issues = { 10: { ...ISSUE(2), related: [{ iid: 3, state: "merged", description: "refs #10\n" }] } };
    const tracker = gitLabTracker(world(issues).api, PROJECT);
    const bare = checkClosedIssue({ issue: 10, authorIsBot: false }, tracker.lookup, PROJECT.path);
    expect(bare.ok).toBe(false);
    const done = gitLabTracker(world({ 10: { ...ISSUE(2), related: [{ iid: 3, state: "merged", description: `${met(10, 1)}\n${met(10, 2)}` }] } }).api, PROJECT);
    expect(checkClosedIssue({ issue: 10, authorIsBot: false }, done.lookup, PROJECT.path).ok).toBe(true);
  });

  // Several issues in one run share the tracker's cache, so a record cached for one must not answer for
  // another. #10 states two criteria and both are met; #11 states three and two are met. Read #11 as #10's
  // record and it passes; read #10 as #11's and it fails. Both orders, so either first read is caught.
  it.each([[[10, 11]], [[11, 10]]])("keeps each of several issues to its own criteria in one run (order %j)", (order) => {
    const lines = (n: number): string => `${met(n, 1)}\n${met(n, 2)}`;
    const description = `refs #10 #11\n${order.map(lines).join("\n")}\n`;
    const { api, calls } = world({ 10: ISSUE(2), 11: ISSUE(3) }, { iid: 7, description });
    const report = gate(api);
    expect(report.issues.map((i) => [i.issue, i.ok])).toEqual([[10, true], [11, false]]);
    expect(report.issues[1]!.criteria[2]!.problems.join()).toContain("ACCEPTANCE #11.3");
    expect(calls.filter((c) => c === `projects/${PROJECT.id}/issues/10`)).toHaveLength(1);
  });
});

describe("follow-ups and remainders on GitLab (GitLab #1385)", () => {
  const followUps = (...ns: number[]) => ({ iid: 7, description: `refs #10\n${met(10, 1)}\n${ns.map((n) => `follow-up: #${n}`).join("\n")}\n` });
  const failed = (report: ReturnType<typeof gate>, n: number) => report.remainders.find((r) => r.remainder === n)!.conditions.filter((c) => c.status === "fail").map((c) => c.detail).join("\n");

  it("passes an open follow-up with one priority label", () => {
    expect(gate(world({ 10: ISSUE(1), 20: { labels: ["P3", "haiku"] } }, followUps(20)).api).ok).toBe(true);
  });

  it.each([
    ["a closed follow-up", { 20: { state: "closed" as const, labels: ["P2"] } }, "#20 is CLOSED"],
    ["a missing follow-up", {}, "#20 does not exist"],
    ["an unlabelled follow-up", { 20: { labels: ["sonnet"] } }, "#20 carries no priority label"],
    ["a doubly rated follow-up", { 20: { labels: ["P1", "P3"] } }, "2 priority labels (P1, P3)"],
  ])("fails %s", (_name, extra, message) => {
    const report = gate(world({ 10: ISSUE(1), ...extra }, followUps(20)).api);
    expect(report.ok).toBe(false);
    expect(failed(report, 20)).toContain(message);
  });

  it("fails a split whose remainder is closed", () => {
    const report = gate(world({ 10: { ...ISSUE(1), notes: [{ body: "split to #20" }] }, 20: { state: "closed" } }, { iid: 7, description: "refs #10\nACCEPTANCE #10.1 split: to #20\n" }).api);
    expect(report.ok).toBe(false);
    expect(failed(report, 20)).toContain("#20 is CLOSED");
  });
});

describe("a read that fails stops the run (GitLab #1385, criterion carried from #1423)", () => {
  const description = `refs #10\n${met(10, 1)}\nfollow-up: #2404\n`;
  const base = { 10: ISSUE(1), 2404: { labels: ["P2"] } };
  const at = (target: string, answer: GlabResult) => (path: string) => (path.startsWith(target) ? answer : undefined);

  it.each([
    ["an unreadable issue (HTTP 500)", "projects/42/issues/10", fail(500, "Internal Server Error")],
    ["a rate limit (HTTP 429)", "projects/42/issues/10", fail(429, "Too Many Requests")],
    ["a rate limit on a follow-up whose number contains 404", "projects/42/issues/2404", fail(429, "Too Many Requests")],
    ["an empty answer", "projects/42/issues/10", { status: 0, stdout: "", stderr: "" }],
    ["an issue without its fields", "projects/42/issues/10", ok({})],
    ["an unreadable notes page", "projects/42/issues/10/notes", fail(502, "Bad Gateway")],
    ["a notes page that is not a list", "projects/42/issues/10/notes", ok({ message: "oops" })],
    ["an unreadable related-MR page", "projects/42/issues/10/related_merge_requests", fail(403, "Forbidden")],
    ["an unreadable merge request", "projects/42/merge_requests/7", fail(401, "Unauthorized")],
    ["a merge request without a head sha", "projects/42/merge_requests/7", ok({ iid: 7, description })],
  ])("throws on %s instead of reporting it", (_name, target, answer) => {
    const { api } = world(base, { iid: 7, description }, at(target, answer));
    expect(() => gate(api)).toThrow(GitLabReadError);
  });

  it("reads every page of a long note list and refuses one past the page limit", () => {
    const notes = Array.from({ length: 105 }, (_, i) => ({ body: `note ${i}` }));
    expect(gitLabTracker(world({ 10: { ...ISSUE(1), notes } }).api, PROJECT).lookup(10)!.comments).toHaveLength(105);
    const endless = world({ 10: ISSUE(1) }, undefined, (path) => (path.includes("/notes") ? ok(Array.from({ length: 100 }, (_, i) => ({ id: i, body: "x", system: false }))) : undefined));
    expect(() => gitLabTracker(endless.api, PROJECT).lookup(10)).toThrow(/more than 50 pages/);
  });

  it("resolves the project from the remote or from --repo, and refuses an unreadable one", () => {
    const api = (path: string): GlabResult => (path === "projects/:id" || path === "projects/acme%2Fwidgets" ? ok({ id: 42, path_with_namespace: "acme/widgets" }) : fail(404, "Project Not Found"));
    expect(resolveProject(api)).toEqual(PROJECT);
    expect(resolveProject(api, "acme/widgets")).toEqual(PROJECT);
    expect(() => resolveProject(api, "acme/gone")).toThrow(/Project Not Found/);
    expect(() => resolveProject(api, "acme/widgets?x=1")).toThrow(/project path/);
    expect(() => resolveProject(() => ok({ id: "42" }))).toThrow(GitLabReadError);
  });
});

// GitLab #3658: the gate's reads retry a transient 502, 503 or 504 with the shared waits, and fail closed when it repeats.
describe("the gate's retrying reads (GitLab #3658)", () => {
  const unavailable = (status: number): GlabResult => ({ status: 1, stdout: "", stderr: `glab: HTTP ${status}\n` });
  const hooks = () => ({ sleep: () => undefined, onRetry: () => undefined });

  it("succeeds after one 502 on the synchronous reader, and after one on the HTTP reader", async () => {
    const sync: number[] = [];
    const once = (() => { let n = 0; return (): GlabResult => (++n === 1 ? unavailable(502) : ok({ iid: 7 })); })();
    expect(retryingGlabApi(() => once(), { ...hooks(), sleep: (s) => { sync.push(s); } })("projects/42/merge_requests/7")).toEqual(ok({ iid: 7 }));
    expect(sync).toEqual([1]);
    let m = 0;
    const asyncRead = retryingGitLabRead(async () => (++m === 1 ? unavailable(503) : ok({ iid: 7 })), { ...hooks(), sleep: async () => undefined });
    expect(await asyncRead("projects/42/merge_requests/7")).toEqual(ok({ iid: 7 }));
  });

  it("throws GitLabReadError, never an answer, when the 502 repeats on either reader", async () => {
    const sync = () => retryingGlabApi(() => unavailable(502), hooks())("projects/42/issues/10/notes");
    expect(sync).toThrow(GitLabReadError);
    expect(sync).toThrow(/8 attempts \(7 retries, 127 s of waiting\), the last answer HTTP 502/);
    const asyncRead = retryingGitLabRead(async () => unavailable(504), { ...hooks(), sleep: async () => undefined });
    await expect(asyncRead("projects/42/issues/10")).rejects.toThrow(GitLabReadError);
  });

  it("returns a 404 at once, unretried, so the not-found reading still holds", () => {
    let n = 0;
    const r = retryingGlabApi(() => { n++; return NOT_FOUND; }, hooks())("projects/42/issues/2404");
    expect({ r, n }).toEqual({ r: NOT_FOUND, n: 1 });
  });
});

// !478 review round 1. Each row names the finding it holds.
describe("only the pinned project is read (478-S1-1, 478-S1-2)", () => {
  /** A stub that fails the test on any path outside projects/:id and the pinned project. */
  // GitLab #2716: an issue's rendered page is read over GraphQL, by a query that names the pinned project only.
  const pinnedPage = (path: string): boolean => path.startsWith("../graphql?query=")
    && /^\{project\(fullPath:"acme\/widgets"\)\{issue\(iid:"\d+"\)\{description descriptionHtml\}\}\}$/.test(decodeURIComponent(path.slice("../graphql?query=".length)));
  const pinnedOnly = (inner: GlabApi): { api: GlabApi; strays: string[] } => {
    const strays: string[] = [];
    return { strays, api: (path) => {
      if (path !== "projects/:id" && !path.startsWith(`projects/${PROJECT.id}/`) && !pinnedPage(path)) strays.push(path);
      return inner(path);
    } };
  };

  it("discloses another project's closing reference as not assessed and never reads it", () => {
    const { api, strays } = pinnedOnly(world({ 10: ISSUE(1) }, { iid: 7, description: `Closes victim-group/secret#7\n${met(10, 1)}\n` }).api);
    const report = gate(api);
    expect(strays).toEqual([]);
    expect(report.foreignCloses).toEqual(["victim-group/secret#7"]);
    expect(report.issues.map((i) => i.issue)).toEqual([10]);
    expect(formatAcceptance(report)).toContain("NOT ASSESSED  closing reference `victim-group/secret#7` names an issue in another project");
  });

  it("keeps a body whose only close is another project's out of the green no-op", () => {
    const { api, strays } = pinnedOnly(world({}, { iid: 7, description: "Closes victim-group/secret#7\n" }).api);
    const report = gate(api);
    expect(strays).toEqual([]);
    expect(report.noop).toBe(false);
    expect(formatAcceptance(report)).toContain("1 closing reference(s), none of which resolve to an issue this gate can read");
  });

  it("refuses a lookup into another project before any read", () => {
    const { api, calls } = world({});
    expect(() => gitLabTracker(api, PROJECT).lookup(7, "victim-group/secret")).toThrow(/reads only acme\/widgets/);
    expect(calls).toEqual([]);
    expect(gitLabTracker(world({ 7: ISSUE(1) }).api, PROJECT).lookup(7, "ACME/widgets")?.number).toBe(7);
  });

  it("leaves a criterion unmapped when only another project's merged MR dispositions it", () => {
    const foreign = { iid: 3, project_id: 99, state: "merged", merged_at: "2026-12-01T00:00:00Z", description: `Mentions acme/widgets#10 in passing.\n${met(10, 1)}\n` };
    const report = close(world({ 10: { ...ISSUE(1), related: [foreign] } }).api, 10);
    expect(report.ok).toBe(false);
    expect(report.report!.issues[0]!.criteria[0]!.problems.join()).toContain("UNMAPPED");
    expect(close(world({ 10: { ...ISSUE(1), related: [{ ...foreign, project_id: PROJECT.id }] } }).api, 10).ok).toBe(true);
  });
});

// 478-R1-1, built from the live shape: !433 (merged 2026-12-03) recorded #2494.1-.2 `met` and .3-.4 `split`
// to #2504 with `follow-up: #2504`, and !449 (merged 2026-12-05) completed #2494 with four `met` lines. #2504
// has since closed.
describe("a later merged MR completes an earlier slice (478-R1-1, 478-R1-2)", () => {
  const SLICE = { iid: 3, state: "merged", merged_at: "2026-12-03T10:48:20Z", description: `${met(10, 1)}\n${met(10, 2)}\nACCEPTANCE #10.3 split: remainder #20.\nACCEPTANCE #10.4 split: remainder #20.\nACCEPTANCE #11.1 split: remainder #21.\nfollow-up: #20\n` };
  const DONE = { iid: 9, state: "merged", merged_at: "2026-12-05T18:42:12Z", description: `refs #10\n${[1, 2, 3, 4].map((n) => met(10, n)).join("\n")}\n` };
  const issues = (related: typeof SLICE[]) => ({ 10: { ...ISSUE(4), related }, 20: { state: "closed" as const }, 21: { state: "closed" as const } });

  it.each([[[SLICE, DONE]], [[DONE, SLICE]]])("passes the close: the later MR's lines are the record and the slice's are retired (order %#)", (related) => {
    const report = close(world(issues(related)).api, 10);
    expect(report.ok).toBe(true);
    const criteria = report.report!.issues[0]!.criteria;
    expect(criteria.map((c) => c.disposition)).toEqual(["met", "met", "met", "met"]);
    expect(criteria[2]!.retiredByLaterMr).toEqual([expect.objectContaining({ venue: "linked PR !3", disposition: "split" })]);
    expect(formatAcceptance(report.report!)).toContain("LATER MR SUPERSEDES (GitLab #1385)");
  });

  it("passes the completing MR re-run after it merged, ordered against the slice", () => {
    const report = gate(world(issues([SLICE, DONE]), { iid: 9, description: DONE.description, merged_at: DONE.merged_at }).api, 9);
    expect(report.ok).toBe(true);
  });

  it("still fails two dispositions in one MR, and a set that includes an issue comment", () => {
    const twiceInOne = { ...DONE, description: `${DONE.description}${met(10, 1)}\n` };
    expect(close(world(issues([SLICE, twiceInOne])).api, 10).report!.issues[0]!.criteria[0]!.problems.join()).toContain("mapped 3 times");
    const noted = { ...issues([SLICE, DONE]), 10: { ...ISSUE(4), related: [SLICE, DONE], notes: [{ body: met(10, 1) }] } };
    expect(close(world(noted).api, 10).report!.issues[0]!.criteria[0]!.problems.join()).toContain("mapped 3 times");
  });

  it("does not re-check the slice MR's deferrals: its follow-up, its other issue's split and its retired splits", () => {
    const report = close(world(issues([SLICE, DONE])).api, 10);
    expect(report.report!.remainders).toEqual([]);
    expect(report.report!.parseErrors).toEqual([]);
    // 478-R2-1: the two retired splits are said, not hidden behind "no split disposition".
    expect(report.report!.retiredSplits).toBe(2);
    expect(formatAcceptance(report.report!)).toContain("2 `split` line(s) were retired by a later MR's disposition");
  });

  // Scenario A of the round-1 defect verdict: slice `relayed` with a follow-up that has since closed, completer `met`.
  it("passes a completed relay whose slice declared a follow-up that has since closed", () => {
    const slice = { iid: 1, state: "merged", merged_at: "2026-12-01T00:00:00Z", description: "ACCEPTANCE #10.1 relayed: asked on the issue\nfollow-up: #4405\n" };
    const done = { iid: 9, state: "merged", merged_at: "2026-12-02T00:00:00Z", description: met(10, 1) };
    const world1 = world({ 10: { ...ISSUE(1), related: [slice, done], notes: [{ body: "Which way, A or B?" }] }, 4405: { state: "closed" } }, { iid: 9, description: done.description, merged_at: done.merged_at });
    expect(gate(world1.api, 9).ok).toBe(true);
    expect(close(world1.api, 10).ok).toBe(true);
  });

  it("still holds a deferral declared by the body under test or by a note on the issue", () => {
    const body = { iid: 7, description: `refs #10\n${met(10, 1)}\nfollow-up: #20\n` };
    expect(gate(world({ 10: ISSUE(1), 20: { state: "closed" } }, body).api).ok).toBe(false);
    const done = { ...DONE, description: met(10, 1) };
    expect(close(world({ 10: { ...ISSUE(1), related: [done] } }).api, 10).ok).toBe(true);
    const noted = close(world({ 10: { ...ISSUE(1), related: [done], notes: [{ body: "follow-up: #20" }] }, 20: { state: "closed" } }).api, 10);
    expect(noted.ok).toBe(false);
    expect(noted.report!.remainders.map((r) => r.remainder)).toEqual([20]);
  });
});

// !478 review round 2. Stub cases G and I and the split_dead_remainder / split_closed_remainder probes of the
// round-2 verdicts, and case H: a merged MR's split of the issue under check is held live while it is the record.
describe("a merged MR's split of record is held live (478-R2-1, 478-S2-1)", () => {
  const T1 = "2026-12-01T00:00:00Z";
  const T2 = "2026-12-02T00:00:00Z";
  const split = (iid: number, at: string, to: number) => ({ iid, state: "merged", merged_at: at, description: `ACCEPTANCE #10.1 split: carried to #${to}\n` });
  const remainderFailures = (report: ReturnType<typeof close>) =>
    report.report!.remainders.flatMap((r) => r.conditions.filter((c) => c.status === "fail").map((c) => c.detail)).join("\n");

  it("fails the close when a lone merged split names a remainder that does not exist", () => {
    const report = close(world({ 10: { ...ISSUE(1), related: [split(1, T1, 4406)] } }).api, 10);
    expect(report.ok).toBe(false);
    expect(remainderFailures(report)).toContain("#4406 does not exist");
    expect(formatAcceptance(report.report!)).toContain("● Gate 2 (remainder liveness, #1316): 1 deferral reference(s) — remainder #4406.");
  });

  it("fails the close when a lone merged split names a remainder that has closed", () => {
    const report = close(world({ 10: { ...ISSUE(1), related: [split(1, T1, 4406)], notes: [{ body: "split to #4406" }] }, 4406: { state: "closed" } }).api, 10);
    expect(report.ok).toBe(false);
    expect(remainderFailures(report)).toContain("#4406 is CLOSED");
  });

  it("passes the same lone split while its remainder is open and cross-linked", () => {
    expect(close(world({ 10: { ...ISSUE(1), related: [split(1, T1, 4406)], notes: [{ body: "split to #4406" }] }, 4406: {} }).api, 10).ok).toBe(true);
  });

  it("fails the close when a later MR's split to a closed remainder retires an earlier met (case I)", () => {
    const earlier = { iid: 1, state: "merged", merged_at: T1, description: met(10, 1) };
    const report = close(world({ 10: { ...ISSUE(1), related: [earlier, split(2, T2, 4406)], notes: [{ body: "split to #4406" }] }, 4406: { state: "closed" } }).api, 10);
    expect(report.ok).toBe(false);
    expect(report.report!.issues[0]!.criteria[0]!.disposition).toBe("split");
    expect(remainderFailures(report)).toContain("#4406 is CLOSED");
  });

  it("does not hold a merged MR's own split live once a later MR retired it, on a re-run of that MR (case H)", () => {
    const slice = { iid: 3, state: "merged", merged_at: T1, description: `refs #10\n${met(10, 1)}\nACCEPTANCE #10.2 split: remainder #20.\n` };
    const done = { iid: 9, state: "merged", merged_at: T2, description: `${met(10, 1)}\n${met(10, 2)}\n` };
    const report = gate(world({ 10: { ...ISSUE(2), related: [slice, done] }, 20: { state: "closed" } }, { iid: 3, description: slice.description, merged_at: T1 }).api, 3);
    expect(report.ok).toBe(true);
    expect(report.remainders).toEqual([]);
    expect(formatAcceptance(report)).toContain("1 `split` line(s) were retired by a later MR's disposition");
  });

  // Operator ruling 2026-12-06: a later merged MR's terminal disposition may supersede an earlier `ruled-unmet`,
  // and the retirement stays visible.
  it("lets a later merged MR's met supersede an earlier MR's ruled-unmet, with the row shown", () => {
    const ruled = { iid: 1, state: "merged", merged_at: T1, description: "ACCEPTANCE #10.1 ruled-unmet: operator @jharvieux — declined the extra export format for this release\n" };
    const done = { iid: 9, state: "merged", merged_at: T2, description: met(10, 1) };
    const report = close(world({ 10: { ...ISSUE(1), related: [ruled, done] } }).api, 10);
    expect(report.ok).toBe(true);
    expect(report.report!.issues[0]!.criteria[0]!.retiredByLaterMr).toEqual([expect.objectContaining({ venue: "linked PR !1", disposition: "ruled-unmet" })]);
    expect(formatAcceptance(report.report!)).toContain("retires the `ruled-unmet` line at linked PR !1");
  });
});

describe("glab is a command in `met` evidence (478-R1-3)", () => {
  it("accepts `glab api` evidence the way it accepts `gh api`, and still refuses prose", () => {
    const evidence = (detail: string) => gate(world({ 10: ISSUE(1) }, { iid: 7, description: `ACCEPTANCE #10.1 met: ${detail}\n` }).api).ok;
    expect(evidence("the supervisor applied the three label descriptions through glab api on 2026-12-06")).toBe(true);
    expect(evidence("read back with glab label list")).toBe(true);
    expect(evidence("the supervisor applied the three label descriptions by hand on 2026-12-06")).toBe(false);
  });
});

// GitLab #2716: each issue's page as GitLab rendered it (GraphQL `descriptionHtml`, served from bodies GitLab's
// Markdown API rendered), which adds every criterion the page shows to main's reading of the body.
describe("the rendered page of each issue (GitLab #2716)", () => {
  const rows = (JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-page.json", import.meta.url), "utf8")) as { rows: { name: string; body: string; html: string }[] }).rows;
  const row = (name: string) => rows.find((r) => r.name.startsWith(`${name} `))!;
  // A1: main lists 1, the page 2. N31: main 1, the page 3. B10: main 3, the page 2 (main's bullet is kept).
  const issues = { 10: { description: row("A1").body, html: row("A1").html }, 11: { description: row("N31").body, html: row("N31").html }, 12: { description: row("B10").body, html: row("B10").html } };
  const counts: Record<number, number> = { 10: 2, 11: 3, 12: 3 };
  const all = (n: number): string[] => Array.from({ length: counts[n]! }, (_, i) => met(n, i + 1));

  it.each([[[10, 11, 12]], [[12, 11, 10]], [[11, 12, 10]]])("grades each issue of one run by its own page (order %j)", (order) => {
    const description = `${order.flatMap(all).join("\n")}\n`;
    expect(gate(world(issues, { iid: 7, description }).api).ok, description).toBe(true);
    for (const n of order) {
      const short = description.replace(`${met(n, counts[n]!)}\n`, "");
      const report = gate(world(issues, { iid: 7, description: short }).api);
      expect(report.issues.map((i) => [i.issue, i.ok]).sort((a, b) => Number(a[0]) - Number(b[0]))).toEqual([10, 11, 12].map((i) => [i, i !== n]));
    }
  });

  it("asks the page for the pinned project's issue, once per issue", () => {
    const { api, calls } = world(issues, { iid: 7, description: `${[10, 11].flatMap(all).join("\n")}\n` });
    gate(api);
    const pages = calls.filter((c) => c.startsWith("../graphql?query=")).map((c) => decodeURIComponent(c.slice("../graphql?query=".length)));
    expect(pages).toEqual([10, 11].map((n) => `{project(fullPath:"acme/widgets"){issue(iid:"${n}"){description descriptionHtml}}}`));
  });

  const page = (answer: unknown) => (path: string): GlabResult | undefined => (path.startsWith("../graphql?") ? ok(answer) : undefined);
  it.each([
    ["a description other than the one the issue read returned", page({ data: { project: { issue: { description: "## Acceptance\n- edited", descriptionHtml: "" } } } }), /changed between its two reads/],
    ["an error answer", page({ errors: [{ message: "Field 'descriptionHtml' doesn't exist" }], data: null }), /could not be read over GraphQL/],
    ["no issue", page({ data: { project: { issue: null } } }), /could not be read over GraphQL/],
    ["no rendered page for a body", page({ data: { project: { issue: { description: row("A1").body, descriptionHtml: null } } } }), /no rendered page/],
    ["a failed read", (path: string) => (path.startsWith("../graphql?") ? fail(502, "Bad Gateway") : undefined), /502 Bad Gateway/],
  ])("stops the run on %s", (_name, override, message) => {
    const { api } = world({ 10: issues[10] }, { iid: 7, description: `${all(10).join("\n")}\n` }, override);
    expect(() => gate(api)).toThrow(GitLabReadError);
    expect(() => gate(api)).toThrow(message);
  });
});
