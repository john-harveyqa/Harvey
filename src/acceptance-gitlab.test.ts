// GitLab #1385: the acceptance gate's GitLab reader, driven through the production checkAcceptance against a
// stubbed `glab api`. Every read that is not GitLab's exact not-found must stop the run, never pass or count zero.
import { describe, expect, it } from "vitest";
import { checkAcceptance, checkClosedIssue } from "./acceptance-conservation.js";
import { dispositionedIssues, GitLabReadError, gitLabTracker, isGitLabNotFound, resolveProject, type GlabApi, type GlabResult } from "./acceptance-gitlab.js";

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
  related?: { iid: number; state: string; description: string | null; project_id?: number }[];
}

/**
 * Serves issues, their notes and related merge requests, and one MR, the way GitLab pages them; anything
 * else is GitLab's not-found. `override` answers a path before the fixtures do. `calls` records every path.
 */
function world(issues: Record<number, IssueFixture>, mr: { iid: number; description: string } = { iid: 7, description: "" }, override?: (path: string) => GlabResult | undefined): { api: GlabApi; calls: string[] } {
  const calls: string[] = [];
  const api: GlabApi = (path) => {
    calls.push(path);
    const forced = override?.(path);
    if (forced) return forced;
    const [route, query = ""] = path.split("?");
    const page = Number(/(?:^|&)page=(\d+)/.exec(query)?.[1] ?? "1");
    const per = Number(/per_page=(\d+)/.exec(query)?.[1] ?? "20");
    const slice = (rows: unknown[]): GlabResult => ok(rows.slice((page - 1) * per, page * per));
    if (route === `projects/${PROJECT.id}/merge_requests/${mr.iid}`) return ok({ iid: mr.iid, sha: HEAD, description: mr.description });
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

/** The production path of `--forge gitlab --mr 7`: the MR's close set, its issues' venues, one verdict. */
function gate(api: GlabApi, iid = 7) {
  const tracker = gitLabTracker(api, PROJECT);
  const mr = tracker.mergeRequest(iid);
  return checkAcceptance(mr.body, tracker.lookup, PROJECT.path, undefined, { linkedCloses: mr.linkedCloses, selfPr: `!${iid}` });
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
    expect(record.linkedPrs).toEqual([{ ref: "!3", body: met(10, 1) }]);
  });

  it("does not read the MR under test twice, and does fail a sibling MR's second disposition of one criterion", () => {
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
