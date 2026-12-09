import { describe, expect, it } from "vitest";
import { gitLabReferencesOnGitHub } from "./acceptance-github-pr.js";
import { checkFollowUps, checkMrFollowUps, collectPriorityCensus, formatPriorityCensus } from "./priority-census.js";

const row = (iid: number, ...labels: string[]) => ({ iid, title: `issue ${iid}`, labels });

// Serves `all` in pages exactly as GitLab's per_page/page does.
const serve = (all: ReturnType<typeof row>[]) => (path: string): unknown => {
  const page = Number(/[?&]page=(\d+)/.exec(path)![1]);
  const per = Number(/per_page=(\d+)/.exec(path)![1]);
  return all.slice((page - 1) * per, page * per);
};

describe("priority census", () => {
  it("counts unrated, multiply rated and P1 issues", () => {
    const c = collectPriorityCensus(serve([row(1, "P1", "bug"), row(2, "sonnet"), row(3, "P2", "P3"), row(4, "P3"), row(5)]));
    expect(c.open).toBe(5);
    expect(c.unrated.map((i) => i.iid)).toEqual([2, 5]);
    expect(c.multiplyRated.map((i) => i.iid)).toEqual([3]);
    expect(c.p1.map((i) => i.iid)).toEqual([1]);
  });

  it("reads every page, not only the first", () => {
    const all = Array.from({ length: 250 }, (_, i) => row(i + 1, i % 2 ? "P2" : "haiku"));
    const c = collectPriorityCensus(serve(all));
    expect(c.open).toBe(250);
    expect(c.unrated).toHaveLength(125);
  });

  it("prints the counts with their expectation", () => {
    const lines = formatPriorityCensus(collectPriorityCensus(serve([row(1, "P1"), row(2)])));
    expect(lines).toContain("Open issues with no priority label (0 expected): 1");
    expect(lines).toContain("Open P1s (each is a candidate until checked against current main and for duplicates): 1");
  });
});

// What execFileSync throws when `glab api` exits 1: the message, plus the child's status, stdout and stderr
// (MEASURED 2026-12-06, glab 1.122.0: a missing issue prints `{"message":"404 Not found"}` and
// `glab: 404 Not found (HTTP 404)`).
const glabFailure = (path: string, stdout: string, stderr: string): Error =>
  Object.assign(new Error(`Command failed: glab api ${path}\n${stderr}`), { status: 1, stdout, stderr });
const notFound = (path: string): Error => glabFailure(path, '{"message":"404 Not found"}', "glab: 404 Not found (HTTP 404)\n");

// A stub for `glab api`: one MR description and a table of issues; anything else is a 404.
const mrApi = (description: string | null, issues: Record<number, { state: string; labels: string[] }>) => (path: string): unknown => {
  if (path === "projects/:id/merge_requests/7") return { description };
  const n = /^projects\/:id\/issues\/(\d+)$/.exec(path)?.[1];
  const found = n === undefined ? undefined : issues[Number(n)];
  if (found) return { iid: Number(n), ...found };
  throw notFound(path);
};

describe("checkMrFollowUps", () => {
  const body = (...ns: number[]) => `Does a thing. refs #1\n\n${ns.map((n) => `follow-up: #${n}`).join("\n")}\n`;

  it("passes one follow-up carrying exactly one priority label", () => {
    const r = checkMrFollowUps(mrApi(body(10), { 10: { state: "opened", labels: ["P2", "sonnet"] } }), 7);
    expect(r).toEqual({ ok: true, lines: ["MR !7: 1 follow-ups, all rated"] });
  });

  it("fails a follow-up with no priority label", () => {
    const r = checkMrFollowUps(mrApi(body(10), { 10: { state: "opened", labels: ["sonnet"] } }), 7);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("#10 carries no priority label");
  });

  it("fails a follow-up with two priority labels", () => {
    const r = checkMrFollowUps(mrApi(body(10), { 10: { state: "opened", labels: ["P1", "P2"] } }), 7);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("2 priority labels (P1, P2)");
  });

  it("fails a closed issue and a missing issue", () => {
    const r = checkMrFollowUps(mrApi(body(10, 11), { 10: { state: "closed", labels: ["P3"] } }), 7);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("#10 is CLOSED");
    expect(r.lines.join("\n")).toContain("#11 does not exist");
  });

  it("holds several follow-ups to their own labels in one run, in either order", () => {
    const issues = { 10: { state: "opened", labels: ["P3"] }, 11: { state: "opened", labels: ["haiku"] } };
    for (const order of [[10, 11], [11, 10]]) {
      const r = checkMrFollowUps(mrApi(body(...order), issues), 7);
      expect(r.ok).toBe(false);
      expect(r.lines).toHaveLength(1);
      expect(r.lines[0]).toContain("#11 carries no priority label");
    }
  });

  it("says plainly when the description declares no follow-up", () => {
    expect(checkMrFollowUps(mrApi("Just a change. refs #1", {}), 7)).toEqual({ ok: true, lines: ["MR !7: 0 follow-ups declared, nothing to rate"] });
    expect(checkMrFollowUps(mrApi(null, {}), 7).ok).toBe(true);
  });

  it("never passes on a glab failure other than a 404 on the issue", () => {
    const boom = (path: string): unknown => {
      if (path.startsWith("projects/:id/merge_requests/")) return { description: body(10) };
      throw new Error("glab: 500 Internal Server Error");
    };
    expect(() => checkMrFollowUps(boom, 7)).toThrow(/500/);
    expect(() => checkMrFollowUps(() => { throw new Error("glab: not logged in"); }, 7)).toThrow(/not logged in/);
  });

  // GitLab #2602: the issue number is in the error text, so "404 anywhere" read a server error on #2404 as missing.
  it.each([
    ["a server error", '{"message":"500 Internal Server Error"}', "glab: 500 Internal Server Error (HTTP 500)\n"],
    ["a rate limit", "Retry later", "glab: 429 Too Many Requests (HTTP 429)\n"],
    ["a missing project", '{"message":"404 Project Not Found"}', "glab: 404 Project Not Found (HTTP 404)\n"],
  ])("reports %s on an issue whose number contains 404 as a read failure, not a missing issue", (_name, stdout, stderr) => {
    const api = (path: string): unknown => {
      if (path === "projects/:id/merge_requests/7") return { description: body(2404, 404) };
      throw glabFailure(path, stdout, stderr);
    };
    expect(() => checkMrFollowUps(api, 7)).toThrow(/Command failed: glab api projects\/:id\/issues\/2404/);
  });

  it("still reads GitLab's exact not-found on #2404 as a missing issue", () => {
    const r = checkMrFollowUps(mrApi(body(2404), {}), 7);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("#2404 does not exist");
  });
});

// GitLab #2724: a GitHub pull request's follow-ups are GitLab issues written `follow-up: GitLab#N`. The CLI reads the
// body from GitHub and hands checkFollowUps what gitLabReferencesOnGitHub made of it; a bare line is refused there.
describe("checkFollowUps over a GitHub pull request body", () => {
  const issues = { 10: { state: "opened", labels: ["P2"] }, 11: { state: "opened", labels: ["haiku"] } };
  const api = mrApi(null, issues);

  it("holds every follow-up: GitLab#N line to its GitLab issue, in either order", () => {
    for (const order of [[10, 11], [11, 10]]) {
      const hosted = gitLabReferencesOnGitHub(`Does a thing. refs GitLab#1\n\n${order.map((n) => `follow-up: GitLab#${n}`).join("\n")}\n`);
      expect(hosted.problems).toEqual([]);
      const r = checkFollowUps(api, "pull request acme/widgets#3", hosted.body);
      expect(r.ok).toBe(false);
      expect(r.lines).toHaveLength(1);
      expect(r.lines[0]).toMatch(/^follow-up #11: priority: #11 carries no priority label/);
    }
    const rated = checkFollowUps(api, "pull request acme/widgets#3", gitLabReferencesOnGitHub("follow-up: GitLab#10\n").body);
    expect(rated).toEqual({ ok: true, lines: ["pull request acme/widgets#3: 1 follow-ups, all rated"] });
  });

  it("never reads a bare follow-up: #N as a GitLab issue", () => {
    const hosted = gitLabReferencesOnGitHub("follow-up: #11\n");
    expect(hosted.problems).toHaveLength(1);
    expect(checkFollowUps(api, "pull request acme/widgets#3", hosted.body)).toEqual({ ok: true, lines: ["pull request acme/widgets#3: 0 follow-ups declared, nothing to rate"] });
  });
});
