import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { collectRowsGithub, createGhApi, parseRepo, postFindingsGithub, prsUpdatedSince, resolveFindingGithub, type GhApi } from "./review-threads-github.js";
import { countAnswers, parseVerdict, threadBody } from "./review-threads.js";

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const NO_SECRETS: string[] = [];
const load = (name: string): unknown => JSON.parse(readFileSync(new URL(`./__fixtures__/review-threads/${name}`, import.meta.url), "utf8"));

type Call = { document: string; variables: Record<string, unknown> };
// A comment is the caller's own OWNER comment unless it says otherwise.
type Comment = string | { body: string; viewer?: boolean; assoc?: string };
interface ThreadSpec { id: string; resolved?: boolean; bodies: Comment[]; pending?: boolean; createdAt?: string }

const threadsPage = (threads: ThreadSpec[]): unknown => ({
  repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: threads.map((t) => ({
    id: t.id, isResolved: t.resolved ?? false,
    comments: { totalCount: t.bodies.length, nodes: t.bodies.map((c) => {
      const { body, viewer = true, assoc = "OWNER" } = typeof c === "string" ? { body: c } : c;
      return { body, createdAt: t.createdAt ?? "2026-12-09T06:00:00Z", viewerDidAuthor: viewer, authorAssociation: assoc, pullRequestReview: { state: t.pending ? "PENDING" : "COMMENTED" } };
    }) },
  })) } } },
});

// A fake GitHub: per-pull-request thread lists, a changed-file list and a pending-review count; every call is recorded.
function fakeGh(opts: { threads?: Record<number, unknown>; files?: string[]; pendingReviews?: number; failAddThreadAt?: number; failSubmit?: boolean; failDiscard?: boolean } = {}): { api: GhApi; calls: Call[] } {
  const calls: Call[] = [];
  let added = 0;
  return {
    calls,
    api: {
      graphql(document, variables) {
        calls.push({ document, variables });
        switch (document) {
          case "threads": return opts.threads?.[variables.pr as number] ?? threadsPage([]);
          case "files": return { repository: { pullRequest: { id: "PR_node", reviews: { totalCount: opts.pendingReviews ?? 0 }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: (opts.files ?? ["a.ts"]).map((path) => ({ path })) } } } };
          case "openReview": return { addPullRequestReview: { pullRequestReview: { id: "PRR_new" } } };
          case "addThread": if (++added === opts.failAddThreadAt) throw new Error("GitHub GraphQL addThread: boom"); return { addPullRequestReviewThread: { thread: { id: `PRRT_${added}` } } };
          case "submitReview": if (opts.failSubmit) throw new Error("GitHub GraphQL submitReview: submit failed"); return {};
          case "discardReview": if (opts.failDiscard) throw new Error("GitHub GraphQL discardReview: discard failed"); return {};
          default: return {};
        }
      },
    },
  };
}

const verdict = {
  mr: 9, pass: "defect",
  findings: [
    { id: "9-R1-1", class: "names a changed file", severity: "important", why: "w", instances: [{ file: "src/other.ts", line: 3 }, { file: "src/b.ts", line: 4 }] },
    { id: "9-R1-2", class: "names no changed file", severity: "important", why: "w", instances: [{ file: "src/elsewhere.ts", line: 1 }] },
  ],
  blocking_concerns: ["a concern with no file"],
};
const writes = (calls: Call[]): string[] => calls.map((c) => c.document).filter((d) => !["threads", "files", "pullRequests"].includes(d));

describe("postFindingsGithub", () => {
  it("adds every new finding as a FILE-level thread in one review it opens and then submits, and a dry run writes nothing", () => {
    const findings = parseVerdict(verdict);
    const dry = fakeGh({ files: ["src/a.ts", "src/b.ts"] });
    expect(postFindingsGithub(dry.api, REPO, 9, findings, true, NO_SECRETS).posted).toEqual(["9-R1-1", "9-R1-2", findings[2]!.id]);
    expect(dry.calls.map((c) => c.document)).toEqual(["threads"]);

    const live = fakeGh({ files: ["src/a.ts", "src/b.ts"] });
    expect(postFindingsGithub(live.api, REPO, 9, findings, false, NO_SECRETS)).toEqual({ posted: ["9-R1-1", "9-R1-2", findings[2]!.id], skipped: [], foreign: [] });
    expect(live.calls.map((c) => c.document)).toEqual(["threads", "files", "openReview", "addThread", "addThread", "addThread", "submitReview"]);
    const threads = live.calls.filter((c) => c.document === "addThread").map((c) => c.variables);
    expect(threads.map((t) => t.review)).toEqual(["PRR_new", "PRR_new", "PRR_new"]);
    // The finding's own changed file when it names one, else the pull request's first changed file, and the body says which.
    expect(threads.map((t) => t.path)).toEqual(["src/b.ts", "src/a.ts", "src/a.ts"]);
    expect(threads[0]!.body).toContain(threadBody(findings[0]!));
    expect(threads[0]!.body).toContain("a file this finding names");
    expect(threads[1]!.body).toContain("names no file the pull request changes");
    expect(live.calls.find((c) => c.document === "submitReview")!.variables).toEqual({ review: "PRR_new" });
  });

  it("skips a finding whose thread exists, keyed on the hidden marker only, and opens no review when nothing is new", () => {
    const findings = parseVerdict(verdict);
    const existing = threadsPage([{ id: "T1", bodies: [threadBody(findings[0]!)] }, { id: "T2", bodies: ["9-R1-2 named in prose"] }]);
    const f = fakeGh({ threads: { 9: existing }, files: ["src/b.ts"] });
    const r = postFindingsGithub(f.api, REPO, 9, findings, false, NO_SECRETS);
    expect(r.skipped).toEqual(["9-R1-1"]);
    expect(r.posted).toEqual(["9-R1-2", findings[2]!.id]);
    const all = fakeGh({ threads: { 9: threadsPage(findings.map((x, i) => ({ id: `T${i}`, bodies: [threadBody(x)] }))) } });
    expect(postFindingsGithub(all.api, REPO, 9, findings, false, NO_SECRETS).posted).toEqual([]);
    expect(all.calls.map((c) => c.document)).toEqual(["threads"]);
  });

  it("refuses to post while the caller already holds a pending review, so its drafts are not published", () => {
    const f = fakeGh({ pendingReviews: 1 });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/pending review/);
    expect(f.calls.map((c) => c.document)).toEqual(["threads", "files"]);
  });

  it("discards its own review when a thread cannot be added, and reports the failure", () => {
    const f = fakeGh({ failAddThreadAt: 2 });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/boom/);
    expect(f.calls.map((c) => c.document)).toEqual(["threads", "files", "openReview", "addThread", "addThread", "discardReview"]);
  });

  // 519-R1-1: a failed submit left the review PENDING, and a re-run read its threads as posted and exited 0.
  it("discards its own review when the submit fails, names it when the discard fails too, and a re-run over a stuck draft refuses instead of skipping (519-R1-1)", () => {
    const findings = parseVerdict(verdict);
    const once = fakeGh({ failSubmit: true });
    expect(() => postFindingsGithub(once.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/submit failed/);
    expect(writes(once.calls)).toEqual(["openReview", "addThread", "addThread", "addThread", "submitReview", "discardReview"]);
    const stuck = fakeGh({ failSubmit: true, failDiscard: true });
    expect(() => postFindingsGithub(stuck.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/pending review PRR_new .* not discarded/);
    // The re-run: every finding sits in the run's own still-pending review.
    const rerun = fakeGh({ threads: { 9: threadsPage(findings.map((x, i) => ({ id: `T${i}`, bodies: [threadBody(x)], pending: true }))) }, pendingReviews: 1 });
    expect(() => postFindingsGithub(rerun.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/already has a pending review/);
    expect(writes(rerun.calls)).toEqual([]);
  });

  it("refuses a pull request that changes no file rather than posting nowhere", () => {
    const f = fakeGh({ files: [] });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/changes no file/);
  });
});

// 519-S1-1: the repository is public, so nothing that redaction would change is sent at all.
describe("public bodies (519-S1-1)", () => {
  const leaky = {
    mr: 9, pass: "defect",
    findings: [
      { id: "9-R1-1", class: "gitlab token", severity: "important", why: "probe printed glpat-abcdefghij1234567890" },
      { id: "9-R1-2", class: "github token", severity: "important", why: "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 in a log" },
      { id: "9-R1-3", class: "bearer", severity: "important", why: "header Authorization: Bearer abcdef1234567890abcdef" },
      { id: "9-R1-4", class: "env", severity: "important", why: "API_KEY=supersecretvalue123 in argv" },
      { id: "9-R1-5", class: "home path", severity: "important", why: "see /Users/someone/proj/x.ts" },
      { id: "9-R1-6", class: "scratch path", severity: "important", why: "written under /private/tmp/claude-501/s/x" },
      { id: "9-R1-7", class: "clean", severity: "important", why: "the :id route in src/a.ts:3, fixed in 9cb1cbfea08c07fc0701790c1c4ad298c03217e7" },
    ],
  };

  it("refuses the whole run, naming every leaking finding, before any call that writes, in a dry run too", () => {
    for (const dryRun of [true, false]) {
      const g = fakeGh();
      expect(() => postFindingsGithub(g.api, REPO, 9, parseVerdict(leaky), dryRun, NO_SECRETS)).toThrow(/refusing to publish to GitHub: 9-R1-1, 9-R1-2, 9-R1-3, 9-R1-4, 9-R1-5, 9-R1-6 carry .*Nothing was sent/);
      expect(writes(g.calls)).toEqual([]);
    }
    const clean = fakeGh();
    expect(postFindingsGithub(clean.api, REPO, 9, parseVerdict({ ...leaky, findings: leaky.findings.slice(6) }), false, NO_SECRETS).posted).toEqual(["9-R1-7"]);
  });

  it("refuses a body quoting one of this environment's credential values", () => {
    const g = fakeGh();
    const v = { mr: 9, findings: [{ id: "9-R1-1", class: "c", severity: "important", why: "value was zq-operator-held-value-77" }] };
    expect(() => postFindingsGithub(g.api, REPO, 9, parseVerdict(v), false, ["zq-operator-held-value-77"])).toThrow(/9-R1-1/);
    expect(writes(g.calls)).toEqual([]);
    expect(postFindingsGithub(fakeGh().api, REPO, 9, parseVerdict(v), false, NO_SECRETS).posted).toEqual(["9-R1-1"]);
  });

  it("publishes a security-pass finding as id, severity and files only, whether it is known by `pass` or by its -S id", () => {
    const prose = { class: "guard bypass via symlink", why: "an attacker reaches the sandbox root", fix: "check realpath first", confirmation: "ran the exploit" };
    for (const v of [
      { mr: 9, pass: "security", findings: [{ id: "9-S1-1", severity: "important", instances: [{ file: "src/a.ts", line: 2 }], ...prose }] },
      { mr: 9, findings: [{ id: "9-S1-1", severity: "important", instances: [{ file: "src/a.ts", line: 2 }], ...prose }] },
    ]) {
      const g = fakeGh({ files: ["src/a.ts"] });
      expect(postFindingsGithub(g.api, REPO, 9, parseVerdict(v), false, NO_SECRETS).posted).toEqual(["9-S1-1"]);
      const body = g.calls.find((c) => c.document === "addThread")!.variables.body as string;
      for (const text of Object.values(prose)) expect(body).not.toContain(text);
      expect(body).toContain("<!-- harvey-review-finding: 9-S1-1 -->");
      expect(body).toContain("Severity: important");
      expect(body).toContain("Files: src/a.ts");
      expect(body).toContain("held privately by the supervisor");
    }
  });

  it("refuses a resolve reply that would leak, before reading or writing anything", () => {
    const g = fakeGh();
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "fixed", "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", NO_SECRETS)).toThrow(/refusing to publish to GitHub: 9-R1-1/);
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "fixed", "see /home/runner/work/x", NO_SECRETS)).toThrow(/9-R1-1/);
    expect(g.calls).toEqual([]);
  });
});

describe("resolveFindingGithub", () => {
  it("replies with the Resolution line on that finding's thread, then resolves it", () => {
    const [f] = parseVerdict(verdict);
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_other", bodies: ["plain comment"] }, { id: "T_hit", bodies: [threadBody(f!)] }]) } });
    resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "wrong", "argv holds a path only", NO_SECRETS);
    expect(g.calls.slice(1)).toEqual([
      { document: "reply", variables: { thread: "T_hit", body: "Resolution: wrong argv holds a path only" } },
      { document: "resolve", variables: { thread: "T_hit" } },
    ]);
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R9-9", "fixed", "", NO_SECRETS)).toThrow(/no thread of yours for finding 9-R9-9/);
  });

  it("does not answer a thread still sitting in an unsubmitted review", () => {
    const [f] = parseVerdict(verdict);
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_draft", bodies: [threadBody(f!)], pending: true }]) } });
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "fixed", "", NO_SECRETS)).toThrow(/no thread/);
    expect(g.calls.map((c) => c.document)).toEqual(["threads"]);
  });
});

// 519-S1-2: anyone may comment on a public pull request.
describe("foreign threads and replies (519-S1-2)", () => {
  const [f1, f2] = parseVerdict(verdict);
  const foreignHead = { body: threadBody(f1!), viewer: false, assoc: "NONE" };

  it("still posts a finding whose only marker thread someone else wrote, says so, and never resolves that thread", () => {
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) }, files: ["src/b.ts"] });
    const r = postFindingsGithub(g.api, REPO, 9, [f1!], false, NO_SECRETS);
    expect(r.posted).toEqual(["9-R1-1"]);
    expect(r.foreign).toEqual(["#9 9-R1-1: marker thread T_planted not written by you, not used"]);
    const plan = postFindingsGithub(fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) } }).api, REPO, 9, [f1!], true, NO_SECRETS);
    expect(plan.foreign).toHaveLength(1);
    const res = fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) } });
    expect(() => resolveFindingGithub(res.api, REPO, 9, "9-R1-1", "wrong", "", NO_SECRETS)).toThrow(/no thread of yours/);
    expect(writes(res.calls)).toEqual([]);
  });

  it("counts a Resolution reply only from you or an OWNER, MEMBER or COLLABORATOR, and reports the rest", () => {
    const page = threadsPage([
      { id: "A", resolved: false, bodies: [threadBody(f1!), { body: "Resolution: wrong it is fine", viewer: false, assoc: "NONE" }] },
      { id: "B", resolved: true, bodies: [threadBody(f2!), { body: "Resolution: fixed abc", viewer: false, assoc: "COLLABORATOR" }, { body: "Resolution: not-material", viewer: false, assoc: "CONTRIBUTOR" }] },
      { id: "C", bodies: [foreignHead] },
    ]);
    const { rows, foreign } = collectRowsGithub(fakeGh({ threads: { 9: page } }).api, REPO, [9]);
    expect(rows.map((r) => `${r.id}:${r.answer}`)).toEqual(["9-R1-1:open", "9-R1-2:fixed"]);
    expect(foreign).toEqual([
      "#9 9-R1-1: 1 Resolution reply from NONE, not counted",
      "#9 9-R1-2: 1 Resolution reply from CONTRIBUTOR, not counted",
      "#9 9-R1-1: marker thread C not written by you, not used",
    ]);
  });
});

describe("counting GitHub threads", () => {
  const head = (id: string): string => `<!-- harvey-review-finding: ${id} -->`;
  const pr1 = threadsPage([
    { id: "a", resolved: true, bodies: [head("1-R1-1"), "Resolution: fixed abc"] },
    { id: "b", resolved: true, bodies: [head("1-R1-2"), "looks fine"] },
    { id: "c", bodies: [head("1-R1-3")], pending: true },
    { id: "d", bodies: ["ordinary review comment"] },
  ]);
  const pr2 = threadsPage([
    { id: "e", bodies: [head("2-R1-1")], createdAt: "2026-12-08T00:00:00Z" },
    { id: "f", resolved: true, bodies: [head("2-S1-1"), "Resolution: wrong", "Resolution: not-material moot"] },
  ]);

  // Several pull requests in one run, in both orders: the rows are each pull request's own.
  it.each([[[1, 2]], [[2, 1]]])("reads each pull request's threads by the same rules as GitLab (order %j)", (prs) => {
    const g = fakeGh({ threads: { 1: pr1, 2: pr2 } });
    const { rows, foreign } = collectRowsGithub(g.api, REPO, prs);
    expect(foreign).toEqual([]);
    const byId = Object.fromEntries(rows.map((r) => [r.id, `${r.mrIid}:${r.answer}`]));
    expect(byId).toEqual({ "1-R1-1": "1:fixed", "1-R1-2": "1:resolved-without-reason", "2-R1-1": "2:open", "2-S1-1": "2:not-material" });
    const c = countAnswers(rows, new Date("2026-12-01T00:00:00Z"), new Date("2026-12-31T00:00:00Z"));
    expect(c.byAnswer).toEqual({ fixed: 1, wrong: 0, intentional: 0, "not-material": 1, open: 1, "resolved-without-reason": 1 });
  });

  it("fails rather than classify a thread whose later comments were not read", () => {
    const page = threadsPage([{ id: "big", bodies: [head("1-R1-1")] }]) as { repository: { pullRequest: { reviewThreads: { nodes: { comments: { totalCount: number } }[] } } } };
    page.repository.pullRequest.reviewThreads.nodes[0]!.comments.totalCount = 101;
    expect(() => collectRowsGithub(fakeGh({ threads: { 1: page } }).api, REPO, [1])).toThrow(/101 comments/);
  });

  it("reads pull requests newest-updated first and stops at the first one older than the range, across pages", () => {
    const pages = [
      { nodes: [{ number: 7, updatedAt: "2026-12-09T00:00:00Z" }, { number: 3, updatedAt: "2026-12-05T00:00:00Z" }], pageInfo: { hasNextPage: true, endCursor: "c1" } },
      { nodes: [{ number: 5, updatedAt: "2026-12-02T00:00:00Z" }, { number: 1, updatedAt: "2026-11-01T00:00:00Z" }, { number: 4, updatedAt: "2026-10-01T00:00:00Z" }], pageInfo: { hasNextPage: true, endCursor: "c2" } },
    ];
    const seen: unknown[] = [];
    const api: GhApi = { graphql: (_d, v) => { seen.push(v.after); return { repository: { pullRequests: pages[seen.length - 1] } }; } };
    expect(prsUpdatedSince(api, REPO, new Date("2026-12-01T00:00:00Z"))).toEqual([7, 3, 5]);
    expect(seen).toEqual([null, "c1"]);
  });
});

// Re-read (read only) 2026-12-09 with the author fields, after the round trip on the closed scratch pull request.
describe("recorded GitHub review threads (scratch pull request john-harveyqa/Harvey#1, 2026-12-09)", () => {
  const apiOf = (name: string): GhApi => ({ graphql: () => load(name) });
  it("reads the round trip as fixed, wrong, resolved-without-reason and open, every comment the caller's own", () => {
    const { rows, foreign } = collectRowsGithub(apiOf("github-threads-answered.json"), REPO, [1]);
    expect(rows.map((r) => `${r.id}:${r.answer}`)).toEqual(["1-R1-1:fixed", "1-R1-2:wrong", "1-R1-3:resolved-without-reason", "1-V-97f6752f:open", "1-S2-1:open"]);
    expect(foreign).toEqual([]);
  });
  it("does not re-post a finding whose recorded thread carries its marker", () => {
    const f = parseVerdict({ mr: 1, findings: [{ id: "1-R1-1", class: "c", severity: "important", why: "w" }] });
    expect(postFindingsGithub(apiOf("github-threads-answered.json"), REPO, 1, f, false, NO_SECRETS)).toEqual({ posted: [], skipped: ["1-R1-1"], foreign: [] });
  });
});

describe("createGhApi", () => {
  const dir = mkdtempSync(join(tmpdir(), "fake-gh-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const fake = (reply: string): { bin: string; log: string } => {
    const bin = join(dir, `gh-${Math.random().toString(36).slice(2)}`);
    const log = `${bin}.json`;
    // The fake records its argv and the --input file's contents at call time (the adapter deletes the file after).
    writeFileSync(bin, `#!/bin/sh\nf=""\nprev=""\nfor a in "$@"; do if [ "$prev" = "--input" ]; then f="$a"; fi; prev="$a"; done\nnode -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({argv:process.argv.slice(3),input:process.argv[2]?fs.readFileSync(process.argv[2],"utf8"):null}))' "${log}" "$f" "$@"\necho '${reply}'\n`);
    chmodSync(bin, 0o755);
    return { bin, log };
  };

  it("sends one allowlisted document and its variables in a JSON --input file to github.com, never as -f/-F fields", () => {
    const { bin, log } = fake('{"data":{"ok":true}}');
    expect(createGhApi(bin).graphql("reply", { thread: "T", body: "the :id route and {owner}/{repo}" })).toEqual({ ok: true });
    const rec = JSON.parse(readFileSync(log, "utf8")) as { argv: string[]; input: string };
    expect(rec.argv.slice(0, -1)).toEqual(["api", "--hostname", "github.com", "--method", "POST", "graphql", "--input"]);
    const sent = JSON.parse(rec.input) as { query: string; variables: unknown };
    expect(sent.query).toMatch(/^mutation\(\$thread:ID!,\$body:String!\)\{addPullRequestReviewThreadReply/);
    expect(sent.variables).toEqual({ thread: "T", body: "the :id route and {owner}/{repo}" });
    expect(rec.argv.join(" ")).not.toContain(":id route");
  });

  it("refuses a document outside the allowlist before starting gh, and reads a GraphQL error as a failure", () => {
    const { bin, log } = fake('{"data":null,"errors":[{"message":"Could not resolve to a node"}]}');
    expect(() => createGhApi(bin).graphql("mergePullRequest" as "reply", {})).toThrow(/refusing unexpected GraphQL document/);
    expect(() => readFileSync(log)).toThrow();
    expect(() => createGhApi(bin).graphql("resolve", { thread: "T" })).toThrow(/GitHub GraphQL resolve: Could not resolve to a node/);
  });

  it("parseRepo takes owner/name only", () => {
    expect(parseRepo("john-harveyqa/Harvey")).toEqual(REPO);
    for (const bad of ["Harvey", "a/b/c", "a/../b c", "-x", ""]) expect(() => parseRepo(bad), bad).toThrow(/owner\/name/);
  });
});
