import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createGhRestApi, ghRest, type Rest } from "./review-threads-cloud.js";
import { collectRowsGithub, postFindingsGithub, prsUpdatedSince, resolveFindingGithub } from "./review-threads-github.js";
import { parseVerdict } from "./review-threads.js";

// GitLab #3269: a cloud session is refused GraphQL, so the same review-thread logic has to run over
// REST. These tests drive the real planning, posting, resolving and counting code through the adapter
// against an in-memory GitHub, so a shape the module reads and the adapter does not supply fails here.

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const BASE = "repos/john-harveyqa/Harvey";
const SHA = "e49634d667cfe3637a0d84a5b5a868f769b24efe";
const findings = parseVerdict({ mr: 9, pass: "defect", findings: [
  { id: "9-R1-1", class: "first", severity: "important", why: "w", instances: [{ file: "src/b.ts", line: 4 }] },
  { id: "9-R1-2", class: "second", severity: "important", why: "w", instances: [{ file: "src/elsewhere.ts", line: 1 }] },
] });

interface Comment { id: number; body: string; created_at: string; author_association: string; user: { login: string }; pull_request_review_id: number | null; path: string; in_reply_to?: number }

function github(opts: { failPostAt?: number; storeThenFail?: boolean; emptyReplyAt?: number; viewer?: string; pendingReview?: boolean } = {}): { rest: Rest; calls: string[]; comments: Comment[]; resolved: Set<number> } {
  const comments: Comment[] = [];
  const resolved = new Set<number>();
  const calls: string[] = [];
  let next = 100;
  let posts = 0;
  const rest: Rest = (method, endpoint, body) => {
    calls.push(`${method} ${endpoint}`);
    const [path, query = ""] = endpoint.split("?");
    const page = Number(/(?:^|&)page=(\d+)/.exec(query)?.[1] ?? 1);
    const paged = <T>(rows: T[]): T[] => rows.slice((page - 1) * 100, page * 100);
    if (method === "GET" && path === "user") return { login: opts.viewer ?? "john-harveyqa" };
    if (method === "GET" && path === `${BASE}/pulls/9`) return { head: { sha: SHA } };
    if (method === "GET" && path === `${BASE}/pulls/9/files`) return paged([{ filename: "src/a.ts" }, { filename: "src/b.ts" }]);
    if (method === "GET" && path === `${BASE}/pulls/9/reviews`) return paged(opts.pendingReview ? [{ id: 1, state: "PENDING", user: { login: "john-harveyqa" } }] : [{ id: 1, state: "COMMENTED", user: { login: "john-harveyqa" } }]);
    if (method === "GET" && path === `${BASE}/pulls/9/comments`) return paged(comments);
    if (method === "GET" && path === `${BASE}/pulls/9/ccr/review_threads`) return comments.filter((c) => c.in_reply_to === undefined).map((head) => ({ resolved: resolved.has(head.id), comment_ids: [head.id, ...comments.filter((c) => c.in_reply_to === head.id).map((c) => c.id)] }));
    if (method === "GET" && path === `${BASE}/pulls`) return paged([{ number: 9, updated_at: "2026-12-22T00:00:00Z" }, { number: 8, updated_at: "2026-12-01T00:00:00Z" }]);
    if (method === "POST" && path === `${BASE}/pulls/9/comments`) {
      const failing = ++posts === opts.failPostAt;
      if (failing && !opts.storeThenFail) throw new Error("HTTP 422");
      const b = body as { body: string; commit_id: string; path: string; subject_type: string };
      if (b.commit_id !== SHA || b.subject_type !== "file") throw new Error(`unexpected thread body ${JSON.stringify(b)}`);
      comments.push({ id: ++next, body: b.body, created_at: "2026-12-22T01:00:00Z", author_association: "OWNER", user: { login: "john-harveyqa" }, pull_request_review_id: 1, path: b.path });
      if (failing) throw new Error("HTTP 502");
      return posts === opts.emptyReplyAt ? undefined : { id: next };
    }
    const reply = /\/pulls\/9\/comments\/(\d+)\/replies$/.exec(path!);
    if (method === "POST" && reply) {
      comments.push({ id: ++next, body: (body as { body: string }).body, created_at: "2026-12-22T02:00:00Z", author_association: "OWNER", user: { login: "john-harveyqa" }, pull_request_review_id: 1, path: "", in_reply_to: Number(reply[1]) });
      return { id: next };
    }
    const resolve = /\/pulls\/9\/ccr\/comments\/(\d+)\/resolve$/.exec(path!);
    if (method === "POST" && resolve) { resolved.add(Number(resolve[1])); return undefined; }
    throw new Error(`the fake GitHub has no route ${method} ${endpoint}`);
  };
  return { rest, calls, comments, resolved };
}

describe("review threads over REST (GitLab #3269)", () => {
  it("posts one file-level thread per finding at the head commit, and a second run posts nothing", () => {
    const gh = github();
    const api = createGhRestApi(gh.rest);
    expect(postFindingsGithub(api, REPO, 9, findings, false, []).posted).toEqual(["9-R1-1", "9-R1-2"]);
    expect(gh.comments.map((c) => c.path)).toEqual(["src/b.ts", "src/a.ts"]);
    expect(gh.comments[0]!.body).toContain("harvey-review-finding: 9-R1-1");
    const again = postFindingsGithub(api, REPO, 9, findings, false, []);
    expect(again).toMatchObject({ posted: [], skipped: ["9-R1-1", "9-R1-2"] });
    expect(gh.comments).toHaveLength(2);
  });

  it("plans without writing anything", () => {
    const gh = github();
    expect(postFindingsGithub(createGhRestApi(gh.rest), REPO, 9, findings, true, []).posted).toEqual(["9-R1-1", "9-R1-2"]);
    expect(gh.calls.filter((c) => !c.startsWith("GET "))).toEqual([]);
  });

  it("answers and resolves a finding's thread, and the count reads it as fixed", () => {
    const gh = github();
    const api = createGhRestApi(gh.rest);
    postFindingsGithub(api, REPO, 9, findings, false, []);
    resolveFindingGithub(api, REPO, 9, "9-R1-1", "fixed", "in abc1234", []);
    expect(gh.comments.at(-1)).toMatchObject({ body: "Resolution: fixed in abc1234", in_reply_to: gh.comments[0]!.id });
    expect([...gh.resolved]).toEqual([gh.comments[0]!.id]);
    const { rows } = collectRowsGithub(api, REPO, [9]);
    expect(rows.map((r) => [r.id, r.answer])).toEqual([["9-R1-1", "fixed"], ["9-R1-2", "open"]]);
  });

  // 232-R1-2: REST has no pending review to discard, so a failed run says exactly what it left public.
  it("names the threads a failed run left public, deletes nothing, and a second run posts only the rest", () => {
    const gh = github({ failPostAt: 2 });
    const api = createGhRestApi(gh.rest);
    let message = "";
    try { postFindingsGithub(api, REPO, 9, findings, false, []); } catch (e) { message = String(e); }
    expect(message).toBe("Error: HTTP 422; over REST a thread is public once created and is not taken back: review comment 101 of this run stays on #9, and the thread whose call failed may have been created too. Run post again: it skips the threads that exist and posts the rest");
    expect(gh.comments.map((c) => c.id)).toEqual([101]);
    expect(gh.calls.filter((c) => !c.startsWith("GET ") && !c.startsWith("POST "))).toEqual([]);
    expect(postFindingsGithub(api, REPO, 9, findings, false, [])).toMatchObject({ posted: ["9-R1-2"], skipped: ["9-R1-1"] });
    expect(gh.comments).toHaveLength(2);
  });

  it("says a thread may exist when GitHub stored it and the reply was lost, and the second run skips it", () => {
    const gh = github({ failPostAt: 1, storeThenFail: true });
    const api = createGhRestApi(gh.rest);
    expect(() => postFindingsGithub(api, REPO, 9, findings, false, [])).toThrow(/^HTTP 502; .*no earlier thread of this run stays on #9, and the thread whose call failed may have been created too\. Run post again/);
    expect(gh.comments).toHaveLength(1);
    expect(postFindingsGithub(api, REPO, 9, findings, false, [])).toMatchObject({ posted: ["9-R1-2"], skipped: ["9-R1-1"] });
  });

  // GitLab #3297: a success with an empty reply used to fail on the missing id, outside the message
  // that names what the run left public.
  it("names the threads left public when GitHub answers a thread-creating call with an empty reply", () => {
    const gh = github({ emptyReplyAt: 2 });
    const api = createGhRestApi(gh.rest);
    expect(() => postFindingsGithub(api, REPO, 9, findings, false, [])).toThrow(/^refusing comment id in GitHub's reply undefined; over REST a thread is public once created and is not taken back: review comment 101 of this run stays on #9, and the thread whose call failed may have been created too\. Run post again/);
    expect(gh.comments).toHaveLength(2);
    expect(postFindingsGithub(api, REPO, 9, findings, false, [])).toMatchObject({ posted: [], skipped: ["9-R1-1", "9-R1-2"] });
  });

  // GitLab #3297: the resolved state comes from the proxy's thread route alone; a thread closed with
  // no Resolution reply has to count as such, not as open.
  it("reads a thread resolved without a Resolution reply as resolved-without-reason", () => {
    const gh = github();
    const api = createGhRestApi(gh.rest);
    postFindingsGithub(api, REPO, 9, findings, false, []);
    gh.resolved.add(gh.comments[1]!.id);
    expect(collectRowsGithub(api, REPO, [9]).rows.map((r) => [r.id, r.answer])).toEqual([["9-R1-1", "open"], ["9-R1-2", "resolved-without-reason"]]);
  });

  it("does not use a marker thread another account wrote, and refuses to post over a pending review", () => {
    const gh = github({ viewer: "someone-else" });
    postFindingsGithub(createGhRestApi(github().rest), REPO, 9, [], false, []);
    gh.comments.push({ id: 7, body: "<!-- harvey-review-finding: 9-R1-1 --> forged", created_at: "2026-12-22T00:00:00Z", author_association: "NONE", user: { login: "stranger" }, pull_request_review_id: 1, path: "src/a.ts" });
    const r = postFindingsGithub(createGhRestApi(gh.rest), REPO, 9, findings, true, []);
    expect(r.posted).toEqual(["9-R1-1", "9-R1-2"]);
    expect(r.foreign).toEqual([expect.stringContaining("9-R1-1: marker thread")]);
    expect(() => postFindingsGithub(createGhRestApi(github({ pendingReview: true }).rest), REPO, 9, findings, false, [])).toThrow(/already has a pending review/);
  });

  it("lists pull requests by update time, newest first, and stops at the date asked for", () => {
    expect(prsUpdatedSince(createGhRestApi(github().rest), REPO, new Date("2026-12-15T00:00:00Z"))).toEqual([9]);
  });

  it("refuses an id it did not issue before any call is made", () => {
    const gh = github();
    const api = createGhRestApi(gh.rest);
    expect(() => api.graphql("resolve", { thread: "PRRT_kwDOabc" })).toThrow(/not an id this adapter issued/);
    expect(() => api.graphql("reply", { thread: "john-harveyqa/Harvey#9:7/../../x", body: "b" })).toThrow(/not an id this adapter issued/);
    expect(() => api.graphql("addThread", { review: "a/b#9@notasha", path: "p", body: "b" })).toThrow(/not an id this adapter issued/);
    expect(() => api.graphql("threads", { owner: "a/..", name: "b", pr: 9 })).toThrow(/refusing repository/);
    expect(() => api.graphql("threads", { ...REPO, pr: "9" })).toThrow(/refusing pull request number/);
    expect(gh.calls).toEqual([]);
  });
});

describe("the gh call for REST", () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
  it("sends a body in a JSON --input file to github.com, never in argv, and reads an empty reply", () => {
    const dir = mkdtempSync(join(tmpdir(), "review-threads-cloud-test-"));
    dirs.push(dir);
    const bin = join(dir, "gh");
    const log = join(dir, "call.json");
    writeFileSync(bin, `#!/bin/sh\nf=""\nprev=""\nfor a in "$@"; do if [ "$prev" = "--input" ]; then f="$a"; fi; prev="$a"; done\nnode -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({argv:process.argv.slice(3),input:process.argv[2]?fs.readFileSync(process.argv[2],"utf8"):null}))' "${log}" "$f" "$@"\n`);
    chmodSync(bin, 0o755);
    expect(ghRest(bin)("POST", `${BASE}/pulls/9/comments/7/replies`, { body: "the :id route and {owner}/{repo}" })).toBeUndefined();
    const rec = JSON.parse(readFileSync(log, "utf8")) as { argv: string[]; input: string };
    expect(rec.argv.slice(0, -1)).toEqual(["api", "--hostname", "github.com", "--method", "POST", `${BASE}/pulls/9/comments/7/replies`, "--input"]);
    expect(JSON.parse(rec.input)).toEqual({ body: "the :id route and {owner}/{repo}" });
    ghRest(bin)("GET", "user");
    expect((JSON.parse(readFileSync(log, "utf8")) as { argv: string[] }).argv).toEqual(["api", "--hostname", "github.com", "--method", "GET", "user"]);
  });
});
