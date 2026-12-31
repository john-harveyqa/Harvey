// GitLab #2724 — the shipping `--forge gitlab --github-pr` line, driven as a child process against one stub HTTP
// server that answers as GitHub's REST API and GitLab's, so the flag parse, both reads, the host rule, the event
// binding, the public-log form and the exit codes are watched, not only the library (src/acceptance-github-pr.test.ts).
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./ci-context-test-support.js";
import { tarGz } from "./testing/tar-gz.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "validate-acceptance.ts");
const HEAD = "c".repeat(40);
const FORK = "f".repeat(40);
const CANARY = "CANARY-private-criterion";

interface World {
  body: string; head?: string; issues: Record<number, { description: string; labels?: string[]; state?: string }>; githubStatus?: number; tree?: string[]; truncated?: boolean;
  /** Pull request 3 is merged: listed among the closed pull requests and answered with a merge time. */
  merged?: boolean;
  /** The size the head tree states for src/head.test.ts. */
  headSize?: number;
  /** GitLab fails the first request of every distinct URL, by this status or by dropping the connection. */
  once?: 502 | 503 | 504 | "drop";
  /** GitLab answers this status, with this message and Retry-After, to every read of issue 5. */
  refuse?: { status: number; message: string; retryAfter?: string };
  /** GitHub fails the first request of every distinct URL, by this status, by closing the connection or by resetting it. */
  githubOnce?: 502 | 503 | 504 | "drop" | "reset";
  /** GitHub answers this to every read of pull request 3, with a canary body. */
  githubRefuse?: { status: number; retryAfter: string };
  /** GitLab answers 429 to this path `times` times, with this Retry-After, before it answers. */
  limit?: { path: string; times: number; retryAfter: string };
  /** src/review-replay-cases.json on the default branch and at the head; absent, neither holds it. */
  cases?: { main: string; head: string; fork?: string };
}
let world: World = { body: "", issues: {} };
/** The head tree the stub serves: what `met` evidence is checked against, not this checkout. */
const HEAD_TREE = ["src", "src/cli", "src/cli/validate-acceptance-github-pr.test.ts", "src/only-at-head.ts", "src/head.test.ts", "package.json"];
const HEAD_FILES: Record<string, string> = {
  "package.json": '{"scripts":{"verify":"x"}}',
  "src/head.test.ts": 'it("a title only the head carries", () => {});',
  // This checkout's copy of this file differs: the head's is what `met` evidence is checked against (GitLab #3963).
  "src/cli/validate-acceptance-github-pr.test.ts": 'it("the head copy of an unchanged file", () => {});',
  // The head holds this checkout's own bytes of this file.
  "src/fs-walk.test.ts": readFileSync(join(REPO_ROOT, "src", "fs-walk.test.ts"), "utf8"),
};
/** git's blob id of what the stub head serves at `path`. */
const headBlob = (path: string): string => {
  const s = HEAD_FILES[path] ?? path;
  return createHash("sha1").update(`blob ${Buffer.byteLength(s)}\0${s}`).digest("hex");
};
const calls: string[] = [];
/** The GitLab URLs `once` has already failed. */
const failed = new Set<string>();
let server: Server;
let base = "";

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://stub");
    calls.push(`${url.pathname} ${req.headers.authorization ?? "-"}`);
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(typeof value === "string" ? value : JSON.stringify(value));
    };
    if (world.limit && url.pathname === world.limit.path && world.limit.times > 0) {
      world.limit.times--;
      res.writeHead(429, { "content-type": "application/json", "retry-after": world.limit.retryAfter });
      res.end('{"message":"429 Too Many Requests"}');
      return;
    }
    const three = { number: 3, body: world.body, head: { sha: world.head ?? HEAD }, merged_at: world.merged ? "2026-12-09T00:00:00Z" : null };
    if (world.githubOnce !== undefined && url.pathname.startsWith("/gh/") && !failed.has(req.url!)) {
      failed.add(req.url!);
      if (world.githubOnce === "drop") { req.socket.destroy(); return; }
      if (world.githubOnce === "reset") { req.socket.resetAndDestroy(); return; }
      return send(world.githubOnce, "<html>bad gateway</html>");
    }
    if (world.githubRefuse && url.pathname === "/gh/repos/acme/widgets/pulls/3") {
      res.writeHead(world.githubRefuse.status, { "retry-after": world.githubRefuse.retryAfter });
      res.end(JSON.stringify({ message: CANARY }));
      return;
    }
    if (url.pathname === "/gh/repos/acme/widgets/pulls/3") {
      if (world.githubStatus) return send(world.githubStatus, "{}");
      return send(200, three);
    }
    if (url.pathname === "/gh/repos/acme/widgets/pulls") return send(200, world.merged && url.searchParams.get("page") === "1" ? [three] : []);
    if (world.once !== undefined && (url.pathname.startsWith("/gl/") || url.pathname === "/graphql") && !failed.has(req.url!)) {
      failed.add(req.url!);
      if (world.once === "drop") { req.socket.destroy(); return; }
      return send(world.once, "<html>bad gateway</html>");
    }
    if (world.refuse && url.pathname === "/gl/projects/42/issues/5") {
      if (world.refuse.retryAfter !== undefined) res.setHeader("retry-after", world.refuse.retryAfter);
      return send(world.refuse.status, { message: world.refuse.message });
    }
    if (url.pathname === `/gh/repos/acme/widgets/git/trees/${world.head ?? HEAD}`) return send(200, { truncated: world.truncated ?? false, tree: (world.tree ?? HEAD_TREE).map((path) => ({ path, type: path.includes(".") ? "blob" : "tree", sha: headBlob(path), size: path === "src/head.test.ts" ? (world.headSize ?? 100) : 100 })) });
    // As GitHub does, the tarball route redirects to another origin, which serves the bytes.
    if (url.pathname === `/gh/repos/acme/widgets/tarball/${world.head ?? HEAD}`) {
      res.writeHead(302, { location: `${base.replace("127.0.0.1", "localhost")}/codeload` });
      res.end();
      return;
    }
    if (url.pathname === "/codeload") {
      res.writeHead(200, { "content-type": "application/x-gzip" });
      res.end(tarGz(HEAD_FILES));
      return;
    }
    // Absent a `fork`, the head forked from the default branch as it is now.
    if (world.cases && url.pathname === `/gh/repos/acme/widgets/compare/main...${HEAD}`) return send(200, { merge_base_commit: { sha: FORK } });
    if (world.cases && url.pathname === "/gh/repos/acme/widgets/contents/src/review-replay-cases.json") {
      const ref = url.searchParams.get("ref");
      const which = ref === "main" ? "main" : ref === FORK ? "fork" : "head";
      // Over 1 MB the contents route answers a blob id and no content.
      return send(200, { sha: createHash("sha1").update(world.cases[which] ?? world.cases.main).digest("hex"), encoding: "none", content: "" });
    }
    const blob = world.cases && Object.values<string>(world.cases).find((t) => url.pathname === `/gh/repos/acme/widgets/git/blobs/${createHash("sha1").update(t).digest("hex")}`);
    if (blob !== undefined) return send(200, { encoding: "base64", content: Buffer.from(blob).toString("base64") });
    if (url.pathname === "/gl/projects/42/issues" && url.searchParams.has("iids[]")) {
      return send(200, url.searchParams.getAll("iids[]").flatMap((iid) => {
        const issue = world.issues[Number(iid)];
        return issue ? [{ iid: Number(iid), state: issue.state ?? "opened", confidential: false, labels: issue.labels ?? [], description: issue.description }] : [];
      }));
    }
    const file = /^\/gh\/repos\/acme\/widgets\/contents\/(.+)$/.exec(url.pathname)?.[1];
    const text = HEAD_FILES[file ?? ""];
    if (text !== undefined) return send(200, { encoding: "base64", content: Buffer.from(text).toString("base64") });
    if (url.pathname === "/gl/projects/acme%2Fwidgets") return send(200, { id: 42, path_with_namespace: "acme/widgets" });
    if (url.pathname === "/graphql") {
      // GitLab #2716: `../graphql` from the REST root `${base}/gl`; the rendered page, served empty.
      const wanted = /^\{project\(fullPath:"acme\/widgets"\)\{issue\(iid:"(\d+)"\)\{description descriptionHtml\}\}\}$/.exec(url.searchParams.get("query") ?? "");
      const found = wanted ? world.issues[Number(wanted[1])] : undefined;
      return send(200, { data: { project: { issue: found ? { description: found.description, descriptionHtml: "" } : null } } });
    }
    const m = /^\/gl\/projects\/42\/issues\/(\d+)(\/notes|\/related_merge_requests)?$/.exec(url.pathname);
    const issue = m ? world.issues[Number(m[1])] : undefined;
    if (!m || !issue) return send(404, { message: "404 Not found" });
    if (m[2]) return send(200, []);
    return send(200, { iid: Number(m[1]), state: issue.state ?? "opened", description: issue.description, labels: issue.labels ?? ["P2"], web_url: `https://gitlab.example/acme/widgets/-/issues/${m[1]}` });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((done) => server.close(() => done()));
});

const dirs: string[] = [];
afterEach(() => {
  calls.length = 0;
  failed.clear();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const ARGS = ["--forge", "gitlab", "--repo", "acme/widgets", "--github-repo", "acme/widgets", "--github-pr", "3"];
const CRITERIA = `## Acceptance\n- the first ${CANARY} holds\n- the second holds\n`;
const met = (n: number): string => `ACCEPTANCE GitLab#5.${n} met: \`src/cli/validate-acceptance-github-pr.test.ts\` covers criterion ${n}`;

function run(args: string[], set: Record<string, string | undefined> = {}): Promise<{ code: number; out: string }> {
  const env = cleanCiEnv({ HARVEY_GITLAB_API_URL: `${base}/gl`, GITHUB_API_URL: `${base}/gh`, GITLAB_TOKEN: "gl-test-token", GH_TOKEN: "gh-test-token", ...set });
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), CLI, ...args], { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c: string) => (out += c));
    child.stderr.on("data", (c: string) => (out += c));
    child.once("error", fail);
    child.once("close", (code) => done({ code: code ?? 1, out }));
  });
}

describe("validate-acceptance --forge gitlab --github-pr (GitLab #2724)", () => {
  it("passes a pull request whose GitLab#N lines map every criterion, and fails it with one dropped", async () => {
    world = { body: `refs GitLab#5\n\n${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } } };
    const pass = await run(ARGS);
    expect(pass.code, pass.out).toBe(0);
    expect(pass.out).toContain("pull request acme/widgets#3: its body is read from GitHub, its issues from GitLab");
    expect(pass.out).toContain("1 closing reference(s) — #5");
    expect(calls).toContain("/gh/repos/acme/widgets/pulls/3 Bearer gh-test-token");
    expect(calls).toContain("/gl/projects/42/issues/5 Bearer gl-test-token");
    world = { ...world, body: `refs GitLab#5\n\n${met(1)}\n` };
    const dropped = await run(ARGS);
    expect(dropped.code, dropped.out).toBe(1);
    expect(dropped.out).toContain("5.2 [—] the second holds");
  });

  it("exits 1 on a planted unaccounted criterion (--seed-drop-disposition) over a body that passes", async () => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } } };
    const r = await run([...ARGS, "--seed-drop-disposition"]);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("SEEDED VIOLATION: dropped the disposition line");
    expect(r.out).toContain("an issue would close with a criterion this PR did not account for");
  });

  it("fails a bare #N in a grammar line and a closing keyword, naming the host rule", async () => {
    world = { body: `ACCEPTANCE #5.1 met: \`src/x.ts\` holds\n${met(2)}\nCloses #5\n`, issues: { 5: { description: CRITERIA } } };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("the PR body, line 1: #5 is not written GitLab#N");
    expect(r.out).toContain("closing reference #5 is refused");
  });

  it("in GitHub Actions prints no GitLab issue text, and refuses --json there", async () => {
    world = { body: `${met(1)}\n`, issues: { 5: { description: CRITERIA } } };
    const local = await run(ARGS);
    expect(local.out).toContain(CANARY);
    const hosted = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(hosted.code, hosted.out).toBe(1);
    expect(hosted.out).not.toContain(CANARY);
    expect(hosted.out).toContain("5.2 [UNMAPPED]");
    calls.length = 0;
    const json = await run([...ARGS, "--json"], { GITHUB_ACTIONS: "true" });
    expect(json.code, json.out).toBe(2);
    expect(calls).toEqual([]);
  });

  it("binds the verdict to the pull_request event's head, and exits 1 when the head moved", async () => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } } };
    const dir = mkdtempSync(join(tmpdir(), "harvey-gh-event-"));
    dirs.push(dir);
    const event = join(dir, "event.json");
    const at = (sha: string, from = "acme/widgets", base = "main") => writeFileSync(event, JSON.stringify({ action: "edited", number: 3, repository: { full_name: "acme/widgets", default_branch: "main" }, pull_request: { head: { sha, repo: { full_name: from } }, base: { ref: base } } }));
    // pull_request_target is the event the token-holding job runs on (.github/workflows/acceptance.yml).
    for (const name of ["pull_request", "pull_request_target"]) {
      at(HEAD);
      const same = await run(ARGS, { GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: event });
      expect(same.code, same.out).toBe(0);
      at("d".repeat(40));
      const moved = await run(ARGS, { GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: event });
      expect(moved.code, moved.out).toBe(1);
      expect(moved.out).toContain("source head differs from this event's source head");
      at(HEAD, "stranger/widgets");
      calls.length = 0;
      const fork = await run(ARGS, { GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: event });
      expect(fork.code, fork.out).toBe(2);
      expect(fork.out).toContain('comes from "stranger/widgets", not acme/widgets');
      expect(calls, "a fork is refused before any read").toEqual([]);
      at(HEAD, "acme/widgets", "feature/x");
      const stacked = await run(ARGS, { GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: event });
      expect(stacked.code, stacked.out).toBe(2);
      expect(stacked.out).toContain('targets "feature/x", not the default branch "main"');
      expect(calls, "a pull request into another branch is refused before any read (522-S2-1)").toEqual([]);
    }
  });

  it("checks met evidence against the pull request's head read from GitHub, not against this checkout", async () => {
    const at = (evidence: string) => ({ body: `ACCEPTANCE GitLab#5.1 met: ${evidence}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } } });
    world = at("`src/only-at-head.ts` holds it, and \"a title only the head carries\" passes");
    const head = await run(ARGS);
    expect(head.code, head.out).toBe(0);
    expect(calls).toContain(`/gh/repos/acme/widgets/git/trees/${HEAD} Bearer gh-test-token`);
    // A title this checkout's copy of an unchanged file holds and the head's copy does not (GitLab #3963).
    world = at('"passes rated GitLab#N follow-ups, and fails an unrated one and a bare one" passes');
    const stale = await run(ARGS);
    expect(stale.code, stale.out).toBe(1);
    world = at('"the head copy of an unchanged file" passes');
    const current = await run(ARGS);
    expect(current.code, current.out).toBe(0);
    world = at("`src/cli/validate-acceptance.ts` holds it");
    const local = await run(ARGS);
    expect(local.code, local.out).toBe(1);
    expect(local.out).toContain("cites `src/cli/validate-acceptance.ts`, which does not exist at the pull request's head");
    world = { ...at("`src/only-at-head.ts` holds it"), truncated: true };
    const partial = await run(ARGS);
    expect(partial.code, partial.out).toBe(2);
    expect(partial.out).toContain("truncated");
  });

  // 493-R1-1: a test file is requested only for a title that nothing already known holds.
  it.each([
    ["no title is cited", "`src/only-at-head.ts` holds it", 0],
    ["the title is in a file the head did not change", '"returns undefined for every way a committed link fails to resolve, and a Stats for one that does" passes', 0],
    ["the title is in a file the pull request changes", '"a title only the head carries" passes', 1],
  ])("requests no more than it needs when %s", async (_name, evidence, archives) => {
    world = { body: `ACCEPTANCE GitLab#5.1 met: ${evidence}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, tree: [...HEAD_TREE, "src/fs-walk.test.ts"] };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(0);
    // The redirect leaves GitHub's API origin, and the token does not follow it.
    expect(calls.filter((c) => c.includes("/tarball/") || c.startsWith("/codeload"))).toEqual([`/gh/repos/acme/widgets/tarball/${HEAD} Bearer gh-test-token`, "/codeload -"].slice(0, archives * 2));
  });

  it("exits 2 without requesting a test file the head tree states is over 1 MB (493-S1-1)", async () => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, headSize: 1024 * 1024 + 1 };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("src/head.test.ts at");
    expect(calls.filter((c) => c.includes("/tarball/"))).toEqual([]);
  });

  it("exits 2, could not run, when GitHub does not answer the pull request", async () => {
    world = { body: "", issues: { 5: { description: CRITERIA } }, githubStatus: 500 };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("answered HTTP 500");
    expect(calls.filter((c) => c.startsWith("/gh/repos/acme/widgets/pulls/3 "))).toHaveLength(1);
  });

  // GitLab #3884: every GitHub read of this command retries, so each one fails once here and the verdict still comes.
  it.each([502, 503, 504, "drop", "reset"] as const)("passes when the first request of every GitHub read fails once (%s)", async (githubOnce) => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, githubOnce };
    const r = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(r.code, r.out).toBe(0);
    // The merged list, the pull request (read before and after scoring), its tree and package.json, and the replay cases
    // file on the default branch and at the head (GitLab#4064): no line here needs a test file.
    expect(failed.size).toBe(6);
    expect(r.out.match(/GitHub answered .*; retrying in 1 s/g)).toHaveLength(6);
  });

  it.each([
    ["an unretried status", { status: 403, retryAfter: `${CANARY}-header` }, "answered HTTP 403"],
    ["a 502 asking for a longer wait than the gate gives", { status: 502, retryAfter: "121" }, "GitHub answered HTTP 502 with Retry-After 121 s"],
  ])("exits 2 on %s from GitHub and prints neither its body nor its header text", async (_name, githubRefuse, message) => {
    world = { body: "", issues: { 5: { description: CRITERIA } }, githubRefuse };
    const r = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain(message);
    expect(r.out).toContain("/pulls/3 on GitHub");
    expect(r.out).not.toContain(CANARY);
    expect(r.out).not.toMatch(/\n\s+at /);
  });

  it.each([
    ["--forge github", ["--forge", "github", "--github-repo", "acme/widgets", "--github-pr", "3"], "pass --forge gitlab"],
    ["no --repo", ["--forge", "gitlab", "--github-repo", "acme/widgets", "--github-pr", "3"], "needs --repo"],
    ["no --github-repo", ["--forge", "gitlab", "--repo", "acme/widgets", "--github-pr", "3"], "needs --github-repo"],
    ["--mr beside it", [...ARGS, "--mr", "7"], "takes no --mr"],
  ])("exits 2 before any read on %s", async (_name, args, message) => {
    const r = await run(args);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain(message);
    expect(calls).toEqual([]);
  });

  it("exits 2, could not run, when a GitLab read fails during scoring, with or without the seeded drop (522-R1-1)", async () => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, limit: { path: "/gl/projects/42/issues/5", times: 99, retryAfter: "121" } };
    for (const extra of [[], ["--seed-drop-disposition"]]) {
      const r = await run([...ARGS, ...extra]);
      expect(r.code, r.out).toBe(2);
      expect(r.out).toContain("`glab api projects/42/issues/5` and everything after it was not fetched");
      expect(r.out).toContain("no acceptance verdict is available");
      expect(r.out, "no stack trace").not.toMatch(/\n\s+at /);
    }
  });

  it.each([
    ["the project, before scoring", "/gl/projects/acme%2Fwidgets"],
    ["an issue, during scoring", "/gl/projects/42/issues/5"],
  ])("waits out an HTTP 429 on %s and then gives the verdict (GitLab #3441)", async (_name, path) => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, limit: { path, times: 1, retryAfter: "1" } };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("GitLab answered 429 (rate limit); retrying in 1 s");
    expect(calls.filter((c) => c.startsWith(`${path} `))).toHaveLength(2);
  });

  // GitLab #3745: every GitLab read of this command retries, so each one fails once here and the verdict still comes.
  it.each([502, 503, 504, "drop"] as const)("passes when the first request of every GitLab read fails once (%s)", async (once) => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, once };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(0);
    const reads = new Map<string, number>();
    for (const c of calls.filter((x) => !x.startsWith("/gh/"))) reads.set(c.split(" ")[0]!, (reads.get(c.split(" ")[0]!) ?? 0) + 1);
    // The project, the issue, its notes, its rendered page and its merge requests.
    expect([...reads.values()]).toEqual([2, 2, 2, 2, 2]);
    expect(r.out.match(/retrying in 1 s/g)).toHaveLength(5);
  });

  // GitLab #3733: the log of the hosted job is public.
  it.each([401, 403, 404, 500])("prints the status and path of a failed GitLab read (HTTP %s) and none of GitLab's message", async (status) => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, refuse: { status, message: CANARY } };
    const r = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain(`\`glab api projects/42/issues/5\` failed (exit 1): glab: HTTP ${status}`);
    expect(r.out).not.toContain(CANARY);
  });

  // GitLab #3899: the header is GitLab's text too.
  it.each([401, 403, 404, 500])("prints a failed read's retry-after only when it is all digits (HTTP %s)", async (status) => {
    const read = async (retryAfter: string) => {
      world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, refuse: { status, message: "no", retryAfter } };
      const r = await run(ARGS, { GITHUB_ACTIONS: "true" });
      expect(r.code, r.out).toBe(2);
      return r.out;
    };
    for (const value of [`${CANARY}-header`, `7 ${CANARY}-header`]) {
      const out = await read(value);
      expect(out).not.toContain(CANARY);
      expect(out).not.toContain("retry-after");
    }
    expect(await read("7")).toContain(`glab: HTTP ${status}\nretry-after: 7`);
  });

  it("exits 2 as unread, not as an acceptance failure or a pass, when GitLab asks for a longer wait than the gate gives (GitLab #3441)", async () => {
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, limit: { path: "/gl/projects/42/issues/5", times: 99, retryAfter: "121" } };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("the gate could not read GitLab, so there is no acceptance verdict (this is not an acceptance failure)");
    expect(r.out).toContain("Retry-After 121 s");
    expect(r.out).not.toMatch(/every acceptance criterion|acceptance conservation FAILED|\n\s+at /);
  });

  it("ends on the reason, not a stack trace, when every grammar line is refused and nothing was scored (522-R1-3)", async () => {
    world = { body: "ACCEPTANCE #5.1 met: `src/x.ts` holds\nACCEPTANCE #5.2 met: `src/x.ts` holds\n", issues: { 5: { description: CRITERIA } } };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(1);
    expect(r.out).not.toMatch(/gate-liveness|\n\s+at /);
    expect(r.out.trim().split("\n").at(-1)).toContain("nothing was scored");
  });

  it("exits 2 before any read when no GitLab credential is set, naming the Actions secret and its environment (522-S2-1)", async () => {
    const r = await run(ARGS, { GITLAB_TOKEN: undefined });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("the environment secret HARVEY_GITLAB_READ_TOKEN of the GitHub Environment `acceptance-gate`, whose deployment branches are main only; not a repository secret");
    expect(r.out).not.toContain("the repository secret");
    expect(calls).toEqual([]);
  });
});

// priority-census --github-pr: the body from the stub GitHub, the follow-ups from a stub glab on PATH.
const FAKE_GLAB_CENSUS = `#!${process.execPath}
const path = process.argv[3];
const issues = { "projects/:id/issues/10": ["P2"], "projects/:id/issues/11": ["sonnet"] };
if (process.argv[2] === "api" && path in issues) { process.stdout.write(JSON.stringify({ iid: Number(path.split("/").pop()), state: "opened", labels: issues[path] })); process.exit(0); }
process.stdout.write('{"message":"404 Not found"}'); console.error("glab: 404 Not found (HTTP 404)"); process.exit(1);
`;

describe("priority-census --github-pr (GitLab #2724)", () => {
  const CENSUS = join(REPO_ROOT, "src", "cli", "priority-census.ts");
  async function census(body: string): Promise<{ code: number; out: string }> {
    world = { body, issues: {} };
    const dir = mkdtempSync(join(tmpdir(), "harvey-glab-census-"));
    dirs.push(dir);
    writeFileSync(join(dir, "glab"), FAKE_GLAB_CENSUS);
    chmodSync(join(dir, "glab"), 0o755);
    const env = cleanCiEnv({ GITHUB_API_URL: `${base}/gh`, GH_TOKEN: "gh-test-token", PATH: `${dir}:${process.env.PATH ?? ""}` });
    return new Promise((done, fail) => {
      const child = spawn(process.execPath, ["--import", join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), CENSUS, "--github-repo", "acme/widgets", "--github-pr", "3"], { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (c: string) => (out += c));
      child.stderr.on("data", (c: string) => (out += c));
      child.once("error", fail);
      child.once("close", (code) => done({ code: code ?? 1, out }));
    });
  }

  it("passes rated GitLab#N follow-ups, and fails an unrated one and a bare one", async () => {
    const rated = await census("follow-up: GitLab#10\n");
    expect(rated.code, rated.out).toBe(0);
    expect(rated.out).toContain("pull request acme/widgets#3: 1 follow-ups, all rated");
    const unrated = await census("follow-up: GitLab#10\nfollow-up: GitLab#11\n");
    expect(unrated.code, unrated.out).toBe(1);
    expect(unrated.out).toContain("follow-up #11: priority");
    const bare = await census("follow-up: #10\n");
    expect(bare.code, bare.out).toBe(1);
    expect(bare.out).toContain("#10 is not written GitLab#N");
  });
});

// The pre-flight for a pull request body not yet on GitHub: --body-file with --github-body reads GitLab through
// glab, as --body-file does, and holds the file to the same host rule. A stub glab serves the one issue.
const FAKE_GLAB = `#!${process.execPath}
const [verb, path] = process.argv.slice(2);
if (verb !== "api") process.exit(1);
const route = path.split("?")[0];
if (route === "projects/acme%2Fwidgets") { process.stdout.write(JSON.stringify({ id: 42, path_with_namespace: "acme/widgets" })); process.exit(0); }
if (route === "projects/42/issues/5") { process.stdout.write(JSON.stringify({ iid: 5, state: "opened", description: ${JSON.stringify(CRITERIA)}, labels: ["P2"], web_url: "https://gitlab.example/5" })); process.exit(0); }
if (route.startsWith("projects/42/issues/5/")) { process.stdout.write("[]"); process.exit(0); }
if (route === "../graphql") { process.stdout.write(JSON.stringify({ data: { project: { issue: { description: ${JSON.stringify(CRITERIA)}, descriptionHtml: "" } } } })); process.exit(0); }
process.stdout.write('{"message":"404 Not found"}'); console.error("glab: 404 Not found (HTTP 404)"); process.exit(1);
`;

describe("validate-acceptance --body-file --github-body (GitLab #2724)", () => {
  it("passes a GitLab#N body, fails the same body with a bare #N, and refuses --github-body without --body-file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-glab-"));
    dirs.push(dir);
    writeFileSync(join(dir, "glab"), FAKE_GLAB);
    chmodSync(join(dir, "glab"), 0o755);
    const file = join(dir, "body.md");
    const path = { PATH: `${dir}:${process.env.PATH ?? ""}` };
    writeFileSync(file, `${met(1)}\n${met(2)}\n`);
    const pass = await run(["--forge", "gitlab", "--repo", "acme/widgets", "--body-file", file, "--github-body"], path);
    expect(pass.code, pass.out).toBe(0);
    writeFileSync(file, `${met(1)}\nACCEPTANCE #5.2 met: \`src/x.ts\` holds\n`);
    const bare = await run(["--forge", "gitlab", "--repo", "acme/widgets", "--body-file", file, "--github-body"], path);
    expect(bare.code, bare.out).toBe(1);
    expect(bare.out).toContain("line 2: #5 is not written GitLab#N");
    const alone = await run(["--forge", "gitlab", "--repo", "acme/widgets", "--github-body", "--mr", "7"], path);
    expect(alone.code, alone.out).toBe(2);
  });

  it("ends on the reason, not a stack trace, when a GitLab body's only grammar lines are malformed (522-R1-3)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-glab-"));
    dirs.push(dir);
    writeFileSync(join(dir, "glab"), FAKE_GLAB);
    chmodSync(join(dir, "glab"), 0o755);
    const file = join(dir, "body.md");
    writeFileSync(file, "ACCEPTANCE #5.1 mett: `src/x.ts` holds\n");
    const r = await run(["--forge", "gitlab", "--repo", "acme/widgets", "--body-file", file], { PATH: `${dir}:${process.env.PATH ?? ""}` });
    expect(r.code, r.out).toBe(1);
    expect(r.out).not.toMatch(/gate-liveness|\n\s+at /);
    expect(r.out.trim().split("\n").at(-1)).toContain("nothing was scored");
  });
});

// 522-R1-2: the close path reads the merged GitHub pull requests as the pull request gate does, so an issue whose
// dispositions are in a merged pull request scores the same on both paths.
describe("--closed-issue --github-repo reads the venues the pull request gate reads (522-R1-2)", () => {
  it("scores one issue alike on both paths, passing with both lines and failing with one dropped", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-glab-"));
    dirs.push(dir);
    writeFileSync(join(dir, "glab"), FAKE_GLAB);
    chmodSync(join(dir, "glab"), 0o755);
    const path = { PATH: `${dir}:${process.env.PATH ?? ""}` };
    const close = ["--forge", "gitlab", "--repo", "acme/widgets", "--closed-issue", "5", "--github-repo", "acme/widgets"];
    for (const [body, code] of [[`${met(1)}\n${met(2)}\n`, 0], [`${met(1)}\n`, 1]] as const) {
      world = { body, issues: { 5: { description: CRITERIA } }, merged: true };
      const pr = await run(ARGS);
      const closed = await run(close, path);
      expect(pr.code, pr.out).toBe(code);
      expect(closed.code, closed.out).toBe(code);
      expect(closed.out).toContain("1 merged pull request(s) of acme/widgets read from GitHub");
    }
    world = { body: `${met(1)}\n${met(2)}\n`, issues: { 5: { description: CRITERIA } }, merged: true };
    const without = await run(close.slice(0, -2), path);
    expect(without.code, "without the GitHub venues the merged pull request's lines are unseen").toBe(1);
  });

  it.each([
    ["--github-repo alone", ["--forge", "gitlab", "--repo", "acme/widgets", "--github-repo", "acme/widgets", "--mr", "7"]],
    ["--github-repo on --forge github", ["--forge", "github", "--closed-issue", "5", "--github-repo", "acme/widgets"]],
  ])("refuses %s before any read", async (_name, args) => {
    const r = await run(args);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("--github-repo needs");
    expect(calls).toEqual([]);
  });
});

describe("validate-acceptance --github-pr and replay-case text (GitLab#4064)", () => {
  const caseFile = (intent: string): string => JSON.stringify({ cases: [{ id: "planted", kind: "negative", issue: 990100, intent }], escapeExclusions: [] });
  const main = caseFile("Tidies a helper.");
  const planted = caseFile("Leaves GitLab #990001 for later.");
  const issues = { 5: { description: CRITERIA }, 990001: { description: "planted", labels: ["security"] } };
  const body = `${met(1)}\n${met(2)}\n`;

  it("fails a pull request whose head adds a reference to a withheld issue, naming no issue in a public log", async () => {
    world = { body, issues, cases: { main, head: planted } };
    const local = await run(ARGS);
    expect(local.code, local.out).toBe(1);
    expect(local.out).toContain("replay-case text (GitLab#4064): 1 refused");
    expect(local.out).toContain("its text names #990001");
    const hosted = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(hosted.code, hosted.out).toBe(1);
    expect(hosted.out).toContain("replay-case text (GitLab#4064): 1 refused");
    expect(hosted.out).not.toContain("990001");
  });

  it("reads no issue for a head that holds the default branch's cases file", async () => {
    world = { body, issues, cases: { main: planted, head: planted } };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(0);
    expect(calls.filter((c) => c.startsWith("/gl/projects/42/issues ") || c.includes("/git/blobs/"))).toEqual([]);
  });

  it("passes a head that holds an entry main has since edited, reading no issue", async () => {
    const fork = planted;
    for (const head of [planted, JSON.stringify({ cases: [...(JSON.parse(planted) as { cases: unknown[] }).cases, { id: "added", kind: "negative", issue: 990101, intent: "Renames a helper." }], escapeExclusions: [] })]) {
      calls.length = 0;
      world = { body, issues, cases: { main, head, fork } };
      const r = await run(ARGS);
      expect(r.code, r.out).toBe(0);
      expect(calls.filter((c) => c.startsWith("/gl/projects/42/issues "))).toEqual([]);
    }
  });

  it("fails on an issue GitLab does not return, and cannot pass a head file that is not a case set", async () => {
    world = { body, issues: { 5: issues[5] }, cases: { main, head: planted } };
    const unread = await run(ARGS);
    expect(unread.code, unread.out).toBe(1);
    expect(unread.out).toContain("1 issue(s) not read");
    world = { body, issues, cases: { main, head: "{" } };
    const broken = await run(ARGS, { GITHUB_ACTIONS: "true" });
    expect(broken.code, broken.out).toBe(2);
    expect(broken.out).toContain("could not be checked (GitLab#4064)");
  });
});
