// GitLab #2724 — the shipping `--forge gitlab --github-pr` line, driven as a child process against one stub HTTP
// server that answers as GitHub's REST API and GitLab's, so the flag parse, both reads, the host rule, the event
// binding, the public-log form and the exit codes are watched, not only the library (src/acceptance-github-pr.test.ts).
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./ci-context-test-support.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "validate-acceptance.ts");
const HEAD = "c".repeat(40);
const CANARY = "CANARY-private-criterion";

interface World { body: string; head?: string; issues: Record<number, { description: string; labels?: string[]; state?: string }>; githubStatus?: number }
let world: World = { body: "", issues: {} };
const calls: string[] = [];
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
    if (url.pathname === "/gh/repos/acme/widgets/pulls/3") {
      if (world.githubStatus) return send(world.githubStatus, "{}");
      return send(200, { number: 3, body: world.body, head: { sha: world.head ?? HEAD }, merged_at: null });
    }
    if (url.pathname === "/gh/repos/acme/widgets/pulls") return send(200, []);
    if (url.pathname === "/gl/projects/acme%2Fwidgets") return send(200, { id: 42, path_with_namespace: "acme/widgets" });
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
    const at = (sha: string) => writeFileSync(event, JSON.stringify({ action: "edited", number: 3, repository: { full_name: "acme/widgets" }, pull_request: { head: { sha } } }));
    at(HEAD);
    const same = await run(ARGS, { GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: event });
    expect(same.code, same.out).toBe(0);
    at("d".repeat(40));
    const moved = await run(ARGS, { GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: event });
    expect(moved.code, moved.out).toBe(1);
    expect(moved.out).toContain("source head differs from this event's source head");
  });

  it("exits 2, could not run, when GitHub does not answer the pull request", async () => {
    world = { body: "", issues: { 5: { description: CRITERIA } }, githubStatus: 502 };
    const r = await run(ARGS);
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("answered HTTP 502");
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

  it("exits 2 before any read when no GitLab credential is set, naming the Actions secret", async () => {
    const r = await run(ARGS, { GITLAB_TOKEN: undefined });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("HARVEY_GITLAB_READ_TOKEN");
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
});
