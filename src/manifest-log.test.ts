import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { manifestFreshness } from "./manifest-freshness.js";
import { manifestLogLines } from "./manifest-log.js";
import { importClosure } from "./review-scope.js";

// GitLab #3877, both CLIs as they run: the publisher prints the staged manifest, and reader-report, against a
// local stand-in for GitHub's API, rebuilds it where the artifact download is refused and refuses an old one.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const scratch = mkdtempSync(join(tmpdir(), "manifest-log-"));
const copy = join(scratch, "copy");
const git = (...args: string[]): string =>
  execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd: copy, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const put = (path: string, text: string | Buffer): void => {
  mkdirSync(dirname(join(copy, path)), { recursive: true });
  writeFileSync(join(copy, path), text);
};
const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

/** Run one of the copied CLIs without blocking the server this process holds. */
function cli(script: string, args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(copy, script), ...args], { cwd: copy, env: { ...cleanCiEnv(), ...env }, timeout: 25_000 });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    child.on("error", fail);
    child.on("close", (status) => done({ status, stdout, stderr }));
  });
}

const state = { zip: 403, log: "", latest: [] as Array<{ head_sha: string; conclusion: string; published?: boolean }>, order: new Map<string, number>() };
let api = "";
let staged = Buffer.alloc(0);
let traced = "";
let head = "";
let headWithMainsTest = "";
let mainsTest = "";

const server = createServer((request, response) => {
  const url = new URL(request.url!, "http://x");
  const path = url.pathname.replace("/repos/o/r", "");
  const json = (body: unknown): void => void response.end(JSON.stringify(body));
  const artifact = { id: 7, name: "test-deps-manifest.json.gz", expired: false, digest: `sha256:${sha256(staged)}`, archive_download_url: `${api}/repos/o/r/actions/artifacts/7/zip`, workflow_run: { id: 9, repository_id: 1, head_repository_id: 1, head_branch: "main", head_sha: traced } };
  if (path === "") return json({ id: 1, default_branch: "main" });
  if (path === "/actions/artifacts") return json({ artifacts: [artifact] });
  if (path === "/actions/artifacts/7") return json(artifact);
  if (path === "/actions/artifacts/7/zip") {
    response.statusCode = state.zip;
    return void response.end(state.zip === 200 ? staged : "blocked");
  }
  if (path === "/actions/runs/9") return json({ id: 9, path: ".github/workflows/ci.yml", event: "push", head_branch: "main", head_sha: traced, repository: { id: 1 }, head_repository: { id: 1 } });
  if (path === "/actions/runs/9/jobs") return json({ jobs: [{ id: 3, name: "policy" }, { id: 4, name: "verify" }] });
  if (path === "/actions/jobs/4/logs") return void response.end(state.log);
  if (path === "/actions/workflows/ci.yml/runs") return json({ workflow_runs: state.latest.map((run, i) => ({ id: 100 - i, ...run })) });
  const uploads = /^\/actions\/runs\/(\d+)\/artifacts$/.exec(path);
  if (uploads) {
    const run = state.latest[100 - Number(uploads[1])]!;
    return json({ artifacts: (run.published ?? run.conclusion === "success") ? [artifact] : [] });
  }
  const compare = /^\/compare\/(\w+)\.\.\.(\w+)$/.exec(path);
  if (compare) {
    // main is at the newest run's commit, or at the traced one when no run is listed.
    const at = (ref: string): number => state.order.get(ref === "main" ? (state.latest.find((r) => r.conclusion !== "cancelled")?.head_sha ?? traced) : ref)!;
    const distance = at(compare[2]!) - at(compare[1]!);
    return json({ status: distance === 0 ? "identical" : distance > 0 ? "ahead" : "behind", ahead_by: Math.max(distance, 0), behind_by: Math.max(-distance, 0), base_commit: { commit: { committer: { date: "2026-12-14T01:19:00Z" } } } });
  }
  response.statusCode = 404;
  response.end();
});

beforeAll(async () => {
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  api = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const read = (path: string): string | undefined => { try { return readFileSync(join(REPO_ROOT, path), "utf8"); } catch { return undefined; } };
  const code = ["src/cli/reader-report.ts", "src/cli/manifest-log.ts"].flatMap((entry) => [entry, ...importClosure(entry, read)]);
  for (const file of new Set([...code, "tsconfig.json", "package.json"])) {
    mkdirSync(dirname(join(copy, file)), { recursive: true });
    copyFileSync(join(REPO_ROOT, file), join(copy, file));
  }
  symlinkSync(join(REPO_ROOT, "node_modules"), join(copy, "node_modules"));
  git("init", "-q");
  put(".gitignore", "node_modules\n.harvey-verify\n");
  put("src/x.ts", "export const x = 1;\n");
  put("src/x.test.ts", "import \"./x.js\";\n");
  git("add", "-A");
  git("commit", "-q", "-m", "traced");
  traced = git("rev-parse", "HEAD");
  put("src/x.ts", "export const x = 2;\n");
  git("commit", "-q", "-am", "change x");
  head = git("rev-parse", "HEAD");
  put("src/later.test.ts", "import \"./x.js\";\n");
  git("add", "-A");
  git("commit", "-q", "-m", "main adds a test");
  mainsTest = git("rev-parse", "HEAD");
  put("src/x.ts", "export const x = 3;\n");
  git("commit", "-q", "-am", "change x again");
  headWithMainsTest = git("rev-parse", "HEAD");
  state.order = new Map([[traced, 0], [head, 1], [mainsTest, 2], [headWithMainsTest, 3]]);
  const row = { imports: ["src/x.ts"], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], digest: "d" };
  // Padded so the publisher prints several lines, as main's 880 KB manifest does.
  const manifest = JSON.stringify({ version: 3, generator: Array.from({ length: 400 }, (_, i) => sha256(Buffer.from(String(i)))).join(""), commit: traced, paths: { "src/x.ts": "h" }, listings: {}, contents: {}, tests: { "src/x.test.ts": row } });
  staged = gzipSync(manifest);
});

afterAll(() => {
  server.close();
  rmSync(scratch, { recursive: true, force: true });
});

/** The job log as GitHub serves it: every printed line behind a timestamp. */
const asLog = (stdout: string): string => stdout.split("\n").map((line) => `2026-12-28T21:33:11.0000000Z ${line}`).join("\n");

async function published(): Promise<string> {
  put(".harvey-verify/test-deps-manifest.json.gz", staged);
  const out = await cli("src/cli/manifest-log.ts", [], { GITHUB_ACTIONS: "true" });
  expect(out.status, out.stderr).toBe(0);
  return asLog(out.stdout);
}

function template(commitHead = head, env: NodeJS.ProcessEnv = {}) {
  return cli("src/cli/reader-report.ts", ["template", "--base", traced, "--head", commitHead, "--main", commitHead], { GITHUB_API_URL: api, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "t", ...env });
}

describe("main's manifest through the job log (GitLab #3877)", () => {
  it("prints nothing outside a GitHub run, and a step after the test step runs it", async () => {
    put(".harvey-verify/test-deps-manifest.json.gz", staged);
    const local = await cli("src/cli/manifest-log.ts", [], {});
    expect(local.stdout).toContain("nothing to print");
    expect(local.stdout).not.toContain("test-deps-manifest-log ");
    expect((JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts["verify:steps"]).toContain("-- pnpm test:select -- pnpm manifest:log ");
  });

  it("rebuilds the publisher's lines when the artifact download is refused, and says so", async () => {
    state.latest = [{ head_sha: traced, conclusion: "success" }];
    state.zip = 403;
    state.log = await published();
    expect(state.log.split("\n").filter((line) => line.includes("test-deps-manifest-log ")).length).toBeGreaterThan(2);
    const run = await template();
    expect(run.status, run.stderr).toBe(0);
    expect(run.stderr).toContain("using the copy its run printed in the job log");
    expect(run.stdout).toContain("src/x.test.ts");
    state.zip = 200;
    const direct = await template();
    expect(direct.status, direct.stderr).toBe(0);
    expect(direct.stderr).not.toContain("manifest-log:");
    expect(direct.stdout).toBe(run.stdout);
  });

  it("uses no log copy that is missing, short a line, or not the recorded bytes", async () => {
    state.latest = [{ head_sha: traced, conclusion: "success" }];
    state.zip = 403;
    const whole = await published();
    const cases = {
      missing: ["nothing here", "prints no copy"],
      short: [whole.split("\n").filter((line) => !line.includes(" 2/")).join("\n"), "lines of the file"],
      altered: [whole.replace(/( 1\/\d+ )..../, "$1AAAA"), "do not rebuild"],
    } as const;
    for (const [name, [log, why]] of Object.entries(cases)) {
      state.log = log;
      const run = await template();
      expect({ name, status: run.status }).toEqual({ name, status: 2 });
      expect(run.stderr).toContain(why);
      expect(run.stderr).toContain("returned HTTP 403");
      expect(run.stdout).toBe("");
    }
  });

  it("refuses a manifest older than one main has published since, skipping superseded runs", async () => {
    state.zip = 200;
    state.latest = [{ head_sha: head, conclusion: "success" }];
    const stale = await template();
    expect(stale.status).toBe(2);
    expect(stale.stdout).toBe("");
    expect(stale.stderr).toContain(`traced at ${traced}, committed 2026-12-14T01:19:00Z, 1 commit(s) behind main`);
    // A newer publication refuses however the run concluded and whatever failed after it.
    for (const latest of [
      [{ head_sha: head, conclusion: "failure", published: true }, { head_sha: traced, conclusion: "success" }],
      [{ head_sha: mainsTest, conclusion: "failure" }, { head_sha: head, conclusion: "success" }, { head_sha: traced, conclusion: "success" }],
      [{ head_sha: head, conclusion: "success", published: false }, { head_sha: traced, conclusion: "success" }],
    ]) {
      state.latest = latest;
      expect((await template()).status, JSON.stringify(latest)).toBe(2);
    }
    state.latest = [{ head_sha: head, conclusion: "cancelled" }, { head_sha: traced, conclusion: "success" }];
    const superseded = await template();
    expect(superseded.status, superseded.stderr).toBe(0);
    expect(superseded.stderr).not.toContain("MAIN IS RED");
  });

  // 441-R1-1, the shape of main run 49542000209: the failed merge published nothing and the repair branches from it.
  it("answers while main is red, naming the failed run and the distance behind", async () => {
    state.zip = 200;
    state.latest = [{ head_sha: head, conclusion: "failure" }, { head_sha: traced, conclusion: "success" }];
    const red = await template();
    expect(red.status, red.stderr).toBe(0);
    expect(red.stderr).toContain(`MAIN IS RED: push run(s) 100 (failure at ${head.slice(0, 12)}) of main failed without publishing; the manifest is 1 commit(s) behind main; 0 untraced`);
    expect(red.stdout).toContain("src/x.test.ts");
  });

  it("lists the test file a failed merge added as UNTRACED and fails a report that does not name it", async () => {
    state.zip = 200;
    state.latest = [{ head_sha: mainsTest, conclusion: "failure" }, { head_sha: traced, conclusion: "success" }];
    const env = { GITHUB_API_URL: api, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "t" };
    const refs = ["--base", mainsTest, "--head", headWithMainsTest, "--main", headWithMainsTest];
    const printed = await cli("src/cli/reader-report.ts", ["template", ...refs], env);
    expect(printed.status, printed.stderr).toBe(0);
    expect(printed.stdout).toContain("src/later.test.ts");
    const check = async (readers: unknown[]) => {
      writeFileSync(join(scratch, "report.json"), JSON.stringify([{ file: "src/x.ts", readers }]));
      return cli("src/cli/reader-report.ts", ["check", ...refs, "--report", join(scratch, "report.json")], env);
    };
    const traceable = { test: "src/x.test.ts", status: "run", count: 1 };
    const silent = await check([traceable]);
    expect(silent.status).toBe(1);
    expect(silent.stderr).toContain("src/later.test.ts: untraced test file not in the report");
    expect((await check([traceable, { test: "src/later.test.ts", status: "NOT RUN" }])).status).toBe(1);
    const named = await check([traceable, { test: "src/later.test.ts", status: "NOT RUN", reason: "hosted" }]);
    expect(named.status, named.stderr).toBe(0);
    expect(named.stdout).toContain("UNTRACED src/later.test.ts: NOT RUN hosted");
    const summary = named.stdout.trim().split("\n").at(-1);
    expect(summary).toContain("1 reader(s) run, 0 NOT RUN");
    expect(summary).toContain("MAIN IS RED: push run(s) 100");
    expect(summary).toContain("1 untraced test file(s) to account for: src/later.test.ts");
  });

  it("still refuses an untraced test file that no failed run holds", async () => {
    state.zip = 200;
    state.latest = [{ head_sha: head, conclusion: "failure" }, { head_sha: traced, conclusion: "success" }];
    const run = await cli("src/cli/reader-report.ts", ["template", "--base", mainsTest, "--head", headWithMainsTest, "--main", headWithMainsTest], { GITHUB_API_URL: api, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "t" });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("never saw 1 test file(s)");
  });

  it("names the variable and never the value of a malformed credential", async () => {
    for (const name of ["GH_TOKEN", "GITHUB_TOKEN"] as const) {
      const result = await manifestFreshness({ HARVEY_GITHUB_REPOSITORY: "o/r", GITHUB_API_URL: api, [name]: "sec\nret-value" }, "a".repeat(40));
      expect(JSON.stringify(result)).toContain(`${name} holds whitespace or a control character`);
      expect(JSON.stringify(result)).not.toContain("ret-value");
    }
  });

  it("refuses when GitHub cannot say how old the manifest is", async () => {
    state.zip = 200;
    state.latest = [];
    const run = await template();
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("cannot be judged");
  });

  it("refuses a head holding a test file from outside the change that the manifest never traced", async () => {
    state.zip = 200;
    state.latest = [{ head_sha: traced, conclusion: "success" }];
    const own = await template(headWithMainsTest);
    expect(own.status, own.stderr).toBe(0);
    const merged = await cli("src/cli/reader-report.ts", ["template", "--base", git("rev-parse", `${headWithMainsTest}~1`), "--head", headWithMainsTest, "--main", headWithMainsTest], { GITHUB_API_URL: api, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "t" });
    expect(merged.status).toBe(2);
    expect(merged.stderr).toContain("never saw 1 test file(s) the head holds from outside this change");
    expect(merged.stderr).toContain("src/later.test.ts");
  });

  it("refuses to print more lines than a reader accepts", () => {
    expect(() => manifestLogLines(Buffer.alloc(13 * 1024 * 1024))).toThrow(/over the 4096/);
  });
});
