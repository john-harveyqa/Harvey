import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { gunzipSync, gzipSync } from "node:zlib";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanCiEnv, isCiContextVariable } from "./ci-context-test-support.js";
import { fetchManifest } from "./test-deps.js";
import { manifestLogLines } from "../manifest-log.js";
import { buildManifest, emptyEdges, manifestJson, parseManifest } from "../test-deps.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/**
 * The CLI through the guarded launcher, with every selection-relevant variable cleared first. The
 * trace and registry-version overrides are cleared too: a traced CI run that publishes under a probe
 * version otherwise leaks that version into the child and the asserted URL (MEASURED 2026-11-01,
 * MR !131 pipeline 3013480365).
 */
function cli(args: string[], env: Record<string, string> = {}, cwd = ROOT): { code: number | null; stdout: string; stderr: string } {
  // GitLab #2676: CI decides whether a manifest already on disk may select tests; a row that means CI sets it itself.
  const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args], { cwd, encoding: "utf8", env: cleanCiEnv(env) });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** A 200 that declares the whole body, sends ten bytes of it, and drops the connection (GitLab #2722, 521-R1-2). */
function sendTruncated(res: ServerResponse, body: Buffer): void {
  res.writeHead(200, { "content-length": String(body.length + 1000) });
  res.write(body.subarray(0, 10), () => res.socket?.destroy());
}

/** The reads that judge a fetched manifest's age (GitLab#3880), answered as GitHub does when main's newest push run is at `commit`. */
function currentMain(path: string, commit: string): unknown {
  if (path === "/repos/o/r") return { id: 100, default_branch: "main" };
  if (path === "/repos/o/r/actions/workflows/ci.yml/runs") return { workflow_runs: [{ id: 20, head_sha: commit, conclusion: "success" }] };
  if (path === `/repos/o/r/compare/${commit}...${commit}`) return { status: "identical", ahead_by: 0, behind_by: 0 };
  return undefined;
}

/**
 * A one-commit git repo with one light test whose manifest row reads data.txt, so the selector's
 * diff is exercised against a tree this test controls. The node_modules symlink (how vitest is
 * reached), the manifest and the provenance record a fetch writes beside it are ignored, so none
 * shows up as an untracked path. The manifest is
 * traced "at" the fixture's own commit, as a published one is at main's.
 */
function fixtureRepo(): { root: string; manifest: string; commit: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-fixture-"));
  created.push(root);
  symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
  writeFileSync(join(root, ".gitignore"), "node_modules\nmanifest.json\nmanifest.json.provenance.json\n");
  writeFileSync(join(root, "data.txt"), "one\n");
  writeFileSync(join(root, "a.test.ts"), 'import { it } from "vitest";\nit("reads data.txt", () => {});\n');
  for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]]) {
    const result = spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
    if (result.status !== 0) throw new Error(`git ${args[0]} failed: ${result.stderr}`);
  }
  const commit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
  const edges = { ...emptyEdges(), imports: ["a.test.ts"], reads: ["data.txt"] };
  const manifest = buildManifest({ "a.test.ts": { ...edges, digest: "" } }, root, new Set([".gitignore", "a.test.ts", "data.txt"]), "fixture", commit);
  const path = join(root, "manifest.json");
  writeFileSync(path, manifestJson(manifest));
  return { root, manifest: path, commit };
}

/** The fixture manifest with its row's read edge removed by hand, digest left as traced. */
function tamperedManifest(): { root: string; path: string } {
  const { root, manifest } = fixtureRepo();
  const parsed = parseManifest(readFileSync(manifest, "utf8"));
  parsed.tests["a.test.ts"]!.reads = [];
  const path = join(root, "tampered.json");
  writeFileSync(path, JSON.stringify(parsed));
  return { root, path };
}

describe("test-deps CLI (GitLab #1603)", () => {
  it("is full before reading any diff on a schedule, on the default branch, and with no base at all", () => {
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "schedule", CI_MERGE_REQUEST_DIFF_BASE_SHA: "abc" })).toMatchObject({ code: 0, stdout: "test selection: FULL: scheduled pipeline\n" });
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_SELECTION_BASE: "HEAD" })).toMatchObject({ code: 0, stdout: "test selection: FULL: pipeline on the default branch main\n" });
    expect(cli(["select"])).toMatchObject({ code: 0, stdout: "test selection: FULL: no selection base (not a merge-request or pull-request run and HARVEY_TEST_SELECTION_BASE unset)\n" });
  });

  it("a missing manifest that cannot be fetched is full, naming both reasons", () => {
    // With every CI_ variable cleared there is no job token and no project id, so nothing is fetched.
    const missing = cli(["select", "--base", "HEAD", "--manifest", join(tmpdir(), "harvey-no-such-manifest.json")]);
    expect(missing).toMatchObject({ code: 0 });
    expect(missing.stdout).toMatch(/^test selection: FULL: .*harvey-no-such-manifest\.json is missing; no project id \(CI_PROJECT_ID or HARVEY_GITLAB_PROJECT_ID\)\n$/);
    // A manifest of an older version is not a usable measurement either: full, with the reason, never a crash.
    const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-cli-"));
    created.push(dir);
    const old = join(dir, "manifest-v2.json");
    writeFileSync(old, JSON.stringify({ version: 2, paths: {}, listings: {}, contents: {}, tests: {} }));
    const stale = cli(["select", "--base", "HEAD", "--manifest", old]);
    expect(stale.code).toBe(0);
    expect(stale.stdout).toMatch(/^test selection: FULL: .*manifest-v2\.json is unreadable: test-deps manifest version 2 is not 3; no project id/);
    expect(cli(["--check", "--manifest", old]).code).toBe(1);
  });

  // GitLab #2676: the same manifest selects locally, and in CI is never read, so nothing fetchable makes the run FULL.
  it("in CI never selects from a manifest already on disk: FULL when none can be fetched and verified", () => {
    const { root, manifest } = fixtureRepo();
    appendFileSync(join(root, "data.txt"), "two\n");
    const args = ["select", "--base", "HEAD", "--root", root, "--manifest", manifest];
    expect(cli(args).stdout).toContain("a.test.ts <- data.txt (read at runtime)");
    for (const env of [{ CI: "true" }, { CI: "true", CI_PIPELINE_SOURCE: "merge_request_event" }] as Record<string, string>[]) {
      const ci = cli(args, env);
      expect(ci.code).toBe(0);
      expect(ci.stdout).toMatch(/^test selection: FULL: in CI only a manifest fetched and verified in this run is used; the copy already at .*manifest\.json is not used; no project id \(CI_PROJECT_ID or HARVEY_GITLAB_PROJECT_ID\)\n$/);
    }
  });

  it("a fetch that reaches an unreachable or unauthorized artifact is full with the HTTP status, and `fetch` exits 1", () => {
    // A project id with a token that no GitLab accepts: the request is made and refused, never trusted.
    const env = { HARVEY_GITLAB_PROJECT_ID: "87481294", GITLAB_TOKEN: "not-a-real-token", CI_API_V4_URL: "https://gitlab.com/api/v4" };
    const path = join(tmpdir(), "harvey-no-such-manifest.json");
    const missing = cli(["select", "--base", "HEAD", "--manifest", path], env);
    expect(missing.code).toBe(0);
    expect(missing.stdout).toMatch(/^test selection: FULL: .* is missing; GET https:\/\/gitlab\.com\/api\/v4\/projects\/87481294\/packages\/generic\/test-deps-manifest\/main\/test-deps-manifest\.json\.gz (returned HTTP \d{3}|failed: )/);
    expect(cli(["fetch", "--manifest", path], env).code).toBe(1);
    expect(existsSync(path)).toBe(false);
  });

  // GitLab #1688: the `main` version is refused in code off the default branch, before any request is made.
  it("refuses to publish the `main` version from a traced merge-request pipeline, before any request", () => {
    const { manifest } = fixtureRepo();
    const env = { HARVEY_GITLAB_PROJECT_ID: "87481294", GITLAB_TOKEN: "not-a-real-token", CI_API_V4_URL: "https://gitlab.com/api/v4", CI: "true", CI_COMMIT_BRANCH: "feature/x", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_DEPS_TRACE: "1" };
    const refused = cli(["publish", "--manifest", manifest], env);
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain("test-deps: nothing published: refusing to publish test-deps-manifest/main from branch feature/x: only a pipeline on the default branch publishes that version");
    expect(refused.stderr).not.toContain("PUT ");
  });

  // GitLab #2647: any job token of the project can overwrite test-deps-manifest/main, so the fetch is
  // trusted only on GitLab's record of who published the bytes. A stand-in GitLab answers the four reads
  // the fetch makes; the CLI runs asynchronously so this process can serve them.
  describe("a fetched manifest is used only when a default-branch pipeline published its bytes (GitLab #2647)", () => {
    type Fake = { served: Buffer; files: unknown[]; refs: unknown[]; filesStatus?: number; truncated?: boolean };
    async function fetchThrough(fake: Fake, root: string, manifest: string, args: string[], extraEnv: Record<string, string> = {}): Promise<{ code: number | null; stdout: string; stderr: string; requests: string[] }> {
      const requests: string[] = [];
      const commit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
      const server = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://fake");
        const age = currentMain(url.pathname, commit);
        if (age !== undefined) { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(age)); return; }
        requests.push(url.pathname);
        if (req.headers["job-token"] !== "job") { res.writeHead(401).end(); return; }
        const json = (body: unknown, status = 200): void => { res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body)); };
        if (url.pathname === "/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz") {
          if (fake.truncated) sendTruncated(res, fake.served);
          else res.writeHead(200).end(fake.served);
        }
        else if (url.pathname === "/api/v4/projects/1/packages") json([{ id: 70, name: "test-deps-manifest-other", version: "main" }, { id: 7, name: "test-deps-manifest", version: "main" }]);
        else if (url.pathname === "/api/v4/projects/1/packages/7/package_files") json(fake.files, fake.filesStatus);
        else if (url.pathname.startsWith("/api/v4/projects/1/repository/commits/") && url.pathname.endsWith("/refs")) json(fake.refs);
        else res.writeHead(404).end();
      });
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      try {
        const { port } = server.address() as AddressInfo;
        const env = cleanCiEnv({ CI_API_V4_URL: `http://127.0.0.1:${port}/api/v4`, CI_PROJECT_ID: "1", CI_JOB_TOKEN: "job", CI_DEFAULT_BRANCH: "main", GITHUB_API_URL: `http://127.0.0.1:${port}`, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "run-token", ...extraEnv });
        const child = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args, "--root", root, "--manifest", manifest], { cwd: root, env });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
        child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
        const code = await new Promise<number | null>((done) => child.on("close", done));
        return { code, stdout, stderr, requests };
      } finally {
        await new Promise((done) => server.close(done));
      }
    }

    function published(): { root: string; manifest: string; commit: string; honest: Buffer; forged: Buffer; files: unknown[]; onMain: unknown[] } {
      const { root, manifest, commit } = fixtureRepo();
      const honest = gzipSync(readFileSync(manifest));
      // The forgery claims the same commit and drops the read edge that selects a.test.ts, re-digested so its receipts check.
      const edges = { ...emptyEdges(), imports: ["a.test.ts"] };
      const forged = gzipSync(manifestJson(buildManifest({ "a.test.ts": { ...edges, digest: "" } }, root, new Set([".gitignore", "a.test.ts", "data.txt"]), "fixture", commit)));
      const sha = (body: Buffer): string => createHash("sha256").update(body).digest("hex");
      const files = [
        { file_name: "test-deps-manifest.json.gz", file_sha256: sha(forged), pipelines: [{ id: 22, ref: "refs/merge-requests/9/head", sha: "b".repeat(40) }] },
        { file_name: "test-deps-manifest.json.gz", file_sha256: sha(honest), pipelines: [{ id: 11, ref: "main", sha: commit }] },
      ];
      rmSync(manifest);
      return { root, manifest, commit, honest, forged, files, onMain: [{ type: "branch", name: "feature/x" }, { type: "branch", name: "main" }] };
    }

    it("refuses bytes a merge-request pipeline published as the newest main version: FULL, loudly, nothing written", async () => {
      const p = published();
      appendFileSync(join(p.root, "data.txt"), "two\n");
      const run = await fetchThrough({ served: p.forged, files: p.files, refs: p.onMain }, p.root, p.manifest, ["select", "--base", "HEAD"]);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toMatch(/^test selection: FULL: .* is missing; UNTRUSTED manifest from GET http:\/\/127\.0\.0\.1:\d+\/api\/v4\/projects\/1\/packages\/generic\/test-deps-manifest\/main\/test-deps-manifest\.json\.gz, not used: the file with SHA-256 [0-9a-f]{64} was published by pipeline 22 on refs\/merge-requests\/9\/head at b{40}, not by a pipeline on main at the manifest's commit/);
      expect(existsSync(p.manifest)).toBe(false);
      const fetched = await fetchThrough({ served: p.forged, files: p.files, refs: p.onMain }, p.root, p.manifest, ["fetch"]);
      expect(fetched.code).toBe(1);
      expect(fetched.stderr).toContain("test-deps: nothing fetched: UNTRUSTED manifest");
      expect(existsSync(p.manifest)).toBe(false);
    });

    it("uses main's bytes beside the forgery, and selects from them", async () => {
      const p = published();
      appendFileSync(join(p.root, "data.txt"), "two\n");
      for (const files of [p.files, [...p.files].reverse()]) {
        rmSync(p.manifest, { force: true });
        const run = await fetchThrough({ served: p.honest, files, refs: p.onMain }, p.root, p.manifest, ["select", "--base", "HEAD"]);
        expect(run.stdout, run.stderr).toContain(`published by pipeline 11 on main at ${p.commit}`);
        expect(run.stdout).toContain("a.test.ts <- data.txt (read at runtime)");
        expect(run.requests).toEqual(["/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz", "/api/v4/projects/1/packages", "/api/v4/projects/1/packages/7/package_files", `/api/v4/projects/1/repository/commits/${p.commit}/refs`]);
      }
    });

    // GitLab #2676: a manifest committed under .harvey-verify/ is on disk in the MR pipeline's checkout. It was used before
    // any download, so the #2647 check never ran on it. In CI the run now fetches and verifies whatever is on disk.
    it("in CI ignores a manifest already on disk and selects from the one it fetched and verified, in either file-list order", async () => {
      const p = published();
      appendFileSync(join(p.root, "data.txt"), "two\n");
      for (const files of [p.files, [...p.files].reverse()]) {
        writeFileSync(p.manifest, gunzipSync(p.forged));
        const run = await fetchThrough({ served: p.honest, files, refs: p.onMain }, p.root, p.manifest, ["select", "--base", "HEAD"], { CI: "true" });
        expect(run.stdout, run.stderr).toContain(`published by pipeline 11 on main at ${p.commit}`);
        expect(run.stdout).toContain("a.test.ts <- data.txt (read at runtime)");
        expect(run.stdout).not.toContain("was already on disk");
        expect(run.requests).toHaveLength(4);
        expect(readFileSync(p.manifest)).toEqual(gunzipSync(p.honest));
      }
    });

    it("in CI is FULL, naming the copy on disk, when what it fetched is not verified", async () => {
      const p = published();
      appendFileSync(join(p.root, "data.txt"), "two\n");
      writeFileSync(p.manifest, gunzipSync(p.honest));
      const run = await fetchThrough({ served: p.forged, files: p.files, refs: p.onMain }, p.root, p.manifest, ["select", "--base", "HEAD"], { CI: "true" });
      expect(run.stdout, run.stderr).toMatch(/^test selection: FULL: in CI only a manifest fetched and verified in this run is used; the copy already at .*manifest\.json is not used; UNTRUSTED manifest from GET /);
    });

    // GitLab #2676 criterion 3: locally a manifest on disk is used without a network check, so the run says where it came from.
    it("locally prints where a manifest on disk came from and how old it is, and says so when no record matches its bytes", async () => {
      const p = published();
      const fetched = await fetchThrough({ served: p.honest, files: p.files, refs: p.onMain }, p.root, p.manifest, ["fetch"]);
      expect(fetched.code, fetched.stderr).toBe(0);
      const args = ["select", "--base", "HEAD", "--root", p.root, "--manifest", p.manifest];
      expect(cli(args).stdout).toMatch(new RegExp(`^test selection: .*manifest\\.json was already on disk and is not re-verified in this run: fetched from GET http://127\\.0\\.0\\.1:\\d+/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest\\.json\\.gz, published by pipeline 11 on main at ${p.commit}, recorded \\d{4}-\\d\\d-\\d\\dT[\\d:.]+Z \\(-?\\d+\\.\\d h ago\\)\\n`));
      appendFileSync(p.manifest, "\n");
      expect(cli(args).stdout).toMatch(/^test selection: .*manifest\.json was already on disk and is not re-verified in this run: no fetch or trace record matches its bytes \(written by hand, by an older Harvey, or edited since\), so where it came from is unknown; last modified \d{4}-\d\d-\d\dT[\d:.]+Z \(-?\d+\.\d h ago\)\n/);
    });

    it("refuses main's bytes when GitLab does not list the commit on main, or the file list is not readable", async () => {
      const p = published();
      const offMain = await fetchThrough({ served: p.honest, files: p.files, refs: [{ type: "branch", name: "feature/x" }] }, p.root, p.manifest, ["fetch"]);
      expect(offMain.code).toBe(1);
      expect(offMain.stderr).toContain(`UNTRUSTED manifest from GET`);
      expect(offMain.stderr).toContain(`GitLab does not list ${p.commit}, published by pipeline 11, on branch main`);
      const forbidden = await fetchThrough({ served: p.honest, files: [], refs: p.onMain, filesStatus: 403 }, p.root, p.manifest, ["fetch"]);
      expect(forbidden.code).toBe(1);
      expect(forbidden.stderr).toMatch(/UNTRUSTED manifest .*package_files\?order_by=created_at&sort=desc&per_page=100&page=1 returned HTTP 403/);
      expect(existsSync(p.manifest)).toBe(false);
    });

    // 521-R1-2: the body was read outside download()'s try, so a drop after the 200 threw through select().
    it("is FULL with the reason when the download is cut off after its 200, and writes nothing", async () => {
      const p = published();
      appendFileSync(join(p.root, "data.txt"), "two\n");
      const run = await fetchThrough({ served: p.honest, files: p.files, refs: p.onMain, truncated: true }, p.root, p.manifest, ["select", "--base", "HEAD"], { CI: "true" });
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toMatch(/^test selection: FULL: in CI only a manifest fetched and verified in this run is used; GET http:\/\/127\.0\.0\.1:\d+\/api\/v4\/projects\/1\/packages\/generic\/test-deps-manifest\/main\/test-deps-manifest\.json\.gz failed: terminated\n/);
      expect(existsSync(p.manifest)).toBe(false);
    });
  });

  // 521-R1-2: each read inside a source turns its own failure into a reason; this is the backstop for a throw
  // none of them catches, here a response whose headers throw while GitLab's package list is paged.
  it("turns a throw from inside a fetch source into a reason, so the run is FULL instead of failing", async () => {
    const { manifest } = fixtureRepo();
    const body = gzipSync(readFileSync(manifest));
    rmSync(manifest);
    for (const name of Object.keys(process.env)) if (isCiContextVariable(name)) vi.stubEnv(name, undefined);
    vi.stubEnv("CI_API_V4_URL", "http://gitlab.invalid/api/v4");
    vi.stubEnv("CI_PROJECT_ID", "1");
    vi.stubEnv("CI_JOB_TOKEN", "job");
    const requests: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      requests.push(url);
      if (requests.length === 1) return { ok: true, status: 200, arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.length) };
      return { ok: true, status: 200, json: async () => [], headers: { get: () => { throw new Error("headers exploded"); } } };
    });
    try {
      expect(await fetchManifest(manifest)).toEqual({ reason: "the GitLab fetch failed: headers exploded" });
      expect(requests).toHaveLength(2);
      expect(existsSync(manifest)).toBe(false);
    } finally {
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
    }
  });

  // GitLab #2722: the rule of #2647 on GitHub. A stand-in GitHub API answers the five reads a fetch makes
  // (the repository, the artifact list, the download, the uploading run, the compare); each row changes
  // one fact GitHub would report and reads the verdict from the CLI's own output.
  describe("on GitHub a fetched manifest is used only when a main run of ci.yml uploaded its bytes (GitLab #2722)", () => {
    const REPO_ID = 100;
    type Artifact = { id: number; head_branch: string; head_repository_id?: number; digestOf: Buffer; created: string };
    type Fake = { artifacts: Artifact[]; bytes: Record<number, Buffer>; runs: Record<number, Record<string, unknown>>; compare: { status: string; behind_by: number }; artifactsStatus?: number; truncated?: boolean };
    const sha = (body: Buffer): string => createHash("sha256").update(body).digest("hex");

    async function githubThrough(fake: Fake, root: string, manifest: string, args: string[], extraEnv: Record<string, string | undefined> = {}, gitlabRoute?: (url: URL, req: IncomingMessage, res: ServerResponse) => void): Promise<{ code: number | null; stdout: string; stderr: string; requests: string[] }> {
      const requests: string[] = [];
      let api = "";
      const server = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://fake");
        requests.push(url.pathname);
        if (gitlabRoute && url.pathname.startsWith("/api/v4/")) { gitlabRoute(url, req, res); return; }
        if (req.headers.authorization !== "Bearer run-token") { res.writeHead(401).end(); return; }
        const json = (body: unknown, status = 200): void => { res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body)); };
        const download = /^\/repos\/o\/r\/actions\/artifacts\/(\d+)\/zip$/.exec(url.pathname);
        const run = /^\/repos\/o\/r\/actions\/runs\/(\d+)$/.exec(url.pathname);
        const age = url.pathname === "/repos/o/r" ? undefined : currentMain(url.pathname, String(fake.runs[20]!.head_sha));
        if (age !== undefined) json(age);
        else if (url.pathname === "/repos/o/r") json({ id: REPO_ID, default_branch: "main" });
        else if (url.pathname === "/repos/o/r/actions/artifacts" && url.searchParams.get("name") === "test-deps-manifest.json.gz") {
          json({ artifacts: fake.artifacts.map((a) => ({ id: a.id, name: "test-deps-manifest.json.gz", expired: false, digest: `sha256:${sha(a.digestOf)}`, created_at: a.created, archive_download_url: `${api}/repos/o/r/actions/artifacts/${a.id}/zip`, workflow_run: { id: a.id * 10, repository_id: REPO_ID, head_repository_id: a.head_repository_id ?? REPO_ID, head_branch: a.head_branch, head_sha: "x" } })) }, fake.artifactsStatus);
        } else if (download && fake.bytes[Number(download[1])]) {
          if (fake.truncated) sendTruncated(res, fake.bytes[Number(download[1])]!);
          else res.writeHead(200).end(fake.bytes[Number(download[1])]);
        }
        else if (run && fake.runs[Number(run[1])]) json(fake.runs[Number(run[1])]);
        else if (url.pathname.startsWith("/repos/o/r/compare/") && url.pathname.endsWith("...main")) json(fake.compare);
        else res.writeHead(404).end();
      });
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      try {
        api = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const env = cleanCiEnv({ CI: "true", GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: "o/r", GITHUB_TOKEN: "run-token", GITHUB_API_URL: api, ...(gitlabRoute ? { CI_API_V4_URL: `${api}/api/v4` } : {}), ...extraEnv });
        const child = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args, "--root", root, "--manifest", manifest], { cwd: root, env });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
        child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
        const code = await new Promise<number | null>((done) => child.on("close", done));
        return { code, stdout, stderr, requests };
      } finally {
        await new Promise((done) => server.close(done));
      }
    }

    /** The fixture's honest manifest uploaded by main's run 20 (artifact 2), and a forgery a pull request's run 30 (artifact 3) uploaded later. */
    function uploaded() {
      const { root, manifest, commit } = fixtureRepo();
      const honest = gzipSync(readFileSync(manifest));
      const edges = { ...emptyEdges(), imports: ["a.test.ts"] };
      const forged = gzipSync(manifestJson(buildManifest({ "a.test.ts": { ...edges, digest: "" } }, root, new Set([".gitignore", "a.test.ts", "data.txt"]), "fixture", commit)));
      rmSync(manifest);
      const mainRun = { id: 20, path: ".github/workflows/ci.yml", event: "push", head_branch: "main", head_sha: commit, repository: { id: REPO_ID }, head_repository: { id: REPO_ID } };
      const fake: Fake = {
        artifacts: [
          { id: 3, head_branch: "feature/x", digestOf: forged, created: "2026-12-09T02:00:00Z" },
          { id: 2, head_branch: "main", digestOf: honest, created: "2026-12-09T01:00:00Z" },
        ],
        bytes: { 2: honest, 3: forged },
        runs: { 20: mainRun, 30: { ...mainRun, id: 30, event: "pull_request", head_branch: "feature/x" } },
        compare: { status: "ahead", behind_by: 0 },
      };
      // A pull_request run's payload: the selection base comes from it, not from --base.
      const event = join(root, "..", `${root.split("/").pop()!}-event.json`);
      writeFileSync(event, JSON.stringify({ repository: { default_branch: "main" }, pull_request: { base: { sha: commit } } }));
      created.push(event);
      const pr = { GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/7/merge", GITHUB_EVENT_PATH: event };
      return { root, manifest, commit, honest, forged, fake, mainRun, pr };
    }

    it("selects from main's artifact beside a pull request's newer upload, in either list order, with the base from the pull request's payload", async () => {
      const u = uploaded();
      appendFileSync(join(u.root, "data.txt"), "two\n");
      for (const artifacts of [u.fake.artifacts, [...u.fake.artifacts].reverse()]) {
        rmSync(u.manifest, { force: true });
        const run = await githubThrough({ ...u.fake, artifacts }, u.root, u.manifest, ["select"], u.pr);
        expect(run.stdout, run.stderr).toContain(`uploaded by run 20 of .github/workflows/ci.yml on main at ${u.commit}`);
        expect(run.stdout).toContain(`manifest traced at ${u.commit}, an ancestor of HEAD; this tree differs from it in 1 path(s), 1 of them in this change against ${u.commit}`);
        expect(run.stdout).toContain("a.test.ts <- data.txt (read at runtime)");
        expect(run.requests).toEqual(["/repos/o/r", "/repos/o/r/actions/artifacts", "/repos/o/r/actions/artifacts/2/zip", "/repos/o/r/actions/runs/20", `/repos/o/r/compare/${u.commit}...main`]);
        expect(readFileSync(u.manifest)).toEqual(gunzipSync(u.honest));
      }
    });

    // GitLab #3783: main edits an always-full path and a file after the trace, the pull request edits data.txt,
    // and the checkout merges the two while the payload still records the base from before main moved.
    it("takes the change's own paths from the merge commit's first parent, not the payload's older base", async () => {
      const u = uploaded();
      const git = (...args: string[]): string => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: u.root, encoding: "utf8" }).stdout.trim();
      const commitAll = (): string => { git("add", "-A"); git("commit", "-qm", "c"); return git("rev-parse", "HEAD"); };
      git("checkout", "-qb", "pr");
      appendFileSync(join(u.root, "data.txt"), "two\n");
      const head = commitAll();
      git("checkout", "-qb", "moved", u.commit);
      appendFileSync(join(u.root, ".gitignore"), "# main\n");
      commitAll();
      git("merge", "-q", "--no-ff", "-m", "merge", head);
      for (const [recordedHead, expected] of [
        [head, /in 2 path\(s\), 1 of them in this change[^]*a\.test\.ts <- data\.txt \(read at runtime\)[^]*\.gitignore changed since the manifest's commit but not in this change, so it does not force the full suite/],
        [u.commit, /in 2 path\(s\), 2 of them in this change[^]*test selection: FULL: \.gitignore changed \(/],
      ] as const) {
        writeFileSync(u.pr.GITHUB_EVENT_PATH, JSON.stringify({ repository: { default_branch: "main" }, pull_request: { base: { sha: u.commit }, head: { sha: recordedHead } } }));
        rmSync(u.manifest, { force: true });
        const run = await githubThrough(u.fake, u.root, u.manifest, ["select"], u.pr);
        expect(run.stdout, run.stderr).toMatch(expected);
      }
    });

    // GitLab #3824: main published a manifest for a commit the pull request's checkout does not hold.
    describe("a manifest traced at a commit of main ahead of HEAD (GitLab #3824)", () => {
      type Tree = Record<string, string | null>;
      const TEST = 'import { it } from "vitest";\nit("passes", () => {});\n';
      const pkg = (scripts: Record<string, string>, more: Record<string, unknown> = {}): string => `${JSON.stringify({ type: "module", scripts: { verify: "true", ...scripts }, ...more }, null, 2)}\n`;
      const READS: Record<string, string[]> = { "a.test.ts": ["data.txt"], "b.test.ts": ["other.txt"], "c.test.ts": ["other.txt"], "d.test.ts": ["still.txt"], "p.test.ts": ["package.json"] };

      /** main at `fork`, then at a traced commit with `main` applied; a base branch at `fork` with `base` applied; a pull request on it with `change`; HEAD is their merge. */
      function ahead(parts: { main: Tree; base?: Tree; change: Tree }, mainRef: (at: { fork: string; traced: string; git: (...args: string[]) => string }) => string | null = (at) => at.traced) {
        const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-ahead-"));
        created.push(root);
        symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
        const git = (...args: string[]): string => {
          const result = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: root, encoding: "utf8" });
          if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
          return result.stdout.trim();
        };
        const commit = (tree: Tree): string => {
          for (const [path, body] of Object.entries(tree)) { if (body === null) rmSync(join(root, path)); else writeFileSync(join(root, path), body); }
          git("add", "-A");
          git("commit", "-q", "--allow-empty", "-m", "c");
          return git("rev-parse", "HEAD");
        };
        git("init", "-q", "-b", "trunk");
        const fork = commit({ ".gitignore": "node_modules\nmanifest.json\nmanifest.json.provenance.json\n", "package.json": pkg({}), "data.txt": "1\n", "other.txt": "1\n", "still.txt": "1\n", "unread.txt": "1\n", "a.test.ts": TEST, "b.test.ts": TEST, "d.test.ts": TEST, "p.test.ts": TEST });
        const traced = commit(parts.main);
        const universe = new Set(git("ls-files").split("\n"));
        const rows = Object.fromEntries(Object.entries(READS).filter(([test]) => universe.has(test)).map(([test, reads]) => [test, { ...emptyEdges(), imports: [test], reads, digest: "" }]));
        const bytes = gzipSync(manifestJson(buildManifest(rows, root, universe, "fixture", traced)));
        const ref = mainRef({ fork, traced, git });
        if (ref) git("update-ref", "refs/remotes/origin/main", ref);
        git("checkout", "-qB", "base", fork);
        const base = commit(parts.base ?? {});
        git("checkout", "-qb", "change");
        const head = commit(parts.change);
        git("checkout", "-q", "--detach", base);
        git("merge", "-q", "--no-ff", "-m", "merge", head);
        const event = join(root, "..", `${root.split("/").pop()!}-event.json`);
        writeFileSync(event, JSON.stringify({ repository: { default_branch: "main" }, pull_request: { base: { sha: base }, head: { sha: head } } }));
        created.push(event);
        const fake: Fake = {
          artifacts: [{ id: 2, head_branch: "main", digestOf: bytes, created: "2026-12-28T01:00:00Z" }],
          bytes: { 2: bytes },
          runs: { 20: { id: 20, path: ".github/workflows/ci.yml", event: "push", head_branch: "main", head_sha: traced, repository: { id: REPO_ID }, head_repository: { id: REPO_ID } } },
          compare: { status: "ahead", behind_by: 0 },
        };
        return { root, traced, fork, select: () => githubThrough(fake, root, join(root, "manifest.json"), ["select"], { GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/7/merge", GITHUB_EVENT_PATH: event }) };
      }
      const chosen = (stdout: string): string[] => [...stdout.matchAll(/^ {2}(\S+\.test\.ts) <- /gm)].map((m) => m[1]!);
      const MOVED: Tree = { "other.txt": "2\n", "unread.txt": "2\n", "c.test.ts": TEST };

      it("selects the readers of the change and of what main moved past HEAD, not a test main added there, and not FULL", async () => {
        const r = ahead({ main: MOVED, change: { "data.txt": "2\n" } });
        const run = await r.select();
        expect(run.stdout, run.stderr).toContain(`manifest traced at ${r.traced}, a commit of main that HEAD does not hold (they share ${r.fork}); this tree differs from it in 4 path(s), 1 of them in this change`);
        expect(run.stdout).not.toContain("FULL");
        expect(chosen(run.stdout)).toEqual(["a.test.ts", "b.test.ts"]);
        expect(run.stdout).toContain("test selection: 1 of these only through paths changed since the manifest's commit but not in this change");
      });

      it.each<[string, Parameters<typeof ahead>[0], RegExp]>([
        ["main moved a toolchain path in between", { main: { ...MOVED, "vitest.config.ts": "export default {};\n" }, change: { "data.txt": "2\n" } }, /FULL: the manifest's commit [0-9a-f]{40} is ahead of HEAD, and main changed vitest\.config\.ts in between \(/],
        ["main moved a dependency in between", { main: { ...MOVED, "package.json": pkg({}, { dependencies: { semver: "1.0.0" } }) }, change: { "data.txt": "2\n" } }, /its `dependencies` differs\n[^]*FULL: the manifest's commit [0-9a-f]{40} is ahead of HEAD, and main changed package\.json in between/],
        ["the change edits a toolchain path", { main: MOVED, change: { "data.txt": "2\n", "vitest.config.ts": "export default {};\n" } }, /FULL: vitest\.config\.ts changed \(/],
        ["the change edits a path no test reads", { main: { "other.txt": "2\n" }, change: { "unread.txt": "3\n" } }, /FULL: unread\.txt changed and no light-suite test depends on it/],
        ["the pull request's base branch edits a toolchain path", { main: MOVED, base: { "vitest.config.ts": "export default {};\n" }, change: { "data.txt": "2\n" } }, /FULL: vitest\.config\.ts changed \(/],
        ["main removed in between a file this tree still has", { main: { "unread.txt": null }, change: { "data.txt": "2\n" } }, /FULL: unread\.txt was added since the manifest's commit, though not in this change/],
      ])("is FULL when %s", async (_what, parts, expected) => {
        const run = await ahead(parts).select();
        expect(run.stdout, run.stderr).toMatch(expected);
        expect(chosen(run.stdout)).toEqual([]);
      });

      it("refuses one traced at a commit that is not on main's own line in the checkout: brought in by a merge, or not there at all", async () => {
        const change: Tree = { "data.txt": "2\n" };
        const throughMerge = ahead({ main: MOVED, change }, ({ fork, traced, git }) => {
          git("checkout", "-q", "--detach", fork);
          git("commit", "-q", "--allow-empty", "-m", "main's own");
          git("merge", "-q", "--no-ff", "-m", "merge", traced);
          return git("rev-parse", "HEAD");
        });
        const merged = await throughMerge.select();
        expect(merged.stdout, merged.stderr).toContain(`FULL: manifest traced at ${throughMerge.traced}, which is not an ancestor of HEAD, and it is not on the first-parent history of origin/main in this checkout`);
        const behind = await ahead({ main: MOVED, change }, ({ fork }) => fork).select();
        expect(behind.stdout, behind.stderr).toContain("and it is not on the first-parent history of origin/main in this checkout");
        const none = await ahead({ main: MOVED, change }, () => null).select();
        expect(none.stdout, none.stderr).toContain("and this checkout has no readable origin/main");
        for (const run of [merged, behind, none]) expect(chosen(run.stdout)).toEqual([]);
      });

      it("package.json: main's and the change's edits are each read, so scripts alone select its reader and a dependency on either side is FULL", async () => {
        const scripts = await ahead({ main: { "other.txt": "2\n", "package.json": pkg({ tidy: "true" }) }, change: { "package.json": pkg({ report: "true" }) } }).select();
        expect(scripts.stdout, scripts.stderr).toContain("test selection: package.json differs: only in its description or in scripts that neither an install nor the verify job runs");
        expect(scripts.stdout).not.toContain("FULL");
        expect(chosen(scripts.stdout)).toEqual(["b.test.ts", "p.test.ts"]);
        const chain = await ahead({ main: MOVED, change: { "package.json": pkg({ verify: "false" }) } }).select();
        expect(chain.stdout, chain.stderr).toMatch(/package\.json differs: its script `verify` differs[^\n]*\n[^]*FULL: package\.json changed \(/);
        // The change alone is harmless; what main did to the file is not.
        const both = await ahead({ main: { "package.json": pkg({}, { dependencies: { semver: "1.0.0" } }) }, change: { "package.json": pkg({ report: "true" }) } }).select();
        expect(both.stdout, both.stderr).toMatch(/its `dependencies` differs\n[^]*FULL: package\.json changed \(/);
      });

      // 449-S1-1: an empty name was read as "nothing found", so the edit beside it selected.
      it.each<[string, Parameters<typeof ahead>[0], RegExp]>([
        ["an empty-named field beside a changed packageManager", { main: MOVED, change: { "package.json": pkg({}, { "": "", packageManager: "pnpm@12.0.0" }) } }, /its `` differs; its `packageManager` differs\n[^]*FULL: package\.json changed \(/],
        ["an empty-named script beside a hook of the chain", { main: MOVED, change: { "package.json": pkg({ "": "true", preverify: "true" }) } }, /its script `` differs[^\n]*its script `preverify` differs[^\n]*\n[^]*FULL: package\.json changed \(/],
        ["an empty-named field main added in between beside a dependency", { main: { ...MOVED, "package.json": pkg({}, { "": "", dependencies: { semver: "1.0.0" } }) }, change: { "data.txt": "2\n" } }, /FULL: the manifest's commit [0-9a-f]{40} is ahead of HEAD, and main changed package\.json in between/],
        ["a deleted package.json", { main: MOVED, change: { "package.json": null } }, /it was not read on both sides\n[^]*FULL: package\.json changed \(/],
        ["a new file whose name is package.json and a blank", { main: MOVED, change: { "package.json ": pkg({}) } }, /FULL: package\.json {2}changed and no light-suite test depends on it/],
      ])("%s is FULL", async (_what, parts, expected) => {
        const run = await ahead(parts).select();
        expect(run.stdout, run.stderr).toMatch(expected);
        expect(chosen(run.stdout)).toEqual([]);
      });

      it("a package.json made a link to a file of the same text, or added by the change, is FULL", async () => {
        const linked = ahead({ main: MOVED, change: { "data.txt": "2\n" } });
        renameSync(join(linked.root, "package.json"), join(linked.root, "real.json"));
        symlinkSync("real.json", join(linked.root, "package.json"));
        const link = await linked.select();
        expect(link.stdout, link.stderr).toMatch(/package\.json differs: it is not a regular file[^\n]*\n[^]*FULL: package\.json changed \(/);
        const added = await ahead({ main: { ...MOVED, "package.json": null, "p.test.ts": null }, base: { "package.json": null, "p.test.ts": null }, change: { "package.json": pkg({}) } }).select();
        expect(added.stdout, added.stderr).toMatch(/it was not read on both sides\n[^]*FULL: package\.json changed \(/);
      });
    });

    it("refuses an artifact whose run GitHub records as a pull request's, though it claims main: FULL, loudly, nothing written", async () => {
      const u = uploaded();
      // The forgery is listed as main's (a fork's own main looks the same in the list) but its run is a pull request's.
      const fake = { ...u.fake, artifacts: [{ id: 3, head_branch: "main", digestOf: u.forged, created: "2026-12-09T02:00:00Z" }, u.fake.artifacts[1]!], runs: { ...u.fake.runs, 30: { ...u.mainRun, id: 30, event: "pull_request" } } };
      writeFileSync(u.manifest, gunzipSync(u.honest));
      const run = await githubThrough(fake, u.root, u.manifest, ["select"], u.pr);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toMatch(/^test selection: FULL: in CI only a manifest fetched and verified in this run is used; the copy already at .*manifest\.json is not used; UNTRUSTED manifest from GET http:\/\/127\.0\.0\.1:\d+\/repos\/o\/r\/actions\/artifacts\/3\/zip, not used: artifact 3 was uploaded by run 30 \(pull_request of \.github\/workflows\/ci\.yml on main at [0-9a-f]{40}.*\): its event is not push or workflow_dispatch\n$/);
      rmSync(u.manifest);
      const fetched = await githubThrough(fake, u.root, u.manifest, ["fetch"], u.pr);
      expect(fetched.code).toBe(1);
      expect(fetched.stderr).toContain("test-deps: nothing fetched: UNTRUSTED manifest");
      expect(existsSync(u.manifest)).toBe(false);
    });

    it("refuses bytes that differ from GitHub's digest, a commit GitHub does not place on main, and an unreadable list", async () => {
      const u = uploaded();
      const swapped = await githubThrough({ ...u.fake, bytes: { ...u.fake.bytes, 2: u.forged } }, u.root, u.manifest, ["fetch"], u.pr);
      expect(swapped.code).toBe(1);
      expect(swapped.stderr).toMatch(/UNTRUSTED manifest .*not used: the downloaded bytes have SHA-256 [0-9a-f]{64}, but GitHub records digest sha256:[0-9a-f]{64} for artifact 2/);
      const offMain = await githubThrough({ ...u.fake, compare: { status: "diverged", behind_by: 3 } }, u.root, u.manifest, ["fetch"], u.pr);
      expect(offMain.code).toBe(1);
      expect(offMain.stderr).toContain(`GitHub compares ${u.commit}, uploaded by run 20, with main as diverged (behind by 3), so the commit is not on main`);
      const forbidden = await githubThrough({ ...u.fake, artifactsStatus: 403 }, u.root, u.manifest, ["fetch"], u.pr);
      expect(forbidden.code).toBe(1);
      expect(forbidden.stderr).toMatch(/actions\/artifacts\?name=test-deps-manifest\.json\.gz&per_page=100&page=1 returned HTTP 403/);
      const noMain = await githubThrough({ ...u.fake, artifacts: [u.fake.artifacts[0]!] }, u.root, u.manifest, ["fetch"], u.pr);
      expect(noMain.stderr).toContain("GitHub lists no unexpired test-deps-manifest.json.gz artifact uploaded by a run of o/r's main");
      expect(existsSync(u.manifest)).toBe(false);
    });

    it("without the run's token is FULL with the reason, before any request", async () => {
      const u = uploaded();
      appendFileSync(join(u.root, "data.txt"), "two\n");
      const run = await githubThrough(u.fake, u.root, u.manifest, ["select"], { ...u.pr, GITHUB_TOKEN: undefined });
      expect(run.stdout).toMatch(/test selection: FULL: in CI only a manifest fetched and verified in this run is used; no GITHUB_TOKEN: ci\.yml passes the run's read-only token/);
      expect(run.requests).toEqual([]);
    });

    // GitLab #2731 (from #2722.4): a developer machine (HARVEY_GITHUB_REPOSITORY, GH_TOKEN, no GITHUB_ACTIONS) tries GitHub
    // first and falls back to GitLab. One stand-in server answers both hosts; the GitLab side counts what it was asked.
    it("on a developer machine uses GitHub's manifest when it verifies, and GitLab's with a `not used: GitHub` line when it does not", async () => {
      const u = uploaded();
      const dev = { CI: undefined, GITHUB_ACTIONS: undefined, GITHUB_REPOSITORY: undefined, GITHUB_TOKEN: undefined, GH_TOKEN: "run-token", HARVEY_GITHUB_REPOSITORY: "o/r", HARVEY_GITLAB_PROJECT_ID: "1", GITLAB_TOKEN: "glab-token", CI_DEFAULT_BRANCH: "main" };
      const gitlabAsked: string[] = [];
      const sha256 = (body: Buffer): string => createHash("sha256").update(body).digest("hex");
      const files = [{ file_name: "test-deps-manifest.json.gz", file_sha256: sha256(u.honest), pipelines: [{ id: 11, ref: "main", sha: u.commit }] }];
      const gitlab = (url: URL, req: IncomingMessage, res: ServerResponse): void => {
        gitlabAsked.push(url.pathname);
        const json = (body: unknown): void => { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body)); };
        if (req.headers.authorization !== "Bearer glab-token") res.writeHead(401).end();
        else if (url.pathname === "/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz") res.writeHead(200).end(u.honest);
        else if (url.pathname === "/api/v4/projects/1/packages") json([{ id: 7, name: "test-deps-manifest", version: "main" }]);
        else if (url.pathname === "/api/v4/projects/1/packages/7/package_files") json(files);
        else if (url.pathname.startsWith("/api/v4/projects/1/repository/commits/") && url.pathname.endsWith("/refs")) json([{ type: "branch", name: "main" }]);
        else res.writeHead(404).end();
      };
      const viaGithub = await githubThrough(u.fake, u.root, u.manifest, ["fetch"], dev, gitlab);
      expect(viaGithub.code, viaGithub.stderr).toBe(0);
      expect(viaGithub.stdout).toContain(`from GET http://127.0.0.1:`);
      expect(viaGithub.stdout).toContain(`/repos/o/r/actions/artifacts/2/zip, uploaded by run 20 of .github/workflows/ci.yml on main at ${u.commit}`);
      expect(viaGithub.stdout).not.toContain("not used");
      expect(gitlabAsked).toEqual([]);
      expect(readFileSync(u.manifest)).toEqual(gunzipSync(u.honest));
      rmSync(u.manifest);
      const viaGitlab = await githubThrough({ ...u.fake, artifactsStatus: 403 }, u.root, u.manifest, ["fetch"], dev, gitlab);
      expect(viaGitlab.code, viaGitlab.stderr).toBe(0);
      expect(viaGitlab.stdout).toMatch(/test-deps: not used: GitHub: .*actions\/artifacts\?name=test-deps-manifest\.json\.gz&per_page=100&page=1 returned HTTP 403/);
      expect(viaGitlab.stdout).toContain(`/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz, published by pipeline 11 on main at ${u.commit}`);
      expect(gitlabAsked.length).toBeGreaterThan(0);
      expect(readFileSync(u.manifest)).toEqual(gunzipSync(u.honest));
    });

    // 521-R1-2 on GitHub: the artifact download is cut off after its 200.
    it("is FULL with the reason when the artifact download is cut off after its 200, and writes nothing", async () => {
      const u = uploaded();
      const run = await githubThrough({ ...u.fake, truncated: true }, u.root, u.manifest, ["select"], u.pr);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toMatch(/^test selection: FULL: in CI only a manifest fetched and verified in this run is used; GET http:\/\/127\.0\.0\.1:\d+\/repos\/o\/r\/actions\/artifacts\/2\/zip failed: terminated\n/);
      expect(existsSync(u.manifest)).toBe(false);
    });

    it("a push run of main stages the gzipped manifest for the upload step; a pull request's run is refused before anything is written", async () => {
      const { root, manifest, commit } = fixtureRepo();
      const staged = join(root, "test-deps-manifest.json.gz");
      const event = join(root, "..", `${root.split("/").pop()!}-push.json`);
      writeFileSync(event, JSON.stringify({ repository: { default_branch: "main" } }));
      created.push(event);
      const refused = cli(["publish", "--manifest", manifest], { CI: "true", GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/7/merge", GITHUB_EVENT_PATH: event });
      expect(refused.code).toBe(1);
      expect(refused.stderr).toContain("test-deps: nothing published: refusing to publish test-deps-manifest/main from a GitHub pull_request run: only a push or manual run of the default branch publishes it");
      expect(existsSync(staged)).toBe(false);
      const pushed = cli(["publish", "--manifest", manifest], { CI: "true", GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_EVENT_PATH: event, GITHUB_RUN_ID: "42" });
      expect(pushed.code, pushed.stderr).toBe(0);
      expect(pushed.stdout).toContain(`test-deps: staged ${staged} traced at ${commit}`);
      expect(pushed.stdout).toContain("for the workflow to upload as artifact test-deps-manifest.json.gz of run 42");
      expect(gunzipSync(readFileSync(staged))).toEqual(readFileSync(manifest));
    });

    // ci.yml's runtime-freshness and push-digest read `diff-base` under `set -e`: no base must stop the job,
    // never hand it an empty string that reads as "nothing changed".
    it("diff-base prints the pull request's base, and exits 1 with the reason and nothing on stdout when no base resolves", () => {
      const { root } = fixtureRepo();
      const base = "b".repeat(40);
      const event = join(root, "..", `${root.split("/").pop()!}-diff-base.json`);
      created.push(event);
      const github = { CI: "true", GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: event };
      writeFileSync(event, JSON.stringify({ repository: { default_branch: "main" }, pull_request: { base: { sha: base } } }));
      const pr = cli(["diff-base", "--root", root], { ...github, GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/7/merge" });
      expect(pr.code, pr.stderr).toBe(0);
      expect(pr.stdout).toBe(`${base}\n`);
      expect(pr.stderr).toContain(`test-deps diff-base: ${base} (the pull request's base)`);
      // The fixture has no origin/main, so a gh-ci push finds no merge base.
      const probe = cli(["diff-base", "--root", root], { ...github, GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/gh-ci/x" });
      expect(probe).toMatchObject({ code: 1, stdout: "" });
      expect(probe.stderr).toContain("test-deps diff-base: no diff base (a GitHub push run of gh-ci/x with no merge base with origin/main); refusing to compare against nothing");
      writeFileSync(event, JSON.stringify({ repository: { default_branch: "main" } }));
      const noBase = cli(["diff-base", "--root", root], { ...github, GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/7/merge" });
      expect(noBase).toMatchObject({ code: 1, stdout: "" });
      expect(noBase.stderr).toContain("no diff base (a GitHub pull_request run with no pull-request base)");
    });

    // The token is in the CLI's environment for the fetch; the test processes it starts do not get it.
    it("keeps the run's token out of the selected tests' environment", () => {
      // The real path: vitest filters by the file path it is given, and on macOS the temporary folder is reached through a /var symlink.
      const fixture = fixtureRepo();
      const root = realpathSync(fixture.root);
      const manifest = fixture.manifest;
      writeFileSync(join(root, "a.test.ts"), 'import { it } from "vitest";\nit("sees no token", () => { if (process.env.GITHUB_TOKEN || process.env.GH_TOKEN) throw new Error("the run token reached the test"); });\n');
      const run = cli(["run", "--base", "HEAD", "--root", root, "--manifest", manifest], { GITHUB_ACTIONS: "true", GITHUB_TOKEN: "run-token", GH_TOKEN: "run-token" });
      expect(run.stdout).toContain("a.test.ts <- a.test.ts (the test file itself)");
      expect(run.code, run.stdout + run.stderr).toBe(0);
    });

    // The traced run main publishes from: a token in the test's environment would fail it alone too, not reach the controls.
    it("keeps the run's token out of the traced tests' environment", () => {
      const fixture = signalFixture();
      writeFileSync(join(fixture.root, "a.test.ts"), 'import { it } from "vitest";\nit("sees no token", () => { if (process.env.GITHUB_TOKEN || process.env.GH_TOKEN) throw new Error("the run token reached the test"); });\n');
      mkdirSync(join(fixture.root, "tools"));
      writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), `export default { test: { setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };\n`);
      const manifest = join(fixture.root, "fresh-manifest.json");
      const run = cli(["--full", "--root", fixture.root, "--manifest", manifest], { GITHUB_ACTIONS: "true", GITHUB_TOKEN: "run-token", GH_TOKEN: "run-token" });
      expect(run.code, run.stdout + run.stderr).toBe(1);
      expect(run.stderr).toContain("fails its controls, so nothing was written");
      expect(run.stderr).not.toContain("failed alone too");
    });
  });

  // GitLab#3880 and GitLab#3881, on a developer machine or cloud session: one stand-in serves GitHub and GitLab, and
  // main's newest push run, which published a manifest, is at whatever commit `main` names.
  describe("outside GitHub Actions a manifest is judged against main's newest published one", () => {
    const OLD = "c".repeat(40);
    const NEWER = "b".repeat(40);
    type Main = { commit: string; traced: string; conclusion?: string; published?: boolean; zip?: number; log?: string; gitlab?: boolean };

    function disk() {
      const { root, manifest, commit } = fixtureRepo();
      const current = readFileSync(manifest, "utf8");
      return { root, manifest, commit, current, staged: gzipSync(current) };
    }

    async function outside(main: Main, staged: Buffer, args: string[], env: Record<string, string | undefined>, root: string, manifest: string): Promise<{ code: number | null; stdout: string; stderr: string; requests: string[] }> {
      const requests: string[] = [];
      const order = [OLD, main.traced, NEWER];
      let api = "";
      const sha = (body: Buffer): string => createHash("sha256").update(body).digest("hex");
      const server = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://fake");
        const path = url.pathname;
        requests.push(path);
        const json = (body: unknown): void => { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body)); };
        const artifact = { id: 2, name: "test-deps-manifest.json.gz", expired: false, digest: `sha256:${sha(staged)}`, archive_download_url: `${api}/repos/o/r/actions/artifacts/2/zip`, workflow_run: { id: 20, repository_id: 100, head_repository_id: 100, head_branch: "main", head_sha: main.traced } };
        const compare = /^\/repos\/o\/r\/compare\/(\w+)\.\.\.(\w+)$/.exec(path);
        if (path === "/repos/o/r") json({ id: 100, default_branch: "main" });
        else if (path === "/repos/o/r/actions/artifacts") json({ artifacts: [artifact] });
        else if (path === "/repos/o/r/actions/artifacts/2") json(artifact);
        else if (path === "/repos/o/r/actions/artifacts/2/zip") res.writeHead(main.zip ?? 200).end((main.zip ?? 200) === 200 ? staged : "blocked");
        else if (path === "/repos/o/r/actions/runs/20") json({ id: 20, path: ".github/workflows/ci.yml", event: "push", head_branch: "main", head_sha: main.traced, repository: { id: 100 }, head_repository: { id: 100 } });
        else if (path === "/repos/o/r/actions/runs/20/jobs") json({ jobs: [{ id: 4, name: "verify" }] });
        else if (path === "/repos/o/r/actions/jobs/4/logs") res.writeHead(200).end(main.log ?? "no copy here");
        else if (path === "/repos/o/r/actions/workflows/ci.yml/runs") json({ workflow_runs: [...(main.commit === main.traced ? [] : [{ id: 21, head_sha: main.commit, conclusion: main.conclusion ?? "success" }]), { id: 20, head_sha: main.traced, conclusion: "success" }] });
        else if (/^\/repos\/o\/r\/actions\/runs\/2[01]\/artifacts$/.test(path)) json({ artifacts: main.published === false ? [] : [artifact] });
        else if (compare) {
          const at = (ref: string): number => order.indexOf(ref === "main" ? main.commit : ref);
          const distance = at(compare[2]!) - at(compare[1]!);
          json({ status: distance === 0 ? "identical" : distance > 0 ? "ahead" : "behind", ahead_by: Math.max(distance, 0), behind_by: Math.max(-distance, 0) });
        }
        else if (main.gitlab && path === "/api/v4/projects/1/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz") res.writeHead(200).end(staged);
        else if (main.gitlab && path === "/api/v4/projects/1/packages") json([{ id: 7, name: "test-deps-manifest", version: "main" }]);
        else if (main.gitlab && path === "/api/v4/projects/1/packages/7/package_files") json([{ file_name: "test-deps-manifest.json.gz", file_sha256: sha(staged), pipelines: [{ id: 11, ref: "main", sha: main.traced }] }]);
        else if (main.gitlab && path.endsWith("/refs")) json([{ type: "branch", name: "main" }]);
        else res.writeHead(404).end();
      });
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      try {
        api = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const full = cleanCiEnv({ GITHUB_API_URL: api, HARVEY_GITHUB_REPOSITORY: "o/r", GH_TOKEN: "run-token", CI_API_V4_URL: `${api}/api/v4`, ...(main.gitlab ? { HARVEY_GITLAB_PROJECT_ID: "1", GITLAB_TOKEN: "glab-token" } : {}), ...env });
        const child = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args, "--root", root, "--manifest", manifest], { cwd: root, env: full });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
        child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
        const code = await new Promise<number | null>((done) => child.on("close", done));
        return { code, stdout, stderr, requests };
      } finally {
        await new Promise((done) => server.close(done));
      }
    }

    it("`fetch` reads the run's job log where the artifact download is refused, not GitLab's copy", async () => {
      const d = disk();
      rmSync(d.manifest);
      const log = manifestLogLines(d.staged).map((line) => `2026-12-29T00:00:00Z ${line}`).join("\n");
      const run = await outside({ commit: d.commit, traced: d.commit, zip: 403, log, gitlab: true }, d.staged, ["fetch"], {}, d.root, d.manifest);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stderr).toContain("using the copy its run printed in the job log");
      expect(run.stdout).toContain("uploaded by run 20 of .github/workflows/ci.yml");
      expect(run.requests.filter((path) => path.startsWith("/api/v4/"))).toEqual([]);
      expect(readFileSync(d.manifest, "utf8")).toBe(d.current);
    });

    it("`fetch` writes nothing from GitLab's copy once main has published a newer manifest, and names both commits' distance", async () => {
      const d = disk();
      rmSync(d.manifest);
      const run = await outside({ commit: NEWER, traced: d.commit, zip: 403, gitlab: true }, d.staged, ["fetch"], {}, d.root, d.manifest);
      expect(run.code, run.stdout).toBe(1);
      expect(run.stderr).toMatch(new RegExp(`GitLab: the manifest fetched from GET [^ ]+, published by pipeline 11 on main at ${d.commit} is not used: the manifest was traced at ${d.commit}, committed undefined, 1 commit\\(s\\) behind main`));
      expect(existsSync(d.manifest)).toBe(false);
    });

    it("`readers` refuses a manifest on disk that main has published past, answers under a red main saying so, and says when the age is not judged", async () => {
      const d = disk();
      const ask = (main: Partial<Main>, env: Record<string, string | undefined> = {}) => outside({ commit: d.commit, traced: d.commit, ...main }, d.staged, ["readers", "data.txt"], env, d.root, d.manifest);
      const fresh = await ask({});
      expect([fresh.code, fresh.stdout], fresh.stderr).toEqual([0, "a.test.ts\n"]);
      expect(fresh.stderr).not.toMatch(/MAIN IS RED|AGE NOT JUDGED/);
      const stale = await ask({ commit: NEWER });
      expect([stale.code, stale.stdout]).toEqual([1, ""]);
      expect(stale.stderr).toContain(`the manifest was traced at ${d.commit}`);
      expect(stale.stderr).toContain("pnpm test-deps:fetch");
      const red = await ask({ commit: NEWER, conclusion: "failure", published: false });
      expect([red.code, red.stdout], red.stderr).toEqual([0, "a.test.ts\n"]);
      expect(red.stderr).toContain(`MAIN IS RED: push run(s) 21 (failure at ${NEWER.slice(0, 12)}) of main failed without publishing; the manifest at ${d.commit} is 1 commit(s) behind main`);
      const unjudged = await ask({ commit: NEWER }, { GH_TOKEN: undefined, HARVEY_GITHUB_REPOSITORY: undefined });
      expect([unjudged.code, unjudged.stdout]).toEqual([0, "a.test.ts\n"]);
      expect(unjudged.stderr).toContain(`WARNING: AGE NOT JUDGED: the age of the manifest at ${d.commit} cannot be judged`);
      expect(unjudged.requests).toEqual([]);
    });

    it("`select` keeps an older copy HEAD descends from, saying how far behind it is, and does not overwrite it", async () => {
      const d = disk();
      appendFileSync(join(d.root, "data.txt"), "two\n");
      const run = await outside({ commit: NEWER, traced: d.commit }, d.staged, ["select", "--base", "HEAD"], {}, d.root, d.manifest);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toContain(`this copy is 1 commit(s) behind the manifest main's push run 21 published at ${NEWER}`);
      expect(run.stdout).toContain("a.test.ts <- data.txt (read at runtime)");
      expect(run.stdout).not.toContain("FULL");
      expect(run.requests.filter((path) => path.includes("/actions/artifacts/2"))).toEqual([]);
      expect(readFileSync(d.manifest, "utf8")).toBe(d.current);
    });

    it("`select` fetches over a copy HEAD does not descend from, and is FULL when none can be fetched", async () => {
      const d = disk();
      appendFileSync(join(d.root, "data.txt"), "two\n");
      const unusable = d.current.replace(d.commit, OLD);
      writeFileSync(d.manifest, unusable);
      const replaced = await outside({ commit: d.commit, traced: d.commit }, d.staged, ["select", "--base", "HEAD"], {}, d.root, d.manifest);
      expect(replaced.stdout, replaced.stderr).toContain(`was traced at ${OLD}, which is not an ancestor of HEAD; main's published one was fetched in its place`);
      expect(replaced.stdout).toContain("a.test.ts <- data.txt (read at runtime)");
      expect(readFileSync(d.manifest, "utf8")).toBe(d.current);
      writeFileSync(d.manifest, unusable);
      const full = await outside({ commit: d.commit, traced: d.commit, zip: 403 }, d.staged, ["select", "--base", "HEAD"], {}, d.root, d.manifest);
      expect(full.code, full.stderr).toBe(0);
      expect(full.stdout).toMatch(/and none was fetched in its place: [^\n]*returned HTTP 403/);
      expect(full.stdout).toContain(`test selection: FULL: manifest traced at ${OLD}, which is not an ancestor of HEAD`);
      expect(readFileSync(d.manifest, "utf8")).toBe(unusable);
    });

    it("`fetch` refuses a manifest it has just fetched whose age GitHub does not give, and writes nothing", async () => {
      const d = disk();
      rmSync(d.manifest);
      const run = await outside({ commit: d.commit, traced: d.commit, gitlab: true }, d.staged, ["fetch"], { HARVEY_GITHUB_REPOSITORY: undefined, GH_TOKEN: undefined }, d.root, d.manifest);
      expect(run.code, run.stdout).toBe(1);
      expect(run.stderr).toContain(`is not used: the age of the manifest at ${d.commit} cannot be judged`);
      expect(existsSync(d.manifest)).toBe(false);
    });

    it("`fetch` and `select` say main is red when they answer from the last published manifest", async () => {
      const d = disk();
      appendFileSync(join(d.root, "data.txt"), "two\n");
      const red = { commit: NEWER, traced: d.commit, conclusion: "failure", published: false };
      const notice = `MAIN IS RED: push run(s) 21 (failure at ${NEWER.slice(0, 12)}) of main failed without publishing; the manifest at ${d.commit} is 1 commit(s) behind main`;
      const selected = await outside(red, d.staged, ["select", "--base", "HEAD"], {}, d.root, d.manifest);
      expect(selected.stdout, selected.stderr).toContain(`test selection: ${notice}`);
      rmSync(d.manifest);
      const fetched = await outside(red, d.staged, ["fetch"], {}, d.root, d.manifest);
      expect(fetched.code, fetched.stderr).toBe(0);
      expect(fetched.stdout).toContain(`test-deps: ${notice}`);
    });

    // GitLab#3881: fetch quotes a header value it rejects, so a two-line credential is refused by name before any header.
    it("names the variable of a malformed credential and prints its value nowhere", async () => {
      const value = "made-up-first\nmade-up-second";
      const d = disk();
      const main = { commit: d.commit, traced: d.commit, gitlab: true };
      const none = { HARVEY_GITHUB_REPOSITORY: undefined, GH_TOKEN: undefined };
      const rows: Array<[string, string[], Record<string, string | undefined>]> = [
        ["GH_TOKEN", ["fetch"], { GH_TOKEN: value, HARVEY_GITLAB_PROJECT_ID: undefined }],
        ["GITHUB_TOKEN", ["fetch"], { GH_TOKEN: undefined, GITHUB_TOKEN: value, HARVEY_GITLAB_PROJECT_ID: undefined }],
        ["GITHUB_TOKEN", ["fetch"], { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: "o/r", GITHUB_TOKEN: value }],
        ["GITLAB_TOKEN", ["fetch"], { ...none, GITLAB_TOKEN: value }],
        ["CI_JOB_TOKEN", ["fetch"], { ...none, CI_JOB_TOKEN: value }],
        ["GITLAB_TOKEN", ["publish"], { ...none, GITLAB_TOKEN: value, CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" }],
        ["GH_TOKEN", ["readers", "data.txt"], { GH_TOKEN: value }],
        ["GH_TOKEN", ["fetch"], { GH_TOKEN: "made-up-\u00e9", HARVEY_GITLAB_PROJECT_ID: undefined }],
      ];
      for (const [name, args, env] of rows) {
        if (args[0] === "fetch") rmSync(d.manifest, { force: true });
        else writeFileSync(d.manifest, d.current);
        const run = await outside(main, d.staged, args, env, d.root, d.manifest);
        const output = run.stdout + run.stderr;
        expect(output, `${args[0]} ${name}`).not.toMatch(/made-up/);
        expect(output, `${args[0]} ${name}`).toContain(`${name} holds whitespace or a control character, or another character outside printable ASCII; set it to the token alone`);
        expect(run.requests, `${args[0]} ${name}`).toEqual([]);
      }
    });
  });

  // GitLab #3824: the registry decides what the suite collects, and that is read from vitest on the tree under test.
  it("an edit to the heavy-test registry selects its readers, and is FULL when it moves a test into or out of the light suite", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-registry-"));
    created.push(root);
    symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
    mkdirSync(join(root, "src"));
    const registry = join(root, "src", "heavy-test-workloads.json");
    const heavy = (files: string[], weightSeconds = 1): void => writeFileSync(registry, JSON.stringify({ workloads: files.map((testFile) => ({ testFile, weightSeconds })) }));
    const test = 'import { it } from "vitest";\nit("passes", () => {});\n';
    writeFileSync(join(root, ".gitignore"), "node_modules\nmanifest.json\n");
    writeFileSync(join(root, "vitest.config.mjs"), 'import { readFileSync } from "node:fs";\nconst { workloads } = JSON.parse(readFileSync(new URL("./src/heavy-test-workloads.json", import.meta.url), "utf8"));\nexport default { test: { include: ["src/**/*.test.ts"], exclude: workloads.map((w) => w.testFile) } };\n');
    for (const name of ["heavy", "light", "reads"]) writeFileSync(join(root, "src", `${name}.test.ts`), test);
    heavy(["src/heavy.test.ts"]);
    const git = (...args: string[]): string => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: root, encoding: "utf8" }).stdout.trim();
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "traced");
    const rows = { "src/light.test.ts": { ...emptyEdges(), imports: ["src/light.test.ts"], digest: "" }, "src/reads.test.ts": { ...emptyEdges(), imports: ["src/reads.test.ts"], reads: ["src/heavy-test-workloads.json"], lists: ["src"], digest: "" } };
    const manifest = join(root, "manifest.json");
    writeFileSync(manifest, manifestJson(buildManifest(rows, root, new Set(git("ls-files").split("\n")), "fixture", git("rev-parse", "HEAD"))));
    const select = (): string => cli(["select", "--base", "HEAD", "--root", root, "--manifest", manifest]).stdout;
    heavy(["src/heavy.test.ts"], 2);
    expect(select()).toMatch(/test selection: 1 of 2 light-suite files .*\n {2}src\/reads\.test\.ts <- src\/heavy-test-workloads\.json \(read at runtime\)/);
    writeFileSync(join(root, "src", "added.test.ts"), test);
    heavy(["src/heavy.test.ts", "src/added.test.ts"]);
    const added = select();
    expect(added).toMatch(/test selection: 1 of 2 light-suite files/);
    expect(added).not.toContain("  src/added.test.ts <- ");
    rmSync(join(root, "src", "added.test.ts"));
    heavy(["src/heavy.test.ts", "src/light.test.ts"]);
    expect(select()).toContain("FULL: manifest is stale (manifest row for a test the suite does not collect: src/light.test.ts, which the diff does not remove");
    heavy([]);
    expect(select()).toContain("FULL: manifest is stale (test without a manifest row: src/heavy.test.ts, which the diff does not add");
    // Entries that are no plain test path: what counts is the suite vitest then collects.
    heavy(["src/heavy.test.ts", "src/l*.test.ts"]);
    expect(select()).toContain("FULL: manifest is stale (manifest row for a test the suite does not collect: src/light.test.ts, which the diff does not remove");
    heavy(["src/heavy.test.ts", "", "__proto__"]);
    expect(select()).toMatch(/test selection: 1 of 2 light-suite files .*\n {2}src\/reads\.test\.ts <- /);
    // A registry the suite's own config fails on ends the step red, with nothing selected.
    for (const text of ["{", "null", "[]", '{"workloads":null}', null]) {
      if (text === null) rmSync(registry); else writeFileSync(registry, text);
      const failed = cli(["select", "--base", "HEAD", "--root", root, "--manifest", manifest]);
      expect(failed.code, String(text)).not.toBe(0);
      expect(failed.stdout, String(text)).not.toContain("light-suite files");
    }
  });

  it("a manifest with an edge removed fails --check and makes the selection full", () => {
    const { root, path } = tamperedManifest();
    const check = cli(["--check", "--root", root, "--manifest", path]);
    expect(check.code).toBe(1);
    expect(check.stderr).toContain("row digest mismatch (edited by hand?): a.test.ts");
    expect(check.stderr).toContain("manifest is stale");
    const select = cli(["select", "--base", "HEAD", "--root", root, "--manifest", path]);
    expect(select.code).toBe(0);
    expect(select.stdout).toMatch(/\ntest selection: FULL: manifest is stale \(/);
  });

  // `pnpm verify:changed` selects against the merge base with the developer's edits still
  // uncommitted, so the diff must be base..working-tree plus untracked files, not base..HEAD.
  it("diffs the working tree: an uncommitted edit and an untracked file are both changed paths", () => {
    const { root, manifest, commit } = fixtureRepo();
    const args = ["select", "--base", "HEAD", "--root", root, "--manifest", manifest];
    const unchanged = cli(args);
    expect(unchanged.code).toBe(0);
    expect(unchanged.stdout).toMatch(new RegExp(`^test selection: .*manifest\\.json was already on disk and is not re-verified in this run: no fetch or trace record matches its bytes .*\\ntest selection: age NOT judged: .*set HARVEY_GITHUB_REPOSITORY=owner/name and GH_TOKEN.*\\ntest selection: manifest traced at ${commit}, an ancestor of HEAD; this tree differs from it in 0 path\\(s\\), 0 of them in this change against --base HEAD\\ntest selection: FULL: no changed paths against the base\\n$`));
    appendFileSync(join(root, "data.txt"), "two\n");
    const edited = cli(args).stdout;
    expect(edited).toContain(`test selection: 1 of 1 light-suite files (base ${commit}, 1 changed paths)`);
    expect(edited).toContain("a.test.ts <- data.txt (read at runtime)");
    writeFileSync(join(root, "extra.txt"), "");
    expect(cli(args).stdout).toContain("test selection: FULL: extra.txt changed and no light-suite test depends on it");
  });

  // GitLab #1688: the manifest names the commit it was traced at. When HEAD descends from it the
  // selection diffs against that commit, so everything that landed since the trace is selected too;
  // when HEAD does not, only a manifest this run fetched and verified may select (GitLab #3824), so the run is FULL.
  it("selects against the manifest's own commit when it is an ancestor of HEAD, and is FULL otherwise", () => {
    const { root, manifest, commit } = fixtureRepo();
    const git = (args: string[]) => spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
    appendFileSync(join(root, "data.txt"), "two\n");
    git(["commit", "-qam", "data"]);
    const descendant = cli(["select", "--root", root, "--manifest", manifest], { HARVEY_TEST_SELECTION_BASE: "HEAD" });
    expect(descendant.stdout).toContain(`manifest traced at ${commit}, an ancestor of HEAD; this tree differs from it in 1 path(s), 0 of them in this change against HEAD`);
    expect(descendant.stdout).toContain("manifest is stale for 1 row(s), all through paths that differ from its commit; they are selected");
    expect(descendant.stdout).toContain(`1 of 1 light-suite files (base ${commit}, 1 changed paths)`);
    // Rewrite history so HEAD no longer descends from the manifest's commit: FULL, whatever the base.
    git(["checkout", "-q", "--orphan", "rewritten"]);
    git(["commit", "-qam", "rewritten root"]);
    const unrelated = cli(["select", "--root", root, "--manifest", manifest], { HARVEY_TEST_SELECTION_BASE: "HEAD" });
    expect(unrelated.stdout).toContain(`test selection: FULL: manifest traced at ${commit}, which is not an ancestor of HEAD, and it was not fetched and verified in this run`);
    expect(unrelated.stdout).not.toContain("light-suite files");
  });

  /**
   * GitLab #3224: a manifest traced at `traced`, then main moving on without publishing a newer one (it changes data.txt,
   * which a.test.ts reads, adds the test c.test.ts, and changes notes.txt, which no test reads), and a pull request branched
   * from `traced` on branch `pr` that changes handoff.md, which b.test.ts reads. d.test.ts reads other.txt.
   */
  function laggingRepo(): { root: string; manifest: string; traced: string; main: string; git: (args: string[]) => string } {
    const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-lag-"));
    created.push(root);
    symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
    const git = (args: string[]): string => {
      const result = spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
      if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
      return result.stdout.trim();
    };
    const test = 'import { it } from "vitest";\nit("passes", () => {});\n';
    const files: Record<string, string> = { ".gitignore": "node_modules\nmanifest.json\nmanifest.json.provenance.json\n", "data.txt": "one\n", "handoff.md": "handoff\n", "other.txt": "other\n", "notes.txt": "read by no test\n", "a.test.ts": test, "b.test.ts": test, "d.test.ts": test };
    for (const [path, body] of Object.entries(files)) writeFileSync(join(root, path), body);
    git(["init", "-q", "-b", "main"]);
    git(["add", "-A"]);
    git(["commit", "-qm", "traced"]);
    const traced = git(["rev-parse", "HEAD"]);
    const reads: Record<string, string> = { "a.test.ts": "data.txt", "b.test.ts": "handoff.md", "d.test.ts": "other.txt" };
    const rows = Object.fromEntries(Object.entries(reads).map(([test, read]) => [test, { ...emptyEdges(), imports: [test], reads: [read], digest: "" }]));
    const manifest = join(root, "manifest.json");
    writeFileSync(manifest, manifestJson(buildManifest(rows, root, new Set(Object.keys(files)), "fixture", traced)));
    git(["checkout", "-qb", "pr"]);
    appendFileSync(join(root, "handoff.md"), "next session\n");
    git(["commit", "-qam", "handoff"]);
    git(["checkout", "-q", "main"]);
    appendFileSync(join(root, "data.txt"), "two\n");
    writeFileSync(join(root, "c.test.ts"), test);
    appendFileSync(join(root, "notes.txt"), "still read by no test\n");
    git(["add", "-A"]);
    git(["commit", "-qm", "main moves on"]);
    return { root, manifest, traced, main: git(["rev-parse", "HEAD"]), git };
  }

  /** The selection lines of a `select` on HEAD, the pull request's base being main's tip. */
  function selectOnHead(r: ReturnType<typeof laggingRepo>): string {
    const run = cli(["select", "--root", r.root, "--manifest", r.manifest], { HARVEY_TEST_SELECTION_BASE: r.main });
    expect(run.code, run.stderr).toBe(0);
    return run.stdout.split("\n").filter((line) => !line.includes("was already on disk")).join("\n");
  }

  it("a handoff-only pull request on a merge ref and the same change rebased both select its reader and what main moved, not FULL (GitLab #3224)", () => {
    const r = laggingRepo();
    r.git(["checkout", "-q", "--detach", "main"]);
    r.git(["merge", "-q", "--no-ff", "pr", "-m", "Merge pr into main"]);
    const merged = selectOnHead(r);
    expect(merged).toContain(`test selection: manifest traced at ${r.traced}, an ancestor of HEAD; this tree differs from it in 4 path(s), 1 of them in this change against ${r.main}`);
    expect(merged).toContain(`test selection: 3 of 4 light-suite files (base ${r.traced}, 4 changed paths)`);
    expect(merged).toContain("  a.test.ts <- data.txt (read at runtime)");
    expect(merged).toContain("  b.test.ts <- handoff.md (read at runtime)");
    expect(merged).toContain("  c.test.ts <- c.test.ts (a light-suite test with no manifest row: it runs)");
    expect(merged).not.toContain("d.test.ts");
    expect(merged).toContain("test selection: 2 of these only through paths changed since the manifest's commit but not in this change");
    expect(merged).toContain("test selection: no test depends on 1 path(s) changed since the manifest's commit but not in this change, which therefore force nothing: notes.txt");
    expect(merged).not.toContain("FULL");
    r.git(["checkout", "-q", "pr"]);
    r.git(["rebase", "-q", "main"]);
    expect(selectOnHead(r)).toBe(merged);
  });

  it("a force-pushed pull request is selected from what its new head changes, not from a commit it dropped (GitLab #3224)", () => {
    const r = laggingRepo();
    r.git(["checkout", "-q", "pr"]);
    appendFileSync(join(r.root, "other.txt"), "dropped by the force push\n");
    r.git(["commit", "-qam", "other"]);
    r.git(["checkout", "-q", "--detach", "main"]);
    r.git(["merge", "-q", "--no-ff", "pr", "-m", "Merge pr into main"]);
    expect(selectOnHead(r)).toContain("  d.test.ts <- other.txt (read at runtime)");
    r.git(["checkout", "-q", "pr"]);
    r.git(["reset", "-q", "--hard", "HEAD~1"]);
    r.git(["checkout", "-q", "--detach", "main"]);
    r.git(["merge", "-q", "--no-ff", "pr", "-m", "Merge pr into main"]);
    const after = selectOnHead(r);
    expect(after).toContain(`test selection: 3 of 4 light-suite files (base ${r.traced}, 4 changed paths)`);
    expect(after).not.toContain("d.test.ts");
  });

  // data.txt ends as the manifest traced it, so only the diff against the base names it.
  it("a change that puts a file main moved back to the manifest's content still selects its reader (GitLab#3783)", () => {
    const r = laggingRepo();
    r.git(["checkout", "-qb", "restore"]);
    writeFileSync(join(r.root, "data.txt"), "one\n");
    r.git(["commit", "-qam", "restore data"]);
    expect(selectOnHead(r)).toContain("  a.test.ts <- data.txt (read at runtime)");
  });

  // 212-S1-1: the base is a revision, never an option, whatever the environment or the flag hands in.
  it("a base that begins with a dash is not read as a git option: the run is FULL", () => {
    const r = laggingRepo();
    r.git(["checkout", "-q", "--detach", "main"]);
    r.git(["merge", "-q", "--no-ff", "pr", "-m", "Merge pr into main"]);
    const run = cli(["select", "--base", "-Sone", "--root", r.root, "--manifest", r.manifest]);
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain("test selection: FULL: could not diff against -Sone");
  });

  it("refuses contradictory arguments", () => {
    expect(cli(["--check", "run"])).toMatchObject({ code: 1, stderr: "--check takes no command, --full or --base\n" });
    expect(cli(["generate", "--base", "HEAD"])).toMatchObject({ code: 1, stderr: "--base is only valid with select, run or plan\n" });
    expect(cli(["--bogus"])).toMatchObject({ code: 1, stderr: "unknown argument --bogus\n" });
  });

  it("`readers <path>` lists the light-suite files whose measured inputs include the path, one per line (GitLab #2375)", () => {
    const { root, manifest } = fixtureRepo();
    const found = cli(["readers", "data.txt", "--root", root, "--manifest", manifest], {}, root);
    expect(found).toMatchObject({ code: 0, stdout: "a.test.ts\n" });
    expect(found.stderr).toMatch(/1 light-suite file\(s\) read data\.txt .*\n {2}a\.test\.ts <- read at runtime/);
    expect(cli(["readers", ".gitignore", "--root", root, "--manifest", manifest], {}, root)).toMatchObject({ code: 0, stdout: "" });
    const missing = cli(["readers", "data.txt", "--root", root, "--manifest", join(root, "absent.json")], {}, root);
    expect(missing.code).toBe(1);
    expect(missing.stderr).toMatch(/pnpm test-deps:fetch.*git grep -l/);
    expect(cli(["readers", "--root", root])).toMatchObject({ code: 1, stderr: "readers takes exactly one repository path and no --check, --full or --base\n" });
  });

  // Defect review 376-R3-1: every path the manifest did not name read as a new file, so an absolute or misspelled
  // path exited 0 with a short list that missed real readers.
  it("`readers` gives an absolute path, or one relative to a subfolder, the same answer as the repository-relative form", () => {
    const { root, manifest } = fixtureRepo();
    const relativeForm = cli(["readers", "data.txt", "--root", root, "--manifest", manifest], {}, root);
    expect(relativeForm).toMatchObject({ code: 0, stdout: "a.test.ts\n" });
    expect(cli(["readers", join(root, "data.txt"), "--root", root, "--manifest", manifest])).toEqual(relativeForm);
    mkdirSync(join(root, "sub"));
    expect(cli(["readers", "../data.txt", "--root", root, "--manifest", manifest], {}, join(root, "sub"))).toEqual(relativeForm);
  });

  it("`readers` refuses a path outside the repository", () => {
    const { root, manifest } = fixtureRepo();
    const outside = cli(["readers", join(ROOT, "package.json"), "--root", root, "--manifest", manifest], {}, root);
    expect(outside).toMatchObject({ code: 1, stdout: "" });
    expect(outside.stderr).toContain("is not a path inside the repository");
  });

  it("`readers` refuses a path neither the manifest nor git knows, and answers it once the file exists", () => {
    const { root, manifest } = fixtureRepo();
    const typo = cli(["readers", "dta.txt", "--root", root, "--manifest", manifest], {}, root);
    expect(typo).toMatchObject({ code: 1, stdout: "" });
    expect(typo.stderr).toContain("dta.txt is in neither the manifest nor git's tracked and unignored files");
    writeFileSync(join(root, "dta.txt"), "");
    expect(cli(["readers", "dta.txt", "--root", root, "--manifest", manifest], {}, root)).toMatchObject({ code: 0, stdout: "" });
  });

  it("`readers` names the test that lists the directory of a deleted file, and not of one only edited (GitLab #3330)", () => {
    const { root, manifest } = fixtureRepo();
    const parsed = parseManifest(readFileSync(manifest, "utf8"));
    parsed.tests["a.test.ts"]!.reads = [];
    parsed.tests["a.test.ts"]!.lists = [""];
    writeFileSync(manifest, JSON.stringify(parsed));
    const ask = () => cli(["readers", "data.txt", "--root", root, "--manifest", manifest], {}, root);
    expect(ask()).toMatchObject({ code: 0, stdout: "" });
    rmSync(join(root, "data.txt"));
    expect(ask()).toMatchObject({ code: 0, stdout: "a.test.ts\n" });
  });

  // GitLab #1530: a signalled `test-deps run` left its vitest workers running (PPID 1) for close to an
  // hour, because the blocking spawn it ran vitest under dies on the signal with the child still alive.
  // Only processes THIS test started are ever signalled: each fixture test records its own pids, and
  // every wait below is anchored to progress (a file appearing, the entry exiting), never to a wall
  // budget of its own; the suite's test timeout is the one deadline.
  it.each(["SIGTERM", "SIGINT"] as const)("a %s to a running `run` stops the vitest workers and the test's own children before it exits", async (signal) => {
    const fixture = signalFixture();
    writeFileSync(join(fixture.root, "a.test.ts"), holdOpenTest(fixture.pidFile));
    const run = startEntry(fixture, ["run", "--base", "HEAD", "--manifest", fixture.manifest]);
    try {
      const pids = await run.untilPids();
      expect(pids.every(alive)).toBe(true);
      process.kill(run.entry.pid!, signal);
      const result = await run.exited;
      // 128 + signal number is what a shell reports; a bare re-kill reports `signal` instead. Either is "died of the signal".
      expect(result.code === (signal === "SIGTERM" ? 143 : 130) || result.signal === signal, run.output()).toBe(true);
      while (pids.some(alive)) await sleep(25);
      expect(pids.filter(alive), "processes from the run that survived its exit").toEqual([]);
    } finally {
      run.cleanUp();
    }
  });

  // The blocking bug found in review of this change: the trace's re-run loop read the 128 + n exit of a
  // signalled vitest as "that file failed alone", then started the next file's re-run under fresh signal
  // handlers and exited 1. A signal is a stop order: no further vitest run, and the status is 128 + n.
  it("a signal during the trace's one-file re-runs stops the loop and exits 128 + n, without starting the next re-run", async () => {
    const fixture = signalFixture();
    const runs = join(fixture.root, "runs.log");
    for (const name of ["a", "b"]) writeFileSync(join(fixture.root, `${name}.test.ts`), failFirstThenHold(name, runs, fixture.pidFile));
    // The fixture's own trace config: the real tracer setup file over the fixture's two tests.
    mkdirSync(join(fixture.root, "tools"));
    writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), `export default { test: { testTimeout: 120000, setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };\n`);
    const manifestBefore = readFileSync(fixture.manifest, "utf8");
    const run = startEntry(fixture, ["--full", "--manifest", fixture.manifest]);
    try {
      const pids = await run.untilPids();
      process.kill(run.entry.pid!, "SIGTERM");
      const result = await run.exited;
      expect(result.code, run.output()).toBe(143);
      expect(run.output()).toContain("test-deps: stopped by SIGTERM; nothing was written");
      // Two files failed the full run and one was held open in its re-run, then signalled: a fourth line would be the next re-run.
      expect(readFileSync(runs, "utf8").split("\n").filter(Boolean), run.output()).toHaveLength(3);
      while (pids.some(alive)) await sleep(25);
      expect(readFileSync(fixture.manifest, "utf8"), "a signalled trace must not rewrite the manifest").toBe(manifestBefore);
    } finally {
      run.cleanUp();
    }
  });

  // GitLab #1641 criterion 2. A fixture repo does not meet the real repository's manifest controls, so the
  // "not blocked" direction is a trace that gets PAST the failed-alone gate and stops at the controls
  // (a later stage, with its own message); the blocked direction stops at the gate. The two runs differ
  // only in whether a.test.ts throws.
  it.each([
    { name: "a test that fails alone too", body: 'it("fails", () => { throw new Error("always"); });', stage: "failed alone too; a failing test's edge set is partial, so nothing was written", other: "fails its controls" },
    { name: "a passing test", body: 'it("passes", () => {});', stage: "fails its controls, so nothing was written", other: "failed alone too" },
  ])("a trace over $name stops at the expected stage", ({ body, stage, other }) => {
    const fixture = signalFixture();
    writeFileSync(join(fixture.root, "a.test.ts"), `import { it } from "vitest";\n${body}\n`);
    mkdirSync(join(fixture.root, "tools"));
    writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), `export default { test: { setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };\n`);
    const manifest = join(fixture.root, "fresh-manifest.json");
    const run = cli(["--full", "--root", fixture.root, "--manifest", manifest]);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stderr).toContain(stage);
    expect(run.stderr).not.toContain(other);
    expect(existsSync(manifest)).toBe(false);
  });

  // GitLab #2145: main's traced run ended with `exited 137 without naming a failed file` and no defect behind it.
  // The fixture test ends the vitest main process itself with `signal` on every run `killOn` names, and the fixture's
  // vitest config, which vitest evaluates in that main process, writes the command line of each run, so the retry's
  // one-worker pool is read back from the run, not from the code.
  function killFixture(signal: "SIGKILL" | "SIGTERM", killOn: "first" | "every", victim: "main" | "worker" = "main") {
    const fixture = signalFixture();
    const log = join(fixture.root, "runs.log");
    writeFileSync(join(fixture.root, "a.test.ts"), [
      'import { appendFileSync, readFileSync } from "node:fs";',
      'import { it } from "vitest";',
      'it("is ended from outside", () => {',
      `  appendFileSync(${JSON.stringify(log)}, "ran\\n");`,
      `  const runs = readFileSync(${JSON.stringify(log)}, "utf8").split("\\n").filter(Boolean).length;`,
      `  if (${killOn === "every" ? "true" : "runs === 1"}) process.kill(${victim === "worker" ? "process.pid" : "process.ppid"}, ${JSON.stringify(signal)});`,
      "});",
      "",
    ].join("\n"));
    mkdirSync(join(fixture.root, "tools"));
    const argvLog = join(fixture.root, "argv.log");
    writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), [
      'import { appendFileSync } from "node:fs";',
      `appendFileSync(${JSON.stringify(argvLog)}, process.argv.includes("--poolOptions.forks.maxForks=1") ? "one-worker\\n" : "default\\n");`,
      // No reporters here: traceRun names the worker-death reporter itself, because its --reporter flags replace a config list.
      `export default { test: { testTimeout: 120000, setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };`,
      "",
    ].join("\n"));
    const manifest = join(fixture.root, "fresh-manifest.json");
    const run = cli(["--full", "--root", fixture.root, "--manifest", manifest]);
    const runs = existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [];
    const pools = existsSync(argvLog) ? readFileSync(argvLog, "utf8").split("\n").filter(Boolean) : [];
    return { run, runs, pools, manifest };
  }

  it("a SIGKILL of the trace run with no failed test is retried once on one worker, said in the log", () => {
    const { run, runs, pools } = killFixture("SIGKILL", "first");
    expect(run.stdout).toContain("this is a memory kill and not a test result");
    expect(runs, run.stdout + run.stderr).toHaveLength(2);
    expect(pools).toEqual(["default", "one-worker"]);
    // Past the kill and the retry, the fixture stops at the manifest controls, a later stage with its own message.
    expect(run.stderr).toContain("fails its controls, so nothing was written");
    expect(run.stderr).not.toContain("without naming a failed file");
  });

  // GitLab #2145 (defect review 341-R1-1): the kernel ends the largest process, which is often a worker. vitest then
  // exits 1 on `Channel closed` and writes no report, so the exit status alone shows an ordinary failure.
  it("a worker killed from outside, with vitest exiting 1 and no failed test, is retried once on one worker", () => {
    const { run, runs, pools } = killFixture("SIGKILL", "first", "worker");
    expect(run.stdout + run.stderr).toContain("Channel closed");
    expect(run.stdout).toContain("lost a worker (exit 1 with `Channel closed`");
    expect(run.stdout).toContain("this is a memory kill and not a test result");
    expect(runs, run.stdout + run.stderr).toHaveLength(2);
    expect(pools).toEqual(["default", "one-worker"]);
    expect(run.stderr).toContain("fails its controls, so nothing was written");
    expect(run.stderr).not.toContain("without naming a failed file");
  });

  it("a worker kill that repeats fails naming the memory kill after exactly one retry", () => {
    const { run, runs, manifest } = killFixture("SIGKILL", "every", "worker");
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(runs).toHaveLength(2);
    expect(run.stderr).toContain("exited 1 (a memory kill, again after the one-worker retry) without naming a failed file");
    expect(existsSync(manifest)).toBe(false);
  });

  // GitLab #2145 (defect review 341-R2-1): src/vitest-infrastructure-errors.test.ts starts a nested vitest that kills its
  // own worker on purpose. A passing trace holding such a test must trace once and say nothing about a memory kill.
  // Half 2 (the marker belongs only to the vitest process test-deps started) is pinned by the `stripped`
  // assertion; half 1 (a worker death needs a failed status) by the next test; the "no retry" assertions here fail only
  // when both halves are reverted, because either one alone already stops the retry.
  it("a passing trace whose test runs a nested worker-killing vitest traces once, with no retry and no memory-kill line", () => {
    const fixture = signalFixture();
    const log = join(fixture.root, "runs.log");
    const envLog = join(fixture.root, "env.log");
    writeFileSync(join(fixture.root, "nested.fixture.ts"), 'import { it } from "vitest";\nit("kills its own worker", () => { process.kill(process.pid, "SIGKILL"); });\n');
    writeFileSync(join(fixture.root, "nested.vitest.config.mjs"), 'export default { test: { include: ["nested.fixture.ts"] } };\n');
    writeFileSync(join(fixture.root, "a.test.ts"), [
      'import { spawnSync } from "node:child_process";',
      'import { appendFileSync } from "node:fs";',
      'import { it } from "vitest";',
      'it("starts a nested vitest that kills its own worker on purpose", () => {',
      `  appendFileSync(${JSON.stringify(log)}, "ran\\n");`,
      `  appendFileSync(${JSON.stringify(envLog)}, process.env.HARVEY_WORKER_DEATH_MARKER === undefined ? "stripped\\n" : "inherited\\n");`,
      `  const nested = spawnSync(${JSON.stringify(join(ROOT, "node_modules", ".bin", "vitest"))}, ["run", "--config", "nested.vitest.config.mjs", "--reporter=default", "--reporter=${join(ROOT, "vitest.infrastructure-errors.ts")}"], { cwd: ${JSON.stringify(fixture.root)}, encoding: "utf8", env: process.env });`,
      '  if (nested.status === 0) throw new Error("the nested run was meant to fail: " + nested.stdout);',
      "});",
      "",
    ].join("\n"));
    mkdirSync(join(fixture.root, "tools"));
    const argvLog = join(fixture.root, "argv.log");
    writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), [
      'import { appendFileSync } from "node:fs";',
      `appendFileSync(${JSON.stringify(argvLog)}, process.argv.includes("--poolOptions.forks.maxForks=1") ? "one-worker\\n" : "default\\n");`,
      `export default { test: { testTimeout: 120000, include: ["a.test.ts"], setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };`,
      "",
    ].join("\n"));
    const run = cli(["--full", "--root", fixture.root, "--manifest", join(fixture.root, "fresh-manifest.json")]);
    expect(readFileSync(log, "utf8").split("\n").filter(Boolean), run.stdout + run.stderr).toHaveLength(1);
    expect(readFileSync(argvLog, "utf8").split("\n").filter(Boolean)).toEqual(["default"]);
    // Half 2 pinned directly: the marker variable is gone before a worker, and so any vitest it starts, can inherit it.
    expect(readFileSync(envLog, "utf8").split("\n").filter(Boolean)).toEqual(["stripped"]);
    expect(run.stdout).not.toContain("memory kill");
    expect(run.stdout).not.toContain("retrying");
    expect(run.stderr).toContain("fails its controls, so nothing was written");
  });

  // Half 1 on its own: the fixture config (evaluated in the vitest main process before any reporter strips the variable)
  // writes the marker itself, so a run that PASSES carries one. trace() must not read it as a worker death.
  it("a worker-death marker beside a passing run is not retried", () => {
    const fixture = signalFixture();
    const log = join(fixture.root, "runs.log");
    writeFileSync(join(fixture.root, "a.test.ts"), `import { appendFileSync } from "node:fs";\nimport { it } from "vitest";\nit("passes", () => { appendFileSync(${JSON.stringify(log)}, "ran\\n"); });\n`);
    mkdirSync(join(fixture.root, "tools"));
    writeFileSync(join(fixture.root, "tools", "test-deps.vitest.config.ts"), [
      'import { writeFileSync } from "node:fs";',
      'writeFileSync(process.env.HARVEY_WORKER_DEATH_MARKER!, "a marker this run did not earn");',
      `export default { test: { testTimeout: 120000, setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };`,
      "",
    ].join("\n"));
    const run = cli(["--full", "--root", fixture.root, "--manifest", join(fixture.root, "fresh-manifest.json")]);
    expect(readFileSync(log, "utf8").split("\n").filter(Boolean), run.stdout + run.stderr).toHaveLength(1);
    expect(run.stdout).not.toContain("memory kill");
    expect(run.stderr).toContain("fails its controls, so nothing was written");
  });

  it("a SIGKILL that repeats on the retry fails naming the memory kill, after exactly one retry", () => {
    const { run, runs, pools, manifest } = killFixture("SIGKILL", "every");
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(runs).toHaveLength(2);
    expect(pools).toEqual(["default", "one-worker"]);
    expect(run.stderr).toContain("exited 137 (a memory kill, again after the one-worker retry) without naming a failed file");
    expect(existsSync(manifest)).toBe(false);
  });

  it("an exit that is not 137 and names no failed test is not retried", () => {
    const { run, runs, pools } = killFixture("SIGTERM", "every");
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(runs).toHaveLength(1);
    expect(pools).toEqual(["default"]);
    expect(run.stdout).not.toContain("memory kill");
    expect(run.stderr).toContain("exited 143 without naming a failed file");
  });
});

// GitLab #3782: the main-only list, driven through `run` so what is asserted is which fixture files vitest
// executed. The fixture holds three listed paths and two unlisted tests; two listed rows and one unlisted
// row carry a marker, which normally selects a test on every change.
describe("test-deps run leaves main-only files out of pull request runs only (GitLab #3782)", () => {
  const INVENTORY = "src/source-inventory.test.ts";
  const OBSERVE = "src/cli/dry-run-observe-cli.test.ts";
  const REGISTRY = "src/cli/dry-run-registry-input-cli.test.ts";
  const LISTED = [REGISTRY, OBSERVE, INVENTORY];
  const UNLISTED = ["a.test.ts", "marked.test.ts"];
  const ALL = [...UNLISTED, ...LISTED].sort();
  const ROWS: Record<string, { reads: string[]; repo?: string[]; opaque?: string[] }> = {
    "a.test.ts": { reads: ["data.txt"] },
    "marked.test.ts": { reads: ["data.txt"], repo: ["git status"] },
    [INVENTORY]: { reads: ["inventory.txt"] },
    [OBSERVE]: { reads: ["observe.txt"], opaque: ["semgrep"] },
    [REGISTRY]: { reads: ["observe.txt"], repo: ["git diff"] },
  };

  function listedRepo(extra: typeof ROWS = {}): { root: string; manifest: string; ran: () => string[]; pr: Record<string, string>; main: Record<string, string>; run: (env: Record<string, string>, extra?: string[]) => ReturnType<typeof cli> } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-test-deps-main-only-")));
    created.push(root);
    symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
    const log = join(root, "ran.log");
    const tests = [...ALL, ...Object.keys(extra)];
    mkdirSync(join(root, "src", "cli"), { recursive: true });
    writeFileSync(join(root, ".gitignore"), "node_modules\nmanifest.json\nran.log\nevent-*.json\n.harvey-verify/\n");
    writeFileSync(join(root, "package.json"), '{ "type": "module" }\n');
    for (const data of ["data.txt", "inventory.txt", "observe.txt", "notes.txt"]) writeFileSync(join(root, data), "one\n");
    for (const test of tests) writeFileSync(join(root, test), `import { appendFileSync } from "node:fs";\nimport { it } from "vitest";\nit("records itself", () => { appendFileSync(${JSON.stringify(log)}, ${JSON.stringify(`${test}\n`)}); });\n`);
    for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]]) {
      const result = spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
      if (result.status !== 0) throw new Error(`git ${args[0]} failed: ${result.stderr}`);
    }
    const commit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
    const rows = Object.fromEntries(Object.entries({ ...ROWS, ...extra }).map(([test, edges]) => [test, { ...emptyEdges(), imports: [test], ...edges, digest: "" }]));
    const universe = new Set([".gitignore", "package.json", "data.txt", "inventory.txt", "observe.txt", "notes.txt", ...tests]);
    const manifest = join(root, "manifest.json");
    writeFileSync(manifest, manifestJson(buildManifest(rows, root, universe, "fixture", commit)));
    const event = (name: string, extra: Record<string, unknown>): string => {
      const path = join(root, `event-${name}.json`);
      writeFileSync(path, JSON.stringify({ repository: { default_branch: "main" }, ...extra }));
      return path;
    };
    const pr = { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/1/merge", GITHUB_EVENT_PATH: event("pr", { pull_request: { base: { sha: commit } } }) };
    const main = { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_EVENT_PATH: event("push", {}) };
    const ran = (): string[] => (existsSync(log) ? [...new Set(readFileSync(log, "utf8").split("\n").filter(Boolean))].sort() : []);
    const run = (env: Record<string, string>, extra: string[] = []): ReturnType<typeof cli> => {
      rmSync(log, { force: true });
      return cli(["run", "--root", root, "--manifest", manifest, ...extra], env, root);
    };
    return { root, manifest, ran, pr, main, run };
  }

  const leftOut = (stdout: string): string[] => [...stdout.matchAll(/^test selection: left out on this pull request run: (\S+) \(/gm)].map((m) => m[1]!).sort();
  const touch = (root: string, ...paths: string[]): void => { for (const path of paths) appendFileSync(join(root, path), "// changed\n"); };

  it("a FULL pull request run on an unrelated change runs every test but the listed ones, naming each", () => {
    const f = listedRepo();
    touch(f.root, "notes.txt");
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(result.stdout).toContain("test selection: FULL: notes.txt changed and no light-suite test depends on it");
    expect(f.ran(), result.stdout).toEqual(UNLISTED);
    expect(leftOut(result.stdout)).toEqual([...LISTED].sort());
  });

  it("a FULL pull request run still runs a listed file whose input the change touches, or that the change edits", () => {
    const f = listedRepo();
    touch(f.root, "notes.txt");
    touch(f.root, "inventory.txt", OBSERVE);
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toEqual([...UNLISTED, INVENTORY, OBSERVE].sort());
    expect(result.stdout).toContain(`test selection: main-only file runs: ${INVENTORY} (this change touches inventory.txt (read at runtime))`);
    expect(result.stdout).toContain(`test selection: main-only file runs: ${OBSERVE} (this change touches ${OBSERVE} (the test file itself))`);
    expect(leftOut(result.stdout)).toEqual([REGISTRY]);
  });

  it.each(["pnpm-lock.yaml", "vitest.config.ts"])("a pull request run that changes %s runs every listed file, naming the path", (path) => {
    const f = listedRepo();
    writeFileSync(join(f.root, path), "export default {};\n");
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toEqual(ALL);
    expect(leftOut(result.stdout)).toEqual([]);
    for (const test of LISTED) expect(result.stdout).toContain(`test selection: main-only file runs: ${test} (this change touches ${path} (`);
  });

  it("an ALWAYS_FULL path that only main changed does not by itself run the listed files", () => {
    const f = listedRepo();
    writeFileSync(join(f.root, "package.json"), '{ "type": "module", "private": true }\n');
    for (const args of [["commit", "-qam", "main moved"]]) spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: f.root });
    const moved = spawnSync("git", ["rev-parse", "HEAD"], { cwd: f.root, encoding: "utf8" }).stdout.trim();
    writeFileSync(f.pr.GITHUB_EVENT_PATH!, JSON.stringify({ repository: { default_branch: "main" }, pull_request: { base: { sha: moved } } }));
    touch(f.root, "notes.txt");
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toEqual(UNLISTED);
    expect(leftOut(result.stdout)).toEqual([...LISTED].sort());
  });

  it("a selecting pull request run is not forced to a listed file by its marker, and still is to an unlisted one", () => {
    const f = listedRepo();
    touch(f.root, "data.txt");
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toEqual(UNLISTED);
    expect(leftOut(result.stdout)).toEqual([REGISTRY, OBSERVE].sort());
    touch(f.root, "observe.txt");
    const changed = f.run(f.pr);
    expect(f.ran(), changed.stdout).toEqual([...UNLISTED, OBSERVE, REGISTRY].sort());
    expect(leftOut(changed.stdout)).toEqual([]);
  });

  // GitLab #3782: a file with a declared marker, through `run`: what vitest executed on each kind of run.
  const DECLARED = "src/cli/args-positional-ratchet.test.ts";
  const declaredRow = (repo: string[]): typeof ROWS => ({ [DECLARED]: { reads: ["inventory.txt"], repo } });

  it("a pull request run leaves a declared file out until a recorded input of it changes", () => {
    const f = listedRepo(declaredRow(["git status"]));
    touch(f.root, "data.txt");
    const unrelated = f.run(f.pr);
    expect(unrelated.code, unrelated.stdout + unrelated.stderr).toBe(0);
    expect(f.ran(), unrelated.stdout).toEqual(UNLISTED);
    expect(unrelated.stdout).toContain(`test selection: left out on this pull request run: ${DECLARED} (declared inputs, GitLab #3782`);
    touch(f.root, "inventory.txt");
    const changed = f.run(f.pr);
    expect(f.ran(), changed.stdout).toEqual([...UNLISTED, DECLARED, INVENTORY].sort());
    expect(changed.stdout).not.toContain(`left out on this pull request run: ${DECLARED}`);
  });

  it("a pull request run keeps a declared file whose row carries a marker its declaration does not name", () => {
    const f = listedRepo(declaredRow(["git log", "git status"]));
    touch(f.root, "data.txt");
    const result = f.run(f.pr);
    expect(f.ran(), result.stdout).toEqual([...UNLISTED, DECLARED].sort());
    expect(result.stdout).toContain(`test selection: declared file runs: ${DECLARED} (its row carries \`git log\`, which its declaration`);
  });

  it("a local selecting run is not a pull request run, so a declared file's marker still selects it", () => {
    const f = listedRepo(declaredRow(["git status"]));
    touch(f.root, "data.txt");
    const result = f.run({}, ["--base", "HEAD"]);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toContain(DECLARED);
    expect(result.stdout).not.toContain("left out on this pull request run");
  });

  it("a push run of main runs every listed file, under the tracer that publishes the manifest", () => {
    const f = listedRepo();
    mkdirSync(join(f.root, "tools"));
    writeFileSync(join(f.root, "tools", "test-deps.vitest.config.ts"), `export default { test: { setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };\n`);
    touch(f.root, "notes.txt");
    const result = f.run(f.main);
    expect(result.stdout, result.stderr).toContain("test selection: FULL: pipeline on the default branch main");
    expect(f.ran(), result.stdout + result.stderr).toEqual(ALL);
    expect(leftOut(result.stdout)).toEqual([]);
    // The fixture is not this repository, so the trace stops at the manifest controls after running the suite.
    expect(result.stderr).toContain("fails its controls");
  });

  it.each([
    ["a local run against a base", (): Record<string, string> => ({}), ["--base", "HEAD"]],
    ["a manual run of another branch", (pr: Record<string, string>): Record<string, string> => ({ ...pr, GITHUB_EVENT_NAME: "workflow_dispatch", HARVEY_TEST_SELECTION_BASE: "HEAD" }), []],
    ["a rerun of a pull request run", (pr: Record<string, string>): Record<string, string> => ({ ...pr, GITHUB_RUN_ATTEMPT: "2" }), []],
  ] as const)("%s runs every listed file", (_name, env, extra) => {
    const f = listedRepo();
    touch(f.root, "notes.txt");
    const result = f.run(env(f.pr), [...extra]);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(f.ran(), result.stdout).toEqual(ALL);
    expect(leftOut(result.stdout)).toEqual([]);
  });

  it("a pull request run with no manifest to read runs every listed file", () => {
    const f = listedRepo();
    rmSync(f.manifest);
    const result = f.run(f.pr);
    expect(result.code, result.stdout + result.stderr).toBe(0);
    expect(result.stdout).toContain("manifest.json is missing");
    expect(f.ran(), result.stdout).toEqual(ALL);
    expect(leftOut(result.stdout)).toEqual([]);
  });
});

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

/** A fixture repo reached through its realpath: vitest resolves its root through /var -> /private/var, so a file filter spelled with the unresolved path matches nothing. */
function signalFixture(): { root: string; manifest: string; pidFile: string } {
  const fixture = fixtureRepo();
  const root = realpathSync(fixture.root);
  // The fixture tests hold a worker open until signalled; vitest's own 5 s default would end them first on a slow host.
  writeFileSync(join(root, "vitest.config.mjs"), "export default { test: { testTimeout: 120000 } };\n");
  return { root, manifest: fixture.manifest, pidFile: join(root, "pids.json") };
}

/** Publishes the recorded pids through a temp file and a rename, so the reader never parses half a file. */
const publishPids = (pidFile: string, expression: string): string =>
  `  writeFileSync(${JSON.stringify(`${pidFile}.tmp`)}, JSON.stringify(${expression}));\n  renameSync(${JSON.stringify(`${pidFile}.tmp`)}, ${JSON.stringify(pidFile)});`;

function holdOpenTest(pidFile: string): string {
  return [
    'import { spawn } from "node:child_process";',
    'import { renameSync, writeFileSync } from "node:fs";',
    'import { it } from "vitest";',
    'it("holds a worker and a child open", async () => {',
    '  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });',
    publishPids(pidFile, "[process.pid, process.ppid, child.pid]"),
    "  await new Promise((resolve) => setTimeout(resolve, 120000));",
    "});",
    "",
  ].join("\n");
}

/** Fails in the first (whole-suite) run and holds open in the re-run, told apart by how often the shared log already names it. */
function failFirstThenHold(name: string, runs: string, pidFile: string): string {
  return [
    'import { appendFileSync, readFileSync, renameSync, writeFileSync } from "node:fs";',
    'import { it } from "vitest";',
    `it(${JSON.stringify(name)}, async () => {`,
    `  appendFileSync(${JSON.stringify(runs)}, ${JSON.stringify(`${name}\n`)});`,
    `  const seen = readFileSync(${JSON.stringify(runs)}, "utf8").split("\\n").filter((line) => line === ${JSON.stringify(name)}).length;`,
    '  if (seen === 1) throw new Error("fails under the whole-suite run");',
    publishPids(pidFile, "[process.pid, process.ppid]"),
    "  await new Promise((resolve) => setTimeout(resolve, 120000));",
    "});",
    "",
  ].join("\n");
}

/** The CLI through the guarded launcher in its own process group, so a signal reaches only the launcher, the way a supervisor signals an entry point. */
function startEntry(fixture: { root: string; pidFile: string }, args: string[]) {
  // GitLab #2722 (521-R1-1): on a GitHub push of main an inherited run context made this `run` trace and publish.
  const entry = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args, "--root", fixture.root], { cwd: fixture.root, env: cleanCiEnv(), stdio: ["ignore", "pipe", "pipe"], detached: true });
  let out = "";
  let done = false;
  entry.stdout!.on("data", (chunk: Buffer) => { out += chunk; });
  entry.stderr!.on("data", (chunk: Buffer) => { out += chunk; });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit) => entry.on("exit", (code, signal) => { done = true; resolveExit({ code, signal }); }));
  let pids: number[] = [];
  return {
    entry,
    exited,
    output: () => out,
    /** Waits for the fixture test to publish its pids, or for the entry to exit first (then fails with what it printed). */
    async untilPids(): Promise<number[]> {
      while (!existsSync(fixture.pidFile) && !done) await sleep(25);
      expect(existsSync(fixture.pidFile), `the fixture test never started; the run printed: ${out}`).toBe(true);
      pids = JSON.parse(readFileSync(fixture.pidFile, "utf8")) as number[];
      return pids;
    },
    /** Everything this test started: the launcher's group, the vitest group (its leader is the worker's parent) and each recorded pid. */
    cleanUp(): void {
      for (const target of [-entry.pid!, ...((pids[1] ?? 0) > 1 ? [-pids[1]!] : []), ...pids.filter((pid) => pid > 1)]) { try { process.kill(target, "SIGKILL"); } catch { /* already gone */ } }
    },
  };
}
