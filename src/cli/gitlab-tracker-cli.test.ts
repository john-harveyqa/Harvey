// #1383: the epic publisher and the finding filer reach a GitLab project through the shipped CLIs.
// The factory's unit test does not prove the CLI flag, env contract and adapter agree, so each case
// spawns the real entry point against a loopback fixture standing in for GitLab.
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createWorkspace, loadSession, readDraft, saveSession, writeDraft, writeFile } from "../epic-builder/workspace.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const TOKEN = "gitlab-fixture-token";
const ISSUES = "/api/v4/projects/fixture%2Frepo/issues";

interface Issue { iid: number; web_url: string; description: string; labels: string[]; weight?: number }

let server: Server;
let baseUrl: string;
let issues: Map<number, Issue>;
let uploads: number;
let badAuth: number;
let scratch: string;

beforeEach(async () => {
  issues = new Map();
  uploads = 0;
  badAuth = 0;
  scratch = mkdtempSync(join(tmpdir(), "harvey-gitlab-cli-"));
  server = createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => { raw += chunk; });
    req.on("end", () => {
      if (req.headers.authorization !== `Bearer ${TOKEN}`) badAuth++;
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const send = (data: unknown, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(data)); };
      if (req.method === "POST" && url.pathname === "/api/v4/projects/fixture%2Frepo/uploads") { uploads++; send({ full_path: "/-/project/1/uploads/h/brief.md" }, 201); return; }
      if (url.pathname === ISSUES && req.method === "GET") {
        const needle = url.searchParams.get("search") ?? "";
        send([...issues.values()].filter((issue) => issue.description.includes(needle)));
        return;
      }
      if (url.pathname === ISSUES && req.method === "POST") {
        const iid = issues.size + 1;
        const issue: Issue = { iid, web_url: `${baseUrl.replace(/\/api\/v4$/, "")}/fixture/repo/-/issues/${iid}`, description: JSON.parse(raw).description, labels: [] };
        issues.set(iid, issue);
        send(issue, 201);
        return;
      }
      const one = url.pathname.match(new RegExp(`^${ISSUES}/(\\d+)$`));
      const issue = one ? issues.get(Number(one[1])) : undefined;
      if (issue && req.method === "GET") { send(issue); return; }
      if (issue && req.method === "PUT") {
        const patch = JSON.parse(raw) as { description?: string; labels?: string; weight?: number };
        if (patch.description !== undefined) issue.description = patch.description;
        if (patch.labels !== undefined) issue.labels = patch.labels.split(",").filter(Boolean);
        if (patch.weight !== undefined) issue.weight = patch.weight;
        send(issue);
        return;
      }
      send({ message: `unexpected ${req.method} ${url.pathname}` }, 500);
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("GitLab fixture did not bind");
  baseUrl = `http://127.0.0.1:${address.port}/api/v4`;
});

afterEach(async () => {
  await new Promise<void>((done, reject) => server.close((error) => error ? reject(error) : done()));
  rmSync(scratch, { recursive: true, force: true });
});

function run(script: string, args: string[], cwd: string): Promise<{ out: string; code: number }> {
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, ["--import", join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), join(REPO_ROOT, script), ...args], {
      cwd,
      env: {
        ...process.env,
        GITLAB_TOKEN: TOKEN, GITLAB_PROJECT_ID: "fixture/repo", GITLAB_BASE_URL: baseUrl,
        // A GitLab run must not need, and must not silently fall back to, GitHub credentials.
        GITHUB_TOKEN: "", GITHUB_OWNER: "", GITHUB_REPO: "",
      },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 30_000,
    });
    let out = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    child.once("error", reject);
    child.once("close", (code) => done({ out, code: code ?? 1 }));
  });
}

describe("GitLab tracker through the shipped CLIs (#1383)", () => {
  it("epic publish --tracker gitlab creates the epic and story issues, links them, and is idempotent", async () => {
    const { dir, slug, session } = createWorkspace(scratch, "GitLab publish");
    writeDraft(dir, "epic.md", { data: { kind: "epic", title: "GitLab epic", status: "accepted" }, body: "# Epic\n" });
    writeDraft(dir, "stories/01-story.md", { data: { kind: "story", sequence: 1, title: "GitLab story", status: "accepted", sizing: "M", dependsOn: [] }, body: "# Story\n" });
    writeFile(dir, "briefs/01-story.brief.md", "# Implementation brief\n");
    session.state = "publish";
    session.stories = [{ file: "stories/01-story.md", status: "accepted", revisions: 0 }];
    saveSession(dir, session);

    const first = await run("src/cli/epic.ts", ["publish", slug, "--tracker", "gitlab"], scratch);
    expect(first.code, first.out).toBe(0);
    expect(issues.size).toBe(2);
    expect(issues.get(1)?.description).toContain("- [ ] #2 ");
    expect(issues.get(2)?.labels).toEqual(["story", "size:M"]);
    expect(uploads).toBe(1);
    expect(readDraft(dir, "stories/01-story.md").data.brief).toContain("/-/project/1/uploads/h/brief.md");
    expect(loadSession(dir)?.state).toBe("done");

    const second = await run("src/cli/epic.ts", ["publish", slug, "--tracker", "gitlab"], scratch);
    expect(second.code, second.out).toBe(0);
    expect(issues.size).toBe(2);
    expect(badAuth).toBe(0);
  });

  it("epic publish with GitLab selected fails loudly when only GitHub credentials exist", async () => {
    const { dir, slug, session } = createWorkspace(scratch, "GitLab missing token");
    writeDraft(dir, "epic.md", { data: { kind: "epic", title: "E", status: "accepted" }, body: "# Epic\n" });
    session.state = "publish";
    saveSession(dir, session);
    const child = spawn(process.execPath, ["--import", join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), join(REPO_ROOT, "src/cli/epic.ts"), "publish", slug, "--tracker", "gitlab"], {
      cwd: scratch, env: { ...process.env, GITLAB_TOKEN: "", GITHUB_TOKEN: "x", GITHUB_OWNER: "o", GITHUB_REPO: "r" }, stdio: ["ignore", "ignore", "pipe"],
    });
    let err = "";
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { err += chunk; });
    const code = await new Promise<number | null>((done) => child.once("close", done));
    expect(code).toBe(1);
    expect(err).toContain("GITLAB_TOKEN is required");
    expect(issues.size).toBe(0);
  });

  it("epic publish refuses an unknown --tracker even on a dry run, so a preview never names a tracker publish cannot reach", async () => {
    const { dir, slug, session } = createWorkspace(scratch, "Unknown tracker");
    writeDraft(dir, "epic.md", { data: { kind: "epic", title: "E", status: "accepted" }, body: "# Epic\n" });
    session.state = "publish";
    saveSession(dir, session);
    const result = await run("src/cli/epic.ts", ["publish", slug, "--tracker", "gitlabb", "--dry-run"], scratch);
    expect(result.code).toBe(1);
    expect(result.out).toContain("usage: epic publish");
    expect(loadSession(dir)?.state).toBe("publish");
  });

  it("file-findings --tracker gitlab files each finding once and skips it on re-run", async () => {
    const target = join(scratch, "client");
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "src/a.ts"), "export const answer = 42;\n");
    const finding = {
      id: "F-1", title: "Missing tenant filter", severity: "High", confidence: "Confirmed", category: "Correctness",
      taxonomy: "M5 — Alias identity", status: "Open", evidence: "query lacks tenant scope", impact: "cross-tenant read",
      fix: "add the filter", precisionTier: "high", value: 3, ease: 3, safety: 3, location: "src/a.ts:1",
    };
    const input = join(scratch, "findings.json");
    writeFileSync(input, JSON.stringify({ findings: [finding] }));
    const output = join(scratch, "result.json");
    const args = [input, "--target", target, "--tracker", "gitlab", "--grouping", "flat", "--connected", "--confirm", "--interval", "0", "--max-retries", "0", "--out", output];

    const first = await run("src/cli/file-findings.ts", args, REPO_ROOT);
    expect(first.code, first.out).toBe(0);
    expect(JSON.parse(readFileSync(output, "utf8")).created).toHaveLength(1);
    expect(issues.size).toBe(1);
    expect([...issues.values()][0]!.description).toMatch(/<!-- harvey-finding:[0-9a-f]+ -->/);

    const second = await run("src/cli/file-findings.ts", args, REPO_ROOT);
    expect(second.code, second.out).toBe(0);
    expect(issues.size).toBe(1);
    expect(JSON.parse(readFileSync(output, "utf8")).skipped).toHaveLength(1);
    expect(badAuth).toBe(0);
  });
});
