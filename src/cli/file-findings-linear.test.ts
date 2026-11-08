// #1760: file-findings reaches the Linear adapter through the shipped CLI. A unit test of
// LinearTracker does not prove the --tracker flag, env contract and adapter agree, so this spawns
// the real entry point against a loopback GraphQL fixture. (Dry-run never builds a tracker, so the
// seam is only crossed with --confirm; nothing here can touch api.linear.app.)
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TRACKER_INTAKE } from "../trackers/scoped-tokens.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const KEY = "lin_api_fixture_key";
const TEAM = "team-fixture";
const dir = mkdtempSync(join(tmpdir(), "harvey-file-findings-linear-"));
const target = join(dir, "client-checkout");
const findingsPath = join(dir, "findings.json");

let server: Server;
let apiUrl: string;
let badAuth = 0;
let creates: { title: string; teamId: string; description: string }[] = [];

function runCli(args: string[], env: Record<string, string>): Promise<{ out: string; code: number }> {
  return new Promise((done, reject) => {
    const child = spawn("node", ["--import", "tsx", join(REPO_ROOT, "src/cli/file-findings.ts"), ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, LINEAR_API_KEY: "", LINEAR_TEAM_ID: "", LINEAR_API_URL: "", ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    child.once("error", reject);
    child.once("close", (code) => done({ out, code: code ?? 1 }));
  });
}

beforeAll(async () => {
  mkdirSync(join(target, "src"), { recursive: true });
  writeFileSync(join(target, "src/a.ts"), "export const answer = 42;\n");
  writeFileSync(findingsPath, JSON.stringify({ findings: [{
    id: "F-LIN", title: "Linear fixture finding", severity: "High", confidence: "Confirmed", category: "Correctness",
    taxonomy: "M5 — Alias identity", status: "Open", evidence: "e", impact: "i", fix: "f", precisionTier: "high",
    value: 3, ease: 3, safety: 3, location: "src/a.ts:1",
  }] }));

  server = createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => { raw += chunk; });
    req.on("end", () => {
      if (req.headers.authorization !== KEY) badAuth++;
      const { query, variables } = JSON.parse(raw) as { query: string; variables: { input: { title: string; teamId: string; description: string } } };
      const send = (data: unknown) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ data })); };
      if (query.includes("issueCreate")) {
        creates.push(variables.input);
        send({ issueCreate: { success: true, issue: { id: `id-${creates.length}`, url: `https://linear.example/issue/${creates.length}` } } });
      } else if (query.includes("issues(filter")) {
        send({ issues: { nodes: [], pageInfo: { hasNextPage: false } } });
      } else if (query.includes("labels(first: 250) { nodes { id name } }")) {
        send({ team: { labels: { nodes: [{ id: "lbl-1", name: "harvey" }] } } });
      } else if (query.includes("issueLabelCreate")) {
        send({ issueLabelCreate: { success: true, issueLabel: { id: "lbl-new" } } });
      } else if (query.includes("issueUpdate")) {
        send({ issueUpdate: { success: true } });
      } else if (query.includes("issue(id")) {
        send({ issue: { description: "", labels: { nodes: [], pageInfo: { hasNextPage: false } } } });
      } else {
        res.writeHead(500); res.end(`unexpected ${query}`);
      }
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Linear fixture did not bind");
  apiUrl = `http://127.0.0.1:${address.port}/graphql`;
});

afterAll(async () => {
  await new Promise<void>((done, reject) => server.close((e) => e ? reject(e) : done()));
  rmSync(dir, { recursive: true, force: true });
});

describe("file-findings --tracker linear (#1760)", () => {
  it("files the plan through the Linear adapter with the documented env contract", async () => {
    creates = []; badAuth = 0;
    const output = join(dir, "linear-result.json");
    const result = await runCli([findingsPath, "--target", target, "--tracker", "linear", "--grouping", "flat", "--connected", "--confirm", "--interval", "0", "--max-retries", "0", "--out", output],
      { LINEAR_API_KEY: KEY, LINEAR_TEAM_ID: TEAM, LINEAR_API_URL: apiUrl });
    expect(result.code, result.out).toBe(0);
    expect(creates).toHaveLength(1);
    expect(creates[0]).toMatchObject({ teamId: TEAM, title: expect.stringContaining("Linear fixture finding") });
    expect(creates[0]!.description).toMatch(/<!-- harvey-finding:[0-9a-f]+ -->/);
    expect(badAuth).toBe(0);
    expect(JSON.parse(readFileSync(output, "utf8")).created).toHaveLength(1);
  });

  it("names the missing token variable instead of reporting an unknown tracker", async () => {
    const result = await runCli([findingsPath, "--target", target, "--tracker", "linear", "--connected", "--confirm", "--out", join(dir, "x.json")], {});
    expect(result.code).toBe(1);
    expect(result.out).toContain("LINEAR_API_KEY is required");
  });

  // Class guard: every tracker the intake documents must be dispatchable by the CLI.
  it.each(Object.keys(TRACKER_INTAKE))("the CLI recognises documented tracker %s", async (kind) => {
    const result = await runCli([findingsPath, "--target", target, "--tracker", kind, "--connected", "--confirm", "--out", join(dir, "y.json")],
      { GITHUB_TOKEN: "", GITLAB_TOKEN: "", JIRA_BASE_URL: "", AZURE_ORG_URL: "" });
    expect(result.out).not.toContain("unknown --tracker");
    expect(result.out).toContain("is required to file tickets");
  });
});
