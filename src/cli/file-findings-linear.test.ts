// #1760: file-findings reaches the Linear adapter through the shipped CLI. A unit test of
// LinearTracker does not prove the --tracker flag, env contract and adapter agree, so this spawns
// the real entry point against a loopback GraphQL fixture. (Dry-run never builds a tracker, so the
// seam is only crossed with --confirm.) GitLab #1826 adds fix-verify's write-back on the same
// fixture, since both CLIs now build their tracker from src/trackers/from-env.ts.
//
// GitLab #1827: every child runs with a preload that replaces fetch and exits (code 97) on the first
// request to any origin other than the loopback stub, so a CLI that stopped honouring LINEAR_API_URL
// fails here before its first request instead of sending the fixture key to api.linear.app.
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TRACKER_INTAKE } from "../trackers/scoped-tokens.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const KEY = "lin_api_fixture_key";
const TEAM = "team-fixture";
const dir = mkdtempSync(join(tmpdir(), "harvey-file-findings-linear-"));
const target = join(dir, "client-checkout");
const findingsPath = join(dir, "findings.json");
const verifyFindingsPath = join(dir, "verify-findings.json");
const fetchGuardPath = join(dir, "stub-only-fetch.mjs");
const REFUSED_EXIT = 97;

let server: Server;
let decoy: Server;
let apiUrl: string;
let stubOrigin: string;
let decoyUrl: string;
let decoyHits = 0;
let badAuth = 0;
let creates: { title: string; teamId: string; description: string }[] = [];
// fix-verify write-back: whether a ticket carrying the looked-up marker exists, and what was done to it.
let ticketExists = false;
let writebackOps: string[] = [];

function runCli(args: string[], env: Record<string, string>, cli = "src/cli/file-findings.ts"): Promise<{ out: string; code: number }> {
  return new Promise((done, reject) => {
    const child = spawn("node", ["--import", pathToFileURL(fetchGuardPath).href, "--import", "tsx", join(REPO_ROOT, cli), ...args], {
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

  // An M5 "Unused parameter" row whose parameter IS used in the target: fix-verify scores it resolved
  // with no external binary, so a ticket close is planned (the src/cli/fix-verify-cli.test.ts fixture).
  mkdirSync(join(target, "app/api/x"), { recursive: true });
  writeFileSync(join(target, "app/api/x/route.ts"), "export async function GET(request: Request) {\n  return new Response(request.url);\n}\n");
  writeFileSync(verifyFindingsPath, JSON.stringify({
    meta: {
      client: "Acme", subtitle: "Fix verification", date: "2026-07-31", commit: "abc1234", auditor: "Harvey",
      confidential: true, overallHealth: 8, tenantIsolation: "n/a", authModel: "n/a", headline: "n/a",
      scope: "n/a", methodology: "n/a", outOfScope: "n/a",
    },
    findings: [{
      id: "F-01", title: "Unused parameter", severity: "Low", confidence: "Confirmed", category: "Slop / dead code",
      taxonomy: "M5 — Unused parameter", location: "app/api/x/route.ts:1", status: "Open",
      evidence: "the `request` parameter is never read", impact: "dead surface area", fix: "drop the parameter",
      precisionTier: "high", value: 3, ease: 3, safety: 3,
    }],
  }));

  server = createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => { raw += chunk; });
    req.on("end", () => {
      if (req.headers.authorization !== KEY) badAuth++;
      const { query, variables } = JSON.parse(raw) as { query: string; variables: { input: { title: string; teamId: string; description: string }; marker?: string } };
      const send = (data: unknown) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ data })); };
      if (query.includes("issueCreate")) {
        creates.push(variables.input);
        send({ issueCreate: { success: true, issue: { id: `id-${creates.length}`, url: `https://linear.example/issue/${creates.length}` } } });
      } else if (query.includes("issues(filter")) {
        const nodes = ticketExists ? [{ id: "LIN-1", url: "https://linear.example/issue/LIN-1", description: `ticket\n${variables.marker}`, team: { id: TEAM } }] : [];
        send({ issues: { nodes, pageInfo: { hasNextPage: false } } });
      } else if (query.includes("comments(first")) {
        send({ issue: { comments: { nodes: [], pageInfo: { hasNextPage: false } } } });
      } else if (query.includes("commentCreate")) {
        writebackOps.push("comment");
        send({ commentCreate: { success: true, comment: { url: "https://linear.example/comment/1" } } });
      } else if (query.includes("states(first")) {
        send({ team: { states: { nodes: [{ id: "st-done", name: "Done", type: "completed" }] } } });
      } else if (query.includes("labels(first: 250) { nodes { id name } }")) {
        send({ team: { labels: { nodes: [{ id: "lbl-1", name: "harvey" }] } } });
      } else if (query.includes("issueLabelCreate")) {
        send({ issueLabelCreate: { success: true, issueLabel: { id: "lbl-new" } } });
      } else if (query.includes("issueUpdate")) {
        writebackOps.push("update");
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
  stubOrigin = `http://127.0.0.1:${address.port}`;
  apiUrl = `${stubOrigin}/graphql`;

  // A second loopback server standing in for "an endpoint that is not the stub", so the guard is
  // shown to refuse without any request leaving the host.
  decoy = createServer((_req, res) => { decoyHits++; res.writeHead(500); res.end(); });
  await new Promise<void>((done) => decoy.listen(0, "127.0.0.1", done));
  const decoyAddress = decoy.address();
  if (!decoyAddress || typeof decoyAddress === "string") throw new Error("decoy did not bind");
  decoyUrl = `http://127.0.0.1:${decoyAddress.port}/graphql`;

  writeFileSync(fetchGuardPath, [
    `const stub = ${JSON.stringify(stubOrigin)};`,
    "const real = globalThis.fetch;",
    "globalThis.fetch = (input, init) => {",
    "  const origin = new URL(input instanceof Request ? input.url : String(input)).origin;",
    `  if (origin !== stub) { process.stderr.write("REFUSED: request to " + origin + " is not the loopback stub\\n"); process.exit(${REFUSED_EXIT}); }`,
    "  return real(input, init);",
    "};",
    "",
  ].join("\n"));
});

afterAll(async () => {
  await new Promise<void>((done, reject) => server.close((e) => e ? reject(e) : done()));
  await new Promise<void>((done, reject) => decoy.close((e) => e ? reject(e) : done()));
  rmSync(dir, { recursive: true, force: true });
});

describe("file-findings --tracker linear (#1760)", () => {
  it("files the plan through the Linear adapter with the documented env contract", async () => {
    creates = []; badAuth = 0; ticketExists = false;
    const output = join(dir, "linear-result.json");
    const result = await runCli([findingsPath, "--target", target, "--tracker", "linear", "--grouping", "flat", "--connected", "--confirm", "--interval", "0", "--max-retries", "0", "--out", output],
      { LINEAR_API_KEY: KEY, LINEAR_TEAM_ID: TEAM, LINEAR_API_URL: apiUrl });
    expect(result.code, result.out).toBe(0);
    // GitLab #1827 criterion 2: where the token goes, scheme and host only, before the first request.
    expect(result.out.split("\n")[0]).toBe(`Filing to ${stubOrigin}`);
    expect(result.out).not.toContain(KEY);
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

  // GitLab #1827 criterion 4: the guard itself. LINEAR_API_URL names a loopback server that is not
  // the stub; the child must stop at its first request, and that server must see none.
  it("the fetch guard stops a run whose resolved endpoint is not the stub before any request", async () => {
    creates = []; decoyHits = 0;
    const result = await runCli([findingsPath, "--target", target, "--tracker", "linear", "--grouping", "flat", "--connected", "--confirm", "--out", join(dir, "decoy.json")],
      { LINEAR_API_KEY: KEY, LINEAR_TEAM_ID: TEAM, LINEAR_API_URL: decoyUrl });
    expect(result.code, result.out).toBe(REFUSED_EXIT);
    expect(result.out).toContain("is not the loopback stub");
    expect(decoyHits).toBe(0);
    expect(creates).toHaveLength(0);
  });

  it("refuses a cleartext LINEAR_API_URL to a remote host before any request", async () => {
    const result = await runCli([findingsPath, "--target", target, "--tracker", "linear", "--connected", "--confirm", "--out", join(dir, "http.json")],
      { LINEAR_API_KEY: KEY, LINEAR_TEAM_ID: TEAM, LINEAR_API_URL: "http://linear.example.invalid/graphql" });
    expect(result.code).toBe(1);
    expect(result.out).toContain("LINEAR_API_URL must be an https URL");
    expect(result.out).not.toContain("REFUSED");
    expect(result.out).not.toContain("Filing to");
  });
});

// GitLab #1826 criterion 4: fix-verify's write-back honours LINEAR_API_URL. It used to build the
// Linear adapter without it, so a run that filed through a fixture closed tickets at api.linear.app.
describe("fix-verify --tracker linear writes back through LINEAR_API_URL (GitLab #1826)", () => {
  it("closes the resolved finding's ticket at the stub and says where it is filing first", async () => {
    ticketExists = true; writebackOps = []; badAuth = 0;
    const out = join(dir, "fix-verify.json");
    const result = await runCli([verifyFindingsPath, "--target", target, "--tracker", "linear", "--confirm", "--out", out],
      { LINEAR_API_KEY: KEY, LINEAR_TEAM_ID: TEAM, LINEAR_API_URL: apiUrl }, "src/cli/fix-verify.ts");
    ticketExists = false;
    expect(result.code, result.out).toBe(0);
    expect(result.out).toContain("resolved 1");
    expect(result.out).toContain(`Filing to ${stubOrigin}`);
    expect(result.out.indexOf(`Filing to ${stubOrigin}`)).toBeLessThan(result.out.indexOf("Write-back:"));
    expect(result.out).toContain("Write-back: closed 1, reopened 0, failed 0.");
    expect(result.out).not.toContain(KEY);
    expect(writebackOps).toEqual(["comment", "update"]);
    expect(badAuth).toBe(0);
  });
});

// GitLab #1826 criterion 2: every tracker the intake documents must be dispatchable by BOTH CLIs, and
// a blank credential must be named, not reported as an unknown tracker. fix-verify builds its tracker
// only when a write-back is planned, so it runs on the resolved fixture above.
const BLANK = { GITHUB_TOKEN: "", GITLAB_TOKEN: "", JIRA_BASE_URL: "", AZURE_ORG_URL: "" };
describe.each([
  { cli: "src/cli/file-findings.ts", args: [findingsPath, "--target", target, "--connected"], message: "is required to file tickets" },
  { cli: "src/cli/fix-verify.ts", args: [verifyFindingsPath, "--target", target], message: "is required for ticket write-back" },
])("$cli recognises every documented tracker", ({ cli, args, message }) => {
  it.each(Object.keys(TRACKER_INTAKE))("%s: a blank credential is named, not an unknown tracker", async (kind) => {
    const result = await runCli([...args, "--tracker", kind, "--confirm", "--out", join(dir, `blank-${kind}.json`)], BLANK, cli);
    expect(result.code).toBe(1);
    expect(result.out).not.toMatch(/unknown (--)?tracker/);
    expect(result.out).toContain(message);
  });
});
