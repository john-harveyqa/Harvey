// GitLab #3481 (the third leak of its class, after #2977 and #3432): no M2 finding or row carries a folder of the operator's
// machine. It is not written finding by finding: the real live stand-up runs over an audited tree reached through a link,
// every folder name above the tree carries one marker, and no document delivered from the run may hold the marker anywhere.
// The probe children are stand-ins that quote back whatever Harvey wrote into their input files, as the race, business-logic
// and webhook suites quote a target's provenance into their coverage rows, so a path Harvey hands a probe is seen too.
// Not covered: what a real child, the app under audit or a tool prints (GitLab #3432's rewriting and its tests), the Prisma
// path, the connected and external tiers, and a branch these layouts do not reach.
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { readRepoLayout, runMultiProjectDynamicValidation } from "./dynamic-validate.js";
import type { Finding, ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { routeTextRewrite, withheldPathIds } from "./pentest/app-behavior-seeds.js";
import type { DiscoveredRoute } from "./pentest/discovery.js";
import { createLiveStandUp } from "./pentest/live-standup.js";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { assessPrismaStandUp, readPrismaLayout, runPrismaDynamicValidation } from "./prisma-dynamic.js";
import { INTROSPECTION_QUERY, type Introspection } from "./pentest/schema-introspect.js";
import { toSarif } from "./sarif.js";
import { renderReport } from "../report-template/render.mjs";

// GitLab #3492 — set by the one case that runs the real pentest CLI for these modes, so the ids and sentences in the rows are
// the ones the shipping suites write rather than a stand-in's. Their route-derived targets send no request.
let realModes: readonly string[] = [];
// GitLab #3472 — where the stand-up's API is, and what `supabase init` fails with, when a case sets them.
let apiUrl = "http://127.0.0.1:54321";
let initFailure: ((workdir: string) => string) | undefined;
// GitLab #3653 — what the confirmation child does in place of running, when a case sets it.
let confirmChild: ((out: string) => void) | undefined;
vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFileSync: vi.fn(),
  spawn: vi.fn(),
}));
// GitLab #4049 — the build, the Prisma CLI and the session mint start through ownedRunSync with its `suite` option; here that
// is the same stub of execFileSync as every other child. The real runs are in src/client-step-leftovers.test.ts.
vi.mock("./client-run-sync.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./client-run-sync.js")>();
  const { execFileSync: stub } = await import("node:child_process");
  const run = (file: string, args: string[], options: { cwd: string; env: NodeJS.ProcessEnv; suite?: object }): unknown => {
    if (options.suite === undefined) return actual.ownedRunSync(file, args, options);
    const ended = { signal: null, end: { state: "none" } };
    try {
      return { ...ended, status: 0, stdout: String(stub(file, args, { cwd: options.cwd, env: options.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] })), stderr: "" };
    } catch (error) {
      const { stdout, stderr, message } = error as { stdout?: string; stderr?: string; message: string };
      return { ...ended, status: 1, stdout: stdout ?? "", stderr: stderr || (stdout ? "" : message) };
    }
  };
  return { ...actual, ownedRunSync: run };
});
vi.mock("./pentest/app-bind.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./pentest/app-bind.js")>(),
  readListeners: vi.fn(() => ({ ok: true, listeners: [] })),
  readAppBind: vi.fn(() => ({ ok: true, addresses: ["127.0.0.1"] })),
}));

const MARKER = "zqoperator";
const NOW = Date.parse("2026-12-24T12:00:00.000Z");
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-24", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const SCHEMA = "create table tenants(id uuid primary key); create table profiles(id uuid, tenant_id uuid, role text, price numeric);";
const introspection: Introspection = {
  columns: ([["tenants", "id", "uuid"], ["profiles", "id", "uuid"], ["profiles", "tenant_id", "uuid"], ["profiles", "role", "text"], ["profiles", "price", "numeric"]] as const)
    .map(([table, column, udt], ordinal) => ({ table, column, udt, data_type: udt, ordinal, not_null: true, has_default: false })),
  constraints: [
    { table: "tenants", type: "p", def: "PRIMARY KEY (id)", cols: ["id"], ref_schema: null, ref_table: null },
    { table: "profiles", type: "p", def: "PRIMARY KEY (id)", cols: ["id"], ref_schema: null, ref_table: null },
    { table: "profiles", type: "f", def: "FOREIGN KEY (id) REFERENCES auth.users(id)", cols: ["id"], ref_schema: "auth", ref_table: "users" },
    { table: "profiles", type: "f", def: "FOREIGN KEY (tenant_id) REFERENCES tenants(id)", cols: ["tenant_id"], ref_schema: "public", ref_table: "tenants" },
  ],
  types: [],
};

// A route of each shape a probe input is derived from: a write, a coupon, an upload and a webhook receiver.
const ROUTES = ["orders", "coupon/redeem", "upload", "webhooks/stripe", "profiles"];
const SCRIPTS = { build: "next build", start: "next start" };
const QUOTE_LIMIT = 160 - "42501: ".length;

const dirs: string[] = [];
const scratch = (prefix: string): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), prefix))); dirs.push(d); return d; };

// The audited tree, reached through a link: both the real folders and the link's spelling carry the marker.
function linkedTree(files: Record<string, string>, name = `${MARKER}-linked`): { target: string; artifacts: string } {
  const real = join(scratch(`${MARKER}-real-`), `${MARKER}-checkout`);
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(real, name, ".."), { recursive: true });
    writeFileSync(join(real, name), text);
  }
  const target = join(scratch(`${MARKER}-link-`), name);
  symlinkSync(real, target);
  return { target, artifacts: scratch(`${MARKER}-artifacts-`) };
}

const app = (prefix: string, scripts: Record<string, string>): Record<string, string> => ({
  [`${prefix}package.json`]: JSON.stringify({ scripts, dependencies: { next: "14.0.0" } }),
  ...Object.fromEntries(ROUTES.map((route) => [`${prefix}app/api/${route}/route.ts`, "export async function GET() { return Response.json([]); }\nexport async function POST() { return Response.json({}); }\n"])),
});

// The whole of a probe's input file, quoted as the reason of one unanswered unit.
const quotedBack = (input: string): { id: string; status: string; severity: string; reason: string }[] => [{ id: "QUOTED", status: "NotAssessed", severity: "Info", reason: readFileSync(input, "utf8") }];

beforeEach(async () => {
  realModes = [];
  apiUrl = "http://127.0.0.1:54321";
  initFailure = undefined;
  confirmChild = undefined;
  const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
  vi.mocked(spawn).mockImplementation((() => ({ pid: undefined, killed: false, stdout: null, stderr: null })) as unknown as typeof spawn);
  vi.mocked(execFileSync).mockImplementation(((cmd: string, args: string[], options?: { input?: string }) => {
    if (cmd === "supabase") {
      if (args[0] === "init") {
        if (initFailure) throw Object.assign(new Error("supabase init failed"), { stderr: initFailure(args[args.indexOf("--workdir") + 1]!) });
        const configDir = join(args[args.indexOf("--workdir") + 1]!, "supabase");
        mkdirSync(configDir, { recursive: true });
        writeFileSync(join(configDir, "config.toml"), 'project_id = "fixture"\n[api]\nport = 54321\n[db]\nport = 54322\n');
      }
      return args[0] === "status" ? `API_URL="${apiUrl}"\nANON_KEY="dummy-anon-key"\nSERVICE_ROLE_KEY="dummy-service-role-key"` : "";
    }
    if (cmd === "lsof" || cmd === "docker" || cmd === "npm") return "";
    if (cmd === "git") return args[0] === "version" ? "git version 2.54.0\n" : args.includes("core.hooksPath") ? "/dev/null\n" : args.includes("config") ? "" : "a".repeat(40);
    if (cmd === "psql") return args[args.indexOf("-c") + 1] === INTROSPECTION_QUERY ? JSON.stringify(introspection) : args.includes("-c") && args[args.indexOf("-c") + 1]!.includes("where val is not null") ? "[]" : "";
    if (cmd === "curl") {
      if (args.includes("%{http_code}")) return "200";
      const input = options?.input ?? "";
      const url = JSON.parse(/^url = (.+)$/m.exec(input)![1]!) as string;
      if (url.includes("/auth/v1/admin/users")) return JSON.stringify({ id: input.includes("tenant-a@") ? "user-a" : "user-b" });
      if (url.includes("/auth/v1/token")) return '{"access_token":"dummy-persona-jwt"}';
      if (url.endsWith("/storage/v1/bucket")) return "[]";
      return "[]";
    }
    if (cmd !== "pnpm") throw new Error(`unexpected mocked child command: ${cmd}`);
    const mode = args.find((arg) => arg.startsWith("--mode="))!.slice("--mode=".length);
    if (mode === "confirm-route" && confirmChild) { confirmChild(args[args.indexOf("--out") + 1]!); return ""; }
    if (realModes.includes(mode)) return actual.execFileSync("tools/harvey-tsx", args.slice(2), options as never);
    const value = (flag: string): string | undefined => (args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined);
    const out = value("--out")!;
    const inputs = value("--seeds") ?? value("--bizlogic") ?? value("--upload-targets");
    if (inputs) writeFileSync(out, JSON.stringify({ findings: [], results: quotedBack(inputs), requestsDispatched: 0 }));
    else if (mode === "auth-attack" || mode === "active-exploit") writeFileSync(out, JSON.stringify({ findings: [], results: [], coverage: { status: "ran", reason: "" } }));
    else writeFileSync(out, mode === "verify" ? JSON.stringify({ results: [], routeDiscoveryUnreadable: [] }) : "[]");
    if (mode === "explore") writeFileSync(value("--execution-receipts")!, "[]");
    return "";
  }) as typeof execFileSync);
});

afterEach(() => {
  vi.unstubAllEnvs();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function supabaseStandUp({ target, artifacts }: { target: string; artifacts: string }, reversed: boolean, safeScope: { allowDestructive?: boolean } = {}, requestTimeoutMs?: number): void {
  const read = readRepoLayout(target);
  const layout = reversed ? { ...read, migrationDirs: [...read.migrationDirs].reverse() } : read;
  runMultiProjectDynamicValidation({
    targetDir: target,
    layout,
    artifactsDir: artifacts,
    now: () => new Date(NOW).toISOString(),
    makeProject: (_project, plan) => createLiveStandUp({ plan, installBound: { target, checkoutRoot: undefined }, safeScope, ...(requestTimeoutMs ? { requestTimeoutMs } : {}) }),
  });
}

// The whole path a client sees: the stand-up, the pass, run-audit's M2 row, and the findings, SARIF and HTML.
async function deliver(tree: { target: string; artifacts: string }, reversed = false, absent: readonly string[] = [], standUp = supabaseStandUp): Promise<Finding[]> {
  const { target, artifacts } = tree;
  standUp(tree, reversed);
  const ctx: RunContext = {
    targetDir: target,
    env: { connected: false, dynamic: true, llm: false },
    exec: async () => ({ ok: true, output: "" }),
    exists: (path) => { try { readFileSync(path); return true; } catch { return false; } },
    now: NOW,
    artifactsDir: artifacts,
    readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")),
  };
  const others = AUDIT_MODULES.filter((m) => m !== "M2").map((module): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) }));
  const result = await runAudit([...others, AUDIT_RUNNERS.find((r) => r.module === "M2")!], ctx);
  const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta);
  const htmlPath = join(scratch("report-"), "report.html");
  await renderReport(document, { htmlPath });
  const passPath = join(artifacts, "M2.pass.json");
  const pass = existsSync(passPath) ? JSON.parse(readFileSync(passPath, "utf8")) as { findings: Finding[] } : { findings: [] };
  const delivered = {
    pass: JSON.stringify(pass.findings),
    findings: JSON.stringify(document.findings),
    coverage: JSON.stringify(document.coverage),
    sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
    html: readFileSync(htmlPath, "utf8"),
  };
  for (const [name, text] of Object.entries(delivered)) {
    for (const forbidden of [MARKER, ...absent]) {
      const at = text.indexOf(forbidden);
      expect(at < 0 ? undefined : `${name}: …${text.slice(Math.max(0, at - 150), at + 100)}…`).toBeUndefined();
    }
  }
  return document.findings;
}

const rawDigest = (method: string, path: string): string => createHash("sha256").update(`${method} http://127.0.0.1:3000${path}`).digest("hex").slice(0, 8);
const evidenceOf = (findings: Finding[], id: string): string => findings.find((f) => f.id === id)!.evidence;

describe("no M2 finding or row of a delivered run holds a folder of the operator's machine (GitLab #3481)", () => {
  it("a standalone schema file and no script to run the app with", async () => {
    const findings = await deliver(linkedTree({ ...app("", {}), "supabase/schema.sql": SCHEMA }));
    expect(evidenceOf(findings, "M2-APP-ROUTE-COVERAGE")).toContain("directly to the local stack: supabase/schema.sql (#574)");
    expect(evidenceOf(findings, "M2-SCOPE-RECONSTRUCTION")).toContain("replayed:   supabase/schema.sql");
  });

  it("a booted app: the route files behind the probe inputs are named in the tree", async () => {
    const findings = await deliver(linkedTree({ ...app("", SCRIPTS), "supabase/schema.sql": SCHEMA }));
    // Without these the stand-ins quoted nothing and the check above would have nothing to see.
    expect(evidenceOf(findings, "M2-RACE-TOCTOU-COVERAGE")).toContain("app/api/orders/route.ts (app route discovery");
    expect(evidenceOf(findings, "M2-RACE-TOCTOU-COVERAGE")).toContain('"provenance":');
    // A path Harvey handed a probe and only rewrote on the way back would read `<target>/…` here.
    expect(evidenceOf(findings, "M2-RACE-TOCTOU-COVERAGE")).not.toContain("<target>");
    expect(evidenceOf(findings, "M2-BIZLOGIC-COVERAGE")).not.toContain("<target>");
    expect(evidenceOf(findings, "M2-BIZLOGIC-COVERAGE")).toContain("app/api/coupon/redeem/route.ts (app route discovery");
  });

  // 291-S1-1 — folder names that only the pentest CLI's redactor reads as credentials. Each is a coupon route, so each
  // is named by both the race seeds and the coupon seeds. Percent-encoded, no later pass can know them, so the encoded
  // spelling is what must be absent; the route's own URL, written raw, goes through that redactor and is not asserted here.
  it("a route folder named like a signed link's parameter or a header value is not named", async () => {
    const shapes = ["cb?code=Zq9fake;Value!1234abcd", "cb?sid=Zq9fake;Value!1234abcd", "cb?X-Amz-Credential=Zq9fake;Value!1234abcd", "Basic Zq9fakeValue1234abcd==", "Cookie: sid=Zq9fake;Value!1234abcd", "Set-Cookie: sid=Zq9fake;Value!1234abcd"];
    const route = "export async function POST() { return Response.json({}); }\n";
    const tree = linkedTree({ ...app("", SCRIPTS), ...Object.fromEntries(shapes.map((shape) => [`app/api/coupon/${shape}/route.ts`, route])), "supabase/schema.sql": SCHEMA });
    const findings = await deliver(tree, false, shapes.map((shape) => encodeURIComponent(shape)));
    for (const id of ["M2-RACE-TOCTOU-COVERAGE", "M2-BIZLOGIC-COVERAGE"]) {
      expect(evidenceOf(findings, id).split("(a file whose name looks like a credential, not named) (app route discovery")).toHaveLength(shapes.length + 1);
      expect(evidenceOf(findings, id)).toContain("app/api/coupon/redeem/route.ts (app route discovery");
    }
  });

  // GitLab #3492 — a route folder named after a value the stand-up holds, or with a direction-changing character: neither
  // the probe id nor the route sentence of a row carries it, and two withheld routes keep two different ids.
  it("a route path is encoded or withheld in the race, business-logic and webhook rows", async () => {
    realModes = ["race-toctou", "business-logic", "webhook-replay"];
    const held = ["dummy-anon-key", "dummy-service-role-key"];
    const route = "export async function POST() { return Response.json({}); }\n";
    const tree = linkedTree({
      "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }),
      ...Object.fromEntries([...held.map((name) => `coupon/${name}`), "coupon/[id]", "coupon/x\u202Eexe"].map((name) => [`app/api/${name}/route.ts`, route])),
      // A receiver is a route that reads a provider's signature header.
      ...Object.fromEntries(held.map((name) => [`app/api/webhooks/${name}/route.ts`, 'export async function POST(request) { request.headers.get("stripe-signature"); return Response.json({}); }\n'])),
      "supabase/schema.sql": SCHEMA,
    });
    const findings = await deliver(tree, false, [...held, ...held.map((name) => name.replaceAll("-", "_")), "\u202E"]);
    for (const [id, prefix] of [["M2-RACE-TOCTOU-COVERAGE", "RACE-TOCTOU:"], ["M2-BIZLOGIC-COVERAGE", "BIZLOGIC-LIMIT:coupon:"], ["M2-WEBHOOK-REPLAY-COVERAGE", "WEBHOOK-REPLAY:"]] as const) {
      const evidence = evidenceOf(findings, id);
      const ids = [...evidence.matchAll(new RegExp(`${prefix}(withheld-route-\\d+)`, "g"))].map((match) => match[1]);
      expect(new Set(ids).size).toBe(held.length);
      expect(evidence).toMatch(/Route discovery found (http:\/\/127\.0\.0\.1:3000 )?\(withheld route \d+: its path reads as a credential\), but/);
    }
    for (const id of ["M2-RACE-TOCTOU-COVERAGE", "M2-BIZLOGIC-COVERAGE"]) {
      expect(evidenceOf(findings, id)).toContain("Route discovery found /api/coupon/x%E2%80%AEexe, but");
      expect(evidenceOf(findings, id)).toContain("Route discovery found /api/coupon/:id, but");
    }
  });

  // 310-R1-2 / 310-S1-1 — a receiver whose path ends with another receiver's whole path is judged as its own route.
  it("a webhook receiver whose path ends with another receiver's path keeps its own id and withholding", async () => {
    realModes = ["webhook-replay"];
    const held = "dummy-anon-key";
    const names = ["hook", `zz/${held}/api/hook`, "zz/x\u202Eexe/api/hook"];
    const receiver = 'export async function POST(request) { request.headers.get("stripe-signature"); return Response.json({}); }\n';
    const tree = linkedTree({
      "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }),
      ...Object.fromEntries(names.map((name) => [`app/api/${name}/route.ts`, receiver])),
      "supabase/schema.sql": SCHEMA,
    });
    const evidence = evidenceOf(await deliver(tree, false, [held, "\u202E"]), "M2-WEBHOOK-REPLAY-COVERAGE");
    const ids = [...evidence.matchAll(/WEBHOOK-REPLAY:([\w-]+)=/g)].map((match) => match[1]);
    expect(ids.sort()).toEqual(["api-hook", "api-zz-x_exe-api-hook", "withheld-route-1"]);
    expect(evidence).toContain("Route discovery found http://127.0.0.1:3000/api/zz/x%E2%80%AEexe/api/hook, but");
    expect(evidence).toContain("Route discovery found http://127.0.0.1:3000 (withheld route 1: its path reads as a credential), but");
  });

  // An app on loopback that accepts everything, so the real probes prove findings. `asked` is the paths it was sent.
  // A request whose `METHOD path` holds one of `silent` gets no response at all.
  async function acceptingApp(silent: readonly string[] = []): Promise<{ stop: () => void; asked: () => string }> {
    const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
    const script = 'const state={};require("http").createServer((q,r)=>{const b=[];q.on("data",(d)=>b.push(d));q.on("end",()=>{console.log(q.url);if(process.argv.slice(1).some((s)=>(q.method+" "+q.url).includes(s)))return;let sent={};try{sent=JSON.parse(Buffer.concat(b))}catch{}Object.assign(state,sent);r.writeHead(200,{"content-type":"application/json"});const row={...state,id:"1"};r.end(JSON.stringify(q.url.startsWith("/rest/v1/")?[row]:{...sent,id:"1",key:"k"}))})}).listen(3000,"127.0.0.1",()=>console.log("listening"))';
    const server = actual.spawn(process.execPath, ["-e", script, ...silent], { stdio: ["ignore", "pipe", "inherit"] });
    let asked = "";
    server.stdout!.on("data", (data) => { asked += String(data); });
    await new Promise((resolve, reject) => { server.on("error", reject); server.stdout!.once("data", resolve); });
    return { stop: () => { server.kill(); }, asked: () => asked };
  }

  // GitLab #3539 — the real app-route, value-manipulation and upload probes against an app on loopback that accepts
  // everything, so they prove findings. The probe child holds no mask of the stand-up's.
  it("a proven app-route, value or upload finding withholds a held folder and encodes a direction-changing one", async () => {
    const served = await acceptingApp();
    try {
      realModes = ["verify", "business-logic", "upload-attack"];
      const held = ["dummy-anon-key", "dummy-service-role-key"];
      const route = "export async function GET() { return Response.json([]); }\nexport async function POST() { return Response.json({}); }\n";
      const names = [...held.map((name) => `upload/${name}`), "upload/x\u202Eexe", `profiles/${held[0]}`, `admin/${held[1]}`, `aa/${held[0]}/[id]`];
      const tree = linkedTree({
        "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }),
        ...Object.fromEntries(names.map((name) => [`app/api/${name}/route.ts`, route])),
        "supabase/schema.sql": SCHEMA,
      });
      const findings = await deliver(tree, false, [...held, "\u202E"], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }));
      const located = (prefix: string): string[] => findings.filter((f) => f.id.startsWith(prefix)).map((f) => f.location);
      const withheld = /^http:\/\/127\.0\.0\.1:3000\/api\/\w+\/\(withheld folder \d+: its name reads as a credential\)/;
      expect(located("M2-APP-BFLA-ADMIN")).toEqual([expect.stringMatching(withheld)]);
      expect(located("M2-BIZLOGIC-VALUE")).toEqual([expect.stringMatching(withheld)]);
      // Two folders withheld under one parent stay two locations.
      const uploads = [...new Set(located("M2-UPLOAD-DISGUISED-TYPE"))].sort();
      expect(uploads).toEqual([expect.stringMatching(withheld), expect.stringMatching(withheld), "http://127.0.0.1:3000/api/upload/x%E2%80%AEexe"]);
      // The requests themselves went to the folders as they are named. The server's log is read once the stand-up, which blocks, is over.
      await new Promise((resolve) => setTimeout(resolve, 200));
      for (const path of [`/api/admin/${held[1]}`, `/api/upload/${held[0]}`, "/api/upload/x%E2%80%AEexe"]) expect(served.asked()).toContain(`${path}\n`);
    } finally {
      served.stop();
    }
  });

  // 340-R1-1 — in the Pages Router the parameter is a file, and the route's `:name` comes from its name without the extension.
  it("a Pages Router parameter file named after a held value is withheld in the findings and the rows", async () => {
    const served = await acceptingApp();
    try {
      realModes = ["verify", "race-toctou", "business-logic", "upload-attack"];
      const held = ["dummy", "anon", "key"].join("-");
      const handler = 'export default function handler(req, res) { if (req.method === "POST") return res.json({}); return res.json([]); }\n';
      const tree = linkedTree({
        "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }),
        [`pages/api/upload/[${held}].ts`]: handler,
        [`pages/api/admin/[...${held}].ts`]: handler,
        "supabase/schema.sql": SCHEMA,
      });
      const findings = await deliver(tree, false, [held, held.replaceAll("-", "_")], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }));
      // Both routes are named, the catch-all with its `*`.
      for (const path of ["/api/upload/:(withheld folder 1: its name reads as a credential)", "/api/admin/:(withheld folder 1: its name reads as a credential)*"]) {
        expect(JSON.stringify(findings)).toContain(path);
      }
    } finally {
      served.stop();
    }
  });

  // GitLab #3651 — the pentest children were given the audited folder and tree root as arguments, where the argv check refused a
  // folder named after a held value and the refusal ended the whole dynamic run.
  // The service key: the stand-in probes quote their inputs, whose headers carry the anon key.
  const HELD_FOLDER = ["dummy", "service", "role", "key"].join("-");
  const argvsHolding = (value: string): string[] => vi.mocked(execFileSync).mock.calls.filter(([cmd]) => cmd !== "git").map(([cmd, args]) => [cmd, ...(args as string[])].join(" ")).filter((argv) => argv.includes(value));
  const childModes = (): string[] => vi.mocked(execFileSync).mock.calls.flatMap(([, args]) => ((args as string[]).includes("--app-paths") ? (args as string[]).filter((a) => a.startsWith("--mode=")) : []));

  it("an audited folder named after a held value completes the run, with its path in no argv (GitLab #3651)", async () => {
    realModes = ["verify", "active-exploit"];
    const route = "export async function GET() { return Response.json([]); }\n";
    const tree = linkedTree({ ...app("", SCRIPTS), "supabase/schema.sql": SCHEMA, "app/api/limited/route.ts": route, "harvey-controls.json": JSON.stringify({ "NO-RATE-LIMIT": "/api/limited" }) }, HELD_FOLDER);
    vi.mocked(execFileSync).mockClear();
    const findings = await deliver(tree, false, [HELD_FOLDER]);
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["M2-APP-ROUTE-COVERAGE", "M2-CONTROL-PROBED-00", "M2-ACTIVE-EXPLOIT-COVERAGE"]));
    // The real replays discovered the routes from the file.
    expect(evidenceOf(findings, "M2-APP-ROUTE-COVERAGE")).toContain("NOT ASSESSED");
    expect(childModes()).toEqual(expect.arrayContaining(["--mode=verify", "--mode=active-exploit"]));
    expect(childModes().filter((m) => m === "--mode=verify")).toHaveLength(2);
    expect(argvsHolding(HELD_FOLDER)).toEqual([]);
  });

  // GitLab #3651 — the recorder told the negative-control pass from the replays by the flag in argv, which moved into the paths file.
  it("with recording on, the replays and the negative-control pass each write their own recording", async () => {
    const served = await acceptingApp();
    try {
      realModes = ["verify"];
      const capture = scratch("capture-");
      vi.stubEnv("HARVEY_M2_HTTP_CAPTURE", capture);
      const route = "export async function GET() { return Response.json([]); }\n";
      const tree = linkedTree({ ...app("", SCRIPTS), "supabase/schema.sql": SCHEMA, "app/api/limited/route.ts": route, "harvey-controls.json": JSON.stringify({ "NO-RATE-LIMIT": "/api/limited" }) });
      await deliver(tree);
      expect(readRecursiveSafe(capture).sort()).toEqual(["verify-controls.json", "verify.json"]);
    } finally {
      served.stop();
    }
  });

  // GitLab #3653 — a confirmation that itself failed cleared the route, and no row said a route had gone unanswered.
  const childError = (): void => { throw Object.assign(new Error("Command failed"), { status: 1, stderr: "boom" }); };
  it.each([
    ["exits non-zero", childError, "the confirming step ended with an error"],
    ["writes a result that does not parse", (out: string) => writeFileSync(out, "{"), "the confirming step wrote no readable answer"],
    ["writes no result", () => {}, "the confirming step wrote no readable answer"],
    ["writes a result with no answer", (out: string) => writeFileSync(out, "{}"), "the confirming step wrote no readable answer"],
    ["cannot open the connection", (out: string) => writeFileSync(out, JSON.stringify({ confirmation: "unreached" })), "the second request failed without a response or a timeout"],
  ] as const)("a hang confirmation that %s is delivered as NOT ASSESSED, never cleared in silence (GitLab #3653)", async (_case, child, why) => {
    const served = await acceptingApp([`GET /api/coupon/${HELD_FOLDER}`]);
    try {
      realModes = ["verify"];
      confirmChild = child;
      const route = "export async function GET() { return Response.json([]); }\n";
      const tree = linkedTree({ "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }), [`app/api/coupon/${HELD_FOLDER}/route.ts`]: route, "supabase/schema.sql": SCHEMA });
      vi.mocked(execFileSync).mockClear();
      const findings = await deliver(tree, false, [HELD_FOLDER, rawDigest("GET", `/api/coupon/${HELD_FOLDER}`)], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }, 1000));
      const rows = findings.filter((f) => /^M2-APP-ROUTE-(HANG|UNCONFIRMED|UNREPEATABLE)/.test(f.id));
      expect(rows.map((f) => f.id)).toEqual(["M2-APP-ROUTE-UNCONFIRMED-GET-withheld-route-1"]);
      expect(rows[0]!.evidence).toContain(`NOT ASSESSED: a GET /api/coupon/(withheld folder 1: its name reads as a credential) request got no response headers within 1000 ms`);
      expect(rows[0]!.evidence).toContain(`did not complete (${why}), so Harvey did not establish whether this route sends no response`);
      expect(argvsHolding(HELD_FOLDER)).toEqual([]);
    } finally {
      served.stop();
    }
  });

  // GitLab #3654 — a hung route's id ended in a short unsalted digest of its raw path, withheld folder included.
  it("a withheld hung route's id is its number among the withheld routes, and an ordinary route keeps its digest (GitLab #3654)", async () => {
    const held = [HELD_FOLDER, ["dummy", "service", "role", "key"].join("-")];
    const silent = [["GET", `coupon/${held[0]}`], ["POST", `upload/${held[1]}`], ["POST", "upload/open"]] as const;
    const served = await acceptingApp(silent.map(([method, name]) => `${method} /api/${name}`));
    try {
      realModes = ["verify", "upload-attack", "confirm-route"];
      const route = "export async function GET() { return Response.json([]); }\nexport async function POST() { return Response.json({}); }\n";
      const tree = linkedTree({ "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }), ...Object.fromEntries(silent.map(([, name]) => [`app/api/${name}/route.ts`, route])), "supabase/schema.sql": SCHEMA });
      const digests = silent.slice(0, 2).map(([method, name]) => rawDigest(method, `/api/${name}`));
      const findings = await deliver(tree, false, [...held, ...digests], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }, 1000));
      expect(findings.filter((f) => f.id.startsWith("M2-APP-ROUTE-HANG")).map((f) => f.id).sort()).toEqual([
        `M2-APP-ROUTE-HANG-${rawDigest("POST", "/api/upload/open")}`,
        "M2-APP-ROUTE-HANG-GET-withheld-route-1",
        "M2-APP-ROUTE-HANG-POST-withheld-route-2",
      ].sort());
    } finally {
      served.stop();
    }
  });

  // The project's label still prints its folder name, as it did when the run for that project failed, so only the findings are held to it.
  it("a monorepo project folder named after a held value is probed like the others (GitLab #3651)", async () => {
    realModes = ["verify", "active-exploit"];
    const tree = linkedTree({ "package.json": JSON.stringify({ scripts: SCRIPTS }), ...app(`apps/${HELD_FOLDER}/`, SCRIPTS), ...app("apps/b/", SCRIPTS), [`apps/${HELD_FOLDER}/supabase/migrations/0001.sql`]: SCHEMA, "apps/b/supabase/migrations/0001.sql": SCHEMA });
    vi.mocked(execFileSync).mockClear();
    const findings = await deliver(tree);
    expect(findings.filter((f) => f.id.startsWith("M2-APP-ROUTE-COVERAGE"))).toHaveLength(2);
    expect(findings.filter((f) => f.id.startsWith("M2-ACTIVE-EXPLOIT-COVERAGE"))).toHaveLength(2);
    expect(JSON.stringify(findings)).not.toContain(HELD_FOLDER);
    expect(argvsHolding(HELD_FOLDER)).toEqual([]);
  });

  // A URL writes a space as %20, so the path that hung matches no route template and reaches the id encoded.
  // A vertical bar and a percent sign are sent as written beside an encoded space, a spelling no whole-name encoding gives.
  it.each([["a space", " "], ["a vertical bar and a space", "|"], ["a percent sign and a space", "%"]])("a hung route whose held folder has %s is withheld in the id and the location (GitLab #3654)", async (_what, mark) => {
    const held = ["zq7 held", "value 3654 Xm9Pq2Rt"].join(mark);
    const asked = new URL(`http://h/${held}`).pathname.slice(1);
    const served = await acceptingApp([`GET /api/coupon/${asked}`]);
    try {
      realModes = ["verify", "confirm-route"];
      const route = "export async function GET() { return Response.json([]); }\n";
      const session = 'import jwt from "jsonwebtoken";\nexport async function GET(req: Request) { return Response.json(jwt.verify(req.headers.get("authorization")!, process.env.SESSION_SECRET!)); }\n';
      const tree = linkedTree({ "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }), [`app/api/coupon/${held}/route.ts`]: route, "app/api/session/route.ts": session, ".env.example": `SESSION_SECRET="${held}"\n`, "supabase/schema.sql": SCHEMA });
      const findings = await deliver(tree, false, [held, asked, encodeURIComponent(held), rawDigest("GET", `/api/coupon/${asked}`), rawDigest("GET", `/api/coupon/${held}`)], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }, 1000));
      expect(findings.filter((f) => f.id.startsWith("M2-APP-ROUTE-HANG")).map((f) => f.id)).toEqual(["M2-APP-ROUTE-HANG-GET-withheld-route-1"]);
    } finally {
      served.stop();
    }
  });

  // GitLab #3638 — the confirmation of a hung route used to carry its path in argv, where the argv rail refused a held value
  // and the refusal ended the whole dynamic run.
  it("a hung route whose folder is named after a held value is confirmed with the value kept out of every argv", async () => {
    const held = ["dummy", "anon", "key"].join("-");
    const served = await acceptingApp([`GET /api/coupon/${held}`, `POST /api/upload/${held}`]);
    try {
      realModes = ["verify", "upload-attack", "confirm-route"];
      const route = "export async function GET() { return Response.json([]); }\nexport async function POST() { return Response.json({}); }\n";
      const tree = linkedTree({
        "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0" } }),
        ...Object.fromEntries([`coupon/${held}`, `upload/${held}`, "upload/open", "admin/open"].map((name) => [`app/api/${name}/route.ts`, route])),
        "supabase/schema.sql": SCHEMA,
      });
      vi.mocked(execFileSync).mockClear();
      const findings = await deliver(tree, false, [held], (audited, reversed) => supabaseStandUp(audited, reversed, { allowDestructive: true }, 1000));
      const hung = findings.filter((f) => f.id.startsWith("M2-APP-ROUTE-HANG"));
      expect(hung.map((f) => f.title)).toContainEqual(expect.stringContaining("/api/coupon/(withheld folder 1: its name reads as a credential) did not send a response"));
      // The other routes' results are still delivered.
      for (const id of ["M2-APP-BFLA-ADMIN", "M2-UPLOAD-DISGUISED-TYPE"]) expect(findings.some((f) => f.id.startsWith(id)), id).toBe(true);
      expect(evidenceOf(findings, "M2-UPLOAD-COVERAGE")).toContain("no answer in time from upload route(s) /api/upload/(withheld folder 1: its name reads as a credential)");
      const argvs = vi.mocked(execFileSync).mock.calls.map(([cmd, args]) => [cmd, ...(args as string[])].join(" "));
      expect(argvs.filter((argv) => argv.includes("--mode=confirm-route"))).not.toEqual([]);
      expect(argvs.filter((argv) => argv.includes(held))).toEqual([]);
      // The confirmation went to the folder as it is named.
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(served.asked().split("\n").filter((line) => line === `/api/coupon/${held}`).length).toBeGreaterThan(1);
    } finally {
      served.stop();
    }
  });

  // A `[a|b]` folder reaches the route as `:a_b`, which the mask of held values no longer knows.
  it("a parameter folder named after a held value is withheld in the rows, its id included", async () => {
    // The upload suite runs for real too: its stand-in would quote back the session headers it is given.
    realModes = ["race-toctou", "business-logic", "upload-attack"];
    const held = "dummy-anon-key";
    const tree = linkedTree({ ...app("", SCRIPTS), [`app/api/coupon/[x|${held}]/route.ts`]: "export async function POST() { return Response.json({}); }\n", "supabase/schema.sql": SCHEMA });
    const findings = await deliver(tree, false, [held, "dummy_anon_key"]);
    expect(evidenceOf(findings, "M2-RACE-TOCTOU-COVERAGE")).toContain("RACE-TOCTOU:withheld-route-1");
    expect(evidenceOf(findings, "M2-BIZLOGIC-COVERAGE")).toContain("BIZLOGIC-LIMIT:coupon:withheld-route-1");
  });

  it("a withheld path no discovered route serves gets its own number, and an ordinary one none (GitLab #3654)", () => {
    const routes = [{ route: "/api/held/:rest", file: "app/api/held/[...rest]/route.ts" }] as DiscoveredRoute[];
    const idOf = withheldPathIds(routes, () => false, (name) => name.includes("held"));
    expect(["/api/held/1/2", "/api/open/1/2", "/api/held/3/4", "/api/held/1/2", "/api/100%/held"].map(idOf)).toEqual(["withheld-path-1", undefined, "withheld-path-2", "withheld-path-1", "withheld-path-3"]);
  });

  // GitLab #3654 (349-S2-1) — a URL parser resolves `%2e%2e`, which shortened a withheld run of folders to `api` or to nothing.
  const climbing = (up: number): string => ["Zq9fake", "Value1234Xm9Pq2Rt", ...Array<string>(up).fill("%2e%2e")].join("/");
  it.each([1, 2, 3])("a withheld run of folders ending in %i `%%2e%%2e` folders leaves other routes' text alone (GitLab #3654)", (up) => {
    const held = climbing(0);
    const routes = [`/api/${climbing(up)}`, "/api/Zq9fake/list"].map((route) => ({ route, file: `app${route}/route.ts` }) as DiscoveredRoute);
    const changes = (name: string): boolean => name.includes(held);
    const other = "Medium: GET http://h/api/Zq9fake/list and app/api/orders/route.ts";
    expect(routeTextRewrite(routes, changes)(other)).toBe(other);
    expect(["/api/Zq9fake/list", "/api/orders"].map(withheldPathIds(routes, (r) => changes(r.route), changes))).toEqual([undefined, undefined]);
    expect(routeTextRewrite(routes, changes)(`GET http://h/api/${climbing(up)}`)).not.toContain(held);
  });

  it.each([1, 2, 3])("an audited folder run ending in %i `%%2e%%2e` folders does not take the M2 result (GitLab #3654)", async (up) => {
    const session = 'import jwt from "jsonwebtoken";\nexport async function GET(req: Request) { return Response.json(jwt.verify(req.headers.get("authorization")!, process.env.SESSION_SECRET!)); }\n';
    const tree = linkedTree({ ...app("", SCRIPTS), [`app/api/${climbing(up)}/route.ts`]: "export async function POST() { return Response.json({}); }\n", "app/api/session/route.ts": session, ".env.example": `SESSION_SECRET="${climbing(0)}"\n`, "supabase/schema.sql": SCHEMA });
    const findings = await deliver(tree, false, [climbing(0)]);
    expect(evidenceOf(findings, "M2-RACE-TOCTOU-COVERAGE")).toContain("app/api/orders/route.ts (app route discovery");
    expect(JSON.stringify(findings.map((f) => [f.severity, f.title, f.location, f.coverageClass]))).not.toContain("(withheld folder ");
  });

  // A held value can hold a `/`, so no single folder is named after it.
  it("a value that spans two folders is withheld, and no other text is", () => {
    const route = { route: "/api/Zq9fake/Value1234/:id", file: "app/api/Zq9fake/Value1234/[id]/route.ts" } as DiscoveredRoute;
    const rewrite = routeTextRewrite([route], (name) => name.includes("Zq9fake/Value1234"));
    const written = rewrite("GET http://h/api/Zq9fake/Value1234/7 and /api/orders");
    expect(written).not.toContain("Zq9fake");
    expect(written).toMatch(/^GET http:\/\/h\/\(withheld folder 1: its name reads as a credential\)\/7 and \/api\/orders$/);
    // GitLab #3639 (d): a folder withheld by itself in the same stretch does not stop the spanning value being judged.
    const both = { route: "/api/Zq9fake/Value1234/heldfolder", file: "app/api/Zq9fake/Value1234/heldfolder/route.ts" } as DiscoveredRoute;
    const masked = routeTextRewrite([both], (name) => name.includes("Zq9fake/Value1234") || name.includes("heldfolder"))("GET http://h/api/Zq9fake/Value1234/heldfolder");
    expect(masked).not.toMatch(/Zq9fake|heldfolder/);
  });

  // GitLab #3472 — a PostgREST stand-in on loopback answers every request of the real explore probe with a refusal that
  // names the audited folder, the way a server error can. The probe quotes it into its findings.
  async function refusingApi(message: string): Promise<() => void> {
    const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
    const script = 'const s=require("http").createServer((q,r)=>{q.resume();r.writeHead(403,{"content-type":"application/json"});r.end(JSON.stringify({code:"42501",message:process.argv[1]}))});s.listen(0,"127.0.0.1",()=>console.log(s.address().port))';
    const server = actual.spawn(process.execPath, ["-e", script, message], { stdio: ["ignore", "pipe", "inherit"] });
    const port = await new Promise<string>((resolve, reject) => { server.on("error", reject); server.stdout!.once("data", (data) => resolve(String(data).trim())); });
    apiUrl = `http://127.0.0.1:${port}`;
    realModes = ["explore"];
    return () => { server.kill(); };
  }

  it.each([
    ["before a sentence's period and as a file URL", (target: string) => `not in ${target}. See ${pathToFileURL(join(target, "a.sql")).href}`, "not in <target>. See <target>/a.sql"],
    // The probe cuts the answer it quotes; a cut inside the path must not leave its first half.
    ["where the quote's cut falls inside the path", (target: string) => `${"the statement could not be completed ".repeat(3)}while reading ${join(target, "supabase", "schema.sql")}`, "while reading …"],
    // 310-R1-1 — a closing tag or a spaced slash is no folder: the cut keeps what stands before the limit.
    ["beside markup and a spaced slash", (target: string) => `<p>Denied</p> / second half ${"of a long answer ".repeat(10)}in ${target}`, "<p>Denied</p> / second half of a long answer of a long answer"],
  ])("a server answer naming the audited folder %s", async (_shape, message, delivered) => {
    const tree = linkedTree({ ...app("", {}), "supabase/schema.sql": SCHEMA }, `${MARKER} linked`);
    const stop = await refusingApi(message(tree.target));
    try {
      const findings = await deliver(tree);
      expect(JSON.stringify(findings)).toContain(delivered);
    } finally {
      stop();
    }
  });

  // GitLab #3556 — the temp folder is one whose path names the operator, outside the home folder (the macOS per-user folder,
  // or a custom TMPDIR), and the quote's cut falls inside the name of a Harvey scratch folder under it, or right after the
  // temp folder's slash. The modules are loaded again, because they read the temp folder as they load.
  it.each([["inside the scratch folder's name", "harvey-dv-ab"], ["right after the temp folder", ""]])("a server answer cut %s", async (_where, kept) => {
    // The audited tree lies outside that temp folder, so no folder of the run's own is a longer start of what was cut.
    const tree = linkedTree({ ...app("", {}), "supabase/schema.sql": SCHEMA });
    const tmp = scratch(`${MARKER}-tmp-`);
    vi.stubEnv("TMPDIR", tmp);
    vi.resetModules();
    const validate = await import("./dynamic-validate.js");
    const live = await import("./pentest/live-standup.js");
    // analysis.ts quotes `<code>: <message>` cut at its 160th character (cutQuote).
    const lead = "the statement failed while reading ";
    const stop = await refusingApi(`${"z".repeat(QUOTE_LIMIT - lead.length - `${tmp}/${kept}`.length)}${lead}${tmp}/harvey-dv-abc123-Zz9yX1/schema.sql`);
    try {
      const findings = await deliver(tree, false, [], ({ target, artifacts }) => {
        validate.runMultiProjectDynamicValidation({ targetDir: target, layout: validate.readRepoLayout(target), artifactsDir: artifacts, now: () => new Date(NOW).toISOString(), makeProject: (_project, plan) => live.createLiveStandUp({ plan, installBound: { target, checkoutRoot: undefined }, safeScope: {} }) });
      });
      expect(JSON.stringify(findings)).toContain(`${lead}…`);
    } finally {
      stop();
    }
  });

  // GitLab #3472 — with HARVEY_DV_PROJECT set, the stand-up's own working folder still reads as Harvey's scratch folder.
  it("a stand-up failure naming the working folder of a run with a pinned project id", async () => {
    vi.stubEnv("HARVEY_DV_PROJECT", "pinnedproject");
    initFailure = (workdir) => `cannot write ${workdir}/supabase/config.toml`;
    const tree = linkedTree({ ...app("", {}), "supabase/schema.sql": SCHEMA });
    const notAssessed = join(tree.artifacts, "M2.not-assessed.json");
    await deliver(tree, false, [join(tmpdir(), "pinnedproject")]);
    expect(readFileSync(notAssessed, "utf8")).toContain("cannot write <tmp>/harvey-dv-pinnedproject-*/supabase/config.toml");
  });

  it.each([["forward", false], ["reversed", true]])("a monorepo with a project at its root, %s: no label takes the folder's name", async (_order, reversed) => {
    const tree = linkedTree({ ...app("", SCRIPTS), ...app("apps/b/", SCRIPTS), "supabase/migrations/0001.sql": SCHEMA, "apps/b/supabase/migrations/0001.sql": SCHEMA });
    const ids = (await deliver(tree, reversed)).map((f) => f.id);
    expect(ids).toContain("M2-SCOPE-RECONSTRUCTION-repository-root");
    expect(ids).toContain("M2-SCOPE-RECONSTRUCTION-apps-b");
  });
});

// GitLab #3479 — the connected pass M2's scope statement looks for is refused when it was recorded for another folder, and
// the refusal is quoted in that statement. The record's folder here can name another client, so none of it is delivered.
function recordM1(artifacts: string, target: string, generatedAt = new Date(NOW).toISOString()): void {
  const artifact = buildPassArtifact({ module: "M1", target, pass: "connected", generatedAt: new Date(NOW).toISOString(), findings: [] });
  writePassArtifact(artifacts, { ...artifact, generatedAt });
}

function prismaStandUp({ target, artifacts }: { target: string; artifacts: string }): void {
  const layout = readPrismaLayout(target);
  expect(assessPrismaStandUp(layout).canStandUp).toBe(true);
  runPrismaDynamicValidation({
    targetDir: target,
    layout,
    artifactsDir: artifacts,
    now: () => new Date(NOW).toISOString(),
    runner: {
      standUpDb: () => ({ ok: true, output: "database up" }),
      runApp: () => ({ ok: true, output: "app up" }),
      pentest: () => ({ ok: true, findings: [], output: "probed" }),
    },
  });
}

describe("a refused M1 record leaves no folder in the M2 scope statement (GitLab #3479)", () => {
  const statement = (findings: Finding[]): string => evidenceOf(findings, "M2-SCOPE-RECONSTRUCTION");
  const tree = (): { target: string; artifacts: string } => linkedTree({ ...app("", SCRIPTS), "supabase/schema.sql": SCHEMA });
  const notObserved = "PROD-VS-MIGRATION DRIFT WAS NOT OBSERVED ON THIS ENGAGEMENT: pass artifact for M1 ";

  it("recorded for another folder", async () => {
    const audited = tree();
    recordM1(audited.artifacts, scratch(`${MARKER}-other-client-`));
    expect(statement(await deliver(audited))).toContain(`${notObserved}covers a different folder from the audited one`);
  });

  it("recorded for the checkout root above the audited app", async () => {
    const root = linkedTree({ ...app("apps/web/", SCRIPTS), "apps/web/supabase/schema.sql": SCHEMA });
    recordM1(root.artifacts, root.target);
    const findings = await deliver({ target: join(root.target, "apps/web"), artifacts: root.artifacts });
    expect(statement(findings)).toContain(`${notObserved}covers a different folder from the audited one`);
  });

  it("with a timestamp that is not one", async () => {
    const audited = tree();
    recordM1(audited.artifacts, audited.target, "not a date");
    expect(statement(await deliver(audited))).toContain(`${notObserved}has no valid generatedAt timestamp`);
  });

  it("with a stale timestamp that carries a path beside the date", async () => {
    const audited = tree();
    recordM1(audited.artifacts, audited.target, `1 January 2020 (/srv/${MARKER}-other-client)`);
    expect(statement(await deliver(audited))).toContain(`${notObserved.replace("pass artifact for M1 ", "pass artifact for M1 is stale (generated 2020-")}`);
  });

  it("on the Prisma path", async () => {
    const audited = linkedTree({ ...app("", SCRIPTS), "prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\nmodel Tenant {\n  id String @id\n}\n', "package.json": JSON.stringify({ scripts: SCRIPTS, dependencies: { next: "14.0.0", "@prisma/client": "5.0.0" } }) });
    recordM1(audited.artifacts, scratch(`${MARKER}-other-client-`));
    expect(statement(await deliver(audited, false, [], prismaStandUp))).toContain(`${notObserved}covers a different folder from the audited one`);
  });
});

describe("a refused folder named like a credential is not named (GitLab #3489)", () => {
  it("in the M2 row and scope statement", async () => {
    const audited = linkedTree({ ...app("", SCRIPTS), "supabase/migrations/0001.sql": SCHEMA });
    symlinkSync(scratch(`${MARKER}-outside-`), join(audited.target, "password=Zq9fakeValue1234"));
    const findings = await deliver(audited, false, ["Zq9fakeValue1234"]);
    expect(evidenceOf(findings, "M2-SCOPE-RECONSTRUCTION")).toContain("(a file whose name looks like a credential, not named)/ (present, a link that leaves the audited tree, not read)");
  });
});
