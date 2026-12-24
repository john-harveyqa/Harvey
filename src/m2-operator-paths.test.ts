// GitLab #3481 (the third leak of its class, after #2977 and #3432): no M2 finding or row carries a folder of the operator's
// machine. It is not written finding by finding: the real live stand-up runs over an audited tree reached through a link,
// every folder name above the tree carries one marker, and no document delivered from the run may hold the marker anywhere.
// The probe children are stand-ins that quote back whatever Harvey wrote into their input files, as the race, business-logic
// and webhook suites quote a target's provenance into their coverage rows, so a path Harvey hands a probe is seen too.
// Not covered: what a real child, the app under audit or a tool prints (GitLab #3432's rewriting and its tests), the Prisma
// path, the connected and external tiers, and a branch these layouts do not reach.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { readRepoLayout, runMultiProjectDynamicValidation } from "./dynamic-validate.js";
import type { Finding, ReportMeta } from "./findings.js";
import { createLiveStandUp } from "./pentest/live-standup.js";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { assessPrismaStandUp, readPrismaLayout, runPrismaDynamicValidation } from "./prisma-dynamic.js";
import { INTROSPECTION_QUERY, type Introspection } from "./pentest/schema-introspect.js";
import { toSarif } from "./sarif.js";
import { renderReport } from "../report-template/render.mjs";

vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFileSync: vi.fn(),
  spawn: vi.fn(),
}));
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

const dirs: string[] = [];
const scratch = (prefix: string): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), prefix))); dirs.push(d); return d; };

// The audited tree, reached through a link: both the real folders and the link's spelling carry the marker.
function linkedTree(files: Record<string, string>): { target: string; artifacts: string } {
  const real = join(scratch(`${MARKER}-real-`), `${MARKER}-checkout`);
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(real, name, ".."), { recursive: true });
    writeFileSync(join(real, name), text);
  }
  const target = join(scratch(`${MARKER}-link-`), `${MARKER}-linked`);
  symlinkSync(real, target);
  return { target, artifacts: scratch(`${MARKER}-artifacts-`) };
}

const app = (prefix: string, scripts: Record<string, string>): Record<string, string> => ({
  [`${prefix}package.json`]: JSON.stringify({ scripts, dependencies: { next: "14.0.0" } }),
  ...Object.fromEntries(ROUTES.map((route) => [`${prefix}app/api/${route}/route.ts`, "export async function GET() { return Response.json([]); }\nexport async function POST() { return Response.json({}); }\n"])),
});

// The whole of a probe's input file, quoted as the reason of one unanswered unit.
const quotedBack = (input: string): { id: string; status: string; severity: string; reason: string }[] => [{ id: "QUOTED", status: "NotAssessed", severity: "Info", reason: readFileSync(input, "utf8") }];

beforeEach(() => {
  vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
  vi.mocked(spawn).mockImplementation((() => ({ pid: undefined, killed: false, stdout: null, stderr: null })) as unknown as typeof spawn);
  vi.mocked(execFileSync).mockImplementation(((cmd: string, args: string[], options?: { input?: string }) => {
    if (cmd === "supabase") {
      if (args[0] === "init") {
        const configDir = join(args[args.indexOf("--workdir") + 1]!, "supabase");
        mkdirSync(configDir, { recursive: true });
        writeFileSync(join(configDir, "config.toml"), 'project_id = "fixture"\n[api]\nport = 54321\n[db]\nport = 54322\n');
      }
      return args[0] === "status" ? 'API_URL="http://127.0.0.1:54321"\nANON_KEY="dummy-anon-key"\nSERVICE_ROLE_KEY="dummy-service-role-key"' : "";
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

function supabaseStandUp({ target, artifacts }: { target: string; artifacts: string }, reversed: boolean): void {
  const read = readRepoLayout(target);
  const layout = reversed ? { ...read, migrationDirs: [...read.migrationDirs].reverse() } : read;
  runMultiProjectDynamicValidation({
    targetDir: target,
    layout,
    artifactsDir: artifacts,
    now: () => new Date(NOW).toISOString(),
    makeProject: (_project, plan) => createLiveStandUp({ plan, installBound: { target, checkoutRoot: undefined }, safeScope: {} }),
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
  const pass = JSON.parse(readFileSync(join(artifacts, "M2.pass.json"), "utf8")) as { findings: Finding[] };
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
