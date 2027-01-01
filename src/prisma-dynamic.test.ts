// #759 — the routed Prisma M2 decision logic: layout reading, migrate-command selection, stand-up
// assessment, and the orchestrator over an injected fake runner (no Docker). Proves the Prisma path
// records the RLS matrix not-applicable, emits a finding+artifact on a schema-apply failure, and
// never writes a clean-`ran` artifact for a DB that stood up but whose app never booted.

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { StandUpResult } from "./dynamic-validate.js";
import type { Finding } from "./findings.js";
import { buildHtml } from "../report-template/render.mjs";
import { detectOrm } from "./scan/framework-detect.js";
import {
  assessPrismaStandUp,
  hasCommittedMigrations,
  type PrismaLayout,
  type PrismaStandUpRunner,
  prismaCliMajor,
  prismaCliSpec,
  prismaV7ApplyArgs,
  prismaV7ConfigSource,
  readPrismaLayout,
  RLS_NOT_APPLICABLE,
  runPrismaDynamicValidation,
  selectPrismaMigrateCommand,
  schemaDatasourceEnvVars,
  stripSchemaDatasourceUrl,
} from "./prisma-dynamic.js";

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "prisma-dyn-")); });
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

// The CLI routes `dynamic-validate --execute` by detectOrm: prisma ⇒ this module's Postgres path,
// supabase/unknown ⇒ the unchanged Supabase migrations/PostgREST path. Proven here so the routing
// contract is a test, not a comment.
describe("ORM routing (the CLI branch key)", () => {
  it("a Prisma app routes to the Prisma path", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { "@prisma/client": "5" } }));
    mkdirSync(join(dir, "prisma"), { recursive: true });
    writeFileSync(join(dir, "prisma/schema.prisma"), "datasource db { provider = \"postgresql\" }");
    expect(detectOrm(dir)).toBe("prisma");
  });
  it("a Supabase app stays on the Supabase path (RLS surface never suppressed)", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { "@supabase/supabase-js": "2" } }));
    expect(detectOrm(dir)).toBe("supabase");
  });
});

const migLayout = (over: Partial<PrismaLayout> = {}): PrismaLayout => ({
  schemaPath: join(dir, "prisma/schema.prisma"),
  migrationsDir: join(dir, "prisma/migrations"),
  scripts: { build: "next build", start: "next start" },
  ...over,
});

describe("readPrismaLayout", () => {
  it("finds prisma/schema.prisma, its migrations dir, and scripts", () => {
    mkdirSync(join(dir, "prisma/migrations/20230101_init"), { recursive: true });
    writeFileSync(join(dir, "prisma/schema.prisma"), "datasource db { provider = \"postgresql\" }");
    writeFileSync(join(dir, "prisma/migrations/20230101_init/migration.sql"), "CREATE TABLE t (id int);");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ scripts: { build: "next build" } }));
    const l = readPrismaLayout(dir);
    expect(l.schemaPath).toBe(join(dir, "prisma/schema.prisma"));
    expect(l.migrationsDir).toBe(join(dir, "prisma/migrations"));
    expect(l.scripts.build).toBe("next build");
  });

  it("returns migrationsDir=null when prisma/migrations has no migration.sql (db push target)", () => {
    mkdirSync(join(dir, "prisma"), { recursive: true });
    writeFileSync(join(dir, "prisma/schema.prisma"), "x");
    const l = readPrismaLayout(dir);
    expect(l.schemaPath).toBe(join(dir, "prisma/schema.prisma"));
    expect(l.migrationsDir).toBeNull();
  });

  it("returns schemaPath=null for a non-Prisma dir", () => {
    writeFileSync(join(dir, "package.json"), "{}");
    expect(readPrismaLayout(dir).schemaPath).toBeNull();
  });
});

describe("hasCommittedMigrations", () => {
  it("is true only when a child dir carries a migration.sql", () => {
    mkdirSync(join(dir, "m/20230101_init"), { recursive: true });
    expect(hasCommittedMigrations(join(dir, "m"))).toBe(false);
    writeFileSync(join(dir, "m/20230101_init/migration.sql"), "");
    expect(hasCommittedMigrations(join(dir, "m"))).toBe(true);
  });
  it("is false for a missing dir", () => {
    expect(hasCommittedMigrations(join(dir, "nope"))).toBe(false);
  });
});

describe("selectPrismaMigrateCommand", () => {
  it("uses `migrate deploy` when versioned migrations exist", () => {
    expect(selectPrismaMigrateCommand(migLayout())).toEqual(["migrate", "deploy"]);
  });
  it("falls back to `db push` when there are no committed migrations", () => {
    expect(selectPrismaMigrateCommand(migLayout({ migrationsDir: null }))).toEqual(["db", "push", "--skip-generate"]);
  });
});

// #1163 — Prisma 7 rejects `url = env()` in schema.prisma (P1012) and dropped --skip-generate. These
// pure helpers let the live stand-up apply a Prisma-5/6-style schema under a v7 CLI.
describe("prismaCliMajor", () => {
  it("parses the major version from `prisma --version` output", () => {
    expect(prismaCliMajor("prisma               : 7.9.0\n@prisma/client       : Not found\n")).toBe(7);
    expect(prismaCliMajor("prisma                  : 5.18.0")).toBe(5);
  });
  it("parses the Prisma 8 rc's bare version and JSON envelope (GitLab #1401)", () => {
    expect(prismaCliMajor("8.0.0-rc.28\n")).toBe(8);
    expect(prismaCliMajor('{"kind":"result","envelope":{"ok":true,"commandId":"version","result":{"version":"8.0.0-rc.23"}}}')).toBe(8);
  });
  it("returns null when no version is present, which the stand-up refuses rather than guessing", () => {
    expect(prismaCliMajor("no version here")).toBeNull();
    expect(prismaCliMajor("node v24.19.0 is required")).toBeNull();
  });
});

describe("prismaCliSpec (GitLab #1401)", () => {
  const withManifest = (manifest: unknown) => { writeFileSync(join(dir, "package.json"), JSON.stringify(manifest)); return prismaCliSpec(dir); };
  it("pins Prisma 7 when the target declares no prisma, or has no readable manifest", () => {
    expect(prismaCliSpec(dir)).toBe("prisma@7");
    expect(withManifest({ dependencies: { next: "14.0.0" } })).toBe("prisma@7");
  });
  it("uses the target's declared registry range", () => {
    expect(withManifest({ devDependencies: { prisma: "^6.2.1" } })).toBe("prisma@^6.2.1");
    expect(withManifest({ dependencies: { prisma: "7.10.1" } })).toBe("prisma@7.10.1");
  });
  it("falls back to the target's installed bin for a spec npx cannot resolve from the registry alone", () => {
    expect(withManifest({ devDependencies: { prisma: "workspace:*" } })).toBe("prisma");
    expect(withManifest({ devDependencies: { prisma: "catalog:" } })).toBe("prisma");
  });
});

describe("schemaDatasourceEnvVars (#1267)", () => {
  it("names every env var a datasource url/directUrl reads, once each, and nothing from models", () => {
    const schema = [
      "datasource db {",
      '  provider  = "postgresql"',
      '  url       = env( "POSTGRES_PRISMA_URL" )',
      '  directUrl = env("POSTGRES_URL_NON_POOLING")',
      "}",
      "datasource other {",
      '  url = env("POSTGRES_PRISMA_URL")',
      "}",
      'model Team { id String @id\n  label String @default("url = env(NOT_A_DATASOURCE)") }',
    ].join("\n");
    expect(schemaDatasourceEnvVars(schema)).toEqual(["POSTGRES_PRISMA_URL", "POSTGRES_URL_NON_POOLING"]);
  });
  it("returns nothing for a literal url or a schema with no datasource env reference", () => {
    expect(schemaDatasourceEnvVars('datasource db {\n  url = "postgresql://localhost/x"\n}')).toEqual([]);
  });
});

describe("stripSchemaDatasourceUrl", () => {
  it("removes the datasource url/directUrl assignment lines (the P1012 trigger) but keeps models", () => {
    const schema = [
      "datasource db {",
      '  provider = "postgresql"',
      '  url      = env("DATABASE_URL")',
      '  directUrl = env("DIRECT_URL")',
      "}",
      "model Team { id String @id url String }",
    ].join("\n");
    const out = stripSchemaDatasourceUrl(schema);
    expect(out).not.toMatch(/^\s*url\s*=/m);
    expect(out).not.toMatch(/^\s*directUrl\s*=/m);
    expect(out).toContain('provider = "postgresql"');
    expect(out).toContain("model Team { id String @id url String }"); // a model field named url survives (no `=`)
  });
});

describe("prismaV7ConfigSource + prismaV7ApplyArgs", () => {
  it("synthesizes a plain-object config that points the datasource at DATABASE_URL", () => {
    const src = prismaV7ConfigSource("/tmp/x/schema.prisma");
    expect(src).toContain('schema: "/tmp/x/schema.prisma"');
    expect(src).toContain("datasource: { url: process.env.DATABASE_URL }");
    expect(src).not.toContain("import"); // no prisma/config import — loads before the target's deps install
  });
  it("drops --skip-generate and points the CLI at the config", () => {
    expect(prismaV7ApplyArgs(["db", "push", "--skip-generate"], "/tmp/c.ts")).toEqual(["db", "push", "--config", "/tmp/c.ts"]);
    expect(prismaV7ApplyArgs(["migrate", "deploy"], "/tmp/c.ts")).toEqual(["migrate", "deploy", "--config", "/tmp/c.ts"]);
  });
});

describe("assessPrismaStandUp", () => {
  it("NO-GO with no schema.prisma", () => {
    const v = assessPrismaStandUp({ schemaPath: null, migrationsDir: null, scripts: {} });
    expect(v.canStandUp).toBe(false);
    expect(v.coverage).toBe("none");
  });
  it("full coverage + RLS-not-applicable disclosure when app is runnable", () => {
    const v = assessPrismaStandUp(migLayout());
    expect(v.canStandUp).toBe(true);
    expect(v.coverage).toBe("full");
    expect(v.limitations).toContain(RLS_NOT_APPLICABLE);
  });
  it("coverage=none (not rounded up) when the app can't be booted — no PostgREST fallback", () => {
    const v = assessPrismaStandUp(migLayout({ scripts: {} }));
    expect(v.canStandUp).toBe(true);
    expect(v.coverage).toBe("none");
    expect(v.limitations).toContain(RLS_NOT_APPLICABLE);
    expect(v.limitations.some((l) => /no dev\/build\/start script/.test(l))).toBe(true);
  });
});

// ---- orchestrator over an injected fake runner (no Docker) ------------------

const okDb = (over: Partial<StandUpResult> = {}): StandUpResult => ({ ok: true, output: "stood up + seeded", ...over });

function fakeRunner(over: Partial<PrismaStandUpRunner> = {}): PrismaStandUpRunner {
  return {
    standUpDb: () => okDb(),
    runApp: () => ({ ok: true, output: "app booted" }),
    pentest: (coverage) => ({ ok: true, findings: [], output: `probed (coverage=${coverage})` }),
    ...over,
  };
}

const run = (runner: PrismaStandUpRunner, layout = migLayout()) =>
  runPrismaDynamicValidation({ targetDir: dir, layout, artifactsDir: join(dir, "artifacts"), now: () => "2026-07-23T00:00:00.000Z", runner });

describe("runPrismaDynamicValidation", () => {
  it("full path: boots app, probes routes, writes an M2 artifact recording RLS not-applicable", () => {
    const r = run(fakeRunner());
    expect(r.standUp).toBe(true);
    expect(r.coverage).toBe("full");
    expect(r.artifactPath).not.toBeNull();
    expect(existsSync(r.artifactPath!)).toBe(true);
    expect(r.limitations).toContain(RLS_NOT_APPLICABLE);
    const artifact = JSON.parse(readFileSync(r.artifactPath!, "utf8")) as { summary: string; module: string };
    expect(artifact.module).toBe("M2");
    expect(artifact.summary).toMatch(/RLS matrix not-applicable/);
  });

  // 438-S6-1: the app step's note that --checkout-root let the install copy take a root above the target reaches the
  // run's notes, whether the app then booted or not.
  it.each([true, false])("carries the app step's install-copy note into the run's notes (app ok: %s, 438-S6-1)", (ok) => {
    const note = "the install copy's limit was the folder named with --checkout-root; copied: the workspace root ../.. from the target, which is the folder named with --checkout-root";
    const r = run(fakeRunner({ runApp: () => ({ ok, output: ok ? "app booted" : "next build failed", installNote: note }) }));
    expect(r.notes).toContain(note);
    expect(run(fakeRunner()).notes.some((line) => line.includes("--checkout-root"))).toBe(false);
  });

  // GitLab #4049: the report is built from the written pass, or from the reason when no pass is written.
  it("carries what the Prisma CLI, the build and the mints left running into the pass, or the reason when nothing was probed", () => {
    const [cli, app] = ["Harvey ended 1 process the npx step left running", "Harvey ended 2 processes the npm step left running"];
    const standUpDb = (): StandUpResult => ({ ...okDb(), leftovers: [cli] });
    const probed = run(fakeRunner({ standUpDb, runApp: () => ({ ok: true, output: "app booted", leftovers: [app] }) }));
    const scope = (JSON.parse(readFileSync(probed.artifactPath!, "utf8")) as { findings: Finding[] }).findings.map((f) => f.evidence).join("\n");
    for (const left of [cli, app]) expect(scope).toContain(left);
    const unprobed = run(fakeRunner({ standUpDb, runApp: () => ({ ok: false, output: "next build failed" }) }));
    expect(unprobed.artifactPath).toBeNull();
    expect(unprobed.reason).toMatch(new RegExp(`next build failed.*\\. ${cli}$`));
    expect(run(fakeRunner({ standUpDb, pentest: () => ({ ok: false, findings: [], output: "it broke" }) })).reason).toBe(`app-route pen-test failed against the local stack: it broke. ${cli}`);
  });

  // GitLab #2946: what the stand-up's environment readers refused reaches the M2 row as a limitation, and does not take
  // the place of the reason a run that booted no app gives for probing nothing.
  it.each([true, false])("carries the probe step's sources-not-read sentence into the run's limitations (app ok: %s, GitLab #2946)", (ok) => {
    const note = "example environment files or source folders of the target were found and not read, so no name or value behind them was given to the app or used to sign a session: .env.example (a link that resolves outside the audited tree; not followed or read)";
    const r = run(fakeRunner({ runApp: () => ({ ok, output: ok ? "app booted" : "next build failed" }), pentest: () => ({ ok: true, findings: [], output: "", sourcesNotRead: note }) }));
    expect(r.limitations).toContain(note);
    if (!ok) expect(r.reason).toContain("next build failed");
    // 388-R1-1: on the run whose app booted, the WRITTEN pass carries the sentence: in the summary the M2 row names and
    // in a "not probed" row of the scope statement. Coverage still reads as probed.
    if (ok) {
      expect(r.coverage).toBe("full");
      const text = readFileSync(r.artifactPath as string, "utf8");
      const written = JSON.parse(text) as { summary: string; findings: unknown[] };
      expect(written.summary.endsWith(`finding(s); ${note}`)).toBe(true);
      expect(written.findings.some((f) => JSON.stringify(f).includes("example environment files or source folders found and not read") && JSON.stringify(f).includes(note))).toBe(true);
      expect(readFileSync(run(fakeRunner()).artifactPath as string, "utf8")).not.toContain("found and not read");
    }
    expect(run(fakeRunner()).limitations.some((line) => line.includes("found and not read"))).toBe(false);
  });

  it("passes 'full' coverage to pentest only after a successful app boot", () => {
    let seen: string | undefined;
    run(fakeRunner({ pentest: (coverage) => { seen = coverage; return { ok: true, findings: [], output: "" }; } }));
    expect(seen).toBe("full");
  });

  it("app-boot failure ⇒ coverage none, NO artifact (no PostgREST fallback to probe), honest limitation", () => {
    const r = run(fakeRunner({ runApp: () => ({ ok: false, output: "next build failed: missing env" }) }));
    expect(r.coverage).toBe("none");
    expect(r.artifactPath).toBeNull();
    expect(r.limitations.some((l) => /failed to boot/.test(l) && /no PostgREST/.test(l))).toBe(true);
    // GitLab #1583 — no pass, but the measured reason is recorded for run-audit's M2 row.
    const record = JSON.parse(readFileSync(r.notAssessedPath!, "utf8")) as { module: string; target: string; reason: string; provenance: string };
    expect(record).toMatchObject({ module: "M2", target: dir, provenance: "MEASURED" });
    expect(record.reason).toContain("the app failed to boot (next build failed: missing env)");
    expect(record.reason).toContain("authenticated cross-tenant BOLA probe (M2-APP-XTENANT-BOLA) — did NOT run");
  });

  // GitLab #2082 criterion 7: the Prisma path's reason and its migrate finding are redacted by the stand-up's own values.
  it("hides the Prisma stand-up's credentials in its not-assessed record and its migrate finding (GitLab #2082)", () => {
    const cookie = "base64-Zq9FakePrismaSessionCookie";
    const credentialEnvironment = () => ({ HARVEY_APP_COOKIE_A: cookie });
    const said = `request with ${cookie} failed: connection refused`;
    const booted = run(fakeRunner({ credentialEnvironment, runApp: () => ({ ok: false, output: `next build failed: ${said}` }) }));
    const record = JSON.parse(readFileSync(booted.notAssessedPath!, "utf8")) as { reason: string };
    expect(record.reason).toContain("the app failed to boot (next build failed: request with [REDACTED] failed: connection refused)");
    const migrated = run(fakeRunner({ credentialEnvironment, standUpDb: () => okDb({ ok: false, migrationApplyFailed: true, output: `P3009 ${said}` }) }));
    for (const text of [record.reason, JSON.stringify(migrated.findings)]) expect(text).not.toContain("Zq9FakePrismaSessionCookie");
    expect(JSON.stringify(migrated.findings)).toContain("P3009 request with [REDACTED] failed");
  });

  // GitLab #3953: the reason was the LAST limitation, so a skipped table stood where the missing start script belongs.
  const skip = (table: string) => ({ table, constraint: `${table}_check`, reason: "check_violation" });
  const skipSentence = (table: string) => `seed: table "${table}" was SKIPPED — its seed rows were refused on ${table}_check (check_violation); Harvey's generic two-tenant seed could not produce valid rows for this table, so its cross-tenant isolation was NOT probed`;
  const CAUSE = "Prisma DB stood up but no app-route surface was probed — no dev/build/start script";

  it.each([[["invoices"]], [["invoices", "members"]], [["members", "invoices"]], [Array.from({ length: 30 }, (_, i) => `table_${i}`)]])("with no runnable app the reason names the missing start script, whatever tables were skipped (%#, GitLab #3953)", (tables) => {
    const r = run(fakeRunner({ standUpDb: () => okDb({ seedSkips: tables.map(skip) }) }), migLayout({ scripts: {} }));
    expect(r.reason).toContain(CAUSE);
    expect(r.reason.endsWith("(the schema still reproduces on the local Postgres)")).toBe(true);
    for (const table of tables) expect(r.limitations).toContain(skipSentence(table));
    const record = JSON.parse(readFileSync(r.notAssessedPath!, "utf8")) as { reason: string };
    // The skipped tables follow the cause, outside the cut a long reason takes; past 20 the record states how many it leaves out.
    expect(record.reason).toContain("no dev/build/start script — the app can't be booted");
    for (const table of tables.slice(0, 20)) expect(record.reason).toContain(skipSentence(table).replace(/^seed: /, ""));
    expect(record.reason).not.toContain("seed: seed:");
    if (tables.length > 20) expect(record.reason).toContain(`${tables.length - 20} more skipped table(s) are not named here`);
  });

  it("keeps the reason for no runnable app and no skipped table as it was (GitLab #3953)", () => {
    const r = run(fakeRunner(), migLayout({ scripts: {} }));
    expect(r.reason.startsWith(CAUSE)).toBe(true);
  });

  it("the delivered M2 row names the missing start script and the skipped table (GitLab #3953)", async () => {
    const r = run(fakeRunner({ standUpDb: () => okDb({ seedSkips: [skip("invoices")] }) }), migLayout({ scripts: {} }));
    const ctx: RunContext = {
      targetDir: dir, env: { connected: false, dynamic: false, llm: false }, exec: async () => ({ ok: true, output: "" }),
      exists: existsSync, now: Date.parse("2026-07-23T00:00:00.000Z"), artifactsDir: dirname(r.notAssessedPath!),
      readArtifact: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
    };
    const runners = AUDIT_RUNNERS.map((runner) => (runner.module === "M2" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stood in" }) }));
    const result = await runAudit(runners, ctx);
    const meta = { client: "C", subtitle: "s", date: "2026-07-23", commit: "abc", auditor: "a", confidential: true, overallHealth: 5, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "M2", methodology: "Dynamic", outOfScope: "none" };
    const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta, result.hotspots, result.dataMap, result.testQuality);
    const row = document.coverage!.find((c) => c.module === "M2")!;
    expect(JSON.stringify(row)).toContain("no dev/build/start script");
    const html = buildHtml(document);
    for (const text of ["no app-route surface was probed — no dev/build/start script", "was SKIPPED", "invoices_check"]) expect(html, text).toContain(text);
  });

  it("schema-apply failure ⇒ M2-PRISMA-MIGRATE finding AND an artifact (a real M2 finding, not a skip)", () => {
    const r = run(fakeRunner({ standUpDb: () => okDb({ ok: false, migrationApplyFailed: true, output: "P3009 migrate failed" }) }));
    expect(r.findings.map((f) => f.id)).toContain("M2-PRISMA-MIGRATE");
    expect(r.artifactPath).not.toBeNull();
  });

  it("the migrate finding quotes the CLI's paths without the operator's folder (GitLab #3432)", () => {
    const r = run(fakeRunner({ standUpDb: () => okDb({ ok: false, migrationApplyFailed: true, output: `Prisma schema loaded from ${join(dir, "prisma/schema.prisma")}\nP3009 migrate failed` }) }));
    const finding = r.findings.find((f) => f.id === "M2-PRISMA-MIGRATE")!;
    expect(finding.evidence).toContain("Prisma schema loaded from <target>/prisma/schema.prisma");
    expect(finding.evidence).not.toContain(dir);
  });

  it("seed-apply failure ⇒ honest requires-live-run, NO artifact, NO client finding (harness issue)", () => {
    const r = run(fakeRunner({ standUpDb: () => okDb({ ok: false, seedApplyFailed: true, output: "seed insert violated x" }) }));
    expect(r.findings).toHaveLength(0);
    expect(r.artifactPath).toBeNull();
    expect(r.reason).toMatch(/harness\/seed issue/);
  });

  it("NO-GO layout ⇒ no artifact, canStandUp reason surfaced", () => {
    const r = run(fakeRunner(), { schemaPath: null, migrationsDir: null, scripts: {} });
    expect(r.standUp).toBe(false);
    expect(r.artifactPath).toBeNull();
  });

  it("proven app-route findings flow into the artifact", () => {
    const finding = { ...{ title: "t", severity: "Info", confidence: "Review", category: "c", taxonomy: "M1 — Test", location: "x.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 }, id: "M2-APP-IDOR-OBJECT", title: "x", severity: "High" } as unknown as Finding;
    const r = run(fakeRunner({ pentest: () => ({ ok: true, findings: [finding], output: "1 proven" }) }));
    expect(r.findings.map((f) => f.id)).toContain("M2-APP-IDOR-OBJECT");
    expect(r.artifactPath).not.toBeNull();
  });

  it("folds the pentest step's app-route scope row into the ledger written to M2.pass.json (GitLab #1786)", () => {
    const row = { surface: "app HTTP routes (Next.js route handlers discovered from the source tree)", status: "probed" as const, detail: "route-group folders are dropped from the path" };
    const r = run(fakeRunner({ pentest: () => ({ ok: true, findings: [], output: "", scopeRows: [row] }) }));
    const pass = JSON.parse(readFileSync(r.artifactPath!, "utf8")) as { findings: Finding[] };
    expect(pass.findings.find((f) => f.id === "M2-SCOPE-RECONSTRUCTION")!.evidence).toContain("[probed] app HTTP routes (Next.js route handlers discovered from the source tree) — route-group folders are dropped from the path");
  });

  // GitLab #1675 — the Prisma path's ledger named webhook replay but said nothing specific about active
  // exploitation, and claimed the PostgREST-only data-residue probes ran. Rendered here from the
  // M2.pass.json the run writes, through the client report renderer, so the rows are proven to reach
  // the deliverable rather than only the in-memory finding.
  it("delivers a not-probed row for every Supabase-path suite this path does not run, to M2.pass.json and the rendered report (GitLab #1675)", () => {
    const anonRow = { surface: "identity: unauthenticated (anon)", status: "probed" as const, detail: "the anon key with no session, across every scoped table × verb" };
    const r = run(fakeRunner({ standUpDb: () => okDb({ scopeRows: [anonRow] }) }));
    const pass = JSON.parse(readFileSync(r.artifactPath!, "utf8")) as { findings: Finding[] };
    const ledger = pass.findings.find((f) => f.id === "M2-SCOPE-RECONSTRUCTION")!.evidence;
    const line = (surface: string) => ledger.split("\n").find((l) => l.includes(surface)) ?? "";

    const exploit = line("active exploitation (SSRF");
    expect(exploit).toMatch(/^ {2}\[not probed\] active exploitation/);
    expect(exploit).toContain("the Prisma stand-up does not run the active-exploitation suite");
    expect(exploit).toContain("Provenance: MEASURED");
    expect(exploit).toContain("Falsifier: this row is wrong once src/pentest/prisma-standup.ts drives that pentest.ts mode (--mode=active-exploit)");
    expect(ledger.split("\n").filter((l) => l.includes("active exploitation (SSRF")).length).toBe(1);
    expect(line("authentication attacks and session lifecycle")).toMatch(/\[not probed\].*Provenance: MEASURED.*--mode=auth-attack/);
    expect(line("Supabase service doors")).toMatch(/\[not probed\].*no Supabase service was started/);
    expect(line("data residue after deletion")).toMatch(/\[not probed\]/);
    expect(ledger).not.toContain("TENANT TEARDOWN was PROBED");
    expect(line("identity: unauthenticated (anon)")).toContain("against the app's own HTTP routes");
    expect(ledger).not.toContain("the anon key with no session");

    const meta = { client: "Prisma ledger", subtitle: "GitLab #1675", date: "2026-11-07", commit: "abc", auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "M2 scope", scope: "M2", methodology: "Dynamic", outOfScope: "Other modules" };
    const html = buildHtml({ meta, findings: pass.findings });
    for (const text of ["the Prisma stand-up does not run the active-exploitation suite", "--mode=active-exploit", "a Prisma app runs its own authentication", "no Supabase service was started"]) {
      expect(html, text).toContain(text);
    }
  });

  // #1280 — the Prisma path builds the same M2 scope statement, so it reads the same engagement
  // evidence. Without this, deleting its one-line wiring leaves the whole suite green.
  it("reads the engagement's connected pass into its scope statement", () => {
    const artifacts = join(dir, "artifacts");
    mkdirSync(artifacts, { recursive: true });
    writeFileSync(
      join(artifacts, "M1.pass.json"),
      JSON.stringify({
        module: "M1", target: dir, pass: "connected", generatedAt: "2026-07-22T00:00:00.000Z",
        findings: [{ ...{ title: "t", severity: "Info", confidence: "Review", category: "c", taxonomy: "M1 — Test", location: "x.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 }, id: "SB-DRIFT-00", evidence: "The deployed database was compared against the end state of 2 committed migration files." }],
      }),
    );
    const r = run(fakeRunner());
    const scope = r.findings.find((f) => f.id === "M2-SCOPE-RECONSTRUCTION")!;
    expect(scope.evidence).toMatch(/PROD-VS-MIGRATION DRIFT WAS OBSERVED ON THIS ENGAGEMENT/);
  });
});
