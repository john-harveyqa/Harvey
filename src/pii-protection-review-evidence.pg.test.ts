// GitLab #3099 — M10's protection checks against a REAL PostgreSQL engine: the answer-key fixture
// (src/scan/__fixtures__/m10-protection/evidence.sql) is applied, the live tier's own catalog reads, classifier and
// checks run on it, and what they produce goes through the M10 runner, the assembled document and the rendered report.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process), in the pg-controls lane (tools/pg-controls.vitest.config.ts)
// like the other *.pg.test.ts files.
import { randomBytes, randomInt } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { buildDataMap, gatherProtectionEvidence, gatherProtectionFacts } from "../tools/pii-classify.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { piiProtectionFindings, piiProtectionScope, type ClassifiedColumn } from "./pii-protection-review.js";
import { protectionScopeClass } from "./pii-protection-review-catalog.js";
import { callerDependence, loadProtectionEvidence, maskSqlLiterals, readOnlyTransaction, readProtectionStatement, type EvidenceTransaction, type ProtectionCheck } from "./pii-protection-review-evidence.js";

const FIXTURE = new URL("./scan/__fixtures__/m10-protection/evidence.sql", import.meta.url);
const SAMPLE_STATEMENT = new URL("../targets/sample-app/supabase/protection-statement.sample.json", import.meta.url).pathname;
const FIXTURE_SQL = readFileSync(FIXTURE, "utf8");

/** PGlite shaped like the postgres.js client pii-classify is given: unsafe(text, parameters) and begin(body). */
function asDriver(db: PGlite, prelude: string[] = []) {
  const unsafe = async (text: string, parameters: unknown[] = []) => (await db.query<Record<string, unknown>>(text, parameters)).rows;
  return {
    unsafe,
    begin: <T>(body: (tx: { unsafe: typeof unsafe }) => Promise<T>) => db.transaction(async (tx) => {
      const query = async (text: string, parameters: unknown[] = []) => (await tx.query<Record<string, unknown>>(text, parameters)).rows;
      const result = await body({ unsafe: async (text, parameters) => {
        const rows = await query(text, parameters);
        if (/^set transaction read only$/i.test(text)) for (const statement of prelude) await query(statement);
        return rows;
      } });
      return result;
    }),
  };
}
const transactionOf = (db: PGlite): EvidenceTransaction => (body) => db.transaction((tx) => body(async (text, parameters = []) => (await tx.query<Record<string, unknown>>(text, parameters)).rows));

const classifiedOf = (dataMap: ReturnType<typeof buildDataMap>): ClassifiedColumn[] => Object.values(dataMap).flatMap((t) => t.columns
  .filter((c) => c.infotype !== "OPAQUE_JSON_BLOB" && c.infotype !== "FREE_TEXT_REVIEW")
  .map((c) => ({ schema: t.schema!, table: t.table!, column: c.column, category: c.category as ClassifiedColumn["category"], infotype: c.infotype, encrypted: false })));

const temporary: string[] = [];
const statementFile = (content: unknown): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-3099-"));
  temporary.push(dir);
  const path = join(dir, "statement.json");
  writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content));
  return path;
};
const SECTION = { status: "in-place", statement: "Daily encrypted backups; restore tested quarterly.", evidence: ["made-up backup policy BK-1"] };
const STATEMENT = { schemaVersion: 1, kind: "harvey-m10-protection-statement", attestedBy: "Made-up Operator, Platform lead", attestedOn: "2026-12-17", scope: "made-up production project", backups: SECTION, keyManagement: { ...SECTION, statement: "Keys in a managed key store, rotated yearly." } };

const META: ReportMeta = { client: "M10 synthetic fixture", subtitle: "Protection checks", date: "2026-12-17", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Review", authModel: "PostgreSQL roles/RLS", headline: "Protection evidence", scope: "In-process PostgreSQL; synthetic rows only", methodology: "Catalog queries", outOfScope: "Live clients" };

const SCHEMAS = ["app", "internal"];
const EXPOSED = ["app"];
const flaggedNames = (findings: readonly Finding[], prefix: string) => findings.filter((f) => f.id.startsWith(prefix)).map((f) => f.location).sort();
const classifiedIn = async (db: PGlite): Promise<ClassifiedColumn[]> => classifiedOf(buildDataMap((await gatherProtectionFacts(asDriver(db), { schemas: SCHEMAS, schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: EXPOSED })).columns));
const baseOnly = (columns: readonly ClassifiedColumn[]) => columns.filter((c) => c.table === "patients");

// The production seam: the classifier's findings, the protection checks and M10-PROT-00 as pii-classify writes them, the M10
// runner reading them back, the assembled document, the rendered report and the SARIF export.
async function delivered(db: PGlite, classified: ClassifiedColumn[], statementPath?: string) {
  const facts = await gatherProtectionFacts(asDriver(db), { schemas: SCHEMAS, schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: EXPOSED });
  const result = await loadProtectionEvidence(transactionOf(db), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified, ...(statementPath ? { statementPath } : {}) });
  const access = piiProtectionFindings(classified, facts.facts);
  const scope = piiProtectionScope({ assessed: true, detail: facts.detail, columnsChecked: classified.length, unprotected: access.length, coverage: protectionScopeClass(facts.verdict), checks: result.checks });
  const written = [scope, ...access, ...result.findings];
  const verdict = { ...facts.verdict, checks: result.checks.map(({ id, state, examined, flagged }: ProtectionCheck) => ({ id, state, examined, flagged })) };
  const m10 = AUDIT_RUNNERS.find((r) => r.module === "M10")!;
  const runners: ModuleRunner[] = AUDIT_MODULES.map((module) => module === "M10" ? m10 : { module, producers: [], typed: true as const, run: () => ({ kind: "not-assessed" as const, reason: "outside this focused fixture", provenance: "MEASURED" as const, falsifier: "run this module" }) });
  const context: RunContext = {
    targetDir: "/fixture", env: { connected: true, dynamic: false, llm: false }, captureDir: "/capture", exists: () => false,
    exec: async () => ({ ok: true, output: `Scanned ${facts.columns.length} columns. PII-bearing columns: ${classified.length} across 1 tables.` }),
    readFindings: (path) => (path.endsWith("M10.json") ? written : []),
    readArtifact: (path) => (path.endsWith("M10-scope.json") ? JSON.parse(JSON.stringify(verdict)) : undefined),
  };
  const run = await runAudit(runners, context);
  const document = assembleEngagementDocument(run.recorded, context.env, run.findings, META);
  return { scope, result, document, html: buildHtml(document), sarif: JSON.stringify(toSarif(document.findings, { coverageAbsent: "Focused synthetic M10 validation." })) };
}

describe("M10 protection checks on a real engine (GitLab #3099)", () => {
  let db: PGlite;
  let classified: ClassifiedColumn[];
  beforeAll(async () => {
    db = new PGlite();
    await db.exec(FIXTURE_SQL);
    classified = await classifiedIn(db);
  });
  afterAll(async () => {
    await db?.close();
    for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  const evidence = (options: { statementPath?: string; classified?: ClassifiedColumn[]; schemas?: string[]; exposed?: string[] | null } = {}) =>
    gatherProtectionEvidence(asDriver(db), { schemas: options.schemas ?? SCHEMAS, classified: options.classified ?? classified, ...(options.exposed === null ? {} : { exposedSchemas: options.exposed ?? EXPOSED }), ...(options.statementPath ? { statementPath: options.statementPath } : {}) });

  // The live inventory reads views' columns too, so the classifier names them as well as the table's.
  it("classifies the fixture's classified columns through the shipping classifier", () => {
    expect(classified.filter((c) => c.table === "patients").map((c) => c.column).sort()).toEqual(["email", "ssn"]);
    expect(classified.some((c) => c.table === "p_outer_two" && c.column === "email")).toBe(true);
  });

  it("flags every planted positive and clears every planted negative, with an examined count per check", async () => {
    const result = await evidence({ statementPath: statementFile(STATEMENT) });
    expect(flaggedNames(result.findings, "M10-PROT-VIEW-")).toEqual(["app.p_outer_three", "app.p_outer_two", "app.p_patient_directory", "app.p_patient_snapshot"]);
    expect(flaggedNames(result.findings, "M10-PROT-RPC-")).toEqual(["app.p_dump_commented()", "app.p_dump_current_user()", "app.p_dump_signed_in()", "app.p_lookup_patient(p_email text)", "app.p_run_report(q text)"]);
    expect(flaggedNames(result.findings, "M10-PROT-POLICY-")).toEqual([
      "app.patients (policy p_patients_claims_role)", "app.patients (policy p_patients_db_role)", "app.patients (policy p_patients_header)",
      "app.patients (policy p_patients_role)", "app.patients (policy p_patients_setting)", "app.patients (policy p_patients_setting_and_role)",
    ]);
    expect(flaggedNames(result.findings, "M10-PROT-STORAGE-")).toEqual(["storage.buckets `p-avatars`", "storage.objects (policy p_exports_read_anon)"]);
    expect(result.findings.filter((f) => /M10-PROT-(BACKUP|KEYS)-/.test(f.id))).toEqual([]);
    expect(result.checks.map((c) => [c.id, c.state, c.examined, c.flagged])).toEqual([
      ["views", "examined", 10, 4], ["functions", "examined", 11, 5], ["policies", "examined", 10, 6], ["storage", "examined", 6, 2],
      ["backups", "examined", 1, 0], ["keyManagement", "examined", 1, 0],
    ]);
    for (const finding of result.findings) expect(finding).toMatchObject({ precisionTier: "review", category: "Data protection", taxonomy: "M10 — PII/PHI/PCI protection" });
    const counts = { VIEW: 4, RPC: 5, POLICY: 6, STORAGE: 2 };
    expect(result.findings.map((f) => f.id)).toEqual(Object.entries(counts).flatMap(([check, n]) => Array.from({ length: n }, (_, i) => `M10-PROT-${check}-${String(i + 1).padStart(2, "0")}`)));
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")).toMatchObject({ severity: "High" });
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")!.evidence).toContain("app.patients.ssn (SENSITIVE_PII/US_SSN)");
    // The heuristic's limits travel with every caller-check finding.
    for (const prefix of ["M10-PROT-VIEW-", "M10-PROT-RPC-"]) for (const f of result.findings.filter((x) => x.id.startsWith(prefix))) expect(f.evidence).toContain("whether the comparison isolates every row is not judged");
  });

  // 164-R1-1: neither a trigger function nor a definer helper outside the API schemas is callable as an RPC.
  it("does not take a trigger function or a helper in a schema the API does not serve for an RPC", async () => {
    const result = await evidence();
    const rpc = flaggedNames(result.findings, "M10-PROT-RPC-");
    expect(rpc.some((l) => l.includes("n_handle_new_user") || l.includes("n_lookup_internal"))).toBe(false);
    const functions = result.checks.find((c) => c.id === "functions")!;
    expect(functions.text).toContain("trigger functions, aggregates, window functions and installed extensions left out");
    expect(functions.text).toContain("API-exposed schemas app");
    // With the API's schema list unknown, public alone is read as exposed, and the check says so.
    const unknown = await evidence({ exposed: null });
    expect(unknown.checks.find((c) => c.id === "functions")!.text).toContain("only public (PostgREST's default) is read as exposed");
    expect(flaggedNames(unknown.findings, "M10-PROT-RPC-")).toEqual([]);
    expect(flaggedNames(unknown.findings, "M10-PROT-VIEW-")).toEqual([]);
  });

  // 164-R1-4: what counts as a caller check, shape by shape.
  it.each([
    ["owner_id = auth.uid()", ["identity"]],
    ["(owner_id = ( SELECT auth.uid() AS uid))", ["identity"]],
    ["(owner_id = (((current_setting('request.jwt.claims'::text, true))::json ->> 'sub'::text))::uuid)", ["identity"]],
    ["auth.uid() is not null", ["identity-unbound"]],
    ["-- owner_id = auth.uid()\ntrue", []],
    ["note = 'owner_id = auth.uid()'", []],
    ["current_user = 'authenticated'", ["role"]],
    ["((current_setting('request.jwt.claims'::text, true))::json ->> 'role'::text) = 'authenticated'::text", ["role"]],
    ["tenant_id::text = current_setting('app.tenant', true) and current_user <> 'anon'", ["role", "session-setting"]],
  ])("reads %s as %j", (predicate, kinds) => {
    // The planted policies and functions in the fixture carry these shapes through the real engine (the first test); this is
    // the same reading on the deparsed and the hand-written forms, comments and string literals included.
    expect(callerDependence([predicate])).toEqual(kinds);
  });

  // 164-R1-5: an owner-rights view over a security_invoker view of the classified table is followed down to the table.
  it("follows nested views to the classified table, two and three levels down", async () => {
    const result = await evidence({ classified: baseOnly(classified) });
    const two = result.findings.find((f) => f.location === "app.p_outer_two")!;
    const three = result.findings.find((f) => f.location === "app.p_outer_three")!;
    expect(two.evidence).toContain("app.patients.email (PII/EMAIL), 2 view level(s) down");
    expect(three.evidence).toContain("app.patients.email (PII/EMAIL), 3 view level(s) down");
    expect(result.checks.find((c) => c.id === "views")!.text).toMatch(/following [1-9]\d* nested view\(s\) up to 8 levels/);
  });

  it("reports, and does not clear, a view whose nesting is deeper than the walk follows", async () => {
    const deep = new PGlite();
    try {
      const chain = Array.from({ length: 10 }, (_, i) => `create view app.v${i + 1} with (security_invoker = true) as select id, email from ${i === 0 ? "app.patients" : `app.v${i}`};`).join("\n");
      await deep.exec(`${FIXTURE_SQL}\n${chain}\ncreate view app.p_too_deep as select id, email from app.v10;\ngrant select on app.p_too_deep to anon;`);
      const result = await gatherProtectionEvidence(asDriver(deep), { schemas: ["app"], exposedSchemas: EXPOSED, classified: baseOnly(classified) });
      const row = result.findings.find((f) => f.location === "app.p_too_deep")!;
      expect(row.evidence).toContain("the walk stopped before reaching base tables");
      expect(result.checks.find((c) => c.id === "views")!.text).toContain("The walk stopped at 8 levels for app.p_too_deep, app.v10, app.v9; those are reported, not cleared.");
    } finally { await deep.close(); }
  });

  // Several units are judged in one run, so a judgement kept across units would show here: the same verdicts come out
  // whatever order the classified columns and schemas are given in, and a second unclassified schema changes none.
  it("gives the same per-unit verdicts in several orders and beside other schemas", async () => {
    const baseline = await evidence();
    await db.exec("create schema other; create view other.v as select 1 as x;");
    try {
      for (const run of [await evidence({ classified: [...classified].reverse() }), await evidence({ schemas: ["other", ...SCHEMAS] }), await evidence({ schemas: [...SCHEMAS, "other"], classified: [...classified].reverse() })]) {
        expect(run.findings.map((f) => [f.id, f.location])).toEqual(baseline.findings.map((f) => [f.id, f.location]));
      }
      expect((await evidence({ schemas: ["other", ...SCHEMAS] })).checks.find((c) => c.id === "views")!.examined).toBe(11);
    } finally { await db.exec("drop schema other cascade;"); }
  });

  it("reads each check as not applicable from a measured absence, never from a failed read", async () => {
    const empty = new PGlite();
    try {
      await empty.exec("create schema app; create table app.notes (id int, label text);");
      const result = await gatherProtectionEvidence(asDriver(empty), { schemas: ["app"], classified: [], statementPath: statementFile(STATEMENT) });
      expect(result.checks.slice(0, 4).map((c) => [c.id, c.state])).toEqual([["views", "not-applicable"], ["functions", "not-applicable"], ["policies", "not-applicable"], ["storage", "not-applicable"]]);
      expect(result.checks.find((c) => c.id === "storage")!.text).toContain("no storage schema");
      await empty.exec("create schema storage; create table storage.buckets (id text primary key, name text, public boolean);");
      expect((await gatherProtectionEvidence(asDriver(empty), { schemas: ["app"], classified: [] })).checks.find((c) => c.id === "storage")!.text).toContain("holds no bucket");
    } finally { await empty.close(); }
  });

  it.each([
    ["a view in place of storage.buckets", "alter table storage.buckets rename to buckets_real; create view storage.buckets as select * from storage.buckets_real;", "it is not a plain table"],
    ["an expression index the planner evaluates", "create index buckets_lower on storage.buckets (lower(name));", "expression or partial index"],
    ["a public column of a domain type", "create domain storage.flag as boolean check (value is not null); alter table storage.buckets alter column public type storage.flag;", "not stored pg_catalog text and boolean"],
  ])("refuses to read storage.buckets with %s and reads the storage check not run", async (_name, change, reason) => {
    const shaped = new PGlite();
    try {
      await shaped.exec(FIXTURE_SQL);
      await shaped.exec(change);
      const storage = (await gatherProtectionEvidence(asDriver(shaped), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified })).checks.find((c) => c.id === "storage")!;
      expect(storage).toMatchObject({ state: "not-run" });
      expect(storage.text).toContain(reason);
    } finally { await shaped.close(); }
  });

  it("reads storage not run, not empty, when row security applies to the scanning role", async () => {
    await db.exec("create role m10_reader nologin; grant usage on schema storage, app to m10_reader; grant select on storage.buckets, storage.objects to m10_reader;");
    try {
      const result = await gatherProtectionEvidence(asDriver(db, ["set local role m10_reader"]), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified });
      expect(result.checks.find((c) => c.id === "storage")).toMatchObject({ state: "not-run", examined: 0 });
    } finally { await db.exec("drop owned by m10_reader; drop role m10_reader;"); }
  });

  it("runs every read in a transaction PostgreSQL holds read-only", async () => {
    const run = readOnlyTransaction(transactionOf(db));
    // PostgreSQL's own refusal, not the confirmation check's: the transaction was confirmed read-only and the write reached the server.
    await expect(run((query) => query("create table app.written (x int)"))).rejects.toThrow(/cannot execute CREATE TABLE in a read-only transaction/);
    expect((await db.query("select pg_catalog.to_regclass('app.written') is null as absent")).rows[0]).toEqual({ absent: true });
  });

  it.each([
    ["no statement", undefined, ["not-supplied", "not-supplied"], "not assessed in this run: no protection statement was supplied"],
    ["a statement that is not JSON", "not json", ["not-run", "not-run"], "not JSON"],
    ["a statement with an extra key", { ...STATEMENT, note: "x" }, ["not-run", "not-run"], "outside the statement schema"],
    ["a statement with no key-management section", { ...STATEMENT, keyManagement: undefined }, ["examined", "not-run"], "has no keyManagement section"],
    ["a statement whose attested control names no evidence", { ...STATEMENT, backups: { ...SECTION, evidence: [] } }, ["not-run", "not-run"], "at least one reference"],
    ["a statement that scopes backups out", { ...STATEMENT, backups: { status: "not-requested", statement: "Backups are the hosting provider's; not part of this engagement.", evidence: [] } }, ["not-requested", "examined"], "not requested for this engagement"],
    ["a statement dated on a day that does not exist", { ...STATEMENT, attestedOn: "2026-02-31" }, ["not-run", "not-run"], "a real date"],
    ["a statement dated in the future", { ...STATEMENT, attestedOn: "2099-01-01" }, ["not-run", "not-run"], "not after the day of the run"],
    ["a statement larger than 64 KiB", { ...STATEMENT, scope: "x".repeat(70 * 1024) }, ["not-run", "not-run"], "larger than 65536 bytes"],
  ])("reads the operator statement: %s", async (_name, content, states, text) => {
    const result = await evidence({ ...(content === undefined ? {} : { statementPath: statementFile(content) }) });
    const statement = result.checks.filter((c) => c.source === "operator-statement");
    expect(statement.map((c) => c.state)).toEqual(states);
    expect(statement.map((c) => c.text).join(" ")).toContain(text);
  });

  it("turns a control stated as not in place into a finding, attributed to the statement's author and digest", async () => {
    const result = await evidence({ statementPath: SAMPLE_STATEMENT });
    const parsed = readProtectionStatement(SAMPLE_STATEMENT);
    expect("statement" in parsed).toBe(true);
    const sha = "sha256" in parsed ? parsed.sha256 : "";
    expect(result.checks.slice(4).map((c) => [c.id, c.state, c.flagged])).toEqual([["backups", "examined", 0], ["keyManagement", "examined", 1]]);
    const keys = result.findings.find((f) => f.id === "M10-PROT-KEYS-01")!;
    expect(keys).toMatchObject({ severity: "High", location: "(engagement-wide)" });
    expect(keys.evidence).toContain(`statement sha256 ${sha}`);
    expect(keys.evidence).toContain("[ATTESTED — operator statement");
  });

  it("masks a credential an operator pasted into the statement before it reaches the report", async () => {
    const pasted = "ghp_" + randomBytes(18).toString("hex");
    const result = await evidence({ statementPath: statementFile({ ...STATEMENT, keyManagement: { status: "not-in-place", statement: `The deploy token ${pasted} is shared by the team.`, evidence: ["made-up ticket KM-1"] } }) });
    const keys = result.findings.find((f) => f.id === "M10-PROT-KEYS-01")!;
    expect(keys.evidence).toContain("[REDACTED]");
    expect(JSON.stringify(result)).not.toContain(pasted);
  });

  it("delivers every check's result to the M10 row, the document and the report when every check has one", async () => {
    const { scope, document, html } = await delivered(db, classified, statementFile(STATEMENT));
    // The operator's allowlist leaves the storage schema's tables out on purpose: scope left out, not a step that failed.
    expect(scope.coverageClass).toBe("optional-scope");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("ran");
    expect(row.notes!.join(" ")).toContain("every protection check were assessed");
    expect(row.notes!.join(" ")).not.toContain("protection remains partial");
    expect(validateFindings(document).ok).toBe(true);
    for (const text of ["M10-PROT-VIEW-01", "app.p_patient_directory", "M10-PROT-RPC-02", "p_patients_header", "p-avatars", "Made-up Operator, Platform lead", "views examined 10 (4 flagged)"]) expect(html).toContain(text);
  });

  // Supervisor decision (operator unavailable): with no statement file the two checks are scope this run left out, so M10
  // keeps the status the rest of the run gives it, and the two items are listed as not assessed in this run.
  it("keeps M10 at the status the rest of the run gives it when no statement was supplied, listing the two items", async () => {
    const { scope, document, html } = await delivered(db, classified);
    expect(scope.coverageClass).toBe("optional-scope");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("ran");
    expect(row.notices!.map((n) => [n.id, n.class])).toEqual([["M10-PROT-00", "optional-scope"]]);
    expect(row.notes!.join(" ")).toContain("not assessed in this run: backups, key management");
    expect(row.notes!.join(" ")).not.toContain("protection remains partial");
    expect(html).toContain("no protection statement was supplied");
  });

  it("reads M10 partial when a statement was supplied and refused", async () => {
    const { scope, document } = await delivered(db, classified, statementFile("not json"));
    expect(scope.coverageClass).toBe("core-not-run");
    expect(scope.title).toContain("not run: backups, keyManagement");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("partial");
    expect(row.notes!.join(" ")).toContain("protection remains partial (backups, key management require evidence");
  });

  // 164-S1-1 / 164-R1-2: client SQL quoted in a finding prints its literals as the placeholder. Values built at run time in
  // each literal form, in a flagged row policy, a flagged storage policy, a flagged definer function and a flagged view.
  it("prints no literal of the client's SQL, in any form, in the document, the report or the SARIF", async () => {
    const hex = () => randomBytes(20).toString("hex");
    const planted = { plain: hex(), escape: hex(), dollar: hex(), tagged: hex(), bytea: hex(), bits: hex(), storage: hex(), storageName: hex(), body: hex(), view: hex(), number: String(randomInt(100_000_000, 999_999_999)) + String(randomInt(100_000, 999_999)) };
    const leaky = new PGlite();
    try {
      await leaky.exec(FIXTURE_SQL);
      await leaky.exec(`
        create policy p_leaky_header on app.patients for select to anon using (
          (current_setting('request.headers', true)::json ->> 'x-partner-key') in ('${planted.plain}', E'${planted.escape}', $$${planted.dollar}$$, $k$${planted.tagged}$k$)
          or octet_length(email) = ${planted.number} or email::bytea = '\\x${planted.bytea}'::bytea or X'${planted.bits}' = X'00');
        create policy p_leaky_storage on storage.objects for select to anon using (bucket_id = '${planted.storage}' and name <> $$${planted.storageName}$$);
        create function app.p_leaky_function() returns setof app.patients language sql stable security definer as $f$ select * from app.patients where email <> '${planted.body}' $f$;
        create view app.p_leaky_view as select id, email from app.patients where email <> '${planted.view}';
        grant select on app.p_leaky_view to anon;`);
      const { result, document, html, sarif } = await delivered(leaky, await classifiedIn(leaky), statementFile(STATEMENT));
      // The planted rows are flagged, so their quotes were built.
      expect(flaggedNames(result.findings, "M10-PROT-POLICY-")).toContain("app.patients (policy p_leaky_header)");
      expect(flaggedNames(result.findings, "M10-PROT-STORAGE-")).toContain("storage.objects (policy p_leaky_storage)");
      expect(flaggedNames(result.findings, "M10-PROT-RPC-")).toContain("app.p_leaky_function()");
      expect(flaggedNames(result.findings, "M10-PROT-VIEW-")).toContain("app.p_leaky_view");
      expect(result.findings.find((f) => f.location === "app.patients (policy p_leaky_header)")!.evidence).toContain("current_setting('request.headers'");
      const outputs = { document: JSON.stringify(document), html, sarif };
      for (const [name, value] of Object.entries(planted)) {
        for (let at = 0; at + 8 <= value.length; at += 1) {
          for (const [where, output] of Object.entries(outputs)) expect(output.includes(value.slice(at, at + 8)), `${name} window ${at} in ${where}`).toBe(false);
        }
      }
    } finally { await leaky.close(); }
  });

  it("masks each literal form, keeps identifiers and the fixed setting names, and drops comments", () => {
    const masked = maskSqlLiterals(`a = 'k1' and b = E'k\\'2' and c = $$k3$$ and d = $t$k4$t$ and e = B'0101' and f = X'1F' and g = U&'k5' and h = 12.5e3 and i = .5 and j = 0x1F and "Col 7" = $1 -- k6\n/* k7 /* k8 */ */ and current_setting('request.headers', true) ->> 'sub' and 'request.jwt.claim.sub' and 'secret'`);
    expect(masked).toBe(`a = […] and b = […] and c = […] and d = […] and e = […] and f = […] and g = […] and h = […] and i = […] and j = […] and "Col 7" = $1  \n  and current_setting('request.headers', true) ->> 'sub' and 'request.jwt.claim.sub' and […]`);
  });
});
