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
import { buildDataMap, gatherProtectionEvidence, gatherProtectionFacts, inventoryOnSession } from "../tools/pii-classify.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import type { ClassifiedColumn } from "./pii-protection-review.js";
import { callerReader, maskSqlLiterals, readOnlyTransaction, readProtectionStatement, type EvidenceTransaction } from "./pii-protection-review-evidence.js";

const FIXTURE = new URL("./scan/__fixtures__/m10-protection/evidence.sql", import.meta.url);
const SAMPLE_STATEMENT = new URL("../targets/sample-app/supabase/protection-statement.sample.json", import.meta.url).pathname;
const FIXTURE_SQL = readFileSync(FIXTURE, "utf8");
const CALLS_SQL = readFileSync(new URL("./scan/__fixtures__/m10-protection/evidence-calls.sql", import.meta.url), "utf8");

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

// The production seam (acceptance criterion 4): pii-classify's own live tail (inventoryOnSession, what the CLI runs after
// sign-in) reads this process's arguments as the CLI does and writes --out, --scope-out and --data-map-out; the M10 runner
// reads those files back, then the assembled document, the rendered report and the SARIF export.
async function delivered(db: PGlite, statementPath?: string, via: "flag" | "environment" = "flag") {
  const dir = mkdtempSync(join(tmpdir(), "harvey-3099-cli-"));
  temporary.push(dir);
  const files = { out: join(dir, "M10.json"), scope: join(dir, "M10-scope.json"), map: join(dir, "M10-datamap.json") };
  const argv = process.argv;
  const statementEnv = process.env.PII_PROTECTION_STATEMENT;
  delete process.env.PII_PROTECTION_STATEMENT;
  // run-audit passes the statement only through the environment (src/audit-runners.ts gives pii-classify its output flags).
  if (statementPath && via === "environment") process.env.PII_PROTECTION_STATEMENT = statementPath;
  process.argv = [argv[0]!, "pii-classify.mjs", "--schemas", SCHEMAS.join(","), "--exposed-schemas", EXPOSED.join(","), ...(statementPath && via === "flag" ? ["--protection-statement", statementPath] : []), "--out", files.out, "--scope-out", files.scope, "--data-map-out", files.map];
  try {
    expect(await inventoryOnSession(asDriver(db))).toEqual({ complete: true });
  } finally {
    process.argv = argv;
    if (statementEnv !== undefined) process.env.PII_PROTECTION_STATEMENT = statementEnv;
    else delete process.env.PII_PROTECTION_STATEMENT;
  }
  const written = JSON.parse(readFileSync(files.out, "utf8")) as Finding[];
  const verdict = JSON.parse(readFileSync(files.scope, "utf8")) as unknown;
  const m10 = AUDIT_RUNNERS.find((r) => r.module === "M10")!;
  const runners: ModuleRunner[] = AUDIT_MODULES.map((module) => module === "M10" ? m10 : { module, producers: [], typed: true as const, run: () => ({ kind: "not-assessed" as const, reason: "outside this focused fixture", provenance: "MEASURED" as const, falsifier: "run this module" }) });
  const context: RunContext = {
    targetDir: "/fixture", env: { connected: true, dynamic: false, llm: false }, captureDir: "/capture", exists: () => false,
    exec: async () => ({ ok: true, output: "Scanned 40 columns. PII-bearing columns: 2 across 1 tables." }),
    readFindings: (path) => (path.endsWith("M10.json") ? written : []),
    readArtifact: (path) => (path.endsWith("M10-scope.json") ? verdict : undefined),
  };
  const run = await runAudit(runners, context);
  const document = assembleEngagementDocument(run.recorded, context.env, run.findings, META);
  const scope = written.find((f) => f.id === "M10-PROT-00")!;
  return { scope, written, verdict, document, html: buildHtml(document), sarif: JSON.stringify(toSarif(document.findings, { coverageAbsent: "Focused synthetic M10 validation." })) };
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
    expect(flaggedNames(result.findings, "M10-PROT-VIEW-")).toEqual(["app.p_outer_three", "app.p_outer_two", "app.p_patient_directory", "app.p_patient_snapshot", "app.p_view_jwt_user_metadata"]);
    expect(flaggedNames(result.findings, "M10-PROT-RPC-")).toEqual(["app.p_dump_commented()", "app.p_dump_current_user()", "app.p_dump_signed_in()", "app.p_dump_user_metadata()", "app.p_lookup_patient(p_email text)", "app.p_run_report(q text)"]);
    expect(flaggedNames(result.findings, "M10-PROT-POLICY-")).toEqual([
      "app.patients (policy p_patients_claims_role)", "app.patients (policy p_patients_db_role)", "app.patients (policy p_patients_header)",
      "app.patients (policy p_patients_role)", "app.patients (policy p_patients_setting)", "app.patients (policy p_patients_setting_and_role)",
    ]);
    expect(flaggedNames(result.findings, "M10-PROT-STORAGE-")).toEqual(["storage.buckets `p-avatars`", "storage.objects (policy p_exports_read_anon)"]);
    expect(result.findings.filter((f) => /M10-PROT-(BACKUP|KEYS)-/.test(f.id))).toEqual([]);
    expect(result.checks.map((c) => [c.id, c.state, c.examined, c.flagged])).toEqual([
      ["views", "examined", 12, 5], ["functions", "examined", 18, 6], ["policies", "examined", 18, 6], ["storage", "examined", 7, 2],
      ["backups", "examined", 1, 0], ["keyManagement", "examined", 1, 0],
    ]);
    for (const finding of result.findings) expect(finding).toMatchObject({ precisionTier: "review", category: "Data protection", taxonomy: "M10 — PII/PHI/PCI protection" });
    const counts = { VIEW: 5, RPC: 6, POLICY: 6, STORAGE: 2 };
    expect(result.findings.map((f) => f.id)).toEqual(Object.entries(counts).flatMap(([check, n]) => Array.from({ length: n }, (_, i) => `M10-PROT-${check}-${String(i + 1).padStart(2, "0")}`)));
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")).toMatchObject({ severity: "High" });
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")!.evidence).toContain("app.patients.ssn (SENSITIVE_PII/US_SSN)");
    // The heuristic's limits travel with every caller-check finding.
    for (const prefix of ["M10-PROT-VIEW-", "M10-PROT-RPC-"]) for (const f of result.findings.filter((x) => x.id.startsWith(prefix))) expect(f.evidence).toContain("whether the comparison isolates every row is not judged");
  });

  // GitLab #3099, the fallback the operator ruled for 164-R5-1: no function a text calls is read. Each object is planted alone
  // on top of the helpers in evidence-calls.sql, judged, and dropped, so its check's state belongs to it alone. An object
  // with a caller check of its own is cleared whatever it calls; one with none that calls a function of the database's own
  // is counted as not fully read (never cleared, never reported); one with none that calls only built-ins is judged as
  // before. 164-R5-1's three shapes (an overload with a defaulted argument, in a body, reversed, and both overloads in one
  // policy) and 164-S5-1's quoted names are among them.
  describe("objects that call a function of the database's own", () => {
    let calls: PGlite;
    beforeAll(async () => { calls = new PGlite(); await calls.exec(`${FIXTURE_SQL}\n${CALLS_SQL}`); });
    afterAll(async () => { await calls?.close(); });
    const policy = (name: string, predicate: string): [string, string, string] => [`create policy ${name} on app.patients for select to authenticated using (${predicate});`, `drop policy ${name} on app.patients;`, `app.patients (policy ${name})`];
    const definer = (name: string, where: string, options = ""): [string, string, string] => [`create function app.${name}() returns setof app.patients language plpgsql stable security definer ${options} as $f$ begin return query select * from app.patients where ${where}; end $f$;`, `drop function app.${name}();`, `app.${name}()`];
    const body = (name: string, statements: string): [string, string, string] => [`create function app.${name}() returns setof app.patients language plpgsql stable security definer set search_path = app, pg_catalog as $f$ begin ${statements} end $f$;`, `drop function app.${name}();`, `app.${name}()`];
    const view = (name: string, where: string): [string, string, string] => [`create view app.${name} as select id, email from app.patients where ${where}; grant select on app.${name} to anon;`, `drop view app.${name};`, `app.${name}`];
    const ROLE_ROW = /^Row policy on a classified table checks only the caller's role/;
    const RPC_ROW = /^SECURITY DEFINER function reaches classified data with no caller check/;
    it.each([
      ["a tenant helper that compares the user inside it", "policies", policy("u_patients_tenant", "tenant_id = app.current_tenant()"), "not fully read"],
      ["a tenant helper outside the audited schemas, beside a same-named function reading a request header", "policies", policy("u_patients_private_tenant", "tenant_id = private.current_tenant()"), "not fully read"],
      ["a constant lookup, beside a same-named function checking the role", "policies", policy("u_patients_default_org", "tenant_id = private.default_org()"), "not fully read"],
      ["a role-only helper, beside a same-named function comparing the user", "policies", policy("u_patients_private_staff", "private.staff()"), "not fully read"],
      ["164-R5-1: an overload with a defaulted argument", "policies", policy("u_patients_gate", "private.gate(owner_id)"), "not fully read"],
      ["164-R5-1: both overloads in one policy", "policies", policy("u_patients_gate_both", "private.gate(owner_id) and private.gate('authenticated')"), "not fully read"],
      ["a caller check of its own beside a role-only helper", "policies", policy("n_patients_own_and_helper", "owner_id = auth.uid() and private.staff()"), "cleared"],
      ["no caller check and only built-ins", "policies", policy("p_patients_builtin_role", "lower(current_user) = 'authenticated'"), ROLE_ROW],
      ["a role-only helper in a view", "views", view("u_view_private_staff", "private.staff()"), "not fully read"],
      ["a caller check of its own beside a helper, in a view", "views", view("n_view_own_and_helper", "owner_id = auth.uid() and private.staff()"), "cleared"],
      ["a qualified helper of the audited schema", "functions", definer("u_dump_who", "app.who()"), "not fully read"],
      ["a qualified helper outside the audited schemas", "functions", definer("u_dump_private_tenant", "tenant_id = private.current_tenant()"), "not fully read"],
      ["the user passed to a helper", "functions", definer("u_dump_via_helper", "app.n_is_owner(owner_id, auth.uid())"), "not fully read"],
      ["164-R5-1: an overload with a defaulted argument, in a definer body", "functions", definer("u_dump_gate", "private.gate(owner_id)"), "not fully read"],
      ["164-R5-1 reversed: the defaulted overload checks only the role", "functions", definer("u_dump_chk", "private.chk(owner_id)"), "not fully read"],
      ["an unqualified call its search path resolves", "functions", definer("u_dump_unqualified", "who()", "set search_path = app, pg_catalog"), "not fully read"],
      ["164-S5-1: a quoted mixed-case function name, the only function of that exact name (a body follows nothing)", "functions", definer("u_dump_quoted_name", 'private."Audit"()'), "not fully read"],
      ["164-S5-1: a quoted mixed-case schema name", "functions", definer("u_dump_quoted_schema", '"Private".audit()'), "not fully read"],
      ["a caller check of its own beside a helper, in a definer body", "functions", definer("n_dump_own_and_helper", "owner_id = auth.uid() and app.who()"), "cleared"],
      ["no caller check and only built-ins, in a definer body", "functions", definer("p_dump_builtin_only", "lower(email) is not null"), RPC_ROW],
      ["a unique helper that compares the user itself (the sample's shape)", "policies", policy("n_patients_unique_lookup", "tenant_id = (select private.tenant_of_user())"), "cleared"],
      ["a unique helper whose whole body returns an app_metadata claim, compared by the policy (GitLab #3131)", "policies", policy("n_patients_returns_claim", "tenant_id = private.jwt_tenant()"), "cleared"],
      ["a unique PL/pgSQL helper that returns the user id, compared by the policy", "policies", policy("n_patients_returns_uid", "owner_id = private.me()"), "cleared"],
      ["a unique helper that returns the user id, not compared", "policies", policy("u_patients_uid_not_compared", "private.me() is not null"), "not fully read"],
      ["a unique helper that returns the role claim", "policies", policy("u_patients_role_claim", "private.my_role() = 'authenticated'"), "not fully read"],
      ["a unique helper that returns a user_metadata claim", "policies", policy("u_patients_user_metadata", "tenant_id = private.my_meta_tenant()"), "controlled"],
      ["a unique helper that returns the user id beside a FROM", "policies", policy("u_patients_uid_from", "owner_id = private.me_logged()"), "not fully read"],
      ["a helper named like a pg_catalog function, which compares the user", "policies", policy("u_patients_builtin_name", "tenant_id = private.age()"), "not fully read"],
      ["a unique helper with a SQL-standard body", "policies", policy("u_patients_atomic_helper", "tenant_id = private.atomic_tenant()"), "not fully read"],
      ["a unique helper that returns the role claim, in a view", "views", view("u_view_role_claim", "private.my_role() = 'authenticated'"), "not fully read"],
      ["a unique helper that compares the user itself, in a view", "views", view("n_view_unique_lookup", "tenant_id = private.tenant_of_user()"), "cleared"],
      ["a unique helper that compares the user itself, in a definer body (a body follows nothing)", "functions", definer("u_dump_unique_lookup", "tenant_id = private.tenant_of_user()"), "not fully read"],
      ["a unique helper that returns the user id, compared in a definer body (a body follows nothing)", "functions", definer("u_dump_returns_uid", "owner_id = private.me()"), "not fully read"],
      ["164-R6-1: a table written with a column list, named like a unique helper that compares the user", "functions", body("u_dump_insert_columns", "insert into audit_access(who) values (null); return query select * from app.patients;"), "not fully read"],
      ["164-R6-1: a CTE written with a column list, named like a unique helper that compares the user", "functions", body("u_dump_cte_columns", "return query with mine(id) as (select p.id from app.patients p) select p.* from app.patients p join mine using (id);"), "not fully read"],
      ["164-R6-1: an alias column list, named like a unique helper that compares the user", "functions", body("u_dump_alias_columns", "return query select p.* from app.patients p, (select 1, 2) as cur(a, b);"), "not fully read"],
      ["164-S6-1: a unique helper that compares the user or trusts a request header", "policies", policy("u_patients_header_helper", "private.allowed(owner_id)"), "controlled"],
      ["164-S6-1: a unique helper that compares the user or trusts a session setting", "policies", policy("u_patients_setting_helper", "private.allowed_setting(owner_id)"), "controlled"],
      ["164-S6-1: a unique helper that compares the user or trusts a user_metadata claim", "policies", policy("u_patients_metadata_helper", "private.allowed_metadata(owner_id)"), "controlled"],
      ["164-R6-2: an unquoted name with a non-ASCII capital (PostgreSQL folds A to Z only)", "functions", definer("u_dump_unquoted_capital", "owner_id = ÉTAT(auth.uid())", "set search_path = private, app, pg_catalog"), "not fully read"],
      ["164-S6-2: a Unicode-escaped name, which is not resolved", "functions", definer("u_dump_unicode_name", 'owner_id = private.U&"\\0075audit"(auth.uid())'), "not fully read"],
      ["164-S6-2: a name over 63 bytes, which PostgreSQL cuts to the helper's", "functions", definer("u_dump_long_name", "owner_id = private.a_name_of_exactly_sixty_three_bytes_used_to_show_truncation_xyz_and_more(auth.uid())"), "not fully read"],
      ["a unique helper that returns the user id, passed on in a definer body", "functions", definer("u_dump_uid_passed", "app.n_is_owner(owner_id, private.me())"), "not fully read"],
      ["a storage helper and no caller check", "storage", [`create policy u_storage_folder on storage.objects for select to anon using (bucket_id = 'n-private' and (storage.foldername(name))[1] = 'shared');`, "drop policy u_storage_folder on storage.objects;", "storage.objects (policy u_storage_folder)"], "not fully read"],
    ] as const)("%s (%s)", async (_label, id, [create, drop, location], expected) => {
      await calls.exec(create);
      try {
        const result = await gatherProtectionEvidence(asDriver(calls), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified });
        const check = result.checks.find((c) => c.id === id)!;
        const row = result.findings.find((f) => f.location === location);
        if (expected === "not fully read" || expected === "controlled") {
          expect(row?.title).toBeUndefined();
          expect(check.state).toBe("partial");
          expect(check.text).toContain(expected === "controlled"
            ? "1 object(s) were not fully read (1 with no caller check of its own and a call to a function that reads a value the caller controls (a request header, another session setting or a user_metadata claim), so any caller check it has does not clear it)"
            : "1 object(s) were not fully read (1 with no caller check of its own and a call to a function of the database's own that this check does not follow or that adds none: its caller check, if any, is inside a function it calls, which this check does not read)");
        } else {
          expect(check.state).toBe("examined");
          if (expected === "cleared") expect(row?.title).toBeUndefined();
          else expect(row?.title ?? "(no row: cleared)").toMatch(expected);
        }
        expect(result.checks.filter((c) => c.id !== id).map((c) => c.state)).not.toContain("partial");
      } finally { await calls.exec(drop); }
    });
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
    // 164-R2-1: caller checks written other ways (each a caller check), and what still is not one.
    ["auth.uid() in (select user_id from team_user)", ["identity"]],
    ["(( SELECT auth.uid() AS uid) IN ( SELECT team_user.user_id FROM app.team_user))", ["identity"]],
    ["(NOT (owner_id IS DISTINCT FROM auth.uid()))", ["identity"]],
    ["owner_id is not distinct from auth.uid()", ["identity"]],
    ["(tenant_id = (((auth.jwt() -> 'app_metadata'::text) ->> 'tenant_id'::text))::uuid)", ["identity"]],
    ["(tenant_id = (((auth.jwt() -> 'user_metadata'::text) ->> 'tenant_id'::text))::uuid)", []],
    ["declare v_uid uuid;\nbegin\n  select auth.uid() into v_uid;\n  return query select * from t where owner_id = v_uid;\nend", ["identity"]],
    ["declare v_uid uuid default auth.uid();\nbegin\n  return query select * from t where owner_id = v_uid;\nend", ["identity"]],
    ["v_uid := auth.uid();\nreturn query select * from t where owner_id = v_uid;", ["identity"]],
    ["if p_owner <> auth.uid() then raise exception 'not yours'; end if;", ["identity"]],
    ["owner_id <> auth.uid()", ["identity-unbound"]],
    ["select auth.uid() into v_uid; return query select * from t;", ["identity-unbound"]],
    // 164-R3-1, as PostgreSQL stores them (pg_get_expr on PGlite): the select wrapper, a built-in around the operand.
    ["(owner_id = ((( SELECT auth.jwt() AS jwt) ->> 'sub'::text))::uuid)", ["identity"]],
    ["(email = (( SELECT auth.jwt() AS jwt) ->> 'email'::text))", ["identity"]],
    ["(tenant_id = (((( SELECT auth.jwt() AS jwt) -> 'app_metadata'::text) ->> 'tenant_id'::text))::uuid)", ["identity"]],
    ["(owner_id = (((( SELECT current_setting('request.jwt.claims'::text, true) AS current_setting))::jsonb ->> 'sub'::text))::uuid)", ["identity"]],
    ["(lower(email) = lower((auth.jwt() ->> 'email'::text)))", ["identity"]],
    ["(COALESCE(auth.uid(), '00000000-0000-0000-0000-000000000000'::uuid) = owner_id)", ["identity"]],
    ["(owner_id = ( SELECT auth.uid() AS uid))", ["identity"]],
    ["(tenant_id = (((( SELECT auth.jwt() AS jwt) -> 'user_metadata'::text) ->> 'tenant_id'::text))::uuid)", []],
  ])("reads %s as %j", (predicate, kinds) => {
    // The planted policies and functions in the fixture carry these shapes through the real engine (the first test); this is
    // the same reading on the deparsed and the hand-written forms, comments and string literals included.
    expect(callerReader().read([predicate]).deps).toEqual(kinds);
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
      expect((await evidence({ schemas: ["other", ...SCHEMAS] })).checks.find((c) => c.id === "views")!.examined).toBe(13);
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

  // GitLab #3154: the grants the prerequisite record names are enough for the storage check, and each one is needed.
  it.each([
    ["every grant the record names", "bypassrls", "grant usage on schema storage to m10_role;", "examined"],
    ["no USAGE on schema storage", "bypassrls", "", "not-run"],
    ["no BYPASSRLS", "", "grant usage on schema storage to m10_role;", "not-run"],
  ])("reads storage as a role with %s", async (_name, attribute, usage, state) => {
    await db.exec(`create role m10_role nologin ${attribute}; ${usage} grant select on storage.buckets to m10_role;`);
    try {
      const result = await gatherProtectionEvidence(asDriver(db, ["set local role m10_role"]), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified });
      const storage = result.checks.find((c) => c.id === "storage")!;
      expect(storage.state).toBe(state);
      if (state === "not-run") expect(storage.text).toContain("USAGE on schema storage");
    } finally { await db.exec("drop owned by m10_role; drop role m10_role;"); }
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
    ["a statement dated in the future", { ...STATEMENT, attestedOn: "2099-01-01" }, ["not-run", "not-run"], "no later than one calendar day after the UTC date of the run"],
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
    const { scope, verdict, document, html } = await delivered(db, statementFile(STATEMENT));
    // The operator's allowlist leaves the storage schema's tables out on purpose: scope left out, not a step that failed.
    expect(scope.coverageClass).toBe("optional-scope");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("ran");
    expect(row.notes!.join(" ")).toContain("every protection check were assessed");
    expect(row.notes!.join(" ")).not.toContain("protection remains partial");
    expect(validateFindings(document).ok).toBe(true);
    for (const text of ["M10-PROT-VIEW-01", "app.p_patient_directory", "M10-PROT-RPC-02", "p_patients_header", "p-avatars", "Made-up Operator, Platform lead", "views examined 12 (5 flagged)"]) expect(html).toContain(text);
    // The CLI wrote the checks into the scope verdict the runner reads (tools/pii-classify.mjs protectionReview).
    expect((verdict as { checks?: { state: string }[] }).checks?.map((c) => c.state)).toEqual(["examined", "examined", "examined", "examined", "examined", "examined"]);
  });

  // Acceptance #3099.4 (round 2): the route run-audit uses. With no flag, PII_PROTECTION_STATEMENT reaches the delivered report.
  it("reads the statement from PII_PROTECTION_STATEMENT when no flag names it, through to the delivered report", async () => {
    const { verdict, document, html } = await delivered(db, statementFile(STATEMENT), "environment");
    expect((verdict as { checks?: { id: string; state: string }[] }).checks?.slice(4).map((c) => c.state)).toEqual(["examined", "examined"]);
    expect(document.coverage!.find((r) => r.module === "M10")!.notes!.join(" ")).toContain("every protection check were assessed");
    expect(html).toContain("Made-up Operator, Platform lead");
  });

  // Supervisor decision (operator unavailable): with no statement file the two checks are scope this run left out, so M10
  // keeps the status the rest of the run gives it, and the two items are listed as not assessed in this run.
  it("keeps M10 at the status the rest of the run gives it when no statement was supplied, listing the two items", async () => {
    const { scope, document, html } = await delivered(db);
    expect(scope.coverageClass).toBe("optional-scope");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("ran");
    expect(row.notices!.map((n) => [n.id, n.class])).toEqual([["M10-PROT-00", "optional-scope"]]);
    expect(row.notes!.join(" ")).toContain("not assessed in this run: backups, key management");
    expect(row.notes!.join(" ")).not.toContain("protection remains partial");
    expect(html).toContain("no protection statement was supplied");
  });

  it("reads M10 partial when a statement was supplied and refused", async () => {
    const { scope, document } = await delivered(db, statementFile("not json"));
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
      const { written, document, html, sarif } = await delivered(leaky, statementFile(STATEMENT));
      // The planted rows are flagged, so their quotes were built.
      expect(flaggedNames(written, "M10-PROT-POLICY-")).toContain("app.patients (policy p_leaky_header)");
      expect(flaggedNames(written, "M10-PROT-STORAGE-")).toContain("storage.objects (policy p_leaky_storage)");
      expect(flaggedNames(written, "M10-PROT-RPC-")).toContain("app.p_leaky_function()");
      expect(flaggedNames(written, "M10-PROT-VIEW-")).toContain("app.p_leaky_view");
      expect(written.find((f) => f.location === "app.patients (policy p_leaky_header)")!.evidence).toContain("current_setting('request.headers'");
      const outputs = { document: JSON.stringify(document), html, sarif };
      for (const [name, value] of Object.entries(planted)) {
        for (let at = 0; at + 8 <= value.length; at += 1) {
          for (const [where, output] of Object.entries(outputs)) expect(output.includes(value.slice(at, at + 8)), `${name} window ${at} in ${where}`).toBe(false);
        }
      }
    } finally { await leaky.close(); }
  });

  // 164-R2-1: a SQL-standard body has no source text in the catalog read: counted as not read, never cleared, never reported.
  it("counts a BEGIN ATOMIC definer function as not read, and the functions check as not complete", async () => {
    const atomic = new PGlite();
    try {
      await atomic.exec(`${FIXTURE_SQL}\ncreate function app.p_atomic_reader() returns setof app.patients language sql stable security definer begin atomic select * from app.patients; end;`);
      const result = await gatherProtectionEvidence(asDriver(atomic), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified, statementPath: statementFile(STATEMENT) });
      const functions = result.checks.find((c) => c.id === "functions")!;
      expect(functions).toMatchObject({ state: "partial", examined: 19, flagged: 6 });
      expect(functions.text).toContain("1 object(s) were not fully read");
      expect(functions.text).toContain("BEGIN ATOMIC or RETURN");
      expect(result.findings.some((f) => f.location.includes("p_atomic_reader"))).toBe(false);
    } finally { await atomic.close(); }
  });

  // 164-S2-1: a text longer than the limit is not read by any rule: the policy is counted as not fully read.
  it("counts a policy whose text is longer than the limit as not fully read, not as clean", async () => {
    const long = new PGlite();
    try {
      await long.exec(`${FIXTURE_SQL}\ncreate policy p_long_text on app.patients for select to anon using (email <> '${"x".repeat(20_500)}');`);
      const result = await gatherProtectionEvidence(asDriver(long), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified, statementPath: statementFile(STATEMENT) });
      const policies = result.checks.find((c) => c.id === "policies")!;
      expect(policies).toMatchObject({ state: "partial", examined: 19, flagged: 6 });
      expect(policies.text).toContain("1 not fully read");
      expect(policies.text).toContain("over 20000 characters");
    } finally { await long.close(); }
  });

  // 164-R2-2: a statement dated today anywhere carries at most the UTC date plus one day. Fixed clocks: 22:00 UTC is already the
  // next day at UTC+14, and 11:30 UTC is still the day before at UTC-12.
  it.each([
    ["UTC+14, signed today", "2026-12-17T22:00:00Z", "2026-12-18", "examined"],
    ["UTC+14, dated the day after its today", "2026-12-17T22:00:00Z", "2026-12-19", "not-run"],
    ["UTC-12, signed today", "2026-12-18T11:30:00Z", "2026-12-17", "examined"],
    ["UTC-12, two days ahead of the UTC date", "2026-12-18T11:30:00Z", "2026-12-20", "not-run"],
  ])("reads a statement %s (clock %s, dated %s) as %s", async (_name, clock, date, state) => {
    const result = await gatherProtectionEvidence(asDriver(db), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified, statementPath: statementFile({ ...STATEMENT, attestedOn: date }), today: new Date(clock) });
    const statement = result.checks.filter((c) => c.source === "operator-statement");
    expect(statement.map((c) => c.state)).toEqual([state, state]);
    if (state === "not-run") expect(statement[0]!.text).toContain("no later than one calendar day after the UTC date of the run");
  });

  it("masks each literal form, keeps identifiers and the fixed setting names, and drops comments", () => {
    const masked = maskSqlLiterals(`a = 'k1' and b = E'k\\'2' and c = $$k3$$ and d = $t$k4$t$ and e = B'0101' and f = X'1F' and g = U&'k5' and h = 12.5e3 and i = .5 and j = 0x1F and "Col 7" = $1 -- k6\n/* k7 /* k8 */ */ and current_setting('request.headers', true) ->> 'sub' and 'request.jwt.claim.sub' and 'secret'`);
    expect(masked).toBe(`a = […] and b = […] and c = […] and d = […] and e = […] and f = […] and g = […] and h = […] and i = […] and j = […] and "Col 7" = $1  \n  and current_setting('request.headers', true) ->> 'sub' and 'request.jwt.claim.sub' and […]`);
  });
});

// GitLab #3099 round 2 (164-S2-1): a caller-check pattern backtracked in cubic time on a claim-setting call followed by a run
// of closing parentheses (2,000 of them took 10 s). The rules now read a token list in one pass. The work is counted as
// src/ai-authorship-patterns.test.ts (PR 166) counts it: a stand-in for RegExp.prototype.exec charges each call the characters
// it scanned (the masker and tokenizer test one character at a time, so their work is counted too); the count does not see
// steps inside one expression's backtracking, so a CPU budget with a wide margin backstops it at the text limit.
describe("the caller rules' work is linear in a crafted client text (164-S2-1)", () => {
  const scannedBy = (run: () => void): number => {
    const exec = RegExp.prototype.exec;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : text.length - from);
      return match;
    };
    try { run(); } finally { RegExp.prototype.exec = exec; }
    return scanned;
  };
  const fill = (head: string, unit: string, size: number): string => head + unit.repeat(Math.ceil(size / unit.length)).slice(0, size - head.length);
  const CRAFTED: Array<[string, (size: number) => string]> = [
    ["a claims-setting call then closing parentheses and no comparison", (n) => fill("current_setting('request.jwt.claims', true)", ")", n)],
    ["a token claim read then closing parentheses", (n) => fill("auth.jwt()", ")", n)],
    ["a user id then casts", (n) => fill("auth.uid()", "::text", n)],
    ["opening parentheses then a user id", (n) => "(".repeat(n - 10) + "auth.uid()"],
    ["a user id over and over", (n) => fill("", "auth.uid(),", n)],
    ["a variable assigned then used over and over", (n) => fill("v := auth.uid();", " v", n)],
    ["setting calls never closed", (n) => fill("", "current_setting(", n)],
    ["a claim path of masked keys", (n) => fill("auth.jwt()", " -> 'k'", n)],
    ["a literal never closed", (n) => fill("'", "a", n)],
    ["a dollar quote never closed", (n) => fill("$$", "a", n)],
    ["role words", (n) => fill("", "current_user ", n)],
    ["a word then a run of whitespace", (n) => fill("auth", " ", n)],
  ];
  it.each(CRAFTED)("counts linear work for %s, and holds it to a CPU budget at the text limit", (_label, make) => {
    const sizes = [2_500, 5_000, 10_000, 20_000];
    const perCharacter = sizes.map((size) => scannedBy(() => callerReader().read([make(size)]).deps) / size);
    const growth = Math.max(...perCharacter.slice(1).map((value, index) => value / perCharacter[index]!));
    expect(growth, `${perCharacter.map((v) => v.toFixed(2)).join(", ")} characters scanned per input character at ${sizes.join(", ")}`).toBeLessThan(1.5);
    const before = process.cpuUsage();
    callerReader().read([make(20_000)]);
    const used = process.cpuUsage(before);
    expect((used.user + used.system) / 1000, "milliseconds of CPU at the 20,000-character limit").toBeLessThan(300);
  });
  it("counts a rescan from each start as growing (the instrument's own failing direction)", () => {
    const rescanning = (text: string): void => { for (let at = text.indexOf("a"); at >= 0; at = text.indexOf("a", at + 1)) /z/.test(text.slice(at)); };
    const perCharacter = [2_000, 8_000].map((size) => scannedBy(() => rescanning("a ".repeat(size / 2))) / size);
    expect(perCharacter[1]! / perCharacter[0]!).toBeGreaterThan(3);
  });
  it("reads the reviewer's planted definer body through the whole check within a CPU budget", async () => {
    const planted = new PGlite();
    try {
      await planted.exec(`${FIXTURE_SQL}\ncreate function app.p_parens() returns bigint language sql stable security definer as $f$ select pg_catalog.count(*) from (select p.id as "current_setting('request.jwt.claims', true)${")".repeat(3_000)}" from app.patients p where ${"(".repeat(3_000)}true${")".repeat(3_000)}) s $f$;`);
      const classifiedHere = classifiedOf(buildDataMap((await gatherProtectionFacts(asDriver(planted), { schemas: SCHEMAS, schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: EXPOSED })).columns));
      const before = process.cpuUsage();
      const result = await gatherProtectionEvidence(asDriver(planted), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified: classifiedHere });
      const used = process.cpuUsage(before);
      expect(result.findings.some((f) => f.location === "app.p_parens()")).toBe(true);
      expect((used.user + used.system) / 1000, "milliseconds of CPU for the whole check").toBeLessThan(5_000);
    } finally { await planted.close(); }
  });
});

// GitLab #3099 round 3 (164-S3-1): a catalog whose texts each name many functions made the caller rules re-read every named
// body for every caller (400 definer functions naming each other took 126 s) and copied every called body into every policy
// row (200 policies x 200 functions, 1.7 GB). Each function is now read once per run by oid and its verdict reused, called
// bodies arrive once each, and a run-wide work budget counts what it cuts off. The work is counted as the rows above count it.
describe("the caller rules' work across a catalog grows with its text, not with its fan-out (164-S3-1)", () => {
  const scannedBy = async (run: () => Promise<unknown>): Promise<number> => {
    const exec = RegExp.prototype.exec;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : text.length - from);
      return match;
    };
    try { await run(); } finally { RegExp.prototype.exec = exec; }
    return scanned;
  };
  const PAD = "-- padding that every caller would re-read if called bodies were read per caller\n".repeat(20);
  // Code, not a comment: the masker drops a comment without a per-character test, so the count would not see it.
  const GATE_PAD = "pg_catalog.length(x) >= 0 and ".repeat(50);
  /** Work per catalog character for a catalog built by `sql(n)`, measured through the whole check on a real engine. */
  const perCharacter = async (sql: (n: number) => string, n: number): Promise<number> => {
    const db = new PGlite();
    try {
      await db.exec(FIXTURE_SQL);
      const text = sql(n);
      await db.exec(text);
      const classifiedHere = classifiedOf(buildDataMap((await gatherProtectionFacts(asDriver(db), { schemas: SCHEMAS, schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: EXPOSED })).columns));
      const work = await scannedBy(() => gatherProtectionEvidence(asDriver(db), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified: classifiedHere }));
      return work / text.length;
    } finally { await db.close(); }
  };
  const growth = (values: number[]): number => Math.max(...values.slice(1).map((v, i) => v / values[i]!));
  it("reads N definer functions that each name all N once each", async () => {
    const functions = (n: number): string => Array.from({ length: n }, (_, i) => `create function app.fan${i}() returns setof app.patients language plpgsql stable security definer as $f$
begin
  ${PAD}perform ${Array.from({ length: n }, (_, j) => `app.fan${j}()`).join(", ")};
  return query select * from app.patients;
end $f$;`).join("\n");
    const values = [];
    for (const n of [20, 40, 80]) values.push(await perCharacter(functions, n));
    expect(growth(values), `${values.map((v) => v.toFixed(2)).join(", ")} characters scanned per catalog character at 20, 40, 80`).toBeLessThan(1.5);
  });
  it("reads P policies that each call M functions with each called body read once", async () => {
    const policies = (n: number): string => [
      ...Array.from({ length: n }, (_, j) => `create function app.gate${j}(x text) returns boolean language sql stable as $f$ select ${GATE_PAD}x is not null $f$;`),
      ...Array.from({ length: n }, (_, i) => `create policy fan${i} on app.patients for select to authenticated using (${Array.from({ length: n }, (_, j) => `app.gate${j}(email)`).join(" and ")});`),
    ].join("\n");
    const values = [];
    for (const n of [10, 20, 40]) values.push(await perCharacter(policies, n));
    expect(growth(values), `${values.map((v) => v.toFixed(2)).join(", ")} characters scanned per catalog character at 10, 20, 40`).toBeLessThan(1.5);
  });
  it("counts what a spent work budget cuts off as not fully read, and the check reads partial with the count", async () => {
    const db = new PGlite();
    try {
      await db.exec(FIXTURE_SQL);
      const classifiedHere = classifiedOf(buildDataMap((await gatherProtectionFacts(asDriver(db), { schemas: SCHEMAS, schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: EXPOSED })).columns));
      const spent = await gatherProtectionEvidence(asDriver(db), { schemas: SCHEMAS, exposedSchemas: EXPOSED, classified: classifiedHere, workBudget: 600 });
      const partial = spent.checks.filter((c) => c.state === "partial");
      expect(partial.length).toBeGreaterThan(0);
      for (const check of partial) expect(check.text).toMatch(/[1-9]\d* object\(s\) were not fully read .*work budget of 600 characters for the caller rules spent/);
    } finally { await db.close(); }
  });
});

