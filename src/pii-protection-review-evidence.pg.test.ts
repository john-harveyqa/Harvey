// GitLab #3099 — M10's protection checks against a REAL PostgreSQL engine: the answer-key fixture
// (src/scan/__fixtures__/m10-protection/evidence.sql) is applied, the live tier's own catalog reads, classifier and
// checks run on it, and what they produce goes through the M10 runner, the assembled document and the rendered report.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process), in the pg-controls lane (tools/pg-controls.vitest.config.ts)
// like the other *.pg.test.ts files.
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
import { piiProtectionFindings, piiProtectionScope, type ClassifiedColumn } from "./pii-protection-review.js";
import { protectionScopeClass } from "./pii-protection-review-catalog.js";
import { loadProtectionEvidence, readOnlyTransaction, readProtectionStatement, type EvidenceTransaction, type ProtectionCheck } from "./pii-protection-review-evidence.js";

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

describe("M10 protection checks on a real engine (GitLab #3099)", () => {
  let db: PGlite;
  let classified: ClassifiedColumn[];
  beforeAll(async () => {
    db = new PGlite();
    await db.exec(FIXTURE_SQL);
    const facts = await gatherProtectionFacts(asDriver(db), { schemas: ["app"], schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: ["app"] });
    classified = classifiedOf(buildDataMap(facts.columns));
  });
  afterAll(async () => {
    await db?.close();
    for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  const evidence = (options: { statementPath?: string; classified?: ClassifiedColumn[]; schemas?: string[] } = {}) =>
    gatherProtectionEvidence(asDriver(db), { schemas: options.schemas ?? ["app"], classified: options.classified ?? classified, ...(options.statementPath ? { statementPath: options.statementPath } : {}) });
  const flaggedNames = (findings: Finding[], prefix: string) => findings.filter((f) => f.id.startsWith(prefix)).map((f) => f.location).sort();

  // The live inventory reads views' columns too, so the classifier names them as well as the table's.
  it("classifies the fixture's classified columns through the shipping classifier", () => {
    expect(classified.map((c) => `${c.table}.${c.column}`).sort()).toEqual([
      "n_patient_internal.ssn", "n_patient_invoker.email", "n_patient_mine.email", "p_patient_directory.email", "p_patient_directory.ssn", "p_patient_snapshot.ssn", "patients.email", "patients.ssn",
    ]);
  });

  it("flags every planted positive and clears every planted negative, with an examined count per check", async () => {
    const result = await evidence({ statementPath: statementFile(STATEMENT) });
    expect(flaggedNames(result.findings, "M10-PROT-VIEW-")).toEqual(["app.p_patient_directory", "app.p_patient_snapshot"]);
    expect(flaggedNames(result.findings, "M10-PROT-RPC-")).toEqual(["app.p_lookup_patient(p_email text)", "app.p_run_report(q text)"]);
    expect(flaggedNames(result.findings, "M10-PROT-POLICY-")).toEqual(["app.patients (policy p_patients_header)", "app.patients (policy p_patients_role)", "app.patients (policy p_patients_setting)"]);
    expect(flaggedNames(result.findings, "M10-PROT-STORAGE-")).toEqual(["storage.buckets `p-avatars`", "storage.objects (policy p_exports_read_anon)"]);
    expect(result.findings.filter((f) => /M10-PROT-(BACKUP|KEYS)-/.test(f.id))).toEqual([]);
    expect(result.checks.map((c) => [c.id, c.state, c.examined, c.flagged])).toEqual([
      ["views", "examined", 6, 2], ["functions", "examined", 7, 2], ["policies", "examined", 6, 3], ["storage", "examined", 6, 2],
      ["backups", "examined", 1, 0], ["keyManagement", "examined", 1, 0],
    ]);
    for (const finding of result.findings) expect(finding).toMatchObject({ precisionTier: "review", category: "Data protection", taxonomy: "M10 — PII/PHI/PCI protection" });
    expect(result.findings.map((f) => f.id)).toEqual(["M10-PROT-VIEW-01", "M10-PROT-VIEW-02", "M10-PROT-RPC-01", "M10-PROT-RPC-02", "M10-PROT-POLICY-01", "M10-PROT-POLICY-02", "M10-PROT-POLICY-03", "M10-PROT-STORAGE-01", "M10-PROT-STORAGE-02"]);
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")).toMatchObject({ severity: "High" });
    expect(result.findings.find((f) => f.location === "app.p_patient_directory")!.evidence).toContain("app.patients.ssn (SENSITIVE_PII/US_SSN)");
    expect(result.checks.find((c) => c.id === "policies")!.text).toContain("identity");
  });

  // Several units are judged in one run, so a judgement kept across units would show here: the same verdicts come out
  // whatever order the classified columns and schemas are given in, and a second unclassified schema changes none.
  it("gives the same per-unit verdicts in several orders and beside other schemas", async () => {
    const baseline = await evidence();
    await db.exec("create schema other; create view other.v as select 1 as x;");
    try {
      for (const run of [await evidence({ classified: [...classified].reverse() }), await evidence({ schemas: ["other", "app"] }), await evidence({ schemas: ["app", "other"], classified: [...classified].reverse() })]) {
        expect(run.findings.map((f) => [f.id, f.location])).toEqual(baseline.findings.map((f) => [f.id, f.location]));
      }
      expect((await evidence({ schemas: ["other", "app"] })).checks.find((c) => c.id === "views")!.examined).toBe(7);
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
      const storage = (await gatherProtectionEvidence(asDriver(shaped), { schemas: ["app"], classified })).checks.find((c) => c.id === "storage")!;
      expect(storage).toMatchObject({ state: "not-run" });
      expect(storage.text).toContain(reason);
    } finally { await shaped.close(); }
  });

  it("reads storage not run, not empty, when row security applies to the scanning role", async () => {
    await db.exec("create role m10_reader nologin; grant usage on schema storage, app to m10_reader; grant select on storage.buckets, storage.objects to m10_reader;");
    try {
      const result = await gatherProtectionEvidence(asDriver(db, ["set local role m10_reader"]), { schemas: ["app"], classified });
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
    ["no statement", undefined, ["not-run", "not-run"], "no operator statement was supplied"],
    ["a statement that is not JSON", "not json", ["not-run", "not-run"], "not JSON"],
    ["a statement with an extra key", { ...STATEMENT, note: "x" }, ["not-run", "not-run"], "outside the statement schema"],
    ["a statement with no key-management section", { ...STATEMENT, keyManagement: undefined }, ["examined", "not-run"], "has no keyManagement section"],
    ["a statement whose attested control names no evidence", { ...STATEMENT, backups: { ...SECTION, evidence: [] } }, ["not-run", "not-run"], "at least one reference"],
    ["a statement that scopes backups out", { ...STATEMENT, backups: { status: "not-requested", statement: "Backups are the hosting provider's; not part of this engagement.", evidence: [] } }, ["not-requested", "examined"], "not requested for this engagement"],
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
    const pasted = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789";
    const result = await evidence({ statementPath: statementFile({ ...STATEMENT, keyManagement: { status: "not-in-place", statement: `The deploy token ${pasted} is shared by the team.`, evidence: ["made-up ticket KM-1"] } }) });
    const keys = result.findings.find((f) => f.id === "M10-PROT-KEYS-01")!;
    expect(keys.evidence).toContain("[REDACTED]");
    expect(JSON.stringify(result)).not.toContain(pasted);
  });

  // The production seam: the classifier's findings, the protection checks and M10-PROT-00 as pii-classify writes them,
  // the M10 runner reading them back, the assembled document and the rendered report.
  async function delivered(statementPath?: string) {
    const facts = await gatherProtectionFacts(asDriver(db), { schemas: ["app"], schemaSource: "fixture allowlist", allowlistSource: "operator", exposedSchemas: ["app"] });
    const result = await loadProtectionEvidence(transactionOf(db), { schemas: ["app"], classified, ...(statementPath ? { statementPath } : {}) });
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
    return { scope, document, html: buildHtml(document) };
  }

  it("delivers every check's result to the M10 row, the document and the report when every check has one", async () => {
    const { scope, document, html } = await delivered(statementFile(STATEMENT));
    // The operator's allowlist (app) leaves the storage schema's tables out on purpose: scope left out, not a step that failed.
    expect(scope.coverageClass).toBe("optional-scope");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("ran");
    expect(row.notes!.join(" ")).toContain("every protection check were assessed");
    expect(row.notes!.join(" ")).not.toContain("protection remains partial");
    expect(validateFindings(document).ok).toBe(true);
    for (const text of ["M10-PROT-VIEW-01", "app.p_patient_directory", "M10-PROT-RPC-02", "p_patients_header", "p-avatars", "Made-up Operator, Platform lead", "views examined 6 (2 flagged)"]) expect(html).toContain(text);
  });

  it("reads M10 partial, with the checks that did not run named, when no statement was supplied", async () => {
    const { scope, document, html } = await delivered();
    expect(scope.coverageClass).toBe("core-not-run");
    expect(scope.title).toContain("not run: backups, keyManagement");
    const row = document.coverage!.find((r) => r.module === "M10")!;
    expect(row.status).toBe("partial");
    expect(row.notices!.map((n) => [n.id, n.class])).toEqual([["M10-PROT-00", "core-not-run"]]);
    expect(row.notes!.join(" ")).toContain("protection remains partial (backups, key management require evidence");
    expect(html).toContain("no operator statement was supplied");
  });
});
