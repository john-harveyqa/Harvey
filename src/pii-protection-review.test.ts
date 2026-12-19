import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { ENGAGEMENT_REQUIREMENTS_VERSION, engagementRequirement } from "./engagement-requirements.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { validateFindings, type CoverageClass, type Finding, type ReportMeta } from "./findings.js";
import { piiProtectionFindings, piiProtectionScope, protectionCoverageClass, reviewPiiColumn, type ClassifiedColumn, type ExposureFacts } from "./pii-protection-review.js";
import type { ProtectionCheck } from "./pii-protection-review-evidence.js";

// POSITIVE — PII in an auto-exposed public table with no encryption.
const exposedEmail: ClassifiedColumn = {
  schema: "public",
  table: "customers",
  column: "email",
  category: "PII",
  infotype: "EMAIL",
  encrypted: false,
};

// NEGATIVE — sensitive column in an unexposed schema, encrypted at rest.
const protectedSsn: ClassifiedColumn = {
  schema: "private",
  table: "customers",
  column: "customer_ssn",
  category: "SENSITIVE_PII",
  infotype: "US_SSN",
  encrypted: true,
};

// NEGATIVE — reachable, but encrypted at rest, so the raw value isn't exposed.
const encryptedExposedPan: ClassifiedColumn = {
  schema: "public",
  table: "customers",
  column: "card_pan",
  category: "PCI",
  infotype: "CARD",
  encrypted: true,
};

const facts: ExposureFacts = { exposedSchemas: [], autoExposedTables: ["public.customers"] };

describe("reviewPiiColumn", () => {
  it("surfaces a PII column reachable by anon with no encryption", () => {
    expect(reviewPiiColumn(exposedEmail, facts)?.column).toBe("public.customers.email");
  });

  it("clears a sensitive column in an unexposed schema", () => {
    expect(reviewPiiColumn(protectedSsn, facts)).toBeNull();
  });

  it("clears an exposed column that is encrypted at rest", () => {
    expect(reviewPiiColumn(encryptedExposedPan, facts)).toBeNull();
  });
});

describe("piiProtectionFindings", () => {
  it("emits a review-tier finding only for the unprotected exposed column", () => {
    const findings = piiProtectionFindings([exposedEmail, protectedSsn, encryptedExposedPan], facts);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toBe("public.customers.email");
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.severity).toBe("Medium");
  });
});

describe("schema-only exposure and sensitivity severity (#2096)", () => {
  it.each([
    ["PII", "Medium"], ["SENSITIVE_PII", "High"], ["PHI", "High"],
    ["PCI", "High"], ["SECRET", "High"],
  ] as const)("delivers %s schema exposure at %s severity and clears paired controls", (category, severity) => {
    const column: ClassifiedColumn = {
      schema: "private", table: "patient", column: "ssn", category,
      infotype: "US_SSN", encrypted: false,
    };
    const schemaOnly = { exposedSchemas: ["  private \t"], autoExposedTables: [] };
    const findings = piiProtectionFindings([column], schemaOnly);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      location: "private.patient.ssn", severity, precisionTier: "review",
      category: "Data protection", taxonomy: "M10 — PII/PHI/PCI protection",
    });
    expect(findings[0]?.evidence).toContain(`${category}/US_SSN`);
    expect(findings[0]?.evidence).toContain("an exposed API schema");
    expect(findings[0]?.evidence).not.toContain("an auto-exposed public table");
    expect(findings[0]?.title).toContain("private.patient.ssn");
    expect(piiProtectionFindings([column], { exposedSchemas: ["public"], autoExposedTables: [] })).toEqual([]);
    expect(piiProtectionFindings([{ ...column, encrypted: true }], schemaOnly)).toEqual([]);
  });
});

// #1043 — the sold claim is "PII protection verified in production". These pin the two halves that
// make it true: a verdict when the connected tier gathered the facts, and an explicit not-assessed
// row when it did not. A run that produced NEITHER is the defect (M10 reported ran/partial and the
// deliverable implied a protection verdict it never made).
describe("piiProtectionScope", () => {
  it("states protection was NOT verified, with the reason, when no live facts were gathered", () => {
    const row = piiProtectionScope({ assessed: false, reason: "no live DB on this run" });
    expect(row.id).toBe("M10-PROT-00");
    expect(row.title).toContain("NOT verified");
    expect(row.evidence).toContain("no live DB on this run");
    // A not-assessed row that doesn't say how to falsify it is a permanent blocker.
    expect(row.impact).toContain("Falsifier");
  });

  it("records the verdict AND its limits when the connected tier did gather the facts", () => {
    const row = piiProtectionScope({ assessed: true, detail: "Read 4 public table(s).", columnsChecked: 7, unprotected: 2, coverage: { coverageClass: "method-limit", leftOutSchemas: 0 } });
    expect(row.title).toContain("7 classified column(s), 2 access/protection question(s)");
    // The limits are the point: a verdict naming only what it found reads as a clean bill of health.
    expect(row.impact).toContain("database.encryption-boundaries");
    expect(row.impact).toContain("No finding is a claim that encryption is absent");
  });

  it("emits rows the report schema accepts", () => {
    const findings = [piiProtectionScope({ assessed: false, reason: "no live DB" }), ...piiProtectionFindings([exposedEmail], facts)];
    const doc = {
      meta: { client: "c", subtitle: "s", date: "d", commit: "abc", auditor: "a", confidential: true, overallHealth: 5, tenantIsolation: "t", authModel: "m", headline: "h", scope: "s", methodology: "m", outOfScope: "o" },
      findings,
    };
    expect(validateFindings(doc)).toEqual({ ok: true, errors: [] });
  });
});

// GitLab #3099: the class M10-PROT-00 declares, from the scope the run measured and each protection check's result.
const check = (id: ProtectionCheck["id"], state: ProtectionCheck["state"]): ProtectionCheck => ({ id, state, source: id === "backups" || id === "keyManagement" ? "operator-statement" : "catalog", examined: state === "examined" ? 2 : 0, flagged: 0, text: `${id}: ${state}.` });
const ALL_EXAMINED = (["views", "functions", "policies", "storage", "backups", "keyManagement"] as const).map((id) => check(id, "examined"));
const withState = (id: ProtectionCheck["id"], state: ProtectionCheck["state"]) => ALL_EXAMINED.map((c) => (c.id === id ? check(id, state) : c));

describe("protectionCoverageClass (GitLab #3099)", () => {
  it.each([
    ["every check examined, complete scope", "method-limit", ALL_EXAMINED, "method-limit"],
    ["a measured absence (no storage)", "method-limit", withState("storage", "not-applicable"), "method-limit"],
    ["a check that did not run", "method-limit", withState("views", "not-run"), "core-not-run"],
    ["a check that could not read some objects' text (164-S2-1)", "method-limit", withState("functions", "partial"), "core-not-run"],
    ["no statement for key management", "method-limit", withState("keyManagement", "not-run"), "core-not-run"],
    ["backups the statement scopes out", "method-limit", withState("backups", "not-requested"), "optional-scope"],
    ["no statement supplied (supervisor decision; GitLab#3099 follow-up asks the operator)", "method-limit", withState("backups", "not-supplied").map((c) => (c.id === "keyManagement" ? check("keyManagement", "not-supplied") : c)), "optional-scope"],
    ["a refused statement beside no-statement wording", "method-limit", withState("keyManagement", "not-run").map((c) => (c.id === "backups" ? check("backups", "not-supplied") : c)), "core-not-run"],
    ["schemas the allowlist left out", "optional-scope", ALL_EXAMINED, "optional-scope"],
    ["a scope that was not complete", "core-not-run", ALL_EXAMINED, "core-not-run"],
    ["a failed check beside scope left out", "optional-scope", withState("storage", "not-run"), "core-not-run"],
  ] as const)("%s, with a scope class of %s", (_name, scopeClass, checks, expected) => {
    expect(protectionCoverageClass(scopeClass, checks)).toBe(expected);
    const row = piiProtectionScope({ assessed: true, detail: "d.", columnsChecked: 3, unprotected: 0, coverage: { coverageClass: scopeClass, leftOutSchemas: scopeClass === "optional-scope" ? 2 : 0 }, checks });
    expect(row.coverageClass).toBe(expected);
    for (const c of checks) expect(row.evidence).toContain(c.text);
  });

  it("declares a class on every row it emits, assessed or not, with or without checks", () => {
    expect(piiProtectionScope({ assessed: false, reason: "r" }).coverageClass).toBe("core-not-run");
    expect(piiProtectionScope({ assessed: true, detail: "d.", columnsChecked: 1, unprotected: 0, coverage: { coverageClass: "method-limit", leftOutSchemas: 0 } }).coverageClass).toBe("method-limit");
  });

  it("names the checks that did not run in the title, which is the text the coverage row shows", () => {
    const row = piiProtectionScope({ assessed: true, detail: "d.", columnsChecked: 3, unprotected: 0, coverage: { coverageClass: "method-limit", leftOutSchemas: 0 }, checks: withState("backups", "not-run") });
    expect(row.title).toContain("not run: backups");
    expect(row.title).toContain("views examined 2 (0 flagged)");
  });
});

// GitLab #3099 (the 156-R1-1 shapes): M10-PROT-00 in each class lands on its own M10 row in a single-row ledger, per-app rows
// (a monorepo's schema tier) and per-project rows (two Supabase projects on the live tier), in either order, including the same
// id twice with different text; none throws and the document validates.
describe("M10-PROT-00 in every coverage-row shape (GitLab #3099)", () => {
  const meta: ReportMeta = { client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
  const env = { connected: true, dynamic: false, llm: false };
  const scopeRow = (coverageClass: CoverageClass, checks: ProtectionCheck[]): Finding => piiProtectionScope({ assessed: true, detail: "d.", columnsChecked: 3, unprotected: 0, coverage: { coverageClass: coverageClass === "core-not-run" ? "method-limit" : coverageClass, leftOutSchemas: 1 }, checks });
  const VARIANTS: [string, Finding][] = [
    ["method-limit", scopeRow("method-limit", ALL_EXAMINED)],
    ["optional-scope", scopeRow("optional-scope", ALL_EXAMINED)],
    ["core-not-run", scopeRow("core-not-run", withState("keyManagement", "not-run"))],
    ["not verified", piiProtectionScope({ assessed: false, reason: "no live DB" })],
  ];
  const SHAPES: [string, readonly string[]][] = [["a single row", []], ["per-app rows", ["apps/web", "apps/api"]], ["per-project rows", ["proj-main", "proj-rag"]]];
  const assemble = (instances: readonly string[], findings: Finding[]) => {
    const recorded: ModuleCoverage[] = AUDIT_MODULES.flatMap((module) => (module === "M10" && instances.length ? instances.map((instance) => ({ module, status: "ran" as const, detail: "ran", instance })) : [{ module, status: "ran" as const, detail: `ran ${module}` }]));
    return assembleEngagementDocument(recorded, env, findings, meta);
  };

  it.each(SHAPES.flatMap(([shape, instances]) => VARIANTS.map(([variant, row]) => [shape, variant, instances, row] as const)))("%s, %s", (_shape, _variant, instances, row) => {
    const effect = row.coverageClass !== "method-limit";
    if (instances.length === 0) {
      // The same id twice with different text: both are kept, each on the one M10 row.
      const doc = assemble([], [row, { ...row, title: `${row.title} (second statement)` }]);
      expect(validateFindings(doc).ok).toBe(true);
      expect(doc.coverage!.find((r) => r.module === "M10")!.notices?.length ?? 0).toBe(effect ? 2 : 0);
      return;
    }
    for (const order of [instances, [...instances].reverse()]) {
      // Each instance's notice, with its own text, tagged as the runner tags it (`<id>@<instance>`).
      const tagged = order.map((instance) => ({ ...row, id: `${row.id}@${instance}`, title: `${row.title} — ${instance}` }));
      const doc = assemble(instances, tagged);
      expect(validateFindings(doc).ok).toBe(true);
      for (const instance of instances) {
        const own = doc.coverage!.find((r) => r.module === "M10" && r.instance === instance)!;
        expect(own.notices?.map((n) => n.id) ?? []).toEqual(effect ? [`M10-PROT-00@${instance}`] : []);
        if (row.coverageClass === "core-not-run") expect(own.status).toBe("partial");
        else expect(own.status).toBe("ran");
      }
    }
  });
});

// 164-R1-3: a row that gathered no protection checks (the schema tier and every run without the connected tier, or a live
// run that gathered none) renders exactly as main (1e7b4ec12) did. The expected rows are main's code, copied verbatim.
describe("M10-PROT-00 without protection checks is main's row, unchanged (164-R1-3)", () => {
  // The literal ids, in order: an expectation that does not come from the production filter (GitLab #3154).
  const requirements = ["database.schema-scope", "database.catalog", "database.api-configuration", "database.authorization", "database.protection-catalog", "database.encryption-boundaries", "database.protection-statement"].map(engagementRequirement);
  const prerequisites = `Prerequisite contract ${ENGAGEMENT_REQUIREMENTS_VERSION}. ` + requirements.map((r) => `${r.id}: ${r.limitation} Metadata needed: ${r.metadata.join("; ")}. Access needed: ${r.access.join("; ")}. Falsifier: ${r.falsifier} Next step: ${r.nextStep}`).join(" ");
  const mainImpact = `No finding is a claim that encryption is absent. A denied direct client SELECT path does not certify views, RPCs, application/server roles, backups, storage encryption, or key management. Prerequisite contract ${ENGAGEMENT_REQUIREMENTS_VERSION}. ${requirements.map((r) => `${r.id}: ${r.limitation} Falsifier: ${r.falsifier}`).join(" ")}`;
  const main = (over: Partial<Finding>): Finding => ({
    id: "M10-PROT-00", ...over, severity: "Info", confidence: "N/A", category: "Data protection", taxonomy: "M10 — PII/PHI/PCI protection", location: "(engagement-wide)", status: "Open",
    impact: mainImpact, fix: requirements.map((r) => `${r.id}: ${r.nextStep}`).join(" "), value: 1, ease: 4, safety: 5, mechanical: true,
  } as Finding);
  it("renders the schema-tier row byte for byte as main, class included", () => {
    const reason = "this run classified static schema declarations; effective grants, row policies, deployed configuration and source encryption boundaries were not assessed";
    const row = piiProtectionScope({ assessed: false, reason });
    const expected = main({ coverageClass: "core-not-run", title: "PII protection NOT verified — protection evidence unavailable on this run", evidence: `Name/type classification is an inventory, not a protection verdict. Reason: ${reason}. [MEASURED — protection metadata was not assessed on this run.] ${prerequisites}` });
    expect(JSON.stringify(row)).toBe(JSON.stringify({ id: expected.id, coverageClass: expected.coverageClass, title: expected.title, severity: expected.severity, confidence: expected.confidence, category: expected.category, taxonomy: expected.taxonomy, location: expected.location, status: expected.status, evidence: expected.evidence, impact: expected.impact, fix: expected.fix, value: 1, ease: 4, safety: 5, mechanical: true }));
  });
  it("renders a live row that gathered no checks with main's text", () => {
    const row = piiProtectionScope({ assessed: true, detail: "Read 4 public table(s).", columnsChecked: 7, unprotected: 2, coverage: { coverageClass: "method-limit", leftOutSchemas: 0 } });
    expect(row.impact).toBe(mainImpact);
    expect(row.title).toBe("PII protection review — 7 classified column(s), 2 access/protection question(s)");
    expect(row.evidence.startsWith("Read 4 public table(s). Sensitivity, effective direct column access, and encryption adequacy are separate assessments.")).toBe(true);
  });
});

// GitLab #3154, 178-R1-1/R1-2: the requirement records are appended to M10-PROT-00 in every state, so a read claim in them must hold
// in every state, including a run with no database connection where nothing is read.
describe("M10-PROT-00 prerequisite sentences hold in every state of the row (GitLab #3154)", () => {
  const check = (id: ProtectionCheck["id"], state: ProtectionCheck["state"], source: ProtectionCheck["source"]): ProtectionCheck => ({ id, state, source, examined: state === "examined" || state === "partial" ? 3 : 0, flagged: 0, text: `${id} ${state}.` });
  const catalog = (state: ProtectionCheck["state"]) => (["views", "functions", "policies", "storage"] as const).map((id) => check(id, state, "catalog"));
  const statement = (state: ProtectionCheck["state"]) => (["backups", "keyManagement"] as const).map((id) => check(id, state, "operator-statement"));
  const live = (checks?: ProtectionCheck[]) => ({ assessed: true as const, detail: "Read 4 table(s).", columnsChecked: 2, unprotected: 0, coverage: { coverageClass: "method-limit" as const, leftOutSchemas: 0 }, ...(checks ? { checks } : {}) });
  const states: [string, Parameters<typeof piiProtectionScope>[0]][] = [
    ["connected, every check examined, statement supplied", live([...catalog("examined"), ...statement("examined")])],
    ["connected, catalog checks partly read, statement refused", live([...catalog("partial"), ...statement("not-run")])],
    ["connected, statement not supplied", live([...catalog("examined"), ...statement("not-supplied")])],
    ["connected, statement scopes the controls out", live([...catalog("not-applicable"), ...statement("not-requested")])],
    ["connected, catalog read refused", live([...catalog("not-run"), ...statement("examined")])],
    ["connected, no checks gathered", live()],
    ["not connected (a statement file, if given, is not read)", { assessed: false, reason: "this run classified static schema declarations" }],
  ];
  const text = (row: Finding) => [row.evidence, row.impact, row.fix].join(" ");
  const records = (row: Finding) => text(row).slice(text(row).indexOf("Prerequisite contract"));

  it.each(states)("every read claim names the connected run, and the access needs are stated: %s", (_name, scope) => {
    const body = records(piiProtectionScope(scope));
    expect(body).toContain("On a connected run (a direct read-only database connection), direct column grants and row policies are read");
    expect(body).toContain("On a run with no database connection none of this is read.");
    expect(body).toContain("the statement is read only on a run with a direct database connection");
    expect(body).toContain("a file given to a run with no connection is not read");
    expect(body).toContain("for the storage check, the same role with BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables, and neither a superuser nor the table owner: the check reads storage.buckets with row security off");
    expect(body).toContain("BYPASSRLS lifts row security on every table the role can read, so keep its SELECT to the catalog and storage.buckets");
    expect(body).toContain("the protection checks run in a transaction the database confirms read-only, whatever the role's rights");
    expect(body).not.toContain("the run holds its transaction read-only");
    expect(body).toContain("without these grants the storage check reads not run");
    expect(body).toContain("so do not give this role to a run that also samples values: under BYPASSRLS the sampling would read rows past row policies; use a separate role for sampling");
    expect(body).toContain("Run connected, on a direct connection, with one read-only role that can read the catalog and, for the storage check, has BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables");
    expect(body).not.toContain("for example a role with BYPASSRLS");
    expect(body).toContain("Run connected, and have the infrastructure owner write the statement");
  });
  it("the not-connected row has no sentence saying something is read without naming the connected run", () => {
    const row = piiProtectionScope(states[states.length - 1]![1]);
    const sentences = records(row).split(/(?<=\.)\s+/);
    const reads = sentences.filter((sentence) => /\b(?:are|is) read\b|\breads\b|\bread by\b|\bopened\b|\binspect\b/.test(sentence));
    expect(reads.length).toBeGreaterThan(0);
    for (const sentence of reads) expect(sentence, sentence).toMatch(/connected run|no database connection|no connection|direct database connection/);
  });
  it("a connected row states each check's own result beside the same sentences", () => {
    const row = piiProtectionScope(states[1]![1]);
    expect(row.evidence).toContain("storage partial.");
    expect(row.evidence).toContain("backups not-run.");
    expect(row.title).toContain("not run: views, functions, policies, storage, backups, keyManagement");
  });
});
