import { describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runEntry } from "./cli/run-entry-test-support.js";
import { fileURLToPath } from "node:url";
import { readEntriesSafe } from "./fs-walk.js";
import { buildPassArtifact, passLabel, ranFromPass } from "./audit-pass-artifact.js";
import { parseAdvisorFindings, readRecordedAdvisorReport, RECORDED_ADVISOR_INPUT, type AdvisorReport } from "./perf-scan.js";
import { findingsFromRecordPassInput, recordedAdvisorInput } from "./triage-findings.js";
import { buildCoverageMatrix } from "./scan/calibration.js";
import { m7Entries } from "./scan/calibration/m7.entries.js";

// Fixture shaped from the Supabase Management API's documented advisors response
// (GET /v1/projects/{ref}/advisors/performance → { lints: [...] }, fields name/title/level/
// detail/metadata) — mirrors the real advisor pull behind report-template/findings.atc.json's
// F-04 (124 unindexed FKs), F-05 (50 auth_rls_initplan hits), F-07 (86 unused indexes).
const report: AdvisorReport = {
  lints: [
    {
      name: "unindexed_foreign_keys",
      title: "Unindexed foreign keys",
      level: "INFO",
      detail: 'Table `public.bookings` has a foreign key `bookings_tenant_id_fkey` without a covering index',
      metadata: { schema: "public", name: "bookings", type: "table" },
    },
    {
      name: "unindexed_foreign_keys",
      title: "Unindexed foreign keys",
      level: "INFO",
      detail: 'Table `public.line_items` has a foreign key `line_items_booking_id_fkey` without a covering index',
      metadata: { schema: "public", name: "line_items", type: "table" },
    },
    {
      name: "auth_rls_initplan",
      title: "Auth RLS Initialization Plan",
      level: "WARN",
      detail: 'Table `public.bookings` has a row level security policy that re-evaluates auth.uid() for each row',
      metadata: { schema: "public", name: "bookings", type: "table" },
    },
    {
      name: "unused_index",
      title: "Unused Index",
      level: "INFO",
      detail: 'Index `idx_bookings_legacy_status` on `public.bookings` has not been used',
      metadata: { schema: "public", name: "bookings", type: "table" },
    },
  ],
};

describe("parseAdvisorFindings", () => {
  it("groups lints by rule name into one Finding per rule, sorted worst (highest count) first", () => {
    const findings = parseAdvisorFindings(report);
    expect(findings).toHaveLength(3);
    expect(findings[0]?.title).toBe("2 unindexed foreign keys");
    expect(findings[0]?.id).toBe("M7-01");
  });

  it("maps unindexed_foreign_keys to severity Perf with the value/ease/safety of a real prior engagement", () => {
    const [fk] = parseAdvisorFindings(report);
    expect(fk?.severity).toBe("Perf");
    expect(fk).toMatchObject({ value: 4, ease: 5, safety: 5, taxonomy: "Missing index" });
  });

  it("maps auth_rls_initplan to severity Perf and singularizes the title for a single hit", () => {
    const findings = parseAdvisorFindings(report);
    const rls = findings.find((f) => f.taxonomy === "auth_rls_initplan");
    expect(rls?.severity).toBe("Perf");
    expect(rls?.title).toBe("1 RLS policy re-evaluates auth.* per row");
  });

  it("maps unused_index to severity Low, not Perf — hygiene, not a hot-path cost", () => {
    const findings = parseAdvisorFindings(report);
    const unused = findings.find((f) => f.taxonomy === "Index hygiene");
    expect(unused?.severity).toBe("Low");
  });

  it("never drops an uncurated rule — falls back to a level-derived severity instead", () => {
    const withUnknown: AdvisorReport = {
      lints: [
        ...report.lints,
        {
          name: "some_new_rule_not_yet_curated",
          title: "Some new advisor rule",
          level: "ERROR",
          detail: "a brand-new rule Supabase shipped after this module was written",
          metadata: { schema: "public", name: "invoices", type: "table" },
        },
      ],
    };
    const findings = parseAdvisorFindings(withUnknown);
    const novel = findings.find((f) => f.taxonomy === "Advisor: some_new_rule_not_yet_curated");
    expect(novel).toBeDefined();
    expect(novel?.severity).toBe("High"); // ERROR level fallback
    expect(novel?.title).toBe("1 × Some new advisor rule");
  });

  it("deduplicates and caps the table list in location, appending a '+N more' count", () => {
    const manyTables: AdvisorReport = {
      lints: Array.from({ length: 12 }, (_, i) => ({
        name: "unindexed_foreign_keys",
        title: "Unindexed foreign keys",
        level: "INFO" as const,
        detail: `Table public.t${i} is missing a covering index`,
        metadata: { schema: "public", name: `t${i}`, type: "table" },
      })),
    };
    const [fk] = parseAdvisorFindings(manyTables);
    expect(fk?.location).toContain("+4 more");
    expect(fk?.location.split(", ")).toHaveLength(9); // 8 listed + the "+4 more" segment
  });

  it("includes the rule name and an example detail line in evidence, for reproducibility", () => {
    const [fk] = parseAdvisorFindings(report);
    expect(fk?.evidence).toContain("unindexed_foreign_keys");
    expect(fk?.evidence).toContain("bookings_tenant_id_fkey");
  });

  it("tags every finding precisionTier: high — advisor lints are schema-truth, ~100% precise once connected (spec §72 M7(d))", () => {
    for (const f of parseAdvisorFindings(report)) expect(f.precisionTier, f.taxonomy).toBe("high");
  });
});

// M7 calibration corpus (#72 §M7) — a MODELED advisor JSON shaped from what a live Splinter
// pull over targets/calibration/supabase/migrations/20260708000004_perf_calibration.sql should
// return (NOT a live capture — the connected-tier live confirmation is a deferred supervisor
// pass, SESSION.md "Owed: connected-tier live confirmation pass"). Exercises the answer key's
// location+match matching against parseAdvisorFindings' real shaping logic: exactly the 3
// planted lints appear (perf_line_items' unindexed FK, perf_orders' bare-auth.uid() RLS policy,
// perf_orders' unused legacy_region index); the 3 benign lookalikes (perf_shipments' indexed FK,
// perf_events' wrapped RLS policy, perf_orders' used customer_email index) generate no lint at
// all, so they're absent from this report by construction.
const m7CalibrationReport: AdvisorReport = {
  lints: [
    {
      name: "unindexed_foreign_keys",
      title: "Unindexed foreign keys",
      level: "INFO",
      detail: "Table `public.perf_line_items` has a foreign key `perf_line_items_order_id_fkey` without a covering index",
      metadata: { schema: "public", name: "perf_line_items", type: "table" },
    },
    {
      name: "auth_rls_initplan",
      title: "Auth RLS Initialization Plan",
      level: "WARN",
      detail: "Table `public.perf_orders` has a row level security policy that re-evaluates auth.uid() for each row",
      metadata: { schema: "public", name: "perf_orders", type: "table" },
    },
    {
      name: "unused_index",
      title: "Unused Index",
      level: "INFO",
      detail: "Index `idx_perf_orders_legacy_region` on `public.perf_orders` has not been used",
      metadata: { schema: "public", name: "perf_orders", type: "table" },
    },
  ],
};

describe("M7 calibration corpus — modeled advisor pull (#72 §M7)", () => {
  const findings = parseAdvisorFindings(m7CalibrationReport);

  it("attributes exactly the 3 planted lints to their answer-key entries, at high precision", () => {
    for (const e of m7Entries.filter((e) => e.kind === "positive")) {
      const row = buildCoverageMatrix(findings, [e]).rows[0];
      expect(row?.caughtTier, `${e.id}: ${row?.detail}`).toBe("high");
      // #1428 re-tiered these three from "connected" to "local": the Splinter perf lints come off a
      // Postgres connection to a `supabase start` stack, not off the hosted platform API. This test
      // scores a MODELED advisor report, so the row is not scored here — `pnpm validate:connected`
      // scores it against a real stack, where all three were measured PASS on 2026-07-28.
      expect(row?.expectedTier).toBe("local");
      expect(row?.notScored, "a modelled run declares no live venue, so the row must read NOT SCORED").toBe(true);
    }
  });

  it("clears all 3 benign lookalikes — none draw a finding from the modeled report", () => {
    for (const e of m7Entries.filter((e) => e.kind === "negative")) {
      const row = buildCoverageMatrix(findings, [e]).rows[0];
      expect(row?.highFlagged, `${e.id}: ${row?.detail}`).toBe(false);
    }
  });
});

describe("readRecordedAdvisorReport", () => {
  const sampleInput = readFileSync(new URL("../report-template/sample-advisor-input.json", import.meta.url), "utf8");

  it("reads the sample app's recorded advisor input into the same findings parseAdvisorFindings makes from the lints", () => {
    const recorded = readRecordedAdvisorReport(sampleInput);
    expect(recorded.lints.length).toBeGreaterThan(1);
    const findings = parseAdvisorFindings(recorded);
    expect(findings.map((f) => f.taxonomy)).toEqual(["Missing index", "auth_rls_initplan"]);
    expect(findings[0]?.title).toBe(`${recorded.lints.filter((l) => l.name === "unindexed_foreign_keys").length} unindexed foreign keys`);
  });

  it("marks every finding it makes as recorded input, and makes a hosted project's the other way", () => {
    const recorded = parseAdvisorFindings(readRecordedAdvisorReport(sampleInput));
    expect(recorded.length).toBeGreaterThan(0);
    for (const finding of recorded) {
      expect(finding.evidence).toMatch(/^Recorded Supabase performance advisor input \(not a response from a hosted project\): /);
      expect(finding.confidence).toBe("Likely");
      expect(finding.precisionTier).toBe("review");
    }
    const live = parseAdvisorFindings(report);
    for (const finding of live) {
      expect(finding.evidence).toMatch(/^Supabase performance advisor: /);
      expect(finding.confidence).toBe("Confirmed");
    }
  });

  it("refuses an input that does not say it is recorded, so its rows cannot pass for a hosted project's", () => {
    const lints = JSON.stringify(JSON.parse(sampleInput).lints);
    expect(() => readRecordedAdvisorReport(`{"lints":${lints}}`)).toThrow("recordedSample");
    expect(() => readRecordedAdvisorReport(`{"recordedSample":"  ","lints":${lints}}`)).toThrow("recordedSample");
  });

  it("carries the marker through the pass the M7 row reads: the output is refused by record-pass unless it is marked, and the pass names it", () => {
    const findings = parseAdvisorFindings(readRecordedAdvisorReport(sampleInput));
    const output = { schema: 1, provenance: { kind: RECORDED_ADVISOR_INPUT, statement: "a recorded sample" }, findings };
    expect(findingsFromRecordPassInput(output)).toEqual(findings);
    expect(recordedAdvisorInput(output)?.provenance.kind).toBe("recorded-advisor-input");
    expect(recordedAdvisorInput(findings), "a bare list is a live producer's").toBeUndefined();
    expect(() => findingsFromRecordPassInput({ ...output, provenance: { kind: RECORDED_ADVISOR_INPUT, statement: " " } })).toThrow("provenance statement");
    expect(() => findingsFromRecordPassInput({ schema: 1, findings })).toThrow();
    // GitLab #3008 (144-R1-1): record-pass refuses what advisor-input never writes, so the runner never has to accept it.
    expect(() => findingsFromRecordPassInput({ ...output, findings: [] })).toThrow("at least one finding");
    expect(() => findingsFromRecordPassInput({ ...output, findings: [{ ...findings[0]!, id: "M1-01" }] })).toThrow("M7 advisor finding");
    expect(() => findingsFromRecordPassInput({ ...output, findings: [{ ...findings[0]!, evidence: "Supabase performance advisor: x." }] })).toThrow("M7 advisor finding");
    const pass = buildPassArtifact({ module: "M7", target: "/t", pass: "advisors", generatedAt: "2026-12-15T00:00:00.000Z", findings, inputKind: "recorded-advisor-input" });
    expect(passLabel(pass)).toContain("recorded advisor input, not a response from a hosted project");
    expect(ranFromPass(pass, "pnpm detect-static", Date.parse("2026-12-15T01:00:00.000Z")).detail).toContain("[recorded advisor input, not a response from a hosted project]");
    const live = buildPassArtifact({ module: "M7", target: "/t", pass: "advisors", generatedAt: "2026-12-15T00:00:00.000Z", findings });
    expect(passLabel(live)).not.toContain("recorded");
  });

  it("names only tables, foreign keys and policies the sample app's migrations define", () => {
    const sql = readdirMigrations();
    for (const lint of readRecordedAdvisorReport(sampleInput).lints) {
      expect(sql, `${lint.metadata?.name}`).toMatch(new RegExp(`create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:public\\.)?${lint.metadata?.name}\\b`, "i"));
      const policy = /`(\w+_\w+)` that re-evaluates/.exec(lint.detail)?.[1];
      if (policy) expect(sql).toContain(`create policy ${policy} on public.${lint.metadata?.name}`);
    }
  });

  it("refuses a file that is not the advisor's shape, so no finding is made from it", () => {
    expect(() => readRecordedAdvisorReport("{}")).toThrow("non-empty lints array");
    expect(() => readRecordedAdvisorReport('{"lints":[]}')).toThrow("non-empty lints array");
    expect(() => readRecordedAdvisorReport('{"lints":[{"name":"","level":"INFO","detail":""}]}')).toThrow("lints[0].name");
    expect(() => readRecordedAdvisorReport('{"lints":[{"name":"x","level":"FATAL","detail":""}]}')).toThrow("lints[0].level");
    expect(() => readRecordedAdvisorReport('{"lints":[{"name":"x","level":"WARN"}]}')).toThrow("lints[0].detail");
  });
});

function readdirMigrations(): string {
  const dir = new URL("../targets/sample-app/supabase/migrations/", import.meta.url);
  return readEntriesSafe(fileURLToPath(dir)).entries.map((e) => e.name).filter((n) => n.endsWith(".sql")).sort().map((n) => readFileSync(new URL(n, dir), "utf8")).join("\n");
}

describe("advisor-input CLI entry", () => {
  const sample = fileURLToPath(new URL("../report-template/sample-advisor-input.json", import.meta.url));
  const run = (...args: string[]) => runEntry(() => import("./cli/advisor-input.js"), args);

  it("writes a marked recorded input, writes nothing for an unmarked one, and needs both flags", async () => {
    const dir = mkdtempSync(join(tmpdir(), "advisor-input-"));
    try {
      const out = join(dir, "findings.json");
      expect((await run("--advisors", sample, "--out", out)).code).toBe(0);
      expect(recordedAdvisorInput(JSON.parse(readFileSync(out, "utf8")))?.provenance.kind).toBe(RECORDED_ADVISOR_INPUT);
      const unmarked = join(dir, "unmarked.json");
      writeFileSync(unmarked, JSON.stringify({ lints: (JSON.parse(readFileSync(sample, "utf8")) as { lints: unknown }).lints }));
      const refused = await run("--advisors", unmarked, "--out", join(dir, "none.json"));
      expect(refused.code).toBe(1);
      expect(refused.err).toContain("recordedSample");
      expect(existsSync(join(dir, "none.json"))).toBe(false);
      expect((await run("--advisors", sample)).code).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
