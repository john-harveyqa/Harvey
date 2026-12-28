// Classification for the external-repo corpus: which module a finding's taxonomy belongs to, which
// findings a module's baseline counts, the M10 schema-to-Finding adapters, and which baseline rows
// claim or hold a false-positive floor. Policy only: every function takes the records it reads as
// arguments (corpus-records.ts), and corpus-policy-ownership.test.ts fails on a target slug, repo or
// pin written into this file.

import { M4_DIVERGED_TAXONOMY } from "../diverged-clones.js";
import type { Finding } from "../findings.js";
import { classifyMigrationSql, classifyPrismaSchema } from "../../tools/pii-classify.mjs";
import { isMutationBaseline, type ExternalTarget } from "./corpus-records.js";

// #1485 criterion 3, second half. The `fpFloor` flag (corpus-records.ts) is only as good as the reconciliation between it
// and the PROSE, because "this target is the FP floor" has been written in notes since #360 and a
// note can claim the role without the flag — which is the convention the issue asks to replace.
// So every note that CLAIMS a floor must either carry `fpFloor: true` or be triaged
// (the row's `floorClaimDisposition`, listed by external-corpus.ts as FLOOR_CLAIM_TRIAGE).
//
// This net is VOCABULARY-BOUNDED and says so wherever its count is printed (the #1411 lesson,
// applied here rather than repeated): it sees the phrases this repo has actually used, and a note
// that invents a new way to say "floor" is invisible to it. It is a ratchet, not a census.
const FLOOR_CLAIM_PHRASES: readonly RegExp[] = [
  /\bFP FLOOR\b/,
  /\bFP floor\b/,
  /\bFP-floor\b/,
  /\bFP guard\b/,
  /\bfalse-positive floor\b/i,
  /\bfalse-positive regression guard\b/i,
  /\bfloor role\b/i,
];

export type FloorClaim = { slug: string; module: string; counted: number };

// Every baseline whose NOTE claims a floor role, flagged or not — the population the triage
// has to account for.
export function floorClaimingNotes(corpus: readonly ExternalTarget[]): FloorClaim[] {
  const out: FloorClaim[] = [];
  for (const t of corpus) {
    for (const [module, b] of Object.entries(t.modules)) {
      if (!b || isMutationBaseline(b) || !("counted" in b)) continue;
      if (FLOOR_CLAIM_PHRASES.some((re) => re.test(b.note))) out.push({ slug: t.slug, module, counted: b.counted });
    }
  }
  return out;
}

// The failing direction the whole flag exists for: a declared floor that is no longer silent.
export function fpFloorViolations(corpus: readonly ExternalTarget[]): FloorClaim[] {
  const out: FloorClaim[] = [];
  for (const t of corpus) {
    for (const [module, b] of Object.entries(t.modules)) {
      if (!b || isMutationBaseline(b) || !("counted" in b) || !b.fpFloor) continue;
      if (b.counted !== 0) out.push({ slug: t.slug, module, counted: b.counted });
    }
  }
  return out;
}

// #279: shapes a schema-only PII/PHI/PCI classification pass into Finding[] so
// scoreExternalBaseline's taxonomy-prefix matching can count it like every other module here.
// No Finding-emitting adapter for tools/pii-classify.mjs existed anywhere in the codebase before
// this (src/cli/dry-run.ts writes the raw data map to a file; the M10 calibration corpus's own
// header calls a Finding adapter a documented, unimplemented follow-up) — this is scoped to
// exactly what corpus scoring needs: one Finding per table with >=1 classified column, at that
// table's own aggregate severity (buildDataMap's `severity`, which is never "Info" for a real
// hit — the lowest score a single low-confidence match produces is 0.3, which scoreToSeverity
// reads as "Low"). Every target's M10 baseline is therefore counted === total.
export function m10FindingsFromSchema(sql: string): Finding[] {
  return dataMapToM10Findings(classifyMigrationSql(sql).dataMap);
}

// #894: the Prisma-path targets declare a `schema.prisma` rather than a migrations dir, and
// classifyMigrationSql does not read one — it parses CREATE TABLE SQL. #758 shipped the Prisma
// model/field parser; this is the same Finding adapter over that classifier, so a Prisma target's
// M10 is scored exactly like a SQL target's rather than recorded not-run for a reason that stopped
// being true when #758 landed.
export function m10FindingsFromPrismaSchema(schema: string): Finding[] {
  return dataMapToM10Findings(classifyPrismaSchema(schema).dataMap);
}

type M10Table = { infotypes: string[]; severity: string; columns: { column: string }[]; categories: string[] };

function dataMapToM10Findings(dataMap: Record<string, M10Table>): Finding[] {
  return Object.entries(dataMap).map(([table, t], i) => ({
    id: `M10-SCHEMA-${String(i + 1).padStart(2, "0")}`,
    title: `${table}: ${t.infotypes.join(", ")}`,
    severity: t.severity as Finding["severity"],
    confidence: "Confirmed",
    category: "Data classification",
    taxonomy: "M10 — Data classification",
    location: table,
    status: "Open",
    evidence: `${t.columns.length} column(s) classified: ${t.columns.map((c) => c.column).join(", ")}.`,
    impact: `${t.categories.join("/")} data on this table — needs the M10 protection review (encrypted at rest? RLS-scoped? reachable by the anon/authenticated key?).`,
    fix: "Confirm this data is encrypted at rest (pgsodium/Vault) or scoped behind RLS before it reaches an exposed schema/view.",
    value: 3,
    ease: 2,
    safety: 4,
    mechanical: true,
  }));
}

// quality-scan's knip pass emits every M5 finding under this one literal taxonomy string; nothing
// else in the codebase uses it. #278: M5-slop is everything ELSE prefixed "M5 " (detect-static's
// 11 style classes — else-after-return, single-call wrapper, etc, src/detectors/slop.ts) — matched
// by exclusion rather than an enumerated list, so a new slop class detect-static adds later is
// still scored under M5-slop without this file needing an update to notice it.
const M5_KNIP_TAXONOMY = "M5 — Slop / dead code";

// The mutation tier's own finding taxonomies (src/mutation-scan.ts, src/stub-check.ts) — a closed
// set, unlike detect-static's growing test-intent family, so "M8" enumerates these and "M8-intent"
// matches the rest of the "M8 " prefix by exclusion (the same open/closed pattern as M5-knip/M5-slop
// above). Because the M8-intent bucket is defined by exclusion, EVERY mutation-tier taxonomy must be
// listed here or it silently leaks into M8-intent: #940 — the #932 "Root-workspace test suite not
// reachable per-app" measurement-gap and #503's "Suite fails unmutated dry run" both landed without
// this set being updated, so documenso's M8 measurement-gap scored 0 as M8 and inflated M8-intent to
// 2. When mutation-scan/stub-check add a taxonomy, add it here too.
// #1100: found the same #940 gap recurring — #1076's noCoverageFindings ("M8 — Module has no
// mutation test coverage") landed without this set being updated either. Fixed inline alongside
// #1100's own new taxonomy (vacuousTestFindings) rather than left for a future drift run to hide.
const M8_MUTATION_TAXONOMIES = new Set([
  "M8 — No automated test suite",
  "M8 — Survives implementation deletion",
  "M8 — Denial/boundary path untested",
  "M8 — Root-workspace test suite not reachable per-app",
  "M8 — Suite fails unmutated dry run (env-fragile tests)",
  "M8 — Module has no mutation test coverage",
  "M8 — Vacuous test (executes code, kills zero mutants)",
]);

// GitLab #1769 (operator ruling: option B): these keys are scored on a scheduled run only, never on a
// change. Each names the detector whose execution record its score also reads, by its id in
// MECHANICAL_DETECTORS.
export const SCHEDULED_ONLY_MODULES: Readonly<Partial<Record<string, string>>> = {
  "M1-bola-owner": "bola-owner",
  "M1-job-tenant-scope": "job-tenant-scope",
};

// Exported for corpus-drift.ts's per-module scan-root pass (#322), which needs to swap one
// module's findings for its scoped run without disturbing any other module's.
export function moduleMatches(taxonomy: string, module: string): boolean {
  if (module === "M5-knip") return taxonomy === M5_KNIP_TAXONOMY;
  if (module === "M5-slop") return taxonomy.startsWith("M5 ") && taxonomy !== M5_KNIP_TAXONOMY;
  // #360: same shared-prefix split as M5 — the diverged-clone pass emits under an "M4 —" taxonomy
  // but drifts independently of jscpd, so it is scored as its own module.
  if (module === "M4-diverged") return taxonomy === M4_DIVERGED_TAXONOMY;
  if (module === "M4") return taxonomy.startsWith("M4 ") && taxonomy !== M4_DIVERGED_TAXONOMY;
  if (module === "M8") return M8_MUTATION_TAXONOMIES.has(taxonomy);
  if (module === "M8-intent") return taxonomy.startsWith("M8 ") && !M8_MUTATION_TAXONOMIES.has(taxonomy);
  // #483: handrolled.ts's indicators share M6's taxonomy prefix but are namespaced "M6 —
  // Indicator: …" specifically (there is no other "M6 " taxonomy in the codebase today) — matched
  // explicitly rather than by the generic prefix so a future non-indicator M6 class (the paid
  // triage tier) doesn't fall into this module by accident.
  if (module === "M6-indicator") return taxonomy.startsWith("M6 — Indicator:");
  // #1459: the M9 boundary pass (src/detectors/app-router.ts) delivers its authorization findings
  // under an `M1 —` taxonomy BY DESIGN — #221 routes a no-auth server mutation to the M1
  // authorization class — while every M9 baseline is keyed on the `M9 ` prefix and the manifest had
  // no `M1` key at all. So those rows were produced by an M9 detector and scored by NO baseline:
  // MEASURED 2026-07-28, 125 of them across this corpus (carbon 113, inbox-zero 5, tanstack-com 6,
  // proposit 1), and gutting the TanStack adapter's `collectServerFns` moved no number in the whole
  // manifest. This key closes that hole. It is deliberately NOT "everything under M1 —": the
  // migration/RLS passes emit `M1 — Multi-tenant security` from an entirely different tier that
  // this drift job does not measure, and sweeping those in would silently merge two measurements.
  // Matched by structure rather than by a hard-coded noun list, because the noun is per-framework
  // ("Server Action" / "route action" / "server function") and a new adapter adds another; the
  // `#1459 M1-boundary covers every M1 taxonomy the boundary pass emits` test in calibration.test.ts
  // runs the real detector over the M9 fixtures and fails if any emitted `M1 —` row escapes this
  // rule — the #940 lesson (a taxonomy landing without its bucket being updated) made executable.
  if (module === "M1-boundary") {
    return taxonomy.endsWith(" missing authorization check") || taxonomy.startsWith("M1 — Client-supplied owner id");
  }
  // GitLab #1769: exact strings, because the Prisma, Drizzle, pg and cross-file detectors share the
  // "Object-level authorization gap" prefix. The Info coverage rows belong to the key too, so its `total`
  // holds the zero-population disclosure (M1-PATHSCOPE-*) in place.
  if (module === "M1-bola-owner") {
    return taxonomy === "Object-level authorization gap: client-supplied owner id scopes the query" || taxonomy.startsWith("Coverage — bola-owner/");
  }
  if (module === "M1-job-tenant-scope") {
    return taxonomy === "Service-role query in a background-job path with no tenant predicate"
      || taxonomy === "Coverage — background-job directories outside the job-tenant-scope path convention"
      || taxonomy.startsWith("Coverage — job-tenant-scope/");
  }
  return taxonomy.startsWith(`${module} `);
}

// #483: M6-indicator findings are ALL severity "Info" by construction (#267's non-grading
// ruling) — excluding Info the way every other module does would score this baseline's `counted`
// as 0 on every target forever, so the drift check would never fail. Every match
// counts here regardless of severity.
//
// Exported (not just counted) so a drift can be EXPLAINED, not just sized (#1564): the
// same filtered list that decides `actual` is what explainDrift
// (corpus-drift-explanation.ts) diffs against a prior run's snapshot to name which rows moved.
// Exported since GitLab #2078 split the policy into modules: corpus-scoring.ts counts with it and
// corpus-drift-explanation.ts diffs with it (#1580 had un-exported it while both lived in one file).
export function countedFindingsFor(findings: Finding[], module: string): Finding[] {
  const includeInfo = module === "M6-indicator";
  return findings.filter((f) => moduleMatches(f.taxonomy, module) && (includeInfo || f.severity !== "Info"));
}

export function countedFor(findings: Finding[], module: string): number {
  return countedFindingsFor(findings, module).length;
}
