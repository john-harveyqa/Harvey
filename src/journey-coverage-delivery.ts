// M8 Journey Coverage — delivery accounting between the graded artifact and what a reader is shown
// (GitLab #1160).
//
// One ledger, used at two seams: probe -> assembled document (run-audit) and document -> rendered
// report (report-template/sections.mjs). Rows are compared by identity AND content, so a row that
// reaches the deliverable with a different status or reason fails exactly as a missing one does.
// The only accounted-for outcome is `rolled-up`: an unconfirmed candidate beyond the row cap is
// counted under a rendered group that states its status and the original reason once.
import { createHash } from "node:crypto";
import type { JourneyCoverageV1, JourneyGradeV1, JourneyGradedTestV1, JourneyTestStatus } from "./journey-grade-schema.js";

export const JOURNEY_COVERAGE_POPULATIONS = ["journeys", "tests", "suites", "projects", "blockers", "repetitions", "reportOnlyTests"] as const;
export type JourneyCoveragePopulation = (typeof JOURNEY_COVERAGE_POPULATIONS)[number];

/** Unconfirmed candidates rendered row by row. Confirmed journeys and their tests are never rolled up. */
export const JOURNEY_CANDIDATE_ROW_CAP = 25;

export interface JourneyCoverageUnit { id: string; sha256: string }
export type JourneyCoveragePopulations = Record<JourneyCoveragePopulation, JourneyCoverageUnit[]>;

export interface JourneyCoverageRollupV1 {
  id: string;
  status: JourneyTestStatus;
  reasonCode: string | null;
  reason: string | null;
  falsifier: string | null;
  count: number;
  /** Digest of the sorted test ids, so the group is checkable against the machine-readable export. */
  idsSha256: string;
}

export interface JourneyCoverageDisposition extends JourneyCoverageUnit {
  population: "tests";
  disposition: "rolled-up";
  rollupId: string;
}

export interface JourneyCoverageLedger {
  schemaVersion: 1;
  kind: "harvey-journey-coverage-conservation";
  ok: boolean;
  populations: Record<JourneyCoveragePopulation, { produced: number; delivered: number; accountedFor: number }>;
  errors: string[];
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, nested]) => [key, canonical(nested)]));
  return value;
}

export function journeyCoverageJson(value: unknown): string {
  return JSON.stringify(canonical(value));
}

export function journeyCoverageUnit(id: string, value: unknown): JourneyCoverageUnit {
  return { id, sha256: createHash("sha256").update(journeyCoverageJson(value), "utf8").digest("hex") };
}

const emptyPopulations = (): JourneyCoveragePopulations => ({ journeys: [], tests: [], suites: [], projects: [], blockers: [], repetitions: [], reportOnlyTests: [] });

/** Every row of every population, by identity and content. A not-assessed tier has no rows. */
export function journeyCoveragePopulations(coverage: JourneyCoverageV1 | undefined): JourneyCoveragePopulations {
  const populations = emptyPopulations();
  if (coverage?.state !== "graded") return populations;
  for (const name of ["journeys", "tests", "suites", "projects", "blockers", "reportOnlyTests"] as const) populations[name] = coverage[name].map((row) => journeyCoverageUnit(row.id, row));
  // A repetition row is one run task; the task id is its identity.
  populations.repetitions = coverage.repetitions.map((row) => journeyCoverageUnit(row.taskId, row));
  return populations;
}

const ROLLUP_ORDER: readonly JourneyTestStatus[] = ["failing", "flaky", "not-assessed", "present-unrun", "weakly-asserted", "passing"];

/**
 * Which tests are shown row by row and which are counted under a group. Tests a client journey maps
 * are always rows. Unconfirmed candidates are rows worst-status-first up to the cap, so a failing or
 * unrun candidate is never the one that gets grouped while a passing one is shown.
 */
export function planJourneyCoverageDelivery(grade: JourneyGradeV1, cap: number = JOURNEY_CANDIDATE_ROW_CAP): { confirmed: JourneyGradedTestV1[]; candidates: JourneyGradedTestV1[]; rollups: JourneyCoverageRollupV1[]; dispositions: JourneyCoverageDisposition[] } {
  const confirmed = grade.tests.filter((test) => test.criticality === "client-confirmed");
  const unconfirmed = grade.tests.filter((test) => test.criticality === "unconfirmed")
    .sort((a, b) => ROLLUP_ORDER.indexOf(a.status) - ROLLUP_ORDER.indexOf(b.status) || a.id.localeCompare(b.id));
  const candidates = unconfirmed.slice(0, cap);
  const groups = new Map<string, JourneyGradedTestV1[]>();
  for (const test of unconfirmed.slice(cap)) {
    const key = journeyCoverageJson([test.status, test.reason]);
    groups.set(key, [...(groups.get(key) ?? []), test]);
  }
  const rollups: JourneyCoverageRollupV1[] = [];
  const dispositions: JourneyCoverageDisposition[] = [];
  for (const members of groups.values()) {
    const [first] = members;
    const ids = members.map((test) => test.id).sort();
    const rollup: JourneyCoverageRollupV1 = {
      id: `journey-rollup:${createHash("sha256").update(JSON.stringify(ids)).digest("hex").slice(0, 24)}`,
      status: first!.status, reasonCode: first!.reason?.reasonCode ?? null, reason: first!.reason?.reason ?? null, falsifier: first!.reason?.falsifier ?? null,
      count: members.length, idsSha256: createHash("sha256").update(JSON.stringify(ids)).digest("hex"),
    };
    rollups.push(rollup);
    for (const test of members) dispositions.push({ ...journeyCoverageUnit(test.id, test), population: "tests", disposition: "rolled-up", rollupId: rollup.id });
  }
  rollups.sort((a, b) => ROLLUP_ORDER.indexOf(a.status) - ROLLUP_ORDER.indexOf(b.status) || a.id.localeCompare(b.id));
  return { confirmed, candidates, rollups, dispositions };
}

function index(units: readonly JourneyCoverageUnit[], side: string, name: string, errors: string[]): Map<string, string> {
  const indexed = new Map<string, string>();
  for (const unit of units) {
    if (indexed.has(unit.id)) errors.push(`${side}.${name}: duplicate ${unit.id}`);
    indexed.set(unit.id, unit.sha256);
  }
  return indexed;
}

/** produced == delivered + accounted-for, per population, on exact identities and content. */
export function journeyCoverageLedger(produced: JourneyCoveragePopulations, delivered: JourneyCoveragePopulations, dispositions: readonly JourneyCoverageDisposition[] = []): JourneyCoverageLedger {
  const errors: string[] = [];
  const populations = {} as JourneyCoverageLedger["populations"];
  for (const name of JOURNEY_COVERAGE_POPULATIONS) {
    const before = index(produced[name] ?? [], "produced", name, errors);
    const after = index(delivered[name] ?? [], "delivered", name, errors);
    const accounted = index(dispositions.filter((row) => row.population === name), "accounted-for", name, errors);
    for (const [id, sha256] of before) {
      if (after.has(id) && accounted.has(id)) errors.push(`${name}: multiply accounted for ${id}`);
      if (!after.has(id) && !accounted.has(id)) errors.push(`${name}: missing ${id}`);
      if (after.has(id) && after.get(id) !== sha256) errors.push(`${name}: changed delivered content ${id}`);
      if (accounted.has(id) && accounted.get(id) !== sha256) errors.push(`${name}: changed rolled-up content ${id}`);
    }
    for (const id of after.keys()) if (!before.has(id)) errors.push(`${name}: invented ${id}`);
    for (const id of accounted.keys()) if (!before.has(id)) errors.push(`${name}: unproduced disposition ${id}`);
    populations[name] = { produced: before.size, delivered: after.size, accountedFor: accounted.size };
  }
  return { schemaVersion: 1, kind: "harvey-journey-coverage-conservation", ok: errors.length === 0, populations, errors };
}

/**
 * The probe -> assembled document seam. The whole artifact is compared, not only its rows, so a
 * dropped tier reason or a not-assessed disclosure that failed to arrive is a loss too.
 */
export function journeyCoverageAssemblyLedger(produced: JourneyCoverageV1 | undefined, delivered: JourneyCoverageV1 | undefined): JourneyCoverageLedger {
  const ledger = journeyCoverageLedger(journeyCoveragePopulations(produced), journeyCoveragePopulations(delivered));
  const errors = [...ledger.errors];
  if (produced !== undefined && delivered === undefined) errors.push("journey coverage: produced by the M8 probe and absent from the assembled document");
  else if (journeyCoverageJson(produced) !== journeyCoverageJson(delivered)) errors.push("journey coverage: the assembled document's record differs from what the M8 probe produced");
  return { ...ledger, ok: errors.length === 0, errors };
}
