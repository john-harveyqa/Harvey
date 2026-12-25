// Module corpus scorers for the answer-key slices that had a paired population but no consumable
// scorer (#1167). Each function runs the REAL producer over the inputs the module's own suite
// already uses and scores with the shared `buildCoverageMatrix`, returning the rows together with a
// digest of exactly what it read, so src/effectiveness-result.ts can report the module's numbers
// with their provenance instead of a fixture count.
//
// What is deliberately NOT here, and why, is as important as what is:
//   • M4's jscpd rows need a live `jscpd` child process. They stay scored by src/quality-scan.test.ts
//     (light suite) and are reported as scored-by-venue, not re-run here.
//   • M8's deletion-survival pair is scored by executing the covering suite against a stubbed
//     source (src/stub-check.test.ts) — an executed verdict this module must not imitate with a
//     recorded one.
//   • M5's knip rows have NO venue today (dry-run.ts runs no knip; no suite reads them). They are
//     disclosed by the result as not-assessed rather than scored against an artifact that does not
//     contain them.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { SourceInput } from "../detectors/common.js";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import { divergedCloneFindings, wholeRepoDivergedCloneFindings, type SecurityPathFile } from "../diverged-clones.js";
import type { Finding } from "../findings.js";
import { readEntriesSafe } from "../fs-walk.js";
import { toFactFindings, type VitalsReport } from "../hotspot-scan.js";
import { summarizeMutationReport, survivingMutantFindings, vacuousTestFindings, type StrykerReport } from "../mutation-scan.js";
import { touchesSecurityPath, touchesTenantSupabasePath } from "../quality-scan.js";
import { classifyColumn, classifyMigrationSql, dataMapToFindings } from "../../tools/pii-classify.mjs";
import { buildCoverageMatrix, CORPUS, type CorpusEntry, type CoverageMatrix } from "./calibration.js";
import { M3_TREND_RECORDINGS, m3TrendEntries } from "./calibration/m3-trend.entries.js";

const REPO_ROOT = fileURLToPath(new URL("../../", import.meta.url));
const CALIBRATION_ROOT = join(REPO_ROOT, "targets", "calibration");

export interface InputDigest {
  /** Repo-relative path of the input (a file, or a directory whose tree was hashed). */
  readonly path: string;
  readonly sha256: string;
}

export interface ModuleCorpusScore {
  readonly id: string;
  readonly matrix: CoverageMatrix;
  readonly entries: CorpusEntry[];
  /** The findings the entries were scored against — kept so a consumer can re-derive which finding satisfied which row. */
  readonly findings: Finding[];
  /** The registered detector's own findings behind the passing positives, when the entries were scored against an adapter's. */
  readonly caughtBy?: readonly { readonly rowId: string; readonly finding: Finding }[];
  readonly inputs: InputDigest[];
  /** Set when the rows are scored in separate runs; each pairs one run's findings with the rows scored against it. */
  readonly pairs?: readonly { readonly findings: Finding[]; readonly entries: CorpusEntry[] }[];
  /** Repo-relative `file#symbol` of the function that produced the findings. */
  readonly producer: string;
  /** What produced the findings: Harvey's own detector at this revision, or a recorded tool capture. */
  readonly tool: string;
}

export function digestFile(relPath: string): InputDigest {
  return { path: relPath, sha256: createHash("sha256").update(readFileSync(join(REPO_ROOT, relPath))).digest("hex") };
}

/** sha256 over every (path, text) pair, in path order, so a reordered or edited fixture changes it. */
function digestSources(relPath: string, files: readonly { path: string; text?: string; source?: string }[]): InputDigest {
  const hash = createHash("sha256");
  for (const f of [...files].sort((a, b) => a.path.localeCompare(b.path))) hash.update(f.path).update("\0").update(f.text ?? f.source ?? "").update("\0");
  return { path: relPath, sha256: hash.digest("hex") };
}

/** sha256 over every file under a directory (relative path + bytes, path order). */
export function digestTree(relDir: string): InputDigest {
  const root = join(REPO_ROOT, relDir);
  const files: string[] = [];
  const walk = (d: string) => {
    for (const { path: full, isDirectory } of readEntriesSafe(d).entries) {
      if (isDirectory) walk(full);
      else files.push(full);
    }
  };
  walk(root);
  const hash = createHash("sha256");
  for (const full of files.sort()) hash.update(relative(root, full).split(sep).join("/")).update("\0").update(readFileSync(full)).update("\0");
  return { path: relDir, sha256: hash.digest("hex") };
}

export function moduleRows(corpus: readonly CorpusEntry[], module: string): CorpusEntry[] {
  return corpus.filter((e) => e.module === module);
}

// ---------------------------------------------------------------------------------------------
// M3 — the three deterministic boolean sub-signals, scored over the committed REAL vitals capture
// (src/__fixtures__/vitals-report.json, produced by vitals 0.2.0 from a seeded repo — see the
// fixture's PROVENANCE.md). A hotspot RANK is an ordering over a continuous score, not a true/false
// finding; m3.entries.ts models only the boolean facts, and this scorer establishes nothing about
// rank precision.
// ---------------------------------------------------------------------------------------------
const VITALS_CAPTURE = "src/__fixtures__/vitals-report.json";

const trendRecordingOf = new Map(m3TrendEntries.map((e) => [e.id, e.recording]));
// Harvey's own recordings, loaded as modules from literal paths: no scanned project's text enters here.
const load = createRequire(import.meta.url);
const TREND_REPORTS: Record<keyof typeof M3_TREND_RECORDINGS, VitalsReport> = {
  degrading: load("../__fixtures__/vitals-report-trend-degrading.json") as VitalsReport,
  steady: load("../__fixtures__/vitals-report-trend-steady.json") as VitalsReport,
};

export function scoreM3FactCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const report = JSON.parse(readFileSync(join(REPO_ROOT, VITALS_CAPTURE), "utf8")) as VitalsReport;
  const entries = moduleRows(corpus, "M3").filter((e) => !trendRecordingOf.has(e.id));
  const findings = toFactFindings(report);
  return {
    id: "m3-boolean-facts",
    matrix: buildCoverageMatrix(findings, entries),
    entries,
    findings,
    inputs: [digestFile(VITALS_CAPTURE)],
    producer: "src/hotspot-scan.ts#toFactFindings",
    tool: "vitals 0.2.0 report --json (recorded capture) read by Harvey's M3 fact extractor at this revision",
  };
}

// GitLab #3447: each trend row is scored against the findings of its own second analysis, so a trend
// in one recording stays out of the other recording's row.
export function scoreM3TrendCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const entries = moduleRows(corpus, "M3").filter((e) => trendRecordingOf.has(e.id));
  const pairs = Object.entries(TREND_REPORTS).map(([recording, report]) => ({
    findings: toFactFindings(report),
    entries: entries.filter((e) => trendRecordingOf.get(e.id) === recording),
  }));
  const matrices = pairs.map((pair) => buildCoverageMatrix(pair.findings, pair.entries));
  const rows = matrices.flatMap((matrix) => matrix.rows);
  return {
    id: "m3-health-trend",
    matrix: { ...matrices[0]!, rows },
    entries,
    findings: pairs.flatMap((pair) => pair.findings),
    pairs,
    inputs: Object.values(M3_TREND_RECORDINGS).map((file) => digestFile(file)),
    producer: "src/hotspot-scan.ts#toFactFindings",
    tool: "vitals 0.2.0 report --json (two recorded second analyses) read by Harvey's M3 fact extractor at this revision",
  };
}

// ---------------------------------------------------------------------------------------------
// M4 — the diverged-clone passes (#360 security-path, #809 whole-repo) over targets/calibration/dup,
// admitted exactly as src/cli/quality-scan.ts admits files. The jscpd rows are partitioned out by
// their class key and left to the live venue.
// ---------------------------------------------------------------------------------------------
const DUP_ROOT = "targets/calibration/dup";

// The two M4 passes have their own answer keys: a positive carries the `diverged` class key, or
// `differing only in data` for the copies the passes report as duplicates (GitLab #3447), and a
// negative is an `M4-N-DIV…` row. Everything else in M4 is jscpd's exact-match population (clones,
// the small-clone aggregate, the generated/boilerplate/floor negatives), which only a live jscpd
// child can score. A row belongs to exactly one pass, so each is scored exactly once.
function isDivergedRow(e: CorpusEntry): boolean {
  return e.kind === "positive" ? (e.match ?? []).some((k) => ["diverged", "differing only in data"].includes(k.toLowerCase())) : /^M4-N-DIV/.test(e.id);
}

/** The M4 rows jscpd's exact-match pass owns, scored only by the live jscpd venue. */
export function m4JscpdRows(corpus: readonly CorpusEntry[] = CORPUS): CorpusEntry[] {
  return moduleRows(corpus, "M4").filter((e) => !isDivergedRow(e));
}

function readDupFiles(dir: string, admit: (relPath: string, source: string) => boolean, skipDir?: string): SecurityPathFile[] {
  const files: SecurityPathFile[] = [];
  const walk = (d: string) => {
    for (const { name, path: full, isDirectory } of readEntriesSafe(d).entries) {
      if (isDirectory) {
        if (name !== skipDir) walk(full);
      } else if (name.endsWith(".ts")) {
        const relPath = relative(dir, full).split(sep).join("/");
        const source = readFileSync(full, "utf8");
        if (admit(relPath, source)) files.push({ path: relPath, source });
      }
    }
  };
  walk(dir);
  return files;
}

export function scoreM4DivergedCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const dupDir = join(CALIBRATION_ROOT, "dup");
  // Mirrors src/cli/quality-scan.ts's securityPathFiles: admit on EITHER the path vocabulary (#360)
  // OR the tenant-Supabase content vocabulary (#399); `generated/` is jscpd-ignored and never admitted.
  const securityFiles = readDupFiles(dupDir, (relPath, source) => touchesSecurityPath(relPath) || touchesTenantSupabasePath(source), "generated");
  const wideFiles = readDupFiles(join(dupDir, "wide"), () => true);
  const entries = moduleRows(corpus, "M4").filter(isDivergedRow);
  const findings = [...divergedCloneFindings(securityFiles), ...wholeRepoDivergedCloneFindings(wideFiles)];
  return {
    id: "m4-diverged-clones",
    matrix: buildCoverageMatrix(findings, entries),
    entries,
    findings,
    inputs: [digestSources(DUP_ROOT, securityFiles), digestSources(`${DUP_ROOT}/wide`, wideFiles)],
    producer: "src/diverged-clones.ts#divergedCloneFindings + wholeRepoDivergedCloneFindings",
    tool: "Harvey diverged-clone passes at this revision (pure TypeScript)",
  };
}

// ---------------------------------------------------------------------------------------------
// M7 — the one module-tagged OWASP row (P-OWASP-NODE-BLOCKING-LOOP, #1203): the real perf-code
// detector over its committed calibration fixture. The M7 heuristic corpus proper is scored by
// src/scan/heuristic-precision.ts; this row lives in the OWASP batch and would otherwise be read by
// nothing but a test.
// ---------------------------------------------------------------------------------------------
export function scoreM7OwaspCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const entries = moduleRows(corpus, "M7").filter((e) => e.location.startsWith("src/owasp-node/"));
  const files: SourceInput[] = entries.map((e) => ({ path: e.location, text: readFileSync(join(CALIBRATION_ROOT, e.location), "utf8") }));
  const findings = detectPerfCodeFindings(files);
  return {
    id: "m7-owasp-blocking-loop",
    matrix: buildCoverageMatrix(findings, entries),
    entries,
    findings,
    inputs: [digestSources("targets/calibration/src/owasp-node", files)],
    producer: "src/detectors/perf-code.ts#detectPerfCodeFindings",
    tool: "Harvey M7 perf-code detector at this revision (pure TypeScript)",
  };
}

/** M7 rows that need a live Postgres (Splinter advisor lints) — scored only by validate-connected. */
export function m7LiveAdvisorRows(corpus: readonly CorpusEntry[] = CORPUS): CorpusEntry[] {
  return moduleRows(corpus, "M7").filter((e) => !e.location.startsWith("src/owasp-node/"));
}

// ---------------------------------------------------------------------------------------------
// M8 — the recorded Stryker 9.6.1 captures (src/scan/__fixtures__/stryker/PROVENANCE.md) through the
// SAME functions the product uses to turn a mutation report into findings. Those findings carry no
// precisionTier (M8 report rows are not free-count candidates), so the scorer stamps one from the
// finding's own confidence — Confirmed → high, anything weaker → review — the same mapping the
// mechanical detectors apply, never the tier the answer key expects.
// ---------------------------------------------------------------------------------------------
const STRYKER_CAPTURES = {
  calibration: "src/scan/__fixtures__/stryker/stryker-9.6.1-m8-calibration.json",
  vacuous: "src/scan/__fixtures__/stryker/stryker-9.6.1-m8-vacuous.json",
} as const;
const STRYKER_CAPTURE_ROWS: readonly string[] = ["M8-P-TAUTOLOGICAL", "M8-N-STRONG", "M8-P-VACUOUS-STRYKER"];
const STUB_CHECK_ROWS: readonly string[] = ["M8-P-DELETION-SURVIVING", "M8-N-DELETION-KILLED"];

export function tierFromConfidence(findings: readonly Finding[]): Finding[] {
  return findings.map((f) => ({ ...f, precisionTier: f.confidence === "Confirmed" ? "high" : "review" }));
}

/** The M8 Stryker-corpus rows (m8.entries.ts), split by the venue that can score them. */
function strykerCorpusRows(corpus: readonly CorpusEntry[]): { capture: CorpusEntry[]; stub: CorpusEntry[] } {
  const rows = moduleRows(corpus, "M8").filter((e) => e.location.endsWith(".ts") && !e.location.includes("/"));
  const unknown = rows.filter((e) => !STRYKER_CAPTURE_ROWS.includes(e.id) && !STUB_CHECK_ROWS.includes(e.id));
  if (unknown.length > 0) throw new Error(`M8 corpus: ${unknown.map((e) => e.id).join(", ")} belong(s) to no scorer — assign the row to the recorded-capture or the stub-check venue`);
  return { capture: rows.filter((e) => STRYKER_CAPTURE_ROWS.includes(e.id)), stub: rows.filter((e) => STUB_CHECK_ROWS.includes(e.id)) };
}

export function m8StubCheckRows(corpus: readonly CorpusEntry[] = CORPUS): CorpusEntry[] {
  return strykerCorpusRows(corpus).stub;
}

export function scoreM8CaptureCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const read = (rel: string) => JSON.parse(readFileSync(join(REPO_ROOT, rel), "utf8")) as StrykerReport;
  const findings = tierFromConfidence([
    ...survivingMutantFindings(summarizeMutationReport(read(STRYKER_CAPTURES.calibration))),
    ...vacuousTestFindings(read(STRYKER_CAPTURES.vacuous)),
  ]);
  const entries = strykerCorpusRows(corpus).capture;
  return {
    id: "m8-stryker-captures",
    matrix: buildCoverageMatrix(findings, entries),
    entries,
    findings,
    inputs: [digestFile(STRYKER_CAPTURES.calibration), digestFile(STRYKER_CAPTURES.vacuous)],
    producer: "src/mutation-scan.ts#survivingMutantFindings + vacuousTestFindings",
    tool: "StrykerJS 9.6.1 (recorded captures) read by Harvey's mutation-report summarizer at this revision",
  };
}

// ---------------------------------------------------------------------------------------------
// M10 — the name/type classifier over the committed PII calibration migration, one Finding per
// CLASSIFIED COLUMN. The product's table-level adapter (corpus-module-classification.ts#m10FindingsFromSchema)
// locates findings by table, so it does not score an answer key whose locations are column names;
// m10.entries.ts called this column adapter "a documented, unimplemented follow-up" since #72.
// ---------------------------------------------------------------------------------------------
const PII_MIGRATION = "targets/calibration/supabase/migrations/20260708000003_pii_calibration.sql";
const M10_COLUMN_TAXONOMY = "M10 — Data classification";

function m10ColumnFindings(sql: string): Finding[] {
  const { columns } = classifyMigrationSql(sql);
  const findings: Finding[] = [];
  for (const col of columns) {
    const c = classifyColumn(col.column_name, col.data_type, col.table_name);
    if (!c) continue;
    const high = c.confidence === "high";
    findings.push({
      id: `M10-COL-${col.table_name}-${col.column_name}`,
      title: `${col.table_name}.${col.column_name}: ${c.infotype}/${c.category} (${c.confidence} confidence)`,
      severity: high ? "High" : c.confidence === "medium" ? "Medium" : "Low",
      confidence: high ? "Confirmed" : c.confidence === "medium" ? "Likely" : "Review",
      category: "Data classification",
      taxonomy: M10_COLUMN_TAXONOMY,
      location: col.column_name,
      status: "Open",
      evidence: `classifyColumn(${col.column_name}, ${col.data_type ?? "?"}, ${col.table_name}) → ${c.infotype}/${c.category} at ${c.confidence} confidence`,
      impact: `${c.category} data in this column — needs the M10 protection review.`,
      fix: "Confirm this data is encrypted at rest or scoped behind RLS before it reaches an exposed schema/view.",
      value: 3,
      ease: 2,
      safety: 4,
      mechanical: true,
      // A high-confidence classification is asserted in the free count; medium/low are review flags
      // (the tiering the answer key's header locks).
      precisionTier: high ? "high" : "review",
    });
  }
  return findings;
}

export function scoreM10ColumnCorpus(corpus: readonly CorpusEntry[] = CORPUS): ModuleCorpusScore {
  const entries = moduleRows(corpus, "M10");
  const sql = readFileSync(join(REPO_ROOT, PII_MIGRATION), "utf8");
  const findings = m10ColumnFindings(sql);
  const matrix = buildCoverageMatrix(findings, entries);
  // The column findings above are this scorer's own. The data map a client receives comes from
  // dataMapToFindings, so a caught column scores that detector only when its finding names the column.
  const delivered = dataMapToFindings(classifyMigrationSql(sql).dataMap, { tier: "schema" });
  const caught = new Set(matrix.rows.filter((row) => row.kind === "positive" && row.pass && row.expectedTier !== "none").map((row) => row.id));
  const names = (finding: Finding, column: string): boolean => new RegExp(`[\\s,:]${column}(?: →|,| —)`).test(finding.evidence);
  return {
    id: "m10-column-classifier",
    matrix,
    entries,
    findings,
    caughtBy: entries.filter((entry) => caught.has(entry.id)).flatMap((entry) => delivered.filter((finding) => names(finding, entry.location)).map((finding) => ({ rowId: entry.id, finding }))),
    inputs: [digestFile(PII_MIGRATION), digestFile("tools/pii-classify.mjs")],
    producer: "src/scan/module-corpora.ts#m10ColumnFindings over tools/pii-classify.mjs#classifyColumn",
    tool: "Harvey M10 name/type classifier at this revision (pure JavaScript)",
  };
}
