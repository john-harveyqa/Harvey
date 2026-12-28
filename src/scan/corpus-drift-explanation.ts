// Drift explanation for the external-repo corpus: which rows moved behind a count that moved, and
// what a failed counted baseline does and does not establish. Policy only: findings and slugs
// arrive as arguments, and corpus-policy-ownership.test.ts fails on a target slug, repo or pin
// written into this file.

import type { Finding, Severity } from "../findings.js";
import { countedFindingsFor, moduleMatches } from "./corpus-module-classification.js";

// Issue #1564: `scoreExternalBaseline` says a count moved; it does not say WHICH findings
// moved. Both 2026-07-30 drifts (carbon M7 -1, M5-slop -653 across ten targets) were resolved only
// by a human cloning the target and diffing the finding sets by hand — the run already computes the
// CURRENT finding set (`current`, the same list `countedFor` filters to reach `actual` in corpus-scoring.ts); what
// it does NOT hold is the finding set the PRIOR baseline run counted — only that run's bare integer
// was ever kept (`ModuleBaseline.counted`/`.total`), never its rows. So a true added/removed split
// needs a prior run's row-level output, which corpus-drift.ts's `--baseline-findings` flag supplies
// from a PREVIOUS run's own `--json` output (a file already produced for other reasons — the CI
// scorecard artifact) — never a second scan of this run. When no prior snapshot is available
// (`baseline` undefined: the first run ever, or a local ad-hoc run with no flag passed), the honest
// fallback is `current` itself — the module's present-day findings — disclosed as exactly that
// rather than silently printing an empty added/removed pair that would read as "nothing to explain".
interface DriftFindingRow {
  location: string;
  taxonomy: string;
  severity: Severity;
}

interface DriftExplanation {
  hasBaseline: boolean;
  added: DriftFindingRow[];
  removed: DriftFindingRow[];
  // #1580: how many rows the snapshot actually held for this module. An empty added/removed pair is
  // ambiguous without it — "the run reproduced the snapshot" and "the snapshot held nothing for this
  // module" produce the identical empty diff.
  baselineRows: number;
  // Always populated with the module's current counted findings — the fallback rendering when
  // hasBaseline is false, and available either way so a caller never has to re-derive it.
  current: DriftFindingRow[];
}

function toDriftRow(f: Finding): DriftFindingRow {
  return { location: f.location, taxonomy: f.taxonomy, severity: f.severity };
}

// Findings carry no stable cross-run id (proposit's M9 note for #1461 shows two "identical-looking" rows
// can be genuinely different findings) — location + taxonomy is the same identity a human diffing
// two finding lists by hand would use, and is exactly what #1509's carbon incident named
// ("packages/react/src/MultiSelect.tsx:153").
function driftRowKey(f: Finding): string {
  return `${f.location} ${f.taxonomy}`;
}

export function explainDrift(module: string, current: Finding[], baseline: Finding[] | undefined): DriftExplanation {
  const currentSet = countedFindingsFor(current, module);
  if (!baseline) {
    return { hasBaseline: false, added: [], removed: [], baselineRows: 0, current: currentSet.map(toDriftRow) };
  }
  const baselineSet = countedFindingsFor(baseline, module);
  const currentKeys = new Set(currentSet.map(driftRowKey));
  const baselineKeys = new Set(baselineSet.map(driftRowKey));
  return {
    hasBaseline: true,
    added: currentSet.filter((f) => !baselineKeys.has(driftRowKey(f))).map(toDriftRow),
    removed: baselineSet.filter((f) => !currentKeys.has(driftRowKey(f))).map(toDriftRow),
    baselineRows: baselineSet.length,
    current: currentSet.map(toDriftRow),
  };
}

// #1580 — THE EXPLANATION MUST NEVER BE SILENT, AND IT MUST NAME ITS TWO SOURCES.
//
// The count delta is measured against the COMMITTED baseline (the target's file under corpus-baselines/); the
// row diff is measured against the PREVIOUS RUN's snapshot (`--baseline-findings`). Those are
// different sources with different ages, so a standing, un-rebaselined drift diffs to nothing while
// the count keeps failing. Before this, `printExplainRows` returned early on an empty list, so that
// case printed a DRIFT line and then NOTHING — output indistinguishable from the pre-#1564
// behaviour, on exactly the scheduled runs most likely to be read by someone who wasn't there for
// the first one. An absent explanation never appears in a tally, so it reads as "nothing moved";
// what it actually means is "nothing moved SINCE THE LAST RUN, and the baseline is still wrong".
//
// So the caller gets LINES, not a void print: every branch says whether a prior snapshot was
// consulted and, when it was, which one and how many rows it held.
const EXPLAIN_CAP = 20;

function explainRowLines(label: string, rows: DriftFindingRow[]): string[] {
  if (rows.length === 0) return [];
  const suffix = rows.length > EXPLAIN_CAP ? ` (showing ${EXPLAIN_CAP} of ${rows.length})` : ` (${rows.length})`;
  return [`    ${label}${suffix}:`, ...rows.slice(0, EXPLAIN_CAP).map((r) => `      ${r.location}  ${r.taxonomy} [${r.severity}]`)];
}

export function driftExplanationLines(module: string, slug: string, current: Finding[], baseline: Finding[] | undefined, snapshotSource: string | undefined): string[] {
  const e = explainDrift(module, current, baseline);
  if (!e.hasBaseline) {
    return [
      `    NO PRIOR SNAPSHOT CONSULTED for ${slug} — pass --baseline-findings <path> (a previous run's --json output) for a true added/removed diff; showing the current ${module} finding(s) instead:`,
      ...explainRowLines("CURRENT", e.current),
    ];
  }
  const header = `    prior snapshot CONSULTED for ${slug}: ${snapshotSource ?? "(supplied by the caller)"} — ${e.baselineRows} ${module} row(s) there vs ${e.current.length} in this run. The count delta above is measured against a DIFFERENT source, the committed manifest baseline in src/scan/external-corpus.ts.`;
  if (e.added.length === 0 && e.removed.length === 0) {
    return [
      header,
      `    NO ROW-LEVEL MOVEMENT: every ${module} row matches the snapshot on location+taxonomy, so this drift is STANDING, not new — it moved before the snapshot was taken and has not moved since. Re-baseline the manifest, or record why the committed count is still the right one.`,
    ];
  }
  return [header, ...explainRowLines("ADDED", e.added), ...explainRowLines("REMOVED", e.removed)];
}

// #1742: a failed count is evidence about more than the issue example that happened to expose it.
// Detector changes commonly move a shared population through matching, loading, resolution,
// reachability, or invocation. The repair boundary is therefore every pinned target/module that
// the changed mechanism can affect, not the examples named in the issue or the first red row.
//
// Keep this classification separate from scoreExternalBaseline: it changes only the failure
// guidance, never a baseline, score, row, output artifact, or exit decision. In particular, an
// incomplete scanner run is not evidence that the detector population moved. The disclosure rows
// below are the production signals that M4/M5 did not produce a comparable complete measurement;
// M8-00 is deliberately absent because "no test suite" is a real counted M8 finding (#754), not a
// setup sentinel.
const COUNTED_BASELINE_SETUP_GAP_IDS = new Set(["M4-99", "M5-00", "M5-98", "M5-99"]);

interface CountedBaselineDiagnosticInput {
  slug: string;
  module?: string;
  pass: boolean;
  currentFindings: Finding[];
}

export interface CountedBaselineDiagnostic {
  slug: string;
  module: string;
  kind: "population-remeasurement" | "setup-failure";
  lines: string[];
}

export function countedBaselineDiagnostic(input: CountedBaselineDiagnosticInput): CountedBaselineDiagnostic | undefined {
  if (input.pass || !input.module) return undefined;
  const module = input.module;

  const setupGaps = input.currentFindings
    .filter((finding) => moduleMatches(finding.taxonomy, module) && COUNTED_BASELINE_SETUP_GAP_IDS.has(finding.id))
    .map((finding) => finding.id)
    .filter((id, index, ids) => ids.indexOf(id) === index)
    .sort();

  if (setupGaps.length > 0) {
    return {
      slug: input.slug,
      module,
      kind: "setup-failure",
      lines: [
        `    SETUP FAILURE: ${setupGaps.join(", ")} says ${input.slug}/${module} did not produce a comparable complete count. Repair setup/coverage and rerun; do not rebaseline this row or infer detector-population movement from it.`,
      ],
    };
  }

  return {
    slug: input.slug,
    module,
    kind: "population-remeasurement",
    lines: [
      `    INCOMPLETE POPULATION CHECK: this failed counted baseline makes ${input.slug}/${module} actionable, but this one row is not the affected population boundary.`,
      "    BLAST-RADIUS REMEASUREMENT: a matching, loading, resolution, reachability, or invocation change requires remeasurement over every pinned target/module the mechanism can affect (its proven blast radius), not only the issue examples.",
      "    CLASSIFY BEFORE EDITING BASELINES: INCOMPLETE POPULATION → finish that blast-radius measurement; PRECISION FIX → verify the moved rows are intentionally more accurate, then update every affected baseline with measured provenance; REAL REGRESSION → fix the scanner and keep the baseline; SETUP FAILURE → repair setup and rerun without rebaselining. Rule and examples: docs/design/corpus-drift.md.",
    ],
  };
}

export function countedBaselineAggregateLines(diagnostics: readonly CountedBaselineDiagnostic[]): string[] {
  if (diagnostics.length === 0) return [];

  const population = diagnostics.filter((diagnostic) => diagnostic.kind === "population-remeasurement");
  const setup = diagnostics.filter((diagnostic) => diagnostic.kind === "setup-failure");
  const identities = population.map((diagnostic) => `${diagnostic.slug}/${diagnostic.module}`).join(", ");
  const setupIdentities = setup.map((diagnostic) => `${diagnostic.slug}/${diagnostic.module}`).join(", ");

  if (population.length === 0) {
    return [
      "\n──── counted-baseline diagnostic (#1742) ────",
      `⚠ SETUP-ONLY COUNT FAILURE: ${setup.length} row(s) (${setupIdentities}) produced no trustworthy population conclusion. Repair setup/coverage and rerun; do not change baselines from this run.`,
    ];
  }

  return [
    "\n──── counted-baseline diagnostic (#1742) ────",
    `✗ COUNTED-BASELINE AGGREGATE FAILURE: ${population.length} failed population row(s) across ${new Set(population.map((diagnostic) => diagnostic.slug)).size} target(s): ${identities}.`,
    "  ACTION: remeasure the complete proven blast radius of any changed matching/loading/resolution/reachability/invocation mechanism, classify every movement as incomplete population, precision fix, real regression, or setup failure, and only then update affected baselines with measured provenance. See docs/design/corpus-drift.md.",
    ...(setup.length > 0
      ? [`  EXCLUDED SETUP FAILURE(S): ${setupIdentities} — repair and rerun; these rows do not support a population-defect claim.`]
      : []),
  ];
}
