// App-layer SOURCE-DETECTOR recall gate (#945). Runs the REAL mechanical scan (semgrep + the AST
// detectors — the same runMechanicalScan validate-calibration uses) against targets/calibration and
// scores it against the REQUEST→SINK source-detector answer key (src/scan/source-recall.ts), producing
// the free-tier source-detection recall number #868 needs.
//
//   tools/harvey-tsx src/cli/validate-source-recall.ts            # scan targets/calibration, score source tier
//   tools/harvey-tsx src/cli/validate-source-recall.ts --dir <p>  # score another labeled corpus
//   tools/harvey-tsx src/cli/validate-source-recall.ts --json     # emit the JSON matrix and the same gate verdict
//   tools/harvey-tsx src/cli/validate-source-recall.ts --real     # #960: real-code tier (below)
//
// This number is REPORTED DISTINCTLY (never blended) from the SecBench/SCA number (0 there by
// construction) and the M1 MIXED-corpus number (validate-calibration, ~198/201). Exit 1 (gate FAIL)
// on: the answer key not resolving, any FREE-COUNT false positive on a source-tier negative, or any
// high-expected source positive no longer caught at high. Review-tier recall gaps are the MEASUREMENT
// (reported, non-fatal) — a low recall is a real number to publish, not a gate failure.
//
// --real (#960, the remainder of #945): the planted-fixture number above is honest about its own
// "Honest scope" limit — targets/calibration is code WE wrote to teach the detectors, not real code.
// --real clones each pin in src/scan/real-source-recall.ts (already-disclosed vulnerabilities in the
// six repos external-corpus.ts pins for the quality-drift baselines, cloned ON DEMAND — several ship
// no LICENSE, the same reason external-corpus.ts never vendors their source), scans each with the
// SAME runMechanicalScan, and scores it against that repo's own entries. Like the planted gate, a
// recall gap here is the measurement, never a failure — --real always exits 0; it reports, it does
// not gate. Needs network (git clone) in addition to the mechanical binaries. The exception is a
// scan that did not run (SEM-00): that exits 2, because a gap there would not be a measurement.
//
// #1011: also runs a SEPARATE "M9 source-code (non-taint) tier" — server-client-leak (the M9 AST
// pass over its own committed __fixtures__) + client-side-authz (a leftover-auth mechanical grep,
// already inside the same runMechanicalScan output) — printed and gated as its own section, never
// blended into the request→sink SOURCE-DETECTOR RECALL number above.

import "./sync-stdio.js";
import { execFileSync } from "node:child_process";
import { arg, assertKnownFlags } from "./args.js";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join, relative, sep } from "node:path";
import { recordMeasured } from "../ci-liveness.js";
import { readEntriesSafe } from "../fs-walk.js";
import { formatMetrics } from "../scan/detection-metrics.js";
import { runMechanicalScan } from "../scan/mechanical.js";
import { scanDidNotRun } from "../scan/semgrep.js";
import { requirePinnedSemgrep } from "../scan/semgrep-pin.js";
import type { Finding } from "../findings.js";
import { M9_SOURCE_TIER_IDS, scoreM9SourceRecall, scoreSourceRecall, sourceTierCorpus } from "../scan/source-recall.js";
import { REAL_SOURCE_RECALL_TARGETS, mergeRealSourceRecall, scoreRealSourceRecallTarget } from "../scan/real-source-recall.js";
import { recallPct } from "../scan/secbench.js";
import { detectAppRouterFindings, type SourceInput } from "../detectors/app-router.js";
import type { CoverageMatrix, MatrixRow } from "../scan/calibration.js";

// GitLab #1475: a semgrep pass that did not complete (SEM-00) is a scan that did not run, not one
// that found nothing. Without this halt the gate scores every semgrep-sourced fixture as a miss: the
// first GitLab run (job 17350632422) printed "0/39 at HIGH" with no Semgrep output in its log, and it
// read as a detector regression on the pinned toolchain. Same contract as validate-calibration's
// #1664 halt: exit 2 (could not measure), before the liveness receipt, with no recall table.
function haltIfScanDidNotRun(findings: Finding[], scope: string): void {
  const notRun = scanDidNotRun(findings);
  if (!notRun.length) return;
  console.error(`\n✗ THE SCAN DID NOT RUN (${scope}) — nothing was measured, so no recall table follows (GitLab #1475).`);
  for (const f of notRun) console.error(`  ${f.id}: ${f.evidence}`);
  console.error("  Fix the named failure (exit code / signal / missing binary / registry fetch) and re-run this gate.");
  process.exit(2);
}

const FLAGS = [
  "--dir",
  "--target",
  "--json",
  "--real",
] as const;

assertKnownFlags(FLAGS); // before the --real branch: a stray positional must not start a clone run
requirePinnedSemgrep("validate:source-recall");

if (process.argv.includes("--real")) {
  const git = (cloneDir: string, ...a: string[]): void => void execFileSync("git", ["-C", cloneDir, ...a], { stdio: ["ignore", "ignore", "pipe"] });
  const matrices: CoverageMatrix[] = [];
  console.log(`\nREAL-CODE source-detector recall (#960) — ${REAL_SOURCE_RECALL_TARGETS.length} pinned target(s), cloned on demand\n`);
  for (const target of REAL_SOURCE_RECALL_TARGETS) {
    const cloneDir = mkdtempSync(join(tmpdir(), `harvey-real-source-recall-${target.slug}-`));
    let findings: Finding[];
    try {
      execFileSync("git", ["init", "-q", cloneDir], { stdio: "inherit" });
      git(cloneDir, "remote", "add", "origin", `https://github.com/${target.repo}`);
      git(cloneDir, "fetch", "-q", "--depth", "1", "origin", target.commit);
      git(cloneDir, "checkout", "-q", "FETCH_HEAD");
      findings = await runMechanicalScan({ dir: cloneDir });
    } finally {
      if (existsSync(cloneDir)) rmSync(cloneDir, { recursive: true, force: true });
    }
    // Report-only mode still may not report a number it never measured.
    haltIfScanDidNotRun(findings, target.slug);
    const matrix = scoreRealSourceRecallTarget(findings, target);
    matrices.push(matrix);
    console.log(`${target.slug} (${target.repo} @ ${target.commit.slice(0, 12)}, disclosure #${target.disclosureIssue}):`);
    for (const r of matrix.rows) console.log(`  ${r.pass ? "CAUGHT" : "GAP   "}  ${r.id.padEnd(32)} ${r.detail}`);
  }
  const summary = mergeRealSourceRecall(matrices);
  console.log(
    `\nREAL-CODE RECALL — ${summary.positivesCaught}/${summary.positivesTotal} disclosed request→sink vulnerabilities caught at any tier ` +
      `(${recallPct(summary.positivesCaught, summary.positivesTotal)}).` +
      `\n  Detection metrics: ${formatMetrics(summary.metrics)}` +
      `\n  DISTINCT, NOT BLENDED: this is the REAL-CODE tier only — never combine with the planted-fixture` +
      `\n  38/39 above, or any other corpus number. A gap here is a real detector limitation, named per entry` +
      `\n  above, not a gate failure — this mode always reports (exit 0), it does not fail the build.`,
  );
  process.exit(0);
}

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

const dir = arg("--dir") ?? arg("--target") ?? join(repoRoot, "targets", "calibration");

const corpus = sourceTierCorpus(); // throws loud if the answer key drifted
const findings = await runMechanicalScan({ dir });
haltIfScanDidNotRun(findings, dir);
const matrix = scoreSourceRecall(findings);

// #1011 — M9 SOURCE-CODE (non-taint) tier: server-client-leak (M9 AST pass, scored against its own
// committed __fixtures__, never targets/calibration) + client-side-authz (leftover-auth mechanical
// grep, already inside `findings` above). Reported as its OWN section, never blended into `matrix` —
// see M9_SOURCE_TIER_IDS's header in src/scan/source-recall.ts.
const leakFixturesRoot = join(repoRoot, "src", "detectors", "__fixtures__", "server-client-leak");
function loadLeakFixtures(kind: "positive" | "negative"): SourceInput[] {
  const root = join(leakFixturesRoot, kind);
  const files: SourceInput[] = [];
  const walk = (d: string) => {
    for (const { name: e, path: full, isDirectory } of readEntriesSafe(d).entries) {
      if (isDirectory) walk(full);
      else if (e.endsWith(".txt")) {
        const suffix = relative(root, full).replace(/\.txt$/, "").split(sep).join("/");
        files.push({ path: `m9-corpus/leak/${kind}/${suffix}`, text: readFileSync(full, "utf8") });
      }
    }
  };
  walk(root);
  return files;
}
const leakFindings = [...detectAppRouterFindings(loadLeakFixtures("positive")), ...detectAppRouterFindings(loadLeakFixtures("negative"))];
const m9Matrix = scoreM9SourceRecall([...findings, ...leakFindings]);

const negFps = matrix.rows.filter((r) => r.kind === "negative" && r.highFlagged);
const highMisses = matrix.rows.filter((r) => r.kind === "positive" && r.expectedTier === "high" && !r.highFlagged);
const reviewMisses = matrix.rows.filter((r) => r.kind === "positive" && r.expectedTier !== "high" && !r.pass);
const m9NegFps = m9Matrix.rows.filter((r) => r.kind === "negative" && r.highFlagged);
const m9HighMisses = m9Matrix.rows.filter((r) => r.kind === "positive" && r.expectedTier === "high" && !r.highFlagged);
const gatePass = negFps.length === 0 && highMisses.length === 0 && m9NegFps.length === 0 && m9HighMisses.length === 0;

// #1509's second-order defect: like the calibration gate, this one rides inside a shard behind an
// `if: matrix.shard == 2`. Emitted before the verdict — a failing gate still reached its measuring
// phase, and that is the thing the workflow asserts.
recordMeasured("source-recall-gate", matrix.rows.length + m9Matrix.rows.length, "request→sink and M9 source answer-key fixtures scored");

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ ok: gatePass, sourceTier: matrix, m9SourceTier: m9Matrix }, null, 2));
  process.exit(gatePass ? 0 : 1);
}

const mark = (r: MatrixRow): string => (r.pass ? "PASS" : "FAIL");
const line = (r: MatrixRow): string =>
  `  ${mark(r)}  ${r.id.padEnd(26)} ${(r.caughtTier ?? "-").padEnd(7)} ${r.cls}`;

console.log(`\nApp-layer source-detector recall — ${dir}`);
console.log(`Answer key: ${corpus.length} request→sink fixtures (src/scan/source-recall.ts, #945)\n`);

console.log("POSITIVES (planted request→sink vulns — recall is how many are caught at any tier):");
for (const r of matrix.rows.filter((r) => r.kind === "positive")) console.log(line(r));
console.log("\nNEGATIVES (benign request→sink lookalikes — must NOT be flagged in the free count):");
for (const r of matrix.rows.filter((r) => r.kind === "negative")) console.log(line(r));

console.log(
  `\nSOURCE-DETECTOR RECALL (app-layer, request→sink) — the free-tier source number for #868:` +
    `\n  ${matrix.positivesCaught}/${matrix.positivesTotal} positives caught at any tier (${recallPct(matrix.positivesCaught, matrix.positivesTotal)}); ` +
    `${matrix.positivesCaughtHigh}/${matrix.positivesTotal} at HIGH (free-count) tier.` +
    `\n  Negatives cleared: ${matrix.negativesCleared}/${matrix.negativesTotal}.`,
);
console.log(`  Detection metrics (OWASP Benchmark model): ${formatMetrics(matrix.metrics)}`);
console.log(
  "  DISTINCT, NOT BLENDED: this is the request→sink SOURCE-detector recall only. It is NOT the\n" +
    "  SecBench/SCA number (0/600 there — a library-CVE corpus with no request source, #879) and NOT\n" +
    "  the M1 MIXED-corpus number (validate-calibration, whose answer key adds the SCA/secret/header/\n" +
    "  crypto/config/RLS-schema tiers). Corpus + in/out rationale: docs/design/source-detector-recall.md.",
);

if (reviewMisses.length) {
  console.log(`\nRecall gaps (the measurement — reported, non-fatal): ${reviewMisses.map((r) => r.id).join(", ")}`);
}

console.log(`\nM9 SOURCE-CODE (non-taint) recall — server-client-leak + client-side-authz, #1011:`);
for (const r of m9Matrix.rows) console.log(line(r));
console.log(
  `  ${m9Matrix.positivesCaught}/${m9Matrix.positivesTotal} positives caught at any tier ` +
    `(${recallPct(m9Matrix.positivesCaught, m9Matrix.positivesTotal)}); negatives cleared: ${m9Matrix.negativesCleared}/${m9Matrix.negativesTotal}.` +
    `\n  DISTINCT, NOT BLENDED into the ${matrix.positivesTotal}-fixture SOURCE-DETECTOR RECALL number above — ` +
    `neither detector is a request→sink taint flow (${M9_SOURCE_TIER_IDS.length} answer-key entries).`,
);

if (!gatePass) {
  if (negFps.length) console.log(`\nGATE FAIL — free-count false positives on source-tier negatives: ${negFps.map((r) => r.id).join(", ")}`);
  if (highMisses.length) console.log(`GATE FAIL — high-tier source positives no longer caught at high: ${highMisses.map((r) => r.id).join(", ")}`);
  if (m9NegFps.length) console.log(`GATE FAIL — free-count false positives on M9 source-tier negatives: ${m9NegFps.map((r) => r.id).join(", ")}`);
  if (m9HighMisses.length) console.log(`GATE FAIL — high-tier M9 source positives no longer caught at high: ${m9HighMisses.map((r) => r.id).join(", ")}`);
  process.exit(1);
}
console.log("\nGATE PASS — no free-count false positives; every high-tier source rule fired on its positive.");
