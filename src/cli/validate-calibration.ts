// Live calibration validation gate (issue #61). Runs the REAL mechanical scan (semgrep,
// gitleaks, trufflehog, osv-scanner — all must be on PATH) against targets/calibration and
// scores it against the corpus answer key (src/scan/calibration.ts).
//
//   pnpm validate:calibration            # scan the default calibration target
//   pnpm validate:calibration --dir <p>  # scan another labeled corpus
//   pnpm validate:calibration --json     # emit the raw matrix as JSON
//   pnpm validate:calibration --seed-dark-review   # negative control: darken one caught review-tier
//                                                  # positive and require this gate to exit 1
//   pnpm validate:calibration --seed-dark-m1-tagged  # the same, on an explicitly M1-tagged row (#1447)
//   pnpm validate:calibration --seed-dark-knip       # delete dead/orphan.ts's planted dead export; the M5 knip block must fail (#1448)
//
// Exit code: 1 (gate FAIL) if any benign NEGATIVE is flagged in the free count, or any planted
// POSITIVE is not caught — at "high" for a high-expected row, at any tier for a review-expected one.
// The one exception is a negative's operator-accepted KNOWN FALSE ALARM (GitLab #2002,
// `knownFalseAlarm`): exactly one finding matching the record is excused from the gate but not from
// the count (the negatives-cleared figure drops by one). Any other free-count finding on the same
// entry still fails, a second finding matching the record fails as one, and the record going stale
// (no finding matches it any more) fails too.
// #1628 (2026-07-31) made the review half fatal: it used to print as a tracked non-fatal gap and
// exit 0, so 223 of the 384 positives this gate scores could go dark without failing anything.
// The tier for a gap we accept is `expectedTier: "none"`, which fails in the other direction when a
// rule graduates onto it. See fatalRecallMisses() in src/scan/calibration.ts for the decision and
// the two measurements behind it.

import "./sync-stdio.js";
import { existsSync } from "node:fs";
import { arg, assertKnownFlags } from "./args.js";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { unnamedRecallMisses } from "../calibration-verdict.js";
import { recordMeasured } from "../ci-liveness.js";
import { readEntriesSafe } from "../fs-walk.js";
import { AUDIT_MODULES, buildCoverageMatrix, CORPUS, darkenEntry, fatalRecallMisses, formatSelfMatchingKeys, independentAnswerKeyRows, m1TaggedMechanicalCorpus, m11TaggedMechanicalCorpus, mechanicalCorpus, MIN_NEGATIVES_PER_MODULE, MIN_POSITIVES_PER_MODULE, moduleCensus, parityVerdict, scoreEntry, unkeyedPositives, validateParityExemptions, type CorpusEntry, type MatrixRow } from "../scan/calibration.js";
import { negativeGateFailures } from "../scan/calibration/scoring.js";
import { scoreKnipCalibration } from "../scan/knip-calibration.js";
import { allSelfMatchingKeys, undeclaredMatchKeyedShapes } from "../scan/match-keyed-corpora.js";
import { misplacedNeighbourDeclarations, scoreGraduationGuards } from "../scan/calibration/graduation.js";
import { describeCadence, loadGateInputs } from "../scored-gates.js";
import { formatMetrics } from "../scan/detection-metrics.js";
import { measureHeuristicPrecision } from "../scan/heuristic-precision.js";
import { scoreM6IndicatorCorpus } from "../scan/m6-indicator-corpus.js";
import { SEVERITIES, type Finding, type Severity } from "../findings.js";
import { runGitHistorySecretGate } from "../scan/git-history-secret-gate.js";
import { runMechanicalScan } from "../scan/mechanical.js";
import { CALIBRATION_MANIFEST_OSV_SNAPSHOT, committedManifestAdvisorySource } from "../scan/manifest-osv.js";
import { CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT, committedRegistryIntegritySource } from "../scan/registry-integrity.js";
import { haltIfScannerDidNotRun, untrustedCredentialTesting } from "../scan/scanner-not-run.js";
import { requirePinnedSemgrep } from "../scan/semgrep-pin.js";
import { committedScanFindings, freeCountCoverage, freeCountOutsideUnits, harveySemgrepRules, pairUnits, ruleCorpusPairings, TWIN_BACKLOG, TWIN_BACKLOG_REASONS, UNSCORED_OUTSIDE_UNITS } from "../scan/rule-corpus-pairing.js";
import { observeDependencyCorpusPairs } from "../scan/calibration/dependency-pairings.js";
import { observeRuntimeCorpusPairs } from "../scan/calibration/runtime-pairings.js";
import { checkLockfilePresence } from "../scan/supply-chain.js";

const FLAGS = [
  "--dir",
  "--target",
  "--json",
  "--seed-dark-review",
  "--seed-untiered-miss",
  "--seed-dark-m1-tagged",
  "--seed-dark-knip",
] as const;

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
assertKnownFlags(FLAGS);
requirePinnedSemgrep("validate:calibration");
const dir = arg("--dir") ?? arg("--target") ?? join(repoRoot, "targets", "calibration");

// Secondary manifest fixtures: each targets/calibration/fixtures/<app>/ is a STANDALONE project
// root (its own package.json, its own — or absent — lockfile), scanned independently of the main
// target with the offline manifest checks. This is how the corpus models scenarios that can't
// coexist in the single root manifest: an EOL vs. a supported `next`, a project root that ships no
// lockfile, a known-malicious dependency. Findings are located by a stable "fixtures/<app>/…"
// label so the corpus can attribute them. The network/binary passes (slopsquat, OSV, semgrep,
// gitleaks) are deliberately NOT re-run here — those are already gated on the main target, and the
// deferred #71 classes this scan exercises are all offline manifest facts.
//
// GitLab #1542: neither are the curated advisory checks (checkNextVersionCVEs,
// checkKnownDependencyCVEs). The main scan now runs them on every nested dependency root, so running
// them here too scored a union no delivered artifact contains: b10-vuln-deps showed jsonwebtoken twice,
// curated here and OSV's row from the main scan. GitLab #1625: nor is the known-malicious-package
// check (checkKnownIoc) — the main scan's supply-chain producers now run on every nested root too, so
// P-KNOWN-IOC-PKG is scored from the delivered row, not a harness-only one.
function scanManifestFixtures(targetDir: string): Finding[] {
  const fixturesDir = join(targetDir, "fixtures");
  if (!existsSync(fixturesDir)) return [];
  const findings: Finding[] = [];
  for (const entry of readEntriesSafe(fixturesDir).entries) {
    if (!entry.isDirectory) continue;
    const appDir = join(fixturesDir, entry.name);
    findings.push(...checkLockfilePresence(appDir, `fixtures/${entry.name}`));
  }
  return findings;
}

// #1765's negative control, the --seed-dark-review shape one row over: an UNTIERED positive is
// exactly the state the catch-all branch exists for — fatal under fatalRecallMisses, printed by
// none of the tier branches. Its location is a path no fixture occupies, so it is never caught
// and the seeded run must exit 1 NAMING it.
const SEEDED_UNTIERED: CorpusEntry = {
  id: "P-SEEDED-UNTIERED",
  kind: "positive",
  cls: "seeded control: a positive with no expectedTier (#1765)",
  location: "fixtures/untiered-control/index.js",
  match: ["untiered-control-token"],
  note: "#1765 --seed-untiered-miss: a synthetic positive carrying no expectedTier, so it fails the gate through fatalRecallMisses while belonging to none of the printed subsets. Absent unless the flag is passed.",
};

// CORPUS also carries modules with their own live pipeline outside runMechanicalScan (e.g.
// M10's name/type classifier, fed from parsed migration SQL — see calibration/m10.entries.ts and
// src/cli/dry-run.ts). Score only the mechanical-scan modules here so this gate isn't spuriously
// broken by a module runMechanicalScan was never going to detect. The filter itself lives in
// mechanicalCorpus() (src/scan/calibration.ts), not re-implemented here, so calibration.test.ts
// can hold the ONE exclusion rule accountable — see its "#398 mechanicalCorpus" block, which
// fails loud if a module-tagged entry ever leaks into this scored subset or drops out of the
// per-module census below (the two things that make an exclusion silent instead of documented).
const scoredCorpus = process.argv.includes("--seed-untiered-miss")
  ? [...mechanicalCorpus(CORPUS), SEEDED_UNTIERED]
  : mechanicalCorpus(CORPUS);
// GitLab #3499: the M11-tagged rows (workflow token permissions) are produced by the same mechanical scan, so they are
// scored in the tagged block too and a miss on one stays fatal, as it was while they sat in the untagged corpus.
const m1Tagged = [...m1TaggedMechanicalCorpus(CORPUS), ...m11TaggedMechanicalCorpus(CORPUS)];
console.log(
  `Scoring ${scoredCorpus.length}/${CORPUS.length} corpus entries against runMechanicalScan (M1 mechanical), plus ${m1Tagged.length} explicitly M1- or M11-tagged entries in their own block below (#1447); ` +
    `${CORPUS.length - scoredCorpus.length - m1Tagged.length} module-tagged entries are excluded by design — see the per-module census below for where each is gated instead.`,
);

// GitLab #1503: the calibration target's lockfile-less fixture manifests replay the committed OSV
// snapshot the dry-run uses, so this gate scores the same declared-range rows the artifact holds
// rather than whatever api.osv.dev returns today (#1141). Another --dir queries OSV live.
// GitLab #1544: the npm registry integrity that decides a lockfile OSV row's tier is replayed from
// its committed snapshot for the same reason. Another --dir reads registry.npmjs.org live.
const isCalibration = resolve(dir) === resolve(repoRoot, "targets", "calibration");
const manifestAdvisories = isCalibration ? committedManifestAdvisorySource(CALIBRATION_MANIFEST_OSV_SNAPSHOT) : undefined;
const registryIntegrity = isCalibration ? committedRegistryIntegritySource(CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT) : undefined;
const scanned = [...(await runMechanicalScan({ dir, manifestAdvisories, registryIntegrity, secretVerificationTier: "free" })), ...scanManifestFixtures(dir)];

// #1664: a crashed semgrep is a scan that did not run, not a scan that found nothing. Before this
// check, a semgrep-core crash (observed live: `semgrep-core exited with -10!`) scored every
// semgrep-sourced row as a miss and this gate printed "113 rules have never been shown to work" —
// loud, but explained backwards: it reads as a detector regression when nothing was measured.
// Exit 2, not 1, same convention as the --seed-dark-review control below: the gate did not fail a
// measurement, it could not measure.
haltIfScannerDidNotRun(scanned, "validate-calibration");
const untrustedTesting = untrustedCredentialTesting(scanned);
if (untrustedTesting) {
  console.error(`\n✗ ${untrustedTesting}\n  validate-calibration scored nothing. Re-run it on a host that reaches those providers directly.`);
  process.exit(2);
}

// #1628's end-to-end negative control, the `--seed-unaccounted` shape (#1096): the in-run control
// further down proves the VERDICT FUNCTION fires, and this proves the PROCESS exits 1 — the two are
// different facts, and the second is the one a CI step actually reads. It darkens a review-tier
// positive that is caught on this run, so a green seeded run means the fatal path is gone.
// Exit 2, never 1, when no victim is available: a control that fails for its own reasons would be
// indistinguishable from the regression it is meant to plant.
const seedDarkReview = process.argv.includes("--seed-dark-review");
const seededVictim = seedDarkReview
  ? scoredCorpus.find((e) => e.kind === "positive" && e.expectedTier === "review" && buildCoverageMatrix(scanned, [e]).rows[0]?.pass === true)
  : undefined;
if (seedDarkReview && !seededVictim) {
  console.error("✗ --seed-dark-review: no CAUGHT review-tier positive on this run to darken, so the control cannot plant anything.");
  process.exit(2);
}
if (seededVictim) console.log(`\n⚠ --seed-dark-review: dropping every finding that scores ${seededVictim.id} (${seededVictim.expectedTier}). This run MUST exit 1.`);
const findings = seededVictim ? darkenEntry(seededVictim, scanned) : scanned;
const matrix = buildCoverageMatrix(findings, scoredCorpus);

// #1447: explicitly M1-tagged rows (M1EXC-*) are produced by runMechanicalScan but fall outside
// mechanicalCorpus(), which is why a regression in that family used to leave this gate green. Scored
// here against the same scan, and fatal on a miss exactly like the matrix above. The seeded control
// darkens the first CAUGHT tagged row, so a green seeded run means the block is able to fail.
const seedDarkM1Tagged = process.argv.includes("--seed-dark-m1-tagged");
const m1TaggedVictim = seedDarkM1Tagged ? m1Tagged.find((e) => e.kind === "positive" && buildCoverageMatrix(scanned, [e]).rows[0]?.pass === true) : undefined;
if (seedDarkM1Tagged && !m1TaggedVictim) {
  console.error("✗ --seed-dark-m1-tagged: no CAUGHT M1-tagged positive on this run to darken, so the control cannot plant anything.");
  process.exit(2);
}
if (m1TaggedVictim) console.log(`\n⚠ --seed-dark-m1-tagged: dropping every finding that scores ${m1TaggedVictim.id}. This run MUST exit 1.`);
const m1TaggedMatrix = buildCoverageMatrix(m1TaggedVictim ? darkenEntry(m1TaggedVictim, scanned) : scanned, m1Tagged);
const m1TaggedMisses = fatalRecallMisses(m1TaggedMatrix.rows);
const m1TaggedFps = m1TaggedMatrix.rows.filter((r) => r.kind === "negative" && r.highFlagged);

if (process.argv.includes("--json")) {
  console.log(JSON.stringify(matrix, null, 2));
  process.exit(0);
}

const mark = (r: MatrixRow): string => (r.pass ? (r.notScored ? "SKIP" : r.expectedTier === "none" ? "GAP " : "PASS") : r.knownFalseAlarm === "firing" ? "KFA " : "FAIL");
const line = (r: MatrixRow): string =>
  `  ${mark(r)}  ${r.id.padEnd(22)} ${(r.caughtTier ?? "-").padEnd(7)} ${r.detail}`;

console.log(`\nCalibration coverage matrix — ${dir}\n`);
console.log("POSITIVES (planted vulns — must be caught):");
for (const r of matrix.rows.filter((r) => r.kind === "positive")) console.log(line(r));
console.log("\nNEGATIVES (benign lookalikes — must NOT be flagged in the free count):");
for (const r of matrix.rows.filter((r) => r.kind === "negative")) console.log(line(r));
const knownFalseAlarms = matrix.rows.filter((r) => r.knownFalseAlarm === "firing");
if (knownFalseAlarms.length > 0) {
  console.log("\nKNOWN FALSE ALARM (operator-accepted, counted as NOT cleared; GitLab #2002):");
  for (const r of knownFalseAlarms) console.log(`  ${r.id.padEnd(22)} ${r.detail}`);
}

// The credibility-critical gate: zero free-count FPs on negatives, every high-expected positive
// caught at high, and — since #1628 — every review-tier positive caught at ANY tier. (This comment
// used to end "Review-tier recall gaps are surfaced but non-fatal", outliving the decision that
// retired that category — #1746.)
const negativeGate = negativeGateFailures(matrix.rows);
const negFps = negativeGate.freeCount;
// #1344: a negative that draws an UNRECORDED review-tier hit. Distinct from a free-count FP — it
// costs no precision today, but it is a rule that moved onto benign code, and until now no gate
// could fail on it (#1251).
const negReviewDrift = negativeGate.reviewDrift;
// GitLab #2002: a known-false-alarm record whose finding no longer fires.
const staleAlarms = negativeGate.staleAlarms;
// #1628: ONE list, one implementation (fatalRecallMisses), covering high-tier and review-tier alike.
// Split below only for the report, because "expected at high, caught at review" and "caught by
// nothing" are different repairs.
const recallMisses = fatalRecallMisses(matrix.rows);
const highMisses = recallMisses.filter((r) => r.expectedTier === "high");
const reviewMisses = recallMisses.filter((r) => r.expectedTier === "review");
// #1248: the subset that are SOUNDNESS guards — adversarial positives planted to prove a sanitizer's
// exclusions still work. Every recall miss is fatal since #1628; these get their own line so a
// soundness miss is never narrated as a recall aspiration.
const mustCatchMisses = reviewMisses.filter((r) => r.mustCatch);
// A "none"-tier positive is an accepted no-mechanical-rule gap (e.g. WEBHOOK-REPLAY, #425). It
// scores an intended gap while nothing of its class fires; a relevant finding means a rule
// graduated — that is a GATE FAIL, forcing a re-tier so a by-design gap can't silently become a
// claimed catch. It never fails while the gap holds, and never passes silently once a rule lands.
const noRuleBroken = matrix.rows.filter((r) => r.kind === "positive" && r.expectedTier === "none" && !r.pass);

// #1157: severity-correctness. Every gate above asserts a finding APPEARS; this asserts a CAUGHT
// positive with an answer-keyed severity is RATED right — the #1063 (every CVE shipped Medium) /
// #1060 (data-class escalation never fired) failure mode, where a real Critical shown as Medium is
// nearly as harmful as a miss. Only entries carrying expectedSeverity are scored; a mismatch fails
// the gate exactly like a missing high-tier positive.
const severityAnnotated = matrix.rows.filter((r) => r.kind === "positive" && r.expectedSeverity !== undefined);
const severityMismatches = severityAnnotated.filter((r) => r.severityMismatch);

// DECISION (#341): this live gate is security-weighted BY CONSTRUCTION — it scores only the M1
// mechanical corpus (entries with no `module` label) because runMechanicalScan produces only M1
// findings, and M1 is the credibility-critical lead where a wrong Critical is fatal. The other
// nine modules are gated by their OWN suites (calibration.test.ts's recorded-output + live-detector
// blocks, mutation-scan.test.ts, etc.), not by this number. So the recall count below is M1's, not
// the suite's — labelled as such, and preceded by a per-module census so a 1-positive module reads
// as visibly thin rather than being averaged into the M1-dominated total.
//
// PARITY MINIMUM (#427, exhaustive since #1314): the rule, the numbers and the disclosed
// exemptions live in src/scan/calibration.ts (parityVerdict) so this gate and the unit control in
// calibration.test.ts share one implementation. The census is seeded from AUDIT_MODULES, so a
// module with ZERO entries renders as a row reading 0 and trips the minimum — before #1314 it
// emitted no row at all, and M2/M6 (zero fixtures each) were the only two modules the gate
// structurally could not flag while it printed "all modules meet it".
console.log("\nPer-module corpus census (fixture counts only — this gate scores M1's matrix and, since #1371, M6's indicator block; other modules are gated by their own suites):");
const census = moduleCensus(CORPUS);
const parity = parityVerdict(CORPUS);
const parityThin = parity.thin;
const exemptModules = new Map(parity.exempt.map((e) => [e.module, e]));
for (const c of census) {
  const connected = c.positivesConnected ? ` +${c.positivesConnected} live` : "";
  const shortfall = parityThin.find((t) => t.module === c.module);
  // #1371: M6 is scored by this gate too, in its own block below (its findings are not in
  // runMechanicalScan's default output, so it is scored outside the matrix above). Saying "own
  // unit suite" here would understate where its rows are actually held to account.
  const where = c.module === "M1" ? "SCORED BY THIS GATE" : c.module === "M6" ? "SCORED BY THIS GATE — M6 indicator block below" : c.module === "M11" ? "SCORED BY THIS GATE — tagged-rows block" : exemptModules.has(c.module) ? "NO CORPUS — substitute gate named below" : "own scorer under `pnpm verify` — numbers in `tools/harvey-tsx src/cli/effectiveness-result.ts`";
  const flag = shortfall ? `  THIN (${shortfall.missing})` : "";
  console.log(`  ${c.module.padEnd(4)} positives=${String(c.positivesStatic).padEnd(3)}${connected.padEnd(14)} negatives=${String(c.negatives).padEnd(3)}  ${where}${flag}`);
}
console.log(`  parity minimum: ${MIN_POSITIVES_PER_MODULE} positives + ${MIN_NEGATIVES_PER_MODULE} boundary negative per module, over all ${AUDIT_MODULES.length} modules (#427/#1314) — ${parityThin.length ? `THIN: ${parityThin.map((c) => `${c.module} (${c.missing})`).join(", ")}` : "every non-exempt module meets it"}`);
// #1454: an exemption renders with its KIND and PROVENANCE, never as a bare sentence. All three
// possible provenances used to print identically — a measured technical fact, an operator ruling,
// and one executor's untested guess — and the operator read a product decision they had never made
// off that line. A decisional row shows WHO rules and WHERE they were asked; an empirical row shows
// the command that would falsify it, which `pnpm validate-reasons --revalidate` re-runs.
for (const e of parity.exempt) {
  const r = e.exemption.reason;
  console.log(`  EXEMPT ${e.module} [${r.kind.toUpperCase()}] — ${r.claim}`);
  console.log(`    PROVENANCE: ${r.provenance}`);
  console.log(`    ${r.kind === "empirical" ? `FALSIFIER (exits 0 when this is no longer true): ${r.falsifier}` : `RULED BY: ${r.owner} — ${r.decision}`}`);
  // #1483: the cadence prints beside the gate. "It exists" and "it runs" are different claims, and
  // re-validating M2 for #1454 found them apart — `pentest.ts --mode=coverage` works and is invoked
  // by nothing, so a reader must be able to see that without going to look.
  for (const g of e.exemption.substituteGates) console.log(`    SUBSTITUTE GATE: ${g.what}\n      RUNS: ${describeCadence(g.cadence)}`);
}
const exemptionErrors = validateParityExemptions(undefined, (p) => existsSync(join(repoRoot, p)), loadGateInputs());
if (parity.stale.length) console.log(`  STALE EXEMPTION: ${parity.stale.join(", ")} now meet(s) the minimum on real fixtures — delete the PARITY_EXEMPTIONS row so the corpus, not the substitute gate, is what the module stands on.`);
// #881: fixture counts are not performance. Name the modules that actually have a scored
// precision/recall metric, so the M1 metric block below cannot be read as a suite-wide figure.
// #1167: the list used to read "M1/M7/M8 only" and decayed while M6, M9, M3, M4 and M10 gained
// scorers in their own suites; the per-module, per-tier statement now lives in one place that does
// not go stale the same way (src/effectiveness-result.ts: scored / scored-by-venue / not-assessed,
// every cell), and this gate prints its own M1/M5/M6/M7/M8 numbers below without claiming the rest.
console.log(
  "  scored detection metrics for M1 (mechanical matrix + tenant-scope heuristic), M6 (indicator block), M5, M7 and M8 (heuristic corpus) are printed below; the census above is FIXTURE COUNTS, which say what the answer key covers and nothing about what fires. Every module's scored/not-assessed state per tier, with denominators: `tools/harvey-tsx src/cli/effectiveness-result.ts` (#1167).",
);

console.log(
  `\nM1 mechanical corpus — positives caught: ${matrix.positivesCaught}/${matrix.positivesTotal} static ` +
    `(${matrix.positivesCaughtHigh} at high/free-count). ` +
    `This is M1 recall, NOT suite recall — see the census above.`,
);
// #1428: these rows used to print "N/A — connected tier" and pass unconditionally, scored by nothing
// anywhere — three gutted detectors produced a byte-identical GATE PASS. They are still not scored
// HERE — a static run produces no live finding — but the line now names the gate that does score
// them, so "N/A" can no longer be read as "checked and clean".
const liveRows = matrix.rows.filter((r) => r.notScored);
if (liveRows.length > 0) {
  console.log(
    `Live-tier rows NOT SCORED by this static gate: ${liveRows.length} (${liveRows.map((r) => `${r.id} [${r.expectedTier}]`).join(", ")}).\n` +
      `  They are excluded from every count above — not passed. \`pnpm validate:connected\` scores them against a running stack (#1428).`,
  );
}
console.log(`M1 negatives cleared: ${matrix.negativesCleared}/${matrix.negativesTotal} static${knownFalseAlarms.length > 0 ? ` (not cleared, operator-accepted KNOWN FALSE ALARM: ${knownFalseAlarms.map((r) => r.id).join(", ")})` : ""}`);
console.log(`M1 EXPLICITLY-TAGGED ROWS (#1447, M1EXC-* exception-flow auth boundary) — positives caught: ${m1TaggedMatrix.positivesCaught}/${m1TaggedMatrix.positivesTotal} against runMechanicalScan`);
for (const r of m1TaggedMatrix.rows.filter((r) => !r.pass)) console.log(`  FAIL  ${r.id.padEnd(24)} ${r.detail}`);

// #881: the same two counts in the metric set a prospect's security lead already reads (the OWASP
// Benchmark scoring model — precision/recall/F1 plus Youden's Index, TPR − FPR). Printed under an
// M1-only heading and immediately followed by what it is NOT, because a single blended Youden
// number would hide this gate's construction skew exactly as the raw count does (#341/#427).
console.log(`\nM1 mechanical corpus — detection metrics (OWASP Benchmark scoring model, #881):`);
console.log(`  ${formatMetrics(matrix.metrics)}`);
console.log(
  "  Basis: a planted positive is a TP when a rule caught it; a benign negative is an FP when a FREE-COUNT (high-tier)\n" +
    "  finding lands on it — the same test this gate passes/fails on, so the metrics can never disagree with the verdict.\n" +
    "  NOT a suite number and NOT a field number: it scores the M1 MECHANICAL corpus only (M5/M7/M8 have their own metrics\n" +
    "  below; the other modules have fixture counts above and no metric here), and precision over a corpus is a\n" +
    "  property of the positive:negative ratio WE chose, not of how often each shape occurs in a real repo.",
);
// The roll-up used to call every `none` row "by design". It is two populations: settled boundaries
// and MEASURED GAPS, which are outstanding work. Naming only the first reports undone work as a
// decision — the misreport `gapKind` exists to prevent. Both counts, so neither can hide the other.
if (matrix.noRuleTotal) {
  const byDesign = matrix.noRuleTotal - matrix.noRuleMeasuredGap;
  console.log(
    `No-mechanical-rule gaps (excluded from recall): ${matrix.noRuleHeld}/${matrix.noRuleTotal} held` +
      ` — ${byDesign} by design, ${matrix.noRuleMeasuredGap} measured-gap (OUTSTANDING work, not a boundary; see the entry note for the tracking issue).` +
      ` A rule firing on one is a GATE FAIL`,
  );
}
// GitLab #1519, #1893: rows planted from a checklist the operator drafted (reviewed and merged by OWASP
// maintainers) count as independent by operator ruling 2026-11-10, with the authorship disclosed here.
const operatorDraftedRows = CORPUS.filter((e) => e.operatorAuthored === true).length;
if (operatorDraftedRows > 0) {
  const independentDrafted = independentAnswerKeyRows(CORPUS).filter((e) => e.operatorAuthored === true).length;
  console.log(
    `Independent answer-key rows with operator authorship disclosed: ${independentDrafted} of ${operatorDraftedRows} operator-drafted rows count as independent, of ${CORPUS.length} (OWASP-reviewed and merged sheet; independentAnswerKeyRows, GitLab #1893).`,
  );
}
// #1628: this used to read "Review-tier recall gaps (non-fatal, tracked)". There is no such
// category any more — a review-tier positive caught by nothing is a GATE FAIL, printed below.

// #823: the M7 code-tier / M8 test-intent heuristics are gated by their own labeled fixture
// corpus (src/scan/heuristic-precision.ts — pure detectors, no binaries), so the calibration
// report carries a measured precision number for the two noisiest heuristic modules, not just
// M1. Per-row detail: `tools/harvey-tsx src/cli/validate-precision.ts`.
console.log("\nHeuristic precision (M1 tenant-scope / M5 slop / M7 code tier / M8 test intent — labeled fixture corpus, #823/#896):");
const heuristic = measureHeuristicPrecision();
for (const m of heuristic.modules) {
  console.log(`  ${m.module.padEnd(4)} ${formatMetrics(m.metrics)}`);
}

// #1371: M6's indicator corpus. Its findings are not in runMechanicalScan's default output at all
// (`handrolledIndicators` is opt-in), so these rows can only be scored by running the detector over
// its own committed fixtures — see src/scan/m6-indicator-corpus.ts. Reported HERE and folded into
// gatePass so the census row above stands on a gate that can go red, not on a count: #1299 shipped
// three well-formed rows that scored N/A by default, and gutting all three detectors left this gate
// at exit 0 with byte-identical output (#1428).
const m6 = scoreM6IndicatorCorpus();
console.log(`\nM6 INDICATOR CORPUS (#1371) — live detectHandrolledFindings over the committed __fixtures__/handrolled dirs:`);
console.log(
  `  positives caught: ${m6.positivesCaught}/${m6.positivesTotal}   negatives cleared: ${m6.negativesCleared}/${m6.negativesTotal}   ` +
    `indicator classes declared by handrolled.ts: ${m6.classesDeclared}, uncovered by a positive row: ${m6.uncovered.length}`,
);
for (const r of m6.rows.filter((r) => !r.pass || r.severityMismatch)) console.log(`  FAIL  ${r.id.padEnd(24)} ${r.detail}`);

// #1448: the five M5 knip rows. dry-run runs no knip and no suite scored them, so they were fixture
// presence only. The real quality-scan CLI runs over the dead/ + pages/ subtree of the calibration
// target; --seed-dark-knip runs it over a copy with the planted dead export deleted, which MUST fail.
// Only the default calibration target carries those fixtures, so another --dir skips the block.
const seedDarkKnip = process.argv.includes("--seed-dark-knip");
const knip = isCalibration ? scoreKnipCalibration(repoRoot, CORPUS, seedDarkKnip) : undefined;
const knipFailures = knip ? knip.rows.filter((r) => !r.pass) : [];
if (knip) {
  console.log(`\nM5 KNIP ROWS (#1448) — real quality-scan over targets/calibration dead/ + pages/${seedDarkKnip ? " WITH the planted dead export DELETED (--seed-dark-knip; this run MUST exit 1)" : ""}:`);
  console.log(`  positives caught: ${knip.positivesCaught}/${knip.positivesTotal}   negatives cleared: ${knip.negativesCleared}/${knip.negativesTotal}`);
  for (const r of knipFailures) console.log(`  FAIL  ${r.id.padEnd(24)} ${r.detail}`);
}

// P-SECRET-GIT-HISTORY (#129): a dedicated pass, not part of the matrix above — TruffleHog's
// git-history scan needs a clonable repo ROOT, which targets/calibration (a subdirectory of
// this repo) isn't. Builds its own throwaway git repo at runtime; see git-history-secret-gate.ts.
console.log("\nGIT-HISTORY SECRET GATE (#129, dedicated throwaway-repo fixture):");
const gitHistoryGate = runGitHistorySecretGate();
console.log(`  ${gitHistoryGate.detail.replace(/\n/g, "\n  ")}`);

// #1157: severity correctness — a caught positive rated wrong fails the gate like a miss. The
// negative control proves the check can FAIL: take a real annotated entry, feed it a copy of its
// own finding re-stamped to a DIFFERENT severity, and assert scoreEntry flags the mismatch. A green
// severity line therefore means "every annotated positive rated right AND the check still fires" —
// the same "passed AND can fail" contract the conservation gate's negative-control steps enforce.
console.log(`\nSEVERITY CORRECTNESS (#1157) — delivered severity vs. answer key, scored on ${severityAnnotated.length} annotated positive(s):`);
for (const r of severityAnnotated) {
  const flag = r.severityMismatch ? "MISRATED" : "OK  ";
  console.log(`  ${flag}  ${r.id.padEnd(24)} expected ${String(r.expectedSeverity).padEnd(9)} delivered ${(r.deliveredSeverities?.join("/") || "none")}`);
}
const severityControl = (() => {
  const sample = severityAnnotated[0];
  if (!sample) return { ok: false, detail: "no annotated positive to build a negative control from — the severity check is unproven" };
  const entry = mechanicalCorpus(CORPUS).find((e) => e.id === sample.id && e.expectedSeverity !== undefined);
  if (!entry?.expectedSeverity) return { ok: false, detail: `could not resolve annotated entry ${sample.id} to build a negative control` };
  const wrong = SEVERITIES.find((s) => s !== entry.expectedSeverity) as Severity;
  // Re-stamp EVERY finding to the wrong severity; scoreEntry selects the entry's own relevant ones,
  // which are now all mis-rated, so a working check must flag it.
  const misrated = findings.map((f) => ({ ...f, severity: wrong }));
  const row = scoreEntry(entry, misrated);
  return { ok: row.severityMismatch, detail: `entry ${entry.id}: expected ${entry.expectedSeverity}, forced its finding to ${wrong} → severity check ${row.severityMismatch ? "FIRED" : "DID NOT FIRE"}` };
})();
console.log(`  negative control: ${severityControl.detail}`);

// #1344: the review-tier ratchet's own negative control. Until this gate change a planted negative
// passed on `!highFlagged`, so a widened rule that lit one up at REVIEW tier scored "cleared
// (review-tier hit only)" and every check stayed green — #1251 hit exactly that shape, and it
// surfaced only because someone hand-diffed dry-run/findings.json. The control replays it: take
// N-STORAGE-DB-PATH (measured silent today) and hand scoreEntry the harvey-path-traversal finding
// #1251 saw, at review tier. A working ratchet must FAIL that row.
const reviewRatchetControl = (() => {
  const entry = mechanicalCorpus(CORPUS).find((e) => e.id === "N-STORAGE-DB-PATH");
  if (!entry) return { ok: false, detail: "N-STORAGE-DB-PATH is gone from the corpus — the #1251 review-tier ratchet is unproven" };
  const planted: Finding = {
    id: "CONTROL-1251",
    status: "Open",
    category: "Security",
    title: "Path traversal (negative control)",
    severity: "High",
    confidence: "Review",
    precisionTier: "review",
    taxonomy: "src.scan.rules.semgrep.harvey-path-traversal",
    location: `app/api/${entry.location}.ts:1`,
    evidence: "synthetic — #1344 negative control, never a real finding",
    impact: "n/a",
    fix: "n/a",
    value: 1,
    ease: 1,
    safety: 1,
  };
  const row = scoreEntry(entry, [...findings, planted]);
  return { ok: !row.pass, detail: `entry ${entry.id}: planted a review-tier harvey-path-traversal hit -> ratchet ${row.pass ? "DID NOT FIRE" : "FIRED"}` };
})();
console.log(`\nREVIEW-TIER RATCHET (#1344, replaying #1251): ${reviewRatchetControl.detail}`);

// #1628's in-run negative control. Take a review-tier positive this run CAUGHT, drop every finding
// that scores it, and require fatalRecallMisses — the same function the verdict uses — to return it.
// Because both sides call that one function, softening it back to "review misses are tracked, not
// fatal" makes this print DID NOT FIRE and reds the gate, instead of quietly restoring the state
// #1628 found. The control is skipped only if the corpus has no caught review positive at all,
// which is itself reported as a failure rather than as silence.
const reviewRecallControl = (() => {
  const caught = matrix.rows.find((r) => r.kind === "positive" && r.expectedTier === "review" && r.pass && !r.notScored);
  if (!caught) return { ok: false, detail: "no CAUGHT review-tier positive to darken — the review-tier recall gate is unproven on this run" };
  const entry = scoredCorpus.find((e) => e.id === caught.id) as CorpusEntry;
  const fired = fatalRecallMisses([scoreEntry(entry, darkenEntry(entry, findings))]).length > 0;
  return { ok: fired, detail: `entry ${entry.id}: dropped every finding that scores it -> review-tier recall gate ${fired ? "FIRED" : "DID NOT FIRE"}` };
})();
console.log(`REVIEW-TIER RECALL GATE (#1628, ${matrix.rows.filter((r) => r.kind === "positive" && r.expectedTier === "review" && !r.notScored).length} review-tier positives now fatal on a miss): ${reviewRecallControl.detail}`);

// #1355: corpus integrity, not scanner behaviour — a `match` key that is a substring of its own
// fixture path is satisfied by every finding on that fixture, so a positive row can stay green
// while the detection it exists to score goes silent. Enforced under `pnpm verify` too
// (calibration.test.ts); reported here so the number a client's report stands on is visibly
// scored against an answer key whose keys still discriminate.
//
// #1560: swept over EVERY corpus carrying the location+keyword shape, not just this one. The
// per-corpus row count prints beside the verdict because a corpus that stopped being read reports
// the same clean zero as one that was read and found clean.
const sweptCorpora = allSelfMatchingKeys();
const selfMatching = sweptCorpora.flatMap((c) => c.rows);
console.log(`\nCORPUS SELF-MATCH (#1355/#1560): ${selfMatching.length} vacuous entr(ies) across ${sweptCorpora.length} match-keyed corpora`);
for (const c of sweptCorpora) console.log(`  ${c.rows.length === 0 ? "clean" : `${c.rows.length} VACUOUS`} — ${c.label}, ${c.scanned} rows read (${c.source})`);
if (selfMatching.length) console.log(formatSelfMatchingKeys(selfMatching).replace(/^/gm, "  "));
const undeclaredShapes = undeclaredMatchKeyedShapes();
if (undeclaredShapes.length) console.log(`  UNREGISTERED SHAPE: ${undeclaredShapes.join(", ")} declare(s) a \`match: string[]\` answer-key field that match-keyed-corpora.ts does not sweep.`);

// #1388, the omission half of the same masking shape, and the COVERAGE of the withholding check that
// scores it. Printed as a fraction on purpose: the check's population used to be "positives with a
// `match` list" (363 of 400 when it was measured), and a denominator that quietly shrinks is exactly
// what the number is here to make visible.
const positives = CORPUS.filter((e) => e.kind === "positive");
const unkeyed = unkeyedPositives(CORPUS);
console.log(
  `CORPUS KEY COVERAGE (#1388): ${positives.length - unkeyed.length}/${positives.length} positives carry a \`match\` list` +
    (unkeyed.length === 0
      ? " — the withholding check in calibration.test.ts covers all of them"
      : ` — ${unkeyed.length} accept EVERY finding at their own location (relevantFindings short-circuits with no keys): ${unkeyed.map((e) => e.id).join(", ")}`),
);

// #1677 — the graduation guard, scoped by neighbour taxonomy instead of by `match`-key width. The
// `none` branch of scoreEntry above is only as wide as the row's key, and 3 of the 6 `none` rows sit
// on a fixture where another class already fires, so those keys had to stay narrow to avoid reading
// the neighbour as a graduation. Here the key is not consulted at all: every finding on the fixture
// counts except the declared neighbours, so a new rule graduating onto the class fires the row
// whatever it calls itself, and a declared neighbour that stops firing fails as a decayed claim.
const graduation = scoreGraduationGuards(scoredCorpus, findings);
const graduationBroken = graduation.filter((r) => !r.pass);
const misplacedNeighbours = misplacedNeighbourDeclarations(CORPUS);
console.log(`\nGRADUATION GUARDS (#1677) — ${graduation.length} \`none\` row(s), ${graduation.filter((r) => r.confirmed.length).length} of them sharing a fixture with a declared neighbouring class:`);
for (const r of graduation) console.log(`  ${r.pass ? "HELD" : "FAIL"}  ${r.id.padEnd(28)} ${r.detail}`);

// Both directions, on the same row, from the one implementation the verdict uses. FORWARD: plant a
// finding at a `none` row's fixture carrying a taxonomy nobody declared — the guard must fire.
// REVERSE: strip a shared row's neighbour declaration and re-score against the UNTOUCHED live
// findings — the guard must fire on the neighbour it no longer excludes, which is the false alarm
// that would get the guard silenced. A control that only ran the first direction would pass just as
// well against a guard that fails on everything.
const graduationControl = (() => {
  const victim = scoredCorpus.find((e) => e.expectedTier === "none" && graduation.find((r) => r.id === e.id)?.pass);
  if (!victim) return { ok: false, detail: "no holding `none` row to plant on — the graduation guard is unproven on this run" };
  const planted: Finding = {
    id: "CONTROL-1677",
    status: "Open",
    category: "Security",
    title: "Graduated rule (negative control)",
    severity: "High",
    confidence: "Review",
    precisionTier: "review",
    taxonomy: "src.scan.rules.semgrep.harvey-control-1677-undeclared",
    location: `${victim.location}:1`,
    evidence: "synthetic — #1677 negative control, never a real finding",
    impact: "n/a",
    fix: "n/a",
    value: 1,
    ease: 1,
    safety: 1,
  };
  const fired = scoreGraduationGuards([victim], [...findings, planted]).some((r) => r.graduated.includes(planted.taxonomy));
  return { ok: fired, detail: `entry ${victim.id}: planted an undeclared taxonomy on its fixture -> graduation guard ${fired ? "FIRED" : "DID NOT FIRE"}` };
})();
const neighbourControl = (() => {
  const shared = scoredCorpus.find((e) => (graduation.find((r) => r.id === e.id)?.confirmed.length ?? 0) > 0);
  if (!shared) return { ok: false, detail: "no `none` row with a declared neighbour firing on this run — the exclusion half is unproven" };
  const withDeclaration = scoreGraduationGuards([shared], findings)[0];
  const without = scoreGraduationGuards([{ ...shared, neighbourTaxonomies: undefined }], findings)[0];
  const ok = withDeclaration?.pass === true && without?.pass === false;
  return {
    ok,
    detail: `entry ${shared.id}: with its ${shared.neighbourTaxonomies?.length} declared neighbour(s) the row ${withDeclaration?.pass ? "HOLDS" : "FAILS"}; with the declaration removed it ${without?.pass ? "still HOLDS — the exclusion is doing nothing" : `FAILS on ${without?.graduated.join("; ")}`}`,
  };
})();
console.log(`  FORWARD CONTROL: ${graduationControl.detail}`);
console.log(`  EXCLUSION CONTROL: ${neighbourControl.detail}`);

// #1314's negative control: delete a module's entries and prove the parity gate fails. It must be
// a module that PASSES today, so the fixtures being removed are the only thing holding it up — the
// exhaustive census is what makes the resulting zero visible at all (before it, the module simply
// stopped emitting a row and parityThin shrank).
const parityControl = (() => {
  const victim = census.find((c) => !exemptModules.has(c.module) && c.module !== "M1" && c.positivesStatic + c.positivesConnected >= MIN_POSITIVES_PER_MODULE);
  if (!victim) return { ok: false, detail: "no non-exempt module above the minimum to remove — the parity gate is unproven" };
  const without = CORPUS.filter((e) => (e.module ?? "M1") !== victim.module);
  const thin = parityVerdict(without).thin;
  return { ok: thin.some((t) => t.module === victim.module), detail: `removed every ${victim.module} entry (${victim.positivesStatic} positives, ${victim.negatives} negatives) -> parity minimum ${thin.some((t) => t.module === victim.module) ? "FIRED" : "DID NOT FIRE"}` };
})();
console.log(`\nPARITY NEGATIVE CONTROL (#1314): ${parityControl.detail}`);

// #1301: every `harvey-*` rule must be claimed by a positive it caught and a benign twin it stayed
// silent on, or it can enter the client-facing free count with no evidence it works. The unit gate
// (src/scan/rule-corpus-pairing.test.ts) scores the committed dry-run artifact so it runs binary-
// free under `pnpm verify`; here it is scored against THIS run's live findings, which is the
// stronger reading — the artifact could be stale, a live scan cannot be.
const pairings = ruleCorpusPairings(harveySemgrepRules(), findings);
// #1676: the two halves are printed separately because until 2026-08-01 they were reported as one
// number that was true of only one of them — a bare dotfile stemmed to the empty string, so
// `.npmrc` was a benign-twin candidate for EVERY rule and 82 of 114 "stayed silent on their twin"
// against it.
//
// The POSITIVE half stays scored against THIS RUN's live findings, as #1301 wrote it. The NEGATIVE
// half's ratchet is scored against the COMMITTED artifact instead, and that is a deliberate split,
// not an oversight: a twin is a fixture the unit did NOT fire on, so the more findings a population
// holds the fewer clean twins exist, and the two populations legitimately disagree (MEASURED
// 2026-08-01: 75 twinless over dry-run/findings.json, 124 over the live scan of the same tree). A
// ratchet spanning two populations is two numbers wearing one name. TWIN_BACKLOG is pinned to the
// deterministic one — the artifact the required `dry-run-drift` check keeps honest, and the one
// `pnpm verify` scores — and the live figure is REPORTED beside it rather than dropped.
// Dependency states have whole-root locations, so require independently executed root pairs.
// This live consumer uses real OSV calls; the unit gate substitutes only the provider boundary.
const dependencyPairs = await observeDependencyCorpusPairs(dir);
// #1498: runtime-pin fixtures are dotfiles in separate roots, so their twins are executed roots too.
const runtimePairs = observeRuntimeCorpusPairs(dir);
const executedPairs = [...dependencyPairs, ...runtimePairs];
for (const pair of runtimePairs) {
  console.log(`  EXECUTED RUNTIME PAIR [${pair.unit}]: ${pair.positive.fixture} (${pair.positive.receipt.status}, ${pair.positive.receipt.findings} finding(s)) → ${pair.negative.fixture} (${pair.negative.receipt.status}, ${pair.negative.receipt.unitsExamined} examined unit(s))`);
}
for (const pair of dependencyPairs) {
  console.log(`  EXECUTED DEPENDENCY PAIR [${pair.detector}]: ${pair.positive.fixture} (${pair.positive.receipt.status}, ${pair.positive.receipt.findings} finding(s)) → ${pair.negative.fixture} (${pair.negative.receipt.status}, ${pair.negative.receipt.unitsExamined} examined unit(s)); selected-input inventory ${pair.negative.execution.inventorySha256}`);
}
const outsidePairings = pairUnits(freeCountOutsideUnits(findings, harveySemgrepRules()), findings, CORPUS, executedPairs);
const allPairings = [...pairings, ...outsidePairings];
const unpaired = allPairings.filter((p) => p.unpaired && !UNSCORED_OUTSIDE_UNITS.some((u) => u.unit === p.rule));
const committed = committedScanFindings();
const ratchetPairings = [...ruleCorpusPairings(harveySemgrepRules(), committed), ...pairUnits(freeCountOutsideUnits(committed, harveySemgrepRules()), committed, CORPUS, executedPairs)];
const twinless = ratchetPairings.filter((p) => p.twinless);
const newTwinless = twinless.filter((p) => !TWIN_BACKLOG.includes(p.rule));
const staleTwinBacklog = TWIN_BACKLOG.filter((id) => !twinless.some((p) => p.rule === id) && ratchetPairings.some((p) => p.rule === id));
console.log(`\nRULE ↔ CORPUS PAIRING (#1301/#1676), scored against this run: ${allPairings.length} unit(s) across ${new Set(allPairings.map((p) => p.engine)).size} engine(s)`);
console.log(`  POSITIVE half (fatal, THIS RUN): ${allPairings.length - allPairings.filter((p) => p.unpaired).length}/${allPairings.length} are claimed by a corpus positive they caught`);
console.log(`  NEGATIVE half (ratcheted, committed file twins and executed dependency/runtime-root twins): ${ratchetPairings.length - twinless.length}/${ratchetPairings.length} also have a benign twin they stayed silent on; ${twinless.length} do not and are enumerated in TWIN_BACKLOG`);
console.log(`  NEGATIVE half on THIS RUN, reported not ratcheted: ${allPairings.filter((p) => p.twinless).length}/${allPairings.length} twinless — a larger population leaves fewer un-hit fixtures to serve as twins, so this number is expected to be higher and is NOT the ratchet's subject`);
for (const p of unpaired) console.log(`  UNPAIRED  [${p.engine}] ${p.rule} — ${p.unpaired}`);
for (const p of newTwinless) console.log(`  NEW TWINLESS  [${p.engine}] ${p.rule} — ${p.twinless}`);
for (const id of staleTwinBacklog) console.log(`  STALE TWIN_BACKLOG  ${id} — it now HAS a benign twin; delete the row so the list keeps shrinking`);
for (const u of UNSCORED_OUTSIDE_UNITS) console.log(`  DISCLOSED, NO SCORING POSITIVE  [${u.engine}] ${u.unit} — ${u.reason.slice(0, 140)}…`);
// GitLab #1090: a TWIN_BACKLOG row is legitimate only with a reason, so the reason is printed beside
// the count rather than left to the source; the falsifier is the command that retires the row.
for (const r of TWIN_BACKLOG_REASONS) console.log(`  TWINLESS, REASON RECORDED  [${r.engine}] ${r.unit} — ${r.reason.slice(0, 140)}… (falsifier: ${r.falsifier})`);

// #1414 — the BOUND of the line above, printed beside it rather than left to be inferred. The gate
// enumerates `harvey-*` semgrep rules and nothing else, while `precisionTier: "high"` is also set by
// AST detectors, the secret scanners, the dependency/licence checks and third-party semgrep packs.
// Stating the covered share as a measured fraction is the difference between a bound and a belief.
const coverage = freeCountCoverage(findings, harveySemgrepRules(), pairings);
console.log(
  `FREE-COUNT COVERAGE OF THAT GATE (#1414): ${coverage.coveredByPairingGate}/${coverage.highTier} high-tier findings on this run come from an enumerated harvey-* rule; ` +
    `${coverage.outsidePairingGate} (${((coverage.outsidePairingGate / coverage.highTier) * 100).toFixed(1)}%) come from detectors it does not enumerate and therefore does not validate — ${coverage.outsideTaxonomies.slice(0, 6).join("; ")}${coverage.outsideTaxonomies.length > 6 ? `; +${coverage.outsideTaxonomies.length - 6} more` : ""}`,
);
for (const e of coverage.byEngine) {
  console.log(`  UNPAIRED-BY-ENGINE (#1676): ${String(e.findings).padStart(3)} finding(s) / ${e.taxonomies} taxonomy(ies) — ${e.engine}`);
}
console.log(
  `PER-RULE FREE-COUNT GATE, prototyped and measured (#1414): a free count gated on VALIDATION STATUS rather than the self-declared precisionTier tag would withhold ${coverage.droppedByPerRuleGate.length} finding(s) today` +
    `${coverage.droppedByPerRuleGate.length ? `: ${coverage.droppedByPerRuleGate.join(", ")}` : " — zero, and zero by construction, because the pairing gate above fails `pnpm verify` on an unpaired rule so one cannot reach `main`"}`,
);

// #1509's second-order defect: this gate rides in a planner-assigned heavy runner, so a selection or
// condition bug could retire the repo's scored recall gate in complete silence — the shape #1301
// found when it ran in no workflow at all. Its receipt is required by the same matrix row. Emitted
// before the verdict: reaching the measuring phase is true of a failing gate too.
recordMeasured("calibration-gate", scoredCorpus.length, "corpus entries scored against a real mechanical scan");

const gatePass = graduationBroken.length === 0 && misplacedNeighbours.length === 0 && graduationControl.ok && neighbourControl.ok && unkeyed.length === 0 && exemptionErrors.length === 0 && unpaired.length === 0 && newTwinless.length === 0 && staleTwinBacklog.length === 0 && parityControl.ok && parity.stale.length === 0 && selfMatching.length === 0 && undeclaredShapes.length === 0 && negFps.length === 0 && staleAlarms.length === 0 && knipFailures.length === 0 && m1TaggedMisses.length === 0 && m1TaggedFps.length === 0 && negReviewDrift.length === 0 && recallMisses.length === 0 && noRuleBroken.length === 0 && gitHistoryGate.pass && parityThin.length === 0 && heuristic.ok && m6.ok && severityMismatches.length === 0 && severityControl.ok && reviewRatchetControl.ok && reviewRecallControl.ok;
if (!gatePass) {
  if (mustCatchMisses.length) console.log(`\nGATE FAIL — soundness positive not caught (#1248): ${mustCatchMisses.map((r) => r.id).join(", ")}. These rows are adversarial fixtures planted to prove a sanitizer's exclusions still work, not review-recall aspirations — a miss means a guard was widened into clearing a live bug, never "we don't catch that yet".`);
  if (reviewMisses.length) console.log(`\nGATE FAIL — review-tier positives not caught by any rule (#1628): ${reviewMisses.map((r) => r.id).join(", ")}. A review-tier row is a claim that this class IS detected, at review confidence; the tier for a gap we accept is \`expectedTier: "none"\` with a gapKind. Re-tier the row with its tracking issue, or restore the detection.`);
  if (!m6.ok) console.log(`\nGATE FAIL — M6 indicator corpus (#1371): ${m6.uncovered.length ? `${m6.uncovered.length} declared indicator class(es) with no positive row (${m6.uncovered.join(", ")}); ` : ""}${m6.rows.filter((r) => !r.pass || r.severityMismatch).map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (unpaired.length) console.log(`\nGATE FAIL — unvalidated detector (#1301/#1676): ${unpaired.map((p) => `${p.rule} [${p.engine}] (${p.unpaired})`).join(", ")}. A detector with no corpus positive can enter a client's free count and grade with no evidence it works.`);
  if (newTwinless.length) console.log(`\nGATE FAIL — new twinless detector (#1676): ${newTwinless.map((p) => `${p.rule} [${p.engine}]`).join(", ")}. Nothing shows it staying silent on the benign form of what it flags. Add a benign twin fixture; TWIN_BACKLOG is a shrinking record of the pre-existing ones, not a place to park a new one.`);
  if (staleTwinBacklog.length) console.log(`\nGATE FAIL — stale TWIN_BACKLOG row (#1676): ${staleTwinBacklog.join(", ")} now HAVE a benign twin. Delete the row — a backlog that never shrinks is a list, not a ratchet.`);
  if (unkeyed.length) console.log(`\nGATE FAIL — unkeyed positive (#1388): ${unkeyed.map((e) => e.id).join(", ")} — a positive with no \`match\` list accepts every finding at its own location, so the detection it exists to score can go silent while the row stays green. Give it a key from the taxonomy vocabulary of the finding it scores.`);
  if (selfMatching.length) console.log(`\nGATE FAIL — corpus self-match (#1355/#1560): ${selfMatching.map((r) => r.id).join(", ")} — a key that is a substring of its own location scores every finding on that fixture`);
  if (undeclaredShapes.length) console.log(`\nGATE FAIL — unregistered match-keyed corpus (#1560): ${undeclaredShapes.join(", ")} declare(s) a \`match: string[]\` answer-key field, so it carries location+keyword rows this sweep never reads. Register it in src/scan/match-keyed-corpora.ts — that is how SemanticEntry stayed unswept while the rule read as repo-wide.`);
  if (m1TaggedMisses.length || m1TaggedFps.length) console.log(`\nGATE FAIL — explicitly M1- or M11-tagged rows (#1447): ${[...m1TaggedMisses, ...m1TaggedFps].map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (knipFailures.length) console.log(`\nGATE FAIL — M5 knip rows (#1448): ${knipFailures.map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (negFps.length) console.log(`\nGATE FAIL — free-count false positives: ${negFps.map((r) => r.id).join(", ")}`);
  if (staleAlarms.length) console.log(`GATE FAIL — stale known-false-alarm record (GitLab #2002): ${staleAlarms.map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (negReviewDrift.length) console.log(`GATE FAIL — review-tier regression on planted negatives (#1344): ${negReviewDrift.map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (!heuristic.ok) console.log(`GATE FAIL — M1/M5/M7/M8 heuristic precision corpus (#823): ${heuristic.rows.filter((r) => !r.pass).map((r) => r.id).join(", ")} — run tools/harvey-tsx src/cli/validate-precision.ts`);
  if (highMisses.length) console.log(`GATE FAIL — high-tier positives not caught: ${highMisses.map((r) => r.id).join(", ")}`);
  if (noRuleBroken.length) console.log(`GATE FAIL — a mechanical rule now fires on a by-design no-rule gap (re-tier it): ${noRuleBroken.map((r) => r.id).join(", ")}`);
  if (graduationBroken.length) console.log(`GATE FAIL — graduation guard (#1677): ${graduationBroken.map((r) => `${r.id} — ${r.detail}`).join(" | ")}`);
  if (misplacedNeighbours.length) console.log(`GATE FAIL — neighbourTaxonomies declared where nothing reads it (#1677): ${misplacedNeighbours.map((e) => e.id).join(", ")}. The field scopes a \`none\` row's graduation guard; on any other row it is a claim with no venue.`);
  if (!graduationControl.ok) console.log(`GATE FAIL — the #1677 graduation guard's forward control did not fire: ${graduationControl.detail} — a rule could graduate onto a recorded gap unseen`);
  if (!neighbourControl.ok) console.log(`GATE FAIL — the #1677 graduation guard's exclusion control did not fire: ${neighbourControl.detail} — either the guard fails on everything, or the neighbour exclusion is inert`);
  if (!gitHistoryGate.pass) console.log("GATE FAIL — git-history secret gate (#129) did not pass, see detail above");
  if (parityThin.length) console.log(`GATE FAIL — parity minimum (#427/#1314): ${parityThin.map((c) => `${c.module} has ${c.missing}`).join(", ")}. Add fixtures, or add a PARITY_EXEMPTIONS row naming the gate that covers the module instead.`);
  if (parity.stale.length) console.log(`GATE FAIL — stale parity exemption (#1314): ${parity.stale.join(", ")} now meet the minimum on real fixtures; the exemption is a claim that they cannot, and it is no longer true`);
  for (const e of exemptionErrors) console.log(`GATE FAIL — malformed parity exemption (#1454) ${e.module}:\n${e.errors.map((x) => `      • ${x}`).join("\n")}`);
  if (!parityControl.ok) console.log(`GATE FAIL — the #1314 parity negative control did not fire: ${parityControl.detail} — a module's fixtures could be deleted without the gate noticing`);
  if (severityMismatches.length) console.log(`GATE FAIL — delivered severity != answer key (#1157): ${severityMismatches.map((r) => `${r.id} (expected ${r.expectedSeverity}, got ${r.deliveredSeverities?.join("/") || "none"})`).join(", ")}`);
  if (!reviewRatchetControl.ok) console.log(`GATE FAIL — the #1344 review-tier ratchet did not fire on its negative control: ${reviewRatchetControl.detail} — a widened rule could light up a planted negative unseen again`);
  if (!reviewRecallControl.ok) console.log(`GATE FAIL — the #1628 review-tier recall gate did not fire on its negative control: ${reviewRecallControl.detail} — a review-tier detector could go dark and this gate would still print PASS, which is the state #1628 found`);
  if (!severityControl.ok) console.log(`GATE FAIL — severity-correctness negative control did not fire (#1157): ${severityControl.detail} — the check is not proven able to fail`);
  // #1765, LAST so it reports only what the branches above left unnamed: the verdict gates on the
  // whole of recallMisses while those branches cover three subsets of it, so a miss outside all
  // three used to exit 1 having printed nothing at all.
  const unnamedMisses = unnamedRecallMisses(recallMisses, [mustCatchMisses, reviewMisses, highMisses]);
  if (unnamedMisses.length) {
    console.log(
      `\nGATE FAIL — recall miss with no tier-specific branch above (#1765): ` +
        `${unnamedMisses.map((r) => `${r.id} (expectedTier ${r.expectedTier ?? "unset"}) — ${r.detail}`).join("; ")}. ` +
        `A positive with no tier, or one carrying a live tier this run did score, fails the gate through ` +
        `fatalRecallMisses but belongs to none of the printed subsets. Give the row an expectedTier, or add the ` +
        `branch its tier deserves.`,
    );
  }
  process.exit(1);
}
console.log(`\nGATE PASS — no free-count false positives${knownFalseAlarms.length > 0 ? ` beyond ${knownFalseAlarms.length} operator-accepted known false alarm(s) (${knownFalseAlarms.map((r) => r.id).join(", ")}), counted as not cleared` : ""}; every high-tier rule fired on its positive; every annotated severity delivered as rated.`);
