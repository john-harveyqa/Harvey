// Calibration validation gate (issue #61) — the composition facade. The corpus answer key — every
// planted POSITIVE that must be caught and every benign NEGATIVE that must NOT be flagged in the free
// count — is scored against a Finding[] into a coverage matrix (positive recall + negative precision
// per rule/class). The mechanical layer earns the "free count" claim only when every high-tier rule
// fires on its positive and stays silent on its negative lookalike
// (docs/design/mechanical-toolchain.md §7; targets/calibration/GROUND-TRUTH.md).
//
// Since GitLab #1120 the implementation lives in one-way leaves under ./calibration/, each owning
// one responsibility, and this file composes them:
//   types.ts          the answer-key schema (CorpusEntry, LiveTier, HeuristicEntry)
//   constants.ts      LIVE_TIERS / isLiveTier, AUDIT_MODULES, the parity minima — declared once
//   registry.ts       CORPUS, assembled in spread order from the *.entries.ts modules, and its views
//   matching.ts       which findings an entry is scored against; the `match`-key checks
//   scoring.ts        scoreEntry, the coverage matrix, fatal misses, the darkening control
//   module-census.ts  per-module fixture counts
//   cadence.ts        the substitute-gate shape and its path/cadence validation
//   parity.ts         PARITY_EXEMPTIONS, their registry validation, the parity verdict
//   format.ts         text rendering of typed results
// Leaves never import this file, the registry imports no scorer, and a scorer never imports the
// registry: every leaf takes its corpus explicitly, and ONLY this facade supplies the gated answer
// key as a default. ./calibration/architecture.test.ts reads the real import graph and holds that.
//
// Two consumers of the whole:
//   - src/scan/calibration.test.ts — UNIT tests against RECORDED scanner output (no binaries),
//     so `pnpm verify` proves the scorecard logic in binary-less CI.
//   - src/cli/validate-calibration.ts — LIVE run (`pnpm validate:calibration`) that scans the
//     real targets/calibration with the installed binaries.

import type { Finding } from "../findings.js";
import type { CorpusEntry, LiveTier } from "./calibration/types.js";
import { CORPUS } from "./calibration/registry.js";
import { corpusMatchKeyedRows as matchKeyedRowsOf, unkeyedPositives as unkeyedPositivesOf, type MatchKeyedRow } from "./calibration/matching.js";
import { buildCoverageMatrix as coverageMatrixOf, type CoverageMatrix } from "./calibration/scoring.js";
import { moduleCensus as moduleCensusOf, type ModuleCensusRow } from "./calibration/module-census.js";
import { parityVerdict as parityVerdictOf, type ParityExemption, type ParityVerdict } from "./calibration/parity.js";

export type { CorpusEntry, LiveTier } from "./calibration/types.js";
export { AUDIT_MODULES, isLiveTier, LIVE_TIERS, MIN_NEGATIVES_PER_MODULE, MIN_POSITIVES_PER_MODULE } from "./calibration/constants.js";
export { CORPUS, independentAnswerKeyRows, m1TaggedMechanicalCorpus, m11TaggedMechanicalCorpus, mechanicalCorpus } from "./calibration/registry.js";
export { relevantFindings, selfMatchingKeys, type MatchKeyedRow, type SelfMatchingKeyRow } from "./calibration/matching.js";
export { darkenEntry, fatalRecallMisses, scoreEntry, type CoverageMatrix, type MatrixRow } from "./calibration/scoring.js";
export type { CadenceVenues, SubstituteGate } from "./calibration/cadence.js";
export { parityExemptionReasons, validateParityExemptions, type ParityExemption } from "./calibration/parity.js";
export { formatSelfMatchingKeys } from "./calibration/format.js";

// The five functions below are the ones whose leaf takes the corpus explicitly. Each keeps the
// defaulted signature every consumer was written against and does nothing but pass the gated
// answer key down; a leaf reaching for CORPUS itself fails architecture.test.ts.

export function corpusMatchKeyedRows(corpus: readonly CorpusEntry[] = CORPUS): MatchKeyedRow[] {
  return matchKeyedRowsOf(corpus);
}

export function unkeyedPositives(corpus: CorpusEntry[] = CORPUS): CorpusEntry[] {
  return unkeyedPositivesOf(corpus);
}

export function moduleCensus(corpus: CorpusEntry[] = CORPUS): ModuleCensusRow[] {
  return moduleCensusOf(corpus);
}

export function parityVerdict(corpus: CorpusEntry[] = CORPUS, exemptions?: readonly ParityExemption[]): ParityVerdict {
  return parityVerdictOf(corpus, exemptions);
}

export function buildCoverageMatrix(findings: Finding[], corpus: CorpusEntry[] = CORPUS, scoredVenues?: ReadonlySet<LiveTier>): CoverageMatrix {
  return coverageMatrixOf(findings, corpus, scoredVenues);
}
