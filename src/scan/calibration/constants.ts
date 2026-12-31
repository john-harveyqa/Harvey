// Calibration vocabulary shared by more than one leaf of src/scan/calibration/ (GitLab #1120). Each
// name is declared exactly once, here: scoring and the module census both need `isLiveTier`, the
// census and the parity verdict both need `AUDIT_MODULES`, and neither pair may import the other.
// architecture.test.ts holds the single-declaration rule.

import type { CorpusEntry, LiveTier } from "./types.js";

// The live venues a corpus row can need a running stack for. See LiveTier in types.ts for what each
// one can answer.
export const LIVE_TIERS: readonly LiveTier[] = ["local", "connected", "hosted"];

export function isLiveTier(tier: CorpusEntry["expectedTier"]): tier is LiveTier {
  return tier === "local" || tier === "connected" || tier === "hosted";
}

// The modules the deliverable is sold on (eleven since GitLab #3499). The census is seeded from this list, not from what
// the corpus happens to contain (#1314): a module with zero entries used to emit no row at all, so
// the parity minimum computed over the census could not see it — M2 and M6 had zero fixtures each
// while the gate printed "all modules meet it". An absent row never appears in a tally.
export const AUDIT_MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10", "M11"] as const;

// PARITY MINIMUM (#427, made exhaustive by #1314). Every module carries >= MIN_POSITIVES_PER_MODULE
// positive fixtures (static + connected) and >= MIN_NEGATIVES_PER_MODULE boundary negative.
// Rationale: a single positive fails only on a TOTAL outage (its module's recall drops to 0); two
// positives exercising DISTINCT rule surfaces let a PARTIAL regression — one shape breaks while
// another still fires — show up as a drop. 2 is the floor at which partial and total become
// distinguishable. This enforces the fixtures EXIST; the partial-regression detection itself lives
// in each module's own suite.
//
// #1314 also enforces the negative half. #427's comment claimed every module's positives were "each
// paired with >= 1 boundary negative" and only ever counted positives; the per-positive pairing it
// describes is not representable in the answer key, so what is ENFORCED is the per-module floor
// below — stated in the enforced form rather than the aspirational one.
export const MIN_POSITIVES_PER_MODULE = 2;
export const MIN_NEGATIVES_PER_MODULE = 1;
