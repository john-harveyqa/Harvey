// Module census (GitLab #1120): how many answer-key rows each of the ten modules stands on. Purely
// counts the corpus it is handed — says nothing about what any gate runs — so the parity verdict and
// the effectiveness result read the same seeded-from-AUDIT_MODULES table.

import type { CorpusEntry } from "./types.js";
import { AUDIT_MODULES, isLiveTier } from "./constants.js";

// A module whose entries omit `module` is the original M1 mechanical-scan corpus (base+secrets+
// b2–b16+…). Everything else carries an explicit M3/M4/M5/M7/M8/M9/M10 label.
function moduleOf(entry: CorpusEntry): string {
  return entry.module ?? "M1";
}

export interface ModuleCensusRow {
  module: string;
  positivesStatic: number; // static positives (excludes the live tiers)
  positivesConnected: number; // live-tier positives (local/connected — scored by validate-connected)
  negatives: number;
}

// Per-module fixture census over the corpus, so a blended recall count can never imply uniform
// coverage: a module standing on 1 positive is visibly thin here rather than averaged into the
// M1-dominated total (#341). Purely counts the answer key — says nothing about what any gate runs.
export function moduleCensus(corpus: readonly CorpusEntry[]): ModuleCensusRow[] {
  const rows = new Map<string, ModuleCensusRow>(
    AUDIT_MODULES.map((m) => [m, { module: m, positivesStatic: 0, positivesConnected: 0, negatives: 0 }]),
  );
  for (const e of corpus) {
    const m = moduleOf(e);
    const row = rows.get(m) ?? { module: m, positivesStatic: 0, positivesConnected: 0, negatives: 0 };
    if (e.kind === "negative") row.negatives++;
    else if (isLiveTier(e.expectedTier)) row.positivesConnected++;
    else row.positivesStatic++;
    rows.set(m, row);
  }
  const numOf = (m: string) => Number(m.replace(/^M/, "")) || 0;
  return [...rows.values()].sort((a, b) => numOf(a.module) - numOf(b.module));
}
