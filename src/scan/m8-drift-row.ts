// #1568: the line that delivers corpus-drift --m8's verdict, and the exit decision that turns a
// failed row into a non-zero exit. Both used to sit inline in src/cli/corpus-drift.ts, a top-level
// script that clones a pinned target and runs Stryker, so no test could reach them: replacing
// `pass: row.pass` with `pass: true` left every test green (the #1407 pattern, a guarded library
// whose consumer line is not).

import { isMutationBaseline, isNotRun, scoreMutationBaseline, type ExternalTarget } from "./external-corpus.js";
import type { M8CorpusConfig } from "./m8-corpus.js";

export interface DriftOutputRow {
  slug: string;
  check: string;
  pass: boolean;
  detail: string;
  module?: string;
}

export interface MutationRunCounts {
  mutationScore: number;
  killed: number;
  valid: number;
}

/**
 * The single "M8 mutation baseline" row for one target. `runScan` is the Stryker run: a stub in
 * tests, the install-and-mutate path in corpus-drift. A target the manifest says is not scoreable
 * gets a failing row rather than no row, so a job that measured nothing never exits 0.
 */
export async function m8DriftRow(
  target: Pick<ExternalTarget, "slug" | "m8" | "modules">,
  runScan: (config: M8CorpusConfig) => Promise<MutationRunCounts>,
): Promise<DriftOutputRow> {
  const baseline = target.modules.M8;
  if (target.m8) {
    if (!isMutationBaseline(baseline)) {
      throw new Error(`${target.slug}: has an m8 config but its M8 baseline is not a MutationBaseline — the manifest disagrees with itself about whether this target is scoreable`);
    }
    const row = scoreMutationBaseline(target.slug, baseline, await runScan(target.m8));
    return { slug: row.slug, check: "M8 mutation baseline", pass: row.pass, detail: row.detail };
  }
  return {
    slug: target.slug,
    check: "M8 mutation baseline",
    pass: false,
    detail: `NOT SCOREABLE: ${isNotRun(baseline) ? baseline.reason : "this target's M8 is scored by the source-tier pass (#224's zero-coverage finding), not by mutation testing — run it without --m8"}`,
  };
}

/** corpus-drift's exit status: 0 only when every row passed and nothing went unscored or saturated. */
export function corpusDriftExitCode(rows: readonly { pass: boolean }[], unscoredCount: number, floorBreachCount: number): 0 | 1 {
  return rows.every((row) => row.pass) && unscoredCount === 0 && floorBreachCount === 0 ? 0 : 1;
}
