// Module/tier effectiveness result (#1167). Emits the versioned M1–M10 × tier artifact that
// src/effectiveness-result.ts computes — scored rows with their confusion matrices and input
// digests, venue-delegated rows with their population, not-assessed rows with their recorded
// reason — and exits 1 when any ratchet in validateEffectivenessResult fires.
//
//   tools/harvey-tsx src/cli/effectiveness-result.ts                 # human-readable table
//   tools/harvey-tsx src/cli/effectiveness-result.ts --json          # the artifact, for delivery work (#1168) to consume
//   tools/harvey-tsx src/cli/effectiveness-result.ts --revision <sha> # bind the measurement to a source revision explicitly
//
// Exit code: 0 clean; 1 a ratchet fired (a dark positive, a noisy twin, a missing tier, a stale
// substitute, a vanished venue); 2 bad flags.

import "./sync-stdio.js";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arg, assertKnownFlags } from "./args.js";
import { buildEffectivenessResult, formatEffectivenessCells, serializeEffectivenessResult, type EffectivenessObservation, type ScoredObservation } from "../effectiveness-result.js";
import { readSourceRevision } from "../source-revision.js";
import { formatMetrics } from "../scan/detection-metrics.js";

const FLAGS = ["--json", "--revision"] as const;
assertKnownFlags(FLAGS);
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

const sourceRevision = arg("--revision") ?? process.env.CI_COMMIT_SHA ?? readSourceRevision(repoRoot);
const result = buildEffectivenessResult({ root: repoRoot, ...(sourceRevision ? { sourceRevision } : {}) });

if (process.argv.includes("--json")) {
  process.stdout.write(serializeEffectivenessResult(result));
  process.exit(result.ok ? 0 : 1);
}

const unpairedReason = (o: ScoredObservation): string => {
  if (o.population.positives > 0 && o.population.negatives > 0) return "";
  const reason = o.pairing.unpaired;
  const unmeasured = o.population.negatives === 0 ? "PRECISION" : "PRECISION AND RECALL";
  if (!reason) return `\n                WHY ${unmeasured} IS NOT MEASURED: no reason is recorded on this row`;
  return `\n                WHY ${unmeasured} IS NOT MEASURED [${reason.kind.toUpperCase()}]: ${reason.claim}\n                PROVENANCE: ${reason.provenance}${reason.falsifier ? `\n                FALSIFIER (exits 0 when this is no longer true): ${reason.falsifier}` : ""}`;
};

const line = (o: EffectivenessObservation): string => {
  switch (o.state) {
    case "scored":
      return `  SCORED        ${o.id}\n                ${formatMetrics(o.confusion)}${o.population.liveNotScored ? ` | ${o.population.liveNotScored} live-tier row(s) listed, not scored here` : ""}${o.population.noRuleGaps ? ` | ${o.population.noRuleGaps} recorded no-rule gap(s) held` : ""}${unpairedReason(o)}\n                ${o.observation}\n                tool: ${o.provenance.tool}\n                inputs: ${o.provenance.inputs.map((i) => `${i.path}@${i.sha256.slice(0, 12)}`).join(", ")}${o.problems.length ? `\n                PROBLEMS: ${o.problems.join(" | ")}` : ""}`;
    case "scored-by-venue":
      return `  BY VENUE      ${o.id}\n                ${o.population.positives} positive(s) + ${o.population.negatives} negative(s) — verdict belongs to ${o.venue.invokes}\n                RUNS: ${o.venue.cadence}\n                ${o.observation}`;
    case "not-assessed":
      return `  NOT ASSESSED  ${o.id} [${o.reason.kind.toUpperCase()}]\n                ${o.reason.claim}\n                PROVENANCE: ${o.reason.provenance}${o.reason.falsifier ? `\n                FALSIFIER (exits 0 when this is no longer true): ${o.reason.falsifier}` : ""}${o.reason.owner ? `\n                RULED BY: ${o.reason.owner} — ${o.reason.decision}` : ""}${o.substituteGates.map((g) => `\n                SUBSTITUTE GATE: ${g.what}\n                  RUNS: ${g.cadence}`).join("")}\n                population: ${o.population.producers} producer(s), ${o.population.positives} positive / ${o.population.negatives} negative answer-key row(s)${o.problems.length ? `\n                PROBLEMS: ${o.problems.join(" | ")}` : ""}`;
    case "not-applicable":
      return `  N/A           ${o.id} — ${o.reason}`;
  }
};

console.log(`Effectiveness result — schema ${result.schema}, measured ${result.measuredAt}, revision ${result.sourceRevision ?? "(not resolved)"}`);
console.log(`Denominator: ${result.denominator.trueFindingProducers} true-finding producers of ${result.denominator.producers} registered bindings; ${result.denominator.corpusRows} answer-key rows; ${result.denominator.modules} modules × ${result.denominator.tiers} tiers = ${result.cells.length} cells\n`);
console.log("Per module, per tier (producer count in parentheses):");
for (const l of formatEffectivenessCells(result)) console.log(`  ${l}`);
for (const module of [...new Set(result.observations.map((o) => o.module))]) {
  console.log(`\n${module}`);
  for (const o of result.observations.filter((o) => o.module === module)) console.log(line(o));
}
console.log(
  "\nCorpus numbers, not field numbers: every scored row scores one planted instance per class and one benign lookalike per catalogued FP shape, so a rate here is a property of the answer key, not of a real repository. A row's denominator is beside its rate on purpose.",
);
if (!result.ok) {
  console.log(`\nRESULT FAIL — ${result.problems.length} problem(s):`);
  for (const p of result.problems) console.log(`  • ${p}`);
  process.exit(1);
}
console.log(`\nRESULT OK — every populated module/tier cell carries a scored, venue-delegated, or not-assessed row; no ratchet fired.`);
