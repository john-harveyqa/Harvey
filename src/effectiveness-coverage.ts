// Which registered detectors the effectiveness result scores, and which it does not (GitLab #3420).
//
// A cell of the result (module × tier) used to say "scored" as soon as one row in it was scored, whatever
// number of detectors is registered there. This module answers the question the cell is read for: of the
// true-finding producers registered here, which had a finding of theirs satisfy a planted example?
//
// SCORED IS DERIVED. The evidence is the findings that satisfied passing positive rows, exactly as the
// scorers used them, and each finding is attributed to the producer whose registered finding family it
// carries. Nothing here lists a producer as scored by hand. A venue whose findings this result does not hold is
// credited through the inventory's link between its answer-key rows and the producers
// (src/effectiveness-registry.ts#familyGateLinks), or, when it is a test file, through the
// producer entry point its own source calls.
//
// NOT SCORED NEEDS A REASON. Every (producer, finding family) that no evidence reaches must have an entry in
// src/effectiveness-unscored.ts, written for that producer. One without an entry is a problem that names the
// producer, and so is an entry whose producer is scored after all.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { exemptionCadenceProblems, familyIdentity, patternMatches } from "./effectiveness-registry.js";
import { PRODUCER_TIERS, type EffectivenessExemption, type ProducerFindingFamily, type ProducerTier, type ProductionProducerBinding } from "./effectiveness-schema.js";
import { UNSCORED_PRODUCERS, unscoredFalsifier, type UnscoredProducer } from "./effectiveness-unscored.js";
import type { Finding } from "./findings.js";
import { SCORED_GATES, type ScoredGate } from "./scored-gates.js";

/** A finding that satisfied a passing positive row. */
export interface ScoredEvidence {
  readonly rowId: string;
  readonly finding: Pick<Finding, "id" | "taxonomy">;
}

/** One finding family an observation's rows score, and the rows that do. */
export interface FamilyCredit {
  readonly producerId: string;
  readonly familyId: string;
  readonly rowIds: readonly string[];
}

/** One entry of what a cell does not score: a whole detector, or the finding families of one that no row reaches. */
interface UnscoredCoverage {
  readonly producerId: string;
  /** False when other finding families of the same producer are scored at this tier. */
  readonly whole: boolean;
  /** The taxonomies not scored. */
  readonly families: readonly string[];
  /** The detector, or the part of it, in the client report's words. */
  readonly name: string;
  /** Why it is not scored, in the client report's words. */
  readonly why: string;
  readonly reason: { readonly kind: "empirical" | "structural"; readonly claim: string; readonly provenance: string; readonly falsifier: string };
}

export interface CellCoverage {
  readonly registered: number;
  /** Producers with at least one finding family that a planted example scores. */
  readonly scored: number;
  /** Of those, the ones with another finding family that none does. */
  readonly inPart: number;
  readonly unscored: readonly UnscoredCoverage[];
}

type CreditedObservation = { readonly tier: ProducerTier; readonly credits?: readonly FamilyCredit[] };

const byText = (a: string, b: string): number => a.localeCompare(b);
const isDetector = (binding: ProductionProducerBinding): boolean => binding.populationClass === "true-finding-producer";
/** The finding families of a producer that are detections in this module; its coverage notices are not scored as detections. */
const detectionFamilies = (binding: ProductionProducerBinding, module: AuditModule): ProducerFindingFamily[] =>
  binding.findingFamilies.filter((entry) => entry.module === module && entry.kind === "finding");

const ID_HEAD = /["'`]([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-?)(?=["'`]|\$\{)/g;
const idHeads = (text: string): string[] => [...new Set([...text.matchAll(ID_HEAD)].map((m) => m[1]!).filter((head) => head.includes("-")))];

/** The source of one exported function or constant: from its declaration to the first closing brace in column one. */
function exportBody(text: string, symbol: string): string {
  const start = text.search(new RegExp(`^export (?:async )?(?:function|const) ${symbol.replace(/[^\w$]/g, "")}\\b`, "m"));
  if (start < 0) return "";
  const end = text.indexOf("\n}", start);
  return text.slice(start, end < 0 ? undefined : end);
}

/** Semgrep reports a local rule under its config path; the registry names the rule alone. */
const ruleTaxonomy = (taxonomy: string): string => taxonomy.replace(/^src\.scan\.rules\.semgrep\./, "");

/**
 * Attributes findings to the registered producers: a finding belongs to a family whose taxonomy it carries. The id
 * then settles which producer, because several share a taxonomy ("Known-vulnerable dependency") and many declare no id
 * pattern (`@runtime-id`):
 *   1. families whose own id pattern the id matches, or that declare none; else every family with the taxonomy (a
 *      scorer that builds its findings one at a time numbers them its own way);
 *   2. of those, the producer whose source spells the longest head of the id (`SB-RLS-POLICY-`), read from the
 *      implementation file (a helper may build the id) and then, between producers of one file, from the entry
 *      point's own body.
 * A finding that still fits two producers credits neither: crediting both would call a detector scored on another
 * one's evidence.
 */
export function findingAttributor(root: string, bindings: readonly ProductionProducerBinding[]): (finding: Pick<Finding, "id" | "taxonomy">) => { readonly producerId: string; readonly familyId: string } | undefined {
  const texts = new Map<string, string>();
  const textOf = (file: string): string => {
    if (!texts.has(file)) texts.set(file, existsSync(join(root, file)) ? readFileSync(join(root, file), "utf8") : "");
    return texts.get(file)!;
  };
  const heads = new Map<string, readonly string[]>();
  const headsOf = (key: string, text: () => string): readonly string[] => {
    if (!heads.has(key)) heads.set(key, idHeads(text()));
    return heads.get(key)!;
  };
  const longest = (id: string, from: readonly string[]): number => Math.max(0, ...from.filter((head) => id.startsWith(head)).map((head) => head.length));
  const inBody = (b: ProductionProducerBinding, id: string): number => longest(id, b.implementations.flatMap((i) => headsOf(`${i.file}#${i.symbol}`, () => exportBody(textOf(i.file), i.symbol))));
  const inFile = (b: ProductionProducerBinding, id: string): number => longest(id, b.implementations.flatMap((i) => headsOf(i.file, () => textOf(i.file))));

  const families = bindings.filter((b) => b.populationClass === "true-finding-producer")
    .flatMap((binding) => binding.findingFamilies.filter((entry) => entry.kind === "finding").map((entry) => ({ binding, entry })));
  return (finding) => {
    const taxonomy = ruleTaxonomy(finding.taxonomy);
    const carrying = families.filter(({ entry }) => patternMatches(entry.taxonomyPattern, taxonomy));
    const byId = carrying.filter(({ binding, entry }) => entry.idPattern.startsWith("@") || binding.id.startsWith("semgrep:") || patternMatches(entry.idPattern, finding.id));
    let candidates = byId.length > 0 ? byId : carrying;
    for (const measure of [inFile, inBody]) {
      const producers = [...new Set(candidates.map((c) => c.binding))];
      if (producers.length < 2) break;
      const lengths = producers.map((b) => measure(b, finding.id));
      const best = Math.max(...lengths);
      if (best > 0) candidates = candidates.filter((c) => lengths[producers.indexOf(c.binding)] === best);
    }
    if (new Set(candidates.map((c) => c.binding)).size !== 1) return undefined;
    const { binding, entry } = candidates[0]!;
    return { producerId: binding.id, familyId: familyIdentity(binding.id, entry) };
  };
}

/**
 * The families the evidence scores. A row two producers both satisfy scores neither: it stays green when either
 * one goes dark, so it is no evidence about one of them.
 */
export function familyCredits(evidence: readonly ScoredEvidence[], attribute: ReturnType<typeof findingAttributor>): FamilyCredit[] {
  const byRow = new Map<string, Map<string, string>>();
  for (const { rowId, finding } of evidence) {
    const owner = attribute(finding);
    const owners = byRow.get(rowId) ?? new Map<string, string>();
    owners.set(owner?.familyId ?? `unattributed::${finding.taxonomy}`, owner?.producerId ?? "");
    byRow.set(rowId, owners);
  }
  const credits = new Map<string, { producerId: string; rowIds: string[] }>();
  for (const [rowId, owners] of byRow) {
    if (new Set(owners.values()).size !== 1) continue;
    for (const [familyId, producerId] of owners) {
      if (!producerId) continue;
      const credit = credits.get(familyId) ?? { producerId, rowIds: [] };
      credit.rowIds.push(rowId);
      credits.set(familyId, credit);
    }
  }
  return [...credits].map(([familyId, credit]) => ({ familyId, producerId: credit.producerId, rowIds: credit.rowIds.sort(byText) })).sort((a, b) => byText(a.familyId, b.familyId));
}

/** The families scored at each tier. A credit speaks for the tier its rows were scored at and for no other. */
function scoredFamilies(observations: readonly CreditedObservation[]): (tier: ProducerTier) => ReadonlySet<string> {
  const byTier = new Map(PRODUCER_TIERS.map((tier) => [tier, new Set(observations.filter((o) => o.tier === tier).flatMap((o) => (o.credits ?? []).map((c) => c.familyId)))]));
  return (tier) => byTier.get(tier)!;
}

const speaksFor = (entry: UnscoredProducer, producerId: string, tier: ProducerTier, taxonomy: string): boolean =>
  entry.producerId === producerId && (entry.tiers?.includes(tier) ?? true) && (entry.families?.includes(taxonomy) ?? true);

/** What one cell scores of the detectors registered there, and what it does not, each with the reason written for it. */
export function cellCoverage(bindings: readonly ProductionProducerBinding[], observations: readonly CreditedObservation[], module: AuditModule, tier: ProducerTier, reasons: readonly UnscoredProducer[] = UNSCORED_PRODUCERS): CellCoverage {
  const scored = scoredFamilies(observations)(tier);
  const here = bindings.filter((b) => isDetector(b) && b.modules.includes(module) && b.tiers.includes(tier)).sort((a, b) => byText(a.id, b.id));
  let scoredProducers = 0;
  let inPart = 0;
  const unscored: UnscoredCoverage[] = [];
  for (const binding of here) {
    const families = detectionFamilies(binding, module);
    const missing = families.filter((entry) => !scored.has(familyIdentity(binding.id, entry))).map((entry) => entry.taxonomyPattern).sort(byText);
    const whole = missing.length === families.length;
    if (missing.length < families.length) scoredProducers++;
    if (missing.length > 0 && !whole) inPart++;
    const byReason = new Map<UnscoredProducer | undefined, string[]>();
    for (const taxonomy of missing) {
      const entry = reasons.find((candidate) => speaksFor(candidate, binding.id, tier, taxonomy));
      byReason.set(entry, [...(byReason.get(entry) ?? []), taxonomy]);
    }
    for (const [entry, taxonomies] of byReason) {
      unscored.push({
        producerId: binding.id, whole, families: taxonomies,
        name: entry?.name ?? "", why: entry?.why ?? "",
        reason: { kind: entry?.kind ?? "structural", claim: entry?.claim ?? "", provenance: entry?.provenance ?? "", falsifier: entry ? unscoredFalsifier(entry, tier) : "" },
      });
    }
  }
  return { registered: here.length, scored: scoredProducers, inPart, unscored };
}

/**
 * Everything wrong between the registered detectors, the evidence and the written reasons: a detector nothing scores
 * and nobody explained, a reason whose detector is scored after all, and a reason about something not registered.
 */
export function coverageProblems(bindings: readonly ProductionProducerBinding[], observations: readonly CreditedObservation[], reasons: readonly UnscoredProducer[] = UNSCORED_PRODUCERS): string[] {
  const scored = scoredFamilies(observations);
  const problems: string[] = [];
  const used = new Set<string>();
  const detectors = bindings.filter(isDetector);
  for (const module of AUDIT_MODULES) {
    for (const binding of detectors.filter((b) => b.modules.includes(module))) {
      for (const tier of binding.tiers) {
        const silent: string[] = [];
        const written = new Set<UnscoredProducer>();
        let scoredHere = 0;
        if (detectionFamilies(binding, module).length === 0) problems.push(`${module}/${tier}: ${binding.id} is a registered detector with no finding family in ${module}, so nothing could score it there`);
        for (const { taxonomyPattern: taxonomy, ...entry } of detectionFamilies(binding, module)) {
          const isScored = scored(tier).has(familyIdentity(binding.id, { ...entry, taxonomyPattern: taxonomy }));
          const matching = reasons.filter((reason) => speaksFor(reason, binding.id, tier, taxonomy));
          if (isScored) scoredHere++;
          for (const reason of matching) written.add(reason);
          for (const reason of matching) used.add(`${reasons.indexOf(reason)}/${tier}/${reason.families ? taxonomy : ""}`);
          if (isScored && matching.length > 0) problems.push(`${module}/${tier}: ${binding.id} is recorded as not scored for "${taxonomy}" and a planted example scores it: retire the entry in src/effectiveness-unscored.ts`);
          if (!isScored && matching.length === 0) silent.push(taxonomy);
          if (matching.length > 1) problems.push(`${module}/${tier}: ${binding.id} has ${matching.length} reasons in src/effectiveness-unscored.ts for "${taxonomy}": keep one`);
        }
        if (scoredHere === 0 && written.size > 1) problems.push(`${module}/${tier}: nothing scores ${binding.id} and src/effectiveness-unscored.ts explains it in ${written.size} parts: write one reason, so the report names it once`);
        if (silent.length > 0) problems.push(`${module}/${tier}: ${binding.id} is a registered detector that no passing answer-key row scores and nobody has explained (${silent.map((t) => `"${t}"`).join(", ")}): add a planted example that scores it, or a reason for it in src/effectiveness-unscored.ts`);
      }
    }
  }
  for (const [index, reason] of reasons.entries()) {
    const binding = detectors.find((b) => b.id === reason.producerId);
    if (!binding) {
      problems.push(`src/effectiveness-unscored.ts: ${reason.producerId} is not a registered detector`);
      continue;
    }
    for (const tier of reason.tiers ?? binding.tiers) {
      for (const taxonomy of reason.families ?? [""]) {
        if (!used.has(`${index}/${tier}/${taxonomy}`)) problems.push(`src/effectiveness-unscored.ts: ${reason.producerId} registers ${taxonomy ? `no finding family "${taxonomy}"` : "nothing"} at the ${tier} tier`);
      }
    }
  }
  return problems;
}

/** Do planted examples score every finding family of this detector at this tier? The falsifier of src/effectiveness-unscored.ts. */
export function scoredProducerVerdict(cells: readonly { readonly tier: ProducerTier; readonly producerIds: readonly string[]; readonly coverage: CellCoverage }[], producerId: string, tier: string | undefined): { readonly exitCode: 0 | 1 | 127; readonly text: string } {
  const mine = cells.filter((cell) => cell.tier === tier && cell.producerIds.includes(producerId));
  if (mine.length === 0) return { exitCode: 127, text: `${producerId} is not a registered detector at the ${tier ?? "(no --tier given)"} tier` };
  const missing = mine.flatMap((cell) => cell.coverage.unscored.filter((entry) => entry.producerId === producerId));
  if (missing.length === 0) return { exitCode: 0, text: "scored" };
  return { exitCode: 1, text: missing.map((entry) => `not scored: ${entry.families.join("; ")} — ${entry.reason.claim || "no reason is written"}`).join("\n") };
}

/**
 * An inventory exemption the tree contradicts: one that says no planted example scores a family the result scores,
 * one that says the result scores a family it does not, and one that says a gate has no cadence when it has one. An
 * inventory once exempted every M3, M4 and M10 family as unscored while the result scored them, and M2 for a gate
 * said to have no cadence that ran daily (GitLab #3420).
 */
export function exemptionProblems(exemptions: readonly EffectivenessExemption[], observations: readonly CreditedObservation[], gates: readonly ScoredGate[] = SCORED_GATES): string[] {
  const scored = new Set(observations.flatMap((o) => (o.credits ?? []).map((credit) => credit.familyId)));
  return [
    ...exemptions.flatMap((exemption) => exemption.applicableFamilyIds.flatMap((familyId) =>
      exemption.claim === "unscored" && scored.has(familyId) ? [`${exemption.id}: says no planted example scores ${familyId}, and the effectiveness result scores it`]
      : exemption.claim === "scored-outside-gates" && !scored.has(familyId) ? [`${exemption.id}: says the effectiveness result scores ${familyId}, and it does not`] : [])),
    ...exemptionCadenceProblems(exemptions, gates),
  ];
}
