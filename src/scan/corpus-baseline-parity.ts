// INTERIM, and meant to be deleted (GitLab #1119 stage 1; removal is GitLab #2078).
//
// The scorer reads its baselines from the constants in external-corpus.ts. The per-target files in
// corpus-baselines/ are the same data, schema-validated. This module is what makes "the same" a
// checked statement instead of a claim: it compares the two value for value, and it rewrites the
// files from the constants so that a baseline edited in external-corpus.ts needs one command, not
// a second hand edit. Once the constants are gone there is nothing left to compare and nothing to
// write from, and this file goes with them.

import { EXTERNAL_CORPUS, FLOOR_CLAIM_TRIAGE, FREE_TIER_EXPECTATIONS, isMutationBaseline, isNotRun, type ExternalTarget, type FreeTierExpectation } from "./external-corpus.js";
import { CORPUS_MODULE_KEYS, scorerModules, type CorpusBaselineFile } from "./corpus-baseline-schema.js";

interface Constants {
  corpus: readonly ExternalTarget[];
  freeTier: readonly FreeTierExpectation[];
  floorTriage: readonly { readonly key: string; readonly disposition: string }[];
}
const CONSTANTS: Constants = { corpus: EXTERNAL_CORPUS, freeTier: FREE_TIER_EXPECTATIONS, floorTriage: FLOOR_CLAIM_TRIAGE };

interface ParityReport {
  targets: number;
  /** Module rows compared, one per target and module either side records. */
  rows: number;
  /** Individual values compared. A report that compared nothing is not a pass. */
  values: number;
  differences: string[];
  /** Same values in another order. Not a difference today; each one is a movement in printed output the day the files are what the scorer reads. */
  reordered: string[];
}

function shown(value: unknown): string {
  const text = JSON.stringify(value) ?? "nothing";
  return text.length > 90 ? `${text.slice(0, 90)}… (${text.length} characters)` : text;
}

function freeTierOf(constants: Constants, slug: string): Record<string, unknown> | undefined {
  const expectation = constants.freeTier.find((entry) => entry.slug === slug);
  return expectation && Object.fromEntries(Object.entries(expectation).filter(([field]) => field !== "slug"));
}

/** Every place the files and the scorer's constants disagree. Key order is not a difference; any value is. */
export function corpusBaselineParity(files: ReadonlyMap<string, CorpusBaselineFile>, constants: Constants = CONSTANTS): ParityReport {
  const report: ParityReport = { targets: 0, rows: 0, values: 0, differences: [], reordered: [] };
  const same = (where: string, constant: unknown, data: unknown): void => {
    report.values++;
    if (JSON.stringify(constant) !== JSON.stringify(data)) report.differences.push(`${where}: constants ${shown(constant)}, data ${shown(data)}`);
  };
  const fields = (where: string, constant: Record<string, unknown> | undefined, data: Record<string, unknown> | undefined): void => {
    for (const field of new Set([...Object.keys(constant ?? {}), ...Object.keys(data ?? {})])) same(`${where}.${field}`, constant?.[field], data?.[field]);
  };

  for (const target of constants.corpus) {
    const file = files.get(target.slug);
    if (!file) {
      report.differences.push(`${target.slug}: no baseline file`);
      continue;
    }
    report.targets++;
    same(`${target.slug} pin`, { repo: target.repo, commit: target.commit }, file.pin);
    const { license, provenance, provenanceNote, securityVerdict, disclosureIssue } = target;
    fields(`${target.slug} target`, { license, provenance, provenanceNote, securityVerdict, disclosureIssue }, file.target);
    fields(`${target.slug} freeTier`, freeTierOf(constants, target.slug), file.freeTier);

    const constantModules: Record<string, object | undefined> = target.modules;
    const dataModules: Record<string, object | undefined> = scorerModules(file);
    const orders = [Object.keys(constantModules), Object.keys(dataModules)].map((keys) => keys.join(", "));
    if (orders[0] !== orders[1] && [...Object.keys(constantModules)].sort().join() === [...Object.keys(dataModules)].sort().join()) {
      report.reordered.push(`${target.slug}: the constants list ${orders[0]}; the files list ${orders[1]}`);
    }
    for (const module of new Set([...Object.keys(constantModules), ...Object.keys(dataModules)])) {
      report.rows++;
      fields(`${target.slug}:${module}`, constantModules[module] as Record<string, unknown> | undefined, dataModules[module] as Record<string, unknown> | undefined);
      const entry = file.modules[module as keyof typeof file.modules];
      same(
        `${target.slug}:${module} floor-claim disposition`,
        constants.floorTriage.find((triage) => triage.key === `${target.slug}:${module}`)?.disposition,
        entry?.kind === "finding-count" ? entry.floorClaimDisposition : undefined,
      );
    }
  }
  const freeTierOrders = [constants.freeTier.map((expectation) => expectation.slug), [...files.values()].filter((file) => file.freeTier).map((file) => file.slug)].map((slugs) => slugs.join(", "));
  if (freeTierOrders[0] !== freeTierOrders[1]) report.reordered.push(`free-tier expectations: the constants run ${freeTierOrders[0]}; the files run ${freeTierOrders[1]}`);
  for (const slug of files.keys()) if (!constants.corpus.some((target) => target.slug === slug)) report.differences.push(`${slug}: a baseline file for a target the constants do not list`);
  for (const expectation of constants.freeTier) if (!files.has(expectation.slug)) report.differences.push(`${expectation.slug}: a free-tier expectation with no baseline file to hold it`);
  for (const triage of constants.floorTriage) {
    const [slug, module] = triage.key.split(":");
    if (!constants.corpus.some((target) => target.slug === slug && Object.hasOwn(target.modules, module ?? ""))) report.differences.push(`${triage.key}: a floor-claim disposition for a row the constants do not list`);
  }
  return report;
}

type Entry = NonNullable<CorpusBaselineFile["modules"][keyof CorpusBaselineFile["modules"]]>;
type MeasuredOn = Extract<Entry, { kind: "finding-count" }>["measuredOn"];

// The values a run measures, as opposed to the prose and provenance recorded around them.
function measuredNumbers(row: object): string {
  return JSON.stringify(["counted", "total", "fpFloor", "mutationScore", "killed", "valid", "tolerance", "coveredScope"].map((field) => (row as Record<string, unknown>)[field]));
}

/**
 * `target`'s baseline file as the constants now state it. A row whose numbers did not move keeps the
 * measurement date already on file; a row that moved, or is new, takes `measuredOnFor`'s answer and
 * throws without one. A changed number with an unchanged date would claim an old run measured it.
 */
export function baselineFileFromConstants(
  target: ExternalTarget,
  previous: CorpusBaselineFile | undefined,
  measuredOnFor: (module: string) => MeasuredOn | undefined,
  constants: Constants = CONSTANTS,
): CorpusBaselineFile {
  const modules: CorpusBaselineFile["modules"] = {};
  for (const module of CORPUS_MODULE_KEYS) {
    const constant = target.modules[module];
    if (!constant) continue;
    if (isNotRun(constant)) {
      modules[module] = { kind: "not-assessed", reason: constant.reason, falsifier: constant.falsifier };
      continue;
    }
    const numbers = isMutationBaseline(constant)
      ? { kind: "mutation-score" as const, mutationScore: constant.mutationScore, killed: constant.killed, valid: constant.valid, ...(constant.tolerance === undefined ? {} : { tolerance: constant.tolerance }), coveredScope: constant.coveredScope }
      : { kind: "finding-count" as const, counted: constant.counted, total: constant.total, ...(constant.fpFloor ? { fpFloor: true as const } : {}) };
    const before = previous?.modules[module];
    const measuredOn = before !== undefined && before.kind !== "not-assessed" && measuredNumbers(before) === measuredNumbers(constant) ? before.measuredOn : measuredOnFor(module);
    if (measuredOn === undefined) throw new Error(`${target.slug}:${module} moved or is new, and no measurement date was given for it. Pass --measured-on <YYYY-MM-DD>, the date of the run that produced the new value; the row's note must state that date.`);
    const disposition = constants.floorTriage.find((triage) => triage.key === `${target.slug}:${module}`)?.disposition;
    modules[module] = {
      ...numbers,
      ...(disposition !== undefined && numbers.kind === "finding-count" ? { floorClaimDisposition: disposition } : {}),
      measuredOn,
      toolchain: { notRecorded: "no-stability-record" },
      note: constant.note,
    } as Entry;
  }
  const freeTier = freeTierOf(constants, target.slug) as CorpusBaselineFile["freeTier"];
  return {
    schemaVersion: 1,
    kind: "harvey-external-corpus-baselines",
    slug: target.slug,
    pin: { repo: target.repo, commit: target.commit },
    target: {
      license: target.license,
      provenance: target.provenance,
      provenanceNote: target.provenanceNote,
      securityVerdict: target.securityVerdict,
      ...(target.disclosureIssue === undefined ? {} : { disclosureIssue: target.disclosureIssue }),
    },
    ...(freeTier ? { freeTier } : {}),
    modules,
  };
}

export function serializeCorpusBaselineFile(file: CorpusBaselineFile): string {
  return `${JSON.stringify(file, null, 2)}\n`;
}
