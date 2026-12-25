// External-corpus baselines as schema-validated per-target data (GitLab #1119).
//
// One JSON file per pinned target, `corpus-baselines/<slug>.json`, holds what a MEASUREMENT
// produced: each module's expected counts with its note, the reasoned not-assessed entries, the
// target's free-tier expectation and its descriptive record. What DEFINES a scan (slug, repo,
// commit, schemaPath, m8, scanRoots, vendoredSubtrees, installationPolicy) stays in the typed
// registry: those values become git, install and scanner argv, and src/secret-spawn-policy.json
// audits them where they are. Keeping the two apart is the point: while they share a file, every
// re-measured number makes each audited row that names the file stale.
//
// THE ONLY COPY (GitLab #2078). external-corpus.ts builds EXTERNAL_CORPUS, FREE_TIER_EXPECTATIONS and
// FLOOR_CLAIM_TRIAGE from these files when it loads, through loadCorpusBaselines and scorerModules
// below, so every importer of the corpus stops at start on a missing, malformed or wrong-pin file.
// The constants the files were first held equal to are gone, and so is the parity module that
// compared the two.
//
// What "stale" means to this loader: a file measured against a pin the registry no longer names, a
// measurement dated after today (where the caller passes today), and a date the row's note does
// not state. An OLD date is not refused: a baseline holds for its pin until a run moves it, and the
// date says when that was last confirmed. Re-measurement cadence belongs to the drift job.
//
// Shape decisions, each with the alternative it was chosen over:
//   - One file per target, discovered from the directory. Not one corpus-wide file (every
//     re-measure of any target would meet in it, which is the monolith again). Not TypeScript data
//     modules: an empty or half-written module fails inside the module loader instead of in a
//     check this file owns, the import list is a second hand-kept registry, and nothing but
//     TypeScript can read them.
//   - The pin is BOUND here, not moved here. A file records the tree its numbers were measured
//     against and the loader refuses a file whose pin is not the registry's, so a pin bump does
//     not carry the old tree's baselines along.
//   - `kind` names the row's shape. The scorers' record types tell a count from a mutation score
//     from a not-run by which fields happen to be present, which accepts a row carrying the fields
//     of two; the file says which it is.
//   - `measuredOn` and `toolchain` are required, and each may be a REASONED absence instead of a
//     blank. `toolchain` has no recorded form yet: the record it would name is GitLab #1165's to
//     define, and the three scanner revisions the notes state in full are GitHub-era branch
//     commits that are not reachable from main (MEASURED 2026-11-21), so writing them down as
//     references would mint dangling ones.
//   - Floors (GitLab #1068, the saturated-floor adjudication): no new state. Every adjudicated row
//     ended as a flagged floor or as an ordinary baseline, and a retired floor scores exactly like
//     the second. What the adjudication added is the reason an unflagged row's note still speaks
//     of a floor, and that reason is row data (`floorClaimDisposition`). A saturated floor (flagged,
//     with a counted row) still fails `fpFloorViolations`; the schema adds no state it could rest in.
//   - Not in version 1: the one row-level baseline (GHOSTFOLIO_M7_NEST_IMPORT_CHAIN_BASELINE). It
//     is a single instance whose fields exist for one bespoke scorer; a schema drawn from one
//     instance would be a guess.

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DIRECTORY_ENTRY_LIMIT, readNamesBounded } from "../fs-walk.js";
import { SCHEDULED_ONLY_MODULES } from "./corpus-module-classification.js";
import type { ExternalTarget, FreeTierExpectation, ModuleBaseline, ModuleNotRun, MutationBaseline, Provenance } from "./corpus-records.js";

export const CORPUS_BASELINE_DIR = resolve(import.meta.dirname, "corpus-baselines");
const KIND = "harvey-external-corpus-baselines";

type ModuleKey = keyof ExternalTarget["modules"];
// A Record rather than an array, so a module key added to or dropped from ExternalTarget stops
// compiling here instead of loading as an unknown or missing module. Insertion order is the order
// every loaded target lists its modules in, whatever order its file uses.
const MODULE_KEYS: Record<ModuleKey, true> = {
  "M1-boundary": true, "M1-bola-owner": true, "M1-job-tenant-scope": true, M4: true, "M4-diverged": true, "M5-knip": true, "M5-slop": true, "M6-indicator": true,
  M7: true, M8: true, "M8-intent": true, M9: true, M10: true,
};
export const CORPUS_MODULE_KEYS = Object.keys(MODULE_KEYS) as ModuleKey[];

const PROVENANCES: readonly Provenance[] = ["professional", "ai-assisted", "ai-generated", "unclear"];
const LOUD_CHANNELS: readonly NonNullable<FreeTierExpectation["mustBeLoud"]>[] = ["graded", "indicator", "either"];

/** Why a required provenance field carries no value. A code, so one sentence is not repeated on 160 rows. */
const NOT_RECORDED = {
  "undated-note": "The note records this measurement without a date, and none is inferred from commit history.",
  "no-stability-record": "No versioned stability-evidence record exists to reference yet (GitLab #1165). The scanner source behind a row is the commit that recorded it; runner, runtime and tool versions are stated only where the note states them.",
} as const;

interface Measurement {
  /** The latest date on which the note records a run measuring or re-confirming this row's current value. */
  measuredOn: string | { notRecorded: "undated-note" };
  toolchain: { notRecorded: "no-stability-record" };
}
type FindingCountEntry = Measurement & {
  kind: "finding-count";
  counted: number;
  total: number;
  fpFloor?: true;
  /** Why this row is NOT a flagged floor although its note uses floor vocabulary. external-corpus.ts lists these as FLOOR_CLAIM_TRIAGE. */
  floorClaimDisposition?: string;
  /** Files the detector read. Required on a scheduled-only row and refused on any other (corpus-records.ts). */
  unitsExamined?: number;
  note: string;
};
type MutationScoreEntry = Measurement & { kind: "mutation-score"; mutationScore: number; killed: number; valid: number; tolerance?: number; coveredScope: string[]; note: string };
interface NotAssessedEntry { kind: "not-assessed"; reason: string; falsifier: string }
type CorpusBaselineEntry = FindingCountEntry | MutationScoreEntry | NotAssessedEntry;

export interface CorpusBaselineFile {
  schemaVersion: 1;
  kind: typeof KIND;
  slug: string;
  /** The tree every row below was measured against. */
  pin: { repo: string; commit: string };
  target: { license: string; provenance: Provenance; provenanceNote: string; securityVerdict: string; disclosureIssue?: number };
  freeTier?: Omit<FreeTierExpectation, "slug">;
  modules: Partial<Record<ModuleKey, CorpusBaselineEntry>>;
}

// JSON.parse keeps the last of two equal keys and says nothing, so a module row written twice
// would lose one of its two values without a trace. Keys are compared as written. A key spelled
// with an escape sequence could hide a duplicate from that comparison, so it is refused too: no
// key this schema defines needs one.
function keyProblem(text: string): string | undefined {
  const open: (Set<string> | null)[] = []; // a key set per open object, null per open array
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      const keys = open.at(-1);
      if (keys && expectKey) {
        const key = text.slice(i + 1, end);
        if (key.includes("\\")) return `key "${key}" is written with an escape sequence`;
        if (keys.has(key)) return `duplicate key "${key}": only its last value would load`;
        keys.add(key);
        expectKey = false;
      }
      i = end;
    } else if (c === "{") {
      open.push(new Set());
      expectKey = true;
    } else if (c === "[") {
      open.push(null);
    } else if (c === "}" || c === "]") {
      open.pop();
    } else if (c === ",") {
      expectKey = open.at(-1) instanceof Set;
    }
  }
  return undefined;
}

/**
 * One baseline file, or an Error naming the file and the place. Fails closed: an empty file, a key
 * this version does not define, a missing one and a value of the wrong type are all refused, so a
 * typo can never load as "no baseline". `today`, when given, also refuses a measurement dated after it.
 * It is a parameter and not a clock read so that importing the corpus never depends on the clock.
 */
function parseCorpusBaselineFile(text: string, file: string, today?: string): CorpusBaselineFile {
  const bad: (where: string, problem: string) => never = (where, problem) => {
    throw new Error(`corpus baseline ${file}: ${where ? `${where}: ` : ""}${problem}`);
  };
  if (text.trim() === "") bad("", "the file is empty");
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (error) {
    bad("", `not valid JSON (${(error as Error).message})`);
  }
  const keyFault = keyProblem(text);
  if (keyFault !== undefined) bad("", keyFault);

  const object = (where: string, value: unknown, required: readonly string[], optional: readonly string[] = [], noun = "key"): Record<string, unknown> => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) bad(where, "expected an object");
    for (const key of Object.keys(value)) {
      if (!required.includes(key) && !optional.includes(key)) bad(where, `unknown ${noun} ${JSON.stringify(key)}`);
    }
    for (const key of required) if (!Object.hasOwn(value, key)) bad(where, `missing required key ${JSON.stringify(key)}`);
    return value as Record<string, unknown>;
  };
  const str = (where: string, value: unknown): string => {
    if (typeof value !== "string" || value.trim() === "") bad(where, "expected a non-empty string");
    return value;
  };
  const count = (where: string, value: unknown): number => {
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) bad(where, "expected a non-negative integer");
    return value;
  };
  const flag = (where: string, value: unknown): void => {
    if (typeof value !== "boolean") bad(where, "expected true or false");
  };
  const oneOf = (where: string, value: unknown, allowed: readonly string[]): void => {
    if (typeof value !== "string" || !allowed.includes(value)) bad(where, `expected one of ${allowed.join(", ")}`);
  };
  const notRecorded = (where: string, value: unknown, reason: keyof typeof NOT_RECORDED): void => {
    if (object(where, value, ["notRecorded"]).notRecorded !== reason) bad(where, `expected { "notRecorded": "${reason}" }`);
  };
  const measurement = (where: string, entry: Record<string, unknown>, note: string): void => {
    const date = entry.measuredOn;
    if (typeof date === "string") {
      const real = /^\d{4}-\d{2}-\d{2}$/.test(date) && !Number.isNaN(Date.parse(`${date}T00:00:00Z`)) && new Date(`${date}T00:00:00Z`).toISOString().slice(0, 10) === date;
      if (!real) bad(`${where}.measuredOn`, "expected a calendar date, YYYY-MM-DD");
      if (today !== undefined && date > today) bad(`${where}.measuredOn`, `${date} is after today (${today})`);
      // The note is the measurement's record. A date it never states is a date nothing corroborates.
      if (!note.includes(date)) bad(`${where}.measuredOn`, `${date} is not a date the row's note states`);
    } else {
      notRecorded(`${where}.measuredOn`, date, "undated-note");
    }
    notRecorded(`${where}.toolchain`, entry.toolchain, "no-stability-record");
  };

  const top = object("", json, ["schemaVersion", "kind", "slug", "pin", "target", "modules"], ["freeTier"]);
  if (top.schemaVersion !== 1) bad("schemaVersion", `unsupported version ${JSON.stringify(top.schemaVersion)}; this loader reads version 1`);
  if (top.kind !== KIND) bad("kind", `expected "${KIND}"`);
  str("slug", top.slug);

  const pin = object("pin", top.pin, ["repo", "commit"]);
  str("pin.repo", pin.repo);
  if (typeof pin.commit !== "string" || !/^[a-f0-9]{40}$/.test(pin.commit)) bad("pin.commit", "expected a full 40-character commit");

  const target = object("target", top.target, ["license", "provenance", "provenanceNote", "securityVerdict"], ["disclosureIssue"]);
  str("target.license", target.license);
  oneOf("target.provenance", target.provenance, PROVENANCES);
  str("target.provenanceNote", target.provenanceNote);
  str("target.securityVerdict", target.securityVerdict);
  if (target.disclosureIssue !== undefined && count("target.disclosureIssue", target.disclosureIssue) === 0) bad("target.disclosureIssue", "expected an issue number");

  if (top.freeTier !== undefined) {
    const freeTier = object("freeTier", top.freeTier, ["mustNotScoreF", "why"], ["mustRaiseLoudIndicator", "mustBeLoud", "mustNotGradeDocContextCreds"]);
    flag("freeTier.mustNotScoreF", freeTier.mustNotScoreF);
    if (freeTier.mustRaiseLoudIndicator !== undefined) flag("freeTier.mustRaiseLoudIndicator", freeTier.mustRaiseLoudIndicator);
    if (freeTier.mustBeLoud !== undefined) oneOf("freeTier.mustBeLoud", freeTier.mustBeLoud, LOUD_CHANNELS);
    if (freeTier.mustNotGradeDocContextCreds !== undefined) flag("freeTier.mustNotGradeDocContextCreds", freeTier.mustNotGradeDocContextCreds);
    str("freeTier.why", freeTier.why);
  }

  const modules = object("modules", top.modules, [], CORPUS_MODULE_KEYS, "module");
  for (const [module, value] of Object.entries(modules)) {
    const where = `modules.${module}`;
    if (typeof value !== "object" || value === null || Array.isArray(value)) bad(where, "expected an object");
    const kind = (value as Record<string, unknown>).kind;
    if (kind === "finding-count") {
      const entry = object(where, value, ["kind", "counted", "total", "measuredOn", "toolchain", "note"], ["fpFloor", "floorClaimDisposition", "unitsExamined"]);
      if (count(`${where}.counted`, entry.counted) > count(`${where}.total`, entry.total)) bad(where, "counted exceeds total");
      if (entry.fpFloor !== undefined && entry.fpFloor !== true) bad(`${where}.fpFloor`, "expected true, or no fpFloor key at all");
      if (entry.floorClaimDisposition !== undefined) {
        str(`${where}.floorClaimDisposition`, entry.floorClaimDisposition);
        if (entry.fpFloor) bad(`${where}.floorClaimDisposition`, "a flagged floor is not an unflagged floor claim; drop one of the two");
      }
      if (Object.hasOwn(SCHEDULED_ONLY_MODULES, module)) {
        if (count(`${where}.unitsExamined`, entry.unitsExamined) === 0 && (entry.counted !== 0 || entry.total === 0)) bad(where, "a detector that read no file has no finding to count, and total must include its not-assessed row");
      } else if (entry.unitsExamined !== undefined) bad(`${where}.unitsExamined`, "only a scheduled-only module records the files its detector read");
      measurement(where, entry, str(`${where}.note`, entry.note));
    } else if (kind === "mutation-score") {
      if (module !== "M8") bad(where, "a mutation score is an M8 baseline only");
      const entry = object(where, value, ["kind", "mutationScore", "killed", "valid", "coveredScope", "measuredOn", "toolchain", "note"], ["tolerance"]);
      if (typeof entry.mutationScore !== "number" || !(entry.mutationScore >= 0 && entry.mutationScore <= 100)) bad(`${where}.mutationScore`, "expected a percentage, 0 to 100");
      if (count(`${where}.killed`, entry.killed) > count(`${where}.valid`, entry.valid)) bad(where, "killed exceeds valid");
      if (entry.tolerance !== undefined && count(`${where}.tolerance`, entry.tolerance) === 0) bad(`${where}.tolerance`, "expected a positive integer, or no tolerance key at all");
      const scope = entry.coveredScope;
      if (!Array.isArray(scope) || scope.length === 0) bad(`${where}.coveredScope`, "expected a non-empty list of files");
      scope.forEach((path, index) => str(`${where}.coveredScope[${index}]`, path));
      if (new Set(scope).size !== scope.length) bad(`${where}.coveredScope`, "lists a file twice");
      measurement(where, entry, str(`${where}.note`, entry.note));
    } else if (kind === "not-assessed") {
      const entry = object(where, value, ["kind", "reason", "falsifier"]);
      str(`${where}.reason`, entry.reason);
      str(`${where}.falsifier`, entry.falsifier);
    } else {
      bad(`${where}.kind`, "expected finding-count, mutation-score or not-assessed");
    }
  }
  return json as CorpusBaselineFile;
}

type RegistryEntry = Pick<ExternalTarget, "slug" | "repo" | "commit" | "schemaPath" | "m8">;

/**
 * Every registered target's baseline file, in registry order. The directory and the registry must
 * agree exactly: a target with no file, a file no target owns, a file measured against another pin
 * and a module the target does not account for each throw.
 */
export function loadCorpusBaselines(registry: readonly RegistryEntry[], options: { dir?: string; today?: string } = {}): Map<string, CorpusBaselineFile> {
  const dir = options.dir ?? CORPUS_BASELINE_DIR;
  if (registry.length === 0) throw new Error("corpus baselines: the registry lists no target, so there is nothing to load");
  const slugs = registry.map((target) => target.slug);
  const twice = slugs.find((slug, index) => slugs.indexOf(slug) !== index);
  if (twice !== undefined) throw new Error(`corpus baselines: the registry lists ${twice} more than once`);
  const names = readNamesBounded(dir, DIRECTORY_ENTRY_LIMIT, () => new Error(`corpus baselines: ${dir} holds more than ${DIRECTORY_ENTRY_LIMIT} entries`));
  const unowned = names.filter((name) => !slugs.some((slug) => name === `${slug}.json`));
  if (unowned.length > 0) throw new Error(`corpus baselines: ${dir} holds ${unowned.join(", ")}, which no registered target owns. Register the target or remove the file.`);

  const loaded = new Map<string, CorpusBaselineFile>();
  for (const target of registry) {
    const name = `${target.slug}.json`;
    const bad = (problem: string): never => {
      throw new Error(`corpus baseline ${name}: ${problem}`);
    };
    if (!names.includes(name)) bad(`missing. ${target.slug} is a registered target with no baseline file in ${dir}`);
    const file = parseCorpusBaselineFile(readFileSync(join(dir, name), "utf8"), name, options.today);
    if (file.slug !== target.slug) bad(`slug is ${JSON.stringify(file.slug)}, not the ${JSON.stringify(target.slug)} its file name says`);
    if (file.pin.repo !== target.repo || file.pin.commit !== target.commit) {
      bad(`measured against ${file.pin.repo}@${file.pin.commit}, but the registry pins ${target.repo}@${target.commit}. Baselines hold for one tree only: re-measure them at the registry's pin.`);
    }
    for (const module of CORPUS_MODULE_KEYS) {
      const entry = file.modules[module];
      if (entry === undefined) {
        bad(`modules.${module}: missing. Every module is a measured baseline or a not-assessed entry with its reason, never an absent row`);
      }
      // M10 is scored only from a schema the registry points at (corpus-drift's `if (target.schemaPath)`),
      // so without one a measured count would be a baseline no run ever scores.
      if (module === "M10" && target.schemaPath === undefined && entry?.kind !== "not-assessed") {
        bad("modules.M10: carries a baseline, but the registry names no schemaPath for this target, so no run would score it");
      }
    }
    if ((file.modules.M8?.kind === "mutation-score") !== (target.m8 !== undefined)) {
      bad(`modules.M8: ${target.m8 === undefined ? "is a mutation score, but the registry gives this target no m8 configuration to run" : "is not a mutation score, but the registry gives this target an m8 configuration"}`);
    }
    loaded.set(target.slug, { ...file, modules: Object.fromEntries(CORPUS_MODULE_KEYS.flatMap((module) => (file.modules[module] ? [[module, file.modules[module]]] : []))) });
  }
  return loaded;
}

/** A file's rows in the shape the scorers read: ModuleBaseline, MutationBaseline or ModuleNotRun. */
export function scorerModules(file: CorpusBaselineFile): ExternalTarget["modules"] {
  const modules: Partial<Record<ModuleKey, ModuleBaseline | ModuleNotRun | MutationBaseline>> = {};
  for (const module of CORPUS_MODULE_KEYS) {
    const entry = file.modules[module];
    if (!entry) continue;
    if (entry.kind === "not-assessed") {
      modules[module] = { reason: entry.reason, falsifier: entry.falsifier };
    } else if (entry.kind === "mutation-score") {
      modules[module] = { mutationScore: entry.mutationScore, killed: entry.killed, valid: entry.valid, ...(entry.tolerance === undefined ? {} : { tolerance: entry.tolerance }), coveredScope: entry.coveredScope, note: entry.note };
    } else {
      modules[module] = { counted: entry.counted, total: entry.total, ...(entry.fpFloor ? { fpFloor: true as const } : {}), ...(entry.unitsExamined === undefined ? {} : { unitsExamined: entry.unitsExamined }), note: entry.note };
    }
  }
  return modules as ExternalTarget["modules"];
}

function expected(entry: CorpusBaselineEntry | undefined): string {
  if (!entry) return "no schema input";
  if (entry.kind === "not-assessed") return "not assessed";
  if (entry.kind === "mutation-score") return `${entry.mutationScore}% (${entry.killed}/${entry.valid}${entry.tolerance ? `, ±${entry.tolerance}` : ""})`;
  return `${entry.counted}/${entry.total}${entry.fpFloor ? " floor" : ""}${entry.unitsExamined === undefined ? "" : ` over ${entry.unitsExamined} files`}`;
}

/** The baselines as Markdown tables, generated so no hand-kept copy of these numbers has to exist. */
export function renderCorpusBaselineTable(files: Iterable<CorpusBaselineFile>): string {
  const all = [...files];
  const row = (cells: readonly string[]): string => `| ${cells.map((cell) => cell.replaceAll("|", "\\|")).join(" | ")} |`;
  const table = (header: readonly string[], body: readonly string[][]): string[] => [row(header), row(header.map(() => "---")), ...body.map(row), ""];
  const rows = all.flatMap((file) => CORPUS_MODULE_KEYS.flatMap((module) => (file.modules[module] ? [{ file, module, entry: file.modules[module] }] : [])));
  const measured = rows.flatMap(({ file, module, entry }) => (entry.kind === "not-assessed" ? [] : [[
    file.slug, module, expected(entry),
    typeof entry.measuredOn === "string" ? entry.measuredOn : `not recorded (${entry.measuredOn.notRecorded})`,
    `not recorded (${entry.toolchain.notRecorded})`,
  ]]));
  const notAssessed = rows.flatMap(({ file, module, entry }) => (entry.kind === "not-assessed" ? [[file.slug, module, entry.reason]] : []));
  return [
    "Expected values per target and module. Counts are counted/total: counted is the number the drift check compares (rows above Info; every row for M6-indicator), total adds the Info rows. `floor` marks a declared false-positive floor, whose counted value must stay 0. `over N files` is what the detector of a scheduled-only module read; over 0 files the module is not assessed on that target. A mutation row is score (killed/valid, ± its measured tolerance).",
    "",
    ...table(["Target", "Pin", ...CORPUS_MODULE_KEYS], all.map((file) => [file.slug, `${file.pin.repo}@${file.pin.commit.slice(0, 12)}`, ...CORPUS_MODULE_KEYS.map((module) => expected(file.modules[module]))])),
    ...table(["Target", "Module", "Expected", "Measured on", "Toolchain"], measured),
    ...table(["Target", "Module", "Not assessed because"], notAssessed),
    ...Object.entries(NOT_RECORDED).map(([code, reason]) => `- \`${code}\`: ${reason}`),
    "",
  ].join("\n");
}
