// GitLab #1119, #2078. Two things are held here, and they fail in different directions.
//
// (1) ONE COPY. The corpus external-corpus.ts exports is built from the per-target baseline files
//     and from nothing else: every row, note, target record, free-tier expectation and floor-claim
//     disposition a scorer reads is the file's, and the registry source holds none of them.
// (2) FAIL CLOSED. A baseline file that is empty, malformed, misnamed, stale against its pin, or
//     carries a key, a module or a type the schema does not define must refuse to load. Each
//     control writes a physical file and reads it through the production loader, because a
//     baseline that quietly fails to load is a module that quietly stops being scored.
//     external-corpus-load.test.ts holds the same refusals on the corpus's own import path.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { EXTERNAL_CORPUS, FLOOR_CLAIM_TRIAGE, floorClaimingNotes, fpFloorViolations, FREE_TIER_EXPECTATIONS } from "./external-corpus.js";
import { SCHEDULED_ONLY_MODULES } from "./corpus-module-classification.js";
import { CORPUS_MODULE_KEYS, loadCorpusBaselines, renderCorpusBaselineTable, scorerModules, type CorpusBaselineFile } from "./corpus-baseline-schema.js";

// The real files are loaded with the future-date check on, as `corpus-baselines.ts check` loads
// them: the latest date that has begun anywhere, so a row measured today in any timezone passes.
const files = loadCorpusBaselines(EXTERNAL_CORPUS, { today: new Date(Date.now() + 14 * 60 * 60 * 1000).toISOString().slice(0, 10) });
const fileOf = (slug: string): CorpusBaselineFile => {
  const file = files.get(slug);
  if (!file) throw new Error(`no baseline file loaded for ${slug}`);
  return file;
};
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const copies = (): Map<string, CorpusBaselineFile> => new Map([...files].map(([slug, file]) => [slug, copy(file)]));

type Module = keyof CorpusBaselineFile["modules"];
type Entry = NonNullable<CorpusBaselineFile["modules"][Module]>;
type EntryOf<K extends Entry["kind"]> = Extract<Entry, { kind: K }>;

// The rows these tests edit are found, never named: re-measuring or re-classifying one target must
// not break a test whose subject is the comparison.
function firstRow<K extends Entry["kind"]>(from: ReadonlyMap<string, CorpusBaselineFile>, kind: K, where: (entry: EntryOf<K>) => boolean = () => true): { slug: string; module: Module; entry: EntryOf<K> } {
  for (const file of from.values()) {
    for (const module of CORPUS_MODULE_KEYS) {
      const entry = file.modules[module];
      if (entry?.kind === kind && where(entry as EntryOf<K>)) return { slug: file.slug, module, entry: entry as EntryOf<K> };
    }
  }
  throw new Error(`the corpus holds no ${kind} row this test could edit`);
}

describe("the exported corpus is the baseline files and nothing else", () => {
  it("gives every target the rows, notes and record of its file, in the schema's module order", () => {
    let rows = 0;
    for (const target of EXTERNAL_CORPUS) {
      const file = fileOf(target.slug);
      expect(target.modules, target.slug).toEqual(scorerModules(file));
      expect(Object.keys(target.modules), target.slug).toEqual(CORPUS_MODULE_KEYS.filter((module) => file.modules[module]));
      expect({ repo: target.repo, commit: target.commit }, target.slug).toEqual(file.pin);
      const { license, provenance, provenanceNote, securityVerdict, disclosureIssue } = target;
      expect(JSON.parse(JSON.stringify({ license, provenance, provenanceNote, securityVerdict, disclosureIssue })), target.slug).toEqual(file.target);
      rows += Object.keys(target.modules).length;
    }
    expect(EXTERNAL_CORPUS.map((target) => target.slug)).toEqual([...files.keys()]);
    expect(rows).toBeGreaterThan(100);
  });

  it("builds the free-tier expectations and the floor-claim dispositions from the files, in registry order", () => {
    const withFreeTier = [...files.values()].filter((file) => file.freeTier);
    expect(FREE_TIER_EXPECTATIONS).toEqual(withFreeTier.map((file) => ({ slug: file.slug, ...file.freeTier })));
    expect(withFreeTier.length).toBeGreaterThan(0);
    const dispositions = [...files.values()].flatMap((file) => CORPUS_MODULE_KEYS.flatMap((module) => {
      const entry = file.modules[module];
      return entry?.kind === "finding-count" && entry.floorClaimDisposition ? [{ key: `${file.slug}:${module}`, disposition: entry.floorClaimDisposition }] : [];
    }));
    expect(FLOOR_CLAIM_TRIAGE).toEqual(dispositions);
    expect(dispositions.length).toBeGreaterThan(0);
  });

  // The failing direction of "no second copy": paste one row's note, one licence or one free-tier
  // reason back into the registry source and this names it. Only values long enough to be specific
  // to one row are searched for (a licence such as "MIT" is a word any comment may use).
  it("leaves no baseline value, note or target record in the registry source", () => {
    const source = readFileSync(new URL("./external-corpus.ts", import.meta.url), "utf8");
    const embedded: string[] = [];
    let searched = 0;
    const absent = (where: string, value: string | undefined): void => {
      if (value === undefined || value.length < 30) return;
      searched++;
      // As a TypeScript string literal would hold it, and as JSON holds it.
      if (source.includes(value.slice(0, 60)) || source.includes(JSON.stringify(value).slice(1, 61))) embedded.push(where);
    };
    for (const file of files.values()) {
      absent(`${file.slug} license`, file.target.license);
      absent(`${file.slug} provenanceNote`, file.target.provenanceNote);
      absent(`${file.slug} securityVerdict`, file.target.securityVerdict);
      absent(`${file.slug} freeTier.why`, file.freeTier?.why);
      for (const module of CORPUS_MODULE_KEYS) {
        const entry = file.modules[module];
        if (!entry) continue;
        if (entry.kind === "not-assessed") absent(`${file.slug}:${module} reason`, entry.reason);
        else absent(`${file.slug}:${module} note`, entry.note);
        if (entry.kind === "finding-count") absent(`${file.slug}:${module} floorClaimDisposition`, entry.floorClaimDisposition);
      }
    }
    expect(embedded).toEqual([]);
    expect(searched).toBeGreaterThan(150);
    // The shapes a baseline literal is written in: a `modules` property, a count or a score.
    for (const shape of [/^\s*modules:\s*\{/m, /\bcounted:\s*\d/, /\bmutationScore:\s*\d/, /^\s*(license|provenance|provenanceNote|securityVerdict|disclosureIssue):\s/m]) {
      expect(source, String(shape)).not.toMatch(shape);
    }
  });

  it("the floor policy reads the loaded floors, and none is saturated", () => {
    const key = (claim: { slug: string; module: string; counted: number }): string => `${claim.slug}:${claim.module}=${claim.counted}`;
    const claims = floorClaimingNotes();
    expect(claims.length).toBeGreaterThan(0);
    // GitLab #1068's adjudication left no declared floor carrying a graded row. A saturated floor is
    // not a state the files may rest in: this is the check that would name it.
    expect(fpFloorViolations()).toEqual([]);
    const saturated = copies();
    const floor = firstRow(saturated, "finding-count", (entry) => entry.fpFloor === true);
    floor.entry.counted = 1;
    floor.entry.total = Math.max(1, floor.entry.total);
    const edited = EXTERNAL_CORPUS.map((target) => ({ ...target, modules: scorerModules(saturated.get(target.slug)!) }));
    expect(fpFloorViolations(edited).map(key)).toEqual([`${floor.slug}:${floor.module}=1`]);
  });
});

describe("the generated table is the data, not a second copy of it", () => {
  it("prints every assessed row with its expected value and date, and changes when a number does", () => {
    const table = renderCorpusBaselineTable(files.values());
    const assessed = [...files.values()].flatMap((file) => CORPUS_MODULE_KEYS.flatMap((module) => {
      const entry = file.modules[module];
      return entry?.kind === "finding-count" ? [{ slug: file.slug, module, entry }] : [];
    }));
    for (const { slug, module, entry } of assessed) {
      const date = typeof entry.measuredOn === "string" ? entry.measuredOn : "not recorded (undated-note)";
      expect(table).toContain(`| ${slug} | ${module} | ${entry.counted}/${entry.total}${entry.fpFloor ? " floor" : ""}${entry.unitsExamined === undefined ? "" : ` over ${entry.unitsExamined} files`} | ${date} |`);
    }
    expect(assessed.length).toBeGreaterThan(100);
    const notRun = firstRow(files, "not-assessed");
    expect(table).toContain(`| ${notRun.slug} | ${notRun.module} | ${notRun.entry.reason.replaceAll("|", "\\|")} |`);
    // A module a target has no row for is printed as that, never left as an empty cell.
    for (const file of files.values()) {
      const cells = table.split("\n").find((line) => line.startsWith(`| ${file.slug} | ${file.pin.repo}@`))!.split(" | ");
      expect(cells).toHaveLength(CORPUS_MODULE_KEYS.length + 2);
      CORPUS_MODULE_KEYS.forEach((module, index) => expect(cells[index + 2]!.replace(/ \|$/, "") === "no schema input", `${file.slug}:${module}`).toBe(file.modules[module] === undefined));
    }

    const edited = copies();
    const row = firstRow(edited, "finding-count", (entry) => !entry.fpFloor);
    const before = `| ${row.slug} | ${row.module} | ${row.entry.counted}/${row.entry.total} |`;
    row.entry.total += 1;
    const after = renderCorpusBaselineTable(edited.values());
    expect(table).toContain(before);
    expect(after).not.toContain(before);
    expect(after).toContain(`| ${row.slug} | ${row.module} | ${row.entry.counted}/${row.entry.total} |`);
  });
});

// ── Fail closed: physical files, read through the production loader ──────────────────────────────

const scratch = mkdtempSync(join(tmpdir(), "harvey-corpus-baselines-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let directories = 0;

const PIN = { repo: "acme/app", commit: "a".repeat(40) };
const ACME = { slug: "acme", ...PIN, schemaPath: "supabase/migrations" };
type Loose = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
type Registry = Parameters<typeof loadCorpusBaselines>[0];

function validFile(slug = "acme"): Loose {
  const count = (): Loose => ({ kind: "finding-count", counted: 1, total: 2, measuredOn: "2026-01-05", toolchain: { notRecorded: "no-stability-record" }, note: "MEASURED 2026-01-05 at 1/2." });
  return {
    schemaVersion: 1,
    kind: "harvey-external-corpus-baselines",
    slug,
    pin: { ...PIN },
    target: { license: "MIT", provenance: "professional", provenanceNote: "An organisation's product.", securityVerdict: "No finding." },
    modules: Object.fromEntries(CORPUS_MODULE_KEYS.map((module) => [module, { ...count(), ...(Object.hasOwn(SCHEDULED_ONLY_MODULES, module) ? { unitsExamined: 4 } : {}) }])),
  };
}

function load(contents: Record<string, string>, registry: Registry = [ACME], today?: string): Map<string, CorpusBaselineFile> {
  const dir = join(scratch, String(directories++));
  mkdirSync(dir);
  for (const [name, text] of Object.entries(contents)) writeFileSync(join(dir, name), text);
  return loadCorpusBaselines(registry, { dir, today });
}

const acme = (edit: (file: Loose) => void = () => {}, registry: Registry = [ACME], today?: string): Map<string, CorpusBaselineFile> => {
  const file = validFile();
  edit(file);
  return load({ "acme.json": JSON.stringify(file) }, registry, today);
};

describe("a baseline file loads only when the schema and the registry both accept it", () => {
  it("loads the valid file every control below is one edit away from", () => {
    const loaded = acme().get("acme")!;
    expect(Object.keys(loaded.modules)).toEqual(CORPUS_MODULE_KEYS);
    expect(scorerModules(loaded).M4).toEqual({ counted: 1, total: 2, note: "MEASURED 2026-01-05 at 1/2." });
  });

  it("refuses an empty file and a file that is not JSON", () => {
    expect(() => load({ "acme.json": "" })).toThrow("corpus baseline acme.json: the file is empty");
    expect(() => load({ "acme.json": " \n" })).toThrow("corpus baseline acme.json: the file is empty");
    expect(() => load({ "acme.json": JSON.stringify(validFile()).slice(0, -1) })).toThrow(/corpus baseline acme\.json: not valid JSON/);
    expect(() => load({ "acme.json": "[]" })).toThrow("corpus baseline acme.json: expected an object");
  });

  it("refuses a registered target with no file, and a file no registered target owns", () => {
    expect(() => load({})).toThrow(/corpus baseline acme\.json: missing\. acme is a registered target with no baseline file/);
    const two = { "acme.json": JSON.stringify(validFile()), "other.json": JSON.stringify(validFile("other")) };
    expect(() => load(two)).toThrow(/holds other\.json, which no registered target owns/);
    expect(() => load({ "acme.json": JSON.stringify(validFile()), "acme.json.bak": "{}" })).toThrow(/holds acme\.json\.bak, which no registered target owns/);
    expect(load(two, [ACME, { ...ACME, slug: "other" }]).size).toBe(2);
  });

  it("refuses a registry that lists nothing, or lists one target twice", () => {
    expect(() => load({}, [])).toThrow(/the registry lists no target/);
    expect(() => load({ "acme.json": JSON.stringify(validFile()) }, [ACME, ACME])).toThrow("the registry lists acme more than once");
  });

  it("refuses a key the schema does not define, at every level", () => {
    expect(() => acme((file) => { file.notes = "x"; })).toThrow('corpus baseline acme.json: unknown key "notes"');
    expect(() => acme((file) => { file.pin.branch = "main"; })).toThrow('pin: unknown key "branch"');
    expect(() => acme((file) => { file.target.stars = 3; })).toThrow('target: unknown key "stars"');
    expect(() => acme((file) => { file.modules.M4.severity = "High"; })).toThrow('modules.M4: unknown key "severity"');
    expect(() => acme((file) => { file.modules.M4.toolchain.node = "24"; })).toThrow('modules.M4.toolchain: unknown key "node"');
    expect(() => acme((file) => { file.freeTier = { mustNotScoreF: true, why: "sound", mustBeQuiet: true }; })).toThrow('freeTier: unknown key "mustBeQuiet"');
    // A not-assessed row measured nothing, so it carries no count either.
    expect(() => acme((file) => { file.modules.M8 = { kind: "not-assessed", reason: "r", falsifier: "f", counted: 0 }; })).toThrow('modules.M8: unknown key "counted"');
  });

  it("refuses a module the corpus does not score, and an unknown row kind", () => {
    expect(() => acme((file) => { file.modules.M11 = file.modules.M4; })).toThrow('modules: unknown module "M11"');
    expect(() => acme((file) => { file.modules.m4 = file.modules.M4; })).toThrow('modules: unknown module "m4"');
    expect(() => acme((file) => { file.modules.M4.kind = "count"; })).toThrow("modules.M4.kind: expected finding-count, mutation-score or not-assessed");
    expect(() => acme((file) => { delete file.modules.M4.kind; })).toThrow("modules.M4.kind: expected finding-count, mutation-score or not-assessed");
    expect(() => acme((file) => { file.modules.M4 = null; })).toThrow("modules.M4: expected an object");
  });

  it("refuses a value of the wrong type", () => {
    expect(() => acme((file) => { file.modules.M4.counted = "1"; })).toThrow("modules.M4.counted: expected a non-negative integer");
    expect(() => acme((file) => { file.modules.M4.total = 2.5; })).toThrow("modules.M4.total: expected a non-negative integer");
    expect(() => acme((file) => { file.modules.M4.counted = -1; })).toThrow("modules.M4.counted: expected a non-negative integer");
    expect(() => acme((file) => { file.modules.M4.note = ""; })).toThrow("modules.M4.note: expected a non-empty string");
    expect(() => acme((file) => { file.modules.M4.fpFloor = false; })).toThrow("modules.M4.fpFloor: expected true, or no fpFloor key at all");
    expect(() => acme((file) => { file.modules.M4.counted = 3; })).toThrow("modules.M4: counted exceeds total");
    expect(() => acme((file) => { file.schemaVersion = 2; })).toThrow("schemaVersion: unsupported version 2");
    expect(() => acme((file) => { file.kind = "baselines"; })).toThrow('kind: expected "harvey-external-corpus-baselines"');
    expect(() => acme((file) => { file.pin.commit = "abc1234"; })).toThrow("pin.commit: expected a full 40-character commit");
    expect(() => acme((file) => { file.target.provenance = "human"; })).toThrow("target.provenance: expected one of professional, ai-assisted, ai-generated, unclear");
    expect(() => acme((file) => { file.target.disclosureIssue = 0; })).toThrow("target.disclosureIssue: expected an issue number");
    expect(() => acme((file) => { file.freeTier = { mustNotScoreF: "yes", why: "sound" }; })).toThrow("freeTier.mustNotScoreF: expected true or false");
    expect(() => acme((file) => { file.freeTier = { mustNotScoreF: true, mustBeLoud: "both", why: "known-vulnerable" }; })).toThrow("freeTier.mustBeLoud: expected one of graded, indicator, either");
    expect(() => acme((file) => { file.modules = []; })).toThrow("modules: expected an object");
  });

  it("refuses a file with a required field removed: pin, date, toolchain, note, reason, falsifier", () => {
    expect(() => acme((file) => { delete file.pin; })).toThrow('missing required key "pin"');
    expect(() => acme((file) => { delete file.pin.commit; })).toThrow('pin: missing required key "commit"');
    expect(() => acme((file) => { delete file.target.securityVerdict; })).toThrow('target: missing required key "securityVerdict"');
    expect(() => acme((file) => { delete file.modules.M4.measuredOn; })).toThrow('modules.M4: missing required key "measuredOn"');
    expect(() => acme((file) => { delete file.modules.M4.toolchain; })).toThrow('modules.M4: missing required key "toolchain"');
    expect(() => acme((file) => { delete file.modules.M4.note; })).toThrow('modules.M4: missing required key "note"');
    expect(() => acme((file) => { delete file.modules.M4.total; })).toThrow('modules.M4: missing required key "total"');
    expect(() => acme((file) => { file.modules.M8 = { kind: "not-assessed", falsifier: "f" }; })).toThrow('modules.M8: missing required key "reason"');
    expect(() => acme((file) => { file.modules.M8 = { kind: "not-assessed", reason: "r" }; })).toThrow('modules.M8: missing required key "falsifier"');
    expect(() => acme((file) => { file.modules.M8 = { kind: "not-assessed", reason: " ", falsifier: "f" }; })).toThrow("modules.M8.reason: expected a non-empty string");
    expect(acme((file) => { file.modules.M8 = { kind: "not-assessed", reason: "r", falsifier: "f" }; }).get("acme")!.modules.M8).toEqual({ kind: "not-assessed", reason: "r", falsifier: "f" });
  });

  it("refuses a module row written twice, which JSON.parse would otherwise resolve silently", () => {
    const file = validFile();
    const second = JSON.stringify({ ...file.modules.M4, counted: 2 });
    const twice = JSON.stringify(file).replace('"modules":{', `"modules":{"M4":${second},`);
    expect(JSON.parse(twice).modules.M4.counted).toBe(1); // the first row is the one that vanishes
    expect(() => load({ "acme.json": twice })).toThrow('corpus baseline acme.json: duplicate key "M4": only its last value would load');
    // The same row twice with one key spelled by escape: JSON.parse still reads both as M4.
    const escaped = twice.replace('"modules":{"M4":', '"modules":{"M\\u0034":');
    expect(Object.keys(JSON.parse(escaped).modules).filter((key) => key === "M4")).toHaveLength(1);
    expect(() => load({ "acme.json": escaped })).toThrow('corpus baseline acme.json: key "M\\u0034" is written with an escape sequence');
    // The same key in two DIFFERENT objects is not a duplicate, and a key-shaped string VALUE is not a key.
    expect(acme((file) => { file.modules.M4.note = 'MEASURED 2026-01-05 at 1/2 — the row said {"kind": "finding-count", "kind": 1}, quoted.'; }).size).toBe(1);
    expect(() => acme((file) => { file.modules.M8 = { kind: "mutation-score", mutationScore: 50, killed: 1, valid: 2, coveredScope: ["a.ts", "a.ts"], measuredOn: "2026-01-05", toolchain: file.modules.M4.toolchain, note: "MEASURED 2026-01-05." }; }, [{ ...ACME, m8: {} as never }])).toThrow("modules.M8.coveredScope: lists a file twice");
  });

  it("gives the same rows, in the same order, whatever order the file lists its keys in", () => {
    const reversed = (value: unknown): unknown => (typeof value !== "object" || value === null || Array.isArray(value)
      ? value
      : Object.fromEntries(Object.entries(value).reverse().map(([key, inner]) => [key, reversed(inner)])));
    const file = validFile();
    file.modules.M7 = { ...file.modules.M7, counted: 0, total: 0, fpFloor: true };
    const shuffled = load({ "acme.json": JSON.stringify(reversed(file)) }).get("acme")!;
    expect(Object.keys(JSON.parse(JSON.stringify(reversed(file))).modules)).toEqual([...CORPUS_MODULE_KEYS].reverse());
    expect(Object.keys(shuffled.modules)).toEqual(CORPUS_MODULE_KEYS);
    expect(Object.keys(scorerModules(shuffled))).toEqual(CORPUS_MODULE_KEYS);
    expect(scorerModules(shuffled)).toEqual(scorerModules(load({ "acme.json": JSON.stringify(file) }).get("acme")!));
  });

  it("refuses baselines measured against another pin, and a file whose slug is not its name", () => {
    expect(() => acme((file) => { file.pin.commit = "b".repeat(40); })).toThrow(/measured against acme\/app@b{40}, but the registry pins acme\/app@a{40}/);
    expect(() => acme((file) => { file.pin.repo = "acme/fork"; })).toThrow(/measured against acme\/fork@/);
    expect(() => acme((file) => { file.slug = "other"; })).toThrow('slug is "other", not the "acme" its file name says');
  });

  it("refuses a measurement date that is not a date, is in the future, or that the note never states", () => {
    expect(() => acme((file) => { file.modules.M4.measuredOn = "2026-02-30"; })).toThrow("modules.M4.measuredOn: expected a calendar date, YYYY-MM-DD");
    expect(() => acme((file) => { file.modules.M4.measuredOn = "5 January 2026"; })).toThrow("modules.M4.measuredOn: expected a calendar date, YYYY-MM-DD");
    expect(() => acme((file) => { file.modules.M4.measuredOn = "2026-01-06"; })).toThrow("modules.M4.measuredOn: 2026-01-06 is not a date the row's note states");
    expect(() => acme(undefined, [ACME], "2026-01-04")).toThrow("measuredOn: 2026-01-05 is after today (2026-01-04)");
    expect(acme(undefined, [ACME], "2026-01-05").size).toBe(1);
    expect(() => acme((file) => { file.modules.M4.measuredOn = null; })).toThrow("modules.M4.measuredOn: expected an object");
    expect(() => acme((file) => { file.modules.M4.measuredOn = { notRecorded: "lost" }; })).toThrow('modules.M4.measuredOn: expected { "notRecorded": "undated-note" }');
    expect(() => acme((file) => { file.modules.M4.toolchain = { notRecorded: "undated-note" }; })).toThrow('modules.M4.toolchain: expected { "notRecorded": "no-stability-record" }');
    expect(() => acme((file) => { file.modules.M4.toolchain = "node 24"; })).toThrow("modules.M4.toolchain: expected an object");
    expect(acme((file) => { file.modules.M4.measuredOn = { notRecorded: "undated-note" }; }).size).toBe(1);
  });

  it("holds the examined-file count on a scheduled-only row, and refuses it on any other (GitLab #1769)", () => {
    for (const module of Object.keys(SCHEDULED_ONLY_MODULES)) {
      expect(scorerModules(acme().get("acme")!)[module as Module]).toMatchObject({ unitsExamined: 4 });
      expect(() => acme((file) => { delete file.modules[module].unitsExamined; })).toThrow(`modules.${module}.unitsExamined: expected a non-negative integer`);
      // Over 0 files nothing was judged: neither a counted finding nor a bare 0/0 can be the result.
      for (const row of [{ counted: 1, total: 2 }, { counted: 0, total: 0 }]) expect(() => acme((file) => { Object.assign(file.modules[module], row, { unitsExamined: 0 }); })).toThrow(`modules.${module}: a detector that read no file`);
      expect(acme((file) => { Object.assign(file.modules[module], { counted: 0, total: 1, unitsExamined: 0 }); }).size).toBe(1);
    }
    expect(() => acme((file) => { file.modules.M4.unitsExamined = 4; })).toThrow("modules.M4.unitsExamined: only a scheduled-only module");
  });

  it("refuses a target that does not account for every module", () => {
    expect(() => acme((file) => { delete file.modules.M9; })).toThrow(/modules\.M9: missing\. Every module is a measured baseline or a not-assessed entry/);
    expect(() => acme((file) => { delete file.modules.M10; })).toThrow(/modules\.M10: missing/);
    // Without a schemaPath no run scores M10, so the only M10 row such a target may carry is a reasoned one,
    // and omitting it is no exception: the absence needs its reason like any other module (GitLab #2079).
    const noSchema = [{ slug: "acme", ...PIN }];
    expect(() => acme(undefined, noSchema)).toThrow(/modules\.M10: carries a baseline, but the registry names no schemaPath/);
    expect(() => acme((file) => { delete file.modules.M10; }, noSchema)).toThrow(/modules\.M10: missing/);
    expect(acme((file) => { file.modules.M10 = { kind: "not-assessed", reason: "r", falsifier: "f" }; }, noSchema).size).toBe(1);
  });

  it("refuses a mutation score the registry has no configuration to run, or outside M8, and a floor that is also an unflagged claim", () => {
    const mutation = (file: Loose): Loose => ({ kind: "mutation-score", mutationScore: 50, killed: 1, valid: 2, coveredScope: ["lib/a.ts"], measuredOn: "2026-01-05", toolchain: file.modules.M4.toolchain, note: "MEASURED 2026-01-05, 1/2 killed." });
    const withM8 = [{ ...ACME, m8: {} as never }];
    expect(acme((file) => { file.modules.M8 = mutation(file); }, withM8).size).toBe(1);
    expect(() => acme((file) => { file.modules.M8 = mutation(file); })).toThrow("modules.M8: is a mutation score, but the registry gives this target no m8 configuration to run");
    expect(() => acme(undefined, withM8)).toThrow("modules.M8: is not a mutation score, but the registry gives this target an m8 configuration");
    expect(() => acme((file) => { file.modules.M7 = mutation(file); }, withM8)).toThrow("modules.M7: a mutation score is an M8 baseline only");
    expect(() => acme((file) => { file.modules.M8 = { ...mutation(file), killed: 3 }; }, withM8)).toThrow("modules.M8: killed exceeds valid");
    expect(() => acme((file) => { file.modules.M8 = { ...mutation(file), mutationScore: 120 }; }, withM8)).toThrow("modules.M8.mutationScore: expected a percentage, 0 to 100");
    expect(() => acme((file) => { file.modules.M8 = { ...mutation(file), tolerance: 0 }; }, withM8)).toThrow("modules.M8.tolerance: expected a positive integer");
    expect(() => acme((file) => { file.modules.M8 = { ...mutation(file), coveredScope: [] }; }, withM8)).toThrow("modules.M8.coveredScope: expected a non-empty list of files");
    expect(() => acme((file) => { Object.assign(file.modules.M4, { counted: 0, fpFloor: true, floorClaimDisposition: "retired" }); })).toThrow("modules.M4.floorClaimDisposition: a flagged floor is not an unflagged floor claim");
  });
});
