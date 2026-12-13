// GitLab #1119. Two things are held here, and they fail in different directions.
//
// (1) PARITY. The per-target baseline files must state exactly what the scorer's constants state,
//     row for row, and score identically through the real scorers. This is the proof that has to
//     stand before the constants can be removed; it fails the day one side is edited alone.
// (2) FAIL CLOSED. A baseline file that is empty, malformed, misnamed, stale against its pin, or
//     carries a key, a module or a type the schema does not define must refuse to load. Each
//     control writes a physical file and reads it through the production loader, because a
//     baseline that quietly fails to load is a module that quietly stops being scored.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { M4_DIVERGED_TAXONOMY } from "../diverged-clones.js";
import type { Finding, Severity } from "../findings.js";
import type { QuickScanReport } from "../quick-scan.js";
import {
  EXTERNAL_CORPUS,
  FLOOR_CLAIM_TRIAGE,
  floorClaimingNotes,
  fpFloorViolations,
  FREE_TIER_EXPECTATIONS,
  isMutationBaseline,
  revalidateNotRunReasons,
  scoreExternalBaseline,
  scoreFreeTierExpectation,
  scoreMutationBaseline,
  type ExternalTarget,
} from "./external-corpus.js";
import { baselineFileFromConstants, corpusBaselineParity, serializeCorpusBaselineFile } from "./corpus-baseline-parity.js";
import { CORPUS_BASELINE_DIR, CORPUS_MODULE_KEYS, loadCorpusBaselines, parseCorpusBaselineFile, renderCorpusBaselineTable, scorerModules, type CorpusBaselineFile } from "./corpus-baseline-schema.js";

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
const constantRows = EXTERNAL_CORPUS.reduce((sum, target) => sum + Object.keys(target.modules).length, 0);

describe("the baseline files state what the scorer's constants state", () => {
  it("loads one file per registered target and every row the constants hold, with zero differences", () => {
    const report = corpusBaselineParity(files);
    expect(report.differences).toEqual([]);
    expect(report.targets).toBe(EXTERNAL_CORPUS.length);
    expect(report.rows).toBe(constantRows);
    // More values than rows, or the comparison only looked at whether rows exist.
    expect(report.values).toBeGreaterThan(constantRows * 3);
    expect(constantRows).toBeGreaterThan(100);
  });

  it("lists the orderings that differ, which are the movements to read before the constants are removed", () => {
    // Pinned on purpose: a third entry is a new movement nobody has read yet. Remove one only by
    // making the two sides agree.
    expect(corpusBaselineParity(files).reordered.map((line) => line.slice(0, line.indexOf(":")))).toEqual(["tanstack-com", "free-tier expectations"]);
    expect(corpusBaselineParity(files).reordered[0]).toContain("the constants list M1-boundary, M4, M4-diverged, M5-knip, M5-slop, M6-indicator, M7, M8-intent, M8, M9, M10; the files list M1-boundary, M4, M4-diverged, M5-knip, M5-slop, M6-indicator, M7, M8, M8-intent, M9, M10");
  });

  it("names the row and the field when one number, one note, one flag or one reason differs", () => {
    const edited = copies();
    const count = firstRow(edited, "finding-count", (entry) => !entry.fpFloor);
    count.entry.total += 1;
    count.entry.note = `${count.entry.note} Edited.`;
    const floor = firstRow(edited, "finding-count", (entry) => entry.fpFloor === true);
    delete floor.entry.fpFloor;
    const notRun = firstRow(edited, "not-assessed");
    notRun.entry.falsifier = "true";
    const relicensed = [...edited.values()][0]!;
    relicensed.target.license = `${relicensed.target.license}, edited`;
    // Exactly these five, each named by row and field, and nothing else.
    expect(corpusBaselineParity(edited).differences.map((line) => line.slice(0, line.indexOf(": "))).sort()).toEqual([
      `${count.slug}:${count.module}.total`,
      `${count.slug}:${count.module}.note`,
      `${floor.slug}:${floor.module}.fpFloor`,
      `${notRun.slug}:${notRun.module}.falsifier`,
      `${relicensed.slug} target.license`,
    ].sort());
  });

  it("reports a row, a target, a free-tier expectation or a floor-claim disposition that only one side has", () => {
    const edited = copies();
    const row = firstRow(edited, "finding-count", (entry) => entry.floorClaimDisposition === undefined);
    delete edited.get(row.slug)!.modules[row.module];
    const withFreeTier = [...edited.values()].find((file) => file.freeTier)!;
    delete withFreeTier.freeTier;
    const claimed = firstRow(edited, "finding-count", (entry) => entry.floorClaimDisposition !== undefined);
    delete claimed.entry.floorClaimDisposition;
    const dropped = [...edited.keys()].find((slug) => ![row.slug, withFreeTier.slug, claimed.slug].includes(slug))!;
    edited.delete(dropped);
    edited.set("unlisted", copy([...files.values()][0]!));
    const differences = corpusBaselineParity(edited).differences;
    expect(differences.some((line) => line.startsWith(`${row.slug}:${row.module}.counted: `) && line.endsWith("data nothing"))).toBe(true);
    expect(differences.some((line) => line.startsWith(`${withFreeTier.slug} freeTier.mustNotScoreF: `))).toBe(true);
    expect(differences.some((line) => line.startsWith(`${claimed.slug}:${claimed.module} floor-claim disposition: `))).toBe(true);
    expect(differences).toContain(`${dropped}: no baseline file`);
    expect(differences).toContain("unlisted: a baseline file for a target the constants do not list");
  });

  it("carries every free-tier expectation and every floor-claim disposition, so neither can be left behind", () => {
    const withFreeTier = [...files.values()].filter((file) => file.freeTier).map((file) => file.slug).sort();
    expect(withFreeTier).toEqual(FREE_TIER_EXPECTATIONS.map((expectation) => expectation.slug).sort());
    const dispositions = [...files.values()].flatMap((file) => CORPUS_MODULE_KEYS.flatMap((module) => {
      const entry = file.modules[module];
      return entry?.kind === "finding-count" && entry.floorClaimDisposition ? [`${file.slug}:${module}`] : [];
    }));
    expect(dispositions.sort()).toEqual(FLOOR_CLAIM_TRIAGE.map((triage) => triage.key).sort());
    expect(dispositions.length).toBeGreaterThan(0);
  });
});

function finding(taxonomy: string, severity: Severity = "High"): Finding {
  return { id: "X", title: "", severity, confidence: "Confirmed", category: "", taxonomy, location: "app/page.tsx:1", status: "Open", evidence: "", impact: "", fix: "", value: 3, ease: 3, safety: 3, mechanical: true };
}

// One finding per module, so every count baseline is scored against a real, non-zero observation.
const ONE_PER_MODULE: Finding[] = [
  "M1 — Server Action missing authorization check", "M4 — Duplication", M4_DIVERGED_TAXONOMY, "M5 — Slop / dead code", "M5 — Else after return",
  "M6 — Indicator: cookie parsing", "M7 — Nested-loop join", "M8 — No automated test suite", "M8 — Call-count-only test", "M9 — Accidental dynamic rendering", "M10 — Data classification",
].map((taxonomy) => finding(taxonomy));

const fromData = (target: ExternalTarget): ExternalTarget => ({ ...target, modules: scorerModules(fileOf(target.slug)) });
const byModule = <T extends { module: string }>(rows: T[]): T[] => [...rows].sort((a, b) => a.module.localeCompare(b.module));

describe("the real scorers score the files exactly as they score the constants", () => {
  it("scoreExternalBaseline and revalidateNotRunReasons produce the same rows for every target", () => {
    let scored = 0;
    let revalidated = 0;
    for (const target of EXTERNAL_CORPUS) {
      for (const findings of [[], ONE_PER_MODULE]) {
        const constants = scoreExternalBaseline(target, findings);
        expect(byModule(scoreExternalBaseline(fromData(target), findings))).toEqual(byModule(constants));
        scored += constants.length;
        const stale = revalidateNotRunReasons(target, findings);
        expect(byModule(revalidateNotRunReasons(fromData(target), findings))).toEqual(byModule(stale));
        revalidated += stale.length;
      }
    }
    // Every count baseline was scored twice, and every not-run module was caught producing a finding once.
    const counts = EXTERNAL_CORPUS.flatMap((target) => Object.values(target.modules)).filter((row) => "counted" in row).length;
    expect(scored).toBe(counts * 2);
    expect(revalidated).toBe(constantRows - counts - EXTERNAL_CORPUS.filter((target) => isMutationBaseline(target.modules.M8)).length);
    expect(revalidated).toBeGreaterThan(0);
  });

  it("scoreMutationBaseline prints the same claim for a reproduced run and for a drifted one", () => {
    let scored = 0;
    for (const target of EXTERNAL_CORPUS) {
      const constant = target.modules.M8;
      if (!isMutationBaseline(constant)) continue;
      const data = fromData(target).modules.M8;
      if (!isMutationBaseline(data)) throw new Error(`${target.slug}: the file's M8 is not a mutation baseline`);
      for (const actual of [constant, { ...constant, killed: constant.killed + 3 }]) {
        expect(scoreMutationBaseline(target.slug, data, actual)).toEqual(scoreMutationBaseline(target.slug, constant, actual));
        scored++;
      }
    }
    expect(scored).toBeGreaterThan(0);
  });

  it("the floor policy reads the same floors, and none is saturated", () => {
    const data = EXTERNAL_CORPUS.map(fromData);
    const key = (claim: { slug: string; module: string; counted: number }): string => `${claim.slug}:${claim.module}=${claim.counted}`;
    expect(floorClaimingNotes(data).map(key).sort()).toEqual(floorClaimingNotes().map(key).sort());
    expect(floorClaimingNotes(data).length).toBeGreaterThan(0);
    // GitLab #1068's adjudication left no declared floor carrying a graded row. A saturated floor is
    // not a state the files may rest in: this is the check that would name it.
    expect(fpFloorViolations(data)).toEqual([]);
    const flagged = data.flatMap((target) => Object.values(target.modules)).filter((row) => "fpFloor" in row && row.fpFloor).length;
    expect(flagged).toBe(EXTERNAL_CORPUS.flatMap((target) => Object.values(target.modules)).filter((row) => "fpFloor" in row && row.fpFloor).length);
    expect(flagged).toBeGreaterThan(0);
  });

  it("scoreFreeTierExpectation scores the same rows from a file's expectation", () => {
    const loudF = { grade: "F", score: 10, total: 1, findings: [finding("M1 — Broken access control")], indicators: [], informational: [] } as unknown as QuickScanReport;
    const quietA = { grade: "A", score: 97, total: 0, findings: [], indicators: [], informational: [] } as unknown as QuickScanReport;
    for (const expectation of FREE_TIER_EXPECTATIONS) {
      const data = { slug: expectation.slug, ...fileOf(expectation.slug).freeTier! };
      for (const report of [loudF, quietA]) expect(scoreFreeTierExpectation(data, report)).toEqual(scoreFreeTierExpectation(expectation, report));
    }
  });
});

describe("the files are exactly what the constants generate", () => {
  it("regenerating every file from the constants reproduces its committed bytes", () => {
    for (const target of EXTERNAL_CORPUS) {
      const regenerated = serializeCorpusBaselineFile(baselineFileFromConstants(target, fileOf(target.slug), () => undefined));
      expect(regenerated, target.slug).toBe(readFileSync(join(CORPUS_BASELINE_DIR, `${target.slug}.json`), "utf8"));
    }
  });

  it("refuses to carry an old measurement date onto a number that moved", () => {
    // The file on record says one number is different from what the constants now say: that row moved.
    const previous = copies();
    const moved = firstRow(previous, "finding-count");
    moved.entry.total += 1;
    const target = EXTERNAL_CORPUS.find((candidate) => candidate.slug === moved.slug)!;
    expect(() => baselineFileFromConstants(target, previous.get(moved.slug), () => undefined)).toThrow(`${moved.slug}:${moved.module} (its numbers moved)`);
    const dated = baselineFileFromConstants(target, previous.get(moved.slug), () => "2026-11-21").modules;
    expect(dated[moved.module]).toMatchObject({ measuredOn: "2026-11-21" });
    // Every row that did not move keeps the date it already had.
    let kept = 0;
    for (const module of CORPUS_MODULE_KEYS) {
      const before = fileOf(moved.slug).modules[module];
      if (module === moved.module || !before || before.kind === "not-assessed") continue;
      expect(dated[module], module).toMatchObject({ measuredOn: before.measuredOn });
      kept++;
    }
    expect(kept).toBeGreaterThan(0);
  });
});

// GitLab #1119, MR 284 finding 284-R1-1: `sync` carried a row's old date whenever its numbers were
// unchanged, whatever else about the row had changed. A date is the claim "the run on this day, against
// this tree, produced this note": the pin and the note are part of that claim as much as the numbers are.
describe("sync keeps a row's measurement date only while nothing the date vouches for has changed", () => {
  const today = "2026-11-21";
  const measuredOnDay = "2026-11-20";
  const assessed = (file: CorpusBaselineFile): Module[] => CORPUS_MODULE_KEYS.filter((module) => file.modules[module] !== undefined && file.modules[module]!.kind !== "not-assessed");
  // A row with a stated date other than the one these tests give, so a kept date and a given one differ.
  const subject = firstRow(files, "finding-count", (entry) => typeof entry.measuredOn === "string" && entry.measuredOn !== measuredOnDay);
  const target = EXTERNAL_CORPUS.find((candidate) => candidate.slug === subject.slug)!;
  const previous = fileOf(subject.slug);
  const withNote = (note: string): ExternalTarget => ({ ...target, modules: { ...target.modules, [subject.module]: { ...target.modules[subject.module], note } } }) as ExternalTarget;
  const parsed = (file: CorpusBaselineFile): CorpusBaselineFile => parseCorpusBaselineFile(serializeCorpusBaselineFile(file), `${subject.slug}.json`, today);

  it("refuses a pin bump with unchanged numbers when no date is given, and names every row", () => {
    const bumped: ExternalTarget = { ...target, commit: "e".repeat(40) };
    const rows = assessed(previous);
    expect(rows.length).toBeGreaterThan(1);
    let thrown = "";
    try {
      baselineFileFromConstants(bumped, previous, () => undefined);
    } catch (error) {
      thrown = (error as Error).message;
    }
    for (const module of rows) expect(thrown, module).toContain(`${subject.slug}:${module} (the target's pin changed)`);
  });

  it("stamps the given date on every row of a pin bump whose notes state it", () => {
    const bumped = {
      ...target,
      commit: "e".repeat(40),
      modules: Object.fromEntries(Object.entries(target.modules).map(([module, row]) => [module, "note" in row ? { ...row, note: `${row.note} Re-measured ${measuredOnDay} at the new pin.` } : row])),
    } as ExternalTarget;
    const dated = parsed(baselineFileFromConstants(bumped, previous, () => measuredOnDay));
    for (const module of assessed(previous)) expect(dated.modules[module], module).toMatchObject({ measuredOn: measuredOnDay });
    expect(dated.pin.commit).toBe("e".repeat(40));
  });

  it("takes the given date for a re-confirmed row whose note gains a new date, and asks for one", () => {
    const reconfirmed = withNote(`${(target.modules[subject.module] as { note: string }).note} RE-MEASURED ${measuredOnDay}, unchanged.`);
    expect(() => baselineFileFromConstants(reconfirmed, previous, () => undefined)).toThrow(`${subject.slug}:${subject.module} (its note changed)`);
    expect(parsed(baselineFileFromConstants(reconfirmed, previous, () => measuredOnDay)).modules[subject.module]).toMatchObject({ measuredOn: measuredOnDay });
  });

  it("lets a given date replace an old one that a rewritten note no longer states", () => {
    const rewritten = withNote(`RE-MEASURED ${measuredOnDay}, same value.`);
    const out = baselineFileFromConstants(rewritten, previous, () => measuredOnDay);
    expect(out.modules[subject.module]).toMatchObject({ measuredOn: measuredOnDay });
    expect(parsed(out).modules[subject.module]).toMatchObject({ measuredOn: measuredOnDay });
  });

  it("keeps the date of every row whose pin, numbers and note are unchanged, and asks only about the one that changed", () => {
    const asked: string[] = [];
    const out = baselineFileFromConstants(withNote(`RE-MEASURED ${measuredOnDay}, same value.`), previous, (module) => {
      asked.push(module);
      return measuredOnDay;
    });
    expect(asked).toEqual([subject.module]);
    let kept = 0;
    for (const module of assessed(previous)) {
      if (module === subject.module) continue;
      expect(out.modules[module], module).toMatchObject({ measuredOn: (previous.modules[module] as { measuredOn: unknown }).measuredOn });
      kept++;
    }
    expect(kept).toBeGreaterThan(0);
    // Nothing touched: the whole file comes back with no date asked for at all.
    expect(serializeCorpusBaselineFile(baselineFileFromConstants(target, previous, () => { throw new Error("no date should be asked for"); }))).toBe(readFileSync(join(CORPUS_BASELINE_DIR, `${subject.slug}.json`), "utf8"));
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
      expect(table).toContain(`| ${slug} | ${module} | ${entry.counted}/${entry.total}${entry.fpFloor ? " floor" : ""} | ${date} |`);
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
    modules: Object.fromEntries(CORPUS_MODULE_KEYS.map((module) => [module, count()])),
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

// GitLab #2872: with every registered target carrying a row for every module (tanstack-com's M10 became a
// not-assessed row under GitLab #2079), no real target reaches the branches below; only a constants set
// with a hole or a stray entry does. The constants parameter is the production seam, and these rows give it those shapes.
describe("the parity comparison and the file generator on constants that have a hole or a stray entry", () => {
  it("skips a module the constants do not list, so the generated file carries no row for it", () => {
    const subject = firstRow(files, "finding-count");
    const target = EXTERNAL_CORPUS.find((candidate) => candidate.slug === subject.slug)!;
    const rest = Object.fromEntries(Object.entries(target.modules).filter(([module]) => module !== subject.module));
    const holed = { ...target, modules: rest } as ExternalTarget;
    const generated = baselineFileFromConstants(holed, undefined, () => "2026-11-21");
    expect(Object.keys(generated.modules)).not.toContain(subject.module);
    expect(Object.keys(generated.modules)).toHaveLength(Object.keys(rest).length);
    expect(Object.keys(baselineFileFromConstants(target, undefined, () => "2026-11-21").modules)).toContain(subject.module);
  });

  it("names a free-tier expectation with no file and a floor-claim disposition for a row the constants do not list", () => {
    const constants = {
      corpus: EXTERNAL_CORPUS,
      freeTier: [...FREE_TIER_EXPECTATIONS, { ...FREE_TIER_EXPECTATIONS[0]!, slug: "no-such-target" }],
      floorTriage: [...FLOOR_CLAIM_TRIAGE, { key: "no-such-target:M4", disposition: "kept" }],
    };
    const { differences } = corpusBaselineParity(files, constants);
    expect(differences).toContain("no-such-target: a free-tier expectation with no baseline file to hold it");
    expect(differences).toContain("no-such-target:M4: a floor-claim disposition for a row the constants do not list");
    expect(corpusBaselineParity(files).differences).toEqual([]);
  });
});
