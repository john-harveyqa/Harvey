// GitLab #1168 — the per-module, per-tier effectiveness result reaches the engagement document and
// the rendered report whole, or is withheld whole with its reason.
//
// The controls below are seeded into an artifact this file builds for itself, so they do not depend
// on which modules the real result scores today. The last block runs the real upstream result
// through the same path and asserts only what must hold for any result: every row it produced is
// delivered or accounted for, and the report says so.

import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, MODULES } from "./audit-coverage.js";
import { engagementEffectiveness } from "./effectiveness-engagement.js";
import { EFFECTIVENESS_CELL_LABEL, EFFECTIVENESS_FALLBACK, EFFECTIVENESS_MODULES, EFFECTIVENESS_TIERS, buildEffectivenessSection, clientReferenceText, effectivenessClientRow, effectivenessClientSource, effectivenessClientView, effectivenessHeadline, effectivenessJson, effectivenessLedger, effectivenessModuleTitle, effectivenessWithheldText, formatEffectivenessSummary, isPlainClientText, validateEffectivenessSectionV1, type EffectivenessRowV1, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import { buildEffectivenessResult, serializeEffectivenessResult } from "./effectiveness-result.js";
import { PRODUCER_TIERS, UNNAMED_STAND_IN, UNRECORDED_SCHEDULE } from "./effectiveness-schema.js";
import { validateFindings, type CoverageRow, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";
import { assembleDeliveredDocument } from "./audit-replay-delivery.js";
import { setDeclaredCredentials } from "./secret-redact.js";
import { buildHtml } from "../report-template/render.mjs";
import { effectivenessAppendix, effectivenessSection, reconcileEffectivenessHtml } from "../report-template/sections.mjs";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { unresolvableReferences } from "../tools/issue-reference-census.mjs";

type Observation = Record<string, unknown> & { id: string; module: string; tier: string; state: string };
interface Artifact { schema: number; measuredAt: string; sourceRevision?: string; denominator: Record<string, number>; cells: Record<string, unknown>[]; observations: Observation[]; problems: string[]; ok: boolean }

const REVISION = "a".repeat(40);
const confusion = (tp: number, fn: number, fp: number, tn: number) => {
  const ratio = (n: number, d: number) => (d === 0 ? 0 : n / d);
  const precision = ratio(tp, tp + fp), recall = ratio(tp, tp + fn), fpr = ratio(fp, fp + tn);
  return { tp, fn, fp, tn, precision, recall, f1: ratio(2 * precision * recall, precision + recall), fpr, youden: recall - fpr };
};
const words = (tag: string, extra: Record<string, unknown> = {}) => ({ measured: `seeded items for ${tag}`, source: `seeded origin for ${tag}`, change: `seeded change for ${tag}`, standIns: [] as string[], limits: [`seeded limit for ${tag}`], ...extra });
const scored = (module: string, tier: string, name: string, counts: [number, number, number, number], extra: Record<string, unknown> = {}): Observation => ({
  state: "scored", id: `${module}/${tier}/${name}`, module, tier, observation: `seeded pair for ${module} at ${tier}`, doesNotEstablish: [`field rates for ${module}`],
  metric: counts[2] + counts[3] === 0 ? "recall-only" : counts[0] + counts[1] === 0 ? "specificity-only" : "precision-recall-f1",
  population: { positives: counts[0] + counts[1], negatives: counts[2] + counts[3], liveNotScored: 0, noRuleGaps: 0 }, confusion: confusion(...counts), rows: [],
  provenance: { producer: `src/seeded-${module}.ts#detect`, tool: "seeded detector", inputs: [{ path: `fixtures/${module}`, sha256: "b".repeat(64) }], command: "seeded --json", cadence: "every pull request" },
  pairing: { masking: { state: "excluded", reason: "one fixture per row" } }, plain: words(module), problems: [], ...extra,
});
const UNPAIRED = { kind: "structural", claim: "no benign twin is planted for this class (see #1090)", provenance: "MEASURED 2026-12-01 — the answer key holds one positive row", falsifier: "exit 0 once a twin row exists", side: "negatives" };

const unscored = (tag: string, whole = true) => ({ producerId: `detector:${tag}`, whole, families: [`${tag} family`], name: `Seeded check ${tag}`, why: `No planted example exists for ${tag}.`, reason: { kind: "empirical", claim: `seeded claim for ${tag} in src/seeded.ts`, provenance: "MEASURED 2026-12-24 — seeded", falsifier: "seeded --check" } });
/** `scored` whole detectors, then the ones not scored; a part is of one of the scored ones. */
const cover = (scoredCount: number, ...missing: ReturnType<typeof unscored>[]) => ({ registered: scoredCount + missing.filter((u) => u.whole).length, scored: scoredCount, inPart: missing.filter((u) => !u.whole).length, unscored: missing });

/** A complete, valid upstream artifact: ten modules, four tiers, every state, and no dependence on the real corpus. */
function artifact(): Artifact {
  const observations: Observation[] = [];
  for (const [index, module] of AUDIT_MODULES.entries()) {
    observations.push(scored(module, "free", "seeded-pair", [3 + index, 1, 1, 2 + index]));
    if (module === "M3") observations.push(scored(module, "free", "seeded-recall-only", [2, 0, 0, 0], { pairing: { masking: { state: "excluded", reason: "one fixture per row" }, unpaired: UNPAIRED }, plain: words(module, { why: "seeded reason for the empty side" }) }));
    if (index % 2 === 0) observations.push({ state: "scored-by-venue", id: `${module}/connected/seeded-venue`, module, tier: "connected", observation: `${module} rows scored by a live suite`, doesNotEstablish: ["any rate"], venue: { what: "a suite that runs the tool live", invokes: "src/seeded.test.ts", cadence: "every pull request" }, population: { positives: 2, negatives: 2 }, rowIds: ["a", "b", "c", "d"], plain: words(`${module} venue`, { standIns: ["a seeded suite that runs the tool"] }) });
    else observations.push({ state: "not-assessed", id: `${module}/connected/seeded-gap`, module, tier: "connected", observation: `2 ${module} producers and no scorer`, doesNotEstablish: ["any rate — nothing was measured"], population: { producers: 2, positives: 1, negatives: 0 }, producerIds: ["p1", "p2"], rowIds: ["x"], reason: { kind: "structural", claim: `No scorer binds the ${module} connected producers to a labelled pair (tracked as #887)`, provenance: "MEASURED 2026-12-01 — no observation enumerated", falsifier: "a scorer emits a scored row for this cell" }, substituteGates: index === 1 ? [{ what: "the nightly live validation", cadence: "nightly" }] : [], plain: words(`${module} gap`, { why: `seeded reason for the ${module} gap`, standIns: index === 1 ? ["a seeded nightly check"] : [] }), problems: [] });
    for (const tier of ["dynamic", "paid"]) observations.push({ state: "not-applicable", id: `${module}/${tier}/no-registered-producer`, module, tier, observation: `no producer for ${module} at ${tier}`, reason: "no producer population; nothing to measure", doesNotEstablish: [] });
  }
  const cells = AUDIT_MODULES.flatMap((module, index) => PRODUCER_TIERS.map((tier) => {
    const mine = observations.filter((o) => o.module === module && o.tier === tier);
    const state = tier === "free" ? "scored" : tier === "connected" ? (index % 2 === 0 ? "scored-by-venue" : "not-assessed") : "not-applicable";
    return { module, tier, producers: tier === "free" ? 3 : tier === "connected" ? 2 : 0, producerIds: [], observationIds: mine.map((o) => o.id), coverage: tier === "free" ? cover(3) : tier !== "connected" ? cover(0) : index % 2 === 0 ? cover(2) : cover(0, unscored(`${module} first`), unscored(`${module} second`)), state };
  }));
  return { schema: 1, measuredAt: "2026-12-01", sourceRevision: REVISION, denominator: { producers: 60, trueFindingProducers: 50, corpusRows: 120, modules: 10, tiers: 4 }, cells, observations, problems: [], ok: true };
}
const serialize = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`;
const sectionOf = (mutate: (a: Artifact) => void = () => {}, options: { expectedRevision?: string } = { expectedRevision: REVISION }): EffectivenessSectionV1 => {
  const a = artifact();
  mutate(a);
  return buildEffectivenessSection(serialize(a), options);
};
const delivered = (section: EffectivenessSectionV1) => {
  if (section.state !== "delivered") throw new Error(`expected a delivered section, got ${section.state}: ${section.reasonCode}`);
  return section;
};
const withheld = (section: EffectivenessSectionV1) => {
  if (section.state !== "not-assessed") throw new Error("expected a withheld section, got a delivered one");
  return section;
};
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

const meta = (over: Partial<ReportMeta> = {}): ReportMeta => ({
  client: "Acme", subtitle: "Q4 audit", date: "2026-12-01", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7,
  tenantIsolation: "Verified", authModel: "Supabase", headline: "Audit", scope: "the app repo", methodology: "ten modules", outOfScope: "infrastructure", ...over,
});
const coverage: CoverageRow[] = AUDIT_MODULES.map((module) => ({ module, name: MODULES[module].name, status: "ran" }));
const doc = (over: Partial<FindingsDocument> = {}): FindingsDocument => ({ meta: meta(), findings: [], coverage, ...over });
const visible = (html: string): string => html.replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s+/g, " ");
const frontHtml = (html: string): string => /<section class="effectiveness"[\s\S]*?<\/section>/.exec(html)?.[0] ?? "";
const appendixHtml = (html: string): string => /<section class="effectiveness effectiveness-appendix"[\s\S]*?<\/section>/.exec(html)?.[0] ?? "";
const sectionHtml = (html: string): string => frontHtml(html) + appendixHtml(html);

describe("effectiveness section: built from the upstream artifact without recomputation", () => {
  it("delivers every produced row and every module/tier cell, bound to the artifact's digest", () => {
    const a = artifact();
    const serialized = serialize(a);
    const section = delivered(buildEffectivenessSection(serialized, { expectedRevision: REVISION }));
    expect(section.source).toEqual({ sha256: createHash("sha256").update(serialized).digest("hex"), schema: 1, measuredAt: "2026-12-01", sourceRevision: REVISION, command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json" });
    expect(section.rows.map((row) => row.id)).toEqual(a.observations.map((o) => o.id));
    expect(section.cells.map((cell) => `${cell.module}/${cell.tier}`)).toEqual(AUDIT_MODULES.flatMap((module) => PRODUCER_TIERS.map((tier) => `${module}/${tier}`)));
    expect(section.accounting).toEqual({ rows: { produced: a.observations.length, delivered: a.observations.length, withheld: 0 }, cells: { produced: AUDIT_MODULES.length * 4, delivered: AUDIT_MODULES.length * 4, withheld: 0 } });
    expect(validateEffectivenessSectionV1(section)).toEqual([]);
    expect(effectivenessLedger(section, section)).toMatchObject({ ok: true, errors: [] });
  });

  it("states each rate with its numerator and denominator, taken from the artifact's own counts", () => {
    const row = delivered(sectionOf()).rows.find((candidate) => candidate.id === "M4/free/seeded-pair")!;
    // M4 is index 3: tp 6, fn 1, fp 1, tn 5.
    expect(row.rates).toEqual([{ name: "recall", numerator: 6, denominator: 7 }, { name: "precision", numerator: 6, denominator: 7 }, { name: "specificity", numerator: 5, denominator: 6 }]);
    expect(row.population).toEqual({ positives: 7, negatives: 6, producers: null, listedNotScored: 0, recordedGaps: 0 });
    expect(effectivenessHeadline(row)).toBe("M4, free tier. Scored: recall 6 of 7 planted defects caught (85.7%); precision 6 of 7 flagged rows were planted defects (85.7%); specificity 5 of 6 benign lookalikes left unflagged (83.3%)");
    expect(row).toMatchObject({ cadence: "every pull request", limitations: ["field rates for M4"], provenance: { producer: "src/seeded-M4.ts#detect", tool: "seeded detector" } });
  });

  it("a one-sided population quotes only the rate it measured, with the reason the other side is empty", () => {
    const row = delivered(sectionOf()).rows.find((candidate) => candidate.id === "M3/free/seeded-recall-only")!;
    expect(row.rates).toEqual([{ name: "recall", numerator: 2, denominator: 2 }]);
    expect(row.notMeasured.map((entry) => entry.name)).toEqual(["precision", "specificity"]);
    expect(row.reason?.claim).toContain("no benign twin is planted");
    // The artifact carries precision 1 for this row (2/2 with no negatives); the delivery does not repeat it as a score.
    expect(effectivenessHeadline(row)).toBe("M3, free tier. Scored: recall 2 of 2 planted defects caught (100%); precision not measured; specificity not measured");
  });

  it("a rate that is not complete does not round up to 100%", () => {
    const row = delivered(sectionOf((a) => { a.observations[0] = scored("M1", "free", "seeded-pair", [9999, 1, 0, 5]); })).rows[0]!;
    expect(effectivenessHeadline(row)).toContain("recall 9999 of 10000 planted defects caught (99.9%)");
  });

  it("names the host of an issue the upstream text cites bare, without guessing one", () => {
    expect(clientReferenceText("the twin gap is #1090's; see GitLab #1168, GitHub #12 (archived), ATC #7 and it&#39;s")).toBe("the twin gap is Harvey tracker item 1090 (host not recorded)'s; see GitLab #1168, GitHub #12 (archived), ATC #7 and it&#39;s");
    const texts = JSON.stringify(delivered(sectionOf()).rows);
    expect(texts).toContain("Harvey tracker item 887 (host not recorded)");
    expect(texts).not.toMatch(/[^&\w]#\d/);
  });
});

describe("effectiveness section: an artifact that is not understood or not complete is withheld whole", () => {
  const cases: [string, string, (a: Artifact) => void, { expectedRevision?: string }?][] = [
    ["unknown schema", "effectiveness-result-schema-unsupported", (a) => { a.schema = 2; }],
    ["stale result", "effectiveness-result-stale", () => {}, { expectedRevision: "c".repeat(40) }],
    ["missing module", "effectiveness-result-incomplete", (a) => { a.observations = a.observations.filter((o) => o.module !== "M7"); a.cells = a.cells.filter((c) => c.module !== "M7"); }],
    ["dropped row", "effectiveness-result-incomplete", (a) => { a.observations = a.observations.filter((o) => o.id !== "M9/free/seeded-pair"); }],
    ["dropped cell", "effectiveness-result-incomplete", (a) => { a.cells = a.cells.filter((c) => !(c.module === "M10" && c.tier === "paid")); }],
    ["duplicate row", "effectiveness-result-incomplete", (a) => { a.observations.push(clone(a.observations[0]!)); }],
    ["invented row outside any cell", "effectiveness-result-incomplete", (a) => { a.observations.push(scored("M2", "paid", "invented", [1, 0, 0, 1])); }],
    ["zero denominator", "effectiveness-result-incomplete", (a) => { a.observations[0] = scored("M1", "free", "seeded-pair", [0, 0, 0, 0]); }],
    ["rate edited apart from its counts", "effectiveness-result-incomplete", (a) => { (a.observations[0]!.confusion as { recall: number }).recall = 1; }],
    ["scored row with no input digests", "effectiveness-result-incomplete", (a) => { (a.observations[0]!.provenance as { inputs: unknown[] }).inputs = []; }],
    ["not-assessed row with no reason", "effectiveness-result-incomplete", (a) => { delete a.observations.find((o) => o.state === "not-assessed")!.reason; }],
    ["result that failed its own checks", "effectiveness-result-failed", (a) => { a.ok = false; a.problems = ["M1/free: a planted positive went dark"]; }],
  ];

  it.each(cases)("%s -> %s, with every produced row accounted for and no score shown", (_name, reasonCode, mutate, options) => {
    const a = artifact();
    mutate(a);
    const section = withheld(buildEffectivenessSection(serialize(a), options ?? { expectedRevision: REVISION }));
    expect(section.reasonCode).toBe(reasonCode);
    expect(section.accounting.rows).toEqual({ produced: a.observations.length, delivered: 0, withheld: a.observations.length });
    expect(section.accounting.cells).toEqual({ produced: a.cells.length, delivered: 0, withheld: a.cells.length });
    expect(validateEffectivenessSectionV1(section)).toEqual([]);
    expect("rows" in section).toBe(false);
    const text = visible(sectionHtml(buildHtml(doc({ effectiveness: section }))));
    expect(text).toContain(effectivenessWithheldText(reasonCode));
    expect(text).not.toContain(section.reason);
    for (const module of AUDIT_MODULES) expect(text).toContain(`${module} ${MODULES[module].name}: not assessed at any tier in this section.`);
    expect(text).not.toMatch(/\d of \d|\d%/);
  });

  it("the same artifact, unseeded, is delivered: each control above fails on its seed and not on the fixture", () => {
    expect(sectionOf().state).toBe("delivered");
    expect(sectionOf(() => {}, {}).state).toBe("delivered");
  });

  it("text that is not a result document is withheld as unreadable", () => {
    for (const serialized of ["not json", "[]", "null"]) expect(withheld(buildEffectivenessSection(serialized)).reasonCode).toBe("effectiveness-result-unreadable");
  });
});

describe("effectiveness section: admission to the engagement document", () => {
  const tampered = (mutate: (section: Extract<EffectivenessSectionV1, { state: "delivered" }>) => void): string[] => {
    const section = clone(delivered(sectionOf()));
    mutate(section);
    return validateFindings(doc({ effectiveness: section })).errors;
  };
  const scoredRow = (section: Extract<EffectivenessSectionV1, { state: "delivered" }>): EffectivenessRowV1 => section.rows.find((row) => row.id === "M5/free/seeded-pair")!;

  it("admits the clean section", () => {
    expect(validateFindings(doc({ effectiveness: sectionOf() }))).toEqual({ ok: true, errors: [] });
  });

  it.each<[string, Parameters<typeof tampered>[0], RegExp]>([
    ["a dropped row", (s) => { s.rows = s.rows.filter((row) => row.id !== "M6/connected/seeded-gap"); }, /effectiveness\.cells M6\/connected: the cell lists row\(s\) that differ from the rows present/],
    ["a dropped row with its accounting edited to match", (s) => { s.rows = s.rows.filter((row) => row.id !== "M6/connected/seeded-gap"); s.accounting.rows = { produced: s.rows.length, delivered: s.rows.length, withheld: 0 }; }, /effectiveness\.cells M6\/connected/],
    ["an invented row", (s) => { s.rows.push({ ...clone(s.rows[0]!), id: "M1/free/invented" }); }, /effectiveness\.cells M1\/free: the cell lists row\(s\) that differ/],
    ["a duplicated row", (s) => { s.rows.push(clone(s.rows[0]!)); }, /effectiveness\.rows: duplicate row M1\/free\/seeded-pair/],
    ["a missing module", (s) => { s.cells = s.cells.filter((cell) => cell.module !== "M8"); s.rows = s.rows.filter((row) => row.module !== "M8"); }, /effectiveness: M8 is missing its free, connected, dynamic, paid tier\(s\); a module that is absent must not read as clean/],
    ["a missing tier of a non-security module", (s) => { s.cells = s.cells.filter((cell) => !(cell.module === "M4" && cell.tier === "paid")); }, /effectiveness: M4 is missing its paid tier/],
    ["an unknown schema version", (s) => { (s as { schemaVersion: number }).schemaVersion = 2; }, /effectiveness: unknown schema \(schemaVersion 2/],
    ["a zero denominator", (s) => { scoredRow(s).rates[0] = { name: "recall", numerator: 0, denominator: 0 }; }, /rates\.recall: zero denominator: a rate over nothing is not a score/],
    ["a denominator that is not the assessed population", (s) => { scoredRow(s).rates[0]!.denominator += 5; }, /rates\.recall: denominator \d+ is not the assessed population/],
    ["a rate with its denominator removed", (s) => { delete (scoredRow(s).rates[0] as { denominator?: number }).denominator; }, /each rate names itself, its numerator and its denominator/],
    ["a scored row with no rate", (s) => { const row = scoredRow(s); row.rates = []; row.notMeasured = []; }, /a scored row must state at least one rate with its denominator/],
    ["a rate on a row that was not scored: a count is not a score", (s) => { s.rows.find((row) => row.state === "not-assessed")!.rates = [{ name: "recall", numerator: 2, denominator: 2 }]; }, /only a scored row may quote a rate; a count is not a score/],
    ["a not-assessed row with its reason removed", (s) => { s.rows.find((row) => row.state === "not-assessed")!.reason = null; }, /a not-assessed row carries its reason and provenance/],
    ["a scored cell whose rows say otherwise", (s) => { s.cells.find((cell) => cell.module === "M7" && cell.tier === "connected")!.state = "scored"; }, /effectiveness\.cells M7\/connected: state scored does not follow from its rows/],
    ["accounting that does not close", (s) => { s.accounting.rows.produced += 1; }, /effectiveness\.accounting\.rows: produced \d+ is not delivered \d+ plus withheld 0/],
    ["a scored row with its limitations removed", (s) => { delete (scoredRow(s) as { limitations?: string[] }).limitations; }, /limitations: expected an array of strings/],
    ["a scored row with its cadence removed", (s) => { scoredRow(s).cadence = null; }, /cadence: a scored row says when it is re-measured/],
  ])("refuses %s", (_name, mutate, message) => {
    const errors = tampered(mutate);
    expect(errors.join("\n")).toMatch(message);
  });

  it("refuses a withheld section that carries rows", () => {
    const section = { ...withheld(sectionOf((a) => { a.schema = 2; })), rows: delivered(sectionOf()).rows };
    expect(validateEffectivenessSectionV1(section)).toContain("effectiveness: a section that was not assessed cannot carry rows or cells");
  });
});

describe("effectiveness ledger: produced equals delivered plus withheld, by identity and content", () => {
  const produced = delivered(sectionOf());

  it.each<[string, (rows: EffectivenessRowV1[]) => EffectivenessRowV1[], string[]]>([
    ["loss", (rows) => rows.filter((row) => row.id !== "M2/free/seeded-pair"), ["rows: M2/free/seeded-pair was produced and not delivered"]],
    ["gain", (rows) => [...rows, { ...rows[0]!, id: "M1/free/invented" }], ["rows: M1/free/invented was delivered and never produced"]],
    ["duplicate", (rows) => [...rows, rows[3]!], [`rows: ${produced.rows[3]!.id} is delivered more than once`]],
    ["change", (rows) => rows.map((row) => (row.id === "M10/free/seeded-pair" ? { ...row, rates: [{ name: "recall" as const, numerator: 12, denominator: 13 }] } : row)), ["rows: M10/free/seeded-pair reached the deliverable changed"]],
  ])("a %s fails it", (_name, mutate, errors) => {
    const ledger = effectivenessLedger(produced, { rows: mutate(clone(produced.rows)), cells: produced.cells });
    expect(ledger).toMatchObject({ ok: false, errors });
  });

  it("several rows of several modules lost in one delivery are each named, in either order", () => {
    const lost = ["M3/free/seeded-recall-only", "M8/connected/seeded-gap", "M10/paid/no-registered-producer"];
    for (const rows of [produced.rows, [...produced.rows].reverse()]) {
      const ledger = effectivenessLedger(produced, { rows: rows.filter((row) => !lost.includes(row.id)), cells: produced.cells });
      expect(ledger.ok).toBe(false);
      expect([...ledger.errors].sort()).toEqual(lost.map((id) => `rows: ${id} was produced and not delivered`).sort());
      expect(ledger.rows).toEqual({ produced: produced.rows.length, delivered: produced.rows.length - 3, withheld: 0 });
    }
    expect(effectivenessLedger(produced, { rows: [...produced.rows].reverse(), cells: [...produced.cells].reverse() }).ok).toBe(true);
  });

  it("a lost or changed module/tier cell fails it, and a withheld result may deliver nothing", () => {
    expect(effectivenessLedger(produced, { rows: produced.rows, cells: produced.cells.slice(1) }).errors).toEqual(["cells: M1/free was produced and not delivered"]);
    expect(effectivenessLedger(produced, { rows: produced.rows, cells: produced.cells.map((cell, index) => (index === 5 ? { ...cell, state: "scored" } : cell)) }).errors).toEqual(["cells: M2/connected reached the deliverable changed"]);
    const held = withheld(sectionOf((a) => { a.ok = false; }));
    expect(effectivenessLedger(held, null)).toMatchObject({ ok: true, withheldReason: "effectiveness-result-failed", rows: { delivered: 0, withheld: produced.rows.length } });
    expect(effectivenessLedger(held, { rows: produced.rows.slice(0, 1), cells: [] }).ok).toBe(false);
    expect(effectivenessLedger(produced, null).ok).toBe(false);
  });
});

describe("effectiveness section: the rendered client report", () => {
  const section = delivered(sectionOf());
  const html = buildHtml(doc({ effectiveness: section }));
  const body = sectionHtml(html);
  const text = visible(body);

  it("shows every module with equal weight: a heading for each in order and all four tiers of each", () => {
    expect([...body.matchAll(/<h3 data-effectiveness-module="([^"]*)">([^<]*)<\/h3>/g)].map((match) => match[2])).toEqual(AUDIT_MODULES.map((module) => `${module} ${MODULES[module].name}`.replace(/&/g, "&amp;")));
    for (const module of AUDIT_MODULES) for (const tier of PRODUCER_TIERS) expect(body).toContain(`data-effectiveness-cell="${module}/${tier}"`);
    expect(text).toContain("Every module is listed, with equal weight.");
    // Every row of every module is in the report, a non-security module's unscored tier included.
    for (const row of section.rows) expect(text).toContain(effectivenessHeadline(row));
    expect(text).toContain("M6, connected tier. Not assessed: 2 producer(s), 1 planted defect(s) and 0 benign lookalike(s) with no score. A gap, not a clean result");
  });

  it("puts the counts, the plain words of each row and the limits in the visible text, and keeps the technical record in the document", () => {
    expect(text).toContain("M5, free tier. Scored: recall 7 of 8 planted defects caught (87.5%); precision 7 of 8 flagged rows were planted defects (87.5%); specificity 6 of 7 benign lookalikes left unflagged (85.7%)");
    for (const expected of ["seeded items for M5", "seeded origin for M5", "seeded change for M5", "seeded limit for M5", "seeded reason for the M6 gap", "seeded origin for M6 gap", "seeded change for M6 gap", "a seeded nightly check", "a seeded suite that runs the tool", "Harvey registers no detector for this module at this tier."]) expect(text).toContain(expected);
    const document = JSON.stringify(section);
    for (const internal of ["src/seeded-M5.ts#detect", "seeded --json", "a scorer emits a scored row for this cell", "MEASURED 2026-12-01 — no observation enumerated", "src/seeded.test.ts"]) {
      expect(document).toContain(internal);
      expect(text).not.toContain(internal);
    }
    expect(text).toContain("The number of detectors, rules or fixtures a module has is an inventory and is never a measure of how well it detects.");
    expect(text).toContain(section.source.sha256);
    expect(text).toContain(REVISION);
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true, errors: [] });
  });

  it("keeps the table and every headline before the findings and the row detail after them", () => {
    const findings = html.indexOf("<h2>Findings</h2>");
    expect(findings).toBeGreaterThan(0);
    const front = frontHtml(html);
    expect(html.indexOf(front)).toBeLessThan(findings);
    expect(html.indexOf(appendixHtml(html))).toBeGreaterThan(findings);
    for (const row of section.rows) expect(visible(front)).toContain(effectivenessHeadline(row));
    expect(front).not.toContain("data-effectiveness-field");
    expect([...appendixHtml(html).matchAll(/<article data-effectiveness-row="([^"]*)"/g)].map((match) => match[1])).toEqual(section.rows.map((row) => row.id));
  });

  const article = (id: string): string => new RegExp(`<article data-effectiveness-row="${id}">[\\s\\S]*?</article>`).exec(html)![0];
  it.each<[string, (page: string) => string, RegExp]>([
    ["a row removed", (page) => page.replace(article("M6/connected/seeded-gap"), ""), /rows: M6\/connected\/seeded-gap was produced and not delivered/],
    ["a row shown twice", (page) => page.replace(article("M9/free/seeded-pair"), (match) => match + match), /rows: M9\/free\/seeded-pair is delivered more than once/],
    ["a denominator changed in the visible fields", (page) => page.replace(article("M5/free/seeded-pair"), (match) => match.replace(/(data-effectiveness-field="\[&quot;rates&quot;,0,&quot;denominator&quot;\]" data-effectiveness-type="number">)8</, "$19<")), /rows: M5\/free\/seeded-pair reached the deliverable changed/],
    ["a denominator removed from the visible fields", (page) => page.replace(article("M5/free/seeded-pair"), (match) => match.replace(/<div class="readiness-field"><dt>rates \/ \[1\] \/ denominator<\/dt>[\s\S]*?<\/div>/, "")), /M5\/free\/seeded-pair/],
    ["a reason removed", (page) => page.replace(article("M6/connected/seeded-gap"), (match) => match.replace(/<div class="readiness-field"><dt>why no score<\/dt>[\s\S]*?<\/div>/, "")), /rows: M6\/connected\/seeded-gap reached the deliverable changed/],
    ["an up-front headline that hides the denominator", (page) => page.replace("recall 7 of 8 planted defects caught (87.5%)", "recall 87.5%"), /row M5\/free\/seeded-pair: the up-front headline differs from the row/],
    ["an appendix headline that hides the denominator", (page) => page.replace(article("M5/free/seeded-pair"), (match) => match.replace("recall 7 of 8 planted defects caught (87.5%)", "recall 87.5%")), /row M5\/free\/seeded-pair: the visible headline differs from the row/],
    ["an up-front headline removed", (page) => page.replace(/<li data-effectiveness-headline="M8\/connected\/seeded-gap">[^<]*<\/li>/, ""), /M8\/connected\/seeded-gap: the headline is not up front exactly once/],
    ["the appendix removed", (page) => page.replace(appendixHtml(page), ""), /effectiveness: missing or duplicated appendix/],
    ["a module's appendix heading dropped", (page) => page.replace(/<h3 data-effectiveness-appendix-module="M7">[^<]*<\/h3>/, ""), /the appendix does not list each module once, in order/],
    ["a not-assessed cell shown as scored", (page) => page.replace('data-effectiveness-cell="M6/connected" data-effectiveness-state="not-assessed"', 'data-effectiveness-cell="M6/connected" data-effectiveness-state="scored"'), /cell M6\/connected|cells: M6\/connected reached the deliverable changed/],
    ["a non-security module's heading dropped", (page) => page.replace(/<h3 data-effectiveness-module="M7">[^<]*<\/h3>/, ""), /the modules are not each listed once, in order/],
    ["the modules reordered behind M1", (page) => page.replace(/(<h3 data-effectiveness-module="M2">[\s\S]*?)(<h3 data-effectiveness-module="M3">[\s\S]*?)(?=<h3 data-effectiveness-module="M4">)/, "$2$1"), /the modules are not each listed once, in order/],
    ["the count-is-not-a-score statement removed", (page) => page.replace("is an inventory and is never a measure of how well it detects", "shows how well it detects"), /a count is not a score did not reach the section/],
    ["the accounting edited", (page) => page.replace(/(data-effectiveness-field="\[&quot;rows&quot;,&quot;delivered&quot;\]" data-effectiveness-type="number">)\d+</, "$11<"), /effectiveness accounting: declared totals differ from the actual rendered rows/],
    ["the section removed", (page) => page.replace(frontHtml(page), ""), /effectiveness: missing or duplicated section/],
  ])("the last-seam check fails on %s", (_name, mutate, message) => {
    const mutated = mutate(html);
    expect(mutated).not.toBe(html);
    const check = reconcileEffectivenessHtml(section, coverage, mutated);
    expect(check.ok).toBe(false);
    expect(check.errors.join("\n")).toMatch(message);
  });

  it("a document with a coverage ledger and no effectiveness record says so for all ten modules", () => {
    const absent = visible(sectionHtml(buildHtml(doc())));
    expect(absent).toContain("Detection effectiveness was not assessed. This document carries no effectiveness record.");
    expect(absent).toContain("(effectiveness-field-absent)");
    for (const module of AUDIT_MODULES) expect(absent).toContain(`${module} ${MODULES[module].name}: not assessed at any tier in this section.`);
    expect(reconcileEffectivenessHtml(undefined, coverage, buildHtml(doc()).replace(/<section class="effectiveness"[\s\S]*?<\/section>/, "")).ok).toBe(false);
    // A hand-authored document with no ledger makes no per-module claim, so it gets no section.
    expect(effectivenessSection(undefined, undefined)).toBe("");
  });

  it("a withheld section cannot be dressed with a row", () => {
    const held = withheld(sectionOf((a) => { a.schema = 2; }));
    const page = buildHtml(doc({ effectiveness: held }));
    expect(reconcileEffectivenessHtml(held, coverage, page).ok).toBe(true);
    expect(reconcileEffectivenessHtml(held, coverage, page.replace("</section>", `${article("M1/free/seeded-pair")}</section>`)).ok).toBe(false);
    expect(reconcileEffectivenessHtml(held, coverage, page.replace(/<li data-effectiveness-module="M4">[^<]*<\/li>/, "")).ok).toBe(false);
  });

  it("refuses to render a document whose section fails admission", () => {
    const broken = clone(section);
    broken.rows = broken.rows.filter((row) => row.module !== "M9");
    expect(() => buildHtml(doc({ effectiveness: broken }))).toThrow(/Invalid effectiveness section/);
  });
});

// GitLab #3420: a cell whose rows are all scored said "Scored" while seven of its eight detectors had no planted example.
describe("the client report names every detector that was not scored", () => {
  const gaps: Record<string, ReturnType<typeof cover>> = {
    "M7/free": cover(1, unscored("hooks"), unscored("images"), unscored("bundles", false)),
    "M8/connected": cover(0, unscored("coverage"), unscored("dry runs")),
    "M3/free": cover(3, unscored("trend", false)),
    "M1/connected": cover(1, unscored("policies")),
  };
  const section = delivered(sectionOf((a) => { for (const cell of a.cells) { const gap = gaps[`${String(cell.module)}/${String(cell.tier)}`]; if (gap) Object.assign(cell, { coverage: gap, producers: gap.registered }); } }));
  const html = buildHtml(doc({ effectiveness: section }));
  const front = visible(frontHtml(html)), appendix = visible(appendixHtml(html));
  const cellAt = (at: string) => section.cells.find((cell) => `${cell.module}/${cell.tier}` === at)!;

  it("reads partly scored in the table, with the count, and says in words which detectors and why", () => {
    expect(["M7/free", "M3/free", "M1/connected", "M8/connected", "M5/free"].map((at) => cellAt(at).state)).toEqual(["partially-scored", "partially-scored", "partially-scored-by-venue", "not-assessed", "scored"]);
    for (const line of [
      "Partly scored (1 of 3 detectors, 1 in part)", "Partly scored (3 of 3 detectors, 1 in part)", "the rest not assessed (1 of 2 detectors)", "Not assessed (0 of 2 detectors)", "Scored (3 of 3 detectors)",
      "Free tier: 1 of 3 detectors has a planted example that scores it (1 only in part). Not scored: Seeded check hooks; Seeded check images; Seeded check bundles.",
      "Free tier: 3 of 3 detectors have a planted example that scores them (1 only in part). Not scored: Seeded check trend.",
      "Connected tier: 0 of 2 detectors have a planted example that scores them. Not scored: Seeded check coverage; Seeded check dry runs.",
      "how well it finds them has not been measured",
    ]) expect(front).toContain(line);
    for (const gap of Object.values(gaps)) for (const entry of gap.unscored) expect(appendix).toContain(`${entry.name} : ${entry.why}`);
    // The internal id, claim and falsifier stay in the result.
    for (const internal of ["detector:hooks", "seeded claim for", "seeded --check"]) expect(html).not.toContain(internal);
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true, errors: [] });
  });

  it.each<[string, (page: string) => string, RegExp]>([
    ["a detector dropped from the sentence under its module", (page) => page.replace("Seeded check hooks; ", ""), /not scored are not each named under their module/],
    ["a whole sentence dropped", (page) => page.replace(/<p data-effectiveness-unscored="M8\/connected">[^<]*<\/p>/, ""), /not scored are not each named under their module/],
    ["a detector and its reason dropped from the appendix", (page) => page.replace(/<li data-effectiveness-unscored-detector="M7\/free" data-effectiveness-part="false"><b>Seeded check images<\/b>[^<]*<\/li>/, ""), /cells: M7\/free reached the deliverable changed/],
    ["a reason changed in the appendix", (page) => page.replace("No planted example exists for trend.", "It is fine."), /cells: M3\/free reached the deliverable changed/],
    ["a part shown as a whole detector", (page) => page.replace('data-effectiveness-unscored-detector="M3/free" data-effectiveness-part="true"', 'data-effectiveness-unscored-detector="M3/free" data-effectiveness-part="false"'), /cells: M3\/free reached the deliverable changed/],
    ["the count hidden in the table", (page) => page.replace("Partly scored (1 of 3 detectors, 1 in part)", "Partly scored"), /cell M7\/free: the visible state differs from the cell/],
    ["the count changed in the table", (page) => page.replace('data-effectiveness-scored="1" data-effectiveness-in-part="1">Partly scored (1 of 3 detectors', 'data-effectiveness-scored="3" data-effectiveness-in-part="1">Partly scored (3 of 3 detectors'), /cells: M7\/free reached the deliverable changed/],
    ["what the counts mean removed", (page) => page.replace("how well it finds them has not been measured", "it is fine"), /what the detector counts mean did not reach the section/],
  ])("the last-seam check fails on %s", (_name, mutate, message) => {
    const mutated = mutate(html);
    expect(mutated).not.toBe(html);
    const check = reconcileEffectivenessHtml(section, coverage, mutated);
    expect(check.ok).toBe(false);
    expect(check.errors.join("\n")).toMatch(message);
  });

  it.each<[string, (cell: ReturnType<typeof cellAt>) => void, string]>([
    ["drops a detector from its list", (cell) => { cell.coverage!.unscored.shift(); }, "2 of 3 detectors are not scored and 1 are named"],
    ["drops the part of a detector from its list", (cell) => { cell.coverage!.unscored.pop(); }, "1 detector(s) are scored in part and 0 unscored part(s) are named"],
    ["counts more detectors scored than it registers", (cell) => { cell.coverage!.scored = 4; }, "the scored detectors are not counted against the 3 registered"],
    ["still calls itself scored", (cell) => { cell.state = "scored"; }, "state scored does not follow from its rows and detectors"],
    ["carries no counts beside cells that do", (cell) => { delete cell.coverage; }, "1 cell(s) do not say which of their detectors are scored, and the others do"],
    ["names a detector by its internal id", (cell) => { cell.coverage!.unscored[0]!.name = "detector:hook-deps"; }, "has a name and a reason in plain words"],
    ["carries a key nobody declared", (cell) => { (cell.coverage!.unscored[0] as unknown as Record<string, unknown>).producerId = "detector:hooks"; }, "only name, part, why are known"],
  ])("a stored section is refused when a cell %s", (_name, change, message) => {
    const edited = clone(section);
    change(edited.cells.find((cell) => cell.module === "M7" && cell.tier === "free")!);
    expect(validateEffectivenessSectionV1(edited).join("\n")).toContain(message);
  });

  it("a result whose cell does not say which detectors are not scored is withheld whole", () => {
    expect(withheld(sectionOf((a) => { delete a.cells[0]!.coverage; })).reasonCode).toBe("effectiveness-result-incomplete");
    expect(withheld(sectionOf((a) => { (a.cells[1]!.coverage as ReturnType<typeof cover>).scored = 1; })).reasonCode).toBe("effectiveness-result-incomplete");
  });

  // PR 282 security review: the stand-in sentences were refused by the check they exist to satisfy, so one name or
  // reason without plain words withheld the whole section. Several cells in one section, name and reason both ways.
  it("a detector whose name or reason has no plain words costs that one sentence, not the section", () => {
    const real = { ...unscored("real"), name: "detector:hook-deps", why: "Run pnpm verify, see #3420." };
    const section = delivered(sectionOf((a) => {
      const at = (cell: string) => a.cells.find((c) => `${String(c.module)}/${String(c.tier)}` === cell)!;
      Object.assign(at("M7/free"), { coverage: cover(1, { ...unscored("named"), name: real.name }, { ...unscored("explained"), why: real.why }) });
      Object.assign(at("M1/connected"), { coverage: cover(1, real) });
      Object.assign(at("M3/free"), { coverage: cover(3, { ...unscored("part", false), name: real.name, why: real.why }) });
    }));
    const held = (at: string) => section.cells.find((cell) => `${cell.module}/${cell.tier}` === at)!.coverage!.unscored;
    const name = "A detector this report has no plain name for", why = "The reason why this detector is not scored is in Harvey's own result, and it has no plain wording for this report.";
    expect(held("M7/free")).toEqual([{ name, part: false, why: "No planted example exists for named." }, { name: "Seeded check explained", part: false, why }]);
    expect(held("M1/connected")).toEqual([{ name, part: false, why }]);
    expect(held("M3/free")).toEqual([{ name, part: true, why }]);
    const page = buildHtml(doc({ effectiveness: section }));
    expect(reconcileEffectivenessHtml(section, coverage, page)).toMatchObject({ ok: true, errors: [] });
    expect(visible(frontHtml(page))).toContain(`Not scored: ${name}; Seeded check explained.`);
    expect(visible(appendixHtml(page)).replace(/&#39;/g, "'")).toContain(`${name} : ${why}`);
    for (const internal of [real.name, "pnpm verify", "#3420"]) expect(page).not.toContain(internal);
  });

  it("a section retained from before detectors were counted is still admitted, and says what its states leave out", () => {
    const retained = clone(delivered(sectionOf()));
    for (const cell of retained.cells) delete cell.coverage;
    expect(validateEffectivenessSectionV1(retained)).toEqual([]);
    const page = buildHtml(doc({ effectiveness: retained }));
    expect(reconcileEffectivenessHtml(retained, coverage, page)).toMatchObject({ ok: true, errors: [] });
    expect(visible(frontHtml(page))).toContain("This record was made before each detector was counted, so a state here does not say that every detector was scored.");
    expect(visible(frontHtml(page))).not.toContain("Not scored:");
  });

  it("carries every unscored detector of the real result to the page, with its reason", () => {
    const result = buildEffectivenessResult({});
    const real = delivered(buildEffectivenessSection(serializeEffectivenessResult(result)));
    const page = buildHtml(doc({ effectiveness: real }));
    expect(reconcileEffectivenessHtml(real, coverage, page)).toMatchObject({ ok: true, errors: [] });
    const shown = { front: visible(frontHtml(page)).replace(/&#39;/g, "'"), appendix: visible(appendixHtml(page)).replace(/&#39;/g, "'") };
    const missing = result.cells.flatMap((cell) => cell.coverage.unscored.filter((entry) => !shown.front.includes(entry.name) || !shown.appendix.includes(entry.why)).map((entry) => `${cell.module}/${cell.tier} ${entry.producerId}`));
    expect(missing).toEqual([]);
    expect(result.cells.flatMap((cell) => cell.coverage.unscored).length).toBeGreaterThan(0);
  });
});

// The scorers add states over time (GitLab #1118): a cell where a venue scores some rows and others
// have no verdict, and whatever comes after it. One new word must not hide the other 39 cells.
describe("a state this report version was not written for", () => {
  const gap = (module: string, name: string): Observation => ({ state: "not-assessed", id: `${module}/connected/${name}`, module, tier: "connected", observation: `1 ${module} producer and no scorer`, doesNotEstablish: ["any rate"], population: { producers: 1, positives: 0, negatives: 0 }, reason: { kind: "structural", claim: "no answer key is planted for this class", provenance: "MEASURED 2026-12-01 — the key holds no row" }, substituteGates: [] });
  // M1 (index 0) and M3 (index 2) hold a venue row at the connected tier; `first` says where the new row goes.
  const mixed = (first: boolean, cellWord: string) => sectionOf((a) => {
    for (const module of ["M1", "M3"]) {
      const at = a.observations.findIndex((o) => o.id === `${module}/connected/seeded-venue`);
      a.observations.splice(first ? at : at + 1, 0, gap(module, "extra-gap"));
      const cell = a.cells.find((candidate) => candidate.module === module && candidate.tier === "connected")!;
      cell.observationIds = a.observations.filter((o) => o.module === module && o.tier === "connected").map((o) => o.id);
      cell.state = cellWord;
    }
  });

  for (const first of [true, false]) for (const cellWord of ["partially-scored-by-venue", "scored-by-venue", "a-word-from-a-later-version"]) {
    it(`a cell a venue scores only in part is delivered as partly scored elsewhere (gap row ${first ? "first" : "last"}, result's own word ${cellWord})`, () => {
      const section = delivered(mixed(first, cellWord));
      expect(section.rows).toHaveLength(artifact().observations.length + 2);
      for (const module of ["M1", "M3"]) expect(section.cells.find((cell) => cell.module === module && cell.tier === "connected")!.state).toBe("partially-scored-by-venue");
      // The cells that did not change keep their own states: the verdict of one cell does not leak into another.
      expect(section.cells.find((cell) => cell.module === "M5" && cell.tier === "connected")!.state).toBe("scored-by-venue");
      expect(section.cells.find((cell) => cell.module === "M2" && cell.tier === "connected")!.state).toBe("not-assessed");
      expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
      const html = buildHtml(doc({ effectiveness: section }));
      expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true });
      const cellText = visible(/<td data-effectiveness-cell="M1\/connected"[\s\S]*?<\/td>/.exec(html)![0]);
      expect(cellText).toContain("Partly scored elsewhere, no rate here; the rest not assessed (2 of 2 detectors)");
      expect(visible(sectionHtml(html))).toContain(effectivenessHeadline(section.rows.find((row) => row.id === "M1/connected/extra-gap")!));
    });
  }

  it("refuses a section that calls a cell scored elsewhere while one of its rows has no verdict", () => {
    const section = clone(delivered(mixed(true, "partially-scored-by-venue")));
    section.cells.find((cell) => cell.module === "M1" && cell.tier === "connected")!.state = "scored-by-venue";
    expect(validateEffectivenessSectionV1(section).join("\n")).toMatch(/effectiveness\.cells M1\/connected: state scored-by-venue does not follow from its rows/);
  });

  const unknownRow = () => sectionOf((a) => {
    const row = a.observations.find((o) => o.id === "M6/connected/seeded-gap")!;
    row.state = "scored-by-sampling";
    row.confusion = confusion(9, 0, 0, 9);
    a.observations.find((o) => o.id === "M9/connected/seeded-venue")!.state = "Later <b>STATE</b> /Users/someone/x";
  });

  it("delivers a row in an unknown state with its text and no score, and keeps every other row", () => {
    const section = delivered(unknownRow());
    const untouched = delivered(sectionOf());
    const changed = ["M6/connected/seeded-gap", "M9/connected/seeded-venue"];
    expect(section.rows.filter((row) => !changed.includes(row.id))).toEqual(untouched.rows.filter((row) => !changed.includes(row.id)));
    const row = section.rows.find((candidate) => candidate.id === "M6/connected/seeded-gap")!;
    expect(row).toMatchObject({ state: "unrecognised", rates: [], notMeasured: [], provenance: null, observation: "2 M6 producers and no scorer", metric: 'none this report version can state: the result gave this row the state "scored-by-sampling"' });
    expect(row.reason?.claim).toBe(untouched.rows.find((candidate) => candidate.id === row.id)!.reason!.claim);
    expect(row.limitations.at(-1)).toMatch(/does not recognise the state of this row.*Treat it as not assessed/);
    // A state word that is not a plain token is not quoted to the client.
    expect(section.rows.find((candidate) => candidate.id === "M9/connected/seeded-venue")!.metric).toBe("none this report version can state: the result gave this row the state a word this report does not print");
    expect(section.cells.find((cell) => cell.module === "M6" && cell.tier === "connected")!.state).toBe("unrecognised");
    expect(effectivenessHeadline(row)).toBe("M6, connected tier. State not recognised by this report version: no score is shown for this row. A gap, not a clean result");
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
    const html = buildHtml(doc({ effectiveness: section }));
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true });
    const text = visible(sectionHtml(html));
    expect(text).toContain(effectivenessHeadline(row));
    expect(text).toContain("State not recognised by this report version; read as not assessed (0 of 2 detectors)");
    expect(text).not.toContain("someone");
  });

  it("refuses an unrecognised row that quotes a rate, or that drops the statement that it is not assessed", () => {
    const quoting = clone(delivered(unknownRow()));
    quoting.rows.find((row) => row.id === "M6/connected/seeded-gap")!.rates = [{ name: "recall", numerator: 9, denominator: 9 }];
    expect(validateEffectivenessSectionV1(quoting).join("\n")).toMatch(/only a scored row may quote a rate/);
    const silent = clone(delivered(unknownRow()));
    silent.rows.find((row) => row.id === "M6/connected/seeded-gap")!.limitations.pop();
    expect(validateEffectivenessSectionV1(silent).join("\n")).toMatch(/a row whose state is not recognised says so/);
  });

  it("delivers a scored row whose metric it cannot state with no rate, and keeps the other scores", () => {
    const section = delivered(sectionOf((a) => { a.observations.find((o) => o.id === "M5/free/seeded-pair")!.metric = "recall-at-k"; }));
    const row = section.rows.find((candidate) => candidate.id === "M5/free/seeded-pair")!;
    expect(row).toMatchObject({ state: "unrecognised", rates: [], metric: 'none this report version can state: the result scored this row with the metric "recall-at-k"' });
    expect(section.cells.find((cell) => cell.module === "M5" && cell.tier === "free")!.state).toBe("unrecognised");
    expect(section.rows.filter((candidate) => candidate.state === "scored")).toHaveLength(delivered(sectionOf()).rows.filter((candidate) => candidate.state === "scored").length - 1);
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
  });

  it("still withholds a row with no state at all", () => {
    expect(withheld(sectionOf((a) => { delete (a.observations[0] as Record<string, unknown>).state; })).reasonCode).toBe("effectiveness-result-incomplete");
  });
});

// The answer key records planted defects that no rule catches, and rows only a live run can score.
// The result leaves both out of its rates; the report must say so beside the rate (PR 246 review, 246-R1-2).
describe("what a rate leaves out is said beside it", () => {
  const withOutside = (noRuleGaps: number, liveNotScored: number) => delivered(sectionOf((a) => {
    // M2 (index 1): tp 4, fn 0 would read "4 of 4"; the seeded pair is [4, 1, 1, 3], so make it a full catch.
    a.observations[a.observations.findIndex((o) => o.id === "M2/free/seeded-pair")] = scored("M2", "free", "seeded-pair", [5, 0, 1, 3], { population: { positives: 5, negatives: 4, liveNotScored, noRuleGaps } });
  }));
  const m2 = (section: ReturnType<typeof delivered>) => section.rows.find((row) => row.id === "M2/free/seeded-pair")!;

  it("a full recall over a population with recorded gaps says how many planted defects it leaves out", () => {
    const section = withOutside(9, 21);
    const row = m2(section);
    expect(row.population).toMatchObject({ positives: 5, recordedGaps: 9, listedNotScored: 21 });
    expect(effectivenessHeadline(row)).toBe("M2, free tier. Scored: recall 5 of 5 planted defects caught (100%); precision 5 of 6 flagged rows were planted defects (83.3%); specificity 3 of 4 benign lookalikes left unflagged (75.0%). Outside these rates: 9 further planted defect(s) that no rule catches are not counted in the recall (recorded gaps: known misses, or classes left out by design); 21 answer-key row(s) that only a live run can score are not scored here");
    expect(row.limitations).toContain('The answer key holds 9 further planted defect(s) for this module and tier that no rule catches (recorded gaps). They are left out of the counts above, so a recall of "N of N caught" here does not mean every planted defect was caught. The result counts them together and does not separate a defect measured as missed from a class left out by design.');
    expect(row.limitations).toContain("21 answer-key row(s) for this module and tier can only be scored by a live run. They are listed here and are not part of the counts above.");
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
    const html = buildHtml(doc({ effectiveness: section }));
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true, errors: [] });
    const text = visible(sectionHtml(html));
    expect(text).toContain("recall 5 of 5 planted defects caught (100%)");
    expect(text).toContain("Outside these rates: 9 further planted defect(s) that no rule catches are not counted in the recall");
    expect(text).toContain("does not mean every planted defect was caught");
    expect(formatEffectivenessSummary(section).join("\n")).toContain("Outside these rates: 9 further planted defect(s)");
  });

  for (const [gaps, live] of [[9, 0], [0, 21]] as const) {
    it(`states only what is there (${gaps} recorded gap(s), ${live} live-only row(s))`, () => {
      const row = m2(withOutside(gaps, live));
      expect(effectivenessHeadline(row).includes("planted defect(s) that no rule catches")).toBe(gaps > 0);
      expect(effectivenessHeadline(row).includes("only a live run can score")).toBe(live > 0);
      expect(row.limitations.some((line) => line.includes("recorded gaps"))).toBe(gaps > 0);
      expect(row.limitations.some((line) => line.includes("only be scored by a live run"))).toBe(live > 0);
    });
  }

  it("a row with nothing left out says nothing about it", () => {
    const row = m2(withOutside(0, 0));
    expect(effectivenessHeadline(row)).not.toContain("Outside");
    expect(row.limitations).toEqual(["field rates for M2"]);
  });

  it("refuses a section whose row keeps the gap count and drops the words for it", () => {
    const section = clone(withOutside(9, 21));
    const row = m2(section);
    row.limitations = row.limitations.filter((line) => !line.includes("recorded gaps"));
    expect(validateEffectivenessSectionV1(section).join("\n")).toMatch(/M2\/free\/seeded-pair\)\.limitations: the planted defects and rows left out of this row's counts \(9 recorded gap\(s\), 21 live-only row\(s\)\) must be stated in words/);
    const page = buildHtml(doc({ effectiveness: withOutside(9, 21) }));
    expect(reconcileEffectivenessHtml(withOutside(9, 21), coverage, page.replace(/\. Outside these rates: [^<]*/, "")).ok).toBe(false);
  });

  it("says it on every row of the real result that leaves something out, whatever its state", () => {
    const section = buildEffectivenessSection(serializeEffectivenessResult(buildEffectivenessResult({})));
    if (section.state !== "delivered") return;
    for (const row of section.rows) {
      const leftOut = row.population.recordedGaps > 0 || row.population.listedNotScored > 0;
      expect(row.limitations.some((line) => /recorded gaps|only be scored by a live run/.test(line)), row.id).toBe(leftOut);
      if (row.state === "scored" || row.state === "scored-by-venue") expect(effectivenessHeadline(row).includes("Outside"), row.id).toBe(leftOut);
    }
  });
});

describe("a projection this report's own checks refuse is withheld, not delivered invalid", () => {
  it("a one-sided score with no reason for its empty side costs the section, with the reason", () => {
    const section = withheld(sectionOf((a) => { delete (a.observations.find((o) => o.id === "M3/free/seeded-recall-only")!.pairing as Record<string, unknown>).unpaired; }));
    expect(section.reasonCode).toBe("effectiveness-section-invalid");
    expect(section.reason).toMatch(/a one-sided score needs the reason its other side is empty/);
    expect(section.accounting).toEqual({ rows: { produced: artifact().observations.length, delivered: 0, withheld: artifact().observations.length }, cells: { produced: AUDIT_MODULES.length * 4, delivered: 0, withheld: AUDIT_MODULES.length * 4 } });
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
  });
});

describe("a path on the measuring machine does not reach the client", () => {
  it("removes it from the fields that are not prose, and withholds the section over a row id that is a path", () => {
    const withPaths = (rowId?: string) => sectionOf((a) => {
      const row = a.observations.find((o) => o.id === "M6/connected/seeded-gap")!;
      if (rowId) {
        row.id = rowId;
        a.cells.find((cell) => cell.module === "M6" && cell.tier === "connected")!.observationIds = [rowId];
      }
      (row.reason as Record<string, unknown>).kind = "unreadable /opt/harvey/capture.json";
      a.measuredAt = "2026-12-01 on /Volumes/work/harvey";
    });
    const section = delivered(withPaths());
    for (const leaked of ["/opt/harvey", "/Volumes/work"]) expect(JSON.stringify(section)).not.toContain(leaked);
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
    const refused = withheld(withPaths("M6/connected/file:///Users/operator/capture.json"));
    expect(refused.reasonCode).toBe("effectiveness-section-invalid");
    expect(JSON.stringify(refused)).not.toMatch(/operator|capture\.json|\/opt\/harvey|\/Volumes\/work/);
    expect(validateFindings(doc({ effectiveness: refused }))).toEqual({ ok: true, errors: [] });
  });

  const PATHS = ["file:///Users/operator/Harvey/src/x.ts", "/opt/harvey-ci/bin/capture.json", "/Volumes/work/Harvey/capture.json", "/Users/operator/Harvey/src/x.ts", "/home/runner/work/capture.json", "/private/tmp/run-1/capture.json", "/var/folders/ab/T/capture.json", "/tmp/harvey-capture/capture.json", "C:\\Users\\operator\\capture.json"];
  for (const path of PATHS) {
    it(`removes ${path.slice(0, 12)}... from a delivered row and from a withheld reason`, () => {
      const section = delivered(sectionOf((a) => {
        const row = a.observations.find((o) => o.id === "M6/connected/seeded-gap")!;
        row.observation = `the capture could not be read: ENOENT: no such file or directory, open '${path}'`;
        (row.reason as Record<string, unknown>).claim = `unreadable capture (${path}); see src/m7-capacity-corpus.ts`;
        row.doesNotEstablish = [`anything about ${path}`, "routes under app/home/page.tsx and fixtures/tmp/a.json"];
      }));
      const json = JSON.stringify(section);
      expect(json).not.toContain(path.slice(0, 12));
      expect(json).toContain("the capture could not be read: ENOENT: no such file or directory, open '[machine path removed]'");
      // A repository-relative path is evidence, and stays, also when a folder in it is named like a machine root.
      expect(json).toContain("unreadable capture ([machine path removed]); see src/m7-capacity-corpus.ts");
      expect(json).toContain("routes under app/home/page.tsx and fixtures/tmp/a.json");
      expect(visible(buildHtml(doc({ effectiveness: section })))).not.toContain(path.slice(0, 12));
      const failed = withheld(sectionOf((a) => { a.ok = false; a.problems = [`could not read ${path}`]; }));
      expect(JSON.stringify(failed)).not.toContain(path.slice(0, 12));
      const incomplete = withheld(sectionOf((a) => { a.observations[0]!.id = `${path} `; a.observations[0]!.observation = ""; }));
      expect(JSON.stringify(incomplete)).not.toContain(path.slice(0, 12));
    });
  }
});

// GitLab #3364: nothing internal reaches the client, whatever the result carries. Every free-text field of every row is
// seeded with a job number and a command of its own, the producer's client words included.
describe("no job id, run id or shell command reaches the rendered report", () => {
  const INTERNAL = /Zzinternal|\b\d{8,}\b|\b[Pp][Nn][Pp][Mm]\b|harvey-tsx|test -f|exit \d|\bgh run\b|\bglab\b|\bjob \d|\bpipeline \d|\.gitlab-ci|heavy[:-]|\bpython scan|\byarn\b|\bmake verify\b|\.py\b|\.toml\b|Dockerfile|\brun \d{3,}/;
  const SHAPES = ["GitLab job 19210721165", "pipeline 2244668800", "gh run view 36117042211", "pnpm validate:calibration", "test -f src/x.ts || exit 127", "tools/harvey-tsx src/cli/x.ts --json", ".gitlab-ci.yml job heavy:connected", "python scan.py", "yarn test", "make verify", "PNPM verify", "capture.toml", "the Dockerfile", "run 12345", "heavy-connected"];
  const SEEDS = SHAPES.map((shape) => `Zzinternal ${shape}`);
  let next = 0;
  const seed = (): string => SEEDS[next++ % SEEDS.length]!;
  const poison = (a: Artifact) => {
    const unknown = a.observations.find((o) => o.id === "M10/connected/seeded-gap")!;
    unknown.state = "scored-by-sampling";
    for (const o of a.observations) {
      o.observation = seed();
      o.doesNotEstablish = (o.doesNotEstablish as string[]).map(seed);
      if (typeof o.reason === "string") o.reason = seed();
      else if (o.reason) Object.assign(o.reason as object, { claim: seed(), provenance: seed(), falsifier: seed(), owner: seed(), decision: seed() });
      if (o.venue) o.venue = { what: seed(), invokes: seed(), cadence: seed() };
      if (o.substituteGates) o.substituteGates = (o.substituteGates as unknown[]).map(() => ({ what: seed(), cadence: seed() }));
      if (o.provenance) Object.assign(o.provenance as object, { producer: seed(), tool: seed(), command: seed(), cadence: seed(), inputs: [{ path: seed(), sha256: "b".repeat(64) }] });
      const pairing = o.pairing as { unpaired?: Record<string, unknown> } | undefined;
      if (pairing?.unpaired) pairing.unpaired = { ...pairing.unpaired, claim: seed(), provenance: seed(), falsifier: seed() };
      const plain = o.plain as Record<string, unknown> | undefined;
      if (plain) o.plain = { measured: seed(), source: seed(), change: seed(), why: seed(), standIns: (plain.standIns as string[]).map(seed), limits: (plain.limits as string[]).map(seed) };
    }
    a.measuredAt = seed();
  };

  it("in any row state, and the document still keeps all of it", () => {
    const section = delivered(sectionOf(poison));
    expect(new Set(section.rows.map((row) => row.state))).toEqual(new Set(["scored", "scored-by-venue", "not-assessed", "not-applicable", "unrecognised"]));
    for (const value of SEEDS) expect(JSON.stringify(section)).toContain(value);
    const html = buildHtml(doc({ effectiveness: section }));
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true, errors: [] });
    expect(visible(sectionHtml(html)).match(INTERNAL)).toBeNull();
    expect(visible(sectionHtml(html))).toContain(EFFECTIVENESS_FALLBACK.source);
    // Every row still says where it came from and what would change it.
    for (const row of section.rows) {
      const client = effectivenessClientRow(row);
      expect(client.whereItCameFrom.length, row.id).toBeGreaterThan(0);
      expect(client.whatWouldChangeIt.length, row.id).toBeGreaterThan(0);
      expect(client.whyNoScore !== undefined, row.id).toBe(row.state === "not-assessed" || (row.state === "scored" && row.reason !== null) || (row.state === "scored-by-venue" && row.reason !== null));
    }
  });

  it.each<[string, (a: Artifact) => void, { expectedRevision?: string }?]>([
    ["unreadable schema", (a) => { a.schema = 2; }],
    ["stale", () => {}, { expectedRevision: "c".repeat(40) }],
    ["failed its own checks", (a) => { a.ok = false; a.problems = SEEDS; }],
    ["incomplete", (a) => { a.observations[0]!.id = SEEDS[0]!; a.observations[0]!.observation = ""; }],
    ["invalid projection", (a) => { a.observations[0]!.id = SEEDS[0]!; (a.cells[0] as { observationIds: string[] }).observationIds = [SEEDS[0]!]; delete (a.observations.find((o) => o.id === "M3/free/seeded-recall-only")!.pairing as Record<string, unknown>).unpaired; }],
  ])("in a withheld section (%s)", (_name, mutate, options) => {
    const section = withheld(sectionOf(mutate, options ?? { expectedRevision: REVISION }));
    const html = buildHtml(doc({ effectiveness: section }));
    expect(visible(sectionHtml(html)).match(INTERNAL)).toBeNull();
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true });
    expect(effectivenessAppendix(section, coverage)).toBe("");
  });

  it("in a document with no record at all, or one whose reason code was edited", () => {
    expect(visible(sectionHtml(buildHtml(doc()))).match(/run-audit|jq -e|--findings-out/)).toBeNull();
    const edited = { ...withheld(sectionOf((a) => { a.schema = 2; })), reasonCode: SEEDS[0]! };
    expect(visible(sectionHtml(buildHtml(doc({ effectiveness: edited })))).match(INTERNAL)).toBeNull();
  });

  it("refuses a sentence that names a file, a command, a job or a run number, and passes a plain one", () => {
    for (const value of [...SHAPES, "see src/a.ts", "run `x`", "job 12", "run 123", "run 36117042211", "set HARVEY_RUN_JOB", "open capacity.json", "[machine path removed]", "it calls runScan", "set CI first", "the scan-runner step", "a PYTHON script", "one line\nand another", "a sentence ".repeat(50)]) expect(isPlainClientText(value), value).toBe(false);
    for (const value of ["It runs once a day on a schedule.", "A live test run recorded on 2026-12-23.", "14 parts of the 2 checks, yes-or-no signals."]) expect(isPlainClientText(value), value).toBe(true);
  });

  it("says in plain words what every row of the real result measured, with no fixed stand-in sentence", () => {
    const section = buildEffectivenessSection(serializeEffectivenessResult(buildEffectivenessResult({})));
    if (section.state !== "delivered") return;
    const fallbacks = Object.values(EFFECTIVENESS_FALLBACK);
    for (const row of section.rows) {
      const client = effectivenessClientRow(row);
      const printed = [client.whatWasMeasured, client.whyNoScore, client.whereItCameFrom, client.whatWouldChangeIt, ...(client.checksThatStandIn ?? []), ...client.limitations].filter((entry): entry is string => entry !== undefined);
      for (const entry of printed) {
        expect(fallbacks, row.id).not.toContain(entry);
        expect(entry, row.id).not.toContain("plain-language wording");
      }
      expect(client.checksThatStandIn?.length ?? 0, row.id).toBe(row.substitutes.length);
    }
    expect(visible(sectionHtml(buildHtml(doc({ effectiveness: section })))).match(INTERNAL)).toBeNull();
  });
});

describe("what stands where a producer's plain words should (GitLab #3364)", () => {
  const row = () => clone(delivered(sectionOf()).rows.find((candidate) => candidate.id === "M1/free/seeded-pair")!);

  it.each<[string, (r: EffectivenessRowV1) => void]>([
    ["a sentence that is not plain", (r) => { r.plain = { ...r.plain!, measured: "see src/a.ts" }; }],
    ["a limit list of another length", (r) => { r.plain = { ...r.plain!, limits: [] }; }],
    ["a stand-in the producer did not name", (r) => { r.substitutes = [{ what: "w", cadence: "c" }]; r.plain = { ...r.plain!, standIns: [UNNAMED_STAND_IN] }; }],
    ["a schedule the producer did not word", (r) => { r.plain = { ...r.plain!, source: `Scored by a separate check. ${UNRECORDED_SCHEDULE}` }; }],
    ["no plain block", (r) => { delete r.plain; }],
  ])("reports %s as a fixed sentence, and counts the row", (_name, mutate) => {
    const section = delivered(sectionOf());
    const mine = row();
    expect(effectivenessClientView(mine).fixedSentence).toBe(false);
    mutate(mine);
    expect(effectivenessClientView(mine).fixedSentence).toBe(true);
    const edited = { ...section, rows: section.rows.map((candidate) => (candidate.id === mine.id ? mine : candidate)) };
    expect(formatEffectivenessSummary(edited).at(-1)).toContain("for want of plain words: 1.");
  });

  it.each<[string, unknown, string]>([
    ["not an object", "words", "plain: expected an object"],
    ["empty", {}, "plain.measured: expected text"],
    ["a missing list", { measured: "a", source: "b", change: "c", standIns: [] }, "plain.limits: expected a list"],
    ["a number for a sentence", { measured: 1, source: "b", change: "c", standIns: [], limits: [] }, "plain.measured: expected text"],
    ["an empty sentence", { measured: "a", source: " ", change: "c", standIns: [], limits: [] }, "plain.source: expected text"],
    ["a reason that is not text", { measured: "a", source: "b", change: "c", why: null, standIns: [], limits: [] }, "plain.why: expected text"],
    ["a list that is not one", { measured: "a", source: "b", change: "c", standIns: "x", limits: [] }, "plain.standIns: expected a list"],
    ["an entry that is not text", { measured: "a", source: "b", change: "c", standIns: [], limits: [{}] }, "plain.limits: expected text"],
    ["an unknown key", { measured: "a", source: "b", change: "c", standIns: [], limits: [], extra: "d" }, "plain: only measured, source, change, why, standIns, limits are known"],
    ["an overlong sentence", { measured: "a ".repeat(251), source: "b", change: "c", standIns: [], limits: [] }, "plain.measured: expected text of at most 500 characters"],
    ["an overlong list", { measured: "a", source: "b", change: "c", standIns: [], limits: Array.from({ length: 33 }, () => "d") }, "plain.limits: expected a list of at most 32 sentences"],
  ])("refuses a stored plain block with %s, naming the row and field", (_name, plain, problem) => {
    const section = clone(delivered(sectionOf()));
    const index = section.rows.findIndex((candidate) => candidate.id === "M1/free/seeded-pair");
    (section.rows[index] as unknown as Record<string, unknown>).plain = plain;
    expect(validateEffectivenessSectionV1(section).join("\n")).toContain(`effectiveness.rows[${index}] (M1/free/seeded-pair).${problem}`);
  });

  it("admits and renders a stored document with no plain block at all, in fixed sentences", () => {
    const section = clone(delivered(sectionOf()));
    for (const candidate of section.rows) delete candidate.plain;
    expect(validateEffectivenessSectionV1(section)).toEqual([]);
    const html = buildHtml(doc({ effectiveness: section }));
    expect(reconcileEffectivenessHtml(section, coverage, html)).toMatchObject({ ok: true, errors: [] });
    expect(visible(sectionHtml(html))).toContain(EFFECTIVENESS_FALLBACK.measured);
  });

  it("does not say the checks with no score all lack a planted example, when one has an example and no lookalike", () => {
    const section = buildEffectivenessSection(serializeEffectivenessResult(buildEffectivenessResult({})));
    if (section.state !== "delivered") return;
    const unscored = section.rows.find((candidate) => candidate.id === "M2/dynamic/producers-without-a-labelled-population")!;
    expect(unscored.reason?.claim).toContain("a labelled positive with no benign twin");
    const client = effectivenessClientRow(unscored);
    expect(client.whatWasMeasured).toContain("no planted defect paired with a harmless lookalike");
    expect(client.whyNoScore).toContain("has a planted example but no harmless lookalike");
    const all = section.rows.filter((candidate) => candidate.module === "M2").map((candidate) => JSON.stringify(effectivenessClientRow(candidate))).join(" ");
    expect(all.match(/no planted example|nothing planted/)).toBeNull();
  });
});

describe("effectiveness section: the shape is closed (GitLab #3407)", () => {
  type Delivered = Extract<EffectivenessSectionV1, { state: "delivered" }>;
  type Loose = Record<string, unknown>;
  const MARKER = "MARKER-3407";
  const clean = (): Delivered => clone(delivered(sectionOf()));
  const rowOf = (s: Delivered, id: string): EffectivenessRowV1 => s.rows.find((row) => row.id === id)!;
  const scoredRow = (s: Delivered) => rowOf(s, "M5/free/seeded-pair");
  const reasonedRow = (s: Delivered) => s.rows.find((row) => row.state === "not-assessed" && row.substitutes.length > 0)!;
  const rename = (s: Delivered, id: string): void => {
    const row = scoredRow(s);
    for (const cell of s.cells) cell.rowIds = cell.rowIds.map((listed) => (listed === row.id ? id : listed));
    row.id = id;
  };

  // Every object a delivered section is made of. Each takes one key nothing declares.
  const LEVELS: [string, (s: Delivered) => unknown][] = [
    ["effectiveness", (s) => s],
    ["effectiveness.source", (s) => s.source],
    ["effectiveness.denominator", (s) => s.denominator],
    ["effectiveness.cells[0]", (s) => s.cells[0]],
    ["effectiveness.accounting", (s) => s.accounting],
    ["effectiveness.accounting.rows", (s) => s.accounting.rows],
    ["effectiveness.accounting.cells", (s) => s.accounting.cells],
    ["(M5/free/seeded-pair)", scoredRow],
    ["(M5/free/seeded-pair).population", (s) => scoredRow(s).population],
    ["(M5/free/seeded-pair).rates", (s) => scoredRow(s).rates[0]],
    ["(M5/free/seeded-pair).provenance", (s) => scoredRow(s).provenance],
    ["(M5/free/seeded-pair).provenance.inputs", (s) => scoredRow(s).provenance!.inputs[0]],
    ["(M3/free/seeded-recall-only).notMeasured", (s) => rowOf(s, "M3/free/seeded-recall-only").notMeasured[0]],
    ["(M3/free/seeded-recall-only).reason", (s) => rowOf(s, "M3/free/seeded-recall-only").reason],
    [".substitutes", (s) => reasonedRow(s).substitutes[0]],
  ];

  it.each(LEVELS)("refuses an extra key at %s, without quoting it back", (at, pick) => {
    const section = clean();
    (pick(section) as Loose)[MARKER] = MARKER;
    const problems = validateEffectivenessSectionV1(section);
    expect(problems.filter((problem) => problem.includes(`${at}: only `))).toHaveLength(1);
    expect(problems.join("\n")).not.toContain(MARKER);
    expect(() => buildHtml(doc({ effectiveness: section }))).toThrow("Invalid effectiveness section");
  });

  it("refuses an extra key on a section that was not assessed", () => {
    const section = clone(withheld(buildEffectivenessSection(undefined))) as unknown as Loose;
    section.note = MARKER;
    expect(validateEffectivenessSectionV1(section).join("\n")).toContain("effectiveness: only schemaVersion, kind, state, reasonCode");
  });

  // A declared key is no way round: a value that could hold further keys or text is refused too.
  it.each<[string, (s: Delivered) => void, RegExp]>([
    ["an object as a reason's owner", (s) => { (rowOf(s, "M3/free/seeded-recall-only").reason as unknown as Loose).owner = { note: MARKER }; }, /reason: provenance, falsifier, owner and decision are each text or null/],
    ["an object as a source revision", (s) => { (s.source as unknown as Loose).sourceRevision = { note: MARKER }; }, /effectiveness\.source: schema is a number or null/],
    ["an object as a cadence", (s) => { (scoredRow(s) as unknown as Loose).cadence = { note: MARKER }; }, /cadence: expected text or null/],
    ["an object as an input path", (s) => { (scoredRow(s).provenance!.inputs[0] as unknown as Loose).path = { note: MARKER }; }, /provenance\.inputs: each input names its path and digest/],
    ["a list in place of a cell's row id", (s) => { const cell = s.cells.find((candidate) => candidate.rowIds.length > 0)!; (cell.rowIds as unknown[])[0] = [cell.rowIds[0]]; }, /expected module, tier, state, producers and rowIds/],
    ["provenance on a row that was not scored", (s) => { (reasonedRow(s) as unknown as Loose).provenance = { note: MARKER }; }, /only a scored row carries one; expected null/],
  ])("refuses %s", (_name, mutate, problem) => {
    const section = clean();
    mutate(section);
    expect(validateEffectivenessSectionV1(section).join("\n")).toMatch(problem);
  });

  it.each([
    "/Users/operator/MARKER-3407",
    "M5/free//Users/operator/MARKER-3407",
    "M5/free/seeded-pair/MARKER-3407",
    "M5/free/MARKER-3407",
    "M5/free/seeded pair",
    "M5/free/seeded-pair\n",
    "M4/free/seeded-pair-elsewhere",
    "M5/paid/seeded-pair",
    `M5/free/${"a".repeat(65)}`,
  ])("refuses the row id %j, and says so without quoting it", (id) => {
    const section = clean();
    rename(section, id);
    const problems = validateEffectivenessSectionV1(section);
    expect(problems.join("\n")).toContain(".id: expected the row's module and tier followed by a lower-case hyphenated name");
    expect(problems.join("\n")).not.toContain(id);
  });

  it("quotes no refused id when the row is also duplicated or listed in no cell", () => {
    const section = clean();
    const id = "M5/free//Users/operator/MARKER-3407";
    rename(section, id);
    section.rows.push(clone(rowOf(section, id)));
    for (const cell of section.cells) cell.rowIds = cell.rowIds.filter((listed) => listed !== id);
    const problems = validateEffectivenessSectionV1(section).join("\n");
    expect(problems).toContain("effectiveness.rows: duplicate row (a row with a refused id)");
    expect(problems).toContain("effectiveness.rows: (a row with a refused id) belongs to no module/tier cell");
    expect(problems).not.toContain("MARKER");
  });

  // Admission is one guard; the client projection is the other and must hold by itself.
  it("the client projection takes each count by name, whatever else the objects hold", () => {
    const section = clean();
    (scoredRow(section).population as unknown as Loose).note = MARKER;
    (section.denominator as unknown as Loose).note = MARKER;
    expect(effectivenessClientRow(scoredRow(section)).population).toEqual({ positives: scoredRow(section).population.positives, negatives: scoredRow(section).population.negatives, listedNotScored: 0, recordedGaps: 0 });
    expect(Object.keys(effectivenessClientSource(section).denominator as object)).toEqual(["producers", "trueFindingProducers", "answerKeyRows", "modules", "tiers"]);
    expect(JSON.stringify([effectivenessClientRow(scoredRow(section)), effectivenessClientSource(section)])).not.toContain(MARKER);
  });

  it("admits every row id this checkout's producer emits or spells out", () => {
    const result = buildEffectivenessResult({});
    const spelled = ["./effectiveness-result.ts", "./effectiveness-m2-dynamic.ts"].flatMap((file) => [...readFileSync(new URL(file, import.meta.url), "utf8").matchAll(/"(M(?:1[01]|[1-9])\/(?:free|connected|dynamic|paid)\/[^"$]*)"/g)].map((match) => match[1]!));
    expect(spelled.length).toBeGreaterThan(10);
    const section = clean();
    for (const id of [...spelled, ...result.observations.map((o) => o.id)]) {
      const [module, tier] = id.split("/") as [EffectivenessRowV1["module"], EffectivenessRowV1["tier"]];
      section.rows = [{ ...clone(section.rows[0]!), id, module, tier }];
      expect(validateEffectivenessSectionV1(section).filter((problem) => problem.includes(".id:")), id).toEqual([]);
    }
  });
});

describe("effectiveness summary printed by the audit run", () => {
  it("names all ten modules with the state of each tier, and every populated row with its counts", () => {
    const section = delivered(sectionOf());
    const lines = formatEffectivenessSummary(section);
    expect(lines.at(-1)).toBe(`Measured on 2026-12-01 at Harvey revision ${REVISION}. Rows the client report describes with a fixed sentence for want of plain words: 0.`);
    expect(lines.slice(0, -1).filter((line) => !line.startsWith(" "))).toEqual(EFFECTIVENESS_MODULES.map((module, index) => `${effectivenessModuleTitle(module)} | free: ${EFFECTIVENESS_CELL_LABEL.scored} (3 of 3 detectors) | connected: ${EFFECTIVENESS_CELL_LABEL[index % 2 === 0 ? "scored-by-venue" : "not-assessed"]} (${index % 2 === 0 ? 2 : 0} of 2 detectors) | dynamic: ${EFFECTIVENESS_CELL_LABEL["not-applicable"]} | paid: ${EFFECTIVENESS_CELL_LABEL["not-applicable"]}`));
    expect(EFFECTIVENESS_TIERS).toEqual(PRODUCER_TIERS);
    expect(lines).toContain(`    ${effectivenessHeadline(section.rows.find((row) => row.id === "M6/connected/seeded-gap")!)}`);
    expect(lines).toContain("    Connected tier: 0 of 2 detectors have a planted example that scores them. Not scored: Seeded check M6 first; Seeded check M6 second.");
    expect(lines.filter((line) => line.startsWith(" "))).toHaveLength(section.rows.filter((row) => row.state !== "not-applicable").length + section.cells.filter((cell) => cell.coverage!.unscored.length > 0).length);
    expect(formatEffectivenessSummary(withheld(sectionOf((a) => { a.schema = 2; })))).toEqual([...EFFECTIVENESS_MODULES.map((module) => `${effectivenessModuleTitle(module)}: not assessed (effectiveness-result-schema-unsupported)`), `The client report says: ${effectivenessWithheldText("effectiveness-result-schema-unsupported")}`]);
    const unworded = delivered(sectionOf((a) => { delete a.observations[0]!.plain; }));
    expect(formatEffectivenessSummary(unworded).at(-1)).toContain("for want of plain words: 1.");
  });

  it("names the ten modules as the coverage ledger does, in its order", () => {
    expect(EFFECTIVENESS_MODULES).toEqual(AUDIT_MODULES);
    expect(EFFECTIVENESS_MODULES.map(effectivenessModuleTitle)).toEqual(AUDIT_MODULES.map((module) => `${module} ${MODULES[module].name}`));
  });

  // src/cli/dry-run-registry-input-cli.test.ts runs the dry-run from a copy of src/ with no
  // execution log beside it; a value import of audit-coverage.ts from the findings schema broke it.
  it("keeps the findings schema loadable from a copy of src/ alone: no value import of the coverage ledger", () => {
    const source = readFileSync(new URL("./effectiveness-report.ts", import.meta.url), "utf8");
    const valueImports = [...source.matchAll(/^import (?!type )[^;]*from "(\.[^"]+)";$/gm)].map((match) => match[1]);
    expect(valueImports).toEqual(["./effectiveness-schema.js"]);
    const schema = readFileSync(new URL("./effectiveness-schema.ts", import.meta.url), "utf8");
    expect([...schema.matchAll(/^import (?!type )[^;]*from "(\.[^"]+)";$/gm)].map((match) => match[1])).toEqual([]);
  });

  it("compares rows whatever order their keys are written in", () => {
    expect(effectivenessJson({ b: 1, a: [{ d: 2, c: 3 }] })).toBe('{"a":[{"c":3,"d":2}],"b":1}');
  });
});

// The wording guard runs on the --meta file before the audit starts (src/cli/run-audit.ts,
// engagementTextClaims). Admission does not run it: a stored engagement file that the previous
// version admitted is never refused on its wording (PR 246 review, 246-R1-1).
describe("document admission does not refuse an engagement on its wording", () => {
  it.each([
    "The suite has 240 test cases but line coverage is 31%.",
    "Test coverage is thin, and 3 authorization checks are missing on the admin routes.",
    "The app has 412 test cases with 38% line coverage.",
    "Row-level security coverage is incomplete, with 4 permission checks missing.",
    "Harvey's 439 detectors give comprehensive coverage of the codebase.",
  ])("admits a document whose headline is %j", (headline) => {
    expect(validateFindings(doc({ meta: meta({ headline }) }))).toEqual({ ok: true, errors: [] });
    expect(validateFindings(doc({ meta: meta({ methodology: headline }), effectiveness: sectionOf() }))).toEqual({ ok: true, errors: [] });
  });
});

describe("the engagement asks the upstream producer and never shows a score it did not get", () => {
  const checkout = (revision: string): string => {
    const root = mkdtempSync(join(tmpdir(), "harvey-effectiveness-"));
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, ".git", "HEAD"), `${revision}\n`);
    return root;
  };

  it("delivers a result measured at the checkout's revision and withholds one measured at another", () => {
    const root = checkout(REVISION);
    expect(engagementEffectiveness(() => serialize(artifact()), root).state).toBe("delivered");
    expect(withheld(engagementEffectiveness(() => serialize(artifact()), checkout("d".repeat(40)))).reasonCode).toBe("effectiveness-result-stale");
  });

  it("a checkout whose HEAD does not read as a revision costs the section, not the export", () => {
    const root = checkout("not a revision");
    let asked = 0;
    const section = withheld(engagementEffectiveness(() => { asked += 1; return serialize(artifact()); }, root));
    expect(section.reasonCode).toBe("effectiveness-result-unreadable");
    expect(asked).toBe(0);
    expect(JSON.stringify(section)).not.toContain(root);
    expect(validateFindings(doc({ effectiveness: section }))).toEqual({ ok: true, errors: [] });
  });

  it("a producer that throws yields a section that says so, without the error's text", () => {
    const section = withheld(engagementEffectiveness(() => { throw new Error("ENOENT /private/somewhere/dry-run/findings.json"); }, checkout(REVISION)));
    expect(section.reasonCode).toBe("effectiveness-result-unreadable");
    expect(JSON.stringify(section)).not.toContain("somewhere");
  });

  it("carries the real result of this checkout whole, or withholds it whole", () => {
    const result = buildEffectivenessResult({});
    const serialized = serializeEffectivenessResult(result);
    const section = buildEffectivenessSection(serialized);
    expect(validateEffectivenessSectionV1(section)).toEqual([]);
    if (!result.ok) {
      expect(withheld(section).reasonCode).toBe("effectiveness-result-failed");
      return;
    }
    const whole = delivered(section);
    expect(whole.rows.map((row) => row.id)).toEqual(result.observations.map((o) => o.id));
    expect(whole.cells).toHaveLength(result.cells.length);
    expect(new Set(whole.rows.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    for (const row of whole.rows.filter((candidate) => candidate.state === "scored")) for (const rate of row.rates) expect(rate.denominator, row.id).toBeGreaterThan(0);
    const page = buildHtml(doc({ effectiveness: whole }));
    expect(reconcileEffectivenessHtml(whole, coverage, page)).toMatchObject({ ok: true, errors: [] });
    const text = visible(sectionHtml(page));
    for (const row of whole.rows) expect(text).toContain(effectivenessHeadline(row));
    expect((unresolvableReferences(text, { gitlabIssueIidRanges: [[1, 99999]], githubToGitlab: {} }) as string[]).filter((problem) => problem.startsWith("bare"))).toEqual([]);
    // The contract's falsifier: drop or change one upstream row and the delivery is no longer the same, or no longer delivered.
    const parsed = JSON.parse(serialized) as Artifact;
    const dropped = buildEffectivenessSection(serialize({ ...parsed, observations: parsed.observations.slice(1) }));
    expect(withheld(dropped).reasonCode).toBe("effectiveness-result-incomplete");
    const changed = clone(parsed);
    changed.observations[0]!.observation = `${String(changed.observations[0]!.observation)} (edited)`;
    const edited = delivered(buildEffectivenessSection(serialize(changed)));
    expect(edited.source.sha256).not.toBe(whole.source.sha256);
    expect(effectivenessLedger(whole, edited).errors).toEqual([`rows: ${whole.rows[0]!.id} reached the deliverable changed`]);
  });
});

// GitLab#4095: tiers and cell states are printed in attributes without the name step. Each is a lowercase word today, so a
// folder of that name stays in paths (GitLab #2416) and no name is recorded; one that stops being such a word refuses here.
describe.each([...EFFECTIVENESS_TIERS, ...Object.keys(EFFECTIVENESS_CELL_LABEL)])("a held value that is also the effectiveness table's word %s, on a first audit", (word) => {
  it("renders, with the client's folder of that name kept and the word as written", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-effectiveness-held-"));
    mkdirSync(join(root, "src", word), { recursive: true });
    writeFileSync(join(root, "src", word, "a.ts"), "x");
    const row = { id: "HELD-1", severity: "High", confidence: "Confirmed", category: "Security", title: "t", location: `src/${word}/a.ts:3`, evidence: `Reads ${word} here`, impact: "i", fix: "f", taxonomy: "M1 - t", status: "Open", value: 3, ease: 3, safety: 3 } as Finding;
    let document: FindingsDocument;
    let html: string;
    setDeclaredCredentials([word]);
    try {
      document = assembleDeliveredDocument({ recorded: [], env: { connected: false, dynamic: false, llm: false }, findings: [row], findingsByModule: {}, meta: meta() }, { treeRoots: [root], baselineRoot: root }).document;
      html = buildHtml({ ...document, coverage, effectiveness: sectionOf() });
    } finally {
      setDeclaredCredentials([]);
      rmSync(root, { recursive: true, force: true });
    }
    expect(document.maskedNames).toBeUndefined();
    expect(html).toContain(`<code>src/${word}/a.ts:3</code>`);
    for (const tier of EFFECTIVENESS_TIERS) expect(html).toContain(`data-effectiveness-cell="M1/${tier}"`);
    for (const state of ["scored", "scored-by-venue", "not-assessed", "not-applicable"]) expect(html).toContain(`data-effectiveness-state="${state}"`);
  });
});
