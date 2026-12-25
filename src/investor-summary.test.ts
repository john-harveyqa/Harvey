import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { applyBaseline } from "./audit-diff.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import type { AuditContext, CoverageRow, Finding, FindingsDocument } from "./findings.js";
import { runInvestorSummary } from "./investor-summary-command.js";
import {
  buildInvestorSummaryHtml, fullTierRefusal, sampleSummaryOutputs, summaryFigures, SAMPLE_SUMMARY_FILES,
} from "./investor-summary.js";
import { SAMPLE_FILES } from "./sample-report.js";
import { assessmentFor, findingModule } from "../report-template/dispositions.mjs";
import { completenessBanner } from "../report-template/render.mjs";
import { DRAFT_NOTICE, DRAFT_TERMS, esc } from "../report-template/sections.mjs";

// The investor-ready summary (GitLab #2900). It is a second reading of one engagement's findings document, so each guard
// here holds it to that document: every module and every coverage gap reaches it, and every number in it is a count of
// findings that an independent count agrees with. Each guard is exercised in its failing direction as well.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const text = (path: string): string => readFileSync(join(ROOT, path), "utf8");
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const sample = (): FindingsDocument => JSON.parse(text(SAMPLE_FILES.findings)) as FindingsDocument;

interface RenderedGap { module: string; kind: string; instance: string | undefined; sentence: string }
const renderedGaps = (html: string): RenderedGap[] =>
  [...html.matchAll(/<div class="gap" data-gap="([^"]*)" data-gap-kind="([^"]*)"(?: data-gap-claim="[^"]*")?(?: data-gap-instance="([^"]*)")?>[\s\S]*?<span data-gap-sentence>([^<]*)<\/span><\/div>/g)]
    .map((match) => ({ module: match[1]!, kind: match[2]!, instance: match[3], sentence: match[4]! }));
const STRONG = /^The (.+) was not carried out on this engagement, so this audit says nothing about that area\. /;
const SAYS_NOTHING = /says nothing about that area|was not carried out on this engagement/;
const REASON_POINTER = "The technical reason is in the same row of the full report's Module coverage table.";

// The modules a document was audited for, written out here and not taken from the code under test: ten for a ledger
// assembled before the delivery pipeline was a module of its own (GitLab #3499), eleven since.
const TEN_MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"];
const auditedFor = (document: FindingsDocument): string[] => {
  const ledger = document.coverage ?? [];
  return ledger.length === 0 || ledger.some((row) => row.module === "M11") ? [...TEN_MODULES, "M11"] : TEN_MODULES;
};

/**
 * Why a rendered summary does not carry every module and every not-fully-examined ledger row of its document. A row has
 * reached it when a line names its module and instance, says how far it got, and gives a reason sentence that sends the
 * reader to the full report's row (GitLab #2908: the ledger's own reason text is not printed).
 */
function conservationProblems(document: FindingsDocument, html: string): string[] {
  const problems: string[] = [];
  const rows = [...html.matchAll(/<tr data-module="(M\d+)" data-module-status="(fully|limited|partly|not)">/g)].map((match) => match[1]);
  if (rows.join(",") !== auditedFor(document).join(",")) problems.push(`module lines are ${rows.join(",") || "absent"}, not ${auditedFor(document)[0]} to ${auditedFor(document).at(-1)} once each in order`);
  const delivered = renderedGaps(html);
  const ledger = document.coverage ?? [];
  const owed: { module: string; instance: string | undefined; kind: string }[] = [
    ...ledger.filter((row) => row.status !== "ran").map((row) => ({ module: row.module, instance: row.instance, kind: row.status === "partial" ? "partly" : "not" })),
    ...auditedFor(document).filter((module) => !ledger.some((row) => row.module === module)).map((module) => ({ module, instance: undefined, kind: "no-row" })),
  ];
  for (const gap of owed) {
    const at = delivered.findIndex((row) => row.module === gap.module && row.kind === gap.kind && row.instance === (gap.instance === undefined ? undefined : esc(gap.instance))
      && row.sentence.length > 60 && (gap.kind === "no-row" || row.sentence.endsWith(esc(REASON_POINTER))));
    if (at < 0) problems.push(`${gap.module}${gap.instance ? ` (${gap.instance})` : ""}: the row and its reason did not reach the summary`);
    else delivered.splice(at, 1);
  }
  for (const extra of delivered) problems.push(`${extra.module}: the summary states a gap the ledger does not hold`);
  return problems;
}

/**
 * What a buyer reads: the document's text without the finding identifiers and the report's identity line, which name the
 * entries and the report to look up. Everything else is held to plain wording, the lines about coverage gaps included.
 */
const readerText = (html: string): string => html.replace(/<style>[\s\S]*?<\/style>/, "").replace(/<span class="id">[^<]*<\/span>|<div class="sub">[^<]*<\/div>/g, "").replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&");
const INTERNAL_WORDING: [string, RegExp][] = [
  ["a command line", /\b(?:pnpm|npm|npx|yarn|tsx|node)\b|(?:^|\s)--[a-z]/],
  ["a tracker reference", /#\d/],
  ["a MEASURED / TRIED / ASSUMED / falsifier tag", /\b(?:MEASURED|TRIED|ASSUMED)\b|falsifier/i],
  ["a file name", /\b[\w-]+\.(?:md|ts|tsx|js|mjs|json|sql|ya?ml)\b/],
  ["a backtick", /`/],
];
const internalWording = (html: string): string[] => INTERNAL_WORDING.filter(([, pattern]) => pattern.test(readerText(html))).map(([what]) => what);

const renderedFigures = (html: string): [string, number][] => [...html.matchAll(/data-figure="([^"]+)">(\d+)</g)].map((match) => [match[1]!.replace(/&amp;/g, "&"), Number(match[2])]);

/** The count a figure key stands for, taken from the document with plain filters: the oracle the renderer is held to. */
function independentCount(document: FindingsDocument, key: string): number {
  const rows = document.findings.map((finding) => ({ finding, disposition: assessmentFor(finding).disposition, module: findingModule(finding) }));
  const population = (row: (typeof rows)[number]): string => (row.finding.reviewFlagOnly && ["confirmed", "actionable"].includes(row.disposition) ? "review-flag" : row.disposition);
  const actionable = rows.filter((row) => ["confirmed", "actionable"].includes(population(row)));
  const ledger = document.coverage ?? [];
  const moduleState = (module: string): string => {
    const states = new Set(ledger.filter((row) => row.module === module).map((row) => row.status));
    if (states.size === 0 || (states.size === 1 && states.has("requires-live-run"))) return "not";
    if (states.size === 1 && states.has("ran")) return ledger.some((row) => row.module === module && (row.notes ?? []).some((note) => note.trim())) ? "limited" : "fully";
    return "partly";
  };
  // "and N more" after a list of named ids: what the list's own count leaves once the named ones are taken off.
  if (key.endsWith(":more")) return independentCount(document, key.slice(0, -":more".length)) - 3;
  const parts = key.split(":");
  switch (parts[0]) {
    case "total": return rows.length;
    case "actionable": return actionable.length;
    case "severity": return actionable.filter((row) => row.finding.severity === parts[1]).length;
    case "population": return rows.filter((row) => population(row) === parts[1]).length;
    case "modules": return parts[1] === "total" ? auditedFor(document).length : auditedFor(document).filter((module) => (parts[1] === "ran" ? ["fully", "limited"].includes(moduleState(module)) : moduleState(module) === parts[1])).length;
    case "unattributed": return rows.filter((row) => !auditedFor(document).includes(row.module ?? "")).length;
    case "module": return rows.filter((row) => row.module === parts[1] && (parts[2] === undefined || population(row) === parts[2]) && (parts[3] === undefined || row.finding.severity === parts[3])).length;
    case "baseline":
      if (parts[1] === "unmatched-prior") return document.baseline!.unresolved!.length;
      if (parts[1] === "unmatched-current") return document.findings.filter((finding) => !["persistent", "checkpoint", "new"].includes(finding.baselineStatus ?? "")).length;
      return document.baseline!.counts[parts[1] as "resolved" | "persistent" | "new"];
    default: throw new Error(`no independent count for ${key}`);
  }
}

/** Why a rendered number is not the document's: each one is checked against the oracle and against the ids it names. */
function figureProblems(document: FindingsDocument, html: string): string[] {
  const problems: string[] = [];
  const named = new Map(summaryFigures(document).figures.map((figure) => [figure.key, figure]));
  const known = new Set([...document.findings.map((finding) => finding.id), ...(document.baseline?.resolved ?? []).map((finding) => finding.id), ...(document.baseline?.unresolved ?? []).map((finding) => finding.id), ...AUDIT_MODULES]);
  const rendered = renderedFigures(html);
  if (rendered.length === 0) problems.push("the summary renders no figure");
  for (const [key, shown] of rendered) {
    const figure = named.get(key);
    if (!figure) { problems.push(`${key}: rendered with no figure record`); continue; }
    if (shown !== independentCount(document, key)) problems.push(`${key}: the summary says ${shown} and the document holds ${independentCount(document, key)}`);
    if (figure.count !== shown || figure.ids.length !== shown) problems.push(`${key}: the figure record names ${figure.ids.length} id(s) for a rendered ${shown}`);
    if (figure.ids.some((id) => !known.has(id)) || new Set(figure.ids).size !== figure.ids.length) problems.push(`${key}: the figure record names an id the full report does not hold, or one twice`);
  }
  return problems;
}

/** The completeness statement at the head of the summary, as a reader sees it. */
const headline = (html: string): string => /<div class="headline[^>]*>([\s\S]*?)<\/div>/.exec(html)![1]!.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();

const row = (over: Partial<CoverageRow> & Pick<CoverageRow, "module" | "status">): CoverageRow => ({ name: `${over.module} area`, ...over });

describe("every module and every coverage gap reaches the summary", () => {
  it("carries M1 to M10 once each, in order, and every not-fully-examined row of the sample with its reason", () => {
    const document = sample();
    expect((document.coverage ?? []).filter((entry) => entry.status !== "ran").length, "the sample has a gap to conserve").toBeGreaterThan(0);
    expect(conservationProblems(document, buildInvestorSummaryHtml(document))).toEqual([]);
  });

  it("gives every module a line of the same shape, with no module set apart", () => {
    const html = buildInvestorSummaryHtml(sample());
    const lines = [...html.matchAll(/<tr data-module="(M\d+)"[^>]*>([\s\S]*?)<\/tr>/g)];
    // The committed sample was captured before M11 was a module, so its summary carries the ten it was audited for.
    expect(lines.map((line) => line[1])).toEqual(auditedFor(sample()));
    // The cells of a line, with their text taken out: what was found differs by module, how it is laid out does not.
    const shape = (body: string): string => body.replace(/<td data-module-found>[\s\S]*?<\/td>/, "<td data-module-found></td>").replace(/<br><span data-module-limits>[\s\S]*?<\/span>/, "").replace(/>[^<]+</g, "><");
    for (const line of lines) {
      expect(shape(line[2]!), line[1]).toBe(shape(lines[0]![2]!));
      expect(line[2]).toMatch(/<td data-module-found>[\s\S]*data-figure="module:M\d+"/);
    }
    // Each line says in its own words what the module looks at: ten different descriptions, none left empty.
    const looksAt = lines.map((line) => /<\/b><br>([^<]+)<\/td>/.exec(line[2]!)?.[1] ?? "");
    expect(looksAt.every((description) => description.length > 40) && new Set(looksAt).size === lines.length, looksAt.join(" | ")).toBe(true);
    for (const word of ["low-stakes", "maintainability-only", "cosmetic", "just a nit", "noise", "secondary", "minor", "nice-to-have"]) expect(html.toLowerCase(), word).not.toContain(word);
  });

  // Rows that share one run: a monorepo's ledger holds several rows for one module, and a rule that kept one row per
  // module, or the first status it saw, passes every single-row case. Both orders, so neither position is the lucky one.
  it.each([["partial first", 0], ["not-run first", 1]] as const)("carries every row of a module that has several, %s", (_name, flip) => {
    const document = sample();
    const several = [
      row({ module: "M7", status: "partial", instance: "apps/web", reason: "The advisors for apps/web were not reachable & the code tier ran" }),
      row({ module: "M7", status: "requires-live-run", instance: "apps/admin", reason: "No database was named for apps/admin" }),
      row({ module: "M7", status: "ran", instance: "apps/docs", detail: "pnpm detect-static [examined 12 product source files]" }),
      row({ module: "M10", status: "requires-live-run", instance: "db-a", reason: "db-a gave no schema" }),
      row({ module: "M10", status: "requires-live-run", instance: "db-b", reason: "db-b gave no schema" }),
    ];
    document.coverage = [...(document.coverage ?? []).filter((entry) => !["M7", "M10"].includes(entry.module)), ...(flip ? [...several].reverse() : several)];
    const html = buildInvestorSummaryHtml(document);
    expect(conservationProblems(document, html)).toEqual([]);
    expect(renderedGaps(html).filter((gap) => gap.module === "M7").map((gap) => gap.instance).sort()).toEqual(["apps/admin", "apps/web"]);
    // The rows' own reasons stay in the full report; each row gets the summary's sentence for its module and status.
    expect(html).not.toMatch(/were not reachable|No database was named|gave no schema/);
    expect(renderedGaps(html).filter((gap) => gap.module === "M10").map((gap) => [gap.instance, gap.sentence])).toEqual(["db-a", "db-b"].sort((a, b) => (flip ? b.localeCompare(a) : a.localeCompare(b))).map((instance) =>
      [instance, `The inventory of personal, health and payment data was not carried out in full on this engagement. The findings listed for this module above are those the audit did record for it, and they are not the whole picture. ${REASON_POINTER}`]));
    expect(renderedGaps(html).find((gap) => gap.instance === "apps/admin")!.sentence).toBe(`For this part of the module, the review of patterns that slow the application down was not carried out in full. Other parts of the module were examined at least in part, so the module is shown above as partly examined, and what is listed for it is not the whole picture. ${REASON_POINTER}`);
    expect(renderedGaps(html).find((gap) => gap.instance === "apps/web")!.sentence).toBe(`Only part of the review of patterns that slow the application down was carried out on this engagement, so the findings in this area are not the whole picture. ${REASON_POINTER}`);
    // One fully examined row does not make the module fully examined, and two not-run rows do not make it partly so.
    expect(html).toContain('<tr data-module="M7" data-module-status="partly">');
    expect(html).toContain('<tr data-module="M10" data-module-status="not">');
    expect(html).not.toContain("12 product source files");
    // 100-R1-1: thirteen ledger rows are still ten modules, and the headline counts what the lines below it count.
    expect(document.coverage).toHaveLength(13);
    expect(headline(html)).toBe("Partial audit: 7 of 10 modules ran, 5 of them with notes in the full report on what was and was not covered: M1, M3, M4, M5, M9. Not fully run: M2 (partly examined), M7 (partly examined), M10 (not examined). The reasons are under Module coverage below.");
    expect(figureProblems(document, html)).toEqual([]);
  });

  it("states a module the ledger does not hold as not examined, with zero findings that are not a clean result", () => {
    const document = sample();
    document.coverage = (document.coverage ?? []).filter((entry) => entry.module !== "M4");
    document.findings = document.findings.filter((finding) => findingModule(finding) !== "M4");
    const html = buildInvestorSummaryHtml(document);
    expect(conservationProblems(document, html)).toEqual([]);
    expect(html).toContain('<tr data-module="M4" data-module-status="not">');
    expect(/<tr data-module="M4"[\s\S]*?<\/tr>/.exec(html)![0]).toContain("This is not a clean result");
    expect(renderedGaps(html).find((gap) => gap.module === "M4")).toMatchObject({ kind: "no-row", sentence: "The full report&apos;s Module coverage table holds no row for this module, so nothing shows that it was examined.".replace("&apos;", "'") });
  });

  // GitLab #3032: a module that ran and states method notes is assessed with limits, as the full report's own coverage
  // table reads it. The old label, "Fully examined", dropped the limits the report prints beside the same row.
  it("does not call a ran module that carries method notes fully examined, and leaves one without notes alone", () => {
    const document = sample();
    const ran = (module: string): CoverageRow => row({ module, status: "ran", detail: `scan [examined 5 files of ${module}]` });
    document.coverage = AUDIT_MODULES.map((module) => (module === "M7" || module === "M10" ? { ...ran(module), notes: ["Lighthouse measured one page.", "  "] } : ran(module)));
    const html = buildInvestorSummaryHtml(document);
    const line = (module: string): string => html.match(new RegExp(`<tr data-module="${module}"[\\s\\S]*?</tr>`))![0];
    for (const module of ["M7", "M10"]) {
      expect(line(module)).toContain(`data-module-status="limited"`);
      expect(line(module)).toContain("<b>Assessed, with notes</b>");
      expect(line(module)).toContain("states, beside this module's row, notes on what it covered and did not cover");
      expect(line(module)).not.toContain("Fully examined");
    }
    expect(line("M1")).toContain("<b>Fully examined</b>");
    expect(line("M1")).not.toContain("data-module-limits");
    expect(headline(html)).toBe("Full audit: all 11 modules ran, 2 of them with notes in the full report on what was and was not covered: M7, M10.");
        expect(conservationProblems(document, html)).toEqual([]);
    expect(figureProblems(document, html)).toEqual([]);
    // A partial row beside them keeps the partial wording and the count of fully examined modules.
    document.coverage = [...document.coverage, row({ module: "M3", status: "partial", instance: "apps/admin", reason: "x" })];
    expect(headline(buildInvestorSummaryHtml(document))).toBe("Partial audit: 10 of 11 modules ran, 2 of them with notes in the full report on what was and was not covered: M7, M10. Not fully run: M3 (partly examined). The reasons are under Module coverage below.");
  });

  // GitLab #3032, review 151-R1-1: the summary and the full report's banner beside it count the same ten modules, so the
  // number that ran and the modules that did not fully run must agree, with and without notes on the ran modules.
  it("states the same ran count and not-fully-run modules as the full report's banner, from one document", () => {
    const banner = (document: FindingsDocument): { ran: number; short: string[] } => {
      const text = String(completenessBanner(document.coverage)).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
      const ran = Number(/(\d+)\/\d+ modules fully assessed/.exec(text)?.[1] ?? NaN);
      const list = /Not fully run: (.*?)\. See/.exec(text)?.[1] ?? "";
      return { ran, short: [...list.matchAll(/(M\d+) \(/g)].map((match) => match[1]!).sort() };
    };
    const summary = (document: FindingsDocument): { ran: number; short: string[] } => {
      const text = headline(buildInvestorSummaryHtml(document));
      const [lead, rest = ""] = text.split(" Not fully run: ");
      return { ran: Number(/(\d+) of \d+ modules ran/.exec(lead!)?.[1] ?? NaN), short: [...rest.matchAll(/(M\d+) \(/g)].map((match) => match[1]!).sort() };
    };
    const document = sample();
    expect(banner(document).short.length, "the sample has a gap").toBeGreaterThan(0);
    expect((document.coverage ?? []).some((entry) => entry.status === "ran" && entry.notes?.length), "the sample has a ran row with notes").toBe(true);
    expect(summary(document)).toEqual(banner(document));
    // Several modules in one run, in two orders, each with notes: the counts must still agree.
    const ran = (module: string): CoverageRow => row({ module, status: "ran", detail: `scan [examined 5 files of ${module}]`, notes: ["a note"] });
    const rows = [...AUDIT_MODULES.filter((module) => module !== "M2" && module !== "M5").map(ran), row({ module: "M2", status: "partial", reason: "x" }), row({ module: "M5", status: "requires-live-run", reason: "y" })];
    for (const ledger of [rows, [...rows].reverse()]) {
      const mixed = { ...clone(document), coverage: clone(ledger) };
      expect(summary(mixed)).toEqual(banner(mixed));
      expect(summary(mixed)).toEqual({ ran: 9, short: ["M2", "M5"] });
    }
  });

  // 100-R1-1: the full report's banner counts ledger rows. With no M4 row and nine rows that ran it reads "Full 9-module
  // audit — all modules assessed", above a line that marks M4 not examined.
  it("never says all modules were examined unless every one was: a ledger with a module's row missing is a partial audit", () => {
    const document = sample();
    const ran = (module: string): CoverageRow => row({ module, status: "ran", detail: `scan [examined 5 files of ${module}]` });
    document.coverage = AUDIT_MODULES.filter((module) => module !== "M4").map(ran);
    document.findings = document.findings.filter((finding) => findingModule(finding) !== "M4");
    const html = buildInvestorSummaryHtml(document);
    expect(headline(html)).toBe("Partial audit: 10 of 11 modules ran. Not fully run: M4 (not examined). The reasons are under Module coverage below.");
    expect(html).toContain('data-completeness="partial"');
    expect(html).not.toMatch(/Full audit|all modules assessed|\d+-module/);
    expect(conservationProblems(document, html)).toEqual([]);
    expect(figureProblems(document, html)).toEqual([]);

    // GitLab #3499: a ledger assembled before M11 was a module holds no M11 row. It is read against the ten modules it
    // was audited for, so the same missing M4 row reads the same way and M11 is not added to it as a module not examined.
    document.coverage = AUDIT_MODULES.filter((module) => module !== "M4" && module !== "M11").map(ran);
    const earlier = buildInvestorSummaryHtml(document);
    expect(headline(earlier)).toBe("Partial audit: 9 of 10 modules ran. Not fully run: M4 (not examined). The reasons are under Module coverage below.");
    expect(earlier).toContain("<h2>The ten modules</h2>");
    expect(earlier).not.toContain('data-module="M11"');
    expect(conservationProblems(document, earlier)).toEqual([]);
    expect(figureProblems(document, earlier)).toEqual([]);
    document.coverage = AUDIT_MODULES.filter((module) => module !== "M11").map(ran);
    expect(headline(buildInvestorSummaryHtml(document))).toBe("Full audit: all 10 modules ran.");
    // A ledger that does hold an M11 row is held to all eleven, whatever that row says.
    document.coverage = [...AUDIT_MODULES.filter((module) => module !== "M11").map(ran), row({ module: "M11", status: "requires-live-run", reason: "No workflow file was found" })];
    expect(headline(buildInvestorSummaryHtml(document))).toBe("Partial audit: 10 of 11 modules ran. Not fully run: M11 (not examined). The reasons are under Module coverage below.");

    // Every module, each fully examined, is the one case that reads as a full audit; a second row that fell short ends it.
    document.coverage = AUDIT_MODULES.map(ran);
    const full = buildInvestorSummaryHtml(document);
    expect(headline(full)).toBe("Full audit: all 11 modules ran.");
    expect(full).toContain("<h2>The eleven modules</h2>");
    expect(full).toContain('data-module="M11"');
    expect(full).toContain("Every module row in the coverage ledger ran.");
    expect(figureProblems(document, full)).toEqual([]);
    document.coverage = [...AUDIT_MODULES.map(ran), row({ module: "M7", status: "partial", instance: "apps/admin", reason: "No database was named for apps/admin" })];
    expect(headline(buildInvestorSummaryHtml(document))).toBe("Partial audit: 10 of 11 modules ran. Not fully run: M7 (partly examined). The reasons are under Module coverage below.");
  });

  it("is a check that fails: a dropped gap, a dropped module line, a wrong status and a missing reason sentence are each named", () => {
    const document = sample();
    const html = buildInvestorSummaryHtml(document);
    expect(conservationProblems(document, html.replace(/<div class="gap" data-gap="M2"[\s\S]*?<\/div>/, ""))).toEqual(["M2: the row and its reason did not reach the summary"]);
    expect(conservationProblems(document, html.replace(/<tr data-module="M3"[\s\S]*?<\/tr>/, ""))).toEqual(["module lines are M1,M2,M4,M5,M6,M7,M8,M9,M10, not M1 to M10 once each in order"]);
    const lost = ["M2: the row and its reason did not reach the summary", "M2: the summary states a gap the ledger does not hold"];
    expect(conservationProblems(document, html.replace('data-gap="M2" data-gap-kind="partly"', 'data-gap="M2" data-gap-kind="not"'))).toEqual(lost);
    expect(conservationProblems(document, html.replace(/(data-gap="M2"[\s\S]*?<span data-gap-sentence>)[^<]*/, "$1It ran."))).toEqual(lost);
  });

  it("marks a row whose step was blocked, in the summary's own words", () => {
    const document = sample();
    document.coverage = (document.coverage ?? []).map((entry) => (entry.module === "M7" ? { ...entry, status: "partial" as const, reason: "One step was blocked.", subStatus: "sub-step-blocked" as const } : entry));
    const html = buildInvestorSummaryHtml(document);
    expect(renderedGaps(html).find((gap) => gap.module === "M7")!.sentence).toBe(`Only part of the review of patterns that slow the application down was carried out on this engagement, so the findings in this area are not the whole picture. One step of it was blocked while another step ran. ${REASON_POINTER}`);
    expect(conservationProblems(document, html)).toEqual([]);
  });

  it("refuses a document with no coverage ledger, where the full report renders without one", () => {
    const document = sample();
    delete document.coverage;
    expect(() => buildInvestorSummaryHtml(document)).toThrow(/no coverage ledger/);
  });
});

describe("every number in the summary is derived from the findings document", () => {
  it("renders, for the sample, only counts an independent count agrees with, each naming its ids", () => {
    const document = sample();
    const html = buildInvestorSummaryHtml(document);
    expect(figureProblems(document, html)).toEqual([]);
    const keys = new Set(renderedFigures(html).map(([key]) => key));
    for (const key of ["total", "actionable", "modules:ran", "modules:limited", "modules:partly", "modules:not", ...auditedFor(document).map((module) => `module:${module}`)]) expect(keys, key).toContain(key);
    // No digit run in the reader-facing copy stands outside a figure or a quoted ledger statement, the headline included.
    const copy = html.replace(/<style>[\s\S]*?<\/style>/, "").replace(/<span data-figure="[^"]*">\d+<\/span>/g, "")
      .replace(/<span class="id">[^<]*<\/span>|<div class="sub">[^<]*<\/div>|<td class="b">M\d+<\/td>|<span data-module-ref>M\d+<\/span>|<div class="gap"[^>]*><b>[^<]*<\/b>|<td><b>[^<]*<\/b>|data-[a-z-]+="[^"]*"/g, "")
      .replace(/<section data-summary="terms"[\s\S]*?<\/section>/, "").replace(/<[^>]+>/g, " ");
    expect(copy).toContain("Partial audit:");
    expect(copy.match(/\d+/g)).toBeNull();
  });

  it("moves with the findings: a removed finding, a changed severity and an unattributed row each change the numbers", () => {
    const base = sample();
    const before = new Map(renderedFigures(buildInvestorSummaryHtml(base)));

    const removed = clone(base);
    const gone = removed.findings.find((finding) => findingModule(finding) === "M9")!;
    removed.findings = removed.findings.filter((finding) => finding !== gone);
    const afterRemoval = new Map(renderedFigures(buildInvestorSummaryHtml(removed)));
    expect(afterRemoval.get("total")).toBe(before.get("total")! - 1);
    expect(afterRemoval.get("module:M9")).toBe(before.get("module:M9")! - 1);
    expect(afterRemoval.get(`severity:${gone.severity}`)).toBe(before.get(`severity:${gone.severity}`)! - 1);
    expect(figureProblems(removed, buildInvestorSummaryHtml(removed))).toEqual([]);

    const rerated = clone(base);
    rerated.findings.find((finding) => finding.module === "M4" && finding.severity !== "Critical")!.severity = "Critical";
    const reratedHtml = buildInvestorSummaryHtml(rerated);
    expect(new Map(renderedFigures(reratedHtml)).get("severity:Critical")).toBe(before.get("severity:Critical")! + 1);
    expect(figureProblems(rerated, reratedHtml)).toEqual([]);

    const unattributed = clone(base);
    const stray: Finding = { ...clone(unattributed.findings.find((finding) => finding.id === "M4-01")!), id: "STRAY-01", taxonomy: "Dependency advisory", category: "Reliability" };
    delete stray.module;
    unattributed.findings.push(stray);
    const strayHtml = buildInvestorSummaryHtml(unattributed);
    expect(new Map(renderedFigures(strayHtml)).get("unattributed")).toBe(1);
    expect(strayHtml).toContain('<span class="id">STRAY-01</span>');
    expect(figureProblems(unattributed, strayHtml)).toEqual([]);
  });

  it("is a check that fails: a typed number is named against the document's count", () => {
    const document = sample();
    const html = buildInvestorSummaryHtml(document);
    const typed = html.replace(/(<span data-figure="actionable">)\d+</, "$13<");
    expect(figureProblems(document, typed)[0]).toMatch(/^actionable: the summary says 3 and the document holds \d+$/);
    // The summary of one document held against another document's findings: the stale case the criterion names.
    const changed = clone(document);
    changed.findings.pop();
    expect(figureProblems(changed, html).length).toBeGreaterThan(0);
  });

  it("names at most a few ids on a line and states the rest as a count, with every id in the figures file", () => {
    const document = sample();
    const template = document.findings.find((finding) => finding.id === "SLOP-15")!;
    for (let i = 0; i < 40; i++) document.findings.push({ ...clone(template), id: `M5-BULK-${i}`, location: `src/bulk-${i}.ts:1` });
    const html = buildInvestorSummaryHtml(document);
    const line = /<tr data-module="M5"[\s\S]*?<\/tr>/.exec(html)![0];
    expect(line.match(/<span class="id">/g)).toHaveLength(3);
    const m5 = document.findings.filter((finding) => finding.module === "M5").length;
    expect(line).toContain(`and <span data-figure="module:M5:more">${m5 - 3}</span> more, each listed in the full report`);
    expect(summaryFigures(document).figures.find((figure) => figure.key === "module:M5")!.ids).toHaveLength(m5);
    expect(figureProblems(document, html)).toEqual([]);
  });
});

const context = (revision: string): AuditContext => ({ engagementId: revision, kind: "client-audit", target: { id: "fixture-target", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });
const compared = (extra: Finding[] = []): FindingsDocument => {
  const current: FindingsDocument = { ...sample(), auditContext: context("current") };
  current.findings = [...current.findings, ...extra];
  const prior: FindingsDocument = { ...sample(), auditContext: context("prior") };
  // The prior audit lacked one current finding and held one the current audit no longer has.
  prior.findings = prior.findings.filter((finding) => finding.id !== "M9-06");
  prior.findings.push({ ...clone(prior.findings.find((finding) => finding.id === "M4-01")!), id: "M4-FIXED", taxonomy: "M4 — Duplication (removed family)", location: "src/fixed-since.ts:10", title: "A clone that was removed" });
  return applyBaseline(current, prior, "2026-08-01 @ prior");
};

describe("the comparison with a prior audit", () => {
  it("renders resolved, persistent and new from the existing diff, each a count of named findings", () => {
    const document = compared();
    const counts = document.baseline!.counts;
    expect([counts.resolved > 0, counts.persistent > 0, counts.new > 0], JSON.stringify(counts)).toEqual([true, true, true]);
    const html = buildInvestorSummaryHtml(document);
    const figures = new Map(renderedFigures(html));
    expect([figures.get("baseline:resolved"), figures.get("baseline:persistent"), figures.get("baseline:new")]).toEqual([counts.resolved, counts.persistent, counts.new]);
    expect(html).toContain('<span class="id">M4-FIXED</span>');
    expect(html).toContain('<span class="id">M9-06</span>');
    expect(html).toContain("2026-08-01 @ prior");
    // The comparison's limits are the full report's to state; the summary says they exist and where.
    for (const limitation of document.baseline!.comparison!.limitations) expect(html).not.toContain(esc(limitation));
    expect(html).toContain("<div class=\"gap\" data-comparison-limit>The full report states the limits of this comparison beside the same counts. Read them there before relying on these numbers.</div>");
    expect(figureProblems(document, html)).toEqual([]);
  });

  it("has no comparison section without a baseline, and refuses a comparison whose counts the document does not hold", () => {
    const none = buildInvestorSummaryHtml(sample());
    expect(none).not.toContain('data-summary="baseline"');
    expect(none).toContain('<div class="note" data-summary="no-baseline">No comparison with a prior audit is recorded in the full report, so this summary states none.</div>');
    expect(buildInvestorSummaryHtml(compared())).not.toContain('data-summary="no-baseline"');
    const document = compared();
    document.findings.find((finding) => finding.baselineStatus === "persistent")!.baselineStatus = "unresolved";
    expect(() => buildInvestorSummaryHtml(document)).toThrow(/Invalid (baseline|summary)/);
  });
});

// GitLab #2908. The committed sample reads plainly because its coverage reasons were reworded by hand in the sample
// manifest. A real engagement's ledger is the captured one: command lines, tracker numbers, an instruction file's name and
// MEASURED / falsifier tags. So is the free text a comparison and a scope row carry.
describe("a real engagement's internal wording does not reach the buyer", () => {
  const captured = JSON.parse(text(SAMPLE_FILES.capture)) as { coverage: CoverageRow[] };
  // The sample app's own run records no file name and no backtick in a coverage reason, and a client's ledger does (a scan
  // that skipped a configuration file). One stand-in row, in the place of the M5 row that ran, carries both kinds.
  // The M7 row of the sample ran in full, so a second stand-in carries the raw reason a run gave it when its performance tiers had not run (a recorded ledger text, with a command line, a tracker number, a tag and a file name).
  const rawM7Reason = "connected tier flagged but no Supabase project ref was given (run-audit --supabase <ref>) \u2014 perf-scan needs a project ref to reach the advisors API (GitLab #258) Capacity tier not run: it is opt-in and no capacity pass is recorded for this target [MEASURED: the M7 pass slot holds no fresh capacity pass; falsifier: run capacity-scan --out under the engagement contract, record it with tools/harvey-tsx src/cli/capacity-pass.ts, and rerun]";
  const capture = { coverage: captured.coverage.map((entry) => (entry.module === "M5" ? row({ module: "M5", status: "partial", name: entry.name, reason: "The dead-code pass skipped the files listed in `knip.json`; see CLAUDE.md [MEASURED: the config named files it could not read]." }) : entry.module === "M7" ? row({ module: "M7", status: "partial", name: entry.name, reason: rawM7Reason }) : entry)) };
  const realShaped = (): FindingsDocument => {
    const template = sample().findings.find((finding) => finding.id === "SLOP-15")!;
    const scopeRow: Finding = { ...clone(template), id: "SEM-00", confidence: "N/A", title: "Semgrep pass did not run — see CLAUDE.md and `pnpm semgrep-scan` (#1397)", assessment: { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "unknown", reason: "The pass timed out" } };
    const document = compared([scopeRow]);
    document.coverage = clone(capture.coverage);
    document.baseline!.comparison!.limitations.push("Producer versions differ (#1146); re-run `pnpm exec tsx src/cli/run-audit.ts --baseline prior.json` [MEASURED; falsifier: versions match]");
    return document;
  };

  it("has the population it claims: the captured ledger carries every kind of internal wording the check names", () => {
    const raw = capture.coverage.map((entry) => `${entry.reason ?? ""} ${entry.detail ?? ""}`).join(" ");
    expect(INTERNAL_WORDING.filter(([, pattern]) => pattern.test(raw)).map(([what]) => what)).toEqual(INTERNAL_WORDING.map(([what]) => what));
  });

  it("prints no command line, tracker reference, evidence tag, file name or backtick, and still carries every row", () => {
    const document = realShaped();
    const html = buildInvestorSummaryHtml(document);
    expect(internalWording(html)).toEqual([]);
    for (const entry of capture.coverage) for (const raw of [entry.reason, entry.detail]) if (raw) expect(html, raw.slice(0, 40)).not.toContain(esc(raw));
    expect(conservationProblems(document, html)).toEqual([]);
    expect(renderedGaps(html)).toHaveLength(capture.coverage.filter((entry) => entry.status !== "ran").length);
    expect(figureProblems(document, html)).toEqual([]);
    expect(html).toContain('<span class="id">SEM-00</span>');
    // The draft terms are read by the buyer too.
    delete document.legalTerms;
    expect(internalWording(buildInvestorSummaryHtml(document))).toEqual([]);
  });

  it("holds through the command: the file it writes for that document carries none of it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-investor-real-"));
    try {
      writeFileSync(join(dir, "findings.json"), JSON.stringify(realShaped()));
      const err: string[] = [];
      const code = await runInvestorSummary([join(dir, "findings.json"), join(dir, "out"), "--connected", "--dynamic", "--html-only"], { root: ROOT, log: () => undefined, error: (line) => err.push(line) });
      expect(code, err.join("\\n")).toBe(0);
      const html = readFileSync(join(dir, "out", "investor-summary.html"), "utf8");
      expect(internalWording(html)).toEqual([]);
      expect(renderedGaps(html)).toHaveLength(capture.coverage.filter((entry) => entry.status !== "ran").length);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("is a check that fails: the raw reason of one row, printed again, is named for what it carries", () => {
    const html = buildInvestorSummaryHtml(realShaped());
    const m2 = capture.coverage.find((entry) => entry.module === "M7")!;
    const printed = html.replace(/(data-gap="M7"[\s\S]*?<span data-gap-sentence>)[^<]*/, `$1${esc(m2.reason!)}`);
    expect(internalWording(printed)).toEqual(["a command line", "a tracker reference", "a MEASURED / TRIED / ASSUMED / falsifier tag", "a file name"]);
    const m5 = capture.coverage.find((entry) => entry.module === "M5")!;
    expect(internalWording(html.replace(/(data-gap="M5"[\s\S]*?<span data-gap-sentence>)[^<]*/, `$1${esc(m5.reason!)}`))).toContain("a backtick");
  });

  it("gives every module the same sentences, differing only in what the module's work is called", () => {
    const lines = (rows: (module: string) => CoverageRow[], findings: boolean): string[] => {
      const document = sample();
      if (!findings) document.findings = [];
      else for (const module of AUDIT_MODULES) document.findings.push({ ...clone(document.findings[0]!), id: `X-${module}`, module });
      document.coverage = AUDIT_MODULES.flatMap(rows);
      return renderedGaps(buildInvestorSummaryHtml(document)).map((gap) => gap.sentence);
    };
    const frames: [RegExp, string[]][] = [
      [/^Only part of the (.+) was carried out on this engagement, so the findings in this area are not the whole picture\. /, lines((module) => [row({ module, status: "partial", reason: "r" })], true)],
      [STRONG, lines((module) => [row({ module, status: "requires-live-run", reason: "r" })], false)],
      [/^The (.+) was not carried out in full on this engagement\. The findings listed for this module above are those the audit did record for it, and they are not the whole picture\. /, lines((module) => [row({ module, status: "requires-live-run", reason: "r" })], true)],
      [/^For this part of the module, the (.+) was not carried out in full\. Other parts of the module were examined at least in part, so the module is shown above as partly examined, and what is listed for it is not the whole picture\. /, lines((module) => [row({ module, status: "ran", instance: "a" }), row({ module, status: "requires-live-run", instance: "b", reason: "r" })], true)],
    ];
    for (const [frame, sentences] of frames) {
      expect(sentences, String(frame)).toHaveLength(AUDIT_MODULES.length);
      const work = sentences.map((sentence) => frame.exec(sentence)?.[1]);
      expect(work.every((phrase) => phrase && phrase.length > 15), `${String(frame)}: ${sentences[0]}`).toBe(true);
      expect(new Set(work).size).toBe(AUDIT_MODULES.length);
      for (const word of ["low-stakes", "maintainability-only", "cosmetic", "just a nit", "noise", "secondary", "minor", "nice-to-have", "merely", "only a "]) expect(sentences.join(" ").toLowerCase(), word).not.toContain(word);
    }
  });
});

// 100-R3-1. "Was not carried out on this engagement, so this audit says nothing about that area" is true of a row that
// did not run only when nothing of its module ran and the document holds no finding for the module. A sibling row can
// have run (one row per database or per app), and a row that did not run can keep findings of its own.
describe("a row that did not run claims no more than its module's rows and findings show", () => {
  const one = (module: string, rows: CoverageRow[], findings: number): { html: string; gaps: RenderedGap[]; document: FindingsDocument } => {
    const document = sample();
    document.findings = document.findings.filter((finding) => finding.module !== module);
    const template = sample().findings[0]!;
    for (let at = 0; at < findings; at += 1) document.findings.push({ ...clone(template), id: `X-${at}`, module });
    document.coverage = [...(document.coverage ?? []).filter((entry) => entry.module !== module), ...rows];
    const html = buildInvestorSummaryHtml(document);
    return { html, gaps: renderedGaps(html).filter((gap) => gap.module === module), document };
  };

  it("scopes the line to the part when a sibling row of the module ran: one database examined, one not", () => {
    const { html, gaps, document } = one("M10", [row({ module: "M10", status: "ran", instance: "db-a" }), row({ module: "M10", status: "requires-live-run", instance: "db-b", reason: "r" })], 2);
    expect(gaps).toHaveLength(1);
    expect(gaps[0]).toMatchObject({ instance: "db-b", kind: "not" });
    expect(gaps[0]!.sentence).not.toMatch(SAYS_NOTHING);
    expect(gaps[0]!.sentence).toBe(`For this part of the module, the inventory of personal, health and payment data was not carried out in full. Other parts of the module were examined at least in part, so the module is shown above as partly examined, and what is listed for it is not the whole picture. ${REASON_POINTER}`);
    // The line says the module is shown as partly examined, and it is: in its module line and in the headline.
    expect(html).toContain('<tr data-module="M10" data-module-status="partly">');
    expect(headline(html)).toContain("M10 (partly examined)");
    expect(conservationProblems(document, html)).toEqual([]);
  });

  it("does not say the audit says nothing about a module whose only row did not run and which has findings", () => {
    const { html, gaps, document } = one("M1", [row({ module: "M1", status: "requires-live-run", reason: "r" })], 2);
    expect(gaps).toHaveLength(1);
    expect(gaps[0]!.sentence).not.toMatch(SAYS_NOTHING);
    expect(gaps[0]!.sentence).toBe(`The review of how customers' data is kept apart was not carried out in full on this engagement. The findings listed for this module above are those the audit did record for it, and they are not the whole picture. ${REASON_POINTER}`);
    expect(html).toMatch(/<tr data-module="M1" data-module-status="not">[\s\S]*?<span data-figure="module:M1">2<\/span> in the full report/);
    expect(conservationProblems(document, html)).toEqual([]);
  });

  it("keeps the plain statement for a module whose only row did not run and which has no findings", () => {
    const { html, gaps } = one("M2", [row({ module: "M2", status: "requires-live-run", reason: "r" })], 0);
    expect(gaps.map((gap) => gap.sentence)).toEqual([`The live test of crossing from one customer's account into another's was not carried out on this engagement, so this audit says nothing about that area. ${REASON_POINTER}`]);
    expect(html).toMatch(/<tr data-module="M2" data-module-status="not">[\s\S]*?<span data-figure="module:M2">0<\/span> findings recorded/);
  });

  it("states the section's rule so that it holds when a row that did not run has findings in its module", () => {
    const { html } = one("M1", [row({ module: "M1", status: "requires-live-run", reason: "r" })], 2);
    expect(html).not.toContain("produced no findings because it did not run");
    expect(html).toContain("Where a module, or a part of one, was not examined, an absence of findings there means only that it did not run. That is not a clean result.");
  });

  // Every mix of sibling statuses, in every order, with and without findings: several rows share one module in one run,
  // which is where a sentence chosen from the row's own status goes wrong.
  const STATUSES = ["ran", "partial", "requires-live-run"] as const;
  const mixes: (typeof STATUSES[number])[][] = [
    ...STATUSES.map((a) => [a]),
    ...STATUSES.flatMap((a) => STATUSES.map((b) => [a, b])),
    ...STATUSES.flatMap((a) => STATUSES.flatMap((b) => STATUSES.map((c) => [a, b, c]))),
  ];
  const cases = mixes.flatMap((mix) => [0, 1].map((findings) => [mix.join(" + "), findings, mix] as const));

  it("has the population it claims: mixes of one, two and three rows, each with and without findings", () => {
    expect(cases).toHaveLength((3 + 9 + 27) * 2);
    expect(cases.filter(([, findings, mix]) => findings === 0 && mix.every((status) => status === "requires-live-run"))).toHaveLength(3);
  });

  it.each(cases)("rows %s with %i finding(s): the plain statement appears only when no row ran and nothing was found", (_name, findings, mix) => {
    const rows = mix.map((status, at) => row({ module: "M7", status, ...(mix.length > 1 ? { instance: `app-${at}` } : {}), ...(status === "ran" ? {} : { reason: "r" }) }));
    const { html, gaps, document } = one("M7", rows, findings);
    const provable = findings === 0 && mix.every((status) => status === "requires-live-run");
    const notRun = gaps.filter((gap) => gap.kind === "not");
    expect(notRun).toHaveLength(mix.filter((status) => status === "requires-live-run").length);
    for (const gap of notRun) expect(SAYS_NOTHING.test(gap.sentence), gap.sentence).toBe(provable);
    for (const gap of gaps) expect(gap.sentence.endsWith(REASON_POINTER)).toBe(true);
    // What a line says of the module agrees with the module's own line.
    const status = /<tr data-module="M7" data-module-status="(\w+)">/.exec(html)![1];
    for (const gap of notRun) if (gap.sentence.includes("shown above as partly examined")) expect(status).toBe("partly");
    for (const gap of notRun) if (SAYS_NOTHING.test(gap.sentence)) expect(status).toBe("not");
    expect(conservationProblems(document, html)).toEqual([]);
  });
});

describe("limitations wording is the full report's own", () => {
  it("prints the draft terms and their notice verbatim when no approved text is supplied, and the approved text when one is", () => {
    const draft = sample();
    delete draft.legalTerms;
    const html = buildInvestorSummaryHtml(draft);
    expect(html).toContain(DRAFT_NOTICE);
    for (const [heading, paragraph] of DRAFT_TERMS) { expect(html).toContain(esc(heading)); expect(html).toContain(esc(paragraph)); }
    const approved = buildInvestorSummaryHtml(sample());
    expect(approved).toContain(esc(sample().legalTerms!.text));
    expect(approved).not.toContain(DRAFT_NOTICE);
  });

  it("carries no grade, health score or typed headline", () => {
    const document = sample();
    document.meta.headline = "TYPED-HEADLINE-MARKER";
    document.meta.tenantIsolation = "TYPED-ISOLATION-MARKER";
    document.meta.overallHealth = 7;
    const html = buildInvestorSummaryHtml(document);
    expect(html).not.toMatch(/TYPED-(HEADLINE|ISOLATION)-MARKER|\/ 10 health|grade/i);
    expect(html).toBe(buildInvestorSummaryHtml(sample()));
  });
});

describe("the command: a Full engagement only", () => {
  const run = async (args: string[]): Promise<{ code: number; out: string[]; err: string[] }> => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runInvestorSummary(args, { root: ROOT, log: (line) => out.push(line), error: (line) => err.push(line) });
    return { code, out, err };
  };
  const staged = <T>(body: (dir: string, input: string) => Promise<T>): Promise<T> => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-investor-summary-"));
    const input = join(dir, "findings.json");
    writeFileSync(input, text(SAMPLE_FILES.findings));
    return body(dir, input).finally(() => rmSync(dir, { recursive: true, force: true }));
  };

  it("names the missing tier flag for every lower tier and accepts only both", () => {
    expect(fullTierRefusal({ connected: true, dynamic: true })).toBeUndefined();
    expect(fullTierRefusal({ connected: true, dynamic: false })).toMatch(/Full engagement only.*declared without --dynamic\./);
    expect(fullTierRefusal({ connected: false, dynamic: true })).toMatch(/declared without --connected\./);
    expect(fullTierRefusal({ connected: false, dynamic: false })).toMatch(/declared without --connected and --dynamic\./);
  });

  it.each([[["--connected"]], [["--dynamic", "--llm"]], [[]]])("refuses a lower tier %j with the reason, exit 1, and writes nothing", (flags) => staged(async (dir, input) => {
    const out = join(dir, "out");
    const result = await run([input, out, "--html-only", ...flags]);
    expect(result.code).toBe(1);
    expect(result.err.join("\n")).toMatch(/^REFUSED: the investor-ready summary is produced for a Full engagement only/);
    expect(existsSync(out)).toBe(false);
  }));

  it("writes the summary and its figures beside the report for a Full engagement, from the document as the report admits it", () => staged(async (dir, input) => {
    const out = join(dir, "out");
    const result = await run([input, out, "--connected", "--dynamic", "--html-only"]);
    expect(result, result.err.join("\n")).toMatchObject({ code: 0 });
    const html = readFileSync(join(out, "investor-summary.html"), "utf8");
    expect(html).toBe(buildInvestorSummaryHtml(sample()));
    expect(JSON.parse(readFileSync(join(out, "investor-summary.figures.json"), "utf8"))).toEqual(JSON.parse(JSON.stringify(summaryFigures(sample()))));
    expect(conservationProblems(sample(), html)).toEqual([]);
  }));

  it("refuses an inadmissible document and removes an earlier run's summary", () => staged(async (dir, input) => {
    const out = join(dir, "out");
    expect((await run([input, out, "--connected", "--dynamic", "--html-only"])).code).toBe(0);
    writeFileSync(input, JSON.stringify({ meta: {}, findings: "none" }));
    const result = await run([input, out, "--connected", "--dynamic", "--html-only"]);
    expect(result.code).toBe(1);
    expect(result.err.at(-1)).toMatch(/^REFUSED: .* is not an admissible findings document; no summary was written/);
    expect(existsSync(join(out, "investor-summary.html"))).toBe(false);
  }));

  // 100-R1-2: a comparison made by this command would be in the summary and not in the full report rendered from the same
  // findings file, and it was made without the target root run-audit matches locations under.
  it.each([[["--baseline", "prior.json"]], [["--baseline=prior.json"]], [["--baseline"]]])("refuses %j with how to record a comparison, and writes nothing", (flag) => staged(async (dir, input) => {
    writeFileSync(join(dir, "prior.json"), text(SAMPLE_FILES.findings));
    const out = join(dir, "out");
    const result = await run([input, out, "--connected", "--dynamic", "--html-only", ...flag.map((part) => part.replace("prior.json", join(dir, "prior.json")))]);
    expect(result.code).toBe(1);
    expect(result.err).toHaveLength(1);
    expect(result.err[0]).toMatch(/^REFUSED: this command takes no --baseline\. A comparison made here would be in the summary and not in the full report\. Run the audit with `tools\/harvey-tsx src\/cli\/run-audit\.ts <target> --baseline <prior-findings\.json> --findings-out <findings\.json>`/);
    expect(existsSync(out)).toBe(false);
  }));

  it("prints the comparison the findings document carries, and says so when it carries none", () => staged(async (dir, input) => {
    const flags = ["--connected", "--dynamic", "--html-only"];
    const plain = await run([input, join(dir, "out"), ...flags]);
    expect(plain.out.filter((line) => line.startsWith("NOTE: the findings document records no comparison with a prior audit"))).toHaveLength(1);
    expect(readFileSync(join(dir, "out", "investor-summary.html"), "utf8")).toContain('data-summary="no-baseline"');
    writeFileSync(input, JSON.stringify(compared()));
    const carried = await run([input, join(dir, "out"), ...flags]);
    expect(carried, carried.err.join("\n")).toMatchObject({ code: 0 });
    expect(carried.out.some((line) => line.startsWith("NOTE:"))).toBe(false);
    const html = readFileSync(join(dir, "out", "investor-summary.html"), "utf8");
    expect(html).toContain('data-summary="baseline"');
    expect(html).toContain('<span class="id">M4-FIXED</span>');
  }));
});

describe("the synthetic sample and the site's claim", () => {
  it("commits exactly what the committed sample report generates, and a changed findings document no longer does", () => {
    const generated = sampleSummaryOutputs(sample());
    expect(text(SAMPLE_SUMMARY_FILES.html)).toBe(generated.html);
    expect(text(SAMPLE_SUMMARY_FILES.figures)).toBe(generated.figures);
    const changed = sample();
    changed.findings.pop();
    const stale = sampleSummaryOutputs(changed);
    expect(stale.html).not.toBe(text(SAMPLE_SUMMARY_FILES.html));
    expect(stale.figures).not.toBe(text(SAMPLE_SUMMARY_FILES.figures));
  });

  it("reports drift from the command when the committed sample is not the generated one", async () => {
    const err: string[] = [];
    expect(await runInvestorSummary(["sample", "--check"], { root: ROOT, log: () => undefined, error: (line) => err.push(line) })).toBe(0);
    const root = mkdtempSync(join(tmpdir(), "harvey-investor-sample-"));
    try {
      mkdirSync(join(root, "report-template"));
      for (const path of [SAMPLE_FILES.findings, SAMPLE_SUMMARY_FILES.html, SAMPLE_SUMMARY_FILES.figures]) {
        writeFileSync(join(root, path), path === SAMPLE_SUMMARY_FILES.html ? text(path).replace("Audit summary", "Edited summary") : text(path));
      }
      expect(await runInvestorSummary(["sample", "--check"], { root, log: () => undefined, error: (line) => err.push(line) })).toBe(1);
      expect(err).toEqual([`\u2717 ${SAMPLE_SUMMARY_FILES.html} is not what ${SAMPLE_FILES.findings} generates`, "DRIFT: regenerate with `tools/harvey-tsx src/cli/investor-summary.ts sample`."]);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  // The claim, as the site makes it: "a buyer-facing document for fundraise or acquisition diligence, non-technical to
  // read, defensible under technical scrutiny", on the Full tier. Each part is held to the committed sample.
  it("is what the site sells: buyer-facing, plain to read, traceable, and for the Full tier", () => {
    const claims = ["site/app/pricing/page.tsx", "site/app/page.tsx", "site/app/supabase-security-audit/page.tsx"].map(text).filter((page) => /investor-ready summary/i.test(page));
    expect(claims.length, "the site still makes the claim this sample is checked against").toBeGreaterThan(0);
    const html = text(SAMPLE_SUMMARY_FILES.html);
    const document = sample();
    // Buyer-facing: it says who it is for, and names the sample as synthetic.
    expect(html).toContain("<h1>Audit summary for investors and acquirers</h1>");
    expect(html).toContain("data-sample-notice");
    // Non-technical to read: outside the finding identifiers, the module names and the report's identity line, the text
    // names no tool, command, file or code construct. The coverage-gap lines are held to this too (GitLab #2908).
    const added = html.replace(/<style>[\s\S]*?<\/style>/, "")
      .replace(/<span class="id">[^<]*<\/span>|<div class="sub">[^<]*<\/div>|<b>[^<]*<\/b>/g, "")
      .replace(/<section data-summary="terms"[\s\S]*?<\/section>/, "").replace(/<[^>]+>/g, " ");
    expect(added).not.toMatch(/\b(pnpm|npm|semgrep|knip|jscpd|stryker|AST|RLS|SQL|CWE|OWASP|regex|src\/|\.tsx?|\.json|API|JWT)\b/i);
    // Defensible under technical scrutiny: every number traces to finding ids the full sample report holds.
    expect(figureProblems(document, html)).toEqual([]);
    const reportIds = new Set(document.findings.map((finding) => finding.id));
    const shown = [...html.matchAll(/<span class="id">([^<]*)<\/span>/g)].map((match) => match[1]!);
    expect(shown.length).toBeGreaterThan(AUDIT_MODULES.length);
    expect(shown.filter((id) => !reportIds.has(id.replace(/&amp;/g, "&")))).toEqual([]);
    expect(conservationProblems(document, html)).toEqual([]);
    expect(internalWording(html)).toEqual([]);
    // On the Full tier: every page that names a tier for it names Full, and the command refuses the tiers below it.
    for (const page of claims) for (const tier of page.match(/investor-ready summary[\s\S]{0,400}?Available on the (\w+) tier/gi) ?? []) expect(tier).toMatch(/Available on the Full tier$/);
    expect(fullTierRefusal({ connected: true, dynamic: false })).toBeDefined();
  });
});
