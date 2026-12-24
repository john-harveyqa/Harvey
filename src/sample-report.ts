// The public sample report (GitLab #410, retargeted at the purpose-built sample app by GitLab #2984).
//
// One selection feeds every presentation of the sample: report-template/sample-findings.json (which
// the committed PDF is rendered from) and site/app/sample-report/sample-data.ts (the web page).
// Both are generated here from two inputs:
//
//   report-template/sample-manifest.json   hand-curated: the engagement wording an auditor writes, a
//                                          plain-language reason for each module that did not fully run,
//                                          and the few kinds withheld from the sample, each with its reason
//   report-template/sample-capture.json    machine-written by `capture`: the coverage ledger and M8
//                                          Journey Coverage record of a real full-tier `run-audit` of the
//                                          sample app, a ledger of every kind of finding that run produced,
//                                          and one finding per kind exactly as the run emitted it, with the
//                                          digests that tie each row to the committed synthetic target file
//
// The sample shows ONE finding per kind (operator ruling, GitLab #2984). A kind is what the sample app's
// answer key lists: a registry kind (src/sample-app-kinds.ts) or, for a finding the registries do not
// enumerate, its label. The representative of a kind is chosen by a fixed rule (SELECTION_RULE) applied to
// the whole run, so nobody picks a flattering row: a location that is a place of the app first, then the
// most severe, then the location and id in code-unit order. Every other instance is accounted for in the
// capture's ledger as "same kind, not shown", and a kind left out of the sample is in the manifest with its
// reason. A coverage or scope disclosure is not a finding and is not a kind: the ledger counts it as a notice.
//
// What the manifest may NOT do is the point of the design. It has no field for a severity, a location, a
// module or a coverage status: those come from the capture or the row is refused. It may reword four prose
// fields of a kind's row and it must reword the reason of a module that did not fully run, because the
// pipeline's own wording cites Harvey's internal tracker, which is private. Every string is held to the
// public-text check below; tracker references the producer's wording carries are replaced mechanically
// (withoutTrackerReferences) and nothing else in a row is edited.
//
// The synthetic target is the whole source. An engagement document is opened for one thing only,
// its client's name, so that a sample carrying one is refused (sampleEvidence).

import { isLabelledNote } from "./sample-note-labels.mjs";
import { coverageNoticeLine, coveragePresentation } from "./coverage-presentation.mjs";
import { companionPhrase } from "./sample-page-counts.mjs";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { conservationIntegrityErrors, findingModule } from "../report-template/dispositions.mjs";
import { conservationSection } from "../report-template/render.mjs";
import { builtBundleSection, readinessSection, testQualityBlock } from "../report-template/sections.mjs";
import { auditTargetId } from "./audit-diff.js";
import { affectsRow, foldCoverageNotices, type DeclaredNotice } from "./coverage-notices.js";
import { AUDIT_MODULES, MODULES, moduleOfFinding, modulesOfLedger, type AuditModule } from "./audit-coverage.js";
import { effectivenessProducerBindings, patternMatches } from "./effectiveness-registry.js";
import { EFFECTIVENESS_MODULES, effectivenessHeadline, effectivenessModuleTitle, effectivenessUnscoredText, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import type { ProducerFindingFamily } from "./effectiveness-schema.js";
import { findingFamilyKind, validateFindings, type CoverageClass, type CoverageRow, type CoverageStatus, type Finding, type FindingAssessment, type FindingsDocument, type Severity, type TestQuality } from "./findings.js";
import { isDirectorySafe, readEntriesSafe, readNamesSafe, readRegularFileText } from "./fs-walk.js";
import type { JourneyCoverageV1 } from "./journey-grade-schema.js";
import type { ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import type { ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import {
  appPlaces, classifyKinds, cleanLocation, kindOfFinding, locationInApp, registryKinds, semgrepTaxonomyById, unmatchedRows,
  type KeyConfig, type KeyTable, type ProducedKinds,
} from "./sample-app-kinds.js";

export const SAMPLE_FILES = {
  manifest: "report-template/sample-manifest.json",
  capture: "report-template/sample-capture.json",
  findings: "report-template/sample-findings.json",
  webModule: "site/app/sample-report/sample-data.ts",
  pdf: "site/public/harvey-sample-report.pdf",
  receipt: "site/app/sample-report/sample-pdf.receipt.json",
  answerKey: "targets/sample-app/ANSWER-KEY.md",
  advisorInput: "report-template/sample-advisor-input.json",
} as const;

const TARGET = "targets/sample-app";
const PROSE_FIELDS = ["title", "evidence", "impact", "fix"] as const;
type ProseField = (typeof PROSE_FIELDS)[number];
type Kinds = ReturnType<typeof registryKinds>;

/**
 * The one source run, by the digest of its engagement document, whose capture predates the effectiveness section. Its sample states the
 * gap; any other capture without a delivered section is refused. The entry goes when the sample is captured again (GitLab #3336).
 */
const PRE_EFFECTIVENESS_SOURCE_RUN = "e557b2dc08d63b43def4016928160a38c2dccbb9d5a3d0337746332df98772b3";
// A run from before the delivery pipeline became a module of its own (M11, GitLab #3499) has a ledger of ten rows, and
// M1 delivered its workflow rows. The committed capture is of such a run. A sample is read as its run recorded it, by
// the one rule for a ledger with no M11 row (modulesOfLedger); a run of today always carries the row, so its capture is
// held to all eleven. Capturing the sample again (GitLab #3504) leaves this path unused.
const predatesPipelineModule = (ledger: readonly { module: string }[]): boolean => !modulesOfLedger(ledger).includes("M11");

/** The rule that picks the one finding shown for a kind. It is applied to every finding of the run and is written into the capture. */
export const SELECTION_RULE = "one finding per kind: a location that is a place of the app, then the most severe, then the location, then the id (code-unit order)";
const SEVERITY_ORDER: readonly Severity[] = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"];

/** What a manifest row of `selection.withheld` and `selection.display` is keyed by: the kind's id, `<module>|<registry kind or label:taxonomy>`. */
export interface SampleSelection {
  rule: typeof SELECTION_RULE;
  /** Kinds the run produced that the sample does not show, each with the reason a reader is told. */
  withheld: { kind: string; reason: string }[];
  /** Rewording of a kind's row, by kind id. */
  display: Record<string, Partial<Record<ProseField, string>>>;
  /** The sentence a notice is listed with in place of its own, by notice id, where the run's wording states something the run did not establish. */
  noticeDisplay: Record<string, string>;
  /** A shown finding that sits at the same file and line as a withheld kind, where both are right: the shown kind, the withheld kind and why. */
  sharedPlaces: { shown: string; withheld: string; reason: string }[];
  /**
   * An instance of a shown kind that is not a candidate for the example (GitLab #3020): the app does not back what that instance states, while
   * another instance of the kind is true. The example is chosen among the other instances by the same rule, and the set-aside instance is
   * counted in the kind and listed with its place and reason in its module's coverage. A kind with no true instance is withheld instead.
   */
  setAside?: { kind: string; location: string; reason: string }[];
}

/** A path of the sample app's own planted code that may appear in the public sample although it starts at a machine root, with the reason. */
export interface PublicPath { path: string; reason: string }

export interface SampleManifest {
  schemaVersion: 2;
  /** Paths of the sample app's own planted code that hit a machine root (see `MACHINE_ROOTS`): each exact and literally present in the app's source. */
  publicPaths?: PublicPath[];
  /** The one directory prefix, such as `/harvey-sample/`, that a run made for the sample may use (GitLab#3118): paths under it are not read as a machine's. */
  neutralRoot?: string;
  target: typeof TARGET;
  presentation: {
    client: string; subtitle: string; auditor: string; verdict: string; headline: string;
    overallHealth: number; tenantIsolation: string; authModel: string;
    scope: string; methodology: string; outOfScope: string; legalTerms: string;
    /** What the run was ("Full-tier run"), shown beside the date. */
    runLabel: string;
    /** One sentence per tier the run covered by something other than a live service, read by the page and the report. */
    tierNotes: string[];
  };
  /** One plain-language reason per module whose captured status is not `ran`. */
  coverageReasons: Partial<Record<AuditModule, string>>;
  selection: SampleSelection;
}

/** One kind of finding the run produced, and what became of every instance of it. */
export interface KindRow {
  /** `<module>|<registry kind>`, or `<module>|label:<taxonomy>` for a finding no registry kind holds. */
  kind: string;
  module: AuditModule;
  /** How many findings of the run are an instance of this kind. */
  instances: number;
  /** The severity SELECTION_RULE gives the row shown (see `ruledSeverity`), and whether any instance names a place of the app: the inputs of the rule a reader can check against the row shown. */
  worstSeverity: Severity;
  anyInApp: boolean;
  /** The id of the finding shown. Absent when the kind is withheld. */
  shown?: string;
  withheld?: string;
  /** For a shown kind: the places of the app whose instances the manifest sets aside as examples, with the reason and the number of instances there. */
  setAside?: { location: string; reason: string; instances: number }[];
  /** For a withheld kind: where the row the rule would have shown sits, and every place of the app one of its instances names. */
  location?: string;
  places?: string[];
}

interface CapturedRow {
  module: AuditModule;
  kind: string;
  finding: Finding;
  /** SHA-256 of the finding, keys sorted. */
  sha256: string;
  /** The app files the row is about (a cited file, or the migrations that create the table it names). Empty when it names no place of the app. */
  files: { path: string; sha256: string }[];
}

/** A coverage, scope or not-assessed disclosure of the run, as the report's Module coverage section lists it. */
export interface CapturedNotice {
  module: AuditModule;
  id: string;
  /** The kind the answer key knows it by, as for a row. */
  kind: string;
  location: string;
  taxonomy: string;
  title: string;
  /** The first sentence of the disclosure's evidence. */
  summary: string;
  /** SHA-256 of the whole finding, keys sorted. */
  sha256: string;
  /** What the producer declared this notice does to its module's row (GitLab #3037); absent when it declared nothing, or the capture predates the field. */
  coverageClass?: CoverageClass;
}

export interface SampleCapture {
  schemaVersion: 2;
  /**
   * The neutral root the audited copy lay under when this capture was taken (GitLab#3118). Every absolute filesystem path outside it is refused in
   * the capture and in its generated document (layer 3 of the path rules). Absent for a capture taken before the root was declared, which is held
   * to layers 1 and 2 only.
   */
  neutralRoot?: string;
  producer: { command: string; capturedAt: string; engagementId: string; versions: Record<string, string> };
  target: { path: typeof TARGET; revision: string };
  engagement: { sha256: string; findings: number; produced: number; unaccounted: number };
  /** Findings that are a coverage or scope disclosure, not a kind: each is shown under its module's coverage. */
  notices: CapturedNotice[];
  /** The files the same run's M5 results list as unused ("Unused file: <path>"): no page, route or other file of the app imports them. */
  unusedFiles: string[];
  rule: typeof SELECTION_RULE;
  kinds: KindRow[];
  coverage: CoverageRow[];
  /** The run's M8 Journey Coverage record as run-audit assembled it (GitLab #1160). The manifest has no field for it. */
  journeyCoverage: JourneyCoverageV1;
  /**
   * The run's per-module effectiveness section as its document held it (GitLab #3336). Absent only from the one capture made before
   * the capture carried it (`PRE_EFFECTIVENESS_SOURCE_RUN`), whose sample states the gap.
   */
  effectiveness?: EffectivenessSectionV1;
  /**
   * The run's own M8 mutation measurement, Audit Readiness carrier, built-bundle companion and raw occurrence ledger, as the run's
   * document held them (GitLab #3077). Each is absent when the run's document held none, and in a capture made before the field existed;
   * the sample then says what the run recorded, which for such a capture is nothing. The ledger is kept as the run held it. The sample
   * document carries a restatement of it (`sampleConservation`): the run's own columns, and one line for the findings the sample sets aside,
   * because the renderer refuses a ledger whose delivered count is not the number of findings of its own document. The run's own totals are
   * also in the methodology.
   */
  testQuality?: TestQuality;
  readiness?: ReadinessDeliveryV1;
  builtBundle?: ReadinessBuiltBundleDocumentV1;
  conservation?: NonNullable<FindingsDocument["conservation"]>;
  rows: CapturedRow[];
}

const sha256 = (value: string | Uint8Array): string => createHash("sha256").update(value).digest("hex");
const sorted = (value: unknown): unknown => Array.isArray(value) ? value.map(sorted)
  : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted((value as Record<string, unknown>)[key])]))
  : value;
const rowDigest = (finding: Finding): string => sha256(JSON.stringify(sorted(finding)));
const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The candidate occurrences a built-bundle companion holds, each with the finding as the scanner emitted it. None for a companion that assessed nothing. */
function builtBundleCandidates(member: ReadinessBuiltBundleDocumentV1 | undefined): readonly { candidateId: string; finding: Finding }[] {
  return member?.delivery.availability === "available" ? member.delivery.populations.candidateOccurrences : [];
}

/** The module a producer row belongs to. Never taken from the manifest. */
function moduleOf(finding: Finding, beforePipelineModule = false): AuditModule {
  const named = findingModule(finding);
  if (named) return beforePipelineModule && named === "M11" ? "M1" : named as AuditModule;
  // M3's rows carry a bare taxonomy ("Knowledge risk (truck-factor-1)") and the pen-test's a bare one ("Tenant isolation / RLS"); their id is the module mark.
  return /^M(?:1[01]|[1-9])-/.exec(finding.id)?.[0].slice(0, -1) as AuditModule | undefined ?? moduleOfFinding(finding.taxonomy);
}

const FILE_EXTENSION = /\.(?:tsx?|jsx?|mjs|cjs|sql|json|toml|ya?ml|md|css|txt|html|sh)$/;

/** Target-relative files a location names, with the last line each one cites. A path with no known extension is a file only if it exists. */
function citedFiles(location: string): { path: string; line?: number; known: boolean }[] {
  return location.replace(/^\[source\] /, "").split(/ (?:↔|<>) /).flatMap((part) => {
    const match = /^(?:targets\/sample-app\/)?([\w.@()[\]-]+(?:\/[\w.@()[\]-]+)*)(?::(\d+)(?:-(\d+))?)?(?:\s+\(.*\))?$/.exec(part.trim());
    if (!match) return [];
    const path = match[1]!;
    if (!FILE_EXTENSION.test(path) && !path.includes("/")) return [];
    return [{ path, known: FILE_EXTENSION.test(path), ...(match[2] ? { line: Number(match[3] ?? match[2]) } : {}) }];
  });
}

/** What the run's findings split into: the kinds a reader is shown one of, and the coverage and scope notices shown under each module's coverage. */
interface KindContext {
  registry: Kinds;
  labels: ReadonlyMap<string, string>;
  isAppPlace: (place: string) => boolean;
  /** The producer registry's finding families (`src/audit-runners.ts`): what each producer says its rows are. */
  families: readonly ProducerFindingFamily[];
}

/** The row itself says it is a disclosure and not an adjudication: its scope mark, a not-applicable disposition or an N/A confidence. */
export function marksItselfScope(finding: Finding): boolean {
  return finding.assessment?.evidenceKind === "scope" || finding.assessment?.disposition === "not-applicable" || finding.confidence === "N/A";
}

/** An id a family registers by name, with no wildcard and no `<n>`: the registration is of this one row. */
const registersIdByName = (family: ProducerFindingFamily, id: string): boolean => family.idPattern.split("|").some((alternative) => alternative.toLowerCase() === id.toLowerCase());

/**
 * Whether a finding is a notice (a coverage, scope or not-assessed disclosure) and not an instance of a kind. It is decided by what the
 * row and its producer say it is, never by a word in its title: a producer registered as a true-finding family stays a finding although its
 * taxonomy says "coverage" ("M8 — Module has no mutation test coverage"). A row that marks itself scope is always a notice. After that, an
 * id a disclosure family registers by name decides it whatever taxonomy the row carries (the registry's M4-97 entry names an older taxonomy
 * than the row writes), then the families that match its id and taxonomy, then those that match its taxonomy alone, and only a row no producer
 * registers falls back to the shared word rule. Patterns are matched by the registry's own matcher.
 */
export function isNotice(finding: Finding, ctx: KindContext): boolean {
  if (marksItselfScope(finding)) return true;
  if (ctx.families.some((f) => f.kind !== "finding" && registersIdByName(f, finding.id))) return true;
  const byId = ctx.families.filter((f) => patternMatches(f.taxonomyPattern, finding.taxonomy) && patternMatches(f.idPattern, finding.id));
  const matched = byId.length ? byId : ctx.families.filter((f) => patternMatches(f.taxonomyPattern, finding.taxonomy));
  if (matched.length) return matched.every((f) => f.kind !== "finding");
  return findingFamilyKind(finding) !== "finding";
}

const placeIn = (ctx: KindContext, location: string): boolean => {
  const place = cleanLocation(location);
  return locationInApp(place, (p) => ctx.isAppPlace(p) || ctx.isAppPlace(p.replace(/^public\./, "")));
};

export function classifyRun(findings: readonly Finding[], ctx: KindContext, beforePipelineModule = false): { notices: Finding[]; kinds: Map<string, { module: AuditModule; findings: Finding[] }> } {
  const notices: Finding[] = [];
  const kinds = new Map<string, { module: AuditModule; findings: Finding[] }>();
  for (const finding of findings) {
    if (isNotice(finding, ctx)) { notices.push(finding); continue; }
    const module = moduleOf(finding, beforePipelineModule);
    const kind = kindOfFinding(ctx.registry, finding, module, ctx.labels) ?? `${module}|label:${finding.taxonomy}`;
    const entry = kinds.get(kind) ?? { module, findings: [] };
    entry.findings.push(finding);
    kinds.set(kind, entry);
  }
  return { notices, kinds };
}

/** The files M5 lists as unused in a run, in code-unit order. */
function unusedFilesOf(findings: readonly Finding[]): string[] {
  const files = new Set<string>();
  for (const finding of findings) {
    const named = /^Unused (?:security-relevant )?file: (\S+)$/.exec(finding.title);
    if (named && moduleOf(finding) === "M5") files.add(named[1]!);
  }
  return [...files].sort(byCodeUnit);
}

/**
 * Wording that says a request, a link, a page or a caller reaches the code (GitLab #3010): true only where the app's routes
 * and pages do. A shown row in a file the run's own M5 lists as unused may not carry it.
 */
const REACH_CLAIM = /crafted (?:link|request|url)|invoc?able directly|public POST endpoints?|\banyone can (?:archive|call|invoke|delete|update|mutate|write|submit)|\bany (?:signed-in |logged-in )?user can (?:pass|mutate|call|invoke)|\ba caller with no session reaches|\bthe write runs for any caller|\ba malicious page can trigger/i;

/** The shown rows that say a request or link reaches code the run lists as unused, by the text a reader is shown. */
export function reachClaimProblems(findings: readonly Finding[], unusedFiles: readonly string[]): string[] {
  const unused = new Set(unusedFiles);
  return findings.flatMap((finding) => {
    const file = citedFiles(finding.location).find((cited) => unused.has(cited.path));
    if (!file || moduleOf(finding) === "M5") return [];
    const claim = PROSE_FIELDS.map((field) => REACH_CLAIM.exec((finding[field] ?? "").split(ADJUSTED_MARK).join(""))?.[0]).find((hit) => hit !== undefined);
    return claim ? [`${finding.id}: says "${claim}", but ${file.path} is a file the run's M5 results list as unused, so no request or page of the app reaches it; reword it in selection.display without the claim, or withhold it or set its instance aside`] : [];
  });
}

/** The notices of a run in the order the report lists them: by module, then id. */
function noticeRows(notices: readonly Finding[], ctx: KindContext, beforePipelineModule = false): CapturedNotice[] {
  return notices.map((finding): CapturedNotice => {
    const module = moduleOf(finding, beforePipelineModule);
    const first = /^(.*?[.!?])(?:\s|$)/s.exec(finding.evidence.trim())?.[1] ?? finding.evidence.trim();
    return {
      module, id: finding.id, kind: kindOfFinding(ctx.registry, finding, module, ctx.labels) ?? `${module}|label:${finding.taxonomy}`,
      location: finding.location, taxonomy: finding.taxonomy, title: finding.title, summary: first.length > NOTICE_SUMMARY_LIMIT ? `${first.slice(0, first.lastIndexOf(" ", NOTICE_SUMMARY_LIMIT))}…` : first,
      sha256: rowDigest(finding),
      ...(finding.coverageClass ? { coverageClass: finding.coverageClass } : {}),
    };
  }).sort((a, b) => AUDIT_MODULES.indexOf(a.module) - AUDIT_MODULES.indexOf(b.module) || byCodeUnit(a.id, b.id));
}
const NOTICE_SUMMARY_LIMIT = 300;

/** SELECTION_RULE as a comparison: negative when `a` is the better representative. */
function compareRepresentatives(ctx: KindContext, a: Finding, b: Finding): number {
  return Number(!placeIn(ctx, a.location)) - Number(!placeIn(ctx, b.location))
    || SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    || byCodeUnit(a.location, b.location)
    || byCodeUnit(a.id, b.id);
}

/** The severity SELECTION_RULE gives the row shown: the most severe instance that names a place of the app, or the most severe of all when none does. The ledger and the check read it from here, so both follow the choice. */
export function ruledSeverity(ctx: KindContext, instances: readonly Finding[]): Severity {
  return representative(ctx, instances).severity;
}

/** The finding shown for a kind. Independent of the order the run listed its findings in. */
export function representative(ctx: KindContext, instances: readonly Finding[]): Finding {
  return [...instances].sort((a, b) => compareRepresentatives(ctx, a, b))[0]!;
}

// The stand-up's and the Lighthouse run's loopback port is chosen for each run; it says nothing about the app.
const normalised = (value: string): string => value.replace(/\b(127\.0\.0\.1|localhost):\d+/g, "$1:<port>");
const normalisedFinding = (finding: Finding): Finding => JSON.parse(normalised(JSON.stringify(finding))) as Finding;

interface CaptureSource {
  engagementSha256: string;
  targetDir: string;
  readTargetFile: (path: string) => Uint8Array | undefined;
  /** Target-relative migration files that create the table. */
  migrationsCreating: (table: string) => string[];
  /** Target-relative files under a directory of the app, for a row whose location is a directory. */
  filesUnder: (directory: string) => string[];
  kinds: KindContext;
  /** Paths this machine used (home, working, temporary and toolchain directories): a capture string that holds one is refused, and none is recorded (layer 2 of the path rules). */
  localPaths?: readonly string[];
}

/** Turn one real run-audit document into the committed capture. Throws when a kind it withholds is not in the run or a cited file does not resolve. */
export function captureSample(manifest: SampleManifest, engagement: FindingsDocument, source: CaptureSource): SampleCapture {
  const problems: string[] = [];
  const context = engagement.auditContext;
  const ledger = engagement.conservation;
  if (!context || !engagement.coverage || !ledger || !engagement.journeyCoverage) throw new Error("not a run-audit --findings-out document: it carries no auditContext, coverage ledger, conservation ledger or Journey Coverage record");
  if (engagement.effectiveness?.state !== "delivered") throw new Error(`the run's document carries no delivered effectiveness section (${engagement.effectiveness ? engagement.effectiveness.reasonCode : "the field is absent"}); a sample made from it could not state what was measured, so re-run the audit and capture again`);
  if (context.target.id !== auditTargetId(source.targetDir) && context.target.id !== source.targetDir) problems.push(`the run audited ${context.target.id}, not ${source.targetDir}`);

  const findings = engagement.findings.map(normalisedFinding);
  // The companion's own cross-check, held against the whole run while it is still here: the sample keeps only one finding per kind, so
  // generation holds one finding per kind, so a candidate the sample dropped and one absent from the run look alike there.
  for (const candidate of builtBundleCandidates(engagement.builtBundle)) {
    const matches = engagement.findings.filter((f) => (f.origin === undefined ? f.id : f.origin.producerId) === candidate.candidateId).length;
    if (matches !== 1) problems.push(`built-bundle candidate ${candidate.candidateId} matches ${matches} finding(s) of the run, where the companion requires exactly one`);
  }
  const legacy = predatesPipelineModule(engagement.coverage);
  const { notices, kinds } = classifyRun(findings, source.kinds, legacy);
  const withheld = new Map(manifest.selection.withheld.map((w) => [w.kind, w.reason]));
  for (const kind of withheld.keys()) if (!kinds.has(kind)) problems.push(`the manifest withholds ${kind}, which the run did not produce`);

  const kindRows: KindRow[] = [];
  const rows: CapturedRow[] = [];
  const order = [...kinds.keys()].sort((a, b) => AUDIT_MODULES.indexOf(kinds.get(a)!.module) - AUDIT_MODULES.indexOf(kinds.get(b)!.module) || byCodeUnit(a, b));
  for (const kind of order) {
    const { module, findings: instances } = kinds.get(kind)!;
    const reason = withheld.get(kind);
    // An instance the manifest sets aside is still an instance of the kind, but the example is chosen among the rest.
    const aside = (manifest.selection.setAside ?? []).filter((rule) => rule.kind === kind);
    const candidates = reason === undefined ? instances.filter((f) => !aside.some((rule) => rule.location === cleanLocation(f.location))) : instances;
    const setAside = aside.map((rule) => ({ location: rule.location, reason: rule.reason, instances: instances.filter((f) => cleanLocation(f.location) === rule.location).length }));
    for (const rule of setAside) if (!rule.instances) problems.push(`the manifest sets aside ${kind} at ${rule.location}, where the run has no instance of it`);
    if (aside.length && reason !== undefined) problems.push(`the manifest both withholds and sets aside ${kind}; a withheld kind shows no example`);
    if (aside.length && !candidates.length) problems.push(`the manifest sets aside every instance of ${kind}; withhold the kind instead`);
    if (!candidates.length) continue;
    const base = { kind, module, instances: instances.length, worstSeverity: ruledSeverity(source.kinds, candidates), anyInApp: candidates.some((f) => placeIn(source.kinds, f.location)) };
    if (reason !== undefined) {
      const held = representative(source.kinds, instances);
      kindRows.push({ ...base, withheld: reason, location: cleanLocation(held.location), places: [...new Set(instances.map((f) => cleanLocation(f.location)))].sort(byCodeUnit) });
      continue;
    }
    const finding = representative(source.kinds, candidates);
    const tables = [...finding.location.matchAll(/\bpublic\.([a-z_0-9]+)/g)].map((m) => m[1]!).concat(placeIn(source.kinds, finding.location) ? [cleanLocation(finding.location).replace(/^public\./, "")] : []);
    const cited = citedFiles(finding.location);
    const place = cleanLocation(finding.location);
    const paths = [...new Set([...cited.map((file) => file.path), ...tables.flatMap((table) => source.migrationsCreating(table)), ...(cited.length ? [] : source.filesUnder(place))])].sort(byCodeUnit);
    const files = paths.flatMap((path) => {
      const bytes = source.readTargetFile(path);
      if (!bytes && cited.some((file) => file.path === path && file.known)) problems.push(`${finding.id}: ${TARGET}/${path} does not exist`);
      return bytes ? [{ path, sha256: sha256(bytes) }] : [];
    });
    kindRows.push({ ...base, shown: finding.id, ...(setAside.length ? { setAside } : {}) });
    rows.push({ module, kind, finding, sha256: rowDigest(finding), files });
  }
  if (problems.length) throw new Error(problems.join("\n"));
  const text = (value: unknown): unknown => JSON.parse(JSON.stringify(value).split(source.targetDir).join(TARGET));
  const declared = pathRulesOf(manifest).neutralRoot;
  const made: SampleCapture = {
    schemaVersion: 2,
    ...(declared !== undefined && underNeutralRootDir(source.targetDir, declared) ? { neutralRoot: declared } : {}),
    producer: {
      command: `tools/harvey-tsx src/cli/run-audit.ts <audited copy of ${TARGET}> --connected --dynamic --llm --artifacts-dir <artifacts> --findings-out <engagement.json>`,
      capturedAt: engagement.meta.date,
      engagementId: context.engagementId,
      versions: context.producerVersions,
    },
    target: { path: TARGET, revision: context.target.revision },
    engagement: { sha256: source.engagementSha256, findings: engagement.findings.length, produced: ledger.produced, unaccounted: ledger.unaccounted },
    notices: noticeRows(notices, source.kinds, legacy),
    unusedFiles: unusedFilesOf(engagement.findings),
    rule: SELECTION_RULE,
    kinds: kindRows,
    // The ledger names the audited directory by its absolute path on the machine that ran it.
    coverage: text(engagement.coverage.map((row) => JSON.parse(normalised(JSON.stringify(row))) as CoverageRow)) as CoverageRow[],
    journeyCoverage: text(engagement.journeyCoverage) as JourneyCoverageV1,
    effectiveness: engagement.effectiveness,
    ...(engagement.testQuality ? { testQuality: text(engagement.testQuality) as TestQuality } : {}),
    // Carried as the run wrote them (GitLab#3118): their digests seal every byte, so a rewritten path is a block the renderer refuses. A run made under
    // the manifest's neutral root holds paths the public-text check allows; one made elsewhere is refused by that check, loudly.
    ...(engagement.readiness ? { readiness: engagement.readiness } : {}),
    ...(engagement.builtBundle ? { builtBundle: engagement.builtBundle } : {}),
    conservation: text(ledger) as NonNullable<FindingsDocument["conservation"]>,
    rows: text(rows) as CapturedRow[],
  };
  const local = localPathProblems(made, source.localPaths ?? [], pathRulesOf(manifest));
  if (local.length) throw new Error(local.join("\n"));
  return made;
}

// What may not reach a public reader: a reference into Harvey's tracker, a path on the machine
// that ran the audit, or the instruction file the pipeline's own wording points at.
const TRACKER_REFERENCE: [RegExp, string] = [/(?:GitLab|GitHub) ?#\d{2,5}\b/, "an internal issue reference"];
const NOT_PUBLIC: [RegExp, string][] = [
  TRACKER_REFERENCE,
  [/\b(?:CLAUDE|AGENTS|SESSION)\.md\b/, "an internal instruction file"],
];

/**
 * Evidence that a string names the machine that ran the audit (GitLab#3100), in two layers. A string that hits neither is not refused: an app route,
 * a URL path, a regular expression and prose all start with a slash and say nothing about a machine.
 *
 * Layer 1, `MACHINE_ROOTS`: a root a machine's own paths start at, found anywhere in the text whatever precedes it (`>`, `@`, `-I`, `../`, a doubled
 * slash). The text is read as forward slashes with percent-encoded and JSON-escaped slashes decoded, so a Windows, UNC or encoded form is found by the
 * same patterns. Nothing in the manifest exempts a hit except an exact path literally present in the sample app's own planted source (`publicPaths`)
 * and the one declared neutral root (`neutralRoot`); no wildcard is read.
 * Layer 2, `localPathProblems`: at capture time, any path the capturing machine really used (its home, working and temporary directories and the
 * like), none of which is recorded in the capture.
 * Layer 3, only once the manifest declares a neutral root (operator ruling 2026-12-18, GitLab#3118): every absolute filesystem path outside that root
 * (`filesystemPathsIn`). With no root declared, layers 1 and 2 are the whole rule.
 */
export const MACHINE_ROOTS: readonly { name: string; pattern: RegExp }[] = [
  { name: "macOS user home", pattern: /\/Users\// },
  { name: "Linux user home", pattern: /\/home\// },
  { name: "root's home", pattern: /\/root\// },
  { name: "macOS private root", pattern: /\/private\// },
  { name: "macOS per-user temporary directory", pattern: /\/var\/folders\// },
  { name: "system temporary directory", pattern: /\/tmp\// },
  { name: "variable temporary directory", pattern: /\/var\/tmp\// },
  { name: "opt", pattern: /\/opt\// },
  { name: "srv", pattern: /\/srv\// },
  { name: "mnt", pattern: /\/mnt\// },
  { name: "external volume", pattern: /\/Volumes\// },
  { name: "workspace", pattern: /\/workspace\// },
  { name: "CI builds root", pattern: /\/builds\// },
  { name: "CI runner root", pattern: /\/runner\// },
  { name: "actions runner", pattern: /\/actions-runner\// },
  { name: "GitHub workspace", pattern: /\/github\/workspace(?![\w.-])/ },
  { name: "GitHub container workspace", pattern: /\/__w\// },
  { name: "Windows drive", pattern: /(?<![A-Za-z0-9])[A-Za-z]:\// },
  { name: "UNC share", pattern: /(?<![:/\w])\/\/[\w$-]+\/[\w$-]+/ },
  { name: "file URL", pattern: /\bfile:\/{1,3}/i },
  { name: "tilde home", pattern: /(?<![\w.])~(?:[A-Za-z_][\w.-]*)?\// },
  { name: "home variable", pattern: /(?:\$\{?|%)(?:HOME|USERPROFILE|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|TMPDIR)\}?%?\//i },
];
/** All roots in one pattern per case rule, so most strings are cleared by two tests, not one per root. */
const ANY_ROOT: readonly RegExp[] = ["", "i"].map((flags) => new RegExp(MACHINE_ROOTS.filter((root) => root.pattern.flags === flags).map((root) => `(?:${root.pattern.source})`).join("|"), flags));
/** The directory each POSIX machine root names (`/Users/`, `/var/folders/`, `/github/workspace/`), read from its pattern, so a neutral root above one is refused. */
export const MACHINE_ROOT_DIRECTORIES: readonly string[] = MACHINE_ROOTS.flatMap(({ pattern }) => {
  const named = /^((?:\\\/[\w-]+)+)(?:\\\/|\(\?!\[\\w\.-\]\))$/.exec(pattern.source);
  return named ? [`${named[1]!.replace(/\\\//g, "/")}/`] : [];
});
/** Text that is a placeholder in a scanner's own wording and names no machine. Exact, in code, and not extendable from the manifest. */
const PLACEHOLDER_PATHS: readonly string[] = ["file:///path"];
/**
 * The null device, which a shell line of Harvey's own (an effectiveness falsifier, GitLab #3336) redirects to and every Unix holds, so it names no
 * machine. Exact and delimited like a placeholder, and read out in layer 3's free text only: a sealed block is still held to the neutral root.
 */
const NULL_DEVICE = "/dev/null";
/** The characters a path is made of, for finding where a literal starts and ends. */
const PATH_CHAR = "[\\w.@~+/:%$-]";
const escapeRegExp = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** What the path layers read from the manifest and the capture. */
interface PathRules { publicPaths: readonly PublicPath[]; neutralRoot?: string; outsideRootRefused?: boolean }

/**
 * The one neutral root the operator ruled (GitLab#3118, 2026-12-18: a fixed neutral path). A manifest declares this root or none; any other value is
 * refused, so no manifest edit can make a system tree, a drive root or a network-home root the neutral root (168-S1-3, 168-R1-4).
 */
export const NEUTRAL_ROOT = "/harvey-sample/";

/**
 * The rules a capture is held to. The neutral root is the fixed one when the manifest declares it, and `neutralRootProblems` must clear it (defence in
 * depth). Layer 3 (every filesystem path outside the root refused) applies to a capture that records that root, and to the document generated from it.
 */
export const pathRulesOf = (manifest: SampleManifest, capture?: Pick<SampleCapture, "neutralRoot">): PathRules => {
  const root = manifest.neutralRoot === NEUTRAL_ROOT && !neutralRootProblems(NEUTRAL_ROOT).length ? NEUTRAL_ROOT : undefined;
  return { publicPaths: manifest.publicPaths ?? [], ...(root ? { neutralRoot: root, ...(capture?.neutralRoot === root ? { outsideRootRefused: true } : {}) } : {}) };
};

/** Whether a directory is the neutral root or lies under it, as a plain path (the audited copy a capture is taken from). */
const underNeutralRootDir = (directory: string, neutralRoot: string): boolean => directory === neutralRoot.replace(/\/+$/, "") || (directory.startsWith(neutralRoot) && !directory.split("/").some((segment) => /^\.+$/.test(segment)));

/** Why a capture may not be taken from `directory` (GitLab#3118): once the manifest declares a neutral root, the audited copy lies under it. */
export function neutralCaptureProblems(manifest: SampleManifest, directory: string): string[] {
  const root = pathRulesOf(manifest).neutralRoot;
  return root === undefined || underNeutralRootDir(directory, root) ? [] : [`the manifest declares the neutral root ${root} and the audited copy is not under it; take the capture there (tools/sample-neutral-root.mjs)`];
}

/** Text with its percent-encoded slashes, backslashes and percent signs decoded until nothing changes, so a double encoding (`%252F`) is read too (168-S2-1). */
function decodedSlashes(text: string): string {
  let out = text;
  for (let pass = 0; pass < 8; pass += 1) {
    const next = out.replace(/%(25|2f|5c)/gi, (_match, code: string) => ({ "25": "%", "2f": "/", "5c": "\\" })[code.toLowerCase()]!);
    if (next === out) break;
    out = next;
  }
  return out;
}
/** Text as the root patterns read it: slashes forward, percent-encoded slashes decoded to a fixed point, JSON-escaped slashes decoded. */
const forwardSlashes = (text: string): string => decodedSlashes(text).replace(/\\\//g, "/").replace(/\\/g, "/");

/**
 * `text` with the delimited literals no layer reads taken out: an exact planted path of the sample app's source and a scanner's placeholder. The neutral
 * root is not among them: layer 1 reads a path under the root as it reads any other (168-S1-3), and only layers 2 and 3 take the root's paths out.
 */
function withoutPublic(text: string, rules: PathRules): string {
  return withoutLiterals(text, [...rules.publicPaths.map((entry) => entry.path), ...PLACEHOLDER_PATHS]);
}

/** `text` with each of the literals taken out where no path character runs into it on either side. */
function withoutLiterals(text: string, literals: readonly string[]): string {
  let out = text;
  for (const literal of literals) out = out.replace(new RegExp(`(?<!${PATH_CHAR})${escapeRegExp(literal)}(?!${PATH_CHAR})`, "g"), " ");
  return out;
}

/**
 * `text` with each path under the neutral root taken out (GitLab#3118, 167-S3-1): the exact root, or the root, a separator and plain segments. A
 * literal that climbs out (a `.` or `..` segment), carries an encoding (`%`), a variable, a tilde or a plus, or a segment that is not plain, is left
 * whole for the root check to read. A colon ends the match and may start the next one, so a PATH list or a `:line` riding on the end is read entry by entry.
 */
function withoutNeutralPaths(text: string, neutralRoot: string): string {
  const bare = neutralRoot.replace(/\/+$/, "");
  const segment = PATH_CHAR.replace(":", "");
  return text.replace(new RegExp(`(?<!${segment})${escapeRegExp(bare)}(${segment}*)`, "g"), (literal, rest: string) => (underNeutralRoot(rest) ? " " : literal));
}
const underNeutralRoot = (rest: string): boolean => rest === "" || rest === "/"
  || (rest.startsWith("/") && rest.slice(1).replace(/\/$/, "").split("/").every((segment) => /^@?[\w.-]+$/.test(segment) && !/^\.+$/.test(segment)));

/**
 * Why a declared neutral root is not one (GitLab#3118, 167-S3-1, 167-R3-2): it is not a plain absolute directory prefix, it climbs, or it is a machine
 * root, lies under one or above one, in any letter case (a macOS volume reads `/users/` as `/Users/`), so it would shelter a home or temporary directory.
 */
export function neutralRootProblems(root: string): string[] {
  const at = `neutralRoot: ${JSON.stringify(root)}`;
  if (!/^\/(?:[\w.-]+\/)+$/.test(root)) return [`${at} is not a plain directory prefix such as /name/`];
  if (root.split("/").some((segment) => /^\.+$/.test(segment))) return [`${at} has a . or .. segment`];
  const machine = MACHINE_ROOTS.filter(({ pattern }) => new RegExp(pattern.source, "i").test(root)).map(({ name }) => name);
  if (machine.length) return [`${at} is a machine root or lies under one (${machine.join(", ")}), which would shelter a home or temporary directory`];
  const below = MACHINE_ROOT_DIRECTORIES.filter((directory) => directory.toLowerCase().startsWith(root.toLowerCase()));
  if (below.length) return [`${at} lies above the machine root(s) ${below.join(", ")}, which it would shelter`];
  const first = root.split("/")[1]!.toLowerCase();
  if (FILESYSTEM_TOP_LEVEL.has(first)) return [`${at} opens with ${first}, a system directory or a parent of mounted homes, which it would shelter`];
  return [];
}

/** The names of the machine roots a text carries (layer 1, on every capture), and layer 3's for free text when the capture records the root. */
export function machinePaths(text: string, rules: PathRules): string[] {
  if (!/[/\\%]/.test(text)) return [];
  const read = forwardSlashes(withoutPublic(text, rules));
  const roots = ANY_ROOT.some((pattern) => pattern.test(read)) ? MACHINE_ROOTS.filter(({ pattern }) => pattern.test(read)).map(({ name }) => name) : [];
  return rules.neutralRoot && rules.outsideRootRefused && filesystemPathsIn(withoutNeutralPaths(withoutLiterals(read, [NULL_DEVICE]), rules.neutralRoot), rules.neutralRoot).length ? [...roots, OUTSIDE_NEUTRAL_ROOT] : roots;
}

/** The name layer 3 gives a hit. */
export const OUTSIDE_NEUTRAL_ROOT = "filesystem path outside the neutral root";
/**
 * The top-level directories of a Unix, Linux or macOS filesystem, and of the CI hosts Harvey runs on, in lower case: in free text, an absolute path
 * whose first segment is one of them in any letter case is a filesystem path. An app route and a URL path start with a segment of the app's own
 * (`/api`, `/rest/v1`, `/_next`), so they are not. A route named like one of these directories is read as the directory (GitLab#3130).
 */
const FILESYSTEM_TOP_LEVEL: ReadonlySet<string> = new Set([
  "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "lost+found", "media", "mnt", "nix", "opt", "proc", "root", "run", "sbin", "snap",
  "srv", "sys", "tmp", "usr", "var", "applications", "library", "network", "system", "users", "volumes", "cores", "private",
  "__w", "actions-runner", "builds", "github", "runner", "workspace",
  // Parents of other machines' or users' trees: a Cygwin drive root, automount and network-home roots, AFS cells, a GNU store.
  "cygdrive", "net", "servers", "afs", "gnu",
]);
/**
 * Layer 3 in free text (a finding, a notice, the ledger): the absolute filesystem paths of a text read with its slashes forward and the root's own
 * plain paths taken out. A path starts a token: a slash with no word character, dot, slash, tilde, at sign, dollar, percent, hyphen or backslash
 * before it, so a relative path (`app/tmp/x`) and a URL's path (`https://host/etc`, whose slashes follow a host or another slash) are not one, and a
 * PATH list's entries after a colon are. It is a filesystem path when its first segment, in any letter case, is a top-level directory
 * (`FILESYSTEM_TOP_LEVEL`), a `.` or `..` segment (`/./etc`, `/../usr`), or the root's own name or a name that begins with it (`/harvey-samplex`):
 * a path at the root's own name that is still in the text is one the root does not hold, because it climbs or a segment is not plain.
 */
function filesystemPathsIn(read: string, neutralRoot: string): string[] {
  const own = neutralRoot.split("/")[1]!.toLowerCase();
  return [...read.matchAll(/(?<![\w./~@$%\\-])\/([\w.@+-]+)(?:\/[\w.@+-]*)*/g)].filter(([, first]) => {
    const name = first!.toLowerCase();
    return /^\.\.?$/.test(name) || FILESYSTEM_TOP_LEVEL.has(name) || name.startsWith(own);
  }).map(([path]) => path);
}

/**
 * The fields of the sealed readiness and built-bundle blocks that hold a path (GitLab#3118, 168-S1-2): the source root, a stage's working directory,
 * the disposable root and each toolchain search-path entry. In a capture that records the root, each such value is the root or lies under it.
 */
const SEALED_PATH_FIELDS: ReadonlySet<string> = new Set(["sourceRoot", "actualCwd", "root", "searchPath"]);
/**
 * Where the sealed blocks hold a JSON pointer into a manifest (`/scripts/build`) and not a path: a provenance row's, a command source's and a lifecycle
 * script's `pointer`, at those positions of the block's own schema (or of its artifacts' JSON, which is the same schema) and nowhere else (168-S3-1).
 */
const SEALED_POINTER_AT = /(?:\.provenance\[\d+\]|\.command\.source|\.lifecycle\[\d+\])\.pointer$/;
/** Where a string sits in a sealed block, in the capture or in the document generated from it. */
const SEALED_AT = /^(?:capture|sample\.findings)\.(?:readiness|builtBundle)(?:[.[]|$)/;
/** The field a string was read from (`…stages[2].toolchain.searchPath[0]` is `searchPath`). */
const fieldOf = (at: string): string => at.replace(/(?:\[\d+\])+$/, "").split(".").pop()!;

/**
 * Where a sealed block holds text a stage's process wrote: its bounded stdout and stderr. The public sample does not publish such text yet
 * (GitLab#3134): in it only a plain path under the root passes (168-S2-1, 168-R2-1).
 */
const SEALED_OUTPUT_AT = /\.(?:stdout|stderr)\.(?:head|tail)$/;
/**
 * Where a sealed block holds a package script's raw text, which is the audited manifest's own line and no process output (GitLab#3214: a script that
 * names a file in the tree, `node scripts/x.mjs`). It is read like the block's other free strings, a plain relative path allowed, and is also
 * refused when it holds a control character, which no script line the sample publishes carries.
 */
const SEALED_SCRIPT_AT = /\.rawScript$/;
/** A plain relative path: segments that open with a word character, or a workspace glob's `*` and `**`, with no option prefix, encoding, climb or backslash. */
const PLAIN_RELATIVE = /^(?:\w[\w.-]*|\*\*?)(?:\/(?:\w[\w.-]*|\*\*?))*\/?$/;
/** Why a sealed string is refused: it holds a path outside the root, or stage output the sample does not publish yet. */
type PathRefusal = "path" | "output";

/** Whether one token of a sealed string lies outside the root: a drive form, or a slash or backslash not in a plain path under the root (or a plain relative one). */
function tokenOutsideRoot(token: string, root: string, relativeAllowed: boolean): boolean {
  const read = token.replace(/[.,:;!?]+$/, "");
  if (/^[A-Za-z]:/.test(read)) return true;
  if (!/[/\\]/.test(read)) return false;
  if (read === root.slice(0, -1) || (read.startsWith(root) && underNeutralRoot(read.slice(root.length - 1)))) return false;
  // A workspace, stage or receipt identifier names its workspace by its directory relative to the source root (`stage:workspace:apps/one:build`).
  const named = relativeAllowed ? READINESS_IDENTIFIER.exec(read)?.[1] : undefined;
  return !(relativeAllowed && PLAIN_RELATIVE.test(named ?? read));
}
/** A readiness identifier and the workspace directory it carries: `workspace:<dir>`, `stage:workspace:<dir>:<kind>`, `receipt:stage:…:<n>`. */
const READINESS_IDENTIFIER = /^(?:receipt:)?(?:stage:)?workspace:(.+?)(?::[a-z]+)?(?::\d+)?$/;

/**
 * Layer 3 in a sealed block, by its structure and with no name list. A path field's value lies under the root; a pointer field holds no path; a field
 * whose text is JSON (an artifact's exact bytes) is read field by field. Every other string is read token by token after percent-encoding is decoded
 * to a fixed point: a token that holds a slash or a backslash, whatever comes before it, is a plain path under the root or, outside stage output, a
 * plain relative path; a drive form is refused with or without a separator. A sibling of the root, another letter case of it, any top-level
 * directory, an option-glued path (`-I/usr/include`), a URL and a relative climb are refused.
 */
function sealedRefusal(text: string, at: string, rules: PathRules): PathRefusal | undefined {
  const root = rules.neutralRoot!;
  const tokensOutside = (relativeAllowed: boolean) => decodedSlashes(withoutPublic(text, rules)).split(/[\s"'`,;()<>{}|[\]]+/).some((token) => tokenOutsideRoot(token, root, relativeAllowed));
  // Stage output is decided by where the string sits in the block, before anything in it is parsed (168-S3-1): it is never read as JSON, so a key
  // inside it is no field of the block, and every token in it, however nested, is held to the stage-output rule.
  if (SEALED_OUTPUT_AT.test(at)) return tokensOutside(false) ? "output" : undefined;
  // Read before anything is parsed, as stage output is: a script's text is never read as JSON, so a key inside it is no field of the block.
  if (SEALED_SCRIPT_AT.test(at)) return /\p{Cc}/u.test(text) || tokensOutside(true) ? "path" : undefined;
  if (/^\s*[{[]/.test(text)) {
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { parsed = undefined; }
    if (parsed !== undefined) {
      for (const inner of publicStrings(parsed, at)) {
        const refusal = sealedRefusal(inner.text, inner.at, rules);
        if (refusal) return refusal;
      }
      return undefined;
    }
  }
  if (SEALED_POINTER_AT.test(at)) return undefined;
  if (SEALED_PATH_FIELDS.has(fieldOf(at))) {
    const read = forwardSlashes(withoutPublic(text, rules));
    return read === root.slice(0, -1) || (read.startsWith(root) && underNeutralRoot(read.slice(root.length - 1))) ? undefined : "path";
  }
  return tokensOutside(true) ? "path" : undefined;
}

/**
 * The refusal of one public string for a path. Stage output is named by its field and length only, since the sample does not publish it yet and its
 * text is the target's own (GitLab#3134); a path is quoted as the other public-text refusals quote theirs.
 */
function pathProblems(at: string, text: string, rules: PathRules, subject: string): string[] {
  const refusal = pathRefusal(at, text, rules);
  if (refusal === "output") return [`${at}: the block's stage output holds text the public sample does not publish yet (a string of ${text.length} characters; GitLab#3134)`];
  return refusal === "path" ? [`${at}: ${subject} a local filesystem path: ${excerpt(text)}`] : [];
}

/** Why a public string is refused for a path a reader may not have: layers 1 and 3, the latter by structure inside a sealed block. */
function pathRefusal(at: string, text: string, rules: PathRules): PathRefusal | undefined {
  const sealed = rules.outsideRootRefused === true && rules.neutralRoot !== undefined && SEALED_AT.test(at) ? sealedRefusal(text, at, rules) : undefined;
  if (sealed === "output") return sealed;
  return machinePaths(text, rules).length ? "path" : sealed;
}

/** Why a manifest's path rules are not sound: a wildcard, an entry that is not in the sample app's own source, a neutral root that is not a plain directory prefix. */
export function pathRuleProblems(manifest: SampleManifest, appContains: (literal: string) => boolean): string[] {
  const problems: string[] = [];
  for (const entry of manifest.publicPaths ?? []) {
    if (/[*?]/.test(entry.path)) problems.push(`publicPaths: ${JSON.stringify(entry.path)} has a wildcard; an entry is an exact path`);
    else if (!entry.reason?.trim()) problems.push(`publicPaths: ${JSON.stringify(entry.path)} has no reason`);
    else if (!appContains(entry.path)) problems.push(`publicPaths: ${JSON.stringify(entry.path)} is not literally present in ${TARGET}, so it is not a path of the sample app's own planted code`);
  }
  if (manifest.neutralRoot !== undefined && manifest.neutralRoot !== NEUTRAL_ROOT) {
    problems.push(`neutralRoot: ${JSON.stringify(manifest.neutralRoot)} is not the fixed neutral root ${NEUTRAL_ROOT} the operator ruled; no other value is accepted`, ...neutralRootProblems(manifest.neutralRoot));
  }
  return problems;
}

/**
 * Layer 2: strings of the capture that contain a path this machine really used. Nothing of those paths is recorded; a hit names the field and the
 * length of its string only. The paths are the capturing machine's own (home, working, temporary and toolchain directories), after the audited
 * directory has been rewritten; a path shorter than four characters is not a distinguishing one.
 */
function localPathProblems(capture: SampleCapture, localPaths: readonly string[], rules: PathRules): string[] {
  const own = [...new Set(localPaths.map((path) => path.replace(/\/+$/, "")).filter((path) => path.length >= 4))];
  if (!own.length) return [];
  return publicStrings(capture, "capture").flatMap(({ at, text }) => {
    // The fixed root's own paths are the neutral layout the capture was taken in (tools/sample-neutral-root.mjs), not this machine's.
    const read = rules.neutralRoot ? withoutNeutralPaths(withoutPublic(text, rules), rules.neutralRoot) : withoutPublic(text, rules);
    return own.some((path) => read.includes(path)) ? [`${at}: the capture carries a path of the machine that ran the audit (a string of ${text.length} characters)`] : [];
  });
}

const VALUE = "[A-Za-z0-9+/_.~-]";
/**
 * The shapes a credential takes, by kind name. A refusal names the kind and never quotes the text, so no part of a value reaches a log
 * (GitLab #3077). Each shape was held against the committed capture and sample document, which it must not refuse.
 */
export const CREDENTIAL_SHAPES: readonly (readonly [kind: string, pattern: RegExp])[] = [
  ["provider-key", /\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{16,}/],
  ["project-key", /\bsk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{20,}/],
  ["aws-key-id", /\bA[KS]IA[0-9A-Z]{16}\b/],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{22,}/],
  ["gitlab-token", /\bglpat-[A-Za-z0-9_-]{20,}/],
  ["npm-token", /\bnpm_[A-Za-z0-9]{36}\b/],
  ["slack-token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ["google-key", /\bAIza[0-9A-Za-z_-]{35}/],
  ["signed-token", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./],
  ["private-key", /-----BEGIN [A-Z ]*PRIVATE KEY/],
  ["url-credentials", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s@/]{3,}@/i],
  ["auth-header", /\b(?:Bearer|Basic) [A-Za-z0-9._~+/-]{16,}=*/],
  ["quoted-assignment", /(?:password|secret|token|api[_-]?key)["']?\s*[:=]\s*["'][A-Za-z0-9+/_-]{12,}["']/i],
  ["named-assignment", new RegExp(`\\b\\w*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD)\\w*\\s*[=:]\\s*(?=${VALUE}*\\d)(?=${VALUE}*[A-Za-z])${VALUE}{16,}`, "i")],
  ["query-token", /[?&](?:access_token|token|api[_-]?key|apikey|secret|password|sig|signature)=[A-Za-z0-9._~+/%-]{16,}/i],
];
const credentialKinds = (text: string): string[] => CREDENTIAL_SHAPES.filter(([, pattern]) => pattern.test(text)).map(([kind]) => kind);
/** What a refusal may quote of a string: nothing at all when the string also holds a credential-shaped value. */
const excerpt = (text: string): string => (credentialKinds(text).length ? "[text withheld: it also carries a credential-shaped value]" : JSON.stringify(text.slice(0, 160)));
/** The refusals of one string for a credential: the field and the kind, never the value or the text around it. */
const credentialProblems = (at: string, text: string, subject: string): string[] => credentialKinds(text).map((kind) => `${at}: ${subject} carries a credential-shaped value (${kind}, a string of ${text.length} characters)`);
/** A finding or notice id as Harvey's producers write it, up to its first lower-case part (a row's own id may continue with a file or table name). A sentence that points at one must point at a row the sample holds. */
const ID_REFERENCE = /\b(?:M(?:1[01]|[1-9])|SEC|SEM|INFRA|SB|SUP|DEP|RUNTIME)-[A-Z0-9]+(?:-[A-Z0-9]+)*(?![\w-])/g;
/** A bare `#123` is Harvey's own reference only outside a code span: inside one it is the audited code (`TODO(#123)`). */
const BARE_REFERENCE = /(?<![\w&])#\d{2,5}\b/;
const CODE_SPAN = /(`+)[^`]*?\1/g;
const outsideCode = (text: string): string => text.replace(CODE_SPAN, "");

/**
 * The producer's wording cites Harvey's internal tracker ("(GitLab #1234)"), which a public reader has no access to. A parenthesis that holds
 * nothing but references is removed; any reference left is named by what it is. A host-qualified reference goes wherever it stands; a bare
 * `#123` goes only outside a code span, because inside one it is the audited code and a fix example such as `TODO(#123)` must stay as written.
 * Nothing else in a row is edited.
 */
export function withoutTrackerReferences(text: string): string {
  const reference = "(?:(?:GitLab|GitHub) ?)?#\\d{2,5}";
  const parts = text.split(/((`+)[^`]*?\2)/);
  // split with two capture groups yields [text, span, backticks, text, ...].
  return parts.map((part, i) => {
    const inCode = i % 3 === 1;
    if (i % 3 === 2) return "";
    const named = inCode ? part : part.replace(new RegExp(`\\s*\\(${reference}(?:\\s*(?:,|;|and|&)\\s*${reference})*\\)`, "g"), "");
    const host = named.replace(/\b(?:GitLab|GitHub) ?#\d{2,5}\b/g, "an internal tracker entry");
    return inCode ? host : host.replace(/(?<![\w&])#\d{2,5}\b/g, "an internal tracker entry");
  }).join("");
}

/** A record with the tracker references of every string in it dropped, as a finding's wording is. */
function withoutTrackerReferencesIn<T>(value: T): T {
  return JSON.parse(JSON.stringify(value), (_key, item: unknown) => (typeof item === "string" ? withoutTrackerReferences(item) : item)) as T;
}

/** A title the PDF and the page can hold. A Semgrep rule's whole message is its title when the rule names no shorter one, and some run to thousands of characters; the rest is in the finding's evidence. */
export const TITLE_LIMIT = 240;
export function publicTitle(title: string): string {
  const clean = withoutTrackerReferences(title);
  if (clean.length <= TITLE_LIMIT) return clean;
  const head = clean.slice(0, TITLE_LIMIT);
  const sentence = /^(.*?[.!?])\s/s.exec(clean.slice(0, TITLE_LIMIT + 1));
  return sentence ? sentence[1]! : `${head.slice(0, head.lastIndexOf(" "))}…`;
}

/** The capture's blocks that are carried whole from the run's document, and are not reworded, since their digests bind them. */
const CARRIED_BLOCKS = ["conservation", "readiness", "builtBundle"] as const;

/**
 * The checks on the committed capture file, which is public as the generated document is (GitLab #3077). A producer's own wording in a captured
 * finding, notice or coverage row may cite Harvey's tracker, because the generator drops those references; no field of the capture may carry a local
 * path, an instruction file, a credential-shaped value or a client's name, and the blocks carried whole (the ledger, readiness, built bundle) may not
 * carry a tracker reference either, because the generator does not reword them. The M8 mutation block's references are dropped like a finding's.
 */
export function capturePublicProblems(capture: SampleCapture, clientIdentities: readonly string[], rules: PathRules): string[] {
  const problems: string[] = [];
  for (const { at, text } of publicStrings(capture, "capture")) {
    const carried = CARRIED_BLOCKS.some((block) => at.startsWith(`capture.${block}`));
    for (const [pattern, what] of NOT_PUBLIC) if ((carried || pattern !== TRACKER_REFERENCE[0]) && pattern.test(text)) problems.push(`${at}: the capture carries ${what}: ${excerpt(text)}`);
    if (carried && BARE_REFERENCE.test(outsideCode(text))) problems.push(`${at}: the capture carries an internal issue reference: ${excerpt(text)}`);
    problems.push(...pathProblems(at, text, rules, "the capture carries"));
    problems.push(...credentialProblems(at, text, "the capture"));
    for (const identity of clientIdentities) {
      if (identity.trim() && new RegExp(`(?<![\\w-])${identity.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text)) problems.push(`${at}: the capture names the client engagement "${identity}"`);
    }
  }
  return problems;
}

function publicStrings(value: unknown, at: string, out: { at: string; text: string }[] = []): { at: string; text: string }[] {
  if (typeof value === "string") out.push({ at, text: value });
  else if (Array.isArray(value)) value.forEach((item, i) => publicStrings(item, `${at}[${i}]`, out));
  else if (value && typeof value === "object") for (const [key, item] of Object.entries(value)) publicStrings(item, `${at}.${key}`, out);
  return out;
}

interface SampleEvidence {
  /** targets/sample-app/ANSWER-KEY.md. */
  answerKey: string;
  /** Contents of a target-relative file as committed now. */
  readTargetFile: (path: string) => Uint8Array | undefined;
  /** Names that must never appear: every client an engagement document in this repository names. Required, so a caller that leaves them out does not compile. */
  clientIdentities: readonly string[];
  /** The answer key's own classification of every registry kind, with the places it records each produced kind at. */
  key: { table: ReadonlyMap<string, KeyTable>; places: ReadonlyMap<string, readonly string[]>; labelReasons: (taxonomy: string) => string; produced: { kinds: readonly string[]; labels: readonly string[] } };
  kinds: KindContext;
  /** Whether the sample app's own source holds this text literally. */
  appContains: (literal: string) => boolean;
}

/** The migrations of the app held in `appDir` that create a table. */
export function migrationsCreating(appDir: string): (table: string) => string[] {
  const dir = join(appDir, "supabase", "migrations");
  const files = readNamesSafe(dir).filter((name) => name.endsWith(".sql")).sort(byCodeUnit).map((name) => ({ path: `supabase/migrations/${name}`, text: readRegularFileText(join(dir, name)) }));
  return (table) => files.filter(({ text }) => new RegExp(`create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:public\\.)?"?${table}"?[\\s(]`, "i").test(text)).map(({ path }) => path);
}

/** The files under a directory of the app held in `appDir`, target-relative. A location that is no directory has none. */
export function filesUnder(appDir: string): (directory: string) => string[] {
  const walk = (dir: string, out: string[]): string[] => {
    for (const { path, isDirectory } of readEntriesSafe(dir).entries) {
      if (isDirectory) walk(path, out);
      else out.push(path.slice(appDir.length + 1));
    }
    return out;
  };
  return (directory) => (/^[\w.@()[\]-]+(?:\/[\w.@()[\]-]+)*$/.test(directory) && isDirectorySafe(join(appDir, directory)) ? walk(join(appDir, directory), []).sort(byCodeUnit) : []);
}

/** The kind context and the answer key's classification, read from the checkout at `root`. */
export function sampleKeyEvidence(root: string): Pick<SampleEvidence, "key" | "kinds"> {
  const registry = registryKinds(root);
  const labels = semgrepTaxonomyById(root);
  const app = join(root, TARGET);
  const config = JSON.parse(readFileSync(join(app, "answer-key.config.json"), "utf8")) as KeyConfig;
  const produced = JSON.parse(readFileSync(join(app, "answer-key.produced.json"), "utf8")) as ProducedKinds;
  const rows = classifyKinds(registry, produced, config);
  return {
    kinds: { registry, labels, isAppPlace: appPlaces(app), families: effectivenessProducerBindings(root).flatMap((binding) => binding.findingFamilies) },
    key: {
      table: new Map(rows.map((row) => [`${row.module}|${row.kind}`, row.table])),
      places: new Map(produced.rows.map((row) => [row.kind, row.locations])),
      produced: { kinds: [...produced.rows, ...produced.unlocated].map((row) => row.kind), labels: produced.unmatched.map((row) => row.taxonomy) },
      labelReasons: (taxonomy) => unmatchedRows({ measuredOn: "", rows: [], unlocated: [], unmatched: [{ taxonomy, count: 1 }] }, config)[0]!.reason,
    },
  };
}

/** What the checks read from the checkout at `root`. The generator builds its evidence here and nowhere else. */
export function sampleEvidence(root: string, key: Pick<SampleEvidence, "key" | "kinds"> = sampleKeyEvidence(root)): SampleEvidence {
  const target = join(root, TARGET);
  const reports = join(root, "report-template");
  // An engagement document is opened for its client's name and nothing else. One that names no
  // client would leave a name unchecked, so it stops the run instead of being skipped.
  const clientIdentities = readEntriesSafe(reports).entries.map((entry) => entry.name).filter((name) => /^findings\..+\.json$/.test(name)).sort().map((name) => {
    const client = (JSON.parse(readFileSync(join(reports, name), "utf8")) as { meta?: { client?: unknown } }).meta?.client;
    if (typeof client !== "string" || !client.trim()) throw new Error(`report-template/${name} names no client in meta.client, so the sample's client-name check would skip it`);
    return client;
  });
  let appSource: string | undefined;
  return {
    answerKey: readFileSync(join(root, SAMPLE_FILES.answerKey), "utf8"),
    readTargetFile: (path) => (existsSync(join(target, path)) ? readFileSync(join(target, path)) : undefined),
    appContains: (literal) => (appSource ??= filesUnder(target)(".").map((path) => readRegularFileText(join(target, path))).join("\n")).includes(literal),
    clientIdentities,
    ...key,
  };
}

/** The key tables a kind the run produced may sit in: the key lists it as produced, live, repository-level or planted. */
const KEYED_TABLES: readonly KeyTable[] = ["produced", "repository-level", "live-or-paid", "planted-not-produced"];

/** Every reason the sample is not what it claims to be. Empty means it may be generated. */
export function sampleProblems(manifest: SampleManifest, capture: SampleCapture, evidence: SampleEvidence): string[] {
  const problems: string[] = [];
  const statusOf = new Map(capture.coverage.map((row) => [row.module, row.status]));

  const modules = modulesOfLedger(capture.coverage);
  const legacy = predatesPipelineModule(capture.coverage);
  if (capture.coverage.map((row) => row.module).join() !== modules.join()) {
    problems.push(`coverage: the capture must carry exactly one row per module ${modules.join(", ")}, in order; it carries ${capture.coverage.map((row) => row.module).join(", ")}`);
  }
  if (capture.engagement.unaccounted !== 0) problems.push(`capture: the source run left ${capture.engagement.unaccounted} finding(s) unaccounted for`);
  // Every run-audit document carries the record, so a capture without one predates it: a sample
  // rendered from it would say journey evidence was not assessed, which is not what the run found.
  if (!capture.journeyCoverage) problems.push("capture: the source run's Journey Coverage record is missing; re-run the audit and capture again");
  if (capture.effectiveness?.state !== "delivered" && !(capture.effectiveness === undefined && capture.engagement.sha256 === PRE_EFFECTIVENESS_SOURCE_RUN)) {
    problems.push("capture: the source run's delivered effectiveness section is missing; re-run the audit and capture again");
  }
  for (const module of modules) {
    const reason = manifest.coverageReasons[module]?.trim();
    const ran = statusOf.get(module) === "ran";
    if (ran && reason) problems.push(`coverage ${module}: the run recorded "ran", so the manifest may not give it a shortfall reason`);
    if (!ran && !reason) problems.push(`coverage ${module}: the run recorded "${statusOf.get(module)}" and the manifest gives no reason for it`);
  }

  // The run's own ledger says when a tier came from a recorded input; the reason a reader is given may not leave that out.
  for (const row of capture.coverage) {
    const recorded = /recorded advisor input/i.test(`${row.reason ?? ""} ${row.detail ?? ""}`);
    const said = /\brecorded\b/i.test(manifest.coverageReasons[row.module as AuditModule] ?? "") || manifest.presentation.tierNotes.some((note) => /\brecorded\b/i.test(note));
    if (recorded && !said) problems.push(`coverage ${row.module}: the run's ledger names a recorded advisor input, and neither the module's reason nor a tier note tells the reader`);
  }

  // Conservation of the run's findings: every one is a notice or an instance of exactly one kind, and every kind is shown or withheld with a reason.
  if (capture.rule !== SELECTION_RULE || manifest.selection.rule !== SELECTION_RULE) problems.push(`selection: the capture and the manifest must both carry the rule "${SELECTION_RULE}"`);
  const instances = capture.kinds.reduce((sum, kind) => sum + kind.instances, 0);
  if (capture.notices.length + instances !== capture.engagement.findings) problems.push(`conservation: ${capture.notices.length} notice(s) and ${instances} kind instance(s) are ${capture.notices.length + instances} findings; the run delivered ${capture.engagement.findings}`);
  const ids = capture.kinds.map((kind) => kind.kind);
  if (new Set(ids).size !== ids.length) problems.push("capture: a kind appears twice in the ledger");
  const withheld = new Map(manifest.selection.withheld.map((w) => [w.kind, w.reason.trim()]));
  for (const [kind, reason] of withheld) {
    if (!reason) problems.push(`selection: the withheld kind ${kind} has no reason`);
    if (!ids.includes(kind)) problems.push(`selection: the manifest withholds ${kind}, which the capture's ledger does not hold`);
  }
  for (const kind of manifest.selection.display ? Object.keys(manifest.selection.display) : []) {
    const row = capture.kinds.find((k) => k.kind === kind);
    if (!row || row.withheld !== undefined) problems.push(`selection: display for ${kind}, a kind the sample does not show`);
    for (const key of Object.keys(manifest.selection.display[kind]!)) if (!(PROSE_FIELDS as readonly string[]).includes(key)) problems.push(`selection: display.${key} of ${kind} is not one of the prose fields ${PROSE_FIELDS.join(", ")}`);
  }
  for (const id of Object.keys(manifest.selection.noticeDisplay)) {
    if (!capture.notices.some((notice) => notice.id === id)) problems.push(`selection: noticeDisplay for ${id}, a notice the capture does not hold`);
    if (!manifest.selection.noticeDisplay[id]?.trim()) problems.push(`selection: noticeDisplay for ${id} is empty`);
  }
  // A set-aside instance is disclosed like a withheld kind, and the capture's ledger says what the manifest says.
  const asideRules = manifest.selection.setAside ?? [];
  for (const rule of asideRules) {
    const row = capture.kinds.find((k) => k.kind === rule.kind);
    if (!rule.reason?.trim()) problems.push(`selection: the set-aside instance of ${rule.kind} at ${rule.location} has no reason`);
    if (!row || row.shown === undefined) problems.push(`selection: setAside for ${rule.kind}, a kind the sample does not show`);
    else if (!(row.setAside ?? []).some((a) => a.location === rule.location && a.reason === rule.reason)) problems.push(`selection: the capture does not record the set-aside instance of ${rule.kind} at ${rule.location}; re-run capture`);
  }
  for (const kind of capture.kinds) for (const a of kind.setAside ?? []) if (!asideRules.some((rule) => rule.kind === kind.kind && rule.location === a.location)) problems.push(`kind ${kind.kind}: the capture sets aside ${a.location}, which the manifest does not; re-run capture`);
  // A withheld kind is a finding the run delivered and the report does not list: its kind, place and reason reach every output.
  const generated = sampleOutputs(manifest, capture, evidence.key);
  const reportDocument = JSON.parse(generated.findings) as FindingsDocument;
  for (const kind of capture.kinds.filter((k) => k.withheld !== undefined)) {
    const line = withheldLine(kind);
    const notes = reportDocument.coverage?.find((row) => row.module === kind.module)?.notes ?? [];
    if (!notes.includes(line)) problems.push(`withheld ${kind.kind}: its kind, place and reason are not in the ${kind.module} coverage of the report document`);
    if (!generated.webModule.includes(JSON.stringify(line).slice(1, -1))) problems.push(`withheld ${kind.kind}: its kind, place and reason are not in the page's data`);
  }
  for (const kind of capture.kinds.filter((k) => (k.setAside ?? []).length)) {
    const notes = reportDocument.coverage?.find((row) => row.module === kind.module)?.notes ?? [];
    for (const line of setAsideLines(kind)) {
      if (!notes.includes(line)) problems.push(`set aside ${kind.kind}: its place and reason are not in the ${kind.module} coverage of the report document`);
      if (!generated.webModule.includes(JSON.stringify(line).slice(1, -1))) problems.push(`set aside ${kind.kind}: its place and reason are not in the page's data`);
    }
    const row = capture.rows.find((r) => r.kind === kind.kind);
    if (row && (kind.setAside ?? []).some((a) => a.location === cleanLocation(row.finding.location))) problems.push(`${row.finding.id} (${row.kind}): the example shown sits at a place the manifest sets aside`);
  }
  if (!reportDocument.meta.methodology.includes(coverageReasonSentence(manifest))) problems.push("methodology: it does not say that the module coverage reasons are written by the sample's author");
  problems.push(...reachClaimProblems(reportDocument.findings, capture.unusedFiles));
  if (!reportDocument.meta.methodology.includes(unreachedRule(capture))) problems.push("methodology: it does not state the rule for code the app does not reach");
  // Adjusted wording is marked, counted in the methodology, and carries no line number the row's own location does not.
  const adjusted = adjustedRows(manifest, capture);
  if (!reportDocument.meta.methodology.includes(adjustedSentence(manifest, capture))) problems.push("methodology: it does not state the count of rows with adjusted wording");
  for (const row of capture.rows) {
    const shownRow = reportDocument.findings.find((f) => f.id === row.finding.id);
    const marked = shownRow?.evidence.endsWith(ADJUSTED_MARK) === true;
    if (adjusted.findings.includes(row.finding.id) !== marked) problems.push(`${row.finding.id}: ${marked ? "carries" : "lacks"} the adjusted-wording mark ${marked ? "though its wording is the pipeline's" : "though the manifest adjusts its wording"}`);
    const display = manifest.selection.display[row.kind];
    if (display) {
      const own = /:(\d+)/.exec(cleanLocation(row.finding.location))?.[1];
      for (const text of Object.values(display)) for (const line of lineReferences(text)) if (line !== own) problems.push(`${row.finding.id}: its adjusted wording cites line ${line}, not its own location${own ? ` (line ${own})` : ""}`);
    }
  }
  for (const id of adjusted.notices) {
    if (!manifest.selection.noticeDisplay[id] || !(reportDocument.coverage ?? []).some((c) => (c.notes?.some((n) => n.startsWith(coverageNoticeLine(capture.notices.find((notice) => notice.id === id)?.coverageClass, id, "")) && n.endsWith(ADJUSTED_MARK)) || c.notices?.some((n) => n.id === id && n.text.endsWith(ADJUSTED_MARK))))) problems.push(`notice ${id}: its adjusted wording lacks the mark`);
    for (const line of lineReferences(manifest.selection.noticeDisplay[id] ?? "")) problems.push(`notice ${id}: its adjusted wording cites line ${line}`);
  }
  if ((generated.webModule.split(ADJUSTED_MARK).length - 1) < adjusted.findings.length + adjusted.notices.length) problems.push("the page's data carries fewer adjusted-wording marks than there are adjusted rows");
  // No shown finding sits where a withheld kind's instance does, unless the manifest says why both are right: the shown claim would contradict the withholding.
  for (const row of capture.rows) {
    const place = cleanLocation(row.finding.location);
    for (const kind of capture.kinds.filter((k) => k.withheld !== undefined && (k.places ?? []).includes(place))) {
      if (!manifest.selection.sharedPlaces.some((s) => s.shown === row.kind && s.withheld === kind.kind && s.reason.trim())) problems.push(`${row.finding.id} (${row.kind}) sits at ${place}, where the withheld kind ${kind.kind} sits; withhold it too or state in selection.sharedPlaces why both are right`);
    }
  }
  const shownKinds = capture.kinds.filter((kind) => kind.shown !== undefined);
  if (capture.rows.length !== shownKinds.length) problems.push(`the capture holds ${capture.rows.length} row(s) for ${shownKinds.length} shown kind(s); re-run capture`);

  capture.kinds.forEach((kind) => {
    const at = `kind ${kind.kind}`;
    if (kind.instances < 1) problems.push(`${at}: it has no instance`);
    if ((kind.shown === undefined) === (kind.withheld === undefined)) problems.push(`${at}: a kind is shown or withheld, never both or neither`);
    if (kind.withheld !== undefined && withheld.get(kind.kind) !== kind.withheld.trim()) problems.push(`${at}: the capture's withheld reason differs from the manifest's; re-run capture`);
    if (kind.withheld === undefined && withheld.has(kind.kind)) problems.push(`${at}: the manifest withholds it but the capture shows it; re-run capture`);
    if (!kind.kind.startsWith(`${kind.module}|`)) problems.push(`${at}: it is not a kind of ${kind.module}`);
    // The key binding: a kind the run produced is one the answer key lists, or a label the key explains.
    const label = /^[^|]+\|label:(.*)$/.exec(kind.kind)?.[1];
    if (label !== undefined) {
      if (evidence.key.labelReasons(label) === "") problems.push(`${at}: the answer key explains no finding label "${label}"`);
    } else {
      const table = evidence.key.table.get(kind.kind);
      if (table === undefined || !KEYED_TABLES.includes(table)) problems.push(`${at}: the answer key does not list it as a kind the app plants (${table ?? "not a registry kind"})`);
    }
  });

  capture.rows.forEach((row, i) => {
    const kind = shownKinds[i];
    const at = `${row.kind} (${row.finding.id})`;
    if (!kind || kind.kind !== row.kind || kind.shown !== row.finding.id) {
      problems.push(`${at}: the capture's rows do not follow its ledger at position ${i}; re-run capture`);
      return;
    }
    if (rowDigest(row.finding) !== row.sha256) problems.push(`${at}: the captured row ${row.finding.id} was edited after capture`);
    if (moduleOf(row.finding, legacy) !== row.module || row.module !== kind.module) problems.push(`${at}: the producer row ${row.finding.id} belongs to ${moduleOf(row.finding, legacy)}`);
    if (statusOf.get(row.module) === "requires-live-run") problems.push(`${at}: ${row.module} did not run, so it has no finding to show`);
    // The rule's own inputs, which the ledger holds for the whole kind: the row shown is the most severe, and a place of the app when any instance is one.
    if (row.finding.severity !== kind.worstSeverity) problems.push(`${at}: the row is ${row.finding.severity} but the selection rule gives this kind ${kind.worstSeverity}`);
    const inApp = placeIn(evidence.kinds, row.finding.location);
    if (kind.anyInApp && !inApp) problems.push(`${at}: an instance of this kind names a place of the app, but the row shown does not`);
    if (inApp && !row.files.length) problems.push(`${at}: the row names a place of the app and is bound to no file; re-run capture`);
    for (const file of row.files) {
      const bytes = evidence.readTargetFile(file.path);
      if (!bytes) problems.push(`${at}: ${TARGET}/${file.path} no longer exists`);
      else if (sha256(bytes) !== file.sha256) problems.push(`${at}: ${TARGET}/${file.path} changed since the capture; re-run the audit and capture again`);
    }
    for (const cited of citedFiles(row.finding.location)) {
      const bytes = evidence.readTargetFile(cited.path);
      if (bytes && cited.line && Buffer.from(bytes).toString("utf8").split("\n").length < cited.line) problems.push(`${at}: ${cited.path} has no line ${cited.line}`);
    }
  });

  // Equal weight, mechanically: every module that ran shows at least one finding.
  for (const module of modules) {
    if (statusOf.get(module) !== "requires-live-run" && !capture.rows.some((row) => row.module === module)) problems.push(`module ${module}: it ran and the sample shows no finding of it`);
  }

  // A kind the answer key records as produced by the run is in the capture, as a kind or as a notice: the key and the sample describe one run.
  // A `pii:` class is named inside a classification finding, which is the kind the sample holds.
  const present = new Set([...capture.kinds.map((kind) => kind.kind), ...capture.notices.flatMap((notice) => [notice.kind, `${notice.module}|tax:${notice.taxonomy}`])]);
  // The key matches a finding to a kind by its taxonomy in every module whose registry lists it; the capture files the finding under its own module (a live X-Powered-By response is M2's, the same taxonomy is M1's source check).
  const presentUnderAnyModule = (kind: string): boolean => [...present].some((have) => have.slice(have.indexOf("|")) === kind.slice(kind.indexOf("|")));
  for (const kind of evidence.key.produced.kinds.filter((k) => !k.includes("|pii:"))) if (!present.has(kind) && !presentUnderAnyModule(kind)) problems.push(`the answer key records ${kind} as produced, and the capture holds no kind or notice of it`);
  for (const label of evidence.key.produced.labels) if (![...present].some((kind) => kind.endsWith(`|label:${label}`))) problems.push(`the answer key records the finding label "${label}" as produced, and the capture holds no kind or notice of it`);

  problems.push(...pathRuleProblems(manifest, evidence.appContains));
  // An available readiness block and an assessed bundle are published as the run sealed them only from a capture that records the declared neutral
  // root (GitLab#3118, 168-R1-1, 168-S1-1): their digests forbid rewriting a path, so the capture's place is what keeps a machine's path out, and every
  // path they hold is then read by structure (`sealedRefusal`). Any other capture holding one is refused, as before the root existed.
  const rules = pathRulesOf(manifest, capture);
  if (capture.neutralRoot !== undefined && capture.neutralRoot !== rules.neutralRoot) problems.push(`capture: it was taken under the neutral root ${capture.neutralRoot}, and the manifest declares ${manifest.neutralRoot ?? "none"}; capture again under the declared root`);
  if (!rules.outsideRootRefused) {
    if (capture.readiness?.state === "available") problems.push(`capture: the run's Audit Readiness block is available, and the capture does not record the neutral root ${NEUTRAL_ROOT} it was taken under: a sealed block holds the paths of the machine that ran it, which its digests do not let the generator rewrite, so it is published only from a capture taken under that root (tools/sample-neutral-root.mjs)`);
    if (capture.builtBundle?.delivery.availability === "available") problems.push(`capture: the run's built-bundle evidence is assessed, and the capture does not record the neutral root ${NEUTRAL_ROOT} it was taken under: it is published only from a capture taken under that root (tools/sample-neutral-root.mjs)`);
  }
  problems.push(...capturePublicProblems(capture, evidence.clientIdentities, rules));
  const listed = capture.rows.length + unlistedCandidates(capture).length;
  if (capture.conservation) {
    // A ledger row names the run's own occurrences. A place of a kind the manifest withholds is listed once, under its module's coverage, and not again here.
    const withheldPlaces = [...new Set(capture.kinds.filter((k) => k.withheld !== undefined).flatMap((k) => [k.location ?? "", ...(k.places ?? [])]).map((place) => place.replace(/:\d+(?:-\d+)?$/, "")).filter((place) => place.length > 2))];
    for (const { at, text } of publicStrings(capture.conservation.rows, "capture.conservation.rows")) {
      for (const place of withheldPlaces) if (text.includes(place)) problems.push(`${at}: the ledger line names ${place}, the place of a kind the manifest withholds, which is listed once under its module's coverage`);
    }
    if (capture.conservation.delivered !== capture.engagement.findings) problems.push(`conservation: the run's ledger says it delivered ${capture.conservation.delivered} findings and its document holds ${capture.engagement.findings}`);
    const restated = sampleConservation(capture, listed);
    if (!restated) problems.push(`conservation: the run delivered ${capture.conservation.deliveredFromProduced} findings from its probes, fewer than the ${listed} this sample lists`);
    else for (const error of conservationIntegrityErrors(restated, Array.from({ length: listed }))) problems.push(`conservation: the sample's restated ledger is refused: ${error}`);
  }
  // The companion requires each candidate once among the findings, so a kind the sample withholds or sets aside may not hold one it lists.
  for (const candidate of unlistedCandidates(capture)) {
    const module = moduleOf(candidate.finding, legacy);
    const kind = kindOfFinding(evidence.kinds.registry, candidate.finding, module, evidence.kinds.labels) ?? `${module}|label:${candidate.finding.taxonomy}`;
    const row = capture.kinds.find((k) => k.kind === kind);
    if (row?.withheld !== undefined) problems.push(`built-bundle candidate ${candidate.candidateId} is an instance of ${kind}, which the manifest withholds; the companion requires every candidate once among the findings, so the kind cannot be withheld`);
    if ((row?.setAside ?? []).some((a) => a.location === cleanLocation(candidate.finding.location))) problems.push(`built-bundle candidate ${candidate.candidateId} sits at a place the manifest sets aside for ${kind}; the companion requires every candidate once among the findings`);
  }
  const outputs = { findings: buildSampleDocument(manifest, capture, evidence.key), web: webModel(manifest, capture, evidence.key) };
  const shownIds = new Set([...capture.rows.map((row) => row.finding.id), ...capture.notices.map((notice) => notice.id), ...unlistedCandidates(capture).map((candidate) => candidate.candidateId)]);
  for (const { at, text } of publicStrings(outputs, "sample")) {
    // Every string of a ledger row is the run's own text about its own occurrences (an id, or "Declared on <finding id> at <place>"), which the sample may not list: that is what the row counts.
    const ledgerRow = /\.conservation\.rows\[\d+\]\./.test(at);
    // The effectiveness section names Harvey's detectors by id, which are not rows of this report (GitLab #3336).
    const detectorText = at.startsWith("sample.findings.effectiveness.");
    for (const [reference] of ledgerRow || detectorText ? [] : text.matchAll(ID_REFERENCE)) if (![...shownIds].some((id) => id === reference || id.startsWith(`${reference}-`))) problems.push(`${at}: the text refers to ${reference}, which the sample does not show`);
    for (const [pattern, what] of NOT_PUBLIC) if (pattern.test(text)) problems.push(`${at}: public text carries ${what}: ${excerpt(text)}`);
    if (BARE_REFERENCE.test(outsideCode(text))) problems.push(`${at}: public text carries an internal issue reference: ${excerpt(text)}`);
    problems.push(...pathProblems(at, text, rules, "public text carries"));
    problems.push(...credentialProblems(at, text, "public text"));
    for (const identity of evidence.clientIdentities) {
      if (identity.trim() && new RegExp(`(?<![\\w-])${identity.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text)) problems.push(`${at}: public text names the client engagement "${identity}"`);
    }
  }
  return problems;
}

/** What generation does with a capture: the two documents it would write, or every reason it refuses and the verdict line for them. */
type Generation = { outputs: { findings: string; webModule: string } } | { problems: string[]; verdict: string };

/** Everything `generate` checks before it writes: the sample checks, then the admission of the document they would write. */
export function generation(manifest: SampleManifest, capture: SampleCapture, evidence: SampleEvidence): Generation {
  const problems = sampleProblems(manifest, capture, evidence);
  if (problems.length) return { problems, verdict: "REFUSED: the sample is not bound to the synthetic target as it stands; nothing was written." };
  const outputs = sampleOutputs(manifest, capture, evidence.key);
  const admission = validateFindings(JSON.parse(outputs.findings));
  return admission.ok ? { outputs } : { problems: admission.errors, verdict: "REFUSED: the generated document is not an admissible findings document; nothing was written." };
}

/**
 * Writes a capture only when generation would accept it (GitLab #3100): a capture that is public text a reader may have, and that `generate`
 * would then refuse, is not left on disk to refuse every later run. `write` receives the file's text and is called at most once.
 */
export function writeCapture(manifest: SampleManifest, capture: SampleCapture, evidence: SampleEvidence, write: (text: string) => void): { problems: string[]; verdict: string } | undefined {
  const unpublishable = capturePublicProblems(capture, evidence.clientIdentities, pathRulesOf(manifest, capture));
  if (unpublishable.length) return { problems: unpublishable, verdict: "REFUSED: the capture is public and carries text a public reader may not have; nothing was written." };
  const attempt = generation(manifest, capture, evidence);
  if ("problems" in attempt) return { problems: attempt.problems, verdict: "REFUSED: `generate` would refuse this capture, so it is not a capture the sample can be made from; nothing was written." };
  write(`${JSON.stringify(capture, null, 2)}\n`);
  return undefined;
}

type SampleKey = SampleEvidence["key"];

/** The answer key records this kind at this place: the sample app plants it on purpose, and a reader may say so. */
function keyReview(row: CapturedRow, key: SampleKey): FindingAssessment | undefined {
  const where = key.places.get(row.kind);
  if (!where?.includes(cleanLocation(row.finding.location).replace(/:\d+(-\d+)?$/, "")) && !where?.includes(cleanLocation(row.finding.location))) return undefined;
  return {
    disposition: "confirmed",
    evidenceKind: "source-review",
    reviewStatus: "reviewed",
    sourceScope: "current",
    reason: `Planted on purpose in Harvey's synthetic sample app. The app's answer key lists this kind at this location.`,
    review: { reviewer: "Harvey sample app answer key", evidence: [`${SAMPLE_FILES.answerKey}: ${row.kind.split("|").slice(1).join("|")}`] },
  };
}

/**
 * The candidates of the run's built-bundle companion that the one-per-kind selection did not list (GitLab #3100). The Built client assets
 * section says each candidate appears once among the findings, and the renderer and `validateFindings` refuse a document where one does not,
 * so the sample lists each of them in addition to its one per kind. The companion's counts stay as the run measured them.
 */
export function unlistedCandidates(capture: SampleCapture): readonly { candidateId: string; finding: Finding }[] {
  const listed = new Set(capture.rows.map((row) => row.finding.id));
  return builtBundleCandidates(capture.builtBundle).filter((candidate) => !listed.has(candidate.candidateId)).sort((a, b) => byCodeUnit(a.candidateId, b.candidateId));
}

function sampleFindings(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): Finding[] {
  const candidates = unlistedCandidates(capture).map(({ finding }): Finding => {
    const own = { ...finding };
    delete own.origin;
    delete own.intake;
    for (const field of PROSE_FIELDS) own[field] = field === "title" ? publicTitle(own[field]) : withoutTrackerReferences(own[field]);
    return { ...own, module: moduleOf(own, predatesPipelineModule(capture.coverage)) };
  });
  return [...capture.rows.map((row) => {
    // `origin` and `intake` bind a row to the run that produced it; the capture keeps them.
    const finding = { ...row.finding };
    delete finding.origin;
    delete finding.intake;
    for (const field of PROSE_FIELDS) finding[field] = field === "title" ? publicTitle(finding[field]) : withoutTrackerReferences(finding[field]);
    const review = keyReview(row, key);
    const display = manifest.selection.display[row.kind];
    const reworded = { ...finding, ...display };
    // A row whose wording the manifest adjusts says so in its own text, which the PDF and the page both print.
    // The sample's own notes follow the row's text, the note first and the adjusted mark last.
    if (inUnusedFile(finding, capture.unusedFiles)) reworded.evidence = `${reworded.evidence} ${UNREACHED_NOTE}`;
    if (display) reworded.evidence = `${reworded.evidence} ${ADJUSTED_MARK}`;
    return { ...reworded, module: row.module, ...(review ? { assessment: review } : {}) };
  }), ...candidates];
}

/** The mark a row or notice carries whose wording the manifest adjusts: its text is not the pipeline's own. */
export const ADJUSTED_MARK = "Wording adjusted for this sample.";

/** The shown rows and the notices whose wording the manifest adjusts. */
export function adjustedRows(manifest: SampleManifest, capture: SampleCapture): { findings: string[]; notices: string[] } {
  return {
    findings: capture.rows.filter((row) => manifest.selection.display[row.kind] !== undefined).map((row) => row.finding.id),
    notices: capture.notices.filter((notice) => manifest.selection.noticeDisplay[notice.id] !== undefined).map((notice) => notice.id),
  };
}

/** One disclosure of the run, worded for the Module coverage section. The id is the run's own, so a reader can find the same row in the capture. */
/** The line numbers a text cites: after "line" or "lines" (a range or a list too), or after "path.ext:". */
export function lineReferences(text: string): string[] {
  // Every number of "line 8", "lines 8-9", "lines 8 and 12" and "lines 8, 9 and 12", and the number after "path.ext:".
  const listed = [...text.matchAll(/\blines?\s+(\d+(?:\s*(?:[-–—,&]|and\b|to\b)\s*\d+)*)/gi)].flatMap((m) => m[1]!.match(/\d+/g) ?? []);
  return listed.concat([...text.matchAll(/[\w\])]\.[a-z]{1,4}:(\d+)\b/g)].map((m) => m[1]!));
}

function noticeBody(notice: CapturedNotice, display: SampleManifest["selection"]["noticeDisplay"]): string {
  if (display[notice.id] !== undefined) return `${display[notice.id]} ${ADJUSTED_MARK}`;
  const title = publicTitle(notice.title).replace(/[.:]$/, "");
  const summary = withoutTrackerReferences(notice.summary);
  return `${title}.${summary && !title.startsWith(summary.replace(/[.…]+$/, "")) && !summary.startsWith(title) ? ` ${summary}` : ""}`;
}
// GitLab #3157: worded by its class (src/coverage-presentation.mjs): a method limit reads "Method note: <id>: …", one with no class "Coverage notice <id>: …".
const noticeLine = (notice: CapturedNotice, display: SampleManifest["selection"]["noticeDisplay"]): string => coverageNoticeLine(notice.coverageClass, notice.id, noticeBody(notice, display));

/** A notice whose producer declared that it changes how its module reads: the row's notices carry it, and its status follows (src/coverage-notices.ts). */
const declaredEffect = (notice: CapturedNotice): boolean => affectsRow(notice.coverageClass);

/** A kind the sample withholds is a finding the run delivered and the report does not list: its module's coverage says which, where and why. */
function withheldLines(capture: SampleCapture, module: string): string[] {
  return capture.kinds.filter((kind) => kind.module === module && kind.withheld !== undefined).map((kind) => withheldLine(kind));
}
export function withheldLine(kind: KindRow): string {
  const name = kind.kind.slice(kind.kind.indexOf("|") + 1);
  return withoutTrackerReferences(`Withheld from this sample: ${name} (${kind.location ?? "no place of the app"}), ${kind.instances} instance(s) in the run. ${kind.withheld}`);
}

/** A set-aside instance of a shown kind is a finding the run delivered and the report does not offer as the example: its module's coverage says which, where and why. */
export function setAsideLines(kind: KindRow): string[] {
  const name = kind.kind.slice(kind.kind.indexOf("|") + 1);
  return (kind.setAside ?? []).map((a) => withoutTrackerReferences(`Not offered as this sample's example: ${name} at ${a.location}, ${a.instances} instance(s) in the run. ${a.reason}`));
}

function sampleCoverage(manifest: SampleManifest, capture: SampleCapture): CoverageRow[] {
  return capture.coverage.map((row) => {
    const reason = manifest.coverageReasons[row.module as AuditModule];
    const mine = capture.notices.filter((notice) => notice.module === row.module);
    // A notice with no declared class stays a note exactly as before the field existed; a method limit is a note worded as one.
    const notes = [...(row.notes ?? []).map(withoutTrackerReferences), ...mine.filter((notice) => !declaredEffect(notice)).map((notice) => noticeLine(notice, manifest.selection.noticeDisplay)), ...withheldLines(capture, row.module), ...capture.kinds.filter((kind) => kind.module === row.module).flatMap(setAsideLines)];
    const declared = mine.filter(declaredEffect).map((notice): DeclaredNotice => ({ id: notice.id, text: noticeBody(notice, manifest.selection.noticeDisplay), class: notice.coverageClass! }));
    const base: CoverageRow = { module: row.module, name: row.name, status: row.status, ...(reason ? { reason } : {}), ...(row.detail ? { detail: withoutTrackerReferences(row.detail) } : {}), ...(notes.length ? { notes } : {}) };
    return foldCoverageNotices(base, declared);
  });
}

const adjustedSentence = (manifest: SampleManifest, capture: SampleCapture): string => {
  const { findings, notices } = adjustedRows(manifest, capture);
  return `${findings.length + notices.length} row(s) of this sample (${findings.length} finding(s) and ${notices.length} coverage notice(s)) carry adjusted wording, each marked "${ADJUSTED_MARK}": the rule's general description named vectors this app does not have, or the run's own wording claimed more than it established, so the text states only what the app does. Every other finding and coverage notice is the pipeline's own text.`;
};

/** The rule for code the app's own routes and pages do not reach (GitLab #3020), applied to every such row of the sample. */
export const UNREACHED_NOTE = "Sample note: No page or route of this sample app imports this file, so the path described is what the code does when used, not one a visitor can take in this app today.";

/** The end of a row's evidence, long enough to be its own: past the sample note, the words before it. */
function evidenceEnd(evidence: string): string {
  const at = evidence.indexOf(UNREACHED_NOTE);
  return at < 0 ? evidence.slice(-80) : `${evidence.slice(Math.max(0, at - 40), at)}${evidence.slice(at)}`;
}

/**
 * Files that run without being imported: a platform's own entry points and scheduled jobs and scripts. The run's M5 lists them as
 * unused, but the note's claim (nothing in the app reaches the file) is false for them (GitLab #3010, 148-R3-1).
 */
const ENTRY_POINT_PREFIXES = ["supabase/functions/", "deploy/"] as const;

/** A credential committed to the repository is exposed whether or not the file is imported. */
const COMMITTED_CREDENTIAL = /(?:credentials?|secret|key|password)\b[^.]{0,40}hard-?coded|hard-?coded[^.]{0,40}(?:credentials?|secret|key|password)|inline password/i;

/** The shown rows that carry the note: a row in a file only an import could reach, that no run-time entry point runs, and that is not true regardless of reach (a committed credential, the repository's git history). */
function inUnusedFile(finding: Finding, unusedFiles: readonly string[]): boolean {
  if (moduleOf(finding) === "M5" || moduleOf(finding) === "M3" || COMMITTED_CREDENTIAL.test(finding.title)) return false;
  const unused = new Set(unusedFiles);
  const cited = citedFiles(finding.location);
  return cited.some((file) => unused.has(file.path)) && !cited.some((file) => ENTRY_POINT_PREFIXES.some((prefix) => file.path.startsWith(prefix)));
}

export function unreachedRule(capture: SampleCapture): string {
  const count = capture.rows.filter((row) => inUnusedFile(row.finding, capture.unusedFiles)).length;
  return `Code the app's routes and pages do not reach: ${count} rows of this sample are in files that no page, route or other file of the app imports, which the run's own dead-code results list as unused. Each carries the sample note "${UNREACHED_NOTE}" in its evidence, before the adjusted-wording mark where it has one. The note is not put on a file that runs without being imported (a Supabase edge function or a deploy or process configuration: ${ENTRY_POINT_PREFIXES.join(", ")}), nor on a finding that is true regardless of reach: a credential committed to the repository is exposed whether or not the file is imported, and the git-history findings of M3 (co-change coupling, knowledge risk) describe the repository's history, not the running app. A finding in library code with no caller is shown when its own text says the sink is reached from an exported function's parameter, which is true of the code as written; a row whose text states a fact about this app's visitors or bundle that the note contradicts is reworded and marked as adjusted, or withheld, or its instance set aside, with its reason listed under its module in Module coverage.`;
}

/** The coverage reasons are the sample author's wording from the run's ledger, not the pipeline's; the methodology says so (GitLab #3024). */
export const coverageReasonSentence = (manifest: SampleManifest): string => {
  const modules = Object.keys(manifest.coverageReasons).sort((a, b) => AUDIT_MODULES.indexOf(a as AuditModule) - AUDIT_MODULES.indexOf(b as AuditModule));
  return modules.length ? `The coverage reason of ${modules.join(" and ")} is written by the author of this sample from the run's ledger and is not marked row by row.` : "";
};

const provenanceSentence = (capture: SampleCapture, shown: number): string => {
  const companion = unlistedCandidates(capture).length;
  const withheld = capture.kinds.filter((kind) => kind.withheld !== undefined).length;
  const aside = capture.kinds.filter((kind) => (kind.setAside ?? []).length).length;
  return `Source run: ${capture.producer.command}, on ${capture.producer.capturedAt}, against ${capture.target.path} at ${capture.target.revision}. ` +
    `That run delivered ${capture.engagement.findings} findings: ${capture.notices.length} are coverage or scope notices, each listed under its module in Module coverage, and ${capture.engagement.findings - capture.notices.length} are instances of ${capture.kinds.length} kinds. ` +
    `This sample shows ${shown - companion} of them, one per kind (${capture.rule}); the other instances of each kind are counted in ${SAMPLE_FILES.capture} and not listed${withheld ? `, and ${withheld} kind(s) are withheld, each listed with its place and reason under its module in Module coverage` : ""}${aside ? `; for ${aside} shown kind(s) an instance the app does not back is not offered as the example, which the rule then picks among the other instances, and each is listed with its place and reason under its module in Module coverage` : ""}. Module statuses are the run's own.` +
    (companion ? ` It also lists ${companionPhrase(companion)}, the ones the run's companion holds, because the Built client assets section states that each candidate appears once among the findings.` : "");
};

/** The id of the one line the restated ledger adds, for the findings the sample sets aside. */
export const SAMPLE_LEDGER_ROW = "SAMPLE-ONE-PER-KIND";
/** The id of the line for the run's coverage and scope notices, which the sample lists under each module's coverage. */
export const SAMPLE_NOTICES_ROW = "SAMPLE-COVERAGE-NOTICES";

/**
 * The run's raw occurrence ledger restated for the sample's own findings (GitLab #3100). The run's columns are kept as it measured them. The
 * sample lists fewer findings than the run delivered (one per kind), and the renderer refuses a ledger whose delivered count is not the number
 * of findings of its own document, so the findings the sample sets aside are moved from "delivered" into "capped", with one line that says what
 * they are and where they are counted. produced is unchanged, so the equation closes on the sample's delivered count:
 * produced = listed + deduplicated + suppressed + (capped + set aside) + not applicable + within budget. Undefined when the capture holds no
 * ledger, or when the run delivered fewer findings from its probes than the sample lists (reported by `sampleProblems`).
 */
export function sampleConservation(capture: SampleCapture, listed: number): NonNullable<FindingsDocument["conservation"]> | undefined {
  const run = capture.conservation;
  if (!run) return undefined;
  const setAside = run.deliveredFromProduced - listed;
  if (!Number.isInteger(setAside) || setAside < 0) return undefined;
  const delivered = capture.engagement.findings;
  const instances = capture.kinds.reduce((sum, kind) => sum + kind.instances, 0);
  const where = `a kind the sample withholds is listed under its module in Module coverage with its place and reason`;
  const assembled = run.synthesized ? ` ${run.synthesized} more are disclosures the run's assembler added itself, which no probe produced and the equation does not count.` : "";
  // The equation's columns are fixed by the renderer's validation, and none of them says "listed elsewhere": a coverage or scope notice is shown
  // under its module's coverage and not as a finding, so it is counted as capped, on a line of its own that says where it is listed.
  const notices = capture.notices.length - run.synthesized;
  const further = setAside - notices;
  const lines = notices > 0 && further >= 0
    ? [
      { id: SAMPLE_NOTICES_ROW, count: notices, reason: `${notices} of the ${delivered} findings the run delivered are coverage or scope notices, which this sample lists under each module in Module coverage and not as findings. The equation's columns have no place for a finding listed elsewhere, so they are counted as capped.${assembled}` },
      ...(further > 0 ? [{ id: SAMPLE_LEDGER_ROW, count: further, reason: `This sample lists ${listed} of the ${delivered} findings the run delivered, one per kind (${capture.rule}). ${further} are further instance(s) of kinds it lists one of, counted in ${SAMPLE_FILES.capture} and not listed; ${where}.` }] : []),
    ]
    : setAside > 0 ? [{ id: SAMPLE_LEDGER_ROW, count: setAside, reason: `This sample lists ${listed} of the ${delivered} findings the run delivered. The other ${delivered - listed} are ${capture.notices.length} coverage or scope notice(s), listed under their module in Module coverage, and ${instances - listed} further instance(s) of kinds this sample lists one of (${capture.rule}), counted in ${SAMPLE_FILES.capture} and not listed; ${where}.${run.synthesized ? ` ${run.synthesized} of the ${delivered - listed} are disclosures the run's assembler added itself, which no probe produced, so ${setAside} produced finding(s) are counted in this line.` : ""}` }] : [];
  return {
    ...run,
    delivered: listed, deliveredFromProduced: listed, synthesized: 0,
    capped: run.capped + setAside,
    rows: [...run.rows, ...lines.map((line): (typeof run.rows)[number] => ({ ...line, disposition: "capped", modules: [] }))],
  };
}

/** The run's raw occurrence accounting, in the methodology: the ledger itself is kept out of a document that lists one finding per kind. Empty for a capture that holds none. */
function runAccountingSentence(capture: SampleCapture): string {
  const l = capture.conservation;
  if (!l) return "";
  return ` Raw occurrence accounting of that run: produced ${l.produced} = delivered ${l.deliveredFromProduced} + deduplicated ${l.deduped} + suppressed ${l.suppressed} + capped ${l.capped} + not applicable ${l.notApplicable} + within budget ${l.withinBudget ?? 0}; synthesized disclosures ${l.synthesized}.`;
}

/** report-template/sample-findings.json: the document the committed PDF is rendered from. */
function buildSampleDocument(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): FindingsDocument {
  const p = manifest.presentation;
  const findings = sampleFindings(manifest, capture, key);
  const conservation = sampleConservation(capture, findings.length);
  return {
    meta: {
      client: p.client, subtitle: p.subtitle, date: capture.producer.capturedAt,
      commit: `${capture.target.path} at ${capture.target.revision.slice(0, 20)}`,
      auditor: p.auditor, confidential: false, overallHealth: p.overallHealth,
      tenantIsolation: p.tenantIsolation, authModel: p.authModel, headline: p.headline,
      scope: p.scope, methodology: `${p.methodology} ${p.tierNotes.join(" ")} ${provenanceSentence(capture, findings.length)} ${adjustedSentence(manifest, capture)} ${coverageReasonSentence(manifest)} ${unreachedRule(capture)}${runAccountingSentence(capture)}`, outOfScope: p.outOfScope,
    },
    findings,
    coverage: sampleCoverage(manifest, capture),
    ...(capture.journeyCoverage ? { journeyCoverage: capture.journeyCoverage } : {}),
    ...(capture.effectiveness ? { effectiveness: withoutTrackerReferencesIn(capture.effectiveness) } : {}),
    ...(capture.testQuality ? { testQuality: withoutTrackerReferencesIn(capture.testQuality) } : {}),
    ...(capture.readiness ? { readiness: capture.readiness } : {}),
    ...(capture.builtBundle ? { builtBundle: capture.builtBundle } : {}),
    ...(conservation ? { conservation } : {}),
    legalTerms: { text: p.legalTerms },
  };
}

const STATUS_LABEL: Record<CoverageStatus, string> = { ran: "Ran", partial: "Partial", "requires-live-run": "Not run" };

/** What the web page renders: ten module bands, each with its status, its reason and its findings. */
function webModel(manifest: SampleManifest, capture: SampleCapture, key: SampleKey) {
  const p = manifest.presentation;
  const findings = sampleFindings(manifest, capture, key);
  const coverage = sampleCoverage(manifest, capture);
  const severities = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"].flatMap((severity) => {
    const n = findings.filter((f) => f.severity === severity).length;
    return n ? [{ label: severity, n }] : [];
  });
  return {
    meta: { client: p.client, subtitle: p.subtitle, verdict: p.verdict, headline: p.headline, date: capture.producer.capturedAt, runLabel: p.runLabel },
    source: {
      target: capture.target.path, revision: capture.target.revision, command: capture.producer.command, rule: capture.rule,
      findingsInRun: capture.engagement.findings, noticesInRun: capture.notices.length, kindsInRun: capture.kinds.length, findingsShown: findings.length - unlistedCandidates(capture).length,
      ...(unlistedCandidates(capture).length ? { companionCandidates: unlistedCandidates(capture).length } : {}),
      kindsWithheld: capture.kinds.filter((kind) => kind.withheld !== undefined).length,
      modulesRanInFull: coverage.filter((row) => row.status === "ran").length,
      tierNotes: p.tierNotes,
    },
    counts: [...severities, { label: "Modules not fully run", n: coverage.filter((row) => row.status !== "ran").length }],
    modules: coverage.map((row) => ({
      module: row.module,
      name: MODULES[row.module as AuditModule].name,
      status: row.status,
      statusLabel: STATUS_LABEL[row.status],
      ran: row.detail ?? "",
      // The ledger's reasons carry no closing full stop: the report adds its own punctuation.
      reason: row.reason ? `${row.reason}.` : "",
      ...(row.notes?.length || row.notices?.length ? { notes: [...(row.notes ?? []), ...(row.notices ?? []).map((notice) => coverageNoticeLine(notice.class, notice.id, notice.text))].map(withoutTrackerReferences) } : {}),
      findings: findings.filter((f) => f.module === row.module).map((f) => ({
        id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence, impact: f.impact, fix: f.fix,
        review: f.assessment?.reviewStatus === "reviewed" ? "Listed in the sample app's answer key" : "Scanner output, not independently reviewed",
      })),
    })),
  };
}

/** site/app/sample-report/sample-data.ts. */
function buildWebModule(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): string {
  const model = webModel(manifest, capture, key);
  const literal = (value: unknown) => JSON.stringify(value, null, 2);
  return `// GENERATED by \`tools/harvey-tsx src/cli/sample-report.ts\` from ${SAMPLE_FILES.manifest} and
// ${SAMPLE_FILES.capture}. Do not edit: src/sample-report.test.ts fails on any difference.
//
// SYNTHETIC. The audited code is ${TARGET}, an app Harvey wrote to test its own scanners. The
// findings are that run's real output. No client engagement is the source of anything here.

interface SampleFinding {
  id: string;
  title: string;
  severity: string;
  location: string;
  evidence: string;
  impact: string;
  fix: string;
  review: string;
}

interface SampleModule {
  module: string;
  name: string;
  status: "ran" | "partial" | "requires-live-run";
  statusLabel: string;
  ran: string;
  reason: string;
  /** GitLab #2983: limits of the method on a module that ran; absent when there are none. */
  notes?: string[];
  findings: SampleFinding[];
}

export const sampleMeta = ${literal(model.meta)};

export const sampleSource = ${literal(model.source)};

export const sampleCounts: { label: string; n: number }[] = ${literal(model.counts)};

export const sampleModules: SampleModule[] = ${literal(model.modules)};
`;
}

/** The two generated presentations, as the bytes that are committed. */
export function sampleOutputs(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): { findings: string; webModule: string } {
  return { findings: `${JSON.stringify(buildSampleDocument(manifest, capture, key), null, 2)}\n`, webModule: buildWebModule(manifest, capture, key) };
}

export interface SamplePdfReceipt { schemaVersion: 1; findingsSha256: string; pdfSha256: string; pdfBytes: number; pages: number }

export async function readPdfText(bytes: Uint8Array): Promise<{ pages: number; text: string }> {
  const { extractText, getDocumentProxy } = await import("unpdf");
  const pdf = await getDocumentProxy(new Uint8Array(bytes));
  const { totalPages, text } = await extractText(pdf, { mergePages: true });
  return { pages: totalPages, text };
}

export function pdfReceipt(findingsJson: string, pdf: Uint8Array, pages: number): SamplePdfReceipt {
  return { schemaVersion: 1, findingsSha256: sha256(findingsJson), pdfSha256: sha256(pdf), pdfBytes: pdf.byteLength, pages };
}

/** What the Journey Coverage section of a render of this record must say, whichever state the record is in. */
function journeyCoverageText(record: JourneyCoverageV1 | undefined): [string, string][] {
  if (!record) return [];
  if (record.state === "not-assessed") return [["the Journey Coverage section", "Journey Coverage (M8)"], ["the reason Journey Coverage was not assessed", record.reason]];
  return [
    ["the Journey Coverage section", "Journey Coverage (M8)"],
    ["the journey tier's state", record.tier.execution],
    ...record.journeys.map((row): [string, string] => [`journey ${row.id}`, row.title]),
    ...record.blockers.flatMap((row): [string, string][] => [[`journey observation ${row.reasonCode}`, row.falsifier], [`the reason of journey observation ${row.reasonCode}`, row.reason]]),
  ];
}

const decoded = (text: string): string => text.replace(/&#39;/g, "'").replace(/&(amp|lt|gt|quot);/g, (_m, entity: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"' })[entity]!);
const plain = (html: string): string => decoded(html.replace(/<[^>]*>/g, " "));
/** The first paragraph of a section as the renderer prints it: the sentence group that is the block's own, and differs between a not-assessed section and a measured one. */
const sectionLead = (html: string): string => plain(/<p\b[^>]*>([\s\S]*?)<\/p>/.exec(html)?.[1] ?? "");
/** Text as the PDF check compares it: a PDF wraps lines, so whitespace is removed. */
const compactText = (value: string): string => value.normalize("NFKC").replace(/\s+/g, "");

/**
 * Every text a section of the renderer prints, and how many times it prints it (GitLab #3100). The section is the renderer's own function called
 * with the arguments the renderer uses, so a status, a count, a heading or a label is read from what the renderer writes and never copied here.
 * An inline span is joined to the text around it ("Candidate Occurrences (1)" is one text, not three), and so is a field's value to its label
 * ("populations / stages / produced 4", "status passed"): a count or status alone is a number or word any page prints, so one changed value is
 * found only beside the label it belongs to (GitLab#3118). Every other tag ends a text.
 */
function printedValues(html: string): Map<string, PrintedValue> {
  const values = new Map<string, PrintedValue>();
  const texts = html.replace(/<\/?span\b[^>]*>/g, "").replace(/<\/dt>\s*<dd\b[^>]*>/g, " ").split(/<[^>]*>/).map((part) => decoded(part).trim()).filter((text) => compactText(text));
  texts.forEach((text, i) => {
    const key = compactText(text);
    // A value that ends in a digit is bounded when the renderer prints no digit after it: the next text does not open with one (168-R1-2).
    const followed = /\d$/.test(key) && /^\d/.test(compactText(texts[i + 1] ?? ""));
    const seen = values.get(key);
    values.set(key, { text, times: (seen?.times ?? 0) + 1, bounded: /\d$/.test(key) && !followed && (seen?.bounded ?? true) });
  });
  return values;
}
/** A text a section prints: how many times, and whether a digit never follows it in the render, so that the value 6 is not found inside 60. */
interface PrintedValue { text: string; times: number; bounded: boolean }

/** How many times `needle` occurs in `hay` (up to `limit`), without overlapping; a `bounded` needle counts only where no digit follows it. */
function occurrences(hay: string, needle: string, bounded: boolean, limit = Infinity): number {
  let found = 0;
  for (let at = hay.indexOf(needle); at >= 0 && found < limit;) {
    if (bounded && /\d/.test(hay[at + needle.length] ?? "")) { at = hay.indexOf(needle, at + 1); continue; }
    found += 1;
    at = hay.indexOf(needle, at + needle.length);
  }
  return found;
}

/**
 * How many times a render of the bound sections holds each of their texts (GitLab#3118): the times a section prints it, and the times it sits
 * inside a longer text of any bound section. A PDF's text has no word boundaries once whitespace is removed, so "status not-assessed" is also
 * read inside "observed Version / status not-assessed"; without this count one flipped status would be found in the longer text.
 */
function expectedOccurrences(sections: readonly Map<string, PrintedValue>[]): Map<string, number> {
  const all = sections.flatMap((values) => [...values]);
  const expected = new Map<string, number>();
  for (const [key, { bounded }] of all) {
    if (expected.has(key)) continue;
    expected.set(key, all.reduce((sum, [other, { times }]) => sum + (other.length >= key.length ? times * occurrences(other, key, bounded) : 0), 0));
  }
  return expected;
}

/**
 * What a render of the document's measured blocks must say, and nothing a render of another document says (GitLab #3077, #3100). The headings of
 * the readiness and built-asset sections print whether or not the document carries a block, so each is held to the lead paragraph the renderer itself
 * writes for this document's block: that separates a not-assessed section from a measured one, and one not-assessed reason from another. The values
 * of an available readiness block and an assessed bundle are bound by `printedValues` of the whole section, below.
 */
function measuredBlockText(document: FindingsDocument): [string, string][] {
  const out: [string, string][] = [];
  if (!document.testQuality) out.push(["the statement that no mutation was measured", "No mutation measurement on this engagement"]);
  out.push(["the lead of the Audit Readiness section", sectionLead(readinessSection(document.readiness))]);
  const bundle = document.builtBundle as Parameters<typeof builtBundleSection>[0];
  out.push(["the lead of the built client assets section", sectionLead(builtBundleSection(bundle, document.readiness))]);
  const accounting = /Raw occurrence accounting of that run:.*?synthesized disclosures \d+\./.exec(document.meta.methodology)?.[0];
  if (accounting) out.push(["the run's raw occurrence accounting", accounting]);
  return out;
}

/** The sections whose every printed value a render of this document must carry: what each prints from the document's own blocks. */
function boundSections(document: FindingsDocument): [what: string, html: string][] {
  return [
    ["the Audit Readiness section", readinessSection(document.readiness)],
    ["the built client assets section", builtBundleSection(document.builtBundle as Parameters<typeof builtBundleSection>[0], document.readiness)],
    ["the raw occurrence accounting", conservationSection(document.conservation, { publicSample: true })],
  ];
}

/** The texts each bound section prints for a document and how many times a render holds each, read again only when the bound blocks change. */
let boundValues: { key: string; sections: (readonly [string, Map<string, PrintedValue>])[]; expected: Map<string, number> } | undefined;
function boundValuesOf(document: FindingsDocument) {
  const key = JSON.stringify([document.readiness ?? null, document.builtBundle ?? null, document.conservation ?? null]);
  if (boundValues?.key !== key) {
    const sections = boundSections(document).map(([what, html]) => [what, printedValues(html)] as const);
    boundValues = { key, sections, expected: expectedOccurrences(sections.map(([, printed]) => printed)) };
  }
  return boundValues;
}

/**
 * What a render of the document's effectiveness section must say: every module, every row's state with its counts or the gap,
 * and the sentence that names the detectors each module and tier does not score. A document with no section is not held to the gap's wording, which the renderer adds itself.
 */
function effectivenessText(document: FindingsDocument): [string, string][] {
  const section = document.effectiveness;
  if (!section) return [];
  return [
    ...EFFECTIVENESS_MODULES.map((module): [string, string] => [`the ${module} effectiveness heading`, effectivenessModuleTitle(module)]),
    ...(section.state === "delivered" ? section.rows.map((row): [string, string] => [`effectiveness row ${row.id}`, effectivenessHeadline(row)]) : []),
    ...(section.state === "delivered" ? section.cells.map((cell): [string, string] => [`the ${cell.module} ${cell.tier} effectiveness detectors not scored`, effectivenessUnscoredText(cell)]).filter(([, text]) => text !== "") : []),
  ];
}

/** Why a PDF is not the render of this document. Text is compared with whitespace removed: a PDF wraps lines. */
export function pdfProblems(text: string, document: FindingsDocument): string[] {
  const compact = compactText;
  const whole = compact(text);
  // The running footer (the sample's name and a page number) lands inside a table cell that runs over a page break.
  // The page number is one to three digits, and a line the break leaves first may itself open with digits ("10" then "30 seconds" reads as 1030): so the footer is taken out at each width, and a value is present when any of the three readings holds it.
  const footer = (digits: number) => new RegExp(`${compact(document.meta.client).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\d{${digits}}`, "g");
  const haystacks = [1, 2, 3].map((digits) => whole.replace(footer(digits), ""));
  const haystack = haystacks[0]!;
  const required: [string, string][] = [
    ["the sample's name", document.meta.client],
    ["the synthetic-source notice", document.legalTerms?.text.split("\n")[0] ?? ""],
    ["the audited target", document.meta.commit],
    ...document.findings.map((f): [string, string] => [`finding ${f.id}`, f.title]),
    // The mark ends the evidence it marks (GitLab #3024): the end of each marked evidence, mark included, is in the render.
    ...document.findings.filter((f) => f.evidence.endsWith(ADJUSTED_MARK)).map((f): [string, string] => [`the adjusted-wording mark of finding ${f.id}`, evidenceEnd(f.evidence)]),
    // The sample note ends the evidence of a row in an unused file: the words before it, so the key is the row's own, and the note are in the render.
    ...document.findings.filter((f) => f.evidence.includes(UNREACHED_NOTE) && !f.evidence.endsWith(ADJUSTED_MARK)).map((f): [string, string] => [`the sample note of finding ${f.id}`, evidenceEnd(f.evidence)]),
    ...(document.coverage ?? []).flatMap((row): [string, string][] => [...(row.reason ? [[`the ${row.module} coverage reason`, row.reason] as [string, string]] : []), ...(row.notes ?? []).map((note): [string, string] => [`a ${row.module} coverage note`, note]), ...(row.notices ?? []).map((notice): [string, string] => [`a ${row.module} coverage notice`, notice.text])]),
    ...journeyCoverageText(document.journeyCoverage),
    ...effectivenessText(document),
    ...measuredBlockText(document),
  ];
  const problems = required.filter(([what, value]) => !value || !(what === "the sample's name" ? [whole] : haystacks).some((text) => text.includes(compact(value)))).map(([what]) => `the PDF does not carry ${what}`);
  // The mutation score is the renderer's own text for it ("10.7% mutation"), held as a whole number: 0.7 is not found in a render that prints 10.7 (a digit, or a digit and a point, may not come before it; the text before it is a sentence that may end in a point).
  if (document.testQuality) {
    const printed = [...printedValues(testQualityBlock(document)).values()].find(({ text }) => text.startsWith(`${document.testQuality!.mutationScore}%`))?.text;
    const whole = printed === undefined ? undefined : new RegExp(`(?<!\\d)(?<!\\d\\.)${compact(printed).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    if (!whole || !haystacks.some((hay) => whole.test(hay))) problems.push("the PDF does not carry the run's mutation score");
  }
  // Every value of a measured block's section, as many times as the sections print it: one status or one count changed is a value the render lacks.
  const { sections, expected } = boundValuesOf(document);
  for (const [what, values] of sections) {
    const missing = [...values].filter(([key, { bounded }]) => !haystacks.some((hay) => occurrences(hay, key, bounded, expected.get(key)!) >= expected.get(key)!));
    if (missing.length) problems.push(`the PDF does not carry ${missing.length} of the ${values.size} values ${what} prints from the document, for example ${JSON.stringify(missing[0]![1].text.slice(0, 80))}`);
  }
  // A note the generator labelled is shown as written, never under "Method note:" (GitLab #3064): a PDF rendered before that rule carries every such note's text and fails the check above on none of it.
  const mislabelled = (document.coverage ?? []).flatMap((row) => row.notes ?? []).filter((note) => isLabelledNote(note) && haystacks.some((value) => value.includes(compact(`${coveragePresentation("method-limit").label}: ${note.slice(0, 60)}`))));
  if (mislabelled.length) problems.push(`the PDF labels ${mislabelled.length} set-aside, withheld or notice note(s) "${coveragePresentation("method-limit").label}:"; render it again`);
  const marks = (document.findings.filter((f) => f.evidence.endsWith(ADJUSTED_MARK)).length) + (document.coverage ?? []).reduce((n, row) => n + (row.notes ?? []).filter((note) => note.endsWith(ADJUSTED_MARK)).length + (row.notices ?? []).filter((notice) => notice.text.endsWith(ADJUSTED_MARK)).length, 0);
  const markCount = (value: string) => value.split(compact(ADJUSTED_MARK)).length - 1;
  // The methodology quotes the mark once to explain it; that quotation is not a row's mark.
  const quoted = document.meta.methodology.split(ADJUSTED_MARK).length - 1;
  if (haystacks.every((value) => markCount(value) < marks + quoted)) problems.push(`the PDF carries fewer than the ${marks} adjusted-wording marks of the document, beside the ${quoted} the methodology quotes`);
  // A public sample's capped-table notes carry no issue number (GitLab #3003): it is rendered with the renderer's public-sample mode.
  if (/(?:GitLab|GitHub) ?#\d{2,5}\b/.test(text)) problems.push("the PDF cites an internal tracker number; render it with `--public-sample`");
  // Every module of the document's own ledger: a sample captured before M11 was a module has ten (GitLab #3499).
  for (const module of modulesOfLedger(document.coverage ?? [])) if (!new RegExp(`${module}(?!\\d)`).test(haystack)) problems.push(`the PDF does not name ${module}`);
  // A capture that holds the run's ledger puts the restated one in the document, and one that predates it gets the renderer's public-sample line; the client-report line saying the counts were not supplied is true of neither.
  if (haystacks.some((value) => value.includes(compact("Raw producer capture counts were not supplied")))) problems.push("the PDF says the run's raw producer capture counts were not supplied; render it again");
  if (document.testQuality && haystacks.some((value) => value.includes(compact("No mutation measurement on this engagement")))) problems.push("the PDF says there is no mutation measurement, and the document carries the run's");
  if (/\bconfidential\b/i.test(text)) problems.push("the PDF is marked confidential, and a public sample is not");
  return problems;
}
