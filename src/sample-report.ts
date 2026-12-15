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

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { findingModule } from "../report-template/dispositions.mjs";
import { auditTargetId } from "./audit-diff.js";
import { AUDIT_MODULES, MODULES, moduleOfFinding, type AuditModule } from "./audit-coverage.js";
import { findingFamilyKind, type CoverageRow, type CoverageStatus, type Finding, type FindingAssessment, type FindingsDocument, type Severity } from "./findings.js";
import { readEntriesSafe, readNamesSafe, readRegularFileText } from "./fs-walk.js";
import type { JourneyCoverageV1 } from "./journey-grade-schema.js";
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
}

export interface SampleManifest {
  schemaVersion: 2;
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
  /** The most severe instance, and whether any instance names a place of the app: the inputs of SELECTION_RULE a reader can check against the row shown. */
  worstSeverity: Severity;
  anyInApp: boolean;
  /** The id of the finding shown. Absent when the kind is withheld. */
  shown?: string;
  withheld?: string;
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

export interface SampleCapture {
  schemaVersion: 2;
  producer: { command: string; capturedAt: string; engagementId: string; versions: Record<string, string> };
  target: { path: typeof TARGET; revision: string };
  engagement: { sha256: string; findings: number; produced: number; unaccounted: number };
  /** Findings that are a coverage or scope disclosure, not a kind: counted here, shown under Module coverage. */
  notices: number;
  rule: typeof SELECTION_RULE;
  kinds: KindRow[];
  coverage: CoverageRow[];
  /** The run's M8 Journey Coverage record as run-audit assembled it (GitLab #1160). The manifest has no field for it. */
  journeyCoverage: JourneyCoverageV1;
  rows: CapturedRow[];
}

const sha256 = (value: string | Uint8Array): string => createHash("sha256").update(value).digest("hex");
const sorted = (value: unknown): unknown => Array.isArray(value) ? value.map(sorted)
  : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted((value as Record<string, unknown>)[key])]))
  : value;
const rowDigest = (finding: Finding): string => sha256(JSON.stringify(sorted(finding)));
const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The module a producer row belongs to. Never taken from the manifest. */
function moduleOf(finding: Finding): AuditModule {
  const named = findingModule(finding);
  if (named) return named as AuditModule;
  // M3's rows carry a bare taxonomy ("Knowledge risk (truck-factor-1)") and the pen-test's a bare one ("Tenant isolation / RLS"); their id is the module mark.
  return /^M(?:10|[1-9])-/.exec(finding.id)?.[0].slice(0, -1) as AuditModule | undefined ?? moduleOfFinding(finding.taxonomy);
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

/** A location names no place of the app when it is a coverage line or a service of the stand-up; a repository-wide row is a notice, not a kind. */
const REPOSITORY_WIDE = /^\((?:repository|repo|engagement)-wide\)$/;

/** The kinds of the run and their instances. A coverage or scope disclosure, and a row about the repository as a whole, is a notice. */
export interface KindContext {
  registry: Kinds;
  labels: ReadonlyMap<string, string>;
  isAppPlace: (place: string) => boolean;
}

const placeIn = (ctx: KindContext, location: string): boolean => {
  const place = cleanLocation(location);
  return locationInApp(place, (p) => ctx.isAppPlace(p) || ctx.isAppPlace(p.replace(/^public\./, "")));
};

export function classifyRun(findings: readonly Finding[], ctx: KindContext): { notices: Finding[]; kinds: Map<string, { module: AuditModule; findings: Finding[] }> } {
  const notices: Finding[] = [];
  const kinds = new Map<string, { module: AuditModule; findings: Finding[] }>();
  for (const finding of findings) {
    if (findingFamilyKind(finding) !== "finding" || REPOSITORY_WIDE.test(cleanLocation(finding.location))) { notices.push(finding); continue; }
    const module = moduleOf(finding);
    const kind = kindOfFinding(ctx.registry, finding, module, ctx.labels) ?? `${module}|label:${finding.taxonomy}`;
    const entry = kinds.get(kind) ?? { module, findings: [] };
    entry.findings.push(finding);
    kinds.set(kind, entry);
  }
  return { notices, kinds };
}

/** SELECTION_RULE as a comparison: negative when `a` is the better representative. */
function compareRepresentatives(ctx: KindContext, a: Finding, b: Finding): number {
  return Number(!placeIn(ctx, a.location)) - Number(!placeIn(ctx, b.location))
    || SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    || byCodeUnit(a.location, b.location)
    || byCodeUnit(a.id, b.id);
}

/** The finding shown for a kind. Independent of the order the run listed its findings in. */
export function representative(ctx: KindContext, instances: readonly Finding[]): Finding {
  return [...instances].sort((a, b) => compareRepresentatives(ctx, a, b))[0]!;
}

// The stand-up's loopback port is chosen for each run; it says nothing about the app.
const normalised = (value: string): string => value.replace(/\b127\.0\.0\.1:\d+/g, "127.0.0.1:<port>");
const normalisedFinding = (finding: Finding): Finding => JSON.parse(normalised(JSON.stringify(finding))) as Finding;

export interface CaptureSource {
  engagementSha256: string;
  targetDir: string;
  readTargetFile: (path: string) => Uint8Array | undefined;
  /** Target-relative migration files that create the table. */
  migrationsCreating: (table: string) => string[];
  kinds: KindContext;
}

/** Turn one real run-audit document into the committed capture. Throws when a kind it withholds is not in the run or a cited file does not resolve. */
export function captureSample(manifest: SampleManifest, engagement: FindingsDocument, source: CaptureSource): SampleCapture {
  const problems: string[] = [];
  const context = engagement.auditContext;
  const ledger = engagement.conservation;
  if (!context || !engagement.coverage || !ledger || !engagement.journeyCoverage) throw new Error("not a run-audit --findings-out document: it carries no auditContext, coverage ledger, conservation ledger or Journey Coverage record");
  if (context.target.id !== auditTargetId(source.targetDir) && context.target.id !== source.targetDir) problems.push(`the run audited ${context.target.id}, not ${source.targetDir}`);

  const findings = engagement.findings.map(normalisedFinding);
  const { notices, kinds } = classifyRun(findings, source.kinds);
  const withheld = new Map(manifest.selection.withheld.map((w) => [w.kind, w.reason]));
  for (const kind of withheld.keys()) if (!kinds.has(kind)) problems.push(`the manifest withholds ${kind}, which the run did not produce`);

  const kindRows: KindRow[] = [];
  const rows: CapturedRow[] = [];
  const order = [...kinds.keys()].sort((a, b) => AUDIT_MODULES.indexOf(kinds.get(a)!.module) - AUDIT_MODULES.indexOf(kinds.get(b)!.module) || byCodeUnit(a, b));
  for (const kind of order) {
    const { module, findings: instances } = kinds.get(kind)!;
    const worst = [...instances].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))[0]!.severity;
    const base = { kind, module, instances: instances.length, worstSeverity: worst, anyInApp: instances.some((f) => placeIn(source.kinds, f.location)) };
    const reason = withheld.get(kind);
    if (reason !== undefined) { kindRows.push({ ...base, withheld: reason }); continue; }
    const finding = representative(source.kinds, instances);
    const tables = [...finding.location.matchAll(/\bpublic\.([a-z_0-9]+)/g)].map((m) => m[1]!).concat(placeIn(source.kinds, finding.location) ? [cleanLocation(finding.location).replace(/^public\./, "")] : []);
    const cited = citedFiles(finding.location);
    const paths = [...new Set([...cited.map((file) => file.path), ...tables.flatMap((table) => source.migrationsCreating(table))])].sort(byCodeUnit);
    const files = paths.flatMap((path) => {
      const bytes = source.readTargetFile(path);
      if (!bytes && cited.some((file) => file.path === path && file.known)) problems.push(`${finding.id}: ${TARGET}/${path} does not exist`);
      return bytes ? [{ path, sha256: sha256(bytes) }] : [];
    });
    kindRows.push({ ...base, shown: finding.id });
    rows.push({ module, kind, finding, sha256: rowDigest(finding), files });
  }
  if (problems.length) throw new Error(problems.join("\n"));
  const text = (value: unknown): unknown => JSON.parse(JSON.stringify(value).split(source.targetDir).join(TARGET));
  return {
    schemaVersion: 2,
    producer: {
      command: `tools/harvey-tsx src/cli/run-audit.ts <audited copy of ${TARGET}> --connected --dynamic --llm --artifacts-dir <artifacts> --findings-out <engagement.json>`,
      capturedAt: engagement.meta.date,
      engagementId: context.engagementId,
      versions: context.producerVersions,
    },
    target: { path: TARGET, revision: context.target.revision },
    engagement: { sha256: source.engagementSha256, findings: engagement.findings.length, produced: ledger.produced, unaccounted: ledger.unaccounted },
    notices: notices.length,
    rule: SELECTION_RULE,
    kinds: kindRows,
    // The ledger names the audited directory by its absolute path on the machine that ran it.
    coverage: text(engagement.coverage.map((row) => JSON.parse(normalised(JSON.stringify(row))) as CoverageRow)) as CoverageRow[],
    journeyCoverage: text(engagement.journeyCoverage) as JourneyCoverageV1,
    rows: text(rows) as CapturedRow[],
  };
}

// What may not reach a public reader: a reference into Harvey's tracker, a path on the machine
// that ran the audit, or the instruction file the pipeline's own wording points at.
const NOT_PUBLIC: [RegExp, string][] = [
  [/#\d{2,5}\b/, "an internal issue reference"],
  [/\/(?:Users|home|private|var\/folders)\//, "a local filesystem path"],
  [/\b(?:CLAUDE|AGENTS|SESSION)\.md\b/, "an internal instruction file"],
];

/**
 * The producer's wording cites Harvey's internal tracker ("(GitLab #1234)"), which a public reader has no access to. A parenthesis that holds
 * nothing but references is removed; any reference left is named by what it is. Nothing else in a row is edited.
 */
export function withoutTrackerReferences(text: string): string {
  const reference = "(?:(?:GitLab|GitHub) ?)?#\\d{2,5}";
  return text
    .replace(new RegExp(`\\s*\\(${reference}(?:\\s*(?:,|;|and|&)\\s*${reference})*\\)`, "g"), "")
    .replace(/\b(?:GitLab|GitHub) #\d{2,5}\b/g, "an internal tracker entry")
    .replace(/(?<![\w&])#\d{2,5}\b/g, "an internal tracker entry");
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
  key: { table: ReadonlyMap<string, KeyTable>; places: ReadonlyMap<string, readonly string[]>; labelReasons: (taxonomy: string) => string };
  kinds: KindContext;
}

/** The migrations of the app held in `appDir` that create a table. */
export function migrationsCreating(appDir: string): (table: string) => string[] {
  const dir = join(appDir, "supabase", "migrations");
  const files = readNamesSafe(dir).filter((name) => name.endsWith(".sql")).sort(byCodeUnit).map((name) => ({ path: `supabase/migrations/${name}`, text: readRegularFileText(join(dir, name)) }));
  return (table) => files.filter(({ text }) => new RegExp(`create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:public\\.)?"?${table}"?[\\s(]`, "i").test(text)).map(({ path }) => path);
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
    kinds: { registry, labels, isAppPlace: appPlaces(app) },
    key: {
      table: new Map(rows.map((row) => [`${row.module}|${row.kind}`, row.table])),
      places: new Map(produced.rows.map((row) => [row.kind, row.locations])),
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
  return {
    answerKey: readFileSync(join(root, SAMPLE_FILES.answerKey), "utf8"),
    readTargetFile: (path) => (existsSync(join(target, path)) ? readFileSync(join(target, path)) : undefined),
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

  if (capture.coverage.map((row) => row.module).join() !== AUDIT_MODULES.join()) {
    problems.push(`coverage: the capture must carry exactly one row per module ${AUDIT_MODULES.join(", ")}, in order; it carries ${capture.coverage.map((row) => row.module).join(", ")}`);
  }
  if (capture.engagement.unaccounted !== 0) problems.push(`capture: the source run left ${capture.engagement.unaccounted} finding(s) unaccounted for`);
  // Every run-audit document carries the record, so a capture without one predates it: a sample
  // rendered from it would say journey evidence was not assessed, which is not what the run found.
  if (!capture.journeyCoverage) problems.push("capture: the source run's Journey Coverage record is missing; re-run the audit and capture again");
  for (const module of AUDIT_MODULES) {
    const reason = manifest.coverageReasons[module]?.trim();
    const ran = statusOf.get(module) === "ran";
    if (ran && reason) problems.push(`coverage ${module}: the run recorded "ran", so the manifest may not give it a shortfall reason`);
    if (!ran && !reason) problems.push(`coverage ${module}: the run recorded "${statusOf.get(module)}" and the manifest gives no reason for it`);
  }

  // Conservation of the run's findings: every one is a notice or an instance of exactly one kind, and every kind is shown or withheld with a reason.
  if (capture.rule !== SELECTION_RULE || manifest.selection.rule !== SELECTION_RULE) problems.push(`selection: the capture and the manifest must both carry the rule "${SELECTION_RULE}"`);
  const instances = capture.kinds.reduce((sum, kind) => sum + kind.instances, 0);
  if (capture.notices + instances !== capture.engagement.findings) problems.push(`conservation: ${capture.notices} notice(s) and ${instances} kind instance(s) are ${capture.notices + instances} findings; the run delivered ${capture.engagement.findings}`);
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
    if (moduleOf(row.finding) !== row.module || row.module !== kind.module) problems.push(`${at}: the producer row ${row.finding.id} belongs to ${moduleOf(row.finding)}`);
    if (statusOf.get(row.module) === "requires-live-run") problems.push(`${at}: ${row.module} did not run, so it has no finding to show`);
    // The rule's own inputs, which the ledger holds for the whole kind: the row shown is the most severe, and a place of the app when any instance is one.
    if (row.finding.severity !== kind.worstSeverity) problems.push(`${at}: the row is ${row.finding.severity} but the kind's most severe instance is ${kind.worstSeverity}`);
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
  for (const module of AUDIT_MODULES) {
    if (statusOf.get(module) !== "requires-live-run" && !capture.rows.some((row) => row.module === module)) problems.push(`module ${module}: it ran and the sample shows no finding of it`);
  }

  const outputs = { findings: buildSampleDocument(manifest, capture, evidence.key), web: webModel(manifest, capture, evidence.key) };
  for (const { at, text } of publicStrings(outputs, "sample")) {
    for (const [pattern, what] of NOT_PUBLIC) if (pattern.test(text)) problems.push(`${at}: public text carries ${what}: ${JSON.stringify(text.slice(0, 160))}`);
    for (const identity of evidence.clientIdentities) {
      if (identity.trim() && new RegExp(`(?<![\\w-])${identity.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text)) problems.push(`${at}: public text names the client engagement "${identity}"`);
    }
  }
  return problems;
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

function sampleFindings(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): Finding[] {
  return capture.rows.map((row) => {
    // `origin` and `intake` bind a row to the run that produced it; the capture keeps them.
    const finding = { ...row.finding };
    delete finding.origin;
    delete finding.intake;
    for (const field of PROSE_FIELDS) finding[field] = field === "title" ? publicTitle(finding[field]) : withoutTrackerReferences(finding[field]);
    const review = keyReview(row, key);
    return { ...finding, ...manifest.selection.display[row.kind], module: row.module, ...(review ? { assessment: review } : {}) };
  });
}

function sampleCoverage(manifest: SampleManifest, capture: SampleCapture): CoverageRow[] {
  return capture.coverage.map((row) => {
    const reason = manifest.coverageReasons[row.module as AuditModule];
    return { module: row.module, name: row.name, status: row.status, ...(reason ? { reason } : {}), ...(row.detail ? { detail: withoutTrackerReferences(row.detail) } : {}), ...(row.notes?.length ? { notes: row.notes.map(withoutTrackerReferences) } : {}) };
  });
}

const provenanceSentence = (capture: SampleCapture, shown: number): string => {
  const withheld = capture.kinds.filter((kind) => kind.withheld !== undefined).length;
  return `Source run: ${capture.producer.command}, on ${capture.producer.capturedAt}, against ${capture.target.path} at ${capture.target.revision}. ` +
    `That run delivered ${capture.engagement.findings} findings: ${capture.notices} are coverage or scope notices, shown under Module coverage, and ${capture.engagement.findings - capture.notices} are instances of ${capture.kinds.length} kinds. ` +
    `This sample shows ${shown} of them, one per kind (${capture.rule}); the other instances of each kind are counted in ${SAMPLE_FILES.capture} and not listed${withheld ? `, and ${withheld} kind(s) are withheld, each with its reason in ${SAMPLE_FILES.manifest}` : ""}. Module statuses are the run's own.`;
};

/** report-template/sample-findings.json: the document the committed PDF is rendered from. */
function buildSampleDocument(manifest: SampleManifest, capture: SampleCapture, key: SampleKey): FindingsDocument {
  const p = manifest.presentation;
  const findings = sampleFindings(manifest, capture, key);
  return {
    meta: {
      client: p.client, subtitle: p.subtitle, date: capture.producer.capturedAt,
      commit: `${capture.target.path} at ${capture.target.revision.slice(0, 20)}`,
      auditor: p.auditor, confidential: false, overallHealth: p.overallHealth,
      tenantIsolation: p.tenantIsolation, authModel: p.authModel, headline: p.headline,
      scope: p.scope, methodology: `${p.methodology} ${p.tierNotes.join(" ")} ${provenanceSentence(capture, findings.length)}`, outOfScope: p.outOfScope,
    },
    findings,
    coverage: sampleCoverage(manifest, capture),
    ...(capture.journeyCoverage ? { journeyCoverage: capture.journeyCoverage } : {}),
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
      findingsInRun: capture.engagement.findings, noticesInRun: capture.notices, kindsInRun: capture.kinds.length, findingsShown: findings.length,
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
      ...(row.notes?.length ? { notes: row.notes.map(withoutTrackerReferences) } : {}),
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

/** Why a PDF is not the render of this document. Text is compared with whitespace removed: a PDF wraps lines. */
export function pdfProblems(text: string, document: FindingsDocument): string[] {
  const compact = (value: string) => value.normalize("NFKC").replace(/\s+/g, "");
  const whole = compact(text);
  // The running footer (the sample's name and a page number) lands inside a table cell that runs over a page break.
  const footer = new RegExp(`${compact(document.meta.client).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\d+`, "g");
  const haystack = whole.replace(footer, "");
  const required: [string, string][] = [
    ["the sample's name", document.meta.client],
    ["the synthetic-source notice", document.legalTerms?.text.split("\n")[0] ?? ""],
    ["the audited target", document.meta.commit],
    ...document.findings.map((f): [string, string] => [`finding ${f.id}`, f.title]),
    ...(document.coverage ?? []).flatMap((row): [string, string][] => [...(row.reason ? [[`the ${row.module} coverage reason`, row.reason] as [string, string]] : []), ...(row.notes ?? []).map((note): [string, string] => [`a ${row.module} coverage note`, note])]),
    ...journeyCoverageText(document.journeyCoverage),
  ];
  const problems = required.filter(([what, value]) => !value || !(what === "the sample's name" ? whole : haystack).includes(compact(value))).map(([what]) => `the PDF does not carry ${what}`);
  for (const module of AUDIT_MODULES) if (!new RegExp(`${module}(?!\\d)`).test(haystack)) problems.push(`the PDF does not name ${module}`);
  if (/\bconfidential\b/i.test(text)) problems.push("the PDF is marked confidential, and a public sample is not");
  return problems;
}
