// The public sample report (GitLab #410).
//
// One selection feeds every presentation of the sample: report-template/sample-findings.json (which
// the committed PDF is rendered from) and site/app/sample-report/sample-data.ts (the web page).
// Both are generated here from two inputs:
//
//   report-template/sample-manifest.json   hand-curated: which findings to show, the engagement
//                                          wording an auditor writes, a plain-language reason for
//                                          each module that did not fully run
//   report-template/sample-capture.json    machine-written by `capture`: the selected rows exactly
//                                          as a real `run-audit targets/calibration` run emitted
//                                          them, that run's coverage ledger and M8 Journey Coverage
//                                          record, and the digests that tie each row to the
//                                          committed synthetic target file
//
// What the manifest may NOT do is the point of the design. It has no field for a severity, a
// location, a module or a coverage status: those come from the capture or the row is refused. It
// may reword four prose fields of a finding and it must reword the reason of a module that did not
// fully run, because the pipeline's own wording cites Harvey's internal tracker, which is private.
// Every reworded string is still held to the public-text check below.
//
// The synthetic target is the whole source. An engagement document is opened for one thing only,
// its client's name, so that a sample carrying one is refused (sampleEvidence).

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { findingModule } from "../report-template/dispositions.mjs";
import { CALIBRATION_PLANTS } from "./audit-conservation.js";
import { auditTargetId } from "./audit-diff.js";
import { AUDIT_MODULES, MODULES, moduleOfFinding, type AuditModule } from "./audit-coverage.js";
import type { CoverageRow, CoverageStatus, Finding, FindingAssessment, FindingsDocument } from "./findings.js";
import { readEntriesSafe } from "./fs-walk.js";
import type { JourneyCoverageV1 } from "./journey-grade-schema.js";

export const SAMPLE_FILES = {
  manifest: "report-template/sample-manifest.json",
  capture: "report-template/sample-capture.json",
  findings: "report-template/sample-findings.json",
  webModule: "site/app/sample-report/sample-data.ts",
  pdf: "site/public/harvey-sample-report.pdf",
  receipt: "site/app/sample-report/sample-pdf.receipt.json",
  answerKey: "targets/calibration/GROUND-TRUTH.md",
} as const;

const TARGET = "targets/calibration";
const PROSE_FIELDS = ["title", "evidence", "impact", "fix"] as const;
type ProseField = (typeof PROSE_FIELDS)[number];
const SELECTOR_KEYS = new Set(["module", "taxonomy", "location", "files", "answerKey", "review", "display"]);

interface SampleSelector {
  module: AuditModule;
  /** Prefix of the producer row's taxonomy. */
  taxonomy: string;
  /** The producer row's location, or a substring of it when no row has it exactly. */
  location: string;
  /** Target files the row is about, when its location names none (an M10 row names a table). */
  files?: string[];
  /** A row of the target's answer key that records this defect: its id, and text it shares with the location. */
  answerKey?: { id: string; anchor: string };
  /** "answer-key": the answer-key row is the recorded source review of this finding. */
  review?: "answer-key";
  display?: Partial<Record<ProseField, string>>;
}

export interface SampleManifest {
  schemaVersion: 1;
  target: typeof TARGET;
  presentation: {
    client: string; subtitle: string; auditor: string; verdict: string; headline: string;
    overallHealth: number; tenantIsolation: string; authModel: string;
    scope: string; methodology: string; outOfScope: string; legalTerms: string;
  };
  /** One plain-language reason per module whose captured status is not `ran`. */
  coverageReasons: Partial<Record<AuditModule, string>>;
  selection: SampleSelector[];
}

interface CapturedRow {
  module: AuditModule;
  selector: { taxonomy: string; location: string };
  finding: Finding;
  /** SHA-256 of the finding, keys sorted. */
  sha256: string;
  files: { path: string; sha256: string }[];
}

export interface SampleCapture {
  schemaVersion: 1;
  producer: { command: string; capturedAt: string; engagementId: string; versions: Record<string, string> };
  target: { path: typeof TARGET; revision: string };
  engagement: { sha256: string; findings: number; produced: number; unaccounted: number };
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

/** The module a producer row belongs to. Never taken from the manifest. */
function moduleOf(finding: Finding): AuditModule {
  const named = findingModule(finding);
  if (named) return named as AuditModule;
  // M3's rows carry a bare taxonomy ("Knowledge risk (truck-factor-1)"); their id is the module mark.
  return finding.id.startsWith("M3-") ? "M3" : moduleOfFinding(finding.taxonomy);
}

/** Target-relative files a location names, with the last line each one cites. */
function citedFiles(location: string): { path: string; line?: number }[] {
  return location.split(" ↔ ").flatMap((part) => {
    const match = /^(?:targets\/calibration\/)?([\w.@()[\]-]+(?:\/[\w.@()[\]-]+)*\.\w+)(?::(\d+)(?:-(\d+))?)?(?:\s+\(.*\))?$/.exec(part.trim());
    return match ? [{ path: match[1]!, ...(match[2] ? { line: Number(match[3] ?? match[2]) } : {}) }] : [];
  });
}

function selectRow(selector: SampleSelector, findings: readonly Finding[]): Finding | string {
  const ofTaxonomy = findings.filter((f) => f.taxonomy.startsWith(selector.taxonomy));
  const exact = ofTaxonomy.filter((f) => f.location === selector.location);
  const matches = exact.length ? exact : ofTaxonomy.filter((f) => f.location.includes(selector.location));
  return matches.length === 1 ? matches[0]!
    : `${selector.module} "${selector.taxonomy}" at "${selector.location}" matches ${matches.length} rows of the run; a selector must name exactly one`;
}

/** Turn one real run-audit document into the committed capture. Throws when a selector or a cited file does not resolve. */
export function captureSample(
  manifest: SampleManifest,
  engagement: FindingsDocument,
  source: { engagementSha256: string; targetDir: string; readTargetFile: (path: string) => Uint8Array | undefined },
): SampleCapture {
  const problems: string[] = [];
  const context = engagement.auditContext;
  const ledger = engagement.conservation;
  if (!context || !engagement.coverage || !ledger || !engagement.journeyCoverage) throw new Error("not a run-audit --findings-out document: it carries no auditContext, coverage ledger, conservation ledger or Journey Coverage record");
  if (context.target.id !== auditTargetId(source.targetDir) && context.target.id !== source.targetDir) problems.push(`the run audited ${context.target.id}, not ${source.targetDir}`);
  const rows = manifest.selection.flatMap((selector): CapturedRow[] => {
    const finding = selectRow(selector, engagement.findings);
    if (typeof finding === "string") { problems.push(finding); return []; }
    const paths = selector.files ?? citedFiles(finding.location).map((file) => file.path);
    const files = paths.flatMap((path) => {
      const bytes = source.readTargetFile(path);
      if (!bytes) problems.push(`${finding.id}: ${TARGET}/${path} does not exist`);
      return bytes ? [{ path, sha256: sha256(bytes) }] : [];
    });
    return [{ module: moduleOf(finding), selector: { taxonomy: selector.taxonomy, location: selector.location }, finding, sha256: rowDigest(finding), files }];
  });
  if (problems.length) throw new Error(problems.join("\n"));
  return {
    schemaVersion: 1,
    producer: {
      command: `tools/harvey-tsx src/cli/run-audit.ts ${TARGET} --findings-out <engagement.json>`,
      capturedAt: engagement.meta.date,
      engagementId: context.engagementId,
      versions: context.producerVersions,
    },
    target: { path: TARGET, revision: context.target.revision },
    engagement: { sha256: source.engagementSha256, findings: engagement.findings.length, produced: ledger.produced, unaccounted: ledger.unaccounted },
    // The ledger names the audited directory by its absolute path on the machine that ran it.
    coverage: engagement.coverage.map((row) => JSON.parse(JSON.stringify(row).split(source.targetDir).join(TARGET)) as CoverageRow),
    journeyCoverage: JSON.parse(JSON.stringify(engagement.journeyCoverage).split(source.targetDir).join(TARGET)) as JourneyCoverageV1,
    rows,
  };
}

// What may not reach a public reader: a reference into Harvey's tracker, a path on the machine
// that ran the audit, or the instruction file the pipeline's own wording points at.
const NOT_PUBLIC: [RegExp, string][] = [
  [/#\d{2,5}\b/, "an internal issue reference"],
  [/\/(?:Users|home|private|var\/folders)\//, "a local filesystem path"],
  [/\b(?:CLAUDE|AGENTS|SESSION)\.md\b/, "an internal instruction file"],
];

function publicStrings(value: unknown, at: string, out: { at: string; text: string }[] = []): { at: string; text: string }[] {
  if (typeof value === "string") out.push({ at, text: value });
  else if (Array.isArray(value)) value.forEach((item, i) => publicStrings(item, `${at}[${i}]`, out));
  else if (value && typeof value === "object") for (const [key, item] of Object.entries(value)) publicStrings(item, `${at}.${key}`, out);
  return out;
}

interface SampleEvidence {
  /** targets/calibration/GROUND-TRUTH.md. */
  answerKey: string;
  /** Contents of a target-relative file as committed now. */
  readTargetFile: (path: string) => Uint8Array | undefined;
  /** Names that must never appear: every client an engagement document in this repository names. Required, so a caller that leaves them out does not compile. */
  clientIdentities: readonly string[];
}

/** What the checks read from the checkout at `root`. The generator builds its evidence here and nowhere else. */
export function sampleEvidence(root: string): SampleEvidence {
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
  };
}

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

  manifest.selection.forEach((selector, i) => {
    const at = `selection[${i}] (${selector.module} ${selector.location})`;
    for (const key of Object.keys(selector)) if (!SELECTOR_KEYS.has(key)) problems.push(`${at}: "${key}" is not a curated field; severity, location, module and status come from the producer row`);
    for (const key of Object.keys(selector.display ?? {})) if (!(PROSE_FIELDS as readonly string[]).includes(key)) problems.push(`${at}: display.${key} is not one of the prose fields ${PROSE_FIELDS.join(", ")}`);
    const row = capture.rows[i];
    if (!row || row.selector.taxonomy !== selector.taxonomy || row.selector.location !== selector.location) {
      problems.push(`${at}: the capture holds no producer row for this selector at this position; re-run capture`);
      return;
    }
    if (typeof selectRow(selector, [row.finding]) === "string") problems.push(`${at}: the captured row ${row.finding.id} does not match its selector`);
    if (rowDigest(row.finding) !== row.sha256) problems.push(`${at}: the captured row ${row.finding.id} was edited after capture`);
    if (moduleOf(row.finding) !== selector.module || row.module !== selector.module) problems.push(`${at}: the producer row ${row.finding.id} belongs to ${moduleOf(row.finding)}`);
    if (statusOf.get(selector.module) === "requires-live-run") problems.push(`${at}: ${selector.module} did not run, so it has no finding to show`);

    if (!row.files.length) problems.push(`${at}: the row is bound to no target file; name them in "files"`);
    for (const file of row.files) {
      const bytes = evidence.readTargetFile(file.path);
      if (!bytes) problems.push(`${at}: ${TARGET}/${file.path} no longer exists`);
      else if (sha256(bytes) !== file.sha256) problems.push(`${at}: ${TARGET}/${file.path} changed since the capture; re-run the audit and capture again`);
    }
    for (const cited of citedFiles(row.finding.location)) {
      const bytes = evidence.readTargetFile(cited.path);
      if (bytes && cited.line && Buffer.from(bytes).toString("utf8").split("\n").length < cited.line) problems.push(`${at}: ${cited.path} has no line ${cited.line}`);
    }

    if (selector.answerKey) {
      const { id, anchor } = selector.answerKey;
      if (!evidence.answerKey.split("\n").some((line) => line.includes(id) && line.includes(anchor))) problems.push(`${at}: the answer key has no row naming both ${id} and "${anchor}"`);
      if (!row.finding.location.includes(anchor)) problems.push(`${at}: answer-key anchor "${anchor}" is not in the row's location "${row.finding.location}"`);
    }
    if (selector.review && !selector.answerKey) problems.push(`${at}: an answer-key review needs the answer-key row it rests on`);
  });
  if (capture.rows.length !== manifest.selection.length) problems.push(`the capture holds ${capture.rows.length} row(s) for ${manifest.selection.length} selector(s); re-run capture`);

  // Equal weight, mechanically: every module that ran shows a finding, one of them is the defect the
  // conservation gate plants for that module, and no module shows more than one row above another.
  const counts = AUDIT_MODULES.filter((module) => statusOf.get(module) !== "requires-live-run").map((module) => manifest.selection.filter((s) => s.module === module).length);
  if (counts.length && (Math.min(...counts) < 1 || Math.max(...counts) - Math.min(...counts) > 1)) {
    problems.push(`module balance: every module that ran needs a finding and none may show more than one above another; counts are ${AUDIT_MODULES.filter((m) => statusOf.get(m) !== "requires-live-run").map((m, i) => `${m}=${counts[i]}`).join(" ")}`);
  }
  for (const module of new Set(manifest.selection.map((s) => s.module))) {
    const plant = CALIBRATION_PLANTS.find((p) => p.module === module)!;
    const planted = capture.rows.some((row) => row.module === module && row.finding.taxonomy.startsWith(plant.taxonomy) && row.finding.location.includes(plant.location));
    if (!planted) problems.push(`${module}: no selected row is the module's planted defect (${plant.plant})`);
  }

  const outputs = { findings: buildSampleDocument(manifest, capture), web: webModel(manifest, capture) };
  for (const { at, text } of publicStrings(outputs, "sample")) {
    for (const [pattern, what] of NOT_PUBLIC) if (pattern.test(text)) problems.push(`${at}: public text carries ${what}: ${JSON.stringify(text.slice(0, 160))}`);
    for (const identity of evidence.clientIdentities) {
      if (identity.trim() && new RegExp(`(?<![\\w-])${identity.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text)) problems.push(`${at}: public text names the client engagement "${identity}"`);
    }
  }
  return problems;
}

const answerKeyReview = (id: string): FindingAssessment => ({
  disposition: "confirmed",
  evidenceKind: "source-review",
  reviewStatus: "reviewed",
  sourceScope: "current",
  reason: `Planted on purpose in Harvey's synthetic calibration app. The app's answer key records this defect at this location as ${id}.`,
  review: { reviewer: "Harvey calibration answer key", evidence: [`${SAMPLE_FILES.answerKey}: ${id}`] },
});

function sampleFindings(manifest: SampleManifest, capture: SampleCapture): Finding[] {
  return capture.rows.flatMap((row, i) => {
    const selector = manifest.selection[i];
    if (!selector) return [];
    // `origin` and `intake` bind a row to the run that produced it; the capture keeps them.
    const finding = { ...row.finding };
    delete finding.origin;
    delete finding.intake;
    return [{
      ...finding,
      ...selector.display,
      module: row.module,
      ...(selector.review === "answer-key" && selector.answerKey ? { assessment: answerKeyReview(selector.answerKey.id) } : {}),
    }];
  });
}

function sampleCoverage(manifest: SampleManifest, capture: SampleCapture): CoverageRow[] {
  return capture.coverage.map((row) => {
    const reason = manifest.coverageReasons[row.module as AuditModule];
    return { module: row.module, name: row.name, status: row.status, ...(reason ? { reason } : {}), ...(row.detail ? { detail: row.detail } : {}), ...(row.notes?.length ? { notes: row.notes } : {}) };
  });
}

const provenanceSentence = (capture: SampleCapture, shown: number): string =>
  `Source run: ${capture.producer.command}, on ${capture.producer.capturedAt}, against ${capture.target.path} at ${capture.target.revision}. ` +
  `That run produced ${capture.engagement.findings} findings; this sample shows ${shown} of them, chosen by ${SAMPLE_FILES.manifest}. Module statuses are the run's own.`;

/** report-template/sample-findings.json: the document the committed PDF is rendered from. */
function buildSampleDocument(manifest: SampleManifest, capture: SampleCapture): FindingsDocument {
  const p = manifest.presentation;
  const findings = sampleFindings(manifest, capture);
  return {
    meta: {
      client: p.client, subtitle: p.subtitle, date: capture.producer.capturedAt,
      commit: `${capture.target.path} at ${capture.target.revision.slice(0, 20)}`,
      auditor: p.auditor, confidential: false, overallHealth: p.overallHealth,
      tenantIsolation: p.tenantIsolation, authModel: p.authModel, headline: p.headline,
      scope: p.scope, methodology: `${p.methodology} ${provenanceSentence(capture, findings.length)}`, outOfScope: p.outOfScope,
    },
    findings,
    coverage: sampleCoverage(manifest, capture),
    ...(capture.journeyCoverage ? { journeyCoverage: capture.journeyCoverage } : {}),
    legalTerms: { text: p.legalTerms },
  };
}

const STATUS_LABEL: Record<CoverageStatus, string> = { ran: "Ran", partial: "Partial", "requires-live-run": "Not run" };

/** What the web page renders: ten module bands, each with its status, its reason and its findings. */
function webModel(manifest: SampleManifest, capture: SampleCapture) {
  const p = manifest.presentation;
  const findings = sampleFindings(manifest, capture);
  const coverage = sampleCoverage(manifest, capture);
  const severities = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"].flatMap((severity) => {
    const n = findings.filter((f) => f.severity === severity).length;
    return n ? [{ label: severity, n }] : [];
  });
  return {
    meta: { client: p.client, subtitle: p.subtitle, verdict: p.verdict, headline: p.headline, date: capture.producer.capturedAt },
    source: {
      target: capture.target.path, revision: capture.target.revision, command: capture.producer.command,
      findingsInRun: capture.engagement.findings, findingsShown: findings.length,
      modulesRanInFull: coverage.filter((row) => row.status === "ran").length,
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
      ...(row.notes?.length ? { notes: row.notes } : {}),
      findings: findings.filter((f) => f.module === row.module).map((f) => ({
        id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence, impact: f.impact, fix: f.fix,
        review: f.assessment?.reviewStatus === "reviewed" ? "Reviewed against the answer key" : "Scanner output, not independently reviewed",
      })),
    })),
  };
}

/** site/app/sample-report/sample-data.ts. */
function buildWebModule(manifest: SampleManifest, capture: SampleCapture): string {
  const model = webModel(manifest, capture);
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
export function sampleOutputs(manifest: SampleManifest, capture: SampleCapture): { findings: string; webModule: string } {
  return { findings: `${JSON.stringify(buildSampleDocument(manifest, capture), null, 2)}\n`, webModule: buildWebModule(manifest, capture) };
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
  const haystack = compact(text);
  const required: [string, string][] = [
    ["the sample's name", document.meta.client],
    ["the synthetic-source notice", document.legalTerms?.text.split("\n")[0] ?? ""],
    ["the audited target", document.meta.commit],
    ...document.findings.map((f): [string, string] => [`finding ${f.id}`, f.title]),
    ...(document.coverage ?? []).flatMap((row): [string, string][] => [...(row.reason ? [[`the ${row.module} coverage reason`, row.reason] as [string, string]] : []), ...(row.notes ?? []).map((note): [string, string] => [`a ${row.module} coverage note`, note])]),
    ...journeyCoverageText(document.journeyCoverage),
  ];
  const problems = required.filter(([, value]) => !value || !haystack.includes(compact(value))).map(([what]) => `the PDF does not carry ${what}`);
  for (const module of AUDIT_MODULES) if (!new RegExp(`${module}(?!\\d)`).test(haystack)) problems.push(`the PDF does not name ${module}`);
  if (/confidential/i.test(text)) problems.push("the PDF is marked confidential, and a public sample is not");
  return problems;
}
