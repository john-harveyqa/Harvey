// SARIF 2.1.0 export (#867) — Harvey's findings in the format GitHub code scanning and every
// ASPM platform (Checkmarx One, Cycode, OX, AccuKnox) already ingest. Hand-rolled: SARIF is
// plain JSON and a serializer is not worth a dependency.
//
// ── The coverage-ledger decision (the part that matters) ─────────────────────────────────────────
// SARIF has no concept of "this analysis was only partly performed". Left alone, a Harvey export
// would say "here are 12 results" and a platform would read that as the whole story — turning the
// deliverable's most important property (nine of ten modules did NOT run at the free tier) into
// silence. That is the exact inversion the coverage guard exists to prevent, so the ledger is
// carried in THREE places rather than dropped:
//
//   1. `runs[].invocations[0].toolExecutionNotifications` — one warning-level notification per
//      module that did not fully run, carrying its status and its reason. This is the standard,
//      machine-readable channel for "something about this run was incomplete" and is what a
//      SARIF-aware consumer should read.
//   2. `runs[].properties.harveyCoverage` — the ledger verbatim, for platforms that ignore
//      notifications but do surface property bags.
//   3. `tool.driver.notifications[]` — the descriptors, so the notifications are self-describing.
//
// `invocations[0].executionSuccessful` is deliberately left TRUE even when modules did not run.
// UNCERTAIN, flagged rather than asserted: GitHub code scanning is documented to treat a false
// value as a failed analysis, which would discard the results entirely — a not-in-scope tier is a
// scope fact, not a tool crash, and hiding real findings behind it would be a worse failure than
// the one we are guarding against. The loudness lives in the notifications instead.
//
// A caller cannot omit the ledger by accident: `toSarif` takes a discriminated union, so the only
// way to export without one is to state IN THE OUTPUT why there isn't one (`coverageAbsent`),
// which becomes its own warning notification. There is no silent path.

import { WITHHELD_META_TEXT, WITHHELD_PATH, withholdReportMachinePaths } from "./machine-paths.js";
import { resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { createReadinessDisclosureV1, validateReadinessDeliveryV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1, assertReadinessBuiltBundlePreservedV1, reconcileReadinessBuiltBundleFindingsV1, resolveReadinessBuiltBundleSourceV1, validateReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import type { ReadinessBuiltBundleDeliveryV1 } from "./audit-built-bundle-delivery.js";
import { parseReadinessBuiltBundleAssessmentV1 } from "./audit-readiness-bundles.js";
import { readinessDependencyPrefetchSummary, readinessStageOutputNote } from "./audit-readiness-receipts.js";
import { BUILT_BUNDLE_SCAN_LIMITS } from "./scan/built-bundle-secrets.js";
import { FINDING_IDENTITY_VERSION, semanticFindingIdentity, validateReadinessDiffV1, type FindingIdentityOptions } from "./audit-diff.js";
import type { AuditContext, BaselineSummary, CoverageRow, Finding, FindingsDocument, FindingsValidationContext, Severity } from "./findings.js";
import { populationSummary, prepareFindings } from "../report-template/dispositions.mjs";
import { assertsFinding, COVERAGE_PRESENTATIONS, coveragePresentation, isCoverageRow } from "./coverage-presentation.mjs";
import { relativizeScanScope } from "./scan/scan-scope.js";
import { affectedRangeSentence } from "./affected-range.js";

const SARIF_VERSION = "2.1.0";
const SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

type SarifLevel = "error" | "warning" | "note" | "none";

// Harvey severity → SARIF level. Perf/Info/Watch are observations, not defects; they stay in the
// export (dropping them would be the silent-omission failure) but at "note".
const LEVEL: Record<Severity, SarifLevel> = {
  Critical: "error",
  High: "error",
  Medium: "warning",
  Low: "note",
  Perf: "note",
  Info: "note",
  Watch: "note",
};

// GitHub code scanning ranks alerts by a numeric `security-severity` property on the RULE (a
// CVSS-like 0–10 string). Without it every Harvey alert lands in the same bucket and the ordering
// the report works hard to establish is lost on import.
const SECURITY_SEVERITY: Record<Severity, string> = {
  Critical: "9.5",
  High: "7.5",
  Medium: "5.0",
  Low: "3.0",
  Perf: "0.0",
  Info: "0.0",
  Watch: "0.0",
};

interface SarifLocation {
  uri: string;
  startLine?: number;
  startColumn?: number;
  endLine?: number;
}

// Harvey locations are human-readable strings, not machine coordinates: "src/a.ts:42",
// "[source] .env:9", "package-lock.json (lodash@4.17.11)", "main DB (multiple tables)",
// "(repo-wide)". Only the ones that resolve to a real path get a physicalLocation; the rest are
// NOT dropped — see `nonFileLocations` in the export.
export function parseLocation(location: string): SarifLocation | undefined {
  const stripped = relativizeScanScope(location)
    // The mechanical scan runs over a temp copy of the target (src/scan/scan-scope.ts), so raw
    // findings carry that absolute prefix. Left in, every SARIF URI would point at a scratch dir
    // that no longer exists and would leak the operator's filesystem layout into a client artifact.
    .replace(/^\[[^\]]*\]\s*/, "") // tier prefix: "[source] "
    // Greedy to the LAST ")": descriptors nest, e.g. "…sql:44 (public.fn(arg))".
    .replace(/\s+\(.*\)\s*$/, "")
    .trim();
  if (!stripped) return undefined;

  const m = /^(.+?):(\d+)(?::(\d+))?(?:-(\d+))?$/.exec(stripped);
  const uri = m ? m[1]! : stripped;
  // Source paths may contain spaces; a human location without a path or filename stays unlocated.
  if (!/[/.]/.test(uri) || (/\s/.test(uri) && !/\.[^/\\.\s]+$/.test(uri))) return undefined;

  if (!m) return { uri };
  return {
    uri,
    startLine: Number(m[2]),
    ...(m[3] ? { startColumn: Number(m[3]) } : {}),
    ...(m[4] ? { endLine: Number(m[4]) } : {}),
  };
}

function ruleIdOf(f: Finding): string {
  return f.taxonomy?.trim() || f.category?.trim() || "harvey/unclassified";
}

// cwe/owasp on a Finding is typed string[], but findings arrive from many sources (semgrep registry
// packs, LLM passes, captured artifacts) and one may carry a bare string; coerce so the tag builders
// never call an array method on a string.
function asArray(v: string[] | string | undefined): string[] {
  return Array.isArray(v) ? v : v ? [v] : [];
}

// #975: the CWE tags in GitHub code scanning's `external/cwe/cwe-NNN` convention, derived from the
// finding's human-readable "CWE-NNN: …" strings. A consumer that indexes by CWE reads these; the
// full strings stay in the tag list too for platforms that surface them verbatim.
function cweTags(cwe: string[] | string | undefined): string[] {
  return asArray(cwe).map((c) => c.match(/CWE-(\d+)/)?.[1]).filter((n): n is string => !!n).map((n) => `external/cwe/cwe-${n}`);
}

interface SarifRule {
  id: string;
  name?: string;
  shortDescription: { text: string };
  fullDescription?: { text: string };
  help?: { text: string };
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; "security-severity": string; category: string } & Partial<NotAssessedCwe>;
}

// refs #1417 (operator ruling 2026-10-17, option b): a not-assessed row keeps its CWE/OWASP, but a
// SARIF consumer has no notion of Harvey's `confidence`, indexes `external/cwe/cwe-N` mechanically,
// and groups by rule. So such a row gets (1) its OWN rule, `<taxonomy> [not assessed]` — rules are
// shared by taxonomy, and an asserted occurrence of the same taxonomy (SB-AUTH-OTP-EXPIRY-SMS beside
// a not-assessed -EMAIL) would otherwise lend it its machine tag; (2) no `external/cwe/*` tag and no
// bare "CWE-N: …" string, only `harvey/not-assessed`, `harvey/not-assessed-cwe/cwe-N` and
// "Not assessed — CWE-N: …"; (3) the identifiers in `harveyNotAssessedCwe`/`harveyNotAssessedOwasp`
// with `harveyCweStatus: "not-assessed"`, on both the rule and the result.
// GitLab #3157: a method note's step ran, so the same re-labelling reads "method limit" there, from the row's class
// (src/coverage-presentation.mjs): `<taxonomy> [method limit]`, `harvey/method-limit`, "Method limit — CWE-N: …".
interface NotAssessedCwe { harveyCweStatus: "not-assessed" | "method-limit"; harveyNotAssessedCwe: string[]; harveyNotAssessedOwasp: string[] }

function notAssessedCwe(f: Finding & { assessment: { disposition: string } }): NotAssessedCwe | undefined {
  const cwe = asArray(f.cwe);
  const owasp = asArray(f.owasp);
  // GitLab #3157: any row the report lists under a coverage heading, whatever its population.
  if (!isCoverageRow(f) || cwe.length + owasp.length === 0) return undefined;
  return { harveyCweStatus: coveragePresentation(f.coverageClass).sarif.status, harveyNotAssessedCwe: cwe, harveyNotAssessedOwasp: owasp };
}

function ruleTags(f: Finding, notAssessed: NotAssessedCwe | undefined): string[] {
  if (!notAssessed) return [f.category, ...cweTags(f.cwe), ...asArray(f.cwe), ...asArray(f.owasp)].filter(Boolean);
  const { sarif } = coveragePresentation(f.coverageClass);
  return [
    f.category,
    sarif.tag,
    ...cweTags(notAssessed.harveyNotAssessedCwe).map((tag) => tag.replace("external/cwe/", sarif.cweTag)),
    ...[...notAssessed.harveyNotAssessedCwe, ...notAssessed.harveyNotAssessedOwasp].map((id) => `${sarif.prefix} — ${id}`),
  ].filter(Boolean);
}

interface SarifNotification {
  descriptor: { id: string };
  level: SarifLevel;
  message: { text: string };
  properties?: Record<string, unknown>;
}

type CoverageInput = { coverage: CoverageRow[] } | { coverageAbsent: string };

interface SarifOptions extends Pick<FindingIdentityOptions, "caseSensitive"> {
  auditContext?: AuditContext;
  baseline?: BaselineSummary;
  conservation?: FindingsDocument["conservation"];
  readiness?: ReadinessDeliveryV1;
  builtBundle?: ReadinessBuiltBundleDocumentV1;
  validationContext?: FindingsValidationContext;
  readinessDiff?: FindingsDocument["readinessDiff"];
  toolVersion?: string;
  // Absolute-path prefix stripped from artifact URIs so they are repo-relative, which is what
  // GitHub code scanning needs to attach an alert to a file.
  baseUri?: string;
}

const NOTIFICATION_DESCRIPTORS = [
  { id: "harvey/built-bundle/scope", shortDescription: { text: "The selected built client asset scope, exact declared bindings and evidence limits." } },
  { id: "harvey/built-bundle/gap", shortDescription: { text: "A built client asset population was not assessed or not fully examined." } },
  { id: "harvey/readiness/unavailable", shortDescription: { text: "Readiness evidence is unavailable; no stage success can be inferred." } },
  { id: "harvey/readiness/workspace", shortDescription: { text: "A planned readiness workspace and every referenced stage." } },
  { id: "harvey/readiness/stage", shortDescription: { text: "An original readiness stage receipt, with its outcome and evidence bounds." } },
  { id: "harvey/readiness/execution", shortDescription: { text: "The original readiness execution and cleanup outcome." } },
  { id: "harvey/coverage/not-run", shortDescription: { text: "An audit module did not fully run; its findings are absent from this export by definition, not because the module was clean." } },
  { id: "harvey/coverage/method-limits", shortDescription: { text: "An audit module ran in full; these are the limits of its method, stated beside its ledger row. They are not gaps." } },
  { id: "harvey/coverage/absent", shortDescription: { text: "This export carries no per-module coverage ledger; the scope it covers is stated in the message." } },
  { id: "harvey/location/non-file", shortDescription: { text: "Some findings describe a non-file location (a database object, a repo-wide condition) that cannot be expressed as a SARIF file region." } },
];

function coverageNotifications(input: CoverageInput): SarifNotification[] {
  if ("coverageAbsent" in input) {
    return [{
      descriptor: { id: "harvey/coverage/absent" },
      level: "warning",
      message: { text: `No per-module coverage ledger accompanies this export. ${input.coverageAbsent}` },
    }];
  }
  const gaps = input.coverage.filter((r) => r.status !== "ran");
  // GitLab #2983: a `ran` row's notes are the limits of its method; they reach the export as their own
  // notification, so the sentences that left the status word are still in it.
  // GitLab #3037, #3157: a coverage notice is not a method limit. Each is stated under its class's label (src/coverage-presentation.mjs).
  const noticeText = (row: CoverageRow): string => COVERAGE_PRESENTATIONS.map((presentation) => {
    const texts = (row.notices ?? []).filter((n) => coveragePresentation(n.class) === presentation).map((n) => (n.id ? `${n.id}: ${n.text}` : n.text));
    return texts.length ? ` ${presentation.label}: ${texts.join(" ")}` : "";
  }).join("");
  const methodLimits = input.coverage.filter((r) => r.status === "ran" && (r.notes?.length || r.notices?.length)).map((row) => ({
    descriptor: { id: "harvey/coverage/method-limits" },
    level: "note" as const,
    message: { text: `${row.module} (${row.name})${row.instance ? ` [${row.instance}]` : ""}: ran.${row.notes?.length ? ` Limits of the method: ${row.notes.join(" ")}` : ""}${noticeText(row)}` },
    properties: { module: row.module, status: row.status, ...(row.instance ? { instance: row.instance } : {}) },
  }));
  return [...gaps.map((row) => ({
    descriptor: { id: "harvey/coverage/not-run" },
    level: "warning" as const,
    message: {
      text: `${row.module} (${row.name})${row.instance ? ` [${row.instance}]` : ""}: ${row.status} — ${row.reason ?? "no reason recorded"}. ` +
        (row.notes?.length ? `Limits of the method: ${row.notes.join(" ")} ` : "") + (row.notices?.length ? `${noticeText(row).trim()} ` : "") +
        "An absent finding from this module means it was not assessed, not that it is clean.",
    },
    properties: { module: row.module, status: row.status, ...(row.instance ? { instance: row.instance } : {}) },
  })), ...methodLimits];
}

function readinessNotifications(delivery: ReadinessDeliveryV1): SarifNotification[] {
  if (delivery.state === "not-assessed") return [{
    descriptor: { id: "harvey/readiness/unavailable" }, level: "warning",
    message: { text: `${delivery.reason} Provenance: ${delivery.provenance.join("; ")}. Falsifier: ${delivery.falsifier}` },
    properties: { readiness: delivery },
  }];
  const workspaceRows: SarifNotification[] = delivery.descriptor.workspaces.map((workspace) => ({
    descriptor: { id: "harvey/readiness/workspace" }, level: "note",
    message: { text: `Readiness workspace ${workspace.id} references ${workspace.stageIds.length} stage(s): ${workspace.stageIds.join(", ")}. Outcomes are stated in the original stage receipts.` },
    properties: { workspace, stageIds: workspace.stageIds },
  }));
  const stageRows: SarifNotification[] = delivery.execution.stages.map((receipt) => {
    const planned = delivery.descriptor.stages.find((stage) => stage.id === receipt.stageId)!;
    const explanation = "diagnostic" in receipt ? receipt.diagnostic.reason
      : receipt.execution.kind === "process" ? `Recorded exit code ${receipt.execution.process.exit?.code}; close code ${receipt.execution.process.close?.code}.`
        : "reason" in planned ? planned.reason : `Install lifecycle fulfilled by ${receipt.execution.fulfilledByStageId}.`;
    // GitLab#3218: a stage whose output was kept in part says so beside its result, as the report does.
    const outputNote = readinessStageOutputNote(receipt);
    return {
      descriptor: { id: "harvey/readiness/stage" }, level: receipt.status === "passed" ? "note" : "warning",
      message: { text: `Readiness stage ${receipt.stageId}: ${receipt.status}. ${explanation}${outputNote ? ` ${outputNote}` : ""}` },
      properties: { planned, receipt, workspaceIds: delivery.descriptor.workspaces.filter((workspace) => workspace.stageIds.includes(receipt.stageId)).map((workspace) => workspace.id), artifactReferences: delivery.artifactReferences, interpretation: delivery.interpretation },
    };
  });
  // GitLab #1439: a committed link that resolves to nothing is left out of the disposable copy and named here.
  const omissions = delivery.execution.copyOmissions ?? [];
  const omitted = omissions.length ? ` ${omissions.length} committed source link(s) did not resolve and were left out of the disposable copy: ${omissions.map((row) => row.path).join(", ")}.` : "";
  // GitLab#3155: the install's dependency fetch before containment, and whether the install ran on it.
  // 187-S1-1: the prefetch's own record describes the fetch alone; that the install then ran offline is said only from its receipt.
  const prefetch = delivery.execution.dependencyPrefetch;
  const fetched = prefetch ? ` Dependency prefetch (${prefetch.status}): ${readinessDependencyPrefetchSummary(delivery.execution, prefetch.stageId) ?? prefetch.reason}` : "";
  return [...workspaceRows, ...stageRows, {
    descriptor: { id: "harvey/readiness/execution" }, level: delivery.status === "passed" && !omissions.length ? "note" : "warning",
    message: { text: `Readiness execution: ${delivery.status}; cleanup: ${delivery.execution.cleanup.status}.${omitted}${fetched} Process success does not establish target test assertions or a quality score.` },
    properties: { cleanup: delivery.execution.cleanup, ...(omissions.length ? { copyOmissions: omissions } : {}), ...(prefetch ? { dependencyPrefetch: prefetch } : {}), bindings: delivery.bindings, unitsExamined: delivery.unitsExamined, rawPlanExport: delivery.rawPlanExport, interpretation: delivery.interpretation },
  }];
}

function builtBundleNotifications(delivery: ReadinessBuiltBundleDeliveryV1): SarifNotification[] {
  const limits = "Exact retained bytes establish schema and declared bindings only. Execution authenticity, execution authority, provider verification and deployment equivalence are not established; no assertion, quality or whole-M1 coverage upgrade is granted.";
  const reason = delivery.availability === "available"
    ? `Built client assets: ${delivery.coverage.status}; ${delivery.coverage.unitsExamined} file(s) examined within the selected scope.` : delivery.reason;
  const provenance = delivery.availability === "available"
    ? delivery.populations.artifactReferences.map((reference) => `${reference.role} SHA-256 ${reference.sha256}`) : delivery.provenance;
  const falsifier = delivery.availability === "available"
    ? "Repeat the authorized build/capture and pinned scan for every selected asset; retain exact artifact strings, independent pins and complete per-file receipts." : delivery.falsifier;
  const scope: SarifNotification = {
    descriptor: { id: "harvey/built-bundle/scope" },
    level: delivery.availability === "available" && delivery.coverage.status === "assessed" ? "note" : "warning",
    message: { text: `${reason} Provenance: ${provenance.join("; ")}. Falsifier: ${falsifier} ${limits}` },
    properties: { availability: delivery.availability, ...(delivery.availability === "available" ? { coverage: delivery.coverage, bindings: delivery.bindings } : { reasonCode: delivery.reasonCode }), ledger: delivery.ledger, proof: delivery.proof, reason, provenance, falsifier },
  };
  const gaps = delivery.availability === "available" ? delivery.populations.unsupportedOrUnassessed : [delivery];
  const gapRows: SarifNotification[] = gaps.map((gap) => ({
    descriptor: { id: "harvey/built-bundle/gap" }, level: "warning",
    message: { text: `${gap.reason} Provenance: ${gap.provenance.join("; ")}. Falsifier: ${gap.falsifier}` },
    properties: { gap },
  }));
  const attempts: SarifNotification[] = delivery.populations.fileAttempts.filter((attempt) => attempt.status !== "succeeded").map((attempt) => ({
    descriptor: { id: "harvey/built-bundle/gap" }, level: "warning",
    message: { text: `Client asset ${attempt.path}: ${attempt.status} (${attempt.reasonCode}). Provenance: capture ${attempt.captureId}, input SHA-256 ${attempt.inputSha256}; ${attempt.examinedBytes}/${attempt.inputBytes} bytes examined. Falsifier: repeat the pinned per-file scan with a complete input, report and cleanup receipt.` },
    properties: { attempt },
  }));
  return [scope, ...gapRows, ...attempts];
}

function sarifBuiltBundle(opts: SarifOptions): ReadinessBuiltBundleDocumentV1 {
  if (opts.validationContext?.expectedBuiltBundle !== undefined) return assertReadinessBuiltBundlePreservedV1(opts.validationContext.expectedBuiltBundle, opts.builtBundle, opts.readiness);
  if (Object.hasOwn(opts, "builtBundle")) return validateReadinessBuiltBundleDocumentV1(opts.builtBundle, opts.readiness);
  return assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "companion-absent" });
}

function configuredBundleBounds(member: ReadinessBuiltBundleDocumentV1, readiness?: ReadinessDeliveryV1) {
  const source = resolveReadinessBuiltBundleSourceV1(member.source, readiness);
  if (source.availability === "not-assessed") {
    if (member.delivery.availability !== "not-assessed") throw new Error("Invalid built-bundle bounds source");
    return { availability: "not-assessed", reason: member.delivery.reason, provenance: member.delivery.provenance, falsifier: member.delivery.falsifier };
  }
  const assessment = parseReadinessBuiltBundleAssessmentV1(source.artifacts, source.expected);
  const receipts = assessment.captures.flatMap((capture) => capture.scan === null ? [] : [{ captureId: capture.binding.captureId, optionsSha256: capture.scan.scanner.optionsSha256 }]);
  return {
    availability: "available", interpretation: "Configured bounds describe policy, not observed or examined counts, execution success or quality.",
    capture: { outputPolicy: assessment.selection.outputPolicy, limits: assessment.selection.limits },
    scanner: receipts.length ? {
      availability: "available", interpretation: "The owning parser validated each recorded options digest against these exact scanner bounds; this does not prove the scanner ran.",
      receipts, limits: BUILT_BUNDLE_SCAN_LIMITS,
    } : {
      availability: "not-assessed", reason: "No retained scanner options receipt establishes configured scanner bounds.",
      provenance: [`Companion SHA-256 ${source.expected.companionSha256}`],
      falsifier: "Retain a scanner receipt whose options digest passes the owning scanner contract.",
    },
  };
}

const SUPERSEDED_IDENTITY_VERSION = 2;
const SEMANTIC_KEY = `harveySemanticIdentity/v${FINDING_IDENTITY_VERSION}`;
const OCCURRENCE_KEY = `harveyOccurrence/v${FINDING_IDENTITY_VERSION}`;
/** One result whose fingerprints differ between the superseded identity version and the current one. */
type IdentityChange = { location: string } & Record<string, string>;

/** GitLab #3536: what the export prints, under the report's machine-path policy; `baseUri` is the audited tree. */
const forClient = <T>(value: T, opts: Pick<SarifOptions, "baseUri">): T => withholdReportMachinePaths(value, { treeRoots: opts.baseUri ? [opts.baseUri, resolve(opts.baseUri)] : [] }).document;

function findingResults(findings: Finding[], opts: Pick<SarifOptions, "baseUri" | "caseSensitive">) {
  const rules = new Map<string, SarifRule>();
  const nonFileLocations: string[] = [];
  const occurrences = new Map<string, number>();
  const supersededOccurrences = new Map<string, number>();
  const identityChanges: IdentityChange[] = [];

  // Fingerprints are computed from the finding as held; everything printed comes from the client copy `f`.
  const prepared = prepareFindings(findings);
  const printed = forClient({ findings: prepared }, opts).findings;
  const results = prepared.map((held, index) => {
    const f = printed[index]!;
    const notAssessed = notAssessedCwe(f);
    const presentation = coveragePresentation(f.coverageClass);
    const ruleId = notAssessed ? `${ruleIdOf(f)}${presentation.sarif.ruleSuffix}` : ruleIdOf(f);
    const asserted = assertsFinding(f);
    // SARIF 2.1.0 §3.27.9–10 requires level=none for review/informational results.
    const level: SarifLevel = asserted ? LEVEL[f.severity] : "none";
    const semantic = semanticFindingIdentity(held, { root: opts.baseUri, caseSensitive: opts.caseSensitive });
    const occurrence = (occurrences.get(semantic) ?? 0) + 1;
    occurrences.set(semantic, occurrence);
    // GitLab #1471: what version 2 printed for this result, so a consumer holding version-2 fingerprints can carry them over.
    // Computed for every result: a location with no backslash can resolve through a link to a name that holds one.
    const superseded = semanticFindingIdentity(held, { root: opts.baseUri, caseSensitive: opts.caseSensitive, identityVersion: 2 });
    const supersededOccurrence = (supersededOccurrences.get(superseded) ?? 0) + 1;
    supersededOccurrences.set(superseded, supersededOccurrence);
    if (superseded !== semantic || supersededOccurrence !== occurrence) {
      identityChanges.push({
        location: f.location,
        [`harveySemanticIdentity/v${SUPERSEDED_IDENTITY_VERSION}`]: superseded, [`harveyOccurrence/v${SUPERSEDED_IDENTITY_VERSION}`]: `${superseded}:${supersededOccurrence}`,
        [SEMANTIC_KEY]: semantic, [OCCURRENCE_KEY]: `${semantic}:${occurrence}`,
      });
    }
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: notAssessed ? `${presentation.sarif.prefix}: ${f.title}` : f.title },
        ...(f.impact ? { fullDescription: { text: f.impact } } : {}),
        ...(f.fix ? { help: { text: [f.fix, affectedRangeSentence(f)].filter(Boolean).join(" ") } } : {}),
        defaultConfiguration: { level },
        properties: {
          // #975: alongside the human-readable CWE/OWASP strings, emit the machine tag GitHub code
          // scanning and CWE-indexed ASPMs key on — `external/cwe/cwe-89` — so a CWE-tagged finding
          // lands in the right bucket instead of reading as uncategorized.
          // #1417: a not-assessed row's identifiers are re-labelled, never emitted as these tags.
          tags: ruleTags(f, notAssessed),
          "security-severity": asserted ? SECURITY_SEVERITY[f.severity] : "0.0",
          category: f.category,
          ...notAssessed,
        },
      });
    }
    const rule = rules.get(ruleId)!;
    // GitLab #1453: same-taxonomy not-assessed rows share this rule, so its identifiers are the union over
    // every member, not whichever row came first.
    if (notAssessed) {
      const union = (a: string[] | undefined, b: string[]): string[] => [...new Set([...(a ?? []), ...b])];
      rule.properties.harveyNotAssessedCwe = union(rule.properties.harveyNotAssessedCwe, notAssessed.harveyNotAssessedCwe);
      rule.properties.harveyNotAssessedOwasp = union(rule.properties.harveyNotAssessedOwasp, notAssessed.harveyNotAssessedOwasp);
      rule.properties.tags = union(rule.properties.tags, ruleTags(f, notAssessed));
    }
    if (asserted && Number(SECURITY_SEVERITY[f.severity]) > Number(rule.properties["security-severity"])) {
      rule.properties["security-severity"] = SECURITY_SEVERITY[f.severity];
      rule.defaultConfiguration.level = level;
    }

    // A withheld location names no file a reader could open, so the result carries none.
    const parsed = f.location.includes(WITHHELD_PATH) || f.location.includes(WITHHELD_META_TEXT) ? null : parseLocation(f.location);
    if (!parsed) nonFileLocations.push(f.location);
    // A backslash is a literal filename byte under the target-path identity contract (GitLab #1373);
    // rewriting it to "/" would alias `src/a\b.ts` onto `src/a/b.ts`. encodeURIComponent keeps it.
    const path = parsed?.uri;
    const base = opts.baseUri?.replace(/\/+$/, "");
    const relativePath = path && base && path.startsWith(`${base}/`) ? path.slice(base.length + 1) : path;
    // Encode path components, preserving separators, so #, ?, % and spaces stay filename bytes.
    const uri = relativePath?.split("/").map(encodeURIComponent).join("/");

    return {
      ruleId,
      kind: asserted ? "fail" : f.assessment.disposition === "pending-review" ? "review" : "informational",
      level,
      // The location string is repeated in the message so a finding whose location cannot be a
      // file region still says where it is, rather than reading as an unlocated repo-wide alert.
      // GitLab #3157: a coverage row says what its class means, so "not-applicable" never stands alone beside a method note.
      message: { text: `${f.title} — ${f.location}${f.evidence ? `\n\n${f.evidence}` : ""}${f.note ? `\n\nNote: ${f.note}` : ""}\n\nDisposition: ${f.assessment.disposition}. ${f.assessment.reason}${presentation.sentence && isCoverageRow(f) ? ` ${presentation.sentence}` : ""}` },
      ...(parsed
        ? {
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: uri! },
                ...(parsed.startLine
                  ? { region: { startLine: parsed.startLine, ...(parsed.startColumn ? { startColumn: parsed.startColumn } : {}), ...(parsed.endLine ? { endLine: parsed.endLine } : {}), ...(f.sourceSnippet ? { snippet: { text: f.sourceSnippet.lines[f.sourceSnippet.highlight - f.sourceSnippet.startLine] ?? "" } } : {}) } }
                  : {}),
              },
            }],
          }
        : {}),
      // GitLab #1708: the taint path as a SARIF code flow, one thread-flow location per step, in order.
      ...(parsed && f.taintTrace
        ? {
            codeFlows: [{
              threadFlows: [{
                locations: [
                  { step: "source", ...f.taintTrace.source },
                  ...f.taintTrace.intermediates.map((entry) => ({ step: "intermediate", ...entry })),
                  { step: "sink", ...f.taintTrace.sink },
                ].map(({ step, line, text }) => ({
                  location: {
                    physicalLocation: { artifactLocation: { uri: uri! }, region: { startLine: line, snippet: { text } } },
                    message: { text: `${step}: ${text}` },
                  },
                })),
              }],
            }],
          }
        : {}),
      partialFingerprints: {
        [SEMANTIC_KEY]: semantic,
        [OCCURRENCE_KEY]: `${semantic}:${occurrence}`,
      },
      properties: {
        harveyId: f.id,
        severity: f.severity,
        confidence: f.confidence,
        assessment: f.assessment,
        origin: f.origin,
        location: f.location,
        // Rules are shared by taxonomy, but impact and remediation describe this occurrence.
        // Keeping them here prevents the first result for a rule from overwriting later guidance.
        ...(f.impact ? { impact: f.impact } : {}),
        ...(f.fix ? { fix: f.fix } : {}),
        ...(f.dependencyRangeEvidence ? { dependencyRangeEvidence: f.dependencyRangeEvidence } : {}),
        ...(f.dependencyMetadataEvidence ? { dependencyMetadataEvidence: f.dependencyMetadataEvidence } : {}),
        ...(f.dependencyReviewQueue ? { dependencyReviewQueue: f.dependencyReviewQueue } : {}),
        ...(f.note ? { note: f.note } : {}),
        ...(f.precisionTier ? { precisionTier: f.precisionTier } : {}),
        ...(f.baselineStatus ? { baselineStatus: f.baselineStatus } : {}),
        ...(f.baselineReason ? { baselineReason: f.baselineReason } : {}),
        ...(f.exploitabilityVerified ? { exploitabilityVerified: true } : {}),
        // #874: reachability ordering travels with the export, so an ASPM ingesting Harvey's CVEs
        // can sort them the way the report does instead of receiving a flat list.
        ...(f.reachability ? { reachability: f.reachability.status, reachabilityJustification: f.reachability.justification } : {}),
        ...notAssessed,
      },
    };
  });

  return { rules: [...rules.values()], nonFileLocations, results, identityChanges };
}

const jsonValue = (value: unknown): unknown => JSON.parse(JSON.stringify(value));
const record = (value: unknown): Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};

/** Reconcile the actual serialized artifact with the original held by its producer/importer. */
export function reconcileBuiltBundleSarif(
  original: ReadinessBuiltBundleDocumentV1,
  readiness: ReadinessDeliveryV1 | undefined,
  findings: Finding[],
  serializedLog: unknown,
  opts: Pick<SarifOptions, "baseUri" | "caseSensitive"> = {},
): { ok: boolean; errors: string[] } {
  const member = validateReadinessBuiltBundleDocumentV1(original, readiness);
  const expectedReadiness = validateReadinessDeliveryV1(readiness ?? createReadinessDisclosureV1("readiness-field-absent"));
  const associations = reconcileReadinessBuiltBundleFindingsV1(member, findings, readiness);
  const errors: string[] = [];
  const runs = record(serializedLog).runs;
  const run = record(Array.isArray(runs) ? runs[0] : undefined);
  if (!Array.isArray(runs) || runs.length !== 1) errors.push("built bundle: missing or duplicated SARIF run");
  const properties = record(run.properties);
  try {
    assertReadinessBuiltBundlePreservedV1(member, { delivery: properties.harveyBuiltBundle, source: properties.harveyBuiltBundleSource }, properties.harveyReadiness as ReadinessDeliveryV1);
    if (!isDeepStrictEqual(properties.harveyReadiness, jsonValue(expectedReadiness))) throw new Error("paired readiness changed");
  } catch { errors.push("built bundle: emitted delivery, retained source or paired readiness differs from the original"); }
  if (!isDeepStrictEqual(properties.harveyBuiltBundleConfiguredBounds, jsonValue(configuredBundleBounds(member, readiness)))) errors.push("built bundle: emitted configured bounds differ from the original resolved source");
  const invocations = run.invocations;
  const invocation = record(Array.isArray(invocations) ? invocations[0] : undefined);
  const notifications = invocation.toolExecutionNotifications;
  const bundleNotifications = Array.isArray(notifications) ? notifications.filter((item) => String(record(record(item).descriptor).id).startsWith("harvey/built-bundle/")) : [];
  if (!Array.isArray(invocations) || invocations.length !== 1 || !isDeepStrictEqual(bundleNotifications, jsonValue(builtBundleNotifications(member.delivery)))) errors.push("built bundle: emitted scope/gap notifications changed or missing");
  const expected = findingResults(findings, opts);
  const results: object[] = expected.results;
  for (const { findingIndex, ...association } of associations) {
    const result = expected.results[findingIndex]!;
    results[findingIndex] = { ...result, properties: { ...result.properties, harveyBuiltBundleCandidate: association } };
  }
  if (!isDeepStrictEqual(run.results, jsonValue(results))) errors.push("built bundle: actual normal finding results changed, missing or duplicated");
  const prepared = forClient({ findings: prepareFindings(findings) }, opts).findings;
  for (const { findingIndex } of associations) {
    const finding = prepared[findingIndex]!;
    const result = record(Array.isArray(run.results) ? run.results[findingIndex] : undefined);
    const actual = record(result.properties);
    const paragraphs = record(result.message).text;
    const expectedParagraphs = [`${finding.title} — ${finding.location}`, finding.evidence,
      ...(finding.note ? [`Note: ${finding.note}`] : []), `Disposition: ${finding.assessment.disposition}. ${finding.assessment.reason}`];
    // Original observation checks stay separate from the result-rendering helper.
    if (typeof paragraphs !== "string" || !isDeepStrictEqual(paragraphs.split("\n\n"), expectedParagraphs)
      || ["severity", "confidence", "location", "impact", "fix"].some((key) => actual[key] !== finding[key as keyof Finding])
      || actual.harveyId !== finding.id) errors.push(`${finding.id}: original candidate observation is missing from the normal SARIF result`);
  }
  if (!isDeepStrictEqual(record(record(run.tool).driver).rules, jsonValue(expected.rules))) errors.push("built bundle: normal finding rule metadata changed");
  return { ok: errors.length === 0, errors };
}

export function toSarif(findings: Finding[], coverage: CoverageInput, opts: SarifOptions = {}): object {
  const builtBundle = sarifBuiltBundle(opts);
  const associations = reconcileReadinessBuiltBundleFindingsV1(builtBundle, findings, opts.readiness);
  const mapped = findingResults(findings, opts);
  const { rules, nonFileLocations, identityChanges } = mapped;
  const results: object[] = mapped.results;
  for (const { findingIndex, ...association } of associations) {
    const result = mapped.results[findingIndex]!;
    results[findingIndex] = { ...result, properties: { ...result.properties, harveyBuiltBundleCandidate: association } };
  }

  const readiness = validateReadinessDeliveryV1(opts.readiness === undefined ? createReadinessDisclosureV1("readiness-field-absent") : opts.readiness);
  const sections = forClient({ coverage, auditContext: opts.auditContext, baseline: opts.baseline, conservation: opts.conservation, readinessDiff: opts.readinessDiff === undefined ? undefined : validateReadinessDiffV1(opts.readinessDiff, readiness) }, opts);
  const notifications = [...coverageNotifications(sections.coverage), ...readinessNotifications(readiness), ...builtBundleNotifications(builtBundle.delivery)];
  if (nonFileLocations.length > 0) {
    notifications.push({
      descriptor: { id: "harvey/location/non-file" },
      level: "warning",
      message: {
        text: `${nonFileLocations.length} finding(s) have a location that is not a file region ` +
          `(e.g. ${[...new Set(nonFileLocations)].slice(0, 3).join(", ")}). They are exported as results with no ` +
          "physicalLocation; their location is in the result message and in properties.location.",
      },
    });
  }

  const log = {
    $schema: SCHEMA,
    version: SARIF_VERSION,
    runs: [{
      tool: {
        driver: {
          name: "Harvey",
          informationUri: "https://github.com/jharvieux/Harvey",
          ...(opts.toolVersion ? { version: opts.toolVersion } : {}),
          rules,
          notifications: NOTIFICATION_DESCRIPTORS,
        },
      },
      invocations: [{
        // See the header: true even with gaps. The gaps are the notifications below.
        executionSuccessful: true,
        toolExecutionNotifications: notifications,
      }],
      results,
      properties: {
        ...("coverage" in sections.coverage ? { harveyCoverage: sections.coverage.coverage } : { harveyCoverageAbsent: sections.coverage.coverageAbsent }),
        harveyPopulations: populationSummary(findings),
        harveyReadiness: readiness,
        harveyBuiltBundle: builtBundle.delivery,
        harveyBuiltBundleSource: builtBundle.source,
        harveyBuiltBundleConfiguredBounds: configuredBundleBounds(builtBundle, readiness),
        ...(opts.readinessDiff !== undefined ? { harveyReadinessDiff: sections.readinessDiff } : {}),
        harveyIdentitySchema: `semantic-occurrence/v${FINDING_IDENTITY_VERSION}`,
        // GitLab #1471: the map from the version-2 fingerprints to these. A result it does not list has the same values under both.
        harveyIdentityMigrationMap: {
          from: `semantic-occurrence/v${SUPERSEDED_IDENTITY_VERSION}`,
          to: `semantic-occurrence/v${FINDING_IDENTITY_VERSION}`,
          rule: "Version 2 read a backslash in a file path as a folder separator, so a file named with a backslash shared a fingerprint with the file at the path the rewrite gave. Version 3 reads a backslash as part of the file name unless the path or its root is a Windows drive or UNC path. Every result not listed under `changed` has the same semantic and occurrence values under both versions.",
          changed: identityChanges,
        },
        harveyIdentityMigration: "Legacy taxonomy/location fingerprints require explicit reviewed mapping; identity changes are not source regressions or resolutions.",
        ...(sections.auditContext ? { harveyAuditContext: sections.auditContext } : {}),
        ...(sections.baseline ? { harveyBaseline: sections.baseline } : {}),
        ...(sections.conservation ? { harveyConservation: sections.conservation } : {}),
      },
    }],
  };
  const check = reconcileBuiltBundleSarif(builtBundle, readiness, findings, jsonValue(log), opts);
  if (!check.ok) throw new Error(`Invalid emitted built-bundle SARIF: ${check.errors.join("; ")}`);
  return log;
}
