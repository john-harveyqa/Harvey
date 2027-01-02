// Two client-facing report sections that carry rules worth testing on their own, split out of
// render.mjs so they can be unit-tested without launching Chromium (same pattern, and the same
// reason, as rollup.mjs — see src/report-sections.test.ts).
//
//   1. §3b Test quality & intent (M8)   — #1045
//   2. §0 Limitations & liability        — #1048
//   3. The cover's tenant-isolation pill  — #1067
//
// Plain .mjs (not src/*.ts) because render.mjs consumes it directly at render time; TS callers get
// types from sections.d.mts.

import { createHash } from "node:crypto";
import { loadTs } from "./load-ts.mjs";
import { findingAnchor, findingIdAttribute } from "./navigation.mjs";
import { tenantIsolationCover } from "./tenant-isolation.mjs";
import { shortTenantScope } from "./tenant-scoping.mjs";
import { COVERAGE_PRESENTATIONS, coveragePresentation } from "../src/coverage-presentation.mjs";

// The shipping renderer is plain Node. Load the owning TS contracts through the
// installed public loader API instead of maintaining another readiness validator.
const { printedNames, redactedPath, runPrinted } = await loadTs("../src/scan/evidence-label.ts", import.meta.url);
const { withholdReportMachinePaths } = await loadTs("../src/machine-paths.ts", import.meta.url);
const { createReadinessDisclosureV1, validateReadinessDeliveryV1 } = await loadTs("../src/audit-readiness-delivery.ts", import.meta.url);
const { READINESS_POPULATIONS, readinessConservationLedger } = await loadTs("../src/readiness-conservation.ts", import.meta.url);
const { readinessDependencyPrefetchSummary, readinessStageOutputNote } = await loadTs("../src/audit-readiness-receipts.ts", import.meta.url);
const { validateReadinessDiffV1 } = await loadTs("../src/audit-diff.ts", import.meta.url);
const { BUILT_BUNDLE_POPULATION_NAMES, validateReadinessBuiltBundleDeliveryV1 } = await loadTs("../src/audit-built-bundle-delivery.ts", import.meta.url);
const { assembleReadinessBuiltBundleDocumentV1, resolveReadinessBuiltBundleSourceV1, validateReadinessBuiltBundleDocumentV1 } = await loadTs("../src/audit-built-bundle-evidence.ts", import.meta.url);
const { parseReadinessBuiltBundleAssessmentV1 } = await loadTs("../src/audit-readiness-bundles.ts", import.meta.url);
const { BUILT_BUNDLE_SCAN_LIMITS } = await loadTs("../src/scan/built-bundle-secrets.ts", import.meta.url);
const { JOURNEY_QUALITY_OWNERSHIP, validateJourneyCoverageV1 } = await loadTs("../src/journey-grade-schema.ts", import.meta.url);
const { effectivenessClientRow, effectivenessClientSource, effectivenessCellText, effectivenessUnscoredText, effectivenessWithheldText, EFFECTIVENESS_CELL_LABEL, EFFECTIVENESS_MODULES, EFFECTIVENESS_TIERS, buildEffectivenessSection, effectivenessHeadline, effectivenessJson, effectivenessLedger, effectivenessModuleTitle, validateEffectivenessSectionV1 } = await loadTs("../src/effectiveness-report.ts", import.meta.url);
const { JOURNEY_CANDIDATE_ROW_CAP, JOURNEY_COVERAGE_POPULATIONS, journeyCoverageJson, journeyCoverageLedger, journeyCoveragePopulations, journeyCoverageUnit, planJourneyCoverageDelivery } = await loadTs("../src/journey-coverage-delivery.ts", import.meta.url);

// GitLab#4095: the labels of src/ tables that a page prints as written, without the name step, and that a tree listing can
// record as a name. The check over the finished page reads them as Harvey's own words. A table in this folder needs no entry
// (the check reads the folder), and nor does a lowercase word such as a tier or a cell state (redactedPath keeps it). A coverage
// group is listed because a held value of two words is recorded, and its id form is the group.
export const PAGE_LABELS = Object.freeze([...COVERAGE_PRESENTATIONS.flatMap((presentation) => [presentation.label, presentation.group]), ...BUILT_BUNDLE_POPULATION_NAMES]);

// GitLab#4095: the document's recorded names, while a section that prints client text of its own is built. Each text takes
// the name step before it is escaped.
let listedNames = [];
let listedText = (text) => text;
export function printingNames(maskedNames, render) {
  const held = [listedNames, listedText];
  listedNames = maskedNames ?? [];
  listedText = printedNames([], listedNames).listed;
  try { return render(); } finally { [listedNames, listedText] = held; }
}
// A section's own check reads displayed values back against the evidence, so it reads the section as it prints with no name
// recorded, after the page was found to hold exactly the section as it prints with them.
function asRecorded(html, maskedNames, render) {
  if (!maskedNames?.length) return html;
  const shown = printingNames(maskedNames, render);
  const plain = render();
  return shown && shown !== plain ? html.replace(shown, () => plain) : html;
}

export const esc = (s) => listedText(String(s ?? "")).replace(/[&<>]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[m]);
// A value inside a double-quoted attribute: a quote in it would end the attribute.
export const escAttr = (s) => esc(s).replace(/"/g, "&quot;");

const readinessAttr = (value) => esc(value).replace(/"/g, "&quot;").replace(/'/g, "&#39;");
// The apostrophe entity is decoded first: decoding the ampersand entity first would turn escaped text that merely spells the apostrophe entity into a real apostrophe.
const readinessText = (value) => value.replace(/&#39;/g, "'").replace(/&(amp|lt|gt|quot);/g, (_, entity) => ({ amp: "&", lt: "<", gt: ">", quot: '"' })[entity]);
const readinessStatus = (status) => ({ passed: "Passed", failed: "Failed", "not-assessed": "Not assessed" })[status];
// GitLab #1660: a document with no readiness field is neither a known fresh run nor a known import, so it
// gets the neutral code. "not-requested" belongs to run-audit's own explicit record, and the "imported
// historical evidence" wording to a delivery a replay marked that way.
const readinessInput = (input) => input === undefined ? createReadinessDisclosureV1("readiness-field-absent") : validateReadinessDeliveryV1(input);

/** One client-legible sentence group for a tier that was not assessed: reason, provenance, falsifier. */
const notAssessedText = (subject, { reason, provenance, falsifier }) => `${subject} was not assessed. ${reason} Provenance: ${provenance.join("; ")}. What would change this: ${falsifier}`;

function canonicalReadiness(value) {
  if (Array.isArray(value)) return value.map(canonicalReadiness);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, nested]) => [key, canonicalReadiness(nested)]));
  return value;
}
const readinessJson = (value) => JSON.stringify(canonicalReadiness(value));
const readinessHash = (value) => createHash("sha256").update(readinessJson(value), "utf8").digest("hex");

function readinessLeaves(value, path = []) {
  if (value !== null && typeof value === "object" && Object.keys(value).length) {
    return Object.entries(value).flatMap(([key, nested]) => readinessLeaves(nested, [...path, Array.isArray(value) ? Number(key) : key]));
  }
  return [{ path, value, type: value === null ? "null" : Array.isArray(value) ? "array" : typeof value }];
}

/** Each machine marker identifies the visible value beside its human-readable label. */
function readinessFields(value, prefix = "readiness") {
  return readinessLeaves(value).map(({ path, value: leaf, type }) => {
    const label = path.map((part) => typeof part === "number" ? `[${part + 1}]` : part.replace(/([a-z])([A-Z])/g, "$1 $2")).join(" / ");
    const text = type === "string" ? leaf : JSON.stringify(leaf);
    return `<div class="readiness-field"><dt>${esc(label || "Value")}</dt><dd><span data-${prefix}-field="${readinessAttr(JSON.stringify(path))}" data-${prefix}-type="${type}">${esc(text)}</span></dd></div>`;
  }).join("");
}

function readinessMetadata(delivery) {
  if (delivery.state !== "available") return delivery;
  const metadata = { ...delivery, descriptor: { ...delivery.descriptor }, execution: { ...delivery.execution } };
  for (const key of ["artifacts", "artifactReferences", "populations", "conservation"]) delete metadata[key];
  delete metadata.descriptor.workspaces;
  delete metadata.descriptor.stages;
  delete metadata.execution.stages;
  return metadata;
}

/**
 * GitLab#3155: an install's summary says where its packages came from, and that it ran offline only when its receipt shows it ran.
 * GitLab#3218: a stage whose output was kept in part says so beside its result.
 */
function readinessEdgeSummary(stage, receipt, deliveryExecution) {
  const prefetch = deliveryExecution ? readinessDependencyPrefetchSummary(deliveryExecution, receipt.stageId) : null;
  const execution = receipt.execution;
  const outputNote = readinessStageOutputNote(receipt);
  const reason = receipt.status !== "passed" ? receipt.diagnostic.reason
    : execution.kind === "install-lifecycle" ? stage.reason
      : `Recorded process state ${execution.process.state}; exit code ${execution.process.exit.code}, close code ${execution.process.close.code}. This is a process outcome; target test assertions were not measured.`;
  return {
    status: receipt.status, reason,
    ...(receipt.status !== "passed" ? { reasonCode: receipt.diagnostic.reasonCode, provenance: receipt.diagnostic.provenance, falsifier: receipt.diagnostic.falsifier } : {}),
    ...(receipt.status === "not-assessed" ? { blockedByStageIds: receipt.blockedByStageIds } : {}),
    ...(execution.kind === "install-lifecycle" ? { fulfilledByStageId: execution.fulfilledByStageId, falsifier: stage.falsifier } : {}),
    ...(prefetch ? { dependencyPrefetch: prefetch } : {}),
    ...(outputNote ? { outputNote } : {}),
    receiptReference: `receipt:${receipt.stageId}:1`,
  };
}

function readinessUnitRow(population, id, title, value, summary) {
  return `<article data-readiness-population="${population}" data-readiness-id="${readinessAttr(id)}"><h4>${esc(title)}</h4>${summary ? `<dl data-readiness-summary>${readinessFields(summary)}</dl>` : ""}<dl data-readiness-unit>${readinessFields(value)}</dl></article>`;
}

/** Preserve every unique unit and every workspace edge; shared install is one receipt. */
export function readinessSection(input) {
  const delivery = readinessInput(input);
  if (delivery.state !== "available") return `<section class="readiness" data-readiness-version="1"><h2>Audit Readiness</h2><p data-readiness-not-assessed>${esc(notAssessedText("Audit Readiness", delivery))}</p></section>`;
  const metadata = `<article data-readiness-metadata><h3>Source, execution bounds and declared export decisions</h3><dl data-readiness-unit>${readinessFields(readinessMetadata(delivery))}</dl></article>`;
  const intro = `<h2>Audit Readiness</h2><p>Stage evidence is separate from the audit modules. A passed process does not establish target test assertion counts. Imported artifacts establish schema and declared bindings; execution authenticity and execution authority are not established by this report. Raw plan export is the producer's declared decision.</p>`;
  const stages = new Map(delivery.descriptor.stages.map((stage) => [stage.id, stage]));
  const receipts = new Map(delivery.execution.stages.map((receipt) => [receipt.stageId, receipt]));
  const workspaces = delivery.descriptor.workspaces.map((workspace) => {
    const workspaceRow = readinessUnitRow("workspaces", workspace.id, `Workspace: ${workspace.name ?? workspace.dir}`, workspace);
    const edges = workspace.stageIds.map((stageId) => {
      const receipt = receipts.get(stageId);
      const stage = stages.get(stageId);
      return readinessUnitRow("workspaceStageEdges", JSON.stringify([workspace.id, stageId]), `${workspace.id} / ${stage.kind}: ${readinessStatus(receipt.status)}`, { workspaceId: workspace.id, stageId }, readinessEdgeSummary(stage, receipt, delivery.execution));
    }).join("");
    return `<div class="readiness-workspace">${workspaceRow}${edges}</div>`;
  }).join("");
  const stageRows = delivery.descriptor.stages.map((stage) => readinessUnitRow("stages", stage.id, `Stage plan: ${stage.id}`, stage)).join("");
  const receiptRows = delivery.execution.stages.map((receipt) => readinessUnitRow("receiptOccurrences", `receipt:${receipt.stageId}:1`, `Receipt: ${receipt.stageId} - ${readinessStatus(receipt.status)}`, receipt)).join("");
  const artifacts = delivery.artifactReferences.map((reference) => readinessUnitRow("artifactReferences", reference.id, `Artifact reference: ${reference.id}`, reference)).join("");
  // This declared accounting is checked against actual rendered rows by buildHtml.
  const accounting = readinessConservationLedger(delivery.populations, delivery.populations);
  return `<section class="readiness" data-readiness-version="1">${intro}
    <p>Workspace references to shared installation are listed individually. The installation plan and its receipt are each counted once. Every evidence detail below is included in the PDF.</p>
    ${workspaces}
    <details open class="readiness-details"><summary>Unique stage plans and receipts</summary>${stageRows}${receiptRows}</details>
    <details open class="readiness-details"><summary>Provenance, cleanup and evidence bounds</summary>${metadata}${artifacts}</details>
    <article data-readiness-accounting><h3>Readiness delivery accounting</h3><p>Produced units equal delivered units plus explicitly accounted-for units in each separate population.</p><dl data-readiness-unit>${readinessFields(accounting)}</dl></article>
  </section>`;
}

/** Reconstruct only displayed leaf values. No embedded source JSON or declared row digest is trusted. */
function readReadinessFields(region, errors, label, prefix = "readiness") {
  const root = { children: new Map() };
  let matched = 0;
  const tokens = new RegExp(`<span data-${prefix}-field="([^"]*)" data-${prefix}-type="(string|number|boolean|null|array|object)">([^<]*)<\\/span>`, "g");
  for (const match of region.matchAll(tokens)) {
    matched++;
    try {
      const path = JSON.parse(readinessText(match[1]));
      if (!Array.isArray(path) || path.some((key) => typeof key !== "string" && !(Number.isSafeInteger(key) && key >= 0))) throw new Error("invalid field path");
      const text = readinessText(match[3]);
      const value = match[2] === "string" ? text : JSON.parse(text);
      const type = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
      if (type !== match[2] || (value !== null && typeof value === "object" && Object.keys(value).length)) throw new Error("invalid field value");
      let node = root;
      for (const key of path) {
        if (Object.hasOwn(node, "value")) throw new Error("overlapping field path");
        const identity = JSON.stringify(key);
        if (!node.children.has(identity)) node.children.set(identity, { key, children: new Map() });
        node = node.children.get(identity);
      }
      if (Object.hasOwn(node, "value") || node.children.size) throw new Error("duplicate or overlapping field");
      node.value = value;
    } catch { errors.push(`${label}: malformed or duplicated visible field`); }
  }
  if (!matched || matched !== (region.match(new RegExp(`<span\\b[^>]*\\bdata-${prefix}-field=`, "g")) ?? []).length) errors.push(`${label}: missing or malformed visible fields`);
  function materialize(node) {
    if (Object.hasOwn(node, "value")) return node.value;
    const children = [...node.children.values()];
    if (children.every((child) => typeof child.key === "string")) return Object.fromEntries(children.map((child) => [child.key, materialize(child)]));
    if (children.some((child) => typeof child.key !== "number")) throw new Error("mixed container");
    children.sort((a, b) => a.key - b.key);
    if (children.some((child, index) => child.key !== index)) throw new Error("missing array value");
    return children.map(materialize);
  }
  try { return materialize(root); } catch { errors.push(`${label}: incomplete visible structure`); return null; }
}

function readinessRegion(region, attribute, errors, label, prefix = "readiness") {
  const blocks = [...region.matchAll(new RegExp(`<dl ${attribute}>([\\s\\S]*?)<\\/dl>`, "g"))];
  if (blocks.length !== 1) { errors.push(`${label}: missing or duplicated ${attribute}`); return null; }
  return readReadinessFields(blocks[0][1], errors, label, prefix);
}

/** Independent last-seam comparison of the emitted HTML with validated produced evidence. */
export function reconcileReadinessHtml(input, page, maskedNames) {
  const html = asRecorded(page, maskedNames, () => readinessSection(input));
  const delivery = readinessInput(input);
  const errors = [];
  const sections = [...html.matchAll(/<section class="readiness" data-readiness-version="1">([\s\S]*?)<\/section>/g)];
  if (sections.length !== 1) errors.push("readiness: missing or duplicated section");
  if (delivery.state !== "available") {
    // The not-assessed disclosure is one sentence group, so the whole section must be exactly it.
    if (sections[0] && sections[0][0] !== readinessSection(delivery)) errors.push("readiness: the not-assessed reason, provenance or falsifier did not reach the section");
    if (/<[^>]*\bdata-readiness-(?:population=|accounting\b|metadata\b)/.test(html)) errors.push("readiness: unavailable evidence cannot claim examined populations");
    return { ok: errors.length === 0, ledger: null, errors };
  }
  const body = sections[0]?.[1] ?? "";
  const metadata = [...body.matchAll(/<article data-readiness-metadata>([\s\S]*?)<\/article>/g)];
  if (metadata.length !== 1 || (html.match(/<article data-readiness-metadata>/g) ?? []).length !== 1) errors.push("readiness metadata: missing or duplicated region");
  const actualMetadata = readinessRegion(metadata[0]?.[1] ?? "", "data-readiness-unit", errors, "readiness metadata");
  const actual = Object.fromEntries(READINESS_POPULATIONS.map((population) => [population, []]));
  const values = Object.fromEntries(READINESS_POPULATIONS.map((population) => [population, []]));
  const stages = new Map(delivery.state === "available" ? delivery.descriptor.stages.map((stage) => [stage.id, stage]) : []);
  const receipts = new Map(delivery.state === "available" ? delivery.execution.stages.map((receipt) => [receipt.stageId, receipt]) : []);
  let matched = 0;
  for (const row of body.matchAll(/<article data-readiness-population="([^"]*)" data-readiness-id="([^"]*)">([\s\S]*?)<\/article>/g)) {
    matched++;
    const population = row[1];
    const id = readinessText(row[2]);
    const label = `${population} ${id}`;
    if (!READINESS_POPULATIONS.includes(population)) { errors.push(`${label}: unknown population`); continue; }
    const value = readinessRegion(row[3], "data-readiness-unit", errors, label);
    actual[population].push({ id, sha256: readinessHash(value) });
    values[population].push(value);
    if (population === "workspaceStageEdges") {
      const stage = stages.get(value?.stageId);
      const receipt = receipts.get(value?.stageId);
      const summary = readinessRegion(row[3], "data-readiness-summary", errors, label);
      if (!stage || !receipt || readinessJson(summary) !== readinessJson(readinessEdgeSummary(stage, receipt, delivery.execution))) errors.push(`${label}: status, original reason, blocker, falsifier or receipt reference changed`);
      if (receipt?.status !== "passed" && receipt && (summary?.reason !== receipt.diagnostic.reason || summary?.falsifier !== receipt.diagnostic.falsifier || readinessJson(summary?.provenance) !== readinessJson(receipt.diagnostic.provenance))) errors.push(`${label}: original diagnostic did not reach the workspace edge`);
      if (receipt?.execution.kind === "install-lifecycle" && (summary?.reason !== stage?.reason || summary?.falsifier !== stage?.falsifier)) errors.push(`${label}: original lifecycle explanation did not reach the workspace edge`);
      const statusLabel = receipt?.status === "passed" ? "Passed" : receipt?.status === "failed" ? "Failed" : "Not assessed";
      if (stage && receipt && !row[3].startsWith(`<h4>${esc(value.workspaceId)} / ${esc(stage.kind)}: ${statusLabel}</h4>`)) errors.push(`${label}: visible workspace/stage status heading changed`);
    }
  }
  // Feed the displayed objects back to the owning validator. Reusing the rendering
  // projection as its own expectation could otherwise hide a dropped metadata field.
  try {
    const reconstructed = delivery.state === "available" ? {
      ...actualMetadata,
      descriptor: { ...actualMetadata?.descriptor, workspaces: values.workspaces, stages: values.stages },
      execution: { ...actualMetadata?.execution, stages: values.receiptOccurrences },
      artifactReferences: values.artifactReferences,
      artifacts: delivery.artifacts, populations: delivery.populations, conservation: delivery.conservation,
    } : actualMetadata;
    const validated = validateReadinessDeliveryV1(reconstructed, delivery.state === "available" ? delivery.bindings : undefined);
    if (readinessJson(validated) !== readinessJson(delivery)) throw new Error("producer declaration changed");
  } catch { errors.push("readiness metadata or unit content: original source, reason, cleanup, units or interpretation changed"); }
  if (matched !== (html.match(/<article\b[^>]*\bdata-readiness-population=/g) ?? []).length) errors.push("readiness: malformed or out-of-section population row");
  const empty = Object.fromEntries(READINESS_POPULATIONS.map((population) => [population, []]));
  const ledger = readinessConservationLedger(delivery.state === "available" ? delivery.populations : empty, actual);
  errors.push(...ledger.errors);
  const accounting = [...body.matchAll(/<article data-readiness-accounting>([\s\S]*?)<\/article>/g)];
  if (delivery.state === "available") {
    if (accounting.length !== 1 || (html.match(/<article data-readiness-accounting>/g) ?? []).length !== 1 || readinessJson(readinessRegion(accounting[0]?.[1] ?? "", "data-readiness-unit", errors, "readiness accounting")) !== readinessJson(ledger)) errors.push("readiness accounting: declared totals differ from the actual rendered populations");
  } else if ((html.match(/<article data-readiness-accounting>/g) ?? []).length) errors.push("readiness: unavailable evidence cannot claim examined populations");
  return { ok: errors.length === 0, ledger: delivery.state === "available" ? ledger : null, errors };
}

const BUILT_BUNDLE_LIMITS = "This companion describes only the selected built client assets and their recorded file attempts. Candidate observations appear once in the normal findings. Exact retained bytes establish schema and declared bindings only; execution authenticity, execution authority, provider verification and deployment equivalence are not established. This evidence grants no assertion, quality score or whole-M1 coverage upgrade.";
const bundleLabel = (name) => name.replace(/([a-z])([A-Z])/g, "$1 $2");
const bundleInput = (input, readiness) => input === undefined
  ? assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "companion-absent" })
  : validateReadinessBuiltBundleDocumentV1(input, readiness);

function configuredBundleBounds(member, readiness) {
  const source = resolveReadinessBuiltBundleSourceV1(member.source, readiness);
  if (source.availability === "not-assessed") return { availability: "not-assessed", reason: member.delivery.reason, provenance: member.delivery.provenance, falsifier: member.delivery.falsifier };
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

/** All public values are visible; retained companion/readiness JSON is never embedded here. */
export function builtBundleSection(input, readiness) {
  const member = bundleInput(input, readiness);
  const { delivery } = member;
  if (delivery.availability === "not-assessed") return `<section class="readiness built-bundle" data-built-bundle-version="1"><h2>Built client assets</h2><p data-built-bundle-not-assessed>${esc(notAssessedText("Built client asset evidence", delivery))}</p></section>`;
  const { populations, ledger, ...metadata } = delivery;
  const rows = BUILT_BUNDLE_POPULATION_NAMES.map((population) => `<details open data-built-bundle-group="${population}"><summary>${esc(bundleLabel(population))} (<span data-built-bundle-count>${populations[population].length}</span>)</summary>${populations[population].map((value, index) => `<article data-built-bundle-population="${population}" data-built-bundle-index="${index}"><h4>${esc(bundleLabel(population))} ${index + 1}</h4><dl data-built-bundle-unit>${readinessFields(value, "built-bundle")}</dl></article>`).join("")}</details>`).join("");
  const bounds = `<article data-built-bundle-bounds><h3>Configured bounds (not examined counts)</h3><dl data-built-bundle-unit>${readinessFields(configuredBundleBounds(member, readiness), "built-bundle")}</dl></article>`;
  return `<section class="readiness built-bundle" data-built-bundle-version="1"><h2>Built client assets</h2><p data-built-bundle-limits>${esc(BUILT_BUNDLE_LIMITS)}</p><article data-built-bundle-metadata><h3>Scope, declared bindings and evidence limits</h3><dl data-built-bundle-unit>${readinessFields(metadata, "built-bundle")}</dl></article>${bounds}${rows}<article data-built-bundle-accounting><h3>Built client asset delivery accounting</h3><dl data-built-bundle-unit>${readinessFields(ledger, "built-bundle")}</dl></article></section>`;
}

/** Validate displayed leaves against the original resolved source, never display-carried pins. */
export function reconcileBuiltBundleHtml(original, readiness, page, maskedNames) {
  const html = asRecorded(page, maskedNames, () => builtBundleSection(original, readiness));
  const member = bundleInput(original, readiness);
  const source = resolveReadinessBuiltBundleSourceV1(member.source, readiness);
  const errors = [];
  const sections = [...html.matchAll(/<section class="readiness built-bundle" data-built-bundle-version="1">([\s\S]*?)<\/section>/g)];
  if (sections.length !== 1) errors.push("built bundle: missing or duplicated section");
  const section = sections[0]?.[0] ?? "";
  const body = sections[0]?.[1] ?? "";
  if (/<[^>]*\bdata-built-bundle-/.test(html.replace(section, ""))) errors.push("built bundle: malformed or out-of-section evidence");
  if (member.delivery.availability === "not-assessed") {
    if (section !== builtBundleSection(member, readiness)) errors.push("built bundle: the not-assessed reason, provenance or falsifier did not reach the section");
    const empty = BUILT_BUNDLE_POPULATION_NAMES.map((population) => ({ population, produced: 0, delivered: 0, unaccounted: 0 }));
    return { ok: errors.length === 0, ledger: empty, errors };
  }
  const metadata = [...body.matchAll(/<article data-built-bundle-metadata>([\s\S]*?)<\/article>/g)];
  if (metadata.length !== 1) errors.push("built bundle: missing or duplicated metadata");
  const actualMetadata = readinessRegion(metadata[0]?.[1] ?? "", "data-built-bundle-unit", errors, "built bundle metadata", "built-bundle");
  const bounds = [...body.matchAll(/<article data-built-bundle-bounds>([\s\S]*?)<\/article>/g)];
  if (bounds.length !== 1 || readinessJson(readinessRegion(bounds[0]?.[1] ?? "", "data-built-bundle-unit", errors, "built bundle configured bounds", "built-bundle")) !== readinessJson(configuredBundleBounds(member, readiness))) errors.push("built bundle: visible configured bounds differ from the original resolved source");
  const populations = Object.fromEntries(BUILT_BUNDLE_POPULATION_NAMES.map((population) => [population, []]));
  const groups = [...body.matchAll(/<details open data-built-bundle-group="([^"]*)">([\s\S]*?)<\/details>/g)];
  for (const population of BUILT_BUNDLE_POPULATION_NAMES) {
    const group = groups.filter((entry) => entry[1] === population);
    if (group.length !== 1) errors.push(`${population}: missing or duplicated population including empty populations`);
    const rows = [...(group[0]?.[2] ?? "").matchAll(/<article data-built-bundle-population="([^"]*)" data-built-bundle-index="([^"]*)">([\s\S]*?)<\/article>/g)];
    for (const [index, row] of rows.entries()) {
      if (row[1] !== population || row[2] !== String(index)) errors.push(`${population}: changed identity, order or duplicated row`);
      populations[population].push(readinessRegion(row[3], "data-built-bundle-unit", errors, `${population} ${index}`, "built-bundle"));
    }
    const counts = [...(group[0]?.[2] ?? "").matchAll(/<span data-built-bundle-count>([^<]*)<\/span>/g)];
    if (counts.length !== 1 || counts[0]?.[1] !== String(rows.length)) errors.push(`${population}: visible count differs from actual rows`);
  }
  if (groups.length !== BUILT_BUNDLE_POPULATION_NAMES.length) errors.push("built bundle: unknown or duplicated population");
  const accounting = [...body.matchAll(/<article data-built-bundle-accounting>([\s\S]*?)<\/article>/g)];
  if (accounting.length !== 1) errors.push("built bundle: missing or duplicated accounting");
  const actualLedger = readinessRegion(accounting[0]?.[1] ?? "", "data-built-bundle-unit", errors, "built bundle accounting", "built-bundle");
  const ledger = BUILT_BUNDLE_POPULATION_NAMES.map((population) => ({
    population, produced: member.delivery.populations[population].length, delivered: populations[population].length,
    unaccounted: member.delivery.populations[population].length - populations[population].length,
  }));
  if (readinessJson(actualLedger) !== readinessJson(ledger)) errors.push("built bundle: displayed ledger differs from actual populations");
  try {
    const reconstructed = { ...actualMetadata, populations, ledger: actualLedger };
    validateReadinessBuiltBundleDeliveryV1(reconstructed, source);
    // Round-trip markup also rejects hidden leaves, forged headings/limits and unknown tags.
    // The preceding owner validation independently checks that this renderer omitted no field.
    if (section !== builtBundleSection({ delivery: reconstructed, source: member.source }, readiness)) errors.push("built bundle: visible structure, headings, interpretation limits or field placement changed");
  } catch { errors.push("built bundle: visible content differs from the original source, bindings, populations or limits"); }
  return { ok: errors.length === 0, ledger, errors };
}

const READINESS_DIFF_LIMITS = "Configuration drift and execution outcome drift are separate observations. New and resolved describe evidence presence, not quality gain or remediation. Target continuity is a caller declaration, not authenticated execution. This comparison grants no execution authority and does not establish target test assertion counts.";
const readinessDiffHeading = (row) => `${row.population === "workspaces" ? "Workspace" : "Stage"}: ${row.id} — ${row.status}`;

/** The complete retained prior carrier is used for validation, not a trusted summary. */
export function readinessDiffSection(input, current) {
  if (input === undefined) return "";
  const diff = validateReadinessDiffV1(input, current);
  const metadata = { ...diff };
  delete metadata.previousDelivery;
  delete metadata.entries;
  const rows = ["workspaces", "stages"].map((population) => {
    const entries = diff.entries.filter((row) => row.population === population);
    return `<h3>${population === "workspaces" ? "Workspace comparisons" : "Stage comparisons"}</h3>${entries.map((row) => `<article data-readiness-diff-population="${population}" data-readiness-diff-id="${readinessAttr(row.id)}"><h4>${esc(readinessDiffHeading(row))}</h4><dl data-readiness-unit>${readinessFields(row)}</dl></article>`).join("")}`;
  }).join("");
  return `<section class="readiness readiness-diff" data-readiness-diff-version="1"><h2>Audit Readiness comparison</h2>
    <p data-readiness-diff-limits>${esc(READINESS_DIFF_LIMITS)}</p>
    <article data-readiness-diff-metadata><h3>Comparison context, continuity and evidence pins</h3><dl data-readiness-unit>${readinessFields(metadata)}</dl></article>
    ${rows}
  </section>`;
}

/** Recompute from both carriers and compare with displayed values, never declared hashes. */
export function reconcileReadinessDiffHtml(input, current, page, maskedNames) {
  // The comparison prints prior evidence, so it also takes the names held for prior evidence only.
  const html = asRecorded(page, maskedNames?.map(({ name, shown }) => ({ name, shown })), () => readinessDiffSection(input, current));
  const errors = [];
  const sections = [...html.matchAll(/<section class="readiness readiness-diff" data-readiness-diff-version="1">([\s\S]*?)<\/section>/g)];
  const markers = (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-(?:version|population|id|metadata|limits)\b/g) ?? []).length;
  if (input === undefined) {
    if (markers) errors.push("readiness comparison: rendered evidence has no produced comparison");
    return { ok: errors.length === 0, counts: null, errors };
  }
  const diff = validateReadinessDiffV1(input, current);
  if (sections.length !== 1 || (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-version=/g) ?? []).length !== 1) errors.push("readiness comparison: missing, malformed or duplicated section");
  const body = sections[0]?.[1] ?? "";
  const limits = [...body.matchAll(/<p data-readiness-diff-limits>([\s\S]*?)<\/p>/g)];
  if (limits.length !== 1 || (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-limits\b/g) ?? []).length !== 1 || limits[0]?.[1] !== esc(READINESS_DIFF_LIMITS)) errors.push("readiness comparison: interpretation limits changed or missing");
  const metadata = [...body.matchAll(/<article data-readiness-diff-metadata>([\s\S]*?)<\/article>/g)];
  if (metadata.length !== 1 || (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-metadata\b/g) ?? []).length !== 1) errors.push("readiness comparison: missing or duplicated context");
  const actualMetadata = readinessRegion(metadata[0]?.[1] ?? "", "data-readiness-unit", errors, "readiness comparison context");
  const expectedMetadata = { ...diff };
  delete expectedMetadata.previousDelivery;
  delete expectedMetadata.entries;
  // The caller supplied continuity declaration must survive visibly unchanged.
  // Recomputing with substituted declarations would validate a different claim.
  if (readinessJson(actualMetadata) !== readinessJson(expectedMetadata)) errors.push("readiness comparison: original context, continuity declaration, evidence pins or interpretation changed");
  const expected = new Map(diff.entries.map((row) => [JSON.stringify([row.population, row.id]), row]));
  const seen = new Set();
  const actual = [];
  const counts = Object.fromEntries(["workspaces", "stages"].map((population) => [population, { produced: diff.entries.filter((row) => row.population === population).length, delivered: 0 }]));
  let matched = 0;
  for (const row of body.matchAll(/<article data-readiness-diff-population="([^"]*)" data-readiness-diff-id="([^"]*)">([\s\S]*?)<\/article>/g)) {
    matched++;
    const population = row[1];
    const id = readinessText(row[2]);
    const identity = JSON.stringify([population, id]);
    const label = `readiness comparison ${population} ${id}`;
    const wanted = expected.get(identity);
    if (!wanted) errors.push(`${label}: unproduced row`);
    if (seen.has(identity)) errors.push(`${label}: duplicated row`);
    seen.add(identity);
    if (Object.hasOwn(counts, population)) counts[population].delivered++;
    const value = readinessRegion(row[3], "data-readiness-unit", errors, label);
    actual.push(value);
    if (!wanted || readinessJson(value) !== readinessJson(wanted)) errors.push(`${label}: original presence, configuration, outcome, status, evidence pin or reason changed`);
    if (wanted && !row[3].startsWith(`<h4>${esc(readinessDiffHeading(wanted))}</h4>`)) errors.push(`${label}: visible identity/status heading changed`);
  }
  for (const [identity, row] of expected) if (!seen.has(identity)) errors.push(`readiness comparison ${row.population} ${row.id}: produced row missing`);
  if (matched !== (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-population=/g) ?? []).length || matched !== (html.match(/<(?:section|article|p)\b[^>]*\bdata-readiness-diff-id=/g) ?? []).length) errors.push("readiness comparison: malformed or out-of-section row");
  // Reconstruct the comparison from visible metadata and entries. The owning
  // validator independently recomputes it from full prior/current evidence.
  try {
    validateReadinessDiffV1({ ...actualMetadata, entries: actual, previousDelivery: diff.previousDelivery }, current);
  } catch { errors.push("readiness comparison: displayed declarations do not match retained prior and delivered current evidence"); }
  return { ok: errors.length === 0, counts, errors };
}

// ---------------------------------------------------------------------------
// The cover's tenant-isolation pill — #1067
// ---------------------------------------------------------------------------

// The word "verified" used to be hardcoded HTML on the cover, so the report's most prominent
// security statement claimed verification on engagements where M2 — the dynamic pen-test that IS
// the verification — never ran, flatly contradicting the "Partial audit" banner a few lines below
// it, and winning, because it is the more visually dominant of the two. Same doctrine #509 applied
// to completenessBanner: the claim is DERIVED from the ledger, never asserted. No ledger at all
// (a hand-authored legacy doc) means no basis for the claim, so it is not made.
export function tenantIsolationPill(coverage) {
  const short = shortTenantScope(coverage);
  if (short.length === 0) return '<span class="pill">tenant-isolation checks ran in full</span>';
  return `<span class="pill pill-unverified">NOT verified this engagement — ${esc(short.map((entry) => entry.why).join("; "))}; see Module coverage</span>`;
}

/**
 * The cover card's tenant-isolation lines: the sentence and its pill, then, while the run is short of the claim, the
 * operator's own sentence as a labelled smaller line under them (operator ruling 2026-12-21 on GitLab#3249).
 */
export function tenantIsolationLines(data) {
  const { sentence, statement } = tenantIsolationCover(data.meta, data.coverage, data.findings);
  const own = statement === undefined ? "" : `
        <div class="operator-statement" style="font-size:12px;color:var(--muted);margin:-4px 0 10px">Auditor's own statement, not verified by this report: “<bdi>${esc(statement)}</bdi>”</div>`;
  return `<div style="font-size:22px;font-weight:800;margin:4px 0 10px">${esc(sentence)} ${tenantIsolationPill(data.coverage)}</div>${own}`;
}

// ---------------------------------------------------------------------------
// §3b Test quality & intent (M8) — #1045
// ---------------------------------------------------------------------------
//
// Rebuilt to docs/audit-report-skeleton.md §3b, which specifies a PER-MODULE table:
//   | Module / file | Line cov | Mutation score | Surviving mutants (critical) | Action |
// plus the three report-level bullets docs/m8-test-quality.md §5 maps onto this data. The prior
// version drew a single overall score, so a full mutation run's per-module numbers, its line
// coverage, and its surviving-mutant counts had nowhere to land.
//
// Two rules the rebuild keeps from #319/#819, because they are what makes the number honest:
//   - the overall score NEVER prints without its covered scope and the not-whole-repo caveat;
//   - a missing Line-cov cell says WHY it is missing, and is never drawn as 0%.

// Line coverage this far above the mutation score is the module's headline claim: the suite EXECUTES
// the code but does not ASSERT on it. 20 points is the gap at which the two numbers tell different
// stories rather than merely differing (a suite with real assertions typically lands within ~10).
const FALSE_CONFIDENCE_GAP = 20;

function falseConfidence(row) {
  return row.lineCoverage !== undefined && row.lineCoverage - row.mutationScore >= FALSE_CONFIDENCE_GAP;
}

// The §3b Action cell. docs/m8-test-quality.md §5 has the operator write this per row; absent one,
// derive it from the row's own numbers rather than leaving the column blank — a blank Action reads
// as "nothing to do here", which is the opposite of what surviving mutants mean.
export function testQualityAction(row) {
  if (row.action) return row.action;
  const gap = falseConfidence(row)
    ? `False confidence: ${row.lineCoverage}% of lines run but only ${row.mutationScore}% of injected faults are caught. `
    : "";
  if (row.hotspotSurvivingCount > 0) {
    return `${gap}Write denial/boundary tests for the ${row.hotspotSurvivingCount} surviving mutant(s) on flagged M1/M3 hotspot code — highest remediation priority in this module.`;
  }
  if (row.survivingCount > 0) {
    return `${gap}${row.survivingCount} surviving mutant(s): add assertions that fail when the mutated behaviour changes, not just that the code ran.`;
  }
  return `${gap}No surviving mutants — the suite disproved every injected fault in this module.`;
}

// GitLab #4067: the files and folders a mutation run names are client paths that no finding row carries, so no masking step
// reads them. One pass over every name the section prints, so two that mask alike stay apart and a name prints the same way
// in the scope line, the module table and the survivor list.
function printedTestQuality(tq) {
  const list = (value) => (Array.isArray(value) ? value : []);
  const scope = list(tq.coveredScope);
  const rows = list(tq.rows);
  const survivors = list(tq.survivors);
  const names = [...new Set([...scope, ...rows.map((r) => r.module), ...survivors.map((s) => s.file)])];
  // Numbered with the finding rows, so a number means the same file on every part of the page.
  const shown = new Map(names.map((name) => [name, runPrinted(name, (path) => redactedPath(listedText(path)))]));
  const sentences = printedNames(names.map((location) => ({ location })), listedNames);
  return sentences({
    ...tq,
    ...(Array.isArray(tq.coveredScope) ? { coveredScope: scope.map((s) => shown.get(s)) } : {}),
    ...(Array.isArray(tq.rows) ? { rows: rows.map((r) => ({ ...r, module: shown.get(r.module) })) } : {}),
    ...(tq.survivors ? { survivors: survivors.map((s) => ({ ...s, file: shown.get(s.file) })) } : {}),
  });
}

function testQualityRows(rows) {
  return rows
    .map((r) => {
      const cov = r.lineCoverage === undefined
        ? '<span style="color:var(--muted)">not generated</span>'
        : `${esc(String(r.lineCoverage))}%`;
      const crit = r.hotspotSurvivingCount > 0
        ? `<b style="color:#b3261e">${r.hotspotSurvivingCount}</b> of ${r.survivingCount}`
        : `${r.hotspotSurvivingCount} of ${r.survivingCount}`;
      const flag = falseConfidence(r)
        ? ' <span class="cov-badge" style="color:#b3261e;background:#fef2f2;border:1px solid #fecaca">False confidence</span>'
        : "";
      return `<tr><td class="b">${esc(r.module)}${flag}</td><td>${cov}</td><td>${esc(String(r.mutationScore))}%</td>
        <td>${crit}</td><td>${esc(testQualityAction(r))}</td></tr>`;
    })
    .join("");
}

function survivorList(tq) {
  if (!tq.survivorTotal) return "";
  const shown = tq.survivors ?? [];
  const rows = shown
    .map((s) => `<tr><td class="b"><code>${esc(s.file)}</code>:${esc(String(s.line))}</td><td>${esc(s.mutator)}</td>
      <td>${s.hotspot ? '<span class="cov-badge" style="color:#7c3aed;background:#f5f3ff;border:1px solid #ddd6fe">Hotspot</span>' : "—"}</td></tr>`)
    .join("");
  const withheld = tq.survivorTotal - shown.length;
  return `<div style="font-size:11px;color:var(--muted);margin:14px 0 4px"><b>Surviving mutants — the tests that can't fail.</b>
      Each row is a change we made to your code that your suite did not notice. Hotspot-flagged ones sit in
      churny, complex, security-relevant code (cross-referenced with M1/M3), so they lead.</div>
    <table class="cov"><tr><th>Location</th><th>Mutator (what changed)</th><th>On hotspot</th></tr>${rows}</table>
    ${withheld > 0 ? `<div style="font-size:11px;color:var(--muted);margin-top:6px"><b>+ ${withheld} more surviving mutant(s)</b> beyond this ${shown.length}-row list — every one is in the machine-readable scan output.</div>` : ""}`;
}

export function testQualitySection(input) {
  const tq = printedTestQuality(input);
  const scope = Array.isArray(tq.coveredScope) ? tq.coveredScope : [];
  const scopeText = scope.length ? scope.map((s) => `<code>${esc(s)}</code>`).join(", ") : "(scope not stated)";
  // #319: a high score over a scoped `mutate` set ("100% over lib/pdf/launch.ts" on an otherwise-
  // untested repo) reads as a repo-level test-quality claim and would be a misrepresentation. The
  // score and its scope render TOGETHER, and an unverified scope is NOT a whole-repo claim.
  const caveat = tq.wholeRepo
    ? "Measured across the whole configured mutate scope."
    : '<b style="color:#b3261e">This score is measured over the file(s) above only — a scoped subset, NOT a whole-repo coverage claim.</b> Untested files do not appear in this number.';
  const rows = Array.isArray(tq.rows) ? tq.rows : [];
  // A run that produced no per-module rows says so — an empty table would read as "no modules to
  // report" rather than "the per-module breakdown was not produced".
  const table = rows.length
    ? `<table class="cov"><tr><th>Module / file</th><th>Line cov</th><th>Mutation score</th><th>Surviving mutants (critical)</th><th>Action</th></tr>${testQualityRows(rows)}</table>`
    : '<div class="kv" style="color:#b3261e"><b>Per-module breakdown not produced by this run</b> — only the overall score above is available.</div>';
  // #819: the Line-cov column is disclosed as ungenerated with its reason, never left to read as 0%.
  const covNote = tq.lineCoverage?.status === "partial"
    ? `<div style="font-size:11px;color:#b3261e;margin-top:6px"><b>Line coverage not generated:</b> ${esc(tq.lineCoverage.reason)} — the Line-cov column is disclosed as ungenerated, not read as 0%.</div>`
    : "";
  return `<h2>Test quality &amp; intent (M8)</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:8px">Mutation testing (StrykerJS): <b>your coverage number is lying to you — here's where.</b>
      Line coverage says a line RAN; the mutation score says a fault injected into it would FAIL a test. A module with high
      coverage and a low mutation score has tests that execute the code without asserting on it.</div>
    <div class="tq">
      <div class="tq-score">${esc(String(tq.mutationScore))}<span class="tq-unit">% mutation</span></div>
      ${tq.mutationScoreBasedOnCoveredCode !== undefined
        ? `<div class="tq-score" style="font-size:0.6em"><span title="Stryker's other headline metric: detected / (detected + survived) — the score over only the code the suite actually reached, excluding never-executed mutants.">${esc(String(tq.mutationScoreBasedOnCoveredCode))}<span class="tq-unit">% of COVERED code</span></span></div>`
        : ""}
      <div class="tq-body">
        <div><b>Covered scope</b> ${scopeText}</div>
        <div style="margin-top:4px;font-size:11px;color:var(--muted)">${caveat}</div>
        <div style="margin-top:4px;font-size:11px;color:var(--muted)">${esc(tq.scopeNote ?? "")}</div>
      </div>
    </div>
    ${table}
    ${covNote}
    ${survivorList(tq)}`;
}

// The §3b slot. A run whose mutation tier produced no measurement gets a stated absence, not
// silence: the module ran (or didn't) either way, and an omitted section reads as "nothing to
// report" rather than "this was not measured" — the same failure the coverage ledger exists to stop.
export function testQualityBlock(data) {
  if (data.testQuality) return testQualitySection(data.testQuality);
  const m8 = (data.coverage ?? []).find((r) => r.module === "M8");
  if (!m8) return "";
  const why = m8.status === "ran"
    ? "the module ran but emitted no mutation measurement"
    : `${m8.status} — ${m8.reason ?? "no reason recorded"}`;
  return `<h2>Test quality &amp; intent (M8)</h2>
    <div class="kv" style="color:#b3261e"><b style="width:auto;display:block">No mutation measurement on this engagement</b>
    There is no per-module test-quality table because the mutation tier produced no score: ${esc(why)}.
    This is a stated gap, not a clean result — nothing here says the suite is adequate.</div>`;
}

// ---------------------------------------------------------------------------
// M8 Journey Coverage (GitLab #1160)
// ---------------------------------------------------------------------------
//
// Rows of status and reason, not findings. Every row is written with the same visible-field markers
// the readiness section uses, so reconcileJourneyCoverageHtml can rebuild each row from what a
// reader sees and compare it, by identity and content, with what the M8 probe produced.

const JOURNEY_STATUS_LABEL = { absent: "Absent", "present-unrun": "Present, not run", passing: "Passing", failing: "Failing", flaky: "Flaky", "weakly-asserted": "Weakly asserted", "not-assessed": "Not assessed" };
const JOURNEY_SUBJECT = "This section assesses the client's own existing end-to-end tests. It is not Functional Proof: a passing row says the client's test passed in this run, and does not say Harvey independently proved that the application journey works. Rows are statuses, not findings, and carry no severity. Criticality is the client's to confirm, so a test the client has not mapped to a journey is an unconfirmed candidate and is never called absent or critical.";

const JOURNEY_PATH_FIELDS = new Set(["discoveryScope", "path", "sourcePath", "manifestPath"]);

// GitLab #4065: the journey record names the client's workspaces and test files in its subjects, scopes and reasons. It is
// masked after it is validated, since its ids are checked against the paths as recorded.
export function printedJourneyCoverage(record) {
  const places = [];
  const collect = (value) => {
    if (value === null || typeof value !== "object") return;
    for (const [key, entry] of Object.entries(value)) {
      if (JOURNEY_PATH_FIELDS.has(key) && typeof entry === "string") places.push({ location: entry });
      else collect(entry);
    }
  };
  collect(record);
  return printedNames(places, listedNames)(record);
}

function journeyCoverageInput(input, coverage) {
  if (input !== undefined) {
    const problems = validateJourneyCoverageV1(input);
    if (problems.length) throw new Error(`Invalid journey coverage: ${problems.join("; ")}`);
    return printedJourneyCoverage(input);
  }
  // A document assembled before the journey tier existed has no record. Beside an M8 ledger row that
  // is a gap to state; a hand-authored document with no ledger makes no M8 claim to qualify.
  if (!(coverage ?? []).some((row) => row.module === "M8")) return undefined;
  return {
    schemaVersion: 1, kind: "harvey-journey-grade", state: "not-assessed", reasonCode: "journey-coverage-field-absent",
    reason: "This document carries no Journey Coverage record, so the client's end-to-end journey evidence was not assessed for it.",
    provenance: "MEASURED",
    falsifier: "Reassemble the engagement with run-audit --findings-out engagement.json; `jq -e 'has(\"journeyCoverage\")' engagement.json` then exits 0.",
  };
}

const journeySummary = (record) => ({ inputs: record.inputs, confirmation: record.confirmation, subject: record.subject, tier: record.tier, ledger: record.ledger });
const journeyRow = (population, id, title, value) => `<article data-journey-population="${population}" data-journey-id="${readinessAttr(id)}"><h4>${esc(title)}</h4><dl data-journey-unit>${readinessFields(value, "journey")}</dl></article>`;
// A parametrised row's title is the source's own template, so the heading says how many tests the run generated from it.
const journeyTestTitle = (row) => `${row.titlePath.join(" › ")}${row.parametrised ? ` [parametrised: ${row.parametrised.generatedCases.length} generated test(s) in this run]` : ""}: ${JOURNEY_STATUS_LABEL[row.status]} (${row.criticality === "client-confirmed" ? "client-confirmed" : "unconfirmed candidate"})`;
// A group with no rows says so: a bare heading would leave "none" for the reader to infer.
const journeyRows = (heading, lead, rows) => `<h3>${esc(heading)}</h3><p>${esc(lead)}</p>${rows.length ? rows.join("") : "<p data-journey-empty>None in this run.</p>"}`;

/** The delivered populations a plan intends: every row except the candidates it groups. */
function plannedJourneyLedger(record, plan) {
  const produced = journeyCoveragePopulations(record);
  const grouped = new Set(plan.dispositions.map((row) => row.id));
  return journeyCoverageLedger(produced, { ...produced, tests: produced.tests.filter((unit) => !grouped.has(unit.id)) }, plan.dispositions);
}

export function journeyCoverageSection(input, coverage) {
  const record = journeyCoverageInput(input, coverage);
  if (record === undefined) return "";
  const open = `<section class="journey-coverage" data-journey-version="1"><h2>Journey Coverage (M8)</h2><p data-journey-subject>${esc(JOURNEY_SUBJECT)}</p>`;
  if (record.state === "not-assessed") {
    return `${open}<p data-journey-not-assessed>${esc(notAssessedText("Journey Coverage", { reason: `${record.reason} (${record.reasonCode})`, provenance: [record.provenance], falsifier: record.falsifier }))}</p></section>`;
  }
  const plan = planJourneyCoverageDelivery(record);
  const ownership = `<table class="cov"><tr><th>Evidence dimension</th><th>Owning producer</th><th>What it reads</th></tr>${Object.entries(JOURNEY_QUALITY_OWNERSHIP).map(([dimension, row]) => `<tr><td class="b">${esc(dimension)}</td><td>${esc(row.owner)}</td><td>${esc(row.source)}</td></tr>`).join("")}</table>`;
  const journeys = record.journeys.length
    ? record.journeys.map((row) => journeyRow("journeys", row.id, `${row.title}: ${JOURNEY_STATUS_LABEL[row.status]} (client-confirmed)`, row))
    : [`<p data-journey-no-confirmed>No client-confirmed journey is graded: ${esc(record.confirmation.state === "bound" ? "the confirmation lists none." : record.confirmation.state === "absent" ? record.confirmation.reason : `the confirmation file was refused (${record.confirmation.problems.join("; ")}).`)}</p>`];
  const rollups = plan.rollups.map((row) => `<article data-journey-rollup="${readinessAttr(row.id)}"><h4>${esc(`${row.count} further unconfirmed candidate(s): ${JOURNEY_STATUS_LABEL[row.status]}`)}</h4><dl data-journey-unit>${readinessFields(row, "journey")}</dl></article>`);
  const accounting = plannedJourneyLedger(record, plan);
  return `${open}
    <article data-journey-summary><h3>What the journey tier examined</h3><dl data-journey-unit>${readinessFields(journeySummary(record), "journey")}</dl></article>
    ${journeyRows("Client-confirmed journeys", "A journey is as strong as its weakest mapped test. Absent means the client confirmed the journey and mapped no discovered test to it.", journeys)}
    ${journeyRows("Tests mapped to a client-confirmed journey", "Each row keeps the run's own state and its original reason.", plan.confirmed.map((row) => journeyRow("tests", row.id, journeyTestTitle(row), row)))}
    ${journeyRows("Unconfirmed candidate journeys", `Discovered tests the client has not mapped to a journey. Their criticality is not confirmed. Up to ${JOURNEY_CANDIDATE_ROW_CAP} are listed row by row, worst state first; any further ones are counted in groups that state their status and original reason once, and every row is in the machine-readable export.`, [...plan.candidates.map((row) => journeyRow("tests", row.id, journeyTestTitle(row), row)), ...rollups])}
    ${journeyRows("Suites and projects", "The run's state for each discovered suite and project.", [...record.suites.map((row) => journeyRow("suites", row.id, `Suite ${row.title}: ${JOURNEY_STATUS_LABEL[row.status]}`, row)), ...record.projects.map((row) => journeyRow("projects", row.id, `Project ${row.title}: ${JOURNEY_STATUS_LABEL[row.status]}`, row))])}
    ${journeyRows("Blockers", "Why a suite or test has no run verdict, in the words of the producer that recorded it, with what would change it.", record.blockers.filter((row) => row.degradesTier).map((row) => journeyRow("blockers", row.id, `Blocker from ${row.source}: ${row.reasonCode}`, row)))}
    ${journeyRows("Where there was nothing to run", "Recorded so the absence is stated, not assumed: discovery looked and found no suite of that framework, or a run prerequisite was missing where no suite exists to run. These blocked nothing.", record.blockers.filter((row) => !row.degradesTier).map((row) => journeyRow("blockers", row.id, `Nothing to run (${row.source}): ${row.reasonCode}`, row)))}
    ${journeyRows("Repetitions and order", "One row per run task: the repetitions requested and applied, and whether a shuffled order was observed.", record.repetitions.map((row) => journeyRow("repetitions", row.taskId, `Run task ${row.taskId}: ${row.executed ? "executed" : "not executed"}`, row)))}
    ${journeyRows("Tests the framework reported that discovery did not list", "Kept as evidence; they are bound to no discovered identity.", record.reportOnlyTests.map((row) => journeyRow("reportOnlyTests", row.id, `Reported only: ${row.titlePath.join(" › ")}`, row)))}
    <h3>Who owns each evidence dimension</h3><p>The grader links to the owning producer's output and defines no detector of its own. An unowned dimension is reported as not examined on every test.</p>${ownership}
    <article data-journey-accounting><h3>Journey Coverage delivery accounting</h3><p>Produced rows equal delivered rows plus rows counted in a rendered group, in each population.</p><dl data-journey-unit>${readinessFields(accounting, "journey")}</dl></article>
  </section>`;
}

/** Independent last-seam comparison of the emitted HTML with the produced journey record. */
export function reconcileJourneyCoverageHtml(input, coverage, page, maskedNames) {
  const html = asRecorded(page, maskedNames, () => journeyCoverageSection(input, coverage));
  const record = journeyCoverageInput(input, coverage);
  const errors = [];
  const sections = [...html.matchAll(/<section class="journey-coverage" data-journey-version="1">([\s\S]*?)<\/section>/g)];
  if (record === undefined) {
    if (sections.length) errors.push("journey coverage: a section rendered for a document that makes no M8 claim");
    return { ok: errors.length === 0, ledger: null, errors };
  }
  if (sections.length !== 1) errors.push("journey coverage: missing or duplicated section");
  const body = sections[0]?.[1] ?? "";
  if (!body.includes(`<p data-journey-subject>${esc(JOURNEY_SUBJECT)}</p>`)) errors.push("journey coverage: the statement that this assesses the client's tests and is not an independent proof did not reach the section");
  if (record.state === "not-assessed") {
    if (sections[0] && sections[0][0] !== journeyCoverageSection(input ?? record, coverage)) errors.push("journey coverage: the not-assessed reason, provenance or falsifier did not reach the section");
    if (/<[^>]*\bdata-journey-(?:population=|rollup=|accounting\b|summary\b)/.test(html)) errors.push("journey coverage: an unassessed tier cannot claim examined rows");
    return { ok: errors.length === 0, ledger: null, errors };
  }
  const plan = planJourneyCoverageDelivery(record);
  const delivered = Object.fromEntries(JOURNEY_COVERAGE_POPULATIONS.map((name) => [name, []]));
  let matched = 0;
  for (const row of body.matchAll(/<article data-journey-population="([^"]*)" data-journey-id="([^"]*)"><h4>([^<]*)<\/h4>([\s\S]*?)<\/article>/g)) {
    matched++;
    const population = row[1];
    const id = readinessText(row[2]);
    const label = `${population} ${id}`;
    if (!JOURNEY_COVERAGE_POPULATIONS.includes(population)) { errors.push(`${label}: unknown population`); continue; }
    const value = readinessRegion(row[4], "data-journey-unit", errors, label, "journey");
    delivered[population].push(journeyCoverageUnit(id, value));
    // The heading is what a reader scans, so its status must be the row's own.
    if (typeof value?.status === "string" && !readinessText(row[3]).includes(`: ${JOURNEY_STATUS_LABEL[value.status]}`)) errors.push(`${label}: the visible status heading differs from the row`);
  }
  if (matched !== (html.match(/<article\b[^>]*\bdata-journey-population=/g) ?? []).length) errors.push("journey coverage: malformed or out-of-section row");
  const groups = new Map();
  for (const row of body.matchAll(/<article data-journey-rollup="([^"]*)"><h4>[^<]*<\/h4>([\s\S]*?)<\/article>/g)) {
    const id = readinessText(row[1]);
    groups.set(id, readinessRegion(row[2], "data-journey-unit", errors, `rollup ${id}`, "journey"));
  }
  for (const rollup of plan.rollups) {
    if (journeyCoverageJson(groups.get(rollup.id)) !== journeyCoverageJson(rollup)) errors.push(`rollup ${rollup.id}: the group's status, original reason or count did not reach the section`);
  }
  if (groups.size !== plan.rollups.length || groups.size !== (html.match(/<article\b[^>]*\bdata-journey-rollup=/g) ?? []).length) errors.push("journey coverage: missing, invented or out-of-section rollup group");
  // A grouped test is accounted for only by a group that actually rendered.
  const ledger = journeyCoverageLedger(journeyCoveragePopulations(record), delivered, plan.dispositions.filter((row) => groups.has(row.rollupId)));
  errors.push(...ledger.errors);
  const region = (attribute, label) => {
    const blocks = [...body.matchAll(new RegExp(`<article ${attribute}>([\\s\\S]*?)<\\/article>`, "g"))];
    if (blocks.length !== 1 || (html.match(new RegExp(`<article ${attribute}>`, "g")) ?? []).length !== 1) { errors.push(`${label}: missing or duplicated region`); return undefined; }
    return readinessRegion(blocks[0][1], "data-journey-unit", errors, label, "journey");
  };
  if (journeyCoverageJson(region("data-journey-summary", "journey summary")) !== journeyCoverageJson(journeySummary(record))) errors.push("journey summary: the tier state, its reasons, the confirmation state or the conversion ledger changed");
  if (journeyCoverageJson(region("data-journey-accounting", "journey accounting")) !== journeyCoverageJson(ledger)) errors.push("journey accounting: declared totals differ from the actual rendered rows");
  return { ok: errors.length === 0, ledger, errors };
}

// ---------------------------------------------------------------------------
// Detection effectiveness by module and tier (GitLab #1168)
// ---------------------------------------------------------------------------
//
// What was measured about Harvey's own detectors, for each of the ten modules at each tier, read from
// the document's `effectiveness` field. Rows are written with the same visible-field markers as the
// readiness section, so reconcileEffectivenessHtml can rebuild each row from what a reader sees and
// compare it, by identity and content, with what the document carries.

const EFFECTIVENESS_SUBJECT = "This section reports what has been measured about the detectors that produced this report, separately for each module and each tier. It describes the audit tool, not the audited application. Every rate is printed with the counts it was computed from, and those counts come from Harvey's calibration answer key of planted defects and benign lookalikes, so a rate here is not a rate for this codebase. The number of detectors, rules or fixtures a module has is an inventory and is never a measure of how well it detects. A module and tier with no measurement is listed as not assessed; that is a stated gap and not a clean result.";

function effectivenessInput(input, coverage) {
  if (input !== undefined) {
    const problems = validateEffectivenessSectionV1(input);
    if (problems.length) throw new Error(`Invalid effectiveness section: ${problems.join("; ")}`);
    return input;
  }
  // A document assembled before this section existed has no record. Beside a coverage ledger that is
  // a gap to state; a hand-authored document with no ledger makes no per-module claim to qualify.
  return (coverage ?? []).length ? buildEffectivenessSection(undefined) : undefined;
}

const unscoredCells = (record, module) => EFFECTIVENESS_TIERS.flatMap((tier) => record.cells.filter((cell) => cell.module === module && cell.tier === tier && cell.coverage?.unscored.length));
const coverageNote = (record) => record.cells.every((cell) => cell.coverage)
  ? "Beside each state is how many of the detectors registered there are scored, which means that a planted defect is caught by that detector and by no other. A detector that was not scored can still report findings; how well it finds them has not been measured. Each one is named under its module, with the reason in the appendix."
  : "The producer count beside a state is how many finding producers are registered there; it is not a score. This record was made before each detector was counted, so a state here does not say that every detector was scored.";
const effectivenessAccounting = (ledger) => ({ rows: ledger.rows, cells: ledger.cells });

// The labels are for reading; reconciliation reads the values by their field paths.
const effectivenessFields = (value) => readinessFields(value, "effectiveness").replace(/<dt>([^<]*)<\/dt>/g, (_, label) => `<dt>${label.toLowerCase()}</dt>`);

export function effectivenessSection(input, coverage) {
  const record = effectivenessInput(input, coverage);
  if (record === undefined) return "";
  const open = `<section class="effectiveness" data-effectiveness-version="1"><h2>Detection effectiveness by module and tier (${EFFECTIVENESS_MODULES[0]}–${EFFECTIVENESS_MODULES.at(-1)})</h2><p data-effectiveness-subject>${esc(EFFECTIVENESS_SUBJECT)}</p>`;
  if (record.state === "not-assessed") {
    // Every module is named, so a withheld result cannot be read as "nothing to report" for any of them.
    const modules = EFFECTIVENESS_MODULES.map((module) => `<li data-effectiveness-module="${module}">${esc(`${effectivenessModuleTitle(module)}: not assessed at any tier in this section.`)}</li>`).join("");
    return `${open}<p data-effectiveness-not-assessed>${esc(effectivenessWithheldText(record.reasonCode))}</p><ul>${modules}</ul><p data-effectiveness-withheld>${esc(`Result rows produced: ${record.accounting.rows.produced}; delivered: 0; withheld for the reason above: ${record.accounting.rows.withheld}.`)}</p></section>`;
  }
  const cell = (module, tier) => {
    const found = record.cells.find((candidate) => candidate.module === module && candidate.tier === tier);
    return `<td data-effectiveness-cell="${module}/${tier}" data-effectiveness-state="${found.state}" data-effectiveness-producers="${found.producers}"${found.coverage ? ` data-effectiveness-scored="${found.coverage.scored}" data-effectiveness-in-part="${found.coverage.inPart}"` : ""}>${esc(effectivenessCellText(found))}</td>`;
  };
  const summary = `<table class="cov"><tr><th>Module</th>${EFFECTIVENESS_TIERS.map((tier) => `<th>${esc(tier)} tier</th>`).join("")}</tr>${EFFECTIVENESS_MODULES.map((module) => `<tr><td class="b">${esc(effectivenessModuleTitle(module))}</td>${EFFECTIVENESS_TIERS.map((tier) => cell(module, tier)).join("")}</tr>`).join("")}</table>`;
  const modules = EFFECTIVENESS_MODULES.map((module) => `<h3 data-effectiveness-module="${module}">${esc(effectivenessModuleTitle(module))}</h3><ul>${record.rows.filter((row) => row.module === module).map((row) => `<li data-effectiveness-headline="${readinessAttr(row.id)}">${esc(effectivenessHeadline(row))}</li>`).join("")}</ul>${unscoredCells(record, module).map((found) => `<p data-effectiveness-unscored="${module}/${found.tier}">${esc(effectivenessUnscoredText(found))}</p>`).join("")}`).join("");
  return `${open}
    <p>The reason for each row, where its figures came from and what would change them are in the appendix after the findings.</p>
    <h3>State of every module at every tier</h3><p>Every module is listed, with equal weight. <span data-effectiveness-coverage-note>${esc(coverageNote(record))}</span></p>${summary}
    ${modules}
  </section>`;
}

/** The per-row detail, printed after the findings (GitLab #3353). A withheld result has none. */
export function effectivenessAppendix(input, coverage) {
  const record = effectivenessInput(input, coverage);
  if (record === undefined || record.state === "not-assessed") return "";
  const modules = EFFECTIVENESS_MODULES.map((module) => `<h3 data-effectiveness-appendix-module="${module}">${esc(effectivenessModuleTitle(module))}</h3>${record.rows.filter((row) => row.module === module).map((row) => {
    const { id, ...fields } = effectivenessClientRow(row);
    return `<article data-effectiveness-row="${readinessAttr(id)}"><h4>${esc(effectivenessHeadline(row))}</h4><dl data-effectiveness-unit>${effectivenessFields(fields)}</dl></article>`;
  }).join("")}${unscoredCells(record, module).map((found) => `<h4>${esc(`${module}, ${found.tier} tier. Detectors that were not scored, and why`)}</h4><ul>${found.coverage.unscored.map((entry) => `<li data-effectiveness-unscored-detector="${module}/${found.tier}" data-effectiveness-part="${entry.part}"><b>${esc(entry.name)}</b>: ${esc(entry.why)}</li>`).join("")}</ul>`).join("")}`).join("");
  const accounting = effectivenessAccounting(effectivenessLedger(record, record));
  return `<section class="effectiveness effectiveness-appendix" data-effectiveness-appendix="1"><h2>Appendix: detection effectiveness, row by row</h2>
    <article data-effectiveness-source><h3>Where these numbers come from</h3><p>The measurement was read as it was written and is identified by its digest. Counts under "denominator" are the whole measured inventory: registered producers and answer-key rows across all ten modules.</p><dl data-effectiveness-unit>${effectivenessFields(effectivenessClientSource(record))}</dl></article>
    ${modules}
    <article data-effectiveness-accounting><h3>Effectiveness delivery accounting</h3><p>Produced rows equal delivered rows plus withheld rows, for result rows and for module/tier cells.</p><dl data-effectiveness-unit>${effectivenessFields(accounting)}</dl></article>
  </section>`;
}

/** Independent last-seam comparison of the emitted HTML with the document's effectiveness section. */
export function reconcileEffectivenessHtml(input, coverage, page, maskedNames) {
  const html = asRecorded(asRecorded(page, maskedNames, () => effectivenessSection(input, coverage)), maskedNames, () => effectivenessAppendix(input, coverage));
  const record = effectivenessInput(input, coverage);
  const errors = [];
  const sections = [...html.matchAll(/<section class="effectiveness" data-effectiveness-version="1">([\s\S]*?)<\/section>/g)];
  const appendices = [...html.matchAll(/<section class="effectiveness effectiveness-appendix" data-effectiveness-appendix="1">([\s\S]*?)<\/section>/g)];
  if (record === undefined) {
    if (sections.length || appendices.length) errors.push("effectiveness: a section rendered for a document that makes no per-module claim");
    return { ok: errors.length === 0, ledger: null, errors };
  }
  if (sections.length !== 1) errors.push("effectiveness: missing or duplicated section");
  const body = sections[0]?.[1] ?? "";
  if (!body.includes(`<p data-effectiveness-subject>${esc(EFFECTIVENESS_SUBJECT)}</p>`)) errors.push("effectiveness: the statement that rates are answer-key rates and that a count is not a score did not reach the section");
  if (record.state === "not-assessed") {
    if (sections[0] && sections[0][0] !== effectivenessSection(record, coverage)) errors.push("effectiveness: the not-assessed reason or the list of modules did not reach the section");
    if (appendices.length || /<[^>]*\bdata-effectiveness-(?:row=|headline=|cell=|source\b|accounting\b)/.test(html)) errors.push("effectiveness: a withheld result cannot show rows or scores");
    return { ok: errors.length === 0, ledger: effectivenessLedger(record, null), errors };
  }
  if (appendices.length !== 1) errors.push("effectiveness: missing or duplicated appendix");
  const appendix = appendices[0]?.[1] ?? "";
  // Every row has its headline up front, once, beside the module table.
  const headlines = new Map(record.rows.map((row) => [row.id, effectivenessHeadline(row)]));
  const fronted = [...body.matchAll(/<li data-effectiveness-headline="([^"]*)">([^<]*)<\/li>/g)].map((match) => [readinessText(match[1]), readinessText(match[2])]);
  for (const [id, text] of fronted) if (headlines.get(id) !== text) errors.push(`effectiveness row ${id}: the up-front headline differs from the row`);
  for (const id of headlines.keys()) if (fronted.filter(([shown]) => shown === id).length !== 1) errors.push(`effectiveness row ${id}: the headline is not up front exactly once`);
  if (fronted.length !== (html.match(/<li\b[^>]*\bdata-effectiveness-headline=/g) ?? []).length) errors.push("effectiveness: malformed or out-of-section headline");
  const rows = [];
  let matched = 0;
  for (const row of appendix.matchAll(/<article data-effectiveness-row="([^"]*)"><h4>([^<]*)<\/h4>([\s\S]*?)<\/article>/g)) {
    matched++;
    const id = readinessText(row[1]);
    const value = readinessRegion(row[3], "data-effectiveness-unit", errors, `effectiveness row ${id}`, "effectiveness");
    rows.push(value ? { id, ...value } : { id });
    // The heading is what a reader scans, so its state and every count in it must be the row's own.
    const produced = record.rows.find((candidate) => candidate.id === id);
    if (produced && readinessText(row[2]) !== effectivenessHeadline(produced)) errors.push(`effectiveness row ${id}: the visible headline differs from the row`);
  }
  if (matched !== (html.match(/<article\b[^>]*\bdata-effectiveness-row=/g) ?? []).length) errors.push("effectiveness: malformed or out-of-section row");
  const cells = [];
  let cellsMatched = 0;
  // The detectors that were not scored: named once under their module, and again with the reason in the appendix.
  if (!body.includes(`<span data-effectiveness-coverage-note>${esc(coverageNote(record))}</span>`)) errors.push("effectiveness: what the detector counts mean did not reach the section");
  const detectors = [...appendix.matchAll(/<li data-effectiveness-unscored-detector="(M\d+\/[a-z]+)" data-effectiveness-part="(true|false)"><b>([^<]*)<\/b>: ([^<]*)<\/li>/g)].map((match) => ({ at: match[1], entry: { name: readinessText(match[3]), part: match[2] === "true", why: readinessText(match[4]) } }));
  if (detectors.length !== (html.match(/<li\b[^>]*\bdata-effectiveness-unscored-detector=/g) ?? []).length) errors.push("effectiveness: malformed or out-of-section unscored detector");
  const named = [...body.matchAll(/<p data-effectiveness-unscored="(M\d+\/[a-z]+)">([^<]*)<\/p>/g)].map((match) => [match[1], readinessText(match[2])]);
  const expected = EFFECTIVENESS_MODULES.flatMap((module) => unscoredCells(record, module)).map((cell) => [`${cell.module}/${cell.tier}`, effectivenessUnscoredText(cell)]);
  if (effectivenessJson(named) !== effectivenessJson(expected) || named.length !== (html.match(/<p\b[^>]*\bdata-effectiveness-unscored=/g) ?? []).length) errors.push("effectiveness: the detectors that were not scored are not each named under their module");
  for (const cell of body.matchAll(/<td data-effectiveness-cell="(M\d+)\/([a-z]+)" data-effectiveness-state="([a-z-]+)" data-effectiveness-producers="(\d+)"(?: data-effectiveness-scored="(\d+)" data-effectiveness-in-part="(\d+)")?>([^<]*)<\/td>/g)) {
    cellsMatched++;
    const value = { module: cell[1], tier: cell[2], state: cell[3], producers: Number(cell[4]), rowIds: rows.filter((row) => row.module === cell[1] && row.tier === cell[2]).map((row) => row.id) };
    if (cell[5] !== undefined) value.coverage = { scored: Number(cell[5]), inPart: Number(cell[6]), unscored: detectors.filter(({ at }) => at === `${cell[1]}/${cell[2]}`).map(({ entry }) => entry) };
    cells.push(value);
    if (readinessText(cell[7]) !== (EFFECTIVENESS_CELL_LABEL[value.state] ? effectivenessCellText(value) : "")) errors.push(`effectiveness cell ${value.module}/${value.tier}: the visible state differs from the cell`);
  }
  if (cellsMatched !== (html.match(/<td\b[^>]*\bdata-effectiveness-cell=/g) ?? []).length) errors.push("effectiveness: malformed or out-of-section module/tier cell");
  // Equal weight: every module has its own heading, once, in module order.
  const headings = [...body.matchAll(/<h3 data-effectiveness-module="([^"]*)">/g)].map((match) => match[1]);
  if (effectivenessJson(headings) !== effectivenessJson(EFFECTIVENESS_MODULES)) errors.push("effectiveness: the modules are not each listed once, in order");
  const appendixModules = [...appendix.matchAll(/<h3 data-effectiveness-appendix-module="([^"]*)">/g)].map((match) => match[1]);
  if (effectivenessJson(appendixModules) !== effectivenessJson(EFFECTIVENESS_MODULES)) errors.push("effectiveness: the appendix does not list each module once, in order");
  // The page prints each row's client view, so that is what it is held to, row by row.
  const ledger = effectivenessLedger({ ...record, rows: record.rows.map(effectivenessClientRow) }, { rows, cells });
  errors.push(...ledger.errors.map((error) => `effectiveness ${error}`));
  const region = (attribute, label) => {
    const blocks = [...appendix.matchAll(new RegExp(`<article ${attribute}>([\\s\\S]*?)<\\/article>`, "g"))];
    if (blocks.length !== 1 || (html.match(new RegExp(`<article ${attribute}>`, "g")) ?? []).length !== 1) { errors.push(`${label}: missing or duplicated region`); return undefined; }
    return readinessRegion(blocks[0][1], "data-effectiveness-unit", errors, label, "effectiveness");
  };
  if (effectivenessJson(region("data-effectiveness-source", "effectiveness source")) !== effectivenessJson(effectivenessClientSource(record))) errors.push("effectiveness source: the result's digest, revision, date or denominator changed");
  if (effectivenessJson(region("data-effectiveness-accounting", "effectiveness accounting")) !== effectivenessJson(effectivenessAccounting(ledger))) errors.push("effectiveness accounting: declared totals differ from the actual rendered rows");
  return { ok: errors.length === 0, ledger, errors };
}

// ---------------------------------------------------------------------------
// §0 Limitations & liability — #1048
// ---------------------------------------------------------------------------
//
// docs/audit-report-skeleton.md §0 makes this REQUIRED: "point-in-time advisory; not a guarantee of
// completeness; not a substitute for a full penetration test; liability capped at fees paid. (LLC +
// this paragraph = bounded risk.)" The renderer emitted none of it, so every delivered report went
// out with no stated limitations — which reads as an unbounded warranty.
//
// The section is NEVER gated: absent operator/counsel-approved wording it renders the DRAFT below
// under a banner that makes shipping it as-is impossible to do by accident. That is deliberate — a
// report silently missing its terms is the failure this closes, so "no approved text" degrades to a
// loud draft rather than to silence.
//
// DRAFT STATUS: the wording below was drafted by the audit tooling and has NOT been reviewed by
// counsel. It is placeholder scaffolding for the real terms. Harvey #11 (form the LLC + standard
// engagement/liability terms) and #743 (trust pages, legal review) track the approval; when counsel
// signs off, the approved text goes in the findings document as `legalTerms.text` and this constant
// stops rendering.
export const DRAFT_NOTICE = "DRAFT — NOT REVIEWED BY COUNSEL";

// Each entry is one paragraph of the draft. Kept as data so a test can pin that every element the
// skeleton names (point-in-time, no-completeness-guarantee, not-a-pentest, liability cap) is present.
export const DRAFT_TERMS = [
  ["Point-in-time advisory", "This report describes the codebase as it stood at the commit and date on the cover page. It is a point-in-time advisory and says nothing about the state of the code, its configuration, or its dependencies before or after that point. Changes made after the reviewed commit — including changes made in response to this report — are not covered."],
  ["Not a guarantee of completeness", "The findings in this report are the issues this engagement identified within its stated scope. They are not a complete inventory of the defects, vulnerabilities, or risks present in the reviewed code. The absence of a finding is not evidence that a class of issue does not exist; the Module coverage and Confidence & limitations tables state what was assessed, what was not, and what each result does and does not prove."],
  ["Not a penetration test or a certification", "This is a code and configuration audit. It is not a substitute for a full penetration test, a red-team exercise, or a formal security certification or attestation, and it must not be represented as any of those to a customer, auditor, insurer, or regulator."],
  ["No warranty", "The report is provided as-is, without warranty of any kind, express or implied, including any warranty of merchantability, fitness for a particular purpose, or non-infringement. Acting on the recommendations in this report — including applying any suggested fix — remains the client's decision and the client's responsibility, and every change should be reviewed and tested by the client before it reaches production."],
  ["Limitation of liability", "To the maximum extent permitted by law, total liability arising out of or relating to this engagement is limited to the fees actually paid for it, and does not extend to indirect, incidental, consequential, special, or punitive damages, or to lost profits, revenue, or data."],
  ["Confidentiality", "This report is prepared for the named client and contains information about that client's systems. It should be handled as confidential and shared only with people who need it to act on the findings."],
];

// The scope limit sentence is DERIVED from the coverage ledger, not hand-written: the ledger already
// knows exactly which modules did not fully run and why, and a hand-typed scope paragraph would go
// stale the first time a tier was added or dropped.
export function derivedScopeLimits(coverage) {
  const rows = coverage ?? [];
  if (!rows.length) return "This engagement carried no derived coverage ledger, so the modules assessed cannot be enumerated here — treat the scope as unstated rather than complete.";
  const gaps = rows.filter((r) => r.status !== "ran");
  if (!gaps.length) return `All ${rows.length} module row(s) in the coverage ledger were assessed. Scope limits within each module are stated in the Confidence & limitations table.`;
  const list = gaps.map((g) => `${g.module}${g.instance ? ` (${g.instance})` : ""} — ${g.status}: ${g.reason ?? "no reason recorded"}`);
  return `${gaps.length} of ${rows.length} module row(s) were NOT fully assessed on this engagement, and nothing in this report warrants their subject matter: ${list.join("; ")}.`;
}

export function legalTermsSection(data) {
  const m = data.meta ?? {};
  const approved = data.legalTerms?.text;
  const banner = approved
    ? `<div style="font-size:11px;color:var(--muted);margin-bottom:8px">Engagement terms as supplied for this engagement${data.legalTerms.approvedBy ? ` (approved by ${esc(data.legalTerms.approvedBy)})` : " — no approver recorded"}.</div>`
    : `<div class="crit" style="background:#fef2f2;border-color:#fecaca">
        <div class="cu" style="color:#b3261e">⚠ ${DRAFT_NOTICE} — DO NOT DELIVER THIS REPORT AS-IS</div>
        <div>The limitations and liability wording below is <b>placeholder text generated by the audit tooling</b>. It has not been
        reviewed or approved by counsel and is not this engagement's legal terms. Replace it with counsel-approved wording
        (supply <code>legalTerms.text</code> in the findings document) before this report is delivered to a client.
        Tracked by GitLab #12 (entity + standard engagement/liability terms) and GitLab #411 (trust pages, legal review).</div>
      </div>`;
  const body = approved
    ? `<div class="kv" style="white-space:pre-wrap">${esc(approved)}</div>`
    : DRAFT_TERMS.map(([h, p]) => `<div class="kv" style="margin-top:8px"><b style="width:auto;display:block;color:#0f172a">${esc(h)}</b>${esc(p)}</div>`).join("");
  return `<h2>Limitations &amp; liability</h2>
    ${banner}
    <div class="kv" style="margin-top:8px"><b style="width:auto;display:block;color:#0f172a">Scope reviewed</b>${esc(m.scope ?? "not stated")}${m.commit ? ` Reviewed at ${esc(m.commit)}${m.date ? ` on ${esc(m.date)}` : ""}.` : ""}</div>
    <div class="kv" style="margin-top:8px"><b style="width:auto;display:block;color:#0f172a">What this engagement did not assess</b>${esc(derivedScopeLimits(data.coverage))}</div>
    ${body}`;
}

// The cover-page counterpart to the banner above: an unapproved report is marked on page one, so a
// draft can never be skimmed past on its way to a client.
export function draftTermsBadge(data) {
  return data.legalTerms?.text ? "" : `<div class="conf" style="margin-left:8px">${DRAFT_NOTICE}</div>`;
}

// The PDF's running footer. "Confidential" follows the document's own flag: it was a constant, so
// the public sample (GitLab #410), which is not confidential, carried it on every page.
export function footerLabel(unfiltered) {
  const { meta } = withholdReportMachinePaths({ meta: unfiltered }).document;
  return `${esc(meta.client)}${meta.confidential ? " — Confidential" : ""}`;
}

// ---------------------------------------------------------------------------
// The N/A rows — #1262; listed by declared class since GitLab #3157 (src/coverage-presentation.mjs)
// ---------------------------------------------------------------------------
//
// This section renders every `confidence: "N/A"` finding: the whole disclosure-row family
// (M1-EXT-00, SUP-SCOPE-00, the M9 not-assessed rows, INFRA-SCOPE-00 …) lands here, and those rows
// exist to say WHAT could not be assessed and WHY. It used to print `note ?? "Not applicable in
// context."`, and none of those rows sets `note` — so on a rendered report the reason was replaced,
// verbatim, by the one sentence the coverage guard exists to prevent: an unqualified "not
// applicable". The row survived to the deliverable and its content did not. `evidence` is where a
// not-assessed row states its scope, so it is the fallback; `note` still wins where a hand-authored
// applicability finding sets one.
// refs #1417 (operator ruling 2026-10-17, option b): a not-assessed row KEEPS its CWE/OWASP — it is
// a true grouping signal — but never in the form an assessed finding uses. findingCard labels an
// assessed row's identifiers "CWE/OWASP"; here the SAME identifiers sit under a label that says, in
// the same line, that the class was not assessed. Product-copy decision, recorded: "distinct" means
// (1) never the "CWE/OWASP" label, (2) the words "NOT assessed on this target" adjacent to the ids,
// (3) only inside this not-assessed section. It is appended after the reason, so it survives every
// branch of the `note ?? evidence ?? "Not applicable in context."` fallback. SARIF carries the same
// guarantee structurally (src/sarif.ts, `harveyCweStatus`).
// GitLab #3157: the label is the row's own class's (src/coverage-presentation.mjs). A method note's step ran, so its
// weakness class is named for reference without the words "NOT assessed"; every other row keeps the #1417 wording.
const listOf = (value) => (Array.isArray(value) ? value : value ? [value] : []);
export function notAssessedCweLine(x) {
  const ids = [...listOf(x.cwe), ...listOf(x.owasp)];
  if (!ids.length) return "";
  return `<div class="na-cwe" data-not-assessed-cwe="true">${esc(coveragePresentation(x.coverageClass).cweLabel)}: ${ids.map(esc).join(" · ")}</div>`;
}

// GitLab #2175 (operator ruling 2026-12-10): a row's `impact` is where it states the limit a client must
// read (M1-UNREAD-00: no module read these paths, so their silence is not clean), and this section printed
// only the reason, so that sentence reached findings.json and never the HTML or PDF. It renders on every
// row of the section, the applicability-gated ones included, because a gated row writes its own "only
// applies when ... is enabled" reason in its impact (gateOnAuthMethod, the auth-config gate). It
// sits before the CWE line, which stays last in the row.
function notAssessedImpactLine(x) {
  if (typeof x.impact !== "string" || !x.impact.trim()) return "";
  return `<div class="na-impact" data-not-assessed-impact="true"><b>Impact</b> ${esc(x.impact)}</div>`;
}

// GitLab #3157: the rows are listed by the class their producer declared, each group under the heading and introduction
// the shared derivation gives it (src/coverage-presentation.mjs), so a method note on a step that ran is never under words
// that say it was not assessed, and a row that declares no class is under a heading that claims nothing. Every row is
// listed exactly once, in the order it came within its group.
export function notApplicableSection(na) {
  if (!na.length) return "";
  const row = (x) => `<div class="na" id="${findingAnchor(x.id)}" data-finding-id="${findingIdAttribute(x.id)}" tabindex="-1"><span class="fid">${esc(x.id)}</span> <b>${esc(x.title)}</b> — ${esc(x.note ?? x.evidence ?? "Not applicable in context.")}${notAssessedImpactLine(x)}${notAssessedCweLine(x)}</div>`;
  return COVERAGE_PRESENTATIONS.map((presentation) => {
    const members = na.filter((x) => coveragePresentation(x.coverageClass) === presentation);
    if (!members.length) return "";
    return `<h2 data-coverage-group="${presentation.group}">${esc(presentation.heading)}</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:8px">${esc(presentation.intro)}</div>
    ${members.map(row).join("")}`;
  }).join("");
}
