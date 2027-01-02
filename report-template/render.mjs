// Audit report renderer — findings.json → hybrid HTML (dashboard cover + formal
// findings body) → PDF, using the repo's Playwright (no new dependency).
//
//   node report-template/render.mjs <findings.json> [outDir]
//
// Emits report.html, report.pdf, and page1.png (QA screenshot) in outDir.
// The findings DATA drives everything — swap the JSON per engagement, format stays.
//
// Schema note (#259): this consumes the PAID full-engagement findings.<client>.json
// (meta + findings[] with confidence/value/ease/safety) — a different, independent
// schema from QuickScanReport (src/quick-scan.ts), the FREE tier's grade/indicators/
// informational shape. quick-scan has no export into this renderer today; don't
// conflate the two when either schema changes.
//
// #1099: healthGauge/severityDonut/completenessBanner/coverageSection/limitationsSection are
// exported (only) so they have a test — see src/report-render.test.ts, same pattern sections.mjs
// already established (report-sections.test.ts) rather than testing them where they were unhomed.
// The bottom of this file (reading argv, launching Chromium) stays a script, not a library.

import fs from "node:fs";
import { isLabelledNote } from "../src/sample-note-labels.mjs";
import { assertsFinding, coveragePresentation, isCoverageRow } from "../src/coverage-presentation.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadTs } from "./load-ts.mjs";
import { capActionPlan, rollupFindings } from "./rollup.mjs";
import { assertFindingNavigation, findingAnchor, findingIdAttribute } from "./navigation.mjs";
import { builtBundleSection, draftTermsBadge, effectivenessAppendix, effectivenessSection, esc, escAttr, footerLabel, journeyCoverageSection, legalTermsSection, notApplicableSection, notAssessedCweLine, PAGE_LABELS, printingNames, readinessDiffSection, readinessSection, reconcileBuiltBundleHtml, reconcileEffectivenessHtml, reconcileJourneyCoverageHtml, reconcileReadinessDiffHtml, reconcileReadinessHtml, tenantIsolationLines, testQualityBlock } from "./sections.mjs";
import { DISPOSITIONS, DISPOSITION_LABELS, baselineIntegrityErrors, conservationIntegrityErrors, findingModule, ledgerWithinBudget, populationSummary, prepareFindings } from "./dispositions.mjs";
const { withheldNotice, withholdReportMachinePaths } = await loadTs("../src/machine-paths.ts", import.meta.url);
const { affectedRangeSentence } = await loadTs("../src/affected-range.ts", import.meta.url);
const { redactTerminalLine } = await loadTs("../src/terminal-controls.ts", import.meta.url);
const { mayDeclareWithinBudget } = await loadTs("../src/findings.ts", import.meta.url);
const { documentRows, printedList, printedLocation, printedLocations, printedNames, redactedPath } = await loadTs("../src/scan/evidence-label.ts", import.meta.url);
// A validator's line can quote a finding's id, which can hold a client's object name (GitLab #3916).
const quoted = (errors) => errors.map((error) => redactTerminalLine(error)).join("; ");
const { assembleReadinessBuiltBundleDocumentV1, assertReadinessBuiltBundlePreservedV1, reconcileReadinessBuiltBundleFindingsV1, validateReadinessBuiltBundleDocumentV1 } = await loadTs("../src/audit-built-bundle-evidence.ts", import.meta.url);

const SEV = {
  Critical: { c: "#b3261e", o: 0 },
  High: { c: "#d9730d", o: 1 },
  Medium: { c: "#b88600", o: 2 },
  Low: { c: "#3b7ea1", o: 3 },
  Perf: { c: "#7c3aed", o: 4 },
  Info: { c: "#64748b", o: 5 },
  Watch: { c: "#475569", o: 6 },
};
const bftb = (f) => Math.round((f.value * f.ease * f.safety) / 125 * 100);
// Priority heat: highest bang-for-the-buck = deep red (fix first), sliding continuously through
// orange to amber as the score drops. Never green — green reads as "all clear", and every BFTB
// row is something to fix. Continuous hue, not discrete buckets.
const bftbColor = (s) => {
  const t = Math.max(0, Math.min(1, s / 100)); // 1 = top priority
  const hue = Math.round(45 - 45 * t);         // 45 (amber) → 0 (red)
  const light = Math.round(47 - 7 * t);        // deepen toward red at the top
  return `hsl(${hue}, 88%, ${light}%)`;
};

const findingLink = (f, text) => `<a class="finding-link" href="#${findingAnchor(f.id)}" data-finding-link="${findingIdAttribute(f.id)}">${esc(text)}</a>`;

// SVG arc helper (degrees; 0 = +x axis, sweeps clockwise in screen coords).
const pol = (cx, cy, r, deg) => [cx + r * Math.cos((deg * Math.PI) / 180), cy + r * Math.sin((deg * Math.PI) / 180)];
function arc(cx, cy, r, a0, a1, color, w) {
  const [x0, y0] = pol(cx, cy, r, a0);
  const [x1, y1] = pol(cx, cy, r, a1);
  const large = a1 - a0 > 180 ? 1 : 0;
  return `<path d="M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}" fill="none" stroke="${color}" stroke-width="${w}" stroke-linecap="round"/>`;
}

export function healthGauge(v) {
  const frac = Math.max(0, Math.min(1, v / 10));
  const col = v >= 7 ? "#15803d" : v >= 4 ? "#ca8a04" : "#b3261e";
  return `<svg width="190" height="120" viewBox="0 0 190 120">
    ${arc(95, 100, 72, 180, 360, "#e5e7eb", 14)}
    ${arc(95, 100, 72, 180, 180 + frac * 180, col, 14)}
    <text x="95" y="92" text-anchor="middle" font-size="34" font-weight="800" fill="#0f172a">${v}</text>
    <text x="95" y="112" text-anchor="middle" font-size="12" fill="#64748b">/ 10 health</text>
  </svg>`;
}

export function severityDonut(counts) {
  const entries = Object.entries(counts).filter(([, n]) => n > 0).sort((a, b) => SEV[a[0]].o - SEV[b[0]].o);
  const total = entries.reduce((s, [, n]) => s + n, 0);
  const geometricDivisor = total || 1;
  let a = -90;
  const segs = entries.map(([sev, n]) => {
    const sweep = (n / geometricDivisor) * 360;
    const p = arc(70, 70, 52, a + 1, a + sweep - 1, SEV[sev].c, 16);
    a += sweep;
    return p;
  }).join("");
  return `<svg width="140" height="140" viewBox="0 0 140 140">${segs}
    <text x="70" y="66" text-anchor="middle" font-size="26" font-weight="800" fill="#0f172a">${total}</text>
    <text x="70" y="84" text-anchor="middle" font-size="10" fill="#64748b">findings</text></svg>`;
}

function bftbBars(items) {
  return items.map((f) => {
    const s = bftb(f);
    return `<div class="bar-row"><div class="bar-score" style="color:${bftbColor(s)}">${s}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${s}%;background:${bftbColor(s)}"></div></div>
      <div class="bar-label">${findingLink(f, f.title)}</div></div>`;
  }).join("");
}

// CWE/OWASP identifiers (#455) — absent unless the scanner populated them, so a finding with no
// defensible mapping renders exactly as before (no empty "CWE: —" line).
// GitLab #1453: a not-applicable row reaches findingCard too (the built-bundle candidate tail), so it
// takes the same not-assessed form as notApplicableSection; "CWE/OWASP" is the assessed label (GitLab #1417).
// GitLab #3157: so does any row that declares a coverage class, whatever its population.
function cweOwaspLine(f) {
  if (isCoverageRow(f)) return notAssessedCweLine(f);
  const parts = [
    ...(f.cwe ?? []).map((id) => esc(id)),
    ...(f.owasp ?? []).map((id) => esc(id)),
  ];
  if (parts.length === 0) return "";
  return `<div class="kv"><b>CWE/OWASP</b> ${parts.join(" · ")}</div>`;
}

// #1077: the rule's own remediation links (semgrep metadata.references + its source page) —
// absent unless the source declared any (e.g. every one of Harvey's own harvey-* rules today, which
// carry no references, so the Fix line above stays the generic placeholder for those).
function referencesLine(f) {
  if (!f.references?.length) return "";
  const links = f.references.map((r) => `<a href="${escAttr(r)}">${esc(r)}</a>`).join(" · ");
  return `<div class="kv"><b>References</b> ${links}</div>`;
}

// #825: the paid-tier applicable diff, in the report the client actually reads.
//
// `Finding.suggestedFix` is written by exactly one place — src/fix/attach.ts — which refuses to
// attach unless the diff verified green AND the engagement is paid AND the finding clears the same
// severity/confidence floor the ticket filer applies. So its presence here IS the gate; this
// renderer re-decides none of it, exactly as ticketBody does not.
//
// Why it exists: #825's diff reached filed tickets (src/trackers/fix-diff.ts renderFixSection) and
// stopped there. The written report is the deliverable a client reads first, and it showed the prose
// `fix` while the verified patch — the thing the paid tier is sold on — was dropped at the render
// seam. That is the producer→consumer gap #825 exists to close, one step further out than the
// ticket body. Rendering mirrors the ticket: the diff under the prose Fix, marked inert, followed by
// what was actually checked (never a bare "verified", which is a claim with no content behind it).
function suggestedFixBlock(f) {
  const sf = f.suggestedFix;
  if (!sf?.verified || !sf.diff.trim()) return "";
  return `<div class="sfix">
    <div class="cu">Suggested fix — inert, for review. Harvey does not apply it.</div>
    <pre class="diff">${esc(sf.diff.replace(/\n+$/, ""))}</pre>
    ${sf.verification ? `<div class="sfv">Mechanically verified: ${esc(sf.verification)}</div>` : ""}
  </div>`;
}

// GitLab #1708: why the line was flagged. `taintTrace` is the source -> intermediate variables -> sink path
// a taint-mode rule found; `sourceSnippet` is the few lines of the target around the finding. Both were
// read from the target at scan time and redacted before they were stored, so this only formats them; a
// finding that carries neither renders exactly as before.
function traceBlock(f) {
  const trace = f.taintTrace;
  if (!trace) return "";
  const row = (label, step) => `<li><span class="tl">${label}</span> <code>${esc(f.location.replace(/:\d+(?::\d+)?$/, ""))}:${esc(step.line)}</code> <code class="tt">${esc(step.text)}</code></li>`;
  return `<div class="kv trace"><b>Taint trace</b> (source to sink, as the scanner read it)<ol>${[
    row("Source", trace.source),
    ...trace.intermediates.map((step) => row("Via", step)),
    row("Sink", trace.sink),
  ].join("")}</ol></div>`;
}

function snippetBlock(f) {
  const snippet = f.sourceSnippet;
  if (!snippet) return "";
  const rows = snippet.lines.map((line, i) => {
    const number = snippet.startLine + i;
    return `<span class="sl${number === snippet.highlight ? " hit" : ""}">${esc(String(number).padStart(4, " "))}  ${esc(line)}</span>`;
  }).join("\n");
  return `<div class="kv"><b>Source</b> around <code>${esc(f.location)}</code> (excerpt read at scan time)<pre class="snip">${rows}</pre></div>`;
}

function findingCard(f) {
  const s = bftb(f);
  const sc = SEV[f.severity]?.c ?? "#64748b";
  return `<article class="finding" id="${findingAnchor(f.id)}" data-finding-id="${findingIdAttribute(f.id)}" tabindex="-1">
    <div class="finding-head">
      <span class="fid">${esc(f.id)}</span>
      <span class="ftitle">${esc(f.title)}</span>
      <span class="badge" style="background:${sc}">${esc(f.severity)}</span>
      <span class="badge bftb" style="background:${bftbColor(s)}">BFTB ${s}</span>
      <span class="badge" style="background:#475569">${esc(DISPOSITION_LABELS[f.assessment.disposition])}</span>
      ${f.coverageClass === undefined ? "" : `<span class="badge" style="background:#475569">${esc(coveragePresentation(f.coverageClass).label)}</span>`}
      ${baselineBadge(f)}
      ${f.onHotspot ? `<span class="badge" style="background:#7c3aed" title="On an M3 churn×complexity hotspot — higher remediation priority">🔥 Hotspot${f.hotspotRank ? ` #${f.hotspotRank}` : ""}</span>` : ""}
      ${f.dataClass?.escalatedFrom ? `<span class="badge" style="background:#be123c" title="${escAttr(f.dataClass.reason)}">↑ ${esc(f.dataClass.escalatedFrom)} · ${esc(f.dataClass.categories.join("/"))}</span>` : ""}
    </div>
    <div class="finding-meta">${esc(f.category)} · ${esc(f.taxonomy)} · <code>${esc(f.location)}</code> · <span class="status">${esc(f.status)}</span>
      · <span class="vesc">V${f.value}·E${f.ease}·S${f.safety}</span></div>
    ${cweOwaspLine(f)}
    ${f.dataClass ? `<div class="kv"><b>Data class</b> ${esc(f.dataClass.reason)}</div>` : ""}
    <div class="kv"><b>Evidence</b> ${esc(f.evidence)}</div>
    ${traceBlock(f)}
    ${snippetBlock(f)}
    <div class="kv"><b>Disposition</b> ${esc(f.assessment.reason)} Review: ${esc(f.assessment.reviewStatus)}. Source: ${esc(f.assessment.sourceScope)} / ${esc(f.assessment.evidenceKind)}. Scanner confidence: ${esc(f.confidence)}.</div>
    ${f.assessment.review ? `<div class="kv"><b>Review evidence</b> ${esc(f.assessment.review.reviewer)}: ${esc(f.assessment.review.evidence.join("; "))}</div>` : ""}
    ${f.assessment.supersededBy ? `<div class="kv"><b>Replaced by</b> ${esc(f.assessment.supersededBy.artifact)} — ${esc(f.assessment.supersededBy.reason)}</div>` : ""}
    ${f.note ? `<div class="kv"><b>Note</b> ${esc(f.note)}</div>` : ""}
    <div class="kv"><b>Impact</b> ${esc(f.impact)}</div>
    <div class="kv"><b>Fix</b> ${esc(f.fix)}</div>
    ${f.affectedRange ? `<div class="kv">${esc(affectedRangeSentence(f))}</div>` : ""}
    ${suggestedFixBlock(f)}
    ${referencesLine(f)}
    ${f.lowConfidenceMatch ? `<div class="crit"><div class="cu">⚠ Possible carry-over — confirm manually:</div>
      <div>Possible prior finding <b>${esc(f.lowConfidenceMatch)}</b>. Identity remains unresolved; this pair does not establish a new or resolved defect.</div></div>` : ""}
    ${f.baselineReason ? `<div class="kv"><b>Comparison</b> ${esc(f.baselineReason)}</div>` : ""}
    ${f.okWhen || f.notOkWhen ? `<div class="crit"><div class="cu">When this is OK vs. not — confirm against your design:</div>
      ${f.okWhen ? `<div><span class="ok">✓ OK when</span> ${esc(f.okWhen)}</div>` : ""}
      ${f.notOkWhen ? `<div><span class="notok">✗ Not OK when</span> ${esc(f.notOkWhen)}</div>` : ""}</div>` : ""}
  </article>`;
}

function dependencyMetadataSection(findings) {
  const receipts = findings.filter((finding) => finding.dependencyMetadataEvidence);
  if (receipts.length === 0) return "";
  const blocks = receipts.map((finding) => {
    const receipt = finding.dependencyMetadataEvidence;
    const rows = receipt.outcomes.map((outcome) => `<tr>
      <td class="b"><code>${esc(outcome.coordinate)}</code></td>
      <td>${esc(outcome.status)}</td>
      <td>${esc(outcome.installScriptAssessment)}</td>
      <td>${esc(outcome.license ?? "—")}</td>
      <td><code>${esc(outcome.provenance)}</code>${outcome.detail ? `<br>${esc(outcome.detail)}` : ""}</td>
    </tr>`).join("");
    return `<h3>${esc(finding.id)} — ${receipt.processed} of ${receipt.population} packages recorded</h3>
      <table class="dep-metadata"><tr><th>Package identity</th><th>Metadata status</th><th>Install script</th><th>License</th><th>Provenance / cause</th></tr>${rows}</table>`;
  }).join("");
  return `<h2>Dependency metadata outcomes</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:8px">Every assessed package is listed with its exact coordinate, metadata status, install-script result, and source. Unsupported or failed outcomes state their cause in the final column.</div>
    ${blocks}`;
}

// Keep large groups bounded, but every summary destination needs its own usable detail.
// Linked members beyond the representatives expand on navigation and are opened for PDF export.
function groupCard(g) {
  const sc = SEV[g.severity]?.c ?? "#64748b";
  const linked = g.withheld.filter((f) => f._linked);
  const withheld = g.withheld.filter((f) => !f._linked);
  const withheldLocs = withheld
    .map((f) => `<div><span class="fid">${esc(f.id)}</span> <code>${esc(f.location)}</code></div>`)
    .join("");
  const withheldReasons = new Map();
  for (const finding of withheld) {
    const reason = finding.assessment?.reason;
    if (!reason?.trim()) continue;
    const entry = withheldReasons.get(reason) ?? [];
    entry.push(finding.id);
    withheldReasons.set(reason, entry);
  }
  const withheldReasonRows = [...withheldReasons.entries()]
    .map(([reason, ids]) => `<li><b>${ids.length} withheld finding(s):</b> ${esc(reason)}<br><span class="withheld-reason-ids">Finding ID${ids.length === 1 ? "" : "s"}: ${ids.map((id) => `<span class="fid">${esc(id)}</span>`).join(", ")}</span></li>`)
    .join("");
  return `<div class="group" data-shape="${findingIdAttribute(JSON.stringify([g.taxonomy, g.severity, g.disposition]))}">
    <div class="group-head">
      <span class="badge" style="background:${sc}">${esc(g.severity)}</span>
      <span class="group-title">${esc(g.taxonomy)}</span>
      <span class="group-count">${g.count} findings of this shape — ${g.representatives.length + linked.length} available in full</span>
    </div>
    ${g.representatives.map(findingCard).join("")}
    ${linked.length ? `<details class="linked-findings"><summary>${linked.length} additional finding details referenced by recommendations</summary>${linked.map(findingCard).join("")}</details>` : ""}
    ${withheld.length ? `<div class="group-rest">
      <b>${withheld.length} more ${esc(g.severity)} finding(s) of this shape are not individually rendered.</b>
      Every one is in the machine-readable findings.json (and the SARIF export when produced) with its
      full evidence and fix; locations below.
      ${withheldReasonRows ? `<div class="withheld-reasons"><b>Withheld assessment reasons (${withheldReasons.size})</b><ul>${withheldReasonRows}</ul></div>` : ""}
      <details><summary>All ${withheld.length} withheld locations</summary>${withheldLocs}</details>
    </div>` : ""}
  </div>`;
}

// Engagement baseline diff (#457). A per-finding badge showing its standing vs the prior audit:
// "new" this quarter, or "carried over" (persistent). Absent baselineStatus (no baseline supplied)
// ⇒ no badge, so a first-time engagement renders exactly as before.
const BASELINE_BADGE = {
  new: { label: "NEW", c: "#fff", bg: "#b3261e" },
  persistent: { label: "CARRIED OVER", c: "#334155", bg: "#e2e8f0" },
  unresolved: { label: "UNRESOLVED COMPARISON", c: "#334155", bg: "#e2e8f0" },
  checkpoint: { label: "SAME-RUN CHECKPOINT", c: "#334155", bg: "#e2e8f0" },
  "tool-change": { label: "TOOL / RULE CHANGE", c: "#334155", bg: "#e2e8f0" },
  "scope-change": { label: "SCOPE CHANGE", c: "#334155", bg: "#e2e8f0" },
  incompatible: { label: "UNCOMPARABLE", c: "#334155", bg: "#e2e8f0" },
};
function baselineBadge(f) {
  const b = BASELINE_BADGE[f.baselineStatus];
  return b ? `<span class="badge" style="background:${b.bg};color:${b.c}">${b.label}</span>` : "";
}

// The progress banner — the client-facing lead when a re-audit consumed a baseline (#457). Resolved
// is the good number and leads; new is the number to act on. A resolved count with no persistent/new
// still renders, because "you closed everything" is the strongest possible progress statement.
function baselineBanner(baseline) {
  if (!baseline.comparison) return `<div class="progress"><b>Uncomparable legacy baseline</b> — engagement, source, producer and scope provenance are missing. Prior summary counts are withheld; they do not establish remediation or regression.</div>`;
  const { resolved, persistent, new: added } = baseline.counts;
  const c = baseline.comparison;
  const d = c.denominators;
  const label = { "source-change": "Source changes", "same-source": "Same source revision", "same-run-checkpoint": "Same engagement checkpoint", "tool-change": "Producer or rule changes", "scope-change": "Assessed scope changes", incompatible: "Comparison not established" }[c.kind];
  return `<div class="progress">
    <div class="progress-title" data-comparison-kind="${escAttr(c.kind)}">Comparison: ${esc(label)}${baseline.priorLabel ? ` (${esc(baseline.priorLabel)})` : ""}</div>
    <div data-comparison-denominators>Prior population ${d.prior}; current population ${d.current}; matched evidence ${d.matched}. Comparable current defects/health findings ${d.comparableCurrent}; comparable prior ${d.comparablePrior}. Unresolved current ${d.unresolvedCurrent}; unresolved prior ${d.unresolvedPrior}.</div>
    ${c.limitations.map((reason) => `<div class="comparison-limit">${esc(reason)}</div>`).join("")}
    <div class="progress-stats">
      <div class="pstat"><div class="pnum" style="color:#15803d">${resolved}</div><div class="plabel">Resolved in comparable scope</div></div>
      <div class="pstat"><div class="pnum" style="color:#334155">${persistent}</div><div class="plabel">Matched current evidence</div></div>
      <div class="pstat"><div class="pnum" style="color:#b3261e">${added}</div><div class="plabel">New in comparable scope</div></div>
    </div>
  </div>`;
}

function digestLabel(value) {
  return `${value.slice(0, 12)}…${value.slice(-8)}`;
}

function evidenceState(binding) {
  if (!binding.complete) return "Incomplete";
  return binding.stable ? "Complete and stable" : "Complete at capture; source was changing";
}

function auditContextSection(context) {
  if (!context) return "";
  const provenance = context.provenance;
  const observations = provenance?.moduleObservations ?? [];
  const gaps = observations.filter((row) => row.status !== "examined");
  const limitations = context.limitations ?? [];
  const scopeStatus = context.scopeComplete ? "Complete for the stated scope" : "Partial for the stated scope";
  const scopeClass = context.scopeComplete ? "context-complete" : "context-partial";
  const limitationRows = limitations.length
    ? limitations.map((reason) => `<div class="context-limit"><b>Scope limitation</b> ${esc(reason)}</div>`).join("")
    : context.scopeComplete ? "" : '<div class="context-limit"><b>Scope limitation</b> This audit context is partial; consult the machine-readable report for the retained evidence record.</div>';
  const bindingRows = provenance?.inputBindings.map((binding) => `<tr>
    <td>${esc(binding.role)}</td><td>${esc(binding.identity)}</td><td>${binding.complete ? "Complete" : "Incomplete"}</td><td><code>${esc(digestLabel(binding.sha256))}</code></td>
  </tr>`).join("") ?? "";
  const observationRows = observations.map((row) => `<tr>
    <td>${esc(row.module)} / ${esc(row.instance)}</td><td>${esc(row.status)}</td><td>${row.unitsExamined}</td><td>${esc(row.scope)}${row.reason ? `<br><b>Reason:</b> ${esc(row.reason)}` : ""}</td>
  </tr>`).join("");
  return `<section class="audit-context" data-audit-context="${escAttr(context.kind)}">
    <h2>Audit evidence context</h2>
    <div class="context-summary">
      <span class="context-status ${scopeClass}">${scopeStatus}</span>
      <div><b>${esc(context.target.id)}</b> at <code>${esc(context.target.revision)}</code></div>
      <div>${esc(context.assessedScope.join("; "))}</div>
      <div class="context-note">This section describes what the audit examined and where evidence is incomplete. It is separate from findings and does not claim that unexamined areas have no issues.</div>
    </div>
    ${limitationRows}
    ${provenance ? `<details class="context-details"><summary>Evidence identity and module observations</summary>
      <div class="context-grid">
        <div><b>Target source</b><br>${esc(evidenceState(provenance.target))}<br><code>${esc(digestLabel(provenance.target.contentSha256))}</code>${provenance.target.gitRevision ? `<br>Git ${esc(provenance.target.gitRevision)}` : ""}</div>
        <div><b>Harvey engine</b><br>${esc(evidenceState(provenance.engine))}<br><code>${esc(digestLabel(provenance.engine.contentSha256))}</code></div>
        <div><b>Producer identity</b><br>${provenance.producerIdentityComplete ? "Complete" : "Incomplete"}<br><code>config ${esc(digestLabel(provenance.configurationSha256))}</code></div>
      </div>
      <div class="context-note">${observations.length} module observation(s): ${observations.length - gaps.length} examined, ${gaps.length} not assessed or legacy. ${provenance.commandReceiptSha256.length} command receipt(s) retained.${provenance.retainedBindingSha256 ? ` Retained evidence binding <code>${esc(digestLabel(provenance.retainedBindingSha256))}</code>.` : ""}</div>
      ${bindingRows ? `<h3>Input bindings</h3><table class="cov"><tr><th>Role</th><th>Identity</th><th>Coverage</th><th>Content identity</th></tr>${bindingRows}</table>` : '<div class="context-limit"><b>Input bindings</b> No input bindings were recorded.</div>'}
      ${observationRows ? `<h3>Module observations</h3><table class="cov"><tr><th>Module / instance</th><th>Status</th><th>Units</th><th>Scope / reason</th></tr>${observationRows}</table>` : '<div class="context-limit"><b>Module observations</b> No module observations were recorded.</div>'}
    </details>` : '<div class="context-limit"><b>Execution provenance</b> No fresh-execution binding accompanies this report.</div>'}
  </section>`;
}

// Resolved findings — closed since the prior audit. Listed so the client sees exactly what improved,
// not just a count. These come from the baseline, not the current run, and are not in the findings
// body above.
function resolvedSection(resolved) {
  const rows = resolved.map((x) => `<div class="na"><span class="fid" style="color:#15803d">✓ ${esc(x.id)}</span> <b>${esc(x.title)}</b> — <span style="color:var(--muted)">${esc(x.category)} · ${esc(x.taxonomy)} · <code>${esc(x.location)}</code></span></div>`).join("");
  return `<h2>Resolved since last audit</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:8px">Prior reviewed defects or actionable health findings absent from comparable, completely assessed current scope. Tool and scope changes and uncertain identity pairs are excluded.</div>
    ${rows}`;
}

export function conservationSection(ledger, { publicSample = false } = {}) {
  // A public sample lists one finding per kind of its source run, so that run's ledger cannot reconcile to the findings listed here (GitLab #3077). Its document carries a ledger restated for its own findings when the capture holds the run's (src/sample-report.ts, GitLab #3100), and this line only for a capture that predates it. Exported so the sample's PDF check reads the text this prints.
  if (!ledger && publicSample) return "<div>This sample lists one finding per kind of its source run, so that run's raw occurrence ledger is not reproduced here.</div>";
  if (!ledger) return "<div>Raw producer capture counts were not supplied. The population above counts the observations supplied to this report.</div>";
  return `<section class="conservation"><h2>Raw occurrence accounting</h2>
    <div>Produced ${ledger.produced} = delivered ${ledger.deliveredFromProduced} + deduplicated ${ledger.deduped} + suppressed ${ledger.suppressed} + capped ${ledger.capped} + not applicable ${ledger.notApplicable} + within budget ${ledgerWithinBudget(ledger)}. Synthesized disclosures: ${ledger.synthesized}.</div>
    ${ledger.rows.map((row) => `<div class="accounted-occurrence"><b>${esc(row.id)}</b> — ${esc(row.disposition)} (${row.count ?? 1}): ${esc(row.reason || "Unaccounted occurrence — delivery is incomplete")}${row.contentKey ? ` <code>${esc(row.contentKey)}</code>` : ""}</div>`).join("")}
  </section>`;
}

// GitLab #3970: the accounting rows quote locations inside their sentences. Each recorded one prints as its card does; the
// rest of the sentence is masked around it, because a second pass over a masked name would take its number and line. A row is
// compared only with the locations recorded under its own id. A budget measurement's rows quote routes, not paths, and their
// producer redacted them: a second pass hides the word after a route such as /resetPassword (GitLab #2192). The render checks
// read the ledger this returns. `names` is the name step of the whole document.
export function printedLedger(ledger, findings, names = printedNames(findings)) {
  if (!ledger) return ledger;
  const quoted = new Map();
  const measured = new Set();
  for (const f of findings) {
    for (const a of f.absorbed ?? []) {
      const id = `${a.ruleId}@${a.location}`;
      quoted.set(id, (quoted.get(id) ?? new Set()).add(a.location).add(f.location));
      if (mayDeclareWithinBudget(f)) measured.add(id);
    }
  }
  const shown = (text, places) => places
    .reduce((parts, place) => parts.flatMap((part) => (part.done ? [part] : part.text.split(place).flatMap((piece, i) => [...(i ? [{ text: printedLocation(place), done: true }] : []), { text: piece }]))), [{ text }])
    .map((part) => (part.done ? part.text : redactedPath(part.text)))
    .join("");
  // GitLab#4095: the recorded names leave the row and its places first, so the rule below never masks part of one.
  const listed = names.listed ?? ((text) => text);
  const rows = ledger.rows.map((row) => {
    if (measured.has(row.id)) return names(row);
    const places = [...(quoted.get(row.id) ?? [])].filter((place) => typeof place === "string").map(listed).filter((place) => printedLocation(place) !== place).sort((a, b) => b.length - a.length);
    return names({ ...row, id: shown(listed(row.id), places), reason: shown(listed(row.reason), places) });
  });
  return { ...ledger, rows };
}

// Per-module coverage badge palette (#349). "Not assessed" is deliberately alarming: a module that
// never ran contributes no findings, and without this row that silence reads as "clean".
const COV = {
  ran: { label: "Assessed", c: "#15803d", bg: "#f0fdf4", bd: "#bbf7d0" },
  partial: { label: "Partial", c: "#b88600", bg: "#fffbeb", bd: "#fde68a" },
  "requires-live-run": { label: "Not assessed", c: "#b3261e", bg: "#fef2f2", bd: "#fecaca" },
};

// One count for the cover and the coverage intro, so the two cannot disagree (GitLab #4311).
function fullyAssessedCount(rows) {
  return rows.filter((r) => r.status === "ran").length;
}

// The report's completeness claim, derived from the coverage ledger — never from the operator's
// free-text meta.headline (#509). Mirrors src/audit-completeness.ts's deriveCompleteness (same
// duplication pattern as bftb() above: render.mjs is plain JS, not built from src/*.ts). Renders
// ahead of meta.headline so a "the audit is done" headline can never talk over a ledger that
// disagrees — the ATC incident this closes. No ledger (hand-authored legacy doc) ⇒ no banner.
export function completenessBanner(rows) {
  if (!rows?.length) return "";
  const gaps = rows.filter((r) => r.status !== "ran");
  if (!gaps.length) {
    return `<div class="headline"><b>Full ${rows.length}-module audit</b> — all modules assessed.</div>`;
  }
  const gapList = gaps.map((g) => `${esc(g.module)} (${esc(g.status)})`).join(", ");
  return `<div class="headline" style="background:#fef2f2;border-color:#fecaca">
    <b style="color:#b3261e">Partial audit — ${fullyAssessedCount(rows)}/${rows.length} modules fully assessed.</b>
    Not fully run: ${gapList}. See Module coverage below for reasons.</div>`;
}

// The derived coverage ledger, rendered as the report's authoritative coverage statement (#349).
// Replaces the hand-typed meta.outOfScope as the source of truth; outOfScope is demoted to a note.
export function coverageSection(rows, m) {
  const body = rows.map((r) => {
    // #682: a partial whose status is a BLOCKED sub-step (its sibling sub-step still ran and
    // surfaced findings) is badged distinctly from an ordinary partial — the reader must be able to
    // tell "we ran part of this and here's what we found" from "produced nothing".
    const blocked = r.status === "partial" && r.subStatus === "sub-step-blocked";
    const s = blocked
      ? { label: "Partial — sub-step blocked", c: "#b88600", bg: "#fffbeb", bd: "#fde68a" }
      : COV[r.status] ?? COV["requires-live-run"];
    // #1555: the column header promises "What ran / why not", and this branch used to deliver only
    // ONE of them — `detail` on a `ran` row, `reason` otherwise. So a `partial` row's `detail`, which
    // is what the module DID run, never reached the client. That silently dropped the #502 warning
    // ("no M3 hotspot focus — the semantic pass was NOT hotspot-prioritized") the moment #1553 made
    // M1 correctly read `partial` in a realistic engagement: still in findings.json, gone from the
    // report a person reads. Render both — detail first (what ran), then the reason it fell short —
    // rather than merging them, because they answer different questions and a reader must be able to
    // tell "we ran the mechanical tier but not the semantic one" from "we ran nothing".
    // GitLab #2983: the limits of the method (`notes`) are what a `ran` row says about what this kind of
    // assessment does not establish. They render last, labelled, so they are never read as a gap.
    const note = [r.detail, r.reason].filter((t) => t && t.trim()).map(esc).join("<br>");
    const limits = (r.notes ?? []).filter((t) => t && t.trim()).map((t) => (isLabelledNote(t) ? `<span class="cov-note">${esc(t)}</span>` : `<span class="cov-note"><b>${coveragePresentation("method-limit").label}:</b> ${esc(t)}</span>`)).join("<br>");
    // GitLab #3037, #3157: a coverage notice on the row is labelled by its class, from the shared derivation
    // (src/coverage-presentation.mjs): scope left out of the run and a layer the app does not hold leave the badge at
    // Assessed; a core step that did not run is what reads Partial.
    const notices = (r.notices ?? []).filter((n) => n && n.text && n.text.trim()).map((n) => `<span class="cov-note"><b>${coveragePresentation(n.class).label}:</b> ${esc(n.id ? `${n.id}: ${n.text}` : n.text)}</span>`).join("<br>");
    // #506: a per-app/per-DB row names its instance so a monorepo's second app/DB is a visible row,
    // never folded into the module's headline.
    const area = r.instance ? `${esc(r.name)} <span style="color:var(--muted)">· ${esc(r.instance)}</span>` : esc(r.name);
    return `<tr><td class="b">${esc(r.module)}</td><td>${area}</td>
      <td><span class="cov-badge" style="color:${s.c};background:${s.bg};border:1px solid ${s.bd}">${s.label}</span></td>
      <td>${[note, limits, notices].filter(Boolean).join("<br>")}</td></tr>`;
  }).join("");
  const notAssessed = rows.filter((r) => r.status === "requires-live-run").length;
  const intro = notAssessed
    ? `A module marked <b style="color:#b3261e">Not assessed</b> produced no findings because it did not run — <b>this is not a clean result</b>; the reason is stated.`
    : rows.some((r) => r.status === "partial")
      ? `${fullyAssessedCount(rows)} of ${rows.length} modules were fully assessed; the rest were assessed in part, with the reason in each row below.`
      : "Every module was assessed.";
  return `<h2>Module coverage</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:6px">Every audit module, and whether each was assessed on this engagement. ${intro}</div>
    <table class="cov"><tr><th>Module</th><th>Area</th><th>Status</th><th>What ran / why not</th></tr>${body}</table>
    <div class="kv" style="margin-top:10px"><b>Out of scope</b> ${esc(m.outOfScope)}</div>`;
}

// Per-module confidence & known limitations (#822). Competitors sell on a transparent-limitations
// story; before this, Harvey's hedges (unverified advisor path, lab-not-field CWV, packet-not-
// verdict, mechanical-tier precision) lived scattered across code comments/docs, invisible to the
// client. These are properties of the METHOD itself — not derived from what fired this engagement
// — so the table is static and renders one line per module regardless of findings. Keyed by module
// id to match audit-coverage.ts's AUDIT_MODULES / the coverage ledger's r.module (same manual-sync
// mirroring note as coverageSection above: render.mjs is plain JS, not built from src/*.ts).
const MODULE_LIMITATIONS = {
  M1: { name: "Multi-tenant security", note: "Mechanical/config detectors are pattern-based against a calibration corpus, not exhaustive. LLM semantic findings carry a Confidence tag (Likely/Review) until manually confirmed. Live RLS/policy review needs connected-tier DB access." },
  M2: { name: "Local pen-test (dynamic)", note: "Proves isolation against a freshly seeded local stack with synthetic tenants — confirms the app as configured, not production data or config drift since deploy." },
  M3: { name: "Hotspot analysis", note: "Churn × complexity ranking depends on git history depth; a shallow clone or young repo yields a thin signal." },
  M4: { name: "Duplication", note: "Mechanical clone detection; some duplication may be intentional (generated code, fixtures) — reviewed, not auto-excluded." },
  M5: { name: "Slop / dead code", note: "Flags candidate unused exports/code mechanically; some may be public API or dynamically referenced — review before pruning." },
  M6: { name: "Simplification / maintainability", note: "The free tier is non-grading indicators only. The paid verdict is a reviewed judgment over a packet — an unreviewed packet is not a verdict." },
  // #1279's code-tier precision hedge. The number is a FIELD number and must stay one: it comes
  // from #1261's row-by-row triage of the pinned external corpus against source, NOT from
  // `validate-precision.ts`, whose 100.0% is scored over fixtures this repo authored (one planted
  // instance per class, one lookalike per catalogued FP shape) and is therefore a statement about
  // the corpus, not about the scanner. Do not "update" this to the labeled-corpus figure.
  // MEASURED 2026-07-28 — `pnpm exec tsx src/cli/static-detect.ts <clone>` at each pinned commit,
  // every graded row then read against its own source; method and per-class splits are recorded
  // in src/scan/external-corpus.ts's M7 notes. Re-measure and re-date this sentence whenever an
  // M7 code-tier detector or guard changes.
  //
  // RE-MEASURED 2026-07-28 after #1475-#1480, which fixed six of the false-positive families that
  // 72% was made of. Same six clones, same pins, same rubric, one variable (that change set): 15
  // of the 18 rows the triage graded false no longer emit, and a pristine-main control worktree
  // reprints the original 65 exactly. The number below is therefore a BEFORE/AFTER on identical
  // inputs, not a re-grading — deliberately, because re-scoring the surviving rows under a fresh
  // reading would make the delta unreadable. Two caveats travel with it and belong in the next
  // re-measure, not in this sentence: the residual is a SMALL denominator (50 rows), and the
  // nested-loop-join class is the one place this executor's own reading disagreed with the
  // recorded triage in the FP direction (#1488) — so read 96% as "the six named families are
  // fixed", never as the scanner's settled precision.
  //
  // SETTLED 2026-07-30 (#1488): a third, independent read of the class's 7 field rows against
  // source agrees with the STRICTER prior reading, 5 of 7 false, not #1261's original 2 of 7 —
  // proposit's multi-select.tsx:82 (a UI selection array, bounded by what a user clicked), boxyhq's
  // products.ts:49 and mvp-boilerplate's stripe.ts:151 (both a small fixed Stripe pricing catalog,
  // not tenant data), and saas-lite's is-route-active.ts:96 + app-breadcrumbs.tsx:65 (both
  // collections are URL path segments, bounded by URL depth). Only proposit's members-tab.tsx:77
  // and proposals-server.ts:82 hold — both collections there scale with real org/proposal data.
  // No guard changed — src/detectors/perf-code.ts's #1488 comment on detectNestedLoopJoin records
  // why: the false rows' shape (a parameter-typed array with no local trace to its own origin) is
  // also the shape an existing corpus positive relies on to fire, so a guard broad enough to
  // silence the false rows would silence a real one too. This is therefore a RE-GRADING of the
  // same emitted rows, unlike the 72%->96% before/after above: 3 rows move from held to false in
  // the 50-row residual, 45/50 (90%), not 48/50 (96%).
  //
  // RE-CHECKED 2026-07-31 (#1479's ghostfolio residual) and DELIBERATELY NOT MOVED. Two of the six
  // clones the 90% is drawn from were re-scanned at their pins — carbon reprints 536/718 and
  // ghostfolio 78/78, both byte-identical to the recorded baselines — and the only change that
  // session was to corpus NOTES, not to a detector, so no graded row moved in either direction.
  // Recorded because "re-measure the hedge" has to have a visible negative outcome too: a
  // re-measurement that found no movement is a different fact from one that was never run.
  M7: { name: "Performance", note: "Code-tier findings are AST pattern matches and a share of them do not survive review. Read against source on six pinned open-source codebases: 47 of 65 graded findings held (2026-07-28, 72%); after six named false-positive families were fixed, 45 of the 50 findings that still emit hold (2026-07-30, 90%) — a residual of only 50 rows. One class, nested-loop join, carried a recorded disagreement about its true rate (2 vs. 5 of its 7 field rows false); a third independent read settled it at 5 false, and this figure reflects that reading. A 40-row random sample drawn from 858 graded findings on four larger codebases held 78% before those fixes and has not been re-sampled since. Treat the code-tier list as a strong lead list that still needs reading, not as a verified defect list. Per-class precision is NOT stated for classes with too few field instances to measure — an unquoted class is unmeasured, not clean. Info-severity notes (hook dependencies, and since 2026-07-28 the state-sprawl maintainability observation) are excluded from these counts and are not graded. DB advisor findings reflect the platform's own heuristics, not independently re-verified. Core Web Vitals/Lighthouse figures are a single LAB run, not field/real-user data." },
  M8: { name: "Test quality", note: "A mutation score is only as good as its stated scope — a scoped run is not a whole-repo coverage claim (see Test quality below when present)." },
  M9: { name: "App Router boundary/rendering", note: "AST pattern coverage of App Router conventions, not full framework-semantics execution." },
  M10: { name: "Data classification (PII/PHI/PCI)", note: "Classification is derived from column/schema naming and structure. A JSON/JSONB container is flagged for review, not asserted, and its actual contents are not read." },
  // GitLab #3499. The sentence on grading is the module's own (PIPELINE_UNGRADED_REASON, src/pipeline-security.ts), which
  // the M11 coverage row also carries; src/pipeline-security.test.ts fails when this copy differs from it.
  M11: { name: "Delivery pipeline security", note: "Reads GitHub Actions workflow files directly inside .github/workflows; pipeline definitions of other systems are not read. Delivery pipeline findings are reported in full and are not counted toward any grade or headline severity count in this version of the audit. Whether a workflow can be reached and misused by someone outside the team depends on repository settings this audit did not read: who may open pull requests, the default permissions of the workflow token, and whether a workflow run from an outside contributor needs approval." },
};

// Rendered alongside (never instead of) the coverage ledger — coverage says whether a module ran
// this engagement; this says what its result proves and doesn't, independent of that. Same gate as
// coverageSection (no ledger ⇒ no section) so the two never appear out of sync.
export function limitationsSection(rows) {
  const present = new Set(rows.map((r) => r.module));
  const body = Object.entries(MODULE_LIMITATIONS)
    .filter(([id]) => present.has(id))
    .map(([id, mod]) => `<tr><td class="b">${esc(id)}</td><td>${esc(mod.name)}</td><td>${esc(mod.note)}</td></tr>`)
    .join("");
  return `<h2>Confidence &amp; limitations</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:6px">What each module's result does and does not prove — independent of whether it ran this engagement (see Module coverage above for that).</div>
    <table class="cov"><tr><th>Module</th><th>Area</th><th>Known limitations</th></tr>${body}</table>`;
}

// #459: M10's OPAQUE_JSON_BLOB review flags (#377) are a "look inside this container" prompt, not
// an asserted PII holding. A reviewFlagOnly finding is excluded from the asserted findings list
// (and from severity/BFTB/action-plan tallies, same treatment as N/A) and rendered here instead;
// a finding that ALSO has asserted columns stays in the asserted list but still lists its flagged
// columns here, so no review-flag content is silently dropped from the report.
function reviewFlagSection(items) {
  // #1730 — a `<span class="fid">` per row, same convention as findingCard/groupCard/
  // notApplicableSection, so render-fidelity.ts's `regionsById` has a region to attribute this
  // row's text to. Before this, the loop scored against the whole document, so two rows sharing a
  // location and column set covered for each other (the #1062 masking shape #1627 closed
  // everywhere else this table's own siblings render).
  // GitLab #3157: a coverage row has its anchor under its class's heading, so it is not anchored here too.
  const rows = items.map((x) => `<tr${x.reviewFlagOnly && !isCoverageRow(x) ? ` id="${findingAnchor(x.id)}" data-finding-id="${findingIdAttribute(x.id)}" tabindex="-1"` : ""}><td class="b"><span class="fid">${esc(x.id)}</span> ${esc(x.location)}</td>
    <td>${x.reviewFlagColumns.map(esc).join(", ")}</td>
    <td>${x.reviewFlagOnly ? "No" : findingLink(x, "Yes — see finding details")}</td></tr>`).join("");
  return `<h2>Review for nested PII</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:8px">JSON/JSONB container column(s) whose name suggests they may hold nested PII — flagged for review, not asserted as classified PII, and excluded from the severity counts and action plan.</div>
    <table class="cov"><tr><th>Table</th><th>Column(s) to review</th><th>Also holds asserted PII?</th></tr>${rows}</table>`;
}

// Fix delivery section (#926, design §1.5). Renders the client-handoff artifact
// (src/fix/handoff.ts assembleHandoff → fix-handoff.json, folded into findings.<client>.json as
// data.fixHandoff): two tables — the PRs/fixes being delivered with their verification status and
// recommended merge order, and the "why not automated" downgrades — plus the merge-order advisory.
// Optional: renders only when a fixHandoff is present, so existing engagements are unaffected. A
// downgraded/blocked fix is a ROW WITH A REASON, never omitted (silent omission reads as "handled").
const FIX_STATUS = {
  "pr-opened": { label: "PR opened (draft)", c: "#15803d", bg: "#f0fdf4", bd: "#bbf7d0" },
  "verified-inert": { label: "Verified — pending transport", c: "#2563eb", bg: "#eff6ff", bd: "#bfdbfe" },
  "awaiting-implementer": { label: "Awaiting implementer", c: "#b88600", bg: "#fffbeb", bd: "#fde68a" },
  manual: { label: "Manual (operator)", c: "#b88600", bg: "#fffbeb", bd: "#fde68a" },
  "recommend-only": { label: "Recommend only", c: "#7c3aed", bg: "#f5f3ff", bd: "#ddd6fe" },
  "rails-blocked": { label: "Blocked by rails", c: "#b3261e", bg: "#fef2f2", bd: "#fecaca" },
  "verify-failed": { label: "Verification failed", c: "#b3261e", bg: "#fef2f2", bd: "#fecaca" },
  aborted: { label: "Aborted", c: "#b3261e", bg: "#fef2f2", bd: "#fecaca" },
  "not-approved": { label: "Not approved", c: "#64748b", bg: "#f8fafc", bd: "#e5e7eb" },
};
const DELIVERABLE_FIX = new Set(["pr-opened", "verified-inert", "awaiting-implementer"]);
function fixBadge(status) {
  const s = FIX_STATUS[status] ?? FIX_STATUS["not-approved"];
  return `<span class="cov-badge" style="color:${s.c};background:${s.bg};border:1px solid ${s.bd}">${s.label}</span>`;
}
function fixSection(h, findings) {
  const rows = h.rows ?? [];
  if (!rows.length) return "";
  const delivered = rows.filter((r) => DELIVERABLE_FIX.has(r.status)).sort((a, b) => (a.mergeRank ?? 99) - (b.mergeRank ?? 99));
  const downgraded = rows.filter((r) => !DELIVERABLE_FIX.has(r.status));
  const prCell = (r) => (r.prUrl ? `<a href="${escAttr(r.prUrl)}">${esc(r.prUrl)}</a>` : "—");
  const findingCell = (r) => findings.has(r.findingId) ? findingLink(findings.get(r.findingId), r.findingId) : `${esc(r.findingId)} (details not in this report)`;
  const deliveredTable = delivered.length
    ? `<table class="cov"><tr><th>Merge #</th><th>Finding</th><th>Status</th><th>PR</th><th>Verification</th></tr>${delivered
        .map((r) => `<tr><td class="b">${r.mergeRank ?? "—"}</td><td class="b">${findingCell(r)}</td><td>${fixBadge(r.status)}</td><td>${prCell(r)}</td><td>${esc(r.verification ?? "—")}</td></tr>`)
        .join("")}</table>`
    : `<div class="kv">No automated fixes delivered this engagement.</div>`;
  const notesBlock = h.mergeOrder?.notes?.length
    ? `<div class="kv" style="margin-top:8px"><b>Merge order</b> ${h.mergeOrder.notes.map((n) => esc(n)).join("<br>")}</div>`
    : "";
  const downgradeTable = downgraded.length
    ? `<h2>Recommended fixes (why not automated)</h2>
      <div style="font-size:11px;color:var(--muted);margin-bottom:6px">Approved findings that did NOT become an automated PR — downgraded, blocked, or awaiting review. Each is listed with its reason; none is silently dropped.</div>
      <table class="cov"><tr><th>Finding</th><th>Status</th><th>Reason</th></tr>${downgraded
        .map((r) => `<tr><td class="b">${findingCell(r)}</td><td>${fixBadge(r.status)}</td><td>${esc(r.reason ?? "—")}</td></tr>`)
        .join("")}</table>`
    : "";
  return `<h2>Fix delivery</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:6px">Fixes prepared for <b>${esc(h.client)}</b> at <code>${esc(h.baselineCommit)}</code>. Every PR stays a draft until the operator flips it; <b>the client merges — Harvey never merges</b>. Follow the merge order where two PRs touch the same file.</div>
    ${deliveredTable}
    ${notesBlock}
    ${downgradeTable}`;
}

function reportBuiltBundle(data, validationContext) {
  if (validationContext.expectedBuiltBundle !== undefined) return assertReadinessBuiltBundlePreservedV1(validationContext.expectedBuiltBundle, data.builtBundle, data.readiness);
  if (Object.hasOwn(data, "builtBundle")) return validateReadinessBuiltBundleDocumentV1(data.builtBundle, data.readiness);
  return assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "companion-absent" });
}

/** Compare the actual normal cards with separately held original candidate observations. */
export function reconcileBuiltBundleFindingsHtml(original, readiness, findings, html, { treeRoots = [], baseline, maskedNames } = {}) {
  const errors = [];
  const held = withholdReportMachinePaths({ findings, baseline }, { treeRoots }).document;
  const recorded = prepareFindings(held.findings);
  const associations = reconcileReadinessBuiltBundleFindingsV1(original, recorded, readiness);
  const prepared = printedLocations(recorded, printedNames(documentRows(recorded, held.baseline), maskedNames));
  const cardsByOpening = new Map();
  for (const match of html.matchAll(/(<article class="finding"[^>]*>)[\s\S]*?<\/article>/g)) {
    const cards = cardsByOpening.get(match[1]) ?? [];
    cards.push(match[0]);
    cardsByOpening.set(match[1], cards);
  }
  const destinations = new Map();
  for (const [marker] of html.matchAll(/data-finding-id="[^"]*"/g)) destinations.set(marker, (destinations.get(marker) ?? 0) + 1);
  for (const association of associations) {
    const finding = prepared[association.findingIndex];
    const opening = `<article class="finding" id="${findingAnchor(finding.id)}" data-finding-id="${findingIdAttribute(finding.id)}" tabindex="-1">`;
    const cards = cardsByOpening.get(opening) ?? [];
    if (cards.length !== 1 || cards[0] !== findingCard(finding)) errors.push(`${finding.id}: original candidate must appear once as a complete unchanged normal finding card`);
    // Check original observation leaves independently of findingCard's projection: a
    // regression removing a field from that template must not also erase its oracle.
    const card = cards[0] ?? "";
    for (const [label, value] of [["Evidence", finding.evidence], ["Impact", finding.impact], ["Fix", finding.fix]]) {
      const fields = [...card.matchAll(new RegExp(`<div class="kv"><b>${label}<\\/b> ([^<]*)<\\/div>`, "g"))];
      if (fields.length !== 1 || fields[0][1] !== esc(value)) errors.push(`${finding.id}: original normal ${label.toLowerCase()} is not visible`);
    }
    const title = [...card.matchAll(/<span class="ftitle">([^<]*)<\/span>/g)];
    const severity = /<span class="badge" style="background:[^"]*">([^<]*)<\/span>/.exec(card);
    if (title.length !== 1 || title[0][1] !== esc(finding.title) || severity?.[1] !== esc(finding.severity)
      || !card.includes(`<div class="finding-meta">${esc(finding.category)} · ${esc(finding.taxonomy)} · <code>${esc(finding.location)}</code> · <span class="status">${esc(finding.status)}</span>`)
      || !card.includes(`<span class="vesc">V${finding.value}·E${finding.ease}·S${finding.safety}</span>`)
      || !card.includes(`Scanner confidence: ${esc(finding.confidence)}.</div>`)) errors.push(`${finding.id}: original normal identity, severity, location or confidence is not visible`);
    const marker = `data-finding-id="${findingIdAttribute(finding.id)}"`;
    if (destinations.get(marker) !== 1) errors.push(`${finding.id}: duplicate or replaced normal finding destination`);
  }
  return { ok: errors.length === 0, errors };
}

// `publicSample` (GitLab #3003): the published sample report is read by people with no access to Harvey's tracker, so its
// capped-table notes leave out the issue number. A client report keeps it.
export function buildHtml(input, validationContext = {}, options = {}) {
  return buildPage(input, validationContext, options).html;
}

// `meta` is the metadata as the page prints it, which the printed footer reads too.
function buildPage(input, validationContext, { publicSample = false, treeRoots = [] }) {
  // GitLab #3416, #3536: everything below reads the document from this copy only.
  let { document: data } = withholdReportMachinePaths(input, { treeRoots });
  const builtBundle = reportBuiltBundle(data, validationContext);
  const recorded = prepareFindings(data.findings);
  const bundleAssociations = reconcileReadinessBuiltBundleFindingsV1(builtBundle, recorded, data.readiness);
  const comparisonErrors = baselineIntegrityErrors(data.baseline, recorded);
  if (comparisonErrors.length) throw new Error(`Invalid baseline: ${comparisonErrors.join("; ")}`);
  const ledgerErrors = conservationIntegrityErrors(data.conservation, recorded);
  if (ledgerErrors.length) throw new Error(`Invalid conservation: ${ledgerErrors.join("; ")}`);
  // GitLab #3970: locations are masked in one pass over every row printed, so two that mask alike print apart.
  const resolvedRows = data.baseline?.resolved ?? [];
  const rowsPrinted = documentRows(recorded, data.baseline);
  const names = printedNames(rowsPrinted, data.maskedNames);
  // GitLab#4095: prior rows also take the names held for prior evidence only.
  const printed = printedLocations(rowsPrinted.map((row, i) => (i < recorded.length ? row : (names.prior?.(row) ?? row))), names);
  const priorNames = data.maskedNames?.map(({ name, shown }) => ({ name, shown }));
  const readinessComparisonHtml = printingNames(priorNames, () => readinessDiffSection(data.readinessDiff, data.readiness));
  // GitLab#4095: the sections outside the finding rows print through the same name step.
  for (const key of ["meta", "coverage", "residualScope", "auditContext", "testQuality", "auditEvidence", "legalTerms"]) {
    const value = data[key];
    const shown = value === undefined ? value : names(value);
    if (shown !== value) data = { ...data, [key]: shown };
  }
  if (data.maskedNames && data.baseline) {
    const { priorLabel, comparison } = data.baseline;
    data = { ...data, baseline: { ...data.baseline, ...names.prior({ ...(priorLabel ? { priorLabel } : {}), ...(comparison ? { comparison } : {}) }) } };
  }
  const bundleIds = new Set(bundleAssociations.map((association) => printed[association.findingIndex].id));
  const all = printed.slice(0, recorded.length).map((x) => ({ ...x, _bftb: bftb(x) }));
  const resolved = printed.slice(recorded.length, recorded.length + resolvedRows.length);
  const unresolved = printed.slice(recorded.length + resolvedRows.length);
  const byId = new Map(all.map((x) => [x.id, x]));
  if (byId.size !== all.length || all.some((x) => typeof x.id !== "string" || !x.id.trim())) {
    throw new Error("Report findings require nonempty unique identities for navigation");
  }
  const population = populationSummary(all);
  // GitLab #3157: a row that declares a coverage class is listed under its class's heading whatever population it is counted
  // in (src/coverage-presentation.mjs), so it is never a card under another population's heading; a row that asserts a
  // finding stays among the findings with its class's label on its card (review 179-R2-1).
  const f = all.filter((x) => assertsFinding(x) && !x.reviewFlagOnly);
  const na = all.filter(isCoverageRow);
  const listedAsCoverage = na.filter((x) => x.assessment.disposition !== "not-applicable").length;
  const reviewFlagged = all.filter((x) => (x.reviewFlagColumns?.length ?? 0) > 0); // #459
  const counts = {};
  for (const x of f) counts[x.severity] = (counts[x.severity] || 0) + 1;
  const sevCount = (s) => f.filter((x) => findingModule(x) === "M1" && x.assessment.disposition === "confirmed" && x.severity === s).length;
  const top = [...f].sort((a, b) => b._bftb - a._bftb).slice(0, 6);
  // #515: a finding on an M3 hotspot is up-ranked among its severity peers — a Critical still leads a
  // hotspot Info, but within a band the hotspot one comes first (it sits in the churny, complex,
  // most-coupled code). onHotspot is a secondary key after severity, ahead of the BFTB tiebreak.
  const hot = (x) => (x.onHotspot ? 1 : 0);
  const actionAll = [...f]
    .filter((x) => (x._bftb > 75 || ["Critical", "High"].includes(x.severity)) && !/^Completed/.test(x.status))
    .sort((a, b) => (sevRank(b) - sevRank(a)) || (hot(b) - hot(a)) || (b._bftb - a._bftb));
  // #935: the action plan caps with a DISCLOSED remainder — at carbon-scale volume an unbounded
  // Critical/High table stops being a plan, but a silently truncated one is worse.
  const { shown: action, withheldCount: actionWithheld } = capActionPlan(actionAll);
  const linkedIds = new Set([...top, ...action, ...reviewFlagged.filter((x) => !x.reviewFlagOnly)].map((x) => x.id));
  for (const id of bundleIds) linkedIds.add(id);
  const fixHandoff = names(data.fixHandoff);
  for (const row of fixHandoff?.rows ?? []) linkedIds.add(row.findingId);
  for (const x of all) x._linked = linkedIds.has(x.id);
  // Findings lead with the most critical (severity desc), then hotspot, then BFTB as the tiebreak.
  const sorted = [...f].sort((a, b) => (sevRank(b) - sevRank(a)) || (hot(b) - hot(a)) || (b._bftb - a._bftb));
  // #935: same-shape volume rolls up for presentation; every finding stays in the data.
  const findingItems = rollupFindings(sorted);
  const rolledUp = findingItems.filter((x) => x.kind === "group");
  const separated = ["pending-review", "false-positive", "inventory", "superseded"].map((disposition) => {
    const members = all.filter((x) => x.assessment.disposition === disposition && !x.reviewFlagOnly && !isCoverageRow(x));
    if (!members.length) return "";
    return `<section data-population="${disposition}"><h2>${DISPOSITION_LABELS[disposition]} (${members.length})</h2><div>These ${members.length} rows are accounted for separately from confirmed defects and current health remediation.</div>${rollupFindings(members).map((item) => item.kind === "group" ? groupCard(item) : findingCard(item.finding)).join("")}</section>`;
  }).join("");

  const legend = Object.entries(counts).sort((a, b) => SEV[a[0]].o - SEV[b[0]].o)
    .map(([s, n]) => `<span class="leg"><i style="background:${SEV[s].c}"></i>${s} ${n}</span>`).join("");

  const m = data.meta;
  // GitLab#4095: the whole page is written under the name step, so each section's escaper applies it and a new section has
  // no wrapping of its own to forget. The comparison section alone takes the prior names too.
  const html = printingNames(data.maskedNames, () => `<!doctype html><html><head><meta charset="utf-8"><style>
  :root{--ink:#0f172a;--muted:#64748b;--line:#e5e7eb;--accent:#2563eb}
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);font-size:12px;line-height:1.5}
  .page{padding:48px 54px}
  .cover-band{height:8px;background:linear-gradient(90deg,#0f172a,#2563eb)}
  h1{font-size:30px;letter-spacing:.5px;margin:0 0 2px}
  .sub{color:var(--muted);font-size:13px;margin-bottom:2px}
  .conf{display:inline-block;margin-top:10px;font-size:10px;letter-spacing:2px;color:#b3261e;border:1px solid #b3261e;border-radius:3px;padding:2px 8px;font-weight:700}
  .grid{display:flex;gap:24px;margin-top:26px;align-items:center}
  .card{border:1px solid var(--line);border-radius:10px;padding:16px 18px}
  .headline{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:10px;padding:14px 18px;margin-top:22px;font-size:13px}
  .headline b{color:#15803d}
  .pill{display:inline-block;background:#dcfce7;color:#15803d;border-radius:999px;padding:2px 10px;font-weight:700;font-size:11px}
  .pill-unverified{background:#fef2f2;color:#b3261e;font-size:10px;white-space:normal}
  .legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;color:var(--muted);font-size:11px}
  .leg i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px;vertical-align:middle}
  h2{font-size:15px;margin:26px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--ink);letter-spacing:.3px}
  .bar-row{display:grid;grid-template-columns:34px 90px 1fr;gap:10px;align-items:center;margin:7px 0}
  .bar-score{font-weight:800;text-align:right}
  .bar-track{background:#f1f5f9;border-radius:5px;height:12px;overflow:hidden}
  .bar-fill{height:100%;border-radius:5px}
  .bar-label{font-size:11.5px}
  .finding-link{color:#1d4ed8;text-decoration:underline;text-underline-offset:2px}
  .finding-link:focus-visible,summary:focus-visible{outline:3px solid #2563eb;outline-offset:3px;border-radius:2px}
  [data-finding-id]{scroll-margin-top:16px}
  [data-finding-id]:target{outline:2px solid #2563eb;outline-offset:3px}
  .linked-findings>summary{cursor:pointer;font-weight:700;color:#1d4ed8;padding:8px}
  table{width:100%;border-collapse:collapse;margin-top:6px}
  th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);font-size:11.5px;vertical-align:top}
  th{background:#f8fafc;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.5px}
  .action th{background:#0f172a;color:#fff}
  .b{font-weight:800}
  .findings{page-break-before:always}
  .finding{border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:8px;padding:12px 14px;margin:12px 0;page-break-inside:avoid}
  .finding-head{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
  .fid{font-weight:800;color:var(--accent);overflow-wrap:anywhere}
  .accounted-occurrence{overflow-wrap:anywhere}
  .ftitle{font-weight:700;font-size:13px;flex:1;min-width:240px}
  .badge{color:#fff;border-radius:5px;padding:2px 9px;font-size:10px;font-weight:700;letter-spacing:.3px}
  .badge.bftb{}
  .finding-meta{color:var(--muted);font-size:10.5px;margin:7px 0 9px}
  .finding-meta code{background:#f1f5f9;border-radius:4px;padding:1px 5px}
  .status{font-weight:700;color:#334155}
  .vesc{font-variant-numeric:tabular-nums}
  .kv{margin:4px 0;font-size:11.5px}.kv b{display:inline-block;width:64px;color:var(--muted);font-weight:700}
  .cat{font-size:13px;font-weight:800;margin:18px 0 2px;color:#0f172a}
  .na{border-left:3px solid #cbd5e1;background:#f8fafc;border-radius:6px;padding:8px 12px;margin:7px 0;font-size:11px;color:#475569}
  .na .fid{color:#64748b}
  .crit{background:#fffbeb;border:1px solid #fde68a;border-radius:6px;padding:8px 10px;margin:7px 0 2px;font-size:11px}
  .crit .cu{color:#92400e;font-weight:700;margin-bottom:4px}
  .crit .ok{color:#15803d;font-weight:700}.crit .notok{color:#b3261e;font-weight:700}
  .sfix{background:#f0f9ff;border:1px solid #bae6fd;border-radius:6px;padding:8px 10px;margin:7px 0 2px}
  .sfix .cu{color:#075985;font-weight:700;font-size:11px;margin-bottom:5px}
  .sfix .diff{background:#0f172a;color:#e2e8f0;border-radius:5px;padding:8px 10px;margin:0;font-size:10px;line-height:1.45;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere}
  .sfix .sfv{color:#475569;font-size:10.5px;font-style:italic;margin-top:5px}
  .trace ol{margin:4px 0 2px 18px;padding:0;font-size:10.5px}
  .trace .tl{display:inline-block;min-width:38px;color:#475569;font-weight:700}
  .trace .tt{background:#f1f5f9;padding:0 3px;border-radius:3px}
  .snip{background:#0f172a;color:#e2e8f0;border-radius:5px;padding:8px 10px;margin:4px 0 2px;font-size:10px;line-height:1.45;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere}
  .snip .hit{background:#7c2d12;display:inline-block;width:100%}
  .group{border:1px solid var(--line);border-left:4px solid #64748b;border-radius:8px;padding:10px 12px;margin:14px 0}
  .group-head{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:4px}
  .group-title{font-weight:800;font-size:13px}
  .group-count{font-size:11px;color:var(--muted)}
  .group .finding{margin:10px 0}
  .group-rest{background:#f8fafc;border:1px solid var(--line);border-radius:6px;padding:8px 10px;font-size:11px;color:#334155}
  .group-rest details{margin-top:6px}
  .group-rest summary{cursor:pointer;font-weight:700}
  .group-rest code{background:#f1f5f9;border-radius:4px;padding:1px 5px}
  .withheld-reasons{margin-top:7px}
  .withheld-reasons ul{margin:4px 0 0;padding-left:20px}
  .withheld-reasons li{margin:3px 0;overflow-wrap:anywhere}
  .withheld-reason-ids{color:var(--muted)}
  .cov-badge{border-radius:5px;padding:1px 8px;font-size:10px;font-weight:700;letter-spacing:.3px;white-space:nowrap}
  table.cov td:first-child{white-space:nowrap;font-weight:800}
  .tq{display:flex;gap:16px;align-items:center;border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin-top:6px}
  .tq-score{font-size:30px;font-weight:800;color:#0f172a;white-space:nowrap}
  .tq-unit{font-size:12px;font-weight:700;color:var(--muted);margin-left:3px}
  .tq-body code{background:#f1f5f9;border-radius:4px;padding:1px 5px}
  .progress{display:block;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:14px 20px;margin-top:14px}
  .progress-title{font-size:12px;font-weight:800;color:#334155;margin-bottom:6px}
  .progress-stats{display:flex;gap:26px;margin-top:10px}
  .comparison-limit{margin-top:6px}
  .audit-context{margin-top:18px}
  .context-summary{border:1px solid var(--line);border-radius:8px;padding:12px 14px}
  .context-status{display:inline-block;border-radius:999px;padding:2px 9px;margin-bottom:6px;font-size:10px;font-weight:800}
  .context-complete{background:#dcfce7;color:#166534}.context-partial{background:#fef3c7;color:#92400e}
  .context-note{color:var(--muted);font-size:11px;margin-top:6px}
  .context-limit{background:#fffbeb;border-left:3px solid #f59e0b;padding:7px 10px;margin-top:7px;font-size:11px;overflow-wrap:anywhere}
  .context-details{margin-top:9px;border:1px solid var(--line);border-radius:8px;padding:9px 11px}
  .context-details summary{cursor:pointer;font-weight:700;color:#334155}
  .context-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:9px}
  .context-grid>div{background:#f8fafc;border-radius:6px;padding:8px;font-size:10.5px;overflow-wrap:anywhere}
  .pstat{text-align:center}
  .pnum{font-size:26px;font-weight:800;line-height:1}
  .plabel{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-top:2px}
  .readiness{margin-top:24px;overflow-wrap:anywhere}
  .readiness h3{font-size:13px;margin:14px 0 6px}
  .readiness h4{font-size:12px;margin:0 0 8px;break-after:avoid}
  .readiness article{border:1px solid var(--line);border-left:3px solid #64748b;border-radius:6px;padding:10px 12px;margin:10px 0}
  .readiness dl{margin:0}
  .readiness-field{display:grid;grid-template-columns:minmax(0,31%) minmax(0,1fr);gap:8px;padding:3px 0;border-bottom:1px solid #f1f5f9;break-inside:avoid;font-size:10.5px}
  .readiness-field dt{color:#475569;font-weight:600;text-transform:none}
  .readiness-field dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}
  .readiness-details{margin:12px 0}
  .readiness-details>summary{font-weight:700;font-size:12px;cursor:pointer;break-after:avoid}
  .readiness [data-readiness-summary]{background:#f8fafc;padding:6px;margin-bottom:8px}
  .readiness [data-readiness-population="workspaceStageEdges"]{break-inside:avoid}
  .readiness [data-readiness-accounting]{border-left-color:#2563eb}
  .journey-coverage h3,.effectiveness h3{font-size:13px;margin:14px 0 6px}
  .journey-coverage h4,.effectiveness h4{font-size:12px;margin:0 0 8px;break-after:avoid}
  .journey-coverage p,.effectiveness p,.effectiveness li{font-size:11px;color:var(--muted);margin:4px 0 8px}
  .journey-coverage article,.effectiveness article{border:1px solid var(--line);border-left:3px solid #64748b;border-radius:6px;padding:10px 12px;margin:10px 0}
  .journey-coverage dl,.effectiveness dl{margin:0}
  .journey-coverage [data-journey-accounting],.effectiveness [data-effectiveness-accounting]{border-left-color:#2563eb}
  .effectiveness{overflow-wrap:anywhere}
  .effectiveness [data-effectiveness-state="not-assessed"],.effectiveness [data-effectiveness-state="unrecognised"],.effectiveness [data-effectiveness-state="partially-scored-by-venue"]{color:#b3261e;font-weight:700}
  .readiness-diff [data-readiness-diff-population]{break-inside:avoid}
  .readiness-diff [data-readiness-diff-limits]{background:#f8fafc;padding:10px 12px}
  </style></head><body>
  <div class="cover-band"></div>
  <div class="page">
    <h1>Security &amp; Health Audit</h1>
    <div class="sub">${esc(m.client)} — ${esc(m.subtitle)}</div>
    <div class="sub">${esc(m.date)} · ${esc(m.commit)} · Prepared by ${esc(m.auditor)}</div>
    ${m.confidential ? '<div class="conf">CONFIDENTIAL</div>' : ""}${draftTermsBadge(data)}

    <div class="grid">
      <div class="card">${healthGauge(m.overallHealth)}</div>
      <div class="card" data-chart-population="actionable" data-chart-total="${f.length}" style="text-align:center">${severityDonut(counts)}<div>Current actionable population: ${f.length}</div><div>Confirmed defects + current health findings</div><div class="legend" style="justify-content:center">${legend}</div></div>
      <div class="card" style="flex:1">
        <div style="font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px">Tenant isolation</div>
        ${tenantIsolationLines(data)}
        <div>Confirmed M1 defects only</div><div style="display:flex;gap:10px">
          ${["Critical", "High", "Medium", "Low"].map((s) => `<div style="text-align:center"><div style="font-size:22px;font-weight:800;color:${SEV[s].c}">${sevCount(s)}</div><div style="font-size:10px;color:var(--muted)">${s}</div></div>`).join("")}
        </div>
      </div>
    </div>

    ${completenessBanner(data.coverage)}
    <div class="population-summary" data-population-total="${population.total}"><b>Accounted population: ${population.total}</b> — ${DISPOSITIONS.map((key) => `<span data-disposition="${key}" data-count="${population.counts[key]}">${DISPOSITION_LABELS[key]}: ${population.counts[key]}</span>`).join(" · ")}.${listedAsCoverage ? ` ${listedAsCoverage} of these rows are counted in another population and declare a coverage class, so each is listed under its class's heading after the findings.` : ""} Severity and scanner confidence are separate from review status. Current module measurements retain their original scores.</div>
    <div class="headline">${esc(m.headline)}</div>

    ${data.baseline ? baselineBanner(data.baseline) : ""}

    <h2>Top bang-for-the-buck</h2>
    ${bftbBars(top)}

    <h2>Action plan</h2>
    <div style="font-size:11px;color:var(--muted);margin-bottom:6px">Confirmed defects and current health findings with BFTB &gt; 75 or Critical/High severity. ${actionAll.length} qualifying rows from ${f.length} current actionable rows; pending reviews and inventory remain in their own sections.</div>
    <table class="action"><tr><th>#</th><th>Action</th><th>Why</th><th>BFTB</th><th>Owner</th></tr>
    ${action.length ? action.map((x, i) => `<tr><td>${i + 1}</td><td class="b">${findingLink(x, x.fix)}</td><td>${esc(x.title)} — ${esc(x.severity)}</td><td class="b" style="color:${bftbColor(x._bftb)}">${x._bftb}</td><td>${x.category === "Security" ? "Operator" : "Eng"}</td></tr>`).join("")
      : '<tr><td colspan="5">No critical/high security findings and nothing above BFTB 75.</td></tr>'}
    ${actionWithheld ? `<tr><td colspan="5"><b>+ ${actionWithheld} more qualifying action(s) beyond this table's ${action.length}-row cap</b> — every one appears in the Findings section and in the machine-readable findings.json${publicSample ? "" : " (GitLab #547: a capped table always states what it capped)"}.</td></tr>` : ""}
    </table>
    ${["Critical", "High"].every((s) => sevCount(s) === 0) ? '<div style="margin-top:8px;font-size:11.5px">No Critical/High M1 defects independently confirmed in this population. Pending review and assessment gaps remain separate.</div>' : ""}
  </div>

  <div class="page findings">
    <h2>Scope &amp; methodology</h2>
    <div class="kv"><b>Reviewed</b> ${esc(m.scope)}</div>
    <div class="kv"><b>Tooling</b> ${esc(m.methodology)}</div>
    ${auditContextSection(data.auditContext ?? m.auditContext)}
    ${data.coverage?.length ? coverageSection(data.coverage, m) : `<div class="kv"><b>Out of scope</b> ${esc(m.outOfScope)}</div>`}
    ${data.coverage?.length ? limitationsSection(data.coverage) : ""}
    ${residualScopeSection(data.residualScope)}
    ${readinessComparisonHtml}
    ${readinessSection(data.readiness)}
    ${builtBundleSection(builtBundle, data.readiness)}
    ${conservationSection(printedLedger(data.conservation, recorded, names), { publicSample })}
    ${data.auditEvidence?.testQualityByScope?.length > 1
      ? data.auditEvidence.testQualityByScope.map((row) => `<h3>${esc(redactedPath(row.scope.workspace))} — ${esc(row.scope.tier)} / ${esc(printedList(row.scope.surface))}</h3>${testQualityBlock({ testQuality: row.testQuality })}`).join("")
      : testQualityBlock(data)}
    ${journeyCoverageSection(data.journeyCoverage, data.coverage)}
    ${effectivenessSection(data.effectiveness, data.coverage)}
    ${data.auditEvidence ? evidenceSection(data.auditEvidence) : ""}
    <h2>Findings</h2>
    ${rolledUp.length ? `<div style="font-size:11px;color:var(--muted);margin-bottom:8px">High-volume shapes are rolled up${publicSample ? "" : " (GitLab #547)"}: ${rolledUp.length} shape(s) totalling ${rolledUp.reduce((s, g) => s + g.count, 0)} findings render as grouped blocks — representatives and linked members in full, the remaining members disclosed by count with every location listed. Nothing is omitted from the underlying findings.json.</div>` : ""}
    ${findingItems.map((item) => (item.kind === "group" ? groupCard(item) : findingCard(item.finding))).join("")}
    ${separated}
    ${fixHandoff ? fixSection(fixHandoff, byId) : ""}
    ${data.baseline?.comparison && resolved.length ? resolvedSection(resolved) : ""}
    ${unresolved.length ? `<h2>Unresolved prior evidence (${unresolved.length})</h2>${unresolved.map((x) => `<div class="na"><b>${esc(x.id)}: ${esc(x.title)}</b> — ${esc(x.baselineReason)} <code>${esc(x.location)}</code></div>`).join("")}` : ""}
    ${reviewFlagged.length ? reviewFlagSection(reviewFlagged) : ""}
    ${notApplicableSection(na.filter((finding) => !bundleIds.has(finding.id)))}
    ${na.filter((finding) => bundleIds.has(finding.id)).map(findingCard).join("")}
    ${dependencyMetadataSection(all)}
    ${legalTermsSection(data)}
    ${effectivenessAppendix(data.effectiveness, data.coverage)}
  </div>
  <script>
  const revealFinding = () => {
    const target = document.getElementById(location.hash.slice(1));
    if (!target?.hasAttribute('data-finding-id')) return;
    for (let parent = target.parentElement; parent; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS') parent.open = true;
    }
    target.scrollIntoView();
    target.focus({ preventScroll: true });
  };
  addEventListener('hashchange', revealFinding);
  addEventListener('DOMContentLoaded', revealFinding);
  document.addEventListener('click', (event) => {
    if (event.target.closest('.finding-link')) setTimeout(revealFinding, 0);
  });
  </script></body></html>`);
  assertFindingNavigation(html);
  const readinessCheck = reconcileReadinessHtml(data.readiness, html, data.maskedNames);
  if (!readinessCheck.ok) throw new Error(`Invalid rendered readiness: ${quoted(readinessCheck.errors)}`);
  const readinessDiffCheck = reconcileReadinessDiffHtml(data.readinessDiff, data.readiness, html, data.maskedNames);
  if (!readinessDiffCheck.ok) throw new Error(`Invalid rendered readiness comparison: ${quoted(readinessDiffCheck.errors)}`);
  const bundleCheck = reconcileBuiltBundleHtml(builtBundle, data.readiness, html, data.maskedNames);
  if (!bundleCheck.ok) throw new Error(`Invalid rendered built bundle: ${quoted(bundleCheck.errors)}`);
  const candidateCheck = reconcileBuiltBundleFindingsHtml(builtBundle, data.readiness, data.findings, html, { baseline: data.baseline, maskedNames: data.maskedNames });
  if (!candidateCheck.ok) throw new Error(`Invalid rendered bundle findings: ${quoted(candidateCheck.errors)}`);
  const journeyCheck = reconcileJourneyCoverageHtml(data.journeyCoverage, data.coverage, html, data.maskedNames);
  if (!journeyCheck.ok) throw new Error(`Invalid rendered journey coverage: ${quoted(journeyCheck.errors)}`);
  const effectivenessCheck = reconcileEffectivenessHtml(data.effectiveness, data.coverage, html, data.maskedNames);
  if (!effectivenessCheck.ok) throw new Error(`Invalid rendered effectiveness section: ${quoted(effectivenessCheck.errors)}`);
  // Every text took the name step above. A name still spelled on the page is a text that step does not reach: no page is delivered.
  const count = (part) => names.surviving(part, PAGE_LABELS);
  const surviving = count(html);
  if (surviving) throw new Error(`Invalid rendered report: ${surviving} recorded name(s) still print on the page, ${spellingSections(html, count)}. Nothing was written. ${data.baseline ? "If the prior audit document's name list gave the name, assemble the document again without that document." : "No setting of this run changes that: report it, with those headings, as a fault in Harvey's report builder."}`);
  return { html, meta: data.meta };
}

// Where on a refused page the names stand, by section heading. A heading that itself spells one is left unsaid.
function spellingSections(html, count) {
  const found = html.split(/(?=<h2[ >])/).filter(count).map((part) => {
    const heading = /^<h2[^>]*>([^<]*)<\/h2>/.exec(part)?.[1];
    return heading && !count(heading) ? `"${heading}"` : "a part whose heading is not repeated here";
  });
  return `under ${[...new Set(found)].join(", ")}`;
}

function sevRank(f) {
  return { Critical: 5, High: 4, Medium: 3, Low: 1, Perf: 1, Info: 0, Watch: 0 }[f.severity] ?? 0;
}

// #1099: guarded so `import { healthGauge, ... } from "./render.mjs"` (the test file) doesn't also
// run the CLI (argv parsing, a real Chromium launch) as a side effect of importing the exports.
// refs #1377: compare canonical filesystem paths, never `file://${argv[1]}` — import.meta.url is
// percent-encoded and symlink-resolved, so a space, `#` or `%` in the checkout path made the CLI exit
// 0 having written nothing.
function canonicalPath(file) {
  try { return fs.realpathSync(file); } catch { return path.resolve(file); }
}
const isMain = Boolean(process.argv[1]) && canonicalPath(fileURLToPath(import.meta.url)) === canonicalPath(process.argv[1]);
export async function renderReport(data, { htmlPath, pdfPath, screenshotPath, validationContext = {}, publicSample = false, treeRoots = [] } = {}) {
  const { html, meta } = buildPage(data, validationContext, { publicSample, treeRoots });
  const { withheld } = withholdReportMachinePaths(data, { treeRoots });
  if (withheld.length) console.error(`WITHHELD from the report: ${withheldNotice(withheld)}`);
  if (htmlPath) fs.writeFileSync(htmlPath, html);
  if (!pdfPath && !screenshotPath) return;
  await printHtml(html, { pdfPath, screenshotPath, footer: footerLabel(meta) });
}

/**
 * Rendering permits only its own Chromium process; remote assets and scripts cannot run. Every document of an
 * engagement is printed through here: the report above and its buyer-facing summary (GitLab #2900).
 */
export async function printHtml(html, { pdfPath, screenshotPath, footer }) {
  // Loaded only when a browser is needed: an HTML-only render (every run-audit export) does not pay
  // Playwright's module load, MEASURED 2026-10-21 at ~0.55 s CPU under `--import tsx` (GitLab #1408).
  const { chromium } = await import("playwright");
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ javaScriptEnabled: false, serviceWorkers: "block", offline: true });
    await context.route("**/*", (route) => route.abort());
    const page = await context.newPage();
    await page.setContent(html, { waitUntil: "load" });
    // PDF has no disclosure controls. Include every rolled-up location, not only linked cards.
    await page.locator("details").evaluateAll((nodes) => nodes.forEach((node) => { node.open = true; }));
    if (pdfPath) await page.pdf({
      path: pdfPath, format: "A4", printBackground: true,
      margin: { top: "0", bottom: "26px", left: "0", right: "0" },
      displayHeaderFooter: true, headerTemplate: "<div></div>",
      footerTemplate: `<div style="width:100%;font-size:8px;color:#94a3b8;padding:0 54px;display:flex;justify-content:space-between"><span>${footer}</span><span class="pageNumber"></span></div>`,
    });
    if (screenshotPath) {
      await page.setViewportSize({ width: 880, height: 1100 });
      await page.screenshot({ path: screenshotPath, clip: { x: 0, y: 0, width: 880, height: 1080 } });
    }
  } finally { await browser.close(); }
}

function evidenceSection(evidence) {
  const rows = evidence.current.map((receipt) => {
    const scope = receipt.scope;
    return `<tr><td>${esc(scope.module)} / ${esc(redactedPath(scope.workspace))}</td><td>${esc(scope.tier)} / ${esc(printedList(scope.surface))}</td><td>${esc(receipt.generatedAt)}<br>${esc(receipt.producer.name)}@${esc(receipt.producer.version)}<br><code>${esc(receipt.id)}</code></td></tr>`;
  }).join("");
  return `<h2>Current evidence and receipt history</h2><div class="kv">Current coverage above is derived from the newest accepted evidence for each module, workspace, tier and surface. ${evidence.history.length} older receipt(s) are superseded and retained in the JSON history; their old limitations are not current claims. Original raw owning-run outputs are retained unchanged.</div><table class="cov"><tr><th>Module / workspace</th><th>Assessed surface</th><th>Owning-run receipt</th></tr>${rows}</table>`;
}

export function residualScopeSection(inventory) {
  if (!inventory?.rows?.length) return "";
  const rows = inventory.rows.map((row) => `<tr data-residual-scope-id="${escAttr(row.id)}"><td>${esc(row.domain)}</td><td>${esc(row.title)}<br><code>${esc(row.id)}</code>${row.sourceFindingIds?.length ? `<br>Source: ${row.sourceFindingIds.map(esc).join(", ")}` : ""}</td><td>${esc(row.status)}</td><td>${row.population.examined} examined / ${row.population.unresolved} unresolved${row.population.parseFailures?.length ? `<details><summary>${row.population.parseFailures.length} parse/discovery failure(s)</summary>${row.population.parseFailures.map(failure => `${esc(failure.file)}: ${esc(failure.reason)}`).join("<br>")}</details>` : ""}</td><td><b>Coverage:</b> ${esc(row.coverage)}<br><b>Reason:</b> ${esc(row.reason)}<br><b>Provenance:</b> ${esc(row.provenance)}<br><b>Falsifier:</b> ${esc(row.falsifier)}<br><b>Next:</b> ${esc(row.nextStep)}${row.owner ? `<br><b>Owner:</b> ${esc(row.owner)}` : ""}</td></tr>`).join("");
  return `<h2>Residual assessment scope</h2><div class="kv">Machine inventory schema ${inventory.schemaVersion}; ${inventory.summary.filesExamined} target file paths inventoried. ${inventory.summary.unresolved} unresolved population unit(s) remain distinct from confirmed defects.</div><table class="cov"><tr><th>Domain</th><th>Population</th><th>Disposition</th><th>Counts</th><th>Coverage, reason, provenance and next step</th></tr>${rows}</table>`;
}

/**
 * What the command-line render below draws from a stored document: the document printed again and admitted by
 * admitStoredFindings (GitLab #2807), then prepared. `data` is absent when admission refuses it.
 */
export async function admitStoredReport(raw) {
  const { admitStoredFindings } = await loadTs("../src/findings.ts", import.meta.url);
  const admission = admitStoredFindings(raw);
  if (!admission.ok) return admission;
  const findings = prepareFindings(admission.document.findings);
  return { ...admission, data: { ...admission.document, findings, populations: populationSummary(findings) } };
}

if (isMain) {
  // `--html-only` writes report.html and findings.report.json and starts no browser (GitLab #2807: the light suite runs the
  // entry this way; src/report-render-entry.test.ts runs the browser path).
  const htmlOnly = process.argv.includes("--html-only");
  const publicSample = process.argv.includes("--public-sample");
  const [findingsPath, outDirArg] = process.argv.slice(2).filter((arg) => arg !== "--html-only" && arg !== "--public-sample");
  const raw = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
  const outDir = outDirArg ?? path.join(path.dirname(findingsPath), "out");
  for (const name of ["report.pdf", "report.html", "page1.png", "findings.report.json"]) fs.rmSync(path.join(outDir, name), { force: true });
  // GitLab #1469: this entry point rendered without admission, so a malformed extension surfaced as a
  // stack trace from inside buildHtml. Refuse first; the last line names the document and the refusal.
  const admission = await admitStoredReport(raw);
  if (admission.notice) console.error(admission.notice);
  if (!admission.ok) {
    for (const error of admission.errors) console.error(`✗ ${redactTerminalLine(error)}`);
    console.error(`REFUSED: ${findingsPath} is not an admissible findings document; nothing was rendered to ${outDir}.`);
    process.exit(1);
  }
  const data = admission.data;
  fs.mkdirSync(outDir, { recursive: true });
  await renderReport(data, { htmlPath: path.join(outDir, "report.html"), publicSample, ...(htmlOnly ? {} : { pdfPath: path.join(outDir, "report.pdf"), screenshotPath: path.join(outDir, "page1.png") }) });
  fs.writeFileSync(path.join(outDir, "findings.report.json"), JSON.stringify(data, null, 2) + "\n");
  console.log("wrote", path.join(outDir, htmlOnly ? "report.html" : "report.pdf"));
}
