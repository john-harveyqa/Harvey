// The investor-ready summary (GitLab #2900): a short buyer-facing document for fundraise or acquisition diligence, drawn
// from one engagement's findings document and its coverage ledger, beside the full report (report-template/render.mjs).
//
// Three rules shape it.
//
//   1. Nothing in it is typed for the engagement. Every number is a count of findings in the document, and it is recorded as
//      a figure with the ids it counts (summaryFigures), so a reader can look each one up in the full report. The document
//      carries no grade, no health score and none of the operator's free-text headline. Its completeness statement is
//      counted in modules, from the same ten lines it prints: the full report's banner counts ledger rows, which are fewer
//      than ten when a module has no row and more when a module has several, so it is not reused here (100-R1-1).
//   2. All ten modules get one line of the same shape, in module order, and a module that did not fully run says so on its
//      line. Every coverage-ledger row that is not `ran` is printed with its own reason: a summary that dropped one would
//      read as a clean result.
//   3. The limitations wording is the full report's own (report-template/sections.mjs), draft notice included.
//
// What each module looks at (EXAMINES) is product copy, the same for every engagement, like the renderer's
// MODULE_LIMITATIONS. It describes the module, never this engagement's result.

import { AUDIT_MODULES, MODULES, type AuditModule } from "./audit-coverage.js";
import type { CoverageRow, FindingDisposition, FindingsDocument } from "./findings.js";
import { baselineIntegrityErrors, DISPOSITION_LABELS, DISPOSITIONS, findingModule, prepareFindings } from "../report-template/dispositions.mjs";
import { DRAFT_NOTICE, DRAFT_TERMS, draftTermsBadge, esc } from "../report-template/sections.mjs";

/** The tier flags an engagement was run with, as run-audit and file-findings take them. */
interface EngagementTiers { connected: boolean; dynamic: boolean }

/**
 * Why this engagement gets no summary, or undefined when it is a Full engagement. The Full audit is the Connected audit
 * plus the live stand-up of the client's stack, so it is declared by `--connected` together with `--dynamic`.
 */
export function fullTierRefusal(tiers: EngagementTiers): string | undefined {
  const missing = [...(tiers.connected ? [] : ["--connected"]), ...(tiers.dynamic ? [] : ["--dynamic"])];
  if (missing.length === 0) return undefined;
  return `the investor-ready summary is produced for a Full engagement only (--connected and --dynamic), and this one was declared without ${missing.join(" and ")}. A lower tier gets no thinner version of it: the full report is that engagement's deliverable.`;
}

const EXAMINES: Record<AuditModule, string> = {
  M1: "Whether one customer's data can be reached by another customer: access rules, sign-in checks and the handling of secrets.",
  M2: "A live test against a running copy of the application that tries to cross from one customer's account into another's.",
  M3: "Which files change most often and are hardest to change safely, and where knowledge of the code sits with one person.",
  M4: "Code that exists as more than one copy, so that a fix made in one copy can miss the others.",
  M5: "Code and dependencies that are no longer used by anything.",
  M6: "Places where the code rebuilds something a standard, maintained component already provides.",
  M7: "Code and database patterns that slow the application down as its data and traffic grow.",
  M8: "Whether the automated tests would notice if the code they cover stopped working.",
  M9: "Whether server-only data and logic stay on the server in the web framework's page structure.",
  M10: "What personal, health and payment data the application stores, and where it is held.",
};

type ModuleStatus = "fully" | "partly" | "not";
const NO_LEDGER_ROW = "The full report's coverage table holds no row for this module, so nothing shows that it was examined.";
const STATUS_LABEL: Record<ModuleStatus, string> = { fully: "Fully examined", partly: "Partly examined", not: "Not examined" };
const ROW_STATUS: Record<CoverageRow["status"], ModuleStatus> = { ran: "fully", partial: "partly", "requires-live-run": "not" };
const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"];
/** How many finding ids one line names before it states the rest as a count. The figures file names every one. */
const IDS_SHOWN = 3;

/** A finding the full report counts under "Review for nested PII" and not in its actionable population. */
const REVIEW_FLAG = "review-flag";
type Population = FindingDisposition | typeof REVIEW_FLAG;
const POPULATION_LABELS: Record<Population, string> = { ...DISPOSITION_LABELS, [REVIEW_FLAG]: "Flagged for review of nested personal data" };
const POPULATIONS: Population[] = [...DISPOSITIONS, REVIEW_FLAG];
const ACTIONABLE = new Set<Population>(["confirmed", "actionable"]);

/** One number in the summary and what it counts: finding ids of the full report, or module ids for the coverage counts. */
interface SummaryFigure { key: string; label: string; count: number; counts: "findings" | "prior-findings" | "modules"; ids: string[] }

interface ModuleLine {
  module: AuditModule;
  name: string;
  status: ModuleStatus;
  /** The examined-unit statements the ledger rows carry, in ledger order. */
  examined: string[];
  total: number;
  populations: { population: Population; severities: string[] }[];
  shown: string[];
}

interface InvestorSummaryModel {
  modules: ModuleLine[];
  /** Every ledger row that is not `ran`, plus one stated row for each module the ledger does not hold. */
  gaps: CoverageRow[];
  severities: string[];
  populations: Population[];
  unattributed: string[];
  /** Rows the full report lists under "Checked & ruled out": scope statements, not defects. */
  scopeNotes: { id: string; title: string }[];
  figures: Map<string, SummaryFigure>;
}

type Prepared = ReturnType<typeof prepareFindings>[number];

const severityRank = (severity: string): number => { const at = SEVERITY_ORDER.indexOf(severity); return at < 0 ? SEVERITY_ORDER.length : at; };
const bySeverity = (a: string, b: string): number => severityRank(a) - severityRank(b) || a.localeCompare(b);
const populationOf = (finding: Prepared): Population =>
  finding.reviewFlagOnly && ACTIONABLE.has(finding.assessment.disposition) ? REVIEW_FLAG : finding.assessment.disposition;
const isModule = (value: string | undefined): value is AuditModule => (AUDIT_MODULES as readonly string[]).includes(value ?? "");
/** `[examined 973 application source files]`, as src/audit-runner.ts closes a ledger row's detail. */
const examinedUnits = (row: CoverageRow): string | undefined => /\[examined ([^\]]+)\]\s*$/.exec(row.detail ?? "")?.[1];

/** The summary's content as data. Throws, as the full report's renderer does, on a document whose counts do not reconcile. */
function investorSummaryModel(data: FindingsDocument): InvestorSummaryModel {
  const ledger = data.coverage ?? [];
  if (ledger.length === 0) throw new Error("Invalid summary: the findings document carries no coverage ledger, so the summary has nothing to state what was examined from");
  const all = prepareFindings(data.findings);
  const baselineErrors = baselineIntegrityErrors(data.baseline, all);
  if (baselineErrors.length) throw new Error(`Invalid baseline: ${baselineErrors.join("; ")}`);

  const figures = new Map<string, SummaryFigure>();
  const figure = (key: string, label: string, ids: string[], counts: SummaryFigure["counts"] = "findings"): void => {
    figures.set(key, { key, label, count: ids.length, counts, ids });
  };
  const ids = (rows: Prepared[]): string[] => rows.map((row) => row.id);
  // "and N more" is a number too: the ids a list leaves out are recorded under the list's key.
  const unlisted = (key: string, listed: string[], counts: SummaryFigure["counts"] = "findings"): void => {
    if (listed.length > IDS_SHOWN) figure(`${key}:more`, `${figures.get(key)!.label}, beyond the ${IDS_SHOWN} named`, listed.slice(IDS_SHOWN), counts);
  };
  const actionable = all.filter((finding) => ACTIONABLE.has(populationOf(finding)));

  figure("total", "Rows the full report accounts for", ids(all));
  figure("actionable", "Findings to act on (confirmed defects and current health findings)", ids(actionable));
  const severities = [...new Set(actionable.map((finding) => finding.severity as string))].sort(bySeverity);
  for (const severity of severities) figure(`severity:${severity}`, `Findings to act on rated ${severity}`, ids(actionable.filter((finding) => finding.severity === severity)));
  const populations = POPULATIONS.filter((population) => all.some((finding) => populationOf(finding) === population));
  for (const population of populations) figure(`population:${population}`, POPULATION_LABELS[population], ids(all.filter((finding) => populationOf(finding) === population)));

  const gaps: CoverageRow[] = ledger.filter((row) => row.status !== "ran");
  const modules = AUDIT_MODULES.map((module): ModuleLine => {
    const rows = ledger.filter((row) => row.module === module);
    if (rows.length === 0) gaps.push({ module, name: MODULES[module].name, status: "requires-live-run", reason: NO_LEDGER_ROW });
    const states = new Set(rows.map((row) => ROW_STATUS[row.status] ?? "not"));
    const status: ModuleStatus = rows.length === 0 ? "not" : states.size === 1 ? [...states][0]! : "partly";
    const found = all.filter((finding) => findingModule(finding) === module);
    figure(`module:${module}`, `${module} rows in the full report`, ids(found));
    // The ids a line names lead with what a buyer acts on first: population order, then severity, then document order.
    const order = ids([...found].sort((a, b) => POPULATIONS.indexOf(populationOf(a)) - POPULATIONS.indexOf(populationOf(b)) || severityRank(a.severity) - severityRank(b.severity)));
    unlisted(`module:${module}`, order);
    const linePopulations = POPULATIONS.filter((population) => found.some((finding) => populationOf(finding) === population)).map((population) => {
      const members = found.filter((finding) => populationOf(finding) === population);
      figure(`module:${module}:${population}`, `${module} ${POPULATION_LABELS[population]}`, ids(members));
      const rated = ACTIONABLE.has(population) ? [...new Set(members.map((finding) => finding.severity as string))].sort(bySeverity) : [];
      for (const severity of rated) figure(`module:${module}:${population}:${severity}`, `${module} ${POPULATION_LABELS[population]} rated ${severity}`, ids(members.filter((finding) => finding.severity === severity)));
      return { population, severities: rated };
    });
    return {
      module, name: rows[0]?.name ?? MODULES[module].name, status,
      examined: rows.flatMap((row) => { const units = examinedUnits(row); return units ? [row.instance ? `${units} (${row.instance})` : units] : []; }),
      total: found.length, populations: linePopulations, shown: order.slice(0, IDS_SHOWN),
    };
  });
  figure("modules:total", "Modules of the audit", modules.map((line) => line.module), "modules");
  for (const status of ["fully", "partly", "not"] as const) figure(`modules:${status}`, `Modules: ${STATUS_LABEL[status].toLowerCase()}`, modules.filter((line) => line.status === status).map((line) => line.module), "modules");

  const unattributed = all.filter((finding) => !isModule(findingModule(finding)));
  figure("unattributed", "Rows not attributed to one of the ten modules", ids(unattributed));
  unlisted("unattributed", ids(unattributed));

  const baseline = data.baseline;
  if (baseline?.comparison) {
    figure("baseline:resolved", "Resolved since the prior audit", baseline.resolved.map((finding) => finding.id), "prior-findings");
    figure("baseline:persistent", "Still present since the prior audit", ids(all.filter((finding) => finding.baselineStatus === "persistent" || finding.baselineStatus === "checkpoint")));
    figure("baseline:new", "New since the prior audit", ids(all.filter((finding) => finding.baselineStatus === "new")));
    for (const key of ["resolved", "persistent", "new"] as const) {
      if (figures.get(`baseline:${key}`)!.count !== baseline.counts[key]) throw new Error(`Invalid summary: the comparison counts ${baseline.counts[key]} ${key} finding(s) and the document holds ${figures.get(`baseline:${key}`)!.count}`);
      unlisted(`baseline:${key}`, figures.get(`baseline:${key}`)!.ids, key === "resolved" ? "prior-findings" : "findings");
    }
    const compared = new Set<string | undefined>(["persistent", "checkpoint", "new"]);
    figure("baseline:unmatched-prior", "Prior rows matched neither way", (baseline.unresolved ?? []).map((finding) => finding.id), "prior-findings");
    figure("baseline:unmatched-current", "Current rows matched neither way", ids(all.filter((finding) => !compared.has(finding.baselineStatus))));
    const denominators = baseline.comparison.denominators;
    if (figures.get("baseline:unmatched-prior")!.count !== denominators.unresolvedPrior || figures.get("baseline:unmatched-current")!.count !== denominators.unresolvedCurrent) throw new Error("Invalid summary: the comparison's unmatched counts are not the document's");
  }

  // Each row is counted once on a module line or as unattributed, and once in a population: the summary's totals are the
  // full report's, by construction and by this check.
  const perModule = modules.reduce((sum, line) => sum + line.total, 0);
  const perPopulation = populations.reduce((sum, population) => sum + figures.get(`population:${population}`)!.count, 0);
  if (perModule + unattributed.length !== all.length || perPopulation !== all.length) throw new Error("Invalid summary: the per-module and per-population counts do not add up to the document's findings");

  return {
    modules, gaps, severities, populations, unattributed: ids(unattributed), figures,
    scopeNotes: all.filter((finding) => finding.assessment.disposition === "not-applicable").map((finding) => ({ id: finding.id, title: finding.title })),
  };
}

/** Every figure of the summary with the ids it counts: the file a reader traces a number through. */
export function summaryFigures(data: FindingsDocument): { schemaVersion: 1; report: { client: string; date: string; commit: string }; figures: SummaryFigure[] } {
  return { schemaVersion: 1, report: { client: data.meta.client, date: data.meta.date, commit: data.meta.commit }, figures: [...investorSummaryModel(data).figures.values()] };
}

const COMPARISON_LABEL: Record<NonNullable<NonNullable<FindingsDocument["baseline"]>["comparison"]>["kind"], string> = {
  "source-change": "Source changes", "same-source": "Same source revision", "same-run-checkpoint": "Same engagement checkpoint",
  "tool-change": "Producer or rule changes", "scope-change": "Assessed scope changes", incompatible: "Comparison not established",
};

const attr = (value: string): string => esc(value).replace(/"/g, "&quot;");

const STYLE = `
  :root{--ink:#0f172a;--muted:#64748b;--line:#e5e7eb}
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);font-size:10.5px;line-height:1.4}
  .cover-band{height:6px;background:linear-gradient(90deg,#0f172a,#2563eb)}
  .page{padding:26px 44px}
  h1{font-size:21px;margin:0 0 2px}
  h2{font-size:12.5px;margin:14px 0 6px;padding-bottom:3px;border-bottom:2px solid var(--ink)}
  .sub{color:var(--muted);font-size:11px}
  .conf{display:inline-block;margin-top:6px;font-size:9px;letter-spacing:2px;color:#b3261e;border:1px solid #b3261e;border-radius:3px;padding:1px 7px;font-weight:700}
  .headline{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:8px 12px;margin-top:10px;font-size:11px}
  .headline b{color:#15803d}
  .headline.partial{background:#fef2f2;border-color:#fecaca}
  .headline.partial b{color:#b3261e}
  .note{color:var(--muted);margin:4px 0}
  .stats{display:flex;gap:10px;margin-top:8px}
  .stat{flex:1;border:1px solid var(--line);border-radius:8px;padding:8px 10px}
  .stat .n{font-size:20px;font-weight:800;line-height:1.1}
  table{width:100%;border-collapse:collapse}
  th,td{text-align:left;padding:4px 6px;border-bottom:1px solid var(--line);vertical-align:top}
  th{background:#f8fafc;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.4px}
  tr{page-break-inside:avoid}
  .b{font-weight:800;white-space:nowrap}
  .id{font-family:ui-monospace,Menlo,monospace;font-size:9px;overflow-wrap:anywhere}
  .gap{border-left:3px solid #f59e0b;background:#fffbeb;padding:5px 9px;margin:5px 0;overflow-wrap:anywhere;page-break-inside:avoid}
  .terms{font-size:9px;color:#334155}
  .terms p{margin:4px 0;white-space:pre-wrap}
  [data-figure]{font-weight:800}`;

/** The summary as HTML. `sampleNotice` is set only by the synthetic sample (src/cli/investor-summary.ts sample). */
export function buildInvestorSummaryHtml(data: FindingsDocument, options: { sampleNotice?: string } = {}): string {
  const model = investorSummaryModel(data);
  const m = data.meta;
  const n = (key: string): string => {
    const found = model.figures.get(key);
    if (!found) throw new Error(`Invalid summary: no figure ${key}`);
    return `<span data-figure="${attr(key)}">${found.count}</span>`;
  };
  const idList = (key: string, ids: string[]): string =>
    `${ids.map((id) => `<span class="id">${esc(id)}</span>`).join(", ")}${model.figures.has(`${key}:more`) ? ` and ${n(`${key}:more`)} more, each listed in the full report` : ""}`;
  const refs = (key: string): string => idList(key, model.figures.get(key)!.ids.slice(0, IDS_SHOWN));
  // Counted in modules, from the lines printed below: "all examined" is said only when every one of the ten is.
  const short = model.modules.filter((line) => line.status !== "fully");
  const completeness = short.length === 0 && model.gaps.length === 0
    ? `<div class="headline" data-completeness="full"><b>Full audit: all ${n("modules:total")} modules fully examined.</b></div>`
    : `<div class="headline partial" data-completeness="partial"><b>Partial audit: ${n("modules:fully")} of ${n("modules:total")} modules fully examined.</b> Not fully examined: ${short.map((line) => `<span data-module-ref>${line.module}</span> (${STATUS_LABEL[line.status].toLowerCase()})`).join(", ")}. The reasons are under Module coverage below.</div>`;

  const moduleRows = model.modules.map((line) => {
    const found = line.total === 0
      ? `${n(`module:${line.module}`)} findings recorded.${line.status === "fully" ? "" : " This is not a clean result: the module was not fully examined, for the reason given below."}`
      : `${n(`module:${line.module}`)} in the full report: ${line.populations.map(({ population, severities }) =>
        `${esc(POPULATION_LABELS[population])} ${n(`module:${line.module}:${population}`)}${severities.length ? ` (${severities.map((severity) => `${esc(severity)} ${n(`module:${line.module}:${population}:${severity}`)}`).join(", ")})` : ""}`).join("; ")}. Look up ${idList(`module:${line.module}`, line.shown)}.`;
    return `<tr data-module="${line.module}" data-module-status="${line.status}"><td class="b">${line.module}</td><td><b>${esc(line.name)}</b><br>${esc(EXAMINES[line.module])}</td>
      <td><b>${STATUS_LABEL[line.status]}</b>${line.examined.length ? `<br>Examined: <span data-examined>${line.examined.map(esc).join("; ")}</span>` : ""}</td><td data-module-found>${found}</td></tr>`;
  }).join("\n");

  const gapRows = model.gaps.map((row) => `<div class="gap" data-gap="${attr(row.module)}"${row.instance ? ` data-gap-instance="${attr(row.instance)}"` : ""}><b>${esc(row.module)} ${esc(row.name)}${row.instance ? ` · ${esc(row.instance)}` : ""}: ${STATUS_LABEL[ROW_STATUS[row.status] ?? "not"]}${row.subStatus === "sub-step-blocked" ? " (one step was blocked)" : ""}.</b> <span data-gap-reason>${esc(row.reason?.trim() ? row.reason : "No reason was recorded for this row.")}</span></div>`).join("\n");

  const baseline = data.baseline;
  const comparison = baseline?.comparison;
  const baselineHtml = !baseline ? '<div class="note" data-summary="no-baseline">No comparison with a prior audit is recorded in the full report, so this summary states none.</div>' : `<section data-summary="baseline"><h2>Since the prior audit</h2>${!comparison
    ? "<div><b>Uncomparable legacy baseline</b>: engagement, source, producer and scope provenance are missing. Prior summary counts are withheld; they do not establish remediation or regression.</div>"
    : `<div class="note" data-comparison-kind="${attr(comparison.kind)}">Comparison: ${esc(COMPARISON_LABEL[comparison.kind])}${baseline.priorLabel ? ` (${esc(baseline.priorLabel)})` : ""}. Only findings in scope that both audits examined in the same way are counted as resolved or new.</div>
    <div class="stats">
      <div class="stat"><div class="n" style="color:#15803d">${n("baseline:resolved")}</div>Resolved: in the prior audit and no longer present.${baseline.counts.resolved ? ` Prior ids ${refs("baseline:resolved")}.` : ""}</div>
      <div class="stat"><div class="n">${n("baseline:persistent")}</div>Persistent: in the prior audit and still present.${baseline.counts.persistent ? ` Look up ${refs("baseline:persistent")}.` : ""}</div>
      <div class="stat"><div class="n" style="color:#b3261e">${n("baseline:new")}</div>New: not in the prior audit.${baseline.counts.new ? ` Look up ${refs("baseline:new")}.` : ""}</div>
    </div>
    <div class="note">${n("baseline:unmatched-prior")} prior and ${n("baseline:unmatched-current")} current rows were not matched either way and count as neither resolved nor new.</div>
    ${comparison.limitations.map((reason) => `<div class="gap" data-comparison-limit>${esc(reason)}</div>`).join("")}`}</section>`;

  const approved = data.legalTerms?.text;
  const terms = approved
    ? `<div class="note">Engagement terms as supplied for this engagement${data.legalTerms?.approvedBy ? ` (approved by ${esc(data.legalTerms.approvedBy)})` : " — no approver recorded"}.</div><p>${esc(approved)}</p>`
    : `<div class="conf">${DRAFT_NOTICE}</div>${DRAFT_TERMS.map(([heading, paragraph]) => `<p><b>${esc(heading)}.</b> ${esc(paragraph)}</p>`).join("")}`;

  return `<!doctype html><html><head><meta charset="utf-8"><title>Audit summary for investors and acquirers</title><style>${STYLE}</style></head><body>
  <div class="cover-band"></div>
  <div class="page">
    <h1>Audit summary for investors and acquirers</h1>
    <div class="sub">${esc(m.client)} · ${esc(m.date)} · ${esc(m.commit)} · Prepared by ${esc(m.auditor)}</div>
    ${m.confidential ? '<div class="conf">CONFIDENTIAL</div>' : ""}${draftTermsBadge(data)}
    ${options.sampleNotice ? `<div class="gap" data-sample-notice>${esc(options.sampleNotice)}</div>` : ""}
    <div class="note">Every fact in this summary comes from the full audit report of the same engagement. The summary adds only a plain description of what each module looks at. Every number below is a count of entries in that report, or of the audit's modules, and the identifiers beside a number are the entries to look up there. The modules are areas of codebase health, each reported below on the same footing.</div>

    <section data-summary="headline">
      ${completeness}
      <div class="stats">
        <div class="stat"><div class="n">${n("actionable")}</div>findings to act on${model.severities.length ? `: ${model.severities.map((severity) => `${esc(severity)} ${n(`severity:${severity}`)}`).join(", ")}` : ""}.</div>
        <div class="stat"><div class="n">${n("modules:fully")} of ${n("modules:total")}</div>modules fully examined; ${n("modules:partly")} partly examined; ${n("modules:not")} not examined.</div>
        <div class="stat"><div class="n">${n("total")}</div>rows the full report accounts for: ${model.populations.map((population) => `${esc(POPULATION_LABELS[population])} ${n(`population:${population}`)}`).join(", ")}.</div>
      </div>
    </section>

    <section data-summary="modules"><h2>The ten modules</h2>
      <table><tr><th>Module</th><th>What it looks at</th><th>How far it ran</th><th>What was found</th></tr>
      ${moduleRows}
      </table>
      ${model.unattributed.length ? `<div class="note" data-summary="unattributed">${n("unattributed")} further rows in the full report are not attributed to one of the ten modules: ${refs("unattributed")}.</div>` : ""}
    </section>

    ${baselineHtml}

    <section data-summary="coverage-gaps"><h2>Module coverage: what was not fully examined, and why</h2>
      ${model.gaps.length ? `<div class="note">A module that was not examined produced no findings because it did not run. That is not a clean result. Each reason below is quoted from the engagement's record; a module with no record is stated as that.</div>${gapRows}` : "<div>Every module row in the coverage ledger was fully examined.</div>"}
      ${model.scopeNotes.length ? `<div class="note" data-summary="scope-notes">The full report also lists ${n("population:not-applicable")} narrower scope statements under "Checked &amp; ruled out", each with its reason: ${model.scopeNotes.map((row) => `<span class="id">${esc(row.id)}</span> ${esc(row.title)}`).join("; ")}.</div>` : ""}
    </section>

    <section data-summary="terms" class="terms"><h2>Limitations &amp; liability</h2>
      ${terms}
    </section>
  </div></body></html>`;
}

/** The synthetic sample's notice: the sample run is source-only, and a real summary is produced for a Full engagement only. */
const SAMPLE_NOTICE = "Sample. This summary is generated from Harvey's public sample report, a source-only run against a synthetic application that Harvey wrote with defects planted on purpose. A client's summary is produced for a Full engagement only, which also runs the connected and live parts that this sample run did not.";

export const SAMPLE_SUMMARY_FILES = { html: "report-template/sample-investor-summary.html", figures: "report-template/sample-investor-summary.figures.json" } as const;

/** The committed sample, as bytes, from the committed sample report document. */
export function sampleSummaryOutputs(sample: FindingsDocument): { html: string; figures: string } {
  return { html: `${buildInvestorSummaryHtml(sample, { sampleNotice: SAMPLE_NOTICE })}\n`, figures: `${JSON.stringify(summaryFigures(sample), null, 2)}\n` };
}
