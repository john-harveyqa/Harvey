// Where a coverage row is shown and the words it is shown under, by the class its producer declared (GitLab #3157).
//
// src/coverage-notices.ts turns a declared class into its effect on the module row; this file is the other half of the same
// derivation: the heading, introduction and label a row of each class lands under. The HTML and PDF report
// (report-template/render.mjs, sections.mjs), the public sample (src/sample-report.ts and the page that reads
// src/sample-note-labels.mjs), SARIF and the investor summary each ask `coveragePresentation` for a row; none of them maps a
// class itself, and src/coverage-presentation.test.ts fails on a consumer that compares a class to a literal.
//
//   method-limit    the step ran: a method note, never under wording that says not assessed, not reached or not applicable.
//   optional-scope  not assessed in this run: scope this app holds that the run left out.
//   core-not-run    a core step that did not run, or did not reach part of its population; its module reads Partial.
//   not-applicable  a layer or feature this app does not hold.
// `notRead` is whether the row states something the run did not read or run (core-not-run and optional-scope): the only rows a
// count worded "could not read" may include (GitLab #3159, the free tier's scorecard).
// `earnsPartial` is whether a graded row that holds this class is marked partial in the free scorecard: core-not-run alone (operator
// rulings 2026-12-16 and 2026-12-20, GitLab #3206). Only the scorecard reads it; the report's own derivation is src/coverage-notices.ts.
// A row that declares no class (src/coverage-notices.test.ts lists the producers that still emit one) is a "Coverage notice"
// under a heading that adds no claim to the row's own text. No class is guessed for it.

// The #1417 wording (operator ruling 2026-10-17) for a weakness class named on a row that did not establish it.
const NOT_ASSESSED_CWE_LABEL = "Weakness class, named for reference only — NOT assessed on this target";

const NOT_ASSESSED_SARIF = { status: "not-assessed", ruleSuffix: " [not assessed]", tag: "harvey/not-assessed", cweTag: "harvey/not-assessed-cwe/", prefix: "Not assessed" };

const PRESENTATIONS = {
  "core-not-run": {
    group: "core-not-run",
    notRead: true,
    earnsPartial: true,
    label: "Core step not run",
    heading: "Core steps that did not run",
    intro: "A core step of a module did not run, or did not reach part of the population it covers. An item here was not cleared: it was not reached.",
    sentence: "Core step not run: a core step of this module did not run, or did not reach part of its population.",
    cweLabel: NOT_ASSESSED_CWE_LABEL,
    sarif: NOT_ASSESSED_SARIF,
  },
  "optional-scope": {
    group: "optional-scope",
    notRead: true,
    earnsPartial: false,
    label: "Not assessed in this run",
    heading: "Not assessed in this run",
    intro: "Scope this app holds that this run left out, such as an input the engagement did not supply. An item here was not cleared: it was not assessed in this run.",
    sentence: "Not assessed in this run: scope this app holds that this run left out.",
    cweLabel: NOT_ASSESSED_CWE_LABEL,
    sarif: NOT_ASSESSED_SARIF,
  },
  "not-applicable": {
    group: "not-applicable",
    notRead: false,
    earnsPartial: false,
    label: "Not applicable to this app",
    heading: "Checked & ruled out (not applicable)",
    intro: "Layers or features this app does not hold, as measured on this engagement. There was nothing of this kind in the app to assess.",
    sentence: "Not applicable to this app: the module measured that the app does not hold this layer or feature.",
    cweLabel: NOT_ASSESSED_CWE_LABEL,
    sarif: NOT_ASSESSED_SARIF,
  },
  "method-limit": {
    group: "method-note",
    notRead: false,
    earnsPartial: false,
    label: "Method note",
    heading: "Method notes (steps that ran)",
    intro: "Each row states a limit of a step that ran on this engagement: what a method of this kind does not establish, even when it runs in full. A row here does not by itself change its module's status.",
    sentence: "Method note: the step ran; this row states a limit of its method.",
    cweLabel: "Weakness class, named for reference only — the step ran; this row states a limit of its method, not a finding",
    sarif: { status: "method-limit", ruleSuffix: " [method limit]", tag: "harvey/method-limit", cweTag: "harvey/method-limit-cwe/", prefix: "Method limit" },
  },
};

const UNDECLARED = {
  group: "coverage-notice",
  notRead: false,
    earnsPartial: false,
  label: "Coverage notice",
  heading: "Other coverage notices",
  intro: "Scope statements recorded by a module, or by the applicability gate for this app's auth model or architecture. Each row's own text says what was and was not examined; this heading adds nothing to it.",
  sentence: "",
  cweLabel: NOT_ASSESSED_CWE_LABEL,
  sarif: NOT_ASSESSED_SARIF,
};

/** The order the report lists the groups in: what did not run first, then what was left out, absent, unclassified, and the limits of steps that ran. */
export const COVERAGE_PRESENTATIONS = [PRESENTATIONS["core-not-run"], PRESENTATIONS["optional-scope"], PRESENTATIONS["not-applicable"], UNDECLARED, PRESENTATIONS["method-limit"]];

/** How a row with this declared class (or none) is shown. A value that is not a class throws: no class is guessed. */
export function coveragePresentation(coverageClass) {
  if (coverageClass === undefined) return UNDECLARED;
  if (!Object.hasOwn(PRESENTATIONS, coverageClass)) throw new Error(`coverage class "${String(coverageClass)}" is not one of ${Object.keys(PRESENTATIONS).join("/")}`);
  return PRESENTATIONS[coverageClass];
}

/** The populations whose rows assert a finding: confirmed defects and current health findings. */
const ASSERTING = ["confirmed", "actionable"];

/**
 * Whether a row asserts a finding: the one rule the report's findings and actionable total, the investor summary's findings
 * to act on, SARIF's level, the render-fidelity check and the re-audit diff all read. Takes a row whose `assessment` is set.
 */
export function assertsFinding(finding) {
  return ASSERTING.includes(finding.assessment?.disposition);
}

/**
 * Whether a row is shown under the coverage headings: it declares a class, or its population is the coverage and scope rows.
 * A declared class decides where a row is listed whatever population its producer put it in (GitLab #3157: the Semgrep
 * applicability rows are `inventory`), so a method note is never a card under another population's heading. A row that
 * asserts a finding is never moved by its class (review 179-R2-1: `M3-AIAUTHOR-00` is rated Confirmed and declares one): it
 * stays among the findings, counted as before, and carries its class's label there. Takes a row whose `assessment` is set.
 */
export function isCoverageRow(finding) {
  return !assertsFinding(finding) && (finding.coverageClass !== undefined || finding.assessment?.disposition === "not-applicable");
}

/** The line a coverage row's notice is shown as beside its module: "<label>: <id>: <text>", or "Coverage notice <id>: <text>" for one with no class. */
export function coverageNoticeLine(coverageClass, id, text) {
  if (coverageClass === undefined) return id ? `Coverage notice ${id}: ${text}` : `Coverage notice: ${text}`;
  return `${coveragePresentation(coverageClass).label}: ${id ? `${id}: ` : ""}${text}`;
}

/** The start every notice line has, whatever its id: the labels the sample's notes are recognised by. */
export const COVERAGE_NOTICE_PREFIXES = COVERAGE_PRESENTATIONS.map((p) => (p === UNDECLARED ? `${p.label} ` : `${p.label}: `));
