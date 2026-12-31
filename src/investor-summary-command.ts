// What `tools/harvey-tsx src/cli/investor-summary.ts` does (GitLab #2900), as a function that returns the exit status, so
// the light suite runs the command's own path without starting a process. Usage is in src/cli/investor-summary.ts.

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { FindingsDocument } from "./findings.js";
import { buildInvestorSummaryHtml, fullTierRefusal, sampleSummaryOutputs, summaryFigures, SAMPLE_SUMMARY_FILES } from "./investor-summary.js";
import { withheldNotice, withholdReportMachinePaths } from "./machine-paths.js";
import { readPdfText, SAMPLE_FILES } from "./sample-report.js";
import { redactTerminalLine } from "./terminal-controls.js";
import { admitStoredReport, printHtml } from "../report-template/render.mjs";
import { footerLabel } from "../report-template/sections.mjs";

const INVESTOR_SUMMARY_USAGE = "usage: investor-summary.ts <findings.json> [outDir] --connected --dynamic [--html-only] | sample [--check]";

const HOW_TO_COMPARE = "Run the audit with `tools/harvey-tsx src/cli/run-audit.ts <target> --baseline <prior-findings.json> --findings-out <findings.json>`: it writes the comparison into the findings document, and the full report and this summary both print it from there.";
const BASELINE_REFUSAL = `REFUSED: this command takes no --baseline. A comparison made here would be in the summary and not in the full report. ${HOW_TO_COMPARE} Nothing was read or written.`;
const NO_COMPARISON_NOTE = `NOTE: the findings document records no comparison with a prior audit, so the summary states none. ${HOW_TO_COMPARE}`;

class Refusal extends Error {
  constructor(readonly lines: string[], verdict: string) { super(verdict); }
}
const message = (error: unknown): string => (error instanceof Error ? error.message : String(error));

async function run(args: string[], root: string, log: (line: string) => void): Promise<void> {
  // The comparison with a prior audit belongs to the findings document, where the full report reads it too. Made here it
  // would reach the summary alone, and without the target root run-audit matches locations under (100-R1-2).
  if (args.some((arg) => arg === "--baseline" || arg.startsWith("--baseline="))) throw new Refusal([], BASELINE_REFUSAL);
  const positional = args.filter((arg) => !arg.startsWith("--"));

  if (positional[0] === "sample") {
    const sample = JSON.parse(readFileSync(join(root, SAMPLE_FILES.findings), "utf8")) as FindingsDocument;
    const outputs = sampleSummaryOutputs(sample);
    const files: [string, string][] = [[SAMPLE_SUMMARY_FILES.html, outputs.html], [SAMPLE_SUMMARY_FILES.figures, outputs.figures]];
    if (!args.includes("--check")) {
      for (const [path, bytes] of files) writeFileSync(join(root, path), bytes);
      log(`wrote ${files.map(([path]) => path).join(" and ")}`);
      return;
    }
    const drift = files.filter(([path, bytes]) => readFileSync(join(root, path), "utf8") !== bytes).map(([path]) => `${path} is not what ${SAMPLE_FILES.findings} generates`);
    if (drift.length) throw new Refusal(drift, "DRIFT: regenerate with `tools/harvey-tsx src/cli/investor-summary.ts sample`.");
    log(`sample investor summary in sync with ${SAMPLE_FILES.findings}`);
    return;
  }

  const [findingsPath, outDirArg] = positional;
  if (!findingsPath) throw new Refusal([], INVESTOR_SUMMARY_USAGE);

  // The tier is decided before the engagement's files are opened: a lower tier gets a reason, not a thinner document.
  const refusal = fullTierRefusal({ connected: args.includes("--connected"), dynamic: args.includes("--dynamic") });
  if (refusal) throw new Refusal([], `REFUSED: ${refusal} Nothing was read or written.`);

  const outDir = outDirArg ?? join(dirname(findingsPath), "out");
  const out = { html: join(outDir, "investor-summary.html"), pdf: join(outDir, "investor-summary.pdf"), figures: join(outDir, "investor-summary.figures.json") };
  // A refused run must not leave an earlier run's summary standing as this one's.
  for (const path of Object.values(out)) rmSync(path, { force: true });

  // The full report's own admission: the stored document is printed again by the current redaction rules and validated.
  const admission = await admitStoredReport(JSON.parse(readFileSync(findingsPath, "utf8")));
  if (admission.notice) log(admission.notice);
  if (!admission.ok || !admission.data) throw new Refusal(admission.errors, `REFUSED: ${findingsPath} is not an admissible findings document; no summary was written to ${outDir}.`);
  const data = admission.data;
  if (!data.baseline) log(NO_COMPARISON_NOTE);
  const { withheld } = withholdReportMachinePaths(data);
  if (withheld.length) log(`WITHHELD from the summary: ${withheldNotice(withheld)}`);

  let html: string;
  let figures: string;
  try {
    html = buildInvestorSummaryHtml(data);
    figures = `${JSON.stringify(summaryFigures(data), null, 2)}\n`;
  } catch (error) { throw new Refusal([message(error)], `REFUSED: no summary was written to ${outDir}.`); }

  mkdirSync(outDir, { recursive: true });
  writeFileSync(out.html, html);
  writeFileSync(out.figures, figures);
  if (args.includes("--html-only")) { log(`wrote ${out.html} and ${out.figures}`); return; }
  await printHtml(html, { pdfPath: out.pdf, footer: footerLabel(data.meta) });
  const { pages } = await readPdfText(readFileSync(out.pdf));
  // Length gives way to disclosure: every not-examined reason is printed in full, so a large ledger can pass two pages.
  if (pages > 2) log(`NOTE: ${out.pdf} is ${pages} pages, over the two-page target, because every coverage reason is carried in full.`);
  log(`wrote ${out.pdf} (${pages} page(s)), ${out.html} and ${out.figures}`);
}

/** Runs the command and returns its exit status: 0 written or in sync, 1 refused with the reason on `error`. */
export async function runInvestorSummary(args: string[], io: { root: string; log: (line: string) => void; error: (line: string) => void }): Promise<number> {
  try {
    await run(args, io.root, io.log);
    return 0;
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    // A validator's line can quote a finding's id, which can hold a client's object name (GitLab #3916).
    for (const line of error.lines) io.error(`✗ ${redactTerminalLine(line)}`);
    io.error(error.message);
    return 1;
  }
}
