// The public sample report's generator (GitLab #410). See src/sample-report.ts for the design.
//
//   1. tools/harvey-tsx src/cli/run-audit.ts targets/calibration --findings-out <engagement.json>
//   2. tools/harvey-tsx src/cli/sample-report.ts capture <engagement.json>
//        binds the manifest's selection to that run's rows -> report-template/sample-capture.json
//   3. tools/harvey-tsx src/cli/sample-report.ts generate
//        -> report-template/sample-findings.json and site/app/sample-report/sample-data.ts
//   4. node report-template/render.mjs report-template/sample-findings.json <out-dir>
//   5. tools/harvey-tsx src/cli/sample-report.ts pdf <out-dir>/report.pdf
//        refuses a PDF that is not the render of the committed document, then installs it as
//        site/public/harvey-sample-report.pdf with its receipt
//
//   tools/harvey-tsx src/cli/sample-report.ts check    exit 1 on any drift (what the test asserts)
//
// Steps 1 and 2 are needed only when the selection or a selected target file changes. A wording
// change in the manifest needs 3 to 5.

import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { FindingsDocument } from "../findings.js";
import { validateFindings } from "../findings.js";
import {
  captureSample, pdfProblems, pdfReceipt, readPdfText, sampleOutputs, sampleProblems,
  SAMPLE_FILES, type SampleCapture, type SampleManifest, type SamplePdfReceipt,
} from "../sample-report.js";

const ROOT = resolve(import.meta.dirname, "../..");
const at = (path: string) => join(ROOT, path);
const json = <T>(path: string): T => JSON.parse(readFileSync(at(path), "utf8")) as T;
const readTargetFile = (path: string) => (existsSync(at(`targets/calibration/${path}`)) ? readFileSync(at(`targets/calibration/${path}`)) : undefined);
const fail = (problems: string[], verdict: string): never => {
  for (const problem of problems) console.error(`✗ ${problem}`);
  console.error(verdict);
  process.exit(1);
};

const [command, argument] = process.argv.slice(2);
const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);

if (command === "capture") {
  if (!argument) fail([], "usage: sample-report.ts capture <engagement.json from run-audit --findings-out>");
  const bytes = readFileSync(argument!);
  const capture = captureSample(manifest, JSON.parse(bytes.toString("utf8")) as FindingsDocument, {
    engagementSha256: createHash("sha256").update(bytes).digest("hex"),
    targetDir: realpathSync(at("targets/calibration")),
    readTargetFile,
  });
  writeFileSync(at(SAMPLE_FILES.capture), `${JSON.stringify(capture, null, 2)}\n`);
  console.log(`captured ${capture.rows.length} row(s) of ${capture.engagement.findings} from ${argument} -> ${SAMPLE_FILES.capture}`);
  process.exit(0);
}

const capture = json<SampleCapture>(SAMPLE_FILES.capture);
const problems = sampleProblems(manifest, capture, { answerKey: readFileSync(at(SAMPLE_FILES.answerKey), "utf8"), readTargetFile });
if (problems.length) fail(problems, "REFUSED: the sample is not bound to the synthetic target as it stands; nothing was written.");
const outputs = sampleOutputs(manifest, capture);
const admission = validateFindings(JSON.parse(outputs.findings));
if (!admission.ok) fail(admission.errors, "REFUSED: the generated document is not an admissible findings document; nothing was written.");

if (command === "generate") {
  writeFileSync(at(SAMPLE_FILES.findings), outputs.findings);
  writeFileSync(at(SAMPLE_FILES.webModule), outputs.webModule);
  console.log(`wrote ${SAMPLE_FILES.findings} and ${SAMPLE_FILES.webModule}; render and install the PDF next (steps 4 and 5 above).`);
} else if (command === "pdf") {
  if (!argument) fail([], "usage: sample-report.ts pdf <report.pdf rendered from report-template/sample-findings.json>");
  if (readFileSync(at(SAMPLE_FILES.findings), "utf8") !== outputs.findings) fail([], `REFUSED: ${SAMPLE_FILES.findings} is not the generated document; run generate, then render again.`);
  const pdf = readFileSync(argument!);
  const { pages, text } = await readPdfText(pdf);
  const wrong = pdfProblems(text, JSON.parse(outputs.findings) as FindingsDocument);
  if (wrong.length) fail(wrong, `REFUSED: ${argument} is not the render of ${SAMPLE_FILES.findings}; nothing was installed.`);
  writeFileSync(at(SAMPLE_FILES.pdf), pdf);
  writeFileSync(at(SAMPLE_FILES.receipt), `${JSON.stringify(pdfReceipt(outputs.findings, pdf, pages), null, 2)}\n`);
  console.log(`installed ${SAMPLE_FILES.pdf} (${pages} pages, ${pdf.byteLength} bytes) with ${SAMPLE_FILES.receipt}`);
} else if (command === "check") {
  const drift = [SAMPLE_FILES.findings, SAMPLE_FILES.webModule].filter((path, i) => readFileSync(at(path), "utf8") !== [outputs.findings, outputs.webModule][i]).map((path) => `${path} is not what the manifest and capture generate`);
  const receipt = json<SamplePdfReceipt>(SAMPLE_FILES.receipt);
  const pdf = readFileSync(at(SAMPLE_FILES.pdf));
  const expected = pdfReceipt(outputs.findings, pdf, receipt.pages);
  if (JSON.stringify(receipt) !== JSON.stringify(expected)) drift.push(`${SAMPLE_FILES.receipt} does not describe the committed document and PDF; render and install the PDF again`);
  if (drift.length) fail(drift, "DRIFT: regenerate with `tools/harvey-tsx src/cli/sample-report.ts generate`, then render and install the PDF.");
  console.log(`sample report in sync: ${capture.rows.length} findings, ${receipt.pages}-page PDF ${receipt.pdfSha256.slice(0, 12)}`);
} else {
  fail([], "usage: sample-report.ts capture <engagement.json> | generate | pdf <report.pdf> | check");
}
