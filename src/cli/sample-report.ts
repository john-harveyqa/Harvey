// The public sample report's generator (GitLab #410, #2984). See src/sample-report.ts for the design.
//
//   0. node tools/sample-app-history.mjs <audited-dir> --end <YYYY-MM-DD>     a copy of targets/sample-app with its generated history
//   1. the full-tier run of that copy: record each tier's pass (src/cli/record-pass.ts, dynamic-validate with
//      --service-credential-contract <audited-dir>/harvey-service-credential-contract.json (GitLab #3014), lighthouse-scan,
//      mutation-scan, advisor-input), then
//        tools/harvey-tsx src/cli/run-audit.ts <audited-dir> --connected --dynamic --llm --artifacts-dir <artifacts> --findings-out <engagement.json>
//      with M10's live-tier inputs in its environment: SUPABASE_DB_URL (the stand-up's database), PII_PRODUCT_SCHEMAS=public,internal_ops,
//      PII_EXPOSED_SCHEMAS=public,graphql_public,internal_ops, and PII_PROTECTION_STATEMENT=<audited-dir>/supabase/protection-statement.sample.json,
//      the sample fixture that gives M10's backup and key-management checks their source (GitLab #3099); without it they read not assessed in this run
//   2. tools/harvey-tsx src/cli/sample-report.ts capture <engagement.json> <audited-dir>
//        classifies every finding of that run as a notice or an instance of a kind, picks one finding per kind by the
//        selection rule, and binds each to the app's files -> report-template/sample-capture.json
//        (it runs every check `generate` runs first and writes nothing for a capture `generate` would refuse)
//   3. tools/harvey-tsx src/cli/sample-report.ts generate
//        -> report-template/sample-findings.json and site/app/sample-report/sample-data.ts
//   4. node report-template/render.mjs report-template/sample-findings.json <out-dir> --public-sample
//        (--public-sample leaves the internal tracker number out of the capped-table notes; `pdf` refuses a render that carries one)
//   5. tools/harvey-tsx src/cli/sample-report.ts pdf <out-dir>/report.pdf
//        refuses a PDF that is not the render of the committed document, then installs it as
//        site/public/harvey-sample-report.pdf with its receipt
//
//   tools/harvey-tsx src/cli/sample-report.ts check    exit 1 on any drift (what the test asserts)
//
// Steps 0 to 2 are needed only when the app, a tier's pass or the withheld list changes. A wording change in the
// manifest needs 3 to 5. A change in how a module's status is read (the run's coverage ledger) needs step 1's
// final run-audit again, with the same artifacts, then 2 to 5; no tier is run a second time.
//
// Steps 0 to 2 run under the manifest's neutral root (GitLab#3118): `node tools/sample-neutral-root.mjs` runs them in a container where the
// audited copy is /harvey-sample/work/tideboard, the passes are recorded with that target, and step 1 adds the readiness flags
// (--readiness-execute-out, --readiness-authorizations from `authorize`, --readiness-allow-target-install). A real readiness block is sealed by
// digests and records the run's paths, so capture carries it as it is and the public-text check refuses it unless every path lies under the root.
// Step 1 as the neutral root runs it (GitLab#3212; the same command as the header of tools/sample-neutral-root.mjs). The run-audit command reads
// the readiness authorization, so it is started with `run --build-environment --`, which supplies the build's two placeholders. Started through
// plain `run --` it is refused, because without them the build reads Not assessed (required-environment-missing) with no warning.
//   node tools/sample-neutral-root.mjs run --build-environment -- tools/harvey-tsx src/cli/run-audit.ts /harvey-sample/work/tideboard --connected --dynamic --llm
//     --artifacts-dir /harvey-sample/work/artifacts --readiness-execute-out /harvey-sample/work/out/readiness.json
//     --readiness-authorizations /harvey-sample/work/out/authorization.json --readiness-allow-target-install --findings-out /harvey-sample/work/out/engagement.json

import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { FindingsDocument } from "../findings.js";
import {
  captureSample, filesUnder, generation, migrationsCreating, neutralCaptureProblems, pdfProblems, pdfReceipt, readPdfText, sampleEvidence, writeCapture,
  SAMPLE_FILES, type SampleCapture, type SampleManifest, type SamplePdfReceipt,
} from "../sample-report.js";

const ROOT = resolve(import.meta.dirname, "../..");
const at = (path: string) => join(ROOT, path);
const json = <T>(path: string): T => JSON.parse(readFileSync(at(path), "utf8")) as T;
const fail: (problems: string[], verdict: string) => never = (problems, verdict) => {
  for (const problem of problems) console.error(`✗ ${problem}`);
  console.error(verdict);
  process.exit(1);
};

const [command, argument] = process.argv.slice(2);
const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);
const evidence = sampleEvidence(ROOT);

if (command === "capture") {
  if (!argument || !process.argv[4]) fail([], "usage: sample-report.ts capture <engagement.json from run-audit --findings-out> <the audited copy of targets/sample-app>");
  const bytes = readFileSync(argument!);
  const audited = realpathSync.native(process.argv[4]!);
  const outside = neutralCaptureProblems(manifest, audited);
  if (outside.length) fail(outside, "REFUSED: the capture is taken under the manifest's neutral root; nothing was written.");
  const capture = captureSample(manifest, JSON.parse(bytes.toString("utf8")) as FindingsDocument, {
    engagementSha256: createHash("sha256").update(bytes).digest("hex"),
    targetDir: audited,
    // The digests are of the files the run read, in the audited copy; `check` then holds them against the committed app.
    readTargetFile: (path) => (existsSync(join(audited, path)) ? readFileSync(join(audited, path)) : undefined),
    migrationsCreating: migrationsCreating(audited),
    filesUnder: filesUnder(audited),
    kinds: evidence.kinds,
    // The paths this machine used for the run: a capture string that holds one is refused, whatever the audited copy's rewrite left.
    localPaths: [process.cwd(), ROOT, audited, homedir(), tmpdir(), realpathSync.native(tmpdir()), dirname(process.execPath), ...["TMPDIR", "HOME", "XDG_CACHE_HOME", "PNPM_HOME", "NVM_DIR", "npm_config_cache"].flatMap((name) => process.env[name] ?? [])],
  });
  const refused = writeCapture(manifest, capture, evidence, (text) => writeFileSync(at(SAMPLE_FILES.capture), text));
  if (refused) fail(refused.problems, refused.verdict);
  console.log(`captured ${capture.rows.length} row(s) for ${capture.kinds.length} kinds of ${capture.engagement.findings} findings (${capture.notices.length} notices) from ${argument} -> ${SAMPLE_FILES.capture}`);
  process.exit(0);
}

const capture = json<SampleCapture>(SAMPLE_FILES.capture);
const attempt = generation(manifest, capture, evidence);
if ("problems" in attempt) fail(attempt.problems, attempt.verdict);
const outputs = attempt.outputs;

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
  // The published text is read too: the PDF carries every finding, note and mark of the document and no tracker number (GitLab #3003, #3024).
  for (const problem of pdfProblems((await readPdfText(pdf)).text, JSON.parse(outputs.findings) as FindingsDocument)) drift.push(`${SAMPLE_FILES.pdf}: ${problem}`);
  if (drift.length) fail(drift, "DRIFT: regenerate with `tools/harvey-tsx src/cli/sample-report.ts generate`, then render and install the PDF.");
  console.log(`sample report in sync: ${capture.rows.length} findings (one per kind, of ${capture.kinds.length} kinds), ${receipt.pages}-page PDF ${receipt.pdfSha256.slice(0, 12)}`);
} else {
  fail([], "usage: sample-report.ts capture <engagement.json> | generate | pdf <report.pdf> | check");
}
