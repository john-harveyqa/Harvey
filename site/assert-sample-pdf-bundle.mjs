// GitLab #410. /api/scan emails site/public/harvey-sample-report.pdf as an attachment, so that file
// has to be inside the bundle the function runs from. A copy in the static output does not help:
// the function reads its own filesystem.
//
//   node assert-sample-pdf-bundle.mjs                         after `next build` (the build script
//                                                             runs it, so a build without the file fails)
//   node assert-sample-pdf-bundle.mjs --vercel-output <dir>   after `vercel build`, against the
//                                                             function Vercel's builder assembled
//
// MEASURED 2026-11-10 with Vercel CLI 63.1.2 (@vercel/next) and Next 15.5.28: the builder assembles
// each function from that route's .nft.json trace, and writes the file list as `filePathMap` in the
// function's .vc-config.json instead of copying the files. So `find <output>/functions -name '*.pdf'`
// is empty whether or not the PDF is bundled, and is not a measurement of either state.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";

const ASSET = "public/harvey-sample-report.pdf";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function digestProblem(file, expectedSha256, where) {
  if (!existsSync(file)) return [`${where} names ${ASSET}, but ${file} does not exist`];
  const actual = sha256(readFileSync(file));
  return actual === expectedSha256 ? [] : [`${where} carries a ${ASSET} whose SHA-256 is ${actual}, not the committed ${expectedSha256}`];
}

/** Why the /api/scan function Next traced would be deployed without the PDF. Empty when it would not. */
export function nextTraceProblems(siteDir, expectedSha256) {
  const traceFile = join(siteDir, ".next/server/app/api/scan/route.js.nft.json");
  if (!existsSync(traceFile)) return [`${traceFile} does not exist; run \`next build\` first`];
  const traced = JSON.parse(readFileSync(traceFile, "utf8")).files.map((file) => resolve(dirname(traceFile), file));
  const asset = resolve(siteDir, ASSET);
  if (!traced.includes(asset)) return [`the /api/scan trace does not include ${ASSET}: the function would be deployed without the file it attaches`];
  return digestProblem(asset, expectedSha256, "the /api/scan trace");
}

/** The same question, asked of the function Vercel's builder emitted under <output>/functions. */
export function vercelOutputProblems(outputDir, expectedSha256) {
  const func = join(outputDir, "functions/api/scan.func");
  const configFile = join(func, ".vc-config.json");
  if (!existsSync(configFile)) return [`${configFile} does not exist; run \`vercel build\` first`];
  const config = JSON.parse(readFileSync(configFile, "utf8"));
  // The launcher changes directory to its own, and the route reads <cwd>/public/...
  const bundled = join(dirname(config.handler), ASSET);
  const mapped = config.filePathMap?.[bundled];
  if (mapped) return digestProblem(resolve(outputDir, "../..", mapped), expectedSha256, "the api/scan function's filePathMap");
  if (existsSync(join(func, bundled))) return digestProblem(join(func, bundled), expectedSha256, "the api/scan function");
  return [`the api/scan function holds no ${bundled}: the deployed route would fail to read the file it attaches`];
}

if (isCliEntryPoint(import.meta.url)) {
  const site = dirname(fileURLToPath(import.meta.url));
  const { pdfSha256 } = JSON.parse(readFileSync(join(site, "app/sample-report/sample-pdf.receipt.json"), "utf8"));
  const at = process.argv.indexOf("--vercel-output");
  const output = at >= 0 ? process.argv[at + 1] : undefined;
  if (at >= 0 && !output) {
    console.error("usage: node assert-sample-pdf-bundle.mjs [--vercel-output <.vercel/output>]");
    process.exit(2);
  }
  const problems = output ? vercelOutputProblems(resolve(output), pdfSha256) : nextTraceProblems(site, pdfSha256);
  for (const problem of problems) console.error(`✗ ${problem}`);
  if (problems.length) process.exit(1);
  console.log(`✓ ${ASSET} (${pdfSha256.slice(0, 12)}) is in the /api/scan function ${output ? `under ${relative(process.cwd(), resolve(output)) || "."}` : "trace"}`);
}
