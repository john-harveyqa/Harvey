import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { nextTraceProblems, vercelOutputProblems } from "./assert-sample-pdf-bundle.mjs";
import nextConfig from "./next.config.mjs";

// GitLab #410: the PDF /api/scan attaches must be inside that function's bundle. These build the two
// artifacts the assertion reads, with and without the file, so both verdicts are exercised.

const SITE = dirname(fileURLToPath(import.meta.url));
const PDF = Buffer.from("%PDF-1.4 the committed sample");
const SHA = createHash("sha256").update(PDF).digest("hex");
const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });

function write(file: string, content: string | Buffer) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
}

/** A site directory as `next build` leaves it: the PDF in public/ and the route's trace. */
function builtSite(traced: string[], pdf: Buffer | null = PDF) {
  const site = mkdtempSync(join(tmpdir(), "harvey-site-trace-")); roots.push(site);
  if (pdf) write(join(site, "public/harvey-sample-report.pdf"), pdf);
  write(join(site, ".next/server/app/api/scan/route.js.nft.json"), JSON.stringify({ version: 1, files: traced }));
  return site;
}

/** A repository root as `vercel build` leaves it, with the builder's file list for api/scan. */
function vercelOutput(config: Record<string, unknown>, physical = false) {
  const repo = mkdtempSync(join(tmpdir(), "harvey-vercel-output-")); roots.push(repo);
  write(join(repo, "site/public/harvey-sample-report.pdf"), PDF);
  const func = join(repo, ".vercel/output/functions/api/scan.func");
  write(join(func, ".vc-config.json"), JSON.stringify({ handler: "site/___next_launcher.cjs", ...config }));
  if (physical) write(join(func, "site/public/harvey-sample-report.pdf"), PDF);
  return join(repo, ".vercel/output");
}

describe("the /api/scan bundle carries the sample PDF", () => {
  it("names the PDF in the route's own trace include, and the named file is the committed one", () => {
    expect(nextConfig.outputFileTracingIncludes).toEqual({ "/api/scan": ["./public/harvey-sample-report.pdf"] });
    const receipt = JSON.parse(readFileSync(join(SITE, "app/sample-report/sample-pdf.receipt.json"), "utf8")) as { pdfSha256: string };
    expect(createHash("sha256").update(readFileSync(join(SITE, "public/harvey-sample-report.pdf"))).digest("hex")).toBe(receipt.pdfSha256);
  });

  it("accepts a trace that includes the committed PDF", () => {
    expect(nextTraceProblems(builtSite(["../../../../../public/harvey-sample-report.pdf", "../../../chunks/1.js"]), SHA)).toEqual([]);
  });

  it("fails a trace without the PDF even though the static file still exists", () => {
    expect(nextTraceProblems(builtSite(["../../../chunks/1.js"]), SHA)).toEqual([expect.stringContaining("does not include public/harvey-sample-report.pdf")]);
    // A renamed asset is traced under its new name, which is not the one the route reads.
    expect(nextTraceProblems(builtSite(["../../../../../public/sample.pdf"]), SHA)).toHaveLength(1);
  });

  it("fails a traced PDF that is not the committed bytes, and a site that was never built", () => {
    const trace = ["../../../../../public/harvey-sample-report.pdf"];
    expect(nextTraceProblems(builtSite(trace, Buffer.from("%PDF-1.4 another document")), SHA)).toEqual([expect.stringContaining("not the committed")]);
    expect(nextTraceProblems(builtSite(trace, null), SHA)).toEqual([expect.stringContaining("does not exist")]);
    const unbuilt = mkdtempSync(join(tmpdir(), "harvey-site-unbuilt-")); roots.push(unbuilt);
    expect(nextTraceProblems(unbuilt, SHA)).toEqual([expect.stringContaining("run `next build` first")]);
  });

  it("accepts the function Vercel's builder emits, by file list or by copied file", () => {
    const mapped = { filePathMap: { "site/public/harvey-sample-report.pdf": "site/public/harvey-sample-report.pdf", "site/.next/server/app/api/scan/route.js": "site/.next/server/app/api/scan/route.js" } };
    expect(vercelOutputProblems(vercelOutput(mapped), SHA)).toEqual([]);
    expect(vercelOutputProblems(vercelOutput({}, true), SHA)).toEqual([]);
  });

  it("fails a function whose file list lacks the PDF, puts it elsewhere, or carries other bytes", () => {
    expect(vercelOutputProblems(vercelOutput({ filePathMap: { "site/.next/server/app/api/scan/route.js": "site/.next/server/app/api/scan/route.js" } }), SHA)).toEqual([expect.stringContaining("holds no site/public/harvey-sample-report.pdf")]);
    // In the bundle, but not where the route looks: the launcher's directory is the working directory.
    expect(vercelOutputProblems(vercelOutput({ filePathMap: { "public/harvey-sample-report.pdf": "site/public/harvey-sample-report.pdf" } }), SHA)).toHaveLength(1);
    expect(vercelOutputProblems(vercelOutput({ filePathMap: { "site/public/harvey-sample-report.pdf": "site/public/harvey-sample-report.pdf" } }), "0".repeat(64))).toEqual([expect.stringContaining("not the committed")]);
    const none = mkdtempSync(join(tmpdir(), "harvey-vercel-none-")); roots.push(none);
    expect(vercelOutputProblems(none, SHA)).toEqual([expect.stringContaining("run `vercel build` first")]);
  });
});
