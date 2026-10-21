// refs #1377 — the shipping renderer's CLI entry check must survive a checkout path that is not
// URL-safe. render.mjs used to compare `import.meta.url` (percent-encoded, symlink-resolved) with
// `file://${process.argv[1]}` (raw), so from a directory containing a space, `#` or `%` the guard
// read false and `node render.mjs findings.json out` exited 0 having written nothing.
//
// This runs the real file as a real entry point from such a path. The contract under test is the
// one the issue states: the requested artifacts exist, or the run fails explicitly. Exit 0 with no
// artifact is the defect. report.html is written before Chromium launches, so its presence is
// asserted unconditionally; report.pdf is required whenever the run reports success (a machine
// without Playwright's Chromium fails loudly, which the contract allows).

import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CHILD_TIMEOUT_MS = 120_000;

const FINDINGS = {
  meta: {
    client: "Entry Path Fixture", subtitle: "s", date: "2026-10-20", commit: "abc1234", auditor: "Harvey",
    confidential: true, overallHealth: 5, tenantIsolation: "Not verified", authModel: "none",
    headline: "Entry path fixture", scope: "fixture", methodology: "M1–M10", outOfScope: "none",
  },
  findings: [],
};

interface ChildResult { code: number | null; stdout: string; stderr: string }

function run(entry: string, args: string[], cwd: string): Promise<ChildResult> {
  return new Promise((resolveResult, reject) => {
    const child = spawn(process.execPath, [entry, ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => child.kill("SIGKILL"), CHILD_TIMEOUT_MS);
    child.on("error", reject);
    child.on("close", (code) => { clearTimeout(timer); resolveResult({ code, stdout, stderr }); });
  });
}

const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });

/** A copy of the shipping renderer under `dirName`, with `src/` and `node_modules/` reachable as in the repo. */
function stageRenderer(dirName: string): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-render-entry-"));
  roots.push(root);
  const checkout = join(root, dirName);
  mkdirSync(checkout);
  cpSync(join(REPO_ROOT, "report-template"), join(checkout, "report-template"), { recursive: true, filter: (source) => !/findings\.[a-z]+\.json$/.test(source) });
  symlinkSync(join(REPO_ROOT, "src"), join(checkout, "src"), "dir");
  symlinkSync(join(REPO_ROOT, "node_modules"), join(checkout, "node_modules"), "dir");
  writeFileSync(join(checkout, "findings.json"), JSON.stringify(FINDINGS));
  return checkout;
}

function expectRequestedArtifacts(result: ChildResult, out: string): void {
  const detail = `exit ${result.code}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`;
  // Written before Chromium launches, so it exists whether or not the PDF step can run here.
  expect(existsSync(join(out, "report.html")), detail).toBe(true);
  expect(readFileSync(join(out, "report.html"), "utf8")).toContain("Entry Path Fixture");
  if (result.code === 0) {
    expect(existsSync(join(out, "report.pdf")), detail).toBe(true);
    expect(readFileSync(join(out, "report.pdf")).subarray(0, 5).toString("latin1")).toBe("%PDF-");
  } else {
    expect(result.stderr.trim(), detail).not.toBe("");
  }
}

describe("renderer CLI entry detection survives URL-significant checkout paths (#1377)", () => {
  // Space, `#` (URL fragment), `%20` (already-escaped sequence), `?` and `&` — each changes the
  // file URL relative to the raw pathname.
  const DIR = "checkout with spaces #frag %20 ?q=1&x";

  it("writes the requested HTML and PDF (or fails loudly) when run directly from such a path", async () => {
    const checkout = stageRenderer(DIR);
    const out = join(checkout, "out");
    const result = await run(join(checkout, "report-template", "render.mjs"), ["findings.json", out], checkout);
    expectRequestedArtifacts(result, out);
  }, CHILD_TIMEOUT_MS + 10_000);

  it("writes the requested artifacts when the entry path is a symlink to the renderer", async () => {
    const checkout = stageRenderer(DIR);
    const linked = join(checkout, "linked entry #2.mjs");
    symlinkSync(join(checkout, "report-template", "render.mjs"), linked);
    const out = join(checkout, "out-linked");
    const result = await run(linked, ["findings.json", out], checkout);
    expectRequestedArtifacts(result, out);
  }, CHILD_TIMEOUT_MS + 10_000);
});
