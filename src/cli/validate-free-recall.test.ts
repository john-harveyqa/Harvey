import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { FREE_RECALL_CORPUS } from "../scan/free-recall-corpus.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "validate-free-recall.ts");
const TSX_LOADER = join(REPO_ROOT, "node_modules", "tsx", "dist", "loader.mjs");

const directories: string[] = [];
afterEach(() => {
  while (directories.length) rmSync(directories.pop()!, { recursive: true, force: true });
});

const row = (id: string) => ({ id, title: id, severity: "High", confidence: "Confirmed", category: "fixture", taxonomy: "fixture", location: "app/x.ts", status: "Open", evidence: "fixture row", impact: "", fix: "", value: 3, ease: 3, safety: 3 });

// The CLI shells out to `pnpm exec tsx src/cli/quick-scan.ts --findings-out <file>` and `static-detect.ts
// --out <file>`. A `pnpm` shim answers both with a canned quick-scan output so the run exercises the
// real scoring path without a real scan, the way validate-source-recall.test.ts replaces the scan.
function run(quickScan: unknown[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const bin = mkdtempSync(join(tmpdir(), "harvey-free-recall-bin-"));
  const clones = mkdtempSync(join(tmpdir(), "harvey-free-recall-clones-"));
  directories.push(bin, clones);
  const slug = FREE_RECALL_CORPUS[0]!.slug;
  mkdirSync(join(clones, slug, FREE_RECALL_CORPUS[0]!.scope ?? "."), { recursive: true });
  const pnpm = join(bin, "pnpm");
  writeFileSync(
    pnpm,
    `#!${process.execPath}\nconst fs = require("node:fs");\nconst a = process.argv.slice(2);\n` +
      `const out = a[a.indexOf(a.includes("--findings-out") ? "--findings-out" : "--out") + 1];\n` +
      `fs.writeFileSync(out, a.includes("--findings-out") ? ${JSON.stringify(JSON.stringify(quickScan))} : "[]");\n`,
  );
  chmodSync(pnpm, 0o755);
  return new Promise((res) => {
    const child = spawn(process.execPath, ["--import", TSX_LOADER, CLI, "--clones-dir", clones, "--only", slug], {
      cwd: REPO_ROOT,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "", stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    child.on("close", (status) => res({ status, stdout, stderr }));
  });
}

// GitLab #1655: a quick-scan carrying SEM-00 beside real rows is not a Semgrep pass that found nothing.
describe("validate-free-recall refuses a scan whose scanner did not run (GitLab #1655)", () => {
  it.each(["SEM-00", "SEC-TH-00", "SEC-GL-00"])("exits 2 with no recall figure when %s is among the findings", async (id) => {
    const { status, stdout, stderr } = await run([row("OTHER-1"), { ...row(id), evidence: "registry fetch failed: http-503" }]);
    expect(status, stdout + stderr).toBe(2);
    expect(stderr).toContain("THE SCAN DID NOT RUN");
    expect(stderr).toContain(`${id}: registry fetch failed: http-503`);
    expect(stdout).not.toMatch(/FREE-COUNT|TOTAL over|RECALL —/);
  }, 120_000);

  it("control: the same findings without the not-run row are scored", async () => {
    const { status, stdout, stderr } = await run([row("OTHER-1")]);
    expect(status, stdout + stderr).not.toBe(2);
    expect(stdout).toContain("TOTAL over");
  }, 120_000);
});
