import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

// GitLab #1556: a target whose pin is not fetchable (two corpus pins lived only in suspended
// GitHub repositories until both were retired, GitLab #1399) must be recorded as not captured while the rest of the run continues; it
// used to throw on the first unreachable pin before any manifest was written. `git` is replaced by
// a stub that refuses every call, so the test needs no network and every target is unreachable.
describe("corpus-registry-integrity-snapshot CLI failure handling", () => {
  const scratches: string[] = [];
  afterEach(() => scratches.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  function run(args: string[]): { status: number | null; stderr: string; out: string } {
    const root = mkdtempSync(join(tmpdir(), "harvey-registry-integrity-cli-"));
    scratches.push(root);
    const out = join(root, "out");
    const bin = join(root, "bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "git"), '#!/bin/sh\necho "fatal: refused by the test stub" >&2\nexit 128\n', { mode: 0o755 });
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/corpus-registry-integrity-snapshot.ts", "--out", out, ...args], {
      cwd: process.cwd(),
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_CORPUS_CACHE_DIR: join(root, "cache") },
      encoding: "utf8",
    });
    return { status: result.status, stderr: result.stderr, out };
  }

  it("records each unreachable target and continues past the first, writing no manifest when none captured", () => {
    const { status, stderr, out } = run([]);
    expect(status).toBe(1);
    const failedLines = stderr.split("\n").filter((line) => line.includes(": NOT CAPTURED, "));
    expect(failedLines.length).toBeGreaterThan(1);
    expect(new Set(failedLines.map((line) => line.split(":")[0])).size).toBe(failedLines.length);
    expect(stderr).toMatch(/no target captured \(.+\); .+ is unchanged/);
    expect(existsSync(join(out, "manifest.json"))).toBe(false);
  });

  it("refuses --from-advisory-payload without a named target, so it is never the default for every pin", () => {
    const { status, stderr, out } = run(["--from-advisory-payload"]);
    expect(status).toBe(2);
    expect(stderr).toContain("needs an explicit --target <slug>");
    expect(existsSync(join(out, "manifest.json"))).toBe(false);
  });

  it("names the target and exits 1 when the one requested target is unreachable", () => {
    const { status, stderr } = run(["--target", "multi-tenant-starter"]);
    expect(status).toBe(1);
    expect(stderr).toContain("multi-tenant-starter: NOT CAPTURED, ");
  });
});
