// GitLab #4264: fix-tier patterns over client files must not rescan a run of blank lines from every line in it.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { deriveCallers } from "./produce-plan.js";
import { compilerCheck } from "./syntax-checkers.js";

// One coarse ceiling (docs/runbooks/flaky-test-policy.md): the cost is inside one regex execution, where no counter
// sees it. Measured on Linux at these sizes: a few ms per pass; before the change 0.8 s (LF) to over 3 s (CRLF).
const CEILING_MS = 250;
const LINES = 40_000;
const ENDINGS = [["LF", "\n"], ["CRLF", "\r\n"], ["CR", "\r"], ["U+2028", "\u2028"]] as const;

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-blank-run-"));
  writeFileSync(join(dir, "lib.rs"), "fn main() {}\n");
  // No checker on PATH: the manifest is still read, and no child process is timed or started.
  vi.stubEnv("PATH", dir);
});
afterAll(() => {
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

const checkUnder = (manifest: string): void => {
  writeFileSync(join(dir, "Cargo.toml"), manifest);
  expect(compilerCheck("lib.rs", join(dir, "lib.rs"))?.status).toBe("unavailable");
};

describe("a long run of blank lines in client text", () => {
  it.each(ENDINGS)("does not stall the caller search (%s)", (_name, newline) => {
    const sources = [{ path: "b/x.ts", text: `${newline.repeat(LINES)}x` }];
    expect(cpuMsPerPass(() => void deriveCallers("a/save.ts", sources))).toBeLessThan(CEILING_MS);
  });

  it.each(ENDINGS)("does not stall the Cargo.toml package test (%s)", (_name, newline) => {
    const manifest = `${newline.repeat(LINES)}x\n`;
    expect(cpuMsPerPass(() => checkUnder(manifest))).toBeLessThan(CEILING_MS);
  });

  // A lone CR does not split a manifest line, so this run reaches the table-header pattern inside one line.
  it("does not stall on a bracket followed by a run of lone-CR blank lines", () => {
    const manifest = `[package]\n[${"\r".repeat(3_000)}x\n`;
    expect(cpuMsPerPass(() => checkUnder(manifest))).toBeLessThan(CEILING_MS);
  });
});

describe("the caller search still finds an import after blank lines", () => {
  it.each(ENDINGS)("%s", (_name, newline) => {
    const sources = [
      { path: "a/save.ts", text: "export const save = 1;" },
      { path: "a/x.ts", text: `const y = 1;${newline}${newline} \t import${newline}${newline}"./save"` },
    ];
    expect(deriveCallers("a/save.ts", sources).callers).toEqual(["a/x.ts"]);
  });
});
