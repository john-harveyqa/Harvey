import { spawn } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { CENSUS_BASE_INVENTORY_PATH } from "./verify-artifacts.js";

// GitLab #1692 (refs #1688). Generating the census of the base commit in the same process as the census of
// the working tree exceeds a 1.5 GB V8 heap, so `--check --base` generates the base in a process of its own
// (`generateInOwnProcess`). The fixture tests only see the base file's bytes; this runs the real tree.
//
// WARNING: running this overwrites the generated files under `.harvey-verify/` (the census inventory, its base
// copy and the diff report) in the checkout it runs in; the test deletes the base copy first so its presence
// proves the own-process generation wrote it.
//
// Heavy, not light: the real-tree run costs about a gigabyte of RSS and tens of seconds. It is skipped
// unless HARVEY_HEAVY_CLI_TESTS=1, like the files in src/heavy-test-workloads.json. It compares the tree with
// HEAD, so it expects a clean checkout (a hosted job's): an uncommitted file that adds a census row makes the
// gate itself exit 1, which is a different failure from the heap abort and is reported as such.
//
// NOT YET REGISTERED in src/heavy-test-workloads.json: `loadHeavyRegistry` refuses a workload without a
// hosted-run receipt for it, and none can exist before a hosted run has executed this file. Until it is
// registered no hosted job runs it (heavy mode includes only registered files). Tracked in GitLab #1849.
// It was run by hand with HARVEY_HEAVY_CLI_TESTS=1 and a scratch vitest config naming this one file.
//
// MEASURED 2026-11-09 on a 10-core, 17179869184-byte (16 GiB) macOS host at load average 10.6 to 11.2,
// `tools/harvey-tsx src/cli/environment-dependency-census.ts --check --base HEAD` under
// NODE_OPTIONS=--max-old-space-size=1536, via `/usr/bin/time -l`:
//   own-process base generation (production):   exit 0,   32.68 s, maximum resident set size 1063616512 bytes
//   base generated in-process (the old shape):  exit 134, 26.71 s, "FATAL ERROR: Ineffective mark-compacts
//   near heap limit Allocation failed - JavaScript heap out of memory", maximum resident set size 1524613120 bytes
// The 1536 MB cap is the V8 limit the 3-core `owned-linux` runner reached in pipeline 3013627624 (that value
// comes from #1688, not re-measured here: no hosted runner was reachable from this change). FALSIFIER, exits 0
// when the cap no longer separates the two shapes (the production shape needs more than the cap, or the
// in-process shape fits in it): re-run both under the cap and compare the exit codes above.
const CAP_MB = 1536;
const root = resolve(import.meta.dirname, "..");

function runCensus(): Promise<{ code: number | null; output: string }> {
  return new Promise((done, fail) => {
    const child = spawn(join(root, "tools", "harvey-tsx"), [join(root, "src", "cli", "environment-dependency-census.ts"), "--check", "--base", "HEAD"], {
      cwd: root,
      env: cleanCiEnv({ NODE_OPTIONS: `--max-old-space-size=${CAP_MB}` }),
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => { output += chunk; });
    child.stderr.on("data", (chunk: string) => { output += chunk; });
    child.once("error", fail);
    child.once("close", (code) => done({ code, output }));
  });
}

describe.skipIf(process.env.HARVEY_HEAVY_CLI_TESTS !== "1")("environment census --check --base under a 1536 MB heap cap (#1692)", () => {
  it("generates the base in its own process and exits 0 with the base file written", async () => {
    const baseFile = join(root, CENSUS_BASE_INVENTORY_PATH);
    rmSync(baseFile, { force: true });
    const run = await runCensus();
    expect(run.code, `exit ${String(run.code)} (134 is a V8 heap abort): ${run.output.slice(0, 400)}`).toBe(0);
    expect(existsSync(baseFile), "the own-process base generation must leave its file").toBe(true);
  }, 240_000);
});
