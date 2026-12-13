// #1756 — the SecBench gate used to invoke semgrep raw with the pre-#1664 swallow, so a
// semgrep-core crash that left a partial envelope on stdout was scored as a completed pass with
// fewer hits. SecBench is one of only three recall gates whose answer keys were written outside
// this repo, it runs monthly behind a `--min-sca-recall` floor, and its numbers get quoted in
// issues and docs as capability facts — so a crash-truncated run publishes a wrong number under a
// green check. That is exactly the #1664 misattribution ("113 rules never worked") in a second
// venue.
//
// #1407's lesson is why this spawns the real CLI rather than unit-testing the classifier: the
// classifier is already covered by src/scan/semgrep-crash.test.ts, and what was unguarded here is
// this file's own call to it. The semgrep shim replays the live crash shape measured in #1664 — a
// valid but EMPTY envelope on stdout with a non-zero exit — which is the case the old predicate
// accepted, because its only test was "is stdout non-empty".

import { execFileSync, spawn } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SECBENCH_CLASSES } from "../scan/secbench.js";

const CLI = fileURLToPath(new URL("./validate-secbench.ts", import.meta.url));

let root: string;
let corpus: string;
let osvReport: string;
let lockTree: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-secbench-gate-"));
  corpus = join(root, "corpus");
  lockTree = join(root, "locks");
  // One entry per class: loadSecbenchCorpus refuses a partial load, so every class needs one.
  for (const cls of SECBENCH_CLASSES) {
    const slug = join(corpus, cls, "CVE-2020-0001");
    mkdirSync(slug, { recursive: true });
    writeFileSync(join(slug, "package.json"), JSON.stringify({ id: "CVE-2020-0001", dependencies: { "some-pkg": "1.0.0" } }));
    writeFileSync(join(slug, "exploit.js"), "require('some-pkg')('x');\n");
  }
  osvReport = join(root, "osv.json");
  writeFileSync(osvReport, JSON.stringify({ results: [] }));
  // A generated lockfile per entry, so `installable` is non-zero: the #1509 gate-liveness receipt
  // refuses a run that scored nothing, and a CONTROL that exits 1 for THAT reason would prove
  // nothing about the semgrep classification this file is testing.
  for (const cls of SECBENCH_CLASSES) {
    const slug = join(lockTree, cls, "CVE-2020-0001");
    mkdirSync(slug, { recursive: true });
    writeFileSync(join(slug, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {} }));
  }
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

function shim(script: string): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-shim-"));
  writeFileSync(join(dir, "semgrep"), script, { mode: 0o755 });
  return dir;
}

function run(shimDir: string, dir = corpus, cwd?: string, extraEnv: NodeJS.ProcessEnv = {}, extraArgs: string[] = []): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve) => {
    const args = [CLI, "--dir", dir, "--osv-report", osvReport, "--lockfile-tree", lockTree, ...extraArgs];
    // From another working directory, tsx is started by path: pnpm would look for this workspace from there.
    const child = spawn(
      cwd ? join(process.cwd(), "node_modules", ".bin", "tsx") : "pnpm",
      cwd ? args : ["exec", "tsx", ...args],
      { env: { ...process.env, PATH: `${shimDir}:${process.env.PATH ?? ""}`, ...extraEnv }, ...(cwd ? { cwd } : {}) },
    );
    let out = "";
    // setEncoding, never `out += <Buffer>.toString()` (#1759): string-concatenating a per-chunk
    // Buffer decodes THAT CHUNK in isolation, so a multi-byte character straddling a chunk boundary
    // decodes to U+FFFD on both sides.
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => (out += d));
    child.stderr.on("data", (d: string) => (out += d));
    child.on("close", (code) => resolve({ code, out }));
  });
}

// The empty-envelope-plus-nonzero-exit shape #1664 measured live (`--config /dev/null` exits 7 with
// results: [] and an errors[] entry) — the one the swallow accepted, because stdout is non-empty.
const CRASHED = '#!/bin/bash\nif [ "$1" = "--version" ]; then echo "1.164.0"; exit 0; fi\necho \'{"version":"1.164.0","results":[],"errors":[{"level":"error","message":"semgrep-core exited with -10!"}],"paths":{"scanned":[],"skipped":[]}}\'\nexit 2\n';
const COMPLETED = '#!/bin/bash\nif [ "$1" = "--version" ]; then echo "1.164.0"; exit 0; fi\necho \'{"version":"1.164.0","results":[],"errors":[],"paths":{"scanned":[],"skipped":[]}}\'\nexit 0\n';

describe("the SecBench gate refuses to score a semgrep run that did not complete (#1756)", () => {
  it("exits 2 with SCAN DID NOT RUN, and prints no recall table", async () => {
    const dir = shim(CRASHED);
    try {
      const { code, out } = await run(dir);
      expect(out).toContain("SCAN DID NOT RUN");
      expect(out).toContain("did not complete");
      expect(out, "a gate that could not measure must not print a measurement").not.toContain("SecBench.js recall");
      expect(out).not.toContain("FREE/MECHANICAL-TIER RECALL");
      expect(code).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120000);

  // The failing direction is only evidence if the SAME harness goes green on a completed run: an
  // exit 2 from a broken fixture path would satisfy the assertions above just as well.
  it("CONTROL — the identical invocation with a COMPLETED semgrep scores and exits 0", async () => {
    const dir = shim(COMPLETED);
    try {
      const { code, out } = await run(dir);
      expect(out).not.toContain("SCAN DID NOT RUN");
      expect(out).toContain("SecBench.js recall");
      expect(out).toContain(`${SECBENCH_CLASSES.length} classes`);
      expect(code).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120000);

  // GitLab #2422 (defect review 403-R1-1): the documented invocation names the checkout relatively (`--dir SecBench.js`).
  // Semgrep's own git ran in it, and the refusal let a relative path through while refusing the absolute one. The gate
  // now scans a .git-less copy, whatever the spelling, and the checkout's configured command runs nowhere.
  it("scans a copy of a benchmark checkout named by a relative path, running nothing its git configuration names", async () => {
    const checkout = join(root, "SecBench.js");
    cpSync(corpus, checkout, { recursive: true });
    const marker = join(root, "secbench-marker");
    writeFileSync(marker, "");
    const env = { PATH: process.env.PATH, HOME: tmpdir(), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
    const git = (...args: string[]) => execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: checkout, env, stdio: "ignore" });
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "corpus");
    git("config", "core.fsmonitor", `echo fsmonitor >> '${marker}'; false`);
    const log = join(root, "secbench-semgrep.log");
    // COMPLETED, plus what real Semgrep does with a folder target: git ls-files in the repository it sits in.
    const dir = shim(`#!/bin/bash
if [ "$1" = "--version" ]; then echo "1.164.0"; exit 0; fi
for target in "$@"; do :; done
echo "$@" >> '${log}'
git -C "$target" ls-files > /dev/null 2>&1
echo '{"version":"1.164.0","results":[],"errors":[],"paths":{"scanned":[],"skipped":[]}}'
exit 0
`);
    try {
      const { code, out } = await run(dir, "SecBench.js", root);
      expect(out).not.toContain("SCAN DID NOT RUN");
      expect(code, out).toBe(0);
      const argv = readFileSync(log, "utf8");
      for (const cls of SECBENCH_CLASSES) expect(argv).toContain(`/${cls}`);
      expect(argv).not.toContain(checkout);
      expect(readFileSync(marker, "utf8")).toBe("");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120000);
});

// GitLab #1455 (defect reviews 87-R1-1, 87-R2-1): a library-source scan that reads no file is not a measured miss. An entry whose
// answer has an empty `paths.scanned` is left out of the denominator and disclosed; the run stops only when too many read nothing
// (a mis-placed tree empties every entry). Fifteen entries (three per class) so one empty entry is under the 10% share.
describe("the SecBench library-source pass discloses an entry whose scan read no file", () => {
  const FIRST = SECBENCH_CLASSES[0]!;
  // `emptyWhen` is a shell case pattern over the package directory (the last argument of the call); a matching call answers an empty list.
  const answer = (emptyWhen: string) =>
    `#!/bin/bash\nif [ "$1" = "--version" ]; then echo "1.164.0"; exit 0; fi\nfor a in "$@"; do :; done\ncase "$*" in *library-taint.yml*) case "$*" in *"--project-root $a --max-target-bytes 0 "*) ;; *) echo "stand-in: argv lacks --project-root <pkgDir> --max-target-bytes 0" >&2; exit 3;; esac; [ -f "$a/.semgrepignore" ] || { echo "stand-in: no .semgrepignore in the package" >&2; exit 3; };; esac\nscanned='["pkg/index.js"]'\ncase "$a" in ${emptyWhen}) scanned='[]';; esac\necho '{"version":"1.164.0","results":[],"errors":[],"paths":{"scanned":'"$scanned"',"skipped":[]}}'\nexit 0\n`;
  let corpus14: string;
  let libTree: string;
  beforeAll(() => {
    corpus14 = join(root, "corpus14");
    libTree = join(root, "lib-source");
    for (const cls of SECBENCH_CLASSES) {
      for (const id of ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]) {
        const slug = join(corpus14, cls, id);
        mkdirSync(slug, { recursive: true });
        writeFileSync(join(slug, "package.json"), JSON.stringify({ id, dependencies: { "some-pkg": "1.0.0" } }));
        writeFileSync(join(slug, "exploit.js"), "require('some-pkg')('x');\n");
        mkdirSync(join(libTree, cls, id, "node_modules", "some-pkg"), { recursive: true });
      }
    }
  });
  // The SCA table above also has an ALL row; only the library table's counts are the ones under test.
  const libraryTable = (out: string) => out.slice(out.indexOf("Library-internal SOURCE pathway"));
  const gate = (emptyWhen: string, receipt?: string) => {
    const dir = shim(answer(emptyWhen));
    return run(dir, corpus14, undefined, receipt ? { HARVEY_LIVENESS_RECEIPT: receipt } : {}, ["--library-source-tree", libTree]).finally(() => rmSync(dir, { recursive: true, force: true }));
  };

  it("one empty entry of fifteen exits 0, is named as NOT ASSESSED and is out of the denominator", async () => {
    const { code, out } = await gate(`*"/${FIRST}/CVE-2020-0002/"*`);
    expect(out).not.toContain("SCAN DID NOT RUN");
    expect(out).toContain("1/15 entries NOT ASSESSED");
    expect(out).toContain(`${FIRST}/CVE-2020-0002`);
    // The ALL row counts the fourteen scanned entries, not fifteen.
    expect(libraryTable(out)).toMatch(/── ALL ──\s+14\s/);
    expect(code).toBe(0);
  }, 120000);

  it("CONTROL — every entry read a file: nothing is disclosed, the ALL row counts fifteen, exit 0", async () => {
    const receipt = join(root, "liveness.receipt");
    const { code, out } = await gate("__never__", receipt);
    // The run reached its measuring phase: the gate-liveness receipt (#1509) is written after the library pass.
    expect(readFileSync(receipt, "utf8")).toContain("gate=secbench-recall status=measured");
    expect(out).not.toContain("NOT ASSESSED");
    expect(libraryTable(out)).toMatch(/── ALL ──\s+15\s/);
    expect(code).toBe(0);
  }, 120000);

  it("every entry empty exits 2 and prints no library recall table", async () => {
    const { code, out } = await gate("*");
    expect(out).toContain("SCAN DID NOT RUN");
    expect(out).toContain("15 of 15 entries");
    expect(out).not.toContain("Library-internal SOURCE pathway");
    expect(code).toBe(2);
  }, 120000);

  it("three empty entries of fifteen (over the 10% share) exit 2", async () => {
    const { code, out } = await gate(`*"/${FIRST}/CVE-2020-0002/"*|*"/${SECBENCH_CLASSES[1]}/CVE-2020-0002/"*|*"/${SECBENCH_CLASSES[2]}/CVE-2020-0002/"*`);
    expect(out).toContain("3 of 15 entries");
    expect(code).toBe(2);
  }, 120000);
});
