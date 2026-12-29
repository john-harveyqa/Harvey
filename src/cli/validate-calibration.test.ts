// #1628 — the calibration gate's own failing direction, proven through the PROCESS, not from
// inside it.
//
// `validate-calibration` grew an in-run negative control (`REVIEW-TIER RECALL GATE`) that calls
// fatalRecallMisses — the same function the verdict calls — so softening the rule reddens the gate.
// That covers the rule. It leaves the WIRING uncovered: dropping `recallMisses.length === 0` out of the
// `gatePass` conjunction would leave the control printing FIRED and the process exiting 0, which is
// exactly the "reports, with no failing direction" shape #1628 is about, one layer out. These two runs close
// that: a clean run must exit 0, and a run with one caught review-tier positive deliberately
// darkened must exit 1 and say which row went dark.
//
// Both directions on purpose. A seeded run that exits 1 proves nothing on its own — a gate that
// always fails would satisfy it.

import { execFileSync, spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { signalOwnedGroup } from "../process-group-signal.js";
import { ownGroupUntilExit } from "./cpu-bound-child-test-support.js";
import { pinnedSemgrepVersion } from "../scan/semgrep-pin.js";
import { CORPUS } from "../scan/calibration.js";
import { scoreKnipCalibration } from "../scan/knip-calibration.js";

// A passthrough that records each group run() registers and each release it gets back, so a test can say
// that run() owns its group (#1831): the signal behaviour of the hook itself is covered by the "a worker
// stopped by SIGTERM/SIGINT/SIGHUP (#1831)" controls in cpu-bound-child-test-support.test.ts.
const ownership = vi.hoisted(() => ({ owned: [] as { pid: number; released: boolean }[] }));
vi.mock("./cpu-bound-child-test-support.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./cpu-bound-child-test-support.js")>();
  return {
    ...actual,
    ownGroupUntilExit: (pid: number) => {
      const entry = { pid, released: false };
      ownership.owned.push(entry);
      const release = actual.ownGroupUntilExit(pid);
      return () => { entry.released = true; release(); };
    },
  };
});

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "validate-calibration.ts");

function hasBinary(name: string): boolean {
  try {
    execFileSync("which", [name], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}
// The gate runs the real mechanical scan. osv-scanner is included because its absence changes the
// finding set (a DEP-OSV-00 disclosure row appears), and a control whose input set shifts under it
// is not a control. Skipped with a named reason rather than passing silently — the CI heavy-cli job
// installs all four, which is where this is expected to execute.
const MECHANICAL_BINARIES_PRESENT = ["semgrep", "trufflehog", "gitleaks", "osv-scanner"].every(hasBinary);
if (!MECHANICAL_BINARIES_PRESENT) {
  console.warn("⚠ validate-calibration.test.ts SKIPPED: semgrep/trufflehog/gitleaks/osv-scanner are not all on PATH, so the gate cannot run.");
}

// GitLab #2015: how long ONE run of the CLI may take before the test stops it. A calibration run is a
// real mechanical scan on a shared machine. MEASURED 2026-11-19 in hosted heavy:cli shard 2: 87.8 s to
// 91.7 s in the two jobs on a quiet host (18173756822, 18177260095), 137.8 s once (18177260095), and
// 180 s without finishing in the retry 18185599263 while the host's 1-minute load was 41 to 53.
// 360 s is four times the quiet run and 2.6 times the slowest run that finished. A run that needs
// longer is the machine's doing or a hang, and the job's own limit is the backstop.
const RUN_LIMIT_MS = 360_000;
// The shim tests finish within seconds (MEASURED 2026-11-19: 19 s for the crash shim in 18177260095).
const SHIM_RUN_LIMIT_MS = 100_000;
// A vitest timeout shorter than a run's own limit would fire first with its generic message, so each
// test gets the limits of the runs it makes plus this much for its assertions.
const TEST_SLACK_MS = 30_000;

// Awaited spawn, never execFileSync: the standing constraint for every file in HEAVY_CLI_TESTS is
// that no single blocking window may approach vitest's hardcoded 60s worker→main ack (#1120/#1134).
// A run over `limitMs` is killed, its whole process group so the scan's own children go too, and
// REJECTS with a message saying the limit is machine time: a test named "recall regression" that
// failed on a clock must not read as a calibration result.
// This file is not on startCpuBoundedChild (flaky-test-policy.md, "Do not add another runner") for one
// measured reason: that runner decodes each stdout chunk on its own (`chunk.toString`), so a multi-byte
// character split across two writes comes back as U+FFFD (MEASURED 2026-11-19: an em dash written in two
// parts came back as three replacement characters), and every verdict asserted here carries an em dash.
// It shares that runner's group ownership instead: ownGroupUntilExit kills the detached group when this
// worker exits or is stopped by SIGTERM, SIGINT or SIGHUP (#1831), and the group is killed when the
// leader closes so scanners a crashed CLI left behind do not outlive it either.
function run(
  args: string[],
  env?: NodeJS.ProcessEnv,
  { limitMs = RUN_LIMIT_MS, command = ["node_modules/.bin/tsx", CLI] }: { limitMs?: number; command?: string[] } = {},
): Promise<{ code: number; out: string }> {
  return new Promise((res, rej) => {
    const started = performance.now();
    const child = spawn(command[0]!, [...command.slice(1), ...args], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"], env: env ?? process.env, detached: true });
    const release = ownGroupUntilExit(child.pid ?? 0);
    let out = "";
    let timedOut = false;
    // setEncoding, never `out += <Buffer>`: string-concatenating a Buffer decodes THAT CHUNK in
    // isolation, so a multi-byte character straddling a chunk boundary decodes to U+FFFD on both
    // sides and the assembled string no longer contains it. Every verdict this file asserts on
    // carries an em dash. MEASURED 2026-07-31: one em dash lost out of 40000 across 36 chunks with
    // the concat form, zero with a decoder. Not established as the cause of any observed failure —
    // recorded here because the corruption is real and the fix is the correct spelling either way.
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => (out += d));
    child.stderr.on("data", (d: string) => (out += d));
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) void signalOwnedGroup(child.pid, "SIGKILL").catch(() => undefined);
    }, limitMs);
    child.on("error", (error) => {
      clearTimeout(timer);
      release();
      rej(error);
    });
    // On the leader's 'exit', not only its 'close': a scanner it left behind holds the output pipes open,
    // so 'close' would wait for that scanner and the run would sit until its limit.
    child.on("exit", () => {
      if (child.pid !== undefined) void signalOwnedGroup(child.pid, "SIGKILL").catch(() => undefined);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const groupGone = child.pid === undefined ? Promise.resolve() : signalOwnedGroup(child.pid, "SIGKILL").catch(() => undefined);
      void groupGone.then(() => {
        release();
        settle(code);
      });
    });
    const settle = (code: number | null): void => {
      if (!timedOut) {
        res({ code: code ?? -1, out });
        return;
      }
      const elapsed = ((performance.now() - started) / 1000).toFixed(1);
      rej(new Error(
        `machine-time limit: the calibration CLI was stopped after ${elapsed} s (limit ${limitMs / 1000} s). This is a limit on how long the machine took, ` +
        "not a calibration result: it printed no verdict, so it says nothing about recall. A quiet host finishes a run in about 90 s; " +
        `check the host's load before reading this as a regression. Last 1000 chars of its output:\n${out.slice(-1000)}`,
      ));
    };
  });
}

// The unseeded run is read by two tests: exit 0 with the review-tier gate fired, and the M5 knip rows.
// Neither passes a flag or changes what the run reads, so one run serves both. That removes about 90 s
// (MEASURED 2026-11-19: 89.3 s to 91.7 s) from a file that took 467 s in hosted job 18173756822.
// A rejection (the machine-time limit) is shared too: both tests would have met the same clock.
let cleanRun: Promise<{ code: number; out: string }> | undefined;
function sharedCleanRun(): Promise<{ code: number; out: string }> {
  cleanRun ??= run([]);
  return cleanRun;
}

describe("the run helper's machine-time limit (GitLab #2015)", () => {
  // GitLab #3900: the limit is a wall clock and the shell's write is not, so on a loaded runner the group
  // kill could land before the pid was on disk. The test holds the limit's timer and expires it only once
  // the pid is there. The `sleep 1` delays every run's write past the 500 ms limit, so a real clock here fails.
  it("stops a run over its limit, kills its whole process group, and says the limit is machine time", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-run-limit-"));
    const pidFile = join(dir, "grandchild.pid");
    const realSetTimeout = setTimeout;
    const pause = (): Promise<void> => new Promise((done) => realSetTimeout(done, 50));
    try {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const failed = run([], undefined, { limitMs: 500, command: ["sh", "-c", `sleep 30 & sleep 1; echo $! > "${pidFile}"; wait`] }).then(
        () => undefined,
        (error: Error) => error,
      );
      const written = (): string => (existsSync(pidFile) ? readFileSync(pidFile, "utf8") : "");
      for (const deadline = performance.now() + 30_000; !written().endsWith("\n"); await pause()) {
        if (performance.now() > deadline) throw new Error("the shell wrote no grandchild pid in 30 s, so there is nothing to hold the limit to");
      }
      const grandchild = Number(written().trim());
      expect(Number.isSafeInteger(grandchild) && grandchild > 1).toBe(true);
      const alive = (): boolean => {
        try {
          process.kill(grandchild, 0);
          return true;
        } catch {
          return false;
        }
      };
      expect(alive(), "the grandchild is running when the limit expires").toBe(true);
      const expired = performance.now();
      vi.advanceTimersByTime(500);
      // Real timers again before anything else runs: signalOwnedGroup waits on one when it has to retry.
      vi.useRealTimers();
      const failure = await failed;
      expect(failure, "a run over its limit must reject").toBeInstanceOf(Error);
      expect(failure!.message).toMatch(/^machine-time limit: the calibration CLI was stopped after \d+\.\d s \(limit 0\.5 s\)/);
      expect(failure!.message).toContain("a limit on how long the machine took, not a calibration result");
      expect(performance.now() - expired, "the child is killed at the limit, not waited out").toBeLessThan(10_000);
      for (let waited = 0; alive() && waited < 3_000; waited += 50) await pause();
      expect(alive(), "the scan's own children must not outlive the limit").toBe(false);
    } finally {
      vi.useRealTimers();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 45_000);

  it("owns the group it starts and kills what a leader that closed normally left behind (#1831)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-run-own-"));
    const pidFile = join(dir, "grandchild.pid");
    try {
      const before = ownership.owned.length;
      const { code } = await run([], undefined, { limitMs: 20_000, command: ["sh", "-c", `sleep 30 & echo $! > "${pidFile}"; exit 0`] });
      expect(code).toBe(0);
      const registered = ownership.owned.slice(before);
      expect(registered, "run() registers exactly the group it spawned").toHaveLength(1);
      expect(registered[0]!.pid).toBeGreaterThan(1);
      expect(registered[0]!.released, "and releases it once the group is gone").toBe(true);
      const grandchild = Number(readFileSync(pidFile, "utf8").trim());
      expect(Number.isSafeInteger(grandchild) && grandchild > 1).toBe(true);
      const alive = (): boolean => {
        try {
          process.kill(grandchild, 0);
          return true;
        } catch {
          return false;
        }
      };
      for (let waited = 0; alive() && waited < 3_000; waited += 50) await new Promise((done) => setTimeout(done, 50));
      expect(alive(), "a process the leader left behind must not outlive a normal close").toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("returns the output and exit code of a run that finishes inside its limit", async () => {
    const { code, out } = await run([], undefined, { limitMs: 20_000, command: ["sh", "-c", "echo finished; exit 3"] });
    expect(code).toBe(3);
    expect(out).toContain("finished");
  }, 30_000);
});

// GitLab #1655: validate-source-recall's pin refusal is tested; this call site was not, so deleting
// `requirePinnedSemgrep("validate:calibration")` left every test green. A fake semgrep reporting another
// engine must stop the gate with exit 2 before any scan, so it needs no mechanical binaries.
describe("validate-calibration runs only on the pinned Semgrep engine (GitLab #1655)", () => {
  it("refuses a non-pinned engine with exit 2 and renders no recall table", async () => {
    const shimDir = mkdtempSync(join(tmpdir(), "harvey-semgrep-pin-shim-"));
    try {
      writeFileSync(join(shimDir, "semgrep"), '#!/bin/bash\necho "1.164.0"\n', { mode: 0o755 });
      const { code, out } = await run([], { ...process.env, PATH: `${shimDir}:${process.env.PATH ?? ""}` }, { limitMs: SHIM_RUN_LIMIT_MS });
      expect(out).toContain(`validate:calibration REFUSED: the semgrep on PATH is 1.164.0, not the pinned ${pinnedSemgrepVersion()}`);
      expect(out).not.toContain("Calibration coverage matrix");
      expect(out).not.toContain("GATE PASS");
      expect(code).toBe(2);
    } finally {
      rmSync(shimDir, { recursive: true, force: true });
    }
  }, SHIM_RUN_LIMIT_MS + TEST_SLACK_MS);
});

describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("validate-calibration exits 1 on a review-tier recall regression (#1628)", () => {
  it("exits 0 on the committed corpus, and reports the review-tier population it now holds fatal", async () => {
    const { code, out } = await sharedCleanRun();
    expect(out).toMatch(/REVIEW-TIER RECALL GATE \(#1628, \d+ review-tier positives now fatal on a miss\).*FIRED/);
    expect(out).toContain("GATE PASS");
    expect(code).toBe(0);
  }, RUN_LIMIT_MS + TEST_SLACK_MS);

  it("exits 1 when one caught review-tier positive is darkened, naming the row", async () => {
    const { code, out } = await run(["--seed-dark-review"]);
    const seeded = /--seed-dark-review: dropping every finding that scores ([^\s.]+)/.exec(out)?.[1];
    // Exit 2 is the CLI's "could not plant anything" code, kept distinct so a control that failed
    // for its own reasons can never be read as the regression it was meant to plant.
    expect(code, `--seed-dark-review could not plant a victim:\n${out.slice(-2000)}`).not.toBe(2);
    expect(seeded, "the seeded run must name the row it darkened").toBeTruthy();
    // Two assertions, because the one below reports its two failure modes identically and the
    // difference between them is the whole diagnosis. The seeded row is ALWAYS first — every stage
    // from mechanicalCorpus() through buildCoverageMatrix() to fatalRecallMisses() is order-
    // preserving and the victim is the first caught review-tier positive in corpus order — so a
    // missing substring never means "the gate named a different row". It means the verdict line was
    // not printed at all: the run ended between its measuring phase and its verdict. The three
    // pre-fix shard-2 occurrences were run 30672048114 attempt 1 (actual merge checkout 3c9e7ad,
    // reported PR head df87ef1), 30674508595@434ca81, and 30674590006@09f1035. All captured tails
    // end at the liveness receipt without a verdict; only the third diagnostic observes child
    // exit 1. The first two assertions failed before checking that status. c180bcc/PR1768 merged
    // at 2026-08-01T01:05:33Z, after all three failures, adding the first-import stdio-drain guard.
    // Paired real-pipe controls reproduce loss without that guard and retention with it. The
    // complete historical window through 2026-08-14T07:26:57Z contains 154 calibration passes:
    // 153 successful jobs plus one job cancelled after its calibration tests passed. The later
    // census, raw diagnostic tails, source identities, and operator-approved Fixed disposition
    // are retained in docs/evidence/validate-calibration-tail-loss/manifest.json. A post-c180bcc
    // shard-2 failure with exit 1, output ending at the liveness receipt before the verdict, and
    // no signal/stack reopens the mechanism and prevents closure. The test remains enabled.
    const verdict = "GATE FAIL — review-tier positives not caught by any rule (#1628)";
    expect(out, `the gate exited ${code} without printing a "${verdict}" line at all — it did not reach its verdict. Last 2000 chars of its output:\n${out.slice(-2000)}`).toContain(verdict);
    expect(out).toContain(`${verdict}: ${seeded}`);
    expect(out).not.toContain("GATE PASS");
    expect(code).toBe(1);
  }, RUN_LIMIT_MS + TEST_SLACK_MS);

  // #1447: the explicitly M1-tagged rows (M1EXC-*) are scored by their own block, not by mechanicalCorpus().
  // Darkening one of them must fail the process, naming the row: a green seeded run means the block is inert.
  it("exits 1 when a caught explicitly M1-tagged row is darkened, naming the row", async () => {
    const { code, out } = await run(["--seed-dark-m1-tagged"]);
    const seeded = /--seed-dark-m1-tagged: dropping every finding that scores ([^\s.]+)/.exec(out)?.[1];
    expect(code, `--seed-dark-m1-tagged could not plant a victim:\n${out.slice(-2000)}`).not.toBe(2);
    expect(seeded, "the seeded run must name the row it darkened").toBeTruthy();
    expect(out).toContain(`GATE FAIL — explicitly M1- or M11-tagged rows (#1447): ${seeded}`);
    expect(out).not.toContain("GATE PASS");
    expect(code).toBe(1);
  }, RUN_LIMIT_MS + TEST_SLACK_MS);

  // #1448: the five M5 knip rows are scored by running the real quality-scan over the calibration target's
  // dead/ + pages/ subtree. Deleting dead/orphan.ts's planted dead export from the scanned copy must fail
  // the process and name M5-P-DEAD-EXPORT; the unseeded run (above) reports both positives caught.
  it("scores the M5 knip rows, and exits 1 when the planted dead export is deleted (--seed-dark-knip)", async () => {
    const clean = await sharedCleanRun();
    expect(clean.out).toMatch(/M5 KNIP ROWS \(#1448\).*:\n\s+positives caught: 2\/2\s+negatives cleared: 3\/3/);
    const { code, out } = await run(["--seed-dark-knip"]);
    expect(out).toContain("GATE FAIL — M5 knip rows (#1448): M5-P-DEAD-EXPORT");
    expect(out).not.toContain("GATE PASS");
    expect(code).toBe(1);
  }, 2 * RUN_LIMIT_MS + TEST_SLACK_MS);

  // #1664: the wiring of the SCAN-DID-NOT-RUN halt, proven through the process like the two runs
  // above — the unit tests on scanDidNotRun cover the predicate, and #1407's lesson is that a
  // library-level proof leaves the CLI's own call unguarded. The shim replays the live crash shape
  // (valid empty envelope on stdout, non-zero exit, `semgrep-core exited with -10!` in errors[]).
  // The shim also implements Semgrep's version probe and the exact six-config strict scan against
  // an empty cwd that validates the offline registry snapshot before the real target scan begins:
  // before the halt, that run rendered a full recall table reading "113 rules have never been shown
  // to work" over a scan that never ran.
  it("exits 2 and renders NO recall table when semgrep crashes instead of completing (#1664)", async () => {
    const shimDir = mkdtempSync(join(tmpdir(), "harvey-semgrep-shim-"));
    try {
      writeFileSync(
        join(shimDir, "semgrep"),
        [
          "#!/bin/bash",
          // GitLab #1475: the gate refuses any engine but the CI pin before it scans, so the shim
          // must claim the pin to reach the crash it replays.
          `if [[ "$1" == "--version" ]]; then echo "${pinnedSemgrepVersion()}"; exit 0; fi`,
          'expected=("0-p-typescript.yml" "1-p-react.yml" "2-p-nextjs.yml" "3-p-owasp-top-ten.yml" "4-p-secrets.yml" "5-p-security-audit.yml")',
          'validation=1; [[ "$#" -eq 19 && "$1" == "scan" ]] || validation=0',
          'for ordinal in "${!expected[@]}"; do flag=$((2 + ordinal * 2)); config=$((3 + ordinal * 2)); [[ "${!flag}" == "--config" && "$(basename "${!config}")" == "${expected[$ordinal]}" ]] || validation=0; done',
          '[[ "${14}" == "--json" && "${15}" == "--strict" && "${16}" == "--metrics" && "${17}" == "off" && "${18}" == "--disable-version-check" && "${19}" -ef "$PWD" && -z "$(find "${19}" -mindepth 1 -maxdepth 1 -print -quit)" ]] || validation=0',
          'if [[ "$validation" -eq 1 ]]; then echo \'{"version":"1.164.0","results":[],"errors":[],"paths":{"scanned":[],"skipped":[]}}\'; exit 0; fi',
          'echo \'{"version":"1.164.0","results":[],"errors":[{"code":2,"level":"error","type":"SemgrepError","message":"semgrep-core exited with -10!"}],"paths":{"scanned":[],"skipped":[]}}\'',
          "exit 2",
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
      const { code, out } = await run([], { ...process.env, PATH: `${shimDir}:${process.env.PATH ?? ""}` }, { limitMs: SHIM_RUN_LIMIT_MS });
      expect(out).toContain("THE SCAN DID NOT RUN");
      expect(out).toContain("semgrep-core exited with -10!");
      expect(out, "a gate that cannot measure must not report a measurement").not.toContain("Calibration coverage matrix");
      expect(out).not.toContain("GATE PASS");
      expect(code).toBe(2);
    } finally {
      rmSync(shimDir, { recursive: true, force: true });
    }
  }, SHIM_RUN_LIMIT_MS + TEST_SLACK_MS);
});

// GitLab #1906 — targets/active-exploit-app depends on every control twin being FLAGGED by the static tier
// (only a flagged route is seeded, and only a seeded route is cleared live), and nothing in the light suite
// runs the scanner. Here the real scan runs over the fixture, held to its ANSWER-KEY.md by
// src/cli/active-exploit-fixture-check.ts, in this lane because it installs the mechanical binaries.
// Not skipped when semgrep is absent: the check exits 2 saying so, and this test fails on that.
// Both directions: the committed fixture is held, and a copy whose command-injection control applies its
// allowlist inline (the shape harvey-command-injection's validator-guard sanitizer clears, MEASURED
// 2026-11-10 and again 2026-11-23) is not, naming that control.
describe("the active-exploit-app fixture is held to real scanner output (GitLab #1906)", () => {
  const FIXTURE_CLI = join(REPO_ROOT, "src", "cli", "active-exploit-fixture-check.ts");
  const fixtureCheck = (target?: string) => run(target ? ["--target", target] : [], undefined, { command: ["node_modules/.bin/tsx", FIXTURE_CLI] });

  it("holds the committed fixture, and fails naming the control when a rule would clear it", async () => {
    const held = await fixtureCheck();
    expect(held.out, "the scanners must run in this lane; the check does not skip without them").not.toContain("THE SCAN DID NOT RUN");
    expect(held.code, held.out.slice(-2000)).toBe(0);
    expect(held.out).toContain("active-exploit-app fixture HELD");

    const copy = mkdtempSync(join(tmpdir(), "harvey-aea-1906-"));
    try {
      cpSync(join(REPO_ROOT, "targets", "active-exploit-app"), copy, { recursive: true });
      const route = join(copy, "app", "api", "run-cmd-safe", "route.js");
      const source = readFileSync(route, "utf8");
      expect(source, "the control no longer applies its allowlist through the isHostname helper").toContain("if (!isHostname(host)) return");
      writeFileSync(route, source.replace("if (!isHostname(host)) return", "if (!HOSTNAME.test(host)) return"));
      const cleared = await fixtureCheck(copy);
      expect(cleared.code, cleared.out.slice(-2000)).toBe(1);
      expect(cleared.out).toContain("control GET /api/run-cmd-safe (app/api/run-cmd-safe/route.js) carries no CWE-78 finding");
      expect(cleared.out).not.toContain("GET /api/run-cmd (app/api/run-cmd/route.js)");
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  }, 2 * RUN_LIMIT_MS + TEST_SLACK_MS);
});

// GitLab #2349, 373-R1-4: on a host with no sandbox (Linux CI) an unvouched quality-scan runs the reduced tier, which
// failed M5-P-DEAD-EXPORT and M5-N-DYNAMIC-REF. knip-calibration vouches for Harvey's own fixture, so with the sandbox
// turned off every knip row still holds. The sandbox branch is the clean run above.
describe("M5 knip calibration rows where no sandbox exists (373-R1-4)", () => {
  it("scores all five knip rows at the full tier with the sandbox turned off", () => {
    vi.stubEnv("HARVEY_KNIP_SANDBOX", "unavailable");
    try {
      const matrix = scoreKnipCalibration(REPO_ROOT, CORPUS, false);
      expect(matrix.rows.map((row) => row.id).sort()).toEqual(["M5-N-DYNAMIC-REF", "M5-N-NEXT-MAGIC", "M5-N-PUBLIC-API", "M5-P-DEAD-EXPORT", "M5-P-DEAD-FILE"]);
      expect(matrix.rows.filter((row) => !row.pass).map((row) => row.id)).toEqual([]);
    } finally {
      vi.unstubAllEnvs();
    }
  }, 300_000);
});
