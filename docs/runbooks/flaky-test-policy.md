# Flaky-test policy

> **Scope in Harvey.** Ported from ATC. This file names two paths that do not exist in Harvey: `scripts/check-skipped-tests-stale.ts` ("CI enforcement", which this file itself marks not yet implemented and not wired into CI) and `docs/testing-scope.md` ("Related"). Treat the 7-day rule as a discipline you apply by hand. The `src/` and `vitest.*` files cited elsewhere in this file exist on `main`, and `docs/LOCK-CONTRACT.md` is in the `ci-infrastructure` repository, as its link says.

**Owner:** platform operator + every engineer
**Spec ref:** §30.10
**Audience:** anyone whose PR introduces or hits a flaky test

## What counts as flaky

A test that **fails intermittently across 3+ runs on the `main` branch
without code changes between runs**.

A test that fails consistently is a *broken* test (or a real regression).
A test that passed once and is now failing on every run is a *broken*
test. Flaky means non-deterministic.

A test that fails once on `main` and then passes the next run is **not
yet flaky** — but log the failure and watch for repeat. Three repeats =
flaky.

### A timeout under load is not a flaky test (#1429)

Classify a suspect failure by **what it asserts about**, not by whether an
assertion is attached. The shared key lives in ci-infrastructure's
[`docs/LOCK-CONTRACT.md`](https://gitlab.com/harvieux-enterprises-group/ci-infrastructure/-/blob/v1.0.1/docs/LOCK-CONTRACT.md)
("Triage key"); in short:

- **Load-sensitive — re-run it before concluding anything** ("Re-running a
  failure" below).
  An assertion about a process's **liveness** (`status: null`, a timeout, a
  bare exit code with no diagnostic — a killed child surfaces as an assertion
  on its exit status, so there *is* an assertion attached), an assertion over
  a **measurement of the machine** (elapsed time, CPU progress, throughput),
  or a **worker RPC timeout with zero failed tests**
  (`[vitest-worker]: Timeout calling "onTaskUpdate"`, #1431).
  `vitest.infrastructure-errors.ts` classifies that signature itself: after the summary it prints `INFRASTRUCTURE FAILURE, NOT A TEST FAILURE (GitLab #1431)` when no test failed. It does not change the exit code.
- **Evidence of a defect at any load.** An assertion about a process's
  **output** or a computed value.

"A timeout with no assertion attached" is NOT the key, and neither is "a
failed assertion is evidence of a defect": both misclassify. Classify before
you investigate, because the obvious response to a load timeout — go hunting
in the code under test — is wasted work when the machine was simply busy.

This host runs the local GitLab runners (the heavy jobs, the third-party
corpus campaigns and the macOS sandbox tests) and concurrent sessions across
repositories, all on 10 cores. Since 2026-12-09 no Harvey test runs on it by
hand: the light suite runs in the hosted `verify` job on GitHub (`CLAUDE.md`,
"Verification"). The measurements below predate that rule, from local
`pnpm verify` runs; they are why a failure on this host is read against its
load. MEASURED 2026-10-17:
`secret-spawn-guard.test.ts` timed out at 30000ms under load **29.98** while
an AoP `pnpm verify` ran in another checkout — 41.6s and 68.7s under that
load, **6.9s** with the machine free, 196/196 passing, no code change
between runs. MEASURED 2026-10-18: three consecutive verify runs failed on
timeouts alone, the worst at load **22.80**, where the same file is 308/308
in 50.79s isolated. CI passed every one of those commits.

`pnpm verify` now runs through the shared `verify-guard` bin from
`@harvieux/verify-guard` (ci-infrastructure#2), which prints the
load every run started, peaked and ended at, as a multiple of cores, in the
log of the hosted `verify` job and of GitLab's `light:verify` alike. Read
that line first:

- **below 1.0 per core** — the machine was quiet. A timeout here is a real
  finding; treat it as you would any other failure.
- **1.0 to 2.0 per core** — busy, but below the range where the false
  failures above were measured.
- **2.0 per core or above** — the measured range. Re-run the failed job
  before concluding anything.

The guard serializes local verify runs against each other through a
host-level lock, so the cross-repository case above is arbitrated rather
than left to chance. It deliberately does **not** lock under CI: `light:verify`
runs on a runner on this same host, and a CI job waiting on a lock a person
holds would stall the pipeline. CI annotates and proceeds.

**Re-running a failure.** Re-run it where it failed, never as a test run on
this Mac. A hosted GitHub job: `gh run rerun <run id> -R john-harveyqa/Harvey
--failed` starts the failed jobs again on fresh hosted runners. A job on the
local GitLab runners (heavy, corpus, macOS sandbox): `glab ci retry <job id>
-R harvieux-enterprises-group/Harvey`, then read the new run's load line.

Report the distinction in whatever you write. "Timed out under load 22.80,
passes isolated in 50.79s" is a different claim from "this test fails", and
collapsing the two is how a real defect gets dismissed as contention later.


## When a flaky test is detected

The engineer who notices it (during PR review, CI failure investigation,
or a re-run that goes green) follows this in order:

1. **Quarantine immediately**, unless the root cause is identified, its fix
   has already merged, and the occurrences and supporting evidence are logged.
   In that case, keep the test enabled and proceed directly to step 4's
   **Fixed** branch. Otherwise add `.skip` (Vitest) or `test.skip`
   (Playwright) in a hotfix PR. Don't comment it out — `.skip` keeps the test
   discoverable. This exception follows the [operator's #1758 ruling](https://gitlab.com/harvieux-enterprises-group/Harvey/-/issues/1060#issuecomment-5288590454).
2. **Open an issue** in the repo tagged `flaky-test` with:
   - Test file + name
   - First-observed run / commit
   - Symptoms (timeout? race? specific assertion?)
   - Best guess at root cause
   - **Date the test was quarantined** (the 7-day clock starts here)
3. **Assign the issue** to either:
   - The engineer who wrote the test (default)
   - The engineer who owns the area under test
   - The platform operator if neither is obvious
4. **Within 7 days**, the test is either:
   - **Fixed** — root cause identified and addressed; `.skip` removed; PR
     merged; issue closed.
   - **Deleted** — test no longer earns its complexity (e.g., the
     covered behavior has changed); PR merged; issue closed with rationale.

**There is no third option.** §30.10: "Quarantining indefinitely erodes
the test gate's signal value." A test that has been `.skip`ped for > 7
days is itself a CI failure.

## CI enforcement

The pre-merge CI pipeline runs `scripts/check-skipped-tests-stale.ts`
(follow-on script; not yet implemented). The check:

- Walks every `.test.ts` and `.spec.ts` in the repo
- Locates `it.skip(...)`, `test.skip(...)`, `describe.skip(...)`
- For each: extracts the surrounding comment block looking for
  `// flaky-since: YYYY-MM-DD` or `// quarantined: YYYY-MM-DD`
- Fails if any skipped test's quarantine date is more than 7 days old
- Allows-list: skipped tests that document a different reason (e.g.,
  `// skip-reason: requires testcontainers — opt-in via INTEGRATION_DB`)
  are exempt from the 7-day clock

The check is **not yet wired into CI** — the policy is in force as a
human discipline; the automated enforcement lands in the next test-infra
PR. Until then, the operator does a weekly sweep.

## Slow-test thresholds (§30.5)

Tests that exceed these targets are flagged for refactor (not auto-failed):

| Category | Target per test |
|---|---|
| Unit | 100 ms |
| Integration | 5 s |
| Playwright E2E | 60 s |

Tests above target appear in the CI summary as warnings. Refactor when
the warning recurs across runs.

## Watching for the pattern

A few classes of flake show up over and over:

- **Time-dependent**: `Date.now()` or `new Date()` without `vi.useFakeTimers()`
- **Order-dependent**: tests that pass in isolation but fail when run alongside another test (shared module state, missing `vi.resetModules()`)
- **Network-dependent**: tests that hit real external services (Anthropic, Stripe, Supabase) instead of using MSW / mocks
- **Database-state-dependent**: tests that leak rows between runs (use `withTestDatabase()` for cleanup)
- **JSDOM vs Node mismatches**: tests that rely on browser globals in a Node env, or vice versa

When quarantining, note which class the flake belongs to in the issue —
helps the next engineer see patterns across the repo.

## Child processes: CPU progress and process groups

Anchoring a timing window to the child's first byte (not `spawn()`) is necessary but not always
enough. When the child is CPU-bound and its own event loop is blocked, a wall-clock window after
readiness still measures host load, not the child. Bound such children by CPU progress instead of
wall time (GitLab #1395). The one decision for stall, budget and wall ceiling is `createCpuBoundJudge` in `src/process-group-cpu.ts`, and the one test-side runner is `startCpuBoundedChild` in `src/cli/cpu-bound-child-test-support.ts` (GitLab #1684): it spawns the child detached so the whole process group, never the leader alone, is measured (`/proc` on Linux, `ps` on macOS), and it kills the group when the child closes, on cancel, and when the vitest worker itself exits (GitLab #1831). Do not add another runner; `cpuProgress` in `src/cli/dry-run-registry-input-cli.test.ts` is the same judge and meter behind an older option name. A stall window is judged to the moment the CPU sample was requested, not to when its result landed, so a slow sampler never counts as a stall on its own (GitLab #1748).
Production children started through `runGuardCommand` (`src/guard-mutation-process.ts`) take `cpuBound: { budgetMs, stallMs, wallCeilingMs? }` in place of a wall deadline (`src/process-group-cpu.ts`, GitLab #1497). A stall is called only at a successful CPU read that finds no CPU advance for `stallMs` (since the last advance, or since spawn). A sample that fails, or that lists no member of the group, is recorded as `sampler-unavailable` and never counts toward a stall. A wall ceiling (default 10x `budgetMs`) ends a group that trickles CPU or whose every sample fails, with `boundReached: "wall-ceiling"` (GitLab #1734). On macOS the meter reads reaped children's CPU through a `python3` `proc_pid_rusage` helper (GitLab #1744); when `python3` is absent or fails it falls back to a lower bound that misses CPU used by members that start and exit between two samples, and says so in the bound's failure message and in the `cpu.lowerBound` field. When selecting processes to stop under SIGSTOP starvation, select by ancestry, never by title: vitest workers retitle themselves `node (vitest N)` and look identical across sessions.

The report PDF gate (`tools/report-pdf-acceptance.mjs`) passes `GroupCpuMeter` a sample function that reads only the main thread of each Chromium renderer in the group (GitLab #1790). While a page is stuck, Chromium's compositor and GPU threads keep using 9-45 ms of CPU a second (MEASURED 2026-11-23 in the CI image), which a whole-group read counts as progress, so the gate's stuck controls met only the wall ceiling. A child whose idle threads tick needs the same treatment: read the threads that do the bounded work. A `node --import tsx` child is one such child (1.75 ms a second while blocked on stdin, GitLab #1671).

On macOS, `kill(-pgid)` answers EPERM (not ESRCH) while a process group's only members are
zombies. Signal groups the test owns through `src/process-group-signal.ts` rather than calling
`process.kill(-pgid, …)` directly (GitLab #1389).

Light-suite tests that start a synchronous child (`spawnSync`, `execFileSync`, `execSync`) without a `timeout` get a 120 s default from `vitest.sync-child-bound.ts` (GitLab #1564), because vitest's own timeout never fires while the worker is blocked. Give a slower synchronous child its own `timeout`, or make it asynchronous and bound it by CPU progress (`GroupCpuMeter`, `runCpuBounded`). `HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS` overrides the default.

`src/corpus-cache-preflight.test.ts` bounds each corpus CLI invocation by CPU with `GroupCpuMeter` (120 s of CPU, 90 s stall) plus a 300 s wall backstop (GitLab #1533, #1599; operator ruling 2026-11-05). Its bound's decisions are `createCpuBoundJudge`'s too, and its hang-cost cap lives in `src/cli/corpus-preflight-cpu-bound-test-support.ts` (`createBoundHitCap`, GitLab #1757): a failed or empty CPU sample never counts toward a stall, and once three invocations have been ended by a bound every later one is refused at once, so a hang-every-invocation regression costs 3 x 300 s = 15 min, half the heavy:cli 30 m timeout. MEASURED 2026-11-05: vitest's 60 s worker RPC acknowledgement did not end an async hook that ran 124 s or async tests that ran 84.5 s, because their event loops stayed free. The 60 s limit still stands for synchronous blocking: keep any window that blocks the worker's event loop well under it.

Tests that drive the real quick-scan CLI go through `createQuickScanTestHarness` (`src/cli/quick-scan-test-support.ts`, GitLab #1691), which bounds the child by its own CPU (`cpuBound`: budget, stall and wall ceiling, with the measured basis and the ASSUMED multiples recorded beside the constants in that file) and exports `QUICK_SCAN_TEST_TIMEOUT_MS`, a per-test timeout just above the wall ceiling so the child's bound fires first. Read the constants there rather than quoting them from here.

A sample in which every member had already exited (helper exit 3) is not a failure; a missing or broken `python3` is tried once per process (keyed by PATH); `cpu.lowerBound` reflects the latest sample that saw the group, so a recovered read clears it (GitLab #1870).

## Adding a heavy, browser-backed or timing test

- **Heavy workload.** A new workload in `src/heavy-test-workloads.json` is refused by `loadHeavyRegistry` (`src/heavy-test-plan.mjs`, loaded by the light suite's `src/heavy-test-plan.test.ts`) until `weightProvenance` carries a hosted-run receipt for it whose observed seconds its `weightSeconds` covers, and `src/heavy-test-plan.test.ts` then requires `weightSeconds` to equal those observed seconds rounded up. A file split out of an existing heavy file has no hosted run of its own until one is made: start an on-demand heavy run of the branch (`HARVEY_RUN_JOB=heavy-cli`) and weigh each file from its wall time in that job's `.vitest-heavy-shard-N.json`. A weight summed from the per-test durations of a run made before the split is only an estimate: for `quick-scan-inventory-boundary.test.ts` it gave 169 s, from the 7 of its 18 tests that existed in that run, against 544 s measured on the branch (GitLab #2338).
- **Workload paths.** A workload's `paths` list does not follow the helpers its test file imports (GitLab #1758). List a helper yourself when a change to it should re-run the workload.
- **Browser-backed test.** It goes in a `tools/*.vitest.config.ts` lane listed in `OTHER_VENUES` in `src/suite-scope.ts`, not in the heavy registry.
- **Timing.** Keep any single blocking test window well under the 60 s process-ack timeout, and anchor timing tests to the child's first byte, not spawn. A row that asserts something a child does before a deadline holds that timer with `holdDeadline` (`src/cli/held-deadline-test-support.ts`) until the child is ready, and starts the child late with `lateStart`. For CPU-bound children and process-group signalling see "Child processes: CPU progress and process groups" above.
- **Growth (linearity) rows.** Pin how a rule's cost grows by counting its work, not by timing it: a row fitted to elapsed time measures the host as well as the rule (GitLab #2234, GitLab #2275). `scannedBy` in `src/pentest/report.test.ts` is the model. A stand-in for `RegExp.prototype.exec` and `String.prototype.indexOf` charges each call the characters it scanned, and each row bounds how much the work per input character may grow from one size to the next. Include a row that shows the instrument itself fails on a rule that scans the rest of the text again from each start. The instrument does not count the steps inside one regular-expression execution, so every expression it measures needs a bound of its own, such as `{0,1024}`.
- **Loops the counter does not see.** A character loop or a copied array makes no call the `scannedBy` stand-in charges. Count it with the engine's own block coverage instead: `src/secret-redact-work-growth.test.ts` reads V8's per-block run counts through `node:inspector` and adds the length of what the copying built-ins return, and holds each shape of `src/cli/secret-redact-growth-shapes-test-support.ts` to a growth bound, with a row where the shapes share one run in both orders and rows that show the count fails on a quadratic loop and on a copying pass (GitLab #2394). Such rows go in a file of their own: counting slows the process several times, and V8 counts a function's blocks only when the function first runs after counting starts. A shape added to that list is held by the counter rows of `src/secret-redact-wide-shapes.test.ts`, the counted rows and the ceiling below alike.
- **One coarse ceiling, not a timed ratio.** The block count sees one call of a built-in as one step, and the counter charges a regular expression by the characters it spans, not by its backtracking. So the only clock on those shapes is `src/secret-redact-cpu-ceiling.test.ts`: one reading of the test thread's CPU time (`cpuMsPerPass`, `src/cli/thread-cpu-test-support.ts`) for a 100 kB text of each shape, under a fixed ceiling per shape set 53 to 143 times the larger of two hosted readings (46 to 98 times the worst of three hosted runs, because a shape's hosted reading moves by about a factor of two between runs), with no ratio to another reading, no growth exponent and no retake. It catches a regression the size of its ceiling and nothing smaller; the smaller class is the counted rows' job. Record the hosted readings and the ceilings beside the constant, as that file does.
- **Clock rows that remain.** These redaction rows still read a clock, so a loaded runner can move them: `src/pentest/report.test.ts` (the thread's CPU time: growth exponents and ratios between sizes, most taking the lowest of up to three attempts); `src/scan/source-excerpt-linear.test.ts` and `src/scan/source-excerpt-references.test.ts` (the thread's CPU time, at most six times a pinned copy of an earlier `main` redactor plus 10 ms, most taking the least of three readings); `src/secret-redact.test.ts` (elapsed time: growth exponents under 1.5, read from the fastest of several passes or from one, fixed per-size ceilings, and one 5 s bound on a name followed by 80,000 dots); `src/scan/git-refusal.test.ts` (elapsed time: the git-error scrubber on a hostile 40,000-character line held under ten times an ordinary line of that length plus 50 ms, with up to three samples); `src/fix/verify.test.ts` (one elapsed-time ceiling of 1 s on scrubbing 2,000 distinct Bearer lines); and `src/url-token-mask.test.ts` (one elapsed-time ceiling of 10 s on a deep nest of URLs). A new growth row counts its work instead of joining this list.

## What this policy is NOT

- It is NOT permission to ignore real regressions disguised as "flaky."
  Investigate before quarantining; many "flaky" tests turn out to be
  actually-broken.
- It is NOT a way to mask test brittleness by lowering coverage. Every
  deleted test must have a "what behavior is no longer guarded" note in
  the deletion PR.

## Related

- §30.10 test maintenance discipline (source)
- `docs/testing-scope.md` for what is explicitly NOT tested
