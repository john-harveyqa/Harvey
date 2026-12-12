# Coverage ratchets for Harvey's own suites (GitLab #1121)

Harvey grades its clients' test quality (M8). This is the same discipline applied to Harvey: which
of its own production code its suites execute, measured in integer counts, held by a ratchet that
fails when that shrinks. Coverage here is a **reachability** signal only. A covered line ran; nothing
says a test would notice it break. Guard-mutation (`src/guard-mutation-census.ts`) and the metamorphic
registry tests (`src/metamorphic-*.test.ts`) answer that second question, and nothing in this design
treats a percentage as adequacy.

This is the first slice. What it does not yet deliver (heavy shards, unions, the CI aggregate, the
uncovered-branch disposition report) is GitLab #1737; code no root Vitest worker executes is GitLab #2135 (the remainder of #1736).

## The pieces

| Piece | File | What it does |
|---|---|---|
| Provider | `vitest.config.ts`, `package.json` | `@vitest/coverage-istanbul` at the installed Vitest release, inert unless a run passes `--coverage` |
| Denominator | `src/coverage-census.ts` | Classifies every tracked code file as measured, excluded (with a reason) or not-assessed (with a follow-up); derives the provider's options |
| Receipt, union, ratchet | `src/coverage-ratchet.ts` | `CoverageReceiptV1`, union assembly, the baseline comparison |
| CLI | `src/cli/coverage-ratchet.ts` | `census`, `receipt`, `check` (with `--seed` negative controls), `update`, `union` |
| Baseline | `coverage.baseline.json` | One reviewed measurement per consumer, one line per file, plus the control-plane set |
| CI producer | `.github/workflows/coverage-light.yml` | The light consumer, weekly on main and on demand, with every artifact retained (moved from GitLab's `schedule:coverage-light` under GitLab #2852) |

## Why istanbul, not V8

The #1121 contract named the V8 provider. Measurement overruled it. V8 precise coverage instruments
everything a worker executes, the TypeScript compiler in `node_modules` included; istanbul instruments
only the included sources, at transform time. MEASURED 2026-11-05 on this host (load average 25-60,
shared with other sessions), the whole light suite under each provider:

| Provider | Result |
|---|---|
| V8, AST-aware remapping | 3 files failed. `src/secret-spawn-guard.test.ts` held its worker's event loop for 99.8 s in one synchronous call; two worker RPC timeouts; `src/source-inventory.test.ts` over its 15 s event-loop budget (47 s). Raw log: `~/.cache/claude-raw-logs/Harvey/2026-11-05-sweep-1121-light-coverage-run2.log` |
| istanbul | 493 files passed, 0 failed, success true, 643 s. Raw log: `~/.cache/claude-raw-logs/Harvey/2026-11-05-sweep-1121-light-coverage-run3-istanbul.log` |

Those three files alone at comparable load: istanbul 21 / 30 / 13 s, V8 28 / 85 / 33 s, uncovered
16 / 27 / 18 s. A V8 light run therefore exceeds the 60 s worker RPC window that #1120 holds every
blocking call under, and a run with a failed test or an unhandled error yields no receipt. The V8
provider's default remapper also gives every unloaded file a fake `(empty-report)` function and
branch counted as covered (functions 462/604 with a single test file under coverage), so a V8
consumer would additionally need `experimentalAstAwareRemapping`.

## The independent denominator

A coverage tool reports the files it loaded. Its percentage rises when a file falls out of its map,
and its own output does not say so. `src/coverage-census.ts` is the yardstick instead. Every
Git-tracked JS/TS file, and every shell, Python or executable-bit file, gets exactly one disposition,
in stages that are each total: language, then kind (tests, declarations, test support), then the
longest matching path rule, then type-only detection for a measured TypeScript file. A file no rule
matches is `unclassified` and fails both `coverage-ratchet census` and `src/coverage-census.test.ts`;
so does a rule that classifies nothing. The provider's include/exclude globs derive from the same
rules, and the receipt builder then requires the coverage map's file set to equal the census's
measured set exactly: a missing row is a **denominator deletion**, a counting row the census does not
measure is a **scope leak**.

Three dispositions were found by measurement rather than chosen:

- Vitest appends every `setupFiles` entry to `coverage.exclude` for any provider, so
  `vitest.sync-child-bound.ts`, `vitest.test-boundary-yield.ts` and `src/vitest-event-loop-probe.ts`
  are `test-runner-setup` exclusions rather than permanent zero rows.
- Istanbul omits a module with no executable location (`src/pentest/types.ts`,
  `src/scan/calibration/types.ts`, `src/trackers/types.ts` on the first run). TypeScript's own
  `transpileModule` decides what erases to nothing, and those files are `type-only` exclusions.
- The census measures `src/` for the light and heavy consumers, and `tools/`, `report-template/`,
  `dry-run/`, `intake-site/` and `vitest.infrastructure-errors.ts` for the light consumer.

Not assessed today: `site/`, `ci/` and shell/Python sources (GitLab #2135), and, both owned by GitLab
#1737, `.pnpmfile.mjs`, which only a spawned child reaches, and the Cypress and WebdriverIO reporters
under `src/journey-reporters/`, which Node's `require` loads outside Vite's transform. `intake-site/`
is measured by the light consumer (`src/intake-site.test.ts`). Run `coverage-ratchet census` for the
current counts.

## The receipt

`coverage-ratchet receipt --consumer light` refuses rather than guesses. It fails when any test failed
or the run did not succeed (a worker RPC timeout leaves every test green and the map possibly
partial), when the recomputed totals disagree with the provider's own `coverage-summary.json`, on any
census reconciliation failure, and when a measured file differs from HEAD in the working tree. Counts
are integers; percentages are display only. Each row carries the Git blob id of the source it
measured, and the receipt records head, platform, Node/Vitest/provider versions, a digest of the
coverage options, a digest of the census, the executed test files and their digest, and a digest of
each raw input.

## The ratchet rules

`coverage-ratchet check --consumer light` compares a receipt with that consumer's baseline row.

| Finding | Fails | Rule |
|---|---|---|
| identity | yes | platform, Vitest, provider or coverage options differ from the baseline's: platform-specific branches and tool changes move denominators, so the run is re-baselined, not compared |
| threshold regression | yes | a file whose blob is unchanged lost a covered statement, branch, function or line |
| denominator change | yes | a file whose blob is unchanged reports a different total for any metric |
| improved | no | a file whose blob is unchanged gained coverage the baseline does not record, or the aggregate rose: reported as `IMPROVED`, and `update` tightens the row with no reason, listing it under `lastUpdate.tightened` (not `acceptedRegressions`). Operator ruling on MR !151 decision 4: "Report and auto tighten" |
| new uncovered file | yes | a measured file absent from the baseline has statements and none executed |
| test-file set loss | yes | a test file the baseline's `testFiles` list ran is missing from the receipt, so a swapped file fails though the count held; an added file does not fail. A row written before the list existed is compared by count (`testFileCount`) until its next update records the list |
| denominator shrink, stale row | yes | a baseline row whose file left the measured set while still tracked (reclassified), or whose file is gone |
| control-plane regression | yes | for a `controlPlane` file, uncovered count up, even when the file was edited; uncovered count down is `improved` (reported, auto-tightened) |
| aggregate regression | yes | consumer-wide covered/total fell below the baseline's, per metric, compared by cross-multiplication |
| edited | no | a file whose blob changed: reported, and held by the aggregate floor and, if listed, the control-plane rule |

Why an edited ordinary file is reported rather than failed: an edit legitimately moves every counter
in that file in both directions, and the gate runs on main after merge, not on the merge request that
made the edit. Failing it would turn every weekly run red after any source change, which teaches
readers to ignore the gate. The blob test is what makes the strict rules precise: a file nobody
touched that lost coverage lost it because a test stopped reaching it.

`coverage-ratchet update --consumer light` rewrites the consumer's row. It lists every regression and
identity finding, and also every loss `check` does not fail on: each per-file and aggregate covered
count that fell or uncovered count that rose (edited files included, and every row behind an identity
change, which `check` never compares row by row), each still-tracked row that left the measured set,
each new file with statements and none executed (named on the identity-change path too, where `check`
returns before it reaches any row), and each baseline test file the receipt did not run. It refuses a non-empty list unless `--accept-regressions "<reason>"` is
given, and then records each listed item and the reason in the baseline's `lastUpdate`, so the
blessing is visible in the diff that made it. A first measurement for a consumer needs no reason.

Improvements are not losses: `update` tightens every improved row (per-file and aggregate) with no
reason and lists each under `lastUpdate.tightened`, apart from `acceptedRegressions`. The weekly
`coverage-light` workflow runs `update` into `coverage/light/baseline.next.json` after its checks,
so a tightened baseline is one file copy away; the job removes that file when `update` refuses.

## The control-plane set

Files whose coverage matters more than the aggregate shows, held to the strict per-file rule even when
edited. Each carries its reason in `coverage.baseline.json`; the rows hold their measured counts, not an
invented 80, 90 or 100 percent. The set covers this gate itself, the conservation and acceptance
ledgers, the module-accounting ledger, recorded-reason validation, scored-gate and CI-liveness
registries, the disclosure-venue gate and CLI argument refusal.

## Where it runs, and what a merge request measures

Merge-request pipelines select light tests from a measured manifest (GitLab #1603/#1688), so a
coverage map from one would measure the selection, not the suite. The ratchet therefore runs where the
full light suite runs: the hosted `coverage-light` workflow (`.github/workflows/coverage-light.yml`,
GitLab #2852) runs weekly on GitHub's `main`, and on demand with
`gh workflow run coverage-light.yml -R john-harveyqa/Harvey`. It is never part of a PR run, so it
blocks no PR and adds no required check; a red run fails that workflow run, and the sweep-start
check of every schedule's last run reads it.

What a merge request does measure: `src/coverage-census.test.ts` and `src/coverage-ratchet.test.ts`
run in the light suite, so an unclassified new code root, a stale census rule, a provider/Vitest
version split, or a regression in the ratchet logic fails `pnpm verify` before merge. Whether a merge
request lowered coverage is known only at the next scheduled run.

The producer command is `pnpm coverage:light`: the same collection as `pnpm test`, with coverage on,
the per-test and per-hook budget raised from 30 s to 55 s, and half the CPUs as workers
(`--maxWorkers=50%`, 2 on the CI runner): MEASURED 2026-11-22, three workers plus the uncapped main
process overran the job container's 3 GiB and the run was killed, exit 137 (job 18258400870). MEASURED 2026-11-05 under istanbul at load
average 38-61, two tests ran past 30 s (`src/secret-spawn-guard.test.ts` 37.1 s,
`src/scan/mechanical-phase-cross-process.test.ts` 36.1 s) while every test passed. 55 s stays below
Vitest's 60 s worker RPC window, which `vitest.config.ts` and `src/vitest-timeout-budget.test.ts` keep
as the ceiling for any single blocking window; `pnpm verify` keeps the 30 s budget.

The job's gates each run (`ci/gitlab/independent-gates.sh`): the run, the receipt, the ratchet, and two
seeded negative controls (`check --seed regression`, `check --seed denominator-deletion`) that must
exit 1 with a regression finding on the seeded file. A seed that finds no unchanged row exits 3, and a
seeded run that fails only for another reason (an identity change returns before any row is compared)
also exits 3, so neither control passes vacuously. Artifacts, archived as
`coverage-light-<short sha>`, keep the raw `coverage-final.json`, `coverage-summary.json`, `lcov.info`,
the browsable HTML report, the Vitest JSON report, `receipt.json`, `map.json` and `ratchet.json`, even
when a gate fails.

## Heavy shards, the heavy union and the full union

Not delivered in this slice (GitLab #1737). The union library (`assembleUnion`) and its controls
exist: it refuses a missing, duplicated or unexpected producer, mixed heads or coverage options, and
maps of the same file instrumented at different locations. What is missing is a truthful heavy
producer: the heavy tests mostly drive `tools/harvey-tsx` CLIs in child processes, and worker coverage
does not see a child. A heavy receipt from worker coverage alone would credit the parent and miss the
code under test. Capturing child coverage, remapping it to the original sources and merging it with
the worker map by source location is the next slice.

## The first baseline

MEASURED 2026-11-05 with `pnpm coverage:light` at `03e975359` on darwin-arm64, Node v24.19.0, Vitest and
`@vitest/coverage-istanbul` 3.2.7: 500 test files collected, 493 passed and 7 skipped by their own opt-in
gates, 0 failed, 855 s at load average 25-45. Raw log:
`~/.cache/claude-raw-logs/Harvey/2026-11-05-sweep-1121-light-coverage-run4.log`.

| Light consumer, 602 measured files | Covered / total |
|---|---|
| statements | 58,123 / 78,018 (74.50%) |
| branches | 46,875 / 65,312 (71.77%) |
| functions | 12,110 / 14,690 (82.44%) |
| lines | 46,934 / 60,759 (77.25%) |

These are a record of that run, not a standing figure; `coverage-ratchet check` and the latest
`coverage-light` workflow artifact are the current measurement.

Determinism, which the strict unchanged-blob rules depend on: the same collection under istanbul at
the parent tree `58f22b767` (load average 38-61) and at `03e975359` agreed exactly on every metric of
all 599 files whose source was identical at both heads. Two runs is a small sample; a file whose
coverage depends on timing would show up as an unchanged-blob regression or stale row, and the remedy is
to make that test deterministic, not to loosen the rule.

109 measured files had no statement executed by the light suite, most of them CLIs that only the
heavy shards reach through a child process. They are the starting population for GitLab #1737's
uncovered-branch disposition report.

The first row above was measured on darwin-arm64 and the scheduled producer runs on linux, so the
committed `light` row was re-baselined from a linux-arm64 receipt of the on-demand `coverage-light` job
(`coverage-ratchet update --consumer light --accept-regressions "<reason>"`, every accepted loss recorded
in `lastUpdate`). A re-baseline is needed again whenever the runner platform, Node, Vitest or the
provider changes (the identity rule).

Disclosed limit: the row holds what the CI runner's platform executes. Platform-specific code paths
(for example the tmpdir realpath comparators in `src/scan/semgrep-family-cache.ts`,
`src/scan/mechanical-semgrep-registry.ts` and `src/corpus-scanner-cache.ts`, reached only where
`realpath(root)` differs from `root` as on macOS, and the darwin `ps` path in
`src/process-group-cpu.ts`) execute on one platform and not the other, so a developer machine and the
runner report different counts for the same unchanged source. The identity rule keeps the two from being
compared.
