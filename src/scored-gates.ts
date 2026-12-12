// #1288: every SCORED gate must run on a cadence, and the cadence must be checkable.
//
// "Measure, don't recall" is this repo's loudest doctrine, and until #1301 the tools that produce
// the numbers ran only when a human remembered. #1301 put `validate-calibration` inside heavy-cli;
// the other four scored gates still ran nowhere, and four of the five had no package.json script,
// so they were not discoverable at all. A recall regression was invisible until someone happened to
// run the tool by hand.
//
// Wiring them up is a one-time fix that decays. This module is the part that does not: it derives
// the set of scored gates from the filesystem, and asserts for each one that the venue it CLAIMS to
// run in actually invokes it. Delete the calibration step from the GitLab job that runs it and
// `pnpm verify` goes red, so a cadence removed later fails loud instead of going unremarked the way
// its absence did.
//
// DISCOVERY-BACKED, not merely enumerated (the #1330 shape): every `src/cli/validate-*.ts` must be
// classified — as a SCORED gate with a cadence, or in NOT_SCORED with the reason it produces no
// score. A new validate-* CLI fails loud rather than joining the repo unexamined. Both directions
// are checked, so a stale registry row fails too.
//
// SCOPE OF THIS GATE, stated so its own silence is not read as coverage. It checks that the venue
// INVOKES the gate — a top-level command in the named .gitlab-ci.yml job (or a ci/gitlab/*.sh helper
// that job calls) runs the CLI, or the `verify` chain runs its script. "Top-level" is read from the
// script's shell structure as Bash reads it (src/shell-top-level.ts, #1569), never from the words on
// a line. It does not check that a command inside the job is reached once the job starts, nor that
// the gate's failure fails the job. What it removes is the state #1288 found — a gate wired to
// nothing at all — not every way a wired gate can fail to run.
//
// How the job STARTS is derived from its `rules`, not taken from the row (#1420, #1416, #1510). A
// fixed set of pipeline kinds (merge-request, push, web, API, schedule) is evaluated with a model of
// GitLab's first-match semantics: workflow:rules, then the job's rules. A job whose rules admit none
// of them reads as a dead venue and fails; a row whose `when` says automatic over an on-demand job (or
// the reverse) fails; and the rule shapes the reader knows it does not model are refused, not guessed.
// That model is checked against the shapes jobStart's docstring lists, not against GitLab itself: a
// rule shape nobody has measured may still misread (GitLab #1787 tracks further coverage). A manual
// job is a venue, not a cadence, so the CLI lists every gate that runs only when a Maintainer starts it.
//
// #1480 moved every venue here from `.github/workflows/` to `.gitlab-ci.yml`. The GitHub tree no
// longer exists; while it did, it executed nothing after the account was suspended (#1420).
//
// GitLab #2725: a row's `file` may name a hosted GitHub workflow (`.github/workflows/<name>.yml`) and its
// `job` a key of that file's `jobs:`, for the day a job moves hosts. The commands are the job's `run:` steps,
// read as the GitLab script entries are (a `bash … <<'TAG'` heredoc run is the body it feeds). The start is
// read from `on:` and the job's `if:`: push or pull_request starts it automatically, `schedule` is a schedule,
// `workflow_dispatch` alone is on demand, a `paths:` filter reads as a path-filtered start (not a cadence), and a
// job-level `if:` is refused as unreadable rather than guessed. The semantic-freshness alarm names a hosted job (GitLab #2852); fixtures in src/scored-gates.test.ts hold the reader.
//
// validate-secbench's "no cadence" reason block used to live here. It was RETIRED on 2026-07-28,
// not edited: the operator authorised the monthly workflow, secbench.yml landed, and the reason's
// own falsifier (`grep -rq 'validate-secbench' .github/workflows/`) now exits 0 — which is the
// registry's definition of STALE. A reason kept past the day its blocker dissolved is the decay this
// repo names as its signature defect, so the row is gone rather than reworded.
//
// validate-connected still has no cadence, and its reason has CHANGED KIND — which is the whole
// point of re-testing one rather than carrying it forward. It used to be decisional: the gate ran
// fine (measured 2026-07-28 against a live `supabase start` stack: 16 of 20 live rows scored, all
// held, each of its three B24 detectors gutted in turn exiting it 1), and the only missing piece was
// a CI venue behind the supervised `.github/workflows/` path, tracked on #1491.
//
// The operator granted workflow edits on 2026-07-31, the decision was TAKEN, and the step landed in
// ci.yml's heavy-cli shard 2 — where it immediately found a SECOND, empirical blocker nobody had
// hit, because nothing had ever tried to stand this fixture's stack up in CI. The decisional reason
// is therefore discharged and the empirical one below replaces it. Both the step and the
// `workflow` cadence row are gone again: a registry asserting a venue that has never once executed
// is worse than the gap it papers over, because `validate-scored-gates` then prints GATE PASS over
// it. #1491 stays open, now with a measured cause rather than a supervised-path deferral.

// REASON: validate-connected's cadence is not registered because its GitLab job heavy:connected has not yet executed and scored on the forge; registering a venue that has never run would print GATE PASS over an untested stand-up, the inversion #887 recorded on 2026-07-31
// KIND: empirical
// PROVENANCE: TRIED 2026-10-28 — heavy:connected landed on feature/sweep-1105-ci-workflow with ci/gitlab/run-connected-gate.sh standing the fixture up without edge-runtime, the step every CLI since 2026-07-31 aborts on (`failed to read file: open targets/calibration/supabase/functions/admin-refund/index.ts`, re-measured on 2.122.0 on 2026-10-27 with `supabase functions serve`), under a CLI pinned to 2.102.0 because 2.122.0's Postgres image 17.11.0.006 fails migration 20260728000001 with `must be owner of table messages (SQLSTATE 42501)` (MEASURED 2026-10-28, isolated copy of the fixture). Under that pin the exact stand-up exits 0 and the gate scores 20 of 24 live rows, all held; the stack-down control exits 2 through pnpm; the helper's shape passes validate-migration.mjs's modelled controls. No GitLab pipeline had run the job to completion when this was written.
// FALSIFIER: test -f .gitlab-ci.yml && grep -q '^heavy:connected:' .gitlab-ci.yml || exit 127; command -v glab >/dev/null && command -v jq >/dev/null || exit 127; jobs=$(glab api 'projects/87481294/jobs?scope[]=success&per_page=100' 2>/dev/null) || exit 127; printf '%s' "$jobs" | jq -e '[.[] | select(.name == "heavy:connected")] | length > 0' >/dev/null && exit 0 || exit 1
// TOUCHES: src/cli/validate-connected.ts ci/gitlab/run-connected-gate.sh .gitlab-ci.yml ci/gitlab

// The falsifier watches EXECUTION on the forge, not the file: the job and its helper already name
// the gate, so a file grep would call this blocker gone while no pipeline had run it, which is the
// exact inversion the reason exists to stop. It exits 0 once a successful heavy:connected job is in
// the project's last hundred successful jobs; 127 in a checkout that does not define the job (there
// is nothing to ask about there, #1426) and without glab, jq or the API. The earlier
// blocker here, `supabase start` aborting on the fixture's declared-but-absent Edge Functions, was
// MEASURED 2026-07-31 and again 2026-10-27 and is cleared by not starting edge-runtime, which the
// gate never scored (run-connected-gate.sh says why).
//
// #1420 moved every falsifier in this header from `.github/workflows/` to `.gitlab-ci.yml` and the
// `ci/gitlab/*.sh` helpers its jobs call. The GitHub tree is frozen: a falsifier watching it could
// only ever be answered by an edit to a file that no longer runs. Blocker re-tested 2026-10-21:
// config.toml lines 418 and 423 still declare both functions, and `git ls-files` still lists only
// the four send-* directories.

// REASON: validate-semantic scores the paid LLM pass against recorded M1.pass.json artifacts, so no cadence can produce its input — the pass itself is an interactive skill run, and the gate exits 1 when nothing is scored
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21 — `tools/harvey-tsx src/cli/validate-semantic.ts --artifacts-dir <empty dir>` exits 1 with every corpus target NOT SCORED. Four recorded passes are now committed under reports/semantic-recall (6b679217, 2026-09-04), and scoring them exits 1 too: all four are 47 days old, past the 30-day window. The staleness alarm that bounded this gap was GitHub's semantic-freshness.yml; GitLab's manual:semantic-freshness runs only on demand, so the window lapsed with nothing firing (#1457).
// FALSIFIER: test -f .gitlab-ci.yml || exit 127; git grep -q -e '--artifacts-dir' -- .gitlab-ci.yml 'ci/gitlab/*.sh' && git grep -qE 'validate-semantic\.ts|validate:semantic([^-]|$)' -- .gitlab-ci.yml 'ci/gitlab/*.sh'
// TOUCHES: src/cli/validate-semantic.ts .gitlab-ci.yml ci/gitlab
//
// The falsifier deliberately requires BOTH the scorer itself AND an --artifacts-dir: the staleness
// alarm ships under a name containing `validate:semantic` as a prefix (`validate:semantic-freshness`),
// and a bare match would read that alarm as the scoring cadence it is explicitly NOT — a reason
// retiring itself on the arrival of its own consolation prize.

// REASON: validate-secbench has no cadence on the active forge — its monthly venue .github/workflows/secbench.yml stopped executing with the GitHub suspension, ci/gitlab/migration-map.json records it blocked with 0 replacement jobs, and .gitlab-ci.yml admits no schedule but the dependency one
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21 — `git grep -nE 'secbench' -- .gitlab-ci.yml ci/gitlab` matches only the migration-map row; the pinned input still answers (`curl` of codeload.github.com/cristianstaicu/SecBench.js/tar.gz/bc315621 returned HTTP 200, 3137860 bytes), so what is missing is a job and a cadence decision, not the input (#1455)
// FALSIFIER: test -f .gitlab-ci.yml || exit 127; git grep -qE 'validate-secbench\.ts|validate:secbench' -- .gitlab-ci.yml 'ci/gitlab/*.sh'
// TOUCHES: src/cli/validate-secbench.ts .gitlab-ci.yml ci/gitlab

// REASON: validate-free-recall has no cadence on the active forge — its monthly venue .github/workflows/free-recall.yml stopped executing with the GitHub suspension, ci/gitlab/migration-map.json records it blocked with 0 replacement jobs, and .gitlab-ci.yml admits no schedule but the dependency one
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21 — `git grep -nE 'free-recall' -- .gitlab-ci.yml ci/gitlab` matches only the migration-map row; all five answer-keyed repos answer `git ls-remote` with no credential (5/5), so what is missing is a job and a cadence decision, not the input (#1455)
// FALSIFIER: test -f .gitlab-ci.yml || exit 127; git grep -qE 'validate-free-recall\.ts|validate:free-recall' -- .gitlab-ci.yml 'ci/gitlab/*.sh'
// TOUCHES: src/cli/validate-free-recall.ts .gitlab-ci.yml ci/gitlab

// REASON: genai-admission-census has no cadence on the active forge — its monthly venue .github/workflows/genai-census.yml stopped executing with the GitHub suspension, ci/gitlab/migration-map.json records it blocked with 0 replacement jobs, and .gitlab-ci.yml admits no schedule but the dependency one
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21 — `git grep -nE 'genai' -- .gitlab-ci.yml ci/gitlab` matches only the migration-map row; `env GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false SSH_AUTH_SOCK= tools/harvey-tsx src/cli/genai-admission-census.ts` exited 0 over all 18 repos with no credential — 16 public fetches, and the two private-mirror rows (flori-web, effective) are captured-history rows that fetch nothing — so the deploy key the GitHub workflow configured is not an input of the census (#1455)
// FALSIFIER: test -f .gitlab-ci.yml || exit 127; git grep -q 'genai-admission-census' -- .gitlab-ci.yml 'ci/gitlab/*.sh'
// TOUCHES: src/cli/genai-admission-census.ts .gitlab-ci.yml ci/gitlab

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse, parseDocument } from "yaml";
import { githubRunScripts, githubWorkflowFiles } from "./github-workflow-scripts.js";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";
import { readNamesSafe, readRecursiveSafe, statSafe } from "./fs-walk.js";
import { topLevelCommands } from "./shell-top-level.js";

/** Where a gate runs, and the evidence that proves it still does. */
export type Cadence =
  /** Rides inside the required `verify` context and every local `pnpm verify`. */
  | { readonly kind: "verify" }
  /**
   * A named CI job invokes the CLI: `file` is `.gitlab-ci.yml` and `job` the job key in it, checked
   * against the commands that job executes (#1480 — this kind named a GitHub workflow until that
   * tree was removed). `when` is written out rather than assumed: the first three rows all ran on
   * "every PR + daily schedule" and describeCadence hardcoded that phrase, so the monthly SecBench
   * row would have been reported as running daily on every PR — a wrong cadence printed by the gate
   * whose whole job is cadences. It must say whether the job starts automatically or on demand,
   * and the check holds that against the job's `rules` (jobStartProblem).
   */
  | { readonly kind: "workflow"; readonly file: string; readonly job: string; readonly when: string }
  /**
   * No cadence. Carries the issue tracking it; the reason lives in this file's header.
   *
   * `alarmedBy` is the second-best outcome for a gate whose input is produced outside anything a
   * schedule drives: a workflow that does not RUN the gate, but watches whether its recorded number
   * has aged out of the window that makes it evidence (#1270). Naming it is the point — "no cadence"
   * and "no cadence and nothing watching" are different facts and used to print identically.
   */
  | { readonly kind: "none"; readonly issue: number; readonly alarmedBy?: { readonly file: string; readonly job: string; readonly when: string } };

export interface ScoredGate {
  /** CLI basename without extension — also the discovery key. */
  readonly id: string;
  /** package.json script that runs it, so it is discoverable at all (#1288). */
  readonly script: string;
  /** The number it produces, in the words a reader of a report would use. */
  readonly measures: string;
  readonly cadence: Cadence;
}

export const SCORED_GATES: readonly ScoredGate[] = [
  {
    id: "validate-calibration",
    script: "validate:calibration",
    measures: "M1 mechanical recall/FP against the corpus answer key",
    cadence: {
      kind: "workflow",
      file: ".gitlab-ci.yml",
      job: "heavy:calibration-and-recall",
      when: "on demand only — a Maintainer starts a web or API pipeline with HARVEY_RUN_JOB=calibration-recall; no automatic pipeline runs it",
    },
  },
  {
    id: "validate-precision",
    script: "validate:precision",
    measures: "M1 tenant-scope / M7 / M8 heuristic corpus precision and recall",
    // Pure TS, no binaries, no network: measured 0.79s on 2026-07-28, so it belongs in the gate
    // that runs on every PR and before every push rather than in the daily heavy job.
    cadence: { kind: "verify" },
  },
  {
    id: "validate-source-recall",
    script: "validate:source-recall",
    measures: "app-layer request→sink source-detector recall (free tier)",
    // Runs the real mechanical scan, so it needs the binaries the heavy job installs.
    cadence: {
      kind: "workflow",
      file: ".gitlab-ci.yml",
      job: "heavy:calibration-and-recall",
      when: "on demand only — a Maintainer starts a web or API pipeline with HARVEY_RUN_JOB=calibration-recall; no automatic pipeline runs it",
    },
  },
  {
    id: "validate-secbench",
    script: "validate:secbench",
    measures: "SecBench.js SCA + library-internal recall over ~600 real npm CVEs",
    // Monthly, and in a workflow of its own, because a scored run has to BUILD its own input: a
    // pinned clone, then one generated package-lock per entry before osv-scanner has anything to
    // read (#879). Measured 2026-07-28 on this machine: clone 3s, 594/600 lockfiles in 39s at
    // concurrency 12, osv 3.4s, score 5.5s. Cheap enough to run, too external to run per-PR — what
    // moves it is OSV's advisory database, which no diff in this repo touches. Its monthly venue was
    // .github/workflows/secbench.yml; that no longer executes (reason in this file's header).
    cadence: { kind: "none", issue: 1455 },
  },
  {
    id: "validate-free-recall",
    script: "validate:free-recall",
    measures: "FREE (mechanical, source-only) recall against the five INDEPENDENT answer keys",
    // Monthly, for secbench.yml's reason inverted: its inputs are five third-party repos that
    // change rarely, and what DOES move the number is a Harvey detector — which the PR trigger on
    // the harness covers. MEASURED 2026-07-30 on the authoring machine: five clones in 12s, then
    // 60s to run quick-scan + detect-static over all five and score them. It is the only gate whose
    // answer keys were written by people outside this repo, so a miss here is evidence in a way a
    // miss on our own fixtures is not. Its monthly venue was .github/workflows/free-recall.yml; that
    // no longer executes (reason in this file's header).
    cadence: { kind: "none", issue: 1455 },
  },
  {
    id: "validate-connected",
    script: "validate:connected",
    measures: "live-tier corpus recall against a running Supabase stack (local / connected / hosted venues)",
    // GitLab #887 (GitHub #1491), still open. Its reason is a REASON block in this file's header,
    // carrying the falsifier that retires it; that block changed KIND on 2026-07-31, so read it
    // rather than this line. Issue numbers here are GitLab iids: a GitHub number printed on GitLab
    // names an unrelated issue.
    cadence: { kind: "none", issue: 887 },
  },
  {
    id: "validate-semantic",
    script: "validate:semantic",
    measures: "M1 semantic (paid LLM) recall against the recorded-pass answer key",
    // The SCORE still has no cadence — its input is an interactive LLM pass, and the recorded claim
    // about that, with its falsifier, is in this file's header. What #1270 (GitLab #724) shipped is
    // the fallback: a daily job that failed loud when the recorded number aged out of the 30-day
    // pass-artifact window. That job was GitHub's; on GitLab it was manual:semantic-freshness, which
    // ran only on demand, so the tier went dark on ~2026-10-04 with nothing firing (#1457). It is a
    // dispatch-only GitHub workflow again since GitLab #2852, and still has no schedule.
    cadence: {
      kind: "none",
      issue: 1457,
      alarmedBy: {
        file: ".github/workflows/semantic-freshness.yml",
        job: "semantic-freshness",
        when: "on demand only — workflow_dispatch; no schedule is installed for it, so it alarms only when someone runs it",
      },
    },
  },
];

/**
 * #1691 — MEASURED-NUMBER CLIs OUTSIDE THE `validate-*` DISCOVERY PREDICATE.
 *
 * This gate's population is `src/cli/validate-*.ts`, and that boundary was unstated, which reads as
 * coverage: a tool that produces a number and runs nowhere is invisible here purely because of what
 * it is called. `genai-admission-census` was exactly that — #1600's own finding is that a WITHDRAWN
 * ratio survived a 3x growth of the corpus because nothing re-measured it, and its replacement
 * shipped with the same defect.
 *
 * Enumerated rather than discovered, because "produces a measured number" has no filename predicate.
 * That is a disclosure row, not a suppression list: the entries below are held to the SAME cadence
 * check the scored gates get, so a venue that stops invoking one fails this gate.
 */
export const MEASURED_OUTSIDE_DISCOVERY: readonly ScoredGate[] = [
  {
    id: "genai-admission-census",
    script: "genai-admission-census",
    measures: "POPULATION available to a commit-level self-admitted-GenAI comparison over the pinned corpus (#1600)",
    // Its monthly venue was .github/workflows/genai-census.yml; that no longer executes (reason in
    // this file's header).
    cadence: { kind: "none", issue: 1455 },
  },
];

/**
 * The other `src/cli/validate-*.ts` CLIs, each with the reason it produces no score. Present so
 * discovery is exhaustive: a new validate-* CLI must land in one list or the other.
 */
interface StructuralGate {
  readonly id: string;
  readonly why: string;
  /** Automatically discovered light-suite file that supplies this structural gate's cadence. */
  readonly verificationTest?: string;
}

export const NOT_SCORED: readonly StructuralGate[] = [
  { id: "validate-acceptance", why: "structural — checks a PR against the acceptance criteria of the issues it closes" },
  { id: "validate-alert-paths", why: "structural — checks every CI alert path is dispatch-provable and proven" },
  { id: "validate-conditional-scan", why: "structural — checks a scan path discloses the checks its sibling runs" },
  { id: "validate-conservation", why: "plant-and-assert — a planted finding per module, pass/fail, not a score" },
  { id: "validate-current-mechanical-readiness", why: "structural readiness gate — compares two fresh exact-head current registry executions field/order/population-wise; explicitly not historical manual-to-registry proof" },
  { id: "validate-disclosure-venue", why: "structural — checks a rule's recorded bound reaches its own message" },
  { id: "validate-entries-headers", why: "structural — checks a *.entries.ts header's tier and count claims against its own rows (#1827); a violation count plus a disclosed unread-token ratchet, not a recall number. The standing gate is src/entries-header-drift.test.ts inside `pnpm verify`; this CLI is the human-readable venue for the same check" },
  { id: "validate-findings", why: "schema validation of a findings file" },
  { id: "validate-fs-walk", why: "structural — bans raw link-following stats and directory enumerators outside src/fs-walk.ts and re-derives each unbanned token's claimed population; a violation count, not a recall number" },
  {
    id: "validate-m9-taxonomy-docs",
    why: "structural — compares the source-derived M9 taxonomy registry bidirectionally with docs/m9-app-router.md Checks headers (#1640)",
    verificationTest: "src/detectors/m9-taxonomy-docs.test.ts",
  },
  {
    id: "validate-memory",
    why: "structural — checks durable decision history, index consistency, sequential numbering, and target-base ownership; reports violations and population, not a product score",
    verificationTest: "src/memory-repository.test.ts",
  },
  { id: "validate-reasons", why: "structural — checks recorded reasons are well-formed and re-tests their falsifiers" },
  { id: "validate-render-fidelity", why: "structural — checks a finding's own words survive the render seam into report.html (#1435); the standing gate is src/render-fidelity.test.ts inside `pnpm verify`, this CLI points the same check at a real engagement deliverable" },
  { id: "validate-scored-gates", why: "this gate — checks the scored gates above still have a cadence" },
  { id: "validate-supervised-declines", why: "structural — counts merged PR bodies that decline a supervised path with no relay artifact (#1545); a violation count over prose, not a recall or precision number" },
  { id: "validate-semantic-freshness", why: "staleness alarm — reports how old the recorded M1 semantic measurement is, not what it scored (#1270)" },
  { id: "validate-test-only-exports", why: "ratchet over exports whose only consumer is their own test" },
  { id: "validate-typecheck-memory", why: "ratchet — compares the typecheck's own measured memory with a recorded ceiling, a figure in tsc's K (1000 bytes) and not a recall or precision score (GitLab #2053)" },
];

/** Discovered `validate-*` CLI ids, excluding test files. */
export function discoverValidateClis(cliDir: string): string[] {
  return readNamesSafe(cliDir)
    .filter((f) => f.startsWith("validate-") && f.endsWith(".ts") && !f.endsWith(".test.ts"))
    .map((f) => f.slice(0, -".ts".length))
    .sort();
}

export interface GateInputs {
  /** Discovered ids from discoverValidateClis. */
  readonly discovered: readonly string[];
  /** package.json `scripts`. */
  readonly scripts: Readonly<Record<string, string>>;
  /** CI venue path → file text: `.gitlab-ci.yml`, every `ci/gitlab/*.sh` helper its jobs call, and each `.github/workflows/*.yml` (GitLab #2725). */
  readonly workflows: Readonly<Record<string, string>>;
  /** Test files actually eligible for Vitest's default light-suite discovery. */
  readonly lightTests: readonly string[];
}

/** `script` entry shape every Node job uses: one body piped into a non-root `bash` as a heredoc. */
const BASH_HEREDOC = /^[^\n]*\bbash\b[^\n]*<<-?'(\w+)'\n([\s\S]*?)\n\1\s*$/;
/** A top-level command that runs (or sources) a ci/gitlab helper, whose own top level runs too. */
const HELPER_CALL = /^(?:(?:source|\.)\s+)?(ci\/gitlab\/[\w.-]+\.sh)(?:\s|$)/;
/** Stands in for a `script` entry that feeds a heredoc body to `bash`, so the body is read where the entry sits. */
const FED_ENTRY = "harvey_scored_gates_fed_bash_entry_";

/**
 * The top-level commands a script runs (src/shell-top-level.ts, #1569), with each ci/gitlab helper
 * one of them calls expanded in place. A script whose shell structure the reader does not follow to its end runs
 * nothing as far as this check is concerned: the fail-closed direction.
 */
function executedLines(script: string, venues: Readonly<Record<string, string>>, seen: Set<string>, fed: readonly string[] = []): string[] {
  const out: string[] = [];
  for (const line of topLevelCommands(BASH_HEREDOC.exec(script)?.[2] ?? script) ?? []) {
    const body = line.startsWith(FED_ENTRY) ? fed[Number(line.slice(FED_ENTRY.length))] : undefined;
    if (body !== undefined) {
      out.push(...executedLines(body, venues, seen));
      continue;
    }
    out.push(line);
    const helper = HELPER_CALL.exec(line)?.[1];
    if (helper && !seen.has(helper) && venues[helper] !== undefined) {
      seen.add(helper);
      out.push(...executedLines(venues[helper], venues, seen));
    }
  }
  return out;
}

/**
 * Why a job's commands are unavailable to the check, in the words a violation prints: no venue, a
 * venue that is not YAML, no such job, a venue that pulls config in through `include:` (not
 * resolved here), or an `extends` chain naming a missing job or itself (GitLab rejects the pipeline).
 */
type JobProblem = "absent" | "unparseable" | "no-job" | "include" | "extends";

/**
 * Every top-level command a CI job executes: its `script` entries read as the one shell script
 * GitLab runs them as (so a compound opened in one entry and closed in a later one still excludes
 * what sits between), a `bash` heredoc entry read as the body it feeds, plus the top level of each
 * ci/gitlab/*.sh helper those commands call. The job is resolved the way GitLab resolves it: YAML
 * anchors and `<<` merge keys, then `extends` (#1510). A problem string when the venue is missing,
 * unreadable, or does not define the job — an unreadable venue must fail loud at the caller, never
 * fall back to a text match.
 *
 * What it does NOT read, stated because an unstated bound reads as coverage: `before_script`,
 * `after_script`, and `!reference` tags. A gate invoked only there reads as absent — the
 * fail-closed direction. Whether the job's `rules` ever admit a pipeline is jobStartProblem's.
 *
 * Two false passes the GitHub-era reader removed stay removed: a path named only in a trigger
 * filter (`rules: changes:` here, `paths:` there — #1691) and a bare `#` comment above a removed
 * command (#1702) are not executed lines.
 */
export function jobExecutedLines(venues: Readonly<Record<string, string>>, file: string, job: string): string[] | JobProblem {
  let entries: string[];
  if (isGithubWorkflow(file)) {
    const hosted = githubJob(venues, file, job);
    if (typeof hosted === "string") return hosted;
    entries = githubRunScripts(file, venues[file]!).filter((step) => step.where.startsWith(`${job}.steps[`)).map((step) => step.run);
  } else {
    const found = jobDefinition(venues, file, job);
    if (typeof found === "string") return found;
    const script = found.definition.script;
    entries = Array.isArray(script) ? script.filter((entry): entry is string => typeof entry === "string") : [];
  }
  const fed: string[] = [];
  const joined = entries.map((entry) => {
    const body = BASH_HEREDOC.exec(entry)?.[2];
    if (body === undefined) return entry;
    fed.push(body);
    return `${FED_ENTRY}${fed.length - 1}`;
  });
  return executedLines(joined.join("\n"), venues, new Set(), fed);
}

type Mapping = Record<string, unknown>;
const isMapping = (value: unknown): value is Mapping => value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * GitLab's `!reference [job, key]` becomes this marker rather than a list of names: references are
 * not resolved here, so a rule built from one is unreadable and a script entry built from one is
 * not read, where the plain list would have read as a rule with no `if` that matches everything.
 */
const REFERENCE_TAG = { tag: "!reference", collection: "seq" as const, resolve: () => ({ "!reference": "not resolved" }) };
const YAML_OPTIONS = { merge: true, customTags: [REFERENCE_TAG] };

/** GitLab's `extends`: hashes merge key by key, and anything else (rules, script, when) is replaced. */
function deepMerge(base: Mapping, over: Mapping): Mapping {
  const out: Mapping = { ...base };
  for (const [key, value] of Object.entries(over)) {
    const current = out[key];
    out[key] = isMapping(value) && isMapping(current) ? deepMerge(current, value) : value;
  }
  return out;
}

/** A job with its `extends` parents merged in order under it, the last parent winning; undefined for a missing or cyclic parent. */
function resolveJob(config: Mapping, name: string, seen: ReadonlySet<string>): Mapping | undefined {
  const own = config[name];
  if (!isMapping(own) || seen.has(name)) return undefined;
  const parents = own.extends === undefined ? [] : Array.isArray(own.extends) ? own.extends : [own.extends];
  let merged: Mapping = {};
  for (const parent of parents) {
    const inherited = typeof parent === "string" ? resolveJob(config, parent, new Set([...seen, name])) : undefined;
    if (!inherited) return undefined;
    merged = deepMerge(merged, inherited);
  }
  return deepMerge(merged, own);
}

/** A hosted GitHub workflow file, which a row may name as its venue (GitLab #2725). */
const isGithubWorkflow = (file: string): boolean => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(file);

/** The workflow document and one of its jobs; a problem string when the file is missing, unreadable, or lacks the job. */
function githubJob(venues: Readonly<Record<string, string>>, file: string, job: string): { doc: Mapping; job: Mapping } | JobProblem {
  const text = venues[file];
  if (text === undefined) return "absent";
  let doc: unknown;
  try {
    doc = parse(text);
  } catch {
    return "unparseable";
  }
  if (!isMapping(doc) || !isMapping(doc.jobs) || !isMapping(doc.jobs[job])) return "no-job";
  return { doc, job: doc.jobs[job] };
}

/** How a hosted GitHub job starts: its `on:` events, refused where a filter or an `if:` makes the start conditional. */
function githubStart(venues: Readonly<Record<string, string>>, file: string, job: string): JobStart | JobProblem {
  const found = githubJob(venues, file, job);
  if (typeof found === "string") return found;
  const dead = { automatic: false, selectors: [], startsWithoutSchedule: false, schedules: [], admitted: false, pathFiltered: false };
  const on = found.doc.on;
  const events = typeof on === "string" ? [on] : Array.isArray(on) ? on.filter((e): e is string => typeof e === "string") : isMapping(on) ? Object.keys(on) : [];
  if (found.job.if !== undefined) return { ...dead, unreadable: "a job-level `if:` expression" };
  const filtered = isMapping(on) && ["push", "pull_request"].some((e) => isMapping(on[e]) && ("paths" in on[e] || "paths-ignore" in on[e]));
  const automatic = !filtered && events.some((e) => e === "push" || e === "pull_request" || e === "pull_request_target");
  const dispatch = events.includes("workflow_dispatch");
  const scheduled = events.includes("schedule");
  const startsWithoutSchedule = automatic || dispatch;
  return { automatic, selectors: [], startsWithoutSchedule, schedules: scheduled ? [""] : [], admitted: startsWithoutSchedule || scheduled, pathFiltered: filtered };
}

function jobDefinition(venues: Readonly<Record<string, string>>, file: string, job: string): { config: Mapping; definition: Mapping } | JobProblem {
  const text = venues[file];
  if (text === undefined) return "absent";
  let doc: unknown;
  try {
    doc = parse(text, YAML_OPTIONS);
  } catch {
    return "unparseable";
  }
  if (!isMapping(doc)) return "no-job";
  if (doc.include !== undefined) return "include";
  if (!isMapping(doc[job])) return "no-job";
  const definition = resolveJob(doc, job, new Set());
  return definition ? { config: doc, definition } : "extends";
}

/** How a `.gitlab-ci.yml` job starts, evaluated against every kind of pipeline that can exist. */
interface JobStart {
  /** A merge-request or push pipeline runs it with no person pressing anything. */
  readonly automatic: boolean;
  /** The `HARVEY_RUN_JOB` values a web/API pipeline can carry to start it. */
  readonly selectors: readonly string[];
  /** A person starts it: a web/API pipeline runs it, or some pipeline offers it as a manual job. */
  readonly startsWithoutSchedule: boolean;
  /** HARVEY_SCHEDULE_KIND values ("" for none) of the pipeline schedules that both workflow:rules and the job admit. */
  readonly schedules: readonly string[];
  /** Some pipeline starts it. False for all-`never` rules, or rules no pipeline the workflow admits reaches: a dead venue. */
  readonly admitted: boolean;
  /** In some pipeline a `changes:`/`exists:` filter decided the start, so it claimed none there. */
  readonly pathFiltered: boolean;
  /** Deciding the start reached a rule outside what this reader evaluates; nothing above is then trustworthy. */
  readonly unreadable?: string;
}

type CiVars = Readonly<Record<string, string>>;

/**
 * The `rules:if` subset .gitlab-ci.yml uses: `$A == "literal"`, `$A == $B`, `&&`, `||` and
 * parentheses, where a variable is `$` and word characters (`${A}` is not GitLab's lexeme and is
 * refused). An unset variable equals another unset variable, as in GitLab (nil == nil is true;
 * MR !183 fix round 3), and no literal. Undefined for any other shape, which firstMatch
 * reports as unreadable and jobStartProblem as a violation: never guessed, never skipped.
 */
function ruleIf(expression: string, vars: CiVars): boolean | undefined {
  const tokens = expression.match(/\$\w+|"[^"]*"|==|&&|\|\||[()]|\S+/g) ?? [];
  let index = 0;
  let supported = true;
  const operand = (token: string | undefined): string | undefined => {
    // GitLab's variable lexeme is `$` and word characters only: `${X}` is no valid expression there.
    if (token !== undefined && /^\$\w+$/.test(token)) return vars[token.slice(1)];
    if (token?.startsWith('"')) return token.slice(1, -1);
    supported = false;
    return undefined;
  };
  const primary = (): boolean => {
    if (tokens[index] === "(") {
      index += 1;
      const inner = or();
      if (tokens[index++] !== ")") supported = false;
      return inner;
    }
    const left = operand(tokens[index++]);
    if (tokens[index++] !== "==") supported = false;
    const right = operand(tokens[index++]);
    return left === right;
  };
  const and = (): boolean => {
    let value = primary();
    while (tokens[index] === "&&") { index += 1; value = primary() && value; }
    return value;
  };
  const or = (): boolean => {
    let value = and();
    while (tokens[index] === "||") { index += 1; value = and() || value; }
    return value;
  };
  const result = or();
  return supported && index === tokens.length ? result : undefined;
}

/** Keys GitLab accepts in a job's `rules` entry or in `workflow:rules`; any other key is a shape this reader does not know. */
const RULE_KEYS = new Set(["if", "changes", "exists", "when", "allow_failure", "variables", "needs", "interruptible", "start_in", "auto_cancel"]);
/** A `when` under which the job runs with nobody pressing anything. */
const RUNS = new Set(["on_success", "always", "delayed"]);
/** Job-level `when` values; `on_failure` runs only after an earlier job fails, so it is no start. */
const JOB_WHENS = new Set([...RUNS, "manual", "on_failure"]);
const JOB_RULE_WHENS = new Set([...JOB_WHENS, "never"]);
const WORKFLOW_WHENS = new Set(["always", "never"]);

type Unreadable = { readonly unreadable: string };
/** The first matching rule's `when` (and the rule, when one matched), or why a rule the evaluation reached is unreadable. */
type Match = { readonly when: string; readonly rule?: Mapping } | Unreadable;

/**
 * First-match `when` of a rule list for one pipeline. A matching rule with no `when` takes
 * `fallback`: the job-level `when`, which GitLab applies to such rules (#1510), or `always` for
 * `workflow:rules`. Whether a `changes:`/`exists:` filter on the matched rule holds is the caller's
 * question (pathFiltered): this reports the `when` the rule gives if it does.
 */
function firstMatch(rules: readonly unknown[], vars: CiVars, fallback: unknown, whens: ReadonlySet<string>): Match {
  for (const rule of rules) {
    if (!isMapping(rule)) return { unreadable: `a rule that is not a mapping (${JSON.stringify(rule)})` };
    const key = Object.keys(rule).find((name) => !RULE_KEYS.has(name));
    if (key !== undefined) return { unreadable: `a rule with the key \`${key}\`` };
    const matches = rule.if === undefined ? true : typeof rule.if === "string" ? ruleIf(rule.if, vars) : undefined;
    if (matches === undefined) return { unreadable: `the rule \`if: ${String(rule.if)}\`` };
    if (!matches) continue;
    const when = rule.when ?? fallback;
    return typeof when === "string" && whens.has(when) ? { when, rule } : { unreadable: `\`when: ${String(when)}\`` };
  }
  return { when: "never" };
}

/**
 * Whether a matched rule's path filter leaves its outcome unknown for this pipeline. `exists:` depends
 * on files this reader does not look at, in every pipeline; `changes:` depends on the diff in
 * merge-request and push pipelines and is true in the others (GitLab's documented behaviour). An
 * unknown outcome claims no start: the rule may not match, and what would match instead is unknown.
 */
const pathFiltered = (match: Match, start: Pipeline["start"]): boolean =>
  !("unreadable" in match) && match.rule !== undefined && (match.rule.exists !== undefined || (match.rule.changes !== undefined && start === "automatic"));

const DEFAULT_BRANCH = "main";
const OTHER_BRANCH = "harvey-scored-gates-feature-branch";

/** A pipeline that can exist, by who or what starts it. */
interface Pipeline {
  readonly start: "automatic" | "person" | "schedule";
  readonly vars: CiVars;
}

/**
 * Every kind of pipeline the job could be evaluated in: merge-request and push pipelines (default and
 * other branch) start with no person; web and API pipelines on either branch are a Maintainer's (who
 * may set pipeline variables since #1456's ruling); schedules run on the protected default branch,
 * as this project's do. Web, API and schedule pipelines are tried under every combination of the
 * variables a person or a schedule sets: each non-predefined variable a rule compares to a literal,
 * unset or set to one of those literals. Undefined past 4096 combinations, which reads as unreadable.
 */
function pipelines(ruleLists: readonly (readonly unknown[])[]): Pipeline[] | undefined {
  const literals = new Map<string, Set<string>>();
  for (const rule of ruleLists.flat()) {
    const condition = isMapping(rule) && typeof rule.if === "string" ? rule.if : "";
    for (const match of condition.matchAll(/\$(\w+)\s*==\s*"([^"]*)"|"([^"]*)"\s*==\s*\$(\w+)/g)) {
      const name = (match[1] ?? match[4])!;
      if (/^(?:CI|GITLAB)_/.test(name)) continue;
      const values = literals.get(name) ?? new Set<string>();
      literals.set(name, values.add((match[2] ?? match[3])!));
    }
  }
  let assignments: Record<string, string>[] = [{}];
  for (const [name, values] of literals) {
    assignments = assignments.flatMap((set) => [set, ...[...values].map((value) => ({ ...set, [name]: value }))]);
    if (assignments.length > 4096) return undefined;
  }
  const on = (branch: string): CiVars => ({ CI_COMMIT_BRANCH: branch, CI_COMMIT_REF_NAME: branch, CI_DEFAULT_BRANCH: DEFAULT_BRANCH, CI_COMMIT_REF_PROTECTED: String(branch === DEFAULT_BRANCH) });
  const out: Pipeline[] = [
    { start: "automatic", vars: { CI_PIPELINE_SOURCE: "merge_request_event", CI_DEFAULT_BRANCH: DEFAULT_BRANCH, CI_MERGE_REQUEST_TARGET_BRANCH_NAME: DEFAULT_BRANCH } },
    { start: "automatic", vars: { CI_PIPELINE_SOURCE: "push", ...on(DEFAULT_BRANCH) } },
    { start: "automatic", vars: { CI_PIPELINE_SOURCE: "push", ...on(OTHER_BRANCH) } },
  ];
  for (const set of assignments) {
    for (const source of ["web", "api"]) {
      for (const branch of [DEFAULT_BRANCH, OTHER_BRANCH]) out.push({ start: "person", vars: { ...set, CI_PIPELINE_SOURCE: source, ...on(branch) } });
    }
    out.push({ start: "schedule", vars: { ...set, CI_PIPELINE_SOURCE: "schedule", ...on(DEFAULT_BRANCH) } });
  }
  return out;
}

/** Top-level keys of a pipeline file that are not jobs. */
const GLOBAL_KEYS = new Set(["default", "include", "stages", "variables", "workflow", "image", "services", "cache", "before_script", "after_script", "spec"]);
const NEED_KEYS = new Set(["job", "optional", "artifacts"]);

/** The first `rules:if` in `rules` that reads a variable the YAML sets, described; undefined when none does. */
function yamlVariableRead(rules: readonly unknown[], defined: ReadonlySet<string>): string | undefined {
  for (const rule of rules) {
    if (!isMapping(rule) || typeof rule.if !== "string") continue;
    const name = [...rule.if.matchAll(/\$(\w+)/g)].map((match) => match[1]!).find((variable) => defined.has(variable));
    if (name !== undefined) return `the rule \`if: ${rule.if}\`, which compares \`$${name}\`, a variable the YAML sets`;
  }
  return undefined;
}

/** A job's own start inputs, resolved through `extends`. */
interface OwnJob {
  readonly rules?: readonly unknown[];
  readonly jobWhen: string;
  readonly definition: Mapping;
}

/**
 * How the reader classifies a job's start in one modelled pipeline: on its own, only once a person
 * presses a manual job, not at all, or `uncertain` because a `changes:`/`exists:` filter (on it, or
 * on a job it needs, optionally or not) decides it.
 */
type Effective = "runs" | "manual" | "none" | "uncertain";

/**
 * The pipeline's jobs, read for how each starts in a given pipeline and what it waits on. A job
 * with `needs:` in force (its own, or a matched rule's, which replaces it) waits on exactly those
 * jobs; one without waits on every job in an earlier stage, of
 * which only a blocking manual job (a manual rule, or a manual job with `allow_failure` not true)
 * holds it.
 */
function jobGraph(config: Mapping, workflow: readonly unknown[]) {
  const keysOf = (value: unknown): string[] => (isMapping(value) ? Object.keys(value) : []);
  const ruleVariables = (rules: unknown): string[] => (Array.isArray(rules) ? rules.flatMap((rule) => (isMapping(rule) ? keysOf(rule.variables) : [])) : []);
  // `parallel:matrix` keys are variables the YAML sets for each matrix job, as job `variables:` are.
  const matrixVariables = (definition: Mapping | undefined): string[] => {
    const matrix = isMapping(definition?.parallel) ? definition.parallel.matrix : undefined;
    return Array.isArray(matrix) ? matrix.flatMap(keysOf) : [];
  };
  const yamlVariables = (definition: Mapping | undefined): Set<string> =>
    new Set([...keysOf(config.variables), ...ruleVariables(workflow), ...keysOf(definition?.variables), ...ruleVariables(definition?.rules), ...matrixVariables(definition)]);
  const stages: unknown[] = Array.isArray(config.stages) ? config.stages : ["build", "test", "deploy"];
  const stageIndex = (stage: unknown): number | undefined => {
    if (stage === ".pre") return -1;
    if (stage === ".post") return stages.length;
    const index = stages.indexOf(stage);
    return index < 0 ? undefined : index;
  };
  const names = Object.keys(config).filter((name) => !name.startsWith(".") && !GLOBAL_KEYS.has(name) && isMapping(config[name]));
  const resolved = new Map<string, OwnJob | Unreadable>();

  const job = (name: string): OwnJob | Unreadable => {
    const known = resolved.get(name);
    if (known) return known;
    const definition = resolveJob(config, name, new Set());
    let result: OwnJob | Unreadable;
    if (!definition) result = { unreadable: `job ${name}, which is not defined or extends a job that is not` };
    else if (definition.only !== undefined || definition.except !== undefined) result = { unreadable: `\`only:\`/\`except:\` on job ${name}` };
    else if (definition.rules !== undefined && !Array.isArray(definition.rules)) result = { unreadable: "`rules` that is not a list" };
    else {
      const jobWhen = definition.when ?? "on_success";
      const reads = Array.isArray(definition.rules) ? yamlVariableRead(definition.rules, yamlVariables(definition)) : undefined;
      if (typeof jobWhen !== "string" || !JOB_WHENS.has(jobWhen)) result = { unreadable: `the job-level \`when: ${String(jobWhen)}\`` };
      else if (reads) result = { unreadable: reads };
      else result = { ...(Array.isArray(definition.rules) ? { rules: definition.rules as unknown[] } : {}), jobWhen, definition };
    }
    resolved.set(name, result);
    return result;
  };

  /**
   * The `when` a job's own rules give in this pipeline, `uncertain` when a path filter decides it, and
   * the `needs:` in force: a matched rule's `needs:` completely replaces the job's (GitLab's rule).
   */
  const ownWhen = (name: string, pipeline: Pipeline): { when: string; blocking: boolean; uncertain: boolean; needs: unknown } | Unreadable => {
    const own = job(name);
    if ("unreadable" in own) return own;
    const match: Match = own.rules ? firstMatch(own.rules, pipeline.vars, own.jobWhen, JOB_RULE_WHENS) : { when: own.jobWhen };
    if ("unreadable" in match) return match;
    // GitLab defaults a manual job to allow_failure: true, and a manual job from `rules` to false (blocking).
    const allowFailure = match.rule?.allow_failure ?? own.definition.allow_failure ?? !own.rules;
    const needs = match.rule !== undefined && "needs" in match.rule ? match.rule.needs : own.definition.needs;
    return { when: match.when, blocking: match.when === "manual" && allowFailure !== true, uncertain: pathFiltered(match, pipeline.start), needs };
  };

  const needsOf = (name: string, needs: unknown): { target: string; optional: boolean }[] | Unreadable | undefined => {
    if (needs === undefined) return undefined;
    if (!Array.isArray(needs)) return { unreadable: `\`needs:\` on job ${name} that is not a list` };
    const out: { target: string; optional: boolean }[] = [];
    for (const need of needs) {
      if (typeof need === "string") out.push({ target: need, optional: false });
      else if (isMapping(need) && typeof need.job === "string" && Object.keys(need).every((key) => NEED_KEYS.has(key))) out.push({ target: need.job, optional: need.optional === true });
      else return { unreadable: `a \`needs:\` entry on job ${name} this reader does not resolve (${JSON.stringify(need)})` };
    }
    return out;
  };

  const effective = (name: string, pipeline: Pipeline, seen: ReadonlySet<string>): Effective | Unreadable => {
    if (seen.has(name)) return { unreadable: `a \`needs:\` cycle through job ${name}` };
    const own = ownWhen(name, pipeline);
    if ("unreadable" in own) return own;
    if (own.uncertain) return "uncertain";
    if (own.when === "manual") return "manual";
    if (!RUNS.has(own.when)) return "none";
    const needs = needsOf(name, own.needs);
    if (needs !== undefined && "unreadable" in needs) return needs;
    let waits = false;
    if (needs) {
      for (const need of needs) {
        const upstream = effective(need.target, pipeline, new Set([...seen, name]));
        if (typeof upstream !== "string") return upstream;
        // An uncertain upstream may be in the pipeline (and may be manual), so even an optional
        // `needs:` on it leaves this job's start uncertain (MR !183 fix round 3, F11/F12).
        if (upstream === "uncertain") return "uncertain";
        if (upstream === "none" && !need.optional) return "none";
        if (upstream === "manual") waits = true;
      }
    } else {
      const definition = (job(name) as OwnJob).definition;
      const mine = stageIndex(definition.stage ?? "test");
      if (mine === undefined) return { unreadable: `job ${name}'s stage \`${String(definition.stage)}\`, which \`stages:\` does not list` };
      for (const other of names) {
        if (other === name) continue;
        const theirs = job(other);
        if ("unreadable" in theirs) return theirs;
        if ((stageIndex(theirs.definition.stage ?? "test") ?? mine) >= mine) continue;
        // Only a job that can be manual can block, so the rest are not evaluated per pipeline.
        if (theirs.jobWhen !== "manual" && !theirs.rules?.some((rule) => isMapping(rule) && rule.when === "manual")) continue;
        const start = ownWhen(other, pipeline);
        if ("unreadable" in start) return start;
        // A path-filtered blocking manual job may be in the pipeline, so it is read as holding this one.
        if (start.blocking) waits = true;
      }
    }
    return waits ? "manual" : "runs";
  };

  /** Rule lists whose compared variables decide this job's start: its own and every job it may `needs:` (job- or rule-level). */
  const ruleLists = (name: string, seen: ReadonlySet<string> = new Set()): (readonly unknown[])[] => {
    const own = job(name);
    if ("unreadable" in own || seen.has(name)) return [];
    const declared = [own.definition.needs, ...(own.rules ?? []).map((rule) => (isMapping(rule) ? rule.needs : undefined))];
    const targets = declared.flatMap((needs) => {
      const parsed = needsOf(name, needs);
      return Array.isArray(parsed) ? parsed.map((need) => need.target) : [];
    });
    return [own.rules ?? [], ...targets.flatMap((target) => ruleLists(target, new Set([...seen, name])))];
  };

  return { job, effective, ruleLists, yamlVariables };
}

/**
 * #1420/#1416/#1510 — how the job a cadence names actually starts, derived from its rules rather
 * than taken from the row's hand-written `when`. Each modelled pipeline kind (pipelines()) is
 * evaluated with a model of GitLab's semantics: `workflow:rules` first-match decide whether the
 * pipeline is created, then the job's `rules` first-match (or, with none, its job-level `when`)
 * decide whether and how the job runs in it.
 *
 * MEASURED against tests and the MR !183 reviewers' harnesses, these shapes read as GitLab runs them:
 * a `when: manual` rule shadowing an automatic one; a rule-less manual job; a job admitted only by
 * pipelines the workflow refuses; `extends` with merge keys and several parents; a job waiting on a
 * manual job through the `needs:` in force (a matched rule's replaces the job's) or behind a blocking
 * manual job in an earlier stage, which reads as on demand; and `$A == $B` with both unset, which is
 * true as in GitLab.
 *
 * MEASURED to fail closed rather than read as a start: `only:`/`except:`; a `rules:if` that compares
 * a variable the YAML itself sets (global, job, `parallel:matrix`, or a rule's `variables:`); a
 * `rules:if` outside ruleIf's subset, `${VAR}` included (each unreadable, which is a violation); and a
 * matched `changes:`/`exists:` rule on the job or on a job it needs, optionally or not, which claims
 * no start (pathFiltered, with its own message).
 *
 * Any other rule shape is unmeasured and may misread, in either direction. GitLab #1787 tracks
 * further coverage. Fix rounds 1 to 3 of MR !183 each found shapes an earlier version of this
 * docstring wrongly said were handled.
 */
export function jobStart(venues: Readonly<Record<string, string>>, file: string, job: string): JobStart | JobProblem {
  if (isGithubWorkflow(file)) return githubStart(venues, file, job);
  const found = jobDefinition(venues, file, job);
  if (typeof found === "string") return found;
  const { config } = found;
  const dead = { automatic: false, selectors: [], startsWithoutSchedule: false, schedules: [], admitted: false, pathFiltered: false };
  const workflow = isMapping(config.workflow) ? config.workflow.rules : undefined;
  if (workflow !== undefined && !Array.isArray(workflow)) return { ...dead, unreadable: "`workflow:rules` that is not a list" };
  const graph = jobGraph(config, Array.isArray(workflow) ? workflow : []);
  const own = graph.job(job);
  if ("unreadable" in own) return { ...dead, unreadable: own.unreadable };
  const workflowVariables = graph.yamlVariables(undefined);
  const workflowReads = Array.isArray(workflow) ? yamlVariableRead(workflow, workflowVariables) : undefined;
  if (workflowReads) return { ...dead, unreadable: workflowReads };
  const candidates = pipelines([workflow ?? [], ...graph.ruleLists(job)]);
  if (!candidates) return { ...dead, unreadable: "more than 4096 combinations of the variables its rules compare" };

  let automatic = false;
  let byPerson = false;
  let filtered = false;
  const selectors = new Set<string>();
  const schedules = new Set<string>();
  for (const pipeline of candidates) {
    const created = workflow ? firstMatch(workflow, pipeline.vars, "always", WORKFLOW_WHENS) : { when: "always" };
    if ("unreadable" in created) return { ...dead, unreadable: created.unreadable };
    if (created.when === "never") continue;
    const start = pathFiltered(created, pipeline.start) ? "uncertain" : graph.effective(job, pipeline, new Set());
    if (typeof start !== "string") return { ...dead, unreadable: start.unreadable };
    if (start === "uncertain") filtered = true;
    if (start === "manual") byPerson = true;
    if (start !== "runs") continue;
    if (pipeline.start === "automatic") automatic = true;
    if (pipeline.start === "schedule") schedules.add(pipeline.vars.HARVEY_SCHEDULE_KIND ?? "");
    if (pipeline.start === "person") {
      byPerson = true;
      if (pipeline.vars.HARVEY_RUN_JOB) selectors.add(pipeline.vars.HARVEY_RUN_JOB);
    }
  }
  const startsWithoutSchedule = automatic || byPerson;
  return { automatic, selectors: [...selectors].sort(), startsWithoutSchedule, schedules: [...schedules].sort(), admitted: startsWithoutSchedule || schedules.size > 0, pathFiltered: filtered };
}

/** A CI venue as a cadence row names it: the job, and the start the row claims for it. */
interface JobVenue {
  readonly file: string;
  readonly job: string;
  readonly when: string;
}

/**
 * Why a CI venue does not start the way its row says, or never starts at all; undefined when its
 * rules agree with the row (or the job is missing or unreadable, which the executed-lines check reports).
 * The row's `when` exists so a wrong cadence is never printed; this is what keeps it true.
 */
export function jobStartProblem(venues: Readonly<Record<string, string>>, venue: JobVenue): string | undefined {
  const start = jobStart(venues, venue.file, venue.job);
  if (typeof start === "string") return undefined;
  if (start.unreadable !== undefined) {
    return `${venue.file} job ${venue.job}'s start cannot be read: deciding it reaches ${start.unreadable}, outside what this reader evaluates. An unreadable start is not a passing one (#1510).`;
  }
  // A path-filtered start is not dead: retiring the gate on a "never runs" message would be wrong.
  if (!start.admitted && start.pathFiltered) {
    return `${venue.file} job ${venue.job} starts only when a \`changes:\`/\`exists:\` filter matches (on it, its workflow rule, or a job it needs), so whether it runs depends on changed or existing files, and it is not an automatic cadence. Remove the filter from the start this row claims, or say so in the row and declare kind "none" with a recorded REASON (#1510).`;
  }
  if (!start.admitted) {
    return `${venue.file} job ${venue.job} has rules that admit no pipeline, so it never runs. A dead venue is no cadence; declare kind "none" with a recorded REASON, or restore the job's rules (#1420).`;
  }
  const saysOnDemand = /\bon demand\b/i.test(venue.when);
  if (start.automatic && saysOnDemand) {
    return `${venue.file} job ${venue.job} starts automatically on merge-request and default-branch pipelines, but its row says "${venue.when}".`;
  }
  // #1510: a job only a pipeline schedule starts is neither on demand nor automatic.
  if (!start.startsWithoutSchedule) {
    const kinds = start.schedules.map((kind) => (kind ? `HARVEY_SCHEDULE_KIND=${kind}` : "any kind")).join(", ");
    const namedKind = /HARVEY_SCHEDULE_KIND=([\w-]+)/.exec(venue.when)?.[1];
    if (saysOnDemand || !/\bschedul/i.test(venue.when) || (namedKind !== undefined && !start.schedules.includes(namedKind))) {
      return `${venue.file} job ${venue.job} runs only on a pipeline schedule (${kinds}), but its row says "${venue.when}". The row must name the schedule that starts it.`;
    }
    return undefined;
  }
  const selectors = start.selectors.map((selector) => `HARVEY_RUN_JOB=${selector}`).join(" or ");
  if (!start.automatic && !saysOnDemand) {
    return `${venue.file} job ${venue.job} runs only on demand${selectors ? ` (${selectors})` : ""}, but its row says "${venue.when}". A manual job is a venue, not a cadence (#1416): the row must say "on demand".`;
  }
  const named = /HARVEY_RUN_JOB=([\w-]+)/.exec(venue.when)?.[1];
  if (named !== undefined && !start.selectors.includes(named)) {
    return `${venue.file} job ${venue.job} is selected by ${selectors || "HARVEY_RUN_JOB=(none)"}, but its row tells a Maintainer HARVEY_RUN_JOB=${named}.`;
  }
  return undefined;
}

/** The violation text for a venue whose job does not resolve the way GitLab resolves it. */
export function unresolvedJobText(problem: "include" | "extends", venue: { readonly file: string; readonly job: string }): string {
  return problem === "include"
    ? `${venue.file} pulls configuration in through include:, which this reader does not resolve, so what job ${venue.job} runs and when it starts cannot be read. An unreadable venue is not a passing one.`
    : `${venue.file} job ${venue.job} extends a job that is not defined or extends itself, so GitLab rejects the pipeline and the job never runs.`;
}

/**
 * --seed-dead-venue (#1510 item 4): `job`'s rules replaced by a single `when: never` in the parsed
 * document, so the seed lands on the job however its rules are worded. Undefined when the venue does
 * not parse or does not define the job: a seed that does not apply must say so, not pass silently.
 */
export function seedDeadVenue(text: string, job: string): string | undefined {
  try {
    const doc = parseDocument(text, YAML_OPTIONS);
    if (doc.errors.length > 0 || !isMapping(doc.toJS()?.[job])) return undefined;
    doc.setIn([job, "rules"], doc.createNode([{ when: "never" }]));
    return doc.toString();
  } catch {
    return undefined;
  }
}

/** Whether a CI venue's job is live but starts only when a person selects it (#1416). */
export function startsOnDemand(venues: Readonly<Record<string, string>>, venue: JobVenue): boolean {
  const start = jobStart(venues, venue.file, venue.job);
  return typeof start !== "string" && start.startsWithoutSchedule && !start.automatic;
}

interface ShellCommand {
  readonly tokens: readonly ShellToken[];
  readonly ambiguous: boolean;
}

interface ShellToken {
  readonly value: string;
  /** Bash recognizes assignments only when the name and `=` are unquoted and unescaped. */
  readonly assignment: boolean;
}

/**
 * Tokenize the shell subset whose execution semantics this gate can prove. Quotes, escapes, line
 * continuations, command separators and pipelines are supported. Command substitutions, backticks,
 * heredocs and incomplete quotes make that simple command ambiguous, so this checker rejects text
 * inside them as cadence evidence. Complex shell syntax may still run a gate, but it must be
 * replaced with one of the supported direct forms before this checker will accept it.
 */
function shellCommands(script: string): ShellCommand[] | undefined {
  const commands: ShellCommand[] = [];
  let tokens: ShellToken[] = [];
  let token = "";
  let tokenStarted = false;
  let assignmentNamePlain = true;
  let sawPlainEquals = false;
  let quote: "single" | "double" | undefined;
  let ambiguous = false;
  let sawAmbiguousShape = false;

  const markAmbiguous = (): void => {
    ambiguous = true;
    sawAmbiguousShape = true;
  };

  const finishToken = (): void => {
    if (!tokenStarted) return;
    tokens.push({
      value: token,
      assignment: assignmentNamePlain && sawPlainEquals && SHELL_ASSIGNMENT.test(token),
    });
    token = "";
    tokenStarted = false;
    assignmentNamePlain = true;
    sawPlainEquals = false;
  };
  const finishCommand = (): void => {
    finishToken();
    if (tokens.length > 0) commands.push({ tokens, ambiguous });
    tokens = [];
    ambiguous = false;
  };

  for (let index = 0; index < script.length; index += 1) {
    const char = script[index]!;
    const next = script[index + 1];
    if (quote === "single") {
      if (char === "'") quote = undefined;
      else token += char;
      tokenStarted = true;
      continue;
    }
    if (quote === "double") {
      if (char === '"') quote = undefined;
      else if (char === "\\") {
        if (next === "\n") index += 1;
        else if (next !== undefined && ["$", "`", '"', "\\"].includes(next)) {
          token += next;
          index += 1;
        } else token += char;
      } else {
        if ((char === "$" && next === "(") || char === "`") markAmbiguous();
        token += char;
      }
      tokenStarted = true;
      continue;
    }
    if (char === "\\") {
      if (next === "\n") {
        index += 1;
        continue;
      }
      if (!sawPlainEquals) assignmentNamePlain = false;
      if (next !== undefined) {
        token += next;
        tokenStarted = true;
        index += 1;
      }
      continue;
    }
    if (char === "'") {
      if (!sawPlainEquals) assignmentNamePlain = false;
      quote = "single";
      tokenStarted = true;
      continue;
    }
    if (char === '"') {
      if (!sawPlainEquals) assignmentNamePlain = false;
      quote = "double";
      tokenStarted = true;
      continue;
    }
    if ((char === "$" && next === "(") || char === "`" || (char === "<" && next === "<")
      || char === "(" || char === ")" || char === "{" || char === "}") markAmbiguous();
    if (char === "#" && !tokenStarted) {
      while (index + 1 < script.length && script[index + 1] !== "\n") index += 1;
      continue;
    }
    // Bash's blanks are space and tab: `\r`, `\v`, `\f` and a no-break space are word characters.
    if (char === " " || char === "\t" || char === "\n") {
      finishToken();
      if (char === "\n") finishCommand();
      continue;
    }
    if (char === ";" || char === "|" || char === "&") {
      if ((char === "|" || char === "&") && next === char) markAmbiguous();
      finishCommand();
      if (next === char) index += 1;
      continue;
    }
    if (char === "=" && !sawPlainEquals) sawPlainEquals = true;
    token += char;
    tokenStarted = true;
  }
  if (quote) return undefined;
  finishCommand();
  const compound = new Set(["!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "select", "then", "until", "while"]);
  if (commands.some((command) => compound.has(command.tokens[0]?.value ?? ""))) sawAmbiguousShape = true;
  return sawAmbiguousShape ? commands.map((command) => ({ ...command, ambiguous: true })) : commands;
}

const SHELL_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/**
 * Supported command-recognition policy: optional leading assignments, then bare `env`, `command`
 * or `exec` wrappers, followed by an exact `pnpm <script>`, `pnpm run <script>`, or
 * `pnpm exec tsx src/cli/<gate>.ts` command. Individual tokens may be quoted and trailing arguments
 * are allowed. Wrapper options and indirect shells/eval are intentionally unsupported and fail
 * closed because they are outside this parser's supported execution subset.
 */
function commandInvokesGate(command: ShellCommand, gate: ScoredGate): boolean {
  const words = unwrapped(command);
  if (words?.[0] !== "pnpm") return false;
  if (words[1] === gate.script) return true;
  if (words[1] === "run" && words[2] === gate.script) return true;
  return words[1] === "exec" && words[2] === "tsx" && words[3] === `src/cli/${gate.id}.ts`;
}

/**
 * The words of an unambiguous command once the prefixes that only wrap it are removed: leading
 * assignments, ci/gitlab/independent-gates.sh's `gate <id>`, and bare `env`/`command`/`exec`.
 * Undefined for an ambiguous command.
 */
function unwrapped(command: ShellCommand): string[] | undefined {
  if (command.ambiguous) return undefined;
  const tokens = [...command.tokens];
  while (tokens[0]?.assignment) tokens.shift();
  // ci/gitlab/independent-gates.sh (GitLab #1042): `gate <id> <command…>` runs its command exactly
  // once, whatever an earlier gate did, and records the status. The wrapped command is the invocation.
  if (tokens[0]?.value === "gate" && tokens.length > 2) tokens.splice(0, 2);
  let shellBuiltinsAvailable = true;
  while (tokens[0]?.value === "env"
    || (shellBuiltinsAvailable && ["command", "exec"].includes(tokens[0]?.value ?? ""))) {
    const wrapper = tokens.shift()!.value;
    if (tokens.at(0)?.value === "--") tokens.shift();
    // `env` parses assignment operands. Bash's `command` and `exec` builtins do not: after either
    // wrapper, `CI=1` is a command name and must not be normalized into an environment prefix.
    if (wrapper === "env") while (tokens[0]?.assignment) tokens.shift();
    // `env` and `exec` dispatch their operand as an external executable. Shell builtins such as
    // `command` and `exec` are therefore wrappers only while Bash itself still owns dispatch.
    if (wrapper === "env" || wrapper === "exec") shellBuiltinsAvailable = false;
  }
  return tokens.map((token) => token.value);
}

/** How a command runs a script file: directly, or as the script operand of one of these. */
const SCRIPT_LAUNCHERS: readonly (readonly string[])[] = [[], ["tools/harvey-tsx"], ["tsx"], ["pnpm", "exec", "tsx"], ["node"], ["bash"], ["sh"]];

/**
 * Whether one executed line runs `path`: an unambiguous command that executes it, or hands it to a
 * launcher as the script to run. A path that is merely an argument (`echo src/cli/x.ts`, a test file
 * handed to vitest) does not run it (#1569, the #1691/#1702 shape: until then any whole-token
 * mention counted). A command under ci/gitlab/expect-failure.sh is a negative control that MUST
 * fail, so it is not the gate running; it matches no launcher, so a job that only runs the control
 * does not read as a cadence.
 */
export function lineRunsPath(line: string, path: string): boolean {
  return shellCommands(line)?.some((command) => {
    const words = unwrapped(command);
    return words !== undefined && SCRIPT_LAUNCHERS.some((launcher) => launcher.every((word, i) => words[i] === word) && words[launcher.length] === path);
  }) === true;
}

/** Whether a job's executed lines invoke the gate — by CLI path, or through the package script. */
function invokes(lines: readonly string[], gate: ScoredGate): boolean {
  return lines.some((line) => shellCommands(line)?.some((command) => commandInvokesGate(command, gate)) === true);
}

/**
 * Every command the `verify` script ultimately runs, following `pnpm <script>` indirection.
 *
 * #1429 wrapped `verify` as `verify-guard pnpm verify:steps` and moved the chain
 * into `verify:steps`. A checker that string-matched the literal `verify` text then reported that
 * `validate:precision` had lost its cadence, when it ran exactly as before. #1288 asks whether a
 * declared cadence ACTUALLY RUNS, so resolving one layer of indirection is the question it meant to
 * ask; matching the top-level string was a proxy that a wrapper invalidates.
 *
 * Depth is bounded and visited scripts are not re-expanded, so a script chain that refers back to
 * itself terminates rather than hanging the gate that is meant to be watching it.
 */
export function verifyChain(scripts: Record<string, string>, entry = "verify", maxDepth = 5): { parts: string[]; expanded: string } {
  const parts: string[] = [];
  const seen = new Set<string>();
  const walk = (name: string, depth: number): void => {
    if (depth > maxDepth || seen.has(name)) return;
    seen.add(name);
    const body = scripts[name];
    if (body === undefined) return;
    for (const raw of body.split("&&")) {
      const part = raw.trim();
      if (!part) continue;
      // Keep the part AS WRITTEN and also expand it. A cadence is declared by script name
      // (`pnpm validate:precision`), so expanding to the body alone would lose the very token the
      // check matches on — trading one blind spot for another.
      parts.push(part);
      // `pnpm <script>` anywhere in the part, so a wrapper command in front of it still resolves.
      const ref = /(?:^|\s)pnpm\s+([A-Za-z0-9:._-]+)/.exec(part)?.[1];
      if (ref !== undefined && scripts[ref] !== undefined) walk(ref, depth + 1);
    }
  };
  walk(entry, 0);
  return { parts, expanded: parts.join(" && ") };
}

export function checkScoredGates(
  inputs: GateInputs,
  gates: readonly ScoredGate[] = SCORED_GATES,
  notScored: readonly StructuralGate[] = NOT_SCORED,
  outsideDiscovery: readonly ScoredGate[] = MEASURED_OUTSIDE_DISCOVERY,
): string[] {
  const violations: string[] = [];
  const classified = new Set([...gates.map((g) => g.id), ...notScored.map((n) => n.id)]);

  for (const id of inputs.discovered) {
    if (!classified.has(id)) {
      violations.push(
        `${id}: src/cli/${id}.ts is not classified. Add it to SCORED_GATES with a cadence, or to NOT_SCORED with the reason it produces no score — a scored gate that runs nowhere is what #1288 found five of.`,
      );
    }
  }
  const found = new Set(inputs.discovered);
  for (const id of classified) {
    if (!found.has(id)) violations.push(`${id}: registered in src/scored-gates.ts but src/cli/${id}.ts does not exist — stale row.`);
  }
  const lightTests = new Set(inputs.lightTests);
  for (const gate of notScored) {
    if (gate.verificationTest && !lightTests.has(gate.verificationTest)) {
      violations.push(
        `${gate.id}: declares ${gate.verificationTest} as its pnpm verify cadence, but that file is absent from light-suite discovery. Restore the test or name its discovered replacement.`,
      );
    }
  }

  // The disclosed rows outside the discovery predicate get the same cadence check, which is what
  // makes them a disclosure rather than an exemption (#1691).
  for (const gate of [...gates, ...outsideDiscovery]) {
    const cmd = inputs.scripts[gate.script];
    if (cmd === undefined) {
      violations.push(`${gate.id}: no package.json script "${gate.script}" — four of the five scored gates had none, which is why nobody could find them (#1288).`);
    } else if (!cmd.includes(`src/cli/${gate.id}.ts`)) {
      violations.push(`${gate.id}: package.json script "${gate.script}" runs \`${cmd}\`, which does not invoke src/cli/${gate.id}.ts.`);
    }

    if (gate.cadence.kind === "verify") {
      const chain = verifyChain(inputs.scripts);
      if (!chain.parts.some((part) => part.endsWith(gate.script))) {
        violations.push(`${gate.id}: declares the \`verify\` cadence but the verify chain (\`${chain.expanded}\`) does not run \`pnpm ${gate.script}\`.`);
      }
    } else if (gate.cadence.kind === "workflow") {
      const lines = jobExecutedLines(inputs.workflows, gate.cadence.file, gate.cadence.job);
      if (lines === "absent") {
        violations.push(`${gate.id}: declares cadence in ${gate.cadence.file}, which does not exist.`);
      } else if (lines === "unparseable") {
        violations.push(`${gate.id}: ${gate.cadence.file} does not parse as YAML, so whether it invokes src/cli/${gate.id}.ts cannot be read. An unreadable venue is not a passing one.`);
      } else if (lines === "no-job") {
        violations.push(`${gate.id}: declares cadence in ${gate.cadence.file} job ${gate.cadence.job}, which that file does not define.`);
      } else if (typeof lines === "string") {
        violations.push(`${gate.id}: ${unresolvedJobText(lines, gate.cadence)}`);
      } else if (!invokes(lines, gate)) {
        violations.push(
          `${gate.id}: declares cadence in ${gate.cadence.file} (${gate.cadence.job}) but no supported top-level shell command that job executes invokes src/cli/${gate.id}.ts — the cadence was removed, or never landed. Comments, echoes, longer command tokens, commands inside a compound, pipeline metadata, and any script whose shell structure the reader cannot follow to its end do not prove execution (#1691/#1702/#2085/#1569).`,
        );
      } else {
        // #1420: a job that names the gate but never starts, or starts other than its row says, is
        // the state three venues sat in after the GitHub suspension while this printed PASS.
        const start = jobStartProblem(inputs.workflows, gate.cadence);
        if (start) violations.push(`${gate.id}: ${start}`);
      }
    } else if (!(gate.cadence.issue > 0)) {
      violations.push(`${gate.id}: has no cadence and names no tracking issue. An undisclosed gap never appears in a tally.`);
    } else if (gate.cadence.alarmedBy && typeof jobExecutedLines(inputs.workflows, gate.cadence.alarmedBy.file, gate.cadence.alarmedBy.job) === "string") {
      // Same failing direction the `workflow` cadence has: a substitute alarm that stopped existing
      // is worse than none, because the row still reads as watched.
      violations.push(`${gate.id}: names ${gate.cadence.alarmedBy.file} job ${gate.cadence.alarmedBy.job} as its staleness alarm, and that job does not exist.`);
    } else if (gate.cadence.alarmedBy) {
      const start = jobStartProblem(inputs.workflows, gate.cadence.alarmedBy);
      if (start) violations.push(`${gate.id}: its staleness alarm ${start}`);
    }
  }

  return violations;
}

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// #1483 — lives here rather than in validate-scored-gates.ts, where it used to. That CLI runs its
// gate and can `process.exit(1)` at module load, so importing it to reach this loader made one
// gate able to abort another; src/scan/calibration.ts now needs the same venues.
export function loadGateInputs(root = REPO_ROOT): GateInputs {
  const workflows: Record<string, string> = {};
  const pipeline = join(root, ".gitlab-ci.yml");
  if (statSafe(pipeline)?.isFile()) workflows[".gitlab-ci.yml"] = readFileSync(pipeline, "utf8");
  for (const hosted of githubWorkflowFiles(root).filter(isGithubWorkflow)) workflows[hosted] = readFileSync(join(root, hosted), "utf8");
  const helperDir = join(root, "ci", "gitlab");
  const helpers = statSafe(helperDir)?.isDirectory() ? readNamesSafe(helperDir) : [];
  for (const f of helpers.filter((f) => f.endsWith(".sh"))) {
    workflows[`ci/gitlab/${f}`] = readFileSync(join(helperDir, f), "utf8");
  }
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { scripts?: Record<string, string> };
  const heavy = new Set<string>(HEAVY_CLI_TESTS);
  return {
    discovered: discoverValidateClis(join(root, "src", "cli")),
    scripts: pkg.scripts ?? {},
    workflows,
    lightTests: readRecursiveSafe(join(root, "src"))
      .filter((path) => /\.(?:test|spec)\.(?:ts|tsx|mts|cts)$/.test(path))
      .map((path) => `src/${path}`)
      .filter((path) => !heavy.has(path))
      .sort(),
  };
}

export function describeCadence(cadence: Cadence): string {
  switch (cadence.kind) {
    case "verify":
      return "pnpm verify (required context, every PR + every local push)";
    case "workflow":
      return `${cadence.file} job ${cadence.job} (${cadence.when})`;
    case "none":
      return cadence.alarmedBy
        ? `NO CADENCE for the score — runs only by hand (#${cadence.issue}); its STALENESS check is ${cadence.alarmedBy.file} job ${cadence.alarmedBy.job} (${cadence.alarmedBy.when})`
        : `NO CADENCE — runs only by hand, tracked by #${cadence.issue}`;
  }
}
