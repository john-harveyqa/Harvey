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
// that job calls) runs the CLI, or the `verify` chain runs its script. It does not check that a
// command inside the job is reached once the job starts. What it removes is the state #1288 found —
// a gate wired to nothing at all — not every way a wired gate can fail to run.
//
// How the job STARTS is derived from its `rules`, not taken from the row (#1420, #1416): a job whose
// rules admit no pipeline is a dead venue and fails, and a row whose `when` says automatic over an
// on-demand job (or the reverse) fails. A manual job is a venue, not a cadence, so the CLI lists
// every gate that runs only when a Maintainer starts it.
//
// #1480 moved every venue here from `.github/workflows/` to `.gitlab-ci.yml`. The GitHub tree no
// longer exists; while it did, it executed nothing after the account was suspended (#1420).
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
import { parse } from "yaml";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";
import { readNamesSafe, readRecursiveSafe, statSafe } from "./fs-walk.js";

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
    // pass-artifact window. That job was GitHub's; on GitLab it is manual:semantic-freshness, which
    // runs only on demand, so the tier went dark on ~2026-10-04 with nothing firing (#1457).
    cadence: {
      kind: "none",
      issue: 1457,
      alarmedBy: {
        file: ".gitlab-ci.yml",
        job: "manual:semantic-freshness",
        when: "on demand only — HARVEY_RUN_JOB=semantic-freshness; GitLab installs no schedule for it, so it alarms only when someone runs it",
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
  /** CI venue path → file text: `.gitlab-ci.yml` and every `ci/gitlab/*.sh` helper its jobs call. */
  readonly workflows: Readonly<Record<string, string>>;
  /** Test files actually eligible for Vitest's default light-suite discovery. */
  readonly lightTests: readonly string[];
}

/** A first word that opens, continues or closes a shell compound; a command under one may never run. */
const OPENS = new Set(["if", "for", "while", "until", "case", "select", "{"]);
const CLOSES = new Set(["fi", "done", "esac", "}"]);
const CONTINUES = new Set(["then", "else", "elif", "do"]);

/**
 * The simple commands a shell script runs at its top level, one per line: comments dropped,
 * backslash continuations joined, and every line that opens, sits inside or closes a compound (an
 * `if`/`for`/`while`/`until`/`case`/`select`, a `{ … }` group or function body) or a heredoc body
 * excluded. A command inside a compound may never run, so it is not evidence that the script runs
 * it. Quoted text is blanked before the words are read, so a message mentioning "if" does not open
 * anything; a compound word this misreads only ever EXCLUDES lines, which fails closed.
 */
function topLevelLines(script: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let heredoc: string | undefined;
  for (const raw of script.replace(/\\\n/g, " ").split("\n")) {
    const line = raw.trim();
    if (heredoc !== undefined) {
      if (line === heredoc) heredoc = undefined;
      continue;
    }
    if (!line || line.startsWith("#")) continue;
    const words = line.replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, "''").split(/[\s;&|()]+/).filter(Boolean);
    const opens = words.filter((w) => OPENS.has(w)).length;
    const closes = words.filter((w) => CLOSES.has(w)).length;
    if (depth === 0 && opens + closes === 0 && !words.some((w) => CONTINUES.has(w))) out.push(line);
    depth = Math.max(0, depth + opens - closes);
    const here = /<<-?\s*['"]?(\w+)['"]?/.exec(line);
    if (here) heredoc = here[1];
  }
  return out;
}

/** `script` entry shape every Node job uses: one body piped into a non-root `bash` as a heredoc. */
const BASH_HEREDOC = /^[^\n]*\bbash\b[^\n]*<<-?'(\w+)'\n([\s\S]*?)\n\1\s*$/;
/** A top-level line that runs (or sources) a ci/gitlab helper, whose own top level runs too. */
const HELPER_CALL = /^(?:(?:source|\.)\s+)?(ci\/gitlab\/[\w.-]+\.sh)(?:\s|$)/;

function executedLines(script: string, venues: Readonly<Record<string, string>>, seen: Set<string>): string[] {
  const out: string[] = [];
  for (const line of topLevelLines(BASH_HEREDOC.exec(script)?.[2] ?? script)) {
    out.push(line);
    const helper = HELPER_CALL.exec(line)?.[1];
    if (helper && !seen.has(helper) && venues[helper] !== undefined) {
      seen.add(helper);
      out.push(...executedLines(venues[helper], venues, seen));
    }
  }
  return out;
}

/** Why a job's commands are unavailable to the check, in the words a violation prints. */
type JobProblem = "absent" | "unparseable" | "no-job";

/**
 * Every top-level command line a CI job executes: its `script` entries (a `bash` heredoc read as
 * the body it feeds), plus the top level of each ci/gitlab/*.sh helper those lines call. A problem
 * string when the venue is missing, unreadable, or does not define the job — an unreadable venue
 * must fail loud at the caller, never fall back to a text match.
 *
 * What it does NOT read, stated because an unstated bound reads as coverage: `before_script`,
 * `after_script`, `extends`/anchor inheritance of `script`, and whether the job's `rules` ever admit
 * a pipeline. A gate invoked only there reads as absent — the fail-closed direction.
 *
 * Two false passes the GitHub-era reader removed stay removed: a path named only in a trigger
 * filter (`rules: changes:` here, `paths:` there — #1691) and a bare `#` comment above a removed
 * command (#1702) are not executed lines.
 */
export function jobExecutedLines(venues: Readonly<Record<string, string>>, file: string, job: string): string[] | JobProblem {
  const found = jobDefinition(venues, file, job);
  if (typeof found === "string") return found;
  const script = found.definition.script;
  const entries = Array.isArray(script) ? script.filter((entry): entry is string => typeof entry === "string") : [];
  return entries.flatMap((entry) => executedLines(entry, venues, new Set()));
}

interface CiRule {
  readonly if?: string;
  readonly when?: string;
}

interface CiJob {
  readonly script?: unknown;
  readonly extends?: string | readonly string[];
  readonly rules?: readonly CiRule[];
}

function jobDefinition(venues: Readonly<Record<string, string>>, file: string, job: string): { config: Record<string, CiJob>; definition: CiJob } | JobProblem {
  const text = venues[file];
  if (text === undefined) return "absent";
  let doc: unknown;
  try {
    doc = parse(text);
  } catch {
    return "unparseable";
  }
  if (doc === null || typeof doc !== "object") return "no-job";
  const config = doc as Record<string, CiJob>;
  const definition = config[job];
  if (definition === null || typeof definition !== "object" || Array.isArray(definition)) return "no-job";
  return { config, definition };
}

/** How a `.gitlab-ci.yml` job starts, read from the `rules` it declares or inherits through `extends`. */
interface JobStart {
  /** A rule admits merge-request or default-branch pipelines with no manual step and no selector. */
  readonly automatic: boolean;
  /** The `HARVEY_RUN_JOB` value a web/API pipeline must carry to start it, when it has one. */
  readonly selector?: string;
  /** A rule that is not schedule-gated admits a pipeline: a person can start it (or it is automatic). */
  readonly startsWithoutSchedule: boolean;
  /** HARVEY_SCHEDULE_KIND values ("" for none) of the pipeline schedules that both workflow:rules and the job admit. */
  readonly schedules: readonly string[];
  /** Some pipeline starts it. False for all-`never` rules, or schedule-gated rules no admitted schedule reaches: a dead venue. */
  readonly admitted: boolean;
}

type CiVars = Readonly<Record<string, string>>;

/**
 * The `rules:if` subset .gitlab-ci.yml uses: `$A == "literal"`, `$A == $B`, `&&`, `||` and
 * parentheses. An unset variable equals nothing. Undefined for any other shape, which firstMatch
 * reads as "never": an unreadable start is reported dead, the fail-closed direction.
 */
function ruleIf(expression: string, vars: CiVars): boolean | undefined {
  const tokens = expression.match(/\$\w+|"[^"]*"|==|&&|\|\||[()]|\S+/g) ?? [];
  let index = 0;
  let supported = true;
  const operand = (token: string | undefined): string | undefined => {
    if (token?.startsWith("$")) return vars[token.slice(1)];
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
    return left !== undefined && left === right;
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

/** First-match `when` of a rule list for one pipeline; "never" when no rule matches or one is unreadable. */
function firstMatch(rules: readonly CiRule[], vars: CiVars): string {
  for (const rule of rules) {
    const matches = rule.if === undefined ? true : ruleIf(rule.if, vars);
    if (matches === undefined) return "never";
    if (matches) return rule.when ?? "on_success";
  }
  return "never";
}

/** A rule that only a pipeline schedule can satisfy: a conjunction that includes `$CI_PIPELINE_SOURCE == "schedule"`. */
const scheduleOnly = (rule: CiRule): boolean => /\$CI_PIPELINE_SOURCE == "schedule"/.test(rule.if ?? "") && !/\|\|/.test(rule.if ?? "");

/**
 * #1420/#1416 — how the job a cadence names actually starts, derived from its rules rather than
 * taken from the row's hand-written `when`. A job with no rules at all runs in every pipeline the
 * workflow admits, which is automatic.
 *
 * #1510 — a schedule-gated rule starts the job only if `workflow:rules` admit that schedule too, so
 * each one is evaluated as a schedule pipeline on the protected default branch (where this project's
 * schedules run) against both rule lists. One the workflow refuses is dead, not on demand; one it
 * admits is a scheduled start, reported apart from on-demand ones.
 */
function jobStart(venues: Readonly<Record<string, string>>, file: string, job: string): JobStart | JobProblem {
  const found = jobDefinition(venues, file, job);
  if (typeof found === "string") return found;
  const { config } = found;
  const rulesOf = (definition: CiJob, seen: ReadonlySet<CiJob>): readonly CiRule[] => {
    if (definition.rules) return definition.rules;
    const parents = definition.extends === undefined ? [] : typeof definition.extends === "string" ? [definition.extends] : definition.extends;
    return parents.flatMap((parent) => {
      const inherited = config[parent];
      return inherited && typeof inherited === "object" && !seen.has(inherited) ? rulesOf(inherited, new Set([...seen, inherited])) : [];
    });
  };
  const rules = rulesOf(found.definition, new Set([found.definition]));
  if (rules.length === 0) return { automatic: true, startsWithoutSchedule: true, schedules: [], admitted: true };
  const selector = rules.map((rule) => /\$HARVEY_RUN_JOB == "([^"]+)"/.exec(rule.if ?? "")?.[1]).find((value) => value !== undefined);
  // A rule with no `if` (a bare `changes:` or `when: always`) applies to every pipeline the
  // workflow admits, merge-request and default-branch ones included.
  const automatic = rules.some((rule) => rule.when !== "never" && rule.when !== "manual"
    && (rule.if === undefined || /merge_request_event|\$CI_COMMIT_BRANCH == \$CI_DEFAULT_BRANCH/.test(rule.if))
    && !/HARVEY_RUN_JOB|HARVEY_DEPLOY|HARVEY_SCHEDULE_KIND/.test(rule.if ?? ""));
  const startsWithoutSchedule = rules.some((rule) => rule.when !== "never" && !scheduleOnly(rule));
  const workflow = (config as Record<string, unknown>).workflow as { rules?: readonly CiRule[] } | undefined;
  const kinds = new Set(rules.filter((rule) => rule.when !== "never" && scheduleOnly(rule)).map((rule) => /\$HARVEY_SCHEDULE_KIND == "([^"]+)"/.exec(rule.if ?? "")?.[1] ?? ""));
  const schedules = [...kinds].filter((kind) => {
    const vars: CiVars = { CI_PIPELINE_SOURCE: "schedule", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", CI_COMMIT_REF_PROTECTED: "true", ...(kind ? { HARVEY_SCHEDULE_KIND: kind } : {}) };
    return (!workflow?.rules || firstMatch(workflow.rules, vars) !== "never") && firstMatch(rules, vars) !== "never";
  }).sort();
  const admitted = startsWithoutSchedule || schedules.length > 0;
  return { automatic, ...(selector === undefined ? {} : { selector }), startsWithoutSchedule, schedules, admitted };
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
  if (!start.automatic && !saysOnDemand) {
    return `${venue.file} job ${venue.job} runs only on demand${start.selector ? ` (HARVEY_RUN_JOB=${start.selector})` : ""}, but its row says "${venue.when}". A manual job is a venue, not a cadence (#1416): the row must say "on demand".`;
  }
  const named = /HARVEY_RUN_JOB=([\w-]+)/.exec(venue.when)?.[1];
  if (named !== undefined && named !== start.selector) {
    return `${venue.file} job ${venue.job} is selected by HARVEY_RUN_JOB=${start.selector ?? "(none)"}, but its row tells a Maintainer HARVEY_RUN_JOB=${named}.`;
  }
  return undefined;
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
    if (/\s/.test(char)) {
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
  if (command.ambiguous) return false;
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
  if (tokens[0]?.value !== "pnpm") return false;
  if (tokens[1]?.value === gate.script) return true;
  if (tokens[1]?.value === "run" && tokens[2]?.value === gate.script) return true;
  return tokens[1]?.value === "exec"
    && tokens[2]?.value === "tsx"
    && tokens[3]?.value === `src/cli/${gate.id}.ts`;
}

/**
 * Whether one executed line runs `path` — as an unambiguous command naming it as a whole token. A
 * command under ci/gitlab/expect-failure.sh is a negative control that MUST fail, so it is not the
 * gate running; counting it would let a job that only runs the control read as a cadence.
 */
export function lineRunsPath(line: string, path: string): boolean {
  return shellCommands(line)?.some((command) => {
    const words = command.tokens.filter((token) => !token.assignment).map((token) => token.value);
    if (words[0] === "gate" && words.length > 2) words.splice(0, 2);
    return !command.ambiguous && words[0] !== "ci/gitlab/expect-failure.sh" && words.includes(path);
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
      } else if (!invokes(lines, gate)) {
        violations.push(
          `${gate.id}: declares cadence in ${gate.cadence.file} (${gate.cadence.job}) but no supported top-level shell command that job executes invokes src/cli/${gate.id}.ts — the cadence was removed, or never landed. Comments, echoes, longer command tokens, commands inside a compound and pipeline metadata do not prove execution (#1691/#1702/#2085).`,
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
