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
// run in actually invokes it. Delete the calibration step from ci.yml and `pnpm verify` goes red, so
// a cadence removed later fails loud instead of going unremarked the way its absence did.
//
// DISCOVERY-BACKED, not merely enumerated (the #1330 shape): every `src/cli/validate-*.ts` must be
// classified — as a SCORED gate with a cadence, or in NOT_SCORED with the reason it produces no
// score. A new validate-* CLI fails loud rather than joining the repo unexamined. Both directions
// are checked, so a stale registry row fails too.
//
// SCOPE OF THIS GATE, stated so its own silence is not read as coverage. It checks that the venue
// INVOKES the gate — the workflow text names the CLI, or the `verify` chain runs its script. It does
// not check that the invocation is reached: a step behind a false `if:`, or a job whose `needs`
// never resolves, still satisfies it. What it removes is the state #1288 found — a gate wired to
// nothing at all — not every way a wired gate can fail to run.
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

// REASON: validate-connected has no CI cadence because `supabase start` in targets/calibration cannot come up under a current Supabase CLI — config.toml declares [functions.admin-refund] and [functions.user-profile] and neither directory exists in git, so the CLI aborts before the stack the gate scores against exists
// KIND: empirical
// PROVENANCE: MEASURED 2026-07-31 — the step ran in ci.yml heavy-cli shard 2 on feature/sweep-ci-1333 and died with `failed to read file: open targets/calibration/supabase/functions/admin-refund/index.ts: no such file or directory`. `git ls-files targets/calibration/supabase/functions` lists only send-billing-email, send-email, send-email-safe, send-welcome-email. The 2.102.0 CLI on the authoring machine tolerates the declaration, which is why the same step passed locally; supabase/setup-cli@v1 at `version: latest` does not. The GATE itself is not the blocker — it scored 16 of 20 live rows on 2026-07-28 against a stack stood up by hand.
// FALSIFIER: test -f .gitlab-ci.yml || exit 127; git grep -qE 'validate-connected\.ts|validate:connected' -- .gitlab-ci.yml 'ci/gitlab/*.sh'
// TOUCHES: src/cli/validate-connected.ts targets/calibration/supabase/config.toml .gitlab-ci.yml ci/gitlab

// The falsifier watches the VENUE, not the fixture, deliberately. Two different fixes clear this
// blocker — commit the two Edge Function directories, or pin the CLI — and a falsifier keyed to
// either one would keep reporting "still blocked" after the other landed. What makes the reason
// stale is a job invoking the gate, whichever way that became possible; this is the same shape as
// validate-secbench's retired falsifier, which is what retired that row.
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
import { readNamesSafe, readRecursiveSafe } from "./fs-walk.js";

/** Where a gate runs, and the evidence that proves it still does. */
export type Cadence =
  /** Rides inside the required `verify` context and every local `pnpm verify`. */
  | { readonly kind: "verify" }
  /**
   * A named workflow invokes the CLI. Checked against that file's text. `when` is written out
   * rather than assumed: the first three rows all ran on "every PR + daily schedule" and
   * describeCadence hardcoded that phrase, so the monthly SecBench row would have been reported as
   * running daily on every PR — a wrong cadence printed by the gate whose whole job is cadences.
   *
   * #1420: `file`, `job` and `when` describe the GitHub workflow, which no longer executes.
   * `gitlabJob` is the `.gitlab-ci.yml` job that runs the gate now; the check resolves the pair
   * through ci/gitlab/migration-map.json and prints how that job actually starts.
   */
  | { readonly kind: "workflow"; readonly file: string; readonly job: string; readonly when: string; readonly gitlabJob: string }
  /**
   * No cadence. Carries the issue tracking it; the reason lives in this file's header.
   *
   * `alarmedBy` is the second-best outcome for a gate whose input is produced outside anything a
   * schedule drives: a workflow that does not RUN the gate, but watches whether its recorded number
   * has aged out of the window that makes it evidence (#1270). Naming it is the point — "no cadence"
   * and "no cadence and nothing watching" are different facts and used to print identically.
   */
  | { readonly kind: "none"; readonly issue: number; readonly alarmedBy?: { readonly file: string; readonly when: string; readonly gitlabJob: string } };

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
      file: ".github/workflows/ci.yml",
      job: "heavy-cli planned calibration slot",
      when: "mapped/shared-runtime PRs that launch heavy-cli + merge queue/main/daily schedule",
      gitlabJob: "heavy:calibration-and-recall",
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
    // Runs the real mechanical scan, so it needs the binaries only heavy-cli installs. The planner
    // spreads it away from calibration when multiple runners exist and co-locates it when one does.
    cadence: {
      kind: "workflow",
      file: ".github/workflows/ci.yml",
      job: "heavy-cli planned source-recall slot",
      when: "mapped/shared-runtime PRs that launch heavy-cli + merge queue/main/daily schedule",
      gitlabJob: "heavy:calibration-and-recall",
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
      alarmedBy: { file: ".github/workflows/semantic-freshness.yml", when: "daily 09:07 UTC + workflow_dispatch", gitlabJob: "manual:semantic-freshness" },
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

/** One `ci/gitlab/migration-map.json` row: what the active forge runs in place of a GitHub workflow. */
interface ForgeRow {
  readonly status: string;
  readonly replacementJobs: readonly string[];
}

/** How a `.gitlab-ci.yml` job starts: on every MR/default-branch pipeline, or only when selected. */
interface ForgeJob {
  readonly automatic: boolean;
  /** The `HARVEY_RUN_JOB` value a web/API pipeline must carry to start it, when it has one. */
  readonly selector?: string;
}

/**
 * #1420 — the GitHub account is suspended, so `.github/workflows/` executes nothing. A workflow file
 * still invoking a gate proves only that its text was not edited; whether the gate runs anywhere is
 * answered by the migration map and the jobs `.gitlab-ci.yml` actually defines.
 */
export interface ForgeVenues {
  /** Legacy workflow path → its migration-map row. */
  readonly migration: Readonly<Record<string, ForgeRow>>;
  /** `.gitlab-ci.yml` job name → how it starts. */
  readonly jobs: Readonly<Record<string, ForgeJob>>;
}

export interface GateInputs {
  /** Discovered ids from discoverValidateClis. */
  readonly discovered: readonly string[];
  /** package.json `scripts`. */
  readonly scripts: Readonly<Record<string, string>>;
  /** Workflow path → file text, for every `.github/workflows/*.yml`. */
  readonly workflows: Readonly<Record<string, string>>;
  /** Test files actually eligible for Vitest's default light-suite discovery. */
  readonly lightTests: readonly string[];
  readonly forge: ForgeVenues;
}

/** A legacy GitHub workflow venue and the GitLab job declared to run the same gate in its place. */
interface LegacyVenue {
  readonly file: string;
  readonly gitlabJob: string;
}

/**
 * Why a declared `.github/workflows/*` venue does not execute on the active forge, or undefined when
 * its migration-map row is live and lists the declared GitLab job, and `.gitlab-ci.yml` defines it.
 *
 * STATED BOUND: this proves the replacement job EXISTS, not that its script invokes the gate. The
 * script half is pinned job by job in ci/gitlab/validate-migration.mjs, which `ci:migration-contract`
 * runs on every pipeline, and the scored-source receipts assert at run time that each gate executed.
 */
export function forgeVenueProblem(venue: LegacyVenue, forge: ForgeVenues): string | undefined {
  const row = forge.migration[venue.file];
  if (!row) return `${venue.file} has no row in ci/gitlab/migration-map.json, so whether anything runs it on the active forge is unknown. An unmapped venue is not a passing one.`;
  if (row.status === "blocked" || row.replacementJobs.length === 0) {
    return `${venue.file} cannot execute on the active forge: ci/gitlab/migration-map.json records it ${row.status} with ${row.replacementJobs.length} replacement job(s). A dead venue is no cadence; declare kind "none" with a recorded REASON, or restore a GitLab job (#1420).`;
  }
  if (!row.replacementJobs.includes(venue.gitlabJob)) {
    return `${venue.file} names GitLab job ${venue.gitlabJob}, which its migration-map row does not list (${row.replacementJobs.join(", ")}).`;
  }
  if (!forge.jobs[venue.gitlabJob]) return `${venue.file} names GitLab job ${venue.gitlabJob}, which .gitlab-ci.yml does not define.`;
  return undefined;
}

/** How the active forge runs a legacy venue, in a reader's words. */
function describeForgeVenue(venue: LegacyVenue, forge: ForgeVenues): string {
  const problem = forgeVenueProblem(venue, forge);
  if (problem) return `GitLab: DOES NOT RUN — ${problem.replace(/\.$/, "")}`;
  const job = forge.jobs[venue.gitlabJob]!;
  return job.automatic
    ? `GitLab ${venue.gitlabJob} (every MR + default-branch pipeline)`
    : `GitLab ${venue.gitlabJob} (ON DEMAND ONLY — a Maintainer starts a web or API pipeline${job.selector ? ` with HARVEY_RUN_JOB=${job.selector}` : ""}; no automatic pipeline runs it)`;
}

/** Whether the GitLab job running a live legacy venue starts only when a person selects it. */
export function forgeVenueOnDemand(venue: LegacyVenue, forge: ForgeVenues): boolean {
  return !forgeVenueProblem(venue, forge) && !forge.jobs[venue.gitlabJob]!.automatic;
}

const EXECUTABLE_KEYS = new Set(["run", "uses"]);

function collectExecutable(node: unknown, out: string[], underWith: boolean): void {
  if (typeof node === "string") {
    if (underWith) out.push(node);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectExecutable(item, out, underWith);
    return;
  }
  if (node === null || typeof node !== "object") return;
  for (const [key, value] of Object.entries(node)) {
    if (EXECUTABLE_KEYS.has(key) && typeof value === "string") out.push(value);
    else collectExecutable(value, out, underWith || key === "with");
  }
}

function collectRunScripts(doc: unknown): string[] {
  if (doc === null || typeof doc !== "object") return [];
  const jobs = (doc as { readonly jobs?: unknown }).jobs;
  if (jobs === null || typeof jobs !== "object" || Array.isArray(jobs)) return [];
  const out: string[] = [];
  for (const job of Object.values(jobs)) {
    if (job === null || typeof job !== "object" || Array.isArray(job)) continue;
    const steps = (job as { readonly steps?: unknown }).steps;
    if (!Array.isArray(steps)) continue;
    for (const step of steps) {
      if (step === null || typeof step !== "object" || Array.isArray(step)) continue;
      const run = (step as { readonly run?: unknown }).run;
      if (typeof run === "string") out.push(run);
    }
  }
  return out;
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

function workflowRunScripts(yml: string): string[] | undefined {
  let doc: unknown;
  try {
    doc = parse(yml);
  } catch {
    return undefined;
  }
  return collectRunScripts(doc);
}

/**
 * The parts of a workflow that can actually EXECUTE: every `run:` and `uses:` value anywhere in the
 * document, plus the `with:` inputs handed to a `uses:`. `undefined` when the YAML will not parse —
 * an unreadable workflow must fail loud at the caller, never fall back to a text match.
 *
 * Two false passes it removes, both MEASURED on real files rather than imagined:
 *   • #1691, 2026-07-31 — a workflow naming `src/cli/<gate>.ts` ONLY in its PR `paths:` trigger
 *     filter satisfied the cadence check. A path filter says which diffs START the job, never that
 *     the job runs the tool. (The old fix stripped `paths:` blocks by indentation; a `paths:` entry
 *     is not a `run:` value, so this subsumes it.)
 *   • #1702, 2026-07-31 — a bare `#` COMMENT mention satisfied it too, and every gate step in this
 *     repo's workflows carries a long explanatory comment above it. Deleting the `run:` line while
 *     leaving the comment kept both cadence checks green while the gate stopped running. A step
 *     `name:` had the same effect.
 *
 * STATED BOUND: it reads the workflow file only. A gate invoked from inside a composite action
 * (`uses: ./.github/actions/...`) is not visible here — none is today, and the `uses:` value itself
 * is collected, so such a cadence would fail rather than pass silently.
 */
export function executableWorkflowText(yml: string): string | undefined {
  let doc: unknown;
  try {
    doc = parse(yml);
  } catch {
    return undefined;
  }
  const out: string[] = [];
  collectExecutable(doc, out, false);
  return out.join("\n");
}

/**
 * Whether the workflow invokes the gate — by CLI path, or through the package script, which is how
 * secbench.yml and free-recall.yml do it.
 */
function invokes(yml: string, gate: ScoredGate): boolean | undefined {
  const runs = workflowRunScripts(yml);
  if (runs === undefined) return undefined;
  return runs.some((script) => shellCommands(script)?.some((command) => commandInvokesGate(command, gate)) === true);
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
      const text = inputs.workflows[gate.cadence.file];
      if (text === undefined) {
        violations.push(`${gate.id}: declares cadence in ${gate.cadence.file}, which does not exist.`);
      } else {
        const reached = invokes(text, gate);
        if (reached === undefined) {
          violations.push(`${gate.id}: ${gate.cadence.file} does not parse as YAML, so whether it invokes src/cli/${gate.id}.ts cannot be read. An unreadable venue is not a passing one.`);
        } else if (!reached) {
          violations.push(
            `${gate.id}: declares cadence in ${gate.cadence.file} (${gate.cadence.job}) but no supported shell command in a \`run:\` step invokes src/cli/${gate.id}.ts — the cadence was removed, or never landed. Comments, echoes, longer command tokens and workflow metadata do not prove execution (#1691/#1702/#2085).`,
          );
        }
      }
      // #1420: a workflow file that still names the gate proves nothing once its forge stopped
      // executing it. GATE PASS is withheld while the declared venue has no live GitLab job.
      const dead = forgeVenueProblem(gate.cadence, inputs.forge);
      if (dead) violations.push(`${gate.id}: ${dead}`);
    } else if (!(gate.cadence.issue > 0)) {
      violations.push(`${gate.id}: has no cadence and names no tracking issue. An undisclosed gap never appears in a tally.`);
    } else if (gate.cadence.alarmedBy && inputs.workflows[gate.cadence.alarmedBy.file] === undefined) {
      // Same failing direction the `workflow` cadence has: a substitute alarm that stopped existing
      // is worse than none, because the row still reads as watched.
      violations.push(`${gate.id}: names ${gate.cadence.alarmedBy.file} as its staleness alarm, and that workflow does not exist.`);
    } else if (gate.cadence.alarmedBy) {
      const dead = forgeVenueProblem(gate.cadence.alarmedBy, inputs.forge);
      if (dead) violations.push(`${gate.id}: its staleness alarm ${dead}`);
    }
  }

  return violations;
}

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// #1483 — lives here rather than in validate-scored-gates.ts, where it used to. That CLI runs its
// gate and can `process.exit(1)` at module load, so importing it to reach this loader made one
// gate able to abort another; src/scan/calibration.ts now needs the same venues.
export function loadGateInputs(root = REPO_ROOT): GateInputs {
  const workflowDir = join(root, ".github", "workflows");
  const workflows: Record<string, string> = {};
  for (const f of readNamesSafe(workflowDir).filter((f) => f.endsWith(".yml"))) {
    workflows[`.github/workflows/${f}`] = readFileSync(join(workflowDir, f), "utf8");
  }
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { scripts?: Record<string, string> };
  const heavy = new Set<string>(HEAVY_CLI_TESTS);
  return {
    discovered: discoverValidateClis(join(root, "src", "cli")),
    scripts: pkg.scripts ?? {},
    workflows,
    forge: loadForgeVenues(root),
    lightTests: readRecursiveSafe(join(root, "src"))
      .filter((path) => /\.(?:test|spec)\.(?:ts|tsx|mts|cts)$/.test(path))
      .map((path) => `src/${path}`)
      .filter((path) => !heavy.has(path))
      .sort(),
  };
}

interface CiJob {
  readonly extends?: string | readonly string[];
  readonly rules?: readonly { readonly if?: string; readonly when?: string }[];
}

/**
 * How each `.gitlab-ci.yml` job starts. AUTOMATIC means a rule admits merge-request or default-branch
 * pipelines with no manual step and no `HARVEY_RUN_JOB` selector; everything else is on demand.
 * Throws when either source is missing or unreadable: an absent register must never read as an
 * empty one, which would turn every venue into "unmapped" for the wrong reason.
 */
function loadForgeVenues(root: string): ForgeVenues {
  const map = JSON.parse(readFileSync(join(root, "ci", "gitlab", "migration-map.json"), "utf8")) as { workflows: { source: string; status: string; replacementJobs: string[] }[] };
  const migration = Object.fromEntries(map.workflows.map((row) => [row.source, { status: row.status, replacementJobs: row.replacementJobs }]));
  const config = parse(readFileSync(join(root, ".gitlab-ci.yml"), "utf8")) as Record<string, CiJob>;
  const rulesOf = (job: CiJob): readonly { if?: string; when?: string }[] => {
    if (job.rules) return job.rules;
    const parents = job.extends === undefined ? [] : typeof job.extends === "string" ? [job.extends] : job.extends;
    return parents.flatMap((parent) => (config[parent] ? rulesOf(config[parent]) : []));
  };
  const jobs: Record<string, ForgeJob> = {};
  for (const [name, job] of Object.entries(config)) {
    if (name.startsWith(".") || ["workflow", "stages", "variables", "default"].includes(name) || job === null || typeof job !== "object") continue;
    const rules = rulesOf(job);
    const selector = rules.map((rule) => /\$HARVEY_RUN_JOB == "([^"]+)"/.exec(rule.if ?? "")?.[1]).find((value) => value !== undefined);
    const automatic = rules.some((rule) => rule.when !== "never" && rule.when !== "manual"
      && /merge_request_event|\$CI_COMMIT_BRANCH == \$CI_DEFAULT_BRANCH/.test(rule.if ?? "")
      && !/HARVEY_RUN_JOB|HARVEY_DEPLOY|HARVEY_SCHEDULE_KIND/.test(rule.if ?? ""));
    jobs[name] = selector === undefined ? { automatic } : { automatic, selector };
  }
  return { migration, jobs };
}

/**
 * `forge` resolves a legacy GitHub venue to what runs it on GitLab. Without it the description is
 * the GitHub-era text alone, labelled as such so it is never read as the current cadence.
 */
export function describeCadence(cadence: Cadence, forge?: ForgeVenues): string {
  switch (cadence.kind) {
    case "verify":
      return "pnpm verify (required context, every PR + every local push)";
    case "workflow":
      return forge
        ? `${describeForgeVenue(cadence, forge)}; formerly ${cadence.file} — ${cadence.job} (${cadence.when})`
        : `${cadence.file} — ${cadence.job} (GitHub-era cadence: ${cadence.when}; GitLab job ${cadence.gitlabJob})`;
    case "none": {
      if (!cadence.alarmedBy) return `NO CADENCE — runs only by hand, tracked by #${cadence.issue}`;
      const alarm = forge
        ? describeForgeVenue(cadence.alarmedBy, forge)
        : `${cadence.alarmedBy.file} (GitHub-era cadence: ${cadence.alarmedBy.when}; GitLab job ${cadence.alarmedBy.gitlabJob})`;
      return `NO CADENCE for the score — runs only by hand (#${cadence.issue}); its STALENESS check: ${alarm}`;
    }
  }
}
