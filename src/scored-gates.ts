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
// FALSIFIER: test -d .github/workflows || exit 127; grep -rq 'validate-connected\.ts' .github/workflows/ && exit 0 || exit 1
// TOUCHES: src/cli/validate-connected.ts targets/calibration/supabase/config.toml .github/workflows

// The falsifier watches the VENUE, not the fixture, deliberately. Two different fixes clear this
// blocker — commit the two Edge Function directories, or pin the CLI — and a falsifier keyed to
// either one would keep reporting "still blocked" after the other landed. What makes the reason
// stale is a workflow invoking the gate, whichever way that became possible; this is the same shape
// as validate-secbench's retired falsifier, which is what retired that row.

// REASON: validate-semantic scores the paid LLM pass against recorded M1.pass.json artifacts, so no cadence can produce its input — the pass itself is an interactive skill run, and the gate exits 1 when nothing is scored
// KIND: empirical
// PROVENANCE: MEASURED 2026-07-31 — `pnpm exec tsx src/cli/validate-semantic.ts --artifacts-dir <empty>` exits 1 with every corpus target NOT SCORED; `git ls-files | grep M1.pass.json` is still empty. The staleness half is no longer outstanding: semantic-freshness.yml alarms daily when the recorded number ages past the 30-day window (#1270), which bounds the gap without closing it.
// FALSIFIER: test -d .github/workflows || exit 127; grep -rq -- '--artifacts-dir' .github/workflows/ && grep -rq 'validate-semantic\.ts' .github/workflows/ && exit 0 || exit 1
// TOUCHES: src/cli/validate-semantic.ts .github/workflows
//
// The falsifier deliberately requires BOTH the scorer's own file AND an --artifacts-dir: the
// staleness alarm shipped in the same directory under a name containing `validate-semantic` as a
// substring, and a bare `grep -rq validate-semantic` would have read that alarm as the scoring
// cadence it is explicitly NOT — a reason retiring itself on the arrival of its own consolation
// prize.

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
  | { readonly kind: "none"; readonly issue: number; readonly alarmedBy?: { readonly file: string; readonly when: string } };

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
    // moves it is OSV's advisory database, which no diff in this repo touches.
    cadence: { kind: "workflow", file: ".github/workflows/secbench.yml", job: "secbench-recall", when: "monthly (1st, 05:07 UTC) + workflow_dispatch" },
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
    // miss on our own fixtures is not.
    cadence: { kind: "workflow", file: ".github/workflows/free-recall.yml", job: "free-recall", when: "monthly (2nd, 05:13 UTC) + workflow_dispatch" },
  },
  {
    id: "validate-connected",
    script: "validate:connected",
    measures: "live-tier corpus recall against a running Supabase stack (local / connected / hosted venues)",
    // #1491, still open. Its reason is a REASON block in this file's header, carrying the falsifier
    // that retires it; that block changed KIND on 2026-07-31, so read it rather than this line.
    cadence: { kind: "none", issue: 1491 },
  },
  {
    id: "validate-semantic",
    script: "validate:semantic",
    measures: "M1 semantic (paid LLM) recall against the recorded-pass answer key",
    // The SCORE still has no cadence — its input is an interactive LLM pass, and the recorded claim
    // about that, with its falsifier, is in this file's header. What #1270 shipped is the fallback:
    // a daily job that fails loud when the recorded number ages out of the 30-day pass-artifact
    // window, so the tier no longer goes dark unannounced.
    cadence: {
      kind: "none",
      issue: 1270,
      alarmedBy: { file: ".github/workflows/semantic-freshness.yml", when: "daily 09:07 UTC + workflow_dispatch" },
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
    cadence: { kind: "workflow", file: ".github/workflows/genai-census.yml", job: "genai-census", when: "monthly (3rd, 05:19 UTC) + workflow_dispatch + PR on the corpus/classifier" },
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
  /** Workflow path → file text, for every `.github/workflows/*.yml`. */
  readonly workflows: Readonly<Record<string, string>>;
  /** Test files actually eligible for Vitest's default light-suite discovery. */
  readonly lightTests: readonly string[];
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
    } else if (!(gate.cadence.issue > 0)) {
      violations.push(`${gate.id}: has no cadence and names no tracking issue. An undisclosed gap never appears in a tally.`);
    } else if (gate.cadence.alarmedBy && inputs.workflows[gate.cadence.alarmedBy.file] === undefined) {
      // Same failing direction the `workflow` cadence has: a substitute alarm that stopped existing
      // is worse than none, because the row still reads as watched.
      violations.push(`${gate.id}: names ${gate.cadence.alarmedBy.file} as its staleness alarm, and that workflow does not exist.`);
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
      return `${cadence.file} — ${cadence.job} (${cadence.when})`;
    case "none":
      return cadence.alarmedBy
        ? `NO CADENCE for the score — runs only by hand (#${cadence.issue}); its STALENESS is alarmed by ${cadence.alarmedBy.file} (${cadence.alarmedBy.when})`
        : `NO CADENCE — runs only by hand, tracked by #${cadence.issue}`;
  }
}
