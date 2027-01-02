// Verification harness (design §2.1/§2.2/§2.4): the half of the verification contract that proves the
// CLIENT's own checks still pass. It reads a real checkout, discovers verify commands from its
// package.json(s) and its PR-triggered workflow run: steps (recording which came from where), runs a
// BASELINE on the pinned commit so pre-existing failures are never attributed to a fix, and assembles a
// VerificationEvidence whose `green` is DECIDED by computeGreen — no caller asserts it. Paired with the
// detector re-run (§2.3, src/fix/detector-rerun.ts): green needs both halves.

import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { checkoutClientCommit } from "../client-git.js";
import type { Leftover } from "../client-run-group.js";
import { clientSandbox, realOrSelf } from "../client-sandbox.js";
import { randomUUID } from "node:crypto";
import { readNamesSafe } from "../fs-walk.js";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parse } from "yaml";
import { classifySandboxedFailure, namedDenials, newDenialTag, watchSandboxDenials, type DenialObservation, type SandboxedFailureCause } from "../sandbox-denials.js";
import {
  computeGreen,
  DEFAULT_COMMAND_TIMEOUT_MS,
  runCommand,
  type CommandRun,
  type DetectorRun,
  type VerificationEvidence,
} from "./verify.js";
import { discoverVerifyCommands } from "./verify.js";
import { removeOrReport } from "../bounded-removal.js";

// A command to run, with where it came from (§2.1: "records which came from where"). `workspace` is
// the repo-relative dir it runs in ("" = root); a monorepo runs each affected workspace plus the root.
export interface DiscoveredCommand {
  command: string;
  workspace: string;
  source: string; // e.g. "package.json (root)", "package.json (apps/web)", "ci-workflow (ci.yml)"
  notRunnableLocally?: string; // explicit workflow semantics that require the Actions runtime
  discoveryFailure?: string; // fail-closed evidence when an admitted workflow cannot be inspected
}

/**
 * Runs one client command in `cwd`, inside the disposable checkout `runCopy` Harvey made (GitLab #2383); with
 * `observeDenials`, a sandboxed run also says what the sandbox denied it (GitLab #2454).
 */
type Runner = (command: string, cwd: string, runCopy: string, options?: RunOptions) => Promise<CommandRun>;
/** `scriptShell`: the shell npm and pnpm start the package script with, for a control run (controlRuns). */
interface RunOptions {
  observeDenials?: boolean;
  scriptShell?: string;
  /** pnpm's own install before a check (warmUp): made only under the sandbox that watches runs, else nothing runs. */
  warmUp?: boolean;
}
// 410-S1-1: the node_modules links Harvey made, by the checkout it made them in. A node_modules link in a checkout that
// is not here came with the client's commit, and runCommand refuses to run beside it.
const linkedByHarvey = new Map<string, string>();
// 410-S1-1 (round 2): checkouts Harvey made and linked nothing into, because the operator's node_modules is itself a
// link or leads out of the operator's checkout. The operator's working tree is client content too: a pulled commit can
// replace the installed folder with a link to anywhere. The client's commands are not run beside that.
const notLinked = new Map<string, string>();
const sandboxedRunner: Runner = async (command, cwd, runCopy, options) => {
  // 446-R2-1: with no sandbox there is nothing to classify and nothing to warm, and an install would run the client's code once more.
  if (options?.warmUp === true && clientSandbox().kind !== "seatbelt") return { command, cwd, exitCode: 0, durationMs: 0, outputTail: "" };
  const refused = notLinked.get(resolve(runCopy));
  if (refused !== undefined) return { command, cwd, exitCode: 1, durationMs: 0, outputTail: `[harvey] not run: ${refused}`, notRun: refused };
  const copy = { root: runCopy, linkedPackages: linkedByHarvey.get(resolve(runCopy)) };
  const shell = options?.scriptShell === undefined ? {} : { scriptShell: options.scriptShell };
  if (options?.observeDenials !== true || clientSandbox().kind !== "seatbelt") return runCommand(command, cwd, undefined, copy, shell);
  // GitLab #2454: the stream is attached before the command starts, and read once every report of the run has arrived.
  // 424-S1-3: a run that throws ends the watch too.
  const tag = newDenialTag();
  const watch = await watchSandboxDenials(tag, DEFAULT_COMMAND_TIMEOUT_MS);
  let run: CommandRun;
  try {
    run = await runCommand(command, cwd, undefined, copy, { denialMessage: tag.run, ...shell });
  } catch (error) {
    if (!("unobserved" in watch)) watch.cancel();
    throw error;
  }
  const denials = "unobserved" in watch ? watch : await watch.finish();
  return run.sandboxed ? { ...run, denials } : run;
};

const SANDBOX_LEVERS = "HARVEY_CLIENT_SANDBOX_LOOPBACK=1 opens the loopback interface for a suite that starts its own server; HARVEY_CLIENT_SANDBOX=unavailable runs the checks with no sandbox.";

/** The evidence line for a check that failed on the baseline inside the sandbox, by its cause (GitLab #2454). */
function sandboxBaselineNote(cause: SandboxedFailureCause | undefined): string {
  if (cause?.cause === "client-code") return `[harvey] this check failed on the baseline inside Harvey's sandbox, and ${cause.evidence}: the client's code already failed it, so it is not held against the fix.`;
  const why = cause === undefined
    ? "Harvey has no record of what the sandbox denied it"
    : cause.cause === "sandbox-denial"
      ? `${cause.runnerFailed ? "the same runner with a script that does nothing also failed inside the sandbox, which denied it" : "the sandbox denied it what a control run of the same runner with a script that does nothing was not denied"}: ${cause.denied.join("; ")}`
      : `Harvey has no deterministic signal of whether the sandbox caused the failure (${cause.reason})`;
  return `[harvey] this check failed on the baseline inside Harvey's sandbox, which gives the client's commands no network and no file outside the checkout, and ${why}. The check was not run on the fix and the fix is not reported verified. ${SANDBOX_LEVERS}`;
}

function readScripts(dir: string): Record<string, string> | undefined {
  const p = join(dir, "package.json");
  if (!existsSync(p)) return undefined;
  try {
    const parsed = JSON.parse(readFileSync(p, "utf8")) as { scripts?: Record<string, string> };
    return parsed.scripts ?? {};
  } catch {
    return undefined;
  }
}

export const cmdKey = (c: Pick<DiscoveredCommand, "command" | "workspace" | "notRunnableLocally" | "discoveryFailure">) =>
  `${c.workspace}\u0000${c.command}\u0000${c.notRunnableLocally ?? ""}\u0000${c.discoveryFailure ?? ""}`;

/**
 * A baseline result is a property of `(targetDir, baselineCommit, workspace, command)` and nothing
 * else — the run happens in a worktree cut at that commit, in that workspace, so two findings in one
 * batch that discover the same command get the same answer (#1529). The commit and the checkout are
 * in the key so a cache reused across batches, or across two engagements in one process, keeps each
 * target's baseline to its own target.
 *
 * It holds the IN-FLIGHT PROMISE, not the finished run (#1464). Once the ingest is async, two
 * components genuinely overlap, and a map of finished runs is only populated after the first one
 * returns — so a second worker entering the same window would find it empty and run the client's
 * own suite a second time, silently undoing #1529's saving.
 */
export type BaselineCache = Map<string, Promise<CommandRun>>;

export const baselineCacheKey = (targetDir: string, baselineCommit: string, c: Pick<DiscoveredCommand, "command" | "workspace">): string =>
  `${targetDir}\u0000${baselineCommit}\u0000${cmdKey(c)}`;

// Which runner the client's own scripts are meant to be invoked with, read off the committed
// lockfile. It matters: `pnpm run <script>` performs a deps-status check that fails in a repo whose
// lockfile it does not find, which would report every discovered command as broken for a reason that
// has nothing to do with any fix. npm is the fallback because it runs a script without one.
const LOCKFILE_RUNNERS: readonly (readonly [string, string])[] = [
  ["pnpm-lock.yaml", "pnpm"],
  ["yarn.lock", "yarn"],
  ["bun.lockb", "bun"],
  ["package-lock.json", "npm"],
];

export function detectRunner(targetDir: string): string {
  return LOCKFILE_RUNNERS.find(([file]) => existsSync(join(targetDir, file)))?.[1] ?? "npm";
}

// §2.1 step 1 + step 2. `affectedWorkspaces` are repo-relative dirs the fix touches (monorepo rule:
// per affected workspace plus the root). `ciSteps` are PR-triggered workflow run steps (extractCiRunSteps).
export function discoverClientCommands(
  targetDir: string,
  affectedWorkspaces: string[] = [],
  runner = "pnpm",
  ciSteps: DiscoveredCommand[] = [],
): DiscoveredCommand[] {
  const out: DiscoveredCommand[] = [];
  const seen = new Set<string>();
  const add = (command: string, workspace: string, source: string, notRunnableLocally?: string, discoveryFailure?: string) => {
    const c: DiscoveredCommand = {
      command,
      workspace,
      source,
      ...(notRunnableLocally ? { notRunnableLocally } : {}),
      ...(discoveryFailure ? { discoveryFailure } : {}),
    };
    if (seen.has(cmdKey(c))) return;
    seen.add(cmdKey(c));
    out.push(c);
  };
  for (const cmd of discoverVerifyCommands(readScripts(targetDir), runner)) add(cmd, "", "package.json (root)");
  for (const ws of affectedWorkspaces) {
    const scripts = readScripts(join(targetDir, ws));
    if (!scripts) continue;
    for (const cmd of discoverVerifyCommands(scripts, runner)) add(cmd, ws, `package.json (${ws})`);
  }
  for (const step of ciSteps) add(step.command, step.workspace, step.source, step.notRunnableLocally, step.discoveryFailure);
  return out;
}

// §2.1 step 2: PR-triggered workflow run: steps. Trigger admission stays a narrow textual check;
// admitted workflows are parsed as YAML so run blocks and their effective working-directory values
// remain attached to the same step instead of being reconstructed from unrelated lines.
export function isPullRequestTriggered(yaml: string): boolean {
  const lines = yaml.split("\n");
  const onIdx = lines.findIndex((l) => /^on:/.test(l));
  if (onIdx === -1) return false;
  // `on: [pull_request, push]` inline
  if (/^on:\s*\[.*pull_request.*\]/.test(lines[onIdx] as string)) return true;
  if (/^on:\s*pull_request\b/.test(lines[onIdx] as string)) return true;
  // block form: scan the indented lines under `on:` for a `pull_request:` (or `- pull_request`) key
  for (let i = onIdx + 1; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.trim() === "") continue;
    if (/^\S/.test(line)) break; // dedented back to a top-level key — end of the on: block
    if (/^\s+(-\s*)?pull_request\b/.test(line)) return true;
  }
  return false;
}

export function extractCiRunSteps(workflowsDir: string): DiscoveredCommand[] {
  if (!existsSync(workflowsDir)) return [];
  const steps: DiscoveredCommand[] = [];
  const seen = new Set<string>();
  for (const file of readNamesSafe(workflowsDir).filter((f) => /\.ya?ml$/.test(f))) {
    const yaml = readFileSync(join(workflowsDir, file), "utf8");
    if (!isPullRequestTriggered(yaml)) continue;
    for (const step of extractRunCommands(yaml, file)) {
      const key = cmdKey(step);
      if (seen.has(key)) continue;
      seen.add(key);
      steps.push(step);
    }
  }
  return steps;
}

interface WorkflowRunDefaults { "working-directory"?: unknown }
interface WorkflowJob {
  defaults?: { run?: WorkflowRunDefaults };
  steps?: unknown[];
}

function ownWorkingDirectory(value: unknown): { present: boolean; value?: unknown } {
  if (!value || typeof value !== "object" || !("working-directory" in value)) return { present: false };
  return { present: true, value: (value as WorkflowRunDefaults)["working-directory"] };
}

function resolveWorkingDirectory(value: unknown): Pick<DiscoveredCommand, "workspace" | "notRunnableLocally"> {
  if (typeof value !== "string") {
    return { workspace: "", notRunnableLocally: "non-string workflow working-directory requires GitHub Actions" };
  }
  const raw = value.trim();
  if (raw.includes("${{")) {
    return { workspace: "", notRunnableLocally: `dynamic workflow working-directory \`${raw}\` requires GitHub Actions` };
  }
  if (raw === "" || raw.startsWith("/") || /^[A-Za-z]:[\\/]/.test(raw) || raw.includes("\\")) {
    return { workspace: "", notRunnableLocally: `unsupported workflow working-directory \`${raw}\` requires GitHub Actions` };
  }
  const parts = raw.replace(/^\.\//, "").split("/");
  if (parts.some((part) => part === "..")) {
    return { workspace: "", notRunnableLocally: `escaping workflow working-directory \`${raw}\` requires GitHub Actions` };
  }
  const workspace = parts.filter((part) => part !== "" && part !== ".").join("/");
  return { workspace };
}

function extractRunCommands(yaml: string, file: string): DiscoveredCommand[] {
  let document: unknown;
  try {
    document = parse(yaml);
  } catch {
    return [{
      command: `workflow discovery failed: ${file}`,
      workspace: "",
      source: `ci-workflow (${file})`,
      discoveryFailure: "workflow YAML could not be parsed; CI commands were not discovered",
    }];
  }
  if (!document || typeof document !== "object") return [];
  const root = document as { defaults?: { run?: WorkflowRunDefaults }; jobs?: unknown };
  if (!root.jobs || typeof root.jobs !== "object" || Array.isArray(root.jobs)) return [];
  const workflowDefault = ownWorkingDirectory(root.defaults?.run);
  const commands: DiscoveredCommand[] = [];
  for (const rawJob of Object.values(root.jobs)) {
    if (!rawJob || typeof rawJob !== "object" || Array.isArray(rawJob)) continue;
    const job = rawJob as WorkflowJob;
    const jobDefault = ownWorkingDirectory(job.defaults?.run);
    if (!Array.isArray(job.steps)) continue;
    for (const rawStep of job.steps) {
      if (!rawStep || typeof rawStep !== "object" || Array.isArray(rawStep)) continue;
      const step = rawStep as Record<string, unknown>;
      if (typeof step.run !== "string" || step.run.trim() === "") continue;
      const stepDefault = ownWorkingDirectory(step);
      const effective = stepDefault.present ? stepDefault : jobDefault.present ? jobDefault : workflowDefault;
      const directory = effective.present ? resolveWorkingDirectory(effective.value) : { workspace: "" };
      commands.push({
        command: step.run.trim(),
        source: `ci-workflow (${file})`,
        ...directory,
      });
    }
  }
  return commands;
}

/** 511-R1-1: what `run` left, under the name of the run: only one run's result becomes the check's record. */
const leftBy = (name: string, run: CommandRun | undefined): Leftover[] => (run?.leftovers ?? []).map(({ end }) => ({ run: name, end }));
/** `run` as the check's record, with what every run made for the check left (`run`'s own among them). */
const withLeftovers = (run: CommandRun, leftovers: Leftover[]): CommandRun => (leftovers.length === 0 ? run : { ...run, leftovers });

// Baseline run on the pinned commit (§2.1 step 3), keyed so the fixed run can look each command up.
// Serial WITHIN one baseline root on purpose: these commands share a single worktree (and its linked
// node_modules), so overlapping them would have two builds writing the same caches. Cross-component
// overlap is the scheduler's job (§4 maxClientChecks), not this loop's.
// GitLab #2454: each run is watched for what the sandbox denies it, and a sandboxed failure is classified against control
// runs (classifySandboxedFailure), which share the root and so run in the same serial order.
export async function runBaseline(commands: DiscoveredCommand[], baselineRoot: string, run: Runner = sandboxedRunner): Promise<Map<string, CommandRun>> {
  const m = new Map<string, CommandRun>();
  // The checks share this root, and a caller can keep one check's result without another's (BaselineCache), so what an
  // earlier check left and Harvey could not end is carried into every later one.
  const stillRunning: Leftover[] = [];
  for (const c of commands) {
    if (c.discoveryFailure) continue;
    // GitLab #2489: pnpm's first run in a checkout without installed dependencies also runs its own install, which the
    // controls after the check would skip, so its denials would read as the check's. pnpm's install comes first (its
    // exit is dropped), so the install is done before the check, and the check's own first run is judged.
    const leftovers = leftBy("pnpm's install on the baseline", await warmUp(c, baselineRoot, run));
    const { denials, ...result } = await run(c.command, join(baselineRoot, c.workspace), baselineRoot, { observeDenials: true });
    leftovers.push(...leftBy("the baseline run", result));
    if (result.sandboxed && result.exitCode !== 0 && result.notRun === undefined) {
      const controls = denials === undefined ? undefined : await controlRuns(c, baselineRoot, run, leftovers);
      result.sandboxCause = denials === undefined
        ? { cause: "unknown", reason: "the run was not watched for what the sandbox denied it" }
        : typeof controls === "string" ? { cause: "unknown", reason: controls } : classifySandboxedFailure(denials, controls ?? [], realOrSelf(baselineRoot));
    }
    m.set(cmdKey(c), withLeftovers(result, [...stillRunning, ...leftovers]));
    stillRunning.push(...leftovers.filter(({ end }) => end.state === "not-stopped").map(({ end }) => ({ run: "an earlier check on the baseline", end })));
  }
  return m;
}

/**
 * The shell a control run's runner starts the package script with: it ignores the script, prints `proof` (424-R2-1: the
 * one-time sign that the runner used this shell and not the client's script) and starts a Node that does nothing.
 */
const controlShell = (proof: string): string => `#!/bin/sh\necho ${proof}\nexec node -e 0\n`;
const CONTROL_RUNS = 2;
// GitLab #2487: a package script a workflow step runs is the same script in the same checkout, so it has a control too.
const PACKAGE_SCRIPT = /^(?:(?:pnpm|npm|yarn) run [\w:.-]+|(?:pnpm|npm|yarn) test)$/;

/**
 * pnpm's own install, run before the check for the packages it installs; its exit is not read. 446-R2-1: it is the install
 * pnpm's first run would make (MEASURED 2026-12-04, pnpm 11.18.0: `pnpm install`, then `pnpm run test` prints no second
 * install, and the project's `prepare` ran once), started with the client's own shell, so the client's lifecycle scripts
 * run as they do on the check's first run in the fixed worktree. The runner makes it only where the sandbox watches runs.
 * 446-R3-1: the fixed run is preceded by it too (pnpm 10, or verifyDepsBeforeRun: false, does not install on its own first run).
 */
async function warmUp(c: DiscoveredCommand, root: string, run: Runner): Promise<CommandRun | undefined> {
  if (!c.command.startsWith("pnpm ") || !PACKAGE_SCRIPT.test(c.command)) return undefined;
  return run("pnpm install", join(root, c.workspace), root, { warmUp: true });
}

/**
 * Control runs for a check that failed inside the sandbox: the same command in the same checkout and folder, with the
 * runner told to start the package script with controlShell, so the runner's own denials (its configuration, its
 * lookups, starting a shell and Node) are drawn again and only the check's script differs. 424-S1-1: no file the client
 * committed is opened or changed (an earlier swap of the script in package.json wrote through a link the client
 * committed); the shell is a new file in Harvey's own clone root, created exclusively (an existing name or link is
 * refused) and removed afterwards. npm and pnpm read `script-shell` from the environment (MEASURED 2026-12-02 inside the
 * client profile: npm 11 and pnpm 11 ran the shell instead of the script; yarn 1.22 reads the same variable, MEASURED
 * 2026-12-04). A package script a workflow step runs has the same control (GitLab #2487). bun has no setting that names a
 * shell, and a yarn that does not read it (berry) fails the proof below, so a check they run has no control.
 *
 * 424-R2-1: a runner can still ignore `script-shell` and run the client's script: MEASURED by the round-2 review, pnpm
 * 11.1.3 did with `shellEmulator: true` in the client's pnpm-workspace.yaml (and used the shell again with
 * pnpm_config_shell_emulator=false, which sandboxedClientRun now sets). So each control prints a one-time proof from its
 * shell, and a control whose output lacks it ran something else: there is then no control, and the cause is unknown.
 * The proof is in no evidence: a control's output is read here and dropped. What a control left running is added to
 * `leftovers`, whatever the control showed.
 */
async function controlRuns(c: DiscoveredCommand, baselineRoot: string, run: Runner, leftovers: Leftover[]): Promise<{ exitCode: number; observation: DenialObservation }[] | string> {
  if (/^bun(?: |$)/.test(c.command)) return "the check is run by bun, which has no setting that names the shell it starts a package script with (only --shell=bun or --shell=system), so no control run of it exists to compare its denials with";
  if (!PACKAGE_SCRIPT.test(c.command)) return "the check is not an npm, pnpm or yarn package script, so no control run of its runner exists to compare its denials with";
  const controls: { exitCode: number; observation: DenialObservation }[] = [];
  for (let i = 0; i < CONTROL_RUNS; i++) {
    const proof = `harvey-control-${randomUUID()}`;
    const shell = join(baselineRoot, `.harvey-control-shell-${randomUUID()}`);
    try {
      writeFileSync(shell, controlShell(proof), { mode: 0o755, flag: "wx" });
    } catch {
      return "Harvey's control-run shell was not written into its clone";
    }
    try {
      const control = await run(c.command, join(baselineRoot, c.workspace), baselineRoot, { observeDenials: true, scriptShell: shell });
      leftovers.push(...leftBy("the control runs on the baseline", control));
      if (!control.outputTail.includes(proof)) {
        if (control.exitCode === 0) return "the runner did not start the package script with Harvey's control shell (a setting of the project's, such as pnpm's shellEmulator, can override it), so the control run ran something else and nothing compares the check's denials with a no-op";
        // GitLab #2491: a control that failed has not shown which: the runner can have failed before it started any script.
        const denied = control.denials === undefined ? [] : namedDenials(control.denials, realOrSelf(baselineRoot));
        return `the control run's output does not show that Harvey's control shell ran, either because the runner failed before it started the package script or because a setting of the project's (such as pnpm's shellEmulator) overrode the shell, so nothing compares the check's denials with a no-op${denied.length > 0 ? `; the control run was denied: ${denied.join(", ")}` : ""}`;
      }
      controls.push({ exitCode: control.exitCode, observation: control.denials ?? { unobserved: "the control run was not watched for what the sandbox denied it" } });
    } finally {
      rmSync(shell, { force: true });
    }
  }
  return controls;
}

// A freshly-cut worktree has no node_modules, so every discovered `pnpm run <script>` would fail
// there for a reason that has nothing to do with the fix. The baseline run would record the same
// failure and mark the check skipped — honest, but it would mean the client half never actually
// executes on any real Node repo. Linking the target checkout's installed tree in makes the
// commands genuinely runnable; when the target has no node_modules this is a silent no-op and the
// baseline mechanism handles the fallout, as designed.
export function linkNodeModules(fromDir: string, toDir: string): void {
  const src = join(fromDir, "node_modules");
  const dest = join(toDir, "node_modules");
  if (!existsSync(src) || existsSync(dest)) return;
  const installed = lstatSync(src);
  // GitLab #3324: `native`, since a committed node_modules link can be one Node's own resolver never returns from.
  const real = realpathSync.native(src);
  const checkout = realpathSync.native(fromDir);
  // 410-R3-1: only where the commands will run sandboxed. With no sandbox (a host without one, or the operator's
  // HARVEY_CLIENT_SANDBOX=unavailable) they already run with the operator's own file access, so refusing the link
  // contained nothing and only took away the green such a checkout gets on main.
  if (clientSandbox().kind !== "none" && (!installed.isDirectory() || !real.startsWith(`${checkout}/`))) {
    notLinked.set(resolve(toDir), "the client checkout's node_modules is a link, or leads outside the checkout, so Harvey did not open it to the client's sandboxed commands and did not run them; install the project's dependencies into a real node_modules folder in the checkout");
    return;
  }
  try {
    symlinkSync(src, dest, "dir");
    linkedByHarvey.set(resolve(toDir), real);
  } catch {
    // A read-only or cross-device destination just means the checks run without it; the baseline
    // comparison still keeps the resulting failures off the fix's record.
  }
}

// Run `fn` against a disposable checkout of `targetDir` pinned at `commit` — the §2.1 step-3 baseline
// root. It is a real checkout of the pinned commit, never the operator's working tree, so a dirty or
// moved-on client checkout never leaks into the baseline the fix is measured against. GitLab #2348: it is
// a clone Harvey makes (checkoutClientCommit), not a worktree of the client's repository, so none of the
// hooks, filters or includes of the client's configuration run and nothing is written into its repository.
export async function withBaselineWorktree<T>(targetDir: string, commit: string, fn: (root: string) => Promise<T>): Promise<T> {
  // GitLab #2506: the real path, recorded before any client command runs here; sandboxedClientRun refuses the run copy
  // once that path is no longer this folder.
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-baseline-")));
  try {
    await checkoutClientCommit(targetDir, root, commit);
    linkNodeModules(targetDir, root);
    return await fn(root);
  } finally {
    removeOrReport(root, "fix verification's baseline checkout");
  }
}

interface EvidenceInputs {
  findingId: string;
  baselineCommit: string;
  worktreeCommit: string;
  fixCommitDate?: string;
  fixCommitNotMade?: string;
  detectorBefore: DetectorRun;
  detectorAfter: DetectorRun; // from rerunDetector against the fixed worktree (§2.3)
  commands: DiscoveredCommand[];
  baseline: Map<string, CommandRun>; // runBaseline output
  needsCi?: (c: DiscoveredCommand) => boolean; // steps that can't run locally (§2.2) → skipped needs-ci
  newTestAdded?: string;
  attempts?: number;
}

// Run the discovered commands in the FIXED worktree and assemble the evidence. A command that failed on
// the baseline is recorded once as skipped:"pre-existing-failure-on-baseline" and never re-attributed to
// the fix; a needs-ci command is recorded skipped:"needs-ci" and not run locally. `green` is DECIDED by
// computeGreen — every output is already secrets-scrubbed by runCommand.
export async function buildVerificationEvidence(inputs: EvidenceInputs, fixedRoot: string, run: Runner = sandboxedRunner): Promise<VerificationEvidence> {
  const clientChecks: CommandRun[] = [];
  for (const c of inputs.commands) {
    const cwd = join(fixedRoot, c.workspace);
    if (c.discoveryFailure) {
      clientChecks.push({ command: c.command, cwd, exitCode: 1, durationMs: 0, outputTail: c.discoveryFailure });
      continue;
    }
    if (inputs.needsCi?.(c)) {
      clientChecks.push({
        command: c.command,
        cwd,
        exitCode: 0,
        durationMs: 0,
        outputTail: c.notRunnableLocally ?? "dynamic workflow command requires GitHub Actions",
        skipped: "needs-ci",
      });
      continue;
    }
    const baselineRun = inputs.baseline.get(cmdKey(c));
    if (baselineRun && baselineRun.exitCode !== 0) {
      // 410-R1-3: a baseline failure outside the sandbox is the client's own. GitLab #2454: so is one inside it that the
      // sandbox denied nothing a control run was not denied; any other sandboxed failure withholds green, naming why.
      if (baselineRun.notRun !== undefined) clientChecks.push({ ...baselineRun, cwd, skipped: "not-verified-in-sandbox" });
      else if (baselineRun.sandboxed) {
        const ownFailure = baselineRun.sandboxCause?.cause === "client-code";
        clientChecks.push({ ...baselineRun, cwd, skipped: ownFailure ? "pre-existing-failure-on-baseline" : "not-verified-in-sandbox", outputTail: `${baselineRun.outputTail}\n${sandboxBaselineNote(baselineRun.sandboxCause)}` });
      } else clientChecks.push({ ...baselineRun, cwd, skipped: "pre-existing-failure-on-baseline" });
      continue;
    }
    // 446-R3-1: the same install before the check as on the baseline, whichever pnpm decides to install on its own first run.
    const leftovers = [...(baselineRun?.leftovers ?? []), ...leftBy("pnpm's install on the fix", await warmUp(c, fixedRoot, run))];
    const ran = await run(c.command, cwd, fixedRoot);
    const fixedRun = withLeftovers(ran, [...leftovers, ...leftBy("the run on the fix", ran)]);
    clientChecks.push(fixedRun.notRun !== undefined ? { ...fixedRun, skipped: "not-verified-in-sandbox" } : fixedRun);
  }

  const evidence: Omit<VerificationEvidence, "green"> = {
    findingId: inputs.findingId,
    worktreeCommit: inputs.worktreeCommit,
    baselineCommit: inputs.baselineCommit,
    ...(inputs.fixCommitDate === undefined ? {} : { fixCommitDate: inputs.fixCommitDate }),
    ...(inputs.fixCommitNotMade === undefined ? {} : { fixCommitNotMade: inputs.fixCommitNotMade }),
    detectorBefore: inputs.detectorBefore,
    detectorAfter: inputs.detectorAfter,
    clientChecks,
    newTestAdded: inputs.newTestAdded,
    attempts: inputs.attempts ?? 1,
  };
  return { ...evidence, green: computeGreen(evidence) };
}
