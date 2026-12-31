// Verification contract: a fix is "verified" only if the client's own checks
// pass AND the detector that found the problem no longer fires — both actually
// executed, output captured. See docs/design/fix-implementation.md §2.
//
// The harness runs commands itself; a subagent *claiming* green is worth nothing.

import { spawn } from "node:child_process";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { clientChildEnv } from "../client-child-env.js";
import { type Leftover, ownRunGroup } from "../client-run-group.js";
import { ClientSandboxRefusal, clientSandbox, noteUnsandboxed, realOrSelf, sandboxedClientRun } from "../client-sandbox.js";
import type { DenialObservation, SandboxedFailureCause } from "../sandbox-denials.js";
import { assertNoSecretInArgv, SecretInArgvError } from "../secret-argv.js";
import { environmentCredentialValues, redactSecretsTail } from "../secret-redact.js";
import type { RegistrySnapshotFailureKind, SemgrepOutput } from "../scan/semgrep.js";

export interface CommandRun {
  command: string;
  cwd: string;
  exitCode: number;
  durationMs: number;
  outputTail: string; // last ~50 lines, secrets-scrubbed
  // "not-verified-in-sandbox" (GitLab #2383, 410-R1-3): Harvey's sandbox stood between the command and a verdict. It
  // was not started (`notRun`), or it failed on the baseline while sandboxed and the sandbox denied it something a
  // control run was not denied, or the cause is not known (`sandboxCause`, GitLab #2454). Unlike the other two kinds it
  // withholds green (computeGreen).
  skipped?: "needs-ci" | "pre-existing-failure-on-baseline" | "not-verified-in-sandbox";
  /** The command ran inside the client-code sandbox. */
  sandboxed?: true;
  /**
   * GitLab #2510: what became of the processes left running, absent when none were. In the evidence it covers every run
   * made for this check (src/fix/verify-harness.ts), each named, not only the one whose result the record holds.
   */
  leftovers?: Leftover[];
  /** Harvey did not start the command, and why. */
  notRun?: string;
  /** What the sandbox denied this run, when the caller watched it (verify-harness `observeDenials`); never in the evidence. */
  denials?: DenialObservation;
  /** GitLab #2454: why a sandboxed baseline run failed (runBaseline). */
  sandboxCause?: SandboxedFailureCause;
}

/**
 * The disposable checkout Harvey made that a client command runs in, and the node_modules folder Harvey linked into it:
 * its real path as resolved once, when Harvey checked it and made the link. It is never resolved again (410-S1-1 race):
 * the operator's folder can become a link to anywhere while a run is in progress.
 */
export interface RunCopy {
  root: string;
  linkedPackages?: string;
}

/** Why `runCopy`'s node_modules may not be opened to the client's command, or undefined when it may (410-S1-1). */
function foreignPackagesLink(runCopy: RunCopy): string | undefined {
  const link = join(runCopy.root, "node_modules");
  let linked = false;
  try {
    linked = lstatSync(link).isSymbolicLink();
  } catch {
    return undefined;
  }
  if (!linked || (runCopy.linkedPackages !== undefined && realOrSelf(link) === runCopy.linkedPackages)) return undefined;
  return "the checkout's node_modules does not lead to the folder Harvey checked and linked (the client committed a link of its own, or the installed folder changed during the run), which could lead the client's command anywhere on this machine, so the command was not run";
}

export interface DetectorRun {
  detectorId: string;
  fired: boolean;
  output: string;
  // §2.3 honesty: set when the detector for this finding could NOT be re-run (no resolver for its
  // taxonomy, the external engine wasn't available, …). An unrun detector is NOT a clean detector —
  // computeGreen treats a notRun `detectorAfter` as not-green, so a caller filling in `fired: false`
  // for something that never executed cannot manufacture a false green (the repo's signature defect).
  notRun?: string;
  // #1365: a registry-pack replay's binding — both states, the exact rule bytes and the semgrep that ran.
  receipt?: RegistryReplayReceipt;
}

// #1365: one replayed state. `native` is semgrep's own JSON envelope for that invocation, VERBATIM
// (results with their full `extra`, errors, paths) — not a projection: the run is one file under the
// snapshot's rules, so the envelope is already bounded by that file, and keeping it whole means no
// judgement about what to drop stands between the receipt and what semgrep said. It is `{}` only
// when semgrep printed no parseable envelope, which `status` then names. `hitLines` is derived from
// `native` for the replayed rule; `status` other than "scanned" means this side measured nothing
// usable, and the replay is notRun — but the side is still recorded, failed baseline included.
export type RegistryReplaySideStatus = "scanned" | "rule-not-in-snapshot" | RegistrySnapshotFailureKind;

export interface RegistryReplaySide {
  file: string;
  sha256: string; // the scanned file's bytes
  status: RegistryReplaySideStatus;
  failure?: string;
  hitLines: number[];
  native: SemgrepOutput;
}

export interface RegistryReplayReceipt {
  snapshotIdentity: string;
  semgrepVersion: string;
  before: RegistryReplaySide;
  after: RegistryReplaySide;
}

export interface VerificationEvidence {
  findingId: string;
  // GitLab #2442: the fix commit, the verified diff committed on the baseline in Harvey's clone (buildFixCommit), which
  // the live push rebuilds and pushes; the baseline itself when no fix commit was made (fixCommitNotMade says why).
  worktreeCommit: string;
  baselineCommit: string; // pinned engagement commit
  fixCommitDate?: string; // the fix commit's author and committer date, git's `<seconds> <offset>`; present exactly when there is one
  fixCommitNotMade?: string;
  detectorBefore: DetectorRun; // from the original scan (fired: true)
  detectorAfter: DetectorRun; // must be fired: false
  clientChecks: CommandRun[]; // every discovered command, run or explicitly skipped
  newTestAdded?: string; // path of regression test, if the plan called for one
  green: boolean;
  attempts: number;
}

// Redact anything that looks like a credential before output goes into evidence or a PR body. GitLab #2083: this
// was a second, private pattern list that missed most shapes the shared redactor hides (non-http userinfo, Stripe,
// Slack, PEM and PGP blocks, passwd/pwd). The shared one already holds every rule the private list had (the http
// userinfo and query rules, the GitHub, OpenAI-style, AWS and JWT tokens, the credential words), so nothing is kept
// here; src/fix/verify.test.ts fails if a credential pattern list reappears under src/fix/. The client's command no
// longer inherits this process's environment (GitLab #2350), but it can still print a value it read from a variable
// the operator passed through or from a file, such as an engagement cookie or a database password that matches no
// pattern: those values are hidden too, as a probe child's output is (src/audit-runners.ts, GitLab #1848).
// GitLab #2188: only the last 50 lines are kept, and redactSecretsTail reads a bounded window of a long capture.
function scrubbedTail(text: string, lines: number): string {
  return redactSecretsTail(text, lines, environmentCredentialValues(process.env));
}

// Discover the client's verify commands (§2.1 step 1). package.json scripts in
// preference order: verify > check/ci > the union of typecheck/tsc, lint, test.
// CI-only steps (from workflow parsing) are passed in already-resolved.
export function discoverVerifyCommands(
  scripts: Record<string, string> | undefined,
  runner = "pnpm",
  extraCiSteps: string[] = [],
): string[] {
  const has = (name: string) => scripts !== undefined && typeof scripts[name] === "string";
  const run = (name: string) => `${runner} run ${name}`;

  let commands: string[];
  if (has("verify")) commands = [run("verify")];
  else if (has("check")) commands = [run("check")];
  else if (has("ci")) commands = [run("ci")];
  else {
    commands = [];
    if (has("typecheck")) commands.push(run("typecheck"));
    else if (has("tsc")) commands.push(run("tsc"));
    if (has("lint")) commands.push(run("lint"));
    if (has("test")) commands.push(run("test"));
  }
  for (const step of extraCiSteps) if (!commands.includes(step)) commands.push(step);
  return commands;
}

// A client suite that never terminates would hang the whole ingest, so every run is bounded. A
// killed command reports a non-zero exit and says WHY in its own output tail — never a silent 0.
export const DEFAULT_COMMAND_TIMEOUT_MS = 15 * 60 * 1000;
const MAX_CAPTURED_BYTES = 32 * 1024 * 1024;

// How many client commands were ever spawned AT ONCE, measured at the spawn boundary rather than at
// the §4 semaphore. The two are different facts and read identically in an artifact: a worker can
// occupy the maxClientChecks gate while doing git work, so `peakClientChecks` can reach the cap with
// a spawnSync runner that never overlaps a single client suite (MEASURED 2026-07-31 — the six-
// component CLI test still reported peakClientChecks 2 with runCommand reverted to spawnSync). This
// counter is what goes red in that case.
let liveClientCommands = 0;
let peakClientCommands = 0;
export const observedClientCommandConcurrency = (): number => peakClientCommands;

// #1464: spawn, not spawnSync. This is the client's own suite — minutes of wall clock — and it is
// the scarce resource the §4 maxClientChecks semaphore bounds. A spawnSync here blocks the event
// loop for its whole duration, so two workers holding that semaphore could never actually overlap
// and the cap was enforced over a workload that was serial anyway.
// GitLab #2383: the command runs under the client-code sandbox where the host has one (src/client-sandbox.ts). It reads
// `cwd`, or the whole of `runCopy.root` when the caller names the disposable checkout Harvey made that holds `cwd`,
// and the one node_modules folder Harvey itself linked into that checkout (410-S1-1: never where a link the client
// committed leads); it writes only to its run folder and to the run copy. It has no network (410-S1-2): the loopback
// interface would reach every service this machine already runs, so a suite that starts its own server is verified
// only when the operator sets HARVEY_CLIENT_SANDBOX_LOOPBACK=1 for the run. A command Harvey does not start (the
// sandbox did not start on macOS, 410-S1-3, or a folder is not one it may open) comes back with `notRun`.
// GitLab #2454: `denialMessage` tags the sandbox's reports of this run (src/sandbox-denials.ts reads them), and
// `scriptShell` names the shell a control run's runner starts its script with (src/fix/verify-harness.ts controlRuns).
export function runCommand(command: string, cwd: string, timeoutMs = DEFAULT_COMMAND_TIMEOUT_MS, runCopy?: RunCopy, options: { denialMessage?: string; scriptShell?: string } = {}): Promise<CommandRun> {
  if (process.platform === "win32") {
    throw new SecretInArgvError("client verification: Windows command transport is unavailable; refusing to expose the program in shell argv (#1778).");
  }
  if (command.length === 0 || command.includes("\0")) {
    throw new SecretInArgvError("client verification: refusing an empty or NUL-bearing command before spawning (#1778).");
  }
  // Match Node's POSIX shell selection while inspecting the complete argv before it can spawn.
  // The opaque program can contain target workflow credentials. Keep stdin available to the suite;
  // commands inside that program still own their arguments, and CommandRun retains the program.
  const shell = process.platform === "android" ? "/system/bin/sh" : "/bin/sh";
  const shellArgs = ["-c", 'eval "$HARVEY_CLIENT_VERIFY_COMMAND"'];
  assertNoSecretInArgv("client verification", [shell, ...shellArgs], [command]);
  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "client verification");
  const notRun = (reason: string): Promise<CommandRun> => Promise.resolve({ command, cwd, exitCode: 1, durationMs: 0, outputTail: `[harvey] not run: ${reason}`, notRun: reason });
  const foreign = sandbox.kind === "seatbelt" && runCopy ? foreignPackagesLink(runCopy) : undefined;
  if (foreign) return notRun(foreign);
  const linkedPackages = runCopy?.linkedPackages !== undefined ? [runCopy.linkedPackages] : [];
  let sandboxed: ReturnType<typeof sandboxedClientRun>;
  try {
    sandboxed = sandboxedClientRun(sandbox, {
      checkout: runCopy?.root ?? cwd, checkoutIsRunCopy: runCopy !== undefined, network: process.env.HARVEY_CLIENT_SANDBOX_LOOPBACK === "1" ? "loopback" : "none",
      readTrees: linkedPackages, treeBounds: linkedPackages, ...(options.denialMessage === undefined ? {} : { denialMessage: options.denialMessage }),
      ...(options.scriptShell === undefined ? {} : { scriptShell: options.scriptShell }),
    }, shell, shellArgs);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return notRun(error.message);
    throw error;
  }
  const start = Date.now();
  liveClientCommands++;
  peakClientCommands = Math.max(peakClientCommands, liveClientCommands);
  return new Promise<CommandRun>((resolve) => {
    // GitLab #2510: the command leads a process group of its own, so that Harvey ends what it leaves running before the
    // run copy is touched again. A terminal's interrupt reaches Harvey's group only; when Harvey ends, however it ends,
    // the command's group is killed (ownRunGroup).
    // The timeout does not wait for `close`: a self-detaching descendant can leave the wrapper's
    // group while retaining its stdout/stderr fds, and `close` then waits until that descendant
    // exits. The timer below stops waiting, closes Harvey's pipe readers, and settles the evidence
    // row itself, settling the evidence at the timer boundary (#1797).
    const child = spawn(sandboxed.file, sandboxed.args, { cwd, env: clientChildEnv(process.env, { ...sandboxed.env, HARVEY_CLIENT_VERIFY_COMMAND: command }), detached: true });
    const group = ownRunGroup(child);
    let captured = "";
    let timedOut = false;
    let settled = false;
    // setEncoding, never `chunk.toString("utf8")` per chunk (#1759): that decodes THAT CHUNK in
    // isolation, so a multi-byte character straddling a chunk boundary decodes to U+FFFD on both
    // sides — real risk here, since a client's own CI output is exactly the kind of text this
    // captures. setEncoding installs a StringDecoder per stream that holds an incomplete trailing
    // sequence back until the next chunk completes it.
    const capture = (chunk: string) => {
      if (captured.length < MAX_CAPTURED_BYTES) captured += chunk;
    };
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", capture);
    child.stderr.on("data", capture);
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // The timeout result stays truthful: Harvey stops waiting even when the OS refuses the kill.
      }
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
      void finish(1);
    }, timeoutMs);
    const finish = async (exitCode: number): Promise<void> => {
      if (settled) return;
      settled = true;
      const durationMs = Date.now() - start;
      clearTimeout(timer);
      const end = await group.end();
      liveClientCommands--;
      sandboxed.cleanup();
      // Review 317-R1-4: scrubbed before the 50-line cut, so a private-key block whose BEGIN line falls above the cut is
      // still read as one; cut first, its body lines printed. GitLab #2188: scrubbing all of a 32 MiB capture took
      // seconds, so the window read starts where no credential can be split. GitLab #2250: Harvey's own timeout line holds
      // no client text and is added after the scrub, as the 50th line, so a tail withheld for the redaction budget or
      // hidden whole still says the command timed out, and a credential label ending the capture no longer takes it as its value.
      const outputTail = timedOut
        ? `${scrubbedTail(captured, 49)}\n[harvey] stopped waiting after ${timeoutMs}ms — command exceeded the client-check timeout`
        : scrubbedTail(captured, 50);
      resolve({ command, cwd, exitCode, durationMs, outputTail, ...(sandboxed.sandboxed ? { sandboxed: true as const } : {}), ...(end.state === "none" ? {} : { leftovers: [{ run: "this command", end }] }) });
    };
    child.on("error", (err) => {
      capture(err.message);
      void finish(1);
    });
    child.on("close", (code, signal) => void finish(code ?? (signal !== null ? 1 : 0)));
  });
}

/** Whether Harvey could not end every process the runs made for this check left. */
export function leftRunning(check: CommandRun): boolean {
  return check.leftovers?.some(({ end }) => end.state === "not-stopped") ?? false;
}

// The DETECTOR half of the §2 contract on its own: the finding's detector re-ran, and it is clean.
// Split out of computeGreen because a caller that scores only this half must SAY so rather than
// passing an empty clientChecks array and collecting a green it did not earn (see computeGreen).
export function detectorHalfClean(detectorAfter: DetectorRun): boolean {
  if (detectorAfter.notRun !== undefined) return false; // fail loud: an unrun detector is not clean
  return !detectorAfter.fired;
}

// A fix is green iff the detector no longer fires AND no client check newly
// fails. Skipped checks (needs-ci, pre-existing baseline failures) don't count
// against green — but they're always visible in the evidence (§2.2).
//
// #1272: an EMPTY clientChecks is not green. `[].every(...)` is vacuously true, so for as long as
// the only production assembler hardcoded `clientChecks: []` the client half of this decision did
// not merely go unrun — it silently PASSED, and a fix that broke the client's own suite could be
// reported verified. The contract says both halves must have actually executed; nothing discovered
// and nothing run is a reason to withhold green, not to grant it.
//
// GitLab #2510 (511-R1-1): a process Harvey could not end, whichever run of whichever check left it, may have run beside
// a check that decides this. On the fix it can change what a check reads; on the baseline it can make a check fail that
// is then excused as the client's own. So green is withheld.
export function computeGreen(ev: Pick<VerificationEvidence, "detectorAfter" | "clientChecks">): boolean {
  if (!detectorHalfClean(ev.detectorAfter)) return false;
  if (ev.clientChecks.length === 0) return false;
  // 410-R1-3: a check Harvey's sandbox stopped, or may have stopped, verified nothing. Counting it as a passing skip
  // reported a fix that broke the client's suite as green.
  if (ev.clientChecks.some((c) => c.skipped === "not-verified-in-sandbox")) return false;
  if (ev.clientChecks.some(leftRunning)) return false;
  return ev.clientChecks.every((c) => c.skipped !== undefined || c.exitCode === 0);
}
