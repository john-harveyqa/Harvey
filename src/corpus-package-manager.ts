import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, constants, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { clientSandbox, noteUnsandboxed, sandboxedClientRun } from "./client-sandbox.js";
import { DEFAULT_TERMINATION_GRACE_MS, boundChildTermination, describeTermination } from "./bounded-child-termination.js";
import type { PackageManager } from "./package-manager.js";
import { removeOrReport } from "./bounded-removal.js";

export interface InstallInvocation {
  bin: string;
  /** Selector arguments precede the manager's arguments but are not forwarded to the manager. */
  launcherArgs?: string[];
  args: string[];
  cwd: string;
  /**
   * GitLab #2449: the clone Harvey made that the install may write, under the client-code sandbox (default `cwd`; a
   * workspace member's tool install runs in the member and writes the clone's root).
   */
  root?: string;
  /** GitLab #2449: further folders Harvey made for this install that it may write under the sandbox: its package store. */
  writeTrees?: string[];
  env: NodeJS.ProcessEnv;
  /** Test and bounded diagnostic override; production stages retain their established limits. */
  timeoutMs?: number;
  /** Test override of the SIGTERM->SIGKILL / exit->abandon-stdio grace (#1366); production uses DEFAULT_TERMINATION_GRACE_MS. */
  terminationGraceMs?: number;
}

export interface SelectedPackageManager {
  launcher: string;
  launcherRealpath: string;
  launcherSha256: string;
  /** The manager entry point actually executed, after Corepack/native-pnpm selection. */
  executable: string;
  executableSha256: string;
  nodeExecutable: string;
  nodeVersion: string;
  version: string;
}

export interface DependencyPreparationStage {
  stage: "version-probe" | "offline" | "frozen" | "legacy" | "tool-install";
  outcome: "completed" | "failed";
  exitCode: number | null;
  signal?: string;
  command: string[];
  selected?: SelectedPackageManager;
  reason?: string;
}

export function matchesSelectedPackageManager(actual: SelectedPackageManager | undefined, expected: SelectedPackageManager | undefined): boolean {
  const fields = ["executable", "executableSha256", "nodeExecutable", "nodeVersion", "version"] as const;
  return actual !== undefined && expected !== undefined && fields.every((field) => actual[field] === expected[field]);
}

// A target-cwd --version is installation SETUP: Corepack and native pnpm may provision a manager
// before forwarding it. Observe the final argv at process exit (Corepack rewrites argv before
// runMain); a pnpm selector's child exits before its launcher. Only manager processes handling
// this exact command are candidates, so an npm lifecycle child is not mistaken for the installer.
const MANAGER_TRACE = String.raw`
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const destination = process.env.HARVEY_MANAGER_TRACE;
process.on("exit", () => {
  try {
    const executable = fs.realpathSync.native(process.argv[1]);
    let dir = path.dirname(executable);
    for (;;) {
      const manifest = path.join(dir, "package.json");
      if (fs.existsSync(manifest)) {
        const pkg = JSON.parse(fs.readFileSync(manifest, "utf8"));
        if (["npm", "pnpm", "yarn"].includes(pkg.name)) {
          fs.appendFileSync(destination, JSON.stringify({
            manager: pkg.name, version: pkg.version, executable,
            executableSha256: crypto.createHash("sha256").update(fs.readFileSync(executable)).digest("hex"),
            nodeExecutable: fs.realpathSync.native(process.execPath), nodeVersion: process.version, args: process.argv.slice(2),
          }) + "\n");
          break;
        }
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch { /* Missing observation is rejected by the parent, never inferred as success. */ }
});
`;

function resolveLauncher(bin: string, cwd: string, environment: NodeJS.ProcessEnv): string {
  const candidates = isAbsolute(bin) || bin.includes("/")
    ? [resolve(cwd, bin)]
    : (environment.PATH ?? "").split(delimiter).map((dir) => resolve(cwd, dir, bin));
  for (const candidate of candidates) {
    try {
      accessSync(candidate, constants.X_OK);
      return candidate;
    } catch { /* Continue PATH resolution without invoking a shell or a selector. */ }
  }
  throw new Error(`${bin} executable was not found in the install PATH`);
}

function failureReason(error: unknown): string {
  const e = error as { code?: number | string; message?: string; stdout?: Buffer | string; stderr?: Buffer | string; termination?: string };
  // pnpm writes its concrete ERR_PNPM_* errors to stdout; retaining only stderr loses the cause.
  const output = [e.stdout?.toString(), e.stderr?.toString()].filter(Boolean).join("\n").trim();
  const interruption = e.code === "ENOBUFS" || e.code === "ETIMEDOUT" ? `${e.code}: ${e.message}` : undefined;
  if (interruption) {
    const prefix = [interruption, e.termination].filter(Boolean).join("; ").slice(0, 6000);
    const remaining = 6000 - prefix.length - 1;
    return prefix + (output && remaining > 0 ? `\n${output.slice(-remaining)}` : "");
  }
  return [output.slice(-6000) || e.message || String(error), e.termination].filter(Boolean).join("; ");
}

export async function observePackageManager(
  manager: PackageManager,
  stage: DependencyPreparationStage["stage"],
  invocation: InstallInvocation,
  boundSelection?: SelectedPackageManager,
): Promise<DependencyPreparationStage> {
  const scratch = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-manager-observation-")));
  const trace = join(scratch, "trace.jsonl");
  const preload = join(scratch, "observe.cjs");
  const result: DependencyPreparationStage = { stage, outcome: "failed", exitCode: null, command: [invocation.bin, ...(invocation.launcherArgs ?? []), ...invocation.args] };
  let cleanupRun = (): void => {};
  try {
    // Run the target-selected entry point directly after setup. Native pnpm otherwise provisions
    // a second manager inside --store-dir, mixing selector state into the portable content store.
    // This binds the target's observed choice; it does not impose a version on other targets.
    const launcher = resolveLauncher(boundSelection?.nodeExecutable ?? invocation.bin, invocation.cwd, invocation.env);
    const args = boundSelection
      ? [boundSelection.executable, ...invocation.args]
      : [...(invocation.launcherArgs ?? []), ...invocation.args];
    const launcherRealpath = realpathSync.native(launcher);
    const launcherSha256 = createHash("sha256").update(readFileSync(launcherRealpath)).digest("hex");
    result.command = [launcher, ...args];
    writeFileSync(preload, MANAGER_TRACE);
    writeFileSync(trace, "");
    // GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03): where this host has a sandbox the manager and the
    // target's lifecycle scripts run inside the client-code sandbox, with the registry network: they write only the clone
    // Harvey made, the preparation's private package store and this observation's folder, and corepack's manager cache is
    // read-only, so a manager it has not already downloaded is not provisioned and the stage fails with its reason.
    const sandbox = clientSandbox();
    noteUnsandboxed(sandbox, "the corpus package manager");
    const launch = sandboxedClientRun(sandbox, { checkout: sandbox.kind === "none" ? invocation.cwd : realpathSync.native(invocation.root ?? invocation.cwd), checkoutIsRunCopy: true, network: "registry", writeTrees: [scratch, ...(invocation.writeTrees ?? [])], parent: invocation.env }, launcher, args);
    cleanupRun = launch.cleanup;
    let stdout = "";
    let terminationNote: string | undefined;
    try {
      stdout = await new Promise<string>((resolveRun, rejectRun) => {
        let stdinFailure: Error | undefined;
        let limitFailure: NodeJS.ErrnoException | undefined;
        let deadline: NodeJS.Timeout | undefined;
        const timeoutMs = invocation.timeoutMs ?? (stage === "version-probe" ? 120_000 : 600_000);
        if (!Number.isInteger(timeoutMs) || timeoutMs < 0) throw new RangeError("package-manager timeoutMs must be a nonnegative integer");
        const graceMs = invocation.terminationGraceMs ?? DEFAULT_TERMINATION_GRACE_MS;
        const maxBuffer = 16 * 1024 * 1024;
        let remaining = maxBuffer;
        const retained = { stdout: 0, stderr: 0 };
        const child = execFile(launch.file, launch.args, {
          cwd: invocation.cwd,
          // GitLab #2350: an install runs the target's lifecycle scripts, so the caller's environment is cut to the
          // client-child allowlist, which holds every name preparationEnvironment hands its installs. That bounded,
          // receipt-bound environment carries no HARVEY_CLIENT_ENV_PASSTHROUGH list, so the operator's lever does not
          // apply to corpus installs, by design.
          env: clientChildEnv(invocation.env, { ...launch.env, NODE_OPTIONS: `--require ${JSON.stringify(preload)}`, HARVEY_MANAGER_TRACE: trace }),
          encoding: "buffer",
          maxBuffer,
          windowsHide: true,
        }, (error, childStdout, childStderr) => {
          clearTimeout(deadline);
          terminationNote = describeTermination(termination.receipt, graceMs);
          const stdout = childStdout.subarray(0, retained.stdout);
          const stderr = childStderr.subarray(0, retained.stderr);
          const failure = limitFailure ?? error ?? stdinFailure;
          if (failure) {
            rejectRun(Object.assign(failure, { status: child.exitCode !== null && child.exitCode >= 0 ? child.exitCode : null, signal: child.signalCode ?? undefined, stdout, stderr, termination: terminationNote }));
            return;
          }
          resolveRun(stdout.toString("utf8"));
        });
        // #1366: every kill below goes through this so a child that ignores SIGTERM is SIGKILLed
        // after `graceMs`, and a child whose descendant keeps the pipes open no longer holds `close`
        // (and therefore this promise) open past `graceMs` after its exit.
        const termination = boundChildTermination(child, graceMs);
        // execFile budgets each stream separately; the native synchronous contract used one
        // combined byte budget. Record its interruption even if a SIGTERM handler exits zero.
        for (const name of ["stdout", "stderr"] as const) {
          child[name]?.on("data", (chunk: Buffer) => {
            const accepted = Math.min(remaining, chunk.length);
            retained[name] += accepted;
            remaining -= accepted;
            if (accepted < chunk.length) {
              limitFailure ??= Object.assign(new Error("package-manager output exceeded the combined 16 MiB limit"), { code: "ENOBUFS" });
              child.stdout?.destroy();
              child.stderr?.destroy();
              termination.terminate("SIGTERM");
            }
          });
        }
        if (timeoutMs > 0) deadline = setTimeout(() => {
          limitFailure ??= Object.assign(new Error(`package-manager exceeded its ${timeoutMs}ms deadline`), { code: "ETIMEDOUT" });
          termination.terminate("SIGTERM");
        }, timeoutMs);
        const stdin = child.stdin;
        if (!stdin) {
          stdinFailure = new Error("package-manager child stdin pipe was unavailable");
          termination.terminate();
          return;
        }
        stdin.on("error", (error: NodeJS.ErrnoException) => {
          // A fast-exiting child may close its reader before the parent's EOF arrives.
          if (error.code === "EPIPE" || error.code === "ERR_STREAM_DESTROYED") return;
          stdinFailure = error;
          termination.terminate();
        });
        try {
          // execFile defaults to a writable pipe. The previous synchronous invocation supplied
          // no input, so preserve that EOF contract for managers that wait for stdin to close.
          stdin.end();
        } catch (error) {
          stdinFailure = error instanceof Error ? error : new Error(String(error));
          termination.terminate();
        }
      });
      result.exitCode = 0;
      result.outcome = "completed";
      // A zero exit with abandoned stdio is still disclosed: the output the identity check and any
      // error text rest on may be a prefix of what the child wrote.
      if (terminationNote) result.reason = terminationNote;
    } catch (error) {
      const failure = error as { status?: number | null; code?: number | string; signal?: string };
      result.exitCode = failure.status ?? (typeof failure.code === "number" ? failure.code : null);
      result.signal = failure.signal;
      result.reason = failureReason(error);
    }
    const observations = readFileSync(trace, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as {
      manager: string; args: string[]; executable: string; executableSha256: string; nodeExecutable: string; nodeVersion: string; version: string;
    });
    const selected = observations.find((row) => row.manager === manager && JSON.stringify(row.args) === JSON.stringify(invocation.args));
    if (selected) {
      result.selected = {
        launcher, launcherRealpath, launcherSha256,
        executable: selected.executable, executableSha256: selected.executableSha256,
        nodeExecutable: selected.nodeExecutable, nodeVersion: selected.nodeVersion, version: selected.version,
      };
    }
    const identityFailure = !selected
      ? `the selected ${manager} executable/version could not be observed after selector provisioning`
      : stage === "version-probe" && result.outcome === "completed" && stdout.trim() !== selected.version
        ? `version-probe output ${JSON.stringify(stdout.trim())} disagrees with the executed ${manager}@${selected.version}`
        : undefined;
    if (identityFailure) {
      result.outcome = "failed";
      result.reason = [result.reason, identityFailure].filter(Boolean).join("; ");
    }
  } catch (error) {
    result.outcome = "failed";
    result.reason = [result.reason, failureReason(error)].filter(Boolean).join("; ");
  } finally {
    cleanupRun();
    removeOrReport(scratch, "the corpus package manager's observation folder");
  }
  return result;
}

export async function selectPackageManager(
  manager: PackageManager,
  cwd: string,
  env: NodeJS.ProcessEnv,
  requestedVersion?: string,
  source: "target-declaration" | "operator-policy" = "target-declaration",
): Promise<DependencyPreparationStage[]> {
  const invocation = { bin: manager, args: ["--version"], cwd, env };
  // A validated corpus policy selects an exact pnpm without changing either original lock or
  // inventing a packageManager field. Its caller separately rejects a mismatched observation.
  if (source === "operator-policy" && manager === "pnpm" && requestedVersion && /^\d+\.\d+\.\d+$/.test(requestedVersion)) {
    return [await observePackageManager(manager, "version-probe", {
      ...invocation, bin: "corepack", launcherArgs: [`pnpm@${requestedVersion}`],
    })];
  }
  const native = await observePackageManager(manager, "version-probe", invocation);
  const stages = [native];
  // npm shipped with Node ignores packageManager. Corepack's explicit npm launcher supports
  // the target's exact declaration without installing a global npm or rewriting its manifest.
  // Keep native pnpm/Yarn selection and failed/unobserved setup fail-closed. A successful
  // exact native npm remains usable even when Corepack or its registry is unavailable.
  if (manager === "npm" && requestedVersion && native.outcome === "completed"
    && native.selected && native.selected.version !== requestedVersion.split("+")[0]) {
    stages.push(await observePackageManager(manager, "version-probe", {
      ...invocation, bin: "corepack", launcherArgs: [`npm@${requestedVersion}`],
    }));
  }
  return stages;
}

// The manager's name and version stand apart from its paths: the client report withholds every machine path
// (src/machine-paths.ts), and a row that named the manager only by its entry point lost both (GitLab #3814).
export function describePreparationStages(manager: PackageManager, stages: readonly DependencyPreparationStage[]): string {
  return stages.map((entry) => {
    const identity = entry.selected
      ? `${manager}@${entry.selected.version} (executable ${entry.selected.executable}, launcher ${entry.selected.launcherRealpath})`
      : `${manager} (selected identity unobserved, command ${entry.command[0]})`;
    return `${entry.stage} ${entry.outcome}, exit ${entry.exitCode ?? "unknown"}${entry.signal ? `, signal ${entry.signal}` : ""}: ${identity}${entry.reason ? `; ${entry.reason}` : ""}`;
  }).join("\n");
}
