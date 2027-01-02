// GitLab #3779: what `pnpm prepush` runs before a push, and the installer of the git pre-push hook that runs it.
// The hosted push-gates job stays the gate of record; this finds the same failures before a CI run is spent.
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { readNamesSafe } from "./fs-walk.js";
import { FAST_GATE_FILES, loadPushTimeGates, planFiles, PUSH_TIME_GATES_FILE } from "./push-time-gates.js";

interface Ran {
  status: number;
  output: string;
}
export type Run = (argv: readonly string[], cwd: string, env: NodeJS.ProcessEnv) => Ran;

export const runCommand: Run = (argv, cwd, env) => {
  const [command, ...args] = argv;
  const result = spawnSync(command!, args, { cwd, env, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const failure = result.error ? `${command} did not run: ${result.error.message}\n` : result.signal ? `${command} was killed by ${result.signal}\n` : "";
  return { status: result.status ?? 1, output: `${result.stdout ?? ""}${result.stderr ?? ""}${failure}` };
};

const git = (run: Run, cwd: string, env: NodeJS.ProcessEnv, ...args: string[]): Ran => run(["git", ...args], cwd, env);

interface Check {
  name: string;
  argv: string[];
  env?: NodeJS.ProcessEnv;
  fix: (output: string) => string[];
}

// `pnpm prepush` runs at macOS background priority (tools/local-yield.mjs), where this file's slowest tests came near
// or passed the 30 s per-test budget (GitLab #4033). Only `--full` runs the file here (GitLab #4327). 60 s is vitest's worker RPC window (vitest.config.ts), so a
// larger figure would give these synchronous tests nothing more. Hosted runs keep 30 s.
const TEST_TIMEOUT_MS: Readonly<Record<string, number>> = { "src/evidence-source-text.test.ts": 60_000 };

// A heavy-registered file matches no test unless the variable is set, so the printed command sets it.
const testFix = (file: string, heavy: boolean) => (): string[] => [`read the failing assertion, fix the change, then re-run: ${heavy ? "HARVEY_HEAVY_CLI_TESTS=1 " : ""}pnpm test:file ${file} (this file guards: see ${PUSH_TIME_GATES_FILE})`];

function censusFix(output: string): string[] {
  const acks = output.split("\n").map((line) => line.trim()).filter((line) => line.startsWith("Census-Ack:"));
  if (acks.length === 0) return ["read the census message above"];
  return ["read each row, then put these lines in the FINAL paragraph of a commit message on this branch:", ...acks];
}

interface Selection {
  /** Every gate file and the effectiveness digest, not the fast set alone. */
  full?: boolean;
  heavyRegistry?: readonly string[];
  fast?: readonly string[];
}

/** The checks in the order they run. `problems` are faults in the gate list; `leftOut` is what only --full runs. */
export function planChecks(root: string, base: string | undefined, { full = false, heavyRegistry, fast = FAST_GATE_FILES }: Selection = {}): { checks: Check[]; problems: string[]; leftOut: string[] } {
  const gates = loadPushTimeGates(root);
  const { plan, problems } = planFiles(gates, root, heavyRegistry);
  for (const path of fast) if (!plan.run.includes(path)) problems.push(`${path} is in the fast set (FAST_GATE_FILES, src/push-time-gates.ts) but the gate list does not run it`);
  const heavy = new Set(plan.heavy);
  const files = full ? plan.run : fast.filter((path) => plan.run.includes(path));
  const leftOut = full ? [] : [`${plan.run.length - files.length} other gate file(s)`, "the effectiveness digest"];
  const test = (path: string): Check => ({
    name: path,
    argv: ["pnpm", "exec", "vitest", "run", path, ...(TEST_TIMEOUT_MS[path] === undefined ? [] : [`--testTimeout=${TEST_TIMEOUT_MS[path]}`])],
    ...(heavy.has(path) ? { env: { HARVEY_HEAVY_CLI_TESTS: "1" } } : {}),
    fix: testFix(path, heavy.has(path)),
  });
  const digest: Check = {
    name: "effectiveness digest",
    argv: ["bash", "ci/gitlab/effectiveness-digest-gate.sh"],
    // Without a base the script builds the digest, which is the safe direction.
    ...(base === undefined ? {} : { env: { CI_MERGE_REQUEST_DIFF_BASE_SHA: base } }),
    fix: () => [`if the inventory moved, re-pin it with \`${gates.effectivenessDigest.repin}\` and record the row-level diff in movedBy`],
  };
  // GitLab#4064: reads GitLab only when the commits not yet on origin write new replay-case text.
  const withheld: Check = {
    name: "withheld replay-case text",
    argv: ["tools/harvey-tsx", "src/cli/review-replay.ts", "--withheld-pushed", "HEAD"],
    fix: () => ["take the refused reference, and what the text says about it, out of src/review-replay-cases.json and out of every unpushed commit (amend or rebase)"],
  };
  const checks: Check[] = [
    withheld,
    ...files.filter((path) => !heavy.has(path)).map(test),
    ...files.filter((path) => heavy.has(path)).map(test),
    ...(full ? [digest] : []),
    // With CI set and no pipeline the census finds no comparison base and fails, as in a shell that
    // exports it. Empty, it resolves the base as a local run does (the merge base with origin/main).
    { name: "environment census", argv: ["pnpm", "validate:env-census"], env: { CI: "" }, fix: censusFix },
    { name: "knip", argv: ["pnpm", "knip"], fix: () => ["remove the unused file, export or dependency knip names above"] },
  ];
  return { checks, problems, leftOut };
}

const TAIL_LINES = 40;

/** Runs every check, whatever failed before it, and returns the exit status: 1 when anything failed. */
export function prepush(root: string, env: NodeJS.ProcessEnv, log: (line: string) => void, { run = runCommand, ...selection }: Selection & { run?: Run } = {}): number {
  const base = git(run, root, env, "merge-base", "origin/main", "HEAD");
  const { checks, problems, leftOut } = planChecks(root, base.status === 0 ? base.output.trim() : undefined, selection);
  if (leftOut.length > 0) log(`prepush: fast set. Not run here: ${leftOut.join(" and ")}. Hosted push-gates and push-digest run them; \`pnpm prepush --full\` runs them here.`);
  const failed: string[] = [];
  for (const problem of problems) {
    failed.push("gate list");
    log(`FAIL gate list: ${problem}`);
    log(`  fix: correct ${PUSH_TIME_GATES_FILE}`);
  }
  const logs = join(root, ".harvey-verify", "prepush");
  mkdirSync(logs, { recursive: true });
  for (const check of checks) {
    const started = Date.now();
    const ran = run(check.argv, root, { ...env, ...check.env });
    const took = `${Math.round((Date.now() - started) / 1000)}s`;
    if (ran.status === 0) {
      log(`PASS ${check.name} (${took})`);
      continue;
    }
    failed.push(check.name);
    const file = join(logs, `${check.name.replace(/[^A-Za-z0-9.]+/g, "-")}.log`);
    writeFileSync(file, ran.output);
    for (const line of ran.output.trimEnd().split("\n").slice(-TAIL_LINES)) log(`  | ${line}`);
    log(`FAIL ${check.name} (${took}, exit ${ran.status}; full output: ${file})`);
    for (const line of check.fix(ran.output)) log(`  fix: ${line}`);
  }
  log(failed.length === 0 ? `prepush: all ${checks.length} checks passed.` : `prepush: ${failed.length} failed: ${failed.join(", ")}.`);
  return failed.length === 0 ? 0 : 1;
}

// The hooks directory lives in the git common directory, not in the working tree: a hooksPath inside the
// tree would run every hook file a checked-out branch adds, including on checkout. Only this pre-push
// runs, and it hands over to the tracked hook of the worktree being pushed from.
const SHIM = `#!/bin/sh
# Installed by \`pnpm prepush:install\` (GitLab#3779).
hook="$(git rev-parse --show-toplevel)/tools/git-hooks/pre-push"
if [ ! -x "$hook" ]; then
  echo "pre-push: this checkout has no tools/git-hooks/pre-push, so nothing was checked locally; the hosted push-gates job still runs." >&2
  exit 0
fi
exec "$hook" "$@"
`;

/** Points core.hooksPath of this clone (shared by its worktrees) at the shim. Never replaces hooks it did not install. */
export function installHook(cwd: string, env: NodeJS.ProcessEnv, log: (line: string) => void, run: Run = runCommand): number {
  const common = git(run, cwd, env, "rev-parse", "--path-format=absolute", "--git-common-dir");
  if (common.status !== 0) {
    log(`prepush install: not a git checkout: ${common.output.trim()}`);
    return 1;
  }
  const commonDir = common.output.trim();
  const hooks = join(commonDir, "harvey-hooks");
  const current = git(run, cwd, env, "config", "--get", "core.hooksPath");
  // `config --get` exits 1 for an unset key; anything else is a read that failed, not an absent value.
  if (current.status !== 0 && current.status !== 1) {
    log(`prepush install: could not read core.hooksPath (exit ${current.status}): ${current.output.trim()}`);
    return 1;
  }
  const value = current.status === 0 ? current.output.replace(/\n$/, "") : undefined;
  if (value !== undefined && resolve(cwd, value) !== hooks) {
    log(`prepush install: refused. core.hooksPath is already "${value}", and replacing it would stop those hooks. Nothing changed. To switch, remove it yourself (git config --unset core.hooksPath, with --global if it is set there) and run this again, or call tools/git-hooks/pre-push from your own pre-push hook.`);
    return 1;
  }
  if (value === undefined) {
    const own = readNamesSafe(join(commonDir, "hooks")).filter((name) => !name.endsWith(".sample"));
    if (own.length > 0) {
      log(`prepush install: refused. ${join(commonDir, "hooks")} holds ${own.join(", ")}, which setting core.hooksPath would stop. Nothing changed.`);
      return 1;
    }
  }
  const shim = join(hooks, "pre-push");
  let installed: boolean;
  try {
    installed = value !== undefined && existsSync(shim) && readFileSync(shim, "utf8") === SHIM;
    mkdirSync(hooks, { recursive: true });
    writeFileSync(shim, SHIM);
    chmodSync(shim, 0o755);
  } catch (error) {
    // A read-only or protected git directory: a reason and a status, like the refusals above.
    log(`prepush install: could not write the hook in ${hooks}: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
  if (value === undefined) {
    const set = git(run, cwd, env, "config", "--local", "core.hooksPath", hooks);
    if (set.status !== 0) {
      log(`prepush install: could not set core.hooksPath: ${set.output.trim()}`);
      return 1;
    }
  }
  log(installed ? `prepush install: already installed (${hooks}).` : `prepush install: installed; core.hooksPath is ${hooks}. Every worktree of this clone now runs the checks before a push.`);
  return 0;
}
