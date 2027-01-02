// GitLab #2595: the push-time gate list and its two decisions, read by src/cli/push-time-gates.ts (the
// light:push-gates job) and checked by src/push-time-gates.test.ts. The list itself lives in
// ci/gitlab/push-time-gates.json so the job, the sweep executor profile and the test read one file.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";

export interface GateFile {
  path: string;
  guards: string;
  absentBecause?: string;
}

export interface DigestConfig {
  command: string;
  pin: string;
  pinField: string;
  repin: string;
  skipOnlyWhenEveryChangedPathIsUnder: string[];
  skipOnlyWhenEveryChangedPathIsFile: string[];
}

export interface PushTimeGates {
  purpose: string;
  wholeTreeTestFiles: GateFile[];
  optionalTestFiles: GateFile[];
  effectivenessDigest: DigestConfig;
}

export const PUSH_TIME_GATES_FILE = "ci/gitlab/push-time-gates.json";

/**
 * The gate files `pnpm prepush` and the pre-push hook run by default: two of the three that failed in the
 * most hosted runs (operator choice 2026-12-26, GitLab #3779), and the four that most often failed after
 * a push among those the set left out (GitLab #4333). src/evidence-source-text.test.ts took about half of
 * the hook's time and is left to the hosted push-gates job and `--full` (operator decision 2027-01-01,
 * GitLab #4327). A subset of the list in PUSH_TIME_GATES_FILE, never a second list of gates:
 * src/prepush.test.ts holds each name to that file, and planChecks fails on one that is not in it.
 */
export const FAST_GATE_FILES: readonly string[] = [
  "src/secret-spawn-guard.test.ts",
  "src/recorded-reasons.test.ts",
  "src/vitest-timeout-budget.test.ts",
  "src/fs-walk.test.ts",
  "src/installed-lockfiles.test.ts",
  "src/heavy-test-plan.test.ts",
];

export function loadPushTimeGates(root: string): PushTimeGates {
  return JSON.parse(readFileSync(join(root, PUSH_TIME_GATES_FILE), "utf8")) as PushTimeGates;
}

interface FilePlan {
  /** Files the job runs, required ones first, in list order. */
  run: string[];
  /**
   * The files of `run` that the light suite leaves out because heavy-test-workloads.json registers them.
   * vitest.config.ts excludes those unless HARVEY_HEAVY_CLI_TESTS=1, so the job runs them in that mode:
   * without it a named file would match nothing.
   */
  heavy: string[];
  /** Optional files that are absent from this tree, each with the reason the list gives. */
  absentOptional: GateFile[];
}

/** Every problem that makes the list unusable: a required file missing, a duplicate, or nothing to run. */
export function planFiles(gates: PushTimeGates, root: string, heavyRegistry: readonly string[] = HEAVY_CLI_TESTS): { plan: FilePlan; problems: string[] } {
  const problems: string[] = [];
  const seen = new Set<string>();
  const run: string[] = [];
  for (const file of gates.wholeTreeTestFiles) {
    if (seen.has(file.path)) problems.push(`${file.path} is listed twice`);
    seen.add(file.path);
    if (!/^src\/[A-Za-z0-9_./-]+\.test\.ts$/.test(file.path)) problems.push(`${file.path} is not a src/**/*.test.ts path`);
    else if (!existsSync(join(root, file.path))) problems.push(`${file.path} is listed as required but does not exist; remove it from ${PUSH_TIME_GATES_FILE} in the change that deleted it`);
    else run.push(file.path);
  }
  const absentOptional: GateFile[] = [];
  for (const file of gates.optionalTestFiles) {
    if (seen.has(file.path)) problems.push(`${file.path} is listed twice`);
    seen.add(file.path);
    if (!file.absentBecause) problems.push(`${file.path} is optional but gives no absentBecause reason`);
    if (!/^src\/[A-Za-z0-9_./-]+\.test\.ts$/.test(file.path)) {
      problems.push(`${file.path} is not a src/**/*.test.ts path`);
      continue;
    }
    if (existsSync(join(root, file.path))) run.push(file.path);
    else absentOptional.push(file);
  }
  if (gates.wholeTreeTestFiles.length === 0) problems.push("the list names no whole-tree test file");
  if (run.length === 0) problems.push("no listed test file exists, so the job would run nothing");
  return { plan: { run, heavy: run.filter((path) => heavyRegistry.includes(path)), absentOptional }, problems };
}

type DigestDecision = { action: "run"; reason: string } | { action: "skip"; reason: string };

/**
 * Whether the full effectiveness digest build runs for a merge request. It skips only when the changed
 * paths are known and every one is outside anything the census could read; an empty or unknown change set
 * runs it. Anything unlisted runs it: the census reads sources, corpora, rules, package.json and workflow
 * files, so the allowlist names what it is known not to read instead of guessing what it reads.
 */
export function decideDigest(config: DigestConfig, changed: readonly string[] | undefined): DigestDecision {
  if (changed === undefined) return { action: "run", reason: "the changed paths are unknown (no merge-request diff base), so the digest is built" };
  const paths = changed.map((path) => path.trim()).filter((path) => path !== "");
  if (paths.length === 0) return { action: "run", reason: "the merge request diff lists no changed path, so the digest is built" };
  const outside = (path: string): boolean =>
    config.skipOnlyWhenEveryChangedPathIsUnder.some((dir) => path.startsWith(dir)) || config.skipOnlyWhenEveryChangedPathIsFile.includes(path);
  const reachable = paths.filter((path) => !outside(path));
  if (reachable.length > 0) {
    return { action: "run", reason: `${reachable.length} of ${paths.length} changed path(s) can move the inventory (first: ${reachable[0]})` };
  }
  return { action: "skip", reason: `all ${paths.length} changed path(s) are under ${config.skipOnlyWhenEveryChangedPathIsUnder.join(", ")} or are one of ${config.skipOnlyWhenEveryChangedPathIsFile.join(", ")}, none of which the census is known to read (reviewed list: ${PUSH_TIME_GATES_FILE})` };
}

interface DigestVerdict {
  ok: boolean;
  message: string;
}

/** Compares the sha256 of the census command's stdout with the pin, the way heavy effectiveness-delivery.test.ts does. */
export function checkDigest(config: DigestConfig, stdout: Buffer, pinJson: string): DigestVerdict {
  if (stdout.length === 0) return { ok: false, message: "the census command printed nothing, so there is no digest to compare" };
  const pinned = (JSON.parse(pinJson) as Record<string, unknown>)[config.pinField];
  if (typeof pinned !== "string" || !/^[0-9a-f]{64}$/.test(pinned)) return { ok: false, message: `${config.pin} has no ${config.pinField} sha256 hex digest` };
  const measured = createHash("sha256").update(stdout).digest("hex");
  if (measured === pinned) return { ok: true, message: `the inventory digest matches ${config.pin} (${measured})` };
  return {
    ok: false,
    message: `the inventory digest is ${measured} but ${config.pin} pins ${pinned}. A change in this merge request moved the effectiveness inventory (a registry, corpus id, producer, route or call edge) without re-pinning. Re-pin it in this merge request with \`${config.repin}\` and record the row-level diff in movedBy (GitLab #2610).`,
  };
}
