// Generated verification artifacts (GitLab #1688). None of these is committed: they are written by
// `pnpm verify` into an ignored directory, uploaded as the pipeline's job artifacts, and compared
// against the tree under test rather than against a recorded copy. A committed, whole-tree derived
// file is a merge input, and two merge requests that regenerate one conflict on it even when their
// real changes share no file (MEASURED 2026-10-31: !124, !126, !129 and !130 each dropped and
// regenerated both files after an unrelated merge; see docs/design/generated-verification-artifacts.md).
import { readFileSync } from "node:fs";

export const VERIFY_ARTIFACT_DIR = ".harvey-verify";

/** The environment-dependency census of the tree under test (src/cli/environment-dependency-census.ts --check). */
export const CENSUS_INVENTORY_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-inventory.json`;
/** The census generated at the comparison base, written before the working tree is generated (one live inventory at a time). */
export const CENSUS_BASE_INVENTORY_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-inventory.base.json`;
/** Census rows and venues that differ from the comparison base, one problem line each, for review. */
export const CENSUS_DIFF_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-census-diff.txt`;
/** The light-suite dependency manifest: traced by the full run, fetched by selecting runs (src/cli/test-deps.ts). */
export const TEST_DEPS_MANIFEST_PATH = `${VERIFY_ARTIFACT_DIR}/test-deps-manifest.json`;

const FULL_SHA = /^[0-9a-f]{40}$/;

/**
 * What a GitHub Actions run says about itself (GitLab #2722): GitLab hands a job its default branch and
 * merge-request diff base as CI_ variables, and GitHub hands the same facts over in the event payload it
 * writes to GITHUB_EVENT_PATH. Null off GitHub Actions. An unreadable payload names no default
 * branch and no base, so every consumer falls to its no-base answer (FULL, or a census that fails closed).
 */
export interface GithubRun {
  event: string;
  /** The repository's default branch as the payload names it; null when it names none. */
  defaultBranch: string | null;
  /** A push, scheduled or manual run of the default branch: what GitLab calls a pipeline on the default branch. */
  onDefaultBranch: boolean;
  /** A pull_request run: the base commit the payload records for it; null on any other event or when that is not a full sha. */
  pullRequestBase: string | null;
  /** A pull_request run: the head commit the payload records for it; null under the same conditions as the base. */
  pullRequestHead: string | null;
  /** A push or manual run of a branch other than the default one (the gh-ci/** probes), by name. */
  otherBranch: string | null;
}

export function githubRun(env: NodeJS.ProcessEnv, read: (path: string) => string = (path) => readFileSync(path, "utf8")): GithubRun | null {
  if (env.GITHUB_ACTIONS !== "true") return null;
  const event = env.GITHUB_EVENT_NAME ?? "";
  let payload: { repository?: { default_branch?: unknown }; pull_request?: { base?: { sha?: unknown }; head?: { sha?: unknown } } } = {};
  try {
    if (env.GITHUB_EVENT_PATH) payload = (JSON.parse(read(env.GITHUB_EVENT_PATH)) as typeof payload | null) ?? {};
  } catch { /* unreadable: no default branch and no base are derived from it */ }
  const named = payload.repository?.default_branch;
  const defaultBranch = typeof named === "string" && named !== "" ? named : null;
  const branch = env.GITHUB_REF?.startsWith("refs/heads/") ? env.GITHUB_REF.slice("refs/heads/".length) : null;
  const request = event === "pull_request";
  const onDefaultBranch = event === "schedule" || (!request && branch !== null && branch === defaultBranch);
  const base = payload.pull_request?.base?.sha;
  const head = payload.pull_request?.head?.sha;
  return {
    event,
    defaultBranch,
    onDefaultBranch,
    pullRequestBase: request && typeof base === "string" && FULL_SHA.test(base) ? base : null,
    pullRequestHead: request && typeof head === "string" && FULL_SHA.test(head) ? head : null,
    otherBranch: !request && !onDefaultBranch && branch !== null ? branch : null,
  };
}

/** The default branch's name when the run is on it (a GitLab pipeline there, or a GitHub push, schedule or manual run of it), else null. */
export function defaultBranchRun(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env)): string | null {
  if (env.CI_COMMIT_BRANCH && env.CI_DEFAULT_BRANCH && env.CI_COMMIT_BRANCH === env.CI_DEFAULT_BRANCH) return env.CI_DEFAULT_BRANCH;
  if (github?.onDefaultBranch) return github.defaultBranch ?? "the default branch";
  return null;
}

/**
 * The commit a verification run compares its tree against: the explicit local-verify merge base,
 * else the merge-request diff base on a GitLab MR pipeline, else the pull request's base on a GitHub
 * pull_request run. Null means there is nothing to diff against (a bare `pnpm verify`, main, a
 * schedule, a branch push), and every consumer treats that as "report, do not compare" or derives its own.
 */
export function verifyDiffBase(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env)): string | null {
  if (env.HARVEY_TEST_SELECTION_BASE) return env.HARVEY_TEST_SELECTION_BASE;
  if (env.CI_PIPELINE_SOURCE === "merge_request_event" && env.CI_MERGE_REQUEST_DIFF_BASE_SHA) return env.CI_MERGE_REQUEST_DIFF_BASE_SHA;
  if (github?.pullRequestBase) return github.pullRequestBase;
  return null;
}

/**
 * GitLab #2722: a GitHub push or manual run of a branch other than the default one has no pull request
 * and so no recorded base. It compares with the merge base of HEAD and the default branch as the
 * checkout fetched it, the base `pnpm verify:changed` uses locally. Null when the run is not one, and
 * `none` when the payload names no default branch or the merge base does not resolve.
 */
export function githubBranchBase(github: GithubRun | null, mergeBase: (ref: string) => string | null): { base: string; why: string } | { none: string } | null {
  if (!github?.otherBranch) return null;
  if (!github.defaultBranch) return { none: `a GitHub ${github.event} run of ${github.otherBranch} whose event payload names no default branch` };
  const ref = `origin/${github.defaultBranch}`;
  const base = mergeBase(ref);
  return base ? { base, why: `the merge base with ${ref} (GitHub ${github.event} run of ${github.otherBranch}, no pull request)` } : { none: `a GitHub ${github.event} run of ${github.otherBranch} with no merge base with ${ref}` };
}

/**
 * GitLab #2722: the commit a CI job that judges "what this change touched" diffs against (ci.yml's
 * runtime-freshness and push-digest jobs, which read HARVEY_TEST_SELECTION_BASE before the payload
 * replaced it). `none` carries the reason, and the job fails on it: an empty base would otherwise read
 * as "nothing changed" and skip the check.
 */
export function ciDiffBase(env: NodeJS.ProcessEnv, github: GithubRun | null, mergeBase: (ref: string) => string | null): { base: string; why: string } | { none: string } {
  const recorded = verifyDiffBase(env, github);
  if (recorded) return { base: recorded, why: github?.pullRequestBase === recorded ? "the pull request's base" : "the recorded diff base" };
  const branch = githubBranchBase(github, mergeBase);
  if (branch) return branch;
  if (github) return { none: `a GitHub ${github.event} run with no pull-request base${github.onDefaultBranch ? " on the default branch" : ""}` };
  return { none: "not a merge-request or pull-request run and HARVEY_TEST_SELECTION_BASE unset" };
}
