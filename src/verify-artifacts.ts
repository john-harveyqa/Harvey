// Generated verification artifacts (GitLab #1688). None of these is committed: they are written by
// `pnpm verify` into an ignored directory, uploaded as the pipeline's job artifacts, and compared
// against the tree under test rather than against a recorded copy. A committed, whole-tree derived
// file is a merge input, and two merge requests that regenerate one conflict on it even when their
// real changes share no file (MEASURED 2026-10-31: !124, !126, !129 and !130 each dropped and
// regenerated both files after an unrelated merge; see docs/design/generated-verification-artifacts.md).
export const VERIFY_ARTIFACT_DIR = ".harvey-verify";

/** The environment-dependency census of the tree under test (src/cli/environment-dependency-census.ts --check). */
export const CENSUS_INVENTORY_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-inventory.json`;
/** The census generated at the comparison base, written before the working tree is generated (one live inventory at a time). */
export const CENSUS_BASE_INVENTORY_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-inventory.base.json`;
/** Census rows and venues that differ from the comparison base, one problem line each, for review. */
export const CENSUS_DIFF_PATH = `${VERIFY_ARTIFACT_DIR}/environment-dependency-census-diff.txt`;
/** The light-suite dependency manifest: traced by the full run, fetched by selecting runs (src/cli/test-deps.ts). */
export const TEST_DEPS_MANIFEST_PATH = `${VERIFY_ARTIFACT_DIR}/test-deps-manifest.json`;

/**
 * The commit a verification run compares its tree against: the explicit local-verify merge base,
 * else the merge-request diff base on an MR pipeline. Null means there is nothing to diff against
 * (a bare `pnpm verify`, main, a schedule), and every consumer treats that as "report, do not compare".
 */
export function verifyDiffBase(env: NodeJS.ProcessEnv): string | null {
  if (env.HARVEY_TEST_SELECTION_BASE) return env.HARVEY_TEST_SELECTION_BASE;
  if (env.CI_PIPELINE_SOURCE === "merge_request_event" && env.CI_MERGE_REQUEST_DIFF_BASE_SHA) return env.CI_MERGE_REQUEST_DIFF_BASE_SHA;
  return null;
}
