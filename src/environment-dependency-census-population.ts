// What the census of THIS repository must contain (#1906), checked by the owning CLI on every
// verify run against the inventory it just generated (GitLab #1688). Until #1688 these were
// assertions over the committed inventory in src/environment-dependency-census.test.ts; with no
// committed copy, the contract moved to the point of generation. It stays out of vitest on purpose:
// generating the inventory costs seconds and about 2 GB, and the operator ruled (#1494) that the
// census runs as a verify step with no vitest budget.
import { CORPUS } from "./scan/calibration.js";
import { EXTERNAL_CORPUS } from "./scan/external-corpus.js";
import { SEMANTIC_CORPUS } from "./scan/semantic-corpus.js";
import { censusPopulation, ENVIRONMENT_CLASSES, type EnvironmentInventory } from "./environment-dependency-census-schema.js";

/** The GitHub-hosted workflows (GitLab #2721). A new file under .github/ is added here on review. */
const GITHUB_VENUES = [
  ".github/actions/prepare/action.yml",
  // GitLab #2727: Dependabot's update policy, pinned by src/renovate-policy.test.ts.
  ".github/dependabot.yml",
  // GitLab #2724: the pull-request template and the acceptance gate that reads it, in two workflows (522-S1-1).
  ".github/pull_request_template.md",
  ".github/workflows/acceptance-selftest.yml",
  ".github/workflows/acceptance.yml",
  ".github/workflows/ci.yml",
  // GitLab #2852: the six jobs moved from .gitlab-ci.yml, each a reviewed workflow of its own.
  ".github/workflows/coverage-light.yml",
  // GitLab#2876: Dependabot minor and patch automerge, the epic-builder-web build it waits on, and main's ci watch.
  ".github/workflows/dependabot-automerge.yml",
  ".github/workflows/epic-builder-web.yml",
  ".github/workflows/freshness.yml",
  ".github/workflows/main-ci-watch.yml",
  ".github/workflows/osv-staleness.yml",
  ".github/workflows/semantic-freshness.yml",
  ".github/workflows/semgrep-fixture-drift.yml",
  ".github/workflows/site-smoke.yml",
];

/** The CI tree the census must account for, in full. A new file under ci/gitlab/ is added here on review. */
const GITLAB_VENUES = [
  ".gitlab-ci.yml",
  "ci/gitlab/README.txt",
  "ci/gitlab/bootstrap-runtime.sh",
  // #1872: the container's own memory figures, printed after light:site-build.
  "ci/gitlab/cgroup-memory-readout.sh",
  // GitLab #1673: the CPU-progress runner the migration-contract tests share.
  "ci/gitlab/cpu-bounded-runner.mjs",
  "ci/gitlab/deploy-production.sh",
  // #1873: daily Docker garbage collection inside the CI VMs.
  "ci/gitlab/docker-gc.sh",
  // GitLab #2595: the effectiveness inventory digest check of light:push-digest.
  "ci/gitlab/effectiveness-digest-gate.sh",
  "ci/gitlab/empty-store-install-falsifier.sh",
  "ci/gitlab/expect-failure.sh",
  // #1809: retry, cache and checksum rules for every pinned release asset the installers download.
  "ci/gitlab/fetch-release-asset.sh",
  "ci/gitlab/gate-liveness.sh",
  // GitLab #1042 (independent gates) and #887 (the connected venue's CLI pin and stand-up).
  "ci/gitlab/independent-gates.sh",
  "ci/gitlab/install-docker-cli.sh",
  // #1867: the system libraries heavy:journey-runners installs.
  "ci/gitlab/install-journey-runner-libs.sh",
  "ci/gitlab/install-mechanical-binaries.sh",
  // #887: psql for the product's Advisor pass; without it 12 live rows miss.
  "ci/gitlab/install-psql.sh",
  "ci/gitlab/install-supabase-cli.sh",
  "ci/gitlab/install-vitals.sh",
  "ci/gitlab/macos-arm64-preflight.sh",
  // GitLab #4252: which test files hold a Mac-only row, and the judgement of the macOS run of them.
  "ci/gitlab/macos-gated-tests.d.mts",
  "ci/gitlab/macos-gated-tests.mjs",
  "ci/gitlab/migration-map.json",
  "ci/gitlab/pipeline-semantics.mjs",
  "ci/gitlab/prepare-unprivileged.sh",
  // GitLab #2595: the one list of whole-tree gate files light:push-gates runs, and its runner.
  "ci/gitlab/push-time-gates.json",
  "ci/gitlab/replay-before-script.mjs",
  "ci/gitlab/run-connected-gate.sh",
  // GitLab #1455: the three monthly scored measurements.
  "ci/gitlab/run-free-recall.sh",
  "ci/gitlab/run-genai-census.sh",
  "ci/gitlab/run-heavy-shard.sh",
  "ci/gitlab/run-macos-sandbox-tests.sh",
  "ci/gitlab/run-push-time-gates.sh",
  "ci/gitlab/run-scored-source-gates.sh",
  "ci/gitlab/run-secbench.sh",
  "ci/gitlab/run-unprivileged.sh",
  "ci/gitlab/semantic-freshness-negative-control.sh",
  "ci/gitlab/validate-migration-cpu.test.mjs",
  "ci/gitlab/validate-migration.mjs",
  "ci/gitlab/validate-migration.test.mjs",
];

// database: heavy:prisma-cli-e2e stands up Postgres inside its dind service (#1416).
// mutable-data: schedule:freshness checks live OSV and the vendors' release feeds (#1503).
// locale: macos:sandbox-tests starts its install from an allowlisted environment that names LANG (#2456).
const GITLAB_CI_CLASSES = ["clock", "database", "locale", "mutable-data", "package-manager", "runtime", "shell", "tool", "unresolved"];

function same(actual: readonly string[], expected: readonly string[]): boolean {
  return actual.length === expected.length && actual.every((value, index) => value === expected[index]);
}

/**
 * Problems with an inventory of this repository: registries it must reconcile with the runtime
 * exports the rest of the suite imports, rows whose consumer and assertion anchors are fixed by the
 * owning scorers, historical identities regeneration must not rewrite, and the CI tree in full.
 * Empty means the inventory describes this repository as its owners declared it.
 */
export function populationProblems(inventory: EnvironmentInventory): string[] {
  const problems: string[] = [];
  const members = (registry: string): string[] | null => inventory.reconciliations.find((r) => r.registry === registry)?.members.map((m) => m.key) ?? null;
  if (!same(censusPopulation(inventory.venues, inventory.rows).classes.map((c) => c.dependencyClass), ENVIRONMENT_CLASSES)) problems.push("class population does not list every environment class once, in order");
  const external = EXTERNAL_CORPUS.flatMap((t) => Object.keys(t.modules).map((module) => `${t.slug}:${module}`)).sort();
  if (!same(members("#1853 external-corpus schema") ?? [], external)) problems.push("#1853 external-corpus schema members differ from EXTERNAL_CORPUS");
  if (!same(members("CORPUS imported/spread entries") ?? [], CORPUS.map((r) => r.id).sort())) problems.push("CORPUS imported/spread entries differ from CORPUS");
  if (!same(members("SEMANTIC_CORPUS") ?? [], SEMANTIC_CORPUS.map((r) => r.slug).sort())) problems.push("SEMANTIC_CORPUS members differ from SEMANTIC_CORPUS");
  // The registry is read outside the registry grammar (GitLab #2078), so the rows of its import graph
  // come from a separate walk. The loader's file read is an edge of that graph for as long as baselines are files.
  const loaderRead = "src/scan/corpus-baseline-schema.ts#registry-import-boundary:runtime:node:fs";
  if (!inventory.rows.find((r) => r.id === loaderRead)?.links.includes("src/scan/external-corpus.ts#EXTERNAL_CORPUS")) problems.push(`${loaderRead}: the corpus registry's import graph has no row for the loader's own file read`);
  for (const target of EXTERNAL_CORPUS) {
    for (const [module, baseline] of Object.entries(target.modules)) {
      const expected = "reason" in baseline ? "revalidateNotRunReasons" : "mutationScore" in baseline ? "scoreMutationBaseline" : "scoreExternalBaseline";
      const row = inventory.rows.find((r) => r.dependency === `${target.slug}@${module}`);
      if (!row) { problems.push(`${target.slug}:${module}: no dependency row`); continue; }
      if (row.consumer.location?.anchor !== expected) problems.push(`${target.slug}:${module}: consumer anchor ${String(row.consumer.location?.anchor)} is not ${expected}`);
      if (row.assertionVenue?.location.anchor !== `${expected}-call`) problems.push(`${target.slug}:${module}: assertion anchor ${String(row.assertionVenue?.location.anchor)} is not ${expected}-call`);
    }
  }
  if (inventory.rows.find((r) => r.evidence.anchor === "CORPUS/M9P-REMIX-LEAK-POS")?.assertionVenue !== null) problems.push("CORPUS/M9P-REMIX-LEAK-POS carries an assertion venue; the row is expected to have none");
  if (inventory.rows.find((r) => r.evidence.anchor === "CORPUS/M6-P-JSON-EQUAL")?.assertionVenue?.location.anchor !== "scoreM6IndicatorCorpus") problems.push("CORPUS/M6-P-JSON-EQUAL is not asserted by scoreM6IndicatorCorpus");
  const truffle = inventory.rows.filter((r) => r.dependency === "trufflehog" && r.evidence.anchor === "captured-output");
  if (truffle.length !== 2) problems.push(`trufflehog captured-output rows: ${truffle.length}, expected 2`);
  if (!truffle.every((r) => r.pinSource?.identity === "3.97.0" && r.observedIdentity === "3.96.0" && r.state === "recorded" && r.assertionVenue?.scope === "output-schema" && r.schemaOwner?.includes("#1901"))) problems.push("trufflehog captured-output rows lost their 3.97.0 pin / 3.96.0 observation identity-disagreement record");
  const semgrep = inventory.rows.find((r) => r.venue === "src/__fixtures__/current-mechanical-run-32334325227.json" && r.dependency === "semgrep");
  if (!semgrep || semgrep.observedIdentity !== "1.164.0" || semgrep.state !== "recorded" || semgrep.pinSource !== null) problems.push("historical mechanical-run fixture no longer records Semgrep 1.164.0 unpinned");
  const m2 = inventory.rows.find((r) => r.dependency === "historical-M2-stack");
  if (!m2 || m2.state !== "recorded" || m2.resolution !== "dynamic" || m2.freshness.enforcedBy !== null) problems.push("historical-M2-stack row is not recorded/dynamic with no freshness enforcer");
  // #1480 removed the GitHub-era tree; #2721 brings hosted workflows back one reviewed file at a time.
  const github = inventory.venues.filter((venue) => venue.path.startsWith(".github/")).map((venue) => venue.path);
  if (!same(github, GITHUB_VENUES)) problems.push(`.github venues differ from the reviewed list: have [${github.join(", ")}], expected [${GITHUB_VENUES.join(", ")}]`);
  if (!inventory.rows.filter((r) => r.venue === "docs/tier1-runbook.md" && r.decision?.reference.includes("#1367")).every((r) => r.state === "wholly-unbound" && r.decision?.disposition === "unverified")) problems.push("a docs/tier1-runbook.md #1367 decision row is no longer wholly-unbound/unverified");
  if (!inventory.rows.some((r) => r.venue === "reports/atc/captures/m8-mutation-broad.json" && r.dependency === "historical-audit-environment")) problems.push("reports/atc/captures/m8-mutation-broad.json has no historical-audit-environment row");
  const gitLabVenues = inventory.venues.filter((venue) => venue.path === ".gitlab-ci.yml" || venue.path.startsWith("ci/gitlab/")).map((venue) => venue.path);
  if (!same(gitLabVenues, GITLAB_VENUES)) problems.push(`CI venues differ from the reviewed list: have [${gitLabVenues.join(", ")}], expected [${GITLAB_VENUES.join(", ")}]`);
  const ciClasses = inventory.rows.filter((row) => row.venue === ".gitlab-ci.yml").map((row) => row.dependencyClass).sort();
  if (!same(ciClasses, GITLAB_CI_CLASSES)) problems.push(`.gitlab-ci.yml dependency classes [${ciClasses.join(", ")}] differ from [${GITLAB_CI_CLASSES.join(", ")}]`);
  return problems;
}
