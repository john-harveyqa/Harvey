import "./sync-stdio.js";
// Environment-dependency census (#1906). Since GitLab #1688 nothing it produces is committed:
//
//   --check [--base REF]   generate from the working tree, validate the schema and this repository's
//                          population contract, write the inventory to .harvey-verify/, generate at
//                          the comparison base in a process of its own, and write every differing
//                          venue and row to .harvey-verify/environment-dependency-census-diff.txt.
//                          The base is --base, else HARVEY_TEST_SELECTION_BASE, the merge-request
//                          diff base or a GitHub pull request's base, else on the default branch the
//                          parent commit, else on a GitHub run of another branch its merge base with
//                          the default branch, else locally the merge base with origin/main (then
//                          the parent commit); any other CI run with no base fails closed. Census gate: an added or changed dependency row
//                          exits 1 unless a commit in <base>..HEAD carries a `Census-Ack: <row id or
//                          glob>` trailer for it; venue changes and removals are disclosed, not
//                          gated; on the default branch a merge commit's rows were gated on the
//                          merge-request pipeline and are disclosed (a squash merge drops branch
//                          trailers), a direct push is gated. Exit 1 on a generation rejection, an
//                          invalid inventory, or a population problem. --without-population-contract
//                          skips the contract (it describes THIS repository, so the CLI's own tests
//                          run --check on fixture trees without it); the verify script never passes
//                          it, and a test pins that.
//   --out FILE [--ref REV] generate from a committed revision (default HEAD) to FILE.
//   (no flags)             generate from HEAD to stdout.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildEnvironmentInventory, censusAckPatternProblem, censusGate, compareEnvironmentInventory, parseCensusAcks, summarizeEnvironmentInventory } from "../environment-dependency-census.js";
import { readCensusSnapshot } from "../environment-dependency-census-discovery.js";
import { populationProblems } from "../environment-dependency-census-population.js";
import { censusJson } from "../environment-dependency-census-schema.js";
import { CENSUS_BASE_INVENTORY_PATH, CENSUS_DIFF_PATH, CENSUS_INVENTORY_PATH, defaultBranchRun, githubBranchBase, githubRun, verifyDiffBase } from "../verify-artifacts.js";

function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

const HARVEY_ROOT = fileURLToPath(new URL("../..", import.meta.url));

/** Read-only git over the repository under check; null when the revision or ref does not resolve. */
function git(root: string, args: string[]): string | null {
  try {
    return execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return null;
  }
}

/**
 * Generate the census of `ref` into `out` in a process of its own. Two generations in one process
 * exceed a 1.5 GB V8 heap even one after the other (MEASURED 2026-11-01: exit 134 on the 3-core
 * CI runner, pipeline 3013627624, and locally under --max-old-space-size=1536 in both orders); one
 * generation per process fits, and the compare parses the file.
 */
function generateInOwnProcess(root: string, ref: string, out: string): void {
  mkdirSync(dirname(out), { recursive: true });
  execFileSync(join(HARVEY_ROOT, "tools", "harvey-tsx"), [join(HARVEY_ROOT, "src", "cli", "environment-dependency-census.ts"), "--root", root, "--ref", ref, "--out", out], { cwd: HARVEY_ROOT, stdio: ["ignore", "inherit", "inherit"], env: process.env });
}

/**
 * The commit the working tree's census is compared with, and why. An explicit --base or the verify
 * base wins (on GitHub a pull request's base comes from its event payload, GitLab #2722). A pipeline on
 * the default branch compares with its parent commit (the previous main). A GitHub run of another
 * branch compares with its merge base with the default branch. Any other CI run without a base has
 * nothing sound to compare with, and the caller fails closed. A
 * local run compares with the merge base with origin/main (the whole branch, what verify:changed
 * uses), else with its parent commit, and names which; a bare `pnpm verify` stays usable.
 */
function comparisonBase(root: string, env: NodeJS.ProcessEnv, explicit: string | undefined): { base: string; why: string } | { none: string } {
  if (explicit) return { base: explicit, why: "--base" };
  const github = githubRun(env);
  const verify = verifyDiffBase(env, github);
  if (verify) return { base: verify, why: env.HARVEY_TEST_SELECTION_BASE ? "HARVEY_TEST_SELECTION_BASE" : github?.pullRequestBase ? "the pull request's base" : "the merge-request diff base" };
  const parent = git(root, ["rev-parse", "--verify", "--quiet", "HEAD^"]);
  if (env.CI) {
    const main = defaultBranchRun(env, github);
    if (main) return parent ? { base: parent, why: `the parent commit (pipeline on the default branch ${main})` } : { none: "HEAD has no parent commit" };
    const branch = githubBranchBase(github, (ref) => git(root, ["merge-base", "--end-of-options", ref, "HEAD"]));
    if (branch) return branch;
    return { none: github ? `a GitHub ${github.event} run with no pull-request base and not on the default branch` : "a CI pipeline with no merge-request diff base and not on the default branch" };
  }
  const head = git(root, ["rev-parse", "--verify", "--quiet", "HEAD"]);
  const mergeBase = git(root, ["merge-base", "origin/main", "HEAD"]);
  if (mergeBase && head && mergeBase !== head) return { base: mergeBase, why: "the merge base with origin/main" };
  if (parent) return { base: parent, why: mergeBase ? "the parent commit (HEAD is at origin/main)" : "the parent commit (origin/main does not resolve)" };
  return { none: mergeBase ? "HEAD is at origin/main and has no parent commit" : "origin/main does not resolve and HEAD has no parent commit" };
}

try {
  const args = process.argv.slice(2);
  const options: Record<string, string> = {};
  let check = false;
  let withoutContract = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--check") { if (check) throw new Error("duplicate --check"); check = true; }
    else if (arg === "--without-population-contract") { if (withoutContract) throw new Error("duplicate --without-population-contract"); withoutContract = true; }
    else if (["--root", "--ref", "--out", "--base"].includes(arg)) {
      const value = args[++i];
      if (!value || value.startsWith("--") || options[arg]) throw new Error(`${arg} needs one value`);
      options[arg] = value;
    } else throw new Error(`unknown argument ${arg}`);
  }
  if (check && (options["--out"] || options["--ref"])) throw new Error("--check reads the working tree and writes under .harvey-verify/; omit --out and --ref");
  if (!check && (options["--base"] || withoutContract)) throw new Error("--base and --without-population-contract are only valid with --check");
  const root = resolve(options["--root"] ?? fileURLToPath(new URL("../..", import.meta.url)));
  const where = check ? comparisonBase(root, process.env, options["--base"]) : null;
  if (where && "base" in where) generateInOwnProcess(root, where.base, resolve(root, CENSUS_BASE_INVENTORY_PATH));
  const snapshot = readCensusSnapshot(root, options["--ref"], check);
  const inventory = buildEnvironmentInventory(snapshot);
  if (where) {
    console.log(summarizeEnvironmentInventory(inventory, snapshot));
    write(resolve(root, CENSUS_INVENTORY_PATH), censusJson(inventory));
    console.log(`Inventory written to ${CENSUS_INVENTORY_PATH}.`);
    const population = withoutContract ? [] : populationProblems(inventory);
    if (withoutContract) console.log("Population contract SKIPPED (--without-population-contract): this is not a verification of the Harvey tree.");
    else if (population.length > 0) {
      console.error(population.join("\n"));
      console.error("Census population contract failed: the tree no longer matches what its owners declared (src/environment-dependency-census-population.ts).");
      process.exitCode = 1;
    } else console.log("Population contract passed; unresolved/dynamic rows remain disclosed.");
    if ("none" in where) {
      if (process.env.CI) {
        console.error(`Census gate: no comparison base in CI (${where.none}); a census compared with nothing does not pass.`);
        process.exitCode = 1;
      } else console.log(`No comparison base (${where.none}); the inventory stands alone. A local check compares with the merge base with origin/main when it resolves.`);
    } else {
      const { base, why } = where;
      const comparison = compareEnvironmentInventory(inventory, JSON.parse(readFileSync(resolve(root, CENSUS_BASE_INVENTORY_PATH), "utf8")));
      const header = `Census of the working tree compared with ${base} (${why}): ${comparison.problems.length} differing venue(s)/row(s).`;
      write(resolve(root, CENSUS_DIFF_PATH), `${[header, ...comparison.problems].join("\n")}\n`);
      console.log(header);
      for (const line of comparison.problems.slice(0, 40)) console.log(`  ${line}`);
      if (comparison.problems.length > 40) console.log(`  ... ${comparison.problems.length - 40} more in ${CENSUS_DIFF_PATH}`);
      console.log(`Review the changed evidence and unresolved rows in ${CENSUS_DIFF_PATH}; the inventory is generated from the tree under test, not merged.`);
      // The gate (GitLab #1688, operator ruling 2026-11-01): an added or changed dependency row is
      // an undeclared dependency until a commit on the branch says otherwise. The trailer travels in
      // the commits <base>..HEAD, so a merge-request pipeline reads the branch's own messages. The
      // project merges with rebase_merge and squash_option default_off (read live 2026-11-04), so a
      // squash is optional; one keeps only the title and drops the branch's trailers. Hence on the
      // default branch a merge commit's rows were gated on the merge-request pipeline and are
      // disclosed here; a commit that is not a merge (a direct push) is gated like a branch.
      const trailers = parseCensusAcks(git(root, ["log", "--format=%(trailers:key=Census-Ack,valueonly,unfold)", "--end-of-options", `${base}..HEAD`]) ?? "");
      // A bare or prefix-less glob is refused in code (operator ruling 2026-11-01): it still fails
      // the run, and it acknowledges nothing, so the rows it meant to cover are listed below.
      const refused = trailers.map((pattern) => censusAckPatternProblem(pattern)).filter((problem): problem is string => problem !== null);
      for (const problem of refused) console.error(`Census gate: refused ${problem}.`);
      if (refused.length > 0) process.exitCode = 1;
      const acks = trailers.filter((pattern) => censusAckPatternProblem(pattern) === null);
      const gate = censusGate(comparison.gated, acks);
      const parents = (git(root, ["rev-list", "--parents", "-n", "1", "HEAD"]) ?? "").split(/\s+/).length - 1;
      if (gate.unacknowledged.length === 0) {
        console.log(gate.acknowledged.length > 0
          ? `Census gate: ${gate.acknowledged.length} added or changed dependency row(s) acknowledged by Census-Ack trailers in ${base}..HEAD; they stay in ${CENSUS_DIFF_PATH}.`
          : "Census gate: no added or changed dependency row since the base.");
      } else if (process.env.CI && defaultBranchRun(process.env) && parents >= 2) {
        console.log(`Census gate: ${gate.unacknowledged.length} added or changed dependency row(s) since the parent commit; HEAD is a merge commit, so they were gated on the merge-request pipeline and a squash merge, when used, drops the branch's Census-Ack trailers. Disclosed above and in ${CENSUS_DIFF_PATH}, not failed.`);
      } else {
        console.error(`Census gate: ${gate.unacknowledged.length} added or changed dependency row(s) since ${base} (${why}) are not acknowledged by a Census-Ack trailer in ${base}..HEAD. Add to a commit message on this branch, one trailer per row (\`*\` spans any text and \`?\` one character, but a pattern must name a file or directory before its first wildcard, e.g. \`src/cli/*\` or \`knip.json#*\`; a bare \`*\` or \`src*\` is refused):`);
        for (const id of gate.unacknowledged) console.error(`  Census-Ack: ${id}`);
        console.error("Venue changes and removals are disclosed, not gated; an acknowledged row stays in the diff report.");
        process.exitCode = 1;
      }
    }
  } else if (options["--out"]) {
    writeFileSync(resolve(options["--out"]), censusJson(inventory));
    console.log(summarizeEnvironmentInventory(inventory, snapshot));
  } else process.stdout.write(censusJson(inventory));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
