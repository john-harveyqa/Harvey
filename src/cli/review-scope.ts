import "./sync-stdio.js";
import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { statSafe } from "../fs-walk.js";
import { isFocusedLocalVerificationPath } from "../local-verify.js";
import { importClosure, parseUnifiedDiff, reviewBinding, riskTier, securityGuardPaths, securityScope, tierInputs, type Binding, type FileDiff, type Git, type Review, type Tier, type TreeReader } from "../review-scope.js";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";

// GitLab #1920 (security trigger) and #1921 (risk tiers, review binding). Three modes:
//
//   git -C <head checkout> diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head> | tools/harvey-tsx src/cli/review-scope.ts --repo <head checkout>
//     Run from a clean checkout of main, so the rules are main's (GitLab #1961); without --repo it answers for the
//     checkout it runs from. Prints JSON `{ tier, reviews, operatorSignoff, paths, securityPass, matches, ruleCode }`:
//     the tier, the reviews it takes, each changed path's tier and reason, and the security trigger.
//     Also `operatorSignoff` (required or not-required) and the paths that require it. Exit 0 whatever
//     the tier: the answer is the JSON. Every input (the spawn policy, CLAUDE.md, the guards, the renderer
//     and each changed file) is read from this checkout's HEAD commit, never from its working tree, and
//     HEAD must be the diff's head (GitLab #1939). `--repo <dir>` answers for another checkout, as in gate.
//     The rule code the tool runs (this file and what it imports, found from the imports) must equal the HEAD
//     of the checkout it runs from: an edited, staged or untracked copy exits 1 naming the files (254-R1-1),
//     in tier mode and in gate. When the diff changes a file of that rule code and the running copy of it is
//     the head's, the MR would be rated by rules it wrote, so it exits 1 too (GitLab #1961): run the tool from
//     a clean checkout of main and name the MR's checkout with --repo. The JSON's `ruleCode` names the commit
//     whose rule code answered.
//
//   tools/harvey-tsx src/cli/review-scope.ts gate --head <sha> --closes <iid>[,<iid>]|none [--main <ref>] [--repo <dir>] [--verdict <file>]...
//     The check before merge, and the record for the sweep ledger; run it from a clean checkout of main with
//     --repo naming a checkout of the MR's head, as in tier mode. It computes the MR's diff itself
//     (`git diff --text --no-ext-diff --no-textconv --unified=0 $(git merge-base <main> <head>)...<head>`)
//     and refuses a piped diff that differs. --repo gates another checkout (default: this one). `operatorSignoff` says whether the
//     operator's sign-off is required, and `operatorSignoffReasons` which paths require it. Each --verdict
//     is a reviewer's JSON (`pass`, `reviewed_head_sha`); the operator's sign-off is recorded the same way, as
//     `{"pass": "operator", "reviewed_head_sha": "<sha>", "sign_off": "<their words>"}`. Prints the
//     tier, the reviews it requires, each verdict's binding to --head (`exact`, `rebase-identical` or
//     `stale`) and the reviews still missing. Exit 0 when every required review has a verdict bound to
//     --head, 1 when not (the JSON still prints, so a refusal can be recorded). It checks presence and
//     binding, not the verdicts' content. --main (default origin/main) is the base a rebase moved.
//
//   tools/harvey-tsx src/cli/review-scope.ts history [--merges <n>] [--main <ref>]
//     The tier and security trigger of each of the last n (default 30) first-parent merges of --main,
//     each computed from that merge's own tree, and the review agents each rule would have run. Each row's
//     `securityTriggerInformational` is the security trigger the prose rule uses: when the tier rule decides
//     (a Low Markdown merge can still print true), the tier is the answer and this field is context only.
//
// `--list` prints the fixed guard paths. Exit 1 when stdin is empty (a base equal to the head, or a
// pipe that failed) or a changed file in this checkout is not the diff's head version: neither may
// read as "no review needed". Exit 2 on an argument the mode does not read.
const MODES = ["tier", "gate", "history"] as const;
const MODE_FLAGS: Readonly<Record<(typeof MODES)[number], readonly string[]>> = { tier: ["--list", "--repo"], gate: ["--head", "--main", "--verdict", "--repo", "--closes"], history: ["--merges", "--main"] };
const ALL_FLAGS = [...new Set(Object.values(MODE_FLAGS).flat())];
assertKnownFlags(ALL_FLAGS, undefined, { positionals: 1, repeatable: ["--verdict"] });
const mode = positionalArgs(ALL_FLAGS)[0] ?? "tier";
const usage = (message: string): never => {
  console.error(`review-scope: ${message}`);
  process.exit(2);
};
if (!MODES.includes(mode as (typeof MODES)[number])) usage(`unknown mode "${mode}"; modes: ${MODES.join(", ")}`);
const stray = ALL_FLAGS.filter((flag) => process.argv.includes(flag) && !MODE_FLAGS[mode as (typeof MODES)[number]].includes(flag));
if (stray.length > 0) usage(`${stray.join(", ")} ${stray.length === 1 ? "is" : "are"} not read in ${mode} mode`);

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
// !246 review 246-S2-1: every diff the CLI runs reads each file as text, whatever the MR's .gitattributes
// or a NUL byte say, and runs no external diff or textconv driver the head could configure.
const DIFF = ["diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0"] as const;
const SHA = /^[0-9a-f]{40}$/;
const REF = /^[A-Za-z0-9][\w./-]*$/;

// Read-only git queries of this repository. Every argument is a literal, a 40-hex sha, a ref matching
// REF (no leading dash), or `<sha>:<path>` for a path git itself listed in a diff of that sha.
const gitIn = (cwd: string): Git => (args) => {
  const run = spawnSync("git", args, { cwd, encoding: "utf8", maxBuffer: 512 * 1024 * 1024 });
  return run.status === 0 ? run.stdout : undefined;
};
const git = gitIn(ROOT);

const AGENTS: readonly Review[] = ["defect", "security", "acceptance"];
const REVIEWS: readonly Review[] = [...AGENTS, "operator"];
const agentCount = (reviews: readonly Review[]): number => reviews.filter((r) => AGENTS.includes(r)).length;
// The defect and security reviews run side by side; the acceptance verifier runs after them.
const peakAgents = (reviews: readonly Review[]): number => Math.max(reviews.filter((r) => r === "defect" || r === "security").length, reviews.includes("acceptance") ? 1 : 0);

/**
 * Git queries of --repo, by default this checkout. Tests gate and tier a fixture repository they build.
 * !246 review 246-S3-1: a directory inside a repository answers git with the outer repository, and its own
 * files would never be read; only a repository's top is accepted rather than answering for the wrong tree.
 */
type RuleCode = { files: string[]; sha: string };

function repositoryGit(): { repoGit: Git; root: string; code: RuleCode } {
  const root = resolve(arg("--repo") ?? ROOT);
  if (!statSafe(root)?.isDirectory()) usage(`--repo is not a directory: ${root}`);
  const repoGit = gitIn(root);
  const top = repoGit(["rev-parse", "--show-toplevel"])?.trim();
  if (!top || realpathSync(top) !== realpathSync(root)) throw new Error(`review-scope: --repo ${root} is not the top of its repository (${top ?? "no repository"}); use the repository's root`);
  return { repoGit, root, code: runningRuleCode() };
}

/**
 * 254-R1-1: the tool answers with the rule code that is on disk, so that code must be the commit it names: an
 * edited `src/review-scope.ts` (or anything it imports) can lower a tier. The files are this CLI plus its import
 * closure, read from the working tree, so a new import is covered the day it lands. Modified, staged and
 * untracked files all count; the answer is refused, not annotated. GitLab #1961 applies this to a run with
 * `--repo` naming another checkout too, since `ruleCode` names this checkout's HEAD as the code that answered.
 */
function runningRuleCode(): RuleCode {
  const entry = relative(ROOT, fileURLToPath(import.meta.url));
  const closure = importClosure(entry, (path) => {
    try {
      return readFileSync(resolve(ROOT, path), "utf8");
    } catch {
      return undefined;
    }
  });
  // GitLab #1961: an edit to `importClosure` that loses files is itself an edit of src/review-scope.ts, so the two
  // files that compute the closure and the tier are named whatever the computation returns.
  const files = [...new Set([entry, "src/review-scope.ts", ...closure])].sort();
  const status = git(["--no-optional-locks", "status", "--porcelain", "--untracked-files=all", "--", ...files]);
  if (status === undefined) throw new Error("review-scope: git status of the tool's own rule code failed, so it is not known to match HEAD");
  const edited = status.split("\n").filter(Boolean).map((line) => line.slice(3));
  if (edited.length > 0) throw new Error(`review-scope: the rule code this tool runs is not HEAD's; differing: ${edited.join(", ")}. An edited copy can rate an MR lower than the committed rules do. Commit or restore it, or run the tool from a clean checkout of the code you mean to run and name the checkout to answer for with --repo.`);
  const sha = git(["rev-parse", "--verify", "HEAD^{commit}"])?.trim();
  if (!sha) throw new Error("review-scope: the checkout this tool runs from has no readable HEAD commit, so the rule code it runs has no commit to name");
  return { files, sha };
}

/**
 * GitLab #1961: an MR is rated only by rule code it does not control. When the diff changes a file of the running
 * rule code and the running copy of that file is the head's (always so when the tool runs from the head), the MR
 * would be rated by rules it wrote: one committed line in `riskTier` made a High MR answer Low, with no review, and
 * the gate pass. That answer is refused. Run from a checkout of main with --repo naming the head, the running copy
 * is main's and rates the change, so an MR that adds a file to the closure, or edits `importClosure` itself, is
 * rated by main's closure. The head's copy is never run beside main's: its code would run inside the process
 * that prints the answer. Returns the `ruleCode` line naming the commit that answered.
 */
function ruleCodeFor(files: readonly FileDiff[], head: string, repoGit: Git, repoRoot: string, code: RuleCode): string {
  const changed = new Set(files.flatMap((file) => (file.oldPath ? [file.path, file.oldPath] : [file.path])));
  const touched = code.files.filter((path) => changed.has(path));
  const blob = (gitFn: Git, sha: string, path: string): string | undefined => gitFn(["rev-parse", "--verify", `${sha}:${path}`])?.trim();
  const headsOwn = code.sha === head ? touched : touched.filter((path) => {
    const running = blob(git, code.sha, path);
    if (!running) throw new Error(`review-scope: ${path} of the rule code this tool runs is not in its HEAD ${code.sha}`);
    return running === blob(repoGit, head, path);
  });
  if (headsOwn.length > 0) {
    throw new Error(`review-scope: this diff changes the rule code that rates it (${headsOwn.join(", ")}), and the copy this tool runs is the head's, so the answer would come from rules the MR wrote. Run the tool from a clean checkout of main and name this checkout with --repo ${repoRoot}, in tier mode and in gate.`);
  }
  const where = code.sha === head ? "the head itself" : resolve(ROOT);
  const verdict = touched.length === 0 ? "this diff changes none of them" : `the running copy of ${touched.join(", ")}, which this diff changes, is not the head's`;
  return `rule code at ${code.sha} (${where}, ${code.files.length} files): ${verdict}`;
}

/**
 * Tier and security trigger for a diff piped in, with every input read from the repository's HEAD commit
 * (GitLab #1939), as the gate reads them from its head: an edited working tree changes nothing. HEAD must be
 * the diff's head, checked per changed file against the post-image blob id the diff's `index` line names.
 */
function checkoutAnswer(diff: string) {
  if (!diff.trim()) throw new Error("review-scope: empty diff on stdin; pipe `git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head>` into it");
  const files = parseUnifiedDiff(diff);
  const { repoGit, root, code } = repositoryGit();
  const head = repoGit(["rev-parse", "--verify", "HEAD^{commit}"])?.trim();
  if (!head) throw new Error("review-scope: this checkout has no readable HEAD commit to read the tier inputs from");
  const notHead = files.filter((file) => file.postImage && !file.symlink && !(repoGit(["rev-parse", "--verify", `${head}:${file.path}`])?.trim() ?? "").startsWith(file.postImage)).map((file) => file.path);
  if (notHead.length > 0) throw new Error(`review-scope: this checkout is not the diff's head; differing: ${notHead.join(", ")}. Run it from a checkout of the MR's head sha.`);
  const ruleCode = ruleCodeFor(files, head, repoGit, root, code);
  return { ...commitAnswer(diff, repoGit, head), ruleCode };
}

/** Read files of one commit, not of a working tree that may differ from it. */
function commitReader(gitFn: Git, sha: string): TreeReader {
  return {
    read: (path) => gitFn(["show", `${sha}:${path}`]),
    list: (dir) => (gitFn(["ls-tree", "--name-only", `${sha}:${dir}`]) ?? "").split("\n").filter(Boolean),
  };
}

/** Tier and security trigger for a diff, every input read from the commit `sha`. */
function commitAnswer(diff: string, gitFn: Git, sha: string) {
  const reader = commitReader(gitFn, sha);
  return answer(parseUnifiedDiff(diff), reader, (file) => (file.postImage && !file.symlink ? reader.read(file.path) : undefined));
}

function answer(files: FileDiff[], reader: TreeReader, headSource: (file: FileDiff) => string | undefined) {
  const inputs = tierInputs(reader);
  const matches = securityScope(files, inputs.spawnPolicyPaths, headSource, inputs);
  return { ...riskTier(files, inputs, headSource, isFocusedLocalVerificationPath), securityPass: matches.length > 0, matches };
}

function verdictValues(): string[] {
  return process.argv.flatMap((token, i) => (token === "--verdict" && process.argv[i + 1] !== undefined ? [process.argv[i + 1]!] : []));
}

function gate() {
  const head = arg("--head") ?? usage("gate needs --head <the MR's 40-character head sha>");
  if (!SHA.test(head)) usage(`--head must be a full 40-character sha, not "${head}"`);
  const main = arg("--main") ?? "origin/main";
  if (!REF.test(main)) usage(`--main is not a ref name: "${main}"`);
  // Operator ruling on GitLab #1921: the acceptance verifier runs on every MR that closes an issue,
  // whatever its tier. --closes is required, as `none` or the issue iids, so the gate is never run
  // without that answer: an optional flag would default to "closes nothing" when forgotten, and reading
  // the MR description would make the gate depend on GitLab access and on prose.
  const closesArg = arg("--closes") ?? usage("gate needs --closes <iid>[,<iid>...] or --closes none (does this MR close an issue?)");
  if (closesArg !== "none" && !/^[1-9]\d*(?:,[1-9]\d*)*$/.test(closesArg)) usage(`--closes must be none or comma-separated issue iids, not "${closesArg}"`);
  const closes = closesArg === "none" ? [] : closesArg.split(",").map(Number);
  const { repoGit, root, code } = repositoryGit();
  const checkout = repoGit(["rev-parse", "--verify", "HEAD^{commit}"])?.trim();
  if (checkout !== head) throw new Error(`review-scope: this checkout is at ${checkout ?? "an unreadable HEAD"}, not --head ${head}`);
  // !246 review 246-R1-1: the gate computes the MR's full diff itself. A caller's pathspec-narrowed or
  // incremental diff would set a lower tier than the MR's, so a piped diff must be byte-equal to it.
  const base = repoGit(["merge-base", main, head])?.trim();
  if (!base) throw new Error(`review-scope: no merge base of ${main} and ${head}`);
  const diff = repoGit([...DIFF, `${base}...${head}`]);
  if (diff === undefined) throw new Error(`review-scope: git diff ${base}...${head} failed`);
  if (!diff.trim()) throw new Error(`review-scope: ${base}...${head} changes nothing, so there is no merge request diff to gate`);
  if (!process.stdin.isTTY) {
    const piped = readFileSync(0, "utf8");
    if (piped !== "" && piped !== diff) throw new Error(`review-scope: the diff on stdin is not the MR's full diff (git diff --text --no-ext-diff --no-textconv --unified=0 ${base}...${head}); the gate computes it, so pipe nothing`);
  }
  const ruleCode = ruleCodeFor(parseUnifiedDiff(diff), head, repoGit, root, code);
  // !246 review 246-S3-1: every tier input (the spawn policy, CLAUDE.md, the renderer, the guards and
  // each changed file) is read from the head commit, so an uncommitted edit changes nothing.
  const result = commitAnswer(diff, repoGit, head);
  const reviews = verdictValues().map((file) => {
    const verdict = JSON.parse(readFileSync(file, "utf8")) as { pass?: unknown; reviewed_head_sha?: unknown; verdict?: unknown };
    const pass = typeof verdict.pass === "string" ? verdict.pass : "";
    const sha = typeof verdict.reviewed_head_sha === "string" ? verdict.reviewed_head_sha : "";
    const bound: Binding = !(REVIEWS as readonly string[]).includes(pass)
      ? { binding: "stale", detail: `"pass" is ${JSON.stringify(verdict.pass)}, not one of ${REVIEWS.join(", ")}` }
      : !SHA.test(sha)
        ? { binding: "stale", detail: "no 40-character reviewed_head_sha" }
        : reviewBinding(sha, head, main, repoGit);
    return { pass, file, reviewed_head_sha: sha, ...bound, ...(typeof verdict.verdict === "string" ? { verdict: verdict.verdict } : {}) };
  });
  const required: Review[] = closes.length > 0 && !result.reviews.includes("acceptance") ? [...result.reviews.filter((r) => r !== "operator"), "acceptance", ...result.reviews.filter((r) => r === "operator")] : result.reviews;
  const missing = required.filter((review) => !reviews.some((r) => r.pass === review && r.binding !== "stale"));
  console.log(JSON.stringify({ head_sha: head, closes, tier: result.tier, reviews_required: required, operatorSignoff: result.operatorSignoff, operatorSignoffReasons: result.operatorSignoffReasons, reviews, missing, ok: missing.length === 0, paths: result.paths, securityPass: result.securityPass, matches: result.matches, ruleCode }, null, 2));
  if (missing.length > 0) process.exitCode = 1;
}

function history() {
  const count = Number(arg("--merges") ?? "30");
  if (!Number.isInteger(count) || count < 1 || count > 1000) usage(`--merges must be a whole number from 1 to 1000`);
  const main = arg("--main") ?? "origin/main";
  if (!REF.test(main)) usage(`--main is not a ref name: "${main}"`);
  const log = git(["log", "--first-parent", "--merges", `-n${count}`, "--format=%H%x09%s", main]);
  if (log === undefined) throw new Error(`review-scope: git log of ${main} failed`);
  const rows = log.split("\n").filter(Boolean).map((line) => {
    const [merge, subject] = line.split("\t") as [string, string];
    const diff = git([...DIFF, `${merge}^1`, merge]);
    if (diff === undefined) throw new Error(`review-scope: git diff of ${merge} failed`);
    const result = commitAnswer(diff, git, merge);
    return { merge, subject, tier: result.tier, reviews: result.reviews, operatorSignoff: result.operatorSignoff, securityTriggerInformational: result.securityPass, reasons: result.paths.filter((p) => p.tier === result.tier).map((p) => `${p.path}: ${p.reason}`) };
  });
  const tiers: Record<Tier, number> = { low: 0, medium: 0, high: 0 };
  rows.forEach((row) => tiers[row.tier]++);
  // The rule GitLab #1920 left in CLAUDE.md: the acceptance verifier on every MR, defect and security when the trigger fires.
  const triggerRule = (row: (typeof rows)[number]): Review[] => (row.securityTriggerInformational ? ["defect", "security", "acceptance"] : ["acceptance"]);
  const summary = {
    merges: rows.length,
    main,
    tiers,
    securityTriggerInformational: rows.filter((r) => r.securityTriggerInformational).length,
    reviewAgents: { securityTriggerRule: rows.reduce((n, r) => n + agentCount(triggerRule(r)), 0), tierRule: rows.reduce((n, r) => n + agentCount(r.reviews), 0) },
    peakConcurrentAgentsPerMr: { securityTriggerRule: Math.max(0, ...rows.map((r) => peakAgents(triggerRule(r)))), tierRule: Math.max(0, ...rows.map((r) => peakAgents(r.reviews))) },
    operatorSignOffs: rows.filter((r) => r.reviews.includes("operator")).length,
  };
  console.log(JSON.stringify({ summary, rows }, null, 2));
}

try {
  if (process.argv.includes("--list")) console.log(JSON.stringify(Object.fromEntries(securityGuardPaths()), null, 2));
  else if (mode === "gate") gate();
  else if (mode === "history") history();
  else console.log(JSON.stringify(checkoutAnswer(readFileSync(0, "utf8")), null, 2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
