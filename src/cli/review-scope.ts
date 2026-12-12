import "./sync-stdio.js";
import { createHash, randomUUID } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { registerHooks } from "node:module";
import { posix, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { storedObjectsGit } from "../client-git.js";
import { statSafe } from "../fs-walk.js";
import { isFocusedLocalVerificationPath } from "../local-verify.js";
import { importClosure, launchConfigChain, parseTreeListing, parseUnifiedDiff, readBlobs, reviewAnswer, reviewBinding, securityDecidingPaths, securityGuardPaths, securityInstalledDirectories, securityNamedFiles, underLink, type Binding, type Git, type Review, type Tier, type TierSource, type TreeReader } from "../review-scope.js";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";

// GitLab #1920 (security trigger) and #1921 (risk tiers, review binding). Three modes:
//
//   tools/harvey-tsx src/cli/review-scope.ts --repo <head checkout> [--main <ref>] [--main-sha <sha>] < /dev/null
//     With nothing on stdin it computes the MR's diff itself, as the gate does (495-R3-3); a diff piped in
//     (`git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head>`) is rated as given instead.
//     Run from a clean checkout of main, so the rules are main's (GitLab #1961); without --repo it answers for the
//     checkout it runs from. Prints JSON `{ tier, reviews, operatorSignoff, paths, securityPass, matches, ruleData, ruleCode }`:
//     the tier, the reviews it takes, each changed path's tier and reason, and the security trigger.
//     Also `operatorSignoff` (required or not-required) and the paths that require it. Exit 0 whatever
//     the tier: the answer is the JSON. Every input is read from a commit, never from a working tree (GitLab
//     #1939): each changed file from this checkout's HEAD, which must be the diff's head. The rule data (the spawn
//     policy, CLAUDE.md's Sensitive paths, the guards and the renderer) is read from the MR's base, from the
//     checkout the tool runs from when its HEAD is a third commit, and from the head; each path takes the highest
//     of their answers, and a head that changes that data from its base's is High (GitLab #2609). `ruleData`
//     names the commits read and each input. `--repo <dir>` answers for another checkout, as in gate.
//     The rule code the tool runs must equal the HEAD of the checkout it runs from: an edited, staged or untracked
//     copy exits 1 naming the files (254-R1-1), in tier mode and in gate. The files compared are exactly these: this
//     file and the `src/` modules it imports through relative specifiers, transitively (found from the imports), and
//     tsconfig.json with every file its `extends` chain names (GitLab #2613), the configuration tools/harvey-tsx hands
//     tsx when the tool is started from this checkout, read from HEAD. A chain entry that is not a
//     relative path to a `.json` file tracked at that exact path, or that is or lies under a symbolic link, is refused
//     (exit 1), not followed (498-S1-1); an ignored copy on disk counts as edited. That set is then compared with the MR's
//     base's, file for file, where the base is `git merge-base <main> <head>` in the --repo checkout (--main,
//     default origin/main); a tsconfig absent from both is the same. A head that changes one of those files, run from its
//     own checkout, or a main checkout behind the base, exits 1 naming the files (GitLab #1961). Given --main-sha <sha>,
//     main's tip as GitHub reports it, a main checkout ahead of the base rates the MR by both rule sets, its own and the
//     base's, and answers only when they agree on the tier, the reviews and the operator's sign-off (GitLab #2833;
//     `ratedAnswer`, which first shows from objects hashed against their ids that the running commit and the base are on
//     main's first-parent chain from that tip); otherwise it exits 1 naming the files and the reason. Not compared: the
//     launcher, package.json, the lockfile and node_modules (the packages it imports and tsx itself), the .pnpmfile.mjs
//     guard, and the Node binary. Run it from a clean checkout of main, at the MR's base or ahead of it on main's
//     first-parent history, and name the MR's checkout with --repo. `ruleCode` reports which checkout's rule code
//     answered, and whether the base's rule set was applied beside it; the code that ran writes it, so it is
//     not proof of where the tool ran. Started from the MR's own checkout, a tsconfig `paths` entry there that hands an
//     import to the MR's own file runs that file before any of these checks, so that run's answer, refusal or not, proves nothing.
//
//   tools/harvey-tsx src/cli/review-scope.ts gate --head <sha> --closes <iid>[,<iid>]|none [--main <ref>] [--main-sha <sha>] [--repo <dir>] [--verdict <file>]...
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
//     binding, not the verdicts' content. --main (default origin/main) is the base a rebase moved, and the
//     base whose rule code the running code is compared with, as in tier mode: with --main-sha, a gate run whose two rule
//     sets agree says so in `ruleCode`, and one whose rule sets differ exits 1 naming what each adds (GitLab #2833).
//
//   tools/harvey-tsx src/cli/review-scope.ts history [--merges <n>] [--main <ref>]
//     The tier and security trigger of each of the last n (default 30) first-parent merges of --main,
//     each computed from that merge's own tree (its rule data from the merge and its first parent, the
//     merged MR's base), and the review agents each rule would have run. Each row's
//     `securityTriggerInformational` is the security trigger the prose rule uses: when the tier rule decides
//     (a Low Markdown merge can still print true), the tier is the answer and this field is context only.
//
// `--list` prints the fixed paths that take the security pass: the guards, the files that decide what a guarded
// launch loads or which tests an MR runs (GitLab #2613, #2662, #2674), and the file names matched at any depth: pnpm's
// workspace settings, a package manifest changed beyond its dependencies and versions (GitLab #2673, #2674), a pnpm lockfile
// whose added or changed entries are not all registry resolutions, and an .npmrc (GitLab #2717); and, ending in `/`, the
// directories under targets/ and the test fixtures whose lockfile Harvey's own tooling installs from (GitLab #2757). Exit 1 when the MR's diff is empty (a base equal to the head) or
// a changed file in this checkout is not the diff's head version: neither may read as "no review needed". Exit 2 on an argument the mode does not read.
const MODES = ["tier", "gate", "history"] as const;
const MODE_FLAGS: Readonly<Record<(typeof MODES)[number], readonly string[]>> = { tier: ["--list", "--repo", "--main", "--main-sha"], gate: ["--head", "--main", "--main-sha", "--verdict", "--repo", "--closes"], history: ["--merges", "--main"] };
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
// GitLab #2639: an MR's checkout is a worktree that shares refs, objects and configuration with the checkout the tool
// runs from, and anything that can write to it could set what git reads there (a replace ref, a graft, a textconv
// driver, an fsmonitor). Each query runs as a query of a client checkout does (src/client-git.ts), with every object
// read as stored.
const gitIn = (cwd: string): Git => storedObjectsGit(cwd, { maxBuffer: 512 * 1024 * 1024 });
const git = gitIn(ROOT);

const AGENTS: readonly Review[] = ["defect", "security", "acceptance"];
const REVIEWS: readonly Review[] = [...AGENTS, "operator"];
const agentCount = (reviews: readonly Review[]): number => reviews.filter((r) => AGENTS.includes(r)).length;
// The defect and security reviews run side by side; the acceptance verifier runs after them.
const peakAgents = (reviews: readonly Review[]): number => Math.max(reviews.filter((r) => r === "defect" || r === "security").length, reviews.includes("acceptance") ? 1 : 0);

/**
 * The rule functions a rating calls (GitLab #2833): this checkout's (RUNNING), or the MR base's, loaded by loadRules.
 * Everything else a rating runs (this file and the git runner it builds) is this checkout's; a base whose copy of this
 * file or of the TypeScript configuration differs is not rated this way.
 */
type RuleSet = { parseUnifiedDiff: typeof parseUnifiedDiff; reviewAnswer: typeof reviewAnswer; parseTreeListing: typeof parseTreeListing; underLink: typeof underLink; isFocusedLocalVerificationPath: typeof isFocusedLocalVerificationPath };
const RUNNING: RuleSet = { parseUnifiedDiff, reviewAnswer, parseTreeListing, underLink, isFocusedLocalVerificationPath };
const TIERS: readonly Tier[] = ["low", "medium", "high"];

/** The files compared with the MR's base (`files`), the TypeScript configuration chain among them (`launch`), and HEAD's sha. */
type RuleCode = { files: string[]; launch: string[]; sha: string };
const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));
// The TypeScript configuration tools/harvey-tsx names to tsx (TSX_TSCONFIG_PATH), the root of every launch chain.
const LAUNCH_ROOT = "tsconfig.json";

/**
 * Git queries of --repo, by default this checkout. Tests gate and tier a fixture repository they build.
 * !246 review 246-S3-1: a directory inside a repository answers git with the outer repository, and its own
 * files would never be read; only a repository's top is accepted rather than answering for the wrong tree.
 */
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
 * closure, read from the working tree, so a new import is covered the day it lands, and this checkout's tsconfig.json
 * with the files its `extends` chain names (GitLab #2613). Modified, staged and
 * untracked files all count; the answer is refused, not annotated. GitLab #1961 applies this to a run with
 * `--repo` naming another checkout too, since `ruleCode` names this checkout's HEAD as the code that answered.
 */
function runningRuleCode(): RuleCode {
  const readHere = (path: string): string | undefined => {
    try {
      return readFileSync(resolve(ROOT, path), "utf8");
    } catch {
      return undefined;
    }
  };
  const sha = git(["rev-parse", "--verify", "HEAD^{commit}"])?.trim();
  if (!sha) throw new Error("review-scope: the checkout this tool runs from has no readable HEAD commit, so the rule code it runs has no commit to name");
  // GitLab #1961: an edit to `importClosure` that loses files is itself an edit of src/review-scope.ts, so the two
  // files that compute the closure and the tier are named whatever the computation returns. GitLab #2613: the
  // TypeScript configuration tsx compiles that code with is compared too, so a `paths` entry that hands `typescript`
  // (or any import) to another file is a difference, not a silent substitution. Its chain is read from HEAD, where every
  // file it names must be tracked at that exact path (498-S1-1), and `--ignored` makes an ignored copy on disk a
  // difference too.
  const launch = [...batched(() => launchConfigChain(commitReader(git, sha))).keys()];
  const files = [...new Set([ENTRY, "src/review-scope.ts", ...importClosure(ENTRY, readHere), ...launch])].sort();
  const status = git(["status", "--porcelain", "--untracked-files=all", "--ignored", "--", ...files]);
  if (status === undefined) throw new Error("review-scope: git status of the tool's own rule code failed, so it is not known to match HEAD");
  const edited = status.split("\n").filter(Boolean).map((line) => line.slice(3));
  if (edited.length > 0) throw new Error(`review-scope: the rule code this tool runs is not HEAD's; differing: ${edited.join(", ")}. An edited copy can rate an MR lower than the committed rules do. Commit or restore it, or run the tool from a clean checkout of the code you mean to run and name the checkout to answer for with --repo.`);
  return { files, launch, sha };
}

/** The MR's base in the --repo checkout: `git merge-base <main> <head>`. A shallow clone or an unfetched main has none. */
function mergeBase(repoGit: Git, main: string, head: string, repoRoot: string): string {
  const base = repoGit(["merge-base", main, head])?.trim();
  if (!base) throw new Error(`review-scope: no merge base of ${main} and ${head} in ${repoRoot} (${main} not fetched, or a shallow clone); fetch it and run again`);
  return base;
}

/**
 * The repository the MR's base is read from (480-S1-2, GitLab #2639): the checkout the tool runs from whenever it holds
 * that commit, so the checkout under review decides only its head's bytes; else the --repo checkout.
 */
function trustedBaseGit(repoGit: Git, base: string): Git {
  return repoGit === git || git(["cat-file", "-e", `${base}^{commit}`]) !== undefined ? git : repoGit;
}

/**
 * GitLab #1961: an MR is rated by its base's rule code. The running rule code (this CLI and its closure, clean at this
 * checkout's HEAD) is compared with the base's blob for every file of its own closure and of the closure the base's
 * sources import, and for every file of its own tsconfig.json `extends` chain (GitLab #2613). That covers a head that
 * changes rule code (one committed line in `riskTier` made a High MR answer Low, with no review, and the gate pass), a
 * main checkout behind the base, which would answer silently with older rules, and one ahead of it, which ratedAnswer
 * rates by both rule sets (GitLab #2833). A change that leaves a closure file's content alone (a mode change) is the
 * same. The head's copy is never run: its code would run inside the process that prints the answer. Returns the files
 * that differ, the base's closure, and the `ruleCode` line for an answer with none, which the code that ran writes, so
 * it proves nothing.
 */
function ruleCodeFor(head: string, base: string, repoGit: Git, code: RuleCode): { differing: string[]; baseClosure: string[]; line: string } {
  const baseGit = trustedBaseGit(repoGit, base);
  const baseTree = commitReader(baseGit, base);
  const baseClosure = batched(() => importClosure(ENTRY, (path) => baseTree.read(path)));
  const files = [...new Set([...code.files, ...baseClosure])].sort();
  const blob = (gitFn: Git, sha: string, path: string): string | undefined => gitFn(["rev-parse", "--verify", `${sha}:${path}`])?.trim();
  // The running checkout's tsconfig chain is enough: every file it names is tracked at that exact path, neither a link
  // nor under one (launchConfigChain refuses anything else, 498-S1-1), so where the base's chain names another file,
  // the first file whose `extends` differs is in both chains and differs itself. tsconfig.json absent from both commits
  // is the same in both (tsx then reads none); every other file compared is a closure module or a chain file at HEAD.
  const differing = code.sha === base ? [] : files.filter((path) => {
    const running = blob(git, code.sha, path);
    const based = blob(baseGit, base, path);
    return running === undefined ? !(path === LAUNCH_ROOT && based === undefined) : running !== based;
  });
  const where = code.sha === head ? "the MR's head" : resolve(ROOT);
  return { differing, baseClosure, line: `rule code at ${code.sha} (${where}, ${files.length} files): ${differing.length === 0 ? "the same as" : `differs from`} the MR's base ${base}` };
}

/** The parts of an answer two rule sets must agree on (GitLab #2833): the tier, the reviews owed and the operator's sign-off. */
type Rating = { tier: Tier; reviews: readonly Review[]; operatorSignoff: "required" | "not-required" };

/** `answer` as a Rating, or undefined when it is not one: a base's answer of another shape is not compared. */
function ratingOf(answer: unknown, owed: (reviews: readonly Review[]) => readonly Review[]): Rating | undefined {
  if (typeof answer !== "object" || answer === null) return undefined;
  const { tier, reviews, operatorSignoff } = answer as Record<string, unknown>;
  if (!TIERS.includes(tier as Tier) || !Array.isArray(reviews) || !reviews.every((r) => REVIEWS.includes(r as Review))) return undefined;
  if (operatorSignoff !== "required" && operatorSignoff !== "not-required") return undefined;
  return { tier: tier as Tier, reviews: owed(reviews as Review[]), operatorSignoff };
}

/** What each rule set's rating holds that the other's does not; empty when they agree. */
function ratingDifferences(newer: Rating, older: Rating): string[] {
  const only = (a: Rating, b: Rating): Review[] => a.reviews.filter((review) => !b.reviews.includes(review));
  return [
    ...(newer.tier === older.tier ? [] : [`tier ${newer.tier} by the newer rules, ${older.tier} by the base's`]),
    ...(only(newer, older).length === 0 ? [] : [`the newer rules add the review(s) ${only(newer, older).join(", ")}`]),
    ...(only(older, newer).length === 0 ? [] : [`the base's rules add the review(s) ${only(older, newer).join(", ")}`]),
    ...(newer.operatorSignoff === older.operatorSignoff ? [] : [`operator sign-off ${newer.operatorSignoff} by the newer rules, ${older.operatorSignoff} by the base's`]),
  ];
}

const describeRating = (rating: Rating): string => `tier ${rating.tier}, reviews ${rating.reviews.length === 0 ? "none" : rating.reviews.join(", ")}, operator sign-off ${rating.operatorSignoff}`;

/**
 * The MR's answer and its `ruleCode` line (GitLab #1961, #2833). With the base's rule code the same as the running code's,
 * the running code answers alone. Otherwise the running code (the newer rules) answers, the base's rule functions rate the
 * same diff from the same trees, and the answer stands only when both rate it the same tier, owe the same reviews (`owed`:
 * the gate adds the acceptance verifier for an MR that closes an issue) and agree on the operator's sign-off; rule sets
 * that both rate but disagree are refused naming what each adds, so the newer rules are never skipped.
 *
 * The base's code runs in this process, and every checkout of an MR shares this repository's objects and refs, so nothing
 * that store or a ref says is taken on trust here (64-S1-1, 64-R1-1). `mainSha` is main's tip as the caller read it from
 * GitHub (`--main-sha`). From it the first-parent chain is read commit by commit, each commit's bytes hashed against its
 * id and each link checked against the commit's own first `parent` line; the running commit and the base must both be on
 * that chain, the base no newer than the running commit. The running code's files on disk must hash to the blobs the
 * running commit's tree names, and the base's modules are read from the base's tree, each tree and blob hashed against its
 * id on the way down; the modules are compiled and loaded from memory, never from a file (verifiedBaseFiles, loadRules).
 *
 * Any other outcome is the refusal GitLab #1961 gave before: the tool runs from the MR's head, this file or the
 * TypeScript configuration differs (they run as this checkout's only), no `--main-sha` is given, the running commit or the
 * base is not on main's chain from it, an object on the way does not hash to its id or is missing, the running files are
 * not the running commit's, or the base's rule code does not load, throws, or answers in another shape.
 */
async function ratedAnswer(diff: string, repo: { gitFn: Git; root: string }, base: string, head: string, code: RuleCode, owed: (reviews: readonly Review[]) => readonly Review[], mainSha: string | undefined) {
  const check = ruleCodeFor(head, base, repo.gitFn, code);
  if (check.differing.length === 0) return { answer: commitAnswer(diff, repo, base, head, code), ruleCode: check.line };
  const whose = code.sha === head ? "the MR's head, which changes it" : `${resolve(ROOT)} at ${code.sha}`;
  const prefix = `review-scope: the rule code this tool runs (${whose}) is not the MR's base ${base} in ${check.differing.join(", ")}`;
  const refuse: (why: string) => never = (why) => {
    throw new Error(`${prefix}, and the MR was not rated by both rule sets: ${why}. Run the tool from a clean checkout of main at the base (fast-forward that checkout, or rebase the MR onto current main) and name the MR's checkout with --repo ${repo.root}.`);
  };
  const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error));
  if (code.sha === head) refuse("the tool runs from the MR's head, whose rule code is the MR's own");
  const fixed = check.differing.filter((path) => path === ENTRY || path === LAUNCH_ROOT || code.launch.includes(path));
  if (fixed.length > 0) refuse(`${fixed.join(", ")} differ${fixed.length === 1 ? "s" : ""}, and only the base's rule modules are loaded beside this checkout's; this file and the TypeScript configuration run as this checkout's`);
  if (!mainSha) refuse("no --main-sha names main's tip as GitHub reports it, so neither the running commit nor the base is shown to be one main pointed at");
  let files: Map<string, string>;
  try {
    files = verifiedBaseFiles(mainSha, code, base);
  } catch (error) {
    return refuse(reason(error));
  }
  const answer = commitAnswer(diff, repo, base, head, code);
  const newer = ratingOf(answer, owed)!;
  let loaded: { rules: RuleSet; release: () => void };
  try {
    loaded = await loadRules(files);
  } catch (error) {
    return refuse(`its rule code did not load from ${base}: ${reason(error)}`);
  }
  let older: Rating | undefined;
  try {
    older = ratingOf(commitAnswer(diff, repo, base, head, code, loaded.rules), owed);
  } catch (error) {
    return refuse(`its rule code threw rating the MR: ${reason(error)}`);
  } finally {
    loaded.release();
  }
  if (!older) refuse("its rule code's answer is not a tier, reviews and sign-off this tool compares");
  const differences = ratingDifferences(newer, older);
  if (differences.length > 0) throw new Error(`${prefix}. Rated by both rule sets, this checkout's (the newer) and the base's, the answers differ: ${differences.join("; ")}. The newer rules are not skipped: rebase the MR onto current main and run the reviews they require.`);
  return { answer, ruleCode: `${check.line} in ${check.differing.join(", ")}; rated by both rule sets, this checkout's and the base's (both on main's first-parent history from ${mainSha}, every object read hashed against its id), which agree: ${describeRating(newer)}` };
}

const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** The id git gives `bytes` as an object of `type`, in the object format of an id `length` characters long. */
const objectId = (type: string, bytes: Buffer, length: number): string => createHash(length === 64 ? "sha256" : "sha1").update(`${type} ${bytes.length}\0`).update(bytes).digest("hex");
const blobId = (bytes: Buffer, length: number): string => objectId("blob", bytes, length);

const readBytes = (path: string): Buffer | undefined => {
  try {
    return readFileSync(path);
  } catch {
    return undefined;
  }
};

/**
 * GitLab #2833 (64-S1-1): the objects `ids` name, of `type`, read as stored through this checkout's git in one
 * `cat-file --batch`, each hashed against its id. A missing object, another type, an answer of any other shape or bytes
 * that do not hash to their id throws: git does not check an object against its id on an ordinary read (GitLab #2661).
 */
function verifiedObjects(type: "commit" | "tree" | "blob", ids: readonly string[]): Map<string, Buffer> {
  const wanted = [...new Set(ids)];
  const bad = wanted.find((id) => !OBJECT_ID.test(id));
  if (bad !== undefined) throw new Error(`${JSON.stringify(bad)} is not an object id`);
  const objects = new Map<string, Buffer>();
  if (wanted.length === 0) return objects;
  const out = git(["cat-file", "--batch"], { encoding: "latin1", input: `${wanted.join("\n")}\n` });
  if (out === undefined) throw new Error("git cat-file --batch failed");
  let at = 0;
  for (const id of wanted) {
    const eol = out.indexOf("\n", at);
    const header = eol < 0 ? null : /^([0-9a-f]+) ([a-z]+) (0|[1-9]\d{0,11})$/.exec(out.slice(at, eol));
    if (!header || header[1] !== id || header[2] !== type) throw new Error(`the ${type} ${id} is missing from this repository or not a ${type}`);
    const end = eol + 1 + Number(header[3]);
    if (out.charAt(end) !== "\n") throw new Error(`git cat-file --batch answered ${id} in an unexpected shape`);
    const bytes = Buffer.from(out.slice(eol + 1, end), "latin1");
    if (objectId(type, bytes, id.length) !== id) throw new Error(`the ${type} ${id} the object store holds does not hash to that id; the repository's objects are damaged or forged`);
    objects.set(id, bytes);
    at = end + 1;
  }
  return objects;
}

/**
 * Main's first-parent chain from `tip` down to the oldest of `wanted` that git lists on it, as a map from each commit to
 * its place (0 is `tip`) and its tree. git lists the candidates; each is then read as a verified commit, and each link
 * is checked against the commit's own first `parent` line, so the chain is the one `tip`'s bytes name, whatever the
 * store or a ref says.
 */
function verifiedFirstParents(tip: string, wanted: readonly string[]): Map<string, { at: number; tree: string }> {
  const listed = git(["rev-list", "--first-parent", tip])?.split("\n").filter(Boolean);
  if (!listed || listed[0] !== tip) throw new Error(`git rev-list --first-parent ${tip} failed; fetch main and run again`);
  const last = Math.max(-1, ...wanted.map((sha) => listed.indexOf(sha)));
  const ids = listed.slice(0, last + 1);
  const commits = verifiedObjects("commit", ids);
  const chain = new Map<string, { at: number; tree: string }>();
  ids.forEach((id, at) => {
    const header = commits.get(id)!.toString("latin1").split("\n\n", 1)[0]!.split("\n");
    const tree = /^tree ([0-9a-f]+)$/.exec(header[0] ?? "")?.[1];
    if (!tree) throw new Error(`the commit ${id} names no tree`);
    const parent = header.find((line) => line.startsWith("parent "))?.slice("parent ".length);
    if (at + 1 < ids.length && parent !== ids[at + 1]) throw new Error(`the first parent of ${id} is not ${ids[at + 1]}, which git listed after it`);
    chain.set(id, { at, tree });
  });
  return chain;
}

/** A tree read through verified objects: the blob id at a path, and the bytes of the regular file there. */
type VerifiedTree = { id(path: string): string | undefined; read(path: string): Buffer | undefined };

function verifiedTree(root: string): VerifiedTree {
  const trees = new Map<string, Map<string, { mode: string; id: string }>>();
  const entries = (id: string): Map<string, { mode: string; id: string }> => {
    const known = trees.get(id);
    if (known) return known;
    const bytes = verifiedObjects("tree", [id]).get(id)!;
    const width = id.length / 2;
    const listed = new Map<string, { mode: string; id: string }>();
    for (let at = 0; at < bytes.length;) {
      const space = bytes.indexOf(0x20, at);
      const nul = bytes.indexOf(0, space);
      if (space < 0 || nul < 0 || nul + 1 + width > bytes.length) throw new Error(`the tree ${id} is not a tree's bytes`);
      listed.set(bytes.subarray(space + 1, nul).toString("utf8"), { mode: bytes.subarray(at, space).toString("latin1"), id: bytes.subarray(nul + 1, nul + 1 + width).toString("hex") });
      at = nul + 1 + width;
    }
    trees.set(id, listed);
    return listed;
  };
  // A regular file's blob id; a path through or at a link, a submodule or a tree is none.
  const id = (path: string): string | undefined => {
    const parts = path.split("/");
    let tree = root;
    for (const [i, part] of parts.entries()) {
      const entry = entries(tree).get(part);
      if (!entry) return undefined;
      if (i === parts.length - 1) return entry.mode === "100644" || entry.mode === "100755" ? entry.id : undefined;
      if (entry.mode !== "40000") return undefined;
      tree = entry.id;
    }
    return undefined;
  };
  return {
    id,
    read: (path) => {
      const blob = id(path);
      return blob === undefined ? undefined : verifiedObjects("blob", [blob]).get(blob);
    },
  };
}

/**
 * The base's copy of this file's import closure, keyed by path, once the running commit and the base are shown to be on
 * main's first-parent chain from `mainSha` (the base no newer), the running code's files on disk are the running commit's
 * blobs, and this file and the TypeScript configuration are the same at both, every object read hashed against its id.
 * Throws the reason otherwise.
 */
function verifiedBaseFiles(mainSha: string, code: RuleCode, base: string): Map<string, string> {
  const chain = verifiedFirstParents(mainSha, [code.sha, base]);
  if (!chain.has(code.sha)) throw new Error(`the commit this tool runs, ${code.sha}, is not on main's first-parent history from ${mainSha}`);
  if (!chain.has(base)) throw new Error(`the base is not on main's first-parent history from ${mainSha}`);
  if (chain.get(base)!.at < chain.get(code.sha)!.at) throw new Error(`the base is newer on main than ${code.sha}, the commit this tool runs`);
  const running = verifiedTree(chain.get(code.sha)!.tree);
  const based = verifiedTree(chain.get(base)!.tree);
  // The code that runs is the files on disk, so each is hashed here against the running commit's verified tree.
  const notCommitted = code.files.filter((path) => {
    const want = running.id(path);
    const bytes = readBytes(resolve(ROOT, path));
    return want === undefined ? bytes !== undefined : bytes === undefined || blobId(bytes, want.length) !== want;
  });
  if (notCommitted.length > 0) throw new Error(`the running files ${notCommitted.join(", ")} are not the blobs of ${code.sha}`);
  const changed = [...new Set([ENTRY, LAUNCH_ROOT, ...code.launch])].filter((path) => running.id(path) !== based.id(path));
  if (changed.length > 0) throw new Error(`${changed.join(", ")} differ between the running commit and the base, read from verified trees`);
  const files = new Map<string, string>();
  for (const path of importClosure(ENTRY, (file) => based.read(file)?.toString("utf8"))) files.set(path, based.read(path)!.toString("utf8"));
  return files;
}

/**
 * GitLab #2833 (64-S1-1): the rule functions of `files` (a commit's import closure, keyed by path), compiled with
 * typescript's transpileModule and served to Node's module loader from memory under a URL no file has, so no other
 * process can change a module between its check and its load. A relative import resolves only to another of `files`;
 * any other import resolves as this file's own does, from this checkout's packages. `release` removes the hooks.
 */
async function loadRules(files: ReadonlyMap<string, string>): Promise<{ rules: RuleSet; release: () => void }> {
  const root = posix.join("/harvey-review-scope-base", randomUUID());
  const prefix = `${pathToFileURL(root).href}/`;
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier.startsWith(prefix)) return { url: specifier, shortCircuit: true };
      if (!context.parentURL?.startsWith(prefix)) return next(specifier, context);
      if (!specifier.startsWith("./") && !specifier.startsWith("../")) return next(specifier, { ...context, parentURL: import.meta.url });
      const path = posix.join(posix.dirname(context.parentURL.slice(prefix.length)), specifier);
      const file = [path.replace(/\.js$/, ".ts"), path].find((candidate) => files.has(candidate));
      if (file === undefined) throw new Error(`${path}, imported by ${context.parentURL.slice(prefix.length)}, is not in the base's import closure`);
      return { url: `${prefix}${file}`, shortCircuit: true };
    },
    load(url, context, next) {
      if (!url.startsWith(prefix)) return next(url, context);
      const path = url.slice(prefix.length);
      const source = files.get(path);
      if (source === undefined) throw new Error(`${path} is not in the base's import closure`);
      return { format: "module", source: ts.transpileModule(source, { fileName: path, compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2023 } }).outputText, shortCircuit: true };
    },
  });
  try {
    const library = (await import(pathToFileURL(posix.join(root, "src", "review-scope.ts")).href)) as Record<string, unknown>;
    const verify = (await import(pathToFileURL(posix.join(root, "src", "local-verify.ts")).href)) as Record<string, unknown>;
    const rules = { parseUnifiedDiff: library.parseUnifiedDiff, reviewAnswer: library.reviewAnswer, parseTreeListing: library.parseTreeListing, underLink: library.underLink, isFocusedLocalVerificationPath: verify.isFocusedLocalVerificationPath };
    const missing = Object.entries(rules).filter(([, value]) => typeof value !== "function").map(([name]) => name);
    if (missing.length > 0) throw new Error(`its modules export no function ${missing.join(", ")}`);
    return { rules: rules as RuleSet, release: () => hooks.deregister() };
  } catch (error) {
    hooks.deregister();
    throw error;
  }
}

/**
 * Tier and security trigger for a diff piped in, with every input read from the repository's HEAD commit
 * (GitLab #1939), as the gate reads them from its head: an edited working tree changes nothing. HEAD must be
 * the diff's head, checked per changed file against the post-image blob id the diff's `index` line names.
 */
async function checkoutAnswer(piped: string) {
  const { repoGit, root, code } = repositoryGit();
  const head = repoGit(["rev-parse", "--verify", "HEAD^{commit}"])?.trim();
  if (!head) throw new Error("review-scope: this checkout has no readable HEAD commit to read the tier inputs from");
  const main = arg("--main") ?? "origin/main";
  if (!REF.test(main)) usage(`--main is not a ref name: "${main}"`);
  const base = mergeBase(repoGit, main, head, root);
  // 495-R3-3: with nothing piped, the diff is the gate's own, read through the same runner, so no setting of the checkout
  // under review shapes it; a piped diff is the caller's git's, and its file list is taken as given.
  const diff = piped.trim() ? piped : repoGit([...DIFF, `${base}...${head}`]);
  if (diff === undefined) throw new Error(`review-scope: git diff ${base}...${head} failed`);
  if (!diff.trim()) throw new Error(`review-scope: ${base}...${head} changes nothing, so there is no merge request diff to rate`);
  const files = parseUnifiedDiff(diff);
  const notHead = files.filter((file) => file.postImage && !file.symlink && !(repoGit(["rev-parse", "--verify", `${head}:${file.path}`])?.trim() ?? "").startsWith(file.postImage)).map((file) => file.path);
  if (notHead.length > 0) throw new Error(`review-scope: this checkout is not the diff's head; differing: ${notHead.join(", ")}. Run it from a checkout of the MR's head sha.`);
  const { answer, ruleCode } = await ratedAnswer(diff, { gitFn: repoGit, root }, base, head, code, (reviews) => reviews, mainShaArg());
  return { ...answer, ruleCode };
}

// A blob's content by its id, kept per repository (480-S1-2): bytes one repository's git returned are never served as
// another's. The rule data is read from up to three commits, which share most files, so a shared file is read once.
// `wanted` holds the ids a pass of `batched` asked for and had not read; `trees` each commit's listing, by the rule set
// that parsed it (GitLab #2833) and the sha given.
type Listing = { tree: Map<string, string>; links: Set<string>; longest: number };
type BlobStore = { blobs: Map<string, string | undefined>; wanted: Set<string>; trees: Map<RuleSet, Map<string, Listing>> };
const stores = new WeakMap<Git, BlobStore>();
const storeOf = (gitFn: Git): BlobStore => {
  const known = stores.get(gitFn);
  if (known) return known;
  const store: BlobStore = { blobs: new Map(), wanted: new Set(), trees: new Map() };
  stores.set(gitFn, store);
  return store;
};
/** The repositories whose blobs the running pass of `batched` wants; undefined outside one, when a read runs at once. */
let wanting: Set<Git> | undefined;

/**
 * GitLab #2750: `compute`'s result, from a pass that read every blob it asked for. A pass that asks for a blob not yet
 * read gets undefined for it, as for an absent file, and is thrown away, together with anything it returned or threw;
 * the blobs it wanted are then read in one `git cat-file --batch` per repository (readBlobs, each checked against its id),
 * any the batch does not answer read alone as before, and `compute` runs again. Each pass reads every blob the last one
 * wanted, so the passes end, and git starts once per repository per step of the deepest walk the answer makes (an import
 * closure's depth), not once per file. `compute` reads trees and nothing else, so a pass thrown away leaves no trace.
 */
function batched<T>(compute: () => T): T {
  if (wanting) return compute();
  for (;;) {
    const wants = new Set<Git>();
    wanting = wants;
    let outcome: { value: T } | { error: unknown };
    try {
      outcome = { value: compute() };
    } catch (error) {
      outcome = { error };
    } finally {
      wanting = undefined;
    }
    if (wants.size === 0) {
      if ("error" in outcome) throw outcome.error;
      return outcome.value;
    }
    for (const gitFn of wants) {
      const store = storeOf(gitFn);
      const ids = [...store.wanted];
      store.wanted.clear();
      const served = readBlobs(gitFn, ids);
      for (const id of ids) store.blobs.set(id, served.has(id) ? served.get(id) : gitFn(["cat-file", "blob", id]));
    }
  }
}

/**
 * Read files of one commit, not of a working tree that may differ from it; gitIn reads past a `git replace` (GitLab #2639).
 * The listing is parsed, and links are found, by `rules` (GitLab #2833: the base's, when rating by its rule set).
 */
function commitReader(gitFn: Git, sha: string, rules: RuleSet = RUNNING): TreeReader {
  const store = storeOf(gitFn);
  const trees = store.trees.get(rules) ?? new Map<string, Listing>();
  store.trees.set(rules, trees);
  let listed = trees.get(sha);
  const files = (): Map<string, string> => {
    if (listed) return listed.tree;
    const listing = gitFn(["ls-tree", "-r", "--full-tree", "-z", sha]);
    if (listing === undefined) throw new Error(`review-scope: git ls-tree of ${sha} failed, so its files are unreadable`);
    const links = new Set<string>();
    const tree = rules.parseTreeListing(listing, links);
    listed = { tree, links, longest: [...links].reduce((most, link) => Math.max(most, link.length), 0) };
    trees.set(sha, listed);
    return tree;
  };
  return {
    read: (path) => {
      const id = files().get(path);
      if (id === undefined) return undefined;
      if (!store.blobs.has(id)) {
        if (wanting) {
          store.wanted.add(id);
          wanting.add(gitFn);
          return undefined;
        }
        store.blobs.set(id, gitFn(["cat-file", "blob", id]));
      }
      return store.blobs.get(id);
    },
    list: (dir) => {
      const prefix = dir === "" ? "" : `${dir}/`;
      return [...new Set([...files().keys()].filter((path) => path.startsWith(prefix)).map((path) => path.slice(prefix.length).split("/")[0]!))];
    },
    // 498-S1-1, 516-S2-2: the path itself or any directory above it is a symbolic link in the tree.
    linked: (path) => {
      files();
      return rules.underLink(path, listed!.links, listed!.longest);
    },
  };
}

/**
 * Tier and security trigger for a diff (GitLab #2609). Each changed file is read from the commit `head`; the rule
 * data (CLAUDE.md, the spawn policy, the renderer, the guards and the rule code's closure) from `base`, from the
 * checkout the tool runs from when its HEAD is a third commit (main ahead of the base), and from `head`, and each path
 * takes the highest answer. The base is read through the running checkout's own git whenever it holds that commit
 * (480-S1-2), so the checkout under review decides only its head's bytes; each label names the repository read. `rules`
 * are the rule functions that rate it (GitLab #2833: the base's, for the second rating ratedAnswer makes).
 */
function commitAnswer(diff: string, repo: { gitFn: Git; root: string }, base: string, head: string, running?: RuleCode, rules: RuleSet = RUNNING) {
  const baseGit = trustedBaseGit(repo.gitFn, base);
  const store = (where: string): string => `read from the repository at ${where}`;
  const trusted: [TierSource, ...TierSource[]] = [{ label: `the MR's base ${base} (${store(baseGit === git ? resolve(ROOT) : repo.root)})`, reader: commitReader(baseGit, base, rules) }];
  if (running && running.sha !== base && running.sha !== head) trusted.push({ label: `${resolve(ROOT)} at ${running.sha}, the checkout the tool runs from (${store(resolve(ROOT))})`, reader: commitReader(git, running.sha, rules) });
  const files = rules.parseUnifiedDiff(diff);
  const headTree = commitReader(repo.gitFn, head, rules);
  return batched(() => rules.reviewAnswer(files, trusted, { label: `the MR's head ${head} (${store(repo.root)})`, reader: headTree }, rules.isFocusedLocalVerificationPath));
}

/** --main-sha: main's tip as the caller read it from GitHub (GitLab #2833), a full 40- or 64-character sha when given. */
function mainShaArg(): string | undefined {
  const sha = arg("--main-sha");
  if (sha !== undefined && !OBJECT_ID.test(sha)) usage(`--main-sha must be a full commit sha, not "${sha}"`);
  return sha;
}

function verdictValues(): string[] {
  return process.argv.flatMap((token, i) => (token === "--verdict" && process.argv[i + 1] !== undefined ? [process.argv[i + 1]!] : []));
}

async function gate() {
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
  const base = mergeBase(repoGit, main, head, root);
  const diff = repoGit([...DIFF, `${base}...${head}`]);
  if (diff === undefined) throw new Error(`review-scope: git diff ${base}...${head} failed`);
  if (!diff.trim()) throw new Error(`review-scope: ${base}...${head} changes nothing, so there is no merge request diff to gate`);
  if (!process.stdin.isTTY) {
    const piped = readFileSync(0, "utf8");
    if (piped !== "" && piped !== diff) throw new Error(`review-scope: the diff on stdin is not the MR's full diff (git diff --text --no-ext-diff --no-textconv --unified=0 ${base}...${head}); the gate computes it, so pipe nothing`);
  }
  // !246 review 246-S3-1: every tier input is read from a commit, so an uncommitted edit changes nothing. Each changed
  // file is the head's; the rule data is read from the base, main and the head, and the highest answer kept (GitLab #2609).
  // Operator ruling on GitLab #1921: the acceptance verifier runs on every MR that closes an issue, whatever its tier.
  const owed = (reviews: readonly Review[]): Review[] => (closes.length > 0 && !reviews.includes("acceptance") ? [...reviews.filter((r) => r !== "operator"), "acceptance", ...reviews.filter((r) => r === "operator")] : [...reviews]);
  const { answer: result, ruleCode } = await ratedAnswer(diff, { gitFn: repoGit, root }, base, head, code, owed, mainShaArg());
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
  const required = owed(result.reviews);
  const missing = required.filter((review) => !reviews.some((r) => r.pass === review && r.binding !== "stale"));
  console.log(JSON.stringify({ head_sha: head, closes, tier: result.tier, reviews_required: required, operatorSignoff: result.operatorSignoff, operatorSignoffReasons: result.operatorSignoffReasons, reviews, missing, ok: missing.length === 0, paths: result.paths, securityPass: result.securityPass, matches: result.matches, ruleData: result.ruleData, ruleCode }, null, 2));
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
    const result = commitAnswer(diff, { gitFn: git, root: resolve(ROOT) }, `${merge}^1`, merge);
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
  if (process.argv.includes("--list")) console.log(JSON.stringify(Object.fromEntries([...securityGuardPaths(), ...securityDecidingPaths(), ...securityNamedFiles(), ...[...securityInstalledDirectories()].map(([dir, why]) => [`${dir}/`, why] as const)]), null, 2));
  else if (mode === "gate") await gate();
  else if (mode === "history") history();
  else console.log(JSON.stringify(await checkoutAnswer(process.stdin.isTTY ? "" : readFileSync(0, "utf8")), null, 2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
