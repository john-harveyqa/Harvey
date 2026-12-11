import "./sync-stdio.js";
import { readFileSync, realpathSync } from "node:fs";
import { relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { storedObjectsGit } from "../client-git.js";
import { statSafe } from "../fs-walk.js";
import { isFocusedLocalVerificationPath } from "../local-verify.js";
import { importClosure, launchConfigChain, parseTreeListing, parseUnifiedDiff, readBlobs, reviewAnswer, reviewBinding, securityDecidingPaths, securityGuardPaths, securityInstalledDirectories, securityNamedFiles, underLink, type Binding, type Git, type Review, type Tier, type TierSource, type TreeReader } from "../review-scope.js";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";

// GitLab #1920 (security trigger) and #1921 (risk tiers, review binding). Three modes:
//
//   tools/harvey-tsx src/cli/review-scope.ts --repo <head checkout> [--main <ref>] < /dev/null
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
//     (exit 1), not followed (498-S1-1); an ignored copy on disk counts as edited. That set must also be the MR's base's,
//     file for file, where the base is `git merge-base <main> <head>` in the --repo checkout (--main,
//     default origin/main): a head that changes one of those files, or a main checkout behind or ahead of the base in
//     one, exits 1 naming the files (GitLab #1961); a tsconfig absent from both is the same. Not compared: the
//     launcher, package.json, the lockfile and node_modules (the packages it imports and tsx itself), the .pnpmfile.mjs
//     guard, and the Node binary. Run it from a clean checkout of main at the MR's base and name the MR's checkout with
//     --repo. `ruleCode` reports which checkout's rule code answered; the code that ran writes it, so it is
//     not proof of where the tool ran. Started from the MR's own checkout, a tsconfig `paths` entry there that hands an
//     import to the MR's own file runs that file before any of these checks, so that run's answer, refusal or not, proves nothing.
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
//     binding, not the verdicts' content. --main (default origin/main) is the base a rebase moved, and the
//     base whose rule code the running code must be, as in tier mode.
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
const MODE_FLAGS: Readonly<Record<(typeof MODES)[number], readonly string[]>> = { tier: ["--list", "--repo", "--main"], gate: ["--head", "--main", "--verdict", "--repo", "--closes"], history: ["--merges", "--main"] };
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
 * GitLab #1961: an MR is rated only by its base's rule code. The running rule code (this CLI and its closure, clean
 * at this checkout's HEAD) must hold the base's blob for every file of its own closure and of the closure the base's
 * sources import, and for every file of its own tsconfig.json `extends` chain (GitLab #2613); any difference is
 * refused. That covers a head that changes rule code (one committed line in
 * `riskTier` made a High MR answer Low, with no review, and the gate pass), a main checkout behind the base, which
 * would answer silently with older rules, and one ahead of it. A change that leaves a closure file's content alone
 * (a mode change) is answered. The head's copy is never run beside the base's: its code would run inside the
 * process that prints the answer. Returns the `ruleCode` line, which the code that ran writes, so it proves nothing.
 */
function ruleCodeFor(head: string, base: string, repoGit: Git, repoRoot: string, code: RuleCode): string {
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
  if (differing.length > 0) {
    const whose = code.sha === head ? "the MR's head, which changes it" : `${resolve(ROOT)} at ${code.sha}`;
    throw new Error(`review-scope: the rule code this tool runs (${whose}) is not the MR's base ${base} in ${differing.join(", ")}, so it would rate the MR with rules its base does not have. Run the tool from a clean checkout of main at the base (fast-forward that checkout, or rebase the MR onto current main) and name the MR's checkout with --repo ${repoRoot}.`);
  }
  const where = code.sha === head ? "the MR's head" : resolve(ROOT);
  return `rule code at ${code.sha} (${where}, ${files.length} files): the same as the MR's base ${base}`;
}

/**
 * Tier and security trigger for a diff piped in, with every input read from the repository's HEAD commit
 * (GitLab #1939), as the gate reads them from its head: an edited working tree changes nothing. HEAD must be
 * the diff's head, checked per changed file against the post-image blob id the diff's `index` line names.
 */
function checkoutAnswer(piped: string) {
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
  const ruleCode = ruleCodeFor(head, base, repoGit, root, code);
  return { ...commitAnswer(diff, { gitFn: repoGit, root }, base, head, code), ruleCode };
}

// A blob's content by its id, kept per repository (480-S1-2): bytes one repository's git returned are never served as
// another's. The rule data is read from up to three commits, which share most files, so a shared file is read once.
// `wanted` holds the ids a pass of `batched` asked for and had not read; `trees` each commit's listing, by the sha given.
type Listing = { tree: Map<string, string>; links: Set<string>; longest: number };
type BlobStore = { blobs: Map<string, string | undefined>; wanted: Set<string>; trees: Map<string, Listing> };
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

/** Read files of one commit, not of a working tree that may differ from it; gitIn reads past a `git replace` (GitLab #2639). */
function commitReader(gitFn: Git, sha: string): TreeReader {
  const store = storeOf(gitFn);
  let listed = store.trees.get(sha);
  const files = (): Map<string, string> => {
    if (listed) return listed.tree;
    const listing = gitFn(["ls-tree", "-r", "--full-tree", "-z", sha]);
    if (listing === undefined) throw new Error(`review-scope: git ls-tree of ${sha} failed, so its files are unreadable`);
    const links = new Set<string>();
    const tree = parseTreeListing(listing, links);
    listed = { tree, links, longest: [...links].reduce((most, link) => Math.max(most, link.length), 0) };
    store.trees.set(sha, listed);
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
      return underLink(path, listed!.links, listed!.longest);
    },
  };
}

/**
 * Tier and security trigger for a diff (GitLab #2609). Each changed file is read from the commit `head`; the rule
 * data (CLAUDE.md, the spawn policy, the renderer, the guards and the rule code's closure) from `base`, from the
 * checkout the tool runs from when its HEAD is a third commit (main ahead of the base), and from `head`, and each path
 * takes the highest answer. The base is read through the running checkout's own git whenever it holds that commit
 * (480-S1-2), so the checkout under review decides only its head's bytes; each label names the repository read.
 */
function commitAnswer(diff: string, repo: { gitFn: Git; root: string }, base: string, head: string, running?: RuleCode) {
  const baseGit = trustedBaseGit(repo.gitFn, base);
  const store = (where: string): string => `read from the repository at ${where}`;
  const trusted: [TierSource, ...TierSource[]] = [{ label: `the MR's base ${base} (${store(baseGit === git ? resolve(ROOT) : repo.root)})`, reader: commitReader(baseGit, base) }];
  if (running && running.sha !== base && running.sha !== head) trusted.push({ label: `${resolve(ROOT)} at ${running.sha}, the checkout the tool runs from (${store(resolve(ROOT))})`, reader: commitReader(git, running.sha) });
  const files = parseUnifiedDiff(diff);
  const headTree = commitReader(repo.gitFn, head);
  return batched(() => reviewAnswer(files, trusted, { label: `the MR's head ${head} (${store(repo.root)})`, reader: headTree }, isFocusedLocalVerificationPath));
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
  const base = mergeBase(repoGit, main, head, root);
  const diff = repoGit([...DIFF, `${base}...${head}`]);
  if (diff === undefined) throw new Error(`review-scope: git diff ${base}...${head} failed`);
  if (!diff.trim()) throw new Error(`review-scope: ${base}...${head} changes nothing, so there is no merge request diff to gate`);
  if (!process.stdin.isTTY) {
    const piped = readFileSync(0, "utf8");
    if (piped !== "" && piped !== diff) throw new Error(`review-scope: the diff on stdin is not the MR's full diff (git diff --text --no-ext-diff --no-textconv --unified=0 ${base}...${head}); the gate computes it, so pipe nothing`);
  }
  const ruleCode = ruleCodeFor(head, base, repoGit, root, code);
  // !246 review 246-S3-1: every tier input is read from a commit, so an uncommitted edit changes nothing. Each changed
  // file is the head's; the rule data is read from the base, main and the head, and the highest answer kept (GitLab #2609).
  const result = commitAnswer(diff, { gitFn: repoGit, root }, base, head, code);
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
  else if (mode === "gate") gate();
  else if (mode === "history") history();
  else console.log(JSON.stringify(checkoutAnswer(process.stdin.isTTY ? "" : readFileSync(0, "utf8")), null, 2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
