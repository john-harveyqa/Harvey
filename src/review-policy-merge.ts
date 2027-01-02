// GitLab #3495, #3780: what the merge gate reads in the audited spawn policy (src/spawn-policy-store.ts) across a merge.
//
// The one kind of new commit a review verdict is carried across is a merge of main into the branch where a stamp is all
// that was resolved by hand. Two branches that change neighbouring statements of one source file leave its stamp in
// conflict, and resolving it takes such a merge; without the carry, that one file asked for every review and the sign-off
// again. So a verdict is carried across it when the gate shows, from git objects, that nobody chose anything in it:
//   1. The reviewed head is reached from the head along first parents through merge commits alone, each of two parents, the
//      second a commit main itself pointed at (main's first-parent chain) that the branch did not hold yet. Main is the
//      commit the caller names by its full sha, as GitHub reports it; without one nothing is carried.
//   2. Git's own merge of the two parents, run again here, gives the merge commit's tree in every path but stamps.
//   3. Each of those stamps is the one the spawn guard computes from the source the merge holds.
// Every other shape is refused with the condition that failed, and the verdict is stale, as before; a conflict in the rows
// is a choice about reviewed text. What the guard checks beyond stamps (that every spawn has a row) depends on no choice
// made in the merge; the hosted `verify` runs it.
//
// Two pull requests that change different statements of one file merge without a new stamp, so nobody need look at the two
// together. mergedPolicyErrors is what stands in for that look: the gate merges the head with main in memory and refuses a
// result whose stamps are not its sources' (operator ruling 2026-12-28 on GitLab #3780).
import { createHash } from "node:crypto";
import { automaticMerge, automaticMergeDifference } from "./client-git.js";
import { batched, commitReader } from "./review-scope-rating.js";
import { OBJECT_ID, type Binding, type Git } from "./review-scope.js";
import { sourceStamp } from "./spawn-policy-fingerprint.js";
import { readSpawnPolicy, SPAWN_POLICY_FOLDER, stampedSource, type PolicyTree } from "./spawn-policy-store.js";

class NotCarried extends Error {}
const refuse = (why: string): never => {
  throw new NotCarried(why);
};

type Merge = { merge: string; ours: string; main: string };
const lines = (output: string | undefined): string[] | undefined => output?.split("\n").filter(Boolean);
const named = (names: readonly string[]): string => names.slice(0, 5).map((name) => JSON.stringify(name)).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");
/** The merges of main between the two heads, oldest first (condition 1). */
function crossedMerges(reviewed: string, head: string, main: string, git: Git): Merge[] {
  const rows = lines(git(["rev-list", "--first-parent", "--parents", head, `^${reviewed}`])) ?? refuse("git rev-list of the new commits failed");
  const mainline = new Set(lines(git(["rev-list", "--first-parent", main])) ?? refuse(`git rev-list of ${main} failed`));
  let ours = reviewed;
  return rows.reverse().map((row) => {
    const [merge = "", ...parents] = row.split(" ");
    if (parents.length !== 2) refuse(`${merge} is not a merge of main: it has ${parents.length} parent(s), not two`);
    if (parents[0] !== ours) refuse(`the first parent of ${merge} is ${parents[0]}, not the previous head ${ours}`);
    const theirs = parents[1]!;
    if (!mainline.has(theirs)) refuse(`the other parent of ${merge}, ${theirs}, is not a commit of main (it is not on the first-parent history of ${main})`);
    const crossed = { merge, ours, main: theirs };
    ours = merge;
    return crossed;
  });
}

type ReadText = (path: string) => string | undefined;
/** The files of a commit or a tree, read from git's objects; a path that is a link, or lies under one, reads as no file. */
function textOf(git: Git, tree: string): ReadText {
  const reader = commitReader(git, tree);
  return (path) => (reader.linked(path) ? undefined : reader.read(path));
}

/** The policy a commit or a tree holds, read as textOf reads it. */
export function storedPolicyTree(git: Git, tree: string): PolicyTree {
  const listing = git(["ls-tree", "-r", "-z", "--name-only", "--full-tree", tree, "--", `${SPAWN_POLICY_FOLDER}/`]);
  if (listing === undefined) throw new Error(`git ls-tree of ${SPAWN_POLICY_FOLDER}/ at ${tree} failed`);
  return { folder: listing.split("\0").filter(Boolean), read: textOf(git, tree) };
}

// What decides the stored format: which fields and versions are read, what a stamp holds, and the printer behind a stamp.
const FORMAT_CODE = ["src/spawn-policy-store.ts", "src/spawn-policy-fingerprint.ts"] as const;
const LOCKFILE = "pnpm-lock.yaml";

/** The TypeScript version the root package resolves to in `lockfile`. */
function lockedTypeScript(lockfile: string | undefined): string | undefined {
  const root = /^ {2}\.:\n((?: {4,}.*\n|[ \t]*\n)*)/m.exec(lockfile ?? "")?.[1];
  return /^ {6}typescript:\n {8}specifier: .*\n {8}version: (.*)$/m.exec(root ?? "")?.[1];
}

/** What `merged` changes, against `main`, in what decides the stored format. A comment, which no stamp covers, is no change. */
function formatChanges(main: ReadText, merged: ReadText): string[] {
  const stamp = (path: string, text: string | undefined): string | undefined => (text === undefined ? undefined : sourceStamp(path, text));
  const [was, now] = [lockedTypeScript(main(LOCKFILE)), lockedTypeScript(merged(LOCKFILE))];
  return [
    ...FORMAT_CODE.filter((path) => stamp(path, main(path)) !== stamp(path, merged(path))),
    ...(was === now ? [] : [`the TypeScript version in ${LOCKFILE} (${was ?? "none"} to ${now ?? "none"}), whose printer stamps are made with`]),
  ];
}

/**
 * The errors of a merged policy, led by the cause when the merge changes what decides the stored format: this gate judges
 * with main's rules and never runs the head's code, so a policy written by the head's rules is refused here however right
 * it is, and the errors alone would send its author to re-stamp. Which way through such a change has is undecided
 * (GitLab #4368).
 */
function mergedErrors(errors: readonly string[], changes: readonly string[]): string[] {
  if (errors.length === 0 || changes.length === 0) return [...errors];
  return [`the merge with main changes what decides the spawn policy's format: ${changes.join("; ")}. This gate judges the merged policy by main's format and cannot judge another (GitLab #4368), so each error after this one can come from that change alone; where it does, no new stamp, review or merge of main clears it. The head's own spawn guard, on the merged tree, tells such an error from a stamp that is wrong under the new format too`, ...errors];
}

/**
 * What is wrong with the spawn policy of git's own merge of `head` into `main`, two commits `repos` hold between them; empty
 * when every stamp there is its source's. A merge with conflicts has no stamps to judge, so it is refused too.
 */
export function mergedPolicyErrors(repos: readonly string[], main: string, head: string): string[] {
  const errors = automaticMerge(repos, main, head, ({ conflicts, tree, git }) =>
    conflicts.length > 0
      ? [`the head does not merge cleanly with main's ${main} (${named(conflicts)}), so the merged spawn policy was not judged; merge main into the branch first`]
      : batched(() => mergedErrors(readSpawnPolicy(storedPolicyTree(git, tree)).errors.map(({ message }) => message), formatChanges(textOf(git, main), textOf(git, tree)))));
  return typeof errors === "string" ? [`the head was not merged with main's ${main}, so the merged spawn policy was not judged: ${errors}`] : errors;
}

/** Refuses unless each of `paths`, which the merge commit holds otherwise than git's own merge does, is its source's stamp (condition 3). */
function proveStamps(merge: string, paths: readonly string[], git: Git): void {
  const read = textOf(git, merge);
  const stamps = paths.map((path) => ({ path, source: stampedSource(path)! }));
  const found = batched(() => stamps.map(({ path, source }) => ({ path, source, stamp: read(path), text: read(source) })));
  for (const { path, source, stamp, text } of found) {
    if (stamp === undefined || !git(["ls-tree", "-z", "--full-tree", merge, "--", path])?.startsWith("100644 blob ")) refuse(`${path} is not an ordinary file at ${merge}`);
    if (text === undefined) return refuse(`${JSON.stringify(source)}, which ${path} stamps, is not an ordinary file at ${merge}`);
    if (stamp !== sourceStamp(source, text)) refuse(`${path} at ${merge} is not the stamp the spawn guard computes from the merged ${source}`);
  }
}

/**
 * Refuses a merge whose message could acknowledge an environment census row, which the hosted census reads from every commit
 * of the branch as a reviewer's word. The commit's stored bytes are read, not `git log`'s rendering of them, and must hash
 * to its id. An `encoding` header would make git show other text than those bytes, so it is refused too.
 */
function proveMessage(merge: string, git: Git): void {
  const raw = git(["cat-file", "commit", merge], { encoding: "latin1" }) ?? refuse(`the commit ${merge} was not read`);
  const bytes = Buffer.from(raw, "latin1");
  if (createHash("sha1").update(`commit ${bytes.length}\0`).update(bytes).digest("hex") !== merge) refuse(`the stored bytes of the commit ${merge} do not hash to its id`);
  if (/^encoding /m.test(raw.split("\n\n", 1)[0]!)) refuse(`the commit ${merge} declares a text encoding, so its message was not judged`);
  if (/census-ack/i.test(raw)) refuse(`the message of ${merge} names Census-Ack, which only a reviewed commit may`);
}

function proveMerge(crossed: Merge, repo: string, git: Git): void {
  const { merge, ours, main } = crossed;
  const bases = lines(git(["merge-base", "--all", ours, main])) ?? [];
  if (bases.length !== 1) refuse(`${ours} and ${main} have ${bases.length} merge bases, not one`);
  // `git merge` makes no commit for a branch that already holds the other side, so this one was built some other way.
  if (bases[0] === main) refuse(`${merge} merges ${main}, which the branch already held`);
  proveMessage(merge, git);
  const difference = automaticMergeDifference(repo, ours, main, merge);
  if (typeof difference === "string") return refuse(`git's own merge of ${ours} and ${main} was not recomputed: ${difference}`);
  const byHand = difference.conflicts.filter((path) => stampedSource(path) === undefined);
  if (byHand.length > 0) refuse(`${merge} resolved by hand a file that is no stamp of the spawn policy: ${named(byHand)}`);
  const extra = difference.differing.filter((path) => stampedSource(path) === undefined);
  if (extra.length > 0) refuse(`${merge} holds a change that is not git's own merge of its parents: ${named(extra)}`);
  proveStamps(merge, [...new Set([...difference.conflicts, ...difference.differing])], git);
}

/**
 * The binding of a verdict on `reviewed` to `head`, a descendant of it: `policy-merge` when every commit between them is a
 * merge of main of the shape above, else `stale`. `main` is main's tip as a full sha, the value of --main-sha: a ref of
 * `repo`, the checkout `git` reads, is not taken as an answer to which commits are main's.
 */
export function policyMergeBinding(reviewed: string, head: string, main: string | undefined, repo: string, git: Git): Binding {
  try {
    if (main === undefined || !OBJECT_ID.test(main)) return refuse("main's tip was not given as a full sha; run the gate again with --main-sha <main's tip, as GitHub reports it>");
    const merges = crossedMerges(reviewed, head, main, git);
    for (const crossed of merges) proveMerge(crossed, repo, git);
    const crossed = merges.map(({ merge, main }) => ({ merge, main }));
    return {
      binding: "policy-merge",
      detail: `carried from ${reviewed} across ${crossed.map(({ merge, main }) => `${merge} (a merge of main's ${main})`).join(", ")}: git's own merge everywhere but the spawn policy's stamps, each of which is its merged source's. The verdict did not see the commits of main merged there`,
      carried: { from: reviewed, merges: crossed },
    };
  } catch (error) {
    if (!(error instanceof NotCarried)) throw error;
    return { binding: "stale", detail: `the branch has commits since the reviewed head, and the verdict is not carried to it: ${error.message}` };
  }
}
