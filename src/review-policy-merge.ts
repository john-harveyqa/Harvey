// GitLab #3495: the one kind of new commit a review verdict is carried across.
//
// Almost every PR that touches a file starting a child process re-stamps src/secret-spawn-policy.json, so each merge to
// main puts the others in conflict there, and resolving it takes a merge of main into the branch. A PR that does not
// conflict merges on verdicts that never saw main's newer commits; a conflict in that one file asked for every review and
// the sign-off again. So a verdict is carried across such a merge when the gate shows, from git objects, that nobody chose
// anything in it:
//   1. The reviewed head is reached from the head along first parents through merge commits alone, each of two parents, the
//      second a commit main itself pointed at (main's first-parent chain) that the branch did not hold yet. Main is the
//      commit the caller names by its full sha, as GitHub reports it; without one nothing is carried.
//   2. Git's own merge of the two parents, run again here, gives the merge commit's tree in every path but the policy.
//   3. The policy is byte for byte the file derived here: main's file, in main's order, where only a row the branch had
//      changed differs. In such a row the text is main's with the branch's reviewed change applied field by field, and the
//      fingerprints are the ones the spawn guard computes from the files the merge holds.
// Every other shape is refused with the condition that failed, and the verdict is stale, as before. What the guard checks
// beyond fingerprints (that every spawn has a row) depends on no choice made in the merge; the hosted `verify` runs it.
import { createHash } from "node:crypto";
import { automaticMergeDifference } from "./client-git.js";
import { batched, commitReader } from "./review-scope-rating.js";
import { OBJECT_ID, readBlobs, SPAWN_POLICY, type Binding, type Git } from "./review-scope.js";
import { FINGERPRINT_VERSION, sourceFingerprint } from "./spawn-policy-fingerprint.js";

class NotCarried extends Error {}
const refuse = (why: string): never => {
  throw new NotCarried(why);
};

type Merge = { merge: string; ours: string; main: string };
type Row = Record<string, unknown>;
const KINDS = { entries: "callKey", templates: "templateKey" } as const;
type Kind = keyof typeof KINDS;
const KIND_NAMES = Object.keys(KINDS) as Kind[];
type Policy = { id: string; json: Row; rest: string; rows: Record<Kind, Map<string, Row>> };

const lines = (output: string | undefined): string[] | undefined => output?.split("\n").filter(Boolean);
const isRow = (value: unknown): value is Row => typeof value === "object" && value !== null && !Array.isArray(value);
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
const named = (names: readonly string[]): string => names.slice(0, 5).map((name) => JSON.stringify(name)).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");
/** The blob id of `json` as the policy file is written, so the comparison is of bytes, not of decoded text. */
const printedId = (json: unknown): string => {
  const bytes = Buffer.from(`${JSON.stringify(json, null, 2)}\n`, "utf8");
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
};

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

/** The policy a commit holds, as an ordinary file, its rows by key. */
function policyAt(commit: string, git: Git): Policy {
  const id = /^100644 blob ([0-9a-f]{40})\t[^\0]*\0$/.exec(git(["ls-tree", "-z", "--full-tree", commit, "--", SPAWN_POLICY]) ?? "")?.[1] ?? refuse(`${SPAWN_POLICY} is not an ordinary file at ${commit}`);
  const text = readBlobs(git, [id]).get(id) ?? refuse(`${SPAWN_POLICY} at ${commit} was not read`);
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch { /* refused below */ }
  if (!isRow(json)) return refuse(`${SPAWN_POLICY} at ${commit} is not a JSON object`);
  const policy = json;
  const rowsOf = (kind: Kind): Map<string, Row> => {
    const listed = policy[kind];
    if (!Array.isArray(listed) || !listed.every((row) => isRow(row) && typeof row[KINDS[kind]] === "string")) return refuse(`${SPAWN_POLICY} at ${commit} has no list of keyed rows under "${kind}"`);
    const rows = new Map((listed as Row[]).map((row) => [row[KINDS[kind]] as string, row]));
    return rows.size === listed.length ? rows : refuse(`${SPAWN_POLICY} at ${commit} holds two rows with one key under "${kind}"`);
  };
  return { id, json: policy, rest: JSON.stringify(Object.entries(policy).filter(([key]) => !Object.hasOwn(KINDS, key))), rows: { entries: rowsOf("entries"), templates: rowsOf("templates") } };
}

const FINGERPRINT_FIELDS: ReadonlySet<string> = new Set(["reviewedSourceSha256", "sourceSha256"]);

/** `value` with every fingerprint that sits beside a `path` replaced by what `stamp` gives for that path. */
function stamped(value: unknown, stamp: (path: string, was: unknown) => unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => stamped(item, stamp));
  if (!isRow(value)) return value;
  const { path } = value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, FINGERPRINT_FIELDS.has(key) && typeof path === "string" ? stamp(path, item) : stamped(item, stamp)]));
}
const textOf = (value: unknown): unknown => stamped(value, () => "");
const stampedPaths = (row: Row): string[] => {
  const paths: string[] = [];
  stamped(row, (path) => paths.push(path));
  return paths;
};

/**
 * One field of a row the branch had changed: the side that changed it, and main's when neither did. Where both did, only
 * evidence that both extended is settled, as main's text and then the branch's addition; anything else took a choice.
 */
function settled(base: unknown, ours: unknown, main: unknown, field: string, row: string): unknown {
  if (same(ours, base) || same(ours, main)) return main;
  if (same(main, base)) return ours;
  if ((field === "" || field === ".provenance") && isRow(base) && isRow(ours) && isRow(main)) {
    const keys = [...new Set([...Object.keys(main), ...Object.keys(ours)])];
    return Object.fromEntries(keys.map((key) => [key, settled(base[key], ours[key], main[key], `${field}.${key}`, row)]).filter(([, value]) => value !== undefined));
  }
  if (field === ".provenance.evidence" && [base, ours, main].every((text) => typeof text === "string") && (ours as string).startsWith(base as string) && (main as string).startsWith(base as string)) return `${main as string}${(ours as string).slice((base as string).length)}`;
  return refuse(`the branch and main both changed ${field.slice(1)} of the policy row ${row}, so its resolution took a choice`);
}

/** Refuses unless the merge's policy is the one file derived from the merge base's, the branch's and main's (condition 3). */
function provePolicy({ merge, ours, main }: Merge, base: string, git: Git): void {
  const [based, branch, mains, result] = [base, ours, main, merge].map((commit) => policyAt(commit, git)) as [Policy, Policy, Policy, Policy];
  if (branch.rest !== based.rest) refuse("the branch changed the policy outside its rows");
  const keys = (policy: Policy, kind: Kind): string[] => [...policy.rows[kind].keys()];
  for (const kind of KIND_NAMES) {
    if (!same(keys(branch, kind), keys(based, kind))) refuse(`the branch itself added, removed or reordered a policy row under "${kind}"`);
    const [found, wanted] = [keys(result, kind), keys(mains, kind)];
    const added = found.filter((key) => !mains.rows[kind].has(key));
    const removed = wanted.filter((key) => !result.rows[kind].has(key));
    if (added.length > 0) refuse(`${merge} added the policy row(s) ${named(added)}, which main's copy does not hold`);
    if (removed.length > 0) refuse(`${merge} removed the policy row(s) ${named(removed)}, which main's copy holds`);
    if (!same(found, wanted)) refuse(`${merge} reordered the policy rows under "${kind}"`);
  }
  const owned = (kind: Kind, key: string): boolean => based.rows[kind].has(key) && !same(based.rows[kind].get(key), branch.rows[kind].get(key));
  for (const kind of KIND_NAMES) {
    const dropped = keys(based, kind).filter((key) => owned(kind, key) && !mains.rows[kind].has(key));
    if (dropped.length > 0) refuse(`main removed the policy row(s) ${named(dropped)}, which the branch changed`);
  }
  const all = KIND_NAMES.flatMap((kind) => [...mains.rows[kind]].map(([key, row]) => ({ kind, key, row, own: owned(kind, key) })));

  // The files whose fingerprints are computed: all an owned row names, and those another row names that main's copy of the
  // file does not answer for. Main's own stamps stand for the rest.
  const changed = new Set((git(["diff", "--name-only", "-z", "--no-renames", main, merge]) ?? refuse("git diff of main and the merge failed")).split("\0"));
  const expectedText = new Map(all.filter(({ own }) => own).map(({ kind, key, row }) => [`${kind}\0${key}`, settled(textOf(based.rows[kind].get(key)), textOf(branch.rows[kind].get(key)), textOf(row), "", key) as Row]));
  const tree = commitReader(git, merge);
  const wanted = new Set(all.flatMap(({ kind, key, row, own }) => (own ? stampedPaths(expectedText.get(`${kind}\0${key}`)!) : stampedPaths(row).filter((path) => changed.has(path)))));
  const sources = batched(() => new Map([...wanted].map((path) => [path, tree.linked(path) ? undefined : tree.read(path)])));
  const fingerprint = (path: string): string => sourceFingerprint(path, sources.get(path) ?? refuse(`${JSON.stringify(path)}, which a policy row names, is not an ordinary file at ${merge}`));

  const expected = Object.fromEntries(KIND_NAMES.map((kind) => [kind, [] as unknown[]])) as Record<Kind, unknown[]>;
  for (const { kind, key, row, own } of all) {
    const found = result.rows[kind].get(key)!;
    const want = own ? expectedText.get(`${kind}\0${key}`)! : row;
    if (!same(textOf(found), textOf(want))) {
      const [a, b] = [textOf(found), textOf(want)] as [Row, Row];
      const fields = [...new Set([...Object.keys(b), ...Object.keys(a)])].filter((field) => !same(a[field], b[field]));
      refuse(`${merge} changed the text of the policy row ${key} (${fields.join(", ") || "field order"}), which is not ${own ? "main's text with the branch's reviewed change" : "main's, in a row the branch did not own"}`);
    }
    if (own && want.fingerprintVersion !== FINGERPRINT_VERSION) refuse(`the policy row ${key} is not stamped with fingerprint version ${FINGERPRINT_VERSION}`);
    if (!own && !same(found, row)) refuse(`${merge} changed a fingerprint of the policy row ${key}, which the branch did not own`);
    const exact = stamped(want, (path, was) => (own || changed.has(path) ? fingerprint(path) : was));
    if (!same(found, exact)) refuse(`a fingerprint of the policy row ${key} is not the one the spawn guard computes from the files of ${merge}`);
    expected[kind].push(exact);
  }
  if (result.id !== printedId({ ...mains.json, ...expected })) refuse(`${SPAWN_POLICY} at ${merge} is not main's file with the branch's rows re-stamped: it differs outside its rows or in how the JSON is written`);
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
  const byHand = difference.conflicts.filter((path) => path !== SPAWN_POLICY);
  if (byHand.length > 0) refuse(`${merge} resolved a second file by hand: ${named(byHand)}`);
  const extra = difference.differing.filter((path) => path !== SPAWN_POLICY);
  if (extra.length > 0) refuse(`${merge} holds a change that is not git's own merge of its parents: ${named(extra)}`);
  provePolicy(crossed, bases[0]!, git);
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
      detail: `carried from ${reviewed} across ${crossed.map(({ merge, main }) => `${merge} (a merge of main's ${main})`).join(", ")}: git's own merge everywhere but ${SPAWN_POLICY}, which is main's file with the branch's rows re-stamped. The verdict did not see the commits of main merged there`,
      carried: { from: reviewed, merges: crossed },
    };
  } catch (error) {
    if (!(error instanceof NotCarried)) throw error;
    return { binding: "stale", detail: `the branch has commits since the reviewed head, and the verdict is not carried to it: ${error.message}` };
  }
}
