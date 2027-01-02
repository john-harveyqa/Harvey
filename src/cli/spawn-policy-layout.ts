import "./sync-stdio.js";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { storedObjectsGit } from "../client-git.js";
import { storedPolicyTree } from "../review-policy-merge.js";
import { commitReader } from "../review-scope-rating.js";
import { policyPaths } from "../review-scope.js";
import { joinPolicy, layoutDifferences, splitPolicy, type MainsMove, type ReadText } from "../spawn-policy-layout.js";
import { diskPolicyTree, SPAWN_POLICY, SPAWN_POLICY_FOLDER, stampedSource } from "../spawn-policy-store.js";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";

// GitLab #3780: moves the audited spawn policy from one file to the layout src/spawn-policy-store.ts reads, and back.
//
//   tools/harvey-tsx src/cli/spawn-policy-layout.ts split --from <commit> [--move <commit>] [--repo <dir>]
//     Writes the new layout into the working tree from the one-file policy of --from, whose fingerprints must all be its
//     own sources'. Stamps are taken from the working tree, so run it once every other conflict is resolved. --move is the
//     merge commit that brought the move to main, when --from is a branch: the branch's rows then share main's notes with
//     main, and what the move itself added to main's rows is kept. To port a pull request that holds the one-file policy:
//       git merge <move>^1                 resolve the policy the old way and commit; the old guard must pass
//       git merge --no-commit <move>       resolve any file but the policy
//       tools/harvey-tsx src/cli/spawn-policy-layout.ts split --from HEAD --move <move>
//       tools/harvey-tsx src/cli/spawn-policy-layout.ts compare --from HEAD --move <move>      must report no difference
//       git add -A src/secret-spawn-policy src/secret-spawn-policy.json && git commit
//     then merge main as usual.
//   tools/harvey-tsx src/cli/spawn-policy-layout.ts compare --from <commit> [--to <commit>] [--move <commit>] [--repo <dir>]
//     Compares, row by row, the one-file policy of --from with the new layout of --to (default: the working tree). Prints
//     what it counted, the named sources that differ between the two, and every difference; exit 1 when there is one.
//   tools/harvey-tsx src/cli/spawn-policy-layout.ts join [--repo <dir>]
//     The way back: replaces the working tree's layout with the one-file policy that says the same.
const FLAGS = ["--from", "--move", "--to", "--repo"];
assertKnownFlags(FLAGS, undefined, { positionals: 1 });
const mode = positionalArgs(FLAGS)[0];
const root = resolve(arg("--repo") ?? fileURLToPath(new URL("../../", import.meta.url)));
const git = storedObjectsGit(root, { maxBuffer: 512 * 1024 * 1024 });

function commitAt(flag: string): string | undefined {
  const name = arg(flag);
  if (name === undefined) return undefined;
  const sha = name.startsWith("-") ? undefined : git(["rev-parse", "--verify", "--quiet", `${name}^{commit}`])?.trim();
  if (!sha) throw new Error(`${flag} ${name} is not a commit of ${root}`);
  return sha;
}
const textsOf = (sha: string): ReadText => {
  const reader = commitReader(git, sha);
  return (path) => (reader.linked(path) ? undefined : reader.read(path));
};
const fromOf = (): { text: string; read: ReadText } => {
  const from = commitAt("--from");
  if (from === undefined) throw new Error(`${mode} needs --from <the commit that holds the one-file policy>`);
  const read = textsOf(from);
  return { text: read(SPAWN_POLICY) ?? "", read };
};

const moveOf = (): MainsMove | undefined => {
  const move = commitAt("--move");
  if (move === undefined) return undefined;
  const before = git(["rev-parse", "--verify", "--quiet", `${move}^1`])?.trim();
  return { before: (before && textsOf(before)(SPAWN_POLICY)) ?? "", after: storedPolicyTree(git, move) };
};

function replaceLayout(files: ReadonlyMap<string, string>): void {
  rmSync(join(root, SPAWN_POLICY_FOLDER), { recursive: true, force: true });
  for (const [path, text] of files) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
}

try {
  if (mode === "split") {
    const { text, read } = fromOf();
    const files = splitPolicy(text, { reviewed: read, current: diskPolicyTree(root).read }, new Date().toISOString().slice(0, 10), moveOf());
    replaceLayout(files);
    console.log(`spawn-policy-layout: wrote ${files.size} files; now run compare --from ${arg("--from")!}`);
  } else if (mode === "compare") {
    const { text, read } = fromOf();
    const to = commitAt("--to");
    const tree = to === undefined ? diskPolicyTree(root) : storedPolicyTree(git, to);
    const differences = layoutDifferences(text, read, tree, moveOf());
    const old = JSON.parse(text) as { entries: unknown[]; templates?: unknown[] };
    const named = [...policyPaths(old)];
    console.log(JSON.stringify({ rows: old.entries.length + (old.templates?.length ?? 0), sources: named.length, stamps: tree.folder.filter((path) => stampedSource(path) !== undefined).length, notes: tree.folder.filter((path) => stampedSource(path) === undefined).length, sourcesChanged: named.filter((path) => read(path) !== tree.read(path)), differences }, null, 2));
    if (differences.length > 0) process.exitCode = 1;
  } else if (mode === "join") {
    replaceLayout(new Map([[SPAWN_POLICY, joinPolicy(diskPolicyTree(root))]]));
    console.log("spawn-policy-layout: wrote the one-file policy");
  } else {
    console.error("spawn-policy-layout: the mode is split, compare or join");
    process.exitCode = 2;
  }
} catch (error) {
  console.error(`spawn-policy-layout: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
}
