// GitLab #2837: the rating the review-scope CLI gives a merge request's diff, kept out of the CLI file so that a pull
// request's base's copy is loaded beside the running one (loadRules in src/cli/review-scope.ts) exactly as the rule
// modules are (GitLab #2833). Importing it runs nothing but declarations: it starts no child process of its own and
// reads trees only through the git runner it is handed.
//
// The boundary between a rule set and the tool that compares two of them: given the diff, the commits to read (the MR's
// base, the running checkout's commit, the MR's head) and the issues the MR closes, everything that decides the tier,
// the reviews owed and the operator's sign-off is here or in what this module imports. The CLI keeps argument handling,
// the merge base and diff it computes, the checks of where it runs and of what it loads, the comparison of two ratings,
// verdict binding and output. So a change to the CLI file alone changes neither rule set, and a change here is rated by
// both. The CLI calls a base's copy with today's arguments: a change to these signatures keeps accepting that call, or
// the CLI refuses the bases whose copy predates it.

import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { parseTreeListing, parseUnifiedDiff, readBlobs, reviewAnswer, underLink, type Git, type Review, type TierSource, type TreeReader } from "./review-scope.js";

/** A repository the rating reads: its git runner and the directory named in each label. */
export type Checkout = { gitFn: Git; root: string };

// A blob's content by its id, kept per repository (480-S1-2): bytes one repository's git returned are never served as
// another's. The rule data is read from up to three commits, which share most files, so a shared file is read once.
// `wanted` holds the ids a pass of `batched` asked for and had not read; `trees` each commit's listing by the sha given.
// Each copy of this module (the running one, and a base's loaded beside it) keeps its own, so neither reads the other's.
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
export function batched<T>(compute: () => T): T {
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

/** Read files of one commit, not of a working tree that may differ from it; the CLI's runner reads past a `git replace` (GitLab #2639). */
export function commitReader(gitFn: Git, sha: string): TreeReader {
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
 * The repository the MR's base is read from (480-S1-2, GitLab #2639): the checkout the tool runs from (`here`) whenever it
 * holds that commit, so the checkout under review decides only its head's bytes; else the MR's checkout.
 */
export function trustedBaseGit(repoGit: Git, base: string, here: Checkout): Git {
  return repoGit === here.gitFn || here.gitFn(["cat-file", "-e", `${base}^{commit}`]) !== undefined ? here.gitFn : repoGit;
}

/**
 * Tier and security trigger for a diff (GitLab #2609). Each changed file is read from the commit `head` of `repo`; the
 * rule data (CLAUDE.md, the spawn policy, the renderer, the guards and the rule code's closure) from `base`, from
 * `running`, the commit of the checkout the tool runs from (`here`) when that is a third commit (main ahead of the base),
 * and from `head`, and each path takes the highest answer. The base is read through `here`'s git whenever it holds that
 * commit (480-S1-2), so the checkout under review decides only its head's bytes; each label names the repository read.
 */
export function commitAnswer(diff: string, repo: Checkout, base: string, head: string, here: Checkout, running?: string) {
  const baseGit = trustedBaseGit(repo.gitFn, base, here);
  const store = (where: string): string => `read from the repository at ${where}`;
  const trusted: [TierSource, ...TierSource[]] = [{ label: `the MR's base ${base} (${store(baseGit === here.gitFn ? here.root : repo.root)})`, reader: commitReader(baseGit, base) }];
  if (running && running !== base && running !== head) trusted.push({ label: `${here.root} at ${running}, the checkout the tool runs from (${store(here.root)})`, reader: commitReader(here.gitFn, running) });
  const files = parseUnifiedDiff(diff);
  const headTree = commitReader(repo.gitFn, head);
  return batched(() => reviewAnswer(files, trusted, { label: `the MR's head ${head} (${store(repo.root)})`, reader: headTree }, isFocusedLocalVerificationPath));
}

/**
 * The reviews an MR owes the gate: its rating's, plus the acceptance verifier when it closes an issue (operator ruling on
 * GitLab #1921: the acceptance verifier runs on every MR that closes an issue, whatever its tier), before the operator.
 */
export function owedReviews(reviews: readonly Review[], closes: readonly number[]): Review[] {
  if (closes.length === 0 || reviews.includes("acceptance")) return [...reviews];
  return [...reviews.filter((review) => review !== "operator"), "acceptance", ...reviews.filter((review) => review === "operator")];
}
