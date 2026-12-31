// GitLab #3908: compares what two versions of the source inventory answer for every name a walk gives a tree, so a
// change to how links are recorded can show it gives the same answer as before, or reads more.
//
// The names come from this file's own walk, never from either inventory. The walk uses this checkout's src/fs-walk.ts
// (readEntriesSafe, WalkedFolders), so a change to that file changes the names both sides are asked.

import { matchesGlob, relative, sep } from "node:path";
import { isUnreadablePathError, readEntriesSafe, WalkedFolders } from "./fs-walk.js";
import type * as SourceInventory from "./source-inventory.js";

export type InventoryModule = Pick<typeof SourceInventory, "productSourceInventory" | "productSourceInventoryForTarget" | "productSourceInventoryForScope" | "inventoryAsDeclared" | "linkedDirectoryGlobs" | "productInventoryKnipIgnore" | "literalGlob">;

// The comparison's own bounds, over fixture and generated trees. Past one it gives no answer rather than a partial one.
const MAX_NAMES = 200_000;
const MAX_MEMBERS = 200;
const MAX_LINKED_MEMBERS = 5;

interface LogicalPaths {
  /** Every name the walk gives a file, folder or link, relative to the root. */
  paths: readonly string[];
  /** Folders below the root that hold a package.json, to compare as a scan scoped to each. */
  members: readonly string[];
  /** Packages met through a link beyond the first few, which are not compared scoped. Their names are in `paths`. */
  unscoped: number;
}

/**
 * Every name Harvey's in-place walkers can visit, with no exclusion applied: a link is followed unless it leads back to
 * a folder the walk is inside of (src/fs-walk.ts, WalkedFolders). `node_modules` and `.git` are named and not entered;
 * every walker leaves them out by name.
 */
export function logicalPaths(root: string): LogicalPaths {
  const paths: string[] = [];
  const members: string[] = [];
  const linked: string[] = [];
  const walked = new WalkedFolders(root);
  const walk = (dir: string, throughLink: boolean): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(dir);
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return;
    }
    const here = relative(root, dir).split(sep).join("/");
    for (const name of [...listing.entries.map((entry) => entry.name), ...listing.dangling].sort()) {
      if (paths.push(here ? `${here}/${name}` : name) > MAX_NAMES) throw new Error(`more than ${MAX_NAMES} names under ${root}; nothing was compared`);
      if (name !== "package.json" || !here) continue;
      if (throughLink) linked.push(here);
      else if (members.push(here) > MAX_MEMBERS) throw new Error(`more than ${MAX_MEMBERS} packages under ${root}; nothing was compared`);
    }
    for (const entry of listing.entries) {
      if (entry.isDirectory && entry.name !== "node_modules" && entry.name !== ".git" && walked.enter(entry)) walk(entry.path, throughLink || entry.isLink === true);
    }
  };
  walk(root, false);
  members.push(...linked.sort().slice(0, MAX_LINKED_MEMBERS));
  return { paths, members, unscoped: Math.max(0, linked.length - MAX_LINKED_MEMBERS) };
}

interface PathAnswer {
  /** The reason of every exclusion covering the path, in the order a lookup gives them. */
  reasons: readonly string[];
  /** Whether a glob handed to jscpd covers it. */
  ignored: boolean;
  /** Whether a glob handed to knip to ignore covers it. */
  knipIgnored: boolean;
  /** Whether a glob that keeps knip's walk out of a link covers it. */
  unwalked: boolean;
}

interface InventoryView {
  answers: ReadonlyMap<string, PathAnswer>;
  gaps: readonly string[];
}

/** Whether any glob covers a path or a folder above it. The literal forms are looked up; any other form is matched. */
function globCover(globs: readonly string[], literalGlob: (path: string) => string): (path: string) => boolean {
  const literal = new Set(globs);
  const patterns = globs.filter((glob) => /(?<!\\)(?:\\\\)*[*?[\]{}]/.test(glob.replace(/^\*\*\//, "").replace(/\/\*\*$/, "")));
  return (path) => {
    if (literal.has("**/*") || literal.has(literalGlob(path))) return true;
    const parts = path.split("/");
    if (parts.some((part) => literal.has(`**/${literalGlob(part)}/**`))) return true;
    if (parts.some((_, index) => literal.has(`${literalGlob(parts.slice(0, index + 1).join("/"))}/**`))) return true;
    return patterns.some((glob) => matchesGlob(path, glob));
  };
}

function view(module: InventoryModule, inventory: SourceInventory.ProductSourceInventory, paths: readonly string[]): InventoryView {
  const ignored = globCover(inventory.jscpdIgnoreGlobs, module.literalGlob);
  const knipIgnored = globCover(module.productInventoryKnipIgnore(inventory), module.literalGlob);
  const unwalked = globCover(module.linkedDirectoryGlobs(inventory), module.literalGlob);
  return {
    answers: new Map(paths.map((path) => [path, {
      reasons: inventory.exclusionsFor(path).map((exclusion) => exclusion.reason),
      ignored: ignored(path),
      knipIgnored: knipIgnored(path),
      unwalked: unwalked(path),
    }])),
    gaps: inventory.unresolvedConfigurations.map((gap) => `${gap.kind ?? "gap"} ${gap.path}: ${gap.reason}`),
  };
}

/**
 * Each way Harvey asks for an inventory of `root`: the one a scan of the target builds, the one built for a scan copy,
 * that one with every declaration taken at its word (where a configuration was unread), and one scoped to each package.
 */
function inventoryViews(module: InventoryModule, root: string, names: LogicalPaths): ReadonlyMap<string, InventoryView> {
  const plain = module.productSourceInventory(root);
  const views = new Map<string, InventoryView>([
    ["target", view(module, module.productSourceInventoryForTarget(root), names.paths)],
    ["plain", view(module, plain, names.paths)],
  ]);
  const declared = module.inventoryAsDeclared(plain);
  if (declared) views.set("as declared", view(module, declared, names.paths));
  for (const member of names.members) {
    const beneath = names.paths.flatMap((path) => path.startsWith(`${member}/`) ? [path.slice(member.length + 1)] : []);
    views.set(`member ${member}`, view(module, module.productSourceInventoryForScope(root, `${root}/${member}`, plain), beneath));
  }
  return views;
}

interface Comparison {
  /** Answers compared, over every view. */
  compared: number;
  /** Allowed: a path, or a tool's ignore list, that left something out before and no longer does. */
  readsMore: string[];
  /** Not allowed: left out now and read before. */
  readsLess: string[];
  /** Not allowed: left out both times, for other reasons. */
  reasonChanged: string[];
  /** Not allowed without being explained: a disclosure that is gone or new, and a view only one side has. */
  disclosures: string[];
}

function compareViews(base: ReadonlyMap<string, InventoryView>, head: ReadonlyMap<string, InventoryView>): Comparison {
  const found: Comparison = { compared: 0, readsMore: [], readsLess: [], reasonChanged: [], disclosures: [] };
  for (const name of new Set([...base.keys(), ...head.keys()])) {
    const before = base.get(name);
    const after = head.get(name);
    if (!before || !after) {
      found.disclosures.push(`[${name}] only ${before ? "the base" : "this version"} has this view`);
      continue;
    }
    for (const [path, was] of before.answers) {
      const is = after.answers.get(path);
      if (!is) {
        found.disclosures.push(`[${name}] ${path}: not asked of this version`);
        continue;
      }
      found.compared++;
      const out = (answer: PathAnswer): boolean => answer.reasons.length > 0;
      if (!out(was) && out(is)) found.readsLess.push(`[${name}] ${path}: now left out: ${is.reasons.join("; ")}`);
      else if (out(was) && !out(is)) found.readsMore.push(`[${name}] ${path}: no longer left out: ${was.reasons.join("; ")}`);
      else if (was.reasons.join("\n") !== is.reasons.join("\n")) found.reasonChanged.push(`[${name}] ${path}: ${was.reasons.join("; ")} -> ${is.reasons.join("; ")}`);
      for (const tool of ["ignored", "knipIgnored", "unwalked"] as const) {
        if (was[tool] === is[tool]) continue;
        (is[tool] ? found.readsLess : found.readsMore).push(`[${name}] ${path}: ${tool} by the tools' globs ${was[tool]} -> ${is[tool]}`);
      }
    }
    const gone = new Set(after.gaps);
    const had = new Set(before.gaps);
    for (const gap of before.gaps) if (!gone.has(gap)) found.disclosures.push(`[${name}] gap gone: ${gap}`);
    for (const gap of after.gaps) if (!had.has(gap)) found.disclosures.push(`[${name}] gap new: ${gap}`);
  }
  return found;
}

/** The whole comparison for one tree, both versions asked the same names. */
export function compareInventories(base: InventoryModule, head: InventoryModule, root: string): Comparison & { names: number; unscoped: number } {
  const names = logicalPaths(root);
  return { ...compareViews(inventoryViews(base, root, names), inventoryViews(head, root, names)), names: names.paths.length, unscoped: names.unscoped };
}
