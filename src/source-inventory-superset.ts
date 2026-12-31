// GitLab #3908: compares what two versions of the source inventory answer for every name a walk gives a tree, so a
// change to how links are recorded can show it gives the same answer as before, or reads more.
//
// The names come from this file's own walk, never from either inventory. The walk uses this checkout's src/fs-walk.ts
// (readEntriesSafe, WalkedFolders), so a change to that file changes the names both sides are asked.
//
// One difference is intended and has its own rule: a link that is not followed has one row, where main wrote one for each
// of its names. A row may be gone only if this version still answers, asked by that name, that the link is not followed,
// and a link on that name has a row that says it has other names. A new row may stand in for main's only if what it says
// of the link's other names holds for each name the walk gives it, in both versions' answers. Any other difference is
// refused.

import { realpathSync } from "node:fs";
import { basename, dirname, join, matchesGlob, posix, relative, sep } from "node:path";
import { isUnreadablePathError, pathIsTooLong, readEntriesSafe, statSafe, WalkedFolders } from "./fs-walk.js";
import { CYCLE_NAMES, LEFT_OUT_NAMES, type ProductSourceInventory } from "./source-inventory.js";
import type * as SourceInventory from "./source-inventory.js";
import { aliasReason } from "./source-links.js";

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
  /** For each name, the entry it is on disk, whatever links the name passes. */
  entryAt: ReadonlyMap<string, string>;
  /** The entry a path leads to from the real folder a name opens. */
  entryFrom(folder: string, path: string): string | undefined;
  /** The scoped packages named through a link, each as the names in it begin. */
  throughLink: ReadonlySet<string>;
  /** For each folder name, the real folders the walk was inside of there. */
  insideOf: ReadonlyMap<string, readonly string[]>;
  /** Whether a name leads out of the tree, or nothing says where. */
  leaves(path: string): boolean;
  /** The real folder a name opens, as `insideOf` writes it. */
  folderAt(path: string): string | undefined;
  /** Names the system opens nothing by, for their length or their number of links. No reader gets there, so none is asked about. */
  unopened: number;
}

// The folder itself, whatever name it was opened by: the system can refuse a real path that is too long.
function folderId(path: string): string | undefined {
  const found = statSafe(path);
  return found && `${found.dev}:${found.ino}`;
}

function leadsOut(root: string, path: string): boolean {
  if (statSafe(path) === undefined) return false;
  try {
    const real = relative(realpathSync.native(root), realpathSync.native(path));
    return real === ".." || real.startsWith(`..${sep}`);
  } catch {
    return true;
  }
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
  const entryAt = new Map<string, string>();
  const insideOf = new Map<string, readonly string[]>();
  let unopened = 0;
  const walked = new WalkedFolders(root);
  // A link to nothing is a name too. One that opens where it lies and not here is past the system's limit on links.
  const opens = (dir: string, name: string): boolean => {
    if (pathIsTooLong(join(dir, name))) return false;
    try {
      return statSafe(join(dir, name)) !== undefined || statSafe(join(realpathSync.native(dir), name)) === undefined;
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return true;
    }
  };
  const walk = (dir: string, throughLink: boolean, above: readonly string[]): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(dir);
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return;
    }
    const here = relative(root, dir).split(sep).join("/");
    const holder = folderId(dir) ?? dir;
    const inside = [...above, holder];
    insideOf.set(here || ".", inside);
    for (const name of [...listing.entries.map((entry) => entry.name), ...listing.dangling].sort()) {
      if (!opens(dir, name)) {
        unopened++;
        continue;
      }
      entryAt.set(here ? `${here}/${name}` : name, `${holder}/${name}`);
      if (paths.push(here ? `${here}/${name}` : name) > MAX_NAMES) throw new Error(`more than ${MAX_NAMES} names under ${root}; nothing was compared`);
      if (name !== "package.json" || !here) continue;
      if (throughLink) linked.push(here);
      else if (members.push(here) > MAX_MEMBERS) throw new Error(`more than ${MAX_MEMBERS} packages under ${root}; nothing was compared`);
    }
    for (const entry of listing.entries) {
      if (entry.isDirectory && entry.name !== "node_modules" && entry.name !== ".git" && walked.enter(entry)) walk(entry.path, throughLink || entry.isLink === true, inside);
    }
  };
  walk(root, false, []);
  members.push(...linked.sort().slice(0, MAX_LINKED_MEMBERS));
  const entryFrom = (folder: string, path: string): string => {
    const real = join(realpathSync.native(join(root, folder)), path);
    return `${folderId(dirname(real)) ?? dirname(real)}/${basename(real)}`;
  };
  return { paths, members, entryFrom, throughLink: new Set(linked.map((member) => `${member}/`)), unscoped: Math.max(0, linked.length - MAX_LINKED_MEMBERS), entryAt, insideOf, leaves: (path) => leadsOut(root, join(root, path)), folderAt: (path) => folderId(join(root, path)), unopened };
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
  gaps: ReadonlyArray<{ kind?: string; path: string; reason: string }>;
  /** Absent from a version that has no such answer, which can then account for no row. */
  links?: ProductSourceInventory["unfollowedLinks"];
  /** The scoped package this view is of, for the names of the whole tree. */
  under: string;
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

function view(module: InventoryModule, inventory: SourceInventory.ProductSourceInventory, paths: readonly string[], under = ""): InventoryView {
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
    gaps: inventory.unresolvedConfigurations,
    links: (inventory as Partial<ProductSourceInventory>).unfollowedLinks,
    under,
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
    views.set(`member ${member}`, view(module, module.productSourceInventoryForScope(root, `${root}/${member}`, plain), beneath, `${member}/`));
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
  /** Not allowed: read now and left out before, and outside the audited tree. */
  readsOutside: string[];
  /** Not allowed: left out both times, for other reasons. */
  reasonChanged: string[];
  /** Not allowed: a disclosure that is gone or new outside the rule for link rows, and a view only one side has. */
  disclosures: string[];
  /** Allowed by that rule: a link's row that is gone, or stands for all of its names. */
  linkRows: string[];
}

type Gap = InventoryView["gaps"][number];
const written = (gap: Gap): string => `${gap.kind ?? "gap"} ${gap.path}: ${gap.reason}`;

/** What a link's row says: which link, that it leads out or closes a cycle, and what of its other names. Undefined for any other text. */
function saidBy(row: Gap): { path: string; alias: "outside" | "cycle"; others: "" | "left out" | "come back" } | undefined {
  for (const alias of ["outside", "cycle"] as const) {
    const [lead, , rest] = aliasReason(alias, "");
    for (const [others, end] of [["", rest], ["left out", `${rest}. ${LEFT_OUT_NAMES}`], ["come back", `${rest}. ${CYCLE_NAMES}`]] as const) {
      if (row.reason.startsWith(lead) && row.reason.endsWith(end)) return { path: row.reason.slice(lead.length, -end.length), alias, others };
    }
  }
  return undefined;
}

interface Sides { before: InventoryView; after: InventoryView }

/**
 * Why a link's row that only one version has is not the intended change, or undefined when it is. The rows are those of
 * the view it is in, so a package's inventory has to speak for a link itself. `whole` is asked what a name is, since a
 * package's rows also name links beside and above it. Only the package knows a link that leaves it for another part of the
 * tree: that one is judged by the names in the package.
 */
function refusedLinkRow(gap: Gap, side: "gone" | "new", { before, after }: Sides, whole: Sides, names: LogicalPaths): string | undefined {
  if (gap.kind !== "source-alias") return "not a row for a link";
  const named = (row: Gap): string => posix.join(after.under, row.path);
  const full = named(gap);
  const entry = names.entryAt.get(full);
  if (entry === undefined) return "no walk gives this name";
  const inTree = whole.after.links?.at(full);
  const own = inTree?.path === full ? undefined : after.links?.at(gap.path);
  if (inTree?.path !== full && own?.path !== gap.path) return "asked by this name, the link is not one that is not followed";
  if (side === "gone") {
    // The link's own row has to speak for this name, or that of a link the name passes: what lies beneath a link that is
    // left out is left out with it, and a walk can come back to a folder by a plain folder, which has no row.
    const passed = new Set(own ? own.links.map((link) => names.entryFrom(after.under, link)) : inTree!.links.map((link) => names.entryFrom("", link)));
    const accounted = (view: InventoryView): boolean => view.gaps.some((row) => {
      if (row.kind !== "source-alias") return false;
      const at = posix.join(view.under, row.path);
      // In a package, a link that leads out of it is cut there, whatever its row says of other names.
      if (view.under !== "" && full.startsWith(`${at}/`)) return true;
      return Boolean(saidBy(row)?.others) && passed.has(names.entryAt.get(at));
    });
    if (accounted(after)) return undefined;
    // A package named through a link is walked from its own folder, where nothing is above it: a link beside or above that
    // name, or one that comes back to a folder above it, is no link of the package's walk. Only the whole tree's rows are.
    const above = names.throughLink.has(after.under) ? names.insideOf.get(after.under.slice(0, -1))!.slice(0, -1) : undefined;
    const notItsOwn = above !== undefined && (!full.startsWith(after.under) || above.includes(names.folderAt(full) ?? ""));
    return notItsOwn && accounted(whole.after) ? undefined : "no link on this name has a row that says it has other names";
  }
  const said = saidBy(gap);
  if (!said) return "its reason is not the one the link has";
  // A package's row can spell the link from the package's own folder, where the package was named through a link.
  if (after.under === "" ? inTree?.reason !== aliasReason(said.alias, gap.path).join("") : said.path !== gap.path && names.entryFrom(after.under, said.path) !== entry) return "its reason is not the one the link has";
  if (!before.gaps.some((row) => row.kind === "source-alias" && names.entryAt.get(named(row)) === entry && saidBy(row)?.alias === said.alias)) return "the base has no such row for this link";
  const asked = own ? { before, after } : whole;
  const others = names.paths.filter((path) => path !== full && path.startsWith(asked.after.under) && names.entryAt.get(path) === entry);
  const isRead = (path: string): boolean => [asked.before, asked.after].some((view) => view.answers.get(path.slice(view.under.length))?.reasons.length === 0);
  if (said.others === "") return others.length === 0 ? undefined : `it does not say the link has other names: ${others[0]}`;
  if (said.others === "left out") {
    const read = others.find(isRead);
    return read && `it says every other name is left out, and ${read} is not`;
  }
  const target = names.folderAt(full);
  const back = others.find((path) => isRead(path) && names.insideOf.get(posix.dirname(path))?.includes(target ?? ""));
  return back && `it says a name that comes back is left out, and ${back} is not`;
}

function compareViews(base: ReadonlyMap<string, InventoryView>, head: ReadonlyMap<string, InventoryView>, names: LogicalPaths): Comparison {
  const found: Comparison = { compared: 0, readsMore: [], readsLess: [], readsOutside: [], reasonChanged: [], disclosures: [], linkRows: [] };
  const whole = { before: base.get("plain")!, after: head.get("plain")! };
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
      const more = (): string[] => names.leaves(before.under + path) ? found.readsOutside : found.readsMore;
      if (!out(was) && out(is)) found.readsLess.push(`[${name}] ${path}: now left out: ${is.reasons.join("; ")}`);
      else if (out(was) && !out(is)) more().push(`[${name}] ${path}: no longer left out: ${was.reasons.join("; ")}`);
      else if (was.reasons.join("\n") !== is.reasons.join("\n")) found.reasonChanged.push(`[${name}] ${path}: ${was.reasons.join("; ")} -> ${is.reasons.join("; ")}`);
      for (const tool of ["ignored", "knipIgnored", "unwalked"] as const) {
        if (was[tool] === is[tool]) continue;
        (is[tool] ? found.readsLess : more()).push(`[${name}] ${path}: ${tool} by the tools' globs ${was[tool]} -> ${is[tool]}`);
      }
    }
    for (const [side, from, other] of [["gone", before, after], ["new", after, before]] as const) {
      const has = new Set(other.gaps.map(written));
      for (const gap of from.gaps) {
        if (has.has(written(gap))) continue;
        const why = refusedLinkRow(gap, side, { before, after }, whole, names);
        if (why === undefined) found.linkRows.push(`[${name}] link row ${side}: ${written(gap)}`);
        else found.disclosures.push(`[${name}] gap ${side}: ${written(gap)} (${why})`);
      }
    }
  }
  return found;
}

/** The whole comparison for one tree, both versions asked the same names. */
export function compareInventories(base: InventoryModule, head: InventoryModule, root: string): Comparison & { names: number; unscoped: number; unopened: number } {
  const names = logicalPaths(root);
  return { ...compareViews(inventoryViews(base, root, names), inventoryViews(head, root, names), names), names: names.paths.length, unscoped: names.unscoped, unopened: names.unopened };
}
