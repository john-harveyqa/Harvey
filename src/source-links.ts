// GitLab #3908: the folders of an audited tree, each held once, and the links between them. A folder that links reach
// has as many names as there are routes to it, so a fact is recorded at one name and a name asked for is translated to
// where the fact is. Nothing here reads the disk: the source inventory's walk builds the folders.
import { COSTLY_LINK_REASON } from "./fs-walk.js";

export interface TreeEntry {
  name: string;
  link: boolean;
  /** The folder it opens, through a link or not. */
  folder?: TreeFolder;
  /** A link to a file: that file's real path under the root. */
  file?: string;
  /** It leads out of the tree, or nothing says where, and is not followed. */
  outside?: "folder" | "file";
  /** Not followed because its chain is too long (GitLab#4079): what it leads to was not asked. `outside` is "folder", which over-covers. */
  costly?: true;
  /** The name it was opened by, where the name its folder is recorded at does not open it: its row is written there. */
  at?: string;
  /** A folder that is `outside` only because its own path is longer than the system allows. */
  overlong?: true;
  /** A TypeScript configuration, kept for its place in the listing. */
  tsconfig?: true;
}

export interface TreeFolder {
  /** The real path under the root, `.` for the root itself. */
  readonly path: string;
  /** The name facts are recorded at: the real path, or, for a folder only links reach, the first name a link gave it. Set again only for a folder that name did not open, before anything is recorded there. */
  home: string;
  /** The real path of the folder its own walk started at: the root's, or that of the last link target on `home`. */
  base: string;
  /** Folders, links and TypeScript configurations, in listing order. */
  readonly entries: Map<string, TreeEntry>;
  /** The names of its files that are not links, for those too long to open under some name of the folder (GitLab #4104). */
  files?: Set<string>;
}

/** What configurations declared, by the name each was declared at. */
interface Records {
  directories: Readonly<Record<string, { reason: string; kind?: string }>>;
  files: Readonly<Record<string, string>>;
  /** The reason a real path is left out, if it is. */
  covering(path: string): string | undefined;
}

// One spelling of the name asked for: as it was asked, or with everything up to one of its links replaced by where that
// link leads. A fact recorded at any of them answers for the name, the spelling through the last link first.
interface Route {
  spelled: string;
  /** The depth from which the folders the name passed are on this spelling, and the real folder it starts at. */
  since: number;
  from?: string;
  /** Whether a walk that follows links gets this far by this spelling, so a link may close a cycle on it. */
  walked: boolean;
  /** Whether it lies in a dependency folder, where a link that is not followed is not named. */
  dependency: boolean;
}

/** What is known about a name and each folder above it. */
export interface Step {
  name: string;
  depth: number;
  up?: Step;
  /** The real folder it opens, while every part of it is one the walk saw. */
  folder?: TreeFolder;
  routes: readonly Route[];
  /** The reason this very name is left out as a folder, or as a file. */
  directory?: string;
  file?: string;
  /** Set where a walk stops at this name, because the link leads out or back, or is too long to follow. */
  alias?: "outside" | "cycle" | "costly";
  /** Every name from the root to this one that is left out as a folder. */
  leftOut: ReadonlyArray<{ path: string; reason: string }>;
}

export const aliasReason = (alias: "outside" | "cycle" | "costly", name: string): readonly [string, string, string] => alias === "cycle"
  ? ["Source directory alias ", name, " forms a cycle; its recursive population is not assessed"]
  : ["Source alias ", name, alias === "outside" ? " resolves outside the selected source tree; its external population is not assessed" : ` was not followed: ${COSTLY_LINK_REASON}`];

export function childName(parent: string, name: string): string {
  return parent === "." ? name : `${parent}/${name}`;
}

const within = (folder: string, path: string): boolean => folder === "." || path === folder || path.startsWith(`${folder}/`);

/** A link to the folder it is in or one above it, which closes a cycle under every name that folder has. */
export function leadsUp(from: TreeFolder, to: TreeFolder): boolean {
  return from.base === to.base && within(to.path, from.path);
}

/** Answers for a name by translating it through its links. Consecutive names mostly share their folders, so the last is kept. */
export function linkLookup(root: TreeFolder, records: Records): { next(step: Step, name: string): Step; at(path: string): Step; start: Step } {
  const dependencies = new Map<string, boolean>();
  const inDependency = (path: string): boolean => {
    let answer = dependencies.get(path);
    if (answer === undefined) {
      const slash = path.lastIndexOf("/");
      answer = records.directories[path]?.kind === "dependency" || (slash !== -1 && inDependency(path.slice(0, slash)));
      dependencies.set(path, answer);
    }
    return answer;
  };
  const next = (step: Step, name: string): Step => {
    const at = childName(step.name, name);
    const entry = step.folder?.entries.get(name);
    const folder = entry?.folder;
    let passedAt = -1;
    if (folder) for (let above: Step | undefined = step; above; above = above.up) {
      if (above.folder !== folder) continue;
      passedAt = above.depth;
      break;
    }
    const routes = step.routes.map((route): Route => ({ ...route, spelled: childName(route.spelled, name) }));
    let directory: string | undefined;
    let file: string | undefined;
    let alias: Step["alias"];
    let dependency = false;
    for (let index = routes.length - 1; index >= 0; index--) {
      const route = routes[index]!;
      const record = records.directories[route.spelled];
      // A spelling through a later link lies in the same folders, so what holds it holds this one.
      dependency ||= record?.kind === "dependency";
      route.dependency ||= dependency;
      const stops = !route.walked ? undefined
        : entry?.outside ? (entry.costly ? "costly" as const : "outside" as const)
          : folder && (passedAt >= route.since || (route.from !== undefined && within(folder.path, route.from))) ? "cycle" as const : undefined;
      if (stops) {
        route.walked = false;
        if (!route.dependency) {
          const reason = aliasReason(stops, entry?.at ?? route.spelled).join("");
          if (entry!.outside === "file") file ??= reason;
          else directory ??= reason;
          if (index === 0) alias = stops;
        }
      }
      directory ??= record?.reason;
      file ??= records.files[route.spelled];
    }
    const followed = routes[0]!.walked;
    if (entry?.link && followed) {
      const covering = records.covering(folder ? folder.path : entry.file!);
      if (covering !== undefined && folder) directory = covering;
      else if (covering !== undefined) file = covering;
    }
    if (entry?.link && folder && routes.some((route) => route.walked)) {
      const own = folder.home === folder.path;
      routes.push({ spelled: folder.home, since: step.depth + 1, from: folder.path, walked: followed && own, dependency: inDependency(folder.path) });
    }
    return {
      name: at, depth: step.depth + 1, up: step, folder, routes, directory, file, alias,
      leftOut: directory === undefined ? step.leftOut : [...step.leftOut, { path: at, reason: directory }],
    };
  };
  const start: Step = { name: ".", depth: 0, folder: root, routes: [{ spelled: ".", since: 0, walked: true, dependency: false }], leftOut: [] };
  let trail: Array<{ part: string; step: Step }> = [];
  return {
    start,
    next,
    at: (path) => {
      const parts = path === "." ? [] : path.split("/");
      let shared = 0;
      while (shared < parts.length && trail[shared]?.part === parts[shared]) shared++;
      trail = trail.slice(0, shared);
      for (const part of parts.slice(shared)) trail.push({ part, step: next(trail.at(-1)?.step ?? start, part) });
      return trail.at(-1)?.step ?? start;
    },
  };
}

/**
 * The spellings of a path through where its links lead, the last link first. A path from a client's settings can be
 * millions of folders deep, so it is read only as far as the tree goes.
 */
export function spellings(root: TreeFolder, path: string): string[] {
  const found: string[] = [];
  const passed = new Set<TreeFolder>([root]);
  let folder: TreeFolder | undefined = root;
  for (let from = 0; folder && from < path.length;) {
    const slash = path.indexOf("/", from);
    const end = slash === -1 ? path.length : slash;
    const entry: TreeEntry | undefined = folder.entries.get(path.slice(from, end));
    folder = entry?.folder;
    if (!folder || passed.has(folder)) break;
    passed.add(folder);
    if (entry!.link) found.push(folder.home + path.slice(end));
    from = end + 1;
  }
  return found.reverse();
}

/** Answers `false` to end the walk. */
type Visit = (folder: TreeFolder, name: string, entry?: TreeEntry) => boolean | void;

/**
 * The names links give folders. `refused` says whether the system opens nothing by a name that passes `links` links: it
 * is too long, or passes more links than the system follows. Every walk here stops there, as one on disk does, so none
 * meets more names than that one would (504-S1-2).
 */
export class FolderNames {
  private components: Map<TreeFolder, number> | undefined;
  private nearestNames: Map<TreeFolder, { name: string; links: number }> | undefined;

  constructor(private readonly root: TreeFolder, private readonly folders: readonly TreeFolder[], private readonly refused: (name: string, links: number) => boolean) {}

  /**
   * Calls `visit` for every name of each wanted folder, and then for each of its entries, in the order a walk that
   * follows links meets them. Only folders that lead to a wanted one are entered, so this costs at most such a walk; the
   * number of names is the product GitLab #3908 leaves to the readers that ask for one row per name. Answers how many
   * folders it entered and names `refused` turned down; past `most` of them it ends early. With `opened`, a count the caller raises for what a visit opens, a
   * folder is taken off again once it is left if that count rose in it or beneath it.
   */
  each(wanted: ReadonlySet<TreeFolder>, visit: Visit, most = Infinity, opened = (): number => 0): number {
    let entered = 0;
    if (wanted.size === 0) return entered;
    const from = new Map<TreeFolder, TreeFolder[]>();
    for (const folder of this.folders) {
      for (const { folder: to } of folder.entries.values()) {
        if (!to) continue;
        const known = from.get(to);
        if (known) known.push(folder);
        else from.set(to, [folder]);
      }
    }
    const leading = new Set(wanted);
    for (const folder of leading) for (const parent of from.get(folder) ?? []) leading.add(parent);
    const passed = new Set<TreeFolder>();
    // Answers whether to go on.
    const walk = (folder: TreeFolder, name: string, links: number): boolean => {
      if (++entered > most) return false;
      const before = opened();
      passed.add(folder);
      const asked = wanted.has(folder);
      if (asked && visit(folder, name) === false) return false;
      for (const entry of folder.entries.values()) {
        const at = childName(name, entry.name);
        const through = links + (entry.link ? 1 : 0);
        if (asked && visit(folder, at, entry) === false) return false;
        if (!entry.folder || !leading.has(entry.folder) || passed.has(entry.folder)) continue;
        // GitLab #4092: a name turned down costs a system call too, and can open nothing, so it is never taken off again.
        if (this.refused(at, through) ? ++entered > most : !walk(entry.folder, at, through)) return false;
      }
      passed.delete(folder);
      if (opened() > before) entered--;
      return true;
    };
    walk(this.root, ".", 0);
    return entered;
  }

  /**
   * The names that are too long of folders and files that are there, each met in a folder whose own name is not. `room`: the
   * shortest that may be, in bytes. The first `list` met are given by name, a folder's with a trailing `/`, and `more` counts the others. Links that double at each
   * level give exponentially many, so the walk ends past `look` entries, and `all` is then false (GitLab #4104).
   */
  overlong(room: number, list: number, look: number): { names: string[]; more: number; all: boolean } {
    const found: string[] = [];
    let more = 0;
    let looked = 0;
    const longest = this.longestBelow();
    const passed = new Set<TreeFolder>();
    const tooLong = (at: string): void => {
      if (found.length < list) found.push(at);
      else more++;
    };
    // Answers whether to go on.
    const walk = (folder: TreeFolder, name: string, links: number): boolean => {
      if (Buffer.byteLength(name) + longest.get(folder)! < room) return true;
      passed.add(folder);
      for (const entry of folder.entries.values()) {
        if (++looked > look) return false;
        if ((!entry.folder && !entry.overlong && entry.file === undefined) || (entry.folder && passed.has(entry.folder))) continue;
        const at = childName(name, entry.name);
        const through = links + (entry.link ? 1 : 0);
        // A link the system does not follow is taken for one to nothing, by this walk and every other (src/fs-walk.ts).
        if (!this.refused(at, through)) {
          if (entry.folder && !walk(entry.folder, at, through)) return false;
        } else if (entry.file !== undefined) tooLong(at);
        else if (!entry.link) tooLong(`${at}/`);
      }
      for (const file of folder.files ?? []) {
        if (++looked > look) return false;
        const at = childName(name, file);
        // With no link on the name, it is the file's own path: the scratch copy and quality-scan's reader name that one.
        if (links > 0 && this.refused(at, links)) tooLong(at);
      }
      passed.delete(folder);
      return true;
    };
    const all = walk(this.root, ".", 0);
    return { names: found, more, all };
  }

  /**
   * One name for each link that closes a cycle: a route from the folder it leads to back to the link, through as few
   * links as any. Work: at most one pass over the folders and links for each folder such a link leads to, where a walk of
   * every route is exponential in them.
   */
  cycles(): string[] {
    const found: string[] = [];
    const nearest = this.nearest();
    const back = new Map<TreeFolder, Array<{ from: TreeFolder; entry: TreeEntry }>>();
    const add = (holder: { name: string; links: number }, entry: TreeEntry): void => {
      const name = childName(holder.name, entry.name);
      if (!this.refused(name, holder.links + 1)) found.push(name);
      else if (entry.at !== undefined) found.push(entry.at);
    };
    for (const from of this.folders) {
      for (const entry of from.entries.values()) {
        const { link, folder: to } = entry;
        if (!link || !to || !nearest.has(from)) continue;
        if (leadsUp(from, to)) {
          add(nearest.get(from)!, entry);
        }
        else if (this.loops(from, to)) {
          const known = back.get(to);
          if (known) known.push({ from, entry });
          else back.set(to, [{ from, entry }]);
        }
      }
    }
    for (const [start, links] of back) {
      const first = nearest.get(start);
      if (!first) continue;
      // A route through a folder above the start would close its cycle there, on another link.
      const above = new Set(this.route(first.name));
      const wanted = new Set(links.map(({ from }) => from));
      const names = this.fewestLinks([start, first], {
        enters: (folder, entry) => !above.has(entry.folder!) && this.loops(entry.folder!, start) && !(entry.link && leadsUp(folder, entry.folder!)),
        reached: (folder) => wanted.delete(folder) && wanted.size === 0,
      });
      for (const { from, entry } of links) {
        const at = names.get(from);
        if (at) add(at, entry);
      }
    }
    return found;
  }

  /** Whether each of two folders leads to the other. */
  loops(one: TreeFolder, other: TreeFolder): boolean {
    return this.component(one) === this.component(other);
  }

  /** For each folder a walk opens, a name that passes as few links as any. */
  private nearest(): ReadonlyMap<TreeFolder, { name: string; links: number }> {
    return this.nearestNames ??= this.fewestLinks([this.root, { name: ".", links: 0 }]);
  }

  // Names in rounds, each round one link further, so a folder is first met at a name that passes as few links as any.
  private fewestLinks(
    [start, first]: readonly [TreeFolder, { name: string; links: number }],
    { enters = () => true, reached = () => false }: { enters?: (folder: TreeFolder, entry: TreeEntry) => boolean; reached?: (folder: TreeFolder) => boolean } = {},
  ): Map<TreeFolder, { name: string; links: number }> {
    const names = new Map([[start, first]]);
    if (reached(start)) return names;
    for (let round = [start]; round.length > 0;) {
      const linked: TreeFolder[] = [];
      for (const pass of [false, true]) {
        for (const folder of round) {
          const { name, links } = names.get(folder)!;
          for (const entry of folder.entries.values()) {
            const to = entry.folder;
            if (!to || entry.link !== pass || names.has(to) || !enters(folder, entry)) continue;
            const at = { name: childName(name, entry.name), links: links + (pass ? 1 : 0) };
            if (this.refused(at.name, at.links)) continue;
            names.set(to, at);
            if (reached(to)) return names;
            (pass ? linked : round).push(to);
          }
        }
      }
      round = linked;
    }
    return names;
  }

  /** The folders a name passes before the one it opens. */
  private route(name: string): TreeFolder[] {
    const passed: TreeFolder[] = [];
    let folder: TreeFolder | undefined = this.root;
    for (const part of name === "." ? [] : name.split("/")) {
      if (!folder) break;
      passed.push(folder);
      folder = folder.entries.get(part)?.folder;
    }
    return passed;
  }

  // Folders that reach one another share a number, and a folder's number is never below that of one it reaches (Tarjan's
  // algorithm, with its own stack: a chain of folders is as long as the client makes it).
  private component(folder: TreeFolder): number {
    if (!this.components) {
      const components = new Map<TreeFolder, number>();
      const order = new Map<TreeFolder, number>();
      const low = new Map<TreeFolder, number>();
      const open: TreeFolder[] = [];
      let count = 0;
      for (const first of this.folders) {
        if (order.has(first)) continue;
        const enter = (entered: TreeFolder) => {
          order.set(entered, order.size);
          low.set(entered, order.get(entered)!);
          open.push(entered);
          return { folder: entered, rest: entered.entries.values() };
        };
        const stack = [enter(first)];
        while (stack.length > 0) {
          const { folder: current, rest } = stack.at(-1)!;
          const entry = rest.next();
          if (!entry.done) {
            const to = entry.value.folder;
            if (!to) continue;
            if (!order.has(to)) stack.push(enter(to));
            else if (!components.has(to)) low.set(current, Math.min(low.get(current)!, order.get(to)!));
            continue;
          }
          stack.pop();
          const parent = stack.at(-1)?.folder;
          if (parent) low.set(parent, Math.min(low.get(parent)!, low.get(current)!));
          if (low.get(current) !== order.get(current)) continue;
          for (let member = open.pop(); member; member = open.pop()) {
            components.set(member, count);
            if (member === current) break;
          }
          count++;
        }
      }
      this.components = components;
    }
    return this.components.get(folder)!;
  }

  /** No fewer bytes than any name adds below each folder: among folders that reach one another, one step into each. */
  private longestBelow(): Map<TreeFolder, number> {
    const members: TreeFolder[][] = [];
    for (const folder of this.folders) (members[this.component(folder)] ??= []).push(folder);
    const longest = new Map<TreeFolder, number>();
    for (const [number, folders] of members.entries()) {
      const into = new Map<TreeFolder, number>();
      let beyond = 0;
      for (const folder of folders) {
        for (const file of folder.files ?? []) beyond = Math.max(beyond, Buffer.byteLength(file) + 1);
        for (const { name, folder: to } of folder.entries.values()) {
          const bytes = Buffer.byteLength(name) + 1;
          if (!to) beyond = Math.max(beyond, bytes);
          else if (this.component(to) === number) into.set(to, Math.max(into.get(to) ?? 0, bytes));
          else beyond = Math.max(beyond, bytes + longest.get(to)!);
        }
      }
      let inside = 0;
      for (const bytes of into.values()) inside += bytes;
      for (const folder of folders) longest.set(folder, inside + beyond);
    }
    return longest;
  }
}
