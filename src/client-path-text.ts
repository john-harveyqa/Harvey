// Error text that reaches a client names files, and the names must be the client's, not the operator's disk
// (GitLab !335 335-S1-1, GitLab #2223). Three rounds of rewriting a finished message failed the same way: a path may
// hold any character but NUL, so no rule for where a path ends inside prose is right for every path. A substring
// replace mangled a sibling of the root and a root of `/` (335-R2-2); a tokenizer split a path at the first space,
// apostrophe, comma or parenthesis (335-R3-2, 335-S3-1). And each round fixed the directory the text was relative to
// when the text was built, before inventories were merged, so one cause either had two texts (335-R2-1) or the wrong
// anchor (335-R3-1).
//
// So a cause stays data here until a report renders it. A path is a value in a ClientText, never characters inside a
// string, and the directory it is written relative to is chosen once, when the text is rendered.

import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { getSystemErrorMessage } from "node:util";
import { RefusedTargetFileError } from "./fs-walk.js";
import { redactSecrets } from "./secret-redact.js";

/** Harvey's own words, with each path held as a value. It is the same for every report, so causes are compared on it. */
export type ClientText = readonly (string | { readonly absolutePath: string })[];

interface FrameView {
  readonly scope: string;
  readonly boundary: string;
}

/**
 * The directory a report is about and how far around it the client's own tree reaches. `views` holds the pair in each
 * spelling, as given and as its real path (a symlinked root; macOS `/tmp` is `/private/tmp`).
 */
export interface ReportFrame {
  readonly views: readonly FrameView[];
  readonly ancestorNames: ReadonlySet<string>;
  readonly operatorDirectories: readonly string[];
}

const OUTSIDE = "<outside the scanned target>";
const WITHHELD = "detail withheld, because the underlying message names a file-system location that is not confirmed to be inside the scanned target";

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function realPath(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

function folded(text: string): string {
  return text.normalize("NFC").toLowerCase();
}

/**
 * `scope` is the directory whose report is being produced: the scanned target, or the workspace member a scoped
 * inventory is for. `boundary` is the outermost directory known to be the client's: the scope, or the workspace root
 * that declares it as a member. A path is written relative to the scope while it stays inside the boundary.
 */
export function reportFrame(scope: string, boundary = scope): ReportFrame {
  const logical = { scope: resolve(scope), boundary: resolve(boundary) };
  const realScope = realPath(logical.scope);
  const spellings = [logical, ...(realScope ? [{ scope: realScope, boundary: realPath(logical.boundary) ?? realScope }] : [])];
  // A member linked in from elsewhere has a real path outside the repository's: that spelling stands alone.
  const views = spellings.map((view) => (isInside(view.boundary, view.scope) ? view : { scope: view.scope, boundary: view.scope }));
  // The home folder as given and as its real path (a home on another volume, or reached through a link): GitLab #2233.
  const homes = [...new Set([homedir(), realPath(homedir()) ?? homedir()])];
  const operatorDirectories = new Set<string>();
  for (const start of [...views.map((view) => view.boundary), ...homes]) {
    // `/Users` or `/tmp` alone names nobody; from two segments down a directory is the operator's own.
    for (let dir = resolve(start); dir.split(sep).filter(Boolean).length >= 2; dir = dirname(dir)) operatorDirectories.add(folded(dir));
  }
  // A home of one segment (`/root`, a run as root) is that account's own folder all the same (GitLab#3521).
  for (const home of homes) if (resolve(home).split(sep).filter(Boolean).length === 1) operatorDirectories.add(folded(resolve(home)));
  // macOS reaches the home folder through a firmlink, so `/Users/<name>` is also `/System/Volumes/Data/Users/<name>`, a
  // spelling realpath does not return.
  for (const home of homes) operatorDirectories.add(folded(join("/System/Volumes/Data", home)));
  // The home directory's names as well as the target's ancestors': an outside path that is the home folder itself
  // would otherwise print the account name (335-S4-1).
  const namedDirectories = [...views.map((view) => view.boundary), ...homes];
  return {
    views,
    ancestorNames: new Set(namedDirectories.flatMap((dir) => dir.split(sep).filter(Boolean))),
    operatorDirectories: [...operatorDirectories],
  };
}

/**
 * How the report names `path`. Inside the scope: scope-relative. Above it but inside the boundary: a `../` chain,
 * which stays inside the boundary because both ends are in it. Anywhere else the directories are the operator's
 * (335-S3-3: `../../operator/.npmrc`), so only the file name is given, and not even that when it is the name of one
 * of the directories leading to the target or to the home directory.
 */
function pathLabel(path: string, frame: ReportFrame): string {
  const absolute = resolve(path);
  const climbs = (label: string): number => label.split(sep).filter((part) => part === "..").length;
  let best: string | undefined;
  for (const view of frame.views) {
    if (!isInside(view.boundary, absolute)) continue;
    const label = relative(view.scope, absolute) || ".";
    if (best === undefined || climbs(label) < climbs(best)) best = label;
  }
  if (best !== undefined) return best.split(sep).join("/");
  const name = basename(absolute);
  return name && !frame.ancestorNames.has(name) ? `${OUTSIDE}/${name}` : OUTSIDE;
}

// A `/` that starts a path component at the start of the text or after anything a relative path would not put before
// it (`src/a.ts`, `app/[id]/page.tsx`, `(group)/x`, `@scope/pkg`), or a drive or UNC prefix. `/` alone, `and/or` and
// `1/2` are not starts; `https://host` is, because `file:///Users/...` has the same shape.
const ABSOLUTE_PATH_START = /(?:^|[^\p{L}\p{N}._\-*~@+)\]])\/(?![\s/]|$)|(?:^|[^\p{L}\p{N}])[A-Za-z]:[\\/]|\\\\[^\s\\]/u;

/**
 * Text from a program that knew file-system paths and left no structure to read them from: shown only when it holds
 * no start of an absolute path, otherwise replaced by `source` and a fixed sentence. This decides show or withhold
 * and never edits the text, so a wrong guess costs detail and not a path.
 */
export function foreignText(text: string, source: string): string {
  return ABSOLUTE_PATH_START.test(text) ? `${source}: ${WITHHELD}` : text;
}

/**
 * Why reading a target file, or handing it to a program that was told its path, failed: from the error's fields and
 * not its message. A Node file-system error carries the code, the system call and the path separately, so the
 * sentence Node prints is rebuilt with the path as a value. A refusal by readFileInside names no path. Anything else
 * is an exception nobody planned for. A parser that was handed only the file's text is not a case for this: its
 * message is the client's own content and is shown as it is.
 */
export function errorCause(error: unknown): ClientText {
  if (error instanceof RefusedTargetFileError) return [error.message];
  if (!(error instanceof Error)) return [foreignText(String(error), "error")];
  const failure = error as NodeJS.ErrnoException & { dest?: unknown };
  if (typeof failure.code !== "string" || !/^[A-Z][A-Z0-9_]*$/.test(failure.code) || typeof failure.syscall !== "string" || !/^[a-z_]+$/i.test(failure.syscall)) {
    return [foreignText(error.message, /^[A-Za-z]+$/.test(error.name) ? error.name : "Error")];
  }
  return [
    `${failure.code}: ${typeof failure.errno === "number" ? getSystemErrorMessage(failure.errno) : "system error"}, ${failure.syscall}`,
    ...(typeof failure.path === "string" ? [" '", { absolutePath: failure.path }, "'"] : []),
    ...(typeof failure.dest === "string" ? [" -> '", { absolutePath: failure.dest }, "'"] : []),
  ];
}

const NAME_CONTINUES = /^[\p{L}\p{N}]/u;
// What ends a relative path's earlier part, so that the `/root` after it is a folder of that path (`app/root.tsx`). A
// `..` chain and a terminal colour code are not: both lead to the real folder.
const RELATIVE_PATH_BEFORE = /[\p{L}\p{N}._\-*~@+)\]](?<!\.\.)(?<!\[[0-9;]{0,16}m)$/u;

/**
 * Whether `comparable` holds `directory` (both folded) anywhere, a name glued onto its front included
 * (`x/Users/jane`, `../../Users/jane`, an ANSI colour code before it: GitLab #2233). Only a letter or digit after the
 * match continues its last name (`/users/dev` is not `/users/devices`), so anything less clear counts as a hit. A
 * directory of one segment (`/root`) is a common name inside a client's tree, so it also has to start a path.
 */
function holdsDirectory(comparable: string, directory: string): boolean {
  const oneSegment = directory.lastIndexOf(sep) === 0;
  for (let at = comparable.indexOf(directory); at !== -1; at = comparable.indexOf(directory, at + 1)) {
    const end = at + directory.length;
    // Two code units, so a letter outside the basic plane is read whole.
    if (NAME_CONTINUES.test(comparable.slice(end, end + 2))) continue;
    if (!oneSegment || !RELATIVE_PATH_BEFORE.test(comparable.slice(Math.max(0, at - 24), at))) return true;
  }
  return false;
}

/**
 * The text a client reads, with every path written for `frame`. A label this module writes is a path inside the
 * client's tree or the outside placeholder, so it is not searched: a client folder can repeat the names of the
 * operator's (`app/users/admin/x.ts` under a home of `/Users/admin`, 335-R4-1; `src/routes/{-$locale}/users/admin.tsx`,
 * GitLab #2233), and a label is only as exact as the path it was given, which errorCause and the TypeScript reader
 * take whole. Every other part (Harvey's words, a parser's message, a compiler argument, an error's own text) is
 * searched for the operator's own directories (the target's chain of ancestors and the home folder) as substrings,
 * and if one is there, the detail is withheld whole.
 */
export function renderClientText(cause: ClientText, frame: ReportFrame): string {
  // A label's place is held by NUL, which no directory contains, so no match runs across it.
  const words = folded(cause.map((part) => (typeof part === "string" ? part : "\0")).join(""));
  if (frame.operatorDirectories.some((dir) => holdsDirectory(words, dir))) return WITHHELD;
  return cause.map((part) => (typeof part === "string" ? part : pathLabel(part.absolutePath, frame))).join("");
}

// Controls, invisible and format characters, every kind of space, `%` (so the encoding reads one way) and the backtick
// rows quote a name with. Everything else, `@` and `[` included, is printed as written so a quoted command still runs.
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Z}\p{Default_Ignorable_Code_Point}\s%`]/gu;

/**
 * A folder, app or pattern name the audited repository chose, as a row or console line prints it: redacted first, then
 * encoded, so it stays one plain word (GitLab#3369). The raw name stays the key rows are matched by.
 */
export function printedTreeName(name: string, held: readonly string[]): string {
  return encodedTreeName(redactSecrets(Buffer.from(name).toString(), held));
}

/** printedTreeName's encoding alone, for a text that is already masked. */
export function encodedTreeName(text: string): string {
  // Encoding throws on half of a surrogate pair, which a manifest string can hold.
  return Buffer.from(text).toString().replace(UNPRINTABLE, (char) => encodeURIComponent(char));
}
