// Which text names a file path on a machine, and the client report's rule for document metadata (GitLab #3416). The renderers load
// it, so it imports only src/fs-walk.ts from src/, and src/sample-report.ts, which imports the renderer, reads its roots from here.

import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { statSafe } from "./fs-walk.js";

/** The roots the public sample is refused for (src/sample-report.ts, layer 1). */
export const MACHINE_ROOTS: readonly { name: string; pattern: RegExp }[] = [
  { name: "macOS user home", pattern: /\/Users\// },
  { name: "Linux user home", pattern: /\/home\// },
  { name: "root's home", pattern: /\/root\// },
  { name: "macOS private root", pattern: /\/private\// },
  { name: "macOS per-user temporary directory", pattern: /\/var\/folders\// },
  { name: "system temporary directory", pattern: /\/tmp\// },
  { name: "variable temporary directory", pattern: /\/var\/tmp\// },
  { name: "opt", pattern: /\/opt\// },
  { name: "srv", pattern: /\/srv\// },
  { name: "mnt", pattern: /\/mnt\// },
  { name: "external volume", pattern: /\/Volumes\// },
  { name: "workspace", pattern: /\/workspace\// },
  { name: "CI builds root", pattern: /\/builds\// },
  { name: "CI runner root", pattern: /\/runner\// },
  { name: "actions runner", pattern: /\/actions-runner\// },
  { name: "GitHub workspace", pattern: /\/github\/workspace(?![\w.-])/ },
  { name: "GitHub container workspace", pattern: /\/__w\// },
  { name: "Windows drive", pattern: /(?<![A-Za-z0-9])[A-Za-z]:\// },
  { name: "UNC share", pattern: /(?<![:/\w])\/\/[\w$-]+\/[\w$-]+/ },
  { name: "file URL", pattern: /\bfile:\/{1,3}/i },
  { name: "tilde home", pattern: /(?<![\w.])~(?:[A-Za-z_][\w.-]*)?\// },
  { name: "home variable", pattern: /(?:\$\{?|%)(?:HOME|USERPROFILE|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|TMPDIR)\}?%?\//i },
];
/** All roots in one pattern per case rule, so most strings are cleared by two tests, not one per root. */
const ANY_ROOT: readonly RegExp[] = ["", "i"].map((flags) => new RegExp(MACHINE_ROOTS.filter((root) => root.pattern.flags === flags).map((root) => `(?:${root.pattern.source})`).join("|"), flags));
/** Text with its percent-encoded slashes, backslashes and percent signs decoded until nothing changes, so a double encoding (`%252F`) is read too (168-S2-1). */
export function decodedSlashes(text: string): string {
  let out = text;
  for (let pass = 0; pass < 8; pass += 1) {
    const next = out.replace(/%(25|2f|5c)/gi, (_match, code: string) => ({ "25": "%", "2f": "/", "5c": "\\" })[code.toLowerCase()]!);
    if (next === out) break;
    out = next;
  }
  return out;
}
/** Text as the root patterns read it: slashes forward, percent-encoded slashes decoded to a fixed point, JSON-escaped slashes decoded. */
export const forwardSlashes = (text: string): string => decodedSlashes(text).replace(/\\\//g, "/").replace(/\\/g, "/");


/** The names of the machine roots that text, already read with its slashes forward, carries. */
export const namedMachineRoots = (read: string): string[] => (ANY_ROOT.some((pattern) => pattern.test(read)) ? MACHINE_ROOTS.filter(({ pattern }) => pattern.test(read)).map(({ name }) => name) : []);

// Metadata carries the client's own relative paths, globs, URLs and text the run cleaned itself, and a field wrongly
// withheld costs the client a disclosure. So a form that could be any of those prints: a directory root counts only where
// an absolute path starts, unlike the public sample's refusal above; Harvey's own placeholders are a start of nothing; a
// bare `~/` is the home folder already hidden (src/terminal-text.ts homeAsTilde) or a client's import alias; and a climb
// (`../home/x`) is a relative import as often as not.
const PLACEHOLDERS = /<(?:target|checkout|harvey|tmp|repo|home|outside the scanned target|capture artifact)>/g;
const PATH_START = "(?<![\\p{L}\\p{N}._\\-*~@+)\\]}$%/])";
/** Where an account folder also starts: after markdown emphasis, a mount or drive prefix, a flag, or a scheme. */
const ACCOUNT_PATTERNS: readonly RegExp[] = [
  // `**` counts only closed again, and never for `/home/`: `**/Users/**` and `**/home/x` are globs.
  /(?<![\p{L}\p{N}./\-*_])\*\*\/Users\/[^\s*]*[^\s*/]\*\*(?![\p{L}\p{N}/])/u,
  /(?<![\p{L}\p{N}./\-*_])_+\/(?:Users|home)\/(?!\*)/u,
  new RegExp(`${PATH_START}/(?:(?:cygdrive/)?[a-z]/Users|host_mnt/(?:[a-z]/)?Users|export/home)/`, "u"),
  /(?<=(?:^|[\s"'=(])-{1,2}[A-Za-z])\/(?:Users|home)\//,
  // `file://localhost/` is the file URL root above; any other scheme's `localhost` is a web server.
  /\b[a-z][a-z0-9+.-]{0,30}:\/\/(?:file)?\/Users\//,
  /(?:\bvscode(?:-insiders)?:\/\/file|\/@fs)\/(?:Users|home)\//,
];
const TILDE_ACCOUNT = /(?<![\w.])~[A-Za-z_][\w.-]*\//;
const METADATA_PATTERNS: readonly RegExp[] = [
  ...MACHINE_ROOTS.filter(({ name }) => name !== "UNC share" && name !== "tilde home").map(({ pattern }) => (pattern.source.startsWith("\\/") ? new RegExp(PATH_START + pattern.source, `${pattern.flags}u`) : pattern)),
  // System directories the roots leave out and the effectiveness section takes out of its text.
  new RegExp(`${PATH_START}/(?:System/Volumes|var|etc|usr)/`, "u"),
  // macOS and Linux directories, in a shape no application route takes.
  new RegExp(`${PATH_START}/(?:run/user/\\d+/|Library/(?:Application Support|Caches|Developer|Frameworks|Logs|Preferences)/|Applications/[^/\\n]*\\.app\\b)`, "u"),
  TILDE_ACCOUNT,
  ...ACCOUNT_PATTERNS,
];
// Shares are read with their slashes as written: turned forward, an escaped regular expression (`\\d\\s`) reads as one.
// A host with dots counts in the backslash form alone, since `//cdn.example.com/lib.js` is a URL.
const SHARE_PATTERNS: readonly RegExp[] = [
  /(?<![:/\\\w])\/\/[\w$-]+\/[\w$-]+/,
  /(?<![:/\\\w])\\\\[\w$-]{2,}(?:\.[\w$-]+)*\\[\w$-]+/,
];

export function namesMachinePath(text: string): boolean {
  const written = decodedSlashes(text).replace(PLACEHOLDERS, "xx");
  const read = forwardSlashes(written);
  return METADATA_PATTERNS.some((pattern) => pattern.test(read)) || SHARE_PATTERNS.some((pattern) => pattern.test(written));
}

export const WITHHELD_META_TEXT = "[withheld: this text holds what reads as a machine file path]";

// A scope limitation opens with what it is about (`M4 (.): `); that stays, so the reader knows what was limited.
const LIMITATION_SUBJECT = /^(?:Engine: )?(?:M(?:1[01]|[1-9])(?: \([^()\n]*\))?|Source configuration [^:\n]*): /;
const withheldText = (value: string): string => {
  const subject = LIMITATION_SUBJECT.exec(value)?.[0] ?? "";
  return (namesMachinePath(subject) ? "" : subject) + WITHHELD_META_TEXT;
};

/** What the operator is told: the report is a copy, and the files the run or the render wrote still hold the text. */
export function withheldNotice(withheld: readonly string[]): string {
  const generated = withheld.some((at) => /(?:^|\.)auditContext\./.test(at));
  return `${withheld.join(", ")} (reads as a machine file path). The findings JSON, the coverage ledger and findings.report.json still hold the original text; do not hand them on unchecked. ${generated ? "The run wrote the auditContext text. " : ""}Reword any field you wrote and render again.`;
}

// The policy for text outside `meta` and `auditContext` (GitLab #3536). It is in this one block.
// Two situations, kept apart because spelling alone does not tell a client route `/home/user/orders` from a folder:
//   - a run knows its own machine, so it replaces exactly those folders, in any string, ids included
//     (withholdRunMachinePaths). Nothing is guessed.
//   - a stored document may come from another machine, so the report also reads paths by shape
//     (withholdReportMachinePaths). A `/Users/<name>` or `/home/<name>` path counts only with file evidence after it.
//     Where the end of a path is in doubt the whole field is withheld, so the loss shows.
// A path inside a tree root the caller gives is written from that root. Approved legal terms are never edited: admission
// refuses them (machinePathRefusals). The sealed records (readiness, its comparison's receipts, built-bundle evidence)
// print as recorded, because their digests bind the text. Quoted client source (QUOTED_LEAVES) prints as read. Nothing
// else refuses a document, so text from the audited repository does not stop an export.
export const WITHHELD_PATH = "[machine path withheld]";

const QUOTED_LEAVES = /(?:^|\.)(?:suggestedFix\.diff|sourceSnippet\.lines\.\d+|taintTrace\.(?:source|sink|intermediates\.\d+)\.text)$/;
const SEALED = /^(?:legalTerms|readiness|readinessDiff|builtBundle)(?:\.|$)/;
const ID_KEY = /^id$|Ids?$/;
const AUDIT_CONTEXT_COPIES = /^(?:baseline\.comparison\.limitations|baseline\.(?:resolved|unresolved)\.\d+\.baselineReason|findings\.\d+\.baselineReason)(?:\.|$)/;

/** Every way this machine writes an absolute folder; none for a relative one. */
function folderSpellings(folder: string | undefined): string[] {
  if (!folder || !isAbsolute(folder)) return [];
  const forms = [folder, resolve(folder)];
  try { forms.push(realpathSync.native(folder)); } catch { /* a folder that is gone has the spellings it was given */ }
  for (const form of [...forms]) {
    if (form.startsWith("/private/")) forms.push(form.slice("/private".length));
    if (/^\/(?:var|tmp)(?:\/|$)/.test(form)) forms.push(`/private${form}`);
    if (form.startsWith("/Users/")) forms.push(`/System/Volumes/Data${form}`);
  }
  return forms.map((form) => { let end = form.length; while (form[end - 1] === "/") end -= 1; return form.slice(0, end); });
}

const HARVEY_ROOT = fileURLToPath(new URL("..", import.meta.url));

const SERVICE_HOMES = "node|app|appuser|nextjs|bun|deno|vscode|web|www-data|nonroot";

/** A home named for a role (a container's `/home/node`) names no person, and client files and routes hold it. */
const ROLE_HOME = new RegExp(`^/home/(?:${SERVICE_HOMES}|user|runner)$`);

/**
 * The folders of the machine this process runs on. One segment deep (`/tmp`, `/root`) or a role's home names no account,
 * and a client's own text holds it, so it is left to the shape rule; deeper folders the process knows are still replaced.
 */
function machineFolders(): string[] {
  const known = [homedir(), tmpdir(), process.env.TMPDIR, process.env.XDG_CACHE_HOME, HARVEY_ROOT];
  const deep = (folder: string): boolean => folder.split("/").filter(Boolean).length > 1 && !ROLE_HOME.test(folder);
  // Under a one-segment temporary folder, Harvey's own folders are still known by their names.
  const scratch = folderSpellings(tmpdir()).filter((folder) => !deep(folder)).flatMap((folder) => [`${folder}/harvey-*`, `${folder}/hv-*`]);
  return [...new Set([...known.flatMap(folderSpellings).filter(deep), ...scratch])];
}

const PATH_STOPS = new Set([" ", "\t", "\n", "\r", '"', "'", "`", "<", ">", "|", ",", ";"]);
const TRAILING = new Set([".", ":", "!", "?", ")", "]", "}", "…"]);
const isDigit = (char: string | undefined): boolean => char !== undefined && char >= "0" && char <= "9";

/** Where the unbroken run of path characters from `from` ends, without the sentence's punctuation or a line number. */
function tokenEnd(text: string, from: number, prefixEnd: number): number {
  let end = prefixEnd;
  while (end < text.length && !PATH_STOPS.has(text[end]!)) end += 1;
  while (end > prefixEnd && TRAILING.has(text[end - 1]!)) end -= 1;
  for (let numbers = 0; numbers < 2; numbers += 1) {
    let at = end;
    while (at > prefixEnd && isDigit(text[at - 1])) at -= 1;
    if (at === end || at <= from || text[at - 1] !== ":") break;
    end = at - 1;
  }
  return end;
}

/** A quoted path ends at its closing quote, on the same line and close by; otherwise the token rule applies. */
function pathEnd(text: string, from: number, prefixEnd: number): number {
  const quote = text[from - 1];
  if (quote === '"' || quote === "'" || quote === "`") {
    const near = text.slice(prefixEnd, prefixEnd + 512).split("\n", 1)[0]!;
    for (let at = near.indexOf(quote); at !== -1; at = near.indexOf(quote, at + 1)) {
      if (!/\p{L}/u.test(near[at + 1] ?? "")) return prefixEnd + at;
    }
  }
  return tokenEnd(text, from, prefixEnd);
}

const SCHEME_BEFORE = /(?:(?:file|vscode(?:-insiders)?):\/\/(?:localhost|file)?|\/@fs|\\[nrt]|\p{Cc}\[[\d;]*m)$/u;
/** Whether a folder the run knows can start at `at`: not in the middle of a longer word or relative path. */
const startsAt = (text: string, at: number): boolean => at === 0 || !/[\p{L}\p{N}_.~\\/]/u.test(text[at - 1]!) || SCHEME_BEFORE.test(text.slice(Math.max(0, at - 32), at));
/** Whether the folder name ends at `at`, so `/Users/ann` is not found in `/Users/anna`. */
const endsAt = (text: string, at: number): boolean => !/^(?:[\p{L}\p{N}_-]|\.[\p{L}\p{N}])/u.test(text.slice(at, at + 2));

interface Span { from: number; to: number; print: (id: boolean, location: boolean) => string }

const shortHash = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 8);
/** An id keeps apart from other ids, so the rows that link by it still do. */
const placeholder = (path: string, id: boolean): string => (id ? `machine-path-${shortHash(path)}` : WITHHELD_PATH);
/** A location tells the client which file: its name stays, its folders do not. */
const withheldSpan = (text: string, from: number, to: number): Span => ({
  from,
  to,
  print: (id, location) => {
    const path = text.slice(from, to);
    const file = location ? /[\\/]([^\\/\s]+\.\w{1,8})$/.exec(path)?.[1] : undefined;
    return placeholder(path, id) + (file ? `/${file}` : "");
  },
});

/**
 * `open`: `path` is the start of a folder's name, not the whole of it. `account`: it names the operator, so it counts
 * whatever stands before it. `shallow`: a tree root one segment deep (`/app`), which client routes begin with too.
 */
interface Folder { path: string; tree: boolean; open?: boolean; account?: boolean; shallow?: boolean }

const isFile = (path: string): boolean => {
  try { return statSafe(path)?.isFile() === true; } catch { return false; }
};

/** `text` with each known folder written from its tree root, or replaced. */
function withoutFolders(text: string, folders: readonly Folder[], id: boolean, location: boolean): string {
  let out = text;
  for (const { path, tree, open, account, shallow } of folders) {
    if (!out.includes(path)) continue;
    let next = "";
    let copied = 0;
    let tokenStop = 0;
    const files = new Map<string, boolean>();
    for (let at = out.indexOf(path); at !== -1; at = out.indexOf(path, at + 1)) {
      const after = at + path.length;
      if (at < copied || (!account && !startsAt(out, at)) || (!open && !endsAt(out, after))) continue;
      // A one-segment root names no person, so only what reads as a file of the tree is written from it.
      if (shallow) {
        if (id || out[after] !== "/") continue;
        // One scan per token, however often the root repeats in it; nothing longer than a path can be is read.
        if (after >= tokenStop) tokenStop = tokenEnd(out, at, after + 1);
        const rest = tokenStop - after > 1024 ? "" : out.slice(after + 1, tokenStop);
        if (!rest) continue;
        // A repeated name asks the disk once.
        if (!files.has(rest)) files.set(rest, FILE_NAME.test(rest) || isFile(join(path, rest)));
        if (!files.get(rest)) continue;
      }
      const from = out.slice(Math.max(copied, at - "file://".length), at) === "file://" ? at - "file://".length : at;
      if (tree) {
        const inside = out[after] === "/";
        next += out.slice(copied, from) + (inside ? "" : "<target>");
        copied = inside ? after + 1 : after;
      } else {
        const span = withheldSpan(out, from, pathEnd(out, at, after));
        next += out.slice(copied, from) + span.print(id, location);
        copied = span.to;
      }
    }
    out = next + out.slice(copied);
  }
  return out;
}

const NAME = "[\\p{L}\\p{N}_][^\\s\\\\/\\[\\]{}<>:*?\"'`|$#,;]*";
const SEP = "[\\\\/]+";
const BEFORE_PATH = "(?:(?<![\\p{L}\\p{N}.\\-@+)\\]}$%/\\\\])|(?<=(?:^|\\s)-{1,2}[A-Za-z]))";
const SCHEME = "(?:(?:file|vscode(?:-insiders)?):\\/\\/(?:localhost|file)?)?";
// Shapes no application route takes, then the two account shapes, which routes do take.
const MACHINE_SHAPES = [
  `(?:[A-Za-z]:${SEP}[Uu]sers|(?:\\/(?:mnt|cygdrive)\\/[a-z]|\\/host_mnt(?:\\/[a-z])?|\\/[a-z](?=\\/Users\\/))${SEP}Users)${SEP}(?!Shared(?![\\w-]))${NAME}`,
  "(?:\\/private)?\\/var\\/folders(?=\\/)",
  "\\/private\\/(?:tmp|var)(?=\\/)",
];
const ACCOUNT_SHAPES = [
  `(?:\\/System\\/Volumes\\/Data|\\/Volumes\\/[^\\\\/\\s"'\`]+|\\/export)?\\/Users\\/(?!Shared(?![\\w-]))${NAME}`,
  `\\/home\\/(?!(?:${SERVICE_HOMES})(?![\\w.-]))${NAME}`,
];
// Harvey names its own temporary and checkout folders `harvey...` (or `hv-<uid>`).
const HARVEY_SHAPE = "\\/(?:tmp|root|workspace|builds|opt|srv)(?=\\/)";
const HARVEY_SEGMENT = /[\\/](?:\.?[Hh]arvey|hv-\d)/;
const shapes = (): RegExp => new RegExp(`${BEFORE_PATH}${SCHEME}(?:(${MACHINE_SHAPES.join("|")})|(${ACCOUNT_SHAPES.join("|")})|(${HARVEY_SHAPE}))`, "gu");
const MIGHT_NAME_ONE = /users|home|folders|private|harvey|hv-|%2f|%5c/i;

const FILE_NAME = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|md|txt|log|sql|py|sh|env|lock|go|rb|rs|java|php|vue|svelte|tf|xml|ini|conf|cfg|pem|key|db|sqlite|csv|patch|diff)(?::\d+)*$/i;
const HOME_FOLDERS = new Set(["Documents", "Desktop", "Downloads", "Library", "AppData", "node_modules"]);
/** Whether what follows an account name reads as files: a dot folder, a home folder, or a file name. */
function readsAsFiles(rest: string): boolean {
  const segments = rest.split(/[\\/]+/).filter(Boolean);
  return segments.some((segment) => HOME_FOLDERS.has(segment) || /^\.\w/.test(segment)) || FILE_NAME.test(segments.at(-1) ?? "");
}

/** The word after a path that stops at a space, where it reads as the rest of a spaced folder name. */
function spacedRest(text: string, end: number): string {
  if (text[end] !== " " || FILE_NAME.test(text.slice(Math.max(0, end - 64), end))) return "";
  const word = /^[^\s"'`<>|,;]*/.exec(text.slice(end + 1, end + 257))![0];
  return /[\\/]/.test(word) && !/^[\\/.<~$@-]|:\/\//.test(word) ? ` ${word}` : "";
}

/** The machine paths `text` holds by their shape; `doubt` where one of them may run further than it can be read. */
function shapedPaths(text: string): { spans: Span[]; doubt: boolean } {
  const spans: Span[] = [];
  let doubt = false;
  if (!MIGHT_NAME_ONE.test(text)) return { spans, doubt };
  const pattern = shapes();
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const [whole, machine, account] = match;
    const prefixEnd = match.index + whole.length;
    const end = pathEnd(text, match.index, prefixEnd);
    const rest = text.slice(prefixEnd, end);
    const spaced = spacedRest(text, end);
    const counts = machine !== undefined || (account !== undefined ? readsAsFiles(rest + spaced) || (rest === "" && /^ \p{Lu}/u.test(spaced)) : HARVEY_SEGMENT.test(rest));
    if (counts) {
      spans.push(withheldSpan(text, match.index, end));
      doubt ||= spaced !== "";
    }
    pattern.lastIndex = Math.max(end, match.index + 1);
  }
  return { spans, doubt };
}

interface Reading { folders: readonly Folder[]; shaped: boolean }

/** `value` under the policy above. */
function withheldValue(value: string, key: string, { folders, shaped }: Reading): string {
  const id = ID_KEY.test(key);
  const location = key === "location";
  let out = withoutFolders(value, folders, id, location);
  if (shaped) {
    const { spans, doubt } = shapedPaths(out);
    if (doubt) return id ? placeholder(value, true) : withheldText(value);
    let next = "";
    let copied = 0;
    for (const span of spans) {
      next += out.slice(copied, span.from) + span.print(id, location);
      copied = span.to;
    }
    out = next + out.slice(copied);
  }
  // A path that only an encoded or escaped spelling shows has no span to cut, so the field goes whole.
  if (/[%\\]/.test(out)) {
    const read = forwardSlashes(out).replace(PLACEHOLDERS, "xx");
    if (read !== out && (withoutFolders(read, folders, id, location) !== read || (shaped && shapedPaths(read).spans.length > 0))) return id ? placeholder(value, true) : withheldText(value);
  }
  return out;
}

const ACCOUNT_FOLDER = /^(?:\/System\/Volumes\/Data)?\/(?:Users|home)\/[^/]+$/;

const knownFolders = (treeRoots: readonly string[], machine: readonly string[]): Folder[] => {
  const tree = new Map(treeRoots.flatMap((root) => {
    const shallow = root.split("/").filter(Boolean).length === 1;
    return folderSpellings(root).filter(Boolean).map((path) => [path, shallow] as const);
  }));
  const home = new Set(folderSpellings(homedir()));
  return [
    ...[...tree].map(([path, shallow]) => ({ path, tree: true, shallow })),
    // The account folder stays listed when it is also the tree root: the root's own entry keeps the start test.
    ...[...new Set(machine)].filter((path) => !tree.has(path) || home.has(path) || ACCOUNT_FOLDER.test(path)).map((path) => (path.endsWith("*")
      ? { path: path.slice(0, -1), tree: false, open: true }
      : { path, tree: false, account: home.has(path) || ACCOUNT_FOLDER.test(path) })),
  ].sort((a, b) => b.path.length - a.path.length);
};

/** Every id the document holds that the policy rewrites, so each place that repeats it gets the same text. */
function rewrittenIds(input: unknown, reading: Reading): Map<string, string> {
  const held = new Map<string, string>();
  const visit = (value: unknown, key: string, at: string): void => {
    if (typeof value === "string") {
      if (ID_KEY.test(key) && !held.has(value)) held.set(value, key);
      return;
    }
    if (value === null || typeof value !== "object") return;
    for (const [name, entry] of Object.entries(value)) {
      const to = at ? `${at}.${name}` : name;
      if (!SEALED.test(to)) visit(entry, Array.isArray(value) ? key : name, to);
    }
  };
  visit(input, "", "");
  const changes = [...held].map(([id, key]) => [id, withheldValue(id, key, reading)] as const);
  const taken = new Set(changes.filter(([id, next]) => id === next).map(([id]) => id));
  const ids = new Map<string, string>();
  for (const [id, next] of changes) {
    if (id === next) continue;
    // Two ids may come to read the same, or one may read as another already does.
    let unique = next;
    for (let repeat = 2; taken.has(unique); repeat += 1) unique = `${next}-${repeat}`;
    taken.add(unique);
    ids.set(id, unique);
  }
  return ids;
}

/** `input` with `text` applied to each string that is neither sealed nor quoted; the input itself when nothing changes. */
function rewritten<T>(input: T, ids: ReadonlyMap<string, string>, text: (value: string, at: string, key: string) => string, withheld: string[]): T {
  const clean = (value: unknown, at: string, key: string): unknown => {
    if (SEALED.test(at) || QUOTED_LEAVES.test(at)) return value;
    if (typeof value === "string") {
      const next = ids.get(value) ?? text(value, at, key);
      if (next !== value) withheld.push(at);
      return next;
    }
    if (value === null || typeof value !== "object") return value;
    const array = Array.isArray(value);
    const entries = Object.entries(value).map(([name, entry]) => [name, array ? name : ids.get(name) ?? name, entry, clean(entry, at ? `${at}.${name}` : name, array ? key : name)] as const);
    if (entries.every(([name, renamed, before, after]) => name === renamed && before === after)) return value;
    return array ? entries.map(([, , , after]) => after) : Object.fromEntries(entries.map(([, name, , after]) => [name, after]));
  };
  return clean(input, "", "") as T;
}

interface MachinePathOptions {
  /** The audited tree, where the caller knows it: a path inside is written from it. */
  treeRoots?: readonly string[];
  /** The folders of the machine that ran; this process's own unless a caller knows better. */
  folders?: readonly string[];
}

/** What the documents a run writes say about the pass below; the folders themselves are never recorded. */
export const RUN_PATH_PASS = "exact-machine-folders/v1";

/** The run's own documents with its machine's folders replaced, exactly. `meta` is the operator's and is not edited. */
export function withholdRunMachinePaths<T>(input: T, { treeRoots = [], folders = machineFolders() }: MachinePathOptions = {}): { document: T; withheld: string[] } {
  const reading: Reading = { folders: knownFolders(treeRoots, folders), shaped: false };
  const withheld: string[] = [];
  const document = rewritten(input, rewrittenIds(input, reading), (value, at, key) => (/^meta(?:\.|$)/.test(at) ? value : withheldValue(value, key, reading)), withheld);
  return { document, withheld };
}

/** The fields admission refuses a document for: approved text, which Harvey does not edit, holding a machine path. */
export function machinePathRefusals(input: unknown): string[] {
  const refused: string[] = [];
  const visit = (value: unknown, at: string): void => {
    // Approved terms are printed exactly or not at all, so they take the wider metadata rule.
    if (typeof value === "string") { if (namesMachinePath(value)) refused.push(at); return; }
    if (value === null || typeof value !== "object") return;
    for (const [name, entry] of Object.entries(value)) visit(entry, `${at}.${name}`);
  };
  visit((input as { legalTerms?: unknown }).legalTerms, "legalTerms");
  return refused.map((at) => `${at}: holds a machine file path, and approved terms are not edited for the report. Correct it in the source document.`);
}

/**
 * The document as a client renderer or exporter may read it. Under `meta`, `auditContext` and `baseline.priorLabel` (and
 * the copies of the label and of the audit context in the comparison), a string that names a machine path is replaced
 * whole: where a path ends inside that prose is not knowable (src/client-path-text.ts). Elsewhere the policy above
 * applies. `withheld` names each changed field. With nothing to change, `document` is the input itself.
 */
export function withholdReportMachinePaths<T>(input: T, { treeRoots = [], folders = machineFolders() }: MachinePathOptions = {}): { document: T; withheld: string[] } {
  const reading: Reading = { folders: knownFolders(treeRoots, folders), shaped: true };
  const withheld: string[] = [];
  const label = (input as { baseline?: { priorLabel?: unknown } }).baseline?.priorLabel;
  const labelWithheld = typeof label === "string" && namesMachinePath(label);
  const whole = (value: string): string => {
    const from = /^(?:Prior|Current) audit: /.exec(value)?.[0] ?? "";
    return namesMachinePath(value) ? from + withheldText(value.slice(from.length)) : value;
  };
  let document = rewritten(input, rewrittenIds(input, reading), (value, at, key) => {
    if (/^(?:meta|auditContext)(?:\.|$)/.test(at) || at === "baseline.priorLabel" || AUDIT_CONTEXT_COPIES.test(at) || (labelWithheld && value === label)) return whole(value);
    return withheldValue(value, key, reading);
  }, withheld);
  // The readiness comparison is recomputed from its own inputs when it is checked, so only the two texts it takes from
  // the audits are changed, everywhere it repeats them.
  const diff = (input as { readinessDiff?: { continuity?: { reason?: unknown } } }).readinessDiff;
  const copies = [diff?.continuity?.reason, label].filter((text): text is string => typeof text === "string" && namesMachinePath(text));
  if (diff && copies.length) {
    let changed = false;
    const replace = (value: unknown): unknown => {
      if (typeof value === "string") {
        const next = copies.reduce((text, copy) => text.split(copy).join(withheldText(copy)), value);
        changed ||= next !== value;
        return next;
      }
      if (value === null || typeof value !== "object") return value;
      return Array.isArray(value) ? value.map(replace) : Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, name === "previousDelivery" ? entry : replace(entry)]));
    };
    const readinessDiff = replace(diff);
    if (changed) { withheld.push("readinessDiff"); document = { ...document, readinessDiff }; }
  }
  return { document, withheld };
}
