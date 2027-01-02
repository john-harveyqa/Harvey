// GitLab #3780: the audited spawn policy as it is stored, and the one reader of it. It is AUDITED, not generated, in three
// parts that unrelated pull requests change without meeting:
//
//   src/secret-spawn-policy.json                       the reviewed rows, one for each child-process call or embedded template
//   src/secret-spawn-policy/notes/<row>/<date>-<hash>.note  a row's review notes, one file each
//   src/secret-spawn-policy/stamps/<source path>.stamp      what each file a row names was reviewed as (sourceStamp)
//
// readSpawnPolicy puts the parts back together in the shape the spawn guard (src/secret-spawn-guard.test.ts) checks, and
// refuses everything in them that no row accounts for. The same function answers for a working tree (the guard) and for a
// merge that exists only in git's objects (the merge gate, src/review-policy-merge.ts).
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { STAMP_HEADER, sourceStamp, stampDigest } from "./spawn-policy-fingerprint.js";

export const SPAWN_POLICY = "src/secret-spawn-policy.json";
export const SPAWN_POLICY_FOLDER = "src/secret-spawn-policy";
export const ROWS_VERSION = 2;
const STAMPS = `${SPAWN_POLICY_FOLDER}/stamps/`;
const NOTES = `${SPAWN_POLICY_FOLDER}/notes/`;
// `.note`, not `.txt`: the census of recorded reasons reads `.txt` as standing prose claims, and a dated review note is not one.
const NOTE_NAME = /^\d{4}-\d{2}-\d{2}-[0-9a-f]{16}\.note$/;
const PORTING = "src/cli/spawn-policy-layout.ts ports a branch that still holds the one-file policy";

const shortHash = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 16);
export const stampPath = (source: string): string => `${STAMPS}${source}.stamp`;
/** The source a stamp file is for, or undefined when `path` is no stamp file. */
export const stampedSource = (path: string): string | undefined => (path.startsWith(STAMPS) && path.endsWith(".stamp") ? path.slice(STAMPS.length, -".stamp".length) : undefined);
/** A row's notes folder: its key in characters every checkout can hold, told apart from a like one by a hash of the key. */
export const notesFolder = (key: string): string => `${NOTES}${key.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80)}-${shortHash(key)}/`;
/** A note's file: its name holds its date and a hash of its content, so two notes never share a file and an edit shows. */
export const noteFile = (key: string, date: string, note: string): { path: string; text: string } => ({ path: `${notesFolder(key)}${date}-${shortHash(`${note}\n`)}.note`, text: `${note}\n` });
export const printedRows = (rows: unknown): string => `${JSON.stringify(rows, null, 2)}\n`;

/** A tree that may hold the policy. `folder` lists everything under SPAWN_POLICY_FOLDER that is not a directory. */
export type PolicyTree = { folder: readonly string[]; /** An ordinary file's text; undefined for no file, a link or a special file. */ read(path: string): string | undefined };

export type JsonObject = Record<string, unknown>;
export const isObject = (value: unknown): value is JsonObject => typeof value === "object" && value !== null && !Array.isArray(value);

// The fields a row may hold; `null` is a value with no fields of its own. What a field must say is the guard's to check.
type Shape = { readonly [field: string]: Shape | null };
const FILE: Shape = { path: null };
const SYMBOL: Shape = { path: null, symbol: null };
const ENTRY: Shape = { path: null, symbol: null, primitive: null, callKey: null, argvSource: null, disposition: null, reason: null, provenance: { reviewer: null, inputs: FILE }, falsifier: null, guard: SYMBOL, runtimeTests: { path: null, name: null } };
const TEMPLATE: Shape = { templateKey: null, path: null, symbol: null, templateSha256: null, callKeys: null, inputConstructor: SYMBOL, guard: SYMBOL, consumer: SYMBOL, reason: null, provenance: { reviewer: null }, falsifier: null, runtimeTests: { path: null, name: null, gate: null } };
export const ROW_KINDS = { entries: { key: "callKey", shape: ENTRY }, templates: { key: "templateKey", shape: TEMPLATE } } as const;
export type RowKind = keyof typeof ROW_KINDS;
export const ROW_KIND_NAMES = Object.keys(ROW_KINDS) as RowKind[];

function unknownFields(value: unknown, shape: Shape | null, at: string): string[] {
  if (Array.isArray(value)) return value.flatMap((item, i) => unknownFields(item, shape, `${at}[${i}]`));
  if (!isObject(value)) return [];
  return Object.entries(value).flatMap(([field, child]) => (shape !== null && Object.hasOwn(shape, field) ? unknownFields(child, shape[field]!, `${at}.${field}`) : [`${at}.${field}`]));
}

const repositoryPath = (path: string): boolean => path !== "" && !path.startsWith("/") && !path.includes("\\") && !path.split("/").some((part) => part === "" || part === "." || part === "..");

/** Every object under `row`, the row first, that names a file. */
export function anchorsOf(row: unknown): (JsonObject & { path: string })[] {
  if (Array.isArray(row)) return row.flatMap(anchorsOf);
  if (!isObject(row)) return [];
  return [...(typeof row.path === "string" ? [row as JsonObject & { path: string }] : []), ...Object.values(row).flatMap(anchorsOf)];
}

/** `row` with `digest` of its path beside each path it names, in the fields the guard reads, and its notes as evidence. */
function assembled(row: JsonObject, kind: RowKind, evidence: string, digest: (path: string) => string): JsonObject {
  const withDigest = (value: unknown): unknown => (Array.isArray(value) ? value.map(withDigest) : isObject(value) ? { ...Object.fromEntries(Object.entries(value).map(([key, child]) => [key, withDigest(child)])), ...(typeof value.path === "string" ? { sourceSha256: digest(value.path) } : {}) } : value);
  const fields = Object.fromEntries(Object.entries(row).map(([key, child]) => [key, key === "provenance" && isObject(child) ? { ...(withDigest(child) as JsonObject), evidence } : withDigest(child)]));
  return kind === "entries" && typeof row.path === "string" ? { ...fields, reviewedSourceSha256: digest(row.path) } : fields;
}

/** A wrong part of the policy. `patch` is the change to a stamp that the current source asks for, once its rows are reviewed. */
type PolicyError = { message: string; patch?: string };
type StoredPolicy = { policy: { schemaVersion: unknown; sourceRoot: unknown; entries: unknown; templates: unknown }; errors: PolicyError[] };

/** The change from `was` to `now` as one hunk `git apply` takes: the changed lines with up to three unchanged around them. */
export function stampPatch(path: string, was: string | undefined, now: string): string {
  const lines = (text: string): string[] => text.split("\n").slice(0, -1);
  const [old, next] = [lines(was ?? ""), lines(now)];
  const shortest = Math.min(old.length, next.length);
  let [same, tail] = [0, 0];
  while (same < shortest && old[same] === next[same]) same++;
  while (tail < shortest - same && old[old.length - 1 - tail] === next[next.length - 1 - tail]) tail++;
  const from = Math.max(0, same - 3);
  const after = Math.min(tail, 3);
  const range = (all: readonly string[]): string => `${all.length === 0 ? 0 : from + 1},${all.length - tail + after - from}`;
  const marked = (mark: string, part: readonly string[]): string[] => part.map((line) => `${mark}${line}`);
  return [
    `diff --git a/${path} b/${path}`,
    ...(was === undefined ? ["new file mode 100644", "--- /dev/null"] : [`--- a/${path}`]),
    `+++ b/${path}`,
    `@@ -${range(old)} +${range(next)} @@`,
    ...marked(" ", old.slice(from, same)),
    ...marked("-", old.slice(same, old.length - tail)),
    ...marked("+", next.slice(same, next.length - tail)),
    ...marked(" ", next.slice(next.length - tail, next.length - tail + after)),
    "",
  ].join("\n");
}

/** What is wrong with the stamp of `source`, a file `rows` name. */
function stampError(source: string, rows: readonly string[], tree: PolicyTree): PolicyError | undefined {
  if (!repositoryPath(source)) return { message: `${JSON.stringify(source)}, which ${rows.join(", ")} names, is not a path inside the repository` };
  const text = tree.read(source);
  if (text === undefined) return { message: `${source}, which ${rows.join(", ")} names, is not an ordinary file` };
  const path = stampPath(source);
  const found = tree.read(path);
  const now = sourceStamp(source, text);
  if (found === now) return undefined;
  const what = found === undefined ? `missing stamp ${path}` : found.startsWith(`${STAMP_HEADER}\n`) ? `stale stamp ${path}` : `${path} is not a stamp of this version (its first line must be "${STAMP_HEADER}")`;
  return { message: `${what}: ${source} is not what was reviewed. Check that the reason of each row that names it still holds, then apply the stamp's change. Rows: ${rows.join(", ")}`, patch: stampPatch(path, found, now) };
}

/**
 * The policy `tree` holds, in the one-file shape the guard checks, and every error in how it is stored: rows in another
 * format or with a field the format does not have, a stamp that is missing or is not its source's, a note whose name is not
 * its content's, and a file of the folder that belongs to no row.
 */
export function readSpawnPolicy(tree: PolicyTree): StoredPolicy {
  const errors: PolicyError[] = [];
  const refuse = (message: string): void => void errors.push({ message });
  const none: StoredPolicy = { policy: { schemaVersion: undefined, sourceRoot: undefined, entries: [], templates: [] }, errors };
  const text = tree.read(SPAWN_POLICY);
  let stored: unknown;
  try {
    stored = JSON.parse(text ?? "");
  } catch { /* refused below */ }
  if (text === undefined || !isObject(stored)) return refuse(`${SPAWN_POLICY} is not an ordinary file holding a JSON object`), none;
  if (stored.schemaVersion !== ROWS_VERSION) return refuse(`${SPAWN_POLICY} has schemaVersion ${JSON.stringify(stored.schemaVersion)}, not ${ROWS_VERSION}; ${PORTING}`), none;
  // A key written twice is dropped by the JSON reader, so text that is not the print of what was read hides something.
  if (text !== printedRows(stored)) refuse(`${SPAWN_POLICY} is not written as JSON.stringify(rows, null, 2) and a newline, or writes a key twice`);
  for (const field of Object.keys(stored)) if (!["schemaVersion", "sourceRoot", ...ROW_KIND_NAMES].includes(field)) refuse(`${SPAWN_POLICY}: unknown field ${field}`);

  const rowsOfSource = new Map<string, string[]>();
  const folders = new Map<string, string>();
  const rows = ROW_KIND_NAMES.flatMap((kind) => (Array.isArray(stored[kind]) ? (stored[kind] as unknown[]).map((row, index) => ({ kind, row, index })) : []));
  for (const { kind, row, index } of rows) {
    if (!isObject(row)) continue;
    const at = `${kind}[${index}]`;
    const key = row[ROW_KINDS[kind].key];
    const name = typeof key === "string" ? key : at;
    for (const field of unknownFields(row, ROW_KINDS[kind].shape, at)) refuse(`${field} (${name}) is not a field of a row: notes and stamps have files of their own, and ${PORTING}`);
    if (typeof key === "string") folders.set(notesFolder(key), key);
    for (const { path } of anchorsOf(row)) rowsOfSource.set(path, [...new Set([...(rowsOfSource.get(path) ?? []), name])]);
  }

  const notes = new Map<string, string[]>();
  for (const path of [...tree.folder].sort((a, b) => (a < b ? -1 : 1))) {
    const content = tree.read(path);
    const slash = path.lastIndexOf("/") + 1;
    const key = folders.get(path.slice(0, slash));
    const source = stampedSource(path);
    if (content === undefined) refuse(`${path} is not an ordinary file`);
    else if (source !== undefined) {
      if (!rowsOfSource.has(source)) refuse(`${path} is the stamp of a file no row names; remove it`);
    } else if (key === undefined) refuse(`${path} belongs to no row of ${SPAWN_POLICY}`);
    else {
      const name = path.slice(slash);
      const date = /^\d{4}-\d{2}-\d{2}/.exec(name)?.[0] ?? "<YYYY-MM-DD>";
      const note = content.slice(0, -1);
      if (!content.endsWith("\n") || note.trim() !== note || note === "") refuse(`${path} must hold the note's text and one newline`);
      else if (!NOTE_NAME.test(name) || noteFile(key, date, note).path !== path) refuse(`${path} is not named for its content: a new note is named ${date}-${shortHash(content)}.note, and a reviewed one is never edited`);
      else notes.set(key, [...(notes.get(key) ?? []), note]);
    }
  }
  for (const [source, names] of rowsOfSource) {
    const error = stampError(source, names, tree);
    if (error) errors.push(error);
  }

  const digest = (path: string): string => stampDigest(tree.read(stampPath(path)) ?? "");
  const assemble = (kind: RowKind): unknown => (Array.isArray(stored[kind]) ? (stored[kind] as unknown[]).map((row) => (isObject(row) ? assembled(row, kind, (notes.get(row[ROW_KINDS[kind].key] as string) ?? []).join(" "), digest) : row)) : stored[kind]);
  return { policy: { schemaVersion: stored.schemaVersion, sourceRoot: stored.sourceRoot, entries: assemble("entries"), templates: assemble("templates") }, errors };
}

/** The policy's tree in the working tree at `root`. No link is followed: a path that is one, or lies under one, reads as no file. */
export function diskPolicyTree(root: string): PolicyTree {
  const real = realpathSync.native(root);
  const folder: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafe(join(root, dir))) {
      const path = `${dir}/${entry.name}`;
      if (entry.isDirectory) walk(path);
      else folder.push(path);
    }
  };
  if (existsSync(join(root, SPAWN_POLICY_FOLDER))) walk(SPAWN_POLICY_FOLDER);
  return {
    folder,
    read: (path) => {
      try {
        const file = join(real, path);
        return realpathSync.native(file) === file && lstatSync(file).isFile() ? readFileSync(file, "utf8") : undefined;
      } catch (error) {
        if (["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) return undefined;
        throw error;
      }
    },
  };
}
