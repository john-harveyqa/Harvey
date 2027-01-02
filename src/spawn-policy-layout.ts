// GitLab #3780: the move of the audited spawn policy from one file to the layout src/spawn-policy-store.ts reads, for main
// once and for each pull request that was open then; the way back; and the check that neither lost anything. None of it
// decides what a row says: every reviewed field and every word of a note is carried as it is, and a file whose old
// fingerprint is not its source's is refused, never stamped.
import { sourceFingerprintV2, sourceStamp } from "./spawn-policy-fingerprint.js";
import { anchorsOf, isObject, noteFile, notesFolder, printedRows, ROW_KIND_NAMES, ROW_KINDS, ROWS_VERSION, SPAWN_POLICY, stampedSource, stampPath, type JsonObject, type PolicyTree, type RowKind } from "./spawn-policy-store.js";

const ONE_FILE_VERSION = 1;
// A row's notes read in the order of their names, so what every branch carries over is dated before any note it adds.
const CARRIED_DATE = "2027-01-01";

export type ReadText = (path: string) => string | undefined;
type OneFileRow = JsonObject & { provenance: JsonObject & { evidence: string } };
type KeyedRow = { kind: RowKind; key: string; row: OneFileRow };

const DIGESTS = ["sourceSha256", "reviewedSourceSha256"] as const;

/** The one-file policy and its rows, in order; throws on anything that is not that format. */
function oneFilePolicy(text: string): { policy: JsonObject; rows: KeyedRow[] } {
  const policy: unknown = JSON.parse(text);
  if (!isObject(policy) || policy.schemaVersion !== ONE_FILE_VERSION) throw new Error(`not a one-file spawn policy: its schemaVersion is not ${ONE_FILE_VERSION}`);
  const rows = ROW_KIND_NAMES.flatMap((kind) => ((policy[kind] ?? []) as unknown[]).map((row) => {
    const key = isObject(row) ? row[ROW_KINDS[kind].key] : undefined;
    if (!isObject(row) || typeof key !== "string" || !isObject(row.provenance) || typeof row.provenance.evidence !== "string") throw new Error(`a row under "${kind}" has no key or no evidence`);
    return { kind, key, row: row as OneFileRow };
  }));
  const keys = rows.map(({ key }) => key);
  if (new Set(keys).size !== keys.length) throw new Error("two rows have one key");
  return { policy, rows };
}

/** `value` without the fields that have files of their own: every digest beside a path, the version they were made by, and the notes. */
function reviewedFields(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reviewedFields);
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value).filter(([field]) => !["fingerprintVersion", ...DIGESTS, "evidence"].includes(field)).map(([field, child]) => [field, reviewedFields(child)]));
}
const storedRows = (policy: JsonObject): JsonObject => ({ ...policy, schemaVersion: ROWS_VERSION, ...Object.fromEntries(ROW_KIND_NAMES.filter((kind) => Object.hasOwn(policy, kind)).map((kind) => [kind, reviewedFields(policy[kind])])) });

/** Every fingerprint in `rows` that is not version 2 of the source `read` gives for its path. */
function staleDigests(rows: readonly KeyedRow[], read: ReadText): string[] {
  return rows.flatMap(({ key, row }) => [
    ...(row.fingerprintVersion === 2 ? [] : [`${key}: its fingerprints are not version 2`]),
    ...anchorsOf(row).flatMap((anchor) => DIGESTS.filter((field) => Object.hasOwn(anchor, field)).flatMap((field) => {
      const source = read(anchor.path);
      return source !== undefined && anchor[field] === sourceFingerprintV2(anchor.path, source) ? [] : [`${key}: ${field} of ${anchor.path} is not its source's`];
    })),
  ]);
}

/** A row's evidence as notes: what main's row said, then what the branch added to it; the whole of it where that is not how it grew. */
function notesOf(key: string, evidence: string, carried: string | undefined, today: string): { path: string; text: string }[] {
  const added = carried !== undefined && evidence.startsWith(`${carried} `) ? evidence.slice(carried.length + 1) : undefined;
  if (added === undefined || added.trim() !== added) return [noteFile(key, CARRIED_DATE, evidence)];
  if (today <= CARRIED_DATE) throw new Error(`an added note must be dated after ${CARRIED_DATE}`);
  return [noteFile(key, CARRIED_DATE, carried!), noteFile(key, today, added)];
}

/** The move as main made it: main's one-file policy just before, and the layout in the commit that brought the move to main. */
export type MainsMove = { before: string; after: PolicyTree };

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * One field of a row the branch and the move may both have changed since `base`. The move only adds to what a row says:
 * words at the end of a text and files at the end of the inputs, which the branch's own value then takes too. Anything else
 * both changed is a choice, so it is refused.
 */
function settled(base: unknown, branch: unknown, move: unknown, at: string): unknown {
  if (same(branch, base) || same(branch, move)) return move;
  if (same(move, base)) return branch;
  if ([base, branch, move].every((value) => typeof value === "string") && (move as string).startsWith(base as string)) return `${branch as string}${(move as string).slice((base as string).length)}`;
  if (Array.isArray(base) && Array.isArray(branch) && Array.isArray(move) && same(move.slice(0, base.length), base)) return [...(branch as unknown[]), ...(move as unknown[]).slice(base.length).filter((item) => !branch.some((own) => same(own, item)))];
  if (isObject(base) && isObject(branch) && isObject(move)) return Object.fromEntries([...new Set([...Object.keys(branch), ...Object.keys(move)])].map((field) => [field, settled(base[field], branch[field], move[field], `${at}.${field}`)]).filter(([, value]) => value !== undefined));
  throw new Error(`the branch and the move both changed ${at}; settle it by hand in the branch's one-file policy first`);
}

const rowsOf = (stored: JsonObject, kind: RowKind): Map<string, JsonObject> => new Map(((stored[kind] ?? []) as JsonObject[]).map((row) => [row[ROW_KINDS[kind].key] as string, row]));

/** The rows of a branch's one-file policy in the new format, with what the move's own change did to main's rows. */
function rowsAfter(policy: JsonObject, move: MainsMove | undefined): JsonObject {
  const own = storedRows(policy);
  if (move === undefined) return own;
  const base = storedRows(oneFilePolicy(move.before).policy);
  const after = JSON.parse(move.after.read(SPAWN_POLICY)!) as JsonObject;
  return { ...own, ...Object.fromEntries(ROW_KIND_NAMES.filter((kind) => Object.hasOwn(own, kind)).map((kind) => {
    const [was, moved] = [rowsOf(base, kind), rowsOf(after, kind)];
    for (const key of [...was.keys(), ...moved.keys()]) if (!was.has(key) || !moved.has(key)) throw new Error(`the move added or removed the row ${key}, which this tool does not carry to a branch`);
    return [kind, (own[kind] as JsonObject[]).map((row) => {
      const key = row[ROW_KINDS[kind].key] as string;
      return was.has(key) ? settled(was.get(key), row, moved.get(key), key) : row;
    })];
  })) };
}

/** The notes the move added to main's rows, which a ported branch holds beside its own. */
function notesOfMove(move: MainsMove | undefined): string[] {
  if (move === undefined) return [];
  const carried = new Set(oneFilePolicy(move.before).rows.map(({ key, row }) => noteFile(key, CARRIED_DATE, row.provenance.evidence).path));
  // A note of main's stored otherwise, in two files for one, would count as the move's own, and the branch would say it twice.
  for (const path of carried) if (!move.after.folder.includes(path)) throw new Error(`the move does not hold ${path}, what main's row said before it, as one note`);
  return move.after.folder.filter((path) => stampedSource(path) === undefined && !carried.has(path));
}

/**
 * The files of the new layout for the one-file policy `text`, whose every fingerprint must be its source's in `reviewed`.
 * Stamps are taken from `current`, the tree the files are written into. `move` is main's own move, when a branch is ported:
 * its rows' notes then get the names they have on main, and what the move itself added is kept.
 */
export function splitPolicy(text: string, trees: { reviewed: ReadText; current: ReadText }, today: string, move?: MainsMove): Map<string, string> {
  const { policy, rows } = oneFilePolicy(text);
  const stale = staleDigests(rows, trees.reviewed);
  if (stale.length > 0) throw new Error(`the one-file policy is stale; re-stamp it under the old rules first:\n${stale.join("\n")}`);
  const carried = new Map(move === undefined ? [] : oneFilePolicy(move.before).rows.map(({ key, row }) => [key, row.provenance.evidence] as const));
  const stored = rowsAfter(policy, move);
  const files = new Map([[SPAWN_POLICY, printedRows(stored)]]);
  for (const { key, row } of rows) for (const note of notesOf(key, row.provenance.evidence, carried.get(key), today)) files.set(note.path, note.text);
  for (const path of notesOfMove(move)) files.set(path, move!.after.read(path)!);
  for (const { path } of anchorsOf(stored)) {
    const source = trees.current(path);
    if (source === undefined) throw new Error(`a row names ${path}, which the tree does not hold`);
    files.set(stampPath(path), sourceStamp(path, source));
  }
  return files;
}

const noteFilesOf = (tree: PolicyTree, key: string): { path: string; note: string }[] => tree.folder.filter((path) => path.startsWith(notesFolder(key))).sort().map((path) => ({ path, note: (tree.read(path) ?? "").slice(0, -1) }));
const notesIn = (tree: PolicyTree, key: string): string => noteFilesOf(tree, key).map(({ note }) => note).join(" ");

/** The way back: the one-file policy that says what the policy in `tree` says, its fingerprints those of `read`'s sources. */
export function joinPolicy(tree: PolicyTree): string {
  const stored = JSON.parse(tree.read(SPAWN_POLICY)!) as JsonObject;
  const digest = (path: string): string => sourceFingerprintV2(path, tree.read(path)!);
  const withDigest = (value: unknown): unknown => (Array.isArray(value) ? value.map(withDigest) : isObject(value) ? { ...Object.fromEntries(Object.entries(value).map(([field, child]) => [field, withDigest(child)])), ...(typeof value.path === "string" ? { sourceSha256: digest(value.path) } : {}) } : value);
  const joined = (kind: RowKind, row: JsonObject): JsonObject => ({
    ...Object.fromEntries(Object.entries(row).map(([field, child]) => [field, field === "provenance" ? { ...(withDigest(child) as JsonObject), evidence: notesIn(tree, row[ROW_KINDS[kind].key] as string) } : withDigest(child)])),
    ...(kind === "entries" ? { reviewedSourceSha256: digest(row.path as string) } : {}),
    fingerprintVersion: 2,
  });
  return printedRows({ ...stored, schemaVersion: ONE_FILE_VERSION, ...Object.fromEntries(ROW_KIND_NAMES.filter((kind) => Object.hasOwn(stored, kind)).map((kind) => [kind, (stored[kind] as JsonObject[]).map((row) => joined(kind, row))])) });
}

/** How one value of an old row differs from what the new row holds at the same place. Every old field is accounted for by name. */
function fieldDifferences(was: unknown, now: unknown, at: string): string[] {
  if (Array.isArray(was)) return Array.isArray(now) && now.length === was.length ? was.flatMap((item, i) => fieldDifferences(item, now[i], `${at}[${i}]`)) : [`${at} differs`];
  if (!isObject(was)) return same(was, now) ? [] : [`${at} differs`];
  if (!isObject(now)) return [`${at} differs`];
  // Each of these has its own check in layoutDifferences; they are elsewhere in the new layout, so a row may not hold them.
  const elsewhere = [...(typeof was.path === "string" ? DIGESTS.filter((field) => Object.hasOwn(was, field)) : []), ...(at.endsWith(".provenance") ? ["evidence"] : []), ...(Object.hasOwn(was, "callKey") || Object.hasOwn(was, "templateKey") ? ["fingerprintVersion"] : [])] as string[];
  return [
    ...Object.entries(was).filter(([field]) => !elsewhere.includes(field)).flatMap(([field, child]) => (Object.hasOwn(now, field) ? fieldDifferences(child, now[field], `${at}.${field}`) : [`${at}.${field} is gone`])),
    ...Object.keys(now).filter((field) => elsewhere.includes(field) || !Object.hasOwn(was, field)).map((field) => `${at}.${field} is new`),
  ];
}

/** Whether `evidence` is the notes of `found` in their order, leaving out the ones in `added`. */
function notesSay(found: readonly { path: string; note: string }[], evidence: string, added: readonly string[]): boolean {
  return found.filter(({ path }) => !added.includes(path)).map(({ note }) => note).join(" ") === evidence;
}

/**
 * Row by row, how the policy in `tree` differs from the one-file policy `text`; empty when the move lost nothing: the same
 * keys, each once, in the same order; every reviewed field the same, and the notes the same byte for byte; every old
 * fingerprint the version 2 value of its source in `reviewed`, and the stamp of that path the one of its source in `tree`.
 * For a ported branch `move` is main's own move, and what it added to main's rows is no difference.
 */
export function layoutDifferences(text: string, reviewed: ReadText, tree: PolicyTree, move?: MainsMove): string[] {
  const { policy, rows } = oneFilePolicy(text);
  const stored = JSON.parse(tree.read(SPAWN_POLICY) ?? "{}") as JsonObject;
  const differences = staleDigests(rows, reviewed);
  const outside = (all: JsonObject): string => JSON.stringify(Object.entries(all).filter(([field]) => field !== "schemaVersion" && !Object.hasOwn(ROW_KINDS, field)));
  if (stored.schemaVersion !== ROWS_VERSION || outside(stored) !== outside(policy)) differences.push("the policy differs outside its rows");
  for (const kind of ROW_KIND_NAMES) {
    const keys = (from: unknown): unknown[] => (Array.isArray(from) ? from.map((row) => (isObject(row) ? row[ROW_KINDS[kind].key] : undefined)) : []);
    const [was, now] = [keys(policy[kind]), keys(stored[kind])];
    const moved = [...was.filter((key) => !now.includes(key)).map((key) => `${String(key)}: the row is gone`), ...now.filter((key) => !was.includes(key)).map((key) => `${String(key)}: the row is new`)];
    if (moved.length === 0 && !same(was, now)) moved.push(`the rows under "${kind}" are in another order, or one is listed twice`);
    differences.push(...moved);
  }
  const ported = move === undefined ? undefined : rowsAfter(policy, move);
  const added = notesOfMove(move);
  differences.push(...added.filter((path) => tree.read(path) !== move!.after.read(path)).map((path) => `the move's own note ${path} is gone`));
  for (const { kind, key, row } of rows) {
    const found = ((stored[kind] ?? []) as unknown[]).find((candidate) => isObject(candidate) && candidate[ROW_KINDS[kind].key] === key);
    if (found === undefined) continue;
    if (ported === undefined || !same(found, rowsOf(ported, kind).get(key))) differences.push(...fieldDifferences(row, found, key));
    if (!notesSay(noteFilesOf(tree, key), row.provenance.evidence, added)) differences.push(`${key}: its notes are not the old evidence`);
    for (const path of new Set([...anchorsOf(row), ...anchorsOf(found)].map((anchor) => anchor.path))) {
      const source = tree.read(path);
      if (source === undefined || tree.read(stampPath(path)) !== sourceStamp(path, source)) differences.push(`${key}: the stamp of ${path} is not its source's`);
    }
  }
  return differences;
}
