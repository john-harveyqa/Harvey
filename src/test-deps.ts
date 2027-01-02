// Light-suite test selection from a measured dependency manifest (GitLab #1603).
//
// A test runs when anything it was MEASURED to depend on changed. The measurement is a trace of the
// suite (tools/test-deps-trace.mjs) that records, per test file, the modules it and its child
// processes loaded, the repo files they read, the directories they listed, and the git commands they
// ran. src/cli/test-deps.ts turns that trace into .harvey-verify/test-deps-manifest.json (not
// committed since GitLab #1688: main publishes it, selecting runs fetch it) and consumes it.
//
// Why a manifest and not vitest's own `--changed`: #1105 measured 178 light test files that read
// repo files OUTSIDE their import graph at runtime (.gitlab-ci.yml, ci/gitlab/*, root manifests,
// briefs, fixtures), and the CLI tests spawn children whose reads no in-process view can see. An
// import-only selection would turn those MRs green without running the tests that read them.
//
// Why every path in the manifest carries a content hash: the edge set of a test is a function of
// the files it depends on, so the manifest is stale exactly when one of those files changed since
// the trace. `checkManifest` recomputes the hashes from the tree and names the rows that moved;
// regeneration re-traces only those rows. This is the environment census's shape (recorded
// receipt, recomputed in check mode, never rewritten by the check) applied to a measurement that
// has no static recomputation.
//
// Fail-safe is the rule, not the exception: the selector returns the FULL suite whenever the
// manifest is missing, damaged, stale in a way the diff does not explain, or traced at a commit that is
// neither an ancestor of HEAD nor on main's first-parent history (GitLab #3824: `select` in
// src/cli/test-deps.ts), a path of the change's own is covered by no measured edge and no reviewed
// policy, the change itself edits the toolchain or CI (src/test-selection-policy.ts), the pipeline is
// on the default branch or a schedule, or there is no base to diff against.
//
// The manifest is not committed (GitLab #1688). The full run on main traces the suite and publishes
// the manifest (GitLab: the project's package registry; GitHub, GitLab #2722: an artifact of the main
// run, uploaded by the workflow); a selecting run fetches main's latest one, checks
// its receipts against the tree it is about to test, and diffs against the commit the manifest was
// traced at. A committed manifest was a merge input that conflicted between unrelated merge requests
// on nearly every merge. Main's manifest lags main whenever main's newest push run has not finished
// green, so that diff also holds what main merged after the trace (GitLab #3224): the rows those
// paths moved are selected, since their edges are not known on this tree, but the uncovered-path
// and always-full rules apply to the change's own paths only.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readlinkSync } from "node:fs";
import { join, matchesGlob } from "node:path";
import { affectsNothingReason, alwaysFullReason, isUntracedNonReader, type PathPolicy } from "./test-selection-policy.js";
import { defaultBranchRun, githubBranchBase, githubRun, TEST_DEPS_MANIFEST_PATH, type GithubRun } from "./verify-artifacts.js";

export const MANIFEST_PATH = TEST_DEPS_MANIFEST_PATH;
/**
 * 3 (2026-10-31, GitLab #1688): the manifest records the commit it was traced at, so a selecting
 * run can diff against that commit; it lives in the ignored artifact directory and carries no
 * special-cased generated paths (those are outside the git universe now, so their edges drop).
 * An older manifest is unreadable and the run is FULL.
 */
const MANIFEST_VERSION = 3;

/** One line of tracer output. `child` marks records written by a spawned process. */
export interface TraceRecord {
  test: string;
  kind: "import" | "read" | "list" | "probe" | "content" | "repo" | "opaque";
  path: string;
  child?: boolean;
}

const FILE_EDGE_KINDS = ["imports", "reads", "children"] as const;
const PREFIX_EDGE_KINDS = ["lists", "content"] as const;
const MARKER_EDGE_KINDS = ["repo", "opaque"] as const;
/**
 * GitLab #3248: paths the test looked for that git's universe did not hold at the trace, and glob patterns it
 * expanded. An added path at, under or matching one selects the test, and never counts as covered by it.
 */
const ABSENT_EDGE_KIND = "absent";
const EDGE_KINDS = [...FILE_EDGE_KINDS, ...PREFIX_EDGE_KINDS, ...MARKER_EDGE_KINDS, ABSENT_EDGE_KIND] as const;
type EdgeKind = (typeof EDGE_KINDS)[number];

type TestEdges = Record<EdgeKind, string[]>;
export interface TestRow extends TestEdges {
  digest: string;
}

export interface Manifest {
  version: number;
  generator: string;
  /** HEAD when the manifest was traced: the tree its receipts describe when that tree was clean. */
  commit: string;
  /** Every file some row depends on, with its content hash. */
  paths: Record<string, string>;
  /** Every `lists` prefix, hashed over the tracked NAMES under it. */
  listings: Record<string, string>;
  /** Every `content` prefix, hashed over the tracked names AND contents under it. */
  contents: Record<string, string>;
  tests: Record<string, TestRow>;
  /** Seconds each test file took in the run that traced it (GitLab #3778). The split of the suite into shards is balanced by it and nothing else reads it, so a manifest without it is complete. */
  seconds?: Record<string, number>;
}

/**
 * A row that reads at least this many files under a directory, and at least this share of the
 * tracked files there, carries one `content` edge on the directory instead. MEASURED 2026-10-29 on
 * the first full trace: 24 guard tests read 500-3006 files each (31,005 of 47,004 read edges), all
 * of them "every source file under src/"-shaped. The coarser edge selects the same tests on those
 * files and additionally on the few it did not read; it never drops a dependency.
 */
const COARSEN_MIN_FILES = 50;
const COARSEN_MIN_SHARE = 0.9;

function sha256(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Content hash of a working-tree path, or null when it is absent. Symlinks hash their target text. */
function fileSha(root: string, path: string): string | null {
  try {
    const stat = lstatSync(join(root, path));
    if (stat.isSymbolicLink()) return sha256(`symlink:${readlinkSync(join(root, path))}`);
    if (!stat.isFile()) return null;
    return sha256(readFileSync(join(root, path)));
  } catch {
    return null;
  }
}

function isUnder(path: string, prefix: string): boolean {
  return prefix === "" || path === prefix || path.startsWith(`${prefix}/`);
}

/** Tracked paths under `prefix`. */
function under(prefix: string, universe: ReadonlySet<string>): string[] {
  return [...universe].filter((path) => isUnder(path, prefix)).sort();
}

/** Hash of the tracked names under `prefix`: changes when a file is added, removed or renamed there. */
function listingSha(prefix: string, universe: ReadonlySet<string>): string {
  return sha256(under(prefix, universe).join("\n"));
}

/** Hash of the tracked names and contents under `prefix`: changes when anything there changes. */
function contentSha(prefix: string, root: string, universe: ReadonlySet<string>): string {
  return sha256(under(prefix, universe).map((path) => `${path}\0${fileSha(root, path) ?? "absent"}`).join("\n"));
}

/** Drop every prefix that has an ancestor in the same set: a walk then records one edge, not one per directory. */
export function pruneToAncestors(prefixes: Iterable<string>): string[] {
  const sorted = [...new Set(prefixes)].sort();
  const kept: string[] = [];
  for (const prefix of sorted) {
    if (kept.some((ancestor) => isUnder(prefix, ancestor))) continue;
    kept.push(prefix);
  }
  return kept;
}

export function emptyEdges(): TestEdges {
  return { imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], absent: [] };
}

/**
 * Digest over the edge arrays alone, so a row with an edge removed by hand no longer matches. An empty `absent` is left
 * out: a row published before GitLab #3248 has none, and its digest must still match or the union (unionRetrace) would
 * drop every edge it carries.
 */
export function rowDigest(edges: TestEdges): string {
  return sha256(JSON.stringify(EDGE_KINDS.filter((kind) => kind !== ABSENT_EDGE_KIND || edges[kind].length > 0).map((kind) => [kind, [...edges[kind]].sort()])));
}

// The absent-edge rule (GitLab #3248): what a look that found nothing may put into the manifest. The manifest is a
// public artifact and the tracer sees every argument of a child process, so an inline program, a message or a machine
// path would otherwise be published. A dropped look leaves no edge, which is what the manifest held before #3248.
// This block stands in src/test-deps.ts and tools/test-deps-trace.mjs, the same but for the types: the tracer runs in a
// bare `node` and loads nothing from src/, and the review tooling follows the selector's imports only inside src/.
// src/test-deps.test.ts compares the two.
const ABSENT_MAX_LENGTH = 4096;
/** Shorter for text with a wildcard, because what a match costs grows with the pattern. */
const ABSENT_MAX_GLOB_LENGTH = 256;
/** Letters, digits and the punctuation of ordinary file names and globs. No whitespace, control character, quote, colon, semicolon, parenthesis, equals sign or backslash. */
const PATH_TEXT = /^[\p{L}\p{N}_.\-@+~$/[\]{},*?]+$/u;
/** A slash straight after one of these starts an absolute path inside a list, a flag or a home shorthand. */
const EMBEDDED_ABSOLUTE = /[,@+~${]\//;
/** A `..` segment, or any `..` inside a glob with braces: a numeric range expands to as many patterns as it counts. */
const CLIMBS_OR_RANGES = /(?:^|\/)\.\.(?:\/|$)|\{.*\.\./;

/** Whether `text`, as the caller wrote it (absolute and `..` forms included), reads as one path or glob. */
function isPathText(text: string): boolean {
  return text.length <= ABSENT_MAX_LENGTH && PATH_TEXT.test(text) && !EMBEDDED_ABSOLUTE.test(text);
}

/**
 * Whether `path` may be an `absent` edge: repository-relative path or glob text whose match against one added path has a
 * bounded cost. MEASURED 2026-12-26 on Node 24.19.0 with node:path's matchesGlob: the slowest accepted pattern found (two
 * groups of five alternatives, eight opening brackets, one star, 256 characters) took about 10 ms a path, 48 s for 5,000
 * added paths; the searches that found it prove no maximum. A third star took one path to 50 ms, and 2,000 opening
 * brackets took it to 15.7 s.
 */
function isAbsentEdge(path: string): boolean {
  if (!isPathText(path) || /^[-/]/.test(path) || CLIMBS_OR_RANGES.test(path)) return false;
  const count = (character: string) => path.split(character).length - 1;
  const segments = path.split("/");
  const globstars = segments.filter((segment) => segment === "**").length;
  if (/[*?[{]/.test(path) && path.length > ABSENT_MAX_GLOB_LENGTH) return false;
  return globstars <= 3 && count("*") - 2 * globstars <= 2 && count("{") <= 2 && count(",") <= 8 && count("[") <= 8;
}
// End of the absent-edge rule.

/**
 * Whether adding `path` gives a test that looked for `edge` something it did not find at the trace. The tracer records a
 * module specifier as written, and a loader tries extensions on it, and a TypeScript file for a `.js` name. Null when the
 * edge is not one classifyTrace writes, or matching it fails: nothing then says which added paths it stands for.
 */
function meetsAbsent(path: string, edge: string): boolean | null {
  if (!isAbsentEdge(edge)) return null;
  if (isUnder(path, edge)) return true;
  const stem = path.replace(/\.(?:[cm]?[jt]sx?|json)$/, "");
  if (stem !== path && (stem === edge || stem === edge.replace(/\.[cm]?jsx?$/, ""))) return true;
  if (!/[*?[{]/.test(edge)) return false;
  try {
    return matchesGlob(path, edge);
  } catch {
    return null;
  }
}

/** Every tracked path and every directory that holds one. */
function presentPaths(universe: ReadonlySet<string>): Set<string> {
  return new Set([...universe, ...directoryCounts(universe).keys()]);
}

/**
 * Turn raw trace records into per-test edge rows against the git universe (tracked plus unignored
 * paths). A path outside the universe (a probe of an absent file, a scratch output, a path under an
 * ignored directory) is an `absent` edge when it reads as one path or glob (isAbsentEdge): nothing
 * says whether a later change adds it. Directory records become listing edges when the directory
 * holds tracked files, and a probe of such a directory records nothing. The test file itself is always an import of its own row.
 */
export function classifyTrace(records: Iterable<TraceRecord>, universe: ReadonlySet<string>, tests: Iterable<string>): Record<string, TestRow> {
  const edges = new Map<string, Record<EdgeKind, Set<string>>>();
  const rowFor = (test: string): Record<EdgeKind, Set<string>> => {
    let row = edges.get(test);
    if (!row) {
      row = { imports: new Set(), reads: new Set(), children: new Set(), lists: new Set(), content: new Set(), repo: new Set(), opaque: new Set(), absent: new Set() };
      edges.set(test, row);
    }
    return row;
  };
  const directories = directoryCounts(universe);
  for (const test of tests) rowFor(test).imports.add(test);
  for (const record of records) {
    const row = rowFor(record.test);
    const path = record.path;
    const fileKind: EdgeKind = record.child ? "children" : record.kind === "import" ? "imports" : "reads";
    switch (record.kind) {
      case "import":
      case "read":
      case "probe":
        if (universe.has(path)) row[fileKind].add(path);
        else if (!directories.has(path)) row.absent.add(path);
        else if (record.kind !== "probe") row.lists.add(path);
        break;
      case "list":
        if (universe.has(path)) row[fileKind].add(path);
        else if (directories.has(path)) row.lists.add(path);
        else row.absent.add(path);
        break;
      case "content":
        if (universe.has(path)) row[fileKind].add(path);
        else if (directories.has(path)) row.content.add(path);
        else row.absent.add(path);
        break;
      case "repo":
        row.repo.add(path);
        break;
      case "opaque":
        if (!isUntracedNonReader(path)) row.opaque.add(path);
        break;
    }
  }
  const rows: Record<string, TestRow> = {};
  for (const test of [...edges.keys()].sort()) {
    const row = edges.get(test)!;
    const out = emptyEdges();
    for (const kind of FILE_EDGE_KINDS) out[kind] = [...row[kind]].sort();
    out.lists = pruneToAncestors(row.lists);
    out.content = pruneToAncestors(row.content);
    for (const kind of MARKER_EDGE_KINDS) out[kind] = [...row[kind]].sort();
    out.absent = pruneToAncestors([...row.absent].filter(isAbsentEdge));
    rows[test] = { ...out, digest: rowDigest(out) };
  }
  return rows;
}

function ancestors(path: string): string[] {
  const out = [""];
  const parts = path.split("/");
  for (let depth = 1; depth < parts.length; depth++) out.push(parts.slice(0, depth).join("/"));
  return out;
}

/** Tracked-file count per directory prefix, the denominator for coarsening. */
export function directoryCounts(universe: ReadonlySet<string>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const path of universe) for (const dir of ancestors(path)) counts.set(dir, (counts.get(dir) ?? 0) + 1);
  return counts;
}

/**
 * Replace a near-complete directory read with one `content` edge on the directory (see
 * COARSEN_MIN_FILES). Outermost qualifying directory wins; the files under it leave the row.
 */
export function coarsen(edges: TestEdges, counts: ReadonlyMap<string, number>): TestEdges {
  const out: TestEdges = { ...edges, content: [...edges.content] };
  for (const kind of ["reads", "children"] as const) {
    const perDir = new Map<string, number>();
    for (const path of edges[kind]) for (const dir of ancestors(path)) perDir.set(dir, (perDir.get(dir) ?? 0) + 1);
    const chosen: string[] = [];
    for (const dir of [...perDir.keys()].sort((a, b) => a.length - b.length || a.localeCompare(b))) {
      if (chosen.some((c) => isUnder(dir, c))) continue;
      const read = perDir.get(dir)!;
      const total = counts.get(dir) ?? 0;
      if (read >= COARSEN_MIN_FILES && total > 0 && read / total >= COARSEN_MIN_SHARE) chosen.push(dir);
    }
    if (chosen.length === 0) continue;
    out[kind] = edges[kind].filter((path) => !chosen.some((c) => isUnder(path, c)));
    out.content.push(...chosen);
  }
  out.content = pruneToAncestors(out.content);
  return out;
}

/** A manifest-named path is read only when it is repository-relative: not absolute, no `..` or empty segment, no backslash or NUL. */
function repositoryRelative(path: string): boolean {
  return path === "" || (!path.startsWith("/") && !/[\\\0]/.test(path) && path.split("/").every((part) => part !== "" && part !== ".."));
}

/**
 * A re-traced row keeps every edge of its previous row that is still valid, plus the new trace
 * (GitLab #1612): a child whose reads depend on environment state, such as a package manager's
 * workspace resolution, can drop an edge between two traces of an unchanged test, and replacing
 * the row would drop the dependency with it. The result is always a superset of `fresh`. A previous
 * file edge is kept only when it is a repository-relative path inside the tracked universe that
 * is still a readable file (the previous row may come from a fetched manifest, so nothing it
 * names is stat'ed before that check); a directory edge only when a tracked file is under it.
 * `repo` and `opaque` markers and `absent` edges are never carried. Every other previous edge is
 * dropped and named in `dropped`; `kept` counts the previous edges added.
 */
export function unionRetrace(previous: TestRow | undefined, fresh: TestRow, root: string, universe: ReadonlySet<string>): { row: TestRow; dropped: string[]; kept: number } {
  if (!previous) return { row: fresh, dropped: [], kept: 0 };
  const edges: TestEdges = emptyEdges();
  const dropped: string[] = [];
  let kept = 0;
  for (const kind of EDGE_KINDS) {
    const merged = new Set(fresh[kind]);
    for (const path of previous[kind]) {
      if (merged.has(path)) continue;
      if ((MARKER_EDGE_KINDS as readonly EdgeKind[]).includes(kind)) {
        // A marker names no file, so nothing bounds it: it comes from the fresh trace alone, and a reviewed
        // UNTRACED_NON_READERS change can therefore still remove it.
        dropped.push(`${kind}:${String(path)} (a ${kind} marker, not carried; not a deleted file)`);
        continue;
      }
      if (kind === ABSENT_EDGE_KIND) {
        // Some are random (a scratch directory, a pid in an argument) and none has a file to outlive, so carried ones would
        // pile up in every published manifest.
        dropped.push(`${kind}:${String(path)} (not looked for in this trace)`);
        continue;
      }
      const isFile = (FILE_EDGE_KINDS as readonly EdgeKind[]).includes(kind);
      const isPrefix = (PREFIX_EDGE_KINDS as readonly EdgeKind[]).includes(kind);
      const gone = typeof path !== "string" || ((isFile || isPrefix) && !repositoryRelative(path))
        || (isFile && (!universe.has(path) || fileSha(root, path) === null))
        || (isPrefix && under(path, universe).length === 0);
      if (gone) dropped.push(`${kind}:${String(path)}`);
      else { merged.add(path); kept++; }
    }
    edges[kind] = [...merged].sort();
  }
  return { row: { ...edges, digest: rowDigest(edges) }, dropped, kept };
}

/** The rows for freshly traced tests: each classified from the records and unioned with its row in `existing`. */
export function retraceRows(existing: Manifest | null, records: Iterable<TraceRecord>, root: string, universe: ReadonlySet<string>, traced: readonly string[]): { rows: Record<string, TestRow>; fresh: Record<string, TestRow>; dropped: Record<string, string[]>; kept: number } {
  return unionRows(existing, classifyTrace(records, universe, traced), root, universe);
}

function unionRows(existing: Manifest | null, freshRows: Record<string, TestRow>, root: string, universe: ReadonlySet<string>): ReturnType<typeof retraceRows> {
  const rows: Record<string, TestRow> = {};
  const dropped: Record<string, string[]> = {};
  let kept = 0;
  for (const [test, fresh] of Object.entries(freshRows)) {
    const previous = existing?.tests[test];
    // A row whose digest no longer matches its edges was edited or damaged; it is not carried.
    const sound = previous && rowDigest(previous) === previous.digest ? previous : undefined;
    const merged = unionRetrace(sound, fresh, root, universe);
    rows[test] = merged.row;
    kept += merged.kept;
    if (previous && !sound) dropped[test] = ["row: its digest does not match its edges, so none of its edges were carried"];
    if (merged.dropped.length > 0) dropped[test] = [...(dropped[test] ?? []), ...merged.dropped];
  }
  return { rows, fresh: freshRows, dropped, kept };
}

/**
 * The rows of a publishing full trace (GitLab #1612; `fresh` is the trace alone, for the controls): each is unioned with its row in the previously
 * published manifest, which the caller fetched and verified through fetchManifest. `previous` is null
 * when no union was asked for (a local --full), a reason when none could be done, and the manifest
 * otherwise. Only the traced (suite) tests get rows, so a previous row of a test no longer in the
 * suite is never carried; a manifest of another schema version is not unioned.
 */
export function publishRows(previous: { manifest: Manifest } | { reason: string } | null, records: Iterable<TraceRecord>, root: string, universe: ReadonlySet<string>, suite: readonly string[]): { rows: Record<string, TestRow>; fresh: Record<string, TestRow>; lines: string[] } {
  return publishFreshRows(previous, classifyTrace(records, universe, suite), root, universe);
}

/**
 * `publishRows` over rows classified already, which is how the shards of one run hand theirs over (GitLab #3778): the raw
 * trace holds the arguments of every child process, and classifyTrace is what keeps them out of a public artifact. A
 * row is classified from its own test's records alone, so the rows of disjoint shards together are the rows of one trace.
 */
export function publishFreshRows(previous: { manifest: Manifest } | { reason: string } | null, freshRows: Record<string, TestRow>, root: string, universe: ReadonlySet<string>): { rows: Record<string, TestRow>; fresh: Record<string, TestRow>; lines: string[] } {
  const none = (lines: string[]): { rows: Record<string, TestRow>; fresh: Record<string, TestRow>; lines: string[] } => {
    const out = unionRows(null, freshRows, root, universe);
    return { rows: out.rows, fresh: out.fresh, lines };
  };
  const noUnion = (why: string): string[] => [`test-deps: no union with a previous published manifest: ${why}; publishing the fresh trace as is`];
  if (previous === null) return none([]);
  if ("reason" in previous) return none(noUnion(previous.reason));
  if (previous.manifest.version !== MANIFEST_VERSION) return none(noUnion(`the previous manifest is schema version ${String(previous.manifest.version)}, not ${MANIFEST_VERSION}`));
  const out = unionRows(previous.manifest, freshRows, root, universe);
  const lines = Object.entries(out.dropped).map(([test, edges]) => `test-deps: ${test}: dropped ${edges.length} previous edge(s): ${edges.join(", ")}`);
  const droppedCount = Object.values(out.dropped).reduce((sum, edges) => sum + edges.length, 0);
  lines.push(`test-deps: union with the previous published manifest (traced at ${previous.manifest.commit}): kept ${out.kept} previous edge(s) the fresh trace lacked, dropped ${droppedCount}`);
  return { rows: out.rows, fresh: out.fresh, lines };
}

/**
 * Which union a trace gets: a publishing full run (`full`) unions with the fetched previous manifest,
 * an incremental run with the manifest on disk.
 */
export function tracedRows(full: boolean, existing: Manifest | null, previous: { manifest: Manifest } | { reason: string } | null, records: Iterable<TraceRecord>, root: string, universe: ReadonlySet<string>, traced: readonly string[]): { rows: Record<string, TestRow>; fresh: Record<string, TestRow>; lines: string[] } {
  if (full) return publishRows(previous, records, root, universe, traced);
  const out = retraceRows(existing, records, root, universe, traced);
  const lines = Object.entries(out.dropped).map(([test, edges]) => `test-deps: ${test}: dropped ${edges.length} previous edge(s): ${edges.join(", ")}`);
  lines.push(`test-deps: kept ${out.kept} previous edge(s) the fresh trace lacked`);
  return { rows: out.rows, fresh: out.fresh, lines };
}

/**
 * The manifest to publish from kept rows plus a trace. The trace-sanity controls run on the FRESH rows
 * alone (with the kept rows), before any union, so an edge carried from a previous manifest can never
 * stand in for one the tracer failed to record; only then is the unioned manifest built.
 */
export function assembleManifest(kept: Record<string, TestRow>, traced: { rows: Record<string, TestRow>; fresh: Record<string, TestRow> }, root: string, universe: ReadonlySet<string>, generator: string, commit: string): { manifest: Manifest } | { problems: string[] } {
  const problems = manifestControls(buildManifest({ ...kept, ...traced.fresh }, root, universe, generator, commit));
  if (problems.length > 0) return { problems };
  return { manifest: buildManifest({ ...kept, ...traced.rows }, root, universe, generator, commit) };
}

/** Assemble a manifest: rows coarsened, every file edge hashed from the tree, every prefix hashed from the universe. */
export function buildManifest(rows: Record<string, TestRow>, root: string, universe: ReadonlySet<string>, generator: string, commit: string): Manifest {
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error(`test-deps: manifest commit must be a full sha, got ${commit}`);
  const paths: Record<string, string> = {};
  const listings: Record<string, string> = {};
  const contents: Record<string, string> = {};
  const files = new Set<string>();
  const listed = new Set<string>();
  const contentful = new Set<string>();
  const counts = directoryCounts(universe);
  const tests: Record<string, TestRow> = {};
  for (const test of Object.keys(rows).sort()) {
    const { digest: _digest, ...edges } = rows[test]!;
    void _digest;
    const row = coarsen(edges, counts);
    tests[test] = { ...row, digest: rowDigest(row) };
    for (const kind of FILE_EDGE_KINDS) for (const path of row[kind]) files.add(path);
    for (const prefix of row.lists) listed.add(prefix);
    for (const prefix of row.content) contentful.add(prefix);
  }
  for (const path of [...files].sort()) {
    const sha = fileSha(root, path);
    if (sha === null) throw new Error(`test-deps: traced dependency ${path} is not a readable file`);
    paths[path] = sha;
  }
  for (const prefix of [...listed].sort()) listings[prefix] = listingSha(prefix, universe);
  for (const prefix of [...contentful].sort()) contents[prefix] = contentSha(prefix, root, universe);
  return { version: MANIFEST_VERSION, generator, commit, paths, listings, contents, tests };
}

export function manifestJson(manifest: Manifest): string {
  return `${JSON.stringify(manifest, null, 1)}\n`;
}

export function parseManifest(text: string): Manifest {
  const value = JSON.parse(text) as unknown;
  if (!value || typeof value !== "object") throw new Error("test-deps manifest is not an object");
  const manifest = value as Partial<Manifest>;
  if (manifest.version !== MANIFEST_VERSION) throw new Error(`test-deps manifest version ${String(manifest.version)} is not ${MANIFEST_VERSION}`);
  if (typeof manifest.commit !== "string" || !/^[0-9a-f]{40}$/.test(manifest.commit)) throw new Error("test-deps manifest names no commit it was traced at");
  for (const key of ["paths", "listings", "contents", "tests"] as const) {
    if (!manifest[key] || typeof manifest[key] !== "object") throw new Error(`test-deps manifest has no ${key} object`);
  }
  for (const [test, row] of Object.entries(manifest.tests!)) {
    // A manifest published before GitLab #3248 has no `absent` arrays. It is still read, so the next trace unions with it.
    row.absent ??= [];
    for (const kind of EDGE_KINDS) if (!Array.isArray(row[kind])) throw new Error(`test-deps manifest row ${test} has no ${kind} array`);
    if (typeof row.digest !== "string") throw new Error(`test-deps manifest row ${test} has no digest`);
  }
  return manifest as Manifest;
}

interface ManifestCheck {
  ok: boolean;
  problems: string[];
  /** Rows that must be re-traced: new tests, rows whose inputs moved, rows that fail integrity. */
  stale: Set<string>;
  /** Manifest rows for tests the suite no longer collects. */
  removed: Set<string>;
  /** Receipts that no longer match the tree, by kind. */
  moved: { paths: Set<string>; listings: Set<string>; contents: Set<string>; absent: Set<string> };
  /** Problems that are not a moved receipt: missing or extra rows, digests, dangling references. */
  structural: string[];
  /** Light-suite tests with no row. */
  unrowed: Set<string>;
  /** The structural problems other than a test with no row and a row for a test the suite no longer collects: a damaged manifest. */
  integrity: string[];
}

/**
 * The first staleness that `changed`, the diff against the manifest's own commit, does not account for, or null when it
 * accounts for all of it. A row is stale only through its own dependencies, and a dependency in that diff selects every row
 * that names it, so staleness explained this way leaves no stale row unselected, whoever moved the receipt: this change, or
 * main after the trace (GitLab #3224). A test with no row is explained when the diff adds its file, because the selection
 * runs it; a row for a test the suite no longer collects is explained when the diff removes its file. A damaged row, or a
 * receipt that moved for a path outside the diff, is a manifest this run has no account of.
 */
export function unexplainedStaleness(check: ManifestCheck, changed: readonly ChangedPath[]): string | null {
  if (check.integrity.length > 0) return check.integrity[0]!;
  const status = new Map(changed.map((c) => [c.path, c.status]));
  for (const test of check.unrowed) if (status.get(test) !== "A") return `test without a manifest row: ${test}, which the diff does not add`;
  for (const test of check.removed) if (status.get(test) !== "D") return `manifest row for a test the suite does not collect: ${test}, which the diff does not remove`;
  for (const path of check.moved.paths) if (!status.has(path)) return `dependency moved: ${path}, which the diff does not name`;
  for (const prefix of check.moved.listings) if (!changed.some((c) => c.status !== "M" && isUnder(c.path, prefix))) return `listing changed: ${prefix === "" ? "<repo root>" : prefix}/, under which the diff adds or removes nothing`;
  for (const prefix of check.moved.contents) if (!changed.some((c) => isUnder(c.path, prefix))) return `contents changed: ${prefix === "" ? "<repo root>" : prefix}/, under which the diff names nothing`;
  for (const edge of check.moved.absent) if (!changed.some((c) => c.status === "A" && isUnder(c.path, edge))) return `absent path now tracked: ${edge}, at or under which the diff adds nothing`;
  return null;
}

/**
 * Recompute every receipt from the tree and compare. Never rewrites anything. `suite` is what the
 * ordinary vitest config collects today (`vitest list --filesOnly`), so a new test file with no row
 * is stale and a row for a deleted test is removed.
 */
export function checkManifest(manifest: Manifest, root: string, universe: ReadonlySet<string>, suite: readonly string[]): ManifestCheck {
  const problems: string[] = [];
  const structural: string[] = [];
  const integrity: string[] = [];
  const flag = (problem: string, damage = true): void => { structural.push(problem); problems.push(problem); if (damage) integrity.push(problem); };
  const stale = new Set<string>();
  const removed = new Set<string>();
  const unrowed = new Set<string>();
  const movedPaths = new Set<string>();
  const movedListings = new Set<string>();
  for (const [path, recorded] of Object.entries(manifest.paths)) {
    const current = fileSha(root, path);
    if (current === recorded) continue;
    movedPaths.add(path);
    problems.push(current === null ? `dependency removed: ${path}` : `dependency changed: ${path}`);
  }
  for (const [prefix, recorded] of Object.entries(manifest.listings)) {
    if (listingSha(prefix, universe) === recorded) continue;
    movedListings.add(prefix);
    problems.push(`listing changed: ${prefix === "" ? "<repo root>" : prefix}/`);
  }
  const movedContents = new Set<string>();
  for (const [prefix, recorded] of Object.entries(manifest.contents)) {
    if (contentSha(prefix, root, universe) === recorded) continue;
    movedContents.add(prefix);
    problems.push(`contents changed: ${prefix === "" ? "<repo root>" : prefix}/`);
  }
  const present = presentPaths(universe);
  const movedAbsent = new Set<string>();
  const suiteSet = new Set(suite);
  for (const test of suite) {
    if (!manifest.tests[test]) {
      stale.add(test);
      unrowed.add(test);
      flag(`test without a manifest row: ${test}`, false);
    }
  }
  for (const [test, row] of Object.entries(manifest.tests)) {
    if (!suiteSet.has(test)) {
      removed.add(test);
      flag(`manifest row for a test the suite does not collect: ${test}`, false);
      continue;
    }
    const { digest, ...edges } = row;
    if (rowDigest(edges) !== digest) {
      stale.add(test);
      flag(`row digest mismatch (edited by hand?): ${test}`);
    }
    for (const kind of FILE_EDGE_KINDS) {
      for (const path of row[kind]) {
        if (!(path in manifest.paths)) { stale.add(test); flag(`row ${test} names ${path} (${kind}) with no recorded hash`); }
        else if (movedPaths.has(path)) stale.add(test);
      }
    }
    for (const prefix of row.lists) {
      if (!(prefix in manifest.listings)) { stale.add(test); flag(`row ${test} names ${prefix}/ (lists) with no recorded listing`); }
      else if (movedListings.has(prefix)) stale.add(test);
    }
    for (const prefix of row.content) {
      if (!(prefix in manifest.contents)) { stale.add(test); flag(`row ${test} names ${prefix}/ (content) with no recorded content hash`); }
      else if (movedContents.has(prefix)) stale.add(test);
    }
    for (const path of row.absent) {
      if (!present.has(path)) continue;
      stale.add(test);
      if (!movedAbsent.has(path)) problems.push(`absent path now tracked: ${path}`);
      movedAbsent.add(path);
    }
  }
  const referenced = new Set<string>();
  for (const row of Object.values(manifest.tests)) for (const kind of FILE_EDGE_KINDS) for (const path of row[kind]) referenced.add(path);
  for (const path of Object.keys(manifest.paths)) if (!referenced.has(path)) flag(`hash recorded for a path no row depends on: ${path}`);
  return { ok: problems.length === 0, problems, stale, removed, moved: { paths: movedPaths, listings: movedListings, contents: movedContents, absent: movedAbsent }, structural, unrowed, integrity };
}

export interface ChangedPath {
  path: string;
  /** git name-status letter: A added, D deleted, M modified (renames are expanded to D + A). */
  status: "A" | "D" | "M";
}

interface SelectionReason {
  path: string;
  why: string;
  /** The `repo` or `opaque` marker behind a reason whose path is "*". */
  marker?: string;
}

type Selection =
  | { kind: "full"; reason: string }
  | {
    kind: "selected"; total: number; files: Map<string, SelectionReason[]>; uncoveredAllowed: Array<{ path: string; reason: string }>;
    /** GitLab #3224: what only paths outside this change's own set brought in, when that set was given; `alwaysFull` are the toolchain and CI paths among them (GitLab #3783). */
    notOwn: { tests: string[]; uncovered: string[]; alwaysFull: Array<{ path: string; reason: string }> };
    /** Light-suite test files this diff removes; no test runs for them. */
    removedTests: string[];
    /** GitLab #3782: main-only files that only a `repo` or `opaque` marker selected, so this pull request run leaves them out. */
    mainOnlyLeftOut: string[];
    /** GitLab #3782: files whose only selecting reason was a marker declared as no input of theirs. */
    declaredLeftOut: string[];
    /** GitLab #3782: declared files that run all the same, with the markers their declaration does not name. */
    undeclared: Array<{ test: string; markers: string[] }>;
    /** Why nothing runs, when `files` is empty: only a change with no paths of its own, or whose own paths are all on the reviewed affects-nothing list, selects nothing. */
    empty: string | null;
  };

const NEW_TEST = "a light-suite test with no manifest row: it runs";

/**
 * The selection proper. Pure: every input is explicit so each fail-safe branch is testable.
 * `changed` is everything the tree differs in from the manifest's commit; every row that depends on
 * any of it is selected, because a row whose inputs moved has edges the manifest may no longer
 * describe, and whatever its new edges reach, running it covers. `own` is this change's own paths
 * (GitLab #3224; every changed path when absent): those, and every path added since the manifest's
 * commit, are held to the uncovered-path rule. A path main modified or deleted after the trace that
 * no test depends on forces nothing: it existed at the trace, so any test that read, probed or
 * listed it holds an edge to it, and the change under test leaves it as main has it. An added path
 * is different: a test whose look at it the trace recorded holds an `absent` edge (GitLab #3248) and is
 * selected, whoever else lists the directory. Some looks leave no edge (isAbsentEdge, and the gaps
 * named in ci/gitlab/README.txt), and such a test is not selected when only another test lists the
 * directory. An `absent` edge never counts as covering the path: a path
 * only `absent` edges name is still FULL, because a program the tracer does not enter may have looked
 * for it too, and then no row says so. A toolchain path of this change's own is FULL, because it
 * invalidates the edges themselves; one only main moved after the trace forces nothing by that rule
 * (GitLab #3783, operator ruling 2026-12-26) and is named in the output. Some of those invalidate the
 * edges too, so until main publishes a new manifest the selection rests on edges measured before
 * main's edit; main's own push run runs everything. Only rows of tests the suite still collects select or cover
 * anything (212-R1-1): a path read only by a deleted test is uncovered. `isSuiteTest` says whether a
 * path is a light-suite test file. `affectsNothing` defaults to the reviewed list and is overridable
 * only so the branch stays testable. `mainOnly` is given on a pull request run only (GitLab #3782): for
 * those files a `repo` or `opaque` marker alone selects nothing; every other edge selects as usual.
 * `declared` is given on a pull request run only as well: for each file it names, the listed markers select nothing,
 * and a row carrying any other marker keeps all of them. `suiteUntouched` names ALWAYS_FULL paths whose edit was read and
 * changes nothing of the toolchain (packageJsonSuiteChange, GitLab #3824): each is judged by its edges like any other path.
 */
export function selectTests(
  manifest: Manifest,
  changed: readonly ChangedPath[],
  isSuiteTest: (path: string) => boolean,
  affectsNothing?: readonly PathPolicy[],
  own?: ReadonlySet<string>,
  mainOnly?: ReadonlySet<string>,
  declared?: ReadonlyMap<string, ReadonlySet<string>>,
  suiteUntouched?: ReadonlySet<string>,
): Selection {
  if (changed.length === 0) return { kind: "full", reason: "no changed paths against the base" };
  const isOwn = (path: string): boolean => !own || own.has(path);
  const alwaysFullNotOwn: Array<{ path: string; reason: string }> = [];
  for (const change of changed) {
    const reason = alwaysFullReason(change.path);
    if (!reason || suiteUntouched?.has(change.path)) continue;
    if (isOwn(change.path)) return { kind: "full", reason: `${change.path} changed (${reason})` };
    alwaysFullNotOwn.push({ path: change.path, reason });
  }
  const { files, covered, unmatchable } = dependents(manifest, changed, isSuiteTest);
  if (unmatchable) return { kind: "full", reason: `${unmatchable} holds an absent edge that cannot be matched against the added paths, so nothing shows which of them it looked for` };
  const declaredLeftOut: string[] = [];
  const undeclared: Array<{ test: string; markers: string[] }> = [];
  for (const [test, reasons] of [...files]) {
    const allowed = declared?.get(test);
    if (!allowed) continue;
    const extra = [...new Set(reasons.flatMap((r) => (r.marker !== undefined && !allowed.has(r.marker) ? [r.marker] : [])))].sort();
    if (extra.length > 0) { undeclared.push({ test, markers: extra }); continue; }
    const recorded = reasons.filter((r) => r.marker === undefined);
    if (recorded.length === reasons.length) continue;
    if (recorded.length > 0) files.set(test, recorded);
    else { files.delete(test); declaredLeftOut.push(test); }
  }
  declaredLeftOut.sort();
  undeclared.sort((a, b) => a.test.localeCompare(b.test));
  const markerOnly = [...files].filter(([test, reasons]) => mainOnly?.has(test) && reasons.every((r) => r.path === "*")).map(([test]) => test).sort();
  for (const test of markerOnly) files.delete(test);
  const uncoveredAllowed: Array<{ path: string; reason: string }> = [];
  const uncoveredNotOwn: string[] = [];
  const removedTests: string[] = [];
  for (const change of changed) {
    // The test is gone and runs nowhere; any other test that read its file holds an edge to it from the trace.
    if (change.status === "D" && manifest.tests[change.path] && !isSuiteTest(change.path)) { removedTests.push(change.path); continue; }
    if (change.status !== "D" && isSuiteTest(change.path)) {
      if (!manifest.tests[change.path]) {
        // Its edges are unknown, and nothing needs them: the file itself runs.
        if (change.status !== "A") return { kind: "full", reason: `${change.path} is a light-suite test with no manifest row that this diff does not add (manifest stale)` };
        files.set(change.path, [...(files.get(change.path) ?? []), { path: change.path, why: NEW_TEST }]);
      }
      covered.add(change.path);
      continue;
    }
    if (covered.has(change.path)) continue;
    const allowed = affectsNothingReason(change.path, affectsNothing);
    if (allowed) { uncoveredAllowed.push({ path: change.path, reason: allowed }); continue; }
    if (!isOwn(change.path)) {
      if (change.status !== "A") { uncoveredNotOwn.push(change.path); continue; }
      return { kind: "full", reason: `${change.path} was added since the manifest's commit, though not in this change, and no light-suite test depends on it or lists its directory: a test the trace did not see look for it while it was absent would not be selected` };
    }
    return { kind: "full", reason: `${change.path} ${change.status === "D" ? "was removed and" : "changed and"} no light-suite test depends on it (not on the reviewed affects-nothing list)` };
  }
  let empty: string | null = null;
  if (files.size === 0) {
    // 212-R1-1's class: a selection of nothing exits green, so it must rest on something positive, never on a path merely counted as covered.
    const ownChanged = changed.filter((c) => isOwn(c.path));
    const unaccounted = ownChanged.find((c) => !uncoveredAllowed.some((a) => a.path === c.path));
    if (unaccounted) return { kind: "full", reason: `nothing selected, and ${unaccounted.path} of this change is not on the reviewed affects-nothing list, so nothing shows that no test depends on it` };
    empty = ownChanged.length === 0
      ? "this change has no path of its own that differs from the manifest's commit; what differs, main changed after the trace, and no light-suite test depends on it"
      : "every path of this change is on the reviewed affects-nothing list";
  }
  const notOwnTests = own ? [...files].filter(([, reasons]) => reasons.every((r) => r.path !== "*" && !own.has(r.path))).map(([test]) => test).sort() : [];
  const total = Object.keys(manifest.tests).filter(isSuiteTest).length + [...files.keys()].filter((test) => !manifest.tests[test]).length;
  return { kind: "selected", total, files, uncoveredAllowed, notOwn: { tests: notOwnTests, uncovered: uncoveredNotOwn, alwaysFull: alwaysFullNotOwn }, removedTests, mainOnlyLeftOut: markerOnly, declaredLeftOut, undeclared, empty };
}

const LOADED_CODE = /\.[cm]?[jt]sx?$/;

/**
 * GitLab #3782: which main-only files a pull request run whose selection is FULL leaves out. `changed` is
 * what `selectTests` was given and `own` the pull request's own paths. A file is left out only when its row
 * shows no input among `own`; it runs when it has no row, when an absent edge has no readable match, when
 * code it loads differs from the manifest's commit, because what it reads now is then not recorded, and
 * when `own` holds an ALWAYS_FULL path, because a missing edge then shows nothing (420-R1-1).
 */
export function mainOnlyLeftOut(
  manifest: Manifest,
  changed: readonly ChangedPath[],
  isSuiteTest: (path: string) => boolean,
  own: ReadonlySet<string>,
  mainOnly: ReadonlySet<string>,
): { leftOut: string[]; runs: Array<{ test: string; why: string }> } {
  const { files, unmatchable } = dependents(manifest, changed, isSuiteTest);
  const invalidating = [...own].sort().flatMap((path) => { const reason = alwaysFullReason(path); return reason ? [{ path, reason }] : []; })[0];
  const leftOut: string[] = [];
  const runs: Array<{ test: string; why: string }> = [];
  for (const test of [...mainOnly].filter(isSuiteTest).sort()) {
    if (invalidating) { runs.push({ test, why: `this change touches ${invalidating.path} (${invalidating.reason}), so a missing edge does not show this file is unaffected` }); continue; }
    const row = manifest.tests[test];
    if (!row) { runs.push({ test, why: "it has no manifest row, so its inputs are not known" }); continue; }
    if (unmatchable) { runs.push({ test, why: "an absent edge in the manifest has no readable match, so added inputs are not known" }); continue; }
    const input = files.get(test)?.find((reason) => own.has(reason.path));
    if (input) { runs.push({ test, why: `this change touches ${input.path} (${input.why})` }); continue; }
    const loaded = new Set([...row.imports, ...row.children]);
    const moved = changed.find((change) => loaded.has(change.path) && LOADED_CODE.test(change.path));
    if (moved) { runs.push({ test, why: `code it loads, ${moved.path}, differs from the manifest's commit, so what it reads now is not recorded` }); continue; }
    leftOut.push(test);
  }
  return { leftOut, runs };
}

const LEFT_OUT = "test selection: left out on this pull request run:";

export function formatMainOnly({ leftOut, runs }: ReturnType<typeof mainOnlyLeftOut>): string[] {
  return [
    ...leftOut.map((test) => `${LEFT_OUT} ${test} (main-only list, GitLab #3782: the manifest records no input of it among this change's own paths; it runs on main after the merge)`),
    ...runs.map(({ test, why }) => `test selection: main-only file runs: ${test} (${why})`),
  ];
}

/** GitLab #3782: the one kind of run that leaves main-only files out. Every other run, local ones included, runs them. */
export function isPullRequestRun(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env)): boolean {
  return github ? github.event === "pull_request" : env.CI_PIPELINE_SOURCE === "merge_request_event";
}

/**
 * The light-suite files whose measured inputs include `path`, with why (GitLab #2375): the same edges
 * the selection reads, without its always-FULL rules, so an executor can run exactly the readers of a
 * toolchain file such as package.json one at a time instead of the whole suite. A path the trace
 * never saw is a new file, so the tests that list its directory read it too; so do they when `removed`
 * says the path no longer exists (GitLab #3330). `everyChange` is false to leave out the rows that
 * depend on every change (`repo` and `opaque` markers).
 */
export function testReaders(manifest: Manifest, path: string, everyChange = true, removed = false): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const status = removed ? "D" : Object.hasOwn(manifest.paths, path) ? "M" : "A";
  for (const [test, reasons] of dependents(manifest, [{ path, status }]).files) {
    const kept = reasons.filter((reason) => everyChange || reason.path !== "*");
    if (kept.length > 0) out.set(test, kept.map((reason) => reason.why));
  }
  return out;
}

/** `collected` keeps only the rows that may select or cover: the selection passes the suite's own test, so a deleted test's row does neither. */
function dependents(manifest: Manifest, changed: readonly ChangedPath[], collected: (test: string) => boolean = () => true): { files: Map<string, SelectionReason[]>; covered: Set<string>; unmatchable: string | null } {
  const files = new Map<string, SelectionReason[]>();
  const covered = new Set<string>();
  /** A test whose row holds such an edge; the edge's own text stays out of the log. */
  let unmatchable: string | null = null;
  const add = (test: string, path: string, why: string, marker?: string): void => {
    const reasons = files.get(test) ?? [];
    reasons.push({ path, why, marker });
    files.set(test, reasons);
  };
  for (const [test, row] of Object.entries(manifest.tests)) {
    if (!collected(test)) continue;
    for (const kind of FILE_EDGE_KINDS) {
      const edges = new Set(row[kind]);
      for (const change of changed) {
        if (!edges.has(change.path)) continue;
        covered.add(change.path);
        add(test, change.path, change.path === test ? "the test file itself" : kind === "imports" ? "import" : kind === "reads" ? "read at runtime" : "read by a child process");
      }
    }
    for (const prefix of row.lists) {
      for (const change of changed) {
        if (change.status === "M" || !isUnder(change.path, prefix)) continue;
        if (prefix !== "") covered.add(change.path);
        add(test, change.path, `${change.status === "A" ? "added" : "removed"} under listed ${prefix === "" ? "<repo root>" : prefix}/`);
      }
    }
    for (const prefix of row.content) {
      for (const change of changed) {
        if (!isUnder(change.path, prefix)) continue;
        if (prefix !== "") covered.add(change.path);
        add(test, change.path, `under content-dependent ${prefix === "" ? "<repo root>" : prefix}/`);
      }
    }
    for (const edge of row.absent) {
      for (const change of changed) {
        if (change.status !== "A") continue;
        const meets = meetsAbsent(change.path, edge);
        if (meets === null) { unmatchable = test; add(test, change.path, "added, and the test's row holds an absent edge that cannot be matched"); break; }
        if (meets) add(test, change.path, `added where the test looked for ${edge}`);
      }
    }
    for (const marker of row.repo) add(test, "*", `runs \`${marker}\` in the repo (every change)`, marker);
    for (const marker of row.opaque) add(test, "*", `spawns ${marker}, an untraced reader (every change)`, marker);
  }
  return { files, covered, unmatchable };
}

/**
 * Where the base to diff against comes from, or why the run is full before any diff is read. On GitHub
 * (GitLab #2722) the run's event payload stands in for GitLab's CI_ variables: a pull request's base, and
 * for a run of another branch its merge base with the default branch (`mergeBase`, git in the caller).
 */
export function selectionBase(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env), mergeBase: (ref: string) => string | null = () => null): { base: string } | { full: string } {
  if (env.HARVEY_TEST_SELECTION === "full") return { full: "HARVEY_TEST_SELECTION=full" };
  if (env.CI_PIPELINE_SOURCE === "schedule" || github?.event === "schedule") return { full: "scheduled pipeline" };
  const main = defaultBranchRun(env, github);
  if (main) return { full: `pipeline on the default branch ${main}` };
  // GitLab #3296: a rerun fetches whatever manifest main has published since, so it can select far less than the
  // attempt it repeats, and pass without the full suite a killed attempt was running ever finishing on that head.
  const attempt = github ? (env.GITHUB_RUN_ATTEMPT ?? "1") : "1";
  if (attempt !== "1") return { full: `attempt ${attempt} of a GitHub run: an earlier attempt may have selected more than this one would, so a rerun runs everything` };
  if (env.HARVEY_TEST_SELECTION_BASE) return { base: env.HARVEY_TEST_SELECTION_BASE };
  if (env.CI_PIPELINE_SOURCE === "merge_request_event" && env.CI_MERGE_REQUEST_DIFF_BASE_SHA) return { base: env.CI_MERGE_REQUEST_DIFF_BASE_SHA };
  if (github?.pullRequestBase) return { base: github.pullRequestBase };
  const branch = githubBranchBase(github, mergeBase);
  if (branch) return "base" in branch ? { base: branch.base } : { full: `no selection base (${branch.none})` };
  if (github) return { full: `no selection base (a GitHub ${github.event} run with no pull-request base in its event payload)` };
  return { full: "no selection base (not a merge-request or pull-request run and HARVEY_TEST_SELECTION_BASE unset)" };
}

/** GitLab #2722: on GitHub only a push or manual run of the default branch publishes; ci.yml's upload step runs on exactly those. */
function githubPublishes(github: GithubRun | null): github is GithubRun & { defaultBranch: string } {
  return github !== null && github.onDefaultBranch && github.defaultBranch !== null && (github.event === "push" || github.event === "workflow_dispatch");
}

/** The registry version selecting runs read; only a pipeline on the default branch may publish it. */
export const PUBLISHED_VERSION = "main";

/**
 * The version a run may publish to. `main` is what every selecting run trusts, so only a pipeline on
 * the default branch (a push or a schedule there) may write it; any other version (a probe named by
 * HARVEY_TEST_DEPS_PACKAGE_VERSION) may be written from anywhere a credential allows.
 */
export function publishVersion(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env)): { version: string } | { reason: string } {
  const version = env.HARVEY_TEST_DEPS_PACKAGE_VERSION ?? PUBLISHED_VERSION;
  if (github) {
    // A GitHub artifact has no version to probe under: what a selecting run downloads is whatever the newest trusted main run uploaded.
    if (version !== PUBLISHED_VERSION) return { reason: `refusing to publish test-deps-manifest/${version} on GitHub: HARVEY_TEST_DEPS_PACKAGE_VERSION names a GitLab registry probe, and GitHub keeps only main's manifest` };
    if (!githubPublishes(github)) return { reason: `refusing to publish test-deps-manifest/${PUBLISHED_VERSION} from a GitHub ${github.event} run${github.otherBranch ? ` of branch ${github.otherBranch}` : ""}: only a push or manual run of the default branch publishes it` };
    return { version };
  }
  if (version === PUBLISHED_VERSION && !(env.CI_COMMIT_BRANCH && env.CI_COMMIT_BRANCH === env.CI_DEFAULT_BRANCH)) {
    return { reason: `refusing to publish test-deps-manifest/${PUBLISHED_VERSION} from ${env.CI_COMMIT_BRANCH ? `branch ${env.CI_COMMIT_BRANCH}` : env.CI ? "a pipeline with no branch" : "outside CI"}: only a pipeline on the default branch publishes that version` };
  }
  return { version };
}

/**
 * Why a run whose selection is FULL also traces the suite and writes the manifest: main and the
 * weekly light schedule publish it to the package registry for every selecting run to fetch (#1688),
 * a GitHub push or manual run of the default branch stages it for the workflow to upload as an
 * artifact (GitLab #2722), and HARVEY_TEST_DEPS_TRACE=1 asks for the same from any run. Null means a
 * plain full run.
 */
export function publishReason(env: NodeJS.ProcessEnv, github: GithubRun | null = githubRun(env)): string | null {
  if (env.HARVEY_TEST_DEPS_TRACE === "1") return "HARVEY_TEST_DEPS_TRACE=1";
  if (env.CI_PIPELINE_SOURCE === "schedule") return "scheduled pipeline";
  if (env.CI_COMMIT_BRANCH && env.CI_DEFAULT_BRANCH && env.CI_COMMIT_BRANCH === env.CI_DEFAULT_BRANCH) return `pipeline on the default branch ${env.CI_DEFAULT_BRANCH}`;
  if (githubPublishes(github)) return `GitHub ${github.event} run of the default branch ${github.defaultBranch}`;
  return null;
}

/** One entry of GitLab's `GET /projects/:id/packages/:package_id/package_files`, as far as provenance reads it. */
export interface PackageFileRecord {
  file_name?: string;
  file_sha256?: string | null;
  pipelines?: Array<{ id?: number; ref?: string; sha?: string }> | null;
}

/**
 * GitLab #2647: which pipeline published the exact bytes a selecting run downloaded, if that pipeline
 * may be trusted. Any job token of the project can PUT to the generic package (no protection rule, and
 * merge-request pipelines run as the same owner as main's), and publishVersion runs from the
 * publishing tree, so the publisher's own refusal binds nothing. What the publisher does not choose is
 * the pipeline GitLab records against the file it stored. The download is trusted only when a file
 * with its SHA-256 was recorded against a pipeline on the default branch at the commit the manifest
 * claims to describe; the caller then asks GitLab whether that commit is on the default branch, which
 * a tag of the same name would not satisfy.
 */
export function trustedPublication(files: readonly PackageFileRecord[], fileName: string, bodySha256: string, commit: string, defaultBranch: string): { pipeline: number } | { reason: string } {
  const same = files.filter((file) => file.file_name === fileName && file.file_sha256 === bodySha256);
  if (same.length === 0) return { reason: `no ${fileName} with SHA-256 ${bodySha256} is listed in the package, so its publisher is unknown` };
  for (const file of same) {
    const pipeline = (file.pipelines ?? []).find((p) => p.ref === defaultBranch && p.sha === commit && typeof p.id === "number");
    if (pipeline) return { pipeline: pipeline.id! };
  }
  const seen = same.flatMap((file) => (file.pipelines ?? []).map((p) => `pipeline ${String(p.id)} on ${String(p.ref)} at ${String(p.sha)}`));
  return { reason: `the file with SHA-256 ${bodySha256} was published by ${seen.length > 0 ? seen.join(", ") : "no recorded pipeline"}, not by a pipeline on ${defaultBranch} at the manifest's commit ${commit}` };
}

/** The workflow whose default-branch runs publish the manifest on GitHub, and the events that run it there (GitLab #2722). */
const GITHUB_PUBLISHING_WORKFLOW = ".github/workflows/ci.yml";
const GITHUB_PUBLISHING_EVENTS: readonly string[] = ["push", "workflow_dispatch"];

/** One entry of GitHub's `GET /repos/{owner}/{repo}/actions/artifacts`, as far as provenance reads it. */
export interface GithubArtifactRecord {
  id?: unknown;
  name?: unknown;
  expired?: unknown;
  digest?: unknown;
  created_at?: unknown;
  archive_download_url?: unknown;
  workflow_run?: { id?: unknown; repository_id?: unknown; head_repository_id?: unknown; head_branch?: unknown; head_sha?: unknown } | null;
}

/** GitHub's `GET /repos/{owner}/{repo}/actions/runs/{run_id}`, as far as provenance reads it. */
export interface GithubRunRecord {
  id?: unknown;
  path?: unknown;
  event?: unknown;
  head_branch?: unknown;
  head_sha?: unknown;
  repository?: { id?: unknown } | null;
  head_repository?: { id?: unknown } | null;
}

/**
 * GitLab #2722: which artifact a selecting run downloads. Every workflow run can upload an artifact of
 * any name, a pull request's run included (with the pull request's own copy of the workflow), and a fork's
 * pull request may come from a branch the fork calls main. So only an unexpired artifact of that name whose
 * run is this repository's own, on the default branch, is a candidate, newest run first; whether it may be
 * trusted is then trustedGithubPublication's question.
 *
 * GitLab #3888: runs of main overlap, so upload time does not follow commit order, and the run id decides.
 * MEASURED 2026-12-28: run id order matched main's first-parent history over all 427 runs of the workflow
 * on main. GitHub documents no such order; a run id out of push order would pick the older manifest.
 */
export function githubManifestCandidate(artifacts: readonly GithubArtifactRecord[], name: string, repositoryId: number, defaultBranch: string): GithubArtifactRecord | null {
  const candidates = artifacts.filter((artifact) => artifact.name === name && artifact.expired !== true && typeof artifact.id === "number" && typeof artifact.archive_download_url === "string"
    && artifact.workflow_run?.repository_id === repositoryId && artifact.workflow_run.head_repository_id === repositoryId
    && artifact.workflow_run.head_branch === defaultBranch && typeof artifact.workflow_run.id === "number");
  candidates.sort((a, b) => (b.workflow_run!.id as number) - (a.workflow_run!.id as number)
    || String(b.created_at ?? "").localeCompare(String(a.created_at ?? "")) || (b.id as number) - (a.id as number));
  return candidates[0] ?? null;
}

/**
 * GitLab #2722, the rule of GitLab #2647 restated for GitHub: the downloaded bytes are trusted only when
 * GitHub's recorded digest of the artifact is their SHA-256, and the run GitHub says uploaded it is a push
 * or manual run of GITHUB_PUBLISHING_WORKFLOW in this repository (not a fork) on the default branch, at the
 * commit the manifest claims to describe. The caller then asks GitHub whether that commit is on the
 * default branch, which a tag or a deleted branch of the same name would not satisfy.
 */
export function trustedGithubPublication(artifact: GithubArtifactRecord, run: GithubRunRecord, bodySha256: string, commit: string, repositoryId: number, defaultBranch: string): { run: number } | { reason: string } {
  if (artifact.digest !== `sha256:${bodySha256}`) return { reason: `the downloaded bytes have SHA-256 ${bodySha256}, but GitHub records ${typeof artifact.digest === "string" ? `digest ${artifact.digest}` : "no digest"} for artifact ${String(artifact.id)}, so what was downloaded is not shown to be what was uploaded` };
  const seen = `run ${String(run.id)} (${String(run.event)} of ${String(run.path)} on ${String(run.head_branch)} at ${String(run.head_sha)}, repository ${String(run.repository?.id)}, head repository ${String(run.head_repository?.id)})`;
  const problems: string[] = [];
  if (run.id !== artifact.workflow_run?.id) problems.push(`it is not the run the artifact names (${String(artifact.workflow_run?.id)})`);
  if (run.repository?.id !== repositoryId || run.head_repository?.id !== repositoryId) problems.push(`it is not a run of this repository's own code (${repositoryId})`);
  if (run.path !== GITHUB_PUBLISHING_WORKFLOW) problems.push(`it is not a run of ${GITHUB_PUBLISHING_WORKFLOW}`);
  if (typeof run.event !== "string" || !GITHUB_PUBLISHING_EVENTS.includes(run.event)) problems.push(`its event is not ${GITHUB_PUBLISHING_EVENTS.join(" or ")}`);
  if (run.head_branch !== defaultBranch) problems.push(`it is not on ${defaultBranch}`);
  if (run.head_sha !== commit) problems.push(`it is not at the manifest's commit ${commit}`);
  if (problems.length > 0) return { reason: `artifact ${String(artifact.id)} was uploaded by ${seen}: ${problems.join("; ")}` };
  return { run: run.id as number };
}

/**
 * Measured properties a publishable manifest of THIS repository must have (GitLab #1603 criterion
 * 4, kept at the point of production now that no committed copy exists for a test to read): the
 * #1105 readers of the CI configuration carry that edge, some test reads a src/ file as data and
 * some child reads a file its parent did not, every row imports its own file, and every path a row
 * names has a receipt. A trace that loses any of these is not published; selecting runs then fall
 * back to the full suite instead of selecting from a manifest with a known hole.
 */
export function manifestControls(manifest: Manifest): string[] {
  const problems: string[] = [];
  for (const test of ["src/scored-gates.test.ts", "src/ci-liveness.test.ts"]) {
    const row = manifest.tests[test];
    if (!row) { problems.push(`control (a): no row for ${test}`); continue; }
    if (![...row.reads, ...row.children].includes(".gitlab-ci.yml")) problems.push(`control (a): ${test} no longer reads .gitlab-ci.yml`);
  }
  let childOnly = false;
  let dataRead = false;
  for (const [test, row] of Object.entries(manifest.tests)) {
    if (!row.imports.includes(test)) problems.push(`row ${test} does not import its own file`);
    const inProcess = new Set([...row.imports, ...row.reads]);
    if (row.children.some((path) => !inProcess.has(path))) childOnly = true;
    if (row.reads.some((path) => path.startsWith("src/") && !row.imports.includes(path) && !path.endsWith(".test.ts"))) dataRead = true;
    for (const kind of FILE_EDGE_KINDS) for (const path of row[kind]) if (!(path in manifest.paths)) problems.push(`row ${test} names ${path} (${kind}) with no receipt`);
    for (const prefix of row.lists) if (!(prefix in manifest.listings)) problems.push(`row ${test} names ${prefix}/ (lists) with no receipt`);
    for (const prefix of row.content) if (!(prefix in manifest.contents)) problems.push(`row ${test} names ${prefix}/ (content) with no receipt`);
  }
  if (!childOnly) problems.push("control (b): no row has a child-process read its parent did not make");
  if (!dataRead) problems.push("control (c): no row reads a src/ file as data without importing it");
  return problems;
}

/** Parse `git diff --name-status --no-renames` output. Unknown letters are reported as modified. */
export function parseNameStatus(text: string): ChangedPath[] {
  const out: ChangedPath[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const tab = line.indexOf("\t");
    if (tab < 0) continue;
    const letter = line.slice(0, tab).trim()[0];
    const path = line.slice(tab + 1); // not trimmed: `package.json ` is another file, and would be judged as package.json
    out.push({ path, status: letter === "A" ? "A" : letter === "D" ? "D" : "M" });
  }
  return out;
}

export function formatSelection(selection: Selection, base: string, changedCount: number): string {
  if (selection.kind === "full") return `test selection: FULL: ${selection.reason}`;
  const lines = [`test selection: ${selection.files.size} of ${selection.total} light-suite files (base ${base}, ${changedCount} changed paths)`];
  for (const test of [...selection.files.keys()].sort()) {
    const reasons = selection.files.get(test)!;
    const shown = reasons.slice(0, 4).map((r) => (r.path === "*" ? r.why : `${r.path} (${r.why})`));
    if (reasons.length > 4) shown.push(`+${reasons.length - 4} more`);
    lines.push(`  ${test} <- ${shown.join("; ")}`);
  }
  for (const test of selection.mainOnlyLeftOut) lines.push(`${LEFT_OUT} ${test} (main-only list, GitLab #3782: only a repo or untraced-reader marker selects it here; it runs on main after the merge)`);
  for (const test of selection.declaredLeftOut) lines.push(`${LEFT_OUT} ${test} (declared inputs, GitLab #3782: only a marker reviewed as no input of this file selects it here, and no recorded input of it changed)`);
  for (const { test, markers } of selection.undeclared) lines.push(`test selection: declared file runs: ${test} (its row carries ${markers.map((m) => `\`${m}\``).join(", ")}, which its declaration in src/test-selection-policy.ts does not name)`);
  for (const { path, reason } of selection.uncoveredAllowed) lines.push(`  (no test depends on ${path}: ${reason})`);
  if (selection.removedTests.length > 0) lines.push(`test selection: ${selection.removedTests.length} light-suite test file(s) this diff removes do not run: ${selection.removedTests.join(", ")}`);
  if (selection.empty) lines.push(`test selection: nothing selected: ${selection.empty}`);
  const { tests, uncovered, alwaysFull } = selection.notOwn;
  for (const { path, reason } of alwaysFull) lines.push(`test selection: ${path} changed since the manifest's commit but not in this change, so it does not force the full suite (${reason})`);
  if (tests.length > 0) lines.push(`test selection: ${tests.length} of these only through paths changed since the manifest's commit but not in this change: their rows' inputs moved, so their edges are not known on this tree and they run`);
  if (uncovered.length > 0) lines.push(`test selection: no test depends on ${uncovered.length} path(s) changed since the manifest's commit but not in this change, which therefore force nothing: ${uncovered.slice(0, 5).join(", ")}${uncovered.length > 5 ? `, +${uncovered.length - 5} more` : ""}`);
  return lines.join("\n");
}
