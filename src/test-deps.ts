// Light-suite test selection from a measured dependency manifest (GitLab #1603).
//
// A test runs when anything it was MEASURED to depend on changed. The measurement is a trace of the
// suite (tools/test-deps-trace.mjs) that records, per test file, the modules it and its child
// processes loaded, the repo files they read, the directories they listed, and the git commands they
// ran. src/cli/test-deps.ts turns that trace into src/test-deps-manifest.json and consumes it.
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
// manifest is missing or stale, a changed path is covered by no measured edge and no reviewed
// policy, the change touches the toolchain or CI (src/test-selection-policy.ts), the pipeline is
// on the default branch or a schedule, or there is no base to diff against.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readlinkSync } from "node:fs";
import { join } from "node:path";
import { affectsNothingReason, alwaysFullReason, isUntracedNonReader, type PathPolicy } from "./test-selection-policy.js";

export const MANIFEST_PATH = "src/test-deps-manifest.json";
/** 2 (2026-10-29): rows keep read edges for the unreceipted artifacts (`UNRECEIPTED`); a version-1 manifest predates that and is regenerated in full. */
const MANIFEST_VERSION = 2;

/**
 * Generated artifacts whose READ EDGES are recorded but which carry no RECEIPT (no content hash,
 * and no part in a directory's names-or-contents hash). The manifest, because a row that read it
 * would otherwise go stale on every regeneration. The environment census inventory, because it
 * fingerprints this manifest (MEASURED 2026-10-29: regenerating it after the manifest commit left
 * `--check` with `dependency changed: src/environment-dependency-inventory.json`), so hashing it
 * would make "manifest -> commit -> census -> commit" a cycle neither side could close. The edge
 * stays: a change to either file still selects every test that reads it (MR !97's verifier
 * measured the miss when the edge was dropped: an inventory edit ran 28 files without
 * src/environment-dependency-census.test.ts, which then failed 1 of 15).
 */
const UNRECEIPTED: ReadonlySet<string> = new Set([MANIFEST_PATH, "src/environment-dependency-inventory.json"]);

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
const EDGE_KINDS = [...FILE_EDGE_KINDS, ...PREFIX_EDGE_KINDS, ...MARKER_EDGE_KINDS] as const;
type EdgeKind = (typeof EDGE_KINDS)[number];

type TestEdges = Record<EdgeKind, string[]>;
export interface TestRow extends TestEdges {
  digest: string;
}

export interface Manifest {
  version: number;
  generator: string;
  /** Every file some row depends on, with its content hash. */
  paths: Record<string, string>;
  /** Every `lists` prefix, hashed over the tracked NAMES under it. */
  listings: Record<string, string>;
  /** Every `content` prefix, hashed over the tracked names AND contents under it. */
  contents: Record<string, string>;
  tests: Record<string, TestRow>;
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

/** Tracked paths under `prefix`, never including the unreceipted artifacts (writing them must not stale any receipt). */
function under(prefix: string, universe: ReadonlySet<string>): string[] {
  return [...universe].filter((path) => !UNRECEIPTED.has(path) && isUnder(path, prefix)).sort();
}

/** Hash of the tracked names under `prefix`: changes when a file is added, removed or renamed there. */
export function listingSha(prefix: string, universe: ReadonlySet<string>): string {
  return sha256(under(prefix, universe).join("\n"));
}

/** Hash of the tracked names and contents under `prefix`: changes when anything there changes. */
export function contentSha(prefix: string, root: string, universe: ReadonlySet<string>): string {
  return sha256(under(prefix, universe).map((path) => `${path}\0${fileSha(root, path) ?? "absent"}`).join("\n"));
}

function hasTrackedDescendant(prefix: string, universe: ReadonlySet<string>): boolean {
  if (prefix === "") return universe.size > 0;
  for (const path of universe) if (path.startsWith(`${prefix}/`)) return true;
  return false;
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
  return { imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [] };
}

/** Digest over the edge arrays alone, so a row with an edge removed by hand no longer matches. */
export function rowDigest(edges: TestEdges): string {
  return sha256(JSON.stringify(EDGE_KINDS.map((kind) => [kind, [...edges[kind]].sort()])));
}

/**
 * Turn raw trace records into per-test edge rows against the git universe (tracked plus unignored
 * paths). Paths outside the universe are dropped: a probe of an absent file, a scratch output, a
 * path under an ignored directory. Directory records become listing edges when the directory holds
 * tracked files. The test file itself is always an import of its own row.
 */
export function classifyTrace(records: Iterable<TraceRecord>, universe: ReadonlySet<string>, tests: Iterable<string>): Record<string, TestRow> {
  const edges = new Map<string, Record<EdgeKind, Set<string>>>();
  const rowFor = (test: string): Record<EdgeKind, Set<string>> => {
    let row = edges.get(test);
    if (!row) {
      row = { imports: new Set(), reads: new Set(), children: new Set(), lists: new Set(), content: new Set(), repo: new Set(), opaque: new Set() };
      edges.set(test, row);
    }
    return row;
  };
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
        else if (record.kind !== "probe" && hasTrackedDescendant(path, universe)) row.lists.add(path);
        break;
      case "list":
        if (universe.has(path)) row[fileKind].add(path);
        else if (hasTrackedDescendant(path, universe)) row.lists.add(path);
        break;
      case "content":
        if (universe.has(path)) row[fileKind].add(path);
        else if (hasTrackedDescendant(path, universe)) row.content.add(path);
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

/** Assemble a manifest: rows coarsened, every file edge hashed from the tree, every prefix hashed from the universe. */
export function buildManifest(rows: Record<string, TestRow>, root: string, universe: ReadonlySet<string>, generator: string): Manifest {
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
    if (UNRECEIPTED.has(path)) continue;
    const sha = fileSha(root, path);
    if (sha === null) throw new Error(`test-deps: traced dependency ${path} is not a readable file`);
    paths[path] = sha;
  }
  for (const prefix of [...listed].sort()) listings[prefix] = listingSha(prefix, universe);
  for (const prefix of [...contentful].sort()) contents[prefix] = contentSha(prefix, root, universe);
  return { version: MANIFEST_VERSION, generator, paths, listings, contents, tests };
}

export function manifestJson(manifest: Manifest): string {
  return `${JSON.stringify(manifest, null, 1)}\n`;
}

export function parseManifest(text: string): Manifest {
  const value = JSON.parse(text) as unknown;
  if (!value || typeof value !== "object") throw new Error("test-deps manifest is not an object");
  const manifest = value as Partial<Manifest>;
  if (manifest.version !== MANIFEST_VERSION) throw new Error(`test-deps manifest version ${String(manifest.version)} is not ${MANIFEST_VERSION}`);
  for (const key of ["paths", "listings", "contents", "tests"] as const) {
    if (!manifest[key] || typeof manifest[key] !== "object") throw new Error(`test-deps manifest has no ${key} object`);
  }
  for (const [test, row] of Object.entries(manifest.tests!)) {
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
  moved: { paths: Set<string>; listings: Set<string>; contents: Set<string> };
  /** Problems that are not a moved receipt: missing or extra rows, digests, dangling references. */
  structural: string[];
}

/**
 * Whether every stale receipt is accounted for by the change set being selected against. A row is
 * stale only through its own dependencies, and a dependency in the change set selects every row
 * that names it, so staleness explained this way leaves no stale-but-unselected row. Anything
 * structural, or a receipt that moved for a path outside the change set, is not explained.
 */
export function staleExplained(check: ManifestCheck, changed: readonly ChangedPath[]): boolean {
  if (check.structural.length > 0) return false;
  const paths = new Set(changed.map((c) => c.path));
  for (const path of check.moved.paths) if (!paths.has(path)) return false;
  for (const prefix of check.moved.listings) if (!changed.some((c) => c.status !== "M" && isUnder(c.path, prefix))) return false;
  for (const prefix of check.moved.contents) if (!changed.some((c) => isUnder(c.path, prefix))) return false;
  return true;
}

/**
 * Recompute every receipt from the tree and compare. Never rewrites anything. `suite` is what the
 * ordinary vitest config collects today (`vitest list --filesOnly`), so a new test file with no row
 * is stale and a row for a deleted test is removed.
 */
export function checkManifest(manifest: Manifest, root: string, universe: ReadonlySet<string>, suite: readonly string[]): ManifestCheck {
  const problems: string[] = [];
  const structural: string[] = [];
  const flag = (problem: string): void => { structural.push(problem); problems.push(problem); };
  const stale = new Set<string>();
  const removed = new Set<string>();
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
  const suiteSet = new Set(suite);
  for (const test of suite) {
    if (!manifest.tests[test]) {
      stale.add(test);
      flag(`test without a manifest row: ${test}`);
    }
  }
  for (const [test, row] of Object.entries(manifest.tests)) {
    if (!suiteSet.has(test)) {
      removed.add(test);
      flag(`manifest row for a test the suite does not collect: ${test}`);
      continue;
    }
    const { digest, ...edges } = row;
    if (rowDigest(edges) !== digest) {
      stale.add(test);
      flag(`row digest mismatch (edited by hand?): ${test}`);
    }
    for (const kind of FILE_EDGE_KINDS) {
      for (const path of row[kind]) {
        if (UNRECEIPTED.has(path)) continue;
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
  }
  const referenced = new Set<string>();
  for (const row of Object.values(manifest.tests)) for (const kind of FILE_EDGE_KINDS) for (const path of row[kind]) referenced.add(path);
  for (const path of Object.keys(manifest.paths)) if (!referenced.has(path)) flag(`hash recorded for a path no row depends on: ${path}`);
  return { ok: problems.length === 0, problems, stale, removed, moved: { paths: movedPaths, listings: movedListings, contents: movedContents }, structural };
}

export interface ChangedPath {
  path: string;
  /** git name-status letter: A added, D deleted, M modified (renames are expanded to D + A). */
  status: "A" | "D" | "M";
}

interface SelectionReason {
  path: string;
  why: string;
}

type Selection =
  | { kind: "full"; reason: string }
  | { kind: "selected"; total: number; files: Map<string, SelectionReason[]>; uncoveredAllowed: Array<{ path: string; reason: string }> };

/**
 * The selection proper. Pure: every input is explicit so each fail-safe branch is testable.
 * `isSuiteTest` says whether a changed path is itself a light-suite test file. `affectsNothing`
 * defaults to the reviewed list and is overridable only so the branch stays testable.
 */
export function selectTests(
  manifest: Manifest,
  changed: readonly ChangedPath[],
  isSuiteTest: (path: string) => boolean,
  affectsNothing?: readonly PathPolicy[],
): Selection {
  if (changed.length === 0) return { kind: "full", reason: "no changed paths against the base" };
  for (const change of changed) {
    const reason = alwaysFullReason(change.path);
    if (reason) return { kind: "full", reason: `${change.path} changed (${reason})` };
  }
  const files = new Map<string, SelectionReason[]>();
  const covered = new Set<string>();
  const add = (test: string, path: string, why: string): void => {
    const reasons = files.get(test) ?? [];
    reasons.push({ path, why });
    files.set(test, reasons);
  };
  for (const [test, row] of Object.entries(manifest.tests)) {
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
    for (const marker of row.repo) add(test, "*", `runs \`${marker}\` in the repo (every change)`);
    for (const marker of row.opaque) add(test, "*", `spawns ${marker}, an untraced reader (every change)`);
  }
  const uncoveredAllowed: Array<{ path: string; reason: string }> = [];
  for (const change of changed) {
    if (change.status !== "D" && isSuiteTest(change.path)) {
      if (!manifest.tests[change.path]) return { kind: "full", reason: `${change.path} is a light-suite test with no manifest row (manifest stale)` };
      covered.add(change.path);
      continue;
    }
    if (covered.has(change.path)) continue;
    const allowed = affectsNothingReason(change.path, affectsNothing);
    if (allowed) { uncoveredAllowed.push({ path: change.path, reason: allowed }); continue; }
    return { kind: "full", reason: `${change.path} ${change.status === "D" ? "was removed and" : "changed and"} no light-suite test depends on it (not on the reviewed affects-nothing list)` };
  }
  return { kind: "selected", total: Object.keys(manifest.tests).length, files, uncoveredAllowed };
}

/** Where the base to diff against comes from, or why the run is full before any diff is read. */
export function selectionBase(env: NodeJS.ProcessEnv): { base: string } | { full: string } {
  if (env.HARVEY_TEST_SELECTION === "full") return { full: "HARVEY_TEST_SELECTION=full" };
  if (env.CI_PIPELINE_SOURCE === "schedule") return { full: "scheduled pipeline" };
  if (env.CI_COMMIT_BRANCH && env.CI_DEFAULT_BRANCH && env.CI_COMMIT_BRANCH === env.CI_DEFAULT_BRANCH) return { full: `pipeline on the default branch ${env.CI_DEFAULT_BRANCH}` };
  if (env.HARVEY_TEST_SELECTION_BASE) return { base: env.HARVEY_TEST_SELECTION_BASE };
  if (env.CI_PIPELINE_SOURCE === "merge_request_event" && env.CI_MERGE_REQUEST_DIFF_BASE_SHA) return { base: env.CI_MERGE_REQUEST_DIFF_BASE_SHA };
  return { full: "no selection base (not a merge-request pipeline and HARVEY_TEST_SELECTION_BASE unset)" };
}

/** Parse `git diff --name-status --no-renames` output. Unknown letters are reported as modified. */
export function parseNameStatus(text: string): ChangedPath[] {
  const out: ChangedPath[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const tab = line.indexOf("\t");
    if (tab < 0) continue;
    const letter = line.slice(0, tab).trim()[0];
    const path = line.slice(tab + 1).trim();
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
  for (const { path, reason } of selection.uncoveredAllowed) lines.push(`  (no test depends on ${path}: ${reason})`);
  return lines.join("\n");
}
