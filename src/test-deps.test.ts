import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildManifest, checkManifest, classifyTrace, coarsen, contentSha, directoryCounts, emptyEdges, formatSelection, listingSha, MANIFEST_PATH, parseManifest,
  parseNameStatus, pruneToAncestors, rowDigest, selectionBase, selectTests, staleExplained, type ChangedPath, type Manifest, type TestRow, type TraceRecord,
} from "./test-deps.js";
import { AFFECTS_NOTHING, ALWAYS_FULL, affectsNothingReason, alwaysFullReason, type PathPolicy } from "./test-selection-policy.js";

/** A fixture affects-nothing rule: the real list is empty, so the branch is exercised through injection. */
const ALLOW_DOCS_X: readonly PathPolicy[] = [{ pattern: /^docs\/design\/x\.md$/, reason: "fixture: measured to be read by no test" }];

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const SUITE = ["src/a.test.ts", "src/b.test.ts"];
const UNIVERSE = new Set([
  "src/a.test.ts", "src/b.test.ts", "src/a.ts", "src/shared.ts", "src/data.json", "src/cli/tool.ts",
  "briefs/one.md", "briefs/two.md", "docs/design/x.md", ".gitlab-ci.yml", "package.json",
]);

function row(edges: Partial<Omit<TestRow, "digest">>): TestRow {
  const full = { imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], ...edges };
  return { ...full, digest: rowDigest(full) };
}

function manifest(tests: Record<string, TestRow>): Manifest {
  const paths: Record<string, string> = {};
  const listings: Record<string, string> = {};
  const contents: Record<string, string> = {};
  for (const r of Object.values(tests)) {
    for (const p of [...r.imports, ...r.reads, ...r.children]) paths[p] = "x";
    for (const p of r.lists) listings[p] = "y";
    for (const p of r.content) contents[p] = "z";
  }
  return { version: 2, generator: "test", paths, listings, contents, tests };
}

const isSuite = (path: string): boolean => SUITE.includes(path);
const changed = (...entries: Array<[string, ChangedPath["status"]]>): ChangedPath[] => entries.map(([path, status]) => ({ path, status }));

describe("classifyTrace", () => {
  it("files become import/read/child edges, directories become pruned listing edges, absent probes are dropped, and a test always imports itself", () => {
    const records: TraceRecord[] = [
      { test: "src/a.test.ts", kind: "import", path: "src/a.ts" },
      { test: "src/a.test.ts", kind: "read", path: "src/data.json" },
      { test: "src/a.test.ts", kind: "probe", path: "src/a.ts" },
      { test: "src/a.test.ts", kind: "probe", path: "src/nope.json" },
      { test: "src/a.test.ts", kind: "read", path: "scratch/output.json" },
      { test: "src/a.test.ts", kind: "list", path: "briefs" },
      { test: "src/a.test.ts", kind: "list", path: "src" },
      { test: "src/a.test.ts", kind: "list", path: "src/cli" },
      { test: "src/a.test.ts", kind: "content", path: "docs" },
      { test: "src/a.test.ts", kind: "import", path: "src/cli/tool.ts", child: true },
      { test: "src/a.test.ts", kind: "read", path: "package.json", child: true },
      { test: "src/a.test.ts", kind: "repo", path: "git diff" },
      { test: "src/a.test.ts", kind: "opaque", path: "python3" },
    ];
    const rows = classifyTrace(records, UNIVERSE, SUITE);
    expect(rows["src/a.test.ts"]).toMatchObject({
      imports: ["src/a.test.ts", "src/a.ts"],
      reads: ["src/a.ts", "src/data.json"],
      children: ["package.json", "src/cli/tool.ts"],
      lists: ["briefs", "src"],
      content: ["docs"],
      repo: ["git diff"],
      opaque: ["python3"],
    });
    expect(rows["src/b.test.ts"]).toMatchObject({ imports: ["src/b.test.ts"], reads: [], children: [] });
    expect(rows["src/a.test.ts"]!.digest).toBe(rowDigest(rows["src/a.test.ts"]!));
  });

  it("prunes listed prefixes to their outermost ancestor, including the repo root", () => {
    expect(pruneToAncestors(["src/cli", "src", "briefs", "src/scan/rules"])).toEqual(["briefs", "src"]);
    expect(pruneToAncestors(["", "src", "briefs"])).toEqual([""]);
  });

  it("keeps the read edge for the manifest and the census inventory but records no receipt for either: readers are selected, and regenerating the artifact stales nothing", () => {
    // The census fingerprints the manifest; hashing the inventory would make each regeneration
    // stale the other forever. Dropping the EDGE instead is the #1105 shape (MR !97 verifier:
    // an inventory edit ran 28 files without the census test, which then failed).
    for (const generated of ["src/test-deps-manifest.json", "src/environment-dependency-inventory.json"]) {
      const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-"));
      created.push(root);
      for (const path of ["src/a.test.ts", generated]) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), "v1"); }
      const universe = new Set(["src/a.test.ts", generated]);
      const suite = ["src/a.test.ts"];
      const rows = classifyTrace([{ test: "src/a.test.ts", kind: "read", path: generated }], universe, suite);
      expect(rows["src/a.test.ts"]!.reads, generated).toEqual([generated]);
      const built = buildManifest(rows, root, universe, "fixture");
      expect(Object.keys(built.paths), generated).toEqual(["src/a.test.ts"]);
      const selection = selectTests(built, changed([generated, "M"]), (p) => suite.includes(p));
      expect(selection.kind === "selected" ? [...selection.files.keys()] : selection.reason, generated).toEqual(["src/a.test.ts"]);
      writeFileSync(join(root, generated), "v2: regenerated");
      expect(checkManifest(built, root, universe, suite).problems, generated).toEqual([]);
      expect(listingSha("src", universe), generated).toBe(listingSha("src", new Set(suite)));
      expect(contentSha("src", root, universe), generated).toBe(contentSha("src", root, new Set(suite)));
    }
  });

  it("coarsens a near-complete directory read into one content edge and leaves partial reads alone", () => {
    const universe = new Set<string>();
    for (let i = 0; i < 100; i++) universe.add(`src/scan/f${i}.ts`);
    for (let i = 0; i < 100; i++) universe.add(`src/other/o${i}.ts`);
    for (let i = 0; i < 100; i++) universe.add(`briefs/b${i}.md`);
    const counts = directoryCounts(universe);
    const near = [...universe].filter((p) => p.startsWith("src/scan/")).slice(0, 95);
    const partial = [...universe].filter((p) => p.startsWith("briefs/")).slice(0, 80);
    const edges = { ...emptyEdges(), reads: [...near, ...partial, "package.json"], children: near };
    const out = coarsen(edges, counts);
    expect(out.content).toEqual(["src/scan"]);
    expect(out.reads).toEqual([...partial, "package.json"]);
    expect(out.children).toEqual([]);
    expect(coarsen({ ...emptyEdges(), reads: near.slice(0, 40) }, counts).content).toEqual([]);
  });
});

describe("checkManifest against a real tree", () => {
  function fixture(): { root: string; universe: Set<string>; suite: string[]; manifest: Manifest } {
    const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-"));
    created.push(root);
    const files: Record<string, string> = { "src/a.test.ts": "a", "src/a.ts": "mod", "src/data.json": "{}", "briefs/one.md": "1", "briefs/two.md": "2" };
    for (const [path, body] of Object.entries(files)) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), body); }
    const universe = new Set(Object.keys(files));
    const suite = ["src/a.test.ts"];
    const rows = classifyTrace([
      { test: "src/a.test.ts", kind: "import", path: "src/a.ts" },
      { test: "src/a.test.ts", kind: "read", path: "src/data.json" },
      { test: "src/a.test.ts", kind: "list", path: "briefs" },
    ], universe, suite);
    return { root, universe, suite, manifest: buildManifest(rows, root, universe, "fixture") };
  }

  it("passes on the tree it was built from and round-trips through JSON", () => {
    const f = fixture();
    expect(checkManifest(f.manifest, f.root, f.universe, f.suite)).toMatchObject({ ok: true, problems: [] });
    expect(checkManifest(parseManifest(JSON.stringify(f.manifest)), f.root, f.universe, f.suite).ok).toBe(true);
  });

  it("a changed dependency marks exactly the rows that depend on it stale", () => {
    const f = fixture();
    writeFileSync(join(f.root, "src/data.json"), "{\"changed\":true}");
    const check = checkManifest(f.manifest, f.root, f.universe, f.suite);
    expect(check.ok).toBe(false);
    expect(check.problems).toEqual(["dependency changed: src/data.json"]);
    expect([...check.stale]).toEqual(["src/a.test.ts"]);
  });

  it("a removed dependency, an added file under a listed directory, a new test and a dropped test are each named", () => {
    const f = fixture();
    rmSync(join(f.root, "src/a.ts"));
    writeFileSync(join(f.root, "briefs/three.md"), "3");
    const universe = new Set([...f.universe, "briefs/three.md", "src/b.test.ts"]);
    universe.delete("src/a.ts");
    const check = checkManifest(f.manifest, f.root, universe, ["src/b.test.ts"]);
    expect(check.problems).toEqual([
      "dependency removed: src/a.ts",
      "listing changed: briefs/",
      "test without a manifest row: src/b.test.ts",
      "manifest row for a test the suite does not collect: src/a.test.ts",
    ]);
    expect([...check.stale]).toEqual(["src/b.test.ts"]);
    expect([...check.removed]).toEqual(["src/a.test.ts"]);
  });

  // Criterion 4(d): removing a runtime-read edge from a row, with nothing else touched, fails the check.
  it("removing a test's runtime-read edge from the manifest fails the staleness check", () => {
    const f = fixture();
    const edited = parseManifest(JSON.stringify(f.manifest));
    edited.tests["src/a.test.ts"]!.reads = [];
    const check = checkManifest(edited, f.root, f.universe, f.suite);
    expect(check.ok).toBe(false);
    expect(check.problems).toContain("row digest mismatch (edited by hand?): src/a.test.ts");
    expect(check.problems).toContain("hash recorded for a path no row depends on: src/data.json");
    expect([...check.stale]).toEqual(["src/a.test.ts"]);
  });

  it("staleness is explained only by moved receipts that the change set names; anything structural is not", () => {
    const f = fixture();
    writeFileSync(join(f.root, "src/data.json"), "{\"changed\":true}");
    writeFileSync(join(f.root, "briefs/three.md"), "3");
    const universe = new Set([...f.universe, "briefs/three.md"]);
    const check = checkManifest(f.manifest, f.root, universe, f.suite);
    expect(check.structural).toEqual([]);
    expect([...check.moved.paths]).toEqual(["src/data.json"]);
    expect([...check.moved.listings]).toEqual(["briefs"]);
    expect(staleExplained(check, changed(["src/data.json", "M"], ["briefs/three.md", "A"]))).toBe(true);
    expect(staleExplained(check, changed(["src/data.json", "M"]))).toBe(false);
    expect(staleExplained(check, changed(["src/data.json", "M"], ["briefs/one.md", "M"]))).toBe(false);
    expect(staleExplained(check, changed(["briefs/three.md", "A"]))).toBe(false);
    const edited = parseManifest(JSON.stringify(f.manifest));
    edited.tests["src/a.test.ts"]!.reads = [];
    const structural = checkManifest(edited, f.root, universe, f.suite);
    expect(structural.structural.length).toBeGreaterThan(0);
    expect(staleExplained(structural, changed(["src/data.json", "M"], ["briefs/three.md", "A"]))).toBe(false);
  });

  it("a row that names a path or listing with no recorded receipt is stale", () => {
    const f = fixture();
    const edited = parseManifest(JSON.stringify(f.manifest));
    delete edited.paths["src/data.json"];
    delete edited.listings["briefs"];
    const check = checkManifest(edited, f.root, f.universe, f.suite);
    expect(check.problems).toEqual([
      "row src/a.test.ts names src/data.json (reads) with no recorded hash",
      "row src/a.test.ts names briefs/ (lists) with no recorded listing",
    ]);
  });

  it("rejects a manifest of another version or shape", () => {
    expect(() => parseManifest(JSON.stringify({ version: 3, paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/version 3 is not 2/);
    expect(() => parseManifest(JSON.stringify({ version: 2, paths: {}, tests: {} }))).toThrow(/no listings/);
    expect(() => parseManifest(JSON.stringify({ version: 2, paths: {}, listings: {}, tests: {} }))).toThrow(/no contents/);
    expect(() => parseManifest(JSON.stringify({ version: 2, paths: {}, listings: {}, contents: {}, tests: { t: { imports: [] } } }))).toThrow(/no reads array/);
    expect(() => parseManifest(JSON.stringify({ version: 1, paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/version 1 is not 2/);
  });
});

describe("selectTests: reasons", () => {
  const M = manifest({
    "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts", "src/shared.ts"], reads: ["src/data.json"], children: ["src/cli/tool.ts"], lists: ["briefs"], content: ["docs"] }),
    "src/b.test.ts": row({ imports: ["src/b.test.ts", "src/shared.ts"] }),
  });

  it("selects by import, runtime read, child read, listing and content, naming why", () => {
    const sel = selectTests(M, changed(["src/data.json", "M"], ["src/cli/tool.ts", "M"], ["briefs/new.md", "A"], ["docs/design/x.md", "M"]), isSuite);
    expect(sel.kind).toBe("selected");
    if (sel.kind !== "selected") return;
    expect([...sel.files.keys()]).toEqual(["src/a.test.ts"]);
    expect(sel.files.get("src/a.test.ts")!.map((r) => `${r.path}: ${r.why}`)).toEqual([
      "src/data.json: read at runtime",
      "src/cli/tool.ts: read by a child process",
      "briefs/new.md: added under listed briefs/",
      "docs/design/x.md: under content-dependent docs/",
    ]);
    expect(formatSelection(sel, "abc", 4)).toMatch(/^test selection: 1 of 2 light-suite files \(base abc, 4 changed paths\)\n {2}src\/a\.test\.ts <- /);
  });

  it("a shared import selects every importer; a modified file under a listed directory selects nobody by listing", () => {
    const shared = selectTests(M, changed(["src/shared.ts", "M"]), isSuite);
    expect(shared.kind === "selected" && [...shared.files.keys()]).toEqual(["src/a.test.ts", "src/b.test.ts"]);
    const modified = selectTests(M, changed(["briefs/one.md", "M"]), isSuite);
    expect(modified).toEqual({ kind: "full", reason: "briefs/one.md changed and no light-suite test depends on it (not on the reviewed affects-nothing list)" });
  });

  it("a changed test file selects itself", () => {
    const sel = selectTests(M, changed(["src/b.test.ts", "M"]), isSuite);
    expect(sel.kind === "selected" && sel.files.get("src/b.test.ts")).toEqual([{ path: "src/b.test.ts", why: "the test file itself" }]);
  });

  it("repo-wide git and untraceable children always select their test, without covering the changed path", () => {
    const N = manifest({
      "src/a.test.ts": row({ imports: ["src/a.test.ts"], repo: ["git log"] }),
      "src/b.test.ts": row({ imports: ["src/b.test.ts"], opaque: ["python3 (cwd tools)"] }),
    });
    const sel = selectTests(N, changed(["docs/design/x.md", "M"]), isSuite, ALLOW_DOCS_X);
    expect(sel.kind === "selected" && [...sel.files.keys()]).toEqual(["src/a.test.ts", "src/b.test.ts"]);
    expect(selectTests(N, changed(["docs/design/x.md", "M"]), isSuite)).toMatchObject({ kind: "full", reason: /no light-suite test depends on it/ });
  });
});

describe("selectTests: fail-safe triggers", () => {
  const M = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"], lists: [""] }) });

  it("no changed paths", () => {
    expect(selectTests(M, [], isSuite)).toEqual({ kind: "full", reason: "no changed paths against the base" });
  });

  it.each([".gitlab-ci.yml", "ci/gitlab/run-unprivileged.sh", "package.json", "pnpm-lock.yaml", "vitest.config.ts", "vitest.test-boundary-yield.ts", "tsconfig.json", "tools/test-deps-trace.mjs", "tools/test-deps.vitest.config.ts", "src/test-deps.ts", "src/test-selection-policy.ts", "src/cli/test-deps.ts", "src/suite-scope.ts", "src/heavy-test-workloads.json", ".pnpmfile.mjs", "tools/harvey-tsx"])(
    "%s changed is always the full suite, even when a row depends on it",
    (path) => {
      const withEdge = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"], reads: [path] }) });
      const sel = selectTests(withEdge, changed([path, "M"], ["src/a.ts", "M"]), isSuite);
      expect(sel.kind).toBe("full");
      expect(sel.kind === "full" && sel.reason).toMatch(new RegExp(`^${path.replace(/[.]/g, "\\.")} changed \\(`));
    },
  );

  it("a changed path no test depends on is the full suite unless the reviewed list allows it", () => {
    expect(selectTests(M, changed(["docs/design/x.md", "M"]), isSuite)).toMatchObject({ kind: "full", reason: /^docs\/design\/x\.md changed and no light-suite test depends on it/ });
    expect(selectTests(M, changed(["docs/design/x.md", "D"]), isSuite)).toMatchObject({ kind: "full", reason: /^docs\/design\/x\.md was removed and no light-suite test depends on it/ });
    const allowed = selectTests(M, changed(["docs/design/x.md", "M"], ["src/a.ts", "M"]), isSuite, ALLOW_DOCS_X);
    expect(allowed).toMatchObject({ kind: "selected", uncoveredAllowed: [{ path: "docs/design/x.md", reason: "fixture: measured to be read by no test" }] });
  });

  it("a root-level listing selects the test but does not count as coverage", () => {
    const sel = selectTests(M, changed(["docs/new.md", "A"]), isSuite);
    expect(sel).toMatchObject({ kind: "full", reason: /^docs\/new\.md changed and no light-suite test depends on it/ });
    const scoped = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"], lists: ["docs"] }) });
    expect(selectTests(scoped, changed(["docs/new.md", "A"]), isSuite)).toMatchObject({ kind: "selected" });
  });

  it("a light-suite test file with no manifest row means the manifest is stale", () => {
    expect(selectTests(M, changed(["src/b.test.ts", "A"]), isSuite)).toEqual({ kind: "full", reason: "src/b.test.ts is a light-suite test with no manifest row (manifest stale)" });
    expect(selectTests(M, changed(["src/b.test.ts", "D"]), isSuite)).toMatchObject({ kind: "full", reason: /was removed and no light-suite test depends on it/ });
  });

  it("the base comes from the explicit variable or a merge-request pipeline; main, schedules and bare runs are full", () => {
    expect(selectionBase({})).toEqual({ full: "no selection base (not a merge-request pipeline and HARVEY_TEST_SELECTION_BASE unset)" });
    expect(selectionBase({ HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ base: "abc" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: "def" })).toEqual({ base: "def" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "merge_request_event" })).toMatchObject({ full: expect.stringMatching(/no selection base/) });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "pipeline on the default branch main" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "schedule", CI_MERGE_REQUEST_DIFF_BASE_SHA: "def", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "scheduled pipeline" });
    expect(selectionBase({ HARVEY_TEST_SELECTION: "full", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "HARVEY_TEST_SELECTION=full" });
  });

  it("parses git name-status with renames expanded and unknown letters treated as modified", () => {
    expect(parseNameStatus("M\tsrc/a.ts\nA\tsrc/new.ts\nD\tsrc/old.ts\nT\tsrc/mode.ts\n\n")).toEqual([
      { path: "src/a.ts", status: "M" }, { path: "src/new.ts", status: "A" }, { path: "src/old.ts", status: "D" }, { path: "src/mode.ts", status: "M" },
    ]);
  });
});

describe("policy", () => {
  it("every rule carries a reason and the two lists do not overlap", () => {
    for (const rule of [...ALWAYS_FULL, ...AFFECTS_NOTHING]) expect(rule.reason.length).toBeGreaterThan(10);
    // Both generated artifacts ARE read by tests (src/test-deps.test.ts, src/environment-dependency-
    // census.test.ts), so neither may claim to affect nothing: their readers are selected by edge.
    for (const path of ["src/test-deps-manifest.json", "src/environment-dependency-inventory.json"]) {
      expect(affectsNothingReason(path)).toBeNull();
      expect(alwaysFullReason(path)).toBeNull();
    }
    expect(alwaysFullReason(".gitignore")).not.toBeNull();
    expect(alwaysFullReason("src/test-deps.test.ts")).not.toBeNull();
    expect(alwaysFullReason("src/testing-helpers.ts")).toBeNull();
    expect(affectsNothingReason("src/findings.ts")).toBeNull();
  });
});

// Criterion 4 negative controls against the COMMITTED manifest: the measured tree, not a fixture.
// Skipped only while the manifest does not exist yet: the bootstrap `pnpm test-deps --full` traces
// this file before there is anything to read. On every committed tree the manifest is present.
/** The controls below read the COMMITTED manifest; during the bootstrap trace (none yet, or one of an older version) they skip rather than deadlock the regeneration that would produce it. */
function committedManifestIsCurrent(): boolean {
  try { parseManifest(readFileSync(join(REPO_ROOT, MANIFEST_PATH), "utf8")); return true; } catch { return false; }
}

describe.skipIf(!committedManifestIsCurrent())("the committed manifest (GitLab #1603 criterion 4)", () => {
  const manifestOnDisk = (): Manifest => parseManifest(readFileSync(join(REPO_ROOT, MANIFEST_PATH), "utf8"));
  const suiteOf = (m: Manifest) => (path: string): boolean => path in m.tests;

  it("(a) a .gitlab-ci.yml-only change is the full suite, and scored-gates and ci-liveness depend on the file by measurement", () => {
    const committed = manifestOnDisk();
    expect(selectTests(committed, changed([".gitlab-ci.yml", "M"]), suiteOf(committed))).toEqual({ kind: "full", reason: ".gitlab-ci.yml changed (CI configuration (GitLab #1105): 14 light tests read it)" });
    for (const test of ["src/scored-gates.test.ts", "src/ci-liveness.test.ts"]) {
      const r = committed.tests[test];
      expect(r, test).toBeDefined();
      expect([...r!.reads, ...r!.children], test).toContain(".gitlab-ci.yml");
    }
  });

  it("a change to the census inventory selects src/environment-dependency-census.test.ts and a change to the manifest selects src/test-deps.test.ts, with no receipt recorded for either", () => {
    const committed = manifestOnDisk();
    const selected = (path: string): string[] => {
      const s = selectTests(committed, changed([path, "M"]), suiteOf(committed));
      return s.kind === "selected" ? [...s.files.keys()] : [`FULL: ${s.reason}`];
    };
    expect(selected("src/environment-dependency-inventory.json")).toContain("src/environment-dependency-census.test.ts");
    expect(selected(MANIFEST_PATH)).toContain("src/test-deps.test.ts");
    for (const path of ["src/environment-dependency-inventory.json", MANIFEST_PATH]) expect(path in committed.paths, path).toBe(false);
  });

  it("(b) a file read only by a spawned child selects the spawning test, and not once the child edge is gone", () => {
    const committed = manifestOnDisk();
    const candidates: Array<[string, string]> = [];
    for (const [test, r] of Object.entries(committed.tests)) {
      const inProcess = new Set([...r.imports, ...r.reads]);
      for (const path of r.children) if (!inProcess.has(path)) candidates.push([test, path]);
    }
    // A path the policy always answers with the full suite (package.json, once a pnpm child reads it)
    // yields kind "full", which shows nothing about edge selection: pick one that is selectable (#1616).
    const pickable = candidates.find(([, p]) => selectTests(committed, changed([p, "M"]), suiteOf(committed)).kind === "selected");
    expect(pickable).toBeDefined();
    const [test, path] = pickable!;
    const sel = selectTests(committed, changed([path, "M"]), suiteOf(committed));
    expect(sel.kind, `${test} <- ${path}`).toBe("selected");
    expect(sel.kind === "selected" && sel.files.get(test)).toContainEqual({ path, why: "read by a child process" });
    const without = parseManifest(JSON.stringify(committed));
    without.tests[test]!.children = without.tests[test]!.children.filter((p) => p !== path);
    const after = selectTests(without, changed([path, "M"]), suiteOf(without));
    const stillChosenByChildEdge = after.kind === "selected" && (after.files.get(test) ?? []).some((r) => r.path === path && r.why === "read by a child process");
    expect(stillChosenByChildEdge).toBe(false);
  });

  it("(c) a src/ file read as data, not imported, selects its reader", () => {
    const committed = manifestOnDisk();
    const candidates: Array<[string, string]> = [];
    for (const [test, r] of Object.entries(committed.tests)) {
      const imported = new Set(r.imports);
      for (const path of r.reads) if (path.startsWith("src/") && !imported.has(path) && !path.endsWith(".test.ts")) candidates.push([test, path]);
    }
    // A path the policy always answers with the full suite (package.json, once a pnpm child reads it)
    // yields kind "full", which shows nothing about edge selection: pick one that is selectable (#1616).
    const pickable = candidates.find(([, p]) => selectTests(committed, changed([p, "M"]), suiteOf(committed)).kind === "selected");
    expect(pickable).toBeDefined();
    const [test, path] = pickable!;
    const sel = selectTests(committed, changed([path, "M"]), suiteOf(committed));
    expect(sel.kind === "selected" && sel.files.get(test), `${test} <- ${path}`).toContainEqual({ path, why: "read at runtime" });
  });

  it("every row imports its own file, and every path a row names has a receipt except the two unreceipted artifacts, which have none", () => {
    const committed = manifestOnDisk();
    const unreceipted = new Set([MANIFEST_PATH, "src/environment-dependency-inventory.json"]);
    for (const path of unreceipted) expect(path in committed.paths, path).toBe(false);
    for (const [test, r] of Object.entries(committed.tests)) {
      expect(r.imports, test).toContain(test);
      for (const path of [...r.imports, ...r.reads, ...r.children]) {
        if (unreceipted.has(path)) continue;
        expect(committed.paths[path], `${test}: ${path}`).toMatch(/^[0-9a-f]{64}$/);
      }
      for (const prefix of r.lists) expect(committed.listings[prefix], `${test}: ${prefix}/`).toMatch(/^[0-9a-f]{64}$/);
      for (const prefix of r.content) expect(committed.contents[prefix], `${test}: ${prefix}/`).toMatch(/^[0-9a-f]{64}$/);
    }
  });
});
