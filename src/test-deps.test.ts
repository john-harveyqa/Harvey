import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parse } from "yaml";
import {
  assembleManifest, buildManifest, checkManifest, classifyTrace, coarsen, directoryCounts, emptyEdges, formatSelection, githubManifestCandidate, MANIFEST_PATH, manifestControls, parseManifest,
  isPullRequestRun, mainOnlyLeftOut, parseNameStatus, pruneToAncestors, publishReason, publishRows, publishVersion, retraceRows, rowDigest, selectionBase, selectTests, testReaders, tracedRows, trustedGithubPublication, trustedPublication, unexplainedStaleness, unionRetrace,
  type ChangedPath, type GithubArtifactRecord, type GithubRunRecord, type Manifest, type TestRow, type TraceRecord,
} from "./test-deps.js";
import { AFFECTS_NOTHING, ALWAYS_FULL, affectsNothingReason, alwaysFullReason, DECLARED_NON_INPUT_MARKERS, MAIN_ONLY_TESTS, packageJsonSuiteChange, type PathPolicy } from "./test-selection-policy.js";
import { classifyTestFile } from "./suite-scope.js";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";
import { ciDiffBase, githubRun, verifyDiffBase, VERIFY_ARTIFACT_DIR } from "./verify-artifacts.js";
import lightConfig from "../vitest.config.js";

/** A fixture affects-nothing rule: the real list is empty, so the branch is exercised through injection. */
const ALLOW_DOCS_X: readonly PathPolicy[] = [{ pattern: /^docs\/design\/x\.md$/, reason: "fixture: measured to be read by no test" }];

const COMMIT = "a".repeat(40);
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const SUITE = ["src/a.test.ts", "src/b.test.ts"];
const UNIVERSE = new Set([
  "src/a.test.ts", "src/b.test.ts", "src/a.ts", "src/shared.ts", "src/data.json", "src/cli/tool.ts",
  "briefs/one.md", "briefs/two.md", "docs/design/x.md", ".gitlab-ci.yml", "package.json",
]);

function row(edges: Partial<Omit<TestRow, "digest">>): TestRow {
  const full = { imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], absent: [], ...edges };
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
  return { version: 3, generator: "test", commit: COMMIT, paths, listings, contents, tests };
}

const isSuite = (path: string): boolean => SUITE.includes(path);
const changed = (...entries: Array<[string, ChangedPath["status"]]>): ChangedPath[] => entries.map(([path, status]) => ({ path, status }));

describe("classifyTrace", () => {
  it("files become import/read/child edges, directories become pruned listing edges, absent paths become absent edges, and a test always imports itself", () => {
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
      absent: ["scratch/output.json", "src/nope.json"],
    });
    expect(rows["src/b.test.ts"]).toMatchObject({ imports: ["src/b.test.ts"], reads: [], children: [] });
    expect(rows["src/a.test.ts"]!.digest).toBe(rowDigest(rows["src/a.test.ts"]!));
  });

  // The manifest is a public artifact, and the tracer sees every argument of a child process.
  it.each([
    ["an inline program on one line", "const x = 1; require('node:fs')"],
    ["an inline program of several lines", "const a\nconst b"],
    ["an absolute path", "/home/someone/checkout/x.ts"],
    ["an absolute path inside a list", "a,/home/someone/x.ts"],
    ["an absolute path after a scheme", "file:/home/someone/x.ts"],
    ["a path that leaves the repository", "../other/x.ts"],
    ["a flag with an absolute path", "-I/home/someone/include"],
    ["text with a space", "some message"],
    ["an assignment", "TOKEN=abc"],
    ["a control character", "src/a\u0007.ts"],
    ["a call", "main(x)"],
    ["an over-long path", "a".repeat(5000)],
    ["a glob of sixteen brace groups", "src/" + "{a,b}".repeat(16) + ".ts"],
    ["a glob of a numeric range", "src/{1..100000}.ts"],
    ["a glob of three stars in one name", "src/*a*a*b.ts"],
    ["a path of nine opening brackets", "src/" + "[".repeat(9) + "a.ts"],
    ["a glob of two thousand opening brackets", "{a,b,c,d,e}{a,b,c,d,e}" + "[".repeat(2000)],
    ["a glob of 257 characters", "src/" + "a".repeat(249) + "*.ts"],
  ])("%s is no absent edge", (_what, path) => {
    for (const kind of ["probe", "read", "list", "content"] as const) {
      expect(classifyTrace([{ test: "src/a.test.ts", kind, path }, { test: "src/a.test.ts", kind, path: "src/nope.json" }], UNIVERSE, SUITE)["src/a.test.ts"]!.absent).toEqual(["src/nope.json"]);
    }
  });

  it("the tracer and the selector hold the same rule for what an absent edge may be", () => {
    const rule = (text: string) => text.slice(text.indexOf("// The absent-edge rule"), text.indexOf("// End of the absent-edge rule."));
    const selector = rule(readFileSync("src/test-deps.ts", "utf8"));
    const tracer = rule(readFileSync("tools/test-deps-trace.mjs", "utf8"));
    expect(selector).toContain("function isAbsentEdge(");
    for (const bound of ["ABSENT_MAX_LENGTH = 4096", "ABSENT_MAX_GLOB_LENGTH = 256", 'count("[") <= 8']) expect(tracer).toContain(bound);
    expect(selector.replace(/(?<=[\w)]): (?:string|boolean)\b/g, "")).toBe(tracer);
  });

  it("ordinary missing paths and globs stay absent edges, and a tracked path keeps its edge whatever its name", () => {
    const looked = ["Makefile", "app/[...rest]/page.tsx", "app/[slug]/page.tsx", "cfg/" + "a".repeat(300) + ".json", "cfg/**/*.{ts,json}", "docs/caf\u00e9.md", "src/routes/$id.tsx", "src/routes/+page.ts", "packages/@scope/x.ts", "src/" + "[".repeat(8) + "a.ts", "src/" + "a".repeat(248) + "*.ts", "src/*a*b.ts"];
    const odd = "app/(auth)/my page.tsx";
    const rows = classifyTrace([...looked, odd].map((path): TraceRecord => ({ test: "src/a.test.ts", kind: "read", path })), new Set([...UNIVERSE, odd]), SUITE);
    expect(rows["src/a.test.ts"]!.absent).toEqual([...looked].sort());
    expect(rows["src/a.test.ts"]!.reads).toEqual([odd]);
  });

  it("prunes listed prefixes to their outermost ancestor, including the repo root", () => {
    expect(pruneToAncestors(["src/cli", "src", "briefs", "src/scan/rules"])).toEqual(["briefs", "src"]);
    expect(pruneToAncestors(["", "src", "briefs"])).toEqual([""]);
  });

  it("a read of a generated artifact under the ignored directory is outside the universe and records no file or listing edge (GitLab #1688)", () => {
    // The artifacts are ignored, so git's tracked-plus-unignored universe never holds them; a test
    // that reads one depends on nothing a diff can name, and regenerating one stales no receipt.
    const generated = `${VERIFY_ARTIFACT_DIR}/test-deps-manifest.json`;
    const universe = new Set(["src/a.test.ts"]);
    const rows = classifyTrace([{ test: "src/a.test.ts", kind: "read", path: generated }], universe, ["src/a.test.ts"]);
    expect(rows["src/a.test.ts"]).toMatchObject({ imports: ["src/a.test.ts"], reads: [], lists: [], absent: [generated] });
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

describe("unionRetrace (GitLab #1612)", () => {
  function tree(): { root: string; universe: Set<string> } {
    const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-union-"));
    created.push(root);
    const files: Record<string, string> = { "src/a.test.ts": "a", "src/b.test.ts": "b", "src/a.ts": "mod", "pnpm-lock.yaml": "lock", "package.json": "{}", "briefs/one.md": "1" };
    for (const [path, body] of Object.entries(files)) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), body); }
    return { root, universe: new Set(Object.keys(files)) };
  }
  const row = (edges: Partial<Record<keyof ReturnType<typeof emptyEdges>, string[]>>): TestRow => {
    const e = { ...emptyEdges(), ...edges };
    return { ...e, digest: rowDigest(e) };
  };

  it("keeps a child read present only in the first trace, and adds the new trace", () => {
    const { root, universe } = tree();
    const first = row({ imports: ["src/a.test.ts"], children: ["pnpm-lock.yaml", "package.json"] });
    const second = row({ imports: ["src/a.test.ts", "src/a.ts"], children: ["package.json"] });
    const { row: out, dropped } = unionRetrace(first, second, root, universe);
    expect(out.children).toEqual(["package.json", "pnpm-lock.yaml"]);
    expect(out.imports).toEqual(["src/a.test.ts", "src/a.ts"]);
    expect(out.digest).toBe(rowDigest(out));
    expect(dropped).toEqual([]);
  });

  it("drops a kept edge to a deleted file or an emptied directory and names it", () => {
    const { root, universe } = tree();
    const first = row({ imports: ["src/a.test.ts"], reads: ["src/gone.json", "package.json"], lists: ["vanished"], content: ["briefs"] });
    const { row: out, dropped } = unionRetrace(first, row({ imports: ["src/a.test.ts"] }), root, universe);
    expect(out.reads).toEqual(["package.json"]);
    expect(out.lists).toEqual([]);
    expect(out.content).toEqual(["briefs"]);
    expect(dropped.sort()).toEqual(["lists:vanished", "reads:src/gone.json"]);
  });

  it("a new row with no previous one is the fresh trace, and rows retrace independently in either order", () => {
    const { root, universe } = tree();
    const a1 = row({ imports: ["src/a.test.ts"], children: ["pnpm-lock.yaml"] });
    const b1 = row({ imports: ["src/b.test.ts"], reads: ["src/a.ts"] });
    const a2 = row({ imports: ["src/a.test.ts"] });
    const b2 = row({ imports: ["src/b.test.ts"] });
    const pairs: [string, TestRow, TestRow][] = [["a", a1, a2], ["b", b1, b2]];
    for (const order of [pairs, [...pairs].reverse()]) {
      const out = Object.fromEntries(order.map(([name, prev, fresh]) => [name, unionRetrace(prev, fresh, root, universe).row]));
      expect(out.a!.children).toEqual(["pnpm-lock.yaml"]);
      expect(out.a!.reads).toEqual([]);
      expect(out.b!.reads).toEqual(["src/a.ts"]);
      expect(out.b!.children).toEqual([]);
    }
    expect(unionRetrace(undefined, a2, root, universe)).toEqual({ row: a2, dropped: [], kept: 0 });
  });

  it("retraceRows keeps a previous edge the new records lack, for several traced tests, and names dropped ones", () => {
    const { root, universe } = tree();
    const old = buildManifest({
      "src/a.test.ts": row({ imports: ["src/a.test.ts"], children: ["pnpm-lock.yaml"] }),
      "src/b.test.ts": row({ imports: ["src/b.test.ts"], reads: ["src/a.ts"] }),
    }, root, universe, "fixture", COMMIT);
    old.tests["src/b.test.ts"]!.reads.push("src/gone.json");
    old.tests["src/b.test.ts"]!.digest = rowDigest(old.tests["src/b.test.ts"]!);
    const records: TraceRecord[] = [{ test: "src/a.test.ts", kind: "import", path: "src/a.ts" }];
    const traced = ["src/a.test.ts", "src/b.test.ts"];
    for (const order of [traced, [...traced].reverse()]) {
      const { rows, dropped } = retraceRows(old, records, root, universe, order);
      expect(rows["src/a.test.ts"]!.children).toEqual(["pnpm-lock.yaml"]);
      expect(rows["src/a.test.ts"]!.imports).toEqual(["src/a.test.ts", "src/a.ts"]);
      expect(rows["src/b.test.ts"]!.reads).toEqual(["src/a.ts"]);
      expect(dropped).toEqual({ "src/b.test.ts": ["reads:src/gone.json"] });
    }
    expect(retraceRows(null, records, root, universe, traced).rows["src/a.test.ts"]!.children).toEqual([]);
  });

  it("never carries a repo or opaque marker from a previous row, and names each as a marker not carried", () => {
    const { root, universe } = tree();
    const previous = row({ imports: ["src/a.test.ts"], opaque: ["gh", "some-binary"], repo: ["git status"] });
    const { row: out, dropped, kept } = unionRetrace(previous, row({ imports: ["src/a.test.ts"], opaque: ["fresh-one"] }), root, universe);
    expect(out.opaque).toEqual(["fresh-one"]);
    expect(out.repo).toEqual([]);
    expect(kept).toBe(0);
    expect(dropped).toHaveLength(3);
    for (const edge of ["opaque:gh", "opaque:some-binary", "repo:git status"]) expect(dropped.find((d) => d.startsWith(edge))).toContain("marker, not carried; not a deleted file");
  });

  it("never carries a previous edge outside the repository or the tracked universe, whatever a fetched manifest names", () => {
    const { root, universe } = tree();
    const hostile = row({ imports: ["src/a.test.ts"], reads: ["../outside.txt", "/etc/hostname", "src//a.ts", "src\\a.ts", "untracked.txt", "src/a.ts"], lists: ["../x"], content: ["/etc"] });
    writeFileSync(join(root, "untracked.txt"), "x");
    const { row: out, dropped, kept } = unionRetrace(hostile, row({ imports: ["src/a.test.ts"] }), root, universe);
    expect(out.reads).toEqual(["src/a.ts"]);
    expect(out.lists).toEqual([]);
    expect(out.content).toEqual([]);
    expect(kept).toBe(1);
    expect(dropped).toHaveLength(7);
  });

  describe("publishRows", () => {
    const records: TraceRecord[] = [
      { test: "src/a.test.ts", kind: "import", path: "src/a.ts" },
      { test: "src/b.test.ts", kind: "read", path: "briefs/one.md" },
    ];
    const suite = ["src/a.test.ts", "src/b.test.ts"];
    function previousManifest(root: string, universe: Set<string>): Manifest {
      return buildManifest({
        "src/a.test.ts": row({ imports: ["src/a.test.ts"], children: ["pnpm-lock.yaml"] }),
        "src/b.test.ts": row({ imports: ["src/b.test.ts"], reads: ["package.json"] }),
        "src/removed.test.ts": row({ imports: ["src/a.ts"], reads: ["package.json"] }),
      }, root, universe, "fixture", COMMIT);
    }

    it("unions each fresh row with the previous published row, for several tests, in either order, and reports kept and dropped", () => {
      const { root, universe } = tree();
      const previous = previousManifest(root, universe);
      previous.tests["src/b.test.ts"]!.reads.push("gone.json");
      previous.tests["src/b.test.ts"]!.digest = rowDigest(previous.tests["src/b.test.ts"]!);
      for (const order of [suite, [...suite].reverse()]) {
        const { rows, lines } = publishRows({ manifest: previous }, records, root, universe, order);
        expect(rows["src/a.test.ts"]!.children).toEqual(["pnpm-lock.yaml"]);
        expect(rows["src/a.test.ts"]!.imports).toEqual(["src/a.test.ts", "src/a.ts"]);
        expect(rows["src/b.test.ts"]!.reads.sort()).toEqual(["briefs/one.md", "package.json"]);
        expect(lines.join("\n")).toContain("kept 2 previous edge(s)");
        expect(lines.join("\n")).toContain("dropped 1");
      }
    });

    it("carries no row for a test that is no longer in the suite, and only ever adds to the fresh trace", () => {
      const { root, universe } = tree();
      const { rows } = publishRows({ manifest: previousManifest(root, universe) }, records, root, universe, suite);
      expect(Object.keys(rows).sort()).toEqual(suite);
      const fresh = publishRows(null, records, root, universe, suite).rows;
      for (const test of suite) for (const kind of ["imports", "reads", "children", "lists", "content"] as const) for (const path of fresh[test]![kind]) expect(rows[test]![kind]).toContain(path);
    });

    it("publishes the fresh trace and says why when the previous manifest could not be fetched or verified", () => {
      const { root, universe } = tree();
      const out = publishRows({ reason: "GitHub lists no unexpired artifact" }, records, root, universe, suite);
      expect(out.rows["src/a.test.ts"]!.children).toEqual([]);
      expect(out.lines).toEqual(["test-deps: no union with a previous published manifest: GitHub lists no unexpired artifact; publishing the fresh trace as is"]);
    });

    it("does not union a manifest of another schema version", () => {
      const { root, universe } = tree();
      const previous = { ...previousManifest(root, universe), version: 2 };
      const out = publishRows({ manifest: previous }, records, root, universe, suite);
      expect(out.rows["src/a.test.ts"]!.children).toEqual([]);
      expect(out.lines[0]).toContain("schema version 2");
    });

    it("does not carry a previous row whose digest no longer matches its edges", () => {
      const { root, universe } = tree();
      const previous = previousManifest(root, universe);
      previous.tests["src/a.test.ts"]!.children.push("package.json");
      const out = publishRows({ manifest: previous }, records, root, universe, suite);
      expect(out.rows["src/a.test.ts"]!.children).toEqual([]);
      expect(out.lines.join("\n")).toContain("digest does not match");
    });

    it("builds a manifest checkManifest accepts, with every digest recomputed", () => {
      const { root, universe } = tree();
      const { rows } = publishRows({ manifest: previousManifest(root, universe) }, records, root, universe, suite);
      const manifest = buildManifest(rows, root, universe, "fixture", COMMIT);
      expect(checkManifest(manifest, root, universe, suite)).toMatchObject({ ok: true });
      for (const test of suite) expect(manifest.tests[test]!.digest).toBe(rowDigest(manifest.tests[test]!));
    });
  });

  it("a manifest built from the unioned row passes checkManifest", () => {
    const { root, universe } = tree();
    const first = row({ imports: ["src/a.test.ts"], children: ["pnpm-lock.yaml"] });
    const { row: out } = unionRetrace(first, row({ imports: ["src/a.test.ts"] }), root, universe);
    const manifest = buildManifest({ "src/a.test.ts": out }, root, universe, "fixture", COMMIT);
    expect(manifest.paths["pnpm-lock.yaml"]).toBeDefined();
    expect(checkManifest(manifest, root, universe, ["src/a.test.ts"])).toMatchObject({ ok: true });
  });
});

describe("assembleManifest and tracedRows (GitLab #1612)", () => {
  const ci = ".gitlab-ci.yml";
  const files: Record<string, string> = { [ci]: "ci", "src/scored-gates.test.ts": "g", "src/ci-liveness.test.ts": "l", "src/data.json": "{}", "src/cli/tool.ts": "t" };
  function tree(): { root: string; universe: Set<string> } {
    const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-assemble-"));
    created.push(root);
    for (const [path, body] of Object.entries(files)) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), body); }
    return { root, universe: new Set(Object.keys(files)) };
  }
  const suite = ["src/scored-gates.test.ts", "src/ci-liveness.test.ts"];
  /** A previous published manifest that satisfies every control. */
  function previous(root: string, universe: Set<string>): Manifest {
    return buildManifest({
      "src/scored-gates.test.ts": row({ imports: ["src/scored-gates.test.ts"], reads: [ci, "src/data.json"], children: [ci] }),
      "src/ci-liveness.test.ts": row({ imports: ["src/ci-liveness.test.ts"], reads: [ci], children: ["src/cli/tool.ts"] }),
    }, root, universe, "fixture", COMMIT);
  }

  it("runs the controls on the fresh trace alone: a tracer that recorded nothing is refused even when the previous manifest would satisfy them", () => {
    const { root, universe } = tree();
    const prev = previous(root, universe);
    expect(manifestControls(prev)).toEqual([]);
    const traced = tracedRows(true, null, { manifest: prev }, [], root, universe, suite);
    expect(manifestControls(buildManifest(traced.rows, root, universe, "fixture", COMMIT))).toEqual([]);
    const out = assembleManifest({}, traced, root, universe, "fixture", COMMIT);
    expect(out).toHaveProperty("problems");
    expect((out as { problems: string[] }).problems.join("\n")).toContain("control (a)");
  });

  it("publishes the unioned manifest when the fresh trace passes the controls on its own", () => {
    const { root, universe } = tree();
    const prev = previous(root, universe);
    const records: TraceRecord[] = [
      { test: "src/scored-gates.test.ts", kind: "read", path: ci },
      { test: "src/scored-gates.test.ts", kind: "read", path: "src/data.json" },
      { test: "src/ci-liveness.test.ts", kind: "read", path: ci },
      { test: "src/ci-liveness.test.ts", kind: "read", path: "src/cli/tool.ts", child: true },
    ];
    const traced = tracedRows(true, null, { manifest: prev }, records, root, universe, suite);
    const out = assembleManifest({}, traced, root, universe, "fixture", COMMIT);
    expect(out).toHaveProperty("manifest");
    expect((out as { manifest: Manifest }).manifest.tests["src/scored-gates.test.ts"]!.children).toEqual([ci]);
  });

  it("tracedRows unions a full run with the fetched previous manifest and an incremental run with the one on disk", () => {
    const { root, universe } = tree();
    const prev = previous(root, universe);
    const records: TraceRecord[] = [{ test: "src/scored-gates.test.ts", kind: "read", path: ci }];
    const full = tracedRows(true, null, { manifest: prev }, records, root, universe, [suite[0]!]);
    expect(full.rows[suite[0]!]!.children).toEqual([ci]);
    expect(full.fresh[suite[0]!]!.children).toEqual([]);
    expect(tracedRows(true, null, null, records, root, universe, [suite[0]!]).rows[suite[0]!]!.children).toEqual([]);
    expect(tracedRows(true, null, { reason: "no token" }, records, root, universe, [suite[0]!]).lines[0]).toContain("no union");
    expect(tracedRows(false, prev, null, records, root, universe, [suite[0]!]).rows[suite[0]!]!.children).toEqual([ci]);
    expect(tracedRows(false, null, { manifest: prev }, records, root, universe, [suite[0]!]).rows[suite[0]!]!.children).toEqual([]);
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
    return { root, universe, suite, manifest: buildManifest(rows, root, universe, "fixture", COMMIT) };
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

  it("staleness is explained only by moved receipts that the change set names; a damaged row is not", () => {
    const f = fixture();
    writeFileSync(join(f.root, "src/data.json"), "{\"changed\":true}");
    writeFileSync(join(f.root, "briefs/three.md"), "3");
    const universe = new Set([...f.universe, "briefs/three.md"]);
    const check = checkManifest(f.manifest, f.root, universe, f.suite);
    expect(check.structural).toEqual([]);
    expect([...check.moved.paths]).toEqual(["src/data.json"]);
    expect([...check.moved.listings]).toEqual(["briefs"]);
    expect(unexplainedStaleness(check, changed(["src/data.json", "M"], ["briefs/three.md", "A"]))).toBeNull();
    expect(unexplainedStaleness(check, changed(["src/data.json", "M"]))).toBe("listing changed: briefs/, under which the diff adds or removes nothing");
    expect(unexplainedStaleness(check, changed(["src/data.json", "M"], ["briefs/one.md", "M"]))).toBe("listing changed: briefs/, under which the diff adds or removes nothing");
    expect(unexplainedStaleness(check, changed(["briefs/three.md", "A"]))).toBe("dependency moved: src/data.json, which the diff does not name");
    const edited = parseManifest(JSON.stringify(f.manifest));
    edited.tests["src/a.test.ts"]!.reads = [];
    const structural = checkManifest(edited, f.root, universe, f.suite);
    expect(structural.integrity.length).toBeGreaterThan(0);
    expect(unexplainedStaleness(structural, changed(["src/data.json", "M"], ["briefs/three.md", "A"]))).toBe("row digest mismatch (edited by hand?): src/a.test.ts");
  });

  // GitLab #3224: main merged a new test and deleted another after the trace. Neither damages the manifest: the
  // new test runs because the diff adds it, and the deleted one is not selected because the suite no longer collects it.
  it("a test with no row is explained only by a diff that adds it, and a row for an uncollected test only by one that removes it", () => {
    const f = fixture();
    writeFileSync(join(f.root, "src/b.test.ts"), "b");
    rmSync(join(f.root, "src/a.test.ts"));
    const universe = new Set([...f.universe, "src/b.test.ts"]);
    universe.delete("src/a.test.ts");
    const check = checkManifest(f.manifest, f.root, universe, ["src/b.test.ts"]);
    expect([...check.unrowed]).toEqual(["src/b.test.ts"]);
    expect([...check.removed]).toEqual(["src/a.test.ts"]);
    expect(check.integrity).toEqual([]);
    expect(unexplainedStaleness(check, changed(["src/b.test.ts", "A"], ["src/a.test.ts", "D"]))).toBeNull();
    expect(unexplainedStaleness(check, changed(["src/b.test.ts", "M"], ["src/a.test.ts", "D"]))).toBe("test without a manifest row: src/b.test.ts, which the diff does not add");
    expect(unexplainedStaleness(check, changed(["src/b.test.ts", "A"]))).toBe("manifest row for a test the suite does not collect: src/a.test.ts, which the diff does not remove");
  });

  // GitLab #3248: a row's absent paths have no hash; the receipt is that git still holds nothing there.
  it("an absent path that is now tracked marks the rows that looked for it stale, explained only by a diff that adds it", () => {
    const f = fixture();
    const rows = classifyTrace([{ test: "src/a.test.ts", kind: "probe", path: "cfg" }, { test: "src/a.test.ts", kind: "read", path: "src/nope.json" }], f.universe, f.suite);
    const built = buildManifest(rows, f.root, f.universe, "fixture", COMMIT);
    expect(checkManifest(built, f.root, f.universe, f.suite)).toMatchObject({ ok: true, problems: [] });
    const check = checkManifest(built, f.root, new Set([...f.universe, "cfg/flag.json"]), f.suite);
    expect(check.problems).toEqual(["absent path now tracked: cfg"]);
    expect([...check.stale]).toEqual(["src/a.test.ts"]);
    expect(unexplainedStaleness(check, changed(["cfg/flag.json", "A"]))).toBeNull();
    expect(unexplainedStaleness(check, changed(["briefs/one.md", "M"]))).toBe("absent path now tracked: cfg, at or under which the diff adds nothing");
  });

  it("a manifest published before absent edges existed still parses with its digests intact, so its edges are carried", () => {
    const f = fixture();
    const old = JSON.parse(JSON.stringify(f.manifest)) as { tests: Record<string, Partial<TestRow>> };
    delete old.tests["src/a.test.ts"]!.absent;
    const parsed = parseManifest(JSON.stringify(old));
    expect(checkManifest(parsed, f.root, f.universe, f.suite)).toMatchObject({ ok: true, problems: [] });
    const { rows, dropped } = retraceRows(parsed, [{ test: "src/a.test.ts", kind: "probe", path: "src/nope.json" }], f.root, f.universe, f.suite);
    expect(dropped).toEqual({});
    expect(rows["src/a.test.ts"]).toMatchObject({ reads: ["src/data.json"], lists: ["briefs"], absent: ["src/nope.json"] });
    // Removing a recorded absent edge by hand is still caught.
    const edited = parseManifest(JSON.stringify(buildManifest(rows, f.root, f.universe, "fixture", COMMIT)));
    edited.tests["src/a.test.ts"]!.absent = [];
    expect(checkManifest(edited, f.root, f.universe, f.suite).problems).toContain("row digest mismatch (edited by hand?): src/a.test.ts");
  });

  // Some absent paths carry a random name, so carrying them would grow the published manifest on every run of main.
  it("a re-trace keeps only the absent edges it saw itself, and names the others", () => {
    const f = fixture();
    const out = unionRetrace(row({ absent: ["run-Ab12", "src/nope.json"] }), row({ absent: ["run-Cd34", "src/nope.json"] }), f.root, f.universe);
    expect(out.row.absent).toEqual(["run-Cd34", "src/nope.json"]);
    expect(out.dropped).toEqual(["absent:run-Ab12 (not looked for in this trace)"]);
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

  it("rejects a manifest of another version or shape, including one that names no commit", () => {
    expect(() => parseManifest(JSON.stringify({ version: 4, commit: COMMIT, paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/version 4 is not 3/);
    expect(() => parseManifest(JSON.stringify({ version: 2, paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/version 2 is not 3/);
    expect(() => parseManifest(JSON.stringify({ version: 3, paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/names no commit/);
    expect(() => parseManifest(JSON.stringify({ version: 3, commit: "abc", paths: {}, listings: {}, contents: {}, tests: {} }))).toThrow(/names no commit/);
    expect(() => parseManifest(JSON.stringify({ version: 3, commit: COMMIT, paths: {}, tests: {} }))).toThrow(/no listings/);
    expect(() => parseManifest(JSON.stringify({ version: 3, commit: COMMIT, paths: {}, listings: {}, tests: {} }))).toThrow(/no contents/);
    expect(() => parseManifest(JSON.stringify({ version: 3, commit: COMMIT, paths: {}, listings: {}, contents: {}, tests: { t: { imports: [] } } }))).toThrow(/no reads array/);
    expect(() => buildManifest({}, "/", new Set(), "fixture", "not-a-sha")).toThrow(/full sha/);
  });
});

describe("testReaders (GitLab #2375): the light-suite files that read one path", () => {
  const M = manifest({
    "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"], reads: ["package.json"], lists: ["tools"] }),
    "src/b.test.ts": row({ imports: ["src/b.test.ts", "src/b.ts"], children: ["package.json"] }),
    "src/c.test.ts": row({ imports: ["src/c.test.ts"], repo: ["git status"] }),
    "src/d.test.ts": row({ imports: ["src/d.test.ts", "src/a.ts"] }),
  });

  it("lists a toolchain file's readers, which selectTests itself would only report as FULL", () => {
    expect(selectTests(M, changed(["package.json", "M"]), isSuite).kind).toBe("full");
    expect([...testReaders(M, "package.json", false).keys()]).toEqual(["src/a.test.ts", "src/b.test.ts"]);
    expect(testReaders(M, "package.json").get("src/c.test.ts")).toEqual(["runs `git status` in the repo (every change)"]);
    expect(testReaders(M, "src/a.ts", false).get("src/d.test.ts")).toEqual(["import"]);
  });

  it("a path the trace never saw is a new file, so a test listing its directory reads it; a traced one is not listed", () => {
    expect([...testReaders(M, "tools/new-wrapper.mjs", false).keys()]).toEqual(["src/a.test.ts"]);
    expect(testReaders(M, "tools/new-wrapper.mjs", false).get("src/a.test.ts")).toEqual(["added under listed tools/"]);
    expect([...testReaders(M, "src/b.ts", false).keys()]).toEqual(["src/b.test.ts"]);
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

// GitLab #3224: main's manifest lags main whenever main's newest push run has not finished green, so the diff against
// the manifest's commit holds main's later merges beside the pull request's own paths. Main's paths must not force FULL,
// and the rows they moved still run, because their edges are not known on the tree under test.
describe("selectTests against a manifest older than the base: the change's own paths and main's", () => {
  const suite = ["src/a.test.ts", "src/b.test.ts", "src/c.test.ts", "src/d.test.ts", "src/e.test.ts", "src/r.test.ts", "src/t.test.ts"];
  const inSuite = (path: string): boolean => suite.includes(path);
  const M = manifest({
    "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"] }),
    "src/b.test.ts": row({ imports: ["src/b.test.ts"], reads: ["SESSION.md"] }),
    "src/c.test.ts": row({ imports: ["src/c.test.ts", "src/shared.ts"] }),
    "src/d.test.ts": row({ imports: ["src/d.test.ts"], repo: ["git log"] }),
  });
  // The shape of pull request 205 (run 50653890854): it changed SESSION.md, and main had since changed a module, a file
  // no test reads, and added a test file.
  const sinceManifest = changed(["SESSION.md", "M"], ["src/a.ts", "M"], ["targets/answer.md", "M"], ["src/e.test.ts", "A"]);
  const selected = (sel: ReturnType<typeof selectTests>): string[] | string => (sel.kind === "selected" ? [...sel.files.keys()].sort() : `FULL: ${sel.reason}`);

  it("a handoff-only change selects its readers and the rows main moved, instead of FULL", () => {
    expect(selected(selectTests(M, sinceManifest, inSuite))).toBe("FULL: targets/answer.md changed and no light-suite test depends on it (not on the reviewed affects-nothing list)");
    for (const order of [sinceManifest, [...sinceManifest].reverse()]) {
      const sel = selectTests(M, order, inSuite, undefined, new Set(["SESSION.md"]));
      expect(selected(sel)).toEqual(["src/a.test.ts", "src/b.test.ts", "src/d.test.ts", "src/e.test.ts"]);
      expect(sel.kind === "selected" && sel.notOwn).toEqual({ tests: ["src/a.test.ts", "src/e.test.ts"], uncovered: ["targets/answer.md"], alwaysFull: [] });
      expect(sel.kind === "selected" && sel.files.get("src/b.test.ts")).toEqual([{ path: "SESSION.md", why: "read at runtime" }]);
      expect(formatSelection(sel, COMMIT, order.length)).toContain("test selection: 2 of these only through paths changed since the manifest's commit but not in this change");
      expect(formatSelection(sel, COMMIT, order.length)).toContain("test selection: no test depends on 1 path(s) changed since the manifest's commit but not in this change, which therefore force nothing: targets/answer.md");
    }
  });

  it("a source change selects its dependents while main moved other files, and its own uncovered path is still FULL", () => {
    const since = changed(["src/shared.ts", "M"], ["src/a.ts", "M"], ["targets/answer.md", "M"]);
    expect(selected(selectTests(M, since, inSuite, undefined, new Set(["src/shared.ts"])))).toEqual(["src/a.test.ts", "src/c.test.ts", "src/d.test.ts"]);
    const docs = changed(["docs/design/x.md", "M"], ["src/a.ts", "M"]);
    expect(selected(selectTests(M, docs, inSuite, undefined, new Set(["docs/design/x.md"])))).toBe("FULL: docs/design/x.md changed and no light-suite test depends on it (not on the reviewed affects-nothing list)");
    expect(selected(selectTests(M, docs, inSuite, undefined, new Set(["src/a.ts"])))).toEqual(["src/a.test.ts", "src/d.test.ts"]);
  });

  // An edge missing from the manifest: after the trace, main made src/y.ts import src/p.ts, and this change edits src/p.ts.
  // src/t.test.ts reaches src/p.ts only through that new import; it runs because main moved src/y.ts, one of its inputs.
  it("a test that newly reaches the changed file through an importer main changed after the trace is selected, or the run is FULL", () => {
    const N = manifest({
      "src/t.test.ts": row({ imports: ["src/t.test.ts", "src/y.ts"] }),
      "src/r.test.ts": row({ imports: ["src/r.test.ts", "src/p.ts"] }),
    });
    const since = changed(["src/y.ts", "M"], ["src/p.ts", "M"]);
    const sel = selectTests(N, since, inSuite, undefined, new Set(["src/p.ts"]));
    expect(selected(sel)).toEqual(["src/r.test.ts", "src/t.test.ts"]);
    expect(sel.kind === "selected" && sel.files.get("src/t.test.ts")).toEqual([{ path: "src/y.ts", why: "import" }]);
    const unread = manifest({ "src/t.test.ts": row({ imports: ["src/t.test.ts", "src/y.ts"] }) });
    expect(selected(selectTests(unread, since, inSuite, undefined, new Set(["src/p.ts"])))).toBe("FULL: src/p.ts changed and no light-suite test depends on it (not on the reviewed affects-nothing list)");
  });

  it("a toolchain file only main changed after the trace forces nothing, and the output names it with its reason", () => {
    const since = changed(["SESSION.md", "M"], ["vitest.config.ts", "M"], ["src/heavy-cli-tests.ts", "M"]);
    const reading = manifest({ ...M.tests, "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"], reads: ["vitest.config.ts"] }) });
    const sel = selectTests(reading, since, inSuite, undefined, new Set(["SESSION.md"]));
    expect(selected(sel)).toEqual(["src/a.test.ts", "src/b.test.ts", "src/d.test.ts"]);
    expect(sel.kind === "selected" && sel.files.get("src/a.test.ts")).toEqual([{ path: "vitest.config.ts", why: "read at runtime" }]);
    const text = formatSelection(sel, COMMIT, since.length);
    expect(text).toContain("test selection: vitest.config.ts changed since the manifest's commit but not in this change, so it does not force the full suite (vitest configuration: collection, pools, timeouts)");
    expect(text).toContain("test selection: src/heavy-cli-tests.ts changed since the manifest's commit but not in this change, so it does not force the full suite (heavy/light split)");
  });

  it("a toolchain file of the change's own is FULL, also beside one only main changed, and so is any with no own set", () => {
    const full = "FULL: package.json changed (dependency manifest and scripts: the suite's toolchain)";
    const since = changed(["vitest.config.ts", "M"], ["package.json", "M"]);
    for (const order of [since, [...since].reverse()]) expect(selected(selectTests(M, order, inSuite, undefined, new Set(["package.json"])))).toBe(full);
    expect(selected(selectTests(M, changed(["package.json", "M"]), inSuite))).toBe(full);
  });

  // 212-R1-1: a deleted test's row neither selects nor covers. A fixture whose only reader was that test is uncovered.
  it("an edited fixture whose only reader is a deleted test is FULL, whether this change or main deleted the test", () => {
    const N = manifest({
      "src/t.test.ts": row({ imports: ["src/t.test.ts"], reads: ["fixtures/h.json"] }),
      "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"] }),
    });
    const since = changed(["fixtures/h.json", "M"], ["src/t.test.ts", "D"]);
    const gone = (path: string): boolean => inSuite(path) && path !== "src/t.test.ts";
    const full = "FULL: fixtures/h.json changed and no light-suite test depends on it (not on the reviewed affects-nothing list)";
    expect(selected(selectTests(N, since, gone, undefined, new Set(["fixtures/h.json", "src/t.test.ts"])))).toBe(full);
    expect(selected(selectTests(N, since, gone, undefined, new Set(["fixtures/h.json"])))).toBe(full);
    const kept = selectTests(N, changed(["src/a.ts", "M"], ["src/t.test.ts", "D"]), gone, undefined, new Set(["src/a.ts", "src/t.test.ts"]));
    expect(selected(kept)).toEqual(["src/a.test.ts"]);
    expect(kept.kind === "selected" && formatSelection(kept, COMMIT, 2)).toContain("test selection: 1 light-suite test file(s) this diff removes do not run: src/t.test.ts");
  });

  // A selection of nothing exits green, so it rests on a stated positive reason or is FULL.
  it("selects nothing only for a change with no paths of its own or with every own path on the reviewed list, and says which", () => {
    const quiet = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"] }) });
    const mainOnly = selectTests(quiet, changed(["targets/answer.md", "M"]), inSuite, undefined, new Set());
    expect(mainOnly.kind === "selected" && formatSelection(mainOnly, COMMIT, 1)).toContain("test selection: nothing selected: this change has no path of its own that differs from the manifest's commit; what differs, main changed after the trace, and no light-suite test depends on it");
    const listed = selectTests(quiet, changed(["docs/design/x.md", "M"]), inSuite, ALLOW_DOCS_X, new Set(["docs/design/x.md"]));
    expect(listed.kind === "selected" && formatSelection(listed, COMMIT, 1)).toContain("test selection: nothing selected: every path of this change is on the reviewed affects-nothing list");
    const removedOnly = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"] }), "src/t.test.ts": row({ imports: ["src/t.test.ts"] }) });
    expect(selected(selectTests(removedOnly, changed(["src/t.test.ts", "D"]), (path) => path === "src/a.test.ts", undefined, new Set(["src/t.test.ts"])))).toBe("FULL: nothing selected, and src/t.test.ts of this change is not on the reviewed affects-nothing list, so nothing shows that no test depends on it");
  });
});

// GitLab #3248 (212 round 1, item 3): what the tracer (tools/test-deps-trace.mjs) records for each way a test can look at
// a path that is absent when it is traced, classified the way the publishing run classifies it, and what the selection does
// when the change or main later adds that path. src/test-deps-trace.test.ts shows the tracer writes these records.
describe("a path added after the trace, by how a test looked for it", () => {
  const suite = ["src/p.test.ts", "src/l.test.ts", "src/o.test.ts", "src/s.test.ts"];
  const inSuite = (path: string): boolean => suite.includes(path);
  const universe = new Set([...suite, "SESSION.md", "fixtures/a.json", "src/s.ts"]);
  const selected = (sel: ReturnType<typeof selectTests>): string[] | string => (sel.kind === "selected" ? [...sel.files.keys()].sort() : `FULL: ${sel.reason}`);
  const traced = (records: TraceRecord[]): Manifest => {
    const rows = classifyTrace([{ test: "src/s.test.ts", kind: "read", path: "SESSION.md" }, ...records], universe, suite);
    return manifest(Object.fromEntries(Object.entries(rows).map(([test, r]) => [test, row(r)])));
  };
  const own = new Set(["SESSION.md"]);
  const since = changed(["SESSION.md", "M"], ["src/cfg/flag.json", "A"]);
  const added = "FULL: src/cfg/flag.json was added since the manifest's commit, though not in this change, and no light-suite test depends on it or lists its directory: a test the trace did not see look for it while it was absent would not be selected";
  const kinds: Array<[string, TraceRecord[]]> = [
    ["existsSync, statSync or accessSync of the missing file (a probe)", [{ test: "src/p.test.ts", kind: "probe", path: "src/cfg/flag.json" }]],
    ["existsSync of a missing directory above it", [{ test: "src/p.test.ts", kind: "probe", path: "src/cfg" }]],
    ["readFileSync of the missing file inside try/catch", [{ test: "src/p.test.ts", kind: "read", path: "src/cfg/flag.json" }]],
    ["readdirSync of the missing directory", [{ test: "src/p.test.ts", kind: "list", path: "src/cfg" }]],
    ["fs.globSync('src/cfg/**/*.json'), recorded as its pattern", [{ test: "src/p.test.ts", kind: "list", path: "src/cfg/**/*.json" }]],
    ["git grep under the missing directory", [{ test: "src/p.test.ts", kind: "content", path: "src/cfg" }]],
    ["a module import that resolved to nothing", [{ test: "src/p.test.ts", kind: "import", path: "src/cfg/flag.json" }]],
    ["a Node child's existsSync of it", [{ test: "src/p.test.ts", kind: "probe", path: "src/cfg/flag.json", child: true }]],
  ];

  // src/l.test.ts lists src, so the added file is covered and the run is not FULL.
  it.each(kinds)("%s: the test is selected beside the lister of a directory above it, whoever adds the file", (_kind, records) => {
    const M = traced([{ test: "src/l.test.ts", kind: "list", path: "src" }, ...records]);
    for (const change of [own, new Set([...own, "src/cfg/flag.json"])]) {
      expect(selected(selectTests(M, since, inSuite, undefined, change))).toEqual(["src/l.test.ts", "src/p.test.ts", "src/s.test.ts"]);
    }
    expect(selected(selectTests(M, changed(["SESSION.md", "M"], ["src/cfgs/flag.json", "A"]), inSuite, undefined, own))).toEqual(["src/l.test.ts", "src/s.test.ts"]);
  });

  it.each(kinds)("%s: with no lister the edge does not cover the added file, so the run is still FULL", (_kind, records) => {
    const M = traced(records);
    expect(M.tests["src/p.test.ts"]!.absent).toHaveLength(1);
    expect(selected(selectTests(M, since, inSuite, undefined, own))).toBe(added);
    expect(selected(selectTests(M, since, inSuite, undefined, new Set([...own, "src/cfg/flag.json"])))).toBe("FULL: src/cfg/flag.json changed and no light-suite test depends on it (not on the reviewed affects-nothing list)");
  });

  it("a module specifier selects its test when any file a loader would try for it is added, and for no other file", () => {
    const M = traced([{ test: "src/l.test.ts", kind: "list", path: "src" }, { test: "src/p.test.ts", kind: "probe", path: "src/new.js" }, { test: "src/o.test.ts", kind: "probe", path: "src/new" }]);
    const runs = (path: string): string[] | string => selected(selectTests(M, changed([path, "A"]), inSuite));
    for (const path of ["src/new.ts", "src/new.tsx", "src/new.mts", "src/new.js"]) expect(runs(path), path).toEqual(["src/l.test.ts", "src/o.test.ts", "src/p.test.ts"]);
    expect(runs("src/new/index.ts")).toEqual(["src/l.test.ts", "src/o.test.ts"]);
    for (const path of ["src/new.md", "src/news.ts", "src/deep/new.ts"]) expect(runs(path), path).toEqual(["src/l.test.ts"]);
  });

  // classifyTrace writes none of these, so a manifest that holds one is not one this code can read for added paths.
  it.each([
    ["over-long", "*".repeat(70_000)],
    ["of two thousand opening brackets", "{a,b,c,d,e}{a,b,c,d,e}" + "[".repeat(2000)],
    ["of sixteen brace groups", "src/" + "{a,b}".repeat(16) + ".ts"],
    ["an inline program", "const x = 1; f()"],
    ["an absolute path", "/home/someone/x.ts"],
  ])("a manifest row with an absent edge that is %s gives FULL when a path was added, without an error, a wait or the edge's text", (_what, edge) => {
    const M = traced([{ test: "src/l.test.ts", kind: "list", path: "src" }]);
    M.tests["src/p.test.ts"] = row({ imports: ["src/p.test.ts"], absent: [edge] });
    const started = performance.now();
    expect(selected(selectTests(M, changed(["src/new.ts", "A"]), inSuite))).toBe("FULL: src/p.test.ts holds an absent edge that cannot be matched against the added paths, so nothing shows which of them it looked for");
    expect(testReaders(M, "src/new.ts").get("src/p.test.ts")).toEqual(["added, and the test's row holds an absent edge that cannot be matched"]);
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(selected(selectTests(M, changed(["SESSION.md", "M"]), inSuite))).toEqual(["src/s.test.ts"]);
  });

  // The reported shape: one test lists src, another looked for a file deep under it, and the row order must not matter.
  it("a file added deep under a listed src selects the test that looked for it, in either record order", () => {
    const records: TraceRecord[] = [{ test: "src/l.test.ts", kind: "list", path: "src" }, { test: "src/p.test.ts", kind: "probe", path: "src/deep/new.ts" }];
    for (const order of [records, [...records].reverse()]) {
      const sel = selectTests(traced(order), changed(["src/deep/new.ts", "A"]), inSuite);
      expect(selected(sel)).toEqual(["src/l.test.ts", "src/p.test.ts"]);
      expect(sel.kind === "selected" && sel.files.get("src/p.test.ts")).toEqual([{ path: "src/deep/new.ts", why: "added where the test looked for src/deep/new.ts" }]);
    }
  });

  it("readdirSync of a directory that existed at the trace selects its lister when main adds a file there", () => {
    const M = traced([{ test: "src/l.test.ts", kind: "list", path: "fixtures" }]);
    expect(M.tests["src/l.test.ts"]!.lists).toEqual(["fixtures"]);
    expect(selected(selectTests(M, changed(["SESSION.md", "M"], ["fixtures/b.json", "A"]), inSuite, undefined, new Set(["SESSION.md"])))).toEqual(["src/l.test.ts", "src/s.test.ts"]);
  });

  it("a child the tracer does not enter, started in the repository, runs on every change", () => {
    const M = traced([{ test: "src/o.test.ts", kind: "opaque", path: "openssl" }]);
    expect(M.tests["src/o.test.ts"]!.opaque).toEqual(["openssl"]);
    expect(selected(selectTests(M, changed(["SESSION.md", "M"]), inSuite, undefined, new Set(["SESSION.md"])))).toEqual(["src/o.test.ts", "src/s.test.ts"]);
  });

  it("a file main modified or deleted that no row names forces nothing: it existed at the trace, so a test that looked at it holds an edge", () => {
    const M = traced([{ test: "src/p.test.ts", kind: "probe", path: "fixtures/a.json" }]);
    expect(M.tests["src/p.test.ts"]!.reads).toEqual(["fixtures/a.json"]);
    const sel = selectTests(traced([]), changed(["SESSION.md", "M"], ["fixtures/a.json", "M"]), inSuite, undefined, new Set(["SESSION.md"]));
    expect(selected(sel)).toEqual(["src/s.test.ts"]);
    expect(sel.kind === "selected" && sel.notOwn.uncovered).toEqual(["fixtures/a.json"]);
  });
});

// GitLab #3824: which package.json edits leave the suite's toolchain alone. Judged on this repository's own file, so a
// script the verify chain gains later is held to the rule without a row here.
describe("packageJsonSuiteChange", () => {
  const REAL = readFileSync(new URL("../package.json", import.meta.url), "utf8");
  type Named = Record<string, string>;
  type Edit = (pkg: { [field: string]: unknown; scripts: Named; dependencies: Named; devDependencies: Named; engines: Named }) => void;
  const edited = (edit: Edit, from = REAL): string => { const pkg = JSON.parse(from) as Parameters<Edit>[0]; edit(pkg); return `${JSON.stringify(pkg, null, 2)}\n`; };

  it.each<[string, Edit]>([
    ["nothing", () => {}],
    ["two new scripts outside the chain", (p) => { p.scripts["prepush:other"] = "true"; p.scripts["zz-report"] = "node x.mjs"; }],
    ["an edited script outside the chain", (p) => { p.scripts["fix-dry-run"] += " --verbose"; }],
    ["a removed script outside the chain", (p) => { delete p.scripts["fix-dry-run"]; }],
    ["the description", (p) => { p.description = "other"; }],
    ["an empty description", (p) => { p.description = ""; }],
    ["the order of the scripts", (p) => { p.scripts = Object.fromEntries(Object.entries(p.scripts).reverse()); }],
    // MEASURED 2026-12-29 in pnpm 11.1.3: script and hook names are matched by exact case.
    ["a chain or install name in another case, which pnpm does not run for it", (p) => { p.scripts.Verify = "true"; p.scripts.Prepare = "true"; }],
  ])("%s changes nothing of the toolchain", (_what, edit) => {
    expect(packageJsonSuiteChange(REAL, edited(edit))).toBeNull();
    expect(packageJsonSuiteChange(edited(edit), REAL)).toBeNull();
  });

  it.each<[string, Edit, string]>([
    ["a dependency", (p) => { p.dependencies.semver = "1.0.0"; }, "`dependencies`"],
    ["a new dev dependency", (p) => { p.devDependencies.zz = "1.0.0"; }, "`devDependencies`"],
    ["the engine", (p) => { p.engines.node = ">=26"; }, "`engines`"],
    ["the pnpm version", (p) => { p.packageManager = "pnpm@12.0.0"; }, "`packageManager`"],
    ["a pnpm setting", (p) => { p.pnpm = { overrides: { semver: "1.0.0" } }; }, "`pnpm`"],
    ["the module type, which Node reads unrecorded", (p) => { p.type = "commonjs"; }, "`type`"],
    ["the version, which pnpm puts in every script's environment", (p) => { p.version = "9.9.9"; }, "`version`"],
    ["a field nobody has classified", (p) => { p.zz = 1; }, "`zz`"],
    ["a field beside a harmless script", (p) => { p.scripts["fix-dry-run"] = "true"; p.imports = {}; }, "`imports`"],
    ["the script that runs the tests", (p) => { p.scripts["test:select"] = `HARVEY_X=1 ${p.scripts["test:select"]}`; }, "script `test:select`"],
    ["the entry script", (p) => { p.scripts.verify = "true"; }, "script `verify`"],
    ["the chain's middle", (p) => { p.scripts["verify:steps"] += " -- pnpm zz"; }, "script `verify:steps`"],
    ["another step of the chain", (p) => { p.scripts.lint = "eslint . --fix"; }, "script `lint`"],
    ["a step the edit takes out of the chain", (p) => { p.scripts["verify:steps"] = p.scripts["verify:steps"]!.replace(" -- pnpm knip", ""); delete p.scripts.knip; }, "script `knip`"],
    ["a hook of the script that runs the tests", (p) => { p.scripts["pretest:select"] = "true"; }, "script `pretest:select`"],
    ["a script a hook of the chain runs", (p) => { p.scripts["fix-dry-run"] = "true"; p.scripts.postverify = "pnpm fix-dry-run"; }, "script `fix-dry-run`"],
    ["an install script", (p) => { p.scripts.prepare = "node x.mjs"; }, "script `prepare`"],
    ["pnpm's own install hook", (p) => { p.scripts["pnpm:devPreinstall"] = "node x.mjs"; }, "script `pnpm:devPreinstall`"],
  ])("%s is a change of the toolchain, in either direction and beside a harmless edit", (_what, edit, names) => {
    const beside: Edit = (p) => { p.description = "other"; p.scripts["zz-report"] = "true"; edit(p); };
    for (const [before, after] of [[REAL, edited(edit)], [edited(edit), REAL], [REAL, edited(beside)]] as const) expect(packageJsonSuiteChange(before, after) ?? "no change").toContain(names);
  });

  // 449-S1-1: the check searched for a first offender and read the empty name, which sorts first, as none found.
  const TOOLCHAIN: Array<[string, Edit, string]> = [
    ["type", (p) => { p.type = "commonjs"; }, "`type`"],
    ["packageManager", (p) => { p.packageManager = "pnpm@12.0.0"; }, "`packageManager`"],
    ["devDependencies", (p) => { p.devDependencies.zz = "1.0.0"; }, "`devDependencies`"],
    ["pnpm overrides", (p) => { p.pnpm = { overrides: { semver: "1.0.0" } }; }, "`pnpm`"],
    ["verify:steps", (p) => { p.scripts["verify:steps"] += " -- pnpm zz"; }, "script `verify:steps`"],
    ["prepare", (p) => { p.scripts.prepare = "node x.mjs"; }, "script `prepare`"],
    ["a pretest:select hook", (p) => { p.scripts["pretest:select"] = "true"; }, "script `pretest:select`"],
  ];
  const own = (target: object, key: string, value: unknown): void => { Object.defineProperty(target, key, { value, enumerable: true, configurable: true, writable: true }); };
  const ODD_NAMES = ["", " ", "\t", "__proto__", "constructor", "toString", "hasOwnProperty", "0", "-r", ".hidden", "/lint/", "zz*", "zz report", "zz\ntest selection: forged", "\u200b", "v\u0435rify"];

  it.each(ODD_NAMES)("a field or script named %j is a change on its own, on either side", (name) => {
    for (const edit of [(p) => own(p, name, "x"), (p) => own(p, name, {}), (p) => own(p, name, null), (p) => own(p.scripts, name, "true"), (p) => own(p.scripts, name, "")] as Edit[]) {
      for (const [before, after] of [[REAL, edited(edit)], [edited(edit), REAL]] as const) {
        const change = packageJsonSuiteChange(before, after);
        expect(change).toContain(`\`${JSON.stringify(name).slice(1, -1)}\``);
        expect(change).not.toContain("\n");
      }
    }
  });

  it.each(TOOLCHAIN)("an odd name beside a changed %s hides nothing, and neither does one both sides hold", (_what, edit, names) => {
    for (const name of ODD_NAMES) {
      for (const put of [(p) => own(p, name, "x"), (p) => own(p.scripts, name, "true")] as Edit[]) {
        expect(packageJsonSuiteChange(REAL, edited((p) => { put(p); edit(p); })) ?? "no change").toContain(names);
        expect(packageJsonSuiteChange(edited(put), edited((p) => { put(p); edit(p); })) ?? "no change").toContain(names);
      }
    }
  });

  it("a description that is no string is a change", () => {
    for (const value of [null, 1, {}, ["x"]]) expect(packageJsonSuiteChange(REAL, edited((p) => { p.description = value; }))).toContain("`description`");
  });

  // The chain is followed by the names its texts spell, so a text that names a script by a pattern or a variable would run one unseen.
  it("every script of the verify chain spells the scripts it runs", () => {
    const scripts = (JSON.parse(REAL) as { scripts: Named }).scripts;
    const chain = Object.keys(scripts).filter((name) => packageJsonSuiteChange(REAL, edited((p) => { p.scripts[name] += " "; })) !== null);
    for (const name of chain) {
      expect(scripts[name], name).toMatch(/^[\w@:.,=/& -]+$/);
      expect(scripts[name], name).not.toMatch(/pnpm (?:run )?(?:\/|-)/);
    }
  });

  it("is a change when either side is not plain JSON, so a repeated key or a script that is no string is never compared", () => {
    const repeated = REAL.replace('  "type": "module",\n', '  "type": "commonjs",\n  "type": "module",\n');
    expect(JSON.parse(repeated)).toEqual(JSON.parse(REAL));
    const repeatedScript = REAL.replace('  "scripts": {\n', '  "scripts": {\n    "verify": "true",\n');
    expect(JSON.parse(repeatedScript)).toEqual(JSON.parse(REAL));
    const scripts = (value: unknown): string => edited((p) => { Object.assign(p, { scripts: value }); });
    const undecodable = edited((p) => { p.description = Buffer.from([0xff]).toString("utf8"); });
    const odds = [repeated, repeatedScript, `${REAL}\n`, `\uFEFF${REAL}`, REAL.replaceAll("\n", "\r\n"), REAL.trimEnd(), "", "{", "[]\n", "null\n", "0\n", '""\n', '"x"\n', "{}\n", undecodable,
      ...[[], null, "", "x", 0, false, { zz: 1 }, { zz: null }, { zz: "" , yy: {} }].map(scripts), edited((p) => { Reflect.deleteProperty(p, "scripts"); })];
    for (const odd of odds) {
      for (const [before, after] of [[REAL, odd], [odd, REAL], [odd, odd]] as const) expect(packageJsonSuiteChange(before, after), odd.slice(0, 40)).toContain("not plain two-space JSON");
    }
  });

  it("starts from `verify`, whose chain holds every script the hosted verify jobs run and reaches the test step", () => {
    const { jobs } = parse(readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8")) as { jobs: Record<string, unknown> };
    const hosted = Object.entries(jobs).filter(([name]) => /^verify(?:-|$)/.test(name)).map(([, job]) => JSON.stringify(job)).join("\n");
    // `pnpm exec` runs an installed program, not a script of package.json.
    const run = [...new Set([...hosted.matchAll(/\bpnpm (?:run )?(?!exec )([\w:-]+)/g)].map((m) => m[1]!))];
    expect(run).toEqual(expect.arrayContaining(["test-deps", "typecheck:measured", "lint", "manifest:log"]));
    const chain = Object.keys((JSON.parse(REAL) as { scripts: Named }).scripts).filter((name) => packageJsonSuiteChange(REAL, edited((p) => { p.scripts[name] += " "; })) !== null);
    expect(chain).toEqual(expect.arrayContaining(["verify", "verify:guarded", "verify:steps", "test:select", "typecheck:measured", "lint"]));
    expect(chain).toEqual(expect.arrayContaining(run));
    expect(chain).not.toContain("prepush");
  });
});

describe("selectTests: fail-safe triggers", () => {
  const M = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"], lists: [""] }) });

  it("no changed paths", () => {
    expect(selectTests(M, [], isSuite)).toEqual({ kind: "full", reason: "no changed paths against the base" });
  });

  it.each([".gitlab-ci.yml", "ci/gitlab/run-unprivileged.sh", "package.json", "pnpm-lock.yaml", "vitest.config.ts", "vitest.test-boundary-yield.ts", "tsconfig.json", "tools/test-deps-trace.mjs", "tools/test-deps.vitest.config.ts", "src/test-deps.ts", "src/test-selection-policy.ts", "src/cli/test-deps.ts", "src/suite-scope.ts", "src/heavy-cli-tests.ts", ".pnpmfile.mjs", "tools/harvey-tsx", ".github/workflows/ci.yml", ".github/actions/prepare/action.yml", ".nvmrc"])(
    "%s changed is always the full suite, even when a row depends on it",
    (path) => {
      const withEdge = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"], reads: [path] }) });
      const sel = selectTests(withEdge, changed([path, "M"], ["src/a.ts", "M"]), isSuite);
      expect(sel.kind).toBe("full");
      expect(sel.kind === "full" && sel.reason).toMatch(new RegExp(`^${path.replace(/[.]/g, "\\.")} changed \\(`));
    },
  );

  // GitLab #3824: the registry's readers are recorded edges; what it does to the suite is read from vitest, not from the manifest.
  it("the heavy-test registry is judged by its readers like any other file, and FULL when it has none", () => {
    const registry = "src/heavy-test-workloads.json";
    const read = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"], reads: [registry] }), "src/b.test.ts": row({ imports: ["src/b.test.ts"] }) });
    const sel = selectTests(read, changed([registry, "M"]), isSuite);
    expect(sel.kind === "selected" && Object.fromEntries(sel.files)).toEqual({ "src/a.test.ts": [{ path: registry, why: "read at runtime" }] });
    expect(selectTests(M, changed([registry, "M"]), isSuite)).toMatchObject({ kind: "full", reason: /^src\/heavy-test-workloads\.json changed and no light-suite test depends on it/ });
  });

  it("a package.json edit read as leaving the toolchain alone selects its readers, and is FULL beside another toolchain edit or with no reader", () => {
    const read = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"], children: ["package.json"] }), "src/b.test.ts": row({ imports: ["src/b.test.ts"] }) });
    const select = (from: Manifest, paths: string[], untouched?: ReadonlySet<string>) => selectTests(from, changed(...paths.map((path): [string, "M"] => [path, "M"])), isSuite, undefined, undefined, undefined, undefined, untouched);
    const untouched = new Set(["package.json"]);
    const sel = select(read, ["package.json"], untouched);
    expect(sel.kind === "selected" && [...sel.files.keys()]).toEqual(["src/a.test.ts"]);
    expect(select(read, ["package.json"])).toMatchObject({ kind: "full", reason: /^package\.json changed \(/ });
    for (const order of [["package.json", "pnpm-lock.yaml"], ["pnpm-lock.yaml", "package.json"]]) expect(select(read, order, untouched)).toMatchObject({ kind: "full", reason: /^pnpm-lock\.yaml changed \(/ });
    expect(select(M, ["package.json"], untouched)).toMatchObject({ kind: "full", reason: /^package\.json changed and no light-suite test depends on it/ });
  });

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

  it("a light-suite test file with no manifest row runs when the diff adds it, and is FULL when it does not", () => {
    const added = selectTests(M, changed(["src/b.test.ts", "A"]), isSuite);
    expect(added.kind === "selected" && Object.fromEntries(added.files)).toEqual({
      "src/a.test.ts": [{ path: "src/b.test.ts", why: "added under listed <repo root>/" }],
      "src/b.test.ts": [{ path: "src/b.test.ts", why: "a light-suite test with no manifest row: it runs" }],
    });
    expect(selectTests(M, changed(["src/b.test.ts", "M"]), isSuite)).toEqual({ kind: "full", reason: "src/b.test.ts is a light-suite test with no manifest row that this diff does not add (manifest stale)" });
    expect(selectTests(M, changed(["src/b.test.ts", "D"]), isSuite)).toMatchObject({ kind: "full", reason: /was removed and no light-suite test depends on it/ });
  });

  it("a deleted test that still has a row is not selected: the suite no longer collects it", () => {
    const both = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"] }), "src/c.test.ts": row({ imports: ["src/c.test.ts", "src/a.ts"] }) });
    const sel = selectTests(both, changed(["src/c.test.ts", "D"], ["src/a.ts", "M"]), isSuite);
    expect(sel.kind === "selected" && [...sel.files.keys()]).toEqual(["src/a.test.ts"]);
  });

  it("the base comes from the explicit variable or a merge-request pipeline; main, schedules and bare runs are full", () => {
    expect(selectionBase({})).toEqual({ full: "no selection base (not a merge-request or pull-request run and HARVEY_TEST_SELECTION_BASE unset)" });
    expect(selectionBase({ HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ base: "abc" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: "def" })).toEqual({ base: "def" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "merge_request_event" })).toMatchObject({ full: expect.stringMatching(/no selection base/) });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "pipeline on the default branch main" });
    expect(selectionBase({ CI_PIPELINE_SOURCE: "schedule", CI_MERGE_REQUEST_DIFF_BASE_SHA: "def", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "scheduled pipeline" });
    expect(selectionBase({ HARVEY_TEST_SELECTION: "full", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ full: "HARVEY_TEST_SELECTION=full" });
  });

  it("a full run publishes the manifest on the default branch, on a schedule and on request; a merge-request or bare run does not (GitLab #1688)", () => {
    expect(publishReason({ CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" })).toBe("pipeline on the default branch main");
    expect(publishReason({ CI_PIPELINE_SOURCE: "schedule", HARVEY_SCHEDULE_KIND: "light" })).toBe("scheduled pipeline");
    expect(publishReason({ HARVEY_TEST_DEPS_TRACE: "1" })).toBe("HARVEY_TEST_DEPS_TRACE=1");
    expect(publishReason({ CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: "def" })).toBeNull();
    // The version every selecting run trusts is written only from a pipeline on the default branch (push or schedule); a traced merge-request pipeline or a local trace is refused in code, and a probe version is not.
    expect(publishVersion({ CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" })).toEqual({ version: "main" });
    expect(publishVersion({ CI_PIPELINE_SOURCE: "schedule", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" })).toEqual({ version: "main" });
    expect(publishVersion({ CI: "true", CI_PIPELINE_SOURCE: "merge_request_event", CI_COMMIT_BRANCH: "feature/x", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_DEPS_TRACE: "1" })).toEqual({ reason: "refusing to publish test-deps-manifest/main from branch feature/x: only a pipeline on the default branch publishes that version" });
    expect(publishVersion({ CI: "true", CI_PIPELINE_SOURCE: "merge_request_event", CI_DEFAULT_BRANCH: "main" })).toEqual({ reason: expect.stringContaining("from a pipeline with no branch") });
    expect(publishVersion({ HARVEY_TEST_DEPS_TRACE: "1" })).toEqual({ reason: expect.stringContaining("from outside CI") });
    expect(publishVersion({ CI_COMMIT_BRANCH: "feature/x", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_DEPS_PACKAGE_VERSION: "probe" })).toEqual({ version: "probe" });
    expect(publishReason({ CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "topic", CI_DEFAULT_BRANCH: "main" })).toBeNull();
    expect(publishReason({})).toBeNull();
  });

  // GitLab #2647: a merge-request pipeline's job token can PUT to the same package and version as main
  // (MR !131 did, to a probe version, HTTP 201), so trust comes from the pipeline GitLab recorded against
  // the exact bytes downloaded, never from the publisher's own check.
  describe("trustedPublication (GitLab #2647)", () => {
    const FILE = "test-deps-manifest.json.gz";
    const COMMIT = "a".repeat(40);
    const main = { file_name: FILE, file_sha256: "good", pipelines: [{ id: 1, ref: "main", sha: COMMIT }] };
    const forged = { file_name: FILE, file_sha256: "forged", pipelines: [{ id: 2, ref: "refs/merge-requests/9/head", sha: "b".repeat(40) }] };
    const forgedClaimingMain = { file_name: FILE, file_sha256: "forged", pipelines: [{ id: 3, ref: "refs/merge-requests/9/head", sha: COMMIT }] };
    const branch = { file_name: FILE, file_sha256: "forged", pipelines: [{ id: 4, ref: "renovate/x", sha: COMMIT }] };
    const unrecorded = { file_name: FILE, file_sha256: "forged", pipelines: [] };

    it("trusts the bytes a default-branch pipeline at the manifest's commit published, whatever else the package holds and in any order", () => {
      for (const files of [[main], [forged, main], [main, forged], [forged, branch, main, unrecorded], [unrecorded, main, branch]]) {
        expect(trustedPublication(files, FILE, "good", COMMIT, "main")).toEqual({ pipeline: 1 });
      }
      // Byte-identical copies from elsewhere change nothing: the bytes are main's either way.
      expect(trustedPublication([{ ...main, pipelines: [{ id: 5, ref: "feature/x", sha: COMMIT }] }, main], FILE, "good", COMMIT, "main")).toEqual({ pipeline: 1 });
    });

    it("refuses bytes a merge-request, branch, or unrecorded publish produced, in any order beside main's file", () => {
      for (const files of [[forged], [main, forged], [forged, main], [forgedClaimingMain, main], [main, branch, forgedClaimingMain], [unrecorded, main]]) {
        const verdict = trustedPublication(files, FILE, "forged", COMMIT, "main");
        expect(verdict, JSON.stringify(files)).toEqual({ reason: expect.stringContaining("not by a pipeline on main at the manifest's commit") });
      }
      expect(trustedPublication([unrecorded], FILE, "forged", COMMIT, "main")).toEqual({ reason: expect.stringContaining("published by no recorded pipeline") });
      expect(trustedPublication([forgedClaimingMain], FILE, "forged", COMMIT, "main")).toEqual({ reason: expect.stringContaining("pipeline 3 on refs/merge-requests/9/head") });
    });

    it("refuses main's bytes when the manifest names another commit, an unlisted file, or another file name", () => {
      expect(trustedPublication([main], FILE, "good", "c".repeat(40), "main")).toEqual({ reason: expect.stringContaining("pipeline 1 on main at") });
      expect(trustedPublication([main], FILE, "unlisted", COMMIT, "main")).toEqual({ reason: expect.stringContaining("is listed in the package, so its publisher is unknown") });
      expect(trustedPublication([{ ...main, file_name: "other.gz" }], FILE, "good", COMMIT, "main")).toEqual({ reason: expect.stringContaining("publisher is unknown") });
      expect(trustedPublication([main], FILE, "good", COMMIT, "trunk")).toEqual({ reason: expect.stringContaining("not by a pipeline on trunk") });
    });
  });

  // GitLab #2722: on GitHub the event payload stands in for GitLab's CI_ variables. Each row builds the
  // variables and payload a real run of that event carries, and reads them through githubRun.
  describe("GitHub runs (GitLab #2722)", () => {
    const BASE = "b".repeat(40);
    const MERGE_BASE = "c".repeat(40);
    function gh(event: string, ref: string, payload: unknown, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
      return { GITHUB_ACTIONS: "true", CI: "true", GITHUB_EVENT_NAME: event, GITHUB_REF: ref, GITHUB_EVENT_PATH: `/payload/${event}`, PAYLOAD: JSON.stringify(payload), ...extra };
    }
    const read = (env: NodeJS.ProcessEnv) => (path: string): string => { if (path !== env.GITHUB_EVENT_PATH || env.PAYLOAD === undefined) throw new Error("ENOENT"); return env.PAYLOAD; };
    const run = (env: NodeJS.ProcessEnv) => githubRun(env, read(env));
    const repository = { default_branch: "main" };
    const pr = gh("pull_request", "refs/pull/7/merge", { repository, pull_request: { base: { sha: BASE } } });
    const mainPush = gh("push", "refs/heads/main", { repository });
    const mainManual = gh("workflow_dispatch", "refs/heads/main", { repository });
    const probe = gh("push", "refs/heads/gh-ci/sweep-2722", { repository });
    const schedule = gh("schedule", "refs/heads/main", { schedule: "0 3 * * *" });
    const mergeBase = (ref: string): string | null => (ref === "origin/main" ? MERGE_BASE : null);

    it("reads the event, default branch and pull-request base from the payload, and nothing from an unreadable one", () => {
      expect(run(pr)).toEqual({ event: "pull_request", defaultBranch: "main", onDefaultBranch: false, pullRequestBase: BASE, pullRequestHead: null, otherBranch: null });
      expect(run(mainPush)).toEqual({ event: "push", defaultBranch: "main", onDefaultBranch: true, pullRequestBase: null, pullRequestHead: null, otherBranch: null });
      expect(run(probe)).toEqual({ event: "push", defaultBranch: "main", onDefaultBranch: false, pullRequestBase: null, pullRequestHead: null, otherBranch: "gh-ci/sweep-2722" });
      expect(run(schedule)).toMatchObject({ onDefaultBranch: true, defaultBranch: null });
      expect(run({ ...pr, PAYLOAD: undefined })).toEqual({ event: "pull_request", defaultBranch: null, onDefaultBranch: false, pullRequestBase: null, pullRequestHead: null, otherBranch: null });
      expect(run(gh("pull_request", "refs/pull/7/merge", { pull_request: { base: { sha: "not-a-sha" } } }))?.pullRequestBase).toBeNull();
      // A push of a branch the payload does not call the default one is never main's run, whatever its name.
      expect(run(gh("push", "refs/heads/main", { repository: { default_branch: "trunk" } }))).toMatchObject({ onDefaultBranch: false, otherBranch: "main" });
      expect(githubRun({ GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main" })).toBeNull();
    });

    it("selects against a pull request's base or a branch run's merge base; main, schedules and runs with no base are FULL", () => {
      expect(selectionBase(pr, run(pr), mergeBase)).toEqual({ base: BASE });
      expect(selectionBase(probe, run(probe), mergeBase)).toEqual({ base: MERGE_BASE });
      expect(selectionBase(probe, run(probe), () => null)).toEqual({ full: "no selection base (a GitHub push run of gh-ci/sweep-2722 with no merge base with origin/main)" });
      expect(selectionBase(mainPush, run(mainPush), mergeBase)).toEqual({ full: "pipeline on the default branch main" });
      expect(selectionBase(mainManual, run(mainManual), mergeBase)).toEqual({ full: "pipeline on the default branch main" });
      expect(selectionBase(schedule, run(schedule), mergeBase)).toEqual({ full: "scheduled pipeline" });
      const unreadable = { ...pr, PAYLOAD: undefined };
      expect(selectionBase(unreadable, run(unreadable), mergeBase)).toEqual({ full: "no selection base (a GitHub pull_request run with no pull-request base in its event payload)" });
      const noDefault = gh("push", "refs/heads/gh-ci/x", {});
      expect(selectionBase(noDefault, run(noDefault), mergeBase)).toEqual({ full: "no selection base (a GitHub push run of gh-ci/x whose event payload names no default branch)" });
      expect(verifyDiffBase(pr, run(pr))).toBe(BASE);
      expect(verifyDiffBase(probe, run(probe))).toBeNull();
      expect(verifyDiffBase({ ...pr, HARVEY_TEST_SELECTION_BASE: "explicit" }, run(pr))).toBe("explicit");
    });

    it("runs everything on a rerun, so a killed full run cannot be followed by a passing partial one (GitLab #3296)", () => {
      expect(selectionBase({ ...pr, GITHUB_RUN_ATTEMPT: "1" }, run(pr), mergeBase)).toEqual({ base: BASE });
      const full = { full: "attempt 2 of a GitHub run: an earlier attempt may have selected more than this one would, so a rerun runs everything" };
      expect(selectionBase({ ...pr, GITHUB_RUN_ATTEMPT: "2" }, run(pr), mergeBase)).toEqual(full);
      expect(selectionBase({ ...probe, GITHUB_RUN_ATTEMPT: "2", HARVEY_TEST_SELECTION_BASE: "explicit" }, run(probe), mergeBase)).toEqual(full);
      expect(selectionBase({ GITHUB_RUN_ATTEMPT: "2", HARVEY_TEST_SELECTION_BASE: "abc" })).toEqual({ base: "abc" });
    });

    it("publishes from a push or manual run of the default branch only, and refuses every other run before any write", () => {
      expect(publishReason(mainPush, run(mainPush))).toBe("GitHub push run of the default branch main");
      expect(publishReason(mainManual, run(mainManual))).toBe("GitHub workflow_dispatch run of the default branch main");
      expect(publishVersion(mainPush, run(mainPush))).toEqual({ version: "main" });
      for (const env of [pr, probe, schedule, { ...mainPush, PAYLOAD: undefined }]) {
        expect(publishReason(env, run(env)), env.GITHUB_EVENT_NAME).toBeNull();
        expect(publishVersion(env, run(env))).toEqual({ reason: expect.stringContaining("only a push or manual run of the default branch publishes it") });
      }
      expect(publishVersion(probe, run(probe))).toEqual({ reason: "refusing to publish test-deps-manifest/main from a GitHub push run of branch gh-ci/sweep-2722: only a push or manual run of the default branch publishes it" });
      expect(publishVersion({ ...mainPush, HARVEY_TEST_DEPS_PACKAGE_VERSION: "probe" }, run(mainPush))).toEqual({ reason: expect.stringContaining("GitHub keeps only main's manifest") });
    });

    // ci.yml's runtime-freshness and push-digest jobs diff against this; an empty base would skip their checks.
    it("gives a CI job the pull request's base or a branch run's merge base, and names why when there is none", () => {
      expect(ciDiffBase(pr, run(pr), mergeBase)).toEqual({ base: BASE, why: "the pull request's base" });
      expect(ciDiffBase(probe, run(probe), mergeBase)).toEqual({ base: MERGE_BASE, why: "the merge base with origin/main (GitHub push run of gh-ci/sweep-2722, no pull request)" });
      expect(ciDiffBase({ CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: BASE }, null, mergeBase)).toEqual({ base: BASE, why: "the recorded diff base" });
      const unreadable = { ...pr, PAYLOAD: undefined };
      expect(ciDiffBase(unreadable, run(unreadable), mergeBase)).toEqual({ none: "a GitHub pull_request run with no pull-request base" });
      expect(ciDiffBase(probe, run(probe), () => null)).toEqual({ none: "a GitHub push run of gh-ci/sweep-2722 with no merge base with origin/main" });
      const noDefault = gh("push", "refs/heads/gh-ci/x", {});
      expect(ciDiffBase(noDefault, run(noDefault), mergeBase)).toEqual({ none: "a GitHub push run of gh-ci/x whose event payload names no default branch" });
      expect(ciDiffBase(mainPush, run(mainPush), mergeBase)).toEqual({ none: "a GitHub push run with no pull-request base on the default branch" });
      expect(ciDiffBase({}, null, mergeBase)).toEqual({ none: "not a merge-request or pull-request run and HARVEY_TEST_SELECTION_BASE unset" });
    });
  });

  // GitLab #2722: any run can upload an artifact of any name, a pull request's (with its own copy of the
  // workflow) and a fork's (from a branch the fork may call main) included. Trust comes from what GitHub
  // records about the run that uploaded the downloaded bytes, never from the artifact's name.
  describe("trustedGithubPublication and githubManifestCandidate (GitLab #2722)", () => {
    const NAME = "test-deps-manifest.json.gz";
    const REPO = 100;
    const FORK = 200;
    const COMMIT = "a".repeat(40);
    const artifact = (id: number, created: string, run: Partial<NonNullable<GithubArtifactRecord["workflow_run"]>>, extra: Partial<GithubArtifactRecord> = {}): GithubArtifactRecord => ({
      id, name: NAME, expired: false, digest: "sha256:good", created_at: created, archive_download_url: `https://api.github.com/repos/o/r/actions/artifacts/${id}/zip`,
      workflow_run: { id: id * 10, repository_id: REPO, head_repository_id: REPO, head_branch: "main", head_sha: COMMIT, ...run }, ...extra,
    });
    const mainOld = artifact(1, "2026-12-01T00:00:00Z", {});
    const mainNew = artifact(2, "2026-12-02T00:00:00Z", {});
    const pullRequest = artifact(3, "2026-12-03T00:00:00Z", { head_branch: "feature/x" });
    const forkMain = artifact(4, "2026-12-04T00:00:00Z", { head_repository_id: FORK });
    const probeBranch = artifact(5, "2026-12-05T00:00:00Z", { head_branch: "gh-ci/x" });
    const expired = artifact(6, "2026-12-06T00:00:00Z", {}, { expired: true });
    const otherName = artifact(7, "2026-12-07T00:00:00Z", {}, { name: "report-pdf-acceptance" });
    const run = (a: GithubArtifactRecord, extra: Partial<GithubRunRecord> = {}): GithubRunRecord => ({
      id: a.workflow_run!.id, path: ".github/workflows/ci.yml", event: "push", head_branch: "main", head_sha: COMMIT, repository: { id: REPO }, head_repository: { id: REPO }, ...extra,
    });

    it("downloads the newest default-branch artifact of this repository, whatever else the list holds and in any order", () => {
      const all = [mainOld, mainNew, pullRequest, forkMain, probeBranch, expired, otherName];
      for (const list of [all, [...all].reverse(), [pullRequest, mainOld, forkMain, mainNew, otherName, expired, probeBranch]]) {
        expect(githubManifestCandidate(list, NAME, REPO, "main")?.id, JSON.stringify(list.map((a) => a.id))).toBe(2);
      }
      expect(githubManifestCandidate([pullRequest, forkMain, probeBranch, expired, otherName], NAME, REPO, "main")).toBeNull();
      expect(githubManifestCandidate([mainNew], NAME, REPO, "trunk")).toBeNull();
    });

    it("takes the newer run's artifact when an older run of main uploaded after it (GitLab #3888)", () => {
      const newerRun = artifact(11, "2026-12-08T00:00:00Z", { id: 200 });
      const olderRunUploadedLater = artifact(12, "2026-12-08T00:10:00Z", { id: 100 });
      for (const list of [[newerRun, olderRunUploadedLater], [olderRunUploadedLater, newerRun]]) {
        expect(githubManifestCandidate(list, NAME, REPO, "main")?.id).toBe(11);
      }
      const rerunUpload = artifact(13, "2026-12-08T00:20:00Z", { id: 200 });
      expect(githubManifestCandidate([newerRun, rerunUpload, olderRunUploadedLater], NAME, REPO, "main")?.id).toBe(13);
    });

    it("trusts the bytes of a push or manual run of ci.yml in this repository on main at the manifest's commit", () => {
      expect(trustedGithubPublication(mainNew, run(mainNew), "good", COMMIT, REPO, "main")).toEqual({ run: 20 });
      expect(trustedGithubPublication(mainNew, run(mainNew, { event: "workflow_dispatch" }), "good", COMMIT, REPO, "main")).toEqual({ run: 20 });
    });

    it("refuses bytes whose digest, run, repository, workflow, event, branch or commit is not main's", () => {
      const refused: Array<[string, GithubArtifactRecord, GithubRunRecord, string, string]> = [
        ["bytes that differ from the recorded digest", mainNew, run(mainNew), "forged", "but GitHub records digest sha256:good"],
        ["an artifact with no recorded digest", { ...mainNew, digest: undefined }, run(mainNew), "good", "GitHub records no digest"],
        ["a run other than the artifact's", mainNew, run(mainNew, { id: 999 }), "good", "it is not the run the artifact names (20)"],
        ["a fork's pull request from its own main", forkMain, run(forkMain, { event: "pull_request", head_repository: { id: FORK } }), "good", "it is not a run of this repository's own code (100); its event is not push or workflow_dispatch"],
        ["a pull request's run that claims main", mainNew, run(mainNew, { event: "pull_request" }), "good", "its event is not push or workflow_dispatch"],
        ["another workflow on main", mainNew, run(mainNew, { path: ".github/workflows/other.yml" }), "good", "it is not a run of .github/workflows/ci.yml"],
        ["a scheduled run", mainNew, run(mainNew, { event: "schedule" }), "good", "its event is not push or workflow_dispatch"],
        ["a branch push", probeBranch, run(probeBranch, { head_branch: "gh-ci/x" }), "good", "it is not on main"],
        ["main's run at another commit", mainNew, run(mainNew, { head_sha: "c".repeat(40) }), "good", `it is not at the manifest's commit ${COMMIT}`],
      ];
      for (const [what, a, r, sha, says] of refused) {
        const verdict = trustedGithubPublication(a, r, sha, COMMIT, REPO, "main");
        expect(verdict, what).toEqual({ reason: expect.stringContaining(says) });
      }
      expect(trustedGithubPublication(mainNew, run(mainNew), "good", COMMIT, REPO, "trunk")).toEqual({ reason: expect.stringContaining("it is not on trunk") });
    });
  });

  it("parses git name-status with renames expanded and unknown letters treated as modified", () => {
    expect(parseNameStatus("M\tsrc/a.ts\nA\tsrc/new.ts\nD\tsrc/old.ts\nT\tsrc/mode.ts\n\n")).toEqual([
      { path: "src/a.ts", status: "M" }, { path: "src/new.ts", status: "A" }, { path: "src/old.ts", status: "D" }, { path: "src/mode.ts", status: "M" },
    ]);
    expect(parseNameStatus("A\tpackage.json \nA\t package.json\n").map((c) => c.path)).toEqual(["package.json ", " package.json"]);
  });
});

describe("policy", () => {
  it("every rule carries a reason and the two lists do not overlap", () => {
    for (const rule of [...ALWAYS_FULL, ...AFFECTS_NOTHING]) expect(rule.reason.length).toBeGreaterThan(10);
    expect(alwaysFullReason(".gitignore")).not.toBeNull();
    // 511-R1-3: `git ls-files --exclude-standard` reads a nested .gitignore as it reads the root one.
    expect(alwaysFullReason("src/.gitignore")).not.toBeNull();
    expect(alwaysFullReason("site/.gitignore")).not.toBeNull();
    expect(alwaysFullReason("src/zz.gitignore")).toBeNull();
    expect(alwaysFullReason("src/test-deps.test.ts")).not.toBeNull();
    expect(alwaysFullReason("src/testing-helpers.ts")).toBeNull();
    expect(affectsNothingReason("src/findings.ts")).toBeNull();
    expect(MANIFEST_PATH.startsWith(`${VERIFY_ARTIFACT_DIR}/`)).toBe(true);
  });
});

// GitLab #1683: a setupFile runs in every worker, so it affects every test whether or not an old
// manifest row recorded it. The list is read from the real config so a new entry is covered the day it is added.
describe("setup files force the full suite", () => {
  const test = lightConfig.test ?? {};
  const entries = [test.setupFiles ?? [], test.globalSetup ?? []].flat().map((entry) => String(entry).replace(/^\.\//, ""));

  it("reads a non-empty set of setup files from vitest.config.ts", () => {
    expect(entries.length).toBeGreaterThan(0);
  });

  it.each(entries)("%s is an always-full trigger and selects FULL", (path) => {
    expect(alwaysFullReason(path), `${path} is a vitest setup file but no ALWAYS_FULL rule matches it`).not.toBeNull();
    const selection = selectTests(manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"] }) }), changed([path, "M"]), isSuite);
    expect(selection.kind).toBe("full");
  });
});

// GitLab #1603 criterion 4, kept where the manifest is produced (GitLab #1688): the CLI refuses to
// publish a trace that fails these, and a selecting run falls back to FULL on a fetched one that does.
describe("manifestControls", () => {
  const ci = ".gitlab-ci.yml";
  function publishable(): Manifest {
    return manifest({
      "src/scored-gates.test.ts": row({ imports: ["src/scored-gates.test.ts"], reads: [ci] }),
      "src/ci-liveness.test.ts": row({ imports: ["src/ci-liveness.test.ts"], reads: [ci], children: [ci] }),
      "src/a.test.ts": row({ imports: ["src/a.test.ts", "src/a.ts"], reads: ["src/data.json"], children: ["src/cli/tool.ts"], lists: ["briefs"], content: ["docs"] }),
    });
  }

  it("passes a manifest with the #1105 CI readers, a child-only read, a src/ data read, self-imports and receipts for every edge", () => {
    expect(manifestControls(publishable())).toEqual([]);
  });

  it("(a) names a CI reader that lost its .gitlab-ci.yml edge or its row", () => {
    const lost = publishable();
    lost.tests["src/scored-gates.test.ts"] = row({ imports: ["src/scored-gates.test.ts"] });
    expect(manifestControls(lost)).toEqual(["control (a): src/scored-gates.test.ts no longer reads .gitlab-ci.yml"]);
    delete lost.tests["src/ci-liveness.test.ts"];
    expect(manifestControls(lost)).toContain("control (a): no row for src/ci-liveness.test.ts");
  });

  it("(b) and (c) fail when no row shows a child-only read or a src/ file read as data", () => {
    const noChild = publishable();
    noChild.tests["src/a.test.ts"] = row({ imports: ["src/a.test.ts"], reads: ["src/data.json"] });
    expect(manifestControls(noChild)).toEqual(["control (b): no row has a child-process read its parent did not make"]);
    const noData = publishable();
    noData.tests["src/a.test.ts"] = row({ imports: ["src/a.test.ts"], children: ["src/cli/tool.ts"] });
    expect(manifestControls(noData)).toEqual(["control (c): no row reads a src/ file as data without importing it"]);
  });

  it("a row without its own import, or an edge without a receipt, is named", () => {
    const m = publishable();
    m.tests["src/a.test.ts"] = row({ imports: ["src/a.ts"], reads: ["src/data.json"], children: ["src/cli/tool.ts"] });
    delete m.paths["src/data.json"];
    delete m.listings["briefs"];
    m.tests["src/b.test.ts"] = row({ imports: ["src/b.test.ts"], lists: ["briefs"], content: ["docs"] });
    m.paths["src/b.test.ts"] = "x";
    delete m.contents["docs"];
    expect(manifestControls(m)).toEqual([
      "row src/a.test.ts does not import its own file",
      "row src/a.test.ts names src/data.json (reads) with no receipt",
      "row src/b.test.ts names briefs/ (lists) with no receipt",
      "row src/b.test.ts names docs/ (content) with no receipt",
    ]);
  });
});

describe("main-only test files (GitLab #3782)", () => {
  const gates = JSON.parse(readFileSync(new URL("../ci/gitlab/push-time-gates.json", import.meta.url), "utf8")) as { wholeTreeTestFiles: Array<{ path: string }> };
  const problems = (paths: readonly string[]): string[] => paths.flatMap((path) => [
    ...(existsSync(new URL(`../${path}`, import.meta.url)) ? [] : [`${path}: does not exist`]),
    ...(gates.wholeTreeTestFiles.some((gate) => gate.path === path) ? [`${path}: is a push-time gate`] : []),
    ...(classifyTestFile(path).kind === "suite" && !HEAVY_CLI_TESTS.includes(path) && !path.endsWith(".pg.test.ts") ? [] : [`${path}: is not a light-suite file`]),
  ]);

  it("every listed file exists, is a light-suite file, is no push-time gate and cites its approval", () => {
    expect(problems(MAIN_ONLY_TESTS.map((t) => t.path))).toEqual([]);
    for (const { reason } of MAIN_ONLY_TESTS) expect(reason).toMatch(/\(GitLab #378[12], John, 2026-12-26\)$/);
  });

  it("leaves the exhaustive review-scope parts to main and keeps the fast part on pull requests (GitLab #3781)", () => {
    const listed = MAIN_ONLY_TESTS.map((t) => t.path).filter((path) => path.startsWith("src/review-scope"));
    expect(listed).toEqual(["manifests", "supply-chain", "gate", "rule-code", "rule-code-newer-main", "rule-code-data"].map((part) => `src/review-scope-${part}.test.ts`));
  });

  it("that check names a missing file, a push-time gate and a heavy file", () => {
    expect(problems(["src/no-such.test.ts"])).toEqual(["src/no-such.test.ts: does not exist"]);
    expect(problems(["src/fs-walk.test.ts"])).toEqual(["src/fs-walk.test.ts: is a push-time gate"]);
    expect(problems([HEAVY_CLI_TESTS[0]!])).toEqual([`${HEAVY_CLI_TESTS[0]!}: is not a light-suite file`]);
  });

  const only = new Set(["src/b.test.ts"]);
  const M = manifest({
    "src/a.test.ts": row({ imports: ["src/a.test.ts"], reads: ["src/data.json"] }),
    "src/b.test.ts": row({ imports: ["src/b.test.ts", "src/shared.ts"], reads: ["briefs/one.md"] }),
  });
  const split = (all: Array<[string, ChangedPath["status"]]>, own: string[], of: Manifest = M) => mainOnlyLeftOut(of, changed(...all), isSuite, new Set(own), only);

  it("leaves a listed file out of a FULL run only when the change's own paths touch none of its inputs", () => {
    expect(split([["notes.txt", "M"]], ["notes.txt"]).leftOut).toEqual(["src/b.test.ts"]);
    expect(split([["briefs/one.md", "M"]], ["briefs/one.md"]).leftOut).toEqual([]);
    expect(split([["src/shared.ts", "M"]], ["src/shared.ts"]).leftOut).toEqual([]);
    // Data main moved after the trace records no new input; code the test loads may.
    expect(split([["briefs/one.md", "M"], ["notes.txt", "M"]], ["notes.txt"]).leftOut).toEqual(["src/b.test.ts"]);
    expect(split([["src/shared.ts", "M"], ["notes.txt", "M"]], ["notes.txt"])).toEqual({ leftOut: [], runs: [{ test: "src/b.test.ts", why: "code it loads, src/shared.ts, differs from the manifest's commit, so what it reads now is not recorded" }] });
  });

  it("runs a listed file that has no manifest row", () => {
    const none = manifest({ "src/a.test.ts": row({ imports: ["src/a.test.ts"] }) });
    expect(split([["notes.txt", "M"]], ["notes.txt"], none)).toEqual({ leftOut: [], runs: [{ test: "src/b.test.ts", why: "it has no manifest row, so its inputs are not known" }] });
  });

  it.each(["pnpm-lock.yaml", "vitest.config.ts"])("runs a listed file when the change's own paths include %s, whatever its row shows", (path) => {
    const result = split([[path, "M"]], [path]);
    expect(result.leftOut).toEqual([]);
    expect(result.runs).toEqual([{ test: "src/b.test.ts", why: `this change touches ${path} (${alwaysFullReason(path)!}), so a missing edge does not show this file is unaffected` }]);
  });

  it("does not run a listed file for an ALWAYS_FULL path only main changed", () => {
    expect(split([["pnpm-lock.yaml", "M"], ["notes.txt", "M"]], ["notes.txt"]).leftOut).toEqual(["src/b.test.ts"]);
  });

  it("only a pull request or merge request run is one that leaves files out", () => {
    const github = (event: string): NodeJS.ProcessEnv => ({ GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: event, GITHUB_REF: "refs/heads/main" });
    const unread = (): string => "{}";
    expect(isPullRequestRun({}, githubRun(github("pull_request"), unread))).toBe(true);
    expect(isPullRequestRun({ CI_PIPELINE_SOURCE: "merge_request_event" }, null)).toBe(true);
    for (const event of ["push", "schedule", "workflow_dispatch"]) expect(isPullRequestRun({}, githubRun(github(event), unread)), event).toBe(false);
    for (const env of [{}, { CI_PIPELINE_SOURCE: "push" }, { CI_PIPELINE_SOURCE: "schedule" }]) expect(isPullRequestRun(env, null)).toBe(false);
  });
});

describe("declared non-input markers (GitLab #3782)", () => {
  const M = manifest({
    "src/a.test.ts": row({ imports: ["src/a.test.ts"], reads: ["src/data.json"], repo: ["git status"] }),
    "src/b.test.ts": row({ imports: ["src/b.test.ts"], reads: ["briefs/one.md"], repo: ["git status"] }),
  });
  const declared = new Map([["src/b.test.ts", new Set(["git status"])]]);
  const select = (path: string, of: Manifest = M, entries: ReadonlyMap<string, ReadonlySet<string>> | undefined = declared) => {
    const selection = selectTests(of, changed([path, "M"]), isSuite, undefined, new Set([path]), undefined, entries);
    if (selection.kind !== "selected") throw new Error(selection.reason);
    return { run: [...selection.files.keys()].sort(), leftOut: selection.declaredLeftOut, undeclared: selection.undeclared, text: formatSelection(selection, COMMIT, 1) };
  };

  it("leaves the declared file out on a change that touches none of its recorded inputs, and only that file", () => {
    expect(select("src/data.json")).toMatchObject({ run: ["src/a.test.ts"], leftOut: ["src/b.test.ts"], undeclared: [] });
    expect(select("src/data.json").text).toContain("test selection: left out on this pull request run: src/b.test.ts (declared inputs, GitLab #3782");
  });

  it("runs the declared file when a recorded input changes, or the file itself", () => {
    for (const path of ["briefs/one.md", "src/b.test.ts"]) expect(select(path), path).toMatchObject({ run: ["src/a.test.ts", "src/b.test.ts"], leftOut: [] });
  });

  it.each([["repo", "git log"], ["opaque", "semgrep"]] as const)("keeps the declared file when its row carries an undeclared %s marker", (kind, marker) => {
    const more = manifest({ "src/a.test.ts": M.tests["src/a.test.ts"]!, "src/b.test.ts": row({ imports: ["src/b.test.ts"], repo: ["git status"], [kind]: kind === "repo" ? [marker, "git status"] : [marker] }) });
    const result = select("src/data.json", more);
    expect(result).toMatchObject({ run: ["src/a.test.ts", "src/b.test.ts"], leftOut: [], undeclared: [{ test: "src/b.test.ts", markers: [marker] }] });
    expect(result.text).toContain(`test selection: declared file runs: src/b.test.ts (its row carries \`${marker}\``);
  });

  it("changes nothing when no declaration is passed, which is every run but a pull request's", () => {
    const none = selectTests(M, changed(["src/data.json", "M"]), isSuite, undefined, new Set(["src/data.json"]));
    expect(none.kind === "selected" && [...none.files.keys()].sort()).toEqual(["src/a.test.ts", "src/b.test.ts"]);
    expect(none.kind === "selected" && none.declaredLeftOut).toEqual([]);
  });

  const gates = JSON.parse(readFileSync(new URL("../ci/gitlab/push-time-gates.json", import.meta.url), "utf8")) as { wholeTreeTestFiles: Array<{ path: string }> };
  /** The lines of `source` that start `program` by name: a second call adds a line the declaration does not hold. */
  const starts = (source: string, program: string): string[] => source.split("\n").filter((line) => new RegExp(`\\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\\(\\s*["'\`]${program}\\b`).test(line)).map((line) => line.trim().replace(/^.*?(?=(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\()/, ""));

  it("every declaration names a light-suite file that is no push-time gate, and its calls are the file's", () => {
    for (const { path, markers, program, calls } of DECLARED_NON_INPUT_MARKERS) {
      expect(classifyTestFile(path).kind, path).toBe("suite");
      expect(gates.wholeTreeTestFiles.map((gate) => gate.path), path).not.toContain(path);
      expect(markers.length, path).toBeGreaterThan(0);
      expect(starts(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"), program), path).toEqual(calls);
    }
  });

  it("that reading names a call the declaration does not hold", () => {
    expect(starts('const a = 1;\n  const log = execFileSync("git", ["log"]);\nspawn("git", ["show", sha]);\nexecSync("git diff");\n', "git")).toEqual(['execFileSync("git", ["log"]);', 'spawn("git", ["show", sha]);', 'execSync("git diff");']);
  });
});
