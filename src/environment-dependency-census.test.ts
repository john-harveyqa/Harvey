import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { buildEnvironmentInventory, censusAckMatches, censusAckPatternProblem, censusGate, compareEnvironmentInventory, parseCensusAcks } from "./environment-dependency-census.js";
import { readCensusSnapshot } from "./environment-dependency-census-discovery.js";
import { populationProblems } from "./environment-dependency-census-population.js";
import { censusJson, censusPopulation, validateEnvironmentInventory, type EnvironmentInventory } from "./environment-dependency-census-schema.js";
import { CENSUS_INVENTORY_PATH, TEST_DEPS_MANIFEST_PATH, VERIFY_ARTIFACT_DIR } from "./verify-artifacts.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function repository(files: Record<string, string | Buffer> = { "unusual/place.ts": "export const x = [71, 'opaque label'];\n" }) {
  const root = mkdtempSync(join(tmpdir(), "harvey-environment-census-")); dirs.push(root);
  const git = (args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
  git(["init", "--quiet"]);
  for (const [path, text] of Object.entries(files)) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), text); }
  git(["add", "."]);
  git(["-c", "user.name=Census test", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Seed physical census control"]);
  const committed = () => buildEnvironmentInventory(readCensusSnapshot(root, "HEAD"));
  const current = () => buildEnvironmentInventory(readCensusSnapshot(root, undefined, true));
  return { root, git, committed, current };
}

/**
 * Two branches off one commit, each changing inputs and committing nothing generated, as an MR does
 * since GitLab #1688. `mergeTree` is the server-side mergeability question: `git merge-tree
 * --write-tree` exits 0 with the merged tree, or 1 with the conflicted paths.
 */
function mergeControl(files: Record<string, string>, left: Record<string, string>, right: Record<string, string>) {
  const p = repository(files);
  const identity = ["-c", "user.name=Census test", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false"];
  const commit = (message: string) => { p.git(["add", "."]); p.git([...identity, "commit", "--quiet", "-m", message]); };
  const branch = (name: string, start: string, edits: Record<string, string>) => {
    p.git(["checkout", "--quiet", "-b", name, start]);
    for (const [path, text] of Object.entries(edits)) { mkdirSync(dirname(join(p.root, path)), { recursive: true }); writeFileSync(join(p.root, path), text); }
    commit(`${name} inputs`);
  };
  branch("left", "HEAD", left);
  branch("right", "left~1", right);
  const mergeTree = () => {
    const result = spawnSync("git", ["merge-tree", "--write-tree", "--name-only", "left", "right"], { cwd: p.root, encoding: "utf8" });
    const [tree = "", ...conflicted] = result.stdout.trim().split("\n");
    return { status: result.status, tree, conflicted: conflicted.filter(Boolean) };
  };
  return { p, mergeTree };
}

describe("environment census discovery and typed completeness (#1906)", () => {
  it("discovers all blob formats and ordinary inline literals without filename evidence hints", () => {
    const p = repository({
      "unusual/place.ts": "export const opaque = [71, 'plain measurement'];\n",
      "anywhere/notes": "measurement 8.25 ms under node 24.19.0\n",
      "anywhere/no-extension": JSON.stringify({ measuredAt: "2026-09-13", environmentDependencyClass: "hardware", cpuModel: "physical control" }),
      "anywhere/capture.dat": gzipSync(JSON.stringify({ generatedAt: "2026-09-13", nodeVersion: "24.19.0" })),
      "anywhere/opaque.bin": Buffer.from([0xff, 0, 0x89]),
    });
    const inventory = p.committed();
    expect(inventory.venues.map((v) => v.path)).toHaveLength(5);
    expect(inventory.venues.find((v) => v.path.endsWith("place.ts"))?.literalCount).toBe(2);
    expect(inventory.venues.find((v) => v.path.endsWith("capture.dat"))?.format).toBe("gzip/json");
    expect(inventory.venues.find((v) => v.path.endsWith("opaque.bin"))?.disposition).toBe("opaque-unresolved");
    for (const venue of inventory.venues) expect(inventory.rows.some((r) => r.venue === venue.id && r.dependency === "unclassified-content" && r.state === "wholly-unbound")).toBe(true);
    const { classes } = censusPopulation(inventory.venues, inventory.rows);
    expect(classes.find((r) => r.dependencyClass === "hardware")?.rows).toBe(1);
    expect(classes.find((r) => r.dependencyClass === "database")?.emptyReason).toContain("not proof");
    expect(compareEnvironmentInventory(p.current(), inventory)).toEqual({ ok: true, problems: [], gated: [] });
  });

  it("physical add and remove controls change the production completeness verdict; only added or changed rows are gated", () => {
    const p = repository(); const before = p.committed();
    writeFileSync(join(p.root, "new-venue"), "measured result 73 with shell bash\n");
    const added = compareEnvironmentInventory(p.current(), before);
    expect(added.problems).toContain("unregistered-venue: new-venue needs an owned row or explicit unresolved reason in a regenerated immutable census");
    expect(added.gated).toContain("new-venue#whole-content:unresolved:unclassified-content");
    expect(added.gated.every((id) => id.startsWith("new-venue#"))).toBe(true);
    rmSync(join(p.root, "new-venue")); rmSync(join(p.root, "unusual/place.ts"));
    writeFileSync(join(p.root, "other"), "keeps the examined population nonempty\n");
    const removed = compareEnvironmentInventory(p.current(), before);
    expect(removed.problems).toContain("removed-venue: unusual/place.ts; the retained population no longer exists");
    expect(removed.problems.some((line) => line.startsWith("removed-dependency: unusual/place.ts#"))).toBe(true);
    expect(removed.gated.some((id) => id.startsWith("unusual/place.ts#"))).toBe(false);
  });

  // GitLab #1688 census gate: the trailer grammar and the match it implies.
  it("Census-Ack trailers acknowledge rows by whole id or glob, one per line", () => {
    expect(parseCensusAcks("")).toEqual([]);
    expect(parseCensusAcks("\n a#b \n\nsrc/*\n")).toEqual(["a#b", "src/*"]);
    expect(censusAckMatches("a#b", "a#b")).toBe(true);
    expect(censusAckMatches("a#b", "a#bc")).toBe(false);
    expect(censusAckMatches("a#", "a#b")).toBe(false);
    expect(censusAckMatches("src/x.ts#*", "src/x.ts#content-hint:runtime:unresolved-reference")).toBe(true);
    expect(censusAckMatches("src/x.ts#*", "src/x.tsx#content-hint:runtime:unresolved-reference")).toBe(false);
    expect(censusAckMatches("src/*", "src/deep/x.ts#whole-content:unresolved:unclassified-content")).toBe(true);
    expect(censusAckMatches("src/x.t?#*", "src/x.ts#a")).toBe(true);
    expect(censusAckMatches("a.b#*", "aXb#c")).toBe(false);
    expect(censusGate(["a#1", "b#2", "scope"], ["a#*"])).toEqual({ acknowledged: ["a#1"], unacknowledged: ["b#2", "scope"] });
    expect(censusGate(["a#1", "b#2"], ["*"])).toEqual({ acknowledged: ["a#1", "b#2"], unacknowledged: [] });
    expect(censusGate(["a#1"], [])).toEqual({ acknowledged: [], unacknowledged: ["a#1"] });
    // A pattern needs a file or directory before its first wildcard; an exact id never needs one.
    expect(censusAckPatternProblem("*")).toContain("has no literal path prefix");
    expect(censusAckPatternProblem("src*")).toContain("has no literal path prefix");
    expect(censusAckPatternProblem("?/x")).toContain("has no literal path prefix");
    expect(censusAckPatternProblem("src/*")).toBeNull();
    expect(censusAckPatternProblem("knip.json#*")).toBeNull();
    expect(censusAckPatternProblem(".gitlab-ci.yml#content-hint:*")).toBeNull();
    expect(censusAckPatternProblem("analyzer")).toBeNull();
  });

  // GitLab #1688 (operator ruling 2026-11-01): reads are rows keyed by what is read, and a row's
  // identity carries no line number, so moving code re-gates nothing while a new read is a new row.
  it("env and node:fs reads are rows keyed by name; moving code changes no row; a new read is a new gated row", () => {
    const source = [
      'import { readFileSync } from "node:fs";',
      'import * as fs from "node:fs";',
      "const env = process.env;",
      "const { HOME, LANG: lang } = process.env;",
      'export const a = process.env.ALPHA + process.env["BETA"] + env.GAMMA + HOME + lang;',
      'export const b = readFileSync("briefs/one.md", "utf8") + fs.readFileSync(`${process.cwd()}/two.txt`, "utf8");',
      "export const c = process.env[a] + readFileSync(a);",
      "",
    ].join("\n");
    const p = repository({ "src/reads.ts": source, "unusual/place.ts": "export const x = [71, 'opaque label'];\n" });
    const before = p.committed();
    const ids = before.rows.filter((r) => r.venue === "src/reads.ts" && r.id.includes("-read:")).map((r) => r.id).sort();
    expect(ids).toEqual([
      "src/reads.ts#env-read:locale:LANG",
      "src/reads.ts#env-read:runtime:ALPHA",
      "src/reads.ts#env-read:runtime:BETA",
      "src/reads.ts#env-read:runtime:GAMMA",
      "src/reads.ts#env-read:runtime:HOME",
      "src/reads.ts#env-read:runtime:dynamic",
      "src/reads.ts#file-read:unresolved:briefs/one.md",
      "src/reads.ts#file-read:unresolved:dynamic",
      "src/reads.ts#file-read:unresolved:two.txt",
    ]);
    expect(before.rows.find((r) => r.id === "src/reads.ts#env-read:runtime:dynamic")?.reason).toContain("computed at run time");
    // This fixture has no REASON block and no registry import; the keying of those rows is pinned by the test below.
    expect(before.rows.filter((r) => r.id.includes("registry-import-boundary") || r.id.includes("#REASON@"))).toEqual([]);
    // Moving code: the same reads lower in the file. The venue moves; no row does.
    writeFileSync(join(p.root, "src/reads.ts"), `// moved\n// down\n// three\n${source}`);
    const moved = compareEnvironmentInventory(p.current(), before);
    expect(moved.problems.some((line) => line.startsWith("changed-venue: src/reads.ts"))).toBe(true);
    expect(moved.gated).toEqual([]);
    // A new read is a new gated row, keyed by its name.
    writeFileSync(join(p.root, "src/reads.ts"), `${source}export const d = process.env.DELTA + readFileSync("briefs/three.md", "utf8");\n`);
    const added = compareEnvironmentInventory(p.current(), before);
    expect(added.gated).toEqual(["src/reads.ts#env-read:runtime:DELTA", "src/reads.ts#file-read:unresolved:briefs/three.md"]);
  });

  it("REASON and registry-import-boundary rows are keyed by content, so moving their lines re-gates nothing (GitLab #1688, #1725)", () => {
    const reasonBlock = [
      "// REASON: moved-line probe, not a real claim",
      "// PROVENANCE: ASSUMED 2026-11-01 census keying fixture",
      "// FALSIFIER: true",
      "// OWNER: census-test",
      "",
    ].join("\n");
    const semantic = (pad: string) => [
      `${pad}import { readFileSync } from "node:fs";`,
      "export const MAX_PASS_AGE_MS = 1;",
      "export function scoreSemanticPass() { return readFileSync; }",
      'export const SEMANTIC_CORPUS = [{ slug: "probe", repo: "o/r", ref: "main", recordedCaught: 1, recordedOn: "2026-11-01", source: "docs/probe.md" }];',
      "",
    ].join("\n");
    const files = (pad: string): Record<string, string> => ({
      "src/recorded-reasons.ts": "export function parseRecordedReasons() { return []; }\nexport function revalidateReasons() { return []; }\n",
      "src/scan/semantic-corpus.ts": semantic(pad),
      "src/probe-reason.ts": `${pad}${reasonBlock}export const probe = 1;\n`,
    });
    const p = repository(files(""));
    const before = p.committed();
    const keyed = (inventory: EnvironmentInventory) => inventory.rows.map((r) => r.id).filter((id) => id.includes("registry-import-boundary") || id.includes("#REASON@")).sort();
    // Exact shapes: the import is keyed by its dependency, the block by a 12-hex digest of its fields.
    const ids = keyed(before);
    expect(ids).toHaveLength(2);
    expect(ids[0]).toMatch(/^src\/probe-reason\.ts#REASON@[0-9a-f]{12}:[a-z-]+:[a-z-]+$/);
    expect(ids[1]).toBe("src/scan/semantic-corpus.ts#registry-import-boundary:runtime:node:fs");
    // Move both. The padding starts with a code line: an import's `node.pos` includes leading
    // comments, so comment-only padding would leave the first-statement import at offset 0.
    const pad = "export const PADDING = 1;\n// padding\n// padding\n";
    for (const [path, text] of Object.entries(files(pad))) writeFileSync(join(p.root, path), text);
    const moved = compareEnvironmentInventory(p.current(), before);
    expect(moved.gated).toEqual([]);
    expect(keyed(p.current())).toEqual(ids);
  });

  it("hidden inline addition is red and immutable ref reads ignore dirty bytes", () => {
    const p = repository(); const before = p.committed();
    writeFileSync(join(p.root, "unusual/place.ts"), "export const x = [71, 'opaque label'];\nexport const q = 0.8123;\n");
    expect(compareEnvironmentInventory(p.current(), before).problems.some((v) => v.startsWith("changed-venue: unusual/place.ts"))).toBe(true);
    expect(censusJson(p.committed())).toBe(censusJson(before));
    const regenerated = p.current();
    expect(regenerated.rows.find((r) => r.venue === "unusual/place.ts" && r.dependency === "unclassified-content")).toMatchObject({ state: "wholly-unbound", resolution: "unresolved", observedIdentity: null, pinSource: null, assertionVenue: null });
  });

  it("census implementation/test files are covered while only the circular design document is excluded", () => {
    const p = repository({ "src/environment-dependency-census.ts": "export const measured = 1;\n", "src/environment-dependency-census.test.ts": "const raw = 'captured';\n", "docs/design/environment-dependency-census.md": "generated population\n" });
    const before = p.committed();
    expect(before.venues.map((v) => v.path)).toEqual(["src/environment-dependency-census.test.ts", "src/environment-dependency-census.ts"]);
    writeFileSync(join(p.root, "src/environment-dependency-census.ts"), "export const measured = 2;\n");
    expect(compareEnvironmentInventory(p.current(), before).ok).toBe(false);
    expect(before.exclusions.map((e) => e.path)).toEqual(["docs/design/environment-dependency-census.md"]);
  });

  it("retains unresolved residue inside an adapted workflow after hidden literal regeneration", () => {
    const text = "jobs:\n  evidence:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo proof\n        shell: bash\n";
    const p = repository({ "unusual/work": text }); const before = p.committed();
    writeFileSync(join(p.root, "unusual/work"), `${text}        env:\n          UNLABELLED_RECORDED_VALUE: 0.8123\n`);
    const after = p.current();
    expect(after.venues[0]?.disposition).toBe("authoritative-adapter");
    expect(compareEnvironmentInventory(after, before).ok).toBe(false);
    expect(after.rows.find((r) => r.dependency === "unclassified-content")).toMatchObject({ state: "wholly-unbound", resolution: "unresolved" });
  });

  it("reconciles only consumed registry members, including constants, factories and inline spreads", () => {
    const p = repository({
      "src/scan/calibration/registry.ts": "import { entries as used } from '../inputs.js'; export const CORPUS = [...used, { id: 'INLINE', kind: 'negative', location: 'inline' }];",
      "src/scan/inputs.ts": [
        "const ROOT = 'fixture';",
        "const DATA = [{ key: 'one' }, { key: 'two' }];",
        "const mapped = DATA.flatMap(c => [{ id: `MAP-${c.key.toUpperCase()}`, kind: 'positive', location: `${ROOT}/${c.key}` }]);",
        "function make(label: string) { const out = []; for (const { key } of DATA) { out.push({ id: `${label}-${key}`, kind: 'negative', location: `${ROOT}/${key}` }); } return out; }",
        "export const entries = [...mapped, ...make('LOOP')];",
        "export const unconsumed = [{ id: 'PHANTOM', kind: 'negative', location: 'not-scored' }];",
      ].join("\n"),
      "src/cli/validate-calibration.ts": "import { CORPUS } from '../scan/calibration.js';",
    });
    const members = (inventory: EnvironmentInventory) => inventory.reconciliations.find((r) => r.registry === "CORPUS imported/spread entries")!.members.map((r) => r.key);
    const before = p.committed();
    expect(members(before)).toEqual(["INLINE", "LOOP-one", "LOOP-two", "MAP-ONE", "MAP-TWO"]);
    const path = join(p.root, "src/scan/inputs.ts"); const original = readFileSync(path, "utf8");
    writeFileSync(path, original.replace("{ key: 'two' }", "{ key: 'two' }, { key: 'three' }"));
    const changed = p.current();
    expect(compareEnvironmentInventory(changed, before).ok).toBe(false);
    expect(members(changed)).toEqual(["INLINE", "LOOP-one", "LOOP-three", "LOOP-two", "MAP-ONE", "MAP-THREE", "MAP-TWO"]);
    writeFileSync(path, original.replace("export const entries = [...mapped, ...make('LOOP')];", "export const entries = process.exit(73);"));
    expect(() => p.current()).toThrow("unresolved registry construction");
    writeFileSync(path, original + "\nentries.push({ id: 'SIDE-EFFECT', kind: 'negative', location: 'late' });");
    expect(() => p.current()).toThrow("top-level effects");
    for (const effect of [
      "const unused = entries.push({ id: 'SIDE', kind: 'negative', location: 'late' });",
      "class Hidden { static { entries.push({ id: 'SIDE', kind: 'negative', location: 'late' }); } }",
      "for (let i = 0; i < 1; i++) entries.push({ id: 'SIDE', kind: 'negative', location: 'late' });",
      "while (false) { entries.push({ id: 'SIDE', kind: 'negative', location: 'late' }); }",
      "const unused = (() => { entries.push({ id: 'SIDE', kind: 'negative', location: 'late' }); return []; })();",
      "const unused = { get measured() { entries.push({ id: 'SIDE', kind: 'negative', location: 'late' }); return 1; } };",
      "const unused = ((Set) => new Set([]))(function Replacement() { entries.push({ id: 'SIDE', kind: 'negative', location: 'late' }); return []; });",
    ]) {
      writeFileSync(path, original + `\n${effect}`);
      expect(() => p.current(), effect).toThrow("unresolved registry construction");
    }
    writeFileSync(path, original + "\nconst unused = make('UNCONSUMED-PURE-FACTORY');");
    expect(members(p.current())).toEqual(members(before));
  });

  // GitLab #2975: a registry dependency may be a CLI too. Its entry check is admitted only as the shared helper's.
  it("admits an imported module's isCliEntryPoint guard, and only the shared helper's", () => {
    const files = (binding: string) => ({
      "src/scan/calibration/registry.ts": "import { entries } from '../inputs.js'; export const CORPUS = [...entries];",
      "src/scan/inputs.ts": `${binding}\nexport const entries = [{ id: 'ONE', kind: 'negative', location: 'one' }];\nif (isCliEntryPoint(import.meta.url)) { process.exit(1); }\n`,
      "src/cli-entry-point.ts": "export function isCliEntryPoint(moduleUrl: string): boolean { return false; }\n",
      "src/cli/validate-calibration.ts": "import { CORPUS } from '../scan/calibration.js';",
    });
    expect(() => repository(files("import { isCliEntryPoint } from '../cli-entry-point.js';")).current()).not.toThrow();
    expect(() => repository(files("function isCliEntryPoint(moduleUrl: string): boolean { return true; }")).current()).toThrow("top-level effects");
  });

  it("records declarations and pending decisions without fabricating observation or acceptance", () => {
    const p = repository({
      "workflow": "jobs:\n  evidence:\n    runs-on: macos-15\n    steps:\n      - uses: vendor/action@v1\n      - run: echo proof\n        shell: bash\n        env:\n          TZ: UTC\n",
      "src/recorded-reasons.ts": "export function parseRecordedReasons() {}\nexport function revalidateReasons() {}\n",
      "decision.md": "<!--\nREASON: this is an open operator ruling\nKIND: decisional\nPROVENANCE: MEASURED 2026-09-13 from the recorded question\nOWNER: operator\nDECISION: #1367 (question recorded on the issue with proposed wording)\n-->\n",
    });
    const inventory = p.committed();
    const declaration = inventory.rows.find((r) => r.dependency === "hosted-runner")!;
    expect(declaration).toMatchObject({ observedIdentity: null, identitySource: null, declaredIdentity: "macos-15", pinSource: null, state: "recorded", resolution: "dynamic" });
    expect(censusPopulation(inventory.venues, inventory.rows)).toMatchObject({ authoritativeObservedIdentities: 0, authoritativeDeclaredIdentities: 4 });
    const decision = inventory.rows.find((r) => r.dependency === "recorded-decision")!;
    expect(decision).toMatchObject({ state: "wholly-unbound", decision: { owner: "operator", disposition: "unverified" } });
    const bad = structuredClone(inventory); bad.rows.find((r) => r.id === decision.id)!.state = "accepted";
    expect(() => validateEnvironmentInventory(bad)).toThrow("unverified decision cannot be accepted");
  });

  it("unknown explicit dependency class and missing owned rows cannot be normalized away", () => {
    const p = repository(); const before = p.committed();
    writeFileSync(join(p.root, "venue"), '{"environmentDependencyClass":"new-unregistered-class"}\n');
    expect(() => p.current()).toThrow("unregistered environment dependency class new-unregistered-class");
    const unknown = structuredClone(before) as EnvironmentInventory;
    (unknown.analyzer.classes as string[]).push("new-class");
    expect(() => validateEnvironmentInventory(unknown)).toThrow("unregistered dependency class");
    const missing = structuredClone(before); missing.rows = [];
    expect(() => compareEnvironmentInventory(before, missing)).toThrow("empty examined population");
  });

  it("serializes no whole-tree state, so a pin or total cannot be reintroduced unnoticed (GitLab #1570)", () => {
    const p = repository(); const before = p.committed();
    expect(Object.keys(before).sort()).toEqual(["analyzer", "exclusions", "limitations", "reconciliations", "rows", "schemaVersion", "venues"]);
    for (const key of ["source", "population"]) {
      const bad = { ...structuredClone(before), [key]: { commit: "a".repeat(40) } };
      expect(() => validateEnvironmentInventory(bad), key).toThrow(`unregistered top-level key ${key}`);
    }
    rmSync(join(p.root, ".git"), { recursive: true, force: true });
    expect(() => validateEnvironmentInventory(before)).not.toThrow();
  });

  // GitLab #1688 criterion 2, scripted: the defect this pins is that a committed, tree-derived
  // inventory was a merge input. Schema 1 conflicted on every merge (commit pin); schema 2 still
  // conflicted whenever two MRs touched the same input or added adjacent files, and merged cleanly to a
  // stale value when a row embedded another file's line numbers (#1570). With nothing generated in
  // the tree, the merge question is only about the sources, and the census of the merged tree is
  // generated from that tree.
  it("branches with disjoint inputs and nothing generated merge with no conflict, and the merged tree's census is the merged tree's (GitLab #1688)", () => {
    const { p, mergeTree } = mergeControl({ "left/a.ts": "export const a = 1;\n", "right/b.ts": "export const b = 2;\n" },
      { "left/a.ts": "export const a = 11;\n", "left/new.ts": "export const added = 'left';\n" },
      { "right/b.ts": "export const b = 22;\n", "right/new.ts": "export const added = 'right';\n" });
    const merged = mergeTree();
    expect(merged).toMatchObject({ status: 0, conflicted: [] });
    expect(merged.tree).toMatch(/^[0-9a-f]{40}$/);
    const inventory = buildEnvironmentInventory(readCensusSnapshot(p.root, p.git(["-c", "user.name=Census test", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit-tree", merged.tree, "-p", "left", "-p", "right", "-m", "merged"]).trim()));
    expect(inventory.venues.map((v) => v.path)).toEqual(["left/a.ts", "left/new.ts", "right/b.ts", "right/new.ts"]);
    expect(inventory.venues.find((v) => v.path === "left/a.ts")?.sha256).not.toBe(buildEnvironmentInventory(readCensusSnapshot(p.root, "right")).venues.find((v) => v.path === "left/a.ts")?.sha256);
  });

  it("branches that change the same input conflict only where the source itself conflicts, never on a generated receipt (GitLab #1688)", () => {
    const original = "export const first = 1;\nexport const pad1 = 0;\nexport const pad2 = 0;\nexport const pad3 = 0;\nexport const pad4 = 0;\nexport const last = 9;\n";
    const { mergeTree } = mergeControl({ "shared.ts": original },
      { "shared.ts": original.replace("first = 1", "first = 2") },
      { "shared.ts": original.replace("last = 9", "last = 8") });
    // Under the committed inventory this pair conflicted on the file's single receipt (schema 2 test,
    // 2026-10-27) even though the far-apart source edits merge.
    expect(mergeTree()).toMatchObject({ status: 0, conflicted: [] });
  });

  it("no generated verification artifact is tracked, and the directory they are written to is ignored (GitLab #1688)", () => {
    const tracked = execFileSync("git", ["ls-files", "--", "src/environment-dependency-inventory.json", "src/test-deps-manifest.json", VERIFY_ARTIFACT_DIR], { cwd: ROOT, encoding: "utf8" }).trim();
    expect(tracked).toBe("");
    for (const path of [CENSUS_INVENTORY_PATH, TEST_DEPS_MANIFEST_PATH]) {
      const ignored = spawnSync("git", ["check-ignore", "-q", path], { cwd: ROOT });
      expect(ignored.status, path).toBe(0);
    }
  });

  it("removing identity, pin, owner, consumer or assertion cannot leave a pinned classification", () => {
    const p = repository(); const inventory = p.committed();
    const r = structuredClone(inventory.rows[0]!);
    r.id += "-pinned-control";
    r.classification = "authoritative-record";
    inventory.rows.push(r);
    const location = { path: "unusual/place.ts", anchor: "physical", line: 1 };
    Object.assign(r, { state: "pinned", resolution: "identified", observedIdentity: "1.2.3", identitySource: location, pinSource: { location, identity: "1.2.3", scope: "output-schema" }, assertionVenue: { location, scope: "output-schema", claim: "Only shape checked" }, consumer: { location, resolution: "authoritative", reason: "Control parser" } });
    expect(() => validateEnvironmentInventory(inventory)).not.toThrow();
    expect(censusPopulation(inventory.venues, inventory.rows).environmentAssertions).toBe(0);
    for (const key of ["observedIdentity", "pinSource", "identitySource", "assertionVenue", "owner"] as const) {
      const bad = structuredClone(inventory); (bad.rows.at(-1) as unknown as Fields)[key] = null;
      expect(() => validateEnvironmentInventory(bad), key).toThrow();
    }
    const conflict = structuredClone(inventory); conflict.rows.at(-1)!.pinSource!.identity = "9.9.9";
    expect(() => validateEnvironmentInventory(conflict)).toThrow("unproven identity pin");
  });

  it("does not follow symlinks and still notices changed symlink bytes", () => {
    const p = repository(); symlinkSync("/outside/measurement", join(p.root, "external-link")); p.git(["add", "."]);
    p.git(["-c", "user.name=Census test", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Retain symlink control"]);
    const before = p.committed();
    expect(compareEnvironmentInventory(p.current(), before).ok).toBe(true);
    expect(before.venues.find((v) => v.path === "external-link")?.format).toBe("symlink");
    rmSync(join(p.root, "external-link")); symlinkSync("/different/measurement", join(p.root, "external-link"));
    expect(compareEnvironmentInventory(p.current(), before).ok).toBe(false);
  });

  it("rejects a symlink ancestor before reading a tracked descendant", () => {
    const p = repository({ "data/record.ts": "export const value = 71;" });
    const outside = mkdtempSync(join(tmpdir(), "harvey-census-outside-")); dirs.push(outside);
    writeFileSync(join(outside, "record.ts"), "export const externalSentinel = 921;\n");
    rmSync(join(p.root, "data"), { recursive: true });
    symlinkSync(outside, join(p.root, "data"));
    expect(() => p.current()).toThrow("working-tree ancestor is a symlink: data; descendant data/record.ts was not read");
    expect(p.committed().venues.find((v) => v.path === "data/record.ts")?.literalCount).toBe(1);
  });
});

type Fields = Record<string, unknown>;

describe("population contract of this repository (#1906, GitLab #1688)", () => {
  // The contract runs inside `pnpm validate:env-census` against the inventory that step just
  // generated (src/environment-dependency-census-population.ts): generating the real inventory costs
  // seconds and about 2 GB, which the operator kept out of vitest (#1494). What stays here is the
  // failing direction: an inventory of some other tree does not satisfy this repository's contract.
  it("rejects an inventory that describes another tree, naming every missing registry, row and venue", () => {
    const problems = populationProblems(repository().committed());
    expect(problems).toContain("#1853 external-corpus schema members differ from EXTERNAL_CORPUS");
    expect(problems).toContain("src/scan/corpus-baseline-schema.ts#registry-import-boundary:runtime:node:fs: the corpus registry's import graph has no row for the loader's own file read");
    expect(problems).toContain("CORPUS imported/spread entries differ from CORPUS");
    expect(problems).toContain("SEMANTIC_CORPUS members differ from SEMANTIC_CORPUS");
    expect(problems).toContain("trufflehog captured-output rows: 0, expected 2");
    expect(problems).toContain("historical-M2-stack row is not recorded/dynamic with no freshness enforcer");
    expect(problems.some((problem) => problem.startsWith("CI venues differ from the reviewed list"))).toBe(true);
    expect(problems.some((problem) => problem.startsWith(".gitlab-ci.yml dependency classes"))).toBe(true);
  });

  it("names a .github venue that is not on the reviewed list (#2721)", () => {
    const problems = populationProblems(repository({ ".github/workflows/old.yml": "jobs:\n  evidence:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo proof\n" }).committed());
    expect(problems).toContain(".github venues differ from the reviewed list: have [.github/workflows/old.yml], expected [.github/actions/prepare/action.yml, .github/dependabot.yml, .github/pull_request_template.md, .github/workflows/acceptance-selftest.yml, .github/workflows/acceptance.yml, .github/workflows/ci.yml, .github/workflows/coverage-light.yml, .github/workflows/dependabot-automerge.yml, .github/workflows/epic-builder-web.yml, .github/workflows/freshness.yml, .github/workflows/main-ci-watch.yml, .github/workflows/osv-staleness.yml, .github/workflows/semantic-freshness.yml, .github/workflows/semgrep-fixture-drift.yml, .github/workflows/site-smoke.yml]");
  });
});

// GitLab #2078: a corpus baseline is a row of src/scan/corpus-baselines/<slug>.json, and the registry in
// src/scan/external-corpus.ts keeps the pin. The adapter also generates the census of a base revision
// from before that, where the registry literal carried every target's `modules`.
describe("external-corpus baselines are read from the per-target files (GitLab #2078)", () => {
  const commit = "a".repeat(40);
  const consumers = {
    "src/cli/corpus-drift.ts": "scoreExternalBaseline(target, findings);\nrevalidateNotRunReasons(target, findings);\n",
    "src/scan/m8-drift-row.ts": "scoreMutationBaseline(target.slug, baseline, actual);\n",
  };
  const scorers = "export function revalidateNotRunReasons() {}\nexport function scoreMutationBaseline() {}\n";
  const registry = `const CORPUS_SCAN_REGISTRY = [{ slug: "acme", repo: "acme/app", commit: "${commit}" }];\nexport function scoreExternalBaseline() {}\nexport const EXTERNAL_CORPUS = CORPUS_SCAN_REGISTRY;\n`;
  const baselines = JSON.stringify({
    slug: "acme",
    modules: {
      M4: { kind: "finding-count", counted: 1, total: 2, note: "MEASURED 2026-01-05 at 1/2." },
      M8: { kind: "mutation-score", mutationScore: 50, killed: 1, valid: 2, coveredScope: ["a.ts"], note: "MEASURED 2026-01-06." },
      M10: { kind: "not-assessed", reason: "no schema input", falsifier: "exit 1" },
    },
  }, null, 2);
  const corpusRows = (inventory: ReturnType<typeof buildEnvironmentInventory>) => inventory.rows.filter((row) => row.dependency.startsWith("acme@"));

  it("anchors each baseline row on its file and line, keeps the pin on the registry, and names the scorer that consumes it", () => {
    const inventory = repository({ ...consumers, "src/scan/corpus-scoring.ts": scorers, "src/scan/external-corpus.ts": registry, "src/scan/corpus-baselines/acme.json": baselines }).committed();
    const rows = corpusRows(inventory);
    expect(rows.map((row) => row.id).sort()).toEqual(["M10", "M4", "M8"].map((module) => `src/scan/corpus-baselines/acme.json#modules/${module}:source-revision:acme@${module}`));
    const of = (module: string) => rows.find((row) => row.dependency === `acme@${module}`)!;
    const m4 = of("M4");
    expect(m4.evidence).toEqual({ path: "src/scan/corpus-baselines/acme.json", anchor: "modules/M4", line: baselines.split("\n").findIndex((line) => line.includes('"M4": {')) + 1 });
    expect(m4.pinSource).toMatchObject({ identity: commit, location: { path: "src/scan/external-corpus.ts", anchor: "EXTERNAL_CORPUS/acme" } });
    expect(m4.freshness.observedAt).toBe("2026-01-05");
    expect(["M4", "M8", "M10"].map((module) => `${of(module).consumer.location?.path}#${of(module).consumer.location?.anchor}`)).toEqual([
      "src/scan/external-corpus.ts#scoreExternalBaseline",
      "src/scan/corpus-scoring.ts#scoreMutationBaseline",
      "src/scan/corpus-scoring.ts#revalidateNotRunReasons",
    ]);
    const reconciliation = inventory.reconciliations.find((entry) => entry.registry === "#1853 external-corpus schema")!;
    expect(reconciliation.members.map((member) => member.key).sort()).toEqual(["acme:M10", "acme:M4", "acme:M8"]);
    expect(reconciliation.reason).toContain("the only copy of a baseline");
    expect(inventory.venues.find((venue) => venue.path === "src/scan/corpus-baselines/acme.json")?.disposition).toBe("authoritative-adapter");
  });

  it("refuses a registered target whose baseline file is absent or lists no module", () => {
    expect(() => repository({ ...consumers, "src/scan/corpus-scoring.ts": scorers, "src/scan/external-corpus.ts": registry }).committed()).toThrow("environment census: corpus target acme has no readable baseline file");
    expect(() => repository({ ...consumers, "src/scan/corpus-scoring.ts": scorers, "src/scan/external-corpus.ts": registry, "src/scan/corpus-baselines/acme.json": '{"modules":{}}' }).committed()).toThrow("environment census: corpus target acme lists no module");
  });

  it("refuses a registry that is not one array of plain object literals, so a target assembled elsewhere is never read short", () => {
    const withRegistry = (text: string) => () => repository({ ...consumers, "src/scan/corpus-scoring.ts": scorers, "src/scan/external-corpus.ts": text, "src/scan/corpus-baselines/acme.json": baselines }).committed();
    expect(withRegistry(registry.replace("}];", "}, ...MORE];"))).toThrow("src/scan/external-corpus.ts#CORPUS_SCAN_REGISTRY holds an element that is not a plain object literal");
    expect(withRegistry(registry.replace(`{ slug: "acme", repo: "acme/app", commit: "${commit}" }`, `{ slug: "acme", repo: "acme/app", commit: "${commit}", ...shared }`))).toThrow("holds an element that is not a plain object literal");
    expect(withRegistry(registry.replace(/= \[.*\];\n/, "= build();\n"))).toThrow("is not one module-level constant holding a nonempty array literal");
  });

  // Review finding 323-R1-1: the registry is read as a literal, outside the registry grammar that used
  // to report these imports, so the rows and the gate over them come from a walk of the import graph.
  const graph = {
    ...consumers, "src/scan/corpus-scoring.ts": scorers, "src/scan/corpus-baselines/acme.json": baselines,
    "src/scan/external-corpus.ts": `import { loadCorpusBaselines } from "./corpus-baseline-schema.js";\nimport type { Shape } from "./shapes.js";\nimport "./side.js";\n${registry}export const LOADED = loadCorpusBaselines();\n`,
    // Reads a file while it loads: the registry grammar refuses this module, the walk only reads its imports.
    "src/scan/corpus-baseline-schema.ts": 'import { readFileSync } from "node:fs";\nimport { join } from "node:path";\nconst text = readFileSync(join("a", "b"), "utf8");\nexport function loadCorpusBaselines() { return text; }\n',
    "src/scan/side.ts": 'export * from "./deep.js";\n',
    "src/scan/deep.ts": 'import ts from "typescript";\nimport { isCliEntryPoint } from "../cli-entry-point.js";\nexport const kind = ts.SyntaxKind.Unknown;\nif (isCliEntryPoint(import.meta.url)) { process.exit(1); }\n',
    "src/cli-entry-point.ts": "export function isCliEntryPoint(moduleUrl: string): boolean { return false; }\n",
    // Reached by a type-only import alone, so loading the registry never loads it.
    "src/scan/shapes.ts": 'import yaml from "yaml";\nexport type Shape = typeof yaml;\n',
  };
  const boundaries = (inventory: EnvironmentInventory) => inventory.rows.filter((row) => row.id.includes("#registry-import-boundary:"));

  it("keeps a row for every native or package import the registry module's value-import graph loads, without interpreting a module", () => {
    const rows = boundaries(repository(graph).committed());
    expect(rows.map((row) => row.id).sort()).toEqual([
      "src/scan/corpus-baseline-schema.ts#registry-import-boundary:runtime:node:fs",
      "src/scan/corpus-baseline-schema.ts#registry-import-boundary:runtime:node:path",
      "src/scan/deep.ts#registry-import-boundary:runtime:standalone-entry-point",
      "src/scan/deep.ts#registry-import-boundary:tool:typescript",
    ]);
    for (const row of rows) {
      expect(row.links).toEqual(["src/scan/external-corpus.ts#EXTERNAL_CORPUS", "#1909"]);
      expect(row.consumer.reason).toContain("walked by its import and re-export declarations only");
    }
    expect(() => repository({ ...graph, "src/scan/side.ts": 'export * from "./absent.js";\n' }).committed()).toThrow("environment census: unresolved import graph source src/scan/absent.ts imported by src/scan/side.ts");
  });

  it("gates a new native or package import in a file only this registry's graph covers", () => {
    const p = repository(graph);
    const before = p.committed();
    writeFileSync(join(p.root, "src/scan/deep.ts"), `import { lookup } from "node:dns";\nimport pad from "left-pad";\n${graph["src/scan/deep.ts"]}export const unused = [lookup, pad];\n`);
    // The file's generic content-hint row may be gated too; it names no dependency, so it is not the point here.
    expect(compareEnvironmentInventory(p.current(), before).gated.filter((id) => id.includes("#registry-import-boundary:"))).toEqual([
      "src/scan/deep.ts#registry-import-boundary:runtime:node:dns",
      "src/scan/deep.ts#registry-import-boundary:tool:left-pad",
    ]);
  });

  it("still reads a base revision whose registry literal carries the modules, anchored where it was", () => {
    const before = `export function scoreExternalBaseline() {}\nexport function revalidateNotRunReasons() {}\nexport function scoreMutationBaseline() {}\nexport const EXTERNAL_CORPUS = [{ slug: "acme", repo: "acme/app", commit: "${commit}", modules: { M4: { counted: 1, total: 2, note: "MEASURED 2026-01-05 at 1/2." } } }];\n`;
    const inventory = repository({ ...consumers, "src/scan/external-corpus.ts": before, "src/scan/corpus-baselines/acme.json": baselines }).committed();
    expect(corpusRows(inventory).map((row) => row.id)).toEqual(["src/scan/external-corpus.ts#EXTERNAL_CORPUS/acme/M4:source-revision:acme@M4"]);
    expect(corpusRows(inventory)[0]!.consumer.location).toMatchObject({ path: "src/scan/external-corpus.ts", anchor: "scoreExternalBaseline" });
    expect(inventory.reconciliations.find((entry) => entry.registry === "#1853 external-corpus schema")!.reason).toContain("The scorers still read EXTERNAL_CORPUS");
  });
});
