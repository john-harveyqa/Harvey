// GitLab#3986: pnpm reads pnpm-lock.yaml with js-yaml, which takes the entries a `<<` merge key brings in. One row for
// each of Harvey's readers, each on a lockfile whose entries arrive only that way, and the bounds on resolving them. The
// rows count the library's steps or assert the refusal, never elapsed time (docs/runbooks/flaky-test-policy.md).
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Alias, Document, parse } from "yaml";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resolvePnpmLockfileMerges, WORKSPACE_YAML_MAX_ALIASED, WORKSPACE_YAML_MAX_DEPTH } from "./client-workspace-yaml.js";
import { prepareCorpusDependencies } from "./corpus-dependency-preparation.js";
import { collectDependencies, parsePnpmLock, pnpmLockfileAsOneDocument, pnpmLockfileDocuments, pnpmOwnPackages, provenEmptyLockfile } from "./sbom.js";
import { devOnlyIdentities } from "./scan/dep-review-queue.js";
import { inventoryOsvInputs } from "./scan/dependencies.js";
import { lockfileImporters, pnpmImporterKeys } from "./scan/importer-declarations.js";
import { lockfileArtifactSources } from "./scan/lockfile-artifact-source.js";

const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-merge-lock-"));
  dirs.push(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const HEAD = "lockfileVersion: '9.0'\n";
const IMPORTER = "importers:\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n";
/** `left-pad` reaches `packages` through a merge alone. */
const MERGED_PACKAGES = `${HEAD}hidden: &p\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-left}\n${IMPORTER}packages:\n  <<: *p\n  ms@2.1.3:\n    resolution: {integrity: sha512-ms}\nsnapshots:\n  left-pad@1.3.0: {}\n  ms@2.1.3: {}\n`;
/** The root importer's dependencies reach it through a merge alone. */
const MERGED_IMPORTER = `${HEAD}hidden: &d\n  dependencies:\n    left-pad:\n      specifier: 1.3.0\n      version: 1.3.0\nimporters:\n  .:\n    <<: *d\n  apps/a:\n    <<: *d\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-left}\nsnapshots:\n  left-pad@1.3.0: {}\n`;

describe("each pnpm-lock.yaml reader takes what a merge key brings in (GitLab#3986)", () => {
  it("parsePnpmLock: the component and its integrity, which it reads line by line", () => {
    const parsed = parsePnpmLock(MERGED_PACKAGES);
    expect(parsed.components).toEqual(expect.arrayContaining([{ name: "left-pad", version: "1.3.0", integrity: "sha512-left" }]));
    expect(parsed.unmatched).toBe(0);
  });

  it("parsePnpmLock: a git entry's version and resolution, merged into the entry", () => {
    const lock = `${HEAD}hidden: &g\n  resolution: {type: git, repo: https://example.invalid/x.git, commit: abc}\n  version: 1.2.3\npackages:\n  x@git+https://example.invalid/x.git:\n    <<: *g\n`;
    const parsed = parsePnpmLock(lock);
    expect(parsed.components).toEqual([{ name: "x", version: "1.2.3" }]);
    expect(parsed.sourceComponents).toBe(1);
  });

  it("collectDependencies: the declaration ranges of a merged importer", () => {
    const found = collectDependencies(tree({ "pnpm-lock.yaml": MERGED_IMPORTER, "package.json": "{}" }), "pnpm-lock.yaml");
    expect(found.rangeScopes[0]!.edges.map((edge) => `${edge.ownerName}:${edge.name}@${edge.range}`).sort()).toEqual([".:left-pad@1.3.0", "apps/a:left-pad@1.3.0"]);
  });

  it("pnpmLockfileDocuments and its two-document readers: a project document that is a merge", () => {
    const env = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 11.1.3\n        version: 11.1.3\npackages:\n  pnpm@11.1.3:\n    resolution: {integrity: sha512-pnpm}\n";
    const lock = `${env}---\n${MERGED_PACKAGES}`;
    expect(pnpmLockfileDocuments(lock)).toHaveLength(2);
    expect(Object.keys((parse(pnpmLockfileAsOneDocument(lock)![0]) as { packages: object }).packages).sort()).toEqual(["left-pad@1.3.0", "ms@2.1.3", "pnpm@11.1.3"]);
    expect(pnpmOwnPackages(lock)).toEqual(new Set(["pnpm@11.1.3"]));
  });

  it("pnpmImporterKeys and lockfileImporters: a merged importers map and its entry", () => {
    const lock = `${HEAD}hidden: &i\n  apps/a:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\nimporters:\n  <<: *i\n`;
    expect(pnpmImporterKeys(lock)).toEqual(["apps/a"]);
    const record = lockfileImporters("pnpm-lock.yaml", lock).recordFor({ dir: "apps/a", name: "left-pad", specifiers: ["1.3.0"], importerName: "a" }, ["1.3.0"]);
    expect(record).toMatchObject({ state: "recorded", copy: "1.3.0" });
  });

  it("devOnlyIdentities: a production dependency held by a merged importer is not dev-only", () => {
    expect(devOnlyIdentities("pnpm-lock.yaml", MERGED_IMPORTER)).toEqual(new Set());
  });

  it("lockfileArtifactSources: the merged entry's integrity", () => {
    expect(lockfileArtifactSources("pnpm-lock.yaml", MERGED_PACKAGES)!.get("left-pad@1.3.0")).toMatchObject([{ integrity: "sha512-left" }]);
  });

  it("inventoryOsvInputs: a merged workspace importer and package", () => {
    const lock = `${HEAD}hidden: &i\n  apps/a:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\nimporters:\n  <<: *i\n${MERGED_PACKAGES.slice(MERGED_PACKAGES.indexOf("packages:")).replace("<<: *p", "<<: {left-pad@1.3.0: {resolution: {integrity: sha512-left}}}")}`;
    const dir = tree({ "pnpm-lock.yaml": lock, "apps/a/package.json": JSON.stringify({ dependencies: { "left-pad": "1.3.0" } }) });
    const inputs = inventoryOsvInputs(dir).inputs;
    expect(inputs.find((input) => input.path === "pnpm-lock.yaml")).toMatchObject({ resolvedPackages: ["npm:left-pad@1.3.0", "npm:ms@2.1.3"], providerNormalization: { kind: "pnpm-merge-keys" } });
    expect(inputs.find((input) => input.path === "apps/a/package.json")).toMatchObject({ disposition: "covered", selectedBy: "pnpm-lock.yaml" });
  });

  const prepare = async (lock: string) => {
    const target = tree({ "package.json": JSON.stringify({ name: "merged", private: true, dependencies: { "left-pad": "1.3.0" } }), "pnpm-lock.yaml": lock });
    const cacheDir = tree({});
    return prepareCorpusDependencies({ targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", runInstall: vi.fn() });
  };

  it("corpus preparation's reproducibility check: a merged entry's resolution", async () => {
    const result = await prepare(MERGED_PACKAGES);
    expect(result.status).toBe("miss");
    expect(result.reason).not.toContain("no reproducible integrity identity");
  });

  it("corpus preparation's lifecycle check: a requiresBuild merged into snapshots", async () => {
    const result = await prepare(MERGED_PACKAGES.replace("snapshots:\n  left-pad@1.3.0: {}\n", "snapshots:\n  <<: {left-pad@1.3.0: {requiresBuild: true}}\n"));
    expect(result.reason).toContain("resolved pnpm packages declare lifecycle execution in the lockfile: left-pad@1.3.0");
  });

  it("corpus preparation's installed-packages check: a packages map merged in at the top level", async () => {
    const result = await prepare(`${HEAD}<<: {packages: {left-pad@1.3.0: {resolution: {integrity: sha512-left}}}}\n${IMPORTER}`);
    expect(result.reason).toContain("no physical installed package manifests were enumerable");
  });
});

// The empty-lockfile check reads the file by its own path, so a merged one is held to the answer its plain form gets.
describe("the empty-lockfile check on a lockfile with a merge key (GitLab#3986)", () => {
  const project = (lock: string) => tree({ "package.json": JSON.stringify({ name: "empty", private: true }), "pnpm-lock.yaml": lock });
  const completeness = (lock: string) => collectDependencies(project(lock)).completeness;

  it.each([
    ["under importers", `${HEAD}importers:\n  <<: {.: {}}\n`],
    ["in the root importer", `${HEAD}importers:\n  .:\n    <<: {}\n`],
    ["at the top level", `<<: {lockfileVersion: '9.0', importers: {.: {}}}\n`],
  ])("is complete, as written plainly, when the merge is %s", (_name, lock) => {
    expect(completeness(`${HEAD}importers:\n  .: {}\n`)).toBe("complete");
    expect(completeness(lock)).toBe("complete");
  });

  it("is not empty when a merged importer holds a dependency", () => {
    const lock = `${HEAD}importers:\n  .:\n    <<: {dependencies: {left-pad: {specifier: 1.3.0, version: 1.3.0}}}\n`;
    expect(provenEmptyLockfile(project(lock))).toBe(false);
  });
});

describe("resolvePnpmLockfileMerges", () => {
  it.each([
    ["an explicit key wins before and after the merge", "m: {a: 1, <<: {a: 2, b: 2, c: 2}, c: 3}\n"],
    ["the first of several sources wins", "x: &x {a: 1}\ny: &y {a: 2, b: 2}\nm: {<<: [*x, *y]}\n"],
    ["merges within merges", "x: &x {a: 1}\ny: &y {<<: *x, b: 2}\nm: {<<: *y}\n"],
    ["a quoted `<<` is an ordinary key", "m: {'<<': {a: 1}}\nn: {<<: {b: 2}}\n"],
  ])("agrees with the library's own merge: %s", (_name, text) => {
    expect(parse(resolvePnpmLockfileMerges(text))).toEqual(parse(text, { merge: true }));
  });

  it("takes two `<<` keys in one map, the first winning, as js-yaml does", () => {
    expect(parse(resolvePnpmLockfileMerges("m:\n  <<: {a: 1}\n  <<: {a: 2, b: 2}\n"))).toEqual({ m: { a: 1, b: 2 } });
  });

  it.each([
    ["no merge key", "packages:\n  a@1.0.0: {}\n"],
    ["`<<` only inside a value", "engines: {node: '<< 20'}\n"],
    ["conflict markers, which are not YAML", "<<<<<<< HEAD\na: 1\n=======\na: 2\n>>>>>>> b\n"],
    ["a text that does not parse", "a: {<<: {b: 1}\n"],
  ])("returns the text as given: %s", (_name, text) => {
    expect(resolvePnpmLockfileMerges(text)).toBe(text);
  });

  it.each([
    ["a source that is not a map", "a: {<<: 1}\n"],
    ["a key that is a list", "a: {<<: {b: 1}}\n? [c]\n: 1\n"],
    ["a map that merges itself", "a: &a {<<: *a}\n"],
    ["nesting past the depth bound", `a: {<<: {b: 1}}\nd: ${"[".repeat(WORKSPACE_YAML_MAX_DEPTH + 1)}${"]".repeat(WORKSPACE_YAML_MAX_DEPTH + 1)}\n`],
  ])("reads as a lockfile that could not be read: %s", (_name, text) => {
    expect(resolvePnpmLockfileMerges(text)).toBe("");
    expect(parsePnpmLock(text).components).toEqual([]);
    expect(lockfileImporters("pnpm-lock.yaml", text).recordFor({ dir: "", name: "a", specifiers: [], importerName: "r" }, [])).toEqual({ state: "unknown" });
  });

  it("takes as many aliased merge sources as the bound, and no more", () => {
    const merges = (count: number) => `e: &e {}\nm: {<<: [${"*e ,".repeat(count)}]}\n`;
    expect(parse(resolvePnpmLockfileMerges(merges(WORKSPACE_YAML_MAX_ALIASED)))).toMatchObject({ m: {} });
    expect(resolvePnpmLockfileMerges(merges(WORKSPACE_YAML_MAX_ALIASED + 1))).toBe("");
  });

  // Each level merges the one before twice, so following every merge takes 2^40 sources.
  it("stops a doubling merge at the alias bound, counted in map writes, with none of the library's expansion", () => {
    const levels = Array.from({ length: 40 }, (_, i) => `a${i + 1}: &a${i + 1} {<<: [*a${i}, *a${i}], k${i}: v}\n`).join("");
    const text = `a0: &a0 {k: v}\n${levels}`;
    const expansions = [vi.spyOn(Alias.prototype, "resolve"), vi.spyOn(Document.prototype, "toJS")];
    const writes = vi.spyOn(Map.prototype, "set");
    const resolved = resolvePnpmLockfileMerges(text);
    const count = writes.mock.calls.length;
    writes.mockRestore();
    expect(resolved).toBe("");
    expect(count).toBeLessThan(4 * WORKSPACE_YAML_MAX_ALIASED);
    expect(expansions.map((spy) => spy.mock.calls.length)).toEqual([0, 0]);
  });
});
