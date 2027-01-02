// GitLab#3801: a client's pnpm-workspace.yaml is read by one parser whose cost is the file's length. The rows count the
// YAML library's costly steps or assert the refusal, never elapsed time (docs/runbooks/flaky-test-policy.md).
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Alias, Composer, Document, parse, YAMLMap } from "yaml";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { copyInstallRoot, workspaceListsFolder } from "./client-install.js";
import { readWorkspaceYaml, WORKSPACE_YAML_MAX_ALIASED, WORKSPACE_YAML_MAX_ALIASED_CHARS, WORKSPACE_YAML_MAX_CHARS, WORKSPACE_YAML_MAX_DEPTH } from "./client-workspace-yaml.js";
import { prepareCorpusDependencies } from "./corpus-dependency-preparation.js";
import { loadSources } from "./detectors/load-sources.js";
import { detectPerfCodeFindings } from "./detectors/perf-code.js";
import { knipToFindings } from "./quality-scan.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { parseGitleaksFindings } from "./scan/secrets.js";
import { collectWorkspaceManifests, discoverWorkspaceInventory } from "./workspaces.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const PACKAGES = "packages:\n  - apps/*\n";
const deepKey = (depth: number) => `${"{".repeat(depth)}a${": 1}".repeat(depth)}`;
const anchors = Array.from({ length: 30 }, (_, i) => `a${i}: &a${i} v\n`).join("");
const anchoredList = `l: &l [${Array.from({ length: 90 }, (_, i) => `*a${i % 30} `).join(",")}]\nm: *l\n`;

const MANY_ANCHORS = `${PACKAGES}${anchors}${anchoredList}`;
const SHALLOW_KEYS = `${PACKAGES}x: {${deepKey(3)}: 1, [a, b]: 2}\n? [c, {d: 1}]\n: 3\n`;
const DEEP_KEYS = `${PACKAGES}x: {${deepKey(WORKSPACE_YAML_MAX_DEPTH)}: 1}\n`;
const KEYS_AND_ANCHORS = `${anchors}${anchoredList}${DEEP_KEYS}`;
// One long value read 3,000 times through aliases: 15 million characters from a file of 17,000, well under the count bound.
const LONG_VALUE = `x: {s: &s ${"v".repeat(5000)}, l: &l [${"*s ,".repeat(3000)}]}\npackages: *l\ncatalog: *l\npatchedDependencies: *l\n`;
const ORDINARY = [
  "# members", "packages:", "  - 'apps/*'", "  - \"!apps/old\"", "",
  "catalog:", "  react: &react ^18.3.1", "  react-dom: *react", "  next: 12.3.4",
  "catalogs:", "  legacy: &legacy", "    react: 17.0.2", "    '@types/react': ~17.0", "  also: *legacy",
  "overrides:", "  'foo>bar': 1.2.3", "patchedDependencies:", "  left-pad@1.3.0: patches/left-pad.patch",
  "onlyBuiltDependencies: [esbuild]", "minimumReleaseAge: 1440", "",
].join("\n");
const ENTRIES = ["packages", "catalog", "catalogs", "overrides", "patchedDependencies"];

/** The library steps whose cost grows faster than the file: none of them may run. */
function costlySteps(): () => Record<string, number> {
  const spies = {
    "alias search": vi.spyOn(Alias.prototype, "resolve"),
    "whole-file conversion": vi.spyOn(Document.prototype, "toJS"),
    "key turned back into text": vi.spyOn(YAMLMap.prototype, "toString"),
  };
  return () => Object.fromEntries(Object.entries(spies).filter(([, spy]) => spy.mock.calls.length > 0).map(([name, spy]) => [name, spy.mock.calls.length]));
}

describe("readWorkspaceYaml", () => {
  it("gives the entries of an ordinary file, anchors and catalogs included, as the library does", () => {
    const whole = parse(ORDINARY) as Record<string, unknown>;
    expect(readWorkspaceYaml(ORDINARY, ENTRIES)).toEqual({ entries: Object.fromEntries(ENTRIES.map((name) => [name, whole[name]])), aliased: true });
    expect((whole.catalog as Record<string, string>)["react-dom"]).toBe("^18.3.1");
  });

  it.each([
    ["an empty file", "", {}],
    ["comments only", "# nothing\n", {}],
    ["a list", "- a\n", undefined],
    ["a scalar", "text\n", undefined],
    ["an entry with no value", "packages:\n", { packages: null }],
    ["only entries that were not asked for", "catalog: {a: 1}\n", {}],
    ["a prototype name as a key", "packages: {__proto__: {a: 1}}\n", { packages: JSON.parse('{"__proto__":{"a":1}}') as unknown }],
    ["a %YAML 1.1 file, held to the same rules", "%YAML 1.1\n---\npackages: [yes, 1:30]\n", { packages: ["yes", "1:30"] }],
  ])("reads %s", (_name, text, entries) => {
    expect(readWorkspaceYaml(text, ["packages"])).toEqual({ entries, aliased: false });
  });

  it("reads many anchors, each used a few times inside one anchored list, without the library's alias search", () => {
    const costly = costlySteps();
    const read = readWorkspaceYaml(MANY_ANCHORS, ["packages", "m"]);
    expect(read).toEqual({ entries: { packages: ["apps/*"], m: Array(90).fill("v") }, aliased: true });
    expect(costly()).toEqual({});
  });

  it("does not convert a key that is a list or a mapping, and refuses one inside a wanted entry", () => {
    const costly = costlySteps();
    expect(readWorkspaceYaml(SHALLOW_KEYS, ["packages"])).toEqual({ entries: { packages: ["apps/*"] }, aliased: false });
    expect(readWorkspaceYaml(SHALLOW_KEYS, ["x"])).toEqual({ refused: "key" });
    expect(costly()).toEqual({});
  });

  it.each([["deep keys", DEEP_KEYS], ["deep keys beside anchors", KEYS_AND_ANCHORS], ["deep lists", `x: ${"[".repeat(65)}${"]".repeat(65)}\n`], ["deep dashes", `x:\n${"- ".repeat(65)}a\n`]])("refuses %s before the library composes them", (_name, text) => {
    const composed = vi.spyOn(Composer.prototype, "next");
    expect(readWorkspaceYaml(text, ["packages"])).toEqual({ refused: "depth" });
    expect(composed).not.toHaveBeenCalled();
  });

  it("reads a file nested as deep as the limit", () => {
    const depth = WORKSPACE_YAML_MAX_DEPTH - 1;
    expect(readWorkspaceYaml(`${PACKAGES}x: ${"[".repeat(depth)}${"]".repeat(depth)}\n`, ["packages"])).toEqual({ entries: { packages: ["apps/*"] }, aliased: false });
  });

  it("bounds what aliases expand to, and an anchor that holds itself", () => {
    const list = (count: number) => `a: &a [${"x,".repeat(99)}]\ncatalog: [${"*a ,".repeat(count)}]\n`;
    // One use of the list is the list and its 99 values.
    const uses = WORKSPACE_YAML_MAX_ALIASED / 100;
    expect(readWorkspaceYaml(list(uses), ["catalog"]).refused).toBeUndefined();
    const refusal = { refused: "aliases", cause: "Excessive alias count indicates a resource exhaustion attack" };
    expect(readWorkspaceYaml(list(uses + 1), ["catalog"])).toEqual(refusal);
    expect(readWorkspaceYaml(list(uses + 1), ["packages"]).refused).toBeUndefined();
    expect(readWorkspaceYaml("catalog: &c [*c ]\n", ["catalog"])).toEqual(refusal);
    // Sources a merge takes count too, an empty mapping included.
    const merges = (count: number) => `e: &e {}\n<<: [${"*e ,".repeat(count)}]\n`;
    expect(readWorkspaceYaml(merges(WORKSPACE_YAML_MAX_ALIASED), ["catalog"]).refused).toBeUndefined();
    expect(readWorkspaceYaml(merges(WORKSPACE_YAML_MAX_ALIASED + 1), ["catalog"])).toEqual(refusal);
  });

  // 412-S1-1: the count alone let one long value through 10,000 times, and each reader then went over every copy.
  it.each([
    ["values", (text: string, uses: number) => `a: &a ${text}\ncatalog: [${"*a ,".repeat(uses)}]\n`],
    ["values inside an aliased list", (text: string, uses: number) => `a: &a [${text}]\ncatalog: [${"*a ,".repeat(uses)}]\n`],
    ["key names of an aliased mapping", (text: string, uses: number) => `a: &a {${text}: }\ncatalog: [${"*a ,".repeat(uses)}]\n`],
    ["key names that are aliases themselves", (text: string, uses: number) => `a: &a ${text}\ncatalog: [${"{*a : },".repeat(uses)}]\n`],
    ["key names a merge takes", (text: string, uses: number) => `a: &a {${text}: }\ncatalog: {<<: [${"*a ,".repeat(uses)}]}\n`],
  ])("bounds the characters read through aliases: %s", (_name, file) => {
    const uses = 2048;
    const each = WORKSPACE_YAML_MAX_ALIASED_CHARS / uses;
    expect(readWorkspaceYaml(file("v".repeat(each), uses), ["catalog"]).refused).toBeUndefined();
    const refusal = { refused: "aliases", cause: "Excessive alias count indicates a resource exhaustion attack" };
    expect(readWorkspaceYaml(file("v".repeat(each + 1), uses), ["catalog"])).toEqual(refusal);
    // The same characters written out, or outside the wanted entries, are not counted.
    expect(readWorkspaceYaml(`catalog: [${`${"v".repeat(each + 1)},`.repeat(uses)}]\n`, ["catalog"]).refused).toBeUndefined();
    expect(readWorkspaceYaml(file("v".repeat(each + 1), uses), ["packages"]).refused).toBeUndefined();
  });

  it("reads a large catalog whose versions are all aliases", () => {
    const names = Array.from({ length: 2000 }, (_, i) => `package-${i}`);
    const text = `versions: {a: &a ^18.3.1, b: &b workspace:~1.0.0-beta.12}\ncatalog:\n${names.map((name, i) => `  ${name}: *${i % 2 ? "a" : "b"}\n`).join("")}`;
    expect(readWorkspaceYaml(text, ["catalog"])).toEqual({ entries: { catalog: Object.fromEntries(names.map((name, i) => [name, i % 2 ? "^18.3.1" : "workspace:~1.0.0-beta.12"])) }, aliased: true });
  });

  it.each([
    ["a repeated key", "packages: []\ncatalog:\n  a: 1\n  a: 2\n", "Map keys must be unique at line 4, column 3"],
    ["a repeated entry", "packages: []\npackages: []\n", "Map keys must be unique at line 2, column 1"],
    ["an alias with no anchor before it", "a: *b\nc: &b 1\n", "Unresolved alias (the anchor must be set before the alias): b"],
    ["a second document", "a: 1\n---\nb: 1\n", "Source contains multiple documents; please use YAML.parseAllDocuments() at line 2, column 1"],
    ["a list that is not closed", "packages: [\n", "Flow sequence in block collection must be sufficiently indented and end with a ] at line 2, column 1"],
  ])("refuses %s in the library's words", (_name, text, cause) => {
    expect(readWorkspaceYaml(text, ["packages"])).toEqual({ refused: "syntax", cause });
    expect(() => { parse(text); }).toThrow(cause);
  });

  it("refuses a text over the size bound unread", () => {
    expect(readWorkspaceYaml(`${PACKAGES}#${"x".repeat(WORKSPACE_YAML_MAX_CHARS)}`, ["packages"])).toEqual({ refused: "size" });
  });

  it("takes entries through a << key as pnpm does, and an entry the file writes itself wins", () => {
    const text = "base: &b {pnpmfile: a.cjs, catalog: 1}\n<<: [*b , {catalog: 2, more: 3}]\npnpmfile: own.cjs\n";
    const wanted = ["pnpmfile", "catalog", "more"];
    expect(readWorkspaceYaml(text, wanted)).toEqual({ entries: { pnpmfile: "own.cjs", catalog: 1, more: 3 }, aliased: true });
    expect(parse(text, { merge: true })).toMatchObject({ pnpmfile: "own.cjs", catalog: 1, more: 3 });
    // A quoted key is the two characters, not a merge.
    expect(readWorkspaceYaml('"<<": {packages: [a]}\n', ["packages"])).toEqual({ entries: {}, aliased: false });
  });

  // GitLab#3901: merging goes over each source's entries, so the entries gone over through aliases are counted. The count
  // is of the name lookups the merge makes, so it grows with the work done and not with the clock.
  it.each([
    ["one large mapping merged over and over", `a: &a {${Array.from({ length: 200 }, (_, i) => `k${i}: 1`).join(", ")}}\ncatalog: {${"<<: *a, ".repeat(5_000)}}\n`],
    ["a chain in which each mapping merges the one before it twice", `a0: &a0 {k: 1}\n${Array.from({ length: 40 }, (_, i) => `a${i + 1}: &a${i + 1} {<<: [*a${i}, *a${i}]}`).join("\n")}\ncatalog: *a40\n`],
    ["a mapping that merges itself", "catalog: &c {<<: *c}\n"],
    ["an alias chain longer than the depth bound", `a0: &a0 {k: 1}\n${Array.from({ length: 200 }, (_, i) => `a${i + 1}: &a${i + 1} {<<: *a${i}}`).join("\n")}\ncatalog: *a200\n`],
  ])("refuses %s after a bounded number of operations", (_name, text) => {
    const lookups = vi.spyOn(Map.prototype, "has");
    const read = readWorkspaceYaml(text, ["catalog"]);
    const operations = lookups.mock.calls.length;
    lookups.mockRestore();
    expect(read).toEqual({ refused: "aliases", cause: "Excessive alias count indicates a resource exhaustion attack" });
    expect(operations).toBeLessThan(5 * WORKSPACE_YAML_MAX_ALIASED);
  });

  // The library's repeated-key check compares each key with every one before it, its own handling of `!!omap` does the
  // same, and each of its errors costs a stack trace.
  it("has the library check no keys, resolve no known tag and take no stack trace, and leaves the trace limit as it was", () => {
    const limits: number[] = [];
    const options: unknown[] = [];
    const compose = Composer.prototype.compose;
    vi.spyOn(Composer.prototype, "compose").mockImplementation(function (this: Composer, ...args) {
      limits.push(Error.stackTraceLimit);
      options.push((this as unknown as { options: unknown }).options);
      return compose.apply(this, args);
    });
    const before = Error.stackTraceLimit;
    expect(readWorkspaceYaml("packages: !!omap [a: 1, a: 2]\n", ["packages"])).toEqual({ entries: { packages: [{ a: 1 }, { a: 2 }] }, aliased: false });
    readWorkspaceYaml("packages: [\n", ["packages"]);
    expect(options).toEqual(Array(2).fill({ schema: "core", resolveKnownTags: false, uniqueKeys: false }));
    expect(limits).toEqual([0, 0]);
    expect(Error.stackTraceLimit).toBe(before);
  });

  it("writes none of the file to stderr", () => {
    const warned = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    readWorkspaceYaml(`x: !unknown v\n${SHALLOW_KEYS}`, ["packages", "x"]);
    expect(warned).not.toHaveBeenCalled();
  });
});

describe("every reader of a client's pnpm-workspace.yaml", () => {
  const PAGE = 'import { debounce } from "lodash-es";\nexport default function P() { return <div>{typeof debounce}</div>; }\n';
  const tree = (yaml: string): string => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-workspace-yaml-")));
    dirs.push(root);
    const files = {
      "pnpm-workspace.yaml": yaml,
      "package.json": JSON.stringify({ name: "root", dependencies: { next: "catalog:" } }),
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters: {}\n",
      ".git/HEAD": "ref: refs/heads/main\n",
      "apps/web/package.json": JSON.stringify({ name: "web" }),
      "app/page.tsx": PAGE,
      "patches/left-pad.patch": "x\n",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    return root;
  };
  // A dependency preparation reaches both readers only behind a lockfile it can reproduce.
  const LOCKFILE = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: 7.0.0\n        version: 7.0.0\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==}\nsnapshots:\n  is-number@7.0.0: {}\n";
  const prepare = async (root: string) => {
    writeFileSync(join(root, "pnpm-lock.yaml"), LOCKFILE);
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-workspace-yaml-cache-"));
    dirs.push(cacheDir);
    return prepareCorpusDependencies({ targetDir: root, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", runInstall: vi.fn() });
  };
  const READERS: Record<string, (root: string, yaml: string) => unknown> = {
    "the root workspace inventory": (root) => {
      const { declarationUnread, treeSearch } = collectWorkspaceManifests(root);
      return { apps: discoverWorkspaceInventory(root).applicationWorkspaceIds, declarationUnread, treeSearch };
    },
    "the M7 performance checks": (root) => detectPerfCodeFindings(loadSources(root), "next").filter((f) => /barrel/i.test(f.taxonomy)).map((f) => f.coverageClass ?? "finding"),
    "the M5 catalog rows": (_root, yaml) => knipToFindings({ files: [], issues: [{ file: "pnpm-workspace.yaml", exports: [], types: [], catalog: [{ name: "zod" }] }] }, {}, new Set(), new Set(), new Set(), new Set(), new Map([["pnpm-workspace.yaml", { identity: "1", text: yaml }], ["package.json", { identity: "2", text: "{}" }]])).filter((f) => f.title.includes("catalog")).map((f) => f.title),
    "the M1 install-time patches": (root) => parseGitleaksFindings([{ RuleID: "generic-api-key", File: join(root, "patches/left-pad.patch"), StartLine: 1, Match: "k = 9f8e7d6c5b4a", Secret: "9f8e7d6c5b4a" }], "source", root).map((f) => f.severity),
    "the M8 workspace check": (root) => workspaceListsFolder(root, join(root, "apps/web")),
    "the client install root": (root) => {
      const destination = mkdtempSync(join(tmpdir(), "harvey-workspace-yaml-copy-"));
      dirs.push(destination);
      try {
        return copyInstallRoot(join(root, "apps/web"), destination, { target: root, checkoutRoot: undefined }).root === root;
      } catch (error) {
        return (error as Error).message;
      }
    },
    // GitLab#3669: a nested root's member that is a link into node_modules is read, or its link is named.
    "the linked-member search in a nested root": (_root, yaml) => {
      const outer = realpathSync(mkdtempSync(join(tmpdir(), "harvey-workspace-yaml-nested-")));
      dirs.push(outer);
      mkdirSync(join(outer, "nested/apps"), { recursive: true });
      mkdirSync(join(outer, "nested/node_modules/linked"), { recursive: true });
      for (const folder of ["", "nested", "nested/node_modules/linked"]) writeFileSync(join(outer, folder, "package.json"), "{}");
      writeFileSync(join(outer, "nested/pnpm-workspace.yaml"), yaml);
      symlinkSync("../node_modules/linked", join(outer, "nested/apps/linked"), "dir");
      const { scanDir, cleanup, unassessedAliases } = resolveScanScope(outer);
      const read = existsSync(join(scanDir, "nested/apps/linked/package.json"));
      cleanup();
      return { read, named: unassessedAliases.map((alias) => alias.path) };
    },
  };
  const NOT_READ = "is in a form Harvey does not read, so whether it";
  const REFUSED: Record<string, unknown> = {
    "the root workspace inventory": { apps: ["workspace:apps/web", "workspace:root"], declarationUnread: true, treeSearch: true },
    "the M7 performance checks": ["core-not-run"],
    "the M5 catalog rows": ["Unused catalog entry reported at pnpm-workspace.yaml"],
    "the M1 install-time patches": ["High"],
    "the M8 workspace check": `one of its workspace patterns ${NOT_READ} lists the target is unknown`,
    "the client install root": `a workspace pattern in the target folder ${NOT_READ} includes the target is unknown and the install was not run`,
    "the linked-member search in a nested root": { read: false, named: ["nested/apps/linked"] },
  };
  const READ: Record<string, unknown> = {
    "the root workspace inventory": { apps: ["workspace:apps/web"], declarationUnread: undefined, treeSearch: undefined },
    "the M7 performance checks": ["core-not-run"],
    "the M5 catalog rows": ["Unused catalog entry reported at pnpm-workspace.yaml"],
    "the M1 install-time patches": ["Low"],
    "the M8 workspace check": true,
    "the client install root": true,
    "the linked-member search in a nested root": { read: true, named: [] },
  };
  let costly: () => Record<string, number>;
  beforeEach(() => { costly = costlySteps(); });

  describe.each(Object.keys(READERS))("%s", (reader) => {
    const run = (yaml: string): unknown => READERS[reader]!(tree(yaml), yaml);

    it.each([["many anchors inside one anchored list", MANY_ANCHORS], ["collection-valued keys", SHALLOW_KEYS]])("reads a file with %s, with none of the costly steps", (_name, yaml) => {
      expect(run(yaml)).toEqual(reader === "the M5 catalog rows" ? ["Unused catalog entry reported at pnpm-workspace.yaml"] : READ[reader]);
      expect(costly()).toEqual({});
    });

    it.each([["deep collection-valued keys", DEEP_KEYS], ["deep collection-valued keys beside many anchors", KEYS_AND_ANCHORS], ["one long value read through many aliases", LONG_VALUE]])("refuses a file with %s, and says what it says of a declaration it did not use", (_name, yaml) => {
      expect(run(yaml)).toEqual(REFUSED[reader]);
      expect(costly()).toEqual({});
    });
  });

  // GitLab#3901: each file declares through a `<<` key only, so a reader that leaves merged entries out takes it for a
  // file of settings.
  const MERGED = "<<: {packages: [apps/*], catalog: {next: 12.3.4, zod: 1.0.0}, patchedDependencies: {left-pad@1.3.0: patches/left-pad.patch}}\n";
  const BY_MERGE: Record<string, unknown> = {
    ...READ,
    "the M7 performance checks": ["finding"],
    "the M5 catalog rows": ["Unused pnpm catalog entry declared in pnpm-workspace.yaml"],
    "the M1 install-time patches": ["High"],
  };
  it.each(Object.keys(READERS))("%s takes what a << key brings in", (reader) => {
    expect(READERS[reader]!(tree(MERGED), MERGED)).toEqual(BY_MERGE[reader]);
  });

  it("the install inputs and Knip's workspaces take what a << key brings in", async () => {
    const read = await prepare(tree("<<: {packages: [apps/*], pnpmfile: merged-hooks.cjs}\n"));
    expect(`${read.reason} ${read.sourceTreeReason}`).not.toContain("statically enumerable");
    expect(read.sourceTreeReason).toContain("merged-hooks.cjs");
  });

  it("reads an ordinary file with anchors and catalogs", () => {
    const root = tree(ORDINARY);
    const read = Object.fromEntries(Object.entries(READERS).map(([name, reader]) => [name, reader(root, ORDINARY)]));
    expect(read).toEqual({ ...READ, "the M5 catalog rows": ["Unused pnpm catalog entry declared in pnpm-workspace.yaml"], "the M1 install-time patches": ["High"] });
    // An alias anywhere withholds the version, as before; the same file without one states it.
    const plain = tree(ORDINARY.replaceAll(/&\w+|\*(?=react|legacy)/g, ""));
    expect(READERS["the M7 performance checks"]!(plain, "")).toEqual(["finding"]);
  });

  it("the install inputs and Knip's workspaces read many anchors, and disclose a refused file in the words they had", async () => {
    const read = await prepare(tree(MANY_ANCHORS));
    expect(`${read.reason} ${read.sourceTreeReason}`).not.toContain("pnpm-workspace.yaml");
    const refused = await prepare(tree(KEYS_AND_ANCHORS));
    expect(refused.reason).toContain("pnpm-workspace.yaml could not be parsed while enumerating package-manager workspaces");
    expect(refused.sourceTreeReason).toContain("pnpmfile settings or imports not covered as install inputs: pnpm-workspace.yaml could not be parsed for pnpmfile settings");
    // The lockfile's own readers convert it whole.
    expect(Object.keys(costly())).toEqual(["whole-file conversion"]);
  });
});
