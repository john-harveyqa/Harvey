import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type * as TS from "typescript";
import { measureCodebaseSize, readPopulation } from "./scan/codebase-size.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { productSourceInventory, productSourceInventoryForScope, productSourceInventoryForTarget } from "./source-inventory.js";

// Text a client controls in tsconfig.json (GitLab #3941). Several of these shapes end the
// process when they reach TypeScript, so each row stops the work before that point when the limit is missing: the
// failing direction is an assertion, never a dead worker.
const probe = vi.hoisted(() => ({ lstat: 0, ceiling: Number.POSITIVE_INFINITY }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const lstatSync = ((...args: Parameters<typeof actual.lstatSync>) => {
    if (++probe.lstat > probe.ceiling) throw new Error("the walk read every folder of the path");
    return actual.lstatSync(...args);
  }) as typeof actual.lstatSync;
  // Stands for a disk that answers with an error for one file.
  const openSync = ((...args: Parameters<typeof actual.openSync>) => {
    if (String(args[0]).endsWith("/failing-disk/tsconfig.json")) throw Object.assign(new Error("EIO"), { code: "EIO" });
    return actual.openSync(...args);
  }) as typeof actual.openSync;
  return { ...actual, lstatSync, openSync };
});

// The compiler the module under test loads on first use. Its exports are read-only, so it is handed a copy
// that inherits them, with the ones this file replaces made writable.
const require = createRequire(import.meta.url);
const real = require("typescript") as typeof TS;
const ts = Object.create(real, Object.fromEntries((["getParsedCommandLineOfConfigFile", "createProgram"] as const)
  .map((name) => [name, { value: real[name], writable: true, configurable: true, enumerable: true }]))) as typeof TS;
require.cache[require.resolve("typescript")]!.exports = ts;
const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  probe.ceiling = Number.POSITIVE_INFINITY;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function put(root: string, path: string, content: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
}

function tree(files: Record<string, unknown>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-inventory-limits-"));
  dirs.push(root);
  for (const [path, content] of Object.entries({ "package.json": "{}", "src/x.ts": "export {};\n", ...files })) {
    put(root, path, typeof content === "string" ? content : JSON.stringify(content));
  }
  return root;
}

const reasons = (root: string): string[] => productSourceInventory(root).unresolvedConfigurations.map((gap) => gap.reason);
const compilerOptions = { noEmit: true, types: [] };
const deep = (folders: number): string => `${"a/".repeat(folders)}out`;

// Stands in front of TypeScript's matcher: a pattern this long must be refused before it gets there.
function guardMatcher(): void {
  const original = ts.sys.readDirectory.bind(ts.sys);
  vi.spyOn(ts.sys, "readDirectory").mockImplementation((path, extensions, exclude, include, depth) => {
    if ([...(exclude ?? []), ...(include ?? [])].some((pattern) => pattern.length > 1000)) {
      throw new Error("a long pattern reached TypeScript");
    }
    return original(path, extensions, exclude, include, depth);
  });
}

describe("a long file pattern in a tsconfig (GitLab #3941)", () => {
  const settings: Record<string, (path: string) => Record<string, unknown>> = {
    include: (path) => ({ compilerOptions, include: ["src", path] }),
    exclude: (path) => ({ compilerOptions, include: ["src"], exclude: [path] }),
    outDir: (path) => ({ compilerOptions: { ...compilerOptions, outDir: path }, include: ["src"] }),
  };

  it.each(Object.entries(settings).flatMap(([name, config]) => [4000, 300_000].flatMap((folders) => [
    [name, folders, "set directly", { "tsconfig.json": config(deep(folders)) }] as const,
    // The base sets the pattern; the config that extends it does not override it.
    [name, folders, "inherited", { "base.json": config(deep(folders)), "tsconfig.json": { extends: "./base.json" } }] as const,
  ])))("%s of %i folders, %s, is a disclosed gap", (_name, _folders, _how, files) => {
    guardMatcher();

    const found = reasons(tree(files));

    expect(found).toEqual([expect.stringContaining("longer than 4096 characters or 256 folders was not applied")]);
  });

  it.each([[256, 0], [257, 1]])("reads a pattern %i folders deep, or refuses it, at the limit", (folders, gaps) => {
    const found = reasons(tree({ "tsconfig.json": settings.include!(deep(folders)) }));

    expect(found).toHaveLength(gaps);
  });

  it.each([[4096, 0], [4097, 1]])("does the same for a pattern of %i characters", (length, gaps) => {
    const found = reasons(tree({ "tsconfig.json": settings.include!(`src/${"a".repeat(length - 4)}`) }));

    expect(found).toHaveLength(gaps);
  });

  it("reports only the configuration that holds it, and leaves no output folder out while it is unread", () => {
    const root = tree({
      "a/tsconfig.json": { compilerOptions, include: [deep(300)] },
      "b/tsconfig.json": { compilerOptions: { types: [], outDir: "built" }, files: ["b.ts"] },
      "b/b.ts": "export {};\n",
      "b/built/kept.ts": "export {};\n",
      "c/tsconfig.json": { compilerOptions, include: [deep(300)] },
    });

    const inventory = productSourceInventory(root);

    expect(inventory.unresolvedConfigurations.map((gap) => gap.path)).toEqual(["a/tsconfig.json", "b/tsconfig.json", "c/tsconfig.json"]);
    expect(inventory.unresolvedConfigurations[1]!.reason).toContain("TypeScript output b/built is retained as candidate source: a/tsconfig.json was not read in full");
    expect(inventory.excludedDirectoryFor("b/built/kept.ts")).toBeUndefined();
  });

  it("discloses patterns that only together pass what a regular expression holds, without quoting them", () => {
    const root = tree({ "tsconfig.json": settings.include!("lib") });
    vi.spyOn(ts.sys, "readDirectory").mockImplementation(() => {
      throw new SyntaxError(`Invalid regular expression: /^${root}/: Regular expression too large`);
    });

    const found = reasons(root);

    expect(found).toEqual([expect.stringContaining("together too large")]);
    expect(found[0]).not.toContain(root);
  });
});

describe("a `files` entry naming a missing path (GitLab #3941)", () => {
  it.each([4000, 300_000])("%i folders deep stops the link walk at the first absent folder", (folders) => {
    const root = tree({ "tsconfig.json": { compilerOptions, files: [`${deep(folders)}.ts`] } });
    probe.lstat = 0;
    probe.ceiling = 3000;

    const found = reasons(root);

    expect(probe.lstat).toBeLessThan(100);
    expect(found).toEqual([expect.stringMatching(/File 'a\/a\/.*\/out\.ts' not found\./s)]);
  });

  // With `nodenext`, TypeScript looks for a package.json in every folder above each file and keeps each path.
  it("is refused once TypeScript's search above it passes the budget", () => {
    const root = tree({ "tsconfig.json": { compilerOptions: { ...compilerOptions, module: "nodenext" }, files: [`${deep(6000)}.ts`] } });

    const found = reasons(root);

    expect(found).toEqual([expect.stringContaining("was stopped before it exhausted memory")]);
  });
});

describe("lists as long as a client makes them (GitLab #3941)", () => {
  // Past the number of arguments a call takes: MEASURED on Node 24.19.0, 125,000 spread entries threw.
  const count = 300_000;

  // The compiler is handed a short list and answers with a long one, so the row costs no 300,000-entry parse.
  it("follows 300,000 project references", () => {
    const root = tree({
      "tsconfig.json": { compilerOptions, files: ["src/x.ts"] },
      "r/tsconfig.json": { compilerOptions, files: [] },
    });
    const parse = ts.getParsedCommandLineOfConfigFile;
    const create = ts.createProgram;
    vi.spyOn(ts, "getParsedCommandLineOfConfigFile").mockImplementation((...args) => {
      const parsed = parse(...args)!;
      return args[0] === join(root, "tsconfig.json") ? { ...parsed, projectReferences: new Array(count).fill({ path: join(root, "r") }) } : parsed;
    });
    vi.spyOn(ts, "createProgram").mockImplementation(((options: TS.CreateProgramOptions) => create({ ...options, projectReferences: [] })) as typeof ts.createProgram);

    expect(reasons(root)).toEqual([]);
  });

  it("collects 300,000 compiler diagnostics as a gap", () => {
    const root = tree({ "tsconfig.json": { compilerOptions, files: ["src/x.ts"] } });
    const create = ts.createProgram;
    vi.spyOn(ts, "createProgram").mockImplementation(((options: TS.CreateProgramOptions) => {
      const program = create(options);
      const diagnostic = { category: ts.DiagnosticCategory.Error, code: 0, messageText: "x", file: undefined, start: undefined, length: undefined };
      return { ...program, getOptionsDiagnostics: () => new Array<TS.Diagnostic>(count).fill(diagnostic) };
    }) as unknown as typeof ts.createProgram);

    const found = reasons(root);

    expect(found).toHaveLength(1);
    expect(found[0]).not.toContain("overflowed");
    expect(found[0]!.split("; ")).toHaveLength(count);
  });
});

// GitLab #3941, rule for every limit: main kept each authored file below in the scan, because a tsconfig compiles it.
// What a limit hides from that list must not let a folder a configuration calls build output be left out.
const vite = (outDir: string): string => `export default { build: { outDir: "${outDir}" } };\n`;
const long = deep(300);

const trees: Record<string, { files: Record<string, unknown>; authored: string[]; unread: string }> = {
  "one long pattern beside a Vite output folder that holds source": {
    files: { "tsconfig.json": { compilerOptions, include: ["src", long] }, "vite.config.ts": vite("src") },
    authored: ["src/x.ts"],
    unread: "tsconfig.json",
  },
  "one long pattern in a sibling of the project that calls the folder its output": {
    files: {
      "a/tsconfig.json": { compilerOptions, include: ["../lib", long] },
      "b/tsconfig.json": { compilerOptions: { types: [], outDir: "../lib" }, files: ["b.ts"] },
      "b/b.ts": "export {};\n",
      "lib/secret.ts": "export const secret = 1;\n",
    },
    authored: ["lib/secret.ts", "b/b.ts"],
    unread: "a/tsconfig.json",
  },
  "3 MB import names in another package": {
    files: {
      "packages/a/tsconfig.json": { compilerOptions, include: ["src", "../b/api"] },
      "packages/a/src/1/2/3/4/5/6/7/8/i.ts": ["a", "b", "c"].map((name) => `import "./${`${name}/`.repeat(1_500_000)}x";\n`).join(""),
      "packages/b/package.json": {},
      "packages/b/vite.config.ts": vite("api"),
      "packages/b/api/handler.ts": "export {};\n",
    },
    authored: ["packages/b/api/handler.ts"],
    unread: "packages/a/tsconfig.json",
  },
  "200 imports from a file 419 folders deep": {
    files: {
      "tsconfig.json": { compilerOptions, include: ["src"] },
      "vite.config.ts": vite("src/server"),
      "src/server/run.ts": "export {};\n",
      [`src/${"a/".repeat(419)}i.ts`]: Array.from({ length: 200 }, (_, index) => `import "zz${index}";\n`).join(""),
    },
    authored: ["src/server/run.ts"],
    unread: "tsconfig.json",
  },
};

describe("a configuration a limit keeps from being read in full (GitLab #3941)", () => {
  it.each(Object.entries(trees))("leaves no authored file out: %s", (_name, { files, authored, unread }) => {
    const inventory = productSourceInventory(tree(files));

    // Nothing in the tree is left out, so what the scanners are pointed at holds everything an earlier reading kept.
    expect([...Object.keys(files), ...authored].filter((path) => inventory.excludedDirectoryFor(path) !== undefined)).toEqual([]);
    const said = inventory.unresolvedConfigurations.map((gap) => `${gap.path}: ${gap.reason}`);
    expect(said).toContainEqual(expect.stringMatching(new RegExp(`^${unread}: TypeScript effective configuration is incomplete: `)));
    expect(said).toContainEqual(expect.stringContaining(`retained as candidate source: ${unread} was not read in full`));
  });

  it("keeps a member's output folder when the inventory is scoped to that member", () => {
    const { files } = trees["3 MB import names in another package"]!;
    const root = tree(files);

    const inventory = productSourceInventoryForScope(root, join(root, "packages/b"));

    expect(inventory.excludedDirectoryFor("api/handler.ts")).toBeUndefined();
    expect(inventory.unresolvedConfigurations.map((gap) => gap.reason)).toContainEqual(expect.stringContaining("retained as candidate source"));
  });

  it("leaves a referencing configuration its own files and references, and names the one that holds the pattern", () => {
    const root = tree({
      "tsconfig.json": { compilerOptions, files: ["src/x.ts"], references: [{ path: "./a" }, { path: "./b/build.json" }] },
      "a/tsconfig.json": { compilerOptions: { types: [] }, include: [long] },
      "b/build.json": { compilerOptions: { types: [], composite: true }, files: ["b.ts"] },
      "b/b.ts": "export {};\n",
      "vite.config.ts": vite("src"),
    });

    const inventory = productSourceInventory(root);

    // The compiler spells an input by the root as given or as the disk resolves it.
    expect(inventory.compilerInputs.map((path) => path.split(`${basename(root)}/`)[1]).sort()).toEqual(["b/b.ts", "src/x.ts"]);
    const patterns = inventory.unresolvedConfigurations.filter((gap) => gap.reason.includes("was not applied"));
    expect(patterns.map((gap) => gap.path)).toEqual(["a/tsconfig.json"]);
    expect(patterns[0]!.reason).toContain("it is set in a/tsconfig.json");
    expect(inventory.excludedDirectoryFor("src/x.ts")).toBeUndefined();
  });

  it("names the extended file that holds the pattern, and keeps what the extending configuration lists itself", () => {
    const root = tree({
      "tsconfig.json": { extends: "./base.json", compilerOptions, files: ["src/x.ts"] },
      "base.json": { include: [long] },
      "vite.config.ts": vite("src"),
    });

    const inventory = productSourceInventory(root);

    expect(inventory.compilerInputs.some((path) => path.endsWith("/src/x.ts"))).toBe(true);
    expect(inventory.unresolvedConfigurations).toContainEqual(expect.objectContaining({ path: "tsconfig.json", reason: expect.stringContaining("it is set in base.json") }));
    expect(inventory.excludedDirectoryFor("src/x.ts")).toBeUndefined();
  });

  it("does the same for a configuration nested past the parser's limit", () => {
    const root = tree({
      "tsconfig.json": `{"include":["src"],"x":${"[".repeat(300)}${"]".repeat(300)}}`,
      "vite.config.ts": vite("src"),
    });

    expect(productSourceInventory(root).excludedDirectoryFor("src/x.ts")).toBeUndefined();
  });
});

// A configuration that is there and was not read gives no list of compiled files either (GitLab #3941).
const listsSource = JSON.stringify({ compilerOptions, include: ["src"] });
const outside = (root: string, content: string): string => {
  const directory = mkdtempSync(join(tmpdir(), "harvey-inventory-limits-outside-"));
  dirs.push(directory);
  put(directory, "tsconfig.json", content);
  return join(directory, "tsconfig.json");
};
const link = (root: string, path: string, target: string): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  symlinkSync(target, join(root, path));
};
// A root user reads through mode 000, so those rows run only as a user that is not root.
const asRoot = process.getuid?.() === 0;

const notRead: Array<{ name: string; skip?: boolean; files: Record<string, unknown>; prepare?: (root: string) => void }> = [
  {
    name: "writing the shortened text back fails",
    files: { "tsconfig.json": JSON.stringify({ compilerOptions, include: ["src", deep(300)], "write-back-fails": true }) },
    prepare: () => {
      const stringify = JSON.stringify;
      vi.spyOn(JSON, "stringify").mockImplementation((value: unknown, ...rest: unknown[]) => {
        if (typeof value === "object" && value !== null && "write-back-fails" in value) throw new RangeError("Invalid string length");
        return stringify(value, ...rest as []);
      });
    },
  },
  {
    name: "a value inside 1,000 parentheses overflows the parse",
    files: { "tsconfig.json": `{"include":["src"],"x":${"(".repeat(1000)}1${")".repeat(1000)},"pad":"${"p".repeat(5000)}"}` },
  },
  { name: "the disk answers with an error", files: { "failing-disk/tsconfig.json": listsSource.replace('"src"', '"../src"') } },
  { name: "it may not be read", skip: asRoot, files: { "tsconfig.json": listsSource }, prepare: (root) => chmodSync(join(root, "tsconfig.json"), 0o000) },
  { name: "the file it extends may not be read", skip: asRoot, files: { "base.json": listsSource, "tsconfig.json": { extends: "./base.json" } }, prepare: (root) => chmodSync(join(root, "base.json"), 0o000) },
  // Named without its ending, the base is asked for before it is read, so it is never read at all.
  { name: "the file it extends by a short name may not be read", skip: asRoot, files: { "base.json": listsSource, "tsconfig.json": { extends: "./base" } }, prepare: (root) => chmodSync(join(root, "base.json"), 0o000) },
  { name: "the file it extends by a short name links out of the tree", files: { "tsconfig.json": { extends: "./base" } }, prepare: (root) => link(root, "base.json", outside(root, listsSource)) },
  { name: "it links to a file that is not there", files: {}, prepare: (root) => link(root, "tsconfig.json", "./gone.json") },
  { name: "it links out of the tree", files: {}, prepare: (root) => link(root, "tsconfig.json", outside(root, listsSource)) },
  { name: "a referenced file links out of the tree", files: { "tsconfig.json": { compilerOptions, files: [], references: [{ path: "./b/build.json" }] } }, prepare: (root) => link(root, "b/build.json", outside(root, listsSource)) },
  { name: "it is not text", files: { "tsconfig.json": "\u0000\u0001\u0002\u0007" } },
  { name: "it stops part way", files: { "tsconfig.json": "{" } },
  { name: "the directory holding it may not be listed", skip: asRoot, files: { "locked/tsconfig.json": listsSource }, prepare: (root) => chmodSync(join(root, "locked"), 0o000) },
];

describe("a configuration that is there and was not read (GitLab #3941)", () => {
  for (const { name, skip, files, prepare } of notRead) {
    it.skipIf(skip === true)(`keeps a declared output folder: ${name}`, () => {
      const root = tree({ "vite.config.ts": vite("src"), ...files });
      prepare?.(root);

      try {
        const inventory = productSourceInventory(root);

        expect(inventory.excludedDirectoryFor("src/x.ts")).toBeUndefined();
        expect(inventory.unresolvedConfigurations.map((gap) => gap.reason)).toContainEqual(expect.stringContaining("Configured output src is retained as candidate source"));
      } finally {
        if (name.includes("listed")) chmodSync(join(root, "locked"), 0o700);
      }
    });
  }

  it("reads a configuration that names files which are not there as before", () => {
    const root = tree({
      "tsconfig.json": { extends: "@absent/base/tsconfig.json", compilerOptions, include: ["src"], references: [{ path: "./nowhere" }] },
      "vite.config.ts": vite("built"),
      "built/out.js": "1;\n",
    });

    const inventory = productSourceInventory(root);

    expect(inventory.excludedDirectoryFor("built/out.js")).toBeDefined();
    expect(inventory.unresolvedConfigurations.map((gap) => gap.reason).join("\n")).not.toContain("retained as candidate source");
  });

  it("does not call an output folder retained when it links out of the tree", () => {
    const root = tree({ "tsconfig.json": { compilerOptions: { ...compilerOptions, outDir: "out" }, include: ["src", deep(300)] }, "vite.config.ts": vite("built") });
    const elsewhere = dirname(outside(root, "{}"));
    link(root, "out", elsewhere);
    link(root, "built", elsewhere);

    const inventory = productSourceInventory(root);

    expect(inventory.excludedDirectoryFor("out/tsconfig.json")).toBeDefined();
    expect(inventory.unresolvedConfigurations.map((gap) => gap.reason).filter((reason) => /(TypeScript output out|Configured output built) is /.test(reason))).toEqual([]);
  });
});

// A template that holds placeholders is an everyday file, and reading it is what tells the two trees apart.
const template = (tsconfig: string) => ({ "templates/app/tsconfig.json": tsconfig, "templates/app/t.ts": "export {};\n" });
const readable = JSON.stringify({ compilerOptions, include: ["t.ts"] });
const placeholders = '{ "compilerOptions": { "outDir": {{out}} } }';
const lines = "export const a = 1;\n".repeat(20);
const quoted = (size: ReturnType<typeof measureCodebaseSize>) => ({ loc: size.loc, files: size.files, excludedFiles: size.excludedFiles, band: size.band });

describe("the size a client is quoted on while a configuration is unread (GitLab #3941)", () => {
  const declarations: Record<string, Record<string, unknown>> = {
    "a tsconfig outDir": { "tsconfig.json": { compilerOptions: { types: [], outDir: "built" }, include: ["src"] }, "built/x.js": lines },
    "a Vite build folder": { "vite.config.ts": vite("built"), "built/x.js": lines },
    "a coverage script": { "package.json": { scripts: { test: "c8 --coverage npm t" } }, "coverage/x.js": lines },
    "files emitted beside their source": { "tsconfig.json": { compilerOptions: { types: [] }, include: ["src/*.ts"] }, "src/x.js": lines },
    "a build folder holding the source": { "vite.config.ts": vite("src") },
  };

  it.each(Object.entries(declarations))("is the same as with the configuration readable: %s", (_name, files) => {
    const readableTree = tree({ ...files, ...template(readable) });
    const unreadTree = tree({ ...files, ...template(placeholders) });

    const size = measureCodebaseSize(unreadTree);

    expect(quoted(size)).toEqual(quoted(measureCodebaseSize(readableTree)));
    expect(size.notQuoted?.files).toBeGreaterThan(0);
    expect(readPopulation(size).files).toBe(size.files + size.notQuoted!.files);
    expect(size.definition).toContain(`Also not counted: ${size.notQuoted!.files} file(s) that a configuration marks as output or as a staged copy.`);
  });

  it("says nothing more when everything that was kept is counted", () => {
    const size = measureCodebaseSize(tree(template(placeholders)));

    expect(size.notQuoted).toBeUndefined();
    expect(size.definition).not.toContain("Also not counted");
  });

  it("is the same for one workspace member", () => {
    const workspace = (tsconfig: string) => tree({
      "package.json": { workspaces: ["pkg"] },
      "pkg/package.json": {},
      "pkg/tsconfig.json": { compilerOptions: { types: [], outDir: "built" }, include: ["src"] },
      "pkg/src/a.ts": "export {};\n",
      "pkg/built/a.js": lines,
      ...template(tsconfig),
    });
    const measure = (root: string) => measureCodebaseSize(join(root, "pkg"), productSourceInventoryForTarget(join(root, "pkg")));
    const size = measure(workspace(placeholders));

    expect(quoted(size)).toEqual(quoted(measure(workspace(readable))));
    expect(size.notQuoted).toEqual({ files: 1, loc: 20 });
  });
});

describe("a scan copy that does not hold the unread tsconfig (GitLab #3941)", () => {
  const files = { "vite.config.ts": vite("src"), "src/run.ts": "export function run(load: () => void) {\n  try {\n    load();\n  } catch {}\n}\n" };
  const shapes: Array<{ name: string; skip?: boolean; prepare: (root: string) => void }> = [
    { name: "a link to nothing", prepare: (root) => symlinkSync("absent.json", join(root, "tsconfig.json")) },
    { name: "a link out of the tree", prepare: (root) => link(root, "tsconfig.json", outside(root, "{}")) },
    { name: "a base that links out", prepare: (root) => { put(root, "tsconfig.json", '{ "extends": "./base.json", "include": ["lib"] }'); link(root, "base.json", outside(root, "{}")); } },
    { name: "a file the audit may not read", skip: process.getuid?.() === 0, prepare: (root) => { put(root, "tsconfig.json", "{}"); chmodSync(join(root, "tsconfig.json"), 0o000); } },
  ];

  for (const { name, skip, prepare } of shapes) {
    it.skipIf(skip === true)(`keeps the folder in the copy: ${name}`, () => {
      const root = tree(files);
      prepare(root);
      const scope = resolveScanScope(root, { skipUnreadable: true });
      try {
        const copy = productSourceInventoryForTarget(scope.scanDir, scope.unreadConfigurations);

        expect(copy.excludedDirectoryFor("src/run.ts")).toBeUndefined();
        expect(productSourceInventory(scope.scanDir, [], scope.unreadConfigurations).excludedDirectoryFor("src/run.ts")).toBeUndefined();
      } finally {
        scope.cleanup();
      }
    });
  }

  it("hands it to static-detect, which then reads the source", () => {
    const root = tree(files);
    symlinkSync("absent.json", join(root, "tsconfig.json"));
    const out = join(tree({}), "findings.json");
    const repo = join(import.meta.dirname, "..");

    const run = spawnSync(join(repo, "node_modules", ".bin", "tsx"), [join(repo, "src", "cli", "static-detect.ts"), root, "--out", out], { cwd: repo, encoding: "utf8", timeout: 25_000 });

    expect(run.status, run.stderr).toBe(0);
    const found = JSON.parse(readFileSync(out, "utf8")) as Array<{ location: string; id: string }>;
    expect(found.map((finding) => finding.location)).toContainEqual(expect.stringContaining("src/run.ts"));
  });
});
