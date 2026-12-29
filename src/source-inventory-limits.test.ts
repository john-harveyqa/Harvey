import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type * as TS from "typescript";
import { productSourceInventory } from "./source-inventory.js";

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
  return { ...actual, lstatSync };
});

// The compiler the module under test loads on first use. Its exports are read-only, so it is handed a copy
// that inherits them, with the two this file replaces made writable.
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

    expect(found).toEqual([expect.stringContaining("is longer than 4096 characters or 256 folders")]);
  });

  it.each([[256, 0], [257, 1]])("reads a pattern %i folders deep, or refuses it, at the limit", (folders, gaps) => {
    const found = reasons(tree({ "tsconfig.json": settings.include!(deep(folders)) }));

    expect(found).toHaveLength(gaps);
  });

  it.each([[4096, 0], [4097, 1]])("does the same for a pattern of %i characters", (length, gaps) => {
    const found = reasons(tree({ "tsconfig.json": settings.include!(`src/${"a".repeat(length - 4)}`) }));

    expect(found).toHaveLength(gaps);
  });

  it("refuses only the configuration that holds it", () => {
    const root = tree({
      "a/tsconfig.json": { compilerOptions, include: [deep(300)] },
      "b/tsconfig.json": { compilerOptions: { types: [], outDir: "built" }, files: ["b.ts"] },
      "b/b.ts": "export {};\n",
      "c/tsconfig.json": { compilerOptions, include: [deep(300)] },
    });

    const inventory = productSourceInventory(root);

    expect(inventory.unresolvedConfigurations.map((gap) => gap.path)).toEqual(["a/tsconfig.json", "c/tsconfig.json"]);
    expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain("b/built");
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
