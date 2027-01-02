import { readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { parse, parseFresh, withSourceParseCache } from "../detectors/common.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { HEAVY_CLI_TESTS } from "../heavy-cli-tests.js";

vi.mock("../detectors/common.js", async (original) => (await import("./shared-tree-test-support.js")).onSharedTree(await original()));

const write = (tree: ts.SourceFile): void => void Object.assign(tree, { fileName: "written" });

describe("the parse a detector test file gets (GitLab #4277)", () => {
  it("hands out the read-only tree when no cache is named", () => {
    expect(() => write(parse("a.ts", "const a = 1;"))).toThrow("shared TypeScript AST is immutable");
  });

  it("hands out what a named cache gives, so a row can ask for the ordinary tree", () => {
    const tree = withSourceParseCache({ parse: parseFresh }, () => parse("a.ts", "const a = 1;"));
    write(tree);
    expect(tree.fileName).toBe("written");
  });
});

const ROOT = join(import.meta.dirname, "..", "..");
const COMMON = "src/detectors/common.ts";
// Modules that call parse() and never get the shared tree in production: the stub check runs only from mutation-scan,
// outside a scan context, and its type check writes to the tree; test-only-exports is a gate over this repository.
const ORDINARY_TREE_ONLY = ["src/stub-check.ts", "src/test-only-exports.ts"];
// A test file that judges its rows on both trees itself.
const BOTH_TREES_ITSELF = ["src/scan/prisma-tenant-scope.test.ts"];
// A namespace import names no function, so it counts as one that takes `parse`.
const takesParse = (i: { target: string; names: string[] }): boolean => i.target === COMMON && (i.names.includes("parse") || i.names.includes("*"));
const TAKES_SHARED_TREE = /^vi\.mock\("(?:\.\/|\.\.\/detectors\/|\.\/detectors\/)common\.js", async \(original\) => \(await import\("(?:\.\/|\.\.\/cli\/|\.\/cli\/)shared-tree-test-support\.js"\)\)\.onSharedTree\(await original\(\)\)\);$/m;

function valueImports(path: string): { target: string; names: string[] }[] {
  return ts.createSourceFile(path, readFileSync(join(ROOT, path), "utf8"), ts.ScriptTarget.Latest).statements.flatMap((statement) => {
    if (!ts.isImportDeclaration(statement) || statement.importClause?.isTypeOnly || !ts.isStringLiteral(statement.moduleSpecifier)) return [];
    const bindings = statement.importClause?.namedBindings;
    const names = bindings && ts.isNamedImports(bindings) ? bindings.elements.filter((e) => !e.isTypeOnly).map((e) => (e.propertyName ?? e.name).text) : ["*"];
    const target = relative(ROOT, join(ROOT, dirname(path), statement.moduleSpecifier.text)).replace(/\.js$/, ".ts");
    return names.length > 0 ? [{ target, names }] : [];
  });
}

describe("detector test files take the read-only tree (GitLab #4277)", () => {
  it("is taken by every light test file that imports a module calling parse()", () => {
    const files = readRecursiveSafe(join(ROOT, "src")).filter((name) => name.endsWith(".ts")).map((name) => `src/${name}`);
    const parsers = new Set(files.filter((file) => !file.endsWith(".test.ts") && !ORDINARY_TREE_ONLY.includes(file) && valueImports(file).some(takesParse)));
    const detectorTests = files.filter((file) => file.endsWith(".test.ts") && !HEAVY_CLI_TESTS.includes(file) && valueImports(file).some((i) => parsers.has(i.target) || (i.target === COMMON && i.names.includes("*"))));
    expect(detectorTests).toEqual(expect.arrayContaining(["src/detectors/app-router-safe-action.test.ts", "src/scan/leftover-auth.test.ts", ...BOTH_TREES_ITSELF]));
    const without = detectorTests.filter((file) => !BOTH_TREES_ITSELF.includes(file) && !TAKES_SHARED_TREE.test(readFileSync(join(ROOT, file), "utf8")));
    expect(without, "copy the vi.mock line of a sibling detector test, so its rows run on the tree a scan gives a detector").toEqual([]);
  });
});
