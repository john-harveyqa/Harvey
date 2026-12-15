import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe, readRegularFileText, statSafe } from "./fs-walk.js";

// GitLab #2981: the calibration app's `next build` stops at the first import that resolves to no file, which
// leaves the live stand-up with the PostgREST tier only. Discovery-backed: every route and lib file under the
// target is read, so a fixture added later fails here if it imports a module nobody wrote.
const TARGET = resolve(import.meta.dirname, "../targets/calibration");
const SOURCE = /\.(?:[cm]?[jt]sx?)$/;
const CANDIDATE_SUFFIXES = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js"];

const isFile = (path: string): boolean => statSafe(path)?.isFile() === true;

/** Relative specifiers of import, export-from, dynamic import and require, read from the syntax tree. */
function relativeSpecifiers(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    let spec: ts.Expression | undefined;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) spec = node.moduleSpecifier;
    else if (ts.isCallExpression(node) && node.arguments.length > 0 && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) spec = node.arguments[0];
    if (spec !== undefined && ts.isStringLiteralLike(spec) && spec.text.startsWith(".")) found.push(spec.text);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

const APP_ENTRY = /(?:^|\/)(?:route|page|layout|template|loading|error|not-found|default)\.[cm]?[jt]sx?$/;

const resolveFile = (from: string, spec: string): string | undefined => {
  const base = resolve(dirname(from), spec);
  const hit = CANDIDATE_SUFFIXES.map((suffix) => base + suffix).find(isFile);
  return hit;
};

// Next compiles the routes (every file under pages/, each route, page and layout file under app/) and what they
// import, so the walk starts at those entries and follows relative imports; a file nothing compiled imports is not
// part of the build and is not read.
function unresolvedImports(target: string): string[] {
  const missing = new Set<string>();
  const seen = new Set<string>();
  const queue: string[] = [];
  for (const [root, isEntry] of [["pages", () => true], ["app", (rel: string) => APP_ENTRY.test(rel)]] as const) {
    if (statSafe(join(target, root))?.isDirectory() !== true) continue;
    for (const rel of readRecursiveSafe(join(target, root))) if (SOURCE.test(rel) && isEntry(rel)) queue.push(join(target, root, rel));
  }
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    if (seen.has(file)) continue;
    seen.add(file);
    for (const spec of relativeSpecifiers(file, readRegularFileText(file))) {
      const hit = resolveFile(file, spec);
      if (hit === undefined) missing.add(`${relative(target, file)} -> ${spec}`);
      else if (SOURCE.test(hit)) queue.push(hit);
    }
  }
  return [...missing].sort();
}

describe("calibration app imports", () => {
  it("every relative import reachable from a Next route resolves to a file in the target", () => {
    expect(unresolvedImports(TARGET)).toEqual([]);
  });

  it("names an import that resolves to no file, and accepts one that does", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-calib-imports-"));
    try {
      mkdirSync(join(dir, "lib"));
      mkdirSync(join(dir, "pages/api"), { recursive: true });
      writeFileSync(join(dir, "lib/present.ts"), "export const present = 1;\n");
      writeFileSync(join(dir, "pages/api/a.ts"), 'import { present } from "../../lib/present";\nimport { gone } from "../../lib/gone";\nexport default () => [present, gone];\n');
      expect(unresolvedImports(dir)).toEqual(["pages/api/a.ts -> ../../lib/gone"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
