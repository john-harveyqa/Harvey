import { builtinModules } from "node:module";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe, readRegularFileText, statSafe } from "./fs-walk.js";

// GitLab #2986 (the class of #2981 and #2985): `next build` stops at the first import that names no file, no exported
// binding or no declared package, and the live stand-up then has nothing to boot. The sample app is read from disk, so a
// file added later is checked the day it lands.
const TARGET = resolve(import.meta.dirname, "../targets/sample-app");
const SOURCE = /\.(?:[cm]?[jt]sx?)$/;
const CANDIDATE_SUFFIXES = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js"];
// Deno functions import by URL and are not part of the Next build; scripts run under plain node and import built-ins only.
const NOT_BUILT = /^(?:node_modules|\.next|\.stryker-tmp|supabase\/functions)\//;
const BUILTINS = new Set([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);

const isFile = (path: string): boolean => statSafe(path)?.isFile() === true;

interface ImportEdge {
  /** The module specifier as written. */
  spec: string;
  /** Names imported or re-exported by name; "default" for a default import; empty for a namespace, side-effect or `export *`. */
  names: string[];
}

function parse(path: string, text: string): ts.SourceFile {
  return ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, path.endsWith("x") ? ts.ScriptKind.TSX : undefined);
}

function importEdges(sf: ts.SourceFile): ImportEdge[] {
  const found: ImportEdge[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      const names: string[] = [];
      const clause = node.importClause;
      if (clause?.name) names.push("default");
      if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) for (const el of clause.namedBindings.elements) names.push((el.propertyName ?? el.name).text);
      found.push({ spec: node.moduleSpecifier.text, names });
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
      const names = node.exportClause && ts.isNamedExports(node.exportClause) ? node.exportClause.elements.map((el) => (el.propertyName ?? el.name).text) : [];
      found.push({ spec: node.moduleSpecifier.text, names });
    } else if (ts.isCallExpression(node) && node.arguments.length > 0 && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) {
      const arg = node.arguments[0]!;
      if (ts.isStringLiteralLike(arg)) found.push({ spec: arg.text, names: [] });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

/** Every name a module exports, following `export *`; `null` when a star re-export leads to a module this read does not resolve. */
function exportedNames(file: string, seen = new Set<string>()): Set<string> | null {
  if (seen.has(file)) return new Set();
  seen.add(file);
  const sf = parse(file, readRegularFileText(file));
  const names = new Set<string>();
  const hasExportModifier = (node: ts.Node): boolean => ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  const isDefault = (node: ts.Node): boolean => ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
  for (const stmt of sf.statements) {
    if (ts.isExportAssignment(stmt)) names.add("default");
    else if (ts.isExportDeclaration(stmt)) {
      if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) for (const el of stmt.exportClause.elements) names.add(el.name.text);
      else if (stmt.exportClause && ts.isNamespaceExport(stmt.exportClause)) names.add(stmt.exportClause.name.text);
      else if (stmt.moduleSpecifier && ts.isStringLiteralLike(stmt.moduleSpecifier)) {
        const target = resolveFile(file, stmt.moduleSpecifier.text);
        const inner = target === undefined ? null : exportedNames(target, seen);
        if (inner === null) return null;
        for (const n of inner) if (n !== "default") names.add(n);
      }
    } else if (hasExportModifier(stmt)) {
      if (isDefault(stmt)) names.add("default");
      else if (ts.isVariableStatement(stmt)) {
        for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name)) names.add(d.name.text);
      } else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt) || ts.isEnumDeclaration(stmt)) && stmt.name) names.add(stmt.name.text);
    }
  }
  return names;
}

function resolveFile(from: string, spec: string): string | undefined {
  const base = resolve(dirname(from), spec);
  return CANDIDATE_SUFFIXES.map((suffix) => base + suffix).find(isFile);
}

/** `@scope/name` or `name` for a bare specifier. */
function packageOf(spec: string): string {
  const parts = spec.split("/");
  return spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0]!;
}

/** Every import in the target that names no file, no exported binding or no declared package, one line each. */
function sampleAppImportProblems(target: string): string[] {
  const manifest = JSON.parse(readRegularFileText(join(target, "package.json"))) as Record<string, Record<string, string> | undefined>;
  const declared = new Set([...Object.keys(manifest.dependencies ?? {}), ...Object.keys(manifest.devDependencies ?? {}), ...Object.keys(manifest.peerDependencies ?? {})]);
  const problems: string[] = [];
  for (const rel of readRecursiveSafe(target)) {
    if (!SOURCE.test(rel) || NOT_BUILT.test(rel) || rel.startsWith("reports/")) continue;
    const file = join(target, rel);
    for (const edge of importEdges(parse(file, readRegularFileText(file)))) {
      if (edge.spec.startsWith(".")) {
        const hit = resolveFile(file, edge.spec);
        if (hit === undefined) {
          problems.push(`${rel} -> ${edge.spec}: no such file`);
          continue;
        }
        if (!SOURCE.test(hit) || edge.names.length === 0) continue;
        const exported = exportedNames(hit);
        if (exported === null) continue;
        for (const name of edge.names) if (!exported.has(name)) problems.push(`${rel} -> ${edge.spec}: does not export ${name}`);
      } else if (!BUILTINS.has(edge.spec) && !BUILTINS.has(packageOf(edge.spec))) {
        const pkg = packageOf(edge.spec);
        if (!declared.has(pkg)) problems.push(`${rel} -> ${edge.spec}: package ${pkg} is not declared in package.json`);
      }
    }
  }
  return problems.sort();
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
}

describe("sample app imports", () => {
  it("every import resolves to a file, an exported binding and a declared package", () => {
    expect(sampleAppImportProblems(TARGET)).toEqual([]);
  });

  it("reads the real tree: it sees source files and relative imports", () => {
    const files = readRecursiveSafe(TARGET).filter((rel) => SOURCE.test(rel) && !NOT_BUILT.test(rel));
    expect(files).toContain("lib/auth/session.ts");
    const edges = importEdges(parse("x.ts", readRegularFileText(join(TARGET, "pages/api/orders.ts"))));
    expect(edges.map((e) => e.spec)).toContain("../../lib/repo/orders");
    expect(relative(TARGET, join(TARGET, "lib"))).toBe("lib");
  });

  describe("names each of the three failures, and accepts a tree where none holds", () => {
    const base = {
      "package.json": JSON.stringify({ dependencies: { zod: "^3.0.0" }, devDependencies: { vitest: "^3.0.0" } }),
      "lib/present.ts": "export const present = 1;\nexport default function dflt() { return 2; }\nexport * from \"./more\";\n",
      "lib/more.ts": "export const more = 3;\nexport type Shape = { a: number };\n",
      "pages/api/ok.ts": 'import dflt, { present, more } from "../../lib/present";\nimport type { Shape } from "../../lib/more";\nimport { z } from "zod";\nimport { readFileSync } from "node:fs";\nexport default () => [dflt, present, more, z, readFileSync, {} as Shape];\n',
    };

    const check = (extra: Record<string, string>): string[] => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-sample-imports-"));
      try {
        writeTree(dir, { ...base, ...extra });
        return sampleAppImportProblems(dir);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };

    it("accepts a tree whose imports all resolve, including a re-exported name and a type", () => {
      expect(check({})).toEqual([]);
    });

    it("a missing file is named", () => {
      expect(check({ "pages/api/a.ts": 'import { gone } from "../../lib/gone";\nexport default () => gone;\n' })).toEqual(["pages/api/a.ts -> ../../lib/gone: no such file"]);
    });

    it("a binding the module does not export is named, for a named import, a default import and a re-export", () => {
      expect(
        check({
          "pages/api/b.ts": 'import { absent } from "../../lib/present";\nexport default () => absent;\n',
          "pages/api/c.ts": 'import nothing from "../../lib/more";\nexport default () => nothing;\n',
          "lib/d.ts": 'export { missing } from "./present";\n',
        }),
      ).toEqual(["lib/d.ts -> ./present: does not export missing", "pages/api/b.ts -> ../../lib/present: does not export absent", "pages/api/c.ts -> ../../lib/more: does not export default"]);
    });

    it("a package the manifest does not declare is named, scoped or not, and a deep import counts as its package", () => {
      expect(
        check({
          "pages/api/e.ts": 'import _ from "lodash/merge";\nimport { x } from "@scope/pkg/sub";\nexport default () => [_, x];\n',
        }),
      ).toEqual(["pages/api/e.ts -> @scope/pkg/sub: package @scope/pkg is not declared in package.json", "pages/api/e.ts -> lodash/merge: package lodash is not declared in package.json"]);
    });

    it("a package that is declared and a Node built-in are not flagged", () => {
      expect(check({ "pages/api/f.ts": 'import { createHmac } from "crypto";\nimport { join } from "node:path";\nimport { it } from "vitest";\nexport default () => [createHmac, join, it];\n' })).toEqual([]);
    });
  });
});
