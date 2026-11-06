// GitLab #1120 — dependency direction inside src/scan/calibration/, read from the real import graph.
//
// The split exists so a change to scoring, matching, the census, the parity gate or the output
// wording can be attributed to one module; that attribution holds only while the modules stay
// one-way. Every rule below is discovered from the files on disk rather than from a hand-kept list:
// a new file in this directory must be classified in LAYER_OF or the suite fails, so no module joins
// the domain outside the matrix, and a leaf that quietly imports the facade (or a scorer that
// imports the registry) is a red test, not a review comment.

import { readFileSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readNamesSafe } from "../../fs-walk.js";

const DOMAIN = dirname(fileURLToPath(import.meta.url));
const FACADE = resolve(DOMAIN, "..", "calibration.ts");
const SRC = resolve(DOMAIN, "..", "..");
const srcPath = (file: string): string => relative(SRC, file).split("\\").join("/");

type Layer =
  | "types"
  | "data"
  | "constants"
  | "registry"
  | "matching"
  | "scoring"
  | "module-census"
  | "cadence"
  | "parity"
  | "format"
  | "graduation"
  | "pairings"
  | "facade";

/** Every non-data module in the directory, by basename. A file missing here fails `classifies`. */
const LAYER_OF: Readonly<Record<string, Layer>> = {
  "types.ts": "types",
  "constants.ts": "constants",
  "registry.ts": "registry",
  "matching.ts": "matching",
  "scoring.ts": "scoring",
  "module-census.ts": "module-census",
  "cadence.ts": "cadence",
  "parity.ts": "parity",
  "format.ts": "format",
  "graduation.ts": "graduation",
  // The two pairing observers live here because they read calibration fixtures; they import scan
  // modules, not the calibration domain, and nothing in the domain may import them.
  "dependency-pairings.ts": "pairings",
  "runtime-pairings.ts": "pairings",
};

/** The in-domain edges each layer may have. Anything not listed is a violation. */
const ALLOWED: Readonly<Record<Layer, readonly Layer[]>> = {
  types: [],
  data: ["types"],
  constants: ["types"],
  registry: ["data", "types"],
  matching: ["types"],
  scoring: ["types", "constants", "matching"],
  "module-census": ["types", "constants"],
  cadence: [],
  parity: ["types", "constants", "module-census", "cadence"],
  format: ["matching", "scoring", "module-census", "parity"],
  graduation: ["types", "matching", "scoring"],
  pairings: [],
  facade: ["types", "constants", "registry", "matching", "scoring", "module-census", "cadence", "parity", "format"],
};

/**
 * Out-of-domain destinations no module here may reach, as src-relative path prefixes: a CLI, a
 * report renderer or a reporter consumes calibration results and is never a dependency of them.
 */
const FORBIDDEN_DESTINATIONS = ["cli/", "report", "render-fidelity", "audit-report", "journey-run-report"];

/** The names that must be declared exactly once across the domain and the facade. */
const AUTHORITATIVE = {
  values: ["CORPUS", "LIVE_TIERS", "AUDIT_MODULES", "MIN_POSITIVES_PER_MODULE", "MIN_NEGATIVES_PER_MODULE", "PARITY_EXEMPTIONS"],
  types: ["CorpusEntry", "LiveTier", "MatrixRow", "CoverageMatrix", "MatchKeyedRow", "SelfMatchingKeyRow", "ModuleCensusRow", "SubstituteGate", "CadenceVenues", "ParityExemption", "ParityVerdict"],
} as const;

interface ModuleNode {
  file: string;
  layer: Layer | undefined;
  /** Resolved absolute paths of every relative import, `export … from` and dynamic `import("…")`. */
  imports: string[];
}

function layerOf(file: string): Layer | undefined {
  if (file === FACADE) return "facade";
  if (file.endsWith(".entries.ts")) return "data";
  return LAYER_OF[basename(file)];
}

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
}

function relativeImports(file: string): string[] {
  const out: string[] = [];
  const visit = (node: ts.Node): void => {
    let specifier: string | undefined;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) specifier = node.moduleSpecifier.text;
    else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) specifier = node.arguments[0].text;
    if (specifier?.startsWith(".")) out.push(resolve(dirname(file), specifier.replace(/\.js$/, ".ts")));
    ts.forEachChild(node, visit);
  };
  visit(parse(file));
  return out;
}

/** The facade plus every non-test module in the directory, as discovered on disk. */
function domainModules(): ModuleNode[] {
  const files = [FACADE, ...readNamesSafe(DOMAIN).filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts")).sort().map((name) => resolve(DOMAIN, name))];
  return files.map((file) => ({ file, layer: layerOf(file), imports: relativeImports(file) }));
}

// The checks are pure over ModuleNode[] so the negative controls below can run them on a planted
// graph without editing a real file.

function edgeViolations(nodes: readonly ModuleNode[]): string[] {
  const inDomain = new Map(nodes.map((n) => [n.file, n]));
  const out: string[] = [];
  for (const from of nodes) {
    for (const target of from.imports) {
      const to = inDomain.get(target);
      if (!to || from.layer === undefined || to.layer === undefined) continue;
      if (!ALLOWED[from.layer].includes(to.layer)) out.push(`${srcPath(from.file)} (${from.layer}) -> ${srcPath(to.file)} (${to.layer})`);
    }
  }
  return out;
}

function forbiddenDestinations(nodes: readonly ModuleNode[]): string[] {
  return nodes.flatMap((from) => from.imports.map(srcPath).filter((to) => FORBIDDEN_DESTINATIONS.some((prefix) => to.startsWith(prefix))).map((to) => `${srcPath(from.file)} -> ${to}`));
}

function cycles(nodes: readonly ModuleNode[]): string[] {
  const inDomain = new Map(nodes.map((n) => [n.file, n]));
  const found: string[] = [];
  const state = new Map<string, "open" | "done">();
  const walk = (file: string, trail: string[]): void => {
    const mark = state.get(file);
    if (mark === "done") return;
    if (mark === "open") {
      found.push([...trail.slice(trail.indexOf(file)), file].map(srcPath).join(" -> "));
      return;
    }
    state.set(file, "open");
    for (const target of inDomain.get(file)?.imports ?? []) if (inDomain.has(target)) walk(target, [...trail, file]);
    state.set(file, "done");
  };
  for (const n of nodes) walk(n.file, []);
  return found;
}

function declarationsOf(nodes: readonly ModuleNode[]): Map<string, string[]> {
  const where = new Map<string, string[]>();
  const record = (name: string, file: string): void => {
    where.set(name, [...(where.get(name) ?? []), srcPath(file)]);
  };
  for (const n of nodes) {
    for (const stmt of parse(n.file).statements) {
      if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name)) record(d.name.text, n.file);
      if (ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) record(stmt.name.text, n.file);
    }
  }
  return where;
}

describe("calibration module graph (#1120)", () => {
  const nodes = domainModules();

  it("discovers the facade and every leaf, and classifies each module in the directory", () => {
    expect(nodes.map((n) => basename(n.file))).toContain("calibration.ts");
    for (const name of Object.keys(LAYER_OF)) expect(nodes.map((n) => basename(n.file)), `${name} is classified but not on disk — prune LAYER_OF`).toContain(name);
    expect(nodes.filter((n) => n.layer === undefined).map((n) => srcPath(n.file)), "a module in src/scan/calibration/ that LAYER_OF does not classify").toEqual([]);
    // Canary: discovery reads the real directory, not an empty one.
    expect(nodes.filter((n) => n.layer === "data").length).toBeGreaterThan(40);
  });

  it("keeps every in-domain edge inside the allowed matrix", () => {
    expect(edgeViolations(nodes)).toEqual([]);
    // Canary: the matrix is being exercised, not vacuously satisfied by an edgeless graph.
    expect(nodes.filter((n) => n.layer === "scoring").flatMap((n) => n.imports).map(srcPath)).toContain("scan/calibration/matching.ts");
  });

  it("never lets a leaf reach back up to the facade", () => {
    expect(nodes.filter((n) => n.file !== FACADE && n.imports.includes(FACADE)).map((n) => srcPath(n.file))).toEqual([]);
  });

  it("never lets the domain reach a CLI, a renderer or a reporter", () => {
    expect(forbiddenDestinations(nodes)).toEqual([]);
  });

  it("is acyclic", () => {
    expect(cycles(nodes)).toEqual([]);
  });

  it("declares each authoritative constant and schema exactly once", () => {
    const where = declarationsOf(nodes);
    for (const name of [...AUTHORITATIVE.values, ...AUTHORITATIVE.types]) expect(where.get(name) ?? [], name).toHaveLength(1);
  });

  it("keeps the facade thin: no schema, and every function it declares is one return that delegates to a leaf", () => {
    const facade = parse(FACADE);
    const schemas = facade.statements.filter((s) => ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)).map((s) => (s as ts.InterfaceDeclaration).name.text);
    expect(schemas).toEqual([]);
    const thick = facade.statements
      .filter(ts.isFunctionDeclaration)
      .filter((f) => !(f.body?.statements.length === 1 && ts.isReturnStatement(f.body.statements[0]!) && f.body.statements[0].expression !== undefined && ts.isCallExpression(f.body.statements[0].expression)))
      .map((f) => f.name?.text);
    expect(thick).toEqual([]);
    // Canary: the facade does delegate something — an empty facade would pass the rule above too.
    expect(facade.statements.filter(ts.isFunctionDeclaration).length).toBeGreaterThan(0);
  });

  describe("NEGATIVE CONTROLS on a planted graph", () => {
    const node = (name: string, layer: Layer, imports: string[] = []): ModuleNode => ({ file: resolve(DOMAIN, name), layer, imports: imports.map((i) => resolve(DOMAIN, i)) });

    it("a scorer importing the registry is an edge violation", () => {
      const planted = [node("registry.ts", "registry"), node("scoring.ts", "scoring", ["registry.ts"])];
      expect(edgeViolations(planted)).toEqual(["scan/calibration/scoring.ts (scoring) -> scan/calibration/registry.ts (registry)"]);
    });

    it("the registry importing a formatter or a CLI is caught by the matrix and the destination rule respectively", () => {
      expect(edgeViolations([node("format.ts", "format"), node("registry.ts", "registry", ["format.ts"])])).toHaveLength(1);
      expect(forbiddenDestinations([node("registry.ts", "registry", ["../../cli/validate-calibration.ts"])])).toEqual(["scan/calibration/registry.ts -> cli/validate-calibration.ts"]);
    });

    it("a two-file cycle is reported with its path", () => {
      const planted = [node("parity.ts", "parity", ["cadence.ts"]), node("cadence.ts", "cadence", ["parity.ts"])];
      expect(cycles(planted)).toEqual(["scan/calibration/parity.ts -> scan/calibration/cadence.ts -> scan/calibration/parity.ts"]);
    });

    it("the real tree is what the controls above are read against", () => {
      // The same functions ran on the discovered graph: an all-green result above means the graph
      // was inspected, because these inputs make the identical code paths go red.
      expect(edgeViolations(nodes).length + cycles(nodes).length + forbiddenDestinations(nodes).length).toBe(0);
    });
  });
});
