// GitLab #1120 — characterization of src/scan/calibration.ts: its exported surface, its consumers,
// its structure, and its observable behaviour over committed inputs, captured on the exact head the
// script ran against. before.json is the unsplit tree, after.json the split tree, parity.json the
// reviewed difference between them. Run from the repository root:
//
//   tools/harvey-tsx docs/evidence/calibration-split/characterize.ts > docs/evidence/calibration-split/<name>.json
//
// Every behavioural section is derived from committed inputs (the corpus modules and
// dry-run/findings.json), never from a live scan, so a re-run on the same head reproduces the file.
// Row order is preserved everywhere: CORPUS spread order decides output order and seeded-victim
// selection, so a reordering is a behaviour change this file must show, not hide behind a sort.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import * as facade from "../../../src/scan/calibration.js";
import type { CorpusEntry, LiveTier } from "../../../src/scan/calibration/types.js";
import type { Finding } from "../../../src/findings.js";
import { loadGateInputs } from "../../../src/scored-gates.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const FACADE = "src/scan/calibration.ts";
const DOMAIN_DIR = "src/scan/calibration";

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
const read = (rel: string): string => readFileSync(join(REPO_ROOT, rel), "utf8");
const lineCount = (text: string): number => text.split("\n").length - (text.endsWith("\n") ? 1 : 0);

function digest(rel: string): { path: string; bytes: number; lines: number; sha256: string } {
  const text = read(rel);
  return { path: rel, bytes: Buffer.byteLength(text), lines: lineCount(text), sha256: sha256(text) };
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(join(REPO_ROOT, dir)).sort()) {
    const rel = `${dir}/${name}`;
    if (statSync(join(REPO_ROOT, rel)).isDirectory()) {
      if (name !== "node_modules") out.push(...sourceFiles(rel));
    } else if (name.endsWith(".ts") && !name.endsWith(".d.ts")) {
      out.push(rel);
    }
  }
  return out;
}

const parse = (rel: string): ts.SourceFile => ts.createSourceFile(rel, read(rel), ts.ScriptTarget.Latest, true);

interface ImportEdge {
  specifier: string;
  typeOnly: boolean;
  names: string[];
}

/** Static imports, `export … from`, and dynamic `import("…")` of a module, in source order. */
function imports(sf: ts.SourceFile): ImportEdge[] {
  const out: ImportEdge[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause;
      const names: string[] = [];
      if (clause?.name) names.push(clause.name.text);
      if (clause?.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) names.push(`* as ${clause.namedBindings.name.text}`);
        else for (const el of clause.namedBindings.elements) names.push((el.isTypeOnly ? "type " : "") + (el.propertyName ?? el.name).text);
      }
      out.push({ specifier: node.moduleSpecifier.text, typeOnly: clause?.isTypeOnly ?? false, names });
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const names = node.exportClause && ts.isNamedExports(node.exportClause) ? node.exportClause.elements.map((el) => (el.isTypeOnly ? "type " : "") + (el.propertyName ?? el.name).text) : ["*"];
      out.push({ specifier: node.moduleSpecifier.text, typeOnly: node.isTypeOnly, names });
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
      out.push({ specifier: node.arguments[0].text, typeOnly: false, names: ["* (dynamic)"] });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function resolveRelative(fromRel: string, specifier: string): string | undefined {
  if (!specifier.startsWith(".")) return undefined;
  return join(dirname(fromRel), specifier).replace(/\.js$/, ".ts");
}

interface ExportRow {
  name: string;
  kind: string;
}

/** Every exported name of a module with how it is declared, in source order. */
function exportsOf(sf: ts.SourceFile): ExportRow[] {
  const rows: ExportRow[] = [];
  const exported = (node: ts.Node): boolean => (ts.getCombinedModifierFlags(node as ts.Declaration) & ts.ModifierFlags.Export) !== 0;
  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt)) {
      const from = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : undefined;
      if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) rows.push({ name: el.name.text, kind: `${stmt.isTypeOnly || el.isTypeOnly ? "type " : ""}${from ? `re-export from ${from}` : "export-local"}` });
      } else if (from) {
        rows.push({ name: "*", kind: `re-export-star from ${from}` });
      }
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name && exported(stmt)) {
      rows.push({ name: stmt.name.text, kind: "function" });
    } else if (ts.isVariableStatement(stmt) && exported(stmt)) {
      for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name)) rows.push({ name: d.name.text, kind: "const" });
    } else if (ts.isInterfaceDeclaration(stmt) && exported(stmt)) {
      rows.push({ name: stmt.name.text, kind: "interface" });
    } else if (ts.isTypeAliasDeclaration(stmt) && exported(stmt)) {
      rows.push({ name: stmt.name.text, kind: "type" });
    } else if (ts.isClassDeclaration(stmt) && stmt.name && exported(stmt)) {
      rows.push({ name: stmt.name.text, kind: "class" });
    }
  }
  return rows;
}

interface FunctionRow {
  name: string;
  exported: boolean;
  lines: number;
  complexity: number;
}

/** Cyclomatic complexity of every top-level function: 1 + decision points, nested closures included. */
function functionsOf(sf: ts.SourceFile): FunctionRow[] {
  const rows: FunctionRow[] = [];
  const exported = (node: ts.Node): boolean => (ts.getCombinedModifierFlags(node as ts.Declaration) & ts.ModifierFlags.Export) !== 0;
  const complexity = (node: ts.Node): number => {
    let n = 1;
    const visit = (c: ts.Node): void => {
      if (ts.isIfStatement(c) || ts.isConditionalExpression(c) || ts.isForStatement(c) || ts.isForInStatement(c) || ts.isForOfStatement(c) || ts.isWhileStatement(c) || ts.isDoStatement(c) || ts.isCaseClause(c) || ts.isCatchClause(c)) n++;
      else if (ts.isBinaryExpression(c) && (c.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || c.operatorToken.kind === ts.SyntaxKind.BarBarToken || c.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)) n++;
      ts.forEachChild(c, visit);
    };
    ts.forEachChild(node, visit);
    return n;
  };
  const lines = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.end).line - sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      rows.push({ name: stmt.name.text, exported: exported(stmt), lines: lines(stmt), complexity: complexity(stmt) });
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer))) {
          rows.push({ name: d.name.text, exported: exported(stmt), lines: lines(d.initializer), complexity: complexity(d.initializer) });
        }
      }
    }
  }
  return rows;
}

// ---------------------------------------------------------------------------------------------
// Structure: the facade plus every non-test module under src/scan/calibration/.

const domainModules = [FACADE, ...sourceFiles(DOMAIN_DIR).filter((p) => !p.endsWith(".test.ts"))];
const isData = (rel: string): boolean => rel.endsWith(".entries.ts");
const domainSet = new Set(domainModules);

const modules = domainModules.map((rel) => {
  const sf = parse(rel);
  const base = { ...digest(rel), role: rel === FACADE ? "facade" : isData(rel) ? "data" : "code", imports: imports(sf) };
  if (isData(rel)) return base;
  const functions = functionsOf(sf);
  return { ...base, exports: exportsOf(sf), functions, totalComplexity: functions.reduce((s, f) => s + f.complexity, 0), maxComplexity: Math.max(0, ...functions.map((f) => f.complexity)) };
});

// Consumers: every src/**/*.ts whose imports resolve into the domain.
const consumers: { from: string; to: string; test: boolean; typeOnly: boolean; names: string[] }[] = [];
for (const rel of sourceFiles("src")) {
  for (const edge of imports(parse(rel))) {
    const to = resolveRelative(rel, edge.specifier);
    if (to && domainSet.has(to) && !isData(to)) consumers.push({ from: rel, to, test: rel.endsWith(".test.ts"), typeOnly: edge.typeOnly, names: edge.names });
  }
}
const centrality = domainModules
  .filter((m) => !isData(m))
  .map((m) => {
    const edges = consumers.filter((c) => c.to === m && c.from !== m);
    const files = new Set(edges.map((c) => c.from));
    return { module: m, importers: files.size, production: [...files].filter((f) => !f.endsWith(".test.ts")).length, test: [...files].filter((f) => f.endsWith(".test.ts")).length };
  });

// ---------------------------------------------------------------------------------------------
// Behaviour over committed inputs.

// The committed artifact carries coverage disclosures with no precisionTier; the scorer throws on
// one (retained under `errors`), so the matrices score the tiered subset exactly as
// src/effectiveness-result.ts does and name the excluded rows.
const committed = JSON.parse(read("dry-run/findings.json")) as Finding[];
const untiered = committed.filter((f) => f.precisionTier === undefined);
const findings = committed.filter((f) => f.precisionTier !== undefined);
const { CORPUS } = facade;
const thrown = (run: () => unknown): { name: string; message: string } | undefined => {
  try {
    run();
    return undefined;
  } catch (error) {
    return { name: (error as Error).name, message: (error as Error).message };
  }
};
const row = (r: facade.MatrixRow, entry: CorpusEntry) => ({ ...r, relevantCount: facade.relevantFindings(entry, findings).length });
const matrixOf = (corpus: CorpusEntry[], venues?: ReadonlySet<LiveTier>) => {
  const m = facade.buildCoverageMatrix(findings, corpus, venues);
  const { rows, ...totals } = m;
  return { totals, rows: rows.map((r, i) => row(r, corpus[i] as CorpusEntry)) };
};

const full = matrixOf([...CORPUS]);
const mechanical = facade.mechanicalCorpus(CORPUS);
const m1Tagged = facade.m1TaggedMechanicalCorpus(CORPUS);
const firstCaught = CORPUS.find((e, i) => e.kind === "positive" && full.rows[i]?.pass && !full.rows[i]?.notScored) as CorpusEntry;
const untieredEntry = CORPUS.find((e) => e.kind === "positive" && e.manifest === undefined && !facade.isLiveTier(e.expectedTier)) as CorpusEntry;
const plantedUntiered = { id: "PLANTED", title: untieredEntry.match?.[0] ?? "", severity: "High", confidence: "Confirmed", category: "", taxonomy: "", status: "Open", evidence: "", impact: "", fix: "", value: 3, ease: 3, safety: 3, mechanical: true, location: untieredEntry.location } as Finding;

const malformedExemption: facade.ParityExemption = { module: "M99", substituteGates: [], reason: { claim: "planted control", kind: "empirical", provenance: "ASSUMED — planted by characterize.ts" } };
const vacuousRows: facade.MatchKeyedRow[] = [
  { id: "PLANTED-POS", kind: "positive", locations: ["lib/jwt.ts"], match: ["jwt"] },
  { id: "PLANTED-NEG", kind: "negative", locations: ["lib/jwt.ts"], match: ["jwt"] },
];

const output = {
  schemaVersion: 1,
  head: execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" }).trim(),
  tool: { node: process.version, typescript: ts.version, script: digest(relative(REPO_ROOT, fileURLToPath(import.meta.url))) },
  inputs: {
    files: ["dry-run/findings.json", "dry-run/pii-data-map.json"].map(digest),
    committedFindings: committed.length,
    tieredScored: findings.length,
    untieredExcluded: untiered.map((f) => `${f.id} @ ${f.location}`),
  },
  surface: {
    runtimeExports: Object.entries(facade)
      .map(([name, value]) => ({ name, typeof: typeof value, ...(Array.isArray(value) ? { length: value.length } : {}) }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    declared: exportsOf(parse(FACADE)),
  },
  consumers,
  centrality,
  modules,
  constants: { LIVE_TIERS: facade.LIVE_TIERS, AUDIT_MODULES: facade.AUDIT_MODULES, MIN_POSITIVES_PER_MODULE: facade.MIN_POSITIVES_PER_MODULE, MIN_NEGATIVES_PER_MODULE: facade.MIN_NEGATIVES_PER_MODULE },
  isLiveTier: Object.fromEntries((["high", "review", "local", "connected", "hosted", "none", undefined] as const).map((t) => [String(t), facade.isLiveTier(t)])),
  corpus: {
    size: CORPUS.length,
    orderSha256: sha256(CORPUS.map((e) => e.id).join("\n")),
    ids: CORPUS.map((e) => e.id),
    mechanical: { size: mechanical.length, ids: mechanical.map((e) => e.id) },
    m1Tagged: { size: m1Tagged.length, ids: m1Tagged.map((e) => e.id) },
    moduleCensus: facade.moduleCensus(CORPUS),
  },
  matrix: {
    full,
    mechanicalTotals: matrixOf(mechanical).totals,
    m1TaggedTotals: matrixOf(m1Tagged).totals,
    everyLiveVenueTotals: matrixOf([...CORPUS], new Set(facade.LIVE_TIERS)).totals,
    fatalRecallMisses: facade.fatalRecallMisses(full.rows).map((r) => r.id),
    darken: { id: firstCaught.id, before: findings.length, after: facade.darkenEntry(firstCaught, findings).length },
  },
  matching: {
    keyedRows: facade.corpusMatchKeyedRows(CORPUS).length,
    selfMatchingKeys: facade.selfMatchingKeys(facade.corpusMatchKeyedRows(CORPUS)),
    formattedControl: facade.formatSelfMatchingKeys(facade.selfMatchingKeys(vacuousRows)),
    unkeyedPositives: facade.unkeyedPositives(CORPUS).map((e) => e.id),
  },
  parity: {
    verdict: facade.parityVerdict(CORPUS),
    exemptionReasons: facade.parityExemptionReasons(),
    exemptionErrors: facade.validateParityExemptions(undefined, (p) => existsSync(join(REPO_ROOT, p)), loadGateInputs(REPO_ROOT)),
    malformedControl: facade.validateParityExemptions([malformedExemption], () => false),
  },
  errors: {
    plantedUntieredFinding: thrown(() => facade.scoreEntry(untieredEntry, [plantedUntiered])),
    fullCorpusOverCommittedArtifact: thrown(() => facade.buildCoverageMatrix(committed, [...CORPUS])),
  },
};

process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
