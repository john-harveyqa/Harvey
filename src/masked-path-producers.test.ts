// GitLab#4371: the document step records a name a producer masked by rebuilding what the shared path steps print for it
// (spellingsOf, src/scan/evidence-label.ts). A producer that masks a path any other way writes a form that step does not look
// for, so the name is not recorded and a later audit prints it. This counts, for every module under src/ outside the shared
// ones, each use of the redactors and of a function that returns what one gave, whatever is passed, against a reviewed table.
// A new use fails until someone has read whether it masks a path of the client's tree.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const SRC = fileURLToPath(new URL(".", import.meta.url));
// The shared steps themselves.
const SHARED = new Set(["scan/evidence-label.ts", "secret-redact.ts", "terminal-controls.ts"]);
const REDACTOR = /^(?:redactSecrets\w*|redactTerminalText|heldRedactor)$/;

const parsed = (file: string, text: string): ts.SourceFile => ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
// What a function gives back: its expression body, or what its own return statements return.
function returned(body: ts.Node): ts.Node[] {
  if (!ts.isBlock(body)) return [body];
  const found: ts.Node[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);
    else if (!ts.isFunctionLike(node)) ts.forEachChild(node, visit);
  };
  ts.forEachChild(body, visit);
  return found;
}

// Whether an expression is what a redactor, or one of `names`, gave: the call itself, a method on its result, either side of a
// choice or a join, or a text it is written into.
function gives(node: ts.Expression, names: ReadonlySet<string>): boolean {
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isAwaitExpression(node)) return gives(node.expression, names);
  if (ts.isConditionalExpression(node)) return gives(node.whenTrue, names) || gives(node.whenFalse, names);
  if (ts.isBinaryExpression(node)) return gives(node.left, names) || gives(node.right, names);
  if (ts.isTemplateExpression(node)) return node.templateSpans.some((span) => gives(span.expression, names));
  if (!ts.isCallExpression(node)) return false;
  const callee = node.expression;
  if (ts.isIdentifier(callee)) return REDACTOR.test(callee.text) || names.has(callee.text);
  return ts.isPropertyAccessExpression(callee) && gives(callee.expression, names);
}

// The functions of a module that return what a redactor, or another of them, gave, with whether each is exported.
function wrappers(source: ts.SourceFile, imported: ReadonlySet<string>): Map<string, boolean> {
  const declared: { name: string; body: ts.Node; exported: boolean }[] = [];
  const exports = (node: ts.Node): boolean => ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some((each) => each.kind === ts.SyntaxKind.ExportKeyword) ?? false);
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) declared.push({ name: node.name.text, body: node.body, exported: exports(node) });
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) declared.push({ name: node.name.text, body: node.initializer.body, exported: exports(node.parent.parent) });
    ts.forEachChild(node, visit);
  };
  visit(source);
  const found = new Map<string, boolean>();
  for (let before = -1; before !== found.size;) {
    before = found.size;
    const names = new Set([...imported, ...found.keys()]);
    for (const { name, body, exported } of declared) if (returned(body).some((node) => gives(node as ts.Expression, names))) found.set(name, exported);
  }
  return found;
}

// How often each module names a redactor or a function that returns one's output: imports and declarations aside.
function uses(modules: ReadonlyMap<string, string>): string[] {
  const sources = [...modules].map(([file, text]) => parsed(file, text));
  const importsOf = (source: ts.SourceFile, shared: ReadonlySet<string>): Set<string> => new Set(source.statements.flatMap((node) =>
    ts.isImportDeclaration(node) && node.importClause?.namedBindings && ts.isNamedImports(node.importClause.namedBindings)
      ? node.importClause.namedBindings.elements.filter((each) => shared.has((each.propertyName ?? each.name).text)).map((each) => each.name.text) : []));
  const exported = new Set<string>();
  for (let before = -1; before !== exported.size;) {
    before = exported.size;
    for (const source of sources) for (const [name, out] of wrappers(source, importsOf(source, exported))) if (out) exported.add(name);
  }
  return sources.flatMap((source) => {
    const imported = importsOf(source, exported);
    const names = new Set([...imported, ...wrappers(source, imported).keys()]);
    let count = 0;
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return;
      const declares = ts.isIdentifier(node) && (ts.isFunctionDeclaration(node.parent) || ts.isVariableDeclaration(node.parent)) && node.parent.name === node;
      if (ts.isIdentifier(node) && !declares && (REDACTOR.test(node.text) || names.has(node.text))) count += 1;
      ts.forEachChild(node, visit);
    };
    visit(source);
    return count > 0 ? [`${source.fileName}: ${count}`] : [];
  }).sort();
}

// The uses the tree held on 2027-01-02. This records how many each module has, not a reading of each one. A number that rises
// is a new use: where it prints an entry of the client's tree, print it through redactedPath, printedPath or printedTreeName,
// the steps spellingsOf rebuilds, and only then raise the number here.
const REVIEWED: readonly string[] = [
  "audit-context.ts: 10",
  "audit-pass-artifact.ts: 11",
  "audit-readiness-cli-boundary.ts: 1",
  "audit-replay.ts: 3",
  "audit-report.ts: 6",
  "audit-runner.ts: 8",
  "audit-runners.ts: 48",
  "capacity-findings.ts: 12",
  "cli/args.ts: 5",
  "cli/capacity-pass.ts: 1",
  "cli/corpus-m8.ts: 8",
  "cli/dynamic-validate.ts: 3",
  "cli/lighthouse-scan.ts: 1",
  "cli/mutation-scan.ts: 4",
  "cli/quality-scan.ts: 8",
  "cli/review-replay.ts: 1",
  "client-git.ts: 3",
  "client-install.ts: 1",
  "client-path-text.ts: 1",
  "clone-evidence.ts: 1",
  "diverged-clones.ts: 5",
  "dynamic-validate.ts: 23",
  "fix/attach.ts: 6",
  "fix/detector-rerun.ts: 3",
  "fix/interactive.ts: 3",
  "fix/result.ts: 8",
  "fix/transport.ts: 1",
  "fix/verify.ts: 3",
  "heavy-weigh-evidence.ts: 3",
  "journey-run-report.ts: 12",
  "journey-run.ts: 19",
  "lighthouse.ts: 19",
  "mutation-scan.ts: 16",
  "pentest/live-standup.ts: 49",
  "pentest/prisma-standup.ts: 32",
  "pentest/target-links.ts: 2",
  "pii-protection-review-evidence.ts: 5",
  "prisma-dynamic.ts: 3",
  "producer-execution-receipt.ts: 1",
  "review-replay.ts: 1",
  "review-threads-github.ts: 1",
  "sandbox-denials.ts: 5",
  "sbom.ts: 28",
  "scan/dep-review-queue.ts: 3",
  "scan/dependencies.ts: 6",
  "scan/git-refusal.ts: 4",
  "scan/manifest-osv.ts: 5",
  "scan/mw-sole-authz.ts: 1",
  "scan/semgrep.ts: 2",
  "scan/source-excerpt.ts: 7",
  "scan/supply-chain.ts: 14",
  "simplify-scan.ts: 1",
  "stub-check.ts: 2",
];

describe("a path is masked by a shared step", () => {
  const one = (text: string): string[] => uses(new Map([["x.ts", text]]));

  it.each([
    ["an argument of any name", "export const row = (rel: string) => redactSecrets(rel);", 1],
    ["a local wrapper", "const hide = (text: string) => redactSecrets(text, held); export const row = (p: string) => hide(p);", 2],
    ["a callback", "export const rows = (paths: string[]) => paths.map((p) => redactSecrets(p, held));", 1],
    ["the terminal redactor", "export const row = (p: string) => redactTerminalText(p, heldRedactor(held, redactSecrets));", 3],
  ])("counts %s", (_which, text, count) => {
    expect(one(text)).toEqual([`x.ts: ${count}`]);
  });

  it("counts a wrapper another module exports", () => {
    const modules = new Map([["a.ts", "export const hide = (text: string) => redactSecrets(text);"], ["b.ts", "import { hide as quiet } from './a.js'; export const row = (p: string) => quiet(p);"]]);
    expect(uses(modules)).toEqual(["a.ts: 1", "b.ts: 1"]);
  });

  it("has no use of a redactor outside the reviewed table", () => {
    const files = readRecursiveSafe(SRC).filter((file) => file.endsWith(".ts") && !/\.test\.ts$|(^|\/)__fixtures__\//.test(file) && !SHARED.has(file));
    expect(files.length).toBeGreaterThan(100);
    expect(uses(new Map(files.map((file) => [file, readFileSync(join(SRC, file), "utf8")])))).toEqual([...REVIEWED].sort());
  });
});
