// Usage: node scope-miss.mjs <repo> <replay-log>
// GitLab #1895: for every re-stamp that ONLY the function-scoped fingerprint (v2f) would have avoided,
// did the commit change a same-file top-level declaration that the call's enclosing function reaches
// (directly or through other top-level declarations)? Such a change can alter the spawn's argv while
// leaving the function's own text identical: that is what function scoping would have missed.
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const [repo, log] = process.argv.slice(2);
const ts = createRequire(join(repo, "package.json"))("typescript");
const show = (rev, path) => { const r = spawnSync("/usr/bin/git", ["-C", repo, "show", `${rev}:${path}`], { encoding: "utf8", maxBuffer: 1 << 28 }); return r.status === 0 ? r.stdout : undefined; };
const printer = ts.createPrinter({ removeComments: true });
const print = (source, node) => printer.printNode(ts.EmitHint.Unspecified, node, source);
const propertyName = (node) => node && (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) ? node.text : undefined;
function functionName(node, source) {
  if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) return node.name?.text ?? "<anonymous-class>";
  if (ts.isConstructorDeclaration(node)) return "constructor";
  if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) return propertyName(node.name) ?? "<computed>";
  if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) { if (node.name) return node.name.text; }
  else if (!ts.isArrowFunction(node)) return undefined;
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) return propertyName(parent.name) ?? "<binding-function>";
  if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return `<callback:${print(source, parent.expression).trim()}:${parent.arguments?.indexOf(node) ?? -1}>`;
  return "<anonymous-function>";
}
function containingSymbol(node, source) {
  const names = [];
  for (let p = node; p && !ts.isSourceFile(p); p = p.parent) { const n = functionName(p, source); if (n) names.unshift(n); }
  return names.join(".") || "<module>";
}
const parse = (path, text) => ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
function identifiers(node) { const out = new Set(); const v = (n) => { if (ts.isIdentifier(n)) out.add(n.text); ts.forEachChild(n, v); }; v(node); return out; }
// top-level name -> printed statement(s) declaring it (imports included)
function topLevel(source) {
  const map = new Map();
  const add = (name, stmt) => map.set(name, (map.get(name) ?? "") + print(source, stmt));
  for (const stmt of source.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt)) && stmt.name) add(stmt.name.text, stmt);
    else if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) for (const id of identifiers(d.name)) add(id, stmt);
    else if (ts.isImportDeclaration(stmt) && stmt.importClause) for (const id of identifiers(stmt.importClause)) add(id, stmt);
  }
  return map;
}
function reach(source, symbol) {
  const decls = topLevel(source);
  const roots = [];
  const visit = (n) => { if (functionName(n, source) !== undefined && containingSymbol(n, source) === symbol) roots.push(n); else ts.forEachChild(n, visit); };
  visit(source);
  const seen = new Set(), queue = roots.flatMap((r) => [...identifiers(r)]);
  while (queue.length) {
    const id = queue.pop();
    if (seen.has(id) || !decls.has(id)) continue;
    seen.add(id);
    for (const stmt of source.statements) if (decls.get(id).includes(print(source, stmt))) for (const x of identifiers(stmt)) queue.push(x);
  }
  return { decls, reached: seen };
}
const lines = readFileSync(log, "utf8").split("\n").filter((l) => l.startsWith("v2f-only-avoided "));
let missed = 0, notMissed = 0;
for (const line of lines) {
  const [, sha, key] = line.split(" ");
  const policy = JSON.parse(show(sha, "src/secret-spawn-policy.json"));
  const row = policy.entries.find((r) => r.callKey === key);
  const before = show(`${sha}^1`, row.path), after = show(sha, row.path);
  const a = reach(parse(row.path, before), row.symbol), b = reach(parse(row.path, after), row.symbol);
  const changed = [...new Set([...a.reached, ...b.reached])].filter((id) => a.decls.get(id) !== b.decls.get(id));
  if (changed.length) { missed++; console.log(`MISSED ${sha} ${key} reachedTopLevelChanged=${changed.slice(0, 6).join(",")}`); }
  else { notMissed++; console.log(`unrelated ${sha} ${key}`); }
}
console.log(JSON.stringify({ v2fOnlyAvoided: lines.length, reachedSameFileTopLevelDeclarationChanged: missed, noReachedTopLevelChange: notMissed }, null, 2));
