// #1490 — a guard mutant that makes a covering test FILE fail to collect is scored Survived.
//
// Stryker's Vitest runner marks a mutant killed from per-test failures. When a throw happens at module
// or `describe` level the file has no tests to fail, the suite is red, and the census still reports a
// survivor. Nothing in the census report distinguishes collection, so the shape is refused at the source:
// a covering test evaluates production code inside a hook or a test body, never while collecting.
//
// A file-level beforeAll/afterAll is refused too, although vitest runs it after collection. Stryker's Vitest runner
// (`findSuiteError` in @stryker-mutator/vitest-runner) reads a hook failure only off a test's enclosing `describe`.
// A top-level test has no suite, so a failing file-level beforeAll leaves every test Skipped and the mutant Survived
// (MEASURED against Stryker 9.6.1, #1490). A describe-level beforeAll is killed, and so is a file-level beforeEach.
//
// The covering set is discovered, not listed: every test file whose static import closure reaches a
// GUARD_SET member. A new covering test is therefore checked the day it imports (even indirectly) a guard.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import ts from "typescript";
import { isDirectorySafe, readEntriesSafe } from "./fs-walk.js";

type Graph = Map<string, string[]>;

const TEST_FILE = /\.test\.ts$/;
const SUITE_FNS = new Set(["describe", "suite"]);
const BODY_FNS = new Set(["it", "test", "bench", "beforeAll", "beforeEach", "afterAll", "afterEach", "onTestFinished", "onTestFailed"]);
// Hooks whose failure Stryker can only see when the hook sits inside a describe.
const SUITE_ONLY_HOOKS = new Set(["beforeAll", "afterAll"]);
// Mirrors suiteRoots() in suite-scope.ts, which this module must not import: suite-scope.ts is on the test-only-exports
// baseline as having no production caller, and a production import would turn that row stale. The ratchet asserts the two
// lists are equal (via CoveringScan.roots), so a new suite root fails verify until it is scanned.
const SCAN_ROOTS = ["src", "site", "tools"];
const ITERATORS = new Set(["map", "forEach", "flatMap", "filter", "reduce", "reduceRight", "find", "findIndex", "findLast", "findLastIndex", "some", "every", "sort", "toSorted"]);

function parse(root: string, file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(join(root, file), "utf8"), ts.ScriptTarget.Latest, true);
}

function resolveImport(from: string, spec: string, known: ReadonlySet<string>): string | undefined {
  if (!spec.startsWith(".")) return undefined;
  const base = join(dirname(from), spec).replace(/\\/g, "/");
  return [base.replace(/\.js$/, ".ts"), `${base}.ts`, `${base}/index.ts`].find((c) => known.has(c));
}

/** Static import graph over `files` (repo-relative, forward slashes). Type-only imports are kept, which only widens the covering set. */
function importGraph(root: string, files: readonly string[]): Graph {
  const known = new Set(files);
  const graph: Graph = new Map();
  for (const file of files) {
    // preProcessFile is a token scan, an order of magnitude cheaper than a full parse of ~500 files.
    const imported = ts.preProcessFile(readFileSync(join(root, file), "utf8"), true, false).importedFiles;
    graph.set(file, imported.flatMap((i) => resolveImport(file, i.fileName, known) ?? []));
  }
  return graph;
}

/** Modules from which `targets` are reachable (inclusive). */
function reaches(graph: Graph, targets: readonly string[]): Set<string> {
  const hit = new Set<string>(targets);
  for (let changed = true; changed;) {
    changed = false;
    for (const [file, deps] of graph) if (!hit.has(file) && deps.some((d) => hit.has(d))) { hit.add(file); changed = true; }
  }
  return hit;
}

interface CollectionTimeRead { file: string; line: number; call: string }

const rootName = (e: ts.Expression): string | undefined => {
  while (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e) || ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e)) e = ts.isCallExpression(e) ? e.expression : (e as ts.PropertyAccessExpression).expression;
  return ts.isIdentifier(e) ? e.text : undefined;
};

const unwrap = (e: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isAwaitExpression(e) ? unwrap(e.expression) : e);
const isFn = (e: ts.Node): e is ts.ArrowFunction | ts.FunctionExpression => ts.isArrowFunction(e) || ts.isFunctionExpression(e);

function bindingNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  return name.elements.flatMap((e) => (ts.isOmittedExpression(e) ? [] : bindingNames(e.name)));
}

/** The module specifier of `await import("x")` / `import("x")`, however it is wrapped. */
function dynamicImportSpec(init: ts.Expression): string | undefined {
  const e = unwrap(init);
  return ts.isCallExpression(e) && e.expression.kind === ts.SyntaxKind.ImportKeyword && e.arguments[0] && ts.isStringLiteralLike(e.arguments[0]) ? e.arguments[0].text : undefined;
}

/** The identifier an alias initializer reads through: `load`, `ns.load`, `load.bind(x)`, `(load as F)`. Any other value is not an alias. */
function aliasRoot(e: ts.Expression): string | undefined {
  const u = unwrap(e);
  if (ts.isIdentifier(u)) return u.text;
  if (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u)) return aliasRoot(u.expression);
  if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression) && u.expression.name.text === "bind") return aliasRoot(u.expression.expression);
  return undefined;
}

/**
 * Calls a test file makes while it is being COLLECTED (module level, or a `describe` body) to a binding that reaches a guard,
 * and calls a file-level beforeAll/afterAll makes (see the header). `productionNames` are the local names bound by imports of
 * modules in the guard-reaching set. A local function that calls one, directly or through another local function, is
 * production code for this purpose, and so is an alias of one (`const f = load`, `const { load: f } = ns`, `load.bind(x)`).
 */
function collectionTimeReads(sf: ts.SourceFile, file: string, productionNames: ReadonlySet<string>): CollectionTimeRead[] {
  const tainted = new Set(productionNames);
  const locals = new Map<string, ts.Node>();
  const aliases: { names: string[]; root: string }[] = [];
  const collectLocals = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name && n.body) locals.set(n.name.text, n.body);
    if (ts.isVariableDeclaration(n) && n.initializer) {
      if (ts.isIdentifier(n.name) && isFn(n.initializer)) locals.set(n.name.text, n.initializer.body);
      else {
        const root = aliasRoot(n.initializer);
        if (root) aliases.push({ names: bindingNames(n.name), root });
      }
    }
    ts.forEachChild(n, collectLocals);
  };
  collectLocals(sf);
  const taintedCalls = (n: ts.Node): (ts.CallExpression | ts.NewExpression)[] => {
    const found: (ts.CallExpression | ts.NewExpression)[] = [];
    const walk = (c: ts.Node): void => {
      if (ts.isCallExpression(c) || ts.isNewExpression(c)) { const r = rootName(c.expression); if (r && tainted.has(r)) found.push(c); }
      ts.forEachChild(c, walk);
    };
    walk(n);
    return found;
  };
  for (let changed = true; changed;) {
    changed = false;
    for (const [name, body] of locals) if (!tainted.has(name) && taintedCalls(body).length > 0) { tainted.add(name); changed = true; }
    for (const a of aliases) if (tainted.has(a.root)) for (const name of a.names) if (!tainted.has(name)) { tainted.add(name); changed = true; }
  }

  const reads: CollectionTimeRead[] = [];
  const flag = (n: ts.Node, call: string): void => {
    reads.push({ file, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, call });
  };
  // A function given by reference runs where its consumer runs: a local one is walked as its body, an imported one is a read.
  const bodyOf = (a: ts.Expression): ts.Node | undefined => (isFn(a) ? a.body : ts.isIdentifier(a) ? locals.get(a.text) : undefined);
  // Walk only code that runs while collecting. Callbacks given to tests/hooks are deferred; callbacks given to describe or
  // to an array iterator run during collection (inline or by reference); an immediately-invoked function runs now.
  // Anything else is deferred. A file-level beforeAll/afterAll is deferred for vitest but not for Stryker, so it is read deeply.
  const walk = (n: ts.Node, inSuite: boolean): void => {
    if (ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) return;
    if (isFn(n)) return; // reached only when not handled by a call below
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      const callee = n.expression;
      const r = rootName(callee);
      if (r && tainted.has(r)) flag(n, callee.getText(sf));
      const head = ts.isPropertyAccessExpression(callee) ? callee.expression : callee;
      const method = ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      const headName = ts.isIdentifier(head) ? head.text : ts.isCallExpression(head) && ts.isPropertyAccessExpression(head.expression) && ts.isIdentifier(head.expression.expression) ? head.expression.expression.text : undefined; // it.each(...)(...)
      const isBody = headName !== undefined && BODY_FNS.has(headName);
      const isSuite = headName !== undefined && SUITE_FNS.has(headName);
      const iterates = method !== undefined && (ITERATORS.has(method) || (headName === "Array" && method === "from"));
      const fileHook = headName !== undefined && SUITE_ONLY_HOOKS.has(headName) && !inSuite;
      const direct = ts.isParenthesizedExpression(callee) ? callee.expression : callee;
      walk(callee, inSuite);
      for (const a of n.arguments ?? []) {
        if (fileHook) {
          const body = bodyOf(a);
          if (body) for (const c of taintedCalls(body)) flag(c, `${c.expression.getText(sf)} (in a file-level ${headName})`);
          else if (ts.isIdentifier(a) && tainted.has(a.text)) flag(a, `${a.text} (a file-level ${headName} given a production function)`);
          continue;
        }
        const body = isSuite || iterates ? bodyOf(a) : undefined;
        if (body) { if (!isBody) walk(body, inSuite || isSuite); }
        else if ((isSuite || iterates) && ts.isIdentifier(a) && tainted.has(a.text)) flag(a, `${a.text} (a production function given to ${method ?? headName})`);
        else walk(a, inSuite);
      }
      if (isFn(direct)) walk(direct.body, inSuite);
      return;
    }
    ts.forEachChild(n, (c) => walk(c, inSuite));
  };
  walk(sf, false);
  return reads;
}

interface CoveringScan { covering: string[]; reads: CollectionTimeRead[]; roots: readonly string[] }

/** Every `.ts` file under the suite's collection roots, repo-relative. node_modules and dot directories are not source. */
function suiteFiles(root: string, roots: readonly string[]): string[] {
  const out: string[] = [];
  const walk = (dir: string, rel: string): void => {
    for (const e of readEntriesSafe(dir).entries) {
      if (e.isDirectory) { if (e.name !== "node_modules" && !e.name.startsWith(".")) walk(e.path, `${rel}/${e.name}`); }
      else if (e.name.endsWith(".ts")) out.push(`${rel}/${e.name}`);
    }
  };
  for (const r of roots) if (isDirectorySafe(join(root, r))) walk(join(root, r), r);
  return out;
}

/**
 * The covering set of `guards` (every `.test.ts` under a suite root, `SCAN_ROOTS`, whose import closure reaches one) and the
 * collection-time production reads in it. The census CLI refuses to start on a non-empty `reads`, and the ratchet
 * in guard-collection-shape.test.ts holds it at empty on every `pnpm verify`.
 */
export function scanCoveringTests(root: string, guards: readonly string[]): CoveringScan {
  const files = suiteFiles(root, SCAN_ROOTS);
  const known = new Set(files);
  const graph = importGraph(root, files);
  const reach = reaches(graph, guards);
  const covering = files.filter((f) => TEST_FILE.test(f) && reach.has(f)).sort();
  const reads: CollectionTimeRead[] = [];
  for (const test of covering) {
    const sf = parse(root, test);
    const names = new Set<string>();
    const bind = (spec: string, into: (string | undefined)[]): void => {
      const dep = resolveImport(test, spec, known);
      if (dep && reach.has(dep) && !TEST_FILE.test(dep)) for (const n of into) if (n) names.add(n);
    };
    sf.forEachChild((n) => {
      if (!ts.isImportDeclaration(n) || !ts.isStringLiteral(n.moduleSpecifier) || n.importClause?.isTypeOnly) return;
      const c = n.importClause;
      const bound: (string | undefined)[] = [c?.name?.text];
      if (c?.namedBindings && ts.isNamespaceImport(c.namedBindings)) bound.push(c.namedBindings.name.text);
      if (c?.namedBindings && ts.isNamedImports(c.namedBindings)) for (const e of c.namedBindings.elements) if (!e.isTypeOnly) bound.push(e.name.text);
      bind(n.moduleSpecifier.text, bound);
    });
    // `const { load } = await import("./guard.js")` binds production names too, wherever it sits.
    const dynamic = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && n.initializer) { const spec = dynamicImportSpec(n.initializer); if (spec) bind(spec, bindingNames(n.name)); }
      ts.forEachChild(n, dynamic);
    };
    dynamic(sf);
    reads.push(...collectionTimeReads(sf, test, names));
  }
  return { covering, reads, roots: SCAN_ROOTS };
}
