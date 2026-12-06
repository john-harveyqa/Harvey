// GitLab #1959: a mechanical finding's title, evidence and impact reach the client report, and no later
// step redacts them. A producer that quotes the scanned project's source there must print it through the
// one shared step in src/scan/evidence-label.ts (redactedSourceText, redactedSourceLine: identifiers,
// keywords and punctuation as written, every string, template part, regular expression and comment as
// the placeholder), or quote identifiers only.
//
// The check is discovery-backed. It builds one TypeScript program over every producer under src/detectors
// and src/scan and follows each value written to a `title`, `evidence` or `impact` property (in an object
// literal, or by assignment) back to where its text came from. A value is source text when it comes from:
//   - `.getText()` / `.getFullText()` of a node whose type is not an identifier-like node;
//   - `.text` of a node that is not identifier-like (a string literal's text, a property name);
//   - the text of a source file or of a `{ path, text }` input;
//   - a scanner's token text (a comment).
// It follows that text through locals and their assignments, `for … of`, destructuring, template literals,
// string and array methods, `.map` callbacks, the returns of producer functions, the arguments a producer
// function's parameters receive (every call site, without telling callers apart), object properties (every
// write to the same declared property) and values pushed, added or set into a collection. A value whose
// type holds no text (a boolean, a number, a node) is not followed, so a `.test(text)` predicate is clean.
// A call to the shared step ends the trail. What this reads as one path can be two values the code keeps
// apart, so a row can be a value that never prints (the row's reason then says so).
//
// The rows found today and not yet converted are listed in NOT_YET_CONVERTED with the reason each is
// there. The list is a ratchet: the test fails on a row it does not list (a new quote of source text)
// and on a listed row it no longer finds (shrink the list when a row is fixed).
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readEntriesLstatSafe } from "./fs-walk.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PRODUCER_DIRECTORIES = ["src/detectors", "src/scan"];
const SINKS = new Set(["title", "evidence", "impact"]);
const SHARED_STEP_FILE = join(ROOT, "src", "scan", "evidence-label.ts");
const SHARED_STEP = new Set(["redactedSourceText", "redactedSourceLine"]);
// Node types whose text is an identifier, keyword or number: quoting one prints no written text.
const IDENTIFIER_LIKE = new Set(["Identifier", "PrivateIdentifier", "JsxNamespacedName", "JsxTagNamePropertyAccess", "ThisExpression", "SuperExpression", "QualifiedName", "NumericLiteral", "BigIntLiteral", "TrueLiteral", "FalseLiteral", "NullLiteral", "KeywordTypeNode", "ThisTypeNode"]);
const TEXTLESS = ts.TypeFlags.BooleanLike | ts.TypeFlags.NumberLike | ts.TypeFlags.BigIntLike | ts.TypeFlags.Void | ts.TypeFlags.Undefined | ts.TypeFlags.Null | ts.TypeFlags.Never | ts.TypeFlags.ESSymbolLike;
const COLLECTION_WRITE = /^(push|unshift|add|set|splice)$/;
const COMPILER_OPTIONS: ts.CompilerOptions = { module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, noEmit: true, skipLibCheck: true, strict: true, target: ts.ScriptTarget.Latest, types: [] };

type Kind = "getText" | "getFullText" | "node.text" | "sourceFile.text" | "file.text" | "getTokenText";
interface Source { node: ts.Node; kind: Kind }

function producerFiles(): string[] {
  const out: string[] = [];
  const walk = (directory: string): void => {
    for (const entry of readEntriesLstatSafe(directory)) {
      if (entry.name === "__fixtures__" || entry.name === "fixtures") continue;
      if (entry.isDirectory) walk(entry.path);
      else if (entry.isFile && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") && !entry.name.endsWith(".d.ts")) out.push(entry.path);
    }
  };
  for (const directory of PRODUCER_DIRECTORIES) walk(join(ROOT, directory));
  return out.sort();
}

const unwrap = (expression: ts.Expression): ts.Expression => {
  let current = expression;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isNonNullExpression(current) || ts.isSatisfiesExpression(current) || ts.isTypeAssertionExpression(current)) current = current.expression;
  return current;
};

/** Every source-text row that reaches a title, evidence or impact value in `producers`, as `file -> keys`. */
function sourceTextRows(roots: readonly string[], overlay: ReadonlyMap<string, string> = new Map()): Map<string, string[]> {
  const host = ts.createCompilerHost(COMPILER_OPTIONS);
  if (overlay.size > 0) {
    const fileExists = host.fileExists.bind(host);
    const readFile = host.readFile.bind(host);
    host.fileExists = (name) => overlay.has(name) || fileExists(name);
    host.readFile = (name) => overlay.get(name) ?? readFile(name);
  }
  const program = ts.createProgram(roots, COMPILER_OPTIONS, host);
  const checker = program.getTypeChecker();
  const producers = new Set(roots);
  const files = program.getSourceFiles().filter((file) => producers.has(file.fileName));
  const inProducer = (node: ts.Node): boolean => producers.has(node.getSourceFile().fileName);
  const unalias = (symbol: ts.Symbol | undefined): ts.Symbol | undefined => (symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol);
  const isNode = (type: ts.Type): boolean => type.getProperty("kind") !== undefined && type.getProperty("getText") !== undefined && type.getProperty("pos") !== undefined;
  const identifierLike = (type: ts.Type): boolean => (type.isUnion() ? type.types : [type]).every((part) => {
    if (part.isIntersection()) return part.types.some(identifierLike);
    const name = part.aliasSymbol?.name ?? part.symbol?.name;
    return name !== undefined && IDENTIFIER_LIKE.has(name);
  });
  const textless = (type: ts.Type): boolean => (type.isUnion() ? type.types : [type]).every((part) => (part.flags & TEXTLESS) !== 0 || part.symbol?.name === "RegExp" || isNode(part));

  // Writes indexed before the walk: assignments to a local, writes to a declared property, call sites.
  const assignments = new Map<ts.Symbol, ts.Expression[]>();
  const propertyWrites = new Map<ts.Node, ts.Expression[]>();
  const callSites = new Map<ts.Node, ts.CallExpression[]>();
  const add = <K, V>(map: Map<K, V[]>, key: K, value: V): void => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const recordWrite = (target: ts.Expression, value: ts.Expression): void => {
    const left = unwrap(target);
    const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(left) ? left.name : left));
    if (!symbol) return;
    if (ts.isPropertyAccessExpression(left)) for (const declaration of symbol.declarations ?? []) add(propertyWrites, declaration, value);
    else add(assignments, symbol, value);
  };
  for (const file of files) {
    const index = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken].includes(node.operatorToken.kind)) recordWrite(node.left, node.right);
      if (ts.isObjectLiteralExpression(node)) {
        const contextual = checker.getContextualType(node);
        for (const property of node.properties) {
          if (!(ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) || !ts.isIdentifier(property.name)) continue;
          const value = ts.isPropertyAssignment(property) ? property.initializer : property.name;
          const targets = new Set<ts.Symbol>();
          const own = checker.getSymbolAtLocation(property.name);
          if (own) targets.add(own);
          for (const part of contextual ? (contextual.isUnion() ? [contextual, ...contextual.types] : [contextual]) : []) {
            const target = part.getProperty(property.name.text);
            if (target) targets.add(target);
          }
          for (const target of targets) for (const declaration of target.declarations ?? []) if (declaration !== property) add(propertyWrites, declaration, value);
        }
      }
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && COLLECTION_WRITE.test(node.expression.name.text)) {
        for (const argument of node.arguments) recordWrite(node.expression.expression, argument);
      }
      if (ts.isCallExpression(node)) {
        const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression));
        for (const declaration of symbol?.declarations ?? []) add(callSites, declaration, node);
      }
      ts.forEachChild(node, index);
    };
    index(file);
  }

  const returns = (fn: ts.SignatureDeclaration): ts.Expression[] => {
    const body = (fn as ts.FunctionLikeDeclarationBase).body;
    if (!body) return [];
    if (!ts.isBlock(body)) return [body];
    const out: ts.Expression[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isReturnStatement(node) && node.expression) out.push(node.expression);
      if (!ts.isFunctionLike(node)) ts.forEachChild(node, visit);
    };
    ts.forEachChild(body, visit);
    return out;
  };

  const memo = new Map<ts.Node, Source[]>();
  const active = new Set<ts.Node>();
  const taint = (node: ts.Node): Source[] => {
    const known = memo.get(node);
    if (known) return known;
    if (active.has(node)) return [];
    active.add(node);
    const found = compute(node);
    active.delete(node);
    memo.set(node, found);
    return found;
  };

  const parameterTaint = (parameter: ts.ParameterDeclaration): Source[] => {
    const fn = parameter.parent;
    const out: Source[] = parameter.initializer ? [...taint(parameter.initializer)] : [];
    // A callback's argument comes from the receiver of the method it is passed to (`rows.map((r) => …)`).
    if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isCallExpression(fn.parent) && fn.parent.arguments.includes(fn)) {
      if (ts.isPropertyAccessExpression(fn.parent.expression)) out.push(...taint(fn.parent.expression.expression));
      return out;
    }
    const declaration = (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isVariableDeclaration(fn.parent) ? fn.parent : fn;
    const position = fn.parameters.indexOf(parameter);
    for (const call of callSites.get(declaration) ?? []) {
      const argument = call.arguments[position];
      if (argument) out.push(...taint(argument));
    }
    return out;
  };

  const propertyTaint = (declaration: ts.Declaration): Source[] => {
    if (!inProducer(declaration)) return [];
    const out: Source[] = [];
    if (ts.isPropertyAssignment(declaration)) out.push(...taint(declaration.initializer));
    if (ts.isShorthandPropertyAssignment(declaration)) out.push(...taint(declaration.name));
    if (ts.isPropertyDeclaration(declaration) && declaration.initializer) out.push(...taint(declaration.initializer));
    for (const write of propertyWrites.get(declaration) ?? []) out.push(...taint(write));
    return out;
  };

  const declarationTaint = (declaration: ts.Declaration): Source[] => {
    if (ts.isVariableDeclaration(declaration)) {
      const out = declaration.initializer ? [...taint(declaration.initializer)] : [];
      if (ts.isForOfStatement(declaration.parent.parent)) out.push(...taint(declaration.parent.parent.expression));
      const symbol = checker.getSymbolAtLocation(declaration.name);
      for (const write of (symbol && assignments.get(symbol)) ?? []) out.push(...taint(write));
      return out;
    }
    if (ts.isBindingElement(declaration)) {
      const pattern = declaration.parent;
      const holder = pattern.parent;
      const out: Source[] = declaration.initializer ? [...taint(declaration.initializer)] : [];
      if (ts.isVariableDeclaration(holder) && ts.isForOfStatement(holder.parent.parent)) out.push(...taint(holder.parent.parent.expression));
      if (ts.isArrayBindingPattern(pattern)) {
        if (ts.isVariableDeclaration(holder) && holder.initializer) out.push(...taint(holder.initializer));
        if (ts.isParameter(holder)) out.push(...parameterTaint(holder));
        return out;
      }
      const name = declaration.propertyName && ts.isIdentifier(declaration.propertyName) ? declaration.propertyName.text : ts.isIdentifier(declaration.name) ? declaration.name.text : undefined;
      const property = name === undefined ? undefined : checker.getTypeAtLocation(pattern).getProperty(name);
      for (const propertyDeclaration of property?.declarations ?? []) out.push(...propertyTaint(propertyDeclaration));
      return out;
    }
    if (ts.isParameter(declaration)) return parameterTaint(declaration);
    if (ts.isPropertyAssignment(declaration) || ts.isPropertySignature(declaration) || ts.isPropertyDeclaration(declaration) || ts.isShorthandPropertyAssignment(declaration)) return propertyTaint(declaration);
    return [];
  };

  const compute = (node: ts.Node): Source[] => {
    if (!ts.isExpression(node)) return [];
    if (textless(checker.getTypeAtLocation(node))) return [];
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) || ts.isAwaitExpression(node) || ts.isTypeAssertionExpression(node) || ts.isSpreadElement(node)) return taint(node.expression);
    if (ts.isTemplateExpression(node)) return node.templateSpans.flatMap((span) => taint(span.expression));
    if (ts.isTaggedTemplateExpression(node)) return taint(node.template);
    if (ts.isBinaryExpression(node)) return [...taint(node.left), ...taint(node.right)];
    if (ts.isConditionalExpression(node)) return [...taint(node.whenTrue), ...taint(node.whenFalse)];
    if (ts.isArrayLiteralExpression(node)) return node.elements.flatMap(taint);
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isPropertyAccessExpression(callee)) {
        const method = callee.name.text;
        const receiver = checker.getNonNullableType(checker.getTypeAtLocation(callee.expression));
        if ((method === "getText" || method === "getFullText") && isNode(receiver)) return identifierLike(receiver) ? [] : [{ node, kind: method }];
        if (method === "getTokenText" || method === "getTokenValue") return [{ node, kind: "getTokenText" }];
      }
      const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : callee));
      if (symbol && SHARED_STEP.has(symbol.name) && symbol.declarations?.some((d) => d.getSourceFile().fileName === SHARED_STEP_FILE)) return [];
      const local = (symbol?.declarations ?? []).filter((d) => inProducer(d) && (ts.isFunctionLike(d) || (ts.isVariableDeclaration(d) && d.initializer !== undefined && ts.isFunctionLike(d.initializer))));
      if (local.length > 0) return local.flatMap((d) => returns((ts.isVariableDeclaration(d) ? d.initializer : d) as ts.SignatureDeclaration).flatMap(taint));
      const out: Source[] = ts.isPropertyAccessExpression(callee) ? [...taint(callee.expression)] : [];
      for (const argument of node.arguments) out.push(...(ts.isArrowFunction(argument) || ts.isFunctionExpression(argument) ? returns(argument).flatMap(taint) : taint(argument)));
      return out;
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const receiver = checker.getNonNullableType(checker.getTypeAtLocation(node.expression));
      if (ts.isPropertyAccessExpression(node) && node.name.text === "text" && isNode(receiver)) {
        return identifierLike(receiver) ? [] : [{ node, kind: receiver.symbol?.name === "SourceFile" ? "sourceFile.text" : "node.text" }];
      }
      const declarations = ts.isPropertyAccessExpression(node) ? (checker.getSymbolAtLocation(node.name)?.declarations ?? []) : [];
      if (ts.isPropertyAccessExpression(node) && declarations.some(inProducer)) {
        if (node.name.text === "text" && receiver.getProperty("path") !== undefined) return [{ node, kind: "file.text" }];
        return declarations.flatMap(propertyTaint);
      }
      return taint(node.expression);
    }
    if (ts.isIdentifier(node)) {
      if (ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node) {
        return (checker.getShorthandAssignmentValueSymbol(node.parent)?.declarations ?? []).filter(inProducer).flatMap(declarationTaint);
      }
      return (unalias(checker.getSymbolAtLocation(node))?.declarations ?? []).filter(inProducer).flatMap(declarationTaint);
    }
    return [];
  };

  const enclosing = (node: ts.Node): string => {
    for (let current: ts.Node | undefined = node; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) return current.name.getText();
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && ts.isVariableDeclaration(current.parent) && ts.isIdentifier(current.parent.name)) return current.parent.name.text;
    }
    return "(module)";
  };

  const rows = new Map<string, Map<ts.Node, Kind>>();
  const sinkValue = (node: ts.Node): ts.Expression | undefined => {
    if ((ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) && ts.isIdentifier(node.name) && SINKS.has(node.name.text)) return ts.isPropertyAssignment(node) ? node.initializer : node.name;
    if (ts.isBinaryExpression(node) && ts.isPropertyAccessExpression(node.left) && SINKS.has(node.left.name.text) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken].includes(node.operatorToken.kind)) return node.right;
    return undefined;
  };
  for (const file of files) {
    const visit = (node: ts.Node): void => {
      const value = sinkValue(node);
      for (const source of value ? taint(value) : []) {
        const path = relative(ROOT, source.node.getSourceFile().fileName).split(sep).join("/");
        const seen = rows.get(path) ?? new Map<ts.Node, Kind>();
        seen.set(source.node, source.kind);
        rows.set(path, seen);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }
  const byFile = new Map<string, string[]>();
  for (const [path, sources] of rows) {
    byFile.set(path, [...sources].map(([node, kind]) => `${enclosing(node)}: ${kind}: ${node.getText().replace(/\s+/g, " ").slice(0, 60)}`).sort());
  }
  return byFile;
}

// Plant producers, compiled beside the real tree (so `typescript` and the shared step resolve) but
// never written to disk. Each `leaks-*` file must yield a row; each `clean-*` file must yield none.
const PLANT_DIRECTORY = join(ROOT, "src", "scan", "__evidence_source_plants__");
const PLANT_HEADER = `import ts from "typescript";\nimport { redactedSourceLine, redactedSourceText } from "../evidence-label.js";\nexport type Row = { title: string; evidence: string; impact: string };\n`;
const PLANTS: Record<string, string> = {
  "leaks-direct": `export const f = (n: ts.CallExpression, sf: ts.SourceFile) => ({ evidence: \`\${n.getText(sf)} fires\` });`,
  "leaks-local-cut": `export function f(n: ts.Node, sf: ts.SourceFile) { const t = n.getText(sf).slice(0, 60).replace(/\\s+/g, " "); return { title: t }; }`,
  "leaks-helper-return": `function label(n: ts.Node, sf: ts.SourceFile): string { return n.getText(sf); }\nexport const f = (n: ts.Node, sf: ts.SourceFile) => ({ impact: label(n, sf) });`,
  "leaks-object-field": `interface R { expression: string }\nexport function f(n: ts.Node, sf: ts.SourceFile) { const rows: R[] = []; rows.push({ expression: n.getText(sf) }); return rows.map((r) => ({ evidence: r.expression })); }`,
  "leaks-array-join": `export function f(n: ts.Node, sf: ts.SourceFile) { const parts: string[] = []; parts.push(n.getText(sf)); return { evidence: parts.join(", ") }; }`,
  "leaks-parameter": `function make(text: string) { return { evidence: \`quoted \${text}\` }; }\nexport const f = (n: ts.Node, sf: ts.SourceFile) => make(n.getText(sf));`,
  "leaks-source-line": `export const f = (sf: ts.SourceFile) => ({ evidence: sf.text.split("\\n")[0] ?? "" });`,
  "leaks-literal-text": `export const f = (lit: ts.StringLiteral) => ({ title: lit.text });`,
  "leaks-property-name": `export const f = (p: ts.PropertyAssignment, sf: ts.SourceFile) => ({ evidence: p.name.getText(sf) });`,
  "leaks-map-callback": `export const f = (call: ts.CallExpression, sf: ts.SourceFile) => ({ evidence: call.arguments.map((a) => a.getText(sf)).join(" ") });`,
  "leaks-assignment": `export function f(n: ts.Node, sf: ts.SourceFile, row: Row) { row.evidence = n.getText(sf); return row; }`,
  "leaks-map-key": `export function f(lit: ts.StringLiteral) { const hits = new Map<string, number>(); hits.set(lit.text, 1); const out: Row[] = []; for (const [k] of hits) out.push({ title: k, evidence: "", impact: "" }); return out; }`,
  "clean-shared-step": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: redactedSourceText(n, sf, 80), title: redactedSourceLine(sf, 0, 80) });`,
  "clean-identifier": `export const f = (id: ts.Identifier, sf: ts.SourceFile) => ({ evidence: id.getText(sf), title: id.text });`,
  "clean-narrowed": `export function f(n: ts.CallExpression, sf: ts.SourceFile) { if (ts.isIdentifier(n.expression)) return { evidence: n.expression.getText(sf) }; return { evidence: "" }; }`,
  "clean-predicate": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: /auth/.test(n.getText(sf)) ? "reads auth" : "no auth", impact: \`\${n.getText(sf).length} characters\` });`,
};

function plantRows(order: "forward" | "reverse"): Map<string, string[]> {
  const names = Object.keys(PLANTS).sort();
  if (order === "reverse") names.reverse();
  const overlay = new Map(names.map((name) => [join(PLANT_DIRECTORY, `${name}.ts`), `${PLANT_HEADER}${PLANTS[name]}\n`]));
  const rows = sourceTextRows([...overlay.keys()], overlay);
  return new Map([...rows].map(([path, keys]): [string, string[]] => [path.replace(/^.*\//, "").replace(/\.ts$/, ""), keys]).sort(([a], [b]) => a.localeCompare(b)));
}

describe("source text in finding text: the discovery check (GitLab #1959)", () => {
  it("finds every planted leak and nothing in the planted clean producers, in either file order", () => {
    const forward = plantRows("forward");
    const reverse = plantRows("reverse");
    expect(reverse).toEqual(forward);
    const leaks = Object.keys(PLANTS).filter((name) => name.startsWith("leaks-")).sort();
    expect([...forward.keys()].sort()).toEqual(leaks);
  });

  it("finds no source text in finding text outside the listed rows, and every listed row still", () => {
    const found = Object.fromEntries([...sourceTextRows(producerFiles())].sort(([a], [b]) => a.localeCompare(b)));
    const listed = Object.fromEntries(Object.entries(NOT_YET_CONVERTED).map(([path, rows]) => [path, rows.map(([key]) => key).sort()]));
    expect(found).toEqual(listed);
  });

  it("gives every listed row a reason that is used, under a directory with an owner", () => {
    const used = new Set(Object.values(NOT_YET_CONVERTED).flatMap((rows) => rows.map(([, reason]) => reason)));
    expect([...used].sort()).toEqual(Object.keys(REASONS).sort());
    for (const path of Object.keys(NOT_YET_CONVERTED)) expect(PRODUCER_DIRECTORIES.some((directory) => path.startsWith(`${directory}/`)), path).toBe(true);
  });
});

// Who converts each listed row: src/detectors rows are GitLab #2605, src/scan rows GitLab #2196. Each
// row is `<enclosing function>: <kind>: <the source expression>` and the reason it is still here.
const REASONS = {
  name: "a string literal that names what the finding is about (a table, column, cookie, property, variable or test title); it needs a printing rule for names, such as redactedSourceText's `names` set",
  imports: "an import's module specifier or imported name; most reach finding text only as the module a finding names, and each needs the same rule for names or a reading that it never prints",
  text: "text read from the file outside the syntax tree (a source line, a stylesheet, a package manifest, a Python line, linter output over the file)",
  comment: "a comment's text (a stub or emoji comment is quoted whole)",
  keyParts: "an idempotency key's literal parts: GitLab #2063 read them as feeding only the internal signature and a fixed vocabulary; this check finds a path to the classification detail, so the reading needs a test either way",
  rethrow: "the match of RETHROW_CATCH_RE, which admits only `catch`, one identifier and fixed punctuation; converting it to the node's text through the shared step removes the row",
} as const;
type Reason = keyof typeof REASONS;

const NOT_YET_CONVERTED: Record<string, [string, Reason][]> = {
  "src/detectors/app-router.ts": [
    ["collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["collectReExports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["collectValueImports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["detectCrossUserCacheBleed: sourceFile.text: sf.text", "text"],
    ["dynamicImportSpecifier: node.text: arg.text", "name"],
    ["importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["literalText: node.text: node.text", "name"],
    ["nextCachePurgeBindings: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["visit: node.text: col.text", "name"],
    ["visit: node.text: prop.name.text", "name"],
  ],
  "src/detectors/boundary-leak.ts": [
    ["returnedRawRow: node.text: p.name.text", "name"],
  ],
  "src/detectors/hook-deps.ts": [
    ["lintFile: file.text: file.text", "text"],
  ],
  "src/detectors/m5-hardcoded-deployment.ts": [
    ["findingFor: node.text: node.text", "name"],
    ["m1FindingFor: node.text: node.text", "name"],
    ["propertyLabel: node.text: name.text", "name"],
  ],
  "src/detectors/m5-unused-css.ts": [
    ["parseStylesheet: file.text: file.text", "text"],
  ],
  "src/detectors/m8-vacuous-assertion.ts": [
    ["classifyPythonFile: file.text: file.text", "text"],
  ],
  "src/detectors/perf-code.ts": [
    ["detectHeavyClientImport: node.text: stmt.moduleSpecifier.text", "imports"],
    ["detectManualFontLink: node.text: attr.initializer.text", "name"],
    ["detectUnoptimizedBarrelImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["detectWholeLibraryImport: node.text: stmt.moduleSpecifier.text", "imports"],
    ["reactCompilerFlag: file.text: f.text", "text"],
  ],
  "src/detectors/slop.ts": [
    ["collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["detectRethrowCatch: sourceFile.text: sf.text", "rethrow"],
    ["detectUnusedImport: node.text: stmt.moduleSpecifier.text", "imports"],
    ["importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/detectors/test-intent.ts": [
    ["collectImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["titleOf: node.text: arg.text", "name"],
    ["visit: node.text: arg.text", "name"],
  ],
  "src/scan/bola-cross-file.ts": [
    ["importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["visit: node.text: col.text", "name"],
  ],
  "src/scan/bola-owner.ts": [
    ["visit: node.text: col.text", "name"],
  ],
  "src/scan/client-supplied-tenant.ts": [
    ["propertyKeyName: node.text: prop.name.text", "name"],
    ["supabaseHits: node.text: col.text", "name"],
    ["supabaseHits: node.text: col.text", "name"],
  ],
  "src/scan/counter-race.ts": [
    ["tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/cross-file-guard-lists.ts": [
    ["indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["indexModule: node.text: statement.moduleSpecifier.text", "imports"],
  ],
  "src/scan/dedup-unique.ts": [
    ["classify: node.text: a.text", "name"],
    ["classify: node.text: arg.text", "name"],
    ["classify: node.text: arg.text", "name"],
    ["objectKeys: node.text: p.name.text", "name"],
  ],
  "src/scan/env-schema.ts": [
    ["envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["visit: node.text: name.text", "name"],
  ],
  "src/scan/idempotency.ts": [
    ["compositionOf: getText: node.getText(sf)", "keyParts"],
    ["compositionOf: getText: value.getText(sf)", "keyParts"],
    ["compositionOf: node.text: node.head.text", "keyParts"],
    ["compositionOf: node.text: node.text", "keyParts"],
    ["compositionOf: node.text: span.literal.text", "keyParts"],
    ["compositionOf: node.text: value.text", "keyParts"],
    ["declarationPropertyName: node.text: name.expression.text", "name"],
    ["declarationPropertyName: node.text: name.text", "name"],
    ["externalSendTarget: node.text: url.text", "name"],
    ["externalSendTarget: node.text: url.text", "name"],
    ["resolveValueOrigin: node.text: node.argumentExpression.text", "name"],
    ["staticFetchMethod: node.text: expression.text", "name"],
    ["tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/import-graph-scope.ts": [
    ["importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/job-tenant-scope.ts": [
    ["tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/leftover-auth.ts": [
    ["follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["routeHandlers: node.text: el.name.text", "name"],
    ["routeHandlers: node.text: el.name.text", "name"],
  ],
  "src/scan/migration-column-drift.ts": [
    ["visit: node.text: arg.text", "name"],
  ],
  "src/scan/mw-sole-authz.ts": [
    ["buildInputProblem: file.text: manifest.text", "text"],
    ["exportIn: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["libraryAliasProblem: file.text: file.text", "text"],
    ["moduleProblem: node.text: s.moduleSpecifier.text", "imports"],
    ["packageImport: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["propName: node.text: n.text", "name"],
    ["proxyVersionProblem: file.text: manifest.text", "text"],
    ["scanPackages: file.text: manifest.text", "text"],
  ],
  "src/scan/pg-response-exposure.ts": [
    ["propertyName: node.text: el.name.text", "name"],
  ],
  "src/scan/polyglot-quality.ts": [
    ["pythonFindings: file.text: file.text", "text"],
  ],
  "src/scan/prisma-tenant-scope.ts": [
    ["accessChain: node.text: e.argumentExpression.text", "name"],
    ["summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["summarise: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/request-taint.ts": [
    ["accessChain: node.text: current.argumentExpression.text", "name"],
  ],
  "src/scan/secret-rotation.ts": [
    ["envNameOf: node.text: e.argumentExpression.text", "name"],
  ],
  "src/scan/service-role-literal.ts": [
    ["collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/ssrf-wrapper.ts": [
    ["detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/tenant-guc-scope.ts": [
    ["detectTenantGucScopeFindings: file.text: f.text", "text"],
  ],
  "src/scan/webhook-proof.ts": [
    ["reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["resolve: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/webhook-signature.ts": [
    ["visit: node.text: n.text", "name"],
  ],
};
