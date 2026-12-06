// GitLab #1959: a mechanical finding's text fields reach the client report, and no later step redacts
// them. A producer that quotes the scanned project's source there must print it through the one shared
// step in src/scan/evidence-label.ts (redactedSourceText, redactedSourceLine: identifiers, keywords and
// punctuation as written, every string, template part, regular expression and comment as the
// placeholder), or quote identifiers only.
//
// The check is discovery-backed and built to fail closed (475-S1-3, 475-R1-3). It builds one TypeScript
// program over every producer under src/detectors and src/scan (with every first-party module they import)
// and follows each value written to a finding text field back to where its text came from.
//
// SINKS. Every string field of the Finding type in src/findings.ts, read from the type, so a new field is a
// sink without an edit here; every string field of an object type a Finding field holds (a source snippet,
// a suggested fix), when the object literal is typed as one; and any property whose name is computed from
// something other than a string literal. A name may be written as an identifier, a string literal or a
// computed string literal. Writes by assignment (`f.fix = …`, `f["fix"] = …`) count too.
//
// SOURCES. Text is source text when it comes from:
//   - `getText`/`getFullText` of a node that is not identifier-like, or of an `any`/`unknown` value,
//     called or taken as a method (`n.getText.bind(n)`);
//   - `.text`/`["text"]` of such a node or value, looked at through casts (a source file's text included);
//   - the `text` of a first-party `{ path, text }` input;
//   - a scanner's token text (a comment), a TypeScript printer, or a `typescript` function with Text in its
//     name;
//   - `readFileSync`/`readFile` from node's fs.
// It follows that text through locals and their assignments, `for … of`, destructuring, template literals,
// string and array methods, callbacks, the returns of first-party functions (with every argument of the
// call, for a helper outside the producers), the arguments a producer function's parameters receive
// (every call site, without telling callers apart), object properties
// (every write to the same declared property), values pushed, added or set into a collection, and a
// function value called later. A value whose type holds no text (a boolean, a number, a node) is not
// followed, so a `.test(text)` predicate is clean. A call to the shared step ends the trail. What this
// reads as one path can be two values the code keeps apart, so a row can be a value that never prints (the
// row's reason then says so).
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
const SRC = join(ROOT, "src") + sep;
const PRODUCER_DIRECTORIES = ["src/detectors", "src/scan"];
const FINDING_FILE = join(ROOT, "src", "findings.ts");
// The floor the derived sink list must keep: the fields report-template/render.mjs prints.
const SINK_FLOOR = ["title", "evidence", "impact", "fix", "location", "taxonomy", "category", "note", "okWhen", "notOkWhen"];
const COMPUTED = "(computed)";
const SHARED_STEP_FILE = join(ROOT, "src", "scan", "evidence-label.ts");
// Node types whose text is an identifier, keyword or number: quoting one prints no written text.
const IDENTIFIER_LIKE = new Set(["Identifier", "PrivateIdentifier", "JsxNamespacedName", "JsxTagNamePropertyAccess", "ThisExpression", "SuperExpression", "QualifiedName", "NumericLiteral", "BigIntLiteral", "TrueLiteral", "FalseLiteral", "NullLiteral", "KeywordTypeNode", "ThisTypeNode"]);
const TEXTLESS = ts.TypeFlags.BooleanLike | ts.TypeFlags.NumberLike | ts.TypeFlags.BigIntLike | ts.TypeFlags.Void | ts.TypeFlags.Undefined | ts.TypeFlags.Null | ts.TypeFlags.Never | ts.TypeFlags.ESSymbolLike;
const COLLECTION_WRITE = /^(push|unshift|add|set|splice)$/;
const TEXT_METHOD = new Set(["getText", "getFullText"]);
const PRINTER_METHOD = new Set(["printNode", "printFile", "printList", "printBundle"]);
const FILE_READ = new Set(["readFileSync", "readFile"]);
const PARSED = new Map<string, ts.SourceFile>();
const COMPILER_OPTIONS: ts.CompilerOptions = { module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, noEmit: true, skipLibCheck: true, strict: true, target: ts.ScriptTarget.Latest, types: ["node"] };

type Kind = "getText" | "getFullText" | "node.text" | "sourceFile.text" | "file.text" | "getTokenText" | "any.text" | "printer" | "ts.text" | "file.read";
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

/** A member name written literally: `x.name` or `x["name"]`. */
function memberName(node: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) return node.argumentExpression.text;
  return undefined;
}

/** A property's name as written, or COMPUTED when it is computed from anything but a string literal. */
function propertyName(name: ts.PropertyName): string {
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)) return name.expression.text;
  return COMPUTED;
}

interface Analysis {
  /** The sink names, read from the Finding type. */
  sinks: string[];
  /** Follow every finding text field written in these producer files. */
  visit(fileNames: readonly string[]): void;
  /** The source-text rows found so far, as `file -> keys`. */
  rows(): Map<string, string[]>;
}

function sourceTextRows(producerRoots: readonly string[], overlay: ReadonlyMap<string, string> = new Map(), by: "source" | "sink" = "source"): { rows: Map<string, string[]>; sinks: string[] } {
  const analysis = analyse(producerRoots, overlay, by);
  analysis.visit(producerRoots);
  return { rows: analysis.rows(), sinks: analysis.sinks };
}

/** One program over `producerRoots` and what they import; sinks are followed file by file on request. */
function analyse(producerRoots: readonly string[], overlay: ReadonlyMap<string, string> = new Map(), by: "source" | "sink" = "source"): Analysis {
  const host = ts.createCompilerHost(COMPILER_OPTIONS);
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  const directoryExists = host.directoryExists?.bind(host);
  const getSourceFile = host.getSourceFile.bind(host);
  host.fileExists = (name) => overlay.has(name) || fileExists(name);
  host.readFile = (name) => overlay.get(name) ?? readFile(name);
  host.directoryExists = (name) => [...overlay.keys()].some((file) => file.startsWith(`${name}${sep}`)) || (directoryExists ? directoryExists(name) : true);
  // Parsed files are shared between the programs one run builds (the tree and both plant orders).
  host.getSourceFile = (name, version, onError) => {
    const text = overlay.get(name);
    if (text !== undefined) return ts.createSourceFile(name, text, version, true);
    let parsed = PARSED.get(name);
    if (!parsed) {
      parsed = getSourceFile(name, version, onError);
      if (parsed) PARSED.set(name, parsed);
    }
    return parsed;
  };
  const program = ts.createProgram([...producerRoots, FINDING_FILE], COMPILER_OPTIONS, host);
  const checker = program.getTypeChecker();
  const producers = new Set(producerRoots);
  const firstPartyFile = (fileName: string): boolean => (fileName.startsWith(SRC) || overlay.has(fileName)) && !fileName.endsWith(".d.ts");
  const firstParty = (node: ts.Node): boolean => firstPartyFile(node.getSourceFile().fileName);
  const files = program.getSourceFiles().filter((file) => firstPartyFile(file.fileName));
  const unalias = (symbol: ts.Symbol | undefined): ts.Symbol | undefined => (symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol);
  const isNode = (type: ts.Type): boolean => type.getProperty("kind") !== undefined && type.getProperty("getText") !== undefined && type.getProperty("pos") !== undefined;
  const opaque = (type: ts.Type): boolean => (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0;
  const identifierLike = (type: ts.Type): boolean => (type.isUnion() ? type.types : [type]).every((part) => {
    if (part.isIntersection()) return part.types.some(identifierLike);
    const name = part.aliasSymbol?.name ?? part.symbol?.name;
    return name !== undefined && IDENTIFIER_LIKE.has(name);
  });
  const textless = (type: ts.Type): boolean => !opaque(type) && (type.isUnion() ? type.types : [type]).every((part) => (part.flags & TEXTLESS) !== 0 || part.symbol?.name === "RegExp" || isNode(part));
  const stringy = (type: ts.Type): boolean => (type.isUnion() ? type.types : [type]).some((part) => (part.flags & ts.TypeFlags.StringLike) !== 0
    || (checker.isArrayType(part) && checker.getTypeArguments(part as ts.TypeReference).some(stringy)));
  const declaredIn = (symbol: ts.Symbol | undefined, test: (fileName: string) => boolean): boolean => (symbol?.declarations ?? []).some((d) => test(d.getSourceFile().fileName.split(sep).join("/")));
  // The receiver a member is read from, as typed and as written under any casts: source text when either
  // is a non-identifier node or an `any`/`unknown` value.
  // A cast to a node type is the author's claim and is taken as written; a cast to anything else is
  // looked through.
  const textReceiver = (receiver: ts.Expression): "node" | "source-file" | "opaque" | undefined => {
    for (const expression of [receiver, unwrap(receiver)]) {
      const type = checker.getNonNullableType(checker.getTypeAtLocation(expression));
      if (opaque(type)) return "opaque";
      if (isNode(type)) return identifierLike(type) ? undefined : type.symbol?.name === "SourceFile" ? "source-file" : "node";
    }
    return undefined;
  };

  // The sink names: every string field of Finding, and the object types its fields hold.
  const findingFile = program.getSourceFile(FINDING_FILE);
  const findingDeclaration = findingFile?.statements.find((s): s is ts.InterfaceDeclaration | ts.TypeAliasDeclaration => (ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)) && s.name.text === "Finding");
  if (!findingDeclaration) throw new Error("the Finding type was not found in src/findings.ts");
  const sinkNames = new Set<string>();
  const nestedTypes = new Set<ts.Symbol>();
  const collect = (type: ts.Type, depth: number, top: boolean): void => {
    for (const property of type.getProperties()) {
      const propertyType = checker.getNonNullableType(checker.getTypeOfSymbolAtLocation(property, findingDeclaration));
      if (top && stringy(propertyType)) sinkNames.add(property.name);
      if (depth >= 3) continue;
      for (const part of propertyType.isUnion() ? propertyType.types : [propertyType]) {
        const element = checker.isArrayType(part) ? checker.getTypeArguments(part as ts.TypeReference)[0] : part;
        const symbol = element?.aliasSymbol ?? element?.symbol;
        if (!element || !symbol || nestedTypes.has(symbol) || !declaredIn(symbol, (f) => f.includes("/src/"))) continue;
        if (!(element.flags & ts.TypeFlags.Object)) continue;
        nestedTypes.add(symbol);
        collect(element, depth + 1, false);
      }
    }
  };
  collect(checker.getTypeAtLocation(findingDeclaration.name), 0, true);
  const nestedSink = (literal: ts.ObjectLiteralExpression, name: string): boolean => {
    const contextual = checker.getContextualType(literal);
    if (!contextual) return false;
    return (contextual.isUnion() ? contextual.types : [contextual]).some((part) => {
      const symbol = part.aliasSymbol ?? part.symbol;
      const property = symbol && nestedTypes.has(symbol) ? part.getProperty(name) : undefined;
      return property !== undefined && stringy(checker.getNonNullableType(checker.getTypeOfSymbolAtLocation(property, literal)));
    });
  };

  // Writes indexed before the walk, over every first-party file, by the name written (no type is
  // computed here): writes to a local or a property, values put into a collection, and call sites. A
  // candidate's symbol is resolved only when the trail reaches a declaration of that name.
  type Write = { target: ts.Node; value: ts.Expression };
  const writesByName = new Map<string, Write[]>();
  const callsByName = new Map<string, ts.CallExpression[]>();
  const add = <V>(map: Map<string, V[]>, key: string, value: V): void => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const writtenName = (target: ts.Expression): { name: string; at: ts.Node } | undefined => {
    const left = unwrap(target);
    if (ts.isIdentifier(left)) return { name: left.text, at: left };
    if (ts.isPropertyAccessExpression(left)) return { name: left.name.text, at: left.name };
    if (ts.isElementAccessExpression(left) && ts.isStringLiteralLike(left.argumentExpression)) return { name: left.argumentExpression.text, at: left.argumentExpression };
    return undefined;
  };
  for (const file of files) {
    const index = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken].includes(node.operatorToken.kind)) {
        const written = writtenName(node.left);
        if (written) add(writesByName, written.name, { target: written.at, value: node.right });
      }
      if (ts.isObjectLiteralExpression(node)) {
        for (const property of node.properties) {
          if (!(ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property))) continue;
          add(writesByName, propertyName(property.name), { target: property, value: ts.isPropertyAssignment(property) ? property.initializer : property.name });
        }
      }
      if (ts.isCallExpression(node)) {
        if (ts.isPropertyAccessExpression(node.expression) && COLLECTION_WRITE.test(node.expression.name.text)) {
          const written = writtenName(node.expression.expression);
          if (written) for (const argument of node.arguments) add(writesByName, written.name, { target: written.at, value: argument });
        }
        const callee = node.expression;
        const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
        if (name !== undefined) add(callsByName, name, node);
      }
      ts.forEachChild(node, index);
    };
    index(file);
  }
  // The symbols a write lands on: a local or property symbol, and for an object literal property also the
  // property of the type the literal is checked against.
  const targetMemo = new Map<Write, ts.Symbol[]>();
  const writeTargets = (write: Write): ts.Symbol[] => {
    let found = targetMemo.get(write);
    if (!found) {
      found = computeTargets(write);
      targetMemo.set(write, found);
    }
    return found;
  };
  const computeTargets = (write: Write): ts.Symbol[] => {
    if (ts.isPropertyAssignment(write.target) || ts.isShorthandPropertyAssignment(write.target)) {
      const literal = write.target.parent as ts.ObjectLiteralExpression;
      const name = propertyName(write.target.name);
      const out: ts.Symbol[] = [];
      const own = checker.getSymbolAtLocation(write.target.name);
      if (own) out.push(own);
      const contextual = checker.getContextualType(literal);
      for (const part of contextual ? (contextual.isUnion() ? [contextual, ...contextual.types] : [contextual]) : []) {
        const target = part.getProperty(name);
        if (target) out.push(target);
      }
      return out;
    }
    const symbol = unalias(checker.getSymbolAtLocation(write.target));
    return symbol ? [symbol] : [];
  };
  const writesMemo = new Map<ts.Node, ts.Expression[]>();
  const writesTo = (declaration: ts.Declaration, name: string): ts.Expression[] => {
    let found = writesMemo.get(declaration);
    if (!found) {
      found = (writesByName.get(name) ?? []).filter((write) => write.target !== declaration && writeTargets(write).some((symbol) => symbol.declarations?.includes(declaration))).map((write) => write.value);
      writesMemo.set(declaration, found);
    }
    return found;
  };
  const callsTo = (declaration: ts.Node, name: string): ts.CallExpression[] =>
    (callsByName.get(name) ?? []).filter((call) => {
      const callee = call.expression;
      const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : callee));
      return symbol?.declarations?.includes(declaration as ts.Declaration) ?? false;
    });
  const declaredName = (declaration: ts.Node): string | undefined => {
    const name = (declaration as ts.NamedDeclaration).name;
    return name && (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isPrivateIdentifier(name) || ts.isComputedPropertyName(name) || ts.isNumericLiteral(name)) ? propertyName(name as ts.PropertyName) : undefined;
  };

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

  // Each expression's own sources and the expressions its text comes from. The trail is resolved by an
  // iterative strongly-connected-component pass (resolve, below), so a deep or cyclic trail through
  // first-party code neither recurses without bound nor loses a source.
  interface Step { sources: Source[]; deps: ts.Node[] }
  const NONE: Step = { sources: [], deps: [] };
  const from = (...deps: ts.Node[]): Step => ({ sources: [], deps });

  const parameterDeps = (parameter: ts.ParameterDeclaration): ts.Node[] => {
    const fn = parameter.parent;
    const out: ts.Node[] = parameter.initializer ? [parameter.initializer] : [];
    // A callback's argument comes from the receiver of the method it is passed to (`rows.map((r) => …)`).
    if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isCallExpression(fn.parent) && fn.parent.arguments.includes(fn)) {
      if (ts.isPropertyAccessExpression(fn.parent.expression)) out.push(fn.parent.expression.expression);
      return out;
    }
    // A first-party helper outside the producers is followed call by call instead (step, below), so
    // one caller's text does not reach every other caller of a shared helper.
    if (!producers.has(parameter.getSourceFile().fileName)) return out;
    const declaration = (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isVariableDeclaration(fn.parent) ? fn.parent : fn;
    const position = fn.parameters.indexOf(parameter);
    const name = declaredName(declaration);
    for (const call of name === undefined ? [] : callsTo(declaration, name)) {
      const argument = call.arguments[position];
      if (argument) out.push(argument);
    }
    return out;
  };

  const propertyDeps = (declaration: ts.Declaration): ts.Node[] => {
    if (!firstParty(declaration)) return [];
    const out: ts.Node[] = [];
    if (ts.isPropertyAssignment(declaration)) out.push(declaration.initializer);
    if (ts.isShorthandPropertyAssignment(declaration)) out.push(declaration.name);
    if (ts.isPropertyDeclaration(declaration) && declaration.initializer) out.push(declaration.initializer);
    const name = declaredName(declaration);
    if (name !== undefined) out.push(...writesTo(declaration, name));
    return out;
  };

  const declarationDeps = (declaration: ts.Declaration): ts.Node[] => {
    if (ts.isVariableDeclaration(declaration)) {
      const out: ts.Node[] = declaration.initializer ? [declaration.initializer] : [];
      if (ts.isForOfStatement(declaration.parent.parent)) out.push(declaration.parent.parent.expression);
      if (ts.isIdentifier(declaration.name)) out.push(...writesTo(declaration, declaration.name.text));
      return out;
    }
    if (ts.isBindingElement(declaration)) {
      const pattern = declaration.parent;
      const holder = pattern.parent;
      const out: ts.Node[] = declaration.initializer ? [declaration.initializer] : [];
      if (ts.isVariableDeclaration(holder) && ts.isForOfStatement(holder.parent.parent)) out.push(holder.parent.parent.expression);
      if (ts.isArrayBindingPattern(pattern)) {
        if (ts.isVariableDeclaration(holder) && holder.initializer) out.push(holder.initializer);
        if (ts.isParameter(holder)) out.push(...parameterDeps(holder));
        return out;
      }
      const name = declaration.propertyName && ts.isIdentifier(declaration.propertyName) ? declaration.propertyName.text : ts.isIdentifier(declaration.name) ? declaration.name.text : undefined;
      const property = name === undefined ? undefined : checker.getTypeAtLocation(pattern).getProperty(name);
      for (const propertyDeclaration of property?.declarations ?? []) out.push(...propertyDeps(propertyDeclaration));
      return out;
    }
    if (ts.isParameter(declaration)) return parameterDeps(declaration);
    if (ts.isPropertyAssignment(declaration) || ts.isPropertySignature(declaration) || ts.isPropertyDeclaration(declaration) || ts.isShorthandPropertyAssignment(declaration)) return propertyDeps(declaration);
    return [];
  };

  const step = (node: ts.Node): Step => {
    if (!ts.isExpression(node) || ts.isLiteralExpression(node) || ts.isObjectLiteralExpression(node) || ts.isFunctionLike(node)) return NONE;
    if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword || node.kind === ts.SyntaxKind.NullKeyword) return NONE;
    // A text method taken as a value (`n.getText.bind(n)`) is source text however it is called later.
    const member = memberName(node);
    if (member !== undefined && TEXT_METHOD.has(member) && !(ts.isCallExpression(node.parent) && node.parent.expression === node)) {
      if (textReceiver((node as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression)) return { sources: [{ node, kind: member as Kind }], deps: [] };
    }
    if (textless(checker.getTypeAtLocation(node))) return NONE;
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) || ts.isAwaitExpression(node) || ts.isTypeAssertionExpression(node) || ts.isSpreadElement(node)) return from(node.expression);
    if (ts.isTemplateExpression(node)) return from(...node.templateSpans.map((span) => span.expression));
    if (ts.isTaggedTemplateExpression(node)) return from(node.template);
    if (ts.isBinaryExpression(node)) return from(node.left, node.right);
    if (ts.isConditionalExpression(node)) return from(node.whenTrue, node.whenFalse);
    if (ts.isArrayLiteralExpression(node)) return from(...node.elements);
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const method = memberName(callee);
      if (method !== undefined) {
        const receiver = (callee as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression;
        if (TEXT_METHOD.has(method)) {
          if (textReceiver(receiver)) return { sources: [{ node, kind: method as Kind }], deps: [] };
          if (isNode(checker.getNonNullableType(checker.getTypeAtLocation(receiver)))) return NONE;
        }
        if (method === "getTokenText" || method === "getTokenValue") return { sources: [{ node, kind: "getTokenText" }], deps: [] };
        // A digest prints none of the text it was computed from.
        if (method === "digest") return NONE;
        if (PRINTER_METHOD.has(method)) return { sources: [{ node, kind: "printer" }], deps: [] };
      }
      const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : ts.isElementAccessExpression(callee) ? callee.argumentExpression : callee));
      if (symbol && declaredIn(symbol, (f) => f === SHARED_STEP_FILE.split(sep).join("/"))) return NONE;
      if (symbol && FILE_READ.has(symbol.name) && declaredIn(symbol, (f) => f.includes("/@types/node/"))) return { sources: [{ node, kind: "file.read" }], deps: [] };
      if (symbol && /text/i.test(symbol.name) && declaredIn(symbol, (f) => f.includes("/typescript/lib/"))) return { sources: [{ node, kind: "ts.text" }], deps: [] };
      const local = (symbol?.declarations ?? []).filter((d) => firstParty(d) && (ts.isFunctionLike(d) || (ts.isVariableDeclaration(d) && d.initializer !== undefined && ts.isFunctionLike(d.initializer))));
      if (local.length > 0) {
        const deps: ts.Node[] = local.flatMap((d) => returns((ts.isVariableDeclaration(d) ? d.initializer : d) as ts.SignatureDeclaration));
        // A helper outside the producers may return any argument it is given at this call.
        if (local.some((d) => !producers.has(d.getSourceFile().fileName))) for (const argument of node.arguments) deps.push(...(ts.isArrowFunction(argument) || ts.isFunctionExpression(argument) ? returns(argument) : [argument]));
        return from(...deps);
      }
      const deps: ts.Node[] = [callee];
      if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) deps.push(callee.expression);
      for (const argument of node.arguments) deps.push(...(ts.isArrowFunction(argument) || ts.isFunctionExpression(argument) ? returns(argument) : [argument]));
      return from(...deps);
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      if (member === "text") {
        const kind = textReceiver(node.expression);
        if (kind) return { sources: [{ node, kind: kind === "source-file" ? "sourceFile.text" : kind === "opaque" ? "any.text" : "node.text" }], deps: [] };
      }
      const declarations = member !== undefined ? (checker.getSymbolAtLocation(ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression)?.declarations ?? []) : [];
      if (declarations.some(firstParty)) {
        if (member === "text" && checker.getNonNullableType(checker.getTypeAtLocation(node.expression)).getProperty("path") !== undefined) return { sources: [{ node, kind: "file.text" }], deps: [] };
        return from(...declarations.flatMap(propertyDeps));
      }
      return from(node.expression);
    }
    if (ts.isIdentifier(node)) {
      if (ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node) {
        return from(...(checker.getShorthandAssignmentValueSymbol(node.parent)?.declarations ?? []).filter(firstParty).flatMap(declarationDeps));
      }
      return from(...(unalias(checker.getSymbolAtLocation(node))?.declarations ?? []).filter(firstParty).flatMap(declarationDeps));
    }
    return NONE;
  };

  // Iterative Tarjan over the lazily built step graph: each component's sources are its members' own
  // sources and those of every component it reaches, shared by all its members.
  const steps = new Map<ts.Node, Step>();
  const stepOf = (node: ts.Node): Step => {
    let found = steps.get(node);
    if (!found) {
      found = step(node);
      steps.set(node, found);
    }
    return found;
  };
  const resolved = new Map<ts.Node, Map<ts.Node, Kind>>();
  const resolve = (root: ts.Node): Map<ts.Node, Kind> => {
    const done = resolved.get(root);
    if (done) return done;
    const order = new Map<ts.Node, number>();
    const low = new Map<ts.Node, number>();
    const onStack = new Set<ts.Node>();
    const stack: ts.Node[] = [];
    const frames: { node: ts.Node; next: number }[] = [];
    const enter = (node: ts.Node): void => {
      order.set(node, order.size);
      low.set(node, order.get(node)!);
      stack.push(node);
      onStack.add(node);
      frames.push({ node, next: 0 });
    };
    enter(root);
    while (frames.length > 0) {
      const frame = frames[frames.length - 1]!;
      const deps = stepOf(frame.node).deps;
      if (frame.next < deps.length) {
        const dep = deps[frame.next++]!;
        if (resolved.has(dep)) continue;
        if (!order.has(dep)) enter(dep);
        else if (onStack.has(dep)) low.set(frame.node, Math.min(low.get(frame.node)!, order.get(dep)!));
        continue;
      }
      frames.pop();
      const parent = frames[frames.length - 1];
      if (parent) low.set(parent.node, Math.min(low.get(parent.node)!, low.get(frame.node)!));
      if (low.get(frame.node) !== order.get(frame.node)) continue;
      const members: ts.Node[] = [];
      for (let member = stack.pop(); member !== undefined; member = stack.pop()) {
        onStack.delete(member);
        members.push(member);
        if (member === frame.node) break;
      }
      const sources = new Map<ts.Node, Kind>();
      for (const member of members) {
        for (const source of stepOf(member).sources) sources.set(source.node, source.kind);
        for (const dep of stepOf(member).deps) for (const [node, kind] of resolved.get(dep) ?? []) sources.set(node, kind);
      }
      for (const member of members) resolved.set(member, sources);
    }
    return resolved.get(root)!;
  };

  const enclosing = (node: ts.Node): string => {
    for (let current: ts.Node | undefined = node; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) return current.name.getText();
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && ts.isVariableDeclaration(current.parent) && ts.isIdentifier(current.parent.name)) return current.parent.name.text;
    }
    return "(module)";
  };

  const sinkValue = (node: ts.Node): ts.Expression | undefined => {
    if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
      const name = propertyName(node.name);
      const literal = node.parent;
      if (name === COMPUTED || sinkNames.has(name) || (ts.isObjectLiteralExpression(literal) && nestedSink(literal, name))) return ts.isPropertyAssignment(node) ? node.initializer : node.name;
    }
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken].includes(node.operatorToken.kind)) {
      const left = unwrap(node.left);
      if (ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left)) {
        const name = memberName(left);
        if (name === undefined ? ts.isElementAccessExpression(left) && !ts.isNumericLiteral(left.argumentExpression) : sinkNames.has(name)) return node.right;
      }
    }
    return undefined;
  };
  const rows = new Map<string, Map<ts.Node, Kind>>();
  const visitFile = (file: ts.SourceFile): void => {
    const visit = (node: ts.Node): void => {
      const value = sinkValue(node);
      for (const [source, kind] of value ? resolve(value) : []) {
        const path = relative(ROOT, (by === "sink" ? file : source.getSourceFile()).fileName).split(sep).join("/");
        const seen = rows.get(path) ?? new Map<ts.Node, Kind>();
        seen.set(source, kind);
        rows.set(path, seen);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  };
  return {
    sinks: [...sinkNames].sort(),
    visit: (fileNames) => {
      for (const fileName of fileNames) {
        const file = program.getSourceFile(fileName);
        if (!file || !producers.has(fileName)) throw new Error(`${fileName} is not a producer of this analysis`);
        visitFile(file);
      }
    },
    rows: () => new Map([...rows].map(([path, sources]) => [path, [...sources].map(([node, kind]) => `${enclosing(node)}: ${kind}: ${node.getText().replace(/\s+/g, " ").slice(0, 60)}`).sort()])),
  };
}

// Plant producers, compiled beside the real tree (so `typescript`, node's fs, the Finding type and the
// shared step resolve) but never written to disk. Rows are attributed to the plant whose finding field
// they reach. Each `leaks-*` plant must yield a row; each `clean-*` plant must yield none.
const PLANT_DIRECTORY = join(ROOT, "src", "scan", "__evidence_source_plants__");
// A first-party helper outside src/detectors and src/scan (475-R1-3).
const PLANT_HELPER = join(ROOT, "src", "__evidence_source_plant_helper__", "quote.ts");
const PLANT_HEADER = `import ts from "typescript";\nimport { readFileSync } from "node:fs";\nimport type { Finding, SourceSnippet } from "../../findings.js";\nimport { redactedSourceLine, redactedSourceText } from "../evidence-label.js";\nimport { quote } from "../../__evidence_source_plant_helper__/quote.js";\nexport type Row = { title: string; evidence: string; impact: string };\nexport type Used = [typeof readFileSync, Finding, SourceSnippet, typeof quote, typeof redactedSourceLine, typeof redactedSourceText];\n`;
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
  // The reviewers' evasion shapes (475-S1-3, 475-R1-3).
  "leaks-outside-helper": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: quote(n, sf) });`,
  "leaks-any-text": `export const f = (n: ts.Node) => ({ evidence: (n as any).text as string });`,
  "leaks-any-param": `export const f = (n: any, sf: ts.SourceFile) => ({ evidence: \`\${n.getText(sf)} \${n.text}\` });`,
  "leaks-element-text": `export const f = (n: ts.StringLiteral) => ({ evidence: n["text"] });`,
  "leaks-any-gettext": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: (n as any).getText(sf) as string });`,
  "leaks-unknown-cast": `export const f = (sf: ts.SourceFile) => ({ evidence: (sf as unknown as { text: string }).text });`,
  "leaks-bound-method": `export function f(n: ts.Node, sf: ts.SourceFile) { const g = n.getText.bind(n); return { evidence: g(sf) }; }`,
  "leaks-printer": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: ts.createPrinter().printNode(ts.EmitHint.Unspecified, n, sf) });`,
  "leaks-jsdoc": `export const f = (tag: ts.JSDocTag) => ({ evidence: ts.getTextOfJSDocComment(tag.comment) ?? "" });`,
  "leaks-file-read": `export const f = (path: string) => ({ evidence: readFileSync(path, "utf8").split("\\n")[0] ?? "" });`,
  "leaks-string-key": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ "evidence": n.getText(sf) });`,
  "leaks-computed-key": `export const f = (n: ts.Node, sf: ts.SourceFile) => Object.assign({}, { ["evi" + "dence"]: n.getText(sf) });`,
  "leaks-fix-field": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ fix: \`Replace \${n.getText(sf)}\` });`,
  "leaks-location-field": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ location: n.getText(sf) });`,
  "leaks-nested-snippet": `export const f = (sf: ts.SourceFile): SourceSnippet => ({ startLine: 1, highlight: 1, lines: sf.text.split("\\n") });`,
  "clean-shared-step": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: redactedSourceText(n, sf, 80), title: redactedSourceLine(sf, 0, 80), fix: redactedSourceText(n, sf, 40) });`,
  "clean-identifier": `export const f = (id: ts.Identifier, sf: ts.SourceFile) => ({ evidence: id.getText(sf), title: id.text });`,
  "clean-narrowed": `export function f(n: ts.CallExpression, sf: ts.SourceFile) { if (ts.isIdentifier(n.expression)) return { evidence: n.expression.getText(sf) }; return { evidence: "" }; }`,
  "clean-predicate": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: /auth/.test(n.getText(sf)) ? "reads auth" : "no auth", impact: \`\${n.getText(sf).length} characters\` });`,
};
const HELPER_SOURCE = `import ts from "typescript";\nexport const quote = (n: ts.Node, sf: ts.SourceFile): string => n.getText(sf);\n`;

function plantRows(order: "forward" | "reverse"): Map<string, string[]> {
  const names = Object.keys(PLANTS).sort();
  if (order === "reverse") names.reverse();
  const overlay = new Map(names.map((name) => [join(PLANT_DIRECTORY, `${name}.ts`), `${PLANT_HEADER}${PLANTS[name]}\n`]));
  const producers = [...overlay.keys()];
  overlay.set(PLANT_HELPER, HELPER_SOURCE);
  const { rows } = sourceTextRows(producers, overlay, "sink");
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


  // The tree is followed in parts, each its own test, so no one test carries the whole walk; they share
  // one program and the trail each part resolved.
  const PARTS = 4;
  const producers = producerFiles();
  let tree: Analysis | undefined;
  it.each(Array.from({ length: PARTS }, (_, part) => part))("follows the finding text of producer part %i", (part) => {
    tree ??= analyse(producers);
    tree.visit(producers.filter((_, index) => index % PARTS === part));
  });

  it("finds no source text in finding text outside the listed rows, and every listed row still", () => {
    expect(tree, "the parts above ran").toBeDefined();
    for (const field of SINK_FLOOR) expect(tree!.sinks, `sink ${field}`).toContain(field);
    const found = Object.fromEntries([...tree!.rows()].sort(([a], [b]) => a.localeCompare(b)));
    const listed = Object.fromEntries(Object.entries(NOT_YET_CONVERTED).map(([path, listedRows]) => [path, listedRows.map(([key]) => key).sort()]));
    expect(found).toEqual(listed);
  });

  it("gives every listed row a reason that is used", () => {
    const used = new Set(Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([, reason]) => reason)));
    expect([...used].sort()).toEqual(Object.keys(REASONS).sort());
  });
});

// Who converts each listed row: rows whose source is under src/scan are GitLab #2196, every other row is
// GitLab #2605. Each row is `<enclosing function>: <kind>: <the source expression>` and the reason it is
// still here. The `pattern` and `unread` rows came in when the check was widened (475-S1-3, 475-R1-3).
const REASONS = {
  name: "a string literal that names what the finding is about (a table, column, cookie, property, variable or test title); it needs a printing rule for names, such as redactedSourceText's `names` set",
  imports: "an import's module specifier or imported name; most reach finding text only as the module a finding names, and each needs the same rule for names or a reading that it never prints",
  text: "text read from the file outside the syntax tree (a source line, a stylesheet, a package manifest, a Python line, linter output over the file)",
  comment: "a comment's text (a stub or emoji comment is quoted whole)",
  keyParts: "an idempotency key's literal parts: GitLab #2063 read them as feeding only the internal signature and a fixed vocabulary; this check finds a path to the classification detail, so the reading needs a test either way",
  rethrow: "the match of RETHROW_CATCH_RE, which admits only `catch`, one identifier and fixed punctuation; converting it to the node's text through the shared step removes the row",
  pattern: "the text goes through redactSecrets (the shared credential patterns), which hides a recognised credential shape only; this check counts only the shared step as redaction",
  unread: "a file read, a token text or a parse result that reaches finding text by this check's reading; not yet read row by row to say whether the target's own words print",
} as const;
type Reason = keyof typeof REASONS;

const NOT_YET_CONVERTED: Record<string, [string, Reason][]> = {
  "src/clone-evidence.ts": [
    ["cloneEvidence: file.text: quote.text", "pattern"],
  ],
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
  "src/detectors/bundle-stats.ts": [
    ["parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\")", "unread"],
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
    ["shownTitleOf: node.text: arg.text", "name"],
    ["visit: node.text: arg.text", "name"],
  ],
  "src/diverged-clones.ts": [
    ["tokenize: getTokenText: scanner.getTokenText()", "unread"],
    ["tokenize: getTokenText: scanner.getTokenText()", "unread"],
  ],
  "src/fs-walk.ts": [
    ["readOpenedRegularFile: file.read: readFileSync(descriptor)", "unread"],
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
  "src/scan/dep-review-queue.ts": [
    ["constantPrefix: node.text: expr.head.text", "name"],
    ["constantPrefix: node.text: expr.text", "name"],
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
  "src/scan/manifest-osv.ts": [
    ["lockfileLessManifests: file.read: readFileSync(join(scanDir, entry.path))", "unread"],
  ],
  "src/scan/mechanical-phase-identity.ts": [
    ["findPhases: node.text: node.arguments[0]!.text", "unread"],
    ["inspectDynamic: node.text: argument.text", "unread"],
    ["runtimeSpecifiers: node.text: statement.moduleSpecifier.text", "imports"],
  ],
  "src/scan/migration-column-drift.ts": [
    ["visit: node.text: arg.text", "name"],
  ],
  "src/scan/mw-sole-authz.ts": [
    ["buildInputProblem: file.text: manifest.text", "text"],
    ["exportIn: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["importsOf: node.text: s.moduleSpecifier.text", "imports"],
    ["libraryAliasProblem: file.text: file.text", "text"],
    ["moduleProblem: node.text: s.moduleSpecifier.text", "imports"],
    ["packageImport: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["packageImport: node.text: s.moduleSpecifier.text", "imports"],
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
  "src/scan/prisma-app-perf.ts": [
    ["readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
  ],
  "src/scan/prisma-schema-perf.ts": [
    ["scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
  ],
  "src/scan/prisma-tenant-scope.ts": [
    ["accessChain: node.text: e.argumentExpression.text", "name"],
    ["summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["summarise: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/registry-integrity-capture.ts": [
    ["captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
  ],
  "src/scan/request-taint.ts": [
    ["accessChain: node.text: current.argumentExpression.text", "name"],
  ],
  "src/scan/rule-corpus-pairing.ts": [
    ["harveySemgrepRules: file.read: readFileSync(join(dir, file), \"utf8\")", "unread"],
  ],
  "src/scan/runtime-version.ts": [
    ["readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
  ],
  "src/scan/secret-rotation.ts": [
    ["envNameOf: node.text: e.argumentExpression.text", "name"],
  ],
  "src/scan/semgrep-evidence.ts": [
    ["textOf: file.read: readFileSync(file)", "unread"],
  ],
  "src/scan/service-role-literal.ts": [
    ["collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/ssrf-wrapper.ts": [
    ["detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/supabase-static.ts": [
    ["checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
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
  "src/source-inventory.ts": [
    ["readJsonc: ts.text: typescript().parseConfigFileTextToJson(path, text)", "unread"],
  ],
};
