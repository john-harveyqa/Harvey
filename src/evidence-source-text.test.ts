// GitLab #1959: a mechanical finding's text fields reach the client report, and no later step redacts
// them. A producer that quotes the scanned project's source there must print it through the one shared
// step in src/scan/evidence-label.ts (redactedSourceText, redactedSourceLine: identifiers, keywords and
// punctuation as written, every string, template part, regular expression and comment as the
// placeholder), or quote identifiers only.
//
// The check is discovery-backed. It builds one TypeScript program over every producer under src/detectors
// and src/scan (with every first-party module they import) and follows each value written to a finding
// text field back to where its text came from.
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
//   - `.text`/`["text"]` of such a node or value, looked at through casts (a source file's text included),
//     or a `text`/`getText` binding destructured from one (`const { text } = lit`, a destructured parameter);
//   - the `text` of a first-party `{ path, text }` input;
//   - a scanner's token text (a comment), a TypeScript printer, or a `typescript` function with Text in its
//     name;
//   - node's fs reads (`readFileSync`, `readFile`, `readSync`/`read` into a buffer, `createReadStream`) and a
//     child process's output (`execFileSync`, `execSync`, `spawnSync`, `exec`, `execFile`).
// It follows that text through locals and their assignments, `for … of`, destructuring of locals and
// parameters, template literals, string and array methods, callbacks, the returns of first-party functions
// (with every argument of the call, for a helper outside the producers), the arguments a producer
// function's parameters receive (every call site, without telling callers apart), object properties
// (every write to the same declared property), values pushed, added or set into a collection, and a
// function value called later. Since GitLab #2694 and #2698 a second, wider walk (STRICT, in the code) also
// follows what `new` builds from its arguments (`new Map(entries)`), a property destructured from a value
// whose type is declared outside first-party code (`const { stdout } = spawnSync(…)`), a parameter of a
// helper outside the producers that the trail reached through a property the helper wrote (src/sbom.ts's
// parsers): to the arguments of the calls the object came from where the code shows them, else to every
// call site; and a declared property that no first-party code writes, to the object it is read from: the
// property of an untyped object literal that object came from (one returned from a `.map` callback), or all
// of the text a call with no first-party receiver built it from (`(JSON.parse(text) as Lock).packages`). It
// does not carry a folder's text into the names a directory listing returns. A value whose type holds no
// text (a boolean, a number, a node) is not followed, so a `.test(text)` predicate is clean. A call to the
// shared step ends the trail; in the wide walk only, so does a call to a recognised structural strip
// (STRIP_STEPS, STRIP_FACTORIES: the print steps in src/sbom.ts), whatever value it carries: lockfileSourceForReport drops a URL's user name, password and
// query, keeps an http(s) URL's host and last path segment, a git URL's host and whole path, and a relative
// `file:`, `link:`, `portal:` or `workspace:` path or `github:` shorthand whole (up to 160 characters), with
// only the shared credential patterns run over what it keeps (GitLab #2672's rule for lockfile sources). What this reads as one path
// can be two values the code keeps apart, so a row can be a value that never prints (the row's reason then
// says so).
//
// KNOWN LIMITS (GitLab #2638, #2694, 510-R1-2). A shape the walk does not model gives no row, so these quote
// paths pass unseen: an object literal handed to a call outside first-party code
// (`JSON.stringify({ t: n.text })`), a class getter's return, a generator's `yield`, `Reflect.get(n, "text")`
// or an element read through a constant key (`n[k]` with `const k = "text"`), a quote placed in an object
// that is not a Finding field but that an exporter prints (a SARIF message, a data-map row), a value a
// first-party class's constructor stores (`this.t = t`, or a parameter property), a destructuring nested
// inside another on a child's output (`const { output: [, out] } = spawnSync(…)`), and a property written
// through a cast or `any` (`(box as any).body = t`) onto an object whose own type does not declare it. A
// helper's parameter reached through a property the helper wrote is followed one caller up: a caller that is
// itself a helper outside the producers and hands on its own parameter ends the trail. A declared property
// that some first-party code writes is followed through those writes only, not to the object it is read
// from, so an untyped literal that also builds it is not seen (GitLab #2788). A write lands on the
// declaration when the checker types it by that declaration: an object literal passed straight to a
// parameter of the type, put in an array or pushed there, returned as it, checked with `satisfies`, or a
// local annotated with it, and an assignment to such a value. A literal kept in an untyped local first, one
// handed to `Object.assign`, an unannotated `.map` callback's literal, a class field and a destructuring
// rename do not land there, so the property stays unwritten and is followed to the object it is read from.
// A new write that cuts listed rows is caught by WRITE-CUT (below), which names them; a write that cuts a
// trail no listed row takes is not. For a declared property nothing writes, text a call is given counts as all of the
// result only when the call has no first-party receiver; a first-party function or method
// (`parser.parse(text)`) is followed through its own returns instead, so a result it builds with code the walk
// does not follow is not seen. A function handed to a parameter and called through it is followed only when
// it is written inline at the call (an arrow or function expression); a named function or an arrow held in a
// const is not (510-R2-2). A row that names no entry point (a bare `[wider walk]` row) and is reached by several
// routes from the same read hides a leak brought back on any one of them, and so does a row whose entry point
// carries other text from the same read beside the leaking value. Measured for DEP-OSV-00 and SUP-SCOPE-00 after
// GitLab #2688's fix (merge request !509): their 4 rows entered through `parsed.components` (package names) and
// their 4 bare rows (reached through the package-lock `packages` keys gathered into workspaceSources and through
// at least one more route not identified) are still found, so a raw lockfile version put back can map onto them
// and pass; the seam test src/scan/osv-source-credentials.test.ts catches that, not this check. A pnpm version
// (GitLab #2712: a key version, or an entry's `version:` line) is caught by that seam test too since its fix, not by
// this check, which reads a registry key's version as text (`pnpmVersion` rows). The factory rule (STRIP_FACTORIES) reads only a local's initializer, so a
// `let` that first holds what reportVersions returned and is then reassigned ends a wider trail through its later
// value (the strict walk still sees it). lockfileVersionForReport and aliasRangeForReport, like the strip, are
// accepted for whatever value reaches them, and keep release-shaped text with any prerelease or build tail, short
// words, and plain-word ranges.
//
// The rows found today and not yet converted are listed in NOT_YET_CONVERTED with the reason each is
// there. A row names its sink (file and enclosing function) and its source, so a new producer that reaches
// an already-listed source through a shared reader is a new row (475-R2-1). The list is a ratchet: the
// test fails on a row it does not list (a new quote of source text) and on a listed row it no longer finds
// (shrink the list when a row is fixed). A source the narrower walk reaches is keyed as it always was, and the
// wider walk's rows are marked, so listing a wider row never hides a quote the narrower walk sees (510-R1-1).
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
// Structural strips the wide walk accepts as ending a trail, each pinned to src/sbom.ts, its declaring file, as the
// shared step is (510-R2-1): a same-named function anywhere else ends nothing. lockfileSourceForReport drops a URL's
// user name, password, query and any fragment that is not a commit hash or semver range; it keeps an http(s)
// URL's host and last path segment, a git URL's host and whole path, and a relative file:/link:/portal:/
// workspace: path or github: shorthand whole (up to 160 characters), with only the shared credential patterns
// run over what it keeps (GitLab #2672). It is accepted for whatever value reaches it. The strict walk does not
// honour it, so it stays main's walk.
const SBOM_FILE = join(ROOT, "src", "sbom.ts").split(sep).join("/");
const SUPPLY_CHAIN_FILE = join(ROOT, "src", "scan", "supply-chain.ts").split(sep).join("/");
// GitLab #2688 (merge request !509) moved the strip into src/sbom.ts and added the print steps built on it:
// lockfileVersionForReport (a lockfile version slot: a release version whole, else through the strip),
// aliasForReport and aliasRangeForReport (an `npm:` alias and its target range: a registry range whole, else
// through the strip). Each is pinned to src/sbom.ts.
const STRIP_STEPS = new Map([
  ["lockfileSourceForReport", SBOM_FILE],
  ["lockfileVersionForReport", SBOM_FILE],
  ["aliasForReport", SBOM_FILE],
  ["aliasRangeForReport", SBOM_FILE],
  // GitLab #2703: a lifecycle script is read as shell words and only credential values are masked, with every span the shared credential patterns hide in a statement masked as well.
  ["installScriptForReport", SUPPLY_CHAIN_FILE],
]);
// A strip a factory returns: reportVersions(copies) gives the function that prints each copy's version
// through lockfileVersionForReport, so a call of a local that holds what it returned ends the trail (wide walk only).
const STRIP_FACTORIES = new Map([["reportVersions", SBOM_FILE]]);
// Node types whose text is an identifier, keyword or number: quoting one prints no written text.
const IDENTIFIER_LIKE = new Set(["Identifier", "PrivateIdentifier", "JsxNamespacedName", "JsxTagNamePropertyAccess", "ThisExpression", "SuperExpression", "QualifiedName", "NumericLiteral", "BigIntLiteral", "TrueLiteral", "FalseLiteral", "NullLiteral", "KeywordTypeNode", "ThisTypeNode"]);
const TEXTLESS = ts.TypeFlags.BooleanLike | ts.TypeFlags.NumberLike | ts.TypeFlags.BigIntLike | ts.TypeFlags.Void | ts.TypeFlags.Undefined | ts.TypeFlags.Null | ts.TypeFlags.Never | ts.TypeFlags.ESSymbolLike;
const DIRECTORY_LISTING = new Set(["readdirSync", "readdir", "opendirSync", "opendir"]);
const COLLECTION_WRITE = /^(push|unshift|add|set|splice)$/;
const TEXT_METHOD = new Set(["getText", "getFullText"]);
const PRINTER_METHOD = new Set(["printNode", "printFile", "printList", "printBundle"]);
// node's fs read family and a child process's output: file or process text.
const FILE_READ = new Set(["readFileSync", "readFile", "readSync", "read", "createReadStream", "execFileSync", "execSync", "spawnSync", "exec", "execFile"]);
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
  /** The rows of these producer files when a declared property that has writes is also followed to the object
   * it is read from (WRITE-CUT, below); used only to explain a listed row the walk no longer finds. */
  receiverRows(fileNames: readonly string[]): Set<string>;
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
        // `readSync(fd, buffer)` / `read(fd, buffer, …)` write file text into the buffer.
        const buffer = (name === "readSync" || name === "read") && node.arguments[1] ? writtenName(node.arguments[1]) : undefined;
        if (buffer) add(writesByName, buffer.name, { target: buffer.at, value: node });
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
  //
  // A trail point is an expression with two more facts (GitLab #2694). `escaped`: the trail reached a
  // helper outside the producers through a property the helper wrote, not through a call to it, so no
  // call binds the helper's parameters and they are followed to every call site. `field`: only that
  // property of the expression's value is wanted, so an object literal it comes from gives that
  // property's value (an untyped literal returned from a `.map` callback and read back as a declared
  // type), and anything else is followed with the property still wanted (project, below).
  interface Key { readonly node: ts.Node; readonly escaped: boolean; readonly field: string | undefined; readonly strict: boolean; readonly receivers: boolean; readonly calls: string | undefined }
  interface Step { sources: Source[]; deps: Key[] }
  const NONE: Step = { sources: [], deps: [] };
  const interned = new Map<ts.Node, Map<string, Key>>();
  // Which walk the step being built belongs to (see STRICT, below); keys made while building it inherit it.
  let strictNow = false;
  // The receiver walk (WRITE-CUT, below): the wide walk that also follows a written declared property to the
  // object it is read from. Keys made while building one of its steps inherit it.
  let receiversNow = false;
  // The calls an escaped trail's object came from, when they can be read from the code (see boundCalls).
  let callsNow: string | undefined;
  const key = (node: ts.Node, escaped: boolean, field?: string): Key => {
    // Escape changes only how a helper's parameter is followed, so a node in a producer has one key.
    const helper = !strictNow && escaped && firstParty(node) && !producers.has(node.getSourceFile().fileName);
    const calls = helper ? callsNow : undefined;
    const receivers = receiversNow && !strictNow;
    const id = `${strictNow ? "s" : receivers ? "r" : "w"}${helper ? "e" : "p"}${field === undefined ? "" : `.${field}`}${calls === undefined ? "" : `@${calls}`}`;
    let byId = interned.get(node);
    if (!byId) {
      byId = new Map();
      interned.set(node, byId);
    }
    let found = byId.get(id);
    if (!found) {
      found = { node, escaped: helper, field, strict: strictNow, receivers, calls };
      byId.set(id, found);
    }
    return found;
  };
  const keys = (escaped: boolean, nodes: readonly ts.Node[]): Key[] => nodes.map((node) => key(node, escaped));
  const callbackReturns = (argument: ts.Expression): ts.Node[] => (ts.isArrowFunction(argument) || ts.isFunctionExpression(argument) ? returns(argument) : [argument]);

  const parameterDeps = (parameter: ts.ParameterDeclaration, escaped: boolean): Key[] => {
    const fn = parameter.parent;
    const out: Key[] = parameter.initializer ? [key(parameter.initializer, escaped)] : [];
    // A callback's argument comes from the receiver of the method it is passed to (`rows.map((r) => …)`).
    if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isCallExpression(fn.parent) && fn.parent.arguments.includes(fn)) {
      if (ts.isPropertyAccessExpression(fn.parent.expression)) out.push(key(fn.parent.expression.expression, escaped));
      return out;
    }
    // A first-party helper outside the producers is followed call by call instead (step, below), so
    // one caller's text does not reach every other caller of a shared helper; an escaped trail has no
    // call to follow, and goes to every call site.
    if (!escaped && !producers.has(parameter.getSourceFile().fileName)) return out;
    const declaration = (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isVariableDeclaration(fn.parent) ? fn.parent : fn;
    const position = fn.parameters.indexOf(parameter);
    const name = declaredName(declaration);
    // An escaped trail whose object came from known calls of this helper follows those calls only.
    const bound = escaped && callsNow !== undefined ? (boundCalls.get(callsNow) ?? []).filter((call) => calleeFunctions(call).includes(fn)) : [];
    for (const call of bound.length > 0 ? bound : name === undefined ? [] : callsTo(declaration, name)) {
      const argument = call.arguments[position];
      // Not escaped: a helper's caller that hands on its own parameter ends an escaped trail there
      // (KNOWN LIMITS), as a call to a helper always has.
      if (argument) out.push(key(argument, false));
    }
    return out;
  };

  // The first-party functions a call can run: a function, a variable holding one, or a variable holding a
  // choice of named functions (`const parse = lock ? parsePackageLock : parseYarnLock`).
  const calleeMemo = new Map<ts.CallExpression, ts.Node[]>();
  const calleeFunctions = (call: ts.CallExpression): ts.Node[] => {
    let found = calleeMemo.get(call);
    if (found) return found;
    const fromSymbol = (symbol: ts.Symbol | undefined, depth: number): ts.Node[] => (unalias(symbol)?.declarations ?? []).filter(firstParty).flatMap((d): ts.Node[] => {
      if (ts.isFunctionLike(d)) return [d];
      if (!ts.isVariableDeclaration(d) || !d.initializer || depth > 1) return [];
      const init = unwrap(d.initializer);
      if (ts.isFunctionLike(init)) return [init];
      const choices = ts.isConditionalExpression(init) ? [init.whenTrue, init.whenFalse] : [init];
      return choices.flatMap((choice) => (ts.isIdentifier(unwrap(choice)) ? fromSymbol(checker.getSymbolAtLocation(unwrap(choice)), depth + 1) : []));
    });
    const callee = call.expression;
    found = fromSymbol(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : callee), 0);
    calleeMemo.set(call, found);
    return found;
  };
  // The calls of helpers outside the producers that an object read at `receiver` came from, read from the
  // code through locals, `for … of`, a callback's receiver, a collection method's receiver and a property of
  // the result. Empty when any step is unclear (a local written again, a parameter of a producer): the
  // escaped trail then goes to every call site.
  const originMemo = new Map<ts.Node, ts.CallExpression[]>();
  const originCalls = (expression: ts.Node, depth: number): ts.CallExpression[] => {
    if (depth > 8) return [];
    let found = originMemo.get(expression);
    if (found) return found;
    found = [];
    const e = ts.isExpression(expression) ? unwrap(expression) : expression;
    if (ts.isCallExpression(e)) {
      if (calleeFunctions(e).some((fn) => !producers.has(fn.getSourceFile().fileName))) found = [e];
      else if (ts.isPropertyAccessExpression(e.expression)) found = originCalls(e.expression.expression, depth + 1);
    } else if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) found = originCalls(e.expression, depth + 1);
    else if (ts.isIdentifier(e)) {
      for (const d of unalias(checker.getSymbolAtLocation(e))?.declarations ?? []) {
        if (ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && writesTo(d, d.name.text).length > 0) return [];
        const holder = ts.isBindingElement(d) ? d.parent.parent : d;
        const from = ts.isVariableDeclaration(holder) ? (ts.isForOfStatement(holder.parent.parent) ? holder.parent.parent.expression : holder.initializer)
          : ts.isParameter(holder) && (ts.isArrowFunction(holder.parent) || ts.isFunctionExpression(holder.parent)) && ts.isCallExpression(holder.parent.parent) && ts.isPropertyAccessExpression(holder.parent.parent.expression) ? holder.parent.parent.expression.expression
          : undefined;
        if (!from) return [];
        found = [...found, ...originCalls(from, depth + 1)];
      }
    }
    originMemo.set(expression, found);
    return found;
  };
  const boundCalls = new Map<string, ts.CallExpression[]>();
  const callsFor = (receiver: ts.Node | undefined): string | undefined => {
    const calls = receiver ? [...new Set(originCalls(receiver, 0))] : [];
    if (calls.length === 0) return undefined;
    const id = calls.map(nodeId).sort((a, b) => a - b).join(",");
    boundCalls.set(id, calls);
    return id;
  };

  // Every write to a declared property, wherever it is: a write inside a helper is reached without a
  // call that binds the helper, so it is escaped, bound to the calls the object read at `receiver` came from.
  const propertyDeps = (declaration: ts.Declaration, receiver?: ts.Node): Key[] => {
    if (!firstParty(declaration)) return [];
    const out: ts.Node[] = [];
    if (ts.isPropertyAssignment(declaration)) out.push(declaration.initializer);
    if (ts.isShorthandPropertyAssignment(declaration)) out.push(declaration.name);
    if (ts.isPropertyDeclaration(declaration) && declaration.initializer) out.push(declaration.initializer);
    const name = declaredName(declaration);
    if (name !== undefined) out.push(...writesTo(declaration, name));
    const outer = callsNow;
    callsNow = callsFor(receiver);
    const made = keys(true, out);
    callsNow = outer;
    return made;
  };

  // The writes to a property declared in first-party code, and whether one such declaration has none. A
  // declared property that nothing writes gets its value from the object it is read from: an untyped
  // literal built that object, or the declaration is only a cast of parsed text (GitLab #2694). The receiver
  // walk reads every first-party declared property as unwritten too (WRITE-CUT, below).
  const declaredWrites = (declarations: readonly ts.Declaration[], receiver?: ts.Node): { deps: Key[]; unwritten: boolean } => {
    const deps: Key[] = [];
    let unwritten = false;
    for (const declaration of declarations.filter(firstParty)) {
      const writes = propertyDeps(declaration, receiver);
      if (writes.length === 0 || receiversNow) unwritten = true;
      deps.push(...writes);
    }
    return { deps, unwritten: unwritten && !strictNow };
  };

  const declarationDeps = (declaration: ts.Declaration, escaped: boolean): Key[] => {
    if (ts.isVariableDeclaration(declaration)) {
      const out: ts.Node[] = declaration.initializer ? [declaration.initializer] : [];
      if (ts.isForOfStatement(declaration.parent.parent)) out.push(declaration.parent.parent.expression);
      if (ts.isIdentifier(declaration.name)) out.push(...writesTo(declaration, declaration.name.text));
      return keys(escaped, out);
    }
    if (ts.isBindingElement(declaration)) {
      const pattern = declaration.parent;
      const holder = pattern.parent;
      const out: Key[] = declaration.initializer ? [key(declaration.initializer, escaped)] : [];
      if (ts.isVariableDeclaration(holder) && ts.isForOfStatement(holder.parent.parent)) out.push(key(holder.parent.parent.expression, escaped));
      if (ts.isArrayBindingPattern(pattern)) {
        if (ts.isVariableDeclaration(holder) && holder.initializer) out.push(key(holder.initializer, escaped));
        if (ts.isParameter(holder)) out.push(...parameterDeps(holder, escaped));
        return out;
      }
      const name = declaration.propertyName && ts.isIdentifier(declaration.propertyName) ? declaration.propertyName.text : ts.isIdentifier(declaration.name) ? declaration.name.text : undefined;
      const property = name === undefined ? undefined : checker.getTypeAtLocation(pattern).getProperty(name);
      const written = declaredWrites(property?.declarations ?? [], ts.isVariableDeclaration(holder) ? (ts.isForOfStatement(holder.parent.parent) ? holder.parent.parent.expression : holder.initializer) : undefined);
      out.push(...written.deps);
      // As a read of `holder.name` is (step, below): a property declared outside first-party code
      // (`const { stdout } = spawnSync(…)`) is the destructured value's, and an unwritten declared property
      // is read from it.
      const outside = !strictNow && !(property?.declarations ?? []).some(firstParty);
      if (name !== undefined && (written.unwritten || outside)) {
        const field = outside ? undefined : name;
        if (ts.isVariableDeclaration(holder) && holder.initializer) out.push(key(holder.initializer, escaped, field));
        if (ts.isParameter(holder)) for (const dep of parameterDeps(holder, escaped)) out.push(key(dep.node, dep.escaped, field));
      }
      return out;
    }
    if (ts.isParameter(declaration)) return parameterDeps(declaration, escaped);
    if (ts.isPropertyAssignment(declaration) || ts.isPropertySignature(declaration) || ts.isPropertyDeclaration(declaration) || ts.isShorthandPropertyAssignment(declaration)) return propertyDeps(declaration);
    return [];
  };

  const step = (node: ts.Node, escaped: boolean): Step => {
    const from = (...deps: ts.Node[]): Step => ({ sources: [], deps: keys(escaped, deps) });
    if (!ts.isExpression(node) || ts.isLiteralExpression(node) || ts.isObjectLiteralExpression(node) || ts.isFunctionLike(node)) return NONE;
    if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword || node.kind === ts.SyntaxKind.NullKeyword) return NONE;
    // A text method taken as a value (`n.getText.bind(n)`) is source text however it is called later.
    const member = memberName(node);
    if (member !== undefined && TEXT_METHOD.has(member) && !(ts.isCallExpression(node.parent) && node.parent.expression === node)) {
      if (textReceiver((node as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression)) return { sources: [{ node, kind: member as Kind }], deps: [] };
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const read = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : callee));
      if (read && FILE_READ.has(read.name) && declaredIn(read, (f) => f.includes("/@types/node/"))) return { sources: [{ node, kind: "file.read" }], deps: [] };
      // A directory listing names what is on disk, not its argument: the wide walk does not carry the folder's
      // text into every entry name (the strict walk keeps the old reading).
      if (!strictNow && read && DIRECTORY_LISTING.has(read.name) && declaredIn(read, (f) => f.includes("/@types/node/"))) return NONE;
    }
    if (textless(checker.getTypeAtLocation(node))) return NONE;
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) || ts.isAwaitExpression(node) || ts.isTypeAssertionExpression(node) || ts.isSpreadElement(node)) return from(node.expression);
    if (ts.isTemplateExpression(node)) return from(...node.templateSpans.map((span) => span.expression));
    if (ts.isTaggedTemplateExpression(node)) return from(node.template);
    if (ts.isBinaryExpression(node)) return from(node.left, node.right);
    if (ts.isConditionalExpression(node)) return from(node.whenTrue, node.whenFalse);
    if (ts.isArrayLiteralExpression(node)) return from(...node.elements);
    // What `new Map(entries)`, `new Set(values)` or `new URL(text)` builds holds what it was given (GitLab #2698).
    if (ts.isNewExpression(node) && !strictNow) return from(...(node.arguments ?? []).flatMap(callbackReturns));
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
      // In the wide walk only, the recognised strip, declared in its own file, ends the trail (510-S1-1, 510-R2-1).
      const strip = symbol ? STRIP_STEPS.get(symbol.name) : undefined;
      if (!strictNow && symbol && strip !== undefined && declaredIn(symbol, (f) => f === strip)) return NONE;
      if (!strictNow && ts.isIdentifier(callee)) {
        for (const held of symbol?.declarations ?? []) {
          const made = ts.isVariableDeclaration(held) && held.initializer ? unwrap(held.initializer) : undefined;
          if (!made || !ts.isCallExpression(made)) continue;
          const maker = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(made.expression) ? made.expression.name : made.expression));
          const factory = maker ? STRIP_FACTORIES.get(maker.name) : undefined;
          if (maker && factory !== undefined && declaredIn(maker, (f) => f === factory)) return NONE;
        }
      }
      if (symbol && /text/i.test(symbol.name) && declaredIn(symbol, (f) => f.includes("/typescript/lib/"))) return { sources: [{ node, kind: "ts.text" }], deps: [] };
      const local = (symbol?.declarations ?? []).filter((d) => firstParty(d) && (ts.isFunctionLike(d) || (ts.isVariableDeclaration(d) && d.initializer !== undefined && ts.isFunctionLike(d.initializer))));
      if (local.length > 0) {
        // The callee's returns, bound by this call: the arguments it is given here are followed below.
        const deps = keys(false, local.flatMap((d) => returns((ts.isVariableDeclaration(d) ? d.initializer : d) as ts.SignatureDeclaration)));
        // A helper outside the producers may return any argument it is given at this call.
        if (local.some((d) => !producers.has(d.getSourceFile().fileName))) deps.push(...keys(escaped, node.arguments.flatMap(callbackReturns)));
        return { sources: [], deps };
      }
      const called = from(callee, ...(ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee) ? [callee.expression] : []), ...node.arguments.flatMap(callbackReturns));
      // A function a parameter holds (`readText(lockfile)`): the wide walk follows the returns of each function
      // a caller passes there (510-S1-1, the reader readCuratedSourceGaps is handed).
      if (!strictNow && ts.isIdentifier(callee)) {
        for (const parameter of (symbol?.declarations ?? []).filter((d): d is ts.ParameterDeclaration => ts.isParameter(d) && firstParty(d))) {
          for (const passed of parameterDeps(parameter, escaped)) if (ts.isArrowFunction(passed.node) || ts.isFunctionExpression(passed.node)) called.deps.push(...keys(false, returns(passed.node)));
        }
      }
      return called;
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      if (member === "text") {
        const kind = textReceiver(node.expression);
        if (kind) return { sources: [{ node, kind: kind === "source-file" ? "sourceFile.text" : kind === "opaque" ? "any.text" : "node.text" }], deps: [] };
      }
      const declarations = member !== undefined ? (checker.getSymbolAtLocation(ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression)?.declarations ?? []) : [];
      if (member !== undefined && declarations.some(firstParty)) {
        if (member === "text" && checker.getNonNullableType(checker.getTypeAtLocation(node.expression)).getProperty("path") !== undefined) return { sources: [{ node, kind: "file.text" }], deps: [] };
        // Every write to the declared property, and the property of the value actually read: an untyped
        // literal it came from, or a parse result whose declared shape is only a cast (GitLab #2694).
        const written = declaredWrites(declarations, node.expression);
        return { sources: [], deps: written.unwritten ? [...written.deps, key(node.expression, escaped, member)] : written.deps };
      }
      return from(node.expression);
    }
    if (ts.isIdentifier(node)) {
      // `const { text } = lit` and `({ text }: ts.StringLiteral) => …` read the node's own text (475-S2-1).
      const declarations = unalias(checker.getSymbolAtLocation(node))?.declarations ?? [];
      const destructured = declarations.filter((d): d is ts.BindingElement => ts.isBindingElement(d) && ts.isObjectBindingPattern(d.parent));
      for (const element of destructured) {
        const name = element.propertyName ? propertyName(element.propertyName) : ts.isIdentifier(element.name) ? element.name.text : undefined;
        if (name !== "text" && !(name !== undefined && TEXT_METHOD.has(name))) continue;
        const holder = checker.getNonNullableType(checker.getTypeAtLocation(element.parent));
        if (opaque(holder) || (isNode(holder) && !identifierLike(holder))) return { sources: [{ node: element, kind: name === "text" ? "node.text" : (name as Kind) }], deps: [] };
      }
      if (ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node) {
        return { sources: [], deps: (checker.getShorthandAssignmentValueSymbol(node.parent)?.declarations ?? []).filter(firstParty).flatMap((d) => declarationDeps(d, escaped)) };
      }
      return { sources: [], deps: (unalias(checker.getSymbolAtLocation(node))?.declarations ?? []).filter(firstParty).flatMap((d) => declarationDeps(d, escaped)) };
    }
    return NONE;
  };

  const allText = (node: ts.Node): boolean => {
    const type = checker.getTypeAtLocation(node);
    return (type.isUnion() ? type.types : [type]).every((part) => (part.flags & ts.TypeFlags.StringLike) !== 0);
  };
  // One property of a value: an object literal gives that property (and what it spreads); anything else
  // gives the trail of its whole value with the property still wanted. Text has no property, except
  // that what a call outside first-party code builds from text it is given is all of that text
  // (`JSON.parse(text).packages`); the function called is not where the value comes from.
  const project = (point: Key, field: string): Step => {
    const node = point.node;
    if (ts.isObjectLiteralExpression(node)) {
      const deps: Key[] = [];
      for (const property of node.properties) {
        if (ts.isSpreadAssignment(property)) deps.push(key(property.expression, point.escaped, field));
        else if ((ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) && [field, COMPUTED].includes(propertyName(property.name))) deps.push(key(ts.isPropertyAssignment(property) ? property.initializer : property.name, point.escaped));
      }
      return { sources: [], deps };
    }
    if (allText(node)) return NONE;
    const whole = stepOf(key(node, point.escaped));
    const call = ts.isCallExpression(node) ? node : undefined;
    // A method of a first-party value (`groups.get(key)`) returns something it holds; a free function or a
    // global's (`JSON.parse`, `parseYaml`) builds its result from its arguments.
    const receiver = call && (ts.isPropertyAccessExpression(call.expression) || ts.isElementAccessExpression(call.expression)) ? call.expression.expression : undefined;
    const builds = call !== undefined && whole.deps.some((dep) => dep.node === call.expression) && !(receiver && (unalias(checker.getSymbolAtLocation(receiver))?.declarations ?? []).some(firstParty));
    const deps = whole.deps.flatMap((dep): Key[] => {
      // A trail point that already wants a property (`a.b` read for `.c`) keeps its own: the whole of `a.b`.
      if (dep.field !== undefined) return [dep];
      if (call && dep.node === call.expression) return [];
      if (allText(dep.node)) return builds ? [dep] : [];
      return [key(dep.node, dep.escaped, field)];
    });
    return { sources: whole.sources, deps };
  };

  // Iterative Tarjan over the lazily built step graph: each component's sources are its members' own
  // sources and those of every component it reaches, shared by all its members.
  //
  // STRICT (510-R1-1, 510-S1-1). Each sink is followed twice in the one program: by the strict walk, the
  // rules this check had before GitLab #2694 and #2698 (no `new`, no escaped helper, no unwritten declared
  // property, no destructuring of a value typed outside first-party code, no recognised strip: main's walk
  // exactly, 510-R2-1), and by the wide walk, every rule. A source the strict walk reaches keeps its row as
  // before (sink function and source), so a leak the narrower check saw fails here exactly as it did there:
  // the wider walk's joins leave it a row of its own, never an already-listed one. A source only the wide walk reaches
  // is a row marked `[wider walk]`, naming, where the trail went through an escaped helper, the producer
  // expression nearest the sink that it entered that helper by (`copy.source`, `app.path`), so a raw value
  // put where a strip was, or a new path into the same helper, is a new row.
  interface Hit { source: ts.Node; kind: Kind; entry: ts.Node | undefined }
  const nodeIds = new Map<ts.Node, number>();
  const nodeId = (node: ts.Node | undefined): number => {
    if (!node) return -1;
    let id = nodeIds.get(node);
    if (id === undefined) {
      id = nodeIds.size;
      nodeIds.set(node, id);
    }
    return id;
  };
  const steps = new Map<Key, Step>();
  const stepOf = (point: Key): Step => {
    let found = steps.get(point);
    if (!found) {
      const outer = [strictNow, receiversNow, callsNow] as const;
      strictNow = point.strict;
      receiversNow = point.receivers;
      callsNow = point.calls;
      found = point.field === undefined ? step(point.node, point.escaped) : project(point, point.field);
      [strictNow, receiversNow, callsNow] = outer;
      steps.set(point, found);
    }
    return found;
  };
  const resolved = new Map<Key, Map<string, Hit>>();
  const resolve = (root: Key): Map<string, Hit> => {
    const done = resolved.get(root);
    if (done) return done;
    const order = new Map<Key, number>();
    const low = new Map<Key, number>();
    const onStack = new Set<Key>();
    const stack: Key[] = [];
    const frames: { node: Key; next: number }[] = [];
    const enter = (node: Key): void => {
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
      const members: Key[] = [];
      for (let member = stack.pop(); member !== undefined; member = stack.pop()) {
        onStack.delete(member);
        members.push(member);
        if (member === frame.node) break;
      }
      const sources = new Map<string, Hit>();
      const add = (hit: Hit): void => {
        sources.set(`${nodeId(hit.source)}:${nodeId(hit.entry)}`, hit);
      };
      for (const member of members) {
        for (const source of stepOf(member).sources) add({ source: source.node, kind: source.kind, entry: undefined });
        for (const dep of stepOf(member).deps) {
          // The producer expression nearest the sink that entered an escaped helper.
          const entering = !member.escaped && dep.escaped;
          for (const hit of resolved.get(dep)?.values() ?? []) add(entering ? { ...hit, entry: member.node } : hit);
        }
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
  // A row names the sink (its file and enclosing function) and the source it reaches (475-R2-1): a new
  // producer that reaches an already-listed source through a shared reader is a new row.
  const rows = new Map<string, Set<string>>();
  const keyIn = (strict: boolean, node: ts.Node, receivers = false): Key => {
    const outer = [strictNow, receiversNow] as const;
    strictNow = strict;
    receiversNow = receivers;
    const made = key(node, false);
    [strictNow, receiversNow] = outer;
    return made;
  };
  const quoted = (node: ts.Node): string => node.getText().replace(/\s+/g, " ").slice(0, 60);
  const repoPath = (file: ts.SourceFile): string => relative(ROOT, file.fileName).split(sep).join("/");
  const visitFile = (file: ts.SourceFile, receivers: boolean, into: Map<string, Set<string>>): void => {
    const visit = (node: ts.Node): void => {
      const value = sinkValue(node);
      const strict = value ? [...resolve(keyIn(true, value)).values()] : [];
      const reachedStrictly = new Set(strict.map((hit) => hit.source));
      const wide = value ? [...resolve(keyIn(false, value, receivers)).values()].filter((hit) => !reachedStrictly.has(hit.source)) : [];
      for (const { source, kind, entry } of [...strict, ...wide]) {
        const path = repoPath(by === "sink" ? file : source.getSourceFile());
        const marker = reachedStrictly.has(source) ? "" : ` [wider walk${entry ? ` via ${repoPath(entry.getSourceFile())}#${enclosing(entry)}: ${quoted(entry)}` : ""}]`;
        const row = `${repoPath(file)}#${enclosing(node)} <- ${enclosing(source)}: ${kind}: ${quoted(source)}${marker}`;
        const seen = into.get(path) ?? new Set<string>();
        seen.add(row);
        into.set(path, seen);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  };
  const producerFile = (fileName: string): ts.SourceFile => {
    const file = program.getSourceFile(fileName);
    if (!file || !producers.has(fileName)) throw new Error(`${fileName} is not a producer of this analysis`);
    return file;
  };
  return {
    sinks: [...sinkNames].sort(),
    visit: (fileNames) => {
      for (const fileName of fileNames) visitFile(producerFile(fileName), false, rows);
    },
    rows: () => new Map([...rows].map(([path, keys]) => [path, [...keys].sort()])),
    receiverRows: (fileNames) => {
      const found = new Map<string, Set<string>>();
      for (const fileName of fileNames) visitFile(producerFile(fileName), true, found);
      return new Set([...found.values()].flatMap((keys) => [...keys]));
    },
  };
}

// Plant producers, compiled beside the real tree (so `typescript`, node's fs, the Finding type and the
// shared step resolve) but never written to disk. Rows are attributed to the plant whose finding field
// they reach. Each `leaks-*` plant must yield a row; each `clean-*` plant must yield none.
const PLANT_DIRECTORY = join(ROOT, "src", "scan", "__evidence_source_plants__");
// A first-party helper outside src/detectors and src/scan (475-R1-3).
const PLANT_HELPER = join(ROOT, "src", "__evidence_source_plant_helper__", "quote.ts");
const PLANT_HEADER = `import ts from "typescript";\nimport { createReadStream, openSync, readFileSync, readSync } from "node:fs";\nimport { execFileSync, spawnSync } from "node:child_process";\nimport type { Finding, SourceSnippet } from "../../findings.js";\nimport { readRegularFileText } from "../../fs-walk.js";\nimport { redactedSourceLine, redactedSourceText } from "../evidence-label.js";\nimport { fill, parseLock, quote, wrap, type Box } from "../../__evidence_source_plant_helper__/quote.js";\nexport type Row = { title: string; evidence: string; impact: string };\nexport type Used = [typeof readFileSync, typeof createReadStream, typeof openSync, typeof readSync, typeof execFileSync, typeof spawnSync, typeof readRegularFileText, Finding, SourceSnippet, typeof quote, typeof fill, typeof parseLock, typeof wrap, Box, typeof redactedSourceLine, typeof redactedSourceText];\n`;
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
  // Round 2 (475-R2-1, 475-S2-1): a shared first-party reader, destructured node text, and the rest of the
  // fs read family and child output.
  "leaks-shared-reader": `export const f = (path: string) => ({ evidence: readRegularFileText(path).split("\\n")[2] ?? "" });`,
  "leaks-destructured-local": `export function f(lit: ts.StringLiteral) { const { text } = lit; return { evidence: text }; }`,
  "leaks-destructured-param": `export const f = ({ text }: ts.StringLiteral) => ({ evidence: text });`,
  "leaks-read-sync": `export function f(path: string) { const fd = openSync(path, "r"); const buffer = Buffer.alloc(64); readSync(fd, buffer); return { evidence: buffer.toString("utf8") }; }`,
  "leaks-read-stream": `export function f(path: string, out: Row[]) { createReadStream(path).on("data", (chunk) => { out.push({ title: "", impact: "", evidence: String(chunk) }); }); }`,
  "leaks-child-output": `export const f = (path: string) => ({ evidence: execFileSync("cat", [path]).toString() });`,
  "leaks-spawn-output": `export const f = (path: string) => ({ evidence: String(spawnSync("cat", [path]).stdout) });`,
  // GitLab #2694: an untyped object literal returned from a `.map` callback and read back through a declared
  // property (shape a); a property that a helper outside src/detectors and src/scan writes from its parameter
  // (shape b); and the parse result such a helper reads a declared property of (src/sbom.ts's lockfile parsers).
  "leaks-untyped-literal": `interface G { source: string }\nfunction gaps(n: ts.Node, sf: ts.SourceFile): G[] { const found = [n].map((x) => ({ source: x.getText(sf) })); return found; }\nexport const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: gaps(n, sf).map((g) => g.source).join(", ") });`,
  "leaks-helper-property": `export function f(n: ts.Node, sf: ts.SourceFile) { const b: Box = { body: "" }; fill(b, n.getText(sf)); return { evidence: b.body }; }`,
  "leaks-helper-parse": `export const f = (path: string) => ({ evidence: parseLock(readFileSync(path, "utf8")).copies.map((c) => c.source ?? "").join(", ") });`,
  // A property destructured from a value whose type is declared outside first-party code (found en route).
  "leaks-destructured-child": `export function f(path: string) { const { stdout } = spawnSync("cat", [path], { encoding: "utf8" }); return { evidence: stdout }; }`,
  // GitLab #2698: a lockfile read kept in `new Map(...)`, parsed, and carried through an identity helper, a property,
  // a receipt's reason and an assessment's reason to finding text (DEP-OSV-00's shape in src/scan/dependencies.ts).
  "leaks-lockfile-map": `interface Input { unresolved?: string[] }\ninterface Assessment { reason: string }\nfunction record(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }\nconst identity = (name: string, version: string): string => \`npm:\${name}@\${version}\`;\nfunction inventory(paths: string[]): Input[] { const textByPath = new Map(paths.map((p) => [p, readFileSync(p, "utf8")])); return paths.map((p) => { const unresolved: string[] = []; const raw: unknown = JSON.parse(textByPath.get(p)!); if (record(raw) && record(raw.packages)) for (const [, meta] of Object.entries(raw.packages)) if (record(meta) && typeof meta.version === "string") unresolved.push(identity("pkg", meta.version)); return { unresolved: [...new Set(unresolved)].sort() }; }); }\nfunction assess(inputs: Input[]): Assessment { const receipts = inputs.map((input) => { const receipt: { reason?: string } = {}; receipt.reason = \`unresolved: \${(input.unresolved ?? []).join(", ")}\`; return receipt; }); return { reason: receipts.map((r) => r.reason ?? "").join(" ") }; }\nexport const f = (paths: string[]) => ({ evidence: assess(inventory(paths)).reason });`,
  "clean-shared-step": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: redactedSourceText(n, sf, 80), title: redactedSourceLine(sf, 0, 80), fix: redactedSourceText(n, sf, 40) });`,
  "clean-identifier": `export const f = (id: ts.Identifier, sf: ts.SourceFile) => ({ evidence: id.getText(sf), title: id.text });`,
  "clean-narrowed": `export function f(n: ts.CallExpression, sf: ts.SourceFile) { if (ts.isIdentifier(n.expression)) return { evidence: n.expression.getText(sf) }; return { evidence: "" }; }`,
  // !510 round 1: a reader handed in as a function parameter (readCuratedSourceGaps' readText), and a helper
  // whose written property is read from one call of it: only that call's argument is followed, not another
  // caller's file text (leaks-helper-property is the shape with no call to bind).
  "leaks-param-function": `function g(read: (p: string) => string, p: string) { return { evidence: read(p) }; }\nexport const f = (path: string) => g((x) => readFileSync(x, "utf8"), path);`,
  "clean-bound-escape": `export const feed = (path: string) => wrap(readFileSync(path, "utf8"));\nexport const f = () => ({ evidence: wrap("fixed").held });`,
  // The recognised strip ends a trail only the wide walk sees (an untyped literal read back as a declared type);
  // the strict walk is main's and reports a read through it; a same-named function elsewhere ends nothing (510-R2-1).
  "clean-strip": `import { lockfileSourceForReport } from "../../sbom.js";\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: lockfileSourceForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-strip-strict": `import { lockfileSourceForReport } from "../../sbom.js";\nexport const f = (path: string) => ({ evidence: lockfileSourceForReport("file:" + readFileSync(path, "utf8")) });`,
  // !509's print steps (lockfileVersionForReport is not exported, so it has a look-alike plant only; its own
  // effect shows on the tree).
  "clean-aliasForReport": `import { aliasForReport } from "../../sbom.js";\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: aliasForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-aliasForReport-lookalike": `function aliasForReport(s: string): string { return s; }\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: aliasForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "clean-aliasRangeForReport": `import { aliasRangeForReport } from "../../sbom.js";\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: aliasRangeForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-aliasRangeForReport-lookalike": `function aliasRangeForReport(s: string): string { return s; }\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: aliasRangeForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-lockfileVersionForReport-lookalike": `function lockfileVersionForReport(s: string): string { return s; }\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: lockfileVersionForReport(readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "clean-reportVersions": `import { reportVersions } from "../../sbom.js";\nconst printed = reportVersions([]);\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: printed("pkg", readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-reportVersions-lookalike": `function reportVersions(c: unknown[]): (n: string, r: string) => string { return (n, r) => n + "@" + r + String(c.length); }\nconst printed = reportVersions([]);\ninterface G { source: string }\nfunction gaps(path: string): G[] { const found = [path].map((p) => ({ source: printed("pkg", readFileSync(p, "utf8")) })); return found; }\nexport const f = (path: string) => ({ evidence: gaps(path).map((g) => g.source).join(", ") });`,
  "leaks-strip-lookalike": `function lockfileSourceForReport(s: string): string { return s; }\nexport const f = (path: string) => ({ evidence: lockfileSourceForReport(readFileSync(path, "utf8")) });`,
  "clean-predicate": `export const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: /auth/.test(n.getText(sf)) ? "reads auth" : "no auth", impact: \`\${n.getText(sf).length} characters\` });`,
};
const HELPER_SOURCE = `import ts from "typescript";\nexport const quote = (n: ts.Node, sf: ts.SourceFile): string => n.getText(sf);\nexport interface Box { body: string }\nexport function fill(box: Box, t: string): void { box.body = t; }\nexport interface Parsed { copies: { source?: string }[] }\nexport interface Bag { held: string }\nexport function wrap(t: string): Bag { const b: Bag = { held: "" }; b.held = t; return b; }\nexport function parseLock(text: string): Parsed { const lock = JSON.parse(text) as { packages?: Record<string, { resolved?: string }> }; const copies: { source?: string }[] = []; for (const [, meta] of Object.entries(lock.packages ?? {})) copies.push({ source: meta.resolved }); return { copies }; }\n`;

// WRITE-CUT (GitLab #2788). A declared property that some first-party code writes is followed through those
// writes only (KNOWN LIMITS), so one new write of it, in any spelling that lands on the declaration (an object
// literal passed straight to a parameter of that type, put in an array or pushed there, returned as that type,
// checked with `satisfies`, a local annotated with it, an assignment to such a local), ends at that write every
// trail that reached the property through the object it is read from. Listed rows then vanish though no read
// was removed. A listed row the walk no longer finds is therefore looked for again by the receiver walk, the wide
// walk with every written declared property also followed to the object it is read from; a row it still finds,
// key for key, is cut by a write, and the check fails naming it. That walk is not the check's reading because it
// reaches 8366 rows on the tree that the list does not hold (measured 2026-12-10): it is run only when a listed
// row is missing. It joins more of the trail into one component than the walk does, so it gives 92 of today's
// listed rows a different entry point; a row like those that a write cuts is reported as missing, not as cut.
function cutByWrite(analysis: Analysis, fileNames: readonly string[], missing: readonly string[]): string[] {
  if (missing.length === 0) return [];
  const reached = analysis.receiverRows(fileNames);
  return missing.filter((row) => reached.has(row));
}
const WRITE_CUT_MESSAGE = "these listed rows are still reached when a written property is followed to the object it is read from, so a write, not a removed read, ended their trail (WRITE-CUT, GitLab #2788): do not remove them from NOT_YET_CONVERTED. Find the new write of a property on their trail (an object literal typed as that property's declared type, a `satisfies`, a typed local or an assignment) and build the value so the property keeps no new write, for example in an untyped local first";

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
    const foundRows = new Set(Object.values(found).flat());
    const missing = Object.values(listed).flat().filter((row) => !foundRows.has(row));
    expect(cutByWrite(tree!, producers, missing), WRITE_CUT_MESSAGE).toEqual([]);
    expect(found).toEqual(listed);
  });

  // GitLab #2788: pull request 29 handed workspaceNextDeclarations a spread-and-override literal
  // (`[{ ...own, label: manifest }]`). Typed by the parameter, it wrote that parameter's `label`, so the walk
  // followed `manifest.label` through that write only, and every listed row that had reached the parameter's
  // callers' manifests vanished, with no read removed. Planted beside the real tree, the shape must make the
  // guard name those rows as cut by a write.
  it("names the listed rows a new write cuts, not a removed read, for pull request 29's literal (GitLab #2788)", () => {
    const file = join(ROOT, "src", "scan", "dependencies.ts");
    const text = ts.sys.readFile(file);
    if (text === undefined) throw new Error(`${file} was not read`);
    expect(text, "workspaceNextDeclarations still takes manifests typed by its own parameter").toContain("export function workspaceNextDeclarations(manifests: readonly { label: string;");
    const planted = `${text}\nexport function plantedNext(manifests: readonly { label: string }[], manifest: string): string | undefined { const own = manifests[0]; return own ? workspaceNextDeclarations([{ ...own, label: manifest }])[0]?.specifier : undefined; }\n`;
    const sinkFiles = [file, join(ROOT, "src", "scan", "supply-chain.ts")];
    const sinkPaths = sinkFiles.map((sinkFile) => `${relative(ROOT, sinkFile).split(sep).join("/")}#`);
    const listed = Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([row]) => row)).filter((row) => sinkPaths.some((path) => row.startsWith(path))).sort();
    // The sinks that read the manifests' labels only through workspaceNextDeclarations' parameter (14 rows when
    // the issue was filed); checkInstallScripts reaches the same manifests through their scripts as well.
    const cutSinks = ["dependencies.ts#checkKnownDependencyCVEs", "dependencies.ts#checkNextVersionCVEs", "dependencies.ts#checkWorkspaceNextEol", "supply-chain.ts#checkKnownIoc", "supply-chain.ts#checkNonRegistryDependencies", "supply-chain.ts#checkTyposquat", "supply-chain.ts#checkUnpinnedDependencies"];
    const route = listed.filter((row) => cutSinks.some((sink) => row.startsWith(`src/scan/${sink} <- `)) && ["[wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "[wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]"].some((via) => row.endsWith(via)));
    expect(route.length, "listed rows reach these sinks through the workspace manifests").toBeGreaterThan(0);
    const analysis = analyse(producers, new Map([[file, planted]]));
    analysis.visit(sinkFiles);
    const found = new Set([...analysis.rows().values()].flat());
    const missing = listed.filter((row) => !found.has(row));
    expect(missing, "the planted write cuts the rows entered through the workspace manifests, and only those").toEqual(route);
    expect(cutByWrite(analysis, sinkFiles, missing), "each is named as cut by a write").toEqual(route);
  });

  // 510-R1-1: a read through the shared file reader put into a finding function that already has listed rows
  // from that reader must be a row the list does not hold. The wider walk's rows for the function are marked,
  // so the read the narrower walk sees keeps a row of its own.
  it("makes an unlisted row for a shared-reader read put into a finding function with listed rows from that reader", () => {
    const file = join(ROOT, "src", "scan", "supply-chain.ts");
    const text = ts.sys.readFile(file);
    if (text === undefined) throw new Error(`${file} was not read`);
    const parsed = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    let at: number | undefined;
    const find = (node: ts.Node): void => {
      if (at !== undefined) return;
      if (ts.isPropertyAssignment(node) && propertyName(node.name) === "evidence") {
        for (let up: ts.Node | undefined = node; up; up = up.parent) if (ts.isFunctionDeclaration(up) && up.name?.text === "checkLockfileSync") at = node.initializer.getStart(parsed);
      }
      ts.forEachChild(node, find);
    };
    find(parsed);
    expect(at, "checkLockfileSync has an evidence field to plant into").toBeDefined();
    const planted = `import { readRegularFileText as plantedRead } from "../fs-walk.js";\n${text.slice(0, at)}plantedRead("package-lock.json") + ${text.slice(at)}`;
    const listedKeys = new Set(Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([row]) => row)));
    const sink = "src/scan/supply-chain.ts#checkLockfileSync <- readOpenedRegularFile:";
    expect([...listedKeys].some((row) => row.startsWith(sink)), "the function already has listed rows from the shared reader").toBe(true);
    const { rows } = sourceTextRows([file], new Map([[file, planted]]));
    const plantedRow = `${sink} file.read: readFileSync(descriptor)`;
    expect([...rows.values()].flat(), "the planted read is found").toContain(plantedRow);
    expect(listedKeys.has(plantedRow), "the planted read is not a listed row").toBe(false);
  });

  it("gives every listed row a reason that is used", () => {
    const used = new Set(Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([, reason]) => reason)));
    expect([...used].sort()).toEqual(Object.keys(REASONS).sort());
  });
});

// Who converts each listed row follows its SINK: a row whose sink is under src/scan is GitLab #2196, one whose
// sink is under src/detectors is GitLab #2605, and a row whose reason names a GitLab issue is that issue's (a
// real leak: GitLab #2701, #2703, #2712, #2605; such a reason is given only to rows whose entry carries the leaking
// value, and to the bare rows of a route that names no entry). Each row is `<sink file>#<sink's enclosing function> <-
// <source's enclosing function>: <kind>: <the source expression>` and the reason it is still here; a row the
// wide walk alone finds ends in `[wider walk]` (STRICT, above). The `pattern` and `unread` rows came in when the
// check was widened (475-S1-3, 475-R1-3, 475-S2-1). The wide walk (GitLab #2694, #2698) added the `[wider walk]`
// rows, each with the reason its sink and source pair had when it was first listed (!510, round 1), or, for a
// real leak, the reason that names its issue. After GitLab #2688 was fixed (merge request !509) the rows its
// version slot had reached were relabelled from what a measured cut shows they carry (`pnpmVersion`,
// `lockfileNames`), and each row the regeneration added carries a reason chosen for it (operator condition a).
const REASONS = {
  name: "a string literal that names what the finding is about (a table, column, cookie, property, variable or test title); it needs a printing rule for names, such as redactedSourceText's `names` set",
  imports: "an import's module specifier or imported name; most reach finding text only as the module a finding names, and each needs the same rule for names or a reading that it never prints",
  text: "text read from the file outside the syntax tree (a source line, a stylesheet, a package manifest, a Python line, linter output over the file)",
  comment: "a comment's text (a stub or emoji comment is quoted whole)",
  keyParts: "an idempotency key's literal parts: GitLab #2063 read them as feeding only the internal signature and a fixed vocabulary; this check finds a path to the classification detail, so the reading needs a test either way",
  rethrow: "the match of RETHROW_CATCH_RE, which admits only `catch`, one identifier and fixed punctuation; converting it to the node's text through the shared step removes the row",
  pattern: "the text goes through redactSecrets (the shared credential patterns), which hides a recognised credential shape only; this check counts only the shared step as redaction",
  unread: "a file read, a child process's output, a token text or a parse result that reaches finding text by this check's reading; not yet read row by row to say whether the target's own words print",
  strip: "the curated-source disclosure (DEP-CURATED-00, DEP-NEXT-EOL-00) names each package as the lockfile records it; the source the lockfile records ends at lockfileSourceForReport, a recognised strip in the wide walk (STRIP_STEPS), so a raw source put back is a new row entered through `copy.source`",
  pnpmVersion: "GitLab #2712: the version of a pnpm registry key (`/name/1.2.3`, `/name@1.2.3`, `name@1.2.3`) the lockfile parser lists as a component. Since that issue's fix, pnpmRegistryKey in src/sbom.ts lists a key as a registry release only when its name passes validPackageName (one segment or `@scope/name`, no `/` beyond the scope's, no `:`, `?`, `=`, `%` or `+`) and its version is release-shaped (`N.N.N`, an optional prerelease and build part, lockfile 5's `_` peer suffix of word characters, `.`, `+`, `@` and `-`), whatever the lockfile's version; a key without a leading `/` must also be `name@version`, and is refused in a lockfile that states a version below 9, or states none and has no top-level `snapshots:`, so a pnpm 5 or 6 tarball key (`@<host>/<path>`) is a source entry there. What such a key can still carry is text a lockfile writer put in a registry key's name or version slot by hand, within those characters; this check reads it as text because it does not end a trail at that pattern. A source entry's `version:` line goes through lockfileVersionForReport and reportVersions. src/scan/osv-source-credentials.test.ts (`a pnpm lockfile`) is the seam test. Measured before the fix: replacing the version with a constant removed every row with this reason (and 134 rows with other reasons, mostly `unread`, whose entry point carries that version among other text)",
  lockfileNames: "DEP-OSV-00 and SUP-SCOPE-00 rows the lockfile version no longer reaches since GitLab #2688 was fixed (merge request !509): the 4 entered through `parsed.components` carry package names from the same read, and the 4 bare rows are reached by the package-lock `packages` keys gathered into workspaceSources and by at least one more route, not identified. Not a leak; a raw version put back can map onto these rows, and src/scan/osv-source-credentials.test.ts, not this check, catches it (KNOWN LIMITS)",
  nextVersion: "GitLab #2701: M1-MWSOLE-01 prints the next version lockedNext reads from package-lock text (the fallback, JSON.parse of lock.text). It is printed through printedNextVersion in src/scan/mw-sole-authz.ts, the one function every printed next version passes through: a plain release, dist-tag, partial version or wording the shared strip emits is kept, and anything else goes through reportVersions' default step or lockfileSourceForReport. The walk does not recognise a local function that calls a factory in place, so the row stays; src/scan/mw-sole-authz-credentials.test.ts, not this check, holds the property. Its resolved-tree path carries the version !509 strips or a pnpm version (`pnpmVersion` rows)",
  dependencyName: "GitLab #2764: SUP-UNPINNED and SUP-NON-REGISTRY print the declared dependency name raw, as `${name}@${redactDependencyRange(range)}` (rangeEvidence, declaredLabel, the dependencyRangeEvidence edges); only the range goes through redactDependencyRange. A package.json key written as a credentialed URL prints whole. npm rejects such a name on install, so the trigger is rare; a fix runs the name through the same redaction. Member manifest paths and ranges also reach these rows; the paths print as paths and the ranges are redacted",
  script: "GitLab #2703: SUP-INSTALL-SCRIPT prints each preinstall, install and postinstall command through installScriptForReport (a recognised strip, STRIP_STEPS: it reads the script as shell words and masks only credential values, with every span the shared credential patterns hide in a statement masked as well); given only to the rows entered through the manifest objects that carry the scripts. These 4 rows stay because other text from the same manifests (the label) reaches them, not because the script text prints",
  callee: "GitLab #2605: TESTINT-01 quotes a call's callee as written (`client.from(\"t\").select`) with getText, so a string literal in it prints; printing it through redactedSourceText removes the row",
} as const;
type Reason = keyof typeof REASONS;

const NOT_YET_CONVERTED: Record<string, [string, Reason][]> = {
  "src/client-git.ts": [
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- operatorGit: file.read: execFileSync(GIT, [\"config\", \"--get\", \"core.hooksPath\"], { c", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- run: file.read: execFileSync(GIT, argv, { cwd: neutralCwd(), env, encoding: ", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- operatorGit: file.read: execFileSync(GIT, [\"config\", \"--get\", \"core.hooksPath\"], { c", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- run: file.read: execFileSync(GIT, argv, { cwd: neutralCwd(), env, encoding: ", "unread"],
    ["src/scan/secrets.ts#gitHistorySecretsUnavailableFinding <- run: file.read: execFileSync(GIT, argv, { cwd: neutralCwd(), env, encoding: ", "unread"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- operatorGit: file.read: execFileSync(GIT, [\"config\", \"--get\", \"core.hooksPath\"], { c", "unread"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- operatorGit: file.read: execFileSync(GIT, [\"config\", \"--get\", \"core.hooksPath\"], { c", "unread"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- operatorGit: file.read: execFileSync(GIT, [\"config\", \"--get\", \"core.hooksPath\"], { c", "unread"],
  ],
  "src/clone-evidence.ts": [
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- cloneEvidence: file.text: quote.text", "pattern"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- cloneEvidence: file.text: quote.text", "pattern"],
  ],
  "src/corpus-mechanical-readiness.ts": [
    ["src/detectors/app-router.ts#flagAttr <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/detectors/app-router.ts#visit <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/detectors/perf-code.ts#visit <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- validateRestoredSemgrepPackArtifact: file.read: readFileSync(currentPath, \"utf8\") [wider walk via src/scan/mechanical-semgrep-registry.ts#runSemgrepEngine: owned?.files]", "unread"],
  ],
  "src/detectors/app-router.ts": [
    ["src/detectors/app-router.ts#detectCachePurgeWithoutAuth <- nextCachePurgeBindings: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- visit: node.text: col.text", "name"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- visit: node.text: prop.name.text", "name"],
    ["src/detectors/app-router.ts#detectCrossUserCacheBleed <- detectCrossUserCacheBleed: sourceFile.text: sf.text", "text"],
    ["src/detectors/app-router.ts#detectNextReturnLeaks <- literalText: node.text: node.text", "name"],
    ["src/detectors/app-router.ts#flagAttr <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/detectors/app-router.ts#flagAttr <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/detectors/app-router.ts#visit <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/app-router.ts#visit <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/detectors/app-router.ts#visit <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/detectors/perf-code.ts#visit <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/perf-code.ts#visit <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/detectors/perf-code.ts#visit <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/bola-cross-file.ts#detectFile <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/bola-cross-file.ts#visit <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectReExports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectValueImports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectReExports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectValueImports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectReExports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectValueImports: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/service-role-literal.ts#detectFile <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectClientComponentImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectPathAliases: ts.text: ts.parseConfigFileTextToJson(cfg.path, cfg.text) [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectReExports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectValueImports: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectValueImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- dynamicImportSpecifier: node.text: arg.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importEdges: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importOf: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- kindAt: node.text: st.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- starReExportTargets: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/detectors/boundary-leak.ts": [
    ["src/detectors/app-router.ts#detectNextReturnLeaks <- returnedRawRow: node.text: p.name.text [wider walk]", "name"],
    ["src/detectors/remix-adapter.ts#detectRemixLoaderLeak <- returnedRawRow: node.text: p.name.text", "name"],
    ["src/detectors/tanstack-adapter.ts#detectServerFnLeak <- returnedRawRow: node.text: p.name.text", "name"],
  ],
  "src/detectors/bundle-stats.ts": [
    ["src/detectors/bundle-stats.ts#baselineFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/bundle-stats.ts#dependencyAttributionFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/bundle-stats.ts#duplicateModulesFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/bundle-stats.ts#firstLoadFinding <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\")", "unread"],
    ["src/detectors/bundle-stats.ts#firstLoadFinding <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/bundle-stats.ts#routeBudgetFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/bundle-stats.ts#statsRouteAttributionFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- parseViteBundleStats: file.read: readFileSync(indexHtml, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readJson: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
  ],
  "src/detectors/hook-deps.ts": [
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- lintFile: file.text: file.text", "text"],
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- lintFile: file.text: file.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- lintFile: file.text: file.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- lintFile: file.text: file.text", "text"],
  ],
  "src/detectors/m5-hardcoded-deployment.ts": [
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- findingFor: node.text: node.text", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- findingFor: node.text: node.text [wider walk]", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- m1FindingFor: node.text: node.text", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- m1FindingFor: node.text: node.text [wider walk]", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- propertyLabel: node.text: name.text", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- visit: node.text: node.text [wider walk]", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- findingFor: node.text: node.text", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- m1FindingFor: node.text: node.text", "name"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- visit: node.text: node.text [wider walk]", "name"],
    ["src/scan/common.ts#mechanicalFinding <- findingFor: node.text: node.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- findingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/common.ts#mechanicalFinding <- m1FindingFor: node.text: node.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- m1FindingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/common.ts#mechanicalFinding <- propertyLabel: node.text: name.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: node.text [wider walk]", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- findingFor: node.text: node.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- m1FindingFor: node.text: node.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- propertyLabel: node.text: name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: node.text [wider walk]", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- findingFor: node.text: node.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- m1FindingFor: node.text: node.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- propertyLabel: node.text: name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- findingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- m1FindingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- propertyLabel: node.text: name.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- visit: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- findingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- m1FindingFor: node.text: node.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- propertyLabel: node.text: name.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- visit: node.text: node.text [wider walk]", "name"],
  ],
  "src/detectors/m5-unused-css.ts": [
    ["src/detectors/m5-unused-css.ts#scopeFinding <- addLiteralClassFragments: file.text: file.text [wider walk]", "text"],
    ["src/detectors/m5-unused-css.ts#scopeFinding <- indexReferences: file.text: file.text [wider walk]", "text"],
    ["src/detectors/m5-unused-css.ts#selectorFinding <- parseStylesheet: file.text: file.text", "text"],
    ["src/scan/common.ts#mechanicalFinding <- addLiteralClassFragments: file.text: file.text [wider walk]", "text"],
    ["src/scan/common.ts#mechanicalFinding <- indexReferences: file.text: file.text [wider walk]", "text"],
    ["src/scan/common.ts#mechanicalFinding <- parseStylesheet: file.text: file.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- addLiteralClassFragments: file.text: file.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- indexReferences: file.text: file.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- parseStylesheet: file.text: file.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- addLiteralClassFragments: file.text: file.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- indexReferences: file.text: file.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- parseStylesheet: file.text: file.text", "text"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- parseStylesheet: file.text: file.text", "text"],
  ],
  "src/detectors/m8-vacuous-assertion.ts": [
    ["src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings <- classifyPythonFile: file.text: file.text", "text"],
  ],
  "src/detectors/perf-code.ts": [
    ["src/detectors/perf-code.ts#detectHeavyClientImport <- detectHeavyClientImport: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#detectManualFontLink <- detectManualFontLink: node.text: attr.initializer.text", "name"],
    ["src/detectors/perf-code.ts#detectUnoptimizedBarrelImports <- detectUnoptimizedBarrelImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#detectUnresolvableCompilerFlag <- reactCompilerFlag: file.text: f.text", "text"],
    ["src/detectors/perf-code.ts#detectWholeLibraryImport <- detectWholeLibraryImport: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/detectors/slop.ts": [
    ["src/detectors/app-router.ts#flagAttr <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/slop.ts#detectAiPhrasing <- collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["src/detectors/slop.ts#detectElision <- collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["src/detectors/slop.ts#detectNarratingComment <- collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["src/detectors/slop.ts#detectOrphanTodo <- collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["src/detectors/slop.ts#detectRethrowCatch <- detectRethrowCatch: sourceFile.text: sf.text", "rethrow"],
    ["src/detectors/slop.ts#detectUnusedImport <- detectUnusedImport: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/slop.ts#push <- collectComments: getTokenText: scanner.getTokenText()", "comment"],
    ["src/scan/bola-cross-file.ts#detectFile <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importSpecifierFor: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/detectors/test-intent.ts": [
    ["src/detectors/test-intent.ts#detectAssertionFree <- shownTitleOf: node.text: arg.text", "name"],
    ["src/detectors/test-intent.ts#detectAssertionFree <- visit: getText: node.expression.getText() [wider walk]", "callee"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- collectImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- visit: node.text: arg.text", "name"],
    ["src/detectors/test-intent.ts#detectOnlyClass <- shownTitleOf: node.text: arg.text", "name"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- shownTitleOf: node.text: arg.text", "name"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- visit: node.text: arg.text", "name"],
    ["src/detectors/test-intent.ts#detectShapeOnlyAssertions <- shownTitleOf: node.text: arg.text", "name"],
  ],
  "src/diverged-clones.ts": [
    ["src/scan/common.ts#mechanicalFinding <- tokenize: getTokenText: scanner.getTokenText()", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- tokenize: getTokenText: scanner.getTokenText()", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- tokenize: getTokenText: scanner.getTokenText()", "unread"],
  ],
  "src/fs-walk.ts": [
    ["src/detectors/app-router.ts#detectAccidentalDynamicRendering <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectAccidentalDynamicRendering <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectAccidentalDynamicRendering <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectAccidentalDynamicRendering <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectCachePurgeWithoutAuth <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectCachePurgeWithoutAuth <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectCachePurgeWithoutAuth <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectCachePurgeWithoutAuth <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectClientSuppliedOwnerId <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectCrossUserCacheBleed <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectCrossUserCacheBleed <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectCrossUserCacheBleed <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectCrossUserCacheBleed <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectMissingServerOnly <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectMissingServerOnly <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectMissingServerOnly <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectMissingServerOnly <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectMissingSuspenseBoundary <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectMissingSuspenseBoundary <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectMissingSuspenseBoundary <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectMissingSuspenseBoundary <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectRouteSegmentConfig <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectRouteSegmentConfig <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectRouteSegmentConfig <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectRouteSegmentConfig <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectServerActionAuthAndValidation <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectServerActionAuthAndValidation <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectServerActionAuthAndValidation <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectServerActionAuthAndValidation <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectSpaRootErrorBoundary <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectSpaRootErrorBoundary <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectSpaRootErrorBoundary <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectSpaRootErrorBoundary <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectUnsafeCacheConfig <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectUnsafeCacheConfig <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#detectUnsafeCacheConfig <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#detectUnsafeCacheConfig <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/detectors/app-router.ts#rawCredentialKeyFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#rawCredentialKeyFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#rawCredentialKeyFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#rawCredentialKeyFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#returnLeakFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#returnLeakFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#returnLeakFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#returnLeakFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/app-router.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/detectors/handrolled.ts#makeIndicator <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/handrolled.ts#makeIndicator <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/handrolled.ts#makeIndicator <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/handrolled.ts#makeIndicator <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/hook-deps.ts#detectHookDepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-exception-flow.ts#makeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-exception-flow.ts#makeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-exception-flow.ts#makeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-exception-flow.ts#makeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#findingFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#m1FindingFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#sourceCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#sourceCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#sourceCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-hardcoded-deployment.ts#sourceCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-type-escape.ts#finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-type-escape.ts#finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-type-escape.ts#finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-type-escape.ts#finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#scopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#scopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#scopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#scopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#selectorFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#selectorFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m5-unused-css.ts#selectorFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m5-unused-css.ts#selectorFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#checkComponent <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#checkComponent <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#checkComponent <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#checkComponent <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectAwaitInLoop <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectAwaitInLoop <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectAwaitInLoop <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectAwaitInLoop <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectClientFetchEffect <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectClientFetchEffect <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectClientFetchEffect <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectClientFetchEffect <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectContextValueLiteral <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectContextValueLiteral <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectContextValueLiteral <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectContextValueLiteral <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectHeavyClientImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectHeavyClientImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectHeavyClientImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectHeavyClientImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectImportMetaGlobEager <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectImportMetaGlobEager <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectImportMetaGlobEager <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectImportMetaGlobEager <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectInlinePropLiterals <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectInlinePropLiterals <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectInlinePropLiterals <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectInlinePropLiterals <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectManualFontLink <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectManualFontLink <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectManualFontLink <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectManualFontLink <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectMiddlewareFetch <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectMiddlewareFetch <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectMiddlewareFetch <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectMiddlewareFetch <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectNestedLoopJoin <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectNestedLoopJoin <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectNestedLoopJoin <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectNestedLoopJoin <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectRawImgElement <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectRawImgElement <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectRawImgElement <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectRawImgElement <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnoptimizedBarrelImports <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnoptimizedBarrelImports <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnoptimizedBarrelImports <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnoptimizedBarrelImports <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnresolvableCompilerFlag <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnresolvableCompilerFlag <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnresolvableCompilerFlag <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnresolvableCompilerFlag <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnsplitRouteComponents <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnsplitRouteComponents <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectUnsplitRouteComponents <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectUnsplitRouteComponents <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectWholeLibraryImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectWholeLibraryImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#detectWholeLibraryImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#detectWholeLibraryImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/perf-code.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/detectors/remix-adapter.ts#detectRemixLoaderLeak <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/remix-adapter.ts#detectRemixLoaderLeak <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/remix-adapter.ts#detectRemixLoaderLeak <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/remix-adapter.ts#detectRemixLoaderLeak <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#classifySingleUseHelperCandidates <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#classifySingleUseHelperCandidates <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#classifySingleUseHelperCandidates <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#classifySingleUseHelperCandidates <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectAiPhrasing <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectAiPhrasing <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectAiPhrasing <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectAiPhrasing <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectElision <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectElision <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectElision <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectElision <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectNarratingComment <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectNarratingComment <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectNarratingComment <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectNarratingComment <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectOrphanTodo <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectOrphanTodo <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectOrphanTodo <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectOrphanTodo <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectRethrowCatch <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectRethrowCatch <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectRethrowCatch <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectRethrowCatch <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectSingleUseHelper <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectSingleUseHelper <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectSingleUseHelper <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectSingleUseHelper <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectUnusedImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectUnusedImport <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#detectUnusedImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#detectUnusedImport <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#flag <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#flag <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#flag <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#flag <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#push <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#push <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#push <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#push <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#unusedParamFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#unusedParamFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#unusedParamFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#unusedParamFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/slop.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/slop.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/tanstack-adapter.ts#detectServerFnLeak <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/tanstack-adapter.ts#detectServerFnLeak <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/tanstack-adapter.ts#detectServerFnLeak <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/tanstack-adapter.ts#detectServerFnLeak <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectAssertionFree <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectAssertionFree <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectAssertionFree <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectAssertionFree <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectHappyPathOnly <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectHappyPathOnly <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectHappyPathOnly <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectHappyPathOnly <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectMockOfSubject <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectOnlyClass <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectOnlyClass <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectOnlyClass <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectOnlyClass <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectRlsMockedDb <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectShapeOnlyAssertions <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectShapeOnlyAssertions <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectShapeOnlyAssertions <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectShapeOnlyAssertions <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectTautological <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectTautological <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/test-intent.ts#detectTautological <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/test-intent.ts#detectTautological <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#detectInSourceTest <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#detectInSourceTest <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#detectInSourceTest <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#detectInSourceTest <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#detectUnrestoredSpy <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#detectUnrestoredSpy <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#detectUnrestoredSpy <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#detectUnrestoredSpy <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/detectors/vitest-intent.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/detectors/vitest-intent.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/audit-log-tenant.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/audit-log-tenant.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/audit-log-tenant.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/audit-log-tenant.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/bola-owner.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-owner.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/bola-owner.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/bola-owner.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/cache-tenant-scope.ts#detectFunction <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/cache-tenant-scope.ts#detectFunction <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/cache-tenant-scope.ts#detectFunction <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/cache-tenant-scope.ts#detectFunction <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/client-supplied-tenant.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/client-supplied-tenant.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/client-supplied-tenant.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/client-supplied-tenant.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): root.license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): root.license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/counter-race.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/counter-race.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/counter-race.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/counter-race.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/dedup-unique.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/dedup-unique.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/dedup-unique.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/dedup-unique.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor)", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]", "lockfileNames"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "lockfileNames"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]", "lockfileNames"],
    ["src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "lockfileNames"],
    ["src/scan/dependencies.ts#sourceDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/curated-source-gaps.ts#curatedSourceGaps: copy.name]", "strip"],
    ["src/scan/dependencies.ts#sourceDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/curated-source-gaps.ts#curatedSourceGaps: parse(text).uncomparable]", "strip"],
    ["src/scan/dependencies.ts#sourceDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/curated-source-gaps.ts#curatedSourceGaps: copy.name]", "strip"],
    ["src/scan/dependencies.ts#sourceDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/curated-source-gaps.ts#curatedSourceGaps: parse(text).uncomparable]", "strip"],
    ["src/scan/drizzle-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/drizzle-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/drizzle-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/drizzle-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/emitter-error.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/emitter-error.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/emitter-error.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/emitter-error.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/express-powered-by.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/express-powered-by.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/express-powered-by.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/express-powered-by.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/express-security-headers.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/express-security-headers.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/express-security-headers.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/express-security-headers.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/idempotency.ts#externalOperationRecords <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#externalOperationRecords <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#externalOperationRecords <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#externalOperationRecords <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#inFunction <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#inFunction <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#inFunction <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#inFunction <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/idempotency.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/idempotency.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/import-graph-scope.ts#importGraphNotAssessedRows <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/import-graph-scope.ts#importGraphNotAssessedRows <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/import-graph-scope.ts#importGraphNotAssessedRows <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/import-graph-scope.ts#importGraphNotAssessedRows <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/job-tenant-scope.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/job-tenant-scope.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/job-tenant-scope.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/job-tenant-scope.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/leftover-auth.ts#classifyLeftoverAuth <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/leftover-auth.ts#classifyLeftoverAuth <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/leftover-auth.ts#classifyLeftoverAuth <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/leftover-auth.ts#classifyLeftoverAuth <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/mechanical-detector-registry.ts#(module) <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mechanical-detector-registry.ts#(module) <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mechanical-detector-registry.ts#(module) <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mechanical-detector-registry.ts#(module) <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/migration-column-drift.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/migration-column-drift.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/migration-column-drift.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/migration-column-drift.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnadmittedTargetPaths <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnadmittedTargetPaths <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: inventory.unresolvedConfigurations]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: reason]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: inventory.unresolvedConfigurations]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: reason]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnreadablePaths <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkWideDirectories <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnreadablePaths <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkWideDirectories <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/pg-idor.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/pg-idor.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/pg-idor.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/pg-idor.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/pg-response-exposure.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/pg-response-exposure.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/pg-response-exposure.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/pg-response-exposure.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#goFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#goFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#goFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#goFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#pythonFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#pythonFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#pythonFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#pythonFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#rustFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#rustFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#rustFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/polyglot-quality.ts#rustFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/polyglot-quality.ts#sourcePopulationDisclosureFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/polyglot-quality.ts#sourcePopulationDisclosureFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/scan-scope.ts#resolveScanScope: path]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildFilterFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildFilterFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildFilterFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildFilterFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildN1Finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildN1Finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildN1Finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-app-perf.ts#buildN1Finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor)", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n", "unread"],
    ["src/scan/prisma-tenant-scope.ts#finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#finding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#finding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/prop-overshare.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prop-overshare.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/prop-overshare.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/prop-overshare.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/raw-body-limit.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/raw-body-limit.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/raw-body-limit.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/raw-body-limit.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secret-rotation.ts#detectSecretRotationFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secret-rotation.ts#detectSecretRotationFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secret-rotation.ts#detectSecretRotationFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secret-rotation.ts#detectSecretRotationFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/ssr-sanitizer.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssr-sanitizer.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/ssr-sanitizer.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssr-sanitizer.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/ssr-sanitizer.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssr-sanitizer.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/ssr-sanitizer.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssr-sanitizer.ts#notAssessedFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/ssrf-wrapper.ts#detectSsrfWrapperFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssrf-wrapper.ts#detectSsrfWrapperFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/ssrf-wrapper.ts#detectSsrfWrapperFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/ssrf-wrapper.ts#detectSsrfWrapperFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/stale-quota-read.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/stale-quota-read.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/stale-quota-read.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/stale-quota-read.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/storage-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/storage-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/storage-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/storage-tenant-scope.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.dir]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: c.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#resolvedTree: i.version]", "pnpmVersion"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationStorageBuckets <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationStorageBuckets <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#tenancyModelFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#tenancyModelFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#usingTruePiiFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#usingTruePiiFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): root.license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.name]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.version]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): root.license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.name]", "unread"],
    ["src/scan/supply-chain.ts#checkDependencyInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkDependencyInstallScripts: c.version]", "unread"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "script"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "script"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "script"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "script"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLockfilePresence <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLockfilePresence <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLockfileSync <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLockfileSync <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "name"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "dependencyName"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unreadable]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unresolvedGlobs]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unreadable]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unresolvedGlobs]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: license.candidates]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#rangeEvidence <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#rangeEvidence <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#rangeEvidence <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#rangeEvidence <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.license]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: local.manifest]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.unresolvedAlias.ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#coordinateOf: candidate.localMetadata.manifest]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: name]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: ownerPath]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]", "lockfileNames"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unreadable]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unresolvedGlobs]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk]", "lockfileNames"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.name]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]", "pnpmVersion"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]", "lockfileNames"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unreadable]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/supply-chain.ts#describeManifestSources: from.unresolvedGlobs]", "unread"],
    ["src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk]", "lockfileNames"],
    ["src/scan/tenant-guc-scope.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/tenant-guc-scope.ts#detectFile <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/tenant-guc-scope.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/tenant-guc-scope.ts#detectFile <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor)", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/walk-depth.ts#detectUnwalkableSourceFindings <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/webhook-signature.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/webhook-signature.ts#visit <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/webhook-signature.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/detectors/load-sources.ts#walk: full]", "unread"],
    ["src/scan/webhook-signature.ts#visit <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/framework-detect.ts#detectWorkspaceFrameworks: app.path]", "unread"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkKnownDependencyCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkNextVersionCVEs <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/dependencies.ts#checkWorkspaceNextEol <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkWorkspaceNextEol <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/dependencies.ts#checkWorkspaceNextEol <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "text"],
    ["src/scan/dependencies.ts#checkWorkspaceNextEol <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "text"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "name"],
    ["src/scan/supply-chain.ts#checkKnownIoc <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "name"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "name"],
    ["src/scan/supply-chain.ts#checkTyposquat <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "name"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readFileSync(descriptor) [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]", "dependencyName"],
    ["src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile: file.read: readSync(descriptor, buffer, total, buffer.length - total, n [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]", "dependencyName"],
  ],
  "src/residual-scope.ts": [
    ["src/scan/common.ts#mechanicalFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-drift.ts#driftScopeFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-drift.ts#driftScopeFinding <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- buildResidualScopeInventory: file.read: readFileSync(join(root, file), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
  ],
  "src/scan/bola-cross-file.ts": [
    ["src/detectors/app-router.ts#flagAttr <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- visit: node.text: col.text", "name"],
    ["src/scan/bola-cross-file.ts#visit <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: col.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: col.text", "name"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: col.text", "name"],
    ["src/scan/service-role-literal.ts#detectFile <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importedBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- visit: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- visit: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- visit: node.text: col.text", "name"],
  ],
  "src/scan/bola-owner.ts": [
    ["src/scan/bola-owner.ts#detectFile <- visit: node.text: col.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: col.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: col.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: col.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- visit: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- visit: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- visit: node.text: col.text", "name"],
  ],
  "src/scan/client-supplied-tenant.ts": [
    ["src/scan/client-supplied-tenant.ts#visit <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/client-supplied-tenant.ts#visit <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- supabaseHits: node.text: col.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- propertyKeyName: node.text: prop.name.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- supabaseHits: node.text: col.text", "name"],
  ],
  "src/scan/counter-race.ts": [
    ["src/scan/common.ts#mechanicalFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/counter-race.ts#detectFile <- tableOf: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/external-corpus.ts#toDriftRow <- tableOf: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- tableOf: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- tableOf: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- tableOf: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- tableOf: node.text: arg.text", "name"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- tableOf: node.text: arg.text [wider walk]", "name"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- tableOf: node.text: arg.text", "name"],
    ["src/scan/semgrep-evidence.ts#step <- tableOf: node.text: arg.text", "name"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- tableOf: node.text: arg.text", "name"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- tableOf: node.text: arg.text", "name"],
    ["src/scan/source-excerpt.ts#snippetFor <- tableOf: node.text: arg.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- tableOf: node.text: arg.text", "name"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- tableOf: node.text: arg.text", "name"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/cross-file-guard-lists.ts": [
    ["src/detectors/app-router.ts#flagAttr <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/detectors/app-router.ts#flagAttr <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/detectors/app-router.ts#visit <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/detectors/app-router.ts#visit <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/detectors/perf-code.ts#visit <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/detectors/perf-code.ts#visit <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/bola-cross-file.ts#detectFile <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/bola-cross-file.ts#visit <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/common.ts#mechanicalFinding <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/path-identity-coverage.ts#checkUnadmittedTargetPaths <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/path-identity-coverage.ts#checkUnreadablePaths <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/path-identity-coverage.ts#checkWideDirectories <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/polyglot-quality.ts#sourcePopulationDisclosureFindings <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/semgrep.ts#crossFileGuardListUnreadFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/service-role-literal.ts#detectFile <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/service-role-literal.ts#detectFile <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- crossFileMutatedGuardLists: file.text: file.text [wider walk]", "text"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- indexModule: node.text: (element.propertyName ?? element.name).text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- indexModule: node.text: statement.moduleSpecifier.text", "imports"],
  ],
  "src/scan/dedup-unique.ts": [
    ["src/scan/common.ts#mechanicalFinding <- classify: node.text: a.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- classify: node.text: arg.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/dedup-unique.ts#detectFile <- classify: node.text: a.text", "name"],
    ["src/scan/dedup-unique.ts#detectFile <- classify: node.text: arg.text", "name"],
    ["src/scan/dedup-unique.ts#detectFile <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- classify: node.text: a.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- classify: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- classify: node.text: a.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- classify: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- classify: node.text: a.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- classify: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- classify: node.text: a.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- classify: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- classify: node.text: arg.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- classify: node.text: a.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- classify: node.text: arg.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- objectKeys: node.text: p.name.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- classify: node.text: a.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- classify: node.text: arg.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- objectKeys: node.text: p.name.text", "name"],
  ],
  "src/scan/dep-review-queue.ts": [
    ["src/scan/dep-review-queue.ts#visit <- constantPrefix: node.text: expr.head.text", "name"],
    ["src/scan/dep-review-queue.ts#visit <- constantPrefix: node.text: expr.text", "name"],
  ],
  "src/scan/env-schema.ts": [
    ["src/scan/common.ts#mechanicalFinding <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: name.text", "name"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/env-schema.ts#detectEnvSchemaFindings <- visit: node.text: name.text", "name"],
    ["src/scan/external-corpus.ts#toDriftRow <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- visit: node.text: name.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- visit: node.text: name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- envKeyOf: node.text: node.argumentExpression.text [wider walk]", "name"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/semgrep-evidence.ts#step <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/source-excerpt.ts#snippetFor <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- visit: node.text: name.text", "name"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- visit: node.text: name.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- envKeyOf: node.text: node.argumentExpression.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- visit: node.text: name.text", "name"],
  ],
  "src/scan/idempotency.ts": [
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: getText: node.getText(sf)", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: getText: value.getText(sf)", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: node.text: node.head.text", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: node.text: node.text", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: node.text: span.literal.text", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- compositionOf: node.text: value.text", "keyParts"],
    ["src/scan/common.ts#mechanicalFinding <- declarationPropertyName: node.text: name.expression.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- declarationPropertyName: node.text: name.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- externalSendTarget: node.text: url.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- resolveValueOrigin: node.text: node.argumentExpression.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- staticFetchMethod: node.text: expression.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: getText: node.getText(sf)", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: getText: value.getText(sf)", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: node.text: node.head.text", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: node.text: node.text", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: node.text: span.literal.text", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf: node.text: value.text", "keyParts"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- declarationPropertyName: node.text: name.expression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- declarationPropertyName: node.text: name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- externalSendTarget: node.text: url.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- resolveValueOrigin: node.text: node.argumentExpression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- staticFetchMethod: node.text: expression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/idempotency.ts#externalOperationRecords <- declarationPropertyName: node.text: name.expression.text", "name"],
    ["src/scan/idempotency.ts#externalOperationRecords <- declarationPropertyName: node.text: name.text", "name"],
    ["src/scan/idempotency.ts#externalOperationRecords <- externalSendTarget: node.text: url.text", "name"],
    ["src/scan/idempotency.ts#externalOperationRecords <- resolveValueOrigin: node.text: node.argumentExpression.text", "name"],
    ["src/scan/idempotency.ts#externalOperationRecords <- staticFetchMethod: node.text: expression.text", "name"],
    ["src/scan/idempotency.ts#inFunction <- tableOf: node.text: arg.text", "name"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: getText: node.getText(sf)", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: getText: value.getText(sf)", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: node.text: node.head.text", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: node.text: node.text", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: node.text: span.literal.text", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf: node.text: value.text", "keyParts"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- declarationPropertyName: node.text: name.expression.text", "name"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- declarationPropertyName: node.text: name.text", "name"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- externalSendTarget: node.text: url.text", "name"],
    ["src/scan/idempotency.ts#projectWideOperationContractFindings <- staticFetchMethod: node.text: expression.text", "name"],
    ["src/scan/idempotency.ts#visit <- tableOf: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: getText: node.getText(sf)", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: getText: value.getText(sf)", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: node.text: node.head.text", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: node.text: node.text", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: node.text: span.literal.text", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf: node.text: value.text", "keyParts"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- declarationPropertyName: node.text: name.expression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- declarationPropertyName: node.text: name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- externalSendTarget: node.text: url.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- resolveValueOrigin: node.text: node.argumentExpression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- staticFetchMethod: node.text: expression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/import-graph-scope.ts": [
    ["src/detectors/app-router.ts#flagAttr <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/import-graph-scope.ts#importGraphNotAssessedRows <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importGraphCensus: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/job-tenant-scope.ts": [
    ["src/scan/common.ts#mechanicalFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- tableOf: node.text: arg.text", "name"],
    ["src/scan/job-tenant-scope.ts#detectFile <- tableOf: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- tableOf: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- tableOf: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- tableOf: node.text: arg.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- tableOf: node.text: arg.text", "name"],
  ],
  "src/scan/leftover-auth.ts": [
    ["src/detectors/app-router.ts#flagAttr <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- routeHandlers: node.text: el.name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- routeHandlers: node.text: el.name.text", "name"],
    ["src/scan/leftover-auth.ts#classifyLeftoverAuth <- routeHandlers: node.text: el.name.text", "name"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- routeHandlers: node.text: el.name.text", "name"],
    ["src/scan/service-role-literal.ts#detectFile <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- follow: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importBindings: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/manifest-osv.ts": [
    ["src/scan/manifest-osv.ts#lockfileLessManifests <- lockfileLessManifests: file.read: readFileSync(join(scanDir, entry.path))", "unread"],
  ],
  "src/scan/mechanical-phase-cache.ts": [
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#reviewQueueExport <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mechanical-phase-cache.ts#executeMechanicalPhase <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mechanical-phase-cache.ts#parseArtifact <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mechanical-phase-cache.ts#persistedPhaseValue <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- executeMechanicalPhase: file.read: readFileSync(path, \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/mechanical-phase-identity.ts": [
    ["src/scan/mechanical-phase-identity.ts#discoverMechanicalPhaseImplementationFiles <- findPhases: node.text: node.arguments[0]!.text", "unread"],
    ["src/scan/mechanical-phase-identity.ts#discoverMechanicalPhaseImplementationFiles <- inspectDynamic: node.text: argument.text", "unread"],
    ["src/scan/mechanical-phase-identity.ts#discoverMechanicalPhaseImplementationFiles <- runtimeSpecifiers: node.text: statement.moduleSpecifier.text", "imports"],
  ],
  "src/scan/migration-column-drift.ts": [
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: arg.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- visit: node.text: arg.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- visit: node.text: arg.text", "name"],
    ["src/scan/migration-column-drift.ts#visit <- visit: node.text: arg.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: arg.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- visit: node.text: arg.text", "name"],
  ],
  "src/scan/module-corpora.ts": [
    ["src/scan/common.ts#mechanicalFinding <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/corpus-mechanical-readiness.ts#bindTaintDisclosureComparisons: comparable[ordinal]!.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.title]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/manifest-osv.ts#checkManifestOsvAdvisories: curated.id]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings: c.finding.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/external-corpus.ts#toDriftRow: f.location]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/manifest-osv.ts#checkManifestOsvAdvisories: curated.id]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/manifest-osv.ts#checkManifestOsvAdvisories: curated.id]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/module-corpora.ts#m10ColumnFindings <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/corpus-mechanical-readiness.ts#bindTaintDisclosureComparisons: comparable[ordinal]!.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.title]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/manifest-osv.ts#checkManifestOsvAdvisories: curated.id]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings: c.finding.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- scoreM10ColumnCorpus: file.read: readFileSync(join(REPO_ROOT, PII_MIGRATION), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- scoreM3FactCorpus: file.read: readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"utf8\") [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
  ],
  "src/scan/mw-sole-authz.ts": [
    ["src/detectors/app-router.ts#flagAttr <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/app-router.ts#visit <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/detectors/perf-code.ts#visit <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- buildInputProblem: file.text: manifest.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- exportIn: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importsOf: node.text: s.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- libraryAliasProblem: file.text: file.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- lockedNext: file.text: lock.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- moduleProblem: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- packageImport: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- propName: node.text: n.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- proxyVersionProblem: file.text: manifest.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMiddleware: node.text: d.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scanPackages: file.text: manifest.text", "text"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#bindingIn <- packageImport: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#builtByLibrary <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#builtByLibrary <- packageImport: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#exportIn <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#importsOf <- importsOf: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#memberLibrary <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#memberLibrary <- packageImport: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#packageImport <- packageImport: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- exportIn: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- packageImport: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- buildInputProblem: file.text: manifest.text", "text"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- importsOf: node.text: s.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- libraryAliasProblem: file.text: file.text", "text"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- lockedNext: file.text: lock.text [wider walk]", "nextVersion"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- moduleProblem: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- propName: node.text: n.text", "name"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- proxyVersionProblem: file.text: manifest.text", "text"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- readMiddleware: node.text: d.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- scanPackages: file.text: manifest.text", "text"],
    ["src/scan/mw-sole-authz.ts#valueIn <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#valueIn <- packageImport: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- buildInputProblem: file.text: manifest.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- exportIn: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importsOf: node.text: s.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- libraryAliasProblem: file.text: file.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- lockedNext: file.text: lock.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- moduleProblem: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- packageImport: node.text: (el.propertyName ?? el.name).text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- propName: node.text: n.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- proxyVersionProblem: file.text: manifest.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMiddleware: node.text: d.moduleSpecifier.text [wider walk]", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scanPackages: file.text: manifest.text", "text"],
    ["src/scan/service-role-literal.ts#detectFile <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- exportIn: node.text: s.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- exportedConst: node.text: (el.propertyName ?? el.name).text [wider walk]", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- exportedConst: node.text: s.moduleSpecifier.text", "imports"],
  ],
  "src/scan/pg-response-exposure.ts": [
    ["src/scan/common.ts#mechanicalFinding <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/external-corpus.ts#toDriftRow <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/pg-response-exposure.ts#detectFile <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/rule-corpus-pairing.ts#freeCountOutsideUnits <- propertyName: node.text: el.name.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- propertyName: node.text: el.name.text", "name"],
  ],
  "src/scan/polyglot-quality.ts": [
    ["src/scan/common.ts#mechanicalFinding <- pythonFindings: file.text: file.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- pythonFindings: file.text: file.text", "text"],
    ["src/scan/polyglot-quality.ts#pythonFindings <- pythonFindings: file.text: file.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- pythonFindings: file.text: file.text", "text"],
  ],
  "src/scan/prisma-app-perf.ts": [
    ["src/scan/common.ts#mechanicalFinding <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/prisma-app-perf.ts#buildFilterFinding <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readSchema: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
  ],
  "src/scan/prisma-schema-perf.ts": [
    ["src/scan/common.ts#mechanicalFinding <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/prisma-schema-perf.ts#buildFinding <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- scanPrismaSchemaPerf: file.read: readFileSync(join(dir, relPath), \"utf8\")", "unread"],
  ],
  "src/scan/prisma-tenant-scope.ts": [
    ["src/detectors/app-router.ts#flagAttr <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- accessChain: node.text: e.argumentExpression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- accessChain: node.text: e.argumentExpression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- summarise: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/registry-integrity-capture.ts": [
    ["src/scan/common.ts#mechanicalFinding <- captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
    ["src/scan/dependencies.ts#parseOsvFindings <- captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#declaredRow <- captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- captureRegistryIntegrity: file.read: readFileSync(join(dir, input.path), \"utf8\")", "unread"],
  ],
  "src/scan/request-taint.ts": [
    ["src/scan/client-supplied-tenant.ts#visit <- accessChain: node.text: current.argumentExpression.text", "name"],
    ["src/scan/common.ts#mechanicalFinding <- accessChain: node.text: current.argumentExpression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- accessChain: node.text: current.argumentExpression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- accessChain: node.text: current.argumentExpression.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- accessChain: node.text: current.argumentExpression.text", "name"],
  ],
  "src/scan/rule-corpus-pairing.ts": [
    ["src/scan/rule-corpus-pairing.ts#harveySemgrepRules <- harveySemgrepRules: file.read: readFileSync(join(dir, file), \"utf8\")", "unread"],
    ["src/scan/rule-corpus-pairing.ts#ruleCorpusPairings <- harveySemgrepRules: file.read: readFileSync(join(dir, file), \"utf8\")", "unread"],
  ],
  "src/scan/runtime-version.ts": [
    ["src/scan/common.ts#mechanicalFinding <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/runtime-version.ts#cveFinding <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/runtime-version.ts#eolFinding <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/runtime-version.ts#notAssessedFinding <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readSmall: file.read: readFileSync(full, \"utf8\") [wider walk via src/scan/runtime-version.ts#globalArgDefaults: lineRest(raw, /^\\s*ARG(?=\\s)/i, true)?.value]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readSmall: file.read: readFileSync(full, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readSmall: file.read: readFileSync(full, \"utf8\")", "unread"],
  ],
  "src/scan/secret-rotation.ts": [
    ["src/scan/common.ts#mechanicalFinding <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/manifest-osv.ts#coverageRow <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/secret-rotation.ts#detectSecretRotationFindings <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- envNameOf: node.text: e.argumentExpression.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- envNameOf: node.text: e.argumentExpression.text", "name"],
  ],
  "src/scan/secrets.ts": [
    ["src/scan/common.ts#mechanicalFinding <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseTruffleHogFindings <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/secrets.ts#truffleHogUnavailableFinding <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- runGitleaks: file.read: readFileSync(reportPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- runTruffleHogJson: file.read: spawnSync(\"trufflehog\", args, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
  ],
  "src/scan/semgrep-evidence.ts": [
    ["src/scan/semgrep-evidence.ts#harvestTaintRules <- harvestTaintRules: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- textOf: file.read: readFileSync(file)", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- textOf: file.read: readFileSync(file)", "unread"],
  ],
  "src/scan/semgrep.ts": [
    ["src/detectors/app-router.ts#flagAttr <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/detectors/app-router.ts#flagAttr <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/app-router.ts#visit <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/app-router.ts#visit <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/detectors/app-router.ts#visit <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/perf-code.ts#visit <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/detectors/perf-code.ts#visit <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/detectors/perf-code.ts#visit <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#detectFile <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/bola-cross-file.ts#visit <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/dependencies.ts#relateMaliciousRecords <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnadmittedTargetPaths <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnreadablePaths <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/path-identity-coverage.ts#checkWideDirectories <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/polyglot-quality.ts#sourcePopulationDisclosureFindings <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/rule-corpus-pairing.ts#freeCountOutsideUnits <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#runNextDevDockerfilePass <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/semgrep.ts#semgrepErrorFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepPinnedRuleExclusionFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- declaredFamilyTaintRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk via src/scan/semgrep.ts#semgrepTaintNotAssessedFindings: execution.families]", "unread"],
    ["src/scan/semgrep.ts#semgrepTaintNotAssessedFindings <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann", "unread"],
    ["src/scan/semgrep.ts#semgrepUnavailableFinding <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/service-role-literal.ts#detectFile <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- declaredFamilyRuleIds: file.read: readFileSync(configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- execSemgrep: file.read: execFileSync(\"semgrep\", argv, { encoding: \"utf8\", env: scann [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- planOwnedSemgrepFamilies: file.read: readFileSync(family.configPath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- runNextDevDockerfilePass: file.read: readFileSync(join(CUSTOM_RULES, \"headers.yml\"), \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/service-role-literal.ts": [
    ["src/detectors/app-router.ts#flagAttr <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- collectNamedImports: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/ssrf-wrapper.ts": [
    ["src/detectors/app-router.ts#flagAttr <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- detectSsrfWrapperFindings: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/supabase-drift.ts": [
    ["src/scan/common.ts#mechanicalFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-drift.ts#checkMigrationDrift <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-drift.ts#driftScopeFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-drift.ts#driftScopeFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-drift.ts#driftScopeFinding <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: schema]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveRlsEnabled: table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: e.next]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk via src/migration-sql-parse.ts#parseLiveTableNames: moved.table]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- readMigrationFiles: file.read: readFileSync(join(dir, f), \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/supabase-splinter.ts": [
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.fix]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.impact]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/corpus-mechanical-readiness.ts#bindTaintDisclosureComparisons: comparable[ordinal]!.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.title]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings: c.finding.evidence]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/external-corpus.ts#toDriftRow: f.location]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/external-corpus.ts#toDriftRow: f.taxonomy]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/corpus-mechanical-readiness.ts#bindTaintDisclosureComparisons: comparable[ordinal]!.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceSource: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/dep-review-queue.ts#instanceVersion: f.title]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings: c.finding.evidence]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/prisma-tenant-scope.ts#wrapperDisclosure: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/rule-corpus-pairing.ts#freeCountOutsideUnits <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/rule-corpus-pairing.ts#freeCountOutsideUnits: f.taxonomy]", "unread"],
    ["src/scan/rule-corpus-pairing.ts#freeCountOutsideUnits <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supabase-advisors.ts#parseAdvisorFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.fix]", "unread"],
    ["src/scan/supabase-advisors.ts#parseAdvisorFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.impact]", "unread"],
    ["src/scan/supabase-advisors.ts#parseAdvisorFindings <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/source-excerpt.ts#attachSourceExcerpts: finding.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.impact]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supabase-splinter.ts#parseSplinterPipeText <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio", "unread"],
    ["src/scan/supabase-splinter.ts#splinterRowsToAdvisorLints <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationDefinerAuthz: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-static.ts#checkMigrationPolicySemantics: f.location]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.fix]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: coverage.fix]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supabase-advisors.ts#parseAdvisorFindings: profile.fix]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk via src/scan/supply-chain.ts#checkLicenseCompliance: coverage.fix]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- runSplinter: file.read: execFileSync(\"psql\", argv, { encoding: \"utf8\", input: sessio [wider walk]", "unread"],
  ],
  "src/scan/supabase-static.ts": [
    ["src/scan/common.ts#mechanicalFinding <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/common.ts#mechanicalFinding <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkEdgeFunctionVerifyJwt <- checkEdgeFunctionVerifyJwt: file.read: readFileSync(configPath, \"utf8\")", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationStorageBuckets <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationStorageBuckets <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#tenancyModelFinding <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#tenancyModelFinding <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#usingTruePiiFinding <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#usingTruePiiFinding <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readRlsSqlSources: file.read: readFileSync(join(migrationsDir, file), \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- readRlsSqlSources: file.read: readFileSync(rootSchema, \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/supply-chain.ts": [
    ["src/scan/common.ts#mechanicalFinding <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/external-corpus.ts#toDriftRow <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/manifest-osv.ts#coverageRow <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#wrapperDisclosure <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#gitleaksAllowlistDisclosure <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/secrets.ts#parseGitleaksFindings <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep-evidence.ts#step <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#foldSubsumedResults <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/semgrep.ts#parseSemgrepFindings <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/source-excerpt.ts#snippetFor <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationDefinerAuthz <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-static.ts#checkMigrationPolicySemantics <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#licenseCoverageFinding <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#resolveCandidate <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supply-chain.ts#slopsquatCoverageFinding <- fetchLicenseMeta: file.read: readFile(cachePath, \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/tenant-guc-scope.ts": [
    ["src/scan/common.ts#mechanicalFinding <- detectTenantGucScopeFindings: file.text: f.text", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- detectTenantGucScopeFindings: file.text: f.text", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- detectTenantGucScopeFindings: file.text: f.text", "text"],
    ["src/scan/tenant-guc-scope.ts#detectFile <- detectTenantGucScopeFindings: file.text: f.text", "text"],
  ],
  "src/scan/webext-manifest.ts": [
    ["src/scan/common.ts#mechanicalFinding <- checkWebExtensionManifest: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- checkWebExtensionManifest: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- checkWebExtensionManifest: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- checkWebExtensionManifest: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
    ["src/scan/webext-manifest.ts#checkWebExtensionManifest <- checkWebExtensionManifest: file.read: readFileSync(file, \"utf8\") [wider walk]", "unread"],
  ],
  "src/scan/webhook-proof.ts": [
    ["src/detectors/app-router.ts#flagAttr <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/detectors/app-router.ts#flagAttr <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#flagAttr <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/detectors/app-router.ts#visit <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/detectors/app-router.ts#visit <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/detectors/perf-code.ts#visit <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/detectors/perf-code.ts#visit <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/bola-cross-file.ts#detectFile <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#detectFile <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/bola-cross-file.ts#visit <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/bola-cross-file.ts#visit <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/common.ts#mechanicalFinding <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/common.ts#mechanicalFinding <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/service-role-literal.ts#detectFile <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/service-role-literal.ts#detectFile <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- importPath: file.text: file.text [wider walk]", "text"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- reference: node.text: imported.moduleSpecifier.text", "imports"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- resolve: node.text: stmt.moduleSpecifier.text", "imports"],
  ],
  "src/scan/webhook-signature.ts": [
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: arg.text [wider walk]", "name"],
    ["src/scan/common.ts#mechanicalFinding <- visit: node.text: n.text", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: arg.text [wider walk]", "name"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- visit: node.text: n.text", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: arg.text [wider walk]", "name"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- visit: node.text: n.text", "name"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- visit: node.text: arg.text [wider walk]", "name"],
    ["src/scan/supply-chain.ts#checkLicenseCompliance <- visit: node.text: n.text", "name"],
    ["src/scan/supply-chain.ts#metadataAssessmentFinding <- visit: node.text: n.text", "name"],
    ["src/scan/webhook-signature.ts#visit <- visit: node.text: arg.text [wider walk]", "name"],
    ["src/scan/webhook-signature.ts#visit <- visit: node.text: n.text", "name"],
  ],
  "src/source-inventory.ts": [
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- readJsonc: ts.text: typescript().parseConfigFileTextToJson(path, text)", "unread"],
    ["src/scan/path-identity-coverage.ts#checkUnassessedAliases <- readJsonc: ts.text: typescript().parseConfigFileTextToJson(path, text)", "unread"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- readJsonc: ts.text: typescript().parseConfigFileTextToJson(path, text)", "unread"],
  ],
  "src/workspaces.ts": [
    ["src/detectors/app-router.ts#flagAttr <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/detectors/app-router.ts#visit <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/detectors/perf-code.ts#visit <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/bola-cross-file.ts#detectFile <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/bola-cross-file.ts#visit <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/common.ts#mechanicalFinding <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/mw-sole-authz.ts#analyzeMiddlewareSoleAuthz <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/mw-sole-authz.ts#scopeDisclosure <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/service-role-literal.ts#detectFile <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/supabase-config.ts#checkUnsignedWebhookHandlers <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
    ["src/scan/supabase-config.ts#gateOnAuthMethod <- workspacePackages: file.text: m.text [wider walk via src/detectors/app-router.ts#collectPathAliases: pkg.entryBases]", "text"],
  ],
};
