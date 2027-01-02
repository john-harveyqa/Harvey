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
// PRODUCERS ELSEWHERE (GitLab #3333). A module of src outside those two directories is a producer when it writes
// a finding's text (findingBuilders, below, reads that from the code): it calls mechanicalFinding, writes a text field
// of the Finding type or of mechanicalFinding's input with `=`, `+=` or an object literal, or holds an object literal
// that names a text field and is assignable to Finding. A new one is examined without an edit here. A module that
// builds a finding in other shapes only is found as well but NOT examined (371-R1-1): an object literal assignable to
// Finding that names no text field of it (`{ ...finding }`), Object.assign that gives or changes a finding, `??=` or
// `||=` on a field, or a write to a field that holds an object with text (suggestedFix) or to a text field in one.
// Each such module is named in NOT_FOLLOWED (below) with its reason, and a new one fails the check until it is
// examined or named there. The examined modules are followed in a second program over all of src, apart from the first:
// put in the first, their calls would join the trails of the parameters every src/scan producer shares. Each is the
// only producer of its own analysis, so a parameter of its functions is followed to every call site and a helper in
// any other file call by call; one analysis over all of them joins their trails and runs out of memory. There a
// finding, an array of them and a read of a finding's own text field (`f.evidence`) end the trail: every module that
// writes one is a producer, here or in the first program, so that text is judged where it is written and not again at
// each later reader. A finding parsed back from a file (`JSON.parse(text) as Finding[]`) has no such write, and its
// text gives no row. A finding such a module gets by handing file text to a parameter of a function under src/scan
// or src/detectors is written there, not in the module, so the second program has no sink for it, and the first
// sees the call only when it loads the module; that route gives no row (GitLab #3122). Modules that are not
// TypeScript (`.mjs`) and code outside src are not read. The rows of these producers name no entry point
// (outsideRow, below).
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
// call site; and a declared property, beside every write to it, to the object it is read from: the
// property of an untyped object literal that object came from (one returned from a `.map` callback), or all
// of the text a call with no first-party receiver built it from (`(JSON.parse(text) as Lock).packages`).
// Since GitLab #2801 that holds for a property some first-party code writes too, so a new write adds to the
// trail and ends none of it (WRITE-CUT, below). It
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
// itself a helper outside the producers and hands on its own parameter ends the trail. Following a written
// declared property to the object it is read from joins more of a trail into one strongly connected
// component, and a row records only the entry point nearest its sink, so a write can move a row to another
// entry point; the same sink and source are then still a row (GitLab #2801). Text a call is given counts as
// all of the result only when the call has no first-party receiver; a first-party function or method
// (`parser.parse(text)`) is followed through its own returns instead, so a result it builds with code the walk
// does not follow is not seen. A function handed to a parameter and called through it is followed only when
// it is written inline at the call (an arrow or function expression); a named function or an arrow held in a
// const is not (510-R2-2). A module that builds a finding by a means findingBuilders does not read (a copy made by
// `structuredClone`, a value typed `any` throughout, a class) is neither examined nor reported missing, and in an examined
// module a finding's field written by `??=`, `||=` or `Object.assign(finding, edits)` is no sink, unless `edits` is a
// literal that names the field there. A row that names no entry point (a bare `[wider walk]` row) and is reached by several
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
// The rows found today and not yet converted are listed in NOT_YET_CONVERTED (read from
// src/evidence-source-text-rows.json) with the reason each is there. A row names its sink (file and enclosing function) and its source, so a new producer that reaches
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
const ROWS_FILE = join(ROOT, "src", "evidence-source-text-rows.json");
const COMMON_FILE = join(ROOT, "src", "scan", "common.ts");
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

function sourceFiles(directories: readonly string[]): string[] {
  const out: string[] = [];
  const walk = (directory: string): void => {
    for (const entry of readEntriesLstatSafe(directory)) {
      if (entry.name === "__fixtures__" || entry.name === "fixtures") continue;
      if (entry.isDirectory) walk(entry.path);
      else if (entry.isFile && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") && !entry.name.endsWith(".d.ts")) out.push(entry.path);
    }
  };
  for (const directory of directories) walk(join(ROOT, directory));
  return out.sort();
}
const inProducerDirectory = (path: string): boolean => PRODUCER_DIRECTORIES.some((directory) => path.startsWith(`${directory}/`));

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
  /** The rows of these producer files when a declared property that has writes is followed through those writes
   * only (WRITE-CUT, below); used only to explain a row the list does not hold. */
  writesOnlyRows(fileNames: readonly string[]): Set<string>;
}

function sourceTextRows(producerRoots: readonly string[], overlay: ReadonlyMap<string, string> = new Map(), by: "source" | "sink" = "source"): { rows: Map<string, string[]>; sinks: string[] } {
  const analysis = analyse(producerRoots, overlay, by);
  analysis.visit(producerRoots);
  return { rows: analysis.rows(), sinks: analysis.sinks };
}

/** One program over `roots`, the Finding type and what they import. */
function programOver(roots: readonly string[], overlay: ReadonlyMap<string, string>): ts.Program {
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
  return ts.createProgram([...roots, FINDING_FILE], COMPILER_OPTIONS, host);
}

function findingTypeDeclaration(program: ts.Program): ts.InterfaceDeclaration | ts.TypeAliasDeclaration {
  const found = program.getSourceFile(FINDING_FILE)?.statements.find((s): s is ts.InterfaceDeclaration | ts.TypeAliasDeclaration => (ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)) && s.name.text === "Finding");
  if (!found) throw new Error("the Finding type was not found in src/findings.ts");
  return found;
}

/** A string, or an array of them, is among what a value of this type can be. */
function holdsString(checker: ts.TypeChecker, type: ts.Type): boolean {
  return (type.isUnion() ? type.types : [type]).some((part) => (part.flags & ts.TypeFlags.StringLike) !== 0
    || (checker.isArrayType(part) && checker.getTypeArguments(part as ts.TypeReference).some((element) => holdsString(checker, element))));
}

/** mechanicalFinding, the Finding type, the text fields of Finding and of mechanicalFinding's input, and `nested`: the
 * fields of Finding that hold an object with a text field, and those text fields. */
interface FindingFields { builder: ts.FunctionDeclaration; finding: ts.Type; names: Set<string>; declarations: Set<ts.Node>; nested: Set<ts.Node> }
function findingFields(program: ts.Program): FindingFields {
  const checker = program.getTypeChecker();
  const builder = program.getSourceFile(COMMON_FILE)?.statements.find((s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === "mechanicalFinding");
  if (!builder?.parameters[0]) throw new Error("mechanicalFinding was not found in src/scan/common.ts");
  const declared = findingTypeDeclaration(program);
  const finding = checker.getTypeAtLocation(declared.name);
  const fields = [finding, checker.getTypeAtLocation(builder.parameters[0])].flatMap((type) => type.getProperties())
    .filter((property) => holdsString(checker, checker.getNonNullableType(checker.getTypeOfSymbolAtLocation(property, declared))));
  // First-party object types only, so no field of a built-in type is one.
  const nested = new Set<ts.Node>();
  const holdsNested = (type: ts.Type, seen: readonly ts.Type[]): boolean => {
    let holds = false;
    for (const part of type.isUnion() ? type.types : [type]) {
      const element = checker.isArrayType(part) ? checker.getTypeArguments(part as ts.TypeReference)[0]! : part;
      if (seen.includes(element) || !(element.flags & ts.TypeFlags.Object)) continue;
      for (const property of element.getProperties()) {
        const own = (property.declarations ?? []).filter((d) => d.getSourceFile().fileName.startsWith(SRC));
        const value = checker.getNonNullableType(checker.getTypeOfSymbolAtLocation(property, declared));
        if (own.length === 0 || !(holdsString(checker, value) || holdsNested(value, [...seen, element]))) continue;
        for (const d of own) nested.add(d);
        holds = true;
      }
    }
    return holds;
  };
  for (const property of finding.getProperties()) {
    if (holdsNested(checker.getNonNullableType(checker.getTypeOfSymbolAtLocation(property, declared)), [finding])) for (const d of property.declarations ?? []) nested.add(d);
  }
  return { builder, finding, names: new Set(fields.map((field) => field.name)), declarations: new Set(fields.flatMap((field) => field.declarations ?? [])), nested };
}

/** The files among `fileNames` that build a finding: `producers` write a text field of one, `others` build one only in
 * the other shapes (PRODUCERS ELSEWHERE, above). */
function findingBuilders(program: ts.Program, fileNames: readonly string[]): { producers: string[]; others: string[] } {
  const checker = program.getTypeChecker();
  const { builder, finding, names, declarations, nested } = findingFields(program);
  const isField = (symbol: ts.Symbol | undefined): boolean => (symbol?.declarations ?? []).some((d) => declarations.has(d));
  const builds = (node: ts.Node): boolean => {
    if (ts.isIdentifier(node) && node.text === "mechanicalFinding" && !ts.isImportSpecifier(node.parent)) {
      const symbol = checker.getSymbolAtLocation(node);
      if ((symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol)?.declarations?.includes(builder)) return true;
    }
    if (ts.isObjectLiteralExpression(node)) {
      const written = node.properties.flatMap((property) => (ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property) ? [propertyName(property.name)] : [])).filter((name) => names.has(name));
      const contextual = written.length > 0 ? checker.getContextualType(node) : undefined;
      const targets = contextual ? (contextual.isUnion() ? [contextual, ...contextual.types] : [contextual]) : [];
      if (written.some((name) => targets.some((target) => isField(target.getProperty(name))))) return true;
      if (written.length > 0 && checker.isTypeAssignableTo(checker.getTypeAtLocation(node), finding)) return true;
    }
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken].includes(node.operatorToken.kind)) {
      const left = unwrap(node.left);
      if ((ts.isPropertyAccessExpression(left) && isField(checker.getSymbolAtLocation(left.name))) || (ts.isElementAccessExpression(left) && isField(checker.getSymbolAtLocation(left.argumentExpression)))) return true;
    }
    return ts.forEachChild(node, builds) ?? false;
  };
  // An `any` is assignable to everything, so it says nothing here.
  const isFinding = (type: ts.Type | undefined): boolean => type !== undefined && !(type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Never)) && checker.isTypeAssignableTo(checker.getNonNullableType(type), finding);
  const isWritten = (symbol: ts.Symbol | undefined): boolean => isField(symbol) || (symbol?.declarations ?? []).some((d) => nested.has(d));
  const buildsOtherwise = (node: ts.Node): boolean => {
    if (ts.isObjectLiteralExpression(node)) {
      const contextual = checker.getContextualType(node);
      if (isFinding(checker.getTypeAtLocation(node)) || isFinding(contextual)) return true;
      const targets = contextual ? (contextual.isUnion() ? contextual.types : [contextual]) : [];
      if (node.properties.some((property) => (ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) && targets.some((target) => isWritten(target.getProperty(propertyName(property.name)))))) return true;
    }
    if (ts.isCallExpression(node) && node.expression.getText() === "Object.assign" && (isFinding(checker.getTypeAtLocation(node)) || (node.arguments[0] !== undefined && isFinding(checker.getTypeAtLocation(node.arguments[0]))))) return true;
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken].includes(node.operatorToken.kind)) {
      const left = unwrap(node.left);
      if ((ts.isPropertyAccessExpression(left) && isWritten(checker.getSymbolAtLocation(left.name))) || (ts.isElementAccessExpression(left) && isWritten(checker.getSymbolAtLocation(left.argumentExpression)))) return true;
    }
    return ts.forEachChild(node, buildsOtherwise) ?? false;
  };
  const files = fileNames.map((fileName) => {
    const file = program.getSourceFile(fileName);
    if (!file) throw new Error(`${fileName} is not in the program`);
    return file;
  });
  const producers = files.filter(builds);
  return { producers: producers.map((file) => file.fileName), others: files.filter((file) => !producers.includes(file) && buildsOtherwise(file)).map((file) => file.fileName) };
}

// Writes indexed before the walk, over every first-party file, by the name written (no type is
// computed here): writes to a local or a property, values put into a collection, and call sites. A
// candidate's symbol is resolved only when the trail reaches a declaration of that name. One index
// serves every analysis of a program. The walk of each file is kept with the parsed file, which the
// programs share (PARSED), so a later program walks only the files it parsed itself (GitLab #4257).
type Write = { target: ts.Node; value: ts.Expression };
// `targets`, `writesTo` and `callsTo` keep what the program's checker answered, so the next analysis of the
// same program does not resolve the same writes and calls again (GitLab #4257).
interface WriteIndex { writesByName: Map<string, Write[]>; callsByName: Map<string, ts.CallExpression[]>; targets: Map<Write, ts.Symbol[]>; writesTo: Map<ts.Node, ts.Expression[]>; callsTo: Map<ts.Node, ts.CallExpression[]> }
const WRITE_INDEXES = new WeakMap<ts.Program, WriteIndex>();
/** One file's writes and calls, each by name, in the order they are written. */
interface FileWrites { writes: (readonly [string, Write])[]; calls: (readonly [string, ts.CallExpression])[] }
const FILE_WRITES = new WeakMap<ts.SourceFile, FileWrites>();
function fileWrites(file: ts.SourceFile): FileWrites {
  const made = FILE_WRITES.get(file);
  if (made) return made;
  const writes: FileWrites["writes"] = [];
  const calls: FileWrites["calls"] = [];
  const writtenName = (target: ts.Expression): { name: string; at: ts.Node } | undefined => {
    const left = unwrap(target);
    if (ts.isIdentifier(left)) return { name: left.text, at: left };
    if (ts.isPropertyAccessExpression(left)) return { name: left.name.text, at: left.name };
    if (ts.isElementAccessExpression(left) && ts.isStringLiteralLike(left.argumentExpression)) return { name: left.argumentExpression.text, at: left.argumentExpression };
    return undefined;
  };
  const index = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken].includes(node.operatorToken.kind)) {
      const written = writtenName(node.left);
      if (written) writes.push([written.name, { target: written.at, value: node.right }]);
    }
    if (ts.isObjectLiteralExpression(node)) {
      for (const property of node.properties) {
        if (!(ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property))) continue;
        writes.push([propertyName(property.name), { target: property, value: ts.isPropertyAssignment(property) ? property.initializer : property.name }]);
      }
    }
    if (ts.isCallExpression(node)) {
      if (ts.isPropertyAccessExpression(node.expression) && COLLECTION_WRITE.test(node.expression.name.text)) {
        const written = writtenName(node.expression.expression);
        if (written) for (const argument of node.arguments) writes.push([written.name, { target: written.at, value: argument }]);
      }
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (name !== undefined) calls.push([name, node]);
      // `readSync(fd, buffer)` / `read(fd, buffer, …)` write file text into the buffer.
      const buffer = (name === "readSync" || name === "read") && node.arguments[1] ? writtenName(node.arguments[1]) : undefined;
      if (buffer) writes.push([buffer.name, { target: buffer.at, value: node }]);
    }
    ts.forEachChild(node, index);
  };
  index(file);
  const found = { writes, calls };
  FILE_WRITES.set(file, found);
  return found;
}

function writeIndex(program: ts.Program, files: readonly ts.SourceFile[]): WriteIndex {
  const made = WRITE_INDEXES.get(program);
  if (made) return made;
  const writesByName = new Map<string, Write[]>();
  const callsByName = new Map<string, ts.CallExpression[]>();
  const add = <V>(map: Map<string, V[]>, key: string, value: V): void => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  for (const file of files) {
    const { writes, calls } = fileWrites(file);
    for (const [name, write] of writes) add(writesByName, name, write);
    for (const [name, call] of calls) add(callsByName, name, call);
  }
  const index: WriteIndex = { writesByName, callsByName, targets: new Map(), writesTo: new Map(), callsTo: new Map() };
  WRITE_INDEXES.set(program, index);
  return index;
}

/** Follows the sinks of `producerRoots`, file by file on request, in a program that holds at least them. With
 * `judgedAtWrite`, a finding and a read of one of its text fields end the trail (PRODUCERS ELSEWHERE, above). */
function analyse(producerRoots: readonly string[], overlay: ReadonlyMap<string, string> = new Map(), by: "source" | "sink" = "source", program: ts.Program = programOver(producerRoots, overlay), judgedAtWrite?: FindingFields): Analysis {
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
  // A finding, or an array of them.
  const holdsFindings = (type: ts.Type): boolean => judgedAtWrite !== undefined && (type.isUnion() ? type.types : [type]).every((part) => {
    const element = checker.isArrayType(part) ? checker.getTypeArguments(part as ts.TypeReference)[0]! : part;
    return element === judgedAtWrite.finding || (part.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) !== 0;
  });
  const stringy = (type: ts.Type): boolean => holdsString(checker, type);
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
  const findingDeclaration = findingTypeDeclaration(program);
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

  const { writesByName, callsByName, targets, writesTo: writesMemo, callsTo: callsMemo } = writeIndex(program, files);
  // The symbols a write lands on: a local or property symbol, and for an object literal property also the
  // property of the type the literal is checked against.
  const writeTargets = (write: Write): ts.Symbol[] => {
    let found = targets.get(write);
    if (!found) {
      found = computeTargets(write);
      targets.set(write, found);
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
  const writesTo = (declaration: ts.Declaration, name: string): ts.Expression[] => {
    let found = writesMemo.get(declaration);
    if (!found) {
      found = (writesByName.get(name) ?? []).filter((write) => write.target !== declaration && writeTargets(write).some((symbol) => symbol.declarations?.includes(declaration))).map((write) => write.value);
      writesMemo.set(declaration, found);
    }
    return found;
  };
  const callsTo = (declaration: ts.Node, name: string): ts.CallExpression[] => {
    let found = callsMemo.get(declaration);
    if (!found) {
      found = (callsByName.get(name) ?? []).filter((call) => {
        const callee = call.expression;
        const symbol = unalias(checker.getSymbolAtLocation(ts.isPropertyAccessExpression(callee) ? callee.name : callee));
        return symbol?.declarations?.includes(declaration as ts.Declaration) ?? false;
      });
      callsMemo.set(declaration, found);
    }
    return found;
  };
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
  // Whether the wide walk also follows a written declared property to the object it is read from: the check's
  // reading does (GitLab #2801); the writes-only walk, run only to explain a row the list does not hold
  // (WRITE-CUT, below), does not. Keys made while building one of its steps inherit it.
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
    if (!firstParty(declaration) || judgedAtWrite?.declarations.has(declaration)) return [];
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
  // literal built that object, or the declaration is only a cast of parsed text (GitLab #2694). The check's
  // reading follows a written first-party declared property to that object as well (GitLab #2801); only the
  // writes-only walk (WRITE-CUT, below) stops at the writes.
  const declaredWrites = (declarations: readonly ts.Declaration[], receiver?: ts.Node): { deps: Key[]; unwritten: boolean } => {
    const deps: Key[] = [];
    let unwritten = false;
    for (const declaration of declarations.filter((d) => firstParty(d) && !judgedAtWrite?.declarations.has(d))) {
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
    if (textless(checker.getTypeAtLocation(node)) || holdsFindings(checker.getTypeAtLocation(node))) return NONE;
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
      for (const fileName of fileNames) visitFile(producerFile(fileName), true, rows);
    },
    rows: () => new Map([...rows].map(([path, keys]) => [path, [...keys].sort()])),
    writesOnlyRows: (fileNames) => {
      const found = new Map<string, Set<string>>();
      for (const fileName of fileNames) visitFile(producerFile(fileName), false, found);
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
  // GitLab #2801: leaks-untyped-literal with one typed write of the same property beside it. A walk that follows a
  // written property through its writes only reads `g.source` as the constant and misses the quote.
  "leaks-written-receiver": `interface G { source: string }\nconst fixed: G = { source: "none" };\nfunction gaps(n: ts.Node, sf: ts.SourceFile): G[] { const found = [n].map((x) => ({ source: x.getText(sf) })); return [fixed, ...found]; }\nexport const f = (n: ts.Node, sf: ts.SourceFile) => ({ evidence: gaps(n, sf).map((g) => g.source).join(", ") });`,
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

// WRITE-CUT (GitLab #2788, #2801). Until GitLab #2801 the wide walk followed a declared property that some
// first-party code writes through those writes only, so one new write of it, in any spelling that lands on the
// declaration (an object literal passed straight to a parameter of that type, put in an array or pushed there,
// returned as that type, checked with `satisfies`, a local annotated with it, an assignment to such a value), ended
// at that write every trail that reached the property through the object it is read from: listed rows vanished
// with no read removed, and a row of that kind deleted from the list by hand passed. The check's reading now
// follows the property to that object as well, so such a write ends no trail and the rows stay found; a listed
// row deleted by hand is then a row the list does not hold. Such a row is looked for in the writes-only walk (the
// old reading, run only then): a row that walk does not find is reached only past a written property, and the
// check fails naming it so, because the route is still in the code.
function cutByWrite(analysis: Analysis, fileNames: readonly string[], unlisted: readonly string[]): string[] {
  if (unlisted.length === 0) return [];
  const reached = analysis.writesOnlyRows(fileNames);
  return unlisted.filter((row) => !reached.has(row));
}
const WRITE_CUT_MESSAGE = "these rows are not in NOT_YET_CONVERTED (src/evidence-source-text-rows.json), and they are reached only past a written declared property: a walk that follows such a property through its writes only does not find them (WRITE-CUT, GitLab #2788, GitLab #2801). A listed row deleted by hand is one of these: put it back, its route is still in the code. A new one is a new quote of source text: print it through the shared step, or list it with the reason it is there";

function plantRows(order: "forward" | "reverse"): Map<string, string[]> {
  const names = Object.keys(PLANTS).sort();
  if (order === "reverse") names.reverse();
  const overlay = new Map(names.map((name) => [join(PLANT_DIRECTORY, `${name}.ts`), `${PLANT_HEADER}${PLANTS[name]}\n`]));
  const producers = [...overlay.keys()];
  overlay.set(PLANT_HELPER, HELPER_SOURCE);
  const { rows } = sourceTextRows(producers, overlay, "sink");
  return new Map([...rows].map(([path, keys]): [string, string[]] => [path.replace(/^.*\//, "").replace(/\.ts$/, ""), keys]).sort(([a], [b]) => a.localeCompare(b)));
}

// GitLab #3333: plants outside src/detectors and src/scan. A `leaks-*` plant builds a finding in one of the ways
// the population is derived from and quotes file text in it; `clean-fixed` builds one from fixed words;
// `clean-reread` prints another finding's text, which the leaks-* plants filled and answer for;
// each `shape-*` plant builds one in a
// shape that is found and not followed; `other-note` quotes file text into an object that is no finding, so it is no producer.
const OUTSIDE_PLANT_DIRECTORY = join(ROOT, "src", "__evidence_source_outside_plants__");
const OUTSIDE_PLANT_HEADER = `import { readFileSync } from "node:fs";\nimport type { Finding } from "../findings.js";\nimport { mechanicalFinding } from "../scan/common.js";\nconst fixed = { id: "PLANT-01", title: "t", severity: "Info", category: "c", taxonomy: "x", location: "l", impact: "i", fix: "f", precisionTier: "review" } as const;\nconst rest = { id: "PLANT-01", title: "t", severity: "Info", confidence: "Review", category: "c", taxonomy: "x", location: "l", status: "Open", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 } as const;\n`;
const OUTSIDE_PLANTS: Record<string, string> = {
  "leaks-call": `export const f = (path: string) => mechanicalFinding({ ...fixed, evidence: readFileSync(path, "utf8") });`,
  "leaks-return": `export const f = (path: string): Finding[] => [{ ...rest, evidence: readFileSync(path, "utf8") }];`,
  "leaks-untyped": `export function f(path: string) { const row = { ...rest, evidence: readFileSync(path, "utf8") }; return [row]; }`,
  "leaks-assignment": `export function f(path: string, row: Finding) { row.evidence = readFileSync(path, "utf8"); return row; }`,
  "clean-reread": `export const f = (rows: Finding[]) => mechanicalFinding({ ...fixed, evidence: rows.map((row) => row.evidence + JSON.stringify(row)).join(", ") });`,
  "clean-fixed": `export const f = () => mechanicalFinding({ ...fixed, evidence: "nothing was read" });`,
  // 371-R1-1: a finding built only in a shape that is found but not followed.
  "shape-spread": `export const f = (row: Finding): Finding => ({ ...row });`,
  "shape-spread-untyped": `export function f(row: Finding) { const copy = { ...row, value: 2 }; return [copy]; }`,
  "shape-object-assign": `export function f(row: Finding, edits: Partial<Finding>) { Object.assign(row, edits); return row; }`,
  "shape-object-assign-new": `export const f = (row: Finding, edits: Partial<Finding>) => Object.assign({}, row, edits);`,
  "shape-nullish-assignment": `export function f(path: string, row: Finding) { row.note ??= readFileSync(path, "utf8"); return row; }`,
  "shape-or-assignment": `export function f(path: string, row: Finding) { row.note ||= readFileSync(path, "utf8"); return row; }`,
  "shape-nested-field": `export function f(path: string, row: Finding) { if (row.suggestedFix) row.suggestedFix.diff = readFileSync(path, "utf8"); return row; }`,
  "shape-nested-object": `export function f(row: Finding, made: Finding["suggestedFix"]) { row.suggestedFix = made; return row; }`,
  "shape-nested-partial": `export const f = (path: string): Partial<Finding> => ({ suggestedFix: { diff: readFileSync(path, "utf8"), verified: true } });`,
  "other-note": `export const f = (path: string) => ({ note: readFileSync(path, "utf8") });`,
};

// The outside producers' rows name no entry point (operator ruling 2026-12-28, GitLab #3333): one read reaches one of
// their sinks by many routes, and naming each gave over eight rows for each sink and source. So a new route from a
// listed read to the same sink is no new row there. Such a row also covers another field written in the same sink function,
// a redaction step taken off a route it stands for, and, where its source is the shared file reader (src/fs-walk.ts),
// any other client file read through that reader. The capacity rows were listed after reading what their two
// functions print, and keep theirs.
const ENTRY_POINTS_KEPT = "src/capacity-findings.ts";
const outsideRow = (path: string, row: string): string => (path === ENTRY_POINTS_KEPT ? row : row.replace(/ \[wider walk via .*\]$/, " [wider walk]"));

// The modules outside the two directories that build a finding only in the shapes this check does not follow yet
// (PRODUCERS ELSEWHERE, above), each with why. The census test fails on such a module that is missing here and on one
// named here that is no longer one. The figures are rows with no entry point, measured 2026-12-28.
const NOT_FOLLOWED: Record<string, string> = {
  "src/audit-replay-delivery.ts": "writes each retained finding, printed again by reprintStoredFindings, over the finding it came from (Object.assign); its text was written by the producer that made it. Followed as a producer it gives 64 rows, none read (GitLab #3842)",
  "src/render-fidelity.ts": "copies a finding with its assessment only to ask whether it is a coverage row, and drops the copy; no finding leaves it. Followed as a producer it gives 66 rows, all from the breach records its gate prints and other objects whose field names match a finding's (GitLab #3842)",
};
/** The files of `others` (findingBuilders) that are neither examined with a producer directory nor named above. */
const unaccounted = (others: readonly string[]): string[] => others.map(repoPathOf).filter((path) => !inProducerDirectory(path) && !Object.hasOwn(NOT_FOLLOWED, path));

const repoPathOf = (file: string): string => relative(ROOT, file).split(sep).join("/");
/** The listed rows whose sink `keep` accepts, as `source file -> rows`. */
const listedRowsWhere = (keep: (row: string) => boolean): Record<string, string[]> => Object.fromEntries(Object.entries(NOT_YET_CONVERTED).map(([path, listedRows]): [string, string[]] => [path, listedRows.map(([row]) => row).filter(keep).sort()]).filter(([, rows]) => rows.length > 0));
// The analysis of the producers under PRODUCER_DIRECTORIES, held for the first suite and dropped by the second.
let tree: Analysis | undefined;

describe("source text in finding text: the discovery check (GitLab #1959)", () => {
  it("examines a finding producer planted outside src/detectors and src/scan (GitLab #3333)", () => {
    const overlay = new Map(Object.entries(OUTSIDE_PLANTS).map(([name, body]) => [join(OUTSIDE_PLANT_DIRECTORY, `${name}.ts`), `${OUTSIDE_PLANT_HEADER}${body}\n`]));
    const program = programOver([...overlay.keys(), COMMON_FILE], overlay);
    const { producers: population, others } = findingBuilders(program, [...overlay.keys()]);
    const plantNames = (files: Iterable<string>): string[] => [...files].map((file) => file.replace(/^.*[\\/]/, "").replace(/\.ts$/, "")).sort();
    const leaking = population.filter((file) => {
      const analysis = analyse([file], overlay, "sink", program, findingFields(program));
      analysis.visit([file]);
      return analysis.rows().size > 0;
    });
    expect(plantNames(leaking), "each planted quote is a row").toEqual(["leaks-assignment", "leaks-call", "leaks-return", "leaks-untyped"]);
    expect(plantNames(population), "only a module that builds a finding is a producer").toEqual(["clean-fixed", "clean-reread", "leaks-assignment", "leaks-call", "leaks-return", "leaks-untyped"]);
    expect(plantNames(unaccounted(others)), "a module that builds a finding only in a shape not followed is reported by the census, once for each shape").toEqual(Object.keys(OUTSIDE_PLANTS).filter((name) => name.startsWith("shape-")).sort());
  });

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
  const producers = sourceFiles(PRODUCER_DIRECTORIES);
  // Whichever producer is followed first pays for the checker's lazy typing and most of the shared trail, so it
  // is a test of its own: with a part on top it passed 30 s at the pre-push hook's background priority (GitLab #4033).
  it("follows the finding text of the first producer", () => {
    tree ??= analyse(producers);
    tree.visit(producers.slice(0, 1));
  });
  it.each(Array.from({ length: PARTS }, (_, part) => part))("follows the finding text of producer part %i", (part) => {
    tree ??= analyse(producers);
    tree.visit(producers.slice(1).filter((_, index) => index % PARTS === part));
  });

  it("finds no source text in finding text outside the listed rows, and every listed row still", () => {
    expect(tree, "the parts above ran").toBeDefined();
    for (const field of SINK_FLOOR) expect(tree!.sinks, `sink ${field}`).toContain(field);
    const found = Object.fromEntries([...tree!.rows()].sort(([a], [b]) => a.localeCompare(b)));
    const listed = listedRowsWhere(inProducerDirectory);
    const listedRows = new Set(Object.values(listed).flat());
    const unlisted = [...new Set(Object.values(found).flat())].filter((row) => !listedRows.has(row)).sort();
    expect(cutByWrite(tree!, producers, unlisted), WRITE_CUT_MESSAGE).toEqual([]);
    expect(found).toEqual(listed);
  });

  // GitLab #2788, #2801: pull request 29 handed workspaceNextDeclarations a spread-and-override literal
  // (`[{ ...own, label: manifest }]`). Typed by the parameter, it wrote that parameter's `label`, so the writes-only
  // walk followed `manifest.label` through that write only, and every listed row that had reached the parameter's
  // callers' manifests vanished, with no read removed. Planted beside the real tree, the shape must leave every
  // listed row found, and with the rows it cuts from the writes-only walk deleted from the list, the guard must
  // name each of them as cut by a write.
  it("keeps the listed rows pull request 29's literal cuts from the writes-only walk, and names them as cut by a write when deleted (GitLab #2788, #2801)", () => {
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
    expect(listed.filter((row) => !found.has(row)), "the planted write cuts no listed row from the check's reading").toEqual([]);
    const kept = new Set(listed.filter((row) => !route.includes(row)));
    expect(cutByWrite(analysis, sinkFiles, [...found].filter((row) => !kept.has(row)).sort()), "deleted from the list, the rows entered through the workspace manifests, and only those, are named as cut by a write").toEqual(route);
  });

  // GitLab #2801: the writes-only walk entered osvUnavailableFinding's lockfile-read rows by `component.version`
  // (with `c.version` and `i.version`, 92 listed rows before GitLab #2801); the reading joins more of that trail into one
  // component and records other entry points for the same sink and source, so those keys are not rows of the reading
  // and are not listed. A write of the invocation's `reason` cuts that route from the writes-only walk. Planted, it
  // must cut no listed row from the reading, and the listed rows of the same sink and source that it cuts from the
  // writes-only walk, deleted from the list, must be named as cut by a write.
  it("keeps the rows a write on the component.version route cuts from the writes-only walk, and names them as cut by a write when deleted (GitLab #2801)", () => {
    const file = join(ROOT, "src", "scan", "dependencies.ts");
    const text = ts.sys.readFile(file);
    if (text === undefined) throw new Error(`${file} was not read`);
    expect(text, "an OSV invocation still declares an optional reason").toMatch(/invocations: \{ path: string; [^}]*reason\?: string \}\[\];/);
    const planted = `${text}\nexport function plantedInvocationReason(invocation: OsvAssessment["invocations"][number], reason: string): void { invocation.reason = reason; }\n`;
    const sink = "src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile: file.read: ";
    const listed = Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([row]) => row)).filter((row) => row.startsWith("src/scan/dependencies.ts#")).sort();
    const before = (tree ?? analyse(producers)).writesOnlyRows([file]);
    const versionRows = [...before].filter((row) => row.startsWith(sink) && row.endsWith(" [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: component.version]"));
    expect(versionRows.length, "the writes-only walk enters the sink's lockfile-read rows by component.version").toBeGreaterThan(0);
    expect(versionRows.filter((row) => listed.includes(row)), "the reading gives those rows other entry points, so none is listed").toEqual([]);
    const analysis = analyse(producers, new Map([[file, planted]]));
    analysis.visit([file]);
    const found = new Set([...analysis.rows().values()].flat());
    expect(listed.filter((row) => !found.has(row)), "the planted write cuts no listed row from the check's reading").toEqual([]);
    const after = analysis.writesOnlyRows([file]);
    expect(versionRows.filter((row) => after.has(row)), "the planted write cuts the component.version rows from the writes-only walk").toEqual([]);
    const cut = listed.filter((row) => row.startsWith(sink) && before.has(row) && !after.has(row));
    expect(cut.length, "the planted write cuts listed rows of the same sink and source from the writes-only walk").toBeGreaterThan(0);
    const kept = new Set(listed.filter((row) => !cut.includes(row)));
    expect(cutByWrite(analysis, [file], [...found].filter((row) => !kept.has(row)).sort()), "deleted from the list, each is named as cut by a write").toEqual(cut);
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

  // GitLab #3845: src/definer-review.ts is outside the producer directories, and the walk loses a migration's function
  // body in parseDefinerFunctions (KNOWN LIMITS: a first-party parser's result), so the review's quote of the body gave
  // no row. Its evidence now ends at the shared step. Read as a producer here, beside a planted caller that hands it a
  // file's text as the body, it must give no row, and must give the row once the step is taken out.
  it("ends the definer review's quote of a function body at the shared step (GitLab #3845)", () => {
    const file = join(ROOT, "src", "definer-review.ts");
    const text = ts.sys.readFile(file);
    if (text === undefined) throw new Error(`${file} was not read`);
    const converted = "redactedSqlText(fn.body.trim())";
    expect(text.split(converted), "the evidence quotes the body through the shared step, once").toHaveLength(2);
    const caller = join(PLANT_DIRECTORY, "definer-body-caller.ts");
    const planted = `import { readFileSync } from "node:fs";\nimport { definerReviewFindings } from "../../definer-review.js";\nexport const found = definerReviewFindings([{ schema: "public", name: "f", argNames: [], exposedTo: [], body: readFileSync("m.sql", "utf8") }]);\n`;
    const rowsWith = (source: string): string[] => {
      const analysis = analyse([file, caller], new Map([[file, source], [caller, planted]]));
      analysis.visit([file]);
      return [...analysis.rows().values()].flat();
    };
    expect(rowsWith(text)).toEqual([]);
    expect(rowsWith(text.replace(converted, "fn.body.trim()")), "the body put back raw is a row").toEqual(["src/definer-review.ts#definerReviewFindings <- (module): file.read: readFileSync(\"m.sql\", \"utf8\")"]);
  });

  // GitLab #3848: four more quotes of a client's SQL the walk gives no row for, each now ended at the shared step. Two take
  // their SQL from a caller (a live database's rows, a parsed migration), so a planted caller hands them a file's text; the
  // other two lose it in a first-party parser inside the producer itself, so the read is planted there. Each sink
  // must give no row as converted, and the named row once its step is taken out. Only the sink's own rows are read: a
  // plant that writes a policy's clause also reaches checkMigrationRlsInitplanStatic, which prints only the call names it matched.
  it.each([
    {
      name: "the pg_cron command", path: "src/scan/supabase-config.ts", converted: "redactedSqlText(job.command)", raw: "job.command", sink: "checkCronJobs",
      caller: `import { checkCronJobs } from "../supabase-config.js";\nexport const found = checkCronJobs([{ jobid: 1, schedule: "", command: readFileSync("m.sql", "utf8"), nodename: "", database: "", username: "", active: true, isSuperuser: false }], ["f"]);\n`,
    },
    {
      name: "a policy's USING clause", path: "src/rls-policy-review.ts", converted: 'redactedSqlBlanked(r.qualSource ?? r.qual ?? "(none)", r.qual ?? "(none)")', raw: 'r.qual ?? "(none)"', sink: "policyReviewFindings",
      caller: `import { policyReviewFindings } from "../../rls-policy-review.js";\nexport const found = policyReviewFindings([{ schema: "public", table: "t", name: "p", cmd: "ALL", qual: readFileSync("m.sql", "utf8"), withCheck: null }], { tenantKey: "tenant_id" });\n`,
    },
    {
      name: "a policy's WITH CHECK clause", path: "src/rls-policy-review.ts", converted: 'redactedSqlBlanked(r.withCheckSource ?? r.withCheck ?? "(none)", r.withCheck ?? "(none)")', raw: 'r.withCheck ?? "(none)"', sink: "policyReviewFindings",
      caller: `import { policyReviewFindings } from "../../rls-policy-review.js";\nexport const found = policyReviewFindings([{ schema: "public", table: "t", name: "p", cmd: "ALL", qual: null, withCheck: readFileSync("m.sql", "utf8") }], { tenantKey: "tenant_id" });\n`,
    },
    {
      name: "a storage policy's USING clause", path: "src/scan/supabase-static.ts", converted: "redactedSqlBlanked(p.qualSource ?? p.qual, p.qual)", raw: "p.qual", sink: "checkMigrationStorageBuckets",
      plant: ["if (p.qual === null || CALLER_PREDICATE.test(p.qual)) continue;", `if (p.qual === null || CALLER_PREDICATE.test(p.qual)) continue;\n    p.qual = readFileSync("m.sql", "utf8");`],
    },
    {
      name: "a BYPASSRLS role statement", path: "src/scan/supabase-static.ts", converted: "redactedSqlText(m.text.trim())", raw: "m.text.trim()", sink: "checkMigrationRlsBypass",
      plant: ["const role = quoteIdentifier(m.role);", `const role = quoteIdentifier(m.role);\n      m.text = readFileSync("m.sql", "utf8");`],
    },
  ])("ends the quote of $name at the shared step (GitLab #3848)", ({ path, converted, raw, sink, caller, plant }) => {
    const file = join(ROOT, path);
    const text = ts.sys.readFile(file);
    if (text === undefined) throw new Error(`${file} was not read`);
    expect(text.split(converted), "the evidence quotes the SQL through the shared step, once").toHaveLength(2);
    if (plant) expect(text.split(plant[0]!), "the plant has one place to go").toHaveLength(2);
    const callerFile = join(PLANT_DIRECTORY, "sql-quote-caller.ts");
    const planted = `import { readFileSync } from "node:fs";\n${caller ?? "export {};\n"}`;
    const rowsWith = (source: string): string[] => {
      const analysis = analyse([file, callerFile], new Map([[file, plant ? source.replace(plant[0]!, plant[1]!) : source], [callerFile, planted]]));
      analysis.visit([file]);
      return [...analysis.rows().values()].flat().filter((row) => row.startsWith(`${path}#${sink} <- `) && row.includes('readFileSync("m.sql", "utf8")'));
    };
    expect(rowsWith(text)).toEqual([]);
    const row = `${path}#${sink} <- ${caller ? "(module)" : sink}: file.read: readFileSync("m.sql", "utf8")`;
    expect(rowsWith(text.replace(converted, raw)), "the SQL put back raw is a row").toEqual([row]);
  });

  it("gives every listed row a reason that is used", () => {
    const used = new Set(Object.values(NOT_YET_CONVERTED).flatMap((listedRows) => listedRows.map(([, reason]) => reason)));
    expect([...used].sort()).toEqual(Object.keys(REASONS).sort());
  });

  it("gives a reason that names a GitLab issue only to rows on a route that reason was given for (63-R1-1, 63-R2-1)", () => {
    const issueReasons = (Object.keys(REASONS) as Reason[]).filter((reason) => /GitLab #\d+/.test(REASONS[reason])).sort();
    expect(Object.keys(ISSUE_REASON_ROUTES).sort(), "every reason that names a GitLab issue has its routes pinned").toEqual(issueReasons);
    expect(issueRouteOutside(Object.values(NOT_YET_CONVERTED).flat()), "rows that carry an issue's reason on a route that reason was not given for; give them a reason that says what their source is (unread, text, …)").toEqual([]);
  });
});

// GitLab #3333: the producers outside the two directories, each followed on its own (PRODUCERS ELSEWHERE).
describe("source text in the finding text of producers outside src/detectors and src/scan (GitLab #3333)", () => {
  const files = sourceFiles(["src"]);
  // Derived here so each producer is a test of its own; the program is not kept, so the first suite has its memory.
  const builders = findingBuilders(programOver(files, new Map()), files);
  const producers = builders.producers.filter((file) => !inProducerDirectory(repoPathOf(file)));
  let program: ts.Program | undefined;

  it("derives them from the code, and lists a row only for one of them", () => {
    const paths = producers.map(repoPathOf);
    expect(paths, "producers known to be outside the two directories").toEqual(expect.arrayContaining(["src/capacity-findings.ts", "src/dynamic-validate.ts", "src/pentest/report.ts"]));
    expect(listedRowsWhere((row) => !inProducerDirectory(row) && !paths.includes(row.slice(0, row.indexOf("#"))))).toEqual({});
  });

  it("examines every other module that builds a finding, or names it with the reason it does not (371-R1-1)", () => {
    expect(unaccounted(builders.others), "these build a finding only in a shape this check does not follow: follow them, or name them in NOT_FOLLOWED with a reason").toEqual([]);
    const outside = builders.others.map(repoPathOf);
    expect(Object.keys(NOT_FOLLOWED).filter((path) => !outside.includes(path)), "named in NOT_FOLLOWED, but no longer such a module: take it out").toEqual([]);
  });

  it.each(producers.map(repoPathOf))("finds no source text outside the listed rows in %s, and every listed row still", (path) => {
    tree = undefined;
    program ??= programOver(files, new Map());
    const file = join(ROOT, path);
    const analysis = analyse([file], new Map(), "source", program, findingFields(program));
    analysis.visit([file]);
    const listed = listedRowsWhere((row) => row.startsWith(`${path}#`));
    const listedRows = new Set(Object.values(listed).flat());
    const found = Object.fromEntries([...analysis.rows()].map(([source, rows]): [string, string[]] => [source, [...new Set(rows.map((row) => outsideRow(path, row)))].sort()]));
    // Each printed as `<source file>: <row>`: the list is keyed by the source file.
    expect(Object.entries(found).flatMap(([source, rows]) => rows.filter((row) => !listedRows.has(row)).map((row) => `${source}: ${row}`)).sort(), `source text in the finding text of ${path}, a producer outside src/detectors and src/scan: print it through the shared step, or have the row reviewed and listed with its reason`).toEqual([]);
    expect(found).toEqual(listed);
  });
});

// A row's entry point as it is written at the row's end: `[wider walk via <file>#<function>: <expression>]`, a bare
// `[wider walk]` (a route that names no entry), or "" for a row the strict walk finds.
function entryPoint(row: string): string {
  const at = row.indexOf(" [wider walk");
  return at < 0 ? "" : row.slice(at + 1);
}

// A row's route: its sink (`<file>#<function>`), the function its source is in, and its entry point, as
// `<sink> <- <source function>` with ` <entry point>` after it when the row names one.
function routeOf(row: string): string {
  const arrow = row.indexOf(" <- ");
  const source = row.slice(arrow + 4);
  const entry = entryPoint(row);
  return `${row.slice(0, arrow)} <- ${source.slice(0, source.indexOf(": "))}${entry === "" ? "" : ` ${entry}`}`;
}

// The listed rows whose reason names a GitLab issue and whose route is not one that reason was given for.
function issueRouteOutside(rows: readonly (readonly [string, Reason])[]): string[] {
  return rows.filter(([row, reason]) => {
    const routes = ISSUE_REASON_ROUTES[reason];
    return routes !== undefined && !routes.includes(routeOf(row));
  }).map(([row, reason]) => `${reason}: ${row}`);
}

// 63-R1-1, 63-R2-1: a reason that names a GitLab issue makes its row that issue's work (above REASONS), so it is given
// only to rows whose entry carries the value the issue is about, and to the bare rows of a route that names no entry.
// These are the routes (sink, source function and entry point) each such reason was given to when it was chosen. A row
// with one of these reasons on any other route fails, whatever its entry point: a bare, strict or shared entry on
// another sink or from another source function is caught as well. Giving a reason to a new route is an edit here,
// made after reading what that route carries.
const ISSUE_REASON_ROUTES: Partial<Record<Reason, readonly string[]>> = {
  keyParts: [
    "src/scan/common.ts#mechanicalFinding <- compositionOf",
    "src/scan/dep-review-queue.ts#dependencyReviewQueueFinding <- compositionOf",
    "src/scan/idempotency.ts#projectWideOperationContractFindings <- compositionOf",
    "src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings <- compositionOf",
  ],
  pnpmVersion: [
    "src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/manifest-osv.ts#checkManifestOsvAdvisories <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]",
    "src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/manifest-osv.ts#coverageRow <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]",
    "src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/supply-chain.ts#checkLicenseCompliance <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]",
    "src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/supply-chain.ts#licenseCoverageFinding <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]",
    "src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/supply-chain.ts#metadataAssessmentFinding <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile [wider walk via src/sbom.ts#licenseCandidateIdentity: candidate.version]",
    "src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#baseCoordinate: candidate.version]",
    "src/scan/supply-chain.ts#resolveCandidate <- readOpenedRegularFile [wider walk via src/scan/supply-chain.ts#resolveCandidate: version]",
  ],
  lockfileNames: [
    "src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]",
    "src/scan/dependencies.ts#osvUnavailableFinding <- readOpenedRegularFile [wider walk]",
    "src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile [wider walk via src/scan/dependencies.ts#inventoryOsvInputs: parsed.components]",
    "src/scan/supply-chain.ts#supplyChainScopeFinding <- readOpenedRegularFile [wider walk]",
  ],
  nextVersion: [
    "src/scan/mw-sole-authz.ts#unrecognizedDisclosure <- lockedNext [wider walk]",
  ],
  dependencyName: [
    "src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]",
    "src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]",
    "src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]",
    "src/scan/supply-chain.ts#checkNonRegistryDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]",
    "src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]",
    "src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#buildNestedSupply: manifest.label]",
    "src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]",
    "src/scan/supply-chain.ts#checkUnpinnedDependencies <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#supplyPopulation: manifest.label]",
  ],
  script: [
    "src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#(module): context.workspace.manifests]",
    "src/scan/supply-chain.ts#checkInstallScripts <- readOpenedRegularFile [wider walk via src/scan/mechanical-dependency-registry.ts#nestedManifestsAt: collectWorkspaceManifests(dir).manifests]",
  ],
  callee: [
    "src/detectors/test-intent.ts#detectAssertionFree <- visit [wider walk]",
  ],
};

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
// GitLab #2801 (operator ruling 2026-12-10) made the reading follow a written declared property to the object it is
// read from as well. It added 8568 rows, every one a `[wider walk]` row, and dropped 92 rows whose entry point the
// reading records differently (`component.version`, `c.version`, `i.version`). An added row took only a reason that
// says what its source is (`name`, `imports`, `text`, `comment`, `unread`), in this order: the one the listed rows with
// the same source and the same named entry point agree on; else the one the listed rows with the same sink and source
// agree on; else the one the listed rows of the same source agree on; else `unread` for a file read, a child's output
// or a TypeScript text function, and `text` for a `{ path, text }` input. A reason that names an issue, or describes
// what one entry point carries or how one sink prints (`pnpmVersion`, `script`, `lockfileNames`, `nextVersion`,
// `dependencyName`, `strip`, `callee`, `keyParts`, `rethrow`, `pattern`), went to no added row (63-R1-1): an added row
// enters by another route, which that reason does not describe. ISSUE_REASON_ROUTES (above) holds the rule for the
// reasons that name an issue.
// A row whose sink is anywhere else is GitLab #3842 (operator ruling 2026-12-28, GitLab #3333). The rows of
// src/capacity-findings.ts are `pattern`: every text its findings print goes through its redactText. The other
// reasons there were assigned by rule and not by reading the row: the one the listed rows of the same source agree on,
// when it is one of the five that say what a source is; else `text` for a `{ path, text }` input; else `unread`.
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

// The rows themselves are in src/evidence-source-text-rows.json, `{ "<source file>": [["<row>", "<reason>"], …] }` with one
// row per line (GitLab #2801). The list is over 1 MB, the largest file GitHub's contents API serves, and the acceptance
// gate reads every test file a pull request changes through that API, so it is kept out of this file.
const NOT_YET_CONVERTED = ((): Record<string, [string, Reason][]> => {
  const rows = ts.sys.readFile(ROWS_FILE);
  if (rows === undefined) throw new Error(`${ROWS_FILE} was not read`);
  return JSON.parse(rows) as Record<string, [string, Reason][]>;
})();
