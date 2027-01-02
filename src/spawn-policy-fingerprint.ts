// The stamp the audited spawn policy binds a source file with (GitLab #3780). One function, so that the guard
// (src/secret-spawn-guard.test.ts), the merge gate (src/cli/review-scope.ts) and its carry-over (src/review-policy-merge.ts,
// GitLab #3495) hold a file to the same value. It parses and prints source text; it runs none of it.
import { createHash } from "node:crypto";
import { extname, resolve } from "node:path";
import ts from "typescript";

export const SOURCE_EXTENSIONS: ReadonlySet<string> = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

export function parsedSource(path: string, text: string): { source: ts.SourceFile; checker: ts.TypeChecker; syntaxErrors: readonly ts.Diagnostic[] } {
  // An embedded template key (`file.ts#template:NAME`) has no source extension; parse it as CommonJS.
  const filename = resolve("/spawn-policy-source", SOURCE_EXTENSIONS.has(extname(path)) ? path : `${path}.cjs`);
  // Node files have a module scope, including CommonJS. Script-mode globalThis has a
  // synthetic TS symbol that otherwise hides a real top-level lexical shadow.
  const options: ts.CompilerOptions = { target: ts.ScriptTarget.Latest, module: ts.ModuleKind.ESNext, moduleDetection: ts.ModuleDetectionKind.Force, allowJs: true, noLib: true, noResolve: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.fileExists = (name) => name === filename;
  host.readFile = (name) => name === filename ? text : undefined;
  const program = ts.createProgram([filename], options, host);
  const source = program.getSourceFile(filename)!;
  return { source, checker: program.getTypeChecker(), syntaxErrors: program.getSyntacticDiagnostics(source) };
}

// What a source file is bound by is its AST printed with comments removed (GitLab #1895), by the printer call keys already
// use. A comment edit, or a whitespace edit that keeps each block on one line or several, leaves the audit valid; any token
// change, a shebang included, still makes the stamp stale. A `//` inside a string is a token, not a comment. A non-source
// anchor (SQL, JSON) or a source the parser rejects binds its raw text. Not covered: a spawn whose argv embeds a function's
// own text (`fn.toString()`) would see a comment edit that this ignores, so such an input must be bound some other way.
type Parsed = { source: ts.SourceFile; syntaxErrors: readonly ts.Diagnostic[] };
const rawText = (path: string): boolean => !SOURCE_EXTENSIONS.has(extname(path));

/** Version 2, one digest of the whole printed file: what every row held before GitLab #3780. Only the layout converter reads it. */
export function sourceFingerprintV2(path: string, text: string): string {
  if (rawText(path)) return sha256(text);
  const { source, syntaxErrors } = parsedSource(path, text);
  return syntaxErrors.length > 0 ? sha256(text) : sha256(ts.createPrinter({ removeComments: true }).printFile(source));
}

/** What a stamp calls a top-level statement: its kind and the names it declares, on one line of printable ASCII. */
function statementName(statement: ts.Statement, source: ts.SourceFile): string {
  const from = (node: ts.ImportDeclaration | ts.ExportDeclaration): string => (node.moduleSpecifier ? ` ${node.moduleSpecifier.getText(source)}` : "");
  const named = (kind: string, name: ts.Node | undefined): string => (name ? `${kind} ${name.getText(source)}` : kind);
  const name =
    ts.isImportDeclaration(statement) ? `import${from(statement)}`
    : ts.isExportDeclaration(statement) ? `export${from(statement)}`
    : ts.isFunctionDeclaration(statement) ? named("function", statement.name)
    : ts.isClassDeclaration(statement) ? named("class", statement.name)
    : ts.isInterfaceDeclaration(statement) ? named("interface", statement.name)
    : ts.isTypeAliasDeclaration(statement) ? named("type", statement.name)
    : ts.isEnumDeclaration(statement) ? named("enum", statement.name)
    : ts.isVariableStatement(statement) ? `variable ${statement.declarationList.declarations.map((d) => d.name.getText(source)).join(", ")}`
    : ts.isExpressionStatement(statement) && ts.isCallExpression(statement.expression) ? `call ${statement.expression.expression.getText(source)}`
    : ts.SyntaxKind[statement.kind]!;
  return name.replace(/\s+/g, " ").replace(/[^ -~]/g, "?").slice(0, 100).trimEnd();
}

/**
 * The printed file cut into named parts that, put back together, are exactly the text version 2 hashed: one part for each
 * top-level statement, after one for whatever the printer writes before the first (a shebang). So a list of their digests
 * matches only when the whole printed file does. Where the statements do not add up to the file, the file is one part.
 */
export function printedParts(path: string, text: string, parsed?: Parsed): { name: string; text: string }[] {
  if (rawText(path)) return [{ name: "raw text", text }];
  // The printer keeps a literal's source spelling ('a' vs "a", 0x10 vs 16) only for a node with a parent pointer, and
  // parsedSource's program.getTypeChecker() call is what binds those pointers. Parse without it and the printer normalises
  // literals, so a large share of the policy's stamps go stale at once (GitLab #1899).
  const { source, syntaxErrors } = parsed ?? parsedSource(path, text);
  if (syntaxErrors.length > 0) return [{ name: "raw text", text }];
  const printer = ts.createPrinter({ removeComments: true });
  const whole = printer.printFile(source);
  const parts = source.statements.map((statement) => ({ name: statementName(statement, source), text: `${printer.printNode(ts.EmitHint.Unspecified, statement, source)}\n` }));
  const body = parts.map((part) => part.text).join("");
  if (parts.length === 0 || !whole.endsWith(body)) return [{ name: "whole file", text: whole }];
  const before = whole.slice(0, whole.length - body.length);
  return before === "" ? parts : [{ name: "before the first statement", text: before }, ...parts];
}

export const STAMP_HEADER = "version 3";
const stamps = new Map<string, string>();
/**
 * The stamp file of a source: the version, then for each part a digest line and a name line. Git merges two stamps whose
 * changed digests have an unchanged line between them, which the name lines are there to be.
 */
export function sourceStamp(path: string, text: string, parsed?: Parsed): string {
  const key = `${path}\0${sha256(text)}`;
  const known = stamps.get(key);
  if (known !== undefined) return known;
  const stamp = `${STAMP_HEADER}\n${printedParts(path, text, parsed).map((part) => `${sha256(part.text)}\n${part.name}\n`).join("")}`;
  stamps.set(key, stamp);
  return stamp;
}

/** One value for a whole stamp, which the guard compares a row's anchors by. */
export const stampDigest = (stamp: string): string => sha256(stamp);
