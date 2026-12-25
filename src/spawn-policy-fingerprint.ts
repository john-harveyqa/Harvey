// The fingerprint src/secret-spawn-policy.json binds a source file with. One function, so that the guard
// (src/secret-spawn-guard.test.ts) and the merge gate's carry-over (src/review-policy-merge.ts, GitLab #3495) hold a
// row to the same value. It parses and prints source text; it runs none of it.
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

// Fingerprint version 2 (GitLab #1895): a source anchor binds the SHA-256 of its AST printed with
// comments removed, by the printer call keys already use. A comment edit, or a whitespace edit that
// keeps each block on one line or several, leaves the audit valid; any token change, a shebang
// included, still makes the row stale. A `//` inside a string is a token, not a comment. A non-source
// anchor (SQL, JSON) or a source the parser rejects binds its raw bytes, as version 1 did for every
// anchor. Not covered: a spawn whose argv embeds a function's own text (`fn.toString()`) would see a
// comment edit that this fingerprint ignores, so such an input must be bound some other way.
export const FINGERPRINT_VERSION = 2;
const fingerprints = new Map<string, string>();
export function sourceFingerprint(path: string, text: string, parsed?: { source: ts.SourceFile; syntaxErrors: readonly ts.Diagnostic[] }): string {
  if (!SOURCE_EXTENSIONS.has(extname(path))) return sha256(text);
  const key = `${path}\0${sha256(text)}`;
  let fingerprint = fingerprints.get(key);
  if (fingerprint === undefined) {
    // The printer keeps a literal's source spelling ('a' vs "a", 0x10 vs 16) only for a node with a
    // parent pointer, and parsedSource's program.getTypeChecker() call is what binds those pointers.
    // Parse without it and the printer normalises literals, so a large share of the policy's anchors go
    // stale at once (GitLab #1899); keep the checker call or set parent nodes some other way.
    const { source, syntaxErrors } = parsed ?? parsedSource(path, text);
    fingerprint = syntaxErrors.length > 0 ? sha256(text) : sha256(ts.createPrinter({ removeComments: true }).printFile(source));
    fingerprints.set(key, fingerprint);
  }
  return fingerprint;
}
