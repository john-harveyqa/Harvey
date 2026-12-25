// GitLab #2355: Supabase's `auth.getSession()` is not a check of the caller. On the server it returns the
// session stored in the request's cookie without asking Supabase Auth, so a forged or stale cookie passes
// (operator ruling 2026-11-27 on GitLab #2283, first applied in src/scan/mw-sole-authz.ts). The Server
// Action checks, leftover-auth and auth-guard-discovery recognise a check by its text, so each asks this
// class for the text that may still count: the code with every getSession it traces to a Supabase client
// blanked out, and with every call blanked out to an application function whose only check is one.
//
// It only takes credit away, and only from a read it traces (BindingReader.supabaseMember). A getSession
// on anything else (next-auth, better-auth, a client built in a module the scan does not hold) keeps the
// credit it had.

import ts from "typescript";
import { BindingReader, calleeLabel } from "../scan/mw-sole-authz.js";
import { GateResolver, stripLiteralsAndComments, type PathAlias } from "./app-router.js";
import { parse, type SourceInput } from "./common.js";
import { SOURCE_FILE } from "./load-sources.js";

const HELPER_HOPS = 4;
// A session read whose token is then verified is a check: `jwtVerify(session.access_token, key)`.
const TOKEN_VERIFIER = /^(?:jwtVerify|verify(?:Jwt|Token|AccessToken|IdToken))$/i;
const VERIFYING_NAME = /verif|introspect|validate/i;

type FunctionDecl = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
const isFunctionDecl = (n: ts.Node): n is FunctionDecl => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n);

function calleeText(call: ts.CallExpression): string | undefined {
  const c = call.expression;
  return ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : undefined;
}

function verifiesToken(node: ts.Node): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found) return;
    if (ts.isCallExpression(n)) {
      const name = calleeText(n) ?? "";
      const onJwt = name === "verify" && ts.isPropertyAccessExpression(n.expression) && /^(?:jwt|jsonwebtoken)$/i.test(n.expression.expression.getText());
      if (onJwt || TOKEN_VERIFIER.test(name) || (VERIFYING_NAME.test(name) && n.arguments.some((a) => /\baccess_token\b/.test(a.getText())))) found = true;
    }
    if (!found) ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

export class UnverifiedSessionReads {
  private readonly bindings: BindingReader;
  private readonly possible: boolean;
  private readonly texts = new Map<RegExp, Map<ts.Node, string>>();
  private readonly judged = new Map<RegExp, Map<ts.Node, boolean>>();
  private readonly open = new Set<ts.Node>();
  private readonly openParams = new Set<ts.Node>();
  private readonly params = new Map<ts.Node, boolean>();
  // Counts the answers a cycle cut short: a function or parameter met again while it is being judged adds
  // nothing of its own, so the rest of the cycle decides. An answer computed while one was cut depends on
  // where the walk started, so it is not kept.
  private cuts = 0;
  private callIndex: Map<string, { path: string; call: ts.CallExpression }[]> | undefined;

  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    aliases: PathAlias[],
    private readonly gates: GateResolver,
  ) {
    // An import the scan does not resolve to a file is read as the package it names.
    this.bindings = new BindingReader(sources, new Set(sources.keys()), aliases, { isLibrary: (_path, module) => !/^[./]/.test(module) });
    this.possible = [...sources.values()].some((sf) => sf.text.includes("getSession"));
  }

  source(path: string): ts.SourceFile | undefined {
    return this.sources.get(path);
  }

  /** Whether `node` makes a check `pattern` names, itself or in a helper that can deny or whose result it uses, once every cookie-only read is set aside. */
  credits(pattern: RegExp, path: string, node: ts.Node): boolean {
    return pattern.test(this.text(pattern, path, node)) || this.gates.gateWhere((sf, n) => pattern.test(this.text(pattern, sf.fileName, n)), path, node) !== undefined;
  }

  /** `node`'s code with literals, comments and every cookie-only session read blanked out, positions preserved. */
  text(pattern: RegExp, path: string, node: ts.Node): string {
    const sf = this.sources.get(path);
    if (sf === undefined) return "";
    const memo = this.texts.get(pattern) ?? new Map<ts.Node, string>();
    this.texts.set(pattern, memo);
    const known = memo.get(node);
    if (known !== undefined) return known;
    const cuts = this.cuts;
    const chars = stripLiteralsAndComments(sf, node).split("");
    const start = node.getStart(sf);
    const blank = (n: ts.Node) => {
      for (let i = n.getStart(sf) - start; i < n.getEnd() - start; i++) if (chars[i] !== "\n") chars[i] = " ";
    };
    const verified = !this.possible || verifiesToken(node);
    const visit = (n: ts.Node): void => {
      // A whole file is read for the names it uses, so an import of one is not a use of it.
      if (ts.isImportDeclaration(n)) return blank(n);
      if (this.isRead(path, n)) return blank(n);
      if (ts.isCallExpression(n) && this.refuses(pattern, path, n)) blank(n.expression);
      const declared = ts.isFunctionDeclaration(n) ? { name: n.name, fn: n } : ts.isVariableDeclaration(n) && n.initializer && isFunctionDecl(n.initializer) ? { name: n.name, fn: n.initializer } : undefined;
      if (declared?.name && pattern.test(`${declared.name.getText(sf)}()`) && this.onlyUnverified(pattern, path, declared.fn)) blank(declared.name);
      ts.forEachChild(n, visit);
    };
    if (!verified) visit(node);
    const text = chars.join("");
    if (this.cuts === cuts) memo.set(node, text);
    return text;
  }

  /** Whether `call` is a cookie-only read, or a call `pattern` names to an application function whose only check is one. */
  refuses(pattern: RegExp, path: string, call: ts.CallExpression): boolean {
    if (!this.possible) return false;
    if (this.isRead(path, call.expression)) return true;
    const name = calleeText(call);
    if (name === undefined || !pattern.test(`${name}()`)) return false;
    const target = this.gates.resolveCall(path, call);
    return target !== undefined && this.onlyUnverified(pattern, target.path, target.node);
  }

  /** The first cookie-only read `node` makes, itself or in a function it calls, as "`callee()` at path:line". */
  read(path: string, node: ts.Node, hops = HELPER_HOPS, seen = new Set<ts.Node>()): string | undefined {
    const sf = this.sources.get(path);
    if (!this.possible || sf === undefined || seen.has(node) || verifiesToken(node)) return undefined;
    seen.add(node);
    let found: string | undefined;
    const calls: ts.CallExpression[] = [];
    const visit = (n: ts.Node): void => {
      if (found !== undefined) return;
      if (ts.isCallExpression(n)) {
        if (this.isRead(path, n.expression)) found = `\`${calleeLabel(n.expression).slice(0, 80)}()\` at ${sf.fileName}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
        calls.push(n);
      }
      ts.forEachChild(n, visit);
    };
    visit(node);
    for (const call of hops > 0 ? calls : []) {
      if (found !== undefined) break;
      const target = this.gates.resolveCall(path, call);
      if (target !== undefined) found = this.read(target.path, target.node, hops - 1, seen);
    }
    return found;
  }

  /** The sentence a finding adds when `node` reads the session this way; empty when it does not. */
  note(path: string, node: ts.Node): string {
    const read = this.read(path, node);
    return read === undefined
      ? ""
      : ` It reads the session with Supabase ${read}, which this pass does not count as a check: on the server auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes. auth.getUser() and auth.getClaims() verify it (GitLab #2283, GitLab #2355).`;
  }

  // An application function that reads the session this way and makes no other check `pattern` names. Its
  // body is read, not its declaration: `requireUser` is not a check for being called that.
  private onlyUnverified(pattern: RegExp, path: string, fn: ts.Node): boolean {
    const memo = this.judged.get(pattern) ?? new Map<ts.Node, boolean>();
    this.judged.set(pattern, memo);
    const known = memo.get(fn);
    if (known !== undefined) return known;
    if (this.open.has(fn)) {
      this.cuts++;
      return true;
    }
    const cuts = this.cuts;
    this.open.add(fn);
    const only = this.read(path, fn) !== undefined && !this.credits(pattern, path, (isFunctionDecl(fn) ? fn.body : undefined) ?? fn);
    this.open.delete(fn);
    if (this.cuts === cuts) memo.set(fn, only);
    return only;
  }

  private isRead(path: string, n: ts.Node): boolean {
    if (!this.possible) return false;
    const target = ts.isBindingElement(n) ? n.name : n;
    const member = (ts.isPropertyAccessExpression(target) && target.name.text === "getSession") || (ts.isElementAccessExpression(target) && ts.isStringLiteralLike(target.argumentExpression) && target.argumentExpression.text === "getSession");
    const called = ts.isIdentifier(target) && (target !== n || (ts.isCallExpression(n.parent) && n.parent.expression === n));
    if (!member && !called) return false;
    return this.bindings.supabaseMember(path, target as ts.Expression, ["auth", "getSession"], { has: (param) => this.isClient(param) });
  }

  // A parameter that holds a Supabase client: one typed with a type a Supabase package exports, or one
  // every call the scan resolves to its function passes a client it traces.
  private isClient(param: ts.Node): boolean {
    if (!ts.isParameter(param) || !isFunctionDecl(param.parent)) return false;
    const known = this.params.get(param);
    if (known !== undefined) return known;
    if (this.openParams.has(param)) {
      this.cuts++;
      return true;
    }
    const cuts = this.cuts;
    this.openParams.add(param);
    const fn = param.parent;
    const index = fn.parameters.indexOf(param);
    const name = fn.name?.text ?? (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name) ? fn.parent.name.text : undefined);
    const typed = param.type !== undefined && ts.isTypeReferenceNode(param.type) && ts.isIdentifier(param.type.typeName) && importedFromSupabase(param.getSourceFile(), param.type.typeName.text);
    const calls = typed || name === undefined ? [] : this.callsOf(fn, name);
    const client = typed || (calls.length > 0 && calls.every(({ path, call }) => {
      const arg = call.arguments[index];
      return arg !== undefined && this.bindings.supabaseMember(path, arg, [], { has: (p) => this.isClient(p) });
    }));
    this.openParams.delete(param);
    if (this.cuts === cuts) this.params.set(param, client);
    return client;
  }

  private callsOf(fn: ts.Node, name: string): { path: string; call: ts.CallExpression }[] {
    if (this.callIndex === undefined) {
      const index = new Map<string, { path: string; call: ts.CallExpression }[]>();
      for (const [path, sf] of this.sources) {
        const visit = (n: ts.Node): void => {
          const callee = ts.isCallExpression(n) ? calleeText(n) : undefined;
          if (callee !== undefined) {
            const calls = index.get(callee) ?? [];
            calls.push({ path, call: n as ts.CallExpression });
            index.set(callee, calls);
          }
          ts.forEachChild(n, visit);
        };
        visit(sf);
      }
      this.callIndex = index;
    }
    return (this.callIndex.get(name) ?? []).filter(({ path, call }) => this.gates.resolveCall(path, call)?.node === fn);
  }
}

function importedFromSupabase(sf: ts.SourceFile, name: string): boolean {
  return sf.statements.some((s) => {
    const named = ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text.startsWith("@supabase/") ? s.importClause?.namedBindings : undefined;
    return named !== undefined && ts.isNamedImports(named) && named.elements.some((el) => el.name.text === name);
  });
}

/** The reader over a scan's files, or undefined when none of them mentions getSession. */
export function supabaseSessionReads(files: readonly SourceInput[], aliases: readonly PathAlias[]): UnverifiedSessionReads | undefined {
  if (!files.some((f) => f.text.includes("getSession") && SOURCE_FILE.test(f.path))) return undefined;
  const sources = new Map(files.filter((f) => SOURCE_FILE.test(f.path)).map((f) => [f.path, parse(f.path, f.text)]));
  return new GateResolver(sources, [...aliases]).sessionReads;
}
