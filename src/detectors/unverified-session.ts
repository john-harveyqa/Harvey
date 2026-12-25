// GitLab #2355: Supabase's `auth.getSession()` is not a check of the caller. On the server it returns the
// session stored in the request's cookie without asking Supabase Auth, so a forged or stale cookie passes
// (operator ruling 2026-11-27 on GitLab #2283, first applied in src/scan/mw-sole-authz.ts). The Server
// Action checks, leftover-auth and auth-guard-discovery recognise a check by its text, so each asks this
// class for the text that may still count: the code with every getSession it traces to a Supabase client
// blanked out, and with every call blanked out to an application function whose only check is one. A read
// whose token the code hands to a verifier keeps its credit, and only that read (verifiersOf): the text and
// the list of check sites ask the same question, so neither can count a read the other sets aside.
//
// It only takes credit away, and only from a read it traces (BindingReader.supabaseMember). A getSession
// on anything else (next-auth, better-auth, a client built in a module the scan does not hold) keeps the
// credit it had.

import ts from "typescript";
import { BindingReader, calleeLabel, declarationOf } from "../scan/mw-sole-authz.js";
import { GateResolver, stripLiteralsAndComments, type PathAlias } from "./app-router.js";
import { parse, type SourceInput } from "./common.js";
import { SOURCE_FILE } from "./load-sources.js";

const HELPER_HOPS = 4;
// The expressions one verifier's argument may be followed through, and the member path it may grow to. Past
// either the value is not taken for the session's token, which reports.
const VALUE_BOUND = 400;
const KEY_BOUND = 8;

// A session read whose token the code then verifies is a check: `jwtVerify(session.access_token, key)`. The
// token is this path of what getSession() resolves to, so a verifier given anything else (a captcha answer,
// `session.user.id`) proves nothing about the session.
const TOKEN_PATH = "data.session.access_token";
// A call named like a verifier and given that token is taken for one, resolved or not.
const VERIFYING_NAME = /verif|introspect|validate/i;
const JWT_LIBRARY = /^(?:jose|jsonwebtoken|hono\/jwt|@node-rs\/jsonwebtoken|@tsndr\/cloudflare-worker-jwt)(?:\/|$)/;
const LIBRARY_VERIFY = /^(?:verify|verifySync|jwtVerify|compactVerify)$/;

type FunctionDecl = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
const isFunctionDecl = (n: ts.Node): n is FunctionDecl => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n);
interface CallAt { path: string; call: ts.CallExpression }

function calleeText(call: ts.CallExpression): string | undefined {
  const c = call.expression;
  return ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : undefined;
}

const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e) ? unwrap(e.expression) : e;

const CARRIES: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.PlusToken]);

// The keys a binding pattern takes to `name`: `{ data: { session: s } }` gives `["data", "session"]` for `s`.
function keysTo(pattern: ts.BindingName, name: string): string[] | undefined {
  if (ts.isIdentifier(pattern)) return pattern.text === name ? [] : undefined;
  for (const [i, el] of pattern.elements.entries()) {
    const below = ts.isOmittedExpression(el) ? undefined : keysTo(el.name, name);
    if (below === undefined || ts.isOmittedExpression(el)) continue;
    if (el.dotDotDotToken) return below;
    const key = el.propertyName ?? el.name;
    return ts.isArrayBindingPattern(pattern) ? [String(i), ...below] : ts.isIdentifier(key) || ts.isStringLiteral(key) ? [key.text, ...below] : undefined;
  }
  return undefined;
}

function returned(fn: ts.Node): ts.Expression[] {
  if (!isFunctionDecl(fn) || fn.body === undefined) return [];
  if (!ts.isBlock(fn.body)) return [fn.body];
  const out: ts.Expression[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isReturnStatement(n) && n.expression) out.push(n.expression);
    if (!ts.isFunctionLike(n)) ts.forEachChild(n, visit);
  };
  ts.forEachChild(fn.body, visit);
  return out;
}

// A verify function of a JWT library: its first argument is the token, and it throws on a bad one.
function libraryVerifier(sf: ts.SourceFile, call: ts.CallExpression): boolean {
  const c = call.expression;
  const from = (local: string) => {
    for (const s of sf.statements) {
      if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !JWT_LIBRARY.test(s.moduleSpecifier.text)) continue;
      const bindings = s.importClause?.namedBindings;
      if (s.importClause?.name?.text === local || (bindings && ts.isNamespaceImport(bindings) && bindings.name.text === local)) return "*";
      const named = bindings && ts.isNamedImports(bindings) ? bindings.elements.find((el) => el.name.text === local) : undefined;
      if (named) return (named.propertyName ?? named.name).text;
    }
    return undefined;
  };
  if (ts.isIdentifier(c)) return LIBRARY_VERIFY.test(from(c.text) ?? "");
  if (!ts.isPropertyAccessExpression(c) || !ts.isIdentifier(c.expression) || !LIBRARY_VERIFY.test(c.name.text)) return false;
  return from(c.expression.text) === "*" || /^(?:jwt|jsonwebtoken)$/i.test(c.expression.text);
}

/** What a followed value turned out to be: the calls that read it from the session, and the parameters it came in through. */
interface Origins { reads: Set<ts.CallExpression>; params: { param: ts.ParameterDeclaration; keys: string[] }[]; steps: number }

// Yes/no questions about functions that call each other. One met again while it is being answered, or whose
// answer rests on one still open, counts as yes for now, so the rest of the cycle decides. A no is final
// whatever was assumed; a yes that rests on an open question is kept only until a no turns up, and is final
// once the outermost question is answered. Without that, helpers that all call each other are walked along
// every path between them, which grows factorially.
class CycleAnswers {
  private readonly final = new Map<ts.Node, boolean>();
  private readonly assumed = new Set<ts.Node>();
  private readonly open = new Set<ts.Node>();
  /** How many answers rested on an assumption. */
  cuts = 0;

  get idle(): boolean {
    return this.open.size === 0;
  }

  ask(node: ts.Node, answer: () => boolean): boolean {
    const known = this.final.get(node);
    if (known !== undefined) return known;
    if (this.open.has(node) || this.assumed.has(node)) {
      this.cuts++;
      return true;
    }
    const cuts = this.cuts;
    this.open.add(node);
    const yes = answer();
    this.open.delete(node);
    if (!yes) this.assumed.clear();
    if (!yes || this.cuts === cuts) this.final.set(node, yes);
    else this.assumed.add(node);
    if (this.idle) {
      for (const n of this.assumed) this.final.set(n, true);
      this.assumed.clear();
    }
    return yes;
  }
}

export class UnverifiedSessionReads {
  private readonly bindings: BindingReader;
  private readonly possible: boolean;
  private readonly texts = new Map<RegExp, Map<ts.Node, string>>();
  private readonly judged = new Map<RegExp, CycleAnswers>();
  private readonly clients = new CycleAnswers();
  private callIndex: Map<ts.Node, CallAt[]> | undefined;
  private proofs: Map<ts.CallExpression, CallAt[]> | undefined;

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
    return this.checks(pattern, path, node) || this.gates.gateWhere((sf, n) => this.checks(pattern, sf.fileName, n), path, node) !== undefined;
  }

  /** Whether `node`'s own code makes such a check. */
  checks(pattern: RegExp, path: string, node: ts.Node): boolean {
    if (pattern.test(this.text(pattern, path, node))) return true;
    const sf = this.sources.get(path);
    return [...this.proven().keys()].some((call) => call.getSourceFile() === sf && call.pos >= node.pos && call.end <= node.end);
  }

  /** `node`'s code with literals, comments and every cookie-only session read blanked out, positions preserved. */
  text(pattern: RegExp, path: string, node: ts.Node): string {
    const sf = this.sources.get(path);
    if (sf === undefined) return "";
    const memo = this.texts.get(pattern) ?? new Map<ts.Node, string>();
    this.texts.set(pattern, memo);
    const known = memo.get(node);
    if (known !== undefined) return known;
    const judged = this.judgedBy(pattern);
    const cuts = judged.cuts;
    const chars = stripLiteralsAndComments(sf, node).split("");
    const start = node.getStart(sf);
    const blank = (n: ts.Node) => {
      for (let i = n.getStart(sf) - start; i < n.getEnd() - start; i++) if (chars[i] !== "\n") chars[i] = " ";
    };
    const visit = (n: ts.Node): void => {
      // A whole file is read for the names it uses, so an import of one is not a use of it.
      if (ts.isImportDeclaration(n)) return blank(n);
      if (this.isRead(path, n) && !(ts.isCallExpression(n.parent) && n.parent.expression === n && this.verifiersOf(n.parent).length > 0)) return blank(n);
      if (ts.isCallExpression(n) && this.refuses(pattern, path, n)) blank(n.expression);
      const declared = ts.isFunctionDeclaration(n) ? { name: n.name, fn: n } : ts.isVariableDeclaration(n) && n.initializer && isFunctionDecl(n.initializer) ? { name: n.name, fn: n.initializer } : undefined;
      if (declared?.name && pattern.test(`${declared.name.getText(sf)}()`) && this.onlyUnverified(pattern, path, declared.fn)) blank(declared.name);
      ts.forEachChild(n, visit);
    };
    if (this.possible) visit(node);
    const text = chars.join("");
    if (judged.cuts === cuts || judged.idle) memo.set(node, text);
    return text;
  }

  /** Whether `call` is a cookie-only read, or a call `pattern` names to an application function whose only check is one. */
  refuses(pattern: RegExp, path: string, call: ts.CallExpression): boolean {
    if (!this.possible || this.verifiersOf(call).length > 0) return false;
    if (this.isRead(path, call.expression)) return true;
    const name = calleeText(call);
    if (name === undefined || !pattern.test(`${name}()`)) return false;
    const target = this.gates.resolveCall(path, call);
    return target !== undefined && this.onlyUnverified(pattern, target.path, target.node);
  }

  /** Whether `node` makes a call this reader refuses. */
  refusesIn(pattern: RegExp, path: string, node: ts.Node): boolean {
    const visit = (n: ts.Node): boolean => (ts.isCallExpression(n) && this.refuses(pattern, path, n)) || (ts.forEachChild(n, visit) ?? false);
    return this.possible && visit(node);
  }

  /** The calls that verify the token of the session `call` reads, or gets from a helper. Empty for any other call. */
  verifiersOf(call: ts.CallExpression): ts.CallExpression[] {
    return (this.proven().get(call) ?? []).map((v) => v.call);
  }

  /** Whether `call` is itself a cookie-only read whose token the code verifies, whatever its callee is spelled (`auth.getSession()` on an alias). */
  verifiedRead(path: string, call: ts.CallExpression): boolean {
    return this.verifiersOf(call).length > 0 && this.isRead(path, call.expression);
  }

  /** The JWT library's own verify calls among them: each throws on a token that does not verify. */
  throwingVerifiersIn(path: string, node: ts.Node): ts.CallExpression[] {
    const sf = this.sources.get(path);
    const all = new Set([...this.proven().values()].flat().filter((v) => v.path === path && v.call.pos >= node.pos && v.call.end <= node.end).map((v) => v.call));
    // jsonwebtoken's callback form hands the error to the callback and throws nothing.
    return sf === undefined ? [] : [...all].filter((c) => (libraryVerifier(sf, c) || (/^jwtVerify$/i.test(calleeText(c) ?? "") && this.gates.resolveCall(path, c) === undefined)) && !c.arguments.slice(2).some(isFunctionDecl));
  }

  /** The first cookie-only read `node` makes, itself or in a function it calls, as "`callee()` at path:line". */
  read(path: string, node: ts.Node, hops = HELPER_HOPS, seen = new Set<ts.Node>()): string | undefined {
    const sf = this.sources.get(path);
    if (!this.possible || sf === undefined || seen.has(node)) return undefined;
    seen.add(node);
    let found: string | undefined;
    const calls: ts.CallExpression[] = [];
    const visit = (n: ts.Node): void => {
      if (found !== undefined) return;
      if (ts.isCallExpression(n) && this.verifiersOf(n).length === 0) {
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
    return this.judgedBy(pattern).ask(fn, () => this.read(path, fn) !== undefined && !this.credits(pattern, path, (isFunctionDecl(fn) ? fn.body : undefined) ?? fn));
  }

  private judgedBy(pattern: RegExp): CycleAnswers {
    const judged = this.judged.get(pattern) ?? new CycleAnswers();
    this.judged.set(pattern, judged);
    return judged;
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
    const fn = param.parent;
    return this.clients.ask(param, () => {
      if (param.type !== undefined && ts.isTypeReferenceNode(param.type) && ts.isIdentifier(param.type.typeName) && importedFromSupabase(param.getSourceFile(), param.type.typeName.text)) return true;
      const index = fn.parameters.indexOf(param);
      const calls = this.callsOf(fn);
      return calls.length > 0 && calls.every(({ path, call }) => {
        const arg = call.arguments[index];
        return arg !== undefined && this.bindings.supabaseMember(path, arg, [], { has: (p) => this.isClient(p) });
      });
    });
  }

  private callsOf(fn: ts.Node): CallAt[] {
    return this.calls().get(fn) ?? [];
  }

  // Every call the scan resolves to a function it holds, by that function.
  private calls(): Map<ts.Node, CallAt[]> {
    if (this.callIndex === undefined) {
      const index = new Map<ts.Node, CallAt[]>();
      this.eachCall((path, call) => {
        const target = this.gates.resolveCall(path, call)?.node;
        if (target === undefined) return;
        const calls = index.get(target) ?? [];
        calls.push({ path, call });
        index.set(target, calls);
      });
      this.callIndex = index;
    }
    return this.callIndex;
  }

  private eachCall(use: (path: string, call: ts.CallExpression) => void, mention?: RegExp): void {
    for (const [path, sf] of this.sources) {
      if (mention?.test(sf.text) === false) continue;
      const visit = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) use(path, n);
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
  }

  // The session reads whose token a verifier is given, each with the calls that verify it. Worked out from
  // the verifiers back: a verifier's argument is followed to the session read it comes from, or to a
  // parameter of the function it sits in; every call of that function is then a verifier of what it passes there.
  private proven(): Map<ts.CallExpression, CallAt[]> {
    if (this.proofs !== undefined) return this.proofs;
    const proofs = new Map<ts.CallExpression, CallAt[]>();
    this.proofs = proofs;
    if (!this.possible || ![...this.sources.values()].some((sf) => sf.text.includes("access_token"))) return proofs;
    const work: (CallAt & { arg: ts.Expression; keys: string[] })[] = [];
    this.eachCall((path, call) => {
      const name = calleeText(call) ?? "";
      const byLibrary = libraryVerifier(call.getSourceFile(), call);
      if (byLibrary || VERIFYING_NAME.test(name)) work.push(...call.arguments.slice(0, byLibrary ? 1 : undefined).map((arg) => ({ path, call, arg, keys: [] })));
    }, VERIFYING_NAME);
    const passed = new Set<string>();
    const ids = new Map<ts.Node, number>();
    for (let at = work.pop(); at !== undefined; at = work.pop()) {
      const { path, call } = at;
      const origins: Origins = { reads: new Set(), params: [], steps: 0 };
      this.follow(path, at.arg, at.keys, origins, HELPER_HOPS);
      for (const read of origins.reads) proofs.set(read, [...(proofs.get(read) ?? []), { path, call }]);
      for (const { param, keys } of origins.params) {
        if (!ids.has(param)) ids.set(param, ids.size);
        const key = `${ids.get(param)}#${keys.join(".")}`;
        if (passed.has(key) || keys.length > KEY_BOUND) continue;
        passed.add(key);
        const index = (param.parent as FunctionDecl).parameters.indexOf(param);
        for (const c of this.callsOf(param.parent)) if (c.call.arguments[index]) work.push({ ...c, arg: c.call.arguments[index], keys });
      }
    }
    return proofs;
  }

  // Follows the member path `keys` of `expr` to where the code got it, and records the session read (or the
  // helper call that returned one) when the whole path is the token's. With no keys left the value may be
  // built from the token (`Bearer ${token}`, `encode(token)`), so what it is built from is followed too.
  private follow(path: string, expr: ts.Expression, keys: string[], out: Origins, hops: number): void {
    if (out.steps++ >= VALUE_BOUND) return;
    const e = unwrap(expr);
    const on = (next: ts.Expression, k: string[]) => this.follow(path, next, k, out, hops);
    if (ts.isPropertyAccessExpression(e)) return on(e.expression, [e.name.text, ...keys]);
    if (ts.isElementAccessExpression(e)) return ts.isStringLiteralLike(e.argumentExpression) || ts.isNumericLiteral(e.argumentExpression) ? on(e.expression, [e.argumentExpression.text, ...keys]) : undefined;
    if (ts.isIdentifier(e)) return this.followName(path, e, keys, out, hops);
    if (ts.isConditionalExpression(e)) return [e.whenTrue, e.whenFalse].forEach((x) => on(x, keys));
    if (ts.isBinaryExpression(e)) return CARRIES.has(e.operatorToken.kind) ? [e.left, e.right].forEach((x) => on(x, keys)) : undefined;
    const [key, ...rest] = keys;
    if (ts.isArrayLiteralExpression(e)) return e.elements.forEach((x, i) => (key === undefined || key === String(i) ? on(x, rest) : undefined));
    if (ts.isObjectLiteralExpression(e)) {
      for (const p of e.properties) {
        if (ts.isSpreadAssignment(p)) on(p.expression, keys);
        else if (p.name && (key === undefined || p.name.getText() === key)) {
          if (ts.isPropertyAssignment(p)) on(p.initializer, rest);
          else if (ts.isShorthandPropertyAssignment(p)) on(p.name, rest);
        }
      }
      return;
    }
    if (ts.isCallExpression(e)) return this.followCall(path, e, keys, out, hops);
    if (key !== undefined) return;
    if (ts.isTemplateExpression(e)) e.templateSpans.forEach((s) => on(s.expression, []));
    else if (ts.isNewExpression(e)) e.arguments?.forEach((x) => on(x, []));
  }

  private followName(path: string, id: ts.Identifier, keys: string[], out: Origins, hops: number): void {
    const d = declarationOf(id);
    if (d?.kind === "param") {
      let param: ts.Node = d.node;
      while (!ts.isParameter(param)) param = param.parent;
      const full = [...(keysTo(param.name, id.text) ?? []), ...keys];
      const fn = param.parent;
      const handed = ts.isCallExpression(fn.parent) && ts.isPropertyAccessExpression(fn.parent.expression) && fn.parent.expression.name.text === "then" && fn.parent.arguments[0] === fn && fn.parameters[0] === param;
      if (handed) this.follow(path, ((fn.parent as ts.CallExpression).expression as ts.PropertyAccessExpression).expression, full, out, hops);
      else out.params.push({ param, keys: full });
    } else if (d?.kind === "var") {
      const own = keysTo(d.decl.name, id.text);
      if (own !== undefined && d.decl.initializer) this.follow(path, d.decl.initializer, [...own, ...keys], out, hops);
      if ((ts.getCombinedNodeFlags(d.decl) & ts.NodeFlags.Const) !== 0) return;
      const visit = (n: ts.Node): void => {
        if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left) && n.left.text === id.text) this.follow(path, n.right, keys, out, hops);
        ts.forEachChild(n, visit);
      };
      visit(d.scope);
    }
  }

  private followCall(path: string, e: ts.CallExpression, keys: string[], out: Origins, hops: number): void {
    const callee = e.expression;
    if (this.isRead(path, callee)) {
      if (keys.join(".") === TOKEN_PATH) out.reads.add(e);
      return;
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "Promise") return e.arguments[0] && this.follow(path, e.arguments[0], keys, out, hops);
    if (ts.isPropertyAccessExpression(callee) && /^(?:then|catch|finally)$/.test(callee.name.text)) {
      const handler = callee.name.text === "then" ? e.arguments[0] : undefined;
      if (handler === undefined) return this.follow(path, callee.expression, keys, out, hops);
      return returned(handler).forEach((r) => this.follow(path, r, keys, out, hops));
    }
    const target = this.gates.resolveCall(path, e);
    if (target !== undefined) {
      if (hops <= 0) return;
      const inner: Origins = { reads: new Set(), params: [], steps: out.steps };
      for (const r of returned(target.node)) this.follow(target.path, r, keys, inner, hops - 1);
      out.steps = inner.steps;
      if (inner.reads.size > 0) out.reads.add(e);
      for (const { param, keys: k } of inner.params) {
        const arg = param.parent === target.node ? e.arguments[(target.node as FunctionDecl).parameters.indexOf(param)] : undefined;
        if (arg !== undefined) this.follow(path, arg, k, out, hops);
      }
      return;
    }
    if (keys.length > 0) return;
    if (ts.isPropertyAccessExpression(callee)) this.follow(path, callee.expression, [], out, hops);
    e.arguments.forEach((x) => this.follow(path, x, [], out, hops));
  }
}

function importedFromSupabase(sf: ts.SourceFile, name: string): boolean {
  return sf.statements.some((s) => {
    const named = ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text.startsWith("@supabase/") ? s.importClause?.namedBindings : undefined;
    return named !== undefined && ts.isNamedImports(named) && named.elements.some((el) => el.name.text === name);
  });
}

/** The reader over a scan's files, or undefined when none of them mentions getSession (or what else its caller asks it about). */
export function supabaseSessionReads(files: readonly SourceInput[], aliases: readonly PathAlias[], mention = /getSession/): UnverifiedSessionReads | undefined {
  if (!files.some((f) => mention.test(f.text) && SOURCE_FILE.test(f.path))) return undefined;
  const sources = new Map(files.filter((f) => SOURCE_FILE.test(f.path)).map((f) => [f.path, parse(f.path, f.text)]));
  return new GateResolver(sources, [...aliases]).sessionReads;
}
