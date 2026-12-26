// GitLab #2355: Supabase's `auth.getSession()` is not a check of the caller. On the server it returns the
// session stored in the request's cookie without asking Supabase Auth, so a forged or stale cookie passes
// (operator ruling 2026-11-27 on GitLab #2283, first applied in src/scan/mw-sole-authz.ts). The Server
// Action checks, leftover-auth and auth-guard-discovery recognise a check by its text, so each asks this
// class for the text that may still count: the code with every getSession it traces to a Supabase client
// blanked out, and with every call blanked out to an application function whose only check is one. A read
// whose token the code hands to a verifier keeps its credit, and only that read (crediting): the text and
// the list of check sites ask the same question, so neither can count a read the other sets aside.
//
// It takes credit away only from a read it traces (BindingReader.supabaseMember). A getSession on anything
// else (next-auth, better-auth, a client built in a module the scan does not hold) keeps the credit it had.
// It gives credit the text alone did not earn in one case: a read spelled another way
// (`const sb = supabase.auth; sb.getSession()`) whose token a JWT library's own verify proves (provesToken,
// placement). A Server Action's helper reached only through an export form the resolver did not follow before
// (`beyond`) takes credit away and never gives it, and no verifier reached that way counts for any check.

import ts from "typescript";
import { BindingReader, calleeLabel, declarationOf, SecretJudge } from "../scan/mw-sole-authz.js";
import { GateResolver, stripLiteralsAndComments, type ExportReach, type PathAlias } from "./app-router.js";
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
// A call named like a caller check, for the sentence that names what this pass could not read. It decides nothing.
const CHECK_LIKE = /^(?:require|ensure|assert|enforce|verify|must|guard|protect|authori[sz]e|rpc$)|auth(?!or)|admin|permission|staff|role|currentuser|sign(?:ed)?in|logged/i;
const LIBRARY_VERIFY = /^(?:verify|verifySync|jwtVerify|compactVerify)$/;

type FunctionDecl = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
const isFunctionDecl = (n: ts.Node): n is FunctionDecl => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n);
interface CallAt { path: string; call: ts.CallExpression }
/** A call of a function the scan holds. `beyond`: reached only through an export form the older rule does not follow. */
interface Caller extends CallAt { beyond: boolean }
/** A call that verifies a session's token. `proves`: a JWT library checks it with a key, in the flow of the function that reads the session, and a failure stops that function. */
interface Verifier extends CallAt { proves: boolean }

// Which verifiers let a session read count, and how far a check is followed. `any`: every verifier, through every
// export form, where the text already cleared the code and the question is whether to take that back
// (leftover-auth, guard discovery, a check-named helper). `base`: for the Server Action and render-only checks, a
// helper only as far as they resolved one before, and every verifier for a read they credited by its text, else
// only one that proves.
type Credit = "any" | "base";

function calleeText(call: ts.CallExpression): string | undefined {
  const c = call.expression;
  return ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : undefined;
}

const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e) ? unwrap(e.expression) : e;

const SHORT_CIRCUIT: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken]);
const ASSIGNS: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.EqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken]);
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

// The JWT library's verify function that `c` names through this file's imports, and which of the two libraries
// that differ from the rest it comes from.
function libraryVerify(sf: ts.SourceFile, c: ts.Expression): { name: string; jsonwebtoken: boolean; tsndr: boolean } | undefined {
  const root = ts.isPropertyAccessExpression(c) ? c.expression : c;
  if (!ts.isIdentifier(root)) return undefined;
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !JWT_LIBRARY.test(s.moduleSpecifier.text)) continue;
    const bindings = s.importClause?.namedBindings;
    const whole = s.importClause?.name?.text === root.text || (bindings && ts.isNamespaceImport(bindings) && bindings.name.text === root.text);
    const named = bindings && ts.isNamedImports(bindings) ? bindings.elements.find((el) => el.name.text === root.text) : undefined;
    const name = ts.isPropertyAccessExpression(c) ? (whole ? c.name.text : undefined) : named && (named.propertyName ?? named.name).text;
    if (name !== undefined && LIBRARY_VERIFY.test(name)) return { name, jsonwebtoken: s.moduleSpecifier.text.startsWith("jsonwebtoken"), tsndr: s.moduleSpecifier.text.startsWith("@tsndr/") };
  }
  return undefined;
}

// A call to a JWT library's verify, whose first argument is the token: by import, as `jwt.verify`, or through
// `promisify(…)`.
function libraryVerifier(sf: ts.SourceFile, callee: ts.Expression): boolean {
  if (libraryVerify(sf, callee) !== undefined) return true;
  if (ts.isPropertyAccessExpression(callee)) return ts.isIdentifier(callee.expression) && LIBRARY_VERIFY.test(callee.name.text) && /^(?:jwt|jsonwebtoken)$/i.test(callee.expression.text);
  if (ts.isCallExpression(callee)) return /(?:^|\.)promisify$/.test(calleeLabel(callee.expression)) && callee.arguments[0] !== undefined && libraryVerifier(sf, callee.arguments[0]);
  const d = ts.isIdentifier(callee) ? declarationOf(callee) : undefined;
  return d?.kind === "var" && d.element === undefined && d.decl.initializer !== undefined && ts.isCallExpression(d.decl.initializer) && libraryVerifier(sf, d.decl.initializer);
}

// Whether `e` can leave a verify without a key or let an unsigned token through: an empty, null or missing
// value, or the `none` algorithm, anywhere in it or in a variable it names. A parameter is not followed.
function mayBeEmpty(e: ts.Node, depth = 0): boolean {
  if (ts.isStringLiteralLike(e)) return e.text === "" || /^none$/i.test(e.text);
  if (e.kind === ts.SyntaxKind.NullKeyword || e.kind === ts.SyntaxKind.FalseKeyword) return true;
  if ((ts.isNewExpression(e) || ts.isCallExpression(e)) && /(?:^|\.)(?:Uint8Array|ArrayBuffer|alloc)$/.test(calleeLabel(e.expression)) && (e.arguments?.[0] === undefined || e.arguments[0].getText() === "0")) return true;
  if (ts.isPropertyAccessExpression(e)) return mayBeEmpty(e.expression, depth);
  if (ts.isPropertyAssignment(e)) return mayBeEmpty(e.initializer, depth);
  if (ts.isIdentifier(e)) {
    const d = declarationOf(e);
    if (d === undefined) return e.text === "undefined";
    if (d.kind === "import" || d.kind === "function") return false;
    return d.kind !== "var" || depth >= 3 || d.decl.initializer === undefined || (ts.getCombinedNodeFlags(d.decl) & ts.NodeFlags.Const) === 0 || mayBeEmpty(d.decl.initializer, depth + 1);
  }
  if (ts.isFunctionLike(e)) return false;
  return ts.forEachChild(e, (c) => mayBeEmpty(c, depth) || undefined) ?? false;
}

// The library verify `call` makes when a token that does not verify makes it throw or reject: imported, not
// shadowed, given a key no caller chooses (`fixed`), and not in jsonwebtoken's callback form. @tsndr's resolves to a boolean instead.
function provesToken(sf: ts.SourceFile, call: ts.CallExpression, fixed: (e: ts.Expression) => boolean): { async: boolean } | undefined {
  const lib = libraryVerify(sf, call.expression);
  const root = ts.isPropertyAccessExpression(call.expression) ? call.expression.expression : call.expression;
  if (lib === undefined || lib.tsndr || declarationOf(root as ts.Identifier)?.kind !== "import") return undefined;
  const [token, key, options, ...more] = call.arguments;
  if (token === undefined || key === undefined || more.length > 0 || [token, key, options].some((a) => a && ts.isSpreadElement(a)) || [key, options].some((a) => a && (mayBeEmpty(a) || !fixed(a)))) return undefined;
  const sync = lib.jsonwebtoken || lib.name === "verifySync";
  if (lib.jsonwebtoken && options !== undefined && !ts.isObjectLiteralExpression(options)) return undefined;
  return { async: !sync };
}

// Whether `scope` assigns to `name`, to a member of it, or hands it to `Object.assign`.
function written(scope: ts.Node, name: string): boolean {
  const rootOf = (e: ts.Node): ts.Node => (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) ? rootOf(e.expression) : e);
  const names = (e: ts.Node): boolean => {
    const root = rootOf(e);
    return ts.isIdentifier(root) ? root.text === name : (ts.isObjectLiteralExpression(root) || ts.isArrayLiteralExpression(root)) && mentions(root);
  };
  const mentions = (n: ts.Node): boolean => (ts.isIdentifier(n) && n.text === name) || (ts.forEachChild(n, (c) => mentions(c) || undefined) ?? false);
  const visit = (n: ts.Node): boolean =>
    (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment && names(n.left)) ||
    ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer) && names(n.initializer)) ||
    (ts.isCallExpression(n) && /^(?:Object\.(?:assign|definePropert(?:y|ies))|Reflect\.set)$/.test(calleeLabel(n.expression)) && n.arguments[0] !== undefined && names(n.arguments[0])) ||
    (ts.forEachChild(n, (c) => visit(c) || undefined) ?? false);
  return visit(scope);
}

// What may stand between a verify's key and where it comes from: how a key is decoded, imported or fetched.
const KEY_STEP = /^(?:createRemoteJWKSet|createLocalJWKSet|importSPKI|importPKCS8|importX509|importJWK|importKey|createSecretKey|createPublicKey|encode|decode|from|parse|trim|toString|replace|replaceAll|String)$/;
const KEY_BUILDER = /^(?:TextEncoder|Uint8Array|URL)$/;
const KEY_GLOBAL = /^(?:Buffer|JSON|Uint8Array|crypto|String)$/;

const enclosing = (n: ts.Node): ts.Node | undefined => ts.findAncestor(n.parent, ts.isFunctionLike);

// The function a judged node is: itself, the one a variable holds, or the one whose body it is.
function functionOf(n: ts.Node): ts.Node | undefined {
  if (ts.isFunctionLike(n)) return n;
  if (ts.isVariableDeclaration(n)) return n.initializer && functionOf(n.initializer);
  return n.parent !== undefined && isFunctionDecl(n.parent) && n.parent.body === n ? n.parent : undefined;
}

const returnsEarly = (n: ts.Node): boolean => ts.isReturnStatement(n) || (!ts.isFunctionLike(n) && (ts.forEachChild(n, (c) => returnsEarly(c) || undefined) ?? false));

// How `call` runs in its function: `settled` when every pass that goes on past it has waited for it and its
// failure leaves the function, `returned` when the caller gets its promise, undefined for anything else (a
// branch, a loop, a swallowing `catch`, no `await`, an earlier `return`). Any form not listed is undefined.
function placement(call: ts.CallExpression, async: boolean): "settled" | "returned" | undefined {
  let settled = !async;
  let whole = true;
  for (let n: ts.Node = call, p = call.parent; p !== undefined; n = p, p = p.parent) {
    if (isFunctionDecl(p)) return p.body !== n || p.asteriskToken ? undefined : settled ? "settled" : whole ? "returned" : undefined;
    if (ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isNonNullExpression(p) || ts.isSatisfiesExpression(p)) continue;
    if (ts.isAwaitExpression(p)) settled ||= whole;
    else if (ts.isReturnStatement(p)) {
      if (!settled) return whole ? returnedFrom(p) : undefined;
    } else if (ts.isBlock(p)) {
      if (p.statements.some((s) => s.pos < n.pos && returnsEarly(s))) return undefined;
      continue;
    } else if (ts.isTryStatement(p)) {
      const last = p.catchClause?.block.statements.at(-1);
      if (p.tryBlock !== n || p.finallyBlock || last === undefined || !ts.isThrowStatement(last) || returnsEarly(p.catchClause!.block)) return undefined;
    } else if (ts.isIfStatement(p) || ts.isConditionalExpression(p)) {
      if ((ts.isIfStatement(p) ? p.expression : p.condition) !== n) return undefined;
    } else if (ts.isBinaryExpression(p)) {
      if (p.right === n && SHORT_CIRCUIT.has(p.operatorToken.kind)) return undefined;
    } else if (ts.isCallExpression(p) || ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) {
      if (p.expression !== n && (p.flags & ts.NodeFlags.OptionalChain) !== 0) return undefined;
    } else if (!ts.isExpressionStatement(p) && !ts.isVariableDeclaration(p) && !ts.isVariableDeclarationList(p) && !ts.isVariableStatement(p) && !ts.isPropertyAssignment(p) && !ts.isObjectLiteralExpression(p) && !ts.isArrayLiteralExpression(p) && !ts.isPrefixUnaryExpression(p) && !ts.isTemplateSpan(p) && !ts.isTemplateExpression(p)) return undefined;
    whole = false;
  }
  return undefined;
}

// A returned promise is the caller's to wait for, when nothing between it and the function decides otherwise.
function returnedFrom(ret: ts.ReturnStatement): "returned" | undefined {
  const body = ret.parent;
  return ts.isBlock(body) && isFunctionDecl(body.parent) && !body.parent.asteriskToken && !body.statements.some((s) => s.pos < ret.pos && returnsEarly(s)) ? "returned" : undefined;
}

/** What a followed value turned out to be: the calls that read it from the session, and the parameters it came in through. */
interface Origins { reads: Set<ts.CallExpression>; params: { param: ts.ParameterDeclaration; keys: string[] }[]; steps: number; /** The value may also come from somewhere else (a fallback, a second assignment, a call it is built by). */ mixed: boolean }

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
  private readonly texts = new Map<string, Map<ts.Node, string>>();
  private readonly judged = new Map<RegExp, CycleAnswers>();
  private readonly clients = new CycleAnswers();
  private callIndex: Map<ts.Node, Caller[]> | undefined;
  private proofs: Map<ts.CallExpression, Verifier[]> | undefined;
  private secrets: SecretJudge | undefined;

  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    aliases: PathAlias[],
    private readonly gates: GateResolver,
    refuse = true,
  ) {
    // An import the scan does not resolve to a file is read as the package it names.
    this.bindings = new BindingReader(sources, new Set(sources.keys()), aliases, { isLibrary: (_path, module) => !/^[./]/.test(module) });
    this.possible = refuse && [...sources.values()].some((sf) => sf.text.includes("getSession"));
  }

  source(path: string): ts.SourceFile | undefined {
    return this.sources.get(path);
  }

  /** Whether `node` makes a check `pattern` names, itself or in a helper that can deny or whose result it uses, once every cookie-only read is set aside. */
  credits(pattern: RegExp, path: string, node: ts.Node, credit: Credit = "any"): boolean {
    return this.checks(pattern, path, node, credit) || this.reaches((sf, n) => this.checks(pattern, sf.fileName, n, credit), path, node, credit === "base" ? "declared" : "every");
  }

  /** Whether a helper `node` calls, which can deny or whose result it uses, satisfies `test`. */
  reaches(test: (sf: ts.SourceFile, n: ts.Node) => boolean, path: string, node: ts.Node, exports: ExportReach = "every"): boolean {
    return this.gates.gateWhere(test, path, node, undefined, undefined, exports) !== undefined;
  }

  /** Whether every handler the route file exports denies a request that does not carry a secret from the environment. */
  comparesSecret(path: string, sf: ts.SourceFile): boolean {
    return (this.secrets ??= new SecretJudge(this.sources, this.bindings)).routeChecks(path, sf);
  }

  /** Whether `node`'s own code makes such a check. */
  checks(pattern: RegExp, path: string, node: ts.Node, credit: Credit = "any"): boolean {
    if (pattern.test(this.text(pattern, path, node, credit))) return true;
    const sf = this.sources.get(path);
    return [...this.proven().keys()].some((call) => call.getSourceFile() === sf && call.pos >= node.pos && call.end <= node.end && this.crediting(pattern, call, node, credit).length > 0);
  }

  /** `node`'s code with literals, comments and every cookie-only session read blanked out, positions preserved. */
  text(pattern: RegExp, path: string, node: ts.Node, credit: Credit = "any"): string {
    const sf = this.sources.get(path);
    if (sf === undefined) return "";
    const kind = `${credit}#${pattern.source}`;
    const memo = this.texts.get(kind) ?? new Map<ts.Node, string>();
    this.texts.set(kind, memo);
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
      if (this.isRead(path, n) && !(ts.isCallExpression(n.parent) && n.parent.expression === n && this.crediting(pattern, n.parent, node, credit).length > 0)) return blank(n);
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

  /** The calls that verify the token of the session `call` reads, or gets from a helper. Empty for any other call. */
  verifiersOf(call: ts.CallExpression): ts.CallExpression[] {
    return (this.proven().get(call) ?? []).map((v) => v.call);
  }

  /** Those of them that let `call` count as a check in the function `within` (see Credit). */
  crediting(pattern: RegExp, call: ts.CallExpression, within: ts.Node, credit: Credit): ts.CallExpression[] {
    const all = this.proven().get(call) ?? [];
    if (all.length === 0) return [];
    if (credit === "any" || (credit === "base" && this.creditedByText(pattern, call))) return all.map((v) => v.call);
    // The proof holds only where it runs: not in a function nested in `within`, which may never be called.
    return functionOf(within) !== undefined && enclosing(call) === functionOf(within) ? all.filter((v) => v.proves).map((v) => v.call) : [];
  }

  // Whether the Server Action checks credited `call` before this class was asked: by its own spelling, or by the
  // code of a helper they resolved.
  private creditedByText(pattern: RegExp, call: ts.CallExpression): boolean {
    const sf = call.getSourceFile();
    if (pattern.test(`${stripLiteralsAndComments(sf, call.expression)}()`)) return true;
    const target = this.isRead(sf.fileName, call.expression) ? undefined : this.gates.resolveCall(sf.fileName, call, "declared");
    const own = target && this.sources.get(target.path);
    return own !== undefined && (pattern.test(stripLiteralsAndComments(own, target!.node)) || this.gates.gateIn(pattern, target!.path, target!.node, HELPER_HOPS - 1) !== undefined);
  }

  /** Whether `call` is itself a cookie-only read whose token `within` proves, whatever its callee is spelled (`auth.getSession()` on an alias). */
  verifiedRead(pattern: RegExp, path: string, call: ts.CallExpression, within: ts.Node): boolean {
    return this.crediting(pattern, call, within, "base").length > 0 && this.isRead(path, call.expression);
  }

  /** The JWT library's own verify calls among them that prove the token: each stops the function on one that does not verify. */
  throwingVerifiersIn(path: string, node: ts.Node): ts.CallExpression[] {
    const all = [...this.proven().values()].flat().filter((v) => v.proves && v.path === path && enclosing(v.call) === functionOf(node) && libraryVerify(v.call.getSourceFile(), v.call.expression) !== undefined);
    return [...new Set(all.map((v) => v.call))];
  }

  /**
   * The first cookie-only read `node` makes, itself or in a function it calls, as "`callee()` at path:line".
   * With `pattern`, a read that text did not credit counts as one unless its token is proven (Credit `base`).
   */
  read(path: string, node: ts.Node, pattern?: RegExp): string | undefined {
    if (!this.possible) return undefined;
    // Level by level: a helper met first at the end of a long chain is still read with its own hops left.
    const seen = new Set<ts.Node>([node]);
    let level: { path: string; node: ts.Node }[] = [{ path, node }];
    for (let hops = HELPER_HOPS; level.length > 0 && hops >= 0; hops--) {
      const next: typeof level = [];
      for (const at of level) {
        const sf = this.sources.get(at.path);
        if (sf === undefined) continue;
        let found: string | undefined;
        const visit = (n: ts.Node): void => {
          if (found !== undefined) return;
          if (ts.isCallExpression(n) && (pattern ? this.crediting(pattern, n, at.node, "base") : this.verifiersOf(n)).length === 0) {
            if (this.isRead(at.path, n.expression)) found = where(sf, n);
            const target = this.gates.resolveCall(at.path, n);
            if (target !== undefined && !seen.has(target.node)) {
              seen.add(target.node);
              next.push(target);
            }
          }
          ts.forEachChild(n, visit);
        };
        visit(at.node);
        if (found !== undefined) return found;
      }
      level = next;
    }
    return undefined;
  }

  /** The sentence that names the calls `node` makes that this pass could not read and that look like a check: named like one, or an import given the client, the session or its token. */
  unread(path: string, node: ts.Node): string {
    const sf = this.sources.get(path);
    const found = new Set<string>();
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && found.size < 3) {
        const c = n.expression;
        const root = ts.isPropertyAccessExpression(c) ? c.expression : c;
        const named = (ts.isIdentifier(c) || ts.isPropertyAccessExpression(c)) && ts.isIdentifier(root) && root.text !== "console" && !this.isRead(path, c) && this.gates.resolveCall(path, n) === undefined;
        if (named && (CHECK_LIKE.test(calleeText(n) ?? "") || (declarationOf(root)?.kind === "import" && givenSession(n)))) found.add(where(sf!, n));
      }
      ts.forEachChild(n, visit);
    };
    if (sf !== undefined) visit(node);
    return found.size === 0 ? "" : ` This pass could not read what these calls do, so a check made in one of them is not counted: ${[...found].join(", ")}.`;
  }

  // The sentence that names the calls a Server Action's finding does not count for how their helper is exported.
  private uncounted(path: string, node: ts.Node, pattern: RegExp): string {
    const found = new Set<string>();
    const visit = (n: ts.Node): void => {
      const target = ts.isCallExpression(n) && found.size < 3 ? this.gates.resolveCall(path, n) : undefined;
      if (ts.isCallExpression(n) && target?.beyond && (CHECK_LIKE.test(calleeText(n) ?? "") || givenSession(n) || this.credits(pattern, target.path, target.node))) found.add(where(n.getSourceFile(), n));
      ts.forEachChild(n, visit);
    };
    visit(node);
    return found.size === 0 ? "" : ` A check made behind these calls is not counted either, because this pass reaches them only through a default export, cache() or a barrel file: ${[...found].join(", ")}.`;
  }

  /** The sentence a finding adds when `node` reads the session this way; empty when it does not. */
  note(path: string, node: ts.Node, pattern?: RegExp): string {
    const read = this.read(path, node, pattern);
    return read === undefined
      ? ""
      : ` It reads the session with Supabase ${read}, which this pass does not count as a check: on the server auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes. auth.getUser() and auth.getClaims() verify it (GitLab #2283, GitLab #2355).${this.unread(path, node)}${pattern ? this.uncounted(path, node, pattern) : ""}`;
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

  private callsOf(fn: ts.Node): Caller[] {
    return this.calls().get(fn) ?? [];
  }

  // Every call the scan resolves to a function it holds, by that function.
  private calls(): Map<ts.Node, Caller[]> {
    if (this.callIndex === undefined) {
      const index = new Map<ts.Node, Caller[]>();
      this.eachCall((path, call) => {
        const target = this.gates.resolveCall(path, call);
        if (target === undefined) return;
        const calls = index.get(target.node) ?? [];
        calls.push({ path, call, beyond: target.beyond === true });
        index.set(target.node, calls);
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
  private proven(): Map<ts.CallExpression, Verifier[]> {
    if (this.proofs !== undefined) return this.proofs;
    const proofs = new Map<ts.CallExpression, Verifier[]>();
    this.proofs = proofs;
    if (!this.possible || ![...this.sources.values()].some((sf) => sf.text.includes("access_token"))) return proofs;
    // `sound`: how the call that ends in a library's verify is made, while every step to it holds.
    const work: (CallAt & { arg: ts.Expression; keys: string[]; sound?: { async: boolean } })[] = [];
    this.eachCall((path, call) => {
      const name = calleeText(call) ?? "";
      const byLibrary = libraryVerifier(call.getSourceFile(), call.expression);
      if (byLibrary || VERIFYING_NAME.test(name)) work.push(...call.arguments.slice(0, byLibrary ? 1 : undefined).map((arg) => ({ path, call, arg, keys: [], sound: provesToken(call.getSourceFile(), call, (e) => this.fixedKey(path, e)) })));
    }, VERIFYING_NAME);
    const passed = new Set<string>();
    const ids = new Map<ts.Node, number>();
    for (let at = work.pop(); at !== undefined; at = work.pop()) {
      const { path, call } = at;
      const origins: Origins = { reads: new Set(), params: [], steps: 0, mixed: false };
      this.follow(path, at.arg, at.keys, origins, HELPER_HOPS);
      const placed = at.sound && !origins.mixed ? placement(call, at.sound.async) : undefined;
      for (const read of origins.reads) proofs.set(read, [...(proofs.get(read) ?? []), { path, call, proves: placed === "settled" && enclosing(read) === enclosing(call) }]);
      for (const { param, keys } of origins.params) {
        if (!ids.has(param)) ids.set(param, ids.size);
        const fn = param.parent as FunctionDecl;
        const sound = placed === undefined || param.initializer || enclosing(call) !== fn ? undefined : { async: placed === "returned" || (ts.getCombinedModifierFlags(fn as ts.Declaration) & ts.ModifierFlags.Async) !== 0 };
        const key = `${ids.get(param)}#${keys.join(".")}#${sound?.async}`;
        if (passed.has(key) || keys.length > KEY_BOUND) continue;
        passed.add(key);
        const index = fn.parameters.indexOf(param);
        for (const c of this.callsOf(fn)) if (!c.beyond && c.call.arguments[index]) work.push({ ...c, arg: c.call.arguments[index], keys, sound });
      }
    }
    return proofs;
  }

  // Whether nobody who sends the request chooses `expr`: it is written out, read from the environment, imported, a
  // module-level const, or built from those by the steps above. Any other form is taken for the caller's.
  private fixedKey(path: string, expr: ts.Expression, hops = KEY_BOUND): boolean {
    if (hops <= 0) return false;
    const e = unwrap(expr);
    const on = (x: ts.Expression) => this.fixedKey(path, x, hops - 1);
    if (ts.isLiteralExpression(e) || e.kind === ts.SyntaxKind.TrueKeyword || ts.isMetaProperty(e)) return true;
    if (ts.isTemplateExpression(e)) return e.templateSpans.every((s) => on(s.expression));
    if (ts.isArrayLiteralExpression(e)) return e.elements.every(on);
    if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => (ts.isPropertyAssignment(p) ? !ts.isComputedPropertyName(p.name) && on(p.initializer) : ts.isShorthandPropertyAssignment(p) && on(p.name)));
    if (ts.isPropertyAccessExpression(e)) return on(e.expression);
    if (ts.isElementAccessExpression(e)) return on(e.expression) && on(e.argumentExpression);
    if (ts.isConditionalExpression(e)) return on(e.whenTrue) && on(e.whenFalse);
    if (ts.isBinaryExpression(e)) return CARRIES.has(e.operatorToken.kind) && on(e.left) && on(e.right);
    if (ts.isNewExpression(e)) return ts.isIdentifier(e.expression) && KEY_BUILDER.test(e.expression.text) && (e.arguments ?? []).every(on);
    if (ts.isCallExpression(e)) {
      const c = e.expression;
      if (calleeLabel(c) === "Deno.env.get" && declarationOf(rootName(c)!) === undefined) return e.arguments.every(on);
      if (!KEY_STEP.test(calleeText(e) ?? "") || !e.arguments.every(on)) return false;
      if (ts.isPropertyAccessExpression(c)) return on(c.expression);
      return declarationOf(c as ts.Identifier)?.kind === "import" ? this.gates.resolveCall(path, e) === undefined : KEY_GLOBAL.test((c as ts.Identifier).text) && declarationOf(c as ts.Identifier) === undefined;
    }
    if (!ts.isIdentifier(e)) return false;
    const d = declarationOf(e);
    if (d === undefined) return e.text === "process" || KEY_GLOBAL.test(e.text);
    if (d.kind === "import") {
      const value = this.gates.importedConst(path, e.text);
      return value === "outside" || (value !== undefined && !holdsFunction(value) && !mayBeEmpty(value));
    }
    if (d.kind !== "var" || d.decl.initializer === undefined || (ts.getCombinedNodeFlags(d.decl) & ts.NodeFlags.Const) === 0 || written(d.scope, e.text)) return false;
    return ts.isSourceFile(d.scope) ? !holdsFunction(d.decl.initializer) : (d.element?.initializer === undefined || on(d.element.initializer)) && on(d.decl.initializer);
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
    if (!ts.isObjectLiteralExpression(e) && !ts.isCallExpression(e)) out.mixed = true;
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
      if (written(fn, id.text)) out.mixed = true;
      const handed = ts.isCallExpression(fn.parent) && ts.isPropertyAccessExpression(fn.parent.expression) && fn.parent.expression.name.text === "then" && fn.parent.arguments[0] === fn && fn.parameters[0] === param;
      if (handed) this.follow(path, ((fn.parent as ts.CallExpression).expression as ts.PropertyAccessExpression).expression, full, out, hops);
      else {
        out.params.push({ param, keys: full });
        if (param.initializer) this.follow(path, param.initializer, full, out, hops);
      }
    } else if (d?.kind === "var") {
      const own = keysTo(d.decl.name, id.text);
      if (own !== undefined && d.decl.initializer) this.follow(path, d.decl.initializer, [...own, ...keys], out, hops);
      const fixed = (ts.getCombinedNodeFlags(d.decl) & ts.NodeFlags.Const) !== 0;
      if (written(d.scope, id.text)) out.mixed = true;
      if (fixed && keys.length === 0) return;
      // `token = …`, `token ??= …`, or `held.token = …` when that member is what is followed.
      const visit = (n: ts.Node): void => {
        if (ts.isBinaryExpression(n) && ASSIGNS.has(n.operatorToken.kind)) {
          const [left, member] = ts.isPropertyAccessExpression(n.left) ? [n.left.expression, n.left.name.text] : [n.left];
          if (ts.isIdentifier(left) && left.text === id.text && (member === undefined ? !fixed : member === keys[0])) {
            this.follow(path, n.right, member === undefined ? keys : keys.slice(1), out, hops);
          }
        }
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
      if (callee.name.text === "catch" || e.arguments.length > 1) out.mixed = true;
      if (handler === undefined) return this.follow(path, callee.expression, keys, out, hops);
      return returned(handler).forEach((r) => this.follow(path, r, keys, out, hops));
    }
    const target = this.gates.resolveCall(path, e);
    if (target !== undefined) {
      if (hops <= 0 || target.beyond) return;
      const inner: Origins = { reads: new Set(), params: [], steps: out.steps, mixed: out.mixed };
      const values = returned(target.node);
      for (const r of values) this.follow(target.path, r, keys, inner, hops - 1);
      out.steps = inner.steps;
      out.mixed = inner.mixed || values.filter((v) => v.kind !== ts.SyntaxKind.NullKeyword).length > 1;
      if (inner.reads.size > 0) out.reads.add(e);
      for (const { param, keys: k } of inner.params) {
        const arg = param.parent === target.node ? e.arguments[(target.node as FunctionDecl).parameters.indexOf(param)] : undefined;
        if (arg !== undefined) this.follow(path, arg, k, out, hops);
      }
      return;
    }
    if (keys.length > 0) return;
    out.mixed = true;
    if (ts.isPropertyAccessExpression(callee)) this.follow(path, callee.expression, [], out, hops);
    e.arguments.forEach((x) => this.follow(path, x, [], out, hops));
  }
}

const where = (sf: ts.SourceFile, call: ts.CallExpression): string => `\`${calleeLabel(call.expression).slice(0, 80)}()\` at ${sf.fileName}:${sf.getLineAndCharacterOfPosition(call.getStart(sf)).line + 1}`;

/** Whether a call is given something named like the client, the session or its token. */
const givenSession = (call: ts.CallExpression): boolean => call.arguments.some((a) => /\b(?:supabase|client|session|token|access_token|jwt)\b/i.test(stripLiteralsAndComments(call.getSourceFile(), a)));

const holdsFunction = (n: ts.Node): boolean => ts.isFunctionLike(n) || (ts.forEachChild(n, (c) => holdsFunction(c) || undefined) ?? false);

function rootName(e: ts.Expression): ts.Identifier | undefined {
  return ts.isPropertyAccessExpression(e) ? rootName(e.expression) : ts.isIdentifier(e) ? e : undefined;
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
