// #360: Type-3 (near-miss) clone detection for security checks — the population jscpd
// structurally cannot see. jscpd is a raw-token Rabin-Karp match: the moment a copy-pasted
// auth/tenant check is EDITED (a scoping literal changed, a statement added), it stops being an
// exact clone and drops out of M4 entirely — which is precisely when it becomes the
// "patched one copy, missed the other" bug the M4 spec calls a bug-multiplier.
//
// divergedCloneFindings' scope is deliberately narrow to keep the false-positive rate defensible:
//   - only files the caller already screened as security-relevant — path-based
//     (touchesSecurityPath, the shared #226/#361 signal) OR, since #399, content-based (a
//     supabase query scoped by a tenant-key literal, touchesTenantSupabasePath — the per-entity
//     lib/ai/tools/*/lib/stores/* copy-paste vein that sits outside the v1 path vocabulary) —
//     this pass never runs repo-wide;
//   - only function-level comparison, with a minimum token mass;
//   - consistent whole-function renames (Type-2, Baker's parameterized match) are SKIPPED:
//     a faithfully-renamed copy is plain duplication, not divergence. What fires is literal
//     drift ('tenant_id' vs 'owner_id'), inconsistent identifier mapping, or a small
//     structural edit (statement added/removed) at >=90% token similarity.
//
// #809 adds wholeRepoDivergedCloneFindings — the same divergence math, opt-in and un-scoped by
// file selection (the caller may pass any subset, including non-security files), generic wording
// and Medium severity instead of the security framing, plus a volume cap since the caller can no
// longer be relied on to hand-pick a small file set.
//
// #1095 removes the cross-file-only restriction both passes carried. It cited #232's M4 rationale
// ("self-file clones are internally-repetitive DATA — SVG icon tables, enum literals"), which was
// MEASURED FALSE on 2026-07-25 against a real 2755-file target: 76% copy-pasted test setup/mock
// chains, 7% JSX render blocks, ZERO SVG/enum clusters. Two near-identical functions in ONE file
// where a fix landed in one copy and not the other are exactly what this detector exists to catch,
// and the in-file case has WEAKER discovery cues than the cross-file one — a different filename is
// a memory jog, a second copy 300 lines down in a file you believe you have read is not. The
// nested-function subsequence pair that only same-file comparison can produce is excluded in
// compare() (isNested).
//
// The cost was MEASURED, not guessed (2026-07-26, crbnos/carbon @ 92e19c04 — 4,080 source files,
// 4,043 into the whole-repo pass, capped at MAX_WIDE_FUNCTIONS; two runs of each variant, same
// machine, same optimized build):
//   - the ALWAYS-ON security-path pass: 60-70 ms -> 90-155 ms, and 0 -> 3 diverged families on a
//     target where cross-file comparison found none;
//   - the OPT-IN whole-repo pass: 175-213 s -> 242-459 s, and 204 -> 282 families (+38%). The
//     variance is machine noise; the direction is real, and it lands where it should — same-file
//     pairs are the ones most likely to clear the length prefilter and reach the LCS.
// The same commit precomputes rawJoined/normJoined, which is why the whole-repo pass is FASTER
// than it is without this change on the pre-#1095 code (618 s on the same target) while doing
// strictly more work. MAX_WIDE_FUNCTIONS + M4-98 already bound that pass, so no new cap is added.
//
// Everything emitted is REVIEW tier (reviewFinding) — "these two checks disagree; which one is
// right?" is an adjudication question, not a mechanical verdict. Full Type-4 semantic clone
// detection remains out of scope (an open research problem; see #360).

import ts from "typescript";
import type { Finding } from "./findings.js";
import { reviewFinding } from "./review-tier.js";
import { AUTHED_NO_ROLE_CHECK_GUARD_RE, ROUTE_NOAUTH_GUARD_RE } from "./scan/guard-vocabulary.js";
import { TENANT_KEY_RE, TENANT_SCOPE_COLUMN } from "./scan/scope-vocabulary.js";

export const M4_DIVERGED_TAXONOMY = "M4 — Diverged security-path clone";
// #809: the opt-in whole-repo extension's taxonomy — deliberately distinct from the taxonomy
// above so a report can tell "diverged security check" (High, always-on) apart from "diverged
// clone somewhere in the codebase" (Medium, opt-in) at a glance.
export const M4_DIVERGED_WIDE_TAXONOMY = "M4 — Diverged clone (whole-repo)";

export interface SecurityPathFile {
  /** Target-relative path, e.g. "lib/auth/require-tenant.ts". */
  path: string;
  source: string;
}

// A function below this many normalized tokens carries too little structure for "same shape,
// different literal" to mean anything — tiny guards legitimately look alike.
const MIN_FN_TOKENS = 40;
// LCS token similarity floor for the structural-edit branch. Two independently-written handlers
// in the same framework rarely exceed ~0.8; a copy-paste with one edited statement sits >0.9.
const MIN_SIMILARITY = 0.9;
// Cheap prefilter: a pair whose token counts differ by more than this ratio cannot reach
// MIN_SIMILARITY, so skip the O(n*m) LCS.
const MIN_LENGTH_RATIO = 0.8;
// #474: token sequences are joined with a separator no token can contain, so `["a","bc"]` and
// `["ab","c"]` never compare equal. It used to sit inline as a raw U+001F byte, invisible in every
// editor and diff; naming it keeps #474's guarantee legible.
const TOKEN_SEP = "\u001f";

interface FnTokens {
  path: string;
  name: string;
  startLine: number;
  endLine: number;
  /** Structure sequence: identifiers -> "ID", literals -> "LIT", everything else its own kind. */
  norm: string[];
  /** Actual token text, index-aligned with norm. */
  raw: string[];
  /** #1095: `raw`/`norm` joined ONCE at extraction. compare() ran both joins per PAIR, so the
   *  two cheap identity checks were the pass's dominant cost — O(tokens) of string allocation on
   *  every one of the O(n^2) comparisons. Precomputing makes them string-compares. */
  rawJoined: string;
  normJoined: string;
  /** #1400: per-token TYPE_SYNTAX / NESTED_BODY bits, index-aligned with norm (see tokenMarks). */
  marks: Uint8Array;
}

// #1400: TypeScript type syntax (an annotation, a type literal, `as T`, `<T>` type arguments) is
// erased before the code runs: it carries no behaviour, so it is never a check that drifted.
const TYPE_SYNTAX = 1;
// #1400: the body of a function nested inside the compared one — a callback's statements are
// logic in their own right, never "an argument of a different call".
const NESTED_BODY = 2;

function isTsxPath(path: string): boolean {
  return path.endsWith(".tsx") || path.endsWith(".jsx");
}

const LITERAL_KINDS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.StringLiteral,
  ts.SyntaxKind.NoSubstitutionTemplateLiteral,
  ts.SyntaxKind.TemplateHead,
  ts.SyntaxKind.TemplateMiddle,
  ts.SyntaxKind.TemplateTail,
  ts.SyntaxKind.NumericLiteral,
  ts.SyntaxKind.BigIntLiteral,
  ts.SyntaxKind.RegularExpressionLiteral,
]);

function tokenize(text: string, tsx: boolean): { norm: string[]; raw: string[]; starts: number[] } {
  const scanner = ts.createScanner(
    ts.ScriptTarget.Latest,
    /* skipTrivia */ true,
    tsx ? ts.LanguageVariant.JSX : ts.LanguageVariant.Standard,
    text,
  );
  const norm: string[] = [];
  const raw: string[] = [];
  const starts: number[] = [];
  // #1443: a bare scanner reads every `}` as a block close, including one that closes a template `${`; the parser
  // tells it to re-scan. Without that, the rest of the template and every token up to the next
  // backtick came back as ONE literal, so the code in it was compared as a string. `true` marks an
  // open substitution, `false` an ordinary brace.
  const braces: boolean[] = [];
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if (kind === ts.SyntaxKind.OpenBraceToken) braces.push(false);
    else if (kind === ts.SyntaxKind.TemplateHead) braces.push(true);
    else if (kind === ts.SyntaxKind.CloseBraceToken && braces.pop()) {
      kind = scanner.reScanTemplateToken(/* isTaggedTemplate */ false);
      if (kind === ts.SyntaxKind.TemplateMiddle) braces.push(true);
    }
    if (kind === ts.SyntaxKind.Identifier || kind === ts.SyntaxKind.PrivateIdentifier) norm.push("ID");
    else if (LITERAL_KINDS.has(kind)) norm.push("LIT");
    else norm.push(String(kind));
    raw.push(scanner.getTokenText());
    starts.push(scanner.getTokenStart());
  }
  return { norm, raw, starts };
}

// #1400: per-source-position TYPE_SYNTAX / NESTED_BODY bits over `node`'s full span (index 0 is
// node.pos). A TypeNode covers its own tokens; the `:` that introduces an annotation, the
// `as`/`satisfies` keyword and the angle brackets of type arguments/parameters sit OUTSIDE any
// TypeNode, so they are marked explicitly.
function tokenMarks(node: ts.Node, sf: ts.SourceFile): Uint8Array {
  const text = sf.text;
  const marks = new Uint8Array(node.end - node.pos);
  const mark = (start: number, end: number, bit: number): void => {
    for (let p = Math.max(start, node.pos); p < Math.min(end, node.end); p++) marks[p - node.pos]! |= bit;
  };
  const angle = (list: ts.NodeArray<ts.Node>): void => {
    const open = text.lastIndexOf("<", list[0]!.getStart(sf));
    const close = text.indexOf(">", list.end);
    if (open >= 0 && close >= 0) mark(open, close + 1, TYPE_SYNTAX);
  };
  const visit = (n: ts.Node): void => {
    if (ts.isTypeNode(n) && !ts.isExpressionWithTypeArguments(n)) {
      mark(n.getStart(sf), n.getEnd(), TYPE_SYNTAX);
      const parent = n.parent as ts.Node & { type?: ts.Node };
      if (parent.type === n && !ts.isAsExpression(parent) && !ts.isSatisfiesExpression(parent) && !ts.isTypeAssertionExpression(parent)) {
        const colon = text.lastIndexOf(":", n.getStart(sf));
        if (colon >= parent.getStart(sf)) mark(colon, colon + 1, TYPE_SYNTAX);
      }
      return;
    }
    if (ts.isAsExpression(n) || ts.isSatisfiesExpression(n)) mark(n.expression.getEnd(), n.getEnd(), TYPE_SYNTAX);
    if ((ts.isCallExpression(n) || ts.isNewExpression(n)) && n.typeArguments?.length) angle(n.typeArguments);
    if (ts.isFunctionLike(n) && n.typeParameters?.length) angle(n.typeParameters);
    if (n !== node && ts.isFunctionLike(n) && "body" in n && n.body) mark(n.body.getStart(sf), n.body.getEnd(), NESTED_BODY);
    ts.forEachChild(n, visit);
  };
  visit(node);
  return marks;
}

// #1068: method decorators that only say WHERE/HOW a handler is mounted or documented (NestJS
// route verbs, versioning, response shaping, OpenAPI docs). An explicit allow-list on purpose:
// anything not named here — guards, roles, public/skip-auth markers, interceptors, pipes, throttles,
// and every unknown custom decorator — is kept in the compared text, because a dropped decorator
// that turns out to enforce something is a hidden check. OpenAPI security markers (ApiBearerAuth,
// ApiSecurity) are deliberately absent: documentation-only, but their names read as the check.
const ROUTING_DECORATORS = new Set([
  "Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All", "Search",
  "Version", "HttpCode", "Header", "Redirect", "Render", "Sse",
  "ApiOperation", "ApiResponse", "ApiOkResponse", "ApiCreatedResponse", "ApiTags", "ApiParam", "ApiQuery", "ApiBody", "ApiExcludeEndpoint",
]);

// #1068: the passport strategy names whose AuthGuard literal may be normalised when the handler's own
// route names it. Each is a THIRD-PARTY identity provider: twin callbacks for two of them (the
// ghostfolio google/oidc pair) delegate authentication to an external IdP and are interchangeable by
// construction, so the literal is parameterisation, not a check. The names are the strategy ids
// the common passport packages register (passport-google-oauth20 → "google", passport-github2 →
// "github", passport-azure-ad → "azuread-openidconnect", passport-saml → "saml", …) plus the
// generic OIDC/OAuth2 ids. Deliberately ABSENT — and so always compared — are strategies that ARE
// the local check or its absence: jwt, local, anonymous, bearer, api-key/headerapikey, basic,
// session, and every custom/unknown name. A route segment equal to one of those is not evidence
// of parameterisation: `jwt/charge` vs `anonymous/charge` is an auth downgrade (verifier probe, MR !14).
const THIRD_PARTY_IDP_STRATEGIES = new Set([
  "google", "oidc", "openidconnect", "oauth2", "github", "gitlab", "bitbucket", "facebook", "apple",
  "microsoft", "azuread-openidconnect", "azure-ad", "saml", "twitter", "linkedin", "auth0", "okta",
  "keycloak", "discord", "slack", "cognito",
]);

// #1402: the same third-party IdPs as `provider:` values, plus "azure" — supabase-js's id for
// Azure AD, the one spelling measured in the corpus that the passport list above lacks (carbon's
// four login.tsx copies). Local/no-auth values ("email", "credential", "anonymous") and non-IdP
// providers (AI vendors, mail transports — `provider` is an overloaded key) stay compared.
const isOAuthProviderId = (id: string): boolean => THIRD_PARTY_IDP_STRATEGIES.has(id) || id === "azure";

function decoratorName(d: ts.Decorator): string | undefined {
  const callee = ts.isCallExpression(d.expression) ? d.expression.expression : d.expression;
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  return undefined;
}

function functionsOf(file: SecurityPathFile): FnTokens[] {
  const sf = ts.createSourceFile(
    file.path,
    file.source,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    isTsxPath(file.path) ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const tsx = isTsxPath(file.path);
  const fns: FnTokens[] = [];

  // #1773 (corpus FP-floor triage): two ghostfolio auth.controller.ts NestJS callback handlers with
  // byte-identical bodies, differing only in `@Get('google/callback')` vs `@Get('oidc/callback')`
  // and `AuthGuard('google')` vs `AuthGuard('oidc')`, were reported as a drifted security check.
  // #1068 review: decorators are NOT uniformly mount metadata — `@UseGuards`, `@Roles`, `@Public`
  // and friends ARE the authorization check, and dropping them all hid a guarded/unguarded twin
  // pair outright. So only ROUTING_DECORATORS (where/how a handler is mounted or documented) are
  // dropped; every other decorator — including any unknown one, since dropping an unknown can hide
  // a check — stays in the compared text. Separately, a passport `AuthGuard('<strategy>')` whose
  // strategy is a THIRD_PARTY_IDP_STRATEGIES entry AND names a segment of the handler's own route
  // path is provider parameterisation, so its literal is normalised. A local/no-auth/token/unknown
  // strategy is never normalised, even when the route is named for it: `jwt/charge` AuthGuard('jwt')
  // vs `anonymous/charge` AuthGuard('anonymous') still diverges.
  // `bodyAt` is where the verbatim source slice starts inside the compared text, and `bodyFrom`
  // where that slice starts in the file — so a body token's file position is recoverable (#1400).
  const comparedText = (node: ts.Node): { text: string; bodyAt: number; bodyFrom: number } => {
    const decorators = ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : [];
    if (decorators.length === 0) return { text: node.getText(sf), bodyAt: 0, bodyFrom: node.getStart(sf) };
    const routeSegments = new Set<string>();
    const kept: string[] = [];
    for (const d of decorators) {
      const name = decoratorName(d);
      if (name && ROUTING_DECORATORS.has(name)) {
        if (ts.isCallExpression(d.expression)) {
          for (const arg of d.expression.arguments) {
            if (ts.isStringLiteralLike(arg)) for (const seg of arg.text.split("/")) if (seg) routeSegments.add(seg);
          }
        }
        continue;
      }
      kept.push(d.getText(sf));
    }
    const providerLiteral = /\bAuthGuard\(\s*(['"`])([^'"`]+)\1\s*\)/g;
    const keptText = kept
      .map((t) => t.replace(providerLiteral, (whole, _q: string, strategy: string) => (THIRD_PARTY_IDP_STRATEGIES.has(strategy) && routeSegments.has(strategy) ? "AuthGuard('<route-provider>')" : whole)))
      .join("\n");
    const bodyFrom = decorators[decorators.length - 1]!.getEnd();
    return { text: `${keptText}\n${sf.text.slice(bodyFrom, node.getEnd())}`, bodyAt: keptText.length + 1, bodyFrom };
  };
  // #1773: `cookies: { get, set, remove }` is the @supabase/ssr adapter contract (mvp-boilerplate
  // and subscription-payments utils/supabase/middleware.ts). `set` and `remove` are the same
  // request+response write differing only in `value` vs `value: ''` — the interface, not drift.
  const isSupabaseCookieAdapterMethod = (node: ts.MethodDeclaration): boolean =>
    ts.isObjectLiteralExpression(node.parent) &&
    ts.isPropertyAssignment(node.parent.parent) &&
    ts.isIdentifier(node.parent.parent.name) &&
    node.parent.parent.name.text === "cookies";

  const record = (name: string, node: ts.Node): void => {
    const compared = comparedText(node);
    const { norm, raw, starts } = tokenize(compared.text, tsx);
    if (norm.length < MIN_FN_TOKENS) return;
    const sourceMarks = tokenMarks(node, sf);
    const marks = new Uint8Array(norm.length);
    for (let i = 0; i < starts.length; i++) {
      if (starts[i]! < compared.bodyAt) continue; // kept decorator text is compared as-is, never marked
      marks[i] = sourceMarks[starts[i]! - compared.bodyAt + compared.bodyFrom - node.pos] ?? 0;
    }
    fns.push({
      path: file.path,
      name,
      startLine: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      endLine: sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1,
      norm,
      raw,
      rawJoined: raw.join(TOKEN_SEP),
      normJoined: norm.join(TOKEN_SEP),
      marks,
    });
  };

  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.body) {
      record(node.name?.text ?? "(anonymous)", node);
    } else if (ts.isMethodDeclaration(node) && node.body) {
      if (!isSupabaseCookieAdapterMethod(node)) record(ts.isIdentifier(node.name) ? node.name.text : "(method)", node);
    } else if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      record(ts.isIdentifier(node.name) ? node.name.text : "(anonymous)", node.initializer);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return fns;
}

// Token-level LCS length, two-row DP. Function token counts are small (hundreds) and the caller
// prefilters on length ratio, so O(n*m) is fine at this scope.
function lcsLength(a: string[], b: string[]): number {
  let prev = new Array<number>(b.length + 1).fill(0);
  let curr = new Array<number>(b.length + 1).fill(0);
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      curr[j] = a[i - 1] === b[j - 1] ? prev[j - 1]! + 1 : Math.max(prev[j]!, curr[j - 1]!);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[b.length]!;
}

interface Divergence {
  a: FnTokens;
  b: FnTokens;
  /** Aligned token-level diffs for the norm-identical case, e.g. `'tenant_id' ↔ 'owner_id'`. */
  diffs?: string[];
  /** Similarity for the structural-edit case. */
  similarity?: number;
}

// Norm-identical pair: same structure, only identifier/literal values can differ. Returns the
// diverging positions, or null when the pair is a CONSISTENT rename (Type-2) — identifiers map
// bijectively and every literal matches — which is faithful duplication, not drift.
function alignedDivergence(a: FnTokens, b: FnTokens): string[] | null {
  const fwd = new Map<string, string>();
  const rev = new Map<string, string>();
  const diffs: string[] = [];
  for (let i = 0; i < a.norm.length; i++) {
    const ra = a.raw[i]!;
    const rb = b.raw[i]!;
    if (a.norm[i] === "LIT") {
      if (ra !== rb) diffs.push(`${ra} ↔ ${rb}`);
    } else if (a.norm[i] === "ID") {
      const mappedTo = fwd.get(ra);
      const mappedFrom = rev.get(rb);
      if ((mappedTo !== undefined && mappedTo !== rb) || (mappedFrom !== undefined && mappedFrom !== ra)) {
        diffs.push(`${ra} ↔ ${rb}`);
      } else {
        fwd.set(ra, rb);
        rev.set(rb, ra);
      }
    }
  }
  return diffs.length > 0 ? diffs : null;
}

// #1095: same-file pairs ARE compared now (see divergedCloneFindings' header), but a function
// NESTED inside another is a token SUBSEQUENCE of its parent, which LCS scores as near-identity —
// a containment relationship, not two copies that drifted. Cross-file comparison could never
// produce this pair, so the exclusion appears only now. Line ranges, not token math: exact.
function isNested(a: FnTokens, b: FnTokens): boolean {
  if (a.path !== b.path) return false;
  return (a.startLine <= b.startLine && a.endLine >= b.endLine) || (b.startLine <= a.startLine && b.endLine >= a.endLine);
}

// Token-level LCS alignment as index pairs. Full table, so it runs only on a pair that already
// cleared the similarity floor — paid per FLAGGED pair, never per compared pair.
function lcsAlignment(a: string[], b: string[]): [number, number][] {
  const w = b.length + 1;
  const dp = new Uint32Array((a.length + 1) * w);
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i * w + j] = a[i - 1] === b[j - 1] ? dp[(i - 1) * w + j - 1]! + 1 : Math.max(dp[(i - 1) * w + j]!, dp[i * w + j - 1]!);
    }
  }
  const pairs: [number, number][] = [];
  for (let i = a.length, j = b.length; i > 0 && j > 0; ) {
    if (a[i - 1] === b[j - 1]) pairs.push([--i, --j]);
    else if (dp[(i - 1) * w + j]! >= dp[i * w + j - 1]!) i--;
    else j--;
  }
  return pairs.reverse();
}

const WORD = /^[\p{L}_$#][\p{L}\p{N}_$]*$/u;

// Bracket nesting of one function's tokens: `enclosing[i]` is the innermost open bracket around
// token i (-1 at top level) and `callParen` maps a callee token to the `(` it opens. A template
// head or middle (`…${`) opens a bracket; the middle or tail that follows (`}…`) closes it (#1443).
interface CallShape {
  enclosing: Int32Array;
  callParen: Map<number, number>;
}

function callShape(fn: FnTokens): CallShape {
  const enclosing = new Int32Array(fn.raw.length).fill(-1);
  const callParen = new Map<number, number>();
  const stack: number[] = [];
  for (let i = 0; i < fn.raw.length; i++) {
    const t = fn.raw[i]!;
    enclosing[i] = stack.at(-1) ?? -1;
    const literal = fn.norm[i] === "LIT";
    if (t === ")" || t === "]" || t === "}" || (literal && t.startsWith("}"))) stack.pop();
    if (t === "(") {
      let k = i - 1;
      while (k >= 0 && fn.marks[k]! & TYPE_SYNTAX) k--; // `fetch<T>(` — skip the type arguments
      const member = fn.raw[k - 1] === "." || fn.raw[k - 1] === "?.";
      // A callee is an identifier — or any word after a dot (`.from(`, `.get(` scan as keywords) —
      // that is not the compared function's own declaration name or a nested `function name(`.
      if (k >= 0 && WORD.test(fn.raw[k]!) && (fn.norm[k] === "ID" || member) && (member || (fn.raw[k] !== fn.name && fn.raw[k - 1] !== "function"))) {
        callParen.set(k, i);
      }
      stack.push(i);
    } else if (t === "[" || t === "{" || (literal && t.endsWith("${"))) {
      stack.push(i);
    }
  }
  return { enclosing, callParen };
}

// Round 2 of #1400 (verifier probes on MR !44): a swapped call is only parameterisation when
// neither side is itself a check. Two families are, and a swap involving either is drift:
//  - query scoping. Supabase/Knex chains carry the tenant filter as a plain argument of a chained
//    method, so `.eq("org_id", orgId)` -> `.limit(1)` keeps every object literal identical and
//    still drops the filter. The names are MEASURED from the builder APIs, not recalled:
//    @supabase/postgrest-js 2.108.1 PostgrestFilterBuilder declares exactly these 31 filter
//    methods (plus throwOnError, which filters nothing), and knex 3.1.0's QueryInterface spells
//    every row filter where*/orWhere*/andWhere*/having*/orHaving*/andHaving* (Kysely's where/having
//    share the prefix).
//  - authentication/authorization guards: `await requireOrgMember(user, org)` ->
//    `await requireUser(user)` is the body-level twin of the jwt->anonymous route downgrade #1068
//    keeps firing. The vocabulary is the one harvey-route-noauth / harvey-authed-no-role-check
//    already use (./scan/guard-vocabulary.ts), not a new list.
const SUPABASE_FILTER_METHODS = new Set([
  "containedBy", "contains", "eq", "filter", "gt", "gte", "ilike", "ilikeAllOf", "ilikeAnyOf", "in", "is",
  "isDistinct", "like", "likeAllOf", "likeAnyOf", "lt", "lte", "match", "neq", "not", "notIn", "or", "overlaps",
  "rangeAdjacent", "rangeGt", "rangeGte", "rangeLt", "rangeLte", "regexIMatch", "regexMatch", "textSearch",
]);
const SQL_BUILDER_FILTER = /^(?:and|or)?(?:where|having)/i;
const isCheckCallee = (name: string): boolean =>
  SUPABASE_FILTER_METHODS.has(name) ||
  SQL_BUILDER_FILTER.test(name) ||
  ROUTE_NOAUTH_GUARD_RE.test(`${name}(`) ||
  AUTHED_NO_ROLE_CHECK_GUARD_RE.test(name);

const stripQuotes = (lit: string): string => lit.replace(/^['"`]|['"`]$/g, "");

// The literal at i is an OAuth provider id passed as `provider: "<id>"`; returns the index of the
// `{` of the object literal holding it, or -1.
function providerObject(fn: FnTokens, shape: CallShape, i: number): number {
  if (fn.norm[i] !== "LIT" || fn.raw[i - 1] !== ":" || fn.raw[i - 2] !== "provider") return -1;
  if (!isOAuthProviderId(stripQuotes(fn.raw[i]!))) return -1;
  const open = shape.enclosing[i]!;
  return open >= 0 && fn.raw[open] === "{" ? open : -1;
}

// True when token i sits inside `open` (an open-bracket index) at any depth.
function within(shape: CallShape, i: number, open: number): boolean {
  for (let k = shape.enclosing[i]!; k >= 0; k = shape.enclosing[k]!) if (k === open) return true;
  return false;
}

// One object property, optionally with its separating comma: `scopes: "email",`.
function isOneProperty(fn: FnTokens, run: number[]): boolean {
  const toks = run.map((x) => fn.raw[x]!);
  if (toks[0] === ",") toks.shift();
  else if (toks.at(-1) === ",") toks.pop();
  if (toks.length < 3 || !WORD.test(toks[0]!) || toks[1] !== ":") return false;
  let depth = 0;
  for (const t of toks.slice(2)) {
    if (t === "(" || t === "[" || t === "{") depth++;
    else if (t === ")" || t === "]" || t === "}") depth--;
    else if (t === "," && depth === 0) return false;
    if (depth < 0) return false;
  }
  return depth === 0;
}

// #1444: the row-filter key of the ORM option bags (Prisma, Drizzle, TypeORM and Sequelize spell it
// `where`, Sequelize's aggregate one `having`), the `filter` of a Supabase realtime subscription,
// and the MongoDB/Mongoose aggregation filter stage (`$match`, `match` in drivers that drop the `$`).
const QUERY_SCOPE_KEYS = new Set(["where", "having", "filter", "match", "$match"]);
// A name is scope when it is a query-filter key or a tenant/owner name in the vocabularies the
// M1-side detectors already use: TENANT_KEY_RE (the #399 tenant-key admission, unanchored so it
// also reads a key inside a string) and TENANT_SCOPE_COLUMN (the Prisma/Drizzle/client-supplied-
// tenant column vocabulary: camelCase or `_id`, plus `team` and `company`).
const isScopeName = (name: string): boolean => QUERY_SCOPE_KEYS.has(name) || TENANT_KEY_RE.test(name) || TENANT_SCOPE_COLUMN.test(name);

// #1444: true when the argument list of one of the substituted calls, object and array literals
// included, names scope anywhere: a key, a value or string content. Census over the 15 locally mirrored pins
// (2026-11-08): of the 21 same-file pairs whose only unexplained differences sat inside such a
// literal, 19 were payloads (log fields, credentials, message and e-mail bodies, named arguments),
// 1 was scoping (boxyhq `findMany({ where: { teamId } })` vs `findUnique({ where: { id } })`) and 1
// formatter options. This keeps the scoping pair and one payload that carries `userId`.
//
// What this costs, stated because it is a recall trade: it is a NAME test. A copy that drops a scope
// the vocabularies have no name for is spared as two callers of different things. That covers a
// name outside both (`orgRef`, `workspaceSlug`, `accountUuid`, `project_id`), a scope carried
// only through a spread (`...scope`), and a codebase's own tenant key (inbox-zero's
// `emailAccountId`). All of these fired under #1400's rule. GitLab #1806 holds that gap.
function carriesScope(fn: FnTokens, shape: CallShape, subs: Set<number>): boolean {
  for (let i = 0; i < fn.raw.length; i++) {
    if (fn.marks[i]! & NESTED_BODY) continue;
    const text = fn.norm[i] === "LIT" ? stripQuotes(fn.raw[i]!) : fn.raw[i]!;
    if (!(fn.norm[i] === "LIT" || WORD.test(text)) || !isScopeName(text)) continue;
    let k = shape.enclosing[i]!;
    while (k >= 0 && !subs.has(k) && (fn.raw[k] === "(" || fn.raw[k] === "{" || fn.raw[k] === "[")) k = shape.enclosing[k]!;
    if (k >= 0 && subs.has(k)) return true;
  }
  return false;
}

// #1400 / #1402: a flagged pair is PARAMETERISATION, not drift, when every difference between the
// two functions is explained by one of two measured families and nothing else differs:
//
//  - #1400 "two callers of different things": at least one aligned call names a different method
//    (two endpoints in one try/catch-to-403 shell, one awaiting accessTokens.exchangeStaticToken(...)
//    and the other passkeys.verifyAssertion(...)). That call's own argument list may differ — a
//    different function takes different inputs — but NOT the contents of an object/array literal
//    passed to it, nor a callback body: filters, options and logic stay compared. Type syntax may
//    differ too: it is erased before the code runs. The renamed methods and receivers still go
//    through the aligned branch's bijection, so ONE call site switched while its siblings were not
//    is still the inconsistent-mapping drift class, and any added statement is an unexplained gap.
//    A different receiver alone (`prisma.customer.findMany` vs `prisma.order.findMany`) is not a
//    different method, so a per-model copy that dropped a scoping filter still fires. #1444: an
//    object/array literal passed to the swapped call is explained too, but only when no such
//    literal on EITHER side names scope (carriesScope) — so `logger.info(msg, { durationMs })` vs
//    `logger.warn(msg, { ...failureFields })` is two log calls, while `findMany({ where: { orgId } })`
//    vs `findFirst({ where: {} })` still fires. A swap where
//    EITHER method is a query filter or a guard (isCheckCallee) is never explained — which is why
//    ghostfolio's own accessTokenLogin/verifyAuthentication pair, the shape this rule was filed for,
//    still fires: `verifyAuthentication` is a guard name in harvey-route-noauth's vocabulary.
//  - #1402 provider parameterisation: the only substituted literals are two OAuth provider ids in
//    `provider:` position (carbon's signInWithOAuth({ provider: "google" }) vs "azure"), plus at
//    most ONE property added inside that provider's own options object (Azure's `scopes: "email"`).
//
// What this costs, stated because it is a recall trade: a copy whose ONLY change is which
// non-check function a call reaches, with different plain arguments, is now spared. Guards
// (`requireOrgMember(user, org)` -> `requireUser(user)`, M4-P-DIV-GUARD-SWAPPED) and query
// filters (`.eq("org_id", orgId)` -> `.limit(1)`, M4-P-DIV-FILTER-SWAPPED) are outside that by
// construction, and a copy that ALSO added, removed or reordered a statement still fires
// (M4-P-DIV-STATEMENT-ADDED). A guard whose name the vocabulary does not know is the residual gap.
function explainedVariation(a: FnTokens, b: FnTokens, pairs: [number, number][]): boolean {
  const shapeA = callShape(a);
  const shapeB = callShape(b);
  const subA = new Set<number>(); // `(` of each call whose target differs
  const subB = new Set<number>();
  for (const [i, j] of pairs) {
    const pa = shapeA.callParen.get(i);
    const pb = shapeB.callParen.get(j);
    if (pa !== undefined && pb !== undefined && a.raw[i] !== b.raw[j]) {
      if (isCheckCallee(a.raw[i]!) || isCheckCallee(b.raw[j]!)) return false; // a swapped check is drift
      subA.add(pa);
      subB.add(pb);
    }
  }
  // Only the substituted call's own argument list counts, reached through call parentheses — and,
  // when neither side's literals name scope (#1444), through the object/array literals passed to
  // it. A callback body always stays compared.
  const objectsExplained = !carriesScope(a, shapeA, subA) && !carriesScope(b, shapeB, subB);
  const inSubstitutedArgs = (fn: FnTokens, shape: CallShape, subs: Set<number>, i: number): boolean => {
    if (fn.marks[i]! & NESTED_BODY) return false;
    for (let k = shape.enclosing[i]!; k >= 0; k = shape.enclosing[k]!) {
      if (subs.has(k)) return true;
      if (fn.raw[k] !== "(" && !(objectsExplained && (fn.raw[k] === "{" || fn.raw[k] === "["))) return false;
    }
    return false;
  };

  const fwd = new Map<string, string>();
  const rev = new Map<string, string>();
  const literalMap = new Map<string, string>();
  const providerObjA = new Set<number>();
  const providerObjB = new Set<number>();
  const gapA: number[] = [];
  const gapB: number[] = [];
  let nextA = 0;
  let nextB = 0;
  const collectGap = (fn: FnTokens, shape: CallShape, subs: Set<number>, from: number, to: number, out: number[]): void => {
    for (let x = from; x < to; x++) if (!(fn.marks[x]! & TYPE_SYNTAX) && !inSubstitutedArgs(fn, shape, subs, x)) out.push(x);
  };
  for (const [i, j] of pairs) {
    collectGap(a, shapeA, subA, nextA, i, gapA);
    collectGap(b, shapeB, subB, nextB, j, gapB);
    nextA = i + 1;
    nextB = j + 1;
    const ra = a.raw[i]!;
    const rb = b.raw[j]!;
    if (a.marks[i]! & b.marks[j]! & TYPE_SYNTAX) continue;
    if (inSubstitutedArgs(a, shapeA, subA, i) || inSubstitutedArgs(b, shapeB, subB, j)) continue;
    if (a.norm[i] === "LIT") {
      if (ra === rb) continue;
      const objA = providerObject(a, shapeA, i);
      const objB = providerObject(b, shapeB, j);
      if (objA < 0 || objB < 0 || (literalMap.get(ra) ?? rb) !== rb) return false; // literal drift
      literalMap.set(ra, rb);
      providerObjA.add(objA);
      providerObjB.add(objB);
    } else if (a.norm[i] === "ID") {
      // The declaration names are the pair's identity, not a reference — kept out of the mapping so
      // ghostfolio's `verifyAuthentication` method calling `webAuthService.verifyAuthentication`
      // does not read as one name bound to two.
      if (ra === a.name && rb === b.name && a.raw[i - 1] !== "." && b.raw[j - 1] !== ".") continue;
      if ((fwd.get(ra) ?? rb) !== rb || (rev.get(rb) ?? ra) !== ra) return false; // inconsistent mapping
      fwd.set(ra, rb);
      rev.set(rb, ra);
    }
  }
  collectGap(a, shapeA, subA, nextA, a.raw.length, gapA);
  collectGap(b, shapeB, subB, nextB, b.raw.length, gapB);

  if (gapA.length > 0 || gapB.length > 0) {
    // Only #1402's one added provider option may remain: one side, contiguous, one property, inside
    // the object literal that carries the provider id.
    if (gapA.length > 0 && gapB.length > 0) return false;
    const [fn, shape, gap, objects] = gapA.length > 0 ? [a, shapeA, gapA, providerObjA] : [b, shapeB, gapB, providerObjB];
    if (objects.size === 0 || gap.at(-1)! - gap[0]! + 1 !== gap.length) return false;
    if (!gap.every((x) => [...objects].some((open) => within(shape, x, open)))) return false;
    if (!isOneProperty(fn, gap)) return false;
  }
  return subA.size > 0 || literalMap.size > 0;
}

function compare(a: FnTokens, b: FnTokens): Divergence | null {
  if (isNested(a, b)) return null;
  if (a.rawJoined === b.rawJoined) return null; // Type-1 exact — jscpd's job
  if (a.normJoined === b.normJoined) {
    const diffs = alignedDivergence(a, b);
    if (!diffs) return null; // consistent Type-2 rename, skip
    return explainedVariation(a, b, a.norm.map((_, i) => [i, i])) ? null : { a, b, diffs };
  }
  const [shorter, longer] = a.norm.length <= b.norm.length ? [a.norm, b.norm] : [b.norm, a.norm];
  if (shorter.length / longer.length < MIN_LENGTH_RATIO) return null;
  const similarity = (2 * lcsLength(a.norm, b.norm)) / (a.norm.length + b.norm.length);
  if (similarity < MIN_SIMILARITY) return null;
  return explainedVariation(a, b, lcsAlignment(a.norm, b.norm)) ? null : { a, b, similarity };
}

const MAX_DIFFS_SHOWN = 4;
const MAX_MEMBERS_SHOWN = 5;

// #1095: two-member titles. Since same-file pairs are now compared, printing the path on both
// sides would read as a rendering bug on the common in-file case; collapse it the way
// selfFileCloneDisclosureFinding (src/quality-scan.ts) already does for jscpd's self-clones.
function pairLabel(a: FnTokens, b: FnTokens): string {
  return a.path === b.path ? `${a.path}::${a.name} ↔ ::${b.name}` : `${a.path}::${a.name} ↔ ${b.path}::${b.name}`;
}

// One finding per FAMILY (connected component of flagged pairs), not per pair. Measured
// 2026-07-16 on the #222 corpus: per-pair emission turned boxyhq's one drifted
// getServerSideProps boilerplate family (8 pages) into 21 findings — n(n-1)/2 rows for one
// review decision. A family is one adjudication: "these N copies of the same check disagree".
interface Family {
  members: FnTokens[];
  divergences: Divergence[];
}

// Union-find over the flagged pairs -> one family per connected component, largest first. Shared
// by both the security-path pass and the #809 whole-repo pass — the family-collapsing rationale
// (one adjudication per drifted group, not one per pair) applies identically to either scope.
function buildFamilies(divergences: Divergence[]): Family[] {
  const parent = new Map<FnTokens, FnTokens>();
  const find = (x: FnTokens): FnTokens => {
    const p = parent.get(x) ?? x;
    if (p === x) return x;
    const root = find(p);
    parent.set(x, root);
    return root;
  };
  for (const d of divergences) parent.set(find(d.a), find(d.b));

  const families = new Map<FnTokens, Family>();
  for (const d of divergences) {
    const root = find(d.a);
    const fam = families.get(root) ?? { members: [], divergences: [] };
    for (const fn of [d.a, d.b]) if (!fam.members.includes(fn)) fam.members.push(fn);
    fam.divergences.push(d);
    families.set(root, fam);
  }
  return [...families.values()].sort((a, b) => b.members.length - a.members.length);
}

function familyFinding(fam: Family, i: number): Finding {
  const members = [...fam.members].sort((a, b) => a.path.localeCompare(b.path) || a.startLine - b.startLine);
  const loc = (f: FnTokens): string => `${f.path}:${f.startLine}-${f.endLine}`;
  // The strongest pair is the one with aligned literal diffs (structure-identical); otherwise
  // the highest-similarity structural edit.
  const aligned = fam.divergences.filter((d) => d.diffs);
  const best = aligned[0] ?? [...fam.divergences].sort((a, b) => (b.similarity ?? 0) - (a.similarity ?? 0))[0]!;
  const pairEvidence = best.diffs
    ? `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are structurally IDENTICAL but disagree at ${best.diffs.length} token position(s): ${best.diffs.slice(0, MAX_DIFFS_SHOWN).join("; ")}${best.diffs.length > MAX_DIFFS_SHOWN ? "; …" : ""}`
    : `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are ${Math.round((best.similarity ?? 0) * 100)}% token-identical after normalization — a copy-pasted check with statement(s) added, removed, or reordered`;
  const memberList = members.slice(0, MAX_MEMBERS_SHOWN).map(loc).join(" ↔ ");
  const overflow = members.length > MAX_MEMBERS_SHOWN ? ` (+${members.length - MAX_MEMBERS_SHOWN} more)` : "";

  return reviewFinding({
    id: `M4-DIV-${String(i + 1).padStart(2, "0")}`,
    title:
      members.length === 2
        ? `Diverged security-path clones: ${pairLabel(members[0]!, members[1]!)}`
        : `Diverged security-path clone family (${members.length} functions): ${members[0]!.name} et al.`,
    severity: "High",
    category: "Security-relevant duplication",
    taxonomy: M4_DIVERGED_TAXONOMY,
    location: memberList + overflow,
    evidence: `${members.length} near-identical copies of one security check have drifted apart. Worst pair: ${pairEvidence}.`,
    question: "These security checks started as copies and now disagree — is the divergence intentional, and is EACH copy still individually correct for its call site?",
    impact:
      "A copy-pasted authorization/tenant check whose copies have drifted is the M4 bug-multiplier in its most dangerous form: a security fix applied to one copy was, by definition, not applied to the others. Unlike an exact clone, jscpd cannot see these pairs at all (cross-check against the M1 authorization review).",
    fix: "Diff the copies, decide which behavior is correct, and centralize the check at one choke point so future edits cannot drift.",
    okWhen: "The call sites genuinely require different scoping and each copy is individually correct — the resemblance is historical, not a broken contract.",
    notOkWhen: "The copies were meant to enforce the same rule and one carries an older or wrong check (a stale tenant filter, a weakened comparison) — the classic patched-one-copy drift.",
  });
}

// The entry point. `files` must already be the security-relevant subset (the caller applies
// touchesSecurityPath and, since #399, touchesTenantSupabasePath) — this pass is scoped, not
// repo-wide, by design (#360). For whole-repo coverage, see wholeRepoDivergedCloneFindings (#809).
export function divergedCloneFindings(files: SecurityPathFile[]): Finding[] {
  const fns = files.flatMap(functionsOf);
  const divergences: Divergence[] = [];
  for (let i = 0; i < fns.length; i++) {
    for (let j = i + 1; j < fns.length; j++) {
      const a = fns[i]!;
      const b = fns[j]!;
      const d = compare(a, b);
      if (d) divergences.push(d);
    }
  }
  return buildFamilies(divergences).map(familyFinding);
}

// #809: the whole-repo counterpart's finding shape — same evidence math (aligned literal diffs or
// LCS similarity), but generic wording and Medium (not High) severity: a hit here is NOT known to
// guard a tenant/auth boundary the way divergedCloneFindings' security-path admission guarantees,
// so it never earns the security framing. Still review tier — "did a fix land in one copy and not
// the others" is an adjudication question regardless of scope.
function wideFamilyFinding(fam: Family, i: number): Finding {
  const members = [...fam.members].sort((a, b) => a.path.localeCompare(b.path) || a.startLine - b.startLine);
  const loc = (f: FnTokens): string => `${f.path}:${f.startLine}-${f.endLine}`;
  const aligned = fam.divergences.filter((d) => d.diffs);
  const best = aligned[0] ?? [...fam.divergences].sort((a, b) => (b.similarity ?? 0) - (a.similarity ?? 0))[0]!;
  const pairEvidence = best.diffs
    ? `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are structurally IDENTICAL but disagree at ${best.diffs.length} token position(s): ${best.diffs.slice(0, MAX_DIFFS_SHOWN).join("; ")}${best.diffs.length > MAX_DIFFS_SHOWN ? "; …" : ""}`
    : `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are ${Math.round((best.similarity ?? 0) * 100)}% token-identical after normalization — a copy-pasted block with statement(s) added, removed, or reordered`;
  const memberList = members.slice(0, MAX_MEMBERS_SHOWN).map(loc).join(" ↔ ");
  const overflow = members.length > MAX_MEMBERS_SHOWN ? ` (+${members.length - MAX_MEMBERS_SHOWN} more)` : "";

  return reviewFinding({
    id: `M4-DIVW-${String(i + 1).padStart(2, "0")}`,
    title:
      members.length === 2
        ? `Diverged clone: ${pairLabel(members[0]!, members[1]!)}`
        : `Diverged clone family (${members.length} functions): ${members[0]!.name} et al.`,
    severity: "Medium",
    category: "Duplication debt",
    taxonomy: M4_DIVERGED_WIDE_TAXONOMY,
    location: memberList + overflow,
    evidence: `${members.length} near-identical copies of one block have drifted apart. Worst pair: ${pairEvidence}.`,
    question: "These copies started identical and now disagree — is the divergence intentional, or did a fix/behavior change land in one copy and not the other(s)?",
    impact: "An edited copy of duplicated logic is a maintenance bug-multiplier: a change (bugfix, new case, behavior tweak) applied to one copy was, by definition, not applied to the others.",
    fix: "Diff the copies, decide which behavior is correct, and centralize the logic at one choke point so future edits cannot drift.",
    okWhen: "The call sites genuinely require different behavior and each copy is individually correct — the resemblance is historical, not a broken contract.",
    notOkWhen: "The copies were meant to behave identically and one carries a stale or incomplete edit.",
  });
}

// #809: disclosed volume-cap gap, mirroring the jscpdUnavailableFinding/knipUnavailableFinding
// shape already used for M4/M5 partial coverage (src/quality-scan.ts) — a capped whole-repo pass
// is a disclosed partial, never a silent under-count (the coverage guard, CLAUDE.md).
function volumeCapFinding(consideredCount: number, cap: number): Finding {
  return reviewFinding({
    id: "M4-98",
    title: "M4 whole-repo diverged-clone pass truncated (volume cap)",
    severity: "Info",
    category: "Maintainability",
    taxonomy: M4_DIVERGED_WIDE_TAXONOMY,
    location: "(repo-wide)",
    evidence: `${consideredCount} functions were extracted repo-wide; only the first ${cap} (by path, then name) were compared to keep the whole-repo near-miss pass tractable.`,
    question: "Is the codebase past this scan's volume cap large enough that a scoped, per-package re-run is warranted for full coverage?",
    impact: "Whole-repo diverged-clone coverage is partial on a codebase this large — a disclosed volume cap, not a finding of zero further divergence in the untested remainder.",
    fix: "Re-run scoped to a subdirectory (e.g. one app/package at a time) to get full comparison coverage of the remainder.",
    okWhen: "The remainder was reviewed by a separate scoped run, or the codebase's size genuinely puts further near-miss review out of scope for this engagement.",
    notOkWhen: "No follow-up scoped run ever covers the functions this cap dropped.",
  });
}

// #1080: the security-path pass ABOVE always runs, but only over the caller's narrowFiles subset
// (touchesSecurityPath OR touchesTenantSupabasePath) — the REST of the tree is compared only when
// the opt-in --whole-repo-diverged flag is passed (#809), which run-audit never does. Before this,
// the only disclosure of that scoping was a `console.error` in src/cli/quality-scan.ts — stderr,
// never the deliverable — so a report showing a whole-repo M4 duplication percentage next to
// security-path-only diverged-clone findings read as "both covered the repo". Mirrors the
// volumeCapFinding shape (also a scope disclosure, not an adjudication) and is suppressed by the
// caller when the whole-repo pass DID run (nothing was skipped in that case).
export function divergedScopeFinding(narrowFileCount: number, eligibleFileCount: number): Finding {
  const uncovered = eligibleFileCount - narrowFileCount;
  return reviewFinding({
    id: "M4-97",
    title: "M4 diverged-clone (near-miss) pass covered only the security-relevant file subset",
    severity: "Info",
    category: "Maintainability",
    taxonomy: M4_DIVERGED_WIDE_TAXONOMY,
    location: "(repo-wide)",
    evidence: `The diverged-clone comparison ran over ${narrowFileCount} security/tenant-relevant file(s) of ${eligibleFileCount} eligible source file(s) in this scope. The remaining ${uncovered} file(s) were NOT compared for near-miss (Type-3) divergence this pass.`,
    question: "Is this codebase's non-security-path portion large/important enough that a --whole-repo-diverged re-run is warranted for full near-miss coverage?",
    impact: "A drifted copy of non-security logic elsewhere in the codebase (a bugfix or behavior change applied to one copy and not another) would not be caught by this pass — only the security/tenant-scoped subset is covered by default.",
    fix: "Re-run `pnpm quality-scan` with `--whole-repo-diverged` to cover the remainder (opt-in — noisier, review tier, no security guarantee attached, see M4-DIVW-* findings).",
    okWhen: "The engagement's risk focus is genuinely the security/tenant-isolation surface this pass already covers, or a separate --whole-repo-diverged run already covered the remainder.",
    notOkWhen: "No --whole-repo-diverged run ever covers the remainder and the codebase has significant non-security business logic where drifted duplication would matter.",
  });
}

// Default bound on how many extracted functions the whole-repo pass will pairwise-compare.
// Comparison is O(n^2) in function count (bounded further by the length-ratio window below), so a
// hard cap keeps a large codebase's scan tractable and reproducible instead of ever hanging.
const MAX_WIDE_FUNCTIONS = 4000;

// #809: whole-repo Type-3 near-miss pass (opt-in, review tier — see src/cli/quality-scan.ts's
// --whole-repo-diverged flag). Unlike divergedCloneFindings, `files` need not be security-relevant
// — callers pass the codebase (or the non-security complement of it, to avoid double-reporting
// pairs the security-path pass already covers). Two volume controls bound the O(n^2) comparison
// that a hand-picked small subset never needed:
//   - a hard cap (maxFunctions) on how many extracted functions enter comparison at all, applied
//     in a deterministic order (path, then name) so a capped run is reproducible; a cap hit is
//     DISCLOSED (M4-98), never a silent drop (the coverage guard, CLAUDE.md);
//   - a sorted sliding window keyed off the same MIN_LENGTH_RATIO compare() already enforces, so
//     pairs that could never reach MIN_SIMILARITY are never even enumerated, not just rejected —
//     this changes nothing about which pairs fire (compare() is unchanged), only how many pairs
//     the loop itself considers.
export function wholeRepoDivergedCloneFindings(files: SecurityPathFile[], opts: { maxFunctions?: number } = {}): Finding[] {
  const maxFunctions = opts.maxFunctions ?? MAX_WIDE_FUNCTIONS;
  const allFns = files.flatMap(functionsOf).sort((a, b) => a.path.localeCompare(b.path) || a.name.localeCompare(b.name));
  const capped = allFns.length > maxFunctions;
  const fns = capped ? allFns.slice(0, maxFunctions) : allFns;

  const byLength = [...fns].sort((a, b) => a.norm.length - b.norm.length);
  const divergences: Divergence[] = [];
  for (let i = 0; i < byLength.length; i++) {
    const a = byLength[i]!;
    for (let j = i + 1; j < byLength.length; j++) {
      const b = byLength[j]!;
      if (b.norm.length > a.norm.length / MIN_LENGTH_RATIO) break; // sorted ascending: nothing further can reach MIN_LENGTH_RATIO
      const d = compare(a, b);
      if (d) divergences.push(d);
    }
  }

  const findings = buildFamilies(divergences).map(wideFamilyFinding);
  if (capped) findings.push(volumeCapFinding(allFns.length, maxFunctions));
  return findings;
}
