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
import { elevateForSecurityPath, severityForClone, touchesSecurityPath } from "./clone-severity.js";
import { credentialName, segmentsOf } from "./credential-name.js";
import type { Finding } from "./findings.js";
import { reviewFinding } from "./review-tier.js";
import { mechanicalFinding } from "./scan/common.js";
import { EVIDENCE_PLACEHOLDER } from "./scan/evidence-label.js";
import { AUTHED_NO_ROLE_CHECK_GUARD_RE, ROUTE_NOAUTH_GUARD_RE } from "./scan/guard-vocabulary.js";
import { TENANT_KEY_RE, TENANT_SCOPE_COLUMN } from "./scan/scope-vocabulary.js";
import { redactSecrets, redactSecretsWithoutQuotedValues } from "./secret-redact.js";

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
const WORD = /^[\p{L}_$#][\p{L}\p{N}_$]*$/u;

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
  /** #1804: every name the function itself binds (parameters, variables, nested declarations). */
  locals: Set<string>;
  /** #1804: token index range [from, to) of the function's own parameter list. */
  params: [number, number];
  /** GitLab #2178: the token sequence of each regular expression in the function (regexTokens),
   *  keyed by its index in norm; absent when it holds none. A regex weighs its sequence's length,
   *  every other token 1, and `mass` is the sum. */
  regexes?: Map<number, string[]>;
  mass: number;
}

// #1400: TypeScript type syntax (an annotation, a type literal, `as T`, `<T>` type arguments) is
// erased before the code runs: it carries no behaviour, so it is never a check that drifted.
const TYPE_SYNTAX = 1;
// #1400: the body of a function nested inside the compared one — a callback's statements are
// logic in their own right, never "an argument of a different call".
const NESTED_BODY = 2;
// GitLab #1802: a JSX text child (`<p>We've sent you a link</p>`), one literal token. It is text the
// component renders, so the data-only rule reads it as a text unit the way it reads a string.
const JSX_TEXT = 4;
// GitLab #1803: the string value of an attribute on an intrinsic SVG element (`viewBox`, `d`,
// `data-icon` on `<svg>`/`<path>`): drawing data, which no check reads.
const SVG_ATTRIBUTE = 8;
const SVG_ELEMENTS = new Set([
  "svg", "path", "g", "circle", "ellipse", "rect", "line", "polyline", "polygon", "defs", "use", "symbol",
  "clipPath", "mask", "linearGradient", "radialGradient", "stop", "title",
]);
// GitLab #2157: every token of an intrinsic `<svg>` element, from its opening `<` to its closing `>`.
const SVG_DRAWING = 16;
// GitLab #2157 (47-R1-1): inside a drawing, everything that is not on the allow-list below. Drawn is
// narrow on purpose: a DRAWN_ELEMENTS element, an attribute of one whose value is a literal (a string,
// a number, a boolean, a no-substitution template, or a `style` object of literals), a named constant
// under a DRAWN_VALUE_ATTRIBUTES attribute, JSX text, and a `{…}` child that is a literal or a comment.
// Code is the whole of any other element (a component, an HTML element, `<foreignObject>`, `<script>`,
// `<a>`, `<image>`, `<set>`, `<animate…>`) and of any attribute that runs or links (CODE_ATTRIBUTE, any
// namespaced name but `xmlns:`/`xml:`), a spread, and every other `{…}` value or child.
// Accepted limit (GitLab #2817, operator ruling 2026-12-11: keep this strict rule): a component inside
// an `<svg>` is code even when every prop it takes is a literal, because a literal prop can carry
// meaning that is not drawing (`<RequireRole role="admin">`). So two different drawings built from
// components still report as drift: carbon's docs illustrations GetMethod and WipInflow (literal props
// of `<Box>` and `<Arrow>` differ) and rallly's vote icons (a `<Trans>` in each `<title>`). A string
// literal on an intrinsic element counts as drawn whatever the attribute's name, `data-*`, `className`
// and `aria-label` included; the ruling left that as it is.
const SVG_CODE = 32;
const DRAWN_ELEMENTS = new Set([
  "svg", "g", "path", "circle", "ellipse", "rect", "line", "polyline", "polygon", "defs", "use", "symbol",
  "clipPath", "mask", "linearGradient", "radialGradient", "stop", "pattern", "marker", "title", "desc", "text", "tspan",
]);
const CODE_ATTRIBUTE = /^(?:on.*|href|xlinkHref|src|ref|key|dangerouslySetInnerHTML|attributeName|to|from|values|by|begin|end)$/i;
const DRAWN_VALUE_ATTRIBUTES = new Set([
  "fill", "stroke", "color", "stopColor", "floodColor", "lightingColor", "opacity", "fillOpacity", "strokeOpacity", "stopOpacity",
  "strokeWidth", "strokeDasharray", "strokeDashoffset", "strokeLinecap", "strokeLinejoin", "strokeMiterlimit", "fillRule", "clipRule",
  "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "dx", "dy", "width", "height", "d", "points", "viewBox",
  "transform", "offset", "pathLength", "fontSize", "fontFamily", "fontWeight", "textAnchor", "dominantBaseline",
]);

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
  ts.SyntaxKind.JsxText,
]);

/** GitLab #1802: where the parser re-scans, in compared-text positions: the start of each regular
 *  expression literal, and the full start (the end of the token before it) of each JSX text child
 *  that holds more than whitespace. */
interface ReScans {
  regex: Set<number>;
  jsxText: Set<number>;
}

// GitLab #2178 (decision recorded on the issue): a regular expression weighs as the tokens a plain
// scanner reads in its text, which is what it weighed before GitLab #1802 read it as one token, and
// two aligned regexes match as far as those tokens do. Its pattern is behaviour (`/[a-z0-9-]+/`
// against `/^[a-z0-9-]+$/` is a dropped anchor), and a copied pattern is copied code, so a guard that
// is mostly a regex keeps the mass it had, and two one-line predicates over unrelated patterns are
// not one shape: in the MIN_FN_TOKENS floor, the MIN_LENGTH_RATIO prefilter and the MIN_SIMILARITY
// score, for both the aligned and the structural branch. Alignment and evidence still read the regex
// as one token, so nothing after it is swallowed.
function regexTokens(text: string): string[] {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, /* skipTrivia */ true, ts.LanguageVariant.Standard, text);
  const tokens: string[] = [];
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) tokens.push(kind === ts.SyntaxKind.Identifier ? "ID" : LITERAL_KINDS.has(kind) ? "LIT" : String(kind));
  return tokens;
}

function tokenize(text: string, tsx: boolean, reScans: ReScans): { norm: string[]; raw: string[]; starts: number[]; jsxText: Set<number>; regexes: Map<number, string[]> } {
  const scanner = ts.createScanner(
    ts.ScriptTarget.Latest,
    /* skipTrivia */ true,
    tsx ? ts.LanguageVariant.JSX : ts.LanguageVariant.Standard,
    text,
  );
  const norm: string[] = [];
  const raw: string[] = [];
  const starts: number[] = [];
  const jsxText = new Set<number>();
  const regexes = new Map<number, string[]>();
  // #1443: a bare scanner reads every `}` as a block close, including one that closes a template `${`; the parser
  // tells it to re-scan. Without that, the rest of the template and every token up to the next
  // backtick came back as ONE literal, so the code in it was compared as a string. `true` marks an
  // open substitution, `false` an ordinary brace.
  const braces: boolean[] = [];
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    // GitLab #1802: the two other re-scans the parser asks for. Without them `/["']/g` read as `/`, `[`
    // and a string running to the end of the line, and `<p>We've sent…</p>` opened a string at the
    // apostrophe; a backtick in either swallowed every token up to the next backtick (#1443's
    // defect), and a brace in a regex inside a template substitution desynced the stack below.
    if ((kind === ts.SyntaxKind.SlashToken || kind === ts.SyntaxKind.SlashEqualsToken) && reScans.regex.has(scanner.getTokenStart())) {
      kind = scanner.reScanSlashToken();
    } else if (reScans.jsxText.has(scanner.getTokenFullStart())) {
      kind = scanner.reScanJsxToken();
    }
    if (kind === ts.SyntaxKind.OpenBraceToken) braces.push(false);
    else if (kind === ts.SyntaxKind.TemplateHead) braces.push(true);
    else if (kind === ts.SyntaxKind.CloseBraceToken && braces.pop()) {
      kind = scanner.reScanTemplateToken(/* isTaggedTemplate */ false);
      if (kind === ts.SyntaxKind.TemplateMiddle) braces.push(true);
    }
    if (kind === ts.SyntaxKind.Identifier || kind === ts.SyntaxKind.PrivateIdentifier) norm.push("ID");
    else if (LITERAL_KINDS.has(kind)) norm.push("LIT");
    else norm.push(String(kind));
    if (kind === ts.SyntaxKind.JsxText) {
      jsxText.add(raw.length);
      raw.push(scanner.getTokenText().trim().replace(/\s+/g, " ")); // its line breaks and indentation are layout
    } else {
      raw.push(scanner.getTokenText());
    }
    if (kind === ts.SyntaxKind.RegularExpressionLiteral) regexes.set(norm.length - 1, regexTokens(scanner.getTokenText()));
    starts.push(scanner.getTokenStart());
  }
  return { norm, raw, starts, jsxText, regexes };
}

// #1400: per-source-position TYPE_SYNTAX / NESTED_BODY bits over `node`'s full span (index 0 is
// node.pos). A TypeNode covers its own tokens; the `:` that introduces an annotation, the
// `as`/`satisfies` keyword and the angle brackets of type arguments/parameters sit OUTSIDE any
// TypeNode, so they are marked explicitly.
function tokenMarks(node: ts.Node, sf: ts.SourceFile, locals: Set<string>): Uint8Array {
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
  const visit = (n: ts.Node, inSvg = false): void => {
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
    if (ts.isJsxAttribute(n) && n.initializer && ts.isStringLiteral(n.initializer)) {
      const tag = (n.parent.parent as ts.JsxOpeningLikeElement).tagName;
      if (ts.isIdentifier(tag) && SVG_ELEMENTS.has(tag.text)) mark(n.initializer.getStart(sf), n.initializer.getEnd(), SVG_ATTRIBUTE);
    }
    const tag = ts.isJsxElement(n) ? n.openingElement.tagName : ts.isJsxSelfClosingElement(n) ? n.tagName : undefined;
    if (tag && !inSvg && ts.isIdentifier(tag) && tag.text === "svg") {
      mark(n.getStart(sf), n.getEnd(), SVG_DRAWING);
      inSvg = true;
    }
    if (inSvg && !drawnSvgPart(n, sf, locals)) mark(n.getStart(sf), n.getEnd(), SVG_CODE);
    ts.forEachChild(n, (child) => visit(child, inSvg));
  };
  visit(node);
  return marks;
}

// GitLab #2157 (47-R1-1): whether a node inside an intrinsic `<svg>` is drawing, by the allow-list at
// SVG_CODE. Only elements, attributes and `{…}` expressions are judged; a part of an element judged
// code is code with it.
function drawnSvgPart(n: ts.Node, sf: ts.SourceFile, locals: Set<string>): boolean {
  const tag = ts.isJsxElement(n) ? n.openingElement.tagName : ts.isJsxSelfClosingElement(n) ? n.tagName : undefined;
  if (tag) return ts.isIdentifier(tag) && DRAWN_ELEMENTS.has(tag.text);
  if (ts.isJsxSpreadAttribute(n)) return false;
  if (ts.isJsxAttribute(n)) {
    const name = n.name.getText(sf);
    if (CODE_ATTRIBUTE.test(name) || (name.includes(":") && !/^xml(?:ns)?:/.test(name))) return false;
    const value = n.initializer;
    if (!value || ts.isStringLiteral(value)) return true;
    if (!ts.isJsxExpression(value) || !value.expression) return false;
    if (literalJsxValue(value.expression)) return true;
    if (name === "style") return ts.isObjectLiteralExpression(value.expression) && value.expression.properties.every((p) => ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name) && literalJsxValue(p.initializer));
    return DRAWN_VALUE_ATTRIBUTES.has(name) && namedConstant(value.expression, locals);
  }
  if (ts.isJsxExpression(n)) return ts.isJsxAttribute(n.parent) || !n.expression || literalJsxValue(n.expression);
  return true;
}

// GitLab #2157: a `{…}` value that is the same whatever runs: a number (signed or not), a string, a
// no-substitution template or a boolean.
function literalJsxValue(e: ts.Expression): boolean {
  if (ts.isNumericLiteral(e) || ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return true;
  if (e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword) return true;
  return ts.isPrefixUnaryExpression(e) && (e.operator === ts.SyntaxKind.MinusToken || e.operator === ts.SyntaxKind.PlusToken) && ts.isNumericLiteral(e.operand);
}

// GitLab #2157: a name, or a property chain on one, that the function does not bind itself, such as
// an imported colour constant (`fill={INK_45}`).
function namedConstant(e: ts.Expression, locals: Set<string>): boolean {
  let root: ts.Expression = e;
  while (ts.isPropertyAccessExpression(root)) root = root.expression;
  return ts.isIdentifier(root) && !locals.has(root.text);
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

// #1804: the names a function binds itself. A consistent rename of one of these is alpha-renaming
// (`serviceId` -> `userId` as a parameter changes nothing the code does); a rename of anything else
// (a property, a callee, a module-level name) changes what the code reaches.
function boundNames(node: ts.Node): Set<string> {
  const names = new Set<string>();
  const bind = (name: ts.BindingName | undefined): void => {
    if (!name) return;
    if (ts.isIdentifier(name)) names.add(name.text);
    else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bind(el.name);
  };
  const visit = (n: ts.Node): void => {
    if (ts.isParameter(n) || ts.isVariableDeclaration(n) || ts.isBindingElement(n)) bind(n.name);
    else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name) names.add(n.name.text);
    ts.forEachChild(n, visit);
  };
  visit(node);
  return names;
}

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
  // `toCompared` maps a file position to the compared text, for each part copied verbatim (GitLab #1802).
  const comparedText = (node: ts.Node): { text: string; bodyAt: number; bodyFrom: number; toCompared: (filePos: number) => number | undefined } => {
    const decorators = ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : [];
    if (decorators.length === 0) {
      const from = node.getStart(sf);
      return { text: node.getText(sf), bodyAt: 0, bodyFrom: from, toCompared: (filePos) => filePos - from };
    }
    const routeSegments = new Set<string>();
    const kept: ts.Decorator[] = [];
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
      kept.push(d);
    }
    const providerLiteral = /\bAuthGuard\(\s*(['"`])([^'"`]+)\1\s*\)/g;
    const verbatim: [from: number, end: number, at: number][] = [];
    let keptText = "";
    for (const d of kept) {
      const original = d.getText(sf);
      const t = original.replace(providerLiteral, (whole, _q: string, strategy: string) => (THIRD_PARTY_IDP_STRATEGIES.has(strategy) && routeSegments.has(strategy) ? "AuthGuard('<route-provider>')" : whole));
      if (keptText) keptText += "\n";
      if (t === original) verbatim.push([d.getStart(sf), d.getEnd(), keptText.length]);
      keptText += t;
    }
    const bodyFrom = decorators[decorators.length - 1]!.getEnd();
    const bodyAt = keptText.length + 1;
    const toCompared = (filePos: number): number | undefined => {
      if (filePos >= bodyFrom) return filePos - bodyFrom + bodyAt;
      const part = verbatim.find(([from, end]) => filePos >= from && filePos < end);
      return part && filePos - part[0] + part[2];
    };
    return { text: `${keptText}\n${sf.text.slice(bodyFrom, node.getEnd())}`, bodyAt, bodyFrom, toCompared };
  };
  // GitLab #1802: the parser's re-scan positions inside `node`, read from the parsed source file.
  const reScansOf = (node: ts.Node, toCompared: (filePos: number) => number | undefined): ReScans => {
    const reScans: ReScans = { regex: new Set(), jsxText: new Set() };
    const add = (set: Set<number>, filePos: number): void => {
      const at = toCompared(filePos);
      if (at !== undefined) set.add(at);
    };
    const visit = (n: ts.Node): void => {
      if (n.kind === ts.SyntaxKind.RegularExpressionLiteral) add(reScans.regex, n.getStart(sf));
      else if (ts.isJsxText(n) && n.text.trim() !== "") add(reScans.jsxText, n.pos);
      ts.forEachChild(n, visit);
    };
    visit(node);
    return reScans;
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
    const { norm, raw, starts, jsxText, regexes } = tokenize(compared.text, tsx, reScansOf(node, compared.toCompared));
    let mass = norm.length;
    for (const tokens of regexes.values()) mass += tokens.length - 1;
    if (mass < MIN_FN_TOKENS) return;
    const locals = boundNames(node);
    const sourceMarks = tokenMarks(node, sf, locals);
    const marks = new Uint8Array(norm.length);
    for (let i = 0; i < starts.length; i++) {
      if (jsxText.has(i)) marks[i] = JSX_TEXT;
      if (starts[i]! < compared.bodyAt) continue; // kept decorator text is compared as-is, never marked
      marks[i]! |= sourceMarks[starts[i]! - compared.bodyAt + compared.bodyFrom - node.pos] ?? 0;
    }
    const at = (filePos: number): number => filePos - compared.bodyFrom + compared.bodyAt;
    const parameters = (node as ts.SignatureDeclaration).parameters;
    const paramFrom = parameters ? starts.findIndex((s) => s >= at(parameters.pos)) : -1;
    const paramTo = parameters ? starts.findIndex((s) => s >= at(parameters.end)) : -1;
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
      locals,
      params: paramFrom < 0 ? [0, 0] : [paramFrom, paramTo < 0 ? norm.length : paramTo],
      regexes: regexes.size > 0 ? regexes : undefined,
      mass,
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

// GitLab #2178: what two tokens of the same kind score when aligned. A token weighs 1 and a regex its
// token count (regexTokens); an identical regex scores its weight, two different regexes the length
// of their own token LCS, and a regex aligned with a string 1.
function tokenScore(a: FnTokens, i: number, b: FnTokens, j: number): number {
  const ra = a.regexes?.get(i);
  const rb = b.regexes?.get(j);
  if (!ra || !rb) return 1;
  return a.raw[i] === b.raw[j] ? ra.length : lcsLength(ra, rb);
}

// lcsLength over two functions' norm sequences, each aligned pair scored by tokenScore. Without a
// regex on either side it is lcsLength itself. A match cell also weighs skipping either token: once a
// regex weighs more than 1, the diagonal alone is a lower bound, and an identical regex one slot away
// (a reordered object key or argument) scored 1 against a string (MR !334 review, 334-R1-1).
function weightedLcsLength(a: FnTokens, b: FnTokens): number {
  if (!a.regexes && !b.regexes) return lcsLength(a.norm, b.norm);
  let prev = new Array<number>(b.norm.length + 1).fill(0);
  let curr = new Array<number>(b.norm.length + 1).fill(0);
  for (let i = 1; i <= a.norm.length; i++) {
    for (let j = 1; j <= b.norm.length; j++) {
      const skip = Math.max(prev[j]!, curr[j - 1]!);
      curr[j] = a.norm[i - 1] === b.norm[j - 1] ? Math.max(skip, prev[j - 1]! + (a.norm[i - 1] === "LIT" ? tokenScore(a, i - 1, b, j - 1) : 1)) : skip;
    }
    [prev, curr] = [curr, prev];
  }
  return prev[b.norm.length]!;
}

interface Divergence {
  a: FnTokens;
  b: FnTokens;
  /** Aligned token-level diffs for the norm-identical case, e.g. `'tenant_id' ↔ 'owner_id'`. */
  diffs?: string[];
  /** Similarity for the structural-edit case. */
  similarity?: number;
  /** #1804: the copies differ only in data (dataOnlySubstitution): a plain duplicate, not drift.
   *  GitLab #2157: set as well when they differ only in what an SVG drawing draws (`svgOnly`). */
  dataOnly?: boolean;
  svgOnly?: boolean;
}

// GitLab #2151: the one step every differing token passes through before it reaches evidence, which
// goes to findings.json and the client report without the redaction scanned lines get (a planted
// `Bearer <key>` string was printed whole). An identifier prints as written. Any other token prints
// only the words that differ from the other copy's, the shared words before and after them elided as
// `…`, so a SQL string still names its drift as `"… tenant_id …" ↔ "… owner_id …"`. A differing word
// prints only when all of these hold, and as EVIDENCE_PLACEHOLDER otherwise (MR !311 round 3):
//  - redactSecrets hides nothing in either side's WHOLE literal. It reads context a lone word has
//    lost (`Bearer`, `token:`, `password`), which the shared-word elision would otherwise drop;
//  - the literal is not keyed or assigned by a credential name (credentialValue): a password can be
//    a plain word;
//  - the word is a short number, or it has a name grammar (an identifier, a dotted name, a `/` route
//    or a hyphenated name; `:` `@` `=` `?` `&` `#` `,` inside it are refused) and EVERY segment of it
//    is a known name (knownNames). This fails closed. Rounds 1 and 2 tested a word's shape, and no
//    shape tells `qmzv-hxkp` from `user-role`, so each shape rule let the next grouping through.
// Residuals, on record on GitLab #2151: a word of 15 characters or fewer that both copies share as a
// literal and one copy reuses in a differing one (`qmzvhxkplrtw`, or `Xk9mQzPw`, mixed case with
// fewer than three lower-to-upper turns); a credential spelled entirely from known names, and a
// number of six digits or fewer (a PIN), under a key no credential name marks (an unkeyed `"admin"`,
// `pin: "482913"`); and a credential key that neither a credential segment nor a run-together stem
// names (`x-signature`, `cookie`, `pin`), whose value is still blanked unless it is made of known
// names. Run-together names (`secretkey`, `gpgpassphrase`, `pwdhash`) are credential names since
// GitLab #2173.
const SHORT_NUMBER = /^\d{1,6}$|^(?=.{1,6}$)\d+\.\d+$/;
const TEXT_EDGES = /^(['"`}]?)([\s\S]*?)(['"`]|\$\{)?$/;
const NAME_GRAMMAR = /^[\p{L}_$][\p{L}\p{N}_$]*(?:[./-]+[\p{L}_$][\p{L}\p{N}_$]*)*$/u;

// The names a differing word may be built from, besides the pair's own identifiers and the words of
// the literals both copies share. Kept small on purpose: a word outside it prints as the placeholder,
// which costs a reader some text, never a secret.
const NAME_SEED = new Set([
  // Scope and tenancy: the drift these rows exist to show (`tenant_id` -> `owner_id`).
  "id", "uuid", "user", "member", "tenant", "org", "organization", "owner", "account", "team", "company",
  "workspace", "project", "group", "admin", "role", "scope", "session",
  // Roles, permissions and ownership columns a check compares (`editor` -> `viewer`, `created_by`).
  "editor", "viewer", "manager", "staff", "moderator", "guest", "superadmin", "superuser", "maintainer",
  "contributor", "collaborator", "reviewer", "operator", "support", "billing", "readonly", "only",
  "permission", "created", "creator", "author", "assignee", "customer", "profile", "merchant",
  // GitLab #2182: the other party and staff columns an ERP scopes rows by (carbon's `supplierId`,
  // `employeeId`), which printed as `[…]` in the whole-repo evidence MR !311 changed.
  "supplier", "employee",
  // Auth strategies and access levels a check compares (`jwt` -> `anonymous`, #1068).
  "anonymous", "anon", "authenticated", "public", "private", "internal", "service", "jwt", "oauth",
  "auth", "bearer", "read", "write",
  // SQL and filter words a query string differs in around a scope column.
  "select", "insert", "update", "delete", "from", "where", "and", "or", "not", "null", "is", "in", "on",
  "to", "by", "at", "of", "for", "with",
  // HTTP and route words around a differing route or header, and the request methods (`PUT` ->
  // `PATCH` is a behaviour drift to show; `delete` is above).
  "api", "v", "x", "app", "email", "name", "type", "status", "value", "content", "accept", "origin",
  "host", "path", "query", "body", "header", "request", "response", "client", "server", "get", "post",
  "put", "patch",
]);

// The known names of a pair: NAME_SEED, every identifier segment of either copy, and the name-shaped
// words (sharedNameWord) of a literal both copies share at the same position. A shared literal in a
// credential slot, or one redactSecrets touches, adds nothing: a copy carries its secret on both
// sides, so "shared" alone would make a key known wherever one copy reuses it (MR !311 round 4).
function knownNames(a: FnTokens, b: FnTokens): Set<string> {
  const known = new Set(NAME_SEED);
  for (const fn of [a, b]) for (let i = 0; i < fn.raw.length; i++) if (fn.norm[i] === "ID") for (const seg of segmentsOf(fn.raw[i]!)) known.add(seg);
  for (let i = 0; i < a.raw.length; i++) {
    const t = a.raw[i]!;
    if (a.norm[i] !== "LIT" || t !== b.raw[i] || redacts(t) || credentialValue(a, i) || credentialValue(b, i)) continue;
    for (const word of t.split(/\s+/).map((w) => w.replace(/^[^\p{L}\p{N}_$]+|[^\p{L}\p{N}_$]+$/gu, ""))) {
      if (sharedNameWord(word)) for (const seg of segmentsOf(word)) if (!/^\d/.test(seg)) known.add(seg);
    }
  }
  return known;
}

// A shared literal word that may become a known name: one identifier-shaped word (so a hyphen- or
// dot-grouped key is refused) of at most 15 characters, at most one run of at most three digits, and
// no repeated lower-to-upper alternation (`hJkLmN…`, which segmentsOf would cut into two-letter names).
function sharedNameWord(w: string): boolean {
  if (!WORD.test(w) || w.length > 15) return false;
  const runs = w.match(/\d+/g) ?? [];
  return runs.length <= 1 && (runs[0]?.length ?? 0) <= 3 && !/\p{Ll}\p{Lu}.*\p{Ll}\p{Lu}.*\p{Ll}\p{Lu}/u.test(w);
}

const knownSegment = (known: Set<string>, seg: string): boolean => /^\d{1,3}$/.test(seg) || known.has(seg) || (seg.endsWith("s") && known.has(seg.slice(0, -1)));

// One differing word, punctuation around it kept (`tenant_id,`).
function evidenceWord(w: string, known: Set<string>): string {
  const [, before = "", core = "", after = ""] = /^([^\p{L}\p{N}_$]*)([\s\S]*?)([^\p{L}\p{N}_$]*)$/u.exec(w) ?? [];
  if (core === "" || SHORT_NUMBER.test(core)) return w;
  const segments = segmentsOf(core);
  const printable = NAME_GRAMMAR.test(core) && segments.filter((seg) => /^\d/.test(seg)).length <= 1 && segments.every((seg) => knownSegment(known, seg));
  return printable ? w : `${before}${EVIDENCE_PLACEHOLDER}${after}`;
}

// A literal keyed or assigned by a credential name prints as the placeholder whatever its shape:
// `password: "…"`, `apiKey = "…"`, `const apiKey: string = "…"` (the annotation is skipped),
// `headers.set("Authorization", "…")` or `["Authorization", "…"]`, and `headers["Authorization"] = "…"`.
function credentialValue(fn: FnTokens, i: number): boolean {
  const named = (k: number): boolean => k >= 0 && credentialName(fn.raw[k]!);
  const before = fn.raw[i - 1];
  if (before === ":" || before === "=") {
    let k = i - 2;
    while (k >= 0 && fn.marks[k]! & TYPE_SYNTAX) k--;
    if (named(k)) return true;
    if (before === "=" && fn.raw[k] === "]" && fn.norm[k - 1] === "LIT" && fn.raw[k - 2] === "[") return named(k - 1);
    return false;
  }
  return before === "," && fn.norm[i - 2] === "LIT" && (fn.raw[i - 3] === "(" || fn.raw[i - 3] === "[") && named(i - 2);
}

// GitLab #2178: a regular expression's drift is often in its syntax (`/^[a-z0-9-]+$/` against
// `/[a-z0-9-]+/` dropped both anchors), which the word rule hid along with the letters beside it
// (`/^[[…]/`). Its syntax and flags print, and so do the class escapes (`\d`, `\s`, `\.`). The rest
// fails closed the way NAME_GRAMMAR does for any other literal (MR !334 review, 334-S1-1 and
// 334-R1-2): a run of letters and digits prints only when every segment is a known name (no digit
// runs, so a PIN does not print in pieces), never after a run that names a credential
// (`Bearer admin`, `secret-admin-editor`: the rest of the pattern stays blank, 334-R2-1), and no run prints at all when the pattern joins runs the way a credential is
// grouped: `:` `@` `=` `&` `#` `,` outside group and quantifier syntax, or an escaped `\/\/`
// (`/^admin:admin@db$/`, `/token=admin/`, `/postgres:\/\/admin:admin@db/`).
const REGEX_PART = /\\.|[\p{L}\p{N}_]+/gu;
const REGEX_SYNTAX_ESCAPE = /^\\(?:[dDwWsSbBnrtvf]|[^\p{L}\p{N}])$/u;
const REGEX_GROUP_SYNTAX = /\(\?(?:[:=!]|<[=!]|<[\p{L}_$][\p{L}\p{N}_$]*>)|\\k<[\p{L}_$][\p{L}\p{N}_$]*>|\{\d*,?\d*\}/gu;
const REGEX_CREDENTIAL_JOIN = /[:@=&#,]|\\\/\\\//;
function regexEvidence(r: string, known: Set<string>): string {
  const [, pattern = r, flags = ""] = /^([\s\S]*\/)([dgimsuvy]*)$/.exec(r) ?? [];
  const grouped = REGEX_CREDENTIAL_JOIN.test(pattern.replace(REGEX_GROUP_SYNTAX, ""));
  let afterCredential = false;
  return pattern.replace(REGEX_PART, (part) => {
    if (part.startsWith("\\")) return REGEX_SYNTAX_ESCAPE.test(part) ? part : EVIDENCE_PLACEHOLDER;
    const shown = !grouped && !afterCredential && segmentsOf(part).every((seg) => known.has(seg) || (seg.endsWith("s") && known.has(seg.slice(0, -1))));
    afterCredential ||= credentialName(part);
    return shown ? part : EVIDENCE_PLACEHOLDER;
  }) + flags;
}

// GitLab #2495 (461-S2-1's rule): a text counts as one redaction changes when main's redaction (the quoted-value pass off)
// changes it, or this tree's does, which only adds hiding.
const redacts = (text: string): boolean => redactSecretsWithoutQuotedValues(text) !== text || redactSecrets(text) !== text;

// `regex` is set only when both tokens are regular expression literals (FnTokens.regexes), never from
// the text: a JSX text child or a string can start with `/` too (334-S1-1).
function evidencePair(ra: string, rb: string, identifier: boolean, known: () => Set<string>, regex = false): string {
  if (identifier) return `${ra} ↔ ${rb}`;
  const hidden = redacts(ra) || redacts(rb);
  if (!hidden && regex) return `${regexEvidence(ra, known())} ↔ ${regexEvidence(rb, known())}`;
  const word = (w: string): string => (!hidden ? evidenceWord(w, known()) : w === "" ? w : EVIDENCE_PLACEHOLDER);
  const ea = TEXT_EDGES.exec(ra)!;
  const eb = TEXT_EDGES.exec(rb)!;
  const wa = ea[2]!.split(/\s+/);
  const wb = eb[2]!.split(/\s+/);
  let pre = 0;
  while (pre < Math.min(wa.length, wb.length) && wa[pre] === wb[pre]) pre++;
  let suf = 0;
  while (suf < Math.min(wa.length, wb.length) - pre && wa[wa.length - 1 - suf] === wb[wb.length - 1 - suf]) suf++;
  const side = (edges: RegExpExecArray, words: string[]): string =>
    `${edges[1]}${[...(pre ? ["…"] : []), ...words.slice(pre, words.length - suf).map(word), ...(suf ? ["…"] : [])].join(" ")}${edges[3] ?? ""}`;
  return `${side(ea, wa)} ↔ ${side(eb, wb)}`;
}

// Norm-identical pair: same structure, only identifier/literal values can differ. Returns the
// diverging positions, or null when the pair is a CONSISTENT rename (Type-2) — identifiers map
// bijectively and every literal matches — which is faithful duplication, not drift.
function alignedDivergence(a: FnTokens, b: FnTokens): string[] | null {
  const fwd = new Map<string, string>();
  const rev = new Map<string, string>();
  const diffs: string[] = [];
  let names: Set<string> | undefined;
  const known = (): Set<string> => (names ??= knownNames(a, b));
  for (let i = 0; i < a.norm.length; i++) {
    const ra = a.raw[i]!;
    const rb = b.raw[i]!;
    if (a.norm[i] === "LIT") {
      if (ra === rb) continue;
      diffs.push(credentialValue(a, i) || credentialValue(b, i) ? `${EVIDENCE_PLACEHOLDER} ↔ ${EVIDENCE_PLACEHOLDER}` : evidencePair(ra, rb, false, known, !!a.regexes?.has(i) && !!b.regexes?.has(i)));
    } else if (a.norm[i] === "ID") {
      const mappedTo = fwd.get(ra);
      const mappedFrom = rev.get(rb);
      if ((mappedTo !== undefined && mappedTo !== rb) || (mappedFrom !== undefined && mappedFrom !== ra)) {
        diffs.push(evidencePair(ra, rb, true, known));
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

// GitLab #1803: the literal at i is an OAuth provider id passed as the first argument of a sign-in
// call: next-auth `signIn('github', { callbackUrl })`, passport `authenticate('google')`.
const POSITIONAL_PROVIDER_CALLEES = new Set(["signIn", "authenticate"]);
const positionalProvider = (fn: FnTokens, i: number): boolean =>
  fn.norm[i] === "LIT" && fn.raw[i - 1] === "(" && POSITIONAL_PROVIDER_CALLEES.has(fn.raw[i - 2]!) && isOAuthProviderId(stripQuotes(fn.raw[i]!));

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
// It is a NAME test, so on its own it reads a scope the vocabularies have no name for as payload.
// payloadLosesMember below is the test that does not depend on the name.
function carriesScope(fn: FnTokens, shape: CallShape, subs: Set<number>): boolean {
  for (let i = 0; i < fn.raw.length; i++) {
    const text = fn.norm[i] === "LIT" ? stripQuotes(fn.raw[i]!) : fn.raw[i]!;
    if ((fn.norm[i] === "LIT" || WORD.test(text)) && isScopeName(text) && inSwappedArgs(fn, shape, subs, i, true)) return true;
  }
  return false;
}

// True when token i sits in the argument list of a substituted call (`subs` holds the `(` of each),
// reached through call parentheses and, when `literals` is set, through object and array literals.
// A callback body never does.
function inSwappedArgs(fn: FnTokens, shape: CallShape, subs: Set<number>, i: number, literals: boolean): boolean {
  if (fn.marks[i]! & NESTED_BODY) return false;
  for (let k = shape.enclosing[i]!; k >= 0; k = shape.enclosing[k]!) {
    if (subs.has(k)) return true;
    if (fn.raw[k] !== "(" && !(literals && (fn.raw[k] === "{" || fn.raw[k] === "["))) return false;
  }
  return false;
}

// The members of the object or array literal opened at `open`, nested literals flattened: each run
// of tokens between the commas and brackets inside it. `{ data: { id, orgRef: t } }` gives `data :`,
// `id` and `orgRef : t`. Type syntax is erased and a callback body is compared on its own.
function literalMembers(fn: FnTokens, shape: CallShape, open: number, rename: (name: string) => string): string[] {
  const members: string[] = [];
  let run: string[] = [];
  for (let i = open + 1; i < fn.raw.length && within(shape, i, open); i++) {
    if (fn.marks[i]! & (TYPE_SYNTAX | NESTED_BODY)) continue;
    const t = fn.raw[i]!;
    if (t !== "," && t !== "{" && t !== "}" && t !== "[" && t !== "]") {
      run.push(rename(t));
    } else if (run.length > 0) {
      members.push(run.join(TOKEN_SEP));
      run = [];
    }
  }
  return members;
}

// GitLab #1806: true when an object or array literal passed to a substituted call is, on one side,
// the other side's literal with members removed and nothing of its own: `insert({ id, total, orgRef })`
// against `upsert({ id, total })`. GitLab #1444 reads a differing literal as "a different function
// takes different inputs", and a literal that only lost members is no evidence of that: the smaller
// call supplies nothing the larger one lacks. What was removed is an unknown, and it stays compared
// whatever it is called, because the name is exactly what carriesScope's vocabularies may not hold:
// `orgRef`, `workspaceSlug`, `accountUuid`, a `...scope` spread and a codebase's own tenant key
// (inbox-zero's `emailAccountId`) all read as payload to it. Names the two copies rename
// consistently outside the substituted calls are followed, so `insert({ ...invoice, orgRef })`
// against `upsert({ ...order })` is still a lost member.
//
// Literals are paired through the token alignment, so a literal one side passes where the other
// passes a plain argument is GitLab #1400's "different argument list", not a lost member (carbon's
// `DateTimeFormat(locale, defaultFormatOptions)` against `RelativeTimeFormat(locale, { numeric: "auto" })`).
//
// What this costs, MEASURED 2026-11-22 on the GitLab #1444 census (15 mirrored pins, 21 pairs, 19
// of them spared by that rule): 2 of the 19 are reported again, both in the opt-in whole-repo pass
// and both inbox-zero redis helpers whose second call takes the first one's object minus two
// settings (`markOwnedLockProcessed({ key, lockToken, processedStatus, processedTtlSeconds })`
// against `clearOwnedLock({ key, lockToken })`). The other 17 each carry something of their own on
// both sides. What it leaves to the name test, GitLab #2146: a copy that loses an unnamed scope
// while the same literal gains or changes something on the other side, and one that no longer
// passes the literal that held it at all.
function payloadLosesMember(a: FnTokens, shapeA: CallShape, subA: Set<number>, b: FnTokens, shapeB: CallShape, subB: Set<number>, pairs: [number, number][]): boolean {
  const renamed = new Map<string, string>();
  for (const [i, j] of pairs) {
    if (a.norm[i] !== "ID" || a.raw[i] === b.raw[j] || renamed.has(a.raw[i]!)) continue;
    if (!inSwappedArgs(a, shapeA, subA, i, true) && !inSwappedArgs(b, shapeB, subB, j, true)) renamed.set(a.raw[i]!, b.raw[j]!);
  }
  for (const [i, j] of pairs) {
    if (a.raw[i] !== "{" && a.raw[i] !== "[") continue;
    // Keeps the work to payload literals. It decides no verdict: a literal anywhere else that lost
    // members is an unexplained difference already.
    if (!inSwappedArgs(a, shapeA, subA, i, true) || !inSwappedArgs(b, shapeB, subB, j, true)) continue;
    const membersA = literalMembers(a, shapeA, i, (name) => renamed.get(name) ?? name);
    const membersB = literalMembers(b, shapeB, j, (name) => name);
    if (membersA.length === membersB.length) continue;
    const [fewer, more] = membersA.length < membersB.length ? [membersA, membersB] : [membersB, membersA];
    const unmatched = [...more];
    const onlyLost = fewer.every((member) => {
      const at = unmatched.indexOf(member);
      if (at >= 0) unmatched.splice(at, 1);
      return at >= 0;
    });
    if (onlyLost) return true;
  }
  return false;
}

// GitLab #2146 (operator ruling 2026-12-11): the target's own tenant key, read from its schema
// (prismaTenantKeys, src/prisma-schema-parse.ts) and never added to the shared vocabularies, names
// scope for that target. A payload that carries it is not explained when a member naming it differs
// between the copies: present in one copy's swapped-call arguments and not the other's, or with other
// text (`emailAccountId` against `emailAccountId: other`). A member both copies carry alike is no
// evidence, which spares inbox-zero's redis lock helpers that both key by it.
//
// A differing member is no evidence either when the key it names is a parameter of its own copy that
// the other copy does not bind at all: the copies take different inputs, and the one without the key
// never had a value to pass. That spares inbox-zero's moveThreadToFolder(threadId, ownerEmail,
// folderId) against bulkArchiveFromSenders(fromEmails, ownerEmail, emailAccountId), two different
// mailbox operations. A copy that still receives the key and no longer passes it is drift.
function tenantKeyMemberDiffers(a: FnTokens, shapeA: CallShape, subA: Set<number>, b: FnTokens, shapeB: CallShape, subB: Set<number>, keys: ReadonlySet<string>): boolean {
  if (keys.size === 0) return false;
  const membersA = tenantKeyMembers(a, shapeA, subA, keys);
  const membersB = tenantKeyMembers(b, shapeB, subB, keys);
  const ownInput = (fn: FnTokens, other: FnTokens, names: string[]): boolean => {
    const params = new Set<string>();
    for (let i = fn.params[0]; i < fn.params[1]; i++) if (fn.norm[i] === "ID" && !(fn.marks[i]! & TYPE_SYNTAX)) params.add(fn.raw[i]!);
    return names.every((name) => params.has(name) && !other.locals.has(name));
  };
  const unmatched = (from: { text: string; names: string[] }[], against: { text: string }[]): { text: string; names: string[] }[] => {
    const left = against.map((m) => m.text);
    return from.filter((m) => {
      const at = left.indexOf(m.text);
      if (at >= 0) left.splice(at, 1);
      return at < 0;
    });
  };
  return unmatched(membersA, membersB).some((m) => !ownInput(a, b, m.names)) || unmatched(membersB, membersA).some((m) => !ownInput(b, a, m.names));
}

// Each member (the tokens between the commas of its own bracket) of a swapped call's arguments that
// names a tenant key, as an identifier or a word of a string, with the keys it names.
function tenantKeyMembers(fn: FnTokens, shape: CallShape, subs: Set<number>, keys: ReadonlySet<string>): { text: string; names: string[] }[] {
  const named = (i: number): string[] =>
    fn.norm[i] === "ID" ? (keys.has(fn.raw[i]!) ? [fn.raw[i]!] : []) : fn.norm[i] === "LIT" ? stripQuotes(fn.raw[i]!).split(/[^\p{L}\p{N}_$]+/u).filter((w) => keys.has(w)) : [];
  const members = new Map<number, { text: string; names: string[] }>();
  for (let i = 0; i < fn.raw.length; i++) {
    const names = named(i);
    if (names.length === 0 || fn.marks[i]! & TYPE_SYNTAX || !inSwappedArgs(fn, shape, subs, i, true)) continue;
    const level = shape.enclosing[i]!;
    const ends = (k: number): boolean => shape.enclosing[k] === level && /^[,)\]}]/.test(fn.raw[k]!);
    let from = i;
    while (from - 1 > level && !ends(from - 1)) from--;
    let to = i + 1;
    while (to < fn.raw.length && !ends(to)) to++;
    const member = members.get(from) ?? { text: fn.raw.slice(from, to).filter((_, k) => !(fn.marks[from + k]! & TYPE_SYNTAX)).join(TOKEN_SEP), names: [] };
    member.names.push(...names);
    members.set(from, member);
  }
  return [...members.values()];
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
//    vs `findFirst({ where: {} })` still fires. GitLab #1806: and only when neither literal is the
//    other one minus members (payloadLosesMember), whatever the lost member is called. A swap where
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
function explainedVariation(a: FnTokens, b: FnTokens, pairs: [number, number][], ctx: CompareContext): boolean {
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
  // when neither side's literals name scope (#1444) and neither literal is the other minus members
  // (GitLab #1806), through the object/array literals passed to it, and no member naming the
  // target's own tenant key differs between them (GitLab #2146). A callback body always stays compared.
  const objectsExplained =
    !carriesScope(a, shapeA, subA) && !carriesScope(b, shapeB, subB) && !payloadLosesMember(a, shapeA, subA, b, shapeB, subB, pairs) && !tenantKeyMemberDiffers(a, shapeA, subA, b, shapeB, subB, ctx.tenantKeys);
  const inSubstitutedArgs = (fn: FnTokens, shape: CallShape, subs: Set<number>, i: number): boolean => inSwappedArgs(fn, shape, subs, i, objectsExplained);

  const fwd = new Map<string, string>();
  const rev = new Map<string, string>();
  const literalMap = new Map<string, string>();
  const providerObjA = new Set<number>();
  const providerObjB = new Set<number>();
  const providerIds: [string, string][] = []; // GitLab #1803: each positional provider id swap, A's then B's
  let renamed = false; // an identifier mapped to a different one, the declaration names aside
  const presentation: [number, number][] = [];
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
      if ((literalMap.get(ra) ?? rb) !== rb) return false; // one literal mapped to two
      const objA = providerObject(a, shapeA, i);
      const objB = providerObject(b, shapeB, j);
      if (objA >= 0 && objB >= 0) {
        literalMap.set(ra, rb);
        providerObjA.add(objA);
        providerObjB.add(objB);
      } else if (positionalProvider(a, i) && positionalProvider(b, j)) {
        literalMap.set(ra, rb);
        providerIds.push([stripQuotes(ra), stripQuotes(rb)]);
      } else {
        presentation.push([i, j]); // literal drift, unless a positional provider swap explains it below
      }
    } else if (a.norm[i] === "ID") {
      // The declaration names are the pair's identity, not a reference — kept out of the mapping so
      // ghostfolio's `verifyAuthentication` method calling `webAuthService.verifyAuthentication`
      // does not read as one name bound to two.
      if (ra === a.name && rb === b.name && a.raw[i - 1] !== "." && b.raw[j - 1] !== ".") continue;
      if ((fwd.get(ra) ?? rb) !== rb || (rev.get(rb) ?? ra) !== ra) return false; // inconsistent mapping
      fwd.set(ra, rb);
      rev.set(rb, ra);
      if (ra !== rb) renamed = true;
    }
  }
  // MR !311 round 2: a pair that swaps a provider id is one control per provider only when nothing
  // else was renamed. A consistent rename is accepted above for the other paths, but beside a
  // sign-in swap it hid `session.tenantId` -> `session.userId` and `isAdmin` -> `isMember`, which no
  // presentation rule covers. GitLab #2163: the same holds for the `provider:` object form.
  if (renamed && (providerIds.length > 0 || providerObjA.size > 0)) return false;
  collectGap(a, shapeA, subA, nextA, a.raw.length, gapA);
  collectGap(b, shapeB, subB, nextB, b.raw.length, gapB);
  if (presentation.length > 0 && !providerPresentation(a, shapeA, b, shapeB, presentation, providerIds)) return false;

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

// GitLab #1803: a pair that swaps a positional provider id (`signIn('github')` -> `signIn('google')`)
// is one sign-in control per identity provider when every other differing literal is that provider's
// presentation: an SVG attribute value (the provider's icon) or a text naming the provider where the
// other copy names its own (`t('continue-with-github')` -> `t('continue-with-google')`, `data-icon`).
// Nothing in a check position qualifies: a provider-named filter value (`.eq('provider', 'github')`)
// stays drift. Without the swap, none of this is explained: an icon or label difference alone stays
// compared, and a provider swapped for a local strategy (`signIn('credentials')`) is no swap.
function providerPresentation(a: FnTokens, shapeA: CallShape, b: FnTokens, shapeB: CallShape, literals: [number, number][], providerIds: [string, string][]): boolean {
  if (providerIds.length === 0) return false;
  const calleesA = new Map([...shapeA.callParen].map(([callee, paren]) => [paren, callee]));
  const calleesB = new Map([...shapeB.callParen].map(([callee, paren]) => [paren, callee]));
  return literals.every(([i, j]) => {
    if (a.marks[i]! & b.marks[j]! & SVG_ATTRIBUTE) return true;
    const textA = stripQuotes(a.raw[i]!);
    const textB = stripQuotes(b.raw[j]!);
    const namesProvider = providerIds.some(([idA, idB]) => textA.includes(idA) && textA.split(idA).join(idB) === textB);
    return namesProvider && !inCheckPosition(a, shapeA, calleesA, { from: i, to: i + 1 }) && !inCheckPosition(b, shapeB, calleesB, { from: j, to: j + 1 });
  });
}

// #1804 (operator ruling 2026-11-10): copies whose code structure is identical and whose only
// differences are DATA (message or help text, a route, an entity name) are plain duplicates, M4's
// ordinary duplication class, not diverged checks. Measured on the corpus they were four FALSE
// diverged rows: two notification senders differing in message text (inbox-zero bot.ts), two
// per-entity delete hooks (cravab useQueries.ts), two fetchers differing in endpoint (cravab
// apiQueries.ts) and two help-text builders (cravab jarvis/chat/route.ts).
//
// A text unit is a string literal or a whole template literal. With type syntax erased, the pair is
// data-only when:
//  - every other token is identical, except identifiers that map one-to-one across the pair and
//    are not a swap (a name renamed into one the other copy also uses). A renamed name that is a
//    scope name or a check callee is allowed only as a name the function binds itself, used outside
//    any check position (not a shorthand property such as `where: { tenant_id }`, not inside a
//    query-filter or guard argument or a filter/scope-keyed object): that is alpha-renaming;
//  - numbers and regular expressions are identical, and so are the digit runs inside differing
//    text: a limit or a pattern is behaviour, which keeps M4-P-DIVERGED-WIDE's `maxRows: 500` vs
//    `2000` and a route's `?limit=500` vs `?limit=2000` reported;
//  - each differing text unit is data on BOTH sides (message text, a route, a wholly replaced
//    local lookup table, or an entity word the pair's own renames corroborate) and sits in no check
//    position: not an argument of a query filter or guard, not under a query-filter or scope key,
//    not a comparison or `case` operand, naming no scope, holding no SQL;
//  - a template whose substitutions differ in shape interpolates only names the function binds
//    (and their properties), none of them a scope name, and a differing template interpolates no
//    tenant key (TENANT_KEY_RE), so a tenant segment moved within a route stays drift;
//  - no route is the other copy's route minus a substituted part that scoped it
//    (routeLosesSubstitution, GitLab #1806), whatever the lost value is called;
//  - the one structural difference allowed is a parameter on one side that only feeds such a
//    template (cravab's `period: string = '30d'`, read only in `/api/reports?period=${period}`).
//
// What this costs, stated because it is a recall trade: a copy whose only change is such data is
// reported as a plain duplicate (duplicateFamilyFinding), not as a drifted check. Residuals: a
// route that now reaches a different handler is data under the ruling; a user-, owner- or
// member-keyed segment moved within a route is data, because the moved-segment test uses the tenant
// vocabulary only (cravab's per-entity `/api/company/employees/${userId}` is one of the four ruled
// rows); and a scope name outside both vocabularies (`tid`) is recognised only where a route lost
// it, not where it moved or was renamed, the name gap GitLab #2146 holds.
interface TextUnit {
  from: number;
  to: number;
}

/** One jscpd clone (src/quality-scan.ts JscpdDuplicate), read structurally so this module does not
 *  import src/quality-scan.ts. */
interface ExactClone {
  firstFile: { name: string; start: number; end: number };
  secondFile: { name: string; start: number; end: number };
}

interface DivergedCloneOptions {
  /** jscpd's report over the same tree (#1804). */
  exactClones?: readonly ExactClone[];
  /** GitLab #2146: the target's own tenant key(s), read from its schema (prismaTenantKeys). */
  tenantKeys?: readonly string[];
}

/** What one run of a pass knows about its target, the same for every pair it compares. */
interface CompareContext {
  tenantKeys: ReadonlySet<string>;
}

const compareContext = (opts: DivergedCloneOptions): CompareContext => ({ tenantKeys: new Set(opts.tenantKeys ?? []) });

const COMPARISON = new Set(["===", "!==", "==", "!=", "<", ">", "<=", ">="]);
const SIMPLE_SUBSTITUTION = new Set([".", "?.", "(", ")", ",", "[", "]"]);
const SQL_TEXT = /\b(select|insert|update|delete|upsert)\b[\s\S]*\b(from|into|set|where)\b/i;
const MESSAGE_TEXT = /[A-Za-z]{2,} +[A-Za-z]{2,}/;
const ROUTE_TEXT = /^(\/|https?:\/\/)\S*$/;
const WORD_TEXT = /^[A-Za-z][\w-]*$/;

const isTemplateHead = (t: string): boolean => t.length > 2 && t.startsWith("`") && t.endsWith("${");
const isTemplateTail = (t: string): boolean => t.startsWith("}") && t.endsWith("`");

// The function's units: a whole template literal, a string literal or a JSX text child is one TEXT unit, every other
// token its own unit keyed by its structure class. Type syntax is erased.
function textUnits(fn: FnTokens): { kind: string; unit: TextUnit }[] {
  const out: { kind: string; unit: TextUnit }[] = [];
  for (let i = 0; i < fn.raw.length; i++) {
    if (fn.marks[i]! & TYPE_SYNTAX) continue;
    const t = fn.raw[i]!;
    if (fn.norm[i] === "LIT" && isTemplateHead(t)) {
      let depth = 1;
      let j = i + 1;
      for (; j < fn.raw.length && depth > 0; j++) {
        if (fn.norm[j] !== "LIT") continue;
        if (isTemplateHead(fn.raw[j]!)) depth++;
        else if (isTemplateTail(fn.raw[j]!)) depth--;
      }
      out.push({ kind: "TEXT", unit: { from: i, to: j } });
      i = j - 1;
    } else {
      const text = fn.norm[i] === "LIT" && (/^['"`]/.test(t) || (fn.marks[i]! & JSX_TEXT) !== 0);
      out.push({ kind: text ? "TEXT" : fn.norm[i]!, unit: { from: i, to: i + 1 } });
    }
  }
  return out;
}

// The literal text of a unit, each substitution replaced by `{}`.
function textOf(fn: FnTokens, u: TextUnit): string {
  let text = "";
  for (let i = u.from; i < u.to; i++) {
    if (fn.norm[i] !== "LIT") continue;
    const t = fn.raw[i]!;
    if (fn.marks[i]! & JSX_TEXT) {
      text += t; // JSX text has no quotes to strip
      continue;
    }
    const open = t.endsWith("${");
    text += t.slice(1, open ? -2 : -1) + (open ? "{}" : "");
  }
  return text;
}

const isPropertyName = (fn: FnTokens, i: number): boolean =>
  fn.raw[i - 1] === "." || fn.raw[i - 1] === "?." || (fn.raw[i + 1] === ":" && !(fn.marks[i + 1]! & TYPE_SYNTAX) && (fn.raw[i - 1] === "{" || fn.raw[i - 1] === ","));

// `{ tenant_id }` / `{ tenantId, …}`: a shorthand property is a key as well as a reference.
const isShorthand = (fn: FnTokens, shape: CallShape, i: number): boolean =>
  fn.raw[shape.enclosing[i]!] === "{" && (fn.raw[i - 1] === "{" || fn.raw[i - 1] === ",") && (fn.raw[i + 1] === "," || fn.raw[i + 1] === "}");

const isBoundRef = (fn: FnTokens, shape: CallShape, i: number): boolean => fn.locals.has(fn.raw[i]!) && !isPropertyName(fn, i) && !isShorthand(fn, shape, i);

// A unit whose value is a check: a query-filter or guard argument, a value under a query-filter or
// scope key, a comparison or `case` operand.
function inCheckPosition(fn: FnTokens, shape: CallShape, callees: Map<number, number>, u: TextUnit): boolean {
  const keyed = (k: number): boolean => fn.raw[k - 1] === ":" && (QUERY_SCOPE_KEYS.has(fn.raw[k - 2]!) || isScopeName(fn.raw[k - 2]!));
  const before = fn.raw[u.from - 1]!;
  // The `>` or `<` beside JSX text is a tag bracket, not a comparison (GitLab #1802).
  const comparand = !(fn.marks[u.from]! & JSX_TEXT) && (COMPARISON.has(before) || COMPARISON.has(fn.raw[u.to] ?? ""));
  if (keyed(u.from) || comparand || before === "case") return true;
  for (let k = shape.enclosing[u.from]!; k >= 0; k = shape.enclosing[k]!) {
    const callee = callees.get(k);
    if (callee !== undefined && isCheckCallee(fn.raw[callee]!)) return true;
    if ((fn.raw[k] === "{" || fn.raw[k] === "[") && keyed(k)) return true;
  }
  return false;
}

const namesScope = (text: string): boolean => TENANT_KEY_RE.test(text) || isScopeName(text.trim());
const digits = (text: string): string => (text.match(/\d+/g) ?? []).join(",");
const interpolatesTenantKey = (fn: FnTokens, u: TextUnit): boolean => fn.raw.slice(u.from, u.to).some((t, k) => fn.norm[u.from + k] === "ID" && TENANT_KEY_RE.test(t));

// The stem an entity word shares with the names renamed around it: `services` / `serviceId`.
const stem = (w: string): string => w.toLowerCase().replace(/s$/, "");

// A local lookup table (`const tutorials = ['appointments', 'clients', …]`): its `[`, or -1.
function localTable(fn: FnTokens, shape: CallShape, u: TextUnit): number {
  const k = shape.enclosing[u.from]!;
  if (k < 0 || fn.raw[k] !== "[" || fn.raw[k - 1] !== "=" || fn.norm[k - 2] !== "ID") return -1;
  return ["const", "let", "var"].includes(fn.raw[k - 3]!) ? k : -1;
}

function tableSize(fn: FnTokens, shape: CallShape, table: number): number {
  let elements = 0;
  for (let i = table + 1; i < fn.raw.length && shape.enclosing[i] === table; i++) if (fn.raw[i] !== "," && fn.raw[i] !== "]") elements++;
  return elements;
}

function dataOnlySubstitution(a: FnTokens, b: FnTokens): boolean {
  const unitsA = textUnits(a);
  const unitsB = textUnits(b);
  const kindsA = unitsA.map((u) => u.kind);
  const kindsB = unitsB.map((u) => u.kind);
  // A differing shape is aligned with every name both copies use keyed by itself, so a parameter
  // added beside a shared one (`tenantId, period` vs `tenantId`) aligns the shared one.
  const shared = (fn: FnTokens, other: FnTokens, units: { kind: string; unit: TextUnit }[]): string[] =>
    units.map(({ kind, unit }) => (kind === "ID" && other.raw.includes(fn.raw[unit.from]!) ? `ID:${fn.raw[unit.from]}` : kind));
  const pairs: [number, number][] =
    kindsA.join(TOKEN_SEP) === kindsB.join(TOKEN_SEP) ? kindsA.map((_, i) => [i, i]) : lcsAlignment(shared(a, b, unitsA), shared(b, a, unitsB));

  const shapeA = callShape(a);
  const shapeB = callShape(b);
  const calleesA = new Map([...shapeA.callParen].map(([callee, paren]) => [paren, callee]));
  const calleesB = new Map([...shapeB.callParen].map(([callee, paren]) => [paren, callee]));
  const namesA = new Set(a.raw.filter((_, i) => a.norm[i] === "ID"));
  const namesB = new Set(b.raw.filter((_, i) => b.norm[i] === "ID"));

  const fwd = new Map<string, string>();
  const rev = new Map<string, string>();
  const renames: [string, string][] = [];
  const mapId = (i: number, j: number): boolean => {
    const ra = a.raw[i]!;
    const rb = b.raw[j]!;
    if (ra === a.name && rb === b.name && !isPropertyName(a, i) && !isPropertyName(b, j)) return true;
    if ((fwd.get(ra) ?? rb) !== rb || (rev.get(rb) ?? ra) !== ra) return false;
    fwd.set(ra, rb);
    rev.set(rb, ra);
    if (ra === rb) return true;
    renames.push([ra, rb]);
    if (namesB.has(ra) || namesA.has(rb)) return false; // a swap: both copies use both names
    if (![ra, rb].some((n) => isScopeName(n) || isCheckCallee(n))) return true;
    const unit = (k: number): TextUnit => ({ from: k, to: k + 1 });
    return isBoundRef(a, shapeA, i) && isBoundRef(b, shapeB, j) && !inCheckPosition(a, shapeA, calleesA, unit(i)) && !inCheckPosition(b, shapeB, calleesB, unit(j));
  };

  const texts: [TextUnit, TextUnit][] = [];
  const reshaped: [TextUnit, TextUnit][] = [];
  for (const [x, y] of pairs) {
    const { kind, unit: ua } = unitsA[x]!;
    const ub = unitsB[y]!.unit;
    if (kind === "TEXT") {
      if (a.norm.slice(ua.from, ua.to).join(TOKEN_SEP) !== b.norm.slice(ub.from, ub.to).join(TOKEN_SEP)) {
        reshaped.push([ua, ub]);
        continue;
      }
      for (let k = 0; k < ua.to - ua.from; k++) {
        const i = ua.from + k;
        const j = ub.from + k;
        if (a.norm[i] === "ID" ? !mapId(i, j) : a.norm[i] !== "LIT" && a.raw[i] !== b.raw[j]) return false;
      }
      if (textOf(a, ua) !== textOf(b, ub)) texts.push([ua, ub]);
    } else if (kind === "ID") {
      if (!mapId(ua.from, ub.from)) return false;
    } else if (a.raw[ua.from] !== b.raw[ub.from]) {
      return false; // a number, a regular expression, an operator or a keyword
    }
  }

  const unmatched = (units: { unit: TextUnit }[], matched: Set<number>): number[] => units.flatMap((u, x) => (matched.has(x) ? [] : [u.unit.from]));
  const gapA = unmatched(unitsA, new Set(pairs.map(([x]) => x)));
  const gapB = unmatched(unitsB, new Set(pairs.map(([, y]) => y)));
  if (gapA.length > 0 && gapB.length > 0) return false;
  if (gapA.length > 0 && !templateOnlyParameter(a, gapA, reshaped.map(([u]) => u))) return false;
  if (gapB.length > 0 && !templateOnlyParameter(b, gapB, reshaped.map(([, u]) => u))) return false;

  const interpolatesBoundNames = (fn: FnTokens, u: TextUnit): boolean => {
    for (let i = u.from; i < u.to; i++) {
      if (fn.norm[i] === "LIT") {
        if (i !== u.from && !fn.raw[i]!.startsWith("}")) return false; // a literal inside a substitution
        continue;
      }
      if (fn.norm[i] !== "ID") {
        if (!SIMPLE_SUBSTITUTION.has(fn.raw[i]!)) return false;
      } else if (isScopeName(fn.raw[i]!) || !(isPropertyName(fn, i) || fn.locals.has(fn.raw[i]!))) {
        return false;
      }
    }
    return true;
  };
  for (const [ua, ub] of reshaped) {
    if (!interpolatesBoundNames(a, ua) || !interpolatesBoundNames(b, ub)) return false;
    if (routeLosesSubstitution(textOf(a, ua), textOf(b, ub))) return false;
    texts.push([ua, ub]);
  }
  if (texts.length === 0) return false;

  const tableDiffs = new Map<number, number>();
  for (const [ua] of texts) {
    const table = localTable(a, shapeA, ua);
    if (table >= 0) tableDiffs.set(table, (tableDiffs.get(table) ?? 0) + 1);
  }
  const entityWord = (wordA: string, wordB: string): boolean =>
    WORD_TEXT.test(wordA) && WORD_TEXT.test(wordB) && stem(wordA).length >= 3 && stem(wordB).length >= 3 &&
    renames.some(([ra, rb]) => ra.toLowerCase().includes(stem(wordA)) && rb.toLowerCase().includes(stem(wordB)));
  const isText = (t: string): boolean => MESSAGE_TEXT.test(t) || ROUTE_TEXT.test(t);
  for (const [ua, ub] of texts) {
    const textA = textOf(a, ua);
    const textB = textOf(b, ub);
    if (inCheckPosition(a, shapeA, calleesA, ua) || inCheckPosition(b, shapeB, calleesB, ub)) return false;
    if ([textA, textB].some((t) => namesScope(t) || SQL_TEXT.test(t))) return false;
    if (digits(textA) !== digits(textB)) return false;
    if (interpolatesTenantKey(a, ua) || interpolatesTenantKey(b, ub)) return false;
    // A wholly replaced local lookup table: every element of an array of at least three differs.
    const table = localTable(a, shapeA, ua);
    const wholeTable = table >= 0 && localTable(b, shapeB, ub) >= 0 && tableSize(a, shapeA, table) >= 3 && tableDiffs.get(table) === tableSize(a, shapeA, table);
    if (!wholeTable && !(isText(textA) && isText(textB)) && !entityWord(textA, textB)) return false;
  }
  return true;
}

// GitLab #1806: one route is the other with parts removed and nothing of its own, and a removed
// part carried a substitution that scoped what both copies still address: a path segment with a
// shared segment after it (`/api/t/${tid}/records` against `/api/records`) or a query parameter
// (`/api/records?org=${ref}` against `/api/records`). The copy lost a value from its address, and
// the value's name (`tid`) says nothing about whether it was the scope, so the pair stays drift.
// Still data under the 2026-11-10 ruling: two different routes, each with parts of its own
// (cravab's `/api/reports?period=${period}` against `/api/company/settings`), and a route that only
// goes deeper, the collection against one of its items (inbox-zero's `/me/mailFolders` against
// `/me/mailFolders/${folderId}/childFolders`). Texts are in textOf's form, each substitution `{}`.
function routeLosesSubstitution(textA: string, textB: string): boolean {
  if (!ROUTE_TEXT.test(textA) || !ROUTE_TEXT.test(textB)) return false;
  const QUERY = "?";
  const parts = (text: string): string[] => {
    const at = text.indexOf(QUERY);
    const [path, query] = at < 0 ? [text, ""] : [text.slice(0, at), text.slice(at + 1)];
    return [...path.split("/").filter(Boolean), QUERY, ...query.split("&").filter(Boolean)];
  };
  const partsA = parts(textA);
  const partsB = parts(textB);
  const [fewer, more] = partsA.length < partsB.length ? [partsA, partsB] : [partsB, partsA];
  let matched = 0;
  let inQuery = false;
  let lostSegment = false; // a substituted path segment was removed, no shared segment seen after it yet
  let lostScope = false;
  for (const part of more) {
    if (part === fewer[matched]) {
      matched++;
      if (part === QUERY) inQuery = true;
      else if (!inQuery && lostSegment) lostScope = true;
    } else if (part.includes("{}")) {
      if (inQuery) lostScope = true;
      else lostSegment = true;
    }
  }
  return matched === fewer.length && lostScope;
}

// cravab's getReportsData(tenantId, period = '30d'): the extra parameter (`, period = '30d'`, its
// type erased) is the only unmatched code, sits in the parameter list, and is read only inside a
// template whose shape differs between the copies.
function templateOnlyParameter(fn: FnTokens, gap: number[], templates: TextUnit[]): boolean {
  if (gap.some((i) => i < fn.params[0] || i >= fn.params[1])) return false;
  const at = gap[0] !== undefined && fn.raw[gap[0]] === "," ? gap.slice(1) : gap.at(-1) !== undefined && fn.raw[gap.at(-1)!] === "," ? gap.slice(0, -1) : gap;
  const nameAt = at[0];
  if (nameAt === undefined || fn.norm[nameAt] !== "ID" || isScopeName(fn.raw[nameAt]!)) return false;
  if (!(at.length === 1 || (at.length === 3 && fn.raw[at[1]!] === "=" && fn.norm[at[2]!] === "LIT"))) return false;
  for (let i = 0; i < fn.raw.length; i++) {
    if (i === nameAt || fn.raw[i] !== fn.raw[nameAt] || fn.norm[i] !== "ID" || isPropertyName(fn, i)) continue;
    if (!templates.some((u) => i >= u.from && i < u.to)) return false;
  }
  return true;
}

// GitLab #2157 (operator ruling 2026-12-11): two drawings made with one SVG vocabulary are not a
// check that drifted. A pair is reported as duplicated markup, not drift, when every token that
// differs (an aligned token with other text, or one the alignment leaves unmatched) sits inside an
// intrinsic `<svg>` element on its own side and is drawn by the allow-list at SVG_CODE: an intrinsic
// SVG element, its literal attribute values, a named constant under a geometry or colour attribute,
// and the text rendered. The declaration names are the pair's identity. A difference anywhere else,
// type syntax included, keeps the pair compared, so a changed event handler, link, component,
// condition, computed value or an attribute outside the drawing still fires. The code a drawing does
// hold (svgCodeSpans) must also be the same code on the same element on both sides, so a handler that
// moved, unchanged, from one element to another is drift too (47-R1-1).
function svgDrawingOnly(a: FnTokens, b: FnTokens, pairs: [number, number][]): boolean {
  const drawn = (fn: FnTokens, i: number): boolean => (fn.marks[i]! & (SVG_DRAWING | SVG_CODE)) === SVG_DRAWING;
  const isName = (fn: FnTokens, i: number): boolean => fn.raw[i] === fn.name && fn.raw[i - 1] !== "." && fn.raw[i - 1] !== "?.";
  const matchedA = new Uint8Array(a.raw.length);
  const matchedB = new Uint8Array(b.raw.length);
  let differs = false;
  for (const [i, j] of pairs) {
    matchedA[i] = 1;
    matchedB[j] = 1;
    if (a.raw[i] === b.raw[j] || (isName(a, i) && isName(b, j))) continue;
    if (!drawn(a, i) || !drawn(b, j)) return false;
    differs = true;
  }
  for (const [fn, matched] of [[a, matchedA], [b, matchedB]] as const) {
    for (let i = 0; i < fn.raw.length; i++) {
      if (matched[i]) continue;
      if (!drawn(fn, i)) return false;
      differs = true;
    }
  }
  return differs && svgCodeSpans(a).join("\n") === svgCodeSpans(b).join("\n");
}

// GitLab #2157 (47-R1-1): the code inside a drawing, element by element: each entry is the element
// that holds it (the ordinal of its opening `<` in the function, and its tag) and its code tokens in
// order, so a drawn attribute between two code attributes does not split them. Everything outside the
// drawing is identical by the time this is read, so the ordinals of two sides are comparable; a drawn
// element added before the code shifts them, which reads as drift, the safe direction.
function svgCodeSpans(fn: FnTokens): string[] {
  const code = (i: number): boolean => (fn.marks[i]! & (SVG_DRAWING | SVG_CODE)) === (SVG_DRAWING | SVG_CODE);
  const spans: string[] = [];
  let opened = -1;
  let opens = 0;
  let owner = -2;
  for (let i = 0; i < fn.raw.length; i++) {
    if (code(i) && owner === opened) spans[spans.length - 1] += `\u0000${fn.raw[i]}`;
    else if (code(i)) {
      owner = opened;
      spans.push(`${opens}:${opened >= 0 ? fn.raw[opened + 1] : ""}\u0000${fn.raw[i]}`);
    }
    if (fn.raw[i] === "<") {
      opened = i;
      opens++;
    }
  }
  return spans;
}

function compare(a: FnTokens, b: FnTokens, ctx: CompareContext): Divergence | null {
  if (isNested(a, b)) return null;
  if (a.rawJoined === b.rawJoined) return null; // Type-1 exact — jscpd's job
  let divergence: Divergence | null;
  let pairs: [number, number][];
  if (a.normJoined === b.normJoined) {
    // GitLab #2178: one structure, but two regexes that share little are not one shape (`return
    // /…/.test(input)` over two unrelated patterns). Scored by the weighted LCS, not position by
    // position, so a regex that moved to another literal slot still counts in full (334-R1-1).
    if ((a.regexes || b.regexes) && (2 * weightedLcsLength(a, b)) / (a.mass + b.mass) < MIN_SIMILARITY) return null;
    const diffs = alignedDivergence(a, b);
    if (!diffs) return null; // consistent Type-2 rename, skip
    pairs = a.norm.map((_, i) => [i, i]);
    divergence = explainedVariation(a, b, pairs, ctx) ? null : { a, b, diffs };
  } else {
    if (Math.min(a.mass, b.mass) / Math.max(a.mass, b.mass) < MIN_LENGTH_RATIO) return null;
    const similarity = (2 * weightedLcsLength(a, b)) / (a.mass + b.mass);
    if (similarity < MIN_SIMILARITY) return null;
    pairs = lcsAlignment(a.norm, b.norm);
    divergence = explainedVariation(a, b, pairs, ctx) ? null : { a, b, similarity };
  }
  if (divergence && dataOnlySubstitution(a, b)) divergence.dataOnly = true;
  else if (divergence && svgDrawingOnly(a, b, pairs)) divergence.dataOnly = divergence.svgOnly = true;
  return divergence;
}

const MAX_DIFFS_SHOWN = 4;

// The differing tokens a finding prints, each already passed through evidencePair (GitLab #2151).
function shownDiffs(diffs: string[]): string {
  const shown = `${diffs.slice(0, MAX_DIFFS_SHOWN).join("; ")}${diffs.length > MAX_DIFFS_SHOWN ? "; …" : ""}`;
  const placeholder = shown.includes(EVIDENCE_PLACEHOLDER) ? `, and a word that could hold a credential as ${EVIDENCE_PLACEHOLDER}` : "";
  return placeholder || /… | …/.test(shown) ? `${shown} (in a differing text only the differing words are shown${placeholder})` : shown;
}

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
    ? `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are structurally IDENTICAL but disagree at ${best.diffs.length} token position(s): ${shownDiffs(best.diffs)}`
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
// `exactClones` is jscpd's report over the same tree (#1804): a data-only pair it already reports is
// left to it.
export function divergedCloneFindings(files: SecurityPathFile[], opts: DivergedCloneOptions = {}): Finding[] {
  const fns = files.flatMap(functionsOf);
  const ctx = compareContext(opts);
  const divergences: Divergence[] = [];
  for (let i = 0; i < fns.length; i++) {
    for (let j = i + 1; j < fns.length; j++) {
      const a = fns[i]!;
      const b = fns[j]!;
      const d = compare(a, b, ctx);
      if (d) divergences.push(d);
    }
  }
  return [
    ...buildFamilies(divergences.filter((d) => !d.dataOnly)).map(familyFinding),
    ...duplicateFindings(divergences, opts.exactClones ?? [], "M4-DUPD", true),
  ];
}

// #1804: a family of copies that differ only in data (dataOnlySubstitution) is reported as what it
// is under the 2026-11-10 ruling, a plain duplicate in M4's ordinary duplication class, with jscpd's
// severity ladder by size. Where jscpd already reports the pair (an exact clone overlapping both
// functions), its row is the duplicate report and this pass adds none. Where it does not, this row is
// the only one: none of the four #1804 pairs is in jscpd's report on its pinned checkout (MEASURED
// 2026-11-10), so without it a reclassified pair would leave the deliverable.
function duplicateFindings(divergences: Divergence[], exactClones: readonly ExactClone[], idPrefix: string, securityPass: boolean): Finding[] {
  const overlaps = (f: FnTokens, ref: { name: string; start: number; end: number }): boolean => ref.name === f.path && ref.start <= f.endLine && ref.end >= f.startLine;
  const reported = (d: Divergence): boolean =>
    exactClones.some((c) => (overlaps(d.a, c.firstFile) && overlaps(d.b, c.secondFile)) || (overlaps(d.b, c.firstFile) && overlaps(d.a, c.secondFile)));
  return buildFamilies(divergences.filter((d) => d.dataOnly && !reported(d))).map((fam, i) => duplicateFamilyFinding(fam, i, idPrefix, securityPass));
}

const DATA_ONLY_REASON = "The detector verified that their token structure is identical with type syntax erased, apart from template literals whose ${…} substitutions differ in number or shape and at most one extra parameter on one side that is read only inside such a template, that every number, regular expression, operator and keyword is the same, that renamed names map one-to-one with no scope or check name renamed in a check position, and that each differing string or template is message text, route text, a wholly replaced local lookup table or an entity word the pair's own renames corroborate, sitting in no query filter, guard, comparison or scope-keyed position and with the same digits, and that no differing route is the other copy's route with a substituted part that scoped it removed. That makes it a plain duplicate rather than a diverged check (GitLab #1804 ruling, 2026-11-10). Scope names are recognised by vocabulary, so a name outside it is not.";
// GitLab #2157: the client-legible reason a pair of drawings is not reported as a diverged clone.
const SVG_DRAWING_REASON = "The detector verified that, apart from the function names, everything outside an <svg> element is identical between them, and that every difference inside it is in intrinsic SVG elements: the elements drawn, their attribute names, a literal attribute value (a number, a string, a boolean, or a style object whose values are all literals), a named constant under a geometry, paint or text attribute, the text rendered, or a JSX comment. No event handler, link, component, script, animation, embedded HTML, ref, spread attribute, style expression, condition or computed value differs, and any such code the drawings hold is the same, on the same element, in both. Two drawings made from the same element vocabulary are presentation, not a check that drifted, so they are reported as duplicated markup rather than a diverged clone (GitLab #2157 ruling, 2026-12-11).";

function duplicateFamilyFinding(fam: Family, i: number, idPrefix: string, securityPass: boolean): Finding {
  const members = [...fam.members].sort((a, b) => a.path.localeCompare(b.path) || a.startLine - b.startLine);
  const svg = fam.divergences.every((d) => d.svgOnly);
  const loc = (f: FnTokens): string => `${f.path}:${f.startLine}-${f.endLine}`;
  const lines = Math.max(...members.map((f) => f.endLine - f.startLine + 1));
  const securityPath = securityPass && members.some((f) => touchesSecurityPath(f.path));
  const severity = securityPath ? elevateForSecurityPath(severityForClone(lines)) : severityForClone(lines);
  const best = fam.divergences.find((d) => d.diffs) ?? fam.divergences[0]!;
  const shown = best.diffs ? `: ${shownDiffs(best.diffs)}` : "";
  const overflow = members.length > MAX_MEMBERS_SHOWN ? ` (+${members.length - MAX_MEMBERS_SHOWN} more)` : "";
  return mechanicalFinding({
    id: `${idPrefix}-${String(i + 1).padStart(2, "0")}`,
    title:
      members.length === 2
        ? `${svg ? "Duplicated SVG markup differing only in what it draws" : "Duplicated code differing only in data"}: ${pairLabel(members[0]!, members[1]!)}`
        : `${svg ? "Duplicated SVG markup differing only in what it draws" : "Duplicated code differing only in data"} (${members.length} functions): ${members[0]!.name} et al.`,
    severity,
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: members.slice(0, MAX_MEMBERS_SHOWN).map(loc).join(" ↔ ") + overflow,
    evidence: svg ? `${members.length} functions (up to ${lines} lines each) differ only in what an SVG drawing draws${shown}. ${SVG_DRAWING_REASON}` : `${members.length} copies of one function (up to ${lines} lines each) differ only in data${shown}. ${DATA_ONLY_REASON}${fam.divergences.some((d) => d.svgOnly) ? ` Some pairs in this family differ only in an SVG drawing instead: ${SVG_DRAWING_REASON}` : ""}`,
    impact: svg ? `${members.length} drawings built from the same markup: a change to the shared layout or styling has to be made in each.` : `${members.length} copies of the same logic: a fix in one copy is a fix missed in the others.`,
    fix: svg ? "If the drawings are meant to share a layout, extract one component that takes the differing labels and coordinates; if they are different illustrations, no change is needed." : "Extract one function that takes the differing text, route or entity name as a parameter, and call it from each site.",
    precisionTier: "high",
  });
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
    ? `${best.a.name} (${best.a.path}) and ${best.b.name} (${best.b.path}) are structurally IDENTICAL but disagree at ${best.diffs.length} token position(s): ${shownDiffs(best.diffs)}`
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
  // The pass compares the security-relevant subset by design; the rest of the tree is scope this run left out (GitLab #3037).
  return { ...reviewFinding({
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
  }), coverageClass: "optional-scope" };
}

// GitLab#3179: jscpd compares every format it supports, so an app's Python, Go or Java copies reach the exact-clone findings,
// while this file's near-miss comparison parses with the TypeScript compiler and reads JavaScript and TypeScript only. The
// note counts jscpd's formats for general-purpose application languages, named here. Shell scripts, SQL, markup, styles,
// data and configuration are left out: a JavaScript app carries them beside its code (migrations, build scripts), and the
// note is about the app's code being written in another language. MEASURED 2026-12-19 on targets/sample-app: jscpd
// compared 1 bash and 9 sql files there, which an exclusion list would have reported as other languages.
const APPLICATION_LANGUAGE_FORMATS: Readonly<Record<string, string>> = {
  python: "Python", go: "Go", rust: "Rust", csharp: "C#", java: "Java", kotlin: "Kotlin", scala: "Scala", groovy: "Groovy",
  php: "PHP", ruby: "Ruby", swift: "Swift", objectivec: "Objective-C", c: "C", "c-header": "C header", cpp: "C++",
  "cpp-header": "C++ header", dart: "Dart", erlang: "Erlang", haskell: "Haskell", clojure: "Clojure",
  fsharp: "F#", vbnet: "VB.NET", "visual-basic": "Visual Basic", lua: "Lua", perl: "Perl", r: "R", julia: "Julia",
  ocaml: "OCaml", crystal: "Crystal", zig: "Zig", d: "D", solidity: "Solidity", apex: "Apex", elm: "Elm",
};

/**
 * GitLab#3199 (operator rulings 2026-12-20, "Not assessed" and "SQL and shell count"): the formats jscpd compares that are
 * NOT code: manifests, lockfiles, configuration and data, markup, templates, styles, prose and logs. Every other format its
 * tokenizer names is code, SQL and shell scripts included, so a format a jscpd upgrade adds counts as code until it is
 * classified here (src/quality-scan.test.ts classifies every format the installed tokenizer knows). A format whose
 * extension is shared between code and data (.edn under clojure, LaTeX .cls under apex, .gradle under groovy) stays code:
 * the format is decided, never the single file. Styles (css, scss, sass, less, stylus) and template languages are counted
 * with markup.
 */
export const NON_CODE_FORMATS: ReadonlySet<string> = new Set([
  "apacheconf", "arff", "asciidoc", "comments", "csp", "css", "css-extras", "csv", "diff", "django", "dns-zone-file",
  "editorconfig", "erb", "excel-formula", "ftl", "gedcom", "gettext", "git", "go-module", "gherkin", "haml", "handlebars",
  "hpkp", "hsts", "http", "ignore", "ini", "json", "json5", "keymap", "latex", "less", "liquid", "log", "markdown", "markup",
  "mermaid", "nginx", "plant-uml", "properties", "pug", "regex", "rest", "roboconf", "sass", "scss", "smarty", "soy", "stylus",
  "tap", "textile", "toml", "tt2", "turtle", "twig", "txt", "uri", "velocity", "wiki", "yaml",
]);

/** Whether jscpd compared a file in a programming language: any compared format outside NON_CODE_FORMATS. */
export function comparedProgrammingLanguage(comparedByFormat: Readonly<Record<string, number>>): boolean {
  return Object.entries(comparedByFormat).some(([format, count]) => count > 0 && !NON_CODE_FORMATS.has(format));
}

/** The formats jscpd compared that hold program code outside JavaScript and TypeScript, with their file counts, by name. */
function otherLanguageFormats(comparedByFormat: Readonly<Record<string, number>>): [string, number][] {
  return Object.entries(comparedByFormat)
    .filter(([format, count]) => count > 0 && Object.hasOwn(APPLICATION_LANGUAGE_FORMATS, format))
    .sort(([a], [b]) => a.localeCompare(b));
}

/**
 * GitLab#3179 (operator ruling 2026-12-19): the near-miss layer says it reads JavaScript and TypeScript, as a method note
 * with counts, when the duplication engine compared files in other languages. Undefined when it compared none.
 */
export function divergedLanguageScopeFinding(nearMissFileCount: number, comparedByFormat: Readonly<Record<string, number>>): Finding | undefined {
  const others = otherLanguageFormats(comparedByFormat);
  if (others.length === 0) return undefined;
  const total = others.reduce((sum, [, count]) => sum + count, 0);
  const files = (count: number): string => `${count} file${count === 1 ? "" : "s"}`;
  const listed = others.map(([format, count]) => `${APPLICATION_LANGUAGE_FORMATS[format]} ${files(count)}`).join(", ");
  const nearMiss = `so the files it reads are JavaScript and TypeScript product source, of which this scan found ${nearMissFileCount === 0 ? "none" : files(nearMissFileCount)}.`;
  return {
    id: "M4-LANG-00",
    // The duplication engine compared these files; the near-miss comparison reads its own languages by design (GitLab#3179).
    coverageClass: "method-limit",
    title: "M4 near-miss (diverged copy) comparison reads JavaScript and TypeScript",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The duplication engine (jscpd) compared ${files(total)} in other languages for exact and renamed copies (${listed}); its clone findings and the duplication percentage in this report include them. The near-miss comparison, which looks for copies that have since diverged, parses code with the TypeScript compiler, ${nearMiss}`,
    impact: "Copies in the other languages are reported while they still match closely enough for the duplication engine. A copy in those languages that has since diverged (a fix applied to one copy and not the other) is outside what the near-miss comparison reads; its findings in this report come from JavaScript and TypeScript files.",
    fix: "No change is needed for this audit.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

// PR 47 review 47-R2-1: the disclosure that the tenant-key comparison (GitLab #2146) ran without one or more of the
// target's Prisma schemas, each named by its path relative to the target with the reason it was left out. No row when
// every schema was read, or when the target has none.
/** The reasons readTextsInside gives for a file it leaves out by policy; every other reason is a read that failed or hit its bound. */
const DESIGNED_SCHEMA_EXCLUSION = /^it (?:is not a regular file|is a link that resolves outside the target)$/;

export function tenantKeySchemaFinding(skipped: readonly { path: string; reason: string }[]): Finding[] {
  if (skipped.length === 0) return [];
  const listed = [...skipped].sort((a, b) => a.path.localeCompare(b.path)).map((s) => `${s.path} (${s.reason})`).join("; ");
  return [{
    id: "M4-TKEY-00",
    // Emitted only for a Prisma schema file that was not read. A schema left out by design (not a regular file, a link out of the
    // target) is optional scope; one refused for permissions or over the size bound is a read that failed, and any such reason
    // makes the row core-not-run (GitLab #3046).
    coverageClass: skipped.every((s) => DESIGNED_SCHEMA_EXCLUSION.test(s.reason)) ? "optional-scope" : "core-not-run",
    title: `${skipped.length} Prisma schema file${skipped.length === 1 ? "" : "s"} not read for the M4 tenant-key check`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — Prisma schema not read for the M4 tenant-key check",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The M4 diverged-clone pass reads the target's own tenant key from its Prisma schema (the relation key most models hang off, GitLab #2146) and compares a swapped call's payload on it. These schema files were not read, so any key they declare was not used: ${listed}. This row is absent from a run that reads every .prisma file of the target.`,
    impact: "Where these schemas declare the tenant key, a copied function whose swapped call dropped or changed that key in its payload may be reported as a data-only duplicate, or not reported, instead of as a diverged clone. The tenant-key comparison is not assessed for them; every other M4 check ran.",
    fix: "Make each schema a readable regular file inside the checkout, at most 2 MiB, then rerun the audit; or review the copied functions' payloads for the tenant key by hand.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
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
export function wholeRepoDivergedCloneFindings(files: SecurityPathFile[], opts: DivergedCloneOptions & { maxFunctions?: number } = {}): Finding[] {
  const maxFunctions = opts.maxFunctions ?? MAX_WIDE_FUNCTIONS;
  const ctx = compareContext(opts);
  const allFns = files.flatMap(functionsOf).sort((a, b) => a.path.localeCompare(b.path) || a.name.localeCompare(b.name));
  const capped = allFns.length > maxFunctions;
  const fns = capped ? allFns.slice(0, maxFunctions) : allFns;

  const byLength = [...fns].sort((a, b) => a.norm.length - b.norm.length);
  const divergences: Divergence[] = [];
  for (let i = 0; i < byLength.length; i++) {
    const a = byLength[i]!;
    for (let j = i + 1; j < byLength.length; j++) {
      const b = byLength[j]!;
      // Sorted ascending by token count, and a mass is never below it: nothing further can reach
      // MIN_LENGTH_RATIO, and nothing further has a's structure (GitLab #2178).
      if (b.norm.length > a.mass / MIN_LENGTH_RATIO) break;
      const d = compare(a, b, ctx);
      if (d) divergences.push(d);
    }
  }

  const findings = [
    ...buildFamilies(divergences.filter((d) => !d.dataOnly)).map(wideFamilyFinding),
    ...duplicateFindings(divergences, opts.exactClones ?? [], "M4-DUPDW", false),
  ];
  if (capped) findings.push(volumeCapFinding(allFns.length, maxFunctions));
  return findings;
}
