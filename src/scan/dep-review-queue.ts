// #1301 (GitHub #2131): a dependency-advisory REVIEW QUEUE. dep-reachability.ts orders CVE rows by
// whether the package is imported at all; that settles nothing about exploitation, and on the
// ATC/AoP engagement it left 21 transitive advisories with no statement of what evidence was
// missing or which test would settle each one. This pass keeps every advisory/package instance,
// groups the ones that are the same advisory, traces each group separately through PRODUCTION,
// BUILD and TEST code, and ends every group in one of three states:
//
//   • proven-reachable — a first-party file in that scope calls the advisory's vulnerable symbol
//     with request-derived input in the advisory's TRIGGER ARGUMENT, in the same function, and the
//     call carries none of the advisory's mitigating options. Requires a recorded trigger spec;
//     an import alone never reaches this state, and neither does transitive presence or request
//     input in some other argument.
//   • proven-out-of-scope — for production only: the lockfile records every instance as reachable
//     solely through devDependencies, and no production source imports it.
//   • unresolved — everything else, with the missing evidence and the concrete test named.
//
// The queue is delivered as one row (DEP-REVIEW-00) so its counts reach every export and the
// rendered report; it changes no CVE row and grades nothing.

import ts from "typescript";
import { redactSecretsThen } from "../secret-redact.js";
import { parse as parseYaml } from "yaml";
import { pnpmLockfileDocuments, pnpmOwnPackages } from "../sbom.js";
import { FUNCTION_DATA_SOURCES, type DependencyReviewQueueEvidence, type Finding, type FunctionDataSource } from "../findings.js";
import type { SourceFile } from "./dep-reachability.js";
import { curatedAdvisoryIds } from "./dependencies.js";
import { stripTrailingComment } from "../line-rest.js";

export type Scope = "production" | "build" | "test";
type ScopeState = "proven-reachable" | "proven-out-of-scope" | "unresolved";

export interface AdvisoryInstance {
  findingId: string;
  package: string;
  version: string;
  /** Lockfile or manifest the version was read from. */
  source: string;
  /** Where the advisory record came from, with its links. */
  advisoryDatabase: string;
  fixedBoundaries: string[];
  /** Whether each fixed boundary stays on the installed major line. Not a tested upgrade. */
  fixCompatibility: string;
  /** The CVE row's own remediation, which states whether one safe upgrade is provable. */
  remediation: string;
  devOnly: boolean | "unknown";
}

export interface ScopeVerdict {
  state: ScopeState;
  importers: string[];
  reason: string;
  missingEvidence?: string;
  test?: string;
}

export interface AdvisoryGroup {
  key: string;
  advisories: string[];
  instances: AdvisoryInstance[];
  scopes: Record<Scope, ScopeVerdict>;
  /** The recorded vulnerable-function data the verdicts could use; undefined = none recorded. */
  trigger?: TriggerSpec;
  /** GitLab #1449: named vulnerable functions with no modelled trigger argument (never proves reachable). */
  functions?: AdvisoryFunctions;
}

// GitLab #1449: vulnerable functions named by an advisory, with no trigger-argument model. Enough to
// tell "imports the package" from "calls the function the advisory names", never enough to prove
// request input reaches it, so a group with only this data stays unresolved.
interface AdvisoryFunctions {
  source: Exclude<FunctionDataSource, "harvey-curated-trigger-specs">;
  package: string;
  symbols: string[];
  /** The advisory URL (curated) or OSV record id (OSV) the symbols were read from. */
  citation: string;
}

const SCOPES: Scope[] = ["production", "build", "test"];

const TEST_PATH = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress|playwright)\/|\.(test|spec|stories)\.[cm]?[jt]sx?$/;
// A tool config file (`*.config.*`, `.eslintrc`) is build tooling wherever it sits. A build
// DIRECTORY counts only at a repo or workspace-package root: `src/config/` or `src/tools/` is
// application code, and calling it build would hide a request handler from production.
const BUILD_PATH = /(^|\/)[^/]+\.config\.[cm]?[jt]s$|(^|\/)\.eslintrc\.[cm]?js$|^(?:(?:apps|packages|services|libs)\/[^/]+\/)?(?:scripts|bin|tools|build)\//;

export function sourceScope(path: string): Scope {
  if (TEST_PATH.test(path)) return "test";
  if (BUILD_PATH.test(path)) return "build";
  return "production";
}

// Trigger specs for advisories whose own text names the vulnerable entry point. Each comes from the
// curated advisory summary in src/scan/dependencies.ts (CURATED_DEP_CVES), keyed by every id it is
// known by. `argument` is the position the advisory's trigger travels in; when that argument is an
// object literal, `properties` names the field inside it. `leading` = the attacker must control
// the START of the value (an absolute URL), so a constant prefix rules the trigger out. `mitigation`
// names an option whose presence defeats the trigger.
interface TriggerSpec {
  ids: string[];
  package: string;
  symbols: string[];
  trigger: string;
  argument: number;
  properties?: string[];
  /** The trigger is only expressible through the object form (`properties`); a bare value is not it. */
  objectOnly?: boolean;
  leading?: boolean;
  mitigation?: { argument: number; option: string };
}

const TRIGGER_SPECS: TriggerSpec[] = [
  { ids: ["CVE-2022-23540", "GHSA-qwph-4952-7xr6"], package: "jsonwebtoken", symbols: ["verify"], trigger: "a token whose header names `none` or a caller-chosen algorithm, verified with no `algorithms` option", argument: 0, mitigation: { argument: 2, option: "algorithms" } },
  { ids: ["CVE-2025-27152", "GHSA-jr5f-v2jv-69x6"], package: "axios", symbols: ["get", "post", "put", "patch", "delete", "head", "options", "request"], trigger: "an absolute URL in the request path, which overrides the configured baseURL", argument: 0, properties: ["url"], leading: true },
  { ids: ["CVE-2022-35949", "GHSA-8qr4-xgw6-wmr3"], package: "undici", symbols: ["request"], trigger: "an absolute URL supplied as the pathname", argument: 0, properties: ["pathname", "path"], objectOnly: true, leading: true },
];

// GitLab #1449: the vulnerable functions each advisory's OWN text names, transcribed from the OSV record
// (summary/details, read 2026-10-30) and cited by its URL. Chosen from the production-imported groups the
// calibration queue contains. Advisories whose text names no app-callable function (lodash
// GHSA-x5rq-j2xg-h7qm "Date handler", zod GHSA-mrhx-c7xc-m3w5's internal $ZodArray logic) are not listed.
const ADVISORY_FUNCTIONS: readonly (Omit<AdvisoryFunctions, "source"> & { ids: string[] })[] = [
  // "vulnerable to ReDoS via the `toNumber`, `trim` and `trimEnd` functions"
  { ids: ["GHSA-29mw-wpgm-hmr9", "CVE-2020-28500"], package: "lodash", symbols: ["toNumber", "trim", "trimEnd"], citation: "https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9" },
  // "vulnerable to Command Injection via the template function"
  { ids: ["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"], package: "lodash", symbols: ["template"], citation: "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm" },
  // "The vulnerable functions are 'defaultsDeep', 'merge', and 'mergeWith'"
  { ids: ["GHSA-4xc9-xhrj-v574", "CVE-2018-16487"], package: "lodash", symbols: ["defaultsDeep", "merge", "mergeWith"], citation: "https://osv.dev/vulnerability/GHSA-4xc9-xhrj-v574" },
  // "vulnerable to prototype pollution in the `_.unset` and `_.omit` functions"
  { ids: ["GHSA-f23m-r3pf-42rh", "CVE-2026-2950"], package: "lodash", symbols: ["unset", "omit"], citation: "https://osv.dev/vulnerability/GHSA-f23m-r3pf-42rh" },
  // "The function `defaultsDeep` allows a malicious user to modify the prototype of `Object`"
  { ids: ["GHSA-jf85-cpcp-j695", "CVE-2019-10744"], package: "lodash", symbols: ["defaultsDeep"], citation: "https://osv.dev/vulnerability/GHSA-jf85-cpcp-j695" },
  // "The functions `pick`, `set`, `setWith`, `update`, `updateWith`, and `zipObjectDeep`"
  { ids: ["GHSA-p6mc-m468-83gw", "CVE-2020-8203"], package: "lodash", symbols: ["pick", "set", "setWith", "update", "updateWith", "zipObjectDeep"], citation: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw" },
  // "Code Injection via `_.template` imports key names"
  { ids: ["GHSA-r5fr-rjxr-66jc", "CVE-2026-4800"], package: "lodash", symbols: ["template"], citation: "https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc" },
  // "Prototype Pollution Vulnerability in `_.unset` and `_.omit` functions"
  { ids: ["GHSA-xxjr-mmjv-4gpg", "CVE-2025-13465"], package: "lodash", symbols: ["unset", "omit"], citation: "https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg" },
  // "passing a poorly implemented key retrieval function (referring to the `secretOrPublicKey` argument
  // ... jwt.verify(token, secretOrPublicKey, ...))"
  { ids: ["GHSA-hjrf-2m68-5959", "CVE-2022-23541"], package: "jsonwebtoken", symbols: ["verify"], citation: "https://osv.dev/vulnerability/GHSA-hjrf-2m68-5959" },
];

const REQUEST_OBJECT = new Set(["req", "request"]);
const REQUEST_FIELDS = new Set(["query", "body", "params", "headers", "cookies", "url", "nextUrl", "json", "formData", "text"]);
const FORM_READERS = new Set(["searchParams", "formData"]);

// --- advisory identity and instance provenance, read back from the emitted CVE row -------------

function advisoryIds(f: Finding): string[] {
  // "OSV query matched" is the declared-range row for a lockfile-less manifest (GitLab #1503).
  const osv = /OSV(?:-Scanner| query) matched (\S+?)(?: \(aliases: ([^)]+)\))? against /.exec(f.evidence);
  if (osv) return [osv[1]!, ...(osv[2]?.split(/,\s*/) ?? [])];
  // A curated row is known by every id curatedAdvisoryIds records (its CVE and the GHSA OSV keys it
  // under), so it shares a group with the OSV rows of the same advisory; a nested root's row carries
  // `#<manifest>` after its advisory, which curatedAdvisoryIds strips (GitLab #1542).
  return [...curatedAdvisoryIds(f.id)];
}

export function instanceVersion(f: Finding): string {
  const pkg = f.dependency!;
  const marker = `${pkg}@`;
  for (const text of [f.location, f.title, f.evidence]) {
    const at = text.indexOf(marker);
    if (at >= 0) {
      const version = /^[0-9A-Za-z.+-]+/.exec(text.slice(at + marker.length))?.[0]?.replace(/[.]$/, "");
      if (version) return version;
    }
  }
  return "unknown";
}

export function instanceSource(f: Finding): string {
  const resolvedFrom = /\(resolved from ([^)]+)\)/.exec(f.evidence)?.[1];
  return resolvedFrom ?? f.location.replace(/ \([^)]*\)$/, "");
}

function advisoryDatabase(f: Finding): string {
  const links = /Advisory: ([^ ]+(?:, [^ ]+)*)\.$/.exec(f.evidence)?.[1];
  if (f.id.startsWith("DEP-OSV-")) return `OSV via osv-scanner${links ? ` (${links})` : ""}`;
  if (f.id.startsWith("DEP-OSVQ-")) return `OSV via a query of the declared range (api.osv.dev)${links ? ` (${links})` : ""}`;
  const per = /per (https:\/\/\S+?)\.?(?: |$)/.exec(f.evidence)?.[1];
  return `Harvey curated advisory table (src/scan/dependencies.ts)${per ? `, source ${per}` : ""}`;
}

// GitLab #1504: read from the finding's structured field, never from its prose. Parsing every
// `>= x.y.z` out of the free-text fix put another package's version into this package's boundaries
// whenever a workaround named one (CVE-2026-96889's naming `sharp`); only the advisory's own package
// is kept, because the queue line is about the dependency the row is for.
function fixedBoundaries(f: Finding): string[] {
  return (f.fixedBoundaries ?? []).filter((boundary) => boundary.package === f.dependency).map((boundary) => boundary.version);
}

function fixCompatibility(version: string, boundaries: string[]): string {
  if (boundaries.length === 0) return "The advisory names no fixed version; no upgrade target exists to test.";
  const major = version.split(".")[0];
  const sameLine = boundaries.filter((b) => b.split(".")[0] === major);
  return sameLine.length > 0
    ? `Fixed boundary ${sameLine.join(" / ")} stays on the installed ${major}.x line; semver-compatible by the package's own versioning, not tested here.`
    : `Every fixed boundary (${boundaries.join(" / ")}) is a different major line from ${version}; a breaking-change upgrade must be tested.`;
}

// --- lockfile dev-only proof ---------------------------------------------------------------------

// The peer suffix cut where its first `(` is: `/\(.*$/` retried every `(` of a long run (GitLab #2179).
const stripPeers = (version: string): string => stripTrailingComment(version, "(");

// The `name@version` identities a lockfile proves are reachable ONLY through devDependencies.
// `undefined` = this lockfile does not prove it (unsupported format, or an unresolvable edge in the
// graph walk, which would make an unreached package's "dev-only" a guess).
export function devOnlyIdentities(path: string, text: string): Set<string> | undefined {
  if (path.endsWith("package-lock.json") || path.endsWith("npm-shrinkwrap.json")) {
    const lock = JSON.parse(text) as { packages?: Record<string, { name?: string; version?: string; dev?: boolean; link?: boolean }> };
    if (!lock.packages) return undefined;
    const dev = new Map<string, boolean>();
    for (const [key, entry] of Object.entries(lock.packages)) {
      if (!key || entry.link || !entry.version) continue;
      const identity = `${entry.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length)}@${entry.version}`;
      dev.set(identity, (dev.get(identity) ?? true) && entry.dev === true);
    }
    return new Set([...dev].filter(([, only]) => only).map(([identity]) => identity));
  }
  if (!path.endsWith("pnpm-lock.yaml")) return undefined;
  const lock = parseYaml(pnpmLockfileDocuments(text).project) as {
    importers?: Record<string, Record<string, Record<string, { version?: string } | string> | undefined>>;
    packages?: Record<string, { dev?: boolean } | null>;
    snapshots?: Record<string, { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> } | null>;
  };
  const identityOf = (key: string): string => stripPeers(key.replace(/^\//, "").replace(/^(@?[^@/]+(?:\/[^@/]+)?)\/(\d)/, "$1@$2"));
  // pnpm v5/v6 record the answer per package.
  const flagged = Object.entries(lock.packages ?? {}).filter(([, meta]) => typeof meta?.dev === "boolean");
  if (flagged.length > 0) return new Set(flagged.filter(([, meta]) => meta!.dev === true).map(([key]) => identityOf(key)));
  // pnpm v9 does not: walk the snapshot graph from every importer's non-dev dependencies.
  if (!lock.snapshots || !lock.importers) return undefined;
  const snapshots = lock.snapshots;
  const reached = new Set<string>();
  const queue: string[] = [];
  const visit = (name: string, version: string): boolean => {
    if (version.startsWith("link:") || version.startsWith("file:")) return true;
    const key = version.startsWith("npm:") ? version.slice(4) : `${name}@${version}`;
    if (!(key in snapshots)) return false;
    if (!reached.has(key)) { reached.add(key); queue.push(key); }
    return true;
  };
  for (const importer of Object.values(lock.importers)) {
    for (const section of ["dependencies", "optionalDependencies"]) {
      for (const [name, dep] of Object.entries(importer[section] ?? {})) {
        const version = typeof dep === "string" ? dep : dep.version;
        if (!version || !visit(name, version)) return undefined;
      }
    }
  }
  while (queue.length > 0) {
    const node = snapshots[queue.pop()!];
    for (const [name, version] of Object.entries({ ...node?.dependencies, ...node?.optionalDependencies })) {
      if (!visit(name, version)) return undefined;
    }
  }
  const production = new Set([...reached].map(stripPeers));
  return new Set(Object.keys(snapshots).map(stripPeers).filter((identity) => !production.has(identity)));
}

// --- first-party tracing -------------------------------------------------------------------------

interface CallSite {
  file: string;
  line: number;
  call: string;
  input: "request" | "parameter" | "transformed" | "other";
  /** How a request value was transformed (a backticked method such as `.slice(...)`, or the re-assembling form), when `input` is "transformed". */
  transformedBy?: string;
  /** Whether the advisory's mitigating option is on the call: absent, present, or not determinable. */
  mitigation: "absent" | "present" | "unknown";
  /** Why the trigger argument does not carry the trigger, when that is the reason. */
  note?: string;
  enclosing?: string;
}

function packageBindings(sf: ts.SourceFile, pkg: string): { namespaces: Set<string>; named: Map<string, string> } {
  const namespaces = new Set<string>();
  const named = new Map<string, string>();
  const isPkg = (spec: string) => spec === pkg || spec.startsWith(`${pkg}/`);
  // GitLab #1449: a per-method entry point (`lodash/merge`) default-exports that one function, so its
  // binding IS the named symbol, not a namespace.
  const subpathSymbol = (spec: string): string | undefined => spec.startsWith(`${pkg}/`) && !spec.slice(pkg.length + 1).includes("/") ? spec.slice(pkg.length + 1) : undefined;
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && isPkg(node.moduleSpecifier.text) && node.importClause) {
      const clause = node.importClause;
      const own = subpathSymbol(node.moduleSpecifier.text);
      if (clause.name && own) named.set(clause.name.text, own);
      else if (clause.name) namespaces.add(clause.name.text);
      if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) namespaces.add(clause.namedBindings.name.text);
      if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) named.set(el.name.text, (el.propertyName ?? el.name).text);
      }
    }
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isCallExpression(node.initializer)
      && ts.isIdentifier(node.initializer.expression) && node.initializer.expression.text === "require"
      && node.initializer.arguments[0] && ts.isStringLiteral(node.initializer.arguments[0]) && isPkg(node.initializer.arguments[0].text)) {
      const own = subpathSymbol(node.initializer.arguments[0].text);
      if (ts.isIdentifier(node.name) && own) named.set(node.name.text, own);
      else if (ts.isIdentifier(node.name)) namespaces.add(node.name.text);
      else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) if (ts.isIdentifier(el.name)) named.set(el.name.text, el.propertyName?.getText(sf) ?? el.name.text);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return { namespaces, named };
}

function enclosingFunction(node: ts.Node): ts.FunctionLikeDeclaration | undefined {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) if (ts.isFunctionLike(n) && "body" in n) return n as ts.FunctionLikeDeclaration;
  return undefined;
}

// Is this expression request-derived inside its own function? Walks only the forms a value flows
// through unchanged (member reads, method calls on a derived value, templates, concatenation, `??`,
// conditionals, `await`, casts, `new URL(...)`) and follows same-function `const` bindings
// (including destructuring) a few hops. A call to any other function is a transformation this pass
// does not model, so it is "other", never "request". A method call on a request value that is not an
// identity read is "transformed", which can never prove reachability (GitLab #1450). What counts as
// identity depends on the trigger. A START trigger (`mode` "start": an absolute URL) survives a case or
// whitespace change but not `.replace`, `.split`, `.slice`, which may strip the scheme. A CONTENT trigger
// (`mode` "content": a forged token) is held to the operator's ruling of 2026-11-10 (GitLab #1860): only a
// literal-prefix strip, `.replace("Bearer ", "")`, keeps the token proven; every other string method, and
// re-assembly through a template or `+`, ends the chain as "transformed" and is named. A function
// parameter is reported as such, because whether a caller passes request input through it is exactly
// what a wrapper leaves unresolved.
// Methods that read a named entry out of a request container (`searchParams.get`, `headers.get`) or hand
// back the same value, in either mode.
const READ_METHODS = new Set(["get", "getAll", "toString", "valueOf"]);
// Methods that hand back the same value for a START trigger: a different case or whitespace leaves a scheme in place.
const START_IDENTITY_METHODS = new Set([...READ_METHODS, "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase"]);

type TriggerMode = "start" | "content";

const isEmptyString = (e: ts.Expression | undefined): boolean => e !== undefined && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) && e.text === "";

// What name the transformation carries in the reason, or undefined when the call leaves the value alone.
function transformationOf(call: ts.CallExpression, name: string, mode: TriggerMode): string | undefined {
  if (mode === "start") return START_IDENTITY_METHODS.has(name) ? undefined : `\`.${name}(...)\``;
  if (READ_METHODS.has(name)) return undefined;
  if (name !== "replace") return `\`.${name}(...)\``;
  const [pattern, replacement, ...rest] = call.arguments;
  const literalPattern = pattern !== undefined && (ts.isStringLiteral(pattern) || ts.isNoSubstitutionTemplateLiteral(pattern));
  if (literalPattern && isEmptyString(replacement) && rest.length === 0) return undefined;
  return pattern !== undefined && ts.isRegularExpressionLiteral(pattern) ? "`.replace(...)` with a regular expression"
    : literalPattern ? "`.replace(...)` that substitutes text rather than stripping it"
    : "`.replace(...)` with a pattern that is not a string literal";
}

function inputKind(expr: ts.Expression, fn: ts.FunctionLikeDeclaration | undefined, sf: ts.SourceFile, depth = 0, via: { method?: string } = {}, mode: TriggerMode = "content"): CallSite["input"] {
  const either = (...kinds: CallSite["input"][]): CallSite["input"] => kinds.includes("request") ? "request" : kinds.includes("transformed") ? "transformed" : kinds.includes("parameter") ? "parameter" : "other";
  const recur = (e: ts.Expression) => inputKind(e, fn, sf, depth, via, mode);
  if (ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr) || ts.isAwaitExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isTypeAssertionExpression(expr)) return recur(expr.expression);
  if (ts.isPropertyAccessExpression(expr)) {
    if (ts.isIdentifier(expr.expression) && REQUEST_OBJECT.has(expr.expression.text) && REQUEST_FIELDS.has(expr.name.text)) return "request";
    return recur(expr.expression);
  }
  if (ts.isElementAccessExpression(expr)) return recur(expr.expression);
  if (ts.isCallExpression(expr)) {
    const callee = expr.expression;
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "get" && ts.isIdentifier(callee.expression) && FORM_READERS.has(callee.expression.text)) return "request";
    if (!ts.isPropertyAccessExpression(callee)) return "other";
    if (ts.isIdentifier(callee.expression) && REQUEST_OBJECT.has(callee.expression.text) && REQUEST_FIELDS.has(callee.name.text)) return "request";
    const receiver = recur(callee.expression);
    const transformation = receiver === "request" ? transformationOf(expr, callee.name.text, mode) : undefined;
    if (transformation) {
      via.method ??= transformation;
      return "transformed";
    }
    return receiver;
  }
  if (ts.isNewExpression(expr)) return ts.isIdentifier(expr.expression) && expr.expression.text === "URL" && expr.arguments?.[0] ? recur(expr.arguments[0]) : "other";
  if (ts.isTemplateExpression(expr)) {
    const kind = either(...expr.templateSpans.map((span) => recur(span.expression)));
    if (mode === "content" && kind === "request") { via.method ??= "a template literal"; return "transformed"; }
    return kind;
  }
  if (ts.isBinaryExpression(expr)) {
    const op = expr.operatorToken.kind;
    if (mode === "content" && op === ts.SyntaxKind.PlusToken) {
      const kind = either(recur(expr.left), recur(expr.right));
      if (kind === "request") { via.method ??= "a `+` concatenation"; return "transformed"; }
      return kind;
    }
    return op === ts.SyntaxKind.PlusToken || op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken ? either(recur(expr.left), recur(expr.right)) : "other";
  }
  if (ts.isConditionalExpression(expr)) return either(recur(expr.whenTrue), recur(expr.whenFalse));
  if (!ts.isIdentifier(expr) || depth > 4 || !fn) return "other";
  const name = expr.text;
  let kind: CallSite["input"] = "other";
  const visit = (n: ts.Node) => {
    if (kind === "request") return;
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const bound = new Set<string>();
      const bind = (b: ts.BindingName) => {
        if (ts.isIdentifier(b)) bound.add(b.text);
        else for (const el of b.elements) if (!ts.isOmittedExpression(el)) bind(el.name);
      };
      bind(n.name);
      if (bound.has(name)) kind = either(kind, inputKind(n.initializer, fn, sf, depth + 1, via, mode));
    }
    ts.forEachChild(n, visit);
  };
  if (fn.body) visit(fn.body);
  if (kind === "other" && fn.parameters.some((p) => ts.isIdentifier(p.name) && p.name.text === name)) return "parameter";
  return kind;
}

// The constant text an expression starts with, when it starts with one: a value that begins with a
// fixed prefix is not an attacker-chosen absolute URL.
function constantPrefix(expr: ts.Expression): string {
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
  if (ts.isTemplateExpression(expr)) return expr.head.text;
  if (ts.isParenthesizedExpression(expr)) return constantPrefix(expr.expression);
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) return constantPrefix(expr.left);
  return "";
}

function objectProperty(obj: ts.ObjectLiteralExpression, names: string[]): ts.Expression | undefined {
  for (const p of obj.properties) {
    if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) && names.includes(p.name.text)) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p) && names.includes(p.name.text)) return p.name;
  }
  return undefined;
}

// The value in the trigger position, or why there is none to trace.
function triggerValue(call: ts.CallExpression, spec: TriggerSpec): { value?: ts.Expression; note?: string } {
  const arg = call.arguments[spec.argument];
  if (!arg) return { note: `no argument at the trigger position (${spec.argument + 1})` };
  if (ts.isObjectLiteralExpression(arg) && spec.properties) {
    const value = objectProperty(arg, spec.properties);
    if (value) return { value };
    return arg.properties.some(ts.isSpreadAssignment)
      ? { note: `the trigger field (${spec.properties.join("/")}) may come from a spread` }
      : { note: `the argument sets no ${spec.properties.join("/")} field` };
  }
  if (spec.objectOnly) return { note: `the trigger field (${spec.properties!.join("/")}) is not visible in a non-literal argument` };
  return { value: arg };
}

// GitLab #1450: an options argument that is an identifier resolves to its object literal only when that
// is the one `const` binding of the name in the call's own function (or file, at module level) and
// nothing else touches the name: an assignment into it, a pass to another function or a shadowing
// declaration could add the mitigating option, and a false "absent" is the unsafe direction.
function resolveOptionsLiteral(id: ts.Identifier, call: ts.CallExpression, fn: ts.FunctionLikeDeclaration | undefined): ts.ObjectLiteralExpression | undefined {
  const root: ts.Node = fn?.body ?? call.getSourceFile();
  if (fn?.parameters.some((p) => p.name.getText().split(/\W+/).includes(id.text))) return undefined;
  const declarations: ts.VariableDeclaration[] = [];
  const references: ts.Identifier[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.name.getText().split(/\W+/).includes(id.text)) declarations.push(n);
    else if (ts.isIdentifier(n) && n.text === id.text && n !== id) {
      const parent = n.parent;
      const isKey = (ts.isPropertyAccessExpression(parent) && parent.name === n) || (ts.isPropertyAssignment(parent) && parent.name === n);
      if (!isKey) references.push(n);
    }
    ts.forEachChild(n, visit);
  };
  visit(root);
  const [only] = declarations;
  if (declarations.length !== 1 || !only || !ts.isIdentifier(only.name) || only.name.text !== id.text) return undefined;
  const list = only.parent;
  if (!ts.isVariableDeclarationList(list) || !(list.flags & ts.NodeFlags.Const) || !only.initializer) return undefined;
  if (references.some((r) => r !== only.name)) return undefined;
  let init: ts.Expression = only.initializer;
  while (ts.isAsExpression(init) || ts.isSatisfiesExpression(init) || ts.isParenthesizedExpression(init)) init = init.expression;
  return ts.isObjectLiteralExpression(init) ? init : undefined;
}

function mitigationState(call: ts.CallExpression, spec: TriggerSpec, fn: ts.FunctionLikeDeclaration | undefined): CallSite["mitigation"] {
  if (!spec.mitigation) return "absent";
  const argument = call.arguments[spec.mitigation.argument];
  if (!argument || ts.isFunctionLike(argument)) return "absent";
  const options = ts.isObjectLiteralExpression(argument) ? argument : ts.isIdentifier(argument) ? resolveOptionsLiteral(argument, call, fn) : undefined;
  if (!options) return "unknown";
  if (objectProperty(options, [spec.mitigation.option])) return "present";
  return options.properties.some((p) => ts.isSpreadAssignment(p) || (p.name !== undefined && ts.isComputedPropertyName(p.name))) ? "unknown" : "absent";
}

// MR !252 review (252-S1-1): a call's own text goes into client-facing DEP-REVIEW-00 reasons, and a call can hold a
// credential literal, so it is masked once here and every reason that interpolates it inherits the masking. Redaction
// runs on the whole text before the cut, so a token is never left half-masked by the 120-character bound.
function callExcerpt(node: ts.Node, sf: ts.SourceFile): string {
  return redactSecretsThen(node.getText(sf).replace(/\s+/g, " "), [], (redacted) => redacted.slice(0, 120));
}

function vulnerableCalls(file: SourceFile, spec: TriggerSpec): CallSite[] {
  const sf = ts.createSourceFile(file.path, file.text, ts.ScriptTarget.Latest, true);
  const { namespaces, named } = packageBindings(sf, spec.package);
  const sites: CallSite[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const hit = (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && namespaces.has(callee.expression.text) && spec.symbols.includes(callee.name.text))
        || (ts.isIdentifier(callee) && spec.symbols.includes(named.get(callee.text) ?? ""));
      if (hit) {
        const fn = enclosingFunction(node);
        const { value, note: missing } = triggerValue(node, spec);
        const prefix = value && spec.leading ? constantPrefix(value) : "";
        const note = missing ?? (prefix ? `the trigger argument starts with the constant ${JSON.stringify(prefix.slice(0, 40))}, so the input does not choose the URL's start` : undefined);
        const via: { method?: string } = {};
        const name = fn && "name" in fn && fn.name && ts.isIdentifier(fn.name) ? fn.name.text
          : fn && ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name) ? fn.parent.name.text : undefined;
        sites.push({
          file: file.path,
          line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
          call: callExcerpt(node, sf),
          input: value && !note ? inputKind(value, fn, sf, 0, via, spec.leading ? "start" : "content") : "other",
          ...(via.method ? { transformedBy: via.method } : {}),
          mitigation: mitigationState(node, spec, fn),
          ...(note ? { note } : {}),
          ...(name ? { enclosing: name } : {}),
        });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return sites;
}

// GitLab #1449: every first-party call of a named vulnerable function, whatever its arguments.
function namedCalls(file: SourceFile, functions: AdvisoryFunctions): { file: string; line: number; call: string }[] {
  const sf = ts.createSourceFile(file.path, file.text, ts.ScriptTarget.Latest, true);
  const { namespaces, named } = packageBindings(sf, functions.package);
  const sites: { file: string; line: number; call: string }[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if ((ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && namespaces.has(callee.expression.text) && functions.symbols.includes(callee.name.text))
        || (ts.isIdentifier(callee) && functions.symbols.includes(named.get(callee.text) ?? ""))) {
        sites.push({ file: file.path, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, call: callExcerpt(node, sf) });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return sites;
}

function importsPackage(text: string, pkg: string): boolean {
  const spec = `${pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:/[^"'\`]*)?`;
  return new RegExp(`(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)["'\`]${spec}["'\`]`).test(text);
}

function traceScope(scope: Scope, packages: string[], instances: AdvisoryInstance[], symbolsFor: TriggerSpec | undefined, sources: readonly SourceFile[], advisory: string, direct: ReadonlySet<AdvisoryInstance>, functions?: AdvisoryFunctions): ScopeVerdict {
  const importing = sources.filter((f) => sourceScope(f.path) === scope && packages.some((p) => importsPackage(f.text, p)));
  const importers = importing.map((f) => f.path);
  const named = packages.join(", ");
  if (importing.length === 0) {
    if (scope === "production" && instances.every((i) => i.devOnly === true)) {
      return { state: "proven-out-of-scope", importers, reason: `The lockfile records every instance (${instances.map((i) => `${i.package}@${i.version}`).join(", ")}) as reachable only through devDependencies, and no production source imports ${named}.` };
    }
    const devNote = instances.some((i) => i.devOnly === "unknown") ? " The lockfile does not let Harvey prove dev-only status." : instances.every((i) => i.devOnly === true) ? " It is dev-only, so it runs inside dev tooling this pass does not trace." : " It is in the production dependency graph.";
    // GitLab #2870: main's wording unless a copy is provably the project's own declared dependency. Directness
    // belongs to one copy (lockfile + resolved version), never to a package name: a group gathers every copy.
    const declared = instances.filter((i) => direct.has(i));
    if (declared.length > 0) {
      const rest = instances.filter((i) => !direct.has(i));
      const label = (list: AdvisoryInstance[]): string => rest.length === 0 ? [...new Set(list.map((i) => i.package))].join(", ") : list.map((i) => `${i.package}@${i.version} [${i.source}]`).join(", ");
      const declaredNamed = label(declared);
      const declaredCount = rest.length === 0 ? new Set(declared.map((i) => i.package)).size : declared.length;
      const restNamed = label(rest);
      const restPackages = [...new Set(rest.map((i) => i.package))];
      return {
        state: "unresolved", importers,
        reason: `${declaredNamed} ${declaredCount === 1 ? "is" : "are"} declared directly in the project's own manifest, but no first-party ${scope} file imports ${declaredCount === 1 ? "it" : "them"}.${rest.length > 0 ? ` No first-party ${scope} file imports ${restNamed} either; ${rest.length === 1 ? "it is" : "they are"} present transitively.` : ""}${devNote} ${rest.length > 0 ? "Transitive presence and a declared dependency that is not imported are not exploitation." : "A declared dependency that is not imported is not exploitation."}`,
        missingEvidence: `where ${declaredNamed} is used outside the imports Harvey traces (a config file, a script, a dynamic require or a loader), and whether that use invokes the code ${advisory} affects${rest.length > 0 ? `; for ${restNamed}, which installed package depends on ${rest.length === 1 ? "it" : "them"} in the ${scope} path` : ""}`,
        test: `Search the project for uses of ${declared[0]!.package} that are not static imports, then add a ${scope === "production" ? "request-level test that drives that use" : `${scope} run that exercises that use`} with the advisory's trigger input, and re-run it after upgrading to the fixed boundary${rest.length > 0 ? `. For ${restNamed}, run \`pnpm why ${restPackages[0]}\` (or \`npm ls ${restPackages[0]}\`) to name the dependent` : ""}.`,
      };
    }
    return {
      state: "unresolved", importers,
      reason: `No first-party ${scope} file imports ${named}; it is present transitively.${devNote} Transitive presence is not exploitation.`,
      missingEvidence: `which installed package depends on ${named} in the ${scope} path, and whether that dependent invokes the code ${advisory} affects`,
      test: `Run \`pnpm why ${packages[0]}\` (or \`npm ls ${packages[0]}\`) to name the dependent, then add a ${scope === "production" ? "request-level test that drives the dependent's entry point your code calls" : `${scope} run that exercises the dependent`} with the advisory's trigger input, and re-run it after upgrading to the fixed boundary.`,
    };
  }
  if (!symbolsFor && functions) {
    const named = `${functions.package}.${functions.symbols.join("/")}`;
    const cited = functions.source === "osv-ecosystem-specific" ? `OSV record ${functions.citation}` : functions.citation;
    const calls = importing.flatMap((f) => namedCalls(f, functions));
    return {
      state: "unresolved", importers,
      reason: calls.length > 0
        ? `${calls.length} call(s) to ${named}, the function(s) ${advisory} names (${cited}): ${calls.slice(0, 3).map((c) => `${c.file}:${c.line} \`${c.call}\``).join(", ")}. Harvey records no trigger-argument model for this advisory, so whether request-derived input reaches the vulnerable argument is not traced.`
        : `${importers.length} ${scope} file(s) import ${functions.package} but none calls ${named}, the function(s) ${advisory} names (${cited}); re-exports or dynamic use are not excluded.`,
      missingEvidence: calls.length > 0
        ? `whether untrusted input reaches the argument of ${named} that ${advisory} exploits, at ${calls.slice(0, 3).map((c) => `${c.file}:${c.line}`).join(", ")}`
        : `whether ${importers.slice(0, 3).join(", ")} reach ${named} through a re-export, a wrapper or dynamic property access`,
      test: calls.length > 0
        ? `Add a test that drives ${calls[0]!.file} with the advisory's trigger input for ${named} and asserts the safe behaviour; re-run it on the fixed boundary.`
        : `Search the bundle for ${named} (or add a test that stubs ${functions.package} and asserts it is never called from ${importers[0]}); re-run on the fixed boundary.`,
    };
  }
  if (!symbolsFor) {
    return {
      state: "unresolved", importers,
      reason: `${importers.length} ${scope} file(s) import ${named}, but no vulnerable-symbol list is recorded for ${advisory}, so an import cannot be tied to the affected code.`,
      missingEvidence: `the vulnerable function(s) named by ${advisory} and whether ${importers.slice(0, 3).join(", ")} call them with untrusted input`,
      test: `From the advisory, name the vulnerable entry point; add a test that drives ${importers[0]} with the advisory's trigger input and asserts the safe behaviour, then confirm it passes on the fixed boundary.`,
    };
  }
  const calls = importing.flatMap((f) => vulnerableCalls(f, symbolsFor));
  const position = `argument ${symbolsFor.argument + 1}${symbolsFor.properties ? ` or its ${symbolsFor.properties.join("/")} field` : ""}`;
  // GitLab #1896: a group carries ONE reason, so the call that ranks first must not hide the others that
  // decide it. A site that passes the mitigating option sorts above a transformed or wrapper site, and a
  // mitigated site as the only one named told the client nothing about two unmitigated ones. Every other
  // site that is neither proven nor mitigated is named, bounded, with the count.
  const OTHER_SITES_SHOWN = 3;
  const siteNote = (c: CallSite): string => {
    const how = c.input === "transformed" ? `request-derived input that first passes through ${c.transformedBy}`
      : c.input === "parameter" ? `a value taken from ${c.enclosing ? `\`${c.enclosing}\`'s` : "its function's"} parameter`
      : `request-derived input; whether its options carry \`${symbolsFor.mitigation?.option ?? "the mitigating option"}\` is not visible`;
    return `${c.file}:${c.line} \`${c.call}\` (${how})`;
  };
  const withOthers = (verdict: ScopeVerdict, chosen: CallSite): ScopeVerdict => {
    const rest = calls.filter((c) => c !== chosen && c.mitigation !== "present" && (c.input === "request" || c.input === "transformed" || c.input === "parameter"));
    if (rest.length === 0) return verdict;
    const shown = rest.slice(0, OTHER_SITES_SHOWN).map(siteNote).join("; ");
    const more = rest.length > OTHER_SITES_SHOWN ? `; and ${rest.length - OTHER_SITES_SHOWN} more` : "";
    return {
      ...verdict,
      reason: `${verdict.reason} ${rest.length} other call(s) to the vulnerable entry point are also unresolved and not mitigated: ${shown}${more}.`,
      ...(verdict.missingEvidence ? { missingEvidence: `${verdict.missingEvidence}; and the same for the ${rest.length} other call(s) named in the reason` } : {}),
    };
  };
  const request = calls.find((c) => c.input === "request" && c.mitigation === "absent");
  if (request) {
    return { state: "proven-reachable", importers, reason: `${request.file}:${request.line} calls \`${request.call}\` with request-derived input in the trigger position (${position}) in the same function${symbolsFor.mitigation ? `, without the mitigating \`${symbolsFor.mitigation.option}\` option` : ""} — the vulnerable entry point for ${advisory} (${symbolsFor.trigger}).` };
  }
  const guarded = calls.find((c) => c.input === "request");
  if (guarded && symbolsFor.mitigation) {
    const option = symbolsFor.mitigation.option;
    return withOthers({
      state: "unresolved", importers,
      reason: guarded.mitigation === "present"
        ? `${guarded.file}:${guarded.line} calls \`${guarded.call}\` with request-derived input in the trigger position, but passes the \`${option}\` option, which is the advisory's mitigation; it is not proven reachable.`
        : `${guarded.file}:${guarded.line} calls \`${guarded.call}\` with request-derived input in the trigger position; whether its options carry \`${option}\` is not visible at the call.`,
      missingEvidence: guarded.mitigation === "present"
        ? `whether the \`${option}\` list at ${guarded.file}:${guarded.line} excludes \`none\` and every algorithm the key type does not use`
        : `the contents of the options object passed at ${guarded.file}:${guarded.line} and whether it sets \`${option}\``,
      test: `Add a test that drives ${guarded.file} with ${symbolsFor.trigger} and asserts it is rejected; re-run on the fixed boundary.`,
    }, guarded);
  }
  const transformed = calls.find((c) => c.input === "transformed");
  if (transformed) {
    const step = transformed.transformedBy;
    return withOthers({
      state: "unresolved", importers,
      reason: symbolsFor.leading
        ? `${transformed.file}:${transformed.line} calls \`${transformed.call}\` with request-derived input in the trigger position that first passes through ${step}, a transformation Harvey does not model and which can remove the very prefix ${advisory} needs; it is not proven reachable.`
        : `${transformed.file}:${transformed.line} calls \`${transformed.call}\` with request-derived input in the trigger position that first passes through ${step}, which ends the proof: only a literal-prefix strip such as \`.replace("Bearer ", "")\` is treated as leaving the token intact for ${advisory}, and Harvey does not model what ${step} returns; it is not proven reachable.`,
      missingEvidence: `whether the value ${step} returns at ${transformed.file}:${transformed.line} can still carry ${symbolsFor.trigger}`,
      test: `Add a test that drives ${transformed.file} with ${symbolsFor.trigger} and asserts the request is safe after the ${step} step; re-run on the fixed boundary.`,
    }, transformed);
  }
  const wrapper = calls.find((c) => c.input === "parameter");
  if (wrapper) {
    return withOthers({
      state: "unresolved", importers,
      reason: `${wrapper.file}:${wrapper.line} calls \`${wrapper.call}\` with a value taken from ${wrapper.enclosing ? `\`${wrapper.enclosing}\`'s` : "its function's"} parameter — a wrapper; whether any caller passes untrusted input is not traced.`,
      missingEvidence: `the callers of ${wrapper.enclosing ? `\`${wrapper.enclosing}\`` : "the wrapper"} in ${wrapper.file} and whether any passes request-derived input`,
      test: `Add a test that calls each caller of ${wrapper.enclosing ?? "the wrapper"} with ${symbolsFor.trigger} and asserts the request stays safe; re-run on the fixed boundary.`,
    }, wrapper);
  }
  return {
    state: "unresolved", importers,
    reason: calls.length > 0
      ? `${calls.length} call(s) to the vulnerable entry point found (${calls.slice(0, 2).map((c) => `${c.file}:${c.line}${c.note ? ` — ${c.note}` : ""}`).join(", ")}), none with request-derived input traced into the trigger position (${position}) in its own function.`
      : `${importers.length} ${scope} file(s) import ${named} but none calls ${symbolsFor.symbols.join("/")} directly; re-exports or dynamic use are not excluded.`,
    missingEvidence: `a data-flow path from untrusted input into ${position} of ${symbolsFor.package}.${symbolsFor.symbols.join("/")} in ${importers.slice(0, 3).join(", ")}`,
    test: `Add a test that drives ${importers[0]} with ${symbolsFor.trigger}; re-run on the fixed boundary.`,
  };
}

// --- assembly ------------------------------------------------------------------------------------

// GitLab #1449: a group's named-function data, curated advisory text first, then whatever the OSV
// record itself carried on the group's rows (Finding.vulnerableFunctions) for one of its packages.
function advisoryFunctions(advisories: string[], packages: string[], members: readonly Finding[]): AdvisoryFunctions | undefined {
  const curated = ADVISORY_FUNCTIONS.find((entry) => entry.ids.some((id) => advisories.includes(id)) && packages.includes(entry.package));
  if (curated) return { source: "harvey-curated-advisory-functions", package: curated.package, symbols: curated.symbols, citation: curated.citation };
  for (const member of members) {
    const recorded = (member.vulnerableFunctions ?? []).filter((entry) => advisories.includes(entry.advisory));
    if (member.dependency && recorded.length) {
      return { source: "osv-ecosystem-specific", package: member.dependency, symbols: [...new Set(recorded.flatMap((entry) => entry.module === member.dependency ? entry.symbols : entry.symbols.map((symbol) => `${entry.module}.${symbol}`)))], citation: recorded[0]!.advisory };
    }
  }
  return undefined;
}

const isQueueRow = (f: Finding): boolean => f.category === "Dependency CVE" && f.taxonomy === "Known-vulnerable dependency" && !!f.dependency;

// GitLab #2870: which COPIES (one lockfile, one resolved version) the project's own manifest provably declares
// directly. The rule is main's "present transitively" wording unless a copy is provably simple: the manifest beside
// the lockfile lists the name under a section with a plain registry range (no npm: alias, git, file, link,
// workspace or URL specifier), and the lockfile's root entry for that name is a real install of that name at the
// copy's version. GitLab #2892 adds two proofs: a yarn classic or berry lockfile that resolves the manifest's own
// descriptor to the copy's version, and an npm lockfile whose root entry and installed copy both record the manifest's
// tarball URL. Anything else (no manifest, another lockfile format, an aliased or linked entry, a git, file or
// workspace specifier, another version, a workspace member's manifest) is not direct.
const DIRECT_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;
type PnpmImporter = Record<string, Record<string, { version?: string } | string> | undefined>;
type NpmRoot = Record<string, { version?: string; name?: string; link?: boolean; resolved?: string } | undefined>;
// A plain registry range or tag: no scheme, path or alias marker.
const plainSpecifier = (specifier: unknown): boolean => typeof specifier === "string" && /^[\s0-9A-Za-z.*^~<>=|,+-]*$/.test(specifier);

// A tarball URL specifier. Only an npm lockfile that records this exact URL as the copy's `resolved` proves it.
const tarballSpecifier = (specifier: unknown): boolean => typeof specifier === "string" && /^https?:\/\/\S+$/.test(specifier);

// GitLab #2892: a yarn lockfile read once into descriptor -> the version its single entry resolves to, with `null` for a
// descriptor that is ambiguous (listed twice, on one entry or on two). One linear pass over the lines for both revisions,
// and it ACCEPTS a lockfile shape instead of skipping what it does not know: every line of the file must be one of the
// plain forms Yarn itself writes, because a version line read from a place Yarn would not read it (inside a multi-line
// value, a block scalar, beside a second spelling of `version`) would prove a copy direct that Yarn resolves elsewhere.
// A line outside the whitelist, a duplicated field, a second `version`, a top-level line that is not a key line, a tab, a
// control character or a BOM past the start gives NO lookup at all, which is main's wording for every package: a line
// this pass does not recognise could also make Yarn refuse the file or swallow the entries after it, so marking only the
// one entry would be unsound. The scan context puts no size limit on an admitted file, so the bound below is this pass's own
// (MEASURED: a 2 MB lockfile parses in tens of milliseconds, so 8 MB leaves a wide margin and no real lockfile comes near it).
const YARN_LOCK_MAX_BYTES = 8 * 1024 * 1024;
const YARN_VERSION = /^[0-9A-Za-z.+-]+$/;
const YARN_FIELD = /^[A-Za-z]+$/;
const YARN_PLAIN_START = /^[^\s"'#&*|>{}[\]!%@`?,-]/;
const YARN_PLAIN_BAD = /[#"']|: |:$/;
const YARN_PLAIN_KEY = /^[^\s"'#&*|>{}[\]!%@`?,:-][^\s"'#:]*$/;
const YARN_FIELDS = {
  classic: { scalars: new Set(["version", "uid", "resolved", "integrity"]), maps: new Set(["dependencies", "optionalDependencies"]), meta: new Set<string>() },
  berry: { scalars: new Set(["version", "resolution", "checksum", "languageName", "linkType", "conditions"]), maps: new Set(["dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "dependenciesMeta", "bin"]), meta: new Set(["peerDependenciesMeta", "dependenciesMeta"]) },
  metadata: { scalars: new Set(["version", "cacheKey", "checksumBehavior"]), maps: new Set<string>(), meta: new Set<string>() },
};

// One closed one-line scalar: double-quoted with no escape and no inner quote, or plain with no `#`, quote, `: ` or leading indicator.
function yarnScalar(value: string): string | undefined {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    const inner = value.slice(1, -1);
    return inner.includes('"') || inner.includes("\\") ? undefined : inner;
  }
  return YARN_PLAIN_START.test(value) && !YARN_PLAIN_BAD.test(value) ? value : undefined;
}

// `key<sep>value` as Yarn writes a row: a plain or simply double-quoted key, then `: value` (berry; the value may be empty
// for a map header) or one space and a value (classic).
function yarnRow(text: string, berry: boolean): { key: string; quotedKey: boolean; value: string | undefined } | undefined {
  let key: string;
  let after: string;
  const quotedKey = text.startsWith('"');
  if (quotedKey) {
    const close = text.indexOf('"', 1);
    if (close < 0) return undefined;
    key = text.slice(1, close);
    if (key.includes("\\")) return undefined;
    after = text.slice(close + 1);
  } else {
    const end = text.indexOf(berry ? ":" : " ");
    if (end < 0) return undefined;
    key = text.slice(0, end);
    if (!YARN_PLAIN_KEY.test(key)) return undefined;
    after = text.slice(end);
  }
  if (berry) {
    if (!after.startsWith(":")) return undefined;
    const rest = after.slice(1);
    if (rest === "") return { key, quotedKey, value: undefined };
    const value = rest.startsWith(" ") ? yarnScalar(rest.slice(1)) : undefined;
    return value === undefined ? undefined : { key, quotedKey, value };
  }
  const value = after.startsWith(" ") ? yarnScalar(after.slice(1)) : undefined;
  return value === undefined ? undefined : { key, quotedKey, value };
}

// A line of plain printable text only: no tab or other control character, no BOM, no trailing blank.
function yarnPlainLine(line: string): boolean {
  for (let at = 0; at < line.length; at += 1) {
    const code = line.charCodeAt(at);
    if (code < 0x20 || code === 0x7f || code === 0xfeff) return false;
  }
  return line === line.trimEnd();
}

// The descriptors of a key line, an empty list for berry's `__metadata:`, or undefined when it is not a key line Yarn writes.
function yarnKeyLine(line: string, berry: boolean): string[] | undefined {
  if (!line.endsWith(":") || line.length < 3) return undefined;
  const body = line.slice(0, -1);
  let pieces: string[];
  if (berry) {
    if (body === "__metadata") return [];
    if (!body.startsWith('"') || !body.endsWith('"') || body.length < 3) return undefined;
    const inner = body.slice(1, -1);
    if (inner.includes('"') || inner.includes("\\")) return undefined;
    pieces = inner.split(", ");
  } else {
    pieces = body.split(", ").map((piece) => (piece.length >= 2 && piece.startsWith('"') && piece.endsWith('"') ? piece.slice(1, -1) : piece));
    if (pieces.some((piece) => piece.includes('"') || piece.includes("\\") || piece.includes(":") || piece.includes(" "))) return undefined;
  }
  return pieces.every((piece) => piece.indexOf("@", 1) > 0 && piece === piece.trim() && !piece.includes(",")) ? pieces : undefined;
}

function yarnLookup(source: string): { npmPrefix: string; versions: Map<string, string | null> } | undefined {
  if (source.length > YARN_LOCK_MAX_BYTES) return undefined;
  const text = source.startsWith("﻿") ? source.slice(1) : source;
  const lines = text.split(/\r?\n/);
  if (lines[lines.length - 1] === "") lines.pop();
  const classic = lines.includes("# yarn lockfile v1");
  const berry = lines.includes("__metadata:");
  if (classic === berry) return undefined;
  const lookup = new Map<string, string | null>();
  let descriptors: string[] | undefined;
  let kind: "metadata" | "classic" | "berry" = classic ? "classic" : "berry";
  let seen = new Set<string>();
  let version: string | undefined;
  let map: string | undefined;
  let deepOpen = false;
  let metadataSeen = false;
  const flush = (): void => {
    if (descriptors && version !== undefined) for (const descriptor of descriptors) lookup.set(descriptor, lookup.has(descriptor) ? null : version);
    descriptors = undefined; version = undefined; seen = new Set(); map = undefined; deepOpen = false;
  };
  for (const line of lines) {
    if (!yarnPlainLine(line)) return undefined;
    if (line === "") continue;
    const indent = line.length - line.trimStart().length;
    if (line.charAt(indent) === "#") continue;
    if (indent === 0) {
      flush();
      const keys = yarnKeyLine(line, berry);
      if (!keys) return undefined;
      if (keys.length === 0) {
        if (metadataSeen) return undefined;
        metadataSeen = true;
        kind = "metadata";
      } else kind = classic ? "classic" : "berry";
      descriptors = keys;
      continue;
    }
    if (descriptors === undefined) return undefined;
    const allowed = YARN_FIELDS[kind];
    if (indent === 2) {
      map = undefined; deepOpen = false;
      if (classic && line.endsWith(":") && !line.slice(2).includes(" ")) {
        const field = line.slice(2, -1);
        if (!allowed.maps.has(field) || seen.has(field)) return undefined;
        seen.add(field); map = field;
        continue;
      }
      const row = yarnRow(line.slice(2), berry);
      if (!row || row.quotedKey || !YARN_FIELD.test(row.key) || seen.has(row.key)) return undefined;
      seen.add(row.key);
      if (row.value === undefined) {
        if (!allowed.maps.has(row.key)) return undefined;
        map = row.key;
        continue;
      }
      if (!allowed.scalars.has(row.key)) return undefined;
      if (row.key === "version") {
        // Classic writes the version double-quoted; berry writes it plain or double-quoted.
        if (classic && !line.startsWith('  version "')) return undefined;
        if (!YARN_VERSION.test(row.value)) return undefined;
        version = row.value;
      }
      continue;
    }
    // A deeper row belongs to the map field above it and is a plain `key: value` row, or in the Meta maps one more level.
    if (map === undefined || (indent !== 4 && indent !== 6)) return undefined;
    if (indent === 6 && !deepOpen) return undefined;
    const row = yarnRow(line.slice(indent), berry);
    if (!row) return undefined;
    if (indent === 4) deepOpen = false;
    if (row.value === undefined) {
      if (indent !== 4 || !allowed.meta.has(map)) return undefined;
      deepOpen = true;
    }
  }
  flush();
  return { npmPrefix: classic ? "" : "npm:", versions: lookup };
}

// `location` is the finding's own, which says whether the row is the project's own declaration or a chain beneath it.
function directnessOf(read: (path: string) => string | undefined): (instance: AdvisoryInstance, location: string) => boolean {
  const cache = new Map<string, unknown>();
  const once = (path: string, how: (text: string) => unknown): unknown => {
    if (!cache.has(path)) {
      let value: unknown;
      try { const text = read(path); value = text === undefined ? undefined : how(text); } catch { value = undefined; }
      cache.set(path, value);
    }
    return cache.get(path);
  };
  const json = (path: string): unknown => {
    if (!cache.has(path)) {
      let value: unknown;
      try { const text = read(path); value = text === undefined ? undefined : JSON.parse(text); } catch { value = undefined; }
      cache.set(path, value);
    }
    return cache.get(path);
  };
  return (instance, location) => {
    const slash = instance.source.lastIndexOf("/");
    const dir = slash < 0 ? "" : instance.source.slice(0, slash + 1);
    const file = instance.source.slice(slash + 1);
    const manifest = json(`${dir}package.json`) as Record<string, unknown> | undefined;
    const specifiers = DIRECT_SECTIONS.flatMap((section) => {
      const names = manifest?.[section];
      return typeof names === "object" && names !== null && Object.prototype.hasOwnProperty.call(names, instance.package) ? [(names as Record<string, unknown>)[instance.package]] : [];
    });
    // A URL specifier is provable only in an npm lockfile (below), and only when every declaration spells the same URL.
    const tarball = file === "package-lock.json" && specifiers.length > 0 && specifiers.every((specifier) => tarballSpecifier(specifier) && specifier === specifiers[0]);
    if (specifiers.length === 0 || !(tarball || specifiers.every(plainSpecifier))) return false;
    if (file === "package.json") {
      // Manifest-sourced rows come from three producers: the curated table and the OSV declared-range query, which
      // both locate the row `<manifest> (<name>)` for the project's own declaration, and the OSV transitive query,
      // which locates it `<manifest> (<declared> > <child>)`: a copy beneath a declared package, never the project's own.
      // Only the exact own-declaration shape counts; an alias key, a chain or any other shape is main's wording.
      if (location !== `${instance.source} (${instance.package})`) return false;
      return instance.version === "unknown" || specifiers.some((specifier) => typeof specifier === "string" && specifier.trim().replace(/^[=v]+/, "") === instance.version);
    }
    if (file === "package-lock.json" || file === "npm-shrinkwrap.json") {
      const packages = (json(instance.source) as { packages?: NpmRoot } | undefined)?.packages;
      const entry = packages?.[`node_modules/${instance.package}`];
      if (!entry || entry.link || (entry.name !== undefined && entry.name !== instance.package) || entry.version !== instance.version) return false;
      if (!tarball) return true;
      // A URL specifier: the lockfile's root entry records the same URL and the copy was fetched from it.
      const root = packages?.[""] as Record<string, Record<string, unknown> | undefined> | undefined;
      return entry.resolved === specifiers[0] && DIRECT_SECTIONS.some((section) => root?.[section]?.[instance.package] === specifiers[0]);
    }
    if (file === "yarn.lock") {
      const lookup = once(instance.source, yarnLookup) as ReturnType<typeof yarnLookup>;
      if (!lookup) return false;
      return specifiers.some((specifier) => lookup.versions.get(`${instance.package}@${lookup.npmPrefix}${specifier as string}`) === instance.version);
    }
    if (file === "pnpm-lock.yaml") {
      const importer = once(instance.source, (text) => (parseYaml(pnpmLockfileDocuments(text).project) as { importers?: Record<string, PnpmImporter | undefined> }).importers?.["."]) as PnpmImporter | undefined;
      for (const section of DIRECT_SECTIONS) {
        const dep = importer?.[section]?.[instance.package];
        const version = typeof dep === "string" ? dep : dep?.version;
        if (version) return stripPeers(version) === instance.version;
      }
    }
    return false;
  };
}

export function buildDependencyReviewQueue(findings: readonly Finding[], sources: readonly SourceFile[], readLockfile: (path: string) => string | undefined): AdvisoryGroup[] {
  const rows = findings.filter(isQueueRow);
  const devCache = new Map<string, { devOnly: Set<string>; unproven: Set<string> } | undefined>();
  const isDirect = directnessOf(readLockfile);
  const devOnly = (source: string, identity: string): boolean | "unknown" => {
    if (!devCache.has(source)) {
      const text = readLockfile(source);
      try {
        const proven = text === undefined ? undefined : devOnlyIdentities(source, text);
        // GitLab#3367: pnpm's own packages are in no importer's graph, so not being dev-only there proves nothing of them.
        devCache.set(source, proven && { devOnly: proven, unproven: source.endsWith("pnpm-lock.yaml") ? pnpmOwnPackages(text!) : new Set() });
      } catch { devCache.set(source, undefined); }
    }
    const proof = devCache.get(source);
    return proof === undefined || proof.unproven.has(identity) ? "unknown" : proof.devOnly.has(identity);
  };

  // Union every row whose advisory ids overlap: one advisory against several packages, or one
  // package seen under a GHSA id and its CVE alias, is ONE group with every instance kept.
  const parent = rows.map((_, i) => i);
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i]!)));
  const owner = new Map<string, number>();
  rows.forEach((row, i) => {
    for (const id of advisoryIds(row)) {
      const seen = owner.get(id);
      if (seen === undefined) owner.set(id, i);
      else parent[find(i)] = find(seen);
    }
  });
  const byRoot = new Map<number, Finding[]>();
  rows.forEach((row, i) => byRoot.set(find(i), [...(byRoot.get(find(i)) ?? []), row]));

  return [...byRoot.values()].map((members) => {
    const advisories = [...new Set(members.flatMap(advisoryIds))].sort();
    const instances = members.map((f): AdvisoryInstance => {
      const version = instanceVersion(f);
      const source = instanceSource(f);
      const boundaries = fixedBoundaries(f);
      return {
        findingId: f.id, package: f.dependency!, version, source,
        advisoryDatabase: advisoryDatabase(f), fixedBoundaries: boundaries,
        fixCompatibility: fixCompatibility(version, boundaries),
        remediation: f.fix,
        devOnly: devOnly(source, `${f.dependency}@${version}`),
      };
    });
    const key = advisories.find((id) => id.startsWith("GHSA-")) ?? advisories[0]!;
    const packages = [...new Set(instances.map((i) => i.package))];
    const symbolsFor = TRIGGER_SPECS.find((s) => s.ids.some((id) => advisories.includes(id)) && packages.includes(s.package));
    const functions = symbolsFor ? undefined : advisoryFunctions(advisories, packages, members);
    const direct = new Set(instances.filter((instance, at) => isDirect(instance, members[at]!.location)));
    const scopes = Object.fromEntries(SCOPES.map((scope) => [scope, traceScope(scope, packages, instances, symbolsFor, sources, key, direct, functions)])) as Record<Scope, ScopeVerdict>;
    return { key, advisories, instances, scopes, ...(symbolsFor ? { trigger: symbolsFor } : {}), ...(functions ? { functions } : {}) };
  }).sort((a, b) => a.key.localeCompare(b.key));
}

const STATE_ORDER: Record<ScopeState, number> = { "proven-reachable": 0, unresolved: 1, "proven-out-of-scope": 2 };

/** refs #1412: the queue as structured data, carried on DEP-REVIEW-00 into findings JSON and SARIF. */
const functionSource = (g: AdvisoryGroup): FunctionDataSource | undefined => g.trigger ? "harvey-curated-trigger-specs" : g.functions?.source;

function reviewQueueExport(groups: readonly AdvisoryGroup[]): DependencyReviewQueueEvidence {
  const bySource = Object.fromEntries(FUNCTION_DATA_SOURCES.map((source) => [source, groups.filter((g) => functionSource(g) === source).length])) as Record<FunctionDataSource, number>;
  return {
    schemaVersion: 1,
    functionDataCoverage: { advisoryGroupsWithFunctionData: groups.filter((g) => functionSource(g)).length, advisoryGroups: groups.length, bySource },
    groups: groups.map((g) => ({
      id: g.key,
      aliases: g.advisories,
      packages: [...new Set(g.instances.map((i) => i.package))],
      instances: g.instances.map((i) => ({ findingId: i.findingId, package: i.package, version: i.version, source: i.source, devOnly: i.devOnly })),
      functionData: g.trigger ? { source: "harvey-curated-trigger-specs" as const, symbols: g.trigger.symbols.map((symbol) => `${g.trigger!.package}.${symbol}`), trigger: g.trigger.trigger }
        : g.functions ? { source: g.functions.source, symbols: g.functions.symbols.map((symbol) => `${g.functions!.package}.${symbol}`), citation: g.functions.citation }
        : { source: "none" as const },
      scopes: Object.fromEntries(SCOPES.map((scope) => {
        const v = g.scopes[scope];
        return [scope, { state: v.state, reason: v.reason, importers: v.importers, ...(v.missingEvidence ? { missingEvidence: v.missingEvidence } : {}), ...(v.test ? { test: v.test } : {}) }];
      })) as DependencyReviewQueueEvidence["groups"][number]["scopes"],
    })),
  };
}

// GitLab #1799: `sources` are the shared context's product sources, read once when the context was built; this
// pass reads no source file itself (before, it walked scanDir a second time, and one unreadable file threw out of
// the whole normalization phase). `readLockfile` is the only target read left and the caller guards it.
export function dependencyReviewQueueFinding(findings: readonly Finding[], sources: readonly SourceFile[], readLockfile: (path: string) => string | undefined): Finding | undefined {
  // No advisory row means no queue (GitLab #1762: a CVE-free scan must not pay for the tree).
  if (!findings.some(isQueueRow)) return undefined;
  const groups = buildDependencyReviewQueue(findings, sources, readLockfile);
  if (groups.length === 0) return undefined;
  const count = (scope: Scope, state: ScopeState) => groups.filter((g) => g.scopes[scope].state === state).length;
  const tally = SCOPES.map((scope) => `${scope}: ${count(scope, "proven-reachable")} proven reachable, ${count(scope, "proven-out-of-scope")} proven out of scope, ${count(scope, "unresolved")} unresolved`).join("; ");
  const instances = groups.reduce((n, g) => n + g.instances.length, 0);
  const ordered = [...groups].sort((a, b) => STATE_ORDER[a.scopes.production.state] - STATE_ORDER[b.scopes.production.state] || a.key.localeCompare(b.key));
  const instanceText = (g: AdvisoryGroup) => g.instances.map((i) => `${i.package}@${i.version} [${i.source}]`).join(" + ");
  // Reachable and unresolved groups carry their full queue entry; a proven-out-of-scope group is
  // named with its instances (its proof is the same sentence each time). Each instance's advisory
  // database, links and remediation stay on its own CVE row.
  const line = (g: AdvisoryGroup): string => {
    const p = g.scopes.production;
    const others = (["build", "test"] as const).map((s) => `${s} ${g.scopes[s].state}`).join(", ");
    const inst = g.instances.map((i) => `${i.package}@${i.version} [${i.source}; ${i.devOnly === true ? "dev-only" : i.devOnly === false ? "production graph" : "dev status unproven"}; advisory from ${i.advisoryDatabase.startsWith("OSV") ? "OSV" : "Harvey curated table"}; ${i.fixCompatibility}]`).join(" + ");
    return `${g.advisories.join(" = ")} — ${inst}. PRODUCTION ${p.state}: ${p.reason}${p.missingEvidence ? ` MISSING: ${p.missingEvidence}. TEST: ${p.test}` : ""} (${others})`;
  };
  const outOfScope = ordered.filter((g) => g.scopes.production.state === "proven-out-of-scope");
  const queued = ordered.filter((g) => g.scopes.production.state !== "proven-out-of-scope");
  const outText = outOfScope.length > 0 ? ` | PROVEN OUT OF PRODUCTION SCOPE (lockfile dev-only, no production importer; build/test still unresolved): ${outOfScope.map((g) => `${g.key} — ${instanceText(g)}`).join("; ")}` : "";
  const unresolved = count("production", "unresolved");
  const queue = reviewQueueExport(groups);
  const coverage = queue.functionDataCoverage;
  return {
    id: "DEP-REVIEW-00",
    title: `Dependency advisory review queue: ${unresolved} of ${groups.length} advisory group(s) unresolved in production`,
    severity: "Info",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — reachability review coverage",
    // Every advisory instance stays its own CVE row; the queue states how far reachability could be proven, which is what the method establishes (GitLab#3043).
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: `${instances} advisory/package instance(s) in ${groups.length} advisory group(s), every instance kept. ${tally}. Vulnerable-function data recorded for ${coverage.advisoryGroupsWithFunctionData} of ${coverage.advisoryGroups} advisory group(s) (Harvey's curated trigger specs: ${coverage.bySource["harvey-curated-trigger-specs"]}; functions named by the advisory's own text: ${coverage.bySource["harvey-curated-advisory-functions"]}; OSV record function data: ${coverage.bySource["osv-ecosystem-specific"]}); only the trigger-spec groups can be proven reachable, a named function narrows an import to its call sites, and every other group stays unresolved or out of scope by construction. ${queued.map(line).join(" | ")}${outText}`,
    dependencyReviewQueue: queue,
    impact: "Unresolved rows are not cleared and not confirmed: a version match plus transitive presence is not exploitation, and an import is not a call. Proven-reachable requires a recorded vulnerable entry point called with request-derived input in the advisory's trigger argument and without its mitigating option; proven-out-of-scope (production only) requires the lockfile to record every instance as dev-only.",
    fix: "Work the queue in order: for each unresolved group, gather the named missing evidence and add the named test, then upgrade to the fixed boundary and re-run it.",
    value: 2,
    ease: 3,
    safety: 5,
  };
}
