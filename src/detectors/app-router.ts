// M9 — Next.js App Router boundary & rendering. Static AST checks over
// TypeScript/TSX source for the App-Router-specific security/perf surface
// generic tools miss (briefs/scan-extras.txt, M9 section). Shapes results as
// Finding[] (src/findings.ts) for §3 (security) / §3b (performance).
//
// Method: TypeScript compiler API (already a devDependency; no ts-morph in
// this repo). Cross-file resolution (server→client leak, server-only graph)
// follows relative imports, tsconfig/jsconfig `paths` aliases
// (`@/components/...`, per-config-scoped since #1353), and workspace package
// specifiers (`@acme/utils` → `packages/utils/src/index.ts`, #1353), falling
// back to the create-next-app `@/*`→root default when no config is present
// (#380). See docs/m9-app-router.md for full per-check limitations.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { workspacePackages } from "../workspaces.js";
import type { PathScopeContext, PathScopedClass } from "../scan/path-scope.js";
import {
  FRAMEWORK_LABELS,
  isViteTooling,
  ORM_LABELS,
  rawSqlDriver,
  recogniseDataLayer,
  type TargetFramework,
  type TargetOrm,
  type WorkspaceFramework,
} from "../scan/framework-detect.js";
import type { BoundaryAdapter, M9Check, SafeAction, SafeActionSetAside, ServerMutation } from "./boundary-model.js";
import { notAssessedCheckNote } from "./boundary-model.js";
import { returnedRawRow, returnExpressions } from "./boundary-leak.js";
import { callChainNames, leadingDirective, loc, parse, type NextId, type SourceInput } from "./common.js";
import { ownLiterals, redactedSourceText } from "../scan/evidence-label.js";
import {
  AUTH_PATTERN,
  bindingNames,
  collectDbBoundNames,
  collectDerivedClientNames,
  collectParamRootNames,
  collectServiceClientNames,
  collectSessionBoundNames,
  hasOwnershipComparison,
  INSERT_OWNER_COLUMN,
  isServiceRooted,
  OWNERSHIP_COLUMN,
  rootIdentifier,
} from "./owner-id.js";
import { remixAdapter } from "./remix-adapter.js";
import { tanstackAdapter } from "./tanstack-adapter.js";
import { NON_PRODUCT, SOURCE_FILE } from "./load-sources.js";
import { UnverifiedSessionReads } from "./unverified-session.js";
import { isReactCache } from "../scan/mw-sole-authz.js";

export type { SourceInput } from "./common.js";
// `validator(`/`.validator(`/`.inputValidator(` recognises chain-level input validation: TanStack
// Start's `createServerFn().validator(schema)` (#918) and the remix-validated-form / `@rvf` /
// `@carbon/form` idiom `validator(schema).validate(await request.formData())` (#964) — a BARE
// `validator(` call plus a `.validate(` invocation, neither of which the old dotted-only regex
// matched, so fully-validated RR7/Remix route actions (e.g. carbon's OAuth token endpoint) false-
// fired High. `\b(?:input)?validator\(` covers the bare and dotted forms; `.validate(` covers the
// schema `.validate(...)` call (yup/joi/@rvf). A real validation signal in any framework, additive
// and FP-safe for Next.
const VALIDATION_PATTERN = /\.safeParse\(|(?<!JSON)\.parse\(|\b(?:input)?validator\(|\.validate\(|\bzod\b|valibot|\byup\.|\bajv\b/i;
const MUTATION_PATTERN = /\.(insert|update|upsert|delete|rpc)\s*\(/;
const SECRET_ENV_PATTERN = /process\.env\.(?!NEXT_PUBLIC_)[A-Z0-9_]*(SERVICE_ROLE|SECRET|PRIVATE_KEY|API_KEY|TOKEN)[A-Z0-9_]*/;
const DYNAMIC_API_PATTERN = /^(headers|cookies|noStore|unstable_noStore)$/;
const CACHE_SIGNAL_PATTERN = /unstable_cache|["']use cache["']|\brevalidate\s*[:=]/;
// A page under one of these route segments is auth/token-gated by construction (login, invite
// accept, password reset, OAuth callback, …) — always per-request, never a static/ISR candidate,
// so "no cache config" there is expected, not a smell (extends the #181 tightening).
const AUTH_OR_TOKEN_ROUTE_SEGMENT = /(^|\/)(login|signin|sign-in|signup|sign-up|register|reset-password|forgot-password|verify|invite|magic-link|callback|auth)(\/|$|\.)/i;

// App Router convention directory ("app/"); Pages Router ("pages/", excluding pages/api which
// coexists with App Router in hybrid apps). A project with ANY app/ file is treated as (at
// least partially) App Router — only a project with pages/ and NO app/ at all is Pages-only.
const APP_DIR_PATTERN = /(^|\/)app\//;
const PAGES_DIR_PATTERN = /(^|\/)pages\/(?!api\/)/;

// True when the source set has no `app/` directory but does have a `pages/` one — a Pages
// Router project, where App-Router-only checks (server-only guard, RSC leak, App Router
// rendering/caching primitives) don't apply and are guaranteed false positives if run anyway
// (#231: `server-only` fired on boxyhq/saas-starter-kit, a pure Pages Router app, where
// non-NEXT_PUBLIC_ env vars are already stripped from the client bundle by Next's build —
// the guard is moot there, not missing).
export function isPagesRouterOnly(files: SourceInput[]): boolean {
  return !files.some((f) => APP_DIR_PATTERN.test(f.path)) && files.some((f) => PAGES_DIR_PATTERN.test(f.path));
}

function isAppRouterClientSource(sf: ts.SourceFile): boolean {
  return leadingDirective(sf) === "use client";
}

function isAppRouterPageLayoutPath(path: string): boolean {
  return /\/(page|layout)\.[cm]?[jt]sx?$/.test(path);
}

function appRouterProductFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => SOURCE_FILE.test(file.path) && !NON_PRODUCT.test(file.path));
}

function nextAppRouterApplicable(_files: readonly SourceInput[], context: Readonly<PathScopeContext>): boolean {
  return context.framework === undefined || context.framework === "next" || context.framework === "other";
}

// #1238: a whole row does not have to arrive through a Supabase/Drizzle `.from().select()` chain.
// An app on Prisma, or on a hand-rolled repository module, binds it from a MODEL READ —
// `await db.getUser(id)`, `await prisma.user.findUnique(…)` — and the server→client leak check was
// blind to every one of them, which is how the OWASP React fixture (P-OWASP-REACT-RSC-BOUNDARY)
// reported zero. Bounded on BOTH halves so this stays "a row read" rather than "any awaited call":
// the receiver's root must be a database handle by name, and the method a row-returning verb.
const DB_HANDLE = /^(db|prisma|orm|knex|sql|database)$|(Repo|Repository|Dao)$/;
const ROW_READ_VERB = /^(get|find|fetch|load|select|query|read)([A-Z]|$)/;

function isRowReadCall(node: ts.Expression): boolean {
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return false;
  if (!ROW_READ_VERB.test(node.expression.name.text)) return false;
  const recv = node.expression.expression;
  // `db.getUser(…)` and Prisma's `prisma.user.findUnique(…)` — one level of model in between.
  const root = ts.isIdentifier(recv) ? recv : ts.isPropertyAccessExpression(recv) && ts.isIdentifier(recv.expression) ? recv.expression : undefined;
  return root !== undefined && DB_HANDLE.test(root.text);
}

function isDbQueryChain(node: ts.Expression): boolean {
  const names = callChainNames(node);
  return (names.includes("from") && names.includes("select")) || isRowReadCall(node);
}

function isDbMutationChain(text: string): boolean {
  return MUTATION_PATTERN.test(text);
}

// GitLab #2356: Prisma's other write verbs (and its raw-execute calls) are as much a data write as
// `update`, but `create` is also `Object.create(…)` and `stripe.customers.create(…)`,
// so unlike MUTATION_PATTERN they count only on a database receiver
// (`isDbReceiver`): the AST decides, not the action's text. `$queryRaw` is left out, as it is a read
// as often as a write, and the tagged-template spelling (a `$executeRaw` template literal) is not a call this pass sees.
const DB_WRITE_VERB = /^(?:create|createMany|createManyAndReturn|updateMany|updateManyAndReturn|deleteMany|\$executeRaw|\$executeRawUnsafe)$/;

// Whether the action makes a DB_WRITE_VERB call on a database receiver. Defined below with writeSites.
function hasDbVerbWrite(fn: ts.Node): boolean {
  return writeSites(fn).some((w) => ts.isPropertyAccessExpression(w.expression) && DB_WRITE_VERB.test(w.expression.name.text));
}

// #1681: MUTATION_PATTERN is name-only, so ANY receiver with a `.delete()` satisfies it — Headers,
// Map, Set, URLSearchParams, FormData, localStorage. MEASURED 2026-07-31 on carbon @92e19c04:
// `apps/mes/app/routes/x+/proxy.$.tsx` is a pure request proxy with no database write anywhere in
// the file, and it was reported `M1 — route action missing authorization check` because
// `headers.delete("host")` read as a data mutation.
//
// The narrowing is a SUBTRACTION, not a replacement: the text regex stays the primary gate and an
// action is spared only when the AST can see EVERY mutation-named call in it landing on a built-in
// collection. #1681's criterion names `.set()` alongside `.delete()`; `set` is not in
// MUTATION_PATTERN today, so it is already outside the gate and the exclusion for it has a
// population of zero. `onlyBuiltinCollectionMutations` reads the same MUTATION_PATTERN rather than
// its own list, so adding `set` there later inherits the exclusion instead of needing a second edit. An action where the AST models no such call at all keeps firing, so a spelling this
// walk does not understand can only over-report, never silently go dark.
const BUILTIN_COLLECTION_CTOR = /^(Headers|Map|Set|WeakMap|WeakSet|URLSearchParams|FormData)$/;
// A property whose value is one of those by platform definition (`request.headers`,
// `url.searchParams`), plus the two Storage globals.
const BUILTIN_COLLECTION_PROP = /^(headers|searchParams|localStorage|sessionStorage)$/;

function builtinCollectionLocals(fn: ts.Node): Set<string> {
  const names = new Set<string>();
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = n.initializer;
      if (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && BUILTIN_COLLECTION_CTOR.test(init.expression.text)) names.add(n.name.text);
      else if (ts.isPropertyAccessExpression(init) && BUILTIN_COLLECTION_PROP.test(init.name.text)) names.add(n.name.text);
    } else if (ts.isParameter(n) && ts.isIdentifier(n.name) && n.type && ts.isTypeReferenceNode(n.type) && ts.isIdentifier(n.type.typeName) && BUILTIN_COLLECTION_CTOR.test(n.type.typeName.text)) {
      names.add(n.name.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return names;
}

function isBuiltinCollectionReceiver(recv: ts.Expression, locals: ReadonlySet<string>): boolean {
  if (ts.isIdentifier(recv)) return locals.has(recv.text) || BUILTIN_COLLECTION_PROP.test(recv.text);
  return ts.isPropertyAccessExpression(recv) && BUILTIN_COLLECTION_PROP.test(recv.name.text);
}

/**
 * True when the AST sees at least one mutation-named call and every one lands on a built-in
 * collection. The receiver names are collected from the whole MODULE, not just the action body —
 * a MODELLED shape (a dedup/cache `Map` kept at module scope, mutated from inside the action), not
 * one with a measured corpus population. flori-web's `src/lib/logger.ts` was the row that prompted
 * this: `isDuplicate` keeps its `new Map()` at module scope and calls `recentErrors.delete(k)`
 * inside the function. But `isDuplicate` there is NOT exported, so #1680's export requirement
 * already removes it from consideration before this function ever runs — a body-only scan reaches
 * the identical verdict on the real source. MEASURED 2026-07-31: reverting this to a body-only scan
 * (`builtinCollectionLocals(fn)` instead of `builtinCollectionLocals(sf)`) and re-running
 * `static-detect` over carbon/flori-web/inbox-zero produces IDENTICAL `M1-boundary` counts (5/0/0)
 * on all three — module-wide scope removes zero rows body-only would not. Kept anyway for the
 * generality (an exported dedup helper reading the same module-level Map is the same shape and
 * would need it), not because a corpus row depends on it. The wider scope does add a small,
 * currently-zero-population false-negative surface: a module-level `const cache = new Map()`
 * marks the identifier `cache` as built-in for every action in the module, and a bare identifier
 * literally named `headers`/`searchParams`/`localStorage`/`sessionStorage` is treated as built-in
 * regardless of what it is actually bound to (`BUILTIN_COLLECTION_PROP`, above).
 */
// The names are read once per file: every function a file passes by name asks (GitLab #3685, 419-S1-2).
const BUILTIN_LOCALS = new WeakMap<ts.SourceFile, Set<string>>();

function onlyBuiltinCollectionMutations(sf: ts.SourceFile, fn: ts.Node): boolean {
  const locals = BUILTIN_LOCALS.get(sf) ?? builtinCollectionLocals(sf);
  BUILTIN_LOCALS.set(sf, locals);
  let seen = 0;
  let builtin = 0;
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && MUTATION_PATTERN.test(`.${n.expression.name.text}(`)) {
      seen++;
      if (isBuiltinCollectionReceiver(n.expression.expression, locals)) builtin++;
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return seen > 0 && seen === builtin;
}

export function makeFinding(
  nextId: NextId,
  input: {
    title: string;
    severity: Finding["severity"];
    confidence: Finding["confidence"];
    category: "Security" | "Performance";
    taxonomy: string;
    location: string;
    evidence: string;
    impact: string;
    fix: string;
    value: number;
    ease: number;
    safety: number;
    // Defaults to "review" (below) — these AST heuristics are never ~100%-precision, so review is
    // the correct conservative floor. A check overrides it only to go LOWER-trust or to state its
    // tier explicitly; it must never reach the calibration scorer untiered, which silently
    // mis-scores (a positive → miss, a negative FP → invisible) — scoreEntry now fails loud (#327).
    precisionTier?: Finding["precisionTier"];
  },
): Finding {
  return { id: nextId(), status: "Open", precisionTier: "review", ...input };
}

// --- Server → Client data leak [HIGH] -------------------------------------

function normalizeRepoPath(p: string): string {
  const out: string[] = [];
  for (const part of p.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

// #1065: .js/.jsx/.mjs/.cjs are candidates too — on a plain-JavaScript app every cross-file
// resolution (server→client leak, server-only guard) failed here before the extension was listed.
// #1659: .mts/.cts joined them. `SOURCE_FILE` (src/detectors/load-sources.ts) has LOADED them since
// #1065, so such a file was read by every pass and yet no import specifier could ever resolve TO it
// — the same silent drop, one extension over. MEASURED 2026-08-01 across the 17 pinned corpus
// commits: 7 such product-source files (ghostfolio 1, rallly 4, inbox-zero 1, carbon 1), all
// vitest configs or a Prisma seed that nothing imports, so the corpus movement from this is nil —
// it is here so the loader's file set and the resolver's candidate set stay in step.
const MODULE_EXTS = [".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs", ".mts", ".cts"];
function candidatePaths(base: string): string[] {
  return [base, ...MODULE_EXTS.map((e) => `${base}${e}`), ...MODULE_EXTS.map((e) => `${base}/index${e}`)];
}

// A tsconfig/jsconfig `compilerOptions.paths` alias reduced to its literal specifier prefix
// (`@/*` → `@/`) and the repo-relative directory it maps to (`["./src/*"]` under baseUrl "." →
// `src`). Only wildcard (`*`) entries are modelled — the create-next-app convention and the
// overwhelmingly common real-world shape.
// Exported so other cross-file detectors (e.g. src/scan/service-role-literal.ts, #664) can reuse
// the same import-resolution logic instead of re-implementing it — "one implementation so the
// surfaces can't drift apart", same rationale as src/detectors/owner-id.ts.
export interface PathAlias {
  /**
   * Resolution provenance. A baseUrl root is deliberately not represented as an empty-prefix
   * paths alias: a matching `paths` pattern whose target is absent must stop resolution rather
   * than silently probing baseUrl, and workspace-package ordering remains a separate phase.
   */
  kind: "paths" | "base-url" | "workspace" | "fallback";
  prefix: string;
  baseDir: string;
  // #1461: the directory of the tsconfig that declared this alias ("" = repo root). A MONOREPO
  // declares the same prefix once per workspace — carbon maps `~/*` in apps/erp, apps/mes,
  // apps/starter and apps/academy — so a specifier has to resolve against ITS OWN package's
  // mapping, not against whichever config happened to be parsed first.
  scope: string;
  /**
   * #1353: a workspace member's entry-module bases, tried when the specifier IS the package name
   * with no subpath. Present only on workspace-package aliases, which match EXACTLY (a tsconfig
   * alias like `@/` is a prefix and is never itself a whole specifier).
   */
  entryBases?: string[];
  /**
   * #1503: set ONLY on the built-in `@/` → repo-root row pushed when no config declared anything.
   * Marked rather than inferred from its shape: a repo that really does declare `"@/*": ["./*"]`
   * with `baseUrl: "."` produces a byte-identical row, so the fallback was indistinguishable from a
   * real alias — the empty `baseDir` satisfied the "is it the default?" test either way.
   */
  fallback?: true;
}

// Parse the source set's tsconfig/jsconfig for `paths` aliases (#380) and configuration-scoped
// `baseUrl` roots (#1812), plus one alias pair per workspace member package (#1353).
// ts.parseConfigFileTextToJson tolerates the comments/trailing commas tsconfig commonly carries.
// With no config paths in the set, preserve Next.js's own `@/*`→root fallback rather than giving
// up — baseUrl support is an additional resolution phase, not permission to remove an existing
// edge family.
//
// Three independent monorepo failures were fixed here on 2026-07-28. They compose — one decides
// WHICH FILENAMES are read, one HOW MANY of them, one what a NON-tsconfig specifier resolves to.
// - #1479 widened the filename: an Nx repo keeps its `paths` map in `tsconfig.base.json` and ships
//   no root `tsconfig.json`, so ghostfolio's whole cross-file import graph was disconnected.
// - #1461 replaced "the shallowest config with `paths` wins, then stop reading" with per-config
//   scoping, measured on carbon (below).
// - #1353 added workspace PACKAGE specifiers, which no tsconfig declares at all: `@rallly/utils`
//   -> packages/utils, through that package's own `main`/`exports` (wildcards included). Without
//   it the graph stopped at the package boundary and #1344's reachability gate read a shared
//   package as unreachable from the app's routes.
//
// #1461: this used to stop at the SHALLOWEST config that declared any `paths` and return only its
// aliases. On a single-app repo that is the repo-root tsconfig and the rule is right; on a MONOREPO
// it silently picked one workspace and made every other workspace's aliased import unresolvable.
// MEASURED 2026-07-28 on crbnos/carbon's pin: the winner was `docs/tsconfig.json`, so `@/`→`docs`
// and `collections/` were the ONLY two aliases in the whole run, and every `~/…` specifier in
// apps/erp, apps/mes, apps/starter and apps/academy — the four workspaces that actually declare
// `~/*` — resolved to nothing. Every cross-file pass built on resolveImport (#1263's gate
// resolution, #1461's exit-inside-a-helper test, the import graph, service-role-literal) was
// therefore blind across most of that target, and read as "callee not resolvable" rather than
// failing loud. Now every config contributes, tagged with the directory that declared it, and
// resolveAliasedImport prefers the alias whose declaring package CONTAINS the importing file.
export function collectPathAliases(files: SourceInput[]): PathAlias[] {
  const configs = files
    .filter((f) => /(^|\/)(tsconfig|jsconfig)(\.[\w.-]+)?\.json$/.test(f.path))
    .sort((a, b) => a.path.split("/").length - b.path.split("/").length);
  const aliases: PathAlias[] = [];
  let declaredPathAlias = false;
  for (const cfg of configs) {
    const { config } = ts.parseConfigFileTextToJson(cfg.path, cfg.text);
    const opts = config?.compilerOptions;
    const cfgDir = cfg.path.includes("/") ? cfg.path.slice(0, cfg.path.lastIndexOf("/")) : "";
    const declaredBaseUrl = typeof opts?.baseUrl === "string" ? opts.baseUrl : undefined;
    const baseUrl = declaredBaseUrl ?? "";
    if (declaredBaseUrl !== undefined) {
      aliases.push({ kind: "base-url", prefix: "", baseDir: normalizeRepoPath(`${cfgDir}/${declaredBaseUrl}`), scope: cfgDir });
    }
    if (!opts?.paths) continue;
    for (const [key, targets] of Object.entries(opts.paths)) {
      const target = Array.isArray(targets) ? targets[0] : undefined;
      if (!key.endsWith("/*") || typeof target !== "string" || !target.endsWith("/*")) continue;
      aliases.push({
        kind: "paths",
        prefix: key.slice(0, -1),
        baseDir: normalizeRepoPath(`${cfgDir}/${baseUrl}/${target.slice(0, -1)}`),
        scope: cfgDir,
      });
      declaredPathAlias = true;
    }
  }
  if (!declaredPathAlias) aliases.push({ kind: "fallback", prefix: "@/", baseDir: "", scope: "", fallback: true });
  // #1353: workspace members last, at repo scope — a package name is valid from anywhere in the
  // tree, so it must not out-rank an enclosing package's own tsconfig alias.
  for (const pkg of workspacePackages(files)) {
    for (const sub of pkg.subpaths) aliases.push({ kind: "workspace", ...sub, scope: "" });
    aliases.push({ kind: "workspace", prefix: pkg.name, baseDir: pkg.dir, scope: "", entryBases: pkg.entryBases });
  }
  return aliases;
}

function resolveRelativeImport(fromPath: string, specifier: string, allPaths: Set<string>): string | undefined {
  if (!specifier.startsWith(".")) return undefined;
  const stack = fromPath.split("/").slice(0, -1);
  for (const part of specifier.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") stack.pop();
    else stack.push(part);
  }
  return candidatePaths(stack.join("/")).find((c) => allPaths.has(c));
}

// #1461: an alias declared by the package that CONTAINS the importing file wins, deepest scope
// first; an alias from some other workspace is only a last resort. Keeping that fallback is
// deliberate — before this change one arbitrary package's aliases were applied repo-wide, so
// dropping it outright would un-resolve specifiers that resolve today.
interface AliasResolution {
  path?: string;
  /** An applicable tsconfig `paths` pattern matched, even if none of its candidates existed. */
  matchedPathsPattern: boolean;
}

function scopeRank(fromPath: string, alias: PathAlias): number {
  return alias.scope === "" || fromPath.startsWith(`${alias.scope}/`) ? alias.scope.length + 1 : 0;
}

function resolveAliasedImport(fromPath: string, specifier: string, allPaths: Set<string>, aliases: PathAlias[]): AliasResolution {
  // 0 = declared by some other workspace; higher = a deeper enclosing package, which wins.
  const ordered = aliases.filter((a) => a.kind !== "base-url").sort((a, b) => scopeRank(fromPath, b) - scopeRank(fromPath, a));
  let matchedPathsPattern = false;
  for (const alias of ordered) {
    const { prefix, baseDir, entryBases } = alias;
    if (entryBases) {
      // #1353: a workspace package named EXACTLY, with no subpath — resolve to its own entry module.
      if (specifier !== prefix) continue;
      const hit = entryBases.flatMap(candidatePaths).find((c) => allPaths.has(c));
      if (hit) return { path: hit, matchedPathsPattern };
      continue;
    }
    if (!specifier.startsWith(prefix)) continue;
    if (alias.kind === "paths" && scopeRank(fromPath, alias) > 0) matchedPathsPattern = true;
    const rest = specifier.slice(prefix.length);
    const base = normalizeRepoPath(baseDir ? `${baseDir}/${rest}` : rest);
    const hit = candidatePaths(base).find((c) => allPaths.has(c));
    if (hit) return { path: hit, matchedPathsPattern };
  }
  return { matchedPathsPattern };
}

function resolveBaseUrlImport(fromPath: string, specifier: string, allPaths: Set<string>, aliases: PathAlias[]): string | undefined {
  if (specifier.startsWith(".") || specifier.startsWith("/")) return undefined;
  const roots = aliases
    .filter((alias) => alias.kind === "base-url" && scopeRank(fromPath, alias) > 0)
    .sort((a, b) => scopeRank(fromPath, b) - scopeRank(fromPath, a));
  for (const { baseDir } of roots) {
    const base = normalizeRepoPath(baseDir ? `${baseDir}/${specifier}` : specifier);
    const hit = candidatePaths(base).find((candidate) => allPaths.has(candidate));
    if (hit) return hit;
  }
  return undefined;
}

function resolveImportAttempt(fromPath: string, specifier: string, allPaths: Set<string>, aliases: PathAlias[]): string | undefined {
  if (specifier.startsWith(".")) return resolveRelativeImport(fromPath, specifier, allPaths);
  const aliased = resolveAliasedImport(fromPath, specifier, allPaths, aliases);
  if (aliased.path !== undefined) return aliased.path;
  // TypeScript does not fall through to baseUrl after an applicable `paths` pattern matched but
  // produced no candidate. Keeping the distinction is what prevents a repo-root guess from
  // manufacturing edges for misspelled/missing alias targets.
  if (aliased.matchedPathsPattern) return undefined;
  return resolveBaseUrlImport(fromPath, specifier, allPaths, aliases);
}

// #1659: the ESM-TS convention writes `from "./helpers.js"` for a sibling `helpers.ts`, and
// candidatePaths appends extensions to the specifier VERBATIM — so the candidate set was
// `./helpers.js`, `./helpers.js.ts`, `./helpers.js.tsx`, … and the edge silently vanished.
// The verbatim attempt still runs FIRST, so a real committed `helpers.js` next to a `helpers.ts`
// keeps winning; the strip is a fallback, never a re-interpretation.
// MEASURED 2026-08-01 over the 17 pinned corpus commits with the production predicate (loadSources
// + collectPathAliases + resolveImport, and buildImportGraph's own not-type-only filter), in the
// scope corpus-drift actually scans — i.e. with `vendoredSubtrees` stripped: 73,890 import
// specifiers, 166 of them `.js`/`.mjs`/`.cjs`-suffixed, of which 84 resolved to nothing before this
// fallback and resolve after it, ALL of them on carbon (`packages/dev/src/**`), with a population of
// ZERO on the other 16 targets.
// Read the scope qualifier as load-bearing. WITHOUT stripping vendored trees the same command
// reports 4,780 recovered, because joshcoolman/effective vendors a whole copy of the Effect library
// under `repos/` and Effect is written in the ESM-TS style throughout. Those 4,696 edges are real —
// a field engagement scanning that repo would resolve them — but corpus-drift deletes that subtree,
// so quoting 4,780 against a baseline would be a number measured on a different tree than the gate.
// Corpus-wide effect on findings: NONE. Before/after `static-detect` over all 17 clones, one
// variable, produced BYTE-IDENTICAL output on 17 of 17 (carbon 1866 findings in both arms). A
// zero-movement result recorded as MEASURED, not assumed: the restored edges are in a CLI package
// no route reaches, so no reachability-gated check changed its mind.
//
// REMAINING BOUND, counted rather than assumed empty (see importGraphNotAssessedRows in
// src/scan/import-graph-scope.ts, which reports the residual per target): a suffix strip does not
// model a package's `exports` map subpath CONDITIONS (`import`/`require`/`types` branches),
// `moduleResolution: "bundler"` extensionless directory rules beyond `index.*`, or any
// loader/plugin-provided specifier (`?raw`, `virtual:`, framework aliases).
const ESM_JS_SUFFIX = /\.(m|c)?js$/;

export function resolveImport(fromPath: string, specifier: string, allPaths: Set<string>, aliases: PathAlias[]): string | undefined {
  const verbatim = resolveImportAttempt(fromPath, specifier, allPaths, aliases);
  if (verbatim !== undefined || !ESM_JS_SUFFIX.test(specifier)) return verbatim;
  const stripped = specifier.replace(ESM_JS_SUFFIX, "");
  return resolveImportAttempt(fromPath, stripped, allPaths, aliases);
}

// An object literal whose ONLY informative content is a spread of a raw-row name — `{...row}`,
// possibly with extra literal props. Spreading the whole row copies every field, so a binding of
// this shape is still a full-row leak (the narrowing the DTO fix requires is `{ name: row.name }`,
// not a spread). Returns the spread source name if the object spreads a tainted row.
export function objectSpreadsRawRow(expr: ts.Expression, rawRowNames: ReadonlySet<string>): boolean {
  return rowNameOf(expr, rawRowNames) !== undefined;
}

export function rowNameOf(expr: ts.Expression, rawRowNames: ReadonlySet<string>): string | undefined {
  if (!ts.isObjectLiteralExpression(expr)) return undefined;
  for (const p of expr.properties) {
    if (ts.isSpreadAssignment(p) && ts.isIdentifier(p.expression) && rawRowNames.has(p.expression.text)) return p.expression.text;
  }
  return undefined;
}

// Names bound to a raw Supabase query result, PLUS one hop of aliasing (#847): `const dto = row`
// and `const dto = {...row}` still ship the whole row, so a leak that maps the row into an
// intermediate before passing it must still flag. `const { name } = row` (a narrowing destructure)
// is deliberately NOT propagated — it projects, which is the safe shape. The propagation pass runs
// in source order, so a later alias of an earlier alias is also caught; direct bindings dominate.
// #1293: a query whose own `.select()` names its columns has ALREADY projected — the same "it
// projects, which is the safe shape" rule the comment above applies to `const { name } = row`, one
// step earlier. The leak finding's evidence asserts "every field on the row ships to the browser";
// against `.select("id, name, status")` that sentence is simply false, and all THREE of carbon's
// server→client-leak Highs were this shape (MEASURED 2026-07-28 on the pin: 4, 5 and 7 named
// columns). Only a literal column list counts — `*` anywhere (including an embed like
// `"*, plan:planId(name)"`), a computed argument, or no argument at all leaves the row raw, so this
// can only ever suppress on evidence that is present in the source.
function selectIsColumnNarrowed(chain: ts.Expression): boolean {
  if (prismaArgsProject(chain)) return true;
  for (let cur: ts.Expression = chain; ; ) {
    if (ts.isCallExpression(cur)) {
      if (ts.isPropertyAccessExpression(cur.expression) && cur.expression.name.text === "select") {
        const arg = cur.arguments[0];
        if (!arg) return false;
        const cols = ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg) ? arg.text : undefined;
        return cols !== undefined && cols.trim() !== "" && !cols.includes("*");
      }
      cur = cur.expression;
    } else if (ts.isPropertyAccessExpression(cur)) {
      cur = cur.expression;
    } else {
      return false;
    }
  }
}

// A Prisma read narrows through its first argument: `findMany({ select: { name: true } })` projects the
// named columns, and `omit: { passwordHash: true }` drops the ones the author named. `include` alone
// keeps every column and adds relations, so it does not count. GitLab #1885: without this a narrowed
// Prisma read was reported as a whole row.
function prismaArgsProject(chain: ts.Expression): boolean {
  if (!ts.isCallExpression(chain)) return false;
  const arg = chain.arguments[0];
  if (!arg || !ts.isObjectLiteralExpression(arg)) return false;
  return arg.properties.some(
    (p) => ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && (p.name.text === "select" || p.name.text === "omit") && ts.isObjectLiteralExpression(p.initializer) && p.initializer.properties.length > 0,
  );
}

// Each raw-row name with the database read it was bound from (an alias keeps its origin's read; a
// spread copy has none). `root` may be a whole file or one function, so a name bound in one function
// is not read as raw in another.
function collectRawRowOrigins(root: ts.Node): Map<string, ts.CallExpression | undefined> {
  const origins = new Map<string, ts.CallExpression | undefined>();
  const rawRowNames = new Set<string>();
  const bind = (name: string, read: ts.CallExpression | undefined) => {
    rawRowNames.add(name);
    origins.set(name, read);
  };
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const init = ts.isAwaitExpression(node.initializer) ? node.initializer.expression : node.initializer;
      if (ts.isCallExpression(init) && isDbQueryChain(init) && !selectIsColumnNarrowed(init)) {
        if (ts.isIdentifier(node.name)) {
          bind(node.name.text, init);
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            const propName = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : ts.isIdentifier(el.name) ? el.name.text : undefined;
            if (propName === "data" && ts.isIdentifier(el.name)) bind(el.name.text, init);
          }
        }
      } else if (ts.isIdentifier(node.name) && ts.isIdentifier(init) && rawRowNames.has(init.text)) {
        bind(node.name.text, origins.get(init.text)); // one-hop alias: `const dto = row`
      } else if (ts.isIdentifier(node.name) && objectSpreadsRawRow(init, rawRowNames)) {
        bind(node.name.text, undefined); // `const dto = {...row}`
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(root);
  return origins;
}

export function collectRawRowNames(root: ts.Node): Set<string> {
  return new Set(collectRawRowOrigins(root).keys());
}

function collectClientComponentImports(sf: ts.SourceFile, path: string, clientPaths: Set<string>, allPaths: Set<string>, aliases: PathAlias[]): Map<string, string> {
  const imports = new Map<string, string>();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier) || !stmt.importClause) continue;
    const resolved = resolveImport(path, stmt.moduleSpecifier.text, allPaths, aliases);
    if (!resolved || !clientPaths.has(resolved)) continue;
    const clause = stmt.importClause;
    if (clause.name) imports.set(clause.name.text, resolved);
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) imports.set(el.name.text, resolved);
    }
  }
  return imports;
}

// #1679 / B15 row P-CLIENT-RENDER-AUTHZ — "authz enforced only by a client-component conditional
// render". #1366 ruled this a MEASURED GAP: planted, scanned, nothing of the class fired. The
// recorded route to closing it was "extend the M9 server→client-leak AST detector, which already
// resolves that boundary", and that is what this is.
//
// The discriminator is a TWO-FILE structural fact, and it has to be, because the plant and its
// negative twin are the SAME two files minus one gate: `targets/calibration/app/admin/page.tsx`
// queries `admin_metrics` and hands the rows to `<AdminDashboardClient isAdmin={…} metrics={…} />`,
// whose whole gate is `if (!isAdmin) return null`; `page-safe.tsx` is byte-for-byte that flow with a
// `getServerSession()` role check and a `redirect()` in front of the query. MEASURED 2026-08-01,
// which is why an intra-file approximation is not enough: the existing `M9 — Server→client data
// leak` check fires on BOTH files, so it separates neither.
//
// Three conditions, all of them present in the source rather than inferred:
//   1. a raw (un-projected) query result crosses into an imported `"use client"` component — the
//      same crossing detectServerClientLeak already resolves, so the data really is in the payload;
//   2. the enclosing server component makes NO auth call, in its own body or in any helper the
//      #1263 resolver can reach — the one thing page-safe.tsx has and page.tsx does not;
//   3. the client child's only gate is a render-time conditional on one of its own props.
// Condition 3 is what keeps this off the generic missing-auth class: without it the finding would be
// "a server component queries without checking auth", which is a different (and much larger) claim.
//
// Review tier, never free-count, for the reason every M9 boundary heuristic is: the pass proves the
// data crosses and that no gate is visible in what it can read, not that authorization is absent
// from a layout, a middleware or a wrapper outside its reach.
function detectClientRenderOnlyAuthz(sources: Map<string, ts.SourceFile>, nextId: NextId, aliases: PathAlias[]): Finding[] {
  const findings: Finding[] = [];
  const allPaths = new Set(sources.keys());
  const clientPaths = new Set([...sources].filter(([, sf]) => isAppRouterClientSource(sf)).map(([p]) => p));
  if (clientPaths.size === 0) return findings;
  const gates = new GateResolver(sources, aliases);

  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    const clientImports = collectClientComponentImports(sf, path, clientPaths, allPaths, aliases);
    if (clientImports.size === 0) continue;
    const rawRowNames = collectRawRowNames(sf);
    if (rawRowNames.size === 0) continue;

    const visit = (node: ts.Node) => {
      if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
        const tagName = node.tagName.getText(sf);
        const childPath = clientImports.get(tagName);
        if (childPath !== undefined) {
          for (const attr of node.attributes.properties) {
            if (!ts.isJsxAttribute(attr) || !attr.initializer || !ts.isJsxExpression(attr.initializer)) continue;
            const inner = attr.initializer.expression;
            if (!inner || !ts.isIdentifier(inner) || !rawRowNames.has(inner.text)) continue;
            const enclosing = ts.findAncestor(node, (a) => ts.isFunctionDeclaration(a) || ts.isArrowFunction(a) || ts.isFunctionExpression(a));
            if (!enclosing) continue;
            if (gates.sessionReads.credits(AUTH_PATTERN, path, enclosing, "base")) continue;
            const gate = renderOnlyPropGate(sources.get(childPath), tagName);
            if (gate === undefined) continue;
            findings.push(
              makeFinding(nextId, {
                title: `Privileged data reaches <${tagName} /> with the only authorization check in its render`,
                severity: "High",
                confidence: "Likely",
                category: "Security",
                taxonomy: "M1 — Authorization enforced only by a client-side conditional render",
                location: loc(path, sf, attr),
                evidence: `\`${attr.name.getText(sf)}={${inner.text}}\` — \`${inner.text}\` is the un-projected result of a query this component runs with no auth/session call in its own body and none in any helper it calls that this pass could resolve. <${tagName} /> is a 'use client' component (${childPath}) whose only gate is \`${gate}\`, which decides what to RENDER after the data has already been serialized into the payload sent to the browser.${gates.sessionReads.note(path, enclosing, AUTH_PATTERN)}`,
                impact:
                  "The query runs and its rows are serialized for every caller, authorized or not. A user the UI hides the panel from still receives the whole dataset and can read it from the RSC payload in devtools or view-source. The client-side conditional is a display decision, not an authorization boundary.",
                fix: `Check the caller's role on the SERVER, before the query runs — return/redirect on failure — so an unauthorized request never causes the data to be fetched or serialized. Keep the \`${gate}\` render check if you like; it is a UI nicety once the server gate exists.`,
                value: 5,
                ease: 3,
                safety: 4,
              }),
            );
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return findings;
}

/**
 * The render-time gate of a client component: an `if (<cond>) return null/undefined/<falsy JSX>`
 * whose condition reads one of the component's OWN parameter props. Returns the gate's source text.
 *
 * A gate that reads anything else — a hook result, a context value, a module import — is NOT this
 * class: the point of the plant is that the parent decided the caller's authority and passed the
 * verdict down as data. Returning `undefined` leaves the finding unmade, so a shape this misses
 * costs a detection, never a false one.
 */
function renderOnlyPropGate(childSf: ts.SourceFile | undefined, componentName: string): string | undefined {
  if (!childSf) return undefined;
  const fn = collectDeclaredFunctions(childSf).get(componentName);
  if (!fn) return undefined;
  const body = (fn as ts.FunctionLikeDeclaration).body;
  if (!body || !ts.isBlock(body)) return undefined;
  const propNames = new Set<string>();
  for (const param of (fn as ts.FunctionLikeDeclaration).parameters) {
    if (ts.isIdentifier(param.name)) propNames.add(param.name.text);
    else if (ts.isObjectBindingPattern(param.name)) {
      for (const el of param.name.elements) if (ts.isIdentifier(el.name)) propNames.add(el.name.text);
    }
  }
  if (propNames.size === 0) return undefined;
  for (const stmt of body.statements) {
    if (!ts.isIfStatement(stmt) || stmt.elseStatement) continue;
    const then = ts.isBlock(stmt.thenStatement) ? stmt.thenStatement.statements[0] : stmt.thenStatement;
    if (!then || !ts.isReturnStatement(then)) continue;
    const returned = then.expression;
    const returnsNothing =
      returned === undefined ||
      returned.kind === ts.SyntaxKind.NullKeyword ||
      (ts.isIdentifier(returned) && returned.text === "undefined") ||
      returned.kind === ts.SyntaxKind.FalseKeyword;
    if (!returnsNothing) continue;
    let readsProp = false;
    const scan = (n: ts.Node) => {
      if (ts.isIdentifier(n) && propNames.has(n.text)) readsProp = true;
      ts.forEachChild(n, scan);
    };
    scan(stmt.expression);
    if (readsProp) return `if (${redactedSourceText(stmt.expression, childSf, 200)}) return …`;
  }
  return undefined;
}

function detectServerClientLeak(sources: Map<string, ts.SourceFile>, nextId: NextId, aliases: PathAlias[]): Finding[] {
  const findings: Finding[] = [];
  const allPaths = new Set(sources.keys());
  const clientPaths = new Set([...sources].filter(([, sf]) => isAppRouterClientSource(sf)).map(([p]) => p));

  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    const clientImports = collectClientComponentImports(sf, path, clientPaths, allPaths, aliases);
    if (clientImports.size === 0) continue;
    const rawRowNames = collectRawRowNames(sf);
    if (rawRowNames.size === 0) continue;

    const flagAttr = (attr: ts.JsxSpreadAttribute | ts.JsxAttribute, tagName: string, exprText: string) => {
      findings.push(
        makeFinding(nextId, {
          title: `Full DB row passed to client component <${tagName}>`,
          severity: "High",
          confidence: "Likely",
          category: "Security",
          taxonomy: "M9 — Server→client data leak",
          location: loc(path, sf, attr),
          evidence: `\`${exprText}\` — a query result variable is passed whole into <${tagName} /> ('use client' at ${clientImports.get(tagName)}). Every field on it is serialized into the RSC payload sent to the browser.`,
          impact: "Any field on the row not rendered by the client (other-tenant data, secrets, hashes, internal flags) still ships to the browser and is readable in devtools/view-source.",
          fix: `Project the query result to an explicit minimal DTO (whitelist only the fields <${tagName} /> renders) before passing it as a prop.`,
          value: 5,
          ease: 3,
          safety: 4,
        }),
      );
    };

    const visit = (node: ts.Node) => {
      if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
        const tagName = node.tagName.getText(sf);
        if (clientImports.has(tagName)) {
          for (const attr of node.attributes.properties) {
            if (ts.isJsxSpreadAttribute(attr) && ts.isIdentifier(attr.expression) && rawRowNames.has(attr.expression.text)) {
              flagAttr(attr, tagName, `{...${attr.expression.text}}`);
            } else if (ts.isJsxAttribute(attr) && attr.initializer && ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
              const inner = attr.initializer.expression;
              if (ts.isIdentifier(inner) && rawRowNames.has(inner.text)) {
                flagAttr(attr, tagName, `${attr.name.getText(sf)}={${inner.text}}`);
              } else if (objectSpreadsRawRow(inner, rawRowNames)) {
                // `data={{...row}}` — an inline object spreading the whole row still ships every field.
                flagAttr(attr, tagName, `${attr.name.getText(sf)}={{...${rowNameOf(inner, rawRowNames)}}}`);
              }
            }
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  return findings;
}

// --- Whole row returned across the server→client boundary without a component ----------
//
// detectServerClientLeak reads a JSX prop into a Client Component. Two Next surfaces cross the same
// boundary through a RETURN value and were not read (OWASP Next.js CS, "Control Data Crossing into
// the Browser"; GitLab #1885, #1888): a Server Action's result is serialized to its caller, and the
// `props` of `getServerSideProps`/`getStaticProps` are written into the page's HTML and
// `__NEXT_DATA__`. Both reuse the Remix loader check's primitive (returnedRawRow, boundary-leak.ts).
//
// GitLab #1887: a `getStaticProps` page is prerendered once and served to every visitor, so a whole
// row of a model that holds private records is private data published to the route's audience. The
// discriminator is the model's NAME against a fixed vocabulary of transactional and credential models
// (invoice, payment, subscription...), measured against 15 mirrored real targets in the MR that added
// it. A narrowed read of such a model is not judged, and a model outside the vocabulary draws the
// ordinary whole-row finding. One return draws one finding.
const SENSITIVE_STATIC_MODEL = /^(invoice|payment|payout|billing|subscription|order|customer|transaction|credential|secret|apikey|token|patient)s?$/;
const PAGES_PROPS_LOADERS = ["getServerSideProps", "getStaticProps"] as const;

// `db.invoice.findMany(...)` names its model on the receiver, `.from("invoices")` on the chain.
function dbReadModel(read: ts.CallExpression): string | undefined {
  if (ts.isPropertyAccessExpression(read.expression) && ts.isPropertyAccessExpression(read.expression.expression)) {
    return read.expression.expression.name.text;
  }
  for (let cur: ts.Expression = read; ts.isCallExpression(cur) || ts.isPropertyAccessExpression(cur); ) {
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression) && cur.expression.name.text === "from") return literalText(cur.arguments[0]);
    cur = cur.expression;
  }
  return undefined;
}

function returnLeakFinding(
  nextId: NextId,
  path: string,
  sf: ts.SourceFile,
  node: ts.Node,
  input: { title: string; taxonomy: "M9 — Server→client data leak" | "M9 — Cross-user cache bleed"; evidence: string; impact: string; fix: string },
): Finding {
  return makeFinding(nextId, { ...input, severity: "High", confidence: "Likely", category: "Security", location: loc(path, sf, node), value: 5, ease: 3, safety: 4 });
}

function describeReturnedRow(hit: { name: string; field?: string }, target: string): string {
  return `\`${hit.name}\` (a query-result row) is returned ${hit.field ? `as the \`${hit.field}\` field of ${target}` : `as ${target}`}`;
}

// The population detectNextReturnLeaks reads: a non-client module that declares a Server Action or exports
// `getServerSideProps`/`getStaticProps`. One predicate, used by the detector and by the path-scope selector
// below, so the zero-population disclosure is about exactly the files the detector examined (255-R1-2).
function isReturnLeakModule(path: string, sf: ts.SourceFile, safeActions: SafeActionReader): boolean {
  if (isAppRouterClientSource(sf)) return false;
  return nextServerActions(path, sf, safeActions).length > 0 || PAGES_PROPS_LOADERS.some((loader) => exportedFunctionNamed(sf, loader) !== undefined);
}

function detectNextReturnLeaks(sources: Map<string, ts.SourceFile>, nextId: NextId, safeActions: SafeActionReader): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (!isReturnLeakModule(path, sf, safeActions)) continue;

    for (const action of nextServerActions(path, sf, safeActions)) {
      const body = (action.node as ts.FunctionLikeDeclaration).body;
      if (!body) continue;
      const rows = collectRawRowOrigins(action.node);
      if (rows.size === 0) continue;
      for (const ret of ts.isBlock(body) ? returnExpressions(body) : [body]) {
        const hit = returnedRawRow(ret, new Set(rows.keys()));
        if (!hit) continue;
        if (action.safeAction?.outputSchema) {
          action.safeAction.setAside.add("output");
          break;
        }
        findings.push(
          returnLeakFinding(nextId, path, sf, ret, {
            title: `Server Action \`${action.name}\` returns a whole database row to the client`,
            taxonomy: "M9 — Server→client data leak",
            evidence: `${describeReturnedRow(hit, "the Server Action's result")}. A Server Action's return value is serialized to whoever called it, so every column on the row ships to the browser.`,
            impact: "Any column the caller does not render (password hashes, billing identifiers, internal flags, other-tenant fields) is readable in the action's response, whether or not the page shows it.",
            fix: "Return an explicit DTO holding only the fields the caller is authorized to receive (`{ displayName: row.displayName, plan: row.plan }`), or narrow the read with `select`.",
          }),
        );
        break;
      }
    }

    for (const loader of PAGES_PROPS_LOADERS) {
      const fn = exportedFunctionNamed(sf, loader);
      const body = fn?.body;
      if (!fn || !body) continue;
      const rows = collectRawRowOrigins(fn);
      if (rows.size === 0) continue;
      for (const ret of ts.isBlock(body) ? returnExpressions(body) : [body]) {
        const props = ts.isObjectLiteralExpression(ret) ? ret.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === "props") : undefined;
        const hit = props && returnedRawRow(props.initializer, new Set(rows.keys()));
        if (!hit) continue;
        const model = rows.get(hit.name) && dbReadModel(rows.get(hit.name)!);
        if (loader === "getStaticProps" && model !== undefined && SENSITIVE_STATIC_MODEL.test(model.toLowerCase().replace(/[_-]/g, ""))) {
          findings.push(
            returnLeakFinding(nextId, path, sf, ret, {
              title: `\`getStaticProps\` publishes whole \`${model}\` rows to every visitor`,
              taxonomy: "M9 — Cross-user cache bleed",
              evidence: `${describeReturnedRow(hit, "the `props` of `getStaticProps`")}, read from the \`${model}\` model. The page is prerendered and served from a shared cache before any per-request authorization, so every column of every \`${model}\` row it read is visible to the first visitor of the route and to everyone after. Whether the \`${model}\` rows are meant for that whole audience is not decided here: the model name is the signal.`,
              impact: "Private records (every customer's invoices, payments, subscriptions) are written into the page's static HTML and `__NEXT_DATA__` and served to anyone who requests the route, with no session check in the path.",
              fix: "Read this data in `getServerSideProps` or a Server Component behind an authorization check, or publish only a purpose-built public projection (`select` the public columns of a public model). Next.js documents that `getStaticProps` data must be publicly cacheable.",
            }),
          );
        } else {
          findings.push(
            returnLeakFinding(nextId, path, sf, ret, {
              title: `\`${loader}\` returns a whole database row as page props`,
              taxonomy: "M9 — Server→client data leak",
              evidence: `${describeReturnedRow(hit, `the \`props\` of \`${loader}\``)}. Everything in \`props\` is serialized into the page's HTML and \`__NEXT_DATA__\`, so every column on the row ships to the browser.`,
              impact: "Any column the page does not render (password hashes, billing identifiers, internal flags, other-tenant fields) is readable in view-source and the page's initial data.",
              fix: `Build an explicit DTO holding only the fields the page renders before returning it from \`${loader}\`, or narrow the read with \`select\`.`,
            }),
          );
        }
        break;
      }
    }
  }
  return findings;
}

// --- Cache purge by a Server Action with no caller check [MED] --------------------------
//
// GitLab #1883. OWASP Next.js CS, "Scope Caches to Their Audiences": `revalidatePath`,
// `revalidateTag` and `updateTag` are mutation capabilities, and a Server Action is a client-callable
// POST endpoint. An action that purges a path or tag it took from its own parameters, with no caller
// check, lets anyone invalidate any cache entry. Only a purge TARGET that derives from a parameter is
// reported: a fixed `revalidatePath("/dashboard")` after a write is an ordinary use. An action that
// also writes data with no check, or before its check (GitLab #2201), already draws the data-write
// finding (one code defect, one finding), and a caller check that has decided before the purge, in
// the action or a helper it calls, clears it (GitLab #1964, #2210).
const CACHE_PURGE_FUNCTIONS = new Set(["revalidatePath", "revalidateTag", "updateTag"]);

function nextCachePurgeBindings(sf: ts.SourceFile): Map<string, string> {
  const bound = new Map<string, string>();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier) || stmt.moduleSpecifier.text !== "next/cache") continue;
    const named = stmt.importClause?.namedBindings;
    if (!named || !ts.isNamedImports(named)) continue;
    for (const el of named.elements) {
      const imported = (el.propertyName ?? el.name).text;
      if (CACHE_PURGE_FUNCTIONS.has(imported)) bound.set(el.name.text, imported);
    }
  }
  return bound;
}

function mentionsAny(expr: ts.Node, names: ReadonlySet<string>): string | undefined {
  let hit: string | undefined;
  const visit = (node: ts.Node) => {
    if (hit) return;
    if (ts.isIdentifier(node) && names.has(node.text) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) hit = node.text;
    else ts.forEachChild(node, visit);
  };
  visit(expr);
  return hit;
}

const encloses = (outer: ts.Node, inner: ts.Node) => inner.pos >= outer.pos && inner.end <= outer.end;
const isStatementList = (n: ts.Node): n is ts.Block | ts.SourceFile | ts.CaseClause | ts.DefaultClause => ts.isBlock(n) || ts.isSourceFile(n) || ts.isCaseClause(n) || ts.isDefaultClause(n);
// The operators whose right side runs only on some values of the left (GitLab #1964, #2212).
const SHORT_CIRCUIT = new Set([ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken]);

// GitLab #1964: whether `a` runs before `e` on every path that reaches `e`, read from the syntax of
// `fn`. Walking up from `a` to the lowest common ancestor of the two, nothing on the way may be
// conditional: an if/else branch (an if's condition always runs), a `?:` branch, the right side of
// `||`/`??`, a loop body, a catch or finally clause, a switch case, or a nested function. A `try`
// block counts as straight line for what follows the `try` when the try has no catch (a throw
// propagates) or its catch ends in a top-level `return` or `throw`. At a statement list ancestor
// `a`'s statement must come first; at any other ancestor purgeOnCheckedPath decides.
// GitLab #2212: the right side of `&&` runs only when its left side was truthy, so a check there
// counts only where the `&&` chain is itself the condition `e` sits under (`conditionOnly`), which
// purgeOnCheckedPath's isCheck reads at the ancestor.
// GitLab #2281 (374-R2-1, 374-S3-1): a label a `break` or `continue` can leave is crossed as main crosses
// it, and only on a path main itself walks from a denial main itself finds: a path that also takes a
// step main does not (369-R1-2: a bare block, a finally block, a labelled block), or that starts from a
// denial main's own lookup does not find (`notMains`, mainDenials), is refused there. Such a path keeps
// main's answer: main refuses those steps, and never reaches those denials.
function runsBefore(a: ts.Node, e: ts.Node, fn: ts.Node, conditionOnly = false, denies = false, notMains = false): boolean {
  let child: ts.Node = a;
  let novel = false;
  let leavable = false;
  for (let p = a.parent; p && p !== fn.parent; child = p, p = p.parent) {
    if (encloses(p, e)) {
      if (isStatementList(p)) return !conditionOnly && p.statements.indexOf(child as ts.Statement) < p.statements.indexOf(enclosingChildOf(e, p)!);
      return a.getEnd() <= e.getStart() && purgeOnCheckedPath(a, e, conditionOnly, denies);
    }
    if (ts.isFunctionLike(p)) return false;
    if (ts.isIfStatement(p) && child !== p.expression) return false;
    if (ts.isConditionalExpression(p) && child !== p.condition) return false;
    if (ts.isBinaryExpression(p) && child === p.right && SHORT_CIRCUIT.has(p.operatorToken.kind)) {
      if (p.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken) return false;
      conditionOnly = true;
    }
    if ((ts.isForStatement(p) || ts.isForInStatement(p) || ts.isForOfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && child === p.statement) return false;
    if (ts.isCatchClause(p) || ts.isCaseClause(p) || ts.isDefaultClause(p)) return false;
    if (ts.isTryStatement(p) && child !== p.tryBlock && child !== p.finallyBlock) return false;
    if (ts.isLabeledStatement(p) && breaksOutOf(p)) {
      if (novel || notMains) return false;
      leavable = true;
    }
    if (!(ts.isBlock(p) || ts.isSourceFile(p))) continue;
    // GitLab #2281 (369-R1-2): a bare block (`{ if (!s) return; }`), a labelled block nothing breaks
    // out of, and a finally block run straight through to what follows them.
    const t = p.parent;
    if (isStatementList(t) || (ts.isTryStatement(t) && t.finallyBlock === p) || (ts.isLabeledStatement(t) && !breaksOutOf(t))) {
      if (leavable) return false;
      novel = true;
      continue;
    }
    // A try block whose failure does not fall through to what follows: carry on from the `try`.
    if (!(ts.isTryStatement(t) && t.tryBlock === p && !catchCarriesOn(t))) return false;
  }
  return false;
}

// Whether a `break label` / `continue label` inside the labelled statement can leave it early.
function breaksOutOf(l: ts.LabeledStatement): boolean {
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if ((ts.isBreakStatement(n) || ts.isContinueStatement(n)) && n.label?.text === l.label.text) hit = true;
    else ts.forEachChild(n, visit);
  };
  visit(l.statement);
  return hit;
}

// GitLab #2210, 356-S1-2: the polarity of a condition on the caller's value `a`. presence(cond) means
// "cond is truthy only when the caller is present"; absence(cond) means "cond is truthy whenever the
// caller is absent". `a?.user` holds only for a present value and `!a` for any absent one; a
// comparison counts only against a literal (`a?.role === "admin"`, `a?.role !== "admin"`) or against
// null/undefined, never against another value an anonymous caller can also leave undefined
// (`a?.user?.id === ownerId`: an anonymous caller who omits `ownerId` gets undefined === undefined,
// 356-S1-1). A method called on the value is truthy only for a present caller. Of the calls that
// receive the value as an argument only `Boolean(a)` has a known polarity. Any other
// (`isGuest(a)`, `isAllowed(a)`, `String(a)`, `JSON.stringify(a)`) proves nothing here; checkGuards
// gives a read that such a call decides main's call-position answer instead (356-R2-1, 356-S2-1).
const NULLISH_EXPR = (x: ts.Expression) => x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === "undefined") || ts.isVoidExpression(x);
const LITERAL_EXPR = (x: ts.Expression) =>
  ts.isStringLiteral(x) || ts.isNumericLiteral(x) || ts.isBigIntLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x) || x.kind === ts.SyntaxKind.TrueKeyword || x.kind === ts.SyntaxKind.FalseKeyword;
const EQUALITY = new Set([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken]);
const INEQUALITY = new Set([ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken]);

const stripParens = (x: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(x) ? stripParens(x.expression) : x);

// `x` is the value `a` itself or a read through it (`(await a)`, `a!`, `a as T`, `a?.user.id`).
function readsValue(x: ts.Node, a: ts.Node): boolean {
  for (let c: ts.Node = x; ; ) {
    if (c === a) return true;
    if (ts.isParenthesizedExpression(c) || ts.isAwaitExpression(c) || ts.isNonNullExpression(c) || ts.isAsExpression(c) || ts.isSatisfiesExpression(c) || ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c)) c = c.expression;
    else return false;
  }
}

const comparedTo = (c: ts.BinaryExpression, a: ts.Node, other: (x: ts.Expression) => boolean) => {
  const k = DERIVED.get(a);
  if (k === "falsy" || k === "false" || k === "neg" || k === "there") return false;
  const strict = c.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || c.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken;
  // A value derived through `?.` is undefined, not null, for an absent caller: `uid === null` is false then.
  // 369-S2-2: while a derivation is classified, a strict comparison of the read itself with `null` or
  // `undefined` proves nothing (getServerSession returns null, a `session?.user` helper undefined).
  // 324-R8-1, 324-S8-1: of a claims value it is known which of the two is left, so only that one counts.
  const ok = (x: ts.Expression, side: ts.Expression) =>
    other(x) && !(strict && NULLISH_EXPR(x) && (claimsJudged?.node === a ? emptyOf(x) !== emptyRead(side, claimsJudged) : (k === "nullish" && x.kind === ts.SyntaxKind.NullKeyword) || (classifyingDerivation && k === undefined)));
  return (readsValue(c.left, a) && ok(stripParens(c.right), c.left)) || (readsValue(c.right, a) && ok(stripParens(c.left), c.right));
};

// What an absent caller leaves in a value of the claims; absent itself when that is not known.
type EmptyForm = "null" | "undefined";
const emptyOf = (x: ts.Expression): EmptyForm => (x.kind === ts.SyntaxKind.NullKeyword ? "null" : "undefined");
// Set while ClaimsDenials asks about one of its values.
let claimsJudged: { node: ts.Node; empty?: EmptyForm } | undefined;

// The same for `x`, the value itself or a member read through it, which `?.` leaves undefined.
function emptyRead(x: ts.Node, v: { node: ts.Node; empty?: EmptyForm }): EmptyForm | undefined {
  for (let c = x; c !== v.node; c = (c as ts.PropertyAccessExpression).expression) if (ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c)) return "undefined";
  return v.empty;
}

// GitLab #2281 (369-R1-1): a value DERIVED from the read and bound to a name of its own (valuesFrom's
// derivedFrom), with what an absent caller leaves in it. "nullish": a read through the value
// (`const uid = s?.user?.id`), undefined (or a throw) for an absent caller, so it is read like the
// value itself except that a strict comparison with `null` proves nothing. "false": a boolean test
// that holds only for a present caller (`const isAdmin = s?.user?.role === "admin"`, `!!s`,
// `Boolean(s)`), exactly `false` for an absent one. "neg": a boolean test that holds whenever the
// caller is absent (`const anon = !s`, `s == null`), exactly `true` for an absent one. Both count
// through their truthiness and through a comparison with `true` or `false` (boolCompare). "falsy":
// truthy only for a present caller but of no known type (`s && s.user`, `s?.id || ""`), so only its
// truthiness counts. "there" (GitLab #3752): the other way round, truthy for an absent caller whatever it holds, like
// the `error` getUser() returns; its truthiness counts, and a comparison with null or undefined.
type DerivedKind = "nullish" | "false" | "falsy" | "neg" | "there";
const DERIVED = new WeakMap<ts.Node, DerivedKind>();

// `x` is `a` itself, through parentheses, casts and `await` only.
function isValue(x: ts.Node, a: ts.Node): boolean {
  for (let c: ts.Node = x; ; ) {
    if (c === a) return true;
    if (ts.isParenthesizedExpression(c) || ts.isAwaitExpression(c) || ts.isNonNullExpression(c) || ts.isAsExpression(c) || ts.isSatisfiesExpression(c)) c = c.expression;
    else return false;
  }
}

const readsOrIs = (x: ts.Node, a: ts.Node) => (DERIVED.get(a) === undefined || DERIVED.get(a) === "nullish" ? readsValue(x, a) : isValue(x, a));

// For a boolean derived value (`false`/`neg` kind) compared with `true` or `false` (`isAdmin === false`,
// `anon !== true`): whether the comparison holds for an absent caller. Undefined for anything else.
function boolCompare(c: ts.Expression, a: ts.Node): boolean | undefined {
  const k = DERIVED.get(a);
  if ((k !== "false" && k !== "neg") || !ts.isBinaryExpression(c) || !(EQUALITY.has(c.operatorToken.kind) || INEQUALITY.has(c.operatorToken.kind))) return undefined;
  const lit = (x: ts.Expression) => (x.kind === ts.SyntaxKind.TrueKeyword ? true : x.kind === ts.SyntaxKind.FalseKeyword ? false : undefined);
  const other = isValue(c.left, a) ? lit(stripParens(c.right)) : isValue(c.right, a) ? lit(stripParens(c.left)) : undefined;
  if (other === undefined) return undefined;
  return (other === (k === "neg")) === EQUALITY.has(c.operatorToken.kind);
}
const FALSY_LITERAL = (x: ts.Expression) =>
  NULLISH_EXPR(x) || x.kind === ts.SyntaxKind.FalseKeyword || (ts.isNumericLiteral(x) && Number(x.text) === 0) || ((ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) && x.text === "");

function presence(cond: ts.Expression, a: ts.Node): boolean {
  const c = stripParens(cond);
  const k = DERIVED.get(a);
  if (readsOrIs(c, a)) return k !== "neg" && k !== "there";
  const exact = boolCompare(c, a);
  if (exact !== undefined) return !exact;
  if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken) return absence(c.operand, a);
  if (ts.isBinaryExpression(c)) {
    const op = c.operatorToken.kind;
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) return presence(c.left, a) || presence(c.right, a);
    // `uid || ""`, `uid ?? ""`: a falsy fallback keeps the left side's truthiness.
    if ((op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) && FALSY_LITERAL(stripParens(c.right))) return presence(c.left, a);
    if (op === ts.SyntaxKind.BarBarToken) return presence(c.left, a) && presence(c.right, a);
    if (EQUALITY.has(op)) return k === "there" ? isComparedToNothing(c, a) : comparedTo(c, a, LITERAL_EXPR);
    if (INEQUALITY.has(op)) return comparedTo(c, a, NULLISH_EXPR);
    return false;
  }
  // A method called ON the value (`s?.isExpired()`, `s.can("x")`) is truthy only when the value is
  // there: undefined through `?.`, a throw without it.
  if (ts.isCallExpression(c) && ts.isPropertyAccessExpression(c.expression) && (k === undefined || k === "nullish") && readsValue(c.expression.expression, a)) return true;
  return isBooleanCall(c) && k !== "neg" && k !== "there" && readsOrIs(c.arguments[0]!, a);
}

const isBooleanCall = (c: ts.Expression): c is ts.CallExpression => ts.isCallExpression(c) && ts.isIdentifier(c.expression) && c.expression.text === "Boolean" && c.arguments.length === 1;

function absence(cond: ts.Expression, a: ts.Node): boolean {
  const c = stripParens(cond);
  const k = DERIVED.get(a);
  if ((k === "neg" || k === "there") && (isValue(c, a) || (isBooleanCall(c) && isValue(c.arguments[0]!, a)))) return true;
  const exact = boolCompare(c, a);
  if (exact !== undefined) return exact;
  if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken) return presence(c.operand, a);
  if (!ts.isBinaryExpression(c)) return false;
  const op = c.operatorToken.kind;
  if (op === ts.SyntaxKind.AmpersandAmpersandToken) return absence(c.left, a) && absence(c.right, a);
  if (op === ts.SyntaxKind.BarBarToken) return absence(c.left, a) || absence(c.right, a);
  if (EQUALITY.has(op)) return comparedTo(c, a, NULLISH_EXPR);
  if (INEQUALITY.has(op)) return k === "there" ? isComparedToNothing(c, a) : comparedTo(c, a, LITERAL_EXPR);
  return false;
}

// `a` itself compared with null or undefined, strictly or not: for a value that is there both answers are known.
const isComparedToNothing = (c: ts.BinaryExpression, a: ts.Node) =>
  (isValue(c.left, a) && NULLISH_EXPR(stripParens(c.right))) || (isValue(c.right, a) && NULLISH_EXPR(stripParens(c.left)));

// GitLab #1964 fix rounds 2 and 3 (327-R1-2, 327-S1-1, 327-R2-3, 327-S2-2): when the check `a` and
// the purge `e` share a statement, the decision is taken at their LOWEST COMMON ANCESTOR, on the
// child holding the purge. Nothing below that ancestor refuses: a branch, loop, try, switch or
// callback under an accepted child runs, or is created, only after the check passed. At the ancestor
// the condition is read by polarity: an `if`'s then-branch, a `?:`'s true arm, the right of `&&` and a
// loop body need presence(cond); an else-branch, a false arm and the right of `||` need absence(cond)
// (`s == undefined || purge`); `??`, a `try`, a `switch`, a catch clause and a function
// (`.then(() => purge)`, a disclosed conservative report) refuse; anything else (a comma, an
// assignment, call arguments, a literal, a declaration list) runs after the check and accepts, unless
// `conditionOnly` says the check itself may not have run. A check that `denies` on its own
// (`requireUser()`) has guarded whatever runs after it was evaluated, so for it the question is only
// whether the side holding `e` implies that it ran: any condition that evaluated it, or the truthy side
// of an `&&` chain it is a conjunct of (`if (tag && (await requireUser()).id === owner)`).
function purgeOnCheckedPath(a: ts.Node, e: ts.Node, conditionOnly = false, denies = false): boolean {
  const ran = (cond: ts.Expression): boolean => {
    const c = stripParens(cond);
    if (ts.isBinaryExpression(c) && c.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return encloses(c.left, a) ? ran(c.left) : encloses(c.right, a) && ran(c.right);
    if (!encloses(c, a)) return false;
    for (let child: ts.Node = a, q = a.parent; q && child !== c; child = q, q = q.parent) {
      if (ts.isBinaryExpression(q) && child === q.right && q.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return false;
    }
    return true;
  };
  const presence_ = (cond: ts.Expression) => (denies ? ran(cond) : presence(cond, a));
  const absence_ = (cond: ts.Expression) => (denies ? !conditionOnly && encloses(cond, a) : absence(cond, a));
  let child: ts.Node = e;
  let p: ts.Node | undefined = e.parent;
  while (p && !encloses(p, a)) {
    child = p;
    p = p.parent;
  }
  if (!p || ts.isFunctionLike(child)) return false;
  if (ts.isIfStatement(p)) return child === p.thenStatement ? presence_(p.expression) : child === p.elseStatement && absence_(p.expression);
  if (ts.isConditionalExpression(p)) return child === p.whenTrue ? presence_(p.condition) : child === p.whenFalse && absence_(p.condition);
  if (ts.isBinaryExpression(p)) {
    const op = p.operatorToken.kind;
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) return child === p.right && presence_(p.left);
    if (op === ts.SyntaxKind.BarBarToken) return child === p.right && absence_(p.left);
    return !conditionOnly && !SHORT_CIRCUIT.has(op);
  }
  if (ts.isWhileStatement(p)) return child === p.statement && presence_(p.expression);
  if (ts.isForStatement(p)) return child === p.statement && p.condition !== undefined && presence_(p.condition);
  if (ts.isDoStatement(p) || ts.isForInStatement(p) || ts.isForOfStatement(p)) return false;
  if (ts.isTryStatement(p) || ts.isSwitchStatement(p) || ts.isCaseBlock(p) || ts.isCaseClause(p) || ts.isDefaultClause(p) || ts.isCatchClause(p)) return false;
  return !conditionOnly;
}

// GitLab #2210: a call that checks the caller, and what that call can do on its own.
interface CheckSite {
  call: ts.CallExpression;
  name: string;
  // It only returns the caller's identity (`auth()`, `getServerSession()`, a helper that does not deny),
  // so it stops nothing itself: its position is the first denial that acts on its result.
  reads: boolean;
  // It returns a promise: until awaited, the code after it runs whatever the check decides.
  async: boolean;
  // 356-S1-1: for a read whose result is an object even for an anonymous caller, the property path to
  // the part that is empty for one: `data.user` (`supabase.auth.getUser()`), `data.session`
  // (`supabase.auth.getSession()`), `userId` (Clerk's `auth()`). Empty when the result itself is
  // null for an anonymous caller (`getServerSession()`, NextAuth v5's `auth()`).
  envelope: readonly string[];
  // GitLab #2281 (369-R1-3): the call reads the caller's session (SESSION_READER), as opposed to a call
  // AUTH_PATTERN's `auth()` alternative matches by name alone (`createOAuth()`, `basicAuth()`). Only a
  // session read gets the client text that says the action reads the session.
  session: boolean;
  // GitLab #2355: for a Supabase getSession, the calls that verify its token. The cookie proves nothing
  // until one of them has run.
  verifiers?: readonly ts.CallExpression[];
  // GitLab #2355: for a session read chained through `.then(…)`, the read itself. `call` is the `then` call.
  chainOf?: CheckSite;
}

// GitLab #2355: the site at its verifier, when every call that verifies its token comes after `e`; the site
// itself otherwise. A verifier in a nested function has no position to compare, so it leaves the site alone.
function decidedAt(c: CheckSite, e: ts.Node, fn: ts.Node): CheckSite {
  const first = c.verifiers?.[0];
  if (first === undefined || !c.verifiers!.every((v) => v.getStart() >= e.getEnd() && enclosingFunction(v, fn) === undefined)) return c;
  return { ...c, call: first, name: calleeName(first), reads: false, verifiers: undefined };
}

// The calls that read the caller's session: NextAuth's `auth()`/`getServerSession()`, Clerk's
// `auth()`/`getAuth()`/`currentUser()`, supabase-js `auth.getUser()`/`auth.getClaims()`/`auth.getSession()`, and the
// conventional `getCurrentUser()`; by its own name or the name it is imported under.
const SESSION_READER = /^(auth|getAuth|currentUser|getCurrentUser|getUser|getClaims|getSession|getServerSession|unstable_getServerSession)$/;
const SESSION_CALL_TEXT = /(?:^|[^\w$])(auth|getAuth|currentUser|getCurrentUser|getServerSession|unstable_getServerSession)\s*\(|\.auth\.(getUser|getClaims|getSession)\s*\(/;

function readsSession(sf: ts.SourceFile, call: ts.CallExpression): boolean {
  if (SESSION_READER.test(calleeName(call))) return true;
  const c = call.expression;
  const imported = ts.isIdentifier(c) ? importOf(sf, c.text)?.imported : undefined;
  return imported !== undefined && SESSION_READER.test(imported);
}

// Per the documented supabase-js and Clerk APIs (read, not run live): `getUser()`/`getSession()`
// resolve to `{ data: { user | session }, error }` with `data.user`/`data.session` null for a signed-out
// caller, and Clerk's `auth()`/`getAuth()` return an object whose `userId` is null; NextAuth v5's
// `auth()` returns null itself. 356-S3-1 (round 6): a reader AUTH_PATTERN accepts through its `auth()`
// alternative (`auth()`, `getAuth()`, an alias, `ns.auth()`, `this.auth()`) is NextAuth's only on
// positive identification: the callee resolves to a binding whose module, or whose own `require`/
// `import()`, is `next-auth`, `next-auth/*` or `@auth/*`, or imports one (readerKindResolver's rule).
// Clerk's the same way from `@clerk/*`. Everything else (an undeclared name, a parameter, a local
// factory, a module outside the scan, one that imports both) is unknown, and its result is read as an
// envelope whose members, not the object itself, prove a caller (`*`). Both ordering checks pass the
// resolver (actionChecks), since both place a read at the denial on its value (GitLab #2281).
const AUTH_READER = /auth$/i;

function envelopeOf(sf: ts.SourceFile, call: ts.CallExpression, kindOf?: ReaderKind): readonly string[] {
  const callee = call.expression;
  if (ts.isPropertyAccessExpression(callee) && ((ts.isPropertyAccessExpression(callee.expression) && callee.expression.name.text === "auth") || holdsAuthMember(callee.expression))) {
    if (callee.name.text === "getUser") return ["data", "user"];
    if (callee.name.text === "getSession") return ["data", "session"];
    // `getClaims()` resolves to `{ data: null }` for a signed-out caller, else `{ data: { claims, … } }`.
    if (callee.name.text === "getClaims") return ["data"];
  }
  if (kindOf === undefined || !AUTH_READER.test(calleeName(call))) {
    const spec = ts.isIdentifier(callee) && callee.text !== "currentUser" ? importOf(sf, callee.text)?.spec : undefined;
    return spec !== undefined && packageKind(spec) === "clerk" ? ["userId"] : [];
  }
  const kind = readerKind(sf, callee, kindOf);
  return kind === "nextauth" ? [] : kind === "clerk" ? ["userId"] : ["*"];
}

// 324-S7-2: whether `x` is a variable holding a client's `auth` member (`const { auth } = sb`, `const auth = sb.auth`).
function holdsAuthMember(x: ts.Expression): boolean {
  const d = ts.isIdentifier(x) ? bindingOf(x) : undefined;
  if (d === undefined || d === "parameter" || !ts.isVariableDeclaration(d)) return false;
  if (ts.isIdentifier(d.name)) return d.initializer !== undefined && ts.isPropertyAccessExpression(stripParens(d.initializer)) && (stripParens(d.initializer) as ts.PropertyAccessExpression).name.text === "auth";
  return ts.isObjectBindingPattern(d.name) && d.name.elements.some((el) => ts.isIdentifier(el.name) && el.name.text === (x as ts.Identifier).text && (el.propertyName ?? el.name).getText() === "auth");
}

// The kind of the reader `callee` names: an identifier, or the object of a member call (`ns.auth()`,
// `nextAuth.auth()`), resolved to the binding in scope at the call.
function readerKind(sf: ts.SourceFile, callee: ts.Expression, kindOf: ReaderKind): AuthKind {
  const member = ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
  const target = ts.isPropertyAccessExpression(callee) ? callee.expression : callee;
  if (!ts.isIdentifier(target)) return "unknown";
  const b = bindingOf(target);
  if (b === undefined) {
    const imp = importOf(sf, target.text);
    return imp === undefined ? "unknown" : (packageKind(imp.spec) ?? kindOf(imp.spec, imp.namespace && member !== undefined ? member : imp.imported));
  }
  return b === "parameter" ? "unknown" : boundKind(sf, b, kindOf, target.text);
}

// The declaration that binds `id` where it is read: a parameter or catch variable of an enclosing
// function, or a function, class or variable declared in an enclosing block or the file. Undefined
// when only an import (or nothing) binds it.
function bindingOf(id: ts.Identifier): ts.Node | "parameter" | undefined {
  const name = id.text;
  const binds = (n: ts.BindingName) => {
    const names = new Set<string>();
    bindingNames(n, names);
    return names.has(name);
  };
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    if (ts.isFunctionLike(n) && (n as ts.SignatureDeclarationBase).parameters.some((p) => binds(p.name))) return "parameter";
    if (ts.isCatchClause(n) && n.variableDeclaration && binds(n.variableDeclaration.name)) return "parameter";
    if ((ts.isFunctionExpression(n) || ts.isClassExpression(n)) && n.name?.text === name) return n;
    if ((ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n)) && n.initializer && ts.isVariableDeclarationList(n.initializer)) {
      const d = n.initializer.declarations.find((x) => binds(x.name));
      if (d) return d;
    }
    if (!(ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n) || ts.isCaseClause(n) || ts.isDefaultClause(n))) continue;
    for (const st of n.statements) {
      if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name?.text === name) return st;
      if (!ts.isVariableStatement(st)) continue;
      const d = st.declarationList.declarations.find((x) => binds(x.name));
      if (d) return d;
    }
  }
  return undefined;
}

// The kind of a declaration, read from what it is bound to: the imported names it uses (the aliased
// import, the call a wrapper returns, the `NextAuth(…)` it destructures) and the modules it loads itself
// (`require("@clerk/nextjs/server")`, `await import("@/auth")`), each judged by the rule
// readerKindResolver applies to a module. Names of no auth library (a `db` import) say nothing; exactly
// one library is that kind, none or both is unknown.
function boundKind(sf: ts.SourceFile, decl: ts.Node, kindOf: ReaderKind, name: string): AuthKind {
  const kinds = new Set<AuthKind>();
  const add = (spec: string, imported: string) => {
    const kind = packageKind(spec) ?? kindOf(spec, imported);
    if (kind !== "unknown") kinds.add(kind);
  };
  const visit = (n: ts.Node) => {
    if (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)) {
      const imp = importOf(sf, n.text);
      if (imp !== undefined) add(imp.spec, imp.imported);
    }
    if (ts.isCallExpression(n) && (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === "require")) && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) add(n.arguments[0].text, name);
    ts.forEachChild(n, visit);
  };
  visit(decl);
  return kinds.size === 1 ? [...kinds][0]! : "unknown";
}

type AuthKind = "clerk" | "nextauth" | "unknown";
type ReaderKind = (specifier: string, name: string) => AuthKind;

function packageKind(spec: string): AuthKind | undefined {
  if (spec.startsWith("@clerk/")) return "clerk";
  if (spec === "next-auth" || spec.startsWith("next-auth/") || spec.startsWith("@auth/")) return "nextauth";
  return undefined;
}

// 356-S2-1, 356-S3-1: the kind of the module `specifier` names, read from what it imports and
// re-exports. A module that imports `@clerk/*` (an alias, a wrapper, a re-export) is Clerk's; one that
// imports `next-auth` / `next-auth/*` / `@auth/*` is NextAuth's; a module that only passes `name` on
// from another local module (`export { auth } from "./clerk2"`, `export * from "./clerk2"`, an import
// exported again) is followed one more hop, as GateResolver follows a barrel. Anything else, including
// a module outside the scan or a module that imports both, is unknown.
function readerKindResolver(sources: Map<string, ts.SourceFile>, path: string, aliases: PathAlias[]): ReaderKind {
  const allPaths = new Set(sources.keys());
  const kindAt = (from: string, specifier: string, name: string, hop: number): AuthKind => {
    const known = packageKind(specifier);
    if (known) return known;
    const target = resolveImport(from, specifier, allPaths, aliases);
    const sf = target === undefined ? undefined : sources.get(target);
    if (!sf || target === undefined) return "unknown";
    const specs = sf.statements.flatMap((st) => ((ts.isImportDeclaration(st) || ts.isExportDeclaration(st)) && st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier) ? [st.moduleSpecifier.text] : []));
    const kinds = new Set(specs.map(packageKind).filter((k): k is AuthKind => k !== undefined));
    if (kinds.size === 1) return [...kinds][0]!;
    if (kinds.size > 1 || hop >= 1) return "unknown";
    for (const st of sf.statements) {
      if (!ts.isExportDeclaration(st) || !st.moduleSpecifier || !ts.isStringLiteral(st.moduleSpecifier)) continue;
      const clause = st.exportClause;
      const el = clause && ts.isNamedExports(clause) ? clause.elements.find((e) => e.name.text === name) : undefined;
      if (!clause || el) return kindAt(target, st.moduleSpecifier.text, el?.propertyName?.text ?? name, hop + 1);
    }
    const imported = importOf(sf, name)?.spec;
    return imported === undefined ? "unknown" : kindAt(target, imported, name, hop + 1);
  };
  return (specifier, name) => kindAt(path, specifier, name, 0);
}

// The import that binds `local`: its module, the name it imports (`default` for a default import),
// and whether it is a namespace import.
function importOf(sf: ts.SourceFile, local: string): { spec: string; imported: string; namespace: boolean } | undefined {
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const spec = stmt.moduleSpecifier.text;
    const named = stmt.importClause?.namedBindings;
    if (stmt.importClause?.name?.text === local) return { spec, imported: "default", namespace: false };
    if (named && ts.isNamespaceImport(named) && named.name.text === local) return { spec, imported: local, namespace: true };
    const el = named && ts.isNamedImports(named) ? named.elements.find((e) => e.name.text === local) : undefined;
    if (el) return { spec, imported: el.propertyName?.text ?? local, namespace: false };
  }
  return undefined;
}

// AUTH_PATTERN names two kinds of call. These deny on their own (`requireUser()` throws or redirects);
// the rest (`auth()`, `getServerSession()`, `supabase.auth.getUser()`, `getCurrentUser()`) return the
// caller and deny nothing. TypeScript assertion functions are synchronous by definition, so an `assert…` call is
// taken as synchronous; any other check this pass does not resolve is taken as async, as the
// session-reading calls of every framework it reads are.
const DENYING_AUTH_CALL = /require(Auth|User|Session)|assert(Permission|Authorized)|checkAuth|verifySession/i;
const SYNC_AUTH_CALL = /(^|\.)\s*assert/i;

function calleeName(call: ts.CallExpression): string {
  const c = call.expression;
  return ts.isPropertyAccessExpression(c) ? c.name.text : ts.isIdentifier(c) ? c.text : "a call";
}

// The calls in `fn` whose callee AUTH_PATTERN names (`requireUser()`, `supabase.auth.getUser()`,
// `auth()`): the callee's text with `()`, so an argument that mentions a session name does not count.
// GitLab #2355: a call `refused` names is no check of the caller, so it is no site; one `verified` names is a
// site however its callee is spelled, since the action is credited for it. 324-S6-1: a call whose callee only
// contains a session read (a `catch` chained on it, a function called at once around it, a query it is an
// argument of) is no site of its own, since the read is one. A `then` chained on a read stays a site, for
// what its callback returns.
function authCallSites(sf: ts.SourceFile, fn: ts.Node, refused: (call: ts.CallExpression) => boolean, verified: (call: ts.CallExpression) => boolean, kindOf?: ReaderKind, pattern = AUTH_PATTERN): CheckSite[] {
  const out: CheckSite[] = [];
  const cookieReads: ts.CallExpression[] = [];
  const visit = (n: ts.Node): void => {
    if (!ts.isCallExpression(n)) return ts.forEachChild(n, visit);
    const at = out.length;
    const cookiesAt = cookieReads.length;
    visit(n.expression);
    const within = out.slice(at);
    const callee = stripLiteralsAndComments(sf, n.expression);
    const base = chainedRead(n, within);
    if (refused(n)) cookieReads.push(n);
    else if (base) out.splice(at, 0, { ...base, call: n, envelope: [], chainOf: base });
    else if (pattern.test(`${callee}()`)) {
      const contained = within.length > 0 || cookieReads.length > cookiesAt;
      if (!contained || !within.every((c) => c.session) || pattern.test(`${textWithout(sf, n.expression, [...within.map((c) => c.call), ...cookieReads.slice(cookiesAt)])}()`)) {
        const reads = !DENYING_AUTH_CALL.test(callee);
        out.splice(at, 0, { call: n, name: calleeName(n), reads, async: !SYNC_AUTH_CALL.test(callee), envelope: envelopeOf(sf, n, kindOf), session: reads && readsSession(sf, n) });
      }
    } else if (verified(n)) out.splice(at, 0, { call: n, name: calleeName(n), reads: true, async: true, envelope: ["data", "session"], session: true });
    n.arguments.forEach(visit);
  };
  visit(fn);
  return out;
}

const isFunctionValue = (n: ts.Node): n is ts.FunctionExpression | ts.ArrowFunction => ts.isFunctionExpression(n) || ts.isArrowFunction(n);

type PromiseStep = ts.CallExpression & { expression: ts.PropertyAccessExpression };
const isPromiseStep = (n: ts.Node): n is PromiseStep =>
  ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && /^(then|catch|finally)$/.test(n.expression.name.text);

// The session read of `sites` that the `then` call `n` is chained on, straight or after other promise steps.
function chainedRead(n: ts.CallExpression, sites: readonly CheckSite[]): CheckSite | undefined {
  if (!isPromiseStep(n) || n.expression.name.text !== "then") return undefined;
  let u: ts.Node = n;
  while (isPromiseStep(u)) u = stripParens(u.expression.expression);
  return sites.find((c) => c.call === u && c.session && c.reads);
}

// The code of `n` with the given calls inside it blanked out.
function textWithout(sf: ts.SourceFile, n: ts.Node, calls: readonly ts.Node[]): string {
  const start = n.getStart(sf);
  let text = stripLiteralsAndComments(sf, n);
  for (const call of calls) text = text.slice(0, call.getStart(sf) - start) + " ".repeat(call.getWidth(sf)) + text.slice(call.getEnd() - start);
  return text;
}

const skipParensUp = (n: ts.Node): ts.Node => {
  let u = n;
  while (ts.isParenthesizedExpression(u.parent)) u = u.parent;
  return u;
};

// The identifiers in `fn` that read a name `decl` binds.
function bindingReads(decl: ts.VariableDeclaration, fn: ts.Node, only?: ts.BindingName): ts.Identifier[] {
  const names = new Set<string>();
  bindingNames(only ?? decl.name, names);
  const out: ts.Identifier[] = [];
  const visit = (n: ts.Node) => {
    if (n === decl.name) return;
    if (ts.isIdentifier(n) && names.has(n.text) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) && !(ts.isPropertyAssignment(n.parent) && n.parent.name === n)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

// `await Promise.all([… call …])`: the awaited `Promise.all` call and the call's index in it.
function awaitedPromiseAll(call: ts.Node): { all: ts.CallExpression; index: number } | undefined {
  const u = skipParensUp(call);
  const arr = u.parent;
  if (!ts.isArrayLiteralExpression(arr) || !ts.isCallExpression(arr.parent) || arr.parent.arguments[0] !== arr) return undefined;
  const all = arr.parent;
  if (!(ts.isPropertyAccessExpression(all.expression) && all.expression.name.text === "all" && ts.isIdentifier(all.expression.expression) && all.expression.expression.text === "Promise")) return undefined;
  return ts.isAwaitExpression(skipParensUp(all).parent) ? { all, index: arr.elements.indexOf(u as ts.Expression) } : undefined;
}

// Where the result of the check call is known: the call itself when it is synchronous or awaited
// (or awaited through `Promise.all`), each awaited read of a name it was bound to unawaited
// (`const p = auth(); … await p`), and nowhere when it is never awaited.
// The check call with any `.catch(h)` / `.finally(h)` it is chained into (`await auth().catch(() =>
// null)`): the awaited expression whose value is the read's, or null (356-R1-3).
function settledExpr(call: ts.Node): ts.Node {
  let u = skipParensUp(call);
  while (ts.isPropertyAccessExpression(u.parent) && u.parent.expression === u && /^(catch|finally)$/.test(u.parent.name.text) && ts.isCallExpression(u.parent.parent) && u.parent.parent.expression === u.parent) u = skipParensUp(u.parent.parent);
  return u;
}

function settledAt(site: CheckSite, fn: ts.Node): ts.Node[] {
  if (!site.async) return [site.call];
  const u = settledExpr(site.call);
  if (ts.isAwaitExpression(u.parent)) return [site.call];
  const all = awaitedPromiseAll(site.call);
  if (all) return [all.all];
  if (ts.isVariableDeclaration(u.parent) && u.parent.initializer === u && ts.isIdentifier(u.parent.name)) {
    return bindingReads(u.parent, fn).filter((r) => ts.isAwaitExpression(skipParensUp(r).parent));
  }
  return [];
}

// The expressions holding a settled read's VALUE: the reads of the names it is bound to, or the
// settled node itself when it is not bound. A read awaited through `Promise.all` is bound through
// its own slot of the array pattern. 356-S1-1: for an envelope reader the value is the property its
// `envelope` path names, read off the result or off a binding or destructuring of it (`res.data.user`,
// `const { data } = …; data.user`, `const { data: { user } } = …`); the envelope itself, and any other
// property of it, is never the value, so neither its truthiness nor a read of it proves a caller.
// 356-R1-3: the value is followed through a cast (`await auth() as Session | null`, `satisfies`, `!`),
// a `?? {}` default (`const { user } = (await auth()) ?? {}`: the object is not the value, its members
// are), a `let` assigned later (`let s; s = await auth()`) up to its next reassignment, and a call it is
// handed to (`const ok = isAllowed(session)`: the call's result stands in for it). A name an inner scope
// redeclares is not the value. Returns undefined when the read's own result goes somewhere this does not
// model (spread, array or object literal, a return), so the caller keeps main's call-position answer.
function readValues(site: CheckSite, at: ts.Node, fn: ts.Node): ts.Node[] | undefined {
  if (ts.isCallExpression(at) && at !== site.call) {
    const all = awaitedPromiseAll(site.call);
    const d = skipParensUp(skipParensUp(at).parent).parent;
    if (!all || !ts.isVariableDeclaration(d) || !ts.isArrayBindingPattern(d.name)) return [];
    const slot = d.name.elements[all.index];
    return slot && ts.isBindingElement(slot) ? fromBinding(d, slot.name, site.envelope, fn, 1) : [];
  }
  return valuesFrom(at === site.call ? settledExpr(at) : at, site.envelope, fn, 0);
}

// Values that stand in for the read through a call it was handed to (`isGuest(session)`, `const ok =
// await isAllowed(session)`): the call's polarity is unknown.
const PROXY_VALUES = new WeakSet<ts.Node>();
// The calls each of them stands in through.
const PROXIED_BY = new WeakMap<ts.Node, Set<ts.Node>>();

// Whether `v` decides a condition or a short-circuit: an if/?:/loop condition or an `||`, `&&` or `??`
// operand, reached through `!`, parentheses, `await` and property reads.
function decidesCondition(v: ts.Node): boolean {
  for (let c: ts.Node = v, p = v.parent; p; c = p, p = p.parent) {
    if ((ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && c === p.expression) return true;
    if (ts.isConditionalExpression(p) && c === p.condition) return true;
    if (ts.isForStatement(p) && c === p.condition) return true;
    if (ts.isBinaryExpression(p) && SHORT_CIRCUIT.has(p.operatorToken.kind)) return true;
    if (!(ts.isParenthesizedExpression(p) || ts.isAwaitExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p) || ts.isPropertyAccessExpression(p) || (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken))) return false;
  }
  return false;
}

const pathStep = (name: string, step: string | undefined) => step !== undefined && (step === "*" || step.split("|").includes(name));

const isCast = (n: ts.Node) => ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isSatisfiesExpression(n) || ts.isNonNullExpression(n) || ts.isTypeAssertionExpression(n);

function valuesFrom(x: ts.Node, path: readonly string[], fn: ts.Node, depth: number): ts.Node[] | undefined {
  if (depth > 6) return [];
  const kind = DERIVED.get(x);
  let u = x;
  while (isCast(u.parent)) u = u.parent;
  if (ts.isAwaitExpression(u.parent)) for (u = u.parent; isCast(u.parent); ) u = u.parent;
  const p = u.parent;
  // 369-S2-1: a derived value is followed into a `const` only; a variable that can be written again is
  // not classified (the caller keeps main's answer for it, unknownUse).
  // 369-S3-1: a binding this MR follows (a derived value, an alias `const session = s`) is read only
  // where its declaration is in scope; the read's own binding keeps main's lookup.
  if (ts.isVariableDeclaration(p) && p.initializer === u) return kind === undefined || isConst(p) ? fromBinding(p, p.name, path, fn, depth + 1, kind, kind !== undefined || ts.isIdentifier(x)) : [x];
  if (ts.isBinaryExpression(p) && p.right === u && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(p.left)) {
    return kind === undefined ? readsOf(p.left.text, p.end, fn, p).flatMap((r) => valuesFrom(r, path, fn, depth + 1) ?? []) : [x];
  }
  if (kind === undefined && ts.isBinaryExpression(p) && p.left === u && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(p.operatorToken.kind) && ts.isObjectLiteralExpression(stripParens(p.right))) {
    return valuesFrom(p, path.length > 0 ? path : ["*"], fn, depth + 1);
  }
  if (ts.isCallExpression(p) && p.arguments.includes(u as ts.Expression) && !isBooleanCall(p)) {
    // 369-S2: what a call of unknown polarity returns is a proxy, and nothing is derived from it.
    const outer = followingProxy;
    followingProxy = true;
    const proxies = valuesFrom(p, [], fn, depth + 1) ?? [];
    followingProxy = outer;
    for (const v of proxies) {
      PROXY_VALUES.add(v);
      PROXIED_BY.set(v, (PROXIED_BY.get(v) ?? new Set()).add(p));
    }
    return [...(path.length === 0 ? [x] : []), ...proxies];
  }
  if (depth === 0 && (ts.isSpreadElement(p) || ts.isSpreadAssignment(p) || ts.isArrayLiteralExpression(p) || ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isReturnStatement(p))) return undefined;
  if (path.length > 0) return ts.isPropertyAccessExpression(p) && p.expression === u && pathStep(p.name.text, path[0]) ? valuesFrom(p, path.slice(1), fn, depth + 1) : [];
  return [x, ...derivedFrom(x, u, kind, fn, depth)];
}

// GitLab #2281 (369-R1-1): a value DERIVED from the value `x` and bound to a `const` of its own is
// followed as a value of its own kind (DERIVED): a read through it (`const uid = session?.user?.id`,
// `const user = (await getServerSession())?.user as User | undefined`), a test of it that holds only
// for a present caller (`const isAdmin = s?.user?.role === "admin"`, `!!s`, `Boolean(s)`, `s?.id ||
// ""`), or one that holds whenever the caller is absent (`const anon = !s`, `s == null`), and
// destructuring of a read through it (`const { id } = s?.user`). 369-S2-1, 369-S2-2, 369-S2-3: NOT
// followed, so the read keeps main's answer wherever it is used (unknownUse): a `let` or `var` (any later
// write, by assignment, destructuring, a loop head or a closure, would change it), a strict comparison
// with `null` or `undefined` (the reader may return the other one), a `?? { … }` fallback (its object
// can supply any key), a value passed through a call, a comparison with another variable, and a fallback
// that is not falsy.
const isConst = (d: ts.VariableDeclaration) => ts.isVariableDeclarationList(d.parent) && (d.parent.flags & ts.NodeFlags.Const) !== 0;
// Set while derivedFrom classifies an initializer, so comparedTo refuses the strict nullish forms there.
let classifyingDerivation = false;
let followingProxy = false;
const DERIVING_OP = new Set([ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ...EQUALITY, ...INEQUALITY]);

function derivedFrom(x: ts.Node, u: ts.Node, kindOf: DerivedKind | undefined, fn: ts.Node, depth: number): ts.Node[] {
  if (followingProxy) return [];
  let top: ts.Node = u;
  let chain = kindOf === undefined || kindOf === "nullish";
  for (;;) {
    const p = top.parent;
    if ((ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === top) top = p;
    else if (isCast(p) || ts.isAwaitExpression(p)) top = p;
    else if ((ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken) || (ts.isBinaryExpression(p) && DERIVING_OP.has(p.operatorToken.kind)) || (ts.isCallExpression(p) && isBooleanCall(p))) {
      top = p;
      chain = false;
    } else break;
  }
  const d = top.parent;
  if (top === u || !ts.isVariableDeclaration(d) || d.initializer !== top || !isConst(d)) return [];
  classifyingDerivation = true;
  const kind: DerivedKind | undefined = presence(top as ts.Expression, x) ? (chain ? "nullish" : isBooleanExpr(top as ts.Expression) ? "false" : "falsy") : absence(top as ts.Expression, x) ? "neg" : undefined;
  classifyingDerivation = false;
  return kind === undefined ? [] : fromBinding(d, d.name, [], fn, depth + 1, kind);
}

// A test whose value is a boolean: a negation, a comparison, `Boolean(…)`. `&&`, `||` and `??` pass an
// operand through and are not. Every absence() form is one, which is why "neg" is exactly `true`.
function isBooleanExpr(x: ts.Expression): boolean {
  let c = stripParens(x);
  while (ts.isAsExpression(c) || ts.isSatisfiesExpression(c) || ts.isNonNullExpression(c)) c = stripParens(c.expression);
  return (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken) || isBooleanCall(c) || (ts.isBinaryExpression(c) && (EQUALITY.has(c.operatorToken.kind) || INEQUALITY.has(c.operatorToken.kind)));
}

// GitLab #2281: a pattern that destructures the value itself (`const { id } = await getCurrentUser()`,
// not a member of an envelope) throws for an absent caller, so the pattern is a value throwsWhenEmpty
// reads as a denial where the declaration runs. 369-S1-1, 369-R3-3: not a pattern with a default
// (`{ user: { id } = {} }`, a parameter `({ id } = {}) =>` or `(x?)`), which is DEFAULTED.
const DESTRUCTURED = new WeakSet<ts.Node>();
const DEFAULTED = new WeakSet<ts.Node>();

const defaulted = (name: ts.BindingPattern) => {
  const p = name.parent;
  return ((ts.isBindingElement(p) || ts.isParameter(p)) && p.initializer !== undefined) || (ts.isParameter(p) && p.questionToken !== undefined);
};

function fromBinding(decl: ts.VariableDeclaration | ts.ParameterDeclaration, name: ts.BindingName, path: readonly string[], fn: ts.Node, depth: number, kind?: DerivedKind, scoped = kind !== undefined): ts.Node[] {
  if (ts.isIdentifier(name)) return readsOf(name.text, decl.end, fn, decl, scoped ? lexicalScope(decl) : undefined).flatMap((r) => {
    if (kind) DERIVED.set(r, kind);
    return valuesFrom(r, path, fn, depth) ?? [];
  });
  // A test of the value (`falsy`, `neg`) destructured proves nothing about its parts.
  if (kind !== undefined && kind !== "nullish") return [];
  // 369-R3-3: a default throws for a null value and absorbs an undefined one, and which of the two a
  // reader leaves is not modelled here: the pattern is a use unknownUse leaves to main's answer.
  if (path.length === 0 && defaulted(name)) DEFAULTED.add(name);
  else if (path.length === 0) DESTRUCTURED.add(name);
  const own = path.length === 0 ? [name] : [];
  if (ts.isArrayBindingPattern(name)) return own;
  return [...own, ...name.elements.flatMap((el) => {
    if (path.length === 0) return fromBinding(decl, el.name, [], fn, depth, kind, scoped);
    const key = el.propertyName ?? el.name;
    return (ts.isIdentifier(key) || ts.isStringLiteral(key)) && pathStep(key.text, path[0]) ? fromBinding(decl, el.name, path.slice(1), fn, depth, kind, scoped) : [];
  })];
}

// 369-S3-1: the block, function, catch clause or loop a declaration's name is visible in.
function lexicalScope(decl: ts.VariableDeclaration | ts.ParameterDeclaration): ts.Node {
  const list = decl.parent;
  if (!ts.isVariableDeclarationList(list)) return list;
  if (ts.isForStatement(list.parent) || ts.isForOfStatement(list.parent) || ts.isForInStatement(list.parent)) return list.parent;
  const block = (list.flags & ts.NodeFlags.BlockScoped) !== 0;
  let s: ts.Node = list;
  while (s.parent && !(block ? ts.isBlock(s) || ts.isCaseBlock(s) || ts.isSourceFile(s) : ts.isFunctionLike(s) || ts.isSourceFile(s))) s = s.parent;
  return s;
}

// Whether `scope` itself declares `name` (a block's own variables, a function's parameters, a catch
// variable) somewhere other than `origin`.
function declaresName(scope: ts.Node, name: string, origin: ts.Node): boolean {
  const names = new Set<string>();
  const add = (d: ts.VariableDeclaration | ts.ParameterDeclaration) => {
    if (d !== origin && !encloses(d, origin)) bindingNames(d.name, names);
  };
  if (ts.isBlock(scope) || ts.isSourceFile(scope)) for (const st of scope.statements) if (ts.isVariableStatement(st)) st.declarationList.declarations.forEach(add);
  if (ts.isFunctionLike(scope)) (scope as ts.SignatureDeclarationBase).parameters.forEach(add);
  if (ts.isCatchClause(scope) && scope.variableDeclaration) add(scope.variableDeclaration);
  if ((ts.isForStatement(scope) || ts.isForOfStatement(scope) || ts.isForInStatement(scope)) && scope.initializer && ts.isVariableDeclarationList(scope.initializer)) scope.initializer.declarations.forEach(add);
  return names.has(name);
}

// Reads of `name` in `fn` after `from`, up to the end of its next reassignment (a read in that
// assignment's right side still sees the old value), outside any inner scope that redeclares it, and
// inside `scope` when one is given.
function readsOf(name: string, from: number, fn: ts.Node, origin: ts.Node, scope?: ts.Node): ts.Identifier[] {
  let cut = Number.POSITIVE_INFINITY;
  const targets = new Set<ts.Node>();
  const findAssignments = (n: ts.Node) => {
    if (ts.isBinaryExpression(n) && n.pos >= from && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment && ts.isIdentifier(n.left) && n.left.text === name) {
      targets.add(n.left);
      cut = Math.min(cut, n.end);
    }
    ts.forEachChild(n, findAssignments);
  };
  findAssignments(fn);
  const out: ts.Identifier[] = [];
  const visit = (n: ts.Node) => {
    // GitLab #2281: a name an initializer reads (`const session = s`) is a read; the name a declaration
    // or binding element declares is not.
    const declared = (ts.isBindingElement(n.parent) && (n.parent.name === n || n.parent.propertyName === n)) || (ts.isVariableDeclaration(n.parent) && n.parent.name === n);
    if (ts.isIdentifier(n) && n.text === name && n.pos >= from && n.end <= cut && (scope === undefined || encloses(scope, n)) && !targets.has(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) && !(ts.isPropertyAssignment(n.parent) && n.parent.name === n) && !declared) {
      let shadowed = false;
      for (let a = n.parent; a && a !== fn.parent && !shadowed; a = a.parent) if (!encloses(a, origin) && declaresName(a, name, origin)) shadowed = true;
      if (!shadowed) out.push(n);
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

// Whether a call made by the action denies on its own. Known assertions (`assert`, `invariant`, `ok`,
// `assert.ok`) always count; a helper this pass resolves counts when it can deny (#1439) or is declared
// `asserts` (356-R1-3). The resolver comes from the caller, which knows the file. GitLab #2281
// (369-S1-2): `bareStops` is false outside Next. Only Next's `redirect`, `permanentRedirect`,
// `notFound`, `forbidden` and `unauthorized` throw; Remix's and React Router's `redirect`/`json` and
// TanStack's `redirect`/`notFound` build a value that stops nothing unless it is returned or thrown,
// so a bare call there is no denial (a `return` or `throw` of it is, through alwaysStops).
// `resolves` says whether a call resolves to a declaration in the scanned tree (unknownUse). `mayDeny` says
// whether a call could stop its caller for all this pass can read (denialReach). `pattern` is the vocabulary the
// checks were found by, AUTH_PATTERN when absent. `throwsOnly`: a `return` is no stop (throwingOnly).
type DeniesCall = ((call: ts.CallExpression) => boolean) & { readonly bareStops?: boolean; readonly throwsOnly?: boolean; readonly resolves?: (call: ts.CallExpression) => boolean; readonly mayDeny?: (call: ts.CallExpression) => boolean; readonly pattern?: RegExp };
const KNOWN_ASSERTION = /^(assert|invariant|ok|assert\.ok|assert\.strict)$/;
const noResolver: DeniesCall = () => false;

// GitLab #3833: `dc` for the question whether a stop leaves its function as an exception or a rejected promise: a
// `return` does so only when what it returns does (`return redirect("/login")`, `return Promise.reject(e)`).
const throwingOnly = (dc: DeniesCall): DeniesCall =>
  Object.assign((call: ts.CallExpression) => dc(call) || DENYING_AUTH_CALL.test(call.expression.getText()) || call.expression.getText() === "Promise.reject", { bareStops: dc.bareStops, pattern: dc.pattern, resolves: dc.resolves, mayDeny: dc.mayDeny, throwsOnly: true });

// 356-S1-2: whether `s` ends the action on every path through it: a `return` or `throw`, a framework
// denial call (`redirect`, `notFound`, `forbidden`, `unauthorized`) or a resolved helper that can deny,
// an if/else whose arms both stop, or a try that stops unless its catch swallows the stop. A stop
// nested under a further condition, or inside `try { redirect() } catch {}`, does not count.
function alwaysStops(s: ts.Statement, dc: DeniesCall): boolean {
  if (ts.isBlock(s)) return s.statements.some((st) => alwaysStops(st, dc));
  if (ts.isThrowStatement(s)) return true;
  if (ts.isReturnStatement(s)) return dc.throwsOnly !== true || (s.expression !== undefined && stopsExpr(s.expression, dc));
  // What a `void` drops rejects nothing.
  if (ts.isExpressionStatement(s)) return !(dc.throwsOnly === true && ts.isVoidExpression(s.expression)) && stopsExpr(s.expression, dc);
  if (ts.isIfStatement(s)) return s.elseStatement !== undefined && alwaysStops(s.thenStatement, dc) && alwaysStops(s.elseStatement, dc);
  if (ts.isTryStatement(s)) return (s.finallyBlock !== undefined && alwaysStops(s.finallyBlock, dc)) || (alwaysStops(s.tryBlock, dc) && (s.catchClause === undefined || alwaysStops(s.catchClause.block, dc)));
  return false;
}

function stopsExpr(x: ts.Expression, dc: DeniesCall): boolean {
  let c = stripParens(x);
  while (ts.isAwaitExpression(c) || ts.isVoidExpression(c)) c = stripParens(c.expression);
  if (ts.isCallExpression(c)) return (dc.bareStops !== false && ts.isIdentifier(c.expression) && DENIAL_CALL.test(c.expression.text)) || dc(c);
  return ts.isConditionalExpression(c) && stopsExpr(c.whenTrue, dc) && stopsExpr(c.whenFalse, dc);
}

// The denial that acts on the value `v` (356-S1-2: with the right polarity). An `if` on it whose
// then-branch always stops and whose condition holds for an absent caller (`if (!v) redirect(…)`,
// `if (v?.role !== "admin") throw …`), or whose else-branch always stops and whose condition holds
// only for a present one; `v || redirect(…)`; `v ?? notFound()`; a `?:` with a stopping arm on the
// absent side; an assertion on it (`invariant(v)`, `assert(v?.user)`) or a resolved denying helper
// handed it (`ensureUser(v)`, 356-R1-3). `if (v) return`, `if (v && v.role !== "admin") throw` and
// `v && redirect(…)` stop a present caller, not an absent one, and do not count.
function denialOn(v: ts.Node, dc: DeniesCall = noResolver): ts.Node | undefined {
  for (let c: ts.Node = v, p = v.parent; p; c = p, p = p.parent) {
    if (ts.isIfStatement(p)) {
      if (c !== p.expression) return undefined;
      const thenDenies = alwaysStops(p.thenStatement, dc) && absence(p.expression, v);
      const elseDenies = p.elseStatement !== undefined && alwaysStops(p.elseStatement, dc) && presence(p.expression, v);
      return thenDenies || elseDenies ? p : undefined;
    }
    if (ts.isBinaryExpression(p) && c === p.left && stopsExpr(p.right, dc)) {
      if (p.operatorToken.kind === ts.SyntaxKind.BarBarToken && presence(p.left, v)) return p;
      if (p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken && nullishWhenAbsent(v) && readsValue(p.left, v)) return p;
      if (p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken && DERIVED.get(v) === "there" && absence(p.left, v)) return p;
    }
    if (ts.isConditionalExpression(p) && c === p.condition) return (stopsExpr(p.whenTrue, dc) && absence(p.condition, v)) || (stopsExpr(p.whenFalse, dc) && presence(p.condition, v)) ? p : undefined;
    if (ts.isCallExpression(p) && p.arguments.includes(c as ts.Expression)) {
      const callee = p.expression.getText();
      if (KNOWN_ASSERTION.test(callee) && p.arguments[0] === c && presence(c as ts.Expression, v)) return p;
      if (dc(p) && readsOrIs(c, v)) return p;
    }
    if (isStatementList(p) || ts.isFunctionLike(p)) return undefined;
  }
  return undefined;
}

// An absent caller leaves the value null or undefined (the read itself, or a read through it), not a
// `false` or `""` (a test of it, GitLab #2281): only then does `v ?? stop()` or `v.x` stop one.
const nullishWhenAbsent = (v: ts.Node) => DERIVED.get(v) === undefined || DERIVED.get(v) === "nullish";

// A property read on the value that throws when the caller is absent (`user.id`, `session!.user`,
// `(await getCurrentUser()).id`; not `user?.id`), or a pattern that destructures it (DESTRUCTURED): an
// anonymous caller stops there as surely as on an explicit `throw`.
function throwsWhenEmpty(v: ts.Node): ts.Node | undefined {
  if (DESTRUCTURED.has(v)) return v;
  if (!nullishWhenAbsent(v)) return undefined;
  let u = skipParensUp(v);
  while (ts.isNonNullExpression(u.parent) || ts.isAwaitExpression(u.parent)) u = skipParensUp(u.parent);
  const p = u.parent;
  return (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === u && p.questionDotToken === undefined ? p : undefined;
}

// GitLab #2281 (369-R1-2): whether `e` sits in the arm of the denial `d` on `v` that runs only when the
// denial did not fire: the else of `if (!v) { return } else { e }`, the then of `if (v) { e } else
// { throw }`, the other arm of a `?:` with a stopping arm. The denial dominates `e` there although
// it does not run as an earlier statement.
function inPassingArm(d: ts.Node, v: ts.Node, e: ts.Node, dc: DeniesCall): boolean {
  if (ts.isIfStatement(d) && d.elseStatement !== undefined) {
    if (alwaysStops(d.thenStatement, dc) && absence(d.expression, v)) return encloses(d.elseStatement, e);
    if (alwaysStops(d.elseStatement, dc) && presence(d.expression, v)) return encloses(d.thenStatement, e);
  }
  if (ts.isConditionalExpression(d)) {
    if (stopsExpr(d.whenTrue, dc) && absence(d.condition, v)) return encloses(d.whenFalse, e);
    if (stopsExpr(d.whenFalse, dc) && presence(d.condition, v)) return encloses(d.whenTrue, e);
  }
  return false;
}

// GitLab #1964, #2210: whether the check `site` has decided before `e` on every path to it. A check
// that can deny counts where it settles. A read counts where a denial acting on its value runs (or
// inside `e`'s own arguments, which are read before `e` runs), or where `e` sits under a condition on
// that value. 356-R2-1, 356-S2-1: when nothing of known polarity credits the read and a call of
// unknown polarity on it decides a condition (`if (isGuest(session)) redirect(…)`, `if
// (!isAllowed(session)) return`, `if (isGuest(await getServerSession())) revalidateTag(tag)`), the
// read keeps main's call-position answer: silent for the stored-session denials, reported for the
// inline forms whose purge sits under the call.
// GitLab #2281: the data-write check places its checks here too. `inside` says which nodes are
// evaluated as part of `e` before it acts: the purge's own arguments by default; for a write, its
// arguments and builder chain (writeInside), where a check that settles also counts.
function checkGuards(site: CheckSite, e: ts.Node, fn: ts.Node, dc: DeniesCall = noResolver, inside?: (d: ts.Node) => boolean): boolean {
  const settled = settledAt(site, fn);
  if (!site.reads) return settled.some((n) => runsBefore(n, e, fn, false, true) || (inside?.(n) ?? false));
  return settled.some((at) => readGuards(site, (envelope) => readValues({ ...site, envelope }, at, fn), e, fn, dc, inside ?? ((d) => encloses(e, d)), mainDenials(site, at, fn, dc)));
}

// GitLab #2281 (374-S3-1, 374-R2-1): the values and denials main's own lookup finds for the read settled
// at `at`, as main's valuesFrom, fromBinding and throwsWhenEmpty find them: the read's own binding, a
// later assignment, a `?? {}` default, an envelope path and a call it is handed to, with a denial acting
// on such a value or a property read on it through parentheses and `!`. Not an alias, a derived value,
// a destructuring or a read through `await`, which only this MR follows.
function mainDenials(site: CheckSite, at: ts.Node, fn: ts.Node, dc: DeniesCall): Set<ts.Node> {
  const out = new Set<ts.Node>();
  const add = (envelope: readonly string[]) => {
    for (const v of mainReadValues({ ...site, envelope }, at, fn)) {
      out.add(v);
      const d = denialOn(v, dc);
      if (d !== undefined) out.add(d);
      let u = skipParensUp(v);
      while (ts.isNonNullExpression(u.parent)) u = skipParensUp(u.parent);
      const p = u.parent;
      if ((ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === u && p.questionDotToken === undefined) out.add(p);
    }
  };
  add(site.envelope);
  if (site.envelope[0] === "*") add([]);
  return out;
}

function mainReadValues(site: CheckSite, at: ts.Node, fn: ts.Node): ts.Node[] {
  if (ts.isCallExpression(at) && at !== site.call) {
    const all = awaitedPromiseAll(site.call);
    const d = skipParensUp(skipParensUp(at).parent).parent;
    if (!all || !ts.isVariableDeclaration(d) || !ts.isArrayBindingPattern(d.name)) return [];
    const slot = d.name.elements[all.index];
    return slot && ts.isBindingElement(slot) ? mainFromBinding(d, slot.name, site.envelope, fn, 1) : [];
  }
  return mainValuesFrom(at === site.call ? settledExpr(at) : at, site.envelope, fn, 0) ?? [];
}

function mainValuesFrom(x: ts.Node, path: readonly string[], fn: ts.Node, depth: number): ts.Node[] | undefined {
  if (depth > 6) return [];
  let u = x;
  while (isCast(u.parent)) u = u.parent;
  if (ts.isAwaitExpression(u.parent)) for (u = u.parent; isCast(u.parent); ) u = u.parent;
  const p = u.parent;
  if (ts.isVariableDeclaration(p) && p.initializer === u) return mainFromBinding(p, p.name, path, fn, depth + 1);
  if (ts.isBinaryExpression(p) && p.right === u && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(p.left)) {
    return mainReads(p.left.text, p.end, fn, p).flatMap((r) => mainValuesFrom(r, path, fn, depth + 1) ?? []);
  }
  if (ts.isBinaryExpression(p) && p.left === u && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(p.operatorToken.kind) && ts.isObjectLiteralExpression(stripParens(p.right))) {
    return mainValuesFrom(p, path.length > 0 ? path : ["*"], fn, depth + 1);
  }
  if (ts.isCallExpression(p) && p.arguments.includes(u as ts.Expression) && !isBooleanCall(p)) return [...(path.length === 0 ? [x] : []), ...(mainValuesFrom(p, [], fn, depth + 1) ?? [])];
  if (depth === 0 && (ts.isSpreadElement(p) || ts.isSpreadAssignment(p) || ts.isArrayLiteralExpression(p) || ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isReturnStatement(p))) return undefined;
  if (path.length > 0) return ts.isPropertyAccessExpression(p) && p.expression === u && pathStep(p.name.text, path[0]) ? mainValuesFrom(p, path.slice(1), fn, depth + 1) : [];
  return [x];
}

function mainFromBinding(decl: ts.VariableDeclaration, name: ts.BindingName, path: readonly string[], fn: ts.Node, depth: number): ts.Node[] {
  if (ts.isIdentifier(name)) return mainReads(name.text, decl.end, fn, decl).flatMap((r) => mainValuesFrom(r, path, fn, depth) ?? []);
  if (ts.isArrayBindingPattern(name)) return [];
  return name.elements.flatMap((el) => {
    if (path.length === 0) return mainFromBinding(decl, el.name, [], fn, depth);
    const key = el.propertyName ?? el.name;
    return (ts.isIdentifier(key) || ts.isStringLiteral(key)) && pathStep(key.text, path[0]) ? mainFromBinding(decl, el.name, path.slice(1), fn, depth) : [];
  });
}

// Main's readsOf: an identifier in a declaration or binding element, an initializer's included, is no read.
const mainReads = (name: string, from: number, fn: ts.Node, origin: ts.Node) =>
  readsOf(name, from, fn, origin).filter((r) => !ts.isVariableDeclaration(r.parent) && !ts.isBindingElement(r.parent));

// Whether a denial acting on the value of the read `site` has run before `e`. `valuesOf` gives the
// value's expressions for an envelope path (readValues for a settled read, the parameter a read hands
// its result to for a callback).
function readGuards(site: CheckSite, valuesOf: (envelope: readonly string[]) => ts.Node[] | undefined, e: ts.Node, fn: ts.Node, dc: DeniesCall, inside: (d: ts.Node) => boolean, mains: ReadonlySet<ts.Node>): boolean {
  const denies = (d: ts.Node | undefined, v?: ts.Node) => d !== undefined && (runsBefore(d, e, fn, false, false, !mains.has(d)) || inside(d) || (v !== undefined && inPassingArm(d, v, e, dc)));
  const values = valuesOf(site.envelope);
  if (values === undefined) return runsBefore(site.call, e, fn);
  if (values.some((v) => !PROXY_VALUES.has(v) && (runsBefore(v, e, fn, true, false, !mains.has(v)) || denies(denialOn(v, dc), v) || denies(throwsWhenEmpty(v), v)))) return true;
  // 356-S3-1: for a reader of unknown kind (`*`) the object proves nothing as a condition the purge
  // sits under, but a denial on it with the right polarity (`if (!s) redirect(…)`) keeps main's
  // answer for the stored denial forms: credited, as main credited the read before the purge.
  if (site.envelope[0] === "*" && (valuesOf([]) ?? []).some((v) => !PROXY_VALUES.has(v) && denies(denialOn(v, dc), v))) return true;
  return values.some((v) => PROXY_VALUES.has(v) && decidesCondition(v)) && runsBefore(site.call, e, fn);
}

// GitLab #2201 (356-R1-2): a write's receiver must look like a database handle, not merely carry a
// MUTATION_PATTERN method name: a `.from(…)` query chain (Supabase, Drizzle, Knex), a handle or
// model under a database name (`db.post`, `prisma.user`, `ctx.db`, `ordersRepo`), or the parameter of
// a callback passed to `transaction`/`$transaction`. `cookies().delete("org")`, `cookieStore.delete`,
// an LRU `cache.delete(id)` and a `Set` are not writes. A database client under another name is left
// out, so the ordering check stays silent on it, as main was.
const DB_RECEIVER_NAME = /^(db|prisma|orm|knex|sql|database|drizzle|tx|trx)$|(Db|DB|Repo|Repository|Dao|Prisma)$/;

function transactionParams(fn: ts.Node): Set<string> {
  const out = new Set<string>();
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && /^\$?transaction$/.test(calleeName(n))) {
      for (const arg of n.arguments) if (ts.isFunctionLike(arg)) for (const p of (arg as ts.SignatureDeclarationBase).parameters) bindingNames(p.name, out);
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

function isDbReceiver(recv: ts.Expression, txParams: ReadonlySet<string>): boolean {
  for (let r: ts.Expression = recv; ; ) {
    if (ts.isCallExpression(r)) {
      if (calleeName(r) === "from") return true;
      r = r.expression;
    } else if (ts.isPropertyAccessExpression(r)) {
      if (DB_RECEIVER_NAME.test(r.name.text)) return true;
      r = r.expression;
    } else if (ts.isParenthesizedExpression(r) || ts.isAwaitExpression(r) || ts.isNonNullExpression(r)) {
      r = r.expression;
    } else {
      return ts.isIdentifier(r) && (DB_RECEIVER_NAME.test(r.text) || txParams.has(r.text));
    }
  }
}

// GitLab #2201: the action's data writes in source order. A write inside a function the action only
// defines (a local helper bound to a name) runs where that helper is called, which this pass does not
// follow, so it is left out; a callback passed straight to a call (`db.transaction(async (tx) => …)`,
// `.map(…)`) runs there and counts.
// `everywhere` takes those in too: unguardedWrite places them at the calls of the helper (324-R6-1).
function writeSites(fn: ts.Node, everywhere = false): ts.CallExpression[] {
  const txParams = transactionParams(fn);
  const out: ts.CallExpression[] = [];
  const visit = (n: ts.Node) => {
    if (!everywhere && n !== fn && ts.isFunctionLike(n)) {
      const u = skipParensUp(n);
      if (!((ts.isCallExpression(u.parent) || ts.isNewExpression(u.parent)) && (u.parent.expression === u || u.parent.arguments?.includes(u as ts.Expression)))) return;
    }
    if (passedOnly) {
      if (ts.isCallExpression(n) && PASSED_OPEN.has(n)) out.push(n);
    } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && (MUTATION_PATTERN.test(`.${n.expression.name.text}(`) || DB_WRITE_VERB.test(n.expression.name.text)) && isDbReceiver(n.expression.expression, txParams)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out.sort((x, y) => x.getStart() - y.getStart());
}

// GitLab #3685: a write in a function the action hands to a call by its name (`items.map(save)`,
// `Array.from(items, save)`, `each(items, save)`, `save.bind(null)` as an argument) runs when that call runs it.
// Read here: a name that is a function declared once at the top level of the action's own file and whose own
// writes are reported when its body is judged as an action's is (judgeWrites). The call that receives the name
// is then a write its action reaches.
// 419-R1-1, 419-S1-1: such a call never joins the action's own writes. The action's own writes are judged first,
// with no call marked, exactly as before this change, and a report they draw is kept. Only when they draw none are
// the marked calls judged, and then alone (`passedOnly`): placed where they stand, so a caller check the action
// makes before one still guards it. A passed call can add a report and never remove one.
// Not read: a function imported from another file, a method (`repo.save`, `this.save`), a name bound to the
// function first (`const f = save`), a name the action declares itself, a function handed to a call whose own
// name holds a word of AUTH_PATTERN (`requireUser(save)`), all GitLab #3825; and a write behind a direct call
// (`await save(x)`), GitLab #2288.
// `rejected` (GitLab #3833): of the functions handed to the call, one that runs when the promise rejects.
interface PassedHanded { fn: ts.Node; name: string; inner: ts.CallExpression; arg: ts.Expression }
interface PassedWrite extends PassedHanded { rejected?: PassedHanded }
// The receiving calls that are a write their action reaches, set by passedOpenWrites before they are judged.
const PASSED_OPEN = new WeakMap<ts.CallExpression, PassedWrite>();
// Which writes writeSites gives: an action's own, or (while judgeWrites judges the passed calls) only the marked calls.
let passedOnly = false;
function withPassedOnly<T>(value: boolean, run: () => T): T {
  const before = passedOnly;
  passedOnly = value;
  try {
    return run();
  } finally {
    passedOnly = before;
  }
}
const MODULE_FUNCTIONS = new WeakMap<ts.SourceFile, Map<string, ts.Node | undefined>>();
interface PassedCandidate { call: ts.CallExpression; fn: ts.Node; name: string; arg: ts.Expression }
const PASSED_CANDIDATES = new WeakMap<ts.Node, PassedCandidate[]>();
// Per function: whether its writes are reported on their own, and the first of them, read once (419-S1-2).
type PassedVerdict = { inner: ts.CallExpression | undefined } | "judging";
const PASSED_VERDICTS = new WeakMap<GateResolver, Map<ts.Node, PassedVerdict>>();
const WRITES_ITSELF = new WeakMap<ts.Node, boolean>();

// Whether the action's own body writes: the test the write check and the purge check scope an action by.
function writesItself(sf: ts.SourceFile, action: ts.Node): boolean {
  const known = WRITES_ITSELF.get(action);
  if (known !== undefined) return known;
  const answer = withPassedOnly(false, () => (isDbMutationChain(stripLiteralsAndComments(sf, action)) && !onlyBuiltinCollectionMutations(sf, action)) || hasDbVerbWrite(action));
  WRITES_ITSELF.set(action, answer);
  return answer;
}

// The functions declared at the top level of a file, by name; a name declared twice is none.
function moduleFunctions(sf: ts.SourceFile): Map<string, ts.Node | undefined> {
  const known = MODULE_FUNCTIONS.get(sf);
  if (known) return known;
  const out = new Map<string, ts.Node | undefined>();
  const add = (name: string, fn: ts.Node | undefined) => out.set(name, out.has(name) ? undefined : fn);
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) add(st.name.text, st.body ? st : undefined);
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) continue;
        const init = d.initializer && stripParens(d.initializer);
        add(d.name.text, init && (st.declarationList.flags & ts.NodeFlags.Const) !== 0 && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) ? init : undefined);
      }
    } else if (ts.isClassDeclaration(st) && st.name) add(st.name.text, undefined);
    else if (ts.isImportDeclaration(st)) {
      const clause = st.importClause;
      if (clause?.name) add(clause.name.text, undefined);
      if (clause?.namedBindings) for (const b of ts.isNamedImports(clause.namedBindings) ? clause.namedBindings.elements : [clause.namedBindings]) add(b.name.text, undefined);
    }
  }
  MODULE_FUNCTIONS.set(sf, out);
  return out;
}

// Each call in `action` that is handed a top-level function of the file by name, in one walk of the action.
function passedCandidates(sf: ts.SourceFile, action: ts.Node): PassedCandidate[] {
  const known = PASSED_CANDIDATES.get(action);
  if (known) return known;
  const top = moduleFunctions(sf);
  const declared = new Set<string>();
  const uses: Omit<PassedCandidate, "fn">[] = [];
  const visit = (n: ts.Node) => {
    if ((ts.isVariableDeclaration(n) || ts.isParameter(n) || ts.isBindingElement(n) || ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isClassDeclaration(n)) && n !== action && n.name && ts.isIdentifier(n.name)) declared.add(n.name.text);
    if (ts.isCallExpression(n) && !AUTH_PATTERN.test(calleeName(n))) {
      for (const arg of n.arguments) {
        const a = stripParens(arg);
        const bound = ts.isCallExpression(a) && ts.isPropertyAccessExpression(a.expression) && a.expression.name.text === "bind" ? stripParens(a.expression.expression) : a;
        if (ts.isIdentifier(bound) && top.get(bound.text) !== undefined) uses.push({ call: n, name: bound.text, arg });
      }
    }
    ts.forEachChild(n, visit);
  };
  if (top.size > 0) ts.forEachChild(action, visit);
  const out = uses.filter((u) => !declared.has(u.name) && top.get(u.name) !== action).map((u) => ({ ...u, fn: top.get(u.name)! }));
  PASSED_CANDIDATES.set(action, out);
  return out;
}

// Marks each such call of `action` that receives a function whose own writes are reported, and gives them.
// A function is judged once for a scan (per resolver), and its first write is kept with the verdict. The functions
// a function hands on by name are judged before it, deepest first and from a list, not by a call within a call: a
// long chain of them costs no stack. A function met again while it is being judged (two that hand each other on)
// is not a write there. 419-R1-5: a call is decided once, over every function it receives.
function passedOpenWrites(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], bareStops: boolean): ts.CallExpression[] {
  const candidates = passedCandidates(sf, action);
  if (candidates.length === 0) return [];
  const verdicts = PASSED_VERDICTS.get(gates) ?? new Map<ts.Node, PassedVerdict>();
  PASSED_VERDICTS.set(gates, verdicts);
  const stack: { fn: ts.Node; next: ts.Node[] }[] = [];
  const open = (fn: ts.Node) => {
    verdicts.set(fn, "judging");
    stack.push({ fn, next: passedCandidates(sf, fn).map((c) => c.fn).reverse() });
  };
  for (const { fn: root } of candidates) {
    if (!verdicts.has(root)) open(root);
    while (stack.length > 0) {
      const top = stack[stack.length - 1]!;
      const next = top.next.pop();
      if (next !== undefined) {
        if (!verdicts.has(next)) open(next);
        continue;
      }
      stack.pop();
      // Everything `top.fn` hands on is judged by now, so judgeWrites marks its calls and settles nothing more.
      const judged = judgeWrites(sources, sf, path, top.fn, gates, aliases, bareStops);
      verdicts.set(top.fn, { inner: judged.reported ? firstWrite(sf, top.fn, judged) : undefined });
    }
  }
  const out: ts.CallExpression[] = [];
  const decided = new Set<ts.CallExpression>();
  for (const { call } of candidates) {
    if (decided.has(call)) continue;
    decided.add(call);
    const open = candidates.filter((c) => c.call === call && innerOf(verdicts.get(c.fn)) !== undefined);
    const handed = (c: PassedCandidate): PassedHanded => ({ fn: c.fn, name: c.name, inner: innerOf(verdicts.get(c.fn))!, arg: c.arg });
    const rejected = open.find((c) => rejectionStep(c.arg) !== undefined);
    if (open[0] === undefined) PASSED_OPEN.delete(call);
    else {
      PASSED_OPEN.set(call, { ...handed(open[0]), rejected: rejected && handed(rejected) });
      out.push(call);
    }
  }
  return out;
}

const innerOf = (v: PassedVerdict | undefined): ts.CallExpression | undefined => (v === undefined || v === "judging" ? undefined : v.inner);

// The write a reported function is named by: the write behind the first call it hands a function to, the write
// its judgement found unguarded (419-R2-1, 419-S2-1: not the first in the text, which may stand behind a check),
// or, where the judgement names no single write, its first write or the first mutation-named call.
function firstWrite(sf: ts.SourceFile, fn: ts.Node, judged: WriteJudgement): ts.CallExpression | undefined {
  if (judged.passed) return PASSED_OPEN.get(judged.passed)?.inner;
  if (!writesItself(sf, fn)) return undefined;
  if (typeof judged.verdict === "object") return judged.verdict.write.call;
  return withPassedOnly(false, () => writeSites(fn, true)[0]) ?? calledSites(fn).find((s) => MUTATION_PATTERN.test(`.${s.name}(`) || DB_WRITE_VERB.test(s.name))?.node;
}

// The sentence that names a write the action reaches through a function it passes by name. 419-R1-4: it says what
// was found, that no caller check in the function runs before the write on every path, not that there is none.
function passedWriteClause(sf: ts.SourceFile, action: string, call: ts.CallExpression | undefined, refused: boolean): string {
  const open = call && PASSED_OPEN.get(call);
  if (!call || !open) return "";
  const passed = (refused ? open.rejected : undefined) ?? open;
  const line = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const verb = ts.isPropertyAccessExpression(passed.inner.expression) ? passed.inner.expression.name.text : calleeName(passed.inner);
  return ` The write (\`${verb}\`, line ${line(passed.inner)}) is reached through \`${passed.name}\`, which \`${action}\` hands by name to the call at line ${line(call)}. No caller check was found to run before that write on every path, in \`${passed.name}\`${refused ? "" : " or before that call"}. (GitLab #3685.)`;
}

// A write as it runs (356-R1-1). A query builder is lazy until it is awaited or given `.then`, so
// `top` is the call at the head of its chain (`db.from(…).update(…).eq(…)`) and `at` is where it runs:
// the chain itself, or the first use of a name the unawaited chain was bound to (`const q = …; await
// requireUser(); await q`). A bare `db.x.delete(…);` statement is taken to run where it stands.
interface WriteSite {
  call: ts.CallExpression;
  verb: string;
  top: ts.Node;
  at: ts.Node;
  // The argument of `at` that holds the write, for one in a function handed to that call by name.
  via?: ts.Node;
}

const functionBetween = (inner: ts.Node, outer: ts.Node): boolean => {
  for (let n = inner.parent; n && n !== outer; n = n.parent) if (ts.isFunctionLike(n)) return true;
  return false;
};

function enclosingFunction(n: ts.Node, fn: ts.Node): ts.Node | undefined {
  for (let p = n.parent; p && p !== fn; p = p.parent) if (ts.isFunctionLike(p)) return p;
  return undefined;
}

function writeSiteOf(w: ts.CallExpression, fn: ts.Node): WriteSite | undefined {
  let top: ts.Node = w;
  let runsNow = false;
  for (;;) {
    const up = skipParensUp(top);
    const p = up.parent;
    if (!(ts.isPropertyAccessExpression(p) && p.expression === up && ts.isCallExpression(p.parent) && p.parent.expression === p)) break;
    if (/^(then|catch|finally)$/.test(p.name.text)) runsNow = true;
    top = p.parent;
  }
  let u = skipParensUp(top);
  while (ts.isAsExpression(u.parent) || ts.isNonNullExpression(u.parent) || ts.isSatisfiesExpression(u.parent)) u = skipParensUp(u.parent);
  const passed = passedOnly ? PASSED_OPEN.get(w) : undefined;
  const inner = passed?.inner ?? w;
  const verb = ts.isPropertyAccessExpression(inner.expression) ? inner.expression.name.text : calleeName(inner);
  const p = u.parent;
  if (!runsNow && ts.isVariableDeclaration(p) && p.initializer === u && ts.isIdentifier(p.name)) {
    const first = bindingReads(p, fn).filter((r) => r.pos > p.end)[0];
    return first ? { call: w, verb, top, at: first, via: (passed?.rejected ?? passed)?.arg } : undefined;
  }
  return { call: w, verb, top, at: top, via: (passed?.rejected ?? passed)?.arg };
}

// `call` is the callee of `g`, or the receiver its callee is read from (`requireUser().then(cb)`).
function calleeReaches(g: ts.CallExpression, call: ts.Node): boolean {
  for (let e: ts.Node = g; ; ) {
    if (e === call) return true;
    if (ts.isCallExpression(e) || ts.isPropertyAccessExpression(e) || ts.isParenthesizedExpression(e) || ts.isAwaitExpression(e)) e = e.expression;
    else return false;
  }
}

// GitLab #3833: the promise step that runs its argument `arg` when the promise rejects: any argument of `catch` or
// `finally`, or one of `then` past the first.
function rejectionStep(arg: ts.Node): PromiseStep | undefined {
  const u = skipParensUp(arg);
  const step = u.parent;
  return isPromiseStep(step) && step.expression !== u && !(step.expression.name.text === "then" && step.arguments[0] === u) ? step : undefined;
}

// The promise steps whose rejection handler the write `ws` sits in, or is handed by name as, innermost first.
function rejectionStepsOf(ws: WriteSite, fn: ts.Node): PromiseStep[] {
  const out: PromiseStep[] = [];
  for (let h: ts.Node | undefined = ws.via ?? enclosingFunction(ws.at, fn); h; h = enclosingFunction(h, fn)) {
    const step = rejectionStep(h);
    if (step) out.push(step);
  }
  return out;
}

// Whether the promise `x` settles by the check `call`: `x` is that call, a promise step on such a promise or with the
// check in a function it is handed, a function called at once that makes the check, or a `Promise.all`/`Promise.race`
// over one. A `Promise.allSettled` over one settles by it too, though only a `finally` then runs (rejects). A check
// awaited on the way (`load(await requireUser())`) is none of these: it throws before there is a promise to handle.
function settlesBy(x: ts.Node, call: ts.Node): boolean {
  for (let e = x; encloses(e, call); ) {
    if (e === call) return true;
    if (isCast(e)) e = (e as ts.ParenthesizedExpression).expression;
    else if (!ts.isCallExpression(e)) return false;
    else if (isFunctionValue(stripParens(e.expression))) return encloses(e.expression, call);
    else if (isPromiseStep(e)) {
      if (e.arguments.some((a) => encloses(a, call))) return true;
      e = e.expression.expression;
    } else {
      const list = /^Promise\.(all|race|allSettled)$/.test(e.expression.getText()) ? e.arguments[0] : undefined;
      const held = list && ts.isArrayLiteralExpression(list) ? list.elements.find((el) => encloses(el, call)) : undefined;
      if (held === undefined) return false;
      e = held;
    }
  }
  return false;
}

// Whether what is thrown at `n` (for `promise`, what the promise `n` rejects with) rejects the promise `x` around it.
// It does not when it is caught on the way (a `try`, a `catch` or second `then` argument on the chain, each unless it
// always throws in turn; `Promise.allSettled`) or when the promise is dropped. Each declaration is followed once.
function rejects(n: ts.Node, x: ts.Node, fn: ts.Node, dc: DeniesCall, promise: boolean, seen = new Set<ts.Node>()): boolean {
  const caughtBy = (h: ts.Expression | undefined) => h !== undefined && !NULLISH_EXPR(stripParens(h)) && !handlerThrows(stripParens(h), dc);
  for (let c = n, p = n.parent; c !== x; c = p, p = p.parent) {
    if (ts.isFunctionLike(p)) {
      const use = skipParensUp(p);
      if (!ts.isCallExpression(use.parent)) return true;
      promise ||= isAsync(p) || use.parent.expression !== use;
      p = use.parent;
    } else if (ts.isAwaitExpression(p)) promise = false;
    // A promise step, `allSettled` or `void` says this is a promise, whatever the check is taken to return.
    else if (ts.isVoidExpression(p) || (ts.isCallExpression(p) && p.expression.getText() === "Promise.allSettled")) return false;
    else if (ts.isPropertyAccessExpression(p) && isPromiseStep(p.parent)) {
      const step = p.name.text;
      if (step !== "finally" && caughtBy(p.parent.arguments[step === "catch" ? 0 : 1])) return false;
      promise = true;
    } else if (!promise) {
      if (ts.isTryStatement(p) && c === p.tryBlock && p.catchClause && !alwaysStops(p.catchClause.block, throwingOnly(dc))) return false;
    } else if (ts.isExpressionStatement(p)) return false;
    else if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) {
      if (seen.has(p)) return false;
      seen.add(p);
      const awaited = bindingReads(p, fn).filter((r) => encloses(x, r) && ts.isAwaitExpression(skipParensUp(r).parent));
      return awaited.length === 0 || awaited.some((r) => rejects(r, x, fn, dc, true, seen));
    }
  }
  return true;
}

// Whether the function a rejection is handed to always throws in turn, for one this file declares. Read once per
// handler: a long chain is walked from each of its steps.
const HANDLER_THROWS = new WeakMap<DeniesCall, Map<ts.Node, boolean>>();
function handlerThrows(h: ts.Expression, dc: DeniesCall): boolean {
  const memo = HANDLER_THROWS.get(dc) ?? new Map<ts.Node, boolean>();
  HANDLER_THROWS.set(dc, memo);
  const answer = memo.get(h) ?? readHandlerThrows(h, dc);
  memo.set(h, answer);
  return answer;
}

function readHandlerThrows(h: ts.Expression, dc: DeniesCall): boolean {
  const own = ts.isIdentifier(h) ? bindingOf(h) : h;
  const f = own && own !== "parameter" && ts.isVariableDeclaration(own) ? own.initializer && stripParens(own.initializer) : own;
  const body = f && f !== "parameter" && isFunctionNode(f) ? bodyOf(f) : undefined;
  if (body === undefined) return false;
  return ts.isBlock(body) ? alwaysStops(body, throwingOnly(dc)) : stopsExpr(body as ts.Expression, throwingOnly(dc));
}

// The read of what the check `c` leaves once its refusal is caught (`await requireUser().catch(() => null)`), given to
// the next `then` where one follows.
function valueLeft(c: CheckSite): CheckSite {
  const read = { ...c, reads: true, session: true, envelope: [] };
  const p = settledExpr(c.call).parent;
  return ts.isPropertyAccessExpression(p) && isPromiseStep(p.parent) ? { ...read, call: p.parent, chainOf: read } : read;
}

// Whether the check `c`, made for the promise `x`, refuses a caller by rejecting `x`: not where the refusal is caught
// on the way, and not where it is a plain `return`. A read nothing denies on refuses nobody, so the promise proves
// nothing whichever way it settles; one used in a way this pass does not classify is left to the other questions.
function refusalRejects(c: CheckSite, x: ts.Expression, fn: ts.Node, dc: DeniesCall): boolean {
  if (!c.reads && rejects(c.call, x, fn, dc, c.async)) return true;
  const read = c.reads ? c : valueLeft(c);
  const denials = decisionPoints(read, fn, dc, false);
  const throwing = decisionPoints(read, fn, throwingOnly(dc), false);
  const chained = chainSteps(read).flatMap(({ fn: f }) => (isFunctionValue(f) && rejectionStep(f) === undefined ? throwsIn(f, dc) : []));
  if (denials.length + throwing.length + chained.length === 0) return c.reads && ((c.chainOf === undefined && stripParens(x) === c.call) || !unknownUse(c, fn, dc));
  const returning = denials.filter((d) => !throwing.includes(d));
  return [...throwing, ...chained].some((t) => encloses(x, t) && !returning.some((d) => runsBefore(d, t, fn)) && rejects(t, x, fn, dc, false));
}

// The `throw` statements and framework denial calls in `f`, those canDeny (outside Next canThrow) looks for.
function throwsIn(f: ts.Node, dc: DeniesCall): ts.Node[] {
  const out: ts.Node[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isThrowStatement(n) || (dc.bareStops !== false && ts.isCallExpression(n) && ts.isIdentifier(n.expression) && DENIAL_CALL.test(n.expression.text))) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(f);
  return out;
}

// GitLab #3833: whether the write `ws` runs because the check `c` refused the caller: it sits in, or is handed by
// name as, a function that runs when the promise the check rejects is rejected (`requireUser().catch(save)`,
// `requireUser().then(log, save)`). The check proves nothing for it, as for a write in the `catch` or `finally` of a
// `try` that holds the check. A `finally` runs however the refusal is made; the others only when it rejects. The step
// itself is no check: it is taken for one by the names in its receiver.
const runsOnRefusal = (ws: WriteSite, c: CheckSite, fn: ts.Node, dc: DeniesCall): boolean =>
  rejectionStepsOf(ws, fn).some((step) => step === c.call || (settlesBy(step.expression.expression, c.call) && (step.expression.name.text === "finally" || refusalRejects(c, step.expression.expression, fn, dc))));

// Whether an `await` before `at` rejects when the check `c` refuses: a sync check stops where it stands.
const awaitedBefore = (c: CheckSite, at: ts.Node, fn: ts.Node, dc: DeniesCall): boolean => {
  if (!c.async) return runsBefore(c.call, at, fn);
  for (let n: ts.Node = c.call; n !== fn; n = n.parent) {
    if (ts.isAwaitExpression(n) && settlesBy(n.expression, c.call) && rejects(c.call, n.expression, fn, dc, true) && runsBefore(n, at, fn)) return true;
  }
  return false;
};

// Whether the check `c` has already stopped every caller the check `r` refuses: `r` asks only whether the caller is
// signed in (`requireUser()`, a session read; not `assertPermission(…)`), and a denial on the value of `c` runs before
// it, or `c` itself is awaited before it.
const SIGNED_IN_CHECK = /^(require(Auth|User|Session)|checkAuth|verifySession)$/i;
const stopsBefore = (c: CheckSite, r: CheckSite, fn: ts.Node, dc: DeniesCall): boolean =>
  (r.reads || SIGNED_IN_CHECK.test(r.name)) &&
  ((!c.reads && awaitedBefore(c, r.call, fn, dc)) || decisionPoints(c.reads ? c : valueLeft(c), fn, dc, false).some((d) => runsBefore(d, r.call, fn)));

// Whether the check `c` proves nothing for `ws` beside the checks `refusing`: one of them rejects the same promise a
// handler around `ws` is chained on, and `c` does not stop the caller before it (its own refusal is caught, or is a
// `return` in one step of the chain). A read chained through `then` is placed at the read itself, so a check handed by
// name to a step on it (`auth().then(requireUser)`) is another site.
const outranked = (c: CheckSite, refusing: readonly CheckSite[], ws: WriteSite, fn: ts.Node, dc: DeniesCall): boolean => {
  const made = c.chainOf?.call ?? c.call;
  return refusing.some((r) => r.call !== made && rejectionStepsOf(ws, fn).some((step) => [r.call, made].every((x) => settlesBy(step.expression.expression, x))) && !stopsBefore(c, r, fn, dc));
};

// The checks handed by name to a promise step (`load().then(requireUser)`) under `roots`. `call` is the step.
function checksByName(roots: readonly ts.Node[], dc: DeniesCall): CheckSite[] {
  const out: CheckSite[] = [];
  const visit = (n: ts.Node) => {
    const arg = isPromiseStep(n) && n.expression.name.text !== "catch" && n.arguments[0] ? stripParens(n.arguments[0]) : undefined;
    if (arg && (ts.isIdentifier(arg) || ts.isPropertyAccessExpression(arg)) && DENYING_AUTH_CALL.test(arg.getText()) && (dc.pattern ?? AUTH_PATTERN).test(`${arg.getText()}()`)) {
      out.push({ call: n as ts.CallExpression, name: ts.isIdentifier(arg) ? arg.text : arg.name.text, reads: false, async: true, envelope: [], session: false });
    }
    ts.forEachChild(n, visit);
  };
  roots.forEach(visit);
  return out;
}

// Whether the check `c` decides while the promise a rejection handler around `ws` is chained on is being made
// (`load(await requireUser()).catch(save)`): a refusal there throws, and the handler is never attached.
const decidesBeforePromise = (ws: WriteSite, c: CheckSite, fn: ts.Node): boolean =>
  rejectionStepsOf(ws, fn).some((step) => encloses(step.expression, c.call) && settledAt(c, fn).some((d) => encloses(step.expression, d) && unconditionalIn(d, step.expression)));

// Whether something chained on the read `c` can stop the caller, the function that holds the write aside.
const chainMayDeny = (c: CheckSite, ws: WriteSite, dc: DeniesCall): boolean =>
  chainSteps(c).some(({ fn }) => isFunctionValue(fn) && !encloses(fn, ws.at) && rejectionStep(fn) === undefined && (dc.bareStops === false ? canThrow(fn) : canDeny(fn)));

// Whether `a`, inside `arm`, runs whenever `arm` runs: nothing between them is conditional.
function unconditionalIn(a: ts.Node, arm: ts.Node): boolean {
  let child: ts.Node = a;
  for (let p = a.parent; p && child !== arm; child = p, p = p.parent) {
    if (ts.isFunctionLike(p)) return false;
    if (ts.isIfStatement(p) && child !== p.expression) return false;
    if (ts.isConditionalExpression(p) && child !== p.condition) return false;
    if (ts.isBinaryExpression(p) && child === p.right && SHORT_CIRCUIT.has(p.operatorToken.kind)) return false;
    if ((ts.isForStatement(p) || ts.isForInStatement(p) || ts.isForOfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && child === p.statement) return false;
    if (ts.isCatchClause(p) || ts.isCaseClause(p) || ts.isDefaultClause(p)) return false;
    if (ts.isTryStatement(p) && (child !== p.tryBlock || !(p.catchClause === undefined || p.catchClause.block.statements.some((s) => ts.isReturnStatement(s) || ts.isThrowStatement(s))))) return false;
  }
  return true;
}

// GitLab #2281: what runs as part of the write `ws` before it acts. Its arguments and builder chain are
// evaluated before the query is sent (`db.post.update({ where: { authorId: user.id } })`,
// `db.from("posts").update(…).eq("user_id", user.id)`: a builder runs only when awaited), so a denial
// there counts, unless something between them is conditional or a callback (`.then((r) => r && s.id)`).
const writeInside = (ws: WriteSite) => (d: ts.Node) => encloses(ws.top, d) && unconditionalIn(d, ws.top);

// GitLab #2281 (operator ruling 2026-11-27): a check guards the write where the purge check places it
// (checkGuards): a check that can deny where it settles, a read where a denial acting on its value runs.
// A session read that nothing denies on is no caller check. 356-R1-1: a write inside a callback handed
// to a check that can deny runs only after it (`withAuth(async (user) => write)`, `requireUser().then(()
// => write)`); handed to a read, the callback's parameter is the read's value and a denial on it counts
// as on any other (`auth().then((s) => { if (!s) throw …; write })`).
function guardsWrite(c: CheckSite, ws: WriteSite, fn: ts.Node, dc: DeniesCall): boolean {
  const inside = writeInside(ws);
  if (checkGuards(c, ws.at, fn, dc, inside)) return true;
  // 369-R2-1: a read used in a way this pass does not classify keeps main's answer: placed at its call.
  const unclassified = c.reads && unknownUse(c, fn, dc);
  if (unclassified && ((runsBefore(c.call, ws.at, fn) && !(c.chainOf && isDropped(settledExpr(c.call)))) || (encloses(ws.top, c.call) && !functionBetween(c.call, ws.top)))) return true;
  // 419-R1-2: a function handed by name to a check runs only after it, as an inline callback does.
  const handed = passedOnly ? PASSED_OPEN.get(ws.call) : undefined;
  if (handed && calleeReaches(ws.call, c.call)) {
    if (!c.reads || unclassified || (c.chainOf && !chainIsInert(c, dc, true))) return true;
    const param = c.chainOf ? undefined : (handed.fn as ts.SignatureDeclarationBase).parameters[0];
    const inner = param && withPassedOnly(false, () => writeSiteOf(handed.inner, enclosingFunction(handed.inner, handed.fn) ?? handed.fn));
    // The function's first parameter is the read's value: a denial on it counts, on the part the reader's kind
    // names or on the whole value (`item.id` throws for a caller the read found absent).
    const proves = (site: CheckSite) => param !== undefined && inner !== undefined && readGuards(site, (envelope) => fromBinding(param, param.name, envelope, handed.fn, 1), inner.at, handed.fn, dc, writeInside(inner), new Set());
    if (proves(c) || (c.envelope.length > 0 && proves({ ...c, envelope: [] }))) return true;
  }
  for (let f = enclosingFunction(ws.call, fn); f; f = enclosingFunction(f, fn)) {
    const arg = skipParensUp(f);
    if (!(ts.isCallExpression(arg.parent) && arg.parent.arguments.includes(arg as ts.Expression) && calleeReaches(arg.parent, c.call))) continue;
    if (!c.reads || unclassified || (c.chainOf && !chainIsInert(c, dc, true))) return true;
    if (c.chainOf) continue;
    const param = (f as ts.SignatureDeclarationBase).parameters[0];
    return param !== undefined && readGuards(c, (envelope) => fromBinding(param, param.name, envelope, f, 1), ws.at, fn, dc, inside, new Set());
  }
  return false;
}

// Where the check `c` decides: where a check that can deny settles; for a read, each denial that acts
// on its value. `keep` adds the places a read keeps main's call-position answer (a result this does not
// model, a call of unknown polarity deciding a condition), which credit it but are no proof it denies.
function decisionPoints(c: CheckSite, fn: ts.Node, dc: DeniesCall, keep: boolean): ts.Node[] {
  const settled = settledAt(c, fn);
  if (!c.reads) return settled;
  const first = chainSteps(c).find((s) => s.read !== undefined);
  const param = first && isFunctionValue(first.fn) ? first.fn.parameters[0] : undefined;
  const chained = param ? fromBinding(param, param.name, first!.read!.envelope, first!.fn, 1).flatMap((v) => [denialOn(v, dc), throwsWhenEmpty(v)]).filter((d): d is ts.Node => d !== undefined) : [];
  return [...chained, ...settled.flatMap((at) => {
    const values = readValues(c, at, fn);
    if (values === undefined) return keep ? [c.call] : [];
    const plain = values.filter((v) => !PROXY_VALUES.has(v));
    const own = plain.flatMap((v) => {
      const t = throwsWhenEmpty(v);
      return [denialOn(v, dc), t !== undefined && throwsForAbsent(t, plain, fn) ? t : undefined];
    });
    const object = c.envelope[0] === "*" ? (readValues({ ...c, envelope: [] }, at, fn) ?? []).filter((v) => !PROXY_VALUES.has(v)).map((v) => denialOn(v, dc)) : [];
    const proxy = keep && values.some((v) => PROXY_VALUES.has(v) && decidesCondition(v)) ? [c.call] : [];
    return [...own, ...object, ...proxy].filter((d): d is ts.Node => d !== undefined);
  })];
}

// GitLab #2281 (369-S1-3): whether the property read `t` on `v` can run for an absent caller at all,
// so that it stops one: not where a test of `v` that holds only for a present caller guards it (`s &&
// s.user.role`, `if (s) { s.user.id }`, `s ? s.user : null`, `!s || s.user`).
function throwsForAbsent(t: ts.Node, vs: readonly ts.Node[], fn: ts.Node): boolean {
  const present = (x: ts.Expression) => vs.some((v) => presence(x, v));
  const absent = (x: ts.Expression) => vs.some((v) => absence(x, v));
  for (let c: ts.Node = t, p = t.parent; p && p !== fn; c = p, p = p.parent) {
    if (ts.isBinaryExpression(p) && c === p.right) {
      const op = p.operatorToken.kind;
      if ((op === ts.SyntaxKind.AmpersandAmpersandToken && present(p.left)) || (op === ts.SyntaxKind.BarBarToken && absent(p.left))) return false;
    }
    if (ts.isConditionalExpression(p) && ((c === p.whenTrue && present(p.condition)) || (c === p.whenFalse && absent(p.condition)))) return false;
    if (ts.isIfStatement(p) && ((c === p.thenStatement && present(p.expression)) || (c === p.elseStatement && absent(p.expression)))) return false;
  }
  return true;
}

// GitLab #2281 (369-R2-1, 369-R2-2): whether the read `c` is used where this pass does not know what the
// use does. Such a read keeps main's answer: it counts where its call runs. The operator's ruling moves a
// session read that nothing acts on, so only a read every use of which is classified can be one. A use
// is unclassified when it is
// - a call this pass does not recognise as a session read (`serverAuth()`, `createOAuth()`), or a result
//   it does not model (readValues undefined);
// - a condition with a stopping arm (if, `?:`, `switch`, a loop, `&&`/`||`/`??` before a stop) over the
//   value or anything computed from it, in a form presence/absence does not read (`typeof s?.user?.id !==
//   "string"`, `!hasRole(s?.user, "admin")`, `switch (s?.user?.role) { default: throw … }`, `!email`
//   where `email = s?.user?.email?.toLowerCase()`, a `let` a later write may change);
// - an argument of a call other than a database call, a console method, `String`/`Number`/`Boolean`/
//   `JSON.stringify`, or a resolved local function that does not deny (`Schema.parse(s)` may throw);
// - a non-optional member read, a spread, an iteration or an `in` on a value computed from the read
//   that this pass does not model (each throws for an empty value).
// A use this pass can read (a known denial, a test of known polarity that stops no absent caller, a
// condition with no stopping arm, a read through `?.`, the write's own arguments) is classified.
function unknownUse(c: CheckSite, fn: ts.Node, dc: DeniesCall): boolean {
  if (!c.reads) return false;
  if (!c.session) return true;
  if (!chainIsInert(c, dc) || (c.chainOf !== undefined && !chainIsFollowed(c, fn))) return true;
  const modeled = new Set<ts.Node>();
  const queue: ts.Node[] = [];
  for (const at of settledAt(c, fn)) {
    const values = readValues(c, at, fn);
    if (values === undefined) return true;
    for (const v of values) {
      if (!PROXY_VALUES.has(v)) modeled.add(v);
      queue.push(v);
      // 369-R3-3: a defaulted pattern. 369-R3-2, GitLab #2370: a denial on the value, or a property
      // read or destructuring that throws for an absent caller, inside a try whose catch carries on
      // (whether it stops anyone is #2370's question) or a label a break can leave (374-R2-1): the read
      // keeps main's answer.
      if (DEFAULTED.has(v) || (!PROXY_VALUES.has(v) && heldByTryOrLabel(v, fn, dc))) return true;
    }
    // A reader of unknown kind: its object is a value nothing classifies (356-S3-1).
    if (c.envelope[0] === "*") queue.push(...(readValues({ ...c, envelope: [] }, at, fn) ?? []));
  }
  const tainted = taintedFrom(queue, fn);
  if (tainted === undefined) return true;
  const ctx = useContext(fn, dc);
  const values = [...modeled];
  return [...tainted].some((t) => useUnclassified(t, modeled.has(t), ctx, values));
}

const useContext = (fn: ts.Node, dc: DeniesCall, returnsPass = false): UseContext => ({
  fn,
  dc,
  returnsPass,
  txParams: transactionParams(fn),
  // The action's sinks: a condition that admits one acts on the value as surely as one that stops.
  sinks: [...writeSites(fn), ...calledSites(fn).filter((s) => CACHE_PURGE_FUNCTIONS.has(s.name)).map((s) => s.node)],
});

// The nodes of `queue` and every read in `fn` of a name bound from one of them. Undefined when there are too
// many to follow.
function taintedFrom(queue: ts.Node[], fn: ts.Node): Set<ts.Node> | undefined {
  const tainted = new Set<ts.Node>();
  const names = new Set<string>();
  while (queue.length > 0 && tainted.size < 400) {
    const t = queue.pop()!;
    if (tainted.has(t)) continue;
    tainted.add(t);
    for (const name of namesBoundFrom(t)) {
      if (names.has(name)) continue;
      names.add(name);
      queue.push(...identifierReads(fn, name));
    }
  }
  return tainted.size >= 400 ? undefined : tainted;
}

// 324-S6-1: the functions handed to the promise steps chained on the read (`.then(f)`, `.catch(f)`), and the
// value the first `then` gives its function.
function chainSteps(c: CheckSite): { fn: ts.Expression; read?: CheckSite; caught: boolean }[] {
  const steps: ts.CallExpression[] = [];
  let end = settledExpr(c.call);
  while (end !== (c.chainOf ?? c).call) {
    if (isPromiseStep(end)) steps.unshift(end);
    end = isPromiseStep(end) ? end.expression.expression : (end as ts.ParenthesizedExpression).expression;
  }
  const first = steps.find((s) => (s.expression as ts.PropertyAccessExpression).name.text === "then");
  const last = steps.map((s) => (s.expression as ts.PropertyAccessExpression).name.text === "catch" && s.arguments.length > 0).lastIndexOf(true);
  return steps.flatMap((s, at) => s.arguments.map((fn, i) => ({ fn: stripParens(fn), read: s === first && i === 0 ? c.chainOf : undefined, caught: at < last })));
}

// Whether no function chained on the read can stop the action, for what this pass can read of them. What one
// throws goes to a later `catch`, so only `held` (code inside such a function) asks about it.
const chainIsInert = (c: CheckSite, dc: DeniesCall, held = false) =>
  chainSteps(c).every(({ fn, read, caught }) => {
    if (caught && !held) return true;
    if (!isFunctionValue(fn)) return HARMLESS_CALL.test(fn.getText()) || NULLISH_EXPR(fn);
    const param = fn.parameters[0];
    const of = (c.chainOf ?? c).envelope;
    if (param === undefined) return staysInside([], new Set(), fn, dc, of, held);
    if (read && patternMayThrow(param.name, of)) return false;
    const values = read ? fromBinding(param, param.name, read.envelope, fn, 1) : [];
    const names = new Set<string>();
    bindingNames(param.name, names);
    return staysInside([...names].flatMap((name) => identifierReads(fn, name)), new Set(values), fn, dc, of, held);
  });

// Whether the promise `n` settles is dropped: a denial in it stops nothing that follows.
const isDropped = (n: ts.Node) => ts.isExpressionStatement(skipParensUp(n).parent) || ts.isVoidExpression(skipParensUp(n).parent);
const isAsync = (f: ts.Node) => ts.isFunctionLike(f) && (ts.getCombinedModifierFlags(f as ts.Declaration) & ts.ModifierFlags.Async) !== 0;

// Whether this pass sees where the result of a chained read goes: it is awaited, dropped or returned.
function chainIsFollowed(c: CheckSite, fn: ts.Node): boolean {
  if (settledAt(c, fn).length > 0) return true;
  const u = settledExpr(c.call);
  return isDropped(u) || ts.isReturnStatement(u.parent) || u.parent === fn;
}

// Whether the function `f` does nothing with the values `seeds` that could stop its caller: nothing in it
// throws or denies, and it hands them to no code this pass does not read. What it returns is its caller's, but
// for code `held` in it a `return` stops as well. `envelope` is the read's.
function staysInside(seeds: ts.Node[], modeled: ReadonlySet<ts.Node>, f: ts.Node, dc: DeniesCall, envelope: readonly string[], held = false): boolean {
  if (dc.bareStops === false ? canThrow(f) : canDeny(f)) return false;
  if (calledSites(f).some(({ node }) => (looksLikeGuard(node) && (dc.mayDeny?.(node) ?? true)) || dc(node))) return false;
  const values = [...modeled];
  if (values.some((v) => DEFAULTED.has(v) || (!PROXY_VALUES.has(v) && ((t) => t !== undefined && throwsForAbsent(t, values, f))(throwsWhenEmpty(v))))) return false;
  const tainted = taintedFrom([...seeds, ...values], f);
  const ctx = useContext(f, dc, !held);
  return tainted !== undefined && ![...tainted].some((t) => mayStopOn(t, modeled.has(t), envelope, ctx, values));
}

// Whether the use of `t`, which holds the result of a read or a part of it, may stop the action.
function mayStopOn(t: ts.Node, modeled: boolean, envelope: readonly string[], ctx: UseContext, values: readonly ts.Node[]): boolean {
  const p = t.parent;
  // `r.data` and `data.user` on Supabase's result are there for an absent caller too: only a read past them throws.
  const there = envelope[0] === "data" && ts.isPropertyAccessExpression(p) && p.expression === t && /^(data|user)$/.test(p.name.text);
  const e = outerExpr(t);
  return useUnclassified(t, modeled || there, ctx, values) || (ts.isVariableDeclaration(e.parent) && e.parent.initializer === e && patternMayThrow(e.parent.name, envelope));
}

// Whether taking the result apart with the pattern `name` may throw for an absent caller, for a reader whose
// result this pass does not know (`*`) or knows only one property of. Supabase's result is an object on every
// path the values follow, and a result that is itself the session is DESTRUCTURED.
const patternMayThrow = (name: ts.BindingName, envelope: readonly string[]) =>
  ts.isObjectBindingPattern(name) && envelope.length > 0 && envelope[0] !== "data" && (envelope[0] === "*" || name.elements.some((el) => !ts.isIdentifier(el.name)));

// Where the read's whole result goes: its call, or for one awaited through `Promise.all` the reads of its slot.
function resultOf(c: CheckSite, fn: ts.Node): ts.Node[] {
  const all = awaitedPromiseAll(c.call);
  if (all === undefined) return [settledExpr(c.call)];
  const d = skipParensUp(skipParensUp(all.all).parent).parent;
  if (!ts.isVariableDeclaration(d) || !ts.isArrayBindingPattern(d.name)) return [all.all];
  const slot = d.name.elements[all.index];
  const names = new Set<string>();
  if (slot && ts.isBindingElement(slot)) bindingNames(slot.name, names);
  return [...names].flatMap((name) => identifierReads(fn, name));
}

// Whether anything the read's call gave back, its `error` included, is used where this pass does not know what
// the use does (`if (error) throw error`), before the write when one is given. A stricter question than
// unknownUse, asked only where main judged no order.
function resultMayStop(c: CheckSite, fn: ts.Node, dc: DeniesCall, ws?: WriteSite): boolean {
  // One a `then` is chained on hands its result there: the site of the `then` answers for it.
  const step = settledExpr(c.call).parent;
  if (ts.isPropertyAccessExpression(step) && isPromiseStep(step.parent)) return false;
  const values = settledAt(c, fn).flatMap((at) => readValues(c, at, fn) ?? []);
  const tainted = taintedFrom([...resultOf(c, fn), ...values], fn);
  const ctx = useContext(fn, dc);
  return tainted === undefined || [...tainted].some((t) => (ws === undefined || mayPrecede(t, ws, fn)) && mayStopOn(t, values.includes(t), c.envelope, ctx, values));
}

const heldByTryOrLabel = (v: ts.Node, fn: ts.Node, dc: DeniesCall) => [denialOn(v, dc), throwsWhenEmpty(v)].some((d) => d !== undefined && (swallowed(d, fn) || inLeavableLabel(d, fn)));

// 374-R2-1: whether `d` sits in a labelled statement a `break` or `continue` can leave. Where the denial
// runs against such a break is not classified here, so the read keeps main's answer.
function inLeavableLabel(d: ts.Node, fn: ts.Node): boolean {
  for (let p = d.parent; p && p !== fn && !ts.isFunctionLike(p); p = p.parent) if (ts.isLabeledStatement(p) && breaksOutOf(p)) return true;
  return false;
}

// Whether a failure in the try block of `t` falls through to what follows the try: it has a catch, and
// the catch ends in no top-level `return` or `throw`. runsBefore and swallowed share this one test
// (374-S1-2), main's: a catch that stops some other way (`notFound()`, an if/else) carries on here.
const catchCarriesOn = (t: ts.TryStatement) => t.catchClause !== undefined && !t.catchClause.block.statements.some((st) => ts.isReturnStatement(st) || ts.isThrowStatement(st));

// Whether `t` (a denial, or a read that throws) sits in a try block whose catch does not stop the action.
function swallowed(t: ts.Node, fn: ts.Node): boolean {
  for (let c: ts.Node = t, p = t.parent; p && p !== fn && !ts.isFunctionLike(p); c = p, p = p.parent) {
    if (ts.isTryStatement(p) && c === p.tryBlock && catchCarriesOn(p)) return true;
  }
  return false;
}

// The expression `t` is part of, up to the statement, declaration or function that holds it.
function outerExpr(t: ts.Node): ts.Node {
  let e: ts.Node = t;
  const inside = (p: ts.Node) => (ts.isExpression(p) && !ts.isFunctionLike(p)) || ts.isTemplateSpan(p) || ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isSpreadAssignment(p);
  while (e.parent && inside(e.parent)) e = e.parent;
  return e;
}

// The names a statement binds or assigns from an expression that contains `t`.
function namesBoundFrom(t: ts.Node): string[] {
  const e = outerExpr(t);
  const p = e.parent;
  const out = new Set<string>();
  if (p && ts.isVariableDeclaration(p) && p.initializer === e) bindingNames(p.name, out);
  for (let a: ts.Node = t; a !== e.parent && a.parent; a = a.parent) {
    const b = a.parent;
    if (ts.isBinaryExpression(b) && b.right === a && b.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && b.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n)) out.add(n.text);
        else ts.forEachChild(n, visit);
      };
      visit(b.left);
    }
  }
  if (p && (ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.expression === e && ts.isVariableDeclarationList(p.initializer)) for (const d of p.initializer.declarations) bindingNames(d.name, out);
  return [...out];
}

function identifierReads(fn: ts.Node, name: string): ts.Identifier[] {
  const out: ts.Identifier[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isIdentifier(n) && n.text === name && isValueRead(n)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

// An identifier that is not the name of a member, a property or a declaration.
const isValueRead = (n: ts.Identifier): boolean =>
  !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) && !(ts.isPropertyAssignment(n.parent) && n.parent.name === n) && !((ts.isVariableDeclaration(n.parent) || ts.isBindingElement(n.parent) || ts.isParameter(n.parent)) && n.parent.name === n);

const HARMLESS_CALL = /^(String|Number|Boolean|JSON\.stringify|console\.\w+|Promise\.(resolve|reject))$/;
// A call that does not stop the action and that this pass can read: a harmless built-in, a database call,
// a resolved local function that does not deny, and outside Next a framework denial call left unreturned
// (369-S1-2: it only builds a value).
const clearCall = (n: ts.CallExpression, ctx: UseContext) =>
  (ts.isPropertyAccessExpression(n.expression) && isDbReceiver(n.expression.expression, ctx.txParams)) ||
  HARMLESS_CALL.test(n.expression.getText()) ||
  (ctx.dc.resolves?.(n) === true && !ctx.dc(n)) ||
  (ctx.dc.bareStops === false && ts.isIdentifier(n.expression) && (DENIAL_CALL.test(n.expression.text) || /^(json|data)$/.test(n.expression.text)));

interface UseContext {
  fn: ts.Node;
  // `fn` is a function the action calls or hands on: a `return` in it stops only itself.
  returnsPass?: boolean;
  dc: DeniesCall;
  txParams: ReadonlySet<string>;
  sinks: ts.Node[];
}

function useUnclassified(t: ts.Node, modeled: boolean, ctx: UseContext, values: readonly ts.Node[]): boolean {
  // A use inside a nested function that holds no sink of its own runs whenever, and as often as, that
  // function is called, if at all: what it does to the action is not classified.
  const f = enclosingFunction(t, ctx.fn);
  const detached = f !== undefined && !ctx.sinks.some((s) => encloses(f, s));
  const kind = DERIVED.get(t);
  for (let c: ts.Node = t, p = t.parent; p && p !== ctx.fn && !ts.isFunctionLike(p); c = p, p = p.parent) {
    const guards = guardingCondition(p, c, ctx);
    if (guards === "murky") return true;
    if (guards === "acts" && (detached || ts.isSwitchStatement(p) || !(modeled && values.some((v) => presence(c as ts.Expression, v) || absence(c as ts.Expression, v))))) return true;
    if (guards !== undefined) continue;
    if (isStatementList(p)) break;
    if (ts.isCallExpression(p) && p.arguments.includes(c as ts.Expression)) {
      if (!ctx.sinks.includes(p) && !clearCall(p, ctx)) return true;
      continue;
    }
    // A non-optional member read can throw: classified only on a value that is empty for an absent
    // caller (throwsWhenEmpty), outside a nested function.
    if ((ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === c && p.questionDotToken === undefined && !ts.isOptionalChain(p) && (!modeled || detached || (kind !== undefined && kind !== "nullish"))) return true;
    if (ts.isSpreadElement(p) || ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.expression === c) || (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.InKeyword && p.right === c)) return true;
    if (!(ts.isExpression(p) || ts.isIfStatement(p) || ts.isSwitchStatement(p) || ts.isCaseBlock(p) || ts.isCaseClause(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isForStatement(p) || ts.isSpreadAssignment(p) || ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isTemplateSpan(p))) break;
  }
  return false;
}

// When `c` is the condition of `p`: "acts" when an arm stops the action on every path through it or
// holds one of its sinks (a write or a purge); "murky" when an arm may stop it only on some paths (a stop
// under a further condition, a call this pass does not clear, an immediately-invoked throw); "none" when
// no arm does either. Undefined when `c` is not a condition of `p`.
type Guarding = "acts" | "murky" | "none";

function guardingCondition(p: ts.Node, c: ts.Node, ctx: UseContext): Guarding | undefined {
  const arms: (ts.Node | undefined)[] | undefined =
    ts.isIfStatement(p) && p.expression === c ? [p.thenStatement, p.elseStatement]
    : ts.isConditionalExpression(p) && p.condition === c ? [p.whenTrue, p.whenFalse]
    : (ts.isWhileStatement(p) || ts.isDoStatement(p)) && p.expression === c ? [p.statement]
    : ts.isForStatement(p) && p.condition === c ? [p.statement]
    : ts.isSwitchStatement(p) && p.expression === c ? [...p.caseBlock.clauses]
    : ts.isBinaryExpression(p) && p.left === c && SHORT_CIRCUIT.has(p.operatorToken.kind) ? [p.right]
    : undefined;
  // A `case` expression decides which clauses run, whatever they hold: never classified.
  if (ts.isCaseClause(p) && p.expression === c) return "murky";
  if (arms === undefined) return undefined;
  const of = arms.map((arm) => (arm === undefined ? "none" : armEffect(arm, ctx)));
  return of.includes("murky") ? "murky" : of.includes("acts") ? "acts" : "none";
}

function armEffect(arm: ts.Node, ctx: UseContext): Guarding {
  if (ctx.returnsPass) {
    if (calledSites(arm).some(({ node }) => !ctx.sinks.includes(node) && !clearCall(node, ctx))) return "murky";
    return ctx.sinks.some((s) => encloses(arm, s)) ? "acts" : "none";
  }
  if (ts.isCaseClause(arm) || ts.isDefaultClause(arm) ? arm.statements.some((st) => alwaysStops(st, ctx.dc)) : ts.isExpression(arm) ? stopsExpr(arm, ctx.dc) : alwaysStops(arm as ts.Statement, ctx.dc)) return "acts";
  let partial = false;
  const visit = (n: ts.Node) => {
    if (partial) return;
    if (ts.isReturnStatement(n) || ts.isThrowStatement(n)) partial = true;
    else if (ts.isCallExpression(n) && !ctx.sinks.includes(n) && !clearCall(n, ctx)) partial = true;
    if (!partial) ts.forEachChild(n, visit);
  };
  visit(arm);
  if (partial) return "murky";
  return ctx.sinks.some((s) => encloses(arm, s)) ? "acts" : "none";
}

// 356-R1-1: an if/else or `?:` that runs before the write and decides a check on every arm guards it
// (`if (x) await requireAdmin(); else await requireUser();`, or a read and the denial on it in each arm).
function armsGuard(checks: CheckSite[], at: ts.Node, fn: ts.Node, dc: DeniesCall): boolean {
  const points = checks.flatMap((c) => (c.reads && unknownUse(c, fn, dc) ? [c.call] : decisionPoints(c, fn, dc, true)));
  const checked = (arm: ts.Node): boolean =>
    ts.isIfStatement(arm) && arm.elseStatement !== undefined ? checked(arm.thenStatement) && checked(arm.elseStatement) : points.some((d) => encloses(arm, d) && unconditionalIn(d, arm));
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit || (n !== fn && ts.isFunctionLike(n))) return;
    if (ts.isIfStatement(n) && n.elseStatement !== undefined && checked(n.thenStatement) && checked(n.elseStatement) && runsBefore(n, at, fn)) hit = true;
    else if (ts.isConditionalExpression(n) && checked(n.whenTrue) && checked(n.whenFalse) && runsBefore(n, at, fn)) hit = true;
    else ts.forEachChild(n, visit);
  };
  visit(fn);
  return hit;
}

// Whether a check is a check at all: one that denies on its own, or a read with a denial acting on its
// value somewhere in the action. A session read for a log line is not.
const actsAsCheck = (c: CheckSite, fn: ts.Node, dc: DeniesCall): boolean => !c.reads || decisionPoints(c, fn, dc, false).length > 0;

// Whether the read's value, or for an envelope reader the object itself, takes part in a condition
// anywhere in the action (`if (s) … else write`, `s || write`, `if (s == null)`, `switch (s)`, `if
// (await supabase.auth.getUser())`, or the unawaited call itself, `if (!getServerSession())`): the
// action acts on the read, if not with a denial.
const decidesOn = (c: CheckSite, fn: ts.Node): boolean =>
  decidesCondition(c.call) ||
  inCondition(c.call) ||
  settledAt(c, fn).some((at) => [...(readValues(c, at, fn) ?? []), ...(c.envelope.length > 0 ? (readValues({ ...c, envelope: [] }, at, fn) ?? []) : [])].some((v) => decidesCondition(v) || inCondition(v)));

function inCondition(v: ts.Node): boolean {
  for (let c: ts.Node = v, p = v.parent; p && !ts.isFunctionLike(p) && !isStatementList(p); c = p, p = p.parent) {
    if ((ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isSwitchStatement(p)) && c === p.expression) return true;
    if ((ts.isForStatement(p) || ts.isConditionalExpression(p)) && c === p.condition) return true;
    if (ts.isBinaryExpression(p) && SHORT_CIRCUIT.has(p.operatorToken.kind) && c === p.left) return true;
  }
  return false;
}

interface WriteVerdict {
  write: WriteSite;
  // "late": a check starts after the write (or holds it in its arguments) and none runs before it.
  // "branch": a check that can deny comes before the write but sits in a branch, loop, catch or
  // short-circuit that does not run on every path to it.
  // "unsettled": a check that can deny is called before the write but not awaited before it runs.
  // "read": a session read comes before the write, and the denial acting on it does not run before it.
  // "unchecked": a session read comes before the write and nothing in the action denies on it; `tested`
  // when the action still tests it (a condition that never stops anyone, 369-S1-3).
  // "unread": the only check is a session read after the write that no denial acts on (GitLab #2355).
  // "refused": the write runs when the check rejects the caller (runsOnRefusal, GitLab #3833).
  reason: "late" | "branch" | "unsettled" | "read" | "unchecked" | "unread" | "refused";
  check: CheckSite;
  tested?: boolean;
}

// GitLab #2201: the first write no check guards on every path, when the order is clear. Every write is
// held to it, not only the first. When the only checks before a write sit in a nested function (a
// callback or closure the walk does not follow), the order is not decided and the check keeps main's
// answer: silent (356-R1-1).
// A call named like a guard the AUTH_PATTERN vocabulary does not know (`requireAdmin()`,
// `ensureMember(id)`, `assertOwner(post)`): it may be the real check, so it guards a write it settles
// before, though on its own it never makes the action checked (356-R1-1).
const CHECK_SHAPED = /^(require|assert|ensure|verify|check|authori[sz]e|guard|protect)[A-Z_]/;

// 324-S6-1: one this pass resolves to a function with no denial in it is no check, whatever its name.
function checkShapedCalls(fn: ts.Node, dc: DeniesCall, everywhere = false): CheckSite[] {
  const out: CheckSite[] = [];
  const visit = (n: ts.Node) => {
    if (!everywhere && n !== fn && ts.isFunctionLike(n)) return;
    if (ts.isCallExpression(n) && CHECK_SHAPED.test(calleeName(n)) && (dc.mayDeny?.(n) ?? true)) out.push({ call: n, name: calleeName(n), reads: false, async: true, envelope: [], session: false });
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

// The name the action gives the function `f`, when it declares it (`async function save()`, `const save = …`).
function localName(f: ts.Node): string | undefined {
  if (ts.isFunctionDeclaration(f)) return f.name?.text;
  const u = skipParensUp(f);
  return ts.isVariableDeclaration(u.parent) && u.parent.initializer === u && ts.isIdentifier(u.parent.name) ? u.parent.name.text : undefined;
}

// A call of next/server's `after`: what it is handed runs once the response is sent, so after every write.
function isAfterCall(call: ts.CallExpression): boolean {
  const from = ts.isIdentifier(call.expression) ? importOf(call.getSourceFile(), call.expression.text) : undefined;
  return from?.spec === "next/server" && /^(unstable_)?after$/.test(from.imported);
}

interface RunsAt {
  at: ts.Node;
  // Handed to a call rather than called: what that call does with the function's result is not known.
  handed: boolean;
  deferred: boolean;
}

// 324-S6-1, 324-R6-1: where the code of `n` runs, as nodes of `fn`'s own body: `n` itself, or for `n` inside
// a function the action declares, each use of its name, and inside any other function the call that function
// is handed to or that calls it at once. Empty when it is in a function nothing uses.
function runsAt(n: ts.Node, fn: ts.Node): RunsAt[] {
  const out = new Map<string, RunsAt>();
  const seen = new Set<string>();
  const queue: RunsAt[] = [{ at: n, handed: false, deferred: false }];
  for (let r = queue.pop(); r; r = queue.pop()) {
    const f = enclosingFunction(r.at, fn);
    // One visit per function and way of reaching it: helpers that call each other are not walked path by path.
    const key = `${(f ?? r.at).pos}:${(f ?? r.at).end}:${r.handed}:${r.deferred}`;
    if (f === undefined) out.set(key, r);
    if (f === undefined || seen.has(key)) continue;
    seen.add(key);
    const name = localName(f);
    for (const use of name === undefined ? [f] : localUses(f, name, fn)) {
      const u = skipParensUp(use);
      const call = ts.isCallExpression(u.parent) ? u.parent : undefined;
      const called = call !== undefined && call.expression === u;
      queue.push({ at: call ?? use, handed: r.handed || !called, deferred: r.deferred || (call !== undefined && !called && isAfterCall(call)) });
    }
  }
  return [...out.values()].sort((x, y) => x.at.getStart() - y.at.getStart());
}

const LOCAL_USES = new WeakMap<ts.Node, Map<ts.Node, ts.Identifier[]>>();

function localUses(f: ts.Node, name: string, fn: ts.Node): ts.Identifier[] {
  const memo = LOCAL_USES.get(fn) ?? new Map<ts.Node, ts.Identifier[]>();
  LOCAL_USES.set(fn, memo);
  const known = memo.get(f);
  if (known) return known;
  const uses = identifierReads(fn, name).filter((r) => !encloses(f, r) && !(ts.isFunctionLike(r.parent) && (r.parent as ts.FunctionDeclaration).name === r));
  memo.set(f, uses);
  return uses;
}

// The nearest function that holds both, for placing one against the other.
function commonFunction(a: ts.Node, b: ts.Node, fn: ts.Node): ts.Node {
  let f: ts.Node = enclosingFunction(b, fn) ?? fn;
  while (f !== fn && !encloses(f, a)) f = enclosingFunction(f, fn) ?? fn;
  return f;
}

// Whether `n` may run before the write acts. A callback chained on the write runs after it.
const mayPrecede = (n: ts.Node, ws: WriteSite, fn: ts.Node): boolean =>
  runsAt(n, commonFunction(n, ws.at, fn)).some(({ at, deferred }) => {
    if (deferred || (at !== n && ts.isCallExpression(at) && (calleeReaches(at, ws.call) || calleeReaches(at, ws.at)))) return false;
    return at.getStart() < ws.at.getStart() || encloses(ws.top, at);
  });

// Whether the session read `c` stops nobody, wherever it stands in `fn`: no denial acts on it, and it is not
// handed to code this pass does not read, the caller of the function it sits in included. `held`: the write may
// be in that same function, where a `return` stops it.
function readStopsNobody(c: CheckSite, fn: ts.Node, dc: DeniesCall, held = false, depth = 0, asked = new Map<string, boolean>()): boolean {
  if (!c.reads || !c.session || depth > 4) return false;
  // A helper used in many places is asked about once per call of it, not once per path.
  const key = `${c.call.pos}:${c.call.end}:${depth}`;
  const known = asked.get(key);
  if (known !== undefined) return known;
  const answer = stopsNobody(c, fn, dc, held, depth, asked);
  asked.set(key, answer);
  return answer;
}

function stopsNobody(c: CheckSite, fn: ts.Node, dc: DeniesCall, held: boolean, depth: number, asked: Map<string, boolean>): boolean {
  const f = enclosingFunction(c.call, fn);
  if (f === undefined) return !unknownUse(c, fn, dc) && !actsAsCheck(c, fn, dc) && !resultMayStop(c, fn, dc);
  if (!chainIsInert(c, dc)) return false;
  const values = settledAt(c, f).flatMap((at) => readValues(c, at, f) ?? []);
  const seeds = [...resultOf(c, f), ...values];
  if (!staysInside(seeds, new Set(values), f, dc, c.envelope, held)) return false;
  const uses = runsAt(c.call, fn);
  const direct = ts.isCallExpression(skipParensUp(f).parent) ? [skipParensUp(f).parent as ts.CallExpression] : localUses(f, localName(f) ?? "", fn).map((r) => skipParensUp(r).parent);
  if (!returnsFrom(seeds, f)) return true;
  return uses.every((u) => !u.handed) && direct.every((call) => ts.isCallExpression(call) && readStopsNobody({ call, name: c.name, reads: true, async: true, envelope: [], session: true }, fn, dc, held, depth + 1, asked));
}

// Whether what `f` returns depends on the values `seeds`: it returns one, or returns under a condition on one.
function returnsFrom(seeds: ts.Node[], f: ts.Node): boolean {
  const tainted = [...(taintedFrom([...seeds], f) ?? seeds)];
  const holds = (n: ts.Node | undefined) => n !== undefined && tainted.some((t) => encloses(n, t));
  const logged = (x: ts.Expression): boolean => {
    const e = stripParens(x);
    return ts.isAwaitExpression(e) ? logged(e.expression) : ts.isCallExpression(e) && /^console\.\w+$/.test(e.expression.getText());
  };
  const body = (f as ts.ArrowFunction).body;
  if (body !== undefined && ts.isExpression(body)) return !logged(body) && holds(body);
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit || (n !== f && ts.isFunctionLike(n))) return;
    if (ts.isReturnStatement(n) && n.expression && !logged(n.expression)) {
      hit = holds(n.expression);
      for (let p = n.parent; p !== f && !hit; p = p.parent) {
        if (ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isSwitchStatement(p) || ts.isForOfStatement(p)) hit = holds(p.expression);
        else if (ts.isForStatement(p)) hit = holds(p.condition);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(f);
  return hit;
}

// "unchecked" when no write could be placed and nothing in the action can be a caller check (GitLab #2355).
function unguardedWrite(fn: ts.Node, found: CheckSite[], dc: DeniesCall = noResolver, errorStops?: UserErrorStops): WriteVerdict | "unchecked" | "unfollowed" | undefined {
  // A later write the action leaves unguarded is reported before one that only precedes the read.
  let unread: WriteVerdict | undefined;
  const outcomes = new Set<WriteOutcome>();
  const budget = { left: MAX_HOLDER_USES };
  const writes = writeSites(fn, true);
  // GitLab #3752: silent when a stop on getUser's `error` guards every write. Beside one it does not guard, the action
  // is judged as before, that write first.
  const open = errorStops ? writes.filter((w) => {
    const ws = writeSiteOf(w, enclosingFunction(w, fn) ?? fn);
    return ws === undefined || !errorStops.guards(ws.at, writeInside(ws));
  }) : writes;
  if (writes.length > 0 && open.length === 0) return undefined;
  for (const w of [...open, ...writes.filter((x) => !open.includes(x))]) {
    const v = judgeWrite(w, fn, found, dc, budget);
    if (typeof v !== "object") outcomes.add(v);
    else if (v.reason !== "unread") return v;
    else unread ??= v;
  }
  return unread ?? (outcomes.has("unfollowed") ? "unfollowed" : !outcomes.has("guarded") && (outcomes.has("open") || onlyIdleReads(fn, found, dc)) ? "unchecked" : undefined);
}

// Whether the only checks found are session reads that stop nobody.
const onlyIdleReads = (fn: ts.Node, found: readonly CheckSite[], dc: DeniesCall): boolean =>
  found.length > 0 &&
  found.every((c) => c.session && c.reads && (runsAt(c.call, fn).every((r) => r.deferred) || readStopsNobody(c, fn, dc, true))) &&
  checkShapedCalls(fn, dc, true).length === 0 &&
  !namesOtherCheck(fn, found, dc.pattern ?? AUTH_PATTERN);

// "open": nothing that may run before the write can be a check, and no read runs after it either.
// "unfollowed": the local functions around the write are used in more ways than this pass places (324-R7-1). It is
// reported, and the finding says so: a small file must neither stall the scan nor pass unjudged.
type WriteOutcome = WriteVerdict | "guarded" | "open" | "unfollowed" | undefined;
const MAX_HOLDER_USES = 300;

// The write `w` where it stands, or for one in a function the action declares, inside that function first and
// then at each use of its name. A write in a function nothing uses is not placed.
function judgeWrite(w: ts.CallExpression, fn: ts.Node, found: CheckSite[], dc: DeniesCall, budget: { left: number }): WriteOutcome {
  // The answer at a node depends on the functions already left only through the checks they hold.
  const holders = new Set(found.flatMap((c) => { const f = enclosingFunction(c.call, fn); return f ? [f] : []; }));
  const answers = new Map<string, WriteOutcome>();
  const judge = (ws: WriteSite, seen: ReadonlySet<ts.Node>): WriteOutcome => {
    const key = [ws.at.pos, ws.at.end, ws.via?.pos, ...[...holders].filter((h) => [...seen].some((f) => encloses(f, h))).map((h) => h.pos)].join();
    if (answers.has(key)) return answers.get(key);
    if (seen.size > 0 && budget.left-- <= 0) return "unfollowed";
    const answer = place(ws, seen);
    answers.set(key, answer);
    return answer;
  };
  const place = (ws: WriteSite, seen: ReadonlySet<ts.Node>): WriteOutcome => {
    let local: ts.Node | undefined = enclosingFunction(ws.at, fn);
    while (local && localName(local) === undefined) {
      const u = skipParensUp(local);
      if (!((ts.isCallExpression(u.parent) || ts.isNewExpression(u.parent)) && (u.parent.expression === u || u.parent.arguments?.includes(u as ts.Expression)))) return undefined;
      local = enclosingFunction(local, fn);
    }
    // A function handed by name to a call that is itself a check that can deny runs only after it (`guard(save)`).
    if (passedOnly && found.some((c) => c.call === ws.call && !c.reads) && !refusingCheck(ws, fn, found.filter((c) => c.call !== ws.at), dc)) return "guarded";
    const usable = found.filter((c) => c.call !== ws.at && !seenIn(c, seen));
    if (local === undefined) return judgeWriteIn(ws, fn, usable, dc, fn, found);
    if (seen.has(local)) return undefined;
    const holder = local;
    const inside = judgeWriteIn(ws, holder, usable.filter((c) => encloses(holder, c.call)), dc, fn, found);
    if (inside === "guarded") return inside;
    const outside = localUses(holder, localName(holder)!, fn).map((use) => {
      const u = skipParensUp(use);
      const at = ts.isCallExpression(u.parent) ? u.parent : use;
      return judge({ ...ws, top: at, at, via: ts.isCallExpression(at) && at.expression !== u ? u : undefined }, new Set([...seen, holder]));
    });
    if (outside.length === 0) return undefined;
    return outside.find((v) => typeof v === "object") ?? (outside.includes("unfollowed") ? "unfollowed" : outside.includes("guarded") ? "guarded" : (inside ?? outside[0]));
  };
  const seenIn = (c: CheckSite, seen: ReadonlySet<ts.Node>) => [...seen].some((f) => encloses(f, c.call));
  const holder = enclosingFunction(w, fn);
  const ws = writeSiteOf(w, holder ?? fn);
  return ws && judge(ws, new Set());
}

// A check inside a function the action only defines runs where that function is called; gateSites places it
// there (`await ensure()`), so its body's own call has no position of its own.
const definedApart = (c: CheckSite, ws: WriteSite, fn: ts.Node): boolean => {
  for (let f = enclosingFunction(c.call, fn); f; f = enclosingFunction(f, fn)) if (localName(f) !== undefined && !encloses(f, ws.at)) return true;
  return false;
};

// GitLab #3833: the check whose refusal runs the write `ws`, when no check stops that caller first. Only this gives
// the "refused" verdict; with none, the write is judged by judgeWriteIn's other questions alone, which know nothing
// of rejection handlers, so this can add a row or rename one and never takes one away.
function refusingCheck(ws: WriteSite, fn: ts.Node, found: readonly CheckSite[], dc: DeniesCall): CheckSite | undefined {
  if (rejectionStepsOf(ws, fn).length === 0) return undefined;
  const placed = found.filter((c) => !definedApart(c, ws, fn)).map((c) => decidedAt(c, ws.at, fn));
  // A step or a function called at once is taken for a check by the names inside it, where the check itself is another site.
  const own = (c: CheckSite) => (isPromiseStep(c.call) ? c.chainOf !== undefined && !encloses(c.call, ws.at) : !isFunctionValue(stripParens(c.call.expression)));
  const byName = checksByName(rejectionStepsOf(ws, fn).map((step) => step.expression.expression), dc).filter((c) => runsOnRefusal(ws, c, fn, dc));
  const named = [...placed.filter((c) => own(c) && runsOnRefusal(ws, c, fn, dc) && (actsAsCheck(c, fn, dc) || chainMayDeny(c, ws, dc))), ...byName];
  // A `finally` still runs for a caller that a check in its own chain stopped. A check handed by name to a step runs
  // only once what the step is chained on has passed, so a refusal that reaches the step as a rejection stops first.
  const passedFirst = (c: CheckSite, r: CheckSite) => {
    if (c.reads || isPromiseStep(c.call) || !byName.includes(r) || !SIGNED_IN_CHECK.test(r.name) || !isPromiseStep(r.call)) return false;
    const before = r.call.expression.expression;
    return settlesBy(before, c.call) && rejects(c.call, before, fn, dc, true);
  };
  const earlier = [...placed, ...checksByName([fn], dc)];
  const inFinallyChain = (c: CheckSite) => rejectionStepsOf(ws, fn).some((step) => step.expression.name.text === "finally" && encloses(step.expression, c.call));
  const redundant = (r: CheckSite) => earlier.some((c) => c.call !== r.call && !inFinallyChain(c) && (passedFirst(c, r) || (!runsOnRefusal(ws, c, fn, dc) && stopsBefore(c, r, fn, dc))));
  const refused = named.find((c) => !redundant(c));
  if (refused === undefined) return undefined;
  const others = [...placed, ...checkShapedCalls(fn, dc).filter((c) => c.call !== ws.at)].filter((c) => !runsOnRefusal(ws, c, fn, dc) && !outranked(c, named, ws, fn, dc));
  const guards = (c: CheckSite) => (!c.reads && !isPromiseStep(c.call) && decidesBeforePromise(ws, c, fn)) || guardsWrite(c, ws, fn, dc);
  return others.some(guards) || armsGuard(others, ws.at, fn, dc) ? undefined : refused;
}

function judgeWriteIn(ws: WriteSite, fn: ts.Node, found: CheckSite[], dc: DeniesCall, action: ts.Node, all: CheckSite[]): WriteOutcome {
  const refused = refusingCheck(ws, fn, found, dc);
  if (refused) {
    const inner = passedOnly ? PASSED_OPEN.get(ws.call)?.rejected?.inner : undefined;
    const verb = inner === undefined ? ws.verb : ts.isPropertyAccessExpression(inner.expression) ? inner.expression.name.text : calleeName(inner);
    return { write: { ...ws, verb }, reason: "refused", check: refused };
  }
  const checks = found.filter((c) => !definedApart(c, ws, fn)).map((c) => decidedAt(c, ws.at, fn));
  const shaped = checkShapedCalls(fn, dc).filter((c) => c.call !== ws.at);
  const guards = [...checks, ...shaped];
  if (guards.some((c) => guardsWrite(c, ws, fn, dc)) || armsGuard(guards, ws.at, fn, dc)) return "guarded";
  const nested = (c: CheckSite) => ((f) => f !== undefined && !encloses(f, ws.at))(enclosingFunction(c.call, fn));
  const after = (c: CheckSite) => !mayPrecede(c.call, ws, fn) || (encloses(c.call, ws.call) && !functionBetween(ws.call, c.call));
  const late = () => checks.find((c) => ((c.call.getStart() >= ws.at.getEnd() && !nested(c)) || after(c)) && actsAsCheck(c, fn, dc));
  const before = checks.filter((c) => !after(c) && (c.call.getEnd() <= ws.at.getStart() || writeInside(ws)(c.call)));
  const quiet = before.filter(nested);
  const loose = quiet.filter((c) => !readStopsNobody(c, fn, dc));
  // A function called at once and not awaited: what it denies does not stop the write that follows.
  const dropped = loose.find((c) => isAsync(enclosingFunction(c.call, fn)!) && runsAt(c.call, fn).every((r) => !r.handed && isDropped(r.at)) && runsAt(c.call, fn).every((r) => r.at.getEnd() <= ws.at.getStart()));
  if (loose.some((c) => c !== dropped)) return "guarded";
  const direct = before.filter((c) => !nested(c));
  // A write in a function the action declares, or a read with a promise step chained on it: main left these
  // unjudged, so a guard passed along or an unread use of the result keeps them silent. GitLab #3828: one in a
  // function called where it is written is judged as the same write in the enclosing body is.
  const placed = !writeSites(action).includes(ws.call);
  const followed = placed || direct.some((c) => c.chainOf !== undefined || settledExpr(c.call) !== skipParensUp(c.call));
  if (followed && direct.length > 0 && (namesOtherCheck(action, all, dc.pattern ?? AUTH_PATTERN, ws) || direct.some((c) => c.session && resultMayStop(c, fn, dc, ws)))) return "guarded";
  if (direct.length > 0 && quiet.length === 0) return { write: ws, ...whyUnguarded(direct, ws, fn, dc, late) };
  const denied = late();
  if (denied && before.length === 0) return { write: ws, reason: "late", check: denied };
  // GitLab #2355: a write no denial was found for is unchecked, unless something else that may run before it
  // may be the check: a read in a function the action declares, a call shaped like a guard, or a guard
  // passed along.
  const held = found.filter((c) => definedApart(c, ws, fn) && !readStopsNobody(c, fn, dc) && !found.some((g) => runsAt(c.call, fn).some((r) => r.at === g.call)));
  if ([...held, ...checkShapedCalls(fn, dc, true)].some((c) => c.call !== ws.at && mayPrecede(c.call, ws, fn)) || namesOtherCheck(action, all, dc.pattern ?? AUTH_PATTERN, ws)) return "guarded";
  if (dropped) return { write: ws, reason: "unsettled", check: dropped };
  const early = before[0] ?? found.find((c) => definedApart(c, ws, fn) && c.session && mayPrecede(c.call, ws, fn));
  if (early) return { write: ws, ...(direct.length > 0 ? whyUnguarded(direct, ws, fn, dc, late) : { reason: "unchecked" as const, check: early, tested: decidesOn(early, fn) }) };
  const read = found.find((c) => runsAt(c.call, fn).length > 0);
  if (!found.every((c) => c.session)) return undefined;
  return read ? { write: ws, reason: "unread", check: read } : "open";
}

// Whether AUTH_PATTERN still matches `fn` with the calls of `found` taken out: a guard passed along
// (`gate(requireUser)`) may be the check, and has no position of its own. With a write `ws`, only one that may
// run before it counts.
function namesOtherCheck(fn: ts.Node, found: readonly CheckSite[], pattern: RegExp, ws?: WriteSite): boolean {
  const sf = fn.getSourceFile();
  if (!pattern.test(textWithout(sf, fn, found.map((c) => c.call.expression)))) return false;
  if (ws === undefined) return true;
  const names: ts.Node[] = [];
  const visit = (n: ts.Node) => {
    if (found.some((c) => c.call.expression === n)) return;
    if (ts.isIdentifier(n) && pattern.test(n.text)) names.push(n);
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return names.length === 0 || names.some((n) => mayPrecede(n, ws, fn));
}

function whyUnguarded(before: CheckSite[], ws: WriteSite, fn: ts.Node, dc: DeniesCall, late: () => CheckSite | undefined): Pick<WriteVerdict, "reason" | "check" | "tested"> {
  const settlesFirst = (c: CheckSite) => settledAt(c, fn).some((n) => n.getEnd() <= ws.at.getStart() || writeInside(ws)(n));
  // 369-R3-2: a read that never settles, made in the write's own statement, runs alongside the write
  // (`Promise.allSettled([getCurrentUser(), db.post.delete(…)])`): not awaited before it, as a check.
  const unsettled = before.find((c) => (!c.reads || (settledAt(c, fn).length === 0 && (encloses(statementOf(ws.call), c.call) || (c.chainOf && isDropped(settledExpr(c.call)) && unknownUse(c, fn, dc))))) && !settlesFirst(c));
  if (unsettled) return { reason: "unsettled", check: unsettled };
  const deny = before.find((c) => !c.reads);
  if (deny) return { reason: "branch", check: deny };
  // 369-R2-1, 369-R2-2: a read this pass does not classify was placed at its call, as on main, and that
  // call does not run before the write on every path: main's reason.
  const unclassified = before.find((c) => unknownUse(c, fn, dc));
  if (unclassified) return { reason: "branch", check: unclassified };
  // GitLab #2281 (369-S1-3): "read" only where a denial on the session exists, late or on some path.
  const acted = before.find((c) => actsAsCheck(c, fn, dc));
  if (acted) return { reason: "read", check: acted };
  const after = late();
  if (after) return { reason: "late", check: after };
  return { reason: "unchecked", check: before[0]!, tested: before.some((c) => decidesOn(c, fn)) };
}

// GitLab #2281 (369-S1-3): the sentence for an action with no denial on its session read, by whether it
// tests the read at all.
const unactedSentence = (read: string, tested: boolean) =>
  tested
    ? `reads the caller's session with \`${read}\` and tests it, but nothing in it stops a caller without one: no return or throw in it runs for such a caller, no redirect it builds for one is returned or thrown, and no property read on it throws when it is empty.`
    : `reads the caller's session with \`${read}\`, but nothing in it acts on that result: no return, throw or redirect on it, no property read that throws when it is empty, and no condition on it.`;

function writeFindingText(v: WriteVerdict, noun: string, action: string): { title: string; evidence: string; impact: string } {
  const verb = v.write.verb;
  const head = `\`${action}\` is a ${noun} that writes data (\`${verb}\`)`;
  const endpoint = `${noun}s are public POST endpoints, invocable directly with a crafted request.`;
  if (v.reason === "unchecked") {
    return {
      title: `${noun} \`${action}\` writes data without denying a caller who has no session`,
      evidence: `${head} and ${unactedSentence(v.check.name, v.tested ?? false)} A caller with no session reaches the write. (GitLab #2281.)`,
      impact: `${endpoint} Reading the session does not stop a caller who has none: the write runs for any caller.`,
    };
  }
  if (v.reason === "unread") {
    return {
      title: `${noun} \`${action}\` writes data with no caller check before it`,
      evidence: `${head} and makes no caller check before the write. The only one found, \`${v.check.name}\`, reads the session after the write. (GitLab #2355.)`,
      impact: `${endpoint} The write runs for any caller: a session read made afterwards stops nobody.`,
    };
  }
  if (v.reason === "refused") {
    return {
      title: `${noun} \`${action}\` writes data for a caller its check rejects`,
      evidence: `${head} in a function that runs when the caller check \`${v.check.name}\` rejects: an argument of \`catch\` or \`finally\`, or the second argument of \`then\`, on the promise that check decides. The write (\`${verb}\`) therefore runs for a caller the check refuses. (GitLab #3833.)`,
      impact: `${endpoint} A caller the check rejects reaches the write.`,
    };
  }
  const lead = v.reason === "unsettled" ? "calls a caller check, but does not wait for it" : v.reason === "read" ? "reads the caller's session, but does not deny on it first" : "calls a caller check, but not first";
  return {
    title: `${noun} \`${action}\` writes data before its caller check runs`,
    evidence: `${head} and ${lead}. ${writeReason(v)} (GitLab #2201.)`,
    impact: `${endpoint} The write runs for a caller the check would reject: by the time it denies, the data has already changed.`,
  };
}

function writeReason(v: WriteVerdict): string {
  const { check, write } = v;
  if (v.reason === "branch") return `The check runs only on some paths: \`${check.name}\` sits in a branch, loop, catch clause or short-circuit that does not run before this write (\`${write.verb}\`).`;
  if (v.reason === "unsettled") return `The check does not settle before the write: \`${check.name}\` is not awaited before \`${write.verb}\` runs, so the write goes ahead before the check has decided and a rejection cannot stop it.`;
  if (v.reason === "read") return `The check runs after the write or only on some paths: \`${check.name}\` only reads the session, and nothing that stops a caller it finds absent (a return, throw or redirect on its result, a property read that throws when it is empty, or a condition that lets the write run only for a present caller) runs before this write (\`${write.verb}\`) on every path to it.`;
  if (encloses(check.call, write.call)) return `The check runs after the write: \`${write.verb}\` runs inside the arguments of \`${check.name}\`, so the write has already run for any caller by the time the check can deny.`;
  return `The check runs after the write: \`${check.name}\` is called after \`${write.verb}\`, so the write has already run for any caller by the time the check can deny.`;
}

// The statement holding `n`: its ancestor whose parent is a statement list.
function statementOf(n: ts.Node): ts.Node {
  let u = n;
  while (u.parent && !isStatementList(u.parent)) u = u.parent;
  return u;
}

// Why no check guards the purge `e`, in a sentence for the finding's evidence. `call` is `e`'s own name
// and `every` names what the check had to precede.
function orderReason(checks: CheckSite[], e: ts.Node, fn: ts.Node, noun: string, call: string, every: string, dc: DeniesCall): string {
  const before = checks.filter((c) => c.call.getEnd() <= e.getStart());
  const first = before[0];
  if (first === undefined) {
    const late = checks.find((c) => c.call.getStart() >= e.getEnd()) ?? checks[0]!;
    return `The check runs after the ${noun}: \`${late.name}\` is called after \`${call}\`, so the ${noun} has already run for any caller by the time the check can deny.`;
  }
  const branch = `The check runs after the ${noun} or only on some paths: \`${first.name}\` sits in a branch, loop or callback that does not run before ${every}.`;
  const unsettled = before.find((c) => !c.reads && settledAt(c, fn).length === 0 && !encloses(statementOf(c.call), e));
  if (unsettled) return `The check does not settle before the ${noun}: \`${unsettled.name}\` is called without \`await\`, so \`${call}\` runs before the check has decided and a rejection cannot stop it.`;
  const read = before.find((c) => c.reads);
  // GitLab #2281 (369-R2-1, 369-R2-2): of a read this pass does not classify it says only what it measured.
  if (read && unknownUse(read, fn, dc)) return `The check runs after the ${noun} or only on some paths: this pass cannot tell whether \`${read.name}\`, or what the action does with its result, stops a caller who has none before ${every}.`;
  if (read) return `The check runs after the ${noun} or only on some paths: \`${read.name}\` only reads the session, and nothing that stops a caller it finds absent (a return, throw or redirect on its result, a property read that throws when it is empty, or a condition that lets the ${noun} run only for a present caller) runs before ${every}.`;
  return branch;
}

// GitLab #2281: the read before the purge `e` when the action's only checks are reads and nothing in it
// denies on any of them (no denial, no property read that throws, no check later), so no caller check
// runs at all; undefined otherwise. A session read is named over a call that only looks like one, and
// `tested` says whether the action tests a read without stopping anyone (369-S1-3).
function unactedRead(checks: CheckSite[], e: ts.Node, fn: ts.Node, dc: DeniesCall): { check: CheckSite; tested: boolean } | undefined {
  if (checks.some((c) => !c.reads || actsAsCheck(c, fn, dc) || unknownUse(c, fn, dc))) return undefined;
  const before = checks.filter((c) => c.call.getEnd() <= e.getStart() || encloses(e, c.call));
  const check = before[0];
  return check && { check, tested: checks.some((c) => decidesOn(c, fn)) };
}

// The statement of `block` that holds `n`, or undefined when `block` does not enclose `n`.
function enclosingChildOf(n: ts.Node, block: ts.Node): ts.Statement | undefined {
  for (let c: ts.Node = n; c.parent; c = c.parent) if (c.parent === block) return c as ts.Statement;
  return undefined;
}

// The checks an action makes, for both ordering checks (GitLab #1964, #2201, #2281). Each auth call in
// the action (AUTH_PATTERN on its callee) and each call gateIn accepts as a gate is a check site. An
// AUTH_PATTERN mention that is no call (a value passed along) has no position to order, so it keeps the
// earlier answer: silent. 356-S3-1: an envelope read (Clerk's or an unknown kind's `auth`) that also
// resolves to a local helper which only reads (a wrapper named `auth`) is read once, with the envelope
// its import gives; a resolved helper that can deny still counts as the denying check it is.
function actionChecks(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], pattern: RegExp): CheckSite[] {
  const reads = gates.sessionReads;
  const inline = authCallSites(sf, action, (call) => reads.refuses(pattern, path, call), (call) => reads.verifiedRead(pattern, path, call, action), readerKindResolver(sources, path, aliases), pattern);
  const duplicate = (g: CheckSite) => g.reads && inline.some((c) => c.call === g.call && c.envelope.length > 0);
  const verifying = reads.throwingVerifiersIn(path, action).map((call): CheckSite => ({ call, name: calleeName(call), reads: false, async: /^(?:jwtVerify|compactVerify)$/i.test(calleeName(call)), envelope: [], session: false }));
  return [...[...inline, ...gates.gateSites(pattern, path, action).filter((g) => !duplicate(g))].map((c) => ({ ...c, verifiers: reads.crediting(pattern, c.call, action, "base") })), ...verifying];
}

interface CallerChecks { anyCheck: boolean; checks: CheckSite[] }

// Whether the action makes a caller check, and where each runs. GitLab #2355: a check credited by a mention
// that is no call (a guard passed along) has no site. That keeps the action silent only when neither it nor a
// helper it calls, whatever the helper's name, makes a cookie-only session read; beside one, the mention is no
// evidence that the caller is checked.
function callerChecks(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], pattern = AUTH_PATTERN): CallerChecks {
  if (!gates.sessionReads.credits(pattern, path, action, "base")) return { anyCheck: false, checks: [] };
  const checks = actionChecks(sources, sf, path, action, gates, aliases, pattern);
  return { anyCheck: checks.length > 0 || gates.sessionReads.read(path, action) === undefined, checks };
}

// --- getClaims: a report unless a denial is found (324-R7-3, 324-S7-1, 324-S7-2) ---
//
// Main does not know `auth.getClaims()`, so it reports every action whose only caller evidence is one. Crediting it
// as a session read withdrew that report wherever the read went somewhere this pass does not follow. So for a read
// of the claims the default is turned round: what main says without it stands, unless a denial on a value followed
// from the read runs before the effect on every path. No call-position fallback counts, no use of unknown effect
// does, and neither does a test of the returned `error` alone: getClaims gives a signed-out caller
// `{ data: null, error: null }` (@supabase/auth-js 2.120.0), so `if (error) throw error` lets that caller through.
//
// The claims are followed through variables, destructuring, an object member they are stored in, a `then` callback,
// a function called at once, a function the action declares, and a helper the scan resolves (the forms #1500 follows).

// The vocabulary main's answer is found by.
const WITHOUT_CLAIMS = new RegExp(AUTH_PATTERN.source.replace("|getClaims", ""), AUTH_PATTERN.flags);

// What an expression gives for an absent caller: the envelope path to the empty part; `falsy`: false or "" there
// rather than null or undefined, so a member read on it does not throw; `empty`: which of those two it is.
interface Shape { envelope: readonly string[]; falsy?: boolean; empty?: EmptyForm }
interface Seed { param: ts.ParameterDeclaration; shape: Shape }
// A call that gives the claims back in some shape, or that stops an absent caller itself.
interface ClaimsSite { call: ts.CallExpression; async: boolean; returns?: Shape }
interface ClaimsValue { node: ts.Node; falsy: boolean; empty?: EmptyForm }
interface ClaimsFrame { fn: ts.Node; sites: ClaimsSite[]; values: ClaimsValue[]; results: { node: ts.Node; shape: Shape }[] }
interface ClaimsSummary { denies: boolean; returns?: Shape }

const LEFT_UNDEFINED: Shape = { envelope: [], empty: "undefined" };
const bodyOf = (fn: ts.Node): ts.Node | undefined => (fn as ts.FunctionLikeDeclaration).body;
const holderOf = (n: ts.Node): ts.Node | undefined => ts.findAncestor(n.parent, ts.isFunctionLike);

class ClaimsDenials {
  private readonly frames = new Map<string, ClaimsFrame>();
  private readonly summaries = new Map<string, ClaimsSummary>();
  private readonly siteOf = new Map<ts.CallExpression, ClaimsSite | undefined>();
  private readonly throwing = new Map<ts.Node, boolean>();
  readonly stops: DeniesCall;

  constructor(
    private readonly gates: GateResolver,
    private readonly action: ts.Node,
    private readonly bareStops: boolean,
  ) {
    this.stops = Object.assign((call: ts.CallExpression) => {
      const fn = this.calledFunction(call);
      return fn !== undefined && this.alwaysThrows(fn) && (!isAsync(fn) || ts.isAwaitExpression(skipParensUp(call).parent) || ts.isReturnStatement(skipParensUp(call).parent));
    }, { bareStops });
  }

  // Whether a denial on the claims runs before `target` on every path to it: in the function that holds it, or before
  // every use of that function. `instead`: another question to ask of each place, in place of the claims.
  guards(target: ts.Node, inside: (d: ts.Node) => boolean, instead?: (holder: ts.Node, at: ts.Node, inside: (d: ts.Node) => boolean) => boolean): boolean {
    const seen = new Set<ts.Node>();
    const queue: { at: ts.Node; inside: (d: ts.Node) => boolean; calls?: boolean }[] = [{ at: target, inside }];
    for (let q = queue.pop(); q; q = queue.pop()) {
      if (seen.has(q.at)) continue;
      seen.add(q.at);
      const holder = enclosingFunction(q.at, this.action) ?? this.action;
      const chain = chainHeadOf(q.at);
      const within = chain ? insideOf(chain) : q.inside;
      if (instead ? instead(holder, chain ?? q.at, within) : this.guardedIn(this.frame(holder), chain ?? q.at, within, chain !== undefined || q.calls)) continue;
      if (holder === this.action) return false;
      const name = localName(holder);
      const uses = name === undefined ? [holder] : localUses(holder, name, this.action);
      if (uses.length === 0) return false;
      for (const use of uses) {
        const u = skipParensUp(use);
        const call = ts.isCallExpression(u.parent) ? u.parent : undefined;
        if (call === undefined && name === undefined) return false;
        // `requireClaims().then(() => write)`: the callback runs only once the check has passed.
        if (!instead && call && call.arguments[0] === u && isPromiseStep(call) && call.expression.name.text === "then" && this.denying(call.expression.expression)) continue;
        const at = call && chainHeadOf(u) === undefined ? call : use;
        // GitLab #3828: a call of the function that holds the write is no check before it, though that function denies.
        queue.push({ at, inside: insideOf(at), calls: call !== undefined && call.expression === u });
      }
    }
    return true;
  }

  private denying(x: ts.Expression): boolean {
    const call = stripParens(x);
    const site = ts.isCallExpression(call) ? this.site(call) : undefined;
    return site !== undefined && site.returns === undefined;
  }

  // The function a call runs, when this pass resolves it.
  calledFunction(call: ts.CallExpression): ts.Node | undefined {
    return this.functionAt(call.expression, call);
  }

  private functionAt(x: ts.Expression, call?: ts.CallExpression): ts.Node | undefined {
    const c = stripParens(x);
    if (isFunctionValue(c)) return c;
    const own = ts.isIdentifier(c) ? bindingOf(c) : undefined;
    if (own === "parameter") return undefined;
    if (own !== undefined) {
      const f = ts.isVariableDeclaration(own) ? own.initializer && stripParens(own.initializer) : own;
      return f && isFunctionNode(f) ? f : undefined;
    }
    if (call === undefined || !(ts.isIdentifier(c) || (ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression)))) return undefined;
    const to = this.gates.declarationOf(call.getSourceFile().fileName, call);
    return to && isFunctionNode(to) ? to : undefined;
  }

  private site(call: ts.CallExpression): ClaimsSite | undefined {
    if (!this.siteOf.has(call)) {
      this.siteOf.set(call, undefined); // a call met again while it is being read adds nothing
      this.siteOf.set(call, this.readSite(call));
    }
    return this.siteOf.get(call);
  }

  private readSite(call: ts.CallExpression): ClaimsSite | undefined {
    if (isClaimsRead(call)) return { call, async: true, returns: { envelope: ["data"], empty: "null" } };
    if (isPromiseStep(call)) return this.stepSite(call);
    const fn = this.calledFunction(call);
    const { denies, returns } = fn ? this.summary(fn) : { denies: false, returns: undefined };
    // A function that is not async and hands nothing back has thrown by the time its call is over.
    if (fn && denies) return { call, async: isAsync(fn) || !ts.isBlock(bodyOf(fn)!) || returnsOf(fn).length > 0 };
    if (returns) return { call, async: true, returns };
    // A call named like a guard counts as it does beside any other session read, but one that resolves counts
    // only when a denial is found in it.
    if (!CHECK_SHAPED.test(calleeName(call))) return undefined;
    const path = call.getSourceFile().fileName;
    const to = this.gates.resolveCall(path, call);
    return to === undefined || denialReach(this.gates, path, call, this.bareStops) === "denies" ? { call, async: to === undefined || isAsync(to.node) } : undefined;
  }

  private stepSite(call: ts.CallExpression & { expression: ts.PropertyAccessExpression }): ClaimsSite | undefined {
    const from = stripParens(call.expression.expression);
    const base = ts.isCallExpression(from) ? this.site(from) : undefined;
    if (base === undefined) return undefined;
    const step = call.expression.name.text;
    if (step === "finally") return { ...base, call };
    if (step === "catch") return base.returns || call.arguments.every((a) => this.stopsOn(a)) ? { ...base, call } : undefined;
    // `then(ok, onReject)`: the second function takes the rejection as a `catch` does.
    if (base.returns === undefined) return call.arguments[1] === undefined || this.stopsOn(call.arguments[1]) ? { call, async: true } : undefined;
    const fn = call.arguments[0] && this.functionAt(call.arguments[0]);
    const param = fn && (fn as ts.SignatureDeclarationBase).parameters[0];
    if (!fn || !param) return undefined;
    const { denies, returns } = this.summary(fn, { param, shape: base.returns });
    return denies ? { call, async: true } : returns && { call, async: true, returns };
  }

  // Whether the function a rejection is handed to stops the action too.
  private stopsOn(handler: ts.Expression): boolean {
    const f = this.functionAt(handler);
    return f !== undefined && this.alwaysThrows(f);
  }

  // The shape a callback written in a `then` on the claims gets them in.
  private seedOf(fn: ts.Node): Seed | undefined {
    const u = skipParensUp(fn);
    const call = u.parent;
    if (!call || !isPromiseStep(call) || call.expression.name.text !== "then" || call.arguments[0] !== u) return undefined;
    const from = stripParens(call.expression.expression);
    const shape = ts.isCallExpression(from) ? this.site(from)?.returns : undefined;
    const param = (fn as ts.SignatureDeclarationBase).parameters[0];
    return shape && param && { param, shape };
  }

  private keyOf(fn: ts.Node, seed: Seed | undefined): string {
    return `${fn.getSourceFile().fileName}:${fn.pos}:${fn.end}:${seed ? `${seed.param.pos}:${seed.shape.envelope.join(".")}:${seed.shape.falsy ?? false}:${seed.shape.empty}` : ""}`;
  }

  // The claims' values in `fn`'s code, and the calls in it that give or check them, in the order they run.
  private frame(fn: ts.Node, seed = this.seedOf(fn)): ClaimsFrame {
    const key = this.keyOf(fn, seed);
    const known = this.frames.get(key);
    if (known) return known;
    const holder = fn === this.action ? undefined : holderOf(fn);
    const outer = holder && this.frame(holder);
    const again = this.frames.get(key);
    if (again) return again;
    const frame: ClaimsFrame = { fn, sites: [], values: [], results: [] };
    this.frames.set(key, frame);
    // A value an outer function read is the same value in a function written inside it.
    if (outer) {
      frame.values.push(...outer.values.filter((v) => encloses(fn, v.node)));
      frame.results.push(...outer.results.filter((r) => encloses(fn, r.node)));
    }
    if (seed && seed.param.initializer === undefined) {
      if (ts.isIdentifier(seed.param.name)) for (const node of identifierReads(fn, seed.param.name.text)) frame.results.push({ node, shape: seed.shape });
      this.addValues(frame, fromBinding(seed.param, seed.param.name, seed.shape.envelope, fn, 1), seed.shape, seed.param);
    }
    const visit = (n: ts.Node): void => {
      if (n !== fn && ts.isFunctionLike(n)) return;
      ts.forEachChild(n, visit);
      const site = ts.isCallExpression(n) ? this.site(n) : undefined;
      if (site) this.addSite(frame, site);
    };
    visit(fn);
    return frame;
  }

  private addSite(frame: ClaimsFrame, site: ClaimsSite): void {
    if (frame.sites.some((s) => s.call === site.call)) return;
    frame.sites.push(site);
    if (site.returns === undefined) return;
    const c = checkSiteOf(site);
    const { envelope, falsy } = site.returns;
    const whole = settledExpr(site.call);
    frame.results.push({ node: whole, shape: site.returns });
    const at = ts.isAwaitExpression(whole.parent) ? skipParensUp(whole.parent) : whole;
    if (ts.isVariableDeclaration(at.parent) && at.parent.initializer === at && ts.isIdentifier(at.parent.name)) for (const node of identifierReads(frame.fn, at.parent.name.text)) frame.results.push({ node, shape: site.returns });
    const values = settledAt(c, frame.fn).map((settled) => readValues(c, settled, frame.fn));
    this.addValues(frame, values.flatMap((v) => v ?? []), site.returns, site.call);
    // A result with no envelope put straight into an object is followed from there.
    if (values.includes(undefined) && envelope.length === 0 && !falsy) this.addStored(frame, { node: whole, falsy: false, empty: site.returns.empty });
  }

  private addValues(frame: ClaimsFrame, nodes: readonly ts.Node[], shape: Shape, of?: ts.Node, holder?: ts.VariableDeclaration): void {
    const falsy = shape.falsy ?? false;
    for (const node of nodes) {
      // What a call made of the claims says nothing, unless it is the call `of`, whose answer is known; nor does a
      // pattern whose default may stand in for them, or a comparison of a value whose empty form is not null.
      if ((PROXY_VALUES.has(node) && [...(PROXIED_BY.get(node) ?? [])].some((by) => by !== of)) || DEFAULTED.has(node) || frame.values.some((v) => v.node === node) || (falsy && (DESTRUCTURED.has(node) || DERIVED.has(node)))) continue;
      // Nor does one a made-up object or default supplies, or a variable that no longer holds the claims (324-S9-1).
      const supplied = suppliedAt(node, frame.fn);
      if (supplied === "something" || !onlyFromRead(node, frame.fn, (call) => this.site(call)?.returns !== undefined)) continue;
      const own = falsy ? undefined : this.emptyAt(frame, node, shape, of, holder);
      const value: ClaimsValue = { node, falsy, empty: supplied === "either" ? undefined : own === "undefined" ? (supplied ?? own) : own };
      frame.values.push(value);
      this.addStored(frame, value);
      this.handedOn(frame, value);
    }
  }

  private addStored(frame: ClaimsFrame, value: ClaimsValue): void {
    const stored = storedIn(value, frame.fn);
    if (stored) this.addValues(frame, stored.nodes, { envelope: [stored.key], empty: stored.empty }, undefined, stored.holder);
  }

  // Which of null and undefined an absent caller leaves in `x`, a value taken from a result of this `shape`: what the
  // shape says for the empty part itself and another name for it, undefined for a member read off that part, and not
  // known for a variable that is written again or a way of taking it apart this does not read. `of`: the call or the
  // parameter that gives the result; `holder`: the object the value was stored in.
  private emptyAt(frame: ClaimsFrame, x: ts.Node, shape: Shape, of?: ts.Node, holder?: ts.VariableDeclaration): EmptyForm | undefined {
    let e = x;
    while (isCast(e) || ts.isAwaitExpression(e)) e = (e as ts.ParenthesizedExpression).expression;
    if (DERIVED.get(e) === "nullish") return "undefined";
    if (ts.isPropertyAccessExpression(e)) {
      let base: ts.Node = e.expression;
      while (isCast(base) || ts.isAwaitExpression(base)) base = (base as ts.ParenthesizedExpression).expression;
      const own = holder ? ts.isIdentifier(base) && bindingOf(base) === holder : frame.results.some((r) => r.node === base);
      const part = shape.envelope.length === 1 && pathStep(e.name.text, shape.envelope[0]);
      return part ? (own ? shape.empty : undefined) : "undefined";
    }
    if (ts.isCallExpression(e)) return shape.envelope.length === 0 ? shape.empty : undefined;
    if (!ts.isIdentifier(e)) return undefined;
    const bound = bindingOf(e);
    // bindingOf does not read array patterns: `const [{ data }] = await Promise.all([…])` is found from the call.
    const all = bound === undefined && of && ts.isCallExpression(of) ? awaitedPromiseAll(of)?.all : undefined;
    const d = bound === "parameter" ? of : (bound ?? (all && skipParensUp(skipParensUp(all).parent).parent));
    if (!d || !(ts.isParameter(d) || ts.isVariableDeclaration(d)) || writtenAgain(e.text, frame.fn)) return undefined;
    if (ts.isIdentifier(d.name)) {
      if (ts.isParameter(d)) return d.name.text === e.text && shape.envelope.length === 0 ? shape.empty : undefined;
      return d.initializer && this.emptyAt(frame, d.initializer, shape, of, holder);
    }
    const path = pathTo(d.name, e.text);
    if (path === undefined) return undefined;
    return path.length === shape.envelope.length && path.every((key, i) => pathStep(key, shape.envelope[i])) ? shape.empty : "undefined";
  }

  // A helper the scan resolves that is given the value may deny on it, or give back a test of it.
  private handedOn(frame: ClaimsFrame, value: ClaimsValue): void {
    const kind = DERIVED.get(value.node);
    // `!data` is true for an absent caller: what a function makes of it is not read. `!!data` is false, not null.
    if (kind === "neg") return;
    const falsy = value.falsy || kind === "false" || kind === "falsy";
    let u: ts.Node = value.node;
    while (isCast(u.parent) || (ts.isPropertyAccessExpression(u.parent) && u.parent.expression === u && !falsy)) u = u.parent;
    const call = u.parent;
    if (!ts.isCallExpression(call) || !call.arguments.includes(u as ts.Expression)) return;
    const fn = this.calledFunction(call);
    const param = fn && (fn as ts.SignatureDeclarationBase).parameters[call.arguments.indexOf(u as ts.Expression)];
    if (!fn || !param) return;
    const { denies, returns } = this.summary(fn, { param, shape: { envelope: [], falsy, empty: emptyRead(u, value) } });
    if (denies) this.addSite(frame, { call, async: isAsync(fn) });
    else if (returns) this.addSite(frame, { call, async: isAsync(fn), returns });
  }

  // What calling `fn` does for an absent caller. It denies when nothing it returns, and not its end either, is
  // reached by one.
  private summary(fn: ts.Node, seed?: Seed): ClaimsSummary {
    const key = this.keyOf(fn, seed);
    const known = this.summaries.get(key);
    if (known) return known;
    this.summaries.set(key, { denies: false });
    const answer = this.summarise(fn, seed);
    this.summaries.set(key, answer);
    return answer;
  }

  private summarise(fn: ts.Node, seed?: Seed): ClaimsSummary {
    const body = bodyOf(fn);
    if (!body || (fn as ts.FunctionLikeDeclaration).asteriskToken) return { denies: false };
    const frame = this.frame(fn, seed);
    const reached = returnsOf(fn).filter((r) => !(r.expression && stopsExpr(r.expression, this.stops)) && !this.guardedIn(frame, r, insideOf(r)));
    const falls = ts.isBlock(body) && !alwaysStops(body, this.stops) && !this.denials(frame).some((d) => unconditionalIn(d, body));
    const given = ts.isBlock(body) ? reached.map((r) => r.expression) : this.guardedIn(frame, body, insideOf(body)) || stopsExpr(body as ts.Expression, this.stops) ? [] : [body as ts.Expression];
    if (given.length === 0 && !falls) return { denies: true };
    if (frame.values.length === 0 && frame.results.length === 0) return { denies: false };
    const shapes = [...given.map((x) => (x ? this.shapeOf(x, frame) : LEFT_UNDEFINED)), ...(falls ? [LEFT_UNDEFINED] : [])];
    const first = shapes[0];
    if (first === undefined || shapes.some((x) => x === undefined || x.envelope.join(".") !== first.envelope.join("."))) return { denies: false };
    return { denies: false, returns: { envelope: first.envelope, falsy: shapes.some((x) => x!.falsy), empty: sameEmpty(shapes) } };
  }

  private shapeOf(x: ts.Expression, frame: ClaimsFrame): Shape | undefined {
    let e = x;
    while (isCast(e) || ts.isAwaitExpression(e)) e = (e as ts.ParenthesizedExpression).expression;
    if (NULLISH_EXPR(e)) return { envelope: [], empty: emptyOf(e) };
    if (FALSY_LITERAL(e)) return { envelope: [], falsy: true };
    const whole = frame.results.find((r) => r.node === e || r.node === skipParensUp(e));
    if (whole) return whole.shape;
    if (ts.isConditionalExpression(e)) {
      const cond = e.condition;
      const arms = [this.holds(frame, cond, presence) ? undefined : e.whenTrue, this.holds(frame, cond, absence) ? undefined : e.whenFalse].flatMap((a) => (a ? [this.shapeOf(a, frame)] : []));
      return arms.length === 1 ? arms[0] : undefined;
    }
    if (ts.isBinaryExpression(e) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(e.operatorToken.kind)) {
      const left = this.shapeOf(e.left, frame);
      const right = this.shapeOf(e.right, frame);
      return left && right && left.envelope.length === 0 && right.envelope.length === 0 ? { envelope: [], falsy: (left.falsy ?? false) || (right.falsy ?? false), empty: right.empty } : undefined;
    }
    if (ts.isObjectLiteralExpression(e)) {
      const parts: Shape[] = [];
      const keys = e.properties.flatMap((p) => {
        const value = ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined;
        const shape = value && this.shapeOf(value, frame);
        if (!shape || shape.envelope.length > 0 || shape.falsy || !p.name || staticKey(p.name) === undefined) return [];
        parts.push(shape);
        return [staticKey(p.name)!];
      });
      return keys.length > 0 && !e.properties.some((p) => ts.isSpreadAssignment(p)) ? { envelope: [keys.join("|")], empty: sameEmpty(parts) } : undefined;
    }
    const value = frame.values.find((v) => !v.falsy && nullishWhenAbsent(v.node) && readsValue(e, v.node));
    if (value) return { envelope: [], empty: emptyRead(e, value) };
    return this.holds(frame, e, presence) ? { envelope: [], falsy: true } : undefined;
  }

  private holds(frame: ClaimsFrame, x: ts.Expression, test: (cond: ts.Expression, v: ts.Node) => boolean): boolean {
    return frame.values.some((v) => judging(v, () => test(x, v.node)));
  }

  // The denials in a frame, with the value each acts on: an if, a `||` or `??` before a stop, a `?:`, an assertion, a
  // `switch` whose default stops, a member read that throws, and a call that denies.
  private denialsOn(frame: ClaimsFrame, v: ClaimsValue): ts.Node[] {
    const on = judging(v, () => denialOn(v.node, this.stops));
    // A function of the code named like an assertion (`ok(claims)`) is judged by its body (handedOn).
    const d = on && ts.isCallExpression(on) && !this.stops(on) && this.calledFunction(on) ? undefined : on;
    const t = v.falsy ? undefined : throwsWhenEmpty(v.node);
    const w = v.falsy ? undefined : stoppingSwitch(v.node, this.stops);
    return [d, t !== undefined && throwsForAbsent(t, frame.values.map((x) => x.node), frame.fn) ? t : undefined, w].filter((x): x is ts.Node => x !== undefined);
  }

  private checkedAt(frame: ClaimsFrame): ts.Node[] {
    return frame.sites.filter((s) => s.returns === undefined && !this.swallowedAt(s.call)).flatMap((s) => settledAt(checkSiteOf(s), frame.fn));
  }

  private denials(frame: ClaimsFrame): ts.Node[] {
    return [...this.checkedAt(frame), ...frame.values.flatMap((v) => this.denialsOn(frame, v))];
  }

  private swallowedAt(call: ts.CallExpression): boolean {
    for (let u: ts.Node = skipParensUp(call); ts.isPropertyAccessExpression(u.parent) && ts.isCallExpression(u.parent.parent); u = skipParensUp(u.parent.parent)) {
      if (u.parent.name.text === "catch" && !u.parent.parent.arguments.every((a) => this.stopsOn(a))) return true;
    }
    return false;
  }

  private guardedIn(frame: ClaimsFrame, at: ts.Node, inside: (d: ts.Node) => boolean, chained = false): boolean {
    const fn = frame.fn;
    // A promise handed back is the caller's to wait for.
    if (!chained && frame.sites.some((s) => s.returns === undefined && !this.swallowedAt(s.call) && ((ts.isReturnStatement(at) && at === settledExpr(s.call).parent) || at === settledExpr(s.call)))) return true;
    if (this.checkedAt(frame).some((n) => runsBefore(n, at, fn, false, true) || inside(n))) return true;
    return frame.values.some((v) =>
      judging(v, () => runsBefore(v.node, at, fn, true)) ||
      this.denialsOn(frame, v).some((d) => runsBefore(d, at, fn) || inside(d) || judging(v, () => inPassingArm(d, v.node, at, this.stops)) || (ts.isSwitchStatement(d) && encloses(d.caseBlock, at))) ||
      (!v.falsy && inPresentCase(v.node, at, this.stops)));
  }

  // Whether calling `fn` never returns: it throws, or calls something that does, on every path.
  private alwaysThrows(fn: ts.Node): boolean {
    const known = this.throwing.get(fn);
    if (known !== undefined) return known;
    this.throwing.set(fn, false);
    const body = bodyOf(fn);
    const answer = body !== undefined && (ts.isBlock(body) ? alwaysStops(body, this.stops) && returnsOf(fn).every((r) => r.expression !== undefined && stopsExpr(r.expression, this.stops)) : stopsExpr(body as ts.Expression, this.stops));
    this.throwing.set(fn, answer);
    return answer;
  }
}

// --- getUser: a stop on the `error` it returns is a denial (GitLab #3752) ---
//
// For a caller with no session, or one whose token is not valid, getUser() gives `{ data: { user: null }, error }` with
// an error object there (@supabase/auth-js 2.120.0, `_getUser`), so `if (error) throw error` stops that caller. Of the
// three Supabase reads only getUser does: getSession() and getClaims() give no session `error: null`.
//
// Asked only of a write or purge that would be reported, and strict, since its answer takes a finding away. It reads
// the `error` member itself, in the function that holds the write or an outer one, through awaits, casts,
// destructuring, `Promise.all` and variables that are never written again, and a boolean made of it and kept in a
// `const`. A member of the error (`error.status`), a default or rest element, a function the error is handed to and a
// helper that gives it back are not read.
//
// Each name is resolved once per action, and its uses are read once (402-S1-1, 402-R1-1): client code can give one
// result hundreds of names. Past MAX_RESULT_NAMES names in a row the stop is not read, which leaves the finding.
const MAX_RESULT_NAMES = 200;

// What an expression holds: a getUser() result or its `error`, or the values of a `Promise.all`. `awaited`: no longer a
// promise. `clean`: nothing can have changed the object under any name it went through. `names`: how many those are.
// The `depth` asked with is how many names lie between the first one asked for and this one.
interface HeldResult {
  readonly holds: "result" | "error" | ts.ArrayLiteralExpression;
  readonly awaited: boolean;
  readonly clean: boolean;
  readonly names: number;
}

class UserErrorStops {
  private readonly held = new Map<ts.Node, { node: ts.Node; kind: DerivedKind }[]>();
  private readonly resolved = new Map<ts.Identifier, HeldResult | undefined>();
  private readonly untouched = new Map<ts.Identifier, boolean>();
  private readonly declared = new Map<ts.Identifier, ts.VariableDeclaration | undefined>();
  private reads: Map<string, ts.Identifier[]> | undefined;
  private readonly placed: ClaimsDenials;

  constructor(
    gates: GateResolver,
    private readonly action: ts.Node,
    bareStops: boolean,
  ) {
    this.placed = new ClaimsDenials(gates, action, bareStops);
  }

  guards(target: ts.Node, inside: (d: ts.Node) => boolean): boolean {
    const stops = this.placed.stops;
    return this.placed.guards(target, inside, (holder, at, within) =>
      this.heldIn(holder).some(({ node, kind }) =>
        asKind(node, kind, () => {
          const d = this.byKnownStop(denialOn(node, stops));
          return runsBefore(node, at, holder, true, false, true) || (d !== undefined && (runsBefore(d, at, holder, false, false, true) || within(d) || inPassingArm(d, node, at, stops)));
        })));
  }

  // A `redirect` or `invariant` that the code itself declares, and that is not read to stop, makes no denial.
  private byKnownStop(d: ts.Node | undefined): ts.Node | undefined {
    const ownStop = (n: ts.CallExpression): boolean => {
      const c = n.expression;
      if (this.placed.stops(n) || !(DENIAL_CALL.test(calleeName(n)) || KNOWN_ASSERTION.test(c.getText()))) return false;
      if (ts.isIdentifier(c) && bindingOf(c) !== undefined) return true;
      const to = this.placed.calledFunction(n);
      return to !== undefined && to.getSourceFile() !== n.getSourceFile(); // here it is one out of reach of this call
    };
    const visit = (n: ts.Node): boolean => (ts.isCallExpression(n) && ownStop(n)) || (ts.forEachChild(n, visit) ?? false);
    return d === undefined || visit(d) ? undefined : d;
  }

  // The expressions in `fn` that hold a getUser error, and the reads of a `const` test of one.
  private heldIn(fn: ts.Node): { node: ts.Node; kind: DerivedKind }[] {
    const known = this.held.get(fn);
    if (known) return known;
    const out = new Map<ts.Node, DerivedKind>();
    const visit = (n: ts.Node): void => {
      if ((ts.isIdentifier(n) || ts.isPropertyAccessExpression(n)) && this.resultOf(n, 0)?.holds === "error") this.hold(fn, n, "there", out, 0);
      ts.forEachChild(n, visit);
    };
    if (mentionsGetUser(this.action)) visit(fn);
    const list = [...out].map(([node, kind]) => ({ node, kind }));
    this.held.set(fn, list);
    return list;
  }

  private hold(fn: ts.Node, node: ts.Node, kind: DerivedKind, out: Map<ts.Node, DerivedKind>, depth: number): void {
    if (out.has(node) || depth > MAX_RESULT_NAMES) return;
    out.set(node, kind);
    let test: ts.Node = node;
    for (let p = test.parent; isCast(p) || ts.isPrefixUnaryExpression(p) || ts.isBinaryExpression(p) || (ts.isCallExpression(p) && isBooleanCall(p) && p.expression !== test); p = test.parent) test = p;
    const d = test.parent;
    if (test === node || !ts.isVariableDeclaration(d) || d.initializer !== test || !ts.isIdentifier(d.name) || !isConst(d)) return;
    const name = d.name.text;
    const of = asKind(node, kind, () => (absence(test as ts.Expression, node) ? "there" : presence(test as ts.Expression, node) ? "falsy" : undefined));
    if (of) for (const read of this.readsOf(name)) if (encloses(fn, read) && this.declarationOf(read) === d) this.hold(fn, read, of, out, depth + 1);
  }

  private readsOf(name: string): readonly ts.Identifier[] {
    if (!this.reads) {
      this.reads = new Map();
      const all = this.reads;
      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && isValueRead(n)) {
          const same = all.get(n.text);
          if (same) same.push(n);
          else all.set(n.text, [n]);
        }
        ts.forEachChild(n, visit);
      };
      visit(this.action);
    }
    return this.reads.get(name) ?? [];
  }

  private declarationOf(id: ts.Identifier): ts.VariableDeclaration | undefined {
    if (!this.declared.has(id)) this.declared.set(id, declarationOf(id));
    return this.declared.get(id);
  }

  // What `x` holds of a getUser() result, read through awaits, casts, member reads and names.
  private resultOf(x: ts.Node, depth: number): HeldResult | undefined {
    if (ts.isAwaitExpression(x)) return awaitedResult(this.resultOf(x.expression, depth));
    if (isCast(x)) return this.resultOf((x as ts.ParenthesizedExpression).expression, depth);
    if (ts.isPropertyAccessExpression(x)) return this.memberOf(this.resultOf(x.expression, depth), x.name.text, depth);
    if (ts.isCallExpression(x)) {
      if (isUserRead(x)) return { holds: "result", awaited: false, clean: true, names: 0 };
      const list = x.arguments[0];
      if (x.expression.getText() !== "Promise.all" || !list || !ts.isArrayLiteralExpression(list) || list.elements.some((e) => ts.isSpreadElement(e))) return undefined;
      return { holds: list, awaited: false, clean: true, names: 0 };
    }
    if (!ts.isIdentifier(x)) return undefined;
    const d = this.declarationOf(x);
    const name = d && nameIn(d.name, x.text);
    if (!d || !name) return undefined;
    if (!this.resolved.has(name)) {
      this.resolved.set(name, undefined); // a name met again while it is being resolved holds nothing
      this.resolved.set(name, this.namedResult(d, name, depth + 1));
    }
    return this.resolved.get(name);
  }

  private namedResult(d: ts.VariableDeclaration, name: ts.Identifier, depth: number): HeldResult | undefined {
    // A `var` is there, and undefined, before and without its read; one declared outside the action is not of this request.
    if (depth > MAX_RESULT_NAMES || !d.initializer || !(d.parent.flags & ts.NodeFlags.BlockScoped) || !encloses(this.action, d) || writesIn(this.action).names.has(name.text)) return undefined;
    const own = keysTo(d.name, name.text);
    if (own === undefined) return undefined;
    let held = this.resultOf(d.initializer, depth);
    for (const key of own) held = this.memberOf(held, key, depth);
    if (!held || held.names >= MAX_RESULT_NAMES) return undefined;
    return { ...held, clean: held.holds === "error" || (held.clean && this.onlyRead(d, name, 0)), names: held.names + 1 };
  }

  // The member `key` of a result, or the slot `[n]` of a list, once it is no longer a promise.
  private memberOf(of: HeldResult | undefined, key: string, depth: number): HeldResult | undefined {
    if (!of?.awaited || !of.clean || of.holds === "error") return undefined;
    if (of.holds === "result") return key === "error" ? { ...of, holds: "error" } : undefined;
    const slot = /^\[(\d+)\]$/.exec(key);
    const element = slot ? of.holds.elements[Number(slot[1])] : undefined;
    const held = element && awaitedResult(this.resultOf(element, depth));
    return held && { ...held, names: held.names + of.names };
  }

  // Whether nothing in the action can change the object the name `d` binds holds: each use reads a member, takes it
  // apart, awaits, returns or logs it, or gives it another name of which the same is true.
  private onlyRead(d: ts.VariableDeclaration, name: ts.Identifier, depth: number): boolean {
    let known = this.untouched.get(name);
    if (known === undefined) {
      this.untouched.set(name, false); // names that hold one another hold no result
      known = depth < MAX_RESULT_NAMES && this.readsOf(name.text).every((r) => this.declarationOf(r) !== d || this.isReadOnly(r, depth));
      this.untouched.set(name, known);
    }
    return known;
  }

  private isReadOnly(read: ts.Identifier, depth: number): boolean {
    let u: ts.Node = read;
    while (isCast(u.parent) || ts.isAwaitExpression(u.parent)) u = u.parent;
    const p = u.parent;
    if (ts.isPropertyAccessExpression(p) && p.expression === u) {
      let m: ts.Node = p;
      while (isCast(m.parent)) m = m.parent;
      return !(isAssignment(m.parent) && m.parent.left === m) && !ts.isDeleteExpression(m.parent) && !(ts.isCallExpression(m.parent) && m.parent.expression === m) && !isTarget(m);
    }
    if (ts.isVariableDeclaration(p) && p.initializer === u) return !ts.isIdentifier(p.name) || this.onlyRead(p, p.name, depth + 1);
    return ts.isReturnStatement(p) || ts.isExpressionStatement(p) || (ts.isCallExpression(p) && p.expression !== u && LOG_CALL.test(p.expression.getText()));
  }
}

const awaitedResult = (held: HeldResult | undefined): HeldResult | undefined => held && { ...held, awaited: true };

// Runs `ask` with `node` read as a value of `kind`, whatever another pass took it for.
function asKind<T>(node: ts.Node, kind: DerivedKind, ask: () => T): T {
  const was = DERIVED.get(node);
  DERIVED.set(node, kind);
  const answer = ask();
  if (was === undefined) DERIVED.delete(node);
  else DERIVED.set(node, was);
  return answer;
}

const isUserRead = (call: ts.CallExpression): boolean => {
  const c = call.expression;
  if (!ts.isPropertyAccessExpression(c) || c.name.text !== "getUser") return false;
  const on = stripParens(c.expression);
  return (ts.isPropertyAccessExpression(on) && on.name.text === "auth") || holdsAuthMember(on);
};

const MENTIONS_GET_USER = new WeakMap<ts.Node, boolean>();
function mentionsGetUser(fn: ts.Node): boolean {
  let known = MENTIONS_GET_USER.get(fn);
  if (known === undefined) {
    const visit = (n: ts.Node): boolean => (ts.isCallExpression(n) && isUserRead(n)) || (ts.forEachChild(n, visit) ?? false);
    known = visit(fn);
    MENTIONS_GET_USER.set(fn, known);
  }
  return known;
}

// Whether `m` is written to by a pattern, a loop head or `++` (`({ error: r.error } = x)`).
function isTarget(m: ts.Node): boolean {
  for (let c = m, p = m.parent; p && !isStatementList(p) && !ts.isFunctionLike(p); c = p, p = p.parent) {
    if ((ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(p.operator)) return true;
    if (isAssignment(p)) return p.left === c;
    if (ts.isForOfStatement(p) || ts.isForInStatement(p)) return p.initializer === c;
  }
  return false;
}

// The variable declaration an identifier reads, one that takes an array apart included (bindingOf leaves those out).
function declarationOf(id: ts.Identifier): ts.VariableDeclaration | undefined {
  const inList = (list: ts.VariableDeclarationList) => list.declarations.find((d) => nameIn(d.name, id.text));
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    if (ts.isFunctionLike(n) && ((n as ts.SignatureDeclarationBase).parameters.some((p) => nameIn(p.name, id.text)) || (ts.isFunctionExpression(n) && n.name?.text === id.text))) return undefined;
    if (ts.isCatchClause(n) && n.variableDeclaration && nameIn(n.variableDeclaration.name, id.text)) return undefined;
    if ((ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n)) && n.initializer && ts.isVariableDeclarationList(n.initializer) && inList(n.initializer)) return undefined;
    if (!(ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n) || ts.isCaseClause(n) || ts.isDefaultClause(n))) continue;
    const names = namesOf(n);
    if (names.has(id.text)) return names.get(id.text);
  }
  return undefined;
}

// What each name declared directly in a list of statements is: a variable, or undefined for a function or a class.
const DECLARED_NAMES = new WeakMap<ts.Node, Map<string, ts.VariableDeclaration | undefined>>();
function namesOf(list: ts.Block | ts.SourceFile | ts.ModuleBlock | ts.CaseClause | ts.DefaultClause): Map<string, ts.VariableDeclaration | undefined> {
  const known = DECLARED_NAMES.get(list);
  if (known) return known;
  const names = new Map<string, ts.VariableDeclaration | undefined>();
  const add = (name: string, d: ts.VariableDeclaration | undefined) => { if (!names.has(name)) names.set(name, d); };
  for (const st of list.statements) {
    if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) add(st.name.text, undefined);
    if (!ts.isVariableStatement(st)) continue;
    for (const d of st.declarationList.declarations) {
      const bind = (b: ts.BindingName): void => {
        if (ts.isIdentifier(b)) add(b.text, d);
        else for (const el of b.elements) if (ts.isBindingElement(el)) bind(el.name);
      };
      bind(d.name);
    }
  }
  DECLARED_NAMES.set(list, names);
  return names;
}

// The keys from a pattern down to the name it binds, a slot of an array as `[n]`; undefined past a default or a rest
// element, or a key that is computed.
function keysTo(pattern: ts.BindingName, name: string): string[] | undefined {
  if (ts.isIdentifier(pattern)) return pattern.text === name ? [] : undefined;
  for (const [i, el] of pattern.elements.entries()) {
    if (!ts.isBindingElement(el) || !nameIn(el.name, name)) continue;
    const key = ts.isArrayBindingPattern(pattern) ? `[${i}]` : staticKey((el.propertyName ?? el.name) as ts.BindingName);
    const rest = keysTo(el.name, name);
    return el.initializer || el.dotDotDotToken || key === undefined || rest === undefined ? undefined : [key, ...rest];
  }
  return undefined;
}

const isClaimsRead = (call: ts.CallExpression): boolean => {
  const c = call.expression;
  if (!ts.isPropertyAccessExpression(c) || c.name.text !== "getClaims") return false;
  const on = stripParens(c.expression);
  return ts.isPropertyAccessExpression(on) ? on.name.text === "auth" : ts.isIdentifier(on) && on.text === "auth";
};

const checkSiteOf = (s: ClaimsSite): CheckSite => ({ call: s.call, name: calleeName(s.call), reads: s.returns !== undefined, async: s.async, envelope: s.returns?.envelope ?? [], session: true });

// 324-S8-2: the first call of the promise chain `at` is an argument of, when what runs there may run for the very
// caller the chain rejects: an argument of `finally` or `catch`, or the second one of `then`.
function chainHeadOf(at: ts.Node): ts.Node | undefined {
  let head: ts.Node | undefined;
  for (let c = at, p = at.parent; p && !isStatementList(p) && !ts.isFunctionLike(p); c = p, p = p.parent) {
    if (!isPromiseStep(p) || p.expression === c || (p.expression.name.text === "then" && p.arguments[0] === c)) continue;
    head = p;
    while (isPromiseStep(head)) head = stripParens(head.expression.expression);
  }
  return head;
}

// What is evaluated as part of `n` on every path, before a call `n` runs.
const insideOf = (n: ts.Node) => (d: ts.Node) => d !== n && encloses(n, d) && unconditionalIn(d, n);

// The `return` statements of `fn` itself.
function returnsOf(fn: ts.Node): ts.ReturnStatement[] {
  const out: ts.ReturnStatement[] = [];
  const visit = (n: ts.Node) => {
    if (n !== fn && ts.isFunctionLike(n)) return;
    if (ts.isReturnStatement(n)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return out;
}

// Runs `ask` with what an absent caller leaves in the value known to the tests it reads: null or undefined
// (claimsJudged), or false or "" (DERIVED).
function judging<T>(v: ClaimsValue, ask: () => T): T {
  const outer = claimsJudged;
  const marked = v.falsy && !DERIVED.has(v.node);
  claimsJudged = v;
  if (marked) DERIVED.set(v.node, "falsy");
  const answer = ask();
  if (marked) DERIVED.delete(v.node);
  claimsJudged = outer;
  return answer;
}

const sameEmpty = (shapes: readonly (Shape | undefined)[]): EmptyForm | undefined => (shapes.every((x) => x?.empty === shapes[0]?.empty) ? shapes[0]?.empty : undefined);

// The property names from a pattern down to the name it binds; undefined where a default may stand in on the way.
function pathTo(pattern: ts.BindingName, name: string): string[] | undefined {
  if (ts.isIdentifier(pattern)) return pattern.text === name ? [] : undefined;
  for (const el of pattern.elements) {
    if (!ts.isBindingElement(el) || el.initializer || el.dotDotDotToken) continue;
    const rest = pathTo(el.name, name);
    const key = ts.isArrayBindingPattern(pattern) ? [] : [staticKey((el.propertyName ?? el.name) as ts.BindingName) ?? ""];
    if (rest) return [...key, ...rest];
  }
  return undefined;
}

// The writes `fn` makes to its variables after their declaration: the names written, what a plain `=` gives each, and
// the names a loop head or a pattern writes to, whose value is not followed.
interface Writes { names: Set<string>; given: Map<string, ts.Expression[]>; lost: Set<string> }
const WRITES = new WeakMap<ts.Node, Writes>();
function writesIn(fn: ts.Node): Writes {
  const known = WRITES.get(fn);
  if (known) return known;
  const writes: Writes = { names: new Set(), given: new Map(), lost: new Set() };
  const targets = (n: ts.Node, into: Set<string>): void => {
    if (ts.isIdentifier(n)) into.add(n.text);
    ts.forEachChild(n, (c) => targets(c, into));
  };
  const visit = (n: ts.Node): void => {
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) targets(n.initializer, writes.lost);
    if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(n.operator) && ts.isIdentifier(n.operand)) writes.lost.add(n.operand.text);
    if (isAssignment(n) && !ts.isPropertyAccessExpression(n.left) && !ts.isElementAccessExpression(n.left)) {
      targets(n.left, writes.names);
      if (!ts.isIdentifier(n.left)) targets(n.left, writes.lost);
      else writes.given.set(n.left.text, [...(writes.given.get(n.left.text) ?? []), n.right]);
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  for (const name of writes.lost) writes.names.add(name);
  WRITES.set(fn, writes);
  return writes;
}
const writtenAgain = (name: string, fn: ts.Node): boolean => writesIn(fn).names.has(name);

// 324-S9-1: what the fallback objects (`data ?? { claims: … }`) and defaults (`{ claims = … }`) between a value of the
// claims and the read it comes from supply for an absent caller at `steps` below `x`: "something" when one may supply
// more than null or undefined there, else which of the two they leave ("either" when they differ); absent when there
// is none.
function suppliedAt(x: ts.Node, fn: ts.Node, steps: readonly string[] = [], seen = new Set<ts.Node>()): EmptyForm | "either" | "something" | undefined {
  let e = x;
  while (isCast(e) || ts.isAwaitExpression(e)) e = (e as ts.ParenthesizedExpression).expression;
  if (seen.has(e)) return undefined;
  seen.add(e);
  if (ts.isPropertyAccessExpression(e)) return suppliedAt(e.expression, fn, [e.name.text, ...steps], seen);
  if (ts.isBinaryExpression(e) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(e.operatorToken.kind) && (FALSY_LITERAL(stripParens(e.right)) || holdsObject(e.right))) {
    if (FALSY_LITERAL(stripParens(e.right)) && steps.length === 0) return suppliedAt(e.left, fn, steps, seen);
    const own = literalAt(e.right, steps);
    const before = own === "something" ? own : suppliedAt(e.left, fn, steps, seen);
    return before === "something" || before === undefined || before === own ? (before ?? own) : "either";
  }
  // A test of the value (`!!claims`, `claims && claims.sub`) says no more than the value does.
  if (ts.isPrefixUnaryExpression(e) || ts.isBinaryExpression(e) || (ts.isCallExpression(e) && isBooleanCall(e))) {
    const parts = ts.isPrefixUnaryExpression(e) ? [e.operand] : ts.isBinaryExpression(e) ? [e.left, e.right] : e.arguments;
    return parts.some((part) => suppliedAt(part, fn, [], seen) === "something") ? "something" : undefined;
  }
  // A name, or a pattern that takes the value apart: up through the patterns around it to what the declaration is given.
  let name: ts.Node = e;
  if (ts.isIdentifier(e)) {
    if (writesIn(fn).lost.has(e.text)) return "something";
    const bound = bindingOf(e);
    const names = bound === "parameter" ? parameterOf(e) : bound && ts.isVariableDeclaration(bound) ? bound.name : undefined;
    const declared = names && nameIn(names, e.text);
    if (!declared) return undefined;
    name = declared;
  } else if (!ts.isObjectBindingPattern(e) && !ts.isArrayBindingPattern(e)) return undefined;
  let path = steps;
  for (; ts.isBindingElement(name.parent); name = name.parent.parent) {
    const el = name.parent;
    if (el.dotDotDotToken || (el.initializer && literalAt(el.initializer, path) === "something")) return "something";
    path = [ts.isArrayBindingPattern(el.parent) ? "" : (staticKey((el.propertyName ?? el.name) as ts.BindingName) ?? ""), ...path];
  }
  const d = name.parent;
  const given = [...(ts.isVariableDeclaration(d) && d.initializer ? [d.initializer] : []), ...(ts.isIdentifier(e) ? (writesIn(fn).given.get(e.text) ?? []) : [])];
  const supplied = given.map((g) => suppliedAt(g, fn, path, seen));
  return supplied.includes("something") ? "something" : supplied[0];
}

// Whether a variable `x` reads that is given a value more than once is given only the read's or an empty one
// (`let c = null; c = data`, not `let c = guest; if (id) c = data`). `gives`: a call that gives the claims.
function onlyFromRead(x: ts.Node, fn: ts.Node, gives: (call: ts.CallExpression) => boolean): boolean {
  const seen = new Set<ts.Node>();
  const rootOf = (n: ts.Node): ts.Node => {
    if (isCast(n) || ts.isAwaitExpression(n) || ts.isPropertyAccessExpression(n)) return rootOf((n as ts.ParenthesizedExpression).expression);
    return ts.isBinaryExpression(n) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(n.operatorToken.kind) ? rootOf(n.left) : n;
  };
  const givenTo = (id: ts.Identifier): ts.Expression[] => {
    const d = bindingOf(id);
    return d !== undefined && d !== "parameter" && ts.isVariableDeclaration(d) ? [...(d.initializer ? [d.initializer] : []), ...(writesIn(fn).given.get(id.text) ?? [])] : [];
  };
  const fromRead = (g: ts.Expression): boolean => {
    if (FALSY_LITERAL(stripParens(g))) return true;
    const root = rootOf(g);
    if (seen.has(root)) return true;
    seen.add(root);
    if (ts.isCallExpression(root)) return gives(root);
    if (!ts.isIdentifier(root)) return false;
    const given = givenTo(root);
    return given.length > 0 && given.every(fromRead);
  };
  const clean = (n: ts.Node): boolean => {
    const root = rootOf(n);
    if (!ts.isIdentifier(root) || seen.has(root)) return true;
    seen.add(root);
    const given = givenTo(root);
    return given.every(given.length < 2 ? clean : fromRead);
  };
  return clean(x);
}

const holdsObject = (x: ts.Node): boolean => (isCast(x) ? holdsObject((x as ts.ParenthesizedExpression).expression) : ts.isObjectLiteralExpression(x));

// What a literal holds at `steps`; "something" for all but null, undefined and a member that is not there.
function literalAt(x: ts.Expression, steps: readonly string[]): EmptyForm | "something" {
  let e = x;
  while (isCast(e)) e = (e as ts.ParenthesizedExpression).expression;
  if (NULLISH_EXPR(e)) return steps.length === 0 ? emptyOf(e) : "undefined";
  if (steps.length === 0 || !ts.isObjectLiteralExpression(e) || !e.properties.every((p) => p.name !== undefined && staticKey(p.name) !== undefined)) return "something";
  const member = e.properties.findLast((p) => staticKey(p.name!) === steps[0]);
  if (member === undefined) return "undefined";
  return ts.isPropertyAssignment(member) ? literalAt(member.initializer, steps.slice(1)) : "something";
}

// The parameter or catch variable that binds `id`, and the place in a pattern where a name is bound.
function parameterOf(id: ts.Identifier): ts.BindingName | undefined {
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    const names = ts.isFunctionLike(n) ? (n as ts.SignatureDeclarationBase).parameters.map((p) => p.name) : ts.isCatchClause(n) && n.variableDeclaration ? [n.variableDeclaration.name] : [];
    const found = names.find((b) => nameIn(b, id.text));
    if (found) return found;
  }
  return undefined;
}
function nameIn(b: ts.BindingName, name: string): ts.Identifier | undefined {
  if (ts.isIdentifier(b)) return b.text === name ? b : undefined;
  for (const el of b.elements) {
    const found = ts.isBindingElement(el) ? nameIn(el.name, name) : undefined;
    if (found) return found;
  }
  return undefined;
}

// The object member `value`, or a read through it, is stored in (`const ctx = { claims: data?.claims }`), with the
// reads of it and what an absent caller leaves there.
function storedIn(value: ClaimsValue, fn: ts.Node): { nodes: ts.Node[]; key: string; empty?: EmptyForm; holder: ts.VariableDeclaration } | undefined {
  if (!nullishWhenAbsent(value.node)) return undefined;
  let u: ts.Node = value.node;
  let { empty } = value;
  for (;;) {
    const p = u.parent;
    if (ts.isPropertyAccessExpression(p) && p.expression === u) empty = "undefined";
    else if (ts.isBinaryExpression(p) && p.left === u && p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken && NULLISH_EXPR(stripParens(p.right))) empty = emptyOf(stripParens(p.right));
    else if (!isCast(p) && !ts.isAwaitExpression(p)) break;
    u = p;
  }
  const member = u.parent;
  const key = ts.isPropertyAssignment(member) && member.initializer === u ? staticKey(member.name) : ts.isShorthandPropertyAssignment(member) ? member.name.text : undefined;
  let object = member.parent;
  if (key === undefined || !ts.isObjectLiteralExpression(object) || object.properties.at(-1) !== member && object.properties.some((p) => ts.isSpreadAssignment(p))) return undefined;
  while (isCast(object.parent)) object = object.parent as typeof object;
  const d = object.parent;
  if (!ts.isVariableDeclaration(d) || d.initializer !== object || !isConst(d)) return undefined;
  // A member that is written again, or an object something else may fill, no longer holds the claims for sure.
  const refilled = ts.isIdentifier(d.name) && identifierReads(fn, d.name.text).some((r) => {
    const m = r.parent;
    const to = (ts.isPropertyAccessExpression(m) || ts.isElementAccessExpression(m)) && m.expression === r ? m.parent : undefined;
    return (to !== undefined && isAssignment(to) && to.left === m) || (ts.isCallExpression(m) && m.expression.getText() === "Object.assign" && m.arguments[0] === r);
  });
  return refilled ? undefined : { nodes: fromBinding(d, d.name, [key], fn, 1), key, empty, holder: d };
}

// The `switch` on `v` an absent caller leaves by a clause that stops: no case names null or undefined, and what runs
// from `default` on ends the action.
function switchOn(v: ts.Node): ts.SwitchStatement | undefined {
  for (let p = v.parent; p && !isStatementList(p) && !ts.isFunctionLike(p); p = p.parent) {
    if (ts.isSwitchStatement(p)) return readsValue(p.expression, v) && nullishWhenAbsent(v) && p.caseBlock.clauses.every((c) => ts.isDefaultClause(c) || LITERAL_EXPR(stripParens(c.expression))) ? p : undefined;
  }
  return undefined;
}

const leavesClause = (c: ts.CaseOrDefaultClause, dc: DeniesCall) => c.statements.some((st) => ts.isBreakStatement(st) || alwaysStops(st, dc));

function stoppingSwitch(v: ts.Node, dc: DeniesCall): ts.Node | undefined {
  const clauses = switchOn(v)?.caseBlock.clauses;
  const from = clauses?.findIndex((c) => ts.isDefaultClause(c)) ?? -1;
  const last = from < 0 ? undefined : clauses!.slice(from).find((c) => leavesClause(c, dc));
  const end = last?.statements.find((st) => ts.isBreakStatement(st) || alwaysStops(st, dc));
  return end && !ts.isBreakStatement(end) ? switchOn(v) : undefined;
}

// Whether `at` sits in a case of a `switch` on `v` that only a present caller enters.
function inPresentCase(v: ts.Node, at: ts.Node, dc: DeniesCall): boolean {
  const clauses = switchOn(v)?.caseBlock.clauses;
  const own = clauses?.findIndex((c) => encloses(c, at)) ?? -1;
  if (own < 0) return false;
  const from = clauses!.findIndex((c) => ts.isDefaultClause(c));
  return from < 0 || own < from || (own > from && clauses!.slice(from, own).some((c) => leavesClause(c, dc)));
}

// Whether a source the action may reach reads the claims at all.
const READS_CLAIMS = new WeakMap<Map<string, ts.SourceFile>, boolean>();
function claimsRead(sources: Map<string, ts.SourceFile>): boolean {
  const known = READS_CLAIMS.get(sources) ?? [...sources.values()].some((sf) => sf.text.includes("getClaims"));
  READS_CLAIMS.set(sources, known);
  return known;
}

// The checks main would find beside a read of the claims, or undefined when the action's checks rest on none.
function checksWithoutClaims(full: CallerChecks, sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[]): CallerChecks | undefined {
  if (!full.anyCheck || !claimsRead(sources)) return undefined;
  const base = callerChecks(sources, sf, path, action, gates, aliases, WITHOUT_CLAIMS);
  return base.anyCheck === full.anyCheck && base.checks.length === full.checks.length && full.checks.every((c) => base.checks.some((b) => b.call === c.call && b.reads === c.reads)) ? undefined : base;
}

// The one test of whether an action writes: in its own body, or through a function it hands on by name.
function actionWrites(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], bareStops: boolean): boolean {
  return writesItself(sf, action) || passedOpenWrites(sources, sf, path, action, gates, aliases, bareStops).length > 0;
}

// `passed`: the report is on a function the action hands on by name, and this is the first call that receives one.
interface WriteJudgement { checks: CheckSite[]; verdict: WriteVerdict | "unchecked" | "unfollowed" | undefined; reported: boolean; idle?: CheckSite; passed?: ts.CallExpression }

// Whether the action writes with no caller check before it, for the write check and for the purge check beside it.
function judgeWrites(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], bareStops: boolean): WriteJudgement {
  // GitLab #3685 (419-R1-1, 419-S1-1): the action's own writes first, as before, and their report is kept.
  const own = writesItself(sf, action) ? withPassedOnly(false, () => judgeWritesOf(sources, sf, path, action, gates, aliases, bareStops)) : undefined;
  if (own?.reported) return own;
  const quiet: WriteJudgement = own ?? { checks: [], verdict: undefined, reported: false };
  const passed = passedOpenWrites(sources, sf, path, action, gates, aliases, bareStops);
  if (passed.length === 0) return quiet;
  // Then the calls that receive a writing function, alone: what they draw is added to a quiet answer, never taken from a report.
  return withPassedOnly(true, () => {
    const placed = writeSites(action, true);
    if (placed.length === 0) return quiet;
    const judged = judgeWritesOf(sources, sf, path, action, gates, aliases, bareStops);
    return judged.reported ? { ...judged, passed: (typeof judged.verdict === "object" ? judged.verdict.write.call : undefined) ?? placed[0] } : quiet;
  });
}

// Whether the writes writeSites gives for the action run with no caller check before them.
function judgeWritesOf(sources: Map<string, ts.SourceFile>, sf: ts.SourceFile, path: string, action: ts.Node, gates: GateResolver, aliases: PathAlias[], bareStops: boolean): WriteJudgement {
  const full = callerChecks(sources, sf, path, action, gates, aliases);
  const errorStops = new UserErrorStops(gates, action, bareStops);
  const ask = ({ anyCheck, checks }: CallerChecks, pattern: RegExp): WriteJudgement => {
    const verdict = checks.length > 0 ? unguardedWrite(action, checks, deniesCallIn(gates, path, bareStops, pattern), errorStops) : undefined;
    return { checks, verdict, reported: !anyCheck || verdict !== undefined, idle: typeof verdict === "string" ? checks[0] : undefined };
  };
  const base = checksWithoutClaims(full, sources, sf, path, action, gates, aliases);
  if (base === undefined) return ask(full, AUTH_PATTERN);
  const main = ask(base, WITHOUT_CLAIMS);
  const silent = { ...main, verdict: undefined, reported: false, idle: undefined };
  // A guard main credits for its name alone, passed along rather than called, has no place there; here it does.
  if (!main.reported && (base.checks.length > 0 || !ask(full, AUTH_PATTERN).reported)) return silent;
  const claims = new ClaimsDenials(gates, action, bareStops);
  const dc = deniesCallIn(gates, path, bareStops, WITHOUT_CLAIMS);
  const budget = { left: MAX_HOLDER_USES };
  const placed = writeSites(action, true);
  const writes = placed.length > 0 ? placed : calledSites(action).filter((s) => s.qualifier !== undefined || ts.isPropertyAccessExpression(s.node.expression)).filter((s) => MUTATION_PATTERN.test(`.${s.name}(`) || DB_WRITE_VERB.test(s.name)).map((s) => s.node);
  const checked = (w: ts.CallExpression): boolean => {
    const ws = writeSiteOf(w, enclosingFunction(w, action) ?? action);
    return ws !== undefined && (claims.guards(ws.at, writeInside(ws)) || (base.checks.length > 0 && judgeWrite(w, action, base.checks, dc, budget) === "guarded"));
  };
  if (writes.length > 0 && writes.every(checked)) return silent;
  const read = full.checks.find((c) => !base.checks.some((b) => b.call === c.call));
  const known = ask(full, AUTH_PATTERN);
  if (known.reported) return known;
  return main.verdict !== undefined ? main : { ...main, verdict: "unchecked", idle: read ?? full.checks[0] };
}

// Whether a call the action makes denies on its own: a helper this pass resolves that can deny, or one
// declared `asserts` (356-R1-3). GitLab #2281 (369-S1-2): outside Next (`bareStops` false) a helper
// denies only by throwing; one that calls or returns a `redirect(...)` hands its caller a value.
function deniesCallIn(gates: GateResolver, path: string, bareStops = true, pattern = AUTH_PATTERN): DeniesCall {
  const dc = (call: ts.CallExpression) => {
    const decl = gates.declarationOf(path, call);
    return decl !== undefined && ((bareStops ? canDeny(decl) : canThrow(decl)) || (ts.isFunctionLike(decl) && (decl as ts.SignatureDeclarationBase).type !== undefined && ts.isTypePredicateNode((decl as ts.SignatureDeclarationBase).type!) && (decl as ts.SignatureDeclarationBase).type!.getText().startsWith("asserts")));
  };
  return Object.assign(dc, { bareStops, pattern, resolves: (call: ts.CallExpression) => gates.declarationOf(path, call) !== undefined, mayDeny: (call: ts.CallExpression) => denialReach(gates, path, call, bareStops) !== "none" });
}

// 324-S6-1, 324-R7-2: what this pass reads of whether a call can stop its caller. "denies": it resolves, and the
// function or one it calls holds a denial. "none": every call it leads to resolves to a function with no denial, or
// is on a closed list of calls that are never one (neverDenies). "unknown": anything else, such as a call into a
// package, a query that throws when no row matches or a schema parse. 324-R7-1: each function is read once per
// question, and one whose answer is known is not read again.
type DenialReach = "denies" | "unknown" | "none";
const REACH = new WeakMap<GateResolver, Map<ts.Node, DenialReach>[]>();

function denialReach(gates: GateResolver, path: string, call: ts.CallExpression, bareStops: boolean): DenialReach {
  const root = gates.resolveCall(path, call);
  if (root === undefined) return "unknown";
  const both = REACH.get(gates) ?? [new Map(), new Map()];
  REACH.set(gates, both);
  const answers = both[bareStops ? 1 : 0]!;
  const seen = new Map([[root.node, root]]);
  let unknown = false;
  const settle = (answer: DenialReach): DenialReach => {
    answers.set(root.node, answer);
    if (answer === "none") for (const node of seen.keys()) answers.set(node, answer);
    return answer;
  };
  // A Map gives back what is added to it while it is walked.
  // Its members are read one by one: taken apart in the loop head, src/evidence-source-text.test.ts follows the
  // whole import table into finding text.
  for (const reached of seen.values()) {
    const fn = reached.node;
    const known = answers.get(fn);
    if (known === "denies") return settle("denies");
    if (known === "unknown") unknown = true;
    if (known !== undefined) continue;
    const type = ts.isFunctionLike(fn) ? (fn as ts.SignatureDeclarationBase).type : undefined;
    if ((bareStops ? canDeny(fn) : canThrow(fn)) || (type !== undefined && ts.isTypePredicateNode(type) && type.assertsModifier !== undefined)) return settle("denies");
    unknown ||= readsIntoParameter(fn);
    const visit = (n: ts.Node) => {
      if (ts.isNewExpression(n)) unknown ||= !HARMLESS_NEW.test(n.expression.getText());
      if (ts.isTaggedTemplateExpression(n)) unknown = true;
      if (ts.isCallExpression(n)) {
        const to = gates.resolveCall(reached.path, n);
        if (to) seen.set(to.node, seen.get(to.node) ?? to);
        else unknown ||= !neverDenies(n);
      }
      ts.forEachChild(n, visit);
    };
    visit(fn);
  }
  return settle(unknown ? "unknown" : "none");
}

// Whether `fn` takes a parameter apart, or reads a member of one, in a way that throws when it is given nothing:
// `ensureOwner(user)` whose body reads `user.id` stops a caller who has none.
function readsIntoParameter(fn: ts.Node): boolean {
  if (!ts.isFunctionLike(fn)) return false;
  const params = (fn as ts.SignatureDeclarationBase).parameters;
  if (params.some((p) => !ts.isIdentifier(p.name))) return true;
  return params.some((p) => identifierReads(fn, (p.name as ts.Identifier).text).some((r) => {
    const m = throwsWhenEmpty(r);
    return m !== undefined && !(ts.isPropertyAccessExpression(m) && VALUE_METHOD.test(m.name.text) && ts.isCallExpression(m.parent) && m.parent.expression === m);
  }));
}

// The calls outside the scanned tree that never stop a caller: built-ins, a console or logger line, a string, array
// or date method, and a plain database read. Anything else may be the check.
const LOG_CALL = /^(console|logger|log)\.(log|info|warn|error|debug|trace)$/;

function neverDenies(call: ts.CallExpression): boolean {
  const c = call.expression;
  const sf = call.getSourceFile();
  if (HARMLESS_BEFORE_NEXT.test(c.getText()) || LOG_CALL.test(c.getText())) return true;
  if (ts.isIdentifier(c)) {
    const imp = importOf(sf, c.text);
    return /^(headers|cookies)$/.test(c.text) || (imp !== undefined && (ID_GENERATOR.get(imp.spec)?.test(imp.imported) === true || (DRIZZLE_OPERATOR.test(c.text) && imp.spec.startsWith("drizzle-orm"))));
  }
  if (!ts.isPropertyAccessExpression(c)) return false;
  const name = c.name.text;
  if (/^(then|catch|finally)$/.test(name)) return call.arguments.every((a) => isFunctionNode(unwrapExpr(a)));
  if (DB_READ_STEP.test(name) && (name === "from" || isDbReceiver(c.expression, new Set()))) return true;
  if (/^(get|getAll|has)$/.test(name) && isRequestStore(c.expression)) return true;
  return (VALUE_METHOD.test(name) || name === "replace") && !importedRoot(sf, c.expression) && (!TAKES_CALLBACK.test(name) || call.arguments.every((a) => isFunctionNode(unwrapExpr(a)) || ts.isStringLiteralLike(a)));
}

const looksLikeGuard = (call: ts.CallExpression) => CHECK_SHAPED.test(calleeName(call)) || DENYING_AUTH_CALL.test(calleeName(call)) || KNOWN_ASSERTION.test(call.expression.getText());

function canThrow(fn: ts.Node): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isThrowStatement(node)) found = true;
    else ts.forEachChild(node, visit);
  };
  visit(fn);
  return found;
}

function detectCachePurgeWithoutAuth(sources: Map<string, ts.SourceFile>, nextId: NextId, mutationsFor: (path: string, sf: ts.SourceFile) => ServerMutation[], noun: string, aliases: PathAlias[], bareStops = true): Finding[] {
  const findings: Finding[] = [];
  const gates = new GateResolver(sources, aliases);
  for (const [path, sf] of sources) {
    const purgers = nextCachePurgeBindings(sf);
    if (purgers.size === 0) continue;
    for (const action of mutationsFor(path, sf)) {
      if (action.safeAction?.middleware === "denies") continue; // GitLab #2361: the check ran before the body
      // GitLab #1964: a check counts only where it runs before the purge.
      const full = callerChecks(sources, sf, path, action.node, gates, aliases);
      const base = checksWithoutClaims(full, sources, sf, path, action.node, gates, aliases);
      const { anyCheck, checks: placed } = base ?? full;
      if (anyCheck && placed.length === 0) continue;
      const deniesCall = deniesCallIn(gates, path, bareStops, base ? WITHOUT_CLAIMS : AUTH_PATTERN);
      const claims = base && new ClaimsDenials(gates, action.node, bareStops);
      const errorStops = new UserErrorStops(gates, action.node, bareStops);
      // The data-write check owns an action that writes with no check, or writes before its check
      // (GitLab #2201): one defect, one finding. A write the check guards leaves the purge to this one.
      // 419-R1-3: the same test of whether the action writes as the write check uses, passed functions included.
      if (actionWrites(sources, sf, path, action.node, gates, aliases, bareStops) && judgeWrites(sources, sf, path, action.node, gates, aliases, bareStops).reported) continue;
      const params = clientRootNames(action);
      const clientNames = new Set([...params, ...collectDerivedClientNames(action.node, params)]);
      for (const site of calledSites(action.node)) {
        const purge = site.qualifier === undefined ? purgers.get(site.name) : undefined;
        const arg = site.node.arguments[0];
        const from = purge && arg ? mentionsAny(arg, clientNames) : undefined;
        if (!purge || !from) continue;
        const found = placed.map((c) => decidedAt(c, site.node, action.node));
        if (claims?.guards(site.node, insideOf(site.node)) || errorStops.guards(site.node, insideOf(site.node))) continue;
        let checks = found;
        if (checks.some((c) => checkGuards(c, site.node, action.node, deniesCall))) continue;
        // A read with a `catch` chained on it, whose result this pass does not follow to its end, keeps main's credit.
        if (checks.some((c) => c.session && settledExpr(c.call) !== skipParensUp(c.call) && runsBefore(c.call, site.node, action.node) && resultMayStop(c, action.node, deniesCall))) continue;
        if (action.safeAction && (action.safeAction.middleware === "undecided" || action.safeAction.opaqueInput)) {
          action.safeAction.setAside.add(action.safeAction.middleware === "undecided" ? "authorization" : "input");
          break;
        }
        // Beside a read of the claims, the finding tells what is known of that read, unless it was taken for a guard.
        const seen = base ? full.checks.map((c) => decidedAt(c, site.node, action.node)) : [];
        const judged = deniesCallIn(gates, path, bareStops);
        if (seen.length > 0 && !seen.some((c) => checkGuards(c, site.node, action.node, judged) || unknownUse(c, action.node, judged))) checks = seen;
        const order = checks.length === 0 ? undefined : orderReason(checks, site.node, action.node, "purge", purge, `every \`${purge}\` call`, deniesCall);
        const unacted = checks.length === 0 ? undefined : unactedRead(checks, site.node, action.node, deniesCall);
        const kind = purge === "revalidatePath" ? "path" : "tag";
        const unverified = gates.sessionReads.note(path, action.node, AUTH_PATTERN);
        // Identifiers only in the evidence: the argument's source text can hold a literal, and no
        // redaction runs on this path (redactSecrets leaves sk_live_ and whsec_ shapes, GitLab #1848).
        findings.push(
          makeFinding(nextId, {
            title: unacted
              ? `${noun} \`${action.name}\` purges a cache ${kind} the client supplies without denying a caller who has no session`
              : order
                ? `${noun} \`${action.name}\` purges a cache ${kind} the client supplies before its caller check runs`
                : `${noun} \`${action.name}\` purges a cache ${kind} the client supplies, with no caller check`,
            severity: "Medium",
            confidence: "Likely",
            category: "Security",
            taxonomy: `M1 — ${noun} missing authorization check`,
            location: loc(path, sf, site.node),
            evidence: (unacted
              ? `\`${action.name}\` is a ${noun} that calls \`${purge}\` with a target built from its own parameter \`${from}\`. It ${unactedSentence(unacted.check.name, unacted.tested)} (GitLab #2210, GitLab #2281.)`
              : order
              ? `\`${action.name}\` is a ${noun} that calls \`${purge}\` with a target built from its own parameter \`${from}\`. ${order} (GitLab #1964, GitLab #2210.)`
              : `\`${action.name}\` is a ${noun} that calls \`${purge}\` with a target built from its own parameter \`${from}\`. No session/authority check was found in its body, or in any helper it calls that this pass could resolve to a declaration in the scanned tree (#1263 — a gate reached only through a package import stays invisible here).`) + unverified + safeActionClause(action),
            impact: `${noun}s are public POST endpoints. Anyone can call this one with any ${purge === "revalidatePath" ? "path" : "tag"} and force the cached data behind it to be recomputed, repeatedly: a cache-wipe and load-amplification lever, and a way to defeat stale-while-revalidate protections.`,
            fix: "Authenticate and authorize the caller first (`await requireUser()`), and derive the purge target from an authorized object or validate it against a constrained, application-owned set of paths and tags.",
            value: 4,
            ease: 4,
            safety: 4,
          }),
        );
        break;
      }
    }
  }
  return findings;
}

// --- Missing `server-only` guard [HIGH] ------------------------------------

const SERVER_ONLY_EXEMPT_PATTERN = /(^|\/)(route\.[cm]?[jt]sx?|middleware\.[cm]?[jt]sx?)$/;

function isMissingServerOnlyCandidate(path: string, sf: ts.SourceFile): boolean {
  return leadingDirective(sf) === undefined && !SERVER_ONLY_EXEMPT_PATTERN.test(path) && !hasServerOnlyImport(sf);
}

function hasServerOnlyImport(sf: ts.SourceFile): boolean {
  return sf.statements.some((s) => ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text === "server-only");
}

function findSecretEnvAccess(sf: ts.SourceFile): ts.Node | undefined {
  let hit: ts.Node | undefined;
  const visit = (node: ts.Node) => {
    if (hit) return;
    if (ts.isPropertyAccessExpression(node) && SECRET_ENV_PATTERN.test(node.getText(sf))) {
      hit = node;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return hit;
}

// Every file the `roots` reach by following imports transitively, roots included. #231: a raw hit
// is only real when something on the entry side actually imports the module — every raw hit in the
// 6-repo triage was already shielded by the next/headers barrier or the 'use server' boundary
// because nothing imported it from client code at all. #1344 reuses the same closure from the
// server side, to answer "is this module reachable from a request handler at all".
export function importClosure(roots: Iterable<string>, importGraph: ReadonlyMap<string, string[]>): Set<string> {
  const reached = new Set<string>();
  const queue = [...roots];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (cur === undefined || reached.has(cur)) continue;
    reached.add(cur);
    queue.push(...(importGraph.get(cur) ?? []));
  }
  return reached;
}

export function buildImportGraph(sources: Map<string, ts.SourceFile>, allPaths: Set<string>, aliases: PathAlias[]): Map<string, string[]> {
  const graph = new Map<string, string[]>();
  for (const [path, sf] of sources) {
    graph.set(path, importEdges(path, sf, allPaths, aliases));
  }
  return graph;
}

function importEdges(path: string, sf: ts.SourceFile, allPaths: Set<string>, aliases: PathAlias[]): string[] {
    const edges: string[] = [];
    for (const stmt of sf.statements) {
      if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
      // #1461: a TYPE-ONLY import is erased at compile time and bundles nothing, so it is not an
      // edge any consumer of this graph should see. `import type { AppRouter } from "../routers"`
      // in a 'use client' tRPC provider is the canonical shape, and counting it made rallly's whole
      // server router tree "reachable from a Client Component" — 3 High `Missing server-only guard`
      // rows on modules no client bundle can ever reach (MEASURED 2026-07-28, found because #1461's
      // alias fix created the edge for the first time; before it, the specifier resolved to nothing
      // and the wrong answer was invisible). `collectValueImports` already skipped these; the graph
      // did not.
      if (stmt.importClause?.isTypeOnly) continue;
      const resolved = resolveImport(path, stmt.moduleSpecifier.text, allPaths, aliases);
      if (resolved) edges.push(resolved);
    }
    return edges;
}

// Build the shared mechanical context's compact string graph incrementally through its bounded
// parse cache: consume each SourceFile immediately and retain only path edges. The Map-based API
// above remains the boundary detector's in-process path; both use the same edge implementation.
export function buildImportGraphFromSources(sources: readonly SourceInput[], aliases: PathAlias[]): Map<string, string[]> {
  const allPaths = new Set(sources.map((source) => source.path));
  const graph = new Map<string, string[]>();
  for (const source of sources) {
    const sf = parse(source.path, source.text);
    graph.set(source.path, importEdges(source.path, sf, allPaths, aliases));
  }
  return graph;
}

function detectMissingServerOnly(sources: Map<string, ts.SourceFile>, nextId: NextId, pagesRouterOnly: boolean, aliases: PathAlias[]): Finding[] {
  if (pagesRouterOnly) return []; // App-Router-only check (see isPagesRouterOnly)

  const findings: Finding[] = [];
  const allPaths = new Set(sources.keys());
  const clientPaths = new Set([...sources].filter(([, sf]) => isAppRouterClientSource(sf)).map(([p]) => p));
  // #1461: the walk must STOP at a server-exclusive boundary, for the same reason this loop below
  // skips such files as candidates. `import "server-only"` is a build-time poison pill — nothing
  // behind it can reach a client bundle — and a `"use server"` module compiles to an RPC endpoint,
  // so a Client Component importing it ships a reference, never the module body. Traversing THROUGH
  // them made every module a server action transitively touches "client-reachable": MEASURED on
  // rallly 2026-07-28, two High rows whose whole chain ran `create-api-key-button.tsx ('use client')
  // → actions.ts ('use server') → …`, which bundles nothing. Cutting the edges at the boundary
  // rather than filtering the result keeps the reason legible where the traversal happens.
  const opaque = (p: string): boolean => {
    const sf = sources.get(p);
    return sf !== undefined && !clientPaths.has(p) && (leadingDirective(sf) !== undefined || hasServerOnlyImport(sf));
  };
  const graph = buildImportGraph(sources, allPaths, aliases);
  const clientGraph = new Map([...graph].map(([p, deps]) => [p, opaque(p) ? [] : deps]));
  const reachedFromClient = importClosure(clientPaths, clientGraph);

  for (const [path, sf] of sources) {
    if (!isMissingServerOnlyCandidate(path, sf)) continue; // directives, route handlers, middleware, and poison-pilled modules are server-exclusive already
    const secretNode = findSecretEnvAccess(sf);
    if (!secretNode) continue;
    if (!reachedFromClient.has(path)) continue; // nothing on the client side imports this module — no bundling risk to guard against

    findings.push(
      makeFinding(nextId, {
        title: `Server-exclusive module missing 'server-only' guard`,
        severity: "High",
        confidence: "Likely",
        category: "Security",
        taxonomy: "M9 — Missing server-only guard",
        location: loc(path, sf, secretNode),
        evidence: `\`${redactedSourceText(secretNode, sf, 200)}\` is read here, but the file has no \`import "server-only"\` poison-pill.`,
        impact: "If this module is ever transitively imported from a Client Component, the secret is bundled into client-side JS with no build error.",
        fix: `Add \`import "server-only";\` as the first import in this file.`,
        value: 5,
        ease: 5,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- Server Actions: missing auth / missing validation [HIGH] -------------

type ServerAction = ServerMutation;

function bodyStartsWithUseServer(body: ts.Block | undefined): boolean {
  const first = body?.statements[0];
  return !!first && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) && first.expression.text === "use server";
}

// #1680: a file-level `"use server"` directive marks that module's EXPORTED functions as RPC
// endpoints — nothing else. A non-exported helper in the same file is ordinary server code, not
// reachable by a client at all, so "missing authorization check" is a category error on it: the
// authorization lives in the exported action that calls it.
//
// MEASURED 2026-07-31 against inbox-zero @2b78f2b3: ALL FIVE of its `M1-boundary` rows were this
// shape — `deleteCategory`/`upsertCategory` (utils/actions/categorize.ts), `acceptInvitation`
// (organization.ts) and two nested `deleteRule`/`upsertRule` closures (rule.ts), every one called
// by an exported `actionClient(...).action(...)` whose middleware supplies an already-authorised
// `ctx.emailAccountId` that scopes the Prisma call.
//
// The requirement is deliberately NOT applied to the INLINE spelling (`"use server"` as the first
// statement of a function body). That form creates an action object which is commonly passed to a
// Client Component as a prop rather than exported, so export tells you nothing about its
// reachability — the two directives place the boundary in different places and collapsing them
// would silence a real class.
//
// The re-export spelling counts: `function f() {}` followed by `export { f }` is an endpoint.
function reExportedNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const spec of stmt.exportClause.elements) names.add((spec.propertyName ?? spec.name).text);
    } else if (ts.isExportAssignment(stmt) && ts.isIdentifier(stmt.expression)) {
      names.add(stmt.expression.text);
    }
  }
  return names;
}

function isModuleExport(decl: ts.FunctionDeclaration | ts.VariableDeclaration, reExported: Set<string>): boolean {
  if (ts.isFunctionDeclaration(decl)) {
    if (decl.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) return true;
    return decl.name !== undefined && reExported.has(decl.name.text);
  }
  const stmt = ts.findAncestor(decl, ts.isVariableStatement);
  if (stmt?.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) return true;
  return ts.isIdentifier(decl.name) && reExported.has(decl.name.text);
}

function collectServerActions(sf: ts.SourceFile): ServerAction[] {
  const fileLevel = leadingDirective(sf) === "use server";
  const reExported = fileLevel ? reExportedNames(sf) : new Set<string>();
  const actions: ServerAction[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) && node.body && (bodyStartsWithUseServer(node.body) || (fileLevel && isModuleExport(node, reExported)))) {
      actions.push({ node, name: node.name?.text ?? "<anonymous>" });
    } else if (ts.isVariableDeclaration(node) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      const fn = node.initializer;
      const body = ts.isBlock(fn.body) ? fn.body : undefined;
      if ((bodyStartsWithUseServer(body) || (fileLevel && isModuleExport(node, reExported))) && ts.isIdentifier(node.name)) {
        actions.push({ node: fn, name: node.name.text });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return actions;
}

// --- Client-supplied owner id trusted by a server action [HIGH] ------------
//
// #221's mechanical half, WIDENED per #465 (operator ruling, 2026-07-17): a server action whose
// mutation's row identity comes from a value the CLIENT supplied. Three shapes fire:
//   1. AUTHENTICATED + ownership-column `.eq()` (the original #221 shape, any client): auth is
//      called and bound, yet `.eq("user_id", <argument>)` picks the row — authentication
//      without authorization.
//   2. SERVICE-ROLE bare-id: `.eq("id", <argument>)` on a mutating chain rooted in the
//      service/admin client (proposit's updateUserProfileAction). RLS is bypassed, so the
//      client-picked primary key is the entire row authorization.
//   3. SERVICE-ROLE insert-value: `.insert/.upsert({ <ownership column>: <argument> })`
//      (proposit's acceptInvitationAction / createOrganisationAction) — the client says who
//      the new row belongs to and nothing checks it.
// Shapes 2 and 3 fire with or without an in-body auth call; the service-role root is the
// precision boundary that lets the no-auth widening stay FP-safe: on the plain RLS client the
// same syntax is still row-gated by policies (proposit's updateOrganisationLogo is the measured
// near-miss and must stay silent — it draws the generic missing-auth finding instead).
//
// MEASURED against proposit (286 source files): pre-widening recall 0/3, 0 FP (#326/#465 —
// the three real instances matched neither old gate); post-widening re-measured in this change,
// see the PR for the numbers. Conservatism kept from the original: an auth call that BINDS
// nothing (`await requireUser()` / `await assertPermission(…)`) still suppresses every shape —
// a role-gate wrapper the AST can't see into may already authorize arbitrary-row writes.
//
// DEDUPE (#465): when a shape fires on an action with NO auth call at all, the generic
// "M1 — Server Action missing authorization check" would fire on the same site; this detector
// subsumes it (the evidence carries the no-auth fact), so one code defect stays one finding —
// detectAppRouterFindings passes the subsumed action nodes to
// detectServerActionAuthAndValidation, which skips its missing-auth finding for them.
//
// #221's items 2 and 3 are NOT one bucket, and stating them as one is what made this comment wrong
// (#1373, corrected 2026-07-31). Item 2 — trusting a client-supplied role, price, discount or trial
// length — ships MECHANICALLY at review tier today, in two single-file semgrep rules with none of
// the cross-file or business-context machinery this comment used to say the class requires:
// `harvey-client-trusted-role` (auth.yml, landed 77b57db 2026-07-19, two days AFTER this comment)
// covers the role member, and `harvey-client-trusted-price` (auth.yml, #1373) covers the price /
// discount / trial-length members, including the `"use server"` parameter spelling the one disclosed
// real-world instance actually has — `validate-source-recall --real` moved 0/3 -> 1/3 on it
// (MEASURED 2026-07-31). Item 3 — UI-only permission gates — is the part that genuinely still needs
// cross-file reasoning and stays semantic/paid-tier: see the B15 corpus entries and
// docs/design/corpus-roadmap-to-100.md §4a.
// Every finding here is `review`/`Likely`, never free-count: the AST proves the value's origin,
// not that authorization is absent from code it can't see.

interface ClientOwnerSite {
  column: string;
  node: ts.CallExpression;
  service: boolean; // the chain roots in the RLS-bypassing service/admin client
  verb: "eq" | "insert";
}

// A mutation site whose row identity comes from a client-rooted value (the three shapes above).
// Bare `.eq("id", …)` and insert-values are accepted only on service-rooted chains — on the RLS
// client that syntax is still row-gated by policies and flagging it would hit every ordinary
// RLS-delegated mutation.
function findClientOwnerSite(fn: ts.Node, sf: ts.SourceFile, clientNames: Set<string>, serviceNames: Set<string>): ClientOwnerSite | undefined {
  let hit: ClientOwnerSite | undefined;
  const visit = (node: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text;
      if (method === "eq" && node.arguments.length === 2) {
        const [col, val] = node.arguments;
        if (col && val && ts.isStringLiteralLike(col)) {
          const service = isServiceRooted(node, serviceNames);
          if (OWNERSHIP_COLUMN.test(col.text) || (service && col.text === "id")) {
            const root = rootIdentifier(val);
            // The .eq() must sit on the mutating chain itself, not on a sibling read in the
            // same action — so test the enclosing statement, falling back to the chain alone.
            const stmt = ts.findAncestor(node, ts.isExpressionStatement) ?? ts.findAncestor(node, ts.isVariableStatement) ?? node;
            const stmtText = sf.text.slice(stmt.getStart(sf), stmt.getEnd());
            if (root && clientNames.has(root) && MUTATION_PATTERN.test(stmtText)) {
              hit = { column: col.text, node, service, verb: "eq" };
              return;
            }
          }
        }
      }
      if ((method === "insert" || method === "upsert") && node.arguments.length >= 1) {
        const arg = node.arguments[0];
        if (arg && ts.isObjectLiteralExpression(arg) && isServiceRooted(node, serviceNames)) {
          for (const prop of arg.properties) {
            if (!ts.isPropertyAssignment(prop)) continue;
            const name = ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name) ? prop.name.text : undefined;
            if (!name || !INSERT_OWNER_COLUMN.test(name)) continue;
            const root = rootIdentifier(prop.initializer);
            if (root && clientNames.has(root)) {
              hit = { column: name, node, service: true, verb: "insert" };
              return;
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(fn);
  return hit;
}

interface ClientOwnerIdResult {
  findings: Finding[];
  // Actions with NO auth call where a shape fired — their generic missing-auth finding is
  // subsumed by the more specific finding here (one code defect, one finding).
  subsumedNoAuthActions: Set<ts.Node>;
}

// #1434: this detector tested AUTH_PATTERN against the action's RAW text, which is wrong twice
// over. It is the only remaining raw-text use of that pattern — its sibling
// detectServerActionAuthAndValidation blanks literals/comments (#845) and resolves callees
// (#1263) — and the divergence reached the client: an action gated by a house-style helper got a
// finding whose evidence read "makes no auth/session call at all", a false assertion about the
// client's code on the higher-severity of the two findings.
//
// The two uses of `hasAuth` here are SEPARABLE and the issue asked which one moves. Both do, and
// they move together, because the resolved form lands on the same policy the inline form
// already has: `collectSessionBoundNames` only ever binds off an initializer matching
// AUTH_PATTERN, so a gate reached through a callee binds NOTHING in the action body and therefore
// always hits the `auth called, nothing bound → stay silent` rule below. That is exactly what an
// inline `await requireUser()` gets today. So resolving the callee is a pure SUPPRESSION with no
// new policy — the #1263 property — and it makes the no-auth evidence sentence true by
// construction: it can now only be emitted when neither the body nor any resolvable helper
// authenticates.
function detectClientSuppliedOwnerId(
  sources: Map<string, ts.SourceFile>,
  nextId: NextId,
  mutationsFor: (path: string, sf: ts.SourceFile) => ServerMutation[],
  noun: string,
  aliases: PathAlias[],
): ClientOwnerIdResult {
  const findings: Finding[] = [];
  const subsumedNoAuthActions = new Set<ts.Node>();
  const gates = new GateResolver(sources, aliases);
  let sitesExamined = 0;
  let excludedAuthBoundNothing = 0;
  let excludedRlsClientNoAuth = 0;
  for (const [path, sf] of sources) {
    for (const action of mutationsFor(path, sf)) {
      const text = sf.text.slice(action.node.getStart(sf), action.node.getEnd());
      if (!isDbMutationChain(text) && !hasDbVerbWrite(action.node)) continue;

      // Literals and comments blanked first (#845): a `// TODO: add auth` used to vouch for the
      // action here and silence it through the rule below — a false negative on the raw test.
      const inBodyAuth = AUTH_PATTERN.test(stripLiteralsAndComments(sf, action.node));
      const gate = inBodyAuth ? undefined : gates.gateIn(AUTH_PATTERN, path, action.node);
      const hasAuth = inBodyAuth || gate !== undefined;
      const sessionNames = collectSessionBoundNames(action.node, sf);
      const paramRoots = clientRootNames(action);
      const clientNames = new Set([...paramRoots, ...collectDerivedClientNames(action.node, paramRoots)]);
      // Session precedence: `const session = await getServerSession(req)` is DERIVED from a
      // client root in the dataflow sense, but its value is server-verified — it must never
      // count as client-supplied.
      for (const s of sessionNames) clientNames.delete(s);
      if (clientNames.size === 0) continue;

      const serviceNames = collectServiceClientNames(action.node, sf);
      const site = findClientOwnerSite(action.node, sf, clientNames, serviceNames);
      if (!site) continue;
      if (action.safeAction && safeActionOwnsSite(action, action.safeAction, sessionNames, clientNames)) continue;
      // #1652: the two policy exclusions below used to `continue` in silence, and BOTH are moved
      // here — after the site is known — precisely so the count means what it says. Testing them
      // earlier (where the first one used to sit) would count actions that never had a
      // client-supplied owner id at all, i.e. a population inflated by the check's own scope. The
      // intervening steps are pure lookups and `sessionNames` is empty on the first branch, so the
      // move changes no finding; `the two policy exclusions are counted, not silent (#1652)` in
      // app-router.test.ts pins the emitted set as unchanged.
      sitesExamined++;
      // Auth was called but nothing was bound from it (`await requireUser()` for its throw, or
      // an `assertPermission(…)` role gate). Whether the client value is authorized then depends
      // on code this AST pass can't see — stay silent, for every shape.
      if (hasAuth && sessionNames.size === 0) {
        excludedAuthBoundNothing++;
        continue;
      }
      // Without an in-body auth+session, only the service-role shapes are findings: on the RLS
      // client the missing-auth check owns the defect (RLS still gates the row).
      if (!hasAuth && !site.service) {
        excludedRlsClientNoAuth++;
        continue;
      }
      // A comparison against the session OR a row the server fetched itself (a token-exchange
      // flow) is the authorization check — clear.
      const serverNames = new Set([...sessionNames, ...collectDbBoundNames(action.node)]);
      if (hasOwnershipComparison(action.node, serverNames, clientNames)) continue;

      const siteText = site.verb === "eq" ? `.eq("${site.column}", …)` : `.insert({ ${site.column}: … })`;
      const sessionName = [...sessionNames][0];
      if (!hasAuth) subsumedNoAuthActions.add(action.node);
      findings.push(
        makeFinding(nextId, {
          title:
            site.verb === "eq"
              ? `${noun} \`${action.name}\` mutates rows scoped by a client-supplied \`${site.column}\`${hasAuth ? "" : " with no auth check"}`
              : `${noun} \`${action.name}\` writes rows owned by a client-supplied \`${site.column}\`${hasAuth ? "" : " with no auth check"}`,
          severity: "High",
          confidence: "Likely",
          category: "Security",
          taxonomy: hasAuth ? "M1 — Client-supplied owner id trusted by authenticated action" : "M1 — Client-supplied owner id trusted by unauthenticated service-role action",
          location: loc(path, sf, site.node),
          evidence: hasAuth
            // GitLab #2281: "reads the caller's session", not "authenticates the caller": a session
            // read that nothing denies on authenticates no one (operator ruling 2026-11-27), and the
            // data-write check reports that action beside this finding.
            ? `\`${action.name}\` reads the caller's session (binding \`${sessionName}\`) but decides which row it writes with \`${siteText}\` on a value that comes from the action's own arguments, not from \`${sessionName}\`. No comparison between the two appears in the body.`
            // #1434: the old sentence read "makes no auth/session call at all … Nothing anywhere
            // checks the caller may touch that row" — two claims this check never established. It
            // reads the action's own body and, since #1263's resolver was wired in above, the body
            // of every helper it can resolve to a declaration in the scanned tree. A gate reached
            // only through a package import is still invisible, so the sentence states its bound
            // instead of asserting the universal.
            : `\`${action.name}\` runs on the service-role client (RLS bypassed) and decides which row it writes with \`${siteText}\` on a value from its own arguments, with no auth/session call in its body and none in any helper it calls that this pass could resolve to a declaration in the scanned tree. No check on the caller's right to that row was found in what it could read.${safeActionClause(action)}`,
          impact:
            "The caller is never authorized for the row: any user can pass another user's/tenant's id and mutate (or take ownership of) their data. Schema validation does not close this — a well-formed id from the wrong tenant still passes.",
          fix: hasAuth
            ? `Derive the owner id from the session (e.g. \`${sessionName}.id\`), or explicitly compare the supplied id against the session's before mutating.`
            : `Authenticate the caller in the action body and derive the owner id from that session, or explicitly compare the supplied id against the session's before mutating.`,
          // Review, never free-count: the AST proves the value is client-rooted and that no
          // session-vs-client comparison exists IN THIS BODY — not that authorization is absent
          // from a wrapper/middleware it can't see. That residual is what triage is for.
          precisionTier: "review",
          value: 5,
          ease: 3,
          safety: 4,
        }),
      );
    }
  }
  return {
    findings: [...findings, ...ownerIdScopeNote(nextId, noun, sitesExamined, excludedAuthBoundNothing, excludedRlsClientNoAuth)],
    subsumedNoAuthActions,
  };
}

// The disclosure half of #1652, the same shape #1441 gave the waterfall check. The two exclusions
// above are the right trades — one hands the defect to the generic missing-auth finding (#465's
// measured precision boundary), the other refuses to guess about a gate whose authorization lives
// where the AST does not reach. Both produced SILENCE: a target where every client-owner-id site was
// set aside reported zero rows of this class and nothing said a class had been set aside, which is
// the shape CLAUDE.md names as worse than a wrong status. Now the zero carries its population.
function ownerIdScopeNote(nextId: NextId, noun: string, sitesExamined: number, authBoundNothing: number, rlsClientNoAuth: number): Finding[] {
  const excluded = authBoundNothing + rlsClientNoAuth;
  // Nothing was set aside — there is no limitation to disclose, and a "0 excluded" row on every
  // target would dilute the family into a status line.
  if (excluded === 0) return [];
  const classes = [
    ...(authBoundNothing
      ? [
          `${authBoundNothing} where the ${noun.toLowerCase()} DOES authenticate but binds no session value from it (\`await requireUser()\` called for its throw, an \`assertPermission(…)\` role gate) — with nothing bound, whether the client-supplied id is authorized depends on code outside this pass, so no finding is made either way`,
        ]
      : []),
    ...(rlsClientNoAuth
      ? [
          `${rlsClientNoAuth} on the ordinary RLS client with no auth call, where row-level security still gates the write and the generic missing-authorization finding owns the defect (#465's measured precision boundary) — only the service-role shape is reported here`,
        ]
      : []),
  ];
  return [
    {
      // The id names the row, so the cover's tenant-scoping list can (report-template/tenant-scoping.mjs); the number keeps the run's sequence.
      id: `M1-OWNERID-SCOPE-${nextId().slice("M9-".length)}`,
      // Emitted only when a site was set aside whole, so a population of this target was not assessed (GitLab #3046). Unlike the M9
      // waterfall row, a site here is undecided, not judged: whether the client-supplied id is authorized depends on code this pass does
      // not read, so the module stays partial (GitLab #3096).
      coverageClass: "core-not-run",
      title: `M1 partially assessed — client-supplied owner id (${excluded} of ${sitesExamined} site${sitesExamined === 1 ? "" : "s"} excluded by policy)`,
      severity: "Info",
      confidence: "N/A",
      category: "Security",
      taxonomy: "M1 — Client-supplied owner id — scope",
      location: "(whole target)",
      status: "Open",
      evidence: `This check found ${sitesExamined} place(s) where a ${noun.toLowerCase()} scopes a database write by a value that came from its own arguments. ${excluded} of them ${excluded === 1 ? "was EXCLUDED BY POLICY and is" : "were EXCLUDED BY POLICY and are"} therefore absent from the findings above: ${classes.join("; ")}. Neither class was judged individually: each is set aside as a whole.`,
      impact: `Those ${excluded} site(s) were NOT judged safe — they were not judged. A zero (or reduced) count for this class on this target is therefore a statement about the policy above, not about the code. Recorded so it reads as 'not assessed', not 'assessed and clean'.`,
      fix: "Review the excluded sites by hand: confirm that the gate the action calls really authorizes the caller for THAT row (not merely that it is signed in), and that the RLS policy on the written table restricts the row to the caller's tenant.",
      value: 1,
      ease: 4,
      safety: 5,
      precisionTier: "high",
    },
  ];
}

// The action's source text with the INTERIOR of every string/template/regex literal and every
// comment blanked to spaces (positions preserved) (#845). AUTH_PATTERN/VALIDATION_PATTERN are text
// heuristics, so an `auth` in `// TODO: add auth` or a `.parse(` in a log string used to defeat
// them — a false negative — and a keyword in an unrelated string caused a false positive. Blanking
// literal/comment content first means only real code tokens can match. (Comments are stripped after
// literal interiors so a `//` inside a string is never mistaken for a comment start.)
export function stripLiteralsAndComments(sf: ts.SourceFile, action: ts.Node): string {
  const start = action.getStart(sf);
  const chars = sf.text.slice(start, action.getEnd()).split("");
  const blank = (from: number, to: number) => {
    for (let i = from - start; i < to - start; i++) if (chars[i] !== "\n") chars[i] = " ";
  };
  const visit = (node: ts.Node) => {
    if (ts.isStringLiteralLike(node) || ts.isRegularExpressionLiteral(node)) {
      blank(node.getStart(sf), node.getEnd());
    } else if (ts.isTemplateExpression(node)) {
      blank(node.head.getStart(sf), node.head.getEnd());
      for (const span of node.templateSpans) blank(span.literal.getStart(sf), span.literal.getEnd());
    }
    ts.forEachChild(node, visit);
  };
  visit(action);
  return chars
    .join("")
    .replace(/\/\/[^\n]*/g, (m) => " ".repeat(m.length))
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

// #1263: AUTH_PATTERN and VALIDATION_PATTERN are closed NAME lists tested against the action's own
// text, so a real gate with a house-style name — `await ensureMember(orgId)`, `sanitize(input)` —
// matched neither and the action was reported as missing auth/validation. A false positive on
// competent code. The fix recognises a gate by WHAT IT DOES: resolve each function the action calls
// to its declaration (same file, or an imported module already in the loaded source set) and re-test
// the pattern against THAT function's body, up to GATE_DEPTH hops of helper-calls-helper.
//
// It can only ever SUPPRESS. A callee that resolves to nothing — a node_modules import, a dynamic
// call, a method on an object this pass doesn't model — leaves the finding exactly as it was, so
// #857's false-negative half (literal/comment blanking) is untouched and no true positive is lost
// by narrowing. The helper's body is blanked the same way before matching, so a `// TODO: add auth`
// inside the HELPER does not vouch for it either.
//
// #1500: raised 2 -> 4, MEASURED against tanstack-com's real chain, not guessed. TanStack's
// `showcase`/`docFeedback` server functions gate through `requireModerateShowcases() ->
// requireCapability() -> getAuthGuards() -> createAuthGuards()`, and the real check
// (`authService.getCurrentUser(request)`) lives inside `createAuthGuards`'s body — 4 resolvable
// hops from the action, not 2. `getAuthGuards` itself only resolves at all because of the
// dynamic-import-wrapper and re-export fixes above; depth alone would not have been enough. Kept
// as ONE constant shared by gateIn (auth/validation) and throwingCallee (the waterfall guard,
// #1461) deliberately — re-measured together below rather than assumed independent, because they
// walk the same call graph and a regression in one would plausibly show in the other.
//
// The #1240 -> #1358 lesson (a NAME-keyed widening regressed silently) does not apply to raising
// this number the same way: this pass can only ever SUPPRESS a finding, never invent one, so the
// only failure mode is a real gate/exit reached one hop further out getting suppressed when it
// should not be — i.e. a FALSE NEGATIVE, not a false positive. `M9C-GATEDEPTH-NEG` plants exactly
// that: a 4-hop chain of NON-gates (no helper anywhere in it denies or is consumed) that must still
// fire at depth 4, so a future widening that stops resolving real chains would go red here first.
const GATE_DEPTH = 4;

// Every function declared in a module, by the name a caller would use: `function f(){}`,
// `const f = () => {}`, `const f = function(){}`, and the `export default` form.
function collectDeclaredFunctions(sf: ts.SourceFile): Map<string, ts.Node> {
  const out = new Map<string, ts.Node>();
  const visit = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) && node.name && !out.has(node.name.text)) {
      out.set(node.name.text, node);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) && !out.has(node.name.text)) {
      out.set(node.name.text, node.initializer);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

interface ImportedBinding {
  path: string;
  name: string;
}

// Local name → (module path, exported name) for every VALUE import whose module the scan loaded.
// A specifier that resolves outside the source set (a package) is absent, which is what keeps an
// unresolvable gate a finding rather than a silent pass. `import * as guards` records the local
// name against NAMESPACE_IMPORT, so `guards.ensureMember(…)` resolves through the module (#1439 —
// #1263's original false positive survived for that idiom). Exported since #1666: the NestJS
// `@Module({controllers, providers})` edge builder in perf-code.ts needs the identical
// identifier -> resolved-file mapping to resolve what a module's decorator array names, not a
// second hand-rolled import reader that could drift from this one.
const NAMESPACE_IMPORT = "*";

export function collectValueImports(sf: ts.SourceFile, path: string, allPaths: Set<string>, aliases: PathAlias[]): Map<string, ImportedBinding> {
  const out = new Map<string, ImportedBinding>();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier) || !stmt.importClause || stmt.importClause.isTypeOnly) continue;
    const resolved = resolveImport(path, stmt.moduleSpecifier.text, allPaths, aliases);
    if (!resolved) continue;
    const clause = stmt.importClause;
    if (clause.name) out.set(clause.name.text, { path: resolved, name: "default" });
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        if (!el.isTypeOnly) out.set(el.name.text, { path: resolved, name: (el.propertyName ?? el.name).text });
      }
    }
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
      out.set(clause.namedBindings.name.text, { path: resolved, name: NAMESPACE_IMPORT });
    }
  }
  return out;
}

// Local name -> (module, exported name) for every value re-exported through a BARREL:
// `export { x [as y] } from "./m"`. #1500's real chain resolves `getAuthGuards` through
// `~/auth/index.server`, which does not declare it — it re-exports it from `./context.server`. A
// wildcard (`export * from`) or a re-export with no module specifier is out of scope: this can only
// ever SUPPRESS, so an unevaluated form leaves the finding standing rather than guessing.
function collectReExports(sf: ts.SourceFile, path: string, allPaths: Set<string>, aliases: PathAlias[]): Map<string, ImportedBinding> {
  const out = new Map<string, ImportedBinding>();
  for (const stmt of sf.statements) {
    if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    if (!stmt.exportClause || !ts.isNamedExports(stmt.exportClause)) continue;
    const resolved = resolveImport(path, stmt.moduleSpecifier.text, allPaths, aliases);
    if (!resolved) continue;
    for (const el of stmt.exportClause.elements) {
      if (!el.isTypeOnly) out.set(el.name.text, { path: resolved, name: (el.propertyName ?? el.name).text });
    }
  }
  return out;
}

// #1462: a gate is also reachable through a DYNAMIC import. TanStack/tanstack.com's `requireAdmin`
// reaches its real check through `const { getAuthenticatedUser } = await import('./auth.server-
// helpers')`; neither collectDeclaredFunctions nor collectValueImports (top-level
// `ImportDeclaration`s only) can see a binding introduced that way, so the hop-2 lookup failed and
// all 12 of that target's `missing authorization check` rows stood — every one a false positive
// (MEASURED 2026-07-28 by `detect-static` over the pin; the 12 were read against source).
//
// STRING-LITERAL SPECIFIERS ONLY, and that is the correct shape rather than a shortcut: this pass
// can only ever SUPPRESS, so a specifier it does not evaluate (`await import(spec)`, a computed
// template, a package name outside the loaded source set) leaves the finding standing. Reading
// "we could not see the module" as "there is a gate in it" is the failure mode #1263's
// suppression-only constraint exists to prevent. Both unresolvable shapes are planted as positives
// in the corpus fixture and must still fire.
//
// BOUND, STATED: bindings are collected per FILE, not per enclosing function — a dynamic import
// inside one function makes its names resolvable from any function in the same module. It can only
// suppress, and the shape that would need (two functions in one module binding the same local name,
// one of them to something matching the gate pattern) appears nowhere in this corpus.
function dynamicImportSpecifier(expr: ts.Expression): string | undefined {
  const call = ts.isAwaitExpression(expr) ? expr.expression : expr;
  if (!ts.isCallExpression(call) || call.expression.kind !== ts.SyntaxKind.ImportKeyword) return undefined;
  const arg = call.arguments[0];
  return arg && ts.isStringLiteral(arg) ? arg.text : undefined;
}

// #1500: TanStack/tanstack.com's real gate is not a direct `await import("literal")` at the call
// site — it's a HELPER that wraps one: `async function loadAuthServer() { return import('~/auth/
// index.server') }`, then `const { getAuthGuards } = await loadAuthServer()`. Neither the direct
// form above nor collectDeclaredFunctions sees that binding, so `getAuthGuards` (and everything
// reached through it) was unresolvable — one of the two independent causes of all 6 residual
// `M1 — server function missing authorization check` rows (MEASURED 2026-07-28/31, #1500).
//
// NARROW ON PURPOSE: the wrapper's body must be A THIN PASSTHROUGH — nothing but
// `return [await] import("literal")` (an arrow's expression body counts the same way). A wrapper
// that does anything else (env-gates the specifier, memoizes, wraps two imports) is not evaluated,
// and the finding it would have suppressed stays standing — this can only ever SUPPRESS, so an
// unevaluable wrapper shape must fail safe exactly like a computed `import(spec)` does above.
function dynamicImportWrapperSpecifier(fn: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression): string | undefined {
  const body = fn.body;
  if (!body) return undefined;
  if (!ts.isBlock(body)) return dynamicImportSpecifier(body); // arrow expression body: `() => import("m")`
  const real = body.statements.filter((s) => !ts.isEmptyStatement(s));
  const only = real.length === 1 ? real[0] : undefined;
  return only && ts.isReturnStatement(only) && only.expression ? dynamicImportSpecifier(only.expression) : undefined;
}

// Local function name -> the literal specifier it wraps, for every dynamic-import-wrapper function
// DECLARED IN THIS FILE. A wrapper imported from elsewhere is out of scope (one more hop this pass
// does not take) and leaves any finding it would suppress standing.
function collectDynamicImportWrapperSpecifiers(sf: ts.SourceFile): Map<string, string> {
  const out = new Map<string, string>();
  const visit = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      const spec = dynamicImportWrapperSpecifier(node);
      if (spec) out.set(node.name.text, spec);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      const spec = dynamicImportWrapperSpecifier(node.initializer);
      if (spec) out.set(node.name.text, spec);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

interface DynamicImports {
  /** `const { x: y } = await import("./m")` — local name -> (module, exported name). */
  named: Map<string, ImportedBinding>;
  /** `const m = await import("./m")` — local namespace name -> module path. */
  namespaces: Map<string, string>;
}

function collectDynamicImports(sf: ts.SourceFile, path: string, allPaths: Set<string>, aliases: PathAlias[]): DynamicImports {
  const named = new Map<string, ImportedBinding>();
  const namespaces = new Map<string, string>();
  const wrappers = collectDynamicImportWrapperSpecifiers(sf);
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      let specifier = dynamicImportSpecifier(node.initializer);
      if (specifier === undefined) {
        // #1500: `const { x } = await loadY()` where `loadY` is a wrapper collected above.
        const call = ts.isAwaitExpression(node.initializer) ? node.initializer.expression : node.initializer;
        if (ts.isCallExpression(call) && ts.isIdentifier(call.expression)) specifier = wrappers.get(call.expression.text);
      }
      const resolved = specifier === undefined ? undefined : resolveImport(path, specifier, allPaths, aliases);
      if (resolved) {
        if (ts.isIdentifier(node.name)) {
          namespaces.set(node.name.text, resolved);
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue;
            const exported = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            named.set(el.name.text, { path: resolved, name: exported });
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return { named, namespaces };
}

interface CallSite {
  /** the callee's own name: `ensureMember(x)` and `guards.ensureMember(x)` both yield "ensureMember" */
  name: string;
  /** the receiver of a property-access call — `guards` in `guards.ensureMember(x)` */
  qualifier?: string;
  node: ts.CallExpression;
}

function calledSites(fn: ts.Node): CallSite[] {
  const sites: CallSite[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isIdentifier(callee)) sites.push({ name: callee.text, node });
      else if (ts.isPropertyAccessExpression(callee)) {
        sites.push({ name: callee.name.text, qualifier: ts.isIdentifier(callee.expression) ? callee.expression.text : undefined, node });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(fn);
  return sites;
}

// #1439: matching the auth/validation pattern inside a helper's body says the helper LOOKS at the
// session; it does not say the helper can stop the mutation. Two shapes proved that at review: a
// logging helper whose body calls `getCurrentUser()` for the log line, and `const allowed = await
// canAccess(id)` whose result is never read. Both vouched for an action that enforced nothing.
//
// A helper counts as a gate when it can DENY on its own — it throws, or it calls a framework
// denial (`redirect`/`notFound`/`forbidden`) — or when the CALLER consumes what it returns. The
// consumption test is deliberately generous: only the two shapes that provably discard the result
// (a bare expression statement, and a binding never read again) fail it, so an unfamiliar idiom
// still suppresses.
const DENIAL_CALL = /^(redirect|permanentRedirect|notFound|forbidden|unauthorized)$/;

// Exported for mw-sole-authz, which judges a helper GateResolver does not resolve (a `cache(fn)`
// binding) by the same #1439 test.
export function canDeny(fn: ts.Node): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isThrowStatement(node)) found = true;
    else if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && DENIAL_CALL.test(node.expression.text)) found = true;
    else ts.forEachChild(node, visit);
  };
  visit(fn);
  return found;
}

/** Whether the action does anything with the call's result. `await f(x);` alone does not. */
export function resultIsConsumed(call: ts.CallExpression, action: ts.Node): boolean {
  const value = ts.isAwaitExpression(call.parent) ? call.parent : call;
  const parent = value.parent;
  if (parent === undefined || ts.isExpressionStatement(parent)) return false;
  // A whole file is judged: what it exports (`export const GET = withAdmin(handler)`) is used by its importer.
  if (ts.isSourceFile(action) && ts.isVariableDeclaration(parent) && (ts.getCombinedModifierFlags(parent) & ts.ModifierFlags.Export) !== 0) return true;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) {
    // Read anywhere else in the action — a branch, an argument, the mutation itself.
    const name = parent.name.text;
    let reads = 0;
    const visit = (node: ts.Node) => {
      if (ts.isIdentifier(node) && node.text === name && node !== parent.name) reads += 1;
      ts.forEachChild(node, visit);
    };
    visit(action);
    return reads > 0;
  }
  return true;
}

// GitLab #2355: which export forms a call is followed through. `declared` is #1500's rule: a named function,
// through one named re-export. `every` adds a default export, React's `cache(fn)`, `export *`, a barrel over a
// barrel, an import exported again and a name given on export. It may only take away credit the older rule
// gave (operator ruling 2026-12-25 on GitHub PR 324): a Server Action whose helper `declared` does not reach
// stays reported, whatever the helper does, because a helper is judged by its text and a weak one would clear it.
export type ExportReach = "declared" | "every";
interface Resolved { path: string; node: ts.Node; /** Reached only through a form `declared` does not follow. */ beyond?: boolean }

interface ModuleExports {
  /** `re-export`: named from another module, which `reExportsIn` gives when the scan holds it. */
  named: Map<string, { local: string } | { value: ts.Node } | "re-export">;
  /** Every name the module's own declarations export, read or not: none of them is `export *`'s to give. */
  own: Set<string>;
  /** Module-level consts holding something other than a function written in place. */
  consts: Map<string, ts.Expression>;
  stars: string[];
}

const namespacePath = (b: ImportedBinding | undefined): string | undefined => (b?.name === NAMESPACE_IMPORT ? b.path : undefined);

function collectExports(sf: ts.SourceFile, path: string, allPaths: Set<string>, aliases: PathAlias[]): ModuleExports {
  const out: ModuleExports = { named: new Map(), own: new Set(), consts: new Map(), stars: starReExportTargets(sf, path, allPaths, aliases) };
  const record = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) out.own.add(name.text);
    else for (const el of name.elements) if (!ts.isOmittedExpression(el)) record(el.name);
  };
  for (const s of sf.statements) {
    if (ts.canHaveModifiers(s) && ts.getModifiers(s)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
      if (ts.isVariableStatement(s)) s.declarationList.declarations.forEach((d) => record(d.name));
      else if ((ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s) || ts.isEnumDeclaration(s) || ts.isModuleDeclaration(s) || ts.isImportEqualsDeclaration(s)) && s.name && ts.isIdentifier(s.name)) out.own.add(s.name.text);
    }
    if (ts.isExportAssignment(s) && !s.isExportEquals) out.named.set("default", { value: s.expression });
    else if (ts.isFunctionDeclaration(s) && s.body && (ts.getCombinedModifierFlags(s) & ts.ModifierFlags.Default) !== 0) out.named.set("default", { value: s });
    else if (ts.isVariableStatement(s) && (s.declarationList.flags & ts.NodeFlags.Const) !== 0) {
      for (const d of s.declarationList.declarations) if (ts.isIdentifier(d.name) && d.initializer) out.consts.set(d.name.text, d.initializer);
    } else if (ts.isExportDeclaration(s) && s.exportClause && ts.isNamespaceExport(s.exportClause)) out.own.add(s.exportClause.name.text);
    else if (ts.isExportDeclaration(s) && !s.isTypeOnly && s.exportClause && ts.isNamedExports(s.exportClause)) {
      for (const el of s.exportClause.elements) {
        const local = el.propertyName ?? el.name;
        if (!el.isTypeOnly) out.named.set(el.name.text, s.moduleSpecifier === undefined && ts.isIdentifier(local) ? { local: local.text } : "re-export");
      }
    }
  }
  return out;
}

// Resolves the action's callees and returns the name of the first one whose own body satisfies
// `pattern` — the gate, recognised without knowing what it is called.
export class GateResolver {
  private readonly declared = new Map<string, Map<string, ts.Node>>();
  private readonly imports = new Map<string, Map<string, ImportedBinding>>();
  private readonly dynamic = new Map<string, DynamicImports>();
  private readonly reExports = new Map<string, Map<string, ImportedBinding>>();
  private readonly moduleExports = new Map<string, ModuleExports>();
  private readonly beyond = new Map<string, Resolved | undefined>();

  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    private readonly aliases: PathAlias[],
    /** `false` takes a cookie-only session read for a check of the caller, as before GitLab #2355. */
    private readonly refuseCookieReads = true,
  ) {}

  private declaredIn(path: string): Map<string, ts.Node> {
    let hit = this.declared.get(path);
    if (!hit) {
      const sf = this.sources.get(path);
      hit = sf ? collectDeclaredFunctions(sf) : new Map();
      this.declared.set(path, hit);
    }
    return hit;
  }

  private importsIn(path: string): Map<string, ImportedBinding> {
    let hit = this.imports.get(path);
    if (!hit) {
      const sf = this.sources.get(path);
      // A static `import { x } from …` wins over a dynamic binding of the same local name: the
      // static one is the module-scope binding, the dynamic one is function-local.
      hit = sf ? new Map([...this.dynamicIn(path).named, ...collectValueImports(sf, path, new Set(this.sources.keys()), this.aliases)]) : new Map();
      this.imports.set(path, hit);
    }
    return hit;
  }

  private dynamicIn(path: string): DynamicImports {
    let hit = this.dynamic.get(path);
    if (!hit) {
      const sf = this.sources.get(path);
      hit = sf ? collectDynamicImports(sf, path, new Set(this.sources.keys()), this.aliases) : { named: new Map(), namespaces: new Map() };
      this.dynamic.set(path, hit);
    }
    return hit;
  }

  private reExportsIn(path: string): Map<string, ImportedBinding> {
    let hit = this.reExports.get(path);
    if (!hit) {
      const sf = this.sources.get(path);
      hit = sf ? collectReExports(sf, path, new Set(this.sources.keys()), this.aliases) : new Map();
      this.reExports.set(path, hit);
    }
    return hit;
  }

  // A name declared in `path` directly, or reached by exactly one hop of `export { name } from
  // "./barrel"` (#1500: `~/auth/index.server` re-exports `getAuthGuards` rather than declaring it).
  // Bounded to one hop on purpose — a barrel re-exporting from another barrel is a shape this pass
  // does not evaluate, and stays unresolvable rather than chasing an unbounded chain.
  private declaredOrReExported(path: string, name: string): Resolved | undefined {
    const direct = this.declaredIn(path).get(name);
    if (direct) return { path, node: direct };
    const reExported = this.reExportsIn(path).get(name);
    if (!reExported) return undefined;
    const target = this.declaredIn(reExported.path).get(reExported.name);
    return target ? { path: reExported.path, node: target } : undefined;
  }

  // `every` tries the earlier rule first, so a call it already resolved keeps its answer.
  private resolve(path: string, site: CallSite, exports: ExportReach): Resolved | undefined {
    const declared = this.resolveDeclared(path, site);
    if (declared !== undefined || exports === "declared") return declared;
    const key = `${path}#${site.qualifier ?? ""}#${site.name}`;
    if (!this.beyond.has(key)) this.beyond.set(key, this.resolveExported(path, site));
    return this.beyond.get(key);
  }

  private resolveExported(path: string, site: CallSite): Resolved | undefined {
    const seen = new Set<string>();
    const module = site.qualifier === undefined ? undefined : (this.dynamicIn(path).namespaces.get(site.qualifier) ?? namespacePath(this.importsIn(path).get(site.qualifier)));
    const hit = site.qualifier === undefined ? this.valueNamed(path, site.name, seen) : module === undefined ? undefined : this.exportNamed(module, site.name, seen);
    return hit && { ...hit, beyond: true };
  }

  // What `name` holds in the module `path`: a function it declares, a module-level const (React's `cache(fn)`,
  // another name for a function), or what it imports.
  private valueNamed(path: string, name: string, seen: Set<string>): Resolved | undefined {
    const direct = this.declaredIn(path).get(name);
    if (direct) return { path, node: direct };
    const key = `${path}#value#${name}`;
    if (seen.has(key)) return undefined;
    seen.add(key);
    const value = this.exportsIn(path).consts.get(name);
    if (value) return this.functionIn(path, value, seen);
    const imported = this.importsIn(path).get(name);
    return imported && imported.name !== NAMESPACE_IMPORT ? this.exportNamed(imported.path, imported.name, seen) : undefined;
  }

  private functionIn(path: string, value: ts.Node, seen: Set<string>): Resolved | undefined {
    if (ts.isFunctionLike(value)) return { path, node: value };
    if (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value)) return this.functionIn(path, value.expression, seen);
    if (ts.isIdentifier(value)) return this.valueNamed(path, value.text, seen);
    if (ts.isCallExpression(value) && value.arguments[0] && isReactCache(value.getSourceFile(), value.expression)) return this.functionIn(path, value.arguments[0], seen);
    return undefined;
  }

  // The function the module `path` exports as `name`: by its own export statements, then as a name it
  // declares, then through `export *`, where two modules giving different functions leave it unresolved.
  private exportNamed(path: string, name: string, seen: Set<string>): Resolved | undefined {
    const key = `${path}#export#${name}`;
    if (seen.has(key)) return undefined;
    seen.add(key);
    const { named, own: declared, consts, stars } = this.exportsIn(path);
    const own = named.get(name);
    if (own === "re-export") {
      // One from a module the scan does not hold stays unresolved: no `export *` answers for its name.
      const from = this.reExportsIn(path).get(name);
      return from && this.exportNamed(from.path, from.name, seen);
    }
    if (own !== undefined) return "local" in own ? this.valueNamed(path, own.local, seen) : this.functionIn(path, own.value, seen);
    if (name === "default") return undefined;
    if (this.declaredIn(path).has(name) || consts.has(name)) return this.valueNamed(path, name, seen);
    if (declared.has(name)) return undefined;
    const found = new Map(stars.map((star) => this.exportNamed(star, name, seen)).flatMap((r) => (r ? [[r.node, r] as const] : [])));
    return found.size === 1 ? [...found.values()][0] : undefined;
  }

  /** What an imported name holds in `path`: `outside` for a module the scan does not hold, the const's value, or undefined for anything else. */
  importedConst(path: string, name: string): "outside" | ts.Expression | undefined {
    const from = this.importsIn(path).get(name);
    if (from === undefined) return "outside";
    const again = this.reExportsIn(from.path).get(from.name) ?? from;
    return this.exportsIn(again.path).consts.get(again.name);
  }

  private exportsIn(path: string): ModuleExports {
    let hit = this.moduleExports.get(path);
    if (!hit) {
      const sf = this.sources.get(path);
      hit = sf ? collectExports(sf, path, new Set(this.sources.keys()), this.aliases) : { named: new Map(), own: new Set(), consts: new Map(), stars: [] };
      this.moduleExports.set(path, hit);
    }
    return hit;
  }

  private resolveDeclared(path: string, site: CallSite): Resolved | undefined {
    if (site.qualifier !== undefined) {
      // #1462: a namespace bound by a dynamic import — `const m = await import("./auth")` — resolves
      // against THAT module, exactly like the static namespace form below.
      const dynamic = this.dynamicIn(path).namespaces.get(site.qualifier);
      if (dynamic !== undefined) return this.declaredOrReExported(dynamic, site.name);
      // `guards.ensureMember(…)` — only a namespace import resolves; a method on a runtime object
      // (`supabase.auth.getUser()`) has no declaration in this tree and stays unresolvable.
      const ns = this.importsIn(path).get(site.qualifier);
      if (ns?.name !== NAMESPACE_IMPORT) return undefined;
      return this.declaredOrReExported(ns.path, site.name);
    }
    const local = this.declaredIn(path).get(site.name);
    if (local) return { path, node: local };
    const imported = this.importsIn(path).get(site.name);
    if (!imported || imported.name === NAMESPACE_IMPORT) return undefined;
    return this.declaredOrReExported(imported.path, imported.name);
  }

  // The first callee, within GATE_DEPTH hops, whose own declaration satisfies `matches`.
  private firstCallee(
    path: string,
    fn: ts.Node,
    matches: (sf: ts.SourceFile, node: ts.Node, site: CallSite, caller: ts.Node) => boolean,
    depth: number,
    seen: Set<string>,
    exports: ExportReach = "declared",
  ): string | undefined {
    if (depth <= 0) return undefined;
    for (const site of calledSites(fn)) {
      const key = `${path}#${site.qualifier ?? ""}#${site.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const hit = this.resolve(path, site, exports);
      if (!hit || hit.node === fn) continue; // a same-named self-call resolves to the frame already open one level up — re-testing it can never match (we only got here because it didn't) and would burn a depth level and pre-seed `seen` with names the OUTER loop has not reached yet, starving a real hop further out. #1500's tanstack chain hits this exactly: `requireCapability` calls `getAuthGuards().requireCapability(...)`, an unrelated method that happens to share its enclosing function's own name.
      const sf = this.sources.get(hit.path);
      if (sf && matches(sf, hit.node, site, fn)) return site.name;
      if (this.firstCallee(hit.path, hit.node, matches, depth - 1, seen, exports)) return site.name;
    }
    return undefined;
  }

  gateIn(pattern: RegExp, path: string, fn: ts.Node, depth = GATE_DEPTH, seen = new Set<string>()): string | undefined {
    return this.gateWhere((sf, node) => pattern.test(stripLiteralsAndComments(sf, node)), path, fn, depth, seen);
  }

  // gateIn with the helper's own test in place of a text pattern (GitLab #1701: mw-sole-authz
  // recognizes a shared-secret COMPARISON structurally, which no pattern over the text can).
  gateWhere(test: (sf: ts.SourceFile, node: ts.Node) => boolean, path: string, fn: ts.Node, depth = GATE_DEPTH, seen = new Set<string>(), exports: ExportReach = "declared"): string | undefined {
    // #1439: matching the test is not enough — the helper must be able to deny, or the caller
    // must consume what it returns. A logger that reads the session, and a boolean nobody looks
    // at, are not gates.
    return this.firstCallee(path, fn, (sf, node, site, caller) => test(sf, node) && (canDeny(node) || resultIsConsumed(site.node, caller)), depth, seen, exports);
  }

  private reads: UnverifiedSessionReads | undefined;
  /** GitLab #2355: which session reads in these sources verify nothing, for every check that credits one. */
  get sessionReads(): UnverifiedSessionReads {
    return (this.reads ??= new UnverifiedSessionReads(this.sources, this.aliases, this, this.refuseCookieReads));
  }

  // 356-R1-3: the declaration a call made in `path` resolves to, for the denial reader.
  declarationOf(path: string, call: ts.CallExpression): ts.Node | undefined {
    return this.resolveCall(path, call, "declared")?.node;
  }

  /** The module and declaration a call made in `path` resolves to. `every`: through every export form, but not a method of a value (`svc().check()`), which the older rule takes for a function of that name. */
  resolveCall(path: string, call: ts.CallExpression, exports: ExportReach = "every"): Resolved | undefined {
    const callee = call.expression;
    const site: CallSite | undefined = ts.isIdentifier(callee)
      ? { name: callee.text, node: call }
      : ts.isPropertyAccessExpression(callee)
        ? { name: callee.name.text, qualifier: ts.isIdentifier(callee.expression) ? callee.expression.text : undefined, node: call }
        : undefined;
    if (exports === "every" && ts.isPropertyAccessExpression(callee) && !ts.isIdentifier(callee.expression)) return undefined;
    return site && this.resolve(path, site, exports);
  }

  // GitLab #1964: every call site in `fn` that gateIn would accept as the gate, each judged on its
  // own (gateIn stops at the first), so the caller can ask WHERE the check runs. Additive: gateIn
  // and gateWhere are unchanged for their other callers. GitLab #2210: each site also says whether
  // the helper can deny (a throw or denial call in it, a denying AUTH_PATTERN call, or a callee that
  // can), else it only reads, and whether it is declared `async`. 356-R1-1: a helper whose only
  // denial is a denying AUTH_PATTERN call it makes (`const ensure = async () => { await
  // requireUser(); }`) is a gate too, so `await ensure()` places the check.
  gateSites(pattern: RegExp, path: string, fn: ts.Node): CheckSite[] {
    const reads = this.sessionReads;
    const textOf = (sf: ts.SourceFile, node: ts.Node) => reads.text(pattern, sf.fileName, node, "base");
    const test = (sf: ts.SourceFile, node: ts.Node, site: CallSite, caller: ts.Node) =>
      (reads.checks(pattern, sf.fileName, node, "base") || reads.crediting(pattern, site.node, caller, "base").length > 0) && (canDeny(node) || DENYING_AUTH_CALL.test(textOf(sf, node)) || resultIsConsumed(site.node, caller));
    const out: CheckSite[] = [];
    for (const site of calledSites(fn)) {
      const hit = this.resolve(path, site, "declared");
      if (!hit || hit.node === fn) continue;
      const sf = this.sources.get(hit.path);
      if (!sf || !(test(sf, hit.node, site, fn) || this.firstCallee(hit.path, hit.node, test, GATE_DEPTH - 1, new Set([`${path}#${site.qualifier ?? ""}#${site.name}`])))) continue;
      const denies = canDeny(hit.node) || DENYING_AUTH_CALL.test(textOf(sf, hit.node)) || this.throwingCallee(hit.path, hit.node) !== undefined;
      const async = ts.isFunctionLike(hit.node) && (ts.getCombinedModifierFlags(hit.node as ts.Declaration) & ts.ModifierFlags.Async) !== 0;
      // A helper that only reads is a session read when it, or a helper it calls, makes one.
      const session = !denies && (reads.crediting(pattern, site.node, fn, "base").length > 0 || reads.checks(SESSION_CALL_TEXT, hit.path, hit.node, "base") || this.firstCallee(hit.path, hit.node, (sf2, node2) => reads.checks(SESSION_CALL_TEXT, sf2.fileName, node2, "base"), GATE_DEPTH - 1, new Set()) !== undefined);
      out.push({ call: site.node, name: site.name, reads: !denies, async, envelope: [], session });
    }
    return out;
  }

  // #1461: the first resolvable callee that can stop its caller. `canDeny` (#1439) already means
  // exactly that — a `throw`, or a redirect()/notFound()/forbidden() call — so it is reused here
  // rather than re-implemented. Deliberately not "the callee contains a return": a return leaves
  // only THAT helper and control carries straight on to the next query, so counting it would
  // suppress every pair whose intervening statement calls any value-returning helper.
  throwingCallee(path: string, stmt: ts.Node): string | undefined {
    return this.firstCallee(path, stmt, (_sf, node) => canDeny(node), GATE_DEPTH, new Set<string>());
  }
}

// --- next-safe-action actions in the Server Action population (GitLab #2361) ---
//
// `export const x = actionClient.inputSchema(s).action(async ({ parsedInput, ctx }) => { … })` in a
// `"use server"` module is a public endpoint like any other, but its initializer is a call, so
// collectServerActions never saw it. The chain is followed to next-safe-action's `createSafeActionClient`
// (through this module's constants, imports and re-exports), the callback is the action's body, and the
// functions the chain passes to `.use(...)` run before it.
//
// Read from the published next-safe-action 7.10.7 and 8.7.5 sources: the callback runs only when every
// middleware calls `next`; without an input schema `parsedInput` is undefined, never the raw input;
// `outputSchema` checks the returned value in 7 and replaces it in 8.
//
// An action whose client or middleware does not resolve is set aside and counted in the scope row
// (safeActionScopeNote): not a finding, since the check usually lives in the middleware, and not a pass.
const SAFE_ACTION_PACKAGE = "next-safe-action";
const SAFE_ACTION_CLIENT_KEYS = new Set(["parsedInput", "clientInput", "bindArgsParsedInputs", "bindArgsClientInputs"]);
const SAFE_ACTION_RAW_KEYS = new Set(["clientInput", "bindArgsClientInputs"]);
const SAFE_ACTION_BUILDERS = new Set(["metadata", "schema", "inputSchema", "bindArgsSchemas", "outputSchema"]);
const CLIENT_CHAIN_DEPTH = 12;

interface Located<T extends ts.Node = ts.Node> {
  path: string;
  node: T;
}

interface SafeActionChain {
  // Undefined for a middleware argument that did not resolve to a function in the scanned tree.
  middleware: (Located<ts.SignatureDeclaration> | undefined)[];
  // The builder methods called on the way, `useValidated` and any other this pass does not model included.
  methods: Set<string>;
}

const unwrapExpr = (x: ts.Expression): ts.Expression => {
  let c = x;
  while (ts.isParenthesizedExpression(c) || ts.isAsExpression(c) || ts.isSatisfiesExpression(c) || ts.isNonNullExpression(c)) c = c.expression;
  return c;
};

const isFunctionNode = (n: ts.Node): n is ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n);

function allBoundNames(name: ts.BindingName, into: Set<string> = new Set()): Set<string> {
  if (ts.isIdentifier(name)) into.add(name.text);
  else for (const el of name.elements) if (ts.isBindingElement(el)) allBoundNames(el.name, into);
  return into;
}

// The calls before `next` that let every caller through. A call outside this list and the scanned tree
// is taken as a possible stop.
const HARMLESS_BEFORE_NEXT = /^(String|Number|Boolean|(Number\.)?parse(Int|Float)|Math\.\w+|crypto\.randomUUID|Date\.now|performance\.now|JSON\.stringify|console\.\w+|Promise\.(all|allSettled|resolve))$/;
const ID_GENERATOR = new Map([["crypto", /^random(UUID|Bytes|Int)$/], ["node:crypto", /^random(UUID|Bytes|Int)$/], ["nanoid", /^nanoid$/], ["uuid", /^v\d$/]]);
const VALUE_METHOD = /^(toString|toLowerCase|toUpperCase|trim|slice|substring|split|join|padStart|padEnd|startsWith|endsWith|includes|indexOf|at|concat|replaceAll|toFixed|toISOString|getTime|map|filter|some|every|forEach|reduce)$/;
const TAKES_CALLBACK = /^(replaceAll|map|filter|some|every|forEach|reduce)$/;
const HARMLESS_NEW = /^(Date|Map|Set|Error)$/;
const DB_READ_STEP = /^(from|select|selectDistinct|find|findMany|findFirst|findUnique|findOne|count|aggregate|groupBy|where|eq|neq|in|is|gt|gte|lt|lte|order|orderBy|limit|offset|range|single|maybeSingle|leftJoin|innerJoin)$/;
const DRIZZLE_OPERATOR = /^(eq|and)$/;

// The key a name taken from `ctx` holds: a key of `ctx`, the whole object, or no key that can be traced.
const WHOLE_CTX = "*";
const UNTRACED = "";

const staticKey = (n: ts.PropertyName | ts.BindingName): string | undefined => (ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : undefined);

function memberOf(x: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(x)) return x.name.text;
  return ts.isElementAccessExpression(x) && ts.isStringLiteralLike(x.argumentExpression) ? x.argumentExpression.text : undefined;
}

const strippedValue = (x: ts.Expression): ts.Expression => {
  const e = unwrapExpr(x);
  return ts.isAwaitExpression(e) ? strippedValue(e.expression) : e;
};

// The names `name` binds from the value under `key` of `ctx`. A default may supply another value.
function bindCtxKeys(name: ts.BindingName, key: string, into: Map<string, string>): void {
  if (ts.isIdentifier(name)) {
    into.set(name.text, key);
    return;
  }
  for (const el of name.elements) {
    if (!ts.isBindingElement(el)) continue;
    const taken = el.dotDotDotToken ? undefined : staticKey(el.propertyName ?? el.name);
    bindCtxKeys(el.name, el.initializer ? UNTRACED : key === WHOLE_CTX ? (taken ?? UNTRACED) : key, into);
  }
}

interface CallbackInput {
  client: Set<string>;
  ctx: Map<string, string>;
  // Each kind of raw client input, with the expressions that read it.
  raw: Map<string, ts.Node[]>;
  // One name holds both client input and `ctx`.
  opaque: boolean;
  // The argument goes where the keys read from it are not seen, so raw input may be read there.
  unread: boolean;
}

// What the callback takes from the library's argument: by its parameter pattern, or by member reads,
// destructuring, a rest element and constant aliases of the whole argument.
function callbackInput(callback: ts.SignatureDeclaration): CallbackInput {
  const out: CallbackInput = { client: new Set(), ctx: new Map(), raw: new Map(), opaque: false, unread: false };
  const lose = () => {
    out.opaque = true;
    out.unread = true;
  };
  const addRaw = (kind: string, reads: readonly ts.Node[]) => out.raw.set(kind, [...(out.raw.get(kind) ?? []), ...reads]);
  const readsOfNames = (name: ts.BindingName) => [...allBoundNames(name)].flatMap((n) => identifierReads(callback, n));
  const takeWhole = (name: string, hop: number) => {
    let handsCtx = false;
    for (const read of identifierReads(callback, name)) {
      let u: ts.Node = read;
      while (isCast(u.parent)) u = u.parent;
      const p = u.parent;
      const key = ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p) ? (p.expression === u ? memberOf(p) : undefined) : undefined;
      if (key !== undefined) {
        out.client.add(name);
        if (!SAFE_ACTION_CLIENT_KEYS.has(key)) out.opaque = true;
        if (SAFE_ACTION_RAW_KEYS.has(key)) addRaw(key, [p]);
      } else if (ts.isVariableDeclaration(p) && p.initializer === u && !ts.isIdentifier(p.name)) {
        const before = out.ctx.size;
        takePattern(p.name, hop);
        handsCtx ||= out.ctx.size > before;
      } else if (ts.isVariableDeclaration(p) && p.initializer === u && ts.isIdentifier(p.name) && isConst(p) && hop < CLIENT_CHAIN_DEPTH) {
        takeWhole(p.name.text, hop + 1);
      } else {
        out.client.add(name);
        lose();
      }
    }
    if (handsCtx && out.client.has(name)) out.opaque = true;
  };
  const takePattern = (pattern: ts.BindingPattern, hop: number) => {
    for (const el of pattern.elements) {
      if (!ts.isBindingElement(el)) continue;
      const key = ts.isArrayBindingPattern(pattern) ? undefined : staticKey(el.propertyName ?? el.name);
      if (el.dotDotDotToken && ts.isObjectBindingPattern(pattern) && ts.isIdentifier(el.name)) takeWhole(el.name.text, hop + 1);
      else if (key === undefined) {
        allBoundNames(el.name, out.client);
        lose();
      } else if (key === "ctx") bindCtxKeys(el.name, el.initializer ? UNTRACED : WHOLE_CTX, out.ctx);
      else if (SAFE_ACTION_CLIENT_KEYS.has(key)) allBoundNames(el.name, out.client);
      if (key !== undefined && !el.dotDotDotToken && SAFE_ACTION_RAW_KEYS.has(key)) addRaw(key, readsOfNames(el.name));
    }
  };
  const [args, state] = callback.parameters;
  if (callback.parameters.some((p) => p.dotDotDotToken) || readsArguments(callback)) {
    for (const p of callback.parameters) allBoundNames(p.name, out.client);
    lose();
    return out;
  }
  if (args && ts.isIdentifier(args.name)) takeWhole(args.name.text, 0);
  else if (args) takePattern(args.name as ts.BindingPattern, 0);
  // `.stateAction` hands over the previous result, which the client sends back and no schema covers.
  if (state) {
    allBoundNames(state.name, out.client);
    addRaw("previous result", readsOfNames(state.name));
  }
  return out;
}

// Where a raw value ends up: in a write, in code this pass did not follow, or in neither. "elsewhere" is a
// closed list: the value is returned, logged, tested, put in a redirect, or dropped. Any use outside the uses
// modelled below is "unfollowed".
type RawEnd = "write" | "unfollowed" | "elsewhere";
const worseEnd = (ends: readonly RawEnd[]): RawEnd => (ends.includes("write") ? "write" : ends.includes("unfollowed") ? "unfollowed" : "elsewhere");
// Built-ins whose result still carries the value they are given.
const CARRIES_VALUE = /^(String|Number|Boolean|(Number\.)?parse(Int|Float)|Math\.\w+|JSON\.(stringify|parse)|Object\.(keys|values|entries|fromEntries|assign|freeze)|Array\.(from|of|isArray)|structuredClone|encodeURIComponent|decodeURIComponent|Promise\.(all|allSettled|resolve))$/;
const CARRIES_VALUE_NEW = /^(Date|Map|Set|URL|Error)$/;
const REDIRECT_CALL = /^(redirect|permanentRedirect)$/;
// The built-in methods of a string, array, map or promise that callbacks and results are followed through.
const DATA_METHOD = /^(then|catch|finally|find|findIndex|findLast|flatMap|flat|sort|reverse|replace|charAt|get|has|keys|values|entries|push|pop|shift|getTime)$/;

const isAssignment = (n: ts.Node): n is ts.BinaryExpression => ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment;

// Whether `fn` writes to a member of any object, so a value read earlier may no longer be what was read.
function writesMembers(fn: ts.Node): boolean {
  if (isAssignment(fn) && !ts.isIdentifier(unwrapExpr(fn.left))) return true;
  if (ts.isDeleteExpression(fn)) return true;
  if (ts.isCallExpression(fn) && /^(Object\.(assign|definePropert(y|ies)|setPrototypeOf)|Reflect\.set)$/.test(fn.expression.getText())) return true;
  return ts.forEachChild(fn, writesMembers) === true;
}

// The reads of the `ctx` a middleware receives: none when it takes `ctx` apart in its parameters.
function middlewareCtxReads(fn: ts.SignatureDeclaration): ts.Node[] {
  const param = fn.parameters[0]!.name;
  if (ts.isIdentifier(param)) return identifierReads(fn, param.text).map((r) => r.parent).filter((p) => memberOf(p) === "ctx");
  const el = ts.isObjectBindingPattern(param) ? param.elements.find((x) => !x.dotDotDotToken && staticKey(x.propertyName ?? x.name) === "ctx") : undefined;
  return el && !el.initializer && ts.isIdentifier(el.name) ? identifierReads(fn, el.name.text) : [];
}

class SafeActionReader {
  private readonly byPath = new Map<string, ServerAction[]>();
  // Exported `.action(cb)` / `.stateAction(cb)` values whose client or callback did not resolve.
  unresolved = 0;
  private readonly allPaths: Set<string>;
  private readonly gates: GateResolver;
  private readonly cookieTrustingGates: GateResolver;

  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    private readonly aliases: PathAlias[],
  ) {
    this.allPaths = new Set(sources.keys());
    this.gates = new GateResolver(sources, aliases);
    this.cookieTrustingGates = new GateResolver(sources, aliases, false);
  }

  actionsIn(path: string, sf: ts.SourceFile): ServerAction[] {
    let out = this.byPath.get(path);
    if (!out) {
      out = this.collect(path, sf);
      this.byPath.set(path, out);
    }
    return out;
  }

  private collect(path: string, sf: ts.SourceFile): ServerAction[] {
    const fileLevel = leadingDirective(sf) === "use server";
    const reExported = fileLevel ? reExportedNames(sf) : new Set<string>();
    const out: ServerAction[] = [];
    const add = (name: string, initializer: ts.Expression, exported: boolean) => {
      const call = unwrapExpr(initializer);
      if (!ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression) || !/^(action|stateAction)$/.test(call.expression.name.text)) return;
      const arg = call.arguments[0] && unwrapExpr(call.arguments[0]);
      const inline = arg !== undefined && isFunctionNode(arg) && arg.body !== undefined && ts.isBlock(arg.body) && bodyStartsWithUseServer(arg.body);
      if (!exported && !inline) return;
      const chain = this.chainOf(path, call.expression.expression, 0);
      if (chain === "other") return;
      const callback = arg && this.functionAt(path, arg, 0);
      // A callback in another module has no position in this file to report at.
      if (chain === undefined || callback === undefined || callback.path !== path) this.unresolved++;
      else out.push({ name, node: callback.node, safeAction: this.describe(path, callback.node, chain) });
    };
    const visit = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name)) add(node.name.text, node.initializer, fileLevel && isModuleExport(node, reExported));
      else if (ts.isExportAssignment(node) && !node.isExportEquals) add("default", node.expression, fileLevel);
      ts.forEachChild(node, visit);
    };
    visit(sf);
    return out;
  }

  // What `name` is bound to at the top level of `path`: a constant's initializer, a function, or the same
  // in the module it is imported or re-exported from. A `let` can be bound to another client later.
  private binding(path: string, name: string, hop: number): Located | undefined {
    const sf = this.sources.get(path);
    if (!sf || hop > CLIENT_CHAIN_DEPTH) return undefined;
    for (const st of sf.statements) {
      if (((ts.isFunctionDeclaration(st) && st.body) || ts.isClassDeclaration(st)) && st.name?.text === name) return { path, node: st };
      if (!ts.isVariableStatement(st)) continue;
      const d = st.declarationList.declarations.find((x) => ts.isIdentifier(x.name) && x.name.text === name);
      if (d) return d.initializer && st.declarationList.flags & ts.NodeFlags.Const ? { path, node: d.initializer } : undefined;
    }
    const imp = importOf(sf, name);
    const target = imp && !imp.namespace ? resolveImport(path, imp.spec, this.allPaths, this.aliases) : undefined;
    return target === undefined ? undefined : this.exported(target, imp!.imported, hop + 1);
  }

  private exported(path: string, name: string, hop: number): Located | undefined {
    const sf = this.sources.get(path);
    if (!sf || hop > CLIENT_CHAIN_DEPTH) return undefined;
    for (const [as, from] of collectReExports(sf, path, this.allPaths, this.aliases)) if (as === name) return this.exported(from.path, from.name, hop + 1);
    for (const st of sf.statements) {
      if (name === "default" && ts.isExportAssignment(st)) return ts.isIdentifier(st.expression) ? this.binding(path, st.expression.text, hop + 1) : { path, node: st.expression };
      if (!ts.isExportDeclaration(st) || st.moduleSpecifier || !st.exportClause || !ts.isNamedExports(st.exportClause)) continue;
      const el = st.exportClause.elements.find((e) => e.name.text === name);
      if (el) return this.binding(path, (el.propertyName ?? el.name).text, hop + 1);
    }
    if (name === "default") return undefined;
    const own = this.binding(path, name, hop + 1);
    if (own) return own;
    for (const from of starReExportTargets(sf, path, this.allPaths, this.aliases)) {
      const hit = this.exported(from, name, hop + 1);
      if (hit) return hit;
    }
    return undefined;
  }

  // An identifier, or a member of a namespace import (`clients.authClient`).
  private reference(path: string, x: ts.Expression, hop: number): Located | undefined {
    if (ts.isIdentifier(x)) return this.binding(path, x.text, hop + 1);
    if (!ts.isPropertyAccessExpression(x) || !ts.isIdentifier(x.expression)) return undefined;
    const imp = importOf(this.sources.get(path)!, x.expression.text);
    const target = imp?.namespace ? resolveImport(path, imp.spec, this.allPaths, this.aliases) : undefined;
    return target === undefined ? undefined : this.exported(target, x.name.text, hop + 1);
  }

  private isPackageCall(path: string, call: ts.CallExpression, name: string): boolean {
    const c = call.expression;
    const local = ts.isIdentifier(c) ? c : ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression) && c.name.text === name ? c.expression : undefined;
    const imp = local && importOf(this.sources.get(path)!, local.text);
    return imp !== undefined && (imp.spec === SAFE_ACTION_PACKAGE || imp.spec.startsWith(`${SAFE_ACTION_PACKAGE}/`)) && (imp.namespace ? local !== c : imp.imported === name);
  }

  // The client chain `x` builds, "other" for an object of a known other class (`new Command()`), or
  // undefined when it does not resolve to `createSafeActionClient`.
  private chainOf(path: string, x: ts.Expression, hop: number): SafeActionChain | "other" | undefined {
    if (hop > CLIENT_CHAIN_DEPTH) return undefined;
    const e = unwrapExpr(x);
    if (ts.isNewExpression(e)) return "other";
    if (ts.isCallExpression(e)) {
      if (this.isPackageCall(path, e, "createSafeActionClient")) return { middleware: [], methods: new Set() };
      if (!ts.isPropertyAccessExpression(e.expression)) return undefined;
      const base = this.chainOf(path, e.expression.expression, hop);
      if (base === undefined || base === "other") return base;
      const method = e.expression.name.text;
      if (method !== "use") return { middleware: base.middleware, methods: new Set([...base.methods, method]) };
      return { middleware: [...base.middleware, e.arguments[0] && this.functionAt(path, e.arguments[0], 0)], methods: base.methods };
    }
    const ref = this.reference(path, e, hop);
    return ref && ts.isExpression(ref.node) ? this.chainOf(ref.path, ref.node, hop + 1) : undefined;
  }

  // The function `x` is: written in place, bound elsewhere in the tree, or wrapped in the library's
  // `createMiddleware().define(fn)`.
  private functionAt(path: string, x: ts.Expression, hop: number): Located<ts.SignatureDeclaration> | undefined {
    if (hop > CLIENT_CHAIN_DEPTH) return undefined;
    const e = unwrapExpr(x);
    if (isFunctionNode(e)) return { path, node: e };
    if (ts.isCallExpression(e)) {
      const define = ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "define" ? unwrapExpr(e.expression.expression) : undefined;
      return define && ts.isCallExpression(define) && this.isPackageCall(path, define, "createMiddleware") && e.arguments[0] ? this.functionAt(path, e.arguments[0], hop + 1) : undefined;
    }
    const ref = this.reference(path, e, hop);
    if (!ref) return undefined;
    if (isFunctionNode(ref.node)) return { path: ref.path, node: ref.node };
    return ts.isExpression(ref.node) ? this.functionAt(ref.path, ref.node, hop + 1) : undefined;
  }

  private describe(path: string, callback: ts.SignatureDeclaration, chain: SafeActionChain): SafeAction {
    const { client, ctx, raw, opaque, unread } = callbackInput(callback);
    const inputSchema = chain.methods.has("inputSchema") || chain.methods.has("schema");
    const bindSchemas = chain.methods.has("bindArgsSchemas");
    const uncovered = [...raw].filter(([kind]) => !(kind === "clientInput" ? inputSchema : kind === "bindArgsClientInputs" && bindSchemas)).flatMap(([, reads]) => reads);
    const rawEnd = this.rawEnd(path, callback, uncovered, new Map(), 0);
    const readsInput = (m: Located | undefined) => m !== undefined && /clientInput|bindArgsClientInputs/.test(m.node.getText());
    const middleware = this.verdict(path, callback, chain, new Set(ctx.keys()), opaque);
    return {
      middleware,
      deniesOnCookieSession: middleware === "undecided" && chain.middleware.some((m) => m && this.middlewareVerdict(m, this.cookieTrustingGates) === "denies"),
      middlewareCount: chain.middleware.length,
      middlewareReadsInput: chain.middleware.some(readsInput),
      clientNames: client,
      ctxNames: ctx,
      verifiedCtx: this.verifiedCtx(chain),
      opaqueInput: opaque,
      unvalidatedInput: rawEnd === "write",
      unreadInput: rawEnd === "unfollowed" || (unread && !(inputSchema && bindSchemas)),
      outputSchema: chain.methods.has("outputSchema"),
      setAside: new Set(),
    };
  }

  private verdict(path: string, callback: ts.SignatureDeclaration, chain: SafeActionChain, ctx: ReadonlySet<string>, opaqueInput: boolean): SafeAction["middleware"] {
    const verdicts = chain.middleware.map((m) => (m ? this.middlewareVerdict(m) : "undecided"));
    if (verdicts.includes("denies")) return "denies";
    if (verdicts.includes("undecided") || [...chain.methods].some((m) => !SAFE_ACTION_BUILDERS.has(m))) return "undecided";
    if (verdicts.length === 0) return "passes";
    // No middleware can stop a caller, but one may hand the callback a session the callback tests.
    if (opaqueInput || (ctx.size > 0 && verdicts.includes("reads"))) return "undecided";
    const handed = new Set([...ctx, ...collectDerivedClientNames(callback, new Set(ctx))]);
    return actsOnNames(callback, handed, deniesCallIn(this.gates, path)) ? "undecided" : "passes";
  }

  // "denies": every call of `next` runs only after a check that stops a caller with no session, placed as
  // the purge check places it (runsBefore, readGuards). A read whose effect that placement only assumes
  // (its call-position fallbacks) does not count here. "reads": it reads the session and can stop nobody.
  private middlewareVerdict(m: Located<ts.SignatureDeclaration>, gates = this.gates): "denies" | "undecided" | "passes" | "reads" {
    const fn = m.node;
    const sf = this.sources.get(m.path)!;
    const nexts = nextCallsOf(fn);
    if (nexts === undefined) return "undecided";
    const full = callerChecks(this.sources, sf, m.path, fn, gates, this.aliases);
    const base = checksWithoutClaims(full, this.sources, sf, m.path, fn, gates, this.aliases);
    const { anyCheck, checks } = base ?? full;
    const claims = base && new ClaimsDenials(gates, fn, true);
    if (claims && nexts.every((next) => claims.guards(next, insideOf(next)))) return "denies";
    if (anyCheck && checks.length === 0) return "undecided";
    const dc = deniesCallIn(gates, m.path);
    const credits = (c: CheckSite, next: ts.Node): boolean => {
      const inside = (d: ts.Node) => encloses(next, d) && unconditionalIn(d, next);
      if (!c.reads) return checkGuards(c, next, fn, dc, inside);
      if (!c.session) return false;
      return settledAt(c, fn).some((at) => {
        const known = (envelope: readonly string[]) => (readValues({ ...c, envelope }, at, fn) ?? []).filter((v) => !PROXY_VALUES.has(v));
        return readGuards(c, known, next, fn, dc, inside, mainDenials(c, at, fn, dc));
      });
    };
    if (nexts.every((next) => checks.some((c) => credits(c, next)))) return "denies";
    if (this.gates.throwingCallee(m.path, fn) !== undefined || checks.some((c) => !c.reads) || this.mayStop(m, nexts, new Set())) return "undecided";
    return checks.length > 0 ? "reads" : "passes";
  }

  // Whether anything in the middleware before its last `next`, or anywhere in a function it calls there
  // (no `nexts`), could stop a caller: a throw, a return that leaves `next` uncalled, a denial or
  // guard-shaped call, a call handed the session, a call whose code is outside the scan, or a `next`
  // that runs only on some paths.
  private mayStop({ path, node: fn }: Located<ts.SignatureDeclaration>, nexts: readonly ts.CallExpression[], seen: Set<ts.Node>): boolean {
    const sf = this.sources.get(path)!;
    const dc = deniesCallIn(this.gates, path);
    const inHelper = nexts.length === 0;
    const last = inHelper ? Infinity : Math.max(...nexts.map((n) => n.getEnd()));
    const body = (fn as ts.FunctionLikeDeclaration).body;
    if (!body || !(inHelper || nexts.some((n) => unconditionalIn(n, body)))) return true;
    const session = collectSessionBoundNames(fn, sf);
    let found = false;
    const visit = (n: ts.Node) => {
      if (found || n.getStart(sf) >= last) return;
      if (ts.isThrowStatement(n)) found = true;
      else if (ts.isReturnStatement(n)) found = !inHelper && enclosingFunction(n, fn) === undefined && !nexts.some((c) => encloses(n, c));
      else if (ts.isNewExpression(n)) found = !HARMLESS_NEW.test(n.expression.getText(sf));
      else if (ts.isCallExpression(n) && !nexts.includes(n)) {
        const name = calleeName(n);
        const handed = !/^console\./.test(n.expression.getText(sf)) && n.arguments.some((a) => mentionsAny(a, session) !== undefined);
        found = DENIAL_CALL.test(name) || /^return(ValidationErrors|ServerError)$/.test(name) || KNOWN_ASSERTION.test(name) || CHECK_SHAPED.test(name) || dc(n) || handed || this.callMayStop(path, sf, n, seen);
      }
      if (!found) ts.forEachChild(n, visit);
    };
    visit(body);
    return found;
  }

  private callMayStop(path: string, sf: ts.SourceFile, call: ts.CallExpression, seen: Set<ts.Node>): boolean {
    const target = this.calledInTree(path, call);
    if (target === "unread") return true;
    if (target) {
      if (seen.has(target.node)) return false;
      seen.add(target.node);
      return this.mayStop(target, [], seen);
    }
    const c = call.expression;
    if (HARMLESS_BEFORE_NEXT.test(c.getText(sf))) return false;
    if (ts.isIdentifier(c)) {
      const imp = importOf(sf, c.text);
      return !DYNAMIC_API_PATTERN.test(c.text) && !readsSession(sf, call) && !this.isDrizzleOperator(sf, c) && !(imp && ID_GENERATOR.get(imp.spec)?.test(imp.imported));
    }
    if (!ts.isPropertyAccessExpression(c)) return true;
    const name = c.name.text;
    // The handlers are read where they stand.
    if (/^(then|catch|finally)$/.test(name) && call.arguments.every((a) => isFunctionNode(unwrapExpr(a)))) return false;
    // A string, array or date method, on nothing imported: an unread object's own method may be a check.
    if (VALUE_METHOD.test(name) && !importedRoot(sf, c.expression) && (!TAKES_CALLBACK.test(name) || call.arguments.every((a) => !ts.isIdentifier(unwrapExpr(a)) && !ts.isPropertyAccessExpression(unwrapExpr(a))))) return false;
    if (DB_READ_STEP.test(name) && (name === "from" || isDbReceiver(c.expression, new Set()))) return false;
    if (/^(get|getAll|has)$/.test(name) && isRequestStore(c.expression)) return false;
    return !this.isSessionMember(sf, c);
  }

  // Where the values at `reads`, expressions in `fn`, end up.
  private rawEnd(path: string, fn: ts.Node, reads: readonly ts.Node[], frames: Map<ts.Node, Map<ts.Node, RawEnd>>, hop: number): RawEnd {
    if (hop > CLIENT_CHAIN_DEPTH) return "unfollowed";
    const done = frames.get(fn) ?? new Map<ts.Node, RawEnd>();
    frames.set(fn, done);
    const sf = this.sources.get(path)!;
    const txParams = transactionParams(fn);
    const locals = builtinCollectionLocals(sf);
    const again = (more: readonly ts.Node[]) => worseEnd(more.map(end));
    const named = (name: ts.BindingName, scope: ts.Node = fn) => again([...allBoundNames(name)].flatMap((n) => identifierReads(scope, n)));
    const end = (read: ts.Node): RawEnd => {
      const known = done.get(read);
      if (known) return known;
      done.set(read, "elsewhere");
      const out = follow(read);
      done.set(read, out);
      return out;
    };
    // The function `f` hands its value back to the call it is written in.
    const returned = (f: ts.Node): RawEnd => {
      if (f === fn) return "elsewhere";
      const up = skipParensUp(f);
      return ts.isCallExpression(up.parent) && up.parent.arguments.includes(up as ts.Expression) ? end(up.parent) : "unfollowed";
    };
    const isWrite = (call: ts.CallExpression) => chainOfCalls(call).some((c) => writeCall(c, sf, txParams, locals));
    // Whether the name `x` starts from has its built-in meaning here, or the one it was imported with.
    const unbound = (x: ts.Expression): boolean => {
      let root = x;
      while (ts.isPropertyAccessExpression(root)) root = root.expression;
      return ts.isIdentifier(root) && bindingOf(root) === undefined;
    };
    const isGlobal = (x: ts.Expression): boolean => unbound(x) && importOf(sf, rootIdentifier(x)!) === undefined;
    const carries = (x: ts.Expression): boolean => CARRIES_VALUE.test(x.getText(sf)) && isGlobal(x);
    // A variable the callback declares itself is followed through its reads; any other may be read anywhere.
    const localReads = (id: ts.Expression): RawEnd | undefined => {
      const d = ts.isIdentifier(id) ? bindingOf(id) : undefined;
      return d !== undefined && d !== "parameter" && ts.isVariableDeclaration(d) && encloses(fn, d) ? again(identifierReads(fn, (id as ts.Identifier).text)) : undefined;
    };
    // The value is stored in a member of `object`, or picks that member. Only an object made here and held by
    // one constant has no other name to be read by.
    const storedIn = (object: ts.Expression): RawEnd => {
      const o = unwrapExpr(object);
      if (ts.isObjectLiteralExpression(o)) return "elsewhere";
      let root = o;
      while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) root = unwrapExpr(root.expression);
      const d = ts.isIdentifier(o) ? bindingOf(o) : undefined;
      const init = d !== undefined && d !== "parameter" && ts.isVariableDeclaration(d) && isConst(d) && d.initializer ? unwrapExpr(d.initializer) : undefined;
      const fresh = init !== undefined && (ts.isObjectLiteralExpression(init) || ts.isArrayLiteralExpression(init) || ts.isNewExpression(init));
      return worseEnd([localReads(root) ?? "unfollowed", fresh ? "elsewhere" : "unfollowed"]);
    };
    const assignedTo = (left: ts.Expression): RawEnd => {
      const to = unwrapExpr(left);
      return ts.isPropertyAccessExpression(to) || ts.isElementAccessExpression(to) ? storedIn(to.expression) : (localReads(to) ?? "unfollowed");
    };
    // The value is the key of `access`: it picks a column of an object that is written, or the model or
    // method of a call. Undefined where the member is only read, so what is read carries the value on.
    const pickedMember = (access: ts.ElementAccessExpression): RawEnd | undefined => {
      let x: ts.Node = access;
      while (isCast(x.parent) || ((ts.isPropertyAccessExpression(x.parent) || ts.isElementAccessExpression(x.parent)) && x.parent.expression === x)) x = x.parent;
      const p = x.parent;
      if (ts.isCallExpression(p) && p.expression === x) return isWrite(p) ? "write" : "unfollowed";
      const changed = (isAssignment(p) && p.left === x) || ts.isDeleteExpression(p) || ts.isPostfixUnaryExpression(p) || (ts.isPrefixUnaryExpression(p) && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken));
      return changed ? assignedTo(x as ts.Expression) : undefined;
    };
    const argument = (call: ts.CallExpression, arg: ts.Node): RawEnd => {
      const text = call.expression.getText(sf);
      if (isWrite(call)) return "write";
      if ((/^console\./.test(text) && isGlobal(call.expression)) || (REDIRECT_CALL.test(text) && unbound(call.expression) && importOf(sf, text)?.spec.startsWith("next/") === true)) return "elsewhere";
      if (carries(call.expression) || this.isDrizzleOperator(sf, call.expression)) {
        return worseEnd([end(call), ...(text === "Object.assign" && arg !== call.arguments[0] ? [storedIn(call.arguments[0]!)] : [])]);
      }
      // The result was not read here, so a write that takes it is not known to take the value.
      const result = (): RawEnd => (end(call) === "elsewhere" ? "elsewhere" : "unfollowed");
      if (ts.isPropertyAccessExpression(call.expression) && isDbReceiver(call.expression.expression, txParams)) return chainOfCalls(call).every((c) => DB_READ_STEP.test(calleeName(c))) ? result() : "unfollowed";
      const target = this.calledInTree(path, call);
      if (!target || target === "unread" || call.arguments.some((a) => ts.isSpreadElement(a)) || !callsDeclaration(call, target.node) || readsArguments(target.node)) return "unfollowed";
      const param = target.node.parameters[call.arguments.indexOf(arg as ts.Expression)];
      if (!param) return result();
      if (param.dotDotDotToken) return "unfollowed";
      return worseEnd([this.rawEnd(target.path, target.node, [...allBoundNames(param.name)].flatMap((n) => identifierReads(target.node, n)), frames, hop + 1), result()]);
    };
    const follow = (read: ts.Node): RawEnd => {
      for (let u = read, p = u.parent; ; u = p, p = u.parent) {
        if (isCast(p) || ts.isAwaitExpression(p) || ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p) || ts.isTypeOfExpression(p) || ts.isTemplateSpan(p) || ts.isTemplateExpression(p)) continue;
        if (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isSpreadAssignment(p) || ts.isComputedPropertyName(p) || ts.isObjectLiteralExpression(p) || ts.isArrayLiteralExpression(p) || ts.isSpreadElement(p)) continue;
        if (ts.isElementAccessExpression(p) && p.argumentExpression === u) {
          const picked = pickedMember(p);
          if (picked) return picked;
          continue;
        }
        if (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) continue;
        if (ts.isTaggedTemplateExpression(p)) return ts.isPropertyAccessExpression(p.tag) && DB_WRITE_VERB.test(p.tag.name.text) && isDbReceiver(p.tag.expression, txParams) ? "write" : worseEnd([end(p), "unfollowed"]);
        if (ts.isBinaryExpression(p)) {
          if (!isAssignment(p)) continue;
          if (p.left === u) return "elsewhere";
          return worseEnd([assignedTo(p.left), end(p)]);
        }
        if (ts.isConditionalExpression(p)) {
          if (p.condition === u) return "elsewhere";
          continue;
        }
        if (ts.isVariableDeclaration(p) || ts.isBindingElement(p) || ts.isParameter(p)) return named(p.name);
        if (ts.isForOfStatement(p) || ts.isForInStatement(p)) return ts.isVariableDeclarationList(p.initializer) ? worseEnd(p.initializer.declarations.map((d) => named(d.name))) : "unfollowed";
        if (ts.isNewExpression(p)) {
          if (!(CARRIES_VALUE_NEW.test(p.expression.getText(sf)) && isGlobal(p.expression))) return "unfollowed";
          continue;
        }
        if (ts.isCallExpression(p)) {
          if (p.expression !== u) return argument(p, u);
          // A built-in method of the value: a callback written in place is handed the value's parts. One given
          // by name, or a method of another name, was not read.
          const callee = p.expression;
          if (!ts.isPropertyAccessExpression(callee)) return "unfollowed";
          const name = callee.name.text;
          if (DB_READ_STEP.test(name) && isDbReceiver(callee.expression, txParams)) return end(p);
          if (VALUE_METHOD.test(name) && !TAKES_CALLBACK.test(name)) return end(p);
          if (!VALUE_METHOD.test(name) && !DATA_METHOD.test(name)) return "unfollowed";
          const given = p.arguments.map(unwrapExpr);
          if (given.some((a) => (isFunctionNode(a) ? readsArguments(a) : !ts.isStringLiteralLike(a) && !ts.isNumericLiteral(a) && !ts.isObjectLiteralExpression(a) && !ts.isArrayLiteralExpression(a) && a.kind !== ts.SyntaxKind.RegularExpressionLiteral && !carries(a)))) return "unfollowed";
          return worseEnd([end(p), ...given.flatMap((f) => (isFunctionNode(f) ? f.parameters.map((x) => named(x.name, f)) : []))]);
        }
        if (ts.isReturnStatement(p)) return returned(enclosingFunction(p, fn) ?? fn);
        if (ts.isArrowFunction(p)) return returned(p);
        return isTestOrDrop(p) ? "elsewhere" : "unfollowed";
      }
    };
    return again(reads);
  }

  private isDrizzleOperator(sf: ts.SourceFile, id: ts.Expression): boolean {
    return ts.isIdentifier(id) && DRIZZLE_OPERATOR.test(id.text) && importOf(sf, id.text)?.spec.startsWith("drizzle-orm") === true;
  }

  // `supabase.auth.getUser()`, or a session reader of a namespace import (`clerk.auth()`): a method of that
  // name on any other object is not known to be the session read.
  private isSessionMember(sf: ts.SourceFile, c: ts.PropertyAccessExpression): boolean {
    if (!SESSION_READER.test(c.name.text)) return false;
    if (ts.isPropertyAccessExpression(c.expression)) return c.expression.name.text === "auth" && /^(getUser|getClaims|getSession)$/.test(c.name.text);
    return ts.isIdentifier(c.expression) && importOf(sf, c.expression.text)?.namespace === true;
  }

  // The function in the scanned tree a call runs, "unread" when the tree declares it in a form this does
  // not follow, or undefined when nothing in the tree declares it.
  private calledInTree(path: string, call: ts.CallExpression): Located<ts.SignatureDeclaration> | "unread" | undefined {
    const c = unwrapExpr(call.expression);
    const located = (node: ts.Node) => (ts.isFunctionLike(node) && (node as ts.FunctionLikeDeclaration).body ? { path: node.getSourceFile().fileName, node } : ("unread" as const));
    const declared = ts.isIdentifier(c) || (ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression)) ? this.gates.declarationOf(path, call) : undefined;
    if (declared) return located(declared);
    if (ts.isIdentifier(c)) {
      const ref = this.reference(path, c, 0);
      if (!ref) return undefined;
      const e = ts.isExpression(ref.node) ? unwrapExpr(ref.node) : ref.node;
      const cached = ts.isCallExpression(e) && calleeName(e) === "cache" && e.arguments[0] ? this.functionAt(ref.path, e.arguments[0], 0) : undefined;
      if (cached) return cached;
      if (isFunctionNode(e)) return { path: ref.path, node: e };
      return containsFunction(e) ? "unread" : undefined;
    }
    if (!ts.isPropertyAccessExpression(c)) return undefined;
    const object = this.objectAt(path, c.expression, 0);
    return object && (this.methodOf(object, c.name.text) ?? "unread");
  }

  // The object literal or class whose members `x` has, with `isStatic` for the class itself.
  private objectAt(path: string, x: ts.Expression, hop: number): (Located<ts.ObjectLiteralExpression | ts.ClassLikeDeclaration> & { isStatic: boolean }) | undefined {
    if (hop > CLIENT_CHAIN_DEPTH) return undefined;
    const e = unwrapExpr(x);
    if (ts.isObjectLiteralExpression(e)) return { path, node: e, isStatic: false };
    if (ts.isNewExpression(e)) {
      const of = this.objectAt(path, e.expression, hop + 1);
      return of?.isStatic ? { ...of, isStatic: false } : undefined;
    }
    if (ts.isClassExpression(e)) return { path, node: e, isStatic: true };
    const local = ts.isIdentifier(e) ? bindingOf(e) : undefined;
    if (local === "parameter") return undefined;
    if (local && ts.isVariableDeclaration(local)) return ts.isIdentifier(local.name) && local.initializer && isConst(local) ? this.objectAt(path, local.initializer, hop + 1) : undefined;
    const ref = local ? { path, node: local } : this.reference(path, e, hop);
    if (!ref) return undefined;
    if (ts.isClassDeclaration(ref.node)) return { path: ref.path, node: ref.node, isStatic: true };
    return ts.isExpression(ref.node) ? this.objectAt(ref.path, ref.node, hop + 1) : undefined;
  }

  private methodOf({ path, node, isStatic }: Located<ts.ObjectLiteralExpression | ts.ClassLikeDeclaration> & { isStatic: boolean }, name: string): Located<ts.SignatureDeclaration> | undefined {
    const members: readonly (ts.ObjectLiteralElementLike | ts.ClassElement)[] = ts.isObjectLiteralExpression(node) ? node.properties : node.members;
    // A spread may replace the member.
    if (members.some((m) => ts.isSpreadAssignment(m))) return undefined;
    const m = members.find((x) => x.name !== undefined && staticKey(x.name as ts.PropertyName) === name && ((ts.getCombinedModifierFlags(x as ts.Declaration) & ts.ModifierFlags.Static) !== 0) === isStatic && !(ts.isMethodDeclaration(x) && !x.body));
    if (!m) return undefined;
    if (ts.isMethodDeclaration(m)) return { path, node: m };
    if (ts.isShorthandPropertyAssignment(m)) return this.functionAt(path, m.name, 0);
    return (ts.isPropertyAssignment(m) || ts.isPropertyDeclaration(m)) && m.initializer ? this.functionAt(path, m.initializer, 0) : undefined;
  }

  // The keys of `ctx` whose value the client's middleware takes from the caller's verified session, or from
  // a database row it reads by one. The library merges each middleware's `ctx` into the last, so a key any
  // of them fills from elsewhere is never one of these, and one middleware outside the scan leaves none.
  private verifiedCtx(chain: SafeActionChain): ReadonlySet<string> {
    const verified = new Set<string>();
    const other = new Set<string>();
    if ([...chain.methods].some((m) => !SAFE_ACTION_BUILDERS.has(m))) return other;
    for (const m of chain.middleware) {
      const handed = m && this.handedCtx(m, verified);
      if (!handed) return new Set();
      for (const [key, ok] of handed) (ok ? verified : other).add(key);
      for (const key of other) verified.delete(key);
    }
    return verified;
  }

  // Each key the middleware hands to `next`, and whether its value is verified in every call of it.
  private handedCtx(m: Located<ts.SignatureDeclaration>, before: ReadonlySet<string>): Map<string, boolean> | undefined {
    const nexts = nextCallsOf(m.node);
    if (!nexts || writesMembers(m.node)) return undefined;
    const reads = middlewareCtxReads(m.node);
    if (reads.some((r) => !(memberOf(r.parent) !== undefined || ts.isSpreadAssignment(r.parent) || ts.isShorthandPropertyAssignment(r.parent) || (ts.isPropertyAssignment(r.parent) && staticKey(r.parent.name) === "ctx")))) return undefined;
    const own = new Set(reads);
    const out = new Map<string, boolean>();
    const times = new Map<string, number>();
    for (const next of nexts) {
      if (!next.arguments[0]) continue;
      const options = objectLiteralOf(next.arguments[0]);
      if (!options) return undefined;
      const seen = new Set<string>();
      for (const p of options.properties) {
        const key = p.name && staticKey(p.name as ts.PropertyName);
        if (key === undefined) return undefined;
        if (key !== "ctx") continue;
        const value = ts.isShorthandPropertyAssignment(p) ? p.name : ts.isPropertyAssignment(p) ? unwrapExpr(p.initializer) : undefined;
        if (value && own.has(value)) continue;
        const ctx = value && objectLiteralOf(value);
        if (!ctx) return undefined;
        for (const q of ctx.properties) {
          if (ts.isSpreadAssignment(q) && own.has(unwrapExpr(q.expression))) continue;
          const name = q.name && staticKey(q.name as ts.PropertyName);
          if (name === undefined) return undefined;
          const from = ts.isShorthandPropertyAssignment(q) ? q.name : ts.isPropertyAssignment(q) ? q.initializer : undefined;
          out.set(name, from !== undefined && this.isVerified(m.path, from, own, before, 0) && out.get(name) !== false);
          seen.add(name);
        }
      }
      for (const name of seen) times.set(name, (times.get(name) ?? 0) + 1);
    }
    for (const name of out.keys()) if (times.get(name) !== nexts.length) out.set(name, false);
    return out;
  }

  private isVerified(path: string, x: ts.Expression, ctx: ReadonlySet<ts.Node>, keys: ReadonlySet<string>, hop: number): boolean {
    if (hop > CLIENT_CHAIN_DEPTH) return false;
    const e = strippedValue(x);
    const again = (y: ts.Expression) => this.isVerified(path, y, ctx, keys, hop + 1);
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const member = memberOf(e);
      return ctx.has(unwrapExpr(e.expression)) ? member !== undefined && keys.has(member) : member !== undefined && again(e.expression);
    }
    if (ts.isIdentifier(e)) {
      const d = bindingOf(e);
      return d !== undefined && d !== "parameter" && ts.isVariableDeclaration(d) && isConst(d) && d.initializer !== undefined && !hasDefault(d.name) && again(d.initializer);
    }
    if (ts.isObjectLiteralExpression(e)) {
      return e.properties.length > 0 && e.properties.every((p) => (ts.isShorthandPropertyAssignment(p) ? again(p.name) : ts.isPropertyAssignment(p) ? again(p.initializer) : ts.isSpreadAssignment(p) && again(p.expression)));
    }
    if (!ts.isCallExpression(e)) return false;
    const target = this.calledInTree(path, e);
    if (target) return target !== "unread" && this.returnsVerified(target, hop + 1);
    const sf = this.sources.get(path)!;
    const c = e.expression;
    if (ts.isPropertyAccessExpression(c)) {
      if (isDbReceiver(c.expression, new Set())) return this.rowIsVerified(sf, e, again);
      // Supabase's `auth.getSession()` returns what the cookie says; `auth.getUser()` asks the server.
      if (ts.isPropertyAccessExpression(c.expression)) return c.expression.name.text === "auth" && c.name.text === "getUser";
      if (!this.isSessionMember(sf, c)) return false;
    }
    return readsSession(sf, e) && readerKind(sf, c, readerKindResolver(this.sources, path, this.aliases)) !== "unknown";
  }

  // Whether every value `fn` returns, besides nothing, is verified. Its parameters are not.
  private returnsVerified({ path, node: fn }: Located<ts.SignatureDeclaration>, hop: number): boolean {
    const body = (fn as ts.FunctionLikeDeclaration).body!;
    if (writesMembers(fn)) return false;
    const nothing = (x: ts.Expression) => x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === "undefined") || (ts.isCallExpression(x) && DENIAL_CALL.test(calleeName(x)));
    const values = (ts.isBlock(body) ? returnExpressions(body) : [body as ts.Expression]).filter((x) => !nothing(strippedValue(x)));
    return values.length > 0 && values.every((x) => this.isVerified(path, x, new Set(), new Set(), hop + 1));
  }

  // Whether a database read picks its row by verified values alone: a row looked up by what the caller sent
  // says no more about the caller than the value itself.
  private rowIsVerified(sf: ts.SourceFile, read: ts.CallExpression, verified: (x: ts.Expression) => boolean): boolean {
    let used = 0;
    const safe = (x: ts.Expression): boolean => {
      const e = unwrapExpr(x);
      if (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || /^(true|false|null)$/.test(e.getText(sf))) return true;
      if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => (ts.isPropertyAssignment(p) ? !ts.isComputedPropertyName(p.name) && safe(p.initializer) : ts.isShorthandPropertyAssignment(p) && safe(p.name)));
      if (ts.isArrayLiteralExpression(e)) return e.elements.every(safe);
      if (ts.isCallExpression(e)) return ts.isIdentifier(e.expression) && this.isDrizzleOperator(sf, e.expression) && e.arguments.every(safe);
      if (verified(e)) {
        used++;
        return true;
      }
      // An imported table or column.
      const root = rootIdentifier(e);
      return root !== undefined && importOf(sf, root) !== undefined;
    };
    for (let c: ts.Expression = read; ; ) {
      if (ts.isCallExpression(c)) {
        if (!c.arguments.every(safe)) return false;
        c = c.expression;
      } else if (ts.isPropertyAccessExpression(c) || ts.isParenthesizedExpression(c) || ts.isAwaitExpression(c) || ts.isNonNullExpression(c)) c = c.expression;
      else return ts.isIdentifier(c) && used > 0;
    }
  }
}

// The name an expression reads from, through members, calls and awaits.
function rootOf(x: ts.Expression): string | undefined {
  let e = strippedValue(x);
  while (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e)) e = strippedValue(e.expression);
  return ts.isIdentifier(e) ? e.text : undefined;
}

function importedRoot(sf: ts.SourceFile, x: ts.Expression): boolean {
  const root = rootOf(x);
  const imp = root === undefined ? undefined : importOf(sf, root);
  return imp !== undefined && !ID_GENERATOR.has(imp.spec);
}

// Whether `call` is a data write by the test that makes an action a writing one: a mutation verb on anything
// but a built-in collection or a hash, or a database client's own write verb.
function writeCall(call: ts.CallExpression, sf: ts.SourceFile, txParams: ReadonlySet<string>, locals: Set<string>): boolean {
  const c = call.expression;
  if (!ts.isPropertyAccessExpression(c)) return false;
  if (DB_WRITE_VERB.test(c.name.text)) return isDbReceiver(c.expression, txParams);
  return MUTATION_PATTERN.test(`.${c.name.text}(`) && !isBuiltinCollectionReceiver(c.expression, locals) && !/\bcreate(Hash|Hmac)\(/.test(c.expression.getText(sf));
}

// Every call of the chain `call` is part of: `db.from(…)`, `.update(…)` and `.eq(…)` in one statement.
function chainOfCalls(call: ts.CallExpression): ts.CallExpression[] {
  let top: ts.Node = skipParensUp(call);
  while (ts.isPropertyAccessExpression(top.parent) && top.parent.expression === top && ts.isCallExpression(top.parent.parent) && top.parent.parent.expression === top.parent) top = skipParensUp(top.parent.parent);
  const out: ts.CallExpression[] = [];
  for (let c = top as ts.Expression; ; ) {
    c = strippedValue(c);
    if (ts.isCallExpression(c)) out.push(c);
    else if (!ts.isPropertyAccessExpression(c)) return out;
    c = c.expression;
  }
}

// The value is a condition, or its result is dropped.
const isTestOrDrop = (p: ts.Node): boolean => ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isForStatement(p) || ts.isSwitchStatement(p) || ts.isCaseClause(p) || ts.isExpressionStatement(p) || ts.isVoidExpression(p) || ts.isDeleteExpression(p);

const readsArguments = (fn: ts.Node): boolean => !ts.isArrowFunction(fn) && identifierReads(fn, "arguments").length > 0;

// Whether the name `call` uses is bound, where it stands, to the declaration it was resolved to by name.
function callsDeclaration(call: ts.CallExpression, declaration: ts.Node): boolean {
  const c = unwrapExpr(call.expression);
  const b = ts.isIdentifier(c) ? bindingOf(c) : undefined;
  if (b === undefined || b === declaration) return true;
  return b !== "parameter" && ts.isVariableDeclaration(b) && isConst(b) && b.getSourceFile() === declaration.getSourceFile() && encloses(b, declaration);
}

const hasDefault = (name: ts.BindingName): boolean => !ts.isIdentifier(name) && name.elements.some((el) => ts.isBindingElement(el) && (el.initializer !== undefined || hasDefault(el.name)));

function containsFunction(n: ts.Node): boolean {
  return ts.isFunctionLike(n) || ts.forEachChild(n, containsFunction) === true;
}

// An object literal, written in place or bound to a constant.
function objectLiteralOf(x: ts.Expression): ts.ObjectLiteralExpression | undefined {
  const e = unwrapExpr(x);
  if (ts.isObjectLiteralExpression(e)) return e;
  const d = ts.isIdentifier(e) ? bindingOf(e) : undefined;
  if (d === undefined || d === "parameter" || !ts.isVariableDeclaration(d) || !ts.isIdentifier(d.name) || !d.initializer || !isConst(d)) return undefined;
  const init = unwrapExpr(d.initializer);
  return ts.isObjectLiteralExpression(init) ? init : undefined;
}

// `cookies()` or `headers()`, or a constant bound to one.
function isRequestStore(x: ts.Expression): boolean {
  const e = strippedValue(x);
  if (ts.isCallExpression(e)) return ts.isIdentifier(e.expression) && /^(headers|cookies)$/.test(e.expression.text);
  const d = ts.isIdentifier(e) ? bindingOf(e) : undefined;
  return d !== undefined && d !== "parameter" && ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && isConst(d) && d.initializer !== undefined && ts.isCallExpression(strippedValue(d.initializer)) && isRequestStore(d.initializer);
}

// The calls of the middleware's `next`, or undefined when there is none or `next` goes anywhere else.
function nextCallsOf(fn: ts.SignatureDeclaration): ts.CallExpression[] | undefined {
  const param = fn.parameters[0]?.name;
  if (!param) return undefined;
  const calls: ts.CallExpression[] = [];
  const take = (callee: ts.Node): boolean => {
    if (!ts.isCallExpression(callee.parent) || callee.parent.expression !== callee) return false;
    calls.push(callee.parent);
    return true;
  };
  if (ts.isIdentifier(param)) {
    for (const read of identifierReads(fn, param.text)) {
      const p = read.parent;
      if (!ts.isPropertyAccessExpression(p) || p.expression !== read || (p.name.text === "next" && !take(p))) return undefined;
    }
  } else {
    const el = ts.isObjectBindingPattern(param) ? param.elements.find((x) => !x.dotDotDotToken && (x.propertyName ?? x.name).getText() === "next") : undefined;
    if (!el || !ts.isIdentifier(el.name)) return undefined;
    for (const read of identifierReads(fn, el.name.text)) if (!take(read)) return undefined;
  }
  return calls.length > 0 ? calls : undefined;
}

// Whether `fn` tests one of `names` in a condition or hands it to a call that can deny.
function actsOnNames(fn: ts.Node, names: ReadonlySet<string>, dc: DeniesCall): boolean {
  if (names.size === 0) return false;
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isIdentifier(n) && names.has(n.text)) found = inCondition(n);
    else if (ts.isCallExpression(n) && (CHECK_SHAPED.test(calleeName(n)) || KNOWN_ASSERTION.test(calleeName(n)) || dc(n))) found = n.arguments.some((a) => mentionsAny(a, names) !== undefined);
    if (!found) ts.forEachChild(n, visit);
  };
  visit(fn);
  return found;
}

// A function that is itself an endpoint and also a callback is judged once, as the endpoint no
// middleware protects.
function nextServerActions(path: string, sf: ts.SourceFile, safeActions: SafeActionReader): ServerAction[] {
  const plain = collectServerActions(sf);
  const nodes = new Set(plain.map((a) => a.node));
  return [...plain, ...safeActions.actionsIn(path, sf).filter((a) => !nodes.has(a.node))];
}

const clientRootNames = (action: ServerAction): Set<string> => (action.safeAction ? new Set(action.safeAction.clientNames) : collectParamRootNames(action.node));

function safeActionClause({ safeAction }: ServerAction): string {
  if (!safeAction) return "";
  const n = safeAction.middlewareCount;
  const chain = n === 0 ? "its client adds no middleware" : `none of the ${n} middleware function${n === 1 ? "" : "s"} on its client can stop a caller`;
  return ` It is built with next-safe-action, and ${chain}. (GitLab #2361.)`;
}

// Which values from `ctx` the callback compares with a client value: those the middleware took from the
// caller's session, and those from anywhere else.
function ctxComparisons(fn: ts.Node, safe: SafeAction, clientNames: ReadonlySet<string>): { verified: boolean; unverified: boolean } {
  const out = { verified: false, unverified: false };
  if (safe.ctxNames.size === 0) return out;
  const names = new Map(safe.ctxNames);
  const rootOf = (x: ts.Expression): { root: string | undefined; first: string | undefined } => {
    let first: string | undefined;
    let e = strippedValue(x);
    while (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      first = memberOf(e) ?? UNTRACED;
      e = strippedValue(e.expression);
    }
    return { root: ts.isIdentifier(e) ? e.text : undefined, first };
  };
  const keyOf = (x: ts.Expression): string | undefined => {
    const { root, first } = rootOf(x);
    const key = root === undefined ? undefined : names.get(root);
    return key === WHOLE_CTX ? (first ?? WHOLE_CTX) : key;
  };
  const isVerifiedKey = (key: string | undefined) => key !== undefined && safe.verifiedCtx.has(key);
  // Whether an argument of `call`'s chain takes a value from `ctx` that came from elsewhere than the session.
  const picksByUnverified = (call: ts.CallExpression): boolean => {
    let bad = false;
    const visit = (n: ts.Node) => {
      if (bad) return;
      if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n) || ts.isIdentifier(n)) {
        const key = keyOf(n);
        if (key !== undefined) {
          bad = !isVerifiedKey(key);
          return;
        }
      }
      if (ts.isPropertyAccessExpression(n)) visit(n.expression);
      else if (ts.isPropertyAssignment(n)) visit(n.initializer);
      else ts.forEachChild(n, visit);
    };
    for (let c: ts.Expression = call; ts.isCallExpression(c) || ts.isPropertyAccessExpression(c) || ts.isAwaitExpression(c) || ts.isParenthesizedExpression(c); c = c.expression) if (ts.isCallExpression(c)) c.arguments.forEach(visit);
    return bad;
  };
  const written = new Set<string>();
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = strippedValue(n.initializer);
      const key = keyOf(init);
      if (key !== undefined) bindCtxKeys(n.name, key, names);
      else if (mentionsAny(init, new Set(names.keys())) !== undefined && !(ts.isCallExpression(init) && callChainNames(init).includes("from") && !picksByUnverified(init))) bindCtxKeys(n.name, UNTRACED, names);
    } else if (isAssignment(n)) {
      const { root } = rootOf(n.left);
      if (root !== undefined) written.add(root);
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  for (const name of written) if (names.has(name)) names.set(name, UNTRACED);
  const compare = (n: ts.Node) => {
    if (ts.isBinaryExpression(n) && (EQUALITY.has(n.operatorToken.kind) || INEQUALITY.has(n.operatorToken.kind))) {
      for (const [from, to] of [[n.left, n.right], [n.right, n.left]] as const) {
        const key = keyOf(from);
        const client = rootOf(to).root;
        if (key !== undefined && client !== undefined && clientNames.has(client)) out[isVerifiedKey(key) ? "verified" : "unverified"] = true;
      }
    }
    ts.forEachChild(n, compare);
  };
  compare(fn);
  return out;
}

// Whether the owner-id check is done with this site. A comparison with the caller's session, a fetched row,
// or a `ctx` value the middleware took from either clears it. A comparison with any other `ctx` value
// proves nothing (the caller may control both sides) and disproves nothing, so the site goes to the scope
// row, as does one whose id the middleware may authorize. One that only denies on a cookie's session
// (GitLab #2355) authorizes no id either.
function safeActionOwnsSite(action: ServerAction, safe: SafeAction, sessionNames: ReadonlySet<string>, clientNames: Set<string>): boolean {
  const compared = ctxComparisons(action.node, safe, clientNames);
  if (!safe.opaqueInput && !compared.unverified) {
    if (compared.verified || hasOwnershipComparison(action.node, new Set([...sessionNames, ...collectDbBoundNames(action.node)]), clientNames)) return true;
    if (!safe.middlewareReadsInput && (safe.middleware === "passes" || ((safe.middleware === "denies" || safe.deniesOnCookieSession) && sessionNames.size > 0))) return false;
  }
  safe.setAside.add(safe.opaqueInput ? "input" : "owner-id");
  return true;
}

// How many next-safe-action actions each check set aside, and how many did not resolve, with the reason.
function safeActionScopeNote(nextId: NextId, safeActions: SafeActionReader, sources: Map<string, ts.SourceFile>, scope: string): Finding[] {
  const actions = [...sources].flatMap(([path, sf]) => nextServerActions(path, sf, safeActions).flatMap((a) => (a.safeAction ? [a.safeAction] : [])));
  const unresolved = safeActions.unresolved;
  const count = (kind: SafeActionSetAside) => actions.filter((a) => a.setAside.has(kind)).length;
  const authorization = count("authorization");
  const ownerId = count("owner-id");
  const input = count("input");
  const output = count("output");
  const classes = [
    ...(authorization ? [`${authorization} with no deciding caller check in the action itself, whose client has middleware that may stop a caller in a way this pass cannot confirm: it does not resolve to a function in the scanned tree, stops callers on a condition not recognised as a session check, or hands the action a session that nothing in the middleware denies on`] : []),
    ...(ownerId ? [`${ownerId} that pick the row they write by a value the client sent, where the middleware may already have authorized that value, or the action compares it only with a value from the middleware that this pass could not trace to the caller's session; what the middleware checks is not followed to the row`] : []),
    ...(input ? [`${input} that use their argument whole, so client input could not be told from what the middleware supplies or from input a schema accepted, or that hand unchecked client input to code this pass did not follow to a write`] : []),
    ...(output ? [`${output} that return a whole database row through an \`.outputSchema(...)\`, whose effect on the returned columns depends on the schema and the library version`] : []),
    ...(unresolved ? [`${unresolved} exported as \`.action(...)\` or \`.stateAction(...)\` whose client or callback did not resolve in the scanned tree, so no Server Action check examined them`] : []),
  ];
  if (classes.length === 0) return [];
  const total = actions.length + unresolved;
  const setAside = actions.filter((a) => a.setAside.size > 0).length + unresolved;
  return [
    {
      id: `M1-SAFEACTION-SCOPE-${nextId().slice("M9-".length)}`,
      // Each counted action has a check that was not decided for it, so M1 stays partial.
      coverageClass: "core-not-run",
      title: `M1 partially assessed — next-safe-action Server Actions (${setAside} of ${total} set aside by at least one check)`,
      severity: "Info",
      confidence: "N/A",
      category: "Security",
      taxonomy: "M1 — next-safe-action Server Actions — scope",
      location: scope,
      status: "Open",
      evidence: `This scope holds ${total} next-safe-action action(s). These were not judged by at least one Server Action check: ${classes.join("; ")}. (GitLab #2361.)`,
      impact: "Those actions were NOT judged safe: they were not judged. Each is a public POST endpoint. Recorded so the absence of a finding on them reads as 'not assessed', not 'assessed and clean'.",
      fix: "Review by hand each `.action(...)` and `.stateAction(...)` that has no finding: confirm that the client's middleware stops a caller with no session before it calls `next`, and that it, or the action, checks the caller's right to the row being written.",
      value: 1,
      ease: 4,
      safety: 5,
      precisionTier: "high",
    },
  ];
}

function detectServerActionAuthAndValidation(
  sources: Map<string, ts.SourceFile>,
  nextId: NextId,
  subsumedNoAuthActions: ReadonlySet<ts.Node>,
  mutationsFor: (path: string, sf: ts.SourceFile) => ServerMutation[],
  noun: string,
  aliases: PathAlias[],
  bareStops = true,
): Finding[] {
  const findings: Finding[] = [];
  const gates = new GateResolver(sources, aliases);
  for (const [path, sf] of sources) {
    for (const action of mutationsFor(path, sf)) {
      const text = stripLiteralsAndComments(sf, action.node);
      // scope to mutating actions per the brief; #1681 subtracts the built-in-collection `.delete()`
      // GitLab #3685: or hands a function whose own writes are reported to a call by name.
      if (!actionWrites(sources, sf, path, action.node, gates, aliases, bareStops)) continue;

      const safe = action.safeAction;
      const checkedFirst = safe?.middleware === "denies";
      // GitLab #2201, #2281: a check counts only where it has decided before each of the action's
      // writes, on every path, placed as the purge check places it (checkGuards). An AUTH_PATTERN
      // mention that is no call has no position to order, so it keeps the earlier answer: no finding.
      const { verdict, reported, idle, passed } = judgeWrites(sources, sf, path, action.node, gates, aliases, bareStops);
      const unverified = gates.sessionReads.note(path, action.node, AUTH_PATTERN);
      const lateWrite = typeof verdict === "string" ? undefined : verdict;
      const unchecked = lateWrite !== undefined || (reported && !subsumedNoAuthActions.has(action.node));
      if (unchecked && safe?.middleware === "undecided") safe.setAside.add("authorization");
      const reportsAuth = unchecked && !checkedFirst && safe?.middleware !== "undecided";
      if (lateWrite && reportsAuth) {
        const text = writeFindingText(lateWrite, noun, action.name);
        findings.push(
          makeFinding(nextId, {
            title: text.title,
            severity: "High",
            confidence: "Likely",
            category: "Security",
            taxonomy: `M1 — ${noun} missing authorization check`,
            location: loc(path, sf, lateWrite.write.call),
            evidence: text.evidence + passedWriteClause(sf, action.name, passed, lateWrite.reason === "refused") + unverified + safeActionClause(action),
            impact: text.impact,
            fix: "Run the caller check (`await requireUser()`, or the session read and the denial that acts on it) before every write, on every path that reaches it.",
            value: 5,
            ease: 3,
            safety: 4,
          }),
        );
      }

      // The client-supplied-owner-id detector already fired on this no-auth action with a
      // strictly more specific finding (its evidence carries the no-auth fact) — one code
      // defect, one finding (#465).
      if (!lateWrite && reportsAuth) {
        findings.push(
          makeFinding(nextId, {
            title: `${noun} \`${action.name}\` mutates data with no visible auth check`,
            severity: "High",
            confidence: "Likely",
            category: "Security",
            // Routed to the M1 authorization/client-input-trust class (#221), not scored as
            // M9 rendering — a server mutation with no auth check is a broken-function-level-authz
            // finding, the same class as the other three instances #221 catalogs.
            taxonomy: `M1 — ${noun} missing authorization check`,
            location: loc(path, sf, action.node),
            evidence: `\`${action.name}\` is a ${noun} that calls insert/update/upsert/delete/rpc with no session/authority check found in its body, and none in any helper it calls that this pass could resolve to a declaration in the scanned tree (#1263 — a gate reached only through a package import stays invisible here).${idle ? ` It holds a session read (\`${idle.name}\`), but ${verdict === "unfollowed" ? "the functions around its write are used in more ways than this pass follows, so whether it stops a caller before the write is not known" : "no denial on its result was found"} (GitLab #2355).` : ""}${passedWriteClause(sf, action.name, passed, false)}${unverified}${safeActionClause(action)}`,
            impact: `${noun}s are public POST endpoints — invocable directly with a crafted request regardless of which page normally calls them. Anyone can trigger this mutation.`,
            fix: "Verify the caller's session/tenant before the DB call (e.g. `auth.getUser()` + a tenant-scoped `.eq(...)`, or a shared `requireUser()`/`assertPermission()` gate).",
            value: 5,
            ease: 3,
            safety: 4,
          }),
        );
      }

      // GitLab #2361: next-safe-action runs the callback only on input its schemas accepted, so only raw
      // input no schema covers is unvalidated, and only where it reaches a write. The previous result of a
      // `.stateAction` is always raw.
      if (safe && !safe.unvalidatedInput && !safe.unreadInput) continue;
      if (!VALIDATION_PATTERN.test(text) && !gates.gateIn(VALIDATION_PATTERN, path, action.node)) {
        if (safe && !safe.unvalidatedInput) {
          safe.setAside.add("input");
          continue;
        }
        findings.push(
          makeFinding(nextId, {
            title: `${noun} \`${action.name}\` has no input schema validation`,
            severity: "High",
            confidence: "Likely",
            category: "Security",
            taxonomy: `M9 — ${noun} missing input validation`,
            location: loc(path, sf, action.node),
            evidence: `\`${action.name}\` reads its ${safe ? "raw client input, which no schema on its next-safe-action client covers," : "arguments/formData"} straight into a DB mutation with no Zod/valibot (or similar) \`.parse\`/\`.safeParse\` call found in its body, and none in any helper it calls that this pass could resolve to a declaration in the scanned tree (#1263 — a validator reached only through a package import stays invisible here).`,
            impact: "Unvalidated input is type-unsafe and injectable, and any id/tenant field on it is trusted from the client.",
            fix: "Parse the action's input through a schema (Zod/valibot) before using any field in the DB call.",
            value: 4,
            ease: 3,
            safety: 4,
          }),
        );
      }
    }
  }
  return findings;
}

// --- Unsafe / missing cache config [MED] — best-effort ---------------------

function detectUnsafeCacheConfig(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (leadingDirective(sf) !== undefined) continue;
    // page/layout only — these are what the Full Route Cache actually treats
    // as static/ISR candidates, and the fix text (unstable_cache/"use cache")
    // is the real remediation for them. Route Handlers (route.ts) use a
    // different caching surface (route segment config / Cache-Control) and,
    // on the ATC dogfood, were 225 of 230 hits here — almost all admin or
    // mutation endpoints that were never cache candidates (#181).
    if (!isAppRouterPageLayoutPath(path)) continue;
    const text = sf.text;
    if (!(/\.from\(\s*["'`]/.test(text) && /\.select\(/.test(text))) continue;
    if (CACHE_SIGNAL_PATTERN.test(text)) continue;
    // Reading a dynamic API (cookies()/headers()/searchParams/...) makes the
    // route dynamic by construction — "no cache config" is expected there,
    // not a smell. detectAccidentalDynamicRendering already flags the read
    // itself; don't also flag the file for lacking a cache config it can't
    // meaningfully have.
    if (readsDynamicApi(sf)) continue;
    // #231: every real-world hit here was an auth page, a theme cookie, or a token-gated
    // viewer — legitimately per-request, never a static/ISR candidate. Suppress when the page
    // itself checks the caller's session/auth, or sits on a login/reset/invite/callback route.
    if (AUTH_PATTERN.test(text)) continue;
    if (AUTH_OR_TOKEN_ROUTE_SEGMENT.test(path)) continue;

    findings.push(
      makeFinding(nextId, {
        title: `Data-fetching route with no cache configuration`,
        severity: "Medium",
        confidence: "Review",
        category: "Performance",
        taxonomy: "M9 — Unsafe/missing cache config",
        location: path,
        evidence: `${path} queries the DB with no \`unstable_cache\`, \`"use cache"\`, or \`revalidate\` found anywhere in the file — best-effort file-level heuristic, not proof the fetch is uncached (data may be cached upstream).`,
        impact: "Every request may re-run the query, or (the opposite failure) an ad-hoc cache could bleed per-tenant data across users if added without a per-key tag.",
        fix: "Confirm intentionally: either wrap the read in `unstable_cache`/`\"use cache\"` with an explicit tag, or mark the route dynamic on purpose.",
        value: 3,
        ease: 3,
        safety: 4,
      }),
    );
  }
  return findings;
}

// --- Cross-user cache bleed [HIGH] (#1051) ----------------------------------
//
// briefs/audit-modules.md requires M9 to flag BOTH cache failure modes: a missing cache config AND
// a cache configuration that lets one user's rendered content bleed to another. Only the first was
// implemented — and detectUnsafeCacheConfig above treats ANY cache signal as evidence of
// correctness (CACHE_SIGNAL_PATTERN → `continue`) and any auth read as evidence the route is
// per-request. So the bleed case was suppressed by the very directive that causes it and the scan
// reported clean. This check is the other half; the two are complementary, not alternatives.
//
// Three statically adjudicable shapes:
//   (a) `unstable_cache(cb, keyParts, opts)` whose cached work is per-user — it takes a user/tenant
//       identifier, or reads the caller's session inside the cached function — while the cache
//       IDENTITY (key parts + `tags`) carries no per-user component. One global entry: whoever
//       populates it first has their rows served to every other user.
//   (b) a `"use cache"` scope that resolves the caller's identity INSIDE itself. That scope is keyed
//       on its ARGUMENTS, so the identity arriving as a parameter is the CORRECT shape (and is not
//       flagged); an auth read within the cached body is invisible to the key, and bleeds.
//   (c) an auth-gated Route Handler / middleware returning `Cache-Control: public` or `s-maxage`
//       with no `private`/`no-store` — the shared CDN caches an authenticated response.
// Unlike the three Supabase-shaped data-layer checks this one keys on the auth + cache signals
// rather than `.from().select()`, so it runs on any data layer.

// A parameter name that declares the cached result varies per identity (`userId`, `tenantId`, `org`).
const PER_USER_PARAM = /^(user|owner|tenant|account|org|organisation|organization|customer|workspace|member|profile|viewer)(_?id)?$/i;
// Deliberately loose: this runs over the cache KEY, where a match is evidence of CORRECT per-user
// scoping. Matching too readily suppresses a finding, which is the safe direction for precision.
const PER_USER_KEY_TOKEN = /user|owner|tenant|account|org|member|customer|workspace|profile|viewer|session/i;
const CACHE_CONTROL_HEADER = /["'`]cache-control["'`]\s*[:,]\s*["'`]([^"'`]+)["'`]/gi;
const SHARED_CACHE_VALUE = /\b(public|s-maxage)\b/i;
const PRIVATE_CACHE_VALUE = /\b(private|no-store|no-cache)\b/i;
const RESPONSE_BUILDING_FILE = /(^|\/)(route\.[cm]?[jt]sx?|middleware\.[cm]?[jt]sx?)$/;
const PAGES_API_FILE = /(^|\/)pages\/api\//;

// GitLab #1886: a Pages Router response is built in `getServerSideProps` (`res.setHeader`) or a
// `pages/api` handler, so those join the App Router `route.*` and `middleware.*` modules. A page that
// exports no `getServerSideProps` has no response header to set and is not a response-building module.
function isResponseBuildingModule(path: string, sf: ts.SourceFile): boolean {
  if (RESPONSE_BUILDING_FILE.test(path) || PAGES_API_FILE.test(path)) return true;
  return PAGES_DIR_PATTERN.test(path) && exportedFunctionNamed(sf, "getServerSideProps") !== undefined;
}

// A Pages Router handler resolves the caller through next-auth's `getSession`/`getToken`, iron-session
// or `req.session`, none of which AUTH_PATTERN names, and AUTH_PATTERN is shared with checks this
// change leaves alone.
const PAGES_SESSION_READ = /\b(?:unstable_)?get(?:Server)?Session\s*\(|\bgetToken\s*\(|\bgetIronSession\s*\(|\bwithIronSession\b|\b(?:req|request)\.session\b|\bcurrentUser\s*\(/;

function exportedFunctionNamed(sf: ts.SourceFile, name: string): ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression | undefined {
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === name && stmt.body && isModuleExport(stmt, new Set())) return stmt;
    if (!ts.isVariableStatement(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer;
      if (ts.isIdentifier(decl.name) && decl.name.text === name && init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && isModuleExport(decl, new Set())) return init;
    }
  }
  return undefined;
}

function unstableCacheCalls(sf: ts.SourceFile): ts.CallExpression[] {
  const out: ts.CallExpression[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (name === "unstable_cache") out.push(node);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function hasUseCacheDirective(stmts: readonly ts.Statement[]): boolean {
  const first = stmts[0];
  return !!first && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) && first.expression.text === "use cache";
}

// Scopes rendered by the Next `"use cache"` directive — the whole module, or an individual function.
function useCacheScopes(sf: ts.SourceFile): ts.Node[] {
  if (hasUseCacheDirective(sf.statements)) return [sf];
  const out: ts.Node[] = [];
  const visit = (node: ts.Node) => {
    const body =
      ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node) ? node.body : undefined;
    if (body && ts.isBlock(body) && hasUseCacheDirective(body.statements)) out.push(node);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

// The names a `"use cache"` scope can be called by in its own file.
function cachedFunctionNames(scope: ts.Node, sf: ts.SourceFile): string[] {
  const nameOf = (fn: ts.Node): string | undefined => {
    if (ts.isFunctionDeclaration(fn)) return fn.name?.text;
    const decl = fn.parent;
    return decl && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name) ? decl.name.text : undefined;
  };
  if (scope !== sf) return [nameOf(scope)].filter((n): n is string => n !== undefined);
  return sf.statements.flatMap((stmt) => {
    if (ts.isFunctionDeclaration(stmt)) return [nameOf(stmt)];
    if (!ts.isVariableStatement(stmt)) return [];
    return stmt.declarationList.declarations.map((d) => (d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)) ? nameOf(d.initializer) : undefined));
  }).filter((n): n is string => n !== undefined);
}

// Why this cached callback's result differs per user, or undefined if nothing says it does.
function perUserCachedWork(cb: ts.FunctionExpression | ts.ArrowFunction, sf: ts.SourceFile): string | undefined {
  const param = cb.parameters.map((p) => p.name).find((n): n is ts.Identifier => ts.isIdentifier(n) && PER_USER_PARAM.test(n.text));
  if (param) return `takes the per-user argument \`${param.text}\``;
  if (AUTH_PATTERN.test(cb.getText(sf))) return "reads the caller's session inside the cached function";
  return undefined;
}

// GitLab #1884: a raw cookie or bearer token is not a cache dimension. "Include only verified
// dimensions ... Do not use a raw cookie or bearer token as a cache key" (OWASP Next.js CS). The
// PER_USER_KEY_TOKEN test above reads a token as a per-user component, so it cleared exactly this key.
// A key part is raw when it IS a credential read (or a name bound from one, a template or `??`/`+`
// built from one); a call over it (`verifySession(token)`, `hash(token)`) is a derived dimension and
// is not reported. The cookie must be named like a credential, so a `locale` cookie stays a legitimate
// dimension. Same-file bindings only: a credential read in another module is not followed.
const CREDENTIAL_NAME = /session|token|jwt|auth|sid|credential|bearer|access|refresh/i;
const CREDENTIAL_HEADER = /^(authorization|x-api-key|x-auth-token|x-access-token)$/i;
const COOKIE_RECEIVER = /(?:^|await)(?:cookies|cookiestore)$|\.cookies$/i;
const HEADER_RECEIVER = /(?:^|await)headers$|\.headers$/i;

function compactReceiver(recv: ts.Expression): string {
  return recv.getText().replace(/[\s()?!]/g, "");
}

function literalText(node: ts.Node | undefined): string | undefined {
  return node && (ts.isStringLiteralLike(node) || ts.isNoSubstitutionTemplateLiteral(node)) ? node.text : undefined;
}

// What a node reads from the request when it reads a credential, spelled as the source spells it.
// GitLab #1959: printed by the shared redaction step, so only the cookie or header name may print as
// written; any other literal in the read (an extra argument, one in the receiver chain) prints as the
// placeholder.
function credentialRead(node: ts.Node): string | undefined {
  let recv: ts.Expression | undefined;
  let nameNode: ts.Node | undefined;
  let name: string | undefined;
  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "get") {
    recv = node.expression.expression;
    nameNode = node.arguments[0];
    name = literalText(nameNode);
  } else if (ts.isPropertyAccessExpression(node)) {
    recv = node.expression;
    name = node.name.text;
  } else if (ts.isElementAccessExpression(node)) {
    recv = node.expression;
    nameNode = node.argumentExpression;
    name = literalText(nameNode);
  }
  if (!recv || name === undefined) return undefined;
  const key = compactReceiver(recv);
  if ((COOKIE_RECEIVER.test(key) && CREDENTIAL_NAME.test(name)) || (HEADER_RECEIVER.test(key) && CREDENTIAL_HEADER.test(name))) {
    return redactedSourceText(node, node.getSourceFile(), 200, new Set(nameNode ? [nameNode] : []));
  }
  return undefined;
}

function isRawCredential(expr: ts.Expression, bound: ReadonlyMap<string, string>): string | undefined {
  if (ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isAwaitExpression(expr)) return isRawCredential(expr.expression, bound);
  const read = credentialRead(expr);
  if (read) return read;
  if (ts.isIdentifier(expr)) return bound.get(expr.text);
  if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) return isRawCredential(expr.expression, bound);
  if (ts.isBinaryExpression(expr)) {
    const op = expr.operatorToken.kind;
    if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.PlusToken) return isRawCredential(expr.left, bound) ?? isRawCredential(expr.right, bound);
  }
  if (ts.isTemplateExpression(expr)) {
    for (const span of expr.templateSpans) {
      const hit = isRawCredential(span.expression, bound);
      if (hit) return hit;
    }
  }
  return undefined;
}

// Names bound from a raw credential read, as they stand at `at`: `const token = (await cookies()).get("session")?.value`.
// Bindings are resolved the way the language resolves a name, up to the minimum this check needs:
// - scope: module-level bindings reach every function; each enclosing function, outermost first, then
//   replaces them. A parameter of the same name (destructured ones included) shadows the outer binding, and a
//   binding in a sibling function never carries over (255-R1-1).
// - block: a `let`/`const` counts only where its nearest enclosing block (block, case block, for / for-in /
//   for-of statement, catch clause) contains `at`, so a verified `token` in one branch does not decide the
//   other branch and a loop-body `token` does not decide the code after the loop (255-R2-1). A deeper block
//   overrides a shallower one. A `var` belongs to its function, not to its block.
// - position: in the scope that directly holds `at`, only declarations that end before `at` count (a use
//   before its declaration is not a use of it). An enclosing function is not read by position: a closure can
//   run after a later `const` of its outer function is initialised.
// A name that is declared and is not a credential read is shadowed. A binding pattern shadows every name it
// introduces. A destructured declaration whose initializer IS a credential read (`const { value: sid } =
// (await cookies()).get("sid")`) binds every name it introduces as raw: the value is the credential itself.
// Limits, stated: no general scope analysis. A hoisted function declaration or class that reuses a credential
// name is not treated as a shadow, a reassignment (`token = ...`) is not followed, and a parameter handed a
// credential by a caller is not followed (same-file bindings only).
function rawCredentialBindingsAt(at: ts.Node, sf: ts.SourceFile): Map<string, string> {
  const enclosing: ts.Node[] = [];
  for (let cur: ts.Node | undefined = at.parent; cur; cur = cur.parent) if (ts.isFunctionLike(cur)) enclosing.push(cur);
  const scopes = [sf, ...enclosing.reverse()];
  const atStart = at.getStart(sf);
  const atEnd = at.getEnd();
  let bound = new Map<string, string>();
  for (const [index, scope] of scopes.entries()) {
    const innermost = index === scopes.length - 1;
    bound = new Map(bound);
    if (scope !== sf) for (const p of (scope as ts.SignatureDeclarationBase).parameters ?? []) bindingPatternNames(p.name).forEach((n) => bound.delete(n));
    const visible: { decl: ts.VariableDeclaration; depth: number }[] = [];
    const visit = (node: ts.Node) => {
      if (node !== scope && ts.isFunctionLike(node)) return;
      if (ts.isVariableDeclaration(node)) {
        const holder = bindingBlock(node, scope);
        const contains = holder.getStart(sf) <= atStart && atEnd <= holder.getEnd();
        if (contains && (!innermost || node.getEnd() <= atStart)) visible.push({ decl: node, depth: nodeDepth(holder) });
      }
      ts.forEachChild(node, visit);
    };
    visit(scope);
    // Shallower blocks first so a deeper one overrides; source order within a block.
    visible.sort((a, b) => a.depth - b.depth || a.decl.pos - b.decl.pos);
    for (const { decl } of visible) {
      const hit = decl.initializer ? isRawCredential(decl.initializer, bound) : undefined;
      for (const name of bindingPatternNames(decl.name)) {
        if (hit) bound.set(name, hit);
        else bound.delete(name);
      }
    }
  }
  return bound;
}

// The node whose extent a declaration is visible in: its function for a `var`, otherwise the nearest block-like
// ancestor, falling back to the scope root.
function bindingBlock(decl: ts.VariableDeclaration, scope: ts.Node): ts.Node {
  const list = decl.parent;
  if (ts.isVariableDeclarationList(list) && !(list.flags & ts.NodeFlags.BlockScoped)) return scope;
  for (let cur: ts.Node = decl.parent; cur !== scope; cur = cur.parent) {
    if (ts.isBlock(cur) || ts.isCaseBlock(cur) || ts.isForStatement(cur) || ts.isForInStatement(cur) || ts.isForOfStatement(cur) || ts.isCatchClause(cur) || ts.isModuleBlock(cur)) return cur;
  }
  return scope;
}

function nodeDepth(node: ts.Node): number {
  let depth = 0;
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) depth += 1;
  return depth;
}

function bindingPatternNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  return name.elements.flatMap((el) => (ts.isOmittedExpression(el) ? [] : bindingPatternNames(el.name)));
}

function rawCredentialKeyFinding(nextId: NextId, path: string, sf: ts.SourceFile, node: ts.Node, read: string, where: string): Finding {
  return makeFinding(nextId, {
    title: `Raw session credential used as a cache key`,
    severity: "Medium",
    confidence: "Review",
    category: "Security",
    taxonomy: "M9 — Cross-user cache bleed",
    location: loc(path, sf, node),
    evidence: `${where} takes \`${read}\`, a raw cookie or bearer credential, as a cache key part. The key then holds a live credential, and every rotation of the credential orphans the entry instead of invalidating it.`,
    impact: "A session or bearer token written into a cache key is stored and replayed wherever the cache's keys go (the Data Cache, cache-handler storage, logs of cache activity), widening where the credential lives. The per-user separation it appears to give is also not an authorization decision: an entry keyed on a token outlives a permission change.",
    fix: "Key the cache on verified dimensions only: resolve the session first and use the user id, tenant id and a permission version (`[\"orders\", userId, String(session.permissionVersion)]`), never the cookie or Authorization value itself.",
    value: 4,
    ease: 4,
    safety: 5,
  });
}

function detectCrossUserCacheBleed(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  const opaque: string[] = [];

  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    for (const call of unstableCacheCalls(sf)) {
      const credentials = rawCredentialBindingsAt(call, sf);
      const keyParts = call.arguments[1];
      for (const part of keyParts && ts.isArrayLiteralExpression(keyParts) ? keyParts.elements : []) {
        const read = isRawCredential(part, credentials);
        if (read) {
          findings.push(rawCredentialKeyFinding(nextId, path, sf, part, read, "This `unstable_cache(...)` key"));
          break;
        }
      }
      const cb = call.arguments[0];
      if (!cb || !(ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
        if (cb) opaque.push(loc(path, sf, call));
        continue;
      }
      const why = perUserCachedWork(cb, sf);
      if (!why) continue;
      const identity = call.arguments
        .slice(1)
        .map((a) => a.getText(sf))
        .join(" ");
      if (PER_USER_KEY_TOKEN.test(identity)) continue;
      // GitLab #1959: the key and tags print through the shared redaction step. Only the key array's own
      // string elements are names ("orders" prints); every other literal, tags included, is the placeholder.
      const shownIdentity = call.arguments
        .slice(1)
        .map((a) => redactedSourceText(a, sf, 200, ts.isArrayLiteralExpression(a) ? ownLiterals(...a.elements) : new Set()))
        .join(" ");

      findings.push(
        makeFinding(nextId, {
          title: `Per-user data cached under a shared cache key`,
          severity: "High",
          confidence: "Review",
          category: "Security",
          taxonomy: "M9 — Cross-user cache bleed",
          location: loc(path, sf, call),
          evidence: `This \`unstable_cache(...)\` ${why}, but its cache key/tags (${shownIdentity || "none supplied"}) contain no per-user component — every caller reads and writes the same entry.`,
          impact: "One user's rows are served to every other user from the Data Cache: whoever populates the entry first defines what everyone sees, for the whole revalidate window. Cross-user data disclosure, not a stale-content bug.",
          fix: "Put the identity in the cache key AND the tags — `unstable_cache(fn, [\"orders\", userId], { tags: [`orders-${userId}`] })` — or don't cache a per-user read at all.",
          value: 5,
          ease: 4,
          safety: 4,
        }),
      );
    }

    for (const scope of useCacheScopes(sf)) {
      if (!AUTH_PATTERN.test(scope.getText(sf))) continue;
      findings.push(
        makeFinding(nextId, {
          title: `\`"use cache"\` scope reads the caller's session`,
          severity: "High",
          confidence: "Review",
          category: "Security",
          taxonomy: "M9 — Cross-user cache bleed",
          location: loc(path, sf, scope),
          evidence: `This \`"use cache"\` scope resolves the caller's identity inside the cached function. A cached scope is keyed on its ARGUMENTS, so an identity read within it is invisible to the key — one entry is shared across users.`,
          impact: "The first caller's authenticated result is cached and replayed to every other user for the cache lifetime — cross-user data disclosure.",
          fix: "Resolve the session OUTSIDE the cached scope and pass the identity in as an argument (so it becomes part of the key), or drop `\"use cache\"` from this function.",
          value: 5,
          ease: 4,
          safety: 4,
        }),
      );
    }

    // A `"use cache"` function is keyed on its ARGUMENTS, so a raw credential passed to it is the key.
    const cachedNames = new Set(useCacheScopes(sf).flatMap((scope) => cachedFunctionNames(scope, sf)));
    if (cachedNames.size > 0) {
      const visitCalls = (node: ts.Node) => {
        if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && cachedNames.has(node.expression.text)) {
          const credentials = rawCredentialBindingsAt(node, sf);
          for (const arg of node.arguments) {
            const read = isRawCredential(arg, credentials);
            if (!read) continue;
            findings.push(rawCredentialKeyFinding(nextId, path, sf, arg, read, `This call to the \`"use cache"\` function \`${node.expression.text}\``));
            break;
          }
        }
        ts.forEachChild(node, visitCalls);
      };
      visitCalls(sf);
    }

    if (!isResponseBuildingModule(path, sf)) continue;
    const pagesRouter = PAGES_DIR_PATTERN.test(path) || PAGES_API_FILE.test(path);
    const resolvesCaller = AUTH_PATTERN.test(sf.text) || readsDynamicApi(sf) || (pagesRouter && PAGES_SESSION_READ.test(stripLiteralsAndComments(sf, sf)));
    if (!resolvesCaller) continue;
    for (const m of sf.text.matchAll(CACHE_CONTROL_HEADER)) {
      const value = m[1] ?? "";
      if (!SHARED_CACHE_VALUE.test(value) || PRIVATE_CACHE_VALUE.test(value)) continue;
      findings.push(
        makeFinding(nextId, {
          title: `Authenticated response sent with a shared \`Cache-Control\``,
          severity: "High",
          confidence: "Review",
          category: "Security",
          taxonomy: "M9 — Cross-user cache bleed",
          location: path,
          evidence: `${path} resolves the caller's session (or reads cookies/headers) and returns \`Cache-Control: ${value}\` — a shared-cache directive with no \`private\`/\`no-store\`.`,
          impact: "The CDN and any intermediary caches store one user's authenticated response and serve it to the next requester of the same URL — the textbook cross-user cache bleed.",
          fix: "Send `Cache-Control: private, no-store` (or `no-cache`) on any authenticated response; keep `public`/`s-maxage` for genuinely anonymous ones.",
          value: 5,
          ease: 5,
          safety: 5,
        }),
      );
    }
  }

  // The one shape this check cannot adjudicate: `unstable_cache(importedFn, …)`, where the cached
  // work lives in another module and neither its session reads nor its per-user parameters are
  // visible here. Disclosed rather than dropped, so its absence isn't read as "assessed and clean".
  if (opaque.length) {
    findings.push({
      id: nextId(),
      // Emitted only when a cache call could not be decided from its file, so those sites were not assessed (GitLab #3046).
      coverageClass: "core-not-run",
      title: `M9 not assessed — cross-user cache bleed on ${opaque.length} \`unstable_cache\` call(s) with a non-inline callback`,
      severity: "Info",
      confidence: "N/A",
      category: "Security",
      taxonomy: "M9 — Cross-user cache bleed — not assessed",
      location: opaque.join(", "),
      status: "Open",
      evidence: `These \`unstable_cache(...)\` calls pass a callback the file does not define inline, so whether the cached work is per-user is not decidable from this file. ASSUMED-undecidable at file scope; falsifiable by re-running this detector once it resolves imported callbacks across modules.`,
      impact: "These cache sites were NOT assessed for cross-user bleed. Recorded explicitly so the absence reads as 'not assessed here', not 'assessed and clean'.",
      fix: "None — informational. Check by hand that each cached function's key includes the identity its result depends on.",
      value: 1,
      ease: 5,
      safety: 5,
      precisionTier: "high",
    });
  }
  return findings;
}

// --- Data-fetching waterfalls [MED] — best-effort ---------------------------

// All local binding names introduced by a declaration (handles plain
// identifiers and `{ data: x }`-style destructuring) — used to check whether
// a later statement actually depends on this one, not just to display it.
function boundNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  if (ts.isObjectBindingPattern(name)) {
    return name.elements.filter((el): el is ts.BindingElement & { name: ts.Identifier } => ts.isIdentifier(el.name)).map((el) => el.name.text);
  }
  return [];
}

interface AwaitedDbDeclaration {
  displayName: string;
  boundNames: string[];
  node: ts.VariableStatement;
  text: string;
  /** Index in the enclosing block — the statements between two queries carry the dependence. */
  index: number;
}

function findAwaitedDbDeclarations(block: ts.Block, sf: ts.SourceFile): AwaitedDbDeclaration[] {
  const out: AwaitedDbDeclaration[] = [];
  block.statements.forEach((stmt, index) => {
    if (!ts.isVariableStatement(stmt) || stmt.declarationList.declarations.length !== 1) return;
    const decl = stmt.declarationList.declarations[0];
    if (!decl?.initializer || !ts.isAwaitExpression(decl.initializer)) return;
    const call = decl.initializer.expression;
    if (!ts.isCallExpression(call) || !isDbQueryChain(call)) return;
    const names = boundNames(decl.name);
    out.push({ displayName: names[0] ?? redactedSourceText(decl.name, sf, 80), boundNames: names, node: stmt, text: stmt.getText(sf), index });
  });
  return out;
}

// #1344: the dependence between two queries is often laundered through an intermediate binding —
// `const ids = [...new Set(memberships.map(m => m.organizationId))]` sits between the two, and the
// second query filters on `ids`, never on `memberships`. Comparing only the FIRST query's bound
// names against the second statement's text called that pair independent and told the client to
// run in parallel two queries where the second cannot even be built without the first's result
// (MEASURED on inbox-zero apps/web/utils/organizations/ownership.ts:43, 2026-07-27). So the taint
// propagates forward through every intervening statement that reads it — the same one-hop-alias
// reasoning collectRawRowNames already applies to row leaks, generalised to any number of hops.
function mentionsIdentifier(text: string, name: string): boolean {
  // Whole-identifier match: propagating taint on a bare substring lets a short binding like `t`
  // mark every later statement as dependent and silence the whole class.
  return new RegExp(`(?<![A-Za-z0-9_$])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9_$])`).test(text);
}

// #1292: a guard on the FIRST result that can leave the function before the second query runs —
// `if (!company) return null`, `if (error) throw new Error(…)`, `if (!row) notFound()` — is a
// dependency even though no value flows. `Promise.all` hoists the second query above the guard, so
// it executes on inputs the sequential code never reaches: on carbon one such pair issues a
// compensating DELETE on the failure path. MEASURED on the pinned carbon clone 2026-07-28 (see the
// PR): 40 waterfall rows before, and the guarded shape is the largest remaining sub-class.
//
// What a guard DOES to control flow decides whether the pair is sequential, and there are two
// answers, not one (#1438/#1441):
//
//   DIVERTS — a `return`, or a `break`/`continue` bound to a loop OUTSIDE this statement: the
//     second query never runs on that path. A real dependency.
//   ABORTS  — a `throw` only (including Remix's `throw redirect(…)`): the request ends. Nothing
//     downstream observes the second query's result, so hoisting a READ above it costs one wasted
//     round-trip on the failure path and changes no behaviour. Not a dependency, provided BOTH
//     queries are reads — see mutatingChain.
//
// #1438: the old test counted ANY `Break`/`Continue` node. One belonging to a `switch` or an inner
// loop INSIDE the intervening statement does not leave the function and does not skip the second
// query, so it suppressed a genuinely parallelisable pair. A labelled `break outer` is only local
// when `outer:` is itself declared inside this statement.
type GuardEffect = "none" | "aborts" | "diverts";

function guardEffect(stmt: ts.Statement): GuardEffect {
  let diverts = false;
  let aborts = false;
  const visit = (node: ts.Node, loopDepth: number, labels: ReadonlySet<string>) => {
    if (diverts) return;
    if (ts.isReturnStatement(node)) diverts = true;
    else if (ts.isThrowStatement(node)) aborts = true;
    else if (ts.isBreakStatement(node) || ts.isContinueStatement(node)) {
      const label = node.label?.text;
      if (label === undefined ? loopDepth === 0 : !labels.has(label)) diverts = true;
    }
    // A nested function's own `return` returns from THAT function, not from this one.
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) return;
    const opensLoop =
      ts.isSwitchStatement(node) || ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node) || ts.isWhileStatement(node) || ts.isDoStatement(node);
    const nextLabels = ts.isLabeledStatement(node) ? new Set([...labels, node.label.text]) : labels;
    ts.forEachChild(node, (c) => visit(c, loopDepth + (opensLoop ? 1 : 0), nextLabels));
  };
  visit(stmt, 0, new Set());
  return diverts ? "diverts" : aborts ? "aborts" : "none";
}

// #1461: #1292's exit test is SYNTACTIC — it reads a `return`/`throw`/`break` written in the
// intervening statement itself, so an exit that happens INSIDE a called guard is invisible. On
// carbon's pin, `await requireUnlocked({ isLocked: isMaintenanceDispatchLocked(dispatchForLock.data
// ?.status), … })` reads the first result and does stop the function, but its `throw redirect(…)`
// lives one hop out. Resolving the callee and re-testing (the #1263 move) classifies it the SAME
// WAY the identical exit written inline would be classified — an abort, not a divert — so it flows
// through #1438's relaxation and #1441's write rule unchanged rather than getting its own carve-out.
// #1441: `isDbQueryChain` accepts `.from("receipt").update({…}).select("id")` — a WRITE. Hoisting
// one of those above an aborting guard is exactly the bug the #1292 suppression exists to prevent
// (MEASURED on the pinned carbon clone 2026-07-28: apps/erp/app/routes/x+/receipt+/$receiptId.post
// .tsx:172 flips a receipt to Pending under a `throw redirect` guard that rejects voided receipts).
// So the abort relaxation applies only when NEITHER query mutates.
function mutatingChain(decl: AwaitedDbDeclaration): boolean {
  return MUTATION_PATTERN.test(decl.text);
}

/** Why a pair is not reported, or undefined when it is independent and fires. */
type PairDependency = "dataflow" | "guard-diverts" | "guard-aborts-over-write";

interface PairVerdict {
  reason: PairDependency | undefined;
  // GitHub #1484 (GitLab #883): an aborting guard was seen and excused ONLY because both statements are reads (GitHub #1441's
  // relaxation) — true even though the pair still fires as independent. Lets the caller disclose
  // the error-PRECEDENCE change the relaxation makes: sequentially the guard's own throw always
  // wins (the second query never runs); under Promise.all a rejection from the second query can
  // surface first, and on a data layer that REJECTS on error (Prisma, a raw driver) rather than
  // returning an error object (Supabase's `.error`), the caller can see a different error.
  abortRelaxedForReads: boolean;
}

function dependsOnPriorQuery(
  block: ts.Block,
  sf: ts.SourceFile,
  cur: AwaitedDbDeclaration,
  next: AwaitedDbDeclaration,
  path: string,
  gates: GateResolver,
): PairVerdict {
  // The direct test keeps its original substring form so this change can only ever SUPPRESS a pair,
  // never make a previously-suppressed one fire; the names reached by propagation are matched as
  // whole identifiers, so a short intermediate binding cannot swallow the class.
  if (cur.boundNames.some((n) => next.text.includes(n))) return { reason: "dataflow", abortRelaxedForReads: false };
  const eitherWrites = mutatingChain(cur) || mutatingChain(next);
  const tainted = new Set(cur.boundNames);
  const reads = (text: string): boolean => [...tainted].some((n) => mentionsIdentifier(text, n));
  let abortedOverWrite = false;
  let abortRelaxedForReads = false;
  for (let i = cur.index + 1; i < next.index; i++) {
    const stmt = block.statements[i];
    if (stmt === undefined || !reads(stmt.getText(sf))) continue;
    // #1461: an exit inside a resolvable callee counts as the same effect the inline form would
    // have. `canDeny` (#1439) already means exactly "this helper can stop its caller" — a `throw`,
    // or a redirect()/notFound() call — so it is reused rather than re-implemented. Deliberately
    // NOT "the callee contains a return": a return leaves only THAT helper and control carries on
    // to the next query. carbon's own sibling guards make the distinction concrete —
    // `requireUnlocked` ends in `throw redirect(…)`, while `requireUnlockedBulk` RETURNS an error
    // object and its callers write `if (lockedError) return lockedError;`, which guardEffect
    // already sees inline.
    const effect = guardEffect(stmt) === "none" && gates.throwingCallee(path, stmt) !== undefined ? "aborts" : guardEffect(stmt);
    if (effect === "diverts") return { reason: "guard-diverts", abortRelaxedForReads: false }; // a guard on the first result — reordering changes behaviour
    // An aborting guard over a write stays a dependency, but the walk continues: a LATER statement
    // may divert, or launder the first result into a binding the second query reads, and either of
    // those is the stronger reason to suppress. Returning here would hide it (MEASURED 2026-07-28:
    // 3 of the 13 abort-guarded pairs on the pinned corpus are caught by a later statement).
    if (effect === "aborts") {
      if (eitherWrites) abortedOverWrite = true;
      else abortRelaxedForReads = true;
    }
    if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) for (const n of boundNames(d.name)) tainted.add(n);
    }
  }
  if (reads(next.text)) return { reason: "dataflow", abortRelaxedForReads: false };
  return { reason: abortedOverWrite ? "guard-aborts-over-write" : undefined, abortRelaxedForReads };
}

// #1081: how many additional independent-pair locations a waterfall finding cites by name — the
// pair count itself is always exact, this only bounds how long the evidence string gets.
const MAX_EXTRA_PAIRS_SHOWN = 4;

function detectDataFetchingWaterfalls(
  sources: Map<string, ts.SourceFile>,
  nextId: NextId,
  isClientContext: (sf: ts.SourceFile) => boolean = isAppRouterClientSource,
  aliases: PathAlias[] = [],
): Finding[] {
  const findings: Finding[] = [];
  let pairsExamined = 0;
  let excludedByDivertingGuard = 0;
  let excludedByAbortOverWrite = 0;
  const gates = new GateResolver(sources, aliases);
  for (const [path, sf] of sources) {
    if (isClientContext(sf)) continue;

    const visit = (node: ts.Node) => {
      if ((ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node)) && node.body && ts.isBlock(node.body)) {
        const decls = findAwaitedDbDeclarations(node.body, sf);
        // #1081: collect EVERY independent pair in this function instead of stopping at the first —
        // one finding per function is still the right amount of signal (the fix, "wrap the whole
        // function's queries in Promise.all", already covers every pair), but the dropped pairs need
        // to survive into the evidence rather than vanish with no count.
        const independentPairs: { cur: AwaitedDbDeclaration; next: AwaitedDbDeclaration; abortRelaxedForReads: boolean }[] = [];
        for (let i = 0; i < decls.length - 1; i++) {
          const cur = decls[i];
          const next = decls[i + 1];
          if (!cur || !next) continue;
          pairsExamined += 1;
          // depends on the prior result, directly or through an intermediate — legitimately sequential
          const verdict = dependsOnPriorQuery(node.body, sf, cur, next, path, gates);
          if (verdict.reason === "guard-diverts") excludedByDivertingGuard += 1;
          if (verdict.reason === "guard-aborts-over-write") excludedByAbortOverWrite += 1;
          if (verdict.reason !== undefined) continue;
          independentPairs.push({ cur, next, abortRelaxedForReads: verdict.abortRelaxedForReads });
        }
        if (independentPairs.length > 0) {
          const first = independentPairs[0]!;
          const extraPairs = independentPairs.slice(1, 1 + MAX_EXTRA_PAIRS_SHOWN).map((p) => `\`${p.cur.displayName}\`/\`${p.next.displayName}\` (${loc(path, sf, p.next.node)})`);
          const overflow = independentPairs.length > 1 + MAX_EXTRA_PAIRS_SHOWN ? `, +${independentPairs.length - 1 - MAX_EXTRA_PAIRS_SHOWN} more` : "";
          const countNote =
            independentPairs.length > 1
              ? ` (first of ${independentPairs.length} such pairs in this function; the rest: ${extraPairs.join(", ")}${overflow})`
              : "";
          // An aborting guard between two reads does not stop the pair being reported (the relaxation
          // above), and that changes which error the caller sees once the client follows the fix.
          //
          // REASON: The waterfall check keeps reporting two reads separated by an error-only guard, and names the error-precedence change in the finding's own evidence and fix; it is not limited to data layers that return an error object, and the fix is not steered to all-settled handling alone.
          // KIND: decisional
          // PROVENANCE: MEASURED 2026-12-25 (operator ruling on GitLab #883, option A of three; on the two pinned corpus targets read that day, 4 of the 10 such pairs sit on Prisma, which rejects, and 6 on Supabase chains, which return an error object)
          // OWNER: operator (John)
          // DECISION: GitLab #883
          //
          // The fix covers every pair in the function, so the caveat is owed when ANY reported pair
          // was excused this way, not only the first; it names those pairs, so it never speaks for a
          // pair that had no guard. Until GitLab #883 it read the first pair alone, and a function
          // whose second or later pair was the guarded one told the client to parallelise with no warning.
          const relaxedPairs = independentPairs.filter((p) => p.abortRelaxedForReads);
          const relaxedShown = relaxedPairs.slice(0, 1 + MAX_EXTRA_PAIRS_SHOWN).map((p) => `\`${p.cur.displayName}\`/\`${p.next.displayName}\` (${loc(path, sf, p.next.node)})`);
          const relaxedOverflow = relaxedPairs.length > relaxedShown.length ? `, +${relaxedPairs.length - relaxedShown.length} more` : "";
          const errorPrecedenceCaveat =
            relaxedPairs.length > 0
              ? ` Error precedence: an error-only guard (one that only throws) sits between ${relaxedShown.join(", ")}${relaxedOverflow} and was excused because both statements only read. Run one after the other, that guard's error always surfaces first, because the second query never runs. Under \`Promise.all\` a rejection from the second query can surface before the guard's error, so a user can see a different error than today. That is live on a data layer that rejects on error (Prisma, a raw driver) and inert on one that returns an error object (Supabase's \`.error\`).`
              : "";
          findings.push(
            makeFinding(nextId, {
              title: `Sequential DB queries with no visible dependency could run in parallel`,
              severity: "Medium",
              confidence: "Review",
              category: "Performance",
              taxonomy: "M9 — Data-fetching waterfall",
              location: loc(path, sf, first.next.node),
              // #1292: the old wording asserted "neither's query depends on the other's result" — a
              // claim about the code this check never established. What it establishes is narrower:
              // no name bound by the first (or derived from it through the intervening statements)
              // is read by the second, and nothing between them guards on the first. Say that, plus
              // the bound on what the check reads, rather than asserting independence and then
              // recommending a reorder that would break the code if the assertion is wrong.
              evidence: `\`${first.cur.displayName}\` (${loc(path, sf, first.cur.node)}) and \`${first.next.displayName}\` (${loc(path, sf, first.next.node)}) are awaited one after the other, and no dataflow from the first into the second was found — the second's query does not read the first's binding or anything derived from it in this block, and no guard between them exits on the first's result. A dependency carried outside this block (through shared mutable state, a side effect, or a helper call) would not be visible to this check.${countNote}${errorPrecedenceCaveat}`,
              impact: "Each await that does not need the previous result serializes a network round-trip that could run concurrently, adding latency (and, compounded across requests, DB load) on every render.",
              fix:
                relaxedPairs.length > 0
                  ? `Confirm the two are order-independent, then combine into \`Promise.all([...])\` (or a single joined query/RPC) so the round-trips overlap. This changes error precedence where a guard that only throws sits between the two: on a data layer that rejects on error, a failed second query can replace the guard's error in what the user sees. To keep today's error, use \`Promise.allSettled\` and throw the guard's error before any rejection from the second query.`
                  : `Confirm the two are order-independent, then combine into \`Promise.all([...])\` (or a single joined query/RPC) so the round-trips overlap.`,
              value: 3,
              ease: 4,
              safety: 4,
            }),
          );
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return [...findings, ...waterfallScopeNote(nextId, pairsExamined, excludedByDivertingGuard, excludedByAbortOverWrite)];
}

// The disclosure half of #1292 (#1441). The guard rule above is a deliberate precision trade: a
// whole class of adjacent-query pair is set aside by policy, and until now nothing in the
// deliverable said so. On the pinned mvp-boilerplate clone that took the target's only counted M9
// finding away and left a report a client reads as a clean M9 result — the exact shape CLAUDE.md
// names as worse than a wrong status. The class is now COUNTED on every target that has adjacent
// query pairs at all, so a zero-finding M9 waterfall result carries its own population.
function waterfallScopeNote(nextId: NextId, pairsExamined: number, diverted: number, abortedOverWrite: number): Finding[] {
  const excluded = diverted + abortedOverWrite;
  // Nothing was set aside — there is no limitation to disclose, and a "0 excluded" row on every
  // target would dilute the family into a status line.
  if (excluded === 0) return [];
  return [
    {
      id: nextId(),
      // Every pair counted here was judged and set aside by a rule that holds on every run (a guard that diverts, or an abort over a
      // write: hoisting the second query changes behaviour), and each detector ran. What it does not report is the method's own limit,
      // so the module stays assessed and the count stays on the row (GitLab #3096). A pair the pass could not decide is not counted here.
      coverageClass: "method-limit",
      title: `M9 data-fetching waterfall — ${excluded} of ${pairsExamined} adjacent query pair${pairsExamined === 1 ? "" : "s"} excluded by policy`,
      severity: "Info",
      confidence: "N/A",
      category: "Performance",
      taxonomy: "M9 — Data-fetching waterfall — scope",
      location: "(whole target)",
      status: "Open",
      evidence: `${pairsExamined} adjacent awaited-query pair${pairsExamined === 1 ? " was" : "s were"} examined for parallelisability. ${excluded} ${excluded === 1 ? "was EXCLUDED BY POLICY and is" : "were EXCLUDED BY POLICY and are"} therefore absent from the findings above, in two classes: (1) ${diverted} pair${diverted === 1 ? " is" : "s are"} separated by a guard on the first result that can leave the function — a \`return\`, or a \`break\`/\`continue\` bound to an enclosing loop. \`Promise.all\` hoists the second query above that guard, so it would execute on requests the sequential code never reaches; on this corpus such a pair has issued a duplicate invitation, a compensating DELETE and an update on an unverified row, so the class is suppressed rather than reported. (2) ${abortedOverWrite} pair${abortedOverWrite === 1 ? " is" : "s are"} separated by an error-only guard (a \`throw\`, including \`throw redirect(…)\`) where one of the two statements WRITES — the read-only case is reported normally, but hoisting a write above its guard is a behaviour change, not a latency win. Neither class was judged individually: each is set aside as a whole.`,
      impact: "These pairs were set aside by rule, so none is reported as a parallelisable pair — the trade buys precision on a Review-tier performance class at a known cost in recall. Recorded with its population so a zero-finding waterfall result reads as 'a class was set aside', never as 'nothing to find here'.",
      fix: "None — informational. To recover the excluded pairs by hand, look for two adjacent awaited queries with a guard between them: where the guard only aborts the request and both statements are reads, `Promise.all` is usually safe.",
      value: 1,
      ease: 5,
      safety: 5,
      precisionTier: "high",
    },
  ];
}

// --- Accidental dynamic rendering [MED] — best-effort -----------------------

function findDefaultExportFunction(sf: ts.SourceFile): ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression | undefined {
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword)) {
      return stmt;
    }
    if (ts.isExportAssignment(stmt) && (ts.isArrowFunction(stmt.expression) || ts.isFunctionExpression(stmt.expression))) {
      return stmt.expression;
    }
  }
  return undefined;
}

function findSearchParamsParamName(fn: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression): string | undefined {
  const param = fn.parameters[0];
  if (!param || !ts.isObjectBindingPattern(param.name)) return undefined;
  for (const el of param.name.elements) {
    const propName = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : ts.isIdentifier(el.name) ? el.name.text : undefined;
    if (propName === "searchParams" && ts.isIdentifier(el.name)) return el.name.text;
  }
  return undefined;
}

// True if `name` is read from directly (property/element access, awaited, or
// destructured) rather than merely forwarded whole as a prop/argument.
function isReadDirectly(root: ts.Node, sf: ts.SourceFile, name: string): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === name) found = true;
    else if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === name) found = true;
    else if (ts.isAwaitExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === name) found = true;
    else if (
      ts.isVariableDeclaration(node) &&
      ts.isObjectBindingPattern(node.name) &&
      node.initializer &&
      ((ts.isIdentifier(node.initializer) && node.initializer.text === name) ||
        (ts.isAwaitExpression(node.initializer) && ts.isIdentifier(node.initializer.expression) && node.initializer.expression.text === name))
    ) {
      found = true;
    }
    if (!found) ts.forEachChild(node, visit);
  };
  visit(root);
  return found;
}

function findDynamicApiCall(sf: ts.SourceFile): ts.CallExpression | undefined {
  let hit: ts.CallExpression | undefined;
  const visit = (node: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && DYNAMIC_API_PATTERN.test(node.expression.text)) {
      hit = node;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return hit;
}

// True if the file reads any API that forces dynamic rendering by itself
// (cookies()/headers()/noStore()/unstable_noStore(), or a top-level
// `searchParams` read) — same primitives detectAccidentalDynamicRendering
// flags below. Shared so detectUnsafeCacheConfig doesn't also flag a route
// that's dynamic by construction for lacking a cache config it can't have.
function readsDynamicApi(sf: ts.SourceFile): boolean {
  if (findDynamicApiCall(sf)) return true;
  const defaultFn = findDefaultExportFunction(sf);
  if (!defaultFn) return false;
  const spName = findSearchParamsParamName(defaultFn);
  if (!spName) return false;
  const body = defaultFn.body;
  return !!body && isReadDirectly(body, sf, spName);
}

// #1773 (corpus FP-floor triage): a route whose default export issues `redirect()` /
// `permanentRedirect()` has no static form to restore — its response IS request state. Both graded
// rows on the subscription-payments floor were this shape (app/signin/page.tsx reads a cookie and
// redirects on it; app/signin/[id]/page.tsx the same in its fallback branch, and is dynamic anyway
// through its session check), so the class's stated impact ("otherwise-cacheable pages become
// per-request SSR") could not obtain and its fix ("push the read into a leaf") was inapplicable.
function routeRedirectsOnRequest(sf: ts.SourceFile): boolean {
  const defaultFn = findDefaultExportFunction(sf);
  if (!defaultFn?.body) return false;
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && /^(redirect|permanentRedirect)$/.test(node.expression.text)) found = true;
    else ts.forEachChild(node, visit);
  };
  visit(defaultFn.body);
  return found;
}

function detectAccidentalDynamicRendering(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    if (!isAppRouterPageLayoutPath(path)) continue;
    if (routeRedirectsOnRequest(sf)) continue;

    const dynamicCall = findDynamicApiCall(sf);
    if (dynamicCall) {
      const fnName = (dynamicCall.expression as ts.Identifier).text;
      findings.push(
        makeFinding(nextId, {
          title: `\`${fnName}()\` read in ${/\/layout\.[cm]?[jt]sx?$/.test(path) ? "a layout" : "a page"} — forces dynamic rendering`,
          severity: "Medium",
          confidence: "Review",
          category: "Performance",
          taxonomy: "M9 — Accidental dynamic rendering",
          location: loc(path, sf, dynamicCall),
          evidence: `\`${fnName}()\` is called in this route module, which opts the whole route out of static rendering — every hit re-renders server-side and re-runs its data fetches.`,
          impact: "Otherwise-cacheable pages become full per-request SSR, adding latency and repeated DB/compute cost on every hit.",
          fix: `Push the \`${fnName}()\` read down to a leaf component (ideally isolated behind a \`<Suspense>\` boundary) instead of calling it at the route's top level.`,
          value: 3,
          ease: 3,
          safety: 4,
        }),
      );
      continue;
    }

    const defaultFn = findDefaultExportFunction(sf);
    if (!defaultFn) continue;
    const spName = findSearchParamsParamName(defaultFn);
    if (!spName) continue;
    const body = defaultFn.body;
    if (!body || !isReadDirectly(body, sf, spName)) continue;

    findings.push(
      makeFinding(nextId, {
        title: `\`searchParams\` read directly in the route's top-level component`,
        severity: "Medium",
        confidence: "Review",
        category: "Performance",
        taxonomy: "M9 — Accidental dynamic rendering",
        location: path,
        evidence: `${path} destructures \`searchParams\` and reads a field off it directly in the top-level component, rather than only forwarding the object to a leaf component.`,
        impact: "Reading searchParams anywhere in the tree forces the whole route to server-render per request, defeating static/ISR on an otherwise-cacheable page.",
        fix: "Forward `searchParams` unread to a leaf component (ideally behind `<Suspense>`) and read the field there instead.",
        value: 3,
        ease: 3,
        safety: 4,
      }),
    );
  }
  return findings;
}

// --- SSR-only browser API misuse [LOW] -------------------------------------
//
// `window`/`document`/`localStorage`/`sessionStorage`/`navigator` referenced on a path that
// runs during SSR → "ReferenceError: window is not defined" or a hydration mismatch (#381,
// briefs/scan-extras.txt M9 "SSR-ONLY API MISUSE"). App Router components server-render by
// default, so the read fires on the server unless it is deferred to the browser. The two
// standard SSR-safe idioms are the FP boundary and must stay silent:
//   - inside a useEffect/useLayoutEffect callback or an event handler (browser-only, deferred),
//   - guarded by `typeof window !== "undefined"` (or any browser global).
const BROWSER_GLOBALS = new Set(["window", "document", "localStorage", "sessionStorage", "navigator"]);
const TYPEOF_GUARD = /typeof\s+(window|document|localStorage|sessionStorage|navigator)\b/;

// Names bound anywhere in the file (imports, params, variable/function/class declarations). If a
// browser-global name is also a local binding, the access is not the DOM global — skip it, so an
// app with a variable named `document` (a DB record, say) isn't flagged. Conservative by design.
function fileDeclaredNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const visit = (node: ts.Node) => {
    // #1293: a DESTRUCTURED binding counts too. Reading only `isIdentifier(node.name)` missed
    // `({ bucket, document }: Props)` and `const { data: document } = await …` — both bind
    // `document` to something that is not the DOM, and carbon's pinned tree carries 14 such rows
    // (a `DocumentType` prop and a loader's query result). The comment above already claimed this
    // case was skipped; only the identifier-shaped half was implemented.
    if (ts.isVariableDeclaration(node) || ts.isParameter(node)) bindingNames(node.name, names);
    else if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name) names.add(node.name.text);
    else if (ts.isImportClause(node) && node.name) names.add(node.name.text);
    else if (ts.isImportSpecifier(node)) names.add(node.name.text);
    else if (ts.isNamespaceImport(node)) names.add(node.name.text);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return names;
}

function isFunctionScope(node: ts.Node): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

// Whether the access is on the synchronous SSR render path. The nearest enclosing function tells
// deferred (effect/handler/callback — browser-only) from render-path code:
//   0 enclosing functions → module top-level: runs during SSR on import → on path.
//   1, and it's a free function / arrow IN A JSX MODULE (.tsx/.jsx) → a component or module-level
//     helper render body → on path.
//   1, but the file is a non-JSX .ts/.js module → a plain util/service function, not a component
//     render body (a component needs JSX, so it can't live here) → off path. At carbon's scale the
//     old "any free function is a render body" heuristic false-fired on 59 non-component `.ts`
//     utilities (#964); only module-top-level code in such a file runs during SSR unconditionally.
//   1, but it's a CLASS MEMBER (method/accessor/ctor) → not the App Router render path but an
//     OO/framework lifecycle method (e.g. a Lexical node's client-only `createDOM`) → off path.
//   ≥2 → nested in a deferred closure (effect callback, event handler) → off path.
// #1293: route-module exports Remix / React Router 7 run ONLY in the browser. `clientLoader` and
// `clientAction` are the framework's own name for "this never executes on the server", and an
// `entry.client.*` module is the client entry by convention. Flagging a browser global there
// inverts the framework contract: on carbon's pinned tree 59 of 108 rows in this class were
// `window.clientCache` inside a `clientAction`, plus 3 in `entry.client.tsx` — 62 of 108, every one
// correct code. MEASURED 2026-07-28 by `detect-static` over the pin (see external-corpus.ts).
const CLIENT_ONLY_ROUTE_EXPORTS = new Set(["clientLoader", "clientAction"]);

// #1276: TanStack Start marks client-only code by WRAPPER, not by export name —
// `createClientOnlyFn(fn)` and `createIsomorphicFn().client(fn)` are the framework's own statement
// that the body never runs on the server. FOUND BY RUNNING the adapter against a real target
// (TanStack/tanstack.com, pinned below): 6 of its 18 residual rows in this class were inside one of
// these two wrappers, a shape no fixture we authored contained.
function isClientOnlyWrapperArg(fn: ts.Node): boolean {
  const call = fn.parent;
  if (!ts.isCallExpression(call) || !call.arguments.includes(fn as ts.Expression)) return false;
  const callee = call.expression;
  if (ts.isIdentifier(callee) && callee.text === "createClientOnlyFn") return true;
  return ts.isPropertyAccessExpression(callee) && callee.name.text === "client" && /createIsomorphicFn/.test(callee.expression.getText());
}

function isClientOnlyRouteExport(fn: ts.Node): boolean {
  if (isClientOnlyWrapperArg(fn)) return true;
  if (ts.isFunctionDeclaration(fn)) return fn.name !== undefined && CLIENT_ONLY_ROUTE_EXPORTS.has(fn.name.text);
  const decl = fn.parent;
  return (
    (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) &&
    ts.isVariableDeclaration(decl) &&
    ts.isIdentifier(decl.name) &&
    CLIENT_ONLY_ROUTE_EXPORTS.has(decl.name.text)
  );
}

// #1460: #964 suppressed this check for functions in non-JSX `.ts`/`.js` modules, on the reasoning
// that a component requires JSX and therefore lives elsewhere. That reasoning is about the MODULE — the
// identical plain helper written in a `.tsx` file went on being reported as "read in a component's
// render body", which it is not. MEASURED 2026-07-28 by `detect-static` over two pins: the rule
// clears 6 of carbon's 26 residual rows in this class and 8 of tanstack.com's 12. #1460 itself put
// carbon's family at 23 of 26; classifying every residual row by its enclosing function says
// otherwise — most of the rest are component render bodies or the separate `isBrowser ? window.x`
// house-guard family. The corrected split is recorded in carbon's external-corpus.ts note.
//
// The naive form of the fix — "a lowercase-named module-level function with no JSX in its body is
// off the render path" — LOSES TRUE POSITIVES: a helper called from a component's render body
// really does run during SSR. So the suppression is conditioned on the helper's CALL SITES, and it
// is deliberately ASYMMETRIC in two ways, both of which keep recall:
//   - NO in-file call site → stays flagged. The helper is exported and this pass reads in-file
//     call sites only, so silence here would be a guess rather than a measurement.
//   - ONE in-file call site on the render path → stays flagged. Every call site has to be off the
//     path before the read is.
// A call site inside a sibling module-level helper resolves recursively (that helper's own call
// sites decide it); mutual recursion terminates by treating a re-entered helper as still on path.
const CALL_SITES = new WeakMap<ts.SourceFile, Map<string, ts.CallExpression[]>>();

function callSitesIn(sf: ts.SourceFile): Map<string, ts.CallExpression[]> {
  let hit = CALL_SITES.get(sf);
  if (hit) return hit;
  hit = new Map();
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const list = hit.get(node.expression.text);
      if (list) list.push(node);
      else hit.set(node.expression.text, [node]);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  CALL_SITES.set(sf, hit);
  return hit;
}

// The name a caller would use for a module-level `function f(){}` / `const f = () => {}`.
function moduleHelperName(fn: ts.Node): string | undefined {
  if (ts.isFunctionDeclaration(fn)) return fn.name?.text;
  const decl = fn.parent;
  return (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name) ? decl.name.text : undefined;
}

function containsJsx(fn: ts.Node): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node)) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(fn);
  return found;
}

// #1502: the population #1460's OWN rule deliberately leaves flagged. A helper's in-file call
// sites can only ever CLEAR it (the #1263 property) — a helper whose callers are outside what this
// pass reads must stay flagged, because silence there would be a guess, not a measurement. That
// "must stay flagged" case has two shapes:
//   - an EXPORTED helper whose callers live in OTHER modules — resolved below via the import
//     graph, DIRECTLY or through ONE hop of re-export barrel (`export { x } from "./barrel"`,
//     #1500's shape reused here). Bounded to one hop on the same reasoning #1500's
//     `declaredOrReExported` states: a barrel re-exporting from another barrel is a shape this pass
//     does not evaluate, and an unresolved chain stays flagged rather than guessed at.
//     MEASURED, RE-MEASURED 2026-07-31 on the pinned carbon/tanstack-com trees: the mechanism is
//     real and corpus-proven (`M9C-SSRXFILE-POS`/`-NEG`), but it clears NEITHER target's own
//     residual row. carbon's `slash-command.tsx:106` (`handleCommandNavigation`) needs TWO barrel
//     hops, not one — `packages/tiptap/src/index.ts` re-exports it from `./extensions`, which
//     re-exports it from `./slash-command` — one hop past this bound, so it correctly stays
//     flagged rather than the mechanism silently widening to reach it. tanstack-com's 4 residual
//     rows are the untriaged component-render-body family #1460's own baseline note names, not
//     this shape, and are unaffected either way.
//   - a helper passed as a VALUE, never called at all (`useSyncExternalStore(subscribe, …)`,
//     `addEventListener("x", handler)`) — a DIFFERENT question (is a *reference* site the same
//     evidence as a *call* site?) that this pass does NOT attempt. Conflating the two is how a rule
//     starts accepting a discarded value as evidence of anything, so a bare reference stays outside
//     `callSitesIn`'s vocabulary and such a helper stays flagged. MEASURED population: 2 of carbon's
//     20 residual rows (`useCustomerPreview.tsx:18/19`, both the same `subscribe` helper).
function isExportedModuleHelper(fn: ts.Node): boolean {
  if (ts.isFunctionDeclaration(fn)) return fn.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
  const decl = fn.parent;
  if (!ts.isVariableDeclaration(decl)) return false;
  const stmt = ts.findAncestor(decl, ts.isVariableStatement);
  return stmt?.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
}

// Precomputed once per `detectSsrBrowserApiMisuse` run (not per helper): which files import a
// given path, so a call-site search never re-walks the whole graph per candidate. `undefined`
// (the default everywhere except that one entry point) keeps every OTHER caller of
// `isOnSsrRenderPath`/`isOffPathModuleHelper` — including the unit-fixture-driven tests — on the
// pre-#1502 in-file-only behaviour with zero risk of the cross-file path changing their answer.
interface SsrCrossFileContext {
  sources: ReadonlyMap<string, ts.SourceFile>;
  allPaths: ReadonlySet<string>;
  aliases: PathAlias[];
  importedBy: ReadonlyMap<string, string[]>;
  // Every barrel path that re-exports `(declaringPath, exportedName)` — #1500's
  // `export { x } from "./barrel"` and, since #1717, `export * from "./barrel"` — to
  // BARREL_CHASE_DEPTH hops. The re-export index behind it is built ONCE per run (not per candidate
  // helper, so a target with thousands of files isn't re-scanned per unresolved helper) and this
  // lookup memoises its own answers.
  barrelsFor: (declaringPath: string, exportedName: string) => string[];
}

/**
 * #1717: how many `export { x } from "./y"` hops the SSR cross-file caller search follows.
 *
 * #1500 set this at 1 and declined to widen it, on the reasoning that "a 2-hop special case would
 * just move the wall". A bounded N-hop chase is the answer to that objection rather than an instance
 * of it: it moves the wall once, to a stated place, and the number is here to be read.
 *
 * MEASURED 2026-08-01 over the 17 pinned corpus commits: at 3, the deepest chain that resolves is
 * carbon's 2-hop `@carbon/tiptap` -> `./extensions` -> `./slash-command`, so the corpus has one hop
 * of headroom and no target reaches the bound. What lies beyond it is a false NEGATIVE of the
 * SUPPRESSION, not of the detection — an unresolvable caller leaves the finding flagged (the #1263
 * property this rule already relies on), so the bound fails toward reporting, never toward silence.
 */
const BARREL_CHASE_DEPTH = 3;

/** The modules a file re-exports wholesale — `export * from "./x"` (#1717). */
function starReExportTargets(sf: ts.SourceFile, path: string, allPaths: Set<string>, aliases: PathAlias[]): string[] {
  const out: string[] = [];
  for (const stmt of sf.statements) {
    if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly || stmt.exportClause || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const target = resolveImport(path, stmt.moduleSpecifier.text, allPaths, aliases);
    if (target !== undefined) out.push(target);
  }
  return out;
}

function buildSsrCrossFileContext(sources: ReadonlyMap<string, ts.SourceFile>, allPaths: ReadonlySet<string>, aliases: PathAlias[]): SsrCrossFileContext {
  const allPathsSet = new Set(allPaths);
  const graph = buildImportGraph(new Map(sources), allPathsSet, aliases);
  const importedBy = new Map<string, string[]>();
  for (const [importer, edges] of graph) {
    for (const target of edges) {
      const list = importedBy.get(target);
      if (list) list.push(importer);
      else importedBy.set(target, [importer]);
    }
  }
  // #1717: a barrel that re-exports from ANOTHER barrel, to BARREL_CHASE_DEPTH hops. #1500 bounded
  // this at one hop and #1502 inherited that bound, which left carbon's `handleCommandNavigation`
  // unresolvable: `packages/tiptap/src/index.ts` re-exports it from `./extensions`, which re-exports
  // it from `./slash-command`, and its real caller imports the outer barrel by package name.
  //
  // The frontier below carries the name each hop exports the symbol UNDER, because a barrel may
  // rename (`export { a as b } from "./x"`) and the next hop out re-exports the renamed one. Keying
  // the frontier on the original name would silently chase the wrong symbol.
  //
  // Bounded, not unbounded, and the bound is disclosed rather than assumed sufficient: 3 hops covers
  // the deepest chain in the pinned corpus with one to spare. `visited` makes a cyclic barrel graph
  // terminate rather than recurse.
  // `${sourcePath}#${sourceName}` -> every barrel re-exporting it BY NAME, and the name it exports
  // it under. Star re-exports are a separate index below: a star supplies every name, so it has no
  // enumerable key here.
  const oneHop = new Map<string, { barrelPath: string; exportedAs: string }[]>();
  const addHop = (fromPath: string, fromName: string, barrelPath: string, exportedAs: string) => {
    const key = `${fromPath}#${fromName}`;
    const list = oneHop.get(key);
    if (list) list.push({ barrelPath, exportedAs });
    else oneHop.set(key, [{ barrelPath, exportedAs }]);
  };
  // #1717: `export * from "./x"` carries no export clause, so `collectReExports` skips it — and
  // THAT, not the hop count, is what kept carbon's `handleCommandNavigation` unresolvable (MEASURED
  // 2026-08-01: extending the chase alone moved NOTHING on any target; the middle barrel,
  // packages/tiptap/src/extensions/index.ts:66, is a bare `export * from "./slash-command"`).
  //
  // Modelled as a PATH edge rather than a name list, because a star barrel declares no names of its
  // own: enumerating `./x`'s exported names breaks the moment `./x` is itself a star barrel, which
  // is the common `index.ts` shape and exactly carbon's. Every name flows through unchanged. The
  // over-approximation is closed at the far end, not here: `crossFileCallSites` still requires the
  // IMPORTER's own binding to name this barrel and this symbol, so a barrel that does not really
  // re-export the name is never matched by anything.
  //
  // Kept out of `collectReExports` on purpose — #1500's gate resolver shares that function, and this
  // widening is scoped to the SSR caller search, whose blast radius is the measurement above.
  const starredBy = new Map<string, string[]>();
  for (const [barrelPath, barrelSf] of sources) {
    for (const [exportedAs, binding] of collectReExports(barrelSf, barrelPath, allPathsSet, aliases)) {
      addHop(binding.path, binding.name, barrelPath, exportedAs);
    }
    for (const target of starReExportTargets(barrelSf, barrelPath, allPathsSet, aliases)) {
      const list = starredBy.get(target);
      if (list) list.push(barrelPath);
      else starredBy.set(target, [barrelPath]);
    }
  }
  const hopsFrom = (path: string, name: string): { barrelPath: string; exportedAs: string }[] => [
    ...(oneHop.get(`${path}#${name}`) ?? []),
    // A star passes every name through unchanged, so the symbol keeps its name across the hop.
    ...(starredBy.get(path) ?? []).map((barrelPath) => ({ barrelPath, exportedAs: name })),
  ];
  // Memoised per (path, name) rather than precomputed over every key: with stars in play the key set
  // is not enumerable up front, and the callers ask about a handful of helpers per run.
  const cache = new Map<string, string[]>();
  const barrelsFor = (path: string, name: string): string[] => {
    const key = `${path}#${name}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const reachable: string[] = [];
    const visited = new Set<string>();
    let frontier = hopsFrom(path, name);
    for (let hop = 0; hop < BARREL_CHASE_DEPTH && frontier.length > 0; hop++) {
      const next: { barrelPath: string; exportedAs: string }[] = [];
      for (const step of frontier) {
        const seenKey = `${step.barrelPath}#${step.exportedAs}`;
        if (visited.has(seenKey)) continue;
        visited.add(seenKey);
        reachable.push(step.barrelPath);
        next.push(...hopsFrom(step.barrelPath, step.exportedAs));
      }
      frontier = next;
    }
    cache.set(key, reachable);
    return reachable;
  };
  return { sources, allPaths, aliases, importedBy, barrelsFor };
}

// Every call site, in every OTHER module that imports `path` (directly, or through a re-export
// barrel) and binds `exportedName` by value, to the LOCAL name that import uses (so a renamed
// import — `import { foo as bar }` — still resolves). A module that imports but never calls the
// name contributes nothing, which is the same "no evidence either way" outcome as an in-file zero.
function crossFileCallSites(path: string, exportedName: string, ctx: SsrCrossFileContext): { node: ts.CallExpression; sf: ts.SourceFile }[] {
  const out: { node: ts.CallExpression; sf: ts.SourceFile }[] = [];
  const viaPaths = [path, ...ctx.barrelsFor(path, exportedName)];
  for (const viaPath of viaPaths) {
    for (const importerPath of ctx.importedBy.get(viaPath) ?? []) {
      const importerSf = ctx.sources.get(importerPath);
      if (!importerSf) continue;
      const imports = collectValueImports(importerSf, importerPath, new Set(ctx.allPaths), ctx.aliases);
      for (const [localName, binding] of imports) {
        if (binding.path !== viaPath || binding.name !== exportedName) continue;
        for (const node of callSitesIn(importerSf).get(localName) ?? []) out.push({ node, sf: importerSf });
      }
    }
  }
  return out;
}

function isOffPathModuleHelper(fn: ts.Node, sf: ts.SourceFile, seen: Set<ts.Node>, ctx: SsrCrossFileContext | undefined, path: string | undefined): boolean {
  if (seen.has(fn)) return false;
  const name = moduleHelperName(fn);
  if (name === undefined || !/^[_a-z]/.test(name)) return false; // a component is capitalised
  if (containsJsx(fn)) return false; // it renders — a component whatever it is called
  // A recursive self-call says nothing about who reaches the helper from outside.
  const inFileSites = (callSitesIn(sf).get(name) ?? []).filter((site) => !ts.findAncestor(site, (a) => a === fn));
  const next = new Set(seen).add(fn);
  if (inFileSites.length > 0) return inFileSites.every((site) => !isOnSsrRenderPath(site, sf, ctx, next));
  // No in-file caller. Unresolvable (no cross-file context, or the helper isn't exported) stays
  // flagged — the #1263 property this whole rule already relies on.
  if (!ctx || path === undefined || !isExportedModuleHelper(fn)) return false;
  const crossSites = crossFileCallSites(path, name, ctx);
  if (crossSites.length === 0) return false; // no consumer found anywhere in the scanned tree
  return crossSites.every(({ node, sf: callerSf }) => !isOnSsrRenderPath(node, callerSf, ctx, next));
}

function isSsrJsxPath(path: string): boolean {
  return /\.[jt]sx$/.test(path);
}

function isOnSsrRenderPath(node: ts.Node, sf: ts.SourceFile, ctx: SsrCrossFileContext | undefined = undefined, seen: Set<ts.Node> = new Set()): boolean {
  if (/(^|\/)entry\.client\.[jt]sx?$/.test(sf.fileName)) return false;
  const fns: ts.Node[] = [];
  for (let cur = node.parent; cur; cur = cur.parent) {
    if (isFunctionScope(cur)) fns.push(cur);
  }
  if (fns.some(isClientOnlyRouteExport)) return false;
  if (fns.length >= 2) return false;
  const nearest = fns[0];
  if (nearest) {
    if (ts.isMethodDeclaration(nearest) || ts.isConstructorDeclaration(nearest) || ts.isGetAccessorDeclaration(nearest) || ts.isSetAccessorDeclaration(nearest)) {
      return false;
    }
    if (!isSsrJsxPath(sf.fileName)) return false;
    if (isOffPathModuleHelper(nearest, sf, seen, ctx, findSourcePath(sf, ctx))) return false;
  }
  return true;
}

// `sf.fileName` is the loaded path (see `parse` in common.ts) — a thin lookup, kept as its own
// function only so `isOnSsrRenderPath` reads as "the path", not an inline reverse-map dance.
function findSourcePath(sf: ts.SourceFile, ctx: SsrCrossFileContext | undefined): string | undefined {
  return ctx?.sources.has(sf.fileName) ? sf.fileName : undefined;
}

// Where the read sits, for the finding's own evidence. #1460: a module-level helper that survives
// the call-site test is NOT "a component's render body" — it is a helper something on the render
// path calls — and saying so is the difference between evidence a reader can check and evidence
// that asserts the wrong thing about the code (the #1293 correction, applied to this string).
function ssrReadSite(node: ts.Node): string {
  const nearest = ts.findAncestor(node.parent, isFunctionScope);
  if (!nearest) return "at module top level";
  const name = moduleHelperName(nearest);
  return name !== undefined && /^[_a-z]/.test(name) && !containsJsx(nearest)
    ? `in \`${name}\`, a module-level helper reached from the render path`
    : "in a component's render body";
}

// True when a browser-global guard gates this node — an enclosing `if`, ternary, or `&&`/`||` whose
// condition/left operand tests a browser global via `typeof`. Optional chaining does not guard an
// unresolved identifier: `window?.x` still throws before optional chaining is evaluated.
// #1293: an EARLY-RETURN guard is a preceding sibling, not an ancestor —
// `if (typeof window === "undefined") return null;` followed by the read. Walking only ancestors
// missed it, and the finding's own evidence asserts no such guard exists, so the row was not merely
// noisy but wrong on its face. Only a guard that EXITS counts (return/throw); a guarded `if` with a
// fall-through body says nothing about the code after it.
function precedingGuardExits(node: ts.Node, sf: ts.SourceFile, guards: (text: string) => boolean): boolean {
  for (let cur: ts.Node = node; cur.parent; cur = cur.parent) {
    const parent = cur.parent;
    if (!ts.isBlock(parent) && !ts.isSourceFile(parent)) continue;
    for (const stmt of parent.statements) {
      if (stmt.getStart(sf) >= cur.getStart(sf)) break;
      if (!ts.isIfStatement(stmt) || !guards(stmt.expression.getText(sf))) continue;
      const body = stmt.thenStatement;
      const exits = (s: ts.Statement): boolean =>
        ts.isReturnStatement(s) || ts.isThrowStatement(s) || (ts.isBlock(s) && s.statements.some(exits));
      if (exits(body)) return true;
    }
  }
  return false;
}

type BrowserGuardFunction = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;

function topLevelFunction(sf: ts.SourceFile, name: string, exported: boolean): BrowserGuardFunction | undefined {
  const candidates: BrowserGuardFunction[] = [];
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === name) {
      if (!exported || stmt.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) candidates.push(stmt);
    }
    if (!ts.isVariableStatement(stmt)) continue;
    if (exported && !stmt.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (
        ts.isIdentifier(decl.name) &&
        decl.name.text === name &&
        decl.initializer &&
        (ts.isFunctionExpression(decl.initializer) || ts.isArrowFunction(decl.initializer))
      ) {
        candidates.push(decl.initializer);
      }
    }
  }
  return candidates.length === 1 ? candidates[0] : undefined;
}

// Every same-named runtime binding in a file is relevant to a precision-only exemption. Rather
// than partially reimplementing lexical resolution, require the resolved helper/import to be the
// sole declaration with that local name. Ambiguous safe programs retain the finding.
function runtimeBindingDeclarations(sf: ts.SourceFile, name: string): ts.Node[] {
  const declarations: ts.Node[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) || ts.isParameter(node)) {
      const names = new Set<string>();
      bindingNames(node.name, names);
      if (names.has(name)) declarations.push(node);
    } else if (
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isClassDeclaration(node) ||
        ts.isClassExpression(node) ||
        ts.isEnumDeclaration(node) ||
        ts.isModuleDeclaration(node)) &&
      node.name &&
      ts.isIdentifier(node.name) &&
      node.name.text === name
    ) declarations.push(node);
    else if (ts.isImportClause(node) && node.name?.text === name) declarations.push(node);
    else if (ts.isImportSpecifier(node) && node.name.text === name) declarations.push(node);
    else if (ts.isNamespaceImport(node) && node.name.text === name) declarations.push(node);
    else if (ts.isImportEqualsDeclaration(node) && node.name.text === name) declarations.push(node);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return declarations;
}

function helperBindingDeclaration(fn: BrowserGuardFunction): ts.Node | undefined {
  if (ts.isFunctionDeclaration(fn)) return fn;
  return ts.isVariableDeclaration(fn.parent) && fn.parent.initializer === fn ? fn.parent : undefined;
}

function hasUniqueHelperBinding(sf: ts.SourceFile, localName: string, helper: BrowserGuardFunction, imported: boolean): boolean {
  const declarations = runtimeBindingDeclarations(sf, localName);
  if (declarations.length !== 1) return false;
  if (imported) {
    return ts.isImportClause(declarations[0]!) || ts.isImportSpecifier(declarations[0]!) || ts.isNamespaceImport(declarations[0]!);
  }
  return declarations[0] === helperBindingDeclaration(helper);
}

function assignmentTargetContains(node: ts.Node, name: string): boolean {
  if (ts.isIdentifier(node)) return node.text === name;
  if (ts.isParenthesizedExpression(node)) return assignmentTargetContains(node.expression, name);
  if (ts.isArrayLiteralExpression(node)) return node.elements.some((element) => assignmentTargetContains(element, name));
  if (ts.isObjectLiteralExpression(node)) {
    return node.properties.some((property) => {
      if (ts.isShorthandPropertyAssignment(property)) return property.name.text === name;
      if (ts.isPropertyAssignment(property)) return assignmentTargetContains(property.initializer, name);
      return ts.isSpreadAssignment(property) && assignmentTargetContains(property.expression, name);
    });
  }
  if (ts.isSpreadElement(node)) return assignmentTargetContains(node.expression, name);
  return false;
}

// A declaration body proves only the binding's INITIAL value. Any later/conditional write means
// the value at the call site is no longer source-proven, so this suppression must fail closed.
// Conservative across nested scopes: an ambiguous same-named write rejects clearance rather than
// requiring a type-checker-grade lexical resolver inside a precision-only suppression.
function bindingIsReassigned(sf: ts.SourceFile, name: string): boolean {
  let reassigned = false;
  const visit = (node: ts.Node) => {
    if (reassigned) return;
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
      assignmentTargetContains(node.left, name)
    ) {
      reassigned = true;
      return;
    }
    if (
      (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
      (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken) &&
      assignmentTargetContains(node.operand, name)
    ) {
      reassigned = true;
      return;
    }
    if ((ts.isForInStatement(node) || ts.isForOfStatement(node)) && assignmentTargetContains(node.initializer, name)) {
      reassigned = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return reassigned;
}

function unwrapParentheses(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (ts.isParenthesizedExpression(current)) current = current.expression;
  return current;
}

// A helper can suppress this finding only when its loaded source proves the exact synchronous
// predicate it stands for. Names such as `isBrowser` carry no weight by themselves: unresolved,
// async/generator, parameterised, shadowed, multi-statement, and wrong-global helpers all leave the
// finding standing. This is deliberately narrower than the auth GateResolver: an existence check
// has one small semantic shape, so guessing through a call graph would trade a corpus FP for FNs.
function browserExistencePredicate(fn: BrowserGuardFunction, sf: ts.SourceFile): string | undefined {
  if (
    fn.parameters.length > 0 ||
    fn.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.AsyncKeyword) ||
    (ts.isFunctionDeclaration(fn) || ts.isFunctionExpression(fn)) && fn.asteriskToken
  ) {
    return undefined;
  }
  if (!fn.body) return undefined;
  const onlyStatement = ts.isBlock(fn.body) ? fn.body.statements[0] : undefined;
  const returned = ts.isBlock(fn.body)
    ? fn.body.statements.length === 1 && onlyStatement && ts.isReturnStatement(onlyStatement)
      ? onlyStatement.expression
      : undefined
    : fn.body;
  if (!returned) return undefined;
  const expr = unwrapParentheses(returned);
  if (!ts.isBinaryExpression(expr)) return undefined;
  if (expr.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken && expr.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsToken) {
    return undefined;
  }
  const left = unwrapParentheses(expr.left);
  const right = unwrapParentheses(expr.right);
  const typeofGlobal = (candidate: ts.Expression, undefinedValue: ts.Expression): string | undefined =>
    ts.isTypeOfExpression(candidate) &&
    ts.isIdentifier(candidate.expression) &&
    BROWSER_GLOBALS.has(candidate.expression.text) &&
    ts.isStringLiteral(undefinedValue) &&
    undefinedValue.text === "undefined"
      ? candidate.expression.text
      : undefined;
  const global = typeofGlobal(left, right) ?? typeofGlobal(right, left);
  return global !== undefined && runtimeBindingDeclarations(sf, global).length === 0 ? global : undefined;
}

function resolvedBrowserGuardCall(call: ts.CallExpression, sf: ts.SourceFile, ctx: SsrCrossFileContext, global: string): boolean {
  if (call.arguments.length > 0 || !ts.isIdentifier(call.expression)) return false;
  const name = call.expression.text;
  if (bindingIsReassigned(sf, name)) return false;
  const path = findSourcePath(sf, ctx);
  if (!path) return false;
  let helperSf = sf;
  let helperName = name;
  let importedHelper = false;
  let helper = topLevelFunction(sf, name, false);
  if (!helper) {
    const imported = collectValueImports(sf, path, new Set(ctx.allPaths), ctx.aliases).get(name);
    if (!imported || imported.name === NAMESPACE_IMPORT) return false;
    helperSf = ctx.sources.get(imported.path) ?? sf;
    if (helperSf === sf) return false;
    helperName = imported.name;
    helper = topLevelFunction(helperSf, imported.name, true);
    importedHelper = true;
  }
  return (
    helper !== undefined &&
    hasUniqueHelperBinding(sf, name, helper, importedHelper) &&
    (!importedHelper || hasUniqueHelperBinding(helperSf, helperName, helper, false)) &&
    !bindingIsReassigned(helperSf, helperName) &&
    browserExistencePredicate(helper, helperSf) === global
  );
}

function browserGuardCondition(expr: ts.Expression, sf: ts.SourceFile, ctx: SsrCrossFileContext, global: string): boolean {
  const condition = unwrapParentheses(expr);
  return ts.isCallExpression(condition) && resolvedBrowserGuardCall(condition, sf, ctx, global);
}

function isDescendantOf(node: ts.Node, ancestor: ts.Node): boolean {
  for (let current: ts.Node | undefined = node; current; current = current.parent) if (current === ancestor) return true;
  return false;
}

function isSsrGuarded(node: ts.Node, sf: ts.SourceFile, ctx: SsrCrossFileContext, global: string): boolean {
  const guards = (text: string) => TYPEOF_GUARD.test(text);
  if (precedingGuardExits(node, sf, guards)) return true;
  for (let cur = node.parent; cur; cur = cur.parent) {
    if (ts.isIfStatement(cur) && guards(cur.expression.getText(sf))) return true;
    if (ts.isConditionalExpression(cur) && guards(cur.condition.getText(sf))) return true;
    if (
      ts.isBinaryExpression(cur) &&
      (cur.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || cur.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
      guards(cur.left.getText(sf))
    ) {
      return true;
    }
    if (
      ts.isConditionalExpression(cur) &&
      isDescendantOf(node, cur.whenTrue) &&
      browserGuardCondition(cur.condition, sf, ctx, global)
    ) {
      // Bounded to the corpus-proven shape: `exists() ? window.x : fallback`. The existing
      // early-return/helper population remains reported until that broader family is measured.
      return true;
    }
  }
  return false;
}

function detectSsrBrowserApiMisuse(sources: Map<string, ts.SourceFile>, nextId: NextId, aliases: PathAlias[] = []): Finding[] {
  const findings: Finding[] = [];
  const ctx = buildSsrCrossFileContext(sources, new Set(sources.keys()), aliases);
  for (const [path, sf] of sources) {
    const declared = fileDeclaredNames(sf);
    const visit = (node: ts.Node) => {
      const onGlobal =
        (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
        ts.isIdentifier(node.expression) &&
        BROWSER_GLOBALS.has(node.expression.text) &&
        !declared.has(node.expression.text);
      if (onGlobal) {
        const global = (node.expression as ts.Identifier).text;
        if (isOnSsrRenderPath(node, sf, ctx) && !isSsrGuarded(node, sf, ctx, global)) {
          const readSite = ssrReadSite(node);
          findings.push(
            makeFinding(nextId, {
              title: `\`${global}\` read on the SSR render path`,
              severity: "Low",
              confidence: "Review",
              category: "Performance",
              taxonomy: "M9 — SSR-only API misuse",
              location: loc(path, sf, node),
              evidence: `\`${redactedSourceText(node, sf, 200)}\` is read ${readSite}, not inside a useEffect callback, an event handler, or a \`typeof ${global} !== "undefined"\` guard — so it executes during server-side rendering.`,
              impact: `Browser globals are undefined on the server: this throws "${global} is not defined" on first render, or hydration-mismatches when the server and client HTML disagree.`,
              fix: `Move the read into a \`useEffect\`/event handler (client-only), or guard it with \`typeof ${global} !== "undefined"\`; make the component a Client Component if it genuinely needs the browser.`,
              value: 3,
              ease: 4,
              safety: 4,
            }),
          );
          return; // one finding per access; don't descend into an already-flagged expression
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return findings;
}

// --- Non-SSR SPA coverage note ------------------------------------------------
//
// Every M9 check is Next.js-App-Router-specific — SSR-by-default browser-API misuse, the RSC
// server→client boundary, Server Actions, `server-only`, the Full Route Cache. A Vite/SPA export
// has none of these: the whole bundle IS the client, there is no SSR render path, no `"use server"`
// action, no `app/` route cache. Running the family there produces false-premise findings (the
// live nocode-rescue miss: `localStorage` reads flagged as "SSR render path" misuse on a Vite SPA
// that has no SSR — #575). So on a confirmed non-SSR SPA we SUPPRESS the whole M9 pass and emit
// this one explicit N/A note instead — fail loud: the absence of M9 findings must read as "not
// applicable here", never as "assessed and clean" (the coverage-guard principle in CLAUDE.md).
// `scope` is "(whole target)" for a single-app Vite target, or a workspace-relative dir
// ("apps/web") for one Vite workspace of a monorepo whose other workspaces still run the pass (#597).
function nonSsrSpaCoverageNote(nextId: NextId, framework: TargetFramework, scope: string): Finding {
  const isWorkspace = scope !== "(whole target)";
  const subject = isWorkspace ? `Workspace \`${scope}\`` : "Target";
  return {
    id: nextId(),
    // Undeclared on purpose: detection resolves any Vite project that matches none of the six recognised SSR frameworks to `vite`,
    // so a server-rendering one (Qwik City, Vike, SolidStart) lands here too and absence is not measured. The not-applicable
    // reading waits for a positive client-only test (GitLab #3065); until then the row keeps the behaviour it has on main.
    title: isWorkspace ? `M9 N/A — non-SSR SPA workspace (${scope})` : "M9 N/A — non-SSR SPA",
    severity: "Info",
    confidence: "N/A",
    category: "Performance",
    taxonomy: "M9 — Not applicable (non-Next SPA)",
    location: scope,
    status: "Open",
    evidence: `${subject} framework detected as \`${framework}\` — a non-Next single-page app. M9's App Router checks (SSR browser-API misuse, server→client leak, \`server-only\` guard, Server Action auth/validation, cache/dynamic-rendering) all assume Next.js server-rendering by default and do not apply: a Vite/SPA build has no SSR render path, no Server Actions, and no RSC server→client boundary.`,
    impact: "M9 App Router coverage is not applicable to this scope. Recorded explicitly so the absence of M9 findings reads as 'not applicable here', not 'assessed and clean'.",
    fix: "None — informational. If this target is in fact a Next.js app, verify framework detection (its `vite.config` / package.json `next` dependency).",
    value: 1,
    ease: 5,
    safety: 5,
    precisionTier: "high",
  };
}

// --- Recognised-but-unsupported framework coverage note (#872) ----------------
//
// Remix / React Router 7 / TanStack Start / Astro / SvelteKit / Nuxt all have a boundary and
// rendering model of their own, and none of it is the one M9 reads. Before #872 they resolved to
// `vite` (if they declared it) or `other` — and `other` ran the whole Next-shaped pass over them,
// producing false-premise findings, while their actual surface went unassessed AND unmentioned.
// Suppress the pass and say so, naming the framework: the report must never let `other` read as
// "analysed and clean" (the coverage-guard principle in CLAUDE.md).
function unsupportedFrameworkNote(nextId: NextId, framework: TargetFramework, scope: string): Finding {
  const label = FRAMEWORK_LABELS[framework];
  const subject = scope === "(whole target)" ? "Target" : `Workspace \`${scope}\``;
  return {
    id: nextId(),
    // The framework has a server/client boundary of its own that no M9 check reads, and the pass was suppressed: the step did not run here (GitLab #3046).
    coverageClass: "core-not-run",
    title: `M9 not assessed — ${label} (framework not supported)`,
    severity: "Info",
    confidence: "N/A",
    category: "Performance",
    taxonomy: "M9 — Not assessed (framework unsupported)",
    location: scope,
    status: "Open",
    evidence: `${subject} framework detected as ${label}. Every M9 check is Next.js App Router-specific — the RSC server→client boundary, \`"use server"\` actions, the \`server-only\` guard, route segment config and the Full Route Cache. ${label} has its own routing, data-loading and boundary model that none of these detectors reads, so the pass was SUPPRESSED rather than run (running it would produce false-premise findings, the #575 failure).`,
    impact: `Boundary/rendering coverage for this scope is missing, not clean: ${label}'s own data-loading and boundary surface was not analysed. Recorded explicitly so the absence of M9 findings reads as "not assessed here".`,
    fix: `None — informational. Review ${label}'s server/client boundary and data-loading by hand; if this target is in fact a Next.js app, verify framework detection (its package.json \`next\` dependency / next.config).`,
    value: 1,
    ease: 5,
    safety: 5,
    precisionTier: "high",
  };
}

// What M9 emits for a scope it cannot analyse: the Vite/SPA path keeps its own note plus the one
// SPA-specific check that DOES apply there (#627); every other recognised framework gets the
// not-assessed row alone.
function unanalysableFramework(files: SourceInput[], nextId: NextId, framework: TargetFramework, scope: string): Finding[] {
  if (framework !== "vite") return [unsupportedFrameworkNote(nextId, framework, scope)];
  return [nonSsrSpaCoverageNote(nextId, framework, scope), ...detectSpaRootErrorBoundary(files, nextId, scope)];
}

// --- SPA root error-boundary absence [LOW] — Vite/SPA resilience (#627) -------
//
// A Vite/SPA entry mounts the React root (`createRoot(el).render(<App/>)`, or the React 17
// `ReactDOM.render(<App/>, el)`) with no error boundary anywhere in the app. Unlike a Next app —
// which has a framework-level boundary (`error.tsx`) — a bare SPA has none, so an unhandled render
// error unmounts the whole tree and blanks the screen. Runs ONLY on the Vite/SPA scope the rest of
// the M9 pass is suppressed on (this entry-mount + no-boundary shape is SPA-specific).
//
// Precision (absence detection errs toward silence): fires only when the scope has a root-mount AND
// no error boundary of any recognised form — a hand-rolled boundary class (componentDidCatch /
// getDerivedStateFromError), a `react-error-boundary` import, a `<…ErrorBoundary>` element, or a
// `withErrorBoundary` wrapper. Any boundary present anywhere in the scope suppresses the finding,
// even one that doesn't demonstrably wrap the root — a false negative is preferable to flagging an
// app that already has a boundary.
const ERROR_BOUNDARY_LIFECYCLE = /^(componentDidCatch|getDerivedStateFromError)$/;

function isCreateRootCall(node: ts.Expression): boolean {
  return (
    ts.isCallExpression(node) &&
    ((ts.isIdentifier(node.expression) && node.expression.text === "createRoot") ||
      (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "createRoot"))
  );
}

function isJsxNode(node: ts.Node): boolean {
  return ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node);
}

// The root-mount call: `createRoot(...).render(<jsx>)` (React 18) or `ReactDOM.render(<jsx>, el)`
// (React 17). A JSX first argument is what separates a React root mount from any other `.render()`.
function findSpaRootMount(sf: ts.SourceFile): ts.Node | undefined {
  let hit: ts.Node | undefined;
  const visit = (node: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "render") {
      const receiver = node.expression.expression;
      const firstArg = node.arguments[0];
      if (firstArg && isJsxNode(firstArg)) {
        if (isCreateRootCall(receiver)) hit = node;
        else if (ts.isIdentifier(receiver) && /^ReactDOM?$/i.test(receiver.text) && node.arguments.length >= 2) hit = node;
      }
      if (hit) return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return hit;
}

function fileHasErrorBoundary(sf: ts.SourceFile): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === "react-error-boundary") {
      found = true;
    } else if (ts.isClassLike(node) && node.members.some((m) => m.name !== undefined && ts.isIdentifier(m.name) && ERROR_BOUNDARY_LIFECYCLE.test(m.name.text))) {
      found = true;
    } else if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) && /ErrorBoundary$/.test(node.tagName.getText(sf))) {
      found = true;
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (name === "withErrorBoundary") found = true;
    }
    if (!found) ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

function detectSpaRootErrorBoundary(files: SourceInput[], nextId: NextId, scope: string): Finding[] {
  const sources = files.map((f) => ({ path: f.path, sf: parse(f.path, f.text) }));
  if (sources.some(({ sf }) => fileHasErrorBoundary(sf))) return [];
  for (const { path, sf } of sources) {
    const mount = findSpaRootMount(sf);
    if (!mount) continue;
    const where = scope === "(whole target)" ? "this SPA" : `workspace \`${scope}\``;
    return [
      {
        id: nextId(),
        title: "SPA mounts its root with no top-level error boundary",
        severity: "Low",
        confidence: "Review",
        category: "Reliability",
        taxonomy: "M9 — SPA missing root error boundary",
        location: loc(path, sf, mount),
        status: "Open",
        evidence: `${path} mounts the React root here, and no error boundary (an error-boundary class, a react-error-boundary import, an <ErrorBoundary> element, or a withErrorBoundary wrapper) appears anywhere in ${where}. A Vite/SPA build has no framework-level boundary (no Next.js error.tsx) to fall back on.`,
        impact: "An unhandled error thrown while rendering any component unmounts the whole React tree and leaves the user a blank white screen, with no fallback UI and no recovery path.",
        fix: "Wrap the mounted root (or the top-level <App/>) in a React error boundary that renders a fallback UI.",
        precisionTier: "review",
        value: 3,
        ease: 4,
        safety: 5,
      },
    ];
  }
  return [];
}

// --- Unbounded / self-calling route or edge fn [MED] (#843) -----------------
//
// The M9 brief's "UNBOUNDED / SELF-CALLING ROUTE OR EDGE FN" surface (briefs/scan-extras.txt): an
// API route / edge function whose handler either loops forever or fetches its own URL → runaway
// compute, cost, and timeouts. Two precise AST shapes, both scoped to server request handlers
// (route.ts(x), pages/api, middleware.ts, or any file declaring `runtime = "edge"`):
//   1. UNBOUNDED LOOP: `while (true)` / `while (1)` / `for (;;)` / `do … while (true)` whose body
//      contains NO break/return/throw anywhere — a loop that provably never terminates. A break in
//      a NESTED loop wouldn't terminate the outer one, so counting any break/return/throw as
//      "bounded" only ever errs toward SILENCE (a false negative), never a false positive.
//   2. SELF-REFERENTIAL FETCH: `fetch(…)` whose argument subtree reads the incoming request's own
//      URL (`request.url` / `req.url` / `.nextUrl`) — the handler calling back into itself.
// #1262 adds the brief's THIRD item, uncapped retry/fan-out, as two more AST shapes plus a
// disclosure row for what neither reaches (detectUncappedRetryFanOut / uncappedRetryScopeNote
// below). The comment this replaced called that item "past a precise mechanical rule" and left it
// out of the report entirely — the technical claim was never tested and the report said nothing.
const ROUTE_HANDLER_FILE = /(^|\/)(route\.[cm]?[jt]sx?|middleware\.[cm]?[jt]sx?)$|(^|\/)pages\/api\//;

function declaresEdgeRuntime(sf: ts.SourceFile): boolean {
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt) || !stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.name.text === "runtime" && decl.initializer && ts.isStringLiteral(decl.initializer) && decl.initializer.text === "edge") {
        return true;
      }
    }
  }
  return false;
}

function isRouteOrEdgeHandler(path: string, sf: ts.SourceFile): boolean {
  return ROUTE_HANDLER_FILE.test(path) || declaresEdgeRuntime(sf);
}

function isTruthyLiteral(expr: ts.Expression): boolean {
  return expr.kind === ts.SyntaxKind.TrueKeyword || (ts.isNumericLiteral(expr) && expr.text !== "0");
}

// An always-true loop header: `while (true)` / `while (1)` / `do … while (true)` / `for (;;)`
// (or `for (…; ; …)` — an omitted condition). The header is the whole story; the body decides
// whether it is actually unbounded (bodyHasEscape below).
function isAlwaysTrueLoop(node: ts.Node): node is ts.WhileStatement | ts.DoStatement | ts.ForStatement {
  if ((ts.isWhileStatement(node) || ts.isDoStatement(node)) && isTruthyLiteral(node.expression)) return true;
  return ts.isForStatement(node) && node.condition === undefined;
}

// Any break/return/throw anywhere in the subtree. A conservative over-count: a break belonging to
// a nested loop doesn't terminate this one, so treating it as an escape only suppresses findings.
function bodyHasEscape(body: ts.Node): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isBreakStatement(node) || ts.isReturnStatement(node) || ts.isThrowStatement(node)) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(body);
  return found;
}

// A fetch(…) whose argument subtree reads the request's own URL — `request.url`, `req.url`, or
// anything off `.nextUrl`. That is the handler calling back into its own route.
function isSelfReferentialFetch(node: ts.CallExpression): boolean {
  if (!ts.isIdentifier(node.expression) || node.expression.text !== "fetch") return false;
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isPropertyAccessExpression(n)) {
      if (n.name.text === "nextUrl") found = true;
      else if (n.name.text === "url" && ts.isIdentifier(n.expression) && /^req(uest)?$/.test(n.expression.text)) found = true;
    }
    if (!found) ts.forEachChild(n, visit);
  };
  for (const arg of node.arguments) visit(arg);
  return found;
}

function detectUnboundedRouteOrEdge(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (!isRouteOrEdgeHandler(path, sf)) continue;

    const visit = (node: ts.Node) => {
      if (isAlwaysTrueLoop(node) && !bodyHasEscape(node.statement)) {
        findings.push(
          makeFinding(nextId, {
            title: `Unbounded loop in a route/edge handler`,
            severity: "Medium",
            confidence: "Likely",
            category: "Performance",
            taxonomy: "M9 — Unbounded/self-calling route or edge fn",
            location: loc(path, sf, node),
            evidence: `\`${redactedSourceText(node, sf, 60)}\` never terminates — its body has no \`break\`, \`return\`, or \`throw\`. Route/edge handlers run per request under a wall-clock limit.`,
            impact: "The handler spins until the platform kills it (timeout/OOM), burning compute on every request and never returning a response — a self-inflicted denial of service and a runaway bill.",
            fix: "Add a terminating condition (a counter/pagination bound, a `break`, or a timeout) so the loop provably ends.",
            value: 4,
            ease: 3,
            safety: 4,
          }),
        );
      }
      if (ts.isCallExpression(node) && isSelfReferentialFetch(node)) {
        findings.push(
          makeFinding(nextId, {
            title: `Route/edge handler fetches its own request URL`,
            severity: "Medium",
            confidence: "Likely",
            category: "Performance",
            taxonomy: "M9 — Unbounded/self-calling route or edge fn",
            location: loc(path, sf, node),
            evidence: `\`${redactedSourceText(node, sf, 80)}\` fetches the incoming request's own URL from inside the handler — the route calls back into itself.`,
            impact: "Each invocation triggers another invocation: an unbounded recursive fan-out that multiplies compute and cost with every hop until the platform's concurrency or timeout limit trips.",
            fix: "Call the underlying function/data source directly instead of re-fetching this route's own URL; if a redirect/proxy is intended, target a different endpoint.",
            value: 4,
            ease: 3,
            safety: 4,
          }),
        );
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return findings;
}

// --- Uncapped retry / fan-out [MED] (#843 remainder, #1262) -----------------
//
// The M9 brief's third "unbounded route" item. #857 shipped the other two and recorded this one's
// absence in a source comment only, so a client's report said nothing about it either way. Two AST
// shapes, both scoped to the same route/edge handlers the sibling check uses:
//
//   1. UNCAPPED RETRY — a loop that re-issues a network/DB call on failure (an outbound call plus a
//      `catch` in the same loop body) whose attempt count has no resolvable cap: `while (true)`, or
//      a `for` whose bound is a value from the request rather than a literal/const. The bounded
//      forms (`i < 3`, `i < MAX_RETRIES` where MAX_RETRIES is a numeric const, `i < rows.length`)
//      resolve and stay silent.
//   2. UNCAPPED FAN-OUT — `Promise.all(xs.map(…))` (or allSettled) whose callback issues an
//      outbound call and whose `xs` roots in the REQUEST (a handler parameter, a parsed body, a
//      query param), with no `.slice(…)` bound and no length guard. One request then buys the
//      client N concurrent outbound calls.
//
// What these two do NOT reach is disclosed by uncappedRetryScopeNote below, with counts — see it
// for the bound. Both shapes require an outbound call in the loop/callback, so an in-memory loop is
// never a finding.

const RETRY_LIBRARY = /^(p-retry|async-retry|retry|axios-retry|exponential-backoff|promise-retry|cockatiel|p-limit|bottleneck)$/;

// An outbound call: `fetch(…)` or a DB query chain. The unit that makes a loop or a fan-out cost
// something per iteration.
function hasOutboundCall(node: ts.Node): boolean {
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isCallExpression(n) && ((ts.isIdentifier(n.expression) && n.expression.text === "fetch") || isDbQueryChain(n))) {
      found = true;
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

function hasCatch(node: ts.Node): boolean {
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isCatchClause(n)) {
      found = true;
      return;
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "catch") {
      found = true;
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

// Numeric constants declared anywhere in the file, so `for (let i = 0; i < MAX_RETRIES; i++)` with
// `const MAX_RETRIES = 3` reads as capped.
function numericConstNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isNumericLiteral(node.initializer)) {
      names.add(node.name.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return names;
}

// Whether a loop header carries a bound this pass can resolve: a comparison against a numeric
// literal, a numeric const, or a `.length`. `&&` is capped if EITHER side caps (either one ends the
// loop); `||` only if BOTH do (the loop runs while either holds).
function conditionIsCapped(cond: ts.Expression, consts: ReadonlySet<string>): boolean {
  if (!ts.isBinaryExpression(cond)) return false;
  if (cond.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return conditionIsCapped(cond.left, consts) || conditionIsCapped(cond.right, consts);
  if (cond.operatorToken.kind === ts.SyntaxKind.BarBarToken) return conditionIsCapped(cond.left, consts) && conditionIsCapped(cond.right, consts);
  const bound = cond.right;
  if (ts.isNumericLiteral(bound)) return true;
  if (ts.isIdentifier(bound) && consts.has(bound.text)) return true;
  return ts.isPropertyAccessExpression(bound) && bound.name.text === "length";
}

// Whether a loop's attempt count is bounded by something this pass can see. Anything that is not a
// recognised loop header is treated as CAPPED — the shape must be proven unbounded to fire.
//
// #1440: this used to accept only a LITERAL-true while-condition, so the canonical uncapped retry —
// `while (!done) { try { await fetch(url) } catch {} }` — was never assessed at all, and was not
// named in the scope row either. A while/do condition now resolves exactly as a `for` condition
// does. The header is all this reads: a loop bounded by a counter the BODY updates reads as
// uncapped, which is the fail-loud direction and is stated in the finding's own evidence.
function retryLoopIsUncapped(node: ts.Node, consts: ReadonlySet<string>): boolean {
  if (ts.isWhileStatement(node) || ts.isDoStatement(node)) {
    return isTruthyLiteral(node.expression) || !conditionIsCapped(node.expression, consts);
  }
  if (!ts.isForStatement(node)) return false;
  const cond = node.condition;
  if (cond === undefined) return true; // `for (;;)`
  return !conditionIsCapped(cond, consts);
}

// Names whose value comes from the incoming request: the handler's own parameters, and anything
// bound from a request read (`await request.json()`, `req.body`, `searchParams.get(…)`, `params`).
// Deliberately narrow — the fan-out shape fires only on a collection the CLIENT sizes.
const REQUEST_READ = /\breq(uest)?\b|\bsearchParams\b|\bparams\b|\.body\b|\bformData\b/;

function collectRequestDerivedNames(fn: ts.Node, sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  for (const p of (fn as ts.SignatureDeclarationBase).parameters ?? []) {
    if (ts.isIdentifier(p.name)) names.add(p.name.text);
    else if (ts.isObjectBindingPattern(p.name)) for (const el of p.name.elements) if (ts.isIdentifier(el.name)) names.add(el.name.text);
  }
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const text = node.initializer.getText(sf);
      const root = ts.isExpression(node.initializer) ? rootIdentifier(node.initializer) : undefined;
      if (REQUEST_READ.test(text) || (root !== undefined && names.has(root))) {
        if (ts.isIdentifier(node.name)) names.add(node.name.text);
        else if (ts.isObjectBindingPattern(node.name)) for (const el of node.name.elements) if (ts.isIdentifier(el.name)) names.add(el.name.text);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(fn);
  return names;
}

interface FanOut {
  node: ts.CallExpression;
  collection: string;
}

// `Promise.all(xs.map(cb))` / `Promise.allSettled(...)` where cb makes an outbound call. Returns the
// collection's root name so the caller can ask whether the CLIENT controls its length.
function asFanOut(node: ts.Node): FanOut | undefined {
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return undefined;
  if (!/^(all|allSettled)$/.test(node.expression.name.text)) return undefined;
  if (!ts.isIdentifier(node.expression.expression) || node.expression.expression.text !== "Promise") return undefined;
  const arg = node.arguments[0];
  if (!arg || !ts.isCallExpression(arg) || !ts.isPropertyAccessExpression(arg.expression) || !/^(map|flatMap)$/.test(arg.expression.name.text)) return undefined;
  const cb = arg.arguments[0];
  if (!cb || !hasOutboundCall(cb)) return undefined;
  const receiver = arg.expression.expression;
  // A `.slice(…)`/`.splice(…)` anywhere in the receiver chain IS the cap — the shape is bounded.
  if (/\.(slice|splice)\s*\(/.test(receiver.getText())) return undefined;
  const collection = rootIdentifier(receiver);
  return collection === undefined ? undefined : { node, collection };
}

function enclosingHandler(node: ts.Node): ts.Node | undefined {
  return ts.findAncestor(node, (a) => ts.isFunctionDeclaration(a) || ts.isFunctionExpression(a) || ts.isArrowFunction(a) || ts.isMethodDeclaration(a)) ?? undefined;
}

// The retry loop's header for its evidence, through the shared redaction step (GitLab #1959).
function loopHeader(node: ts.ForStatement | ts.WhileStatement | ts.DoStatement, sf: ts.SourceFile): string {
  const header = ts.isForStatement(node) ? node.condition : node.expression;
  return header === undefined ? "(none)" : redactedSourceText(header, sf, 200);
}

function detectUncappedRetryFanOut(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (!isRouteOrEdgeHandler(path, sf)) continue;
    const consts = numericConstNames(sf);

    const visit = (node: ts.Node) => {
      if ((ts.isForStatement(node) || ts.isWhileStatement(node) || ts.isDoStatement(node)) && hasOutboundCall(node.statement) && hasCatch(node.statement) && retryLoopIsUncapped(node, consts)) {
        findings.push(
          makeFinding(nextId, {
            title: `Retry loop with no attempt cap in a route/edge handler`,
            severity: "Medium",
            confidence: "Likely",
            category: "Performance",
            taxonomy: "M9 — Uncapped retry/fan-out",
            location: loc(path, sf, node),
            evidence: `\`${redactedSourceText(node, sf, 70)}\` re-issues an outbound call after catching a failure, and its attempt count resolves to no literal or constant bound in this file — the loop header is \`${loopHeader(node, sf)}\`. Scope of this check: it reads the loop HEADER only, so a counter or flag the body updates on each attempt could still bound this loop and this rule would not see it (#1440).`,
            impact: "A dependency that is down or rate-limiting turns every request into an unbounded retry storm: the handler holds its slot until the platform timeout, amplifies load onto the failing dependency, and multiplies the bill exactly when the system is least healthy.",
            fix: "Cap the attempts with a literal/const maximum and back off between them (or delegate to a retry helper configured with a maxAttempts).",
            value: 4,
            ease: 4,
            safety: 4,
          }),
        );
      }
      const fanOut = asFanOut(node);
      if (fanOut) {
        const handler = enclosingHandler(node);
        const requestDerived = handler ? collectRequestDerivedNames(handler, sf) : new Set<string>();
        if (requestDerived.has(fanOut.collection)) {
          findings.push(
            makeFinding(nextId, {
              title: `Request-sized fan-out of outbound calls in a route/edge handler`,
              severity: "Medium",
              confidence: "Likely",
              category: "Performance",
              taxonomy: "M9 — Uncapped retry/fan-out",
              location: loc(path, sf, node),
              evidence: `\`${redactedSourceText(node, sf, 80)}\` issues one outbound call per element of \`${fanOut.collection}\`, which comes from the incoming request, with no \`.slice(…)\`/\`.splice(…)\` bound on the mapped expression. Scope of this check: it reads the mapped expression only, so a length check or early return elsewhere in the handler would also bound the fan-out and this rule cannot see one.`,
              impact: "The caller chooses how many outbound calls one request makes: a large array multiplies compute, connections and third-party spend per request, and is a ready-made amplification vector against both this service and whatever it calls.",
              fix: "Validate the collection's length against a maximum before the map (rejecting oversized input), and/or bound concurrency with a limiter and chunk the work.",
              value: 4,
              ease: 4,
              safety: 4,
            }),
          );
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return findings;
}

// The disclosure half of #1262. The two shapes above are what a precise AST rule reaches; the
// sub-shapes it does not are named here WITH THEIR COUNT ON THIS TARGET, so the row carries a
// measured population rather than a hypothetical bound, and its absence from the report can never
// read as "assessed and clean". Emitted whenever the target has route/edge handlers at all.
//
// #1440 audited this list for exhaustiveness and found it was not: the canonical
// `while (!done) { try { await fetch(url) } catch {} }` was neither detected NOR named here, so the
// row read as complete while omitting a class — the failure the disclosure family exists to
// prevent, occurring inside a disclosure row. That class is now DETECTED (retryLoopIsUncapped), and
// the bound it leaves behind — a loop bounded in the BODY rather than the header — is named as (4)
// with its count, in the direction it errs.
function uncappedRetryScopeNote(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  let handlers = 0;
  let retryLibFiles = 0;
  let unscopedFanOuts = 0;
  let headerOnlyBounds = 0;
  for (const [path, sf] of sources) {
    if (!isRouteOrEdgeHandler(path, sf)) continue;
    handlers += 1;
    const consts = numericConstNames(sf);
    const importsRetryLib = sf.statements.some((s) => ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) && RETRY_LIBRARY.test(s.moduleSpecifier.text));
    if (importsRetryLib) retryLibFiles += 1;
    const visit = (node: ts.Node) => {
      const fanOut = asFanOut(node);
      if (fanOut) {
        const handler = enclosingHandler(node);
        const requestDerived = handler ? collectRequestDerivedNames(handler, sf) : new Set<string>();
        if (!requestDerived.has(fanOut.collection)) unscopedFanOuts += 1;
      }
      // The retry loops REPORTED above whose header is not a literal-true — the ones whose real cap,
      // if any, would live in the body this pass does not read.
      if (
        (ts.isForStatement(node) || ts.isWhileStatement(node) || ts.isDoStatement(node)) &&
        hasOutboundCall(node.statement) &&
        hasCatch(node.statement) &&
        retryLoopIsUncapped(node, consts) &&
        !isAlwaysTrueLoop(node)
      ) {
        headerOnlyBounds += 1;
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  if (handlers === 0) return [];
  // The class is read from the two counted populations this pass could not judge; the title, the first sentence of the evidence and the
  // impact say what that class says, so a row that declares a method limit never reads as partially assessed (GitLab #3104).
  const partial = retryLibFiles + unscopedFanOuts > 0;
  return [
    {
      id: nextId(),
      // The two counted sub-shapes are populations this pass could not judge; with both at zero the row states the method's limits only (GitLab #3037).
      coverageClass: partial ? "core-not-run" : "method-limit",
      title: partial ? `M9 partially assessed — uncapped retry/fan-out (${handlers} route/edge handler${handlers === 1 ? "" : "s"})` : `M9 uncapped retry/fan-out — ${handlers} route/edge handler${handlers === 1 ? "" : "s"} checked, limits of the method counted`,
      severity: "Info",
      confidence: "N/A",
      category: "Performance",
      taxonomy: "M9 — Uncapped retry/fan-out — scope",
      location: "(whole target)",
      status: "Open",
      evidence: `${handlers} route/edge handler${handlers === 1 ? " was" : "s were"} checked for two uncapped shapes: a retry loop whose attempt count resolves to no literal/const bound in its header (\`while (true)\`, \`while (!done)\`, \`for (let i = 0; i < attempts; i++)\` alike), and a \`Promise.all(xs.map(…))\` fan-out over a request-sized collection. ${partial ? "FOUR sub-shapes were NOT fully assessed" : "FOUR sub-shapes are limits of this pass's method"}, counted here on this target: (1) retries delegated to a retry/backoff/concurrency library, whose cap lives in a config object this pass does not read — ${retryLibFiles} handler file${retryLibFiles === 1 ? " imports" : "s import"} one; (2) fan-out over a collection this pass could not tie to the request (typically a DB read of unbounded size) — ${unscopedFanOuts} such site${unscopedFanOuts === 1 ? "" : "s"}, left unflagged to hold precision; (3) retry by RECURSION (a helper calling itself on failure) rather than by a loop — no loop node exists to bound, and no count is available for it; (4) a loop whose real cap lives in the BODY (a counter incremented then \`break\`-ed on, a flag the catch sets) rather than in the header — this pass reads the header only, so it errs LOUD and reports such a loop as uncapped: ${headerOnlyBounds} of the retry loops reported above ${headerOnlyBounds === 1 ? "has" : "have"} a non-literal header and may carry a body-side bound.`,
      impact: partial
        ? "These four sub-shapes are not fully assessed on this target. Recorded explicitly with their counts so the absence of a retry/fan-out finding reads as 'partially assessed', not 'assessed and clean'."
        : "No retry library import and no unscoped fan-out was counted on this target, which are the populations this pass could not judge; what it does not reach are limits of its method, counted in the evidence. Recorded so the absence of a retry/fan-out finding reads as 'a limit of the method', not 'assessed and clean'.",
      fix: "None — informational. Review the counted sites by hand: confirm each library retry declares a maximum-attempts option, each unscoped fan-out runs over a collection whose size the service controls, and each header-unbounded loop reported above really does terminate on the failure path.",
      value: 1,
      ease: 5,
      safety: 5,
      precisionTier: "high",
    },
  ];
}

// --- Route segment config & missing Suspense [MED] (#846) -------------------
//
// Next.js route segment config (`export const dynamic / revalidate / fetchCache / runtime`) governs
// how a route renders and caches. Two failure modes carry real correctness/security weight:
//   (a) `dynamic = "force-static"` on a route that reads auth/session or a dynamic API — the
//       personalized page is frozen into the static cache and served to everyone (stale, and a
//       cross-user isolation bug), or would build-error on the dynamic read.
//   (b) contradictory config — `force-dynamic` with a positive `revalidate` (revalidate is dead),
//       or `force-static` with `revalidate = 0` (force-static caches forever) — a config whose two
//       halves cancel, so the author's intent is silently not what ships.
// Separately, a page that reads a dynamic API and fetches data with NO `<Suspense>` boundary
// forgoes streaming/PPR: the whole route blocks on the dynamic work instead of streaming a static
// shell first.
const ROUTE_SEGMENT_FILE = /\/(page|layout|route)\.[cm]?[jt]sx?$/;

function isAppRouterRouteSegmentPath(path: string): boolean {
  return ROUTE_SEGMENT_FILE.test(path);
}

interface SegmentConfig {
  dynamic?: string;
  dynamicNode?: ts.Node;
  revalidate?: number | "false";
  revalidateNode?: ts.Node;
}

function collectSegmentConfig(sf: ts.SourceFile): SegmentConfig {
  const cfg: SegmentConfig = {};
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt) || !stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
      if (decl.name.text === "dynamic" && ts.isStringLiteral(decl.initializer)) {
        cfg.dynamic = decl.initializer.text;
        cfg.dynamicNode = decl.initializer;
      } else if (decl.name.text === "revalidate") {
        if (ts.isNumericLiteral(decl.initializer)) {
          cfg.revalidate = Number(decl.initializer.text);
          cfg.revalidateNode = decl.initializer;
        } else if (decl.initializer.kind === ts.SyntaxKind.FalseKeyword) {
          cfg.revalidate = "false";
          cfg.revalidateNode = decl.initializer;
        }
      }
    }
  }
  return cfg;
}

function detectRouteSegmentConfig(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    if (!isAppRouterRouteSegmentPath(path)) continue;
    const cfg = collectSegmentConfig(sf);
    if (cfg.dynamic === undefined && cfg.revalidate === undefined) continue;

    if (cfg.dynamic === "force-static") {
      const dyn = readsDynamicApi(sf);
      const authed = AUTH_PATTERN.test(sf.text);
      if (dyn || authed) {
        const why = dyn ? "reads a dynamic API (cookies/headers/searchParams)" : "checks the caller's session/auth";
        findings.push(
          makeFinding(nextId, {
            title: `\`dynamic = "force-static"\` on a route that ${dyn ? "reads dynamic data" : "is auth-gated"}`,
            severity: "High",
            confidence: "Review",
            category: "Security",
            taxonomy: "M9 — Unsafe route segment config",
            location: loc(path, sf, cfg.dynamicNode ?? sf),
            evidence: `This route sets \`export const dynamic = "force-static"\` yet ${why}. Force-static renders once at build and serves the same cached HTML to every request.`,
            impact: "A personalized/auth-scoped page is frozen into the static cache and served to all users — stale at best, one user's data leaking to others at worst — or the build errors on the dynamic read.",
            fix: `Remove \`force-static\` (let the route render dynamically), or if the page really is public and static, stop reading the per-request/auth data here.`,
            value: 5,
            ease: 4,
            safety: 4,
          }),
        );
      }
    }

    const conflict =
      cfg.dynamic === "force-dynamic" && typeof cfg.revalidate === "number" && cfg.revalidate > 0
        ? `\`dynamic = "force-dynamic"\` never caches, so \`revalidate = ${cfg.revalidate}\` is dead config`
        : cfg.dynamic === "force-static" && cfg.revalidate === 0
          ? `\`dynamic = "force-static"\` caches indefinitely, so \`revalidate = 0\` (always revalidate) is contradictory`
          : undefined;
    if (conflict) {
      findings.push(
        makeFinding(nextId, {
          title: `Conflicting route segment config (\`dynamic\` vs \`revalidate\`)`,
          severity: "Medium",
          confidence: "Review",
          category: "Performance",
          taxonomy: "M9 — Conflicting route segment config",
          location: loc(path, sf, cfg.revalidateNode ?? cfg.dynamicNode ?? sf),
          evidence: `${conflict} — the two settings cancel, so this route does not render/cache the way the config reads.`,
          impact: "The route's actual caching behaviour is not what the config states, so a perf/freshness decision is silently ineffective.",
          fix: "Keep the setting that expresses the intent and remove the one it overrides.",
          value: 3,
          ease: 5,
          safety: 5,
        }),
      );
    }
  }
  return findings;
}

function fileHasSuspense(sf: ts.SourceFile): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      const tag = node.tagName.getText(sf);
      if (tag === "Suspense" || tag.endsWith(".Suspense")) found = true;
    }
    if (!found) ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

function hasAsyncDataFetch(sf: ts.SourceFile): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isAwaitExpression(node) && ts.isCallExpression(node.expression)) {
      const call = node.expression;
      if (isDbQueryChain(call) || (ts.isIdentifier(call.expression) && call.expression.text === "fetch")) found = true;
    }
    if (!found) ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

function detectMissingSuspenseBoundary(sources: Map<string, ts.SourceFile>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const [path, sf] of sources) {
    if (isAppRouterClientSource(sf)) continue;
    if (!isAppRouterPageLayoutPath(path)) continue;
    // Only meaningful when a dynamic read AND real async data-fetching coexist with no boundary —
    // that's the case where a static shell could stream while the dynamic data resolves.
    if (!readsDynamicApi(sf) || !hasAsyncDataFetch(sf) || fileHasSuspense(sf)) continue;

    findings.push(
      makeFinding(nextId, {
        title: `Dynamic read + data fetch with no <Suspense> boundary`,
        severity: "Low",
        confidence: "Review",
        category: "Performance",
        taxonomy: "M9 — Missing Suspense boundary",
        location: path,
        evidence: `${path} reads a dynamic API and awaits data yet renders no \`<Suspense>\` boundary — the whole route blocks on the dynamic work instead of streaming a static shell first.`,
        impact: "Without a Suspense boundary the route can't partially prerender or stream: the user waits for all server data before seeing anything, and the static parts can't be cached separately.",
        fix: "Wrap the dynamic-data subtree in a `<Suspense fallback={…}>` boundary so the static shell renders immediately and the dynamic part streams in.",
        value: 3,
        ease: 3,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- Non-Supabase data-layer coverage (#844) --------------------------------
//
// The three data-layer checks — server→client leak, unsafe/missing cache config, data-fetching
// waterfall — key on Supabase call shapes (`.from().select()`, `.insert/.update/.upsert/.delete/
// .rpc`). On a Prisma/Drizzle/raw-SQL target those shapes never appear, so the checks find nothing
// AND say nothing — a silent third of M9 gone on the Prisma support Harvey now advertises (#756).
// When the data layer is a recognized non-Supabase ORM we skip those three checks and emit one
// explicit "not assessed — ORM/data-layer unsupported" row each, so the absence reads as a
// disclosed limitation, not a clean bill of health (the coverage-guard principle in CLAUDE.md).
//
// `orm` (from detectOrm) names the layer; callers that don't detect one fall back to the same
// dependency-list recogniser. A genuinely unknown/no-DB target draws nothing — the note fires only
// on a POSITIVELY identified non-Supabase data access, never on a plain app that simply has no
// queries. A raw-SQL target (node-postgres/postgres.js and friends, no ORM at all) is that same
// positive signal via its declared driver dependency — the #861 remainder of #844.
const DATA_LAYER_CHECKS: { taxonomy: string; check: string }[] = [
  { taxonomy: "M9 — Server→client data leak", check: "server→client data leak (full DB row passed to a Client Component)" },
  { taxonomy: "M9 — Unsafe/missing cache config", check: "unsafe/missing cache config on data-fetching routes" },
  { taxonomy: "M9 — Data-fetching waterfall", check: "data-fetching waterfall (independent sequential queries)" },
];

function nonSupabaseDataLayer(orm: TargetOrm | undefined, files: SourceInput[]): string | undefined {
  const pkg = files.find((f) => /(^|\/)package\.json$/.test(f.path))?.text;
  // With no detected `orm` (tests/legacy callers) fall back to the dependency list, which resolves
  // Supabase ahead of everything else exactly as detectOrm does — a Supabase app that also ships
  // `pg`/Drizzle keeps its real Supabase-shaped checks instead of trading them for a not-assessed row.
  const layer = orm && orm !== "unknown" ? orm : recogniseDataLayer(pkg);
  if (layer === "supabase" || layer === "unknown") return undefined;
  if (layer === "raw-sql") {
    const driver = rawSqlDriver(pkg);
    return driver ? `raw SQL (${driver})` : ORM_LABELS["raw-sql"];
  }
  return ORM_LABELS[layer];
}

function dataLayerNotAssessed(nextId: NextId, layer: string, scope: string): Finding[] {
  return DATA_LAYER_CHECKS.map(({ taxonomy, check }) => ({
    id: nextId(),
    // Emitted only for a positively identified non-Supabase data layer, whose queries the Supabase-shaped matcher does not read: the check was skipped (GitLab #3046).
    coverageClass: "core-not-run" as const,
    title: `M9 not assessed — ${check} (data layer: ${layer})`,
    severity: "Info" as const,
    confidence: "N/A" as const,
    category: "Performance" as const,
    taxonomy: `${taxonomy} — not assessed`,
    location: scope,
    status: "Open" as const,
    evidence: `This check recognizes Supabase call shapes (\`.from().select()\`, \`.insert/.update/.upsert/.delete/.rpc\`), but the target's data layer is \`${layer}\`. It was NOT assessed rather than reported clean — a Prisma/Drizzle/raw-SQL query is invisible to the current Supabase-shaped matcher.`,
    impact: "This M9 data-layer surface is unassessed on this target. Recorded explicitly so its absence reads as 'not assessed here', not 'assessed and clean'.",
    fix: `None — informational. Manual review still applies; native ${layer} support for this check is tracked follow-up.`,
    value: 1,
    ease: 5,
    safety: 5,
    precisionTier: "high" as const,
  }));
}

function parsedAppRouterProduct(files: readonly SourceInput[]): Map<string, ts.SourceFile> {
  return new Map(appRouterProductFiles(files).map((file) => [file.path, parse(file.path, file.text)]));
}

/** Client roots are the production entry population for Next's two server→client boundary classes. */
export function appRouterClientRootFiles(files: readonly SourceInput[]): SourceInput[] {
  return appRouterProductFiles(files).filter((file) => isAppRouterClientSource(parse(file.path, file.text)));
}

/** Missing-server-only is meaningful only with a client root and a non-exempt server candidate. */
export function appRouterMissingServerOnlyFiles(files: readonly SourceInput[]): SourceInput[] {
  const product = appRouterProductFiles(files);
  if (isPagesRouterOnly(product) || appRouterClientRootFiles(product).length === 0) return [];
  return product.filter((file) => isMissingServerOnlyCandidate(file.path, parse(file.path, file.text)));
}

export function appRouterPageLayoutFiles(files: readonly SourceInput[]): SourceInput[] {
  return appRouterProductFiles(files).filter((file) => {
    if (!isAppRouterPageLayoutPath(file.path)) return false;
    return !isAppRouterClientSource(parse(file.path, file.text));
  });
}

/** The modules detectNextReturnLeaks examines: Server Action modules and Pages Router props loaders. */
export function appRouterReturnLeakFiles(files: readonly SourceInput[]): SourceInput[] {
  const sources = parsedAppRouterProduct(files);
  const safeActions = new SafeActionReader(sources, collectPathAliases([...files]));
  return appRouterProductFiles(files).filter((file) => isReturnLeakModule(file.path, sources.get(file.path)!, safeActions));
}

export function appRouterResponseFiles(files: readonly SourceInput[]): SourceInput[] {
  return appRouterProductFiles(files).filter((file) => {
    const sf = parse(file.path, file.text);
    return isResponseBuildingModule(file.path, sf) && !isAppRouterClientSource(sf);
  });
}

export function appRouterRouteOrEdgeFiles(files: readonly SourceInput[]): SourceInput[] {
  const sources = parsedAppRouterProduct(files);
  return appRouterProductFiles(files).filter((file) => isRouteOrEdgeHandler(file.path, sources.get(file.path)!));
}

export function appRouterRouteSegmentFiles(files: readonly SourceInput[]): SourceInput[] {
  return appRouterProductFiles(files).filter((file) => {
    if (!isAppRouterRouteSegmentPath(file.path)) return false;
    return !isAppRouterClientSource(parse(file.path, file.text));
  });
}

export function appRouterSsrJsxFiles(files: readonly SourceInput[]): SourceInput[] {
  return appRouterProductFiles(files).filter((file) => isSsrJsxPath(file.path));
}

function ssrBoundaryApplicable(files: readonly SourceInput[], context: Readonly<PathScopeContext>): boolean {
  if (nextAppRouterApplicable(files, context)) return true;
  const adapter = context.framework === undefined ? undefined : selectAdapter(context.framework);
  return adapter?.supports.has("ssr-browser-api") ?? false;
}

const appRouterClass = (
  rowId: string,
  classId: string,
  selectorSymbol: string,
  select: PathScopedClass["select"],
  convention: string,
  classes: string,
  applicable: PathScopedClass["applicable"] = nextAppRouterApplicable,
): PathScopedClass => ({
  rowId,
  detector: "app-router",
  classId,
  ownerFile: "src/detectors/app-router.ts",
  selectorSymbol,
  convention,
  select,
  applicable,
  classes,
});

export const APP_ROUTER_PATH_SCOPE_CLASSES: readonly PathScopedClass[] = [
  appRouterClass(
    "M1-PATHSCOPE-APP-CLIENT-RENDER-AUTHZ-00",
    "M1 — Authorization enforced only by a client-side conditional render",
    "appRouterClientRootFiles",
    appRouterClientRootFiles,
    "product modules rooted by a leading `\"use client\"` directive in an applicable Next boundary pass",
    "a server component that serializes privileged data to a client component whose only gate is conditional rendering",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-SERVER-CLIENT-LEAK-00",
    "M9 — Server→client data leak (Client Component props)",
    "appRouterClientRootFiles",
    appRouterClientRootFiles,
    "product modules rooted by a leading `\"use client\"` directive in an applicable Next boundary pass",
    "a full database row crossing from a server component into a Client Component",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-RETURN-LEAK-00",
    "M9 — Server→client data leak (Server Action and Pages Router props returns)",
    "appRouterReturnLeakFiles",
    appRouterReturnLeakFiles,
    "non-client product modules that declare a Server Action or export `getServerSideProps` or `getStaticProps`",
    "a full database row returned by a Server Action or carried in the props of a Pages Router loader",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-MISSING-SERVER-ONLY-00",
    "M9 — Missing server-only guard",
    "appRouterMissingServerOnlyFiles",
    appRouterMissingServerOnlyFiles,
    "a non-Pages-only Next boundary with at least one Client Component root and non-route, non-middleware server-module candidates",
    "a client-reachable secret-reading module missing the `server-only` poison pill",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-CACHE-CONFIG-00",
    "M9 — Unsafe/missing cache config",
    "appRouterPageLayoutFiles",
    appRouterPageLayoutFiles,
    "server `page.*` and `layout.*` product modules",
    "a database-reading route candidate with no explicit cache or dynamic-rendering decision",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-ACCIDENTAL-DYNAMIC-00",
    "M9 — Accidental dynamic rendering",
    "appRouterPageLayoutFiles",
    appRouterPageLayoutFiles,
    "server `page.*` and `layout.*` product modules",
    "a page or layout that forces per-request rendering by reading a dynamic API at route scope",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-MISSING-SUSPENSE-00",
    "M9 — Missing Suspense boundary",
    "appRouterPageLayoutFiles",
    appRouterPageLayoutFiles,
    "server `page.*` and `layout.*` product modules",
    "a dynamic page or layout that fetches data without a Suspense streaming boundary",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-CACHE-BLEED-RESPONSE-00",
    "M9 — Cross-user cache bleed (response Cache-Control branch)",
    "appRouterResponseFiles",
    appRouterResponseFiles,
    "server `route.*` and `middleware.*` modules, Pages API modules, and Pages Router pages that export `getServerSideProps`",
    "an authenticated response sent with shared-cache directives and no private/no-store directive",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-UNBOUNDED-ROUTE-00",
    "M9 — Unbounded/self-calling route or edge fn",
    "appRouterRouteOrEdgeFiles",
    appRouterRouteOrEdgeFiles,
    "route handlers, Pages API modules, middleware, and modules declaring `runtime = \"edge\"`",
    "an unbounded loop or self-referential fetch in a request/edge handler",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-UNCAPPED-RETRY-00",
    "M9 — Uncapped retry/fan-out",
    "appRouterRouteOrEdgeFiles",
    appRouterRouteOrEdgeFiles,
    "route handlers, Pages API modules, middleware, and modules declaring `runtime = \"edge\"`",
    "an uncapped retry loop or request-sized outbound fan-out in a request/edge handler",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-UNSAFE-SEGMENT-CONFIG-00",
    "M9 — Unsafe route segment config",
    "appRouterRouteSegmentFiles",
    appRouterRouteSegmentFiles,
    "server `page.*`, `layout.*`, and `route.*` segment modules",
    "a force-static route segment that reads dynamic or authenticated data",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-CONFLICTING-SEGMENT-CONFIG-00",
    "M9 — Conflicting route segment config",
    "appRouterRouteSegmentFiles",
    appRouterRouteSegmentFiles,
    "server `page.*`, `layout.*`, and `route.*` segment modules",
    "a route segment whose dynamic and revalidate settings contradict each other",
  ),
  appRouterClass(
    "M1-PATHSCOPE-APP-SSR-BROWSER-API-00",
    "M9 — SSR-only API misuse (component render path)",
    "appRouterSsrJsxFiles",
    appRouterSsrJsxFiles,
    "product `.jsx`/`.tsx` modules in a framework adapter that supports SSR browser-API analysis",
    "a browser-global access executed from an SSR component render path",
    ssrBoundaryApplicable,
  ),
];

// The Next.js App Router adapter — the boundary model's original and reference implementation
// (#916). Its markers ARE the Next literals the module was built on: a client context is a
// `"use client"` module, a server mutation is a `"use server"` function (collectServerActions), and
// a server→client crossing is a raw row passed as a JSX prop into an imported Client Component. It
// supports every check, so runBoundaryPass over it reproduces the pre-refactor Next output exactly.
const NEXT_CHECKS: readonly M9Check[] = [
  "server-client-leak",
  "server-mutation-authz",
  "server-mutation-validation",
  "client-owner-id",
  "ssr-browser-api",
  "data-waterfall",
  "missing-server-only",
  "accidental-dynamic",
  "cache-config",
  "cache-bleed",
  "route-segment-config",
  "missing-suspense",
  "unbounded-route",
  "uncapped-retry",
];

const nextAdapter: BoundaryAdapter = {
  framework: "next",
  label: FRAMEWORK_LABELS.next,
  supports: new Set(NEXT_CHECKS),
  mutationNoun: "Server Action",
  isClientContext: isAppRouterClientSource,
  detectServerClientLeak: (sources, nextId, files) => detectServerClientLeak(sources, nextId, collectPathAliases(files)),
  serverMutations: (_path, sf) => collectServerActions(sf),
};

// The generic boundary pass: runs each M9 check the adapter's `supports` set enables, expressed
// against the adapter's markers rather than Next literals, and discloses every check the adapter
// does NOT implement as a not-assessed row naming it (fail loud). For the Next adapter (supports
// all) this is behaviour-identical to the pre-#916 runAppRouterPass.
function runBoundaryPass(adapter: BoundaryAdapter, files: SourceInput[], nextId: NextId, orm?: TargetOrm, scope = "(whole target)"): Finding[] {
  const sources = new Map(files.map((f) => [f.path, parse(f.path, f.text)]));
  const pagesRouterOnly = isPagesRouterOnly(files);
  const otherDataLayer = nonSupabaseDataLayer(orm, files);
  const S = adapter.supports;
  const safeActions = new SafeActionReader(sources, collectPathAliases(files));
  const mutations = (path: string, sf: ts.SourceFile) => (adapter.framework === "next" ? nextServerActions(path, sf, safeActions) : adapter.serverMutations(path, sf));

  // Owner-id runs first: its subsumed-action set feeds the missing-auth dedupe (#465).
  const ownerId = S.has("client-owner-id")
    ? detectClientSuppliedOwnerId(sources, nextId, mutations, adapter.mutationNoun, collectPathAliases(files))
    : { findings: [] as Finding[], subsumedNoAuthActions: new Set<ts.Node>() };

  // The three Supabase-shaped data-layer checks run only on a Supabase/unknown data layer; on a
  // recognized non-Supabase ORM they are replaced by explicit not-assessed rows (#844).
  const dataLayer = otherDataLayer
    ? dataLayerNotAssessed(nextId, otherDataLayer, scope)
    : [
        ...(S.has("server-client-leak") ? adapter.detectServerClientLeak(sources, nextId, files) : []),
        // #1679 rides the `server-client-leak` capability rather than adding an M9Check of its own:
        // it needs exactly that adapter's server→client crossing, so an adapter without the
        // capability already emits a not-assessed row naming it, and a second row would say the
        // same thing twice. Its OWN taxonomy is `M1 —`, so it is scored by the M1-boundary key.
        ...(S.has("server-client-leak") ? detectClientRenderOnlyAuthz(sources, nextId, collectPathAliases(files)) : []),
        ...(S.has("cache-config") ? detectUnsafeCacheConfig(sources, nextId) : []),
        ...(S.has("data-waterfall") ? detectDataFetchingWaterfalls(sources, nextId, adapter.isClientContext, collectPathAliases(files)) : []),
      ];

  const out: Finding[] = [
    ...dataLayer,
    ...(S.has("missing-server-only") ? detectMissingServerOnly(sources, nextId, pagesRouterOnly, collectPathAliases(files)) : []),
    ...(S.has("server-mutation-authz") || S.has("server-mutation-validation")
      ? detectServerActionAuthAndValidation(sources, nextId, ownerId.subsumedNoAuthActions, mutations, adapter.mutationNoun, collectPathAliases(files), adapter.framework === "next")
      : []),
    ...(S.has("server-mutation-authz") ? detectCachePurgeWithoutAuth(sources, nextId, mutations, adapter.mutationNoun, collectPathAliases(files), adapter.framework === "next") : []),
    ...ownerId.findings,
    // Not ORM-gated like the data-layer checks above, on purpose: it reads Prisma/Drizzle row shapes
    // (`db.user.findUnique`), the data layers the gate above would turn into a not-assessed row. The
    // Remix/RR7/TanStack adapters read their own loader/server-function returns.
    ...(S.has("server-client-leak") && adapter.framework === "next" ? detectNextReturnLeaks(sources, nextId, safeActions) : []),
    // Not ORM-gated with the three data-layer checks above: it keys on the auth + cache signals,
    // not on Supabase call shapes, so it stays live on a Prisma/Drizzle/raw-SQL target.
    ...(S.has("cache-bleed") ? detectCrossUserCacheBleed(sources, nextId) : []),
    ...(S.has("accidental-dynamic") ? detectAccidentalDynamicRendering(sources, nextId) : []),
    ...(S.has("ssr-browser-api") ? detectSsrBrowserApiMisuse(sources, nextId, collectPathAliases(files)) : []),
    ...(S.has("unbounded-route") ? detectUnboundedRouteOrEdge(sources, nextId) : []),
    ...(S.has("uncapped-retry") ? [...detectUncappedRetryFanOut(sources, nextId), ...uncappedRetryScopeNote(sources, nextId)] : []),
    ...(S.has("route-segment-config") ? detectRouteSegmentConfig(sources, nextId) : []),
    ...(S.has("missing-suspense") ? detectMissingSuspenseBoundary(sources, nextId) : []),
  ];

  if (adapter.framework === "next") out.push(...safeActionScopeNote(nextId, safeActions, sources, scope));

  // Disclose every check this framework's adapter does not implement — partial coverage is stated,
  // never silently upgraded to full (the coverage guard).
  for (const c of NEXT_CHECKS) if (!S.has(c)) out.push(notAssessedCheckNote(nextId, adapter, c, scope));
  return out;
}

// --- Orchestrator ------------------------------------------------------------

const inWorkspace = (rel: string, path: string): boolean => path === rel || path.startsWith(`${rel}/`);

/** #1682: a file belongs to the DEEPEST workspace containing it. With libs/a (Remix) holding libs/a/b
 * (RR7), libs/a/b's files went to both adapters and every defect was reported twice. */
export function owningWorkspace<W extends { rel: string }>(workspaces: readonly W[], path: string): W | undefined {
  return workspaces.filter((w) => inWorkspace(w.rel, path)).sort((a, b) => b.rel.length - a.rel.length)[0];
}

/**
 * Runs all M9 App Router checks over the given source set and returns
 * Finding[] (src/findings.ts). `files` should be a project's full set of
 * relevant .ts/.tsx sources — the server→client leak check needs sibling
 * files to resolve which imported components are Client Components.
 *
 * `framework` (from src/scan/framework-detect.ts) gates the whole pass: on a Vite/SPA target the
 * App-Router surface does not exist, so the App-Router family is suppressed to a single N/A
 * coverage note (#575), plus the one SPA-specific resilience check that DOES apply there — the
 * missing-root-error-boundary detector (#627). Remix, React Router 7 and TanStack Start route to
 * their own boundary-model adapters (#916/#917/#918): the portable checks (server→client leak,
 * server-mutation authz + input-validation, client-owner-id, SSR misuse, waterfall) run, and every
 * check the adapter does not implement is disclosed as a not-assessed row naming it. Astro,
 * SvelteKit and Nuxt have no adapter yet and stay suppressed with a not-assessed note (#872) —
 * `other` must never mean "analysed and clean". Omitted (tests/legacy callers) or `next`/`other` →
 * run the full Next pass.
 *
 * `nonNextWorkspaces` (workspace dir + its framework, e.g. `[{ rel: "apps/web", framework: "vite" }]`)
 * makes the gate monorepo-aware (#597): at a monorepo root the root's own verdict is `other`
 * (vite.config lives in the app dir), so the whole-target short-circuit never fires and the SSR
 * family false-fires on that app's files. Files under any of these prefixes are suppressed (one
 * coverage note per workspace, plus the #627 root-error-boundary check on a Vite workspace's files),
 * and the full pass runs over the remaining files — a genuine Next workspace in the same monorepo is
 * unaffected. Empty (single-app targets, tests) → behaves exactly as before.
 *
 * `orm` (from src/scan/framework-detect.ts `detectOrm`) gates the three Supabase-shaped data-layer
 * checks (server→client leak, cache config, waterfall): on a recognized non-Supabase data layer
 * (Prisma/Drizzle/Kysely) they are replaced by explicit not-assessed rows rather than silently
 * finding nothing (#844). Omitted/`unknown`/`supabase` → run those checks as before.
 */
export function detectAppRouterFindings(
  files: SourceInput[],
  framework?: TargetFramework,
  nonNextWorkspaces: WorkspaceFramework[] = [],
  orm?: TargetOrm,
): Finding[] {
  let n = 0;
  const nextId: NextId = () => `M9-${String(++n).padStart(2, "0")}`;

  const active = nonNextWorkspaces.filter((w) => files.some((f) => inWorkspace(w.rel, f.path)));
  const owner = (f: SourceInput): WorkspaceFramework | undefined => owningWorkspace(active, f.path);
  // #1577: a workspace whose framework has a shipped adapter (Remix / RR7 / TanStack Start) runs that
  // adapter over ITS files only, as a standalone app of that framework would; only a framework with
  // no adapter (Astro, SvelteKit, Nuxt, Vite SPA) gets the not-assessed note.
  const workspaceNotes = active.flatMap((w) => {
    const wsFiles = files.filter((f) => owner(f) === w);
    const adapter = selectAdapter(w.framework);
    return adapter ? runBoundaryPass(adapter, wsFiles, nextId, w.orm && w.orm !== "unknown" ? w.orm : orm, w.rel) : unanalysableFramework(wsFiles, nextId, w.framework, w.rel);
  });
  const rootFiles = active.length ? files.filter((f) => owner(f) === undefined) : files;

  // #1682: a root that is itself a Vite-tooling app (Remix, RR7, TanStack Start...) used to hand every
  // file, workspaces' included, to its own adapter and skip workspace discovery. Its workspaces now
  // run their own adapters above and the root adapter keeps only the files no workspace owns.
  if (isViteTooling(framework)) {
    if (active.length > 0 && rootFiles.length === 0) return workspaceNotes;
    const adapter = selectAdapter(framework!);
    return [...workspaceNotes, ...(adapter ? runBoundaryPass(adapter, rootFiles, nextId, orm) : unanalysableFramework(rootFiles, nextId, framework!, "(whole target)"))];
  }

  return [...workspaceNotes, ...runBoundaryPass(nextAdapter, rootFiles, nextId, orm)];
}

// The non-Next boundary-model adapters (#917/#918). Remix and React Router 7 share one adapter
// (RR7 absorbed Remix's loader/action model); TanStack Start has its own (`createServerFn`). Astro,
// SvelteKit and Nuxt have no adapter yet → undefined → the #872 not-assessed note.
function selectAdapter(framework: TargetFramework): BoundaryAdapter | undefined {
  switch (framework) {
    // #1825: a Next workspace under a Vite-tooling root (Remix, RR7, TanStack Start) runs the Next pass
    // over its own files instead of falling to the root's adapter.
    case "next":
      return nextAdapter;
    case "remix":
    case "react-router":
      return remixAdapter(framework);
    case "tanstack-start":
      return tanstackAdapter;
    default:
      return undefined;
  }
}
