// The gate behind src/fs-walk.ts (#1451). `statSync(p).isDirectory()` follows symlinks and throws
// on one that does not resolve; the class was fixed in mutation-scan (#944, 2026-07-24) and came
// straight back in codebase-size.ts one day later, because nothing stopped the next walker being
// written from scratch. #766 had already extracted the shared walker for the same reason and it
// drifted too. So the difference here is not another helper — it is that the raw primitive is
// banned, over a DISCOVERY-BACKED sweep: a file added next month is in scope the moment it exists,
// with nothing to register and nothing to remember.
//
// Detection is AST-based, not textual: a `statSync` inside a comment or a string is not a call, and
// a gate that conflates the two would train people to reword their comments. A call is matched by
// the name it IMPORTS as, so `import { readdir as rd } from "node:fs/promises"` is still a `readdir`
// call to the ban, and `realpathSync.native(...)` counts as `realpathSync`.
//
// SCOPE, stated rather than implied:
//   - BANNED below, outside src/fs-walk.ts. `lstatSync` is deliberately NOT banned: it does not
//     follow the link. `stat` is matched only as a bare call or on an `fs`/`fs/promises` receiver
//     (`fs.promises.stat`, `fsp.stat`, and the callback `fs.stat(p, cb)` for a namespace or default
//     import of either): `handle.stat()` on an open
//     FileHandle is an fstat of a descriptor already opened no-follow, not a path stat.
//   - UNBANNED below: every other token in the same hazard family, each with its own reason. The
//     population a row claims is RE-DERIVED by src/fs-walk.test.ts, so a row that says "zero" fails
//     `pnpm verify` the day a site lands, and a row that says "nonzero" fails the day the last site
//     goes — at which point banning it is free. The previous version of this comment recorded
//     "none appears in the tree today" for `await stat()` and `await readdir()` while 2 and 9 live
//     sites existed (MEASURED 2026-10-20, GitLab #1418); a prose population is what decayed.
//   - Fixture directories are skipped: they are scan TARGETS, not Harvey code, and planting a
//     defective walker in one is sometimes the point.

import { readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { readEntriesSafe } from "./fs-walk.js";
import ts from "typescript";

export const GUARD_MODULE = "src/fs-walk.ts";
export const DISCOVERY_ROOTS = ["src", "tools"];
export const BANNED = ["statSync", "stat", "readdirSync", "readdir", "opendirSync", "opendir"] as const;
export const SAFE_API = ["readEntriesSafe", "readEntriesLstatSafe", "readNamesSafe", "readNamesBounded", "readRecursiveSafe", "isDirectorySafe", "statSafe"];

interface UnbannedToken {
  token: string;
  population: "zero" | "nonzero";
  why: string;
}

// realpathSync.native (the other spelling of realpathSync is banned by findNonNativeRealpathSites, GitLab #3378):
// REASON: realpathSync.native is not banned because it is the canonicalisation primitive every confinement check uses, where throwing on an unresolvable root is the intended fail-closed behaviour, and its walker-shaped call sites (residual-scope, mutation-workspace, journey-discovery, journey-run, tools/funes-memory) already catch the throw, so it does not reproduce the #1451 crash
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-20 — AST census over src/ and tools/ on 8243a389 (113 non-test call sites including .native), the five walker-shaped sites read by hand, and three of those walkers run against the planted dangling-link tree in src/fs-walk.test.ts
// FALSIFIER: pnpm exec vitest run src/fs-walk.test.ts -t "realpathSync walkers survive" > /tmp/harvey-fs-walk-realpathsync.log 2>&1; grep -q " passed" /tmp/harvey-fs-walk-realpathsync.log && ! grep -q " failed" /tmp/harvey-fs-walk-realpathsync.log && exit 1 || { grep -q " failed" /tmp/harvey-fs-walk-realpathsync.log && exit 0 || exit 127; }
// TOUCHES: src/residual-scope.ts src/mutation-workspace.ts src/journey-discovery.ts src/journey-run.ts tools/funes-memory.ts
//
// realpath (promise form):
// REASON: async realpath is not banned because every call over a scanned target sits at a readiness confinement boundary (disposable-target, audit-readiness-bundles, audit-readiness-authority, and the container socket resolution in readiness-process-containment) whose throw becomes a disclosed not-assessed refusal rather than a crash that discards a completed pass; the disposable copy catches the throw for a source link that resolves to nothing (ENOENT, ENOTDIR, ELOOP), leaves that link out and names it in copy.excluded and the readiness receipt (GitLab #1439), while a link that resolves outside the source is still refused; the one other population, guard-mutation-shards linkDependencies, resolves entries of Harvey's own node_modules/.bin and so is not a walk over a scanned target, and a dangling entry there is a broken Harvey install that surfaces as a raw ENOENT from the guard CLI
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-28 — git grep of `realpath(` over src/ and tools/ outside tests and excluding realpathSync finds 23 lines, all in the five files under TOUCHES (readiness-process-containment.ts:301 and :376 resolve config.socketPath, the first inside a probe whose catch returns an unavailable() disclosure; guard-mutation-shards.ts:38-39 read by hand); MEASURED 2026-12-10 (GitLab #1439) — createDisposableTarget run against plantTarget's three unresolvable shapes and an escaping link in src/fs-walk.test.ts
// FALSIFIER: pnpm exec vitest run src/fs-walk.test.ts -t "realpath boundary omits and discloses" > /tmp/harvey-fs-walk-realpath.log 2>&1; grep -q " passed" /tmp/harvey-fs-walk-realpath.log && ! grep -q " failed" /tmp/harvey-fs-walk-realpath.log && exit 1 || { grep -q " failed" /tmp/harvey-fs-walk-realpath.log && exit 0 || exit 127; }
// TOUCHES: src/disposable-target.ts src/audit-readiness-bundles.ts src/audit-readiness-authority.ts src/guard-mutation-shards.ts src/readiness-process-containment.ts
export const UNBANNED: readonly UnbannedToken[] = [
  { token: "statfsSync", population: "zero", why: "filesystem-level stat, not a walk primitive; absent, so a ban would be a rule with no population (#1345) — the zero is re-derived, not recalled" },
  { token: "statfs", population: "nonzero", why: "promise form of statfsSync, a filesystem-level stat and not a walk primitive: it reads the one filesystem a path is on and descends nothing; src/readiness-disk-limit.ts reads the readiness disk cap with it (GitLab#3205)" },
  { token: "realpathSync", population: "nonzero", why: "confinement canonicalisation; see the REASON block above UNBANNED" },
  { token: "realpath", population: "nonzero", why: "readiness confinement boundaries; see the REASON block above UNBANNED" },
];

const SOURCE_FILE = /\.[cm]?[jt]sx?$/;
const SKIP_DIRS = new Set(["node_modules", ".git", "fixtures", "__fixtures__"]);
const FS_MODULES = new Set(["fs", "node:fs", "fs/promises", "node:fs/promises"]);
const PROMISE_MODULES = new Set(["fs/promises", "node:fs/promises"]);

interface WalkSite {
  file: string;
  line: number;
  snippet: string;
  name: string;
}

export function discoverSourceFiles(repoRoot: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of readEntriesSafe(dir).entries) {
      if (SKIP_DIRS.has(e.name)) continue;
      const full = join(dir, e.name);
      if (e.isDirectory) walk(full);
      else if (SOURCE_FILE.test(e.name)) out.push(relative(repoRoot, full).split(sep).join("/"));
    }
  };
  for (const root of DISCOVERY_ROOTS) walk(join(repoRoot, root));
  return out.sort();
}

// Local name -> imported name for `fs` named imports, plus the local names that are the promise API.
function fsBindings(sf: ts.SourceFile): { renamed: Map<string, string>; promiseApis: Set<string>; callbackApis: Set<string> } {
  const renamed = new Map<string, string>();
  const promiseApis = new Set<string>();
  const callbackApis = new Set<string>();
  for (const statement of sf.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    const from = statement.moduleSpecifier.text;
    if (!FS_MODULES.has(from)) continue;
    const clause = statement.importClause;
    const receivers = PROMISE_MODULES.has(from) ? promiseApis : callbackApis;
    if (clause?.name) receivers.add(clause.name.text);
    const bindings = clause?.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) receivers.add(bindings.name.text);
    if (bindings && ts.isNamedImports(bindings)) {
      for (const element of bindings.elements) {
        const imported = (element.propertyName ?? element.name).text;
        if (imported === "promises") promiseApis.add(element.name.text);
        else if (element.propertyName) renamed.set(element.name.text, imported);
      }
    }
  }
  return { renamed, promiseApis, callbackApis };
}

function calleeName(callee: ts.Expression, bindings: ReturnType<typeof fsBindings>): string | undefined {
  if (ts.isIdentifier(callee)) return bindings.renamed.get(callee.text) ?? callee.text;
  if (!ts.isPropertyAccessExpression(callee)) return undefined;
  const name = callee.name.text;
  if (name === "native") return calleeName(callee.expression, bindings);
  if (name !== "stat") return name;
  const receiver = callee.expression;
  // `fs.stat(p, cb)` on a namespace or default import of node:fs is the callback form of the same
  // link-following stat; `handle.stat()` on an open FileHandle is not (see the SCOPE note).
  const fsReceiver = ts.isIdentifier(receiver) && (bindings.promiseApis.has(receiver.text) || bindings.callbackApis.has(receiver.text));
  const promiseReceiver = ts.isPropertyAccessExpression(receiver) && receiver.name.text === "promises";
  return fsReceiver || promiseReceiver ? name : undefined;
}

function callSites(file: string, text: string, names: readonly string[]): WalkSite[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const bindings = fsBindings(sf);
  const out: WalkSite[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeName(node.expression, bindings);
      if (name !== undefined && names.includes(name)) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        out.push({ file, line: line + 1, snippet: text.split("\n")[line]?.trim() ?? "", name });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

export function findBannedStatSites(files: { path: string; text: string }[]): WalkSite[] {
  return files.filter((f) => f.path !== GUARD_MODULE).flatMap((f) => callSites(f.path, f.text, BANNED));
}

/**
 * GitLab #3378: every `realpathSync` that is not `realpathSync.native`, called or passed as a value, the callback
 * `realpath` of node:fs, and the call written in a script Harvey holds as a string. Only the native form answers with
 * where the operating system goes. The promise form of `realpath` is native already.
 */
export function findNonNativeRealpathSites(files: { path: string; text: string }[]): WalkSite[] {
  return files.flatMap(({ path, text }) => {
    if (!text.includes("realpath")) return [];
    const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const bindings = fsBindings(sf);
    const out: WalkSite[] = [];
    const add = (node: ts.Node, name: string): void => {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      out.push({ file: path, line: line + 1, snippet: text.split("\n")[line]?.trim() ?? "", name });
    };
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node)) return;
      if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) {
        if (/\brealpathSync\s*\(/.test(node.text)) add(node, "realpathSync");
      } else if (ts.isIdentifier(node)) {
        const member = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node ? node.parent : undefined;
        const name = member ? node.text : bindings.renamed.get(node.text) ?? node.text;
        const use: ts.Node = member ?? node;
        const native = ts.isPropertyAccessExpression(use.parent) && use.parent.name.text === "native";
        const callbackForm = name === "realpath" && member !== undefined && ts.isIdentifier(member.expression) && bindings.callbackApis.has(member.expression.text);
        if (!native && (name === "realpathSync" || callbackForm)) add(node, name);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    for (const statement of sf.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier) || !["fs", "node:fs"].includes(statement.moduleSpecifier.text)) continue;
      const named = statement.importClause?.namedBindings;
      if (named && ts.isNamedImports(named) && named.elements.some((element) => (element.propertyName ?? element.name).text === "realpath")) add(statement, "realpath");
    }
    return out;
  });
}

export function findGuardedSites(files: { path: string; text: string }[]): WalkSite[] {
  return files.filter((f) => f.path !== GUARD_MODULE).flatMap((f) => callSites(f.path, f.text, SAFE_API));
}

/** Each UNBANNED token's measured population outside the guard module, next to what its row claims. */
export function unbannedPopulations(files: { path: string; text: string }[]): { token: string; claimed: "zero" | "nonzero"; measured: number }[] {
  const tokens = UNBANNED.map((row) => row.token);
  const sites = files.filter((f) => f.path !== GUARD_MODULE).flatMap((f) => callSites(f.path, f.text, tokens));
  return UNBANNED.map(({ token, population }) => ({ token, claimed: population, measured: sites.filter((s) => s.name === token).length }));
}

export function populationDrift(files: { path: string; text: string }[]): { token: string; claimed: "zero" | "nonzero"; measured: number }[] {
  return unbannedPopulations(files).filter((row) => (row.claimed === "zero") !== (row.measured === 0));
}

export function readSourceFiles(repoRoot: string, paths: string[]): { path: string; text: string }[] {
  return paths.map((p) => ({ path: p, text: readFileSync(join(repoRoot, p), "utf8") }));
}
