import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { boundedFetch, ProbeLimitError } from "./bounded-fetch.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

// GitLab #1989, #2193: a connected-tier probe reads a target's response only through boundedFetch. The guarded
// set is discovered, not listed by file name: the import closure of the connected-tier entry modules (the
// local and hosted Supabase scan, and the CLI that pulls the Management API's performance advisors), so a
// new probe file the scan imports is scanned the day it is imported. Every other source file that makes a
// network read is held by the ratchet below, so a new one anywhere in src/ fails until it is classified.
const CONNECTED_TIER_ENTRIES = ["src/scan/supabase.ts", "src/cli/perf-scan.ts"];
const BOUNDED_FETCH = "src/scan/bounded-fetch.ts";
const FETCH_NAMES = new Set(["fetch", "fetchImpl"]);
// Modules that open a connection without fetch. dns, ws and supabase-js joined with GitLab #2230; none is imported
// by a tracked source today.
const RAW_CLIENT_MODULES = new Set(["http", "https", "http2", "net", "tls", "dgram", "undici", "dns", "dns/promises", "ws", "@supabase/supabase-js"].flatMap((m) => [m, `node:${m}`]));
// Globals that open a connection when constructed.
const NETWORK_CONSTRUCTORS = new Set(["WebSocket", "EventSource", "XMLHttpRequest"]);
// GitLab #2230: what is proven not to open a connection, rather than a list of what does. A value import of any
// other export of a module above is a read until it is added here (ClientRequest, globalAgent, ProxyAgent,
// BalancedPool, upgrade and the rest were missed by the old list of client exports).
const NON_CONNECTING_EXPORTS = new Set(["createServer", "isIP", "isIPv4", "isIPv6"]);
// GitLab #2230: a load whose module the source text does not name: createRequire, a computed import() or
// require(), `require` passed around as a value, process.binding and its relatives, a Worker, and a global looked
// up by a computed name. Each file that has one is classified in UNREAD_LOADERS with what it loads.
const PROCESS_LOADERS = new Set(["binding", "_linkedBinding", "dlopen"]);
const GLOBAL_OBJECTS = new Set(["globalThis", "global", "self", "window"]);

// Files in the closure whose network read is not a read of the target, each with why.
const CLOSURE_EXCEPTIONS: Record<string, string> = {
  "src/scan/session-tls.ts": "dials the target database's PostgreSQL wire connection for every Harvey database session (the scan's own and validate-connected's since GitLab #2261; detect-deeper, pii-classify's live run and the M7 capacity collector since GitLab #2344): a TCP connect under the connect timeout, and where TLS is required one SSL-request byte exchange and a handshake, then the socket is handed to postgres.js; at most three early closes in a row per host (boundedDial); no HTTP response is read",
  "src/scan/registry-integrity.ts": "reads registry.npmjs.org (a third party, not the target) for published integrity, under its own per-request timeout and lookup deadline",
};

// Source files outside the connected-tier closure that make a network read, each with what it reads and how
// that read is bounded or why it is not a connected-tier probe of the target. A new file with a network read
// fails until it is placed here or reached by the closure; an entry whose file no longer makes one fails as stale.
const OUTSIDE_THE_CLOSURE: Record<string, string> = {
  "src/acceptance-github-pr.ts": "the acceptance gate's reads of Harvey's own GitHub pull requests and GitLab issues (GitLab #2724), each under a 30 s timeout and the head archive under 120 s and a 256 MiB cap, not a target",
  "src/capacity-observers.ts": "M7 capacity observers (connected/dynamic tier): read the admitted origin's observer JSON under their own timeout and 8 MiB body cap (readObserverJson)",
  "src/capacity-runner.ts": "M7 capacity load transport (connected/dynamic tier): each request carries the scheduler's abort signal and its response body is cancelled unread",
  "src/cli/lighthouse-scan.ts": "M7 Lighthouse: polls the local build Harvey serves itself, each request under a 2 s timeout and its body never read",
  "src/cli/osv-staleness.ts": "maintenance gate: reads GitHub advisory records about Harvey's curated advisory table, not a target",
  "src/cli/runtime-feed-staleness.ts": "maintenance gate: reads public runtime release feeds about Harvey's own runtime table, not a target",
  "src/cli/site-smoke.ts": "smoke check of Harvey's own marketing site, not a target",
  "src/site-smoke.ts": "smoke check of Harvey's own marketing site, not a target",
  "src/cli/test-deps.ts": "downloads Harvey's own published test-dependency manifest from GitLab's registry or a GitHub artifact, and reads GitHub's records of the run that uploaded it (GitLab #2722), not a target",
  "src/manifest-freshness.ts": "reader-report's reads of GitHub's records of Harvey's own main runs and commits (GitLab #3877), two requests per run of one 100-run page at most, not a target",
  "src/manifest-log.ts": "reader-report's copy of Harvey's own test-dependency manifest from a job log of main's run, the log body capped at 64 MiB, not a target (GitLab #3877)",
  "src/pentest/client.ts": "M2 dynamic-tier HTTP client for the local two-tenant harness, with its own request timeout and response byte cap (GitLab #2190)",
  "src/pentest/realtime-transport.ts": "M2 dynamic-tier Realtime probe: a WebSocket to the stack's Realtime service, each wait for a frame under its own timeout (waitQueue)",
  "src/readiness-dependency-prefetch.ts": "GitLab#3155: before a readiness install stage starts, fetches the registry.npmjs.org tarballs the target's lockfile pins (https only, redirects refused, each under a 120 s timeout, a 30 min deadline and a byte budget), checks each against the lockfile's sha512 integrity before storing it; a third party, not the target",
  "src/readiness-process-containment.ts":"talks to the local Docker engine over its Unix socket, not a target",
  "src/scan/manifest-osv.ts": "queries the OSV vulnerability database (a third party) for lockfile packages, under a per-request timeout",
  "src/scan/supply-chain.ts": "queries public package registries (third parties) for supply-chain metadata",
  "src/trackers/http.ts": "the issue-tracker HTTP client that files findings into the client's tracker on request, not a scan probe",
};

// GitLab #2230: source files with a module load whose module the source text does not name (see unreadLoaders), each with what it loads.
// A new one fails until it is placed here; an entry whose file no longer has one fails as stale.
const UNREAD_LOADERS: Record<string, string> = {
  "src/cli/inventory-superset.ts": "import() of src/source-inventory.ts in the checkout named by --base, a second copy of Harvey's own module to compare with this one (GitLab #3908); no network",
  "src/cli/mutation-scan.ts": "createRequire resolves the target's @stryker-mutator/core and typescript package.json paths; nothing is loaded",
  "src/cli/quality-scan.ts": "createRequire loads Harvey's own installed knip internals (dist/util/glob.js, picomatch) from node_modules",
  "src/corpus-dependency-preparation.ts": "createRequire resolves Harvey's own installed knip directory; nothing is loaded",
  "src/coverage-census.ts": "createRequire loads Harvey's own installed typescript",
  "src/guard-mutation-shards.ts": "createRequire resolves package.json paths of Harvey's own Stryker, vitest and typescript; nothing is loaded",
  "src/journey-reporters/wdio-reporter.cjs": "createRequire loads @wdio/reporter from the journey workspace's own node_modules, inside a WebdriverIO run",
  "src/mutation-sandbox.ts": "createRequire resolves Harvey's own installed @stryker-mutator/core and loads the minimatch it depends on, to match Stryker's ignore rules as Stryker does (!431, 431-R2-1); no network",
  "src/bounded-removal-child.mjs": "a Worker that runs the committed src/bounded-removal-watchdog.mjs, which imports only node:timers and node:worker_threads and ends the removing process at the removal's deadline (GitLab #4339); it reads nothing from the network",
  "src/port-hold.ts": "a Worker with eval: true runs Harvey's fixed WORKER_SOURCE, which loads only node:worker_threads and node:net to hold local listening ports (GitLab #2450, 448-S2-1); it reads nothing from the network",
  "src/mutation-workspace-runner.ts":"createRequire resolves a workspace's package.json paths and Harvey's own tsx loader path; nothing is loaded",
  "src/scan/module-corpora.ts": "createRequire loads two of Harvey's own committed vitals recordings, each by a literal relative path (GitLab #3447); no network",
  "src/scan/scan-scope.ts": "createRequire resolves Harvey's own tsx loader path for a child command; nothing is loaded",
  "src/scan/duplication.ts": "createRequire resolves Harvey's own installed jscpd's @jscpd/finder and loads its fast-glob, to check a client pattern as jscpd reads it (GitLab #2316); no network",
  "src/scan/jscpd-primed.mjs": "createRequire loads Harvey's own installed jscpd and the @jscpd/tokenizer it loads, inside the jscpd child runJscpd starts (GitLab #2474); no network",
  "src/scan/knip-settings.ts":"createRequire loads Harvey's own installed knip's dist/util/glob.js, dist/types/PluginNames.js and its fast-glob, to check a client knip setting as knip reads it (GitLab #2324); no network",
  "src/source-inventory.ts": "createRequire loads Harvey's own installed typescript",
  "src/cli/site-smoke.ts": "import() of Harvey's own site/app/sitemap.ts and site/next.config.mjs, by paths built from import.meta.url",
  "src/entries-header-drift.ts": "import() of a repository source file named on its command line, to read its exported rows",
  "src/cli/review-scope.ts": "import() of the rating module (src/review-scope-rating.ts, with the src/review-scope.ts and src/local-verify.ts it imports) of a pull request's base, compiled from that commit's verified blobs and served from memory by module hooks, to rate the pull request by the base's rule set beside the running one (GitLab #2833, #2837); the rule code reads git objects, not the network",
};

// GitLab #4045: the guard asks several questions of every tracked source, and a parse and a walk of the tree
// for each put the whole-tree test near its time limit. One walk keeps the nodes a question below reads, in
// forEachChild's order. Only the last file's tree is held, so a file's questions share it without holding
// every tree in the worker's heap. Path and text both key it: either alone would answer for another file.
// A question about another kind of node adds it here, or it finds nothing and its own rows fail.
const READ_KINDS = new Set([
  ts.SyntaxKind.VariableDeclaration, ts.SyntaxKind.BindingElement, ts.SyntaxKind.Parameter, ts.SyntaxKind.CallExpression, ts.SyntaxKind.NewExpression,
  ts.SyntaxKind.ElementAccessExpression, ts.SyntaxKind.ImportDeclaration, ts.SyntaxKind.ExportDeclaration, ts.SyntaxKind.ImportEqualsDeclaration,
]);
interface Parsed { sf: ts.SourceFile; nodes: ts.Node[] }
let lastParsed: Parsed | undefined;
let parses = 0;
function parse(path: string, text: string): Parsed {
  if (lastParsed?.sf.fileName !== path || lastParsed.sf.text !== text) {
    const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const nodes: ts.Node[] = [];
    const visit = (node: ts.Node): void => {
      if (READ_KINDS.has(node.kind) || (ts.isIdentifier(node) && node.text === "require")) nodes.push(node);
      ts.forEachChild(node, visit);
    };
    visit(sf);
    lastParsed = { sf, nodes };
    parses += 1;
  }
  return lastParsed;
}

/** The callee is `fetch`/`fetchImpl` or an alias of one, however it is reached: member access, element
 *  access with a literal, parentheses, a type assertion, `??`/`||`/`&&`/comma, a conditional, `.call` or
 *  `.apply`, or a function `.bind` made from one. */
function fetchLike(node: ts.Expression, aliases: ReadonlySet<string>): boolean {
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) {
    return fetchLike(node.expression, aliases);
  }
  if (ts.isIdentifier(node)) return FETCH_NAMES.has(node.text) || aliases.has(node.text);
  if (ts.isPropertyAccessExpression(node)) {
    if (FETCH_NAMES.has(node.name.text)) return true;
    return ["call", "apply"].includes(node.name.text) && fetchLike(node.expression, aliases);
  }
  if (ts.isElementAccessExpression(node)) return ts.isStringLiteralLike(node.argumentExpression) && FETCH_NAMES.has(node.argumentExpression.text);
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    if (op === ts.SyntaxKind.CommaToken) return fetchLike(node.right, aliases);
    if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken) return fetchLike(node.left, aliases) || fetchLike(node.right, aliases);
    return false;
  }
  if (ts.isConditionalExpression(node)) return fetchLike(node.whenTrue, aliases) || fetchLike(node.whenFalse, aliases);
  // `fetch.bind(null)(url)`: the callee is itself a call of a bound fetch.
  if (ts.isCallExpression(node)) return ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "bind" && fetchLike(node.expression.expression, aliases);
  return false;
}

/** Names in this file that hold a fetch: a variable initialized from one, a destructured `fetch`/`fetchImpl`,
 *  or a parameter typed `typeof fetch`. Repeated until no new name appears, so an alias of an alias counts. */
function fetchAliases({ sf, nodes }: Parsed): Set<string> {
  const aliases = new Set<string>();
  for (let size = -1; size !== aliases.size;) {
    size = aliases.size;
    for (const node of nodes) {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && fetchLike(node.initializer, aliases)) aliases.add(node.name.text);
      if (ts.isBindingElement(node) && ts.isIdentifier(node.name)) {
        const key = node.propertyName && ts.isIdentifier(node.propertyName) ? node.propertyName.text : node.name.text;
        if (FETCH_NAMES.has(key)) aliases.add(node.name.text);
      }
      if (ts.isParameter(node) && ts.isIdentifier(node.name) && node.type && /^typeof\s+(globalThis\.)?fetch$/.test(node.type.getText(sf))) aliases.add(node.name.text);
    }
  }
  return aliases;
}

/** Every call that reaches fetch other than through boundedFetch, as `path:line`. */
export function bareFetchCalls(path: string, text: string): string[] {
  const parsed = parse(path, text);
  const { sf, nodes } = parsed;
  const aliases = fetchAliases(parsed);
  const found: string[] = [];
  for (const node of nodes) {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const reflected = ts.isPropertyAccessExpression(callee) && callee.expression.getText(sf) === "Reflect" && callee.name.text === "apply" && node.arguments[0] !== undefined && fetchLike(node.arguments[0], aliases);
      if (fetchLike(callee, aliases) || reflected) found.push(`${path}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`);
    }
  }
  return found;
}

/** Imports of a connection-opening export of a module that reaches the network without fetch (`request`,
 *  `connect`, `Socket`...), a default or namespace import of one, a require/dynamic import of one, or a
 *  `new WebSocket`/`EventSource`/`XMLHttpRequest`, as `path:line`. A type-only import, and a server-only
 *  one such as createServer or isIP, is not a read. */
/** A call that loads a module by its argument: import(), require(), or a `.require` method such as module.require. */
const loaderCall = (node: ts.CallExpression): boolean =>
  node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require")
  || (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "require");

function rawClientImports(path: string, text: string): string[] {
  const { sf, nodes } = parse(path, text);
  const found: string[] = [];
  const at = (node: ts.Node): string => `${path}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`;
  for (const node of nodes) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier) && RAW_CLIENT_MODULES.has(node.moduleSpecifier.text)) {
      const clause = node.importClause;
      const bindings = clause?.namedBindings;
      const opens = clause !== undefined && !clause.isTypeOnly && (clause.name !== undefined || (bindings !== undefined && ts.isNamespaceImport(bindings))
        || (bindings !== undefined && ts.isNamedImports(bindings) && bindings.elements.some((e) => !e.isTypeOnly && !NON_CONNECTING_EXPORTS.has((e.propertyName ?? e.name).text))));
      if (opens) found.push(at(node));
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) && RAW_CLIENT_MODULES.has(node.moduleSpecifier.text) && !node.isTypeOnly) {
      found.push(at(node));
    } else if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference)
      && ts.isStringLiteralLike(node.moduleReference.expression) && RAW_CLIENT_MODULES.has(node.moduleReference.expression.text)) {
      found.push(at(node));
    } else if (ts.isCallExpression(node) && loaderCall(node)) {
      const specifier = node.arguments[0];
      if (specifier && ts.isStringLiteralLike(specifier) && RAW_CLIENT_MODULES.has(specifier.text)) found.push(at(node));
    } else if (ts.isNewExpression(node)) {
      const name = ts.isIdentifier(node.expression) ? node.expression.text : ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : "";
      if (NETWORK_CONSTRUCTORS.has(name)) found.push(at(node));
    }
  }
  return found;
}

const networkReads = (path: string, text: string): string[] => [...bareFetchCalls(path, text), ...rawClientImports(path, text)];

/** Module loads whose module the source text does not name (GitLab #2230), as `path:line`. */
function unreadLoaders(path: string, text: string): string[] {
  const { sf, nodes } = parse(path, text);
  const found: string[] = [];
  const at = (node: ts.Node): string => `${path}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`;
  for (const node of nodes) {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const specifier = node.arguments[0];
      if (loaderCall(node) && !(specifier && ts.isStringLiteralLike(specifier))) found.push(at(node));
      else if ((ts.isIdentifier(callee) && callee.text === "createRequire") || (ts.isPropertyAccessExpression(callee) && callee.name.text === "createRequire")) found.push(at(node));
      else if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "process" && PROCESS_LOADERS.has(callee.name.text)) found.push(at(node));
    } else if (ts.isNewExpression(node) && ((ts.isIdentifier(node.expression) && node.expression.text === "Worker") || (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "Worker"))) {
      found.push(at(node));
    } else if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && GLOBAL_OBJECTS.has(node.expression.text) && !ts.isStringLiteralLike(node.argumentExpression)) {
      found.push(at(node));
    } else if (ts.isIdentifier(node) && node.text === "require") {
      // `require` as a value (`const load = require`) loads whatever its alias is later called with. Calling it, naming a
      // declaration `require`, and `require.resolve` load nothing unread.
      const parent = node.parent;
      const called = ts.isCallExpression(parent) && parent.expression === node;
      const declared = (ts.isVariableDeclaration(parent) || ts.isParameter(parent) || ts.isBindingElement(parent)) && parent.name === node;
      const member = ts.isPropertyAccessExpression(parent) && (parent.name === node || (parent.expression === node && parent.name.text === "resolve"));
      if (!called && !declared && !member) found.push(at(node));
    }
  }
  return found;
}

/** The relative-import closure of `entries`, static and dynamic imports and re-exports alike. */
function importClosure(entries: readonly string[], read: (path: string) => string | undefined): string[] {
  const seen = new Set<string>();
  const pending = [...entries];
  while (pending.length > 0) {
    const file = pending.pop()!;
    if (seen.has(file)) continue;
    const text = read(file);
    if (text === undefined) continue;
    seen.add(file);
    const { nodes } = parse(file, text);
    for (const node of nodes) {
      const specifier = ts.isImportDeclaration(node) || ts.isExportDeclaration(node) ? node.moduleSpecifier
        : ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword ? node.arguments[0]
          : undefined;
      if (specifier && ts.isStringLiteralLike(specifier) && specifier.text.startsWith(".")) {
        const base = posix.join(posix.dirname(file), specifier.text);
        for (const candidate of [base.replace(/\.js$/, ".ts"), base.replace(/\.js$/, ".tsx"), base.replace(/\.mjs$/, ".mts"), base.replace(/\.cjs$/, ".cts"), base]) {
          if (read(candidate) !== undefined) { pending.push(candidate); break; }
        }
      }
    }
  }
  return [...seen].sort();
}

/** What the guard reports for a tree: bare reads in the closure, unclassified reads outside it, and stale entries. */
function connectedTierReadProblems(files: readonly string[], read: (path: string) => string | undefined, outside: Record<string, string> = OUTSIDE_THE_CLOSURE, closureExceptions: Record<string, string> = CLOSURE_EXCEPTIONS, loaders: Record<string, string> = UNREAD_LOADERS): string[] {
  const closure = new Set(importClosure(CONNECTED_TIER_ENTRIES, read));
  const problems: string[] = [];
  for (const file of files) {
    if (file === BOUNDED_FETCH) continue;
    const text = read(file) ?? "";
    const loads = unreadLoaders(file, text);
    if (loads.length > 0 && !(file in loaders)) problems.push(...loads.map((at) => `${at}: a module load whose module the source text does not name (createRequire, a computed import() or require(), and the like), not classified`));
    if (loads.length === 0 && file in loaders) problems.push(`${file}: classified as an unread module load, but it has none (stale)`);
    const reads = networkReads(file, text);
    if (closure.has(file)) {
      if (reads.length > 0 && !(file in closureExceptions)) problems.push(...reads.map((at) => `${at}: a network read in the connected-tier closure that does not go through boundedFetch`));
      if (reads.length === 0 && file in closureExceptions) problems.push(`${file}: a closure exception for a file that makes no network read (stale)`);
    } else if (reads.length > 0 && !(file in outside)) {
      problems.push(...reads.map((at) => `${at}: a network read in a file neither in the connected-tier closure nor classified outside it`));
    } else if (reads.length === 0 && file in outside) {
      problems.push(`${file}: classified as a network read outside the connected tier, but it makes none (stale)`);
    }
  }
  for (const file of Object.keys(closureExceptions)) if (!closure.has(file)) problems.push(`${file}: a closure exception for a file the closure no longer reaches (stale)`);
  for (const file of Object.keys(loaders)) if (!files.includes(file)) problems.push(`${file}: classified as an unread module load, but it is not a tracked source (stale)`);
  for (const file of Object.keys(outside)) if (closure.has(file)) problems.push(`${file}: classified outside the connected tier, but the closure reaches it`);
  return problems;
}

/** A tracked file the ratchet reads: TypeScript or JavaScript in any module flavour, not a test, a declaration or a fixture. */
const isRatchetSource = (f: string): boolean =>
  /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.[cm]?[jt]sx?$/.test(f) && !/\.d\.[cm]?ts$/.test(f) && !f.includes("/__fixtures__/");

function trackedSources(): string[] {
  return execFileSync("git", ["ls-files", "--", "src"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(isRatchetSource);
}

const readTracked = (path: string): string | undefined => {
  try {
    return readFileSync(join(ROOT, path), "utf8");
  } catch {
    return undefined;
  }
};

describe("connected-tier probes read a response only through boundedFetch (GitLab #1989, #2193)", () => {
  // In a script, `await (x)(url)` parses as a call of an identifier named await; a probe file is a module.
  const inModule = (source: string): string => `export async function probe(url: string, opts: { fetchImpl: typeof fetch }, cond: boolean) { ${source} }`;
  it.each([
    "await fetch(url);",
    "const r = await fetchImpl(url, {});",
    "await globalThis.fetch(url);",
    "await opts.fetchImpl(url);",
    "await opts.fetchImpl?.(url);",
    "await (opts.fetchImpl ?? fetch)(url);",
    "await (opts.fetchImpl || fetch)(url);",
    "await (cond ? fetchImpl : fetch)(url);",
    "await (fetchImpl as typeof fetch)(url);",
    "await fetchImpl!(url);",
    "await opts[\"fetchImpl\"](url);",
    "await fetch.call(null, url);",
    "await fetchImpl.apply(null, [url]);",
    "await fetch.bind(null)(url);",
    "await Reflect.apply(fetch, null, [url]);",
    "const get = opts.fetchImpl ?? fetch; await get(url);",
    "const get = fetch; const again = get; await again(url);",
    "const { fetchImpl: get } = opts; await get(url);",
    "const { fetch } = globalThis; await fetch(url);",
    "async function probe(get: typeof fetch) { return get(url); }",
  ])("finds a direct call however fetch is reached: %s", (source) => {
    expect(bareFetchCalls("a.ts", inModule(source))).toHaveLength(1);
  });

  it.each([
    "await boundedFetch(fetchImpl, url, {});",
    "await boundedFetch(opts.fetchImpl ?? fetch, url, {});",
    "const get = opts.fetchImpl ?? fetch; await boundedFetch(get, url, {});",
    "await prefetch(url); await fetched(url);",
    "const note = 'fetch(url)'; // fetch(url)",
  ])("leaves a read through boundedFetch, and a name that only contains fetch, alone: %s", (source) => {
    expect(bareFetchCalls("a.ts", inModule(source))).toEqual([]);
  });

  // GitLab #2193 criterion 2: the scope follows the scan's imports, and every other network read is classified.
  describe("connectedTierReadProblems", () => {
    const tree = (files: Record<string, string>) => [Object.keys(files), (path: string) => files[path]] as const;
    const entry = "import { probeNew } from './supabase-new-probe.js'; export const x = probeNew;";

    it("reports a direct read in a file the connected-tier scan imports, whatever its name", () => {
      const [files, read] = tree({ "src/scan/supabase.ts": entry, "src/scan/supabase-new-probe.ts": "export async function probeNew(opts: { fetchImpl: typeof fetch }) { return opts.fetchImpl('u'); }", "src/cli/perf-scan.ts": "" });
      expect(connectedTierReadProblems(files, read, {}, {}, {})).toEqual(["src/scan/supabase-new-probe.ts:1: a network read in the connected-tier closure that does not go through boundedFetch"]);
    });

    it("reports a network read in a new file outside the closure until it is classified", () => {
      const [files, read] = tree({ "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "", "src/scan/other-probe.ts": "import { request } from 'node:https'; export const r = request;" });
      expect(connectedTierReadProblems(files, read, {}, {}, {})).toEqual(["src/scan/other-probe.ts:1: a network read in a file neither in the connected-tier closure nor classified outside it"]);
      expect(connectedTierReadProblems(files, read, { "src/scan/other-probe.ts": "reason" }, {}, {})).toEqual([]);
    });

    it.each([
      ["import { connect } from 'node:net';", true],
      ["import { createSocket } from 'node:dgram';", true],
      ["import * as https from 'node:https';", true],
      ["import http from 'http';", true],
      ["import { request as send } from 'node:http';", true],
      ["const net = require('net');", true],
      ["const undici = await import('undici');", true],
      ["import { isIP } from 'node:net';", false],
      ["import type { Socket } from 'node:net';", false],
      ["import { type Socket, isIP } from 'node:net';", false],
      ["import { createServer } from 'node:http';", false],
      ["const socket = new WebSocket('wss://target.invalid');", true],
      ["const events = new globalThis.EventSource('https://target.invalid');", true],
      // GitLab #2230: any value export outside the proven-non-connecting set, and the require forms the old reader missed.
      ["import { ClientRequest } from 'node:http';", true],
      ["import { globalAgent } from 'node:https';", true],
      ["import { ProxyAgent, BalancedPool, upgrade } from 'undici';", true],
      ["import { lookup } from 'node:dns';", true],
      ["import WebSocketClient from 'ws';", true],
      ["import { createClient } from '@supabase/supabase-js';", true],
      ["const https = module.require('node:https');", true],
      ["import https = require('node:https');", true],
      ["export { connect } from 'node:net';", true],
    ] as const)("counts a connection-opening import of a raw client module, or a network constructor, as a network read: %s", (source, read) => {
      const [files, getText] = tree({ "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "", "src/x.ts": source });
      expect(connectedTierReadProblems(files, getText, {}, {}, {})).toHaveLength(read ? 1 : 0);
    });

    // GitLab #2230 criterion 1: a load the source text does not name is reported until the file is classified, wherever
    // the file is, and a classification for a file without one is stale.
    it.each([
      ["const load = createRequire(import.meta.url); load('node:https');", true],
      ["import { createRequire } from 'node:module'; createRequire(import.meta.url)('node:https');", true],
      ["const https = await import(name);", true],
      ["const https = await import(`node:${name}`);", true],
      ["const https = require(name);", true],
      ["const https = module.require(name);", true],
      ["const load = require; load('node:https');", true],
      ["process.binding('tcp_wrap');", true],
      ["new Worker(source, { eval: true });", true],
      ["const Client = globalThis[name];", true],
      ["const fs = await import('node:fs'); const path = require('node:path'); require.resolve('x');", false],
      ["const { require } = scope; const x = globalThis['structuredClone'];", false],
    ] as const)("counts a module load whose module the source text does not name as unclassified: %s", (source, unread) => {
      const [files, getText] = tree({ "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "", "src/x.ts": source });
      const problems = connectedTierReadProblems(files, getText, {}, {}, {});
      expect(problems.filter((p) => p.includes("a module load whose module the source text does not name"))).toHaveLength(unread ? 1 : 0);
      if (unread) expect(connectedTierReadProblems(files, getText, {}, {}, { "src/x.ts": "reason" }).filter((p) => p.includes("module load"))).toEqual([]);
    });

    it("reports a stale unread-load classification", () => {
      const [files, read] = tree({ "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "", "src/quiet.ts": "export const x = 1;" });
      expect(connectedTierReadProblems(files, read, {}, {}, { "src/quiet.ts": "reason", "src/gone.ts": "reason" })).toEqual([
        "src/quiet.ts: classified as an unread module load, but it has none (stale)",
        "src/gone.ts: classified as an unread module load, but it is not a tracked source (stale)",
      ]);
    });

    // GitLab #2231 item 7: the source set covers every TypeScript and JavaScript module flavour, so a read in a .js,
    // .jsx, .cjs or .cts file is held like one in a .ts file; tests, declarations and fixtures are not sources.
    it.each([
      ["src/a.ts", true], ["src/a.tsx", true], ["src/a.mts", true], ["src/a.cts", true],
      ["src/a.js", true], ["src/a.jsx", true], ["src/a.mjs", true], ["src/a.cjs", true],
      ["src/a.test.ts", false], ["src/a.test.cjs", false], ["src/a.d.ts", false], ["src/a.d.cts", false], ["src/scan/__fixtures__/a.ts", false], ["src/a.json", false],
    ] as const)("reads %s as a source: %s", (path, source) => {
      expect(isRatchetSource(path)).toBe(source);
    });

    it("follows a .cjs specifier to its .cts source, as a .js one to its .ts", () => {
      const [, read] = tree({ "src/scan/supabase.ts": "import { x } from './helper.cjs'; export const y = x;", "src/scan/helper.cts": "export const x = 1;", "src/cli/perf-scan.ts": "" });
      expect(importClosure(CONNECTED_TIER_ENTRIES, read)).toContain("src/scan/helper.cts");
    });

    // GitLab #4045: several files in one run, so a tree shared between a file's questions is never another file's.
    it.each([["src/a.ts", "src/b.ts", "src/c.ts"], ["src/c.ts", "src/b.ts", "src/a.ts"]])("answers for each file of one run from its own path and text, parsing it once (%s first)", (...order) => {
      const text: Record<string, string> = { "src/a.ts": "fetch('u');", "src/b.ts": "fetch('u');", "src/c.ts": "const load = createRequire(x);", "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "" };
      const before = parses;
      const problems = connectedTierReadProblems(order, (path) => text[path], {}, {}, {});
      expect(problems.map((p) => p.split(": ")[0]).sort()).toEqual(["src/a.ts:1", "src/b.ts:1", "src/c.ts:1"]);
      // Two for the closure's entries, one for each file.
      expect(parses - before).toBe(2 + order.length);
      // The same path with another text is another tree.
      expect(bareFetchCalls(order[2]!, "\nfetch('u');")).toEqual([`${order[2]}:2`]);
    });

    it("follows a re-export into the closure, as an import", () => {
      const [, read] = tree({ "src/scan/supabase.ts": "export * from './helper.js';", "src/scan/helper.ts": "export const x = 1;", "src/cli/perf-scan.ts": "" });
      expect(importClosure(CONNECTED_TIER_ENTRIES, read)).toContain("src/scan/helper.ts");
    });

    it("reports a stale classification", () => {
      const [files, read] = tree({ "src/scan/supabase.ts": "", "src/cli/perf-scan.ts": "", "src/quiet.ts": "export const x = 1;" });
      expect(connectedTierReadProblems(files, read, { "src/quiet.ts": "reason" }, {}, {})).toEqual(["src/quiet.ts: classified as a network read outside the connected tier, but it makes none (stale)"]);
    });
  });

  it("follows the scan's imports: the closure reaches the Supabase scan's own helpers and the performance-advisor CLI", () => {
    const closure = importClosure(CONNECTED_TIER_ENTRIES, readTracked);
    expect(closure).toEqual(expect.arrayContaining(["src/scan/supabase.ts", "src/scan/supabase-authorization.ts", "src/scan/supabase-splinter.ts", "src/cli/perf-scan.ts", BOUNDED_FETCH]));
  });

  it("has no network read in the connected-tier closure outside boundedFetch, and every other network read in src/ is classified", () => {
    expect(connectedTierReadProblems(trackedSources(), readTracked)).toEqual([]);
  });
});

describe("boundedFetch", () => {
  const limits = { timeoutMs: 200, maxBytes: 1024 };

  it("reads a normal response whole", async () => {
    const fetchImpl = (async () => new Response("hello", { status: 201, headers: { "content-type": "text/plain" } })) as unknown as typeof fetch;
    await expect(boundedFetch(fetchImpl, "http://x", {}, limits)).resolves.toMatchObject({ ok: true, status: 201, contentType: "text/plain", text: "hello" });
  });

  it("drops a leading UTF-8 BOM, as res.text() does", async () => {
    const fetchImpl = (async () => new Response("\uFEFF{\"a\":1}")) as unknown as typeof fetch;
    const res = await boundedFetch(fetchImpl, "http://x", {}, limits);
    expect(JSON.parse(res.text)).toEqual({ a: 1 });
  });

  it("throws a deadline ProbeLimitError even when the injected fetch ignores the signal", async () => {
    const fetchImpl = (() => new Promise(() => undefined)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, limits).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProbeLimitError);
    expect((err as ProbeLimitError).limit).toBe("deadline");
  });

  it("throws a deadline ProbeLimitError when the body stalls after the headers", async () => {
    const stalled = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); } });
    const fetchImpl = (async () => new Response(stalled)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, limits).catch((e: unknown) => e);
    expect((err as ProbeLimitError).limit).toBe("deadline");
  });

  it("throws a size-cap ProbeLimitError and cancels the stream once the body passes the cap", async () => {
    let cancelled = false;
    const endless = new ReadableStream({
      pull(c) { c.enqueue(new Uint8Array(400)); },
      cancel() { cancelled = true; },
    });
    const fetchImpl = (async () => new Response(endless)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, { timeoutMs: 5000, maxBytes: 1024 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProbeLimitError);
    expect((err as ProbeLimitError).limit).toBe("size cap");
    expect((err as ProbeLimitError).message).toContain("1024-byte");
    expect(cancelled).toBe(true);
  });

  it("passes a non-limit failure through unchanged", async () => {
    const fetchImpl = (async () => { throw new Error("connect ECONNREFUSED"); }) as unknown as typeof fetch;
    await expect(boundedFetch(fetchImpl, "http://x", {}, limits)).rejects.toThrow("connect ECONNREFUSED");
  });
});
