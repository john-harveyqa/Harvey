// GitLab #1993: framework evidence for the six route-tree shapes the path alone does not decide
// (src/scan/shipping-path.ts routeTreeSites). The secret producers lower a credential in a test- or
// tooling-named folder to Low; in these shapes the folder may be a served URL segment, or hold a module
// a served route bundles, depending on which framework owns the tree. That is decided here from the
// framework's own configuration in the scanned tree, read through the shared MechanicalScanContext:
// only files the context admitted (so nothing outside the scan root), each read at most once per
// scan, each refused above CONFIG_READ_MAX_BYTES. Evidence that is absent, unreadable, too large or
// malformed keeps the Low, and the row says which.
//
// The configuration must sit in the folder that is the framework's project root for this tree, not
// anywhere above it: Next.js routes only `<root>/app` and `<root>/src/app`, so an `app/` folder deeper
// in a Next.js repository (a Rails app beside it) is not its router. A configuration folder that is
// itself test or tooling code (`scripts/site/`) is not evidence.
//
// What raises a file:
//   - vercel-api: `vercel.json` or `.vercel/project.json` beside `api/`, outside a Next.js project
//     (whose Vercel functions come from app/ and pages/); every source file under `api/` whose name and
//     folders do not start with `_` or `.` is a function.
//   - pages-functions: a Cloudflare Pages project beside `functions/` (`pages_build_output_dir` in a
//     wrangler file, or a package script that runs `wrangler pages`); every JS/TS file that exports an
//     onRequest handler is routed.
//   - routes: SvelteKit (`svelte.config.*` naming @sveltejs, or the @sveltejs/kit dependency) for
//     `<root>/src/routes/`, Remix or React Router for `<root>/app/routes/`. Only `+` and `route.*`
//     files are routed, so another module is raised when such a file of the same tree imports it.
//   - server: Nuxt (`nuxt.config.*` or the nuxt dependency, beside server/ or beside its src/) serves
//     `server/api|routes|middleware|plugins` by path; an Express-style server (a SERVER_PACKAGES runtime
//     dependency in the nearest package.json at or above server/) serves what the package's declared
//     production entry imports: package.json main, bin, start or serve script, npm's default server.js, a
//     Dockerfile CMD or ENTRYPOINT, or a Procfile web line. A file merely calling listen() is not an entry.
//   - app-router: Next.js (`next.config.*` or the next dependency); a module is raised when an App
//     Router convention file of the same tree imports it.
//   - nested-pages: Next.js, or Astro for `<root>/src/pages/`; every page file is routed (Astro leaves
//     out a `_`-prefixed one).
// In every shape a file the tree's served files import, directly or through other modules, is raised
// too, within EVIDENCE_WORK_BUDGET for the whole scan. "Imports" is the context's import graph, which follows `import` statements, tsconfig paths and
// workspace packages; a `require`, a dynamic `import()` and a re-export are not edges in it.

import type { MechanicalScanContext } from "./mechanical-context.js";
import { finalStageCommands } from "./dockerfile-stages.js";
import { isNonShippingPath, isTestPath, routeTreeSites, type RouteTreeAnswer, type RouteTreeFramework, type RouteTreeSite } from "./shipping-path.js";

/** Largest configuration file read for this evidence, in bytes. */
export const CONFIG_READ_MAX_BYTES = 256 * 1024;

export type RouteTreeEvidenceSource = Pick<MechanicalScanContext, "readAdmittedText" | "admittedFileSize" | "importGraph" | "envSourceFiles">;

type Framework = "vercel" | "pages" | "sveltekit" | "remix" | "nuxt" | "node-server" | "next" | "astro";
type Found = { by: string } | { problem: string } | undefined;
type Manifest = { deps: ReadonlySet<string>; runtime: ReadonlySet<string>; scripts: readonly string[]; scriptNames: ReadonlySet<string>; main?: string; bin: readonly string[]; start?: string; serve?: string };
// `scope`: for an Express-style server, the package folder whose declared production entries are the roots.
type Evidence = { established: true; framework: Framework; by: string; scope?: string } | { established: false; why: string };

const JS_CONFIG = ["js", "mjs", "cjs", "ts", "mts", "cts"] as const;
const configNames = (stem: string): string[] => JS_CONFIG.map((ext) => `${stem}.${ext}`);
const SOURCE = /\.[cm]?[jt]sx?$/;
const VERCEL_FUNCTION = /\.(?:[cm]?[jt]s|go|py|rb)$/;
const PAGES_FUNCTION = /\.(?:m?js|ts)$/;
const PAGE_FILE = /\.(?:[cm]?[jt]sx?|astro|mdx?)$/;
const APP_ROUTER_FILE = /^(?:page|route|layout|template|default|loading|error|global-error|not-found|forbidden|unauthorized|opengraph-image|twitter-image|icon|apple-icon|sitemap|robots|manifest)\.(?:[cm]?[jt]sx?|mdx?)$/;
const ROUTES_CONVENTION_FILE = /^(?:\+|route\.[cm]?[jt]sx?$)/;
const NITRO_SERVED = /^(?:api|routes|middleware|plugins)\//;
// GitLab !339 339-S1-1: every pattern here runs on scanned-target text, so each is linear: a run of
// whitespace is matched only right after a literal, never by a `^\s*` under the m flag (which restarts at
// every line of a blank-line run), and the `export { ... }` list is found by exportsOnRequest below.
// Pages builds its route table from the onRequest* handlers a file exports; a file under functions/ that
// exports none is a helper, bundled only when a handler imports it.
const PAGES_HANDLER_DECLARATION = /\bexport[ \t]+(?:async[ \t]+)?function[ \t]+onRequest|\bexport[ \t]+(?:const|let|var)[ \t]+onRequest/;
const PAGES_OUTPUT_DIR = /^[ \t]*pages_build_output_dir[ \t]*=|"pages_build_output_dir"[ \t]*:/m;
/** Largest source text, in characters, read for a Pages handler export or a server start. */
export const SOURCE_SCAN_MAX_CHARS = 512 * 1024;

const WORD = /\w/;
// `export { handler as onRequest }` or `export { onRequestGet }`: an onRequest word between an `export {`
// and its closing brace. Each search resumes past the previous one, so the whole text is scanned once.
function exportsOnRequest(text: string): boolean {
  if (PAGES_HANDLER_DECLARATION.test(text)) return true;
  const open = /\bexport[ \t\r\n]*\{/g;
  let close = -1;
  let word = -1;
  for (let m = open.exec(text); m !== null; m = open.exec(text)) {
    const from = m.index + m[0].length;
    if (close < from) {
      close = text.indexOf("}", from);
      if (close < 0) close = text.length;
    }
    while (word < from || (word !== Number.POSITIVE_INFINITY && WORD.test(text[word - 1] ?? ""))) {
      word = text.indexOf("onRequest", Math.max(from, word + 1));
      if (word < 0) word = Number.POSITIVE_INFINITY;
    }
    if (word < close) return true;
    if (close === text.length) return false;
    open.lastIndex = close;
  }
  return false;
}
const WRANGLER_FILES = ["wrangler.toml", "wrangler.json", "wrangler.jsonc"] as const;
const SERVER_PACKAGES = ["express", "koa", "fastify", "hono", "@hapi/hapi", "restify", "polka"] as const;
const REMIX_PACKAGES = ["@remix-run/dev", "@remix-run/react", "@remix-run/node", "@react-router/dev", "@react-router/fs-routes", "remix-flat-routes"] as const;

const LABEL: Record<RouteTreeSite["shape"], string> = {
  "vercel-api": "Vercel api/",
  "pages-functions": "Cloudflare Pages functions/",
  routes: "SvelteKit or Remix routes/",
  server: "Nuxt or Express server/",
  "app-router": "Next.js App Router app/",
  "nested-pages": "Next.js or Astro pages/",
};

const where = (owner: string): string => (owner === "" ? "the scan root" : owner.slice(0, -1));
const fileName = (path: string): string => path.slice(path.lastIndexOf("/") + 1);
// The folder of the file an evidence string names first (`src/nuxt.config.ts`, `package.json (dependency nuxt)`), ending in `/` or empty.
const folderOf = (by: string): string => {
  const file = by.split(" ")[0] ?? "";
  return file.slice(0, file.lastIndexOf("/") + 1);
};
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

function jsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Called as the evidence pass works: once per site decided, and once per file it examines or walks. */
interface RouteTreeObserver {
  site?(site: RouteTreeSite): void;
  visit?(path: string): void;
}

/**
 * GitLab !339 339-S2-1 and 339-S3-1: the most work the whole evidence pass does in one scan, counted once per
 * file examined as a candidate root, once per file the import walk visits, once per import it follows (each
 * file's imports read once and de-duplicated), once per declaration read for a production entry, and once per
 * 4 KiB of text read for a handler export or a declared command. A site decided after it is spent keeps main's
 * Low and says so.
 */
const EVIDENCE_WORK_BUDGET = 1_000_000;

type EntryHow = "package.json main" | "package.json bin" | "package.json start script" | "package.json serve script" | "npm's default start, server.js" | "Dockerfile CMD" | "Dockerfile ENTRYPOINT" | "Procfile web process";
interface Entries { entries: { path: string; how: EntryHow }[]; notes: string[]; facts: string[]; exhausted: boolean }
interface Walk { reached: Map<string, string>; notes: string[]; exhausted: boolean }

const BUILD_OUTPUT = /^(?:dist|build|out|lib)\//;
const SOURCE_EXTENSIONS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"] as const;
const SERVER_SEGMENT = /(?<![^/])server\//;
const NOTE_LIMIT = 3;

// GitLab !339 339-R3-2: a declared command names a production entry only when it is ONE command (no `&&`, `||`,
// `;`, `|` or `&`) whose program, after leading `NAME=value` assignments, `cross-env`, `env` and `exec`, is a
// runtime that runs a script: node, tsx, ts-node, bun (optionally `run`), `deno run`, `pm2 start` or
// pm2-runtime. The entry is its first operand that is not an option or an option's value. A dev server,
// bundler, watcher, test runner, package-manager indirection (`npm run serve:prod`) or anything else the
// parser does not recognise names no entry, so the folder keeps main's Low.
const RUNTIMES = new Set(["node", "nodejs", "tsx", "ts-node", "ts-node-esm", "bun", "deno", "pm2", "pm2-runtime"]);
const OPTIONS_WITH_VALUE = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--title", "--env-file", "--config", "-c", "-P", "--project", "--tsconfig", "-O", "--compiler-options", "--name", "-n", "-i", "--instances", "--cwd", "--interpreter"]);
// Options that make the runtime run no script file, or run it as a watcher or a test runner.
// `--run` runs a package.json script by name (Node 22+), an indirection like `npm run` (GitLab !339 339-R4-1).
// bun's `--filter`/`-F` runs a workspace's package script, never a file (GitLab !339 339-R5-1).
const OPTIONS_WITHOUT_ENTRY = new Set(["-e", "--eval", "-p", "--print", "--run", "--filter", "-F", "--test", "--watch", "--watch-path", "-w", "--check", "-v", "--version", "-h", "--help"]);
// Subcommands that watch, test, build or install instead of running a script.
const NON_RUNNING_SUBCOMMANDS = new Set(["tsx watch", "bun test", "bun build", "bun install", "bun add", "bun x", "bun dev", "bun create", "bun pm"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const RUNTIME_LIST = "node, tsx, ts-node, bun, deno run, pm2 start or pm2-runtime";

/** A command's words, or undefined when it is more than one command. Quotes group; one linear pass. */
function commandWords(command: string): string[] | undefined {
  const words: string[] = [];
  let word = "";
  let quote = "";
  let inWord = false;
  for (const ch of command) {
    if (quote !== "") {
      if (ch === quote) quote = "";
      else word += ch;
    } else if (ch === "\"" || ch === "'" || ch === "`") {
      quote = ch;
      inWord = true;
    } else if (ch === "&" || ch === ";" || ch === "|" || ch === "\n") {
      return undefined;
    } else if (ch === " " || ch === "\t" || ch === "\r") {
      if (inWord) words.push(word);
      word = "";
      inWord = false;
    } else {
      word += ch;
      inWord = true;
    }
  }
  if (inWord) words.push(word);
  return words;
}

/**
 * The script a runtime runs in `words`, or undefined when the words are not a runtime running one script.
 * GitLab !339 339-R4-1: the operand must be a file by its shape, a path with a `/` or a name with a source
 * extension, and not a package.json script name (`scripts`). A bare word in that position is a task name
 * (`bun run server`, `bun server`), a subcommand or a process-manager argument, so it names no entry.
 * GitLab !339 339-R5-1: after an option the parser does not know, the next word may be that option's value
 * (`--diagnostic-dir ./server`), so the operand is then taken only as written with a source extension
 * (`exact`): no added extension and no `<dir>/index` lookup.
 */
function runtimeScript(words: readonly string[], scripts: ReadonlySet<string>): { operand: string; exact: boolean } | undefined {
  let at = 0;
  for (;;) {
    const word = words[at];
    if (word === undefined) return undefined;
    if (ASSIGNMENT.test(word) || word === "cross-env" || word === "env" || word === "exec") at += 1;
    else break;
  }
  const program = fileName(words[at] ?? "");
  if (!RUNTIMES.has(program)) return undefined;
  at += 1;
  if (program === "deno" || program === "pm2") {
    if (words[at] !== (program === "deno" ? "run" : "start")) return undefined;
    at += 1;
  } else if ((program === "bun" && words[at] === "run") || (program === "pm2-runtime" && words[at] === "start")) at += 1;
  else if (NON_RUNNING_SUBCOMMANDS.has(`${program} ${words[at] ?? ""}`)) return undefined;
  let exact = false;
  for (; at < words.length; at += 1) {
    const word = words[at]!;
    if (word === "--" || !word.startsWith("-")) {
      const operand = word === "--" ? words[at + 1] : word;
      if (operand === undefined || scripts.has(operand.replace(/^\.\//, ""))) return undefined;
      const name = fileName(operand);
      if (!(operand.includes("/") || SOURCE.test(operand)) || operand.includes("*") || /^ecosystem\b|\.config\.[cm]?js$/.test(name)) return undefined;
      if (exact && !SOURCE.test(operand)) return undefined;
      return { operand, exact };
    }
    const flag = word.includes("=") ? word.slice(0, word.indexOf("=")) : word;
    if (OPTIONS_WITHOUT_ENTRY.has(flag)) return undefined;
    if (!word.includes("=") && OPTIONS_WITH_VALUE.has(flag)) at += 1;
    else if (!word.includes("=")) exact = true;
  }
  return undefined;
}

/** Words of a Dockerfile CMD or ENTRYPOINT: the JSON exec form, or the shell form split like a command. */
function dockerWords(args: string): { words: string[]; exec: boolean } | undefined {
  if (args.trimStart().startsWith("[")) {
    try {
      const value: unknown = JSON.parse(args);
      return Array.isArray(value) && value.every((part) => typeof part === "string") ? { words: value as string[], exec: true } : undefined;
    } catch {
      return undefined;
    }
  }
  const words = commandWords(args);
  return words === undefined ? undefined : { words, exec: false };
}

// A final stage named like tests or development (`e2e`, `test`, `dev`) is not what production runs.
const NON_PRODUCTION_STAGE = /(?:^|[-_.])(?:tests?|e2e|spec|ci|dev|development|debug|local)(?:$|[-_.])/;

/**
 * Build the evidence for one scan. Nothing is read until a path in one of the shapes asks, nothing twice, each
 * site's evidence is decided once, each import walk runs once (once per package for an Express-style server),
 * and the whole pass stays within `budget` units of work.
 */
export function routeTreeFramework(source: RouteTreeEvidenceSource, observe?: RouteTreeObserver, budget = EVIDENCE_WORK_BUDGET): RouteTreeFramework {
  const reads = new Map<string, { text: string } | { problem: string } | undefined>();
  const manifests = new Map<string, Manifest | { problem: string } | undefined>();
  const evidenceBySite = new Map<string, Evidence>();
  const walks = new Map<string, Walk>();
  const entriesByPackage = new Map<string, Entries>();
  const handlers = new Map<string, "yes" | "no" | "oversize">();
  const answers = new Map<string, RouteTreeAnswer | undefined>();
  let spent = 0;
  const charge = (path: string, units = 1): void => {
    spent += units;
    observe?.visit?.(path);
  };
  // Work that is not a file visit (an import followed, a declaration read) counts against the budget too.
  const spend = (units: number): void => {
    spent += units;
  };

  const read = (path: string): { text: string } | { problem: string } | undefined => {
    if (!reads.has(path)) {
      const size = source.admittedFileSize(path);
      let text: string | undefined;
      reads.set(path, size === undefined
        ? undefined
        : size > CONFIG_READ_MAX_BYTES
          ? { problem: `${path} is larger than the ${CONFIG_READ_MAX_BYTES / 1024} KiB bound and was not read` }
          : (text = source.readAdmittedText(path)) === undefined ? { problem: `${path} could not be read` } : { text });
    }
    return reads.get(path);
  };

  const manifest = (owner: string): Manifest | { problem: string } | undefined => {
    if (!manifests.has(owner)) {
      const path = `${owner}package.json`;
      const file = read(path);
      const pkg = file !== undefined && "text" in file ? jsonObject(file.text) : undefined;
      if (file === undefined || "problem" in file) manifests.set(owner, file);
      else if (pkg === undefined) manifests.set(owner, { problem: `${path} did not parse as a JSON object` });
      else {
        const names = (keys: readonly string[]): Set<string> => new Set(keys.flatMap((key) => (isRecord(pkg[key]) ? Object.keys(pkg[key]) : [])));
        const scripts = isRecord(pkg.scripts) ? pkg.scripts : {};
        const script = (name: string): string | undefined => (typeof scripts[name] === "string" ? scripts[name] : undefined);
        manifests.set(owner, {
          deps: names(["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]),
          runtime: names(["dependencies", "optionalDependencies"]),
          scripts: Object.values(scripts).filter((v): v is string => typeof v === "string"),
          scriptNames: new Set(Object.keys(scripts)),
          main: typeof pkg.main === "string" ? pkg.main : undefined,
          bin: typeof pkg.bin === "string" ? [pkg.bin] : isRecord(pkg.bin) ? Object.values(pkg.bin).filter((v): v is string => typeof v === "string") : [],
          start: script("start"),
          serve: script("serve"),
        });
      }
    }
    return manifests.get(owner);
  };

  // The first of `names` present in `owner` that `check` accepts; else the first problem among the present ones (`check` returns a problem string to refuse).
  const config = (owner: string, names: readonly string[], check: (text: string, path: string) => string | undefined = () => undefined): Found => {
    let problem: string | undefined;
    for (const name of names) {
      const path = `${owner}${name}`;
      const file = read(path);
      if (file === undefined) continue;
      const refused = "problem" in file ? file.problem : check(file.text, path);
      if (refused === undefined) return { by: path };
      problem ??= refused;
    }
    return problem === undefined ? undefined : { problem };
  };

  // `runtime`: only `dependencies` and `optionalDependencies` count, the packages the deployed application
  // installs. A library that lists next as a peer, or a repository whose only express is a devDependency for a
  // mock server, does not deploy that framework (GitLab !339 339-R1-1 and the round-1 defect advisory).
  const dependency = (owner: string, names: readonly string[], runtime = false): Found => {
    const pkg = manifest(owner);
    if (pkg === undefined || "problem" in pkg) return pkg;
    const name = names.find((candidate) => (runtime ? pkg.runtime : pkg.deps).has(candidate));
    return name === undefined ? undefined : { by: `${owner}package.json (${runtime ? "runtime dependency" : "dependency"} ${name})` };
  };

  // The first source that establishes the framework wins; a problem is reported only when none does.
  const decide = (framework: Framework, owner: string, found: readonly Found[], missing: string): Evidence => {
    if (isNonShippingPath(owner)) return { established: false, why: `the folder that would hold its configuration, ${where(owner)}, is itself test or tooling code` };
    for (const entry of found) if (entry !== undefined && "by" in entry) return { established: true, framework, by: entry.by };
    const problem = found.find((entry): entry is { problem: string } => entry !== undefined && "problem" in entry);
    return { established: false, why: problem?.problem ?? missing };
  };

  // `runtime` false only where counting more projects as Next.js keeps more rows Low (the Vercel exclusion).
  const nextjs = (owner: string, runtime = true): Evidence =>
    decide("next", owner, [config(owner, configNames("next.config")), dependency(owner, ["next"], runtime)],
      `no next.config file and no next ${runtime ? "runtime dependency (dependencies or optionalDependencies)" : "dependency"} in ${where(owner)}`);

  // GitLab !339 339-S1-1: each site's evidence is decided once per scan, however many credentials sit in it.
  const evidence = (site: RouteTreeSite): Evidence => {
    const key = `${site.shape}\0${site.owner}\0${site.tree}\0${site.router ?? ""}\0${site.srcPages === true}`;
    let found = evidenceBySite.get(key);
    if (found === undefined) {
      observe?.site?.(site);
      found = decideSite(site);
      evidenceBySite.set(key, found);
    }
    return found;
  };

  const decideSite = (site: RouteTreeSite): Evidence => {
    const { owner } = site;
    switch (site.shape) {
      case "vercel-api": {
        const json = (text: string, path: string): string | undefined => (jsonObject(text) === undefined ? `${path} did not parse as a JSON object` : undefined);
        const vercel = decide("vercel", owner, [config(owner, ["vercel.json", ".vercel/project.json"], json)], `no vercel.json or .vercel/project.json in ${where(owner)}`);
        if (!vercel.established) return vercel;
        const next = nextjs(owner, false);
        return next.established
          ? { established: false, why: `${next.by} makes ${where(owner)} a Next.js project, whose Vercel functions come from app/ and pages/, and the scan does not read its root api/ folder as functions` }
          : vercel;
      }
      case "pages-functions": {
        const pkg = manifest(owner);
        const script: Found = pkg !== undefined && "scripts" in pkg
          ? (pkg.scripts.some((s) => /\bwrangler\s+pages\b/.test(s)) ? { by: `${owner}package.json (a wrangler pages script)` } : undefined)
          : pkg;
        return decide("pages", owner, [config(owner, WRANGLER_FILES, (text, path) => (PAGES_OUTPUT_DIR.test(text) ? undefined : `${path} declares no pages_build_output_dir, so it configures a Worker, not a Pages project`)), script],
          `no Cloudflare Pages configuration (a wrangler file with pages_build_output_dir, or a wrangler pages script) in ${where(owner)}`);
      }
      case "routes":
        if (site.router === "sveltekit") {
          return decide("sveltekit", owner, [config(owner, configNames("svelte.config"), (text, path) => (/@sveltejs\//.test(text) ? undefined : `${path} does not name @sveltejs, so it does not show SvelteKit`)), dependency(owner, ["@sveltejs/kit"])],
            `no svelte.config file and no @sveltejs/kit dependency in ${where(owner)}`);
        }
        if (site.router === "remix") {
          return decide("remix", owner, [
            config(owner, [...configNames("remix.config"), ...configNames("react-router.config")]),
            config(owner, configNames("vite.config"), (text, path) => (/@remix-run\/dev|@react-router\/dev/.test(text) ? undefined : `${path} names no Remix or React Router plugin`)),
            dependency(owner, REMIX_PACKAGES),
          ], `no Remix or React Router configuration or dependency in ${where(owner)}`);
        }
        return { established: false, why: `${site.tree.slice(0, -1)} is neither a SvelteKit src/routes/ folder nor a Remix app/routes/ folder` };
      case "server": {
        // Nuxt keeps server/ at its project root, or beside its src/ directory.
        const nuxtRoot = owner.replace(/(?<![^/])src\/$/, "");
        const nuxt = decide("nuxt", owner, [config(owner, configNames("nuxt.config")), config(nuxtRoot, configNames("nuxt.config")), dependency(owner, ["nuxt"]), dependency(nuxtRoot, ["nuxt"])], "");
        if (nuxt.established) return nuxt;
        // An Express-style server/ folder sits anywhere in its package: the nearest package.json at or above it
        // decides, by a runtime dependency on a server framework. The folder holding server/ must not itself be
        // test or tooling code (`playground/server/` with no package.json of its own, GitLab !339 339-R1-1).
        if (isNonShippingPath(owner)) return { established: false, why: `the folder that holds server/, ${where(owner)}, is itself test or tooling code` };
        let pkg = owner;
        while (pkg !== "" && read(`${pkg}package.json`) === undefined) pkg = pkg.slice(0, pkg.slice(0, -1).lastIndexOf("/") + 1);
        const server = decide("node-server", pkg, [dependency(pkg, SERVER_PACKAGES, true)], `no nuxt.config file, no nuxt dependency, and no server framework runtime dependency (${SERVER_PACKAGES.join(", ")} in dependencies or optionalDependencies) in ${read(`${pkg}package.json`) === undefined ? "any package.json at or above it" : `${pkg}package.json`}`);
        return server.established ? { ...server, scope: pkg } : nuxt.why === "" ? server : nuxt;
      }
      case "app-router":
        return nextjs(owner);
      case "nested-pages": {
        const next = nextjs(owner);
        if (next.established || !site.srcPages) return next;
        return decide("astro", owner, [config(owner, configNames("astro.config")), dependency(owner, ["astro"], true)],
          `no next.config or astro.config file and no next or astro runtime dependency in ${where(owner)}`);
      }
    }
  };

  // The scan's source files once, sorted, so a tree's candidate roots are found by range instead of a full pass.
  let index: { texts: ReadonlyMap<string, string>; sorted: readonly string[] } | undefined;
  const files = (): { texts: ReadonlyMap<string, string>; sorted: readonly string[] } =>
    (index ??= { texts: new Map(source.envSourceFiles.map((file) => [file.path, file.text])), sorted: source.envSourceFiles.map((file) => file.path).sort() });
  const under = (prefix: string): readonly string[] => {
    const { sorted } = files();
    let low = 0;
    let high = sorted.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (sorted[mid]! < prefix) low = mid + 1;
      else high = mid;
    }
    let end = low;
    while (end < sorted.length && sorted[end]!.startsWith(prefix)) end += 1;
    return sorted.slice(low, end);
  };

  // A Pages handler export, read once per file; above SOURCE_SCAN_MAX_CHARS the file is not read (GitLab !339 339-S1-1).
  const handler = (path: string): "yes" | "no" | "oversize" => {
    let answer = handlers.get(path);
    if (answer === undefined) {
      const text = files().texts.get(path) ?? "";
      if (text.length > SOURCE_SCAN_MAX_CHARS) answer = "oversize";
      else {
        charge(path, 1 + Math.floor(text.length / 4096));
        answer = exportsOnRequest(text) ? "yes" : "no";
      }
      handlers.set(path, answer);
    }
    return answer;
  };

  // Is this file served by its path once the framework is established?
  const servedByPath = (site: RouteTreeSite, framework: Framework, path: string): boolean => {
    const inside = path.slice(site.tree.length);
    switch (site.shape) {
      case "vercel-api": return VERCEL_FUNCTION.test(path) && !inside.split("/").some((part) => part.startsWith("_") || part.startsWith("."));
      case "pages-functions": return PAGES_FUNCTION.test(path) && handler(path) === "yes";
      case "routes": return ROUTES_CONVENTION_FILE.test(fileName(path));
      case "server": return framework === "nuxt" && NITRO_SERVED.test(inside) && SOURCE.test(path);
      case "app-router": return APP_ROUTER_FILE.test(fileName(path));
      case "nested-pages": return PAGE_FILE.test(path) && (framework !== "astro" || !inside.split("/").some((part) => part.startsWith("_")));
    }
  };

  // A source file a declared command names, resolved inside the package: as written, with a source extension
  // when it has none, or, for build output (dist/, build/, out/, lib/), the same path under src/ with any source
  // extension (the TypeScript outDir convention), when that file is in the scan.
  // `exact` (an operand after an option the parser does not know): as written, or its build-output mapping only.
  const resolveEntry = (pkg: string, token: string, exact = false): string | undefined => {
    const relative = token.replace(/^\.\//, "");
    if (relative === "" || relative.startsWith("/") || relative.split("/").includes("..")) return undefined;
    const { texts } = files();
    const stem = relative.replace(/\.[cm]?[jt]sx?$/, "");
    const candidates = exact ? [relative] : [relative, ...SOURCE_EXTENSIONS.map((ext) => `${stem}${ext}`), ...SOURCE_EXTENSIONS.map((ext) => `${stem}/index${ext}`)];
    if (BUILD_OUTPUT.test(relative)) candidates.push(...SOURCE_EXTENSIONS.map((ext) => `src/${stem.replace(BUILD_OUTPUT, "")}${ext}`));
    return candidates.map((candidate) => `${pkg}${candidate}`).find((candidate) => texts.has(candidate));
  };

  // GitLab !339 339-R1-1 rounds 2 and 3: what the package declares it runs in production, and nothing else:
  // package.json `main` and `bin`, the script its `start` and `serve` commands run (or npm's default
  // `node server.js` when there is no start script), the final Docker stage's effective CMD and ENTRYPOINT
  // (dockerfile-stages.ts: no other stage, no HEALTHCHECK, and not a stage named like tests or development),
  // and a Procfile `web:` line, in the package folder. Commands are read by runtimeScript above; command text
  // never reaches a reason. `facts` says, for each declaration, why it named no entry.
  const declaredEntries = (pkg: string): Entries => {
    const cached = entriesByPackage.get(pkg);
    if (cached !== undefined) return cached;
    const result: Entries = { entries: [], notes: [], facts: [], exhausted: false };
    // GitLab !339 339-S4-1: each kind of fact once, however many lines repeat it, so the reason has a fixed length.
    const fact = (text: string): void => {
      if (!result.facts.includes(text)) result.facts.push(text);
    };
    if (spent >= budget) {
      result.exhausted = true;
      entriesByPackage.set(pkg, result);
      return result;
    }
    const seen = new Set<string>();
    const add = (token: string, how: EntryHow, from: string, what: string, exact = false): void => {
      if (spent >= budget) {
        result.exhausted = true;
        return;
      }
      spend(1);
      const path = how === "npm's default start, server.js" ? `${pkg}server.js` : resolveEntry(pkg, token, exact);
      if (path === undefined) result.notes.push(`the file ${from} runs or names as its ${what} is not a source file in the scan (for build output under dist/, build/, out/ or lib/, no matching file under src/ either)`);
      else if (isNonShippingPath(path)) result.notes.push(`${path}, named by ${from} as its ${what}, is under a test or tooling folder and was not followed`);
      else if (!seen.has(path)) {
        seen.add(path);
        result.entries.push({ path, how });
      }
    };
    const command = (text: string, how: EntryHow, from: string, what: string): void => {
      spend(1 + Math.floor(text.length / 4096));
      const words = commandWords(text);
      const script = words === undefined ? undefined : runtimeScript(words, scriptNames);
      if (script === undefined) fact(`its ${what} is not a single command that runs a source file with ${RUNTIME_LIST}`);
      else add(script.operand, how, from, what, script.exact);
    };
    const meta = manifest(pkg);
    const pkgJson = `${pkg}package.json`;
    const scriptNames: ReadonlySet<string> = meta !== undefined && "scriptNames" in meta ? meta.scriptNames : new Set();
    if (meta !== undefined && "deps" in meta) {
      if (meta.main === undefined && meta.bin.length === 0) fact(`${pkgJson} has no main or bin field`);
      if (meta.main !== undefined) add(meta.main, "package.json main", pkgJson, "main");
      for (const bin of meta.bin) add(bin, "package.json bin", pkgJson, "bin");
      if (meta.start !== undefined) command(meta.start, "package.json start script", pkgJson, "start script");
      else if (files().texts.has(`${pkg}server.js`)) add("server.js", "npm's default start, server.js", pkgJson, "default start");
      else fact(`${pkgJson} has no start script and there is no server.js for npm's default start`);
      if (meta.serve !== undefined) command(meta.serve, "package.json serve script", pkgJson, "serve script");
    }
    const dockerPath = `${pkg}Dockerfile`;
    const docker = read(dockerPath);
    if (docker === undefined) fact(`there is no Dockerfile in ${where(pkg)}`);
    else if ("problem" in docker) fact(docker.problem);
    else {
      spend(1 + Math.floor(docker.text.length / 4096));
      const final = finalStageCommands(docker.text);
      const entrypoint = final.entrypoint === undefined ? undefined : dockerWords(final.entrypoint.args);
      const cmd = final.cmd === undefined ? undefined : dockerWords(final.cmd.args);
      // Docker runs ENTRYPOINT alone in shell form, with CMD appended in exec form, and CMD alone without one.
      const words = final.entrypoint === undefined ? cmd?.words
        : entrypoint === undefined ? undefined
          : !entrypoint.exec ? entrypoint.words
            : final.cmd === undefined ? entrypoint.words
              : cmd?.exec === true ? [...entrypoint.words, ...cmd.words] : undefined;
      const script = words === undefined ? undefined : runtimeScript(words, scriptNames);
      if (final.name !== undefined && NON_PRODUCTION_STAGE.test(final.name)) fact(`the final stage of ${dockerPath} is named like a test or development stage`);
      else if (final.cmd === undefined && final.entrypoint === undefined) fact(`the final stage of ${dockerPath} sets no CMD or ENTRYPOINT`);
      else if (script === undefined) fact(`the final-stage command of ${dockerPath} is not a single command that runs a source file with ${RUNTIME_LIST}`);
      else add(script.operand, final.entrypoint === undefined ? "Dockerfile CMD" : "Dockerfile ENTRYPOINT", dockerPath, "final-stage command", script.exact);
    }
    const procPath = `${pkg}Procfile`;
    const procfile = read(procPath);
    if (procfile === undefined) fact(`there is no Procfile in ${where(pkg)}`);
    else if ("problem" in procfile) fact(procfile.problem);
    else {
      const lines = procfile.text.split("\n");
      spend(lines.length);
      const web = lines.filter((line) => line.trimStart().startsWith("web:"));
      if (web.length === 0) fact(`${procPath} has no web line`);
      for (const line of web) command(line.trimStart().slice(4), "Procfile web process", procPath, "web process");
    }
    entriesByPackage.set(pkg, result);
    return result;
  };

  // A file's distinct imports, read once per scan (GitLab !339 339-S3-1): the import graph keeps one edge per
  // import statement, so a file of thousands of identical imports is read, and charged, once, not once per walk.
  const distinctImports = new Map<string, readonly string[]>();
  const importsOf = (path: string): readonly string[] => {
    let edges = distinctImports.get(path);
    if (edges === undefined) {
      const raw = source.importGraph.get(path) ?? [];
      spend(raw.length);
      edges = [...new Set(raw)];
      distinctImports.set(path, edges);
    }
    return edges;
  };

  // One breadth-first walk from `roots`, keeping only the reached files a later lookup can ask about (`keep`),
  // each mapped to the root that reached it first. Every file visited and every import followed is charged, and
  // the budget is checked before each, so no single file can overrun it.
  const walk = (roots: readonly string[], keep: (path: string) => boolean): Walk => {
    const reached = new Map<string, string>();
    const seen = new Set<string>(roots);
    const queue = roots.map((root) => ({ path: root, root }));
    let exhausted = false;
    visiting: for (let at = 0; at < queue.length; at += 1) {
      if (spent >= budget) {
        exhausted = true;
        break;
      }
      const { path, root } = queue[at]!;
      charge(path);
      if (keep(path)) reached.set(path, root);
      for (const imported of importsOf(path)) {
        if (spent >= budget) {
          exhausted = true;
          break visiting;
        }
        spend(1);
        if (seen.has(imported)) continue;
        seen.add(imported);
        queue.push({ path: imported, root });
      }
    }
    return { reached, notes: [], exhausted };
  };

  // The tree's files the framework serves by path are the roots (`functions/test/hook.ts` is served at
  // /test/hook), unless test-named; one walk per tree, keeping only the tree's own files.
  const treeWalk = (site: RouteTreeSite, framework: Framework): Walk => {
    const key = `${site.shape}\0${site.tree}\0${framework}`;
    const cached = walks.get(key);
    if (cached !== undefined) return cached;
    const roots: string[] = [];
    let oversize = 0;
    let exhausted = false;
    for (const path of under(site.tree)) {
      if (spent >= budget) {
        exhausted = true;
        break;
      }
      charge(path);
      if (isTestPath(fileName(path))) continue;
      if (servedByPath(site, framework, path)) roots.push(path);
      else if (site.shape === "pages-functions" && handler(path) === "oversize") oversize += 1;
    }
    const result = exhausted ? { reached: new Map<string, string>(), notes: [], exhausted } : walk(roots, (path) => path.startsWith(site.tree));
    if (oversize > 0) result.notes.push(`${oversize} file(s) in ${site.tree} were not read for an onRequest export because each is larger than the ${SOURCE_SCAN_MAX_CHARS / 1024} Ki-character bound`);
    walks.set(key, result);
    return result;
  };

  // An Express-style server: one walk per package from its declared production entries, whichever server/
  // folder asks; it keeps only files under a server/ folder of the package.
  const packageWalk = (pkg: string): Walk & { entries: Entries } => {
    const key = `node-server\0${pkg}`;
    const declared = declaredEntries(pkg);
    let result = walks.get(key);
    if (result === undefined) {
      result = walk(declared.entries.map((entry) => entry.path), (path) => path.startsWith(pkg) && SERVER_SEGMENT.test(path));
      if (declared.exhausted) result.exhausted = true;
      walks.set(key, result);
    }
    return { ...result, entries: declared };
  };

  const graph = "the scan's import graph, which follows import statements and not require calls, dynamic imports or re-exports";
  const budgetNote = `the scan's budget for this evidence (${budget.toLocaleString("en-US")} steps: files examined, imports followed and declarations read) was spent before this folder was decided`;
  const listed = (items: readonly string[]): string => (items.length <= NOTE_LIMIT ? items.join("; ") : `${items.slice(0, NOTE_LIMIT).join("; ")}; and ${items.length - NOTE_LIMIT} more`);

  const servedReason = (site: RouteTreeSite, found: { framework: Framework; by: string; scope?: string }, path: string): string | undefined => {
    const { framework, by, scope } = found;
    if (framework === "node-server") {
      const pkgWalk = packageWalk(scope ?? site.owner);
      const entry = pkgWalk.entries.entries.find((candidate) => candidate.path === path);
      if (entry !== undefined) return `is the package's declared production entry (${entry.how}), and ${by} declares the server framework`;
      const importer = pkgWalk.reached.get(path);
      if (importer === undefined) return undefined;
      const how = pkgWalk.entries.entries.find((candidate) => candidate.path === importer)?.how;
      return `ships with the deployed server: ${importer}, the package's production entry (${how}), imports it (directly or through other modules), and ${by} declares the server framework`;
    }
    if (servedByPath(site, framework, path)) {
      switch (site.shape) {
        case "vercel-api": return `is a Vercel function: Vercel deploys every source file under ${site.tree} as a function, and ${by} configures ${where(site.owner)} as a Vercel project`;
        case "pages-functions": return `is a Cloudflare Pages Function: Pages routes every file under ${site.tree} that exports an onRequest handler, as this one does, and ${by} configures ${where(site.owner)} as a Pages project`;
        case "server": return `is a Nuxt server handler: Nitro serves every file under ${site.tree}${path.slice(site.tree.length).split("/")[0]}/, and ${by} configures ${where(folderOf(by))} as a Nuxt project`;
        case "nested-pages": return `is a page of the ${framework === "astro" ? "Astro" : "Next.js"} router rooted at ${site.tree.slice(0, -1)}, which ${by} configures`;
        default: break;
      }
    }
    const importer = treeWalk(site, framework).reached.get(path);
    if (importer === undefined || importer === path) return undefined;
    return `ships with the deployed application: the served file ${importer} imports it (directly or through other modules), and ${by} configures the framework`;
  };

  const notServedWhy = (site: RouteTreeSite, found: { framework: Framework; by: string; scope?: string }, path: string): string => {
    const { framework, by, scope } = found;
    if (framework === "node-server") {
      const pkg = scope ?? site.owner;
      const pkgWalk = packageWalk(pkg);
      const { entries, notes, facts } = pkgWalk.entries;
      const extra = notes.length > 0 ? `; ${listed(notes)}` : "";
      if (pkgWalk.exhausted) return `${by} declares a server framework, but ${budgetNote}${extra}`;
      if (entries.length === 0) return `${by} declares a server framework, but the package's production entry could not be established: ${facts.join("; ")}${extra}`;
      return `${by} declares a server framework, but no declared production entry (${listed(entries.map((entry) => `${entry.path}, ${entry.how}`))}) imports this file through ${graph}${extra}`;
    }
    const tree = framework === "nuxt" ? undefined : treeWalk(site, framework);
    if (tree?.exhausted) return `${by} establishes the framework, but ${budgetNote}`;
    const self = site.shape === "pages-functions" && PAGES_FUNCTION.test(path) && handler(path) === "oversize"
      ? [`${path} was not read for an onRequest export because it is larger than the ${SOURCE_SCAN_MAX_CHARS / 1024} Ki-character bound`]
      : [];
    const notes = [...self, ...(tree?.notes ?? [])];
    const extra = notes.length > 0 ? `; ${listed(notes)}` : "";
    if (site.shape === "routes") return `${by} establishes the framework, but only + files and route files are routed, and none in ${site.tree} imports this file through ${graph}${extra}`;
    if (site.shape === "app-router") return `${by} establishes Next.js, but this is not an App Router route, page or layout file, and none in ${site.tree} imports it through ${graph}${extra}`;
    if (framework === "nuxt") return `${by} establishes Nuxt, but Nitro serves only server/api, server/routes, server/middleware and server/plugins, and no file there imports this one through ${graph}`;
    return `${by} establishes the framework, but it does not serve this file by its name, and no served file in ${site.tree} imports it through ${graph}${extra}`;
  };

  return (path: string): RouteTreeAnswer | undefined => {
    if (answers.has(path)) return answers.get(path);
    let answer: RouteTreeAnswer | undefined;
    let innermost: string | undefined;
    for (const site of routeTreeSites(path)) {
      const found = evidence(site);
      const served = found.established ? servedReason(site, found, path) : undefined;
      if (served !== undefined) {
        answer = { served: true, reason: served };
        break;
      }
      innermost = `The file sits in a folder named like a ${LABEL[site.shape]} tree (${site.tree}), but whether a framework serves it could not be established: ${found.established ? notServedWhy(site, found, path) : found.why}`;
    }
    answer ??= innermost === undefined ? undefined : { served: false, reason: innermost };
    answers.set(path, answer);
    return answer;
  };
}
