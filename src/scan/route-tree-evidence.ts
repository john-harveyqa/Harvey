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
//     `server/api|routes|middleware|plugins` by path; an Express-style server (a SERVER_PACKAGES
//     dependency in the nearest package.json at or above server/) serves what a file of that package
//     that starts the server imports.
//   - app-router: Next.js (`next.config.*` or the next dependency); a module is raised when an App
//     Router convention file of the same tree imports it.
//   - nested-pages: Next.js, or Astro for `<root>/src/pages/`; every page file is routed (Astro leaves
//     out a `_`-prefixed one).
// In every shape a file the tree's served files import, directly or through other modules, is raised
// too. "Imports" is the context's import graph, which follows `import` statements, tsconfig paths and
// workspace packages; a `require`, a dynamic `import()` and a re-export are not edges in it.

import type { SourceInput } from "../detectors/common.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import { isNonShippingPath, isTestPath, routeTreeSites, type RouteTreeAnswer, type RouteTreeFramework, type RouteTreeSite } from "./shipping-path.js";

/** Largest configuration file read for this evidence, in bytes. */
export const CONFIG_READ_MAX_BYTES = 256 * 1024;

export type RouteTreeEvidenceSource = Pick<MechanicalScanContext, "readAdmittedText" | "admittedFileSize" | "importGraph" | "envSourceFiles">;

type Framework = "vercel" | "pages" | "sveltekit" | "remix" | "nuxt" | "node-server" | "next" | "astro";
type Found = { by: string } | { problem: string } | undefined;
type Manifest = { deps: ReadonlySet<string>; runtime: ReadonlySet<string>; scripts: readonly string[] };
// `scope`: for an Express-style server, the package folder whose server-starting files are the roots.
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
const STARTS_A_SERVER = /\bcreateServer\s*\(|\.listen\s*\(/;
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
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

function jsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Build the evidence for one scan. Nothing is read until a path in one of the shapes asks, nothing twice, and
 * each site's evidence is decided once. `observe` is called each time a site's evidence is decided.
 */
export function routeTreeFramework(source: RouteTreeEvidenceSource, observe?: (site: RouteTreeSite) => void): RouteTreeFramework {
  const reads = new Map<string, { text: string } | { problem: string } | undefined>();
  const manifests = new Map<string, Manifest | { problem: string } | undefined>();
  const evidenceBySite = new Map<string, Evidence>();
  const reachable = new Map<string, Map<string, string>>();
  const answers = new Map<string, RouteTreeAnswer | undefined>();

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
        const scripts = isRecord(pkg.scripts) ? Object.values(pkg.scripts).filter((v): v is string => typeof v === "string") : [];
        manifests.set(owner, {
          deps: names(["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]),
          runtime: names(["dependencies", "optionalDependencies"]),
          scripts,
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
      observe?.(site);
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

  // Source text a pattern reads, or undefined above SOURCE_SCAN_MAX_CHARS (GitLab !339 339-S1-1): an oversized
  // file is neither a Pages handler nor a server entry, the conservative answer.
  let texts: ReadonlyMap<string, string> | undefined;
  const textOf = (path: string): string | undefined => {
    const text = (texts ??= new Map(source.envSourceFiles.map((file) => [file.path, file.text]))).get(path);
    return text !== undefined && text.length <= SOURCE_SCAN_MAX_CHARS ? text : undefined;
  };

  // Is this file served by its path once the framework is established?
  const servedByPath = (site: RouteTreeSite, framework: Framework, path: string): boolean => {
    const inside = path.slice(site.tree.length);
    switch (site.shape) {
      case "vercel-api": return VERCEL_FUNCTION.test(path) && !inside.split("/").some((part) => part.startsWith("_") || part.startsWith("."));
      case "pages-functions": return PAGES_FUNCTION.test(path) && exportsOnRequest(textOf(path) ?? "");
      case "routes": return ROUTES_CONVENTION_FILE.test(fileName(path));
      case "server": return framework === "nuxt" && NITRO_SERVED.test(inside) && SOURCE.test(path);
      case "app-router": return APP_ROUTER_FILE.test(fileName(path));
      case "nested-pages": return PAGE_FILE.test(path) && (framework !== "astro" || !inside.split("/").some((part) => part.startsWith("_")));
    }
  };

  // Every file the tree's served files reach through the import graph, mapped to the served file that reached it first.
  const reached = (site: RouteTreeSite, framework: Framework, scope = site.owner): Map<string, string> => {
    const key = `${site.shape}\0${site.tree}\0${framework}\0${scope}`;
    const cached = reachable.get(key);
    if (cached !== undefined) return cached;
    const map = new Map<string, string>();
    const queue: string[] = [];
    // A server entry is the deployed application's only when its own path is shipping code: a dev, mock or
    // benchmark server under scripts/, playground/, benchmarks/, seeds/ or a test folder is not (GitLab !339
    // 339-R1-1). A file the framework serves by its path is a root wherever it sits in the tree
    // (`functions/test/hook.ts` is served at /test/hook), unless it is test-named.
    const isRoot = framework === "node-server"
      ? (file: SourceInput): boolean => file.path.startsWith(scope) && !isNonShippingPath(file.path) && STARTS_A_SERVER.test(textOf(file.path) ?? "")
      : (file: SourceInput): boolean => file.path.startsWith(site.tree) && !isTestPath(fileName(file.path)) && servedByPath(site, framework, file.path);
    for (const file of source.envSourceFiles) {
      if (!isRoot(file)) continue;
      map.set(file.path, file.path);
      queue.push(file.path);
    }
    const graph = queue.length > 0 ? source.importGraph : undefined;
    for (let at = 0; at < queue.length; at += 1) {
      const next = queue[at]!;
      for (const imported of graph?.get(next) ?? []) {
        if (map.has(imported)) continue;
        map.set(imported, map.get(next)!);
        queue.push(imported);
      }
    }
    reachable.set(key, map);
    return map;
  };

  const servedReason = (site: RouteTreeSite, found: { framework: Framework; by: string; scope?: string }, path: string): string | undefined => {
    const { framework, by, scope } = found;
    if (servedByPath(site, framework, path)) {
      switch (site.shape) {
        case "vercel-api": return `is a Vercel function: Vercel deploys every source file under ${site.tree} as a function, and ${by} configures ${where(site.owner)} as a Vercel project`;
        case "pages-functions": return `is a Cloudflare Pages Function: Pages routes every file under ${site.tree} that exports an onRequest handler, as this one does, and ${by} configures ${where(site.owner)} as a Pages project`;
        case "server": return `is a Nuxt server handler: Nitro serves every file under ${site.tree}${path.slice(site.tree.length).split("/")[0]}/, and ${by} configures ${where(site.owner)} as a Nuxt project`;
        case "nested-pages": return `is a page of the ${framework === "astro" ? "Astro" : "Next.js"} router rooted at ${site.tree.slice(0, -1)}, which ${by} configures`;
        default: break;
      }
    }
    const importer = reached(site, framework, scope).get(path);
    if (importer === undefined || importer === path) return undefined;
    return framework === "node-server"
      ? `ships with the deployed server: ${importer} starts the server and imports this file (directly or through other modules), and ${by} declares the server framework`
      : `ships with the deployed application: the served file ${importer} imports it (directly or through other modules), and ${by} configures the framework`;
  };

  const notServedWhy = (site: RouteTreeSite, found: { framework: Framework; by: string }): string => {
    const { framework, by } = found;
    const graph = "the scan's import graph, which follows import statements and not require calls, dynamic imports or re-exports";
    if (site.shape === "routes") return `${by} establishes the framework, but only + files and route files are routed, and none in ${site.tree} imports this file through ${graph}`;
    if (site.shape === "app-router") return `${by} establishes Next.js, but this is not an App Router route, page or layout file, and none in ${site.tree} imports it through ${graph}`;
    if (framework === "nuxt") return `${by} establishes Nuxt, but Nitro serves only server/api, server/routes, server/middleware and server/plugins, and no file there imports this one through ${graph}`;
    if (framework === "node-server") return `${by} declares a server framework, but no other file that starts the server imports this one through ${graph}`;
    return `${by} establishes the framework, but it does not serve this file by its name, and no served file in ${site.tree} imports it through ${graph}`;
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
      innermost = `The file sits in a ${LABEL[site.shape]} tree (${site.tree}), but whether the framework serves it could not be established: ${found.established ? notServedWhy(site, found) : found.why}`;
    }
    answer ??= innermost === undefined ? undefined : { served: false, reason: innermost };
    answers.set(path, answer);
    return answer;
  };
}
