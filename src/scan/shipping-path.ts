// The shared shipping-path classifier: does this path hold code that ships to production, or test,
// fixture, example, seed and dev-tooling code that never runs in a deployed app? Moved here from
// src/scan/prisma-tenant-scope.ts (GitLab #1715) so the M1 query detectors, the secret producers and
// the Semgrep path-traversal rules ask one question with one answer; the query detectors ask it
// through leftOutOfQueryScan (GitLab #2013). This module imports nothing.
//
// #896: MEASURED 2026-07-23 over three MIT tenant-scoping libraries (s1owjke/prisma-rls,
// zenstackhq/zenstack, Errorname/prisma-multi-tenant): 1031 tenant-scope findings, every one in a
// test, example, playground or doc path. briefs/fp-rules.txt rules test/fixture/seed/dev-script code
// out of scope.
//
// GitLab #1715 widened it after Langfuse @ 0ca8994 (MEASURED 2026-11-03): its test files are named
// `*.servertest.ts` / `*.clienttest.tsx`, its Rust tests live in `tests.rs`, its dev and seed tooling
// sits under `scripts/`, `seeder/`, `.agents/` and `.design-sync/`, and an upstream security patch
// ships as a `*.patch` file. Each produced Critical/High rows with no exploitable surface.
//
// Broader than NON_PRODUCT (src/detectors/load-sources.ts), which also feeds M5-M9 population
// baselines measured against its current meaning; widening that one is a re-measurement.

// A directory segment that holds non-shipping code anywhere in the path, plus:
//   - `scripts/` and `script/`, except under a served static tree (public/, static/, assets/), whose
//     files ARE delivered to every browser;
//   - a repository-root dot-directory of tooling (`.agents/`, `.design-sync/`, `.storybook/`, ...),
//     except `.github/` (CI, reported in its own category), `.well-known/` (served) and `.next/`.
const NON_SHIPPING_PATH =
  /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|spec|specs|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?|seeds?|seeders?)\/|^(?!(?:.*\/)?(?:public|static|assets)\/)(?:.*\/)?scripts?\/|^\.(?!(?:github|well-known|next)\/)[^/]+\//i;

// A test or story file by name: `.test.`/`.spec.`, a `*.<word>test.<ext>` suffix (`.servertest.ts`,
// `.clienttest.tsx`) but not a word that merely ends in "test" (`.latest.ts`, `.contest.ts`),
// Rust's `tests.rs` / `*_test.rs`, Go's `*_test.go`, pytest's `test_*.py` / `*_test.py`, and a
// `.patch`/`.diff` file, which is a change description, not deployed code.
const NON_SHIPPING_FILE =
  /\.(test|spec)([.-]|$)|\.stories\.|\.(?!(?:la|con|at|pro|de)test\.)[a-z]+test\.[cm]?[jt]sx?$|(^|\/)tests?\.rs$|_test\.(go|rs|py)$|(^|\/)test_[^/]*\.py$|\.(patch|diff)$/i;

export function isNonShippingPath(path: string): boolean {
  return NON_SHIPPING_PATH.test(path) || NON_SHIPPING_FILE.test(path);
}

// A file-routed request handler tree, at any depth (a monorepo app's too): Next.js `app/` and
// `pages/` (and `src/app`, `src/pages`), Remix `app/routes/`, SvelteKit `src/routes/`, Nuxt
// `server/api/` and `server/routes/`, Astro `src/pages/`, generic `api/` and `routes/` trees, and
// serverless `functions/` (Netlify, Firebase, Supabase Edge). Such a file is served by its path and
// never calls createServer or listen, so a `docs/`, `examples/` or `seed` segment inside it does
// not make it non-shipping: `app/docs/[slug]/page.tsx` is a deployed route (GitLab #1715 fix round).
// The Semgrep path-traversal rules keep their severity anywhere under such a tree (src/scan/semgrep.ts);
// GitLab !260 round 2 (260-S2-1, 260-R2-3) restored that rule unchanged, so no path reads lower there
// than it did before GitLab #1871.
export const FRAMEWORK_ROUTE_PATH = /(^|\/)(app|pages|routes|api|functions)\//;

// GitLab #1844: a tree whose handlers are mounted by code rather than by their path: an Express or Koa
// `server/` tree, a `handlers/` tree, a serverless `lambda/` tree. `src/server/docs/handler.ts` takes
// requests although `docs/` reads as documentation. Below such a tree a test-named file or folder is still
// test code (isTestPath).
export const CODE_HANDLER_TREE = /(^|\/)(lambdas?|server|handlers?)\//;

// A test, fixture or tooling folder: the directory segments of NON_SHIPPING_PATH.
const TOOLING_FOLDER = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|specs?|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?|seeds?|seeders?|scripts?)\//i;

// GitLab #1871: CI and deployment configuration is ONE severity class, and that class is the producer's
// own severity, never the non-shipping Low. The pipeline runs these files with the project's real
// deploy and registry credentials, so a credential committed in them is an operational secret, not a
// fixture value, whatever folder name sits under them (`.github/scripts/`, `.circleci/`, a
// `deploy/` tree). Before this, `.circleci/` read Low as a tooling dot-directory while `.github/` and
// `.gitlab-ci.yml` read Critical. The CI directories and files are the ones their tools read at the
// repository root. A `deploy*` directory counts at any depth unless the path above it is itself test
// or dev tooling (`scripts/deploy/`, `test/fixtures/deploy/` stay test or tooling code).
const CI_CONFIG_PATH =
  /^(?:\.(?:github|gitlab|circleci|buildkite|woodpecker|tekton|semaphore|harness)\/|(?:\.gitlab-ci|\.travis|\.drone|\.woodpecker|\.cirrus|\.appveyor|appveyor|bitbucket-pipelines|azure-pipelines|cloudbuild|codemagic)\.ya?ml$|Jenkinsfile$)/i;
const DEPLOY_DIR = /(^|\/)deploy[^/]*\//i;

// GitLab !260 260-R1-4: and only when no test, fixture or tooling folder sits between the deploy
// folder and the file (`deploy/test/fixtures/fake.pem` is a test fixture).
function isCiOrDeployConfigPath(path: string): boolean {
  if (CI_CONFIG_PATH.test(path)) return true;
  const deploy = DEPLOY_DIR.exec(path);
  if (deploy === null || NON_SHIPPING_PATH.test(path.slice(0, deploy.index + (deploy[1] ?? "").length))) return false;
  const inside = path.slice(deploy.index + deploy[0].length);
  return !TOOLING_FOLDER.test(inside.slice(0, inside.lastIndexOf("/") + 1));
}

// GitLab #1871 for the secret producers: a credential in a non-shipping-named file is raised above the
// non-shipping Low only on evidence the PATH itself carries that the framework serves the file
// (GitLab !260 round 2, 260-R2-3, 260-R2-4, 260-S2-1). That evidence is a framework convention file:
//   - an App Router `page`, `route`, `layout` (and the other convention names) file under an `app/`
//     folder at any monorepo depth, outside `app/routes/`;
//   - any module under a project-root `pages/` (`pages/`, `src/pages/`, `apps/web/pages/`), which the
//     Pages Router and Astro serve by default (a `pages/` folder deeper in a package is a component
//     folder as often as a router, so it is not evidence);
//   - a SvelteKit `+` file or a folder `route` file under `routes/`;
//   - an `api/<name>/index` or `functions/<name>/index` entry.
// Anything else under a route tree keeps the non-shipping Low it had before GitLab #1871 unless the
// caller passes framework evidence read from the scanned tree (GitLab #1993, routeTreeSites below and
// src/scan/route-tree-evidence.ts): a flat-routes or SvelteKit `routes/`, Express or Nuxt `server/`, a
// Vercel `api/**` below the top level, Cloudflare `functions/**`, a non-convention module under an
// App Router `app/`, and a `pages/` folder below the project root. A tree that itself sits in a test
// folder is never raised. No route tree serves a `.patch`/`.diff` file: such a file ships only when a
// manifest applies it on install, which the caller resolves.
const TEST_SEGMENT = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|specs?|e2e|fixtures?)\//i;

/** A test-named file, or any file under a test or fixture folder: test code wherever it sits. */
export function isTestPath(path: string): boolean {
  return NON_SHIPPING_FILE.test(path) || TEST_SEGMENT.test(path);
}

// The nine M1 detectors that keep a shorter folder and file list than NON_SHIPPING_PATH (no seed,
// scripts, test-utils or tooling dot-directory folders; only `.test.`, `.spec.` and `.stories.` files).
// Kept here, unchanged, so the route-tree rule below is the one rule every detector applies; moving
// them onto the shared lists is GitLab #1822.
export const LEGACY_QUERY_FOLDERS = /(^|\/)(tests?|__tests__|__mocks__|spec|specs|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?)\//i;
export const LEGACY_QUERY_FOLDERS_WITH_FIXTURES = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|spec|specs|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?)\//i;
export const LEGACY_QUERY_FILES = /\.(test|spec)([.-]|$)|\.stories\./i;

/** The client-facing statement of leftOutOfQueryScan, for each detector's examined-unit scope. */
export const QUERY_SCAN_PATH_RULE =
  "shared inventory source files outside test, example, docs, sample, playground, benchmark, seed and script folders and outside test- or story-named files; a tooling-named folder below the root of a framework route tree (app/, pages/, routes/, api/, functions/) is a served URL and is read; a test, fixture, e2e or spec folder there is read only for a file the path itself shows is a served route (an App Router route or page file under app/, a module under a project-root pages/, or a routes convention file), and is left out under the generic api/ and functions/ trees, which also hold backend packages and serverless tests; a route tree inside a tooling folder, a __tests__, __mocks__ or __fixtures__ folder and any test-named file are left out (GitLab #2013, GitLab #2211)";

// The test folders a route tree does not serve by their name: Jest's `__tests__`, `__mocks__` and
// `__fixtures__`, which the App Router also treats as private folders (an `_` prefix opts a folder
// out of routing).
const UNSERVED_TEST_FOLDER = /(^|\/)(__tests__|__mocks__|__fixtures__)\//i;

// GitLab #2013: does an M1 query detector leave this file out by its path? The folder list keeps
// test, example and tooling code out (GitHub #896 (archived) measured 1031 false tenant-scope findings
// there), but a framework route tree is served by its path, so a tooling-named folder BELOW the tree's
// root is a URL segment: `src/pages/api/docs/[id].ts` and `app/api/scripts/route.ts` are deployed
// endpoints. A route tree that sits INSIDE a tooling folder (`examples/next-app/pages/api/users.ts`,
// `apps/docs/app/api/...`) is an example or a separate app and stays out. GitLab #2211 (operator
// ruling 2026-11-24 on #2013): a `tests/`, `fixtures/`, `e2e/` or `spec/` folder below the root is a
// URL segment too (`app/api/email/test/route.ts` serves /api/email/test), but only where the path
// itself shows a served route (servedByConventionFile without its api/functions index rule): the
// generic `api/` and `functions/` roots also match a NestJS `apps/api/test/` or Supabase's
// `supabase/functions/tests/`, which are test code (MR !355 review 355-R1-1). A test-named file and
// an UNSERVED_TEST_FOLDER below the root are test code everywhere. Only ever narrows the folder skip.
export function leftOutOfQueryScan(path: string, folders: RegExp = NON_SHIPPING_PATH, files: RegExp = NON_SHIPPING_FILE): boolean {
  if (files.test(path)) return true;
  if (!folders.test(path)) return false;
  const tree = FRAMEWORK_ROUTE_PATH.exec(path);
  if (tree === null) return true;
  const rootEnd = tree.index + (tree[1] ?? "").length;
  const inside = path.slice(rootEnd);
  if (folders.test(path.slice(0, rootEnd)) || UNSERVED_TEST_FOLDER.test(inside)) return true;
  return TEST_SEGMENT.test(inside) && !servedByConventionFile(path, false);
}
const PATCH_FILE = /\.(?:patch|diff)$/i;
const PROJECT_ROOT_PREFIX = /^(?:[^/]+\/){0,2}(?:src\/)?$/;
const APP_ROUTER_FILE = /^(?:page|route|layout|template|default|loading|error|global-error|not-found|forbidden|unauthorized|opengraph-image|twitter-image|icon|apple-icon|sitemap|robots|manifest)\.(?:[cm]?[jt]sx?|mdx?)$/;
const ROUTES_CONVENTION_FILE = /^(?:\+|route\.[cm]?[jt]sx?$)/;
// A lookbehind, not a consumed slash, so `apps/api/app/route.ts` finds both `api/` and `app/`.
const ROUTE_TREE_SEGMENT = /(?<![^/])(app\/routes|app|pages|routes|api|functions)\//g;

// `apiEntries`: also an `api/<name>/index` or `functions/<name>/index` entry, which the secret
// producers read as served (GitLab #1871) and the query scan does not (355-R1-1).
function servedByConventionFile(path: string, apiEntries = true): boolean {
  if (PATCH_FILE.test(path)) return false;
  const file = path.slice(path.lastIndexOf("/") + 1);
  for (const tree of path.matchAll(ROUTE_TREE_SEGMENT)) {
    const kind = tree[1] ?? "";
    const start = tree.index;
    if (TEST_SEGMENT.test(path.slice(0, start))) return false;
    const inside = path.slice(tree.index + tree[0].length);
    const between = inside.slice(0, inside.lastIndexOf("/") + 1);
    if (kind === "app" && APP_ROUTER_FILE.test(file)) return true;
    if (kind === "pages" && PROJECT_ROOT_PREFIX.test(path.slice(0, start))) return true;
    if ((kind === "routes" || kind === "app/routes") && ROUTES_CONVENTION_FILE.test(file)) return true;
    if (apiEntries && (kind === "api" || kind === "functions") && !path.slice(0, start).endsWith("server/") && /^[^/]+\/$/.test(between) && /^index\.[cm]?[jt]sx?$/.test(file)) return true;
  }
  return false;
}

/**
 * GitLab #1993: a route tree whose framework the path alone does not show. `owner` is the folder the
 * framework's configuration must sit in for the tree to be its router (`""` for the scan root, else
 * ending in `/`); `tree` is the tree's own folder, ending in `/`.
 */
export interface RouteTreeSite {
  shape: "vercel-api" | "pages-functions" | "routes" | "server" | "app-router" | "nested-pages";
  owner: string;
  tree: string;
  /** For `routes`: the router the folder's position allows (`src/routes/` SvelteKit, `app/routes/` Remix or React Router). */
  router?: "sveltekit" | "remix";
  /** For `nested-pages`: the folder is `<owner>src/pages/`, which Astro routes as well as Next.js. */
  srcPages?: boolean;
}

/** The answer framework evidence gives for one path: served (raised to full severity) or not, with the client-facing reason. */
export interface RouteTreeAnswer {
  served: boolean;
  reason: string;
}

/** Framework evidence the caller read from the scanned tree; undefined when the path is in none of the six shapes. */
export type RouteTreeFramework = (path: string) => RouteTreeAnswer | undefined;

// `src/routes` and `app/routes` before `app`, so each names its router; a lookbehind, as above.
const SITE_SEGMENT = /(?<![^/])(app\/routes|src\/routes|app|pages|routes|api|functions|server)\//g;

/**
 * The route trees of a non-shipping-named file that only framework configuration can decide (GitLab
 * #1993), innermost last. Empty when the path does not read as non-shipping, is already decided by
 * the path (CI configuration, a convention file), is a patch, or is itself test-named: configuration
 * evidence raises a file in a tooling- or test-named FOLDER of a served tree, never a test-named file.
 * A tree under a test folder is left out, and so is an `api/` or `routes/` folder inside `server/`,
 * which the `server/` tree decides.
 */
export function routeTreeSites(path: string): RouteTreeSite[] {
  if (!isNonShippingPath(path) || isCiOrDeployConfigPath(path) || NON_SHIPPING_FILE.test(path) || servedByConventionFile(path)) return [];
  const dir = path.slice(0, path.lastIndexOf("/") + 1);
  const sites: RouteTreeSite[] = [];
  for (const match of dir.matchAll(SITE_SEGMENT)) {
    const kind = match[1] ?? "";
    const prefix = dir.slice(0, match.index);
    if (TEST_SEGMENT.test(prefix)) continue;
    const tree = `${prefix}${match[0]}`;
    if (kind === "server") sites.push({ shape: "server", owner: prefix, tree });
    else if (prefix.endsWith("server/")) continue;
    else if (kind === "api") sites.push({ shape: "vercel-api", owner: prefix, tree });
    else if (kind === "functions") sites.push({ shape: "pages-functions", owner: prefix, tree });
    else if (kind === "app/routes") sites.push({ shape: "routes", owner: prefix, tree, router: "remix" });
    else if (kind === "src/routes") sites.push({ shape: "routes", owner: prefix, tree, router: "sveltekit" });
    else if (kind === "routes") sites.push({ shape: "routes", owner: prefix, tree });
    else if (kind === "app") sites.push({ shape: "app-router", owner: prefix.replace(/(?<![^/])src\/$/, ""), tree });
    else sites.push({ shape: "nested-pages", owner: prefix.replace(/(?<![^/])src\/$/, ""), tree, srcPages: /(?<![^/])src\/$/.test(prefix) });
  }
  return sites;
}

// The non-shipping DOWNGRADE of the secret producers (GitLab #1871): does a credential in this file
// read at Low because the code does not ship? A path segment alone is not proof, so three shapes keep
// the producer's own severity even when isNonShippingPath says test or tooling: a framework
// convention file (above), CI and deployment configuration (above), and an install-time patch the
// caller has resolved from the project's manifests (applied into the installed dependency on every
// install, so it ships). A fourth is the caller's framework evidence for a route tree the path alone
// does not decide (GitLab #1993); without it those keep main's Low. The Semgrep path-traversal rules
// do not use this decision (FRAMEWORK_ROUTE_PATH).
export function downgradesAsNonShipping(path: string, installTimePatch = false, framework?: RouteTreeFramework): boolean {
  if (installTimePatch || isCiOrDeployConfigPath(path) || !isNonShippingPath(path)) return false;
  if (servedByConventionFile(path)) return false;
  return framework?.(path)?.served !== true;
}

// The client-facing reason a row in a test- or tooling-named folder keeps its severity, or undefined
// when the path does not read as non-shipping or the downgrade applies.
export function shippingDespitePath(path: string, installTimePatch = false, framework?: RouteTreeFramework): string | undefined {
  if (!isNonShippingPath(path) || downgradesAsNonShipping(path, installTimePatch, framework)) return undefined;
  if (!installTimePatch && !isCiOrDeployConfigPath(path) && !servedByConventionFile(path)) {
    const answer = framework?.(path);
    if (answer?.served) return `Kept at full severity (GitLab #1993): although a folder name reads as test or tooling code, ${path} ${answer.reason}.`;
  }
  const why = installTimePatch
    ? "is a patch a manifest applies to an installed dependency on every install, so it ships with the application"
    : isCiOrDeployConfigPath(path)
      ? "is CI or deployment configuration, which the pipeline runs with the project's real credentials"
      : "is a framework convention file that its route tree serves by its path";
  return `Kept at full severity (GitLab #1871): although a folder or file name reads as test or tooling code, ${path} ${why}.`;
}

// The client-facing sentence on a row the downgrade lowered although the file sits in one of the six
// route-tree shapes: why the framework evidence did not raise it (GitLab #1993). Undefined when the
// downgrade does not apply or the path is in none of the shapes.
export function frameworkNotEstablished(path: string, installTimePatch = false, framework?: RouteTreeFramework): string | undefined {
  if (framework === undefined || !downgradesAsNonShipping(path, installTimePatch, framework)) return undefined;
  const answer = framework(path);
  return answer === undefined ? undefined : `${answer.reason} (GitLab #1993).`;
}
