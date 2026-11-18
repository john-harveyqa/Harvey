// The shared shipping-path classifier: does this path hold code that ships to production, or test,
// fixture, example, seed and dev-tooling code that never runs in a deployed app? Moved here from
// src/scan/prisma-tenant-scope.ts (GitLab #1715), which re-exports both constants for its existing
// importers, so the M1 query detectors, the secret producers and the Semgrep path-traversal rules
// ask one question with one answer. This module imports nothing.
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
export const NON_SHIPPING_PATH =
  /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|spec|specs|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?|seeds?|seeders?)\/|^(?!(?:.*\/)?(?:public|static|assets)\/)(?:.*\/)?scripts?\/|^\.(?!(?:github|well-known|next)\/)[^/]+\//i;

// A test or story file by name: `.test.`/`.spec.`, a `*.<word>test.<ext>` suffix (`.servertest.ts`,
// `.clienttest.tsx`) but not a word that merely ends in "test" (`.latest.ts`, `.contest.ts`),
// Rust's `tests.rs` / `*_test.rs`, Go's `*_test.go`, pytest's `test_*.py` / `*_test.py`, and a
// `.patch`/`.diff` file, which is a change description, not deployed code.
export const NON_SHIPPING_FILE =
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
// The alternatives are ordered so `app/routes/` and `server/api/` win over `app/` and `api/`.
const ROUTE_TREE_SEGMENT = /(^|\/)(app\/routes|server\/(?:api|routes)|app|pages|routes|api|functions)\//g;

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

// Which files a route tree serves by their path (GitLab !260 260-R1-4 and 260-R1-7). The rule, in two
// sentences: a non-shipping file under a route tree keeps full severity when the framework serves it
// by its path, which is a convention file of its tree (an App Router page, route or layout file, a
// SvelteKit `+` file, a folder `route` file, a module directly in an `api/` or `functions/` folder or
// its `<name>/index` entry, any module under a project-root `pages/` or Nuxt `server/api|routes/`)
// or any file of a flat-routes `routes/` tree with no test, fixture or tooling folder between
// `routes/` and the file. Everything else under a route tree (App Router non-convention files,
// helpers deeper in `api/` or `functions/`, files below a test, fixture or tooling folder, any tree
// that itself sits in a test folder) keeps the non-shipping Low, and `deploy*/` applies the same
// folder check.
//
// Why each part: the App Router serves only its convention files, so a test, story or helper file
// colocated in `app/` is not served (MEASURED 2026-11-18: lukevella/rallly's
// `apps/web/src/app/api/private/[...route]/route.test.ts` is the one such secret row on the 17 local
// targets). A flat-routes tree (Remix, React Router) serves every module and a dot separates URL
// segments, so `app/routes/admin.test.tsx` is the route `/admin/test` unless a config the scan does
// not read excludes it; that naming rule comes from the Remix and React Router documentation, not
// from a run, and it is the reason the row is kept. SvelteKit shares `src/routes/` and serves only `+`
// files, but the path does not tell the two apart, so the row is kept there too. A component folder
// named `pages` deeper in the tree (Langfuse's `web/src/features/evals/v2/pages/`) is not a route
// tree. An `api/` or `functions/` folder serves its entry modules; files deeper in it are helpers the
// entries import, and the folder name also matches ordinary packages (ghostfolio's `apps/api/` is a
// NestJS backend whose `*.spec.ts` files a first version of this rule raised to full severity,
// MEASURED 2026-11-18 by review probe pop.mts). No route tree serves a `.patch`/`.diff` file at all:
// such a file ships only when a manifest applies it on install, which the caller resolves.
const TEST_SEGMENT = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|specs?|e2e|fixtures?)\//i;
const PATCH_FILE = /\.(?:patch|diff)$/i;
const PROJECT_ROOT_PREFIX = /^(?:[^/]+\/){0,2}(?:src\/)?$/;
const APP_ROUTER_FILE = /^(?:page|route|layout|template|default|loading|error|global-error|not-found|forbidden|unauthorized|opengraph-image|twitter-image|icon|apple-icon|sitemap|robots|manifest)\.(?:[cm]?[jt]sx?|mdx?)$/;
const ROUTES_CONVENTION_FILE = /^(?:\+|route\.[cm]?[jt]sx?$)/;
// A serverless function entry: a source file in a language the platforms run (not a tsconfig or fixture).
const FUNCTION_ENTRY = /\.(?:[cm]?[jt]sx?|py|go|rb)$/;

function servedByRouteTree(path: string): boolean {
  if (PATCH_FILE.test(path)) return false;
  for (const tree of path.matchAll(ROUTE_TREE_SEGMENT)) {
    const kind = tree[2] ?? "";
    const start = tree.index + (tree[1] ?? "").length;
    if (kind === "pages" && !PROJECT_ROOT_PREFIX.test(path.slice(0, start))) continue;
    if (TEST_SEGMENT.test(path.slice(0, start))) return false;
    const inside = path.slice(tree.index + tree[0].length);
    const between = inside.slice(0, inside.lastIndexOf("/") + 1);
    const file = inside.slice(inside.lastIndexOf("/") + 1);
    if (kind === "app") return APP_ROUTER_FILE.test(file);
    if (kind === "pages" || kind.startsWith("server/")) return true;
    if (kind === "api" || kind === "functions") return (between === "" && FUNCTION_ENTRY.test(file)) || (/^[^/]+\/$/.test(between) && /^index\.[cm]?[jt]sx?$/.test(file));
    return ROUTES_CONVENTION_FILE.test(file) || !TOOLING_FOLDER.test(between);
  }
  return false;
}

// The non-shipping DOWNGRADE, shared by the secret producers and the Semgrep path-traversal rules
// (GitLab #1871): does a finding in this file read at Low because the code does not ship? A path
// segment alone is not proof, so three shapes keep the producer's own severity even when
// isNonShippingPath says test or tooling: a framework route tree (served by its path), CI and
// deployment configuration (above), and an install-time patch the caller has resolved from the
// project's manifests (applied into the installed dependency on every install, so it ships).
export function downgradesAsNonShipping(path: string, installTimePatch = false): boolean {
  if (installTimePatch || isCiOrDeployConfigPath(path) || !isNonShippingPath(path)) return false;
  return !servedByRouteTree(path);
}

// The client-facing reason a row in a test- or tooling-named folder keeps its severity, or undefined
// when the path does not read as non-shipping or the downgrade applies.
export function shippingDespitePath(path: string, installTimePatch = false): string | undefined {
  if (!isNonShippingPath(path) || downgradesAsNonShipping(path, installTimePatch)) return undefined;
  const why = installTimePatch
    ? "is a patch a manifest applies to an installed dependency on every install, so it ships with the application"
    : isCiOrDeployConfigPath(path)
      ? "is CI or deployment configuration, which the pipeline runs with the project's real credentials"
      : "sits in a framework route tree, which serves the file by its path";
  return `Kept at full severity (GitLab #1871): although a folder or file name reads as test or tooling code, ${path} ${why}.`;
}
