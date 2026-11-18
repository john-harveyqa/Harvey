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
const FRAMEWORK_ROUTE_PATH = /(^|\/)(app|pages|routes|api|functions)\//;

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

function isCiOrDeployConfigPath(path: string): boolean {
  if (CI_CONFIG_PATH.test(path)) return true;
  const deploy = DEPLOY_DIR.exec(path);
  return deploy !== null && !NON_SHIPPING_PATH.test(path.slice(0, deploy.index + (deploy[1] ?? "").length));
}

// Which files a route tree serves by their path. Two cases read as test code inside one:
//   - a test, spec, story or patch FILE, except under a project-root `pages/` tree (`pages/`,
//     `src/pages/`, `web/src/pages/`, `apps/web/pages/`), where the Next.js Pages Router and Astro
//     serve every module by default; a component folder named `pages` deeper in the tree
//     (Langfuse's `web/src/features/evals/v2/pages/`) is not that. The App Router and SvelteKit serve only their
//     convention files, and `api/`, `functions/` and `routes/` also match ordinary package folders
//     (`apps/api/` is a NestJS backend in ghostfolio), so a test-named file there is test code.
//     The row is still reported, at Low with its reason;
//   - a route tree that itself sits inside a test folder (`packages/app-tests/e2e/api/v2/`).
// MEASURED 2026-11-18 over the 17 local targets: lukevella/rallly's
// `apps/web/src/app/api/private/[...route]/route.test.ts` was the one secret row the bare
// FRAMEWORK_ROUTE_PATH exclusion would have raised to Critical, and documenso holds 25 files under
// `packages/app-tests/e2e/api/`. No route tree serves a `.patch`/`.diff` file at all: such a file
// ships only when a manifest applies it on install, which the caller resolves.
// GitLab !260 260-R1-7: a flat-routes `routes/` tree (Remix, React Router) and Nuxt's `server/api/`
// serve their test-named modules too. In flat routes a dot separates URL segments, so
// `app/routes/admin.test.tsx` is the route `/admin/test` unless a config the scan does not read
// excludes it. That naming rule comes from the Remix and React Router documentation, not from a run;
// it is the reason the row keeps the rule's severity. SvelteKit shares `src/routes/` and serves only
// `+` files, but the path alone does not tell the two apart, so the row is kept there too.
const SERVES_EVERY_MODULE = /^(?:[^/]+\/){0,2}(?:src\/)?pages\/|(^|\/)routes\/|(^|\/)server\/api\//;
const TEST_SEGMENT = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|test[-_]?utils|specs?|e2e|fixtures?)\//i;
const PATCH_FILE = /\.(?:patch|diff)$/i;

function servedByRouteTree(path: string): boolean {
  const tree = FRAMEWORK_ROUTE_PATH.exec(path);
  if (tree === null || PATCH_FILE.test(path)) return false;
  if (TEST_SEGMENT.test(path.slice(0, tree.index + (tree[1] ?? "").length))) return false;
  return !NON_SHIPPING_FILE.test(path) || SERVES_EVERY_MODULE.test(path);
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
