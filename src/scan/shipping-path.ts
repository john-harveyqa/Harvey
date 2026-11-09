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
export const FRAMEWORK_ROUTE_PATH = /(^|\/)(app|pages|routes|api|functions)\//;
