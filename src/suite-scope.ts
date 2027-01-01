// What the light vitest suite collects, and where every other tracked test file runs.
//
// #1427. Collection was an EXCLUDE list: vitest's default include glob reached the whole tree and
// `BASE_EXCLUDE` named what to keep out. That list has to be right forever, against a tree nobody
// controls, and MEASURED 2026-10-17 it was guarding a gap of this size:
//
//   tracked *.test.ts(x) — the actual suite      465
//   *.test.ts(x) on disk outside node_modules  26,897
//   ...of those, inside migration-handoff/     26,432
//
// `vitest list --filesOnly` collected 32,640 files that day, 32,203 of them from one untracked
// directory. An exclude list enumerates what it does not want; an allowlist can only ever collect
// what it names, so a stray tree contributes nothing to it by construction.
//
// The pattern was already in this repo, applied to one branch of the same config object: the heavy
// path has `include: HEAVY_CLI_TESTS` and is structurally immune to all of the above, while the
// light path inherited the default glob. This removes that asymmetry rather than introducing
// anything.
//
// THE COST OF AN ALLOWLIST, AND THE GUARD FOR IT. An exclude list fails loudly when it drifts — the
// stray files show up and the run goes red. An allowlist fails SILENTLY: a new test directory is
// simply never collected, and a green run says nothing about it. That is the worse direction by
// this repo's standing rule, so `suite-scope.test.ts` reconciles this file against `git ls-files`
// on every run: every tracked test file must be collected here or carry a named venue below, and a
// venue that no longer matches anything fails as stale.

// REASON: src/suite-scope.ts's exports have no production caller and are listed by the test-only-exports gate, because its only callers are `include` in vitest.config.ts — a test-runner entry, which knip.production.json deliberately does not treat as production (`"vitest": false`) — and src/suite-scope.test.ts. This is the same shape as src/vitest-event-loop-probe.ts, already on that baseline for the same reason.
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-17 — `pnpm test-only-exports` reports `file   src/suite-scope.ts — every export unreachable: SUITE_INCLUDE, suiteRoots, OTHER_VENUES, classifyTestFile` and exits 1 (GATE FAIL — 1 new, 0 stale). The adjacent precedent src/heavy-cli-tests.ts is NOT on the baseline, because src/cli/heavy-shard.ts imports it and src/cli/*.ts IS an entry; this module has no equivalent CLI consumer and inventing one to satisfy the gate would be worse than recording the reason.
// FALSIFIER: test -f knip.production.json || exit 127; test -f src/suite-scope.ts || exit 127; o=$(pnpm test-only-exports --list 2>&1); case "$o" in *"test-only-exports gate (#1307)"*) ;; *) exit 127;; esac; case "$o" in *"src/suite-scope.ts — every export unreachable"*) exit 1;; *) exit 0;; esac
// TOUCHES: src/suite-scope.ts vitest.config.ts knip.production.json

/**
 * The light suite's collection allowlist, mirrored into `vitest.config.ts`.
 *
 * Every entry is `<root>/**\/*.test.ts` — `suiteRoots` depends on that shape and asserts it, so the
 * reconciliation in the test never has to re-implement glob semantics it could get subtly wrong.
 */
export const SUITE_INCLUDE = ["src/**/*.test.ts", "site/**/*.test.ts", "tools/**/*.test.ts"];

/** Suffix every collected file shares. Paired with `suiteRoots` this IS the allowlist, read back. */
const SUITE_SUFFIX = ".test.ts";

const INCLUDE_SHAPE = /^([A-Za-z0-9._-]+)\/\*\*\/\*\.test\.ts$/;

/** The directories `SUITE_INCLUDE` collects from. Throws if an entry is not the expected shape. */
export function suiteRoots(include: readonly string[] = SUITE_INCLUDE): string[] {
  return include.map((glob) => {
    const root = INCLUDE_SHAPE.exec(glob)?.[1];
    if (!root) throw new Error(`SUITE_INCLUDE entry ${JSON.stringify(glob)} is not <root>/**/*.test.ts — suiteRoots cannot read it, and the reconciliation in suite-scope.test.ts would silently stop covering it`);
    return root;
  });
}

interface OtherVenue {
  /** Path prefix, or the exact path when the venue holds a single file. */
  prefix: string;
  /** Where these run instead. Named so a reader can go and check rather than assume they run. */
  venue: string;
}

/**
 * Tracked test files the light suite does NOT collect, each with the venue that does run it.
 *
 * This is the disclosure half: a file here is excluded BY DECISION with somewhere to look, and the
 * test fails on a tracked test file that appears in neither this list nor the allowlist. A prefix
 * that stops matching anything fails too — a stale exemption is a claim about the past.
 *
 * `HEAVY_CLI_TESTS` is deliberately absent: those files live under `src/` and ARE inside the
 * allowlist, then removed at runtime by `exclude` on the light path and collected by `include` on
 * the heavy path. They are in scope here and run in both halves of the split.
 */
export const OTHER_VENUES: OtherVenue[] = [
  { prefix: "src/capacity-postgres.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — the capacity plan collector on an in-process PostgreSQL (PGlite), run by test:pg-controls in light:delivery; its last block runs the shipping postgres.js session and only when HARVEY_CAPACITY_PG_URL names a throwaway server (GitLab #1150)" },
  { prefix: "targets/", venue: "calibration fixture projects — their own toolchains, run by the scanners under test, never as this repo's suite" },
  { prefix: "epic-builder-web/", venue: "epic-builder-web/vitest.config.ts — a separate app with its own suite" },
  { prefix: "ci/gitlab/", venue: "`node --test` in the ci:migration-contract job — written for node:test, so collecting them here fails with 'No test suite found'" },
  { prefix: "src/__tests__/site-browser-journeys.browser.test.ts", venue: "tools/site-forms.vitest.config.ts — needs a Chromium install, run by test:site-forms after it" },
  { prefix: "src/cli/detect-deeper-search-path.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — detect-deeper's statements under a shadowing search_path on an in-process PostgreSQL (PGlite), run by test:pg-controls in light:delivery; its read-only session block runs only when HARVEY_DETECT_DEEPER_PG_URL names a throwaway server (GitLab #2263)" },
  { prefix: "src/journey-run.browser.test.ts", venue: "tools/journey-browser.vitest.config.ts — launches a real Chromium (Vitest Browser, Playwright), run by test:journey-browser after the site-forms Chromium install (GitLab #1434)" },
  { prefix: "src/journey-run.runners.test.ts", venue: "tools/journey-runners.vitest.config.ts — runs real Cypress (Electron) and WebdriverIO (Chrome for Testing), installing each fixture's own dependencies, run by test:journey-runners and not wired into CI (GitLab #1727)" },
  { prefix: "src/pentest/prisma-standup-refill.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — the Prisma stand-up with its database queries answered by an in-process PostgreSQL (PGlite), run by test:pg-controls in light:delivery (GitLab #4047)" },
  { prefix: "src/pentest/two-tenant-seed-soft-delete.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — the live two-tenant seed path and the soft-delete probe on an in-process PostgreSQL (PGlite), run by test:pg-controls in light:delivery (GitLab #1837)" },
  { prefix: "src/pentest/vuln-seam-app-schema.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — the live M2 fixture's migration on an in-process PostgreSQL (PGlite), run by test:pg-controls in light:delivery (GitLab #1580)" },
  { prefix: "src/scan/supabase-column-drift.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — an in-process PostgreSQL (PGlite) whose WASM memory the light worker cap does not bound, run by test:pg-controls in light:delivery (GitLab #1346)" },
  { prefix: "src/scan/supabase-local-read-only.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — needs a `supabase start` database named by HARVEY_LOCAL_SCAN_PG_URL and psql; collected by test:pg-controls in light:delivery, where that variable is unset, so its cases run only on a machine with the local stack up (GitLab #1798)" },
  { prefix: "src/scan/supabase-rls-read.pg.test.ts", venue: "tools/pg-controls.vitest.config.ts — needs a throwaway PostgreSQL server and a superuser on it, named by HARVEY_LOCAL_RLS_PG_URL; collected by test:pg-controls in light:delivery, where that variable is unset, so its cases run only on a machine with such a server (GitLab #2260)" },
];

type Classification = { kind: "suite" } | { kind: "other"; venue: string } | { kind: "unaccounted" };

/** Where `file` runs. `unaccounted` is the failure the guard exists to catch. */
export function classifyTestFile(file: string, include: readonly string[] = SUITE_INCLUDE): Classification {
  // A declared venue wins over the allowlist, so a single excluded file inside a collected root
  // (site-browser-journeys) classifies as the venue that actually runs it rather than as suite.
  const other = OTHER_VENUES.find((v) => file.startsWith(v.prefix));
  if (other) return { kind: "other", venue: other.venue };
  const roots = suiteRoots(include);
  if (file.endsWith(SUITE_SUFFIX) && roots.some((root) => file.startsWith(`${root}/`))) return { kind: "suite" };
  return { kind: "unaccounted" };
}
