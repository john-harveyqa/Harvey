# journey-run fixtures (GitLab #1159, #1434)

Harvey-owned framework projects, one per run-health direction. TypeScript and CommonJS sources carry
a `.txt` suffix so the repository's own tsconfig/eslint do not collect them; a test copies a fixture to
a temp dir, renames the sources, links the repository's `node_modules` and runs the real `run-journeys`
seam against it.

- `src/journey-run.e2e.test.ts` (light suite) runs the Playwright fixtures. Every spec is browser-free
  except the two that must fail to reach a browser or service, so the directions run without an
  installed Chromium.
- `src/journey-run.browser.test.ts` (`pnpm test:journey-browser`, the CI browser step beside `test:site-forms`) runs
  the fixtures that launch a REAL Chromium: `vitest-browser` (Vitest Browser, playwright provider) and
  `browser-artifacts` (Playwright with trace, screenshot and video on). Provision the browser with
  `pnpm exec playwright install chromium`; without it those cases fail, they never skip.
- `sibling-isolation` orders its crashing workspace FIRST; task order is derived from a hash of the
  task identity, so renaming a workspace directory can reorder the tasks and the e2e case asserts the
  order it depends on.
