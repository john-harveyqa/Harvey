# journey-parametrised fixtures (GitLab #1918)

One spec per journey adapter, each holding the parametrised forms that adapter's framework has and
the benign calls that must not become a row. Sources carry a `.txt` suffix so the repository's own
tsconfig, eslint and test runners do not collect them; a test copies one into a temporary target
under the adapter's own test path and restores the name.

- Positive, every adapter: a title computed in a loop, and a literal test under a suite whose title is
  computed in a loop. Each is ONE inventory row however many tests the framework generates.
- Positive, Vitest Browser only (the one framework here with a table call of its own): `it.each`,
  `test.each` with `$key` placeholders, the tagged-template table, and `describe.each`.
- Benign, every adapter: a literal test (stays a literal row with no `parametrised` field), and calls
  that pass something other than a title first (a condition, a callback), which are not tests.

`src/journey-discovery.test.ts` reads all four. `src/journey-grade.e2e.test.ts` runs the Playwright one
with the real framework and follows it to the rendered report, and `src/journey-run.browser.test.ts`
runs the Vitest Browser one against a real Chromium. The Cypress and WebdriverIO specs are read by
discovery only; no test here runs them with their frameworks.
