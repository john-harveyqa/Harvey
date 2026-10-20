# journey-run fixtures (GitLab #1159)

Harvey-owned Playwright projects, one per run-health direction. TypeScript and CommonJS sources carry
a `.txt` suffix so the repository's own tsconfig/eslint do not collect them; `src/journey-run.e2e.test.ts`
copies a fixture to a temp dir, renames the sources, links the repository's `node_modules` and runs the
real `run-journeys` seam against it. Every spec is browser-free except the two that must fail to reach a
browser or service, so the directions run without an installed Chromium.
