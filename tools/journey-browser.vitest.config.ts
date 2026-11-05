import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

const BROWSER_RUNS = "src/journey-run.browser.test.ts";

// GitLab #1434: real-Chromium cases for the M8 journey runner (Vitest Browser fixture, Playwright
// trace/screenshot/video artifacts). They need `pnpm exec playwright install chromium`, so they run in
// the CI browser step beside test:site-forms, never in the light suite. A missing browser fails them;
// it is not a skip. Same assignment-after-merge shape as site-forms.vitest.config.ts (mergeConfig would
// concatenate the light suite's include allowlist into ours).
// The cases spawn real Chromium-backed children: MEASURED 2026-11-04, 6 cases in 9.6 s idle and 28.6 s
// at host load ~27, the slowest case (4 sequential runs) 4.5 s idle. 180 s is a ceiling that tolerates
// ~6x contention, kept in this lane's own config so the light suite's single 30 s budget (#1715) stays unique;
// the child deadline inside the test (60 s) is what bounds a hung browser.
const config = mergeConfig(base, { test: { fileParallelism: false, testTimeout: 180_000, hookTimeout: 180_000 } });
config.test!.include = [BROWSER_RUNS];
config.test!.exclude = config.test!.exclude?.filter(pattern => pattern !== BROWSER_RUNS);
export default config;
