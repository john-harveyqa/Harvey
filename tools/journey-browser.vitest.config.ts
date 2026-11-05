import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

const BROWSER_RUNS = "src/journey-run.browser.test.ts";

// GitLab #1434: real-Chromium cases for the M8 journey runner (Vitest Browser fixture, Playwright
// trace/screenshot/video artifacts). They need `pnpm exec playwright install chromium`, so they run in
// the CI browser step beside test:site-forms, never in the light suite. A missing browser fails them;
// it is not a skip. Same assignment-after-merge shape as site-forms.vitest.config.ts (mergeConfig would
// concatenate the light suite's include allowlist into ours).
const config = mergeConfig(base, { test: { fileParallelism: false } });
config.test!.include = [BROWSER_RUNS];
config.test!.exclude = config.test!.exclude?.filter(pattern => pattern !== BROWSER_RUNS);
export default config;
