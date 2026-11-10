import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

const RUNNER_RUNS = "src/journey-run.runners.test.ts";

// GitLab #1727: real-framework cases for the M8 journey runner (Cypress's Electron binary and
// WebdriverIO's Chrome for Testing). They install the fixtures' own dependencies and download both
// browsers on first use, so they are a local and scheduled-venue lane, not part of the light suite or of
// test:journey-browser. Same assignment-after-merge shape as journey-browser.vitest.config.ts (mergeConfig
// would concatenate the light suite's include allowlist into ours). The 15 minute budget is a ceiling for
// the first run's installs and downloads; the child deadline inside the test bounds a hung framework.
const config = mergeConfig(base, { test: { fileParallelism: false, testTimeout: 900_000, hookTimeout: 900_000 } });
config.test!.include = [RUNNER_RUNS];
config.test!.exclude = config.test!.exclude?.filter(pattern => pattern !== RUNNER_RUNS);
export default config;
