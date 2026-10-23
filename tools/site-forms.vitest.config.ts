import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

const BROWSER_JOURNEYS = "src/__tests__/site-browser-journeys.browser.test.ts";

// Browser installation belongs to the CI browser step. Keep its actual Next/Chromium
// journeys explicit and serial, sharing the repository's timeout and event-loop controls.
const config = mergeConfig(base, { test: { fileParallelism: false } });

// Assigned after the merge, not passed to it: mergeConfig CONCATENATES arrays, so once the base
// gained its light-suite `include` allowlist (#1427) a merged include collected all ~460 light-suite
// files plus this one, and light:delivery re-ran the whole light suite serially (2290 s on job
// 17400260701, where a duplicate-run timeout failed the pipeline; #1497).
config.test!.include = [BROWSER_JOURNEYS];
config.test!.exclude = config.test!.exclude?.filter(pattern => pattern !== BROWSER_JOURNEYS);
export default config;
