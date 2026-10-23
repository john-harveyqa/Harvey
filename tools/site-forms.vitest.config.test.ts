import { describe, expect, it } from "vitest";
import config from "./site-forms.vitest.config.js";

// #1497: this config is light:delivery's whole test step. If it collects anything beyond the browser
// journeys it silently re-runs the light suite a second time, serially, on a job that exists to drive
// Chromium.
describe("test:site-forms collection", () => {
  it("collects the browser journeys and nothing else", () => {
    expect(config.test?.include).toEqual(["src/__tests__/site-browser-journeys.browser.test.ts"]);
    expect(config.test?.exclude).not.toContain("src/__tests__/site-browser-journeys.browser.test.ts");
    expect(config.test?.fileParallelism).toBe(false);
  });
});
