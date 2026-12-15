import { describe, it } from "vitest";
import { buildReport } from "../../lib/banner";

describe("report", () => {
  it("builds the quarterly report", () => {
    buildReport("2026-Q2");
  });

  it.each([["2026-Q1"], ["2026-Q2"]])("builds %s", (quarter) => {
    buildReport(quarter);
  });
});
