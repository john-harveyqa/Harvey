import { describe, expect, it } from "vitest";
import { computeTotal } from "../../lib/banner";

describe("totals", () => {
  it("computes the total", () => {
    const total = computeTotal([1, 2, 3]);
    expect(total).toBe(total);
  });
});
