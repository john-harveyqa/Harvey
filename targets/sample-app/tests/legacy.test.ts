import { describe, expect, it } from "vitest";
import { checkout } from "../lib/legacy/checkout-discount";
import { classify } from "../lib/legacy/classify";
import { isActive } from "../lib/legacy/flags";
import { computeStatus } from "../lib/legacy/status";

describe("legacy helpers", () => {
  it("classifies signs", () => {
    expect(classify(-1)).toBe("negative");
    expect(classify(0)).toBe("non-negative");
  });

  it("derives a status", () => {
    expect(computeStatus(2)).toBe("active");
    expect(computeStatus(0)).toBe("inactive");
  });

  it("caps a discount at the price", () => {
    expect(checkout(100, 0.1)).toBe(10);
    expect(checkout(100, 2)).toBe(100);
  });

  it("reads the active flag", () => {
    expect(isActive({ active: true })).toBe(true);
    expect(isActive({ active: false })).toBe(false);
  });
});
