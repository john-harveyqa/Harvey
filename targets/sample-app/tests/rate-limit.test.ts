import { describe, expect, it } from "vitest";
import { memoryRateLimit } from "../lib/rate-limit";

describe("memoryRateLimit", () => {
  it("allows ten attempts and refuses the eleventh", () => {
    const key = "rate-limit-test-key";
    for (let i = 0; i < 10; i++) expect(memoryRateLimit(key)).toBe(true);
    expect(memoryRateLimit(key)).toBe(false);
  });

  it("counts each key on its own", () => {
    expect(memoryRateLimit("key-one")).toBe(true);
    expect(memoryRateLimit("key-two")).toBe(true);
  });
});
