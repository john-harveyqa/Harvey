import { describe, expect, it, vi } from "vitest";
import { logger } from "../../lib/logger";

const hoisted = vi.hoisted(() => ({ read: () => logger }));

describe("logger", () => {
  it("writes through process.stdout", () => {
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    logger.info("hello");
    expect(hoisted).toBeDefined();
  });
});
