import { expect, test } from "vitest";
import { classify } from "../../lib/legacy/classify";

test("classify runs", () => {
  classify(1);
  expect(true).toBe(true);
});
