import { expect, it } from "vitest";
import { evaluateRule } from "./evaluate-rule";

it("evaluates an expression over facts", () => {
  expect(evaluateRule("a + 1", { a: 1 })).toBe(2);
});
