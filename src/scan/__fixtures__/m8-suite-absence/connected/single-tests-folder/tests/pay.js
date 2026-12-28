import { expect, it } from "vitest";
import { total } from "../src/pay.js";

it("never charges a negative amount", () => {
  expect(total(-5)).toBe(0);
});
