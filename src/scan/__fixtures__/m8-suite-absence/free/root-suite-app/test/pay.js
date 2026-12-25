import { expect, it } from "vitest";
import { total } from "../apps/web/src/pay.js";

it("never charges a negative amount", () => {
  expect(total(-5)).toBe(0);
});
