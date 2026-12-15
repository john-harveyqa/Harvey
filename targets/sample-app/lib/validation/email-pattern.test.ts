import { describe, expect, it } from "vitest";
import { looksLikeEmail, parseTags } from "./email-pattern";

describe("email pattern", () => {
  it("accepts an address and splits a tag list", () => {
    expect(looksLikeEmail("a@example.com")).toBe(true);
    expect(parseTags("a, b")).toEqual(["a", "b"]);
  });
});
