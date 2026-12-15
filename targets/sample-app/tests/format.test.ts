import { describe, expect, it } from "vitest";
import { contentTypeFor, formatPrice, groupThousands, pad2, toBase64Url } from "../lib/util/formatting";
import { dedupe, flatten, get, hashString } from "../lib/util/data";

describe("formatting", () => {
  it("formats cents as dollars", () => {
    expect(formatPrice(1234)).toBe("$12.34");
    expect(formatPrice(5)).toBe("$0.05");
  });

  it("groups thousands", () => {
    expect(groupThousands(1234567)).toBe("1,234,567");
    expect(groupThousands(999)).toBe("999");
  });

  it("pads to two digits", () => {
    expect(pad2(7)).toBe("07");
    expect(pad2(12)).toBe("12");
  });

  it("encodes base64url without padding", () => {
    expect(toBase64Url("??>>")).toBe("Pz8-Pg");
  });

  it("looks up content types and falls back", () => {
    expect(contentTypeFor("a.png")).toBe("image/png");
    expect(contentTypeFor("a.unknown")).toBe("application/octet-stream");
  });
});

describe("data helpers", () => {
  it("removes duplicates and keeps order", () => {
    expect(dedupe([3, 1, 3, 2, 1])).toEqual([3, 1, 2]);
  });

  it("flattens one level", () => {
    expect(flatten([[1], [2, 3], []])).toEqual([1, 2, 3]);
  });

  it("reads a nested path", () => {
    expect(get({ a: { b: 4 } }, "a.b")).toBe(4);
    expect(get({ a: 1 }, "x.y")).toBeUndefined();
  });

  it("hashes deterministically", () => {
    expect(hashString("abc")).toBe(96354);
    expect(hashString("")).toBe(0);
  });
});
