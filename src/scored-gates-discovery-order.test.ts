// #1237 — discoverValidateClis must sort its result itself. Directory enumeration order is a property
// of the filesystem (APFS happens to return names sorted; ext4 does not), so a test that reads a real
// directory passes on one platform whether or not the production code sorts. The directory read is
// stubbed here so the raw order is known to differ from the sorted order on every platform.

import { describe, expect, it, vi } from "vitest";

vi.mock("./fs-walk.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./fs-walk.js")>()),
  readNamesSafe: () => ["validate-c.ts", "validate-a.ts", "validate-b.ts"],
}));

import { discoverValidateClis } from "./scored-gates.js";

describe("discoverValidateClis — order is the gate's, not the filesystem's (#1237)", () => {
  it("returns ids sorted even when the directory read yields them out of order", () => {
    expect(discoverValidateClis("ignored")).toEqual(["validate-a", "validate-b", "validate-c"]);
  });
});
