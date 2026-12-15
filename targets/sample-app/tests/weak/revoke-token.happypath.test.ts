import { describe, expect, it } from "vitest";

// PLANT: the only case is the success path of a security-critical function; no test sends a bad token, an unknown
// token or a caller without the right role.
function revoke(token: string, role: string): boolean {
  return role === "owner" && token.length > 0;
}

describe("revoke", () => {
  it("revokes a token for an owner", () => {
    expect(revoke("t", "owner")).toBe(true);
  });
});
