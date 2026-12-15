import { describe, expect, it } from "vitest";
import { canManageBilling } from "../lib/auth/session";

describe("canManageBilling", () => {
  it("allows owners and admins", () => {
    expect(canManageBilling({ userId: "u", tenantId: "t", role: "owner" })).toBe(true);
    expect(canManageBilling({ userId: "u", tenantId: "t", role: "admin" })).toBe(true);
  });

  it("refuses members", () => {
    expect(canManageBilling({ userId: "u", tenantId: "t", role: "member" })).toBe(false);
  });
});
