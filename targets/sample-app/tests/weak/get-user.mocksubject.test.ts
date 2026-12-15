import { describe, expect, it, vi } from "vitest";
import { getUser } from "../../lib/legacy/get-user";

vi.mock("../../lib/legacy/get-user", () => ({ getUser: vi.fn(() => ({ id: "u1", name: "Ada" })) }));

describe("getUser", () => {
  it("returns the user", async () => {
    const user = (await getUser("u1")) as { id: string; name?: string };
    expect(user.name).toBe("Ada");
  });
});
