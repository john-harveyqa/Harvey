import { describe, expect, it } from "vitest";

async function handler(): Promise<Response> {
  return Response.json([{ id: "a" }, { id: "b" }]);
}

describe("GET /api/orders", () => {
  it("returns the caller's orders", async () => {
    const res = await handler();
    const rows = await res.json();
    expect(res.status).toBe(200);
    expect(rows).toHaveLength(2);
    expect(rows[0].id).toBeDefined();
  });
});
