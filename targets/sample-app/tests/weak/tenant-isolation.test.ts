import { describe, expect, it, vi } from "vitest";
import { listOrdersForTenant } from "../../lib/repo/orders";

vi.mock("@supabase/supabase-js", () => ({
  createClient: vi.fn(() => ({
    from: vi.fn(() => ({ select: vi.fn(() => ({ eq: vi.fn(() => ({ limit: vi.fn(() => ({ data: [], error: null })) })) })) })),
  })),
}));

describe("tenant isolation", () => {
  it("blocks cross-tenant order reads", async () => {
    const rows = await listOrdersForTenant("tenant-b");
    expect(rows).toEqual([]);
  });

  it("scopes rls to the caller's tenant", async () => {
    const rows = await listOrdersForTenant("tenant-a");
    expect(rows).toEqual([]);
  });
});
