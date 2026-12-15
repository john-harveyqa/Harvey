import { admin } from "../supabase/admin";

export async function listOrdersForTenant(tenantId: string) {
  const { data } = await admin.from("orders").select("id, total_cents, status").eq("tenant_id", tenantId).limit(100);
  return data ?? [];
}
