import { admin } from "../supabase/admin";

// PLANT: still selects legacy_grade, which the second-release migration dropped from quotes. The column name is a string
// inside the query chain, so the compiler sees nothing and the first run fails.
export async function listQuotes(tenantId: string) {
  const { data } = await admin.from("quotes").select("id, legacy_grade, sort_order").eq("tenant_id", tenantId);
  return data;
}
