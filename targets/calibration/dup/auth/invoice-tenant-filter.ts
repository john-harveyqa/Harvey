// #1400 round 2 positive — M4-P-DIV-FILTER-SWAPPED.
// A Supabase invoice lookup copied for a second caller, after which the copy's tenant filter
// `.eq("org_id", orgId)` was replaced by `.limit(1)`. On a Supabase/Knex builder chain the tenant
// filter is a plain argument of a chained method, not an object literal, so the #1400 call-target
// rule would read this as "a different method with different plain arguments". A swap where either
// method is a query filter (the PostgrestFilterBuilder / knex where-having vocabulary) is drift, so
// this pair must fire.
import type { SupabaseClient } from "./supabase-shim";
import { HttpError } from "./http-shim";

export async function getInvoiceForOrg(supabase: SupabaseClient, orgId: string, id: string) {
  const { data, error } = await supabase.from("invoices").select("id, total, status").eq("org_id", orgId).single();
  if (error) throw new HttpError("invoice not found", 404);
  return { invoice: data, requestedId: id, fetchedAt: Date.now() };
}

export async function getInvoiceForDashboard(supabase: SupabaseClient, orgId: string, id: string) {
  const { data, error } = await supabase.from("invoices").select("id, total, status").limit(1).single();
  if (error) throw new HttpError("invoice not found", 404);
  return { invoice: data, requestedId: id, fetchedAt: Date.now() };
}
