import { admin } from "./supabase/admin";

// Finds a contact by its external reference or creates it. Nothing in the schema stops two concurrent callers inserting twice.
export async function findOrCreateContact(tenantId: string, externalRef: string) {
  const { data: existing } = await admin.from("contacts").select("id").eq("tenant_id", tenantId).eq("external_ref", externalRef).maybeSingle();
  if (existing) return existing.id as string;

  const { data: created } = await admin.from("contacts").insert({ tenant_id: tenantId, external_ref: externalRef }).select("id").single();
  return created?.id as string;
}
