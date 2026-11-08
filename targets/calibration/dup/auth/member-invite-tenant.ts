// #1444 positive — M4-P-DIV-PAYLOAD-TENANT-DROPPED.
// A membership write copied for a second surface. The original inserts the member stamped with the
// caller's org (`org_id: orgId`); the copy switched to `upsert` and its payload lost the org stamp.
// The method differs and the only other difference sits inside the object passed to it, exactly the
// shape #1444 spares for a log or credentials payload. It must still fire: an object that names a
// tenant key on either side is scope, not payload, so its contents stay compared.
import type { SupabaseClient } from "./supabase-shim";
import { HttpError } from "./http-shim";

export async function inviteMember(supabase: SupabaseClient, orgId: string, email: string, role: string) {
  const { data, error } = await supabase.from("memberships").insert({ email, role, invited_at: new Date().toISOString(), org_id: orgId });
  if (error) throw new HttpError("member could not be invited", 409);
  return { membership: data, invitedEmail: email, at: Date.now() };
}

export async function reinviteMember(supabase: SupabaseClient, orgId: string, email: string, role: string) {
  const { data, error } = await supabase.from("memberships").upsert({ email, role, invited_at: new Date().toISOString() });
  if (error) throw new HttpError("member could not be invited", 409);
  return { membership: data, invitedEmail: email, at: Date.now() };
}
