"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (MR !356, 356-S1-1): supabase-js
// getUser() resolves to { data: { user }, error } even for a signed-out caller (per its documented
// API), so `data` is always truthy and the purge runs for anyone; `data.user` is the part that is empty.
import { revalidateTag } from "next/cache";
import { createClient } from "../lib/supabase";

export async function refreshTagIfData(tag: string) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (data) revalidateTag(tag);
}
