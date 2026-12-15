import { createClient } from "@supabase/supabase-js";

// Support module for app/api/tenant-docs-safe (GitLab #2981): a route-handler client that reads the caller's
// session, so `supabase.auth.getUser()` answers for the caller.
export function createRouteClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL ?? "", process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "");
}
