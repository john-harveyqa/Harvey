import { createClient } from "@supabase/supabase-js";

// Support module for app/api/ar-storage-dbpath (GitLab #2981): the tenant-scoped client of N-STORAGE-DB-PATH. It
// carries the caller's own token, so row-level security scopes every query to the caller's tenant.
export function tenantClient(ctx: { accessToken?: string }) {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL ?? "", process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "", {
    global: { headers: { Authorization: `Bearer ${ctx.accessToken ?? ""}` } },
  });
}
