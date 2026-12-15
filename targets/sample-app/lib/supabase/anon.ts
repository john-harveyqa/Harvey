import { createClient } from "@supabase/supabase-js";

// Anon-key client: every query runs under the caller's JWT and row-level security.
export function clientFor(accessToken?: string) {
  return createClient(process.env.SUPABASE_URL ?? "http://127.0.0.1:54321", process.env.SUPABASE_ANON_KEY ?? "anon-key-from-environment", {
    auth: { persistSession: false },
    global: { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} },
  });
}
