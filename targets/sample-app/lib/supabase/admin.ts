import { createClient } from "@supabase/supabase-js";

// Service-role client: bypasses RLS, so every query made through it must scope to the caller's tenant itself.
export const admin = createClient(
  process.env.SUPABASE_URL ?? "http://127.0.0.1:54321",
  process.env.SUPABASE_SERVICE_ROLE_KEY ?? "service-role-key-from-environment",
  { auth: { persistSession: false, autoRefreshToken: false } },
);
