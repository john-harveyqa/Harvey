import { createClient } from "@supabase/supabase-js";

// TRUE NEGATIVE (N-VITE-ANON-TWIN, GitLab #1090): the benign twin of src/lib/supabaseServiceClient.ts
// for harvey-vite-service-role-in-client. The same Vite SPA client built from import.meta.env.VITE_*
// values, but the key is the publishable anon key — the one Vite is SUPPOSED to inline. The rule's
// metavariable-regex matches only a VITE_ name containing SERVICE_ROLE or SERVICE_KEY.
export const browserClient = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_ANON_KEY,
);
