import { createClient } from "@supabase/supabase-js";
import { SUPABASE_SERVICE_ROLE_KEY } from "./serviceRoleKeyStore";

// PLANT: the service-role key literal lives in another module and is imported here before it reaches createClient.
export const privilegedClient = createClient(process.env.SUPABASE_URL ?? "http://127.0.0.1:54321", SUPABASE_SERVICE_ROLE_KEY);
