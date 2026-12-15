const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

// Holds the service-role key, but carries no `server-only` marker, so a Client Component can import it.
export function createAdminClient() {
  return { key: serviceRoleKey };
}
