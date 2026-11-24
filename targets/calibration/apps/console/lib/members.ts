import { admin } from "../../../lib/supabaseAdmin";

// A data-access helper: it reads a member row by email on the service-role client. Its name looks
// like a session read; it is not one (GitLab #1965). Used by ../app/admin/member-lookup/page.tsx.
export async function getUser(email: string) {
  const { data } = await admin.from("members").select("id, email").eq("email", email).single();
  return data;
}
