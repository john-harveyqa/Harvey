"use server";

import { getServerSession } from "../lib/auth/session";
import { admin } from "../lib/supabase/admin";

// A Server Action is a public POST endpoint: the name and bio go to the database unvalidated.
export async function updateProfile(formData: FormData) {
  const session = await getServerSession(String(formData.get("token")));
  const name = formData.get("name");
  const bio = formData.get("bio");

  await admin.from("profiles").update({ full_name: name, bio }).eq("id", session?.userId);
}

// Mutates data with no authority check of any kind.
export async function archiveProject(id: string) {
  await admin.from("projects").update({ archived: true }).eq("id", id);
}
