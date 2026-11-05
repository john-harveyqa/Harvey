"use server";

import { redirect } from "next/navigation";

// PLANTED BUG (P-SERVER-ACTION-FILE-DIRECTIVE, GitLab #1594): a Next.js Server Action in a
// `"use server"` module. Its FormData PARAMETER is the submitted form, and every action is a public POST
// endpoint, so `returnTo` is attacker-chosen. Before #1594 only `request.formData()` was a source.
export async function saveProfile(prevState: { ok: boolean }, formData: FormData) {
  void prevState;
  const returnTo = formData.get("returnTo") as string;
  redirect(returnTo);
}
