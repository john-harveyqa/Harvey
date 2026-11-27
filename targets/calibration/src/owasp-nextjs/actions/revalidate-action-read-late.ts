"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #2210): the session is read
// first, but the denial that acts on it runs after the purge. getServerSession() only returns the
// session; nothing stops an anonymous caller until `if (!session) redirect(...)`, and by then the tag
// the client named is already purged. Twin: revalidate-action-read-denied.ts.
import { getServerSession } from "next-auth";
import { revalidateTag } from "next/cache";
import { redirect } from "next/navigation";

export async function refreshTagThenDeny(tag: string) {
  const session = await getServerSession();
  revalidateTag(tag);
  if (!session) redirect("/login");
}
