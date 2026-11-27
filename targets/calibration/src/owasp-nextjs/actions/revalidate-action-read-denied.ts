"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #2210): the benign twin of
// revalidate-action-read-late.ts. The denial on the session read runs before the purge, so an
// anonymous caller is redirected first, and the tag must sit under the caller's own prefix.
import { getServerSession } from "next-auth";
import { revalidateTag } from "next/cache";
import { redirect } from "next/navigation";

export async function refreshOwnTagAfterDeny(tag: string) {
  const session = await getServerSession();
  if (!session) redirect("/login");
  if (!tag.startsWith(`orders-${session.user.id}`)) throw new Error("Forbidden");
  revalidateTag(tag);
}
