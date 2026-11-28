"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (MR !356, 356-S1-2): the throw runs
// only for a signed-in caller who is not an admin. A null session skips it, so an anonymous caller
// reaches the purge.
import { getServerSession } from "next-auth";
import { revalidateTag } from "next/cache";

export async function refreshTagForAdmins(tag: string) {
  const session = await getServerSession();
  if (session && session.user.role !== "admin") throw new Error("Forbidden");
  revalidateTag(tag);
}
