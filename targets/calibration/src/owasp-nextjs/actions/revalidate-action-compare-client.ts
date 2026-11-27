"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (MR !356, 356-S1-1): the purge is
// guarded by comparing the session's user id with an id the client sends. An anonymous caller who
// omits ownerId gets undefined === undefined, so the comparison passes and the tag is purged.
import { getServerSession } from "next-auth";
import { revalidateTag } from "next/cache";

export async function refreshOwnerTag(tag: string, ownerId: string) {
  if ((await getServerSession())?.user?.id === ownerId) revalidateTag(tag);
}
