"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #1964): the caller check runs,
// but after the purge. By the time requireUser() throws for an anonymous caller, the tag the client
// named has already been purged. Twin: revalidate-action-late-safe.ts.
import { revalidateTag } from "next/cache";
import { requireUser } from "../lib/auth";

export async function refreshTagThenCheck(tag: string) {
  revalidateTag(tag);
  await requireUser();
}
