"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #1964): the benign twin of
// revalidate-action-late.ts. The check sits in a try whose catch returns, so a caller it rejects never
// reaches the purge, and the tag must sit under that caller's own prefix.
import { revalidateTag } from "next/cache";
import { requireUser } from "../lib/auth";

export async function refreshOwnTagChecked(tag: string) {
  let userId: string;
  try {
    userId = (await requireUser()).id;
  } catch {
    return;
  }
  if (!tag.startsWith(`orders-${userId}`)) return;
  revalidateTag(tag);
}
