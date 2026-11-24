"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #1964): the benign twin of
// revalidate-action-late.ts. The check runs first inside a try/finally, so a caller it rejects never
// reaches the purge, and the tag must sit under that caller's own prefix.
import { revalidateTag } from "next/cache";
import { requireUser } from "../lib/auth";

export async function refreshOwnTagChecked(tag: string) {
  try {
    const user = await requireUser();
    if (!tag.startsWith(`orders-${user.id}`)) throw new Error("Forbidden");
    revalidateTag(tag);
  } finally {
    console.info("refresh requested");
  }
}
