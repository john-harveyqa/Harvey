"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences": the guarded twin of
// revalidate-action-open.ts. The caller is authenticated first and the tag the client names must sit
// under that caller's own prefix, so neither the caller nor the parameter can purge anything else.
import { revalidateTag, updateTag } from "next/cache";
import { requireUser } from "../lib/auth";

export async function refreshOwnTag(tag: string) {
  const user = await requireUser();
  if (!tag.startsWith(`orders-${user.id}`)) throw new Error("Forbidden");
  updateTag(tag);
  revalidateTag(tag);
}
