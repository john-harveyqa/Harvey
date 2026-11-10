"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences": `updateTag` and `revalidateTag` are
// callable from a Server Action, and a Server Action is a client-callable POST endpoint. This action
// purges whichever tag the client names, with no authentication or authorization of the caller.
import { revalidateTag, updateTag } from "next/cache";

export async function refreshTag(tag: string) {
  updateTag(tag);
  revalidateTag(tag);
}
