"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (GitLab #2212): the caller check is the
// second operand of the `&&` that guards each purge, so a purge runs only after canRefresh() has
// authenticated the caller and tied the target to that caller's own prefix. Must stay silent.
import { revalidatePath, revalidateTag } from "next/cache";
import { requireUser } from "../lib/auth";

async function canRefresh(target: string, prefix: string) {
  const user = await requireUser();
  return target.startsWith(`${prefix}${user.id}`);
}

export async function refreshOwnTagWhenAllowed(tag: string) {
  if (tag.startsWith("orders-") && (await canRefresh(tag, "orders-"))) revalidateTag(tag);
}

export async function refreshOwnPathWhenAllowed(path: string) {
  if (path.startsWith("/orders/") && (await canRefresh(path, "/orders/"))) revalidatePath(path);
}
