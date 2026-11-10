// OWASP Next.js Security CS, "Scope Caches to Their Audiences": the benign twin of
// token-as-cache-key.ts. The key carries the verified user id and a permission version, never a
// credential, and the tag is derived from the same verified id.
import { unstable_cache } from "next/cache";
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function getOrders() {
  const session = await getSession();
  const userId = session.user.id;
  const cached = unstable_cache(
    async (ownerId: string) => db.order.findMany({ where: { ownerId } }),
    ["orders", userId, String(session.permissionVersion)],
    { tags: [`orders-${userId}`] },
  );
  return cached(userId);
}
