// OWASP Next.js Security CS, "Scope Caches to Their Audiences": "Do not use a raw cookie or bearer
// token as a cache key." The session cookie value is the cache key here, so every cache entry holds a
// live credential in its key, and a rotated token silently orphans the entry instead of invalidating it.
import { unstable_cache } from "next/cache";
import { cookies } from "next/headers";
import { db } from "../lib/db";

export async function getOrders() {
  const token = (await cookies()).get("session")?.value ?? "";
  const cached = unstable_cache(
    async (sessionToken: string) => db.order.findMany({ where: { sessionToken } }),
    ["orders", token],
    { tags: ["orders"] },
  );
  return cached(token);
}
