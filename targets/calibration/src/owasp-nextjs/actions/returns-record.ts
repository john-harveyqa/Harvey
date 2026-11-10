"use server";
// OWASP Next.js Security CS, "Secure Server Actions as endpoints": "Return only authorized result fields
// because Server Action return values are serialized to the client." This action returns the whole
// database row, so passwordHash and stripeCustomerId travel to the browser with the fields the page uses.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function loadAccount() {
  const session = await getSession();
  if (!session) throw new Error("Unauthenticated");
  const account = await db.user.findUnique({ where: { id: session.user.id, tenantId: session.tenantId } });
  return account;
}
