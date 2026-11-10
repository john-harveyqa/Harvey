"use server";
// OWASP Next.js Security CS, "Secure Server Actions as endpoints": the benign twin of returns-record.ts.
// The action builds an explicit DTO from the row, so only the fields the page needs are serialized.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function loadAccountSummary() {
  const session = await getSession();
  if (!session) throw new Error("Unauthenticated");
  const account = await db.user.findUnique({ where: { id: session.user.id, tenantId: session.tenantId } });
  return { displayName: account.displayName, plan: account.plan };
}
