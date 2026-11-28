"use server";
// OWASP Next.js Security CS, "Classify and Protect Server Entry Points" (GitLab #2201): the benign twin
// of write-before-check.ts. The caller is checked first, and the delete is scoped to that caller's own
// rows, so an anonymous caller is stopped before anything changes.
import { z } from "zod";
import { db } from "../lib/db";
import { requireUser } from "../lib/auth";

const DeleteOrder = z.object({ id: z.string().uuid() });

export async function deleteOwnOrder(input: unknown) {
  const { id } = DeleteOrder.parse(input);
  const user = await requireUser();
  await db.order.delete({ where: { id, ownerId: user.id } });
}
