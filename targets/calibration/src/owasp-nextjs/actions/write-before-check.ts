"use server";
// OWASP Next.js Security CS, "Classify and Protect Server Entry Points" (GitLab #2201): "Validate input,
// then apply authentication and resource authorization when the operation is protected." This action
// validates, then deletes the row before it checks the caller: by the time requireUser() throws for an
// anonymous caller, the row is already gone. Twin: write-after-check.ts.
import { z } from "zod";
import { db } from "../lib/db";
import { requireUser } from "../lib/auth";

const DeleteOrder = z.object({ id: z.string().uuid() });

export async function deleteOrderThenCheck(input: unknown) {
  const { id } = DeleteOrder.parse(input);
  await db.order.delete({ where: { id } });
  await requireUser();
}
