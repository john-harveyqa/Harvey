"use server";
// OWASP Next.js Security CS, "Classify and Protect Server Entry Points" (MR !356, 356-R1-2): clearing a
// cookie before the caller check is not a data write; the database write runs after requireUser().
// Must stay silent.
import { cookies } from "next/headers";
import { z } from "zod";
import { db } from "../lib/db";
import { requireUser } from "../lib/auth";

const SwitchOrg = z.object({ orgId: z.string().uuid() });

export async function switchOrg(input: unknown) {
  const { orgId } = SwitchOrg.parse(input);
  (await cookies()).delete("active-org");
  const user = await requireUser();
  await db.member.update({ where: { userId: user.id }, data: { orgId } });
}
