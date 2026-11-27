"use server";
// OWASP Next.js Security CS, "Scope Caches to Their Audiences" (MR !356, 356-R1-3): the session read is
// cast, the anonymous caller is redirected before anything changes, the write is scoped to the caller,
// and only then is the post's path purged. Must stay silent.
import { getServerSession } from "next-auth";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import { db } from "../lib/db";

type AppSession = { user: { id: string } };
const Publish = z.object({ id: z.string().uuid() });

export async function publishOwnPost(input: unknown) {
  const { id } = Publish.parse(input);
  const session = (await getServerSession()) as AppSession | null;
  if (!session) redirect("/login");
  await db.post.update({ where: { id, authorId: session.user.id }, data: { published: true } });
  revalidatePath(`/posts/${id}`);
}
