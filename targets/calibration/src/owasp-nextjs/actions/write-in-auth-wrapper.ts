"use server";
// OWASP Next.js Security CS, "Classify and Protect Server Entry Points" (MR !356, 356-R1-1): each write
// sits in a callback handed to an auth wrapper, so it runs only after the wrapper has checked the
// caller, and it is scoped to that caller's rows. Must stay silent.
import { z } from "zod";
import { db } from "../lib/db";
import { getCurrentUser } from "../lib/session-user";

const PostId = z.object({ id: z.string().uuid() });

async function withAuth<T>(fn: (user: { id: string }) => Promise<T>): Promise<T> {
  const user = await getCurrentUser();
  if (!user) throw new Error("Unauthenticated");
  return fn(user);
}

export async function deleteOwnPost(input: unknown) {
  const { id } = PostId.parse(input);
  return withAuth(async (user) => db.post.delete({ where: { id, authorId: user.id } }));
}

export async function archiveOwnPost(input: unknown) {
  const { id } = PostId.parse(input);
  return withAuth(async (user) => db.post.update({ where: { id, authorId: user.id }, data: { archived: true } }));
}
