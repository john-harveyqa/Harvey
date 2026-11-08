import { prisma } from "./client";

// GitLab #1714 negative fixture: the signed-in user reads and edits their own user row, selected by
// the id on their session. That row is the caller's by construction, so the prisma-tenant-scope pass
// must stay silent here.

interface SessionContext {
  session: { user: { id: string } };
}

export async function myAccount(ctx: SessionContext) {
  return prisma.user.findUnique({ where: { id: ctx.session.user.id } });
}

export async function renameMe(ctx: SessionContext, name: string) {
  const userId = ctx.session.user.id;
  return prisma.user.update({ where: { id: userId }, data: { name } });
}
