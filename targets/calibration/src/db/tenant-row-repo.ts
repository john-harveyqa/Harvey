import { initTRPC, TRPCError } from "@trpc/server";
import { prisma } from "./client";

// GitLab #1714 negative fixture: the tenant row itself (a project, an organization), selected by its
// own tenant key where that key is proven to be the caller's: the `input.projectId` of a tRPC
// procedure whose middleware checks project membership, or the organization id on the caller's
// session. The prisma-tenant-scope pass must stay silent here. Its twin, tenant-row-request.ts, takes
// the same key from the request and must fire. GitLab #1845: the procedure clears by what its
// middleware does (a `.find` over the session's projects, then a throw, Langfuse's shape), not by its
// name; tenant-row-unverified-procedure.ts is the same name over a middleware that checks no membership.

type Ctx = { session: { user: { projects: { id: string }[] } } | null };
const t = initTRPC.context<Ctx>().create();

const isProjectMember = t.middleware(async ({ ctx, input, next }) => {
  const projectId = (input as { projectId: string }).projectId;
  const member = ctx.session?.user.projects.find((project) => project.id === projectId);
  if (!member) throw new TRPCError({ code: "FORBIDDEN" });
  return next();
});

const protectedProjectProcedure = t.procedure.use(isProjectMember);

export const projectRetention = protectedProjectProcedure.input({}).query(async ({ input }: { input: { projectId: string } }) =>
  prisma.project.findUnique({ where: { id: input.projectId }, select: { retentionDays: true } }),
);

export async function renameMyOrganization(ctx: { session: { orgId: string } }, name: string) {
  return prisma.organization.update({ where: { id: ctx.session.orgId }, data: { name } });
}
