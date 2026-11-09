import { prisma } from "./client";

// GitLab #1714 negative fixture: the tenant row itself (a project, an organization), selected by its
// own tenant key where that key is proven to be the caller's: the `input.projectId` of a tRPC
// procedure that gates project membership, or the organization id on the caller's session. The
// prisma-tenant-scope pass must stay silent here. Its twin, tenant-row-request.ts, takes the same key
// from the request and must fire.

declare const protectedProjectProcedure: {
  input(schema: unknown): { query<T>(resolver: (opts: { input: { projectId: string } }) => T): T };
};

export const projectRetention = protectedProjectProcedure.input({}).query(async ({ input }) =>
  prisma.project.findUnique({ where: { id: input.projectId }, select: { retentionDays: true } }),
);

export async function renameMyOrganization(ctx: { session: { orgId: string } }, name: string) {
  return prisma.organization.update({ where: { id: ctx.session.orgId }, data: { name } });
}
