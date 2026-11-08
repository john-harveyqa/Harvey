import { prisma } from "./client";

// GitLab #1714 negative fixture: the tenant row itself (a project, an organization), selected by its
// own tenant key. That is the same scope as `where: { id, projectId }`, so the prisma-tenant-scope
// pass must stay silent here.

export async function projectRetention(projectId: string) {
  return prisma.project.findUnique({ where: { id: projectId }, select: { retentionDays: true } });
}

export async function renameOrganization(input: { orgId: string; name: string }) {
  return prisma.organization.update({ where: { id: input.orgId }, data: { name: input.name } });
}
