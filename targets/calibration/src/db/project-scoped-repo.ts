import { prisma } from "./client";

// GitLab #1714 negative fixture: a project-keyed tenant model (the Langfuse, Sentry and PostHog
// shape). Each query is confined to the caller's project by `projectId` in the where clause, so the
// prisma-tenant-scope pass must stay silent here.

export async function getDataset(id: string, projectId: string) {
  return prisma.dataset.findFirst({ where: { id, projectId } });
}

export async function archiveDataset(id: string, projectId: string) {
  return prisma.dataset.updateMany({ where: { id, projectId }, data: { archived: true } });
}

export async function purgeDataset(id: string, project_id: string) {
  return prisma.dataset.deleteMany({ where: { id, project_id } });
}
