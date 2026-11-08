import { prisma } from "./client";

// GitLab #1714 negative fixture: the row is fetched by primary key alone, then its project is
// compared with the caller's and a mismatch is rejected before the row is used (the Langfuse
// models.ts shape). The comparison is the ownership check, so the prisma-tenant-scope pass must stay
// silent here.

export class RecordNotFound extends Error {}

export async function getPricingModel(modelId: string, projectId: string) {
  const existing = await prisma.pricingModel.findUnique({ where: { id: modelId } });
  if (existing && existing.projectId !== projectId) {
    throw new RecordNotFound("Model not found");
  }
  return existing;
}
