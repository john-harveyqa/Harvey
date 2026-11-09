import { prisma } from "./client";

// GitLab #1714 positive fixture (fix round): the tenant row selected by its own key, but the key
// comes from the request. `?orgId=<another tenant's id>` reads that tenant's organization: the
// canonical cross-tenant IDOR. Twin of tenant-row-repo.ts, where the same lookup is gated.

export default async function handler(req: { query: { orgId: string } }) {
  return prisma.organization.findUnique({ where: { id: req.query.orgId } });
}
