import { prisma } from "./client";

// GitLab #2005 positive fixture: the row is fetched by primary key and its organization compared
// with a value, as in owner-checked-repo.ts, but both the id and the compared organization come
// from the request. The caller picks both sides, so `?id=<another tenant's row>&orgId=<that
// tenant>` reads the row: the comparison checks nothing.

export default async function handler(req: { query: { id: string; orgId: string } }, res: { json(body: unknown): unknown }) {
  const row = await prisma.doc.findUnique({ where: { id: req.query.id } });
  if (row.orgId !== req.query.orgId) throw new Error("forbidden");
  return res.json(row);
}
