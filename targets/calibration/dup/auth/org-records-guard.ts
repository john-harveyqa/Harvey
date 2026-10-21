// #1400 round 2 positive — M4-P-DIV-GUARD-SWAPPED.
// A records-listing handler copied for a second surface, after which the copy's organisation
// membership check was swapped for a bare "is signed in" check: requireOrgMember(user, org) became
// requireUser(user). It is the body-level twin of the jwt->anonymous route downgrade
// (route-named-strategy.controller.ts). The only difference is which function is called and with
// what plain arguments, which is exactly the shape the #1400 call-target rule spares. A swapped call
// whose name is in the guard vocabulary (src/scan/guard-vocabulary.ts) is drift, so this pair must fire.
import type { Req, Res } from "./http-shim";
import { db, getSessionUser, requireOrgMember, requireUser } from "./records-shim";

export async function listOrgRecords(req: Req, res: Res): Promise<void> {
  const user = await getSessionUser(req);
  await requireOrgMember(user, req.params.org);
  const rows = await db.records.list({ where: { ownerId: user.id } });
  res.status(200).json({ rows, count: rows.length });
}

export async function listOrgRecordsForExport(req: Req, res: Res): Promise<void> {
  const user = await getSessionUser(req);
  await requireUser(user);
  const rows = await db.records.list({ where: { ownerId: user.id } });
  res.status(200).json({ rows, count: rows.length });
}
