import { getServerSession } from "./session";

/** The caller of a request as { id, tenantId, role }, or null when there is no valid session. */
export async function getUser(req: Request): Promise<{ id: string; tenantId: string; role: string } | null> {
  const session = await getServerSession(req.headers.get("authorization"));
  return session ? { id: session.userId, tenantId: session.tenantId, role: session.role } : null;
}
