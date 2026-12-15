import { admin } from "../supabase/admin";

export interface Session {
  userId: string;
  tenantId: string;
  role: "owner" | "admin" | "member";
}

function bearer(header: string | null | undefined): string | null {
  if (!header) return null;
  const [scheme, token] = header.split(" ");
  return scheme === "Bearer" && token ? token : null;
}

/** Resolves the caller from the Authorization header, or null when there is no valid session. */
export async function getServerSession(authorization: string | null | undefined): Promise<Session | null> {
  const token = bearer(authorization);
  if (!token) return null;
  const { data, error } = await admin.auth.getUser(token);
  if (error || !data.user) return null;
  const { data: profile } = await admin.from("profiles").select("tenant_id, role").eq("id", data.user.id).single();
  if (!profile) return null;
  return { userId: data.user.id, tenantId: profile.tenant_id as string, role: profile.role as Session["role"] };
}

export function canManageBilling(session: Session): boolean {
  return session.role === "owner" || session.role === "admin";
}
