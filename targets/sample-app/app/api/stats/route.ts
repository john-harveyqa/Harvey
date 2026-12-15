import { NextResponse } from "next/server";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

export async function GET(req: Request) {
  const session = await getServerSession(req.headers.get("authorization"));
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { count } = await admin.from("tasks").select("id", { count: "exact", head: true }).eq("tenant_id", session.tenantId);
  return NextResponse.json({ tasks: count ?? 0 });
}
