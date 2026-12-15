import { NextResponse } from "next/server";
import { getServerSession } from "../../../../../lib/auth/session";
import { admin } from "../../../../../lib/supabase/admin";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession(req.headers.get("authorization"));
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { data } = await admin
    .from("tasks")
    .select("id, title, status")
    .eq("project_id", params.id)
    .eq("tenant_id", session.tenantId)
    .limit(200);
  return NextResponse.json({ tasks: data ?? [] });
}
