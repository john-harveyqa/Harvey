import { NextResponse } from "next/server";
import { getServerSession } from "../../../../lib/auth/session";
import { admin } from "../../../../lib/supabase/admin";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession(req.headers.get("authorization"));
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { data } = await admin.from("profiles").select("id, full_name, role").eq("id", params.id).eq("tenant_id", session.tenantId).single();
  return NextResponse.json({ profile: data });
}
