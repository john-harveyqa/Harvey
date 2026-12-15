import { NextResponse } from "next/server";
import { z } from "zod";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

const createProject = z.object({ name: z.string().min(1).max(80) });

// Correct: the tenant comes from the verified session, never from the request.
export async function GET(req: Request) {
  const session = await getServerSession(req.headers.get("authorization"));
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { data } = await admin.from("projects").select("id, name, created_at").eq("tenant_id", session.tenantId).limit(100);
  return NextResponse.json({ projects: data ?? [] });
}

export async function POST(req: Request) {
  const session = await getServerSession(req.headers.get("authorization"));
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const parsed = createProject.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "invalid" }, { status: 400 });
  const { data } = await admin.from("projects").insert({ tenant_id: session.tenantId, name: parsed.data.name }).select("id, name").single();
  return NextResponse.json({ project: data }, { status: 201 });
}
