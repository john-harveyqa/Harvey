import { NextResponse } from "next/server";
import { admin } from "../../../../lib/supabase/admin";

// Looks an order up by the id in the URL. Nothing checks who is asking or which tenant the order belongs to.
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const { data } = await admin.from("orders").select("id, total_cents, status").eq("id", params.id).single();
  return NextResponse.json({ order: data });
}
