import { NextResponse } from "next/server";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

// A signed-in user's invoices, handed to the shared CDN cache: the next requester of this URL gets the previous user's.
export async function GET(req: Request) {
  const session = await getServerSession(req.headers.get("authorization"));
  const { data } = await admin.from("invoices").select("id, amount_cents").eq("tenant_id", session!.tenantId);

  return NextResponse.json(data, { headers: { "Cache-Control": "public, s-maxage=600" } });
}
