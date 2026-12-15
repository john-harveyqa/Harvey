export const dynamic = "force-dynamic";

import { NextResponse } from "next/server";
import { admin } from "../../../../lib/supabase/admin";

// Operations dashboard feed: counts rows across every tenant.
export async function GET() {
  const { count: tenants } = await admin.from("tenants").select("id", { count: "exact", head: true });
  const { count: invoices } = await admin.from("invoices").select("id", { count: "exact", head: true });
  return NextResponse.json({ tenants, invoices });
}
