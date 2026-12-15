import { cookies } from "next/headers";
import { admin } from "../../lib/supabaseAdmin";
import { AdminDashboardClient } from "../../components/AdminDashboardClient";

export const dynamic = "force-dynamic";

// PLANTED BUG (authorization decided in a Client Component): the server fetches the full admin dataset unconditionally,
// with no role check before the query, and ships it to a Client Component whose only gate is a render-time
// `if (!isAdmin) return null`. The data is already in the payload the browser received, and a non-admin can read it
// straight out of the page source whatever the UI renders. The flag itself is a cookie the caller sets.
export default async function AdminPage() {
  const isAdmin = cookies().get("role")?.value === "admin";
  const { data } = await admin.from("admin_metrics").select("*");
  return <AdminDashboardClient isAdmin={isAdmin} metrics={data} />;
}
