import { admin } from "../../../../../lib/supabaseAdmin";
import { getServerSession } from "next-auth";
import { redirect } from "next/navigation";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-GUARDED, #133 / GitLab #1001): the same middleware-admitted route shape
// and the same service-role read as ../metrics/page.tsx, but the page re-checks the caller's role on
// the server and redirects BEFORE the query runs. The console middleware still denies non-admins at this
// URL; it is simply no longer the only layer, so a bypassed middleware leaves the data closed.
export default async function AdminMetricsGuardedPage() {
  const session = await getServerSession();
  if (session?.user?.role !== "admin") redirect("/");

  const { data } = await admin.from("admin_metrics").select("metric, value");
  return (
    <ul>
      {(data ?? []).map((row) => (
        <li key={row.metric}>
          {row.metric}: {row.value}
        </li>
      ))}
    </ul>
  );
}
