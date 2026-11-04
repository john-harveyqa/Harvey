import { admin } from "../../../../../lib/supabaseAdmin";

// PLANTED BUG (P-MW-SOLE-AUTHZ, #133 / GitLab #1001): /admin/metrics is admitted by the console
// sub-app's middleware.ts matcher, and that middleware really does deny: it returns 403 to any caller without
// a verified admin token. This server component then reads admin_metrics with the service-role
// client and makes no session/role check of its own, so the middleware is the ONLY authorization layer
// in front of the data. A matcher edit, a middleware-bypass bug or a rewrite that skips the middleware
// leaves the read open, and RLS cannot help because the service-role client bypasses it.
// Contrast ../metrics-guarded/page.tsx (N-MW-SOLE-AUTHZ-GUARDED), which re-checks the role here.
export default async function AdminMetricsPage() {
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
