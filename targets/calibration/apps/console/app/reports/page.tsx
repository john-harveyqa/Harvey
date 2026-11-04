import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-MATCHER-EXCLUDED, GitLab #1001): the matcher control. Same sub-app,
// the same denying console middleware.ts, and the same unchecked service-role read as the plant
// ../admin/metrics/page.tsx. The ONLY difference is the URL: /reports is outside the middleware's
// `/admin/:path*` matcher, so the middleware never runs here and is no layer at all, not the sole one.
// The sole-middleware rule must not claim this route; if it stops reading the matcher, this row
// fires. (The route's own missing check is a different class, not this row's.)
export default async function ConsoleReportsPage() {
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
