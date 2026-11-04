import { admin } from "../../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-DYNAMIC-SEGMENT, GitLab #1001 round 7): ../../../middleware.ts admits only numeric ids, and this
// [id] page also serves /reports/abc unguarded, so it is disclosed as not judged (M1-MWSOLE-00).
// The page's own missing check is a different class, not this row's.
export default async function VaultReportPage() {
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
