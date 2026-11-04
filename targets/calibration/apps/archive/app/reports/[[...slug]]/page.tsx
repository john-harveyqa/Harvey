import { admin } from "../../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-OPTIONAL-CATCHALL, GitLab #1001 round 8): this optional catch-all also serves /reports,
// which ../../../middleware.ts's `/reports/(.*)` matcher never admits, so it is disclosed as not judged.
// The page's own missing check is a different class, not this row's.
export default async function ArchiveReportsPage() {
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
