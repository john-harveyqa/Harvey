import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-DUPLICATE-MATCHER, GitLab #1001 round 8): the matcher Next runs for ../../middleware.ts is the
// later one, which never admits /reports, so the rule must not claim the page.
// The page's own missing check is a different class, not this row's.
export default async function DupeReportsPage() {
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
