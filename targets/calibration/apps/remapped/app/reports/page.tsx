import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-NEXTCONFIG-MUTATED, GitLab #1001 round 8): ../../middleware.ts guards /reports, but next.config
// rewrites /stats here past it, so the rule must not claim the page.
// The page's own missing check is a different class, not this row's.
export default async function RemappedReportsPage() {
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
