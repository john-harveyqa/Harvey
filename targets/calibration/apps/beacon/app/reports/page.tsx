import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-PUBLIC-SECRET, GitLab #1001 round 8): ../../middleware.ts verifies with a key every visitor
// has, so it is no layer against an attacker and the rule must not claim the page.
// The page's own missing check is a different class, not this row's.
export default async function BeaconReportsPage() {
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
