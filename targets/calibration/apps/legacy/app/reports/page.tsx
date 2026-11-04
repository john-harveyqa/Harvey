import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-PROXY-OLD-NEXT, GitLab #1001 round 7): ../../proxy.ts never runs under this target's
// Next 14, so it is no layer and the rule must not claim it.
// The page's own missing check is a different class, not this row's.
export default async function LegacyReportsPage() {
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
