import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-DENY-PASSTHROUGH, GitLab #1001 round 7): ../../middleware.ts answers a caller with no session with a 401
// that also tells Next to continue to this page, so it is no layer and the rule must not claim it.
// The page's own missing check is a different class, not this row's.
export default async function RelayReportsPage() {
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
