import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-FORGEABLE-DECODE, GitLab #1001 round 7): ../../middleware.ts denies a caller with no cookie, but its custom
// decode accepts a forged one, so it is no layer against an attacker and the rule must not claim it.
// The page's own missing check is a different class, not this row's.
export default async function ForgeReportsPage() {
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
