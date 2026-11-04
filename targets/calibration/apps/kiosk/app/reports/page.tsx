import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-DENY-BY-NAME, GitLab #1001): the
// deny-by-name control. ../../middleware.ts admits /reports and reads the session, but its "deny" is
// a function named unauthorized that lets every caller through, so it is no layer in front of this
// page and the rule must not claim it; the middleware is disclosed as not confirmed (M1-MWSOLE-01).
// The page's own missing check is a different class, not this row's.
export default async function KioskReportsPage() {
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
