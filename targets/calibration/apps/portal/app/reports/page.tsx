import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-GET-BYPASS, GitLab #1001): the
// false-gate control. ../../middleware.ts admits /reports and reads the session, but returns for
// every GET before its redirect, so this page load is never denied: the middleware is no layer in
// front of it, and the rule must not claim it as the sole one. The pass discloses the middleware as
// not confirmed to block a caller with no session (M1-MWSOLE-01). The page's own missing check is a
// different class, not this row's.
export default async function PortalReportsPage() {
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
