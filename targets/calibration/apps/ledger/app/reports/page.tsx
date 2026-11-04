import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-DECODE-NOT-VERIFY, GitLab #1001): the
// verifier-identity control. ../../middleware.ts admits /reports and has a try whose catch denies,
// but the call it guards is jwt.decode, which verifies nothing, so it is no layer in front of this
// page and the rule must not claim it; the middleware is disclosed as not confirmed (M1-MWSOLE-01).
// The page's own missing check is a different class, not this row's.
export default async function LedgerReportsPage() {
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
