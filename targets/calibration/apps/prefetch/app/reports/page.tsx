import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-PREFETCH-EXEMPT, GitLab #1001 round 7): ../../middleware.ts denies a caller with no session, but its
// matcher's prefetch exemption lets any caller skip it, so the page is disclosed as not judged
// (M1-MWSOLE-00), never claimed.
// The page's own missing check is a different class, not this row's.
export default async function PrefetchReportsPage() {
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
