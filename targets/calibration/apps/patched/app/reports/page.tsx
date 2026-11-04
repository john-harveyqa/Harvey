import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-MODULE-PATCH, GitLab #1001 round 7): ../../middleware.ts patches NextResponse.redirect at load, so its
// deny lets every caller through and the rule must not claim it.
// The page's own missing check is a different class, not this row's.
export default async function PatchedReportsPage() {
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
