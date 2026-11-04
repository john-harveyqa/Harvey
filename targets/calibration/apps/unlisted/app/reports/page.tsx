import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-UNLISTED-LIBRARY, GitLab #1001 round 10): ../../middleware.ts imports jose, which no package.json
// at or above this app lists, so the pass does not prove the verifier is the library and must not claim the page.
// The page's own missing check is a different class, not this row's.
export default async function UnlistedReportsPage() {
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
