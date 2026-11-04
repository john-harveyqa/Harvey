import { admin } from "../../../../../lib/supabaseAdmin";

// TRUE NEGATIVE for the sole-middleware class (N-MW-SOLE-AUTHZ-INTERCEPTING, GitLab #1001 round 8): an intercepting route, whose URL depends on client
// navigation, so it is disclosed as not judged (M1-MWSOLE-00).
// The page's own missing check is a different class, not this row's.
export default async function GalleryPhotoPage() {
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
