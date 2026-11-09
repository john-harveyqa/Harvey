import { admin } from "../../../../lib/supabaseAdmin";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-CVE-2025-29927, GitLab #1712): the same shape as apps/console's
// P-MW-SOLE-AUTHZ plant (a service-role read with no check of its own behind a denying middleware),
// but ../../package.json pins next 15.1.0, and CVE-2025-29927 lets any caller skip middleware on it.
// The middleware is not proven to run, so mw-sole-authz must disclose it and not claim this page.
export default async function BypassReportsPage() {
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
