import { admin } from "../../../lib/supabaseAdmin";

// NO LONGER THE P-MW-SOLE-AUTHZ PLANT (GitLab #1001): this handler reads admin-only data with no
// session/role check of its own, but middleware.ts's matcher EXCLUDES every /api path
// (P-MW-MATCHER-EXCLUDES-API, #132), so the middleware never runs here: it is not the sole authz
// layer, it is no layer at all. Kept as N-MW-SOLE-AUTHZ-NOT-COVERED: the sole-middleware rule must
// not claim it. It does not exercise the matcher check, because middleware.ts denies no one, so no
// route under it is judged at all; the matcher control is apps/console/app/reports/page.tsx
// (N-MW-SOLE-AUTHZ-MATCHER-EXCLUDED). The covered plant is apps/console/app/admin/metrics/page.tsx.
// Contrast dashboard-safe.js (N-MW-DEFENSE-IN-DEPTH).
export default async function handler(req, res) {
  const { data } = await admin.from("admin_metrics").select("*");
  res.status(200).json({ metrics: data });
}
