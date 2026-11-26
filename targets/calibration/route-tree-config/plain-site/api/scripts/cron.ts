// BENIGN TWIN (P-SECRET-ROUTE-CONFIG-VERCEL-API-NOCONFIG-LOW, GitLab #1993): the same api/scripts/
// file with no vercel.json or .vercel/project.json beside api/, so nothing shows a Vercel project
// serves it. The credential keeps the non-shipping Low, and the row says the framework could not be
// established. FAKE value.

const CRON_DATABASE_URL = "postgresql://cron_runner:Pq6nWs1xKd9tHb4@cron-db.internal:5432/jobs";

export default {
  async fetch(): Promise<Response> {
    return Response.json({ configured: CRON_DATABASE_URL.length > 0 });
  },
};
