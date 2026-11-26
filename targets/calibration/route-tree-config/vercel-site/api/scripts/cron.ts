// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-VERCEL-API, GitLab #1993): vercel.json beside api/ makes this
// folder a Vercel project, and Vercel deploys every source file under api/ as a function, so this
// file is served at /api/scripts/cron although `scripts/` reads as dev tooling. FAKE value.

const CRON_DATABASE_URL = "postgresql://cron_runner:Vc3kRt8wQm5zLp2@cron-db.internal:5432/jobs";

export default {
  async fetch(): Promise<Response> {
    return Response.json({ configured: CRON_DATABASE_URL.length > 0 });
  },
};
