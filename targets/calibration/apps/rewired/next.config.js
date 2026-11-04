/** @type {import('next').NextConfig} */
// GitLab #1001 round 7 (N-MW-SOLE-AUTHZ-NEXTCONFIG-REWRITES): /stats serves /reports, and the
// middleware's matcher never sees /stats.
module.exports = {
  async rewrites() {
    return [{ source: "/stats", destination: "/reports" }];
  },
};
