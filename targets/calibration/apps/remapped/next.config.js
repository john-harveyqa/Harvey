/** @type {import('next').NextConfig} */
// GitLab #1001 round 8 (N-MW-SOLE-AUTHZ-NEXTCONFIG-MUTATED): the literal sets no routing key, but
// the next statement adds one.
const nextConfig = { reactStrictMode: true };
nextConfig.rewrites = async () => [{ source: "/stats", destination: "/reports" }];
module.exports = nextConfig;
