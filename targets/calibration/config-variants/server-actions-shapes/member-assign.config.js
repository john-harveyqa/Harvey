// GitLab #1900, MR !287 fix round 2 (287-R1-1). PLANTED BUG (P-SERVERACTIONS-ORIGIN-WILD-MEMBER-ASSIGN): the
// Server Actions options are assigned to the config after it is built. The round-1 serverActions scope did
// not read a member assignment and dropped this High row that main reported.
const nextConfig = { experimental: {} };

nextConfig.experimental.serverActions = { allowedOrigins: ["*"] };

module.exports = nextConfig;
