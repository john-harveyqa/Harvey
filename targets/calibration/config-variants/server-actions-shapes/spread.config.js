// GitLab #1900, MR !287 fix round 2 (287-R1-1). PLANTED BUG (P-SERVERACTIONS-ORIGIN-WILD-SPREAD): the
// Server Actions options are spread into serverActions, so allowedOrigins ['*'] reaches it. The round-1
// serverActions scope did not read a spread and dropped this High row that main reported.
const sharedActions = { allowedOrigins: ["*"] };

module.exports = {
  experimental: {
    serverActions: { ...sharedActions, bodySizeLimit: "2mb" },
  },
};
