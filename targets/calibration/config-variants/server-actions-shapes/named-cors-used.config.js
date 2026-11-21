// GitLab #1900, MR !287 fix round 3 (287-R2-1). PLANTED BUG (P-SERVERACTIONS-ORIGIN-WILD-NAMED-THEN-USED): the
// Server Actions options are bound to a name ending in cors and then used as serverActions. The round-2 CORS
// exclusion skipped the object by its name; the binding is the Server Actions setting, so it must fire.
const crossOriginCors = { allowedOrigins: ["*"] };

module.exports = {
  experimental: {
    serverActions: crossOriginCors,
  },
};
