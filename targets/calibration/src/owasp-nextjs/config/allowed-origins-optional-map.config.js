// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a planted variant of allowed-origins-env.config.js: optional-chain split, then a
// trim-only map. Trimming does not validate an origin, so the list is still unvalidated environment input.

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS?.split(",").map((origin) => origin.trim()),
    },
  },
};
