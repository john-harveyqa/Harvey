// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a planted variant of allowed-origins-env.config.js: the read has an empty-string fallback
// and is split. A fallback does not validate an origin.

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: (process.env.SERVER_ACTION_ORIGINS ?? "").split(","),
    },
  },
};
