// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a planted variant of allowed-origins-env.config.js: split, then filter(Boolean). Dropping
// empty strings does not validate an origin.

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS.split(",").filter(Boolean),
    },
  },
};
