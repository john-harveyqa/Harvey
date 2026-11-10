// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": "Validate hosts and origins
// against an allowlist at startup and fail closed when a required value is missing or invalid." The
// origin list is assembled straight from an environment variable: an unset variable throws a TypeError
// at build rather than failing closed on purpose, and a variable set to `*` silently becomes the wildcard.
module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS.split(","),
    },
  },
};
