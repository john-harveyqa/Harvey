// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a benign twin of allowed-origins-env.config.js. The environment variable is split and each
// member goes through a named function that throws on a malformed origin, so the list is validated.
function assertOrigin(origin) {
  if (!/^[a-z0-9.-]+\.example\.com$/.test(origin)) throw new Error(`invalid origin: ${origin}`);
  return origin;
}

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS.split(",").map(assertOrigin),
    },
  },
};
