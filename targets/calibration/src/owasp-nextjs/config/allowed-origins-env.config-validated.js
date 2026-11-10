// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": the benign twin of
// allowed-origins-env.config.js. The environment variable is read, but every member is checked against
// an expected shape and the build fails on purpose when the value is missing or malformed, so the list
// that reaches `allowedOrigins` is validated and never a bare wildcard.
function parseOrigins(raw) {
  if (!raw) throw new Error("SERVER_ACTION_ORIGINS is required");
  return raw.split(",").map((origin) => {
    if (!/^[a-z0-9.-]+\.example\.com$/.test(origin)) throw new Error(`invalid origin: ${origin}`);
    return origin;
  });
}

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: parseOrigins(process.env.SERVER_ACTION_ORIGINS),
    },
  },
};
