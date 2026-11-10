// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a benign twin of allowed-origins-env.config.js. Each member goes through an inline callback
// that throws on a malformed origin, so the list is validated before it reaches the config.

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS.split(",").map((origin) => {
        if (!/^[a-z0-9.-]+\.example\.com$/.test(origin)) throw new Error(`invalid origin: ${origin}`);
        return origin;
      }),
    },
  },
};
