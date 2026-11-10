// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a planted variant of allowed-origins-env.config.js: the raw split of an environment
// variable is spread into the list beside a literal member.

module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: ["app.example.com", ...process.env.SERVER_ACTION_ORIGINS.split(",")],
    },
  },
};
