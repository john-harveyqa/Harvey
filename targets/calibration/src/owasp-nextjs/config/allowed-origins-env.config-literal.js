// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a second benign twin of
// allowed-origins-env.config.js. The allow-list is a reviewed literal, so nothing from the environment
// can widen it.
module.exports = {
  experimental: {
    serverActions: {
      allowedOrigins: ["app.example.com", "admin.example.com"],
    },
  },
};
