// OWASP Next.js Security CS, "Choose a CSP compatible with the rendering model": the benign twin of
// csp-unsafe-eval-production.config.js. `'unsafe-eval'` is appended only when NODE_ENV is development,
// so the production policy is strict. The other security headers are set, as in the positive.
const scriptSrc = ["'self'"];
if (process.env.NODE_ENV === "development") {
  scriptSrc.push("'unsafe-eval'");
}

module.exports = {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "Content-Security-Policy",
            value: `default-src 'self'; script-src ${scriptSrc.join(" ")}; object-src 'none'`,
          },
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
        ],
      },
    ];
  },
};
