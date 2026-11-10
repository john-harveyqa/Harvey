// OWASP Next.js Security CS, "Choose a CSP compatible with the rendering model": "Do not weaken a
// production policy with development-only directives such as 'unsafe-eval' merely to make the
// development server work." The directive is unconditional, so production ships it too. The other
// security headers are set, so this file's only defect is the CSP.
module.exports = {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "Content-Security-Policy",
            value: "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'",
          },
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
        ],
      },
    ];
  },
};
