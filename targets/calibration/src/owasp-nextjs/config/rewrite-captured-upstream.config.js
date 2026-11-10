// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": "Do not let an untrusted
// header, host, cookie, or query capture select an upstream scheme, authority, or port." A query
// capture becomes the host of an external rewrite, so a caller chooses which server the Next.js
// process proxies to. Named off the `next.config.*` pattern so it cannot disturb the CSP presence check.
module.exports = {
  async rewrites() {
    return [
      {
        source: "/proxy/:path*",
        has: [{ type: "query", key: "upstream", value: "(?<upstream>.*)" }],
        destination: "https://:upstream/api/:path*",
      },
    ];
  },
};
