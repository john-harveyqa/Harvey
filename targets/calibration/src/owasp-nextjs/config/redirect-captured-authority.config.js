// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": "Do not let untrusted
// captures select the scheme or authority of an external redirect." The host of the redirect is a
// capture taken from the request's own Host header, so a forged Host sends the visitor anywhere.
module.exports = {
  async redirects() {
    return [
      {
        source: "/go/:path*",
        has: [{ type: "header", key: "x-forwarded-host", value: "(?<target>.*)" }],
        destination: "https://:target/:path*",
        permanent: false,
      },
    ];
  },
};
