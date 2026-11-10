// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": the benign twin of
// rewrite-captured-upstream.config.js. The external rewrite has a fixed scheme and authority, and the
// capture only fills the path.
module.exports = {
  async rewrites() {
    return [
      {
        source: "/proxy/:path*",
        destination: "https://api.example.com/v1/:path*",
      },
    ];
  },
};
