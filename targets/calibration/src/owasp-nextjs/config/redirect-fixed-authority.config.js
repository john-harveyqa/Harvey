// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": the benign twin of
// redirect-captured-authority.config.js. The redirect keeps a fixed external authority; the capture
// only fills a path segment.
module.exports = {
  async redirects() {
    return [
      {
        source: "/docs/:slug*",
        destination: "https://docs.example.com/:slug*",
        permanent: true,
      },
    ];
  },
};
