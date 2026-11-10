// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": the benign twin of
// images-local-ip.config.js. `dangerouslyAllowLocalIP` is explicitly off, which is also its default.
module.exports = {
  images: {
    dangerouslyAllowLocalIP: false,
    remotePatterns: [{ protocol: "https", hostname: "images.example.com" }],
  },
};
