// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": "Keep
// `images.dangerouslyAllowLocalIP` disabled unless a reviewed private-network use case requires it."
// With it on, the image optimizer will fetch loopback and private addresses on a visitor's behalf,
// even though remotePatterns names a single public host.
module.exports = {
  images: {
    dangerouslyAllowLocalIP: true,
    remotePatterns: [{ protocol: "https", hostname: "images.example.com" }],
  },
};
