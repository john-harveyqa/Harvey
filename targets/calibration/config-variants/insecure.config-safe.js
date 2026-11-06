// The name derives from insecure.config.js so the pairing gate reads this file as its benign twin
// (GitLab #1090); it is the same hardened shape as hardened.config.js, whose name the derivation
// cannot pair. Still named off the `next.config.*` pattern so checkMissingCsp never reads it.
//
// TRUE NEGATIVE (N-CONFIG-VARIANT-HARDENED-TWIN): the three B12 config keys, hardened —
//   harvey-img-remotepatterns-wild — an explicit hostname, not a '**'/'*' wildcard.
//   harvey-prod-sourcemaps — productionBrowserSourceMaps: false.
//   harvey-serveractions-origin-wild — allowedOrigins pinned to named hosts, no bare '*'.
module.exports = {
  productionBrowserSourceMaps: false,
  images: {
    remotePatterns: [{ protocol: "https", hostname: "images.example.com" }],
  },
  experimental: {
    serverActions: {
      allowedOrigins: ["app.example.com", "admin.example.com"],
    },
  },
};
