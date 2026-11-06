// Not a second Next.js config (the framework loads next.config.js only): a scan fixture whose name
// derives from next.config.js so the pairing gate reads it as that file's benign twin (GitLab #1090).
// checkMissingCsp keys off the exact next.config.* filenames, so this file is invisible to it.
//
// TRUE NEGATIVE (N-NEXTCONFIG-HARDENED-TWIN): the benign twin of next.config.js for four rules.
//   harvey-nextconfig-env-secret — the env block inlines only a non-secret build constant; the
//     rule's metavariable-regex needs a secret-named key.
//   harvey-missing-hsts / harvey-missing-frame-options / harvey-missing-nosniff — every headers()
//     route sets Strict-Transport-Security, X-Frame-Options and X-Content-Type-Options, which is
//     the pattern-not each rule carves out. The positive's default route omits all three.
/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  env: {
    APP_VERSION: process.env.APP_VERSION,
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-DNS-Prefetch-Control", value: "on" },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
