/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  typescript: { ignoreBuildErrors: false },
  // Ships readable original source to every browser.
  productionBrowserSourceMaps: true,
  // The env block inlines each value into the client bundle at build time, including the service-role key.
  env: {
    APP_VERSION: process.env.APP_VERSION,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  },
  // next/image will fetch from any host.
  images: {
    remotePatterns: [{ protocol: "https", hostname: "**" }],
  },
  // Server Actions accept requests from any origin.
  experimental: {
    // Compiler on, which is also what makes the micro-render findings (inline props, index keys, context values) report.
    reactCompiler: true,
    serverActions: {
      allowedOrigins: ["*"],
    },
  },
  // One unrelated header: no Strict-Transport-Security, no X-Frame-Options, no X-Content-Type-Options.
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [{ key: "X-DNS-Prefetch-Control", value: "on" }],
      },
    ];
  },
};

module.exports = nextConfig;
