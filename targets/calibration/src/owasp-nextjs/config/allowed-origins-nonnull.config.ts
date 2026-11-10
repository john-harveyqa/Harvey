// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": a planted variant of allowed-origins-env.config.js in the TypeScript
// spelling next.config.ts uses: the environment read carries a non-null assertion and is split with no validation.

import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  experimental: {
    serverActions: {
      allowedOrigins: process.env.SERVER_ACTION_ORIGINS!.split(","),
    },
  },
};

export default nextConfig;
