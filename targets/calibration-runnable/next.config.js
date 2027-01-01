/** @type {import('next').NextConfig} */
const nextConfig = {
  // The twin must build for the live stand-up (`dynamic-validate --execute`): a lint or type error
  // in a deliberately sloppy planted route must not fail `next build`.
  eslint: { ignoreDuringBuilds: true },
  typescript: { ignoreBuildErrors: true },
};

module.exports = nextConfig;
