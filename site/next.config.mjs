/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // GitLab #1872: run webpack in a worker process that exits when the compilation is done. Next turns
  // this on by itself unless a project customises `webpack`, as the function below does, so without this
  // line the main process kept webpack's finished compilation (about 550 MiB) alive through the type-check
  // and lint step, and the three together peaked at 1007 to 1161 MiB of unreclaimable memory under the
  // CI job container's 1200 MiB limit (MEASURED in the job, 6 builds). With it the same step peaked at
  // 745 to 770 MiB (3 builds). The compiled output is the same: static/chunks is byte-identical.
  experimental: { webpackBuildWorker: true },
  // GitLab #410: /api/scan emails this file as an attachment, so it has to be inside that
  // function's bundle and not only in the static output. Naming it here means packaging does not
  // rest on the file tracer recognising how boundaries.ts builds the path.
  // assert-sample-pdf-bundle.mjs fails the build when the traced bundle lacks it.
  outputFileTracingIncludes: { "/api/scan": ["./public/harvey-sample-report.pdf"] },
  webpack(config) {
    // Root scanner modules use Node ESM's emitted `.js` specifiers while their checked-in
    // sources are TypeScript. Keep the real JavaScript extension as the fallback so the same
    // imports work both before and after TypeScript emission.
    config.resolve.extensionAlias = {
      ...config.resolve.extensionAlias,
      ".js": [".ts", ".js"],
      ".jsx": [".tsx", ".jsx"],
      ".mjs": [".mts", ".mjs"],
      ".cjs": [".cts", ".cjs"],
    };
    return config;
  },
  async redirects() {
    return [
      // /intake served the #32 client-intake questionnaire out of intake-site/, which was orphaned
      // when this Vercel project's rootDirectory was repointed on 2026-07-22 — the path has 404ed
      // ever since (#1308). Whether that questionnaire is re-hosted, folded in here, or dropped is
      // an open product decision on #1308, so this is a STOPGAP, not the answer: 307 (temporary) so
      // nothing caches it and any of the three outcomes can replace it without fighting a
      // browser-pinned 308. Until then a visitor lands on the one live way to reach the venture
      // rather than a dead end.
      { source: "/intake", destination: "/#scan", permanent: false },
    ];
  },
};

export default nextConfig;
