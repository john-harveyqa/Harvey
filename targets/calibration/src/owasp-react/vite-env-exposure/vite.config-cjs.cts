// GitLab #1628: the .cts spelling of vite.config.ts (a CommonJS-typed package's config), read only
// through the explicit-target pass in src/scan/semgrep.ts (runViteConfigExplicitPass).

module.exports = {
  envPrefix: "",
  define: {
    "process.env": process.env,
  },
};
