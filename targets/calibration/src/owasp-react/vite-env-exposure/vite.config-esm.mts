// GitLab #1628: the .mts spelling of vite.config.ts (an ESM-only package's config). Semgrep's directory
// walk does not parse .mts, so this file is read only through the explicit-target pass in
// src/scan/semgrep.ts (runViteConfigExplicitPass). Same two exposures as the .ts positive.
//
// A plain exported object, not `defineConfig(...)`, for the same reason as vite.config.ts.

export default {
  envPrefix: "",
  define: {
    "process.env": process.env,
  },
};
