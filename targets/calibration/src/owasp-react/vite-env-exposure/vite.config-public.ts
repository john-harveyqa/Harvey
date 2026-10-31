// The benign twin of vite.config.ts beside it (GitLab #1516), named the way a config passed with
// `vite --config vite.config-public.ts` would be. `envPrefix` keeps Vite's
// public-only marker plus a second public one, and `define` names individual public constants: the
// app version and NODE_ENV, each read off its own variable, never the whole environment.
//
// A plain exported object, not `defineConfig(...)`, for the same reason as the positive: importing
// `vite` here would flip the reachability of every vite advisory in the calibration lockfiles.

const appVersion = "1.4.2";

export default {
  envPrefix: ["VITE_", "PUBLIC_"],
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
    "process.env.NODE_ENV": JSON.stringify(process.env.NODE_ENV),
    "import.meta.env.APP_URL": JSON.stringify(process.env.VITE_APP_URL),
  },
};
