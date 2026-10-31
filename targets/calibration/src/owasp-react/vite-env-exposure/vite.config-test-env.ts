// The second benign twin of vite.config.ts beside it (GitLab #1516, MR !107). `define` names one
// public constant; the whole environment appears only OUTSIDE define: as Vitest's `test.env`, which
// configures the test runner's process and never reaches a client bundle, and as a plugin option.
// harvey-vite-config-env-exposure must read the define object itself, not any object in the config.
//
// A plain exported object, not `defineConfig(...)`, for the same reason as the positive: importing
// `vite` here would flip the reachability of every vite advisory in the calibration lockfiles.

const reportPlugin = (options: { env: NodeJS.ProcessEnv }) => ({ name: "report", options });

export default {
  define: {
    __APP__: JSON.stringify("x"),
  },
  plugins: [reportPlugin({ env: process.env })],
  test: {
    env: process.env,
  },
};
