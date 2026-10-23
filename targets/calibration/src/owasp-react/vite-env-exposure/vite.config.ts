// OWASP React Security CS (merged, PR #2196), Sensitive Data Exposure: "Do Not Expose Secrets
// Through Environment Variables". The merged sheet adds that Vite's `envPrefix` and `define`
// options change which values reach the client bundle. An empty `envPrefix` exposes every
// environment variable, and `define` of `process.env` inlines the whole server environment.
//
// A plain exported object, not `defineConfig(...)`, on purpose: importing `vite` here would flip the
// reachability of every vite advisory in the calibration target's lockfiles to "imported".

export default {
  envPrefix: "",
  define: {
    "process.env": process.env,
  },
};
