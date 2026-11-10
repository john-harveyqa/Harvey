// GitLab #1628, the benign twin of vite.config-esm.mts: the same .mts spelling with a public-only
// envPrefix and individual public constants. Proves the explicit-target pass applies the rule and does
// not flag every .mts Vite config.

const appVersion = "1.4.2";

export default {
  envPrefix: ["VITE_", "PUBLIC_"],
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
    "process.env.NODE_ENV": JSON.stringify(process.env.NODE_ENV),
  },
};
