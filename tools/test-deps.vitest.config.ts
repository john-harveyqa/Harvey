import { fileURLToPath } from "node:url";
import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

// The light suite with the dependency tracer attached (GitLab #1603). Same include, exclude and
// timeouts as the ordinary run; mergeConfig concatenates setupFiles, so the tracer runs after the
// event-loop probe and the boundary yield rather than replacing them. Absolute path for the same
// reason the base config's reporter uses one: a relative setup path would resolve against the
// wrong directory from here (GitLab #1431).
export default mergeConfig(base, {
  test: {
    setupFiles: [fileURLToPath(new URL("./test-deps-trace-setup.ts", import.meta.url))],
  },
});
