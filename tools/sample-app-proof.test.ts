import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { proofEnvironment } from "./sample-app-proof.mjs";

// GitLab #2986: the sample app is never installed, built or run with the operator's environment, because it plants
// command execution on purpose and its config inlines the caller's service key into the client bundle.
const saved = { ...process.env };
afterEach(() => {
  for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
  Object.assign(process.env, saved);
});

describe("tools/sample-app-proof.mjs", () => {
  it("builds the environment of the install, build and test commands from nothing: no inherited variable, no relative PATH entry", () => {
    Object.assign(process.env, {
      SUPABASE_SERVICE_ROLE_KEY: "planted-service-key",
      GITHUB_TOKEN: "planted-token",
      NODE_OPTIONS: "--inspect",
      NPM_CONFIG_REGISTRY: "https://example.invalid/",
      PATH: `relative/bin${process.platform === "win32" ? ";" : ":"}/usr/bin${process.platform === "win32" ? ";" : ":"}.`,
    });
    const env = proofEnvironment("/work/home") as Record<string, string>;
    expect(Object.keys(env).sort()).toEqual(["CI", "HOME", "LC_ALL", "NEXT_TELEMETRY_DISABLED", "PATH", "TMPDIR", "npm_config_audit", "npm_config_cache", "npm_config_fund"]);
    expect(env.HOME).toBe("/work/home");
    expect(env.PATH).toBe("/usr/bin");
    expect(JSON.stringify(env)).not.toMatch(/planted|inspect|example\.invalid/);
  });
});
