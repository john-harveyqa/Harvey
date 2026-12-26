// GitLab #2805: the environment Harvey's own installs from a tracked lockfile run under. Nothing is installed here: the
// rows read the environment that would be handed to npm.
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { throwawayInstallHome } from "./own-install.js";

describe("throwawayInstallHome (GitLab #2805)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("hands an install scripts off and a HOME it made, and nothing of the caller's environment but PATH", () => {
    vi.stubEnv("HOME", "/made-up/operator-home");
    vi.stubEnv("NPM_TOKEN", "made-up-token-value-2805");
    vi.stubEnv("npm_config_userconfig", "/made-up/operator-home/.npmrc");
    vi.stubEnv("SSH_AUTH_SOCK", "/made-up/agent.sock");
    const install = throwawayInstallHome();
    try {
      expect(Object.keys(install.env).sort()).toEqual(["HOME", "PATH", "npm_config_audit", "npm_config_fund", "npm_config_ignore_scripts", "npm_config_update_notifier"]);
      expect(install.env.npm_config_ignore_scripts).toBe("true");
      expect(install.env.PATH).toBe(process.env.PATH);
      expect(install.env.HOME).not.toBe("/made-up/operator-home");
      expect(JSON.stringify(install.env)).not.toContain("made-up");
      // A new, empty directory of the temporary folder.
      expect(resolve(dirname(install.env.HOME))).toBe(resolve(tmpdir()));
      expect(readNamesSafe(install.env.HOME)).toEqual([]);
    } finally {
      install.remove();
    }
    expect(existsSync(install.env.HOME)).toBe(false);
  });

  it("makes a home per install, and keeps npm's cache in the directory named for it", () => {
    const first = throwawayInstallHome({ cache: "/made-up/harvey-cache/npm" });
    const second = throwawayInstallHome();
    try {
      expect(first.env.HOME).not.toBe(second.env.HOME);
      expect(first.env.npm_config_cache).toBe("/made-up/harvey-cache/npm");
      expect("npm_config_cache" in second.env).toBe(false);
    } finally {
      first.remove();
      second.remove();
    }
    expect(existsSync(first.env.HOME) || existsSync(second.env.HOME)).toBe(false);
    // Removing twice is not an error: a `finally` may follow an earlier clean-up.
    first.remove();
  });
});
