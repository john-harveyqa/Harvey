// GitLab #2805: the environment for an install Harvey's own tooling runs from a tracked lockfile (the fixture-drift
// tool's calibration target, the journey-runner fixtures). Such an install fetches packages a lockfile names, so it is
// handed two protections here, in one place, and src/installed-lockfiles.test.ts fails on an install from a tracked
// lockfile that takes its environment from anywhere else:
//   - scripts off: `npm_config_ignore_scripts`, which npm reads as `--ignore-scripts`. No install script of any package
//     runs, and npm does not start a node-gyp build for a package that ships a binding.gyp, whatever the lockfile's own
//     `hasInstallScript` flags say (44-S2-1). A fixture that needs a binary fetched does so in a named step of its own.
//   - a throwaway HOME: a new directory under the temporary folder, removed by `remove()`. npm's user settings file,
//     its cache and anything a package's code looks for under the home folder are read from there, so the operator's
//     package-manager and SSH settings are not in reach of it. Settings in the operator's own user file (a registry
//     mirror, a proxy) are therefore not used by these installs.
// No `--prefix` is set (44-S4-1): npm would then read `<prefix>/etc/npmrc`, a path inside the repository, as its global
// settings file. npm's own global settings file is left as it is.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface OwnInstallHome {
  /** The whole environment of the install: nothing of the caller's but PATH, which finds npm and node. */
  env: { PATH: string | undefined; HOME: string; npm_config_ignore_scripts: "true"; npm_config_audit: "false"; npm_config_fund: "false"; npm_config_update_notifier: "false"; npm_config_cache?: string };
  /** Removes the throwaway home. Call it in a `finally`. */
  remove: () => void;
}

/**
 * `cache`: a directory Harvey owns that npm keeps its download cache in, for an install that repeats (the journey
 * runners'). Without it the cache is under the throwaway home and goes with it.
 */
export function throwawayInstallHome(options: { cache?: string } = {}): OwnInstallHome {
  const home = mkdtempSync(join(tmpdir(), "harvey-own-install-home-"));
  return {
    env: {
      PATH: process.env.PATH,
      HOME: home,
      npm_config_ignore_scripts: "true",
      npm_config_audit: "false",
      npm_config_fund: "false",
      npm_config_update_notifier: "false",
      ...(options.cache === undefined ? {} : { npm_config_cache: options.cache }),
    },
    remove: () => rmSync(home, { recursive: true, force: true }),
  };
}
