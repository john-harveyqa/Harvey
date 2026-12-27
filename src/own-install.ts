// GitLab #2805: the environment for an install Harvey's own tooling runs from a tracked lockfile (the fixture-drift
// tool's calibration target, the journey-runner fixtures). Such an install fetches packages a lockfile names, so it is
// handed two protections here, in one place, and src/installed-lockfiles.test.ts fails on an install from a tracked
// lockfile that takes its environment from anywhere else:
//   - scripts off: `npm_config_ignore_scripts`, which npm reads as `--ignore-scripts`. For a package fetched as a
//     tarball no install script runs, and npm does not start a node-gyp build for one that ships a binding.gyp, whatever
//     the lockfile's own `hasInstallScript` flags say (44-S2-1). The setting does not reach every package (395-S1-2):
//     npm still runs `prepare` for a git, linked-folder or workspace package, and reads a git dependency's own settings
//     file. What keeps those out is an assertion in src/installed-lockfiles.test.ts: every package the lockfiles of
//     the installed directories resolve is a registry tarball over https with an integrity value, and none is a link, a
//     workspace member or a git source, and none carries `hasShrinkwrap` (395-S2-1: for such a package npm installs
//     what the shrinkwrap inside its tarball names, from any source). A fixture that needs a binary fetched does so
//     in a named step of its own.
//     The protection is for the install step only: what the installed packages do when a later step runs them is
//     outside it.
//   - a throwaway HOME: a new directory under the temporary folder, removed by `remove()`. npm's user settings file,
//     its cache and anything a package's code looks for under the home folder are read from there, so the operator's
//     package-manager and SSH settings are not in reach of it. Settings in the operator's own user file (a registry
//     mirror, a proxy) are therefore not used by these installs.
// No `--prefix` is set (44-S4-1): npm would then read `<prefix>/etc/npmrc`, a path inside the repository, as its global
// settings file. npm's own global settings file is left as it is.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

interface OwnInstallHome {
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
