// Links a client can commit that a path check must judge as the operating system does (GitLab #3317, #3324), for the
// tests of every such check.
import { spawnSync } from "node:child_process";
import { mkdirSync, realpathSync, symlinkSync } from "node:fs";
import { join, relative } from "node:path";
import { runInNewContext } from "node:vm";

/**
 * Plants in `folder` the pair `hop -> <real>/y` and `<name> -> hop/../<name>`. The system resolves `<name>` to the real
 * folder `<real>/<name>`, made here; Node's own realpathSync collapses `hop/..` as text, arrives back at the same link
 * and never returns. Throws when it does return: a Node that resolves the pair would let every test of it pass unproven.
 */
export function plantLinkPair(folder: string, real: string, name = "k"): void {
  for (const dir of [folder, join(real, "y"), join(real, name)]) mkdirSync(dir, { recursive: true });
  symlinkSync(relative(folder, join(real, "y")), join(folder, "hop"));
  symlinkSync(`hop/../${name}`, join(folder, name));
  let returned = true;
  try {
    finishes(() => realpathSync(join(folder, name)), 50);
  } catch (error) {
    returned = (error as NodeJS.ErrnoException).code !== "ERR_SCRIPT_EXECUTION_TIMEOUT";
  }
  if (returned) throw new Error("Node's own realpathSync now returns from the link pair, so a test that plants it proves nothing");
}

/**
 * `run`'s result, or an ERR_SCRIPT_EXECUTION_TIMEOUT error when it is still running after `ms`. A synchronous loop holds the
 * test's thread, so Vitest's own timeout never fires; the engine's does.
 */
export function finishes<T>(run: () => T, ms = 5_000): T {
  return runInNewContext("run()", { run }, { timeout: ms }) as T;
}

/**
 * Runs `use` with a path, relative to `source`, that leads to `target` through a folder in `source` whose absolute path is
 * longer than macOS allows (1024 bytes): it opens and lists, and its real path does not resolve. Linux allows 4096.
 */
export function withOverlongPath(source: string, target: string, use: (path: string) => void): void {
  const deep = Array.from({ length: 5 }, () => "d".repeat(190)).join("/");
  try {
    const made = spawnSync("/bin/sh", ["-c", 'mkdir -p "$1" && ln -s "$2" "$1/out"', "sh", deep, target], { cwd: source });
    if (made.status !== 0) throw new Error("the over-long folder was not made");
    use(`${deep}/out`);
  } finally {
    // The deep folder's absolute path is too long for a plain recursive remove.
    spawnSync("/bin/rm", ["-rf", "d".repeat(190)], { cwd: source });
  }
}
