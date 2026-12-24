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

/**
 * Plants `<folder>/<link>`, whose real path is `<outside>/<name>`, for a test of a containment check. The caller has
 * already made `<folder>/<name>` and `<outside>/<name>`. Throws when the native resolver and Node's own agree on the
 * fixture, since a test over it then proves nothing.
 */
export function plantSteppingLink(folder: string, outside: string, name: string, link = "out"): string {
  mkdirSync(join(outside, "y"), { recursive: true });
  symlinkSync(relative(folder, join(outside, "y")), join(folder, "hop"));
  const planted = join(folder, link);
  symlinkSync(`hop/../${name}`, planted);
  if (realpathSync.native(planted) !== realpathSync.native(join(outside, name)) || realpathSync(planted) !== realpathSync(join(folder, name))) {
    throw new Error("Node's two resolvers agree on this link, so a test that plants it proves nothing");
  }
  return planted;
}

/**
 * Makes, under `parent`, a chain of folders whose absolute path is longer than macOS allows (1024 bytes), and a folder
 * that lists while the path of the file in it is longer than that. Returns the removal: a plain recursive remove of
 * `parent` fails on them, so the caller runs it first.
 */
export function plantOverlongFolders(parent: string): () => void {
  const long = "d".repeat(190);
  const base = "p".repeat(100);
  const remove = (): void => {
    spawnSync("/bin/rm", ["-rf", long, base], { cwd: parent });
  };
  const script = 'mkdir -p "$1/$1/$1/$1/$1" && mkdir "$2" && cd "$2" && while [ "$(pwd -P | wc -c)" -lt 780 ]; do mkdir "$2" && cd "$2"; done && printf "export const c = 1;\\n" > "$3.ts"';
  const made = spawnSync("/bin/sh", ["-c", script, "sh", long, base, "q".repeat(240)], { cwd: parent });
  if (made.status === 0) return remove;
  remove();
  throw new Error("the over-long folders were not made");
}
