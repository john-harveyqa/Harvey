// GitLab #4339: a recursive removal does not return while a process goes on writing into the folder (MEASURED 2027-01-02
// on Node 24.19.0: `rmSync` came back only when the writer stopped), and nothing in this process can stop it. A folder a
// client's code may still write in is therefore removed by a child process, which has a deadline.
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { toolDeadlineMs } from "./child-deadline.js";

const REMOVAL_SECONDS = 5 * 60;
// A process group of its own: an interrupt of Harvey's group must not end the removal that the interrupt is cleaned up with.
const OWN_GROUP = { detached: true };
// The committed child is named as written and found from Harvey's own root, as src/client-run-sync.ts names its runner.
const HARVEY = fileURLToPath(new URL("../", import.meta.url));

// existsSync follows a link, and a link that leads nowhere is still to be removed and still counts as left when it stays.
function present(path: string): boolean {
  if (existsSync(path)) return true;
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
}

export const removalDeadlineMs = (): number => toolDeadlineMs(REMOVAL_SECONDS);

/**
 * Removes `folder`, and says why it is still there: the error code, ETIMEDOUT at the deadline, or "made again" when a
 * writer recreated it. Never throws. `rmSync` removes a link and does not follow it.
 */
export function removalFailure(folder: string, timeoutMs: number): string | undefined {
  // Absolute here: the child runs in Harvey's root, and `folder` may be relative to another working directory.
  const path = resolve(folder);
  if (!present(path)) return undefined;
  const removing = spawnSync(process.execPath, ["src/bounded-removal-child.mjs", path, String(timeoutMs)], { cwd: HARVEY, env: {}, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: timeoutMs, killSignal: "SIGKILL", ...OWN_GROUP });
  if (removing.error !== undefined) return (removing.error as NodeJS.ErrnoException).code ?? "error";
  if (removing.status !== 0) return removing.stdout || "error";
  return present(path) ? "made again" : undefined;
}

/** removalFailure for a caller whose own catch reports the folder: throws with the reason as the error's `code`. */
export function removeWithin(folder: string): void {
  const why = removalFailure(folder, removalDeadlineMs());
  if (why !== undefined) throw Object.assign(new Error(`${folder} was not removed (${why})`), { code: why });
}

/**
 * removalFailure for a `finally` or an exit listener, where a throw would cost the run its result: one line on stderr
 * names a folder left behind, and `what` it held. True when it is gone.
 */
export function removeOrReport(folder: string, what: string): boolean {
  const why = removalFailure(folder, removalDeadlineMs());
  if (why === undefined) return true;
  console.error(`⚠ ${what} was not removed (${why}): ${folder}; a process may still be writing there, so delete it once none is`);
  return false;
}
