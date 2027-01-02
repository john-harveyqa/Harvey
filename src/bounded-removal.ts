// GitLab #4339: a recursive removal does not return while a process goes on writing into the folder (MEASURED 2027-01-02
// on Node 24.19.0: `rmSync` came back only when the writer stopped), and nothing in this process can stop it. A folder a
// client's code may still write in is therefore removed by a child process, which has a deadline.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { toolDeadlineMs } from "./child-deadline.js";

const REMOVAL_SECONDS = 5 * 60;
// The committed child is named as written and found from Harvey's own root, as src/client-run-sync.ts names its runner.
const HARVEY = fileURLToPath(new URL("../", import.meta.url));

export const removalDeadlineMs = (): number => toolDeadlineMs(REMOVAL_SECONDS);

/**
 * Removes `folder`, and says why it is still there: the error code, ETIMEDOUT at the deadline, or "made again" when a
 * writer recreated it. Never throws. `rmSync` removes a link and does not follow it.
 */
export function removalFailure(folder: string, timeoutMs: number): string | undefined {
  if (!existsSync(folder)) return undefined;
  const removing = spawnSync(process.execPath, ["src/bounded-removal-child.mjs", folder], { cwd: HARVEY, env: {}, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: timeoutMs, killSignal: "SIGKILL" });
  if (removing.error !== undefined) return (removing.error as NodeJS.ErrnoException).code ?? "error";
  if (removing.status !== 0) return removing.stdout || "error";
  return existsSync(folder) ? "made again" : undefined;
}
