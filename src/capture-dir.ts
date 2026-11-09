import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * GitLab #1700: a per-process scratch directory that is removed when the process exits, whichever
 * way it exits (`process.exit(n)` included; the `exit` event runs for it). A killed process leaves
 * its directory behind, which no in-process handler can prevent. Retained runs do not use this: their
 * capture directory is the evidence the operator asked to keep.
 */
export function mkdtempRemovedOnExit(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  process.once("exit", () => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
