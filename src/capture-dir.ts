import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { removeOrReport } from "./bounded-removal.js";

const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
const owned = new Set<string>();
let installed = false;

const removeOwned = (): void => {
  for (const dir of owned) removeOrReport(dir, "a temporary capture folder");
  owned.clear();
};

// Installing a listener replaces Node's default action (die), so on a signal this removes the
// directories, drops its own listeners, and re-raises the signal: the process then ends with the
// default disposition and the conventional 128+n status, as if no handler had been there. If another
// listener is registered for the signal it stays in charge of ending the process.
function install(): void {
  if (installed) return;
  installed = true;
  process.once("exit", removeOwned);
  for (const signal of SIGNALS) {
    const handler = (): void => {
      removeOwned();
      for (const s of SIGNALS) process.removeListener(s, handler);
      process.kill(process.pid, signal);
    };
    process.on(signal, handler);
  }
}

/**
 * GitLab #1700: a per-process scratch directory removed when the process ends: on a normal or
 * `process.exit(n)` exit, and on SIGINT, SIGTERM or SIGHUP. Only SIGKILL (or a crash of the runtime)
 * can leave it behind. Retained runs do not use this: their capture directory is the evidence the
 * operator asked to keep.
 */
export function mkdtempRemovedOnExit(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  owned.add(dir);
  install();
  return dir;
}
