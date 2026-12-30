// GitLab #2510 (operator rulings 2026-12-04 and 2026-12-30: stop them) — a process the client's code leaves running after
// a run ends goes on using CPU, writing in the run folder and holding whatever network the run was given. A run started
// `detached` leads a process group of its own, and Harvey ends what is left of that group before it touches the run
// folder again (src/run-group-end.ts decides what may be signalled).
//
// Not ended: a process that moved to a session or process group of its own while the run lasted. When its parent has ended
// nothing in the process table ties it to the run. leftoverNote says so.
//
// Only runs Harvey starts asynchronously are owned here: M8's stub check and fix verification. A synchronous run gives
// Harvey its pid only once it has ended, so an interrupt of Harvey would leave a run in a group of its own unwatched.
import type { ChildProcess } from "node:child_process";
import { watchOwnedGroup } from "./owned-group-watch.js";
import { readProcessTable } from "./process-tree.js";
import { endRunGroup, type RunGroup, type RunGroupEnd, runGroupOf } from "./run-group-end.js";

/**
 * Owns the group of `child`, a `detached` spawn this process made in this same turn of its event loop (so the child is not
 * reaped yet). `end` ends what is left of it once the run is over. Until then src/owned-group-watch.ts ends the group if
 * Harvey itself is stopped, because a terminal's interrupt does not reach a group of its own; a group `end` could not
 * empty stays watched, so it is tried once more when Harvey exits.
 */
export function ownRunGroup(child: ChildProcess): { end: () => Promise<RunGroupEnd> } {
  // No process was started: there is nothing to end.
  if (child.pid === undefined) return { end: () => Promise.resolve({ state: "none" }) };
  let group: RunGroup | { refused: string };
  try {
    group = runGroupOf(child.pid, readProcessTable());
  } catch {
    group = { refused: "the process table was not read when the run started" };
  }
  const release = watchOwnedGroup(child);
  return {
    end: async () => {
      const ended: RunGroupEnd = "refused" in group ? { state: "not-stopped", reason: `Harvey refused to signal the run's process group: ${group.refused}` } : await endRunGroup(group);
      if (ended.state !== "not-stopped") release();
      return ended;
    },
  };
}

/**
 * The client-facing sentence, with no full stop, on the processes `what` (a noun phrase: "the stub check's test runs")
 * left running, from the end of each of its runs. Undefined when nothing was left.
 */
export function leftoverNote(what: string, ends: readonly RunGroupEnd[]): string | undefined {
  const ended = ends.reduce((sum, end) => sum + (end.state === "ended" ? end.processes : 0), 0);
  const reasons = [...new Set(ends.flatMap((end) => (end.state === "not-stopped" ? [end.reason] : [])))];
  if (ended === 0 && reasons.length === 0) return undefined;
  const parts = [
    ...(ended === 0 ? [] : [`Harvey ended ${ended} process${ended === 1 ? "" : "es"} ${what} left running`]),
    ...(reasons.length === 0 ? [] : [`processes ${what} left may still be running (${reasons.join("; ")})`]),
  ];
  return `${parts.join("; ")}. A process that moved to a process group of its own is not found or ended`;
}
