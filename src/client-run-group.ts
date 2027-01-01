// GitLab #2510 (operator rulings 2026-12-04 and 2026-12-30: stop them) — a process the client's code leaves running after
// a run ends goes on using CPU, writing in the run folder and holding whatever network the run was given. A run started
// `detached` leads a process group of its own, and Harvey ends what is left of that group before it touches the run
// folder again (src/run-group-end.ts decides what may be signalled).
//
// Not ended: a process that moved to a session or process group of its own while the run lasted. When its parent has ended
// nothing in the process table ties it to the run. leftoverNote says so.
//
// Owned here: M8's stub check, fix verification, and the runs src/client-run-sync.ts makes (the install into a run copy,
// M8's Stryker, line coverage, native vitest comparison and workspace commands, the build and command-line steps of
// src/client-app-run.ts, the next-auth session mint, and (GitLab #4258) M8's in-place install and each TruffleHog run).
// GitLab #4049 carries the sandboxed runs that are not.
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

/** What one run left behind: `run` names the run, as a noun phrase, in Harvey's own words. */
export interface Leftover {
  run: string;
  end: Exclude<RunGroupEnd, { state: "none" }>;
}

/**
 * The client-facing sentence, with no full stop, on the processes `what` (a noun phrase: "the stub check's test runs")
 * left running, from the end of each of its runs. Undefined when nothing was left.
 */
export function leftoverNote(what: string, ends: readonly RunGroupEnd[]): string | undefined {
  return leftoversNote(ends.flatMap((end) => (end.state === "none" ? [] : [{ run: what, end }])));
}

/** The same sentence over several runs, each named. */
export function leftoversNote(left: readonly Leftover[]): string | undefined {
  if (left.length === 0) return undefined;
  const parts = [...new Set(left.map(({ run }) => run))].flatMap((run) => {
    const ends = left.filter((one) => one.run === run).map(({ end }) => end);
    const ended = ends.reduce((sum, end) => sum + (end.state === "ended" ? end.processes : 0), 0);
    const reasons = [...new Set(ends.flatMap((end) => (end.state === "not-stopped" ? [end.reason] : [])))];
    return [
      ...(ended === 0 ? [] : [`Harvey ended ${ended} process${ended === 1 ? "" : "es"} ${run} left running`]),
      ...(reasons.length === 0 ? [] : [`processes ${run} left may still be running (${reasons.join("; ")})`]),
    ];
  });
  return `${parts.join("; ")}. A process that moved to a process group of its own is not found or ended`;
}
