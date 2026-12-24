// GitLab #3419: a CLI entry run in a spawned child is invisible to the coverage ratchet, so its wiring (flags, exit codes,
// which function it hands them to) is tested by importing the entry in-process, with process.exit stood in for so the
// worker survives it.
import "./sync-stdio.js";
import { vi } from "vitest";

class Exit extends Error {
  constructor(readonly code: number) { super(`the entry exited ${code}`); }
}

interface EntryRun { code: number; out: string; err: string }

/**
 * Runs one entry with `args`. `load` is `() => import("<the entry>")`, written at the call site so it resolves from there.
 * An entry whose work outlives its import (an async main) passes `settled`; process.exit then records instead of
 * throwing, and the run ends at the first exit or once `settled` returns true.
 */
export async function runEntry(load: () => Promise<unknown>, args: string[], settled?: () => boolean): Promise<EntryRun> {
  const out: string[] = [];
  const err: string[] = [];
  let exit: number | undefined;
  const spies = [
    vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { out.push(parts.join(" ")); }),
    vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => { err.push(parts.join(" ")); }),
  ];
  // Assigned rather than spied on: handing `process` itself to a function is a shape the spawn-policy guard refuses.
  const realExit = process.exit;
  process.exit = ((code?: number) => {
    exit ??= code ?? 0;
    if (!settled) throw new Exit(exit);
  }) as never;
  const argv = process.argv;
  const exitCode = process.exitCode;
  // argv[1] stays the real start path: an imported module may resolve it to ask whether it was run as the program.
  process.argv = [...argv.slice(0, 2), ...args];
  process.exitCode = undefined;
  vi.resetModules();
  let code = 0;
  try {
    await load();
    if (settled) await vi.waitFor(() => { if (exit === undefined && !settled()) throw new Error("the entry has not finished"); }, { timeout: 25_000, interval: 20 });
  } catch (error) {
    if (!(error instanceof Exit)) throw error;
  } finally {
    code = exit ?? Number(process.exitCode ?? 0);
    process.exit = realExit;
    process.argv = argv;
    process.exitCode = exitCode;
    for (const spy of spies) spy.mockRestore();
  }
  return { code, out: out.join("\n"), err: err.join("\n") };
}
