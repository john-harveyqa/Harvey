// GitLab #1564 — a bound on every synchronous child a light-suite test starts without one.
//
// `spawnSync`, `execFileSync` and `execSync` block their worker's event loop until the child exits, so
// vitest's own 30 s test timeout cannot fire while one is stuck: the worker sits in the call at 0% CPU
// and the run never finishes. MEASURED 2026-10-26: a full `pnpm verify:changed` sat for 28 minutes with
// every vitest worker at 0% CPU. The one worker that was not idle was `node (vitest 9)`, parked in
// src/cli/corpus-drift.test.ts's `spawnSync(process.execPath, ["--import", "tsx", ...])` (no `timeout`)
// on a `node --import tsx` child that was itself at 0% CPU for 23 minutes, with a defunct child of its
// own that it never reaped (~/.cache/claude-raw-logs/Harvey/2026-10-26-1560-hung-vitest-ps.txt). 350 of
// the 372 sync spawns in light-suite test files name no `timeout` (MEASURED 2026-10-31 by reading each
// call's argument text), so this is a class, not one call site.
//
// A call that names its own `timeout` keeps it (`timeout: 0` still means none). One that names none gets
// this default, and a child that outlives it fails the test with an ETIMEDOUT error that says whose bound
// it was, instead of wedging the worker. It is a wall deadline because a blocked loop can observe nothing
// else; it is set at ~10x the slowest sync child measured in the suite, so a starved child is not cut
// off, only a stuck one. HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS overrides it (read at call time).
//
// Scope: the patch is on `node:child_process` itself, so it also bounds production modules that a light test
// imports and runs in-process, not just the test files' own calls. It applies to guard-mutation shards too,
// because vitest.guards.config.ts merges this config's setupFiles.
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";

const DEFAULT_MS = 120_000;
const marker = "[this call named no timeout: Harvey light-suite default sync-child bound, GitLab #1564 (vitest.sync-child-bound.ts)]";

function boundMs(): number {
  const raw = Number(process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_MS;
}

function withDefaultTimeout(args: unknown[]): { args: unknown[]; injected: boolean } {
  const last = args[args.length - 1];
  if (last !== null && typeof last === "object" && !Array.isArray(last)) {
    return (last as { timeout?: unknown }).timeout === undefined ? { args: [...args.slice(0, -1), { ...last, timeout: boundMs() }], injected: true } : { args, injected: false };
  }
  return { args: [...args, { timeout: boundMs() }], injected: true };
}

function annotate(error: unknown): void {
  const e = error as { code?: unknown; message?: unknown } | null | undefined;
  if (e?.code === "ETIMEDOUT" && typeof e.message === "string" && !e.message.includes(marker)) (e as { message: string }).message = `${e.message} ${marker}`;
}

for (const name of ["spawnSync", "execFileSync", "execSync"] as const) {
  const original = childProcess[name] as ((...args: unknown[]) => unknown) & { harveyBounded?: true };
  if (original.harveyBounded) continue;
  const bounded = function bounded(this: unknown, ...args: unknown[]): unknown {
    const call = withDefaultTimeout(args);
    try {
      const result = original.apply(this, call.args);
      if (call.injected && name === "spawnSync") annotate((result as { error?: unknown }).error);
      return result;
    } catch (error) { if (call.injected) annotate(error); throw error; }
  };
  Object.defineProperty(childProcess, name, { configurable: true, writable: true, enumerable: true, value: Object.assign(bounded, { harveyBounded: true as const }) });
}
// ES `import { spawnSync } from "node:child_process"` binds to the builtin's export snapshot, not to the
// property written above, until the snapshot is refreshed.
syncBuiltinESMExports();
