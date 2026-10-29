// Vitest setup file for the light-suite dependency trace (GitLab #1603). Loaded only by
// tools/test-deps.vitest.config.ts, which src/cli/test-deps.ts runs; the ordinary suite never sees it.
//
// Attribution: vitest runs one file at a time per worker and names it on the worker state, so every
// patched call is charged to that file. Imports: vite-node evaluates inlined modules through its own
// cache rather than the public fs surface, so after the file's tests the cache is read back as the
// file's import graph (externalized modules are node_modules, which the tracer drops anyway).
import { relative } from "node:path";
import { afterAll } from "vitest";
import { installTestDepsTrace, recordModule } from "./test-deps-trace.mjs";

interface WorkerState { filepath?: string; moduleCache?: Map<string, unknown>; ctx?: { files?: string[] } }

const root = process.env.HARVEY_TEST_DEPS_ROOT;
const out = process.env.HARVEY_TEST_DEPS_OUT;
if (!root || !out) throw new Error("test-deps trace setup needs HARVEY_TEST_DEPS_ROOT and HARVEY_TEST_DEPS_OUT (run it through src/cli/test-deps.ts)");

const worker = (): WorkerState | undefined => (globalThis as { __vitest_worker__?: WorkerState }).__vitest_worker__;

const currentTest = (): string | null => {
  const file = worker()?.filepath ?? worker()?.ctx?.files?.[0];
  return file ? relative(root, file) : null;
};

installTestDepsTrace({ root, out, test: currentTest });

afterAll(() => {
  const cache = worker()?.moduleCache;
  if (!cache) return;
  for (const id of cache.keys()) recordModule(id);
});
