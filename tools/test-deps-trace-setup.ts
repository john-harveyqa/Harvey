// Vitest setup file for the light-suite dependency trace (GitLab #1603). Loaded only by
// tools/test-deps.vitest.config.ts, which src/cli/test-deps.ts runs; the ordinary suite never sees it.
//
// Attribution: vitest runs one file at a time per worker and names it on the worker state, so every
// patched call is charged to that file. Imports: vite-node evaluates inlined modules through its own
// cache rather than the public fs surface, so after the file's tests the cache is read back as the
// file's import graph (externalized modules are node_modules, which the tracer drops anyway).
import { relative } from "node:path";
import { afterAll } from "vitest";
import { installTestDepsTrace, recordMissingModule, recordModule, traceInheritedEnv } from "./test-deps-trace.mjs";

type ResolveId = (id: string, importer?: string, ...rest: unknown[]) => Promise<{ id: string } | null>;
interface WorkerState { rpc?: { resolveId: ResolveId }; filepath?: string; moduleCache?: Map<string, unknown>; ctx?: { files?: string[] } }

const root = process.env.HARVEY_TEST_DEPS_ROOT;
const out = process.env.HARVEY_TEST_DEPS_OUT;
if (!root || !out) throw new Error("test-deps trace setup needs HARVEY_TEST_DEPS_ROOT and HARVEY_TEST_DEPS_OUT (run it through src/cli/test-deps.ts)");

const worker = (): WorkerState | undefined => (globalThis as { __vitest_worker__?: WorkerState }).__vitest_worker__;

const currentTest = (): string | null => {
  const file = worker()?.filepath ?? worker()?.ctx?.files?.[0];
  return file ? relative(root, file) : null;
};

installTestDepsTrace({ root, out, test: currentTest });
const testFile = currentTest();
if (testFile) traceInheritedEnv({ root, out, test: testFile });

// GitLab #3248: an import that resolves to nothing leaves no entry in vite-node's cache; vitest's main process looks for
// the file and answers null here. `rpc` is itself a proxy that ignores assignment, so it is wrapped, once per test file.
const state = worker();
if (state?.rpc) {
  state.rpc = new Proxy(state.rpc, {
    get(rpc, name) {
      if (name !== "resolveId") return Reflect.get(rpc, name) as unknown;
      const resolveId: ResolveId = async (id, importer, ...rest) => {
        const found = await rpc.resolveId(id, importer, ...rest);
        if (!found) recordMissingModule(id, importer);
        return found;
      };
      return resolveId;
    },
  });
}

afterAll(() => {
  const cache = worker()?.moduleCache;
  if (!cache) return;
  for (const id of cache.keys()) recordModule(id);
});
