import { URL } from "node:url";
import { tsImport } from "tsx/esm/api";

// Load a src/ TypeScript module from the renderer through the host's own loader when it has one
// (`--import tsx`, vitest), so that graph is evaluated once and shared with the caller.
//
// tsImport() registers a SEPARATE namespaced loader on every call, which transpiles and evaluates the
// whole imported graph again. MEASURED 2026-10-21 (GitLab #1408) under `--import tsx` with a fresh tsx
// cache: importing sections.mjs (seven tsImport calls) cost 2.2 s CPU and render.mjs 3.8 s, and every
// run-audit child pays that because src/audit-replay-delivery.ts imports the renderer.
//
// Under plain `node report-template/render.mjs` Node has either no TypeScript loader or only its
// strip-only one, which refuses src/'s parameter properties and `.js` specifiers. Each of those
// refusals carries one of the loader codes below, and that path keeps tsImport. They are raised while
// the graph is parsed and linked, before any module body runs, so the failed attempt leaves nothing to
// undo. Any other error belongs to the module itself and propagates.
const NO_HOST_TS_LOADER = new Set([
  "ERR_MODULE_NOT_FOUND",
  "ERR_UNKNOWN_FILE_EXTENSION",
  "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX",
  "ERR_INVALID_TYPESCRIPT_SYNTAX",
  "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING",
]);

export async function loadTs(specifier, parentURL) {
  try {
    return await import(new URL(specifier, parentURL).href);
  } catch (error) {
    if (!NO_HOST_TS_LOADER.has(error?.code)) throw error;
    return tsImport(specifier, parentURL);
  }
}
