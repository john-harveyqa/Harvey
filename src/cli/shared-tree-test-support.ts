// GitLab #4277: a scan hands every detector the shared read-only tree (`MechanicalScanContext.withAstCache`), a bare call
// an ordinary one. A detector test file takes this in place of detectors/common.js, so `parse()` outside a named cache
// hands out the read-only tree too, and a comparison or a write that only works on an ordinary parse fails its row.
// A row that needs the ordinary tree names it: `withSourceParseCache({ parse: parseFresh }, run)`.
import { AsyncLocalStorage } from "node:async_hooks";
import type * as common from "../detectors/common.js";

export function onSharedTree(actual: unknown): typeof common {
  const real = actual as typeof common;
  const named = new AsyncLocalStorage<true>();
  return {
    ...real,
    parse: (path, text) => (named.getStore() ? real.parse(path, text) : real.readonlySourceFile(real.parseFresh(path, text))),
    withSourceParseCache: (cache, run) => named.run(true, () => real.withSourceParseCache(cache, run)),
  };
}
