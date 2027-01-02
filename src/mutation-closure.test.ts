import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { discoverTransitiveImplementationFiles } from "./scan/mechanical-phase-identity.js";

// GitLab#4409: the corpus cache key of mutation-detect-only digests this closure, and only the nightly heavy suite
// (corpus-scanner-cross-process.test.ts) saw a shared constant drag the quality scanner into it.
describe("the mutation scanner's implementation closure", () => {
  it("does not hold the quality scanner", () => {
    const root = process.cwd();
    const closure = discoverTransitiveImplementationFiles([join(root, "src", "cli", "mutation-scan.ts")])
      .map((path) => relative(root, path).split(sep).join("/"));

    expect(closure).toContain("src/mutation-scan.ts");
    expect(closure).toContain("src/mutation-workspace.ts");
    expect(closure).not.toContain("src/quality-scan.ts");
  });
});
