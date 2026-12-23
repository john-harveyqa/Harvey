// GitLab#3367: a pnpm-lock.yaml can hold two YAML documents, and a reader that parses the text on its own takes pnpm's
// packages for the project's or fails. This finds the first-party files that parse YAML and name the lockfile, and
// holds each to pnpmLockfileDocuments (src/sbom.ts) or to a reviewed reason.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const REVIEWED: Record<string, string> = {
  "client-install.ts": "parses pnpm-workspace.yaml; the lockfile is only looked for by name",
  "fix/verify-harness.ts": "parses CI workflow files; the lockfile is only looked for by name",
  "corpus-dependency-preparation.ts": "its three lockfile reads catch yaml's refusal of a second document and answer that the install is not reproducible",
  "review-scope.ts": "parses every document and rates a file that is not exactly one as not read",
};

const root = import.meta.dirname;
const readers = readRecursiveSafe(root).filter((path) => /\.(?:ts|mts|mjs)$/.test(path) && !/\.test\.ts$/.test(path)).filter((path) => {
  const text = readFileSync(join(root, path), "utf8");
  return /from "yaml"/.test(text) && /pnpm-lock/.test(text);
});

describe("first-party readers of a pnpm lockfile (GitLab#3367)", () => {
  it("each go through pnpmLockfileDocuments or carry a reviewed reason", () => {
    expect(readers).toContain("scan/importer-declarations.ts");
    const direct = readers.filter((path) => !readFileSync(join(root, path), "utf8").includes("pnpmLockfileDocuments("));
    expect(direct.sort()).toEqual(Object.keys(REVIEWED).sort());
  });
});
