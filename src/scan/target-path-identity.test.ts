// GitLab #1373: the target-path identity contract admits literal POSIX filename bytes (a backslash
// included) and keeps refusing every unsafe relative identity, at both of its enforcement seams.
import { describe, expect, it } from "vitest";
import { createMechanicalProducerRecord } from "./mechanical-phase-cache.js";
import { encodedTargetPath, targetPathIdentityProblem } from "./target-path-identity.js";

const refused: readonly [string, string][] = [
  ["", "is empty"],
  ["/abs/src/a.ts", "is absolute"],
  ["C:/checkout/a.ts", "starts with a drive-letter prefix"],
  ["C:\\checkout\\a.ts", "starts with a drive-letter prefix"],
  // Kept refused as before #1373: a root-level `a:b.ts` has the same shape as a drive path. Disclosed.
  ["a:b.ts", "starts with a drive-letter prefix"],
  ["../outside.ts", "has a self or traversal segment"],
  ["src/../outside.ts", "has a self or traversal segment"],
  ["src/./a.ts", "has a self or traversal segment"],
  ["src//a.ts", "has an empty segment"],
  ["src/a.ts/", "has an empty segment"],
  ["src/bad\nname.ts", "contains a control character"],
  ["src/bad\u007fname.ts", "contains a control character"],
];
const admitted = ["src/a\\b.ts", "\\leading.ts", "src/trailing\\", "src/a b#?%.ts", "src/C:/x.ts"];

function record(kind: string, identity: string) {
  return () => createMechanicalProducerRecord({
    detector: "fixture", phase: "structural-ast", order: 1, module: "M1",
    examinedUnitIdentities: [{ producer: "fixture", kind, identity }], findings: 0, durationMs: 0, status: "ran",
  });
}

describe("target-path identity contract (#1373)", () => {
  it.each(refused)("refuses %j because it %s", (path, problem) => {
    expect(targetPathIdentityProblem(path)).toBe(problem);
    expect(record("target-path", path)).toThrow(/not a canonical target-relative path|empty or contains control characters/);
  });

  it.each(admitted)("admits the literal POSIX name %j as one identity", (path) => {
    expect(targetPathIdentityProblem(path)).toBeUndefined();
    expect(record("target-path", path)).not.toThrow();
  });

  it("keeps refusing checkout-local paths in non-path identities while admitting a literal backslash location", () => {
    for (const identity of ["M1@C:\\Users\\me\\src\\a.ts:1#1", "M1@C:/Users/me/a.ts:1#1", "M1@\\\\server\\share\\a.ts#1", "cwd=/Users/me/checkout", "path:/private/tmp/x"]) {
      expect(record("finding", identity), identity).toThrow(/checkout-local path/);
    }
    expect(record("finding", "M5-TYPE-ESCAPE@src/literal\\name.ts:1#1")).not.toThrow();
  });

  it("spells a refused path printably without merging separators into names", () => {
    expect(encodedTargetPath("src/bad\nname.ts")).toBe("src/bad%0Aname.ts");
    expect(encodedTargetPath("src/a\\b%.ts")).toBe("src/a%5Cb%25.ts");
    expect(encodedTargetPath("src/a/b.ts")).toBe("src/a/b.ts");
  });
});
