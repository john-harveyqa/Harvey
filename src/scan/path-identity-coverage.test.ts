// GitLab #1373: files admission declines under the target-path identity contract are named, not
// dropped. The end-to-end scan path is exercised in mechanical-semgrep-registry.test.ts.
import { describe, expect, it } from "vitest";
import { checkUnadmittedTargetPaths } from "./path-identity-coverage.js";

describe("checkUnadmittedTargetPaths (#1373)", () => {
  it("emits nothing when every present file was admitted", () => {
    expect(checkUnadmittedTargetPaths([])).toEqual([]);
  });

  it("names each declined file percent-encoded with its contract reason", () => {
    const [row, ...rest] = checkUnadmittedTargetPaths(["src/bad\nname.ts", "C:notes.ts"]);
    expect(rest).toEqual([]);
    expect(row).toMatchObject({ id: "M1-PATH-00", severity: "Info", category: "Coverage", location: "(repo-wide)", mechanical: true });
    expect(row!.title).toBe("2 files with a path outside the target-relative identity contract not assessed");
    expect(row!.evidence).toContain("C%3Anotes.ts (starts with a drive-letter prefix); src/bad%0Aname.ts (contains a control character)");
    expect(row!.impact).toContain("not assessed, not clean");
  });

  it("bounds the listing and counts the remainder", () => {
    const paths = Array.from({ length: 13 }, (_, index) => `src/f${String(index).padStart(2, "0")}\t.ts`);
    const [row] = checkUnadmittedTargetPaths(paths);
    expect(row!.evidence).toContain("src/f09%09.ts");
    expect(row!.evidence).not.toContain("src/f10%09.ts");
    expect(row!.evidence).toContain("; and 3 more.");
  });
});
