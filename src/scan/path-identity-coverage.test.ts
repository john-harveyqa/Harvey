// GitLab #1373: files admission declines under the target-path identity contract are named, not
// dropped. The end-to-end scan path is exercised in mechanical-semgrep-registry.test.ts.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { loadSources } from "../detectors/load-sources.js";
import { detectM5TypeEscapeFindings } from "../detectors/m5-type-escape.js";
import { checkUnadmittedTargetPaths, checkUnreadablePaths } from "./path-identity-coverage.js";
import { targetPathIdentityProblem } from "./target-path-identity.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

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

  // GitLab #1471: the row used to say "No in-process M1-M10 detector read these files" while the static code-health
  // checks, which list the target's files themselves, reported findings in one of them in the same deliverable.
  it("claims only the mechanical scan's admission, and a static check does report in a file it names", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-path-identity-wording-"));
    try {
      const declined = "src/bad\u0001name.ts";
      mkdirSync(join(root, "src"));
      writeFileSync(join(root, declined), "export function read(value: unknown) { return (value as any).field; }\n");
      expect(targetPathIdentityProblem(declined)).toBe("contains a control character");
      const [row] = checkUnadmittedTargetPaths([declined]);
      const located = detectM5TypeEscapeFindings(loadSources(root)).map((finding) => finding.location);
      expect(located.some((location) => location.startsWith(`${declined}:`))).toBe(true);

      expect(row!.impact).toBe("These files were not admitted to the mechanical scan's path inventory: no detector of that scan read them and none of its examined-unit counts includes them, so the absence of a mechanical-scan finding in them is not assessed, not clean. Checks that list the target's files themselves may still have read them and may report findings in them: the static code-health checks, and the external binaries that walk the scan directory (Gitleaks, Semgrep). Every other file in the target was scanned by the mechanical scan and its findings are delivered.");
      for (const text of [row!.title, row!.evidence, row!.impact, row!.fix]) expect(text).not.toMatch(/No (?:in-process )?(?:M1-M10 )?(?:detector|module|check) read/i);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("bounds the listing and counts the remainder", () => {
    const paths = Array.from({ length: 13 }, (_, index) => `src/f${String(index).padStart(2, "0")}\t.ts`);
    const [row] = checkUnadmittedTargetPaths(paths);
    expect(row!.evidence).toContain("src/f09%09.ts");
    expect(row!.evidence).not.toContain("src/f10%09.ts");
    expect(row!.evidence).toContain("; and 3 more.");
  });
});

// GitLab#4165: the entry that counts names too long to list is Harvey's words, and read percent-encoded and as a path.
describe("checkUnreadablePaths with counted names", () => {
  const words = "(127000 more names too long to open, not listed)";
  const counted = [{ path: words, reason: "links give folders names too long to open" }];

  it("prints the counted entry as words with its reason, and does not count it as a path", () => {
    const [row] = checkUnreadablePaths([words, "src/a b.ts", "src/locked/"], undefined, undefined, counted);
    expect(row!.title).toBe("2 files or directories the audit could not read, and more names counted that are not listed not assessed");
    expect(row!.evidence).toContain(`Also not read: ${words}: links give folders names too long to open.`);
    expect(row!.evidence).toContain("src/a%20b.ts");
    expect(row!.evidence).not.toContain("127000%20");
  });

  it("encodes a real file whose name reads like the count", () => {
    const [row] = checkUnreadablePaths([words]);
    expect(row!.title).toBe("1 file the audit could not read not assessed");
    expect(row!.evidence).toContain("(127000%20more%20names");
  });

  // 557-R1-2: the inventory can stop looking before it lists one name, and the counted entry then stands alone.
  it("names no path where the counted entry is the only one", () => {
    const [row] = checkUnreadablePaths([words], undefined, undefined, counted);
    expect(row!.title).toBe("Names too long to open, none of them listed, not assessed");
    expect(row!.evidence).toBe(`Harvey scans a scratch copy of the target. Names in this target are longer than the system allows, and none of them is listed here. Also not read: ${words}: links give folders names too long to open.`);
  });
});
