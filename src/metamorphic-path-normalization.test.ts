// #1155 — metamorphic path controls for finding identity. The example test in audit-diff.test.ts
// proves five hand-picked spellings agree; this composes every pair of in-root spelling transforms
// and requires one identity, while escapes stay external and case-distinct files stay distinct under
// a case-sensitive policy.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { findingIdentity, normalizeLocation } from "./audit-diff.js";
import type { Finding } from "./findings.js";

const root = mkdtempSync(join(tmpdir(), "harvey-metamorphic-path-"));
mkdirSync(join(root, "src", "lib"), { recursive: true });
writeFileSync(join(root, "src", "lib", "a.ts"), "export {}\n");
afterAll(() => rmSync(root, { recursive: true, force: true }));

const BASE = "src/lib/a.ts";

/** Relative-spelling transforms; each keeps the path inside the root and names the same file. */
const RELATIVE_TRANSFORMS: [string, (p: string) => string][] = [
  ["dot-prefix", (p) => `./${p}`],
  ["repeated-separator", (p) => p.replace("/", "//")],
  ["dot-segment", (p) => p.replace("/", "/./")],
  ["existing-parent-segment", (p) => p.replace("src/", "src/lib/../")],
  ["missing-parent-segment", (p) => p.replace("src/", "src/nope/../")],
  ["windows-separator", (p) => p.replaceAll("/", "\\")],
  ["line-position", (p) => `${p}:12:3`],
  ["blob-anchor", (p) => `${p}#L4-L9`],
];

function repositoryPathCases(): { name: string; spelling: string }[] {
  const cases: { name: string; spelling: string }[] = [];
  for (const [a, fa] of RELATIVE_TRANSFORMS) {
    for (const [b, fb] of RELATIVE_TRANSFORMS) cases.push({ name: `${a}+${b}`, spelling: fb(fa(BASE)) });
    // An absolute spelling is only valid as the outermost path transform.
    if (!["line-position", "blob-anchor"].includes(a)) cases.push({ name: `${a}+absolute`, spelling: join(root, fa(BASE).replaceAll("\\", "/")) });
  }
  return cases;
}

const finding = (location: string): Finding => ({
  id: "F", title: "t", severity: "Medium", confidence: "Confirmed", category: "c", taxonomy: "M9 — x",
  location, status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
});

describe("metamorphic path normalization (#1155)", () => {
  it.each([true, false])("every composed in-root spelling has one identity (caseSensitive=%s)", (caseSensitive) => {
    const options = { root, caseSensitive };
    const reference = findingIdentity(finding(BASE), options);
    expect(normalizeLocation(BASE, options)).toBe(BASE);
    const cases = repositoryPathCases();
    expect(cases.length).toBe(RELATIVE_TRANSFORMS.length ** 2 + 6);
    const moved = cases.filter(({ spelling }) => findingIdentity(finding(spelling), options) !== reference).map(({ name, spelling }) => `${name}: ${spelling}`);
    expect(moved).toEqual([]);
  });

  it.each([true, false])("a spelling that leaves the root stays external, never an in-root identity (caseSensitive=%s)", (caseSensitive) => {
    const options = { root, caseSensitive };
    for (const escape of ["../x.ts", "src/../../x.ts", "src\\..\\..\\x.ts", "./src/lib/../../../x.ts"]) {
      expect(normalizeLocation(escape, options), escape).toMatch(/^external:/);
    }
  });

  it("a case-sensitive policy keeps case-distinct files distinct; a case-insensitive one folds them", () => {
    expect(normalizeLocation("SRC/lib/a.ts", { root, caseSensitive: true })).not.toBe(normalizeLocation(BASE, { root, caseSensitive: true }));
    expect(normalizeLocation("SRC/lib/a.ts", { root, caseSensitive: false })).toBe(normalizeLocation(BASE, { root, caseSensitive: false }));
  });
});
