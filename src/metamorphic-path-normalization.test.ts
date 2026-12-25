// #1155 — metamorphic path controls for finding identity. The example test in audit-diff.test.ts
// proves five hand-picked spellings agree; this composes every pair of in-root spelling transforms
// and requires one identity, while escapes stay external and case-distinct files stay distinct under
// a case-sensitive policy.

import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { findingIdentity, normalizeLocation } from "./audit-diff.js";
import { loadSources } from "./detectors/load-sources.js";
import type { Finding } from "./findings.js";
import { discoverSourceFiles } from "./fs-walk-guard.js";
import { collectWorkspaceManifests } from "./workspaces.js";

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
  ["line-position", (p) => `${p}:12:3`],
  ["blob-anchor", (p) => `${p}#L4-L9`],
];

function repositoryPathCases(): { name: string; spelling: string }[] {
  const cases: { name: string; spelling: string }[] = [];
  for (const [a, fa] of RELATIVE_TRANSFORMS) {
    for (const [b, fb] of RELATIVE_TRANSFORMS) cases.push({ name: `${a}+${b}`, spelling: fb(fa(BASE)) });
    // An absolute spelling is only valid as the outermost path transform.
    if (!["line-position", "blob-anchor"].includes(a)) cases.push({ name: `${a}+absolute`, spelling: join(root, fa(BASE)) });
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
    expect(cases.length).toBe(RELATIVE_TRANSFORMS.length ** 2 + 5);
    const moved = cases.filter(({ spelling }) => findingIdentity(finding(spelling), options) !== reference).map(({ name, spelling }) => `${name}: ${spelling}`);
    expect(moved).toEqual([]);
  });

  it.each([true, false])("a spelling that leaves the root stays external, never an in-root identity (caseSensitive=%s)", (caseSensitive) => {
    const options = { root, caseSensitive };
    for (const escape of ["../x.ts", "src/../../x.ts", "./src/lib/../../../x.ts"]) {
      expect(normalizeLocation(escape, options), escape).toMatch(/^external:/);
    }
  });

  // GitLab #1471: under a POSIX root a backslash is a filename character (identity version 3), so the Windows-separator
  // spelling of an in-root path is another name, composed with any other transform. Version 2 read it as the same file.
  it.each([true, false])("a backslash spelling under a POSIX root is another name, composed with every transform (caseSensitive=%s)", (caseSensitive) => {
    const options = { root, caseSensitive };
    const reference = findingIdentity(finding(BASE), options);
    const windows = (p: string): string => p.replaceAll("/", "\\");
    const cases = RELATIVE_TRANSFORMS.flatMap(([name, transform]) => [
      { name: `windows-separator+${name}`, spelling: transform(windows(BASE)) },
      { name: `${name}+windows-separator`, spelling: windows(transform(BASE)) },
    ]);
    expect(cases.filter(({ spelling }) => findingIdentity(finding(spelling), options) === reference).map(({ name }) => name)).toEqual([]);
    expect(cases.filter(({ spelling }) => findingIdentity(finding(spelling), { ...options, identityVersion: 2 }) !== reference).map(({ name }) => name)).toEqual([]);
    expect(normalizeLocation(windows(BASE), options)).toBe(caseSensitive ? windows(BASE) : windows(BASE).toLowerCase());
    // `..` between backslashes climbs nothing: the whole spelling is one name inside the root.
    expect(normalizeLocation("src\\..\\..\\x.ts", options)).toBe("src\\..\\..\\x.ts");
    expect(normalizeLocation("src\\..\\..\\x.ts", { ...options, identityVersion: 2 })).toMatch(/^external:/);
  });

  it("a case-sensitive policy keeps case-distinct files distinct; a case-insensitive one folds them", () => {
    expect(normalizeLocation("SRC/lib/a.ts", { root, caseSensitive: true })).not.toBe(normalizeLocation(BASE, { root, caseSensitive: true }));
    expect(normalizeLocation("SRC/lib/a.ts", { root, caseSensitive: false })).toBe(normalizeLocation(BASE, { root, caseSensitive: false }));
  });
});

// GitLab #1404: the same relation one layer out. Windows drive and UNC roots, which the identity
// above saw only as one example, and the consumers that build populations from a root spelling.
describe("metamorphic Windows drive and UNC identity (#1404)", () => {
  const ROOTS = {
    drive: ["C:\\repo", "c:\\repo", "C:/repo", "C:\\repo\\", "C:\\repo\\.", "C:\\repo\\x\\.."],
    unc: ["\\\\server\\share\\repo", "//server/share/repo", "\\\\server\\share\\repo\\", "\\\\SERVER\\share\\repo"],
  };
  const IN_ROOT = {
    drive: ["C:\\repo\\src\\a.ts", "c:\\repo\\src\\a.ts", "C:/repo/src/a.ts", "C:\\repo\\\\src\\a.ts", "C:\\repo\\src\\.\\a.ts", "C:\\repo\\lib\\..\\src\\a.ts", "src\\a.ts", "src/a.ts", "./src/a.ts", ".\\src\\a.ts", "src\\nope\\..\\a.ts"],
    // The forward-slash UNC spelling under a backslash root resolved as POSIX and became external.
    unc: ["\\\\server\\share\\repo\\src\\a.ts", "//server/share/repo/src/a.ts", "\\\\server\\share\\repo\\lib\\..\\src\\a.ts", "src\\a.ts", "src/a.ts", "./src/a.ts"],
  };
  const ESCAPES = {
    drive: ["D:\\repo\\src\\a.ts", "C:\\repo\\..\\x.ts", "..\\x.ts", "C:\\other\\src\\a.ts", "src\\..\\..\\x.ts"],
    unc: ["\\\\server\\share\\other\\a.ts", "\\\\other\\share\\repo\\src\\a.ts", "C:\\repo\\src\\a.ts", "..\\x.ts"],
  };
  const cases = (["drive", "unc"] as const).flatMap((kind) => [true, false].flatMap((caseSensitive) => ROOTS[kind].map((root) => ({ kind, caseSensitive, root }))));

  it.each(cases)("$kind root $root (caseSensitive=$caseSensitive): one in-root identity, every escape external", ({ kind, caseSensitive, root }) => {
    const options = { root, caseSensitive };
    expect(new Set(IN_ROOT[kind].map((location) => normalizeLocation(location, options)))).toEqual(new Set(["src/a.ts"]));
    for (const escape of ESCAPES[kind]) expect(normalizeLocation(escape, options), escape).toMatch(/^external:/);
    const shouted = kind === "drive" ? "C:\\repo\\SRC\\a.ts" : "\\\\server\\share\\repo\\SRC\\a.ts";
    expect(normalizeLocation(shouted, options)).toBe(caseSensitive ? "SRC/a.ts" : "src/a.ts");
  });
});

describe("metamorphic consumer populations under equivalent root spellings (#1404)", () => {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-metamorphic-consumers-")));
  const repo = join(base, "repo");
  const put = (path: string, body: string): void => {
    mkdirSync(dirname(join(base, path)), { recursive: true });
    writeFileSync(join(base, path), body);
  };
  put("repo/package.json", JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
  put("repo/packages/a/package.json", JSON.stringify({ name: "a", dependencies: { left: "1.0.0" } }));
  put("repo/packages/b/package.json", JSON.stringify({ name: "b" }));
  put("repo/packages/a/src/a.ts", "export const a = 1;\n");
  put("repo/src/index.ts", "export const x = 1;\n");
  put("repo/src/lib/util.ts", "export const y = 2;\n");
  put("repo/tools/run.mjs", "export {};\n");
  // A sibling with its own manifest and sources: no root spelling may reach it.
  put("sibling/package.json", JSON.stringify({ name: "sibling" }));
  put("sibling/src/outside.ts", "export const outside = 1;\n");
  symlinkSync(repo, join(base, "repo-link"));
  afterAll(() => rmSync(base, { recursive: true, force: true }));

  const SPELLINGS: [string, string][] = [
    ["trailing separator", `${repo}/`],
    ["dot segment", `${repo}/.`],
    ["repeated separator", `${repo}//`],
    ["child then parent", `${repo}/src/..`],
    ["through the sibling", join(base, "sibling", "..", "repo")],
    ["symlinked root", join(base, "repo-link")],
  ];
  const observe = (root: string) => ({
    loadSources: loadSources(root).map((file) => [file.path, file.text]),
    discoverSourceFiles: discoverSourceFiles(root),
    workspaces: collectWorkspaceManifests(root),
  });
  const reference = observe(repo);

  it("observes the bound population, not an empty or widened one", () => {
    expect(reference.loadSources.map(([path]) => path)).toEqual(["package.json", "packages/a/package.json", "packages/a/src/a.ts", "packages/b/package.json", "src/index.ts", "src/lib/util.ts", "tools/run.mjs"]);
    expect(reference.discoverSourceFiles).toEqual(["src/index.ts", "src/lib/util.ts", "tools/run.mjs"]);
    expect(reference.workspaces.manifests.map((manifest) => manifest.label)).toEqual(["package.json", "packages/a/package.json", "packages/b/package.json"]);
    expect(JSON.stringify(reference)).not.toContain("outside");
  });

  it.each(SPELLINGS)("%s spelling yields the identical population from every consumer", (_name, spelling) => {
    expect(observe(spelling)).toEqual(reference);
  });

  // Case-distinct siblings can only exist on a case-sensitive filesystem (Linux CI); a
  // case-insensitive host has one file there, so the relation has no population to test.
  const caseProbe = join(base, "CaseProbe");
  writeFileSync(caseProbe, "");
  const caseSensitive = !existsSync(join(base, "caseprobe"));
  it.runIf(caseSensitive)("keeps case-distinct files distinct in every consumer", () => {
    put("repo/src/Case.ts", "export const upper = 1;\n");
    put("repo/src/case.ts", "export const lower = 1;\n");
    const paths = loadSources(repo).map((file) => file.path);
    expect(paths.filter((path) => /^src\/case\.ts$/i.test(path)).sort()).toEqual(["src/Case.ts", "src/case.ts"]);
    expect(discoverSourceFiles(repo).filter((path) => /^src\/case\.ts$/i.test(path)).sort()).toEqual(["src/Case.ts", "src/case.ts"]);
  });
});
