import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv } from "ajv";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSbom, collectDependencies, licenseCandidateIdentity, licenseScope, parsePackageLock, parsePnpmLock, parseYarnLock } from "./sbom.js";
import { checkLicenseCompliance, supplyChainScopeFinding } from "./scan/supply-chain.js";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";

const schemaRoot = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "schemas");
const schemaDocument = (path: string): object => JSON.parse(readFileSync(join(schemaRoot, path), "utf8")) as object;
const cycloneDxAjv = new Ajv({ allErrors: true, strict: false, unicodeRegExp: false, validateFormats: false });
cycloneDxAjv.addSchema(schemaDocument("cyclonedx-1.5/spdx.schema.json"));
cycloneDxAjv.addSchema(schemaDocument("cyclonedx-1.5/jsf-0.82.schema.json"));
const cycloneDx15 = cycloneDxAjv.compile(schemaDocument("cyclonedx-1.5/bom-1.5.schema.json"));
const validateCycloneDx15 = (value: unknown): { valid: boolean; errors: unknown[] } => {
  const valid = cycloneDx15(value);
  return { valid, errors: valid ? [] : [...(cycloneDx15.errors ?? [])] };
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the BOM is emitted as plain JSON; tests read it as a consumer would.
const bomOf = (dir: string): any => buildSbom(dir, { targetName: "t", timestamp: "2026-07-23T00:00:00.000Z" }).bom;
const inventory = ({ components, unmatched }: ReturnType<typeof parsePackageLock>) => ({ components, unmatched });
const unresolvedAlias = (name: string, targetName: string, range: string, ownerPath = "package.json") => ({
  name, direct: true, unresolvedAlias: { declared: `npm:${targetName}@${range}`, targetName, range, ...(ownerPath ? { ownerPath } : {}) },
});

describe("lockfile parsing", () => {
  it("reads resolved versions, the dev flag, and (#1079) the license and integrity hash from package-lock v2/v3", () => {
    const text = JSON.stringify({
      packages: {
        "": { version: "1.0.0" }, // the root project is not a component of itself
        "node_modules/axios": { version: "1.7.2", license: "MIT", integrity: "sha512-AAAA" },
        "node_modules/vitest": { version: "3.2.6", dev: true },
        "node_modules/@next/env": { version: "14.2.35" },
        "node_modules/foo/node_modules/axios": { version: "0.21.1" }, // a nested duplicate is its own component
      },
    });
    expect(inventory(parsePackageLock(text))).toEqual({
      components: [
        { name: "axios", version: "1.7.2", license: "MIT", integrity: "sha512-AAAA" },
        { name: "vitest", version: "3.2.6", dev: true },
        { name: "@next/env", version: "14.2.35" },
        { name: "axios", version: "0.21.1" },
      ],
      unmatched: 0,
    });
  });

  it("normalizes deprecated package-lock license objects without leaking non-strings", () => {
    const text = JSON.stringify({
      packages: {
        "node_modules/legacy": { version: "1.0.0", license: { type: " MIT ", url: "https://example.invalid/license" } },
        "node_modules/malformed": { version: "2.0.0", license: { url: "https://example.invalid/unknown" } },
      },
    });
    expect(inventory(parsePackageLock(text))).toEqual({
      components: [
        { name: "legacy", version: "1.0.0", license: "MIT" },
        { name: "malformed", version: "2.0.0" },
      ],
      unmatched: 0,
    });
  });

  it("falls back to the v1 nested `dependencies` tree", () => {
    const text = JSON.stringify({ dependencies: { axios: { version: "1.7.2", dependencies: { follow: { version: "1.15.4" } } } } });
    expect(inventory(parsePackageLock(text))).toEqual({
      components: [
        { name: "axios", version: "1.7.2" },
        { name: "follow", version: "1.15.4" },
      ],
      unmatched: 0,
    });
  });

  it.each([1, 2, 3])("uses metadata names for alias installations in package-lock v%s, while retaining path-name fallbacks and repeated versions", (lockfileVersion) => {
    const aliases = lockfileVersion === 1
      ? { dependencies: {
        "wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", dependencies: { "string-width-cjs": { name: "string-width", version: "4.2.3" } } },
        ordinary: { version: "1.0.0" },
      } }
      : { packages: {
        "node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0" },
        "node_modules/parent/node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "6.0.0" },
        "node_modules/ordinary": { version: "1.0.0" },
      } };
    expect(inventory(parsePackageLock(JSON.stringify({ lockfileVersion, ...aliases })))).toEqual({
      components: lockfileVersion === 1
        ? [{ name: "wrap-ansi", version: "7.0.0" }, { name: "string-width", version: "4.2.3" }, { name: "ordinary", version: "1.0.0" }]
        : [{ name: "wrap-ansi", version: "7.0.0" }, { name: "wrap-ansi", version: "6.0.0" }, { name: "ordinary", version: "1.0.0" }],
      unmatched: 0,
    });
  });

  it("reads every pnpm key shape across lockfile versions, and the resolution integrity", () => {
    const text = [
      "lockfileVersion: '9.0'",
      "packages:",
      "",
      "  '@babel/core@7.29.7':",
      "    resolution: {integrity: sha512-x==}",
      "  /braces@2.3.2:",
      "  /minimist/1.2.0:",
      "  'react@18.2.0(typescript@5.9.3)':",
      "",
      "snapshots:",
      "  'should-not-be-read@9.9.9':",
    ].join("\n");
    expect(inventory(parsePnpmLock(text))).toEqual({
      components: [
        { name: "@babel/core", version: "7.29.7", integrity: "sha512-x==" },
        { name: "braces", version: "2.3.2" },
        { name: "minimist", version: "1.2.0" },
        { name: "react", version: "18.2.0" },
      ],
      unmatched: 0,
    });
  });

  it.each([
    ["@scope/actual", "0.5.0"],
    ["@scope/actual", "@scope/actual@0.5.0"],
    ["@scope/actual", "@scope/actual@0.5.0(peer@1.0.0)"],
    ["@scope/actual", "npm:@scope/actual@0.5.0"],
    ["@scope/actual", "npm:@scope/actual@0.5.0(peer@1.0.0)"],
    ["actual", "0.5.0"],
    ["actual", "actual@0.5.0(peer@1.0.0)"],
  ])("binds pnpm's declared alias %s to its selected registry coordinate %s", (name, selected) => {
    const text = `lockfileVersion: '9.0'\nimporters:\n  apps/web:\n    devDependencies:\n      installed-alias:\n        specifier: npm:${name}@^0.5.0\n        version: '${selected}'\npackages:\n  '${name}@0.5.0':\n    resolution: {integrity: sha512-alias}\n`;
    expect(inventory(parsePnpmLock(text))).toEqual({ components: [{ name, version: "0.5.0", integrity: "sha512-alias" }], unmatched: 0 });
  });

  it.each(["latest", "^1.0.0"])("retains the concrete pnpm alias coordinate under declared range %s", (range) => {
    const text = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      installed-alias:\n        specifier: npm:actual@${range}\n        version: 'actual@0.5.0'\npackages:\n  'actual@0.5.0':\n`;
    expect(inventory(parsePnpmLock(text))).toEqual({ components: [{ name: "actual", version: "0.5.0" }], unmatched: 0 });
  });

  it.each(["npm:@@@", "npm:"])("keeps malformed declared alias %s unmatched even when the selected coordinate exists", (specifier) => {
    const text = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      installed-alias:\n        specifier: '${specifier}'\n        version: 'npm:actual@0.5.0'\npackages:\n  'actual@0.5.0':\n`;
    expect(inventory(parsePnpmLock(text))).toEqual({ components: [{ name: "actual", version: "0.5.0" }], unmatched: 1 });
  });

  it("uses pnpm v5 specifiers to bind a selected alias without inventing an installed component", () => {
    const text = "lockfileVersion: '5.4'\nspecifiers:\n  installed-alias: npm:actual@^0.5.0\ndependencies:\n  installed-alias: 0.5.0\npackages:\n  /actual/0.5.0:\n    resolution: {integrity: sha512-alias}\n";
    expect(inventory(parsePnpmLock(text))).toEqual({ components: [{ name: "actual", version: "0.5.0", integrity: "sha512-alias" }], unmatched: 0 });
  });

  it.each([
    "@scope/other@0.5.0",
    "npm:@scope/other@0.5.0",
    "@scope/actual@0.6.0",
    "@scope/actual@latest",
  ])("keeps a mismatched or unresolved pnpm alias selected coordinate %s unmatched", (selected) => {
    const text = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      installed-alias:\n        specifier: npm:@scope/actual@^0.5.0\n        version: '${selected}'\npackages:\n  '@scope/actual@0.5.0':\n  '@scope/other@0.5.0':\n`;
    expect(inventory(parsePnpmLock(text))).toEqual({ components: [{ name: "@scope/actual", version: "0.5.0" }, { name: "@scope/other", version: "0.5.0" }], unmatched: 1 });
  });

  it("reads both yarn v1 and Berry entries", () => {
    const v1 = ['braces@^2.3.1:', '  version "2.3.2"', '', '"@babel/core@^7.0.0":', '  version "7.29.7"'].join("\n");
    expect(inventory(parseYarnLock(v1))).toEqual({
      components: [
        { name: "braces", version: "2.3.2" },
        { name: "@babel/core", version: "7.29.7" },
      ],
      unmatched: 0,
    });
    const berry = ['"braces@npm:^2.3.1":', "  version: 2.3.2", "  checksum: 10c0/abc"].join("\n");
    expect(inventory(parseYarnLock(berry))).toEqual({ components: [{ name: "braces", version: "2.3.2", integrity: "10c0/abc" }], unmatched: 0 });
  });
});

describe("declared lockfile range edges (#1774)", () => {
  it.each([2, 3])("uses an alias installation's metadata name for its v%s range owner", (lockfileVersion) => {
    const { edges } = parsePackageLock(JSON.stringify({ lockfileVersion, packages: {
      "node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", dependencies: { "strip-ansi": "^6.0.1" } },
    } })).ranges;
    expect(edges).toEqual([expect.objectContaining({ ownerPath: "node_modules/wrap-ansi-cjs", ownerName: "wrap-ansi", ownerVersion: "7.0.0", name: "strip-ansi", range: "^6.0.1" })]);
  });

  it.each([2, 3])("reads npm v%s owner/path/section identities without duplicate manifest or workspace facts", (lockfileVersion) => {
    const ranges = parsePackageLock(JSON.stringify({ lockfileVersion, packages: {
      "": { version: "1.0.0", dependencies: { direct: "^1.0.0" }, peerDependencies: { compatible: "*" } },
      "node_modules/parent": { version: "1.0.0", dependencies: { child: "^1.0.0", exact: "1.0.0", remote: "git+https://user:secret@example.invalid/repo.git#abc" }, optionalDependencies: { child: "^1.0.0" }, devDependencies: { tool: "~2.0.0" }, peerDependencies: { peer: "*" } },
      "node_modules/other": { version: "2.0.0", dependencies: { child: "^1.0.0" } },
      "node_modules/parent/node_modules/other": { version: "3.0.0", dependencies: { child: "^1.0.0" } },
      "node_modules/local": { link: true, resolved: "packages/local", dependencies: { duplicate: "*" }, peerDependencies: { compatible: "*" } },
      "packages/local": { name: "local", version: "1.0.0", dependencies: { duplicate: "*" }, peerDependencies: { compatible: "*" } },
      "not-a-package-path": { version: "1.0.0", dependencies: { unreadOwner: "*" } },
      "node_modules/bad-value": { version: "1.0.0", dependencies: { object: { version: "^1.0.0" }, numeric: 2, valid: "1.0.0" } },
      "node_modules/bad-map": { version: "1.0.0", dependencies: "*" },
      "node_modules/..": { version: "1.0.0", dependencies: { child: "*" } },
      "node_modules/bad-child": { version: "1.0.0", dependencies: { "@scope/..": "*" } },
    } })).ranges;
    expect(ranges).toMatchObject({ schemaVersion: 1, source: "package-lock.json", sourceVersion: String(lockfileVersion), status: "partial", examined: 14, unread: 6, unsupported: 0, excluded: { root: 1, workspace: 1, link: 1, peer: 4 } });
    expect(ranges.edges).toHaveLength(8);
    expect(new Set(ranges.edges.map((edge) => edge.identity)).size).toBe(8);
    expect(ranges.edges.filter((edge) => edge.name === "child")).toHaveLength(4);
    expect(ranges.edges.every((edge) => !edge.direct && edge.format === "package-lock")).toBe(true);
    expect(ranges.edges.find((edge) => edge.ownerPath === "node_modules/parent/node_modules/other")).toMatchObject({ ownerName: "other", ownerVersion: "3.0.0", name: "child", range: "^1.0.0", section: "dependencies" });
    expect(ranges.edges.find((edge) => edge.name === "remote")?.range).toContain("user:secret@");
    expect(ranges.edges.map((edge) => edge.identity).join("\n")).not.toContain("secret");
    expect(ranges.edges.map((edge) => edge.identity)).toEqual(ranges.edges.map((edge) => edge.identity).sort());
  });

  it("reports v1 requires ranges and unknown-version maps as present but unread", () => {
    const v1 = parsePackageLock(JSON.stringify({ lockfileVersion: 1, dependencies: { parent: { version: "1.0.0", requires: { child: "^2.0.0", remote: "github:owner/repo" } } } }));
    expect(v1.components).toEqual([{ name: "parent", version: "1.0.0" }]);
    expect(v1.ranges).toMatchObject({ sourceVersion: "1", status: "unsupported", edges: [], examined: 2, unread: 2, unsupported: 1 });
    expect(v1.ranges.detail).toContain("requires maps can retain declared ranges");
    const future = parsePackageLock(JSON.stringify({ lockfileVersion: 99, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^2.0.0" } } } }));
    expect(future.ranges).toMatchObject({ sourceVersion: "99", status: "unsupported", edges: [], unread: 1 });
  });

  it.each(["5.4", "6.0", "9.0"])("discloses pnpm %s specifiers separately from resolved references and peer compatibility", (version) => {
    const declarations = version === "5.4"
      ? "specifiers:\n  child: ^2.0.0\ndependencies:\n  child: 2.0.1\n"
      : "importers:\n  .:\n    dependencies:\n      child:\n        specifier: ^2.0.0\n        version: 2.0.1\n";
    const key = version === "5.4" ? "/parent/1.0.0" : version === "6.0" ? "/parent@1.0.0" : "parent@1.0.0";
    const parsed = parsePnpmLock(`lockfileVersion: '${version}'\n${declarations}packages:\n  '${key}':\n    dependencies:\n      child: 2.0.1\n    peerDependencies:\n      react: ^18.0.0\n`);
    expect(parsed.components).toEqual([{ name: "parent", version: "1.0.0" }]);
    expect(parsed.ranges).toMatchObject({ sourceVersion: version, status: "partial", unread: 1, unsupported: 1, excluded: { peer: 1 } });
    expect(parsed.ranges.edges).toEqual([expect.objectContaining({ ownerPath: "package.json", name: "child", range: "^2.0.0", section: "dependencies", direct: true })]);
    expect(parsed.ranges.detail).toContain("1 importer/root specifier value(s) were validated");
    expect(parsed.ranges.detail).toContain("1 package/snapshot dependency reference(s)");
  });

  it("counts orphan pnpm v5 specifiers as present but unread", () => {
    const parsed = parsePnpmLock("lockfileVersion: '5.4'\nspecifiers:\n  orphan: ^1.0.0\n");
    expect(parsed.ranges).toMatchObject({ sourceVersion: "5.4", status: "partial", examined: 1, unread: 1, edges: [] });
    expect(parsed.ranges.detail).toContain("1 orphan importer/root specifier value(s)");
  });

  it.each([
    ["importer map", { importers: "malformed" }],
    ["null importer map", { importers: null }],
    ["array importer map", { importers: [] }],
    ["importer entry", { importers: { ".": "malformed" } }],
    ["dependency map", { importers: { ".": { dependencies: "malformed" } } }],
    ["null dependency map", { importers: { ".": { dependencies: null } } }],
    ["array dependency map", { importers: { ".": { dependencies: [] } } }],
    ["devDependency map", { importers: { ".": { devDependencies: "malformed" } } }],
    ["optionalDependency map", { importers: { ".": { optionalDependencies: "malformed" } } }],
    ["root specifier map", { specifiers: "malformed" }],
    ["importer specifier map", { importers: { ".": { specifiers: "malformed" } } }],
    ["package map", { packages: "malformed" }],
    ["snapshot map", { snapshots: "malformed" }],
    ["package entry", { packages: { "parent@1.0.0": "malformed" } }],
    ["resolved dependency map", { snapshots: { "parent@1.0.0": { dependencies: "malformed" } } }],
    ["peer map", { snapshots: { "parent@1.0.0": { peerDependencies: "malformed" } } }],
  ])("counts a malformed pnpm %s as an unread boundary, never a guessed edge", (_label, fields) => {
    const { ranges } = parsePnpmLock(JSON.stringify({ lockfileVersion: "9.0", ...fields }));
    expect(ranges).toMatchObject({ status: "partial", edges: [], examined: 1, unread: 1, excluded: { peer: 0 } });
    expect(ranges.detail).toContain("0 importer/root specifier value(s)");
    expect(ranges.detail).toContain("1 malformed map boundary");
    expect(ranges.detail).toContain("not guessed dependency edges");
    expect(ranges.detail).toContain("0 package/snapshot dependency reference(s)");
  });

  it("distinguishes absent and empty pnpm maps from present specifiers and malformed boundaries", () => {
    for (const fields of [{}, { importers: {} }, { importers: { ".": { dependencies: {} } } }]) {
      expect(parsePnpmLock(JSON.stringify({ lockfileVersion: "9.0", ...fields })).ranges).toMatchObject({ examined: 0, unread: 0, edges: [] });
    }
    const { ranges } = parsePnpmLock(JSON.stringify({ lockfileVersion: "9.0", importers: {
      ".": { dependencies: { child: { specifier: "^1.0.0", version: "1.0.1" }, untrusted: { specifier: { raw: "unread" } } } },
      "apps/web": { dependencies: "malformed" },
    } }));
    expect(ranges).toMatchObject({ examined: 3, unread: 2 });
    expect(ranges.edges).toEqual([expect.objectContaining({ ownerPath: "package.json", name: "child", range: "^1.0.0" })]);
    expect(ranges.detail).toContain("1 importer/root specifier value(s)");
    expect(ranges.detail).toContain("1 malformed map boundary");
  });

  it("keeps classic and Berry selector/dependency ranges visibly present but unread", () => {
    for (const [text, sourceVersion] of [
      ['# yarn lockfile v1\nparent@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    child "^2.0.0"\n  peerDependencies:\n    react "^18.0.0"\n', "classic v1"],
      ['__metadata:\n  version: 8\n\n"parent@npm:^1.0.0":\n  version: 1.0.0\n  dependencies:\n    child: "npm:^2.0.0"\n  peerDependencies:\n    react: ^18.0.0\n', "Berry 8"],
    ]) {
      const { ranges } = parseYarnLock(text!);
      expect(ranges).toMatchObject({ sourceVersion, status: "present-but-unread", edges: [], examined: 2, unread: 2, excluded: { peer: 1 } });
      expect(ranges.detail).toContain("1 selector range(s) and 1 dependency-block value(s) are present but unread");
    }
  });
});

// #1079: completeness used to be `components.length > 0`, so a parser that recovered 1 of 900
// entries still reported "complete" — the exact partial-presented-as-whole shape the module header
// names as THE risk with an SBOM, addressed only for the empty-parse case.
describe("a parser that skips entries reports them (#1079)", () => {
  it("counts package-lock entries with no version, and never counts a workspace link", () => {
    const text = JSON.stringify({
      packages: {
        "": { version: "1.0.0" },
        "node_modules/axios": { version: "1.7.2" },
        "node_modules/mystery": {}, // present in the tree, unresolvable — the shortfall
        "node_modules/local-pkg": { resolved: "packages/local", link: true }, // a symlink, not an artifact
      },
    });
    expect(parsePackageLock(text)).toMatchObject({ components: [{ name: "axios" }], unmatched: 1 });
  });

  it("counts a pnpm package key the version regex cannot resolve", () => {
    // A lockfile 9 key; a lockfile that states no version and has no `snapshots:` is read as below 9 (GitLab #2712, 17-S3-1).
    const text = ["lockfileVersion: '9.0'", "", "packages:", "", "  '@babel/core@7.29.7':", "  'weird-entry-without-a-version':"].join("\n");
    expect(parsePnpmLock(text).unmatched).toBe(1);
  });

  describe("selected importer entries without a string version (#1363)", () => {
    const lock = (version: string | undefined): string => [
      "lockfileVersion: '9.0'", "importers:", "  .:", "    dependencies:", "      alias:", "        specifier: npm:real@1.0.0",
      ...(version === undefined ? [] : [`        version: ${version}`]),
      "packages:", "  real@1.0.0:", "    resolution: {integrity: sha512-synthetic}",
    ].join("\n");

    it.each([["null", "null"], ["a number", "5"], ["an object", "{a: 1}"], ["absent", undefined]])("counts a %s version as unmatched", (_label, version) => {
      expect(parsePnpmLock(lock(version))).toMatchObject({ components: [{ name: "real", version: "1.0.0" }], unmatched: 1 });
    });

    it("keeps a valid alias selection fully matched", () => {
      expect(parsePnpmLock(lock("real@1.0.0")).unmatched).toBe(0);
    });

    it.each([["null", "null"], ["a number", "5"], ["an object", "{a: 1}"], ["absent", undefined]])("reaches the inventory as incomplete with the unmatched count in its note when the version is %s", (_label, version) => {
      const dir = mkdtempSync(join(tmpdir(), "sbom-1363-"));
      try {
        writeFileSync(join(dir, "pnpm-lock.yaml"), lock(version));
        expect(collectDependencies(dir)).toMatchObject({ completeness: "incomplete", note: expect.stringContaining("1 of 2 entries") });
      } finally { rmSync(dir, { recursive: true, force: true }); }
    });

    it("reaches the inventory as complete for the valid inverse", () => {
      const dir = mkdtempSync(join(tmpdir(), "sbom-1363-"));
      try {
        writeFileSync(join(dir, "pnpm-lock.yaml"), lock("real@1.0.0"));
        expect(collectDependencies(dir).completeness).toBe("complete");
      } finally { rmSync(dir, { recursive: true, force: true }); }
    });
  });

  it("counts a yarn header that never reaches a version line", () => {
    const text = ['braces@^2.3.1:', '  version "2.3.2"', '', '"truncated@^1.0.0":'].join("\n");
    expect(parseYarnLock(text)).toMatchObject({ components: [{ name: "braces" }], unmatched: 1 });
  });
});

describe("CycloneDX document", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sbom-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("is a valid-shaped CycloneDX 1.5 BOM with purls", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2" }, "node_modules/@next/env": { version: "14.2.35" } } }));
    const bom = bomOf(dir);
    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.specVersion).toBe("1.5");
    expect(bom.metadata.component.name).toBe("t");
    expect(bom.components).toHaveLength(2);
    expect(bom.components[0]).toMatchObject({ type: "library", name: "axios", version: "1.7.2", purl: "pkg:npm/axios@1.7.2" });
    // A scoped name's "@" is percent-encoded in a purl; the namespace separator is not.
    expect(bom.components[1].purl).toBe("pkg:npm/%40next/env@14.2.35");
  });

  it("marks dev-only dependencies out of the shipped artifact", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/vitest": { version: "3.2.6", dev: true } } }));
    expect(bomOf(dir).components[0].scope).toBe("optional");
  });

  // #1079: the two fields an enterprise buyer's checklist actually looks for, both already in the
  // lockfile Harvey parses. The SRI hash is base64; CycloneDX wants hex, and a digest emitted in
  // the wrong encoding fails verification more confusingly than an absent one.
  it("emits CycloneDX licenses and hashes, converting SRI base64 to hex", () => {
    const bytes = Buffer.from("valid sha512 fixture", "utf8");
    const digest = createHash("sha512").update(bytes).digest();
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2", license: "MIT", integrity: `sha512-${digest.toString("base64")}` } } }),
    );
    const c = bomOf(dir).components[0];
    expect(c.licenses).toEqual([{ license: { id: "MIT" } }]);
    expect(c.hashes).toEqual([{ alg: "SHA-512", content: digest.toString("hex") }]);
  });

  it("uses CycloneDX `expression` for a compound license — an expression in the id field fails schema validation", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/x": { version: "1.0.0", license: "(MIT OR Apache-2.0)" } } }));
    expect(bomOf(dir).components[0].licenses).toEqual([{ expression: "(MIT OR Apache-2.0)" }]);
  });

  it("states license/hash coverage rather than letting a half-populated field read as the whole picture", () => {
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { "node_modules/a": { version: "1.0.0", license: "MIT" }, "node_modules/b": { version: "2.0.0" } } }),
    );
    const props: { name: string; value: string }[] = bomOf(dir).metadata.properties;
    expect(props.find((p) => p.name === "harvey:license-coverage")?.value).toContain("1/2");
    expect(props.find((p) => p.name === "harvey:hash-coverage")?.value).toContain("0/2");
  });

  it("delivers alias-only metadata names to the CycloneDX export and license consumer", async () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: {
      "node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", license: "GPL-3.0" },
      "node_modules/ordinary": { version: "1.0.0", license: "MIT" },
    } }));

    expect(bomOf(dir).components).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: "wrap-ansi", version: "7.0.0", purl: "pkg:npm/wrap-ansi@7.0.0" }),
      expect.objectContaining({ name: "ordinary", version: "1.0.0", purl: "pkg:npm/ordinary@1.0.0" }),
    ]));
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual(expect.arrayContaining([
      { name: "wrap-ansi", version: "7.0.0", license: "GPL-3.0", direct: false },
    ]));
    const findings = await checkLicenseCompliance(scope);
    expect(findings.map((finding) => finding.id)).toContain("SUP-LICENSE-COPYLEFT-wrap-ansi@7.0.0");
  });
});

// #1213: licenseScope is checkLicenseCompliance's candidate set, and the whole point is that it is
// the RESOLVED TREE — the manifest-scoped list it replaced (#1079/#1099) could never submit a
// transitively-reached copyleft package to the check at all.
describe("licenseScope (#1213)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sbom-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("binds a referenced private workspace package to its local manifest before registry metadata", async () => {
    mkdirSync(join(dir, "packages/private"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { "@local/private": "workspace:*" } }));
    writeFileSync(join(dir, "packages/private/package.json"), JSON.stringify({ name: "@local/private", private: true, scripts: { postinstall: "node build.js" } }));
    const candidate = licenseScope(dir).candidates.find((value) => value.name === "@local/private")!;
    expect(candidate.localMetadata).toEqual({ manifest: "packages/private/package.json", private: true, hasInstallScript: true });
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "MIT" }))) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl, emitAssessment: true });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes).toContainEqual(expect.objectContaining({ coordinate: "@local/private", status: "private-unpublished", provenance: "packages/private/package.json#license", installScriptAssessment: "present" }));
  });

  it.each(["workspace:*", "link:packages/private", "portal:packages/private", "file:packages/private"])(
    "binds a %s declaration to the exact owned workspace manifest",
    (specifier) => {
      mkdirSync(join(dir, "packages/private"), { recursive: true });
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { "@local/private": specifier } }));
      writeFileSync(join(dir, "packages/private/package.json"), JSON.stringify({ name: "@local/private", private: true, license: "MIT" }));

      expect(licenseScope(dir).candidates).toContainEqual({
        name: "@local/private",
        direct: true,
        localMetadata: { manifest: "packages/private/package.json", private: true, license: "MIT", hasInstallScript: false },
      });
    },
  );

  it("binds an npm package-lock link to the exact owned workspace manifest even when the declaration is semver", () => {
    mkdirSync(join(dir, "packages/private"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { "@local/private": "*" } }));
    writeFileSync(join(dir, "packages/private/package.json"), JSON.stringify({ name: "@local/private", version: "1.0.0", private: true, license: "MIT" }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "": { name: "root", workspaces: ["packages/*"], dependencies: { "@local/private": "*" } },
      "packages/private": { name: "@local/private", version: "1.0.0" },
      "node_modules/@local/private": { resolved: "packages/private", link: true },
    } }));

    expect(licenseScope(dir).candidates).toEqual([{
      name: "@local/private",
      direct: true,
      localMetadata: { manifest: "packages/private/package.json", private: true, license: "MIT", hasInstallScript: false },
    }]);
  });

  it("binds a pnpm importer link to the exact local manifest for an ordinary range", async () => {
    mkdirSync(join(dir, "packages/config"), { recursive: true });
    mkdirSync(join(dir, "packages/dev"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
    writeFileSync(join(dir, "packages/config/package.json"), JSON.stringify({ name: "@local/config", private: true, license: "MIT" }));
    writeFileSync(join(dir, "packages/dev/package.json"), JSON.stringify({ name: "@local/dev", dependencies: { "@local/config": "*" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), [
      "lockfileVersion: '9.0'",
      "importers:",
      "  packages/dev:",
      "    dependencies:",
      "      '@local/config':",
      "        specifier: '*'",
      "        version: link:../config",
      "packages: {}",
      "",
    ].join("\n"));

    const scope = licenseScope(dir);
    expect(scope.candidates.filter((candidate) => candidate.name === "@local/config")).toEqual([{
      name: "@local/config",
      direct: true,
      localMetadata: { manifest: "packages/config/package.json", private: true, license: "MIT", hasInstallScript: false },
    }]);
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ name: "@local/config", license: "GPL-3.0" }))) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope, { fetchImpl, emitAssessment: true });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes).toContainEqual(expect.objectContaining({
      coordinate: "@local/config",
      status: "local-manifest",
      provenance: "packages/config/package.json#license/scripts",
      license: "MIT",
    }));
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-LICENSE-COPYLEFT-@local/config");
    expect((buildSbom(dir).bom as { compositions: { aggregate: string }[] }).compositions[0]?.aggregate).toBe("complete");
  });

  it("keeps a pnpm local link but marks a missing selected registry package incomplete", () => {
    mkdirSync(join(dir, "packages/config"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"], dependencies: { "@local/config": "*", ordinary: "^1.0.0" } }));
    writeFileSync(join(dir, "packages/config/package.json"), JSON.stringify({ name: "@local/config", private: true, license: "MIT" }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), [
      "lockfileVersion: '9.0'", "importers:", "  .:", "    dependencies:",
      "      '@local/config':", "        specifier: '*'", "        version: link:packages/config",
      "      ordinary:", "        specifier: ^1.0.0", "        version: 1.0.0", "packages: {}", "",
    ].join("\n"));

    const dependencies = collectDependencies(dir);
    expect(dependencies).toMatchObject({ source: "pnpm-lock.yaml", completeness: "incomplete" });
    expect(dependencies.note).toContain("1 of 1 entries");
    const exported = buildSbom(dir) as { bom: { compositions: { aggregate: string }[] }; warning?: string };
    expect(exported.bom.compositions[0]?.aggregate).toBe("incomplete");
    expect(exported.warning).toContain("MISSING from this BOM");
  });

  it("deduplicates repeated declarations of the same proved local manifest", () => {
    mkdirSync(join(dir, "packages/private"), { recursive: true });
    mkdirSync(join(dir, "packages/consumer"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { "@local/private": "workspace:*" } }));
    writeFileSync(join(dir, "packages/private/package.json"), JSON.stringify({ name: "@local/private", private: true, license: "MIT" }));
    writeFileSync(join(dir, "packages/consumer/package.json"), JSON.stringify({ name: "consumer", dependencies: { "@local/private": "workspace:*" } }));

    expect(licenseScope(dir).candidates.filter((candidate) => candidate.localMetadata?.manifest === "packages/private/package.json")).toEqual([{
      name: "@local/private",
      direct: true,
      localMetadata: { manifest: "packages/private/package.json", private: true, license: "MIT", hasInstallScript: false },
    }]);
  });

  it("preserves distinct proved local manifests that intentionally share a package name", () => {
    for (const path of ["packages/first", "packages/second", "packages/consumer"]) mkdirSync(join(dir, path), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { "@local/shared": "file:packages/first" } }));
    writeFileSync(join(dir, "packages/first/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "MIT" }));
    writeFileSync(join(dir, "packages/second/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "GPL-3.0", scripts: { install: "node install.js" } }));
    writeFileSync(join(dir, "packages/consumer/package.json"), JSON.stringify({ name: "consumer", dependencies: { "@local/shared": "file:../second" } }));

    expect(licenseScope(dir).candidates.filter((candidate) => candidate.name === "@local/shared").map((candidate) => candidate.localMetadata?.manifest).sort()).toEqual([
      "packages/first/package.json",
      "packages/second/package.json",
    ]);
  });

  it("binds unresolved candidate identities to declaration origin and target", () => {
    expect([
      licenseCandidateIdentity({ name: "alias", direct: true, unresolvedAlias: { declared: "npm:react@^18", targetName: "react", range: "^18" } }),
      licenseCandidateIdentity({ name: "alias", direct: true, unresolvedAlias: { declared: "npm:preact@^10", targetName: "preact", range: "^10" } }),
      licenseCandidateIdentity({ name: "@local/shared", direct: true, unresolvedAlias: { declared: "file:packages/first", ownerPath: "package.json" } }),
      licenseCandidateIdentity({ name: "@local/shared", direct: true, unresolvedAlias: { declared: "file:../second", ownerPath: "packages/consumer/package.json" } }),
    ]).toEqual([
      'alias@unresolved:[null,"npm:react@^18"]',
      'alias@unresolved:[null,"npm:preact@^10"]',
      '@local/shared@unresolved:["package.json","file:packages/first"]',
      '@local/shared@unresolved:["packages/consumer/package.json","file:../second"]',
    ]);
  });

  it("does not bind or query a same-name workspace manifest when a local path points elsewhere", async () => {
    mkdirSync(join(dir, "packages/collision"), { recursive: true });
    mkdirSync(join(dir, "packages/other"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"], dependencies: { collision: "file:packages/other" } }));
    writeFileSync(join(dir, "packages/collision/package.json"), JSON.stringify({ name: "collision", private: true, license: "MIT" }));
    writeFileSync(join(dir, "packages/other/package.json"), JSON.stringify({ name: "other", private: true, license: "Apache-2.0" }));
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }))) as unknown as typeof fetch;

    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl, emitAssessment: true });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes).toContainEqual(expect.objectContaining({
      coordinate: 'collision@unresolved:["package.json","file:packages/other"]',
      status: "unresolved-identity",
      provenance: "package.json",
    }));
  });

  it("does not substitute workspace metadata for an unrelated registry package with the same name", () => {
    mkdirSync(join(dir, "packages/collision"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] }));
    writeFileSync(join(dir, "packages/collision/package.json"), JSON.stringify({ name: "collision", private: true, license: "MIT" }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/collision": { name: "collision", version: "1.0.0", license: "GPL-3.0" } } }));
    expect(licenseScope(dir).candidates).toContainEqual({ name: "collision", version: "1.0.0", license: "GPL-3.0", direct: false });
  });

  it("carries the whole tree, marking which packages a manifest actually declared", () => {
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2", license: "MIT" }, "node_modules/@img/sharp-libvips": { version: "1.2.4", license: "LGPL-3.0-or-later" } } }),
    );
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { axios: "^1.7.2" } }));
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual([
      { name: "axios", version: "1.7.2", license: "MIT", direct: true },
      { name: "@img/sharp-libvips", version: "1.2.4", license: "LGPL-3.0-or-later", direct: false },
    ]);
    expect([scope.direct, scope.transitive]).toEqual([1, 1]);
    expect(scope.completeness).toBe("complete");
  });

  it("keeps two versions of one package apart instead of letting the later parse win", () => {
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { "node_modules/dep": { version: "1.0.0", license: "MIT" }, "node_modules/other/node_modules/dep": { version: "2.0.0", license: "GPL-3.0" } } }),
    );
    expect(licenseScope(dir).candidates.map((c) => `${c.name}@${c.version}=${c.license}`)).toEqual(["dep@1.0.0=MIT", "dep@2.0.0=GPL-3.0"]);
  });

  // An optionalDependency the lockfile skipped, or any manifest name on a target with no lockfile,
  // still has to reach the registry fallback rather than dropping out of the candidate set.
  it("keeps a manifest-declared name the tree never resolved", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2" } } }));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { axios: "^1.7.2" }, optionalDependencies: { fsevents: "2.3.3" } }));
    expect(licenseScope(dir).candidates).toContainEqual({ name: "fsevents", direct: true });
  });

  it.each([1, 2, 3])("reconciles a root npm alias with its package-lock v%s installation", (lockfileVersion) => {
    const lock = lockfileVersion === 1
      ? { dependencies: { "wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", license: "MIT" } } }
      : { packages: { "node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", license: "MIT" } } };
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { "wrap-ansi-cjs": "npm:wrap-ansi@7.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion, ...lock }));

    expect(licenseScope(dir).candidates).toEqual([{ name: "wrap-ansi", version: "7.0.0", license: "MIT", direct: true }]);
  });

  it("reconciles scoped root and workspace aliases only when their installations resolved", () => {
    mkdirSync(join(dir, "packages", "web"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      workspaces: ["packages/*"],
      dependencies: { "root-alias": "npm:root-real@1.0.0", unresolved: "npm:unresolved-real@1.0.0" },
    }));
    writeFileSync(join(dir, "packages", "web", "package.json"), JSON.stringify({ dependencies: { "@team/alias": "npm:@actual/pkg@2.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/root-alias": { name: "root-real", version: "1.0.0", license: "MIT" },
      "node_modules/@team/alias": { name: "@actual/pkg", version: "2.0.0", license: "MIT" },
      "node_modules/unresolved-real": { name: "unresolved-real", version: "1.0.0", license: "MIT" },
    } }));

    expect(licenseScope(dir).candidates).toEqual([
      { name: "root-real", version: "1.0.0", license: "MIT", direct: true },
      { name: "@actual/pkg", version: "2.0.0", license: "MIT", direct: true },
      { name: "unresolved-real", version: "1.0.0", license: "MIT", direct: false },
      unresolvedAlias("unresolved", "unresolved-real", "1.0.0"),
    ]);
  });

  it.each([
    ["MIT", []],
    ["GPL-3.0", ["SUP-LICENSE-COPYLEFT-wrap-ansi@7.0.0"]],
  ])("passes an actual direct alias to license compliance as %s without an alias registry lookup", async (license, ids) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { "wrap-ansi-cjs": "npm:wrap-ansi@7.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/wrap-ansi-cjs": { name: "wrap-ansi", version: "7.0.0", license },
    } }));
    const fetchImpl = vi.fn() as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl });

    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(ids);
    expect(findings.find((finding) => finding.id.startsWith("SUP-LICENSE-COPYLEFT"))?.evidence ?? "").not.toContain("reached only through the resolved dependency tree");
  });

  it.each(["MIT", "GPL-3.0"])("does not classify an unresolved npm alias from an unrelated %s registry package", async (license) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { ordinary: "1.0.0" }, optionalDependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/ordinary": { version: "1.0.0", license: "MIT" },
    } }));
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ name: "alias", license }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const online = await checkLicenseCompliance(scope, { fetchImpl });
    const offline = await checkLicenseCompliance(scope, { skipRegistry: true });

    expect(fetchImpl).not.toHaveBeenCalled();
    expect(online.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(online).toEqual(offline);
    expect(online[0]?.evidence).toContain("alias");
    expect(online[0]?.evidence).toContain("npm:@actual/pkg@^2.0.0");
    expect(online[0]?.evidence).toContain("installation");
    const html = buildHtml({
      meta: {
        client: "ALIAS-REPRO", subtitle: "license", date: "2026-09-12", commit: "fixture", auditor: "Harvey",
        confidential: false, overallHealth: 6, tenantIsolation: "Unverified", authModel: "Unknown",
        headline: "Alias license assessment", scope: "synthetic", methodology: "ten modules", outOfScope: "infrastructure",
      },
      findings: online,
    });
    expect(html).toContain("SUP-LICENSE-00");
    expect(html).toContain("npm:@actual/pkg@^2.0.0");
    expect(html).toContain("declaration-to-installation resolution unproved");
  });

  it("keeps an npm alias unresolved when the inventory contains only manifest ranges", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@next" } }));
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual([unresolvedAlias("alias", "@actual/pkg", "next")]);
    expect(scope.completeness).toBe("incomplete");
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "MIT" }), { status: 200 })) as unknown as typeof fetch;
    const online = await checkLicenseCompliance(scope, { fetchImpl });
    const offline = await checkLicenseCompliance(scope, { skipRegistry: true });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(online).toEqual(offline);
    expect(online[0]?.evidence).toContain("npm:@actual/pkg@next");
  });

  it("keeps escaped workspace manifests out of the exact declared license population", () => {
    const outside = mkdtempSync(join(tmpdir(), "sbom-workspace-outside-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({
        name: "root",
        workspaces: ["./packages//*", "../sbom-workspace-outside-*", "linked"],
        dependencies: { rootdep: "1.0.0" },
      }));
      mkdirSync(join(dir, "packages", "zeta"), { recursive: true });
      mkdirSync(join(dir, "packages", "alpha"), { recursive: true });
      writeFileSync(join(dir, "packages", "zeta", "package.json"), JSON.stringify({ dependencies: { zetadep: "1.0.0" } }));
      writeFileSync(join(dir, "packages", "alpha", "package.json"), JSON.stringify({ dependencies: { alphadep: "1.0.0" } }));
      writeFileSync(join(outside, "package.json"), JSON.stringify({ dependencies: { escapeddep: "1.0.0" } }));
      symlinkSync(outside, join(dir, "linked"), "dir");

      const scope = licenseScope(dir);
      expect(scope.candidates).toEqual([
        // 512-R1-1: a manifest-only candidate names the section that declares it.
        { name: "rootdep", version: "1.0.0", section: "dependencies", direct: true },
        { name: "alphadep", direct: true },
        { name: "zetadep", direct: true },
      ]);
      expect(scope.declaredFrom).toEqual({
        manifests: 3,
        source: "package.json#workspaces",
        unresolvedGlobs: ["../sbom-workspace-outside-*", "linked"],
        unreadable: [],
      });
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe("npm alias provenance (#2046 B2)", () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "sbom-alias-provenance-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  function write(manifest: object, packages: object, members: Record<string, object> = {}): void {
    writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
    for (const [path, body] of Object.entries(members)) {
      mkdirSync(join(dir, path), { recursive: true });
      writeFileSync(join(dir, path, "package.json"), JSON.stringify(body));
    }
  }

  it("retains root alias declaration provenance beside an unrelated selected lock", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:preact@^10.0.0" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '6.0'\npackages:\n  /ordinary@1.0.0:\n    resolution: {integrity: sha512-test}\n");
    const scope = licenseScope(dir);
    expect(scope.candidates.find((candidate) => candidate.name === "alias")).toEqual(unresolvedAlias("alias", "preact", "^10.0.0"));
    const metadata = (await checkLicenseCompliance(scope, { skipRegistry: true, emitAssessment: true })).find((finding) => finding.id === "SUP-METADATA-00");
    expect(metadata?.dependencyMetadataEvidence?.outcomes).toContainEqual(expect.objectContaining({ coordinate: 'alias@unresolved:["package.json","npm:preact@^10.0.0"]', provenance: "package.json" }));
  });

  it.each([1, 2, 3])("retains each v%s installation path while deduplicating exported identities", (lockfileVersion) => {
    const alias = { name: "@actual/pkg", version: "1.0.0", license: "MIT" };
    const lock = lockfileVersion === 1 ? { dependencies: {
      "@scope/alias": alias,
      parent: { version: "1.0.0", dependencies: { "@scope/alias": alias } },
    } } : { packages: {
      "node_modules/@scope/alias": alias,
      "node_modules/parent": { version: "1.0.0" },
      "node_modules/parent/node_modules/@scope/alias": alias,
    } };
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion, ...lock }));
    const deps = collectDependencies(dir);
    expect(deps.installations).toEqual([
      { path: "node_modules/@scope/alias", name: "@actual/pkg", version: "1.0.0" },
      { path: "node_modules/parent", name: "parent", version: "1.0.0" },
      { path: "node_modules/parent/node_modules/@scope/alias", name: "@actual/pkg", version: "1.0.0" },
    ]);
    const artifact = join(dir, "sbom.json");
    writeFileSync(artifact, JSON.stringify(buildSbom(dir).bom));
    const exported = JSON.parse(readFileSync(artifact, "utf8")) as { components: object[] };
    expect(exported.components).toHaveLength(2);
    expect(exported.components).toContainEqual(expect.objectContaining({ name: "@actual/pkg", version: "1.0.0", purl: "pkg:npm/%40actual/pkg@1.0.0" }));
    expect(exported.components.every((component) => !("path" in component) && !("installationName" in component))).toBe(true);
  });

  it.each([1, 2, 3])("keeps an unresolved root alias separate from a v%s nested installation of the same target and version", async (lockfileVersion) => {
    const alias = { name: "real", version: "1.0.0", license: "GPL-3.0" };
    const lock = lockfileVersion === 1 ? { dependencies: {
      parent: { version: "1.0.0", license: "MIT", dependencies: { alias } },
    } } : { packages: {
      "node_modules/parent": { version: "1.0.0", license: "MIT", dependencies: { alias: "npm:real@1.0.0" } },
      "node_modules/parent/node_modules/alias": alias,
    } };
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { parent: "1.0.0" }, optionalDependencies: { alias: "npm:real@1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion, ...lock }));
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual([
      { name: "parent", version: "1.0.0", license: "MIT", direct: true },
      { ...alias, direct: false },
      unresolvedAlias("alias", "real", "1.0.0"),
    ]);
    const findings = await checkLicenseCompliance(scope, { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-real@1.0.0", "SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("reached only through the resolved dependency tree");
    expect(findings[1]?.evidence).toContain("Not assessed: alias");
  });

  it.each([1, 2, 3])("marks only the reachable resolved version as direct in a v%s repeated alias tree", async (lockfileVersion) => {
    const direct = { name: "@actual/pkg", version: "1.2.0", license: "GPL-3.0" };
    const transitive = { name: "@actual/pkg", version: "2.0.0", license: "GPL-3.0" };
    const lock = lockfileVersion === 1 ? { dependencies: {
      "@scope/alias": direct,
      parent: { version: "1.0.0", license: "MIT", dependencies: { "@scope/alias": transitive } },
    } } : { packages: {
      "node_modules/@scope/alias": direct,
      "node_modules/parent": { version: "1.0.0", license: "MIT" },
      "node_modules/parent/node_modules/@scope/alias": transitive,
    } };
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { "@scope/alias": "npm:@actual/pkg@^1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion, ...lock }));
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-@actual/pkg@1.2.0", "SUP-LICENSE-COPYLEFT-@actual/pkg@2.0.0"]);
    expect(findings[0]?.evidence).toContain("declared in a manifest");
    expect(findings[1]?.evidence).toContain("reached only through the resolved dependency tree");
  });

  it.each([
    ["sibling with another target", "packages/b/node_modules/alias", "real-a", "1.0.0"],
    ["sibling with the same target and version", "packages/b/node_modules/alias", "real-b", "2.0.0"],
    ["hoisted other target", "node_modules/alias", "real-a", "1.0.0"],
    ["hoisted incompatible version", "node_modules/alias", "real-b", "^1.0.0"],
  ])("keeps workspace-a's unresolved declaration alongside a resolved %s", async (_label, path, target, range) => {
    write({ workspaces: ["packages/*"] }, {
      [path]: { name: "real-b", version: "2.0.0", license: "MIT" },
    }, {
      "packages/a": { dependencies: { alias: `npm:${target}@${range}` } },
      "packages/b": { dependencies: { alias: "npm:real-b@2.0.0" } },
    });
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual([
      { name: "real-b", version: "2.0.0", license: "MIT", direct: true },
      unresolvedAlias("alias", target, range, "packages/a/package.json"),
    ]);
    const findings = await checkLicenseCompliance(scope, { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("Not assessed: alias");
  });

  it.each([
    ["different target", { name: "other", version: "1.0.0", license: "GPL-3.0" }],
    ["incompatible version", { name: "real", version: "2.0.0", license: "GPL-3.0" }],
    ["unresolved entry", { name: "real" }],
    ["malformed entry", null],
    ["link", { link: true, resolved: "packages/local" }],
  ])("stops at a nearer %s instead of selecting the matching hoisted alias", async (_label, nearer) => {
    write({ workspaces: ["packages/*"] }, {
      "node_modules/alias": { name: "real", version: "1.0.0", license: "MIT" },
      "packages/a/node_modules/alias": nearer,
    }, { "packages/a": { dependencies: { alias: "npm:real@^1.0.0" } } });
    const scope = licenseScope(dir);
    expect(scope.candidates).toContainEqual({ name: "real", version: "1.0.0", license: "MIT", direct: false });
    expect(scope.candidates).toContainEqual(unresolvedAlias("alias", "real", "^1.0.0", "packages/a/package.json"));
    const findings = await checkLicenseCompliance(scope, { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toContain("SUP-LICENSE-00");
    for (const finding of findings.filter((finding) => finding.id.startsWith("SUP-LICENSE-COPYLEFT"))) {
      expect(finding.evidence).toContain("reached only through the resolved dependency tree");
    }
  });

  it.each(["node_modules/@scope/alias", "packages/node_modules/@scope/alias", "packages/group/node_modules/@scope/alias", "packages/group/a/node_modules/@scope/alias"])("resolves scoped workspace aliases from the visible ancestor %s", async (path) => {
    write({ workspaces: ["packages/group/*"] }, {
      [path]: { name: "@actual/pkg", version: "1.2.0", license: "GPL-3.0" },
    }, { "packages/group/a": { devDependencies: { "@scope/alias": "npm:@actual/pkg@~1.2.0" } } });
    expect(licenseScope(dir).candidates).toEqual([{ name: "@actual/pkg", version: "1.2.0", license: "GPL-3.0", direct: true }]);
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-@actual/pkg@1.2.0"]);
    expect(findings[0]?.evidence).toContain("declared in a manifest");
  });

  it("resolves each workspace's own conflicting alias target without cross-manifest suppression", async () => {
    write({ workspaces: ["packages/*"] }, {
      "node_modules/@scope/alias": { name: "real-a", version: "1.0.0", license: "GPL-3.0" },
      "packages/b/node_modules/@scope/alias": { name: "real-b", version: "2.0.0", license: "GPL-3.0" },
    }, {
      "packages/a": { dependencies: { "@scope/alias": "npm:real-a@1.0.0" } },
      "packages/b": { dependencies: { "@scope/alias": "npm:real-b@2.0.0" } },
    });
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-real-a@1.0.0", "SUP-LICENSE-COPYLEFT-real-b@2.0.0"]);
    expect(findings.every((finding) => finding.evidence.includes("declared in a manifest"))).toBe(true);
  });

  it("keeps two unresolved workspace declarations with the same alias key distinct", async () => {
    write({ workspaces: ["packages/*"] }, { "node_modules/ordinary": { version: "1.0.0", license: "MIT" } }, {
      "packages/a": { dependencies: { alias: "npm:real-a@1.0.0" } },
      "packages/b": { dependencies: { alias: "npm:real-b@2.0.0" } },
    });
    const scope = licenseScope(dir);
    expect(scope.candidates).toEqual([
      { name: "ordinary", version: "1.0.0", license: "MIT", direct: false },
      unresolvedAlias("alias", "real-a", "1.0.0", "packages/a/package.json"),
      unresolvedAlias("alias", "real-b", "2.0.0", "packages/b/package.json"),
    ]);
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("npm:real-a@1.0.0");
    expect(findings[0]?.evidence).toContain("npm:real-b@2.0.0");
    const outcomes = (await checkLicenseCompliance(scope, { skipRegistry: true, emitAssessment: true }))
      .find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes ?? [];
    expect(outcomes).toEqual(expect.arrayContaining([
      expect.objectContaining({ coordinate: 'alias@unresolved:["packages/a/package.json","npm:real-a@1.0.0"]', provenance: "packages/a/package.json" }),
      expect.objectContaining({ coordinate: 'alias@unresolved:["packages/b/package.json","npm:real-b@2.0.0"]', provenance: "packages/b/package.json" }),
    ]));
  });

  it("preserves identical unresolved alias declarations from separate workspace manifests", () => {
    write({ workspaces: ["packages/*"] }, {}, {
      "packages/a": { dependencies: { alias: "npm:react@^18.0.0" } },
      "packages/b": { dependencies: { alias: "npm:react@^18.0.0" } },
    });
    expect(licenseScope(dir).candidates).toEqual([
      unresolvedAlias("alias", "react", "^18.0.0", "packages/a/package.json"),
      unresolvedAlias("alias", "react", "^18.0.0", "packages/b/package.json"),
    ]);
  });

  it.each(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"])("reconciles a versionless scoped npm alias declared in %s", async (section) => {
    write({ [section]: { "@scope/alias": "npm:@actual/pkg" } }, {
      "node_modules/@scope/alias": { name: "@actual/pkg", version: "1.0.0", license: "MIT" },
    });
    expect(licenseScope(dir).candidates).toEqual([{ name: "@actual/pkg", version: "1.0.0", license: "MIT", direct: true }]);
    const fetchImpl = vi.fn() as unknown as typeof fetch;
    expect(await checkLicenseCompliance(licenseScope(dir), { fetchImpl })).toEqual([]);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("preserves conflicting peer declarations while honoring npm optional overrides", async () => {
    write({
      dependencies: { alias: "npm:old@1.0.0" }, optionalDependencies: { alias: "npm:real@2.0.0" },
    }, { "node_modules/alias": { name: "real", version: "2.0.0", license: "MIT" } });
    expect(await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true })).toEqual([]);
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      dependencies: { alias: "npm:old@1.0.0" }, peerDependencies: { alias: "npm:real@2.0.0" },
    }));
    expect(licenseScope(dir).candidates).toEqual([{ name: "real", version: "2.0.0", license: "MIT", direct: true }, unresolvedAlias("alias", "old", "1.0.0")]);
    expect((await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true })).map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
  });

  it.each([
    ["ordinary target installation", "node_modules/real", "real"],
    ["unrelated installation with the declaration's name as metadata", "node_modules/unrelated", "alias"],
    ["scoped basename collision", "node_modules/@scope/alias", "real"],
  ])("does not satisfy a root alias with an %s", async (_label, path, name) => {
    write({ optionalDependencies: { alias: "npm:real@1.0.0" } }, { [path]: { name, version: "1.0.0", license: "MIT" } });
    expect(licenseScope(dir).candidates).toEqual([{ name, version: "1.0.0", license: "MIT", direct: false }, unresolvedAlias("alias", "real", "1.0.0")]);
    expect((await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true })).map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
  });

  it.each([
    ["1.2.3", "1.2.3", true], ["1.2.3", "1.2.4", false],
    ["^1.2.3", "1.9.0", true], ["^1.2.3", "2.0.0", false], ["^1.2.3", "1.2.2", false],
    ["^0.2.3", "0.2.9", true], ["^0.2.3", "0.3.0", false], ["^0.0.3", "0.0.4", false],
    ["^0.0", "0.0.4", true], ["^0", "0.9.0", true],
    ["~1.2.3", "1.2.9", true], ["~1.2.3", "1.3.0", false],
    ["1", "1.9.0", true], ["1.x", "2.0.0", false], ["1.2.*", "1.2.9", true],
    [">=1.2.0 <2", "1.3.0", true], [">=1.2.0 <2", "2.0.0", false],
    [">1.2 <=2.1", "1.3.0", true], [">1.2 <=2.1", "1.2.9", false],
    ["^1 || ^3", "3.1.0", true], ["^1 || ^3", "2.1.0", false],
    ["1.2 - 2.3", "2.3.9", true], ["1.2 - 2.3", "2.4.0", false],
    ["1.2.3-beta.1", "1.2.3-beta.1", true], ["^1.2.3-beta.1", "1.2.3-beta.2", true],
    ["1.2.3-beta.9999999999999999999999999998", "1.2.3-beta.9999999999999999999999999999", false],
    ["^1.2.3-beta.2", "1.2.3-beta.1", false], ["^1.2.3-beta.1", "1.2.4-beta.1", false],
    ["^1.2.3", "1.3.0-beta.1", false], ["*", "1.0.0-beta.1", false],
    ["=v1.2.3+build", "1.2.3+other", true], ["*", "1.0.0", true],
    ["latest", "1.0.0", false], ["^1.0.0", "not-a-version", false], ["1.x.3", "1.0.3", false],
  ] as const)("checks alias range %s against resolved version %s (resolved: %s)", async (range, version, resolved) => {
    write({ dependencies: { alias: `npm:real@${range}` } }, { "node_modules/alias": { name: "real", version, license: "GPL-3.0" } });
    expect(licenseScope(dir).candidates).toEqual([
      { name: "real", version, license: "GPL-3.0", direct: resolved },
      ...resolved ? [] : [unresolvedAlias("alias", "real", range)],
    ]);
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual([`SUP-LICENSE-COPYLEFT-real@${version}`, ...resolved ? [] : ["SUP-LICENSE-00"]]);
    expect(findings[0]?.evidence).toContain(resolved ? "declared in a manifest" : "reached only through the resolved dependency tree");
  });

  describe.each(["MIT", "GPL-3.0"] as const)("%s alias range proof (#2046 B3)", (license) => {
    it.each([
      ["1.2.3-alpha || *", "1.2.3-alpha", false],
      ["^1.2.3-alpha || *", "1.2.3-beta.4", false],
      ["* || ^1.2.3-alpha", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || x", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || ~*", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || ^*", "1.2.3-beta.4", false],
      ["^1.2.3-alpha ||", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || >=0", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || >=0.0.0", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || >=0.0.0 *", "1.2.3-beta.4", false],
      ["^1.2.3-alpha || 0 - *", "1.2.3-beta.4", false],
      ["1 - 3 >=2", "2.0.0", false],
      [">=2 1 - 3", "2.0.0", false],
      ["1 - 3 2 - 4", "2.0.0", false],
      ["1 - 3 *", "2.0.0", false],
      ["^9007199254740991.0.0", "9007199254740991.0.0", false],
      ["~1.9007199254740991.0", "1.9007199254740991.0", false],
      ["<=1.9007199254740991", "1.9007199254740991.0", false],
      [">1.2.3-beta.9999999999999999999999999998", "1.2.3-beta.9999999999999999999999999999", false],
      [`1.2.3-${"a".repeat(256)}`, `1.2.3-${"a".repeat(256)}`, false],
      ["1.2.3", `1.2.3+${"a".repeat(256)}`, false],
      ["1.2.3-alpha", "1.2.3-alpha", true],
      ["^1.2.3-alpha || * >=2", "1.2.3-beta.4", true],
      ["^1.2.3-alpha || >=v0.0.0", "1.2.3-beta.4", true],
      ["^1.2.3-alpha || >=0.0.0-0", "1.2.3-beta.4", true],
      ["1.2.3-alpha || *", "2.0.0", true],
      ["1 - 3", "2.0.0", true],
      ["1 - 3 || ^4", "2.0.0", true],
      ["1.2.3-alpha - 1.2.3-beta.4", "1.2.3-alpha", true],
      ["9007199254740991.0.0", "9007199254740991.0.0", true],
      [">1.2.3-beta.9007199254740990", "1.2.3-beta.9007199254740991", true],
    ] as const)("checks %s at %s (resolved: %s)", async (range, version, resolved) => {
      write({ dependencies: { alias: `npm:real@${range}` } }, { "node_modules/alias": { name: "real", version, license } });
      const scope = licenseScope(dir);
      const findings = await checkLicenseCompliance(scope, { skipRegistry: true });
      expect.soft(scope.candidates).toEqual([
        { name: "real", version, license, direct: resolved },
        ...resolved ? [] : [unresolvedAlias("alias", "real", range)],
      ]);
      expect.soft(findings.map((finding) => finding.id)).toEqual([
        ...license === "GPL-3.0" ? [`SUP-LICENSE-COPYLEFT-real@${version}`] : [],
        ...resolved ? [] : ["SUP-LICENSE-00"],
      ]);
      if (!resolved) expect.soft(findings.find((finding) => finding.id === "SUP-LICENSE-00")?.evidence).toContain("Not assessed: alias");
      if (license === "GPL-3.0") expect(findings[0]?.evidence).toContain(resolved ? "declared in a manifest" : "reached only through the resolved dependency tree");
    });
  });

  it("uses the canonical scoped identity for registry fallback and retains an unresolved alias alongside it", async () => {
    write({ dependencies: { installed: "npm:@actual/pkg@1.0.0", missing: "npm:@actual/pkg@1.0.0" } }, {
      "node_modules/installed": { name: "@actual/pkg", version: "1.0.0" },
    });
    const fetchImpl = vi.fn(async (url: string | URL | Request) => new Response(JSON.stringify({ license: "MIT" }), { status: String(url).endsWith("/missing") ? 404 : 200 }));
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: fetchImpl as typeof fetch });
    expect(fetchImpl.mock.calls.map(([url]) => String(url))).toEqual(["https://registry.npmjs.org/%40actual%2Fpkg/1.0.0"]);
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("Not assessed: missing");
  });

  it.each(["MIT", "GPL-3.0"])("discloses an npm v3 alias with no canonical metadata under %s registry data", async (license) => {
    write({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }, {
      "node_modules/alias": { version: "2.0.0" },
    });
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(await checkLicenseCompliance(scope, { skipRegistry: true })).toEqual(findings);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("alias");
    expect(findings[0]?.evidence).toContain("npm:@actual/pkg@^2.0.0");
    expect(findings[0]?.evidence).toContain("Not assessed:");
  });

  it.each(["MIT", "GPL-3.0"])("discloses a v1 alias descriptor instead of looking up its literal version under %s", async (license) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 1, dependencies: { alias: { version: "npm:@actual/pkg@2.0.0" } } }));
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(await checkLicenseCompliance(scope, { skipRegistry: true })).toEqual(findings);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("Not assessed: alias");
  });

  it.each(["MIT", "GPL-3.0"])("discloses a transitive npm alias without canonical metadata under %s", async (license) => {
    write({ dependencies: { parent: "1.0.0" } }, {
      "node_modules/parent": { version: "1.0.0", license: "MIT", dependencies: { alias: "npm:@actual/pkg@^2.0.0" } },
      "node_modules/parent/node_modules/alias": { version: "2.0.0" },
    });
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(await checkLicenseCompliance(scope, { skipRegistry: true })).toEqual(findings);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("npm:@actual/pkg@^2.0.0");
    expect(findings[0]?.evidence).toContain("owner node_modules/parent");
    expect(findings[0]?.evidence).toContain("Not assessed: alias");
  });

  it("retains explicitly named ordinary identity beside a mismatched root alias declaration", async () => {
    write({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }, {
      "node_modules/alias": { name: "alias", version: "1.0.0", license: "GPL-3.0" },
    });
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-alias@1.0.0", "SUP-LICENSE-00"]);
  });

  it("keeps an ordinary root installation when only a member declares the alias", async () => {
    write({ workspaces: ["packages/*"], dependencies: { alias: "1.0.0" } }, {
      "node_modules/alias": { version: "1.0.0", license: "GPL-3.0" },
    }, { "packages/a": { dependencies: { alias: "npm:@actual/pkg@^2.0.0" } } });
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-alias@1.0.0", "SUP-LICENSE-00"]);
  });

  it.each(["MIT", "GPL-3.0"])("discloses a Yarn alias selector without using its key as a registry coordinate under %s", async (license) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "yarn.lock"), '"alias@npm:@actual/pkg@^2.0.0":\n  version "2.0.0"\n  resolved "https://registry.npmjs.org/@actual/pkg/-/pkg-2.0.0.tgz"\n');
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ name: "@actual/pkg", license }), { status: 200 }));
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: fetchImpl as typeof fetch });
    expect(fetchImpl.mock.calls).toHaveLength(1);
    expect(String(fetchImpl.mock.calls[0]?.[0])).toBe("https://registry.npmjs.org/%40actual%2Fpkg/2.0.0");
    expect(findings.map((finding) => finding.id)).toEqual(license === "GPL-3.0" ? ["SUP-LICENSE-COPYLEFT-@actual/pkg@2.0.0"] : []);
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-LICENSE-COPYLEFT-alias@2.0.0");
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-LICENSE-UNKNOWN-alias@2.0.0");
  });

  it.each([
    { name: "ordinary", descriptor: "npm:^1.0.0", direct: true },
    { name: "ordinary", descriptor: "npm:1.0.0", direct: false },
    { name: "@scope/ordinary", descriptor: "npm:latest", direct: true },
    { name: "@scope/ordinary", descriptor: "npm:~1.0.0", direct: false },
    { name: "ordinary", descriptor: "npm:^1.0.0, ordinary@npm:~1.0.0", direct: true },
    { name: "@scope/ordinary", descriptor: "npm:^1.0.0, @scope/ordinary@npm:~1.0.0", direct: false },
  ])("keeps the selected ordinary Berry license for $name/$descriptor (direct=$direct)", async ({ name, descriptor, direct }) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: direct ? { [name]: "^1.0.0" } : {} }));
    writeFileSync(join(dir, "yarn.lock"), `__metadata:\n  version: 8\n"${name}@${descriptor}":\n  version: 1.0.0\n  resolution: "${name}@npm:1.0.0"\n`);
    const fetchImpl = vi.fn(async (url: string | URL | Request) => new Response(JSON.stringify({
      license: String(url).endsWith("/1.0.0") ? "GPL-3.0" : "MIT",
    }), { status: 200 }));
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl: fetchImpl as typeof fetch });
    expect(fetchImpl.mock.calls.map(([url]) => String(url))).toEqual([`https://registry.npmjs.org/${encodeURIComponent(name)}/1.0.0`]);
    expect(scope.candidates).toEqual([{ name, version: "1.0.0", direct }]);
    expect(findings.map((finding) => finding.id)).toEqual([`SUP-LICENSE-COPYLEFT-${name}@1.0.0`]);
    expect(findings[0]?.evidence).toContain(direct ? "declared in a manifest" : "reached only through the resolved dependency tree");
  });

  it.each([true, false])("keeps the canonical identity of a shorthand classic alias (direct=%s)", async (direct) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: direct ? { alias: "npm:real" } : {} }));
    writeFileSync(join(dir, "yarn.lock"), '"alias@npm:real":\n  version "2.0.0"\n  resolved "https://registry.npmjs.org/real/-/real-2.0.0.tgz"\n');
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }), { status: 200 }));
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl: fetchImpl as typeof fetch });
    expect(fetchImpl.mock.calls).toEqual([["https://registry.npmjs.org/real/2.0.0"]]);
    expect(scope.candidates).toEqual([{ name: "real", version: "2.0.0", direct }]);
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-real@2.0.0"]);
  });

  it("uses Berry's canonical resolution for an npm alias", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "yarn.lock"), '__metadata:\n  version: 8\n"alias@npm:@actual/pkg@^2.0.0":\n  version: 2.0.0\n  resolution: "@actual/pkg@npm:2.0.0"\n');
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ name: "@actual/pkg", license: "GPL-3.0" }), { status: 200 }));
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: fetchImpl as typeof fetch });
    expect(String(fetchImpl.mock.calls[0]?.[0])).toBe("https://registry.npmjs.org/%40actual%2Fpkg/2.0.0");
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-@actual/pkg@2.0.0"]);
  });

  it("discloses a Yarn alias whose selector has no proven canonical resolution", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "yarn.lock"), '"alias@npm:@actual/pkg@^2.0.0":\n  version "2.0.0"\n');
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(await checkLicenseCompliance(scope, { skipRegistry: true })).toEqual(findings);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("npm:@actual/pkg@^2.0.0");
  });

  it("discloses a transitive-only Yarn alias without a proven resolution", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { parent: "1.0.0" } }));
    writeFileSync(join(dir, "yarn.lock"), 'parent@1.0.0:\n  version "1.0.0"\n  dependencies:\n    alias "npm:@actual/pkg@^2.0.0"\n\n"alias@npm:@actual/pkg@^2.0.0":\n  version "2.0.0"\n');
    const fetchImpl = vi.fn(async (url: string | URL | Request) => new Response(JSON.stringify({ license: String(url).includes("/parent/") ? "MIT" : "GPL-3.0" }), { status: 200 })) as unknown as typeof fetch;
    const scope = licenseScope(dir);
    const findings = await checkLicenseCompliance(scope, { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl).toHaveBeenCalledWith("https://registry.npmjs.org/parent/1.0.0");
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("Not assessed: alias");
    expect(findings[0]?.evidence).toContain("npm:@actual/pkg@^2.0.0");
  });

  it("discloses an npm v1 transitive alias descriptor without a published version", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { parent: "1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 1, dependencies: {
      parent: { version: "1.0.0", license: "MIT", dependencies: { alias: { version: "npm:@actual/pkg@2.0.0" } } },
    } }));
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("owner node_modules/parent/node_modules/alias");
  });

  it("discloses a malformed npm alias declaration without classifying its path key", async () => {
    write({ dependencies: { alias: "npm:@actual/pkg@invalid-range" } }, { "node_modules/alias": { version: "2.0.0" } });
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ license: "GPL-3.0" }), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("invalid-range");
  });

  it("keeps pnpm's canonical package key while disclosing unproved alias reach", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\npackages:\n  '@actual/pkg@2.0.0':\n    resolution: {integrity: sha512-x==}\n");
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ name: "@actual/pkg", license: "GPL-3.0" }), { status: 200 }));
    const findings = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: fetchImpl as typeof fetch });
    expect(String(fetchImpl.mock.calls[0]?.[0])).toBe("https://registry.npmjs.org/%40actual%2Fpkg/2.0.0");
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-@actual/pkg@2.0.0", "SUP-LICENSE-00"]);
    expect(findings[1]?.evidence).toContain("Not assessed: alias");
  });

  it("keeps a nested explicitly named ordinary package beside a root alias gap", async () => {
    write({ dependencies: { parent: "1.0.0", alias: "npm:@actual/pkg@^2.0.0" } }, {
      "node_modules/parent": { version: "1.0.0", license: "MIT" },
      "node_modules/parent/node_modules/alias": { name: "alias", version: "1.0.0", license: "GPL-3.0" },
    });
    const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
    expect(findings.map((finding) => finding.id)).toEqual(["SUP-LICENSE-COPYLEFT-alias@1.0.0", "SUP-LICENSE-00"]);
  });
});

// The failure mode that makes an SBOM worse than none: a partial inventory that reads as whole.
describe("completeness is always stated", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sbom-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("claims complete only when a lockfile actually resolved the tree", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2" } } }));
    expect(buildSbom(dir).warning).toBeUndefined();
    expect(bomOf(dir).compositions[0].aggregate).toBe("complete");
  });

  it("degrades to the manifest and says so when there is no lockfile", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { axios: "^1.7.2" }, devDependencies: { vitest: "^3.0.0" } }));
    const { bom, warning } = buildSbom(dir);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- reading the emitted JSON
    const b = bom as any;
    expect(b.components.map((c: { name: string }) => c.name)).toEqual(["axios", "vitest"]);
    expect(b.compositions[0].aggregate).toBe("incomplete");
    expect(warning).toContain("transitive tree is NOT included");
    expect(b.metadata.properties.find((p: { name: string }) => p.name === "harvey:completeness").value).toBe("incomplete");
  });

  it("an unparseable lockfile degrades loudly instead of yielding a thin BOM that looks complete", () => {
    writeFileSync(join(dir, "package-lock.json"), "{ this is not json");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { axios: "^1.7.2" } }));
    const { warning } = buildSbom(dir);
    expect(warning).toContain("package-lock.json is present but Harvey could not extract components");
    expect(bomOf(dir).compositions[0].aggregate).toBe("incomplete");
    expect(collectDependencies(dir).rangeScopes[0]).toMatchObject({ source: "package-lock.json", sourceVersion: "unknown", status: "unreadable", unread: 1, edges: [] });
  });

  it("names shrinkwrap and an unselected sibling lockfile without quietly admitting their ranges", () => {
    const text = JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^2.0.0" } } } });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { direct: "1.0.0" } }));
    writeFileSync(join(dir, "npm-shrinkwrap.json"), text);
    expect(collectDependencies(dir).rangeScopes[0]).toMatchObject({ source: "npm-shrinkwrap.json", format: "npm-shrinkwrap", sourceVersion: "3", status: "present-but-unread", unread: 1, unsupported: 1, edges: [] });
    expect(buildSbom(dir).warning).toContain("npm-shrinkwrap.json are present, but no supported resolved-tree parser selected them");
    writeFileSync(join(dir, "package-lock.json"), text);
    const source = collectDependencies(dir);
    expect(source.rangeScopes.map((scope) => [scope.source, scope.edges.length, scope.unread])).toEqual([
      ["package-lock.json", 1, 0], ["npm-shrinkwrap.json", 0, 1],
    ]);
    expect(source.rangeScopes[1]?.detail).toContain("package-lock.json has precedence");
  });

  it("a lockfile Harvey only partly resolved is INCOMPLETE, however many components it did recover", () => {
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { "node_modules/axios": { version: "1.7.2" }, "node_modules/mystery": {} } }),
    );
    const { warning } = buildSbom(dir);
    expect(warning).toContain("1 of 2 entries could not be resolved");
    expect(bomOf(dir).compositions[0].aggregate).toBe("incomplete");
  });

  it("an empty BOM says it is empty, not that the project has no dependencies", () => {
    const src = collectDependencies(dir);
    expect(src.completeness).toBe("unknown");
    expect(src.note).toContain("not a dependency-free project");
  });

  // GitLab#3278: with no lockfile, a manifest that declares nothing is missing the same input as one that declares
  // something, so it must not read as a step that did not run (which marks M1 partial on the free scorecard).
  it("a package.json with no dependencies and no lockfile is a lockfile never supplied", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "no-deps" }));
    const src = collectDependencies(dir);
    expect(src.lockfileAbsent).toBe(true);
    expect(src.note).not.toContain("no package.json");
    expect(src.note).not.toContain("not listed");
    const license = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: vi.fn() });
    expect(license.map((finding) => finding.coverageClass)).toEqual(["optional-scope"]);
  });

  const coverageRows = async (root = dir): Promise<(string | undefined)[]> => {
    const license = licenseScope(root);
    const findings = await checkLicenseCompliance(license, { fetchImpl: vi.fn(async () => new Response('{"license":"MIT","version":"1.0.0"}')) });
    const scope = supplyChainScopeFinding({ license, treeNames: 0, declaredNames: 0, workspaceInternalNames: [] });
    return [...findings, scope].map((finding) => `${finding.id} ${finding.coverageClass}`);
  };

  // The one case that differs from before GitLab#3278 is a single-package manifest, read in full, declaring nothing under
  // dependencies or devDependencies, with no lockfile. `rows` is the class of both coverage rows; every row marked
  // unchanged was read off src/sbom.ts as it was before the change.
  const dependencyFree = '{"name":"root"}';
  const withOne = '"dependencies":{"a":"1.0.0"}';
  const refusedMember = { "packages/a/package.json": '{"name":"a","dependencies":{"lodash":1}}' };
  it.each<{ shape: string; files: Record<string, string>; links?: Record<string, string>; rows: [string, string] }>([
    { shape: "changed: {name} alone", files: { "package.json": dependencyFree }, rows: ["optional-scope", "optional-scope"] },
    { shape: "changed: optionalDependencies only", files: { "package.json": '{"name":"lib","optionalDependencies":{"a":"1.0.0"}}' }, rows: ["optional-scope", "optional-scope"] },
    { shape: "changed: peerDependencies only", files: { "package.json": '{"name":"lib","peerDependencies":{"a":"1.0.0"}}' }, rows: ["optional-scope", "optional-scope"] },
    { shape: "unchanged: a settings-only pnpm-workspace.yaml and one dependency", files: { "package.json": `{${withOne}}`, "pnpm-workspace.yaml": "onlyBuiltDependencies:\n  - esbuild\n" }, rows: ["optional-scope", "optional-scope"] },
    { shape: 'unchanged: "workspaces":{} and one dependency', files: { "package.json": `{"workspaces":{},${withOne}}` }, rows: ["optional-scope", "optional-scope"] },
    { shape: "unchanged: one valid and one non-string dependency", files: { "package.json": '{"dependencies":{"a":1,"b":"1.0.0"}}' }, rows: ["optional-scope", "optional-scope"] },
    { shape: "unchanged: a non-string range alone", files: { "package.json": '{"dependencies":{"a":1}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: optionalDependencies that is an array", files: { "package.json": '{"optionalDependencies":["a"]}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: peerDependencies that is a string", files: { "package.json": '{"peerDependencies":"a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a dependency-free root and a refused member", files: { "package.json": '{"workspaces":["packages/*"]}', ...refusedMember }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a dependency-free root and an invalid-JSON member", files: { "package.json": '{"workspaces":["packages/*"]}', "packages/a/package.json": "{ not json" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a dependency-free root and an escaping member glob", files: { "package.json": '{"workspaces":["../outside-pkgs/*"]}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: 'unchanged: a dependency-free root with "workspaces":5', files: { "package.json": '{"workspaces":5}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a dependency-free pnpm workspace", files: { "package.json": dependencyFree, "pnpm-workspace.yaml": "packages:\n  - packages/*\n", "packages/a/package.json": '{"name":"a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a dependency-free workspace, all valid", files: { "package.json": '{"workspaces":["packages/*"]}', "packages/a/package.json": '{"name":"a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a member an extglob names", files: { "package.json": '{"workspaces":["p/@(x|y)"]}', "p/x/package.json": '{"name":"x","dependencies":{"a":"1.0.0"}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a member folder called build", files: { "package.json": '{"workspaces":["p/*"]}', "p/build/package.json": '{"name":"b","dependencies":{"a":"1.0.0"}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a member folder called build beside a read one", files: { "package.json": '{"workspaces":["p/*"]}', "p/a/package.json": '{"name":"a"}', "p/build/package.json": '{"name":"b","dependencies":{"a":"1.0.0"}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a member that is a link leaving the audited folder", files: { "package.json": '{"workspaces":["p/*"]}', "../outside/package.json": '{"name":"o","dependencies":{"a":"1.0.0"}}' }, links: { "p/o": "../outside" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: an undeclared nested package", files: { "package.json": dependencyFree, "p/x/package.json": '{"name":"x","dependencies":{"a":"1.0.0"}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: an undeclared nested package with a numeric range", files: { "package.json": dependencyFree, "p/x/package.json": '{"name":"x","dependencies":{"a":1}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a lerna.json repository", files: { "package.json": dependencyFree, "lerna.json": '{"packages":["packages/*"]}', "packages/a/package.json": '{"name":"a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: frontend and backend beside a scripts-only root", files: { "package.json": '{"scripts":{"build":"x"}}', "frontend/package.json": '{"name":"f"}', "backend/package.json": '{"name":"b"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: deno.lock", files: { "package.json": dependencyFree, "deno.lock": "{}" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: shrinkwrap.yaml", files: { "package.json": dependencyFree, "shrinkwrap.yaml": "" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "unchanged: a root file named like a lockfile", files: { "package.json": dependencyFree, "My.Lock": "" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "changed: a nested folder with no package.json", files: { "package.json": dependencyFree, "p/x/index.ts": "", "locks/a.ts": "" }, rows: ["optional-scope", "optional-scope"] },
    // GitLab#3304 moves the next rows back to the answer from before GitLab#3278.
    { shape: "moved back: a package.json inside node_modules only", files: { "package.json": dependencyFree, "node_modules/a/package.json": '{"name":"a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "moved back: a package in a nested node_modules", files: { "package.json": dependencyFree, "src/node_modules/@s/a/package.json": '{"name":"@s/a"}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "moved back: an install record naming a package", files: { "package.json": dependencyFree, "node_modules/.package-lock.json": '{"packages":{"node_modules/a":{"version":"1.0.0"}}}' }, rows: ["core-not-run", "core-not-run"] },
    { shape: "moved back: a folder link inside node_modules", files: { "package.json": dependencyFree, "node_modules/.keep": "", "../outside/package.json": "{}" }, links: { "node_modules/o": "../outside" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "moved back: node_modules that is a folder link", files: { "package.json": dependencyFree, "../outside/a/package.json": "{}" }, links: { node_modules: "../outside" }, rows: ["core-not-run", "core-not-run"] },
    { shape: "changed: a node_modules folder holding no package", files: { "package.json": dependencyFree, "node_modules/.modules.yaml": "" }, rows: ["optional-scope", "optional-scope"] },
  ])("both coverage rows for $shape", async ({ shape, files, links, rows }) => {
    const root = join(dir, "audited");
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    for (const [link, target] of Object.entries(links ?? {})) {
      mkdirSync(dirname(join(root, link)), { recursive: true });
      symlinkSync(join(root, target), join(root, link), "dir");
    }
    expect(await coverageRows(root)).toEqual([`SUP-LICENSE-00 ${rows[0]}`, `SUP-SCOPE-00 ${rows[1]}`]);
    // 235-R2-1: a moved-back row changes its class only; package.json was read, so the note still says what it holds.
    if (shape.startsWith("moved back")) expect(collectDependencies(root).note).toBe(listsNothing());
  });

  const listsNothing = (notListed = ""): string => `package.json lists nothing under dependencies or devDependencies that this inventory reads, and no supported lockfile was read, so the dependency inventory is empty.${notListed} This is an empty BOM, not proof of a dependency-free project.`;
  const installed = { "node_modules/a/package.json": '{"name":"a"}' };
  it.each<{ shape: string; files: Record<string, string>; notListed?: string }>([
    { shape: "an installed package", files: { "package.json": '{"name":"root"}', ...installed } },
    { shape: "an installed package beside an optional dependency", files: { "package.json": '{"optionalDependencies":{"a":"1.0.0"}}', ...installed }, notListed: " Present in package.json and not listed: optionalDependencies (1 entry)." },
    { shape: "an undeclared nested package", files: { "package.json": '{"name":"root"}', "p/x/package.json": '{"name":"x"}' } },
    { shape: "a lerna.json repository", files: { "package.json": '{"name":"root"}', "lerna.json": "{}", "packages/a/package.json": '{"name":"a"}' } },
    { shape: "deno.lock", files: { "package.json": '{"name":"root"}', "deno.lock": "{}" } },
    { shape: "bun.lock", files: { "package.json": '{"name":"root"}', "bun.lock": "" } },
  ])("the SBOM note says package.json was read beside $shape", ({ files, notListed }) => {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
    expect(bomOf(dir).metadata.properties.find((property: { name: string }) => property.name === "harvey:note").value).toBe(listsNothing(notListed));
    expect(collectDependencies(dir).lockfileAbsent).toBeUndefined();
  });

  // 225-R1-1: only dependencies and devDependencies are listed, so the note may not say the manifest declares nothing.
  it.each([
    { shape: "optional only", manifest: { optionalDependencies: { a: "^1.0.0" } }, named: "optionalDependencies (1 entry)" },
    { shape: "peer only", manifest: { peerDependencies: { a: "^1.0.0", b: "^2.0.0" } }, named: "peerDependencies (2 entries)" },
  ])("an empty inventory names what package.json holds and it did not list: $shape", async ({ manifest, named }) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "lib", ...manifest }));
    const { note } = collectDependencies(dir);
    expect(note).toContain("lists nothing under dependencies or devDependencies that this inventory reads");
    expect(note).toContain(`Present in package.json and not listed: ${named}.`);
    const [license] = await checkLicenseCompliance(licenseScope(dir), { fetchImpl: vi.fn(async () => new Response("{}", { status: 404 })) });
    expect(license?.evidence).toContain(named);
    expect(license?.evidence).not.toContain("lists no direct dependency");
    expect(collectDependencies(dir).lockfileAbsent).toBe(true);
  });

  it.each(["bun.lock", "bun.lockb"])("a package.json with no dependencies beside %s has a lockfile that was not read", (lockfile) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "no-deps" }));
    writeFileSync(join(dir, lockfile), "");
    expect(collectDependencies(dir).lockfileAbsent).toBeUndefined();
  });

  it("an unreadable package.json is not reported as a lockfile never supplied", () => {
    writeFileSync(join(dir, "package.json"), "{ not json");
    expect(collectDependencies(dir).lockfileAbsent).toBeUndefined();
  });
});

// GitLab#3288: a lockfile that records no package, beside a manifest that declares nothing, is a whole inventory of nothing.
describe("an empty lockfile of a lone dependency-free package (GitLab#3288)", () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "harvey-empty-lock-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const manifest = '{"name":"x","version":"1.0.0"}';
  const npmLock = (root: object = { name: "x", version: "1.0.0" }, more: object = {}, version = 3): string =>
    JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: version, requires: true, packages: { "": root, ...more } });
  const pnpmLock = "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .: {}\n";
  const yarnHeader = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n";
  const npm = { "package.json": manifest, "package-lock.json": npmLock() };
  const pnpm = { "package.json": manifest, "pnpm-lock.yaml": pnpmLock };
  const yarn = { "package.json": manifest, "yarn.lock": yarnHeader };
  const nested = { "p/x/package.json": '{"name":"n","dependencies":{"a":"1.0.0"}}' };

  const read = async (root: string): Promise<string> => {
    const license = licenseScope(root);
    const findings = await checkLicenseCompliance(license, { fetchImpl: vi.fn(async () => new Response('{"license":"MIT","version":"1.0.0"}')) });
    const scope = supplyChainScopeFinding({ license, treeNames: 0, declaredNames: 0, workspaceInternalNames: [] });
    const { completeness, source, components } = collectDependencies(root);
    return `${completeness} ${source} ${components.length} license=${findings.map((finding) => finding.coverageClass).join() || "none"} scope=${scope.coverageClass}`;
  };
  const write = (files: Record<string, string>, links: Record<string, string> = {}): string => {
    const root = join(dir, "audited");
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    for (const [link, target] of Object.entries(links)) symlinkSync(join(root, target), join(root, link));
    return root;
  };
  const whole = (lockfile: string): string => `complete ${lockfile} 0 license=none scope=method-limit`;

  // A yarn lockfile of exactly `bytes`, valid at any size: comment lines only.
  const yarnOfSize = (bytes: number): string => `${yarnHeader}#${"x".repeat(bytes - yarnHeader.length - 2)}\n`;
  it.each<{ shape: string; files: Record<string, string>; links?: Record<string, string>; lockfile: string }>([
    { shape: "npm lockfile 3", files: npm, lockfile: "package-lock.json" },
    { shape: "npm lockfile 2", files: { ...npm, "package-lock.json": npmLock({ name: "x" }, {}, 2) }, lockfile: "package-lock.json" },
    { shape: "pnpm 9", files: pnpm, lockfile: "pnpm-lock.yaml" },
    { shape: "yarn v1", files: yarn, lockfile: "yarn.lock" },
    { shape: "yarn v1 with CRLF line ends", files: { ...yarn, "yarn.lock": yarnHeader.replaceAll("\n", "\r\n") }, lockfile: "yarn.lock" },
    { shape: "empty sections written out, with sources and an installed lockfile", files: { ...npm, "package.json": '{"name":"x","dependencies":{},"devDependencies":{},"optionalDependencies":{},"peerDependencies":{}}', "src/a.ts": "", "node_modules/.package-lock.json": "{}" }, lockfile: "package-lock.json" },
    { shape: "bundleDependencies as an empty array", files: { ...npm, "package.json": '{"name":"x","bundleDependencies":[]}' }, lockfile: "package-lock.json" },
    { shape: "bundledDependencies false", files: { ...yarn, "package.json": '{"name":"x","bundledDependencies":false}' }, lockfile: "yarn.lock" },
    { shape: "a node_modules folder holding no package", files: { ...pnpm, "node_modules/.modules.yaml": "" }, lockfile: "pnpm-lock.yaml" },
    { shape: "a link to a file", files: { ...npm, "src/a.ts": "" }, links: { "src/b.ts": "src/a.ts" }, lockfile: "package-lock.json" },
    { shape: "a lockfile of exactly 8192 bytes", files: { ...yarn, "yarn.lock": yarnOfSize(8192) }, lockfile: "yarn.lock" },
    { shape: "a .zip outside .yarn", files: { ...npm, "dist/app.zip": "" }, lockfile: "package-lock.json" },
    { shape: "a file named tarball.txt", files: { ...yarn, "docs/tarball.txt": "" }, lockfile: "yarn.lock" },
    { shape: "a vendor folder holding plain source", files: { ...pnpm, "vendor/lib.js": "export const one = 1;", "third_party/x.js": "" }, lockfile: "pnpm-lock.yaml" },
  ])("reads $shape as a complete inventory of zero packages", async ({ files, links, lockfile }) => {
    const root = write(files, links);
    expect(await read(root)).toBe(whole(lockfile));
    const bom = bomOf(root);
    expect(bom.compositions[0].aggregate).toBe("complete");
    expect(bom.components).toEqual([]);
  });

  // Each value below is what src/sbom.ts gave before GitLab#3288, read by running this table against that file.
  const stepNotRun = "incomplete package.json 0 license=core-not-run scope=core-not-run";
  const oneDeclared = "incomplete package.json 1 license=core-not-run scope=core-not-run";
  const otherLockfile = (lockfile: string): Record<string, string> => ({ [lockfile]: "{}" });
  it.each<{ shape: string; files: Record<string, string>; links?: Record<string, string>; main: string }>([
    { shape: "a package inside node_modules", files: { ...npm, "node_modules/left-pad/package.json": '{"name":"left-pad","version":"1.3.0"}', "src/a.js": 'require("left-pad");' }, main: stepNotRun },
    { shape: "a package inside a nested node_modules", files: { ...yarn, "src/node_modules/evil/package.json": '{"name":"evil","dependencies":{"a":"1.0.0"}}' }, main: stepNotRun },
    { shape: "a package inside Node_Modules, in that letter case", files: { ...pnpm, "a/Node_Modules/b/c/package.json": "{}" }, main: stepNotRun },
    { shape: "an install record naming a package", files: { ...npm, "node_modules/.package-lock.json": '{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}' }, main: stepNotRun },
    { shape: "bundleDependencies naming a package", files: { ...npm, "package.json": '{"name":"x","bundleDependencies":["left-pad"]}' }, main: stepNotRun },
    { shape: "bundledDependencies naming a package", files: { ...yarn, "package.json": '{"name":"x","bundledDependencies":["left-pad"]}' }, main: stepNotRun },
    { shape: "bundleDependencies true", files: { ...pnpm, "package.json": '{"name":"x","bundleDependencies":true}' }, main: stepNotRun },
    { shape: "a folder link into the tree", files: { ...npm, "src/a.ts": "" }, links: { alias: "src" }, main: stepNotRun },
    { shape: "a folder link leaving the tree", files: { ...npm, "../outside/package.json": '{"name":"o","dependencies":{"a":"1.0.0"}}' }, links: { vendor: "../outside" }, main: stepNotRun },
    { shape: "a folder link inside node_modules", files: { ...npm, "node_modules/.keep": "", "../outside/package.json": "{}" }, links: { "node_modules/o": "../outside" }, main: stepNotRun },
    { shape: "a link to nothing", files: npm, links: { gone: "nowhere" }, main: stepNotRun },
    { shape: "deno.json beside it", files: { ...npm, "deno.json": "{}" }, main: stepNotRun },
    { shape: "deno.jsonc in a subfolder", files: { ...yarn, "a/deno.jsonc": "{}" }, main: stepNotRun },
    { shape: "bower.json beside it", files: { ...pnpm, "bower.json": "{}" }, main: stepNotRun },
    { shape: ".gitmodules beside it", files: { ...npm, ".gitmodules": "" }, main: stepNotRun },
    { shape: "a vendored .tgz", files: { ...yarn, "vendor/a-1.0.0.tgz": "" }, main: stepNotRun },
    { shape: ".pnp.cjs beside it", files: { ...yarn, ".pnp.cjs": "" }, main: stepNotRun },
    { shape: ".pnp.js beside it", files: { ...yarn, ".pnp.js": "" }, main: stepNotRun },
    { shape: ".pnp.data.json in a subfolder", files: { ...yarn, "a/.pnp.data.json": "{}" }, main: stepNotRun },
    { shape: ".pnp.loader.mjs beside it", files: { ...yarn, ".pnp.loader.mjs": "" }, main: stepNotRun },
    { shape: "a Yarn cache zip", files: { ...yarn, ".yarn/cache/left-pad-npm-1.3.0-0123456789.zip": "" }, main: stepNotRun },
    { shape: "a .Yarn folder in a subfolder", files: { ...npm, "a/.Yarn/releases/y.cjs": "" }, main: stepNotRun },
    { shape: "a vendored .tar.gz", files: { ...yarn, "vendor/left-pad-1.3.0.tar.gz": "" }, main: stepNotRun },
    { shape: "a vendored .tar", files: { ...npm, "vendor/left-pad-1.3.0.tar": "" }, main: stepNotRun },
    { shape: "a .tgz inside node_modules", files: { ...npm, "node_modules/.cache/left-pad-1.3.0.tgz": "" }, main: stepNotRun },
    { shape: "a Bower install record", files: { ...pnpm, "public/jquery/.bower.json": "{}" }, main: stepNotRun },
    { shape: "a bower_components folder", files: { ...pnpm, "bower_components/jquery/jquery.js": "" }, main: stepNotRun },
    { shape: "a jspm_packages folder", files: { ...npm, "jspm_packages/npm/a@1.0.0/a.js": "" }, main: stepNotRun },
    { shape: "a web_modules folder in a subfolder", files: { ...npm, "public/web_modules/a.js": "" }, main: stepNotRun },
    { shape: "a lockfile of 8193 bytes", files: { ...yarn, "yarn.lock": yarnOfSize(8193) }, main: stepNotRun },
    { shape: "a nested package nothing declares", files: { ...npm, ...nested }, main: stepNotRun },
    { shape: "a workspaces key", files: { ...npm, "package.json": '{"name":"x","workspaces":[]}' }, main: stepNotRun },
    { shape: "an empty workspaces object", files: { ...yarn, "package.json": '{"name":"x","workspaces":{}}' }, main: stepNotRun },
    { shape: "a pnpm-workspace.yaml", files: { ...pnpm, "pnpm-workspace.yaml": "packages:\n  - p/*\n" }, main: stepNotRun },
    { shape: "a second lockfile (yarn)", files: { ...npm, "yarn.lock": yarnHeader }, main: stepNotRun },
    { shape: "a second lockfile (bun)", files: { ...npm, ...otherLockfile("bun.lock") }, main: stepNotRun },
    { shape: "npm-shrinkwrap.json beside it", files: { ...npm, ...otherLockfile("npm-shrinkwrap.json") }, main: stepNotRun },
    { shape: "deno.lock beside it", files: { ...npm, ...otherLockfile("deno.lock") }, main: stepNotRun },
    { shape: "a lockfile in a folder with no package.json", files: { ...npm, "api/yarn.lock": yarnHeader }, main: stepNotRun },
    { shape: "npm: a package the manifest does not declare", files: { ...npm, "package-lock.json": npmLock({ name: "x" }, { "node_modules/a": { version: "1.0.0" } }) }, main: "complete package-lock.json 1 license=none scope=method-limit" },
    { shape: "npm: the root entry records a dependency", files: { ...npm, "package-lock.json": npmLock({ dependencies: { a: "1.0.0" } }) }, main: stepNotRun },
    { shape: "npm: a link entry", files: { ...npm, "package-lock.json": npmLock({ name: "x" }, { "node_modules/a": { link: true, resolved: "a" } }) }, main: "complete package-lock.json 0 license=none scope=method-limit" },
    { shape: "npm: a key this reader does not know", files: { ...npm, "package-lock.json": '{"lockfileVersion":3,"packages":{"":{}},"other":1}' }, main: stepNotRun },
    { shape: "npm: lockfile 1", files: { ...npm, "package-lock.json": '{"lockfileVersion":1}' }, main: stepNotRun },
    { shape: "npm: lockfile 4", files: { ...npm, "package-lock.json": npmLock({}, {}, 4) }, main: stepNotRun },
    { shape: "npm: no packages map", files: { ...npm, "package-lock.json": '{"lockfileVersion":3}' }, main: stepNotRun },
    { shape: "npm: not JSON", files: { ...npm, "package-lock.json": "{ not json" }, main: stepNotRun },
    { shape: "npm: zero bytes", files: { ...npm, "package-lock.json": "" }, main: stepNotRun },
    { shape: "pnpm: lockfile 6", files: { ...pnpm, "pnpm-lock.yaml": pnpmLock.replace("9.0", "6.0") }, main: stepNotRun },
    { shape: "pnpm: cut off after the importer's key", files: { ...pnpm, "pnpm-lock.yaml": pnpmLock.replace(" {}", "") }, main: stepNotRun },
    { shape: "pnpm: cut off before the importers", files: { ...pnpm, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n" }, main: stepNotRun },
    { shape: "pnpm: a second importer", files: { ...pnpm, "pnpm-lock.yaml": `${pnpmLock}\n  p/x: {}\n` }, main: stepNotRun },
    { shape: "pnpm: a key this reader does not know", files: { ...pnpm, "pnpm-lock.yaml": `${pnpmLock}\noverrides:\n  a: 1.0.0\n` }, main: stepNotRun },
    { shape: "pnpm: not YAML", files: { ...pnpm, "pnpm-lock.yaml": "importers: [\n" }, main: stepNotRun },
    { shape: "pnpm: zero bytes", files: { ...pnpm, "pnpm-lock.yaml": "" }, main: stepNotRun },
    { shape: "yarn: zero bytes", files: { ...yarn, "yarn.lock": "" }, main: stepNotRun },
    { shape: "yarn: cut off inside the header", files: { ...yarn, "yarn.lock": yarnHeader.slice(0, 80) }, main: stepNotRun },
    { shape: "yarn: comments without the version line", files: { ...yarn, "yarn.lock": "# nothing\n" }, main: stepNotRun },
    { shape: "yarn: a line that is no comment", files: { ...yarn, "yarn.lock": `${yarnHeader}<<<<<<< HEAD\n` }, main: stepNotRun },
    { shape: "yarn: Berry metadata with no entry", files: { ...yarn, "yarn.lock": "__metadata:\n  version: 8\n" }, main: stepNotRun },
    { shape: "a declared dependency the lockfile lacks", files: { ...npm, "package.json": '{"dependencies":{"a":"1.0.0"}}' }, main: oneDeclared },
    { shape: "a declared devDependency the lockfile lacks", files: { ...yarn, "package.json": '{"devDependencies":{"a":"1.0.0"}}' }, main: oneDeclared },
    { shape: "a declared optionalDependency the lockfile lacks", files: { ...npm, "package.json": '{"optionalDependencies":{"a":"1.0.0"}}' }, main: stepNotRun },
    { shape: "a declared peerDependency the lockfile lacks", files: { ...pnpm, "package.json": '{"peerDependencies":{"a":"1.0.0"}}' }, main: stepNotRun },
    { shape: "a dependency section that is not an object", files: { ...npm, "package.json": '{"dependencies":[]}' }, main: stepNotRun },
    { shape: "a manifest that is not JSON", files: { ...npm, "package.json": "{ not json" }, main: stepNotRun },
    { shape: "no manifest", files: { "package-lock.json": npmLock() }, main: stepNotRun },
    { shape: "a lockfile that is a link inside the tree", files: { "package.json": manifest, "kept/lock.json": npmLock() }, links: { "package-lock.json": "kept/lock.json" }, main: stepNotRun },
    { shape: "a lockfile link that leaves the tree", files: { "package.json": manifest, "../outside.json": npmLock() }, links: { "package-lock.json": "../outside.json" }, main: stepNotRun },
    { shape: "a dangling lockfile link", files: { "package.json": manifest }, links: { "package-lock.json": "gone.json" }, main: "unknown (none) 0 license=core-not-run scope=core-not-run" },
  ])("leaves the earlier answer for $shape", async ({ files, links, main }) => {
    expect(await read(write(files, links))).toBe(main);
  });
});

describe("CycloneDX independent export contract (#2059, #2078)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- this deliberately consumes serialized, untrusted CycloneDX before schema validation.
  const serializedBom = (dir: string): any => JSON.parse(JSON.stringify(buildSbom(dir, {
    targetName: "contract-fixture",
    timestamp: "2026-09-25T00:00:00.000Z",
  }).bom));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- independent consumer accepts malformed documents for negative controls.
  const propertyValues = (bom: any, name: string): string[] => bom.metadata.properties
    .filter((property: { name: string }) => property.name === name)
    .map((property: { value: string }) => property.value);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- independent consumer accepts malformed documents for negative controls.
  const unresolved = (bom: any): string[] => propertyValues(bom, "harvey:unresolved-alias");
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- independent consumer accepts malformed documents for negative controls.
  const referenceErrors = (bom: any): string[] => {
    const refs = new Set<string>([
      bom.metadata?.component?.["bom-ref"],
      ...(bom.components ?? []).map((component: { "bom-ref"?: string }) => component["bom-ref"]),
    ].filter((value): value is string => typeof value === "string"));
    return (bom.compositions ?? []).flatMap((composition: { dependencies?: string[] }, index: number) =>
      (composition.dependencies ?? []).filter((ref) => !refs.has(ref)).map((ref) => `compositions[${index}] -> ${ref}`));
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- independent consumer accepts malformed documents for negative controls.
  const identityErrors = (bom: any): string[] => [
    ...(bom.$schema === "http://cyclonedx.org/schema/bom-1.5.schema.json" ? [] : ["unexpected schema identity"]),
    ...(bom.bomFormat === "CycloneDX" ? [] : ["unexpected BOM format"]),
    ...(bom.specVersion === "1.5" ? [] : ["unexpected CycloneDX version"]),
  ];

  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "harvey-sbom-contract-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it.each([
    ["UNLICENSED", { license: { name: "UNLICENSED" } }],
    ["Proprietary", { license: { name: "Proprietary" } }],
    ["LicenseRef-Internal", { expression: "LicenseRef-Internal" }],
    ["DocumentRef-Internal:LicenseRef-Custom", { expression: "DocumentRef-Internal:LicenseRef-Custom" }],
    ["GPL-2.0-only WITH Classpath-exception-2.0", { expression: "GPL-2.0-only WITH Classpath-exception-2.0" }],
    ["MIT WITH Not-An-Exception", { license: { name: "MIT WITH Not-An-Exception" } }],
    ["SEE LICENSE IN LICENSE.txt", { license: { name: "SEE LICENSE IN LICENSE.txt" } }],
    ["MIT OR", { license: { name: "MIT OR" } }],
    ["MadeUp AND MIT", { license: { name: "MadeUp AND MIT" } }],
    ["MIT", { license: { id: "MIT" } }],
    ["(MIT OR Apache-2.0)", { expression: "(MIT OR Apache-2.0)" }],
    ["MIT AND (Apache-2.0 OR BSD-3-Clause)", { expression: "MIT AND (Apache-2.0 OR BSD-3-Clause)" }],
  ])("preserves license label %s in the schema-admitted field", (license, expected) => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/a": { version: "1.0.0", license },
      "node_modules/sibling": { version: "2.0.0", license: "ISC" },
    } }));
    const bom = serializedBom(dir);
    expect(validateCycloneDx15(bom)).toMatchObject({ valid: true, errors: [] });
    expect(bom.components.find((component: { name: string }) => component.name === "a").licenses).toEqual([expected]);
    expect(bom.components.find((component: { name: string }) => component.name === "sibling").licenses).toEqual([{ license: { id: "ISC" } }]);
    expect(propertyValues(bom, "harvey:license-coverage")).toEqual(["2/2 components carry a license from package-lock.json"]);
  });

  it.each([
    ["npm v3 root", () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
        "": { dependencies: { alias: "npm:@actual/pkg@^2.0.0" } },
        "node_modules/alias": { version: "2.0.0" },
      } }));
    }],
    ["npm v1 descriptor", () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 1, dependencies: {
        alias: { version: "npm:@actual/pkg@2.0.0" },
      } }));
    }],
    ["npm v3 lock-only transitive", () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { parent: "1.0.0" } }));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
        "": { dependencies: { parent: "1.0.0" } },
        "node_modules/parent": { version: "1.0.0", dependencies: { alias: "npm:@actual/pkg@^2.0.0" } },
        "node_modules/parent/node_modules/alias": { version: "2.0.0" },
      } }));
    }],
    ["Yarn lock-only selector", () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { parent: "1.0.0" } }));
      writeFileSync(join(dir, "yarn.lock"), 'parent@1.0.0:\n  version "1.0.0"\n\n"alias@npm:@actual/pkg@^2.0.0":\n  version "2.0.0"\n');
    }],
  ] as const)("does not publish an unrelated purl for an unresolved %s alias", (_label, arrange) => {
    arrange();
    const { bom, warning } = buildSbom(dir, { targetName: "alias-contract", timestamp: "2026-09-25T00:00:00.000Z" });
    const serialized = JSON.parse(JSON.stringify(bom));
    expect(serialized.components.some((component: { name: string }) => component.name === "alias")).toBe(false);
    expect(JSON.stringify(serialized)).not.toContain("pkg:npm/alias@");
    expect(unresolved(serialized).join("\n")).toContain("@actual/pkg");
    expect(unresolved(serialized).join("\n")).toContain("unproved");
    expect(serialized.compositions[0].aggregate).toBe("incomplete");
    expect(warning).toContain("@actual/pkg");
    expect(validateCycloneDx15(serialized)).toMatchObject({ valid: true, errors: [] });
  });

  it.each([
    ["ordinary npm package", { dependencies: { ordinary: "1.0.0" } }, { "": { dependencies: { ordinary: "1.0.0" } }, "node_modules/ordinary": { version: "1.0.0" } }, "ordinary"],
    ["proved npm alias", { dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }, { "": { dependencies: { alias: "npm:@actual/pkg@^2.0.0" } }, "node_modules/alias": { name: "@actual/pkg", version: "2.0.0" } }, "@actual/pkg"],
  ] as const)("preserves the canonical identity for a %s", (_label, manifest, packages, expected) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
    const bom = serializedBom(dir);
    expect(bom.components.map((component: { name: string }) => component.name)).toEqual([expected]);
    expect(bom.components[0].purl).toContain(expected.replace(/^@/, "%40"));
    expect(unresolved(bom)).toEqual([]);
    expect(bom.compositions[0].aggregate).toBe("complete");
  });

  it("validates a serialized full BOM with the pinned official 1.5 schema and independently checks its digest", () => {
    const bytes = Buffer.from("independent digest fixture", "utf8");
    const digest = createHash("sha256").update(bytes).digest();
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/hashed": { version: "1.0.0", license: "MIT", integrity: `sha256-${digest.toString("base64")}` },
    } }));
    const bom = serializedBom(dir);
    expect(validateCycloneDx15(bom)).toMatchObject({ valid: true, errors: [] });
    const hash = bom.components[0].hashes[0];
    expect(hash).toEqual({ alg: "SHA-256", content: createHash("sha256").update(bytes).digest("hex") });
    expect(hash.content).toMatch(/^[a-f0-9]{64}$/);
    expect(referenceErrors(bom)).toEqual([]);
  });

  it.each(["sha512-3q2+7w==", "sha256-not-base64!!", "sha384-"])("omits malformed or wrong-length integrity %s and reports zero hash coverage", (integrity) => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/bad-hash": { version: "1.0.0", integrity },
    } }));
    const bom = serializedBom(dir);
    expect(bom.components[0].hashes).toBeUndefined();
    expect(propertyValues(bom, "harvey:hash-coverage")).toEqual(["0/1 components carry a valid integrity hash from package-lock.json"]);
    expect(validateCycloneDx15(bom)).toMatchObject({ valid: true, errors: [] });
  });

  it("validates an empty BOM and rejects schema and reference corruption through independent consumers", () => {
    const bom = serializedBom(dir);
    expect(validateCycloneDx15(bom)).toMatchObject({ valid: true, errors: [] });
    expect(identityErrors(bom)).toEqual([]);
    expect(referenceErrors(bom)).toEqual([]);
    const badVersion = structuredClone(bom);
    badVersion.specVersion = "9.9";
    expect(identityErrors(badVersion)).toContain("unexpected CycloneDX version");
    const badFormat = structuredClone(bom);
    badFormat.bomFormat = "not-CycloneDX";
    expect(validateCycloneDx15(badFormat).valid).toBe(false);
    const badReference = structuredClone(bom);
    badReference.compositions[0].dependencies = ["missing-component"];
    expect(referenceErrors(badReference)).toEqual(["compositions[0] -> missing-component"]);
  });
});

const INTEGRITY = "resolution: {integrity: sha512-x}";
const pnpmFile = (version: string, ...entries: string[]): string => [`lockfileVersion: '${version}'`, "packages:", ...entries, ""].join("\n");
const withPnpmLock = <T>(text: string, read: (dir: string) => T): T => {
  const dir = mkdtempSync(join(tmpdir(), "sbom-pnpm-entry-"));
  writeFileSync(join(dir, "pnpm-lock.yaml"), text);
  const done = (): void => rmSync(dir, { recursive: true, force: true });
  const result = read(dir);
  if (result instanceof Promise) return result.finally(done) as T;
  done();
  return result;
};

describe("a pnpm packages: entry written inline (GitLab#4156)", () => {
  const key = (version: string, id: string): string => (version === "6.0" ? `/${id}` : id);

  it.each(["6.0", "9.0"])("is listed with its integrity in lockfile %s, in either order", (version) => {
    const block = [`  ${key(version, "clean@4.0.0")}:`, `    ${INTEGRITY}`];
    const inline = `  ${key(version, "plain@2.0.0")}: {${INTEGRITY}}`;
    for (const entries of [[...block, inline], [inline, ...block]]) {
      const parsed = parsePnpmLock(pnpmFile(version, ...entries));
      expect(parsed.components.map(({ name, integrity }) => [name, integrity]).sort()).toEqual([["clean", "sha512-x"], ["plain", "sha512-x"]]);
      expect(parsed.unmatched).toBe(0);
    }
  });

  it.each<[string, string[]]>([
    ["over several lines", ["  plain@2.0.0: {", `    ${INTEGRITY}}`]],
    ["on the line under its key", ["  plain@2.0.0:", `    {${INTEGRITY}}`]],
    ["in block style under a key with a comment", ["  plain@2.0.0: # note", `    ${INTEGRITY}`]],
    ["at four spaces of indent", ["    plain@2.0.0:", `        ${INTEGRITY}`]],
  ])("is listed when written %s", (_shape, entries) => {
    expect(parsePnpmLock(pnpmFile("9.0", ...entries))).toMatchObject({ components: [{ name: "plain", version: "2.0.0" }], unmatched: 0 });
  });

  it.each(["6.0", "9.0"])("reads an inline source entry in lockfile %s, listed with a release and counted as unread without one", (version) => {
    const source = "resolution: {tarball: https://example.com/a.tgz}";
    const text = pnpmFile(version,
      `  'a@https://example.com/a.tgz': {name: a, version: 1.0.0, ${source}}`,
      `  'b@https://example.com/b.tgz': {name: b, ${source}}`);
    expect(parsePnpmLock(text)).toMatchObject({ components: [{ name: "a", version: "1.0.0" }], sourceComponents: 1, unmatched: 1 });
  });

  it("marks a lockfile that is not YAML incomplete, since only its block entries can be read", () => {
    const text = pnpmFile("9.0", "  clean@4.0.0:", `    ${INTEGRITY}`, `  plain@2.0.0: {${INTEGRITY}`);
    expect(withPnpmLock(text, (dir) => collectDependencies(dir))).toMatchObject({
      components: [{ name: "clean" }], completeness: "incomplete", note: expect.stringContaining("pnpm-lock.yaml was not read as YAML because it does not parse"),
    });
  });
});

describe("a pnpm entry that states another package than its key (GitLab#4166)", () => {
  const PEER = "(@types/react@18.3.3)";
  const entry = (version: string, peer: string, ...stated: string[]): string =>
    pnpmFile(version, `  ${version === "6.0" ? "/" : ""}plain@2.0.0${peer}:`, `    ${INTEGRITY}`, ...stated.map((line) => `    ${line}`));

  it.each(["6.0", "9.0"].flatMap((version) => ["", PEER].flatMap((peer) =>
    [["name: next"], ["version: 14.0.0"], ["name: next", "version: 14.0.0"]].map((stated): [string, string, string[]] => [version, peer, stated]))))(
    "is incomplete and named in lockfile %s with peer context '%s' stating %j", (version, peer, stated) => {
      const inventory = withPnpmLock(entry(version, peer, ...stated), (dir) => collectDependencies(dir));
      expect(inventory).toMatchObject({ components: [{ name: "plain", version: "2.0.0" }], completeness: "incomplete" });
      expect(inventory.note).toContain("1 of 1 entries");
      expect(inventory.note).toContain("plain@2.0.0 (pnpm-lock.yaml line 3)");
    });

  it.each(["", PEER])("stays complete with peer context '%s' when the entry states what its key states", (peer) => {
    const inventory = withPnpmLock(entry("6.0", peer, "name: plain", "version: 2.0.0"), (dir) => collectDependencies(dir));
    expect(inventory.completeness).toBe("complete");
  });

  it("reads a lockfile 5 version line without the key's peer suffix as the same release", () => {
    const text = pnpmFile("5.4", "  /plain/2.0.0_react@18.3.3:", `    ${INTEGRITY}`, "    version: 2.0.0");
    expect(parsePnpmLock(text).unmatched).toBe(0);
  });

  it("names ten of many such entries, counts the rest, and counts one identity once across peer contexts", () => {
    const entries = Array.from({ length: 12 }, (_, i) => [`  p${i}@1.0.0:`, "    name: other"]).flat();
    const inventory = withPnpmLock(pnpmFile("9.0", ...entries, "  p0@1.0.0(q@1.0.0):", "    name: other"), (dir) => collectDependencies(dir));
    expect(inventory.note).toContain("12 of 12 entries");
    expect(inventory.note).toContain("p9@1.0.0 (pnpm-lock.yaml line ");
    expect(inventory.note).not.toContain("p10@1.0.0");
    expect(inventory.note).toContain("and 2 more");
  });

  it("names only the entry that contradicts its key, whichever side of an agreeing one it is on", () => {
    const agreeing = ["  real@1.0.0:", "    name: real"];
    const contradicting = ["  plain@2.0.0:", "    name: next"];
    for (const entries of [[...agreeing, ...contradicting], [...contradicting, ...agreeing]]) {
      const parsed = parsePnpmLock(pnpmFile("9.0", ...entries));
      expect(parsed.unmatched).toBe(1);
      expect(parsed.conflicting).toEqual([expect.stringMatching(/^plain@2\.0\.0 /)]);
    }
  });

  it("names the entry in the rendered client document", async () => {
    const html = await withPnpmLock(entry("6.0", "", "name: next", "version: 14.0.0"), async (dir) => {
      const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
      const meta = { client: "Acme", subtitle: "s", date: "2026-01-01", commit: "abc1234", auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o" };
      return buildHtml(assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta));
    });
    expect(html).toContain("plain@2.0.0 (pnpm-lock.yaml line 3)");
  });
});

describe("a pnpm lockfile whose aliases expand past the bounds (563-S1-1)", () => {
  const LONG = `1.0.0-${"a".repeat(100_000)}`;
  const REASON = "its YAML aliases or structure are outside what Harvey reads";
  const source = (i: number, version: string): string[] => [`  s${i}@https://example.com/${i}.tgz:`, `    name: s${i}`, `    version: ${version}`, `    resolution: {tarball: https://example.com/${i}.tgz}`];
  const shared = (...first: string[]): string => pnpmFile("9.0", ...first, ...source(0, `&v ${LONG}`), ...Array.from({ length: 89 }, (_, i) => source(i + 1, "*v")).flat());

  it.each<[string, string[]]>([["no component at all", []], ["a block entry beside them", ["  clean@4.0.0:", `    ${INTEGRITY}`]]])(
    "is incomplete, names the reason and writes an SBOM no larger than about the file, with %s", (_shape, first) => {
      const text = shared(...first);
      const [inventory, sbom] = withPnpmLock(text, (dir) => [collectDependencies(dir), JSON.stringify(buildSbom(dir).bom)] as const);
      expect(inventory.completeness).toBe("incomplete");
      expect(inventory.note).toContain(REASON);
      expect(sbom).toContain(REASON);
      expect(sbom.length).toBeLessThan(text.length);
    });

  it("names the reason in the rendered client document", async () => {
    const html = await withPnpmLock(shared(), async (dir) => {
      const findings = await checkLicenseCompliance(licenseScope(dir), { skipRegistry: true });
      const meta = { client: "Acme", subtitle: "s", date: "2026-01-01", commit: "abc1234", auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o" };
      return buildHtml(assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta));
    });
    expect(html).toContain(REASON);
  });

  // 563-S2-1: a short anchor, set again to a long string inside a tagged list, which the walk must see as the parser does.
  const tagged = (directive: string[], tag: string): string => [
    ...directive, "lockfileVersion: '9.0'", "x: &v 1.0.0", `y: ${tag}`, `  - k: &v ${LONG}`, "packages:",
    ...Array.from({ length: 90 }, (_, i) => source(i, "*v")).flat(), "",
  ].join("\n");

  it.each<[string, string[], string]>([
    ["an !!omap list", [], "!!omap"],
    ["a !!pairs list", [], "!!pairs"],
    ["an !!omap list in a %YAML 1.1 file", ["%YAML 1.1", "---"], "!!omap"],
  ])("is refused when an anchor is redefined inside %s", (_shape, directive, tag) => {
    const text = tagged(directive, tag);
    const [parsed, sbom] = withPnpmLock(text, (dir) => [parsePnpmLock(text), JSON.stringify(buildSbom(dir).bom)] as const);
    expect(parsed.notRead).toBe("aliases");
    expect(sbom.length).toBeLessThanOrEqual(text.length);
  });

  it("states no figure the file does not break, when one short anchor is used 101 times", () => {
    const text = pnpmFile("9.0", ...source(0, "&v 1.0.0"), ...Array.from({ length: 101 }, (_, i) => source(i + 1, "*v")).flat());
    const note = withPnpmLock(text, (dir) => collectDependencies(dir)).note;
    expect(note).toContain(REASON);
    expect(note).not.toMatch(/10000|256 KiB|repeats more/);
  });

  it("does not follow aliased link: values in the importers section", () => {
    const importers = Array.from({ length: 90 }, (_, i) => `      l${i}: {specifier: 'workspace:*', version: ${i === 0 ? `&v 'link:${"a/".repeat(50_000)}'` : "*v"}}`);
    const text = ["lockfileVersion: '9.0'", "importers:", "  .:", "    dependencies:", ...importers, "packages:", "  clean@4.0.0:", `    ${INTEGRITY}`, ""].join("\n");
    const parsed = parsePnpmLock(text);
    expect(parsed).toMatchObject({ installations: [], notRead: "aliases" });
  });

  it("reads a lockfile whose aliases stay within the bounds", () => {
    const text = pnpmFile("9.0", ...source(0, "&v 1.0.0"), ...source(1, "*v"));
    expect(parsePnpmLock(text)).toMatchObject({ components: [{ name: "s0", version: "1.0.0" }, { name: "s1", version: "1.0.0" }], unmatched: 0 });
    expect(parsePnpmLock(text).notRead).toBeUndefined();
  });
});
