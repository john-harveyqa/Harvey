import { describe, expect, it } from "vitest";
import { lockfileArtifactSources } from "./lockfile-artifact-source.js";

// GitLab #1509: an OSV row is high only when its lockfile entry is an npm registry artifact with an
// integrity hash. Each case below is one way a lockfile records a source; a registry entry maps to
// undefined (eligible for high), anything else to the reason that keeps its rows at review.
const REGISTRY = (name: string, version: string) => `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
const packageLock = (packages: Record<string, Record<string, unknown>>) => JSON.stringify({ name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, ...packages } });

describe("lockfileArtifactSources: package-lock.json v2/v3", () => {
  const sources = lockfileArtifactSources("package-lock.json", packageLock({
    "node_modules/registry": { version: "1.0.0", resolved: REGISTRY("registry", "1.0.0"), integrity: "sha512-a" },
    "node_modules/@scope/pkg": { version: "2.0.0", resolved: REGISTRY("@scope/pkg", "2.0.0"), integrity: "sha512-b" },
    "node_modules/from-repo": { version: "4.17.11", resolved: "git+ssh://git@github.com/lodash/lodash.git#0843bd46ef805dd03c0c8d804630804f3ba0ca3c" },
    "node_modules/url-tarball": { version: "1.2.5", resolved: "https://example.com/forks/minimist-1.2.5-patched.tgz", integrity: "sha512-c" },
    "node_modules/file-tarball": { version: "4.17.11", resolved: "file:vendor/lodash-4.17.11.tgz", integrity: "sha512-d" },
    "node_modules/unrecorded": { version: "0.0.0-synthetic", dev: true },
    "node_modules/no-integrity": { version: "1.0.0", resolved: REGISTRY("no-integrity", "1.0.0") },
    "node_modules/misnamed": { version: "1.0.0", resolved: REGISTRY("other", "1.0.0"), integrity: "sha512-e" },
    "node_modules/registry/node_modules/bundled": { version: "3.0.0", inBundle: true },
    "node_modules/workspace-link": { resolved: "packages/lib", link: true },
  }))!;

  it("accepts a registry.npmjs.org tarball of this exact name and version with an integrity hash", () => {
    expect(sources.has("registry@1.0.0")).toBe(true);
    expect(sources.get("registry@1.0.0")).toBeUndefined();
    expect(sources.has("@scope/pkg@2.0.0")).toBe(true);
    expect(sources.get("@scope/pkg@2.0.0")).toBeUndefined();
  });

  it.each([
    ["from-repo@4.17.11", "fetched from a git repository (github.com), not the npm registry; recorded with no integrity hash"],
    ["url-tarball@1.2.5", "fetched from https://example.com, a URL outside the npm registry"],
    ["file-tarball@4.17.11", "fetched from a local file (file:), not the npm registry"],
    ["unrecorded@0.0.0-synthetic", "recorded with no resolved source; recorded with no integrity hash"],
    ["no-integrity@1.0.0", "recorded with no integrity hash"],
    ["misnamed@1.0.0", "fetched from a registry tarball (registry.npmjs.org) whose path does not name misnamed@1.0.0"],
    ["bundled@3.0.0", "recorded with no resolved source (bundled inside its parent's tarball); recorded with no integrity hash"],
  ])("keeps %s at review: %s", (identity, reason) => {
    expect(sources.get(identity)).toBe(reason);
  });

  it("skips workspace links, which are first-party code, not fetched packages", () => {
    expect([...sources.keys()].some((key) => key.startsWith("workspace-link@"))).toBe(false);
  });

  it("holds an identity at review when any of its entries is not a registry artifact", () => {
    const mixed = lockfileArtifactSources("package-lock.json", packageLock({
      "node_modules/lodash": { version: "4.17.11", resolved: REGISTRY("lodash", "4.17.11"), integrity: "sha512-a" },
      "node_modules/x/node_modules/lodash": { version: "4.17.11", resolved: "file:vendor/lodash-4.17.11.tgz", integrity: "sha512-b" },
    }))!;
    expect(mixed.get("lodash@4.17.11")).toBe("fetched from a local file (file:), not the npm registry");
  });
});

describe("lockfileArtifactSources: package-lock.json v1", () => {
  it("reads resolved and integrity from the nested dependencies tree", () => {
    const sources = lockfileArtifactSources("package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: {
      registry: { version: "1.0.0", resolved: REGISTRY("registry", "1.0.0"), integrity: "sha512-a", dependencies: {
        nested: { version: "2.0.0", resolved: "https://codeload.github.com/o/nested/tar.gz/abc", integrity: "sha512-b" },
      } },
    } }))!;
    expect(sources.get("registry@1.0.0")).toBeUndefined();
    expect(sources.has("registry@1.0.0")).toBe(true);
    expect(sources.get("nested@2.0.0")).toBe("fetched from https://codeload.github.com, a URL outside the npm registry");
  });
});

describe("lockfileArtifactSources: yarn.lock", () => {
  it("classic: a registry.yarnpkg.com tarball with an integrity hash is a registry artifact", () => {
    const sources = lockfileArtifactSources("yarn.lock", [
      "# yarn lockfile v1",
      "",
      "lodash@^4.17.11:",
      '  version "4.17.11"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.11.tgz#3a1b2c"',
      "  integrity sha512-a",
      "",
      'minimist@https://example.com/minimist-1.2.5.tgz:',
      '  version "1.2.5"',
      '  resolved "https://example.com/minimist-1.2.5.tgz"',
      "  integrity sha512-b",
      "",
      "old@^1.0.0:",
      '  version "1.0.0"',
      '  resolved "https://registry.yarnpkg.com/old/-/old-1.0.0.tgz#ff"',
      "",
      '"alias@npm:real@^2.0.0":',
      '  version "2.0.0"',
      '  resolved "https://registry.yarnpkg.com/real/-/real-2.0.0.tgz#aa"',
      "  integrity sha512-c",
      "",
    ].join("\n"))!;
    expect(sources.has("lodash@4.17.11")).toBe(true);
    expect(sources.get("lodash@4.17.11")).toBeUndefined();
    expect(sources.get("minimist@1.2.5")).toBe("fetched from https://example.com, a URL outside the npm registry");
    expect(sources.get("old@1.0.0")).toBe("recorded with no integrity hash");
    // The alias resolves real's registry tarball, and real is the package osv-scanner reports.
    expect(sources.has("real@2.0.0")).toBe(true);
    expect(sources.get("real@2.0.0")).toBeUndefined();
  });

  it("Berry: an npm: resolution with a checksum is a registry artifact; other protocols are not", () => {
    const sources = lockfileArtifactSources("yarn.lock", [
      "__metadata:",
      "  version: 8",
      "  cacheKey: 10c0",
      "",
      '"lodash@npm:^4.17.11":',
      "  version: 4.17.11",
      '  resolution: "lodash@npm:4.17.11"',
      "  checksum: 10c0/abc",
      "  languageName: node",
      "",
      '"minimist@https://github.com/o/minimist.git#commit=abc":',
      "  version: 1.2.5",
      '  resolution: "minimist@https://github.com/o/minimist.git#commit=abc"',
      "",
      '"braces@patch:braces@npm%3A2.3.2#~/.yarn/patches/braces.patch":',
      "  version: 2.3.2",
      '  resolution: "braces@patch:braces@npm%3A2.3.2#~/.yarn/patches/braces.patch::version=2.3.2&hash=1"',
      "  checksum: 10c0/def",
      "",
      '"vendored@file:./vendor/vendored-1.0.0.tgz::locator=fixture%40workspace%3A.":',
      "  version: 1.0.0",
      '  resolution: "vendored@file:./vendor/vendored-1.0.0.tgz::locator=fixture%40workspace%3A."',
      "  checksum: 10c0/123",
      "",
      '"nochecksum@npm:^1.0.0":',
      "  version: 1.0.0",
      '  resolution: "nochecksum@npm:1.0.0"',
      "",
    ].join("\n"))!;
    expect(sources.has("lodash@4.17.11")).toBe(true);
    expect(sources.get("lodash@4.17.11")).toBeUndefined();
    expect(sources.get("minimist@1.2.5")).toBe("fetched from https://github.com, a URL outside the npm registry; recorded with no checksum");
    expect(sources.get("braces@2.3.2")).toBe("a Yarn patch: resolution, which modifies the published package");
    expect(sources.get("vendored@1.0.0")).toBe("fetched from a local file (file:), not the npm registry");
    expect(sources.get("nochecksum@1.0.0")).toBe("recorded with no checksum");
  });
});

describe("lockfileArtifactSources: pnpm-lock.yaml", () => {
  const lock = (packages: string, header = "lockfileVersion: '9.0'\n") => `${header}\npackages:\n\n${packages}\n`;

  it("accepts an integrity-only resolution (the registry protocol) and refuses every other source", () => {
    const sources = lockfileArtifactSources("pnpm-lock.yaml", lock([
      "  lodash@4.17.11:",
      "    resolution: {integrity: sha512-a}",
      "",
      "  minimist@1.2.5:",
      "    resolution: {tarball: https://example.com/minimist-1.2.5.tgz}",
      "",
      "  fromrepo@1.0.0:",
      "    resolution: {commit: 0843bd4, repo: https://github.com/o/fromrepo.git, type: git}",
      "",
      "  localdir@1.0.0:",
      "    resolution: {directory: vendor/localdir, type: directory}",
      "",
      "  vendored@2.0.0:",
      "    resolution: {integrity: sha512-b, tarball: file:vendor/vendored-2.0.0.tgz}",
      "",
      "  explicit@3.0.0:",
      "    resolution: {integrity: sha512-c, tarball: 'https://registry.npmjs.org/explicit/-/explicit-3.0.0.tgz'}",
      "",
      "  unknown@4.0.0:",
      "    resolution: {integrity: sha512-d, path: somewhere}",
      "",
      "  noresolution@5.0.0:",
      "    engines: {node: '>=8'}",
    ].join("\n")))!;
    expect(sources.has("lodash@4.17.11")).toBe(true);
    expect(sources.get("lodash@4.17.11")).toBeUndefined();
    expect(sources.has("explicit@3.0.0")).toBe(true);
    expect(sources.get("explicit@3.0.0")).toBeUndefined();
    expect(sources.get("minimist@1.2.5")).toBe("fetched from https://example.com, a URL outside the npm registry; recorded with no integrity hash");
    expect(sources.get("fromrepo@1.0.0")).toBe("fetched from a git repository (github.com), not the npm registry; recorded with no integrity hash");
    expect(sources.get("localdir@1.0.0")).toBe("linked from a local directory, not fetched from the npm registry; recorded with no integrity hash");
    expect(sources.get("vendored@2.0.0")).toBe("fetched from a local file (file:), not the npm registry");
    expect(sources.get("unknown@4.0.0")).toBe("recorded with a resolution Harvey does not recognise (integrity, path)");
    expect(sources.get("noresolution@5.0.0")).toBe("recorded with no resolution; recorded with no integrity hash");
  });

  it("reads v5 and v6 keys, and accepts a tarball on the registry the lockfile itself declares", () => {
    const v5 = lockfileArtifactSources("pnpm-lock.yaml", lock([
      "  /lodash/4.17.11:",
      "    resolution: {integrity: sha512-a}",
      "",
      "  /@scope/pkg/1.0.0:",
      "    resolution: {integrity: sha512-b, tarball: https://npm.example.com/@scope/pkg/-/pkg-1.0.0.tgz}",
    ].join("\n"), "lockfileVersion: 5.3\nregistry: https://npm.example.com\n"))!;
    expect(v5.has("lodash@4.17.11")).toBe(true);
    expect(v5.get("lodash@4.17.11")).toBeUndefined();
    expect(v5.has("@scope/pkg@1.0.0")).toBe(true);
    expect(v5.get("@scope/pkg@1.0.0")).toBeUndefined();
    const v6 = lockfileArtifactSources("pnpm-lock.yaml", lock("  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: sha512-a}", "lockfileVersion: '6.0'\n"))!;
    expect(v6.has("react-dom@18.2.0")).toBe(true);
    expect(v6.get("react-dom@18.2.0")).toBeUndefined();
  });

  it("refuses the same tarball when no registry is declared", () => {
    const sources = lockfileArtifactSources("pnpm-lock.yaml", lock("  /@scope/pkg/1.0.0:\n    resolution: {integrity: sha512-b, tarball: https://npm.example.com/@scope/pkg/-/pkg-1.0.0.tgz}", "lockfileVersion: 5.3\n"))!;
    expect(sources.get("@scope/pkg@1.0.0")).toBe("fetched from https://npm.example.com, a URL outside the npm registry");
  });
});

describe("lockfileArtifactSources: what establishes no source", () => {
  it("returns undefined for an unparseable lockfile or a format it does not read", () => {
    expect(lockfileArtifactSources("package-lock.json", "{not json")).toBeUndefined();
    expect(lockfileArtifactSources("pnpm-lock.yaml", "- just\n- a list\n")).toBeUndefined();
    expect(lockfileArtifactSources("bun.lockb", "binary")).toBeUndefined();
  });
});
