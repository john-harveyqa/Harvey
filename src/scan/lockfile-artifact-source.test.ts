import { describe, expect, it } from "vitest";
import { lockfileArtifactSources, registryArtifactProvenance, type ArtifactEvidence } from "./lockfile-artifact-source.js";
import { RegistryIntegrityAbort, type RegistryIntegritySource } from "./registry-integrity.js";

// GitLab #1509, re-ruled by #1544: an OSV row is high only when its lockfile entry is the npm
// registry's artifact BY CONTENT — the integrity hash the lockfile recorded equals the registry's
// published dist.integrity, whichever server delivered it. lockfileArtifactSources reads what each
// format records; registryArtifactProvenance compares it with the registry.
const REGISTRY = (name: string, version: string) => `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
const MIRROR = (name: string, version: string) => `https://artifactory.example.com/artifactory/api/npm/npm-remote/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
const packageLock = (packages: Record<string, Record<string, unknown>>) => JSON.stringify({ name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, ...packages } });

/** A registry that publishes `published[name@version]` (null: not published) and records each lookup. */
function registry(published: Record<string, string | null>): RegistryIntegritySource & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    provenance: "read from a test registry",
    async publishedIntegrity(name, version) {
      asked.push(`${name}@${version}`);
      if (!Object.hasOwn(published, `${name}@${version}`)) throw new Error(`HTTP 503 for ${name}@${version}`);
      return published[`${name}@${version}`]!;
    },
  };
}

describe("lockfileArtifactSources: package-lock.json v2/v3", () => {
  const sources = lockfileArtifactSources("package-lock.json", packageLock({
    "node_modules/registry": { version: "1.0.0", resolved: REGISTRY("registry", "1.0.0"), integrity: "sha512-a" },
    "node_modules/@scope/pkg": { version: "2.0.0", resolved: MIRROR("@scope/pkg", "2.0.0"), integrity: "sha512-b" },
    "node_modules/from-repo": { version: "4.17.11", resolved: "git+ssh://git@github.com/lodash/lodash.git#0843bd46ef805dd03c0c8d804630804f3ba0ca3c" },
    "node_modules/url-tarball": { version: "1.2.5", resolved: "https://example.com/forks/minimist-1.2.5-patched.tgz", integrity: "sha512-c" },
    "node_modules/file-tarball": { version: "4.17.11", resolved: "file:vendor/lodash-4.17.11.tgz", integrity: "sha512-d" },
    "node_modules/omitted-resolved": { version: "3.0.0", integrity: "sha512-e" },
    "node_modules/unrecorded": { version: "0.0.0-synthetic", dev: true },
    "node_modules/no-integrity": { version: "1.0.0", resolved: MIRROR("no-integrity", "1.0.0") },
    "node_modules/registry/node_modules/bundled": { version: "3.0.0", inBundle: true },
    "node_modules/workspace-link": { resolved: "packages/lib", link: true },
  }))!;

  it("records the integrity hash of every entry that has one, whatever host or file delivered it", () => {
    expect(sources.get("registry@1.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-a", from: "https://registry.npmjs.org" }]);
    expect(sources.get("@scope/pkg@2.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-b", from: "https://artifactory.example.com" }]);
    expect(sources.get("url-tarball@1.2.5")).toEqual([{ kind: "integrity", integrity: "sha512-c", from: "https://example.com" }]);
    expect(sources.get("file-tarball@4.17.11")).toEqual([{ kind: "integrity", integrity: "sha512-d", from: "a local file (file:)" }]);
    // npm's omit-lockfile-registry-resolved writes no `resolved`; the hash still says what is installed.
    expect(sources.get("omitted-resolved@3.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-e" }]);
  });

  it.each([
    ["from-repo@4.17.11", "recorded with no integrity hash (fetched from a git repository (github.com)), so its bytes are not established as the npm registry's"],
    ["unrecorded@0.0.0-synthetic", "recorded with no integrity hash and no resolved source, so its bytes are not established as the npm registry's"],
    ["no-integrity@1.0.0", "recorded with no integrity hash (fetched from https://artifactory.example.com), so its bytes are not established as the npm registry's"],
    ["bundled@3.0.0", "recorded with no integrity hash (bundled inside its parent's tarball), so its bytes are not established as the npm registry's"],
  ])("records %s as a gap: %s", (identity, reason) => {
    expect(sources.get(identity)).toEqual([{ kind: "gap", reason }]);
  });

  it("skips workspace links, which are first-party code, not fetched packages", () => {
    expect([...sources.keys()].some((key) => key.startsWith("workspace-link@"))).toBe(false);
  });

  it("keeps every distinct entry of an identity, so each must be the registry artifact", () => {
    const mixed = lockfileArtifactSources("package-lock.json", packageLock({
      "node_modules/lodash": { version: "4.17.11", resolved: REGISTRY("lodash", "4.17.11"), integrity: "sha512-a" },
      "node_modules/x/node_modules/lodash": { version: "4.17.11", resolved: "file:vendor/lodash-4.17.11.tgz", integrity: "sha512-b" },
      "node_modules/y/node_modules/lodash": { version: "4.17.11", resolved: REGISTRY("lodash", "4.17.11"), integrity: "sha512-a" },
    }))!;
    expect(mixed.get("lodash@4.17.11")).toEqual([
      { kind: "integrity", integrity: "sha512-a", from: "https://registry.npmjs.org" },
      { kind: "integrity", integrity: "sha512-b", from: "a local file (file:)" },
    ]);
  });
});

describe("lockfileArtifactSources: package-lock.json v1", () => {
  it("reads resolved and integrity from the nested dependencies tree", () => {
    const sources = lockfileArtifactSources("package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: {
      registry: { version: "1.0.0", resolved: REGISTRY("registry", "1.0.0"), integrity: "sha512-a", dependencies: {
        nested: { version: "2.0.0", resolved: "https://codeload.github.com/o/nested/tar.gz/abc" },
      } },
    } }))!;
    expect(sources.get("registry@1.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-a", from: "https://registry.npmjs.org" }]);
    expect(sources.get("nested@2.0.0")).toEqual([{ kind: "gap", reason: "recorded with no integrity hash (fetched from https://codeload.github.com), so its bytes are not established as the npm registry's" }]);
  });
});

describe("lockfileArtifactSources: yarn.lock", () => {
  it("classic: records each entry's integrity, mirror or not, and names an alias by its tarball", () => {
    const sources = lockfileArtifactSources("yarn.lock", [
      "# yarn lockfile v1",
      "",
      "lodash@^4.17.11:",
      '  version "4.17.11"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.11.tgz#3a1b2c"',
      "  integrity sha512-a",
      "",
      "minimist@1.2.5:",
      '  version "1.2.5"',
      '  resolved "https://nexus.example.com/repository/npm-proxy/minimist/-/minimist-1.2.5.tgz#67d6"',
      "  integrity sha512-b",
      "",
      "old@^1.0.0:",
      '  version "1.0.0"',
      '  resolved "https://registry.yarnpkg.com/old/-/old-1.0.0.tgz#ff"',
      "",
      '"alias@npm:real@^2.0.0":',
      '  version "2.0.0"',
      '  resolved "https://nexus.example.com/repository/npm-proxy/real/-/real-2.0.0.tgz#aa"',
      "  integrity sha512-c",
      "",
    ].join("\n"))!;
    expect(sources.get("lodash@4.17.11")).toEqual([{ kind: "integrity", integrity: "sha512-a", from: "https://registry.yarnpkg.com" }]);
    expect(sources.get("minimist@1.2.5")).toEqual([{ kind: "integrity", integrity: "sha512-b", from: "https://nexus.example.com" }]);
    expect(sources.get("old@1.0.0")).toEqual([{ kind: "gap", reason: "recorded with no integrity hash (fetched from https://registry.yarnpkg.com), so its bytes are not established as the npm registry's" }]);
    // The alias resolves real's tarball (on a mirror), and real is the package osv-scanner reports.
    expect(sources.get("real@2.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-c", from: "https://nexus.example.com" }]);
  });

  it("Berry: an npm: resolution with a checksum keeps the current rule, marked for disclosure; other protocols are gaps", () => {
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
    expect(sources.get("lodash@4.17.11")).toEqual([{ kind: "yarn-berry" }]);
    expect(sources.get("minimist@1.2.5")).toEqual([{ kind: "gap", reason: "resolved from https://github.com, not an npm: registry resolution, and Yarn Berry records no hash comparable with the registry's dist.integrity" }]);
    expect(sources.get("braces@2.3.2")).toEqual([{ kind: "gap", reason: "a Yarn patch: resolution, which modifies the published package" }]);
    expect(sources.get("vendored@1.0.0")).toEqual([{ kind: "gap", reason: "resolved from a local file (file:), not an npm: registry resolution, and Yarn Berry records no hash comparable with the registry's dist.integrity" }]);
    expect(sources.get("nochecksum@1.0.0")).toEqual([{ kind: "gap", reason: "recorded with no checksum, so its bytes are not established as the npm registry's" }]);
  });
});

describe("lockfileArtifactSources: pnpm-lock.yaml", () => {
  const lock = (packages: string, header = "lockfileVersion: '9.0'\n") => `${header}\npackages:\n\n${packages}\n`;

  it("records the integrity of an integrity-only resolution and of a tarball on any host", () => {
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
      "  mirrored@3.0.0:",
      "    resolution: {integrity: sha512-c, tarball: 'https://verdaccio.example.com/mirrored/-/mirrored-3.0.0.tgz'}",
      "",
      "  noresolution@5.0.0:",
      "    engines: {node: '>=8'}",
    ].join("\n")))!;
    expect(sources.get("lodash@4.17.11")).toEqual([{ kind: "integrity", integrity: "sha512-a" }]);
    expect(sources.get("vendored@2.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-b", from: "a local file (file:)" }]);
    expect(sources.get("mirrored@3.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-c", from: "https://verdaccio.example.com" }]);
    expect(sources.get("minimist@1.2.5")).toEqual([{ kind: "gap", reason: "recorded with no integrity hash (fetched from https://example.com), so its bytes are not established as the npm registry's" }]);
    expect(sources.get("fromrepo@1.0.0")).toEqual([{ kind: "gap", reason: "recorded with no integrity hash (fetched from a git repository (github.com)), so its bytes are not established as the npm registry's" }]);
    expect(sources.get("localdir@1.0.0")).toEqual([{ kind: "gap", reason: "linked from a local directory, not fetched as a package" }]);
    expect(sources.get("noresolution@5.0.0")).toEqual([{ kind: "gap", reason: "recorded with no resolution, so its bytes are not established as the npm registry's" }]);
  });

  it("reads v5 and v6 keys", () => {
    const v5 = lockfileArtifactSources("pnpm-lock.yaml", lock("  /lodash/4.17.11:\n    resolution: {integrity: sha512-a}\n\n  /@scope/pkg/1.0.0:\n    resolution: {integrity: sha512-b}", "lockfileVersion: 5.3\n"))!;
    expect(v5.get("lodash@4.17.11")).toEqual([{ kind: "integrity", integrity: "sha512-a" }]);
    expect(v5.get("@scope/pkg@1.0.0")).toEqual([{ kind: "integrity", integrity: "sha512-b" }]);
    const v6 = lockfileArtifactSources("pnpm-lock.yaml", lock("  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: sha512-a}", "lockfileVersion: '6.0'\n"))!;
    expect(v6.get("react-dom@18.2.0")).toEqual([{ kind: "integrity", integrity: "sha512-a" }]);
  });

  // #1545: v9 keys a source entry by its source, with `version:` beside it.
  it("reads v9 git and tarball keys by their scope-aware prefix and version:, and keeps a registry + git pair of one identity at review", async () => {
    const sources = lockfileArtifactSources("pnpm-lock.yaml", lock([
      "  lodash@4.17.11:",
      "    resolution: {integrity: sha512-registry}",
      "",
      "  lodash@git+https://github.com/o/lodash.git#0843bd4:",
      "    resolution: {commit: 0843bd4, repo: https://github.com/o/lodash.git, type: git}",
      "    version: 4.17.11",
      "",
      "  '@scope/pkg@https://codeload.github.com/o/pkg/tar.gz/abc':",
      "    resolution: {tarball: https://codeload.github.com/o/pkg/tar.gz/abc}",
      "    version: 2.0.0",
    ].join("\n")))!;
    expect(sources.get("lodash@4.17.11")).toEqual([
      { kind: "integrity", integrity: "sha512-registry" },
      { kind: "gap", reason: "recorded with no integrity hash (fetched from a git repository (github.com)), so its bytes are not established as the npm registry's" },
    ]);
    expect(sources.get("@scope/pkg@2.0.0")).toEqual([{ kind: "gap", reason: "recorded with no integrity hash (fetched from https://codeload.github.com), so its bytes are not established as the npm registry's" }]);
    const verdict = await registryArtifactProvenance(sources.get("lodash@4.17.11")!, "lodash", "4.17.11", registry({ "lodash@4.17.11": "sha512-registry" }));
    expect(verdict).toEqual({ gap: expect.stringContaining("fetched from a git repository (github.com)") });
  });

  // #1545 gap 2 was closed by #1544: the declared `registry:` host no longer classifies anything, content does.
  it("ignores a declared registry: host, so an http:// one cannot make its tarball the registry artifact", async () => {
    const sources = lockfileArtifactSources("pnpm-lock.yaml", lock("  lodash@4.17.11:\n    resolution: {tarball: http://evil.example/lodash/-/lodash-4.17.11.tgz}", "lockfileVersion: '9.0'\nregistry: http://evil.example\n"))!;
    const verdict = await registryArtifactProvenance(sources.get("lodash@4.17.11")!, "lodash", "4.17.11", registry({ "lodash@4.17.11": "sha512-registry" }));
    expect(verdict).toEqual({ gap: expect.stringContaining("recorded with no integrity hash (fetched from http://evil.example)") });
  });
});

describe("lockfileArtifactSources: what establishes no source", () => {
  it("returns undefined for an unparseable lockfile or a format it does not read", () => {
    expect(lockfileArtifactSources("package-lock.json", "{not json")).toBeUndefined();
    expect(lockfileArtifactSources("pnpm-lock.yaml", "- just\n- a list\n")).toBeUndefined();
    expect(lockfileArtifactSources("bun.lockb", "binary")).toBeUndefined();
  });
});

// #1544 acceptance, criterion by criterion, at the comparison itself. Each `it` fails if its branch
// is reverted: a host check restored, a mismatch accepted, a failed lookup or missing hash accepted,
// or a Berry checksum treated as a matching integrity.
describe("registryArtifactProvenance: content, not host (#1544)", () => {
  const integrity = (value: string, from?: string): ArtifactEvidence => ({ kind: "integrity", integrity: value, ...(from ? { from } : {}) });

  it("criterion 1: a private-mirror entry whose integrity equals the registry's is the registry artifact", async () => {
    const npm = registry({ "lodash@4.17.11": "sha512-registry" });
    for (const evidence of [
      integrity("sha512-registry", "https://artifactory.example.com"), // package-lock / yarn classic on a mirror
      integrity("sha512-registry"), // pnpm integrity-only
      integrity("sha512-registry", "a local file (file:)"),
    ]) {
      expect(await registryArtifactProvenance([evidence], "lodash", "4.17.11", npm)).toEqual({ basis: "its recorded integrity equals the npm registry's published dist.integrity for lodash@4.17.11, read from a test registry" });
    }
  });

  it("criterion 2: the same name@version with a different integrity stays review and names both hashes", async () => {
    const verdict = await registryArtifactProvenance([integrity("sha512-patched", "https://artifactory.example.com")], "minimist", "1.2.5", registry({ "minimist@1.2.5": "sha512-registry" }));
    expect(verdict).toEqual({ gap: "recorded with integrity sha512-patched (fetched from https://artifactory.example.com), which differs from the npm registry's published dist.integrity for minimist@1.2.5 (sha512-registry): the same name and version with different bytes, such as a fork or an internally patched build" });
  });

  it("criterion 3: a failed lookup, an unpublished version, a run with no registry, or no hash stays review", async () => {
    const failed = await registryArtifactProvenance([integrity("sha512-a")], "down", "1.0.0", registry({}));
    expect(failed).toEqual({ gap: "recorded with integrity sha512-a, which was not compared with the npm registry's published dist.integrity for down@1.0.0 because the lookup failed: HTTP 503 for down@1.0.0" });
    const unpublished = await registryArtifactProvenance([integrity("sha512-a")], "lodash", "4.17.11-internal.1", registry({ "lodash@4.17.11-internal.1": null }));
    expect(unpublished).toEqual({ gap: "recorded with integrity sha512-a, but the npm registry publishes no lodash@4.17.11-internal.1 to compare it with (read from a test registry), so it is not established as a registry artifact" });
    const offline = await registryArtifactProvenance([integrity("sha512-a")], "lodash", "4.17.11", { unavailable: "this run makes no network requests" });
    expect(offline).toEqual({ gap: "recorded with integrity sha512-a, which was not compared with the npm registry's published dist.integrity for lodash@4.17.11 because this run makes no network requests" });
    const missing = await registryArtifactProvenance([{ kind: "gap", reason: "recorded with no integrity hash" }], "lodash", "4.17.11", registry({ "lodash@4.17.11": "sha512-a" }));
    expect(missing).toEqual({ gap: "recorded with no integrity hash" });
  });

  it("criterion 4: a Yarn Berry checksum is never compared, and the basis says so", async () => {
    const npm = registry({});
    const verdict = await registryArtifactProvenance([{ kind: "yarn-berry" }], "minimist", "1.2.5", npm);
    expect(verdict).toEqual({ basis: expect.stringContaining("Berry's checksum hashes Yarn's own cache archive, a different format from the npm registry's dist.integrity, so its bytes were not compared with the registry's") });
    expect(npm.asked).toEqual([]);
  });

  it("holds an identity at review when any one of its entries differs, and asks the registry once", async () => {
    const npm = registry({ "lodash@4.17.11": "sha512-registry" });
    const verdict = await registryArtifactProvenance([integrity("sha512-registry"), integrity("sha512-vendored", "a local file (file:)")], "lodash", "4.17.11", npm);
    expect(verdict).toEqual({ gap: expect.stringContaining("recorded with integrity sha512-vendored (fetched from a local file (file:)), which differs") });
    expect(npm.asked).toEqual(["lodash@4.17.11"]);
  });

  it("compares SRI hashes by algorithm: a shared one decides, and none shared is not a match", async () => {
    const npm = registry({ "a@1.0.0": "sha512-registry" });
    expect(await registryArtifactProvenance([integrity("sha1-old sha512-registry")], "a", "1.0.0", npm)).toHaveProperty("basis");
    expect(await registryArtifactProvenance([integrity("sha512-registry?opt")], "a", "1.0.0", npm)).toHaveProperty("basis");
    expect(await registryArtifactProvenance([integrity("sha1-old")], "a", "1.0.0", npm)).toEqual({ gap: "recorded with integrity sha1-old, which shares no hash algorithm with the npm registry's published dist.integrity for a@1.0.0 (sha512-registry), so the two were not compared" });
  });

  it("lets a stale committed snapshot abort the run instead of becoming a review row", async () => {
    const stale: RegistryIntegritySource = { provenance: "snapshot", publishedIntegrity: async () => { throw new RegistryIntegrityAbort("snapshot has no entry"); } };
    await expect(registryArtifactProvenance([integrity("sha512-a")], "a", "1.0.0", stale)).rejects.toThrow("snapshot has no entry");
  });
});
