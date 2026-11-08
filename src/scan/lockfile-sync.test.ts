import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inventoryOsvInputs, lockfileSyncUnits } from "./dependencies.js";
import { DEPENDENCY_DETECTORS } from "./mechanical-dependency-registry.js";
import { checkLockfileSync } from "./supply-chain.js";

// GitLab #1719: a direct dependency the manifest declares and the covering lockfile does not record.
const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function target(files: Record<string, string | object>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-lock-sync-"));
  dirs.push(dir);
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), typeof body === "string" ? body : JSON.stringify(body));
  }
  return dir;
}

const rows = (files: Record<string, string | object>) => {
  const dir = target(files);
  return checkLockfileSync(lockfileSyncUnits(dir, inventoryOsvInputs(dir)));
};
const names = (files: Record<string, string | object>): string[] => rows(files).map((row) => row.id).sort();

const npmLock = (...recorded: string[]) => ({
  name: "app", lockfileVersion: 3, requires: true,
  packages: { "": { name: "app" }, ...Object.fromEntries(recorded.map((name) => [`node_modules/${name}`, { version: "1.0.0", resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz` }])) },
});

// The producer lives in supply-chain.ts, whose default fixture file is supply-chain.test.ts. Without the
// override in the registry its evidence silently becomes a structured exception, with every test green.
describe("lockfile-sync registry evidence", () => {
  it("names this file as its positive fixture and benign twin", () => {
    const producer = DEPENDENCY_DETECTORS.find((detector) => detector.id === "lockfile-sync")!;
    for (const evidence of [producer.positiveFixture, producer.benignTwin]) {
      expect(evidence.status).toBe("covered");
      expect(evidence.path).toBe("src/scan/lockfile-sync.test.ts");
    }
  });
});

describe("lockfile-sync producer", () => {
  it("names the package, the manifest and the lockfile for a declared dependency the lockfile does not record", () => {
    const [row, ...rest] = rows({ "package.json": { name: "app", dependencies: { ms: "^2.1.3", jsonwebtoken: "^9.0.2" } }, "package-lock.json": npmLock("ms") });
    expect(rest).toEqual([]);
    expect(row).toMatchObject({ id: "SUP-LOCKFILE-DRIFT-package.json#jsonwebtoken", location: "package.json", taxonomy: "Lockfile out of sync with manifest", precisionTier: "high", severity: "Medium" });
    expect(row!.evidence).toContain("package.json declares jsonwebtoken `^9.0.2` in dependencies, but package-lock.json has no entry for it");
    expect(row!.impact).toContain("does not describe what an install of package.json produces");
    expect(row!.impact).toContain("rest on an unlocked version");
  });

  it("is silent when the lockfile records every declared dependency (the benign twin)", () => {
    expect(names({ "package.json": { name: "app", dependencies: { ms: "^2.1.3", jsonwebtoken: "^9.0.2" } }, "package-lock.json": npmLock("ms", "jsonwebtoken") })).toEqual([]);
  });

  it("reads all four sections for an npm v3 lockfile, but not an optional peer", () => {
    expect(names({
      "package.json": { name: "app", dependencies: { a: "1" }, devDependencies: { b: "1" }, optionalDependencies: { c: "1" }, peerDependencies: { d: "1", e: "1" }, peerDependenciesMeta: { e: { optional: true } } },
      "package-lock.json": npmLock("z"),
    })).toEqual(["SUP-LOCKFILE-DRIFT-package.json#a", "SUP-LOCKFILE-DRIFT-package.json#b", "SUP-LOCKFILE-DRIFT-package.json#c", "SUP-LOCKFILE-DRIFT-package.json#d"]);
  });

  // npm records no peer under legacy-peer-deps, so a declared non-optional peer is not drift there.
  it.each([["legacy-peer-deps=true\n"], ["registry=https://r.example\nlegacy-peer-deps = true # old tree\n"], ["legacy-peer-deps\n"]])("skips peerDependencies when .npmrc sets legacy-peer-deps (%j)", (npmrc) => {
    const files = { "package.json": { name: "app", peerDependencies: { react: "^18" } }, "package-lock.json": npmLock("z") };
    expect(names({ ...files, ".npmrc": npmrc })).toEqual([]);
    expect(names(files)).toEqual(["SUP-LOCKFILE-DRIFT-package.json#react"]);
    for (const off of ["legacy-peer-deps=false\n", "legacy-peer-deps = \"false\"\n", "legacy-peer-deps=0\n", "legacy-peer-deps=true\nlegacy-peer-deps=false\n"]) {
      expect(names({ ...files, ".npmrc": off }), off).toEqual(["SUP-LOCKFILE-DRIFT-package.json#react"]);
    }
    for (const on of ["legacy-peer-deps=\"true\"\n", "legacy-peer-deps=yes\n", "legacy-peer-deps=false\nlegacy-peer-deps=true\n", "legacy-peer-deps=1\n"]) {
      expect(names({ ...files, ".npmrc": on }), on).toEqual([]);
    }
  });

  // pnpm and Yarn record a jsr: dependency under @jsr/<scope>__<name>.
  it("maps a jsr: specifier to the @jsr/<scope>__<name> name pnpm and Yarn record", () => {
    const pnpm = (recordedName: string) => `lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      '@std/path':\n        specifier: jsr:^1.0.0\n        version: '@jsr/${recordedName}@1.0.0'\n\npackages:\n  '@jsr/${recordedName}@1.0.0':\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n  '@jsr/${recordedName}@1.0.0': {}\n`;
    expect(names({ "package.json": { name: "app", dependencies: { "@std/path": "jsr:^1.0.0" } }, "pnpm-lock.yaml": pnpm("std__path") })).toEqual([]);
    expect(names({ "package.json": { name: "app", dependencies: { path: "jsr:@std/path@^1.0.0" } }, "pnpm-lock.yaml": pnpm("std__path") })).toEqual([]);
    expect(names({ "package.json": { name: "app", dependencies: { "@std/path": "jsr:^1.0.0" } }, "pnpm-lock.yaml": pnpm("other__thing") })).toEqual(["SUP-LOCKFILE-DRIFT-package.json#@std/path"]);
    const yarn = "# yarn lockfile v1\n\n\n\"@jsr/std__path@npm:@jsr/std__path@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz\"\n";
    expect(names({ "package.json": { name: "app", dependencies: { "@std/path": "jsr:^1.0.0" } }, "yarn.lock": yarn })).toEqual([]);
  });

  it("names the frozen install of the lockfile's own package manager", () => {
    const manifest = { name: "app", dependencies: { ghost: "^1.0.0" } };
    const pnpm = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3\n\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n  ms@2.1.3: {}\n";
    const yarn = "# yarn lockfile v1\n\n\nms@^2.1.3:\n  version \"2.1.3\"\n  resolved \"https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#abc\"\n";
    const impact = (lock: Record<string, string | object>) => rows({ "package.json": manifest, ...lock })[0]!.impact;
    expect(impact({ "package-lock.json": npmLock("ms") })).toContain("`npm ci` refuses");
    expect(impact({ "pnpm-lock.yaml": pnpm })).toContain("`pnpm install --frozen-lockfile` refuses");
    expect(impact({ "pnpm-lock.yaml": pnpm })).not.toContain("npm ci");
    expect(impact({ "yarn.lock": yarn })).toContain("`yarn install --immutable`");
    expect(impact({ "yarn.lock": yarn })).not.toContain("npm ci");
  });

  it("does not read peerDependencies for an npm v1 lockfile, which never installed them", () => {
    expect(names({ "package.json": { name: "app", peerDependencies: { d: "1" } }, "package-lock.json": { lockfileVersion: 1, dependencies: { z: { version: "1.0.0" } } } })).toEqual([]);
  });

  it("matches an npm: alias by its real package name and skips workspace, file and git sources", () => {
    expect(names({
      "package.json": { name: "app", dependencies: { aliased: "npm:ms@^2.1.3", local: "file:../local", sibling: "workspace:*", fromGit: "github:user/repo", short: "user/repo" } },
      "package-lock.json": npmLock("ms"),
    })).toEqual([]);
    expect(names({ "package.json": { name: "app", dependencies: { aliased: "npm:ghost@^1" } }, "package-lock.json": npmLock("ms") })).toEqual(["SUP-LOCKFILE-DRIFT-package.json#aliased"]);
  });

  it("checks a workspace member against the workspace lockfile, and never flags a sibling package", () => {
    const files = {
      "package.json": { name: "root", private: true, workspaces: ["packages/*"] },
      "packages/web/package.json": { name: "web", dependencies: { ms: "^2.1.3", ghost: "^1.0.0", api: "^1.0.0" } },
      "packages/api/package.json": { name: "api", version: "1.0.0" },
      "package-lock.json": { lockfileVersion: 3, packages: { "": { name: "root", workspaces: ["packages/*"] }, "packages/web": { name: "web", version: "1.0.0" }, "packages/api": { name: "api", version: "1.0.0" }, "node_modules/ms": { version: "2.1.3" } } },
    };
    expect(names(files)).toEqual(["SUP-LOCKFILE-DRIFT-packages/web/package.json#ghost"]);
  });

  it("never flags a sibling workspace package a pnpm lockfile records only as a link", () => {
    const pnpm = "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n  packages/web:\n    dependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3\n      api:\n        specifier: ^1.0.0\n        version: link:../api\n  packages/api: {}\n\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n  ms@2.1.3: {}\n";
    expect(names({
      "package.json": { name: "root", private: true },
      "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
      "packages/web/package.json": { name: "web", dependencies: { ms: "^2.1.3", api: "^1.0.0" } },
      "packages/api/package.json": { name: "api", version: "1.0.0" },
      "pnpm-lock.yaml": pnpm,
    })).toEqual([]);
  });

  it("reads a pnpm lockfile and a Yarn v1 lockfile the same way", () => {
    const manifest = { name: "app", dependencies: { ms: "^2.1.3", ghost: "^1.0.0" } };
    const pnpm = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3\n\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n  ms@2.1.3: {}\n";
    const yarn = "# yarn lockfile v1\n\n\nms@^2.1.3:\n  version \"2.1.3\"\n  resolved \"https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#abc\"\n";
    expect(names({ "package.json": manifest, "pnpm-lock.yaml": pnpm })).toEqual(["SUP-LOCKFILE-DRIFT-package.json#ghost"]);
    expect(names({ "package.json": manifest, "yarn.lock": yarn })).toEqual(["SUP-LOCKFILE-DRIFT-package.json#ghost"]);
  });

  it("says nothing for a manifest with no lockfile (the missing-lockfile row owns that case) or an unreadable lockfile", () => {
    expect(names({ "package.json": { name: "app", dependencies: { ms: "^2.1.3" } } })).toEqual([]);
    expect(names({ "package.json": { name: "app", dependencies: { ms: "^2.1.3" } }, "package-lock.json": "{ not json" })).toEqual([]);
  });
});
