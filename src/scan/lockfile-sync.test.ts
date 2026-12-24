import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { render } from "../cli/quick-scan.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { inventoryOsvInputs, lockfileSyncUnits } from "./dependencies.js";
import { lockfileImporters } from "./importer-declarations.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { DEPENDENCY_DETECTORS, runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { resolveScanScope } from "./scan-scope.js";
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

// GitLab #3279: the lockfile records the name, but the entry of the manifest declaring it does not. Each member also
// holds `ms`, which keeps it a recorded importer.
describe("a declaration only another importer records (GitLab #3279)", () => {
  type Deps = Record<string, string>;
  interface Member { declared: Deps; locked: Deps; section?: string }
  const version = (specifier: string): string => specifier.replace(/^[^\d]*/, "");
  const manifests = (members: Record<string, Member>): Record<string, object> => Object.fromEntries(Object.entries(members)
    .map(([dir, { declared, section = "dependencies" }]) => [`apps/${dir}/package.json`, { name: dir, [section]: declared }]));
  const pnpmFiles = (members: Record<string, Member>, extra = ""): Record<string, string | object> => ({
    "package.json": { name: "root", private: true },
    "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
    ...manifests(members),
    "pnpm-lock.yaml": ["lockfileVersion: '9.0'", "", extra, "importers:", "  .: {}",
      ...Object.entries(members).flatMap(([dir, { locked, section = "dependencies" }]) => [`  apps/${dir}:`, `    ${section}:`, ...Object.entries(locked).flatMap(([name, specifier]) => [`      '${name}':`, `        specifier: '${specifier}'`, `        version: ${version(specifier)}`])]),
      "", "packages:", "  axios@1.22.0:", "    resolution: {integrity: sha512-aaaa}", "  ms@2.1.3:", "    resolution: {integrity: sha512-aaaa}", "", "snapshots:", "  axios@1.22.0: {}", "  ms@2.1.3: {}", ""].join("\n"),
  });
  const npmFiles = (members: Record<string, Member>): Record<string, string | object> => ({
    "package.json": { name: "root", private: true, workspaces: ["apps/*"] },
    ...manifests(members),
    "package-lock.json": { name: "root", lockfileVersion: 3, packages: {
      "": { name: "root", workspaces: ["apps/*"] },
      ...Object.fromEntries(Object.entries(members).map(([dir, { locked, section = "dependencies" }]) => [`apps/${dir}`, { name: dir, [section]: locked }])),
      ...Object.fromEntries(Object.values(members).flatMap(({ locked }) => Object.entries(locked).map(([name, specifier]) => [`node_modules/${name}`, { version: version(specifier) }]))),
    } },
  });
  const ms = { ms: "^2.1.3" };
  const stale: Member = { declared: { ...ms, axios: "^1.0.0" }, locked: ms };
  const holder: Member = { declared: { ...ms, axios: "^1.22.0" }, locked: { ...ms, axios: "^1.22.0" } };
  const ID = "SUP-LOCKFILE-DRIFT-apps/a/package.json#axios";
  // GitLab #3374: the disclosure row that stands where an override, a hook or an ignored optional dependency may apply.
  const LEFT = "SUP-LOCKFILE-SYNC-00";
  // Through the registry, which is where a scan asks the declaring importer's entry.
  const judged = async (files: Record<string, string | object>) => {
    const dir = target(files);
    const context = new MechanicalScanContext(dir);
    const all = await runRegisteredDependencyDetectors({ context, pkg: files["package.json"] as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
    return all.findingsByDetector["lockfile-sync"] ?? [];
  };
  const ids = async (files: Record<string, string | object>): Promise<string[]> => (await judged(files)).map((row) => row.id).sort();

  it.each([["pnpm", pnpmFiles], ["npm", npmFiles]] as const)("draws the drift row in a %s lockfile, whichever member comes first", async (manager, files) => {
    const [row, ...rest] = await judged(files({ a: stale, b: holder }));
    expect(rest).toEqual([]);
    const lockfile = manager === "pnpm" ? "pnpm-lock.yaml" : "package-lock.json";
    expect(row).toMatchObject({ id: ID, location: "apps/a/package.json", title: "Lockfile does not record axios for apps/a/package.json, which declares it" });
    expect(row!.evidence).toContain(`but ${lockfile} does not record this declaration for this manifest, although it records axios elsewhere`);
    expect(row!.impact).not.toContain("no version of it was assessed");
    expect(row!.impact.includes("refuses to install")).toBe(manager === "pnpm");
    expect(await ids(files({ c: holder, a: stale }))).toEqual([ID]);
  });

  it.each([["pnpm", pnpmFiles], ["npm", npmFiles]] as const)("draws one row each, with main's wording for a name no %s entry records", async (_manager, files) => {
    const found = await judged(files({ a: { declared: { ...stale.declared, ghost: "^1.0.0" }, locked: ms }, b: holder, c: stale }));
    expect(found.map((row) => row.id).sort()).toEqual([ID, "SUP-LOCKFILE-DRIFT-apps/a/package.json#ghost", "SUP-LOCKFILE-DRIFT-apps/c/package.json#axios"]);
    expect(found.find((row) => row.id.endsWith("#ghost"))!.title).toBe("Lockfile does not record ghost, which apps/a/package.json declares");
  });

  it.each([["pnpm", pnpmFiles], ["npm", npmFiles]] as const)("is silent where each %s entry records its own declaration, at any specifier", async (_manager, files) => {
    expect(await ids(files({ a: { declared: stale.declared, locked: stale.declared }, b: holder }))).toEqual([]);
    // The name is in this importer's entry at another specifier: the name-level answer stands.
    expect(await ids(files({ a: { declared: stale.declared, locked: { ...ms, axios: "^0.21.0" } }, b: holder }))).toEqual([]);
    expect(await ids(files({ a: { declared: stale.declared, locked: stale.declared, section: "devDependencies" }, b: holder }))).toEqual([]);
  });

  it("discloses in place of a drift row only where the override, checksum or ignored dependency can leave the entry out", async () => {
    const moved = { a: stale, b: holder };
    for (const extra of ["overrides:\n  axios: '-'\n", "overrides:\n  'a>axios': '-'\n", "overrides:\n  'axios@>=1.0.0 <2.0.0': '-'\n", "pnpmfileChecksum: sha256-abc\n"]) {
      expect(await ids(pnpmFiles(moved, extra)), extra).toEqual([LEFT]);
    }
    // GitLab #3374: a version override rewrites an entry, and `ignoredOptionalDependencies` takes optional dependencies only.
    for (const extra of ["overrides:\n  'other>axios': '-'\n", "overrides:\n  axios: 1.22.0\n", "overrides:\n  'axios@>=1.0.0': 1.22.0\n", "ignoredOptionalDependencies:\n  - axios\n", "ignoredOptionalDependencies:\n  - 'ax*'\n", "ignoredOptionalDependencies:\n  - fsevents-*\n"]) {
      expect(await ids(pnpmFiles(moved, extra)), extra).toEqual([ID]);
    }
    // A removal keyed by a range that takes the declared one, or that is not read, is disclosed; one that misses it is not a cause.
    for (const key of ["axios@^1.0.0", "axios@1", "axios@latest"]) expect(await ids(pnpmFiles(moved, `overrides:\n  '${key}': '-'\n`)), key).toEqual([LEFT]);
    expect(await ids(pnpmFiles(moved, "overrides:\n  'axios@^2.0.0': '-'\n"))).toEqual([ID]);
    const optional = { a: { ...stale, section: "optionalDependencies" }, b: holder };
    for (const patterns of [["axios"], ["ax*"], ["*io*"], ["!ms"], ["!axios", "a*"]]) {
      expect(await ids(pnpmFiles(optional, `ignoredOptionalDependencies:\n${patterns.map((each) => `  - '${each}'\n`).join("")}`)), patterns.join()).toEqual([LEFT]);
    }
    for (const patterns of [["other"], ["!axios"], ["a*", "!axios"], ["ax*ax*"], ["*ios*s"]]) {
      expect(await ids(pnpmFiles(optional, `ignoredOptionalDependencies:\n${patterns.map((each) => `  - '${each}'\n`).join("")}`)), patterns.join()).toEqual([ID]);
    }
  });

  // 271-R1-1: the entry lists the name at another specifier, as pnpm writes it where an override took.
  it.each([["a major-only override key", "axios@1", "^1.0.0"], ["a declared range with the entry at the override's value", "axios@^1", "^1"], ["a bare override key", "axios", "^1.0.0"]])("draws no row under %s where the entry lists the dependency", async (_case, key, declared) => {
    expect(await ids(pnpmFiles({ a: { declared: { ...ms, axios: declared }, locked: { ...ms, axios: "1.22.0" } }, b: holder }, `overrides:\n  '${key}': 1.22.0\n`))).toEqual([]);
  });

  it("delivers the row to the document and the rendered page", async () => {
    const found = await judged(pnpmFiles({ a: stale, b: holder }));
    const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-22", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Drift", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    expect(conservationLedger(found, document.findings).ok).toBe(true);
    const html = buildHtml(document) as string;
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    expect(html).toContain("does not record this declaration for this manifest");
  });

  // Lockfile texts in the forms pnpm 7.33.7, 8.15.9 and 9.15.9 write them. apps/a has gained `is-odd`; apps/b records it.
  const manifestsAfterAdd = {
    "package.json": { name: "root", private: true },
    "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
    "apps/a/package.json": { name: "a", dependencies: { ms: "^2.1.3", "is-odd": "^3.0.1" } },
    "apps/b/package.json": { name: "b", dependencies: { ms: "^2.1.3", "is-odd": "^3.0.1" } },
  };
  const packages = (key: (name: string, version: string) => string): string[] => ["packages:", "", ...[["is-odd", "3.0.1"], ["ms", "2.1.3"]].flatMap(([name, version]) => [`  ${key(name!, version!)}:`, "    resolution: {integrity: sha512-aaaa}", ""])];
  const sections = (entries: [string, string, string][]): string[] => ["    dependencies:", ...entries.flatMap(([name, specifier, version]) => [`      ${name}:`, `        specifier: ${specifier}`, `        version: ${version}`])];
  const flat = [["apps/a", [["ms", "^2.1.3", "2.1.3"]]], ["apps/b", [["is-odd", "^3.0.1", "3.0.1"], ["ms", "^2.1.3", "2.1.3"]]]] as const;
  const lock = (format: "5.4" | "'6.0'" | "'9.0'", extra: string[] = []): string => [
    `lockfileVersion: ${format}`, "", ...extra, "importers:", "",
    ...(format === "5.4" ? ["  .:", "    specifiers: {}", "", ...flat.flatMap(([dir, entries]) => [`  ${dir}:`, "    specifiers:", ...entries.map(([name, specifier]) => `      ${name}: ${specifier}`), "    dependencies:", ...entries.map(([name, , version]) => `      ${name}: ${version}`), ""])]
      : ["  .: {}", "", ...flat.flatMap(([dir, entries]) => [`  ${dir}:`, ...sections(entries.map((entry) => [...entry] as [string, string, string])), ""])]),
    ...packages((name, version) => (format === "5.4" ? `/${name}/${version}` : format === "'6.0'" ? `/${name}@${version}` : `${name}@${version}`)),
    ...(format === "'9.0'" ? ["snapshots:", "", "  is-odd@3.0.1: {}", "", "  ms@2.1.3: {}", ""] : []),
  ].join("\n");
  const added = (format: Parameters<typeof lock>[0], extra: Record<string, string> = {}, header: string[] = []) => ({ ...manifestsAfterAdd, "pnpm-lock.yaml": lock(format, header), ...extra });
  const ADDED = "SUP-LOCKFILE-DRIFT-apps/a/package.json#is-odd";

  it.each([["5.4", false], ["'6.0'", true], ["'9.0'", true]] as const)("states the frozen refusal for a %s lockfile only where it was measured (%s)", async (format, refuses) => {
    const [row, ...rest] = await judged(added(format));
    expect(rest).toEqual([]);
    expect(row!.id).toBe(ADDED);
    expect(row!.impact.includes("refuses to install")).toBe(refuses);
  });

  it.each(["5.4", "'6.0'", "'9.0'"] as const)("states no drift for a %s lockfile where a pnpmfile hook may apply with no checksum", async (format) => {
    const hooks: Record<string, string>[] = [
      { ".pnpmfile.cjs": "module.exports = {}" }, { ".pnpmfile.mjs": "export default {}" }, { ".npmrc": "pnpmfile=hooks.cjs\n" },
      { ".npmrc": "global-pnpmfile = /etc/hooks.cjs\n" }, { "pnpm-workspace.yaml": "packages:\n  - apps/*\npnpmfile: hooks.cjs\n" },
    ];
    for (const hook of hooks) expect(await ids(added(format, hook)), JSON.stringify(hook)).toEqual([LEFT]);
    expect(await ids(added(format, { ".npmrc": "# pnpmfile=hooks.cjs\n; pnpmfile=x\n" }))).toEqual([ADDED]);
  });

  it("reads a root pnpmfile for a lockfile below the root", async () => {
    const below = Object.fromEntries(Object.entries(added("'6.0'")).map(([path, body]) => [`web/${path}`, body]));
    const files = { "package.json": { name: "top", private: true }, ...below };
    expect(await ids(files)).toEqual(["SUP-LOCKFILE-DRIFT-web/apps/a/package.json#is-odd"]);
    expect(await ids({ ...files, ".pnpmfile.cjs": "module.exports = {}" })).toEqual([LEFT]);
  });

  // 271-R1-2: is-odd is a regular dependency here, which no `ignoredOptionalDependencies` pattern takes.
  it.each(["is-odd", "!ms", "is-*", "*"])("keeps the drift row of a regular dependency beside the ignored optional dependency pattern %s", async (pattern) => {
    expect(await ids(added("'9.0'", {}, ["ignoredOptionalDependencies:", `  - '${pattern}'`, ""]))).toEqual([ADDED]);
  });

  it.each([["pnpm", pnpmFiles], ["npm", npmFiles]] as const)("names the package a %s lockfile holds for an npm: alias, and the declared name for the declaration", async (manager, files) => {
    const [row, ...rest] = await judged(files({ a: { declared: { ...ms, "ms-new": "npm:axios@^1.22.0" }, locked: ms }, b: holder }));
    expect(rest).toEqual([]);
    const lockfile = manager === "pnpm" ? "pnpm-lock.yaml" : "package-lock.json";
    expect(row!.evidence).toContain(`apps/a/package.json declares ms-new \`npm:axios@^1.22.0\` in dependencies, but ${lockfile} does not record this declaration for this manifest, although it records axios elsewhere.`);
    expect(row!.impact).toContain("assessments of axios cover");
    expect(`${row!.evidence} ${row!.impact}`).not.toContain("records ms-new elsewhere");
  });

  it.each([["@std/path", "jsr:^1.0.0"], ["p2", "jsr:@std/path@^1.0.0"]])("names the @jsr package a pnpm lockfile holds for %s", async (name, specifier) => {
    const files = added("'9.0'");
    const jsr = ["lockfileVersion: '9.0'", "", "importers:", "", "  .: {}", "", "  apps/a:", ...sections([["ms", "^2.1.3", "2.1.3"]]), "", "  apps/b:", ...sections([["'@std/path'", "jsr:^1.0.0", "'@jsr/std__path@1.1.6'"], ["ms", "^2.1.3", "2.1.3"]]), "",
      "packages:", "", "  '@jsr/std__path@1.1.6':", "    resolution: {integrity: sha512-aaaa}", "", "  ms@2.1.3:", "    resolution: {integrity: sha512-aaaa}", "", "snapshots:", "", "  '@jsr/std__path@1.1.6': {}", "", "  ms@2.1.3: {}", ""].join("\n");
    const [row, ...rest] = await judged({ ...files, "pnpm-lock.yaml": jsr, "apps/a/package.json": { name: "a", dependencies: { ms: "^2.1.3", [name]: specifier } }, "apps/b/package.json": { name: "b", dependencies: { ms: "^2.1.3", "@std/path": "jsr:^1.0.0" } } });
    expect(rest).toEqual([]);
    expect(row!.evidence).toContain("although it records @jsr/std__path elsewhere.");
    expect(row!.impact).toContain("assessments of @jsr/std__path cover");
  });

  // GitLab #3322: pnpm writes a member with no dependencies as `apps/a: {}`. The inline spellings a hand edit can
  // leave say the same thing, and each is a recorded importer.
  const emptied: Member = { declared: { axios: "^1.0.0" }, locked: {} };
  const written = (members: Record<string, Member>, line: string): Record<string, string | object> => {
    const files = pnpmFiles(members);
    return { ...files, "pnpm-lock.yaml": (files["pnpm-lock.yaml"] as string).replace("  apps/a:\n    dependencies:\n", `${line}\n`) };
  };
  const delivered = async (files: Record<string, string | object>) => {
    const dir = target(files);
    const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: files["package.json"] as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
    return [...(all.findingsByDetector["lockfile-sync"] ?? []), ...(all.findingsByDetector["lockfile-presence"] ?? [])];
  };
  const deliveredIds = async (files: Record<string, string | object>): Promise<string[]> => (await delivered(files)).map((row) => row.id).sort();

  it.each(["  apps/a: {}", "  apps/a:   {}   ", "  apps/a: {}  # no dependencies", "  'apps/a': {}", "  \"apps/a\": {}", "  ./apps/a: {}", "  apps/a: { }", "  apps/a: {dependencies: {}}"])(
    "reads the pnpm importer written %j as recorded, whichever member comes first", async (line) => {
      for (const members of [{ a: emptied, b: holder }, { b: holder, a: emptied }]) expect(await deliveredIds(written(members, line))).toEqual([ID]);
    });

  it("reads importers written as one flow map", async () => {
    const files = written({ a: emptied, b: holder }, "  apps/a: {}");
    const lock = ["lockfileVersion: '9.0'", "importers: {.: {}, apps/a: {}, apps/b: {dependencies: {axios: {specifier: ^1.22.0, version: 1.22.0}, ms: {specifier: ^2.1.3, version: 2.1.3}}}}",
      "packages:", "  axios@1.22.0:", "    resolution: {integrity: sha512-aaaa}", "  ms@2.1.3:", "    resolution: {integrity: sha512-aaaa}", ""].join("\n");
    expect(await deliveredIds({ ...files, "pnpm-lock.yaml": lock })).toEqual([ID]);
  });

  it("delivers the drift row for an importer written {} to the document and the rendered page", async () => {
    const found = await delivered(written({ a: emptied, b: holder }, "  apps/a: {}"));
    expect(found.map((row) => row.id)).toEqual([ID]);
    expect(found[0]!.evidence).toContain("pnpm-lock.yaml does not record this declaration for this manifest, although it records axios elsewhere");
    const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-23", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Drift", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    expect(conservationLedger(found, document.findings).ok).toBe(true);
    const html = buildHtml(document) as string;
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    expect(html).toContain("does not record this declaration for this manifest");
    expect(html).not.toContain("No supported lockfile resolves this manifest");
  });

  // The pnpm fixture writes its root `.: {}`.
  it.each([["pnpm", pnpmFiles], ["npm", npmFiles]] as const)("draws the drift row for a %s root manifest gaining a dependency another importer records", async (_manager, build) => {
    const files = { ...build({ b: holder }), "package.json": { name: "root", private: true, workspaces: ["apps/*"], dependencies: { axios: "^1.0.0" } } };
    expect(await deliveredIds(files)).toEqual(["SUP-LOCKFILE-DRIFT-package.json#axios"]);
  });

  it("draws the drift row where a pnpm lockfile records no package at all", async () => {
    const found = await delivered({
      "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
      "apps/a/package.json": { name: "a", dependencies: { axios: "^1.0.0" } },
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  apps/a: {}\n",
    });
    expect(found.map((row) => row.id)).toEqual([ID]);
    expect(found[0]!.evidence).toContain("pnpm-lock.yaml has no entry for it");
  });

  it("keeps the missing-lockfile row where the importer was not read", async () => {
    const missing = "SUP-NO-LOCKFILE-apps/a/package.json";
    for (const line of ["  apps/a: null", "  apps/a: ~", "  apps/a: []", "  apps/other: {}", "  # apps/a: {}"]) {
      expect(await deliveredIds(written({ a: emptied, b: holder }, line)), line).toEqual([missing]);
    }
    // YAML that does not parse: an inline importer is not counted, and a block one still is, from its line.
    expect(await deliveredIds(written({ a: emptied, b: holder }, "  apps/a: {}\n  apps/a: {}"))).toContain(missing);
    expect(await deliveredIds(written({ a: emptied, b: holder }, "  apps/a:\n  apps/a:"))).not.toContain(missing);
  });

  // 256-R1-1: the entry lists the name and no package records it, so "has no entry" would be false.
  it("draws no drift row for a dependency the pnpm entry lists and no package records", async () => {
    const entry = (specifier: string): string => ["    dependencies:", "      foo:", `        specifier: ${specifier}`, "        version: link:../../foo", ""].join("\n");
    const linked = (specifier: string, header: string): Record<string, string | object> => ({
      "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
      "apps/a/package.json": { name: "a", dependencies: { foo: "^1.0.0" } },
      "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\n${header}importers:\n\n  .: {}\n\n  apps/a:\n${entry(specifier)}`,
    });
    // The override rewrote the specifier to a path its value does not spell.
    expect(await deliveredIds(linked("link:../../foo", "overrides:\n  foo: link:foo\n\n"))).toEqual([]);
    // The same link recorded at the manifest's own specifier, and an entry at another with nothing to account for it.
    for (const files of [linked("^1.0.0", ""), linked("^0.9.0", "")]) {
      expect(await deliveredIds(files)).toEqual([]);
    }
  });

  // 256-R1-1: pnpm writes `{}` for an importer whose declarations an override of '-', a pnpmfile hook or
  // ignoredOptionalDependencies removed, and `pnpm install --frozen-lockfile` accepts it, so no drift row is true.
  const causes = [
    ["an override of '-'", "overrides:\n  fsevents: '-'\n\n", {}],
    ["a pnpmfile checksum", "pnpmfileChecksum: sha256-abc\n\n", {}],
    ["an ignored optional dependency", "ignoredOptionalDependencies:\n  - fsevents\n\n", {}],
    ["a pnpmfile with no checksum", "", { ".pnpmfile.cjs": "module.exports = {}" }],
  ] as const;
  const leftOut = (header: string, extra: Readonly<Record<string, string>>, importers: string, packages = "", declared: Record<string, string> = { fsevents: "^2.3.3" }): Record<string, string | object> => ({
    "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
    "apps/a/package.json": { name: "a", optionalDependencies: declared },
    "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\n${header}importers:\n\n  .: {}\n\n${importers}\n${packages}`,
    ...extra,
  });
  const recordsMs = "\n  apps/b:\n    dependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3\n\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n\n  ms@2.1.3: {}\n";
  const MISSING = "SUP-NO-LOCKFILE-apps/a/package.json";

  it.each(causes)("discloses, with no drift or missing-lockfile row, a {} member under %s", async (_cause, header, extra) => {
    for (const packages of ["", recordsMs]) expect(await deliveredIds(leftOut(header, extra, "  apps/a: {}", packages))).toEqual([LEFT]);
  });

  it.each(causes)("discloses a root or a block member of a lockfile that records no package, under %s", async (_cause, header, extra) => {
    const root = { ...leftOut(header, extra, "  apps/a:\n    optionalDependencies: {}"), "package.json": { name: "root", private: true, optionalDependencies: { fsevents: "^2.3.3" } } };
    expect(await deliveredIds(root)).toEqual([LEFT]);
  });

  it("draws the drift row for a {} member for the declarations none of the three accounts for", async () => {
    const two = { fsevents: "^2.3.3", axios: "^1.0.0" };
    for (const header of ["overrides:\n  fsevents: '-'\n\n", "ignoredOptionalDependencies:\n  - fsevents\n\n"]) {
      for (const packages of ["", recordsMs]) expect(await deliveredIds(leftOut(header, {}, "  apps/a: {}", packages, two))).toEqual(["SUP-LOCKFILE-DRIFT-apps/a/package.json#axios", LEFT]);
    }
  });

  it("replaces the drift row of a block member of a lockfile that records packages", async () => {
    const files = leftOut("overrides:\n  fsevents: '-'\n\n", {}, "  apps/a:\n    optionalDependencies: {}", recordsMs);
    expect(await deliveredIds(files)).toEqual([LEFT]);
  });

  const shapes = (header: string, extra: Readonly<Record<string, string>>, declared: Record<string, string>, section = "optionalDependencies") => {
    const member = (importer: string) => ({ ...leftOut(header, extra, importer, recordsMs, declared), "apps/a/package.json": { name: "a", [section]: declared } });
    return {
      "a {} member": member("  apps/a: {}"),
      "a block member": member(`  apps/a:\n    ${section}: {}`),
      "the root": { ...leftOut(header, extra, `  apps/a:\n    ${section}: {}`, recordsMs, declared), "package.json": { name: "root", private: true, [section]: declared }, "apps/a/package.json": { name: "a" } },
    };
  };

  // 271-R1-2: each of these keeps its drift row.
  it.each([
    ["an unrelated wildcard beside a regular dependency", "ignoredOptionalDependencies:\n  - '@img/*'\n\n", "dependencies"],
    ["a regular dependency named in ignoredOptionalDependencies", "ignoredOptionalDependencies:\n  - axios\n\n", "dependencies"],
    ["a version override", "overrides:\n  axios: 1.6.0\n\n", "optionalDependencies"],
    ["a range-keyed override", "overrides:\n  'axios@<1.0.0': 1.6.0\n\n", "optionalDependencies"],
  ])("keeps the drift row under %s, for a {} member, a block member and the root", async (_case, header, section) => {
    for (const [shape, files] of Object.entries(shapes(header, {}, { axios: "1.0.0" }, section))) {
      const [id, ...rest] = await deliveredIds(files);
      expect([id?.replace(/(apps\/a\/)?package\.json/, "M"), rest], shape).toEqual(["SUP-LOCKFILE-DRIFT-M#axios", []]);
    }
  });

  // 271-S1-1: the registry's advisory step and scope row, with a stubbed source.
  const critical = { id: "GHSA-left-out", summary: "left out", database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "axios", ecosystem: "npm" }, versions: ["1.0.0"], ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.6.0" }] }] }] };
  const stubbed = { provenance: "a stubbed source", advisories: async (name: string) => (name === "axios" ? [critical] : []), dependencySpecs: async () => ({ dependencies: {}, optionalDependencies: {} }) };
  const looked = async (files: Record<string, string | object>, manifestAdvisories?: typeof stubbed) => {
    const dir = target(files);
    const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: files["package.json"] as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true, ...(manifestAdvisories ? { manifestAdvisories } : {}) }, "supply");
    return Object.values(all.findingsByDetector).flat();
  };

  it.each([
    ["an override of '-' under a key range that is not read", "overrides:\n  'axios@latest': '-'\n\n", {}],
    ["a pnpmfile checksum", "pnpmfileChecksum: sha256-abc\n\n", {}],
    ["an ignored optional dependency", "ignoredOptionalDependencies:\n  - axios\n\n", {}],
    ["a pnpmfile with no checksum", "", { ".pnpmfile.cjs": "module.exports = {}" }],
  ])("delivers the advisory row, or says it was not looked up, for what %s leaves out", async (_cause, header, extra) => {
    for (const [shape, files] of Object.entries(shapes(header, extra, { axios: "1.0.0" }))) {
      const found = await looked(files, stubbed);
      expect(found.map((row) => row.id), shape).toContain(LEFT);
      expect(found.filter((row) => row.id.startsWith("DEP-OSVQ-")).map((row) => [row.severity, row.dependency]), shape).toEqual([["Critical", "axios"]]);
      const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
        client: "Fixture", subtitle: "Audit", date: "2026-12-24", commit: "fixture", auditor: "Harvey", confidential: true,
        overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Advisories", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
      });
      expect(document.findings.some((row) => row.id.startsWith("DEP-OSVQ-GHSA-left-out")), shape).toBe(true);

      const unasked = await looked(files);
      expect(unasked.map((row) => row.id), shape).toContain("DEP-OSVQ-00");
      expect(unasked.find((row) => row.id === "SUP-SCOPE-00")!.coverageClass, shape).toBe("core-not-run");
    }
  });

  // GitLab #3374, operator-approved 2026-12-24: every left-out declaration is looked up.
  const NOTE = "The lockfile's settings name this package as removed or ignored, so an install may leave it out; this advisory applies wherever it is installed.";
  const settings = (yaml: string) => ({ "pnpm-workspace.yaml": `packages:\n  - apps/*\n${yaml}` });
  const drawn = async (files: Record<string, string | object>) => (await looked(files, stubbed)).filter((row) => row.id.startsWith("DEP-OSVQ"));
  const advised = async (header: string, extra: Readonly<Record<string, string>>, noted: boolean, declared = "1.0.0") => {
    for (const [shape, files] of Object.entries(shapes(header, extra, { axios: declared }))) {
      const found = await looked(files, stubbed);
      expect(found.map((row) => row.id), shape).toContain(LEFT);
      const rows = found.filter((row) => row.id.startsWith("DEP-OSVQ"));
      expect(rows.map((row) => [row.severity, row.dependency]), shape).toEqual([["Critical", "axios"]]);
      expect(rows[0]!.evidence.includes(NOTE), shape).toBe(noted);
    }
  };
  const removal = "overrides:\n  axios: '-'\n";
  const ignoring = "ignoredOptionalDependencies:\n  - axios\n";

  it.each(["axios", "axios@^1", "axios@~1.0.0", "axios@>=0.5.0"])("looks up what an override of '-' keyed %s removes, and says the lockfile's settings name it", async (key) => {
    const overrides = `overrides:\n  '${key}': '-'\n`;
    for (const declared of ["1.0.0", "^1.0.0"]) await advised(`${overrides}\n`, settings(overrides), true, declared);
  });

  it("looks up an ignored optional dependency, and says the lockfile's settings name it", async () => {
    await advised(`${ignoring}\n`, settings(ignoring), true);
  });

  it.each([
    ["an override of '-' the current settings no longer hold", `${removal}\n`, settings("")],
    ["a version override beside the '-' one", `${removal}\n`, settings(`${removal}  'axios@^1': 1.6.0\n`)],
    ["an ignore pattern the current settings no longer hold", `${ignoring}\n`, settings("")],
    ["an unrelated resolutions entry", `${removal}\n`, { ...settings(removal), "package.json": { name: "root", private: true, resolutions: { ms: "2.1.3" } } }],
    ["a pnpm field override", `${removal}\n`, { ...settings(removal), "package.json": { name: "root", private: true, pnpm: { overrides: { ms: "2.1.3" } } } }],
    ["a merge key", `${removal}\n`, settings("more: &more\n  'axios@^1': 1.6.0\noverrides:\n  <<: *more\n  axios: '-'\n")],
    ["a config plugin", `${removal}\n`, settings(`${removal}configDependencies:\n  pnpm-plugin-x: 1.0.0\n`)],
  ] as [string, string, Record<string, string>][])("draws the advisory row under %s", async (_case, header, extra) => {
    // The root shape keeps its own package.json.
    for (const [shape, files] of Object.entries(shapes(header, extra, { axios: "1.0.0" }))) {
      expect((await drawn(files)).map((row) => [row.severity, row.dependency]), shape).toEqual([["Critical", "axios"]]);
    }
  });

  // The note is read from the lockfile alone, whatever the key's range or parent selector.
  it("notes an override of '-' keyed by a parent or by a range that misses the declared one", async () => {
    for (const key of ["other>axios", "axios@^2"]) {
      const rows = await drawn(shapes(`pnpmfileChecksum: sha256-abc\n\noverrides:\n  '${key}': '-'\n\n`, {}, { axios: "1.0.0" })["a block member"]);
      expect(rows.map((row) => row.evidence.includes(NOTE)), key).toEqual([true]);
    }
  });

  it.each([
    ["a pnpmfile checksum alone", "pnpmfileChecksum: sha256-abc\n\n"],
    ["settings that name another package", "pnpmfileChecksum: sha256-abc\n\noverrides:\n  ms: '-'\n\nignoredOptionalDependencies:\n  - ms\n\n"],
    ["a version override of the name", "pnpmfileChecksum: sha256-abc\n\noverrides:\n  axios: 1.6.0\n\n"],
  ])("draws the advisory row with no note under %s", async (_case, header) => {
    await advised(header, {}, false);
  });

  it("carries the note to the rendered report", async () => {
    const found = await looked(shapes(`${removal}\n`, settings(removal), { axios: "1.0.0" })["a {} member"], stubbed);
    const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-24", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Advisories", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    expect(buildHtml(document)).toContain("so an install may leave it out; this advisory applies wherever it is installed.");
  });

  // The free report, through its own builder and renderer, over the registry's rows.
  const freeReport = async (files: Record<string, string | object>) => render(buildQuickScanReport(await looked(files, stubbed))).replace(/\s+/g, " ");
  const DEV = "Dev dependency: the manifest declares it only under devDependencies;";
  const LEFT_DEV = `${DEV} the lockfile records no version for this declaration, so whether anything else pulls it into production is not established.`;
  const BARE_DEV = `${DEV} with no lockfile, whether anything else pulls it into production is not established.`;

  it("says the lockfile records no version, not that there is none, for a left-out dev pin in the free report", async () => {
    for (const [shape, files] of Object.entries(shapes("pnpmfileChecksum: sha256-abc\n\n", {}, { axios: "1.0.0" }, "devDependencies"))) {
      const text = await freeReport(files);
      expect(text, shape).toContain(LEFT_DEV);
      expect(text, shape).not.toContain(BARE_DEV);
    }
    const bare = await freeReport({ "package.json": { name: "root", private: true, devDependencies: { axios: "1.0.0" } } });
    expect(bare).toContain(BARE_DEV);
    expect(bare).not.toContain(LEFT_DEV);
  });

  // A package pulled in by another: the note follows the settings that name that package, never the parent's.
  const pulling = { provenance: "a stubbed source", advisories: async (name: string) => (name === "sharp" ? [{ ...critical, id: "GHSA-child", affected: [{ ...critical.affected[0]!, package: { name: "sharp", ecosystem: "npm" }, versions: [] }] }] : []), dependencySpecs: async () => ({ dependencies: { sharp: "^1.0.0" }, optionalDependencies: {} }) };
  it.each([
    ["an override of '-' names the child", "overrides:\n  'next>sharp': '-'\n\n", true],
    ["an ignore pattern names the child", "ignoredOptionalDependencies:\n  - sharp\n\n", true],
    ["only the parent is named", "overrides:\n  next: '-'\n\nignoredOptionalDependencies:\n  - next\n\n", false],
    ["neither is named", "", false],
  ])("notes a transitive advisory row only where %s", async (_case, header, noted) => {
    for (const [shape, files] of Object.entries(shapes(`pnpmfileChecksum: sha256-abc\n\n${header}`, {}, { next: "15.0.0" }))) {
      const found = await looked(files, pulling);
      const [row, ...rest] = found.filter((each) => each.dependency === "sharp");
      expect([row?.location?.endsWith("(next > sharp)"), rest.length], shape).toEqual([true, 0]);
      expect(row!.evidence.includes(NOTE), shape).toBe(noted);
      const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, [row!], {
        client: "Fixture", subtitle: "Audit", date: "2026-12-24", commit: "fixture", auditor: "Harvey", confidential: true,
        overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Advisories", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
      });
      expect(buildHtml(document).includes("so an install may leave it out; this advisory applies wherever it is installed."), shape).toBe(noted);
    }
  });

  // 271-R2-1: the wording for a manifest that has a lockfile.
  it("says nothing of a missing lockfile on the advisory rows of a manifest that has one", async () => {
    for (const [shape, files] of Object.entries(shapes("pnpmfileChecksum: sha256-abc\n\n", {}, { axios: "1.0.0" }))) {
      for (const found of [await looked(files, stubbed), await looked(files)]) {
        const advisory = found.filter((row) => row.id.startsWith("DEP-OSVQ"));
        expect(advisory.length, shape).toBe(1);
        const text = JSON.stringify(advisory);
        expect(text, shape).not.toMatch(/no lockfile|No lockfile|lockfile-less|install of this manifest resolves/);
        expect(text, shape).toContain(advisory[0]!.id === "DEP-OSVQ-00" ? "1 manifest(s) whose lockfile entry leaves out a declaration" : "(pinned, not recorded in the lockfile)");
        if (advisory[0]!.id !== "DEP-OSVQ-00") expect(advisory[0]!.evidence).toContain("the lockfile records no integrity hash for this declaration");
      }
    }
    const bare = { "package.json": { name: "root", private: true, dependencies: { axios: "1.0.0" } } };
    expect((await looked(bare, stubbed)).find((row) => row.id.startsWith("DEP-OSVQ-"))!.title).toContain("(pinned, no lockfile)");
    expect((await looked(bare)).find((row) => row.id === "DEP-OSVQ-00")!.impact).toContain("these manifests ship no lockfile");
  });

  // 271-R2-2, 271-S2-1: every declaration an entry omits ends in a delivered row that names its manifest.
  const importerOf = (at: string, name: string, version: string) => `  ${at}:\n    dependencies:\n      ${name}:\n        specifier: ${version}\n        version: ${version}\n`;
  const omitting = (shape: "root" | "block" | "{}", key: string, elsewhere: boolean): Record<string, string | object> => {
    const manifest = shape === "root" ? "package.json" : "apps/a/package.json";
    const own = shape === "{}" ? "  apps/a: {}\n" : shape === "block" ? "  apps/a:\n    dependencies: {}\n" : "  apps/a: {}\n";
    const lock = [
      "lockfileVersion: '9.0'\n\n", `overrides:\n  '${key}': '-'\n\n`, "importers:\n\n",
      shape === "root" ? "  .:\n    dependencies: {}\n" : "  .: {}\n", own,
      ...(elsewhere ? [importerOf("apps/b", "axios", "1.5.0"), "\npackages:\n\n  axios@1.5.0:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n\n  axios@1.5.0: {}\n"] : []),
    ].join("");
    return {
      "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n", "apps/a/package.json": { name: "a" }, "apps/b/package.json": { name: "b", ...(elsewhere ? { dependencies: { axios: "1.5.0" } } : {}) },
      [manifest]: { name: shape === "root" ? "root" : "a", private: true, dependencies: { axios: "1.0.0" } },
      "pnpm-lock.yaml": lock,
    };
  };
  const CELLS = (["root", "block", "{}"] as const).flatMap((shape) => [true, false].map((elsewhere) => [shape, elsewhere] as const));

  it.each(CELLS)("names the manifest of a %s importer (package recorded elsewhere: %s) under every form of removal key", async (shape, elsewhere) => {
    const manifest = shape === "root" ? "package.json" : "apps/a/package.json";
    for (const key of ["axios", "axios@^1", "axios@~1.0.0", "axios@1", "axios@>=0.5.0", "axios@latest", "axios@^2"]) {
      const named = (await delivered(omitting(shape, key, elsewhere))).filter((row) => JSON.stringify([row.id, row.location, row.evidence]).includes(manifest));
      const expected = key !== "axios@^2" ? LEFT : shape === "{}" ? `SUP-NO-LOCKFILE-${manifest}` : `SUP-LOCKFILE-DRIFT-${manifest}#axios`;
      expect(named.map((row) => row.id), key).toContain(expected);
      expect(named.filter((row) => row.id !== expected && row.id.startsWith("SUP-LOCKFILE")), key).toEqual([]);
    }
  });

  it("asks the advisory source about the names the lockfile entry does not list, and no other", async () => {
    const asked: string[] = [];
    const files = leftOut("pnpmfileChecksum: sha256-abc\n\n", {}, "  apps/a:\n    optionalDependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3", recordsMs, { fsevents: "^2.3.3", ms: "^2.1.3" });
    await looked(files, { ...stubbed, advisories: async (name) => { asked.push(name); return []; } });
    expect(asked).toEqual(["fsevents"]);
  });

  // 256-R1-2: a lockfile entry for a folder no workspace lists. Its manifest is still read, against that lockfile.
  const unlistedMember = (section: string, key: string, workspace = "autoInstallPeers: false\n"): Record<string, string | object> => ({
    "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": workspace,
    "libs/x/package.json": { name: "x", [section]: { axios: "1.0.0" }, ...(section === "peerDependencies" ? { devDependencies: {} } : {}), optionalDependencies: {} },
    "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n${key}\n`,
  });
  const everyStage = async (files: Record<string, string | object>) => {
    const dir = target(files);
    const found = [];
    for (const stage of ["early", "supply"] as const) {
      const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: files["package.json"] as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, stage);
      found.push(...Object.values(all.findingsByDetector).flat());
    }
    return found;
  };
  const advisoryRows = (found: { id: string }[]): number => found.filter((row) => row.id.startsWith("DEP-CVE-") && /#libs\/x\/package\.json(#declared)?$/.test(row.id)).length;

  // 256-R2-1, 256-S2-1: a settings file the scan leaves unread may name a pnpm hook, so the inventory and the drift
  // check have to reach one answer: the member keeps its missing-lockfile row rather than losing both.
  const scoped = async (dir: string): Promise<string[]> => {
    const scope = resolveScanScope(dir, { skipUnreadable: true, leaveOutWideDirectories: true });
    try {
      const context = new MechanicalScanContext(scope.scanDir, { unassessedAliases: scope.unassessedAliases, unreadablePaths: scope.unreadablePaths });
      const all = await runRegisteredDependencyDetectors({ context, pkg: {}, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
      return [...(all.findingsByDetector["lockfile-sync"] ?? []), ...(all.findingsByDetector["lockfile-presence"] ?? [])].map((row) => row.id).sort();
    } finally { scope.cleanup(); }
  };
  const hookable = (): Record<string, string | object> => leftOut("", {}, "  apps/a: {}", recordsMs, { ms: "^2.1.3" });
  const DRIFT_MS = "SUP-LOCKFILE-DRIFT-apps/a/package.json#ms";

  it.each([".npmrc", "pnpm-workspace.yaml", ".pnpmfile.cjs"])("discloses, as the inventory counted the member, where %s is a link out of the target", async (name) => {
    expect(await scoped(target(hookable()))).toEqual([DRIFT_MS]);
    const dir = target(hookable());
    rmSync(join(dir, name), { force: true });
    symlinkSync(join(target({ settings: "" }), "settings"), join(dir, name));
    expect(await scoped(dir)).toEqual([LEFT]);
  });

  it("discloses where a settings file is unreadable or not admitted", async () => {
    const run = async (files: Record<string, string | object>, unreadablePaths: string[]): Promise<string[]> => {
      const context = new MechanicalScanContext(target(files), { unreadablePaths });
      const all = await runRegisteredDependencyDetectors({ context, pkg: {}, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
      return [...(all.findingsByDetector["lockfile-sync"] ?? []), ...(all.findingsByDetector["lockfile-presence"] ?? [])].map((row) => row.id).sort();
    };
    expect(await run({ ...hookable(), ".npmrc": "" }, [".npmrc"])).toEqual([LEFT]);
    expect(await run({ ...hookable(), ".pnpmfile\t.cjs": "" }, [])).toEqual([LEFT]);
  });

  // 256-S2-1: the member is found by its own directory from the lockfile, so another spelling is not its entry.
  it.each([["/apps/a", ""], [".//apps/a", ""], ["../z/apps/a", "z/"]])("keeps the missing-lockfile row for an importer keyed %j in a lockfile at %j", async (key, at) => {
    const inner = leftOut("", {}, `  ${key}: {}`, recordsMs, { ms: "^2.1.3" });
    const found = await deliveredIds({ "package.json": { name: "root", private: true }, ...Object.fromEntries(Object.entries(inner).map(([path, body]) => [`${at}${path}`, body])) });
    expect(found).toContain(`SUP-NO-LOCKFILE-${at}apps/a/package.json`);
    expect(found.filter((id) => id.startsWith("SUP-LOCKFILE-DRIFT"))).toEqual([]);
  });

  // 256-S3-1: the key that counts a member is the key its entry is read from, past a non-map and inherited names.
  it.each(["[]", "''", "0", "false", "text"])("draws the drift row where the importer is %s beside its ./ spelling", async (value) => {
    expect(await deliveredIds(leftOut("", {}, `  apps/a: ${value}\n  ./apps/a: {}`, recordsMs, { ms: "^2.1.3" }))).toEqual([DRIFT_MS]);
  });

  it.each(["constructor", "toString"])("draws the drift row for a member folder named %s keyed with ./", async (folder) => {
    expect(await deliveredIds({
      "package.json": { name: "root", private: true }, [`${folder}/package.json`]: { name: "a", dependencies: { ms: "^2.1.3" } },
      "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  ./${folder}: {}\n${recordsMs}`,
    })).toEqual([`SUP-LOCKFILE-DRIFT-${folder}/package.json#ms`]);
  });

  // 256-R2-3: an entry whose selected version has no package is a broken lockfile, which pnpm refuses to install from.
  it("draws the drift row for a listed version the lockfile holds no package for, and only for it", async () => {
    const listed = "dependencies:\n      foo:\n        specifier: ^1.0.0\n        version: 1.0.0\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3\n";
    const rest = "\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n\n  ms@2.1.3: {}\n";
    const declared = { foo: "^1.0.0", ms: "^2.1.3" };
    expect(await deliveredIds({ "package.json": { name: "root", dependencies: declared }, "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    ${listed}${rest}` }))
      .toEqual(["SUP-LOCKFILE-DRIFT-package.json#foo"]);
    const inline = "  apps/a: {dependencies: {foo: {specifier: ^1.0.0, version: 1.0.0}, ms: {specifier: ^2.1.3, version: 2.1.3}}}";
    expect(await deliveredIds(leftOut("", {}, inline, recordsMs, declared))).toEqual(["SUP-LOCKFILE-DRIFT-apps/a/package.json#foo"]);
    // Where a pnpmfile hook may apply, the inventory does not count the member for it, so no row is lost.
    expect(await deliveredIds(leftOut("", { ".pnpmfile.cjs": "module.exports = {}" }, inline, recordsMs, declared))).toEqual([MISSING]);
  });

  // 256-R3-1: an override to a folder outside the project, as pnpm 11.18.0 writes it. The package has no version line,
  // so no name is recorded for the lockfile, and `install --frozen-lockfile` accepts it.
  const sourced = (importers: string, selection = "file:../foo", key = `foo@${selection}`): string =>
    `lockfileVersion: '9.0'\n\noverrides:\n  foo: ${selection}\n\nimporters:\n\n${importers}\n\npackages:\n\n  ${key}:\n    resolution: {directory: ../foo, type: directory}\n\nsnapshots:\n\n  ${key}: {}\n`;
  const entryBlock = (at: string, specifier: string, version: string): string => `  ${at}:\n    dependencies:\n      foo:\n        specifier: ${specifier}\n        version: ${version}`;
  const rootOf = (lock: string) => ({ "package.json": { name: "root", private: true, dependencies: { foo: "^1.0.0" } }, "pnpm-lock.yaml": lock });
  const memberOf = (lock: string) => ({ "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n", "apps/a/package.json": { name: "a", dependencies: { foo: "^1.0.0" } }, "pnpm-lock.yaml": lock });

  it.each([["file:../foo"], ["https://example.com/foo.tgz"], ["https://codeload.github.com/o/foo/tar.gz/0123456"]])("draws no row for a root or a block member whose entry selects %s, which has a package", async (selection) => {
    expect(await deliveredIds(rootOf(sourced(entryBlock(".", selection, selection), selection)))).toEqual([]);
    expect(await deliveredIds(memberOf(sourced(`  .: {}\n\n${entryBlock("apps/a", selection, selection)}`, selection)))).toEqual([]);
  });

  it("draws no row for the member lockfile pnpm writes with a rewritten file: specifier", async () => {
    expect(await deliveredIds(memberOf(sourced(`  .: {}\n\n${entryBlock("apps/a", "file:../../../foo", "file:../foo")}`)))).toEqual([]);
  });

  it("draws no row for an inline importer whose entry selects a source with a package", async () => {
    expect(await deliveredIds(memberOf(sourced("  .: {}\n\n  apps/a: {dependencies: {foo: {specifier: file:../foo, version: file:../foo}}}")))).toEqual([]);
  });

  it("draws the drift row for an entry selecting a source the lockfile holds no package for", async () => {
    expect(await deliveredIds(rootOf(sourced(entryBlock(".", "file:../foo", "file:../foo"), "file:../foo", "bar@file:../bar")))).toEqual(["SUP-LOCKFILE-DRIFT-package.json#foo"]);
  });

  // GitLab #3374. The four sentences are the operator's approved wording.
  describe("a declaration the lockfile leaves out", () => {
    const APPROVED = {
      title: (count: number) => `Lockfile sync was not checked for ${count} declaration(s) the lockfile leaves out`,
      evidence: (...declared: string[]) => `Not assessed: ${declared.map((each) => `${each}, and pnpm-lock.yaml does not record this declaration for this manifest`).join("; ")}. An override, a pnpmfile hook or ignoredOptionalDependencies can leave a declaration out on purpose, and whether one accounts for this was not established.`,
      impact: "The absence of a lockfile-drift row for a declaration listed here is not a finding that it is locked.",
      fix: "Check each named declaration against the override, hook or ignored dependency. If none accounts for it, run pnpm install and commit the lockfile.",
    };
    const FSEVENTS = 'apps/a/package.json declares fsevents "^2.3.3"';
    const block = "  apps/a:\n    optionalDependencies: {}";
    const override = "overrides:\n  fsevents: '-'\n\n";

    it.each(causes)("delivers the approved row and no drift row under %s", async (_cause, header, extra) => {
      for (const importer of [block, "  apps/a: {}"]) {
        const [row, ...rest] = await delivered(leftOut(header, extra, importer, recordsMs));
        expect(rest).toEqual([]);
        expect(row).toMatchObject({ id: LEFT, title: APPROVED.title(1), severity: "Info", coverageClass: "optional-scope", location: "apps/a/package.json", taxonomy: "Lockfile out of sync with manifest — coverage not assessed", evidence: APPROVED.evidence(FSEVENTS), impact: APPROVED.impact, fix: APPROVED.fix });
      }
    });

    it("keeps the drift row where the tree has none of the three", async () => {
      expect(await deliveredIds(leftOut("", {}, block, recordsMs))).toEqual(["SUP-LOCKFILE-DRIFT-apps/a/package.json#fsevents"]);
      expect(await deliveredIds(leftOut("overrides:\n  other: '-'\n\n", {}, block, recordsMs))).toEqual(["SUP-LOCKFILE-DRIFT-apps/a/package.json#fsevents"]);
    });

    it("draws neither row for a declaration the entry records, whichever of the three is present", async () => {
      for (const [, header, extra] of causes) expect(await deliveredIds(leftOut(header, extra, "  apps/a:\n    optionalDependencies:\n      ms:\n        specifier: ^2.1.3\n        version: 2.1.3", recordsMs, { ms: "^2.1.3" }))).toEqual([]);
    });

    it("draws neither row for a file: override the entry records in a lockfile with registry packages", async () => {
      const lock = sourced(`  .: {}\n\n${entryBlock("apps/a", "file:../foo", "file:../foo")}\n${recordsMs.split("\npackages:")[0]}`).replace("packages:\n\n", "packages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-aaaa}\n\n");
      expect(await deliveredIds(memberOf(lock))).toEqual([]);
    });

    it("names a declaration no drift check compares, which drew no row before", async () => {
      const declared = { sibling: "workspace:*", local: "file:../local" };
      const [row, ...rest] = await delivered(leftOut("ignoredOptionalDependencies:\n  - '*'\n\n", {}, block, recordsMs, declared));
      expect(rest).toEqual([]);
      expect(row).toMatchObject({ id: LEFT, title: APPROVED.title(2), evidence: APPROVED.evidence('apps/a/package.json declares sibling "workspace:*"', 'apps/a/package.json declares local "file:../local"') });
      // With nothing to account for it, absence of a source range is judged as before.
      expect(await deliveredIds(leftOut("", {}, block, recordsMs, declared))).toEqual([]);
    });

    it("counts two manifests of a workspace in one row, whichever comes first", async () => {
      for (const members of [["a", "b"], ["b", "a"]]) {
        const files = {
          "package.json": { name: "root", private: true }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
          ...Object.fromEntries(members.map((each) => [`apps/${each}/package.json`, { name: each, optionalDependencies: { fsevents: "^2.3.3" } }])),
          "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\n${override}importers:\n\n  .: {}\n\n  apps/a: {}\n\n  apps/b: {}\n`,
        };
        const [row, ...rest] = await delivered(files);
        expect(rest).toEqual([]);
        expect(row).toMatchObject({ title: APPROVED.title(2), location: "(repo-wide)", evidence: APPROVED.evidence(FSEVENTS, 'apps/b/package.json declares fsevents "^2.3.3"') });
      }
    });

    it("reads the project document of a two-document lockfile", async () => {
      const files = leftOut(override, {}, block, recordsMs);
      const env = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages: {}\n\nsnapshots: {}\n\n---\n";
      const [row, ...rest] = await delivered({ ...files, "pnpm-lock.yaml": env + (files["pnpm-lock.yaml"] as string) });
      expect(rest).toEqual([]);
      expect(row).toMatchObject({ id: LEFT, evidence: APPROVED.evidence(FSEVENTS) });
    });

    it("delivers the row to the document and the rendered page", async () => {
      const found = await delivered(leftOut(override, {}, "  apps/a: {}", recordsMs));
      const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
        client: "Fixture", subtitle: "Audit", date: "2026-12-23", commit: "fixture", auditor: "Harvey", confidential: true,
        overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Drift", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
      });
      expect(conservationLedger(found, document.findings).ok).toBe(true);
      const html = buildHtml(document) as string;
      expect(renderFidelityBreaches(document, html)).toEqual([]);
      expect(html).toContain(APPROVED.title(1));
      expect(html).toContain(APPROVED.impact);
    });
  });

  // 256-R2-2: the scanned root's tree is read from package-lock.json first, the inventory selects pnpm-lock.yaml.
  it("judges an unlisted member against the lockfile the inventory selected", async () => {
    const locked = "  .:\n    dependencies:\n      axios:\n        specifier: ^1.22.0\n        version: 1.22.0\n\n  libs/x: {}\n\npackages:\n\n  axios@1.22.0:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n\n  axios@1.22.0: {}";
    const found = await everyStage({
      ...unlistedMember("dependencies", "  libs/x: {}"),
      "package.json": { name: "root", dependencies: { axios: "^1.22.0" } },
      "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n\n${locked}\n`,
      "package-lock.json": { name: "root", lockfileVersion: 1, requires: true, dependencies: { axios: { version: "1.22.0" } } },
    });
    expect(advisoryRows(found)).toBeGreaterThan(0);
    expect(JSON.stringify(found.filter((row) => row.id.startsWith("DEP-CURATED")))).not.toContain("package-lock.json");
  });


  it.each([["peerDependencies", "  libs/x: {}"], ["dependencies", "  libs/x: {}"], ["dependencies", "  libs/x:\n    dependencies: {}"], ["peerDependencies", "  libs/x:\n    dependencies: {}"]])(
    "delivers the advisory rows of an unlisted member declaring axios in %s, written %j", async (section, key) => {
      const found = await everyStage(unlistedMember(section, key));
      expect(advisoryRows(found)).toBeGreaterThan(0);
      const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, found, {
        client: "Fixture", subtitle: "Audit", date: "2026-12-23", commit: "fixture", auditor: "Harvey", confidential: true,
        overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Advisories", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
      });
      const html = buildHtml(document) as string;
      expect(renderFidelityBreaches(document, html)).toEqual([]);
      expect(html).toContain("libs/x/package.json");
    });

  it("keeps the declared-range advisory row of an unlisted {} member a pnpmfile may leave out, and discloses it", async () => {
    const files = unlistedMember("dependencies", "  libs/x: {}");
    const found = await looked({ ...files, "pnpm-lock.yaml": (files["pnpm-lock.yaml"] as string).replace("importers:", "pnpmfileChecksum: sha256-abc\n\nimporters:") }, stubbed);
    expect(found.filter((row) => row.id.startsWith("DEP-OSVQ-")).map((row) => row.id)).toEqual(["DEP-OSVQ-GHSA-left-out-axios#libs/x/package.json"]);
    expect(found.map((row) => row.id)).toContain(LEFT);
    expect(found.map((row) => row.id)).not.toContain("SUP-NO-LOCKFILE-libs/x/package.json");
    expect(found.filter((row) => row.id.startsWith("SUP-LOCKFILE-DRIFT"))).toEqual([]);
  });

  it("keeps the supply-chain checks of an unlisted member", async () => {
    const files = { ...unlistedMember("dependencies", "  libs/x: {}"), "libs/x/package.json": { name: "x", dependencies: { axios: "*" } } };
    const found = await everyStage(files);
    expect(found.filter((row) => row.id.startsWith("SUP-UNPINNED")).map((row) => row.location)).toEqual(["libs/x/package.json"]);
  });

  it("keeps the missing-lockfile row for a key spelled as the per-importer reader does not look it up", async () => {
    for (const key of ["  libs/x/: {}", "  libs//x: {}", "  libs/../libs/x: {}"]) {
      expect((await everyStage(unlistedMember("dependencies", key))).map((row) => row.id), key).toContain("SUP-NO-LOCKFILE-libs/x/package.json");
    }
  });

  it("asks an indexed override map, however many declarations are asked about", () => {
    const overrides = Array.from({ length: 50 }, (_, i) => `  'other>pkg${i}': 1.0.0`);
    const records = lockfileImporters("pnpm-lock.yaml", ["lockfileVersion: '9.0'", "overrides:", ...overrides, "importers:", "  .:", "    dependencies: {}", ""].join("\n"));
    const search = vi.spyOn(String.prototype, "search");
    for (let i = 0; i < 50; i++) expect(records.recordFor({ dir: "", name: `pkg${i}`, specifiers: ["1.0.0"] }, [])).toBeDefined();
    expect(search).not.toHaveBeenCalled();
    search.mockRestore();
  });
});
