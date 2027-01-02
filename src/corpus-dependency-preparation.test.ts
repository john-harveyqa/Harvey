import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync, symlinkSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inspectCorpusDependencyInputs, prepareCorpusDependencies } from "./corpus-dependency-preparation.js";
import { readEntriesLstatSafe, readRecursiveSafe } from "./fs-walk.js";

// Whether this volume resolves `requested` to the file stored as `stored`: the question pnpm's own
// open() asks. APFS folds case, Unicode case and normalisation; ext4 folds nothing (GitLab #1473).
function volumeResolves(stored: string, requested: string): boolean {
  const dir = mkdtempSync(join(tmpdir(), "harvey-volume-fold-"));
  try {
    mkdirSync(dirname(join(dir, stored)), { recursive: true });
    writeFileSync(join(dir, stored), "");
    return lstatSync(join(dir, requested), { throwIfNoEntry: false })?.ino === lstatSync(join(dir, stored)).ino;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("relocatable corpus dependency preparation (#1872)", () => {
  // GitLab #2449: these cases run stand-in managers from folders the client-code sandbox does not open, so they pin the
  // path of a host with no sandbox; the sandboxed install is tested in src/client-install.test.ts.
  beforeEach(() => { vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable"); });
  afterEach(() => { vi.unstubAllEnvs(); });
  const dirs: string[] = [];
  afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  function fixture(manager: "npm" | "pnpm" | "yarn"): string {
    const dir = mkdtempSync(join(tmpdir(), `harvey-dependency-${manager}-`));
    dirs.push(dir);
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      name: `${manager}-fixture`,
      private: true,
      ...(manager === "pnpm" ? { dependencies: { "is-number": "7.0.0" } } : {}),
    }));
    if (manager === "npm") {
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "npm-fixture", lockfileVersion: 3, requires: true, packages: { "": { name: "npm-fixture" } } }));
    } else if (manager === "pnpm") {
      writeFileSync(join(dir, "pnpm-lock.yaml"), [
        "lockfileVersion: '9.0'",
        "settings:",
        "  autoInstallPeers: true",
        "  excludeLinksFromLockfile: false",
        "importers:",
        "  .:",
        "    dependencies:",
        "      is-number:",
        "        specifier: 7.0.0",
        "        version: 7.0.0",
        "packages:",
        "  is-number@7.0.0:",
        "    resolution: {integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==}",
        "    engines: {node: '>=0.12.0'}",
        "snapshots:",
        "  is-number@7.0.0: {}",
        "",
      ].join("\n"));
    } else {
      writeFileSync(join(dir, "yarn.lock"), "# yarn lockfile v1\n");
    }
    return dir;
  }

  function symlinksUnder(root: string): string[] {
    const found: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readEntriesLstatSafe(dir)) {
        if (entry.isSymbolicLink) found.push(entry.path);
        else if (entry.isDirectory) walk(entry.path);
      }
    };
    walk(root);
    return found;
  }

  it.each(["npm", "pnpm", "yarn"] as const)("materializes %s cold then offline from the same content address", async (manager) => {
    const targetA = fixture(manager);
    const targetB = fixture(manager);
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-cache-"));
    dirs.push(cacheDir);
    const invocations: { bin: string; args: string[]; cwd: string }[] = [];
    const common = {
      cacheDir,
      targetRevision: "same-pin",
      targetTree: "same-tree",
      packageManagerVersion: "exact-1.2.3",
      runInstall: (invocation: { bin: string; args: string[]; cwd: string }) => invocations.push(invocation),
    };
    const cold = await prepareCorpusDependencies({ ...common, targetDir: targetA });
    const warm = await prepareCorpusDependencies({ ...common, targetDir: targetB });

    expect(cold.status).toBe("miss");
    expect(warm.status).toBe("hit");
    expect(warm.key).toBe(cold.key);
    expect(invocations.map((invocation) => invocation.bin)).toEqual([manager, manager]);
    expect(invocations[1]!.args).toContain("--offline");
    expect(invocations.flatMap((invocation) => invocation.args).every((arg) => !arg.includes("node_modules"))).toBe(true);
    if (manager === "pnpm") expect(invocations[0]!.args).toContain("--config.enableGlobalVirtualStore=false");
  });

  it.each(["npm", "pnpm", "yarn"] as const)("runs the real %s package manager across different checkout paths", async (manager) => {
    const targetA = fixture(manager);
    const targetB = fixture(manager);
    const cacheDir = mkdtempSync(join(tmpdir(), `harvey-real-${manager}-store-`));
    dirs.push(cacheDir);
    const events: string[] = [];
    const cacheArgument = manager === "pnpm" ? relative(process.cwd(), cacheDir) : cacheDir;
    const common = { cacheDir: cacheArgument, targetRevision: "same-pin", targetTree: "same-tree", onEvent: (event: string) => events.push(event) };
    const cold = await prepareCorpusDependencies({ ...common, targetDir: targetA });
    const warm = await prepareCorpusDependencies({ ...common, targetDir: targetB });
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: true, packageManager: manager });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: true, packageManager: manager, key: cold.key });
    expect(events).toContainEqual(expect.stringContaining(`DEPENDENCY PREP HIT ${manager}`));
    if (manager === "pnpm") {
      expect(resolve(cacheArgument)).toBe(cacheDir);
      expect(readRecursiveSafe(targetA).some((path) => path.includes("harvey-real-pnpm-store"))).toBe(false);
      expect(symlinksUnder(cacheDir)).toEqual([]);
      expect(readRecursiveSafe(cacheDir).some((path) => /(^|\/)node_modules(\/|$)/.test(path))).toBe(false);
    }
  });

  it("canonicalizes a relative cache root before changing to the target cwd", async () => {
    const target = fixture("pnpm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-relative-store-"));
    dirs.push(cacheDir);
    const cacheArgument = relative(process.cwd(), cacheDir);
    const invocations: { args: string[]; cwd: string }[] = [];
    await prepareCorpusDependencies({
      targetDir: target,
      cacheDir: cacheArgument,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.1.3",
      runInstall: (invocation) => invocations.push(invocation),
    });
    const storeFlag = invocations[0]!.args.indexOf("--store-dir");
    const storeDir = invocations[0]!.args[storeFlag + 1]!;
    expect(storeFlag).toBeGreaterThan(-1);
    expect(storeDir.startsWith(cacheDir)).toBe(true);
    expect(storeDir.startsWith(target)).toBe(false);
    expect(invocations[0]!.cwd).toBe(target);
  });

  it("binds lockfile, manager version, runtime/install config, and target identity independently of checkout path", async () => {
    const targetA = fixture("npm");
    const targetB = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-identity-"));
    dirs.push(cacheDir);
    const runInstall = vi.fn();
    const build = async (targetDir: string, packageManagerVersion = "11.12.1", targetTree = "tree") => await prepareCorpusDependencies({
      targetDir, cacheDir, targetRevision: "pin", targetTree, packageManagerVersion, runInstall,
    });
    const first = await build(targetA);
    expect((await build(targetB)).status).toBe("hit");
    expect((await build(targetB, "11.12.2")).key).not.toBe(first.key);
    expect((await build(targetB, "11.12.1", "other-tree")).key).not.toBe(first.key);
    writeFileSync(join(targetB, ".npmrc"), "legacy-peer-deps=true\n");
    expect((await build(targetB)).key).not.toBe(first.key);
    writeFileSync(join(targetB, "package-lock.json"), JSON.stringify({ name: "npm-fixture", lockfileVersion: 3, packages: { "": { name: "changed" } } }));
    expect((await build(targetB)).key).not.toBe(first.key);
  });

  it("fails cacheability on conflicting locks, manager declarations, or declared executable versions", async () => {
    const multipleLocks = fixture("pnpm");
    writeFileSync(join(multipleLocks, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{}}}\n');
    expect(inspectCorpusDependencyInputs(multipleLocks, "pnpm", "11.12.1").packageManagerReason).toContain("multiple package-manager lockfile families");

    const declarationMismatch = fixture("npm");
    const mismatchPackage = JSON.parse(readFileSync(join(declarationMismatch, "package.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(declarationMismatch, "package.json"), JSON.stringify({ ...mismatchPackage, packageManager: "pnpm@11.12.1" }));
    expect(inspectCorpusDependencyInputs(declarationMismatch, "npm", "11.12.1").packageManagerReason).toContain("declares pnpm but lockfile detection selected npm");

    const versionMismatch = fixture("npm");
    const versionPackage = JSON.parse(readFileSync(join(versionMismatch, "package.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(versionMismatch, "package.json"), JSON.stringify({ ...versionPackage, packageManager: "npm@11.12.0" }));
    expect(inspectCorpusDependencyInputs(versionMismatch, "npm", "11.12.1").packageManagerReason).toContain("executable is 11.12.1");
  });

  it.each([
    { manager: "npm" as const, file: "package.json", change: (text: string) => JSON.stringify({ ...JSON.parse(text), dependencies: { alias: "npm:is-number@7.0.0" } }) },
    { manager: "pnpm" as const, file: "pnpm-workspace.yaml", change: () => "packages: ['.']\ncatalog:\n  react: 19.0.0\n" },
    { manager: "yarn" as const, file: ".yarnrc.yml", change: () => "packageExtensions:\n  example@*:\n    dependencies:\n      react: 19.0.0\n" },
  ])("binds adversarial $manager alias/catalog/workspace installation shape", ({ manager, file, change }) => {
    const targetA = fixture(manager);
    const targetB = fixture(manager);
    const before = inspectCorpusDependencyInputs(targetA, manager, "exact-1.2.3");
    const path = join(targetB, file);
    writeFileSync(path, change(existsSync(path) ? readFileSync(path, "utf8") : "{}"));
    const changed = inspectCorpusDependencyInputs(targetB, manager, "exact-1.2.3");
    expect(changed.installConfiguration).not.toBe(before.installConfiguration);
  });

  it("invalidates preparation when any install-visible environment value changes", async () => {
    const targetA = fixture("npm");
    const targetB = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-environment-"));
    dirs.push(cacheDir);
    const runInstall = vi.fn();
    const baseEnvironment = { HOME: "/identity/home-a", PATH: "/identity/bin-a", TMPDIR: "/identity/tmp-a" };
    const build = async (targetDir: string, environment: NodeJS.ProcessEnv) => await prepareCorpusDependencies({
      targetDir,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      environment,
      runInstall,
    });
    const first = await build(targetA, baseEnvironment);
    expect(await build(targetB, baseEnvironment)).toMatchObject({ status: "hit", key: first.key });
    for (const [name, value] of [["HOME", "/identity/home-b"], ["PATH", "/identity/bin-b"], ["TMPDIR", "/identity/tmp-b"]] as const) {
      const moved = await build(targetB, { ...baseEnvironment, [name]: value });
      expect(moved.status).toBe("miss");
      expect(moved.key).not.toBe(first.key);
    }
  });

  // pnpm 11.1.3 loads a root .pnpmfile.mjs and the files named by pnpm-workspace.yaml `pnpmfile`;
  // both are target code inside the install, so they key the receipt and are disclosed (GitLab #1473).
  // A 4th element names the [stored, requested] pair a volume must resolve for pnpm to load the hook;
  // where this volume does not, pnpm does not load it either and it must not be held or disclosed.
  it.each([
    [".pnpmfile.mjs", {}, ".pnpmfile.mjs"],
    ["a pnpm-workspace.yaml pnpmfile setting", { "pnpm-workspace.yaml": "pnpmfile:\n  - hooks/install.cjs\n" }, "hooks/install.cjs"],
    ["a pnpm 10 .npmrc pnpmfile setting", { ".npmrc": "pnpmfile=./hooks/install.cjs\n" }, "hooks/install.cjs"],
    ["a pnpm 10 .npmrc pnpmfile[] list", { ".npmrc": "pnpmfile[]=hooks/install.cjs\npnpmfile[]=hooks/later.cjs\n" }, "hooks/install.cjs"],
    ["a YAML << merge key", { "pnpm-workspace.yaml": "base: &b {pnpmfile: hooks/install.cjs}\n<<: *b\n" }, "hooks/install.cjs"],
    ["an upper-case .PNPMFILE.MJS", {}, ".PNPMFILE.MJS", [".PNPMFILE.MJS", ".pnpmfile.mjs"]],
    ["a long-s .pnpmfile.mj\u017f", {}, ".pnpmfile.mj\u017f", [".pnpmfile.mj\u017f", ".pnpmfile.mjs"]],
    ["an fi-ligature .pnpm\ufb01le.mjs", {}, ".pnpm\ufb01le.mjs", [".pnpm\ufb01le.mjs", ".pnpmfile.mjs"]],
    ["a setting whose directory is Hooks/ on disk", { "pnpm-workspace.yaml": "pnpmfile: hooks/install.cjs\n" }, "Hooks/install.cjs", ["Hooks/install.cjs", "hooks/install.cjs"]],
    ["a setting in pnpm-work\u017fpace.yaml", { "pnpm-work\u017fpace.yaml": "pnpmfile: hooks/install.cjs\n" }, "hooks/install.cjs", ["pnpm-work\u017fpace.yaml", "pnpm-workspace.yaml"]],
    ["an NFC setting naming an NFD-stored file", { "pnpm-workspace.yaml": "pnpmfile: hooks/caf\u00e9.cjs\n" }, "hooks/cafe\u0301.cjs", ["hooks/cafe\u0301.cjs", "hooks/caf\u00e9.cjs"]],
    ["an NFC setting naming a file in an NFD-stored directory", { "pnpm-workspace.yaml": "pnpmfile: caf\u00e9/install.cjs\n" }, "cafe\u0301/install.cjs", ["cafe\u0301/install.cjs", "caf\u00e9/install.cjs"]],
    ["a setting hooks/xss.cjs for a file stored as hooks/x\u00df.cjs", { "pnpm-workspace.yaml": "pnpmfile: hooks/xss.cjs\n" }, "hooks/x\u00df.cjs", ["hooks/x\u00df.cjs", "hooks/xss.cjs"]],
  ] as Array<[string, Record<string, string>, string, (readonly [string, string])?]>)("keys the receipt on, and discloses, a target pnpmfile loaded through %s (#1473)", async (_label, settings, hook, fold) => {
    const loads = fold === undefined || volumeResolves(fold[0], fold[1]);
    const target = fixture("pnpm");
    for (const [path, content] of Object.entries(settings)) writeFileSync(join(target, path), content);
    mkdirSync(dirname(join(target, hook)), { recursive: true });
    writeFileSync(join(target, hook), "export const hooks = {};\n");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-pnpmfile-"));
    dirs.push(cacheDir);
    const options = { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", runInstall: vi.fn() };
    const cold = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true });
    const before = inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration;
    writeFileSync(join(target, hook), "export const hooks = { readPackage: (pkg) => pkg };\n");
    const after = inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration;
    if (!loads) {
      expect(cold.sourceTreeReason ?? "").not.toContain(hook);
      expect(after).toBe(before);
      return;
    }
    expect(cold.sourceTreeCacheable).toBe(false);
    // Named by its on-disk spelling, because that is the file the install-input walk holds.
    expect(cold.sourceTreeReason).toContain(`target pnpmfile code may execute during pnpm install and rewrite source/configuration: ${hook}`);
    expect(cold.sourceTreeReason).toContain("files a pnpmfile reads other than through a static import or require are not install inputs");
    if (fold) expect(cold.sourceTreeReason).not.toContain("resolves to no file");
    expect(after).not.toBe(before);
    expect((await prepareCorpusDependencies(options)).key).not.toBe(cold.key);
  });

  it("discloses every pnpmfile shape no install input can hold, and only for pnpm (#1473)", async () => {
    const target = fixture("pnpm");
    writeFileSync(join(target, "pnpm-workspace.yaml"), [
      "pnpmfile:", "  - ../outside.cjs", "  - /abs/hook.cjs", "  - ~/home-hook.cjs", "  - 'hooks\\back.cjs'", "  - node_modules/dep/hook.cjs", "  - hooks/no-extension", "  - ${HOOK}.cjs",
      "globalPnpmfile: hooks/global.cjs",
      "configDependencies:", "  pnpm-plugin-fixture: 1.0.0+sha512-fixture", "  plain-config: 1.0.0+sha512-fixture", "",
    ].join("\n"));
    mkdirSync(join(target, "hooks"));
    writeFileSync(join(target, "hooks", "global.cjs"), "module.exports = {};\n");
    const options = { targetDir: target, cacheDir: mkdtempSync(join(tmpdir(), "harvey-dependency-pnpmfile-shape-")), targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", runInstall: vi.fn() };
    dirs.push(options.cacheDir);
    const result = await prepareCorpusDependencies(options);
    expect(result.sourceTreeReason).toContain("rewrite source/configuration: hooks/global.cjs;");
    for (const disclosed of [
      'pnpm-workspace.yaml pnpmfile "../outside.cjs" resolves outside the target',
      'pnpm-workspace.yaml pnpmfile "/abs/hook.cjs" resolves outside the target',
      'pnpm-workspace.yaml pnpmfile "~/home-hook.cjs" resolves outside the target (pnpm expands ~ to HOME)',
      'pnpm-workspace.yaml pnpmfile "hooks\\\\back.cjs" contains a backslash',
      'pnpm-workspace.yaml pnpmfile "node_modules/dep/hook.cjs" is inside a directory the install-input walk skips',
      'pnpm-workspace.yaml pnpmfile "hooks/no-extension" has no .cjs/.mjs/.js extension',
      'pnpm-workspace.yaml pnpmfile "${HOOK}.cjs" expands an environment variable',
      "config-dependency plugin pnpmfiles execute from node_modules/.pnpm-config, pinned by pnpm-workspace.yaml rather than held as target files: pnpm-plugin-fixture",
    ]) expect(result.sourceTreeReason).toContain(disclosed);
    expect(result.sourceTreeReason).not.toContain("plain-config");

    const npmTarget = fixture("npm");
    writeFileSync(join(npmTarget, ".pnpmfile.mjs"), "export const hooks = {};\n");
    const npm = await prepareCorpusDependencies({ ...options, targetDir: npmTarget, packageManagerVersion: "11.12.1" });
    expect(npm.sourceTreeReason ?? "").not.toContain("pnpmfile");
  });

  // A pnpmfile's imports run inside every pnpm install, as the pnpmfile does (GitLab #1631).
  const IMPORTING = {
    ".pnpmfile.mjs": 'import { readFileSync } from "node:fs";\nimport { helper } from "./hooks/helper.mjs";\nexport const hooks = { readPackage: helper, readFileSync };\n',
    "hooks/helper.mjs": 'import deep from "./lib/deep.cjs";\nexport * from "./lib/shared.mjs";\nexport const helper = (pkg) => deep(pkg);\n',
    "hooks/lib/deep.cjs": 'const path = require("path");\nmodule.exports = (pkg) => require("./data.json") && path && pkg;\n',
    "hooks/lib/shared.mjs": "export const shared = true;\n",
    "hooks/lib/data.json": "{}\n",
  };
  function writeFiles(target: string, files: Record<string, string>): void {
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), content);
    }
  }
  function preparationOptions(target: string) {
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-pnpmfile-modules-"));
    dirs.push(cacheDir);
    return { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", runInstall: vi.fn() };
  }

  it("keys the receipt on, and discloses, every module a pnpmfile statically imports (#1631)", async () => {
    const target = fixture("pnpm");
    writeFiles(target, IMPORTING);
    const cold = await prepareCorpusDependencies(preparationOptions(target));
    expect(cold.sourceTreeReason).toContain("rewrite source/configuration: .pnpmfile.mjs, hooks/helper.mjs, hooks/lib/data.json, hooks/lib/deep.cjs, hooks/lib/shared.mjs;");
    expect(cold.sourceTreeReason).not.toContain("not covered as install inputs");
    for (const path of Object.keys(IMPORTING).slice(1)) {
      const before = inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration;
      writeFileSync(join(target, path), `${readFileSync(join(target, path), "utf8")}\n`);
      expect(inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration, path).not.toBe(before);
    }
    const unrelated = inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration;
    writeFileSync(join(target, "hooks", "unimported.mjs"), "export {};\n");
    expect(inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration).toBe(unrelated);
  });

  it.each([
    ["a computed dynamic import", { ".pnpmfile.mjs": "const name = './x.mjs';\nawait import(name);\n" }, ".pnpmfile.mjs loads a computed specifier (import(name))"],
    ["a computed require", { ".pnpmfile.cjs": "require(process.env.HOOK);\n" }, ".pnpmfile.cjs loads a computed specifier (require(process.env.HOOK))"],
    ["a bare package specifier", { ".pnpmfile.cjs": "require('lodash');\n" }, '.pnpmfile.cjs imports "lodash", which loads a package or import-map entry the install-input walk does not hold'],
    ["a subpath import", { ".pnpmfile.mjs": "import '#hooks';\n" }, '.pnpmfile.mjs imports "#hooks", which loads a package or import-map entry'],
    ["an aliased require", { ".pnpmfile.cjs": "const load = require;\nload('./x.cjs');\n" }, ".pnpmfile.cjs uses require other than as a direct call with a literal specifier"],
    ["createRequire", { ".pnpmfile.mjs": "import { createRequire } from 'node:module';\ncreateRequire(import.meta.url)('./x.cjs');\n" }, ".pnpmfile.mjs uses createRequire other than as a direct call"],
    ["an extension-less relative specifier", { ".pnpmfile.cjs": "require('./hooks/plain');\n", "hooks/plain.js": "" }, '.pnpmfile.cjs imports "./hooks/plain", which has no .cjs/.mjs/.js/.json extension'],
    ["a specifier outside the target", { ".pnpmfile.cjs": "require('../outside.cjs');\n" }, '.pnpmfile.cjs imports "../outside.cjs", which resolves outside the target'],
    ["a URL specifier", { ".pnpmfile.mjs": "import 'file:///etc/hook.mjs';\n" }, '.pnpmfile.mjs imports "file:///etc/hook.mjs", which resolves outside the target'],
    ["an absent relative module", { ".pnpmfile.cjs": "require('./hooks/missing.cjs');\n" }, '.pnpmfile.cjs imports "./hooks/missing.cjs", which resolves to no file in the target'],
    ["a module under node_modules", { ".pnpmfile.cjs": "require('./node_modules/dep/hook.cjs');\n" }, '.pnpmfile.cjs imports "./node_modules/dep/hook.cjs", which is inside a directory the install-input walk skips'],
    ["a percent-encoded specifier", { ".pnpmfile.mjs": "import './caf%C3%A9.mjs';\n" }, '.pnpmfile.mjs imports "./caf%C3%A9.mjs", which has URL syntax'],
    ["an unfollowed load inside an imported module", { ".pnpmfile.cjs": "require('./hooks/a.cjs');\n", "hooks/a.cjs": "require(name);\n" }, "hooks/a.cjs loads a computed specifier (require(name))"],
  ] as Array<[string, Record<string, string>, string]>)("discloses %s in a pnpmfile as not covered, never silently (#1631)", async (_label, files, disclosed) => {
    const target = fixture("pnpm");
    writeFiles(target, files);
    const result = await prepareCorpusDependencies(preparationOptions(target));
    expect(result.sourceTreeReason).toContain("pnpmfile settings or imports not covered as install inputs: ");
    expect(result.sourceTreeReason).toContain(disclosed);
  });

  it("discloses a configured pnpmfile that names no file, which Node may resolve to another (#1650)", async () => {
    const target = fixture("pnpm");
    writeFiles(target, { "pnpm-workspace.yaml": "pnpmfile: hooks/x.cjs\n", "hooks/x.cjs.js": "module.exports = {};\n" });
    const result = await prepareCorpusDependencies(preparationOptions(target));
    expect(result.sourceTreeReason).toContain('pnpm-workspace.yaml pnpmfile "hooks/x.cjs" resolves to no file in the target, so Node module resolution may load a different one');
  });

  // On a case-folding volume a shipped NODE_MODULES is the directory pnpm installs into (GitLab #1647).
  const folds = volumeResolves("NODE_MODULES/probe", "node_modules/probe");
  it.skipIf(!folds)("skips a directory the volume resolves a skipped name to, in the digest and lifecycle walks (#1647)", async () => {
    const target = fixture("pnpm");
    const shipped = (name: string) => JSON.stringify({ name, scripts: { postinstall: "node rewrite.js" } });
    writeFiles(target, { "NODE_MODULES/shipped/package.json": shipped("shipped"), "Dist/package.json": shipped("built") });
    const result = await prepareCorpusDependencies(preparationOptions(target));
    expect(result.sourceTreeReason ?? "").not.toContain("NODE_MODULES/shipped");
    expect(result.sourceTreeReason ?? "").not.toContain("Dist/package.json");
    const before = inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration;
    writeFiles(target, { "NODE_MODULES/shipped/package.json": shipped("shipped-changed"), "Dist/package.json": shipped("built-changed") });
    expect(inspectCorpusDependencyInputs(target, "pnpm", "11.1.3").installConfiguration).toBe(before);
  });

  it.skipIf(!folds)("classifies a configured pnpmfile through a folded skip directory as not held (#1647)", async () => {
    const target = fixture("pnpm");
    writeFiles(target, { "NODE_MODULES/hook.cjs": "module.exports = {};\n", "pnpm-workspace.yaml": "pnpmfile: Node_Modules/hook.cjs\n" });
    const result = await prepareCorpusDependencies(preparationOptions(target));
    expect(result.sourceTreeReason).toContain('pnpm-workspace.yaml pnpmfile "Node_Modules/hook.cjs" is inside a directory the install-input walk skips');
  });

  it("keeps quality results fresh for executable Knip control config and install hooks", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "knip.js"), "module.exports = { entry: [process.env.DYNAMIC_ENTRY] };\n");
    const pkg = JSON.parse(readFileSync(join(target, "package.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(target, "package.json"), JSON.stringify({ ...pkg, scripts: { postinstall: "node fetch-current-state.js" } }));
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-dynamic-"));
    dirs.push(cacheDir);
    const options = {
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    };
    const cold = await prepareCorpusDependencies(options);
    const warm = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: false, key: cold.key });
    expect(warm.reason).toContain("install lifecycle scripts can observe time/network state");
    expect(warm.reason).toContain("executable framework/plugin configuration Knip may load can observe time/network/unkeyed state");
    expect(warm.reason).toContain("knip.js");
  });

  it("keeps installed transitive lifecycle scripts non-cacheable after clean and offline materialization", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "package-lock.json"), JSON.stringify({
      name: "npm-fixture",
      lockfileVersion: 3,
      packages: {
        "": { name: "npm-fixture", dependencies: { "stateful-dependency": "1.0.0" } },
        "node_modules/stateful-dependency": {
          name: "stateful-dependency",
          version: "1.0.0",
          integrity: "sha512-fixture",
          hasInstallScript: true,
        },
      },
    }));
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-transitive-lifecycle-"));
    dirs.push(cacheDir);
    const runInstall = () => {
      const dependency = join(target, "node_modules", "stateful-dependency");
      mkdirSync(dependency, { recursive: true });
      writeFileSync(join(dependency, "package.json"), JSON.stringify({
        name: "stateful-dependency",
        version: "1.0.0",
        scripts: { postinstall: "node rewrite-project.js" },
      }));
    };
    const options = { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall };
    const cold = await prepareCorpusDependencies(options);
    const warm = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: false, key: cold.key });
    expect(warm.reason).toContain("resolved npm packages declare lifecycle execution in the lockfile");
    expect(warm.reason).toContain("installed dependency lifecycle scripts can observe or mutate project state");
    expect(warm.reason).toContain("stateful-dependency@1.0.0 (postinstall)");
  });

  it("keeps an enumerable installed dependency tree with no lifecycle scripts cacheable", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "package-lock.json"), JSON.stringify({
      name: "npm-fixture",
      lockfileVersion: 3,
      packages: {
        "": { name: "npm-fixture", dependencies: { "plain-dependency": "1.0.0" } },
        "node_modules/plain-dependency": { name: "plain-dependency", version: "1.0.0", integrity: "sha512-fixture" },
      },
    }));
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-no-lifecycle-"));
    dirs.push(cacheDir);
    const runInstall = () => {
      const dependency = join(target, "node_modules", "plain-dependency");
      mkdirSync(dependency, { recursive: true });
      writeFileSync(join(dependency, "package.json"), JSON.stringify({ name: "plain-dependency", version: "1.0.0" }));
    };
    const options = { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall };
    const cold = await prepareCorpusDependencies(options);
    const warm = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: true });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: true, key: cold.key });
  });

  it("fails fresh when the lock resolves dependencies but their installed lifecycle surface is absent", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "package-lock.json"), JSON.stringify({
      name: "npm-fixture",
      lockfileVersion: 3,
      packages: {
        "": { name: "npm-fixture", dependencies: { opaque: "1.0.0" } },
        "node_modules/opaque": { name: "opaque", version: "1.0.0", integrity: "sha512-fixture" },
      },
    }));
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-opaque-lifecycle-"));
    dirs.push(cacheDir);
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    expect(result).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(result.reason).toContain("installed dependency lifecycle reachability could not be proven");
    expect(result.reason).toContain("no physical installed package manifests were enumerable");
  });

  it.each([
    {
      label: "Vite's default provider config",
      configure: (target: string) => writeFileSync(join(target, "vite.config.js"), "module.exports = { build: { lib: { entry: process.env.ENTRY } } };\n"),
      expected: "vite.config.js",
    },
    {
      label: "a non-Vite provider config in a declared workspace",
      configure: (target: string) => {
        const pkg = JSON.parse(readFileSync(join(target, "package.json"), "utf8")) as Record<string, unknown>;
        writeFileSync(join(target, "package.json"), JSON.stringify({ ...pkg, workspaces: ["packages/*"] }));
        mkdirSync(join(target, "packages", "app"), { recursive: true });
        writeFileSync(join(target, "packages", "app", "package.json"), '{"name":"workspace-app","private":true}\n');
        writeFileSync(join(target, "packages", "app", "jest.config.cjs"), "module.exports = () => ({ roots: [process.env.HOME] });\n");
      },
      expected: "packages/app/jest.config.cjs",
    },
    {
      label: "a custom executable provider input named only by static Knip config",
      configure: (target: string) => {
        mkdirSync(join(target, "tooling"));
        writeFileSync(join(target, "tooling", "runtime.ts"), "export default { entry: [process.env.ENTRY] };\n");
        writeFileSync(join(target, "knip.json"), JSON.stringify({ vite: { config: ["tooling/runtime.ts"] } }));
      },
      expected: "tooling/runtime.ts",
    },
  ])("marks quality non-cacheable for $label", async ({ configure, expected }) => {
    const target = fixture("npm");
    configure(target);
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-provider-config-"));
    dirs.push(cacheDir);
    const options = {
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    };
    const cold = await prepareCorpusDependencies(options);
    const warm = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: false, key: cold.key });
    expect(warm.reason).toContain("executable framework/plugin configuration Knip may load can observe time/network/unkeyed state");
    expect(warm.reason).toContain(expected);
  });

  it("resolves package-manager brace workspaces with Knip's own glob semantics", async () => {
    const target = fixture("npm");
    const pkg = JSON.parse(readFileSync(join(target, "package.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(target, "package.json"), JSON.stringify({ ...pkg, workspaces: ["packages/{app,lib}"] }));
    for (const name of ["app", "lib"]) {
      mkdirSync(join(target, "packages", name), { recursive: true });
      writeFileSync(join(target, "packages", name, "package.json"), JSON.stringify({ name: `workspace-${name}`, private: true }));
    }
    writeFileSync(join(target, "packages", "app", "vite.config.js"), "module.exports = { build: { lib: { entry: process.env.HOME } } };\n");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-brace-workspace-"));
    dirs.push(cacheDir);
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    expect(result).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(result.reason).toContain("packages/app/vite.config.js");
  });

  it("keeps quality fresh when package-manager workspace declarations are not enumerable", async () => {
    const target = fixture("npm");
    const pkg = JSON.parse(readFileSync(join(target, "package.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(target, "package.json"), JSON.stringify({ ...pkg, workspaces: "packages/*" }));
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-unknown-workspace-"));
    dirs.push(cacheDir);
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    expect(result).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(result.reason).toContain("package.json#workspaces is not a statically enumerable string array");
  });

  it("fails safe when Knip's executable input set cannot be proven", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "knip.json"), "{ this is not static JSON }\n");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-unknown-config-"));
    dirs.push(cacheDir);
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    expect(result).toMatchObject({ status: "miss", complete: true, cacheable: false });
    expect(result.reason).toContain("Knip's complete executable configuration input set could not be proven");
    expect(result.reason).toContain("knip.json could not be parsed");
  });

  it("keeps benign static Knip and provider configuration cacheable", async () => {
    const target = fixture("npm");
    writeFileSync(join(target, "knip.jsonc"), '{\n  // Static paths are content-addressed by the target tree.\n  "entry": ["src/index.ts"]\n}\n');
    writeFileSync(join(target, ".eslintrc.json"), '{"extends":[]}\n');
    writeFileSync(join(target, "tsconfig.json"), '{"compilerOptions":{"strict":true}}\n');
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-static-config-"));
    dirs.push(cacheDir);
    const options = {
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    };
    const cold = await prepareCorpusDependencies(options);
    const warm = await prepareCorpusDependencies(options);
    expect(cold).toMatchObject({ status: "miss", complete: true, cacheable: true });
    expect(warm).toMatchObject({ status: "hit", complete: true, cacheable: true, key: cold.key });
  });

  it("yields the event loop while the real Knip configuration child runs", async () => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-knip-heartbeat-"));
    dirs.push(cacheDir);
    let heartbeats = 0;
    const heartbeat = setInterval(() => { heartbeats += 1; }, 1);
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    clearInterval(heartbeat);
    expect(result).toMatchObject({ complete: true, status: "miss" });
    expect(heartbeats).toBeGreaterThan(0);
  });

  it.each([4, 5])("applies the combined 8 MiB Knip discovery budget to %i MiB on each real stream", async (streamMiB) => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-knip-combined-output-"));
    dirs.push(cacheDir);
    const preload = join(cacheDir, "combined-output.cjs");
    writeFileSync(preload, `
if (process.env.HARVEY_KNIP_CONFIG_REQUEST) {
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...rest) => {
    const output = Buffer.from(chunk);
    const padded = Buffer.concat([output, Buffer.alloc(${streamMiB} * 1024 * 1024 - output.length, ' ')]);
    process.stderr.write(Buffer.alloc(${streamMiB} * 1024 * 1024, 'e'), () => write(padded, ...rest));
    return true;
  };
}
`);
    const originalNodeOptions = process.env.NODE_OPTIONS;
    try {
      process.env.NODE_OPTIONS = `${originalNodeOptions ?? ""} --require=${preload}`.trim();
      const result = await prepareCorpusDependencies({ targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall: vi.fn() });
      expect(result).toMatchObject({ complete: true, status: "miss", cacheable: streamMiB === 4 });
      if (streamMiB === 5) {
        expect(result.reason).toContain("provider/config catalog could not be enumerated");
        expect(result.reason).toContain("ENOBUFS");
      }
    } finally {
      if (originalNodeOptions === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = originalNodeOptions;
    }
  });

  it("closes Knip discovery stdin and retains a real nonzero child status", async () => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-knip-stdin-"));
    dirs.push(cacheDir);
    const preload = join(cacheDir, "stdin-control.cjs");
    const marker = join(cacheDir, "stdin-ended");
    writeFileSync(preload, String.raw`
const fs = require("node:fs");
if (process.env.HARVEY_KNIP_STDIN_CONTROL === "wait") {
  let inputEnded = false;
  let watchdog;
  process.stdin.resume();
  process.stdin.once("end", () => {
    inputEnded = true;
    if (watchdog) clearTimeout(watchdog);
    fs.writeFileSync(process.env.HARVEY_KNIP_STDIN_MARKER, "ended");
  });
  const originalWrite = process.stdout.write;
  process.stdout.write = function (...args) {
    const chunk = args[0];
    const nonempty = typeof chunk === "string" ? Buffer.byteLength(chunk) > 0 : (chunk?.byteLength ?? 0) > 0;
    if (!inputEnded && !watchdog && nonempty) watchdog = setTimeout(() => process.exit(37), 250);
    return Reflect.apply(originalWrite, this, args);
  };
  const delay = Number(process.env.HARVEY_KNIP_STARTUP_DELAY_MS ?? 0);
  const deadline = performance.now() + delay;
  while (performance.now() < deadline) { /* controlled preload startup delay */ }
} else if (process.env.HARVEY_KNIP_STDIN_CONTROL === "nonzero") {
  process.exit(37);
}
`);
    const originalNodeOptions = process.env.NODE_OPTIONS;
    const originalControl = process.env.HARVEY_KNIP_STDIN_CONTROL;
    const originalMarker = process.env.HARVEY_KNIP_STDIN_MARKER;
    const originalDelay = process.env.HARVEY_KNIP_STARTUP_DELAY_MS;
    process.env.NODE_OPTIONS = `${originalNodeOptions ?? ""} --require=${preload}`.trim();
    process.env.HARVEY_KNIP_STDIN_MARKER = marker;
    process.env.HARVEY_KNIP_STARTUP_DELAY_MS = "350";
    const options = {
      targetDir: target,
      cacheDir,
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    };
    try {
      process.env.HARVEY_KNIP_STDIN_CONTROL = "wait";
      const completed = await prepareCorpusDependencies(options);
      expect(completed).toMatchObject({ complete: true, status: "miss", cacheable: true });
      expect(readFileSync(marker, "utf8")).toBe("ended");

      rmSync(marker);
      const missingEof = await new Promise<{ code?: number | string | null; stdout: string }>((resolveRun) => {
        execFile(process.execPath, ["--eval", 'process.stdout.write("READY")'], {
          cwd: target,
          env: process.env,
          encoding: "utf8",
        }, (error, stdout) => resolveRun({ code: error?.code, stdout }));
      });
      expect(missingEof).toEqual({ code: 37, stdout: "READY" });

      process.env.HARVEY_KNIP_STDIN_CONTROL = "nonzero";
      const failed = await prepareCorpusDependencies({ ...options, targetRevision: "nonzero" });
      expect(failed).toMatchObject({ complete: true, status: "miss", cacheable: false });
      expect(failed.reason).toContain("discovery process failed (status 37, signal none, code none)");
    } finally {
      if (originalNodeOptions === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = originalNodeOptions;
      if (originalControl === undefined) delete process.env.HARVEY_KNIP_STDIN_CONTROL;
      else process.env.HARVEY_KNIP_STDIN_CONTROL = originalControl;
      if (originalMarker === undefined) delete process.env.HARVEY_KNIP_STDIN_MARKER;
      else process.env.HARVEY_KNIP_STDIN_MARKER = originalMarker;
      if (originalDelay === undefined) delete process.env.HARVEY_KNIP_STARTUP_DELAY_MS;
      else process.env.HARVEY_KNIP_STARTUP_DELAY_MS = originalDelay;
    }
  });

  // #1366: the Knip discovery child installs a SIGTERM handler that returns without exiting and
  // never prints. The 30s production deadline and 5s grace are overridden; the control asserts the
  // handler ran (readiness preceded the signal) and that the owned pid is gone when the owner
  // returns, so a child killed before it was ready does not pass this vacuously.
  it("escalates a SIGTERM-resistant Knip discovery child to SIGKILL and reports the bounded close", async () => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-knip-resistant-"));
    dirs.push(cacheDir);
    const preload = join(cacheDir, "resist.cjs");
    const handled = join(cacheDir, "resist-handled");
    const pidFile = join(cacheDir, "resist-pid");
    // Loading knip's real plugin catalog keeps the child CPU-bound for longer than a short test
    // deadline, and a SIGTERM that lands mid-load is answered only once the loop yields — so the
    // control would race the real import. Point the script at a stub dist that resolves instantly;
    // `ready` is written when the script's final write arrives, i.e. once the child is idle.
    const stubDist = join(cacheDir, "knip-stub");
    mkdirSync(join(stubDist, "util"), { recursive: true });
    writeFileSync(join(stubDist, "plugins.js"), "export const PluginEntries = [];\n");
    writeFileSync(join(stubDist, "constants.js"), "export const KNIP_CONFIG_LOCATIONS = [];\n");
    writeFileSync(join(stubDist, "util", "glob.js"), "export const _dirGlob = async () => []; export const _glob = async () => [];\n");
    writeFileSync(join(stubDist, "util", "fs.js"), "export const parseJSONC = () => ({});\n");
    const ready = join(cacheDir, "resist-ready");
    writeFileSync(preload, String.raw`
const fs = require("node:fs");
if (process.env.HARVEY_KNIP_CONFIG_REQUEST && process.env.HARVEY_KNIP_RESIST_PID) {
  process.on("SIGTERM", () => { fs.writeFileSync(process.env.HARVEY_KNIP_RESIST_HANDLED, "handled"); });
  fs.writeFileSync(process.env.HARVEY_KNIP_RESIST_PID, String(process.pid));
  process.env.HARVEY_KNIP_DIST = process.env.HARVEY_KNIP_RESIST_DIST;
  // Swallow the discovery document and keep the loop alive, so the child neither answers nor exits.
  process.stdout.write = () => { fs.writeFileSync(process.env.HARVEY_KNIP_RESIST_READY, "ready"); return true; };
  setInterval(() => {}, 1000);
}
`);
    const saved = { NODE_OPTIONS: process.env.NODE_OPTIONS, HARVEY_KNIP_RESIST_PID: process.env.HARVEY_KNIP_RESIST_PID, HARVEY_KNIP_RESIST_HANDLED: process.env.HARVEY_KNIP_RESIST_HANDLED, HARVEY_KNIP_RESIST_DIST: process.env.HARVEY_KNIP_RESIST_DIST, HARVEY_KNIP_RESIST_READY: process.env.HARVEY_KNIP_RESIST_READY };
    process.env.NODE_OPTIONS = `${saved.NODE_OPTIONS ?? ""} --require=${preload}`.trim();
    process.env.HARVEY_KNIP_RESIST_PID = pidFile;
    process.env.HARVEY_KNIP_RESIST_HANDLED = handled;
    process.env.HARVEY_KNIP_RESIST_DIST = stubDist;
    process.env.HARVEY_KNIP_RESIST_READY = ready;
    let pid: number | undefined;
    try {
      const result = await prepareCorpusDependencies({
        targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall: vi.fn(),
        childBounds: { knipDiscoveryTimeoutMs: 1500, terminationGraceMs: 300 },
      });
      pid = Number(readFileSync(pidFile, "utf8"));
      expect(existsSync(ready)).toBe(true);
      expect(existsSync(handled)).toBe(true);
      expect(result).toMatchObject({ complete: true, status: "miss", cacheable: false });
      expect(result.reason).toContain("ETIMEDOUT");
      expect(result.reason).toContain("signal SIGKILL");
      expect(result.reason).toContain("ignored SIGTERM for 300ms and was closed with SIGKILL (exit observed, pid reaped)");
      expect(() => process.kill(pid!, 0)).toThrow(/ESRCH/);
    } finally {
      const leaked = pid ?? (existsSync(pidFile) ? Number(readFileSync(pidFile, "utf8")) : undefined);
      if (leaked !== undefined && leaked > 1) { try { process.kill(leaked, "SIGKILL"); } catch { /* already reaped */ } }
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  // #1366: discovery completes and exits zero, but a descendant it started holds the inherited
  // stdout/stderr. The owner settles after the exit grace and reports the input set as unproven
  // rather than caching a document whose completeness is not established.
  it("settles Knip discovery whose descendant holds its inherited stdio, and keeps the result non-cacheable", async () => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-knip-descendant-"));
    dirs.push(cacheDir);
    const preload = join(cacheDir, "descendant.cjs");
    const spawned = join(cacheDir, "descendant-pids");
    // GitLab #3296: the descendant must not inherit NODE_OPTIONS. With it, each descendant ran this preload and
    // started the next, a chain of detached 30 s processes with no end. The generation cap only bounds that
    // chain if the environment below ever carries the preload again, so the failure stays safe to run.
    writeFileSync(preload, String.raw`
const generation = Number(process.env.HARVEY_KNIP_DESCENDANT_GENERATION || 0);
if (process.env.HARVEY_KNIP_CONFIG_REQUEST && process.env.HARVEY_KNIP_DESCENDANT_PIDS && generation < 4) {
  const { spawn } = require("node:child_process");
  const env = { ...process.env, HARVEY_KNIP_DESCENDANT_GENERATION: String(generation + 1) };
  delete env.NODE_OPTIONS;
  const descendant = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "inherit", detached: true, env });
  descendant.unref();
  require("node:fs").appendFileSync(process.env.HARVEY_KNIP_DESCENDANT_PIDS, descendant.pid + "\n");
}
`);
    // Never 0: an empty read is Number("") === 0, and kill(0, ...) signals the test runner's whole process group.
    const descendants = (): number[] => (existsSync(spawned) ? readFileSync(spawned, "utf8").split("\n").map(Number).filter((pid) => pid > 0) : []);
    const saved = { NODE_OPTIONS: process.env.NODE_OPTIONS, HARVEY_KNIP_DESCENDANT_PIDS: process.env.HARVEY_KNIP_DESCENDANT_PIDS };
    process.env.NODE_OPTIONS = `${saved.NODE_OPTIONS ?? ""} --require=${preload}`.trim();
    process.env.HARVEY_KNIP_DESCENDANT_PIDS = spawned;
    try {
      const result = await prepareCorpusDependencies({
        targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall: vi.fn(),
        childBounds: { terminationGraceMs: 300 },
      });
      expect(result).toMatchObject({ complete: true, status: "miss", cacheable: false });
      expect(result.reason).toContain("Knip discovery its stdio stayed open 300ms after exit (inherited by a descendant this owner does not track) and was abandoned — captured output may be incomplete");
      expect(result.reason).not.toContain("SIGKILL");
      expect(descendants()).toHaveLength(1);
      expect(() => process.kill(descendants()[0]!, 0)).not.toThrow();
    } finally {
      for (const pid of descendants()) { try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ } }
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  it("rejects a corrupt receipt visibly and performs a clean install", async () => {
    const target = fixture("npm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-corrupt-"));
    dirs.push(cacheDir);
    const events: string[] = [];
    const runInstall = vi.fn();
    const options = { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1", runInstall, onEvent: (event: string) => events.push(event) };
    const cold = await prepareCorpusDependencies(options);
    const receipt = join(cacheDir, readRecursiveSafe(cacheDir).find((path) => path.startsWith("dependency-preparation/receipts/") && path.endsWith(".json"))!);
    writeFileSync(receipt, JSON.stringify({ schema: 0, key: cold.key }));
    expect((await prepareCorpusDependencies(options)).status).toBe("miss");
    expect(events).toContainEqual(expect.stringContaining("DEPENDENCY PREP REJECT npm"));
    expect(JSON.parse(readFileSync(receipt, "utf8"))).toMatchObject({ schema: 3 });
    expect(runInstall).toHaveBeenCalledTimes(2);
  });

  it("rejects an incomplete restored store, retries clean, and keeps a failed retry fail-loud", async () => {
    const target = fixture("pnpm");
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-dependency-incomplete-"));
    dirs.push(cacheDir);
    const events: string[] = [];
    const seed = { targetDir: target, cacheDir, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.1.3", onEvent: (event: string) => events.push(event) };
    await prepareCorpusDependencies({ ...seed, runInstall: vi.fn() });
    let calls = 0;
    const repaired = await prepareCorpusDependencies({ ...seed, runInstall: () => { calls += 1; if (calls === 1) throw new Error("offline store corrupt"); } });
    expect(repaired.status).toBe("miss");
    expect(calls).toBe(2);
    expect(events).toContainEqual(expect.stringContaining("offline materialization failed"));

    const receipt = join(cacheDir, readRecursiveSafe(cacheDir).find((path) => path.startsWith("dependency-preparation/receipts/") && path.endsWith(".json"))!);
    rmSync(receipt, { force: true });
    let fallbackCalls = 0;
    const failed = await prepareCorpusDependencies({ ...seed, runInstall: () => {
      fallbackCalls += 1;
      mkdirSync(join(target, "node_modules"), { recursive: true });
      writeFileSync(join(target, "node_modules", "partial.js"), "rejected population\n");
      throw new Error("clean install unavailable");
    } });
    expect(failed).toMatchObject({ status: "incomplete", complete: false, cacheable: false });
    expect(existsSync(join(target, "node_modules", "partial.js"))).toBe(false);
    expect(fallbackCalls).toBe(2);
    expect(events).toContainEqual(expect.stringContaining("M5-knip will preserve its did-not-run/degraded semantics"));
  });

  it("does not claim a reproducible preparation without an integrity-bearing lockfile", async () => {
    const target = fixture("npm");
    rmSync(join(target, "package-lock.json"));
    mkdirSync(join(target, "node_modules"));
    const result = await prepareCorpusDependencies({
      targetDir: target,
      cacheDir: mkdtempSync(join(tmpdir(), "harvey-dependency-no-lock-")),
      targetRevision: "pin",
      targetTree: "tree",
      packageManagerVersion: "11.12.1",
      runInstall: vi.fn(),
    });
    expect(result).toMatchObject({ status: "non-cacheable", complete: true, cacheable: false });
    expect(result.reason).toContain("no package-manager lockfile");
  });

  it("rejects partial installation links without following them into a separate dependency tree (#2047)", async () => {
    const target = fixture("npm");
    const external = fixture("npm");
    mkdirSync(join(external, "node_modules"));
    writeFileSync(join(external, "node_modules/keep.txt"), "separate tree");
    symlinkSync(external, join(target, "linked-workspace"), "dir");
    const result = await prepareCorpusDependencies({
      targetDir: target, targetRevision: "pin", targetTree: "tree", packageManagerVersion: "11.12.1",
      runInstall: () => {
        symlinkSync(join(external, "missing"), join(target, "node_modules"), "dir");
        throw new Error("install failed after linking a partial tree");
      },
    });
    expect(result.complete).toBe(false);
    expect(() => lstatSync(join(target, "node_modules"))).toThrow();
    expect(readFileSync(join(external, "node_modules/keep.txt"), "utf8")).toBe("separate tree");
  });
});
