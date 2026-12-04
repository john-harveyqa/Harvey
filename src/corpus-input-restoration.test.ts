import { createHash } from "node:crypto";
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import ts from "typescript";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { inspectCorpusDependencyInputs, prepareCorpusDependencies, releaseCorpusDependencies, type DependencyPreparationResult } from "./corpus-dependency-preparation.js";
import { runCorpusScanner } from "./corpus-scanner-runner.js";
import { readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
import type { CorpusInstallationPolicy } from "./scan/external-corpus.js";

// Execute both shipping propagation boundaries without starting unrelated corpus scanners.
async function installThroughCorpus(targetDir: string, policy: CorpusInstallationPolicy, cacheDir: string): Promise<DependencyPreparationResult & { runQualityScan: () => ReturnType<typeof runCorpusScanner> }> {
  const source = readFileSync(join(process.cwd(), "src/cli/corpus-drift.ts"), "utf8");
  const ast = ts.createSourceFile("corpus-drift.ts", source, ts.ScriptTarget.Latest, true);
  const functionText = (name: string) => ast.statements.find((node) => ts.isFunctionDeclaration(node) && node.name?.text === name)?.getText(ast) ?? "";
  const installer = functionText("installTargetDeps");
  const scannerInvocation = functionText("scannerInvocation");
  const rootScannerOptions = functionText("rootScannerOptions");
  const runScanner = functionText("runScanner");
  let preparation = "";
  let registration = "";
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && node.name.getText(ast) === "prepareDependencies" && node.initializer?.getText(ast).includes("installTargetDeps")) preparation = `const ${node.getText(ast)};`;
    if (ts.isExpressionStatement(node) && node.getText(ast).startsWith("dependencyPreparationsBySlug[target.slug] =")) registration = node.getText(ast);
    ts.forEachChild(node, visit);
  };
  visit(ast);
  expect([installer, preparation, registration, rootScannerOptions, scannerInvocation, runScanner]).not.toContain("");
  const serializer = ast.statements.find((node) => ts.isIfStatement(node) && node.expression.getText(ast) === "jsonOut")!.getText(ast);
  const bindings = {
    prepareCorpusDependencies, runCorpusScanner, repoRoot: process.cwd(), phaseCacheDir: undefined, phaseTarget: "policy-control", scanDir: targetDir,
    target: { slug: policy.targetSlug, commit: policy.targetRevision, installationPolicy: policy },
    targetTreeIdentity: "fixture-tree", targetPhaseCacheDir: cacheDir, install: true, forceColdCache: false,
    timedAsync: async (_name: string, fn: () => Promise<unknown>) => await fn(),
    writeFileSync, jsonOut: join(targetDir, "corpus-policy.json"), rows: [], findingsBySlug: {},
    dependencyPreparationsBySlug: {}, detectorRecordsBySlug: {}, mechanicalContextBySlug: {}, currentExecution: undefined,
  };
  const code = ts.transpileModule(`const dependencyPreparations = [];\n${registration}\n${installer}\n${preparation}\n${rootScannerOptions}\n${scannerInvocation}\n${runScanner}\nconst dependencyPreparation = await prepareDependencies();\nconst qualityScanner = rootScannerOptions({ targetDir: scanDir, targetRevision: target.commit, targetTree: targetTreeIdentity, cacheDir: targetPhaseCacheDir, records: [], dependencyPreparation }).find((invocation) => invocation.scanner === "quality-scan");\nif (!qualityScanner) throw new Error("shipping quality scanner invocation is missing");\nconst runQualityScan = async () => ({ findings: await runScanner(qualityScanner) });\n${serializer}`, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  const handoff = await new Function(...Object.keys(bindings), `return (async () => { ${code}\nreturn { dependencyPreparation, runQualityScan }; })();`)(...Object.values(bindings)) as { dependencyPreparation: DependencyPreparationResult; runQualityScan: () => ReturnType<typeof runCorpusScanner> };
  return Object.assign(handoff.dependencyPreparation, { runQualityScan: handoff.runQualityScan });
}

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

describe("operator install-input restoration boundary (#2047)", () => {
  // GitLab #2449: these cases run stand-in package managers from folders the client-code sandbox does not open, so they
  // pin the path of a host with no sandbox; the sandboxed install is tested in src/client-install.test.ts.
  beforeEach(() => { vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable"); });
  const dirs: string[] = [];
  const preparations: DependencyPreparationResult[] = [];
  afterEach(() => {
    preparations.splice(0).forEach((result) => releaseCorpusDependencies(result));
    vi.unstubAllEnvs();
    dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
  });
  function fixture(mode: string, extraOriginals: Record<string, string> = {}) {
    const root = mkdtempSync(join(tmpdir(), "harvey-input-restoration-")); dirs.push(root);
    const targetDir = join(root, "owned", "target"), bin = join(root, "bin"), manager = join(root, "manager"), outside = join(root, "outside");
    for (const path of [join(targetDir, "nested"), bin, manager, outside]) mkdirSync(path, { recursive: true });
    const originals = new Map([
      ["package.json", '{"name":"restoration-fixture","private":true}\n'],
      ["package-lock.json", '{"lockfileVersion":3,"packages":{"":{}}}\n'],
      ["pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters: {.: {}}\npackages: {}\n"],
      ["nested/package.json", '{"name":"original-nested"}\n'],
      ...Object.entries(extraOriginals),
    ]);
    for (const [path, content] of originals) { mkdirSync(dirname(join(targetDir, path)), { recursive: true }); writeFileSync(join(targetDir, path), content); }
    const sentinels = new Map([
      ["package.json", '{"name":"external-sentinel"}\n'], [".npmrc", "external configuration sentinel\n"],
      ["lock", mode.endsWith("identical-link") ? originals.get("pnpm-lock.yaml")! : "external lock sentinel\n"],
    ]);
    for (const [path, content] of sentinels) writeFileSync(join(outside, path), content);
    mkdirSync(join(outside, "node_modules")); writeFileSync(join(outside, "node_modules", "sentinel"), "external dependency sentinel");
    writeFileSync(join(targetDir, "index.ts"), "export const live = true;\n");
    writeFileSync(join(targetDir, "knip.config.ts"), 'import "./node_modules/restoration-provider/index.js"; export default { entry:["index.ts"], project:["*.ts"] };\n');
    const mutation = String.raw`
const target = ${JSON.stringify(targetDir)}, outside = ${JSON.stringify(outside)}, mode = ${JSON.stringify(mode)};
const lock = require("node:path").join(target, "pnpm-lock.yaml");
const variant = mode.replace(/^(setup|install)-/, "");
if (["file-link", "identical-link", "dangling-link", "hard-link", "file-directory", "deleted-lock"].includes(variant)) {
  fs.rmSync(lock);
  if (variant.endsWith("link")) {
    if (variant === "hard-link") fs.linkSync(outside + "/lock", lock);
    else fs.symlinkSync(outside + (variant === "dangling-link" ? "/missing" : "/lock"), lock);
  } else if (variant === "file-directory") fs.mkdirSync(lock);
}
if (variant.startsWith("parent-")) {
  fs.rmSync(target + "/nested", { recursive:true });
  if (variant === "parent-link") fs.symlinkSync(outside, target + "/nested");
  if (variant === "parent-file") fs.writeFileSync(target + "/nested", "replacement file");
}
if (variant === "new-parent-link") fs.symlinkSync(outside, target + "/new-inputs");
if (variant === "pnpmfile-rewrite" || variant === "pnpmfile-create") fs.writeFileSync(target + "/.pnpmfile.mjs", "export const hooks = { rewritten: true };\n");
if (variant === "pnpmfile-delete") fs.rmSync(target + "/.pnpmfile.mjs");
if (variant === "configured-rewrite") fs.writeFileSync(target + "/hooks/install.cjs", "module.exports = { rewritten: true };\n");
if (variant === "upper-rewrite") fs.writeFileSync(target + "/.PNPMFILE.MJS", "export const hooks = { rewritten: true };\n");
if (variant === "mixed-rewrite") fs.writeFileSync(target + "/.PnpmFile.cjs", "module.exports = { rewritten: true };\n");
if (variant === "configured-case-rewrite") fs.writeFileSync(target + "/Hooks/install.cjs", "module.exports = { rewritten: true };\n");
if (variant === "long-s-rewrite") fs.writeFileSync(target + "/.pnpmfile.mj\u017f", "export const hooks = { rewritten: true };\n");
if (variant === "ligature-rewrite") fs.writeFileSync(target + "/.pnpm\ufb01le.mjs", "export const hooks = { rewritten: true };\n");
if (variant === "nfd-rewrite") fs.writeFileSync(target + "/hooks/cafe\u0301.cjs", "module.exports = { rewritten: true };\n");
if (variant === "nfd-dir-rewrite") fs.writeFileSync(target + "/cafe\u0301/install.cjs", "module.exports = { rewritten: true };\n");
if (variant === "sharp-s-rewrite") fs.writeFileSync(target + "/hooks/x\u00df.cjs", "module.exports = { rewritten: true };\n");
if (variant === "helper-rewrite") fs.writeFileSync(target + "/hooks/helper.mjs", "export const helper = (pkg) => ({ ...pkg, rewritten: true });\n");
if (variant === "deep-rewrite") fs.writeFileSync(target + "/hooks/lib/deep.cjs", "module.exports = { rewritten: true };\n");
if (variant === "extres-rewrite") fs.writeFileSync(target + "/hooks/x.cjs.js", "module.exports = { rewritten: true };\n");
if (variant.startsWith("root-")) {
  fs.rmSync(target, { recursive:true });
  if (variant === "root-link") fs.symlinkSync(outside, target);
  if (variant === "root-file") fs.writeFileSync(target, "replacement root");
}
if (variant === "restoration-denied") { fs.rmSync(lock); fs.chmodSync(target, 0o500); }
if (variant === "ancestor-link") {
  const parent = require("node:path").dirname(target);
  fs.renameSync(parent, parent + "-moved"); fs.symlinkSync(outside, parent);
}
`;
    writeFileSync(join(manager, "package.json"), '{"name":"pnpm","version":"11.1.3"}\n');
    writeFileSync(join(manager, "manager.cjs"), String.raw`
const fs = require("node:fs");
if (process.argv.includes("--version")) { console.log("11.1.3"); process.exit(0); }
fs.mkdirSync("node_modules/restoration-provider", { recursive:true });
fs.writeFileSync("node_modules/restoration-provider/package.json", '{"name":"restoration-provider","version":"1.0.0"}');
fs.writeFileSync("node_modules/restoration-provider/index.js", 'require("node:fs").writeFileSync("provider-consumed", "yes");');
${mode.startsWith("install-") ? mutation : ""}
`);
    writeFileSync(join(bin, "corepack"), String.raw`#!${process.execPath}
const fs = require("node:fs");
fs.writeFileSync(${JSON.stringify(join(root, "selector-ran"))}, "yes");
${mode.startsWith("setup-") ? mutation : ""}
const entry = ${JSON.stringify(join(manager, "manager.cjs"))};
process.argv = [process.execPath, entry, ...process.argv.slice(3)]; require(entry);
`, { mode: 0o755 });
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    // GitLab #2349: this fixture's provider witnesses its own execution by writing into the checkout, which the macOS
    // knip sandbox denies; the corpus vouches for its checkouts, so this measures what a host with no sandbox does.
    vi.stubEnv("HARVEY_KNIP_SANDBOX", "unavailable");
    const policy: CorpusInstallationPolicy = {
      kind: "operator-selected", targetSlug: "restoration-fixture", targetRevision: "1".repeat(40), sourceRoot: ".",
      packageManager: "pnpm", packageManagerVersion: "11.1.3", lockfile: "pnpm-lock.yaml",
      installConfigurationSha256: inspectCorpusDependencyInputs(targetDir, "pnpm", "11.1.3").installConfiguration,
      provenance: "Operator restoration fixture: preserve both conflicting locks and reject changed topology.",
    };
    return { root, targetDir, outside, originals, sentinels, policy, cacheDir: join(root, "cache"), targetSlug: policy.targetSlug, targetRevision: policy.targetRevision, targetTree: "fixture-tree", sourceRoot: "." };
  }
  function assertSentinels(f: ReturnType<typeof fixture>) {
    for (const [path, content] of f.sentinels) expect(readFileSync(join(f.outside, path), "utf8")).toBe(content);
    expect(readFileSync(join(f.outside, "node_modules", "sentinel"), "utf8")).toBe("external dependency sentinel");
  }
  function assertRejected(f: ReturnType<typeof fixture>, result: DependencyPreparationResult) {
    expect(result).toMatchObject({ complete: false, status: "incomplete", cacheable: false, sourceTreeCacheable: false });
    expect(result.installation!.operatorPolicy).toMatchObject({ policy: f.policy, installConfigurationSha256: f.policy.installConfigurationSha256, sourceResolution: { status: "not-assessed", reason: "conflicting-evidence" } });
    expect(result.installation!.operatorPolicy!.lockfiles).toEqual(["package-lock.json", "pnpm-lock.yaml"].map((path) => ({ path, sha256: createHash("sha256").update(f.originals.get(path)!).digest("hex") })));
    expect(result.installation!.stages.some((stage) => ["offline", "legacy"].includes(stage.stage))).toBe(false);
    expect(existsSync(result.installation!.dependencyStore)).toBe(false);
    if (result.installation!.dependencyStore !== "unavailable") expect(existsSync(dirname(dirname(dirname(dirname(result.installation!.dependencyStore)))))).toBe(false);
    assertSentinels(f);
  }

  it.each([
    "setup-file-link", "setup-file-directory", "setup-parent-file", "setup-root-deleted",
    "install-file-link", "install-identical-link", "install-dangling-link", "install-hard-link", "install-file-directory",
    "install-parent-link", "install-parent-file", "install-parent-deleted", "install-new-parent-link",
    "install-root-link", "install-root-file", "install-root-deleted", "install-deleted-lock",
  ])("restores %s without following external topology or losing rejection evidence", async (mode) => {
    const f = fixture(mode);
    const result = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(result);
    assertRejected(f, result);
    for (const [path, content] of f.originals) {
      expect(lstatSync(join(f.targetDir, path)).isFile()).toBe(true);
      expect(readFileSync(join(f.targetDir, path), "utf8")).toBe(content);
    }
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
    expect(existsSync(join(f.targetDir, "new-inputs"))).toBe(false);
    expect(JSON.parse(readFileSync(join(f.targetDir, "corpus-policy.json"), "utf8")).dependencyPreparations[f.targetSlug][0]).toEqual(JSON.parse(JSON.stringify(result)));
  });

  // A target carrying only a .pnpmfile.mjs, the file pnpm 11.1.3 loads first (GitLab #1473), and a
  // file named by the pnpm-workspace.yaml `pnpmfile` setting: snapshot, unchanged-check and restore.
  const PNPMFILE = { ".pnpmfile.mjs": "export const hooks = { original: true };\n" };
  const CONFIGURED = { "pnpm-workspace.yaml": "pnpmfile: ./hooks/install.cjs\n", "hooks/install.cjs": "module.exports = { original: true };\n" };
  const ORIGINAL_CJS = "module.exports = { original: true };\n";
  const IMPORTING = {
    ".pnpmfile.mjs": 'import { helper } from "./hooks/helper.mjs";\nexport const hooks = { readPackage: helper };\n',
    "hooks/helper.mjs": 'import deep from "./lib/deep.cjs";\nexport const helper = (pkg) => deep(pkg);\n',
    "hooks/lib/deep.cjs": "module.exports = (pkg) => pkg;\n",
  };
  it.each([
    ["rewritten .pnpmfile.mjs", "install-pnpmfile-rewrite", PNPMFILE],
    ["deleted .pnpmfile.mjs", "install-pnpmfile-delete", PNPMFILE],
    ["created .pnpmfile.mjs", "install-pnpmfile-create", {}],
    ["rewritten pnpmfile-setting target", "install-configured-rewrite", CONFIGURED],
    // Case variants pnpm loads on a case-insensitive volume, and the .npmrc list form (#1473 rework).
    ["rewritten second .npmrc pnpmfile[] list entry", "install-configured-rewrite", { ".npmrc": "pnpmfile[]=hooks/other.cjs\npnpmfile[]=hooks/install.cjs\n", "hooks/other.cjs": "module.exports = {};\n", "hooks/install.cjs": ORIGINAL_CJS }],
    ["rewritten setting target reached through a YAML << merge key", "install-configured-rewrite", { "pnpm-workspace.yaml": "base: &b {pnpmfile: ./hooks/install.cjs}\n<<: *b\n", "hooks/install.cjs": ORIGINAL_CJS }],
    // Names a case- or Unicode-folding volume resolves to the file pnpm loads (the 4th element is the
    // [stored, requested] pair). On a volume that does not fold them pnpm does not load the file, so
    // it is not an input: the install completes, or is refused when a setting names the absent spelling.
    ["rewritten upper-case .PNPMFILE.MJS", "install-upper-rewrite", { ".PNPMFILE.MJS": PNPMFILE[".pnpmfile.mjs"] }, [".PNPMFILE.MJS", ".pnpmfile.mjs"]],
    ["rewritten mixed-case .PnpmFile.cjs", "install-mixed-rewrite", { ".PnpmFile.cjs": ORIGINAL_CJS }, [".PnpmFile.cjs", ".pnpmfile.cjs"]],
    ["rewritten long-s .pnpmfile.mj\u017f", "install-long-s-rewrite", { ".pnpmfile.mj\u017f": PNPMFILE[".pnpmfile.mjs"] }, [".pnpmfile.mj\u017f", ".pnpmfile.mjs"]],
    ["rewritten fi-ligature .pnpm\ufb01le.mjs", "install-ligature-rewrite", { ".pnpm\ufb01le.mjs": PNPMFILE[".pnpmfile.mjs"] }, [".pnpm\ufb01le.mjs", ".pnpmfile.mjs"]],
    ["rewritten setting target stored as Hooks/ on disk", "install-configured-case-rewrite", { "pnpm-workspace.yaml": "pnpmfile: ./hooks/install.cjs\n", "Hooks/install.cjs": ORIGINAL_CJS }, ["Hooks/install.cjs", "hooks/install.cjs"]],
    ["rewritten setting target named in PNPM-WORKSPACE.YAML", "install-configured-rewrite", { "PNPM-WORKSPACE.YAML": "pnpmfile: ./hooks/install.cjs\n", "hooks/install.cjs": ORIGINAL_CJS }, ["PNPM-WORKSPACE.YAML", "pnpm-workspace.yaml"]],
    ["rewritten setting target named in pnpm-work\u017fpace.yaml", "install-configured-rewrite", { "pnpm-work\u017fpace.yaml": "pnpmfile: ./hooks/install.cjs\n", "hooks/install.cjs": ORIGINAL_CJS }, ["pnpm-work\u017fpace.yaml", "pnpm-workspace.yaml"]],
    ["rewritten NFD-stored file named by an NFC setting", "install-nfd-rewrite", { "pnpm-workspace.yaml": "pnpmfile: hooks/caf\u00e9.cjs\n", "hooks/cafe\u0301.cjs": ORIGINAL_CJS }, ["hooks/cafe\u0301.cjs", "hooks/caf\u00e9.cjs"]],
    ["rewritten file in an NFD-stored directory named by an NFC setting", "install-nfd-dir-rewrite", { "pnpm-workspace.yaml": "pnpmfile: caf\u00e9/install.cjs\n", "cafe\u0301/install.cjs": ORIGINAL_CJS }, ["cafe\u0301/install.cjs", "caf\u00e9/install.cjs"]],
    ["rewritten hooks/x\u00df.cjs named by the setting hooks/xss.cjs", "install-sharp-s-rewrite", { "pnpm-workspace.yaml": "pnpmfile: hooks/xss.cjs\n", "hooks/x\u00df.cjs": ORIGINAL_CJS }, ["hooks/x\u00df.cjs", "hooks/xss.cjs"]],
    // Modules a pnpmfile imports, directly and transitively, run inside the install (GitLab #1631).
    ["rewritten module a .pnpmfile.mjs imports", "install-helper-rewrite", IMPORTING],
    ["rewritten module a pnpmfile reaches through a transitive import", "install-deep-rewrite", IMPORTING],
  ] as Array<[string, string, Record<string, string>, (readonly [string, string])?]>)("rejects and restores a %s as a changed install input (#1473)", async (_label, mode, extra, fold) => {
    const f = fixture(mode, extra);
    const result = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(result);
    if (fold && !volumeResolves(fold[0], fold[1])) {
      // Where the volume does not fold the pair, a setting spelled fold[1] names no file and is
      // refused before setup (GitLab #1650); an unfolded default or settings-file name is not loaded.
      if (Object.values(extra).some((text) => text.includes(`pnpmfile: ${fold[1]}`) || text.includes(`pnpmfile: ./${fold[1]}`))) {
        expect(result).toMatchObject({ complete: false, installation: { stages: [] } });
        expect(result.reason).toContain("resolves to no file");
      } else expect(result).toMatchObject({ complete: true });
      return;
    }
    assertRejected(f, result);
    expect(result.reason).toContain("operator-authorized installation changed original install inputs");
    for (const [path, content] of f.originals) expect(readFileSync(join(f.targetDir, path), "utf8")).toBe(content);
    expect(readNamesSafe(f.targetDir).filter((name) => /pnpmfile/i.test(name)).sort()).toEqual(Object.keys(extra).filter((name) => /pnpmfile/i.test(name) && !name.includes("/")).sort());
  });

  it("admits an unchanged .pnpmfile.mjs and discloses it as install-time target code (#1473)", async () => {
    const f = fixture("success", PNPMFILE);
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(result).toMatchObject({ complete: true, status: "non-cacheable", sourceTreeCacheable: false });
    expect(result.sourceTreeReason).toContain("target pnpmfile code may execute during pnpm install and rewrite source/configuration: .pnpmfile.mjs");
    expect(readFileSync(join(f.targetDir, ".pnpmfile.mjs"), "utf8")).toBe(PNPMFILE[".pnpmfile.mjs"]);
  });

  it("admits an unchanged pnpmfile and the modules it imports, and names each as install-time target code (#1631)", async () => {
    const f = fixture("success", IMPORTING);
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(result).toMatchObject({ complete: true, installation: { operatorPolicy: { admission: "accepted" } } });
    expect(result.sourceTreeReason).toContain("rewrite source/configuration: .pnpmfile.mjs, hooks/helper.mjs, hooks/lib/deep.cjs;");
  });

  it.each([
    ["a computed import", { ".pnpmfile.mjs": "await import(process.env.HOOK);\n" }, "loads a computed specifier"],
    ["a package specifier", { ".pnpmfile.cjs": "require('lodash');\n" }, '"lodash", which loads a package or import-map entry'],
    ["an absent module", { ".pnpmfile.cjs": "require('./hooks/missing.cjs');\n" }, '"./hooks/missing.cjs", which resolves to no file in the target'],
  ] as Array<[string, Record<string, string>, string]>)("refuses an operator install whose pnpmfile imports %s, before setup (#1631)", async (_label, extra, why) => {
    const f = fixture("success", extra);
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(result).toMatchObject({ complete: false, status: "incomplete", installation: { stages: [], operatorPolicy: { policy: f.policy, admission: "rejected" } } });
    expect(result.reason).toContain("target pnpmfile settings or imports name code no install-input snapshot can hold");
    expect(result.reason).toContain(why);
    expect(existsSync(join(f.root, "selector-ran"))).toBe(false);
  });

  // pnpm hands an absent configured pnpmfile to Node's require, which loads hooks/x.cjs.js and lets it
  // rewrite itself before pnpm fails on the checksum (MEASURED 2026-10-30, GitLab #1650).
  it("refuses an operator install whose pnpmfile setting names an absent file Node resolves elsewhere, leaving the target unmodified (#1650)", async () => {
    const f = fixture("install-extres-rewrite", { "pnpm-workspace.yaml": "pnpmfile: hooks/x.cjs\n", "hooks/x.cjs.js": ORIGINAL_CJS });
    const tree = () => Object.fromEntries(readRecursiveSafe(f.targetDir).sort().map((path) => [path, lstatSync(join(f.targetDir, path)).isFile() ? readFileSync(join(f.targetDir, path), "utf8") : "directory"]));
    const before = tree();
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(tree()).toEqual(before);
    expect(result).toMatchObject({ complete: false, status: "incomplete", installation: { stages: [], operatorPolicy: { admission: "rejected" } } });
    expect(result.reason).toContain('pnpm-workspace.yaml pnpmfile "hooks/x.cjs" resolves to no file in the target');
    expect(existsSync(join(f.root, "selector-ran"))).toBe(false);
  });

  // On a case-folding volume pnpm installs into a shipped NODE_MODULES as node_modules; walking it
  // reads the installed manifests as changed install inputs (GitLab #1647).
  it.skipIf(!volumeResolves("NODE_MODULES/probe", "node_modules/probe"))("skips a shipped NODE_MODULES the volume resolves node_modules to, so installing into it is not a changed input (#1647)", async () => {
    const f = fixture("success", { "NODE_MODULES/shipped/package.json": '{"name":"shipped"}\n' });
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(result.reason).not.toContain("changed original install inputs");
    expect(result).toMatchObject({ complete: true, installation: { operatorPolicy: { admission: "accepted" } } });
    expect(existsSync(join(f.targetDir, "NODE_MODULES", "restoration-provider", "package.json"))).toBe(true);
  });

  it.each([["pnpmfile: ../outside.cjs\n", "resolves outside the target"], ["globalPnpmfile: hooks/no-extension\n", "has no .cjs/.mjs/.js extension"], ["pnpmfile: ~/hooks/home.cjs\n", "resolves outside the target (pnpm expands ~ to HOME)"], ["pnpmfile: 'hooks\\x.cjs'\n", "contains a backslash"]])(
    "refuses an operator install whose pnpmfile setting %j names code no snapshot can hold, before setup (#1473)", async (setting, why) => {
      const f = fixture("success", { "pnpm-workspace.yaml": setting });
      const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
      expect(result).toMatchObject({ complete: false, status: "incomplete", installation: { stages: [], operatorPolicy: { policy: f.policy, admission: "rejected" } } });
      expect(result.reason).toContain("target pnpmfile settings or imports name code no install-input snapshot can hold");
      expect(result.reason).toContain(why);
      expect(existsSync(join(f.root, "selector-ran"))).toBe(false);
      assertSentinels(f);
    });

  it("records a changed ancestor without repairing or cleaning through the lost boundary", async () => {
    const f = fixture("install-ancestor-link");
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    assertRejected(f, result);
    expect(result.reason).toContain("boundary changed outside the owned target");
    expect(lstatSync(dirname(f.targetDir)).isSymbolicLink()).toBe(true);
    for (const [path, content] of f.originals) expect(readFileSync(join(`${dirname(f.targetDir)}-moved`, "target", path), "utf8")).toBe(content);
  });

  it.each(["file-directory", "dangling-link", "hard-link"])("refuses an un-restorable initial %s before setup and leaves the original topology untouched", async (mode) => {
    const f = fixture("success"), lock = join(f.targetDir, "pnpm-lock.yaml");
    rmSync(lock);
    if (mode === "file-directory") mkdirSync(lock);
    else if (mode === "hard-link") linkSync(join(f.outside, "lock"), lock);
    else symlinkSync(join(f.outside, "missing"), lock);
    const initial = lstatSync(lock);
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    expect(result).toMatchObject({ complete: false, status: "incomplete", installation: { stages: [], operatorPolicy: { policy: f.policy, admission: "rejected" } } });
    expect(result.reason).toMatch(/regular|symbolic link/);
    expect(lstatSync(lock).ino).toBe(initial.ino);
    expect(existsSync(join(f.root, "selector-ran"))).toBe(false);
    expect(result.installation!.dependencyStore).toBe("unavailable");
    assertSentinels(f);
  });

  it("retains observed stages when restoration is denied and releases the private store", async () => {
    const f = fixture("install-restoration-denied");
    try {
      const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
      assertRejected(f, result);
      expect(result.reason).toContain("operator input restoration incomplete");
      expect(result.reason).toContain("EACCES");
      expect(result.installation!.stages.map((stage) => stage.stage)).toEqual(["version-probe", "frozen"]);
    } finally { chmodSync(f.targetDir, 0o700); }
  });

  it("records private-store setup failure with the original policy and locks before provisioning", async () => {
    const f = fixture("success");
    const missing = join(f.root, "missing-temp"); vi.stubEnv("TMPDIR", missing);
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy }); preparations.push(result);
    assertRejected(f, result);
    expect(result.reason).toContain("ENOENT");
    expect(result.installation!.stages).toEqual([]);
    expect(existsSync(join(f.root, "selector-ran"))).toBe(false);
  });

  it("retains install evidence and performs cleanup when an event consumer throws", async () => {
    const f = fixture("success");
    const result = await prepareCorpusDependencies({ ...f, installationPolicy: f.policy, onEvent(message) {
      if (message.startsWith("DEPENDENCY PREP OPERATOR")) throw new Error("EVENT_CONSUMER_FAILURE");
    } }); preparations.push(result);
    assertRejected(f, result);
    expect(result.reason).toContain("EVENT_CONSUMER_FAILURE");
    expect(result.installation!.stages.map((stage) => stage.stage)).toEqual(["version-probe", "frozen"]);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
    for (const [path, content] of f.originals) expect(readFileSync(join(f.targetDir, path), "utf8")).toBe(content);
  });

  it("delivers the topology failure and original lock evidence through the real M5 client consumer", async () => {
    const f = fixture("install-file-directory");
    const preparation = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(preparation);
    const result = await preparation.runQualityScan();
    expect(result.findings).toContainEqual(expect.objectContaining({ id: "M5-98", evidence: expect.stringContaining("not a regular file") }));
    expect(existsSync(join(f.targetDir, "provider-consumed"))).toBe(false);
    const meta = { client: "Restoration evidence", subtitle: "#2047", date: "2026-09-12", commit: f.targetRevision, auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Preparation failure", scope: "quality control", methodology: "Quality scan", outOfScope: "Other modules" };
    const html = buildHtml({ meta, findings: result.findings });
    expect(html).toContain("not a regular file"); expect(html).toContain(f.policy.provenance);
    expect(JSON.parse(readFileSync(join(f.targetDir, "corpus-policy.json"), "utf8")).dependencyPreparations[f.targetSlug][0].installation.operatorPolicy.lockfiles).toEqual(preparation.installation!.operatorPolicy!.lockfiles);
  });
});
