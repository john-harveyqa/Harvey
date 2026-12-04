import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { inspectCorpusDependencyInputs, prepareCorpusDependencies, releaseCorpusDependencies, type DependencyPreparationResult } from "./corpus-dependency-preparation.js";
import { runCorpusScanner } from "./corpus-scanner-runner.js";
import type { CorpusScannerRecord } from "./corpus-scanner-cache.js";
import { EXTERNAL_CORPUS, type CorpusInstallationPolicy } from "./scan/external-corpus.js";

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

describe("revision-bound corpus installation policy (#2047)", () => {
  // GitLab #2449: these cases run stand-in package managers from folders the client-code sandbox does not open, so they
  // pin the path of a host with no sandbox; the sandboxed install is tested in src/client-install.test.ts.
  beforeEach(() => { vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable"); });
  const dirs: string[] = [];
  const preparations: DependencyPreparationResult[] = [];
  afterEach(() => {
    preparations.splice(0).forEach((preparation) => releaseCorpusDependencies(preparation));
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
  });
  function fixture() {
    const root = mkdtempSync(join(tmpdir(), "harvey-operator-policy-")); dirs.push(root);
    const targetDir = join(root, "target"); const bin = join(root, "bin"); const manager = join(root, "manager");
    for (const dir of [targetDir, bin, manager]) mkdirSync(dir);
    writeFileSync(join(targetDir, "package.json"), '{"name":"policy-fixture","private":true}\n');
    writeFileSync(join(targetDir, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{}}}\n');
    writeFileSync(join(targetDir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\nimporters: {.: {}}\npackages: {}\n");
    writeFileSync(join(targetDir, "index.ts"), "export const live = true;\n");
    writeFileSync(join(targetDir, "dead.ts"), "export const dead = true;\n");
    writeFileSync(join(targetDir, "knip.config.ts"), 'import "./node_modules/policy-provider/index.js"; export default {entry:["index.ts"],project:["*.ts"]};\n');
    writeFileSync(join(manager, "package.json"), '{"name":"pnpm","version":"11.1.3"}\n');
    writeFileSync(join(manager, "manager.cjs"), String.raw`
const fs = require("node:fs");
const mode = fs.existsSync("mode") ? fs.readFileSync("mode", "utf8") : "success";
fs.appendFileSync("invocations.jsonl", JSON.stringify(process.argv.slice(2)) + "\n");
if (process.argv.includes("--version")) { console.log(require("./package.json").version); process.exit(0); }
fs.mkdirSync("node_modules/policy-provider", {recursive:true});
fs.writeFileSync("node_modules/policy-provider/package.json", '{"name":"policy-provider","version":"1.0.0"}');
fs.writeFileSync("node_modules/policy-provider/index.js", 'require("node:fs").writeFileSync("provider-consumed", "yes"); module.exports = {};');
if (mode === "rewrite-install") { fs.appendFileSync("package-lock.json", "\n"); fs.appendFileSync("pnpm-lock.yaml", "\n"); fs.writeFileSync(".npmrc", "offline=true\n"); }
if (mode === "change-identity") fs.appendFileSync(__filename, "\n");
if (mode === "install-fail") { console.log("ERR_POLICY_INSTALL: rejected partial provider"); process.exit(42); }
`);
    writeFileSync(join(bin, "corepack"), String.raw`#!${process.execPath}
const fs = require("node:fs");
const mode = fs.existsSync("mode") ? fs.readFileSync("mode", "utf8") : "success";
fs.writeFileSync("selector-args.json", JSON.stringify(process.argv.slice(2)));
if (mode === "setup-fail") { console.error("ERR_POLICY_SETUP: provisioning refused"); process.exit(43); }
if (mode === "rewrite-setup") for (const file of ["package.json", "package-lock.json", "pnpm-lock.yaml"]) fs.appendFileSync(file, "\n");
const entry = ${JSON.stringify(join(manager, "manager.cjs"))};
process.argv = [process.execPath, entry, ...process.argv.slice(3)]; require(entry);
`, { mode: 0o755 });
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    // GitLab #2349: this fixture's provider witnesses its own execution by writing into the checkout, which the macOS
    // knip sandbox denies; the corpus vouches for its checkouts, so this measures what a host with no sandbox does.
    vi.stubEnv("HARVEY_KNIP_SANDBOX", "unavailable");
    const policy: CorpusInstallationPolicy = {
      kind: "operator-selected", targetSlug: "policy-fixture", targetRevision: "1".repeat(40), sourceRoot: ".",
      packageManager: "pnpm", packageManagerVersion: "11.1.3", lockfile: "pnpm-lock.yaml",
      installConfigurationSha256: inspectCorpusDependencyInputs(targetDir, "pnpm", "11.1.3").installConfiguration,
      provenance: "Operator fixture permission: both original locks conflict; never reuse this installation.",
    };
    return { root, targetDir, manager, policy, cacheDir: join(root, "cache"), targetSlug: policy.targetSlug, targetRevision: policy.targetRevision, targetTree: "fixture-tree", sourceRoot: "." };
  }
  async function prepare(options: Parameters<typeof prepareCorpusDependencies>[0]) {
    const result = await prepareCorpusDependencies(options); preparations.push(result); return result;
  }

  it("no corpus target configures an operator installation policy since flori-web was retired", () => {
    // The only holder was flori-web (retired 2026-11-10, operator ruling on GitLab #1399). The policy
    // mechanism stays covered by the fixtures below; a new holder must be a reviewed, deliberate addition.
    expect(EXTERNAL_CORPUS.filter((target) => target.installationPolicy).map((target) => target.slug)).toEqual([]);
  });

  it("requires both shipping policy transfers before the installed M5 provider can reach the client", async () => {
    const f = fixture();
    const first = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(first);
    const second = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(second);
    for (const result of [first, second]) {
      expect(result).toMatchObject({ complete: true, status: "non-cacheable", cacheable: false, sourceTreeCacheable: false, packageManagerVersion: "11.1.3" });
      expect(result.key).toBeUndefined();
      expect(result.installation!.operatorPolicy).toMatchObject({ admission: "accepted", policy: f.policy, sourceResolution: { status: "not-assessed", reason: "conflicting-evidence" }, installConfigurationSha256: f.policy.installConfigurationSha256 });
      expect(result.installation!.operatorPolicy!.lockfiles).toEqual(["package-lock.json", "pnpm-lock.yaml"].map((path) => ({ path, sha256: createHash("sha256").update(readFileSync(join(f.targetDir, path))).digest("hex") })));
      expect(result.installation!.stages.map((stage) => [stage.stage, stage.outcome, stage.selected?.version])).toEqual([["version-probe", "completed", "11.1.3"], ["frozen", "completed", "11.1.3"]]);
      expect(result.installation!.stages[1]!.command.slice(0, 2)).toEqual([result.installation!.stages[0]!.selected!.nodeExecutable, result.installation!.stages[0]!.selected!.executable]);
    }
    expect(first.installation!.dependencyStore).not.toBe(second.installation!.dependencyStore);
    expect(existsSync(f.cacheDir)).toBe(false);
    expect(JSON.parse(readFileSync(join(f.targetDir, "corpus-policy.json"), "utf8")).dependencyPreparations[f.targetSlug][0]).toEqual(JSON.parse(JSON.stringify(second)));
    expect(JSON.parse(readFileSync(join(f.targetDir, "selector-args.json"), "utf8"))).toEqual(["pnpm@11.1.3", "--version"]);
    const success = await second.runQualityScan();
    expect(success.findings.some((row) => row.id === "M5-98")).toBe(false);
    expect(success.findings.find((row) => row.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
    expect(success.cacheRecord).toBeUndefined();
    expect(readFileSync(join(f.targetDir, "provider-consumed"), "utf8")).toBe("yes");
    rmSync(join(f.targetDir, "provider-consumed"));
    writeFileSync(join(f.targetDir, "mode"), "install-fail");
    const failed = await installThroughCorpus(f.targetDir, f.policy, f.cacheDir); preparations.push(failed);
    const failure = await failed.runQualityScan();
    expect(failed).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining("ERR_POLICY_INSTALL") });
    expect(failed.installation!.stages.at(-1)).toMatchObject({ stage: "frozen", outcome: "failed", exitCode: 42 });
    expect(JSON.parse(readFileSync(join(f.targetDir, "corpus-policy.json"), "utf8")).dependencyPreparations[f.targetSlug][0]).toEqual(JSON.parse(JSON.stringify(failed)));
    expect(failure.findings).toContainEqual(expect.objectContaining({ id: "M5-98", evidence: expect.stringContaining(f.policy.provenance) }));
    expect(existsSync(join(f.targetDir, "provider-consumed"))).toBe(false);
    const meta = { client: "Policy evidence", subtitle: "#2047", date: "2026-09-12", commit: f.targetRevision, auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Preparation failure", scope: "quality control", methodology: "Quality scan", outOfScope: "Other modules" };
    expect(buildHtml({ meta, findings: failure.findings })).toContain("ERR_POLICY_INSTALL");
  });

  it.each(["detect-static", "mutation-detect-only"])("keeps %s fresh through the shipping policy handoff", async (scanner) => {
    const f = fixture();
    const dependencyPreparation = await prepare({ ...f, installationPolicy: f.policy });
    expect(dependencyPreparation).toMatchObject({ complete: true, sourceTreeCacheable: false });
    const ast = ts.createSourceFile("corpus-drift.ts", readFileSync(join(process.cwd(), "src/cli/corpus-drift.ts"), "utf8"), ts.ScriptTarget.Latest, true);
    const functionText = (name: string) => ast.statements.find((node) => ts.isFunctionDeclaration(node) && node.name?.text === name)?.getText(ast) ?? "";
    const rootScannerOptions = functionText("rootScannerOptions");
    const scannerInvocation = functionText("scannerInvocation");
    const runScanner = functionText("runScanner");
    expect([rootScannerOptions, scannerInvocation, runScanner]).not.toContain("");
    const records: CorpusScannerRecord[] = [];
    const events: string[] = [];
    vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => { events.push(args.map(String).join(" ")); });
    vi.stubEnv("pnpm_config_verify_deps_before_run", "false");
    const bindings = {
      runCorpusScanner, repoRoot: process.cwd(), phaseTarget: f.targetSlug, forceColdCache: false,
      scanDir: f.targetDir, target: { commit: f.targetRevision }, install: true,
      targetTreeIdentity: f.targetTree, targetPhaseCacheDir: f.cacheDir,
      scannerRecords: records, dependencyPreparation,
    };
    const code = ts.transpileModule(`${rootScannerOptions}\n${scannerInvocation}\n${runScanner}\nreturn async () => { const invocation = rootScannerOptions({ targetDir: scanDir, targetRevision: target.commit, targetTree: targetTreeIdentity, cacheDir: targetPhaseCacheDir, records: scannerRecords, dependencyPreparation }).find((candidate) => candidate.scanner === ${JSON.stringify(scanner)}); if (!invocation) throw new Error("shipping scanner invocation is missing"); return runScanner(invocation); };`, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
    const run = new Function(...Object.keys(bindings), code)(...Object.values(bindings)) as () => Promise<unknown>;
    await run();
    writeFileSync(join(f.targetDir, "generated.ts"), "export const generatedDuringInstallation = true;\n");
    await run();
    expect(events.filter((event) => event.includes(`SCANNER ${scanner} — fresh;`))).toHaveLength(2);
    expect(records).toEqual([]);
  });

  it.each([
    ["target", { targetSlug: "different" }], ["revision", { targetRevision: "2".repeat(40) }],
    ["source root", { sourceRoot: "nextjs" }], ["extra flags", { installFlags: ["--ignore-scripts"] }],
  ])("rejects a different %s before provisioning", async (_name, change) => {
    const f = fixture();
    const result = await prepare({ ...f, installationPolicy: f.policy, ...change });
    expect(result).toMatchObject({ complete: false, status: "incomplete" });
    expect(result.installation!.operatorPolicy!.admission).toBe("rejected");
    expect(result.installation!.stages).toEqual([]);
    expect(existsSync(join(f.targetDir, "selector-args.json"))).toBe(false);
  });

  it.each(["package.json", "package-lock.json", "pnpm-lock.yaml"])("rejects changed original %s input bytes", async (name) => {
    const f = fixture(); writeFileSync(join(f.targetDir, name), `${readFileSync(join(f.targetDir, name), "utf8")}\n`);
    const result = await prepare({ ...f, installationPolicy: f.policy });
    expect(result.reason).toContain("does not match the original install-input identity");
    expect(result.installation!.stages).toEqual([]);
  });

  it.each([
    { packageManager: "npm@11.1.3" }, { packageManager: "pnpm@11.1.3" },
    { devEngines: { packageManager: { name: "pnpm", version: "11.1.3" } } },
  ])("cannot override a target declaration even when its input digest is refreshed: %j", async (declaration) => {
    const f = fixture(); writeFileSync(join(f.targetDir, "package.json"), JSON.stringify({ name: "policy-fixture", ...declaration }));
    f.policy.installConfigurationSha256 = inspectCorpusDependencyInputs(f.targetDir, "pnpm", "11.1.3").installConfiguration;
    const result = await prepare({ ...f, installationPolicy: f.policy });
    expect(result.complete).toBe(false); expect(result.installation!.stages).toEqual([]);
  });

  it.each([{ packageManager: "npm" }, { packageManagerVersion: "latest" }, { packageManagerVersion: "11.1.3 --offline" }, { lockfile: "package-lock.json" }])("rejects an unsupported policy descriptor: %j", async (change) => {
    const f = fixture();
    const result = await prepare({ ...f, installationPolicy: { ...f.policy, ...change } as CorpusInstallationPolicy });
    expect(result.complete).toBe(false); expect(result.installation!.stages).toEqual([]);
  });

  it.each([{ name: "pnpm", version: "11.18.0" }, { name: "npm", version: "11.1.3" }])("rejects the wrong observed manager identity: %j", async (identity) => {
    const f = fixture(); writeFileSync(join(f.manager, "package.json"), JSON.stringify(identity));
    const result = await prepare({ ...f, installationPolicy: f.policy });
    expect(result.complete).toBe(false); expect(result.installation!.stages).toHaveLength(1);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
  });

  it.each(["setup-fail", "install-fail", "rewrite-setup", "rewrite-install", "change-identity"])("rejects %s without fallback and restores both original locks", async (mode) => {
    const f = fixture(); const before = ["package.json", "package-lock.json", "pnpm-lock.yaml"].map((path) => readFileSync(join(f.targetDir, path)));
    writeFileSync(join(f.targetDir, "mode"), mode);
    const result = await prepare({ ...f, installationPolicy: f.policy });
    expect(result).toMatchObject({ complete: false, status: "incomplete", cacheable: false });
    expect(result.installation!.stages.some((stage) => ["legacy", "offline"].includes(stage.stage))).toBe(false);
    expect(["package.json", "package-lock.json", "pnpm-lock.yaml"].map((path) => readFileSync(join(f.targetDir, path)))).toEqual(before);
    expect(result.installation!.operatorPolicy!.lockfiles).toEqual(["package-lock.json", "pnpm-lock.yaml"].map((path, index) => ({ path, sha256: createHash("sha256").update(before[index + 1]!).digest("hex") })));
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
    expect(existsSync(join(f.targetDir, ".npmrc"))).toBe(false);
  });
});
