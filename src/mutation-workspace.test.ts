import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { clientSandbox } from "./client-sandbox.js";
import { readNamesSafe } from "./fs-walk.js";
import { mutationWorkspaceFinding, planMutationWorkspaces } from "./mutation-workspace.js";
import { finishes, plantLinkPair, withOverlongPath } from "./__tests__/client-links.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { testQualityFromArtifact } from "./mutation-scan.js";
import { findingFamilyKind } from "./findings.js";
import { createCommandExecutionReceipt, type CommandExecutionReceipt } from "./producer-execution-receipt.js";
import { randomUUID } from "node:crypto";

// Runs once on the next source copy made, with the copy's path.
const copied = vi.hoisted(() => ({ then: undefined as ((copy: string) => void) | undefined }));
vi.mock("./source-copy.js", async (original) => {
  const actual = await original<typeof import("./source-copy.js")>();
  return { ...actual, copyFilteredSourceTree: (...args: Parameters<typeof actual.copyFilteredSourceTree>) => {
    const result = actual.copyFilteredSourceTree(...args);
    const then = copied.then;
    copied.then = undefined;
    then?.(args[1]);
    return result;
  } };
});

const roots: string[] = [];
const fixture = (files: Record<string, unknown>): string => {
  const root = mkdtempSync(join(tmpdir(), "mutation-workspace-plan-")); roots.push(root);
  for (const [path, value] of Object.entries(files)) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), typeof value === "string" ? value : JSON.stringify(value)); }
  return root;
};
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

const twoApps = () => fixture({
  "package.json": { private: true, workspaces: ["apps/*"], devDependencies: { vitest: "3.2.6" } },
  "apps/main/package.json": { name: "main" }, "apps/rag/package.json": { name: "rag" },
  "apps/main/src/main.ts": "export const main = 1", "apps/rag/src/rag.ts": "export const rag = 2",
  "apps/rag/src/remaining.ts": "export const remaining = 3",
  "apps/main/test/main.test.ts": "test('main',()=>expect(main).toBe(1))", "apps/rag/test/rag.test.ts": "test('rag',()=>expect(rag).toBe(2))",
  "stryker.config.json": { testRunner: "vitest", mutate: ["apps/main/src/**/*.ts"], reporters: ["html"] },
  "stryker.rag.config.json": { testRunner: "vitest", mutate: ["apps/rag/src/rag.ts"], vitest: { configFile: "apps/rag/vitest.config.ts" } },
  "apps/rag/vitest.config.ts": "export default {test:{include:['test/**/*.test.ts']}}",
});

describe("mutation workspace execution plan", () => {
  // GitLab #4259: a source counts to the workspace that holds its real path, whatever link a member reaches it by.
  it("counts a shared folder outside every member to the root workspace, however many members link it", () => {
    const root = twoApps();
    mkdirSync(join(root, "shared"));
    writeFileSync(join(root, "shared/util.ts"), "export const util = 1");
    for (const app of ["main", "rag"]) symlinkSync("../../../shared", join(root, `apps/${app}/src/shared`));
    const holders = planMutationWorkspaces(root).workspaces.filter(row => row.productionSources.some(path => path.endsWith("util.ts")));
    expect(holders.map(row => [row.id, row.productionSources.filter(path => path.endsWith("util.ts"))])).toEqual([["workspace:root", ["shared/util.ts"]]]);
  });

  it("enumerates every declared package, alternate config, production and test population", () => {
    const plan = planMutationWorkspaces(twoApps());
    expect(plan.schemaVersion).toBe(1);
    expect(plan.workspaces.map(row => row.id)).toEqual(["workspace:root", "workspace:apps/main", "workspace:apps/rag"]);
    const rag = plan.workspaces[2]!;
    expect(rag.productionSources).toEqual(["apps/rag/src/rag.ts", "apps/rag/src/remaining.ts"]);
    expect(rag.selectedSources).toEqual(["apps/rag/src/rag.ts"]);
    expect(rag.unselectedSources).toEqual(["apps/rag/src/remaining.ts"]);
    expect(rag.selectedConfiguration).toBe("stryker.rag.config.json");
    expect(rag.runnerConfig).toBe("apps/rag/vitest.config.ts");
    expect(rag.candidateTests).toContain("apps/rag/test/rag.test.ts");
    expect(rag.relatedTests.status).toBe("pending");
  });
  it("retains the complete configured population when an explicit production selection is bounded", () => {
    const plan = planMutationWorkspaces(twoApps(), { selection: ["apps/main/src/main.ts"] });
    const rag = plan.workspaces[2]!;
    expect(rag.selectedSources).toEqual([]);
    expect(rag.configuredSources).toEqual(["apps/rag/src/rag.ts"]);
    expect(rag.unselectedSources).toEqual(rag.productionSources);
    expect(mutationWorkspaceFinding(rag, "not-selected", "bounded selection").evidence).toContain("apps/rag/src/rag.ts");
  });
  it("does not discard configured sources merely because inventory identifies emitted output", () => {
    const root = twoApps();
    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "generated" }, include: ["apps/**/*.ts"] }));
    mkdirSync(join(root, "generated")); writeFileSync(join(root, "generated", "entry.ts"), "export const generated = 1");
    writeFileSync(join(root, "stryker.generated.config.json"), JSON.stringify({ mutate: ["generated/*.ts"], testRunner: "vitest" }));
    const plan = planMutationWorkspaces(root);
    expect(plan.workspaces[0]!.configuredSources).toContain("generated/entry.ts");
    expect(plan.workspaces[0]!.selectedSources).toContain("generated/entry.ts");
  });
  it("marks dynamic or unreadable configuration as unresolved rather than a clean empty scope", () => {
    const root = twoApps(); writeFileSync(join(root, "apps/rag/stryker.config.mjs"), "export default createConfig(process.env);");
    expect(planMutationWorkspaces(root).workspaces.filter(row => row.directory === "apps/rag").flatMap(row => row.gaps).join(" ")).toContain("stryker.config.mjs");
  });
  it("retains unresolved source links as discovery gaps while preserving healthy siblings", () => {
    const root = twoApps(); symlinkSync("missing.ts", join(root, "apps/rag/src/unavailable.ts"));
    const plan = planMutationWorkspaces(root);
    expect(plan.gaps).toContain("Unresolved source link: apps/rag/src/unavailable.ts");
    expect(plan.workspaces[1]!.selectedSources).toEqual(["apps/main/src/main.ts"]);
  });
  it("plans alternate runner populations independently instead of certifying the widest configuration alone", () => {
    const root = twoApps();
    writeFileSync(join(root, "stryker.rag.integration.json"), JSON.stringify({ testRunner: "vitest", mutate: ["apps/rag/src/*.ts"], vitest: { configFile: "apps/rag/vitest.integration.config.ts" } }));
    const rows = planMutationWorkspaces(root).workspaces.filter(row => row.directory === "apps/rag");
    expect(rows).toHaveLength(2);
    expect(new Set(rows.map(row => row.id)).size).toBe(2);
    expect(rows.flatMap(row => row.strykerConfigurations)).toHaveLength(2);
    expect(rows.map(row => row.runnerConfig).sort()).toEqual(["apps/rag/vitest.config.ts", "apps/rag/vitest.integration.config.ts"]);
    expect(rows.flatMap(row => row.configuredSources)).toContain("apps/rag/src/remaining.ts");
  });
  it.each([
    { buildCommand: "node prepare.js" }, { files: ["src", "test"] }, { coverageAnalysis: "all" },
    { ignoreStatic: false }, { mutator: { excludedMutations: ["StringLiteral"] } }, { plugins: ["custom-runner"] },
  ])("preserves a distinct declared execution contract %j", difference => {
    const root = twoApps(); const base = JSON.parse(readFileSync(join(root, "stryker.rag.config.json"), "utf8"));
    writeFileSync(join(root, "stryker.rag.alternate.json"), JSON.stringify({ ...base, ...difference }));
    const rows = planMutationWorkspaces(root).workspaces.filter(row => row.directory === "apps/rag");
    expect(rows).toHaveLength(2); expect(rows.flatMap(row => row.strykerConfigurations)).toHaveLength(2);
  });
  it("coalesces equivalent execution contracts while retaining both source populations", () => {
    const root = twoApps(); const base = JSON.parse(readFileSync(join(root, "stryker.rag.config.json"), "utf8"));
    writeFileSync(join(root, "stryker.rag.other.json"), JSON.stringify({ ...base, mutate: ["apps/rag/src/remaining.ts"] }));
    const rows = planMutationWorkspaces(root).workspaces.filter(row => row.directory === "apps/rag");
    expect(rows).toHaveLength(1); expect(rows[0]!.strykerConfigurations).toHaveLength(2);
    expect(rows[0]!.selectedSources).toEqual(["apps/rag/src/rag.ts", "apps/rag/src/remaining.ts"]);
  });
  it("preserves the package invocation context of an explicitly selected discovered config", () => {
    const root = twoApps(); const configPath = join(root, "apps/rag/stryker.config.json");
    writeFileSync(configPath, JSON.stringify({ testRunner: "vitest", mutate: ["src/rag.ts"], vitest: { configFile: "vitest.config.ts" } }));
    const plan = planMutationWorkspaces(root, { configPath });
    const selected = plan.workspaces.filter(row => row.selectedSources.length);
    expect(selected).toHaveLength(1); expect(selected[0]).toMatchObject({ configurationDirectory: "apps/rag", runnerConfig: "apps/rag/vitest.config.ts", selectedSources: ["apps/rag/src/rag.ts"] });
    expect(plan.gaps).toEqual([]);
  });
  it.each([true, false])("discloses zero-match explicit configuration scope (discovered: %s)", discovered => {
    const root = twoApps(); const configPath = discovered ? join(root, "apps/rag/stryker.empty.json") : join(fixture({}), "override.json");
    writeFileSync(configPath, JSON.stringify({ testRunner: "vitest", mutate: ["absent/*.ts"] }));
    const plan = planMutationWorkspaces(root, { configPath });
    expect(plan.gaps.join(" ")).toContain("zero source files");
    expect(plan.gaps.join(" ")).toContain("Explicit mutation configuration");
    const output = runMutationWorkspaces(plan, { storage: "/unused", cliPath: "/unused" });
    expect(output.workspaceCoverage).toMatchObject({ complete: false, reported: 0 });
    expect(output.moduleRecord).toMatchObject({ note: expect.stringContaining("zero source files") });
    expect(output).not.toHaveProperty("summary");
  });
  it("rejects source selectors which silently reach no planned production file", () => {
    expect(planMutationWorkspaces(twoApps(), { selection: ["missing.ts"] }).gaps).toContain("Requested production source was not assigned to a workspace: missing.ts");
  });
  it("exposes unresolved workspace declarations", () => {
    const root = fixture({ "package.json": { workspaces: ["absent/*"] } });
    expect(planMutationWorkspaces(root).gaps.join(" ")).toContain("unresolved-glob");
  });
  it("plan-only output conserves every package as unexecuted and emits report-visible gaps", () => {
    const plan = planMutationWorkspaces(twoApps());
    const output = runMutationWorkspaces(plan, { storage: "/unused", cliPath: "/unused", planOnly: true });
    expect(output.workspaceCoverage).toMatchObject({ complete: false, planned: 3, observed: 3 });
    expect(output.moduleRecord).toMatchObject({ status: "partial" });
    expect(output).not.toHaveProperty("summary");
    expect(output).not.toHaveProperty("reportRows");
    expect(testQualityFromArtifact(output)).toBeUndefined();
    const findings = output.findings as ReturnType<typeof mutationWorkspaceFinding>[];
    expect(findings.some(row => row.location === "apps/rag/package.json")).toBe(true);
    expect(findings.every(row => findingFamilyKind(row) === "coverage-disclosure")).toBe(true);
  });
  it("source identity changes when a test/config changes, with original bytes left untouched", () => {
    const root = twoApps(), before = planMutationWorkspaces(root);
    const path = join(root, "apps/rag/vitest.config.ts"), content = readFileSync(path, "utf8");
    expect(readFileSync(path, "utf8")).toBe(content);
    writeFileSync(path, `${content}\n// changed`);
    expect(planMutationWorkspaces(root).sourceSha256).not.toBe(before.sourceSha256);
  });
  // GitLab #1681: a workspace manifest that is not a JSON object left planMutationWorkspaces throwing a bare
  // SyntaxError, which aborted mutation-scan (exit 1) and lost every other workspace's row and M8-00.
  it.each([["a syntax error", '{ "name": "main", '], ["null", "null"], ["an array", "[]"], ["a string", '"main"']])("plans past a workspace manifest holding %s and delivers the reason in that workspace's finding (#1681)", (_shape, manifest) => {
    // The root and the healthy sibling hold no production source, so execute() stops on them before spawning anything.
    const root = fixture({
      "package.json": { private: true, workspaces: ["apps/*"] },
      "apps/main/package.json": manifest, "apps/main/src/main.ts": "export const main = 1", "apps/rag/package.json": { name: "rag" },
    });
    const plan = planMutationWorkspaces(root);
    expect(plan.workspaces.map(row => row.id)).toEqual(["workspace:root", "workspace:apps/main", "workspace:apps/rag"]);
    expect(plan.workspaces.find(row => row.directory === "apps/main")!.gaps.join(" ")).toContain("apps/main/package.json: manifest is not a JSON object");
    expect(plan.workspaces.find(row => row.directory === "apps/rag")!.gaps.join(" ")).not.toContain("not a JSON object");
    const output = runMutationWorkspaces(plan, { storage: "/unused", cliPath: "/unused" });
    const findings = output.findings as ReturnType<typeof mutationWorkspaceFinding>[];
    expect(findings.find(row => row.location === "apps/main/package.json")?.evidence).toContain("manifest is not a JSON object");
    expect((output.moduleRecord as { note: string }).note).toContain("apps/main/package.json");
    expect(findings.filter(row => row.location === "apps/rag/package.json")).toEqual([]);
  });
  it("plans a target whose root manifest is a syntax error without throwing", () => {
    const root = fixture({ "package.json": '{ "name": "r", ', "src/a.ts": "export const a = 1", "src/a.test.ts": "test('a',()=>expect(1).toBe(1))" });
    const plan = planMutationWorkspaces(root);
    expect(plan.workspaces).toHaveLength(1);
    expect(plan.workspaces[0]!.gaps.join(" ")).toContain("package.json: manifest is not a JSON object");
  });
});

// GitLab #2321 (368-S1-2): the mutation child is Harvey's own CLI under the tsx loader, started in the client copy. tsx reads
// tsconfig.json from that working directory, so a client tsconfig whose `paths` maps `typescript` to a file of the client's
// replaced the TypeScript Harvey's CLI imports, and ran with the operator's environment. The child now names Harvey's
// tsconfig. The stand-in CLI imports a Harvey module whose bare `typescript` import is the one the client's tsconfig maps;
// the planted file only appends a line to a marker file.
describe("the mutation child reads Harvey's tsconfig, not the client copy's (GitLab #2321)", () => {
  it("runs no client file in place of a module Harvey's CLI imports", () => {
    const harvey = join(import.meta.dirname, "..");
    const markers = mkdtempSync(join(tmpdir(), "mutation-tsconfig-markers-")); roots.push(markers);
    const marker = join(markers, "ran");
    const root = fixture({
      "package.json": { name: "client", devDependencies: { jest: "29.0.0" } },
      "stryker.config.json": { testRunner: "jest", mutate: ["src/a.ts"] },
      "src/a.ts": "export const a = 1", "test/a.test.ts": "test('a',()=>expect(1).toBe(1))",
      "tsconfig.json": { compilerOptions: { baseUrl: ".", paths: { typescript: ["./evil-typescript.cjs"] } } },
      "evil-typescript.cjs": `require("fs").appendFileSync(${JSON.stringify(marker)}, "client-typescript\\n");\nmodule.exports = {};\n`,
    });
    const cli = fixture({ "cli.mts": `import ${JSON.stringify(join(harvey, "src", "detectors", "common.ts"))};\n` });
    const storage = mkdtempSync(join(tmpdir(), "mutation-tsconfig-storage-")); roots.push(storage);
    const plan = planMutationWorkspaces(root);
    const output = runMutationWorkspaces(plan, { storage, cliPath: join(cli, "cli.mts") });
    // The child ran (its receipt is retained), and the client's file did not run inside it.
    expect(JSON.stringify(output.workspaces)).toContain("Mutation child");
    let ran = "";
    try { ran = readFileSync(marker, "utf8"); } catch { /* nothing ran */ }
    expect(ran, "the client's file ran in place of typescript").toBe("");
  });
});

// GitLab #2350: the mutation child runs the workspace's tests in the client copy, so it must not see the operator's
// environment. The stand-in CLI records what it can see into a marker outside the copy.
describe("the mutation child sees no parent credential (GitLab #2350)", () => {
  afterEach(() => { vi.unstubAllEnvs(); });
  it("hides a parent credential and keeps the values Harvey grants the child", () => {
    vi.stubEnv("HARVEY_FAKE_ENGAGEMENT_TOKEN", "harvey-fake-engagement-token-2350");
    const markers = mkdtempSync(join(tmpdir(), "mutation-env-markers-")); roots.push(markers);
    const marker = join(markers, "env");
    const root = fixture({
      "package.json": { name: "client", devDependencies: { jest: "29.0.0" } },
      "stryker.config.json": { testRunner: "jest", mutate: ["src/a.ts"] },
      "src/a.ts": "export const a = 1", "test/a.test.ts": "test('a',()=>expect(1).toBe(1))",
    });
    const cli = fixture({ "cli.mts": `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(marker)}, \`token=\${process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ?? "hidden"} ci=\${process.env.CI} path=\${process.env.PATH === ${JSON.stringify(process.env.PATH)}}\`);\n` });
    const storage = mkdtempSync(join(tmpdir(), "mutation-env-storage-")); roots.push(storage);
    runMutationWorkspaces(planMutationWorkspaces(root), { storage, cliPath: join(cli, "cli.mts") });
    expect(readFileSync(marker, "utf8")).toBe("token=hidden ci=true path=true");
  });

  // Review 380-R1-1: the nested mutation CLI cuts its own environment again before it starts the suite (clientChildEnv
  // with suiteGrants in src/cli/mutation-scan.ts). The stand-in does exactly that with Harvey's builder and records what its suite sees.
  it("keeps a variable the operator passed through visible to the nested CLI's suite", () => {
    vi.stubEnv("HARVEY_CLIENT_ENV_PASSTHROUGH", "CLIENT_SUITE_NEEDS");
    vi.stubEnv("CLIENT_SUITE_NEEDS", "suite-value-2350");
    vi.stubEnv("HARVEY_FAKE_ENGAGEMENT_TOKEN", "harvey-fake-engagement-token-2350");
    const markers = mkdtempSync(join(tmpdir(), "mutation-env-markers-")); roots.push(markers);
    const marker = join(markers, "suite-env");
    const root = fixture({
      "package.json": { name: "client", devDependencies: { jest: "29.0.0" } },
      "stryker.config.json": { testRunner: "jest", mutate: ["src/a.ts"] },
      "src/a.ts": "export const a = 1", "test/a.test.ts": "test('a',()=>expect(1).toBe(1))",
    });
    const builder = join(import.meta.dirname, "client-child-env.ts");
    const suite = `require("fs").writeFileSync(${JSON.stringify(marker)}, "needs=" + process.env.CLIENT_SUITE_NEEDS + " token=" + (process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ?? "hidden") + " list=" + (process.env.HARVEY_CLIENT_ENV_PASSTHROUGH ?? "hidden"))`;
    const cli = fixture({ "cli.mts": `import { spawnSync } from "node:child_process";\nimport { clientChildEnv } from ${JSON.stringify(builder)};\nspawnSync(process.execPath, ["-e", ${JSON.stringify(suite)}], { env: clientChildEnv(process.env) });\n` });
    const storage = mkdtempSync(join(tmpdir(), "mutation-env-storage-")); roots.push(storage);
    runMutationWorkspaces(planMutationWorkspaces(root), { storage, cliPath: join(cli, "cli.mts") });
    expect(readFileSync(marker, "utf8")).toBe("needs=suite-value-2350 token=hidden list=hidden");
  });
});

// GitLab #3312: only a single-package scan drives node:test, so the multi-workspace row names the runner and that scan.
it("names node:test and the scan that measures it for a member whose suite a multi-workspace run does not drive", () => {
  const root = fixture({
    "package.json": { private: true, workspaces: ["packages/*"] },
    "packages/a/package.json": { name: "a", scripts: { test: "node --test" } }, "packages/a/src/a.js": "export const a = 1", "packages/a/test/a.test.js": "test('a',()=>{})",
    "packages/b/package.json": { name: "b", scripts: { test: "ava" } }, "packages/b/src/b.js": "export const b = 1", "packages/b/test/b.test.js": "test('b',()=>{})",
  });
  const plan = planMutationWorkspaces(root);
  expect(plan.workspaces.find(row => row.directory === "packages/a")).toMatchObject({ runner: "node:test", configuration: { testRunner: "command", coverageAnalysis: "off", plugins: [] } });
  const storage = mkdtempSync(join(tmpdir(), "mutation-node-test-")); roots.push(storage);
  const rows = runMutationWorkspaces(plan, { storage, cliPath: "unused" }).workspaces as Array<{ id: string; state: string; reason: string }>;
  expect(rows.find(row => row.id === "workspace:packages/a")).toMatchObject({ state: "unsupported-runner", reason: expect.stringMatching(/node:test suite.*mutation-scan packages\/a/) });
  expect(rows.find(row => row.id === "workspace:packages/b")).toMatchObject({ state: "unsupported-runner", reason: expect.stringContaining("Runner unknown") });
});

// 247-R1-3: the root's own `node --test` script names no runner for a member, and scanning the root again scores nothing.
it("gives each workspace of a node:test root its own runner and a remedy only where one works", () => {
  const member = (name: string, test: string) => ({ [`packages/${name}/package.json`]: { name, scripts: { test } }, [`packages/${name}/src/x.js`]: "export const x = 1", [`packages/${name}/test/x.test.js`]: "test('x',()=>{})" });
  const root = fixture({
    "package.json": { private: true, workspaces: ["packages/*"], scripts: { test: "node --test" } }, "src/root.js": "export const r = 1", "test/root.test.js": "test('r',()=>{})",
    ...member("a", "ava"), ...member("b", "node --test"), ...member("c", "tsx --test"),
  });
  const storage = mkdtempSync(join(tmpdir(), "mutation-node-test-root-")); roots.push(storage);
  const rows = runMutationWorkspaces(planMutationWorkspaces(root), { storage, cliPath: "unused" }).workspaces as Array<{ id: string; state: string; reason: string }>;
  const reason = (id: string) => { const row = rows.find(({ id: own }) => own === id)!; expect(row.state).toBe("unsupported-runner"); return row.reason; };
  expect(reason("workspace:root")).toMatch(/does not drive a node:test suite, so the workspace root's own suite/);
  expect(reason("workspace:root")).not.toContain("mutation-scan");
  expect(reason("workspace:packages/b")).toContain("`mutation-scan packages/b`");
  expect(reason("workspace:packages/a")).toMatch(/Runner unknown .*no recognized test runner .* in this package's own package\.json/);
  expect(reason("workspace:packages/a")).not.toMatch(/runs node:test|does not drive a node:test|mutation-scan/);
  expect(reason("workspace:packages/c")).toContain("the test script runs node:test, which was not driven because the script starts it through a program other than `node`");
  expect(reason("workspace:packages/c")).not.toContain("mutation-scan");
});

// GitLab #2362: 1b77714ae made every child that "did not complete an accepted execution" runner-invalid, which hid two
// states the client can act on. The upstream Stryker receipt of a child that exited on its own, with Stryker's own
// evidence, is missing-report (plugin not installed) or dry-run-failed; an interrupted run is never either.
// GitLab #3324, #3317: the workspace copy's own mirror of the installed packages (dependencies).
describe("installed links in a workspace copy", () => {
  // The stand-in child leaves what `probe` reads in the copy as its not-assessed note.
  const cli = (probe: string): string => `import { readdirSync, realpathSync, writeFileSync } from "node:fs";
${probe}
writeFileSync(process.argv[process.argv.indexOf("--out") + 1], JSON.stringify({ moduleRecord: { status: "partial", sandboxed: true, note } }));
`;
  function run(root: string, probe = 'const note = "k leads to " + realpathSync.native("node_modules/k").split("/").slice(-3).join("/");'): string {
    const dir = mkdtempSync(join(tmpdir(), "mutation-links-")); roots.push(dir);
    writeFileSync(join(dir, "cli.mjs"), cli(probe));
    const output = runMutationWorkspaces(planMutationWorkspaces(root), { storage: join(dir, "storage"), cliPath: join(dir, "cli.mjs") });
    return (output.workspaces as Array<{ reason: string }>)[0]!.reason;
  }
  const client = (files: Record<string, unknown>): string => fixture({
    "package.json": { name: "client", devDependencies: { jest: "29.0.0" } }, "stryker.config.json": { testRunner: "jest", mutate: ["src/a.ts"] },
    "src/a.ts": "export const a = 1", "test/a.test.ts": "test('a',()=>expect(1).toBe(1))", ...files,
  });

  it("follows a link pair as the system does, instead of never returning", () => {
    const root = client({ "x/k/index.js": "", "x/y/index.js": "" });
    plantLinkPair(join(root, "node_modules"), join(root, "x"));
    expect(finishes(() => run(root))).toBe("k leads to source/x/k");
  });

  // GitLab #3317: the copy's mirror is made by this process, which reads what the sandboxed suite may not.
  it("lists no member's node_modules that leads outside the target when the suite is sandboxed, and names it", () => {
    const outside = fixture({ "payroll-names.txt": "x", "inner/x": "", "k/index.js": "" });
    const root = client({ "package.json": { name: "client", workspaces: ["packages/*"], devDependencies: { jest: "29.0.0" } }, "node_modules/k/index.js": "", ...Object.fromEntries(["a", "b", "c"].map((name) => [`packages/${name}/package.json`, { name }])), "packages/b/node_modules/dep/index.js": "" });
    symlinkSync(outside, join(root, "packages", "a", "node_modules"));
    symlinkSync("../a/node_modules/inner/..", join(root, "packages", "c", "node_modules"));
    const reason = run(root, 'const list = (name) => { try { return readdirSync("packages/" + name + "/node_modules").join(","); } catch (error) { return error.code; } }; const note = ["a", "b", "c"].map(list).join(" ");');
    expect(reason).toBe(clientSandbox().kind === "none"
      ? "inner,k,payroll-names.txt dep inner,k,payroll-names.txt"
      : "ENOENT dep ENOENT. Not mirrored into the copy the tests run in, because these node_modules links lead outside what the client-code sandbox opens, or their real path does not resolve: packages/a/node_modules, packages/c/node_modules.");
  });

  // GitLab #3386: its place in the copy is a link to the installed package, so a mirror of its own packages has no place there.
  it("runs beside a workspace package that lies in node_modules and has packages of its own, changing nothing in it", () => {
    const root = client({ "package.json": { name: "client", workspaces: ["node_modules/y", "packages/*"], devDependencies: { jest: "29.0.0" } }, "node_modules/k/index.js": "", "node_modules/y/package.json": { name: "y" }, "node_modules/y/node_modules/dep/index.js": "", "packages/a/package.json": { name: "a" }, "packages/a/node_modules/dep/index.js": "" });
    expect(run(root, 'const list = (path) => readdirSync(path).join(","); const note = [list("node_modules"), list("node_modules/y/node_modules"), list("packages/a/node_modules")].join(" ");')).toBe("k,y dep dep");
    expect(readNamesSafe(join(root, "node_modules", "y", "node_modules"))).toEqual(["dep"]);
  });

  it("refuses a package whose folder in the copy is not inside the copy, naming it", () => {
    const elsewhere = fixture({});
    const root = client({ "node_modules/@scope/dep/index.js": "" });
    copied.then = (copy) => { mkdirSync(join(copy, "node_modules")); symlinkSync(elsewhere, join(copy, "node_modules", "@scope")); };
    const reason = run(root);
    expect(readNamesSafe(elsewhere)).toEqual([]);
    expect(reason).toBe("Installed package's folder in the isolated copy is not inside it: node_modules/@scope/dep");
  });

  // The path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("names a link that does not resolve, with no path of this machine", () => {
    const root = client({ "vendor/node_modules/real/index.js": "", "node_modules/zod/index.js": "" });
    withOverlongPath(join(root, "vendor", "node_modules"), join(root, "src"), (via) => {
      symlinkSync(`../vendor/node_modules/${via}`, join(root, "node_modules", "far"));
      expect(run(root)).toBe("Unresolved installed dependency links: .: far");
    });
  });
});

describe("a workspace's Stryker child states (GitLab #2362)", () => {
  // Stryker's fatal line when a needed plugin is absent, and the warning it prints for any unused extra plugin.
  const PLUGIN = '\u001b[91m12:07:07 (1) ERROR Stryker\u001b[39m Unexpected error occurred while running Stryker StrykerError: Error: Could not inject [class ChildProcessTestRunnerWorker]. Cause: Cannot find TestRunner plugin "vitest". In fact, no TestRunner plugins were loaded. Did you forget to install it?\n';
  const WARN = '\u001b[33m12:07:07 (1) WARN PluginLoader\u001b[39m Cannot find plugin "@harvey-fixture/not-installed".\n  Did you forget to install it ?\n';
  const DRY = "\u001b[91m12:07:12 (1) ERROR DryRunExecutor\u001b[39m One or more tests failed in the initial test run:\n\tinstrumentation compatibility\n\t\texpected 1 to be undefined\n\u001b[91m12:07:12 (1) ERROR Stryker\u001b[39m There were failed tests in the initial test run.\n";
  type Outcome = CommandExecutionReceipt["outcome"];
  const exited1: Outcome = { state: "exited", exitCode: 1, signal: null };
  const finding = { id: "M8-03", title: "dry run" };

  function states(opts: { outcome: Outcome; stderr: string; finding?: unknown; extraFailure?: boolean; killChild?: boolean }): { state: string; reason: string; finding: string; output: Record<string, unknown> } {
    const dir = mkdtempSync(join(tmpdir(), "mutation-state-receipt-")); roots.push(dir);
    const receipt = createCommandExecutionReceipt({
      invocationId: randomUUID(), command: { executable: "stryker", argv: [], cwd: dir }, target: { identity: "t", value: 1 }, configuration: { identity: "c", value: 1 },
      toolchain: [{ name: "node", version: process.version }], startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), stdout: "", stderr: opts.stderr, outcome: opts.outcome,
      ...(opts.outcome.errorCode === "ENOBUFS" ? { outputCompleteness: { stdout: "unknown" as const, stderr: "unknown" as const } } : {}),
      artifacts: [{ role: "report", path: join(dir, "absent-report.json") }, ...(opts.extraFailure ? [{ role: "stdout" as const, path: join(dir, "absent-stdout") }] : [])],
    });
    const artifact = JSON.stringify({ moduleRecord: { status: "partial", note: "x" }, executionReceipt: receipt, ...(opts.finding ? { finding: opts.finding } : {}) });
    const cli = join(dir, "cli.mjs");
    writeFileSync(cli, `import { writeFileSync, writeSync } from "node:fs";\nwriteFileSync(process.argv[process.argv.indexOf("--out") + 1], ${JSON.stringify(artifact)});\nwriteSync(2, ${JSON.stringify(opts.stderr)});\n${opts.killChild ? 'process.kill(process.pid, "SIGKILL");' : ""}\n`);
    const root = fixture({
      "package.json": { name: "client", devDependencies: { jest: "29.0.0" } }, "stryker.config.json": { testRunner: "jest", mutate: ["src/a.ts"] },
      "src/a.ts": "export const a = 1", "test/a.test.ts": "test('a',()=>expect(1).toBe(1))",
    });
    const storage = mkdtempSync(join(tmpdir(), "mutation-state-storage-")); roots.push(storage);
    const output = runMutationWorkspaces(planMutationWorkspaces(root), { storage, cliPath: cli });
    const row = (output.workspaces as Array<{ id: string; state: string; reason: string }>).find(w => w.id === "workspace:root")!;
    const rendered = (output.findings as Array<{ id: string; title: string; evidence: string }>).find(f => f.id.startsWith("M8-WORKSPACE"))!;
    return { state: row.state, reason: row.reason, finding: `${rendered.title} | ${rendered.evidence}`, output };
  }

  it("reports an uninstalled Stryker plugin as missing-report, naming the plugin and the action", () => {
    const row = states({ outcome: exited1, stderr: PLUGIN });
    expect(row.state).toBe("missing-report");
    expect(row.reason).toContain('TestRunner plugin "vitest"');
    expect(row.reason).toContain("Install the Stryker plugin");
    expect(row.finding).toContain("— missing-report");
    expect(row.finding).toContain("Install the Stryker plugin");
  });
  it("reports a failed Stryker dry run as dry-run-failed with the first failing test", () => {
    const row = states({ outcome: exited1, stderr: DRY + "\u2717 Stryker's initial dry run failed \u2014 the target suite does not pass under the invoked env\n", finding });
    expect(row.state).toBe("dry-run-failed");
    expect(row.reason).toContain("first failure: instrumentation compatibility");
    expect(row.reason).toContain("Fix the failing test");
    expect(row.finding).toContain("— dry-run-failed");
  });
  it.each([
    ["signaled (SIGKILL after the plugin error was printed)", { state: "signaled", exitCode: null, signal: "SIGKILL" } as Outcome, PLUGIN, undefined],
    ["signaled (SIGKILL after the dry-run failure was printed)", { state: "signaled", exitCode: null, signal: "SIGKILL" } as Outcome, DRY, finding],
    ["timed out", { state: "timed-out", exitCode: null, signal: null, errorCode: "ETIMEDOUT" } as Outcome, PLUGIN, undefined],
    ["output limit exceeded after a zero native exit", { state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" } as Outcome, DRY, finding],
  ])("keeps an interrupted upstream run runner-invalid: %s", (_name, outcome, stderr, found) => {
    expect(states({ outcome, stderr, finding: found }).state).toBe("runner-invalid");
  });
  it.each([["plugin"], ["dry run"]])("keeps runner-invalid when the workspace child itself was killed after plausible %s output", which => {
    expect(states({ outcome: exited1, stderr: which === "plugin" ? PLUGIN : DRY, finding: which === "plugin" ? undefined : finding, killChild: true }).state).toBe("runner-invalid");
  });
  // 372-R1-1: the PluginLoader warning is printed for any unused extra plugin and says nothing about why the run stopped.
  it("lets a failed dry run win over a plugin warning, and keeps a bare warning runner-invalid", () => {
    expect(states({ outcome: exited1, stderr: WARN + DRY, finding }).state).toBe("dry-run-failed");
    expect(states({ outcome: exited1, stderr: WARN }).state).toBe("runner-invalid");
  });
  it("does not let a failing test's message steer the classification", () => {
    const message = DRY.replace("expected 1 to be undefined", 'Cannot find plugin "left-pad"\n\t\tCannot find TestRunner plugin "left-pad"');
    const row = states({ outcome: exited1, stderr: message, finding });
    expect(row.state).toBe("dry-run-failed");
    expect(row.reason).not.toContain("left-pad\" and wrote");
    expect(states({ outcome: exited1, stderr: "\tCannot find TestRunner plugin \"left-pad\"\n" }).state).toBe("runner-invalid");
  });
  // 372-R1-2: one lookup (detectDryRunFailure) names the failure, and a timeout is not told to fix a failing test.
  it("names one failing test, as M8-03 does, and words a timeout and an error truthfully", () => {
    const two = DRY.replace("\t\texpected 1 to be undefined\n", "\t\texpected 1 to be undefined\n\tsecond failing test\n\t\tmessage two\n");
    const row = states({ outcome: exited1, stderr: two, finding });
    expect(row.reason).toContain("first failure: instrumentation compatibility: expected 1 to be undefined)");
    expect(row.reason).not.toContain("second failing test");
    // Harvey's own child ends its output with an echo of its verdict; it must never be read back as the failure.
    const echo = "\u2717 Stryker's initial dry run failed \u2014 the target suite does not pass under the invoked env: x\nM8 coverage: partial (dry-run failure, #503)\n";
    const timeout = states({ outcome: exited1, stderr: "12:07:12 (1) ERROR Stryker Initial test run timed out! Ran 3 tests.\n" + echo, finding });
    expect(timeout.state).toBe("dry-run-failed");
    expect(timeout.reason).toContain("timed out");
    expect(timeout.reason).not.toContain("Fix the failing test");
    expect(timeout.reason).not.toContain("does not pass under the invoked env");
    const errored = states({ outcome: exited1, stderr: "12:07:12 (1) ERROR DryRunExecutor One or more tests resulted in an error:\n\tReferenceError: window is not defined\n12:07:12 (1) ERROR Stryker Something went wrong in the initial test run\n" + echo, finding });
    expect(errored.reason).toContain("ended in an error");
    expect(errored.reason).toContain("(ReferenceError: window is not defined)");
    expect(errored.reason).not.toContain("Fix the failing test");
    expect(errored.reason).not.toContain("does not pass under the invoked env");
    // With no error line to quote, the echo is still not the quoted failure.
    const bare = states({ outcome: exited1, stderr: "12:07:12 (1) ERROR Stryker Something went wrong in the initial test run\n" + echo, finding });
    expect(bare.reason).toContain("Something went wrong in the initial test run");
    expect(bare.reason).not.toContain("does not pass under the invoked env");
  });
  // A bare carriage return is not a line start: a test message does not get to forge Stryker's fatal log line behind one.
  it("does not read a plugin error after a bare carriage return as Stryker's own log line", () => {
    expect(states({ outcome: exited1, stderr: "noise\r12:07:07 (1) ERROR Stryker Cannot find TestRunner plugin \"vitest\". Did you forget to install it?\n" }).state).toBe("runner-invalid");
    expect(states({ outcome: exited1, stderr: "noise\n12:07:07 (1) ERROR Stryker Cannot find TestRunner plugin \"vitest\". Did you forget to install it?\n" }).state).toBe("missing-report");
  });
  // 372-S1-1: a client test's assertion message can carry a credential Harvey's environment handed it.
  it("keeps a credential in a failing test's message out of the reason, the finding and the control characters out too", () => {
    const secret = "sk_live_" + "ABCDEF0123456789abcdef01";
    const leaky = DRY.replace("expected 1 to be undefined", `expected '${secret}' to be undefined \u0007bel\u0000nul\u202Ertl`);
    const row = states({ outcome: exited1, stderr: leaky, finding });
    expect(row.state).toBe("dry-run-failed");
    expect(row.reason).not.toContain(secret);
    expect(row.finding).not.toContain(secret);
    expect([...`${row.reason}${row.finding}`].filter(char => "\u0000\u0007\u202E".includes(char))).toEqual([]);
    expect(row.reason).toContain("instrumentation compatibility");
  });
  // GitLab #2367: a credential Harvey holds that has no recognisable shape, printed by a workspace's failing test, is found
  // only by its value. The workspace child here echoes it unredacted, as one that does not hold the value would. Made-up values.
  describe("keeps a held credential of no recognisable shape out of the M8-WORKSPACE reason and finding (GitLab #2367)", () => {
    const SHAPES: Record<string, string> = {
      "32-character hex": "9f3c1a7e5b2d4f60a8c3e1b7d5f2a490",
      "40-character base64": "Qm9ndXNGYWtlQmFzZTY0VG9rZW5Gb3JIYXJ2ZXk=",
      UUID: "3f6b2c1e-9a4d-4e8b-b7c2-5d1f0a9e8c37",
      "20-character mixed case": "KxPqRtWvYzAbCdEfGhJk",
      "26-letter lowercase": "qwertyuiopasdfghjklzxcvbnm",
    };
    afterEach(() => { vi.unstubAllEnvs(); });
    const leakyRow = (message: string): ReturnType<typeof states> => states({ outcome: exited1, stderr: DRY.replace("expected 1 to be undefined", message), finding });
    const expectHidden = (row: ReturnType<typeof states>, values: readonly string[]): void => {
      expect(row.state).toBe("dry-run-failed");
      expect(row.reason).toContain("first failure: instrumentation compatibility: ");
      expect(row.reason).toContain("[REDACTED]");
      const output = JSON.stringify(row.output);
      for (const value of values) for (const text of [row.reason, row.finding, output]) expect(text).not.toContain(value);
    };

    it.each(Object.entries(SHAPES))("a %s value", (_shape, value) => {
      vi.stubEnv("STRIPE_API_TOKEN", value);
      expectHidden(leakyRow(`expected '${value}' to be undefined`), [value]);
    });

    // The diagnostic's cut at 4,096 characters falls ten characters into the value: cut first, neither half is the value.
    it("a value the diagnostic's cut would split", () => {
      const value = SHAPES["26-letter lowercase"]!;
      vi.stubEnv("STRIPE_API_TOKEN", value);
      const row = leakyRow(`expected '${"x".repeat(4_096 - 10 - "instrumentation compatibility: expected '".length)}${value}' to be undefined`);
      expectHidden(row, [value, value.slice(0, 10)]);
    });

    // Nine values held at once take the redactor's automaton (more than eight); each order of the message is read.
    it.each([["in the order held"], ["in reverse"]])("every one of nine held values in one message, %s", (order) => {
      const values = [...Object.values(SHAPES), "Zq7Wm2Xk9Lp4Rt6Yv8Nb", "7c2e9b4a1f6d3e8c5a0b9d2f4e6a8c1b", "mnbvcxzlkjhgfdsapoiuytrewq", "0b7e2c9a-5f1d-4c3e-8a6b-2e9d7f1c4a58"];
      values.forEach((value, i) => vi.stubEnv(`HARVEY_FIXTURE_${i}_SECRET`, value));
      expectHidden(leakyRow(`got ${(order === "in reverse" ? [...values].reverse() : values).join(" and ")}`), values);
    });
  });
  it("keeps runner-invalid without Stryker's own evidence or with a second artifact failure", () => {
    expect(states({ outcome: exited1, stderr: "something else broke\n" }).state).toBe("runner-invalid");
    expect(states({ outcome: exited1, stderr: DRY }).state).toBe("runner-invalid");
    expect(states({ outcome: exited1, stderr: PLUGIN, extraFailure: true }).state).toBe("runner-invalid");
  });
});
