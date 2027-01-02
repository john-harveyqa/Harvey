import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import {
  classifyCorpusDriftRelevance,
  buildCorpusInputOwnership,
  CORPUS_DRIFT_RUNTIME_ROOTS,
  defaultCorpusInputOwnership,
  discoverCorpusNonImportInputs,
  type CorpusDriftRelevanceReceipt,
  type CorpusInputOwnership,
} from "./corpus-drift-relevance.js";

const disposable: string[] = [];
const MAX_BUFFER_BYTES = 1024 * 1024;
type ChildRun = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; error?: NodeJS.ErrnoException };

function runChild(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<ChildRun> {
  return new Promise((resolveRun) => {
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let bytes = 0;
    let overflow = false;
    let finished = false;
    let launchError: NodeJS.ErrnoException | undefined;
    const finish = (status: number | null, signal: NodeJS.Signals | null, error?: NodeJS.ErrnoException) => {
      if (finished) return;
      finished = true;
      resolveRun({ status, signal, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), error });
    };
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    const collect = (output: Buffer[], chunk: Buffer) => {
      if (overflow) return;
      const remaining = MAX_BUFFER_BYTES - bytes;
      if (chunk.length <= remaining) {
        output.push(chunk);
        bytes += chunk.length;
        return;
      }
      if (remaining > 0) output.push(chunk.subarray(0, remaining));
      bytes = MAX_BUFFER_BYTES;
      overflow = true;
      child.kill("SIGTERM");
    };
    child.stdout.on("data", (chunk: Buffer) => collect(stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => collect(stderr, chunk));
    child.once("error", (error: NodeJS.ErrnoException) => {
      launchError = error;
      if (child.pid === undefined) finish(null, null, error);
    });
    child.once("close", (status, signal) => {
      const error = overflow
        ? Object.assign(new Error(`stdout and stderr exceeded ${MAX_BUFFER_BYTES} bytes`), { code: "ENOBUFS" }) as NodeJS.ErrnoException
        : launchError;
      finish(status, signal, error);
    });
  });
}

async function runCommand(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<string> {
  const result = await runChild(command, args, cwd, env);
  if (result.error) throw Object.assign(result.error, result);
  if (result.status !== 0) throw Object.assign(new Error(`${result.stderr}\nchild exited ${result.status ?? result.signal ?? "before-spawn"}`), result);
  return result.stdout;
}

async function git(root: string, args: string[]): Promise<string> {
  return (await runCommand("git", ["-C", root, ...args], process.cwd(), process.env)).trim();
}

it("keeps the original combined 1 MiB output bound for an actual child", async () => {
  let error: NodeJS.ErrnoException & ChildRun;
  try {
    await runCommand(process.execPath, ["--eval", 'process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); setTimeout(() => process.exit(0), 1000);'], process.cwd(), process.env);
    throw new Error("combined output control unexpectedly completed");
  } catch (failure) {
    error = failure as NodeJS.ErrnoException & ChildRun;
  }
  expect(error).toMatchObject({ code: "ENOBUFS" });
  expect(Buffer.byteLength(error.stdout) + Buffer.byteLength(error.stderr)).toBeLessThanOrEqual(MAX_BUFFER_BYTES);
  expect(error.stdout).not.toHaveLength(0);
  expect(error.stderr).not.toHaveLength(0);
});

function put(root: string, path: string, body: string | Buffer): void {
  const absolute = join(root, path);
  mkdirSync(dirname(absolute), { recursive: true });
  writeFileSync(absolute, body);
}

async function commit(root: string, message: string, add = true): Promise<string> {
  if (add) await git(root, ["add", "-A"]);
  await git(root, ["commit", "-qm", message]);
  return git(root, ["rev-parse", "HEAD"]);
}

function ownership(): CorpusInputOwnership {
  const base = defaultCorpusInputOwnership(["alpha", "beta"], [
    { producer: "fixture-producer", phase: "structural-ast", order: 10, module: "M1", registryFile: "src/scan/mechanical-detector-registry.ts" },
  ]);
  return {
    ...base,
    consumers: base.consumers.map((consumer, index) => ({
      ...consumer,
      targetSelection: {
        ...consumer.targetSelection,
        targets: index === 0 ? ["alpha"] : ["beta"],
      },
    })),
    nonImportInputs: [{
      consumer: base.consumers[0]!.consumer,
      path: "src/scan/rules/semgrep/fixture.yml",
      targetSelection: {
        ...base.consumers[0]!.targetSelection,
        targets: ["alpha"],
      },
    }],
  };
}

function putDiscoveryInputs(root: string): void {
  put(root, "src/scan/secrets.ts", 'const config = new URL("./rules/gitleaks-supabase.toml", import.meta.url);\nvoid config;\n');
  put(root, "src/scan/rules/gitleaks-supabase.toml", "title = \"fixture\"\n");
  put(root, "src/scan/semgrep.ts", 'const rules = new URL("./rules/semgrep/", import.meta.url);\nvoid rules;\n');
  put(root, "src/scan/rules/semgrep/fixture.yml", "rules: []\n");
  put(root, "package.json", '{"name":"fixture"}\n');
  put(root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
  put(root, "pnpm-workspace.yaml", "packages: []\n");
  put(root, ".nvmrc", "24\n");
  put(root, "tsconfig.json", '{}\n');
  put(root, ".github/actions/fixture/action.yml", [
    "name: fixture",
    "runs:",
    "  using: composite",
    "  steps:",
    '    - run: bash "$GITHUB_ACTION_PATH/run.sh"',
    "      shell: bash",
    "",
  ].join("\n"));
  put(root, ".github/actions/fixture/run.sh", "#!/usr/bin/env bash\nexit 0\n");
  put(root, ".github/workflows/corpus-drift.yml", [
    "jobs:",
    "  drift:",
    "    steps:",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version-file: .nvmrc",
    "      - run: pnpm install --frozen-lockfile",
    "      - uses: ./.github/actions/fixture",
    "      - run: pnpm exec tsx src/cli/corpus-drift-relevance.ts ownership --out /tmp/ownership.json",
    "      - run: node src/cli/corpus-cache-transport.ts",
    "",
  ].join("\n"));
}

async function createRepository(): Promise<{ root: string; base: string; ownership: CorpusInputOwnership }> {
  const root = mkdtempSync(join(tmpdir(), "harvey-corpus-relevance-"));
  disposable.push(root);
  await git(root, ["init", "-q", "-b", "main"]);
  await git(root, ["config", "user.name", "Fixture"]);
  await git(root, ["config", "user.email", "fixture@example.test"]);

  for (const runtimeRoot of CORPUS_DRIFT_RUNTIME_ROOTS) {
    put(root, runtimeRoot, 'export { sharedValue } from "../shared/common.js";\n');
  }
  put(root, "src/cli/corpus-drift.ts", [
    'import "../shared/side.js";',
    'export { helper } from "../shared/helper.js";',
    'void import("../shared/dynamic.js");',
    'const required = require("../shared/required.js");',
    'import type { TypeOnly } from "../shared/type-only.js";',
    "void required;",
    "",
  ].join("\n"));
  put(root, "src/cli/corpus-cache-transport.ts", 'export { cacheHelper } from "../corpus-cache-helper.js";\n');
  put(root, "src/cli/corpus-drift-relevance.ts", "export const relevance = true;\n");
  put(root, "src/corpus-cache-helper.ts", "export const cacheHelper = 1;\n");
  put(root, "src/shared/common.ts", "export const sharedValue = 1;\n");
  put(root, "src/shared/side.ts", "export const side = 1;\n");
  put(root, "src/shared/helper.ts", 'export { nested as helper } from "./nested/index.js";\n');
  put(root, "src/shared/nested/index.ts", "export const nested = 1;\n");
  put(root, "src/shared/dynamic.ts", "export const dynamic = 1;\n");
  put(root, "src/shared/required.ts", "export const required = 1;\n");
  put(root, "src/shared/type-only.ts", "export interface TypeOnly { value: string }\n");
  putDiscoveryInputs(root);
  put(root, "report-template/render.mjs", "export const render = true;\n");
  put(root, "site/app/page.tsx", "export default function Page() { return null; }\n");
  return { root, base: await commit(root, "base"), ownership: ownership() };
}

async function mutate(path: string, body: string | Buffer): Promise<{ receipt: CorpusDriftRelevanceReceipt; root: string }> {
  const fixture = await createRepository();
  put(fixture.root, path, body);
  await commit(fixture.root, `change ${path}`);
  return {
    root: fixture.root,
    receipt: classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership }),
  };
}

function codes(receipt: CorpusDriftRelevanceReceipt): string[] {
  return receipt.reasons.map((reason) => reason.code);
}

afterEach(() => {
  for (const root of disposable.splice(0)) rmSync(root, { recursive: true, force: true });
});

async function cloneRepository(source: string, destination: string): Promise<void> {
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  await runCommand("git", ["clone", "-q", "--no-hardlinks", source, destination], process.cwd(), process.env);
  expect(serviced, "corpus closure clone must service the Vitest worker event loop").toBe(true);
  await heartbeat;
}

it.each(["git", "cloneRepository"] as const)("enforces the combined output limit through the actual %s consumer", async (consumer) => {
  const bin = mkdtempSync(join(tmpdir(), "harvey-git-combined-output-"));
  disposable.push(bin);
  writeFileSync(join(bin, "git"), `#!${process.execPath}
process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); setTimeout(() => process.exit(0), 1000);
`, { mode: 0o755 });
  const originalPath = process.env.PATH;
  try {
    process.env.PATH = `${bin}:${originalPath ?? dirname(process.execPath)}`;
    const result = consumer === "git" ? git(bin, ["status"]) : cloneRepository(bin, join(bin, "clone"));
    await expect(result).rejects.toMatchObject({ code: "ENOBUFS" });
  } finally {
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
  }
});

describe("corpus-drift immutable runtime closure", () => {
  // #1480 removed .github/workflows/corpus-drift.yml, the closure root this router reads, and corpus
  // drift has no GitLab job yet. Against this repository the router must therefore fail open to a
  // full scan (and its discovery must refuse, naming the missing root) rather than certify a closure
  // whose root is missing — a declared no-op here would be a silent pass. Porting or retiring the router
  // is #1500; when it lands, this test is replaced by the live-closure assertions it used to make
  // (git history: the "keeps the live manifest, baseline, schema, taxonomy…" test).
  it("fails open on this repository while its corpus-drift closure root is absent (#1480, #1500)", async () => {
    const sourceRoot = fileURLToPath(new URL("..", import.meta.url));
    const root = mkdtempSync(join(tmpdir(), "harvey-corpus-live-closure-"));
    disposable.push(root);
    await cloneRepository(sourceRoot, root);
    const head = await git(root, ["rev-parse", "HEAD"]);
    const missingRoot = /required \.github\/workflows\/corpus-drift\.yml is absent/;
    const receipt = classifyCorpusDriftRelevance({ repoRoot: root, base: head, ownership: defaultCorpusInputOwnership(["fixture"]) });
    // Fails open to a full scan, never to a declared no-op, and says why.
    expect(receipt.decision).toBe("full-scan");
    expect(receipt.reasons.map((reason) => reason.code)).toContain("workflow-command-missing");
    expect(() => discoverCorpusNonImportInputs({ repoRoot: root, pinnedTargets: ["fixture"] })).toThrow(missingRoot);
  });

  // GitLab #4288: the workflow and action readers each match from a line start, over the whole file.
  it("reads a workflow and an action manifest holding long runs of blank lines in linear time", async () => {
    const fixture = await createRepository();
    const blank = "\n".repeat(40_000);
    for (const path of [".github/workflows/corpus-drift.yml", ".github/actions/fixture/action.yml"]) {
      put(fixture.root, path, `${blank}${readFileSync(join(fixture.root, path), "utf8")}`);
    }
    await commit(fixture.root, "blank runs");
    let paths: string[] = [];
    const cpu = cpuMsPerPass(() => {
      paths = discoverCorpusNonImportInputs({ repoRoot: fixture.root, pinnedTargets: ["alpha"] }).map((input) => input.path);
    });
    expect(cpu).toBeLessThan(500);
    expect(paths).toEqual(expect.arrayContaining([".nvmrc", ".github/actions/fixture/action.yml", ".github/actions/fixture/run.sh"]));
  });

  it("discovers every live non-import path class and newly referenced members automatically", async () => {
    const fixture = await createRepository();
    const initial = discoverCorpusNonImportInputs({ repoRoot: fixture.root, pinnedTargets: ["beta", "alpha", "alpha"] });
    const initialPaths = initial.map((input) => input.path);
    expect(initialPaths).toEqual(expect.arrayContaining([
      "src/scan/rules/gitleaks-supabase.toml",
      "src/scan/rules/semgrep/fixture.yml",
      ".github/workflows/corpus-drift.yml",
      ".github/actions/fixture/action.yml",
      ".github/actions/fixture/run.sh",
      "package.json",
      "pnpm-lock.yaml",
      "pnpm-workspace.yaml",
      ".nvmrc",
      "tsconfig.json",
    ]));
    expect(initial.every((input) => input.targetSelection.targets.join(",") === "alpha,beta"
      && input.consumer.length > 0
      && input.targetSelection.provenance.length > 0
      && input.targetSelection.falsifier.length > 0)).toBe(true);

    put(fixture.root, "src/scan/rules/semgrep/new-rule.yaml", "rules: []\n");
    put(fixture.root, ".github/actions/new-action/action.yaml", [
      "name: new action",
      "runs:",
      "  using: composite",
      "  steps:",
      "    - run: bash ${{ github.action_path }}/nested/helper.sh",
      "      shell: bash",
      "",
    ].join("\n"));
    put(fixture.root, ".github/actions/new-action/nested/helper.sh", "#!/usr/bin/env bash\nexit 0\n");
    put(fixture.root, ".github/workflows/corpus-drift.yml", [
      "jobs:",
      "  drift:",
      "    steps:",
      "      - uses: actions/setup-node@v4",
      "        with:",
      "          node-version-file: .nvmrc",
      "      - run: pnpm install --frozen-lockfile",
      "      - uses: ./.github/actions/fixture",
      "      - uses: ./.github/actions/new-action",
      "      - run: pnpm exec tsx src/cli/corpus-drift-relevance.ts ownership --out /tmp/ownership.json",
      "      - run: node src/cli/corpus-cache-transport.ts",
      "",
    ].join("\n"));
    await commit(fixture.root, "add discovered path-class members");
    const expandedPaths = discoverCorpusNonImportInputs({ repoRoot: fixture.root, pinnedTargets: ["alpha", "beta"] }).map((input) => input.path);
    expect(expandedPaths).toEqual(expect.arrayContaining([
      "src/scan/rules/semgrep/new-rule.yaml",
      ".github/actions/new-action/action.yaml",
      ".github/actions/new-action/nested/helper.sh",
    ]));
  });

  it("classifies known config, action, and runtime identity changes as owned inputs", async () => {
    const fixture = await createRepository();
    const discovered = discoverCorpusNonImportInputs({ repoRoot: fixture.root, pinnedTargets: ["alpha", "beta"] });
    const registeredOwnership = buildCorpusInputOwnership({
      pinnedTargets: ["alpha", "beta"],
      mechanicalOwnership: {
        schema: 1,
        producers: [{ producer: "fixture-producer", phase: "structural-ast", order: 10, module: "M1", registryFile: "src/scan/mechanical-detector-registry.ts" }],
      },
      nonImportInputs: discovered,
    });
    put(fixture.root, "src/scan/rules/gitleaks-supabase.toml", "title = \"changed\"\n");
    put(fixture.root, ".github/actions/fixture/run.sh", "#!/usr/bin/env bash\nexit 1\n");
    put(fixture.root, "package.json", '{"name":"changed"}\n');
    await commit(fixture.root, "change registered inputs");
    const receipt = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: registeredOwnership });

    expect(receipt.decision).toBe("full-scan");
    for (const path of ["src/scan/rules/gitleaks-supabase.toml", ".github/actions/fixture/run.sh", "package.json"]) {
      expect(receipt.reasons).toContainEqual(expect.objectContaining({ code: "owned-input-change", path }));
    }
    expect(receipt.reasons).not.toContainEqual(expect.objectContaining({ code: "unknown-runtime-input" }));
    expect(receipt.targetSelections.every((selection) => selection.targets.join(",") === "alpha,beta")).toBe(true);
  });

  it("walks the exact nine roots plus the workflow command with runtime-only static/dynamic edges", async () => {
    const fixture = await createRepository();
    const receipt = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership });

    expect(receipt.decision).toBe("declared-no-op");
    expect(receipt.git).toMatchObject({ base: fixture.base, head: fixture.base, clean: true });
    expect(receipt.closure?.head.roots).toEqual([
      ...CORPUS_DRIFT_RUNTIME_ROOTS,
      "src/cli/corpus-cache-transport.ts",
      "src/cli/corpus-drift-relevance.ts",
    ]);
    const paths = receipt.closure?.head.files.map((file) => file.path);
    expect(paths).toEqual(expect.arrayContaining([
      "src/shared/helper.ts",
      "src/shared/nested/index.ts",
      "src/shared/dynamic.ts",
      "src/shared/required.ts",
      "src/corpus-cache-helper.ts",
    ]));
    expect(paths).not.toContain("src/shared/type-only.ts");
    expect(receipt.closure?.head.edges.map((edge) => edge.kind)).toEqual(expect.arrayContaining(["import", "export", "dynamic-import", "require"]));
    expect(receipt.assessment).toMatchObject({ status: "nothing-assessed", unitsAssessed: 0 });
    expect(receipt.assessment.statement).toMatch(/Nothing was assessed.*not an assessed-clean/i);
  });

  it.each([
    ["producer", "src/cli/corpus-drift.ts", 'import "../shared/side.js";\nexport const changed = true;\n', "alpha"],
    ["helper", "src/shared/common.ts", "export const sharedValue = 2;\n", "beta"],
    ["registered data", "src/scan/rules/semgrep/fixture.yml", "rules:\n  - id: changed\n", "alpha"],
    ["workflow-discovered helper", "src/corpus-cache-helper.ts", "export const cacheHelper = 2;\n", "alpha"],
  ])("forces a full scan for a representative %s change", async (_label, path, body, expectedTarget) => {
    const { receipt } = await mutate(path, body);
    expect(receipt.decision).toBe("full-scan");
    expect(codes(receipt)).toContain("owned-input-change");
    expect(receipt.targetSelections.some((selection) => selection.targets.includes(expectedTarget))).toBe(true);
    expect(receipt.hostedBackstop.mode).toBe("required-full-pinned-corpus");
  });

  it("declares exact report-template and site changes disjoint without claiming they were assessed", async () => {
    const fixture = await createRepository();
    put(fixture.root, "report-template/render.mjs", "export const render = false;\n");
    put(fixture.root, "site/app/page.tsx", "export default function Page() { return <main />; }\n");
    await commit(fixture.root, "change disjoint apps");

    const receipt = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership });
    expect(receipt.decision).toBe("declared-no-op");
    expect(receipt.changed.flatMap((change) => [change.oldPath, change.newPath])).toEqual(expect.arrayContaining([
      "report-template/render.mjs",
      "site/app/page.tsx",
    ]));
    expect(receipt.assessment).toMatchObject({ status: "nothing-assessed", unitsAssessed: 0 });
    expect(receipt.targetSelections).toEqual([]);
  });

  it("checks both sides of a Git rename against their own immutable closures", async () => {
    const fixture = await createRepository();
    renameSync(join(fixture.root, "src/shared/helper.ts"), join(fixture.root, "src/shared/helper-renamed.ts"));
    put(fixture.root, "src/cli/corpus-drift.ts", [
      'import "../shared/side.js";',
      'export { helper } from "../shared/helper-renamed.js";',
      'void import("../shared/dynamic.js");',
      'const required = require("../shared/required.js");',
      "void required;",
      "",
    ].join("\n"));
    await commit(fixture.root, "rename runtime helper");

    const receipt = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership });
    expect(receipt.decision).toBe("full-scan");
    expect(receipt.changed).toContainEqual(expect.objectContaining({ status: "R", oldPath: "src/shared/helper.ts", newPath: "src/shared/helper-renamed.ts" }));
    expect(receipt.reasons).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: "owned-input-change", path: "src/shared/helper.ts" }),
      expect.objectContaining({ code: "owned-input-change", path: "src/shared/helper-renamed.ts" }),
    ]));
  });

  it("fails open on nonliteral dynamic and unresolved literal runtime edges", async () => {
    const dynamic = await mutate("src/cli/corpus-drift.ts", 'const name = "../shared/dynamic.js";\nvoid import(name);\n');
    expect(dynamic.receipt.decision).toBe("full-scan");
    expect(codes(dynamic.receipt)).toContain("nonliteral-dynamic-edge");

    const unresolved = await mutate("src/cli/corpus-drift.ts", 'import "../shared/missing.js";\n');
    expect(unresolved.receipt.decision).toBe("full-scan");
    expect(codes(unresolved.receipt)).toContain("unresolved-runtime-edge");
  });

  it("fails open on an unknown tracked runtime file and an untracked physical file", async () => {
    const unknown = await mutate("src/unowned-runtime.ts", "export const unknown = true;\n");
    expect(unknown.receipt.decision).toBe("full-scan");
    expect(codes(unknown.receipt)).toContain("unknown-runtime-input");

    const fixture = await createRepository();
    put(fixture.root, "src/physical-untracked.ts", "export const unknown = true;\n");
    const dirty = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership });
    expect(dirty.decision).toBe("full-scan");
    expect(codes(dirty)).toContain("dirty-root");
  });

  it("binds classification to the checked-out head rather than reading another commit through a mutable root", async () => {
    const fixture = await createRepository();
    put(fixture.root, "report-template/render.mjs", "export const render = false;\n");
    await commit(fixture.root, "advance head");

    const receipt = classifyCorpusDriftRelevance({
      repoRoot: fixture.root,
      base: fixture.base,
      head: fixture.base,
      ownership: fixture.ownership,
    });
    expect(receipt.decision).toBe("full-scan");
    expect(codes(receipt)).toContain("head-mismatch");
    expect(receipt.git).toBeNull();
  });

  it("fails open before reading a copied non-Git root or conflicting ownership registry", async () => {
    const nonGit = mkdtempSync(join(tmpdir(), "harvey-corpus-nongit-"));
    disposable.push(nonGit);
    const nonGitReceipt = classifyCorpusDriftRelevance({ repoRoot: nonGit, base: "HEAD", ownership: ownership() });
    expect(nonGitReceipt.decision).toBe("full-scan");
    expect(codes(nonGitReceipt)).toContain("non-git-root");

    const fixture = await createRepository();
    const conflicted: CorpusInputOwnership = {
      ...fixture.ownership,
      consumers: [...fixture.ownership.consumers, fixture.ownership.consumers[0]!],
    };
    const conflict = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: conflicted });
    expect(conflict.decision).toBe("full-scan");
    expect(codes(conflict)).toContain("registry-conflict");
    expect(conflict.git).toBeNull();

    const malformed = classifyCorpusDriftRelevance({
      repoRoot: fixture.root,
      base: fixture.base,
      ownership: { schema: 1 } as CorpusInputOwnership,
    });
    expect(malformed.decision).toBe("full-scan");
    expect(codes(malformed)).toContain("registry-conflict");
    expect(malformed.git).toBeNull();
  });

  it("fails open on unreadable and malformed implementation blobs", async () => {
    const unreadable = await mutate("src/shared/common.ts", Buffer.from([0xff, 0xfe, 0xfd]));
    expect(unreadable.receipt.decision).toBe("full-scan");
    expect(codes(unreadable.receipt)).toContain("unreadable-input");

    const malformed = await mutate("src/cli/corpus-drift.ts", "export const = ;\n");
    expect(malformed.receipt.decision).toBe("full-scan");
    expect(codes(malformed.receipt)).toContain("malformed-source");
  });

  // GitLab #1409: reading one blob per `git cat-file blob` child made a classification of this
  // repository 366 synchronous children and a 14 s blocked worker. Blobs are now read one import
  // depth per child, so the child count follows closure depth and must not grow with its width.
  it("reads closure blobs per import depth, not one Git child per file (#1409)", async () => {
    const fixture = await createRepository();
    const fanOut = 40;
    for (let index = 0; index < fanOut; index += 1) put(fixture.root, `src/shared/fan/m${index}.ts`, `export const m${index} = ${index};\n`);
    put(fixture.root, "src/cli/corpus-pins.ts", `${Array.from({ length: fanOut }, (_, index) => `export { m${index} } from "../shared/fan/m${index}.js";`).join("\n")}\n`);
    await commit(fixture.root, "fan a runtime root out to many modules");
    const bin = mkdtempSync(join(tmpdir(), "harvey-git-child-count-"));
    disposable.push(bin);
    const log = join(bin, "calls.log");
    const realGit = (await runCommand("sh", ["-c", "command -v git"], process.cwd(), process.env)).trim();
    writeFileSync(join(bin, "git"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\nexec '${realGit}' "$@"\n`, { mode: 0o755 });
    const originalPath = process.env.PATH;
    let receipt: CorpusDriftRelevanceReceipt;
    try {
      process.env.PATH = `${bin}:${originalPath ?? dirname(process.execPath)}`;
      receipt = classifyCorpusDriftRelevance({ repoRoot: fixture.root, base: fixture.base, ownership: fixture.ownership });
    } finally {
      if (originalPath === undefined) delete process.env.PATH;
      else process.env.PATH = originalPath;
    }
    // The fan-out is really in the head closure, so the count below measures reading it.
    expect(receipt.closure?.head.files.filter((file) => file.path.startsWith("src/shared/fan/"))).toHaveLength(fanOut);
    const blobChildren = readFileSync(log, "utf8").split("\n").filter((line) => / cat-file /.test(line));
    expect(blobChildren.length, blobChildren.join("\n")).toBeLessThan(fanOut);
  });

  it("fails open on tracked symlink and gitlink seams", async () => {
    const symlinkFixture = await createRepository();
    symlinkSync("common.ts", join(symlinkFixture.root, "src/shared/link.ts"));
    put(symlinkFixture.root, "src/cli/corpus-drift.ts", 'import "../shared/link.js";\n');
    await commit(symlinkFixture.root, "add runtime symlink");
    const symlink = classifyCorpusDriftRelevance({ repoRoot: symlinkFixture.root, base: symlinkFixture.base, ownership: symlinkFixture.ownership });
    expect(symlink.decision).toBe("full-scan");
    expect(codes(symlink)).toContain("symlink-seam");

    const gitlinkFixture = await createRepository();
    const object = "8c92f838e2b4c6311c5b970d2b32635d36de9a24";
    await git(gitlinkFixture.root, ["update-index", "--add", "--cacheinfo", `160000,${object},vendor/nested-repo`]);
    mkdirSync(join(gitlinkFixture.root, "vendor/nested-repo"), { recursive: true });
    await commit(gitlinkFixture.root, "add gitlink", false);
    const gitlink = classifyCorpusDriftRelevance({ repoRoot: gitlinkFixture.root, base: gitlinkFixture.base, ownership: gitlinkFixture.ownership });
    expect(gitlink.decision).toBe("full-scan");
    expect(codes(gitlink)).toContain("gitlink-seam");
  });
});
