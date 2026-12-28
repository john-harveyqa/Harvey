import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import {
  CORPUS_DRIFT_RUNTIME_ROOTS,
  defaultCorpusInputOwnership,
  type CorpusDriftRelevanceReceipt,
} from "../corpus-drift-relevance.js";

const CLI = fileURLToPath(new URL("./corpus-drift-relevance.ts", import.meta.url));
const TSX = createRequire(import.meta.url).resolve("tsx");
const disposable: string[] = [];

const MAX_BUFFER_BYTES = 1024 * 1024;
type CliRun = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; firstByteAtNs?: bigint; error?: NodeJS.ErrnoException };

function runCommand(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<CliRun> {
  return new Promise((resolveRun) => {
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let bytes = 0;
    let overflow = false;
    let finished = false;
    let exited = false;
    let launchError: NodeJS.ErrnoException | undefined;
    let firstByteAtNs: bigint | undefined;
    let forceKill: ReturnType<typeof setTimeout> | undefined;
    const finish = (status: number | null, signal: NodeJS.Signals | null, error?: NodeJS.ErrnoException) => {
      if (finished) return;
      finished = true;
      if (forceKill) clearTimeout(forceKill);
      resolveRun({ status, signal, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), firstByteAtNs, error });
    };
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    const collect = (output: Buffer[], chunk: Buffer) => {
      firstByteAtNs ??= process.hrtime.bigint();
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
      if (exited) {
        child.stdout.destroy();
        child.stderr.destroy();
      } else forceKill = setTimeout(() => { if (!exited) child.kill("SIGKILL"); }, 500);
    };
    child.stdout.on("data", (chunk: Buffer) => collect(stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => collect(stderr, chunk));
    child.once("error", (error: NodeJS.ErrnoException) => {
      launchError = error;
      if (child.pid === undefined) finish(null, null, error);
    });
    child.once("exit", () => {
      exited = true;
      if (overflow) {
        child.stdout.destroy();
        child.stderr.destroy();
      }
    });
    child.once("close", (status, signal) => {
      if (!overflow) return finish(status, signal, launchError);
      const error = Object.assign(new Error(`stdout and stderr exceeded ${MAX_BUFFER_BYTES} bytes`), { code: "ENOBUFS", status, signal }) as NodeJS.ErrnoException;
      finish(status, signal, error);
    });
  });
}

async function expectProcessGone(pid: number): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt++) {
    try { process.kill(pid, 0); } catch { return; }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`cooperative pipe holder ${pid} did not exit after capture shutdown`);
}

function throwIfCaptureFailed(result: CliRun): void {
  if (result.error) throw result.error;
}

async function git(root: string, args: string[], env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const result = await runCommand("git", ["-C", root, ...args], root, env);
  throwIfCaptureFailed(result);
  if (result.status !== 0 || result.signal !== null) {
    throw Object.assign(new Error(`git exited ${result.signal ?? result.status}: ${result.stderr}`), { status: result.status, signal: result.signal });
  }
  return result.stdout.trim();
}

function put(root: string, path: string, body: string): void {
  const absolute = join(root, path);
  mkdirSync(dirname(absolute), { recursive: true });
  writeFileSync(absolute, body);
}

async function commit(root: string, message: string): Promise<string> {
  await git(root, ["add", "-A"]);
  await git(root, ["commit", "-qm", message]);
  return git(root, ["rev-parse", "HEAD"]);
}

async function fixture(): Promise<{ root: string; base: string }> {
  const root = mkdtempSync(join(tmpdir(), "harvey-corpus-relevance-cli-"));
  disposable.push(root);
  await git(root, ["init", "-q", "-b", "main"]);
  await git(root, ["config", "user.name", "Fixture"]);
  await git(root, ["config", "user.email", "fixture@example.test"]);
  for (const runtimeRoot of CORPUS_DRIFT_RUNTIME_ROOTS) put(root, runtimeRoot, "export const runtime = true;\n");
  put(root, "src/cli/corpus-cache-transport.ts", "export const transport = true;\n");
  put(root, "src/cli/corpus-drift-relevance.ts", "export const relevance = true;\n");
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
  put(root, "report-template/render.mjs", "export const render = true;\n");
  return { root, base: await commit(root, "base") };
}

async function run(root: string, base: string): Promise<{ status: number | null; stdout: string; stderr: string; receipt: CorpusDriftRelevanceReceipt }> {
  const inputs = mkdtempSync(join(tmpdir(), "harvey-corpus-relevance-inputs-"));
  disposable.push(inputs);
  const ownershipPath = join(inputs, "ownership.json");
  writeFileSync(ownershipPath, `${JSON.stringify(defaultCorpusInputOwnership(["fixture"]), null, 2)}\n`);
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  const result = await runCommand(process.execPath, ["--import", TSX, CLI, "classify", "--root", root, "--base", base, "--ownership", ownershipPath], fileURLToPath(new URL("../..", import.meta.url)));
  throwIfCaptureFailed(result);
  expect(serviced, "corpus relevance child work must service the Vitest worker event loop").toBe(true);
  await heartbeat;
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    receipt: JSON.parse(result.stdout) as CorpusDriftRelevanceReceipt,
  };
}

afterEach(() => {
  for (const root of disposable.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("corpus-drift-relevance CLI", () => {
  it("bounds combined CLI output and preserves a zero-exit overflow error", async () => {
    const script = 'process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);';
    const result = await runCommand(process.execPath, ["--eval", script], process.cwd());
    expect(result).toMatchObject({ status: 0, signal: null, error: { code: "ENOBUFS", status: 0, signal: null } });
    expect(Buffer.byteLength(result.stdout) + Buffer.byteLength(result.stderr)).toBeLessThanOrEqual(MAX_BUFFER_BYTES);
    expect(result.stdout).not.toHaveLength(0);
    expect(result.stderr).not.toHaveLength(0);
  });

  it("closes inherited pipes after the overflowed wrapper exits so a cooperative pipe holder exits", async () => {
    const descendant = 'process.stdout.on("error", () => process.exit(0)); process.stderr.on("error", () => process.exit(0)); setInterval(() => { process.stdout.write("d"); process.stderr.write("d"); }, 10); setTimeout(() => process.exit(0), 1000);';
    const wrapper = `const { spawn } = require("node:child_process"); const child = spawn(process.execPath, ["--eval", ${JSON.stringify(descendant)}], { stdio: ["ignore", "inherit", "inherit"] }); process.stdout.write("DESCENDANT=" + child.pid + "\\n"); process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);`;
    const result = await runCommand(process.execPath, ["--eval", wrapper], process.cwd());
    expect(Number(process.hrtime.bigint() - result.firstByteAtNs!) / 1e6).toBeLessThan(750);
    expect(result).toMatchObject({ status: 0, signal: null, error: { code: "ENOBUFS", status: 0, signal: null } });
    const pid = Number(/DESCENDANT=(\d+)/.exec(result.stdout)?.[1]);
    expect(pid).toBeGreaterThan(0);
    await expectProcessGone(pid);
  });

  it("keeps the asynchronous Git adapter fail-closed on combined overflow", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-corpus-relevance-git-overflow-"));
    disposable.push(root);
    const bin = join(root, "bin");
    mkdirSync(bin);
    const fakeGit = join(bin, "git");
    writeFileSync(fakeGit, `#!${process.execPath}\nprocess.on("SIGTERM", () => process.exit(0));\nsetTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30);\nsetTimeout(() => process.exit(2), 2000);\n`);
    chmodSync(fakeGit, 0o755);
    const env = { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` };
    await expect(git(root, ["status"], env)).rejects.toMatchObject({ code: "ENOBUFS", status: 0, signal: null });
  });

  it("loads sync-stdio before every other import", () => {
    expect(readFileSync(CLI, "utf8").split("\n")[0]).toBe('import "./sync-stdio.js";');
  });

  it("generates canonical ownership from the exact C3 schema without a workflow-side map", async () => {
    const repository = await fixture();
    const inputs = mkdtempSync(join(tmpdir(), "harvey-corpus-ownership-cli-"));
    disposable.push(inputs);
    const mechanical = join(inputs, "mechanical.json");
    const out = join(inputs, "ownership.json");
    writeFileSync(mechanical, `${JSON.stringify({
      schema: 1,
      producers: [{
        producer: "fixture-producer",
        phase: "structural-ast",
        order: 10,
        module: "M1",
        registryFile: "src/scan/mechanical-detector-registry.ts",
      }, {
        producer: "fixture-dependency",
        phase: "dependency-advisory",
        order: 10,
        module: "M1",
        registryFile: "src/scan/mechanical-dependency-registry.ts",
      }],
    }, null, 2)}\n`);
    const result = await runCommand(process.execPath, ["--import", TSX, CLI, "ownership", "--mechanical-ownership", mechanical, "--out", out], repository.root);
    throwIfCaptureFailed(result);
    expect(result.status).toBe(0);
    const generated = JSON.parse(readFileSync(out, "utf8")) as ReturnType<typeof defaultCorpusInputOwnership>;
    expect(generated.schema).toBe(1);
    expect(generated.consumers.map((consumer) => consumer.runtimeRoots[0])).toEqual(CORPUS_DRIFT_RUNTIME_ROOTS);
    expect(generated.producers).toEqual([
      expect.objectContaining({ producer: "fixture-producer" }),
      expect.objectContaining({ producer: "fixture-dependency" }),
    ]);
    expect(generated.consumers[0]!.targetSelection.targets.length).toBeGreaterThan(0);
    expect(generated.nonImportInputs.length).toBeGreaterThan(0);
    expect(result.stderr).toMatch(/wrote schema 1 with 9 runtime roots, 2 live mechanical producer row/);
  });

  it("ships unflagged ownership with discovered inputs and fails loudly when a live registration disappears", async () => {
    const repository = await fixture();
    const outputs = mkdtempSync(join(tmpdir(), "harvey-corpus-shipping-ownership-"));
    disposable.push(outputs);
    const out = join(outputs, "ownership.json");
    const invoke = async () => {
      const result = await runCommand(process.execPath, ["--import", TSX, CLI, "ownership", "--out", out], repository.root);
      throwIfCaptureFailed(result);
      return result;
    };

    const generatedResult = await invoke();
    expect(generatedResult.status).toBe(0);
    const generated = JSON.parse(readFileSync(out, "utf8")) as ReturnType<typeof defaultCorpusInputOwnership>;
    expect(generated.nonImportInputs.length).toBeGreaterThan(0);
    expect(generated.nonImportInputs).toEqual(expect.arrayContaining([
      expect.objectContaining({ consumer: "src/scan/secrets.ts", path: "src/scan/rules/gitleaks-supabase.toml" }),
      expect.objectContaining({ consumer: "src/scan/semgrep.ts", path: "src/scan/rules/semgrep/fixture.yml" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: ".github/actions/fixture/action.yml" }),
      expect.objectContaining({ consumer: ".github/actions/fixture/action.yml", path: ".github/actions/fixture/run.sh" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: "package.json" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: "pnpm-lock.yaml" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: "pnpm-workspace.yaml" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: ".nvmrc" }),
      expect.objectContaining({ consumer: ".github/workflows/corpus-drift.yml", path: "tsconfig.json" }),
    ]));
    // GitLab #2078: one baseline file per pinned target, owned by the loader that reads them at import.
    const baselines = generated.nonImportInputs.filter((input) => input.consumer === "src/scan/corpus-baseline-schema.ts");
    expect(baselines.map((input) => input.path).sort()).toEqual(EXTERNAL_CORPUS.map((target) => `src/scan/corpus-baselines/${target.slug}.json`).sort());
    expect(baselines.length).toBeGreaterThan(10);
    expect(generated.nonImportInputs.every((input) => input.targetSelection.targets.length > 0
      && input.targetSelection.provenance.length > 0
      && input.targetSelection.falsifier.length > 0)).toBe(true);

    put(repository.root, "src/scan/secrets.ts", "export const registrationWasRemoved = true;\n");
    await commit(repository.root, "remove gitleaks registration");
    rmSync(out, { force: true });
    const missingRegistration = await invoke();
    expect(missingRegistration.status).toBe(2);
    expect(missingRegistration.stderr).toMatch(/discovery disagreement.*no longer registers.*gitleaks-supabase\.toml/);
  });

  it("prints a machine receipt that distinguishes nothing-assessed no-op from full scan", async () => {
    const { root, base } = await fixture();
    put(root, "report-template/render.mjs", "export const render = false;\n");
    await commit(root, "change report renderer");

    const noOp = await run(root, base);
    expect(noOp.status).toBe(0);
    expect(noOp.receipt.decision).toBe("declared-no-op");
    expect(noOp.receipt.assessment).toMatchObject({ status: "nothing-assessed", unitsAssessed: 0 });
    expect(noOp.stderr).toMatch(/declared-no-op — nothing assessed/);

    put(root, "src/cli/corpus-drift.ts", "export const runtime = false;\n");
    await commit(root, "change producer");
    const full = await run(root, base);
    expect(full.status).toBe(0);
    expect(full.receipt.decision).toBe("full-scan");
    expect(full.receipt.reasons).toEqual(expect.arrayContaining([expect.objectContaining({ code: "owned-input-change" })]));
    expect(full.stderr).toMatch(/full-scan.*hosted full-pinned-corpus gate remains the backstop/);
  });

  it("rejects malformed invocation instead of guessing a Git range", async () => {
    const result = await runCommand(process.execPath, ["--import", TSX, CLI, "classify", "--head", "HEAD"], fileURLToPath(new URL("../..", import.meta.url)));
    throwIfCaptureFailed(result);
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/requires --base.*--ownership/);
  });
});
