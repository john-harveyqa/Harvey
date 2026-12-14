// Exercises the M6 reporting commands at their process boundary with a local corpus. The source
// files and Git history are deliberately real; a mocked clone or copied selector could prove a
// helper while leaving the shipped CLI's denominator unchanged.

import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FREQUENCY_CLI = join(REPO_ROOT, "src", "cli", "handrolled-frequency.ts");
const ADMISSION_CLI = join(REPO_ROOT, "src", "cli", "genai-admission-census.ts");
const suffixes = ["ts", "tsx", "jsx", "mjs", "js", "cjs", "mts", "cts"];
const dirs: string[] = [];
const positive = "const uniq = arr.filter((v, i, a) => a.indexOf(v) === i);\n";
const generatedPositive = `${positive}${"x".repeat(1_200)}\n`;

const MAX_BUFFER_BYTES = 1024 * 1024;
type CliRun = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; firstByteAtNs?: bigint; error?: NodeJS.ErrnoException };

afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

function makeSourceTree(): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-m6-local-corpus-"));
  dirs.push(root);
  for (const suffix of suffixes) {
    const source = join(root, "src", `shape.${suffix}`);
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, positive);
    writeFileSync(join(root, "src", `shape.test.${suffix}`), positive);
    const fixture = join(root, "src", "__fixtures__", `shape.${suffix}`);
    mkdirSync(dirname(fixture), { recursive: true });
    writeFileSync(fixture, positive);
    writeFileSync(join(root, "src", `generated-shape.${suffix}`), generatedPositive);
  }
  return root;
}

function runCaptured(cli: string, args: string[], env: NodeJS.ProcessEnv = {}): Promise<CliRun> {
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
    const child = spawn(process.execPath, ["--import", "tsx", cli, ...args], { cwd: REPO_ROOT, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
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

async function run(cli: string, args: string[], env: NodeJS.ProcessEnv = {}): Promise<CliRun> {
  const result = await runCaptured(cli, args, env);
  if (result.error) throw Object.assign(result.error, { status: result.status, signal: result.signal, stdout: result.stdout, stderr: result.stderr });
  return result;
}

async function expectProcessGone(pid: number): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt++) {
    try { process.kill(pid, 0); } catch { return; }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`cooperative pipe holder ${pid} did not exit after capture shutdown`);
}

function runIgnored(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  return new Promise((resolveRun, rejectRun) => {
    let launchError: NodeJS.ErrnoException | undefined;
    const child = spawn(command, args, { cwd, env, stdio: "ignore" });
    child.once("error", (error: NodeJS.ErrnoException) => { launchError = error; });
    child.once("close", (status, signal) => {
      if (launchError) rejectRun(launchError);
      else if (status !== 0 || signal !== null) rejectRun(Object.assign(new Error(`${command} exited ${signal ?? status}`), { status, signal }));
      else resolveRun();
    });
  });
}

async function runLocal(cli: string, root: string) {
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  const result = await run(cli, ["--local", root]);
  expect(serviced, "local corpus CLI child work must service the Vitest worker event loop").toBe(true);
  await heartbeat;
  return result;
}

function gitSentinel(): { bin: string; sentinel: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-m6-git-sentinel-"));
  dirs.push(root);
  const bin = join(root, "bin");
  mkdirSync(bin);
  const sentinel = join(root, "git-invoked");
  const git = join(bin, "git");
  writeFileSync(git, '#!/bin/sh\nprintf invoked > "$HARVEY_M6_GIT_SENTINEL"\nexit 99\n');
  chmodSync(git, 0o755);
  return { bin, sentinel };
}

describe("M6 local corpus reporting (#2105/#2103)", () => {
  it("bounds combined local CLI output and preserves a zero-exit overflow error", async () => {
    const script = join(mkdtempSync(join(tmpdir(), "harvey-m6-overflow-")), "overflow.mjs");
    dirs.push(dirname(script));
    writeFileSync(script, 'process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);\n');
    let overflow: (NodeJS.ErrnoException & Partial<CliRun>) | undefined;
    try { await run(script, []); } catch (error) { overflow = error as NodeJS.ErrnoException & Partial<CliRun>; }
    expect(overflow).toMatchObject({ code: "ENOBUFS", status: 0, signal: null });
    expect(Buffer.byteLength(overflow?.stdout ?? "") + Buffer.byteLength(overflow?.stderr ?? "")).toBeLessThanOrEqual(MAX_BUFFER_BYTES);
    expect(overflow?.stdout).not.toHaveLength(0);
    expect(overflow?.stderr).not.toHaveLength(0);
  });

  it("closes inherited pipes after the overflowed wrapper exits so a cooperative pipe holder exits", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m6-pipe-holder-"));
    dirs.push(root);
    const script = join(root, "wrapper.mjs");
    const descendant = 'process.stdout.on("error", () => process.exit(0)); process.stderr.on("error", () => process.exit(0)); setInterval(() => { process.stdout.write("d"); process.stderr.write("d"); }, 10); setTimeout(() => process.exit(0), 1000);';
    writeFileSync(script, `import { spawn } from "node:child_process"; const child = spawn(process.execPath, ["--eval", ${JSON.stringify(descendant)}], { stdio: ["ignore", "inherit", "inherit"] }); process.stdout.write("DESCENDANT=" + child.pid + "\\n"); process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);\n`);
    const result = await runCaptured(script, []);
    expect(Number(process.hrtime.bigint() - result.firstByteAtNs!) / 1e6).toBeLessThan(750);
    expect(result).toMatchObject({ status: 0, signal: null, error: { code: "ENOBUFS", status: 0, signal: null } });
    const pid = Number(/DESCENDANT=(\d+)/.exec(result.stdout)?.[1]);
    expect(pid).toBeGreaterThan(0);
    await expectProcessGone(pid);
  });

  it("keeps fixture Git output ignored and throws nonzero exits", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m6-git-contract-"));
    dirs.push(root);
    const fakeGit = join(root, "git.mjs");
    writeFileSync(fakeGit, 'import { writeSync } from "node:fs"; writeSync(1, Buffer.alloc(1200000, 111)); writeSync(2, Buffer.alloc(1200000, 101)); process.exit(process.argv[2] === "fail" ? 7 : 0);\n');
    await expect(runIgnored(process.execPath, [fakeGit, "pass"], root)).resolves.toBeUndefined();
    await expect(runIgnored(process.execPath, [fakeGit, "fail"], root)).rejects.toMatchObject({ status: 7, signal: null });
  });

  it("reports all eight selected source identities, exact LOC, and the summed repeated shape through the frequency CLI", async () => {
    const root = makeSourceTree();
    const result = await runLocal(FREQUENCY_CLI, root);

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("Corpus (1 local source tree):");
    expect(result.stdout).toContain("local] " + root + " — 16 product LOC");
    expect(result.stdout).toContain("Product source population: shared SOURCE_FILE JS/TS suffixes, minus NON_PRODUCT.");
    for (const suffix of suffixes) {
      expect(result.stdout).toContain(`src/shape.${suffix}`);
      expect(result.stdout).not.toContain(`src/shape.test.${suffix}`);
      expect(result.stdout).not.toContain(`src/__fixtures__/shape.${suffix}`);
      expect(result.stdout).not.toContain(`src/generated-shape.${suffix}`);
    }
    expect(result.stdout).toContain("| 3 | YES | unique via filter + indexOf self-compare | matches | 8 | 8 |");
  });

  it("reports every suffix's product commits while excluding test and fixture commits from GenAI admission", async () => {
    const root = makeSourceTree();
    const git = async (...args: string[]) => { await runIgnored("git", args, root); };
    await git("init", "-q");
    await git("config", "user.email", "fixture@example.test");
    await git("config", "user.name", "Fixture");
    for (const [index, suffix] of suffixes.entries()) {
      await git("add", join("src", `shape.${suffix}`));
      const message = index === 0
        ? "feat: add ts shape\n\nCo-authored-by: Claude <noreply@anthropic.com>"
        : `feat: add ${suffix} shape`;
      await git("commit", "-q", "-m", message);
    }
    for (const suffix of suffixes) {
      await git("add", join("src", `shape.test.${suffix}`), join("src", "__fixtures__", `shape.${suffix}`));
      await git("commit", "-q", "-m", `test: add excluded ${suffix} sources`);
    }

    const result = await runLocal(ADMISSION_CLI, root);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("Commit-level self-admitted-GenAI census over the local source tree (1 repos).");
    expect(result.stdout).toContain("Product-touching commits: shared SOURCE_FILE JS/TS suffixes, minus NON_PRODUCT");
    expect(result.stdout).toContain("History read at the local tree's current HEAD; results move when that history moves.");
    expect(result.stdout).not.toContain("local fixture");
    expect(result.stdout).not.toContain("local tree's PINNED commit");
    expect(result.stdout).toContain("| local | local | local HEAD | 16 | 8 | 1 | 0 | 1 | 7 | no |");
    expect(result.stdout).toContain("touching product source              : 8");
    expect(result.stdout).toContain("...self-admitted                     : 1");
    expect(result.stdout).toContain("...not self-admitted                 : 7");
  });

  it("exits 3 with its own message when no commit in the history declares GenAI involvement (the heavy:genai-census planted failure, GitLab #2879)", async () => {
    const root = makeSourceTree();
    const git = async (...args: string[]) => { await runIgnored("git", args, root); };
    await git("init", "-q");
    await git("config", "user.email", "fixture@example.test");
    await git("config", "user.name", "Fixture");
    await git("add", join("src", "shape.ts"));
    await git("commit", "-q", "-m", "feat: add ts shape");

    const result = await runLocal(ADMISSION_CLI, root);
    expect(result.status, result.stderr).toBe(3);
    expect(result.stderr).toContain("0 of 1 commits register as self-admitted across all 1 repos");
    expect(result.stderr).toContain("Refusing to exit 0.");
    // The same shape as the job's control history: a commit that touches product source and names no assistant, so
    // the zero is the classifier's answer and not an empty history.
    expect(result.stdout).toContain("touching product source              : 1");
    expect(result.stdout).toContain("...not self-admitted                 : 1");
  });

  // One test per command line: each spawns a real CLI whose cost is module loading, which scales with
  // host load (about 5 s at load 12 against about 1 s idle). Seven of them in one test were bounded by
  // one 30 s budget, so the test measured the host (#1615); each now owns a budget for one child.
  const malformed: Array<{ cli: string; args: string[]; error: string }> = [
    { cli: FREQUENCY_CLI, args: ["--loacl", "missing-tree"], error: "unknown argument" },
    { cli: FREQUENCY_CLI, args: ["--local"], error: "requires exactly one" },
    { cli: FREQUENCY_CLI, args: ["--local", "one", "--local", "two"], error: "requires exactly one" },
    { cli: ADMISSION_CLI, args: ["--loacl", "missing-tree"], error: "unknown argument" },
    { cli: ADMISSION_CLI, args: ["--local"], error: "requires exactly one" },
    { cli: ADMISSION_CLI, args: ["--local", "one", "--local", "two"], error: "only once" },
    { cli: ADMISSION_CLI, args: ["--density", "--density"], error: "only once" },
  ];
  it.each(malformed)("rejects malformed command line $args before any corpus clone can begin ($cli)", async ({ cli, args, error }) => {
    const { bin, sentinel } = gitSentinel();
    const result = await run(cli, args, { PATH: `${bin}:${process.env.PATH}`, HARVEY_M6_GIT_SENTINEL: sentinel });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(error);
    expect(existsSync(sentinel), `${cli} ${args.join(" ")}`).toBe(false);
  });
});
