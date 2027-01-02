import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { prepareCorpusDependencies } from "./corpus-dependency-preparation.js";
import { observePackageManager } from "./corpus-package-manager.js";
import { runCorpusScanner } from "./corpus-scanner-runner.js";
import type { PackageManager } from "./package-manager.js";

const meta = { client: "Install evidence", subtitle: "#2047", date: "2026-09-12", commit: "control", auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Preparation failure", scope: "quality control", methodology: "Quality scan", outOfScope: "Other modules" };

describe("target-declared npm selection reaches dependency preparation (#2047)", () => {
  const dirs: string[] = [];
  // GitLab #2449: these cases run stand-in managers from folders the client-code sandbox does not open, so they pin the
  // path of a host with no sandbox; the sandboxed install is tested in src/client-install.test.ts.
  beforeEach(() => { vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable"); });
  afterEach(() => {
    vi.unstubAllEnvs();
    dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
  });

  function fixture(manager: PackageManager = "npm", nativeVersion = "8.8.8", selectedVersion = "9.9.9") {
    const root = mkdtempSync(join(tmpdir(), "harvey-declared-manager-")); dirs.push(root);
    const targetDir = join(root, "target");
    const bin = join(root, "bin");
    mkdirSync(targetDir); mkdirSync(bin);
    writeFileSync(join(targetDir, "package.json"), JSON.stringify({ name: "declared-manager", private: true, packageManager: `${manager}@9.9.9` }));
    writeFileSync(join(targetDir, manager === "npm" ? "package-lock.json" : manager === "pnpm" ? "pnpm-lock.yaml" : "yarn.lock"), manager === "npm" ? '{"lockfileVersion":3,"packages":{"":{}}}\n' : manager === "pnpm" ? "lockfileVersion: '9.0'\npackages: {}\n" : "# yarn lockfile v1\n");
    writeFileSync(join(targetDir, "index.ts"), "export const live = true;\n");
    writeFileSync(join(targetDir, "dead.ts"), "export const dead = true;\n");
    for (const [name, version] of [["native", nativeVersion], ["selected", selectedVersion]]) {
      const dir = join(root, name!); mkdirSync(dir);
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: manager, version }));
      writeFileSync(join(dir, "manager.cjs"), String.raw`
const fs = require("node:fs");
fs.appendFileSync("invocations.jsonl", JSON.stringify({version:${JSON.stringify(version)}, argv:process.argv, env:process.env}) + "\n");
if (process.argv.includes("--version")) { console.log(${JSON.stringify(version)}); process.exit(0); }
if (fs.existsSync("install-fail")) { console.log("ERR_INSTALL_3814 at " + process.cwd()); process.exit(42); }
if (fs.existsSync("install-rewrites-manager")) fs.appendFileSync(__filename, "\n");
fs.mkdirSync("node_modules", {recursive:true});
`);
    }
    writeFileSync(join(bin, manager), `#!${process.execPath}\nconst entry = ${JSON.stringify(join(root, "native/manager.cjs"))}; process.argv[1] = entry; require(entry);\n`, { mode: 0o755 });
    writeFileSync(join(bin, "corepack"), String.raw`#!${process.execPath}
const fs = require("node:fs");
fs.writeFileSync("corepack-argv.json", JSON.stringify(process.argv.slice(2)));
if (fs.existsSync("provision-fail")) { console.error("ERR_DECLARED_NPM_SETUP: provisioning refused"); process.exit(43); }
if (fs.existsSync("rewrite-input")) fs.appendFileSync("package.json", "\n");
const entry = ${JSON.stringify(join(root, "selected/manager.cjs"))};
process.argv = [process.execPath, entry, ...process.argv.slice(3)]; require(entry);
`, { mode: 0o755 });
    return {
      root, targetDir, bin, cacheDir: join(root, "cache"), targetRevision: "pin", targetTree: "tree",
      environment: { ...process.env, PATH: `${bin}:${process.env.PATH}`, COREPACK_HOME: join(root, "corepack"), COREPACK_ENABLE_NETWORK: "0", HARVEY_UNKEYED_SELECTOR: "must not reach manager" },
    };
  }

  it("selects the declaration after a host mismatch and binds installs to its observed executable/runtime", async () => {
    const f = fixture();
    const original = readFileSync(join(f.targetDir, "package.json"));
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: true, status: "miss", packageManagerVersion: "9.9.9" });
    const stages = result.installation!.stages;
    expect(stages.map((stage) => [stage.stage, stage.selected?.version])).toEqual([["version-probe", "8.8.8"], ["version-probe", "9.9.9"], ["frozen", "9.9.9"]]);
    expect(stages[1]!.command).toEqual([join(f.bin, "corepack"), "npm@9.9.9", "--version"]);
    expect(stages[2]!.command.slice(0, 2)).toEqual([stages[1]!.selected!.nodeExecutable, stages[1]!.selected!.executable]);
    expect(stages[2]!.selected).toMatchObject({
      executable: realpathSync(join(f.root, "selected/manager.cjs")),
      executableSha256: createHash("sha256").update(readFileSync(join(f.root, "selected/manager.cjs"))).digest("hex"),
      nodeExecutable: realpathSync(process.execPath), nodeVersion: process.version,
    });
    const invocations = readFileSync(join(f.targetDir, "invocations.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line) as { env: NodeJS.ProcessEnv });
    expect(invocations).toHaveLength(3);
    expect(invocations.every(({ env }) => env.HARVEY_UNKEYED_SELECTOR === undefined && env.COREPACK_ENV_FILE === "0" && env.COREPACK_HOME === f.environment.COREPACK_HOME)).toBe(true);
    expect(readFileSync(join(f.targetDir, "package.json"))).toEqual(original);
  });

  // GitLab #2350: the launcher itself cuts whatever environment its caller hands it to the client-child allowlist, so a
  // caller that passes the parent's environment no longer hands the target's install a credential.
  it("hides a credential in the caller's environment from the target's package manager", async () => {
    const f = fixture();
    const result = await observePackageManager("npm", "version-probe", { bin: "npm", args: ["--version"], cwd: f.targetDir, env: { ...f.environment, HARVEY_FAKE_ENGAGEMENT_TOKEN: "harvey-fake-engagement-token-2350" } });
    expect(result.outcome).toBe("completed");
    const { env } = JSON.parse(readFileSync(join(f.targetDir, "invocations.jsonl"), "utf8").trim().split("\n")[0]!) as { env: NodeJS.ProcessEnv };
    expect(env).toMatchObject({ PATH: f.environment.PATH, COREPACK_HOME: f.environment.COREPACK_HOME, HARVEY_MANAGER_TRACE: expect.any(String) });
    expect(env.HARVEY_FAKE_ENGAGEMENT_TOKEN).toBeUndefined();
    expect(env.HARVEY_UNKEYED_SELECTOR).toBeUndefined();
  });

  it("keeps an exact native npm available without requiring Corepack", async () => {
    const f = fixture("npm", "9.9.9");
    rmSync(join(f.bin, "corepack"));
    const result = await prepareCorpusDependencies({ ...f, environment: { ...f.environment, PATH: f.bin } });
    expect(result).toMatchObject({ complete: true, packageManagerVersion: "9.9.9" });
    expect(result.installation?.stages.map((stage) => stage.stage)).toEqual(["version-probe", "frozen"]);
  });

  it("refuses an unsatisfied declaration when Corepack is unavailable", async () => {
    const f = fixture();
    rmSync(join(f.bin, "corepack"));
    const result = await prepareCorpusDependencies({ ...f, environment: { ...f.environment, PATH: f.bin } });
    expect(result).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining("corepack executable was not found") });
    expect(result.installation?.stages).toHaveLength(2);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
  });

  it("rejects a provisioned manager that still disagrees with the declaration", async () => {
    const f = fixture("npm", "8.8.8", "10.10.10");
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining("declares npm@9.9.9 but the executable is 10.10.10") });
    expect(result.installation?.stages).toHaveLength(2);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
  });

  it("rejects setup that rewrites the original target input bytes", async () => {
    const f = fixture();
    writeFileSync(join(f.targetDir, "rewrite-input"), "yes");
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining("changed target-owned install inputs") });
    expect(result.installation?.stages).toHaveLength(2);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
  });

  it.each(["pnpm", "yarn"] as const)("keeps %s mismatch rejection without changing its selector policy", async (manager) => {
    const f = fixture(manager);
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining(`declares ${manager}@9.9.9 but the executable is 8.8.8`) });
    expect(result.installation?.stages).toHaveLength(1);
    expect(existsSync(join(f.targetDir, "corepack-argv.json"))).toBe(false);
  });

  it("delivers the failed declared-version setup through the quality consumer and client HTML", async () => {
    const f = fixture();
    writeFileSync(join(f.targetDir, "provision-fail"), "yes");
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: false, status: "incomplete" });
    expect(result.installation?.stages.at(-1)).toMatchObject({ stage: "version-probe", outcome: "failed", exitCode: 43, reason: expect.stringContaining("ERR_DECLARED_NPM_SETUP") });
    const scan = await runCorpusScanner({ repoRoot: process.cwd(), targetDir: f.targetDir, targetConfig: "declared npm failure", script: "quality-scan", scanner: "quality-scan", scriptArgs: [f.targetDir], dependencyPreparation: result });
    expect(scan.findings).toContainEqual(expect.objectContaining({ id: "M5-98", evidence: expect.stringContaining("ERR_DECLARED_NPM_SETUP") }));
    const html = buildHtml({ meta, findings: scan.findings });
    expect(html).toContain("ERR_DECLARED_NPM_SETUP");
    expect(html).toContain("npm@8.8.8 (executable [machine path withheld]");
    expect(html).toContain("npm (selected identity unobserved, command [machine path withheld]");
    expect(html).not.toContain(f.root);
    expect(html).not.toContain(realpathSync(f.root));
  });

  // GitLab #3814: the report withholds machine paths, so a row has to name the manager apart from them.
  it.each([
    { control: "install-fail", row: "failed, exit 42: npm@9.9.9 (executable [machine path withheld]" },
    { control: "install-rewrites-manager", row: "identity changed after version-probe (npm@9.9.9, executable [machine path withheld]" },
  ])("names the manager and version in client HTML when $control rejects the install", async ({ control, row }) => {
    const f = fixture();
    writeFileSync(join(f.targetDir, control), "yes");
    const result = await prepareCorpusDependencies(f);
    expect(result).toMatchObject({ complete: false, status: "incomplete" });
    const scan = await runCorpusScanner({ repoRoot: process.cwd(), targetDir: f.targetDir, targetConfig: "failed install", script: "quality-scan", scanner: "quality-scan", scriptArgs: [f.targetDir], dependencyPreparation: result });
    const html = buildHtml({ meta, findings: scan.findings });
    expect(html).toContain(row);
    expect(html).not.toContain(f.root);
    expect(html).not.toContain(realpathSync(f.root));
  });

  it("yields timers while a real manager child is delayed and retains missing, nonzero, and timeout failures", async () => {
    const f = fixture("npm", "9.9.9");
    const managerEntry = join(f.root, "native/manager.cjs");
    writeFileSync(managerEntry, String.raw`
if (process.argv.includes("--version")) setTimeout(() => console.log("9.9.9"), 120);
else {
  process.stdout.write("ERR_STDOUT_CONTROL");
  process.stderr.write("ERR_STDERR_CONTROL");
  process.exit(37);
}
`);
    let heartbeats = 0;
    const heartbeat = setInterval(() => { heartbeats += 1; }, 5);
    const delayed = await observePackageManager("npm", "version-probe", { bin: "npm", args: ["--version"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin } });
    clearInterval(heartbeat);
    expect(delayed).toMatchObject({ outcome: "completed", exitCode: 0, selected: { version: "9.9.9" } });
    expect(heartbeats).toBeGreaterThan(2);

    const nonzero = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin } }, delayed.selected);
    expect(nonzero).toMatchObject({ outcome: "failed", exitCode: 37, reason: expect.stringContaining("ERR_STDOUT_CONTROL") });
    expect(nonzero.reason).toContain("ERR_STDERR_CONTROL");

    const missing = await observePackageManager("npm", "version-probe", { bin: "missing-package-manager", args: ["--version"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin } });
    expect(missing).toMatchObject({ outcome: "failed", exitCode: null, reason: expect.stringContaining("executable was not found") });

    writeFileSync(managerEntry, String.raw`setTimeout(() => console.log("9.9.9"), 10_000);`);
    const timedOut = await observePackageManager("npm", "version-probe", { bin: "npm", args: ["--version"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin }, timeoutMs: 25 });
    expect(timedOut).toMatchObject({ outcome: "failed", exitCode: null, signal: "SIGTERM" });
  });

  it.each([8, 9])("applies the combined 16 MiB manager budget to %i MiB on each real stream", async (streamMiB) => {
    const f = fixture("npm", "9.9.9");
    const handled = join(f.targetDir, "overflow-signal-handled");
    writeFileSync(join(f.root, "native/manager.cjs"), `
process.stdout.on('error', () => {});
process.stderr.on('error', () => {});
process.on('SIGTERM', () => {
  require('node:fs').writeFileSync(${JSON.stringify(handled)}, 'handled');
  process.exit(0);
});
const bytes = ${streamMiB} * 1024 * 1024;
process.stdout.write(Buffer.alloc(bytes, 'α'), () => {
  process.stderr.write(Buffer.alloc(bytes, 'β'), () => setTimeout(() => process.exit(0), 150));
});
`);
    const result = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin } });
    if (streamMiB === 8) {
      expect(result).toMatchObject({ outcome: "completed", exitCode: 0, selected: { version: "9.9.9" } });
      expect(existsSync(handled)).toBe(false);
    } else {
      expect(result).toMatchObject({ outcome: "failed", exitCode: 0 });
      expect(result.signal).toBeUndefined();
      expect(result.reason).toContain("ENOBUFS");
      expect(result.reason!.length).toBeLessThan(6200);
      expect(existsSync(handled)).toBe(true);
    }
  });

  it("keeps a manager deadline failed after a ready SIGTERM handler exits zero", async () => {
    const f = fixture("npm", "9.9.9");
    const ready = join(f.targetDir, "deadline-ready");
    const handled = join(f.targetDir, "deadline-handled");
    writeFileSync(join(f.root, "native/manager.cjs"), `
const fs = require('node:fs');
process.on('SIGTERM', () => {
  fs.writeFileSync(${JSON.stringify(handled)}, 'handled');
  process.stdout.write('final-out-α');
  process.stderr.write('final-err-β');
  process.exit(0);
});
fs.writeFileSync(${JSON.stringify(ready)}, 'ready');
setTimeout(() => process.exit(23), 2500);
`);
    const result = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin }, timeoutMs: 1000 });
    expect(existsSync(ready)).toBe(true);
    expect(existsSync(handled)).toBe(true);
    expect(result).toMatchObject({ outcome: "failed", exitCode: 0 });
    expect(result.signal).toBeUndefined();
    expect(result.reason).toContain("ETIMEDOUT");
    expect(result.reason).toContain("final-out-α");
    expect(result.reason).toContain("final-err-β");
  });

  // #1366: a child whose SIGTERM handler returns without exiting. Before bounded escalation the
  // owner settled only from execFile's close callback, so this call stayed pending until something
  // outside the owner killed the pid. Timing is anchored on the child's own readiness marker: the
  // handler is installed synchronously before `ready` is written, and the test asserts `handled`
  // (the handler ran) so a child killed by SIGTERM before it was ready does not pass vacuously.
  it("escalates a ready SIGTERM-resistant manager child to SIGKILL and reaps it before releasing scratch", async () => {
    const f = fixture("npm", "9.9.9");
    const ready = join(f.targetDir, "resist-ready");
    const handled = join(f.targetDir, "resist-handled");
    const pidFile = join(f.targetDir, "resist-pid");
    writeFileSync(join(f.root, "native/manager.cjs"), `
const fs = require('node:fs');
process.on('SIGTERM', () => { fs.writeFileSync(${JSON.stringify(handled)}, 'handled'); });
fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
fs.writeFileSync(${JSON.stringify(ready)}, 'ready');
setInterval(() => process.stdout.write('still-running\\n'), 50);
`);
    let pid: number | undefined;
    try {
      const result = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin }, timeoutMs: 1000, terminationGraceMs: 300 });
      pid = Number(readFileSync(pidFile, "utf8"));
      expect(existsSync(ready)).toBe(true);
      expect(existsSync(handled)).toBe(true);
      expect(result).toMatchObject({ outcome: "failed", exitCode: null, signal: "SIGKILL" });
      expect(result.reason).toContain("ETIMEDOUT");
      expect(result.reason).toContain("ignored SIGTERM for 300ms and was closed with SIGKILL (exit observed, pid reaped)");
      expect(result.reason).toContain("still-running");
      // The owned pid is gone by the time the owner has released its temporary state.
      expect(() => process.kill(pid!, 0)).toThrow(/ESRCH/);
    } finally {
      // External cleanup for the failing direction (no escalation leaves the child alive).
      const leaked = pid ?? (existsSync(pidFile) ? Number(readFileSync(pidFile, "utf8")) : undefined);
      if (leaked !== undefined && leaked > 1) { try { process.kill(leaked, "SIGKILL"); } catch { /* already reaped */ } }
    }
  });

  // #1366: the child exits zero but a descendant it started keeps the inherited stdout/stderr open.
  // execFile's `close` waits while those descriptors live, so without the exit->abandon
  // grace this call waited on a process the owner never spawned. The descendant is NOT killed —
  // the ownership boundary is the direct child — and the disclosure says the output may be a prefix.
  it("settles after a manager child exits while a descendant holds its inherited stdio, and discloses it", async () => {
    const f = fixture("npm", "9.9.9");
    const grandchildPid = join(f.targetDir, "descendant-pid");
    writeFileSync(join(f.root, "native/manager.cjs"), `
const fs = require('node:fs');
const { spawn } = require('node:child_process');
const descendant = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'inherit', detached: true });
descendant.unref();
fs.writeFileSync(${JSON.stringify(grandchildPid)}, String(descendant.pid));
process.stdout.write('manager-done');
process.exit(0);
`);
    try {
      const result = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install"], cwd: f.targetDir, env: { ...f.environment, PATH: f.bin }, terminationGraceMs: 300 });
      expect(result).toMatchObject({ outcome: "completed", exitCode: 0 });
      expect(result.signal).toBeUndefined();
      expect(result.reason).toContain("stdio stayed open 300ms after exit (inherited by a descendant this owner does not track) and was abandoned — captured output may be incomplete");
      expect(result.reason).not.toContain("SIGKILL");
      // The descendant is outside the ownership boundary and is still alive — the claim is
      // settlement plus disclosure, not containment.
      expect(() => process.kill(Number(readFileSync(grandchildPid, "utf8")), 0)).not.toThrow();
    } finally {
      if (existsSync(grandchildPid)) { try { const pid = Number(readFileSync(grandchildPid, "utf8")); if (pid > 1) process.kill(pid, "SIGKILL"); } catch { /* already gone */ } }
    }
  });

  it("closes manager stdin so a real child waiting for EOF can finish", async () => {
    const f = fixture("npm", "9.9.9");
    const managerEntry = join(f.root, "native/manager.cjs");
    writeFileSync(managerEntry, String.raw`
process.stdin.resume();
process.stdin.on("end", () => console.log("9.9.9"));
`);

    const openInputControl = await new Promise<{ signal: string | null }>((resolveRun) => {
      execFile(join(f.bin, "npm"), ["--version"], {
        cwd: f.targetDir,
        env: { ...f.environment, PATH: f.bin },
        timeout: 50,
      }, (error) => resolveRun({ signal: error?.signal ?? null }));
    });
    expect(openInputControl).toEqual({ signal: "SIGTERM" });

    const observed = await observePackageManager("npm", "version-probe", {
      bin: "npm",
      args: ["--version"],
      cwd: f.targetDir,
      env: { ...f.environment, PATH: f.bin },
      timeoutMs: 400,
    });
    expect(observed).toMatchObject({ outcome: "completed", exitCode: 0, selected: { version: "9.9.9" } });
  });

  it("runs actual Corepack and npm offline, ignores target env expansion, and materializes a local provider", async () => {
    const f = fixture();
    const host = await observePackageManager("npm", "version-probe", { bin: "npm", args: ["--version"], cwd: process.cwd(), env: process.env });
    expect(host.outcome).toBe("completed");
    const npm = host.selected!;
    const npmRoot = dirname(dirname(npm.executable));
    const npmManifest = JSON.parse(readFileSync(join(npmRoot, "package.json"), "utf8")) as { name: string; version: string; bin: Record<string, string> };
    expect(npmManifest).toMatchObject({ name: "npm", version: npm.version });
    // Seed Corepack's local cache from the installed native distribution; this test needs no
    // registry and executes real Corepack/npm code, not the fake selected manager above.
    const nativeHome = join(f.root, "native-home");
    const environment = { ...f.environment, HOME: nativeHome, COREPACK_HOME: undefined, XDG_CACHE_HOME: undefined, LOCALAPPDATA: undefined, COREPACK_ENABLE_PROJECT_SPEC: "1", COREPACK_ENABLE_STRICT: "1" };
    const cachedNpm = join(nativeHome, ".cache/node/corepack/v1/npm", npm.version);
    cpSync(npmRoot, cachedNpm, { recursive: true });
    writeFileSync(join(cachedNpm, ".corepack"), JSON.stringify({ locator: { name: "npm", reference: npm.version }, bin: npmManifest.bin, hash: `sha512.${createHash("sha512").update(readFileSync(npm.executable)).digest("hex")}` }));
    rmSync(join(f.bin, "corepack"));
    const provider = join(f.targetDir, "vendor/local-provider"); mkdirSync(provider, { recursive: true });
    writeFileSync(join(provider, "package.json"), '{"name":"local-provider","version":"1.0.0","main":"index.js"}\n');
    writeFileSync(join(provider, "index.js"), 'require("node:fs").writeFileSync("provider-consumed", "yes"); module.exports = {};\n');
    // GitLab #2349: this fixture's provider witnesses its own execution by writing into the checkout, which the macOS
    // knip sandbox denies; the corpus vouches for its checkouts, so this measures what a host with no sandbox does.
    vi.stubEnv("HARVEY_KNIP_SANDBOX", "unavailable");
    writeFileSync(join(f.targetDir, "package.json"), JSON.stringify({ name: "declared-manager", private: true, packageManager: `npm@${npm.version}`, dependencies: { "local-provider": "file:vendor/local-provider" } }));
    writeFileSync(join(f.targetDir, "package-lock.json"), JSON.stringify({ name: "declared-manager", lockfileVersion: 3, packages: { "": { name: "declared-manager", dependencies: { "local-provider": "file:vendor/local-provider" } }, "node_modules/local-provider": { resolved: "vendor/local-provider", link: true }, "vendor/local-provider": { version: "1.0.0" } } }));
    writeFileSync(join(f.targetDir, "knip.config.ts"), 'import "local-provider"; export default {entry:["index.ts"],project:["*.ts"]};\n');
    writeFileSync(join(f.targetDir, ".corepack.env"), `COREPACK_HOME=${join(f.root, "wrong-target-cache")}\nCOREPACK_ENABLE_NETWORK=0\n`);
    const names = ["package.json", "package-lock.json", "knip.config.ts", ".corepack.env"];
    const originals = names.map((name) => readFileSync(join(f.targetDir, name)));
    const unbounded = await observePackageManager("npm", "version-probe", { bin: "corepack", launcherArgs: [`npm@${npm.version}`], args: ["--version"], cwd: f.targetDir, env: { ...environment, COREPACK_ENV_FILE: undefined } });
    expect(unbounded).toMatchObject({ outcome: "failed", reason: expect.stringContaining("Network access disabled") });
    const cold = await prepareCorpusDependencies({ ...f, environment });
    const warm = await prepareCorpusDependencies({ ...f, environment });
    expect(cold).toMatchObject({ complete: true, status: "miss", packageManagerVersion: npm.version });
    expect(warm).toMatchObject({ complete: true, status: "hit", key: cold.key });
    for (const result of [cold, warm]) {
      expect(result.installation?.stages.map((stage) => stage.selected?.version)).toEqual(["8.8.8", npm.version, npm.version]);
      const probe = result.installation!.stages[1]!.selected!;
      expect(probe).toMatchObject({ executable: realpathSync(join(cachedNpm, "bin/npm-cli.js")), nodeExecutable: npm.nodeExecutable, nodeVersion: npm.nodeVersion, executableSha256: npm.executableSha256 });
      expect(result.installation!.stages[2]!.command.slice(0, 2)).toEqual([probe.nodeExecutable, probe.executable]);
    }
    expect(warm.installation!.stages.at(-1)!.command).toContain("--offline");
    expect(existsSync(join(f.targetDir, "node_modules/local-provider/index.js"))).toBe(true);
    expect(names.map((name) => readFileSync(join(f.targetDir, name)))).toEqual(originals);
    const scan = await runCorpusScanner({ repoRoot: process.cwd(), targetDir: f.targetDir, targetConfig: "native declared npm", script: "quality-scan", scanner: "quality-scan", scriptArgs: [f.targetDir], dependencyPreparation: warm });
    expect(scan.findings.some((finding) => finding.id === "M5-98")).toBe(false);
    expect(scan.findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
    expect(readFileSync(join(f.targetDir, "provider-consumed"), "utf8")).toBe("yes");
    const failed = await prepareCorpusDependencies({ ...f, environment: { ...environment, COREPACK_HOME: join(f.root, "empty-cache") } });
    expect(failed).toMatchObject({ complete: false, status: "incomplete", reason: expect.stringContaining("Network access disabled") });
    expect(failed.installation?.stages).toHaveLength(2);
    expect(existsSync(join(f.targetDir, "node_modules"))).toBe(false);
    expect(names.map((name) => readFileSync(join(f.targetDir, name)))).toEqual(originals);
  });
});
