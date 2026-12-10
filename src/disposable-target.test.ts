import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, link, lstat, mkdir, mkdtemp, readFile, readlink, realpath, rename, rm, symlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { join } from "node:path";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, retainDisposableTarget, type DisposableTarget, verifyRunRoot } from "./disposable-target.js";
import { DIRECTORY_ENTRY_LIMIT, readNamesBounded } from "./fs-walk.js";
import { runGuardCommand } from "./guard-mutation-process.js";
import { raceOnListing } from "./directory-race-test-support.js";

const exec = promisify(execFile);
// Keeps dangling links visible, unlike readNamesSafe: an "empty" scratch must really be empty.
const names = (dir: string): string[] => readNamesBounded(dir, DIRECTORY_ENTRY_LIMIT, () => new Error(`test directory wider than ${DIRECTORY_ENTRY_LIMIT}: ${dir}`));
const owned: string[] = [];

afterEach(async () => {
  for (const root of owned.splice(0)) await rm(root, { recursive: true, force: true });
});

async function fixture(): Promise<{ root: string; source: string; scratch: string }> {
  const root = await realpath(await mkdtemp(join(tmpdir(), "harvey-disposable-test-")));
  owned.push(root);
  const source = join(root, "source");
  const scratch = join(root, "scratch");
  await mkdir(source);
  await mkdir(scratch);
  await writeFile(join(source, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0" }));
  await writeFile(join(source, "source.txt"), "original contents\n");
  return { root, source, scratch };
}

async function ready(source: string, scratch: string): Promise<DisposableTarget> {
  const result = await createDisposableTarget(source, { tempParent: scratch });
  expect(result.status).toBe("ready");
  if (result.status !== "ready") throw new Error(JSON.stringify(result));
  return result.target;
}

async function git(source: string, args: string[]): Promise<void> {
  await exec("git", ["-C", source, ...args], { timeout: 10_000 });
}

/** Unsafe inverses run in a terminable child, never in the Vitest process. */
async function guardedMutation(root: string, name: string, body: string): Promise<Record<string, unknown>> {
  const script = join(root, `${name}.mjs`);
  await writeFile(script, `import fs from 'node:fs';
import fsp from 'node:fs/promises';
import cp from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {promisify} from 'node:util';
const native = {open: fsp.open, lstat: fsp.lstat, realpath: fsp.realpath, readdir: fsp.readdir, rename: fsp.rename, execFile: cp.execFile};
const load = async () => { syncBuiltinESMExports(); return import(${JSON.stringify(new URL("./disposable-target.ts", import.meta.url).href)}); };
process.stderr.write('SENTINEL_PROBE_READY ' + process.pid + '\\n');
${body}
`);
  let ticks = 0;
  const heartbeat = setInterval(() => { ticks++; }, 20);
  try {
    const result = await runGuardCommand({
      command: [process.execPath, "--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href, script],
      cwd: process.cwd(), bundleDir: root, outputPrefix: name,
      timeoutMs: 5_000, killGraceMs: 150, maxOutputBytes: 16 * 1024,
      env: { PATH: "/usr/bin:/bin:/usr/local/bin", TSX_DISABLE_CACHE: "1", LC_ALL: "C" },
    });
    const receiptRoot = process.env.HARVEY_DISPOSABLE_TEST_RECEIPTS;
    if (receiptRoot) {
      await mkdir(receiptRoot, { recursive: true });
      const retained = await mkdtemp(join(receiptRoot, `${name}-`));
      await copyFile(join(root, result.stdout.path), join(retained, "stdout.log"));
      await copyFile(join(root, result.stderr.path), join(retained, "stderr.log"));
      await writeFile(join(retained, "guard-result.json"), `${JSON.stringify(result, null, 2)}\n`, { flag: "wx" });
    }
    const pid = Number(/SENTINEL_PROBE_READY (\d+)/.exec(result.stderr.tail)?.[1]);
    expect(result.terminationAcknowledged).toBe(true);
    if (Number.isSafeInteger(pid) && pid > 0) expect(() => process.kill(pid, 0)).toThrow();
    expect(result.state, result.stderr.tail).toBe("exited");
    expect(result.exitCode, result.stderr.tail).toBe(0);
    expect(result.stdout.complete).toBe(true);
    expect(result.stderr.complete).toBe(true);
    expect(pid).toBeGreaterThan(0);
    expect(ticks).toBeGreaterThan(0);
    expect(result.maxParentBlockMs).toBeLessThan(500);
    return JSON.parse(result.stdout.tail) as Record<string, unknown>;
  } finally { clearInterval(heartbeat); }
}

describe("disposable source copy", () => {
  it("retains an authentic root while namespace ownership is unresolved and refuses later unconditional deletion", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    const retained = await retainDisposableTarget(target, { reasonCode: "owned-workload-unconfirmed", reason: "The fixture has no terminal namespace observation.", falsifier: "Prove the owned workload has terminated before separately remediating the retained root." });
    expect(retained).toMatchObject({ status: "failed", removal: { status: "failed", reasonCode: "owned-workload-unconfirmed" }, source: { status: "passed" } });
    expect((await lstat(target.root)).isDirectory()).toBe(true);
    expect(await cleanupDisposableTarget(target)).toEqual(retained);
    expect((await lstat(target.root)).isDirectory()).toBe(true);
    owned.push(target.root);
  });

  it("copies independent files, excludes artifacts and credential config, and verifies source preservation after physical writes", async () => {
    const { source, scratch } = await fixture();
    for (const dir of ["node_modules", "dist", ".next", ".hg", ".yarn/cache"]) {
      await mkdir(join(source, dir), { recursive: true });
      await writeFile(join(source, dir, "canary"), "do not copy");
    }
    for (const file of [".env", ".env.production", ".npmrc", ".yarnrc.yml"]) await writeFile(join(source, file), "CREDENTIAL_CANARY=never-forward");
    const target = await ready(source, scratch);
    expect(target.copy.excluded.map((row) => row.path)).toEqual(expect.arrayContaining(["node_modules", "dist", ".next", ".hg", ".yarn/cache", ".env", ".env.production", ".npmrc", ".yarnrc.yml"]));
    expect(names(target.targetRoot)).not.toContain("node_modules");
    expect((await lstat(join(target.targetRoot, "source.txt"))).ino).not.toBe((await lstat(join(source, "source.txt"))).ino);
    await exec(process.execPath, ["-e", "require('node:fs').writeFileSync('source.txt','changed only in the copy');require('node:fs').writeFileSync('generated.txt','output')"], { cwd: target.targetRoot, timeout: 10_000 });
    expect(await readFile(join(source, "source.txt"), "utf8")).toBe("original contents\n");
    const cleanup = await cleanupDisposableTarget(target);
    expect(cleanup.status).toBe("passed");
    if (!("source" in cleanup)) throw new Error("missing cleanup source receipt");
    expect(cleanup.removal.status).toBe("removed");
    expect(cleanup.source.status).toBe("passed");
    expect(cleanup.durationMs).toBeGreaterThanOrEqual(0);
    await expect(lstat(target.root)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("rewrites relative and absolute internal links so neither can write through to original source", async () => {
    const { source, scratch } = await fixture();
    await mkdir(join(source, "lib"));
    await writeFile(join(source, "lib", "module.txt"), "source");
    await symlink(join(source, "lib"), join(source, "absolute-lib"));
    await symlink("lib/module.txt", join(source, "relative-file"));
    const target = await ready(source, scratch);
    expect(await readlink(join(target.targetRoot, "absolute-lib"))).toBe("lib");
    expect(await realpath(join(target.targetRoot, "relative-file"))).toBe(join(target.targetRoot, "lib", "module.txt"));
    await writeFile(join(target.targetRoot, "absolute-lib", "module.txt"), "disposable");
    expect(await readFile(join(source, "lib", "module.txt"), "utf8")).toBe("source");
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
  });

  it.each(["outside", "excluded"])("refuses a %s source link and cleans its partially created copy", async (kind) => {
    const { root, source, scratch } = await fixture();
    await writeFile(join(root, "outside.txt"), "outside-canary");
    await mkdir(join(source, "node_modules"));
    await writeFile(join(source, "node_modules", "dependency.txt"), "dependency-canary");
    const destination = kind === "outside" ? join(root, "outside.txt") : join(source, "node_modules", "dependency.txt");
    await symlink(destination, join(source, "unsafe-link"));
    const result = await createDisposableTarget(source, { tempParent: scratch });
    expect(result.status).toBe("not-assessed");
    if (result.status !== "not-assessed") throw new Error("unexpected ready result");
    expect(result.cleanup.status).toBe("passed");
    expect(names(scratch)).toEqual([]);
    expect(await readFile(join(root, "outside.txt"), "utf8")).toBe("outside-canary");
    expect(await readlink(join(source, "unsafe-link"))).toBe(destination);
  });

  // GitLab #1439 (operator ruling 2026-12-10, option b): a link that resolves to nothing reaches nothing, so it is left
  // out under a reason that names it, and the rest of the tree is copied. A link aimed outside the source that does not
  // resolve is the same case: it is the resolved target, never the spelling, that the escape refusal judges.
  it.each([["inside", "missing"], ["outside", "../outside-missing"]])("leaves out a broken source link aimed %s the source and names it", async (_where, destination) => {
    const { source, scratch } = await fixture();
    await symlink(destination, join(source, "broken-link"));
    const target = await ready(source, scratch);
    expect(target.copy.excluded.filter((row) => row.reasonCode === "unresolvable-source-link")).toEqual([{
      path: "broken-link", reasonCode: "unresolvable-source-link",
      reason: "The committed source link broken-link was left out of the disposable copy because its target does not exist (ENOENT); no readiness stage could read it.",
      falsifier: "Commit the target of broken-link inside the source tree, or remove the link, then rerun readiness.",
    }]);
    await expect(lstat(join(target.targetRoot, "broken-link"))).rejects.toMatchObject({ code: "ENOENT" });
    expect(await readFile(join(target.targetRoot, "source.txt"), "utf8")).toBe("original contents\n");
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
    expect(await readlink(join(source, "broken-link"))).toBe(destination);
  });

  it("excludes an original dependency symlink instead of reusing its source installation", async () => {
    const { root, source, scratch } = await fixture();
    const external = join(root, "shared-dependencies");
    await mkdir(external);
    await writeFile(join(external, "unchanged"), "existing installation");
    await symlink(external, join(source, "node_modules"));
    const target = await ready(source, scratch);
    expect(target.copy.excluded.map((row) => row.path)).toContain("node_modules");
    await expect(lstat(join(target.targetRoot, "node_modules"))).rejects.toMatchObject({ code: "ENOENT" });
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
    expect(await readFile(join(external, "unchanged"), "utf8")).toBe("existing installation");
  });

  it("refuses to allocate inside the original source, including a symlinked temporary parent", async () => {
    const { root, source } = await fixture();
    await mkdir(join(source, "scratch"));
    await symlink(join(source, "scratch"), join(root, "scratch-alias"));
    for (const tempParent of [source, join(root, "scratch-alias")]) {
      const result = await createDisposableTarget(source, { tempParent });
      expect(result).toMatchObject({ status: "not-assessed", reasonCode: "temp-inside-source", cleanup: { status: "not-required" } });
    }
    expect(names(join(source, "scratch"))).toEqual([]);
  });

  it("fails source bounds before allocation instead of copying an unbounded tree", async () => {
    const { source, scratch } = await fixture();
    for (const limits of [{ maxEntries: 1 }, { maxBytes: 1 }, { maxDepth: 0 }]) {
      expect(await createDisposableTarget(source, { tempParent: scratch, limits })).toMatchObject({ status: "not-assessed", cleanup: { status: "not-required" } });
    }
    expect(names(scratch)).toEqual([]);
  });
});

describe("spawn-time confinement", () => {
  it("checks cwd realpaths and rejects prefix tricks, absolute paths, and borrowed handles", async () => {
    const { root, source, scratch } = await fixture();
    await mkdir(join(source, "packages", "app"), { recursive: true });
    const target = await ready(source, scratch);
    expect(await verifyRunRoot(target, "packages/app")).toMatchObject({ status: "verified", cwd: join(target.targetRoot, "packages", "app") });
    for (const cwd of [source, target.targetRoot, "../source", "packages/../../source", "packages\\app", "C:\\source", "packages//app", "./packages/app", "packages\0/app"]) {
      expect(await verifyRunRoot(target, cwd)).toMatchObject({ status: "not-assessed", reasonCode: "cwd-escape" });
    }
    expect(await verifyRunRoot({ ...target })).toMatchObject({ status: "not-assessed", reasonCode: "inactive-target" });
    await mkdir(join(root, "source-sibling"));
    await symlink(join(root, "source-sibling"), join(target.targetRoot, "packages", "escape"));
    expect(await verifyRunRoot(target, "packages/escape")).toMatchObject({ status: "not-assessed", reasonCode: "run-link-escape" });
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
  });

  it("rejects a source link introduced by a prior stage even when the next cwd itself is safe", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    await symlink(source, join(target.targetRoot, "back-to-original"));
    expect(await verifyRunRoot(target)).toMatchObject({ status: "not-assessed", reasonCode: "run-link-escape" });
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
  });

  it("allows hardlinks wholly inside the run root and refuses a hardlink back to source", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    await link(join(target.targetRoot, "source.txt"), join(target.targetRoot, "internal-hardlink"));
    expect((await verifyRunRoot(target)).status).toBe("verified");
    await link(join(source, "source.txt"), join(target.targetRoot, "external-hardlink"));
    expect(await verifyRunRoot(target)).toMatchObject({ status: "not-assessed", reasonCode: "run-hardlink-escape" });
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
  });

  it("rejects a replaced cwd tree even if its replacement is a symlink to the original", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    await rename(target.targetRoot, join(target.root, "old-target"));
    await symlink(source, target.targetRoot);
    expect(await verifyRunRoot(target)).toMatchObject({ status: "not-assessed", reasonCode: "directory-escape" });
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
    expect(await readFile(join(source, "source.txt"), "utf8")).toBe("original contents\n");
  });
});

describe("source and cleanup receipts", () => {
  it.each(["source.txt", "node_modules/dependency.txt"])("makes a physical change to original %s a failed run after cleanup", async (path) => {
    const { source, scratch } = await fixture();
    await mkdir(join(source, "node_modules"));
    await writeFile(join(source, "node_modules", "dependency.txt"), "original dependency");
    const target = await ready(source, scratch);
    await exec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], 'forbidden-original-mutation')", join(source, path)], { cwd: target.targetRoot, timeout: 10_000 });
    const cleanup = await cleanupDisposableTarget(target);
    expect(cleanup).toMatchObject({ status: "failed", removal: { status: "removed" }, source: { status: "failed", reasonCode: "source-changed" } });
    await expect(lstat(target.root)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("retains Git HEAD and status before/after and catches an index-only mutation", async () => {
    const { source, scratch } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["add", "."]);
    await git(source, ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--no-gpg-sign", "-qm", "fixture"]);
    const target = await ready(source, scratch);
    expect(target.sourceBefore.git).toMatchObject({ status: "present", head: expect.stringMatching(/^[a-f0-9]{40}$/) });
    expect(target.copy.excluded.map((row) => row.path)).toContain(".git");
    await git(source, ["rm", "--cached", "source.txt"]);
    expect(await cleanupDisposableTarget(target)).toMatchObject({ status: "failed", source: { status: "failed", reasonCode: "source-changed" } });
  });

  it("observes an unborn Git repository without inferring a nonexistent HEAD", async () => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    expect((await captureSourceSentinel(source)).git).toMatchObject({ status: "present", head: null });
  });

  it("neutralizes target-owned Git filters without copying their opaque names into process argv", async () => {
    const { root, source: initialSource } = await fixture();
    const driverName = "HARVEY_SYNTHETIC_FILTER_IDENTITY_7d243e";
    const source = join(root, driverName);
    await rename(initialSource, source);
    await git(source, ["init", "-q"]);
    await writeFile(join(source, ".gitattributes"), `source.txt filter=${driverName}\n`);
    await writeFile(join(source, "filter.cjs"), "const f=require('node:fs');f.writeFileSync('filter-ran','unsafe');process.stdout.write(f.readFileSync(0));");
    await git(source, ["config", `filter.${driverName}.clean`, `${process.execPath} filter.cjs`]);
    await git(source, ["config", `filter.${driverName}.required`, "true"]);
    await git(source, ["add", "."]);
    expect(await readFile(join(source, "filter-ran"), "utf8")).toBe("unsafe");
    await rm(join(source, "filter-ran"));
    await writeFile(join(source, "source.txt"), "original contents\n");
    const log = join(root, "git-argv.jsonl");
    const preload = join(root, "observe-exec.cjs");
    await writeFile(preload, `
const childProcess = require('node:child_process');
const fs = require('node:fs');
const original = childProcess.execFile;
childProcess.execFile = function(file, args, options) {
  if (file === 'git') fs.appendFileSync(process.env.HARVEY_ARGV_LOG, JSON.stringify({
    args, filterOverrides: Object.entries(options.env).filter(([key]) => key.startsWith('GIT_CONFIG_'))
  }) + '\\n');
  return original.apply(this, arguments);
};
childProcess.execFile[require('node:util').promisify.custom] = (...args) => new Promise((resolve, reject) => {
  childProcess.execFile(...args, (error, stdout, stderr) => error ? reject(Object.assign(error, { stdout, stderr })) : resolve({ stdout, stderr }));
});
require('node:module').syncBuiltinESMExports();
`);
    const probe = join(root, "sentinel-probe.mjs");
    await writeFile(probe, `import { captureSourceSentinel } from ${JSON.stringify(pathToFileURL(join(process.cwd(), "src/disposable-target.ts")).href)};\nconsole.log(JSON.stringify((await captureSourceSentinel(process.argv[2])).git));\n`);
    const result = await exec(process.execPath, ["--require", preload, "--import", "tsx", probe, source], {
      timeout: 10_000, env: { PATH: process.env.PATH, HOME: root, HARVEY_ARGV_LOG: log },
    });
    expect(JSON.parse(result.stdout)).toMatchObject({ status: "present", head: null });
    const observations = (await readFile(log, "utf8")).trim().split("\n").map((line) => JSON.parse(line) as { args: string[]; filterOverrides: [string, string][] });
    expect(observations.some((observation) => observation.args.includes("config"))).toBe(true);
    expect(observations.filter((observation) => observation.args.includes("status"))).toHaveLength(1);
    expect(observations.flatMap((observation) => observation.args).join("\n")).not.toContain(driverName);
    const status = observations.find((observation) => observation.args.includes("status"));
    expect(status?.filterOverrides).toEqual(expect.arrayContaining([
      ["GIT_CONFIG_KEY_0", `filter.${driverName}.clean`], ["GIT_CONFIG_VALUE_0", ""],
      ["GIT_CONFIG_KEY_1", `filter.${driverName}.required`], ["GIT_CONFIG_VALUE_1", "false"],
      ["GIT_CONFIG_COUNT", "2"],
    ]));
    await expect(lstat(join(source, "filter-ran"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each([["child_process", true], ["stream", true], ["child_process", false], ["stream", false]] as const)("refuses source observation before copy allocation with startup %s diagnostics and Git=%s", async (diagnostics, hasGit) => {
    const { root, source, scratch } = await fixture();
    const canary = "HARVEY_SYNTHETIC_PRIVATE_FILTER_c88a4d";
    if (hasGit) {
      await git(source, ["init", "-q"]);
      await git(source, ["config", `filter.${canary}.clean`, "cat"]);
    }
    const probe = join(root, "diagnostic-probe.mjs");
    await writeFile(probe, `import { createDisposableTarget } from ${JSON.stringify(pathToFileURL(join(process.cwd(), "src/disposable-target.ts")).href)};\ndelete process.env.NODE_DEBUG;\nconsole.log(JSON.stringify(await createDisposableTarget(process.argv[2], { tempParent: process.argv[3] })));\n`);
    const result = await exec(process.execPath, ["--import", "tsx", probe, source, scratch], {
      timeout: 10_000, env: { PATH: process.env.PATH, HOME: root, NODE_DEBUG: diagnostics },
    });
    expect(JSON.parse(result.stdout)).toMatchObject({ status: "not-assessed", reasonCode: "parent-raw-diagnostics", cleanup: { status: "not-required" } });
    expect(result.stdout + result.stderr).not.toContain(canary);
    expect(names(scratch)).toEqual([]);
  });

  it("returns a failed cleanup receipt for an unrecognized handle without removing the authentic run", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    expect(await cleanupDisposableTarget({ ...target })).toMatchObject({ status: "failed", reasonCode: "unrecognized-target" });
    expect((await lstat(target.targetRoot)).isDirectory()).toBe(true);
    expect((await cleanupDisposableTarget(target)).status).toBe("passed");
  });

  it("performs cleanup once after a real child failure and refuses future stage admission", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    await expect(exec(process.execPath, ["-e", "process.exit(7)"], { cwd: target.targetRoot, timeout: 10_000 })).rejects.toMatchObject({ code: 7 });
    const first = cleanupDisposableTarget(target);
    const second = cleanupDisposableTarget(target);
    expect(first).toBe(second);
    expect((await first).status).toBe("passed");
    expect(await cleanupDisposableTarget(target)).toBe(await first);
    expect(await verifyRunRoot(target)).toMatchObject({ status: "not-assessed", reasonCode: "inactive-target" });
  });

  it("records physical cleanup failure instead of following a replaced root into source", async () => {
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    const moved = `${target.root}-moved`;
    await rename(target.root, moved);
    await symlink(source, target.root);
    const cleanup = await cleanupDisposableTarget(target);
    expect(cleanup).toMatchObject({ status: "failed", removal: { status: "failed", reasonCode: "directory-escape" }, source: { status: "passed" } });
    expect(await readlink(target.root)).toBe(source);
    expect(await readFile(join(source, "source.txt"), "utf8")).toBe("original contents\n");
    expect(names(moved)).toContain("target");
  });

  it("records removal failure under actual filesystem permissions", async () => {
    if (process.getuid?.() === 0) return;
    const { source, scratch } = await fixture();
    const target = await ready(source, scratch);
    const blocked = join(target.targetRoot, "cannot-remove");
    await mkdir(blocked);
    await writeFile(join(blocked, "child"), "physical cleanup canary");
    await chmod(blocked, 0o500);
    try {
      expect(await cleanupDisposableTarget(target)).toMatchObject({ status: "failed", removal: { status: "failed" }, source: { status: "passed" } });
      const quarantines = names(scratch).filter((name) => name.startsWith("harvey-readiness-quarantine-"));
      expect(quarantines).toHaveLength(1);
      const retained = join(scratch, quarantines[0]!, "retained", "target", "cannot-remove");
      expect(await readFile(join(retained, "child"), "utf8")).toBe("physical cleanup canary");
      await chmod(retained, 0o700);
    } finally {
      for (const entry of names(scratch)) {
        const retained = join(scratch, entry, "retained", "target", "cannot-remove");
        await chmod(retained, 0o700).catch(() => undefined);
      }
      await chmod(blocked, 0o700).catch(() => undefined);
    }
  });
});

describe("held source and disposable boundaries", () => {
  it.each(["sentinel", "copy"] as const)("refuses an actual FIFO replacement at the %s input open inside a guarded process", async (phase) => {
    const { root, source, scratch } = await fixture();
    const file = join(source, "source.txt");
    const observation = await guardedMutation(root, `fifo-${phase}`, `
let reads = 0, attacked = false, flags = null, admitted = false, reason = null;
fsp.open = async function(path, mode, ...rest) {
  if (path === ${JSON.stringify(file)} && typeof mode === 'number' && !(mode & fs.constants.O_WRONLY)) {
    reads++;
    if (reads === ${phase === "sentinel" ? 1 : 2}) {
      attacked = true; flags = mode;
      fs.unlinkSync(path); cp.execFileSync('mkfifo', [path], {timeout: 1000});
      process.stderr.write('SOURCE_FIFO_READY\\n');
    }
  }
  return native.open.call(this, path, mode, ...rest);
};
const subject = await load();
try {
  ${phase === "sentinel"
    ? `await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true;`
    : `const result = await subject.createDisposableTarget(${JSON.stringify(source)}, {tempParent: ${JSON.stringify(scratch)}}); admitted = result.status === 'ready'; reason = result.reasonCode;`}
} catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason, flags, nofollow: fs.constants.O_NOFOLLOW, nonblock: fs.constants.O_NONBLOCK}));
`);
    expect(observation).toMatchObject({ attacked: true, admitted: false, reason: "source-changed" });
    expect(Number(observation.flags) & Number(observation.nofollow)).toBe(observation.nofollow);
    expect(Number(observation.flags) & Number(observation.nonblock)).toBe(observation.nonblock);
    expect((await lstat(file)).isFIFO()).toBe(true);
  });

  it("prevents a new Git filter inserted immediately before actual status from executing", async () => {
    const { root, source } = await fixture();
    const driver = "HARVEY_SYNTHETIC_LATE_FILTER_381e";
    await git(source, ["init", "-q"]);
    await writeFile(join(source, ".gitattributes"), `source.txt filter=${driver}\n`);
    await git(source, ["add", "."]);
    await writeFile(join(source, "source.txt"), "modified contents\n");
    const filter = join(root, "filter.cjs");
    const marker = join(root, "filter-ran");
    await writeFile(filter, `const fs=require('node:fs');fs.writeFileSync(${JSON.stringify(marker)},'unsafe');process.stdout.write(fs.readFileSync(0));`);
    const config = join(source, ".git", "config");
    const appended = `\n[filter "${driver}"]\nclean = ${process.execPath} ${filter}\nrequired = true\n`;
    const observation = await guardedMutation(root, "late-filter", `
let attacked = false, admitted = false, reason = null, usedPrivateControl = false, argvLeak = false;
cp.execFile = function(file, args, options) {
  if (file === 'git') {
    argvLeak ||= args.some(arg => arg.includes(${JSON.stringify(driver)}) || arg.includes(${JSON.stringify(source)}));
    if (args.includes('status')) {
      usedPrivateControl = options.env.GIT_DIR !== ${JSON.stringify(join(source, ".git"))} && !!options.env.GIT_DIR;
      attacked = true; fs.appendFileSync(${JSON.stringify(config)}, ${JSON.stringify(appended)});
    }
  }
  return native.execFile.apply(this, arguments);
};
cp.execFile[promisify.custom] = (...args) => new Promise((resolve, reject) => {
  cp.execFile(...args, (error, stdout, stderr) => error ? reject(Object.assign(error, {stdout, stderr})) : resolve({stdout, stderr}));
});
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason, usedPrivateControl, argvLeak, executed: fs.existsSync(${JSON.stringify(marker)})}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "source-changed", usedPrivateControl: true, argvLeak: false, executed: false });
    await expect(lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each(["growth", "truncation"] as const)("bounds actual read bytes after file %s without admitting a sentinel", async (change) => {
    const { root, source } = await fixture();
    const file = join(source, "source.txt");
    const admittedBytes = 128 * 1024;
    await writeFile(file, Buffer.alloc(admittedBytes, 97));
    const observation = await guardedMutation(root, `read-${change}`, `
let attacked = false, admitted = false, reason = null, observedBytes = 0, highestOffset = 0;
fsp.open = async function(path, ...args) {
  const file = await native.open.call(this, path, ...args);
  if (path === ${JSON.stringify(file)}) {
    const read = file.read.bind(file);
    file.read = async function(buffer, offset, length, position) {
      if (!attacked) {
        attacked = true;
        ${change === "growth" ? `fs.appendFileSync(path, Buffer.alloc(512 * 1024, 98));` : "fs.truncateSync(path, 0);"}
      }
      const result = await read(buffer, offset, length, position);
      observedBytes += result.bytesRead; highestOffset = Math.max(highestOffset, position + result.bytesRead);
      return result;
    };
  }
  return file;
};
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason, observedBytes, highestOffset}));
`);
    expect(observation).toMatchObject({ attacked: true, admitted: false, reason: "source-changed" });
    expect(observation.observedBytes).toBe(change === "growth" ? admittedBytes + 1 : 0);
    expect(Number(observation.highestOffset)).toBeLessThanOrEqual(admittedBytes + 1);
  });

  it("rechecks an earlier file after a later source read awaits", async () => {
    const { root, source } = await fixture();
    await writeFile(join(source, "z-last.txt"), "last contents\n");
    const observation = await guardedMutation(root, "earlier-file", `
let attacked = false, admitted = false, reason = null;
fsp.open = async function(path, ...args) {
  if (!attacked && path === ${JSON.stringify(join(source, "z-last.txt"))}) {
    attacked = true; fs.writeFileSync(${JSON.stringify(join(source, "source.txt"))}, 'replaced contents\\n');
  }
  return native.open.call(this, path, ...args);
};
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "source-changed" });
  });

  it.each(["root", "ancestor"] as const)("holds the original source %s identity through the final file-close await", async (changed) => {
    const { root, source: initial } = await fixture();
    const holder = join(root, "holder");
    await mkdir(holder);
    const source = join(holder, "source");
    await rename(initial, source);
    const file = join(source, "source.txt");
    const observation = await guardedMutation(root, `source-${changed}`, `
let attacked = false, admitted = false, reason = null;
fsp.open = async function(path, ...args) {
  const file = await native.open.call(this, path, ...args);
  if (path === ${JSON.stringify(file)}) {
    const close = file.close.bind(file);
    file.close = async function() {
      await close();
      if (!attacked) {
        attacked = true;
        ${changed === "root" ? `fs.renameSync(${JSON.stringify(source)}, ${JSON.stringify(join(holder, "moved"))}); fs.cpSync(${JSON.stringify(join(holder, "moved"))}, ${JSON.stringify(source)}, {recursive: true});`
          : `fs.renameSync(${JSON.stringify(holder)}, ${JSON.stringify(join(root, "moved-holder"))}); fs.mkdirSync(${JSON.stringify(holder)}); fs.renameSync(${JSON.stringify(join(root, "moved-holder", "source"))}, ${JSON.stringify(source)});`}
      }
    };
  }
  return file;
};
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "directory-escape" });
  });

  it("rechecks source contents after the actual Git status child settles", async () => {
    const { root, source } = await fixture();
    await git(source, ["init", "-q"]);
    const observation = await guardedMutation(root, "post-git-source", `
let attacked = false, admitted = false, reason = null;
cp.execFile = function(file, args, options, callback) {
  return native.execFile.call(this, file, args, options, (error, stdout, stderr) => {
    if (file === 'git' && args.includes('status') && !error) {
      attacked = true; fs.writeFileSync(${JSON.stringify(join(source, "source.txt"))}, 'changed after Git\\n');
    }
    callback(error, stdout, stderr);
  });
};
cp.execFile[promisify.custom] = (...args) => new Promise((resolve, reject) => {
  cp.execFile(...args, (error, stdout, stderr) => error ? reject(Object.assign(error, {stdout, stderr})) : resolve({stdout, stderr}));
});
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "source-changed" });
  });

  it.each(["config", "index"] as const)("refuses a real FIFO substituted for held Git %s metadata at open", async (name) => {
    const { root, source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["add", "."]);
    const file = join(source, ".git", name);
    const observation = await guardedMutation(root, `git-fifo-${name}`, `
let attacked = false, admitted = false, reason = null;
fsp.open = async function(path, flags, ...args) {
  if (!attacked && path === ${JSON.stringify(file)} && typeof flags === 'number' && !(flags & fs.constants.O_WRONLY)) {
    attacked = true; fs.unlinkSync(path); cp.execFileSync('mkfifo', [path], {timeout: 1000});
  }
  return native.open.call(this, path, flags, ...args);
};
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "source-changed" });
    expect((await lstat(file)).isFIFO()).toBe(true);
  });

  it("checks destination ancestors after actual output open and before writing source bytes", async () => {
    const { root, source, scratch } = await fixture();
    const foreign = join(root, "foreign");
    await mkdir(foreign);
    await writeFile(join(foreign, "marker"), "foreign contents");
    const observation = await guardedMutation(root, "destination-open", `
let attacked = false;
fsp.open = async function(path, flags, ...args) {
  if (!attacked && String(path).endsWith('/target/source.txt') && typeof flags === 'number' && (flags & fs.constants.O_WRONLY)) {
    attacked = true;
    const parent = String(path).slice(0, -'/source.txt'.length);
    fs.renameSync(parent, parent + '-moved'); fs.symlinkSync(${JSON.stringify(foreign)}, parent);
  }
  return native.open.call(this, path, flags, ...args);
};
const subject = await load();
const result = await subject.createDisposableTarget(${JSON.stringify(source)}, {tempParent: ${JSON.stringify(scratch)}});
const foreignFile = ${JSON.stringify(join(foreign, "source.txt"))};
process.stdout.write(JSON.stringify({attacked, status: result.status, reason: result.reasonCode, foreignBytes: fs.existsSync(foreignFile) ? fs.statSync(foreignFile).size : 0, marker: fs.readFileSync(${JSON.stringify(join(foreign, "marker"))}, 'utf8')}));
`);
    expect(observation).toEqual({ attacked: true, status: "not-assessed", reason: "directory-escape", foreignBytes: 0, marker: "foreign contents" });
    expect(await readFile(join(source, "source.txt"), "utf8")).toBe("original contents\n");
  });

  it.each(["root", "ancestor", "entry"] as const)("rechecks the run %s after the last cwd await", async (changed) => {
    const { root, source, scratch } = await fixture();
    const observation = await guardedMutation(root, `run-${changed}`, `
let target, active = false, attacked = false, cwdReads = 0;
fsp.realpath = async function(path, ...args) {
  const result = await native.realpath.call(this, path, ...args);
  if (active && !attacked && path === target.targetRoot && ++cwdReads === 3) {
    attacked = true;
    ${changed === "root" ? `fs.renameSync(target.targetRoot, target.targetRoot + '-moved'); fs.cpSync(target.targetRoot + '-moved', target.targetRoot, {recursive: true});`
      : changed === "ancestor" ? `fs.renameSync(${JSON.stringify(scratch)}, ${JSON.stringify(`${scratch}-moved`)}); fs.mkdirSync(${JSON.stringify(scratch)}); fs.renameSync(${JSON.stringify(`${scratch}-moved`)} + '/' + target.root.split('/').at(-1), target.root);`
        : `fs.writeFileSync(target.targetRoot + '/source.txt', 'changed disposable contents');`}
  }
  return result;
};
const subject = await load();
const created = await subject.createDisposableTarget(${JSON.stringify(source)}, {tempParent: ${JSON.stringify(scratch)}});
if (created.status !== 'ready') throw new Error(JSON.stringify(created));
target = created.target; active = true;
const result = await subject.verifyRunRoot(target);
process.stdout.write(JSON.stringify({attacked, status: result.status, reason: result.reasonCode}));
`);
    expect(observation).toMatchObject({ attacked: true, status: "not-assessed" });
    expect(["source-changed", "directory-escape"]).toContain(observation.reason);
  });

  it("preserves a foreign root swapped immediately before the actual quarantine move", async () => {
    const { root, source, scratch } = await fixture();
    const foreign = join(root, "foreign-cleanup");
    await mkdir(foreign);
    await writeFile(join(foreign, "marker"), "must survive cleanup");
    const observation = await guardedMutation(root, "cleanup-swap", `
let target, active = false, attacked = false, destination = null;
fsp.rename = async function(from, to) {
  if (active && !attacked && from === target.root) {
    attacked = true; destination = to;
    fs.renameSync(from, from + '-owned'); fs.renameSync(${JSON.stringify(foreign)}, from);
  }
  return native.rename.call(this, from, to);
};
const subject = await load();
const created = await subject.createDisposableTarget(${JSON.stringify(source)}, {tempParent: ${JSON.stringify(scratch)}});
if (created.status !== 'ready') throw new Error(JSON.stringify(created));
target = created.target; active = true;
const result = await subject.cleanupDisposableTarget(target);
process.stdout.write(JSON.stringify({attacked, status: result.status, removal: result.removal, source: result.source.status, marker: fs.readFileSync(destination + '/marker', 'utf8'), ownedSurvives: fs.existsSync(target.root + '-owned/target/source.txt')}));
`);
    expect(observation).toMatchObject({ attacked: true, status: "failed", removal: { status: "failed", reasonCode: "cleanup-root-replaced" }, source: "passed", marker: "must survive cleanup", ownedSurvives: true });
  });

  it.each(["true", "yes", "on", "1", "false", "no", "off", "0", ""])("retains the independently observed porcelain digest for ordinary and linked worktrees with worktreeConfig=%j", async (value) => {
    const { root, source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["config", "core.filemode", "true"]);
    await writeFile(join(source, "mode-only.txt"), "unchanged contents\n", { mode: 0o644 });
    await git(source, ["add", "."]);
    await git(source, ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--no-gpg-sign", "-qm", "fixture"]);
    const linked = join(root, "linked");
    await git(source, ["worktree", "add", "--detach", linked]);
    await git(source, ["config", "extensions.worktreeConfig", "true"]);
    await git(linked, ["config", "--worktree", "core.filemode", "false"]);
    await git(source, ["config", "extensions.worktreeConfig", value]);
    await chmod(join(linked, "mode-only.txt"), 0o755);
    for (const worktree of [source, linked]) {
      await writeFile(join(worktree, "source.txt"), "dirty contents\n");
      await writeFile(join(worktree, "untracked.txt"), "untracked contents\n");
      const expected = await exec("git", ["--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=/dev/null", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], {
        cwd: worktree, timeout: 10_000, env: { PATH: "/usr/bin:/bin:/usr/local/bin", GIT_OPTIONAL_LOCKS: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" },
      });
      expect(expected.stdout.includes("mode-only.txt")).toBe(worktree === linked && /^(?:false|no|off|0|)$/.test(value));
      expect((await captureSourceSentinel(worktree)).git).toMatchObject({ status: "present", statusSha256: createHash("sha256").update(expected.stdout).digest("hex") });
    }
  });

  it("preserves original Git refusal of invalid extensions.worktreeConfig instead of observing status", async () => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["config", "extensions.worktreeConfig", "garbage"]);
    await expect(exec("git", ["--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], {
      cwd: source, timeout: 10_000, env: { PATH: "/usr/bin:/bin:/usr/local/bin", GIT_OPTIONAL_LOCKS: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" },
    })).rejects.toMatchObject({ code: 128, stderr: expect.stringMatching(/bad boolean.*garbage.*extensions\.worktreeconfig/i) });
    await expect(captureSourceSentinel(source)).rejects.toMatchObject({ code: "git-control-unsupported", message: expect.stringContaining("extensions.worktreeconfig") });
  });

  it.each(["core.bare", "core.sparseCheckout", "index.sparse"])("explicitly refuses invalid Git boolean %s", async (key) => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["config", key, "garbage"]);
    await expect(captureSourceSentinel(source)).rejects.toMatchObject({ code: "git-control-unsupported", message: expect.stringContaining(key.toLowerCase()) });
  });

  it.each(["common", "include"])("validates every earlier worktreeConfig occurrence in %s configuration", async (location) => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    const config = join(source, ".git", "config");
    const original = await readFile(config, "utf8");
    const invalid = "\n[extensions]\nworktreeConfig = garbage\n";
    if (location === "include") {
      await writeFile(join(source, ".git", "included-config"), invalid);
      await writeFile(config, original + "\n[include]\npath = included-config\n[extensions]\nworktreeConfig = false\n");
    } else await writeFile(config, original + invalid + "worktreeConfig = false\n");
    const originalStatus = exec("git", ["--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], {
      cwd: source, timeout: 10_000, env: { PATH: "/usr/bin:/bin:/usr/local/bin", GIT_OPTIONAL_LOCKS: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" },
    });
    if (location === "common") await expect(originalStatus).rejects.toMatchObject({ code: 128, stderr: expect.stringMatching(/bad boolean.*garbage.*extensions\.worktreeconfig/i) });
    // Git setup ignores included extension settings. The frozen view conservatively
    // refuses unsupported governing values rather than promoting them to observation.
    else await expect(originalStatus).resolves.toMatchObject({ stdout: expect.stringContaining("?? source.txt\0") });
    await expect(captureSourceSentinel(source)).rejects.toMatchObject({ code: "git-control-unsupported", message: expect.stringContaining("extensions.worktreeconfig") });
  });

  it("does not turn a racy tracked change into a clean status by copying the index", async () => {
    const { source } = await fixture();
    const file = join(source, "source.txt");
    const timestamp = new Date(1_700_000_000_000);
    await utimes(file, timestamp, timestamp);
    await git(source, ["init", "-q"]);
    await git(source, ["config", "core.trustctime", "false"]);
    await git(source, ["add", "."]);
    await utimes(join(source, ".git", "index"), timestamp, timestamp);
    await writeFile(file, "replaced contents\n");
    await utimes(file, timestamp, timestamp);
    const expected = await exec("git", ["--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], { cwd: source, timeout: 10_000 });
    expect(expected.stdout).toContain("AM source.txt\0");
    expect((await captureSourceSentinel(source)).git).toMatchObject({ status: "present", statusSha256: createHash("sha256").update(expected.stdout).digest("hex") });
  });

  it.each(["replacement", "wrong-time"] as const)("refuses a private index %s during the authorized timestamp transition", async (change) => {
    const { root, source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["add", "."]);
    const observation = await guardedMutation(root, `index-time-${change}`, `
let attacked = false, admitted = false, reason = null;
fsp.open = async function(path, flags, ...args) {
  const file = await native.open.call(this, path, flags, ...args);
  if (String(path).includes('/harvey-git-observation-') && String(path).endsWith('/index') && (flags & fs.constants.O_WRONLY)) {
    const utimes = file.utimes.bind(file);
    file.utimes = async function(atime, mtime) {
      await utimes(atime, mtime);
      if (!attacked) {
        attacked = true;
        ${change === "replacement" ? "fs.renameSync(path, path + '-moved'); fs.writeFileSync(path, 'foreign index bytes');"
          : "const wrong = new Date(mtime.getTime() - 1000); await utimes(wrong, wrong);"}
      }
    };
  }
  return file;
};
const subject = await load();
try { await subject.captureSourceSentinel(${JSON.stringify(source)}); admitted = true; }
catch (error) { reason = error.code || error.message; }
process.stdout.write(JSON.stringify({attacked, admitted, reason}));
`);
    expect(observation).toEqual({ attacked: true, admitted: false, reason: "destination-changed" });
  });

  it("preserves actual status with flattened includes, packed refs, and shared-index metadata", async () => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["add", "."]);
    await git(source, ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--no-gpg-sign", "-qm", "fixture"]);
    await git(source, ["pack-refs", "--all"]);
    await git(source, ["update-index", "--split-index"]);
    await writeFile(join(source, ".git", "included.cfg"), "[core]\nfilemode=false\n");
    await git(source, ["config", "include.path", "included.cfg"]);
    await writeFile(join(source, "source.txt"), "changed contents\n");
    const expected = await exec("git", ["--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], { cwd: source, timeout: 10_000 });
    expect(expected.stdout).toContain(" M source.txt\0");
    expect((await captureSourceSentinel(source)).git).toMatchObject({ status: "present", statusSha256: createHash("sha256").update(expected.stdout).digest("hex") });
  });

  it.each([
    ["includeIf.gitdir:/**.path", "missing.cfg"],
    ["core.sparseCheckout", "true"],
    ["extensions.refStorage", "reftable"],
  ])("explicitly refuses unsupported Git control setting %s", async (key, value) => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    await git(source, ["config", key!, value!]);
    await expect(captureSourceSentinel(source)).rejects.toMatchObject({ code: "git-control-unsupported" });
  });
});

// #1441: each production enumeration site needs a test that goes red when ITS bound is removed. Static
// wide directories reach only the sites that run on a first listing; the revalidation and copy sites
// run on a population that was already admitted, so they are reached with a writer that races the
// observer (raceOnListing) and with the entries each listing pulled counted.
describe("per-directory bound at each production boundary (#1441)", () => {
  afterEach(() => vi.restoreAllMocks());
  const BOUND = 20;
  const WIDE = 60;
  const fill = async (dir: string, count: number): Promise<void> => {
    await mkdir(dir, { recursive: true });
    for (let i = 0; i < count; i++) await writeFile(join(dir, `f${i}`), "");
  };
  const bounded = async (source: string, scratch: string): Promise<DisposableTarget> => {
    const result = await createDisposableTarget(source, { tempParent: scratch, limits: { maxDirectoryEntries: BOUND } });
    if (result.status !== "ready") throw new Error(JSON.stringify(result));
    return result.target;
  };

  it("verifyRunRoot refuses a directory wider than the target's bound and admits one that fits (3a)", async () => {
    const { source, scratch } = await fixture();
    const target = await bounded(source, scratch);
    await fill(join(target.targetRoot, "fits"), BOUND);
    expect(await verifyRunRoot(target, "fits")).toMatchObject({ status: "verified" });
    await fill(join(target.targetRoot, "wide"), WIDE);
    expect(await verifyRunRoot(target, "wide")).toMatchObject({ status: "not-assessed", reasonCode: "run-root-limit" });
  });

  it("the Git control directory is read under the configured bound, not the module constant (#1442)", async () => {
    const { source } = await fixture();
    await git(source, ["init", "-q"]);
    await fill(join(source, ".git", "wide-control"), 1);
    for (let i = 0; i < WIDE; i++) await writeFile(join(source, ".git", `junk${i}`), "");
    await expect(captureSourceSentinel(source, { maxDirectoryEntries: BOUND })).rejects.toMatchObject({ code: "source-limit" });
    expect((await captureSourceSentinel(source)).git).toMatchObject({ status: "present" });
  });

  it("held-entry revalidation stops reading one name past the admitted population (3c, assertEntries)", async () => {
    const { source, scratch } = await fixture();
    const target = await bounded(source, scratch);
    const dir = join(target.targetRoot, "grows");
    await fill(dir, BOUND);
    // Listing 1 admits BOUND names; listing 2 is verifyRunRoot's final assertEntries, which a racing writer widens.
    const race = raceOnListing(dir, 2, 5_000);
    expect(await verifyRunRoot(target, "grows")).toMatchObject({ status: "not-assessed", reasonCode: "source-changed" });
    expect(race.injected()).toBe(true);
    // BOUND entries + end-of-stream, then BOUND + 1 entries: the bound lands on the first name past the population.
    // Without it the revalidation pulls all 5,000 raced names before it notices.
    expect(race.listings).toEqual([BOUND + 1, BOUND + 1]);
  });

  it.each([["a nested directory", "nested"], ["the source root", ""]])("the copy refuses a population that grew past the bound after sentinel admission: %s (3d)", async (_name, sub) => {
    const { source, scratch } = await fixture();
    await fill(join(source, "nested"), 3);
    const dir = sub ? join(source, sub) : source;
    // Listings of `dir` before the copy's own: the sentinel's enumeration, its per-entry
    // revalidation, and the whole-operation revalidation. The copy's is the next one.
    const race = raceOnListing(dir, 4, 5_000);
    const result = await createDisposableTarget(source, { tempParent: scratch, limits: { maxDirectoryEntries: BOUND } });
    expect(race.injected()).toBe(true);
    expect(result).toMatchObject({ status: "not-assessed", reasonCode: "copy-limit" });
    expect(race.listings[3]).toBe(BOUND + 1);
  });
});
