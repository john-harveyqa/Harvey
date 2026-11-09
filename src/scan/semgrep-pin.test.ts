import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { pathWithPinnedSemgrep, pinnedSemgrepBinDirs, pinnedSemgrepVersion, semgrepEngineMismatch } from "./semgrep-pin.js";

const INSTALLER = fileURLToPath(new URL("../../ci/gitlab/install-mechanical-binaries.sh", import.meta.url));
const REPO_ROOT = fileURLToPath(new URL("../../", import.meta.url));
const MODULE_URL = new URL("./semgrep-pin.ts", import.meta.url).href;
// Captured before any test points TMPDIR at its own sandbox, so fixtures never land inside it.
const REAL_TMP = tmpdir();
const directories: string[] = [];
const originalPath = process.env.PATH;
const originalTmpdir = process.env.TMPDIR;

afterEach(() => {
  process.env.PATH = originalPath;
  if (originalTmpdir === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = originalTmpdir;
  while (directories.length) rmSync(directories.pop()!, { recursive: true, force: true });
});

function temporary(): string {
  const dir = mkdtempSync(join(REAL_TMP, "harvey-semgrep-pin-"));
  directories.push(dir);
  return dir;
}

const shimDirsIn = (root: string): string[] => readNamesSafe(root).filter((name) => name.startsWith("harvey-semgrep-shim-"));

function fakeSemgrepOnPath(version: string): void {
  const bin = temporary();
  writeFileSync(join(bin, "semgrep"), `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(`${version}\n`)});\n`);
  chmodSync(join(bin, "semgrep"), 0o755);
  process.env.PATH = `${bin}:${originalPath ?? ""}`;
}

// GitLab #1475: the version the scored gates demand must be the version CI installs, read from the
// installer rather than restated.
describe("pinnedSemgrepVersion", () => {
  it("reads the version the CI installer actually pip-installs", () => {
    const installer = readFileSync(INSTALLER, "utf8");
    expect(installer).toContain('pip" install "semgrep==$semgrep_version"');
    expect(installer).toContain(`readonly semgrep_version=${pinnedSemgrepVersion()}\n`);
    expect(pinnedSemgrepVersion()).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("follows the installer when the pin moves", () => {
    const installer = join(temporary(), "install.sh");
    writeFileSync(installer, readFileSync(INSTALLER, "utf8").replace(/^readonly semgrep_version=.*$/m, "readonly semgrep_version=9.8.7"));
    expect(pinnedSemgrepVersion(installer)).toBe("9.8.7");
  });

  it("throws rather than guessing when the installer no longer declares a pin", () => {
    const installer = join(temporary(), "install.sh");
    writeFileSync(installer, readFileSync(INSTALLER, "utf8").replace(/^readonly semgrep_version=.*$/m, ""));
    expect(() => pinnedSemgrepVersion(installer)).toThrow(/no longer declares `readonly semgrep_version=<x.y.z>`/);
  });
});

describe("semgrepEngineMismatch", () => {
  it("admits the pinned engine", () => {
    fakeSemgrepOnPath("1.173.0");
    expect(semgrepEngineMismatch("1.173.0")).toBeUndefined();
  });

  it("names a different engine, the measured 2026-10-21 host/CI split", () => {
    fakeSemgrepOnPath("1.164.0");
    expect(semgrepEngineMismatch("1.173.0")).toBe("the semgrep on PATH is 1.164.0, not the pinned 1.173.0");
  });

  it("reports an engine that cannot answer --version instead of admitting it", () => {
    process.env.PATH = temporary();
    expect(semgrepEngineMismatch("1.173.0")).toMatch(/^`semgrep --version` did not answer: /);
  });
});

// #1525: one resolver finds an installed pin wherever this host or CI put it, accepts a candidate only
// if the engine it yields prints exactly the pin, and shadows nothing but semgrep.
describe("pathWithPinnedSemgrep (#1525)", () => {
  // The shim directory lives under os.tmpdir() and is deliberately never removed by the module (#1677),
  // so every test here points TMPDIR at a sandbox the afterEach removes, or each run would leak one.
  beforeEach(() => {
    process.env.TMPDIR = temporary();
  });
  function venv(root: string, version: string): string {
    const bin = join(root, "bin");
    mkdirSync(bin, { recursive: true });
    for (const [name, body] of [["semgrep", `echo ${version}`], ["pysemgrep", `echo ${version}`], ["python3", "echo venv-python"]]) {
      writeFileSync(join(bin, name!), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    }
    return bin;
  }
  const hostPath = "/usr/bin:/bin";

  it("searches an explicit override, then the CI installer layout, then the per-user cache, in that order", () => {
    const dirs = pinnedSemgrepBinDirs("9.9.9", { HARVEY_SEMGREP_BIN_DIR: "/a/bin", HARVEY_TOOL_BIN: "/ci/.harvey-tools/bin" }, "/home/u");
    expect(dirs).toEqual(["/a/bin", "/ci/.harvey-tools/semgrep-venv/bin", "/home/u/.cache/harvey-tools/semgrep-9.9.9/bin"]);
  });

  it("finds the pin through each location, each tested where it is the only one holding the pin", () => {
    const ciRoot = temporary();
    venv(join(ciRoot, "semgrep-venv"), "9.9.9");
    const cachedHome = temporary();
    venv(join(cachedHome, ".cache", "harvey-tools", "semgrep-9.9.9"), "9.9.9");
    const cases: Array<[NodeJS.ProcessEnv, string]> = [
      [{ HARVEY_SEMGREP_BIN_DIR: venv(join(temporary(), "o"), "9.9.9") }, temporary()],
      [{ HARVEY_TOOL_BIN: join(ciRoot, "bin") }, temporary()],
      [{}, cachedHome],
    ];
    for (const [env, home] of cases) {
      const path = pathWithPinnedSemgrep(hostPath, "9.9.9", env, home)!;
      expect(path.endsWith(`:${hostPath}`)).toBe(true);
      expect(execFileSync("semgrep", ["--version"], { encoding: "utf8", env: { PATH: path } }).trim()).toBe("9.9.9");
    }
  });

  it("shims only semgrep and pysemgrep, so the host's python is not shadowed", () => {
    const home = temporary();
    venv(join(home, ".cache", "harvey-tools", "semgrep-9.9.9"), "9.9.9");
    const hostBin = temporary();
    writeFileSync(join(hostBin, "python3"), "#!/bin/sh\necho host-python\n", { mode: 0o755 });
    const path = pathWithPinnedSemgrep(`${hostBin}:${hostPath}`, "9.9.9", {}, home)!;
    expect(execFileSync("python3", [], { encoding: "utf8", env: { PATH: path } }).trim()).toBe("host-python");
  });

  it("skips a candidate that does not print the pin, and leaves PATH alone when none does", () => {
    const home = temporary();
    venv(join(home, ".cache", "harvey-tools", "semgrep-9.9.9"), "1.0.0");
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", {}, home)).toBe(hostPath);
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", {}, temporary())).toBe(hostPath);
    const right = venv(join(temporary(), "ok"), "9.9.9");
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: right }, home)).not.toBe(hostPath);
  });

  // GitLab #1677 item 1. A shim directory removed on `exit` leaked on every signal and every vitest fork;
  // the directory is now keyed on the venv path and reused, so repeated killed runs add none.
  it("leaves no extra shim directory behind a process killed by SIGTERM, however often it runs", () => {
    const sandbox = temporary();
    const bin = venv(join(temporary(), "v"), "9.9.9");
    const code = `const { pathWithPinnedSemgrep } = await import(${JSON.stringify(MODULE_URL)});
      pathWithPinnedSemgrep("/usr/bin:/bin", "9.9.9", { HARVEY_SEMGREP_BIN_DIR: ${JSON.stringify(bin)} }, ${JSON.stringify(sandbox)});
      process.kill(process.pid, "SIGTERM");
      await new Promise(() => {});`;
    for (let run = 1; run <= 3; run++) {
      const child = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], { cwd: REPO_ROOT, env: { PATH: originalPath, TMPDIR: sandbox }, encoding: "utf8" });
      expect(child.signal, `run ${run}: ${child.stderr}`).toBe("SIGTERM");
      expect(shimDirsIn(sandbox), `after killed run ${run}`).toHaveLength(1);
    }
    expect(readNamesSafe(join(sandbox, shimDirsIn(sandbox)[0]!)).sort()).toEqual(["pysemgrep", "semgrep"]);
  });

  it("reuses one shim directory per venv in a process, and does not create one for a candidate it rejects", () => {
    const sandbox = temporary();
    process.env.TMPDIR = sandbox;
    const home = temporary();
    venv(join(home, ".cache", "harvey-tools", "semgrep-9.9.9"), "1.0.0");
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", {}, home)).toBe(hostPath);
    expect(shimDirsIn(sandbox)).toEqual([]);
    const good = venv(join(temporary(), "good"), "9.9.9");
    const first = pathWithPinnedSemgrep(hostPath, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: good }, home);
    const second = pathWithPinnedSemgrep(`${hostPath}:/opt/other`, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: good }, home);
    expect(first).not.toBe(hostPath);
    expect(second!.split(":")[0]).toBe(first!.split(":")[0]);
    expect(shimDirsIn(sandbox)).toHaveLength(1);
  });

  it("does not trust a shim directory another user could write", () => {
    const sandbox = temporary();
    process.env.TMPDIR = sandbox;
    const good = venv(join(temporary(), "good"), "9.9.9");
    const first = pathWithPinnedSemgrep(hostPath, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: good }, temporary())!;
    chmodSync(first.split(":")[0]!, 0o777);
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: good }, temporary())).toBe(hostPath);
  });

  // GitLab #1677 item 2. Three hung candidates used to cost 3 x 120 s; each is asked once, briefly.
  it("gives up on a candidate whose --version hangs, and asks each candidate only once", () => {
    const hung = join(temporary(), "hung");
    mkdirSync(join(hung, "bin"), { recursive: true });
    const log = join(temporary(), "calls.log");
    writeFileSync(join(hung, "bin", "semgrep"), `#!/bin/sh\necho call >> ${JSON.stringify(log)}\nexec sleep 30\n`, { mode: 0o755 });
    const env = { HARVEY_SEMGREP_BIN_DIR: join(hung, "bin") };
    expect(pathWithPinnedSemgrep(hostPath, "9.9.9", env, temporary(), 300)).toBe(hostPath);
    expect(pathWithPinnedSemgrep(`${hostPath}:/opt/other`, "9.9.9", env, temporary(), 300)).toBe(`${hostPath}:/opt/other`);
    expect(readFileSync(log, "utf8").trim().split("\n")).toHaveLength(1);
  });

  // GitLab #1677 item 4.
  it("resolves a relative override to an absolute path, and honours the CI installer's default location", () => {
    expect(pinnedSemgrepBinDirs("9.9.9", { HARVEY_SEMGREP_BIN_DIR: "rel/bin" }, "/home/u")[0]).toBe(resolve("rel/bin"));
    expect(pinnedSemgrepBinDirs("9.9.9", { CI_PROJECT_DIR: "/builds/p" }, "/home/u")[0]).toBe("/builds/p/.harvey-tools/semgrep-venv/bin");
    expect(pinnedSemgrepBinDirs("9.9.9", { CI_PROJECT_DIR: "/builds/p", HARVEY_TOOL_BIN: "/t/bin" }, "/home/u")[0]).toBe("/t/semgrep-venv/bin");
  });

  it("writes a shim that does not expand a dollar sign or a backtick in the venv path", () => {
    const sandbox = temporary();
    process.env.TMPDIR = sandbox;
    const bin = venv(join(temporary(), "we$ird`dir'"), "9.9.9");
    const path = pathWithPinnedSemgrep(hostPath, "9.9.9", { HARVEY_SEMGREP_BIN_DIR: bin }, temporary())!;
    expect(path).not.toBe(hostPath);
    expect(readFileSync(join(path.split(":")[0]!, "semgrep"), "utf8")).toContain("'");
    expect(execFileSync("semgrep", ["--version"], { encoding: "utf8", env: { PATH: path } }).trim()).toBe("9.9.9");
    expect(existsSync(join(path.split(":")[0]!, "semgrep"))).toBe(true);
  });
});
