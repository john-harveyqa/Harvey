import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { pathWithPinnedSemgrep, pinnedSemgrepBinDirs, pinnedSemgrepVersion, semgrepEngineMismatch } from "./semgrep-pin.js";

const INSTALLER = fileURLToPath(new URL("../../ci/gitlab/install-mechanical-binaries.sh", import.meta.url));
const directories: string[] = [];
const originalPath = process.env.PATH;

afterEach(() => {
  process.env.PATH = originalPath;
  while (directories.length) rmSync(directories.pop()!, { recursive: true, force: true });
});

function temporary(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-pin-"));
  directories.push(dir);
  return dir;
}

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
});
