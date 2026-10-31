import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { pinnedSemgrepVersion, semgrepEngineMismatch } from "./semgrep-pin.js";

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
