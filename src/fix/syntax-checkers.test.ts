import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compilerCheck } from "./syntax-checkers.js";

const root = mkdtempSync(join(tmpdir(), "harvey-syntax-checkers-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const originalPath = process.env.PATH;
afterEach(() => {
  process.env.PATH = originalPath;
});

/** A directory holding a stub `tool` that fails (exit 2, message on stderr) for any file containing INVALID. */
function stubToolDir(name: string, tool: string): string {
  const bin = join(root, `${name}-bin`);
  mkdirSync(bin, { recursive: true });
  const script = join(bin, tool);
  writeFileSync(script, `#!/bin/sh\nfor last; do :; done\nbad=0\nwhile IFS= read -r l; do case "$l" in *INVALID*) bad=1;; esac; done < "$last"\nif [ "$bad" = 1 ]; then echo "$last:3:1: stub syntax error" >&2; echo "second line" >&2; exit 2; fi\nexit 0\n`);
  chmodSync(script, 0o755);
  return bin;
}

const file = (name: string, text: string): string => {
  const path = join(root, name);
  writeFileSync(path, text);
  return path;
};

const emptyBin = join(root, "empty-bin");
mkdirSync(emptyBin);

const CASES = [
  { language: "Go", tool: "gofmt", name: "lib.go", valid: "package lib\n", invalid: "INVALID\n" },
  { language: "Rust", tool: "rustfmt", name: "lib.rs", valid: "pub fn f() {}\n", invalid: "INVALID\n" },
  { language: "Python", tool: "python3", name: "lib.py", valid: "def f():\n    pass\n", invalid: "INVALID\n" },
];

describe.each(CASES)("GitLab #1621 $language syntax checker", ({ language, tool, name, valid, invalid }) => {
  it("accepts a valid file when the checker is present", () => {
    process.env.PATH = stubToolDir(tool, tool);
    expect(compilerCheck(name, file(`valid-${name}`, valid))).toEqual({ status: "ok" });
  });

  it("rejects an invalid file when the checker is present, naming the first error line with the path redacted", () => {
    process.env.PATH = stubToolDir(tool, tool);
    const abs = file(`invalid-${name}`, invalid);
    const result = compilerCheck(name, abs);
    expect(result).toEqual({ status: "invalid", detail: `${tool}: ${name}:3:1: stub syntax error` });
    expect(JSON.stringify(result)).not.toContain(root);
  });

  it.each([["a valid", valid], ["an invalid", invalid]])("reports %s file as unavailable, never ok, when the checker is not installed", (_label, text) => {
    process.env.PATH = emptyBin;
    expect(compilerCheck(name, file(`absent-${name}`, text))).toEqual({
      status: "unavailable",
      detail: `${language} checker (${tool}) not installed on the audit host; a file that compiles cannot be confirmed`,
    });
  });
});

it("passes each checker only its fixed flags and the file path, never file contents, and gives it a PATH-only environment", () => {
  const log = join(root, "argv.log");
  const bin = join(root, "argv-bin");
  mkdirSync(bin, { recursive: true });
  for (const tool of ["gofmt", "rustfmt", "python3"]) {
    writeFileSync(join(bin, tool), `#!/bin/sh\nprintf '%s\\n' "$0" "$@" >> "${log}"\nprintf 'ENV:%s\\n' "$HARVEY_SECRET_PROBE" >> "${log}"\nexit 0\n`);
    chmodSync(join(bin, tool), 0o755);
  }
  process.env.PATH = bin;
  process.env.HARVEY_SECRET_PROBE = "sk-live-must-not-reach-the-checker";
  try {
    for (const name of ["a.go", "a.rs", "a.py"]) compilerCheck(name, file(`argv-${name}`, "const SECRET = 'sk-live-in-the-file';\n"));
  } finally {
    delete process.env.HARVEY_SECRET_PROBE;
  }
  const lines = readFileSync(log, "utf8");
  expect(lines).not.toContain("sk-live");
  expect(lines.match(/^ENV:$/gm)).toHaveLength(3);
  expect(lines).toContain(`${join(root, "argv-a.go")}\n`);
  expect(lines).toMatch(/gofmt\n-e\n-l\n/);
  expect(lines).toMatch(/rustfmt\n--edition\n2021\n--emit\nstdout\n/);
  expect(lines).toMatch(/python3\n-I\n-B\n-c\n/);
});

it("has no checker for an extension it does not know", () => {
  expect(compilerCheck("a.txt", file("a.txt", "x"))).toBeUndefined();
});

const hasPython = spawnSync("python3", ["--version"], { env: { PATH: originalPath ?? "" } }).status === 0;
describe.skipIf(!hasPython)("the real python3 on this host", () => {
  it.each([
    ["a missing colon", "def f()\n    pass\n"],
    ["a bad indent", "def f():\npass\n"],
  ])("rejects %s although every delimiter balances", (_label, text) => {
    const result = compilerCheck("lib.py", file("real-invalid.py", text));
    expect(result).toMatchObject({ status: "invalid" });
    expect((result as { detail: string }).detail).toMatch(/^python3: line [12]: /);
  });

  it("accepts valid Python", () => {
    expect(compilerCheck("lib.py", file("real-valid.py", "def f():\n    return 1\n"))).toEqual({ status: "ok" });
  });
});
