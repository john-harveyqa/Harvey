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
  expect(lines).toMatch(/gofmt\n-e\n-l\n--\n/);
  expect(lines).toMatch(/rustfmt\n--edition\n2021\n--emit\nstdout\n--config\ndisable_all_formatting=false\n--\n/);
  expect(lines).toMatch(/python3\n-I\n-B\n-c\n[^]*\n--\n/);
});

it("has no checker for an extension it does not know", () => {
  expect(compilerCheck("a.txt", file("a.txt", "x"))).toBeUndefined();
});

it("reports a stack or memory overflow in the Python compiler as unconfirmed, never ok and never invalid", () => {
  const bin = join(root, "overflow-bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "python3"), "#!/bin/sh\necho RecursionError >&2\nexit 3\n");
  chmodSync(join(bin, "python3"), 0o755);
  process.env.PATH = bin;
  expect(compilerCheck("lib.py", file("overflow.py", "x = 1\n"))).toEqual({
    status: "unavailable",
    detail: "Python checker (python3) could not run a check (RecursionError); a file that compiles cannot be confirmed",
  });
});

it("reports a rustup shim with no toolchain as unconfirmed, not as a file that does not compile", () => {
  const bin = join(root, "shim-bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "rustfmt"), "#!/bin/sh\necho \"error: rustup could not choose a version of rustfmt to run\" >&2\nexit 1\n");
  chmodSync(join(bin, "rustfmt"), 0o755);
  process.env.PATH = bin;
  expect(compilerCheck("lib.rs", file("shim.rs", "pub fn f() {}\n"))).toMatchObject({ status: "unavailable" });
});

// A client's rustfmt.toml with `disable_all_formatting = true` makes the real rustfmt exit 0 without
// parsing. This stub reproduces that rule so the pin is exercised on every host; the real-rustfmt
// block below measures the same thing where rustfmt is installed.
describe("a client rustfmt.toml cannot turn the Rust parse check off", () => {
  const stub = `#!/bin/sh
pinned=0
prev=
for a; do
  [ "$prev" = "--config" ] && [ "$a" = "disable_all_formatting=false" ] && pinned=1
  prev=$a
  last=$a
done
dir=\${last%/*}
has() { [ -f "$1" ] || return 1; while IFS= read -r l; do case "$l" in $2) return 0;; esac; done < "$1"; return 1; }
if [ "$pinned" = 0 ] && { has "$dir/rustfmt.toml" '*disable_all_formatting*=*true*' || has "$dir/.rustfmt.toml" '*disable_all_formatting*=*true*'; }; then exit 0; fi
if has "$last" '*fn broken*'; then echo "error: this file contains an unclosed delimiter" >&2; exit 1; fi
exit 0
`;
  it.each(["rustfmt.toml", ".rustfmt.toml"])("still reports an unparsable file next to a client %s as invalid", (configName) => {
    const bin = join(root, "rust-pin-bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "rustfmt"), stub);
    chmodSync(join(bin, "rustfmt"), 0o755);
    process.env.PATH = bin;
    const dir = join(root, `client-${configName}`);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, configName), "disable_all_formatting = true\n");
    writeFileSync(join(dir, "lib.rs"), "fn broken( {\n");
    expect(compilerCheck("lib.rs", join(dir, "lib.rs"))).toEqual({ status: "invalid", detail: "rustfmt: error: this file contains an unclosed delimiter" });
  });
});

const hasTool = (tool: string, args: string[]): boolean => spawnSync(tool, args, { env: { PATH: originalPath ?? "" } }).status === 0;
const hasPython = hasTool("python3", ["--version"]);
const hasRustfmt = hasTool("rustfmt", ["--version"]);

// A host without python3 must not pass these silently: the failure names what was not exercised.
it("has python3 on PATH so the real-compiler tests below ran", () => {
  expect(hasPython, "python3 is not on PATH: the real Python syntax checker tests below were skipped").toBe(true);
});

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

  it("reads a file whose name starts with a dash as a path", () => {
    expect(compilerCheck("-lib.py", file("-lib.py", "x = 1\n"))).toEqual({ status: "ok" });
  });

  it("does not call a file that overflows the compiler stack compiled", () => {
    const result = compilerCheck("deep.py", file("deep.py", `x = ${"1+".repeat(200_000)}1\n`));
    expect(result).not.toEqual({ status: "ok" });
    expect(result).toMatchObject({ status: "unavailable" });
  });
});

if (!hasRustfmt) console.warn("rustfmt is not on PATH: the real-rustfmt syntax checker tests are SKIPPED on this host");
describe.skipIf(!hasRustfmt)("the real rustfmt on this host", () => {
  it("rejects an unparsable file next to a client rustfmt.toml that disables all formatting, naming the error rather than a config warning", () => {
    const dir = join(root, "real-rust-client");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "rustfmt.toml"), 'disable_all_formatting = true\nrequired_version = "0.0.1"\n');
    writeFileSync(join(dir, "lib.rs"), "fn f( {\n");
    const result = compilerCheck("lib.rs", join(dir, "lib.rs"));
    expect(result).toMatchObject({ status: "invalid" });
    expect((result as { detail: string }).detail).toMatch(/^rustfmt: error: this file contains an unclosed delimiter/);
  });

  it("accepts valid Rust next to that same client config", () => {
    const dir = join(root, "real-rust-client-ok");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "rustfmt.toml"), "disable_all_formatting = true\n");
    writeFileSync(join(dir, "lib.rs"), "pub fn f() {}\n");
    expect(compilerCheck("lib.rs", join(dir, "lib.rs"))).toEqual({ status: "ok" });
  });
});
