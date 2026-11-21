import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compilerCheck } from "./syntax-checkers.js";

const root = mkdtempSync(join(tmpdir(), "harvey-syntax-checkers-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const originalPath = process.env.PATH;
const originalTmpdir = process.env.TMPDIR;
afterEach(() => {
  process.env.PATH = originalPath;
  if (originalTmpdir === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = originalTmpdir;
});

/** A directory holding a stub `tool` that fails (exit 2, message on stderr) for any file containing INVALID. */
function stubToolDir(name: string, tool: string): string {
  const bin = join(root, `${name}-bin`);
  mkdirSync(bin, { recursive: true });
  const script = join(bin, tool);
  // rustfmt is given its source on stdin, the others a path.
  // Not `< /dev/stdin`: on Linux that fails to reopen the socket Node hands a child as stdin, and the
  // stub would read nothing and report ok.
  writeFileSync(script, `#!/bin/sh\nfor last; do :; done\nlabel=\\<stdin\\>\n[ -f "$last" ] && label=$last\nbad=0\nscan() { while IFS= read -r l; do case "$l" in *INVALID*) bad=1;; esac; done; }\nif [ "$label" = "$last" ]; then scan < "$last"; else scan; fi\nif [ "$bad" = 1 ]; then echo "$label:3:1: stub syntax error" >&2; echo "second line" >&2; exit 2; fi\nexit 0\n`);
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
  // Drain stdin first: rustfmt is fed its source on a pipe, and a stub that exits before Node has written
  // it makes execFileSync fail with EPIPE, which used to read as a rejection and trigger an edition retry
  // (extra ENV lines, GitLab #1863). A shell builtin loop, because PATH holds only this directory.
  for (const tool of ["gofmt", "rustfmt", "python3"]) {
    writeFileSync(join(bin, tool), `#!/bin/sh\nwhile IFS= read -r _l || [ -n "$_l" ]; do :; done\nprintf '%s\\n' "$0" "$@" >> "${log}"\nprintf 'ENV:%s\\n' "$HARVEY_SECRET_PROBE" >> "${log}"\nexit 0\n`);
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
  expect(lines).toMatch(/rustfmt\n--edition\n2024\n--emit\nstdout\n--config\ndisable_all_formatting=false\nENV:/);
  expect(lines).toMatch(/python3\n-I\n-B\n-c\n[^]*\n--\n/);
});

// GitLab #1863: a checker that exits 0 without reading its stdin, given more source than a pipe holds,
// makes execFileSync throw EPIPE with status 0. That is neither a rejection nor a verification.
it("reports a checker that exits 0 without reading its source as unconfirmed, after one invocation, not as an invalid file", () => {
  const log = join(root, "epipe.log");
  const bin = join(root, "epipe-bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "rustfmt"), `#!/bin/sh\nprintf 'RUN\\n' >> "${log}"\nexit 0\n`);
  chmodSync(join(bin, "rustfmt"), 0o755);
  process.env.PATH = bin;
  const result = compilerCheck("big.rs", file("big.rs", "x".repeat(4_000_000)));
  expect(readFileSync(log, "utf8").match(/^RUN$/gm)).toHaveLength(1);
  expect(result).toEqual({ status: "unavailable", detail: "Rust checker (rustfmt) exited before reading the whole source; a file that compiles cannot be confirmed" });
});

it.each([["gofmt", "a.go"], ["python3", "a.py"]])("puts -- before a file path that starts with a dash for %s", (tool, name) => {
  const log = join(root, `dash-${tool}.log`);
  const bin = join(root, `dash-${tool}-bin`);
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, tool), `#!/bin/sh\nfor a; do prev2=$prev; prev=$a; done\nprintf '%s|%s\\n' "$prev2" "$prev" > "${log}"\nexit 0\n`);
  chmodSync(join(bin, tool), 0o755);
  process.env.PATH = bin;
  compilerCheck(name, "-dash-file");
  expect(readFileSync(log, "utf8")).toBe("--|-dash-file\n");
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

// A client's rustfmt.toml can make the real rustfmt exit 0 without parsing (`disable_all_formatting =
// true`; on nightly also `ignore = [...]`, which --config does not override) or fail a valid file (invalid
// TOML). This stub applies those rules to whatever config it can see from its working directory or
// next to a file named on argv, and honours `ignore` only for a named path, so the isolation is
// exercised on every host; the real-rustfmt block below measures the same where rustfmt is installed.
describe("a client rustfmt.toml cannot change the Rust parse check", () => {
  const cwdLog = join(root, "rust-pin-cwd.log");
  const stub = `#!/bin/sh
pinned=0
prev=
for a; do
  [ "$prev" = "--config" ] && [ "$a" = "disable_all_formatting=false" ] && pinned=1
  prev=$a
  last=$a
done
echo "$PWD" >> "${cwdLog}"
named=0; src=-; dir=$PWD
[ -f "$last" ] && { named=1; src=$last; dir=\${last%/*}; }
rd() { while IFS= read -r l; do case "$l" in $1) return 0;; esac; done; return 1; }
has() { if [ "$1" = - ]; then rd "$2"; else [ -r "$1" ] || return 1; rd "$2" < "$1"; fi; }
for cfg in "$dir/rustfmt.toml" "$dir/.rustfmt.toml"; do
  has "$cfg" '*not toml*' && { echo "Error: Could not parse TOML" >&2; exit 1; }
  [ "$pinned" = 0 ] && has "$cfg" '*disable_all_formatting*=*true*' && exit 0
  [ "$named" = 1 ] && has "$cfg" 'ignore*' && exit 0
done
if has "$src" '*fn broken*'; then echo "error: this file contains an unclosed delimiter" >&2; exit 1; fi
exit 0
`;
  const plant = (configName: string, config: string, source: string): string => {
    const bin = join(root, "rust-pin-bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "rustfmt"), stub);
    chmodSync(join(bin, "rustfmt"), 0o755);
    process.env.PATH = bin;
    const dir = join(root, `client-${configName}-${Math.abs(config.length * 31 + source.length)}`);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, configName), config);
    writeFileSync(join(dir, "lib.rs"), source);
    return join(dir, "lib.rs");
  };
  const invalid = { status: "invalid", detail: "rustfmt: error: this file contains an unclosed delimiter" };

  describe.each(["rustfmt.toml", ".rustfmt.toml"])("client %s", (configName) => {
    it.each([
      ["disable_all_formatting = true", "disable_all_formatting = true\n"],
      ["ignore = [lib.rs]", 'ignore = ["lib.rs"]\n'],
      ["ignore = [*]", 'unstable_features = true\nignore = ["*"]\n'],
    ])("still reports an unparsable file as invalid despite %s", (_label, config) => {
      expect(compilerCheck("lib.rs", plant(configName, config, "fn broken( {\n"))).toEqual(invalid);
    });

    it("still resolves a valid file next to an invalid-TOML config", () => {
      expect(compilerCheck("lib.rs", plant(configName, "this is not toml [\n", "pub fn f() {}\n"))).toEqual({ status: "ok" });
    });
  });

  it("runs the checker in an empty Harvey-owned directory, not the client's tree or the process directory", () => {
    const abs = plant("rustfmt.toml", "ignore = []\n", "pub fn f() {}\n");
    rmSync(cwdLog, { force: true });
    compilerCheck("lib.rs", abs);
    const [ran] = readFileSync(cwdLog, "utf8").trim().split("\n");
    expect(ran).toMatch(/harvey-syntax-[^/]+$/);
    expect(ran).not.toContain(join(root, "client"));
    expect(ran).not.toBe(process.cwd());
  });
});

it("reports an unwritable scratch directory as unavailable instead of throwing", () => {
  process.env.PATH = stubToolDir("tmp", "gofmt");
  process.env.TMPDIR = join(root, "no", "such", "tmp");
  expect(compilerCheck("lib.go", file("tmp-lib.go", "package lib\n"))).toMatchObject({
    status: "unavailable",
    detail: expect.stringMatching(/^Go checker \(gofmt\) has no scratch directory to run in \(ENOENT\); a file that compiles cannot be confirmed$/),
  });
});

// rustfmt parses under the edition it is told, and valid code differs by edition. This stub accepts a
// file only under the edition its first line names (`// needs 2024`), and logs every --edition it is given.
describe("the Rust edition comes from the crate's Cargo.toml", () => {
  const editionLog = join(root, "editions.log");
  const stub = `#!/bin/sh
prev=
for a; do [ "$prev" = "--edition" ] && ed=$a; prev=$a; done
echo "$ed" >> "${editionLog}"
IFS= read -r first
case "$first" in "// needs $ed") exit 0;; "// needs any") exit 0;; esac
echo "error: stub rejects this file under edition $ed" >&2
exit 1
`;
  let n = 0;
  const crate = (manifest: string | undefined, source: string, workspace?: string): string => {
    const bin = join(root, "edition-bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "rustfmt"), stub);
    chmodSync(join(bin, "rustfmt"), 0o755);
    process.env.PATH = bin;
    n += 1;
    const top = join(root, `edition-${n}`);
    const dir = workspace === undefined ? top : join(top, "member");
    mkdirSync(join(dir, "src"), { recursive: true });
    if (workspace !== undefined) writeFileSync(join(top, "Cargo.toml"), workspace);
    if (manifest !== undefined) writeFileSync(join(dir, "Cargo.toml"), manifest);
    writeFileSync(join(dir, "src", "lib.rs"), source);
    rmSync(editionLog, { force: true });
    return join(dir, "src", "lib.rs");
  };
  const tried = (): string[] => readFileSync(editionLog, "utf8").trim().split("\n");

  it.each([
    ["a declared 2024 edition", '[package]\nname = "a"\nedition = "2024"\n', "// needs 2024\n", ["2024"]],
    ["a declared 2018 edition in single quotes with a comment", "[package]\nname = 'a'\nedition = '2018' # pinned\n", "// needs 2018\n", ["2018"]],
    ["no edition key, which Cargo reads as 2015", '[package]\nname = "a"\n', "// needs 2015\n", ["2015"]],
  ])("uses only %s", (_label, manifest, source, expected) => {
    expect(compilerCheck("src/lib.rs", crate(manifest, source))).toEqual({ status: "ok" });
    expect(tried()).toEqual(expected);
  });

  it("follows edition.workspace = true and the inline-table form to the workspace root", () => {
    const root2024 = '[workspace]\nmembers = ["member"]\n[workspace.package]\nedition = "2024"\n';
    expect(compilerCheck("src/lib.rs", crate('[package]\nname = "a"\nedition.workspace = true\n', "// needs 2024\n", root2024))).toEqual({ status: "ok" });
    expect(tried()).toEqual(["2024"]);
    expect(compilerCheck("src/lib.rs", crate('[package]\nname = "a"\nedition = { workspace = true }\n', "// needs 2024\n", root2024))).toEqual({ status: "ok" });
    expect(tried()).toEqual(["2024"]);
  });

  it.each([
    ["no Cargo.toml", undefined],
    ["a manifest with no [package]", '[workspace]\nmembers = []\n'],
    ["an edition no rustfmt accepts", '[package]\nname = "a"\nedition = "2027"\n'],
  ])("tries 2024, 2021, 2018, 2015 in turn for %s and resolves a 2015 file", (_label, manifest) => {
    expect(compilerCheck("src/lib.rs", crate(manifest, "// needs 2015\n"))).toEqual({ status: "ok" });
    expect(tried()).toEqual(["2024", "2021", "2018", "2015"]);
  });

  it("stops at the first edition that accepts the file when nothing is declared", () => {
    expect(compilerCheck("src/lib.rs", crate(undefined, "// needs 2024\n"))).toEqual({ status: "ok" });
    expect(tried()).toEqual(["2024"]);
  });

  it("is unavailable, naming the conflict, when the declared edition rejects the file but another accepts it", () => {
    expect(compilerCheck("src/lib.rs", crate('[package]\nedition = "2021"\n', "// needs 2024\n"))).toEqual({
      status: "unavailable",
      detail: "rustfmt rejects the file under Cargo.toml's edition 2021 but accepts it under 2024; edition could not be confirmed",
    });
    expect(tried()).toEqual(["2021", "2024"]);
  });

  it("is invalid under a declared edition only when all four editions reject the file, naming the declared edition's error", () => {
    expect(compilerCheck("src/lib.rs", crate('[package]\nedition = "2021"\n', "// needs none\n"))).toEqual({ status: "invalid", detail: "rustfmt: error: stub rejects this file under edition 2021" });
    expect(tried()).toEqual(["2021", "2024", "2018", "2015"]);
  });

  // Manifest shapes the hand-rolled reader must get right; whichever way it errs, a valid file is
  // never called broken (the conflict test above), but these are read correctly so they resolve.
  it.each([
    ["a quoted edition key", '[package]\nname = "a"\n"edition" = "2021"\n', "2021"],
    ["a single-quoted edition key", "[package]\nname = \"a\"\n'edition' = '2021'\n", "2021"],
    ["a comment with no space before the #", '[package]\nname = "a"\nedition = "2021"# pinned\n', "2021"],
    ["a # inside another string", '[package]\nname = "a#b"\nedition = "2021"\n', "2021"],
    ["a [[bin]] edition after an edition-less [package]", '[package]\nname = "a"\n[[bin]]\nname = "b"\nedition = "2021"\n', "2015"],
    ["a [[example]] edition before the [package] edition", '[[example]]\nname = "e"\nedition = "2018"\n[package]\nedition = "2024"\n', "2024"],
  ])("reads %s", (_label, manifest, expected) => {
    expect(compilerCheck("src/lib.rs", crate(manifest, `// needs ${expected}\n`))).toEqual({ status: "ok" });
    expect(tried()).toEqual([expected]);
  });

  it("is invalid with no manifest only when all four editions reject it, naming the 2021 error", () => {
    expect(compilerCheck("src/lib.rs", crate(undefined, "// needs none\n"))).toEqual({ status: "invalid", detail: "rustfmt: error: stub rejects this file under edition 2021" });
    expect(tried()).toEqual(["2024", "2021", "2018", "2015"]);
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

  it.each([
    ["ignore = [lib.rs]", 'unstable_features = true\nignore = ["lib.rs"]\n'],
    ["ignore = [*]", 'unstable_features = true\nignore = ["*"]\n'],
    ["ignore = [src]", 'unstable_features = true\nignore = ["src"]\n'],
  ])("rejects a balanced but unparsable file despite a client %s (nightly honours it for a named path)", (label, config) => {
    const dir = join(root, `real-rust-ignore-${label.replace(/\W/g, "")}`);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "rustfmt.toml"), config);
    writeFileSync(join(dir, "lib.rs"), "pub fn f() -> u32 { let = 1; }\n");
    writeFileSync(join(dir, "src", "lib.rs"), "pub fn f() -> u32 { let = 1; }\n");
    for (const rel of ["lib.rs", "src/lib.rs"]) expect(compilerCheck(rel, join(dir, rel))).toMatchObject({ status: "invalid" });
  });

  it("resolves a valid file next to an invalid-TOML or version-mismatched client config", () => {
    const dir = join(root, "real-rust-badconfig");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "lib.rs"), "pub fn f() {}\n");
    for (const config of ["this is = not toml [\n", 'required_version = "0.0.1"\n']) {
      writeFileSync(join(dir, "rustfmt.toml"), config);
      expect(compilerCheck("lib.rs", join(dir, "lib.rs"))).toEqual({ status: "ok" });
    }
  });

  it("accepts valid Rust next to that same client config", () => {
    const dir = join(root, "real-rust-client-ok");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "rustfmt.toml"), "disable_all_formatting = true\n");
    writeFileSync(join(dir, "lib.rs"), "pub fn f() {}\n");
    expect(compilerCheck("lib.rs", join(dir, "lib.rs"))).toEqual({ status: "ok" });
  });
  describe.each([
    ["a declared 2024 crate with let chains", '[package]\nname = "a"\nedition = "2024"\n', "fn f(a: Option<i32>) { if let Some(x) = a && x > 0 { let _ = x; } }\n"],
    ["a 2015 crate (no edition key) with `async` as an identifier", '[package]\nname = "a"\n', "fn main() { let async = 1; let _ = async; }\n"],
    ["no Cargo.toml and 2024 syntax", undefined, "fn f(a: Option<i32>) { if let Some(x) = a && x > 0 { let _ = x; } }\n"],
    ["no Cargo.toml and 2015 syntax", undefined, "fn main() { let async = 1; let _ = async; }\n"],
  ])("valid code from another edition: %s", (label, manifest, source) => {
    it("resolves", () => {
      const dir = join(root, `real-edition-${label.replace(/\W+/g, "-")}`);
      mkdirSync(join(dir, "src"), { recursive: true });
      if (manifest !== undefined) writeFileSync(join(dir, "Cargo.toml"), manifest);
      writeFileSync(join(dir, "src", "lib.rs"), source);
      expect(compilerCheck("src/lib.rs", join(dir, "src", "lib.rs"))).toEqual({ status: "ok" });
    });
  });

  it("is unavailable, naming the conflict, for a declared-2015 crate whose file needs a later edition", () => {
    const dir = join(root, "real-edition-conflict-2015");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "a"\n');
    writeFileSync(join(dir, "src", "lib.rs"), "pub async fn f() {}\n");
    expect(compilerCheck("src/lib.rs", join(dir, "src", "lib.rs"))).toEqual({
      status: "unavailable",
      detail: "rustfmt rejects the file under Cargo.toml's edition 2015 but accepts it under 2024; edition could not be confirmed",
    });
  });

  it("is unavailable, not invalid, for let chains under a declared 2021 edition", () => {
    const dir = join(root, "real-edition-declared-2021");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "a"\nedition = "2021"\n');
    writeFileSync(join(dir, "src", "lib.rs"), "fn f(a: Option<i32>) { if let Some(x) = a && x > 0 { let _ = x; } }\n");
    expect(compilerCheck("src/lib.rs", join(dir, "src", "lib.rs"))).toMatchObject({ status: "unavailable", detail: expect.stringContaining("under Cargo.toml's edition 2021 but accepts it under 2024") });
  });

  it("is invalid, naming the declared edition's error, for a broken file under a declared edition", () => {
    const dir = join(root, "real-edition-declared-broken");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "a"\nedition = "2021"\n');
    writeFileSync(join(dir, "src", "lib.rs"), "pub fn f() -> u32 { let = 1; }\n");
    expect(compilerCheck("src/lib.rs", join(dir, "src", "lib.rs"))).toMatchObject({ status: "invalid", detail: expect.stringMatching(/^rustfmt: error: expected pattern, found `=`/) });
  });

  it("is invalid for a broken file with no Cargo.toml once all four editions reject it", () => {
    const dir = join(root, "real-edition-broken");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "lib.rs"), "pub fn f() -> u32 { let = 1; }\n");
    expect(compilerCheck("lib.rs", join(dir, "lib.rs"))).toMatchObject({ status: "invalid", detail: expect.stringMatching(/^rustfmt: error: expected pattern, found `=`/) });
  });
});
