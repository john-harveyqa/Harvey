// Guards the fix for the silent-wrong-tree defect found 2026-07-26 (see src/cli/args.ts header).
//
// The bug: `quick-scan --target <dir>` — the spelling dry-run.ts uses — was not recognized, so
// `arg("--dir") ?? process.cwd()` fell through to the cwd and the tool produced a confident report
// about the wrong tree. Exit 0, no warning, 188 findings from outside the stated target.
//
// These tests fail if either half of the fix regresses: the loud rejection of an unknown flag, and
// the `--target` alias that makes the natural guess work instead of silently retargeting.

import { execFile } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { arg, assertKnownFlags, positionalArgs, targetDir } from "./args.js";

const FLAGS = ["--dir", "--target", "--out", "--json"] as const;

function captureExit(run: () => void): { code: number | undefined; stderr: string } {
  let code: number | undefined;
  const exit = vi.spyOn(process, "exit").mockImplementation(((c?: number) => {
    code = c;
    throw new Error("__exit__");
  }) as never);
  const err = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    run();
  } catch (e) {
    if (!(e instanceof Error) || e.message !== "__exit__") throw e;
  }
  // Read the captured calls BEFORE restoring — mockRestore() clears them.
  const stderr = err.mock.calls.map((c) => String(c[0])).join("\n");
  exit.mockRestore();
  err.mockRestore();
  return { code, stderr };
}

describe("assertKnownFlags", () => {
  it("accepts a recognized flag and its value", () => {
    const { code } = captureExit(() => assertKnownFlags(FLAGS, ["--dir", "targets/calibration"]));
    expect(code).toBeUndefined();
  });

  it("exits 2 naming an unrecognized flag rather than ignoring it", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["--bogus", "x"]));
    expect(code).toBe(2);
    expect(stderr).toContain("--bogus");
  });

  it("does not mistake a flag VALUE for a flag", () => {
    // A value that itself looks like a flag is consumed positionally, not re-checked.
    const { code } = captureExit(() => assertKnownFlags(FLAGS, ["--out", "--weird-looking-value"]));
    expect(code).toBeUndefined();
  });

  it("still rejects an unknown flag that follows a valid flag/value pair", () => {
    const { code, stderr } = captureExit(() =>
      assertKnownFlags(FLAGS, ["--dir", "targets/calibration", "--nope"]),
    );
    expect(code).toBe(2);
    expect(stderr).toContain("--nope");
  });

  it("treats a valueless flag as consuming nothing", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["--json", "--nope"]));
    expect(code).toBe(2);
    expect(stderr).toContain("--nope");
  });
});

describe("assertKnownFlags: stray positionals (#1567)", () => {
  it("exits 2 naming the accepted flags on a positional path instead of letting a default target win", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["some/dir", "--json"]));
    expect(code).toBe(2);
    expect(stderr).toContain("some/dir");
    expect(stderr).toContain("--dir");
  });

  it("names the CLI's own target flag in the hint, and offers none it does not have", () => {
    expect(captureExit(() => assertKnownFlags(["--root"], ["x"])).stderr).toContain("Pass the target as --root <path>");
    const none = captureExit(() => assertKnownFlags(["--json"], ["x"])).stderr;
    expect(none).not.toContain("Pass the target as");
    expect(none).not.toContain("--dir");
  });

  it("refuses a positional after a complete flag/value pair", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--dir", "a", "b"])).code).toBe(2);
  });

  it("does not mistake a flag value, a valueless flag, or a valued flag after an unlisted boolean for a positional", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--json", "--out", "f.json", "--dir", "a"])).code).toBeUndefined();
    // --seed-loss is boolean but not in the valueless table; it must not swallow the next known flag.
    expect(captureExit(() => assertKnownFlags([...FLAGS, "--seed-loss"], ["--seed-loss", "--dir", "a"])).code).toBeUndefined();
  });

  it("keeps a value-taking --supabase working (scan.ts reads `--supabase <ref>`)", () => {
    expect(captureExit(() => assertKnownFlags(["--supabase", "--functions"], ["--supabase", "local", "--functions", "fn"])).code).toBeUndefined();
  });

  it("allows exactly the documented number of positionals and refuses a second one", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["x"], { positionals: 1 })).code).toBeUndefined();
    const second = captureExit(() => assertKnownFlags(FLAGS, ["x", "y"], { positionals: 1 }));
    expect(second.code).toBe(2);
    expect(second.stderr).toContain("y");
    expect(second.stderr).not.toContain("x,");
  });
});

describe("assertKnownFlags: repeated and valueless value flags (#1644)", () => {
  it("refuses a value flag given twice, naming it, instead of letting the first win", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["--dir", "a", "--dir", "b"]));
    expect(code).toBe(2);
    expect(stderr).toContain("Repeated value flag: --dir");
  });

  it("allows a repeat only when the CLI declares the flag repeatable", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--out", "a", "--out", "b"], { repeatable: ["--out"] })).code).toBeUndefined();
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--out", "a", "--out", "b", "--dir", "x", "--dir", "y"], { repeatable: ["--out"] })).code).toBe(2);
  });

  it("does not count a valueless flag given twice as a repeat", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--json", "--json"])).code).toBeUndefined();
  });

  it("refuses a value flag at the end of argv", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["--out", "f", "--dir"]));
    expect(code).toBe(2);
    expect(stderr).toContain("given no value: --dir");
  });

  it("refuses a value flag followed by another known flag", () => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, ["--dir", "--out", "f"]));
    expect(code).toBe(2);
    expect(stderr).toContain("given no value: --dir");
  });

  it("still accepts a valueless flag at the end of argv", () => {
    expect(captureExit(() => assertKnownFlags(FLAGS, ["--dir", "a", "--json"])).code).toBeUndefined();
  });
});

describe("positionalArgs", () => {
  it("skips value-taking flags' values so a mode word is not confused with a path", () => {
    expect(positionalArgs(["--target", "--out", "--json"], ["--target", "some/dir", "plan"])).toEqual(["plan"]);
    expect(positionalArgs(["--target", "--json"], ["plan", "--json", "--target", "d"])).toEqual(["plan"]);
  });
});

describe("targetDir", () => {
  it("reads --dir", () => {
    expect(targetDir(["node", "cli", "--dir", "a/b"])).toBe("a/b");
  });

  it("accepts --target as an alias, the spelling that caused the original defect", () => {
    expect(targetDir(["node", "cli", "--target", "a/b"])).toBe("a/b");
  });

  it("falls back to cwd only when NEITHER is given", () => {
    expect(targetDir(["node", "cli"])).toBe(process.cwd());
  });

  it("exits rather than silently picking a winner when the two disagree", () => {
    const { code } = captureExit(() => targetDir(["node", "cli", "--dir", "a", "--target", "b"]));
    expect(code).toBe(2);
  });

  it("accepts both when they agree", () => {
    expect(targetDir(["node", "cli", "--dir", "a", "--target", "a"])).toBe("a");
  });
});

describe("arg", () => {
  it("returns undefined for an absent flag", () => {
    expect(arg("--missing", ["node", "cli"])).toBeUndefined();
  });
});

// GitLab #1916: args.ts is a control-plane file of the coverage ratchet, and these were its uncovered
// branches on the 2026-11-11 weekly run. The plural wording is how a refusal names every bad token at
// once rather than the first; the defaults are what every CLI actually calls.
describe("a refusal names every offending token, in the plural", () => {
  it.each([
    ["unknown flags", ["--bogus", "--nope"], "Unrecognized flags: --bogus, --nope"],
    ["repeated value flags", ["--dir", "a", "--dir", "b", "--out", "c", "--out", "d"], "Repeated value flags: --dir, --out"],
    ["valueless value flags", ["--dir", "--out"], "Value flags given no value: --dir, --out"],
    ["stray positionals", ["x", "y"], "Unexpected positional arguments: x, y"],
  ])("%s", (_name, argv, wording) => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, argv));
    expect(code).toBe(2);
    expect(stderr).toContain(wording);
  });
});

describe("every reader defaults to the real command line", () => {
  const original = process.argv;
  afterEach(() => { process.argv = original; });

  it("reads process.argv, skipping the node binary and the script for the flag checks", () => {
    process.argv = ["/usr/bin/node", "/repo/src/cli/x.ts", "--target", "t/dir", "plan"];
    expect(arg("--target")).toBe("t/dir");
    expect(targetDir()).toBe("t/dir");
    expect(positionalArgs(FLAGS)).toEqual(["plan"]);
    expect(captureExit(() => assertKnownFlags(FLAGS, undefined, { positionals: 1 })).code).toBeUndefined();
    // Had the default kept the node binary and the script, both would be stray positionals.
    expect(captureExit(() => assertKnownFlags(FLAGS)).stderr).toContain("Unexpected positional argument: plan\n");
  });
});

// GitLab #2407: a refused token is printed back to the operator, and a CI job log keeps it. A made-up password.
describe("a refused token never echoes a credential", () => {
  const PASSWORD = "hunter2-made-up-pw";
  const URL_WITH_PASSWORD = `postgresql://role:${PASSWORD}@db.example/app`;

  it.each([
    ["a stray positional", [URL_WITH_PASSWORD], "Unexpected positional argument: postgresql://"],
    ["an unknown --flag=<url>", [`--rest-url=https://role:${PASSWORD}@h.example/x`], "Unrecognized flag: --rest-url="],
    ["a stray positional carrying a token parameter", [`https://h.example/x?apikey=${PASSWORD}`], "Unexpected positional argument: https://h.example/x"],
  ])("%s keeps the password out of stderr and still exits 2", (_name, argv, wording) => {
    const { code, stderr } = captureExit(() => assertKnownFlags(FLAGS, argv));
    expect({ code, leaked: stderr.includes(PASSWORD), named: stderr.includes(wording) }).toEqual({ code: 2, leaked: false, named: true });
  });

  it("keeps the password out of the --dir/--target disagreement message", () => {
    const { code, stderr } = captureExit(() => targetDir(["--dir", URL_WITH_PASSWORD, "--target", "other"]));
    expect({ code, leaked: stderr.includes(PASSWORD) }).toEqual({ code: 2, leaked: false });
  });

  it("holds through a real CLI entry point (validate-connected, positional connection string)", async () => {
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
    const result = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      execFile(process.execPath, ["--import", "tsx", join(repoRoot, "src/cli/validate-connected.ts"), URL_WITH_PASSWORD], { cwd: repoRoot, timeout: 60_000 }, (error, _out, stderr) =>
        resolve({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stderr }));
    });
    expect({ code: result.code, leaked: result.stderr.includes(PASSWORD), refused: result.stderr.includes("Unexpected positional argument") }).toEqual({ code: 2, leaked: false, refused: true });
  });
});
