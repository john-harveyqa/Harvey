import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cloneClientRepository } from "../client-git.js";
import type { Finding, SuggestedFix } from "../findings.js";
import { findingToTicket } from "./findings-to-tickets.js";
import { renderFixSection, verifySuggestedFix } from "./fix-diff.js";

// GitLab #2423: execFile always opens a stdin pipe, and a fast-exiting effect command closes it before Harvey writes. The
// real race needs hundreds of concurrent children to show, so this stand-in child fails the write the way the pipe does.
// Only the named effect command is replaced; every git step still runs the real execFile.
const EPIPE_COMMAND = "harvey-effect-that-exits-before-reading";
vi.mock("node:child_process", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:child_process")>();
  const pipeBroken = (): Error => Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
  const execFile = ((file: string, ...rest: unknown[]) => {
    if (file !== EPIPE_COMMAND) return (real.execFile as (...args: unknown[]) => unknown)(file, ...rest);
    const done = rest.find((arg) => typeof arg === "function") as (err: Error | null, stdout: string, stderr: string) => void;
    const stdin = new Writable({ write: (_chunk, _encoding, cb) => cb(pipeBroken()), final: (cb) => cb(pipeBroken()) });
    setImmediate(() => done(Object.assign(new Error("exited"), { code: 3 }), "", "no-input"));
    return { stdin };
  }) as typeof real.execFile;
  return { ...real, execFile };
});

// A real git repo under tmp so the verification runs against actual `git apply` + a real effect
// command — the mechanical ground truth #825 asks for, not a mock of it. The scenario mirrors M8:
// `calc.js` ships a surviving mutant (add returns a-b); the suggested diff fixes it; the effect
// command is the test that only passes once the mutant is dead.
// GitLab #2348: `git apply` writes, so src/client-git.ts runs it only in a repository it cloned from the client, as
// src/fix/execute.ts does before calling verifySuggestedFix. The fixture is built in `seed` and verified in such a clone.
let root: string;
let dir: string;

function git(args: string[]): void {
  execFileSync("git", args, { cwd: dir, stdio: "ignore" });
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-fixdiff-"));
  dir = join(root, "seed");
  mkdirSync(dir);
  git(["init"]);
  git(["config", "user.email", "t@t.co"]);
  git(["config", "user.name", "t"]);
  writeFileSync(join(dir, "calc.js"), "module.exports.add = (a, b) => a - b;\n"); // the surviving mutant
  writeFileSync(join(dir, ".env"), "SECRET=1\n"); // a denylisted file that a diff could still apply against
  git(["add", "."]);
  git(["commit", "-m", "seed"]);
  const seed = dir;
  dir = join(root, "clone");
  cloneClientRepository(seed, dir);
  git(["config", "user.email", "t@t.co"]);
  git(["config", "user.name", "t"]);
});

afterEach(() => rmSync(root, { recursive: true, force: true }));

// A unified diff that flips the mutant (a-b) back to the correct a+b.
const CORRECT_DIFF = [
  "--- a/calc.js",
  "+++ b/calc.js",
  "@@ -1 +1 @@",
  "-module.exports.add = (a, b) => a - b;",
  "+module.exports.add = (a, b) => a + b;",
  "",
].join("\n");

// The effect check: passes (exit 0) only when add(2,3) === 5, i.e. only after the mutant is fixed.
const EFFECT = ["node", "-e", "process.exit(require('./calc.js').add(2, 3) === 5 ? 0 : 1)"];

describe("verifySuggestedFix", () => {
  it.each(["rename", "copy"])("refuses Git-applicable headerless %s metadata hiding a protected path", async (kind) => {
    const patch = [`${kind} from src/safe.txt`, `${kind} to src/destination.txt`, "--- a/.env", "+++ b/.env",
      "@@ -1 +1 @@", "-SECRET=1", "+SECRET=2", ""].join("\n");
    execFileSync("git", ["apply", "--check", "-"], { cwd: dir, input: patch });
    const result = await verifySuggestedFix(patch, { targetDir: dir, effectCommand: ["node", "-e", "process.exit(0)"] });
    expect(result.verified).toBe(false);
    expect(result.detail).toContain("unsupported");
  });

  it.each(["", "rename", "copy"])("refuses Git-applicable dual-null endpoints with %s metadata", async (kind) => {
    const prefix = kind ? [`${kind} from src/safe.txt`, `${kind} to src/destination.txt`] : [];
    const patch = [...prefix, "--- /dev/null", "+++ /dev/null", "@@ -0,0 +1 @@", "+created", ""].join("\n");
    execFileSync("git", ["apply", "--check", "-"], { cwd: dir, input: patch });
    const result = await verifySuggestedFix(patch, { targetDir: dir });
    expect(result.verified).toBe(false);
    expect(result.detail).toContain("dual-null");
  });

  it("verifies both completed files in a plain unified patch", async () => {
    writeFileSync(join(dir, "other.txt"), "before\n");
    git(["add", "other.txt"]);
    git(["commit", "-m", "add other file"]);
    const patch = CORRECT_DIFF + ["--- a/other.txt", "+++ b/other.txt", "@@ -1 +1 @@", "-before", "+after", ""].join("\n");
    const result = await verifySuggestedFix(patch, { targetDir: dir,
      effectCommand: ["node", "-e", "process.exit(require('./calc.js').add(2,3)===5&&require('fs').readFileSync('other.txt','utf8')==='after\\n'?0:1)"] });
    expect(result.verified).toBe(true);
    expect(result.detail).toContain("effect confirmed");
  });

  it("verifies a diff that applies cleanly and achieves its stated effect (mutant killed)", async () => {
    const res = await verifySuggestedFix(CORRECT_DIFF, { targetDir: dir, effectCommand: EFFECT });
    expect(res.verified).toBe(true);
    expect(res.detail).toContain("effect confirmed");
  });

  it("survives an effect command that exits before its stdin is written; its exit status decides", async () => {
    const res = await verifySuggestedFix(CORRECT_DIFF, { targetDir: dir, effectCommand: [EPIPE_COMMAND] });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("effect check failed");
  });

  it("leaves the target untouched after the effect check (diff reverted)", async () => {
    await verifySuggestedFix(CORRECT_DIFF, { targetDir: dir, effectCommand: EFFECT });
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" });
    expect(status.trim()).toBe("");
  });

  it("rejects a diff that applies but does NOT achieve the effect", async () => {
    const wrong = CORRECT_DIFF.replace("a + b", "a * b"); // applies, but add(2,3)=6 ≠ 5
    const res = await verifySuggestedFix(wrong, { targetDir: dir, effectCommand: EFFECT });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("effect check failed");
  });

  it("rejects a diff that does not apply cleanly", async () => {
    const stale = CORRECT_DIFF.replace("a - b", "a / b"); // context no longer matches the file
    const res = await verifySuggestedFix(stale, { targetDir: dir, effectCommand: EFFECT });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("does not apply cleanly");
  });

  it("verifies apply-clean alone when no effect command is given", async () => {
    const res = await verifySuggestedFix(CORRECT_DIFF, { targetDir: dir });
    expect(res.verified).toBe(true);
    expect(res.detail).toContain("applies cleanly");
  });

  // #928: the path/size rails run before git — a diff that WOULD apply cleanly is still refused when
  // it touches a denylisted path or blows the diff cap, so it can never be marked verified.
  it("refuses a diff touching a denylisted path even though it applies cleanly", async () => {
    const envDiff = ["--- a/.env", "+++ b/.env", "@@ -1 +1 @@", "-SECRET=1", "+SECRET=2", ""].join("\n");
    const res = await verifySuggestedFix(envDiff, { targetDir: dir });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("denylisted");
  });

  it("refuses a protected endpoint in a real Git rename before the unrelated effect check", async () => {
    writeFileSync(join(dir, "calc.js"), "module.exports.add = (a, b) => a + b;\n");
    renameSync(join(dir, ".env"), join(dir, "renamed-secret.txt"));
    git(["add", "-A"]);
    const patch = `${execFileSync("git", ["diff", "--cached", "--binary", "--find-renames=100%"], { cwd: dir, encoding: "utf8" }).trim()}\n`;
    git(["reset", "--hard", "HEAD"]);
    expect(patch).toContain("rename from .env");

    const res = await verifySuggestedFix(patch, { targetDir: dir, effectCommand: EFFECT });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("denylisted");
  });

  it("refuses a real Git binary patch as unsupported metadata", async () => {
    writeFileSync(join(dir, "image.bin"), "before\u0000bytes\n");
    git(["add", "image.bin"]);
    git(["commit", "-m", "add binary"]);
    writeFileSync(join(dir, "image.bin"), "after\u0000bytes\n");
    const patch = execFileSync("git", ["diff", "--binary"], { cwd: dir, encoding: "utf8" });
    expect(patch).toContain("GIT binary patch");

    const res = await verifySuggestedFix(patch, { targetDir: dir });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("binary patch metadata is unsupported");
  });

  it("admits Git NUL-exact space, trailing-space, rename, copy, and quoted Unicode paths", async () => {
    git(["config", "core.quotePath", "false"]);
    mkdirSync(join(dir, "src"), { recursive: true });
    const ordinary = "src/two words.ts";
    const renameSource = "src/trailing old.ts ";
    const renameDestination = "src/trailing new.ts ";
    const copySource = "src/😀\tfile.ts";
    const copyDestination = "src/copy 😀\tfile.ts";
    writeFileSync(join(dir, ordinary), "ordinary before\n");
    writeFileSync(join(dir, renameSource), "rename source\n");
    writeFileSync(join(dir, copySource), "unicode copy source\n");
    git(["add", "-A"]);
    git(["commit", "-m", "path baseline"]);

    writeFileSync(join(dir, ordinary), "ordinary after\n");
    renameSync(join(dir, renameSource), join(dir, renameDestination));
    copyFileSync(join(dir, copySource), join(dir, copyDestination));
    git(["add", "-A"]);
    const status = execFileSync(
      "git",
      ["diff", "--cached", "--name-status", "-z", "--find-renames=100%", "--find-copies-harder"],
      { cwd: dir },
    ).toString("utf8").split("\0").filter(Boolean);
    expect(status).toContain(ordinary);
    expect(status).toContain(renameSource);
    expect(status).toContain(renameDestination);
    expect(status).toContain(copySource);
    expect(status).toContain(copyDestination);
    const patch = execFileSync(
      "git",
      ["diff", "--cached", "--binary", "--find-renames=100%", "--find-copies-harder"],
      { cwd: dir, encoding: "utf8" },
    );
    git(["reset", "--hard", "HEAD"]);

    const result = await verifySuggestedFix(patch, { targetDir: dir });
    expect(result).toMatchObject({ verified: true, detail: "applies cleanly (git apply --check)" });
  });

  it("admits NUL-exact text, mode, rename, and copy paths whose component ends in b", async () => {
    mkdirSync(join(dir, "src/job b"), { recursive: true });
    mkdirSync(join(dir, "src/old b"), { recursive: true });
    mkdirSync(join(dir, "src/source b"), { recursive: true });
    writeFileSync(join(dir, "src/job b/config.ts"), "export const config = 1;\n");
    writeFileSync(join(dir, "src/job b/script.sh"), "#!/bin/sh\nexit 0\n");
    writeFileSync(join(dir, "src/old b/file.ts"), "export const rename = 1;\n");
    writeFileSync(join(dir, "src/source b/file.ts"), "export const copy = 1;\n");
    git(["add", "-A"]);
    git(["commit", "-m", "ambiguous path baseline"]);

    writeFileSync(join(dir, "src/job b/config.ts"), "export const config = 2;\n");
    chmodSync(join(dir, "src/job b/script.sh"), 0o755);
    mkdirSync(join(dir, "src/new b"), { recursive: true });
    mkdirSync(join(dir, "src/copy b"), { recursive: true });
    renameSync(join(dir, "src/old b/file.ts"), join(dir, "src/new b/file.ts"));
    copyFileSync(join(dir, "src/source b/file.ts"), join(dir, "src/copy b/file.ts"));
    git(["add", "-A"]);
    const status = execFileSync(
      "git",
      ["diff", "--cached", "--name-status", "-z", "--find-renames=100%", "--find-copies-harder"],
      { cwd: dir },
    ).toString("utf8").split("\0").filter(Boolean);
    expect(status).toEqual([
      "C100", "src/source b/file.ts", "src/copy b/file.ts",
      "M", "src/job b/config.ts",
      "M", "src/job b/script.sh",
      "R100", "src/old b/file.ts", "src/new b/file.ts",
    ]);
    const patch = execFileSync(
      "git",
      ["diff", "--cached", "--binary", "--find-renames=100%", "--find-copies-harder"],
      { cwd: dir, encoding: "utf8" },
    );
    git(["reset", "--hard", "HEAD"]);

    await expect(verifySuggestedFix(patch, { targetDir: dir })).resolves.toMatchObject({
      verified: true,
      detail: "applies cleanly (git apply --check)",
    });
  });

  it("refuses a diff that exceeds the engagement diff cap", async () => {
    const bigDiff = ["--- a/calc.js", "+++ b/calc.js", "@@ -1 +1,5 @@", "-module.exports.add = (a, b) => a - b;", "+module.exports.add = (a, b) => a + b;", "+// 1", "+// 2", "+// 3", "+// 4", ""].join("\n");
    const res = await verifySuggestedFix(bigDiff, { targetDir: dir, diffCap: { maxLines: 2, maxFiles: 10 } });
    expect(res.verified).toBe(false);
    expect(res.detail).toContain("diff cap");
  });

  it("a denylisted diff cannot reach a ticket body — its verified flag stays false", async () => {
    const envDiff = ["--- a/.env", "+++ b/.env", "@@ -1 +1 @@", "-SECRET=1", "+SECRET=2", ""].join("\n");
    const { verified } = await verifySuggestedFix(envDiff, { targetDir: dir });
    const f: Finding = {
      id: "F-env", title: "leaked secret", severity: "High", confidence: "Confirmed",
      category: "Secrets", taxonomy: "secret_committed", location: ".env:1", status: "open",
      evidence: "SECRET committed", impact: "credential exposure", fix: "rotate the secret",
      value: 5, ease: 3, safety: 3,
      suggestedFix: { diff: envDiff, verified, verification: "n/a" },
    };
    expect(findingToTicket(f, { paid: true }).body).not.toContain("```diff");
  });
});

describe("renderFixSection", () => {
  it("wraps the diff in a diff fence and surfaces the verification note", () => {
    const fix: SuggestedFix = { diff: CORRECT_DIFF, verified: true, verification: "git apply clean; node effect check" };
    const md = renderFixSection(fix).join("\n");
    expect(md).toContain("```diff");
    expect(md).toContain("module.exports.add = (a, b) => a + b;");
    expect(md).toContain("_Mechanically verified: git apply clean; node effect check_");
  });
});
