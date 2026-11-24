// GitLab #1815: `pnpm <script>` in a worktree whose node_modules symlinks to another checkout used to
// rewrite the TARGET's install. These tests run real pnpm in throwaway dependency-free workspaces
// (the bug needs a workspace; MEASURED 2026-11-22 that a single-package project does not trigger it).
import { spawnSync } from "node:child_process";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { symlinkedModulesRefusal } from "./symlinked-modules-guard.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const COREPACK_HOME = process.env.COREPACK_HOME ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "node/corepack");
const scratch = realpathSync(mkdtempSync(join(tmpdir(), "harvey-symlinked-modules-")));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const pnpmfileSource = readFileSync(join(ROOT, ".pnpmfile.mjs"), "utf8");
const point = (source: string): string => source
  .replace('"./src/launch-diagnostics.ts"', JSON.stringify(pathToFileURL(join(ROOT, "src/launch-diagnostics.ts")).href))
  .replace('"./src/symlinked-modules-guard.ts"', JSON.stringify(pathToFileURL(join(ROOT, "src/symlinked-modules-guard.ts")).href));
const guarded = point(pnpmfileSource);
const unguarded = guarded.replace("if (symlinked !== null) {", "if (false) {");

function pnpm(cwd: string, args: string[]): { code: number | null; stderr: string } {
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: scratch, COREPACK_HOME, CI: "true" };
  const result = spawnSync("pnpm", args, { cwd, env, encoding: "utf8", timeout: 60_000 });
  return { code: result.status, stderr: result.stderr };
}

function workspace(name: string, pnpmfile: string): string {
  const dir = join(scratch, name);
  mkdirSync(join(dir, "sub"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "m", private: true, packageManager: "pnpm@11.1.3", scripts: { entry: "node -e 0" } }));
  writeFileSync(join(dir, "sub", "package.json"), JSON.stringify({ name: "sub", private: true, version: "1.0.0" }));
  writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages:\n  - sub\n");
  writeFileSync(join(dir, ".pnpmfile.mjs"), pnpmfile);
  return dir;
}

/** A target checkout with a real install, and a second checkout whose node_modules points at it. */
function pair(name: string, pnpmfile: string): { target: string; linked: string; targetState: () => string } {
  const target = workspace(`${name}-target`, pnpmfile);
  expect(pnpm(target, ["install", "--offline"]).code).toBe(0);
  const linked = workspace(`${name}-linked`, pnpmfile);
  writeFileSync(join(linked, "pnpm-lock.yaml"), readFileSync(join(target, "pnpm-lock.yaml")));
  symlinkSync(join(target, "node_modules"), join(linked, "node_modules"));
  // The state file records every project path pnpm validated, so a run from the linked checkout rewrites it.
  return { target, linked, targetState: () => readFileSync(join(target, "node_modules", ".pnpm-workspace-state-v1.json"), "utf8").replace(/"lastValidatedTimestamp": \d+/, "") };
}

describe("pnpm <script> in a worktree with a symlinked node_modules (#1815)", () => {
  it("is refused with the remediation, and the target checkout's install is not touched", () => {
    const { target, linked, targetState } = pair("guarded", guarded);
    const before = targetState();
    const run = pnpm(linked, ["run", "entry"]);
    expect(run.code).toBe(78);
    expect(run.stderr).toContain(`${join(linked, "node_modules")} is a symlink to ${join(target, "node_modules")}`);
    expect(run.stderr).toContain(`rm ${join(linked, "node_modules")} && cd ${linked} && CI=true pnpm install --offline`);
    expect(targetState()).toBe(before);
  });

  // GitLab #2143: the same refusal through real pnpm, from a checkout whose name a shell would split.
  it("prints the remediation shell-quoted when the checkout's path has a space, ';' and '$(id)' in it", () => {
    const { linked } = pair("hostile dir;$(id)", guarded);
    const run = pnpm(linked, ["run", "entry"]);
    expect(run.code).toBe(78);
    expect(run.stderr).toContain(`rm '${join(linked, "node_modules")}' && cd '${linked}' && CI=true pnpm install --offline`);
  });

  it("with the refusal removed the same run rewrites the target's install (the defect this guards)", () => {
    const { linked, targetState } = pair("unguarded", unguarded);
    const before = targetState();
    expect(pnpm(linked, ["run", "entry"]).code).toBe(0);
    expect(targetState()).not.toBe(before);
  });

  it("the printed remediation gives the worktree its own install, after which scripts run and the target stays untouched", () => {
    const { linked, targetState } = pair("remediated", guarded);
    const before = targetState();
    rmSync(join(linked, "node_modules")); // `rm <link>` removes the link only, never its target
    expect(pnpm(linked, ["install", "--offline"]).code).toBe(0);
    expect(lstatSync(join(linked, "node_modules")).isSymbolicLink()).toBe(false);
    expect(pnpm(linked, ["run", "entry"]).code).toBe(0);
    expect(targetState()).toBe(before);
  });
});

describe("symlinkedModulesRefusal", () => {
  const dir = (name: string): string => {
    const path = join(scratch, `unit-${name}`);
    mkdirSync(path, { recursive: true });
    return path;
  };

  it("allows a missing node_modules, a real directory and a link that stays inside the checkout", () => {
    expect(symlinkedModulesRefusal(dir("missing"))).toBeNull();
    const real = dir("real");
    mkdirSync(join(real, "node_modules"));
    expect(symlinkedModulesRefusal(real)).toBeNull();
    const inside = dir("inside");
    mkdirSync(join(inside, "store"));
    symlinkSync(join(inside, "store"), join(inside, "node_modules"));
    expect(symlinkedModulesRefusal(inside)).toBeNull();
  });

  it("refuses a link to another directory and a dangling link", () => {
    const outside = dir("outside-target");
    const linked = dir("outside");
    symlinkSync(outside, join(linked, "node_modules"));
    expect(symlinkedModulesRefusal(linked)).toContain(`is a symlink to ${outside}`);
    const dangling = dir("dangling");
    symlinkSync(join(scratch, "no-such-install"), join(dangling, "node_modules"));
    expect(symlinkedModulesRefusal(dangling)).toContain("a path that no longer exists");
  });

  // GitLab #2143: the remediation is pasted into a shell, so it is run through one here.
  it("prints a remediation that, run by sh in a checkout named with a space, ';' and '$(id)', removes only the link and installs in that checkout", () => {
    const outside = dir("hostile-target");
    const linked = dir("wt dir;$(id) 'q'");
    symlinkSync(outside, join(linked, "node_modules"));
    const refusal = symlinkedModulesRefusal(linked)!;
    const command = refusal.slice(refusal.indexOf("Give this worktree its own install: ") + "Give this worktree its own install: ".length);
    // A stand-in pnpm records where it ran, its arguments and CI; anything the shell ran instead would not.
    const bin = dir("hostile-bin");
    const record = join(scratch, "hostile-record");
    writeFileSync(join(bin, "pnpm"), `#!/bin/sh\nprintf '%s|%s|%s' "$(pwd -P)" "$*" "$CI" > ${JSON.stringify(record)}\n`, { mode: 0o755 });
    const run = spawnSync("/bin/sh", ["-c", command], { cwd: scratch, env: { PATH: `${bin}:/usr/bin:/bin` }, encoding: "utf8", timeout: 30_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(readFileSync(record, "utf8")).toBe(`${realpathSync(linked)}|install --offline|true`);
    expect(() => lstatSync(join(linked, "node_modules"))).toThrow(/ENOENT/);
    expect(lstatSync(outside).isDirectory()).toBe(true);
    const quoted = (path: string): string => `'${path.replaceAll("'", "'\\''")}'`;
    expect(command).toBe(`rm ${quoted(join(linked, "node_modules"))} && cd ${quoted(linked)} && CI=true pnpm install --offline`);
  });

  it("leaves a path of ordinary characters unquoted", () => {
    const linked = dir("plain");
    symlinkSync(dir("plain-target"), join(linked, "node_modules"));
    expect(symlinkedModulesRefusal(linked)).toContain(`rm ${join(linked, "node_modules")} && cd ${linked} && CI=true`);
  });

  it("refuses, naming the error, when node_modules cannot be looked up for a reason other than its absence", () => {
    const file = join(dir("not-a-directory"), "file");
    writeFileSync(file, "");
    // `<file>/node_modules` fails with ENOTDIR, not ENOENT.
    const refusal = symlinkedModulesRefusal(file);
    expect(refusal).not.toBeNull();
    expect(refusal!.startsWith(`could not check whether ${join(file, "node_modules")} is a symlink into another checkout (ENOTDIR: `)).toBe(true);
  });
});
