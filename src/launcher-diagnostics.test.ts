// GitLab #1359: inherited Node diagnostic settings disclose the environment through the launcher,
// before any Harvey module runs. These tests drive real launcher processes with a minimal
// environment and a synthetic canary the fixture module never reads. They prove tools/harvey-tsx
// refuses before the first Node process exists, that removing its guard reproduces the disclosure,
// and they pin which launch modes remain unguarded, so a stale table turns this file red.
// Scope: launcher diagnostics only. This is not target-process environment approval
// (audit-readiness-authority) and not client-artifact validation.
import { execFile } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = join(ROOT, "tools/harvey-tsx");
const CANARY = "harvey-1359-synthetic-canary-q7v";
const ENTRY = "PUBLIC_MODULE_ENTRY";
const scratch = mkdtempSync(join(tmpdir(), "harvey-launcher-diagnostics-"));
const fixture = join(scratch, "entry.ts");
writeFileSync(fixture, `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); process.stdout.write(JSON.stringify(process.argv.slice(2)) + "\\n"); process.exitCode = Number(process.argv[2] ?? 0);`);
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

interface Outcome { code: number | null; stdout: string; stderr: string }
function launch(file: string, args: string[], diagnostics: Record<string, string>, cwd = scratch): Promise<Outcome> {
  // Minimal environment: PATH to find node, the canary, and only the diagnostic setting under test.
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: scratch, SYNTHETIC_PRIVATE_VALUE: CANARY, ...diagnostics };
  return new Promise((resolve) => {
    execFile(file, args, { env, cwd, timeout: 30_000, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      const code = error && typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : error ? null : 0;
      resolve({ code, stdout, stderr });
    });
  });
}

describe("guarded launcher tools/harvey-tsx (GitLab #1359)", () => {
  it("runs the module, passes argv through and propagates its exit code with no diagnostics set", async () => {
    const ok = await launch(LAUNCHER, [fixture, "0", "two words"], {});
    expect(ok).toMatchObject({ code: 0, stderr: "" });
    expect(ok.stdout).toBe(`${ENTRY}\n["0","two words"]\n`);
    const failing = await launch(LAUNCHER, [fixture, "7"], {});
    expect(failing.code).toBe(7);
    expect(failing.stdout).toContain(ENTRY);
  });

  it.each([
    ["NODE_DEBUG", "child_process"],
    ["NODE_DEBUG", "net"],
    ["NODE_DEBUG", "stream"],
    ["NODE_DEBUG", "*"],
    ["NODE_DEBUG", "module,CHILD_PROCESS"],
    ["NODE_DEBUG", "module child_*"],
    ["NODE_DEBUG_NATIVE", "*"],
    ["NODE_OPTIONS", "--max-old-space-size=4096 --inspect=0"],
    ["NODE_OPTIONS", "--trace-warnings"],
  ])("refuses %s=%j before any Node process starts, with no canary before or after the entry marker", async (name, value) => {
    // The only file in cwd is named after a safe channel: an unquoted `*` would glob to `module`.
    const globOnly = join(scratch, "glob-only");
    mkdirSync(globOnly, { recursive: true });
    writeFileSync(join(globOnly, "module"), "");
    const refused = await launch(LAUNCHER, [fixture, "0"], { [name]: value }, globOnly);
    expect(refused.code).toBe(78);
    expect(refused.stdout).toBe("");
    expect(refused.stderr).toBe(`harvey-tsx: refusing to start: ${name} can disclose inherited environment or child I/O before Harvey runs (GitLab #1359). Unset it and retry.\n`);
    expect(refused.stdout + refused.stderr).not.toContain(CANARY);
  });

  it.each(["module", "timer", "MODULE,timer"])("preserves the measured-safe diagnostic NODE_DEBUG=%j without disclosing the canary", async (value) => {
    const kept = await launch(LAUNCHER, [fixture, "0"], { NODE_DEBUG: value });
    expect(kept.code).toBe(0);
    expect(kept.stdout).toContain(ENTRY);
    expect(kept.stdout + kept.stderr).not.toContain(CANARY);
  });

  it("failing direction: the same launcher with only its guard call removed discloses the canary", async () => {
    const copy = join(scratch, "unguarded");
    mkdirSync(join(copy, "tools"), { recursive: true });
    symlinkSync(join(ROOT, "node_modules"), join(copy, "node_modules"));
    const source = readFileSync(LAUNCHER, "utf8");
    const unguarded = source.replace(/^harvey_launch_guard$/m, ":");
    expect(unguarded).not.toBe(source);
    writeFileSync(join(copy, "tools/harvey-tsx"), unguarded);
    chmodSync(join(copy, "tools/harvey-tsx"), 0o755);
    const leaked = await launch(join(copy, "tools/harvey-tsx"), [fixture, "0"], { NODE_DEBUG: "child_process" });
    expect(leaked.code).toBe(0);
    expect(leaked.stdout).toContain(ENTRY);
    expect(leaked.stderr).toContain(CANARY);
  });
});

// The modes below are NOT guarded by anything in this repository. Each test pins the measured
// disclosure; if one stops disclosing, the launch-mode table in tools/harvey-tsx is stale.
describe("unguarded launch modes stay disclosed, not silently assumed safe (GitLab #1359)", () => {
  // tsx caches transforms by content, and a cache hit skips the esbuild spawn that discloses under
  // `node --import tsx`. A never-seen module keeps that mode measuring its first-run behaviour.
  const uncached = (): string => {
    const path = join(scratch, `uncached-${process.hrtime.bigint()}.ts`);
    writeFileSync(path, `${readFileSync(fixture, "utf8")}\n// ${path}\n`);
    return path;
  };
  it.each([
    ["node_modules/.bin/tsx", () => [join(ROOT, "node_modules/.bin/tsx"), [uncached(), "0"]] as const],
    ["node --import tsx", () => [process.execPath, ["--import", "tsx", uncached(), "0"]] as const],
    // No repository byte runs here: pnpm itself is the first Node process to spawn.
    ["pnpm exec node", () => ["pnpm", ["exec", "node", "-e", `process.stdout.write(${JSON.stringify(ENTRY)})`]] as const],
  ])("%s discloses the inherited canary under NODE_DEBUG=child_process", async (_mode, command) => {
    const [file, args] = command();
    const outcome = await launch(file, [...args], { NODE_DEBUG: "child_process" }, ROOT);
    expect(outcome.stdout, outcome.stderr).toContain(ENTRY);
    expect(outcome.stderr).toContain(CANARY);
  });
});

// A package.json script is the documented way to run most Harvey CLIs. pnpm still discloses its
// own spawn (pinned above), but a script that reaches tsx through the guard refuses before tsx and
// esbuild add their disclosures, and exits 78 instead of finishing as though nothing happened.
const unguardedTsx = (script: string): boolean =>
  script.split(/\s+/).some((token) => /(^|[/=])tsx(\/|$)/.test(token.replace(/^['"]|['"]$/g, "")));

describe("package.json scripts reach tsx only through tools/harvey-tsx (GitLab #1359)", () => {
  const scripts = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts;

  it("the unguarded-launch predicate fires on every tsx spelling and spares the guard", () => {
    for (const script of ["tsx src/cli/x.ts", "pnpm exec tsx src/cli/x.ts", "node --import tsx src/cli/x.ts", "node --import=tsx x.ts", "node_modules/.bin/tsx x.ts", "pnpm a && tsx x.ts", "node --loader tsx/esm x.ts"]) {
      expect(unguardedTsx(script), script).toBe(true);
    }
    expect(unguardedTsx("tools/harvey-tsx src/cli/x.ts --flag tsx-like")).toBe(false);
  });

  it("every script that launches tsx goes through the guard", () => {
    const guarded = Object.values(scripts).filter((script) => script.startsWith("tools/harvey-tsx "));
    expect(guarded.length).toBeGreaterThan(0);
    expect(Object.entries(scripts).filter(([, script]) => unguardedTsx(script)).map(([name]) => name)).toEqual([]);
  });

  it("a script run under NODE_DEBUG=child_process is refused by the guard", async () => {
    const outcome = await launch("pnpm", ["run", "--silent", "detector-census"], { NODE_DEBUG: "child_process" }, ROOT);
    expect(outcome.code, outcome.stderr.slice(-400)).toBe(78);
    expect(outcome.stderr).toContain("harvey-tsx: refusing to start: NODE_DEBUG");
  });
});
