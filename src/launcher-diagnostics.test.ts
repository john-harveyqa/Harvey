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
import { unsafeNodeDiagnostic } from "./launch-diagnostics.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = join(ROOT, "tools/harvey-tsx");
const CANARY = "harvey-1359-synthetic-canary-q7v";
const ENTRY = "PUBLIC_MODULE_ENTRY";
// Quoted tokens are honoured by Node; an uncaught exception then prints a report whose
// environmentVariables section carries every inherited value.
const REPORT_TO_STDERR = '"--report-uncaught-exception" "--report-filename=stderr"';
const scratch = mkdtempSync(join(tmpdir(), "harvey-launcher-diagnostics-"));
const fixture = join(scratch, "entry.ts");
writeFileSync(fixture, `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); process.stdout.write(JSON.stringify(process.argv.slice(2)) + "\\n"); process.exitCode = Number(process.argv[2] ?? 0);`);
const preload = join(scratch, "x_trace.cjs");
writeFileSync(preload, "");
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
    // Node strips quotes and backslash escapes and reads `_` as `-`; each once passed the guard.
    ["NODE_OPTIONS", REPORT_TO_STDERR],
    ["NODE_OPTIONS", '"\\--trace-warnings"'],
    ["NODE_OPTIONS", "--cpu_prof"],
    ["NODE_OPTIONS", "--heapsnapshot-signal=SIGUSR2"],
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

describe("a quoted NODE_OPTIONS report is a real disclosure, not a hypothetical (GitLab #1359)", () => {
  it("unguarded tsx writes the inherited canary to stderr, and the guarded launcher refuses the same setting", async () => {
    const throwing = join(scratch, "throws.ts");
    writeFileSync(throwing, `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); throw new Error("fixture uncaught");`);
    const leaked = await launch(join(ROOT, "node_modules/.bin/tsx"), [throwing], { NODE_OPTIONS: REPORT_TO_STDERR });
    expect(leaked.stdout).toContain(ENTRY);
    expect(leaked.stderr).toContain(CANARY);
    const refused = await launch(LAUNCHER, [throwing], { NODE_OPTIONS: REPORT_TO_STDERR });
    expect(refused).toMatchObject({ code: 78, stdout: "" });
    expect(refused.stderr).not.toContain(CANARY);
  });
});

// The launcher (sh) and the in-process layer (src/launch-diagnostics.ts) must give one verdict.
describe("tools/harvey-tsx and src/launch-diagnostics.ts refuse exactly the same settings (GitLab #1359)", () => {
  it.each<Record<string, string>>([
    {}, { NODE_DEBUG: "" }, { NODE_DEBUG: "module" }, { NODE_DEBUG: "Timer, MODULE" }, { NODE_DEBUG: "child_process" },
    { NODE_DEBUG: "module,http" }, { NODE_DEBUG: "*" }, { NODE_DEBUG_NATIVE: "fs" }, { NODE_DEBUG_NATIVE: "" },
    // A real preload whose path holds `_trace`: normalizing `_` must not refuse a path.
    { NODE_OPTIONS: `--max-old-space-size=4096 --require=${preload} --enable-source-maps` },
    { NODE_OPTIONS: "--inspect-brk" }, { NODE_OPTIONS: REPORT_TO_STDERR },
    { NODE_OPTIONS: '"\\--report-on-signal"' }, { NODE_OPTIONS: "--heap_prof" }, { NODE_OPTIONS: "--diagnostic_dir=/tmp" },
    { NODE_OPTIONS: "--prof" }, { NODE_OPTIONS: "--debug-port=0" }, { NODE_OPTIONS: "--heapsnapshot-near-heap-limit=1" },
    { NODE_DEBUG: "module", NODE_OPTIONS: "--trace-uncaught" }, { NODE_DEBUG: "net", NODE_DEBUG_NATIVE: "x" },
  ])("%j", async (diagnostics) => {
    const verdict = unsafeNodeDiagnostic(diagnostics);
    const shell = await launch(LAUNCHER, [fixture, "0"], diagnostics);
    if (verdict === null) {
      expect(shell.code, shell.stderr.slice(0, 400)).toBe(0);
      expect(shell.stdout).toContain(ENTRY);
    } else {
      expect(shell.code).toBe(78);
      expect(shell.stderr).toContain(`refusing to start: ${verdict} can disclose`);
    }
  });
});

// Second layer: a CLI launched around the guard has already lost the INHERITED environment to the
// launcher (pinned above). Values Harvey builds at runtime were never inherited; the refusal in
// src/cli/sync-stdio.ts must stop the CLI before its own first spawn can print them.
describe("every exiting CLI refuses unsafe diagnostics before Harvey's first spawn (GitLab #1359)", () => {
  const RUNTIME_SECRET = ["harvey", "1359", "runtime", "only", "k4w"].join("-");
  const tsx = join(ROOT, "node_modules/.bin/tsx");
  const spawner = (withSyncStdio: boolean): string => {
    const path = join(scratch, `spawner-${withSyncStdio ? "guarded" : "bare"}.ts`);
    writeFileSync(path, [
      withSyncStdio ? `import ${JSON.stringify(join(ROOT, "src/cli/sync-stdio.ts"))};` : "",
      'import { spawnSync } from "node:child_process";',
      `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n");`,
      // Assembled at runtime, so no environment or argv the launcher saw ever held it.
      `spawnSync(process.execPath, ["-e", "0"], { env: { TOKEN: ${JSON.stringify(RUNTIME_SECRET.split("-"))}.join("-") } });`,
    ].join("\n"));
    return path;
  };

  it("failing direction: without sync-stdio the CLI's own spawn prints a runtime-only secret", async () => {
    const leaked = await launch(tsx, [spawner(false)], { NODE_DEBUG: "child_process" });
    expect(leaked.code).toBe(0);
    expect(leaked.stdout).toContain(ENTRY);
    expect(leaked.stderr).toContain(RUNTIME_SECRET);
  });

  it.each([["NODE_DEBUG", "child_process"], ["NODE_OPTIONS", REPORT_TO_STDERR], ["NODE_DEBUG_NATIVE", "*"]])("with sync-stdio first, %s=%j exits 78 before the module body or its spawn", async (name, value) => {
    const refused = await launch(tsx, [spawner(true)], { [name]: value });
    expect(refused.code).toBe(78);
    expect(refused.stdout).toBe("");
    expect(refused.stderr).toContain(`harvey: refusing to run: ${name} can disclose environment values or child I/O (GitLab #1359).`);
    expect(refused.stderr).not.toContain(RUNTIME_SECRET);
  });

  it("ordinary and measured-safe runs are untouched", async () => {
    for (const diagnostics of [{}, { NODE_DEBUG: "module" }] as Record<string, string>[]) {
      const ran = await launch(tsx, [spawner(true)], diagnostics);
      expect(ran.code, ran.stderr.slice(-400)).toBe(0);
      expect(ran.stdout).toBe(`${ENTRY}\n`);
      expect(ran.stderr).not.toContain(RUNTIME_SECRET);
    }
  });

  it("the engagement CLI run-audit refuses through an unguarded launcher instead of starting", async () => {
    const refused = await launch(tsx, [join(ROOT, "src/cli/run-audit.ts"), scratch], { NODE_DEBUG: "child_process" }, ROOT);
    expect(refused.code).toBe(78);
    expect(refused.stdout).toBe("");
    expect(refused.stderr).toMatch(/harvey: refusing to run: NODE_DEBUG can disclose environment values or child I\/O \(GitLab #1359\)\. [^\n]*\n$/);
  });
});
