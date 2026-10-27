// GitLab #1359: inherited Node diagnostic settings disclose the environment through the launcher,
// before any Harvey module runs. These tests drive real launcher processes with a minimal
// environment and a synthetic canary the fixture module never reads. They prove tools/harvey-tsx
// refuses before the first Node process exists, that the root .pnpmfile.mjs refuses before pnpm's
// first spawn (GitLab #1459), that removing either guard reproduces the disclosure, and they pin
// which launch modes remain unguarded, so a stale table turns this file red.
// Scope: launcher diagnostics only. This is not target-process environment approval
// (audit-readiness-authority) and not client-artifact validation.
import { execFile } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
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
// pnpm on PATH is Corepack's shim. With HOME pointed at scratch it would download pnpm on every run
// and print a notice; pointing it at the existing Corepack cache keeps runs offline and quiet.
const COREPACK_HOME = process.env.COREPACK_HOME ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "node/corepack");
function launch(file: string, args: string[], diagnostics: Record<string, string>, cwd = scratch): Promise<Outcome> {
  // Minimal environment: PATH to find node, the canary, and only the diagnostic setting under test.
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: scratch, ...(file === "pnpm" ? { COREPACK_HOME } : {}), SYNTHETIC_PRIVATE_VALUE: CANARY, ...diagnostics };
  return new Promise((resolve) => {
    execFile(file, args, { env, cwd, timeout: 30_000, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      const code = error && typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : error ? null : 0;
      // A cold Corepack cache prints this one notice before pnpm starts; it carries no environment.
      resolve({ code, stdout, stderr: stderr.replace(/^! Corepack is about to download \S+\n/, "") });
    });
  });
}

const PNPMFILE = join(ROOT, ".pnpmfile.mjs");
const pnpmRefusal = (name: string): string =>
  `pnpm (.pnpmfile.mjs): refusing to start: ${name} can disclose inherited environment or child I/O before Harvey runs (GitLab #1359). Unset it and retry.\n`;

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
  ])("%s discloses the inherited canary under NODE_DEBUG=child_process", async (_mode, command) => {
    const [file, args] = command();
    const outcome = await launch(file, [...args], { NODE_DEBUG: "child_process" }, ROOT);
    expect(outcome.stdout, outcome.stderr).toContain(ENTRY);
    expect(outcome.stderr).toContain(CANARY);
  });
});

// A package.json script is the documented way to run most Harvey CLIs. The root .pnpmfile.mjs
// refuses before pnpm's own first spawn (GitLab #1459, pinned below); routing every tsx script
// through tools/harvey-tsx is the second line, for a pnpm launched with that file skipped.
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

  it("a script run under NODE_DEBUG=child_process is refused by .pnpmfile.mjs before pnpm spawns anything", async () => {
    const outcome = await launch("pnpm", ["run", "--silent", "detector-census"], { NODE_DEBUG: "child_process" }, ROOT);
    expect(outcome).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("NODE_DEBUG") });
  });
});

// pnpm is the first Node process of `pnpm exec` and `pnpm <script>`, and under
// NODE_DEBUG=child_process its first spawn prints the inherited environment. The root .pnpmfile.mjs
// is loaded before that spawn and refuses there. These run the real pnpm against the real file.
describe("pnpm exec and pnpm <script> refuse through the root .pnpmfile.mjs before pnpm's first spawn (GitLab #1459)", () => {
  const entry = join(scratch, "pnpm-entry.mjs");
  writeFileSync(entry, `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); process.exitCode = Number(process.argv[2] ?? 0);`);
  const modes = { exec: ["exec", "node", entry, "0"], run: ["run", "--silent", "detector-census"] } as const;

  it("ordinary pnpm exec runs the module and propagates its exit code", async () => {
    const ok = await launch("pnpm", ["exec", "node", entry, "0"], {}, ROOT);
    expect(ok.code, ok.stderr.slice(-400)).toBe(0);
    expect(ok.stdout).toBe(`${ENTRY}\n`);
    const failing = await launch("pnpm", ["exec", "node", entry, "7"], {}, ROOT);
    expect(failing.code).toBe(7);
    expect(failing.stdout).toBe(`${ENTRY}\n`);
  });

  it.each((["exec", "run"] as const).flatMap((mode) => [
    [mode, "NODE_DEBUG", "child_process"], [mode, "NODE_DEBUG", "*"], [mode, "NODE_DEBUG_NATIVE", "*"],
    [mode, "NODE_OPTIONS", REPORT_TO_STDERR], [mode, "NODE_OPTIONS", "--trace_warnings"],
  ] as const))("pnpm %s with %s=%j exits 78 at the refusal line with no canary", async (mode, name, value) => {
    const refused = await launch("pnpm", [...modes[mode]], { [name]: value }, ROOT);
    expect(refused).toMatchObject({ code: 78, stdout: "" });
    // NODE_DEBUG=* also enables the module and timer channels, which Node prints for pnpm's own
    // startup before the hook runs; every other row writes the refusal line and nothing else.
    if (value === "*" && name === "NODE_DEBUG") expect(refused.stderr.endsWith(`\n${pnpmRefusal(name)}`)).toBe(true);
    else expect(refused.stderr).toBe(pnpmRefusal(name));
    expect(refused.stdout + refused.stderr).not.toContain(CANARY);
  });

  it.each(["src", "site"])("refuses from the %s subdirectory too, where pnpm finds the file at the workspace root", async (dir) => {
    const refused = await launch("pnpm", ["exec", "node", entry, "0"], { NODE_DEBUG: "child_process" }, join(ROOT, dir));
    expect(refused).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("NODE_DEBUG") });
  });

  it.each(["module", "timer"])("preserves the measured-safe diagnostic NODE_DEBUG=%j through pnpm exec without disclosing the canary", async (value) => {
    const kept = await launch("pnpm", ["exec", "node", entry, "0"], { NODE_DEBUG: value }, ROOT);
    expect(kept.code, kept.stderr.slice(-400)).toBe(0);
    expect(kept.stdout).toBe(`${ENTRY}\n`);
    expect(kept.stderr).not.toContain(CANARY);
  });

  it("pnpm-lock.yaml records the checksum of the committed .pnpmfile.mjs, so CI's frozen install accepts it", () => {
    const checksum = `sha256-${createHash("sha256").update(readFileSync(PNPMFILE)).digest("base64")}`;
    expect(readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8")).toContain(`\npnpmfileChecksum: ${checksum}\n`);
  });

  it("the Vercel upload allowlist ships .pnpmfile.mjs and the src/ it imports, or the site's frozen install fails on that checksum", () => {
    const shipped = readFileSync(join(ROOT, ".vercelignore"), "utf8").split("\n").map((line) => line.trim());
    expect(shipped).toEqual(expect.arrayContaining(["!/.pnpmfile.mjs", "!/pnpm-lock.yaml", "!/src"]));
  });
});

// The same .pnpmfile.mjs bytes, with only its import pointed back at this checkout, in a throwaway
// pnpm project: one copy as committed, one with only its refusal disabled, and one for the bypass
// modes, which leave pnpm's checksum stale and so must not share a project with the other two.
describe("removing the .pnpmfile.mjs guard reproduces pnpm's disclosure (GitLab #1459)", () => {
  const source = readFileSync(PNPMFILE, "utf8");
  const project = (name: string, pnpmfile: string): string => {
    const dir = join(scratch, `pnpm-project-${name}`);
    mkdirSync(dir, { recursive: true });
    const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { packageManager: string };
    // postinstall gives `pnpm install` a spawn of its own to disclose through.
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: `p-${name}`, private: true, packageManager: manifest.packageManager, scripts: { entry: "node entry.mjs", postinstall: "node -e 0" } }));
    writeFileSync(join(dir, "entry.mjs"), `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); process.exitCode = Number(process.argv[2] ?? 0);`);
    const pointed = pnpmfile.replace('"./src/launch-diagnostics.ts"', JSON.stringify(pathToFileURL(join(ROOT, "src/launch-diagnostics.ts")).href));
    if (pointed === pnpmfile) throw new Error(".pnpmfile.mjs no longer imports ./src/launch-diagnostics.ts; update this harness");
    writeFileSync(join(dir, ".pnpmfile.mjs"), pointed);
    return dir;
  };
  const unguardedSource = source.replace("if (unsafe !== null) {", "if (false) {");
  const projects = { guarded: project("guarded", source), unguarded: project("unguarded", unguardedSource), bypass: project("bypass", source) };

  beforeAll(async () => {
    expect(unguardedSource).not.toBe(source);
    // Settle each project's lockfile once, so no test below pays for or prints pnpm's install.
    for (const dir of Object.values(projects)) expect((await launch("pnpm", ["install", "--silent"], {}, dir)).code).toBe(0);
  });

  it("the committed file leaves ordinary pnpm exec and pnpm run working, exit codes included", async () => {
    for (const args of [["exec", "node", "entry.mjs"], ["run", "--silent", "entry"]]) {
      const ok = await launch("pnpm", args, {}, projects.guarded);
      expect(ok).toMatchObject({ code: 0, stdout: `${ENTRY}\n` });
      const failing = await launch("pnpm", [...args, "7"], {}, projects.guarded);
      expect(failing).toMatchObject({ code: 7, stdout: `${ENTRY}\n` });
    }
  });

  it.each([["exec", "node", "entry.mjs"], ["run", "--silent", "entry"]])("pnpm %s: the committed file refuses, and the copy without its refusal prints the canary", async (...args) => {
    const refused = await launch("pnpm", args, { NODE_DEBUG: "child_process" }, projects.guarded);
    expect(refused).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("NODE_DEBUG") });
    const leaked = await launch("pnpm", args, { NODE_DEBUG: "child_process" }, projects.unguarded);
    expect(leaked.code).toBe(0);
    expect(leaked.stdout).toBe(`${ENTRY}\n`);
    expect(leaked.stderr).toContain(CANARY);
  });

  // Disclosed unsupported modes: each skips the file, and with it the guard. If one stops
  // disclosing, the "Not covered" list in .pnpmfile.mjs is stale.
  it.each<[string, string[], Record<string, string>]>([
    ["pnpm install --ignore-pnpmfile", ["install", "--ignore-pnpmfile"], {}],
    ["pnpm --config.ignore-pnpmfile=true exec", ["--config.ignore-pnpmfile=true", "exec", "node", "entry.mjs"], {}],
    ["pnpm_config_ignore_pnpmfile=true pnpm exec", ["exec", "node", "entry.mjs"], { pnpm_config_ignore_pnpmfile: "true" }],
    ["pnpm_config_pnpmfile=<other> pnpm exec", ["exec", "node", "entry.mjs"], { pnpm_config_pnpmfile: "/dev/null" }],
  ])("%s skips the guard and discloses the canary", async (_mode, args, config) => {
    const leaked = await launch("pnpm", args, { NODE_DEBUG: "child_process", ...config }, projects.bypass);
    expect(leaked.stderr).toContain(CANARY);
  });

  // epic-builder-web/ is its own pnpm workspace root, so pnpm there never loads the root file.
  // When someone guards it, this flips and the "Not covered" list must lose that entry.
  // verify-deps-before-run is off so pnpm does not install that app's dependencies first (a network
  // install inside the test budget); the disclosure is pnpm's own spawn of node either way.
  it.each<[string, string[], string]>([
    ["cd epic-builder-web && pnpm exec", [], join(ROOT, "epic-builder-web")],
    ["pnpm -C epic-builder-web exec", ["-C", "epic-builder-web"], ROOT],
  ])("%s never loads the root .pnpmfile.mjs and discloses the canary", async (_mode, prefix, cwd) => {
    const leaked = await launch("pnpm", [...prefix, "exec", "node", "-e", "0"], { NODE_DEBUG: "child_process", pnpm_config_verify_deps_before_run: "false" }, cwd);
    expect(leaked.stderr).not.toContain("refusing to start");
    expect(leaked.stderr).toContain(CANARY);
  });

  // Disclosed residual: Node applies NODE_OPTIONS to pnpm's own process before the hook can run.
  // The hook still refuses before pnpm's first spawn, but these side effects have already happened.
  it("NODE_OPTIONS still acts on pnpm itself first: --inspect opens a debugger and --cpu-prof writes a profile before the refusal", async () => {
    const inspected = await launch("pnpm", ["exec", "node", "entry.mjs"], { NODE_OPTIONS: "--inspect=0" }, projects.guarded);
    expect(inspected).toMatchObject({ code: 78, stdout: "" });
    expect(inspected.stderr).toMatch(/^Debugger listening on ws:\/\/127\.0\.0\.1:\d+\//);
    expect(inspected.stderr.endsWith(pnpmRefusal("NODE_OPTIONS"))).toBe(true);
    const profiled = await launch("pnpm", ["exec", "node", "entry.mjs"], { NODE_OPTIONS: "--cpu-prof" }, projects.guarded);
    expect(profiled).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("NODE_OPTIONS") });
    expect(readNamesSafe(projects.guarded).filter((name) => name.endsWith(".cpuprofile"))).toHaveLength(1);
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

// The launcher (sh), the in-process layer (src/launch-diagnostics.ts) and the pnpm hook
// (.pnpmfile.mjs, GitLab #1459) must give one verdict. The hook is imported by a plain Node process
// with the setting placed in process.env after start: launched through pnpm, Node would act on
// rows like --inspect-brk in pnpm's own process first (it halts there), which is not the hook's
// verdict. Real pnpm launches are pinned in the pnpm describe blocks above.
describe("tools/harvey-tsx, src/launch-diagnostics.ts and .pnpmfile.mjs refuse exactly the same settings (GitLab #1359, #1459)", () => {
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
    const hook = await launch(process.execPath, ["--input-type=module", "-e", "Object.assign(process.env, JSON.parse(process.argv[1])); await import(process.argv[2]);", JSON.stringify(diagnostics), pathToFileURL(PNPMFILE).href], {});
    if (verdict === null) {
      expect(shell.code, shell.stderr.slice(0, 400)).toBe(0);
      expect(shell.stdout).toContain(ENTRY);
      expect(hook).toEqual({ code: 0, stdout: "", stderr: "" });
    } else {
      expect(shell.code).toBe(78);
      expect(shell.stderr).toContain(`refusing to start: ${verdict} can disclose`);
      expect(hook).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal(verdict) });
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
