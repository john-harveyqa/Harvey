// GitLab #1359: inherited Node diagnostic settings disclose the environment through the launcher,
// before any Harvey module runs. These tests drive real launcher processes with a minimal
// environment and a synthetic canary the fixture module never reads. They prove tools/harvey-tsx
// refuses before the first Node process exists, that the root .pnpmfile.mjs refuses before pnpm's
// first spawn (GitLab #1459), that removing either guard reproduces the disclosure, and they pin
// which launch modes remain unguarded, so a stale table turns this file red.
// Scope: launcher diagnostics only. This is not target-process environment approval
// (audit-readiness-authority) and not client-artifact validation.
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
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

interface Outcome { code: number | null; stdout: string; stderr: string; signal?: string }
// pnpm on PATH is Corepack's shim. With HOME pointed at scratch it would download pnpm on every run
// and print a notice; pointing it at the existing Corepack cache keeps runs offline and quiet.
const COREPACK_HOME = process.env.COREPACK_HOME ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "node/corepack");
function launch(file: string, args: string[], diagnostics: Record<string, string>, cwd = scratch, timeout = 30_000): Promise<Outcome> {
  // Minimal environment: PATH to find node, the canary, and only the diagnostic setting under test.
  // NODE_OPTIONS hands on the test-deps tracer (GitLab #4151); a row that sets its own replaces it.
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: scratch, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "", ...(file === "pnpm" ? { COREPACK_HOME } : {}), SYNTHETIC_PRIVATE_VALUE: CANARY, ...diagnostics };
  // stderr goes to a file, not a pipe. MEASURED 2026-10-30 on node:24.19.0-bookworm (GitLab CI's
  // light:verify, pipeline 3010448944): a diagnostic report written to stderr when stderr is a
  // Node-parent socketpair (execFile's capture) is cut short at a random length (740-2317 of ~11000
  // bytes, with or without pnpm), so the environment section never arrived and a leak read as none.
  // To a file, as to a terminal, log file or shell pipe, the whole report arrives (3/3 runs).
  const stderrPath = join(scratch, `stderr-${process.hrtime.bigint()}`);
  const stderrFd = openSync(stderrPath, "w");
  return new Promise((resolve) => {
    let done = false;
    const finish = (code: number | null, signal: string | null): void => {
      if (done) return;
      done = true;
      const stderr = readFileSync(stderrPath, "utf8");
      rmSync(stderrPath, { force: true });
      // A cold Corepack cache prints this one notice before pnpm starts; it carries no environment.
      resolve({ code, stdout, stderr: stderr.replace(/^! Corepack is about to download \S+\n/, ""), ...(signal ? { signal } : {}) });
    };
    let stdout = "";
    // stdin stays an open pipe, as under execFile; a timeout sends SIGTERM, as under execFile.
    const child = spawn(file, args, { env, cwd, timeout, stdio: ["pipe", "pipe", stderrFd] });
    closeSync(stderrFd);
    child.stdout?.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; });
    child.on("error", () => finish(null, null));
    child.on("close", (code, signal) => finish(code, signal));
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
    // GitLab #1460: deny by default, so flags outside the diagnostic families are refused too.
    ["NODE_OPTIONS", "--tls-keylog=/dev/null"],
    ["NODE_OPTIONS", "--abort_on_uncaught_exception"],
    ["NODE_OPTIONS", "--max-old-space-size=4096 --perf-basic-prof"],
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
    // The launcher names its own tree's tsconfig.json to tsx (GitLab #2321), and tsx refuses one that is missing.
    writeFileSync(join(copy, "tsconfig.json"), readFileSync(join(ROOT, "tsconfig.json")));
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

// GitLab #1458: an operator follows the launch text a CLI prints or a source comment shows. Every
// `pnpm exec tsx src/cli/…` left in non-test source must be a RECORD of a past command (a measurement,
// a recorded falsifier, a provenance string) and say so; guidance names tools/harvey-tsx. A record
// has a dated shape BEFORE the command on its line: "MEASURED <yyyy-mm-dd> … `pnpm exec tsx …`" (any
// case, RE-MEASURED too), or a comment line opening with "FALSIFIER:" (a recorded reason's falsifier,
// which src/recorded-reasons.ts runs verbatim). A bare "measured" or "falsifier" anywhere on the line
// is not a record: that let a usage string through for containing the word.
const UNGUARDED_LAUNCH_TEXT = "pnpm exec tsx src/cli/";
const RECORDED_COMMANDS: readonly { file: string; fragment: string; reason: string }[] = [
  { file: "src/cli/run-audit.ts", fragment: "recordExecutions(", reason: "the execution log's recorded command, provenance not guidance" },
  { file: "src/audit-runners.ts", fragment: "ranFromPass(pass.artifact", reason: "provenance label of an operator-supplied pass artifact" },
  { file: "src/audit-runners.ts", fragment: "const command = `pnpm exec tsx src/cli/hotspot-scan.ts", reason: "records the argv ctx.exec runs on the line above" },
  { file: "src/scored-gates.ts", fragment: "`pnpm exec tsx src/cli/<gate>.ts` command", reason: "documents the command shape the gate parser recognises" },
  { file: "src/scan/calibration/owasp-nodejs.entries.ts", fragment: "re-measured via `pnpm exec tsx src/cli/validate-calibration.ts` after each rule landed", reason: "how a past recall re-measurement was taken (#1200-#1203)" },
];
function unguardedLaunchText(file: string, text: string): string[] {
  return text.split("\n").flatMap((line, index) => {
    if (!line.includes(UNGUARDED_LAUNCH_TEXT)) return [];
    const before = line.slice(0, line.indexOf(UNGUARDED_LAUNCH_TEXT));
    if (/\bmeasured\b\D{0,40}\d{4}-\d{2}-\d{2}/i.test(before) || /^\s*(?:\/\/|\*)\s*FALSIFIER:/.test(before)) return [];
    if (RECORDED_COMMANDS.some((row) => row.file === file && line.includes(row.fragment))) return [];
    return [`${file}:${index + 1}`];
  });
}

describe("operator-facing launch text names tools/harvey-tsx (GitLab #1458)", () => {
  it("no usage string, header comment or guidance in non-test source names pnpm exec tsx src/cli/", () => {
    const files = readRecursiveSafe(join(ROOT, "src")).filter((path) => /\.(ts|tsx|mts|mjs|cjs|js)$/.test(path) && !/\.test\.tsx?$/.test(path));
    expect(files.length).toBeGreaterThan(500);
    expect(files.flatMap((path) => unguardedLaunchText(`src/${path}`, readFileSync(join(ROOT, "src", path), "utf8")))).toEqual([]);
    // Every recorded exception still matches a line, so a stale row never hides a new hit.
    for (const row of RECORDED_COMMANDS) expect(readFileSync(join(ROOT, row.file), "utf8"), row.file).toContain(row.fragment);
  });

  it("fails on a new usage string or header comment, and spares records and the guarded launcher", () => {
    expect(unguardedLaunchText("src/cli/new.ts", 'console.error("usage: pnpm exec tsx src/cli/new.ts <dir>");')).toEqual(["src/cli/new.ts:1"]);
    expect(unguardedLaunchText("src/cli/new.ts", "#!/usr/bin/env node\n//   pnpm exec tsx src/cli/new.ts --json")).toEqual(["src/cli/new.ts:2"]);
    expect(unguardedLaunchText("src/audit-runners.ts", 'const ran = "pnpm exec tsx src/cli/pentest.ts";')).toEqual(["src/audit-runners.ts:1"]);
    expect(unguardedLaunchText("src/cli/new.ts", "// MEASURED 2026-10-30 via `pnpm exec tsx src/cli/new.ts`")).toEqual([]);
    expect(unguardedLaunchText("src/cli/new.ts", "//    FALSIFIER: test -f x || exit 127; pnpm exec tsx src/cli/new.ts --count")).toEqual([]);
    // The words alone are not a record: guidance that mentions them, or a date AFTER the command.
    expect(unguardedLaunchText("src/cli/new.ts", 'console.error("usage: pnpm exec tsx src/cli/new.ts (measured, provenance, falsifier)");')).toEqual(["src/cli/new.ts:1"]);
    expect(unguardedLaunchText("src/cli/new.ts", '+ "Falsifier for the convention: `pnpm exec tsx src/cli/new.ts`"')).toEqual(["src/cli/new.ts:1"]);
    expect(unguardedLaunchText("src/cli/new.ts", "// run `pnpm exec tsx src/cli/new.ts`, MEASURED 2026-10-30")).toEqual(["src/cli/new.ts:1"]);
    expect(unguardedLaunchText("src/cli/new.ts", 'console.error("usage: tools/harvey-tsx src/cli/new.ts <dir>");')).toEqual([]);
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

  // GitLab #1572, against the real repository: the inherited setting pnpm turns into the child's
  // NODE_OPTIONS. The per-source rows and their failing direction run in throwaway projects below.
  it.each((["exec", "run"] as const).flatMap((mode) => [
    [mode, "pnpm_config_node_options", REPORT_TO_STDERR], [mode, "PNPM_CONFIG_NODE_OPTIONS", "--tls-keylog=/dev/null"],
  ] as const))("pnpm %s with %s=%j exits 78 through updateConfig with no canary", async (mode, name, value) => {
    const refused = await launch("pnpm", [...modes[mode]], { [name]: value }, ROOT);
    expect(refused).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("pnpm nodeOptions") });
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
    writeFileSync(join(dir, "throws.mjs"), `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); throw new Error("fixture uncaught");`);
    const pointed = pnpmfile
      .replace('"./src/launch-diagnostics.ts"', JSON.stringify(pathToFileURL(join(ROOT, "src/launch-diagnostics.ts")).href))
      .replace('"./src/symlinked-modules-guard.ts"', JSON.stringify(pathToFileURL(join(ROOT, "src/symlinked-modules-guard.ts")).href));
    if (pointed === pnpmfile) throw new Error(".pnpmfile.mjs no longer imports ./src/launch-diagnostics.ts; update this harness");
    writeFileSync(join(dir, ".pnpmfile.mjs"), pointed);
    return dir;
  };
  const unguardedSource = source.replace("if (unsafe !== null) refuse(unsafe);", "");
  // GitLab #1572: only the nodeOptions refusal removed; the NODE_* refusal above it stays.
  const unguardedConfigSource = source.replace('if (unsafeNodeOption(config.nodeOptions) !== null) refuse("pnpm nodeOptions");', "");
  const projects = { guarded: project("guarded", source), unguarded: project("unguarded", unguardedSource), unguardedConfig: project("unguarded-config", unguardedConfigSource), bypass: project("bypass", source) };

  beforeAll(async () => {
    expect(unguardedSource).not.toBe(source);
    expect(unguardedConfigSource).not.toBe(source);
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

  // GitLab #1572: pnpm hands its nodeOptions setting to the child as NODE_OPTIONS, past the
  // NODE_OPTIONS check. One row per source pnpm 11 reads (MEASURED), each with the synthetic canary:
  // the committed file refuses through updateConfig, and the copy without only that refusal prints
  // the canary in the child's diagnostic report.
  type Source = (dir: string) => { args?: string[]; env?: Record<string, string>; cleanup?: () => void };
  const NODE_OPTIONS_SOURCES: [string, Source][] = [
    ["pnpm_config_node_options", () => ({ env: { pnpm_config_node_options: REPORT_TO_STDERR } })],
    ["PNPM_CONFIG_NODE_OPTIONS", () => ({ env: { PNPM_CONFIG_NODE_OPTIONS: REPORT_TO_STDERR } })],
    ["--config.node-options=", () => ({ args: [`--config.node-options=${REPORT_TO_STDERR}`] })],
    ["pnpm-workspace.yaml nodeOptions", (dir) => {
      const file = join(dir, "pnpm-workspace.yaml");
      expect(readNamesSafe(dir)).not.toContain("pnpm-workspace.yaml");
      writeFileSync(file, `nodeOptions: ${JSON.stringify(REPORT_TO_STDERR)}\n`);
      return { cleanup: () => rmSync(file) };
    }],
    ["global config.yaml nodeOptions", () => {
      const config = mkdtempSync(join(scratch, "xdg-"));
      mkdirSync(join(config, "pnpm"));
      writeFileSync(join(config, "pnpm", "config.yaml"), `nodeOptions: ${JSON.stringify(REPORT_TO_STDERR)}\n`);
      return { env: { XDG_CONFIG_HOME: config }, cleanup: () => rmSync(config, { recursive: true }) };
    }],
  ];
  const withSource = async (source: Source, dir: string): Promise<Outcome> => {
    const { args = [], env = {}, cleanup } = source(dir);
    try {
      return await launch("pnpm", [...args, "exec", "node", "throws.mjs"], env, dir);
    } finally {
      cleanup?.();
    }
  };

  it.each(NODE_OPTIONS_SOURCES)("pnpm nodeOptions from %s: the committed file refuses, and the copy without that refusal prints the canary", async (_source, source) => {
    const refused = await withSource(source, projects.guarded);
    expect(refused).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("pnpm nodeOptions") });
    const leaked = await withSource(source, projects.unguardedConfig);
    // A changed workspace or global config makes pnpm re-verify the install first; its progress
    // lines precede the entry marker.
    expect(leaked.stdout.endsWith(`${ENTRY}\n`), leaked.stdout).toBe(true);
    expect(leaked.stderr).toContain(CANARY);
  });

  it("a safe pnpm nodeOptions still runs the child under it", async () => {
    const ok = await withSource(() => ({ env: { pnpm_config_node_options: "--max-old-space-size=4096 --no-warnings" } }), projects.guarded);
    expect(ok).toMatchObject({ code: 1, stdout: `${ENTRY}\n` });
    expect(ok.stderr).toContain("fixture uncaught");
    expect(ok.stderr).not.toContain(CANARY);
  });

  // pnpm 11 does not read `node-options` from any .npmrc (MEASURED: the child gets no NODE_OPTIONS),
  // so there is nothing to refuse. If pnpm starts reading it, updateConfig refuses it like the rows
  // above and this row turns red: move .npmrc into NODE_OPTIONS_SOURCES.
  // Each file also carries a `registry` line as a control, so no row passes merely because pnpm
  // never opened the file. MEASURED 2026-10-30 (pnpm 11.1.3 as pinned here, and 11.18.0): the project and
  // user .npmrc are read; the legacy global rc `$XDG_CONFIG_HOME/pnpm/rc` is not read at all (pnpm
  // 11's global file is config.yaml, guarded above), nor is npm's global npmrc. If pnpm starts
  // reading the global rc, its control turns red: re-measure its node-options line.
  it.each([["project", true], ["user", true], ["global", false]] as const)("a %s .npmrc node-options line never reaches the child (file read by pnpm: %s)", async (where, read) => {
    const xdg = join(scratch, "xdg-global-rc");
    mkdirSync(join(xdg, "pnpm"), { recursive: true });
    const npmrc = where === "project" ? join(projects.guarded, ".npmrc") : where === "user" ? join(scratch, ".npmrc") : join(xdg, "pnpm", "rc");
    const probe = `https://${where}-rc-probe.invalid/`;
    writeFileSync(npmrc, `registry=${probe}\nnode-options=${REPORT_TO_STDERR}\n`);
    try {
      const env: Record<string, string> = where === "global" ? { XDG_CONFIG_HOME: xdg } : {};
      const registry = await launch("pnpm", ["config", "get", "registry"], env, projects.guarded);
      expect(registry.stdout.trim() === probe, JSON.stringify(registry)).toBe(read);
      const outcome = await launch("pnpm", ["exec", "node", "throws.mjs"], env, projects.guarded);
      expect(outcome).toMatchObject({ code: 1, stdout: `${ENTRY}\n` });
      expect(outcome.stderr).not.toContain("refusing to start");
      expect(outcome.stderr).not.toContain(CANARY);
    } finally {
      rmSync(npmrc);
    }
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

// GitLab #1460: disclosure flags outside the diagnostic families, and Node options that reach Node
// without NODE_OPTIONS. Each refusal is a real process with the synthetic canary or a real secret,
// beside the same launch without the refusal disclosing it.
describe("keylog, abort and command-line Node options are refused by both layers (GitLab #1460)", () => {
  const tsx = join(ROOT, "node_modules/.bin/tsx");
  const harveyTsxRefusal = (name: string): string =>
    `harvey-tsx: refusing to start: ${name} can disclose inherited environment or child I/O before Harvey runs (GitLab #1359). Unset it and retry.\n`;
  const syncStdio = JSON.stringify(join(ROOT, "src/cli/sync-stdio.ts"));
  const fresh = (name: string, body: string): string => {
    const path = join(scratch, `${name}-${process.hrtime.bigint()}.ts`);
    writeFileSync(path, body);
    return path;
  };
  // A TLS-PSK handshake on loopback needs no certificate. The client prints the session secret it
  // negotiated, so a test can show the keylog file holds exactly that secret.
  const tlsFixture = (withSyncStdio: boolean): string => fresh(`tls-${withSyncStdio ? "guarded" : "bare"}`, [
    withSyncStdio ? `import ${syncStdio};` : "",
    'import { connect, createServer } from "node:tls";',
    `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n");`,
    'const key = Buffer.from("harvey-1460-synthetic-psk"); const tls = { ciphers: "PSK-AES128-GCM-SHA256", minVersion: "TLSv1.2" as const, maxVersion: "TLSv1.2" as const };',
    'const server = createServer({ ...tls, pskCallback: () => key }, (socket) => socket.end("ok"));',
    "server.listen(0, \"127.0.0.1\", () => {",
    "  const client = connect({ ...tls, host: \"127.0.0.1\", port: (server.address() as { port: number }).port, checkServerIdentity: () => undefined, pskCallback: () => ({ psk: key, identity: \"fixture\" }) });",
    '  client.on("keylog", (line) => process.stdout.write(`KEYLOG ${line.toString("utf8")}`));',
    '  client.on("data", () => { client.end(); server.close(); });',
    "});",
  ].join("\n"));
  const throwing = (withSyncStdio: boolean): string => fresh(`throws-${withSyncStdio ? "guarded" : "bare"}`, `${withSyncStdio ? `import ${syncStdio};\n` : ""}process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); throw new Error("fixture uncaught");`);
  const keylogPath = (): string => join(scratch, `keylog-${process.hrtime.bigint()}.txt`);
  const secretOf = (stdout: string): string => {
    const secret = /^KEYLOG (CLIENT_RANDOM [0-9a-f]+ [0-9a-f]+)$/m.exec(stdout)?.[1];
    if (secret === undefined) throw new Error(`fixture negotiated no TLS session: ${stdout}`);
    return secret;
  };

  it("NODE_OPTIONS=--tls-keylog: without a refusal the file receives the TLS session secret; tools/harvey-tsx and the in-process layer refuse and no file appears", async () => {
    const leakedFile = keylogPath();
    const leaked = await launch(tsx, [tlsFixture(false)], { NODE_OPTIONS: `--tls-keylog=${leakedFile}` });
    expect(leaked.code, leaked.stderr).toBe(0);
    expect(readFileSync(leakedFile, "utf8")).toContain(secretOf(leaked.stdout));

    const launcherFile = keylogPath();
    const refused = await launch(LAUNCHER, [tlsFixture(false)], { NODE_OPTIONS: `--tls-keylog=${launcherFile}` });
    expect(refused).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("NODE_OPTIONS") });
    expect(readNamesSafe(scratch)).not.toContain(launcherFile.slice(scratch.length + 1));

    const inProcessFile = keylogPath();
    const inProcess = await launch(tsx, [tlsFixture(true)], { NODE_OPTIONS: `--tls-keylog=${inProcessFile}` });
    expect(inProcess).toMatchObject({ code: 78, stdout: "" });
    expect(inProcess.stderr).toContain("harvey: refusing to run: NODE_OPTIONS can disclose");
    expect(readNamesSafe(scratch)).not.toContain(inProcessFile.slice(scratch.length + 1));
  });

  it("node --tls-keylog=<file> --import tsx: the in-process layer refuses it from process.execArgv, and without sync-stdio the file receives the secret", async () => {
    const leakedFile = keylogPath();
    const leaked = await launch(process.execPath, [`--tls-keylog=${leakedFile}`, "--import", "tsx", tlsFixture(false)], {}, ROOT);
    expect(leaked.code, leaked.stderr).toBe(0);
    expect(readFileSync(leakedFile, "utf8")).toContain(secretOf(leaked.stdout));

    const refusedFile = keylogPath();
    const refused = await launch(process.execPath, [`--tls-keylog=${refusedFile}`, "--import", "tsx", tlsFixture(true)], {}, ROOT);
    expect(refused).toEqual({ code: 78, stdout: "", stderr: "harvey: refusing to run: Node command-line option --tls-keylog can disclose environment values, keys or memory (GitLab #1460). Remove it and launch through tools/harvey-tsx.\n" });
    expect(readNamesSafe(scratch)).not.toContain(refusedFile.slice(scratch.length + 1));
  });

  it("an inline script (`node --import tsx --input-type=module -e …`) and tsx's own preloads pass the execArgv rule", async () => {
    const script = `await import(${syncStdio}); process.stdout.write(${JSON.stringify(ENTRY)} + "\\n");`;
    const inline = await launch(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {}, ROOT);
    expect(inline).toEqual({ code: 0, stdout: `${ENTRY}\n`, stderr: "" });
    const viaTsx = await launch(tsx, [fresh("plain", `import ${syncStdio};\nprocess.stdout.write(${JSON.stringify(ENTRY)} + "\\n");`)], {});
    expect(viaTsx).toEqual({ code: 0, stdout: `${ENTRY}\n`, stderr: "" });
  });

  it("node --report-uncaught-exception --report-filename=stderr --import tsx: refused from process.execArgv; without sync-stdio the report prints the canary", async () => {
    const flags = ["--report-uncaught-exception", "--report-filename=stderr", "--import", "tsx"];
    const leaked = await launch(process.execPath, [...flags, throwing(false)], {}, ROOT);
    expect(leaked.stdout).toBe(`${ENTRY}\n`);
    expect(leaked.stderr).toContain(CANARY);
    const refused = await launch(process.execPath, [...flags, throwing(true)], {}, ROOT);
    expect(refused).toEqual({ code: 78, stdout: "", stderr: "harvey: refusing to run: Node command-line option --report-uncaught-exception can disclose environment values, keys or memory (GitLab #1460). Remove it and launch through tools/harvey-tsx.\n" });
  });

  // A copy of the launcher with one line removed, in a scratch tree whose node_modules is the real one.
  const launcherWithout = (name: string, line: RegExp): string => {
    const copy = join(scratch, `${name}-${process.hrtime.bigint()}`);
    mkdirSync(join(copy, "tools"), { recursive: true });
    symlinkSync(join(ROOT, "node_modules"), join(copy, "node_modules"));
    writeFileSync(join(copy, "tsconfig.json"), readFileSync(join(ROOT, "tsconfig.json")));
    const source = readFileSync(LAUNCHER, "utf8");
    const edited = source.replace(line, "");
    expect(edited).not.toBe(source);
    writeFileSync(join(copy, "tools/harvey-tsx"), edited);
    chmodSync(join(copy, "tools/harvey-tsx"), 0o755);
    return join(copy, "tools/harvey-tsx");
  };

  it("tools/harvey-tsx refuses options before the script, which tsx hands to Node; the launcher without that check prints the canary", async () => {
    const flags = ["--report-uncaught-exception", "--report-filename=stderr"];
    const refused = await launch(LAUNCHER, [...flags, throwing(false)], {});
    expect(refused).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("option --report-uncaught-exception before the script") });
    // Both first-argument checks go: a leading option is also "not a script path".
    const leaked = await launch(launcherWithout("no-option-check", /^ {2}(?:-\*|\*)\) refuse .*$/gm), [...flags, throwing(false)], {});
    expect(leaked.stdout).toBe(`${ENTRY}\n`);
    expect(leaked.stderr).toContain(CANARY);
  });

  // tsx's `watch` subcommand takes Node options after it, so a refusal keyed on a leading `-` missed
  // it. Anything but a script path first is refused. Without the check, watch runs the script, the
  // report prints the canary, and watch keeps waiting for changes until the short timeout ends it.
  it("tools/harvey-tsx refuses `watch` and any first argument that is not a script; the launcher without that check prints the canary", async () => {
    const watch = ["watch", "--report-uncaught-exception", "--report-filename=stderr", throwing(false)];
    expect(await launch(LAUNCHER, watch, {})).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("first argument 'watch' (not a script path)") });
    expect(await launch(LAUNCHER, [], {})).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("first argument '' (not a script path)") });
    expect(await launch(LAUNCHER, ["src/cli/run-audit", "x"], {})).toMatchObject({ code: 78, stdout: "" });
    const leaked = await launch(launcherWithout("no-script-check", /^ {2}\*\) refuse "first argument .*$/m), watch, {}, scratch, 8_000);
    expect(leaked.stdout).toContain(ENTRY);
    expect(leaked.stderr).toContain(CANARY);
  });

  // An allowed flag can still abort Node: --max-old-space-size makes an out-of-memory crash a SIGABRT,
  // which dumps core where cores are enabled, and a core holds the environment. The launcher sets the
  // core limit to 0 before tsx starts; a shell the script spawns reports the inherited soft and hard
  // limits. The HARD limit goes to 0 too, so no descendant can raise it again. That also reaches this
  // test: `pnpm test:select` runs vitest under tools/harvey-tsx, so here the caller raises only to the
  // hard limit it holds. Under the gate that is 0 and the copy's half proves nothing, but removing
  // the line also removes it from the outer launcher, the hard limit is no longer 0, and the
  // committed-launcher half fails.
  const callerHardCore = execFileSync("/bin/sh", ["-c", "ulimit -Hc"], { encoding: "utf8" }).trim();
  const raiseCoreLimit = 'ulimit -c "$(ulimit -Hc)" && exec "$@"';
  it(`tools/harvey-tsx runs the script with core dumps off, soft and hard, even when the caller raised the limit (caller hard limit: ${callerHardCore})`, async () => {
    const reportLimit = fresh("core-limit", 'import { execFileSync } from "node:child_process";\nprocess.stdout.write(execFileSync("/bin/sh", ["-c", "echo $(ulimit -Sc) $(ulimit -Hc)"], { encoding: "utf8" }));');
    const raised = (launcher: string) => launch("/bin/sh", ["-c", raiseCoreLimit, "sh", launcher, reportLimit], {});
    expect(await raised(LAUNCHER)).toEqual({ code: 0, stdout: "0 0\n", stderr: "" });
    expect(await raised(launcherWithout("no-core-limit", /^ulimit -c 0$/m))).toEqual({ code: 0, stdout: `${callerHardCore} ${callerHardCore}\n`, stderr: "" });
  });

  it("--abort-on-uncaught-exception: without a refusal the process aborts on a signal (the core dump path); both layers refuse it first", async () => {
    // Launched as plain Node so the abort signal reaches this test (the tsx CLI turns it into exit 134).
    const leaked = await launch(process.execPath, ["--import", "tsx", throwing(false)], { NODE_OPTIONS: "--abort-on-uncaught-exception" }, ROOT);
    expect(leaked.stdout).toBe(`${ENTRY}\n`);
    expect(leaked.signal, JSON.stringify(leaked)).toMatch(/^SIG(ABRT|TRAP|ILL)$/);
    const refused = await launch(LAUNCHER, [throwing(false)], { NODE_OPTIONS: "--abort-on-uncaught-exception" });
    expect(refused).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("NODE_OPTIONS") });
    const inProcess = await launch(tsx, [throwing(true)], { NODE_OPTIONS: "--abort-on-uncaught-exception" });
    expect(inProcess).toMatchObject({ code: 78, stdout: "" });
    const argv = await launch(process.execPath, ["--abort-on-uncaught-exception", "--import", "tsx", throwing(true)], {}, ROOT);
    expect(argv).toMatchObject({ code: 78, stdout: "" });
    expect(argv.stderr).toContain("Node command-line option --abort-on-uncaught-exception");
  });

  // The core file itself. Linux with core_pattern `core` writes it into the crashing process's cwd;
  // that is the CI job container (MEASURED 2026-10-30 on the gitlab-ci Colima VM: core_pattern
  // `core`, core limit unlimited, a 321 MB core holding the canary). macOS writes cores only into a
  // root-owned /cores, so there is no file to read there and this one row is skipped by name. It is
  // skipped by name too where the caller's hard core limit is 0 (any run under tools/harvey-tsx, the
  // gate's `pnpm test:select` included): no core can be written there, with or without a refusal.
  const corePattern = process.platform === "linux" ? readFileSync("/proc/sys/kernel/core_pattern", "utf8").trim() : `none on ${process.platform}`;
  it.runIf(corePattern === "core" && callerHardCore !== "0")(`--abort-on-uncaught-exception writes a core holding the canary without a refusal, and none with it, nor from an out-of-memory abort under an allowed flag (core_pattern: ${corePattern}, caller hard limit: ${callerHardCore})`, async () => {
    const throwsMjs = join(scratch, "throws-core.mjs");
    writeFileSync(throwsMjs, `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); throw new Error("fixture uncaught");`);
    const inFreshDir = async (file: string, args: string[], diagnostics: Record<string, string>): Promise<{ outcome: Outcome; cores: string[] }> => {
      const dir = mkdtempSync(join(scratch, "core-"));
      const outcome = await launch("/bin/sh", ["-c", raiseCoreLimit, "sh", file, ...args], diagnostics, dir);
      return { outcome, cores: readNamesSafe(dir).filter((name) => name.startsWith("core")).map((name) => join(dir, name)) };
    };
    const leaked = await inFreshDir(process.execPath, [throwsMjs], { NODE_OPTIONS: "--abort-on-uncaught-exception" });
    expect(leaked.cores, JSON.stringify(leaked.outcome)).toHaveLength(1);
    expect(readFileSync(leaked.cores[0]!).includes(CANARY)).toBe(true);
    rmSync(leaked.cores[0]!);
    const refused = await inFreshDir(LAUNCHER, [throwing(false)], { NODE_OPTIONS: "--abort-on-uncaught-exception" });
    expect(refused.outcome).toEqual({ code: 78, stdout: "", stderr: harveyTsxRefusal("NODE_OPTIONS") });
    expect(refused.cores).toEqual([]);
    const inProcess = await inFreshDir(tsx, [throwing(true)], { NODE_OPTIONS: "--abort-on-uncaught-exception" });
    expect(inProcess.outcome).toMatchObject({ code: 78, stdout: "" });
    expect(inProcess.cores).toEqual([]);
    // An allowed flag reaches the same abort: an out-of-memory crash under --max-old-space-size. The
    // launcher's `ulimit -c 0` leaves no core; the copy without that line writes one with the canary.
    const oom = fresh("oom", `process.stdout.write(${JSON.stringify(ENTRY)} + "\\n"); const held: number[][] = []; for (;;) held.push(new Array(1e5).fill(1));`);
    const limited = { NODE_OPTIONS: "--max-old-space-size=32" };
    const guardedOom = await inFreshDir(LAUNCHER, [oom], limited);
    expect(guardedOom.outcome.stdout, JSON.stringify(guardedOom.outcome).slice(-400)).toBe(`${ENTRY}\n`);
    expect(guardedOom.outcome.code).not.toBe(0);
    expect(guardedOom.cores).toEqual([]);
    const unlimitedOom = await inFreshDir(launcherWithout("oom-core", /^ulimit -c 0$/m), [oom], limited);
    expect(unlimitedOom.cores, JSON.stringify(unlimitedOom.outcome).slice(-400)).toHaveLength(1);
    expect(readFileSync(unlimitedOom.cores[0]!).includes(CANARY)).toBe(true);
    rmSync(unlimitedOom.cores[0]!);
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
    // GitLab #1460: deny by default. Keylog, abort and perf-map flags are refused; preloads in every
    // spelling, negations of allowed flags and option values that look like nothing are allowed.
    { NODE_OPTIONS: "--tls-keylog=/dev/null" }, { NODE_OPTIONS: '"--tls_keylog=/dev/null"' },
    { NODE_OPTIONS: "--abort-on-uncaught-exception" }, { NODE_OPTIONS: "--perf-basic-prof" },
    { NODE_OPTIONS: "--redirect-warnings=/dev/null" }, { NODE_OPTIONS: "--openssl-config=/dev/null" },
    { NODE_OPTIONS: "--no-inspect" }, { NODE_OPTIONS: "--no-warnings --no_deprecation" },
    { NODE_OPTIONS: `-r ${preload} --import ${pathToFileURL(preload).href} --conditions=development` },
  ])("%j", async (diagnostics) => {
    const verdict = unsafeNodeDiagnostic(diagnostics);
    const shell = await launch(LAUNCHER, [fixture, "0"], diagnostics);
    const hook = await launch(process.execPath, ["--input-type=module", "-e", "Object.assign(process.env, JSON.parse(process.argv[1])); await import(process.argv[2]);", JSON.stringify(diagnostics), pathToFileURL(PNPMFILE).href], {});
    // GitLab #1572: the same value as pnpm's nodeOptions setting, through the hook pnpm calls.
    const config = await launch(process.execPath, ["--input-type=module", "-e", "const { hooks } = await import(process.argv[2]); hooks.updateConfig({ nodeOptions: process.argv[1] });", "--", diagnostics.NODE_OPTIONS ?? "", pathToFileURL(PNPMFILE).href], {});
    if (verdict === null) {
      expect(shell.code, shell.stderr.slice(0, 400)).toBe(0);
      expect(shell.stdout).toContain(ENTRY);
      expect(hook).toEqual({ code: 0, stdout: "", stderr: "" });
    } else {
      expect(shell.code).toBe(78);
      expect(shell.stderr).toContain(`refusing to start: ${verdict} can disclose`);
      expect(hook).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal(verdict) });
    }
    if (verdict === "NODE_OPTIONS") expect(config).toEqual({ code: 78, stdout: "", stderr: pnpmRefusal("pnpm nodeOptions") });
    else expect(config).toEqual({ code: 0, stdout: "", stderr: "" });
  });

  // Discovery, not a sample: every flag this Node accepts in NODE_OPTIONS, plain and `_`-spelled,
  // gets one verdict from the shell list and the TypeScript list. A flag added to one list only, or
  // a new Node flag, would otherwise pass one layer and fail the other. tsx is stubbed so each row costs one
  // sh process: the guard decides before tsx would run either way.
  it("agree on every flag in process.allowedNodeEnvironmentFlags, and the shell allowlist names only real flags", async () => {
    const stub = join(scratch, "stub-launcher");
    mkdirSync(join(stub, "tools"), { recursive: true });
    mkdirSync(join(stub, "node_modules/.bin"), { recursive: true });
    writeFileSync(join(stub, "tools/harvey-tsx"), readFileSync(LAUNCHER));
    writeFileSync(join(stub, "node_modules/.bin/tsx"), "#!/bin/sh\nexit 0\n");
    chmodSync(join(stub, "tools/harvey-tsx"), 0o755);
    chmodSync(join(stub, "node_modules/.bin/tsx"), 0o755);
    const flags = [...process.allowedNodeEnvironmentFlags].flatMap((flag) => flag.startsWith("--") ? [flag, `--${flag.slice(2).replace(/-/g, "_")}`] : [flag]);
    expect(flags.length).toBeGreaterThan(400);
    const disagreements: string[] = [];
    let refused = 0;
    for (let start = 0; start < flags.length; start += 16) {
      await Promise.all(flags.slice(start, start + 16).map(async (flag) => {
        const typescript = unsafeNodeDiagnostic({ NODE_OPTIONS: flag }) === "NODE_OPTIONS";
        const shell = await launch(join(stub, "tools/harvey-tsx"), ["x.ts"], { NODE_OPTIONS: flag });
        if (shell.code !== (typescript ? 78 : 0)) disagreements.push(`${flag}: ts=${typescript ? "refuse" : "allow"} sh=${shell.code}`);
        if (typescript) refused++;
      }));
    }
    expect(disagreements).toEqual([]);
    // Deny by default: most of Node's options are refused, and the measured disclosure flags are among them.
    expect(refused).toBeGreaterThan(flags.length / 2);
    for (const flag of ["--tls-keylog", "--abort-on-uncaught-exception", "--report-on-signal", "--inspect", "--cpu-prof", "--heapsnapshot-signal", "--trace-env", "--redirect-warnings", "--localstorage-file", "--snapshot-blob"]) {
      expect(unsafeNodeDiagnostic({ NODE_OPTIONS: flag }), flag).toBe("NODE_OPTIONS");
    }
    const allowlist = /^SAFE_NODE_OPTIONS="([^"]*)"$/m.exec(readFileSync(LAUNCHER, "utf8"))?.[1]?.split(/\s+/).filter(Boolean) ?? [];
    expect(allowlist.length).toBeGreaterThan(0);
    expect(allowlist.filter((flag) => !process.allowedNodeEnvironmentFlags.has(flag))).toEqual([]);
  });

  // The allowlist's CONTENTS, not only its agreement: the parity row above stays green if a dangerous
  // flag is added to both lists (MEASURED by the MR !104 verifier: --report-on-fatalerror on both lists
  // kept every test green, and with an allowed --max-old-space-size=16 it wrote a report holding the
  // canary). Every flag Node accepts whose name falls in a disclosure family is refused by both layers.
  // Family members measured harmless are listed with their reason.
  const DISCLOSURE_FAMILY = /report|heap|snapshot|trace|inspect|prof|diagnostic|keylog|abort|perf|redirect|cpu|localstorage|env-file/;
  const HARMLESS_FAMILY_MEMBERS: Record<string, string> = {
    "--max-heap-size": "a V8 heap ceiling like --max-old-space-size; it writes nothing, and the out-of-memory abort it can cause meets tools/harvey-tsx's `ulimit -c 0`",
    "--secure-heap": "OpenSSL's protected allocation for key material; it narrows exposure and writes nothing",
    "--secure-heap-min": "the minimum block size of that protected heap; writes nothing",
    "--stack-trace-limit": "frame count of an Error's stack string, not a trace channel; a stack holds code locations, not the environment",
    "--experimental-abortcontroller": "the AbortController global (a no-op on current Node), not an abort: nothing is dumped",
  };
  it("refuse every disclosure-family flag in process.allowedNodeEnvironmentFlags in both layers, except the measured-harmless ones", async () => {
    const stub = join(scratch, `family-stub-${process.hrtime.bigint()}`);
    mkdirSync(join(stub, "tools"), { recursive: true });
    mkdirSync(join(stub, "node_modules/.bin"), { recursive: true });
    writeFileSync(join(stub, "tools/harvey-tsx"), readFileSync(LAUNCHER));
    writeFileSync(join(stub, "node_modules/.bin/tsx"), "#!/bin/sh\nexit 0\n");
    chmodSync(join(stub, "tools/harvey-tsx"), 0o755);
    chmodSync(join(stub, "node_modules/.bin/tsx"), 0o755);
    const family = [...process.allowedNodeEnvironmentFlags].filter((flag) => DISCLOSURE_FAMILY.test(flag) && !(flag in HARMLESS_FAMILY_MEMBERS));
    expect(family.length).toBeGreaterThan(60);
    const admitted: string[] = [];
    for (let start = 0; start < family.length; start += 16) {
      await Promise.all(family.slice(start, start + 16).map(async (flag) => {
        const shell = await launch(join(stub, "tools/harvey-tsx"), ["x.ts"], { NODE_OPTIONS: flag });
        if (unsafeNodeDiagnostic({ NODE_OPTIONS: flag }) !== "NODE_OPTIONS") admitted.push(`${flag}: src/launch-diagnostics.ts`);
        if (shell.code !== 78) admitted.push(`${flag}: tools/harvey-tsx (exit ${shell.code})`);
      }));
    }
    expect(admitted.sort()).toEqual([]);
    // Each exemption is a real flag in the family, so a stale row does not hide a renamed one.
    for (const flag of Object.keys(HARMLESS_FAMILY_MEMBERS)) {
      expect(process.allowedNodeEnvironmentFlags.has(flag) && DISCLOSURE_FAMILY.test(flag), flag).toBe(true);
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
