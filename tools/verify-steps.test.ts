import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error: a plain ESM tool with no type declarations, imported for its one export.
import { run } from "./verify-steps.mjs";

// GitLab #1598: the verify gate runs every step after a failure, so one red run names every failing step.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL = join(REPO_ROOT, "tools", "verify-steps.mjs");
const scratch: string[] = [];
afterEach(() => {
  for (const path of scratch.splice(0)) rmSync(path, { recursive: true, force: true });
});

type Listener = () => void;

/** `statuses` maps a step's first word to its exit status (0 when absent); `during` runs while that step does. */
function harness(statuses: Record<string, number> = {}, during: Record<string, (send: (signal: string) => void) => void> = {}) {
  const logs: string[] = [];
  const execs: string[][] = [];
  const listeners = new Map<string, Set<Listener>>();
  let clock = 0;
  let watching = 0;
  let parentGone: (pid: number) => void = () => {};
  const send = (signal: string): void => {
    for (const listener of listeners.get(signal) ?? []) listener();
  };
  const deps = {
    log: (line: string) => logs.push(line),
    exec: async (step: string[]) => {
      execs.push(step);
      clock += 2_000;
      during[step[0]!]?.(send);
      return statuses[step[0]!] ?? 0;
    },
    signals: {
      on: (signal: string, listener: Listener) => void (listeners.get(signal) ?? listeners.set(signal, new Set()).get(signal)!).add(listener),
      off: (signal: string, listener: Listener) => void listeners.get(signal)?.delete(listener),
    },
    now: () => clock,
    // No test of an injected run watches the real parent; `parentGone` is the callback the runner handed over.
    parent: (onGone: (pid: number) => void) => {
      parentGone = onGone;
      watching++;
      return () => void watching--;
    },
    stopSelf: () => send("SIGTERM"),
  };
  const listening = (): number => [...listeners.values()].reduce((sum, set) => sum + set.size, 0);
  return { deps, logs, execs, send, listening, watching: () => watching, parentGone: (pid: number) => parentGone(pid) };
}

const argvOf = (...steps: string[][]): string[] => steps.flatMap((step) => ["--", ...step]);
const USAGE = "usage: node tools/verify-steps.mjs [--needs=<step>=<step>[,<step>...] ...] -- <step> [args...] [-- <step> [args...] ...]";
const SCRIPTS = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")).scripts as Record<string, string>;
const STEPS = ["typecheck:measured", "validate:typecheck-memory", "lint", "test:select", "manifest:log", "knip", "test-only-exports", "validate:precision", "validate:doctrine", "validate:env-census"];
/** The words `pnpm verify:steps` hands the runner, read from package.json. */
const REAL_ARGV = SCRIPTS["verify:steps"]!.split(" ").slice(2);
const NOTICE = "node tools/local-yield.mjs --notice verify:steps";
const ranOf = (execs: string[][]): string[] => execs.map((step) => step.at(-1)!);

describe("tools/verify-steps.mjs runs every step and reports each", () => {
  it("runs the steps after a failed one, in order, and exits with the first failure's status", async () => {
    const h = harness({ lint: 1, knip: 3 });
    expect(await run(argvOf(["typecheck"], ["lint", "."], ["test"], ["knip"], ["census", "--check"]), h.deps)).toBe(1);
    expect(h.execs).toEqual([["typecheck"], ["lint", "."], ["test"], ["knip"], ["census", "--check"]]);
    expect(h.logs.slice(-7)).toEqual([
      "verify-steps: 5 step(s): 3 passed, 2 FAILED, 0 skipped, 0 not run",
      "verify-steps:   passed   typecheck (2s)",
      "verify-steps:   FAILED   lint . (exit 1, 2s)",
      "verify-steps:   passed   test (2s)",
      "verify-steps:   FAILED   knip (exit 3, 2s)",
      "verify-steps:   passed   census --check (2s)",
      "verify-steps: FAILED: lint .; knip. Every step ran, so this list is complete.",
    ]);
    expect(h.logs).toContain("verify-steps: [2/5] lint .");
    expect(h.logs).toContain("verify-steps: [2/5] lint .: FAILED (exit 1, 2s)");
  });

  // Several failures in one run, in both orders: the status is the first failed step's, never the last one's or a sum.
  it.each<[Record<string, number>, number]>([
    [{ a: 3, c: 1 }, 3],
    [{ a: 1, c: 3 }, 1],
    [{ c: 7 }, 7],
    [{ a: 5, b: 6, c: 7 }, 5],
  ])("with step statuses %j exits %d after running all three", async (statuses, expected) => {
    const h = harness(statuses);
    expect(await run(argvOf(["a"], ["b"], ["c"]), h.deps)).toBe(expected);
    expect(h.execs).toEqual([["a"], ["b"], ["c"]]);
    expect(h.logs.filter((line) => /^verify-steps: {3}FAILED /.test(line))).toHaveLength(Object.keys(statuses).length);
  });

  it("exits 0 and says so when every step passed", async () => {
    const h = harness();
    expect(await run(argvOf(["a"], ["b", "x"]), h.deps)).toBe(0);
    expect(h.logs.at(-1)).toBe("verify-steps: PASSED: all 2 step(s) ran and passed.");
    expect(h.logs.join("\n")).not.toMatch(/FAILED: /);
    expect(h.listening()).toBe(0);
  });

  it.each<[string[]]>([[[]], [["a"]], [["--"]], [["--", "a", "--"]], [["--", "--", "a"]], [["a", "--", "b"]], [["--needs", "--", "a", "--", "b"]], [["--needs=b", "--", "a", "--", "b"]], [["--needs=b=", "--", "a", "--", "b"]], [["--needs=b=a=a", "--", "a", "--", "b"]], [["--needs=b=a,", "--", "a", "--", "b"]]])("refuses the command line %j, which names no step or an empty one, and runs nothing", async (argv) => {
    const h = harness();
    expect(await run(argv, h.deps)).toBe(2);
    expect(h.execs).toEqual([]);
    expect(h.logs).toEqual([USAGE]);
  });

  it.each([
    ["SIGTERM", 143],
    ["SIGINT", 130],
  ])("stops at %s: the steps after the running one do not start, and are reported as not run", async (signal, expected) => {
    const h = harness({ b: expected }, { b: (send) => send(signal) });
    expect(await run(argvOf(["a"], ["b"], ["c"], ["d", "x"]), h.deps)).toBe(expected);
    expect(h.execs).toEqual([["a"], ["b"]]);
    expect(h.logs.slice(-6)).toEqual([
      "verify-steps: 4 step(s): 1 passed, 1 FAILED, 0 skipped, 2 not run",
      "verify-steps:   passed   a (2s)",
      `verify-steps:   FAILED   b (exit ${expected}, 2s)`,
      `verify-steps:   not run  c (the run was stopped by ${signal})`,
      `verify-steps:   not run  d x (the run was stopped by ${signal})`,
      `verify-steps: STOPPED by ${signal} during \`b\`: 2 step(s) did not run, so this report is not the whole gate.`,
    ]);
    expect(h.listening()).toBe(0);
  });

  // Review 408-R1-1: a shell that stays the runner's parent can be ended alone; the runner must not go on without it.
  it("stops as on SIGTERM when the process that started it ends: no later step starts", async () => {
    const h = harness({ b: 143 });
    const exec = h.deps.exec;
    const deps = { ...h.deps, exec: async (step: string[]) => (step[0] === "b" && h.parentGone(4242), exec(step)) };
    expect(await run(argvOf(["a"], ["b"], ["c"]), deps)).toBe(143);
    expect(h.execs).toEqual([["a"], ["b"]]);
    expect(h.logs).toContain("verify-steps: the process that started this run (pid 4242) has ended; stopping as on SIGTERM.");
    expect(h.logs).toContain("verify-steps:   not run  c (the run was stopped by SIGTERM)");
    expect(h.watching()).toBe(0);
  });

  it("a stopped run exits with the signal's status even when the running step ended 0", async () => {
    const h = harness({}, { a: (send) => send("SIGTERM") });
    expect(await run(argvOf(["a"], ["b"]), h.deps)).toBe(143);
    expect(h.execs).toEqual([["a"]]);
  });

  describe("as launched", () => {
    const launch = (steps: string[][]) =>
      spawnSync(process.execPath, [TOOL, ...argvOf(...steps)], { cwd: REPO_ROOT, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" } });
    const node = (code: string, ...args: string[]): string[] => [process.execPath, "-e", code, ...args];
    const markerDir = (): string => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-verify-steps-"));
      scratch.push(dir);
      return dir;
    };
    const touch = 'require("node:fs").writeFileSync(process.argv[1], "ran")';

    it("starts the steps after a failed one and after one that does not start, and exits with the first failure's status", () => {
      const dir = markerDir();
      const result = launch([node("process.exit(3)"), node(touch, join(dir, "after-failure")), [join(dir, "no-such-program")], node(touch, join(dir, "after-missing"))]);
      expect(result.status, result.stderr).toBe(3);
      expect(readFileSync(join(dir, "after-failure"), "utf8")).toBe("ran");
      expect(readFileSync(join(dir, "after-missing"), "utf8")).toBe("ran");
      expect(result.stderr).toContain("verify-steps: 4 step(s): 2 passed, 2 FAILED, 0 skipped, 0 not run");
      expect(result.stderr).toMatch(/verify-steps: {3}FAILED {3}\S+ -e process\.exit\(3\) \(exit 3, \d+s\)/);
      expect(result.stderr).toMatch(/verify-steps: {3}FAILED {3}\S+no-such-program \(exit 127, \d+s\)/);
    });

    it("exits 0 when every step does", () => {
      const result = launch([node("process.exit(0)"), node("process.exit(0)")]);
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr).toContain("verify-steps: PASSED: all 2 step(s) ran and passed.");
    });

    // The step signals the runner that started it, then idles until the runner passes the signal on. A runner that
    // did not pass it on would let the step end by itself with status 0 and fail the status below.
    it("a SIGTERM to the runner ends the running step and starts no later one", () => {
      const dir = markerDir();
      const signalParent = 'if (process.ppid > 1) process.kill(process.ppid, "SIGTERM"); setTimeout(() => process.exit(0), 20000)';
      const result = launch([node(signalParent), node(touch, join(dir, "after-signal"))]);
      expect(result.status, result.stderr).toBe(143);
      expect(existsSync(join(dir, "after-signal"))).toBe(false);
      expect(result.stderr).toContain("verify-steps: 2 step(s): 0 passed, 1 FAILED, 0 skipped, 1 not run");
      expect(result.stderr).toMatch(/verify-steps: STOPPED by SIGTERM during /);
    });
  });

  describe("a step that needs earlier ones is skipped when one of them failed (operator ruling 2026-12-26)", () => {
    const NEEDS = "--needs=test=types,lint";
    const five = argvOf(["pnpm", "types"], ["pnpm", "lint"], ["pnpm", "test"], ["pnpm", "knip"], ["pnpm", "census"]);
    const status = (failing: string[]): Record<string, number> => ({ pnpm: 0, ...Object.fromEntries(failing.map((name, i) => [name, i + 3])) });
    /** A harness whose step statuses are keyed by the step's last word, as a `--needs` name is. */
    const byName = (failing: string[]) => {
      const h = harness();
      const statuses = status(failing);
      const exec = h.deps.exec;
      return { ...h, deps: { ...h.deps, exec: async (step: string[]) => (await exec(step), statuses[step.at(-1)!] ?? 0) } };
    };

    it.each([
      [["types"], "pnpm types", 3],
      [["lint"], "pnpm lint", 3],
      [["types", "lint"], "pnpm types and pnpm lint", 3],
      [["lint", "knip"], "pnpm lint", 3],
    ])("with %j failed, skips only the step that needs it, runs every other step, and names why", async (failing, why, expected) => {
      const h = byName(failing);
      expect(await run([NEEDS, ...five], h.deps)).toBe(expected);
      expect(ranOf(h.execs)).toEqual(["types", "lint", "knip", "census"]);
      expect(h.logs).toContain(`verify-steps: [3/5] pnpm test: skipped because ${why} failed`);
      expect(h.logs).toContain(`verify-steps:   skipped  pnpm test (skipped because ${why} failed)`);
      expect(h.logs).toContain(`verify-steps: 5 step(s): ${4 - failing.length} passed, ${failing.length} FAILED, 1 skipped, 0 not run`);
      expect(h.logs.at(-1)).toBe(`verify-steps: FAILED: ${failing.map((name) => `pnpm ${name}`).join("; ")}. Skipped, so not judged: pnpm test. Every other step ran.`);
    });

    it.each([[["test"]], [["test", "census"]], [["knip"]], [[]]])("with %j failed, which the guarded step does not need, runs all five", async (failing) => {
      const h = byName(failing);
      expect(await run([NEEDS, ...five], h.deps)).toBe(failing.length > 0 ? 3 : 0);
      expect(ranOf(h.execs)).toEqual(["types", "lint", "test", "knip", "census"]);
      expect(h.logs.join("\n")).not.toMatch(/skipped because/);
      expect(h.logs).toContain(`verify-steps: 5 step(s): ${5 - failing.length} passed, ${failing.length} FAILED, 0 skipped, 0 not run`);
    });

    it("reports a skipped step and a stopped run apart", async () => {
      const h = byName(["types"]);
      const exec = h.deps.exec;
      const deps = { ...h.deps, exec: async (step: string[]) => (step.at(-1) === "knip" && h.send("SIGTERM"), exec(step)) };
      expect(await run([NEEDS, ...five], deps)).toBe(143);
      expect(h.logs).toContain("verify-steps: 5 step(s): 2 passed, 1 FAILED, 1 skipped, 1 not run");
      expect(h.logs).toContain("verify-steps:   skipped  pnpm test (skipped because pnpm types failed)");
      expect(h.logs).toContain("verify-steps:   not run  pnpm census (the run was stopped by SIGTERM)");
    });

    it.each([
      ["--needs=tests=types,lint", "verify-steps: `--needs=tests=types,lint` names `tests`, the last word of 0 steps; it must be the last word of exactly one"],
      ["--needs=test=types,eslint", "verify-steps: `--needs=test=types,eslint` names `eslint`, the last word of 0 steps; it must be the last word of exactly one"],
      ["--needs=test=knip", "verify-steps: `--needs=test=knip` needs `pnpm knip`, which does not run before `pnpm test`"],
      ["--needs=test=test", "verify-steps: `--needs=test=test` needs `pnpm test`, which does not run before `pnpm test`"],
    ])("refuses %s before anything runs, so a renamed or moved step fails the gate", async (option, message) => {
      const h = harness();
      expect(await run([option, ...five], h.deps)).toBe(2);
      expect(h.execs).toEqual([]);
      expect(h.logs).toEqual([message]);
    });

    it("refuses a name that is the last word of two steps", async () => {
      const h = harness();
      expect(await run([NEEDS, ...five, "--", "eslint", "lint"], h.deps)).toBe(2);
      expect(h.logs).toEqual(["verify-steps: `--needs=test=types,lint` names `lint`, the last word of 2 steps; it must be the last word of exactly one"]);
    });
  });

  // The steps stay words of the script, each after its own `--`: src/review-scope.ts and src/scored-gates.ts read them there.
  describe("as `pnpm verify:steps` hands it the gate's steps", () => {
    const realRun = async (failing: string[], argv: string[] = REAL_ARGV) => {
      const h = harness();
      const exec = h.deps.exec;
      const status = await run(argv, { ...h.deps, exec: async (step: string[]) => (await exec(step), failing.includes(step.at(-1)!) ? 1 : 0) });
      // The notice is the first step whenever anything runs; `ran` is the gate's own steps after it.
      if (h.execs.length > 0) expect(h.execs[0]!.join(" ")).toBe(NOTICE);
      return { status, ran: ranOf(h.execs).slice(1), logs: h.logs };
    };
    const withoutTests = STEPS.filter((step) => step !== "test:select");

    it("is the script's text: the guard on the test step, then the steps in their order", () => {
      expect(SCRIPTS["verify:steps"]).toBe(`node tools/verify-steps.mjs --needs=test:select=typecheck:measured,lint -- ${NOTICE}${STEPS.map((step) => ` -- pnpm ${step}`).join("")}`);
      // One command and no list: a shell that runs it replaces itself with the runner (review 408-R1-1).
      expect(SCRIPTS["verify:steps"]).not.toMatch(/&&|\|\||[;|&]/);
      for (const step of STEPS) expect(SCRIPTS[step], step).toBeTypeOf("string");
    });

    it("runs all ten after a notice step that failed, and the run then fails with the notice's status", async () => {
      const result = await realRun(["verify:steps"]);
      expect(result).toMatchObject({ status: 1, ran: STEPS });
      expect(result.logs).toContain("verify-steps: 11 step(s): 10 passed, 1 FAILED, 0 skipped, 0 not run");
    });

    // Review 408-R1-1. pnpm starts a script as `sh -c "<script>"`. The shell replaces itself with a script that is one
    // command, so a signal to it reaches the runner; it stays the parent of an `&&` list, and a signal then ends the
    // shell alone and the runner starts every remaining step. Each `pnpm <step>` here is a stand-in that records its
    // step; the first one then waits to be signalled, and ends by itself after 5 s so a runner left alone goes on.
    it.each([
      ["the script as it is", ""],
      ["the script as the last link of a list, where every shell stays the runner's parent", "true && "],
    ])("as `sh -c` runs %s, a SIGTERM to the shell stops the run: no later step starts", async (_label, before) => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-verify-steps-"));
      scratch.push(dir);
      const standIn = [
        `#!${process.execPath}`,
        'const { writeFileSync } = require("node:fs");',
        'writeFileSync(`${process.env.HARVEY_TEST_MARKERS}/${process.argv[2].replace(":", "-")}`, "ran");',
        'if (process.argv[2] === "typecheck:measured") setTimeout(() => process.exit(0), 5000);',
      ].join("\n");
      writeFileSync(join(dir, "pnpm"), `${standIn}\n`);
      chmodSync(join(dir, "pnpm"), 0o755);
      const markers = join(dir, "markers");
      mkdirSync(markers);
      const child = spawn("sh", ["-c", `${before}${SCRIPTS["verify:steps"]!}`], { cwd: REPO_ROOT, stdio: ["ignore", "ignore", "pipe"], env: { PATH: `${dir}:${dirname(process.execPath)}:${process.env.PATH ?? ""}`, HOME: process.env.HOME ?? "", NODE_OPTIONS: process.env.NODE_OPTIONS ?? "", HARVEY_TEST_MARKERS: markers } });
      let stderr = "";
      child.stderr.on("data", (chunk: Buffer) => void (stderr += chunk.toString()));
      // The pipe closes when the runner has ended too, whether or not the shell was still its parent.
      const closed = new Promise<{ code: number | null; signal: string | null }>((done) => child.on("close", (code, signal) => done({ code, signal })));
      let ended = false;
      void closed.then(() => void (ended = true));
      while (!ended && !existsSync(join(markers, "typecheck-measured"))) await new Promise((done) => setTimeout(done, 20));
      expect(ended, stderr).toBe(false);
      child.kill("SIGTERM");
      // 143 from the runner where the shell had replaced itself with it; the shell's own end by the signal where it had not.
      expect([{ code: 143, signal: null }, { code: null, signal: "SIGTERM" }], stderr).toContainEqual(await closed);
      expect(STEPS.filter((step) => existsSync(join(markers, step.replace(":", "-"))))).toEqual(["typecheck:measured"]);
      expect(stderr).toContain("verify-steps: STOPPED by SIGTERM during `pnpm typecheck:measured`: 9 step(s) did not run");
    });

    it("runs all ten when they pass, and all ten when only the test step fails", async () => {
      expect(await realRun([])).toMatchObject({ status: 0, ran: STEPS });
      expect(await realRun(["test:select"])).toMatchObject({ status: 1, ran: STEPS });
    });

    it.each([["typecheck:measured"], ["lint"]])("skips only the test step when %s fails: the memory gate and the six steps after the tests still run", async (failing) => {
      const result = await realRun([failing]);
      expect(result).toMatchObject({ status: 1, ran: withoutTests });
      expect(result.logs).toContain(`verify-steps:   skipped  pnpm test:select (skipped because pnpm ${failing} failed)`);
      expect(result.logs).toContain("verify-steps: 11 step(s): 9 passed, 1 FAILED, 1 skipped, 0 not run");
    });

    it.each([["a failure of any other step", STEPS.filter((step) => !["typecheck:measured", "lint", "test:select"].includes(step))]])("does not skip the test step on %s", async (_label, others) => {
      for (const failing of others) expect((await realRun([failing])).ran, failing).toEqual(STEPS);
    });

    // The failing direction of the guard itself: the script without it, or without a step it names.
    it("runs the tests after a failed typecheck once the guard is gone, and refuses to run once a step it names is gone", async () => {
      expect((await realRun(["typecheck:measured"], REAL_ARGV.filter((word) => !word.startsWith("--needs=")))).ran).toEqual(STEPS);
      for (const gone of ["typecheck:measured", "lint", "test:select"]) {
        const at = REAL_ARGV.indexOf(gone);
        const result = await realRun([], [...REAL_ARGV.slice(0, at - 2), ...REAL_ARGV.slice(at + 1)]);
        expect(result, gone).toMatchObject({ status: 2, ran: [] });
        expect(result.logs.join("\n"), gone).toContain(`names \`${gone}\`, the last word of 0 steps`);
      }
    });
  });
});
