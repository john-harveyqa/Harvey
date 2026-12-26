import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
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
  };
  const listening = (): number => [...listeners.values()].reduce((sum, set) => sum + set.size, 0);
  return { deps, logs, execs, send, listening };
}

const argvOf = (...steps: string[][]): string[] => steps.flatMap((step) => ["--", ...step]);

describe("tools/verify-steps.mjs runs every step and reports each", () => {
  it("runs the steps after a failed one, in order, and exits with the first failure's status", async () => {
    const h = harness({ lint: 1, knip: 3 });
    expect(await run(argvOf(["typecheck"], ["lint", "."], ["test"], ["knip"], ["census", "--check"]), h.deps)).toBe(1);
    expect(h.execs).toEqual([["typecheck"], ["lint", "."], ["test"], ["knip"], ["census", "--check"]]);
    expect(h.logs.slice(-7)).toEqual([
      "verify-steps: 5 step(s): 3 passed, 2 FAILED, 0 not run",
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

  it.each<[string[]]>([[[]], [["a"]], [["--"]], [["--", "a", "--"]], [["--", "--", "a"]], [["a", "--", "b"]]])("refuses the command line %j, which names no step or an empty one, and runs nothing", async (argv) => {
    const h = harness();
    expect(await run(argv, h.deps)).toBe(2);
    expect(h.execs).toEqual([]);
    expect(h.logs).toEqual(["usage: node tools/verify-steps.mjs -- <step> [args...] [-- <step> [args...] ...]"]);
  });

  it.each([
    ["SIGTERM", 143],
    ["SIGINT", 130],
  ])("stops at %s: the steps after the running one do not start, and are reported as not run", async (signal, expected) => {
    const h = harness({ b: expected }, { b: (send) => send(signal) });
    expect(await run(argvOf(["a"], ["b"], ["c"], ["d", "x"]), h.deps)).toBe(expected);
    expect(h.execs).toEqual([["a"], ["b"]]);
    expect(h.logs.slice(-6)).toEqual([
      "verify-steps: 4 step(s): 1 passed, 1 FAILED, 2 not run",
      "verify-steps:   passed   a (2s)",
      `verify-steps:   FAILED   b (exit ${expected}, 2s)`,
      `verify-steps:   not run  c (the run was stopped by ${signal})`,
      `verify-steps:   not run  d x (the run was stopped by ${signal})`,
      `verify-steps: STOPPED by ${signal} during \`b\`: 2 step(s) did not run, so this report is not the whole gate.`,
    ]);
    expect(h.listening()).toBe(0);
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
      expect(result.stderr).toContain("verify-steps: 4 step(s): 2 passed, 2 FAILED, 0 not run");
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
      expect(result.stderr).toContain("verify-steps: 2 step(s): 0 passed, 1 FAILED, 1 not run");
      expect(result.stderr).toMatch(/verify-steps: STOPPED by SIGTERM during /);
    });
  });

  // The steps stay words of the script, each after its own `--`: src/review-scope.ts and src/scored-gates.ts read them there.
  it("is what `pnpm verify:steps` launches, with the gate's steps in their order", () => {
    const scripts = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")).scripts as Record<string, string>;
    const steps = ["typecheck:measured", "validate:typecheck-memory", "lint", "test:select", "knip", "test-only-exports", "validate:precision", "validate:doctrine", "validate:env-census"];
    expect(scripts["verify:steps"]).toBe(`node tools/local-yield.mjs --notice verify:steps && node tools/verify-steps.mjs${steps.map((step) => ` -- pnpm ${step}`).join("")}`);
    for (const step of steps) expect(scripts[step], step).toBeTypeOf("string");
  });
});
