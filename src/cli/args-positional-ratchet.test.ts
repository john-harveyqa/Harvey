import { execFile, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { assertKnownFlags } from "./args.js";

// GitLab #1567: a stray positional used to be ignored by every CLI that shares src/cli/args.ts, so a
// path typed the natural way fell through to the CLI's default target (the cwd, or a default root) and
// the run reported on the wrong tree with exit 0. assertKnownFlags now refuses it. This ratchet finds
// every CLI importing ./args.js by discovery and runs it for real, so a new consumer, or a consumer
// whose assertKnownFlags call moves or goes missing, fails here rather than silently scanning a default.
//
// A CLI that STOPS refusing would run its real default action, so the harness contains that: every
// run gets a throwaway --out where the CLI declares one, the whole process group is SIGKILLed on
// timeout, and the working tree must be byte-for-byte unchanged afterwards (git status --porcelain).
const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(CLI_DIR, "..", "..");

// CLIs that document a positional argument, and say so with `{ positionals: N }`. Anything else that
// passes the option is a new opt-in and needs a reason here.
const POSITIONAL_OPT_IN: Record<string, string> = {
  "corpus-m8.ts": "takes a mode word (`plan` or `run`) as its first argument",
  "discover-journeys.ts": "documents `discover-journeys <target>` and refuses a second positional",
  "validate-render-fidelity.ts": "takes the findings.json path as its first argument",
};

// CLIs whose assertKnownFlags call sits behind a mode flag.
const EXTRA_ARGS: Record<string, string[]> = { "scan.ts": ["--mechanical"] };

// Flags a CLI probes with argv.includes() that take a VALUE, so they are not booleans.
const VALUED_FLAGS: Record<string, string[]> = { "quick-scan.ts": ["--semgrep-registry-dir", "--semgrep-registry-identity"] };

const sourceOf = (name: string): string => readFileSync(join(CLI_DIR, name), "utf8");

const consumers = readNamesSafe(CLI_DIR)
  .filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts") && name !== "args.ts")
  .filter((name) => /from "\.\/args\.js"/.test(sourceOf(name)))
  .sort();

// Every flag a consumer reads by presence alone, as `includes("--x")`.
const booleansOf = (name: string): string[] =>
  [...new Set([...sourceOf(name).matchAll(/\bincludes\("(--[a-z0-9-]+)"\)/g)].map((m) => m[1]!))].filter((flag) => !(VALUED_FLAGS[name] ?? []).includes(flag));

const scratch = mkdtempSync(join(tmpdir(), "harvey-stray-ratchet-"));
let counter = 0;

function run(file: string, args: string[]): Promise<{ code: number | null; stderr: string }> {
  const out = sourceOf(file).includes('"--out"') ? ["--out", join(scratch, `out-${counter++}`)] : [];
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(CLI_DIR, file), ...args, ...out], { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr!.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    const kill = (): void => { try { process.kill(-child.pid!, "SIGKILL"); } catch { /* already gone */ } };
    const timer = setTimeout(kill, 25_000);
    child.on("close", (code) => { clearTimeout(timer); kill(); resolve({ code, stderr }); });
  });
}

const porcelain = (): Promise<string> => new Promise((resolve, reject) => {
  execFile("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: REPO_ROOT, maxBuffer: 64 * 1024 * 1024 }, (error, stdout) => (error ? reject(error) : resolve(stdout)));
});

const refusal = (stderr: string, stray: string): boolean => stderr.includes(`Unexpected positional argument: ${stray}`) && stderr.includes("Accepted:");

let before = "";
beforeAll(async () => { before = await porcelain(); });
afterAll(async () => {
  rmSync(scratch, { recursive: true, force: true });
  // A CLI that stopped refusing and ran its default action shows up here as a changed tree.
  expect(await porcelain()).toBe(before);
});

describe("every src/cli consumer of args.ts refuses a stray positional (#1567)", () => {
  it("finds the consumers by discovery", () => {
    expect(consumers.length).toBeGreaterThan(10);
    expect(consumers).toContain("quick-scan.ts");
  });

  it("keeps the opt-in list equal to the CLIs that pass { positionals }", () => {
    expect(consumers.filter((name) => /\{ positionals: \d+ \}/.test(sourceOf(name)))).toEqual(Object.keys(POSITIONAL_OPT_IN).sort());
  });

  it.concurrent.each(consumers.filter((name) => !(name in POSITIONAL_OPT_IN)))("%s exits 2 on a stray positional, and lists what it accepts", async (file) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []), "stray-positional-path"]);
    expect({ code, refused: refusal(stderr, "stray-positional-path") }).toEqual({ code: 2, refused: true });
  });

  it.concurrent.each(consumers.filter((name) => !(name in POSITIONAL_OPT_IN) && booleansOf(name).length > 0).map((name) => [name, booleansOf(name)[0]!]))("%s exits 2 on a stray positional after its boolean flag %s", async (file, flag) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []).filter((extra) => extra !== flag), flag, "stray-positional-path"]);
    expect({ code, refused: refusal(stderr, "stray-positional-path") }).toEqual({ code: 2, refused: true });
  });

  it.concurrent.each(["corpus-m8.ts", "discover-journeys.ts", "validate-render-fidelity.ts"])("%s allows its documented positional and refuses a SECOND one", async (file) => {
    const { code, stderr } = await run(file, ["first-positional", "second-positional"]);
    expect({ code, refused: refusal(stderr, "second-positional") }).toEqual({ code: 2, refused: true });
    expect(stderr).not.toContain("first-positional,");
  });

  it("discover-journeys really runs the single-positional form it documents", async () => {
    const target = join(scratch, "journey-target");
    const outFile = join(scratch, "journeys.json");
    mkdirSync(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture" }));
    const { code, stderr } = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      execFile(process.execPath, ["--import", "tsx", join(CLI_DIR, "discover-journeys.ts"), target, "--out", outFile], { cwd: REPO_ROOT, timeout: 25_000 }, (error, _stdout, err) => resolve({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stderr: err }));
    });
    expect({ code, unexpected: stderr.includes("Unexpected positional") }).toEqual({ code: 0, unexpected: false });
    expect(JSON.parse(readFileSync(outFile, "utf8"))).toBeTypeOf("object");
  });
});

describe("every boolean flag an args.ts consumer probes with includes() is known to be valueless (#1567)", () => {
  const cases = consumers.flatMap((name) => booleansOf(name).map((flag) => [name, flag] as const));

  it("finds boolean flags by discovery", () => {
    expect(cases.length).toBeGreaterThan(10);
    expect(cases).toContainEqual(["validate-calibration.ts", "--seed-dark-knip"]);
  });

  it.each(cases)("%s: %s consumes no value, so a positional after it is still stray", (_name, flag) => {
    let code: number | undefined;
    const exit = vi.spyOn(process, "exit").mockImplementation(((c?: number) => { code = c; throw new Error("__exit__"); }) as never);
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    try { assertKnownFlags([flag], [flag, "stray"]); } catch (e) { if (!(e instanceof Error) || e.message !== "__exit__") throw e; }
    exit.mockRestore();
    err.mockRestore();
    expect(code).toBe(2);
  });
});
