import { execFile, execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { cleanCiEnv } from "./ci-context-test-support.js";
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
  "claims.ts": "takes a command word (`list`, `claim`, `expire` or `release`) as its first argument",
  "corpus-baselines.ts": "takes a command word (`check` or `table`) as its first argument",
  "corpus-m8.ts": "takes a mode word (`plan` or `run`) as its first argument",
  "dynamic-validate.ts": "takes the target dir or repo URL as its one positional argument",
  "discover-journeys.ts": "documents `discover-journeys <target>` and refuses a second positional",
  "validate-render-fidelity.ts": "takes the findings.json path as its first argument",
  "mac-lane.ts": "takes a command word (`check`, `enroll`, `owe`, `owed` or `done`) as its first argument",
  "heavy-weigh.ts": "takes a command word (`fetch`, `compare`, `write` or `check`) as its first argument",
  "review-threads.ts": "takes a command word (`plan`, `post`, `resolve` or `count`) as its first argument",
  "review-verdicts.ts": "takes a command word (`post`, `post-gate`, `fetch`, `handoff` or `read-handoff`) as its first argument",
  "review-scope.ts": "takes a mode word (`gate` or `history`) as its first argument; the default mode takes none",
  "reader-report.ts": "takes a mode word (`check` or `template`) as its first argument",
  "push-time-gates.ts": "takes a mode word (`files`, `digest-plan` or `digest-check`) and an optional file path for the last two",
};

// CLIs whose assertKnownFlags call sits behind a mode flag.
const EXTRA_ARGS: Record<string, string[]> = { "scan.ts": ["--mechanical"] };

// Flags a CLI probes with argv.includes() that take a VALUE, so they are not booleans.
const VALUED_FLAGS: Record<string, string[]> = {
  "quick-scan.ts": ["--semgrep-registry-dir", "--semgrep-registry-identity"],
  "dynamic-validate.ts": ["--retain-probe-outputs", "--request-timeout-ms", "--checkout-root"],
};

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

// GitLab #1645: when a consumer's check is disabled its real default action runs, and two of those
// (`validate-source-recall --real`, `path-scope-census`) clone from github.com into mkdtemp dirs that a
// SIGKILL at the timeout never removes. So every child gets (a) a `git` shim that records and refuses
// any network verb, with GIT_ALLOW_PROTOCOL=file and a url.insteadOf rewrite to an invalid host as the
// second and third lines of defence, and (b) TMPDIR inside `scratch`, which this file removes, so a
// temp clone is parent-owned and is removed with the ratchet.
const childTmp = join(scratch, "tmp");
const shimDir = join(scratch, "bin");
const shimLog = join(scratch, "network-git.log");
mkdirSync(childTmp);
mkdirSync(shimDir);
const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
writeFileSync(
  join(shimDir, "git"),
  `#!/bin/sh\nfor a in "$@"; do case "$a" in fetch|clone|ls-remote|pull|push) echo "$*" >> "${shimLog}"; echo "network git refused by the args ratchet" >&2; exit 128;; esac; done\nexec "${realGit}" "$@"\n`,
);
chmodSync(join(shimDir, "git"), 0o755);
const childEnv = (): NodeJS.ProcessEnv => cleanCiEnv({
  PATH: `${shimDir}:${process.env.PATH ?? ""}`,
  TMPDIR: childTmp,
  GIT_ALLOW_PROTOCOL: "file",
  GIT_TERMINAL_PROMPT: "0",
  GIT_CONFIG_COUNT: "1",
  GIT_CONFIG_KEY_0: "url.https://network-blocked.invalid/.insteadOf",
  GIT_CONFIG_VALUE_0: "https://",
  // Other routes (Node 24 fetch, curl, osv-scanner) go through a proxy on a closed port: runtime-feed-staleness
  // read four live HTTPS feeds while only the version-control transports were blocked.
  HTTPS_PROXY: "http://127.0.0.1:9",
  HTTP_PROXY: "http://127.0.0.1:9",
  ALL_PROXY: "http://127.0.0.1:9",
  https_proxy: "http://127.0.0.1:9",
  http_proxy: "http://127.0.0.1:9",
  all_proxy: "http://127.0.0.1:9",
  NODE_USE_ENV_PROXY: "1",
  NO_PROXY: "",
  no_proxy: "",
});
const leakedClones = (): string[] => readNamesSafe(childTmp).filter((name) => /^harvey-(pathscope|real-source-recall)-/.test(name));
const networkAttempts = (): string[] => (existsSync(shimLog) ? readFileSync(shimLog, "utf8").split("\n").filter(Boolean) : []);

// GitLab #2749: vitest runs up to 5 `it.concurrent` rows of a file at once (its default maxConcurrency),
// each starting a cold tsx child, and on the 4-core hosted runner that crowded out the CLI-heavy files
// running beside this one. The pool bounds this file's children; the child's 25 s kill timer starts at
// spawn, not at the queue. vi.setConfig keeps vitest from starting rows that would only wait in the queue.
const CHILD_POOL = 2;
vi.setConfig({ maxConcurrency: CHILD_POOL });
let running = 0;
let active = 0;
let peakChildren = 0;
const waiting: Array<() => void> = [];
const acquireSlot = async (): Promise<void> => {
  if (running < CHILD_POOL) { running++; return; }
  await new Promise<void>((resolve) => waiting.push(resolve));
};
const releaseSlot = (): void => {
  const next = waiting.shift();
  if (next) next();
  else running--;
};

async function run(file: string, args: string[]): Promise<{ code: number | null; stderr: string }> {
  await acquireSlot();
  active++;
  peakChildren = Math.max(peakChildren, active);
  try { return await runChild(file, args); } finally { active--; releaseSlot(); }
}

function runChild(file: string, args: string[]): Promise<{ code: number | null; stderr: string }> {
  const out = !args.includes("--out") && sourceOf(file).includes('"--out"') ? ["--out", join(scratch, `out-${counter++}`)] : [];
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(CLI_DIR, file), ...args, ...out], { cwd: REPO_ROOT, detached: true, env: childEnv(), stdio: ["ignore", "ignore", "pipe"] });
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
  const leaked = leakedClones();
  const attempts = networkAttempts();
  rmSync(scratch, { recursive: true, force: true });
  // A CLI that stopped refusing and ran its default action shows up here as a changed tree, a network
  // fetch the shim had to refuse, or a temp clone left behind (#1645).
  expect(await porcelain()).toBe(before);
  expect(peakChildren).toBeLessThanOrEqual(CHILD_POOL);
  expect({ attempts, leaked }).toEqual({ attempts: [], leaked: [] });
});

describe("the ratchet sandbox blocks network by every route, not only the clone transports (#1645)", () => {
  it("a Node fetch under the child environment is refused by the closed proxy, not reached", async () => {
    const program = 'fetch("https://example.com").then(() => process.exit(0), (e) => { console.error(String((e.cause && e.cause.code) || e)); process.exit(3); })';
    const result = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      execFile(process.execPath, ["-e", program], { env: childEnv(), timeout: 25_000 }, (error, _out, stderr) => resolve({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stderr }));
    });
    expect(result).toEqual({ code: 3, stderr: expect.stringContaining("ECONNREFUSED") });
  });

  it("runtime-feed-staleness, which reads live HTTPS feeds, is refused before any fetch on a stray positional", async () => {
    const { code, stderr } = await run("runtime-feed-staleness.ts", ["stray-positional-path"]);
    expect({ code, refused: refusal(stderr, "stray-positional-path") }).toEqual({ code: 2, refused: true });
  });
});

describe("every src/cli consumer of args.ts refuses a stray positional (#1567)", () => {
  it("finds the consumers by discovery", () => {
    expect(consumers.length).toBeGreaterThan(10);
    expect(consumers).toContain("quick-scan.ts");
  });

  it("keeps the opt-in list equal to the CLIs that pass { positionals }", () => {
    expect(consumers.filter((name) => /\{ positionals: \d+[ ,]/.test(sourceOf(name)))).toEqual(Object.keys(POSITIONAL_OPT_IN).sort());
  });

  it.concurrent.each(consumers.filter((name) => !(name in POSITIONAL_OPT_IN)))("%s exits 2 on a stray positional, and lists what it accepts", async (file) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []), "stray-positional-path"]);
    expect({ code, refused: refusal(stderr, "stray-positional-path") }).toEqual({ code: 2, refused: true });
  });

  it.concurrent.each(consumers.filter((name) => !(name in POSITIONAL_OPT_IN) && booleansOf(name).length > 0).map((name) => [name, booleansOf(name)[0]!]))("%s exits 2 on a stray positional after its boolean flag %s", async (file, flag) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []).filter((extra) => extra !== flag), flag, "stray-positional-path"]);
    expect({ code, refused: refusal(stderr, "stray-positional-path") }).toEqual({ code: 2, refused: true });
  });

  it.concurrent.each(["claims.ts", "corpus-baselines.ts", "corpus-m8.ts", "discover-journeys.ts", "dynamic-validate.ts", "heavy-weigh.ts", "review-threads.ts", "review-verdicts.ts", "validate-render-fidelity.ts"])("%s allows its documented positional and refuses a SECOND one", async (file) => {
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
      execFile(process.execPath, ["--import", "tsx", join(CLI_DIR, "discover-journeys.ts"), target, "--out", outFile], { cwd: REPO_ROOT, env: cleanCiEnv(), timeout: 25_000 }, (error, _stdout, err) => resolve({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stderr: err }));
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

// GitLab #1644: `arg()` keeps the FIRST of a repeated value flag and reads a missing value as absent,
// so `--dir A --dir nonexistent` ran against A and `--dir` with the path forgotten fell back to the cwd.
// assertKnownFlags refuses both; this runs every consumer that takes a value flag to prove its call
// reaches the shared check with that flag in its accepted list.
const VALUED_OVERRIDE: Record<string, string> = { "heavy-shard.ts": "--shard", "dynamic-validate.ts": "--pin" };
const valuedFlagOf = (name: string): string | undefined => VALUED_OVERRIDE[name] ?? /\b(?:arg|flag|option)\("(--[a-z0-9-]+)"/.exec(sourceOf(name))?.[1];
const valued = consumers.flatMap((name) => {
  const flag = valuedFlagOf(name);
  return flag ? [[name, flag] as const] : [];
});

describe("every args.ts consumer with a value flag refuses it repeated or without a value (#1644)", () => {
  it("finds value-taking consumers by discovery", () => {
    expect(valued.length).toBeGreaterThan(15);
    expect(valued).toContainEqual(["discover-journeys.ts", "--dir"]);
    expect(valued).toContainEqual(["heavy-shard.ts", "--shard"]);
  });

  it.concurrent.each(valued)("%s exits 2 naming %s when it is given twice", async (file, flag) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []), flag, join(scratch, "first-value"), flag, join(scratch, "second-value")]);
    expect({ code, named: stderr.includes(`Repeated value flag: ${flag}`) }).toEqual({ code: 2, named: true });
  });

  it.concurrent.each(valued)("%s exits 2 naming %s when it has no value", async (file, flag) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []), flag]);
    expect({ code, named: stderr.includes(`given no value: ${flag}`) }).toEqual({ code: 2, named: true });
  });
});

// Every other src/cli entry point that reads a --flag by hand. They share no parser, so a typo or a
// repeated flag is silently ignored in each (GitLab #1597, #1644). This list may only shrink: a CLI that
// adopts assertKnownFlags must leave it (the stale-row check below fails until it does), and a new CLI
// must adopt the check rather than join the list. The remainder is GitLab #1789.
const HAND_PARSED_BASELINE: readonly string[] = [
  "active-exploit-input.ts",
  "audit-coverage.ts",
  "breadth-sweep.ts",
  "brief-freshness.ts",
  "corpus-advisory-freshness.ts",
  "corpus-advisory-observation.ts",
  "corpus-advisory-snapshot.ts",
  "corpus-aggregate.ts",
  "corpus-cache-transport.ts",
  "corpus-drift-relevance.ts",
  "corpus-drift.ts",
  "corpus-pins.ts",
  "coverage-ratchet.ts",
  "detect-deeper.ts",
  "detector-census.ts",
  "doctrine.ts",
  "dry-run-drift.ts",
  "dry-run-scorecard.ts",
  "dry-run.ts",
  "environment-dependency-census.ts",
  "epic.ts",
  "file-findings.ts",
  "fix-execute.ts",
  "fix-interactive.ts",
  "fix-plan.ts",
  "fix-verify.ts",
  "fixture-drift.ts",
  "functional-proof-plan.ts",
  "genai-admission-census.ts",
  "handrolled-frequency.ts",
  "hotspot-scan.ts",
  "lighthouse-scan.ts",
  "m6-agreement.ts",
  "materialize-current-semgrep.ts",
  "mechanical-scope.ts",
  "mutation-scan.ts",
  "pass-artifact-bundle.ts",
  "pentest.ts",
  "perf-scan.ts",
  "quality-scan.ts",
  "recapture-trufflehog-fixtures.ts",
  "record-pass.ts",
  "relay-census.ts",
  "replay-current-mechanical.ts",
  "residual-scope.ts",
  "run-audit.ts",
  "scan-focus.ts",
  "semantic-corpus-triage-policy.ts",
  "semgrep-pin-admission.ts",
  "simplify-scan.ts",
  "site-smoke.ts",
  "static-detect.ts",
  "superseded-acceptance-census.ts",
  "sweep-digest.ts",
  "test-deps.ts",
  "validate-acceptance.ts",
  "validate-conservation.ts",
  "validate-free-recall.ts",
  "validate-memory.ts",
  "validate-reasons.ts",
  "validate-supervised-declines.ts",
  "verified-source-policy.ts",
];

// validate-* CLIs outside the shared parser that are not in the baseline above, and why.
const VALIDATE_UNGUARDED_NOTE: Record<string, string> = {
  "validate-findings.ts": "takes one positional file path and reads no flag",
};

const readsFlags = (name: string): boolean => /process\.argv/.test(sourceOf(name)) && /"--[a-z]/.test(sourceOf(name));
const handParsed = readNamesSafe(CLI_DIR)
  .filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts") && name !== "args.ts" && !consumers.includes(name) && readsFlags(name))
  .sort();

describe("every src/cli entry point that reads flags shares the args.ts check, or is a recorded baseline row (#1597)", () => {
  it("lists no flag-reading CLI beyond the recorded baseline", () => {
    expect(handParsed.filter((name) => !HAND_PARSED_BASELINE.includes(name))).toEqual([]);
  });

  it("keeps the baseline free of stale rows: a CLI that adopted the check must be removed", () => {
    expect(HAND_PARSED_BASELINE.filter((name) => !handParsed.includes(name))).toEqual([]);
  });

  it("accounts for every validate-* CLI: guarded, a baseline row, or a stated reason", () => {
    const validate = readNamesSafe(CLI_DIR).filter((name) => /^validate-.*\.ts$/.test(name) && !name.endsWith(".test.ts"));
    expect(validate.filter((name) => !consumers.includes(name) && !HAND_PARSED_BASELINE.includes(name) && !(name in VALIDATE_UNGUARDED_NOTE))).toEqual([]);
    expect(Object.keys(VALIDATE_UNGUARDED_NOTE).filter((name) => consumers.includes(name) || HAND_PARSED_BASELINE.includes(name))).toEqual([]);
  });
});

describe("every args.ts consumer refuses an unknown flag, and corpus-m8 reads its mode past flag values (#1597, #1644)", () => {
  it.concurrent.each(consumers)("%s exits 2 naming an unknown flag", async (file) => {
    const { code, stderr } = await run(file, [...(EXTRA_ARGS[file] ?? []), "--no-such-flag"]);
    expect({ code, named: stderr.includes("Unrecognized flag: --no-such-flag") }).toEqual({ code: 2, named: true });
  });

  it("corpus-m8 takes `plan` as the mode when a flag value precedes it", async () => {
    const { code, stderr } = await run("corpus-m8.ts", ["--target", "some-dir", "plan"]);
    expect({ code, plan: stderr.includes("plan: --github-output is required") }).toEqual({ code: 2, plan: true });
  });
});
