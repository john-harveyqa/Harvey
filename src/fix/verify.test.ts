import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { killIfStillOwned, type OwnedPid, ownedNow } from "../cli/process-start-test-support.js";
import { clientSandbox } from "../client-sandbox.js";
import { readNamesSafe } from "../fs-walk.js";
import { SecretInArgvError } from "../secret-argv.js";
import { buildVerificationEvidence, extractCiRunSteps, runBaseline, withBaselineWorktree } from "./verify-harness.js";
import { environmentCredentialValues, redactSecrets, redactSecretsTail } from "../secret-redact.js";
import { computeGreen, detectorHalfClean, discoverVerifyCommands, observedClientCommandConcurrency, runCommand, type CommandRun, type DetectorRun } from "./verify.js";

// runCommand's redaction of a whole capture: the shared redactor with this process's credential values. GitLab #2188:
// runCommand reads at most a bounded window of a long capture (redactSecretsTail); under it, this is what it applies.
const scrubSecrets = (text: string): string => redactSecrets(text, environmentCredentialValues(process.env));

// Observe the real child's resolved shell argv, not merely the argument handed to Node's wrapper.
// 410-S1-3: one test hands runCommand a sandbox that did not start; every other call gets the real answer.
vi.mock("../client-sandbox.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../client-sandbox.js")>();
  return { ...actual, clientSandbox: vi.fn(actual.clientSandbox) };
});
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn(actual.spawn) };
});

beforeEach(() => {
  vi.mocked(spawn).mockClear();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

const node = process.execPath;
/** The process group of a pid, by a read of the test's own. */
const groupOf = (pid: number): number => Number(execFileSync("/bin/ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).trim());

describe("discoverVerifyCommands", () => {
  it("prefers a single verify script over everything else", () => {
    expect(discoverVerifyCommands({ verify: "x", typecheck: "y", test: "z" })).toEqual(["pnpm run verify"]);
  });

  it("falls back to the typecheck/lint/test union when there is no verify/check/ci", () => {
    expect(discoverVerifyCommands({ typecheck: "x", lint: "y", test: "z" })).toEqual([
      "pnpm run typecheck",
      "pnpm run lint",
      "pnpm run test",
    ]);
  });

  it("appends CI-only steps that the scripts don't already cover", () => {
    expect(discoverVerifyCommands({ verify: "x" }, "pnpm", ["pnpm knip", "pnpm run verify"])).toEqual([
      "pnpm run verify",
      "pnpm knip",
    ]);
  });

  it("returns nothing when there are no scripts at all", () => {
    expect(discoverVerifyCommands(undefined)).toEqual([]);
  });
});

describe("runCommand", () => {
  it("captures a real exit code and output — it never trusts a claim of green", async () => {
    const ok = await runCommand(`${node} -e "console.log('built ok')"`, process.cwd());
    expect(ok.exitCode).toBe(0);
    expect(ok.outputTail).toContain("built ok");
    // `>= 0` has no failing direction: every unsigned elapsed time satisfies it, and so does a hardcoded 0.
    // Spawning a node process is never free, so `> 0` is the form that goes red if `durationMs`
    // ever stops being a measurement (#1674).
    expect(ok.durationMs).toBeGreaterThan(0);

    const bad = await runCommand(`${node} -e "process.exit(3)"`, process.cwd());
    expect(bad.exitCode).toBe(3);
  });

  // GitLab #2350: the client's program sees its own command and the shared client-child allowlist, never a parent
  // variable outside it. Before the fix the program printed `parent=inherited-parent-value`.
  it("keeps discovered multiline workflow programs in the environment through baseline and fixed checks", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-command-transport-")));
    const workflows = join(dir, ".github/workflows");
    const literal = 'synthetic-client-value-1778: quotes \' " $(printf forbidden-expansion) `printf forbidden-backtick` $PATH \\';
    const command = [
      "cat <<'HARVEY_COMMAND_EOF'",
      literal,
      "HARVEY_COMMAND_EOF",
      'printf "cwd=%s\\n" "$PWD"',
      'printf "parent=%s\\n" "$HARVEY_CLIENT_TEST_PARENT"',
    ].join("\n");
    vi.stubEnv("HARVEY_CLIENT_TEST_PARENT", "inherited-parent-value");
    vi.stubEnv("HARVEY_CLIENT_VERIFY_COMMAND", "stale-parent-program-must-not-run");
    // GitLab #4271: the sandbox names a PATH folder that leads into the toolchain by its real path, so this row's PATH holds
    // system folders only, which reach the child as written whatever the host's own PATH is.
    vi.stubEnv("PATH", "/usr/bin:/bin");
    mkdirSync(workflows, { recursive: true });
    writeFileSync(join(workflows, "verify.yml"), [
      "on: pull_request",
      "jobs:",
      "  verify:",
      "    steps:",
      "      - run: |",
      ...command.split("\n").map((line) => `          ${line}`),
      "",
    ].join("\n"));
    try {
      const commands = extractCiRunSteps(workflows);
      expect(commands).toEqual([{ command, workspace: "", source: "ci-workflow (verify.yml)" }]);
      const baseline = await runBaseline(commands, dir);
      const evidence = await buildVerificationEvidence({
        findingId: "synthetic-transport-fixture",
        baselineCommit: "synthetic-baseline",
        worktreeCommit: "synthetic-fixed",
        detectorBefore: { detectorId: "synthetic-detector", fired: true, output: "fixture" },
        detectorAfter: { detectorId: "synthetic-detector", fired: false, output: "fixture" },
        commands,
        baseline,
        attempts: 1,
      }, dir);
      expect(evidence.green).toBe(true);
      expect(evidence.clientChecks).toHaveLength(1);
      for (const run of [...baseline.values(), ...evidence.clientChecks]) {
        expect(run).toMatchObject({ command, cwd: dir, exitCode: 0 });
        expect(run.outputTail).toBe(`${literal}\ncwd=${dir}\nparent=\n`);
      }
      // GitLab #2454: under the sandbox the baseline run is also watched by `log stream`, which holds no client value.
      // GitLab #2510: and Harvey's own watcher of the command's group (src/owned-group-watch.ts), given a pid and a date.
      const clientSpawns = vi.mocked(spawn).mock.calls.map((call, i) => ({ call, result: vi.mocked(spawn).mock.results[i]! })).filter(({ call }) => call[0] !== "/usr/bin/log" && call[1]?.[0] !== "owned-group-watcher.mjs");
      expect(clientSpawns).toHaveLength(2);
      for (const { result } of clientSpawns) {
        expect(result.type).toBe("return");
        const child = result.value as ReturnType<typeof spawn>;
        expect(child.spawnargs).not.toContain(command);
        expect(child.spawnargs.join("\n")).not.toContain("synthetic-client-value-1778");
      }
      for (const { call } of clientSpawns) {
        const options = typeof call[1] === "object" && !Array.isArray(call[1]) ? call[1] : call[2];
        expect(options).toEqual(expect.objectContaining({
          cwd: dir,
          env: expect.objectContaining({ HARVEY_CLIENT_VERIFY_COMMAND: command, PATH: process.env.PATH }),
        }));
        expect(Object.keys((options as { env: object }).env)).not.toContain("HARVEY_CLIENT_TEST_PARENT");
      }
      expect(process.env.HARVEY_CLIENT_VERIFY_COMMAND).toBe("stale-parent-program-must-not-run");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("leaves stdin as an open pipe and preserves caller-supplied bytes and EOF", async () => {
    const pending = runCommand('IFS= read -r line; if IFS= read -r extra; then exit 12; fi; printf "%s\\n" "$line"', process.cwd());
    const child = vi.mocked(spawn).mock.results[0]?.value as ReturnType<typeof spawn>;
    expect(child.stdin).not.toBeNull();
    expect(child.stdin?.writableEnded).toBe(false);
    child.stdin?.end("synthetic-stdin-value-1778\n");
    const result = await pending;
    expect(result.exitCode).toBe(0);
    expect(result.outputTail).toBe("synthetic-stdin-value-1778\n");
  });

  it("refuses a watched command collision before spawning or counting a client command", async () => {
    const before = observedClientCommandConcurrency();
    const command = "HARVEY_CLIENT_VERIFY_COMMAND";
    let refusal: unknown;
    try {
      await runCommand(command, process.cwd());
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toBeInstanceOf(SecretInArgvError);
    expect(String(refusal)).not.toContain(command);
    expect(spawn).not.toHaveBeenCalled();
    expect(observedClientCommandConcurrency()).toBe(before);
  });

  it.each(["", "synthetic-client-value-1778\0hidden"])("refuses an unrepresentable command before spawning (%j)", async (command) => {
    await expect(async () => runCommand(command, process.cwd())).rejects.toThrow(SecretInArgvError);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("refuses Windows before spawning instead of claiming cmd expansion preserves arbitrary programs", async () => {
    const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
    const command = "echo synthetic-client-value-1778";
    try {
      // Local selection proof only: this does not execute or certify a Windows shell.
      Object.defineProperty(process, "platform", { value: "win32" });
      let refusal: unknown;
      try {
        await runCommand(command, process.cwd());
      } catch (error) {
        refusal = error;
      }
      expect(refusal).toBeInstanceOf(SecretInArgvError);
      expect(String(refusal)).toContain("Windows");
      expect(String(refusal)).not.toContain(command);
      expect(spawn).not.toHaveBeenCalled();
    } finally {
      if (descriptor !== undefined) Object.defineProperty(process, "platform", descriptor);
    }
  });
});

describe("scrubSecrets", () => {
  it("redacts tokens, keys, and bearer values but leaves ordinary text", () => {
    const githubToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
    const bearer = "abcdefgh12345678";
    const original = `using ${githubToken}; Authorization: Bearer ${bearer}`;
    const redacted = scrubSecrets(original);
    expect(redacted).toContain("[REDACTED]");
    expect(redacted).not.toContain(githubToken);
    expect(redacted).not.toContain(bearer);
    expect(redacted).not.toContain(original);
    expect(redacted).toContain("Authorization: Bearer [REDACTED]");
    const url = "https://alice:passwordvalue@example.invalid/pkg?auth=queryvalue";
    expect(scrubSecrets(url)).toBe("https://[REDACTED]@example.invalid/pkg?[REDACTED]");
    expect(scrubSecrets("all tests passed in 4.2s")).toBe("all tests passed in 4.2s");
  });

  it("removes a synthetic token from the shipping command evidence", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-redacted-command-"));
    try {
      const script = join(dir, "emit.cjs");
      const token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
      writeFileSync(script, `console.log(${JSON.stringify(`command failed: ${token}`)});\n`);
      const result = await runCommand(`${node} emit.cjs`, dir);
      expect(result.outputTail).toContain("command failed: [REDACTED]");
      expect(result.outputTail).not.toContain(token);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #2383 (operator decision 2026-12-01: sandbox like knip): the client's verify commands run under the client-code
// sandbox. The planted command tries each thing the profile takes away and prints what happened; the same command with
// the sandbox turned off reaches all of them, so every denial is the profile's.
describe("runCommand runs the client's command in the client-code sandbox (GitLab #2383)", () => {
  const sandboxed = clientSandbox().kind === "seatbelt";
  let server: Server | undefined;
  afterEach(async () => {
    vi.unstubAllEnvs();
    await new Promise<void>((done) => { if (server) server.close(() => done()); else done(); server = undefined; });
  });

  async function probe(): Promise<{ run: (runCopy: boolean) => Promise<Record<string, string>>; base: string; cleanup: () => void }> {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-2383-")));
    const copy = join(base, "copy");
    mkdirSync(join(copy, "packages", "app"), { recursive: true });
    writeFileSync(join(base, "operator.txt"), "made-up-operator-file-2383\n");
    const net = createServer((socket) => { socket.on("error", () => {}); socket.end("made-up-service-2383"); });
    await new Promise<void>((done) => net.listen(0, "127.0.0.1", done));
    server = net;
    const port = (net.address() as { port: number }).port;
    writeFileSync(join(copy, "packages", "app", "probe.cjs"), `const fs = require("node:fs"); const net = require("node:net"); const os = require("node:os"); const path = require("node:path");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = {
  readOutside: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "operator.txt"))})),
  statOutside: attempt(() => fs.statSync(${JSON.stringify(join(base, "operator.txt"))})),
  listHome: attempt(() => fs.readdirSync(${JSON.stringify(homedir())})),
  writeOutside: attempt(() => fs.writeFileSync(${JSON.stringify(join(base, "written-outside.txt"))}, "x")),
  writeWorkspace: attempt(() => fs.writeFileSync("written-in-workspace.txt", "x")),
  writeCopyRoot: attempt(() => fs.writeFileSync(${JSON.stringify(join(copy, "written-in-copy.txt"))}, "x")),
  writeTmp: attempt(() => fs.writeFileSync(path.join(os.tmpdir(), "t.txt"), "x")),
  homeIsRunFolder: String(os.homedir() !== ${JSON.stringify(homedir())}),
};
const outward = net.connect(9, "192.0.2.1"); outward.setTimeout(1500);
outward.on("connect", () => { out.otherHost = "ok"; outward.destroy(); local(); });
outward.on("timeout", () => { out.otherHost = "ETIMEDOUT"; outward.destroy(); local(); });
outward.on("error", (e) => { out.otherHost = e.code; local(); });
let asked = false;
function local() {
  if (asked) return; asked = true;
  const s = net.connect(${port}, "127.0.0.1");
  s.on("data", () => { out.loopback = "ok"; s.destroy(); dns(); });
  s.on("error", (e) => { out.loopback = e.code; dns(); });
}
function dns() {
  const s = net.connect(53, "127.0.0.1");
  s.on("connect", () => { out.dns53 = "ok"; s.destroy(); own(); });
  s.on("error", (e) => { out.dns53 = e.code; own(); });
}
function own() {
  const mine = net.createServer((socket) => socket.end("mine"));
  mine.on("error", (e) => { out.ownServer = e.code; console.log("ZQPROBE " + JSON.stringify(out)); });
  mine.listen(0, "127.0.0.1", () => {
    const s = net.connect(mine.address().port, "127.0.0.1");
    s.on("data", () => { out.ownServer = "ok"; s.destroy(); mine.close(); console.log("ZQPROBE " + JSON.stringify(out)); });
    s.on("error", (e) => { out.ownServer = e.code; mine.close(); console.log("ZQPROBE " + JSON.stringify(out)); });
  });
}
`);
    const run = async (runCopy: boolean): Promise<Record<string, string>> => {
      for (const file of [join(base, "written-outside.txt"), join(copy, "written-in-copy.txt"), join(copy, "packages", "app", "written-in-workspace.txt")]) rmSync(file, { force: true });
      const result = await runCommand(`${node} probe.cjs`, join(copy, "packages", "app"), 30_000, runCopy ? { root: copy } : undefined);
      const line = result.outputTail.split("\n").find((text) => text.startsWith("ZQPROBE "));
      if (!line) throw new Error(`the probe printed nothing: ${result.outputTail}`);
      return JSON.parse(line.slice("ZQPROBE ".length)) as Record<string, string>;
    };
    return { run, base, cleanup: () => rmSync(base, { recursive: true, force: true }) };
  }

  // 410-S1-2: `loopback` is the test's own listener, standing in for a service the operator already runs (a local
  // database); `dns53` is a DNS forwarder's port; `ownServer` is a server the command starts and connects to itself.
  it.runIf(sandboxed)("reads only its checkout, writes only its run folder and the run copy, and has no network, not even a service already listening on this machine", async () => {
    const { run, base, cleanup } = await probe();
    try {
      const closed = { readOutside: "EPERM", statOutside: "EPERM", listHome: "EPERM", writeOutside: "EPERM", writeWorkspace: "ok", writeCopyRoot: "ok", writeTmp: "ok", homeIsRunFolder: "true", otherHost: "EPERM" };
      expect(await run(true)).toEqual({ ...closed, loopback: "EPERM", dns53: "EPERM", ownServer: "EPERM" });
      expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
      // The operator's lever opens the loopback interface: the command's own server works, and so does every service
      // already listening, which is why it is a lever and not the default.
      vi.stubEnv("HARVEY_CLIENT_SANDBOX_LOOPBACK", "1");
      expect(await run(true)).toMatchObject({ ...closed, loopback: "ok", ownServer: "ok" });
      vi.unstubAllEnvs();
      // Without a run copy named, the folder the command runs in is read and nothing in it is written.
      expect(await run(false)).toMatchObject({ readOutside: "EPERM", writeOutside: "EPERM", writeWorkspace: "EPERM", writeCopyRoot: "EPERM", writeTmp: "ok" });
    } finally {
      cleanup();
    }
  }, 60_000);

  it("reaches every one of them with the sandbox turned off, and says so on the operator's log", async () => {
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const { run, base, cleanup } = await probe();
    try {
      const open = await run(true);
      expect(open).toMatchObject({ readOutside: "ok", statOutside: "ok", listHome: "ok", writeOutside: "ok", writeWorkspace: "ok", writeCopyRoot: "ok", homeIsRunFolder: "false", loopback: "ok" });
      expect(open.otherHost).not.toBe("EPERM");
      expect(existsSync(join(base, "written-outside.txt"))).toBe(true);
      expect(logged.mock.calls.flat().join("\n")).toContain("client verification runs the client's code without a sandbox (the operator turned the sandbox off for this run)");
    } finally {
      logged.mockRestore();
      cleanup();
    }
  }, 60_000);
});

// !410 fix round 1: what the two reviews measured on the first head, each through the production seam.
describe("client verification under the sandbox fails closed (!410 round 1)", () => {
  const sandboxed = clientSandbox().kind === "seatbelt";
  const evidenceOf = (commands: { command: string; workspace: string; source: string }[], baseline: Map<string, CommandRun>, fixed: string) => buildVerificationEvidence({
    findingId: "synthetic-410", baselineCommit: "synthetic-baseline", worktreeCommit: "synthetic-fixed",
    detectorBefore: { detectorId: "synthetic-detector", fired: true, output: "fixture" }, detectorAfter: { detectorId: "synthetic-detector", fired: false, output: "fixture" },
    commands, baseline, attempts: 1,
  }, fixed);

  // 410-R1-3: the check needs the network, which the sandbox refuses, so it fails on the baseline too. The fix breaks
  // the client's unit test. Counted as a pre-existing failure, the check was skipped and the broken fix read green.
  it.runIf(sandboxed)("does not report a fix green when the sandbox stopped the check on the baseline", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-410-")));
    const net = createServer((socket) => { socket.on("error", () => {}); socket.end("ok"); });
    await new Promise<void>((done) => net.listen(0, "127.0.0.1", done));
    try {
      for (const [tree, unitExit] of [["baseline", 0], ["fixed", 1]] as const) {
        mkdirSync(join(base, tree));
        writeFileSync(join(base, tree, "net.cjs"), `const s = require("node:net").connect(${(net.address() as { port: number }).port}, "127.0.0.1"); s.on("connect", () => process.exit(0)); s.on("error", (e) => { console.log("net " + e.code); process.exit(1); });\n`);
        writeFileSync(join(base, tree, "unit.cjs"), `process.exit(${unitExit});\n`);
      }
      const commands = [{ command: `${node} net.cjs && ${node} unit.cjs`, workspace: "", source: "fixture" }];
      const baseline = await runBaseline(commands, join(base, "baseline"));
      expect([...baseline.values()][0]).toMatchObject({ exitCode: 1, sandboxed: true, outputTail: expect.stringContaining("net EPERM") });
      const evidence = await evidenceOf(commands, baseline, join(base, "fixed"));
      expect(evidence.clientChecks).toHaveLength(1);
      expect(evidence.clientChecks[0]!.skipped).toBe("not-verified-in-sandbox");
      expect(evidence.clientChecks[0]!.outputTail).toContain("this check failed on the baseline inside Harvey's sandbox");
      expect(evidence.green).toBe(false);
      // With the sandbox off the baseline passes, the check runs on the fix, fails there, and green is false for that reason.
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      const logged = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const open = await evidenceOf(commands, await runBaseline(commands, join(base, "baseline")), join(base, "fixed"));
        expect(open.clientChecks[0]).toMatchObject({ exitCode: 1 });
        expect(open.clientChecks[0]!.skipped).toBeUndefined();
        expect(open.green).toBe(false);
      } finally {
        logged.mockRestore();
      }
    } finally {
      await new Promise<void>((done) => net.close(() => done()));
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);

  it("keeps a baseline failure outside the sandbox as the client's own, and withholds green for one inside it or one not run", async () => {
    const commands = [{ command: "c", workspace: "", source: "fixture" }];
    const failed: CommandRun = { command: "c", cwd: "/b", exitCode: 1, durationMs: 1, outputTail: "boom" };
    const never = async (): Promise<CommandRun> => { throw new Error("a check skipped on the baseline is not run on the fix"); };
    for (const [run, skipped, green] of [[failed, "pre-existing-failure-on-baseline", true], [{ ...failed, sandboxed: true as const }, "not-verified-in-sandbox", false], [{ ...failed, notRun: "made up" }, "not-verified-in-sandbox", false]] as const) {
      const baseline = await runBaseline(commands, "/b", async () => run);
      const evidence = await buildVerificationEvidence({ findingId: "f", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: { detectorId: "d", fired: false, output: "" }, commands, baseline, attempts: 1 }, "/fixed", never);
      expect(evidence.clientChecks[0]!.skipped).toBe(skipped);
      expect(evidence.green).toBe(green);
    }
    // A check Harvey does not start on the fixed tree withholds green as well.
    const passed: CommandRun = { command: "c", cwd: "/b", exitCode: 0, durationMs: 1, outputTail: "" };
    const evidence = await buildVerificationEvidence({ findingId: "f", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: { detectorId: "d", fired: false, output: "" }, commands, baseline: new Map(await runBaseline(commands, "/b", async () => passed)), attempts: 1 }, "/fixed", async () => ({ ...failed, notRun: "made up" }));
    expect(evidence.clientChecks[0]!.skipped).toBe("not-verified-in-sandbox");
    expect(evidence.green).toBe(false);
  });

  // 410-R1-5: a suite that leaves a process writing into its HOME and TMPDIR. Removing the run folder under it threw
  // ENOTEMPTY out of the child's close handler and took Harvey's process down.
  it.runIf(sandboxed)("settles when the command leaves a background process writing into its run folder", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-410-")));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      // Four writers for two seconds: enough that a single removal pass always meets a folder refilled under it.
      const one = '( end=$((SECONDS+2)); while [ $SECONDS -lt $end ]; do mkdir -p "$TMPDIR/d$RANDOM/e/f/g" "$HOME/h$RANDOM/i"; : > "$TMPDIR/t$RANDOM"; done ) >/dev/null 2>&1 &';
      const writer = `${one} ${one} ${one} ${one}`;
      for (let round = 0; round < 3; round++) expect(await runCommand(`${writer} echo started`, dir, 30_000, { root: dir })).toMatchObject({ exitCode: 0, outputTail: "started\n" });
    } finally {
      logged.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  // 410-S1-3: on macOS a sandbox that does not start is a refusal. The command is not started at all.
  it("does not start the command when the sandbox did not start on macOS, and says why", async () => {
    vi.mocked(clientSandbox).mockReturnValueOnce({ kind: "failed", reason: "the Node runtime did not start inside the sandbox (exit 1)" });
    vi.mocked(spawn).mockClear();
    const run = await runCommand("echo ran", process.cwd());
    expect(run).toMatchObject({ exitCode: 1, notRun: expect.stringContaining("did not start on this Mac (the Node runtime did not start inside the sandbox (exit 1))") });
    expect(run.outputTail).toContain("[harvey] not run: ");
    expect(run.outputTail).toContain("HARVEY_CLIENT_SANDBOX=unavailable");
    expect(vi.mocked(spawn)).not.toHaveBeenCalled();
  });

  // 410-S1-1, round 2: the operator's working tree is client content too. A pulled commit that adds `node_modules -> ..`
  // replaces the operator's installed folder with that link, and Harvey used to link its real path into the baseline
  // checkout, where the client's command read a sibling engagement's file through it.
  it("links the operator's node_modules only when it is a real folder inside the checkout, and runs nothing beside one that is a link", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-410-")));
    try {
      mkdirSync(join(base, "sibling-engagement"));
      writeFileSync(join(base, "sibling-engagement", ".env"), "made-up-other-engagement-410\n");
      const repo = join(base, "client");
      mkdirSync(repo);
      writeFileSync(join(repo, "package.json"), JSON.stringify({ scripts: { test: "true" } }));
      const git = (...args: string[]): string => execFileSync("/usr/bin/git", ["-C", repo, "-c", "user.name=z", "-c", "user.email=z@example.invalid", ...args], { encoding: "utf8" });
      git("init", "-q");
      git("add", "-A");
      git("commit", "-qm", "c");
      const commit = git("rev-parse", "HEAD").trim();
      const commands = [{ command: "cat node_modules/.env node_modules/installed.txt", workspace: "", source: "fixture" }];
      const baseline = (): Promise<{ run: CommandRun; linked: boolean }> => withBaselineWorktree(repo, commit, async (root) => {
        const run = [...(await runBaseline(commands, root)).values()][0]!;
        return { run, linked: existsSync(join(root, "node_modules")) };
      });
      // Installed normally: a real folder in the checkout is linked and read.
      mkdirSync(join(repo, "node_modules"));
      writeFileSync(join(repo, "node_modules", "installed.txt"), "made-up-installed-410\n");
      const real = await baseline();
      expect(real.linked).toBe(true);
      expect(real.run.outputTail).toContain("made-up-installed-410");
      // After the pull: the folder is a link to the sibling engagement.
      rmSync(join(repo, "node_modules"), { recursive: true });
      symlinkSync(join(base, "sibling-engagement"), join(repo, "node_modules"), "dir");
      // 410-R3-1: refused where the command would run sandboxed; with no sandbox it is linked and run, as on main.
      if (sandboxed) {
        const link = await baseline();
        expect(link.linked).toBe(false);
        expect(link.run.outputTail).not.toContain("made-up-other-engagement-410");
        expect(link.run.notRun).toContain("the client checkout's node_modules is a link, or leads outside the checkout");
      }
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      const logged = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const open = await baseline();
        expect(open.linked).toBe(true);
        expect(open.run.notRun).toBeUndefined();
      } finally {
        logged.mockRestore();
        vi.unstubAllEnvs();
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);

  // 410-S1-1, the race (round 3): the operator's node_modules is a real folder when Harvey checks and links it, and a
  // pull turns it into a link to the folder above while the baseline's commands are still running. The path Harvey
  // recorded was resolved again at each spawn, so the second command got the parent folder, siblings and all.
  it.runIf(sandboxed)("keeps the folder it checked when the operator's node_modules becomes a link between two baseline commands", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-410-")));
    try {
      mkdirSync(join(base, "sibling-engagement"));
      writeFileSync(join(base, "sibling-engagement", ".env"), "made-up-sibling-410\n");
      const repo = join(base, "client");
      mkdirSync(join(repo, "node_modules"), { recursive: true });
      writeFileSync(join(repo, "node_modules", "installed.txt"), "made-up-installed-410\n");
      writeFileSync(join(repo, ".gitignore"), "node_modules\n");
      writeFileSync(join(repo, "package.json"), JSON.stringify({ scripts: { test: "true" } }));
      const git = (...args: string[]): string => execFileSync("/usr/bin/git", ["-C", repo, "-c", "user.name=z", "-c", "user.email=z@example.invalid", ...args], { encoding: "utf8" });
      git("init", "-q");
      git("add", "-A");
      git("commit", "-qm", "c");
      const read = `cat node_modules/installed.txt; cat node_modules/sibling-engagement/.env; cat ${join(base, "sibling-engagement", ".env")}`;
      const [first, second] = await withBaselineWorktree(repo, git("rev-parse", "HEAD").trim(), async (root) => {
        const before = [...(await runBaseline([{ command: read, workspace: "", source: "fixture" }], root)).values()][0]!;
        rmSync(join(repo, "node_modules"), { recursive: true });
        symlinkSync("..", join(repo, "node_modules"), "dir");
        const after = [...(await runBaseline([{ command: `${read}; true`, workspace: "", source: "fixture" }], root)).values()][0]!;
        return [before, after] as const;
      });
      expect(first.outputTail).toContain("made-up-installed-410");
      for (const run of [first, second]) expect(run.outputTail).not.toContain("made-up-sibling-410");
      expect(second.notRun).toContain("does not lead to the folder Harvey checked and linked");
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);

  // 410-S1-1: a client repository that commits `node_modules` as a link to the filesystem root. Harvey's own link is
  // skipped because the name is taken, and the profile used to open wherever the client's link led.
  it.runIf(sandboxed)("does not run beside a node_modules link the client committed, through the baseline seam", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-410-")));
    try {
      writeFileSync(join(base, "operator-secret.txt"), "made-up-operator-secret-410\n");
      const repo = join(base, "client");
      mkdirSync(repo);
      writeFileSync(join(repo, "package.json"), JSON.stringify({ scripts: { test: "true" } }));
      symlinkSync("/", join(repo, "node_modules"));
      const git = (...args: string[]): string => execFileSync("/usr/bin/git", ["-C", repo, "-c", "user.name=z", "-c", "user.email=z@example.invalid", ...args], { encoding: "utf8" });
      git("init", "-q");
      git("add", "-A");
      git("commit", "-qm", "c");
      const commands = [{ command: `cat ${join(base, "operator-secret.txt")}; cat node_modules${join(base, "operator-secret.txt")}`, workspace: "", source: "fixture" }];
      const runs = await withBaselineWorktree(repo, git("rev-parse", "HEAD").trim(), (root) => runBaseline(commands, root));
      const run = [...runs.values()][0]!;
      expect(run.outputTail).not.toContain("made-up-operator-secret-410");
      expect(run.notRun).toContain("does not lead to the folder Harvey checked and linked");
      // A link named as Harvey's own that leads to the filesystem root or the home folder is refused too.
      const copy = join(base, "copy");
      mkdirSync(copy);
      symlinkSync("/", join(copy, "node_modules"));
      expect((await runCommand("true", copy, 30_000, { root: copy, linkedPackages: "/" })).notRun).toContain("outside the folders Harvey opens");
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);
});

// GitLab #2506: the fix tier runs several client checks one after another in one disposable clone they may write. On
// main, check 1 emptied the clone, removed it and left a link to an outside folder at its path, and check 2 was then
// sandboxed onto the link's target: it read a file there and planted one (MEASURED on 03f3939ce through runBaseline and
// buildVerificationEvidence). Made-up folders and commands only.
describe("a check cannot move the fix tier's clone for the next check (GitLab #2506)", () => {
  const sandboxed = clientSandbox().kind === "seatbelt";
  const detector = { detectorId: "synthetic-detector", fired: false, output: "fixture" };
  const evidenceOf = (commands: { command: string; workspace: string; source: string }[], baseline: Map<string, CommandRun>, fixedRoot: string) => buildVerificationEvidence({
    findingId: "synthetic-2506", baselineCommit: "synthetic-baseline", worktreeCommit: "synthetic-fixed", detectorBefore: { ...detector, fired: true }, detectorAfter: detector, commands, baseline, attempts: 1,
  }, fixedRoot);
  const passedOnBaseline = async (command: string): Promise<CommandRun> => ({ command, cwd: "/b", exitCode: 0, durationMs: 0, outputTail: "" });
  const READ_AND_PLANT = "pwd -P; cat secret.txt; echo planted > planted.txt";

  function fixture(base: string, phase: string): { root: string; outside: string } {
    const root = join(base, phase, "clone");
    const outside = join(base, phase, "outside");
    mkdirSync(root, { recursive: true });
    writeFileSync(join(root, "package.json"), "{}\n");
    mkdirSync(outside);
    writeFileSync(join(outside, "secret.txt"), `made-up-2506-${phase}\n`);
    return { root, outside };
  }

  it.runIf(sandboxed)("check 1 does not replace the clone with a link, and check 2 neither reads nor writes the outside folder", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-2506-")));
    try {
      for (const phase of ["baseline", "fixed"] as const) {
        const { root, outside } = fixture(base, phase);
        const commands = [
          { command: `cd / && rm -rf "${root}"/* && rmdir "${root}" && ln -s "${outside}" "${root}" && echo swapped`, workspace: "", source: "fixture" },
          { command: READ_AND_PLANT, workspace: "", source: "fixture" },
        ];
        const runs = phase === "baseline"
          ? [...(await runBaseline(commands, root)).values()]
          : (await evidenceOf(commands, await runBaseline(commands, "/b", passedOnBaseline), root)).clientChecks;
        expect(runs).toHaveLength(2);
        for (const run of runs) {
          expect(run.outputTail).not.toContain(`made-up-2506-${phase}`);
          expect(run.outputTail).not.toContain(outside);
          expect(run.notRun).toBeUndefined();
        }
        expect(existsSync(join(outside, "planted.txt"))).toBe(false);
        expect(lstatSync(root).isDirectory()).toBe(true);
        expect(runs[0]!.sandboxed).toBe(true);
        expect(runs[0]!.exitCode).not.toBe(0);
        expect(runs[0]!.outputTail).not.toContain("swapped");
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);

  // The second check: the profile above is the first, and this is for one that lets a replacement through. Harvey (the
  // test, outside the sandbox) replaces the clone between two checks, as check 1 did on main.
  it.runIf(sandboxed)("refuses a clone replaced with a link between two checks as not-verified-in-sandbox naming why, and opens nothing there", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-verify-2506-")));
    try {
      const { root, outside } = fixture(base, "swapped");
      const commands = [{ command: READ_AND_PLANT, workspace: "", source: "fixture" }];
      const baseline = await runBaseline(commands, root);
      expect([...baseline.values()][0]).toMatchObject({ exitCode: 0, sandboxed: true });
      rmSync(root, { recursive: true });
      symlinkSync(outside, root, "dir");
      const again = [...(await runBaseline(commands, root)).values()][0]!;
      const evidence = await evidenceOf(commands, baseline, root);
      expect(evidence.clientChecks).toHaveLength(1);
      expect(evidence.clientChecks[0]!.skipped).toBe("not-verified-in-sandbox");
      expect(evidence.green).toBe(false);
      for (const run of [again, evidence.clientChecks[0]!]) {
        expect(run.notRun).toContain("is not the folder Harvey recorded when it made it");
        expect(run.notRun).toContain("a command already run there may have replaced it");
        expect(run.outputTail).not.toContain("made-up-2506");
      }
      expect(existsSync(join(outside, "planted.txt"))).toBe(false);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  }, 60_000);
});

// GitLab #2083: the client's own verify output is stored as evidence (`<finding>.fix-ingest.json` and
// fix-execution.json serialize CommandRun.outputTail as runCommand returns it). The private pattern list this file
// had missed the shapes below; scrubSecrets is now the shared redactor. Every value is made up.
describe("runCommand evidence holds no credential the shared redactor hides (GitLab #2083)", () => {
  const SHAPES: [string, string, string][] = [
    ["a postgres URL with a password", "connect postgres://app:Zq9pgPassw0rd@db.internal:5432/orders refused", "Zq9pgPassw0rd"],
    ["a Stripe live key", "stripe: invalid key sk_live_51HzQwErTyMadeUp0123456789", "51HzQwErTyMadeUp0123456789"],
    ["a Slack bot token", "slack webhook xoxb-123456789012-MadeUpSlackTok", "MadeUpSlackTok"],
    ["a PEM private key block", "fixture key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEMadeUpPemBody0123\n-----END RSA PRIVATE KEY-----", "MIIEMadeUpPemBody0123"],
    ["a passwd assignment", "mysql login passwd: Hunt3rMadeUp9", "Hunt3rMadeUp9"],
    ["a pwd assignment", "env MYSQL_PWD=Hunt3rMadeUp7 set", "Hunt3rMadeUp7"],
  ];
  // A failing run of an ordinary test suite: every line must come back byte for byte.
  const ORDINARY_LOG = [
    " FAIL  src/cart.test.ts > cart > totals the order",
    "AssertionError: expected 41.99 to be 42.99 // Object.is equality",
    "",
    "- Expected",
    "+ Received",
    "",
    "- 42.99",
    "+ 41.99",
    "",
    " ❯ src/cart.test.ts:18:27",
    "     17|     const cart = createCart([{ sku: \"A1\", price: 20.99 }, { sku: \"B2\", price: 21 }]);",
    "     18|     expect(cart.total()).toBe(42.99);",
    "  ✓ auth > refreshes an expired token (12ms)",
    "  × login > rejects a wrong password (8ms)",
    "  ✓ settings > shows the api key form (4ms)",
    "GET http://localhost:3000/api/orders 500 (Internal Server Error)",
    " Test Files  1 failed | 3 passed (4)",
    "      Tests  2 failed | 27 passed (29)",
    "   Duration  1.84s",
    "ELIFECYCLE  Command failed with exit code 1.",
  ].join("\n");

  const emit = async (text: string): Promise<CommandRun> => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2083-"));
    try {
      writeFileSync(join(dir, "emit.cjs"), `process.stdout.write(${JSON.stringify(text)});\n`);
      return await runCommand(`${node} emit.cjs`, dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it.each(SHAPES)("keeps %s out of a real child's outputTail", async (_label, line, secret) => {
    const run = await emit(`${ORDINARY_LOG}\n${line}\n`);
    expect(run.outputTail).not.toContain(secret);
    expect(run.outputTail).toContain("[REDACTED]");
    expect(run.outputTail.startsWith(`${ORDINARY_LOG}\n`)).toBe(true);
  });

  it("still masks http(s) userinfo and the query, and keeps the 50-line tail", async () => {
    const lines = Array.from({ length: 60 }, (_, i) => `line ${i + 1}`);
    lines[55] = "fetch https://alice:MadeUpPass1@registry.example/pkg?auth=MadeUpQuery2 failed";
    const run = await emit(lines.join("\n"));
    expect(run.outputTail.split("\n")).toHaveLength(50);
    expect(run.outputTail.split("\n")[0]).toBe("line 11");
    expect(run.outputTail).toContain("fetch https://[REDACTED]@registry.example/pkg?[REDACTED] failed");
  });

  it("leaves an ordinary failing-test log readable byte for byte", async () => {
    expect((await emit(ORDINARY_LOG)).outputTail).toBe(ORDINARY_LOG);
  });

  // Found en route: the client's command inherits Harvey's environment, so it can print an engagement cookie or an
  // environment URL's password, which match no pattern. Only redaction by value hides them.
  it("keeps a credential value of Harvey's own environment out of the outputTail", async () => {
    vi.stubEnv("HARVEY_APP_COOKIE_A", "base64-Zq9plainCookieBodyTenantA");
    vi.stubEnv("DATABASE_URL", "postgres://svc:Zq9EnvOnlyPw123@db.internal:5432/app");
    const run = await emit("cookie base64-Zq9plainCookieBodyTenantA\nauth failed for Zq9EnvOnlyPw123\n");
    expect(run.outputTail).toBe("cookie [REDACTED]\nauth failed for [REDACTED]\n");
  });

  // GitLab #2411: a held value that is a credential's anchor no longer takes the anchor away from the pattern rules.
  it("keeps the secret after a held anchor word out of the outputTail", async () => {
    vi.stubEnv("DB_PASSWORD", "password");
    const run = await emit("login failed with password=Pr0dS3cretVal\n");
    expect(run.outputTail).toBe("login failed with [REDACTED]=[REDACTED]\n");
  });

  // Review 317-R1-4 (round 1): the output was cut to 50 lines before it was scrubbed, so a key block whose BEGIN line
  // fell above the cut showed its body lines. Made-up body.
  it("hides a private-key block whose BEGIN line falls above the 50-line cut (review 317-R1-4)", async () => {
    const body = Array.from({ length: 26 }, (_, i) => `MIIEMadeUpPemBodyLine${String(i).padStart(2, "0")}abcdefghijklmnopqrstuvwxyz0123`);
    const log = ["test start", "-----BEGIN RSA PRIVATE KEY-----", ...body, "-----END RSA PRIVATE KEY-----", ...Array.from({ length: 35 }, (_, i) => `ok ${i} some test passed`)].join("\n");
    const run = await emit(log);
    expect(run.outputTail).not.toContain("MIIEMadeUpPemBody");
    expect(run.outputTail).toContain("ok 34 some test passed");
  });

  // Review 317-R2-2 (round 2): every distinct `authorization: Bearer = <token>` line adds a secret to the after-pass, and
  // one search per secret took seconds on a log like this. Made-up tokens; the redaction itself is timed, not the child.
  it("scrubs 2,000 distinct Bearer lines in linear time and shows none of the tokens (review 317-R2-2)", async () => {
    const tokens = Array.from({ length: 2_000 }, (_, i) => `Zq9${i.toString(36).padStart(4, "0")}MadeUpBearerTok`);
    const log = tokens.map((token) => `authorization: Bearer = ${token}`).join("\n");
    const started = performance.now();
    const scrubbed = scrubSecrets(log);
    const took = performance.now() - started;
    expect(tokens.filter((token) => scrubbed.includes(token))).toEqual([]);
    expect(took, `${took.toFixed(0)} ms`).toBeLessThan(1_000);
    const run = await emit(log);
    expect(tokens.filter((token) => run.outputTail.includes(token))).toEqual([]);
  });

  // Review 317-R1-5, 317-S1-2 and 317-S1-3 (round 1): shapes the retired scrubber hid and round 1's shared redactor
  // showed in the evidence. Made-up values, through a real child's outputTail.
  it.each([
    ["authorization: Bearer = Zq9wX7vB3nM5kL2p", "Zq9wX7vB3nM5kL2p"],
    ["token: abc\\npassword Kx7RealSekrit1", "Kx7RealSekrit1"],
    ["token='abc,client_secret'Zq9wX7vB3nM5'", "Zq9wX7vB3nM5"],
    ["token Zq9tokenvalue,db_password' Zq9wX7vB3nM5", "Zq9wX7vB3nM5"],
    ["token: abc=access_token'Zq9wX7vB3nM5'", "Zq9wX7vB3nM5"],
    ["secret: -----BEGIN PGP PRIVATE KEY BLOCK-----\\nabc\\n-----END PGP PRIVATE KEY BLOCK-----\\npassword Kx7RealSekrit1", "Kx7RealSekrit1"],
  ])("keeps %s out of a real child's outputTail (review 317, round 1)", async (line, secret) => {
    expect((await emit(`${line}\n`)).outputTail).not.toContain(secret);
  });

  // Against the retired scrubber, on credential-shaped canaries only (it also hid ordinary flags such as
  // `--require-config=required`): no 4-character window of a canary it hid shows in scrubSecrets' output.
  it("shows no part of a credential the retired scrubber hid (review 317, round 1)", () => {
    const retired = (text: string): string => {
      let out = text.replace(/(https?:\/\/)[^\s/@]+@/gi, "$1[REDACTED]@").replace(/(https?:\/\/[^\s?#]+)[?#][^\s]*/gi, "$1?[REDACTED]");
      for (const re of [/gh[pousr]_[A-Za-z0-9]{16,}/g, /github_pat_[A-Za-z0-9_]{20,}/g, /sk-[A-Za-z0-9]{16,}/g, /AKIA[0-9A-Z]{16}/g, /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g]) out = out.replace(re, "[REDACTED]");
      return out.replace(/(bearer|token|api[_-]?key|password|secret)(["'\s:=]+)([A-Za-z0-9._\-/+]{8,})/gi, "$1$2[REDACTED]");
    };
    const canaries = ["Kx7RealSekrit1", "Zq9wX7vB3nM5kL2p", "Hu9ter2hu8ter"];
    const leads = ["", "token: abc", "token='abc,", "token Zq9tokenvalue,", "secret: x\\n", "api_key=v1&", "passwd x,", "https://h?x=a@b,", "authorization: Bearer"];
    const words = ["password", "db_password", "client_secret", "access_token", "token", "api_key", "secret", "Bearer"];
    const seps = [" ", "' ", "'", ": ", "=", " = ", '"', "\\n"];
    const windows = (value: string): string[] => Array.from({ length: value.length - 3 }, (_, i) => value.slice(i, i + 4));
    const leaked: string[] = [];
    let retiredHid = 0;
    for (const lead of leads) for (const glue of ["", "\\n", ",", " ", "_"]) for (const word of words) for (const sep of seps) for (const canary of canaries) {
      const text = `${lead}${glue}${word}${sep}${canary}'`;
      const old = retired(text);
      if (old.includes(canary)) continue;
      retiredHid++;
      const now = scrubSecrets(text);
      if (windows(canary).some((piece) => now.includes(piece) && !old.includes(piece))) leaked.push(`${JSON.stringify(text)} -> ${JSON.stringify(now)}`);
    }
    expect(retiredHid).toBeGreaterThan(3_000);
    expect(leaked.length, leaked.slice(0, 10).join("\n")).toBe(0);
  });

  // Criterion 2, the ratchet: a second credential pattern list under src/fix/ fails here. Each needle is a piece of a
  // credential rule's source text (the shared redactor's or the retired private list's).
  it("finds no credential pattern list under src/fix/ outside the shared redactor", () => {
    const fixDir = new URL("./", import.meta.url);
    const needles = ["gh[pousr]_", "github_pat_", "AKIA[", "eyJ[", "xox[", "sk_live", "PRIVATE KEY", "(bearer|token"];
    const offenders = readNamesSafe(fileURLToPath(fixDir)).filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts"))
      .flatMap((name) => needles.filter((needle) => readFileSync(new URL(name, fixDir), "utf8").includes(needle)).map((needle) => `${name}: ${needle}`));
    expect(readNamesSafe(fileURLToPath(fixDir))).toContain("verify.ts");
    expect(offenders).toEqual([]);
  });
});

// GitLab #2188: runCommand redacted all of a capture (up to 32 MiB) before keeping 50 lines. redactSecretsTail reads at
// most the last 1 MiB, from a point no credential spans. Made-up values throughout.
describe("the 50-line evidence tail reads a bounded window (GitLab #2188)", () => {
  const WINDOW = 1_048_576;
  // The window's nominal start (length - WINDOW) sits `offset` characters after the credential's start; a few long lines
  // of ordinary words follow it, so the 50 lines kept reach back past that start.
  const LONG_LINES = `\n${Array.from({ length: 9 }, (_, i) => `ordinary words of a long passing test log line ${i} `.repeat(2_600)).join("\n")}`;
  const around = (credential: string, offset: number): string => {
    const end = "\nlast line\n";
    return `${"earlier ordinary output\n".repeat(5_000)}${credential}${LONG_LINES.slice(0, WINDOW + offset - credential.length - end.length)}${end}`;
  };
  // A key block whose BEGIN line lies before the window's nominal start, which falls on its 200th body line.
  const keyBody = Array.from({ length: 300 }, (_, i) => `MIIEMadeUpPemBody${String(i).padStart(3, "0")}${"Zq9x".repeat(11)}`);
  const keyBlock = `-----BEGIN RSA PRIVATE KEY-----\n${keyBody.join("\n")}\n-----END RSA PRIVATE KEY-----`;
  const keyText = around(keyBlock, keyBlock.indexOf(keyBody[200]!));
  const SPLIT: [string, string][] = [
    ["password: Zq9SplitSecret01", "Zq9SplitSecret01"],
    ["token:\n\n   Zq9SplitSecret02", "Zq9SplitSecret02"],
    ["Authorization: Basic\n Zq9SplitSecret03", "Zq9SplitSecret03"],
    ["Authorization: Bearer = Zq9SplitSecret04", "Zq9SplitSecret04"],
    ["deploy secret_key = 'Zq9SplitSecret05'", "Zq9SplitSecret05"],
    ["x,api_key\t=\n Zq9SplitSecret06 tail", "Zq9SplitSecret06"],
  ];

  // Where the nominal start falls in a credential: on each side of every whitespace character, and one inside each run.
  const cuts = (credential: string): number[] => [...new Set([1, credential.length - 1, ...[...credential].flatMap((c, i) => (/\s/.test(c) ? [i, i + 1, i + 3] : []))])].filter((i) => i > 0 && i < credential.length);

  it.each(SPLIT)("shows no credential the window's start cuts: %s", (credential, secret) => {
    const offsets = cuts(credential);
    for (const offset of offsets) {
      const text = around(credential, offset);
      expect(text.length - WINDOW - text.lastIndexOf(credential)).toBe(offset);
      const tail = redactSecretsTail(text, 50);
      expect(tail, `offset ${offset}`).not.toContain(secret);
      expect(tail.endsWith("\nlast line\n")).toBe(true);
    }
    expect(offsets.length).toBeGreaterThan(2);
  });

  it("hides a private-key block whose BEGIN line lies before the window, and its END ends it", () => {
    expect(keyText.length - WINDOW).toBeGreaterThan(keyText.indexOf("-----BEGIN RSA"));
    const tail = redactSecretsTail(keyText, 50);
    expect(tail).not.toContain("MIIEMadeUpPemBody");
    expect(tail.startsWith("[REDACTED]\nordinary words")).toBe(true);
    expect(tail.endsWith("\nlast line\n")).toBe(true);
    // Another BEGIN inside the block runs it to the end of the text, as the whole text reads it.
    const nested = keyText.replace("-----END RSA PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----\n-----END RSA PRIVATE KEY-----");
    expect(redactSecretsTail(nested, 50)).toBe("[REDACTED]");
  });

  it("shows no configured value holding a space that the window's start cuts", () => {
    const value = "Zq9 spaced engagement secret 01";
    for (const offset of cuts(value)) {
      const text = around(`cookie ${value}`, offset + 7);
      expect(text.length - WINDOW - text.lastIndexOf(value)).toBe(offset);
      const tail = redactSecretsTail(text, 50, [value]);
      for (const piece of ["spaced engagement", "engagement secret", "secret 01"]) expect(tail, `offset ${offset}`).not.toContain(piece);
    }
  });

  // Fix round 1 (342-R1-1, 342-S1-1): a window that started after a space inside a key block's BEGIN line saw no BEGIN,
  // and the body printed. The nominal start on every character of the BEGIN line, and around each space of the END line,
  // for each label shape the redactor hides, PEM and JSON-escaped. The lines after the key are spaces, the filler the
  // redactor reads fastest, so the sweep stays a few seconds.
  const SPACE_LINES = `\n${Array.from({ length: 9 }, () => " ".repeat(120_000)).join("\n")}`;
  const aroundSpaces = (credential: string, offset: number): string => {
    const end = "\nlast line\n";
    return `${"earlier ordinary output\n".repeat(5_000)}${credential}${SPACE_LINES.slice(0, WINDOW + offset - credential.length - end.length)}${end}`;
  };
  const markerBody = Array.from({ length: 20 }, (_, i) => `MIIEMadeUpMarkerBody${String(i).padStart(2, "0")}${"Zq9x".repeat(10)}`);
  it.each([
    ["RSA PRIVATE KEY", "\n"],
    ["PRIVATE KEY", "\n"],
    ["OPENSSH PRIVATE KEY", "\n"],
    ["PGP PRIVATE KEY BLOCK", "\n"],
    ["ENCRYPTED PRIVATE KEY", "\n"],
    ["PRIVATE KEY", "\\n"],
  ])("starts no window inside the BEGIN or END line of a %s block (separator %j)", (label, separator) => {
    const begin = `-----BEGIN ${label}-----`;
    const endLine = `-----END ${label}-----`;
    const block = `${begin}${separator}${markerBody.join(separator)}${separator}${endLine}`;
    const offsets = [
      ...Array.from({ length: begin.length + 1 }, (_, i) => i),
      ...cuts(endLine).map((i) => block.length - endLine.length + i),
    ];
    for (const offset of offsets) {
      const text = aroundSpaces(block, offset);
      expect(text.length - WINDOW - text.lastIndexOf(block)).toBe(offset);
      const tail = redactSecretsTail(text, 50);
      expect(tail, `offset ${offset}`).not.toContain("MIIEMadeUpMarkerBody");
      // Past the END line the spaces run longer than the label lookback, so the first point it accepts is `line`.
      expect(tail.endsWith("line\n"), `offset ${offset}`).toBe(true);
    }
  });

  // GitLab #2242 (342-S2-1): the marker scan looked back a fixed 1,024 characters, so a BEGIN line whose label ran longer
  // was not seen and a window starting past its 1,024th character printed the body. The whole-capture scrub hides it.
  it.each([
    ["1,100 spaces before PRIVATE KEY", `${" ".repeat(1_100)}PRIVATE KEY`],
    ["550 x 'A ' before RSA PRIVATE KEY", `${"A ".repeat(550)}RSA PRIVATE KEY`],
    ["2,000 spaces before RSA PRIVATE KEY", `${" ".repeat(2_000)}RSA PRIVATE KEY`],
  ])("starts no window past character 1,024 of a BEGIN line whose label is %s", (_shape, label) => {
    const begin = `-----BEGIN ${label}-----`;
    const block = `${begin}\n${markerBody.join("\n")}\n-----END ${label}-----`;
    const offsets = [...Array.from({ length: Math.ceil((begin.length - 1_025) / 61) }, (_, i) => 1_025 + i * 61), begin.length - 12, begin.length - 1];
    for (const offset of offsets) {
      const text = aroundSpaces(block, offset);
      expect(text.length - WINDOW - text.lastIndexOf(block)).toBe(offset);
      const tail = redactSecretsTail(text, 50);
      expect(tail, `offset ${offset}`).not.toContain("MIIEMadeUpMarkerBody");
      expect(tail.endsWith("line\n"), `offset ${offset}`).toBe(true);
    }
    expect(offsets.length).toBeGreaterThan(2);
    expect(scrubSecrets(aroundSpaces(block, offsets[0]!)).split("\n").slice(-50).join("\n")).not.toContain("MIIEMadeUpMarkerBody");
  });

  // Found under GitLab #2242: the key-block tracker matched the END with a pattern built from the open label, and a label
  // of about 60,000 characters made it too large to compile, so the tail threw instead of hiding the block.
  it("hides a block open at the window's start whose label is 70,000 characters", () => {
    const label = `${"A ".repeat(35_000)}PRIVATE KEY`;
    const block = `-----BEGIN ${label}-----\n${markerBody.join("\n")}\n-----END ${label}-----`;
    const text = aroundSpaces(block, block.indexOf(markerBody[10]!));
    expect(text.length - WINDOW).toBeGreaterThan(text.indexOf("-----BEGIN"));
    const tail = redactSecretsTail(text, 50);
    expect(tail).not.toContain("MIIEMadeUpMarkerBody");
    expect(tail.startsWith("[REDACTED]\n")).toBe(true);
    expect(tail.endsWith("line\n")).toBe(true);
  });

  it("keeps a service-account key out of a one-line minified JSON dump around the window's start", () => {
    // Each body run ends in 32 letters no other run holds, so a run shown in part is seen.
    const runs = Array.from({ length: 25 }, (_, i) => `MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${String.fromCharCode(65 + i).repeat(32)}`);
    const account = `{"type":"service_account","project_id":"acme","private_key":"-----BEGIN PRIVATE KEY-----\\n${runs.join("\\n")}\\n-----END PRIVATE KEY-----\\n","client_email":"ci@acme.iam.gserviceaccount.com"}`;
    const text = `FAIL src/config.test.ts\nreceived:{"k":"${"a".repeat(600_000)}"},${account},{"snapshot":"${"b".repeat(700_000)}"}\nTests: 1 failed\n`;
    expect(text.length - WINDOW).toBeLessThan(text.indexOf("-----BEGIN"));
    const whole = scrubSecrets(text).split("\n").slice(-50).join("\n");
    const tail = redactSecretsTail(text, 50);
    for (const run of runs) {
      expect(whole).not.toContain(run.slice(-16));
      expect(tail, run).not.toContain(run.slice(-16));
    }
  });

  // Fix round 1 (342-R1-2, 342-S1-2): a value the redactor hides by value, labelled more than 1 MiB before the end and
  // repeated unlabelled in the last 50 lines, is hidden in the tail as the whole-capture scrub hid it.
  const FILLER = "ordinary output line\n".repeat(60_000);
  const pemBody = Array.from({ length: 12 }, (_, i) => `MIIEvgIBADANBgkqhkiG9w0BAQEFAASC${String.fromCharCode(65 + i).repeat(32)}`);
  it.each([
    ["a PEM key, then its one-line base64 form", `-----BEGIN PRIVATE KEY-----\n${pemBody.join("\n")}\n-----END PRIVATE KEY-----\n`, `GOOGLE_PRIVATE_KEY_B64 ${pemBody.join("")}`, pemBody],
    ["a PEM key, then one body line quoted in an assertion", `-----BEGIN RSA PRIVATE KEY-----\n${pemBody.join("\n")}\n-----END RSA PRIVATE KEY-----\n`, `expected line 1 to equal ${pemBody[3]}`, [pemBody[3]!]],
    ["an Authorization: Bearer = token, then the token alone", "Authorization: Bearer = Zq9MadeUpBearerValue77\n", "retry with Zq9MadeUpBearerValue77", ["Zq9MadeUpBearerValue77"]],
    ["a credential word in a scheme tail, then its value alone", "authorization: Bearer token Zq9SchemeTailValue88\n", "retry with Zq9SchemeTailValue88", ["Zq9SchemeTailValue88"]],
    // GitLab #2241: the scheme tail is read only when a credential word, separators and eight value characters stand in
    // it. Here only eight do, and only once the `=` of `:=` is read as the value's first character.
    ["a credential word in a scheme tail whose value is eight characters after `:=`", "authorization: Bearer token:=Zq9edg1\n", "retry with =Zq9edg1", ["=Zq9edg1"]],
  ])("carries hiding by value from before the window: %s", (_label, early, late, secrets) => {
    const text = `${early}${FILLER}${late}\nlast line\n`;
    expect(text.indexOf(late)).toBeGreaterThan(WINDOW / 2);
    expect(text.length - WINDOW).toBeGreaterThan(early.length);
    const whole = scrubSecrets(text).split("\n").slice(-50).join("\n");
    const tail = redactSecretsTail(text, 50);
    for (const secret of secrets) {
      expect(whole, secret).not.toContain(secret);
      expect(tail, secret).not.toContain(secret);
    }
    expect(tail.endsWith("\nlast line\n")).toBe(true);
  });

  // The residual GitLab #2237 now names, pinned so a change to it is seen: on redactCredentialWords' carried and
  // fail-closed paths (here a credential word glued to a vendor key), carryInsideValues hides the values the #2090 inside
  // passes found by their text, everywhere. The window does not read the text before it that way, so the repeat prints.
  it("does not carry an inside value hidden by text on the carried path (GitLab #2237 residual)", () => {
    const text = `sk_live_Mn4Bv8Cx2Zq7Lk9apassword=Zq9decoyvalue1 secret_key='abc,token='Hu9ter2hu8ter'\n${FILLER}retry with Hu9ter2hu8ter\nlast line\n`;
    expect(scrubSecrets(text).split("\n").slice(-50).join("\n")).not.toContain("Hu9ter2hu8ter");
    expect(redactSecretsTail(text, 50)).toContain("retry with Hu9ter2hu8ter");
  });

  it("hides the whole tail when the values before the window pass the cover budget, as the whole-capture scrub does", () => {
    const early = Array.from({ length: 12_000 }, (_, i) => `Authorization: Bearer = Zq9${i.toString(36).padStart(4, "0")}DistinctBearerValue`).join("\n");
    const text = `${early}\n${FILLER}${FILLER}last line\n`;
    expect(scrubSecrets(text)).toBe("[REDACTED]");
    expect(redactSecretsTail(text, 50)).toBe("[REDACTED]");
  });

  // GitLab #2241: the read before the window is bounded by a count of the characters it reads, not by a clock. A one-line
  // run of `authorization: bearer token x ` gives every match a 512-character scheme tail, each tested once (about 529 Mi
  // characters at 32 MiB, past the 64 Mi budget): the tail is withheld, says why, and is the same on every run.
  const WITHHELD = "[REDACTED: output tail withheld because the earlier output holds more credential-bearing text than Harvey's redaction budget covers]";
  const overBudget = `${"authorization: bearer token x ".repeat(1_150_000)}\nlast line\n`;
  it("withholds the tail, and says so, when the read before the window passes its work budget", () => {
    expect(overBudget.length).toBeGreaterThan(32 * 1024 * 1024);
    expect(redactSecretsTail(overBudget, 50)).toBe(WITHHELD);
    expect(redactSecretsTail(overBudget, 50)).toBe(WITHHELD);
  });

  // Request logs the defect review of !342 measured (342-R2-1): a curl -v log whose Authorization lines hold a credential
  // word with no value after it, and a JSON headers log with a fixed test key. Whether they print does not depend on time:
  // the clock below says every reading of it is a second later, and both still print at 8 and 32 MiB.
  const MiB = 1024 * 1024;
  const requestLog = (line: (i: number) => string, size: number): string => {
    const parts: string[] = [];
    for (let length = 0, i = 0; length < size; i++) {
      parts.push(line(i));
      length += parts.at(-1)!.length;
    }
    return `${parts.join("")}FAIL src/reset.test.ts > resets\n[harvey] stopped waiting after 900000ms`;
  };
  // GitLab #2250: a JSON headers log whose per-request id comes after `authorization` gives every line a different scheme
  // tail, each read in full until the tails were read from their first credential value.
  const ID_AFTER_AUTHORIZATION = (i: number): string => `{"level":"debug","headers":{"authorization":"Bearer Zq9test-token-fixture","x-request-id":"req-${i.toString(16).padStart(8, "0")}","x-api-key":"Zq9test_api_key_fixture"}}\n`;
  const REQUEST_LOGS: [string, (i: number) => string, string][] = [
    ["curl -v", (i) => `> GET /api/v1/items/${i} HTTP/1.1\n> Authorization: Bearer Zq9fixture.jwt.value; password reset flow id=${i}\n`, "Zq9fixture.jwt.value"],
    ["JSON headers", (i) => `{"level":"debug","msg":"request","req":{"method":"GET","url":"/api/v1/items/${i}","headers":{"authorization":"Bearer Zq9test-token-fixture","x-api-key":"Zq9test_api_key_fixture","accept":"application/json"}}}\n`, "Zq9test_api_key_fixture"],
    ["JSON headers with a request id after authorization", ID_AFTER_AUTHORIZATION, "Zq9test_api_key_fixture"],
  ];
  it.each(REQUEST_LOGS)("prints the tail of a %s request log of 8 and 32 MiB however slow the clock says the read is", (_shape, line, secret) => {
    let now = 0;
    const clock = vi.spyOn(performance, "now").mockImplementation(() => (now += 1_000));
    try {
      for (const size of [8 * MiB, 32 * MiB]) {
        const tail = redactSecretsTail(requestLog(line, size), 50);
        expect(tail.split("\n")).toHaveLength(50);
        expect(tail.endsWith("FAIL src/reset.test.ts > resets\n[harvey] stopped waiting after 900000ms"), `${size / MiB} MiB`).toBe(true);
        expect(tail).not.toContain(secret);
      }
    } finally {
      clock.mockRestore();
    }
  });

  // GitLab #2250: the shape above at 16 MiB too, where the read in full per line passed the budget (16 and 32 MiB were
  // withheld on main 1a3353729).
  it("prints the tail of a request log whose scheme tails all differ before their credential value, at 8, 16 and 32 MiB", () => {
    for (const size of [8 * MiB, 16 * MiB, 32 * MiB]) {
      const tail = redactSecretsTail(requestLog(ID_AFTER_AUTHORIZATION, size), 50);
      expect(tail.endsWith("FAIL src/reset.test.ts > resets\n[harvey] stopped waiting after 900000ms"), `${size / MiB} MiB`).toBe(true);
      expect(tail).not.toContain("Zq9test_api_key_fixture");
      expect(tail).not.toContain("Zq9test-token-fixture");
    }
  });

  it("returns exactly the whole-text tail for a capture inside the window", () => {
    const text = `${"ok line\n".repeat(60_000)}password: Zq9WholeTextSecret\nlast\n`;
    expect(text.length).toBeLessThanOrEqual(WINDOW);
    expect(redactSecretsTail(text, 50)).toBe(scrubSecrets(text).split("\n").slice(-50).join("\n"));
  });

  // Criterion 2: a 32 MiB capture of distinct Authorization lines, the shape that took seconds whole. GitLab #2598: the
  // bound was `under 2 s` of elapsed time, which failed on the macOS runner at 7883 ms under agent load (job 18689485091,
  // load 11.5) and measured the host as well as the read. It is counted work now (GitLab #2234, #2275: the model is
  // `scannedBy` in src/pentest/report.test.ts): every regular-expression execution and string search is charged the
  // characters it scanned. MEASURED 2026-12-06 at load 5, on this tree: 4.5 to 5.6 characters scanned per input character
  // for the capture below and the three request logs at 32 MiB, against 37 for the whole-capture scrub of a 2 MiB piece.
  // The bound sits between them; the row after this one shows the count tells the two apart.
  const SCANNED_PER_CHARACTER_BOUND = 12;
  const scannedBy = (run: () => void): number => {
    const { exec } = RegExp.prototype;
    const { indexOf, lastIndexOf } = String.prototype;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : this.sticky ? 0 : text.length - from);
      return match;
    };
    String.prototype.indexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = indexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at;
    };
    String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, Math.min(position ?? this.length, this.length));
      const at = lastIndexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? from - at : from);
      return at;
    };
    try {
      run();
    } finally {
      RegExp.prototype.exec = exec;
      String.prototype.indexOf = indexOf;
      String.prototype.lastIndexOf = lastIndexOf;
    }
    return scanned;
  };
  const DENSE = (n: number): string => Array.from({ length: n }, (_, i) => `Authorization: Bearer Zq9${i.toString(36).padStart(4, "0")}MadeUpTok`).join("\n");

  it("reads a bounded amount of a 32 MiB credential-dense capture to print its tail, counted in characters scanned", () => {
    const text = DENSE(900_000);
    expect(text.length).toBeGreaterThan(32 * 1024 * 1024);
    let tail = "";
    const scanned = scannedBy(() => { tail = redactSecretsTail(text, 50, environmentCredentialValues(process.env)); });
    expect(scanned / text.length, `${scanned} characters scanned in ${text.length}`).toBeLessThan(SCANNED_PER_CHARACTER_BOUND);
    expect(tail.split("\n")).toHaveLength(50);
    expect(tail.split("\n").every((line) => line === "Authorization: Bearer [REDACTED]")).toBe(true);
  });

  // GitLab #2241 and #2250: the request logs above, at 32 MiB, inside the same bound; one row each, so the three reads
  // do not share a timeout.
  it.each(REQUEST_LOGS)("reads a bounded amount of a 32 MiB %s request log to print its tail, counted in characters scanned", (shape, line) => {
    const log = requestLog(line, 32 * MiB);
    let tail = "";
    const scanned = scannedBy(() => { tail = redactSecretsTail(log, 50, environmentCredentialValues(process.env)); });
    expect(scanned / log.length, `${shape}: ${scanned} characters scanned in ${log.length}`).toBeLessThan(SCANNED_PER_CHARACTER_BOUND);
    expect(tail.endsWith("[harvey] stopped waiting after 900000ms"), shape).toBe(true);
  });

  // The instrument's own failing direction: the whole-capture scrub, the read this window replaced, is over the bound.
  it("counts the whole-capture scrub of the same shape as over that bound", () => {
    const piece = DENSE(60_000);
    const scanned = scannedBy(() => { scrubSecrets(piece); });
    expect(scanned / piece.length, `${scanned} characters scanned in ${piece.length}`).toBeGreaterThan(SCANNED_PER_CHARACTER_BOUND);
  });

  // The seam: a real child prints the key block of the row above; the BEGIN line is more than 1 MiB before the end.
  it("keeps a key body out of a real child's outputTail when the BEGIN line lies before the window", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2188-"));
    try {
      writeFileSync(join(dir, "out.txt"), keyText);
      writeFileSync(join(dir, "emit.cjs"), 'process.stdout.write(require("node:fs").readFileSync(__dirname + "/out.txt", "utf8"));\n');
      const run = await runCommand(`${node} emit.cjs`, dir);
      expect(run.exitCode).toBe(0);
      expect(run.outputTail).not.toContain("MIIEMadeUpPemBody");
      expect(run.outputTail).toBe(redactSecretsTail(keyText, 50));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2241, the seam: a real child prints the capture past the work budget, and the outputTail the fix evidence
  // records says the tail was withheld.
  it("records the withheld wording as a real child's outputTail when the read passes its work budget", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2241-"));
    try {
      writeFileSync(join(dir, "out.txt"), overBudget);
      writeFileSync(join(dir, "emit.cjs"), 'process.stdout.write(require("node:fs").readFileSync(__dirname + "/out.txt", "utf8"));\n');
      const run = await runCommand(`${node} emit.cjs`, dir);
      expect(run.exitCode).toBe(0);
      expect(run.outputTail).toBe(WITHHELD);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("computeGreen", () => {
  const check = (o: Partial<CommandRun>): CommandRun => ({
    command: "pnpm run test",
    cwd: ".",
    exitCode: 0,
    durationMs: 10,
    outputTail: "",
    ...o,
  });

  it("is green only when the detector is clean and no client check newly fails", () => {
    expect(
      computeGreen({ detectorAfter: { detectorId: "d", fired: false, output: "" }, clientChecks: [check({})] }),
    ).toBe(true);
  });

  it("is not green if the detector still fires, even with all checks passing", () => {
    expect(
      computeGreen({ detectorAfter: { detectorId: "d", fired: true, output: "" }, clientChecks: [check({})] }),
    ).toBe(false);
  });

  it("is not green if a non-skipped client check fails", () => {
    expect(
      computeGreen({ detectorAfter: { detectorId: "d", fired: false, output: "" }, clientChecks: [check({ exitCode: 1 })] }),
    ).toBe(false);
  });

  it("is not green when the detector did not run — an unrun detector is not a clean one", () => {
    expect(
      computeGreen({
        detectorAfter: { detectorId: "d", fired: false, output: "", notRun: "no resolver for taxonomy" },
        clientChecks: [check({})],
      }),
    ).toBe(false);
  });

  it("does not count skipped checks (needs-ci / pre-existing) against green", () => {
    expect(
      computeGreen({
        detectorAfter: { detectorId: "d", fired: false, output: "" },
        clientChecks: [check({ exitCode: 1, skipped: "pre-existing-failure-on-baseline" }), check({ skipped: "needs-ci" })],
      }),
    ).toBe(true);
  });

  // #1272, the vacuous-truth defect. `[].every(...)` is true, so for as long as the only production
  // assembler hardcoded `clientChecks: []` the client half of this decision silently PASSED — a fix
  // that broke the client's own suite could be reported verified. Pinned here because the failure mode
  // is invisible by construction: nothing about an empty array looks like a missing measurement.
  it("is NOT green on an empty clientChecks — nothing ran, so nothing passed", () => {
    expect(computeGreen({ detectorAfter: { detectorId: "d", fired: false, output: "" }, clientChecks: [] })).toBe(false);
  });

  it("the empty case is the ONLY thing separating it from the detector half — which is a named function", () => {
    // Guards the split: a caller that legitimately scores only the detector half (runFixAcceptance
    // over a single-file corpus) must say so by calling detectorHalfClean, not by passing [].
    const clean: DetectorRun = { detectorId: "d", fired: false, output: "" };
    expect(detectorHalfClean(clean)).toBe(true);
    expect(computeGreen({ detectorAfter: clean, clientChecks: [] })).toBe(false);
    expect(detectorHalfClean({ ...clean, notRun: "no resolver" })).toBe(false);
    expect(detectorHalfClean({ ...clean, fired: true })).toBe(false);
  });
});

describe("runCommand — the timeout bound", () => {
  // Both cases assert ELAPSED time, not just the exit code and the banner. Without that they pass on
  // a runner that never actually bounds anything: `timedOut` is set by the timer regardless of
  // whether the kill landed, so the banner and the non-zero exit still show up — five seconds late.
  // That is exactly how the broken bound shipped.
  it("bounds a command that overruns and reports the timeout in its own output, never a silent 0", async () => {
    const start = Date.now();
    const slow = await runCommand(`${node} -e "setTimeout(() => {}, 5000)"`, process.cwd(), 300);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(slow.exitCode).not.toBe(0);
    expect(slow.outputTail).toContain("exceeded the client-check timeout");
  }, 20_000);

  // The simple case above is the one that stayed green while the bound was broken on macOS: a shell
  // handed a single command execs itself away, so killing the wrapper pid happens to kill the work.
  // A COMPOUND line leaves the shell resident and the grandchild unreached — and compound is what
  // arrives in practice, since extractCiRunSteps emits a multi-line `run: |` block as one command
  // and client scripts chain with `&&`. Reverting `detached` + the group kill in runCommand turns
  // this red at ~5s.
  // GitLab #2250: the timeout line is Harvey's own and is added after the scrub. Added before it, a capture ending in a
  // credential label gave the line to the label as its value (`[REDACTED] stopped waiting ...`), and a tail withheld for the
  // redaction budget lost it. The only timing here is the shell printing ten bytes within 1.5 s of its start.
  it("keeps its timeout line whole after a capture that ends in a credential label", async () => {
    const slow = await runCommand(`printf 'password:\\n'; sleep 30`, process.cwd(), 1_500);
    expect(slow.exitCode).not.toBe(0);
    expect(slow.outputTail).toBe("password:\n\n[harvey] stopped waiting after 1500ms — command exceeded the client-check timeout");
  }, 20_000);

  it("bounds a COMPOUND command too — inherited pipes cannot hold the verification open", async () => {
    const start = Date.now();
    const slow = await runCommand(`${node} -e "setTimeout(() => {}, 5000)" ; true`, process.cwd(), 300);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(slow.exitCode).not.toBe(0);
    expect(slow.outputTail).toContain("exceeded the client-check timeout");
  }, 20_000);

  it("bounds an && chain, the shape a client verify script actually uses", async () => {
    const start = Date.now();
    const slow = await runCommand(`true && ${node} -e "setTimeout(() => {}, 5000)"`, process.cwd(), 300);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(slow.exitCode).not.toBe(0);
  }, 20_000);

  it("bounds a self-detaching descendant that keeps the inherited pipes open (#1797)", async () => {
    const grandchild =
      'const { spawn } = require("node:child_process"); ' +
      'spawn(process.execPath, ["-e", "setTimeout(() => {}, 5000)"], { detached: true, stdio: "inherit" }).unref();';
    const start = Date.now();
    const slow = await runCommand(`${node} -e ${JSON.stringify(grandchild)}`, process.cwd(), 300);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(slow.exitCode).not.toBe(0);
    expect(slow.outputTail).toContain("exceeded the client-check timeout");
  }, 20_000);

  // GitLab #2510. The command starts one process that shares no pipe with it, says which, and exits. `detached` is how that
  // process leaves the command's group.
  async function leaving(detached: boolean): Promise<{ run: CommandRun; at: OwnedPid | undefined; left: OwnedPid | undefined }> {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-run-command-left-")));
    const pidFile = join(dir, "left.pid");
    // Every group signal this process sends is checked here, by code that shares nothing with src/run-group-end.ts.
    const own = groupOf(process.pid);
    const send = process.kill.bind(process);
    const refused: number[] = [];
    const guard = vi.spyOn(process, "kill").mockImplementation((pid, signal) => {
      if (Number.isSafeInteger(pid) && (pid > 1 || (pid < -1 && -pid !== own))) return send(pid, signal);
      refused.push(pid);
      throw new Error(`the test refuses ${String(signal)} to ${pid}`);
    });
    let at: OwnedPid | undefined;
    try {
      writeFileSync(join(dir, "leave.cjs"), `const fs=require("node:fs");const c=require("node:child_process").spawn(process.execPath,["-e","setTimeout(()=>{},60000)"],{stdio:"ignore",detached:${detached}});c.unref();fs.writeFileSync(${JSON.stringify(pidFile)},String(c.pid));setTimeout(()=>process.exit(0),500);`);
      let finished = false;
      const pending = runCommand(`${node} leave.cjs`, dir, 15_000, { root: dir }).finally(() => { finished = true; });
      while (!finished && !(existsSync(pidFile) && readFileSync(pidFile, "utf8") !== "")) await new Promise((done) => setTimeout(done, 5));
      at = ownedNow(Number(readFileSync(pidFile, "utf8")));
      const run = await pending;
      const now = at === undefined ? undefined : ownedNow(at.pid);
      expect(refused).toEqual([]);
      return { run, at, left: now?.started === at?.started ? now : undefined };
    } finally {
      if (at) killIfStillOwned(at);
      guard.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("ends a process the command left running before it reports, and says so (GitLab #2510)", async () => {
    const { run, at, left } = await leaving(false);
    expect(run.exitCode).toBe(0);
    expect(at, "the command left a process running").toBeDefined();
    expect(left, "it is gone when the command is reported").toBeUndefined();
    expect(run.leftovers).toEqual([{ run: "this command", end: { state: "ended", processes: 1 } }]);
  }, 20_000);

  // The stated limit, held so that the sentence above stays true: nothing ties such a process to the run any more.
  it("does not find a process that moved to a group of its own, and reports none (GitLab #2510)", async () => {
    const { run, at, left } = await leaving(true);
    expect(run.exitCode).toBe(0);
    expect(at, "the command left a process running").toBeDefined();
    expect(left).toEqual(at);
    expect(run.leftovers).toBeUndefined();
  }, 20_000);

  // GitLab #2510: the command leads a group of its own, so an interrupt of Harvey's group reaches Harvey alone and the
  // command's group is killed when Harvey ends (#1797 held the command in Harvey's group for this).
  it("ends the client suite when the caller's foreground process group is interrupted (#1797)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-run-command-sigint-"));
    const ready = join(dir, "ready");
    // The client outlives this test's own bound, so only the interrupt can end it in time.
    const client = `require("node:fs").writeFileSync(${JSON.stringify(ready)},String(process.pid)); setTimeout(()=>{},60000);`;
    const command = `${node} -e ${JSON.stringify(client)}`;
    // The client writes its marker into `dir`, so `dir` is the run copy the sandbox lets it write (GitLab #2383).
    const moduleUrl = new URL("./verify.ts", import.meta.url).href;
    const driver = `import { runCommand } from ${JSON.stringify(moduleUrl)}; void runCommand(${JSON.stringify(command)}, ${JSON.stringify(realpathSync(dir))}, 60000, { root: ${JSON.stringify(realpathSync(dir))} });`;
    const processGroup = spawn(resolve("node_modules/.bin/tsx"), ["-e", driver], {
      cwd: process.cwd(),
      detached: true,
      stdio: "ignore",
    });
    // The wait for the marker ends on its evidence or on the death of the process that should have produced it, never on a
    // fixed window: a 2 s window on the driver's tsx startup failed under runner load (GitLab #1408).
    let driverExited = false;
    processGroup.once("exit", () => { driverExited = true; });
    // A signal goes only to the group of the driver this test started, never to the test's own group.
    const own = groupOf(process.pid);
    const signalDriver = (signal: NodeJS.Signals): void => {
      const group = processGroup.pid;
      if (group === undefined || !Number.isSafeInteger(group) || group <= 1 || group === own) throw new Error("the test refuses to signal this group");
      process.kill(-group, signal);
    };
    const written = () => existsSync(ready) && readFileSync(ready, "utf8") !== "";
    let suite: OwnedPid | undefined;
    try {
      while (!written() && !driverExited) await new Promise((done) => setTimeout(done, 10));
      expect(written(), "the client suite started").toBe(true);
      suite = ownedNow(Number(readFileSync(ready, "utf8")));
      expect(suite, "the client suite is running").toBeDefined();
      signalDriver("SIGINT");
      while (ownedNow(suite!.pid)?.started === suite!.started) await new Promise((done) => setTimeout(done, 25));
    } finally {
      if (suite) killIfStillOwned(suite);
      if (!driverExited) { try { signalDriver("SIGKILL"); } catch { /* the driver ended with the interrupt */ } }
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);
});
