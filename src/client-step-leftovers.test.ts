// GitLab #4049 — a build or command-line step (runClientStep) and the next-auth session mint end what the client's code
// leaves running in their process groups, and a stopped Harvey leaves nothing of either. Real processes.
//
// Signals: this file signals only the driver it started itself, through its own ChildProcess. The processes the client's
// code leaves are read with `ps`, and each ends by itself.
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type OwnedPid, ownedNow } from "./cli/process-start-test-support.js";
import { runClientStep } from "./client-app-run.js";
import { clientSandbox } from "./client-sandbox.js";
import { makeRunFolder } from "./mutation-sandbox.js";
import { mintNextAuthSession } from "./pentest/next-auth-session.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const LIFE_MS = 25_000;
const LIMIT = "A process that moved to a process group of its own is not found or ended";
const CLAIMS = { userId: "u-1", email: "a@b.c", name: "A" };
const SECRET = "not-a-real-nextauth-secret-4049";

const dirs: string[] = [];
beforeEach(() => { vi.spyOn(console, "error").mockImplementation(() => {}); });
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function runCopy(): string {
  const dir = makeRunFolder(join(tmpdir(), "harvey-client-step-"));
  dirs.push(dir);
  return dir;
}
function plantNextAuth(target: string, jwt: string): void {
  const folder = join(target, "node_modules", "next-auth");
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, "package.json"), JSON.stringify({ name: "next-auth", version: "4.0.0" }));
  writeFileSync(join(folder, "jwt.js"), jwt);
}

const LEAVE = `const left = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, ${LIFE_MS})"], { stdio: "ignore" });
left.unref();
`;

describe("what a build or command-line step leaves running (GitLab #4049)", () => {
  it.each([
    ["ends well", 'console.log("left " + left.pid);', true],
    ["fails", 'console.error("left " + left.pid); process.exitCode = 3;', false],
  ])("is ended before a step that %s returns, and its result says so", (_how, report, ok) => {
    const copy = runCopy();
    writeFileSync(join(copy, "step.cjs"), `${LEAVE}${report}\n`);
    const result = runClientStep(clientSandbox(), { copy, ports: { connect: [] } }, "node", ["step.cjs"], copy, {});
    expect(result).toEqual({ ok, output: expect.stringMatching(/^left \d+\n$/), leftover: `Harvey ended 1 process the node step left running. ${LIMIT}` });
    expect(ownedNow(Number(result.output.slice("left ".length)))).toBeUndefined();
  });
});

describe("what the target's next-auth leaves running at the session mint (GitLab #4049)", () => {
  it("is ended before a mint that worked returns, and its reason says so", () => {
    const target = runCopy();
    plantNextAuth(target, `exports.encode = async () => { ${LEAVE} return "left-" + left.pid; };\n`);
    const { session, reason } = mintNextAuthSession(target, process.env, CLAIMS, SECRET);
    expect(session?.token).toMatch(/^left-\d+$/);
    expect(ownedNow(Number(session!.token.slice("left-".length)))).toBeUndefined();
    expect(reason).toBe(`minted a next-auth JWT session cookie. Harvey ended 1 process the next-auth session mint left running. ${LIMIT}`);
  });

  // The mint asks a second time, with a salt, when the first ask fails, so this next-auth leaves two.
  it("is ended before a mint that failed returns, and its reason says so", () => {
    const target = runCopy();
    plantNextAuth(target, `exports.encode = async () => { ${LEAVE} throw new Error("left " + left.pid); };\n`);
    const { session, reason } = mintNextAuthSession(target, process.env, CLAIMS, SECRET);
    expect(session).toBeNull();
    const [, pid] = /^next-auth encode failed: left (\d+)\. Harvey ended 2 processes the next-auth session mint left running\. /.exec(reason) ?? [];
    expect(pid, reason).toBeDefined();
    expect(ownedNow(Number(pid))).toBeUndefined();
  });
});

describe("a stopped Harvey (GitLab #4049)", () => {
  const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
  const running = (one: OwnedPid | undefined): boolean => ownedNow(one!.pid)?.started === one!.started;
  // The client's code and the process it starts, both named in a file; they end by themselves, so a failed row leaves
  // nothing for long.
  const CLIENT = `const fs = require("node:fs");
const child = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, ${LIFE_MS})"], { stdio: "ignore" });
fs.writeFileSync("pids.tmp", JSON.stringify([process.pid, child.pid]));
fs.renameSync("pids.tmp", "pids.json");
setTimeout(() => {}, ${LIFE_MS});
`;
  const source = (path: string): string => JSON.stringify(join(ROOT, "src", path));
  const RUNS: Record<string, (copy: string) => string> = {
    "a build or command-line step": (copy) => {
      writeFileSync(join(copy, "client.cjs"), CLIENT);
      return `import { runClientStep } from ${source("client-app-run.ts")};
import { clientSandbox } from ${source("client-sandbox.ts")};
runClientStep(clientSandbox(), { copy: ${JSON.stringify(copy)}, ports: { connect: [] } }, "node", ["client.cjs"], ${JSON.stringify(copy)}, {});
`;
    },
    "the session mint": (copy) => {
      plantNextAuth(copy, `${CLIENT}exports.encode = () => new Promise(() => {});\n`);
      return `import { mintNextAuthSession } from ${source("pentest/next-auth-session.ts")};
mintNextAuthSession(${JSON.stringify(copy)}, process.env, ${JSON.stringify(CLAIMS)}, ${JSON.stringify(SECRET)});
`;
    },
  };

  it.each(Object.keys(RUNS).flatMap((what) => (["SIGTERM", "SIGKILL"] as const).map((signal) => [signal, what] as const)))("by %s leaves nothing of %s", async (signal, what) => {
    const copy = runCopy();
    const folder = realpathSync(mkdtempSync(join(tmpdir(), "harvey-client-step-driver-")));
    dirs.push(folder);
    const driver = join(folder, "driver.mts");
    writeFileSync(driver, RUNS[what]!(copy));
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
    // The sandboxed mint may not write in the target, where these processes name themselves.
    const harvey = spawn(process.execPath, ["--import", tsx, driver], { cwd: ROOT, stdio: "ignore", env: { ...process.env, HARVEY_CLIENT_SANDBOX: "unavailable" } });
    const ended = new Promise<void>((done) => harvey.once("exit", () => done()));
    try {
      const pids = join(copy, "pids.json");
      for (const by = Date.now() + 15_000; !existsSync(pids) && harvey.exitCode === null && Date.now() < by;) await sleep(20);
      expect(existsSync(pids), "the run started").toBe(true);
      const run = (JSON.parse(readFileSync(pids, "utf8")) as number[]).map((pid) => ownedNow(pid));
      expect(run.map((one) => one !== undefined), "the client's code and the process it started are running").toEqual([true, true]);
      // The run is watched once its group is recorded, which takes two reads of the process table.
      await sleep(1_000);
      harvey.kill(signal);
      await ended;
      for (const by = Date.now() + 8_000; run.some(running) && Date.now() < by;) await sleep(50);
      expect(run.map(running)).toEqual([false, false]);
    } finally {
      harvey.kill("SIGKILL");
    }
  });
});
