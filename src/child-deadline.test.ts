// GitLab #4031: a child that never ends (a tool waiting to open a named pipe in the target) is stopped at a deadline and
// reported. Each row runs the production caller against a stand-in that never ends.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { commandDeadlineMs, toolDeadlineMs } from "./child-deadline.js";
import { killIfStillOwned, ownedNow } from "./cli/process-start-test-support.js";
import { installInRunCopy } from "./client-install.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";
import { probeExec } from "./probe-exec.js";
import { scanSecrets } from "./scan/secrets.js";

// Stands for a folder the system refuses to remove. Permissions do not make one for a test that runs as root.
const removal = vi.hoisted(() => ({ refuses: undefined as ((path: string) => boolean) | undefined, looking: undefined as ((path: string) => void) | undefined }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const existsSync: typeof actual.existsSync = (path) => {
    removal.looking?.(String(path));
    return actual.existsSync(path);
  };
  return { ...actual, existsSync };
});
vi.mock("./bounded-removal.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./bounded-removal.js")>();
  return { ...actual, removalFailure: (folder: string, timeoutMs: number) => (removal.refuses?.(folder) ? "ENOTEMPTY" : actual.removalFailure(folder, timeoutMs)) };
});

const HARVEY = fileURLToPath(new URL("..", import.meta.url));
// Past every deadline set below. It does end, so that a row whose deadline is gone fails on its assertion and does not hang.
const waits = (seconds: number): string => `setTimeout(() => {}, ${seconds * 1000});\n`;
let root = "";
beforeAll(() => { root = mkdtempSync(join(tmpdir(), "harvey-4031-")); });
afterAll(() => { rmSync(root, { recursive: true, force: true }); });
afterEach(() => { removal.refuses = removal.looking = undefined; vi.unstubAllEnvs(); vi.restoreAllMocks(); });

const tree = (files: Record<string, string>): string => {
  const made = mkdtempSync(join(root, "t-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(made, path)), { recursive: true });
    writeFileSync(join(made, path), text);
  }
  return made;
};
const standIns = (names: string[]): string => {
  const bin = tree(Object.fromEntries(names.map((name) => [name, "#!/bin/sh\nexec sleep 20\n"])));
  for (const name of names) chmodSync(join(bin, name), 0o755);
  return bin;
};

// GitLab #4258: a stand-in that never ends because a process it started does not. It writes that process's pid, and its
// temporary folder with a file in it, into `record`; the process ends by itself, so a failed row leaves nothing for long.
const startsAChild = (name: string, record: string, say = ""): string => {
  const bin = tree({ [name]: `#!/bin/sh\n${say}echo "$TMPDIR" > ${JSON.stringify(join(record, "tmpdir"))}\necho partial > "\${TMPDIR:-/nowhere}/clone-of-history" 2>/dev/null\nsleep 40 >/dev/null 2>&1 &\necho $! >> ${JSON.stringify(join(record, "pids"))}\nwait\n` });
  chmodSync(join(bin, name), 0o755);
  return bin;
};
/** Which of the recorded processes still run, after ending them so a failed row leaves none behind. */
const leftRunning = (record: string): number[] => readFileSync(join(record, "pids"), "utf8").trim().split("\n").map(Number).filter((pid) => {
  const owned = ownedNow(pid);
  if (owned) killIfStillOwned(owned);
  return owned !== undefined;
});

describe("the deadlines", () => {
  it("give a mutation run longer than other commands, and take the operator's number for either", () => {
    expect(commandDeadlineMs(["detect-static", "t"])).toBe(4 * 3_600_000);
    expect(commandDeadlineMs(["mutation-scan", "t"])).toBe(24 * 3_600_000);
    expect(toolDeadlineMs(60)).toBe(60_000);
    vi.stubEnv("HARVEY_CHILD_DEADLINE_SECONDS", "7");
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "9");
    expect([commandDeadlineMs(["mutation-scan"]), toolDeadlineMs(60)]).toEqual([7_000, 9_000]);
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "0");
    expect(() => toolDeadlineMs(60)).toThrow("HARVEY_TOOL_DEADLINE_SECONDS");
  });

  it("are stated on a command the caller gave none", async () => {
    const run = await probeExec(process.execPath, ["-e", "0"]);
    expect(run.receipt?.timeoutPolicy.timeoutMs).toBe(4 * 3_600_000);
  });
});

describe("a module command that never ends", () => {
  it("is stopped, and every module that started one reports that it did not run to completion", async () => {
    vi.stubEnv("HARVEY_CHILD_DEADLINE_SECONDS", "1");
    const target = tree({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" });
    const asked = new Set<string>();
    // No timeout is passed on: what stops each of these is the one probeExec sets itself.
    const exec: RunContext["exec"] = async (_command, argv) => {
      asked.add(argv.find((arg) => /^(quick-scan|detect-static|quality-scan|pii-classify|mutation-scan|src\/cli\/hotspot-scan\.ts)$/.test(arg)) ?? argv.join(" "));
      return probeExec(process.execPath, ["-e", waits(3)]);
    };
    const { recorded } = await runAudit(AUDIT_RUNNERS, { targetDir: target, env: { connected: false, dynamic: false, llm: false }, exec, exists: () => true, detectOrm: () => "unknown" });
    expect([...asked]).toEqual(expect.arrayContaining(["quick-scan", "detect-static", "src/cli/hotspot-scan.ts", "mutation-scan"]));
    for (const module of ["M1", "M3", "M8", "M9"]) {
      const row = recorded.find((candidate) => candidate.module === module)!;
      expect(`${row.status} ${row.reason}`, module).toMatch(/timed-out/);
      expect(row.status, module).not.toBe("ran");
    }
  });
});

describe("a tool inside a module that never ends", () => {
  it("M8's related-test discovery is stopped and its workspace says so", () => {
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "2");
    const target = tree({
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"] }),
      "packages/a/package.json": JSON.stringify({ name: "a", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "packages/a/src/add.ts": "export const add = (a, b) => a + b;\n",
      "packages/a/src/add.test.ts": "import { it } from 'vitest';\nimport { add } from './add';\nit('adds', () => add(1, 2));\n",
      "node_modules/vitest/package.json": JSON.stringify({ name: "vitest", version: "3.0.0", main: "index.js" }),
      "node_modules/vitest/index.js": "",
      "node_modules/vitest/vitest.mjs": waits(20),
    });
    vi.spyOn(console, "error").mockImplementation(() => {});
    const storage = mkdtempSync(join(root, "m8-"));
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage, cliPath: join(target, "unused.mjs") });
    const row = (artifact.workspaces as { id: string; state: string; reason: string }[]).find((w) => w.id === "workspace:packages/a")!;
    expect(row.state).toBe("discovery-failed");
    expect(row.reason).toContain("state timed-out");
  });

  it("an install in a run copy is stopped and reported", () => {
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "2");
    const copy = tree({ "wait.cjs": waits(15) });
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const result = installInRunCopy({ kind: "none", reason: "a stand-in" }, copy, copy, process.execPath, ["wait.cjs"]);
    expect(result.ok).toBe(false);
    expect(result.output).toContain("did not run to completion (ETIMEDOUT)");
  });

  it("M8's in-place Stryker install is stopped and the run says it was not scored", () => {
    const target = tree({
      "package.json": JSON.stringify({ name: "shop", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "src/add.js": "export const add = (a, b) => a + b;\n",
      "src/add.test.js": "import { it, expect } from 'vitest';\nimport { add } from './add';\nit('adds', () => { expect(add(1, 2)).toBe(3); });\n",
    });
    // GitLab #4031's own shape: npm waits for ever to open this. The stand-in waits in its place, so no registry is asked.
    execFileSync("mkfifo", [join(target, "package-lock.json")], { timeout: 10_000 });
    const out = join(mkdtempSync(join(root, "out-")), "m8.json");
    const run = spawnSync(join(HARVEY, "tools/harvey-tsx"), ["src/cli/mutation-scan.ts", target, "--install", "--out", out], {
      cwd: HARVEY, encoding: "utf8", timeout: 50_000, killSignal: "SIGKILL",
      env: { ...process.env, PATH: `${standIns(["npm"])}:${process.env.PATH}`, HARVEY_TOOL_DEADLINE_SECONDS: "2", HARVEY_CLIENT_SANDBOX: "off" },
    });
    expect(run.error).toBeUndefined();
    expect(readFileSync(out, "utf8")).toContain("the install did not run to completion (ETIMEDOUT)");
  });

  // GitLab #4258: npm's lifecycle scripts are processes of their own.
  it("M8's in-place install leaves nothing it started running, and the operator sees what it writes", () => {
    const target = tree({
      "package.json": JSON.stringify({ name: "shop", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "src/add.js": "export const add = (a, b) => a + b;\n",
      "src/add.test.js": "import { it, expect } from 'vitest';\nimport { add } from './add';\nit('adds', () => { expect(add(1, 2)).toBe(3); });\n",
    });
    const record = mkdtempSync(join(root, "record-"));
    const out = join(mkdtempSync(join(root, "out-")), "m8.json");
    const run = spawnSync(join(HARVEY, "tools/harvey-tsx"), ["src/cli/mutation-scan.ts", target, "--install", "--out", out], {
      cwd: HARVEY, encoding: "utf8", timeout: 50_000, killSignal: "SIGKILL",
      env: { ...process.env, PATH: `${startsAChild("npm", record, "echo the-install-says-this\n")}:${process.env.PATH}`, HARVEY_TOOL_DEADLINE_SECONDS: "4", HARVEY_CLIENT_SANDBOX: "off" },
    });
    expect(run.error).toBeUndefined();
    expect(leftRunning(record)).toEqual([]);
    expect(run.stderr).toContain("the-install-says-this");
    expect(readFileSync(out, "utf8")).toContain("Harvey ended 1 process the install left running");
  });

  // GitLab #4258: TruffleHog's history pass is a git clone into its temporary folder.
  it("a TruffleHog stopped at its deadline leaves no process it started running, and no temporary folder", () => {
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "3");
    const record = mkdtempSync(join(root, "record-"));
    vi.stubEnv("PATH", `${startsAChild("trufflehog", record)}:${standIns(["gitleaks"])}:${process.env.PATH}`);
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    const evidence = scanSecrets(target, target).map((finding) => finding.evidence).join("\n");
    expect(evidence).toContain("trufflehog run did not complete (killed by signal SIGKILL; it passed its deadline");
    expect(leftRunning(record)).toEqual([]);
    const scratch = readFileSync(join(record, "tmpdir"), "utf8").trim();
    expect(scratch).toContain("harvey-trufflehog-");
    expect(existsSync(scratch)).toBe(false);
  });

  // GitLab #4258: Harvey killed outright removes nothing, and TruffleHog no longer looks in the folder its clone was in.
  it("a TruffleHog run removes the temporary folder an ended Harvey left, and keeps a running one's", () => {
    const temporary = mkdtempSync(join(root, "tmp-"));
    const ended = spawnSync(process.execPath, ["-e", "0"]).pid;
    const left = join(temporary, `harvey-trufflehog-${ended}-abc123`);
    const running = join(temporary, `harvey-trufflehog-${process.pid}-abc123`);
    for (const folder of [left, running]) mkdirSync(join(folder, "clone"), { recursive: true });
    const bin = tree({ trufflehog: "#!/bin/sh\nexit 0\n", gitleaks: "#!/bin/sh\nexit 1\n" });
    for (const name of ["trufflehog", "gitleaks"]) chmodSync(join(bin, name), 0o755);
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    vi.stubEnv("TMPDIR", temporary);
    scanSecrets(target, target);
    expect([existsSync(left), existsSync(running)]).toEqual([false, true]);
  });

  // GitLab #4258: a removal that failed was thrown out of the scan, which lost every result and the row that says why.
  it("a finished TruffleHog pass keeps its results when its temporary folder cannot be removed, and the operator is told", () => {
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    const hit = JSON.stringify({ DetectorName: "Github", Verified: false, Raw: ["ghp", "a1B2".repeat(9)].join("_"), SourceMetadata: { Data: { Filesystem: { file: join(target, "src/a.ts"), line: 1 } } } });
    const bin = tree({ trufflehog: `#!/bin/sh\necho '${hit}'\n`, gitleaks: "#!/bin/sh\nexit 1\n" });
    for (const name of ["trufflehog", "gitleaks"]) chmodSync(join(bin, name), 0o755);
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    vi.stubEnv("TMPDIR", mkdtempSync(join(root, "tmp-")));
    const said = vi.spyOn(console, "error").mockImplementation(() => {});
    removal.refuses = (path) => path.includes("harvey-trufflehog-");
    const findings = scanSecrets(target, target);
    expect(findings.map((finding) => finding.id)).toEqual(expect.arrayContaining(["SEC-TH-UNTESTED-source-1", "SEC-GL-00"]));
    expect(findings.map((finding) => finding.id)).not.toContain("SEC-TH-00");
    expect(said.mock.calls.join("\n")).toContain("was not removed (ENOTEMPTY); it may hold a copy of the client's history");
  });

  // A process that left TruffleHog's group is not ended, and goes on writing where the clone was.
  it("a process that left the group and keeps writing costs neither the scan nor the row that says the folder was left", async () => {
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "3");
    const record = mkdtempSync(join(root, "record-"));
    const writer = `const fs = require("node:fs"), d = process.env.T + "/clone"; for (let i = 0, end = Date.now() + 30000; Date.now() < end; i++) { try { fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(d + "/f" + (i % 500), "x"); } catch {} }`;
    const bin = tree({
      trufflehog: `#!${process.execPath}\nconst c = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(writer)}], { detached: true, stdio: "ignore", env: { T: process.env.TMPDIR } });\nrequire("node:fs").appendFileSync(${JSON.stringify(join(record, "pids"))}, c.pid + "\\n");\nsetTimeout(() => {}, 20000);\n`,
      gitleaks: "#!/bin/sh\nexit 1\n",
    });
    for (const name of ["trufflehog", "gitleaks"]) chmodSync(join(bin, name), 0o755);
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    vi.stubEnv("TMPDIR", mkdtempSync(join(root, "tmp-")));
    const said = vi.spyOn(console, "error").mockImplementation(() => {});
    // A removal can win against the writer, which then makes the folder again: wait for that before Harvey looks.
    const { existsSync: there } = await vi.importActual<typeof import("node:fs")>("node:fs");
    removal.looking = (path) => {
      if (!path.includes("harvey-trufflehog-")) return;
      for (const end = Date.now() + 10_000; !there(path) && Date.now() < end; ) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    };
    try {
      const findings = scanSecrets(target, target);
      expect(findings.find((finding) => finding.id === "SEC-TH-00")?.evidence).toContain("a temporary folder it used could not be removed from the scanning machine and may hold a copy of the repository's history");
      expect(findings.map((finding) => finding.id)).toContain("SEC-GL-00");
      expect(said.mock.calls.join("\n")).toContain("it may hold a copy of the client's history, so delete it");
    } finally {
      // GitLab #4339: still running here also says that the scan did not wait for it to stop writing.
      expect(leftRunning(record), "the writer had left the group, so the run did not end it").toHaveLength(1);
    }
  });

  it("one left-over folder that cannot be removed does not keep the others", () => {
    const temporary = mkdtempSync(join(root, "tmp-"));
    const ended = spawnSync(process.execPath, ["-e", "0"]).pid;
    const dead = ["abc123", "def456"].map((suffix) => join(temporary, `harvey-trufflehog-${ended}-${suffix}`));
    const notOurs = join(temporary, `harvey-trufflehog-${ended}-not-mkdtemp`);
    for (const folder of [...dead, notOurs]) mkdirSync(folder);
    const bin = tree({ trufflehog: "#!/bin/sh\nexit 0\n", gitleaks: "#!/bin/sh\nexit 1\n" });
    for (const name of ["trufflehog", "gitleaks"]) chmodSync(join(bin, name), 0o755);
    vi.stubEnv("PATH", `${bin}:${process.env.PATH}`);
    vi.stubEnv("TMPDIR", temporary);
    vi.spyOn(console, "error").mockImplementation(() => {});
    // Whichever the listing gives first.
    let held: string | undefined;
    removal.refuses = (path) => dead.includes(path) && (held ??= path) === path;
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    scanSecrets(target, target);
    expect(dead.filter((folder) => existsSync(folder))).toEqual([held]);
    expect(existsSync(notOurs)).toBe(true);
  });

  it("TruffleHog and gitleaks are stopped and the secret scan says they did not complete", () => {
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "1");
    vi.stubEnv("PATH", `${standIns(["trufflehog", "gitleaks"])}:${process.env.PATH}`);
    const target = tree({ "src/a.ts": "export const a = 1;\n" });
    const evidence = scanSecrets(target, target).map((finding) => finding.evidence).join("\n");
    expect(evidence).toContain("trufflehog run did not complete (killed by signal SIGKILL; it passed its deadline");
    expect(evidence).toContain("gitleaks run did not complete (it passed its deadline");
  });
});
