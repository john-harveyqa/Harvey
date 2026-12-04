// GitLab #2454: reading the sandbox's reports of one run, and telling a check the sandbox broke from one the client's code
// already failed. The stream itself is exercised on macOS by src/fix/interactive.test.ts against real client fixtures.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { clientSandbox } from "./client-sandbox.js";
import { classifySandboxedFailure, newDenialTag, parseDenialStream, watchSandboxDenials, type Denial, type DenialObservation } from "./sandbox-denials.js";

const TAG = "harvey-denials-0-run";
const CHECKOUT = "/private/var/folders/xy/T/harvey-baseline-abc";
const record = (message: string, eventType = "logEvent"): string => JSON.stringify({ eventType, eventMessage: message, processID: 0 });
const report = (process: string, pid: number, operation: string, target: string, tag = TAG): string => record(`Sandbox: ${process}(${pid}) deny(1) ${operation} ${target}\n${tag}`);

describe("parseDenialStream", () => {
  it("reads this run's tagged reports, once per process, operation and target, and ignores every other tag", () => {
    const stream = [
      "Filtering the log data using \"sender == \\\"Sandbox\\\"\"",
      report("node", 11, "file-read-data", "/dev/dtracehelper"),
      record(`1 duplicate report for Sandbox: node(11) deny(1) file-read-data /dev/dtracehelper\n${TAG}`),
      report("node", 12, "network-outbound", "/private/var/run/mDNSResponder"),
      report("cat", 13, "file-read-data", "/private/etc/hosts", "harvey-denials-0-end-1"),
      report("node", 14, "file-read-data", "/x", "harvey-denials-other-run"),
      record("Sandbox: sh(15) deny(1) process-info-pidinfo\n" + TAG),
    ].join("\n");
    expect(parseDenialStream(stream, TAG)).toEqual({
      denials: [
        { process: "node", pid: 11, operation: "file-read-data", target: "/dev/dtracehelper" },
        { process: "node", pid: 12, operation: "network-outbound", target: "/private/var/run/mDNSResponder" },
        { process: "sh", pid: 15, operation: "process-info-pidinfo", target: "" },
      ],
    });
  });

  it("knows nothing when the log says it dropped messages, or a tagged report is not one it reads", () => {
    expect(parseDenialStream([report("node", 1, "file-read-data", "/a"), record("", "lossEvent")].join("\n"), TAG)).toEqual({ unobserved: expect.stringContaining("lossEvent") });
    expect(parseDenialStream(record(`something else\n${TAG}`), TAG)).toEqual({ unobserved: expect.stringContaining("not in the form") });
    expect(parseDenialStream("{not json", TAG)).toEqual({ unobserved: expect.stringContaining("not readable") });
  });

  // 424-R1-1: MEASURED on macOS 27.0.1, a tagged denial of a 976-byte path arrived as a 1,013-byte message ending `<…>`
  // with no tag left. It may be this run's, so the run is not observed, wherever the cut fell.
  it("knows nothing when the kernel cut a report short, the run's tag with it", () => {
    const long = `/private/tmp/${"d".repeat(200)}/${"d".repeat(200)}/${"d".repeat(200)}/${"d".repeat(200)}/fffff`;
    for (const cut of [`Sandbox: node(12) deny(1) file-read-data ${long}<…>`, `Sandbox: node(12) deny(1) file-read-data ${long}\nharvey-denials-<…>`]) {
      expect(parseDenialStream([report("node", 11, "file-read-data", "/dev/dtracehelper"), record(cut)].join("\n"), TAG)).toEqual({ unobserved: expect.stringContaining("cut a sandbox report short") });
    }
  });
});

/** The `log stream` children of this process, by pid and command line. */
function logStreamChildren(): { pid: string; args: string }[] {
  const pids = spawnSync("pgrep", ["-P", String(process.pid), "-f", "log stream"], { encoding: "utf8" }).stdout.split("\n").filter(Boolean);
  return pids.map((pid) => ({ pid, args: spawnSync("ps", ["-o", "args=", "-p", pid], { encoding: "utf8" }).stdout.trim() })).filter((child) => child.args !== "");
}

describe.runIf(clientSandbox().kind === "seatbelt")("the report stream's lifetime (424-S1-3, 424-R1-3, 424-R1-1)", () => {
  it("streams cut reports too, ends by itself after the run's budget, and is gone once cancelled (needs sandbox reports)", async () => {
    const before = logStreamChildren().length;
    const watch = await watchSandboxDenials(newDenialTag(), 60_000);
    if ("unobserved" in watch) throw new Error(watch.unobserved);
    // Cancelled whatever the assertions find, so a failing run leaves no stream behind either.
    let args = "";
    try {
      const started = logStreamChildren();
      expect(started).toHaveLength(before + 1);
      args = started.at(-1)!.args;
    } finally {
      watch.cancel();
    }
    expect(args).toContain("--timeout 2m");
    expect(args).toContain('ENDSWITH "<…>"');
    for (let i = 0; i < 40 && logStreamChildren().length > before; i++) await new Promise((wake) => setTimeout(wake, 50));
    expect(logStreamChildren()).toHaveLength(before);
  });
});

// GitLab #2526: `log stream` refuses an account that is not an administrator, so the stream ends before it attaches. A stand-in
// program plays the tool (the real refusal needs a standard account), and the reason it leaves is the one the client reads.
describe("a report stream the account may not read (GitLab #2526)", () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((dir) => rmSync(dir, { recursive: true, force: true })));
  const stub = (body: string): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-log-stub-"));
    dirs.push(dir);
    const path = join(dir, "log");
    writeFileSync(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    return path;
  };
  const reasonOf = async (body: string): Promise<string> => {
    const watch = await watchSandboxDenials(newDenialTag(), 1000, stub(body));
    if (!("unobserved" in watch)) {
      watch.cancel();
      throw new Error("the stand-in attached");
    }
    return watch.unobserved;
  };

  it("says the account may not read the reports, and that an administrator account is needed, not that the stream 'exited'", async () => {
    for (const body of [
      "echo \"log: Must be admin to run 'stream' command\" >&2; exit 77",
      // The refusal arrives after the process has been seen to start, and after a header-less beginning.
      "sleep 0.3; echo \"log: Must be admin to run 'stream' command\" >&2; exit 77",
      "echo 'Filtering the log data using \"x\"'; sleep 0.3; echo \"log: Must be admin to run 'stream' command\" >&2; exit 77",
    ]) {
      const reason = await reasonOf(body);
      expect(reason, body).toContain("this account may not read the sandbox's reports");
      expect(reason, body).toContain("an administrator account is needed");
      expect(reason, body).not.toContain("exited before it attached");
    }
  });

  it("keeps the tool's own words for any other early exit, bounded and without control characters", async () => {
    expect(await reasonOf("exit 1")).toBe("the sandbox's report stream (log stream) exited before it attached");
    // Only the measured pair (that line, status 77) is the account's refusal; either half alone is not.
    expect(await reasonOf("echo \"log: Must be admin to run 'stream' command\" >&2; exit 1")).not.toContain("administrator");
    expect(await reasonOf("echo 'something else' >&2; exit 77")).toBe("the sandbox's report stream (log stream) exited before it attached and said: something else");
    const reason = await reasonOf(`printf '\\033[31m%s\\n' '${"x".repeat(400)}' >&2; exit 1`);
    // The escape byte becomes a space and the first line is cut at 200 characters.
    expect(reason).toBe(`the sandbox's report stream (log stream) exited before it attached and said: [31m${"x".repeat(196)}`);
    expect(reason).not.toContain("administrator");
  });
});

describe("the denials named in client-facing text (424-S1-2)", () => {
  const credential = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
  const named = (target: string, operation = "file-read-data"): string[] => {
    const cause = classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), d("node", 102, operation, target)), controls(runnerNoise(1, 2, 3)), CHECKOUT);
    return cause.cause === "sandbox-denial" ? cause.denied : [`unexpected ${cause.cause}`];
  };

  it("names a file inside the checkout by its relative path and anything else by its class only", () => {
    expect(named(`${CHECKOUT}/.git/config`)).toEqual(["file-read-data .git/config"]);
    expect(named(`${homedir()}/.gitconfig`)).toEqual(["file-read-data (a path outside the checkout)"]);
    expect(named(`${CHECKOUT}-sibling/x`)).toEqual(["file-read-data (a path outside the checkout)"]);
    expect(named("192.168.1.20:5432", "network-outbound")).toEqual(["network-outbound (a network address)"]);
    expect(named(`com.apple.${credential}`, "mach-lookup")).toEqual(["mach-lookup (a system service)"]);
  });

  it("shows no credential-shaped text, inside the checkout or out", () => {
    for (const target of [`${CHECKOUT}/${credential}`, `/tmp/${credential}`, `${homedir()}/${credential}`]) {
      const text = named(target).join(" ");
      expect(text, target).not.toContain(credential);
      expect(text, target).not.toContain(homedir());
    }
  });
});

const d = (process: string, pid: number, operation: string, target: string): Denial => ({ process, pid, operation, target });
const observed = (...denials: Denial[]): DenialObservation => ({ denials });
// What `npm run <script>` draws whatever its script does: npm's own node, the shell it starts, and the script's node.
const runnerNoise = (npm: number, sh: number, script: number): Denial[] => [
  d("node", npm, "file-read-data", "/dev/dtracehelper"),
  d("node", npm, "mach-lookup", "com.apple.diagnosticd"),
  d("node", npm, "network-outbound", "/private/var/run/mDNSResponder"),
  d("sh", sh, "file-read-data", "/dev/dtracehelper"),
  d("node", script, "file-read-data", "/dev/dtracehelper"),
  d("node", script, "mach-lookup", "com.apple.system.notification_center"),
];
const controls = (...runs: Denial[][]) => runs.map((denials) => ({ exitCode: 0, observation: observed(...denials) }));

describe("classifySandboxedFailure", () => {
  it("is the client's own failure when the check drew only what the control runs drew, whatever the pids and their order", () => {
    for (const check of [runnerNoise(100, 101, 102), [...runnerNoise(200, 201, 202)].reverse()]) {
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)), CHECKOUT)).toMatchObject({ cause: "client-code" });
    }
  });

  it("names a denial the script drew that the runner also draws: more processes drew it than in any control", () => {
    // The script's node looks up DNS, as npm's own node does in every run: matching the kind alone would hide it.
    const scriptDns = d("node", 102, "network-outbound", "/private/var/run/mDNSResponder");
    for (const check of [[...runnerNoise(100, 101, 102), scriptDns], [scriptDns, ...runnerNoise(100, 101, 102)]]) {
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)), CHECKOUT)).toEqual({ cause: "sandbox-denial", denied: ["network-outbound (a local socket)"] });
    }
    const outside = d("node", 102, "file-read-data", "/Users/Shared/fixture");
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), outside), controls(runnerNoise(1, 2, 3)), CHECKOUT)).toEqual({ cause: "sandbox-denial", denied: ["file-read-data (a path outside the checkout)"] });
  });

  it("sets aside a process that drew only what every control process of its name drew, such as a test runner's workers", () => {
    const worker = (pid: number): Denial => d("node", pid, "file-read-data", "/dev/dtracehelper");
    for (const check of [[...runnerNoise(100, 101, 102), worker(103), worker(104)], [worker(104), ...runnerNoise(100, 101, 102), worker(103)]]) {
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)), CHECKOUT)).toMatchObject({ cause: "client-code" });
    }
    // A worker denied anything more is not set aside; what it shares with every starting Node is not named as the cause.
    const reading = [worker(105), d("node", 105, "file-read-data", "/Users/Shared/fixture")];
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), worker(103), ...reading), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)), CHECKOUT)).toEqual({ cause: "sandbox-denial", denied: ["file-read-data (a path outside the checkout)"] });
  });

  it("compares with the control run that drew a kind least, so noise one control alone drew hides nothing", () => {
    const scriptDns = d("node", 102, "network-outbound", "/private/var/run/mDNSResponder");
    const noisier = [...runnerNoise(4, 5, 6), d("node", 6, "network-outbound", "/private/var/run/mDNSResponder")];
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), scriptDns), controls(noisier, runnerNoise(1, 2, 3)), CHECKOUT)).toMatchObject({ cause: "sandbox-denial" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), scriptDns), controls(runnerNoise(1, 2, 3), noisier), CHECKOUT)).toMatchObject({ cause: "sandbox-denial" });
  });

  it("concludes nothing when the check drew less of a kind than every control, or a run was not observed", () => {
    const lost = runnerNoise(100, 101, 102).slice(1);
    expect(classifySandboxedFailure(observed(...lost), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)), CHECKOUT)).toEqual({ cause: "unknown", reason: expect.stringContaining("fewer reports of 1 kind(s)") });
    expect(classifySandboxedFailure({ unobserved: "the stream did not attach" }, controls(runnerNoise(1, 2, 3)), CHECKOUT)).toEqual({ cause: "unknown", reason: "the stream did not attach" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102)), [{ exitCode: 0, observation: { unobserved: "lost" } }], CHECKOUT)).toEqual({ cause: "unknown", reason: "control run: lost" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102)), [], CHECKOUT)).toEqual({ cause: "unknown", reason: "no control run was made" });
  });

  it("names what the runner itself was denied when a control run with a no-op script failed too", () => {
    const blocked = [d("node", 1, "file-read-data", "/opt/homebrew/etc/npmrc")];
    expect(classifySandboxedFailure(observed(...blocked), [{ exitCode: 1, observation: observed(...blocked) }], CHECKOUT)).toEqual({ cause: "sandbox-denial", denied: ["file-read-data (a path outside the checkout)"], runnerFailed: true });
  });
});
