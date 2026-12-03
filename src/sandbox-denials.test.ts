// GitLab #2454: reading the sandbox's reports of one run, and telling a check the sandbox broke from one the client's code
// already failed. The stream itself is exercised on macOS by src/fix/interactive.test.ts against real client fixtures.
import { describe, expect, it } from "vitest";
import { classifySandboxedFailure, parseDenialStream, type Denial, type DenialObservation } from "./sandbox-denials.js";

const TAG = "harvey-denials-0-run";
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
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)))).toMatchObject({ cause: "client-code" });
    }
  });

  it("names a denial the script drew that the runner also draws: more processes drew it than in any control", () => {
    // The script's node looks up DNS, as npm's own node does in every run: matching the kind alone would hide it.
    const scriptDns = d("node", 102, "network-outbound", "/private/var/run/mDNSResponder");
    for (const check of [[...runnerNoise(100, 101, 102), scriptDns], [scriptDns, ...runnerNoise(100, 101, 102)]]) {
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)))).toEqual({ cause: "sandbox-denial", denied: ["network-outbound /private/var/run/mDNSResponder"] });
    }
    const outside = d("node", 102, "file-read-data", "/Users/Shared/fixture");
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), outside), controls(runnerNoise(1, 2, 3)))).toEqual({ cause: "sandbox-denial", denied: ["file-read-data /Users/Shared/fixture"] });
  });

  it("sets aside a process that drew only what every control process of its name drew, such as a test runner's workers", () => {
    const worker = (pid: number): Denial => d("node", pid, "file-read-data", "/dev/dtracehelper");
    for (const check of [[...runnerNoise(100, 101, 102), worker(103), worker(104)], [worker(104), ...runnerNoise(100, 101, 102), worker(103)]]) {
      expect(classifySandboxedFailure(observed(...check), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)))).toMatchObject({ cause: "client-code" });
    }
    // A worker denied anything more is not set aside; what it shares with every starting Node is not named as the cause.
    const reading = [worker(105), d("node", 105, "file-read-data", "/Users/Shared/fixture")];
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), worker(103), ...reading), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)))).toEqual({ cause: "sandbox-denial", denied: ["file-read-data /Users/Shared/fixture"] });
  });

  it("compares with the control run that drew a kind least, so noise one control alone drew hides nothing", () => {
    const scriptDns = d("node", 102, "network-outbound", "/private/var/run/mDNSResponder");
    const noisier = [...runnerNoise(4, 5, 6), d("node", 6, "network-outbound", "/private/var/run/mDNSResponder")];
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), scriptDns), controls(noisier, runnerNoise(1, 2, 3)))).toMatchObject({ cause: "sandbox-denial" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102), scriptDns), controls(runnerNoise(1, 2, 3), noisier))).toMatchObject({ cause: "sandbox-denial" });
  });

  it("concludes nothing when the check drew less of a kind than every control, or a run was not observed", () => {
    const lost = runnerNoise(100, 101, 102).slice(1);
    expect(classifySandboxedFailure(observed(...lost), controls(runnerNoise(1, 2, 3), runnerNoise(4, 5, 6)))).toEqual({ cause: "unknown", reason: expect.stringContaining("fewer reports of 1 kind(s)") });
    expect(classifySandboxedFailure({ unobserved: "the stream did not attach" }, controls(runnerNoise(1, 2, 3)))).toEqual({ cause: "unknown", reason: "the stream did not attach" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102)), [{ exitCode: 0, observation: { unobserved: "lost" } }])).toEqual({ cause: "unknown", reason: "control run: lost" });
    expect(classifySandboxedFailure(observed(...runnerNoise(100, 101, 102)), [])).toEqual({ cause: "unknown", reason: "no control run was made" });
  });

  it("names what the runner itself was denied when a control run with a no-op script failed too", () => {
    const blocked = [d("node", 1, "file-read-data", "/opt/homebrew/etc/npmrc")];
    expect(classifySandboxedFailure(observed(...blocked), [{ exitCode: 1, observation: observed(...blocked) }])).toEqual({ cause: "sandbox-denial", denied: ["file-read-data /opt/homebrew/etc/npmrc"], runnerFailed: true });
  });
});
