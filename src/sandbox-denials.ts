// GitLab #2454: what Harvey's client-code sandbox denied a child, read from the sandbox's own reports, so that a client
// check that fails on the baseline inside the sandbox is told apart from one the client's code already had.
//
// MEASURED 2026-12-02 on macOS 27.0.1 with /usr/bin/sandbox-exec and the client-code profile (src/client-sandbox.ts):
//   - the kernel reports each denial to the unified log as `Sandbox: <process>(<pid>) deny(1) <operation> <target>`
//     only while a `log stream` client is attached; `log show` afterwards returned none of them;
//   - a `(with message "<text>")` modifier on a deny rule appends `\n<text>` to each of its reports, which scopes the
//     reports to one profile, so to one run, whichever process inside it was denied;
//   - every sandboxed check is denied something whatever its outcome: `npm run test` with a passing script, with one
//     that exits 1, and `npm run <a missing script>` drew the same 19 kinds of denial (dyld's /dev/dtracehelper,
//     notification_center, diagnosticd and DNS lookups among them), so a denial is not by itself the cause of a
//     failure. classifySandboxedFailure therefore compares the check's denials with those of a control run of the same
//     runner in the same checkout whose script does nothing (src/fix/verify-harness.ts runBaseline).
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { environmentCredentialValues, redactSecrets } from "./secret-redact.js";

const LOG = "/usr/bin/log";
const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
const READY_MS = 10_000;
const FLUSH_MS = 10_000;

/** One reported denial: the process, its pid, the operation and its target (a path, a service, an address). */
export interface Denial {
  process: string;
  pid: number;
  operation: string;
  target: string;
}

/** The denials one run drew, or why they are not known. */
export type DenialObservation = { denials: Denial[] } | { unobserved: string };

/** The tag a run's profile names on every deny rule (seatbeltProfile `denialMessage`), and the watch's own prefix. */
interface DenialTag {
  prefix: string;
  run: string;
}

export function newDenialTag(): DenialTag {
  const prefix = `harvey-denials-${randomUUID()}`;
  return { prefix, run: `${prefix}-run` };
}

const REPORT = /^(?:\d+ duplicate reports? for )?Sandbox: (.+)\((\d+)\) deny\(\d+\) (\S+)(?: (.*))?$/;
/**
 * 424-R1-1: how the kernel ends a report it cut short. MEASURED 2026-12-02 on macOS 27.0.1: a tagged denial of a 976-byte
 * path arrived as a 1,013-byte message ending `fffff<…>`, its tag gone, and a stream filtered on the tag alone did not
 * deliver it.
 */
const CUT = "<…>";

/**
 * The denials tagged `runTag` in `log stream --style ndjson` output. Any record that is not a log event (logd's loss
 * events say messages were dropped) makes the whole observation unknown, as does a tagged report not in the form above,
 * and a report the kernel cut short, whose process and run are no longer known: it may be one of this run's.
 */
export function parseDenialStream(ndjson: string, runTag: string): DenialObservation {
  const denials = new Map<string, Denial>();
  for (const line of ndjson.split("\n")) {
    if (!line.startsWith("{")) continue;
    let record: { eventType?: unknown; eventMessage?: unknown };
    try {
      record = JSON.parse(line) as typeof record;
    } catch {
      return { unobserved: "a line of the sandbox's report stream was not readable" };
    }
    if (record.eventType !== "logEvent") return { unobserved: `the unified log reported a ${String(record.eventType)} while the check ran, so some of the sandbox's reports may be missing` };
    const message = typeof record.eventMessage === "string" ? record.eventMessage : "";
    if (message.endsWith(CUT)) return { unobserved: "the kernel cut a sandbox report short while the check ran (a report holds about 1,000 bytes, so a long path loses the run's tag), so a denial of this run may be missing" };
    const [first = "", ...rest] = message.split("\n");
    if (!rest.includes(runTag)) continue;
    const report = REPORT.exec(first);
    if (!report) return { unobserved: "a report of the sandbox's was not in the form Harvey reads" };
    const denial = { process: report[1]!, pid: Number(report[2]), operation: report[3]!, target: report[4] ?? "" };
    denials.set(`${denial.pid}\0${denial.operation}\0${denial.target}`, denial);
  }
  return { denials: [...denials.values()] };
}

/** A minimal profile that lets /bin/cat start and denies it one read, reported with `message`: the stream's end marker. */
const sentinelProfile = (message: string): string => [
  "(version 1)",
  `(deny default (with message "${message}"))`,
  "(allow process-exec)",
  "(allow file-read* (literal \"/\") (subpath \"/usr/lib\") (subpath \"/System\") (literal \"/bin/cat\") (literal \"/dev/null\"))",
  "(allow file-read-metadata)",
  "",
].join("\n");

/**
 * GitLab #2526: the reason recorded when the stream ends before it attaches. MEASURED 2026-12-03 on macOS 27.0.1 by the
 * operator: `sudo -u harveyci /usr/bin/log stream --style ndjson --timeout 2` (a standard account) printed
 * `log: Must be admin to run 'stream' command` and exited 77. Only that line with that status is read as the account's
 * refusal; any other early end keeps the tool's own words. Falsifier, exits 0 when an administrator account can read:
 * `/usr/bin/log stream --style ndjson --timeout 1 >/dev/null`. The sentence reaches the client in the fix report's
 * not-verified-in-sandbox reason, so it says what the account must be, in words a client can act on.
 */
const REPORTS_NEED_ADMIN = "this account may not read the sandbox's reports (macOS lets only an administrator account run log stream, the tool that carries them), so Harvey cannot tell a sandbox denial from the client's own failure here; an administrator account is needed";

function streamExitReason(stderr: string, code: number | null): string {
  if (code === 77 && stderr.split("\n").some((l) => l.trim() === "log: Must be admin to run 'stream' command")) return REPORTS_NEED_ADMIN;
  // eslint-disable-next-line no-control-regex
  const line = (stderr.split("\n").find((l) => l.trim() !== "") ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 200);
  return `the sandbox's report stream (log stream) exited before it attached${line === "" ? "" : ` and said: ${line}`}`;
}

interface DenialWatch {
  /** Ends the watch once every report made before it was called has arrived, and returns the run's denials. */
  finish: () => Promise<DenialObservation>;
  /** Ends the watch now, reading nothing: for a run that did not complete (424-S1-3). */
  cancel: () => void;
}

/**
 * Starts reading the sandbox's reports tagged `tag.prefix`, and every report the kernel cut short (424-R1-1), and
 * resolves once the stream is attached, so a child started afterwards has every denial reported. Resolves to the reason
 * instead when the stream does not attach. The stream ends by itself after `lifetimeMs` (424-R1-3: `log stream` filters
 * every message on the machine for as long as it runs, so one Harvey left behind by a crash or a kill stops on its own).
 */
export function watchSandboxDenials(tag: DenialTag, lifetimeMs: number, logProgram: string = LOG): Promise<DenialWatch | { unobserved: string }> {
  return new Promise((done) => {
    const minutes = String(Math.ceil((lifetimeMs + READY_MS + 2 * FLUSH_MS) / 60_000));
    const stream = spawn(logProgram, ["stream", "--style", "ndjson", "--timeout", `${minutes}m`, "--predicate", `sender == "Sandbox" AND (eventMessage CONTAINS "${tag.prefix}" OR eventMessage ENDSWITH "${CUT}")`], {
      env: { PATH: "/usr/bin:/bin", LC_ALL: "C" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    let refusal = "";
    let ready = false;
    let exited = false;
    const waiters: (() => void)[] = [];
    stream.stdout.setEncoding("utf8");
    stream.stdout.on("data", (chunk: string) => {
      output += chunk;
      waiters.splice(0).forEach((wake) => wake());
    });
    const notAttached = (reason: string): void => {
      if (ready) return;
      ready = true;
      stream.kill();
      done({ unobserved: reason });
    };
    // Only the tool's own refusal is read (GitLab #2526): a bounded first line, never the client's text.
    stream.stderr.setEncoding("utf8");
    stream.stderr.on("data", (chunk: string) => {
      if (refusal.length < 512) refusal += chunk;
    });
    const closed = new Promise<number | null>((resolve) => stream.on("close", (code) => resolve(code)));
    stream.on("error", (error) => notAttached(`the sandbox's report stream (log stream) did not start (${(error as NodeJS.ErrnoException).code ?? "error"})`));
    stream.on("exit", () => {
      exited = true;
      waiters.splice(0).forEach((wake) => wake());
      void closed.then((code) => notAttached(streamExitReason(refusal, code)));
    });
    const until = (test: () => boolean, ms: number): Promise<boolean> => new Promise((resolve) => {
      const check = (): void => {
        if (test()) return resolve(true);
        if (exited) return resolve(false);
        waiters.push(check);
      };
      setTimeout(() => resolve(test()), ms).unref();
      check();
    });
    // A denial Harvey provokes itself, under a profile of its own, reported with `marker`, every `every` ms until it
    // arrives: then the stream is attached (before the check starts) or holds every report made before it (after the
    // check ends). The stream prints its header before it receives anything, so the start marker can take a few tries.
    const delivered = async (marker: string, every: number): Promise<boolean> => {
      const deadline = Date.now() + FLUSH_MS;
      while (Date.now() < deadline && !exited) {
        spawnSync(SANDBOX_EXEC, ["-p", sentinelProfile(marker), "/bin/cat", "/private/etc/hosts"], { env: {}, stdio: "ignore", timeout: FLUSH_MS });
        if (await until(() => output.includes(marker), Math.min(every, deadline - Date.now()))) return true;
      }
      return false;
    };
    void until(() => output.includes("Filtering the log data"), READY_MS).then(async (started) => {
      if (ready || exited) return;
      if (!started) return notAttached(`the sandbox's report stream (log stream) printed no header within ${READY_MS / 1000} s`);
      if (!(await delivered(`${tag.prefix}-start-${randomUUID()}`, 250))) return exited ? undefined : notAttached(`the sandbox's report stream (log stream) did not deliver Harvey's start marker within ${FLUSH_MS / 1000} s`);
      if (ready) return;
      ready = true;
      done({
        finish: async () => {
          const flushed = await delivered(`${tag.prefix}-end-${randomUUID()}`, FLUSH_MS);
          stream.kill();
          if (!flushed) return { unobserved: `the sandbox's report stream did not deliver Harvey's end marker within ${FLUSH_MS / 1000} s, so it may not hold every report of the check` };
          return parseDenialStream(output, tag.run);
        },
        cancel: () => {
          stream.kill();
        },
      });
    });
  });
}

/** The cause of a client check's failure on the baseline inside the sandbox. */
export type SandboxedFailureCause =
  | { cause: "client-code"; evidence: string }
  | { cause: "sandbox-denial"; denied: string[]; runnerFailed?: true }
  | { cause: "unknown"; reason: string };

const SHOWN = 10;
const named = (operations: Iterable<string>): string[] => {
  const all = [...new Set(operations)].sort();
  return all.length > SHOWN ? [...all.slice(0, SHOWN), `${all.length - SHOWN} more`] : all;
};

/**
 * 424-S1-2: a denial as client-facing text. A report's target is a path, an address or a service the denied process
 * named, so it can be the operator's home, Harvey's temporary folder, or any text the client's code chose. A file inside
 * the checkout is named by its path relative to it; every other target by its class only; then the shared redaction runs.
 */
function describeDenial(d: Denial, checkout: string): string {
  const { operation, target } = d;
  let what: string;
  if (operation.startsWith("file-")) {
    const relative = target === checkout ? "." : target.startsWith(`${checkout}/`) ? target.slice(checkout.length + 1) : undefined;
    what = relative === undefined ? "(a path outside the checkout)" : relative;
  } else if (operation.startsWith("network")) what = target.startsWith("/") ? "(a local socket)" : "(a network address)";
  else if (operation === "mach-lookup") what = "(a system service)";
  else if (operation.startsWith("sysctl") || operation.startsWith("system-info")) what = "(a system setting)";
  else what = target === "" ? "" : "(a target Harvey does not name)";
  return redactSecrets(what === "" ? operation : `${operation} ${what}`, environmentCredentialValues(process.env));
}

/** The denials an observation holds, as client-facing text (describeDenial, at most SHOWN of them); none when it was not observed. */
export function namedDenials(observation: DenialObservation, checkout: string): string[] {
  return "unobserved" in observation ? [] : named(observation.denials.map((d) => describeDenial(d, checkout)));
}

/**
 * The cause of a failed sandboxed check, from its denials and those of control runs: the same runner in the same checkout
 * with a script that does nothing. A process that drew only what every control process of its name drew is a program
 * starting (a test runner's worker draws what any Node does) and is set aside, in the check and the controls alike. Of the
 * rest, a denial counts against the check when more of the check's processes of that name drew it than the control's did
 * in the run that drew it least (a script's own process is denied what the runner is, so matching kinds alone would hide
 * it). No such denial is the client's own failure; any is a sandbox denial, named. A control that failed means the runner
 * itself does not run in the sandbox. Unknown when any observation is. Denials are named with describeDenial, relative to
 * `checkout` (the real path of the copy the check ran in).
 */
export function classifySandboxedFailure(check: DenialObservation, controls: readonly { exitCode: number; observation: DenialObservation }[], checkout: string): SandboxedFailureCause {
  if ("unobserved" in check) return { cause: "unknown", reason: check.unobserved };
  if (controls.length === 0) return { cause: "unknown", reason: "no control run was made" };
  for (const control of controls) if ("unobserved" in control.observation) return { cause: "unknown", reason: `control run: ${control.observation.unobserved}` };
  const kind = (d: Denial): string => `${d.operation}\0${d.target}`;
  const processes = (denials: readonly Denial[]): Map<number, { process: string; kinds: Set<string> }> => {
    const byPid = new Map<number, { process: string; kinds: Set<string> }>();
    for (const d of denials) byPid.set(d.pid, { process: d.process, kinds: (byPid.get(d.pid)?.kinds ?? new Set()).add(kind(d)) });
    return byPid;
  };
  // What every control process of a name drew: the denials of that program starting.
  const startup = new Map<string, Set<string>>();
  for (const control of controls) {
    for (const { process, kinds } of processes((control.observation as { denials: Denial[] }).denials).values()) {
      const known = startup.get(process);
      startup.set(process, known === undefined ? new Set(kinds) : new Set([...known].filter((k) => kinds.has(k))));
    }
  }
  const beyondStartup = (denials: readonly Denial[]): Denial[] => {
    const byPid = processes(denials);
    return denials.filter((d) => {
      const { process, kinds } = byPid.get(d.pid)!;
      return ![...kinds].every((k) => startup.get(process)?.has(k) === true);
    });
  };
  const key = (d: Denial): string => `${d.process}\0${d.operation}\0${d.target}`;
  const counts = (denials: readonly Denial[]): Map<string, number> => {
    const pids = new Map<string, Set<number>>();
    for (const d of denials) pids.set(key(d), (pids.get(key(d)) ?? new Set()).add(d.pid));
    return new Map([...pids].map(([k, set]) => [k, set.size]));
  };
  const describe = (d: Denial): string => describeDenial(d, checkout);
  const failed = controls.find((control) => control.exitCode !== 0);
  if (failed) return { cause: "sandbox-denial", denied: named((failed.observation as { denials: Denial[] }).denials.map(describe)), runnerFailed: true };
  const controlCounts = controls.map((control) => counts(beyondStartup((control.observation as { denials: Denial[] }).denials)));
  const checkDenials = beyondStartup(check.denials);
  const checkCounts = counts(checkDenials);
  const least = (k: string): number => Math.min(...controlCounts.map((c) => c.get(k) ?? 0));
  const extra = checkDenials.filter((d) => (checkCounts.get(key(d)) ?? 0) > least(key(d)));
  // Named are the kinds no program starting draws, when there are any: a process that is not set aside lists its startup too.
  const telling = extra.filter((d) => startup.get(d.process)?.has(kind(d)) !== true);
  if (extra.length > 0) return { cause: "sandbox-denial", denied: named((telling.length > 0 ? telling : extra).map(describe)) };
  // The same runner starts the same processes, so the check draws at least what every control drew. A kind it drew less
  // of means its reports are incomplete, and a lost one could be the cause, so nothing is concluded. MEASURED 2026-12-02
  // under load average 8: in one of four runs of the same fixture one kind (/dev/dtracehelper) differed by one process
  // between the check and its controls; ten runs at load average 7 drew identical counts.
  const missing = [...new Set(controlCounts.flatMap((c) => [...c.keys()]))].filter((k) => (checkCounts.get(k) ?? 0) < least(k));
  if (missing.length > 0) return { cause: "unknown", reason: `the check drew fewer reports of ${missing.length} kind(s) than every control run did, so the sandbox's reports of it may be incomplete` };
  return { cause: "client-code", evidence: `the sandbox denied it nothing beyond what ${controls.length} control run(s) of the same runner with a no-op script were denied (${check.denials.length} report(s))` };
}
