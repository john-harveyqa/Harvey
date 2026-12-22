// GitLab#2604: the M4 and M5 runners start quality-scan under an outer deadline, and at the deadline the child and
// the descendants found by ancestry are ended (src/process-tree.ts), not only the direct child. process.kill is
// wrapped by the guard of src/cli/signal-guard-test-support.ts, which shares no code with the code under test.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { type ReportMeta, validateFindings } from "./findings.js";
import { probeExec } from "./probe-exec.js";
import { killIfStillOwned, ownedNow, type OwnedPid } from "./cli/process-start-test-support.js";
import { installSignalGuard, registerWhenPublished } from "./cli/signal-guard-test-support.js";
import { QUALITY_SCAN_STEP_SECONDS, qualityScanDeadlineMs, qualityScanScopeCount } from "./quality-scan-deadline.js";

// Installed before any code under test runs: the real DescendantTree signals through this (GitLab#2604).
const guard = installSignalGuard();
// Registered first, so it runs after every other cleanup in this file.
afterAll(() => guard.restore());
beforeEach(() => { expect(guard.installed(), "the signal guard must wrap process.kill").toBe(true); });
afterEach(() => { expect(guard.takeRefused(), "a signal outside this test's own processes was attempted").toEqual([]); });

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-14", commit: "x", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

// The injected deadline: long enough for a loaded host to start the stand-in's two processes, short enough to be a test.
const INJECTED_DEADLINE_MS = 4_000;
const REAP_BOUND_MS = 10_000;

// A stand-in quality-scan: never exits, ignores SIGTERM, and starts a grandchild that does the same
// and holds the inherited stdout and stderr. It records both pids in the file named by argv[2].
const STAND_IN = `
const { spawn } = require("node:child_process");
const { writeFileSync } = require("node:fs");
process.on("SIGTERM", () => {});
const grandchild = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: ["ignore", "inherit", "inherit"] });
grandchild.once("spawn", () => { writeFileSync(process.argv[2], JSON.stringify({ leader: process.pid, grandchild: grandchild.pid })); });
setInterval(() => {}, 1000);
`;

const alive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
};
const gone = async (pids: number[]): Promise<boolean> => {
  const limit = performance.now() + REAP_BOUND_MS;
  while (pids.some(alive)) {
    if (performance.now() > limit) return false;
    await new Promise((done) => setTimeout(done, 50));
  }
  return true;
};

let root = "";
let target = "";
let standIn = "";
const started: OwnedPid[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-2604-"));
  target = join(root, "target");
  mkdirSync(target);
  standIn = join(root, "stand-in.cjs");
  writeFileSync(standIn, STAND_IN);
});
afterAll(() => {
  // Only the pids this test's own stand-ins recorded, and only while they still have the start time read for them.
  for (const owned of started) killIfStillOwned(owned);
  rmSync(root, { recursive: true, force: true });
});

const baseCtx = (exec: RunContext["exec"]): RunContext => ({
  targetDir: target,
  env: { connected: false, dynamic: false, llm: false },
  exec,
  exists: (path) => path === target,
  detectOrm: () => "unknown",
});

describe("the quality-scan deadline is derived, not a literal", () => {
  it("grows with the scope count from the per-step limit the runners pass as --timeout", () => {
    const step = QUALITY_SCAN_STEP_SECONDS * 1000;
    expect(qualityScanDeadlineMs(1)).toBe(4 * step);
    expect(qualityScanDeadlineMs(2) - qualityScanDeadlineMs(1)).toBe(2 * step);
    expect(() => qualityScanDeadlineMs(0)).toThrow(RangeError);
  });

  it("counts the root and the declared workspaces as scopes", () => {
    const bare = mkdtempSync(join(root, "bare-"));
    expect(qualityScanScopeCount(bare)).toBe(2);
    const mono = mkdtempSync(join(root, "mono-"));
    writeFileSync(join(mono, "package.json"), JSON.stringify({ name: "m", private: true, workspaces: ["apps/*"] }));
    for (const app of ["a", "b", "c"]) {
      mkdirSync(join(mono, "apps", app), { recursive: true });
      writeFileSync(join(mono, "apps", app, "package.json"), JSON.stringify({ name: app }));
    }
    expect(qualityScanScopeCount(mono)).toBeGreaterThanOrEqual(4);
  });

  it.each(["M4", "M5"] as const)("%s starts quality-scan with --timeout and the derived deadline", async (module) => {
    const seen: { argv: string[]; timeoutMs: number | undefined }[] = [];
    const runner = AUDIT_RUNNERS.find((candidate) => candidate.module === module)!;
    await runner.run(baseCtx(async (_command, argv, opts) => {
      if (argv.includes("quality-scan")) seen.push({ argv, timeoutMs: opts?.timeoutMs });
      return { ok: false, output: "stopped", stderr: "" };
    }));
    expect(seen).toHaveLength(1);
    expect(seen[0]!.argv.slice(seen[0]!.argv.indexOf("--timeout"), seen[0]!.argv.indexOf("--timeout") + 2)).toEqual(["--timeout", String(QUALITY_SCAN_STEP_SECONDS)]);
    expect(seen[0]!.timeoutMs).toBe(qualityScanDeadlineMs(qualityScanScopeCount(target)));
  });
});

describe("the rendered row says what the stop measured", () => {
  // A real timed-out receipt, and what probeExec measured of its descendants; `override` stands in for the other outcomes.
  const rendered = async (override?: "complete" | "partial" | "not-enumerated"): Promise<{ html: string; measured: string | undefined }> => {
    const stopped = await probeExec(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { timeoutMs: 400 });
    expect(stopped.receipt?.outcome.state).toBe("timed-out");
    const result = override ? { ...stopped, descendantEnd: override } : stopped;
    const exec: RunContext["exec"] = async (_command, argv) => (argv.includes("quality-scan") ? result : { ok: true, output: "" });
    const { recorded, findings, hotspots, dataMap, testQuality, journeyCoverage } = await runAudit(AUDIT_RUNNERS, baseCtx(exec));
    const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, meta, hotspots, dataMap, testQuality, undefined, undefined, undefined, journeyCoverage);
    expect(validateFindings(doc).ok).toBe(true);
    return { html: buildHtml(doc), measured: stopped.descendantEnd };
  };
  const EVERY = "The pass was stopped, with every process the audit found it had started";
  const SOME = "the processes the audit could find were ended, but some may still be running";
  const NOT_LISTED = "its descendant processes could not be enumerated, so only the process the audit started was ended";

  it("names a pass whose descendants could not be enumerated", async () => {
    const { html } = await rendered("not-enumerated");
    expect(html).toContain("M4 duplication pass did not complete");
    expect(html).toContain(NOT_LISTED);
    expect(html).not.toContain(EVERY);
    expect(html).not.toContain(SOME);
  });

  it("says some processes may still be running when the stop did not reach every one it measured", async () => {
    const { html } = await rendered("partial");
    expect(html).toContain("M4 duplication pass did not complete");
    expect(html).toContain("M5 dead-code pass did not complete");
    expect(html).toContain(SOME);
    expect(html).not.toContain(EVERY);
    expect(html).not.toContain(NOT_LISTED);
  });

  it("says every process found was stopped only when probeExec measured a complete stop (a real stopped child)", async () => {
    const { html, measured } = await rendered();
    expect(measured, "a live child found at the first snapshot, with none left at the last").toBe("complete");
    expect(html).toContain(EVERY);
    expect(html).not.toContain(SOME);
    expect(html).not.toContain(NOT_LISTED);
  });
});

describe("a quality-scan that never exits", () => {
  it("is ended with every process the audit found it had started, and the pass is disclosed as not assessed in the rendered report", async () => {
    const pidFiles: string[] = [];
    const exec: RunContext["exec"] = async (_command, argv, opts) => {
      if (!argv.includes("quality-scan")) return { ok: true, output: "" };
      // The runner's own request must carry a deadline; the stand-in runs under a short injected one.
      expect(opts?.timeoutMs).toBe(qualityScanDeadlineMs(qualityScanScopeCount(target)));
      const pidFile = join(root, `pids-${pidFiles.length}.json`);
      pidFiles.push(pidFile);
      const stop = registerWhenPublished(guard, pidFile);
      return probeExec(process.execPath, [standIn, pidFile], { ...opts, timeoutMs: INJECTED_DEADLINE_MS }).finally(stop);
    };
    const { recorded, findings, hotspots, dataMap, testQuality, journeyCoverage } = await runAudit(AUDIT_RUNNERS, baseCtx(exec));
    expect(pidFiles).toHaveLength(2);

    for (const module of ["M4", "M5"]) {
      const row = recorded.find((entry) => entry.module === module)!;
      expect(row.status, module).toBe("requires-live-run");
    }
    const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, meta, hotspots, dataMap, testQuality, undefined, undefined, undefined, journeyCoverage);
    expect(validateFindings(doc).ok).toBe(true);
    const html = buildHtml(doc);
    const rowFor = (module: string) => doc.coverage?.find((entry) => entry.module === module);
    expect(rowFor("M4")?.reason).toContain("M4 duplication pass did not complete");
    expect(rowFor("M5")?.reason).toContain("M5 dead-code pass did not complete");
    expect(rowFor("M4")?.reason).toContain("timed-out");
    expect(html).toContain("M4 duplication pass did not complete");
    expect(html).toContain("M5 dead-code pass did not complete");

    // By pid, after the run: neither the stand-in nor its grandchild is left.
    const pids = pidFiles.flatMap((file) => {
      expect(existsSync(file), `the stand-in must have started its grandchild before the deadline: ${file}`).toBe(true);
      const record = JSON.parse(readFileSync(file, "utf8")) as { leader: number; grandchild: number };
      return [record.leader, record.grandchild];
    });
    for (const pid of pids) { const owned = ownedNow(pid); if (owned) started.push(owned); }
    expect(new Set(pids).size).toBe(4);
    expect(await gone(pids), `still alive: ${pids.filter(alive).join(",")}`).toBe(true);
  });
});
