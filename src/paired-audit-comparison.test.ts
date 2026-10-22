// GitLab #1413: the paired before/after comparison of the sync -> async probe migration.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { comparePairedAuditRuns, normalizeAuditRun, type NormalizedAuditRun } from "./paired-audit-comparison.js";

const MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const;

const EVIDENCE = new URL("./__fixtures__/paired-audit-1413/", import.meta.url);
const committed = (name: string): unknown => JSON.parse(readFileSync(new URL(name, EVIDENCE), "utf8"));
const runs = () => ({
  before: committed("before.json") as NormalizedAuditRun,
  after: committed("after.json") as NormalizedAuditRun,
  beforeRerun: committed("beforeRerun.json") as NormalizedAuditRun,
  afterRerun: committed("afterRerun.json") as NormalizedAuditRun,
});

const temporary: string[] = [];
afterEach(() => temporary.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true })));

describe("paired audit comparison evidence (#1413)", () => {
  it("re-derives the committed comparison from the committed normalized runs", () => {
    const evidence = committed("comparison.json") as ReturnType<typeof comparePairedAuditRuns>;
    const recomputed = comparePairedAuditRuns(runs());
    expect(recomputed).toEqual({ schema: evidence.schema, modules: evidence.modules, differences: evidence.differences, controls: evidence.controls, summary: evidence.summary });
    expect(recomputed.modules).toEqual([...MODULES]);
    expect(recomputed.summary["candidate-regression"]).toBe(0);
    // Every surviving difference is a stream digest that also moves between same-revision reruns.
    expect(recomputed.differences.every((difference) => /\.commands\[\d+\]\.std(?:out|err)\.(?:sha256|bytes)$/.test(difference.path))).toBe(true);
  });

  it.each([
    ["exit code", (run: NormalizedAuditRun) => { (run.modules.M4!.commands[0] as { exitCode: number | null }).exitCode = 1; }, "modules.M4.commands[0].exitCode"],
    ["signal", (run: NormalizedAuditRun) => { (run.modules.M8!.commands[0] as { signal: string | null }).signal = "SIGTERM"; }, "modules.M8.commands[0].signal"],
    ["terminal state", (run: NormalizedAuditRun) => { (run.modules.M1!.commands[0] as { state: string }).state = "timed-out"; }, "modules.M1.commands[0].state"],
    ["module status", (run: NormalizedAuditRun) => { (run.modules.M10 as { status: string }).status = "not-assessed"; }, "modules.M10.status"],
    ["finding identity", (run: NormalizedAuditRun) => { (run.modules.M9!.findings as string[]).pop(); }, "modules.M9.findings"],
    ["ledger row", (run: NormalizedAuditRun) => { (run.ledger[3] as Record<string, unknown>).status = "partial"; }, "ledger[3].status"],
  ])("reports an injected %s change as a candidate regression", (_name, mutate, path) => {
    const input = structuredClone(runs());
    mutate(input.after);
    const result = comparePairedAuditRuns(input);
    expect(result.differences).toContainEqual(expect.objectContaining({ path, cause: "candidate-regression" }));
    expect(result.summary["candidate-regression"]).toBeGreaterThan(0);
  });

  it("explains a difference as nondeterminism only from variation the reruns actually observed", () => {
    const exit = (run: NormalizedAuditRun, code: number) => { (run.modules.M4!.commands[0] as { exitCode: number | null }).exitCode = code; };
    const causeOf = (mutate: (input: ReturnType<typeof runs>) => void) => {
      const input = structuredClone(runs());
      mutate(input);
      return comparePairedAuditRuns(input).differences.find((difference) => difference.path === "modules.M4.commands[0].exitCode")?.cause;
    };
    // Varies within both revisions.
    expect(causeOf((input) => { exit(input.beforeRerun, 2); exit(input.after, 7); exit(input.afterRerun, 3); })).toBe("tool-nondeterminism");
    // The after value was already seen at the before revision (the M3 stdout-length shape).
    expect(causeOf((input) => { exit(input.beforeRerun, 1); exit(input.after, 1); exit(input.afterRerun, 1); })).toBe("tool-nondeterminism");
    // Instability only the after revision shows is new behaviour, not an excuse.
    expect(causeOf((input) => { exit(input.after, 1); })).toBe("candidate-regression");
    expect(causeOf((input) => { exit(input.after, 1); exit(input.afterRerun, 1); })).toBe("candidate-regression");
  });
});

describe("normalizeAuditRun", () => {
  function retainedRun(root: string, options: { omit?: string; leak?: boolean } = {}): string {
    const runDir = mkdtempSync(join(tmpdir(), "paired-run-"));
    temporary.push(runDir);
    mkdirSync(join(runDir, "retain", "raw"), { recursive: true });
    for (const module of MODULES.filter((name) => name !== options.omit)) {
      const owning = {
        commandExecutionReceipts: [{
          invocationId: `${module}-${Math.random()}`,
          startedAt: new Date().toISOString(),
          command: { executable: "pnpm", argv: [`${root}/targets/calibration`, "--out", `/var/folders/ab/cd1234/T/harvey-audit-Q1w2E3/${module}.invocation-4.json`], cwd: root },
          outcome: { state: "exited", exitCode: 0, signal: null },
          timeoutPolicy: { timeoutMs: null, killSignal: "SIGTERM" },
          stdout: { bytes: 2, sha256: "a".repeat(64), completeness: "complete" },
          stderr: { bytes: 0, sha256: "b".repeat(64), completeness: "complete" },
        }],
      };
      writeFileSync(join(runDir, "retain", "raw", module), JSON.stringify(owning));
      writeFileSync(join(runDir, "retain", `${module}-${"0".repeat(64)}.receipt.json`), JSON.stringify({
        generatedAt: new Date().toISOString(),
        rawArtifacts: [{ path: `raw/${module}`, sourcePath: `/var/folders/ab/cd1234/T/harvey-audit-Q1w2E3/${module}-owning-run.json` }],
        result: { kind: "examined", unitsExamined: 3, scope: "source files", detail: `pnpm scan ${options.leak ? "/Users/someone/elsewhere" : root}`, findings: [{ id: `${module}-01`, taxonomy: "t", severity: "Low", location: `${root}/src/a.ts:1`, evidence: "planted secret sk_live_xxxxxxxx" }] },
      }));
    }
    writeFileSync(join(runDir, "coverage.json"), JSON.stringify([{ module: "M1", status: "ran", detail: `ran in ${root}` }]));
    writeFileSync(join(runDir, "findings.json"), JSON.stringify({ findings: [{ id: "M1-01", taxonomy: "t", severity: "Low", location: "src/a.ts:1" }], conservation: { ok: true, produced: 1, rows: [] } }));
    return runDir;
  }

  it("keeps outcomes and identities while removing run-local paths, ids, clocks and finding text", () => {
    const root = "/work/checkout";
    const run = normalizeAuditRun(retainedRun(root), root);
    expect(Object.keys(run.modules)).toEqual([...MODULES]);
    expect(run.modules.M4).toEqual({
      status: "examined",
      unitsExamined: 3,
      result: { detail: "pnpm scan <repo>", scope: "source files" },
      // module | id | taxonomy | severity | location; this receipt-level finding carries no module.
      findings: [" | M4-01 | t | Low | <repo>/src/a.ts:1"],
      commands: [{
        executable: "pnpm",
        argv: ["<repo>/targets/calibration", "--out", "<tmp>/harvey-audit/M4.invocation-N.json"],
        state: "exited", exitCode: 0, signal: null,
        timeoutPolicy: { timeoutMs: null, killSignal: "SIGTERM" },
        stdout: { bytes: 2, sha256: "a".repeat(64), completeness: "complete" },
        stderr: { bytes: 0, sha256: "b".repeat(64), completeness: "complete" },
      }],
    });
    expect(run.findings.conservation).toEqual({ ok: true, produced: 1 });
    expect(JSON.stringify(run)).not.toContain("sk_live");
  });

  it("refuses a run that is missing a module or would commit a local path", () => {
    expect(() => normalizeAuditRun(retainedRun("/work/checkout", { omit: "M7" }), "/work/checkout")).toThrow(/no retained receipt for M7/);
    expect(() => normalizeAuditRun(retainedRun("/work/checkout", { leak: true }), "/work/checkout")).not.toThrow();
    expect(JSON.stringify(normalizeAuditRun(retainedRun("/work/checkout", { leak: true }), "/work/checkout"))).toContain("<home>/elsewhere");
  });
});
