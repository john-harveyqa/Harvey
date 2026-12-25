import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ProbeReport, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { ReportMeta } from "./findings.js";

// GitLab #3469: the paid document says which steps outside the automated code scan the run started. The probes are the
// real ones; only the child processes are stood in, so the row is built from the commands they really ask for.
const scratch = mkdtempSync(join(tmpdir(), "harvey-other-steps-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const target = join(scratch, "target");
mkdirSync(join(target, "src"), { recursive: true });
writeFileSync(join(target, "package.json"), JSON.stringify({ name: "probe", version: "1.0.0", scripts: { test: "node --test" }, dependencies: { "left-pad": "1.3.0" } }));
writeFileSync(join(target, "src", "a.test.js"), 'import { test } from "node:test";\ntest("x", () => {});\n');
writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");

const passes = join(scratch, "artifacts");
mkdirSync(passes);
writeFileSync(join(passes, "M1.pass.json"), JSON.stringify({ module: "M1", target: realpathSync(target), pass: "semantic", generatedAt: new Date().toISOString(), findings: [] }));

async function deliver(over: Partial<RunContext>): Promise<{ evidence: string | undefined; started: string[]; retained: ProbeReport[] }> {
  const started: string[] = [];
  const retained: ProbeReport[] = [];
  const env = over.env ?? { connected: false, dynamic: false, llm: false };
  const run = await runAudit(AUDIT_RUNNERS, {
    targetDir: target,
    exists: existsSync,
    readArtifact: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
    exec: async (_command, args) => {
      started.push(args.find((arg) => !arg.startsWith("-"))!);
      // detect-static's own summary line: without a file count M7 stops before its database advisor step.
      return { ok: !args.includes("quick-scan"), output: "Scanned the tree (2 product source, 1 test)" };
    },
    retainModuleResult: (_module, reports) => void retained.push(...reports),
    ...over,
    env,
  });
  const doc = assembleEngagementDocument(run.recorded, env, run.findings, { client: "c" } as ReportMeta);
  return { evidence: doc.findings.find((f) => f.id === "SEC-EGRESS-01")?.evidence, started, retained };
}

describe("the paid document's account of the steps outside the automated code scan", () => {
  it("names each step the run started that can send data, and the recorded AI review", async () => {
    const { evidence, started, retained } = await deliver({ env: { connected: true, dynamic: false, llm: true }, supabaseRef: "abcdefghijklmnopqrst", allowTargetInstall: true, artifactsDir: passes });
    expect(started).toEqual(expect.arrayContaining(["quick-scan", "mutation-scan", "perf-scan", "pii-classify"]));
    expect(evidence).toContain("started with permission to install packages into a copy of your project");
    expect(evidence).toContain("started for 1 Supabase project. It asks Supabase (api.supabase.com)");
    expect(evidence).toContain("started to read your live database");
    expect(evidence).toContain("recorded pass: semantic");
    expect(evidence).toContain("An AI review sends the source code it reads");
    expect(evidence).toContain("The automated code scan was started, did not finish");
    expect(evidence).toContain("their requests were not counted");
    // Retention takes the reports, so a replayed document carries the same row.
    expect(retained.flatMap((r) => r.findings ?? []).filter((f) => f.id === "SEC-EGRESS-01").map((f) => f.evidence)).toEqual([evidence]);
  });

  it("claims no step the run did not start or was not given", async () => {
    const { evidence } = await deliver({});
    expect(evidence).toContain("did not finish");
    expect(evidence).not.toContain("install packages");
    expect(evidence).not.toContain("Supabase");
    expect(evidence).not.toContain("database");
    expect(evidence).not.toContain("AI review");
  });

  it("adds no row when there is nothing to say", async () => {
    const { evidence } = await deliver({ exec: async () => ({ ok: true, output: "" }) });
    expect(evidence).toBeUndefined();
  });
});
