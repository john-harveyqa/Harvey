import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ProbeReport, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { buildHtml } from "../report-template/render.mjs";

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
const passRecord = (module: string, pass: string, ageDays = 0): string => JSON.stringify({ module, target: realpathSync(target), pass, generatedAt: new Date(Date.now() - ageDays * 86_400_000).toISOString(), findings: [] });
writeFileSync(join(passes, "M1.pass.json"), passRecord("M1", "semantic"));

/** A folder of recorded pass files, one per module named. */
function artifacts(name: string, files: Record<string, string>): string {
  const dir = join(scratch, name);
  mkdirSync(dir);
  for (const [module, text] of Object.entries(files)) writeFileSync(join(dir, `${module}.pass.json`), text);
  return dir;
}

async function deliver(over: Partial<RunContext>): Promise<{ evidence: string | undefined; started: string[]; retained: ProbeReport[]; delivered: string }> {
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
  // Everything the client is handed: the document (findings and coverage), its SARIF and its HTML.
  const delivered = [JSON.stringify(doc), JSON.stringify(toSarif(doc.findings, { coverage: doc.coverage ?? [] })), buildHtml(doc)].join("\u0000");
  return { evidence: doc.findings.find((f) => f.id === "SEC-EGRESS-01")?.evidence, started, retained, delivered };
}

describe("the paid document's account of the steps outside the automated code scan", () => {
  it("names each step the run started that can send data, and the recorded AI review", async () => {
    const { evidence, started, retained } = await deliver({ env: { connected: true, dynamic: false, llm: true }, supabaseRef: "abcdefghijklmnopqrst", allowTargetInstall: true, artifactsDir: passes });
    expect(started).toEqual(expect.arrayContaining(["quick-scan", "mutation-scan", "perf-scan", "pii-classify"]));
    expect(evidence).toContain("started with permission to install packages.");
    expect(evidence).toContain("install scripts, which can contact other servers and send what they can read");
    expect(evidence).not.toContain("copy of your project");
    expect(evidence).toContain("started for 1 Supabase project. If a Supabase access token was available to it, it asks Supabase (api.supabase.com)");
    // No token and no database address were given to this run, so neither is stated as held.
    expect(evidence).toContain("If a Supabase access token was available to it");
    expect(evidence).toContain("where none was supplied, to the database driver's default address");
    expect(evidence).not.toContain("supplied for this audit");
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

  it("says a fresh pass the report then refused to use was given, never that it was added", async () => {
    // M1's scan is stood in, so its population is not established and the M1 row refuses the semantic pass.
    const { evidence, retained } = await deliver({ artifactsDir: passes });
    expect(retained.map((r) => ("reason" in r ? r.reason : "")).join(" ")).toContain("found and NOT used");
    expect(evidence).toContain("was given recorded results of work done outside it (recorded pass: semantic)");
    expect(evidence).not.toContain("were added");
  });

  it("names a stale pass as supplied and not accepted, when it is all the run was given", async () => {
    const { evidence } = await deliver({ exec: async () => ({ ok: true, output: "" }), artifactsDir: artifacts("stale", { M1: passRecord("M1", "semantic", 31) }) });
    expect(evidence).toContain("did not accept as evidence (recorded pass: semantic)");
    expect(evidence).toContain("An AI review sends the source code it reads");
    expect(evidence).not.toContain("results of work done outside it");
  });

  it("says a refused file it cannot read a pass from is not named", async () => {
    const { evidence } = await deliver({ exec: async () => ({ ok: true, output: "" }), artifactsDir: artifacts("broken", { M1: "[]" }) });
    expect(evidence).toContain("no pass was read out of it");
  });

  it("makes no definite AI claim for a maintainability verdict", async () => {
    const { evidence } = await deliver({ artifactsDir: artifacts("verdict", { M6: passRecord("M6", "verdict") }) });
    expect(evidence).toContain("may have been made by a person or by an AI model");
    expect(evidence).not.toContain("which company or which files");
  });

  it("writes the audited folder in a pass name as <target>", async () => {
    const { evidence } = await deliver({ artifactsDir: artifacts("named", { M1: passRecord("M1", `review of ${realpathSync(target)}/src`) }) });
    expect(evidence).toContain("review of <target>/src");
    expect(evidence).not.toContain(scratch);
  });

  it.each([
    ["made for another folder", { module: "M1", target: "/elsewhere/other-client" }],
    ["naming another module", { module: "M6", target: realpathSync(target) }],
  ])("takes no name and no AI claim from a record %s, in the newest slot or an earlier one", async (label, stored) => {
    const record = { ...stored, pass: "zzmarkerco-host review", generatedAt: new Date().toISOString(), findings: [] };
    const file = JSON.stringify({ ...record, priorPasses: [{ ...record, pass: "semantic" }] });
    const { evidence, delivered } = await deliver({ exec: async () => ({ ok: true, output: "" }), artifactsDir: artifacts(label, { M1: file }) });
    expect(delivered).not.toContain("zzmarkerco");
    expect(evidence).toContain("does not name this audit's folder and the module the file is for");
    expect(evidence).not.toContain("recorded pass:");
    expect(evidence).not.toContain("AI review");
    expect(evidence).not.toContain("no pass was read out of it");
  });

  it("does not say a pass file was found when its path could not be examined", async () => {
    // The artifacts folder named is a regular file, so no path under it can be examined, as root or not.
    const notAFolder = join(scratch, "not-a-folder");
    writeFileSync(notAFolder, "x");
    const { evidence, delivered } = await deliver({ exec: async () => ({ ok: true, output: "" }), artifactsDir: notAFolder });
    expect(evidence).not.toContain("A recorded pass file this run looked for");
    const sentence = "This run could not tell whether a recorded pass file was there, so any work one records is not named here.";
    expect(evidence).toContain(sentence);
    // The findings document, its SARIF and its HTML each carry it.
    expect(delivered.split("\u0000")).toHaveLength(3);
    for (const channel of delivered.split("\u0000")) expect(channel).toContain(sentence);
  });

  it("adds no row when there is nothing to say", async () => {
    const { evidence } = await deliver({ exec: async () => ({ ok: true, output: "" }) });
    expect(evidence).toBeUndefined();
  });
});
