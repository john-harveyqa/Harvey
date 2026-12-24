import { createHash } from "node:crypto";
import { basename, join } from "node:path";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument, coverageLedger, dedupeFindings } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { applyVerifyResults } from "./pentest/verify.js";
import { type Finding, type ReportMeta, validateFindings } from "./findings.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { discloseReadinessSetupFailure } from "./audit-readiness-run.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { assembleReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-07-16", commit: "x", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

const finding = (id: string): Finding => ({
  id, title: "t", severity: "Low", confidence: "Confirmed", category: "c", taxonomy: "tx",
  location: "l", status: "Open", evidence: "e", impact: "i", fix: "f", value: 2, ease: 3, safety: 4,
});

const ctx = (over: Partial<RunContext> = {}): RunContext => ({
  targetDir: "/target",
  env: { connected: false, dynamic: false, llm: false },
  exec: async () => ({ ok: true, output: "" }),
  exists: () => true,
  // #1556: doubled for the same reason `exists` is — "/target" is not a real directory, and the M1
  // probe reads the architecture off it. "unknown" leaves every M1 tier applicable, unchanged.
  detectOrm: () => "unknown",
  ...over,
});

describe("assembleEngagementDocument (#312)", () => {
  const recorded: ModuleCoverage[] = AUDIT_MODULES.map((m) => ({ module: m, status: "ran" as const, detail: `ran ${m}` }));
  recorded[4] = { module: "M5", status: "requires-live-run", reason: "target has no node_modules" };
  recorded[6] = { module: "M7", status: "partial", reason: "code tier only — no DB creds", detail: "detect-static" };
  const env = { connected: false, dynamic: false, llm: false };

  it("carries the derived coverage ledger alongside the findings, and validates", () => {
    const doc = assembleEngagementDocument(recorded, env, [finding("F-1")], meta);
    expect(doc.coverage).toHaveLength(AUDIT_MODULES.length);
    expect(validateFindings(doc).ok).toBe(true);
    expect(doc.coverage?.find((r) => r.module === "M5")?.reason).toMatch(/no node_modules/);
  });

  it("carries explicit source-only bundle scope without changing M1–M10 findings or coverage", () => {
    const builtBundle = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
    const ordinary = assembleEngagementDocument(recorded, env, [finding("F-1")], meta);
    const document = assembleEngagementDocument(recorded, env, [finding("F-1")], meta, undefined, undefined, undefined, undefined, undefined, builtBundle);
    expect(document.builtBundle).toEqual(builtBundle);
    expect(document.findings).toEqual(ordinary.findings);
    expect(document.coverage).toEqual(ordinary.coverage);
    expect(document.conservation).toEqual(ordinary.conservation);
    expect(document.populations).toEqual(ordinary.populations);
    expect(validateFindings(JSON.parse(JSON.stringify(document)), { expectedBuiltBundle: builtBundle })).toEqual({ ok: true, errors: [] });
    const broken = { ...builtBundle, source: { ...builtBundle.source, schemaVersion: 99 } };
    expect(() => assembleEngagementDocument(recorded, env, [], meta, undefined, undefined, undefined, undefined, undefined, broken as unknown as typeof builtBundle)).toThrow(/version/);
  });

  it("attaches readiness without changing any M1–M10 finding or coverage population", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-readiness-engagement-"));
    try {
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "owned-engagement-fixture", private: true }));
      const plan = discoverReadinessPlan(root);
      const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
      const pair = discloseReadinessSetupFailure(plan, binding);
      const readiness = assembleReadinessDelivery({
        artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.json },
        bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 },
      });
      const without = assembleEngagementDocument(recorded, env, [finding("F-1")], meta);
      const doc = assembleEngagementDocument(recorded, env, [finding("F-1")], meta, undefined, undefined, undefined, undefined, readiness);
      expect(doc.readiness).toEqual(readiness);
      expect({ ...doc, readiness: undefined }).toEqual({ ...without, readiness: undefined });
      const serialized = JSON.parse(JSON.stringify(doc)) as typeof doc;
      expect(validateFindings(serialized).ok).toBe(true);
      const mutations: ((row: ReadinessEvidenceDeliveryV1) => void)[] = [
        (row) => { (row as unknown as { schemaVersion: number }).schemaVersion = 999; },
        (row) => { row.execution.stages.pop(); },
        (row) => { row.execution.stages.push({ ...row.execution.stages[0]!, stageId: "stage:workspace:invented:build" }); },
        (row) => { row.execution.stages.push(row.execution.stages[0]!); },
        (row) => { const receipt = row.execution.stages[0]!; if (receipt.status === "not-assessed") receipt.diagnostic.reason = "Unrelated generic reason"; },
        (row) => { row.bindings.sourceContentSha256 = "f".repeat(64); },
        (row) => { row.artifacts.executionJson += "\n"; },
      ];
      for (const mutate of mutations) {
        const changed = structuredClone(doc);
        if (changed.readiness?.state !== "available") throw new Error("Missing readiness attachment");
        mutate(changed.readiness);
        expect(validateFindings(changed)).toMatchObject({ ok: false, errors: [expect.stringContaining("readiness")] });
        expect(() => assembleEngagementDocument(recorded, env, [], meta, undefined, undefined, undefined, undefined, changed.readiness)).toThrow(/readiness/);
      }
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("rejects unknown readiness versions while retaining honest legacy absence", () => {
    const legacy = assembleEngagementDocument(recorded, env, [finding("F-1")], meta);
    expect(legacy).not.toHaveProperty("readiness");
    expect(validateFindings(legacy).ok).toBe(true);
    expect(validateFindings({ ...legacy, readiness: { schemaVersion: 999 } })).toMatchObject({ ok: false, errors: [expect.stringContaining("version/kind")] });
    const fresh = assembleEngagementDocument(recorded, env, [finding("F-1")], meta, undefined, undefined, undefined, undefined, createReadinessDisclosureV1("not-requested"));
    expect(fresh.readiness).toMatchObject({ state: "not-assessed", reasonCode: "not-requested" });
    expect(validateFindings(fresh).ok).toBe(true);
  });

  // #1312 — the produced→delivered half this seam has never had. applyVerifyResults attaching a
  // verdict is one thing; the attachment SURVIVING assembly and arriving on the M1 row in the
  // assembled deliverable is the claim M2's value rests on ("here's the other tenant's row"), and
  // it is the step where this repo's named defect class drops findings. Asserted for a PROVEN
  // verdict specifically, because that is the one a client reads.
  it("a PROVEN M2 verdict reaches the assembled deliverable attached to the M1 finding it confirms (#1312)", () => {
    const m1 = finding("BOLA-1");
    const annotated = applyVerifyResults({ meta, findings: [m1, finding("UNRELATED")] }, [
      { findingId: "BOLA-1", verdict: "proven", severity: "High", repro: null, evidence: "read tenant B's invoice row as tenant A" },
    ]);
    const doc = assembleEngagementDocument(recorded, env, annotated.findings, meta);

    const delivered = doc.findings.find((f) => f.id === "BOLA-1");
    expect(delivered, "the confirmed M1 finding must survive assembly, not be deduped or dropped").toBeDefined();
    expect(delivered!.status).toBe("Proven (dynamic)");
    expect(delivered!.confidence).toBe("Confirmed");
    expect(delivered!.note).toContain("read tenant B's invoice row as tenant A");
    // The control: assembly must not spray the verdict onto findings the replay never named.
    expect(doc.findings.find((f) => f.id === "UNRELATED")!.status).toBe("Open");
    expect(validateFindings(doc).ok).toBe(true);
  });

  // #515: when an M3 hotspot ranking is passed, every module's findings on a hot file get tagged.
  it("enriches findings on a ranked hotspot with onHotspot/hotspotRank, and validates", () => {
    const onHot = { ...finding("F-hot"), location: "core/checkout.ts:42" };
    const offHot = { ...finding("F-cold"), location: "lib/leaf.ts:1" };
    const doc = assembleEngagementDocument(recorded, env, [onHot, offHot], meta, ["core/checkout.ts", "core/pay.ts"]);
    expect(doc.findings.find((f) => f.id === "F-hot")?.onHotspot).toBe(true);
    expect(doc.findings.find((f) => f.id === "F-hot")?.hotspotRank).toBe(1);
    expect(doc.findings.find((f) => f.id === "F-cold")?.onHotspot).toBeUndefined();
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("leaves findings untagged when no hotspot ranking was captured", () => {
    const doc = assembleEngagementDocument(recorded, env, [finding("F-1")], meta);
    expect(doc.findings[0]?.onHotspot).toBeUndefined();
  });

  // crit 3: a module that never ran must not read the same as one that ran and found nothing.
  it("keeps a never-run module distinguishable from a module that ran clean", () => {
    const doc = assembleEngagementDocument(recorded, env, [], meta);
    const m4 = doc.coverage?.find((r) => r.module === "M4");
    const m5 = doc.coverage?.find((r) => r.module === "M5");
    expect(m4?.status).toBe("ran");
    expect(m4?.reason).toBeUndefined();
    expect(m5?.status).toBe("requires-live-run");
    expect(m5?.reason).toBeTruthy();
  });

  it("maps a partial's reason through to the ledger row", () => {
    expect(coverageLedger(recorded, env).find((r) => r.module === "M7")?.status).toBe("partial");
  });

  // #1049: the escalation join, applied to every module's findings at assembly time.
  it("escalates a finding on an M10-classified table and states why", () => {
    const dataMap = {
      patients: { columns: [{ column: "mrn", infotype: "MRN", category: "PHI", confidence: "high" }], infotypes: ["MRN"], categories: ["PHI"], severityScore: 6, severity: "High" as const },
    };
    const f = { ...finding("F-rls"), severity: "Medium" as const, location: "supabase/migrations/1.sql:3 (public.patients.p_all)" };
    const doc = assembleEngagementDocument(recorded, env, [f], meta, undefined, dataMap);
    expect(doc.findings.find((x) => x.id === "F-rls")?.severity).toBe("High");
    expect(doc.findings.find((x) => x.id === "F-rls")?.dataClass?.escalatedFrom).toBe("Medium");
    expect(doc.findings.some((x) => x.id === "M10-ESCALATION-00")).toBe(false);
    expect(validateFindings(doc).ok).toBe(true);
  });

  // The coverage-guard half: no data map ⇒ every severity is un-escalated, and that has to be SAID.
  // An un-escalated severity is indistinguishable from one checked against the map and left alone.
  it("records M10-ESCALATION-00 with M10's own reason when no data map was captured", () => {
    const noM10: ModuleCoverage[] = recorded.map((r) => (r.module === "M10" ? { module: "M10" as const, status: "requires-live-run" as const, reason: "no live DB and no schema found — nothing to classify" } : r));
    const doc = assembleEngagementDocument(noM10, env, [finding("F-1")], meta);
    const row = doc.findings.find((f) => f.id === "M10-ESCALATION-00");
    expect(row?.evidence).toContain("nothing to classify");
    expect(validateFindings(doc).ok).toBe(true);
  });

  // An M10 run that classified NOTHING sensitive is a real answer, not a missing one — the join ran
  // and legitimately escalated nobody, so it must not claim it could not run.
  it("does not record the not-assessed row when M10 ran and classified no regulated data", () => {
    const doc = assembleEngagementDocument(recorded, env, [finding("F-1")], meta, undefined, {});
    expect(doc.findings.some((f) => f.id === "M10-ESCALATION-00")).toBe(false);
  });
});

// #682: a module marked `partial` because a sub-step was BLOCKED still contributes the findings its
// completed sub-step produced, and its coverage row carries the sub-step-blocked marker so the table
// can badge it apart from a partial/requires-live-run that produced nothing.
describe("sub-step-blocked partials keep findings and stay distinguishable (#682)", () => {
  const env682 = { connected: false, dynamic: false, llm: false };
  const recorded682 = (): ModuleCoverage[] => {
    const rows: ModuleCoverage[] = AUDIT_MODULES.map((m) => ({ module: m, status: "ran" as const, detail: `ran ${m}` }));
    rows[AUDIT_MODULES.indexOf("M8")] = { module: "M8", status: "partial", subStatus: "sub-step-blocked", detail: "test-intent tier", reason: "mutation tier blocked; the test-intent tier still ran (#682)" };
    return rows;
  };

  it("surfaces the blocked module's completed-sub-step findings in the assembled doc, and validates", () => {
    const doc = assembleEngagementDocument(recorded682(), env682, [finding("M8-53")], meta);
    expect(doc.findings.map((f) => f.id)).toContain("M8-53");
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("carries subStatus onto the coverage row so the table badges it distinctly", () => {
    const row = coverageLedger(recorded682(), env682).find((r) => r.module === "M8");
    expect(row?.status).toBe("partial");
    expect(row?.subStatus).toBe("sub-step-blocked");
  });

  it("leaves an ordinary partial without a subStatus — it reads as a plain partial", () => {
    const plain = recorded682();
    plain[AUDIT_MODULES.indexOf("M8")] = { module: "M8", status: "partial", detail: "code tier", reason: "code tier only" };
    expect(coverageLedger(plain, env682).find((r) => r.module === "M8")?.subStatus).toBeUndefined();
  });
});

describe("dedupeFindings", () => {
  it("collapses byte-identical duplicates (the shared-CLI capture case) but keeps distinct findings", () => {
    const a = finding("F-1");
    expect(dedupeFindings([a, { ...a }, finding("F-2")]).map((f) => f.id)).toEqual(["F-1", "F-2"]);
  });

  it("preserves a same-id-but-different-content collision so validateFindings flags it loudly", () => {
    const kept = dedupeFindings([finding("F-1"), { ...finding("F-1"), title: "different" }]);
    expect(kept).toHaveLength(2);
    expect(validateFindings({ meta, findings: kept }).ok).toBe(false);
  });
});

// The evidence each tool prints on a clean run — #419's probes derive status from this, so a
// capturing run must feed it (an exit-0 with empty output now reads as requires-live-run, #350).
// mutation-scan (M8) is the exception: --out diverts its verdict off stdout into the object
// artifact (#420), so its stdout is empty and the probe reads the verdict from readArtifact instead.
const mechanicalFixtureOutput = JSON.stringify({
  m1SourcePopulation: {
    schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1",
    admitted: { files: 400, pathsSha256: createHash("sha256").update(JSON.stringify(Array.from({ length: 400 }, (_, i) => `src/${i}.ts`))).digest("hex") },
    productJsTs: { files: 400, pathsSha256: createHash("sha256").update(JSON.stringify(Array.from({ length: 400 }, (_, i) => `src/${i}.ts`))).digest("hex") },
    provenance: "Explicit fixture receipt for admitted product source; command execution is doubled.",
    falsifier: "Run quick-scan on the fixture target and compare its admitted product population.",
  },
});

const toolOutput = (argv: string[]): string => {
  const cmd = argv.join(" ");
  if (cmd.includes("quality-scan")) return "[]";
  if (cmd.includes("detect-static")) return "loaded 42 source files (30 product source, 2 config, 10 test/story) from /target";
  if (cmd.includes("hotspot-scan.ts")) return "M3 hotspot table — /target (5 rows, worst first)";
  // #1109: M10's unit count reads off a clean run's stdout. M1's reads off the report quick-scan
  // writes to --out (#1593), served by artifactFor below; its stdout is empty, as the real CLI's is.
  if (cmd.includes("pii-classify")) return "Scanned 120 columns. PII-bearing columns: 9 across 4 tables.";
  return "";
};

// #1109: M4's jscpd line total and M5's knip scope count are stderr-side.
const toolStderr = (argv: string[]): string =>
  argv.join(" ").includes("quality-scan") ? "M4 duplication: 1.2% (60/5000 lines) — 3 clone cluster(s)\nM5 dead code across 2 scope(s): 1 unused file(s)" : "";

// #420: the bare-Finding[] emitters (M4/M5/M9) are read via readFindings; the object-artifact
// emitters (M3 = { findings }, M8 no-suite = { finding, moduleRecord }) are read via readArtifact.
const artifactFor = (p: string): unknown => {
  const m = basename(p, ".json");
  if (m === "M3") return { hotspots: [], findings: [finding("M3")] };
  if (m === "M8") return { finding: finding("M8"), moduleRecord: { status: "partial", note: "No automated test suite found — mutation scan could not run." } };
  if (m === "M1.quick-scan-report") return JSON.parse(mechanicalFixtureOutput);
  return undefined;
};
// #1101: M4 and M5 are two probes over ONE CLI, so both captures hold the SAME array of M4-* and
// M5-* rows. A fixture handing each probe a private single row could not see the double-delivery
// that rejected the assembled deliverable for duplicate ids.
const qualityScanRows = [finding("M4-01"), finding("M5-01")];
const capturingCtx = ctx({
  exec: async (_c, argv) => ({ ok: true, output: toolOutput(argv), stderr: toolStderr(argv) }),
  captureDir: "/cap",
  readFindings: (p) => (["M4", "M5"].includes(basename(p, ".json")) ? qualityScanRows : [finding(basename(p, ".json"))]),
  readArtifact: artifactFor,
});

describe("runAudit findings capture (#312/#420)", () => {
  it("collects findings from the emitting modules (bare-array AND object-artifact) and nothing from the non-emitters", async () => {
    const captured = await runAudit(AUDIT_RUNNERS, capturingCtx);
    // M1/M4/M5/M9/M10 emit a bare Finding[] (M10 since #436, M1's mechanical tier since #1040);
    // M3/M8 embed findings in an object artifact (#420). M2/M7 collect nothing — their findings
    // come from a live/human pass this run cannot observe. M6's free indicator layer CAN collect
    // (#397), filtered to the `M6 — Indicator: …` taxonomy — this fixture's generic "tx" taxonomy
    // doesn't match, so it collects nothing here too, but for a different (mock-fidelity) reason.
    // Each quality-scan row appears ONCE despite both probes reading it (#1101).
    // M1-BRIEF-00 (#678) rides with M1's mechanical rows: the D-091 catalog version the semantic
    // brief was built from, recorded in the deliverable rather than only in the bootstrap banner.
    // M1-LIVE-00 and M1-CONNECTED-00 (GitLab#3249): no live or connected pass is recorded here, so M1 says so.
    expect(captured.findings.map((f) => f.id).sort()).toEqual(["M1", "M1-BRIEF-00", "M1-CONNECTED-00", "M1-LIVE-00", "M10", "M3", "M4-01", "M5-01", "M8", "M9"]);
  });

  it("captures M8's zero-coverage finding out of its object artifact, as a partial (not ran)", async () => {
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, capturingCtx);
    expect(recorded.find((r) => r.module === "M8")?.status).toBe("partial");
    expect(findings.map((f) => f.id)).toContain("M8");
  });

  it("assembles M3/M8/M10 findings into the deliverable, keeping M1/M2 non-collection legible", async () => {
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, capturingCtx);
    const doc = assembleEngagementDocument(recorded, capturingCtx.env, findings, meta);
    expect(validateFindings(doc).ok).toBe(true);
    expect(doc.findings.map((f) => f.id)).toEqual(expect.arrayContaining(["M3", "M8", "M10"]));
    // Non-collection is not silence: each non-emitting module is a non-"ran" row whose reason says
    // the findings are not collected and names the source — distinguishable from "ran, found nothing".
    for (const m of ["M1", "M2"]) {
      const row = doc.coverage?.find((r) => r.module === m);
      expect(row?.status, `${m} must not read as a clean ran`).not.toBe("ran");
      expect(row?.reason, `${m} must say findings are not collected`).toMatch(/collected into this deliverable/i);
    }
    // #436: M10 left that list — its schema-tier findings ARE captured now, and its remaining
    // partial reason is the honest tier gap (rows not sampled), not a collection gap.
    const m10 = doc.coverage?.find((r) => r.module === "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toMatch(/schema tier only/);
    expect(m10?.reason).not.toMatch(/collected into this deliverable/i);
    // #397: M6 also left the non-collection group — this mocked context makes detect-static
    // report a positive file count, so the free indicator layer reads `partial` (ran, no verdict)
    // rather than requires-live-run. The mock's generic taxonomy ("tx") doesn't match the real
    // `M6 — Indicator: …` prefix, so no finding is actually collected here — that's a fixture
    // artifact, not a claim about product behavior (a real run's indicator findings DO collect).
    const m6 = doc.coverage?.find((r) => r.module === "M6");
    expect(m6?.status).toBe("partial");
    expect(m6?.reason).toMatch(/free indicator layer ran/i);
  });

  it("retains brief provenance without inventing captured tool findings when no artifact capture is configured", async () => {
    const result = await runAudit(AUDIT_RUNNERS, ctx());
    expect(result.findings.map((row) => row.id)).toEqual(["M1-BRIEF-00"]);
    expect(result.recorded.find((row) => row.module === "M1")?.status).toBe("requires-live-run");
    expect(result.recorded.find((row) => row.module === "M1")?.reason).toContain("no valid mechanical source-population receipt");
  });
});

// GitLab #2195: probes wrote the operator's absolute target path into client rows (`pnpm detect-static /Users/<operator>/
// app exited non-zero`, `detect-static scanned 0 product source files under /Users/<operator>/app`). A real absolute
// directory, every probe failing or finding nothing, through the coverage ledger to the rendered report.
// GitLab #2243: the document is assembled from the whole runAudit result, as src/cli/run-audit.ts assembles it, so
// the M8 journey tier's not-assessed record (its reason and its re-run command) is in the rendered report too.
describe("client coverage rows name no absolute target path (GitLab #2195)", () => {
  // The target as given and as its real path, each with and without macOS's /private.
  const audited = async (exec: RunContext["exec"]): Promise<{ forms: string[]; html: string; rows: string; journey: string }> => {
    const root = mkdtempSync(join(tmpdir(), "harvey-2195-target-"));
    try {
      const forms = [...new Set([root, realpathSync(root)].flatMap((path) => [path, path.replace(/^\/private\//, "/")]))];
      const { recorded, findings, hotspots, dataMap, testQuality, journeyCoverage } = await runAudit(AUDIT_RUNNERS, ctx({ targetDir: root, exists: (path) => path === root, exec }));
      const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, meta, hotspots, dataMap, testQuality, undefined, undefined, undefined, journeyCoverage);
      expect(validateFindings(doc).ok).toBe(true);
      expect(doc.journeyCoverage?.state).toBe("not-assessed");
      return { forms, html: buildHtml(doc), rows: JSON.stringify(doc.coverage), journey: JSON.stringify(doc.journeyCoverage) };
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  it("keeps it out of every row when each child fails, and the re-run command names <target>", async () => {
    const { forms, html, rows, journey } = await audited(async (_command, argv) => ({ ok: false, output: `Error: EACCES: permission denied, open '${argv.at(-1)}/src/locked.ts'` }));
    for (const form of forms) {
      expect(rows, form).not.toContain(form);
      expect(journey, form).not.toContain(form);
      expect(html, form).not.toContain(form);
    }
    expect(rows).toContain("pnpm detect-static <target>");
    expect(journey).toMatch(/pnpm grade-journeys --target <target> --run-out <tmp>\/harvey-m8-journeys-\*\/M8-journey-run/);
    expect(html).toContain("pnpm grade-journeys --target &lt;target&gt;");
  });

  it("keeps it out of every row when each child finds nothing", async () => {
    const { forms, html, rows, journey } = await audited(async () => ({ ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story)\nScanned 0 columns" }));
    expect(rows).toContain("under <target>");
    for (const form of forms) {
      expect(rows, form).not.toContain(form);
      expect(journey, form).not.toContain(form);
      expect(html, form).not.toContain(form);
    }
    expect(journey).toContain("pnpm grade-journeys --target <target>");
  });
});

// #435: a real Stryker run's --out artifact now carries a `findings` array (denial/boundary-
// concentrated survivors, src/mutation-scan.ts's survivingMutantFindings) alongside its
// { summary, reportRows } shape — this is the "ran" branch, distinct from capturingCtx's fixture
// above which exercises M8's no-test-suite ("partial") branch.
describe("M8 captures findings from a real Stryker run (#435)", () => {
  it("reads the mutation-scan --out artifact's `findings` array and reports ran with findings", async () => {
    // GitLab #1160: M8 also has a journey tier. Its clean run (no end-to-end suite) is supplied so
    // the verdict asserted here is the mutation tier's.
    const journeyGrade: unknown = JSON.parse(readFileSync(join(import.meta.dirname, "__fixtures__", "journey-grade", "no-suite.grade.json"), "utf8"));
    const realRunCtx = ctx({
      exec: async (_c, argv) => ({ ok: true, output: argv.includes("detect-static") ? "loaded 42 source files (30 product source, 2 config, 10 test/story) from /target" : "" }),
      captureDir: "/cap",
      readFindings: () => [],
      readArtifact: (p) => (basename(p, ".json") === "M8" ? { summary: { overall: {} }, reportRows: [], findings: [finding("M8-DENIAL")] } : basename(p, ".json") === "M8-stub" ? { runs: [{}], findings: [] } : basename(p, ".json") === "M8-journeys" ? journeyGrade : undefined),
      // GitLab #3459: M8 reads `ran` only when the stub check ran too.
      stubCheck: {},
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, realRunCtx);
    expect(recorded.find((r) => r.module === "M8")?.status).toBe("ran");
    expect(findings.map((f) => f.id)).toContain("M8-DENIAL");
  });
});
