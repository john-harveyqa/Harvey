import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { sampleCounts, sampleModules, sampleSource } from "../site/app/sample-report/sample-data.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { validateFindings, type FindingsDocument } from "./findings.js";
import { journeyCoverageNotAssessed } from "./journey-grade-schema.js";
import { readEntriesSafe } from "./fs-walk.js";
import {
  captureSample, pdfProblems, pdfReceipt, readPdfText, sampleEvidence, sampleOutputs, sampleProblems,
  SAMPLE_FILES, type SampleCapture, type SampleManifest, type SamplePdfReceipt,
} from "./sample-report.js";

// The public sample report (GitLab #410). The committed page model, report document and PDF must be
// what the manifest and the captured run generate, and the captured rows must still describe the
// committed synthetic target. Each guard below is exercised in its failing direction as well.

const ROOT = new URL("..", import.meta.url);
const text = (path: string) => readFileSync(new URL(path, ROOT), "utf8");
const json = <T>(path: string) => JSON.parse(text(path)) as T;
const targetFile = (path: string) => (existsSync(new URL(`targets/calibration/${path}`, ROOT)) ? readFileSync(new URL(`targets/calibration/${path}`, ROOT)) : undefined);
const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);
const capture = json<SampleCapture>(SAMPLE_FILES.capture);
const document = json<FindingsDocument>(SAMPLE_FILES.findings);
const answerKey = text(SAMPLE_FILES.answerKey);
// Every client an engagement document in this repository names. Read for the name only: the sample
// must not carry one, and a hand-kept list would miss the next engagement. Derived here on its own,
// so it can be held against what the generator loads.
const clientIdentities = readEntriesSafe(new URL("report-template", ROOT).pathname).entries.map((entry) => entry.name)
  .filter((name) => /^findings\..+\.json$/.test(name))
  .map((name) => json<FindingsDocument>(`report-template/${name}`).meta.client);
// The evidence src/cli/sample-report.ts itself loads: a check that passes here is one it enforces.
const evidence = sampleEvidence(fileURLToPath(ROOT));
const problems = (m: SampleManifest = manifest, c: SampleCapture = capture, e = evidence) => sampleProblems(m, c, e);

describe("the sample report is generated, not written", () => {
  it("is bound to the synthetic target as it is committed today", () => {
    expect(clientIdentities.length, "the client-identity check has a population").toBeGreaterThan(0);
    expect(problems()).toEqual([]);
  });

  it("commits exactly what the manifest and the capture generate, in both presentations", () => {
    const generated = sampleOutputs(manifest, capture);
    expect(text(SAMPLE_FILES.findings)).toBe(generated.findings);
    expect(text(SAMPLE_FILES.webModule)).toBe(generated.webModule);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
  });

  it("goes red when only one presentation is edited by hand", () => {
    const generated = sampleOutputs(manifest, capture);
    const edited = clone(manifest);
    edited.selection[0]!.display = { title: "A hand-written title" };
    const other = sampleOutputs(edited, capture);
    // One edit to the manifest moves both outputs together; neither is written on its own.
    expect(other.findings).not.toBe(generated.findings);
    expect(other.webModule).not.toBe(generated.webModule);
    expect(other.findings).toContain("A hand-written title");
    expect(other.webModule).toContain("A hand-written title");
  });

  it("shows the page and the report the same findings, modules, severities and coverage", () => {
    const shown = sampleModules.flatMap((module) => module.findings.map((f) => ({ module: module.module, id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence })));
    expect(shown).toEqual(document.findings.map((f) => ({ module: f.module, id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence })));
    expect(sampleModules.map((m) => [m.module, m.status, m.reason])).toEqual(document.coverage!.map((row) => [row.module, row.status, row.reason ? `${row.reason}.` : ""]));
    expect(sampleSource).toMatchObject({ findingsInRun: capture.engagement.findings, findingsShown: document.findings.length, revision: capture.target.revision });
    expect(sampleCounts.at(-1)).toEqual({ label: "Modules not fully run", n: document.coverage!.filter((row) => row.status !== "ran").length });
  });

  it("accounts for all ten modules with equal weight and no fictional clean result", () => {
    expect(document.coverage!.map((row) => row.module)).toEqual([...AUDIT_MODULES]);
    for (const row of document.coverage!) {
      const captured = capture.coverage.find((c) => c.module === row.module)!;
      expect(row.status, `${row.module} status is the run's own`).toBe(captured.status);
      expect(Boolean(row.reason), `${row.module} carries a reason exactly when it did not fully run`).toBe(row.status !== "ran");
    }
    const perModule = AUDIT_MODULES.map((module) => document.findings.filter((f) => f.module === module).length);
    const notRun = document.coverage!.filter((row) => row.status === "requires-live-run").map((row) => row.module);
    expect(notRun).toEqual(["M2"]);
    expect(perModule[AUDIT_MODULES.indexOf("M2")]).toBe(0);
    const ran = perModule.filter((_, i) => !notRun.includes(AUDIT_MODULES[i]!));
    expect(Math.min(...ran)).toBeGreaterThanOrEqual(1);
    expect(Math.max(...ran) - Math.min(...ran)).toBeLessThanOrEqual(1);
  });

  it("keeps the producer's severity, location, taxonomy and status on every row it shows", () => {
    document.findings.forEach((finding, i) => {
      const produced = capture.rows[i]!.finding;
      for (const key of ["id", "severity", "confidence", "category", "taxonomy", "location", "status", "value", "ease", "safety"] as const) expect(finding[key], `${finding.id}.${key}`).toEqual(produced[key]);
      const reworded = Object.keys(manifest.selection[i]!.display ?? {});
      for (const key of ["title", "evidence", "impact", "fix"] as const) if (!reworded.includes(key)) expect(finding[key], `${finding.id}.${key}`).toBe(produced[key]);
    });
    // The only assessment the generator writes is the answer-key review; every other row keeps the run's.
    const reviewed = document.findings.filter((f) => f.assessment?.reviewStatus === "reviewed");
    expect(reviewed.map((f) => f.id)).toEqual(manifest.selection.flatMap((s, i) => (s.review ? [capture.rows[i]!.finding.id] : [])));
    for (const finding of reviewed) expect(answerKey).toContain(finding.assessment!.review!.evidence[0]!.split(": ")[1]);
  });
});

describe("the sample's provenance guards fail when the binding is broken", () => {
  it("refuses a captured row that was replaced with hand-written prose", () => {
    const edited = clone(capture);
    edited.rows[3]!.finding.evidence = "A defect nobody's scanner found.";
    expect(problems(manifest, edited)).toEqual([expect.stringContaining(`${capture.rows[3]!.finding.id} was edited after capture`)]);
  });

  it("refuses a selector with no producer row, and a capture taken for a different selection", () => {
    const edited = clone(manifest);
    edited.selection.push({ module: "M4", taxonomy: "M4 — Duplication", location: "dup/never-scanned.ts" });
    expect(problems(edited)).toEqual(expect.arrayContaining([expect.stringContaining("the capture holds no producer row for this selector")]));
    const swapped = clone(manifest);
    [swapped.selection[0], swapped.selection[1]] = [swapped.selection[1]!, swapped.selection[0]!];
    expect(problems(swapped).filter((p) => p.includes("no producer row for this selector"))).toHaveLength(2);
  });

  it("refuses a manifest that tries to set a severity, a module or a non-prose field", () => {
    const severity = clone(manifest) as SampleManifest & { selection: Record<string, unknown>[] };
    severity.selection[4]!.severity = "Critical";
    expect(problems(severity)).toEqual([expect.stringContaining('"severity" is not a curated field')]);
    const location = clone(manifest) as SampleManifest & { selection: { display?: Record<string, string> }[] };
    location.selection[4]!.display = { location: "somewhere/else.ts" };
    expect(problems(location)).toEqual([expect.stringContaining("display.location is not one of the prose fields")]);
    const module = clone(manifest);
    module.selection[3]!.module = "M1";
    expect(problems(module)).toEqual(expect.arrayContaining([expect.stringContaining(`${capture.rows[3]!.finding.id} belongs to M4`)]));
  });

  it("refuses a row whose target file changed, disappeared, or never held the cited line", () => {
    const cited = capture.rows[5]!.files[0]!.path;
    const changed = { ...evidence, readTargetFile: (path: string) => (path === cited ? Buffer.from("// rewritten\n") : targetFile(path)) };
    expect(problems(manifest, capture, changed)).toEqual([expect.stringContaining(`targets/calibration/${cited} changed since the capture`)]);
    const gone = { ...evidence, readTargetFile: (path: string) => (path === cited ? undefined : targetFile(path)) };
    expect(problems(manifest, capture, gone)).toEqual([expect.stringContaining(`targets/calibration/${cited} no longer exists`)]);
    const short = clone(capture);
    short.rows[7]!.finding.location = "lib/token.js:4000";
    expect(problems(manifest, short)).toEqual(expect.arrayContaining([expect.stringContaining("lib/token.js has no line 4000")]));
  });

  it("refuses an answer-key binding the answer key does not hold", () => {
    const invented = clone(manifest);
    invented.selection[0]!.answerKey = { id: "RLS-NEVER-PLANTED", anchor: "20260708000002_rls.sql:31" };
    expect(problems(invented)).toEqual([expect.stringContaining("the answer key has no row naming both RLS-NEVER-PLANTED")]);
    const elsewhere = clone(manifest);
    elsewhere.selection[0]!.answerKey = { id: "SQLI-SERVICE", anchor: "pages/api/search.js:9" };
    expect(problems(elsewhere)).toEqual([expect.stringContaining('anchor "pages/api/search.js:9" is not in the row\'s location')]);
    const unbacked = clone(manifest);
    delete unbacked.selection[1]!.answerKey;
    expect(problems(unbacked)).toEqual([expect.stringContaining("an answer-key review needs the answer-key row it rests on")]);
  });

  it("refuses an unbalanced selection, a module without its planted defect, and a finding for a module that did not run", () => {
    const dropModule = (module: string) => {
      const m = clone(manifest), c = clone(capture);
      const keep = m.selection.map((s) => s.module !== module);
      m.selection = m.selection.filter((_, i) => keep[i]);
      c.rows = c.rows.filter((_, i) => keep[i]);
      return problems(m, c);
    };
    expect(dropModule("M6")).toEqual([expect.stringContaining("module balance")]);
    // Two rows each for M4 and M5, with their planted row removed: still balanced, no longer grounded.
    const m = clone(manifest), c = clone(capture);
    const planted = m.selection.findIndex((s) => s.location === "dead/never-imported.ts");
    m.selection.splice(planted, 1); c.rows.splice(planted, 1);
    expect(problems(m, c)).toEqual([expect.stringContaining("M5: no selected row is the module's planted defect")]);
    const live = clone(capture);
    live.coverage.find((row) => row.module === "M9")!.status = "requires-live-run";
    expect(problems(manifest, live)).toEqual(expect.arrayContaining([expect.stringContaining("M9 did not run, so it has no finding to show")]));
  });

  it("refuses a coverage reason for a module that ran, and silence for one that did not", () => {
    const excused = clone(manifest);
    excused.coverageReasons.M4 = "Skipped for time.";
    expect(problems(excused)).toEqual([expect.stringContaining('coverage M4: the run recorded "ran"')]);
    const silent = clone(manifest);
    delete silent.coverageReasons.M2;
    expect(problems(silent)).toEqual([expect.stringContaining('coverage M2: the run recorded "requires-live-run" and the manifest gives no reason')]);
    const nine = clone(capture);
    nine.coverage = nine.coverage.filter((row) => row.module !== "M3");
    expect(problems(manifest, nine)).toEqual(expect.arrayContaining([expect.stringContaining("exactly one row per module")]));
  });

  it("refuses public text that carries a tracker reference, a local path or a client's name", () => {
    const reference = clone(manifest);
    reference.selection[2]!.display = { impact: "Tracked as #1234." };
    expect(problems(reference).every((p) => p.includes("an internal issue reference"))).toBe(true);
    expect(problems(reference)).toHaveLength(2);
    const path = clone(manifest);
    path.presentation.scope = "Scanned at /Users/someone/checkout/targets/calibration.";
    expect(problems(path)).toEqual([expect.stringContaining("a local filesystem path")]);
    const client = clone(manifest);
    client.presentation.headline = `Findings from the ${clientIdentities[0]} engagement.`;
    expect(problems(client)).toEqual(expect.arrayContaining([expect.stringContaining(`names the client engagement "${clientIdentities[0]}"`)]));
    // The verbatim coverage reasons are why the manifest rewords them: the run's own wording cites the tracker.
    expect(capture.coverage.some((row) => /#\d{2,5}\b/.test(row.reason ?? ""))).toBe(true);
  });

  it("loads every client's name into the generator's own evidence, so generate and check refuse one", () => {
    expect([...evidence.clientIdentities].sort()).toEqual([...clientIdentities].sort());
    const naming = clone(manifest);
    naming.presentation.subtitle = `Prepared for ${clientIdentities[0]}`;
    expect(sampleProblems(naming, capture, sampleEvidence(fileURLToPath(ROOT)))).toEqual(expect.arrayContaining([expect.stringContaining(`names the client engagement "${clientIdentities[0]}"`)]));

    const root = mkdtempSync(join(tmpdir(), "harvey-sample-evidence-"));
    try {
      mkdirSync(join(root, "targets/calibration"), { recursive: true });
      mkdirSync(join(root, "report-template"));
      writeFileSync(join(root, SAMPLE_FILES.answerKey), "| P-1 | `a.ts` |\n");
      writeFileSync(join(root, "targets/calibration/a.ts"), "export {};\n");
      writeFileSync(join(root, "report-template/findings.acme.json"), JSON.stringify({ meta: { client: "Acme Robotics" } }));
      // The sample's own document is not an engagement document, whatever client it names.
      writeFileSync(join(root, SAMPLE_FILES.findings), JSON.stringify({ meta: { client: "Harvey calibration app (sample)" } }));
      const loaded = sampleEvidence(root);
      expect(loaded.clientIdentities).toEqual(["Acme Robotics"]);
      expect(loaded.answerKey).toContain("P-1");
      expect(Buffer.from(loaded.readTargetFile("a.ts")!).toString()).toBe("export {};\n");
      expect(loaded.readTargetFile("missing.ts")).toBeUndefined();
      // A document that names no client would leave one name unchecked, so loading stops.
      writeFileSync(join(root, "report-template/findings.blank.json"), JSON.stringify({ meta: {} }));
      expect(() => sampleEvidence(root)).toThrow("findings.blank.json names no client");
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("refuses to capture from a document that is not this target's run, or lacks a selected row", () => {
    const run = { meta: document.meta, findings: capture.rows.map((row) => row.finding), coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, auditContext: { target: { id: "/audited/targets/calibration", revision: capture.target.revision }, engagementId: "fresh:test", producerVersions: {} }, conservation: { produced: 16, unaccounted: 0 } } as unknown as FindingsDocument;
    const source = { engagementSha256: "0".repeat(64), targetDir: "/audited/targets/calibration", readTargetFile: targetFile };
    const recaptured = captureSample(manifest, run, source);
    expect(recaptured.rows.map((row) => [row.sha256, row.files])).toEqual(capture.rows.map((row) => [row.sha256, row.files]));
    expect(() => captureSample(manifest, run, { ...source, targetDir: "/somewhere/else" })).toThrow("not /somewhere/else");
    expect(() => captureSample(manifest, { ...run, findings: run.findings.slice(1) }, source)).toThrow("matches 0 rows of the run");
    expect(() => captureSample(manifest, { ...run, findings: [...run.findings, run.findings[0]!] }, source)).toThrow("matches 2 rows of the run");
    expect(() => captureSample(manifest, { meta: document.meta, findings: [] }, source)).toThrow("not a run-audit --findings-out document");
    // A run-audit document always carries M8's Journey Coverage record; one without it predates the journey tier.
    expect(recaptured.journeyCoverage).toEqual(capture.journeyCoverage);
    expect(() => captureSample(manifest, { ...run, journeyCoverage: undefined }, source)).toThrow("Journey Coverage record");
  });

  it("shows the run's own Journey Coverage record, never a notice that none was assessed", () => {
    // Calibration has no end-to-end suite, so the real run's record is a complete "nothing to run".
    expect(capture.journeyCoverage).toMatchObject({ state: "graded", tier: { execution: "no-suites", reasons: [] }, tests: [], journeys: [] });
    expect(document.journeyCoverage).toEqual(capture.journeyCoverage);
    // What a reader of the public sample is told is a sentence, with discovery's raw scope beside it.
    if (capture.journeyCoverage.state !== "graded") throw new Error("the calibration run grades its journey tier");
    for (const row of capture.journeyCoverage.blockers) expect(row.reason, row.reasonCode).toMatch(/^[A-Z].* .* .*\.$/);
    expect(capture.journeyCoverage.blockers.map((row) => [row.reason, row.discoveryScope])).toContainEqual(["Discovery looked for a Cypress end-to-end suite in the repository root and found none.", "."]);
    const withoutRecord: Partial<SampleCapture> = { ...capture };
    delete withoutRecord.journeyCoverage;
    expect(problems(manifest, withoutRecord as SampleCapture)).toContain("capture: the source run's Journey Coverage record is missing; re-run the audit and capture again");
    // The record is public text like every other part of the sample.
    const local = journeyCoverageNotAssessed("journey-grader-failed", "The journey grader exited non-zero", "MEASURED", "pnpm grade-journeys --target /Users/someone/targets/calibration");
    expect(problems(manifest, { ...capture, journeyCoverage: local }).join("\n")).toMatch(/sample\.findings\.journeyCoverage\.falsifier: public text carries a local filesystem path/);
  });
});

describe("the committed PDF is the render of the committed document", () => {
  const pdf = readFileSync(new URL(SAMPLE_FILES.pdf, ROOT));
  const receipt = json<SamplePdfReceipt>(SAMPLE_FILES.receipt);

  it("matches its receipt, which binds it to the document it was rendered from", () => {
    expect(receipt).toEqual(pdfReceipt(text(SAMPLE_FILES.findings), pdf, receipt.pages));
    expect(pdfReceipt(`${text(SAMPLE_FILES.findings)} `, pdf, receipt.pages).findingsSha256).not.toBe(receipt.findingsSha256);
    expect(sha256(pdf)).toBe(receipt.pdfSha256);
  });

  it("carries the sample label, every finding, every coverage reason, and no client or confidentiality mark", async () => {
    const rendered = await readPdfText(pdf);
    expect(rendered.pages).toBe(receipt.pages);
    expect(pdfProblems(rendered.text, document)).toEqual([]);
    for (const identity of clientIdentities) expect(rendered.text).not.toMatch(new RegExp(`(?<![\\w-])${identity.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`));
    expect(rendered.text).not.toMatch(/#\d{2,5}\b/);

    // The same check, against text that is not this document's render. A PDF wraps lines, so the
    // text is cut with its whitespace removed, which is how pdfProblems reads it.
    const compact = (value: string) => value.normalize("NFKC").replace(/\s+/g, "");
    const without = (value: string) => compact(rendered.text).split(compact(value)).join("");
    expect(pdfProblems(without(document.findings[4]!.title), document)).toEqual([`the PDF does not carry finding ${document.findings[4]!.id}`]);
    expect(pdfProblems(`${rendered.text} CONFIDENTIAL`, document)).toEqual(["the PDF is marked confidential, and a public sample is not"]);
    expect(pdfProblems(without(document.legalTerms!.text.split("\n")[0]!), document)).toEqual(["the PDF does not carry the synthetic-source notice"]);
    // The Journey Coverage section is part of the render: a PDF made before the record existed is refused.
    expect(pdfProblems(without("Journey Coverage (M8)"), document)).toEqual(["the PDF does not carry the Journey Coverage section"]);
    expect(pdfProblems(without(document.journeyCoverage!.state === "graded" ? document.journeyCoverage!.blockers[0]!.falsifier : ""), document)).toContain(`the PDF does not carry journey observation ${document.journeyCoverage!.state === "graded" ? document.journeyCoverage!.blockers[0]!.reasonCode : ""}`);
    // So is its reason sentence: a PDF that shows discovery's bare scope in its place is refused.
    const blocker = document.journeyCoverage!.state === "graded" ? document.journeyCoverage!.blockers[0]! : undefined;
    expect(pdfProblems(without(blocker!.reason), document)).toContain(`the PDF does not carry the reason of journey observation ${blocker!.reasonCode}`);
    expect(pdfProblems("", document).length).toBeGreaterThan(document.findings.length);
  });
});
