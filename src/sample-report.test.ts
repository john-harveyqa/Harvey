import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { sampleCounts, sampleModules, sampleSource } from "../site/app/sample-report/sample-data.js";
import { LABELLED_NOTE_PREFIXES, sampleNoteText } from "./sample-note-labels.mjs";
import { AUDIT_MODULES, modulesOfLedger } from "./audit-coverage.js";
import { findingFamilyKind, validateFindings, type Finding, type FindingsDocument } from "./findings.js";
import { resolveBundleScan } from "./scan/secrets.js";
import { divergedScopeFinding } from "./diverged-clones.js";
import { appPlaces, cleanLocation } from "./sample-app-kinds.js";
import { admitStoredReport, buildHtml, coverageSection } from "../report-template/render.mjs";
import { journeyCoverageNotAssessed } from "./journey-grade-schema.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1 } from "./audit-readiness-delivery.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn } from "./audit-readiness-receipts.js";
import { companionPhrase, sampleHeadline, sampleShownSentence } from "./sample-page-counts.mjs";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { conservationIntegrityErrors } from "../report-template/dispositions.mjs";
import { readEntriesSafe } from "./fs-walk.js";
import { engagementEffectiveness } from "./effectiveness-engagement.js";
import { buildEffectivenessSection, effectivenessHeadline } from "./effectiveness-report.js";
import {
  ADJUSTED_MARK, UNREACHED_NOTE, capturePublicProblems, CREDENTIAL_SHAPES, unreachedRule, adjustedRows, captureSample, classifyRun, coverageReasonSentence, filesUnder, isNotice, lineReferences, marksItselfScope, migrationsCreating, reachClaimProblems, pdfProblems, pdfReceipt, readPdfText, representative, ruledSeverity, sampleEvidence, sampleKeyEvidence, sampleOutputs, sampleProblems, setAsideLines, withheldLine, sampleConservation, SAMPLE_LEDGER_ROW, SAMPLE_NOTICES_ROW, machinePaths, MACHINE_ROOTS, MACHINE_ROOT_DIRECTORIES, neutralCaptureProblems, neutralRootProblems, NEUTRAL_ROOT, OUTSIDE_NEUTRAL_ROOT, pathRulesOf, pathRuleProblems, unlistedCandidates, generation, writeCapture,
  SAMPLE_FILES, SELECTION_RULE, TITLE_LIMIT, publicTitle, withoutTrackerReferences, type SampleCapture, type SampleManifest, type SamplePdfReceipt,
} from "./sample-report.js";

// A supplied build output that is not there: the built-bundle secret scan's core-not-run row, from the producer (GitLab#3119).
const bundleNotRun = (): Finding => resolveBundleScan(tmpdir(), join(tmpdir(), "harvey-no-such-build-output")).disclosure!;

// The public sample report (GitLab #410, #2984). The committed page model, report document and PDF must be
// what the manifest and the captured run generate, and the captured rows must still describe the
// committed synthetic target. Each guard below is exercised in its failing direction as well.

const ROOT = new URL("..", import.meta.url);
const text = (path: string) => readFileSync(new URL(path, ROOT), "utf8");
const json = <T>(path: string) => JSON.parse(text(path)) as T;
const targetFile = (path: string) => (existsSync(new URL(`targets/sample-app/${path}`, ROOT)) ? readFileSync(new URL(`targets/sample-app/${path}`, ROOT)) : undefined);
const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);
const publicPaths = lazily(() => pathRulesOf(manifest));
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
// Read on first use, inside a test: the covering-guard ratchet bars a production read at collection time.
function lazily<T extends object>(make: () => T): T {
  let value: T | undefined;
  const load = (): T => (value ??= make());
  return new Proxy({} as T, {
    get: (_, key) => Reflect.get(load(), key),
    has: (_, key) => Reflect.has(load(), key),
    ownKeys: () => Reflect.ownKeys(load()),
    getOwnPropertyDescriptor: (_, key) => (Reflect.getOwnPropertyDescriptor(load(), key) ? { configurable: true, enumerable: true, writable: true, value: Reflect.get(load(), key) } : undefined),
  });
}
const evidence = lazily(() => sampleEvidence(fileURLToPath(ROOT)));
// The section a run of this checkout attaches (GitLab #3336): a run a capture is taken from holds one, and the committed capture predates it.
const effectiveness = lazily(() => engagementEffectiveness());
const problems = (m: SampleManifest = manifest, c: SampleCapture = capture, e = evidence) => sampleProblems(m, c, e);
const firstRow = (predicate: (row: SampleCapture["rows"][number]) => boolean) => capture.rows.findIndex(predicate);

// The withheld machinery is exercised on a copy that holds one more kind back than the committed sample does, in the
// manifest and the ledger together.
const HELD_REASON = "Held back for a test.";
function withHeld(): { manifest: SampleManifest; capture: SampleCapture; kind: string } {
  const m = clone(manifest);
  const c = clone(capture);
  const row = c.rows.splice(5, 1)[0]!;
  expect(m.selection.withheld.map((w) => w.kind), "the kind held for the test is not one the sample already withholds").not.toContain(row.kind);
  const entry = c.kinds.find((k) => k.kind === row.kind)!;
  delete entry.shown;
  entry.withheld = HELD_REASON;
  entry.location = cleanLocation(row.finding.location);
  entry.places = [entry.location];
  m.selection.withheld = [...m.selection.withheld, { kind: row.kind, reason: HELD_REASON }];
  return { manifest: m, capture: c, kind: row.kind };
}

describe("the sample report is generated, not written", () => {
  it("is bound to the sample app as it is committed today", () => {
    expect(clientIdentities.length, "the client-identity check has a population").toBeGreaterThan(0);
    expect(problems()).toEqual([]);
  });

  it("commits exactly what the manifest and the capture generate, in both presentations", () => {
    const generated = sampleOutputs(manifest, capture, evidence.key);
    expect(text(SAMPLE_FILES.findings)).toBe(generated.findings);
    expect(text(SAMPLE_FILES.webModule)).toBe(generated.webModule);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
  });

  it("goes red when only one presentation is edited by hand", () => {
    const generated = sampleOutputs(manifest, capture, evidence.key);
    const edited = clone(manifest);
    edited.selection.display[capture.rows[0]!.kind] = { title: "A hand-written title" };
    const other = sampleOutputs(edited, capture, evidence.key);
    // One edit to the manifest moves both outputs together; neither is written on its own.
    expect(other.findings).not.toBe(generated.findings);
    expect(other.webModule).not.toBe(generated.webModule);
    expect(other.findings).toContain("A hand-written title");
    expect(other.webModule).toContain("A hand-written title");
  });

  it("shows the page and the report the same findings, modules, severities and coverage", () => {
    const shown = sampleModules.flatMap((module) => module.findings.map((f) => ({ module: module.module, id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence })));
    expect(shown).toEqual(AUDIT_MODULES.flatMap((module) => document.findings.filter((f) => f.module === module).map((f) => ({ module: f.module, id: f.id, title: f.title, severity: f.severity, location: f.location, evidence: f.evidence }))));
    expect(shown).toHaveLength(document.findings.length);
    expect(sampleModules.map((m) => [m.module, m.status, m.reason])).toEqual(document.coverage!.map((row) => [row.module, row.status, row.reason ? `${row.reason}.` : ""]));
    expect(sampleSource).toMatchObject({ findingsInRun: capture.engagement.findings, noticesInRun: capture.notices.length, kindsInRun: capture.kinds.length, findingsShown: document.findings.length, revision: capture.target.revision, rule: SELECTION_RULE });
    expect(sampleCounts.at(-1)).toEqual({ label: "Modules not fully run", n: document.coverage!.filter((row) => row.status !== "ran").length });
  });

  it("accounts for every module of its run with equal weight and no fictional clean result", () => {
    // The committed capture is of a run from before M11 was a module (GitLab #3499), so its ledger holds the other ten.
    expect(document.coverage!.map((row) => row.module)).toEqual(modulesOfLedger(capture.coverage));
    expect(modulesOfLedger(capture.coverage)).toEqual(AUDIT_MODULES.filter((module) => module !== "M11"));
    for (const row of document.coverage!) {
      const captured = capture.coverage.find((c) => c.module === row.module)!;
      expect(row.status, `${row.module} status is the run's own`).toBe(captured.status);
      expect(Boolean(row.reason), `${row.module} carries a reason exactly when it did not fully run`).toBe(row.status !== "ran");
    }
    // Every module that ran shows a finding of its own, so no module is a heading with nothing under it.
    for (const module of modulesOfLedger(capture.coverage)) {
      if (capture.coverage.find((row) => row.module === module)!.status !== "requires-live-run") expect(document.findings.filter((f) => f.module === module).length, module).toBeGreaterThanOrEqual(1);
    }
  });

  it("shows one finding per kind and accounts for every other finding of the run", () => {
    const kinds = capture.kinds.map((k) => k.kind);
    expect(new Set(kinds).size, "a kind appears once in the ledger").toBe(kinds.length);
    expect(new Set(capture.rows.map((row) => row.kind)).size, "a kind is shown once").toBe(capture.rows.length);
    const withheld = capture.kinds.filter((k) => k.withheld !== undefined);
    expect(capture.rows).toHaveLength(capture.kinds.length - withheld.length);
    expect(capture.notices.length + capture.kinds.reduce((sum, k) => sum + k.instances, 0), "notices and kind instances are the run's findings").toBe(capture.engagement.findings);
    // The kinds the manifest withholds are in the ledger with the reason a reader is told, and no row of the report is one of them.
    expect(withheld.map((k) => [k.kind, k.withheld]).sort()).toEqual(manifest.selection.withheld.map((w) => [w.kind, w.reason]).sort());
    for (const k of withheld) expect(document.findings.map((f) => f.id)).not.toContain(capture.kinds.find((c) => c.kind === k.kind)!.shown);
    expect(capture.kinds.filter((k) => k.instances > 1).length, "some kinds have instances the sample does not list").toBeGreaterThan(0);
    expect(document.meta.methodology).toContain(`${capture.engagement.findings} findings`);
    expect(document.meta.methodology).toContain(SELECTION_RULE);
  });

  it("keeps the producer's severity, location, taxonomy and status on every row it shows", () => {
    document.findings.forEach((finding, i) => {
      const produced = capture.rows[i]!.finding;
      for (const key of ["id", "severity", "confidence", "category", "taxonomy", "location", "status", "value", "ease", "safety"] as const) expect(finding[key], `${finding.id}.${key}`).toEqual(produced[key]);
      // A row with any adjusted wording also carries the mark at the end of its evidence.
      const display = manifest.selection.display[capture.rows[i]!.kind];
      const reworded = display ? [...Object.keys(display), "evidence"] : [];
      for (const key of ["title", "evidence", "impact", "fix"] as const) if (!reworded.includes(key)) expect(finding[key], `${finding.id}.${key}`).toBe(key === "title" ? publicTitle(produced[key]) : withoutTrackerReferences(produced[key]) + (key === "evidence" && finding.evidence.endsWith(UNREACHED_NOTE) ? ` ${UNREACHED_NOTE}` : ""));
    });
    // The only assessment the generator writes is the answer-key review; every other row keeps the run's.
    const reviewed = document.findings.filter((f) => f.assessment?.reviewStatus === "reviewed");
    expect(reviewed.length, "some rows are listed in the answer key").toBeGreaterThan(0);
    for (const finding of reviewed) {
      const row = capture.rows.find((r) => r.finding.id === finding.id)!;
      expect(answerKey).toContain(finding.assessment!.review!.evidence[0]!.split(": ")[1]);
      expect(evidence.key.places.get(row.kind), `${finding.id} is listed at its own location`).toBeDefined();
    }
    // Every other row keeps the assessment the run gave it.
    for (const finding of document.findings.filter((f) => f.assessment?.reviewStatus !== "reviewed")) expect(finding.assessment, finding.id).toEqual(capture.rows.find((r) => r.finding.id === finding.id)!.finding.assessment);
  });

  it("names its advisor input as a recorded sample, never a hosted project", () => {
    expect(document.meta.methodology).toContain("recorded sample input, not on a hosted Supabase project");
    const advisorInput = json<{ recordedSample: string; lints: unknown[] }>(SAMPLE_FILES.advisorInput);
    expect(advisorInput.recordedSample).toContain("not the response of a hosted Supabase project");
    expect(advisorInput.lints.length).toBeGreaterThan(0);
    // M7 ran in this run, so the author gives it no reason; the run's own note says the advisor input was recorded.
    const m7 = document.coverage!.find((row) => row.module === "M7")!;
    expect(m7.reason).toBeUndefined();
    expect((m7.notes ?? []).some((note) => /recorded, not read from a hosted Supabase project/.test(note))).toBe(true);
  });
});

describe("the sample's provenance guards fail when the binding is broken", () => {
  it("refuses a captured row that was replaced with hand-written prose", () => {
    const edited = clone(capture);
    edited.rows[3]!.finding.evidence = "A defect nobody's scanner found.";
    expect(problems(manifest, edited)).toEqual([expect.stringContaining(`${capture.rows[3]!.finding.id} was edited after capture`)]);
  });

  it("refuses rows that do not follow the ledger, and a ledger shown row with no producer row", () => {
    const swapped = clone(capture);
    [swapped.rows[0], swapped.rows[1]] = [swapped.rows[1]!, swapped.rows[0]!];
    expect(problems(manifest, swapped).filter((p) => p.includes("do not follow its ledger"))).toHaveLength(2);
    const short = clone(capture);
    short.rows.pop();
    expect(problems(manifest, short)).toEqual(expect.arrayContaining([expect.stringContaining("row(s) for")]));
  });

  it("refuses a manifest that rewords a field it may not, or a kind it does not show", () => {
    const location = clone(manifest);
    (location.selection.display as Record<string, Record<string, string>>)[capture.rows[4]!.kind] = { location: "somewhere/else.ts" };
    expect(problems(location)).toEqual([expect.stringContaining("display.location of")]);
    const unshown = clone(manifest);
    unshown.selection.display["M1|tax:A kind nobody produced"] = { title: "x" };
    expect(problems(unshown)).toEqual([expect.stringContaining("a kind the sample does not show")]);
    const held = withHeld();
    held.manifest.selection.display[held.kind] = { title: "x" };
    expect(problems(held.manifest, held.capture)).toEqual([expect.stringContaining("a kind the sample does not show")]);
    expect(problems(withHeld().manifest, withHeld().capture)).toEqual([]);
  });

  it("refuses a row whose target file changed, disappeared, or never held the cited line", () => {
    const index = firstRow((row) => row.files.length > 0 && row.files.some((file) => file.path.endsWith(".ts")));
    const cited = capture.rows[index]!.files[0]!.path;
    const changed = { ...evidence, readTargetFile: (path: string) => (path === cited ? Buffer.from("// rewritten\n") : targetFile(path)) };
    expect(problems(manifest, capture, changed)).toEqual(expect.arrayContaining([expect.stringContaining(`targets/sample-app/${cited} changed since the capture`)]));
    const gone = { ...evidence, readTargetFile: (path: string) => (path === cited ? undefined : targetFile(path)) };
    expect(problems(manifest, capture, gone)).toEqual(expect.arrayContaining([expect.stringContaining(`targets/sample-app/${cited} no longer exists`)]));
    const short = clone(capture);
    short.rows[index]!.finding.location = `${cited}:4000`;
    short.rows[index]!.sha256 = createHash("sha256").update(JSON.stringify(sortedKeys(short.rows[index]!.finding))).digest("hex");
    expect(problems(manifest, short)).toEqual(expect.arrayContaining([expect.stringContaining(`${cited} has no line 4000`)]));
  });

  it("refuses a kind the answer key does not list, and a finding label it does not explain", () => {
    const notPlanted = [...evidence.key.table].find(([, table]) => table === "not-planted")![0];
    const unlisted = clone(capture);
    unlisted.kinds[0]!.kind = notPlanted;
    unlisted.kinds[0]!.module = notPlanted.split("|")[0] as typeof unlisted.kinds[0]["module"];
    expect(problems(manifest, unlisted)).toEqual(expect.arrayContaining([expect.stringContaining("the answer key does not list it as a kind the app plants (not-planted)")]));
    const label = clone(capture);
    const labelIndex = label.kinds.findIndex((k) => k.kind.includes("|label:"));
    label.kinds[labelIndex]!.kind = `${label.kinds[labelIndex]!.module}|label:A Label Nobody Wrote`;
    expect(problems(manifest, label)).toEqual(expect.arrayContaining([expect.stringContaining('the answer key explains no finding label "A Label Nobody Wrote"')]));
  });

  it("refuses a ledger that loses a finding, or counts one twice", () => {
    const lost = clone(capture);
    lost.notices.pop();
    expect(problems(manifest, lost)).toEqual(expect.arrayContaining([expect.stringContaining("conservation:")]));
    const extra = clone(capture);
    extra.kinds[2]!.instances += 1;
    expect(problems(manifest, extra)).toEqual(expect.arrayContaining([expect.stringContaining("conservation:")]));
    const twice = clone(capture);
    twice.kinds.push({ ...twice.kinds[0]! });
    expect(problems(manifest, twice)).toEqual(expect.arrayContaining([expect.stringContaining("a kind appears twice in the ledger")]));
  });

  it("refuses a row that is not the one the selection rule picks, by the inputs the ledger records", () => {
    // The ledger records a worse instance than the row shown, so the shown row is not the representative.
    const lower = firstRow((row) => row.finding.severity !== "Critical");
    const worse = clone(capture);
    worse.kinds.find((k) => k.kind === capture.rows[lower]!.kind)!.worstSeverity = "Critical";
    expect(problems(manifest, worse)).toEqual([expect.stringContaining("the selection rule gives this kind Critical")]);
    // An instance names a place of the app but the row shown does not.
    const elsewhere = clone(capture);
    const unplaced = firstRow((row) => row.files.length === 0);
    elsewhere.kinds.find((k) => k.kind === capture.rows[unplaced]!.kind)!.anyInApp = true;
    expect(problems(manifest, elsewhere)).toEqual(expect.arrayContaining([expect.stringContaining("an instance of this kind names a place of the app, but the row shown does not")]));
  });

  it("refuses a withheld kind with no reason, one the run did not produce, and a capture that disagrees with the manifest", () => {
    const silent = withHeld();
    silent.manifest.selection.withheld[0]!.reason = " ";
    expect(problems(silent.manifest, silent.capture)).toEqual(expect.arrayContaining([expect.stringContaining("has no reason")]));
    const invented = withHeld();
    invented.manifest.selection.withheld.push({ kind: "M1|semgrep:harvey-never-produced", reason: "x" });
    expect(problems(invented.manifest, invented.capture)).toEqual(expect.arrayContaining([expect.stringContaining("which the capture's ledger does not hold")]));
    const reworded = withHeld();
    reworded.manifest.selection.withheld[0]!.reason = "A different reason.";
    expect(problems(reworded.manifest, reworded.capture)).toEqual(expect.arrayContaining([expect.stringContaining("the capture's withheld reason differs from the manifest's")]));
    const unwithheld = withHeld();
    unwithheld.manifest.selection.withheld = [];
    expect(problems(unwithheld.manifest, unwithheld.capture)).toEqual(expect.arrayContaining([expect.stringContaining("the capture's withheld reason differs from the manifest's")]));
  });

  it("refuses a module that ran with no finding, and a finding for a module that did not run", () => {
    const dropModule = (module: string) => {
      const c = clone(capture);
      const kept = c.kinds.filter((k) => k.module !== module);
      for (const kind of c.kinds.filter((k) => k.module === module)) for (let i = 0; i < kind.instances; i++) c.notices.push({ module: kind.module, id: `${kind.kind}#${i}`, kind: kind.kind, location: "", taxonomy: "t", title: "t", summary: "s", sha256: "" });
      c.kinds = kept;
      c.rows = c.rows.filter((row) => row.module !== module);
      return problems(manifest, c);
    };
    expect(dropModule("M6")).toEqual([expect.stringContaining("module M6: it ran and the sample shows no finding of it")]);
    const live = clone(capture);
    live.coverage.find((row) => row.module === "M9")!.status = "requires-live-run";
    expect(problems(manifest, live)).toEqual(expect.arrayContaining([expect.stringContaining("M9 did not run, so it has no finding to show")]));
  });

  it("refuses a coverage reason for a module that ran, and silence for one that did not", () => {
    const excused = clone(manifest);
    excused.coverageReasons.M4 = "Skipped for time.";
    expect(problems(excused)).toEqual([expect.stringContaining('coverage M4: the run recorded "ran"')]);
    const partial = AUDIT_MODULES.find((module) => capture.coverage.find((row) => row.module === module)!.status !== "ran")!;
    const silent = clone(manifest);
    delete silent.coverageReasons[partial];
    expect(problems(silent)).toEqual([expect.stringContaining(`coverage ${partial}: the run recorded "${capture.coverage.find((row) => row.module === partial)!.status}" and the manifest gives no reason`)]);
    const nine = clone(capture);
    nine.coverage = nine.coverage.filter((row) => row.module !== "M3");
    expect(problems(manifest, nine)).toEqual(expect.arrayContaining([expect.stringContaining("exactly one row per module")]));
  });

  it("refuses public text that carries a tracker reference, a local path or a client's name", () => {
    const kind = capture.rows[2]!.kind;
    const reference = clone(manifest);
    reference.selection.display[kind] = { impact: "Tracked as #1234." };
    expect(problems(reference).every((p) => p.includes("an internal issue reference"))).toBe(true);
    expect(problems(reference)).toHaveLength(2);
    const path = clone(manifest);
    path.presentation.scope = "Scanned at /Users/someone/checkout/targets/sample-app.";
    expect(problems(path)).toEqual([expect.stringContaining("a local filesystem path")]);
    const client = clone(manifest);
    client.presentation.headline = `Findings from the ${clientIdentities[0]} engagement.`;
    expect(problems(client)).toEqual(expect.arrayContaining([expect.stringContaining(`names the client engagement "${clientIdentities[0]}"`)]));
  });

  it("replaces the tracker references the producer's wording carries, and nothing else", () => {
    expect(withoutTrackerReferences("A check (GitLab #1234) runs.")).toBe("A check runs.");
    expect(withoutTrackerReferences("A check (GitLab #1234, GitLab #2345) runs.")).toBe("A check runs.");
    expect(withoutTrackerReferences("A check (GitLab #1234 and GitLab #2345) runs.")).toBe("A check runs.");
    expect(withoutTrackerReferences("Tracked as GitLab #1234; see #234.")).toBe("Tracked as an internal tracker entry; see an internal tracker entry.");
    expect(withoutTrackerReferences("A pass (GitLab #1234: a bound) runs.")).toBe("A pass (an internal tracker entry: a bound) runs.");
    // A number that is not a tracker reference is left as written.
    expect(withoutTrackerReferences("Line 12 of the page, port 8080, colour #fff, 5 of 10.")).toBe("Line 12 of the page, port 8080, colour #fff, 5 of 10.");
    // What the committed document carries is free of every reference, from the run that cites hundreds of them.
    expect(capture.rows.filter((row) => /#\d{2,5}\b/.test(JSON.stringify(row.finding))).length, "the producer's wording does cite the tracker").toBeGreaterThan(0);
    expect(JSON.stringify(document).replace(/`[^`]*`/g, "")).not.toMatch(/#\d{2,5}\b/);
    expect(JSON.stringify(document)).not.toMatch(/(?:GitLab|GitHub) ?#\d{2,5}\b/);
  });

  it("leaves the audited code inside a code span as written: the M5 finding's fix example keeps `TODO(#123)`", () => {
    expect(withoutTrackerReferences("Attach an owner or issue ref (`TODO(@alice)` / `TODO(#123)`), or resolve and delete it.")).toBe("Attach an owner or issue ref (`TODO(@alice)` / `TODO(#123)`), or resolve and delete it.");
    // Harvey's own host-qualified reference goes wherever it stands, a bare one only outside a code span.
    expect(withoutTrackerReferences("Use `x` (GitLab #1234) then `y(GitLab #2345)`; see #234 and `z(#345)`.")).toBe("Use `x` then `y(an internal tracker entry)`; see an internal tracker entry and `z(#345)`.");
    const slop = capture.rows.find((row) => row.finding.id === "SLOP-22")!;
    expect(slop.finding.fix, "the produced fix names the example").toContain("`TODO(#123)`");
    expect(document.findings.find((f) => f.id === "SLOP-22")!.fix).toBe(slop.finding.fix);
    expect(sampleModules.flatMap((m) => m.findings).find((f) => f.id === "SLOP-22")!.fix).toContain("`TODO(#123)`");
    // A bare reference outside a code span is still refused as public text; one inside a span is the audited code.
    const bare = clone(manifest);
    bare.selection.display[slop.kind] = { fix: "See #123 for the owner." };
    expect(problems(bare)).toEqual(expect.arrayContaining([expect.stringContaining("public text carries an internal issue reference")]));
    const inCode = clone(manifest);
    inCode.selection.display[slop.kind] = { fix: "Write `TODO(#123)`." };
    expect(problems(inCode).filter((p) => p.includes("internal issue reference"))).toEqual([]);
  });

  it("shortens a title only when it is too long to print, at a sentence or a word, and keeps the rest in the evidence", () => {
    expect(publicTitle("A short title.")).toBe("A short title.");
    const sentence = `First sentence of a rule message. ${"x ".repeat(400)}`;
    expect(publicTitle(sentence)).toBe("First sentence of a rule message.");
    const words = "word ".repeat(200);
    const cut = publicTitle(words);
    expect(cut.length).toBeLessThanOrEqual(TITLE_LIMIT);
    expect(cut.endsWith("word…")).toBe(true);
    // A tracker reference is removed before the length is read.
    expect(publicTitle("A title (GitLab #1234).")).toBe("A title.");
    // The committed report holds no title over the limit, and the full wording is still in a row's evidence.
    expect(Math.max(...document.findings.map((f) => f.title.length))).toBeLessThanOrEqual(TITLE_LIMIT);
    expect(capture.rows.filter((row) => row.finding.title.length > TITLE_LIMIT).length, "the producer's titles do run long").toBeGreaterThan(0);
  });

  it("loads every client's name into the generator's own evidence, so generate and check refuse one", () => {
    expect([...evidence.clientIdentities].sort()).toEqual([...clientIdentities].sort());
    const naming = clone(manifest);
    naming.presentation.subtitle = `Prepared for ${clientIdentities[0]}`;
    expect(sampleProblems(naming, capture, sampleEvidence(fileURLToPath(ROOT)))).toEqual(expect.arrayContaining([expect.stringContaining(`names the client engagement "${clientIdentities[0]}"`)]));

    const root = mkdtempSync(join(tmpdir(), "harvey-sample-evidence-"));
    try {
      mkdirSync(join(root, "targets/sample-app"), { recursive: true });
      mkdirSync(join(root, "report-template"));
      writeFileSync(join(root, SAMPLE_FILES.answerKey), "| M1 | semgrep:harvey-x | `a.ts:1` |\n");
      writeFileSync(join(root, "targets/sample-app/a.ts"), "export {};\n");
      writeFileSync(join(root, "report-template/findings.acme.json"), JSON.stringify({ meta: { client: "Acme Robotics" } }));
      // The sample's own document is not an engagement document, whatever client it names.
      writeFileSync(join(root, SAMPLE_FILES.findings), JSON.stringify({ meta: { client: "Tideboard sample app (sample)" } }));
      const loaded = sampleEvidence(root, sampleKeyEvidence(fileURLToPath(ROOT)));
      expect(loaded.clientIdentities).toEqual(["Acme Robotics"]);
      expect(loaded.answerKey).toContain("harvey-x");
      expect(Buffer.from(loaded.readTargetFile("a.ts")!).toString()).toBe("export {};\n");
      expect(loaded.readTargetFile("missing.ts")).toBeUndefined();
      // A document that names no client would leave one name unchecked, so loading stops.
      writeFileSync(join(root, "report-template/findings.blank.json"), JSON.stringify({ meta: {} }));
      expect(() => sampleEvidence(root, sampleKeyEvidence(fileURLToPath(ROOT)))).toThrow("findings.blank.json names no client");
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("shows the run's own Journey Coverage record, never a notice that none was assessed", () => {
    // The sample app has a unit suite and no end-to-end suite, so the real run's record is a complete "nothing to run".
    expect(capture.journeyCoverage).toMatchObject({ state: "graded", tier: { execution: "no-suites", reasons: [] }, tests: [], journeys: [] });
    expect(document.journeyCoverage).toEqual(capture.journeyCoverage);
    if (capture.journeyCoverage.state !== "graded") throw new Error("the sample app's run grades its journey tier");
    for (const row of capture.journeyCoverage.blockers) expect(row.reason, row.reasonCode).toMatch(/^[A-Z].* .* .*\.$/);
    const withoutRecord: Partial<SampleCapture> = { ...capture };
    delete withoutRecord.journeyCoverage;
    expect(problems(manifest, withoutRecord as SampleCapture)).toContain("capture: the source run's Journey Coverage record is missing; re-run the audit and capture again");
    // The record is public text like every other part of the sample.
    const local = journeyCoverageNotAssessed("journey-grader-failed", "The journey grader exited non-zero", "MEASURED", "pnpm grade-journeys --target /Users/someone/targets/sample-app");
    expect(problems(manifest, { ...capture, journeyCoverage: local }).join("\n")).toMatch(/sample\.findings\.journeyCoverage\.falsifier: public text carries a local filesystem path/);
  });

  // GitLab #3336: the capture carries the source run's effectiveness section, as it does the Journey Coverage record.
  const otherRun = (c: SampleCapture): SampleCapture => ({ ...c, engagement: { ...c.engagement, sha256: "0".repeat(64) } });
  const missing = "capture: the source run's delivered effectiveness section is missing; re-run the audit and capture again";

  function smallCapture(targetDir: string) {
    const run = {
      meta: document.meta, findings: capture.rows.map((row) => row.finding), coverage: capture.coverage, journeyCoverage: capture.journeyCoverage,
      auditContext: { target: { id: targetDir, revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
      conservation: { produced: capture.rows.length, unaccounted: 0 },
    } as unknown as FindingsDocument;
    const source = { engagementSha256: "0".repeat(64), targetDir, readTargetFile: targetFile, migrationsCreating: () => [], filesUnder: () => [], kinds: evidence.kinds };
    const held = { ...manifest, selection: { ...manifest.selection, withheld: [], setAside: [] } };
    return { held, run, source };
  }

  it("refuses a capture without the delivered effectiveness section, except the one source run made before it", () => {
    expect(capture.effectiveness).toBeUndefined();
    expect(problems()).not.toContain(missing);
    expect(problems(manifest, otherRun(capture))).toContain(missing);
    expect(problems(manifest, otherRun({ ...capture, effectiveness: effectiveness }))).not.toContain(missing);
    expect(problems(manifest, { ...capture, effectiveness: buildEffectivenessSection(undefined) })).toContain(missing);
  });

  it("carries the section into the document and the report, every module and row, and holds the PDF to it", () => {
    const attempt = generation(manifest, otherRun({ ...capture, effectiveness: effectiveness }), evidence);
    if ("problems" in attempt) throw new Error(attempt.problems.slice(0, 5).join("\n"));
    const made = JSON.parse(attempt.outputs.findings) as FindingsDocument;
    expect(made.effectiveness?.state).toBe("delivered");
    if (made.effectiveness?.state !== "delivered" || effectiveness.state !== "delivered") throw new Error("unreachable");
    expect(made.effectiveness.rows.map((row) => [row.id, row.state])).toEqual(effectiveness.rows.map((row) => [row.id, row.state]));
    expect(made.effectiveness.cells).toEqual(effectiveness.cells);
    // The reasons are the run's; only tracker references are dropped, which the client view never prints.
    for (const [i, row] of made.effectiveness.rows.entries()) expect(effectivenessHeadline(row)).toBe(effectivenessHeadline(effectiveness.rows[i]!));
    expect(attempt.outputs.findings).not.toMatch(/(?:GitLab|GitHub) ?#\d/);
    const html = buildHtml(made, {}, { publicSample: true });
    for (const module of AUDIT_MODULES) expect(html).toContain(`data-effectiveness-module="${module}"`);
    const rendered = [...html.matchAll(/<section class="effectiveness[^"]*"[^>]*>([\s\S]*?)<\/section>/g)].map((match) => match[1]).join(" ");
    expect(rendered).not.toMatch(/harvey-tsx|pnpm |GitLab ?#/);
    // A PDF of a document without the section lacks every row of this one.
    const without = pdfProblems("", made).filter((problem) => problem.includes("effectiveness"));
    const partly = made.effectiveness.cells.filter((cell) => cell.coverage?.unscored.length);
    expect(partly.length).toBeGreaterThan(0);
    expect(without).toHaveLength(AUDIT_MODULES.length + made.effectiveness.rows.length + partly.length);
    for (const cell of partly) expect(without).toContain(`the PDF does not carry the ${cell.module} ${cell.tier} effectiveness detectors not scored`);
    expect(pdfProblems("", document).filter((problem) => problem.includes("effectiveness"))).toEqual([]);
  });

  it("states the gap for all ten modules in the committed sample, whose capture predates the section", () => {
    expect(document.effectiveness).toBeUndefined();
    const html = buildHtml(document, {}, { publicSample: true });
    expect(html).toContain("This document carries no effectiveness record.");
    for (const module of AUDIT_MODULES) expect(html).toMatch(new RegExp(`<li data-effectiveness-module="${module}">[^<]*: not assessed at any tier in this section\\.`));
  });

  it("capture refuses a run whose document holds no delivered effectiveness section, and keeps the one it holds", () => {
    const { held, run, source } = smallCapture("/audited/tideboard");
    expect(() => captureSample(held, run, source)).toThrow("carries no delivered effectiveness section (the field is absent)");
    expect(() => captureSample(held, { ...run, effectiveness: buildEffectivenessSection(undefined) }, source)).toThrow("(effectiveness-field-absent)");
    expect(captureSample(held, { ...run, effectiveness: effectiveness }, source).effectiveness).toEqual(effectiveness);
  });
  // A run under the neutral root records it, which refuses every filesystem path outside it (GitLab#3118). The committed capture records none, so the
  // tests above never read this checkout's section under that rule.
  it("lets this checkout's real section through a capture taken under the neutral root, and still refuses a system path in the same field", () => {
    const root = manifest.neutralRoot!;
    const { held, run, source } = smallCapture(`${root}targets/sample-app`);
    const made = captureSample(held, { ...run, effectiveness: effectiveness }, source);
    expect(made.neutralRoot).toBe(root);
    const refused = (section: NonNullable<SampleCapture["effectiveness"]>) => {
      const taken = { ...made, effectiveness: section };
      const attempt = generation(manifest, otherRun({ ...capture, neutralRoot: root, effectiveness: section }), evidence);
      return {
        capture: capturePublicProblems(taken, clientIdentities, pathRulesOf(manifest, taken)).filter((problem) => problem.includes(".effectiveness.")),
        generation: ("problems" in attempt ? attempt.problems : []).filter((problem) => problem.includes(".effectiveness.")),
      };
    };
    const section = made.effectiveness!;
    if (section.state !== "delivered") throw new Error("unreachable");
    const redirecting = section.rows.findIndex((row) => row.reason?.falsifier?.includes("2>/dev/null"));
    expect(redirecting).toBeGreaterThanOrEqual(0);
    expect(refused(section)).toEqual({ capture: [], generation: [] });

    const reaching = clone(section);
    const reason = reaching.rows[redirecting]!.reason!;
    reason.falsifier = reason.falsifier!.replace("2>/dev/null", `2>${["", "etc", "harvey.log"].join("/")}`);
    const at = `.effectiveness.rows[${redirecting}].reason.falsifier`;
    for (const lines of Object.values(refused(reaching))) expect(lines.join("\n")).toContain(at);
  });

  it("reads the null device as no machine only as that exact path, in free text", () => {
    const strict = pathRulesOf(manifest, { neutralRoot: manifest.neutralRoot });
    const device = ["", "dev", "null"].join("/");
    for (const line of [`cmd 2>${device} </dev/null`, `(cmd >${device}); exit 0`]) expect(machinePaths(line, strict), line).toEqual([]);
    for (const line of [`${device}x`, `${device}/x`, `${device}/../../etc`, ["", "dev", "sda"].join("/"), ["", "DEV", "null"].join("/")]) {
      expect(machinePaths(line, strict), line).toContain(OUTSIDE_NEUTRAL_ROOT);
    }
  });
});

function sortedKeys(value: unknown): unknown {
  return Array.isArray(value) ? value.map(sortedKeys)
    : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortedKeys((value as Record<string, unknown>)[key])]))
    : value;
}

describe("capture picks one finding per kind by a rule that does not depend on the run's order", () => {
  const kinds = lazily(() => evidence.kinds);
  // One kind with several instances in one run: the same Semgrep rule at four places, two severities, one of them off the app.
  const baseRow = capture.rows.find((row) => row.kind.startsWith("M1|semgrep:") && row.files.length === 1 && row.finding.location.includes(":"))!;
  const base = baseRow.finding;
  const at = (id: string, location: string, severity: Finding["severity"]): Finding => ({ ...clone(base), id, location, severity });
  const [fileA, fileB] = capture.rows.filter((row) => row.files.length === 1 && row.module === "M5").slice(0, 2).map((row) => row.files[0]!.path);
  const instances = [
    { ...at("Z-1", "(repository-wide)", "Critical"), assessment: { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "unknown", reason: "A scope disclosure." } as Finding["assessment"] },
    at("Z-2", `${fileB}:3`, "Medium"),
    at("Z-3", `${fileA}:9`, "Medium"),
    at("Z-4", `${fileA}:2`, "Medium"),
    at("Z-5", `${fileB}:1`, "High"),
  ];
  const notice: Finding = { ...clone(base), id: "Z-N", taxonomy: "Coverage — a tier Z did not run", location: "(engagement-wide)", severity: "Info" };

  it("picks a place of the app, then the most severe, then the location, then the id, whatever order the run lists them in", () => {
    // The off-app Critical row is not the representative; of the app's rows the High wins over the Mediums.
    const orders = [instances, [...instances].reverse(), [instances[2]!, instances[4]!, instances[0]!, instances[3]!, instances[1]!]];
    for (const order of orders) expect(representative(kinds, order).id).toBe("Z-5");
    // Without the High row: equal severities fall to the location, in code-unit order, then to the id.
    const mediums = instances.filter((f) => f.severity === "Medium");
    for (const order of [mediums, [...mediums].reverse()]) expect(representative(kinds, order).location).toBe([`${fileA}:2`, `${fileA}:9`, `${fileB}:3`].sort()[0]);
    const twins = [at("Z-B", `${fileA}:2`, "Low"), at("Z-A", `${fileA}:2`, "Low")];
    for (const order of [twins, [...twins].reverse()]) expect(representative(kinds, order).id).toBe("Z-A");
  });

  it("classifies a run's findings into kinds and notices the same way in any order, several kinds sharing one run", () => {
    const other = capture.rows.find((row) => row.kind.startsWith("M5|"))!.finding;
    const run = [...instances, notice, other];
    const shape = (findings: Finding[]) => {
      const { notices, kinds: found } = classifyRun(findings, kinds);
      return { notices: notices.map((f) => f.id).sort(), kinds: [...found].map(([kind, v]) => [kind, v.findings.map((f) => f.id).sort()]).sort() };
    };
    const expected = shape(run);
    expect(expected.notices).toEqual(["Z-1", "Z-N"]);
    expect(shape([...run].reverse())).toEqual(expected);
    expect(shape([run[3]!, run[6]!, run[0]!, run[5]!, run[1]!, run[2]!, run[4]!])).toEqual(expected);
    expect(expected.kinds).toHaveLength(2);
  });

  it("tells a notice from a finding by what the producer registers, not by a word in the title", () => {
    const noMutationCoverage: Finding = { ...clone(base), id: "M8-05-77", taxonomy: "M8 — Module has no mutation test coverage", category: "Test quality", location: "app/account", severity: "High", assessment: undefined };
    const scopeOfAssessment: Finding = { ...clone(base), id: "SEC-SCOPE-00", taxonomy: "Committed credential — scope of assessment", location: "(repo-wide)", severity: "Info", assessment: { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "unknown", reason: "Scope." } as Finding["assessment"] };
    const unregistered: Finding = { ...clone(base), id: "Z-U", taxonomy: "Coverage — a tier Z that no producer registers did not run", location: "(repo-wide)", severity: "Info", assessment: undefined };
    // The shared word rule reads "coverage" in the M8 title as a disclosure: the defect this classification replaces.
    expect(findingFamilyKind(noMutationCoverage)).not.toBe("finding");
    expect(isNotice(noMutationCoverage, kinds)).toBe(false);
    expect(isNotice(scopeOfAssessment, kinds)).toBe(true);
    expect(isNotice(unregistered, kinds), "a row no producer registers falls back to the word rule").toBe(true);
    // Several of them share one run, in more than one order.
    const run = [noMutationCoverage, scopeOfAssessment, unregistered, ...instances];
    for (const order of [run, [...run].reverse(), [run[3]!, run[1]!, run[0]!, run[4]!, run[2]!, run[5]!, run[6]!, run[7]!]]) {
      const { notices, kinds: found } = classifyRun(order, kinds);
      expect(notices.map((f) => f.id).sort()).toEqual(["SEC-SCOPE-00", "Z-1", "Z-U"]);
      expect(found.get("M8|label:M8 — Module has no mutation test coverage")?.findings.map((f) => f.id)).toEqual(["M8-05-77"]);
    }
  });

  it("says the advisor rows are recorded input: in the run's ledger, on each finding and in the reason a reader gets", () => {
    const m7 = capture.coverage.find((row) => row.module === "M7")!;
    expect(m7.status).toBe("ran");
    expect(`${m7.detail} ${(m7.notes ?? []).join(" ")}`, "the M7 path names the recorded pass itself").toContain("[recorded advisor input, not a response from a hosted project]");
    const advisor = document.findings.filter((f) => f.module === "M7" && f.taxonomy !== undefined && ["Missing index", "auth_rls_initplan"].includes(f.taxonomy));
    expect(advisor.map((f) => f.taxonomy).sort()).toEqual(["Missing index", "auth_rls_initplan"]);
    for (const finding of advisor) {
      expect(finding.evidence).toMatch(/^Recorded Supabase performance advisor input/);
      expect(finding.confidence).toBe("Likely");
    }
    expect(sampleModules.find((m) => m.module === "M7")!.notes?.some((note) => /recorded, not read from a hosted Supabase project/.test(note))).toBe(true);
    // A manifest that tells the reader nowhere is refused, because the ledger says it.
    const silent = clone(manifest);
    silent.presentation.tierNotes = silent.presentation.tierNotes.filter((note) => !/recorded/i.test(note));
    expect(problems(silent)).toEqual(expect.arrayContaining([expect.stringContaining("names a recorded advisor input")]));
  });

  it("lists a scope disclosure as a notice whatever taxonomy its producer registered it under, and shows every notice", () => {
    // The real row the M4 near-miss pass writes, run through the classifier: the registry names an older taxonomy for its id.
    expect(isNotice(divergedScopeFinding(27, 231), kinds)).toBe(true);
    // Over the whole capture: a row that marks itself scope is a notice and no kind's shown row is one.
    for (const row of capture.rows) expect(marksItselfScope(row.finding), `${row.finding.id} is shown as a kind`).toBe(false);
    for (const row of capture.rows) expect(isNotice(row.finding, kinds), `${row.finding.id} is a disclosure shown as a kind`).toBe(false);
    for (const notice of capture.notices) expect(document.coverage!.find((r) => r.module === notice.module)!.notes!.some((note) => note.startsWith(`Coverage notice ${notice.id}:`)), notice.id).toBe(true);
    expect(capture.notices.some((n) => n.id === "M4-97")).toBe(true);
    expect(capture.kinds.some((k) => k.shown === "M4-97")).toBe(false);
    // M4-00 is a jscpd result with its two clone locations and a measured line count: a small real finding, not a disclosure.
    const m400 = capture.kinds.find((k) => k.shown === "M4-00");
    expect(capture.notices.some((n) => n.id === "M4-00")).toBe(false);
    expect(m400 === undefined || capture.rows.find((r) => r.finding.id === "M4-00")!.finding.evidence.startsWith("jscpd found")).toBe(true);
  });

  it("shows only the XXE findings the app backs: both routes read the file a SYSTEM entity names, and each has a test", () => {
    const parser = text("targets/sample-app/lib/xml/dom-parser.js");
    expect(parser).toMatch(/readFileSync\(systemId/);
    for (const route of ["pages/api/xml.js", "pages/api/xxe-parse.js"]) expect(text(`targets/sample-app/${route}`), route).toMatch(/lib\/xml\/dom-parser/);
    expect(text("targets/sample-app/tests/xml-entities.test.ts")).toMatch(/pages\/api\/xml/);
    expect(text("targets/sample-app/tests/xml-entities.test.ts")).toMatch(/SYSTEM/);
    expect(capture.kinds.filter((k) => /harvey-xxe/.test(k.kind) && k.shown !== undefined).map((k) => k.kind).sort()).toEqual(["M1|semgrep:harvey-xxe", "M1|semgrep:harvey-xxe-parse"]);
  });

  it("shows each injection-type kind that was withheld until the app backed it, and the app backs each one", () => {
    expect(manifest.selection.withheld, "nothing is withheld once the app backs every shown kind").toEqual([]);
    const shownAt = (kind: string) => capture.rows.find((row) => row.kind === kind)?.finding.location;
    expect(shownAt("M1|semgrep:harvey-sql-injection-rpc")).toBe("pages/api/report.js:10");
    expect(shownAt("M1|semgrep:harvey-prototype-pollution")).toBe("pages/api/settings.ts:7");
    expect(shownAt("M1|semgrep:harvey-dynamic-require")).toBe("pages/api/plugin.js:4");
    expect(shownAt("M1|semgrep:harvey-dom-innerhtml")).toBe("components/Widget.jsx:11");
    expect(shownAt("M1|semgrep:harvey-document-write")).toBe("components/Embed.jsx:9");
    // What backs each: a migration that creates the function the route calls, the pinned lodash version and the call, a page that mounts both components.
    expect(text("targets/sample-app/supabase/migrations/20260804000002_exec_sql.sql")).toMatch(/function public\.exec_sql\(query text\)/);
    expect(text("targets/sample-app/pages/api/report.js")).toContain('admin.rpc("exec_sql"');
    expect(text("targets/sample-app/package.json")).toContain('"lodash": "4.17.11"');
    expect(text("targets/sample-app/pages/api/settings.ts")).toContain("defaultsDeep({}, req.body, defaults)");
    expect(text("targets/sample-app/pages/api/plugin.js")).toContain("require(req.query.module)");
    const widgets = text("targets/sample-app/pages/widgets.tsx");
    expect(widgets).toMatch(/<Widget \/>/);
    expect(widgets).toMatch(/<Embed \/>/);
    // The set-aside instance is the one that spreads a database row, and the shown one is the one that spreads the query string.
    expect(manifest.selection.setAside).toEqual([expect.objectContaining({ kind: "M1|semgrep:harvey-jsx-prop-spread-injection", location: "app/documents/[id]/page.tsx:10" })]);
    expect(shownAt("M1|semgrep:harvey-jsx-prop-spread-injection")).toBe("components/profile/ProfileForm.tsx:11");
  });

  it("lists a withheld kind with its place and reason in its module's coverage, in the document and on the page", () => {
    // The committed sample withholds nothing, so a kind is held back here and the sample is built again.
    const rows = capture.rows;
    const run = {
      meta: document.meta, findings: rows.map((row) => row.finding), coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, effectiveness,
      auditContext: { target: { id: "/audited/tideboard", revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
      conservation: { produced: rows.length, unaccounted: 0 },
    } as unknown as FindingsDocument;
    const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
    const source = { engagementSha256: "0".repeat(64), targetDir: "/audited/tideboard", readTargetFile: targetFile, migrationsCreating: migrationsCreating(appDir), filesUnder: filesUnder(appDir), kinds };
    const reason = "Held back for a test. [MEASURED: a test]";
    const heldManifest = { ...manifest, selection: { ...manifest.selection, withheld: [{ kind: rows[5]!.kind, reason }], setAside: [] } };
    const held = captureSample(heldManifest, run, source);
    const kind = held.kinds.find((k) => k.withheld !== undefined)!;
    const line = withheldLine(kind);
    expect(line).toContain(reason.replace(/\[[^\]]*\]/g, "").slice(0, 40));
    const out = JSON.parse(sampleOutputs(heldManifest, held, evidence.key).findings) as FindingsDocument;
    expect(out.coverage!.find((r) => r.module === kind.module)!.notes).toContain(line);
    expect(sampleOutputs(heldManifest, held, evidence.key).webModule).toContain(JSON.stringify(line).slice(1, -1));
  });

  it("fails the check when a shown finding sits where a withheld kind does, unless the manifest says why both are right", () => {
    expect(problems()).toEqual([]);
    const shared = clone(capture);
    // The committed sample withholds nothing, so another kind is marked withheld for the check.
    const victim = shared.kinds.find((k) => k.kind !== shared.rows[0]!.kind)!;
    victim.withheld = "Held back for a test. [MEASURED: a test]";
    victim.places = [...(victim.places ?? []), cleanLocation(shared.rows[0]!.finding.location)];
    const mine = (list: string[]) => list.filter((p) => p.startsWith(`${shared.rows[0]!.finding.id} (`) && p.includes("where the withheld kind"));
    const found = mine(problems(manifest, shared));
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(victim.kind);
    const stated = clone(manifest);
    stated.selection.sharedPlaces = [{ shown: shared.rows[0]!.kind, withheld: victim.kind, reason: "Both are right: they are different defects on one line." }];
    expect(mine(problems(stated, shared))).toEqual([]);
    const empty = clone(stated);
    empty.selection.sharedPlaces[0]!.reason = " ";
    expect(mine(problems(empty, shared))).toHaveLength(1);
  });

  it("states for the NoSQL and XXE rows only the vectors the app has: no $where, no bracket-syntax operator on the flat query, no SSRF", () => {
    const shown = (kind: string) => document.findings.find((f) => f.id === capture.kinds.find((k) => k.kind === kind)!.shown)!;
    const prose = (kind: string) => ["title", "evidence", "impact", "fix"].map((field) => (shown(kind) as unknown as Record<string, string>)[field]).join("\n");
    for (const kind of ["M1|semgrep:harvey-nosql-injection", "M1|label:nosql-injection"]) {
      expect(manifest.selection.display[kind], kind).toBeDefined();
      expect(prose(kind), kind).not.toMatch(/\$where|qs-parsed|ReDoS|hang|POST|operator object|req\.body/);
    }
    expect(prose("M1|semgrep:harvey-nosql-injection")).toContain("$regex pattern");
    expect(prose("M1|label:nosql-injection")).toContain("flat key");
    for (const kind of ["M1|semgrep:harvey-xxe", "M1|semgrep:harvey-xxe-parse"]) expect(prose(kind), kind).not.toMatch(/file read \/ SSRF|via DOCTYPE entities\)|libxmljs/);
    expect(prose("M1|semgrep:harvey-xxe")).toContain("not SSRF");
  });

  it("marks every row whose wording the manifest adjusts, counts them in the methodology, and refuses a line number that is not the row's own", () => {
    const adjusted = adjustedRows(manifest, capture);
    expect(adjusted.findings.length, "the sample adjusts some findings").toBeGreaterThan(0);
    expect(adjusted.notices, "the M2 upload notice is adjusted").toContain("M2-UPLOAD-COVERAGE");
    for (const id of adjusted.findings) expect(document.findings.find((f) => f.id === id)!.evidence.endsWith(ADJUSTED_MARK), id).toBe(true);
    for (const f of document.findings.filter((f) => !adjusted.findings.includes(f.id))) expect(f.evidence.includes(ADJUSTED_MARK), f.id).toBe(false);
    expect(document.meta.methodology).toContain(`${adjusted.findings.length + adjusted.notices.length} row(s) of this sample (${adjusted.findings.length} finding(s) and ${adjusted.notices.length} coverage notice(s)) carry adjusted wording`);
    expect(text(SAMPLE_FILES.webModule).split(ADJUSTED_MARK).length - 1 >= adjusted.findings.length + adjusted.notices.length).toBe(true);
    // A display text that cites a line other than its row's own is refused, at the row's own line it is allowed.
    const kind = capture.rows.find((r) => manifest.selection.display[r.kind] && /:(\d+)/.test(r.finding.location))!;
    const own = /:(\d+)/.exec(cleanLocation(kind.finding.location))![1]!;
    const wrong = clone(manifest);
    wrong.selection.display[kind.kind] = { ...wrong.selection.display[kind.kind], impact: `Seen at line ${Number(own) + 1}.` };
    expect(problems(wrong).filter((p) => p.includes("cites line"))).toEqual([`${kind.finding.id}: its adjusted wording cites line ${Number(own) + 1}, not its own location (line ${own})`]);
    const right = clone(manifest);
    right.selection.display[kind.kind] = { ...right.selection.display[kind.kind], impact: `Seen at line ${own}.` };
    expect(problems(right).filter((p) => p.includes("cites line"))).toEqual([]);
    const notice = clone(manifest);
    notice.selection.noticeDisplay["M2-UPLOAD-COVERAGE"] = "See app.ts:12.";
    expect(problems(notice).filter((p) => p.includes("cites line"))).toEqual(["notice M2-UPLOAD-COVERAGE: its adjusted wording cites line 12"]);
  });

  it("words the upload notice from the run's own counts, and refuses a rewording of a notice the capture lacks", () => {
    const upload = document.coverage!.find((r) => r.module === "M2")!.notes!.find((n) => n.startsWith("Coverage notice M2-UPLOAD-COVERAGE:"))!;
    // The rewording states what the run's own notice counts: 20 results, 1 proven, 10 probed-clean, 9 that need a live step.
    const run = capture.notices.find((n) => n.id === "M2-UPLOAD-COVERAGE")!;
    expect(run.summary).toContain("20 probe result(s) \u2014 1 proven, 10 probed-clean, 9 requires-live-run");
    expect(upload).toContain("20 probe results: 1 proven");
    expect(upload).toContain("10 that the suite scored not-vulnerable and 9 not assessed");
    const unknown = clone(manifest);
    unknown.selection.noticeDisplay["M2-NOT-THERE"] = "x";
    expect(problems(unknown)).toEqual(expect.arrayContaining([expect.stringContaining("a notice the capture does not hold")]));
    // Without the rewording the run's own count is listed as written.
    const plain = clone(manifest);
    plain.selection.noticeDisplay = {};
    expect(sampleOutputs(plain, capture, evidence.key).findings).toMatch(/10 probed-clean/);
  });

  it("shows the run's notices under their module's coverage, in the report and on the page", () => {
    expect(capture.notices.length, "the run has coverage and scope notices").toBeGreaterThan(0);
    for (const notice of capture.notices) {
      const row = document.coverage!.find((r) => r.module === notice.module)!;
      expect(row.notes?.some((note) => note.startsWith(`Coverage notice ${notice.id}:`)), notice.id).toBe(true);
      expect(sampleModules.find((m) => m.module === notice.module)!.notes?.some((note) => note.startsWith(`Coverage notice ${notice.id}:`)), `${notice.id} on the page`).toBe(true);
    }
    // The M10 note points at a notice, and that notice is there.
    expect(document.coverage!.find((r) => r.module === "M10")!.notes!.join(" ")).toContain("See M10-PROT-00");
    expect(capture.notices.some((n) => n.id === "M10-PROT-00")).toBe(true);
    // The real M8 kind a "coverage" taxonomy once dropped is a finding of the sample.
    expect(document.findings.some((f) => f.taxonomy === "M8 — Module has no mutation test coverage")).toBe(true);
  });

  it("refuses a sample that refers to an id it does not hold, or lacks a kind the answer key records as produced", () => {
    const withoutNotice = clone(capture);
    withoutNotice.notices = withoutNotice.notices.filter((n) => n.id !== "M10-PROT-00");
    expect(problems(manifest, withoutNotice)).toEqual(expect.arrayContaining([expect.stringContaining("the text refers to M10-PROT-00, which the sample does not show")]));
    const withoutKind = clone(capture);
    const noCover = "M8|label:M8 — Module has no mutation test coverage";
    withoutKind.kinds = withoutKind.kinds.filter((k) => k.kind !== noCover);
    withoutKind.rows = withoutKind.rows.filter((r) => r.kind !== noCover);
    expect(problems(manifest, withoutKind)).toEqual(expect.arrayContaining([expect.stringContaining('the answer key records the finding label "M8 — Module has no mutation test coverage" as produced')]));
  });

  it("gives a kind the severity of the row the rule shows, whichever instance of the kind is the most severe", () => {
    const offApp = at("Z-8", "(bundle)", "Critical");
    const inApp = at("Z-9", `${fileA}:1`, "Medium");
    for (const order of [[offApp, inApp], [inApp, offApp]]) {
      expect(representative(kinds, order).id).toBe("Z-9");
      expect(ruledSeverity(kinds, order)).toBe("Medium");
    }
    expect(ruledSeverity(kinds, [offApp]), "with no instance in the app, the most severe one").toBe("Critical");
    // Through the capture: a kind whose most severe instance is off the app is shown by its in-app Medium and the check accepts the ledger.
    const rows = capture.rows;
    const shown = rows.find((row) => row.kind === baseRow.kind)!.finding;
    const run = {
      meta: document.meta, findings: [...rows.map((row) => row.finding), { ...clone(shown), id: "Z-OFF", location: "(bundle)", severity: "Critical" as const }, ...(shown.severity === "Critical" ? [] : [])],
      coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, effectiveness,
      auditContext: { target: { id: "/audited/tideboard", revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
      conservation: { produced: rows.length + 1, unaccounted: 0 },
    } as unknown as FindingsDocument;
    const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
    const recaptured = captureSample({ ...manifest, selection: { ...manifest.selection, withheld: [], setAside: [] } }, run, { engagementSha256: "0".repeat(64), targetDir: "/audited/tideboard", readTargetFile: targetFile, migrationsCreating: migrationsCreating(appDir), filesUnder: filesUnder(appDir), kinds });
    const kindRow = recaptured.kinds.find((k) => k.kind === baseRow.kind)!;
    expect(kindRow).toMatchObject({ instances: 2, shown: shown.id, worstSeverity: shown.severity, anyInApp: true });
    expect(problems(manifest, recaptured).filter((p) => p.includes("selection rule") || p.includes("most severe"))).toEqual([]);
  });

  it("turns a run into the committed rows, and refuses a withheld kind the run did not produce", () => {
    const rows = capture.rows;
    const run = {
      meta: document.meta, findings: rows.map((row) => row.finding), coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, effectiveness,
      auditContext: { target: { id: "/audited/tideboard", revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
      conservation: { produced: rows.length, unaccounted: 0 },
    } as unknown as FindingsDocument;
    const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
    const source = { engagementSha256: "0".repeat(64), targetDir: "/audited/tideboard", readTargetFile: targetFile, migrationsCreating: migrationsCreating(appDir), filesUnder: filesUnder(appDir), kinds };
    const withoutWithheld = { ...manifest, selection: { ...manifest.selection, withheld: [], setAside: [] } };
    const recaptured = captureSample(withoutWithheld, run, source);
    expect(recaptured.rows.map((row) => [row.kind, row.finding.id, row.sha256, row.files])).toEqual(capture.rows.map((row) => [row.kind, row.finding.id, row.sha256, row.files]));
    // A kind the run produced and the manifest withholds keeps its ledger row with the reason, and no row is shown for it.
    const held = captureSample({ ...manifest, selection: { ...manifest.selection, withheld: [{ kind: rows[5]!.kind, reason: "Held back for a test." }], setAside: [] } }, run, source);
    expect(held.rows).toHaveLength(rows.length - 1);
    expect(held.kinds.find((k) => k.kind === rows[5]!.kind)).toMatchObject({ withheld: "Held back for a test.", instances: 1 });
    expect(held.kinds.find((k) => k.kind === rows[5]!.kind)!.shown).toBeUndefined();
    expect(() => captureSample({ ...manifest, selection: { ...manifest.selection, withheld: [{ kind: "M1|semgrep:harvey-never-produced", reason: "x" }], setAside: [] } }, run, source)).toThrow("which the run did not produce");
    expect(() => captureSample(manifest, run, { ...source, targetDir: "/somewhere/else" })).toThrow("not /somewhere/else");
    expect(() => captureSample(manifest, { meta: document.meta, findings: [] }, source)).toThrow("not a run-audit --findings-out document");
    expect(() => captureSample(manifest, { ...run, journeyCoverage: undefined }, source)).toThrow("Journey Coverage record");
    // A stand-up's loopback port is chosen per run and is not captured.
    const withPort = clone(run);
    withPort.findings[0] = { ...withPort.findings[0]!, evidence: "reached http://127.0.0.1:57981/rest/v1" };
    expect(JSON.stringify(captureSample(withoutWithheld, withPort, source).rows[0]!.finding)).toContain("127.0.0.1:<port>");
    // The same holds for the address a Lighthouse run names: it serves the built app on a port of its own.
    const withLocalhost = clone(run);
    withLocalhost.findings[0] = { ...withLocalhost.findings[0]!, evidence: "offending resource http://localhost:3917/_next/static/chunks/a.js (23 KiB)" };
    const named = JSON.stringify(captureSample(withoutWithheld, withLocalhost, source).rows[0]!.finding);
    expect(named).toContain("localhost:<port>/_next/static/chunks/a.js");
    expect(named).not.toContain("3917");
  });

  it("accepts a key kind that the capture holds under the finding's own module, and refuses one it holds under none", () => {
    const held = capture.kinds.find((k) => k.module === "M5" && k.kind.includes("|tax:"))!;
    const rest = held.kind.slice(held.kind.indexOf("|") + 1);
    const withKind = (kind: string) => ({ ...evidence, key: { ...evidence.key, produced: { ...evidence.key.produced, kinds: [...evidence.key.produced.kinds, kind] } } });
    expect(problems(manifest, capture, withKind(`M1|${rest}`)).filter((p) => p.includes("as produced, and the capture holds no kind"))).toEqual([]);
    expect(problems(manifest, capture, withKind("M1|tax:A kind no module of the capture holds")).filter((p) => p.includes("as produced, and the capture holds no kind"))).toHaveLength(1);
  });

  it("does not take a route such as / for a file of the app", () => {
    const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
    const isPlace = appPlaces(appDir);
    expect(isPlace("/")).toBe(false);
    expect(isPlace("package.json")).toBe(true);
  });
});

describe("a kind's example is chosen among the instances the app backs (GitLab #3020)", () => {
  const kinds = lazily(() => evidence.kinds);
  const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
  // Two kinds that each hold several instances in one run, in more than one order: the set-aside rule of one must not touch the other.
  const [rowA, rowB] = capture.rows.filter((row) => row.module === "M5" && row.files.length === 1 && /:\d+$/.test(row.finding.location)).slice(0, 2);
  const siblings = (row: SampleCapture["rows"][number], tag: string): Finding[] => [
    { ...clone(row.finding), id: `${tag}-2`, location: `${row.files[0]!.path}:901`, severity: "Watch" },
    { ...clone(row.finding), id: `${tag}-3`, location: `${row.files[0]!.path}:902`, severity: "Watch" },
  ];
  const run = (findings: Finding[]) => ({
    meta: document.meta, findings, coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, effectiveness,
    auditContext: { target: { id: "/audited/tideboard", revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
    conservation: { produced: findings.length, unaccounted: 0 },
  }) as unknown as FindingsDocument;
  const source = lazily(() => ({ engagementSha256: "0".repeat(64), targetDir: "/audited/tideboard", readTargetFile: targetFile, migrationsCreating: migrationsCreating(appDir), filesUnder: filesUnder(appDir), kinds }));
  const base = capture.rows.map((row) => row.finding).filter((f) => f.id !== rowA!.finding.id && f.id !== rowB!.finding.id);
  const aside = { kind: rowA!.kind, location: cleanLocation(rowA!.finding.location), reason: "The app does not back this instance." };
  const manifestWith = (setAside: NonNullable<SampleManifest["selection"]["setAside"]>): SampleManifest => ({ ...manifest, selection: { ...manifest.selection, withheld: [], setAside } });
  const findings = [rowA!.finding, ...siblings(rowA!, "A"), rowB!.finding, ...siblings(rowB!, "B"), ...base];

  // GitLab #3037: the capture records the class each producer declared for a notice, so the full-tier re-capture needs no second change.
  it("records the class a notice's producer declared, and nothing for a notice that declared none", () => {
    const declared = bundleNotRun();
    const undeclared: Finding = { ...bundleNotRun(), id: "SEC-UNDECLARED-00" };
    delete undeclared.coverageClass;
    const captured = captureSample(manifestWith([]), run([...base, declared, undeclared]), source);
    expect(captured.notices.find((n) => n.id === "SEC-BUNDLE-00")!.coverageClass).toBe("core-not-run");
    expect("coverageClass" in captured.notices.find((n) => n.id === "SEC-UNDECLARED-00")!).toBe(false);
  });

  it("applies a recorded class to the sample through the shared derivation, and leaves a capture without one as committed", () => {
    const withClasses = clone(capture);
    for (const [id, coverageClass] of [["SEC-BUNDLE-00", "core-not-run"], ["M7-SCOPE-00", "optional-scope"], ["M3-SCOPE-00", "method-limit"]] as const) withClasses.notices.find((n) => n.id === id)!.coverageClass = coverageClass;
    const doc = JSON.parse(sampleOutputs(manifest, withClasses, evidence.key).findings) as FindingsDocument;
    const row = (module: string) => doc.coverage!.find((r) => r.module === module)!;
    expect(row("M1").status).toBe("partial");
    expect(row("M1").notices!.map((n) => n.id)).toEqual(["SEC-BUNDLE-00"]);
    expect(row("M1").notes!.some((n) => n.startsWith("Coverage notice SEC-BUNDLE-00:"))).toBe(false);
    expect(row("M7").status).toBe("ran");
    expect(row("M7").notices!.map((n) => n.class)).toEqual(["optional-scope"]);
    // A method limit changes no status and stays a note beside its module, worded as a method note (GitLab #3157).
    expect(row("M3").notices).toBeUndefined();
    expect(row("M3").notes!.some((n) => n.startsWith("Method note: M3-SCOPE-00:"))).toBe(true);
    expect(row("M3").notes!.some((n) => n.startsWith("Coverage notice M3-SCOPE-00:"))).toBe(false);
    expect(validateFindings(doc).ok).toBe(true);
    const page = sampleOutputs(manifest, withClasses, evidence.key).webModule;
    expect(page).toContain("Not assessed in this run: M7-SCOPE-00:");
    // The committed capture carries no class, so it generates the committed bytes.
    expect(sampleOutputs(manifest, capture, evidence.key).findings).toBe(text(SAMPLE_FILES.findings));
    expect(capture.notices.some((n) => n.coverageClass !== undefined)).toBe(false);
  });

  it("lists a layer the app does not hold as not applicable to this app, leaving the module Assessed (GitLab #3061)", () => {
    const withClass = clone(capture);
    withClass.notices.find((n) => n.id === "M3-SCOPE-00")!.coverageClass = "not-applicable";
    const outputs = sampleOutputs(manifest, withClass, evidence.key);
    const doc = JSON.parse(outputs.findings) as FindingsDocument;
    const m3 = doc.coverage!.find((r) => r.module === "M3")!;
    expect(m3.status).toBe("ran");
    expect(m3.notices!.map((n) => n.class)).toEqual(["not-applicable"]);
    expect(m3.notes!.some((n) => n.startsWith("Coverage notice M3-SCOPE-00:"))).toBe(false);
    expect(outputs.webModule).toContain("Not applicable to this app: M3-SCOPE-00:");
    expect(validateFindings(doc).ok).toBe(true);
  });

  // The page words a note by its label (src/sample-note-labels.mjs). The notes the capture itself carries are genuine
  // limits of the method; every other note in the page's data was added by the generator, with a label of its own, and the page
  // must show it as written. The split is taken from the capture, not from a list of labels, so a label the generator adds
  // later is held to the same rule.
  it("shows every note the generator adds as written on the page, and only the capture's own limits as method notes (GitLab #3061)", () => {
    const withClasses = clone(capture);
    withClasses.notices.find((n) => n.id === "M7-SCOPE-00")!.coverageClass = "optional-scope";
    withClasses.notices.find((n) => n.id === "M3-SCOPE-00")!.coverageClass = "not-applicable";
    withClasses.notices.find((n) => n.id === "SEC-BUNDLE-00")!.coverageClass = "core-not-run";
    withClasses.notices.find((n) => n.id === "M4-97")!.coverageClass = "method-limit";
    // A withheld kind and a set-aside instance make the generator write its lines for them.
    const [withheldKind, asideKind] = withClasses.kinds.filter((k) => k.withheld === undefined && k.setAside === undefined);
    withheldKind!.withheld = "Held back for a test.";
    asideKind!.setAside = [{ location: aside.location, reason: aside.reason, instances: 1 }];
    const outputs = sampleOutputs(manifest, withClasses, evidence.key);
    // The notes the page is given: the generator's data literal, read back.
    const head = "export const sampleModules: SampleModule[] = ";
    const literal = outputs.webModule.slice(outputs.webModule.indexOf(head) + head.length, outputs.webModule.lastIndexOf("];") + 1);
    const pageNotes = (JSON.parse(literal) as { module: string; notes?: string[] }[]).flatMap((module) => (module.notes ?? []).map((note) => ({ module: module.module, note })));
    const limits = new Set(withClasses.coverage.flatMap((row) => (row.notes ?? []).map((note) => `${row.module}\u0000${withoutTrackerReferences(note)}`)));
    const isLimit = ({ module, note }: { module: string; note: string }) => limits.has(`${module}\u0000${note}`);
    const added = pageNotes.filter((entry) => !isLimit(entry));
    // The generator wrote each kind of line this test set up, so the check below is not an empty one.
    for (const label of ["Not assessed in this run: ", "Not applicable to this app: ", "Core step not run: ", "Method note: ", "Withheld from this sample: ", "Not offered as this sample's example: ", "Coverage notice "]) {
      expect(added.some(({ note }) => note.startsWith(label)), label).toBe(true);
    }
    for (const { note } of added) expect(sampleNoteText(note), note).toBe(note);
    const genuine = pageNotes.filter(isLimit);
    expect(genuine.length).toBeGreaterThan(0);
    for (const { note } of genuine) expect(sampleNoteText(note), note).toBe(`Method note: ${note}`);
    // The page's own list is the labels the generator writes: none is on it that the generator does not use.
    expect(LABELLED_NOTE_PREFIXES.filter((prefix) => !added.some(({ note }) => note.startsWith(prefix)))).toEqual([]);
    // The published sample's own set-aside line is shown as written.
    const published = sampleModules.flatMap((module) => module.notes ?? []).filter((note) => note.startsWith("Not offered as this sample's example: "));
    expect(published.length).toBeGreaterThan(0);
    for (const note of published) expect(sampleNoteText(note)).toBe(note);
  });

  it("shows the next instance by the same rule when the manifest sets one aside, and still counts the one set aside, in any order of the run", () => {
    const rowsOf = (list: Finding[], m: SampleManifest) => captureSample(m, run(list), source);
    for (const list of [findings, [...findings].reverse(), [...base, ...siblings(rowB!, "B"), ...siblings(rowA!, "A"), rowB!.finding, rowA!.finding]]) {
      const plain = rowsOf(list, manifestWith([]));
      expect(plain.rows.find((r) => r.kind === rowA!.kind)!.finding.id).toBe(rowA!.finding.id);
      const set = rowsOf(list, manifestWith([aside]));
      const kind = set.kinds.find((k) => k.kind === rowA!.kind)!;
      expect(kind.shown).toBe("A-2");
      expect(kind.instances).toBe(3);
      expect(kind.setAside).toEqual([{ location: aside.location, reason: aside.reason, instances: 1 }]);
      expect(kind.worstSeverity).toBe("Watch");
      // The other kind of the same run is untouched.
      expect(set.rows.find((r) => r.kind === rowB!.kind)!.finding.id).toBe(rowB!.finding.id);
      expect(set.kinds.find((k) => k.kind === rowB!.kind)!.setAside).toBeUndefined();
    }
  });

  it("refuses a set-aside rule for a place the run has no instance at, one that sets every instance aside, and one for a withheld kind", () => {
    const only = [rowA!.finding, ...base];
    expect(() => captureSample(manifestWith([aside]), run(only), source)).toThrow("sets aside every instance");
    expect(() => captureSample(manifestWith([{ ...aside, location: "nowhere.ts:1" }]), run(findings), source)).toThrow("where the run has no instance of it");
    expect(() => captureSample({ ...manifestWith([aside]), selection: { ...manifestWith([aside]).selection, withheld: [{ kind: aside.kind, reason: "x" }] } }, run(findings), source)).toThrow("both withholds and sets aside");
  });

  it("lists each set-aside instance with its place and reason in its module's coverage, and fails the check when the manifest and the ledger disagree", () => {
    const m = manifestWith([aside]);
    const c = captureSample(m, run(findings), source);
    const kind = c.kinds.find((k) => k.kind === rowA!.kind)!;
    const [line] = setAsideLines(kind);
    expect(line).toContain(aside.reason);
    expect(line).toContain(aside.location);
    const out = JSON.parse(sampleOutputs(m, c, evidence.key).findings) as FindingsDocument;
    expect(out.coverage!.find((r) => r.module === kind.module)!.notes).toContain(line);
    expect(out.meta.methodology).toContain("not offered as the example");
    const mine = (list: string[]) => list.filter((p) => /sets? aside|set-aside|setAside/.test(p));
    expect(mine(problems(m, c))).toEqual([]);
    // The manifest drops the rule, or the ledger loses it: each is refused.
    expect(mine(problems(manifestWith([]), c)).join("\n")).toContain("the capture sets aside");
    const lost = clone(c);
    delete lost.kinds.find((k) => k.kind === rowA!.kind)!.setAside;
    expect(mine(problems(m, lost)).join("\n")).toContain("does not record the set-aside instance");
    const blank = manifestWith([{ ...aside, reason: " " }]);
    expect(mine(problems(blank, c)).join("\n")).toContain("has no reason");
    // The example shown may not sit at a place that is set aside.
    const moved = clone(c);
    moved.kinds.find((k) => k.kind === rowA!.kind)!.setAside = [{ location: cleanLocation(c.rows.find((r) => r.kind === rowA!.kind)!.finding.location), reason: aside.reason, instances: 1 }];
    expect(mine(problems(manifestWith([{ ...aside, location: moved.kinds.find((k) => k.kind === rowA!.kind)!.setAside![0]!.location }]), moved)).join("\n")).toContain("sits at a place the manifest sets aside");
  });

  it("says in the methodology which coverage reasons the sample's author wrote, and states the rule for code the app does not reach", () => {
    expect(coverageReasonSentence(manifest)).toBe("The coverage reason of M2 is written by the author of this sample from the run's ledger and is not marked row by row.");
    expect(coverageReasonSentence({ ...manifest, coverageReasons: { M7: "x" } })).toContain("The coverage reason of M7 is written");
    expect(coverageReasonSentence({ ...manifest, coverageReasons: {} })).toBe("");
    const out = JSON.parse(sampleOutputs(manifest, capture, evidence.key).findings) as FindingsDocument;
    expect(out.meta.methodology).toContain(coverageReasonSentence(manifest));
    expect(out.meta.methodology).toContain(unreachedRule(capture));
    expect(out.meta.methodology).toContain("Every other finding and coverage notice is the pipeline's own text.");
  });
});

describe("a shown row that says a request or link reaches code the run lists as unused is refused (GitLab #3010)", () => {
  const shown = () => (JSON.parse(text(SAMPLE_FILES.findings)) as FindingsDocument).findings;
  const inUnused = (f: Finding) => f.module !== "M5" && f.module !== "M3" && !/(?:credentials?|secret|key|password)\b[^.]{0,40}hard-?coded|hard-?coded[^.]{0,40}(?:credentials?|secret|key|password)|inline password/i.test(f.title) && !/(?:^|\s)(?:supabase\/functions|deploy)\//.test(f.location) && f.location.replace(/^\[source\] /, "").split(/ (?:\u2194|<>) /).some((part) => capture.unusedFiles.includes(part.replace(/ \(.*\)$/, "").replace(/:\d+(-\d+)?$/, "")));

  it("sweeps every shown row: the population is the rows in files the run's M5 lists, and none claims delivery", () => {
    const rows = shown();
    expect(rows).toHaveLength(381);
    expect(capture.unusedFiles).toEqual(expect.arrayContaining(["app/actions.ts", "components/profile/ProfileForm.tsx", "components/profile/WidgetFrame.tsx"]));
    expect(rows.filter(inUnused).length, "the sweep has rows to judge").toBeGreaterThan(50);
    expect(reachClaimProblems(rows, capture.unusedFiles)).toEqual([]);
  });

  it("puts the sample note on every shown non-M5 row in an unused file, and on no other row, in the document and the page data", () => {
    const rows = shown();
    const withNote = rows.filter((f) => f.evidence.includes(UNREACHED_NOTE));
    expect(withNote.map((f) => f.id).sort()).toEqual(rows.filter(inUnused).map((f) => f.id).sort());
    expect(withNote.length).toBeGreaterThan(90);
    for (const id of ["SEM-64", "SEM-154", "SEM-118", "SEM-1", "SEM-19", "SEM-45", "SEM-127", "SEM-78"]) expect(withNote.map((f) => f.id), id).toContain(id);
    // A file that runs without being imported, and a finding true regardless of reach, do not carry it.
    // Jobs, scheduled-job and seed modules nothing imports are plain unused code: they carry it.
    for (const id of ["RETRY-no-idempotency-key-inngest-functions-charge-booking-ts-456", "SEM-131"]) expect(withNote.map((f) => f.id), id).toContain(id);
    for (const id of ["SEM-60", "SEM-107", "SEC-GL-source-4", "SEC-SRL-lib-crossFileServiceClient-ts-270", "F-05-31", "M3-COUPLING-app/actions.ts-lib/billing/webhook-events.ts"]) {
      expect(rows.some((f) => f.id === id), id).toBe(true);
      expect(withNote.map((f) => f.id), id).not.toContain(id);
    }
    expect(unreachedRule(capture)).toContain(`${withNote.length} rows of this sample`);
    expect(text(SAMPLE_FILES.webModule)).toContain(UNREACHED_NOTE);
    // The note ends the evidence of an unadjusted row and sits before the mark on an adjusted one.
    for (const f of withNote) expect(f.evidence.endsWith(UNREACHED_NOTE) || f.evidence.endsWith(`${UNREACHED_NOTE} ${ADJUSTED_MARK}`), f.id).toBe(true);
  });

  it("fails the check's comparison with the committed document when the note is missing from, or added to, a row", () => {
    // `check` compares the committed document with what the manifest and capture generate, so a document without the note on a row in an unused file differs from it.
    const committed = JSON.parse(text(SAMPLE_FILES.findings)) as FindingsDocument;
    expect(JSON.parse(sampleOutputs(manifest, capture, evidence.key).findings)).toEqual(committed);
    const lacking = clone(capture);
    lacking.unusedFiles = lacking.unusedFiles.filter((f) => f !== "app/actions.ts");
    const regenerated = JSON.parse(sampleOutputs(manifest, lacking, evidence.key).findings) as FindingsDocument;
    expect(regenerated).not.toEqual(committed);
    expect(regenerated.findings.find((f) => f.id === "F-01-11")!.evidence).not.toContain(UNREACHED_NOTE);
    const added = clone(capture);
    const usedFile = shown().find((f) => f.module !== "M5" && !inUnused(f) && /^[\w./[\]-]+:\d+$/.test(f.location))!.location.replace(/:\d+$/, "");
    added.unusedFiles = [...added.unusedFiles, usedFile];
    expect(JSON.parse(sampleOutputs(manifest, added, evidence.key).findings)).not.toEqual(committed);
  });

  it("names a row in an unused file whose text says a link or a caller reaches it, and nothing else", () => {
    const rows = shown();
    const spread = rows.find((f) => f.id === "SEM-78")!;
    const claim = { ...spread, impact: "A crafted link chooses the attributes of the profile form's input." };
    expect(reachClaimProblems([claim], capture.unusedFiles)).toEqual([expect.stringContaining("SEM-78: says \"crafted link\"")]);
    // The same words in a file the run does not list as unused are not this check's business, and the adjusted text that drops the claim passes.
    expect(reachClaimProblems([{ ...claim, location: "app/api/public/route.ts:11" }], capture.unusedFiles)).toEqual([]);
    expect(reachClaimProblems([spread], capture.unusedFiles)).toEqual([]);
    for (const [id, said] of [["F-01-11", "Anyone can archive any tenant's project."], ["M9-13", "invocable directly with a crafted request"], ["M9-01", "any user can pass another id"], ["SEM-44", "a malicious page can trigger this mutation"]] as const) {
      const row = rows.find((f) => f.id === id)!;
      expect(reachClaimProblems([{ ...row, impact: said }], capture.unusedFiles), id).toHaveLength(1);
    }
  });

  it("fails the sample check when the manifest's rewording of such a row is removed", () => {
    for (const kind of ["M1|label:auth-bypass", "M1|label:ssrf-unsafe-url", "M1|tax:M1 \u2014 ${noun} missing authorization check"]) {
      expect(manifest.selection.display[kind], kind).toBeDefined();
      const without = clone(manifest);
      delete without.selection.display[kind];
      expect(problems(without).some((p) => p.includes("no request or page of the app reaches it")), kind).toBe(true);
    }
    expect(problems()).toEqual([]);
  });
});

describe("the adjusted-wording and line checks read every mark and every line number (GitLab #3024)", () => {
  it("reads every number after line or lines: a range, a list and an and-list, and the number after a path", () => {
    expect(lineReferences("Seen at line 8.")).toEqual(["8"]);
    expect(lineReferences("lines 8-9")).toEqual(["8", "9"]);
    expect(lineReferences("lines 8 and 12")).toEqual(["8", "12"]);
    expect(lineReferences("Lines 8, 9 and 12 and app.ts:14")).toEqual(["8", "9", "12", "14"]);
    expect(lineReferences("line 8 to 10")).toEqual(["8", "10"]);
    expect(lineReferences("the 3 lines of code")).toEqual([]);
  });

  it("refuses an adjusted text that cites a second line of a range or a list", () => {
    const kind = capture.rows.find((r) => manifest.selection.display[r.kind] && /:(\d+)/.test(r.finding.location))!;
    const own = /:(\d+)/.exec(cleanLocation(kind.finding.location))![1]!;
    for (const cited of [`lines ${own}-${Number(own) + 1}`, `lines ${own} and ${Number(own) + 3}`]) {
      const m = clone(manifest);
      m.selection.display[kind.kind] = { ...m.selection.display[kind.kind], impact: `Seen at ${cited}.` };
      expect(problems(m).filter((p) => p.includes("cites line")), cited).toHaveLength(1);
    }
  });

  it("counts a row's own mark in the PDF: cutting exactly one finding's mark is refused, and so is a missing mark when the methodology quotes one", async () => {
    const { text: rendered } = await readPdfText(readFileSync(new URL(SAMPLE_FILES.pdf, ROOT)));
    const compact = (value: string) => value.normalize("NFKC").replace(/\s+/g, "");
    const marked = document.findings.filter((f) => f.evidence.endsWith(ADJUSTED_MARK));
    expect(marked.length).toBeGreaterThan(1);
    const victim = marked.find((f) => !f.evidence.includes(UNREACHED_NOTE))!;
    const tail = compact(victim.evidence.slice(-80));
    expect(compact(rendered).includes(tail), "the committed PDF carries the victim's evidence end").toBe(true);
    const cut = compact(rendered).split(tail).join(tail.slice(0, -compact(ADJUSTED_MARK).length));
    const mine = pdfProblems(cut, document).filter((p) => p.includes("adjusted-wording"));
    expect(mine).toContain(`the PDF does not carry the adjusted-wording mark of finding ${victim.id}`);
    expect(mine.filter((p) => p.includes("mark of finding"))).toHaveLength(1);
    // The quotation of the mark in the methodology is one more than the rows' marks, so one cut mark leaves the old total unmet.
    expect(mine.some((p) => p.includes("fewer than"))).toBe(true);
  });

  it("refuses a PDF that cites a tracker number, and accepts one that does not", async () => {
    const { text: rendered } = await readPdfText(readFileSync(new URL(SAMPLE_FILES.pdf, ROOT)));
    const clean = rendered.replace(/\s*\(?GitLab #\d{2,5}:?\)?/g, "");
    expect(pdfProblems(`${clean} GitLab #547`, document).filter((p) => p.includes("tracker"))).toHaveLength(1);
    expect(pdfProblems(`${clean} GitHub #12 (archived)`, document).filter((p) => p.includes("tracker"))).toHaveLength(1);
    expect(pdfProblems(clean, document).filter((p) => p.includes("tracker"))).toEqual([]);
  });
});

describe("the sample states what the run measured for mutation, readiness, built assets and raw occurrences (GitLab #3077)", () => {
  const testQuality = { mutationScore: 10.7, coveredScope: ["src/lib"], wholeRepo: false, scopeNote: "A scoped run.", rows: [], lineCoverage: { status: "ran" }, survivors: [], survivorTotal: 0 };
  const readiness = createReadinessDisclosureV1("not-requested");
  const builtBundle = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
  const conservation = {
    ok: true, produced: 1333, delivered: 1225, deliveredFromProduced: 1225, deduped: 98, suppressed: 0, capped: 0, notApplicable: 0, withinBudget: 10, unaccounted: 0, synthesized: 0,
    undeclaredGains: [], misdeclaredDispositions: [], malformedIntakes: [],
    rows: [{ id: "M5-DUPLICATE", disposition: "deduped", count: 98, reason: "A byte-identical repeat of a finding the run delivered once.", modules: ["M5"] }, { id: "M8-BUDGET", disposition: "within-budget", count: 10, reason: "A measurement the run found inside the budget the engagement states.", modules: ["M8"] }],
  };
  const run = (blocks: object) => ({
    meta: document.meta, findings: capture.rows.map((row) => row.finding), coverage: capture.coverage, journeyCoverage: capture.journeyCoverage, effectiveness, ...blocks,
    auditContext: { target: { id: "/audited/tideboard", revision: capture.target.revision }, engagementId: capture.producer.engagementId, producerVersions: capture.producer.versions },
    conservation,
  }) as unknown as FindingsDocument;
  const kinds = lazily(() => evidence.kinds);
  const appDir = fileURLToPath(new URL("targets/sample-app", ROOT));
  const source = lazily(() => ({ engagementSha256: "0".repeat(64), targetDir: "/audited/tideboard", readTargetFile: targetFile, migrationsCreating: migrationsCreating(appDir), filesUnder: filesUnder(appDir), kinds }));
  const bare = { ...manifest, selection: { ...manifest.selection, withheld: [], setAside: [] } };
  const full = { testQuality, readiness, builtBundle };

  it("carries each block of the run's document into the capture, and the ledger whatever the run holds", () => {
    const withBlocks = captureSample(bare, run(full), source);
    expect(withBlocks).toMatchObject({ testQuality, readiness, builtBundle, conservation });
    const without = captureSample(bare, run({}), source);
    expect(without.conservation).toEqual(conservation);
    for (const key of ["testQuality", "readiness", "builtBundle"] as const) expect(Object.hasOwn(without, key), key).toBe(false);
  });

  it("puts the blocks in the generated document verbatim, the run's totals in the methodology and a ledger restated for the sample's findings beside them, and the checks accept it", () => {
    // The committed capture, which holds every kind and notice, with the run's blocks added.
    const withBlocks = { ...capture, ...full, conservation } as unknown as SampleCapture;
    expect(problems(manifest, withBlocks)).toEqual([]);
    const out = JSON.parse(sampleOutputs(manifest, withBlocks, evidence.key).findings) as FindingsDocument;
    expect(out.testQuality).toEqual(testQuality);
    expect(out.readiness).toEqual(readiness);
    expect(out.builtBundle).toEqual(builtBundle);
    // The restated ledger: the run's columns, with the findings the sample sets aside moved from delivered to capped and said so in one line.
    const aside = conservation.deliveredFromProduced - capture.rows.length;
    expect(aside).toBeGreaterThan(0);
    expect(out.conservation).toMatchObject({ ...conservation, rows: expect.any(Array), delivered: capture.rows.length, deliveredFromProduced: capture.rows.length, capped: aside, synthesized: 0 });
    const noticeLines = capture.notices.length;
    expect(out.conservation!.rows).toEqual([...conservation.rows, expect.objectContaining({ id: SAMPLE_NOTICES_ROW, disposition: "capped", count: noticeLines }), expect.objectContaining({ id: SAMPLE_LEDGER_ROW, disposition: "capped", count: aside - noticeLines })]);
    expect(out.conservation!.produced).toBe(out.conservation!.deliveredFromProduced + out.conservation!.deduped + out.conservation!.suppressed + out.conservation!.capped + out.conservation!.notApplicable + (out.conservation!.withinBudget ?? 0));
    expect(out.meta.methodology).toContain("produced 1333 = delivered 1225 + deduplicated 98 + suppressed 0 + capped 0 + not applicable 0 + within budget 10");
    expect(validateFindings(out).errors).toEqual([]);
    const legacy = JSON.parse(sampleOutputs(manifest, { ...capture, conservation: undefined }, evidence.key).findings) as FindingsDocument;
    expect(legacy).not.toHaveProperty("testQuality");
    expect(legacy).not.toHaveProperty("conservation");
    expect(legacy.meta.methodology).not.toContain("Raw occurrence accounting");
  });

  // Values a scanner would flag are built at run time from pieces.
  const planted = {
    path: ["", "Users", "someone", "work"].join("/"),
    tracker: ["GitLab", " ", "#", "8191"].join(""),
    bare: ["(", "#", "819", ")"].join(""),
    credential: ["sk", "live", "a1b2c3d4e5f6g7h8i9j0"].join("_"),
    assignment: `${["pass", "word"].join("")}: "${"x9".repeat(8)}"`,
  };
  const ledgerRow = (reason: string) => ({ id: "M5-X", disposition: "deduped", count: 1, reason });
  const withBlock = (block: "testQuality" | "readiness" | "builtBundle" | "conservation", value: unknown) => ({ ...capture, ...full, conservation, [block]: value }) as unknown as SampleCapture;

  it("refuses a local path or a credential-shaped value in the ledger or in any carried block, in the capture and in the check", () => {
    const places: [string, SampleCapture][] = [
      ["conservation", withBlock("conservation", { ...conservation, rows: [ledgerRow("x")] })],
      ["testQuality", withBlock("testQuality", { ...testQuality, scopeNote: "x" })],
      ["readiness", withBlock("readiness", { ...readiness, reason: "x" })],
      ["builtBundle", withBlock("builtBundle", { ...builtBundle, note: "x" })],
    ];
    for (const [block, base] of places) {
      for (const [what, value] of [["path", planted.path], ["credential", planted.credential], ["assignment", planted.assignment]] as const) {
        const c = clone(base) as unknown as Record<string, unknown>;
        const target = c[block] as Record<string, unknown>;
        if (block === "conservation") (target.rows as { reason: string }[])[0]!.reason = `see ${value}`;
        else if (block === "testQuality") target.scopeNote = `see ${value}`;
        else target.note = `see ${value}`;
        const found = capturePublicProblems(c as unknown as SampleCapture, evidence.clientIdentities, publicPaths);
        expect(found.join("\n"), `${block} ${what}`).toContain(`capture.${block}`);
        expect(problems(manifest, c as unknown as SampleCapture).some((p) => p.startsWith(`capture.${block}`)), `${block} ${what} in the check`).toBe(true);
      }
    }
    expect(capturePublicProblems(capture, evidence.clientIdentities, publicPaths)).toEqual([]);
  });

  // A capture opened for planting text at a path the test names.
  interface Planted { conservation: { rows: { reason: string }[] }; testQuality: { scopeNote: string }; readiness: { note?: string }; builtBundle: { note?: string }; extra?: unknown; rows: { finding: { evidence: string } }[] }
  // One value per credential kind, built at run time from pieces.
  const credentials: Record<string, string> = {
    "provider-key": ["sk", "live", "a1b2c3d4e5f6g7h8i9j0"].join("_"),
    "project-key": ["sk", "proj", "Ab3dEf6hIj9lMn2pQr5tUv8x"].join("-"),
    "aws-key-id": ["ASIA", "ABCDEFGHIJKLMNOP"].join(""),
    "github-token": ["github", "pat", "11ABCDEFG0abcdefghij_klmnop"].join("_"),
    "gitlab-token": ["glpat", "abcdEFGH1234ijklMNOP5678"].join("-"),
    "npm-token": ["npm", "a1B2c3D4e5F6g7H8i9".repeat(2)].join("_"),
    "slack-token": ["xoxb", "1234567890-abcdefghij"].join("-"),
    "google-key": ["AIza", "Sy", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].join(""),
    "signed-token": ["eyJ", "hbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxMjM0NTY3", ".abc"].join(""),
    "private-key": ["-----BEGIN ", "RSA PRIVATE", " KEY-----"].join(""),
    "url-credentials": ["postgres", "://", "app:", "hunter2pw", "@db.internal"].join(""),
    "auth-header": ["Bear", "er ", "abcDEF123456ghiJKL789"].join(""),
    "quoted-assignment": `${["pass", "word"].join("")}: "${"x9".repeat(8)}"`,
    "named-assignment": ["STRIPE_", "SECRET_KEY=", "a1b2c3d4e5f6g7h8i9j0"].join(""),
    "query-token": ["https://example.test/cb?", "access_", "token=", "a1b2c3d4e5f6g7h8i9j0"].join(""),
  };

  it("names the field and the kind of a credential it refuses, and quotes no part of it, anywhere in the capture or the document", () => {
    expect(Object.keys(credentials).sort()).toEqual(CREDENTIAL_SHAPES.map(([kind]) => kind).sort());
    const windows = (value: string) => Array.from({ length: value.length - 7 }, (_v, i) => value.slice(i, i + 8));
    for (const [kind, value] of Object.entries(credentials)) {
      const plant = (c: Planted, place: string) => {
        const note = `see ${value} here ${planted.path}`;
        if (place === "ledger") c.conservation.rows[0]!.reason = note;
        else if (place === "testQuality") c.testQuality.scopeNote = note;
        else if (place === "readiness") c.readiness.note = note;
        else if (place === "builtBundle") c.builtBundle.note = note;
        else if (place === "extra") c.extra = { deep: [note] };
        else c.rows[0]!.finding.evidence = note;
      };
      for (const place of ["ledger", "testQuality", "readiness", "builtBundle", "extra", "row"]) {
        const c = clone(withBlock("conservation", { ...conservation, rows: [ledgerRow("x")] })) as unknown as Planted;
        plant(c, place);
        const lines = capturePublicProblems(c as unknown as SampleCapture, evidence.clientIdentities, publicPaths);
        expect(lines.some((line) => line.includes(`(${kind},`)), `${kind} in ${place} is named`).toBe(true);
        for (const line of lines) for (const window of windows(value)) expect(line.includes(window), `${kind} in ${place}: a refusal quotes ${window.length} characters of the value: ${line.slice(0, 300)}`).toBe(false);
      }
    }
    // The generated document's own check, with every kind planted in a different shown finding.
    const all = clone(capture) as unknown as Planted;
    const entries = Object.entries(credentials);
    // A row whose prose the manifest rewrites shows the manifest's text, so the rows planted are ones it leaves alone.
    const plain = (all.rows as SampleCapture["rows"]).filter((row) => !manifest.selection.display?.[row.kind] && !(row.finding.evidence ?? "").includes(ADJUSTED_MARK));
    entries.forEach(([, value], i) => { plain[i]!.finding.evidence = `see ${value} here ${planted.path}`; });
    const lines = problems(manifest, all as unknown as SampleCapture);
    for (const [kind, value] of entries) {
      expect(lines.some((line) => line.startsWith("sample.") && line.includes(`(${kind},`)), `${kind} is named in the document check`).toBe(true);
      for (const line of lines) for (const window of windows(value)) expect(line.includes(window), `${kind}: a refusal quotes ${window.length} characters of the value: ${line.slice(0, 300)}`).toBe(false);
    }
    // A path beside a credential is refused without its text, and a path alone is still quoted.
    expect(lines.some((line) => line.includes("a local filesystem path: [text withheld"))).toBe(true);
    expect(capturePublicProblems(withBlock("conservation", { ...conservation, rows: [ledgerRow(`see ${planted.path}`)] }), [], publicPaths).join("\n")).toContain(JSON.stringify(`see ${planted.path}`));
  });

  it("refuses a tracker number in the ledger, readiness or built bundle, which cannot be reworded, and drops it from the mutation block as a finding's is", () => {
    for (const block of ["readiness", "builtBundle"] as const) {
      const c = withBlock(block, { ...(block === "readiness" ? readiness : builtBundle), note: `see ${planted.tracker}` });
      expect(capturePublicProblems(c, [], publicPaths).join("\n"), block).toContain(`capture.${block}.note: the capture carries an internal issue reference`);
    }
    const ledger = withBlock("conservation", { ...conservation, rows: [ledgerRow(`see ${planted.bare}`)] });
    expect(capturePublicProblems(ledger, [], publicPaths).join("\n")).toContain("capture.conservation.rows[0].reason");
    // The mutation block's wording is the run's own: it stays in the capture and is dropped from the document, as a finding's is.
    const mutation = withBlock("testQuality", { ...testQuality, scopeNote: `A scoped run ${planted.bare} and ${planted.tracker}.` });
    expect(capturePublicProblems(mutation, [], publicPaths)).toEqual([]);
    expect(problems(manifest, mutation)).toEqual([]);
    const out = JSON.parse(sampleOutputs(manifest, mutation, evidence.key).findings) as FindingsDocument;
    expect(out.testQuality!.scopeNote).toBe("A scoped run  and an internal tracker entry.".replace("run  and", "run and"));
    expect(JSON.stringify(out.testQuality)).not.toMatch(/#\d/);
  });

  it("renders the run's measurements for a public sample, where the legacy document said none was supplied", async () => {
    const withBlocks = captureSample(bare, run(full), source);
    const out = JSON.parse(sampleOutputs(bare, withBlocks, evidence.key).findings) as FindingsDocument;
    const admitted = await admitStoredReport(out);
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    const html = buildHtml(admitted.data!, {}, { publicSample: true });
    expect(html).not.toContain("No mutation measurement on this engagement");
    expect(html).not.toContain("Raw producer capture counts were not supplied");
    expect(html).toContain("10.7");
    expect(html).toContain("Audit Readiness discovery and execution were not requested");
    // The sample's own ledger is printed, so the line saying the run's ledger is not reproduced is not.
    expect(html).not.toContain("is not reproduced here");
    expect(html).toContain(`Produced 1333 = delivered ${withBlocks.rows.length} + deduplicated 98 + suppressed 0 + capped ${1225 - withBlocks.rows.length} + not applicable 0 + within budget 10. Synthesized disclosures: 0.`);
    expect(html).toContain(SAMPLE_LEDGER_ROW);
    // The same document without the blocks says what it always said, and a client report keeps its own line.
    const legacy = await admitStoredReport(JSON.parse(sampleOutputs(manifest, { ...capture, conservation: undefined }, evidence.key).findings));
    expect(buildHtml(legacy.data!, {}, { publicSample: true })).toContain("No mutation measurement on this engagement");
    expect(buildHtml(legacy.data!)).toContain("Raw producer capture counts were not supplied");
  });

  it("binds the PDF to the blocks the document carries, in both directions, through the real renderer", async () => {
    const withBlocks = { ...capture, ...full, conservation } as unknown as SampleCapture;
    const docWith = JSON.parse(sampleOutputs(manifest, withBlocks, evidence.key).findings) as FindingsDocument;
    const docWithout = document;
    const textOf = async (doc: FindingsDocument) => {
      const admitted = await admitStoredReport(clone(doc));
      expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
      return buildHtml(admitted.data!, {}, { publicSample: true }).replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&quot;/g, '"');
    };
    const [textWith, textWithout] = [await textOf(docWith), await textOf(docWithout)];
    const blockProblems = (text: string, doc: FindingsDocument) => pdfProblems(text, doc).filter((p) => /mutation|test-quality|Audit Readiness|built client assets|raw occurrence/.test(p));
    // The matching pairs pass.
    expect(blockProblems(textWith, docWith)).toEqual([]);
    expect(blockProblems(textWithout, docWithout)).toEqual([]);
    // An old render against a document that carries the blocks: it prints the not-assessed sections and no accounting.
    expect(blockProblems(textWithout, docWith)).toEqual(expect.arrayContaining([
      "the PDF does not carry the lead of the Audit Readiness section", "the PDF does not carry the lead of the built client assets section",
      "the PDF does not carry the run's mutation score", "the PDF does not carry the run's raw occurrence accounting",
      "the PDF says there is no mutation measurement, and the document carries the run's",
    ]));
    // A render of the blocks against a document that has none: it shows measured values the document does not carry.
    expect(blockProblems(textWith, docWithout)).toEqual(expect.arrayContaining([
      "the PDF does not carry the lead of the Audit Readiness section", "the PDF does not carry the lead of the built client assets section", "the PDF does not carry the statement that no mutation was measured",
    ]));
    // The restated ledger's own text is bound: one count of its equation changed in the render is refused, and the render that carries it passes.
    expect(textWith).toContain(`capped ${1225 - capture.rows.length} +`);
    const counted = pdfProblems(textWith.replace(`capped ${1225 - capture.rows.length} +`, `capped ${1226 - capture.rows.length} +`), docWith).filter((p) => p.includes("raw occurrence accounting prints"));
    expect(counted).toHaveLength(1);
    expect(pdfProblems(textWith, docWith).filter((p) => p.includes("raw occurrence accounting prints"))).toEqual([]);
    // The two ways a render says the run's raw counts were not supplied.
    expect(pdfProblems(`${textWith} Raw producer capture counts were not supplied`, docWith)).toContain("the PDF says the run's raw producer capture counts were not supplied; render it again");
  });

  // GitLab #3100: the ledger restated for the sample, the companion's candidates, and the order of capture and generation.
  const candidateOf = (id: string, over: Partial<Finding> = {}): Finding => ({
    id, title: "Client asset contains a secret candidate (fixture-rule)", severity: "High", confidence: "Review", category: "Secret exposure",
    taxonomy: "Client-inlined secret — pattern candidate", location: "[built-client-assets] dist/app.js:1", status: "Open",
    evidence: "A pinned rule matched the captured client asset; the match is withheld.", impact: "The client output may expose a credential.", fix: "Review the candidate privately.",
    value: 4, ease: 3, safety: 4, mechanical: true, precisionTier: "review", ...over,
  });
  // The companion's structure as the sample reads it: its candidate occurrences. The generated-document checks that need a real one are in src/report-reconcile.test.ts.
  const companionOf = (...ids: string[]) => ({ delivery: { availability: "available", populations: { candidateOccurrences: ids.map((candidateId) => ({ candidateId, finding: candidateOf(candidateId) })) } }, source: {} }) as unknown as ReadinessBuiltBundleDocumentV1;
  const producerId = (finding: Finding) => finding.origin === undefined ? finding.id : finding.origin.producerId;

  it("closes the restated ledger's equation on the sample's own delivered count, and refuses a run whose ledger it cannot restate", () => {
    const withLedger = { ...capture, conservation } as unknown as SampleCapture;
    const listed = capture.rows.length;
    const restated = sampleConservation(withLedger, listed)!;
    const terms = [restated.deliveredFromProduced, restated.deduped, restated.suppressed, restated.capped, restated.notApplicable, restated.withinBudget];
    expect(terms.reduce((sum, n) => sum + n, 0)).toBe(restated.produced);
    expect(restated).toMatchObject({ delivered: listed, deliveredFromProduced: listed, produced: 1333, deduped: 98, withinBudget: 10, capped: 1225 - listed });
    expect(conservationIntegrityErrors(restated, Array.from({ length: listed }))).toEqual([]);
    // The line the sample adds names its numbers: what is listed, what the run delivered, and where the rest is counted.
    const line = restated.rows.find((row) => row.id === SAMPLE_LEDGER_ROW)!;
    expect(line.reason).toContain(`lists ${listed} of the ${capture.engagement.findings} findings the run delivered`);
    // The run's coverage and scope notices have a line of their own, which says where they are listed and why the column is capped.
    const notices = restated.rows.find((row) => row.id === SAMPLE_NOTICES_ROW)!;
    expect(notices.count).toBe(capture.notices.length);
    expect(notices.reason).toContain("which this sample lists under each module in Module coverage and not as findings");
    expect(notices.count! + line.count!).toBe(restated.capped);
    // A run that delivered no more than the sample lists adds no line, and one that delivered fewer is not restated.
    expect(sampleConservation({ ...withLedger, conservation: { ...conservation, deliveredFromProduced: listed, delivered: listed, produced: listed + 108, deduped: 98 } } as unknown as SampleCapture, listed)!.rows.some((row) => row.id === SAMPLE_LEDGER_ROW || row.id === SAMPLE_NOTICES_ROW)).toBe(false);
    const fewer = { ...capture, conservation: { ...conservation, deliveredFromProduced: listed - 1 } } as unknown as SampleCapture;
    expect(sampleConservation(fewer, listed)).toBeUndefined();
    expect(problems(manifest, fewer).join("\n")).toMatch(/fewer than the \d+ this sample lists/);
    // The run's own ledger must say what its document holds, and must itself reconcile.
    expect(problems(manifest, { ...withLedger, conservation: { ...conservation, delivered: 5 } } as unknown as SampleCapture).join("\n")).toContain("the run's ledger says it delivered 5 findings");
    expect(problems(manifest, { ...withLedger, conservation: { ...conservation, deduped: 97 } } as unknown as SampleCapture).join("\n")).toContain("the sample's restated ledger is refused");
    expect(problems(manifest, withLedger)).toEqual([]);
  });

  it("states the disclosures the run's assembler added itself, which no probe produced, and still closes the equation", () => {
    const synthesized = { ...conservation, delivered: 1225, deliveredFromProduced: 1222, synthesized: 3, produced: 1330 };
    const out = sampleConservation({ ...capture, conservation: synthesized } as unknown as SampleCapture, capture.rows.length)!;
    // The assembler's three disclosures are notices no probe produced: they are not counted, and the notices line holds the produced ones.
    const notices = out.rows.find((row) => row.id === SAMPLE_NOTICES_ROW)!;
    const line = out.rows.find((row) => row.id === SAMPLE_LEDGER_ROW)!;
    expect(notices.count).toBe(capture.notices.length - 3);
    expect(notices.reason).toContain("3 more are disclosures the run's assembler added itself");
    expect(notices.count! + line.count!).toBe(1222 - capture.rows.length);
    expect(conservationIntegrityErrors(out, Array.from({ length: capture.rows.length }))).toEqual([]);
    expect(out.synthesized).toBe(0);
  });

  it("lists every companion candidate the one-per-kind selection left out, once each, in code-unit order, and counts them in the ledger", () => {
    const listedId = capture.rows[0]!.finding.id;
    const forward = { ...capture, builtBundle: companionOf("SEC-BUILT-b2", "SEC-BUILT-a1", listedId), conservation } as unknown as SampleCapture;
    const backward = { ...capture, builtBundle: companionOf(listedId, "SEC-BUILT-a1", "SEC-BUILT-b2"), conservation } as unknown as SampleCapture;
    expect(unlistedCandidates(forward).map((c) => c.candidateId)).toEqual(["SEC-BUILT-a1", "SEC-BUILT-b2"]);
    const out = JSON.parse(sampleOutputs(manifest, forward, evidence.key).findings) as FindingsDocument;
    expect((JSON.parse(sampleOutputs(manifest, backward, evidence.key).findings) as FindingsDocument).findings).toEqual(out.findings);
    expect(out.findings.map((f) => f.id)).toEqual([...capture.rows.map((row) => row.finding.id), "SEC-BUILT-a1", "SEC-BUILT-b2"]);
    expect(out.findings.filter((f) => f.id === listedId)).toHaveLength(1);
    expect(out.meta.methodology).toContain(`This sample shows ${capture.rows.length} of them, one per kind`);
    expect(out.meta.methodology).toContain(`It also lists ${companionPhrase(2)}`);
    // The listed candidates are delivered findings of the sample, so the restated ledger counts them as delivered.
    expect(out.conservation).toMatchObject({ delivered: capture.rows.length + 2, deliveredFromProduced: capture.rows.length + 2, capped: 1225 - capture.rows.length - 2 });
    // The listing is the generator's; the capture itself is refused while it records no neutral root (168-R1-1), and for nothing else.
    expect(problems(manifest, forward)).toEqual([expect.stringContaining("built-bundle evidence is assessed, and the capture does not record the neutral root")]);
    // A companion with every candidate already listed adds nothing, and a capture with none leaves the document as it was.
    const none = JSON.parse(sampleOutputs(manifest, { ...capture, builtBundle: companionOf(listedId) } as unknown as SampleCapture, evidence.key).findings) as FindingsDocument;
    expect(none.findings).toHaveLength(capture.rows.length);
    expect(none.meta.methodology).not.toContain("beyond one per kind");
  });

  it("refuses a companion candidate that is an instance of a kind the manifest withholds or sets aside, since the companion requires it listed", () => {
    const row = capture.rows[0]!;
    const same = { ...row.finding, id: "SEC-BUILT-same-kind" };
    const base = { ...capture, builtBundle: { ...companionOf("SEC-BUILT-same-kind"), delivery: { availability: "available", populations: { candidateOccurrences: [{ candidateId: "SEC-BUILT-same-kind", finding: same }] } } } } as unknown as SampleCapture;
    expect(problems(manifest, base).filter((p) => p.includes("SEC-BUILT-same-kind"))).toEqual([]);
    const withheld = clone(base);
    withheld.kinds.find((k) => k.kind === row.kind)!.withheld = "A reason.";
    expect(problems(manifest, withheld).join("\n")).toContain(`built-bundle candidate SEC-BUILT-same-kind is an instance of ${row.kind}, which the manifest withholds`);
    const aside = clone(base);
    aside.kinds.find((k) => k.kind === row.kind)!.setAside = [{ location: cleanLocation(row.finding.location), reason: "A reason.", instances: 1 }];
    expect(problems(manifest, aside).join("\n")).toContain(`built-bundle candidate SEC-BUILT-same-kind sits at a place the manifest sets aside for ${row.kind}`);
  });

  it("holds each companion candidate against the whole run at capture: one finding of the run, not none and not two", () => {
    const [kept, other] = [capture.rows[0]!.finding, capture.rows[1]!.finding];
    const withCandidates = (builtBundle: ReadinessBuiltBundleDocumentV1, findings: Finding[]) => ({ ...run({ builtBundle }), findings }) as FindingsDocument;
    const ok = captureSample(bare, withCandidates(companionOf(producerId(kept), producerId(other)), [kept, other]), source);
    expect(ok.builtBundle).toBeDefined();
    expect(() => captureSample(bare, withCandidates(companionOf("SEC-BUILT-nowhere"), [kept, other]), source)).toThrow("built-bundle candidate SEC-BUILT-nowhere matches 0 finding(s) of the run, where the companion requires exactly one");
    expect(() => captureSample(bare, withCandidates(companionOf(producerId(kept)), [kept, kept, other]), source)).toThrow(`built-bundle candidate ${producerId(kept)} matches 2 finding(s) of the run`);
    // Several candidates in one run: only the one that matches nothing is named.
    const thrown = (() => { try { captureSample(bare, withCandidates(companionOf(producerId(kept), "SEC-BUILT-nowhere", producerId(other)), [other, kept]), source); } catch (error) { return (error as Error).message; } return ""; })();
    expect(thrown).toContain("SEC-BUILT-nowhere");
    expect(thrown).not.toContain(producerId(kept));
    expect(thrown).not.toContain(producerId(other));
  });

  it("writes a capture only when generation would accept it, and writes nothing for one it would refuse", () => {
    const written: string[] = [];
    const write = (text: string) => { written.push(text); };
    // The committed capture is one generation accepts.
    expect(writeCapture(manifest, capture, evidence, write)).toBeUndefined();
    expect(written).toEqual([`${JSON.stringify(capture, null, 2)}\n`]);
    written.length = 0;
    // Public text, but a source run that left a finding unaccounted for: generate refuses it, so capture must not leave it on disk.
    const unaccounted = { ...capture, engagement: { ...capture.engagement, unaccounted: 1 } };
    expect(capturePublicProblems(unaccounted, evidence.clientIdentities, publicPaths)).toEqual([]);
    const refused = writeCapture(manifest, unaccounted, evidence, write);
    expect(refused?.problems.join("\n")).toContain("left 1 finding(s) unaccounted for");
    expect(refused?.verdict).toContain("nothing was written");
    expect(written).toEqual([]);
    // A capture that is not public text is refused first, with its own verdict.
    const unsafe = clone(capture);
    unsafe.rows[0]!.finding.evidence = `see ${planted.path}`;
    expect(writeCapture(manifest, unsafe, evidence, write)?.verdict).toContain("carries text a public reader may not have");
    expect(written).toEqual([]);
    // The document generation would write must also be admissible: a document the validators refuse (a health score out of range) stops the capture.
    const inadmissible = { ...manifest, presentation: { ...manifest.presentation, overallHealth: 99 } };
    const stopped = generation(inadmissible, capture, evidence);
    expect("problems" in stopped && stopped.verdict).toContain("not an admissible findings document");
    expect(writeCapture(inadmissible, capture, evidence, write)).toBeDefined();
    expect(written).toEqual([]);
  });

  // GitLab#3100, round 1: every machine path is refused unless the manifest names it, and the measured blocks wait for GitLab#3118.
  // Built at run time from pieces, so no path of this machine is written here.
  const slash = (...parts: string[]) => ["", ...parts].join("/");
  const shapes: Record<string, string> = {
    "linux tmp": slash("tmp", "harvey-x1", "source"),
    "per-user tmp": slash("tmp", "user-501", "work"),
    "var tmp": slash("var", "tmp", "build"),
    "root home": slash("root", "work"),
    "ci build root": slash("builds", "group", "project"),
    "runner workspace": slash("__w", "Harvey", "Harvey"),
    "opt": slash("opt", "app", "src"),
    "external volume": slash("Volumes", "Disk", "work"),
    "workspace": slash("workspace", "app"),
    "srv": slash("srv", "app"),
    "mnt": slash("mnt", "data", "x"),
    "users": slash("Users", "someone", "work"),
    "home": slash("home", "runner", "work"),
    "windows backslash": ["C:", "Users", "someone", "proj"].join("\\"),
    "windows slash": ["D:", "build", "x"].join("/"),
    "unc": `${"\\\\"}host${"\\"}share`,
    "tilde": ["~", "work", "app"].join("/"),
    "file url": `${["file", ""].join(":")}//${slash("tmp", "x")}`,
  };

  it("refuses every machine path shape in a readiness block, a built-bundle block, a ledger row and a finding row, whatever root it starts at", () => {
    // One capture, planted again for each shape: cloning the whole capture for every one would not fit the suite's time budget.
    const one = clone(withBlock("conservation", { ...conservation, rows: [ledgerRow("x")] })) as unknown as Planted;
    for (const [shape, value] of Object.entries(shapes)) {
      one.readiness.note = `see ${value} here`;
      one.builtBundle.note = `see ${value} here`;
      one.conservation.rows[0]!.reason = `see ${value} here`;
      one.rows[0]!.finding.evidence = `see ${value} here`;
      const lines = capturePublicProblems(one as unknown as SampleCapture, evidence.clientIdentities, publicPaths);
      for (const at of ["readiness.note", "builtBundle.note", "conservation.rows[0].reason", "rows[0].finding.evidence"]) expect(lines.some((line) => line.startsWith(`capture.${at}: the capture carries a local filesystem path`)), `${shape} in ${at}`).toBe(true);
    }
    // Wherever it stands: after a bracket, a flag, a climb out of the working directory, an at sign or a doubled slash.
    for (const lead of ["<code>", "2>", "->", ")", "]", "}", "-I", "../../", "@", "//", "#", "+"]) {
      for (const shape of ["users", "linux tmp"]) {
        one.readiness.note = `x${lead}${shapes[shape]}`;
        one.builtBundle.note = `x${lead}${shapes[shape]}`;
        one.conservation.rows[0]!.reason = `x${lead}${shapes[shape]}`;
        one.rows[0]!.finding.evidence = `x${lead}${shapes[shape]}`;
        const lines = capturePublicProblems(one as unknown as SampleCapture, evidence.clientIdentities, publicPaths);
        for (const at of ["readiness.note", "builtBundle.note", "conservation.rows[0].reason", "rows[0].finding.evidence"]) expect(lines.some((line) => line.startsWith(`capture.${at}: the capture carries a local filesystem path`)), `${shape} after ${lead} in ${at}`).toBe(true);
      }
    }
    // The generated document's own check refuses the same text, in a block it carries and in a finding.
    for (const shape of ["linux tmp", "windows backslash"]) {
      const c = clone(withBlock("conservation", conservation)) as unknown as Planted;
      c.readiness.note = `see ${shapes[shape]} here`;
      c.rows[0]!.finding.evidence = `see ${shapes[shape]} here`;
      const found = problems(manifest, c as unknown as SampleCapture).filter((line) => line.startsWith("sample.") && line.includes("public text carries a local filesystem path"));
      expect(found.length, shape).toBeGreaterThanOrEqual(2);
    }
  });

  // The roots, one example each, built at run time. Every root of MACHINE_ROOTS needs one, so a root added without a test fails here.
  const rootExamples: Record<string, string> = {
    "macOS user home": slash("Users", "someone", "work"),
    "Linux user home": slash("home", "runner", "work"),
    "root's home": slash("root", "work"),
    "macOS private root": slash("private", "var", "x"),
    "macOS per-user temporary directory": slash("var", "folders", "ab", "cd", "T", "x"),
    "system temporary directory": slash("tmp", "harvey-x1", "source"),
    "variable temporary directory": slash("var", "tmp", "build"),
    "opt": slash("opt", "app", "src"),
    "srv": slash("srv", "app"),
    "mnt": slash("mnt", "data", "x"),
    "external volume": slash("Volumes", "Disk", "work"),
    "workspace": slash("workspace", "app"),
    "CI builds root": slash("builds", "group", "project"),
    "CI runner root": slash("runner", "work"),
    "actions runner": slash("actions-runner", "_work"),
    "GitHub workspace": slash("github", "workspace", "src"),
    "GitHub container workspace": slash("__w", "Harvey", "Harvey"),
    "Windows drive": ["C:", "Users", "someone", "proj"].join("\\"),
    "UNC share": `${"\\\\"}host${"\\"}share${"\\"}x`,
    "file URL": `${["file", ""].join(":")}//${slash("srv", "x")}`,
    "tilde home": ["~", "work", "app"].join("/"),
    "home variable": ["$", "HOME", "/work"].join(""),
  };
  // What may stand before a root: a path is read wherever its root is, so these do not hide one.
  const before = ["", " ", ">", ")", "]", "}", "-", "-I", "@", "#", "+", "?", "=", "'", '"', "../", "../../", "//", "2>", "(", ",", "`", ":"];
  const posixRoot = (name: string) => !["Windows drive", "UNC share", "file URL", "tilde home", "home variable"].includes(name);

  it("refuses every machine root wherever it stands in a string, whatever character comes before it, and every root has its test", () => {
    expect(Object.keys(rootExamples).sort()).toEqual(MACHINE_ROOTS.map((root) => root.name).sort());
    for (const { name } of MACHINE_ROOTS) {
      const example = rootExamples[name]!;
      for (const lead of posixRoot(name) ? before : ["", " ", ">", ")", '"', "="]) {
        expect(machinePaths(`see ${lead}${example} here`, pathRulesOf(manifest)), `${name} after ${JSON.stringify(lead)}`).toContain(name);
      }
    }
  });

  it("reads the encoded and escaped forms of a path as the plain one", () => {
    const rules = pathRulesOf(manifest);
    const home = slash("Users", "someone");
    expect(machinePaths(home.replace(/\//g, "%2F") + "%2Fwork", rules)).toContain("macOS user home");
    expect(machinePaths(home.replace(/\//g, "%2f"), rules).length).toBeGreaterThan(0);
    expect(machinePaths(JSON.stringify({ at: `${home}/work` }).replace(/\//g, "\\/"), rules)).toContain("macOS user home");
    expect(machinePaths(["c:", "Users", "x"].join("\\"), rules)).toContain("Windows drive");
    expect(machinePaths(["D:", "build"].join("/"), rules)).toContain("Windows drive");
    expect(machinePaths(`${"\\\\"}host${"\\"}share`, rules)).toContain("UNC share");
    expect(machinePaths(`${"//"}host${"/"}share`, rules)).toContain("UNC share");
    expect(machinePaths(`${["FILE", ""].join(":")}///x`, rules)).toContain("file URL");
    expect(machinePaths(`${["file", ""].join(":")}/x`, rules)).toContain("file URL");
    expect(machinePaths(["~", "someone", "work"].join("/"), rules)).toContain("tilde home");
    for (const variable of [["$", "HOME", "/x"], ["${", "HOME", "}/x"], ["%", "USERPROFILE", "%\\x"], ["$", "TMPDIR", "/x"], ["%", "appdata", "%/x"]]) expect(machinePaths(variable.join(""), rules), variable.join("")).toContain("home variable");
  });

  it("does not refuse what is not a machine's: routes, service URL paths, regular expressions and prose that start with a slash", () => {
    const rules = pathRulesOf(manifest);
    // Shapes of the 36 strings of the sample's own run that are not paths of the machine, and the ledger ids the run writes.
    for (const text of [
      "latency.p95Ms@GET /api/public (warmup)", "Unauthenticated GET /api/spin enters an infinite loop", "/api/billing/invoice", "/rest/v1/tasks", "/rest/v1/rpc/current_tenant_id",
      "/storage/v1/object/public/attachments/<path>", "/_next/image", "/bin/sh", "/etc/passwd", "/var/data/uploads", "/className", "/app", "/login|signup|otp", "/admin/:path*",
      "Use a global regex (/.../g) or a real sanitizer", "javascript:/data: value", "https://example.test/a/b?x=1", "a/b and 1/2", "</h1></body>", "(+/-) and Node 17+/all",
      "src/app/page.tsx:12", "Content-Type: text/html", "http://127.0.0.1:<port>/api/admin/metrics", "an <!ENTITY e SYSTEM \"file:///path\"> declaration",
    ]) expect(machinePaths(text, rules), text).toEqual([]);
    // A ledger row shaped like the real run's (ids with routes, reasons that name a finding and a place) is not refused at capture or generation.
    const row = { id: "latency.p95Ms@GET /api/public (warmup)", disposition: "within-budget", count: 10, reason: "Inside the budget. Declared on M7CAP-SCOPE-00 at GET /api/public - by capacity.", modules: ["M7"] };
    const c = { ...capture, conservation: { ...conservation, rows: [conservation.rows[0]!, row] } } as unknown as SampleCapture;
    expect(capturePublicProblems(c, evidence.clientIdentities, rules)).toEqual([]);
    expect(problems(manifest, c).filter((p) => p.includes("filesystem path"))).toEqual([]);
  });

  it("allows only an exact path of the sample app's own planted code, never a wildcard, and one declared neutral root", () => {
    const rules = pathRulesOf(manifest);
    const planted = slash("tmp", "repo");
    expect(machinePaths(`clone to ${planted}`, rules)).toEqual([]);
    expect(machinePaths(`clone to "${planted}", then`, rules)).toEqual([]);
    // A longer path under it, or the same text under a home, is a machine's.
    expect(machinePaths(`clone to ${planted}/more`, rules)).toContain("system temporary directory");
    expect(machinePaths(`clone to ${slash("Users", "x")}${planted}`, rules).length).toBeGreaterThan(0);
    expect(machinePaths(`clone to ${slash("tmp", "repository")}`, rules).length).toBeGreaterThan(0);
    // The committed manifest's entries are each in the app's own source, and each is used by the committed capture or document.
    expect(pathRuleProblems(manifest, evidence.appContains)).toEqual([]);
    for (const entry of publicPaths.publicPaths) expect(entry.reason.trim(), entry.path).not.toBe("");
    const strings: string[] = [];
    const collect = (value: unknown): void => { if (typeof value === "string") strings.push(value); else if (Array.isArray(value)) value.forEach(collect); else if (value && typeof value === "object") Object.values(value).forEach(collect); };
    collect(capture); collect(document);
    // Needed under the rule a capture taken under the neutral root meets (GitLab#3118): every filesystem path outside the root refused.
    const strict = { publicPaths: [], neutralRoot: manifest.neutralRoot!, outsideRootRefused: true };
    for (const entry of publicPaths.publicPaths) expect(strings.some((text) => machinePaths(text, strict).length > 0 && text.includes(entry.path)), `${entry.path} is needed by the committed capture or document`).toBe(true);
    for (const text of strings) expect(machinePaths(text, rules), text.slice(0, 80)).toEqual([]);
    // An entry with a wildcard, or one the app's source does not hold, or an entry with no reason, is refused.
    const bad = (entry: { path: string; reason: string }) => pathRuleProblems({ ...manifest, publicPaths: [entry] }, evidence.appContains).join("\n");
    expect(bad({ path: slash("tmp", "*"), reason: "x" })).toContain("has a wildcard");
    expect(bad({ path: slash("tmp", "invented"), reason: "x" })).toContain("is not literally present in targets/sample-app");
    expect(bad({ path: planted, reason: " " })).toContain("has no reason");
    expect(problems({ ...manifest, publicPaths: [...publicPaths.publicPaths, { path: slash("tmp", "*"), reason: "x" }] }, capture).join("\n")).toContain("has a wildcard");
    // The neutral root is one plain prefix; paths under it are allowed and nothing beside or above it is.
    const root = slash("harvey-sample") + "/";
    const neutral = { publicPaths: [], neutralRoot: root };
    expect(machinePaths(`${root}run-1/x`, neutral)).toEqual([]);
    expect(machinePaths(`see ${root}run-1/x`, neutral)).toEqual([]);
    expect(machinePaths(slash("opt", "other", "x"), neutral).length).toBeGreaterThan(0);
    expect(machinePaths(slash("Users", "x") + root + "run", neutral).length).toBeGreaterThan(0);
    expect(machinePaths(slash("harvey-sample-x", "tmp", "y"), neutral).length).toBeGreaterThan(0);
    for (const odd of ["/", "opt/x/", "/opt/*/", "/opt/x"]) expect(pathRuleProblems({ ...manifest, neutralRoot: odd }, evidence.appContains).join("\n"), odd).toContain("neutralRoot");
    expect(pathRuleProblems({ ...manifest, neutralRoot: root }, evidence.appContains)).toEqual([]);
  });

  // GitLab#3118, from the security review of GitHub PR 167 (167-S3-1) and its defect review (167-R3-2).
  it("refuses a neutral root that is a machine root, lies under one or above one, in any letter case, or climbs, and accepts a plain one", () => {
    // Every POSIX machine root names one directory, read from its own pattern; a root added in another shape fails here.
    expect(MACHINE_ROOT_DIRECTORIES).toHaveLength(MACHINE_ROOTS.filter(({ name }) => posixRoot(name)).length);
    for (const directory of MACHINE_ROOT_DIRECTORIES) expect(MACHINE_ROOTS.some(({ pattern }) => pattern.test(directory)), directory).toBe(true);
    const refused = (value: string) => neutralRootProblems(value).join("\n");
    // The root itself, for every machine root, and in another letter case.
    for (const directory of MACHINE_ROOT_DIRECTORIES) {
      expect(refused(directory), directory).toMatch(/is a machine root or lies under one/);
      expect(refused(directory.toUpperCase()), directory.toUpperCase()).toMatch(/is a machine root or lies under one/);
    }
    // Under one: a home, the temporary directories, and an install root such as opt.
    for (const value of [slash("Users", "someone") + "/", slash("users", "someone", "sample") + "/", slash("opt", "harvey-sample") + "/", slash("private", "var", "x") + "/", slash("tmp", "harvey") + "/", slash("harvey", "tmp") + "/", slash("home", "x") + "/"]) {
      expect(refused(value), value).toMatch(/is a machine root or lies under one/);
    }
    // Above one: it would shelter the per-user temporary directories or a CI workspace.
    expect(refused(slash("var") + "/")).toContain("lies above the machine root(s) /var/folders/, /var/tmp/");
    expect(refused(slash("github") + "/")).toContain("lies above the machine root(s) /github/workspace/");
    // A climb, and shapes that are not a plain directory prefix.
    expect(refused(slash("harvey-sample", "..") + "/")).toContain("has a . or .. segment");
    expect(refused(slash("harvey-sample", ".", "x") + "/")).toContain("has a . or .. segment");
    for (const odd of ["/", "harvey-sample/", slash("harvey-sample"), slash("harvey%2fsample") + "/", slash("harvey:sample") + "/", slash("harvey-sample") + "//"]) expect(refused(odd), odd).toContain("is not a plain directory prefix");
    // A plain root outside every machine root, one or more segments deep.
    expect(neutralRootProblems(slash("harvey-sample") + "/")).toEqual([]);
    expect(neutralRootProblems(slash("harvey", "sample") + "/")).toEqual([]);
    // A system directory or a parent of mounted homes, in any letter case (168-R1-4, 168-S1-3).
    for (const name of ["usr", "etc", "run", "proc", "nix", "media", "Library", "System", "cygdrive", "net", "Servers", "afs", "BIN"]) {
      expect(refused(slash(name) + "/"), name).toMatch(/a system directory or a parent of mounted homes|is a machine root or lies under one|lies above the machine root/);
    }
    // The operator ruled a fixed path: the manifest names NEUTRAL_ROOT or nothing; any other value, a plain one included, is refused and exempts nothing.
    expect(NEUTRAL_ROOT).toBe(slash("harvey-sample") + "/");
    expect(neutralRootProblems(NEUTRAL_ROOT)).toEqual([]);
    for (const value of [slash("usr") + "/", slash("etc") + "/", slash("run") + "/", slash("proc") + "/", slash("harvey", "sample") + "/", slash("harvey-sample", "work") + "/", slash("HARVEY-SAMPLE") + "/", "C:/"]) {
      expect(pathRuleProblems({ ...manifest, neutralRoot: value }, evidence.appContains).join("\n"), value).toContain(`neutralRoot: ${JSON.stringify(value)} is not the fixed neutral root ${NEUTRAL_ROOT}`);
      expect(pathRulesOf({ ...manifest, neutralRoot: value }, { neutralRoot: value }), value).not.toHaveProperty("neutralRoot");
    }
    // A refused root exempts nothing while the manifest check names it.
    const tmpRoot = slash("tmp", "harvey") + "/";
    expect(pathRulesOf({ ...manifest, neutralRoot: tmpRoot })).not.toHaveProperty("neutralRoot");
    expect(machinePaths(`${tmpRoot}x`, pathRulesOf({ ...manifest, neutralRoot: tmpRoot }))).toContain("system temporary directory");
    expect(problems({ ...manifest, neutralRoot: tmpRoot }).join("\n")).toContain(`neutralRoot: ${JSON.stringify(tmpRoot)} is a machine root or lies under one`);
  });

  it("allows a path under the neutral root only as the root or the root and plain segments: no climb, encoding, variable or list rides on it", () => {
    const root = NEUTRAL_ROOT;
    // The rules of a capture that records the root: layers 1 and 3. Layer 1 reads a path under the root as any other (168-S1-3).
    const neutral = pathRulesOf(manifest, { neutralRoot: root });
    // The exact root, with or without its separator, and plain segments under it, a dotted file, a hidden directory and a package scope among them.
    for (const text of [slash("harvey-sample"), root, `${root}scratch/temporary/x`, `in ${root}user-home/.npm/_cacache.`, `"${root}node_modules/@types/node"`, `${root}scratch/a.ts:12`, `(${root}x) and ${root}y`]) {
      expect(machinePaths(text, neutral), text).toEqual([]);
    }
    // A literal that climbs out, by a parent or a current segment, plain or percent-encoded, is read whole, and its machine root is found.
    for (const text of [`${root}../Users/x`, `${root}tmp/../x`, `${root}./tmp/x`, `${root}scratch/../../home/x`, `${root}%2e%2e/Users/x`, `${root}%2e%2e%2fUsers%2fx`, `${root}x/..`.replace("x/..", "tmp/..")]) {
      expect(machinePaths(text, neutral).length, text).toBeGreaterThan(0);
    }
    // Layer 1 reads a path under the root as it reads any other (168-S1-3): a machine root's name under the root is still refused.
    expect(machinePaths(`${root}work/tmp/x`, neutral)).toContain("system temporary directory");
    expect(machinePaths(`${root}net/Users/acct`, neutral)).toContain("macOS user home");
    // A path that opens with a dot segment, and a backslash climb after the root (168-R1-3).
    for (const text of [`cat ${slash(".", "etc", "shadow")}`, `cwd=${slash("..", "..", "usr", "local", "bin")}`, `${root}x${["", "..", "..", "etc", "passwd"].join("\\")}`, `${root}x${["", "..", "..", "bin"].join("\\")}`]) {
      expect(machinePaths(text, neutral), text).toContain(OUTSIDE_NEUTRAL_ROOT);
    }
    // A colon ends the match: a PATH list riding on the end is read on its own, and a line number is not a path.
    expect(machinePaths(`${root}bin:${slash("Users", "me", "bin")}`, neutral)).toContain("macOS user home");
    expect(machinePaths(`${root}bin:${slash("home", "me")}`, neutral)).toContain("Linux user home");
    expect(machinePaths(`${root}bin:${root}scratch`, neutral)).toEqual([]);
    // A tilde, a variable, a plus or an at sign that does not open a package scope is not a plain segment.
    expect(machinePaths(`${root}~/x`, neutral)).toContain("tilde home");
    expect(machinePaths(`${root}$HOME/x`, neutral)).toContain("home variable");
    expect(machinePaths(`${root}x@/Users/y`, neutral)).toContain("macOS user home");
    expect(machinePaths(`${root}x+/tmp/y`, neutral)).toContain("system temporary directory");
    // Beside the root, another letter case of it, and a home in another letter case (168-S1-2).
    for (const text of [slash("harvey-samplex", "scratch", "acct"), slash("HARVEY-SAMPLE", "work"), slash("Harvey-Sample", "x"), slash("users", "acct", "x"), slash("USERS", "acct", "x"), slash("Home", "acct", "x")]) {
      expect(machinePaths(text, neutral), text).toContain(OUTSIDE_NEUTRAL_ROOT);
    }
    // Beside the root, or under a home that holds a directory of the same name.
    expect(machinePaths(slash("harvey-sample-x", "tmp", "y"), neutral)).toContain("system temporary directory");
    expect(machinePaths(`${slash("Users", "x")}${root}y`, neutral)).toContain("macOS user home");
  });

  // Operator ruling 2026-12-18 on GitLab#3118: once the root is set, every absolute filesystem path outside it is refused; routes and URL paths pass.
  it("refuses every filesystem path outside the neutral root in a capture taken under it, and lets routes, URL paths and the root's own paths through", () => {
    const root = manifest.neutralRoot!;
    const strict = pathRulesOf(manifest, { neutralRoot: root });
    expect(strict.outsideRootRefused).toBe(true);
    // A system path outside the root wherever it stands, encoded or escaped, a PATH list's entry after a colon, and a literal that climbs out of the root.
    for (const text of [slash("bin", "sh"), `reads ${slash("etc", "passwd")}`, slash("usr", "local", "bin", "node"), `(${slash("var", "lib", "app")})`, `${root}bin:${slash("usr", "bin")}`,
      slash("run", "secrets", "k"), slash("proc", "self", "environ"), slash("net", "host", "data"), slash("afs", "cell", "user"), slash("cygdrive", "c", "work"), slash("Servers", "host", "x"), slash("gnu", "store", "x"), `${root}../etc/x`, `${root}scratch/../../etc`, slash("etc", "passwd").replace(/\//g, "%2F"), slash("etc", "passwd").replace(/\//g, "\\/")]) {
      expect(machinePaths(text, strict), text).toContain(OUTSIDE_NEUTRAL_ROOT);
    }
    // Routes, URL paths, a regular expression, closing tags, a JSON pointer, and the root's own paths.
    for (const text of ["/api/spin", "/rest/v1/tasks", "/storage/v1/object/public/attachments/<path>", "/_next/static/chunks/a.js", "https://example.test/etc/passwd", "http://127.0.0.1:<port>/api/admin/metrics",
      "app/etc/page.tsx", "Route path matches /debug|seed|admin|api\\/dev/", "</body></html>", "/.../g", "/scripts/build", "/app", "latency.p95Ms@GET /api/public (warmup)",
      `${root}work/scratch/temporary/x`, `${root}toolchain/bin`, `${root}toolchain/bin:${root}toolchain/tools/bin`]) {
      expect(machinePaths(text, strict), text).toEqual([]);
    }
    // A route segment or relative path holding a generic word is not a filesystem path to this rule; layer 1's reading of such a word is GitLab#3130's.
    for (const text of ["/api/tmp/run", "/api/var/x", "src/runner/tmp/x.ts", "lib/etc/x.ts"]) expect(machinePaths(text, strict), text).not.toContain(OUTSIDE_NEUTRAL_ROOT);
    // A path of the app's own planted source passes as the exact literal the manifest names, and only then.
    expect(machinePaths(slash("tmp", "repo"), strict)).toEqual([]);
    expect(machinePaths(slash("tmp", "repo", "x"), strict)).toContain(OUTSIDE_NEUTRAL_ROOT);
    expect(machinePaths(`(${slash("var", "data", "uploads")})`, strict)).toEqual([]);
    expect(machinePaths(slash("var", "data", "uploads", "x"), strict)).toContain(OUTSIDE_NEUTRAL_ROOT);
    // With no root declared, or for a capture taken before it was (the committed one), layers 1 and 2 are the whole rule: a system path passes.
    expect(pathRulesOf({ ...manifest, neutralRoot: undefined }, { neutralRoot: root })).not.toHaveProperty("outsideRootRefused");
    expect(pathRulesOf(manifest, capture)).not.toHaveProperty("outsideRootRefused");
    expect(machinePaths(slash("bin", "sh"), pathRulesOf(manifest, capture))).toEqual([]);
  });

  it("records the root a capture is taken under, holds that capture and its document to the rule, and takes no capture outside a declared root", () => {
    const root = manifest.neutralRoot!;
    const audited = `${root}work/tideboard`;
    const under = (doc: FindingsDocument) => ({ ...doc, auditContext: { ...doc.auditContext!, target: { ...doc.auditContext!.target, id: audited } } }) as FindingsDocument;
    expect(captureSample(bare, under(run({})), { ...source, targetDir: audited }).neutralRoot).toBe(root);
    expect(captureSample(bare, run({}), source)).not.toHaveProperty("neutralRoot");
    // The committed rows quote the app's planted upload folder and a scanner's example of a system file: refused in a capture taken under the root, in the capture and in the document.
    const taken = { ...capture, neutralRoot: root } as SampleCapture;
    const found = problems(manifest, taken);
    expect(found.some((p) => /^capture\.rows\[\d+\]\.finding\.\w+: the capture carries a local filesystem path/.test(p))).toBe(true);
    expect(found.some((p) => /^sample\.findings\.findings\[\d+\]\.\w+: public text carries a local filesystem path/.test(p))).toBe(true);
    expect(problems(manifest, capture).filter((p) => p.includes("filesystem path"))).toEqual([]);
    expect(writeCapture(manifest, taken, evidence, () => { throw new Error("written"); })?.problems.join("\n")).toContain("local filesystem path");
    // A capture taken under another root than the manifest declares is refused.
    expect(problems(manifest, { ...capture, neutralRoot: "/other-root/" } as SampleCapture).join("\n")).toContain("it was taken under the neutral root /other-root/");
    // The capture command's own check: under the root, or no root declared.
    expect(neutralCaptureProblems(manifest, audited)).toEqual([]);
    expect(neutralCaptureProblems(manifest, root.slice(0, -1))).toEqual([]);
    for (const dir of ["/audited/tideboard", slash("Users", "x", "tideboard"), `${root}../tideboard`, `${root.slice(0, -1)}-x/tideboard`]) expect(neutralCaptureProblems(manifest, dir).join("\n"), dir).toContain("is not under it");
    expect(neutralCaptureProblems({ ...manifest, neutralRoot: undefined }, "/audited/tideboard")).toEqual([]);
  });

  it("refuses at capture any string holding a path this machine used, records none of them, and names only the field and the length", () => {
    const home = mkdtempSync(join(tmpdir(), "harvey-own-"));
    const work = mkdtempSync(join(tmpdir(), "harvey-work-"));
    try {
      const withEvidence = (value: string) => {
        const doc = run({});
        doc.findings = capture.rows.map((row, i) => (i === 3 ? { ...row.finding, evidence: `${row.finding.evidence} see ${value}` } : row.finding));
        return doc;
      };
      const rules = { ...source, localPaths: [home, work] };
      expect(() => captureSample(bare, withEvidence(`${home}/cache/x`), rules)).toThrow(/rows\[\d+\]\.finding\.evidence: the capture carries a path of the machine that ran the audit \(a string of \d+ characters\)/);
      let message = "";
      try { captureSample(bare, withEvidence(`${work}/y`), rules); } catch (error) { message = (error as Error).message; }
      expect(message).not.toContain(work);
      // The audited copy is rewritten to the app's own path before the check, a text that names none of them passes, and a path too short to tell is not read.
      expect(() => captureSample(bare, withEvidence("a note with a /plain/slash"), { ...rules, localPaths: [...rules.localPaths, "/a/"] })).not.toThrow();
      const audited = captureSample(bare, withEvidence("/audited/tideboard/lib/x.ts"), { ...rules, localPaths: [...rules.localPaths, "/audited/tideboard"] });
      expect(JSON.stringify(audited)).not.toContain("/audited/tideboard");
      // With no local paths given nothing is checked here (the public-text check still runs on the capture).
      expect(() => captureSample(bare, withEvidence(`${home}/x`), source)).not.toThrow();
    } finally { rmSync(home, { recursive: true, force: true }); rmSync(work, { recursive: true, force: true }); }
  });

  it("re-captures a run whose ledger has route ids and writes it, where a path rule that reads every slash would refuse it", () => {
    const ids = ["latency.p95Ms@GET /api/public (warmup)", "latency.p95Ms@GET /api/billing/invoice (steady)"];
    const rows = [
      { id: "M5-DUPLICATE", disposition: "deduped", count: 98, reason: "A byte-identical repeat of a finding the run delivered once.", modules: ["M5"] },
      ...ids.map((id) => ({ id, disposition: "within-budget", count: 5, reason: `Inside the stated budget. Declared on M7CAP-SCOPE-00 at ${id.split("@")[1]!.replace(" (warmup)", "").replace(" (steady)", "")} - by capacity.`, modules: ["M7"] })),
    ];
    const ledger = { ...conservation, produced: 381 + 98 + 10, delivered: 381, deliveredFromProduced: 381, deduped: 98, withinBudget: 10, rows };
    const recaptured = captureSample(bare, { ...run({}), conservation: ledger } as unknown as FindingsDocument, source);
    expect(capturePublicProblems(recaptured, evidence.clientIdentities, pathRulesOf(manifest))).toEqual([]);
    expect(problems(manifest, recaptured).filter((p) => p.includes("filesystem path"))).toEqual([]);
    expect(recaptured.conservation!.rows.map((row) => row.id)).toEqual(expect.arrayContaining(ids));
  });

  // GitLab#3118 round 1 (168-R1-1, 168-S1-1): only a capture that records the declared root may carry a measured block; any other is refused, as on main.
  const sortedKeys = (value: unknown): unknown => Array.isArray(value) ? value.map(sortedKeys)
    : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortedKeys((value as Record<string, unknown>)[key])])) : value;
  /** The committed capture taken under the root: its one row whose wording names a system file (a scanner's example) reworded, and re-digested. */
  const underRoot = (readinessBlock: unknown): SampleCapture => {
    const c = clone(capture) as SampleCapture;
    for (const row of c.rows.filter((r) => r.finding.impact.includes(slash("etc", "passwd")))) {
      row.finding.impact = row.finding.impact.replace(` ${slash("etc", "passwd")} or`, "");
      row.sha256 = sha256(JSON.stringify(sortedKeys(row.finding)));
    }
    return { ...c, neutralRoot: NEUTRAL_ROOT, readiness: readinessBlock } as unknown as SampleCapture;
  };
  /**
   * A sealed readiness block of a run under the root, built here by Harvey's own producers and sealed by them (GitLab#3118 round 2, item 3): the sample
   * app's plan, a source sentinel and every identifier synthetic (zeroed digests, a fixed date, an image, container and lease of repeated digits), and
   * an install stage that ran and wrote `stdout` and `stderr`. No value of a real run is in it.
   */
  const sealedUnderRoot = (stdout = "", stderr = ""): Record<string, unknown> => {
    const at = "2000-01-01T00:00:00.000Z";
    const stream = (text: string) => ({ bytes: Buffer.byteLength(text), sha256: sha256(text), head: text, tail: "", headBytes: Buffer.byteLength(text), tailBytes: 0, omittedBytes: 0, truncated: false, redactionTruncated: false, complete: true });
    const plan = discoverReadinessPlan(fileURLToPath(new URL("targets/sample-app", ROOT)));
    const source = { schemaVersion: 1 as const, sourceRoot: `${NEUTRAL_ROOT}work/tideboard`, contentSha256: "c".repeat(64), entries: 1, bytes: 1, git: { status: "absent" as const } };
    const binding = bindReadinessPlanV1(plan, source);
    const evidence = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
    const install = plan.stages.find((stage) => stage.kind === "install" && stage.assessment === "planned")!;
    if (install.assessment !== "planned") throw new Error("the sample app plans an install");
    const request = { bin: install.command.bin, args: Object.freeze([...install.command.args]), cwd: `${NEUTRAL_ROOT}work/scratch/readiness/harvey-readiness-synthetic/target`, shell: false as const };
    Object.defineProperty(request, "env", { value: Object.freeze({ PATH: `${NEUTRAL_ROOT}toolchain/bin` }), enumerable: false });
    const authority = { stageId: install.id, decision: "allowed", effect: "target-install", source: "synthetic block", reasonCode: "authorized", reason: "Synthetic.", falsifier: "Synthetic.", requiredEnvNames: [], approvedEnvNames: [], lifecycle: [] };
    const admitted = { status: "admitted", stageId: install.id, request: Object.freeze(request), authority } as unknown as Parameters<typeof prepareReadinessSpawn>[1];
    prepareReadinessSpawn(evidence, admitted);
    const containment = {
      kind: "docker-pid-namespace", imageId: `sha256:${"0".repeat(64)}`, containerId: "1".repeat(64), leaseName: `harvey-readiness-${"2".repeat(32)}`, runtimeVersion: "0.0.0", apiVersion: "1.44",
      namespace: "terminated", targetWork: "begun", terminalObservation: { at, running: false, pid: 0 }, metadata: "verified", cleanup: "removed", isolationVerified: true,
      isolation: { privatePidNamespace: true, network: "none", noNewPrivileges: true, capDrop: "ALL", observerCapabilities: ["SETUID", "SETGID"], targetUid: 1000, targetGid: 1000, mountScope: "disposable-root-only", rootfs: "private-writable-overlay" },
      targetIdentity: { uid: 1000, gid: 1000, capEff: "0000000000000000", noNewPrivileges: true }, observerNodeVersion: "v0.0.0",
    };
    const process = { state: "exited", succeeded: true, pid: 2, queuedAt: at, startedAt: at, spawnedAt: at, firstByteAt: at, endedAt: at, queueDurationMs: 0, durationMs: 0, fromFirstByteMs: 0,
      exit: { at, code: 0, signal: null }, close: { at, code: 0, signal: null }, errors: [], termination: { reason: null, attempts: [], tree: "absent", stdioForcedClosed: false },
      stdout: stream(stdout), stderr: stream(stderr), containment } as unknown as Parameters<typeof createReadinessProcessReceipt>[2];
    const limits = { timeoutMs: 1000, killGraceMs: 100, closeGraceMs: 100, headBytes: 4096, tailBytes: 4096 };
    const receipts = plan.stages.map((stage) => stage.id === install.id ? createReadinessProcessReceipt(evidence, admitted, process, limits)
      : createReadinessNotAssessedReceipt(evidence, stage.id, { reasonCode: "synthetic-not-run", reason: "Not run in this synthetic block.", provenance: ["synthetic block"], falsifier: "Run the stage." }));
    const cleanup = { status: "passed" as const, root: `${NEUTRAL_ROOT}work/scratch/readiness/harvey-readiness-synthetic`, startedAt: at, endedAt: at, durationMs: 0, removal: { status: "removed" as const }, source: { status: "passed" as const, before: source, after: source } };
    const execution = closeReadinessExecutionV1(evidence, { binding, receipts, cleanup });
    const artifacts = createReadinessArtifactsV1(evidence, { binding, execution });
    return assembleReadinessDelivery({
      artifacts: { descriptorJson: artifacts.descriptorJson, executionJson: artifacts.executionJson },
      bindings: { descriptorSha256: artifacts.descriptorSha256, executionSha256: artifacts.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: source.contentSha256 },
    }) as unknown as Record<string, unknown>;
  };

  it("refuses an available readiness block or an assessed bundle unless the capture records the declared root, and accepts one that does", () => {
    const available = { ...capture, readiness: { ...readiness, state: "available" } } as unknown as SampleCapture;
    const assessed = { ...capture, builtBundle: companionOf("SEC-BUILT-a1") } as unknown as SampleCapture;
    // No root recorded: refused at generate, pdf and check (each runs `generation`) and at capture (`writeCapture`), and nothing is written.
    for (const [what, c, refusal] of [["readiness", available, "Audit Readiness block is available"], ["bundle", assessed, "built-bundle evidence is assessed"]] as const) {
      const attempt = generation(manifest, c, evidence);
      expect("problems" in attempt && attempt.problems.join("\n"), what).toContain(`capture: the run's ${refusal}, and the capture does not record the neutral root ${NEUTRAL_ROOT}`);
      expect(writeCapture(manifest, c, evidence, () => { throw new Error("written"); })?.verdict, what).toContain("nothing was written");
    }
    // The real sealed block of a run under the root: refused with no root recorded or another one, accepted with the declared root.
    const sealed = sealedUnderRoot();
    expect(sealed.state).toBe("available");
    const noRoot = { ...underRoot(sealed), neutralRoot: undefined } as SampleCapture;
    expect(problems(manifest, noRoot).join("\n")).toContain("Audit Readiness block is available, and the capture does not record the neutral root");
    expect(problems(manifest, { ...underRoot(sealed), neutralRoot: "/other-root/" } as SampleCapture).join("\n")).toContain("it was taken under the neutral root /other-root/");
    expect(problems(manifest, { ...underRoot(sealed), neutralRoot: "/other-root/" } as SampleCapture).join("\n")).toContain("Audit Readiness block is available, and the capture does not record");
    const accepted = generation(manifest, underRoot(sealed), evidence);
    expect("problems" in accepted ? accepted.problems : []).toEqual([]);
    // A manifest naming no root, or another one, leaves even that capture refused.
    expect(problems({ ...manifest, neutralRoot: undefined }, underRoot(sealed)).join("\n")).toContain("Audit Readiness block is available");
  });

  it("reads a sealed block by its structure: every path field under the root, a pointer field not a path, JSON text field by field, any other slash-led token a path", () => {
    const sealed = sealedUnderRoot();
    const strict = pathRulesOf(manifest, { neutralRoot: NEUTRAL_ROOT });
    expect(capturePublicProblems(underRoot(sealed), [], strict)).toEqual([]);
    // Its pointer fields hold package.json pointers (`/scripts/build`), which are not paths; its path fields are under the root.
    const text = JSON.stringify(sealed);
    expect(text).toContain(`"pointer":${JSON.stringify(slash("scripts", "build"))}`);
    expect(text).toContain(`"sourceRoot":${JSON.stringify(`${NEUTRAL_ROOT}work/tideboard`)}`);
    // The reviewers' shapes, each planted in one field: a path field, a search-path entry, a free-text field and a field inside the sealed JSON text.
    const shapes = [slash("net", "host", "data"), slash("scratch", "acct", "x"), slash("data", "acct", "x"), slash("afs", "cell", "user", "acct"), slash("codebuild", "output", "src"),
      slash("drone", "src"), slash("azp", "_work", "1"), slash("users", "acct", "x"), slash("USERS", "acct", "x"), slash("Home", "acct"), slash("harvey-samplex", "scratch", "acct"),
      slash("HARVEY-SAMPLE", "work"), `${NEUTRAL_ROOT}work/../../etc`, `${NEUTRAL_ROOT}x${["", "..", "etc"].join("\\")}`, slash(".", "etc")];
    /** The fields of the sealed block the shapes are planted in. */
    interface Block { status: string; descriptor: { source: { sourceRoot: string } }; execution: { stages: { command?: { args: string[] }; toolchain?: { searchPath: string[] }; provenance: { pointer?: string }[]; diagnostic?: { reason: string } }[]; cleanup: { root: string } }; artifacts: { executionJson: string; descriptorJson: string } }
    // Each case reads the block alone: the rest of the capture is the committed one, checked once above.
    const blockProblems = (block: unknown) => capturePublicProblems({ readiness: block } as unknown as SampleCapture, [], strict);
    const planted = (edit: (block: Block) => void) => { const block = clone(sealed) as unknown as Block; edit(block); return blockProblems(block).join("\n"); };
    for (const shape of shapes) {
      expect(planted((b) => { b.descriptor.source.sourceRoot = shape; }), `sourceRoot ${shape}`).toContain("capture.readiness.descriptor.source.sourceRoot: the capture carries a local filesystem path");
      expect(planted((b) => { b.execution.stages.find((s) => s.toolchain)!.toolchain!.searchPath.push(shape); }), `searchPath ${shape}`).toMatch(/capture\.readiness\.execution\.stages\[\d+\]\.toolchain\.searchPath\[\d+\]: the capture carries a local filesystem path/);
      expect(planted((b) => { b.execution.stages[0]!.diagnostic = { ...b.execution.stages[0]!.diagnostic, reason: `see ${shape} here` }; }), `free text ${shape}`).toContain("capture.readiness.execution.stages[0].diagnostic.reason: the capture carries a local filesystem path");
      expect(planted((b) => { const inner = JSON.parse(b.artifacts.executionJson); inner.source.sourceRoot = shape; b.artifacts.executionJson = JSON.stringify(inner); }), `json ${shape}`).toContain("capture.readiness.artifacts.executionJson: the capture carries a local filesystem path");
    }
    // Round 2 (168-S2-1): a path glued to an option, an at sign or a plus, a double encoding, a drive-relative form and a relative climb, in every free field
    // (the block's status, a stage's argument, a stage's reason, a reason inside the sealed descriptor text) and in a stage's output.
    const glued = [`-I${slash("scratch", "acct", "include")}`, `-L${slash("usr", "local", "lib")}`, `-I${slash("users", "acct", "x")}`, `-L${slash("net", "host", "lib")}`, `npm@${slash("scratch", "acct")}`,
      `x+${slash("scratch", "acct")}`, ["", "Users", "acct", "x"].join("%252F"), ["x", "home", "acct"].join("%252F"), ["D:scratch", "acct"].join("\\"), ["..", "..", "scratch", "acct"].join("/")];
    for (const shape of glued) {
      expect(planted((b) => { b.status = shape; }), `status ${shape}`).toContain("capture.readiness.status: the capture carries a local filesystem path");
      expect(planted((b) => { b.execution.stages.find((s) => s.command)!.command!.args.push(shape); }), `argument ${shape}`).toMatch(/capture\.readiness\.execution\.stages\[\d+\]\.command\.args\[\d+\]: the capture carries a local filesystem path/);
      expect(planted((b) => { b.execution.stages[0]!.diagnostic = { ...b.execution.stages[0]!.diagnostic, reason: `see ${shape} here` }; }), `reason ${shape}`).toContain("capture.readiness.execution.stages[0].diagnostic.reason: the capture carries a local filesystem path");
      expect(planted((b) => { const inner = JSON.parse(b.artifacts.descriptorJson) as { stages: { reason?: string }[] }; inner.stages.find((s) => s.reason)!.reason = `see ${shape}`; b.artifacts.descriptorJson = JSON.stringify(inner); }), `descriptor ${shape}`).toContain("capture.readiness.artifacts.descriptorJson: the capture carries a local filesystem path");
      expect(blockProblems(sealedUnderRoot(`cc ${shape} -o out\n`)).join("\n"), `stdout ${shape}`).toMatch(/capture\.readiness\.execution\.stages\[\d+\]\.execution\.process\.stdout\.head: the block's stage output holds text the public sample does not publish yet \(a string of \d+ characters; GitLab#3134\)/);
    }
    // Stage output that is one whole JSON value is not read by its own keys (168-S3-1): a key named pointer holding an absolute path outside the root,
    // and a relative path with an account in it under another key or in an array, at the top and nested two levels, are refused in stdout and stderr.
    const json = [{ pointer: slash("scratch", "acct", "x") }, { result: { pointer: slash("scratch", "acct", "x") } }, { result: { report: { pointer: `-I${slash("scratch", "acct")}` } } },
      { file: ["home", "acct", "x"].join("/") }, { result: { files: [["home", "acct", "x"].join("/")] } }, [["home", "acct", "x"].join("/")], [[["home", "acct", "x"].join("/")]]];
    for (const value of json) {
      const text = JSON.stringify(value);
      expect(blockProblems(sealedUnderRoot(text)).join("\n"), `stdout ${text}`).toMatch(/stdout\.head: the block's stage output holds text the public sample does not publish yet/);
      expect(blockProblems(sealedUnderRoot("", text)).join("\n"), `stderr ${text}`).toMatch(/stderr\.head: the block's stage output holds text the public sample does not publish yet/);
    }
    // The block's own pointer fields, at their schema positions in the block and in its artifacts' JSON, still pass.
    expect(JSON.stringify(sealed)).toMatch(/"provenance":\[\{[^\]]*"pointer":"\/scripts\/build"/);
    expect(blockProblems(sealed)).toEqual([]);
    // Stage output that passes: none, plain words, and a plain path under the root; a relative path, which passes in other free fields, does not.
    for (const output of ["", "added 412 packages in 3s\n", `compiled ${NEUTRAL_ROOT}work/tideboard/app/page.tsx\n`]) expect(blockProblems(sealedUnderRoot(output)), output).toEqual([]);
    expect(blockProblems(sealedUnderRoot("compiled app/page.tsx\n")).join("\n")).toContain("stage output holds text the public sample does not publish yet");
    expect(planted((b) => { b.execution.stages[0]!.diagnostic = { ...b.execution.stages[0]!.diagnostic, reason: "see app/page.tsx here" }; })).toBe("");
    // A pointer field is not read as a path; the same text in a path field is.
    expect(planted((b) => { b.execution.stages.find((s) => s.provenance.length)!.provenance[0]!.pointer = slash("scripts", "anything"); })).toBe("");
    expect(planted((b) => { b.execution.cleanup.root = slash("scripts", "anything"); })).toContain("capture.readiness.execution.cleanup.root: the capture carries a local filesystem path");
    // The root itself and a plain path under it pass in a path field; the same block carries none of this when the capture records no root, since it is refused whole.
    expect(planted((b) => { b.execution.cleanup.root = `${NEUTRAL_ROOT}work/scratch/readiness/x`; })).toBe("");
  });

  // GitLab#3214: a package script's raw text is the audited manifest's own line, so a plain relative path in it is allowed, and nothing else that holds a slash is.
  it("reads a script's raw text as the manifest's own line: a plain relative path passes, every other path shape, a URL and a control character are refused", () => {
    const sealed = sealedUnderRoot();
    const strict = pathRulesOf(manifest, { neutralRoot: NEUTRAL_ROOT });
    const blockProblems = (block: unknown) => capturePublicProblems({ readiness: block } as unknown as SampleCapture, [], strict);
    /** The block with every script's raw text, in its fields and in the JSON text of its artifacts, replaced by `script`. */
    const withScript = (script: string): unknown => {
      const set = (value: unknown): void => {
        if (Array.isArray(value)) { value.forEach(set); return; }
        if (typeof value !== "object" || value === null) return;
        const record = value as Record<string, unknown>;
        for (const [key, inner] of Object.entries(record)) {
          if (key === "rawScript") record[key] = script;
          else if ((key === "descriptorJson" || key === "executionJson") && typeof inner === "string") { const parsed: unknown = JSON.parse(inner); set(parsed); record[key] = JSON.stringify(parsed); }
          else set(inner);
        }
      };
      const block = clone(sealed);
      set(block);
      return block;
    };
    // The sample's own scripts are in the block as the plan holds them and pass; a codegen script that names a file in the tree is among the rows below.
    expect(JSON.stringify(sealed)).toMatch(/"rawScript":"[^"]+"/);
    expect(blockProblems(sealed)).toEqual([]);
    for (const script of ["node scripts/generate-db-types.mjs", "node scripts/a.mjs scripts/b.mjs", "eslint .", "next build", "tsc --noEmit", `node ${NEUTRAL_ROOT}work/tideboard/scripts/x.mjs`]) {
      expect(blockProblems(withScript(script)), script).toEqual([]);
    }
    const refused = [
      slash("etc", "x.mjs"), `node ${slash("etc", "x.mjs")}`, `node ${slash("scratch", "acct", "x.mjs")}`, `node ${slash("harvey-samplex", "x.mjs")}`, "node ../x.mjs", "node scripts/../../x.mjs", "node scripts/./x.mjs",
      "node ./x.mjs", "node ~/x.mjs", "node ~acct/x.mjs", "node $HOME/x.mjs", "node ${HOME}/x.mjs", "node C:\\x.mjs", "node C:x.mjs", "node C:/x.mjs", "node \\\\host\\share\\x.mjs", "node scripts\\x.mjs",
      `curl ${["https:", "", "host", "x.sh"].join("/")}`, `node ${["file:", "", "", "etc", "x"].join("/")}`, "node scripts//x.mjs", "node -r/usr/x.cjs", "node --require=scripts/x.cjs",
      // Encoded: a slash, a backslash and a percent sign, once and more than once, and an encoded dot.
      "node %2fetc%2fx.mjs", "node ..%2f..%2fetc%2fx.mjs", "node ..%252f..%252fx.mjs", "node scripts%5c..%5cx.mjs", "node %2e%2e/x.mjs", "node scripts/%2e%2e/x.mjs", "node scripts/x%00.mjs",
      // Control characters: NUL, newline, tab, an escape and a C1 control, with and without a slash.
      "node scripts/x.mjs\u0000", "node\u0000 x", "eslint .\nnode /etc/x", "eslint .\tx", "eslint .\u001b[31m", "eslint .\u0085x"];
    for (const script of refused) {
      expect(blockProblems(withScript(script)).join("\n"), JSON.stringify(script)).toMatch(/\.rawScript: the capture carries a local filesystem path/);
    }
    // The rest of the block is as strict as before: stage output with the same relative path is still refused, and a script is not read as JSON.
    expect(blockProblems(sealedUnderRoot("node scripts/generate-db-types.mjs\n")).join("\n")).toContain("stage output holds text the public sample does not publish yet");
    expect(blockProblems(withScript(JSON.stringify({ pointer: slash("scratch", "acct") }))).join("\n")).toMatch(/\.rawScript: the capture carries a local filesystem path/);
  });

  // A deliberate limit (168-R2-1): which stage output the sample may publish is decided on GitLab#3134 with a block whose stages ran (GitLab#3133).
  it("KNOWN LIMIT until GitLab#3134: refuses a block whose stages wrote realistic output, a registry URL, a route table and a stack frame under the root among it, and writes nothing", () => {
    const realistic = [
      `npm warn deprecated ldapjs@3.0.7: This package has been decomissioned. See ${["https:", "", "github.com", "ldapjs", "node-ldapjs"].join("/")}`,
      "Route (app)                Size     First Load JS",
      `┌ ○ ${slash("_not-found")}              0 B             0 kB`,
      `    at GET (${NEUTRAL_ROOT}work/tideboard/app/api/orders/[id]/route.ts:3:5)`,
      "AssertionError: expected 1 to be 2 // Object.is equality",
    ].join("\n");
    const written: string[] = [];
    const refused = writeCapture(manifest, underRoot(sealedUnderRoot(`${realistic}\n`)), evidence, (text) => { written.push(text); });
    expect(refused?.verdict).toContain("nothing was written");
    expect(refused?.problems.join("\n")).toMatch(/stdout\.head: the block's stage output holds text the public sample does not publish yet \(a string of \d+ characters; GitLab#3134\)/);
    expect(written).toEqual([]);
    // The same block with no output passes: the refusal is of the output alone.
    expect(capturePublicProblems(underRoot(sealedUnderRoot()), [], pathRulesOf(manifest, { neutralRoot: NEUTRAL_ROOT }))).toEqual([]);
  });

  it("carries both blocks as the run sealed them", () => {
    // Capture keeps both blocks byte for byte, the audited directory included, where it rewrites a finding's copy of it: a rewritten path breaks their seal.
    const sealed = { ...readiness, note: "/audited/tideboard/package.json" };
    const sealedBundle = { ...builtBundle, note: "/audited/tideboard/.next" };
    const doc = run({ readiness: sealed, builtBundle: sealedBundle });
    doc.findings = capture.rows.map((row, i) => (i === 3 ? { ...row.finding, evidence: `${row.finding.evidence} see /audited/tideboard/lib/x.ts` } : row.finding));
    const made = captureSample(bare, doc, source);
    expect(made.readiness).toEqual(sealed);
    expect(made.builtBundle).toEqual(sealedBundle);
    expect(made.rows[3]!.finding.evidence).toContain("see targets/sample-app/lib/x.ts");
    expect(JSON.stringify(made.rows)).not.toContain("/audited/tideboard");
  });

  it("holds every string of a ledger row to the path, tracker and credential checks and none to the shown-row check, and keeps a withheld kind's place out of it", () => {
    // The run writes an absorbed row's reason as "<reason> Declared on <finding id> at <place> - by <producer>" (src/conservation-ledger.ts).
    const absorbed = { ...conservation, rows: [{ ...conservation.rows[0]!, reason: "A repeat. Declared on M7-LIGHTHOUSE-NOTSHOWN at src/app/page.tsx - by lighthouse." }, conservation.rows[1]!] };
    const row = { ...capture, conservation: absorbed } as unknown as SampleCapture;
    expect(problems(manifest, row)).toEqual([]);
    // A row naming an id that is none of the run's is still text a reader sees, so a path or a tracker number in it is refused.
    const bad = clone(row) as unknown as Planted;
    bad.conservation.rows[0]!.reason = `Declared on M7-X at ${shapes["opt"]} - by ${planted.tracker}`;
    const found = problems(manifest, bad as unknown as SampleCapture).join("\n");
    expect(found).toContain("capture.conservation.rows[0].reason: the capture carries a local filesystem path");
    expect(found).toContain("capture.conservation.rows[0].reason: the capture carries an internal issue reference");
    // A kind the manifest withholds has its place listed once, under its module's coverage: a ledger line naming it is refused.
    const withheld = clone(row);
    const kind = withheld.kinds[0]!;
    kind.withheld = "A reason."; kind.location = "src/app/hidden-place.ts:4"; kind.places = ["src/app/hidden-place.ts:4"];
    withheld.conservation!.rows[0]!.reason = "A repeat. Declared on SEM-9 at src/app/hidden-place.ts:4 - by semgrep.";
    expect(problems(manifest, withheld).join("\n")).toContain("the ledger line names src/app/hidden-place.ts, the place of a kind the manifest withholds");
    withheld.conservation!.rows[0]!.reason = "A repeat. Declared on SEM-9 at src/app/other-place.ts:4 - by semgrep.";
    expect(problems(manifest, withheld).join("\n")).not.toContain("the ledger line names");
  });

  it("carries the one-per-kind count and the companion candidates separately to the page and to the method sentence, from the same words", () => {
    const withCompanion = { ...capture, builtBundle: companionOf("SEC-BUILT-a1", "SEC-BUILT-b2") } as unknown as SampleCapture;
    const out = sampleOutputs(manifest, withCompanion, evidence.key);
    const model = JSON.parse(out.findings) as FindingsDocument;
    expect(out.webModule).toContain(`"findingsShown": ${capture.rows.length},`);
    expect(out.webModule).toContain('"companionCandidates": 2');
    const source = { findingsShown: capture.rows.length, kindsInRun: capture.kinds.length, companionCandidates: 2 };
    expect(sampleHeadline(source)).toBe(`${capture.rows.length} findings, one of each of the run's ${capture.kinds.length} kinds, and 2 further built-client-asset candidates`);
    expect(sampleShownSentence(source)).toBe(`The ${capture.rows.length} below are one finding of each kind, and 2 further built-client-asset candidates`);
    expect(model.meta.methodology).toContain(`It also lists ${companionPhrase(2)}`);
    expect(companionPhrase(1)).toBe("1 further built-client-asset candidate");
    // The committed capture has none: the page data carries no new field, and the page's words are the ones it always had.
    expect(text(SAMPLE_FILES.webModule)).not.toContain("companionCandidates");
    expect(sampleHeadline(sampleSource)).toBe(`${sampleSource.findingsShown} findings, one of each of the run's ${sampleSource.kindsInRun} kinds`);
    expect(sampleShownSentence(sampleSource)).toBe(`The ${sampleSource.findingsShown} below are one finding of each kind`);
  });

  it("holds the mutation score as a whole number: a render printing 10.7 is not one of a document scoring 0.7", async () => {
    const withBlocks = { ...capture, ...full, conservation } as unknown as SampleCapture;
    const doc = JSON.parse(sampleOutputs(manifest, withBlocks, evidence.key).findings) as FindingsDocument;
    const textOf = async (d: FindingsDocument) => {
      const admitted = await admitStoredReport(clone(d));
      expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
      return buildHtml(admitted.data!, {}, { publicSample: true }).replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&quot;/g, '"');
    };
    const score = (d: FindingsDocument, value: number) => ({ ...d, testQuality: { ...d.testQuality!, mutationScore: value } }) as FindingsDocument;
    const mutation = (t: string, d: FindingsDocument) => pdfProblems(t, d).filter((p) => p.includes("mutation score"));
    const [low, high] = [score(doc, 0.7), score(doc, 10.7)];
    const [lowText, highText] = [await textOf(low), await textOf(high)];
    expect(mutation(lowText, low)).toEqual([]);
    expect(mutation(highText, high)).toEqual([]);
    // The stale render: 10.7 printed, 0.7 measured, and the reverse. A longer number ending in the score, or one it begins, is not the score.
    expect(mutation(highText, low)).toEqual(["the PDF does not carry the run's mutation score"]);
    expect(mutation(lowText, high)).toEqual(["the PDF does not carry the run's mutation score"]);
    expect(mutation(highText, score(doc, 0.7)).length).toBe(1);
    expect(mutation(await textOf(score(doc, 110.7)), high)).toEqual(["the PDF does not carry the run's mutation score"]);
  });
});

describe("a public sample's capped-table notes carry no tracker number, a client report's do (GitLab #3003)", () => {
  it("renders both capped-table notes without the number in public-sample mode, and with it by default", async () => {
    // The committed sample caps its action table; eleven more findings of one shape make the findings list roll that shape up as well.
    const model = document.findings.find((f) => ["confirmed", "actionable"].includes(f.assessment?.disposition ?? ""))!;
    const bulky = clone(document);
    for (let i = 0; i < 11; i += 1) bulky.findings.push({ ...clone(model), id: `${model.id}-copy${i}` });
    const admitted = await admitStoredReport(bulky);
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    const publicHtml = buildHtml(admitted.data!, {}, { publicSample: true });
    const clientHtml = buildHtml(admitted.data!);
    for (const html of [publicHtml, clientHtml]) {
      expect(html).toContain("more qualifying action(s) beyond this table's");
      expect(html).toContain("High-volume shapes are rolled up");
    }
    expect(publicHtml).not.toMatch(/(?:GitLab|GitHub) ?#\d{2,5}/);
    expect(clientHtml.match(/GitLab #547/g)).toHaveLength(2);
  });
});

describe("the renderer words a row note by its label (GitLab #3064)", () => {
  const rowsWith = (...notes: string[]) => [{ module: "M1", name: "Security", status: "ran", notes }] as never;
  const render = (...notes: string[]) => coverageSection(rowsWith(...notes), { outOfScope: "none" } as never);
  const SET_ASIDE = "Not offered as this sample's example: a kind at a place, 2 instance(s) in the run. Reason.";
  const WITHHELD = "Withheld from this sample: a kind (a place), 3 instance(s) in the run. Reason.";

  it("shows a set-aside or withheld note as written and keeps Method note on a genuine limit", () => {
    const html = render("A scan reads source, not a running app.", SET_ASIDE, WITHHELD);
    expect(html).toContain('<span class="cov-note"><b>Method note:</b> A scan reads source, not a running app.</span>');
    expect(html).toContain(`<span class="cov-note">${SET_ASIDE}</span>`);
    expect(html).toContain(`<span class="cov-note">${WITHHELD}</span>`);
    expect(html).not.toContain("Method note:</b> Not offered");
    expect(html).not.toContain("Method note:</b> Withheld");
  });

  it("renders the committed sample's own set-aside and withheld notes as written, and only the capture's limits as method notes", async () => {
    const admitted = await admitStoredReport(clone(document));
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    const html = buildHtml(admitted.data!, {}, { publicSample: true });
    const labelled = (document.coverage ?? []).flatMap((row) => row.notes ?? []).filter((note) => LABELLED_NOTE_PREFIXES.some((prefix) => note.startsWith(prefix)));
    expect(labelled.some((note) => note.startsWith("Not offered as this sample's example: "))).toBe(true);
    for (const note of labelled) {
      const escaped = note.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
      expect(html, note).not.toContain(`<b>Method note:</b> ${escaped}`);
      expect(html, note).toContain(`<span class="cov-note">${escaped}</span>`);
    }
    expect(html).toContain("<b>Method note:</b>");
  });

  it("refuses a committed PDF whose text still labels a set-aside or notice note a method note", () => {
    const labelled = (document.coverage ?? []).flatMap((row) => row.notes ?? []).find((note) => LABELLED_NOTE_PREFIXES.some((prefix) => note.startsWith(prefix)))!;
    expect(labelled).toBeDefined();
    expect(pdfProblems(labelled, document).filter((p) => p.includes('"Method note:"'))).toEqual([]);
    expect(pdfProblems(`Method note: ${labelled}`, document).filter((p) => p.includes('"Method note:"'))).toHaveLength(1);
  });

  it("renders an ordinary engagement note exactly as before", () => {
    const note = "Static analysis does not establish runtime behaviour.";
    expect(render(note)).toContain(`<span class="cov-note"><b>Method note:</b> ${note}</span>`);
    // A note that only mentions a label is still a method note.
    const mention = "This sample's example: not offered as written here.";
    expect(render(mention)).toContain(`<b>Method note:</b> ${mention}`);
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
    // The public sample is rendered without the tracker numbers the renderer's own text would carry (GitLab #3003): no host-named
    // issue number reaches the PDF, and the audited code in a code span (`TODO(#123)`) is not a reference.
    expect(rendered.text).not.toMatch(/(?:GitLab|GitHub) ?#\d{2,5}/);
    expect(rendered.text.replace(/`[^`]*`/g, "")).not.toMatch(/#\d{2,5}\b/);

    // The same check, against text that is not this document's render. A PDF wraps lines, so the
    // text is cut with its whitespace removed, which is how pdfProblems reads it.
    const compact = (value: string) => value.normalize("NFKC").replace(/\s+/g, "");
    const without = (value: string) => compact(rendered.text).split(compact(value)).join("");
    const titled = document.findings.find((f) => document.findings.filter((g) => g.title === f.title).length === 1)!;
    expect(pdfProblems(without(titled.title), document)).toEqual([`the PDF does not carry finding ${titled.id}`]);
    expect(pdfProblems(`${rendered.text} CONFIDENTIAL`, document)).toEqual(["the PDF is marked confidential, and a public sample is not"]);
    expect(pdfProblems(without(document.legalTerms!.text.split("\n")[0]!), document)).toEqual(["the PDF does not carry the synthetic-source notice"]);
    // A set-aside instance's place and reason are in the PDF: drop one from the text and the check names the module's note.
    // (A note a page break splits in two is not found whole in the text, so the lines that read whole are the ones cut.)
    const cuttable = capture.kinds.filter((k) => (k.setAside ?? []).length).flatMap((k) => setAsideLines(k).map((line) => ({ module: k.module, kind: k.kind, line }))).filter(({ line }) => compact(rendered.text).includes(compact(line)));
    expect(cuttable.length).toBeGreaterThan(0);
    for (const aside of cuttable) expect(pdfProblems(without(aside.line), document), aside.kind).toEqual([`the PDF does not carry a ${aside.module} coverage note`]);
    // The marks reach the PDF: with them cut out of its text the check says so.
    expect(pdfProblems(without(ADJUSTED_MARK), document).some((p) => p.includes("adjusted-wording marks"))).toBe(true);
    // A page break inside a note puts the footer and its page number in the middle of it, and the line after the break may open
    // with digits: "10" then "30 seconds" must not read as the page number 1030.
    const broken = clone(document);
    const probe = (note: string, head: string, tail: string) => {
      broken.coverage = [{ ...broken.coverage![0]!, notes: [note] }];
      return pdfProblems(`${rendered.text}\n${head}\n${document.meta.client} 10\n${tail}`, broken).filter((p) => p.includes("coverage note"));
    };
    expect(probe("Coverage notice X-TEST: 30 seconds and more", "Coverage notice X-TEST:", "30 seconds and more")).toEqual([]);
    expect(probe("Coverage notice X-TEST: 30 seconds and more", "Coverage notice X-TEST:", "31 seconds and more")).toHaveLength(1);
    // The Journey Coverage section is part of the render: a PDF made before the record existed is refused.
    expect(pdfProblems(without("Journey Coverage (M8)"), document)).toEqual(["the PDF does not carry the Journey Coverage section"]);
    const blocker = document.journeyCoverage!.state === "graded" ? document.journeyCoverage!.blockers[0]! : undefined;
    expect(pdfProblems(without(blocker!.falsifier), document)).toContain(`the PDF does not carry journey observation ${blocker!.reasonCode}`);
    // So is its reason sentence: a PDF that shows discovery's bare scope in its place is refused.
    expect(pdfProblems(without(blocker!.reason), document)).toContain(`the PDF does not carry the reason of journey observation ${blocker!.reasonCode}`);
    expect(pdfProblems("", document).length).toBeGreaterThan(document.findings.length);
  });
});
