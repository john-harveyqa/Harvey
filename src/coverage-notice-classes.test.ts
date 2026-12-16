import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { completenessBanner, coverageSection } from "../report-template/render.mjs";
import type { AuditModule } from "./audit-coverage.js";
import { classifyNotice, NOTICE_RULES } from "./coverage-notice-classes.js";
import { validateFindings, type CoverageRow, type FindingsDocument } from "./findings.js";
import { summaryFigures } from "./investor-summary.js";
import { sampleEvidence, sampleOutputs, SAMPLE_FILES, type CapturedNotice, type SampleCapture, type SampleManifest } from "./sample-report.js";

// GitLab #3037: a coverage notice is never a "Method note". Scope left out of a run keeps the module at Assessed and is
// listed as not assessed in this run; a step of the module's own method that did not run makes it Partial; a notice
// nobody classified is treated as a step that did not run.

const ROOT = new URL("..", import.meta.url);
const json = <T>(path: string) => JSON.parse(readFileSync(new URL(path, ROOT), "utf8")) as T;
const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);
const capture = json<SampleCapture>(SAMPLE_FILES.capture);
const sample = json<FindingsDocument>(SAMPLE_FILES.findings);
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
// Read on first use, inside a test: a production read at collection time is barred by the covering-guard ratchet.
const regenerate = (c: SampleCapture): FindingsDocument => JSON.parse(sampleOutputs(manifest, c, sampleEvidence(new URL("..", import.meta.url).pathname).key).findings) as FindingsDocument;
const statusOf = (doc: FindingsDocument, module: string) => doc.coverage!.find((row) => row.module === module)!.status;
const notice = (module: AuditModule, id: string): CapturedNotice => ({ module, id, kind: `${module}|tax:test`, location: "(repo-wide)", taxonomy: "Coverage - test", title: `Test notice ${id}`, summary: "A test notice.", sha256: "0".repeat(64) });

describe("the notice class table", () => {
  it("treats a notice id it does not list as a step that did not run", () => {
    expect(classifyNotice("X-NEVER-LISTED-00")).toMatchObject({ class: "core", classified: false });
    expect(classifyNotice("SEC-BUNDLE-00")).toMatchObject({ class: "core", classified: true });
    expect(classifyNotice("INFRA-SCOPE-00")).toMatchObject({ class: "optional", classified: true });
    expect(classifyNotice("M3-SCOPE-00")).toMatchObject({ class: "statement", classified: true });
    // A family of ids is matched by its prefix.
    expect(classifyNotice("M7CAP-NA-17").class).toBe("optional");
    expect(classifyNotice("M2-REALTIME-SCOPE-orders").class).toBe("core");
  });

  it("gives every rule a reason and no id two verdicts", () => {
    expect(NOTICE_RULES.length).toBeGreaterThan(0);
    for (const rule of NOTICE_RULES) expect(rule.reason.trim(), rule.match).not.toBe("");
    const probes = NOTICE_RULES.map((rule) => rule.match.replace(/\*$/, "x"));
    for (const id of probes) expect(NOTICE_RULES.filter((rule) => (rule.match.endsWith("*") ? id.startsWith(rule.match.slice(0, -1)) : rule.match === id)).length, id).toBe(1);
  });

  it("lists every notice of the committed sample run explicitly, so a new notice kind is reviewed rather than defaulted", () => {
    expect(capture.notices.length).toBeGreaterThan(0);
    expect(capture.notices.filter((n) => !classifyNotice(n.id).classified).map((n) => n.id)).toEqual([]);
  });
});

describe("the sample's module status", () => {
  it("reads Partial for a module with a step that did not run and Assessed with a separate list for left-out scope", () => {
    // Built-bundle secret scan did not run (core); infrastructure left out (optional): the two cases of the issue.
    expect(statusOf(sample, "M1")).toBe("partial");
    expect(statusOf(sample, "M7")).toBe("ran");
    const m7 = sample.coverage!.find((row) => row.module === "M7")!;
    expect(m7.notices!.filter((n) => n.class === "optional").map((n) => n.id)).toEqual(expect.arrayContaining(["M7-SCOPE-00", "M7CAP-NA-01"]));
    expect(m7.notes!.join(" ")).not.toMatch(/Lighthouse covered|capacity measurement/);
    for (const row of sample.coverage!) expect(row.status === "ran" && row.notices?.some((n) => n.class === "core"), `${row.module} reads ran beside a core notice`).toBeFalsy();
  });

  it("does not let the order of a module's notices, or the other modules' notices, decide its status", () => {
    const base = clone(capture);
    const m1 = base.notices.filter((n) => n.module === "M1");
    const others = base.notices.filter((n) => n.module !== "M1");
    for (const order of [[...m1, ...others], [...others, ...m1].reverse(), [...m1].reverse().concat(others)]) {
      const doc = regenerate({ ...base, notices: order });
      expect(doc.coverage!.map((row) => row.status)).toEqual(sample.coverage!.map((row) => row.status));
    }
    // One core notice among many others is enough; its removal alone returns the module to Assessed (M9 holds one core, one optional).
    const without = regenerate({ ...base, notices: base.notices.filter((n) => n.id !== "M9-29") });
    expect(statusOf(without, "M9")).toBe("ran");
    expect(statusOf(without, "M1")).toBe("partial");
  });

  it("reads Partial for a notice that is not in the table, on any module", () => {
    const base = clone(capture);
    base.notices.push(notice("M6", "M6-NEVER-LISTED-00"));
    const doc = regenerate(base);
    expect(statusOf(doc, "M6")).toBe("partial");
    expect(doc.coverage!.find((row) => row.module === "M6")!.reason).toContain("M6-NEVER-LISTED-00");
    expect(statusOf(doc, "M8")).toBe("ran");
  });
});

describe("one document, three readers", () => {
  const modulesFullyAssessed = (html: string): number => Number(/(\d+)\/\d+ modules fully assessed/.exec(html)![1]);

  it("gives the report's banner and the investor summary the same count of modules that ran", () => {
    const banner = completenessBanner(sample.coverage as CoverageRow[]);
    const figures = new Map(summaryFigures(sample).figures.map((f) => [f.key, f]));
    const ran = sample.coverage!.filter((row) => row.status === "ran").length;
    expect(ran).toBeLessThan(sample.coverage!.length - 1);
    expect(modulesFullyAssessed(banner)).toBe(ran);
    expect(figures.get("modules:ran")!.count).toBe(ran);
    // The modules the summary counts as partly examined are the ones the report banner names as not fully run.
    for (const id of figures.get("modules:partly")!.ids) expect(banner).toContain(`${id} (partial)`);
    expect(figures.get("modules:partly")!.ids).toContain("M1");
  });

  it("agrees in the other direction: a module with only left-out scope is counted by both as ran", () => {
    const doc = clone(sample);
    for (const row of doc.coverage!) { row.status = "ran"; delete row.reason; row.notices = (row.notices ?? []).filter((n) => n.class !== "core"); }
    doc.coverage!.find((row) => row.module === "M4")!.notices = [{ id: "M4-97", text: "Only the security-relevant files were compared.", class: "optional" }];
    expect(validateFindings(doc).errors ?? []).toEqual([]);
    const banner = completenessBanner(doc.coverage as CoverageRow[]);
    expect(banner).toContain("all modules assessed");
    expect(summaryFigures(doc).figures.find((f) => f.key === "modules:ran")!.count).toBe(doc.coverage!.length);
  });

  it("refuses a document that sets a step that did not run under a row that reads ran", () => {
    const doc = clone(sample);
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    m1.status = "ran";
    delete m1.reason;
    const result = validateFindings(doc);
    expect(result.ok).toBe(false);
    expect(result.errors.join("\n")).toMatch(/core notice .* cannot sit on a row that reads "ran"/);
  });
});

describe("the report's wording", () => {
  const rows: CoverageRow[] = [
    { module: "M7", name: "Performance", status: "ran", detail: "ran", notes: ["A genuine limit of the method."], notices: [{ id: "M7-SCOPE-00", text: "Performance category only.", class: "optional" }, { id: "M7CAP-SCOPE-00", text: "What the capacity run covered.", class: "statement" }] },
    { module: "M1", name: "Security", status: "partial", reason: "A step did not run", notices: [{ id: "SEC-BUNDLE-00", text: "Bundle scan did not run.", class: "core" }] },
  ];

  it("labels scope left out as not assessed in this run, a notice as a coverage notice, and keeps Method note for a method note", () => {
    const html = coverageSection(rows, { outOfScope: "none" } as never);
    expect(html).toContain("<b>Not assessed in this run:</b> M7-SCOPE-00: Performance category only.");
    expect(html).toContain("<b>Coverage notice:</b> M7CAP-SCOPE-00: What the capacity run covered.");
    expect(html).toContain("<b>Coverage notice:</b> SEC-BUNDLE-00: Bundle scan did not run.");
    expect(html).toContain("<b>Method note:</b> A genuine limit of the method.");
    expect(html).not.toMatch(/Method note:<\/b> (M7|SEC)/);
  });
});
