import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { buildHealthScorecard, densityScore, duplicationScore, riskBandOf, rollupExamples, EXAMPLES_SHOWN, type PiiTableBand, type ScorecardInput } from "./health-scorecard.js";
import type { Finding } from "./findings.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { PIPELINE_NO_WORKFLOWS, PIPELINE_SETTINGS_NOT_READ, PIPELINE_UNGRADED_REASON } from "./pipeline-security.js";
import { renderScorecard } from "./cli/quick-scan.js";
import { SOURCE_LANGUAGES, sourceLanguage, type SourceLanguage } from "./detectors/load-sources.js";
import {
  detectM5PolyglotQualityAndCoverageFindings,
  M5_GO_LIBRARY_PANIC_TAXONOMY,
  M5_PYTHON_EMPTY_HANDLER_TAXONOMY,
  M5_RUST_STUB_TAXONOMY,
  sourcePopulationReceipt,
} from "./scan/polyglot-quality.js";

// A target with nothing detectable in it, so each test controls exactly one dimension.
const EMPTY_SOURCE = [{ path: "app/page.tsx", text: "export default function Page() {\n  return null;\n}\n" }];

function input(over: Partial<ScorecardInput> = {}): ScorecardInput {
  return {
    m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
    sources: EMPTY_SOURCE,
    kloc: 10,
    handrolledClasses: 0,
    handrolledTotal: 0,
    ...over,
  };
}

describe("health scorecard — the #1305 per-dimension decomposition", () => {
  it("emits a row for every module M1–M11, in order, whatever ran", () => {
    const s = buildHealthScorecard(input());
    expect(s.dimensions.map((d) => d.module)).toEqual(["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10", "M11"]);
    expect(s.dimensions.map((d) => d.module)).toEqual([...AUDIT_MODULES]);
  });

  // GitLab #3499: M11's row. Its findings are counted and shown and never graded; no workflow file and no receipt are
  // each a stated not-assessed row, never a count of zero.
  describe("M11, the delivery pipeline row", () => {
    const pipelineFinding = { id: "CI-GHA-WRITE-ALL-release.yml", title: ".github/workflows/release.yml grants GITHUB_TOKEN write-all", severity: "High", confidence: "high", category: "CI/CD pipeline hygiene", taxonomy: "GitHub Actions workflow grants write-all token permissions", location: ".github/workflows/release.yml:3" } as unknown as Finding;
    const m11 = (over: Partial<ScorecardInput>) => buildHealthScorecard(input(over)).dimensions.find((row) => row.module === "M11")!;

    it("counts its findings over the workflow files read, ungraded, with the reason on the row", () => {
      const row = m11({ pipeline: { workflowFiles: 4, semgrepGap: null, findings: [pipelineFinding] } });
      expect(row).toMatchObject({ label: "Delivery pipeline security", status: "indicator-only", count: 1, measure: "1 finding(s) across 4 GitHub Actions workflow file(s) read" });
      expect(row.grade).toBeUndefined();
      expect(row.scope).toContain(PIPELINE_UNGRADED_REASON);
      expect(row.reason).toBe(PIPELINE_SETTINGS_NOT_READ);
      expect(row.evidence?.totalFindings).toBe(1);
    });

    it("leaves every graded row as it was: a pipeline finding moves no grade", () => {
      const graded = (scorecard: ReturnType<typeof buildHealthScorecard>) => scorecard.dimensions.filter((row) => row.module !== "M11");
      const without = buildHealthScorecard(input({ pipeline: { workflowFiles: 4, semgrepGap: null, findings: [] } }));
      const withFinding = buildHealthScorecard(input({ pipeline: { workflowFiles: 4, semgrepGap: null, findings: [pipelineFinding] } }));
      expect(graded(withFinding)).toEqual(graded(without));
    });

    it("states a repository with no workflow file as not assessed, not as zero findings", () => {
      const row = m11({ pipeline: { workflowFiles: 0, semgrepGap: null, findings: [] } });
      expect(row.status).toBe("not-assessed");
      expect(row.reason).toBe(PIPELINE_NO_WORKFLOWS);
      expect(row.count).toBeUndefined();
    });

    // GitLab #3520: the pass's rows about workflow files it did not read are stated on the row and never counted.
    it("states a workflow it did not read on the row, and counts it as no finding", () => {
      const unread = { ...pipelineFinding, id: "M11-WORKFLOW-UNREAD-00", title: "1 workflow path under .github/workflows found and NOT read", severity: "Info", confidence: "N/A", coverageClass: "core-not-run", location: ".github/workflows", impact: "Not assessed.", fix: "Rename it." } as Finding;
      const row = m11({ pipeline: { workflowFiles: 4, semgrepGap: null, findings: [pipelineFinding, unread] } });
      expect(row).toMatchObject({ count: 1, measure: "1 finding(s) across 4 GitHub Actions workflow file(s) read", notAssessedRows: 1 });
      expect(row.evidence?.totalFindings).toBe(1);
      expect(row.reason).toContain(unread.title);
      expect(row.needs).toContain("Rename it.");
      const none = m11({ pipeline: { workflowFiles: 0, semgrepGap: null, findings: [unread] } });
      expect(none).toMatchObject({ status: "not-assessed", notAssessedRows: 1 });
      expect(none.reason).toContain(PIPELINE_NO_WORKFLOWS);
      expect(none.reason).toContain(unread.title);
    });

    it("states a scan with no workflow receipt as not assessed", () => {
      expect(m11({})).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("no receipt of the workflow files") });
    });

    it("names M11 in the sentence that lists the ungraded modules", () => {
      const sentence = buildHealthScorecard(input({ pipeline: { workflowFiles: 4, semgrepGap: null, findings: [pipelineFinding] } })).scopeSentence;
      expect(sentence).toContain(`of the ${AUDIT_MODULES.length} audit modules`);
      expect(sentence).toMatch(/\([^)]*M11[^)]*\) produced indicators that are deliberately not graded/);
    });
  });

  it("gives every unassessed dimension a reason AND the tier that would answer it", () => {
    // The whole defect #1305 records is a scope limitation that is stated nowhere a reader looks. A
    // not-assessed row with no reason would reproduce it one level down.
    const unassessed = buildHealthScorecard(input()).dimensions.filter((d) => d.status === "not-assessed");
    expect(unassessed.length).toBeGreaterThan(0);
    for (const d of unassessed) {
      expect(d.reason, `${d.module} must say why`).toBeTruthy();
      expect(d.needs, `${d.module} must name the tier that answers it`).toBeTruthy();
      expect(d.grade, `${d.module} must not carry a letter it did not earn`).toBeUndefined();
    }
  });

  it("names the unrun modules in the scope sentence — the sentence that was missing from the rendered output", () => {
    const s = buildHealthScorecard(input());
    for (const m of s.unassessedModules) expect(s.scopeSentence).toContain(m);
    expect(s.scopeSentence).toContain("NOT run");
    expect(s.scopeSentence).toContain("NOT evidence");
  });

  it("composes the health grade from graded dimensions ONLY — an unrun module is never scored as clean", () => {
    // M4 absent (not measurable) must not pull the mean toward 100 or toward 0; it must be out of it.
    const withoutM4 = buildHealthScorecard(input({ duplicationGap: "jscpd unavailable" }));
    const graded = withoutM4.dimensions.filter((d) => d.status === "graded");
    expect(graded.map((d) => d.module)).not.toContain("M4");
    const mean = Math.round(graded.reduce((sum, d) => sum + (d.score ?? 0), 0) / graded.length);
    expect(withoutM4.score).toBe(mean);
    expect(withoutM4.composition).toContain(`${graded.length} graded dimension`);
  });

  it("keeps a wholly unsupported M9 scope ungraded while a supported clean scope earns its grade", () => {
    const unsupported = buildHealthScorecard(input({ framework: "astro", kloc: 1 }));
    const unsupportedM9 = unsupported.dimensions.find((d) => d.module === "M9")!;

    expect(unsupportedM9).toMatchObject({ status: "not-assessed", count: 0, notAssessedRows: 1 });
    expect(unsupportedM9.reason).toContain("Astro");
    expect(unsupportedM9.reason).toContain("not assessed");
    expect(unsupportedM9.grade).toBeUndefined();
    expect(unsupportedM9.score).toBeUndefined();
    expect(unsupported.gradedModules).not.toContain("M9");
    const independentlyGraded = unsupported.dimensions.filter((d) => d.status === "graded");
    const independentMean = Math.round(independentlyGraded.reduce((sum, d) => sum + d.score!, 0) / independentlyGraded.length);
    expect(unsupported.score).toBe(independentMean);

    const supported = buildHealthScorecard(input({ framework: "next", kloc: 1 }));
    expect(supported.dimensions.find((d) => d.module === "M9")).toMatchObject({ status: "graded", grade: "A", score: 100 });
    expect(supported.gradedModules).toContain("M9");
  });

  it("leaves source covered entirely by unsupported workspaces out of the M9 mean", () => {
    const scorecard = buildHealthScorecard(input({
      framework: "other",
      nonNextWorkspaces: [{ rel: "apps/site", framework: "astro" }, { rel: "apps/docs", framework: "nuxt" }],
      sources: [{ path: "package.json", text: "{}" }, { path: "apps/site/package.json", text: "{}" }, { path: "apps/site/src/main.ts", text: "export const site = 1;" }, { path: "apps/docs/src/main.ts", text: "export const docs = 1;" }],
    }));
    const m9 = scorecard.dimensions.find((d) => d.module === "M9")!;
    expect(m9).toMatchObject({ status: "not-assessed", count: 0, notAssessedRows: 2 });
    expect(m9.grade).toBeUndefined();
    expect(m9.score).toBeUndefined();
    for (const context of ["Astro", "Nuxt", "apps/site", "apps/docs", "was not analysed"]) expect(m9.reason).toContain(context);
    expect(scorecard.gradedModules).not.toContain("M9");
    const others = scorecard.dimensions.filter((d) => d.status === "graded" && d.module !== "M9");
    expect(scorecard.score).toBe(Math.round(others.reduce((sum, d) => sum + d.score!, 0) / others.length));
  });

  it.each(["next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts", "babel.config.js", "babel.config.mjs", "babel.config.cjs",
    "package.json", "tsconfig.json", "tsconfig.base.json", "jsconfig.app.json", ".babelrc", ".babelrc.json", "babel.config.json"])(
    "keeps clean configuration %s from earning product-source assessment", (name) => {
      for (const prefix of ["", "tools/"]) {
        for (const unsupported of [false, true]) {
          const scorecard = buildHealthScorecard(input({ framework: "other",
            nonNextWorkspaces: unsupported ? [{ rel: "apps/site", framework: "astro" }] : [],
            sources: [{ path: prefix + name, text: name.endsWith("json") || name.startsWith(".") ? "{}" : "export default {};" },
              ...(unsupported ? [{ path: "apps/site/src/main.ts", text: "export const value = 1;" }] : [])],
          }));
          const m9 = scorecard.dimensions.find((d) => d.module === "M9")!;
          expect(m9.status, `${prefix}${name}, unsupported=${unsupported}`).toBe("not-assessed");
          expect(m9.grade).toBeUndefined();
          expect(m9.score).toBeUndefined();
          expect(scorecard.gradedModules).not.toContain("M9");
          const others = scorecard.dimensions.filter((d) => d.status === "graded" && d.module !== "M9");
          expect(scorecard.score).toBe(Math.round(others.reduce((sum, d) => sum + d.score!, 0) / others.length));
        }
      }
    },
  );

  it("retains real M9 configuration findings without other product source", () => {
    const card = buildHealthScorecard(input({ framework: "next", sources: [
      { path: "next.config.mjs", text: "export default { env: { screen: window.innerWidth } };" },
    ] }));
    const m9 = card.dimensions.find((d) => d.module === "M9")!;
    expect(m9).toMatchObject({ status: "graded", count: 1 });
    expect(m9.evidence?.examples).toEqual(expect.arrayContaining([expect.objectContaining({ location: "next.config.mjs:1", shape: "M9 — SSR-only API misuse" })]));
    expect(card.gradedModules).toContain("M9");
  });

  it("retains real M9 configuration findings without fabricating a grade across an excluded product population", () => {
    const reason = "All discovered JS/TS product source was excluded by configured output boundaries.";
    const card = buildHealthScorecard(input({
      framework: "next",
      sourcePopulationGap: reason,
      sources: [{ path: "next.config.mjs", text: "export default { env: { screen: window.innerWidth } };" }],
    }));
    const m9 = card.dimensions.find((dimension) => dimension.module === "M9")!;

    expect(m9).toMatchObject({ status: "not-assessed", count: 1, reason: expect.stringContaining(reason) });
    expect(m9.grade).toBeUndefined();
    expect(m9.score).toBeUndefined();
    expect(m9.evidence?.totalFindings).toBe(1);
    expect(m9.evidence?.examples).toEqual(expect.arrayContaining([
      expect.objectContaining({ location: "next.config.mjs:1", shape: "M9 — SSR-only API misuse" }),
    ]));
    expect(card.gradedModules).not.toContain("M9");
  });

  it("requires eligible source before assigning an M9 grade", () => {
    const scorecard = buildHealthScorecard(input({ framework: "other", sources: [], nonNextWorkspaces: [{ rel: "apps/site", framework: "astro" }] }));
    const m9 = scorecard.dimensions.find((d) => d.module === "M9")!;
    expect(m9.status).toBe("not-assessed");
    expect(m9.reason).toContain("No product source files");
    expect(m9.reason).toContain("apps/site (Astro)");
    expect(m9.grade).toBeUndefined();
    expect(m9.score).toBeUndefined();
    expect(scorecard.gradedModules).not.toContain("M9");
  });

  it("keeps a clean supported remainder gradable across workspace prefix boundaries", () => {
    const scorecard = buildHealthScorecard(input({
      framework: "other", nonNextWorkspaces: [{ rel: "apps/site", framework: "astro" }],
      sources: [{ path: "apps/site/main.ts", text: "export const value = 1;" }, { path: "apps/site-next/app/page.tsx", text: "export default function Page() { return null; }" }],
    }));
    const m9 = scorecard.dimensions.find((d) => d.module === "M9")!;
    expect(m9).toMatchObject({ status: "graded", grade: "A", score: 100, count: 0, notAssessedRows: 1 });
    expect(m9.reason).toContain("apps/site");
    expect(m9.reason).toContain("Astro");
  });

  it("keeps assessed M9 work in a mixed scope and separates real defects from its disclosure", () => {
    const supportedDefects = Array.from({ length: 6 }, (_, i) => ({
      path: `apps/api/app/p${i}/page.tsx`,
      text: `export default function Page() { return <div>{window.innerWidth}</div>; }\n`,
    }));
    const mixed = buildHealthScorecard(input({
      framework: "other",
      nonNextWorkspaces: [{ rel: "apps/site", framework: "astro" }],
      sources: [...supportedDefects, { path: "apps/site/src/main.ts", text: "export const value = 1;\n" }],
      kloc: 2,
    }));
    const m9 = mixed.dimensions.find((d) => d.module === "M9")!;

    expect(m9).toMatchObject({ status: "graded", count: 6, notAssessedRows: 1, score: densityScore(6, 2), grade: "C" });
    expect(m9.measure).toBe("3.0 per 1,000 lines (6 in 2.0k lines)");
    expect(m9.scope).toContain("Framework-boundary correctness");
    expect(m9.reason).toContain("apps/site");
    expect(m9.reason).toContain("Astro");
    expect(m9.reason).toContain("was not analysed");
    expect(m9.evidence?.totalFindings).toBe(6);
    expect(mixed.gradedModules).toContain("M9");
  });

  it("does not fabricate source grades when configured boundaries exclude the whole product population", () => {
    const reason = "All 4 discovered JS/TS source files were excluded by root tsconfig.json output.";
    const scorecard = buildHealthScorecard(input({
      m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0 },
      sources: [],
      kloc: 0,
      duplication: { percentage: 0, duplicatedLines: 0, totalLines: 0 },
      sourcePopulationGap: reason,
    }));
    for (const module of ["M1", "M5", "M6", "M7", "M8", "M9"]) {
      expect(scorecard.dimensions.find((row) => row.module === module)).toMatchObject({
        status: "not-assessed",
        reason,
      });
    }
    // GitLab#3200: M4 reads what the duplication engine compared (here no line), and keeps the exclusion in its reason.
    const m4 = scorecard.dimensions.find((row) => row.module === "M4")!;
    expect(m4.status).toBe("not-assessed");
    expect(m4.reason).toContain("compared no code in a programming language");
    expect(m4.reason).toContain(reason);
    expect(scorecard.grade).toBeUndefined();
    expect(scorecard.score).toBeUndefined();
    expect(scorecard.composition).toContain("there is no health grade");
  });

  it.each([
    "Every discovered source file was configured output.",
    "No JS/TS product source was available in the selected target.",
  ])("retains independently assessed M1 findings without grading missing source: %s", (sourcePopulationGap) => {
    const finding = f("Sensitive file in public/ directory", "public/backup.sql");
    const scorecard = buildHealthScorecard(input({
      m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0, findings: [finding] },
      sources: [],
      kloc: 0,
      sourcePopulationGap,
    }));
    const m1 = scorecard.dimensions.find((row) => row.module === "M1")!;
    expect(m1).toMatchObject({ status: "not-assessed", count: 1, reason: sourcePopulationGap });
    expect(m1.grade).toBeUndefined();
    expect(m1.score).toBeUndefined();
    expect(m1.needs).toContain("Supply product source");
    expect(m1.evidence?.examples).toEqual(expect.arrayContaining([
      expect.objectContaining({ location: "public/backup.sql", shape: "Sensitive file in public/ directory" }),
    ]));
    expect(scorecard.gradedModules).not.toContain("M1");
    expect(scorecard.grade).toBeUndefined();
    expect(scorecard.score).toBeUndefined();
  });

  it("keeps a producer-backed M5 assessment when configured boundaries excluded only JS/TS", () => {
    const reason = "All 1 discovered JS/TS source file was excluded. No JS/TS product source was inspected.";
    const finding = f("M5 — Python empty/pass exception handler", "worker.py:4");
    const scorecard = buildHealthScorecard(input({
      sources: [],
      kloc: 0,
      sourcePopulationGap: reason,
      m5SourceAssessment: {
        reviewFindings: [finding],
        kloc: 0.004,
        examinedFiles: 1,
        gradedFiles: 0,
        scope: `Bounded M5 source rules examined 1 authored source file. ${reason}`,
      },
    }));
    expect(scorecard.dimensions.find((row) => row.module === "M5")).toMatchObject({
      status: "indicator-only",
      count: 1,
      scope: expect.stringContaining(reason),
    });
    expect(scorecard.dimensions.find((row) => row.module === "M4")).toMatchObject({ status: "not-assessed", reason });
  });

  it("keeps independent module assessments when only M1's tracked population is empty", () => {
    const assessed = input({
      duplication: { percentage: 0, duplicatedLines: 0, totalLines: 120 },
      pii: { tables: 1, columns: 1, tableBands: [{ table: "profiles", severity: "High", categories: ["PII"], columns: 1 }] },
    });
    const baseline = buildHealthScorecard(assessed);
    const limited = buildHealthScorecard({
      ...assessed,
      m1: { gradedCount: 0, indicatorCount: 0 },
      m1AssessmentGap: "Git-tracked membership admitted zero M1 product files; independent discovery found one authored source file.",
    });
    expect(limited.dimensions.find((row) => row.module === "M1")).toMatchObject({
      status: "not-assessed", reason: expect.stringContaining("Git-tracked membership"),
    });
    expect(limited.gradedModules).not.toContain("M1");
    expect(limited.dimensions.filter((row) => row.module !== "M1")).toEqual(baseline.dimensions.filter((row) => row.module !== "M1"));
    expect(limited.dimensions.find((row) => row.module === "M10")).toMatchObject({ status: "risk-band", count: 1, band: "High" });
  });

  // GitLab #2617: when the mechanical scan did not run, M6's indicators (which run inside it) are not a clean zero, and M1
  // says what answers the gap. Every other row is the same as when M1 alone is not assessed. Fails without the branch.
  it("marks M1 and M6 not assessed when the mechanical scan did not run, and leaves the other rows as they are", () => {
    const assessed = input({ duplication: { percentage: 0, duplicatedLines: 0, totalLines: 120 }, m1: { gradedCount: 0, indicatorCount: 0 }, m1AssessmentGap: "The mechanical (M1) scan did not run: a loop." });
    const notRun = buildHealthScorecard({ ...assessed, mechanicalNotRun: { m6Reason: "The M6 indicators run inside the mechanical scan, which did not run.", needs: "remove the loop" } });
    const m1Alone = buildHealthScorecard(assessed);
    expect(m1Alone.dimensions.find((row) => row.module === "M6")).toMatchObject({ status: "indicator-only", count: 0 });
    expect(notRun.dimensions.find((row) => row.module === "M6")).toMatchObject({ status: "not-assessed", reason: "The M6 indicators run inside the mechanical scan, which did not run.", needs: "remove the loop" });
    expect(notRun.dimensions.find((row) => row.module === "M1")).toMatchObject({ status: "not-assessed", needs: "remove the loop", scope: expect.stringContaining("because the mechanical scan did not run on this target") });
    // M11's workflow files are read inside the same scan (GitLab #3499), so its row says so too.
    expect(notRun.dimensions.find((row) => row.module === "M11")).toMatchObject({ status: "not-assessed", needs: "remove the loop", reason: "The workflow files are read inside the mechanical scan, which did not run on this target." });
    const others = (scorecard: typeof notRun) => scorecard.dimensions.filter((row) => !["M1", "M6", "M11"].includes(row.module));
    expect(others(notRun)).toEqual(others(m1Alone));
  });

  it.each([0, 1])("uses the actual M1 population instead of a conflicting pricing gap: %s product file(s)", (files) => {
    const pathsSha256 = createHash("sha256").update(JSON.stringify(files ? ["database.types.ts"] : [])).digest("hex");
    const pricingGap = "The pricing inventory excludes database.types.ts.";
    const scorecard = buildHealthScorecard(input({
      sourcePopulationGap: pricingGap,
      m1SourcePopulation: {
        schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1",
        admitted: { files, pathsSha256 }, productJsTs: { files, pathsSha256 },
        provenance: "Measured owned mechanical source population", falsifier: "Admit authored source and rerun.",
      },
    }));
    const m1 = scorecard.dimensions.find((row) => row.module === "M1")!;
    if (files) {
      expect(m1).toMatchObject({ status: "graded", grade: "B", score: 80 });
      expect(scorecard.gradedModules).toContain("M1");
      expect(m1.reason).toBeUndefined();
    } else {
      expect(m1).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("mechanical context admitted no JS/TS product source") });
      expect(m1.grade).toBeUndefined();
      expect(m1.score).toBeUndefined();
      expect(scorecard.gradedModules).not.toContain("M1");
      expect(m1.reason).toContain("Measured owned mechanical source population");
      expect(m1.reason).toContain("Falsifier: Admit authored source and rerun.");
    }
    for (const module of ["M4", "M7", "M8"]) {
      expect(scorecard.dimensions.find((row) => row.module === module)).toMatchObject({ status: "not-assessed", reason: pricingGap });
    }
  });

  it("represents a producer-backed zero-finding M5 assessment as examined", () => {
    const scorecard = buildHealthScorecard(input({
      sources: [],
      kloc: 0,
      sourcePopulationGap: "The JS/TS population was excluded.",
      m5SourceAssessment: {
        findings: [],
        kloc: 0.004,
        examinedFiles: 1,
        gradedFiles: 0,
        scope: "A bounded M5 rule set examined one Python file.",
      },
    }));
    expect(scorecard.dimensions.find((row) => row.module === "M5")).toMatchObject({ status: "indicator-only", count: 0 });
  });

  it("weights every graded dimension equally — security is one dimension, not the subject", () => {
    // The correction's core claim. A catastrophic M1 must not be able to drive the whole health
    // grade to F on its own when four other dimensions are clean.
    const s = buildHealthScorecard(
      input({ m1: { grade: "F", score: 0, gradedCount: 40, indicatorCount: 3 }, duplication: { percentage: 0, duplicatedLines: 0, totalLines: 5000 } }),
    );
    const m1 = s.dimensions.find((d) => d.module === "M1")!;
    expect(m1.score).toBe(0);
    expect(s.score).toBeGreaterThan(60);
    expect(s.grade).not.toBe("F");
  });

  it("keeps a dimension's coverage-disclosure rows out of its defect count", () => {
    // A "— not assessed" row (confidence N/A) is a statement about what the detector could not read.
    // Counting it as a defect would penalise a target for Harvey's blind spot.
    const s = buildHealthScorecard(input({ kloc: 1 }));
    const m9 = s.dimensions.find((d) => d.module === "M9")!;
    expect(m9.status).toBe("graded");
    expect(m9.count).toBe(0);
  });

  it("grades M4 on the measured duplication percentage and prints the raw fact with it", () => {
    const s = buildHealthScorecard(input({ duplication: { percentage: 12, duplicatedLines: 1200, totalLines: 10000 } }));
    const m4 = s.dimensions.find((d) => d.module === "M4")!;
    expect(m4.status).toBe("graded");
    expect(m4.grade).toBe("D");
    expect(m4.measure).toContain("12%");
    expect(m4.scope).toContain("A ≤ 2%");
  });

  it("discloses WHY duplication was not measured rather than reporting a clean 0%", () => {
    const s = buildHealthScorecard(input({ duplicationGap: "the duplication pass did not complete within 60s and was stopped" }));
    const m4 = s.dimensions.find((d) => d.module === "M4")!;
    expect(m4.status).toBe("not-assessed");
    expect(m4.reason).toContain("did not complete within 60s");
    expect(m4.score).toBeUndefined();
  });

  it("reports M10 as a risk band, never a letter — protection is a live-database question", () => {
    const s = buildHealthScorecard(input({ pii: { tables: 4, columns: 19 } }));
    const m10 = s.dimensions.find((d) => d.module === "M10")!;
    expect(m10.status).toBe("risk-band");
    expect(m10.grade).toBeUndefined();
    expect(m10.band).toBeDefined();
    expect(m10.measure).toContain("4 table(s)");
    expect(s.gradedModules).not.toContain("M10");
  });

  it("tells 'no sensitive data' apart from 'no schema to read'", () => {
    const noSchema = buildHealthScorecard(input()).dimensions.find((d) => d.module === "M10")!;
    expect(noSchema.status).toBe("not-assessed");
    expect(noSchema.reason).toContain("No schema");

    const cleanSchema = buildHealthScorecard(input({ pii: { tables: 0, columns: 0 } })).dimensions.find((d) => d.module === "M10")!;
    expect(cleanSchema.status).toBe("risk-band");
    expect(cleanSchema.band).toBe("Low");
    expect(cleanSchema.measure).toContain("0 table(s)");
  });

  it("keeps M1's severity-weighted grade verbatim rather than re-grading it on density", () => {
    // #244/#996 pinned M1's curve (one verified Critical is an F). The scorecard must not quietly
    // re-scale it — that would silently retire promises other tests hold.
    const m1 = buildHealthScorecard(input({ m1: { grade: "F", score: 50, gradedCount: 1, indicatorCount: 0 } })).dimensions.find((d) => d.module === "M1")!;
    expect(m1.grade).toBe("F");
    expect(m1.score).toBe(50);
    expect(m1.scope).toContain("one Critical is an F");
    // GitLab #2898: the count holds credentials no run tested, so nothing calls it verified.
    expect(`${m1.measure} ${m1.scope}`).not.toMatch(/\bverified\b/);
  });
});

// GitLab #2218: a free scan graded the tree around a file the operating system refused it, and the report never named
// that file. Every row that assessed something now says what it did not read; a row that assessed nothing needs no note.
describe("paths the audit could not read", () => {
  it("are named in the scope of every assessed row and in no not-assessed row", () => {
    const s = buildHealthScorecard(input({ unreadablePaths: ["locked/", "src/secret.ts"] }));
    const note = "Not read by this row: 2 path(s) the audit could not read (locked/, src/secret.ts); M1-UNREAD-00 names each";
    const assessed = s.dimensions.filter((row) => row.status !== "not-assessed");
    expect(assessed.length).toBeGreaterThan(0);
    for (const row of assessed) expect(row.scope, row.module).toContain(note);
    for (const row of s.dimensions.filter((dimension) => dimension.status === "not-assessed")) expect(row.scope, row.module).not.toContain("Not read by this row");
    expect(buildHealthScorecard(input()).dimensions.some((row) => row.scope.includes("Not read by this row"))).toBe(false);
  });
});

// GitLab #2254: a link out of the target, a loop, a FIFO and a file whose path the identity contract refuses are each
// named by their own M1 row, and every row that assessed something now says it did not read them.
describe("paths the audit did not follow, open or admit", () => {
  it("are named in the scope of every assessed row and in no not-assessed row", () => {
    const s = buildHealthScorecard(input({ unfollowedPaths: ["src/linked.ts"], unadmittedPaths: ["src/a\u0001.ts"] }));
    const assessed = s.dimensions.filter((row) => row.status !== "not-assessed");
    expect(assessed.length).toBeGreaterThan(0);
    for (const row of assessed) {
      expect(row.scope, row.module).toContain("Not read by this row: 1 path(s) the audit did not follow or open, a link the scan did not follow, or a file that is not a regular file (src/linked.ts); M1-ALIAS-00 names each");
      // 361-R1-2: M4, M5, M7 and M9 do read such a file, so no row claims it skipped one; the note says what the inventory declined.
      expect(row.scope, row.module).toContain("The audit's file inventory declined 1 file(s) whose path is outside the target-relative identity contract (src/a%01.ts); M1-PATH-00 names each");
      expect(row.scope, row.module).not.toContain("Not assessed by this row");
    }
    for (const row of s.dimensions.filter((dimension) => dimension.status === "not-assessed")) expect(row.scope, row.module).not.toMatch(/M1-ALIAS-00|M1-PATH-00/);
    expect(buildHealthScorecard(input()).dimensions.some((row) => /M1-ALIAS-00|M1-PATH-00/.test(row.scope))).toBe(false);
  });
});

// GitLab #2316: the client's jscpd settings the duplication run did not apply are named in M4's row, which the text report
// prints whole.
describe("jscpd settings the duplication run did not apply", () => {
  const graded = { duplication: { percentage: 3, duplicatedLines: 30, totalLines: 1000 } };
  it("are named in M4's scope and in the rendered text report", () => {
    const s = buildHealthScorecard(input({ ...graded, duplicationSettingsNotApplied: ["reporters", "store"] }));
    const m4 = s.dimensions.find((row) => row.module === "M4")!;
    const sentence = `Settings in the project's jscpd configuration (.jscpd.json or the jscpd key of package.json) this scan did not apply: "reporters", "store". The duplication result was measured as if they were absent, because the scan chooses where the duplication engine reads and writes and which of its clones are reported.`;
    expect(m4.status).toBe("graded");
    expect(m4.scope).toContain(sentence);
    expect(renderScorecard(s).join(" ").replace(/\s+/g, " ")).toContain(sentence);
    for (const row of s.dimensions.filter((dimension) => dimension.module !== "M4")) expect(row.scope, row.module).not.toContain("jscpd configuration");
  });

  it("names the first ten and counts the rest", () => {
    const names = Array.from({ length: 12 }, (_, i) => `key${i}`);
    const m4 = buildHealthScorecard(input({ ...graded, duplicationSettingsNotApplied: names })).dimensions.find((row) => row.module === "M4")!;
    expect(m4.scope).toContain('"key9", and 2 more.');
    expect(m4.scope).not.toContain('"key10"');
  });

  it("add nothing when every setting was applied", () => {
    const m4 = buildHealthScorecard(input({ ...graded, duplicationSettingsNotApplied: [] })).dimensions.find((row) => row.module === "M4")!;
    expect(m4.scope).not.toContain("jscpd configuration");
  });
});

describe("the shared grade curve", () => {
  it("puts density band edges exactly on the published letter boundaries", () => {
    expect(densityScore(0, 10)).toBe(100);
    expect(densityScore(10, 10)).toBe(90); // 1.0 per kloc — the A/B edge
    expect(densityScore(25, 10)).toBe(80); // 2.5 — B/C
    expect(densityScore(50, 10)).toBe(70); // 5.0 — C/D
    expect(densityScore(100, 10)).toBe(60); // 10.0 — D/F
    expect(densityScore(200, 10)).toBeLessThan(60);
  });

  it("puts duplication band edges on the same boundaries and floors at zero", () => {
    expect(duplicationScore(0)).toBe(100);
    expect(duplicationScore(2)).toBe(90);
    expect(duplicationScore(5)).toBe(80);
    expect(duplicationScore(20)).toBe(60);
    expect(duplicationScore(100)).toBe(0);
  });

  it("cannot score an empty codebase as failing", () => {
    expect(densityScore(0, 0)).toBe(100);
  });
});

describe("M8 — 'no tests' is itself a gradable finding (the correction's third bullet)", () => {
  const withTests = [...EMPTY_SOURCE, { path: "app/page.test.tsx", text: "it('works', () => {});\n" }];

  it("grades a target with no test files at all as F, with no execution involved", () => {
    const m8 = buildHealthScorecard(input()).dimensions.find((d) => d.module === "M8")!;
    expect(m8.status).toBe("graded");
    expect(m8.grade).toBe("F");
    expect(m8.score).toBe(0);
    expect(m8.measure).toContain("no test or spec files found");
  });

  it("calls out a declared test script with nothing behind it — the loudest form of it", () => {
    const m8 = buildHealthScorecard(input({ testRunnerDeclared: true })).dimensions.find((d) => d.module === "M8")!;
    expect(m8.measure).toContain("despite a test script being declared");
    expect(m8.score).toBe(0);
  });

  it("reports PRESENT tests as an indicator, never a letter — existing is not passing", () => {
    // The over-reach this tier exists to avoid: a letter here would read as a quality verdict on a
    // suite nobody ran. Presence is a fact; quality is a connected-tier claim.
    const m8 = buildHealthScorecard(input({ sources: withTests })).dimensions.find((d) => d.module === "M8")!;
    expect(m8.status).toBe("indicator-only");
    expect(m8.grade).toBeUndefined();
    expect(m8.measure).toContain("1 test/spec file(s)");
    expect(m8.scope).toContain("not a statement that they pass");
  });

  it("puts a no-tests F into the composition, and an indicator out of it", () => {
    expect(buildHealthScorecard(input()).gradedModules).toContain("M8");
    expect(buildHealthScorecard(input({ sources: withTests })).gradedModules).not.toContain("M8");
  });
});

describe("the product/test split — the scorecard owns it so no caller can get it wrong", () => {
  it("keeps test files out of the M5/M7/M9 densities while counting them for M8", () => {
    // Every other consumer of these detectors filters NON_PRODUCT first (src/cli/static-detect.ts,
    // detector-rerun.ts, handrolled-frequency.ts). A finding in a test file is not an audit finding,
    // so grading a target on its own tests would both inflate the count and punish having tests.
    const slopInTest = "export function f(a) { return 1; }\n".repeat(3);
    const onlyTests = [{ path: "app/thing.test.ts", text: slopInTest }];
    const s = buildHealthScorecard(input({ sources: onlyTests, kloc: 0.1 }));
    for (const m of ["M5", "M9"]) {
      expect(s.dimensions.find((d) => d.module === m)!.count, `${m} counted a test file`).toBe(0);
    }
    // #1372: M7 has no product input at all here, so it is not graded rather than graded "A".
    const m7 = s.dimensions.find((d) => d.module === "M7")!;
    expect(m7.status).toBe("not-assessed");
    expect(m7.grade).toBeUndefined();
    expect(m7.score).toBeUndefined();
    expect(m7.reason).toContain("examined 0 product source files");
    expect(m7.reason).toContain("Falsifier:");
    expect(s.dimensions.find((d) => d.module === "M8")!.status).toBe("indicator-only");
  });
});

// ── Operator ruling 2026-07-28 (a): M10 is a Low/Medium/High/Critical EXPOSURE band ────────────
const band = (severity: string, over: Partial<PiiTableBand> = {}): PiiTableBand => ({
  table: `t_${severity}`,
  severity,
  categories: ["PII"],
  columns: 3,
  ...over,
});

describe("M10 risk band — exposure surface, never a protection verdict", () => {
  it("takes the highest per-table sensitivity as the band", () => {
    expect(riskBandOf({ tables: 2, columns: 6, tableBands: [band("Low"), band("High")] }).band).toBe("High");
    expect(riskBandOf({ tables: 2, columns: 6, tableBands: [band("Low"), band("Medium")] }).band).toBe("Medium");
  });

  it("raises the band one step on volume — the operator's third named input", () => {
    const bands = Array.from({ length: 12 }, (_, i) => band("Medium", { table: `t${i}` }));
    const r = riskBandOf({ tables: 12, columns: 36, tableBands: bands });
    expect(r.band).toBe("High");
    expect(r.derivation).toContain("raises the band one step");
  });

  it("never escalates past Critical, and says so truthfully instead of claiming the volume was low", () => {
    // The bug this pins: an at-ceiling band took the "below the threshold" branch and printed a
    // sentence that was simply false about the target's own table count.
    const bands = Array.from({ length: 18 }, (_, i) => band(i === 0 ? "Critical" : "Low", { table: `t${i}` }));
    const r = riskBandOf({ tables: 18, columns: 40, tableBands: bands });
    expect(r.band).toBe("Critical");
    expect(r.derivation).toContain("at or above the 10-table volume threshold");
    expect(r.derivation).not.toContain("below the 10-table volume threshold");
  });

  it("rates a schema with no classified columns Low, and says why", () => {
    const r = riskBandOf({ tables: 0, columns: 40, tableBands: [] });
    expect(r.band).toBe("Low");
    expect(r.derivation).toContain("No table in your schema");
  });

  it("states in the output what the band does NOT mean", () => {
    // A client must not read `Critical` as "you have been breached" or `Low` as "your PII is safe".
    const m10 = buildHealthScorecard(input({ pii: { tables: 3, columns: 9, tableBands: [band("Critical")] } })).dimensions.find((d) => d.module === "M10")!;
    expect(m10.bandCaveat).toContain("NOT a statement that your data has been");
    expect(m10.bandCaveat).toContain("NOT a verdict on your access controls");
    expect(m10.bandCaveat).toMatch(/`Low` band does NOT mean your data is protected/);
    expect(m10.bandDerivation).toBeTruthy();
  });

  it("keeps the selected table identities and column totals when the evidence cap is reached", () => {
    const tableBands = [
      band("Medium", { table: "accounts", columns: 2 }),
      band("Critical", { table: "patients", columns: 3 }),
      band("Critical", { table: "cards", columns: 2 }),
      band("Low", { table: "contacts", columns: 1 }),
      band("Medium", { table: "members", columns: 3 }),
      band("Low", { table: "audit_users", columns: 1 }),
      band("High", { table: "secrets", columns: 1 }),
    ];
    const m10 = buildHealthScorecard(input({ pii: { tables: 7, columns: 13, tableBands } })).dimensions.find((row) => row.module === "M10")!;
    expect(m10.evidence?.examples.map(({ location, occurrences }) => [location, occurrences])).toEqual([
      ["patients", 3], ["cards", 2], ["secrets", 1], ["members", 3], ["accounts", 2],
    ]);
    expect(m10.evidence).toMatchObject({ totalShapes: 7, totalFindings: 13, hiddenShapes: 2, hiddenFindings: 2, capped: true });
    const zero = buildHealthScorecard(input({ pii: { tables: 0, columns: 0, tableBands: [] } })).dimensions.find((row) => row.module === "M10")!;
    expect(zero.evidence).toMatchObject({ examples: [], totalShapes: 0, totalFindings: 0, hiddenShapes: 0, hiddenFindings: 0, capped: false });
  });

  it("sits beside the letter grades and is never averaged into them", () => {
    const clean = buildHealthScorecard(input({ duplication: { percentage: 0, duplicatedLines: 0, totalLines: 9000 } }));
    const withCritical = buildHealthScorecard(
      input({ duplication: { percentage: 0, duplicatedLines: 0, totalLines: 9000 }, pii: { tables: 3, columns: 9, tableBands: [band("Critical")] } }),
    );
    expect(withCritical.dimensions.find((d) => d.module === "M10")!.band).toBe("Critical");
    expect(withCritical.score).toBe(clean.score); // a Critical band moved the composite by nothing
    expect(withCritical.gradedModules).not.toContain("M10");
    expect(withCritical.scopeSentence).toContain("Critical data-exposure rating");
  });
});

// ── Operator ruling 2026-07-28 (b): 5 examples per dimension, as a DISCLOSED rollup ────────────
const f = (taxonomy: string, location: string): Finding => ({
  id: `${taxonomy}-${location}`, title: `${taxonomy} title`, severity: "Low", confidence: "Confirmed",
  category: "c", taxonomy, location, status: "Open", evidence: "e", impact: "i", fix: "x",
  value: 1, ease: 1, safety: 1,
});

describe("the evidence cap is a DISCLOSED ROLLUP, not a truncation", () => {
  const many = [
    ...Array.from({ length: 23 }, (_, i) => f("shape-a", `a${i}.ts:1`)),
    ...Array.from({ length: 10 }, (_, i) => f("shape-b", `b${i}.ts:1`)),
    ...Array.from({ length: 6 }, (_, i) => f(`shape-c${i}`, `c${i}.ts:1`)),
    ...Array.from({ length: 8 }, (_, i) => f(`shape-d${i}`, `d${i}.ts:1`)),
  ];

  it("shows at most 5 shapes but reports the TRUE totals beside them", () => {
    const r = rollupExamples(many);
    expect(r.examples).toHaveLength(EXAMPLES_SHOWN);
    expect(r.totalFindings).toBe(47); // 23 + 10 + 6 + 8 — the real number, not the shown one
    expect(r.totalShapes).toBe(16);
    expect(r.capped).toBe(true);
    expect(r.hiddenShapes + r.examples.length).toBe(r.totalShapes);
    expect(r.hiddenFindings + r.examples.reduce((sum, e) => sum + e.occurrences, 0)).toBe(r.totalFindings);
  });

  it("collapses duplicates to ONE row carrying its real count", () => {
    const r = rollupExamples(many);
    const a = r.examples.find((e) => e.shape === "shape-a")!;
    expect(a.occurrences).toBe(23); // not 1, and not 5
    expect(r.examples.filter((e) => e.shape === "shape-a")).toHaveLength(1);
  });

  it("says it is showing everything when there is nothing to hide, rather than padding", () => {
    const r = rollupExamples([f("only", "x.ts:1"), f("only", "y.ts:2")]);
    expect(r.capped).toBe(false);
    expect(r.totalShapes).toBe(1);
    expect(r.hiddenShapes).toBe(0);
    expect(r.examples[0]!.occurrences).toBe(2);
  });

  it("orders by frequency so the cap keeps the shapes that matter most, deterministically", () => {
    expect(rollupExamples(many).examples.map((e) => e.occurrences)).toEqual([23, 10, 1, 1, 1]);
    expect(rollupExamples([...many].reverse()).examples.map((e) => e.shape)).toEqual(rollupExamples(many).examples.map((e) => e.shape));
  });

  it("GRADES ON THE FULL SET, never on the five shown rows — the easiest way to get this wrong", () => {
    // 47 findings in 1k lines is F-territory; the same dimension scored on the 5 SHOWN rows would
    // read as an A. If these two ever agree, the grade has started following the truncated view.
    const dim = buildHealthScorecard(input({ m1: { grade: "A", score: 100, gradedCount: 47, indicatorCount: 0, findings: many } })).dimensions.find(
      (d) => d.module === "M1",
    )!;
    expect(dim.evidence!.totalFindings).toBe(47);
    expect(dim.evidence!.examples).toHaveLength(EXAMPLES_SHOWN);
    // M1's own grade is passed through verbatim, so assert the density path directly too:
    expect(densityScore(47, 1)).toBeLessThan(densityScore(EXAMPLES_SHOWN, 1));
    expect(densityScore(47, 1)).toBeLessThan(60);
  });

  it("fails if the cap is ever applied silently — the true total must survive into the row", () => {
    // The regression this exists for: someone slices the list and the totals slice with it, so the
    // report says "5 findings" when 47 exist. That reads as a clean bill of health.
    const dim = buildHealthScorecard(input({ m1: { grade: "F", score: 0, gradedCount: 47, indicatorCount: 0, findings: many } })).dimensions.find(
      (d) => d.module === "M1",
    )!;
    const e = dim.evidence!;
    expect(e.totalFindings).toBeGreaterThan(e.examples.length);
    expect(e.totalShapes).toBeGreaterThan(e.examples.length);
    expect(e.capped).toBe(true);
    expect(e.hiddenFindings).toBeGreaterThan(0);
  });

  it("caps M5/M7/M9 the same way, from the same full set the density was computed on", () => {
    const slop = Array.from({ length: 30 }, (_, i) => ({ path: `lib/f${i}.ts`, text: "export function g(a) { return 1; }\n" }));
    const s = buildHealthScorecard(input({ sources: slop, kloc: 1 }));
    for (const m of ["M5", "M7", "M9"]) {
      const d = s.dimensions.find((x) => x.module === m)!;
      expect(d.evidence, `${m} must disclose its evidence rollup`).toBeDefined();
      expect(d.evidence!.examples.length).toBeLessThanOrEqual(EXAMPLES_SHOWN);
      expect(d.evidence!.totalFindings).toBe(d.count);
    }
  });

  it("grades M5/M7/M9 on all seven real detector findings, never the displayed examples", () => {
    const cases = [
      {
        module: "M5",
        sources: Array.from({ length: 7 }, (_, i) => ({ path: `lib/f${i}.ts`, text: "export function g(a) { return 1; }\n" })),
      },
      {
        module: "M7",
        sources: Array.from({ length: 7 }, (_, i) => ({
          path: `app/p${i}/page.tsx`,
          text: `export default function Page() { return <img src="/${i}.png" alt="x" />; }\n`,
        })),
      },
      {
        module: "M9",
        sources: Array.from({ length: 7 }, (_, i) => ({
          path: `app/p${i}/page.tsx`,
          text: "export default function Page() { return <div>{window.innerWidth}</div>; }\n",
        })),
      },
    ];

    for (const c of cases) {
      const d = buildHealthScorecard(input({ sources: c.sources, framework: "next", kloc: 1 })).dimensions.find((row) => row.module === c.module)!;
      expect(d.count, `${c.module} must use the seven actual findings`).toBe(7);
      expect(d.evidence!.totalFindings).toBe(7);
      expect(d.evidence!.examples.length).toBeLessThan(d.count!);
      expect(d.score).toBe(densityScore(7, 1));
      expect(d.score).not.toBe(densityScore(d.evidence!.examples.length, 1));
    }
  });
});

describe("M7 binds to its own product-source input, not the pricing line count (#1372)", () => {
  const testsOnly = [{ path: "src/a.test.ts", text: "it('a', () => {});\n" }];
  const product = { path: "app/page.tsx", text: "export default function Page() { return <div />; }\n" };

  it("does not grade M7 or credit the aggregate for a tests-only target whose pricing kloc is non-zero", () => {
    const s = buildHealthScorecard(input({ sources: testsOnly, kloc: 5 }));
    const m7 = s.dimensions.find((d) => d.module === "M7")!;
    expect(m7.status).toBe("not-assessed");
    expect(m7.grade).toBeUndefined();
    expect(m7.score).toBeUndefined();
    expect(m7.reason).toContain("1 test/spec file(s)");
    expect(s.gradedModules).not.toContain("M7");
    expect(s.unassessedModules).toContain("M7");
    const graded = s.dimensions.filter((d) => d.status === "graded");
    const mean = graded.reduce((sum, d) => sum + (d.score ?? 0), 0) / graded.length;
    expect(s.score).toBe(Math.round(mean));
  });

  it("keeps M7 gradable for a mixed product/test population", () => {
    const s = buildHealthScorecard(input({ sources: [product, ...testsOnly], kloc: 5 }));
    expect(s.dimensions.find((d) => d.module === "M7")).toMatchObject({ status: "graded", count: 0 });
  });
});

// GitLab #1419. The M5 row merges two producers: graded JS/TS findings and the review-tier polyglot
// findings quick-scan passes as `m5SourceAssessment.reviewFindings`. The CLI test that covers the
// merge end to end (src/cli/quick-scan-python.test.ts) is heavy and binary-gated, so it blocks no
// merge; these cases drive the REAL polyglot producer into the scorecard inside `pnpm verify`.
//
// Scorecard coverage by M5 polyglot language, stated here and enforced by the discovery test below:
//   covered      python, go, rust     (one positive per language, graded-merge and indicator-only)
//   not covered  csharp, c, cpp       (M5 has no classifier: each must reach the row as a counted
//                                      not-assessed disclosure, never as silence)
const SAMPLE_PATH: Record<SourceLanguage, string> = {
  "javascript/typescript": "app/sample.ts",
  python: "app/sample.py",
  go: "app/sample.go",
  rust: "app/sample.rs",
  csharp: "app/Sample.cs",
  c: "app/sample.c",
  cpp: "app/sample.cpp",
};
const POLYGLOT_SCORECARD_CASES = {
  python: { path: "worker.py", text: "def work():\n    try:\n        run()\n    except Exception:\n        pass\n", taxonomy: M5_PYTHON_EMPTY_HANDLER_TAXONOMY, location: "worker.py:4" },
  go: { path: "worker/worker.go", text: "package worker\n\nfunc Work() {\n\tpanic(\"boom\")\n}\n", taxonomy: M5_GO_LIBRARY_PANIC_TAXONOMY, location: "worker/worker.go:4" },
  rust: { path: "src/worker.rs", text: "pub fn work() -> u32 {\n    todo!()\n}\n", taxonomy: M5_RUST_STUB_TAXONOMY, location: "src/worker.rs:2" },
} as const;
const NO_SCORECARD_CLASSIFIER = ["csharp", "c", "cpp"] as const;
const JS_WITH_SLOP = { path: "app/index.ts", text: "// TODO fix\nexport const ready = true;\n" };

function polyglotScorecard(files: { path: string; text: string }[]) {
  const js = files.filter((file) => sourceLanguage(file.path) === "javascript/typescript");
  return buildHealthScorecard(input({
    sources: js,
    kloc: 0.002,
    m5SourceAssessment: {
      reviewFindings: detectM5PolyglotQualityAndCoverageFindings(files),
      kloc: js.length ? 0.002 : 0,
      examinedFiles: files.length,
      gradedFiles: js.length,
      scope: "M5 source rules examined the fixture population.",
    },
  })).dimensions.find((row) => row.module === "M5")!;
}

describe("M5 scorecard: polyglot evidence merge per language (GitLab #1419)", () => {
  it("has a scorecard case for exactly the languages the M5 polyglot classifier examines", () => {
    const receipt = sourcePopulationReceipt("M5", SOURCE_LANGUAGES.map((language) => ({ path: SAMPLE_PATH[language], text: "" })));
    const byStatus = (status: string) => receipt.populations.filter((row) => row.status === status).map((row) => row.language).sort();
    // A language promoted into the M5 classifier lands in `partial` and fails here until it has a case.
    expect(byStatus("partial")).toEqual(Object.keys(POLYGLOT_SCORECARD_CASES).sort());
    expect(byStatus("not-assessed")).toEqual([...NO_SCORECARD_CLASSIFIER].sort());
    expect(byStatus("examined")).toEqual(["javascript/typescript"]);
  });

  describe.each(Object.entries(POLYGLOT_SCORECARD_CASES))("%s", (language, sample) => {
    it("merges its review finding with the graded JS/TS findings on a graded M5 row", () => {
      const m5 = polyglotScorecard([JS_WITH_SLOP, { path: sample.path, text: sample.text }]);
      expect(m5.status).toBe("graded");
      expect(m5.count).toBe(2);
      expect(m5.measure).toContain("1 lower-confidence finding(s), listed below and not graded");
      expect(m5.evidence?.totalFindings).toBe(2);
      expect(m5.evidence?.examples).toContainEqual(expect.objectContaining({ shape: sample.taxonomy, location: sample.location }));
      // GitLab #3159: the bounded rule set is a limit of a step that ran (a method note), not a row the scan could not read.
      expect(m5.notAssessedRows).toBeUndefined();
      expect(m5.reason).toBeUndefined();
      expect(m5.coverageNotes).toEqual([expect.stringContaining(`Method note: M5-SOURCE-COVERAGE-${language.toUpperCase()}: (repo-wide): M5 ${language} source examined by a limited rule set`)]);
    });

    it("carries its review finding alone on an indicator-only M5 row", () => {
      const m5 = polyglotScorecard([{ path: sample.path, text: sample.text }]);
      expect(m5).toMatchObject({ status: "indicator-only", count: 1 });
      expect(m5.grade).toBeUndefined();
      expect(m5.evidence?.examples).toEqual([expect.objectContaining({ shape: sample.taxonomy, location: sample.location })]);
    });
  });

  it.each(NO_SCORECARD_CLASSIFIER)("discloses %s on the M5 row as a counted not-assessed population", (language) => {
    const m5 = polyglotScorecard([JS_WITH_SLOP, { path: SAMPLE_PATH[language], text: "int main(void) { return 0; }\n" }]);
    expect(m5.status).toBe("graded");
    expect(m5.count).toBe(1);
    expect(m5.notAssessedRows).toBe(1);
    expect(m5.reason).toContain(`M5 ${language} source coverage is not-assessed`);
  });
});

// 557-R1-2 (GitLab#4165): the counted entry is not a path, and it can be all that was not read.
describe("the not-read note where names were counted and none is listed", () => {
  const words = "(names too long to open, not all looked for)";
  const notes = (over: Partial<ScorecardInput>): string[] => buildHealthScorecard(input(over)).dimensions.filter((dimension) => dimension.status !== "not-assessed").map((dimension) => dimension.scope);

  it("puts the note on every assessed row", () => {
    const scopes = notes({ unreadablePaths: [], countedUnreadable: [words] });
    expect(scopes.length).toBeGreaterThan(0);
    for (const scope of scopes) expect(scope).toContain(` Not read by this row: names the audit could not read and does not list, ${words}; M1-UNREAD-00 says why`);
  });

  it("writes none where nothing was left unread", () => {
    for (const scope of notes({ unreadablePaths: [], countedUnreadable: [] })) expect(scope).not.toContain("Not read by this row: names");
  });
});
