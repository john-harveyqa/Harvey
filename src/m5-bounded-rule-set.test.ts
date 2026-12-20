import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import {
  detectM5PolyglotQualityAndCoverageFindings,
  formatSourcePopulationReceipt,
  sourcePopulationReceipt,
  withLeftOutDirectories,
} from "./scan/polyglot-quality.js";

// GitLab#3135 (operator ruling 2026-12-19): a language M5 examines with a bounded rule set (Python, Go, Rust) is a method note.
// Every identified file was examined, the notice names what the limited set covers, and M5 stays assessed on that account.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const document = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);
const m5Status = (findings: Finding[]) => document(findings).coverage!.find((row) => row.module === "M5")!.status;

const typescript = (count: number) => Array.from({ length: count }, (_, i) => ({ path: `src/f${i}.ts`, text: `export const v${i} = ${i};\n` }));
const files = (ext: string, count: number, text = "x\n") => Array.from({ length: count }, (_, i) => ({ path: `lib/${ext}/x${i}.${ext}`, text }));
const rows = (sources: { path: string; text: string }[]) => detectM5PolyglotQualityAndCoverageFindings(sources).filter((f) => f.id.includes("SOURCE-COVERAGE"));

const LANGUAGES = [
  {
    language: "python", ext: "py", id: "M5-SOURCE-COVERAGE-PYTHON",
    covers: "`except` handlers whose first statement is `pass` or `...` (M5-PY-EMPTY-EXCEPT)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
  {
    language: "go", ext: "go", id: "M5-SOURCE-COVERAGE-GO",
    covers: "`panic(...)` calls in packages other than `main` (M5-GO-LIBRARY-PANIC)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
  {
    language: "rust", ext: "rs", id: "M5-SOURCE-COVERAGE-RUST",
    covers: "`todo!` and `unimplemented!` stubs, and `unsafe` blocks that call `.unwrap()` (M5-RUST-STUB)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
] as const;

describe.each(LANGUAGES)("M5 $language source coverage row is a method note (GitLab#3135)", ({ language, ext, id, covers, leaves }) => {
  it("declares method-limit with the whole sentence naming what the limited rule set covers, the count and the digests", () => {
    const [row, ...rest] = rows([...typescript(3), ...files(ext, 2)]);
    expect(rest).toEqual([]);
    expect([row!.id, row!.coverageClass]).toEqual([id, "method-limit"]);
    expect(row!.title).toBe(`M5 ${language} source examined by a limited rule set`);
    expect(row!.evidence).toMatch(new RegExp(
      `^All 2 ${language} file\\(s\\) were examined by a bounded high-signal rule set; this is not full semantic coverage\\. `
      + `That rule set covers ${covers.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\. Beyond it, M5 opens ${language} files only for the unused-CSS check's class-name lookups, which report nothing about their code; ${leaves} are not read in them\\. `
      + "Identified=2 \\([0-9a-f]{64}\\); examined=2 \\([0-9a-f]{64}\\)\\. "));
    expect(row!.impact).toBe("The audit does not present a bounded rule set as full semantic coverage. The rule set is a limit of the method: the step examined every identified file with it, so M5 stays assessed on this account.");
    expect(validateFindings(document([row!])).ok).toBe(true);
  });

  it("does not say all files were examined when a directory left out of the copy shortened the count, and M5 stays partial", () => {
    const [row, ...rest] = detectM5PolyglotQualityAndCoverageFindings([...typescript(3), ...files(ext, 2)], [{ path: "gen/wide/" }], "M1-WIDE-STATIC-00").filter((f) => f.id.includes("SOURCE-COVERAGE"));
    expect(rest).toEqual([]);
    expect(row!.evidence).toContain(`2 ${language} file(s) were examined by a bounded high-signal rule set; this is not full semantic coverage. Any ${language} files beneath the directories left out of the copy are outside the copy this step read, and M1-WIDE-STATIC-00 reports those directories. That rule set covers `);
    expect(row!.evidence).toContain("1 directory wider than the per-directory enumeration bound (gen/wide/) was left out of the copy unread, so this count leaves out every file beneath it.");
    expect(row!.evidence).not.toContain("holds further");
    expect(row!.evidence).not.toContain("All 2");
    expect(row!.evidence).toContain("(gen/wide/) was left out of the copy unread");
    expect(row!.impact).toBe("The audit does not present a bounded rule set as full semantic coverage. The rule set is a limit of the method: the step examined every identified file with it. The directories left out of the copy are reported by M1-WIDE-STATIC-00 and keep M5 partial.");
    expect(row!.coverageClass).toBe("method-limit");
  });

  it("leaves M5 assessed whatever the size of the language's population, and says nothing of a notice on the row", () => {
    for (const [ts, count] of [[38, 2], [37, 3], [0, 4], [0, 40], [1000, 11]] as const) {
      const found = rows([...typescript(ts), ...files(ext, count)]);
      expect(found.map((f) => f.coverageClass)).toEqual(["method-limit"]);
      const doc = document(found);
      expect(doc.coverage!.find((r) => r.module === "M5")).toMatchObject({ status: "ran" });
      expect(doc.coverage!.every((r) => r.notices === undefined)).toBe(true);
    }
  });

  it("gives no row to a target with none of the three languages", () => {
    const others = [...typescript(5), ...files(language === "python" ? "go" : "py", 1)];
    expect(rows(others).map((f) => f.id)).not.toContain(id);
    expect(rows(typescript(5))).toEqual([]);
  });
});

describe("a left-out directory's contents are unknown, so no row says what it holds", () => {
  it("Python and Go rows beside a left-out directory that may hold neither claim nothing about its contents", () => {
    const found = detectM5PolyglotQualityAndCoverageFindings([...typescript(3), ...files("py", 1), ...files("go", 1)], [{ path: "assets/icons/" }], "M1-WIDE-STATIC-00").filter((f) => f.id.includes("SOURCE-COVERAGE"));
    expect(found.map((f) => f.id).sort()).toEqual(["M5-SOURCE-COVERAGE-GO", "M5-SOURCE-COVERAGE-PYTHON"]);
    for (const row of found) {
      expect(row.evidence).not.toMatch(/holds|further/);
      expect(row.evidence).toContain("(assets/icons/) was left out of the copy unread, so this count leaves out every file beneath it.");
    }
  });
});

describe("the rows of the three languages together and beside a language with no classifier", () => {
  it("each reads method-limit in either order, and only the language with no classifier above its bound makes M5 partial", () => {
    const three = [...typescript(10), ...files("py", 4), ...files("go", 4), ...files("rs", 4)];
    for (const order of [three, [...three].reverse()]) {
      const found = rows(order);
      expect(found.map((f) => [f.id, f.coverageClass]).sort()).toEqual([["M5-SOURCE-COVERAGE-GO", "method-limit"], ["M5-SOURCE-COVERAGE-PYTHON", "method-limit"], ["M5-SOURCE-COVERAGE-RUST", "method-limit"]]);
      expect(m5Status(found)).toBe("ran");
    }
    // The same three languages beside 3 C# files of 43 (7%): the C# row is above its bound and alone makes M5 partial.
    const withCsharp = [...typescript(30), ...files("py", 4), ...files("go", 4), ...files("rs", 2), ...files("cs", 3)];
    for (const order of [withCsharp, [...withCsharp].reverse()]) {
      const found = rows(order);
      expect(found.map((f) => [f.id, f.coverageClass]).sort()).toEqual([
        ["M5-SOURCE-COVERAGE-CSHARP", "core-not-run"], ["M5-SOURCE-COVERAGE-GO", "method-limit"], ["M5-SOURCE-COVERAGE-PYTHON", "method-limit"], ["M5-SOURCE-COVERAGE-RUST", "method-limit"],
      ]);
      const doc = document(found);
      expect(doc.coverage!.find((r) => r.module === "M5")!.status).toBe("partial");
      expect(doc.coverage!.find((r) => r.module === "M5")!.notices!.map((n) => n.id)).toEqual(["M5-SOURCE-COVERAGE-CSHARP"]);
    }
  });
});

// populationGap in src/audit-runners.ts is the second path that sets a module's status: the real M5 runner reads the receipt
// detect-static prints. These rows run the shipping runner over receipts built by the producer, as the CLI prints them.
describe("the M5 runner agrees with the rows: a bounded rule set alone never makes M5 partial (GitLab#3135)", () => {
  const M5 = AUDIT_RUNNERS.find((runner) => runner.module === "M5")!;
  const status = async (sources: { path: string; text: string }[], leftOut: { path: string }[] = []) => {
    const receipt = withLeftOutDirectories(sourcePopulationReceipt("M5", sources), leftOut, "M1-WIDE-STATIC-00");
    const detect = `loaded ${sources.length} source files (${sources.length} product source, 0 config, 0 test/story) from /target\nidentified ${sources.length} source files across the polyglot inventory\n${formatSourcePopulationReceipt(receipt)}\n`;
    const context: RunContext = {
      targetDir: "/target",
      env,
      exec: async (_command, argv) => argv.includes("detect-static")
        ? { ok: true, output: detect }
        : { ok: true, output: "[]", stderr: "M4 duplication: 1.2% (60/5000 lines) — 3 clone cluster(s)\nM5 dead code across 2 scope(s): 1 unused file(s)" },
      exists: () => true,
      isGitRepoRoot: () => true,
      detectOrm: () => "unknown",
    };
    const audit = await runAudit([M5, ...AUDIT_RUNNERS.filter((r) => r.module !== "M5").map((r) => ({ module: r.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) }))], context);
    return audit.recorded.find((row) => row.module === "M5")!;
  };

  it("keeps M5 ran for Python, Go and Rust of any size, in either order, with no source-language gap in its reason", async () => {
    for (const sources of [
      [...typescript(10), ...files("py", 3)],
      [...typescript(10), ...files("go", 40)],
      [...typescript(10), ...files("rs", 3), ...files("py", 3), ...files("go", 3)],
      [...files("rs", 3), ...typescript(10)].reverse(),
    ]) {
      const row = await status(sources);
      expect(row.status).toBe("ran");
      expect(row.reason ?? "").not.toContain("Source-language coverage");
    }
  });

  it("keeps M5 partial for what still makes it so: a directory left out of the copy, and a language with no classifier above the bounds", async () => {
    const left = await status([...typescript(10), ...files("py", 3)], [{ path: "gen/wide/" }]);
    expect(left.status).toBe("partial");
    expect(left.reason).toContain("python partial (3/3 examined;");
    expect(left.reason).toContain("(gen/wide/) was left out of the copy unread");
    expect(left.reason).toContain("Any python files beneath the directories left out of the copy are outside the copy this step read, and M1-WIDE-STATIC-00 reports those directories.");
    expect(left.reason).not.toMatch(/holds further|further python/);
    const over = await status([...typescript(37), ...files("py", 3), ...files("cs", 3)]);
    expect(over.status).toBe("partial");
    expect(over.reason).toContain("csharp not-assessed (0/3 examined");
    expect(over.reason).not.toContain("python partial");
    const within = await status([...typescript(38), ...files("py", 3), ...files("cs", 2)]);
    expect(within.status).toBe("ran");
  });
});
