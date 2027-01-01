import { describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { M5_HARDCODED_SOURCE_COVERAGE_ID, detectM5HardcodedDeploymentFindings, isM5HardcodedDeploymentSource } from "./detectors/m5-hardcoded-deployment.js";
import { checkWideDirectories } from "./scan/path-identity-coverage.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import {
  detectM5PolyglotQualityAndCoverageFindings,
  formatSourcePopulationReceipt,
  sourcePopulationReceipt,
  withLeftOutDirectories,
} from "./scan/polyglot-quality.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab#3151 (operator ruling 2026-12-19): the hardcoded-deployment check reads JavaScript and TypeScript only. Its row is a
// method note for every target whose product source holds a file of another language, whether or not it also holds JavaScript
// or TypeScript, and it leaves M5 assessed in the assembled report and in the runner; a directory left out of the copy still
// makes M5 partial.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const document = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);
const m5Status = (findings: Finding[]) => document(findings).coverage!.find((row) => row.module === "M5")!.status;

type Source = { path: string; text: string };
const files = (dir: string, ext: string, count: number, text = "x = 1\n"): Source[] => Array.from({ length: count }, (_, i) => ({ path: `${dir}/f${i}.${ext}`, text }));
const typescript = (count: number): Source[] => files("src", "ts", count, "export const v = 1;\n");

/** What detect-static produces for a target's product-source population: the hardcoded row and the polyglot rows. */
const produced = (inventory: readonly Source[], leftOut: { path: string }[] = []): Finding[] => [
  ...detectM5HardcodedDeploymentFindings(inventory.filter(isM5HardcodedDeploymentSource), { productSourceInventory: inventory, leftOutDirectories: leftOut, leftOutRowId: "M1-WIDE-STATIC-00" }),
  ...detectM5PolyglotQualityAndCoverageFindings(inventory, leftOut, "M1-WIDE-STATIC-00"),
  // detect-static writes this row beside them from the same directories (src/cli/static-detect.ts).
  ...checkWideDirectories(leftOut.map((directory) => ({ ...directory, reason: "wider than the bound" })), "M1-WIDE-STATIC-00"),
];
const hardcoded = (found: Finding[]) => found.filter((finding) => finding.id === M5_HARDCODED_SOURCE_COVERAGE_ID);

const CASES = [
  { name: "Flask-only", inventory: [...files("app", "py", 1)], sentence: "It read 0 such file(s) in this run. The product source also holds 1 file(s) of other languages, outside the files it reads (Python 1)." },
  { name: "Go-only", inventory: [...files("cmd", "go", 4)], sentence: "It read 0 such file(s) in this run. The product source also holds 4 file(s) of other languages, outside the files it reads (Go 4)." },
  { name: "Rust-only", inventory: [...files("src", "rs", 2)], sentence: "It read 0 such file(s) in this run. The product source also holds 2 file(s) of other languages, outside the files it reads (Rust 2)." },
  { name: "Flask plus one TypeScript file", inventory: [...files("app", "py", 3), ...typescript(1)], sentence: "It read 1 such file(s) in this run. The product source also holds 3 file(s) of other languages, outside the files it reads (Python 3)." },
  { name: "Python and Go beside two TypeScript files", inventory: [...files("app", "py", 2), ...files("cmd", "go", 1), ...typescript(2)], sentence: "It read 2 such file(s) in this run. The product source also holds 3 file(s) of other languages, outside the files it reads (Python 2, Go 1)." },
] as const;

describe.each(CASES)("the hardcoded-deployment row for $name (GitLab#3151)", ({ inventory, sentence }) => {
  for (const [label, order] of [["as listed", [...inventory]], ["reversed", [...inventory].reverse()]] as const) {
    it(`is one method note with true counts, ${label}, and leaves M5 assessed in the assembled report`, () => {
      const found = produced(order);
      const [row, ...rest] = hardcoded(found);
      expect(rest).toEqual([]);
      expect(row!.coverageClass).toBe("method-limit");
      expect(row!.evidence).toContain(sentence);
      expect(row!.evidence.startsWith("The hardcoded-deployment check reads JavaScript and TypeScript product source only (files ending .js, .jsx, .ts, .tsx, .mjs, .cjs, .mts or .cts, outside generated, test and non-product folders). ")).toBe(true);
      expect(`${row!.title} ${row!.evidence} ${row!.impact}`).not.toMatch(/not.assessed|did not run|not reached/i);
      expect(validateFindings(document([row!])).ok).toBe(true);
      const doc = document(found);
      expect(doc.coverage!.find((r) => r.module === "M5")).toMatchObject({ status: "ran" });
      expect(doc.coverage!.every((r) => r.notices === undefined)).toBe(true);
      expect(doc.findings.map((f) => f.id)).toContain(M5_HARDCODED_SOURCE_COVERAGE_ID);
    });
  }
});

describe("no row when nothing of another language is left unread (GitLab#3151)", () => {
  it("a pure TypeScript app, one whose JavaScript the selector drops, and an empty target give no row", () => {
    expect(hardcoded(produced(typescript(5)))).toEqual([]);
    expect(hardcoded(produced([{ path: "docs/snippet.js", text: "x\n" }]))).toEqual([]);
    expect(hardcoded(produced([]))).toEqual([]);
    expect(m5Status(produced(typescript(5)))).toBe("ran");
  });
});

// populationGap in src/audit-runners.ts is the second path that sets a module's status: the real M5 runner reads the receipt
// detect-static prints and the rows it wrote. These rows run the shipping runner over what the producers write for the target.
describe("the M5 runner agrees with the row (GitLab#3151)", () => {
  const M5 = AUDIT_RUNNERS.find((runner) => runner.module === "M5")!;
  const OUT = "/capture/M5-static.json";
  const run = async (inventory: readonly Source[], leftOut: { path: string }[] = []) => {
    const receipt = withLeftOutDirectories(sourcePopulationReceipt("M5", inventory), leftOut, "M1-WIDE-STATIC-00");
    const detect = `loaded ${inventory.length} source files (${inventory.length} product source, 0 config, 0 test/story) from /target\nidentified ${inventory.length} source files across the polyglot inventory\n${formatSourcePopulationReceipt(receipt)}\n`;
    const rows = produced(inventory, leftOut);
    const context: RunContext = {
      targetDir: "/target",
      captureDir: "/capture",
      readFindings: (path) => (path === OUT ? rows : []),
      env,
      readArtifact: (path) => (path.endsWith("-counts.json") ? { linesCompared: 5000, knipScopes: 2 } : undefined),
      exec: async (_command, argv) => argv.includes("detect-static")
        ? { ok: true, output: detect }
        : { ok: true, output: "[]" },
      exists: () => true,
      isGitRepoRoot: () => true,
      detectOrm: () => "unknown",
    };
    const audit = await runAudit([M5, ...AUDIT_RUNNERS.filter((r) => r.module !== "M5").map((r) => ({ module: r.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) }))], context);
    return { row: audit.recorded.find((entry) => entry.module === "M5")!, findings: audit.findingsByModule.M5 ?? [] };
  };

  it("keeps M5 ran for each case, in either order, with the row delivered and no gap in the reason", async () => {
    for (const { inventory } of CASES) {
      for (const order of [[...inventory], [...inventory].reverse()]) {
        const { row, findings } = await run(order);
        expect(row.status).toBe("ran");
        expect(row.reason ?? "").not.toMatch(/Hardcoded-deployment source coverage|Source-language coverage/);
        expect(findings.map((f) => f.id)).toContain(M5_HARDCODED_SOURCE_COVERAGE_ID);
      }
    }
  });

  it("gives a pure TypeScript app no row and keeps it ran", async () => {
    const { row, findings } = await run(typescript(4));
    expect(row.status).toBe("ran");
    expect(findings.map((f) => f.id)).not.toContain(M5_HARDCODED_SOURCE_COVERAGE_ID);
  });

  it("keeps M5 partial when a directory was left out of the copy, and says the counts are short of it", async () => {
    for (const inventory of [files("app", "py", 1), files("cmd", "go", 2), files("src", "rs", 2), [...files("app", "py", 1), ...typescript(1)]]) {
      const { row, findings } = await run(inventory, [{ path: "gen/wide/" }]);
      expect(row.status).toBe("partial");
      expect(row.reason).toContain("(gen/wide/) was left out of the copy unread");
      const note = findings.find((f) => f.id === M5_HARDCODED_SOURCE_COVERAGE_ID);
      expect(note?.coverageClass).toBe("method-limit");
      const named = produced(inventory, [{ path: "gen/wide/" }]).find((f) => f.id === "M1-WIDE-STATIC-00");
      expect(named?.evidence, "the row the caveat points to is in the same output and names the directory").toContain("gen/wide/");
      expect(note?.evidence).toContain("1 directory wider than the per-directory enumeration bound was left out of the copy (M1-WIDE-STATIC-00 names it), so these counts leave out every file beneath it.");
    }
  });
});
