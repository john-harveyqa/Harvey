// GitLab #3914: the free text report said how many workflow paths M11 did not read and named none of them. Every path
// here is made up.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildHealthScorecard } from "../health-scorecard.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { checkUnreadWorkflows } from "../scan/gha-permissions.js";
import type { MechanicalSourcePopulation } from "../scan/mechanical.js";
import { writeOutputs } from "./quick-scan.js";

const population = {
  namespace: "made-up", admitted: { files: 0, pathsSha256: "0" }, productJsTs: { files: 0, pathsSha256: "0" }, provenance: "made up.", falsifier: "made up.",
} as unknown as MechanicalSourcePopulation;

// The text report as the CLI writes it, from the producer's own rows, through --out.
function textReport(unreadablePaths: string[], nested: string[] = []): string {
  const rows = checkUnreadWorkflows({
    paths: nested, admittedFileSize: () => 1, unadmittedPaths: [], unreadablePaths, unassessedAliases: [], wideDirectories: [],
  } as unknown as Parameters<typeof checkUnreadWorkflows>[0]);
  const report = buildQuickScanReport(rows);
  const scorecard = buildHealthScorecard({
    m1: { grade: report.grade, score: report.score, gradedCount: 0, indicatorCount: 0, findings: [], coverageRows: [] },
    sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0,
    pipeline: { workflowFiles: 1, semgrepGap: null, findings: rows },
  });
  const dir = mkdtempSync(join(tmpdir(), "harvey-unread-workflows-"));
  const argv = process.argv;
  try {
    process.argv = [...argv, "--out", join(dir, "report.txt")];
    writeOutputs(dir, rows, report, scorecard, population, undefined);
    return readFileSync(join(dir, "report.txt"), "utf8");
  } finally {
    process.argv = argv;
    rmSync(dir, { recursive: true, force: true });
  }
}

const m11 = (text: string): string => text.slice(text.indexOf("    M11 "), text.indexOf("How the grade was composed")).replace(/\s+/g, " ");
const made = (n: number): string[] => Array.from({ length: n }, (_, i) => `.github/workflows/made-up-${String(i).padStart(3, "0")}.yml`);

describe("the free scan's text report names the workflow paths M11 did not read (GitLab #3914)", () => {
  it("names each unread path and each nested file, encoded for a terminal", () => {
    const section = m11(textReport(
      [".github/workflows/made-up-first.yml", ".github/workflows/made-up\u001b[31m second.yml"],
      [".github/workflows/sub/made-up-nested.yml"],
    ));
    expect(section).toContain(".github/workflows/made-up-first.yml (the audit was not permitted to read it)");
    expect(section).toContain(".github/workflows/made-up%1B%5B31m%20second.yml (the audit was not permitted to read it)");
    expect(section).toContain("M11-WORKFLOW-NESTED-00: ");
    expect(section).toContain(".github/workflows/sub/made-up-nested.yml.");
    expect(section).not.toContain("\u001b");
    expect(section).not.toContain("The list stops there");
  });

  it("stops the list at ten, says how many more there are and why", () => {
    const text = textReport(made(500));
    const section = m11(text);
    expect(text.match(/made-up-\d{3}\.yml/g)).toHaveLength(10);
    expect(section).toContain("made-up-009.yml (the audit was not permitted to read it); and 490 more.");
    expect(section).toContain("The list stops there to keep this report short; the rest are counted, not named here.");
  });

  // The nested row's evidence ends at "and N more.", with no sentence after it.
  it("says why the nested-file list stops too", () => {
    const section = m11(textReport([], Array.from({ length: 13 }, (_, i) => `.github/workflows/sub/made-up-${String(i).padStart(2, "0")}.yml`)));
    expect(section).toContain("made-up-09.yml; and 3 more. The list stops there to keep this report short; the rest are counted, not named here.");
  });
});
