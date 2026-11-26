import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { VitalsReport } from "./hotspot-scan.js";
import { buildRawVitalsExport, prepareVitalsRun, vitalsAvailability, type VitalsHistoryBinding } from "./vitals-history.js";
import { buildResidualScopeInventory } from "./residual-scope.js";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const digest = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

describe("prepareVitalsRun source boundary", () => {
  it.each(["unstaged", "staged", "rename", "directory", "spaced", "cached", "recreated", "rename-recreated"])("preserves the live checkout after %s deletion without refreshing the client index", mode => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-source-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(repo, cache);
    execFileSync("git", ["init", "-q"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "fixture@example.test"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Fixture"], { cwd: repo });
    mkdirSync(join(repo, "src"));
    const deletedPath = mode === "spaced" ? " deleted.ts" : mode === "directory" ? "src/deleted/file.ts" : "src/deleted.ts";
    if (mode === "directory") mkdirSync(join(repo, "src/deleted"));
    writeFileSync(join(repo, deletedPath), "export const deleted = true;\n");
    writeFileSync(join(repo, "src", "modified.ts"), "export const modified = 1;\n");
    writeFileSync(join(repo, "src", "unchanged.ts"), "export const unchanged = true;\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-qm", "fixture"], { cwd: repo });
    if (mode === "rename" || mode === "rename-recreated") {
      execFileSync("git", ["mv", deletedPath, "src/moved.ts"], { cwd: repo });
      if (mode === "rename-recreated") writeFileSync(join(repo, deletedPath), "export const recreated = true;\n");
    }
    else if (mode === "cached") execFileSync("git", ["rm", "--cached", "--", deletedPath], { cwd: repo });
    else if (mode === "recreated") {
      execFileSync("git", ["rm", "--", deletedPath], { cwd: repo });
      writeFileSync(join(repo, deletedPath), "export const recreated = true;\n");
    }
    else if (mode === "staged" || mode === "spaced") execFileSync("git", ["rm", "--", deletedPath], { cwd: repo });
    else if (mode === "directory") execFileSync("git", ["rm", "-r", "--", "src/deleted"], { cwd: repo });
    else rmSync(join(repo, deletedPath));
    writeFileSync(join(repo, "src", "modified.ts"), "export const modified = 2;\n");
    writeFileSync(join(repo, "src", "added.ts"), "export const added = true;\n");
    // A copied checkout retains index stat data from another filesystem instance.
    // Keep bytes unchanged while forcing Git to reconsider its cached timestamps.
    utimesSync(join(repo, "src", "unchanged.ts"), new Date(0), new Date(0));
    const before = digest(join(repo, ".git", "index"));

    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      if (mode === "cached" || mode === "recreated" || mode === "rename-recreated") expect(readFileSync(join(prepared.targetDir, deletedPath), "utf8")).toBe(readFileSync(join(repo, deletedPath), "utf8"));
      else expect(() => readFileSync(join(prepared.targetDir, deletedPath))).toThrow();
      if (mode === "rename" || mode === "rename-recreated") expect(readFileSync(join(prepared.targetDir, "src/moved.ts"), "utf8")).toContain("deleted");
      expect(readFileSync(join(prepared.targetDir, "src", "modified.ts"), "utf8")).toContain("= 2");
      expect(readFileSync(join(prepared.targetDir, "src", "added.ts"), "utf8")).toContain("added");
      expect(digest(join(repo, ".git", "index"))).toBe(before);
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2218: a mode-000 file or directory made the copy throw and M3 fail with "Vitals scratch preflight failed".
  // Each is left out and returned for M3-UNREAD-00, and a Git target's HEAD copy of it is not scored as current.
  it.skipIf(process.getuid?.() === 0).each([true, false])("leaves out and names a mode-000 file and directory (Git checkout: %s)", (withGit) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-unreadable-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(repo, cache);
    mkdirSync(join(repo, "src"));
    mkdirSync(join(repo, "locked"));
    writeFileSync(join(repo, "src", "kept.ts"), "export const kept = 1;\n");
    writeFileSync(join(repo, "src", "secret.ts"), "export const secret = 1;\n");
    writeFileSync(join(repo, "locked", "hidden.ts"), "export const hidden = 1;\n");
    if (withGit) {
      const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
      git("init", "-q");
      git("add", ".");
      git("commit", "-qm", "fixture");
    }
    chmodSync(join(repo, "src", "secret.ts"), 0);
    chmodSync(join(repo, "locked"), 0);
    try {
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.unreadablePaths).toEqual(["locked/", "src/secret.ts"]);
        expect(readFileSync(join(prepared.targetDir, "src", "kept.ts"), "utf8")).toContain("kept");
        expect(existsSync(join(prepared.targetDir, "src", "secret.ts"))).toBe(false);
        expect(existsSync(join(prepared.targetDir, "locked"))).toBe(false);
      } finally {
        prepared.cleanup();
      }
    } finally {
      chmodSync(join(repo, "locked"), 0o755);
    }
  });
});

describe("buildRawVitalsExport (#2206)", () => {
  const binding = (over: Partial<VitalsHistoryBinding> = {}): VitalsHistoryBinding => ({
    sourceRevision: "abc", sourceDirty: false, capturedAt: "2026-10-16T02:00:00.000Z", toolVersion: "0.2.0",
    windows: { churnDays: 90, couplingDays: 180, knowledgeDays: 730, provenanceDays: 30 }, history: { status: "missing", source: "none" }, cacheKey: "k", ...over,
  });
  const raw = JSON.stringify({ mode: "full", hotspots: [], coupling: [], knowledge_risk: [], file_health: { "src/a.ts": 6, "src/b.ts": 7 }, files_analyzed: 2 });

  it("binds the whole file_health population to a clean revision and the exact command, and residual-scope certifies it", () => {
    const out = buildRawVitalsExport(raw, binding(), ["python3", "vitals_cli.py", "report", "--json", "/scratch"]);
    expect(out).toMatchObject({ captureKind: "fresh-rerun", sourceRevision: "abc", sourceDirty: false, filesScored: 2, command: ["python3", "vitals_cli.py", "report", "--json", "/scratch"] });
    expect(out.rawReportSha256).toBe(createHash("sha256").update(raw).digest("hex"));
    expect(Object.keys(out.file_health!)).toEqual(["src/a.ts", "src/b.ts"]);
    const root = mkdtempSync(join(tmpdir(), "harvey-raw-export-target-")); roots.push(root);
    mkdirSync(join(root, "src")); writeFileSync(join(root, "src", "a.ts"), "export {}"); writeFileSync(join(root, "src", "b.ts"), "export {}");
    const row = buildResidualScopeInventory(root, { revision: "abc", vitalsArtifact: JSON.parse(JSON.stringify(out)) }).rows.find((r) => r.domain === "vitals")!;
    expect(row.status).toBe("implemented");
    expect(row.population).toMatchObject({ examined: 2, unresolved: 0, binding: { revision: "abc", declared: 2 } });
    // Changed-revision and empty-population controls reject a false complete result.
    expect(buildResidualScopeInventory(root, { revision: "other", vitalsArtifact: JSON.parse(JSON.stringify(out)) }).rows.find((r) => r.domain === "vitals")!.status).toBe("owned-follow-up");
    const empty = buildRawVitalsExport(JSON.stringify({ hotspots: [], coupling: [], knowledge_risk: [], file_health: {} }), binding(), []);
    expect(buildResidualScopeInventory(root, { revision: "abc", vitalsArtifact: JSON.parse(JSON.stringify(empty)) }).rows.find((r) => r.domain === "vitals")!.status).toBe("owned-follow-up");
  });

  it("refuses to bind a dirty tree or a non-git target to a revision", () => {
    const dirty = buildRawVitalsExport(raw, binding({ sourceDirty: true }), []);
    expect(dirty.sourceRevision).toBeUndefined();
    expect(dirty.unboundReason).toContain("dirty");
    const noGit = buildRawVitalsExport(raw, binding({ sourceRevision: undefined }), []);
    expect(noGit.sourceRevision).toBeUndefined();
    expect(noGit.unboundReason).toContain("not a git checkout");
  });
});

describe("vitalsAvailability measured populations", () => {
  const report: VitalsReport = {
    hotspots: [], coupling: [], knowledge_risk: [], mode: "full", files_analyzed: 7,
    file_health: Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`src/${i}.ts`, 7])),
    trends: { previous_overall: 7, previous_timestamp: 1, days_since: 1, overall_delta: 0, degrading: [], improving: [] },
    provenance: { has_data: true, summary: { total_events: 4, unique_files: 2, total_sessions: 1, first_event: 1, last_event: 2 }, ai_files: [] },
  };

  it("reports only comparable history and current-window signal populations", () => {
    const availability = vitalsAvailability(report, undefined, false, {
      historyComparableFiles: 1,
      knowledgeCandidateFiles: 7,
      knowledgeFilesWithAuthorship: 0,
      aiFilesInWindow: 0,
    });
    expect(availability.historyTrend).toEqual({ status: "examined", unitsExamined: 1 });
    expect(availability.knowledgeRisk).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
    expect(availability.aiProvenance).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
  });

  it("does not label a trend examined when prior and current files do not overlap", () => {
    const availability = vitalsAvailability(report, undefined, false, {
      historyComparableFiles: 0,
      knowledgeCandidateFiles: 7,
      knowledgeFilesWithAuthorship: 7,
      aiFilesInWindow: 2,
    });
    expect(availability.historyTrend).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
    expect(availability.knowledgeRisk).toEqual({ status: "examined", unitsExamined: 7 });
    expect(availability.aiProvenance).toEqual({ status: "examined", unitsExamined: 2 });
  });
});
