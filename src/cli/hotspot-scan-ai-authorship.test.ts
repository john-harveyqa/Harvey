// GitLab#3094: the real hotspot-scan CLI over fixture repositories, with a stand-in `vitals_cli.py` on PATH, so the AI-authorship
// result is followed from git history through the M3 artifact to the assembled document. The stand-in plays the Vitals tool, with
// or without a hook log; the repositories hold synthetic identities only.
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding, type ReportMeta } from "../findings.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "hotspot-scan.ts");

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratch = (prefix: string): string => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
};

// The stand-in's report: three source files all labelled HIGH churn, and a hook log naming `hookFiles` (none when empty).
const FILES = ["src/a.ts", "src/b.ts", "src/c.ts"];
const vitalsReport = (hookFiles: string[]): string => {
  const hotspot = (path: string) => ({ file_path: path, health: 6, role: "core", centrality: 0, churn_data: { changes: 3, lines_added: 1, lines_removed: 1, author_count: 1, last_change: "2026-09-20" }, churn_label: "HIGH", complexity_score: 5, coupling_strength: 0, changes: 3, risk_score: 12 });
  const provenance = hookFiles.length === 0
    ? { has_data: false }
    : { has_data: true, summary: { total_events: 4, unique_files: hookFiles.length, total_sessions: 1, first_event: 1, last_event: 2 }, ai_files: hookFiles.map((file) => ({ file_path: file, edit_count: 1, write_count: 1, last_modified: 1, total_events: 2 })) };
  return JSON.stringify({ mode: "full", hotspots: FILES.map(hotspot), coupling: [], knowledge_risk: [], provenance, overall_health: 6, file_health: Object.fromEntries(FILES.map((file) => [file, 6])), files_analyzed: 3 });
};
// GitLab #2321: the CLI runs a vitals_cli.py found on PATH with `python3 -I`, so the stand-in is Python.
const fakeVitals = (hookFiles: string[]): string => `#!/usr/bin/env python3
import sys
if sys.argv[1:2] == ["version"]:
    print("Vitals v0.2.0")
    sys.exit(0)
print(${JSON.stringify(vitalsReport(hookFiles))})
`;

const git = (cwd: string, args: string[], author = "Sam Example <sam@example.test>"): void => {
  const [name, email] = [author.replace(/ <.*$/, ""), author.replace(/^.*<|>$/g, "")];
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main", ...args], {
    cwd, stdio: "ignore",
    env: { PATH: process.env.PATH, HOME: cwd, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: name, GIT_AUTHOR_EMAIL: email, GIT_COMMITTER_NAME: name, GIT_COMMITTER_EMAIL: email },
  });
};

/** A repository whose first commit holds the three files and whose later commits are `messages`, each touching the file named. */
function repository(commits: Array<{ file: string; message: string; author?: string }>): string {
  const root = scratch("harvey-ai-cli-repo-");
  git(root, ["init", "-q"]);
  mkdirSync(join(root, "src"));
  for (const file of ["a", "b", "c"]) writeFileSync(join(root, "src", `${file}.ts`), `export const ${file} = 0;\n`);
  git(root, ["add", "-A"]);
  git(root, ["commit", "-q", "-m", "Initial commit"]);
  commits.forEach((commit, index) => {
    writeFileSync(join(root, commit.file), `export const x = ${index + 1};\n`);
    git(root, ["add", "-A"]);
    git(root, ["commit", "-q", "-m", commit.message], commit.author);
  });
  return root;
}

interface Artifact {
  availability: { aiProvenance: { status: string; unitsExamined: number; reason?: string } };
  findings: Finding[];
}
function runCli(target: string, hookFiles: string[]): { artifact: Artifact; stdout: string } {
  const bin = scratch("harvey-ai-cli-bin-");
  const cache = scratch("harvey-ai-cli-cache-");
  const home = scratch("harvey-ai-cli-home-");
  writeFileSync(join(bin, "vitals_cli.py"), fakeVitals(hookFiles));
  chmodSync(join(bin, "vitals_cli.py"), 0o755);
  const out = join(cache, "M3.json");
  const stdout = execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", out, "--history-cache", cache], {
    cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: home, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` },
  });
  return { artifact: JSON.parse(readFileSync(out, "utf8")) as Artifact, stdout };
}

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const m3Of = (findings: Finding[]) => {
  const doc = assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` })), { connected: false, dynamic: false, llm: false }, findings, meta);
  expect(validateFindings(doc).ok).toBe(true);
  return doc.coverage!.find((row) => row.module === "M3")!;
};
const byId = (artifact: Artifact, id: string) => artifact.findings.find((finding) => finding.id === id);

describe("hotspot-scan reads AI authorship from the delivered git history (GitLab#3094)", () => {
  it("(a) attributed commits, reconciled with a Vitals hook log: one result, both sources named, a file named by both counted once", () => {
    const target = repository([
      { file: "src/b.ts", message: "Add b\n\nCo-Authored-By: Claude Opus 5 <noreply@anthropic.com>" },
      { file: "src/a.ts", message: "Touch a\n\nMade-with: Cursor" },
      { file: "src/c.ts", message: "Human change" },
    ]);
    const { artifact, stdout } = runCli(target, ["src/a.ts"]);
    const row = byId(artifact, "M3-AIAUTHOR-00")!;
    expect(row).toMatchObject({ coverageClass: "method-limit", confidence: "Confirmed" });
    expect(row.evidence).toContain("read in full; 4 commit(s) examined");
    expect(row.evidence).toContain("2 commit(s) carry AI attribution (Claude 1, Cursor 1; a commit naming two tools counts under each)");
    expect(row.evidence).toContain("Reconciled with the Vitals hook log: 1 file(s) from the hook log, 2 from git history, 1 in both, 2 distinct");
    expect(stdout).toContain("M3 hotspot table");
    // The M3-AIPROV rows: a is named by both sources and b by history alone; c is high churn but attributed by neither.
    expect(byId(artifact, "M3-AIPROV-src/a.ts")!.evidence).toBe("vitals provenance log attributes src/a.ts to AI tooling (Edit/Write events, 30-day window); git history attributes 1 of the 2 change(s) to src/a.ts in its churn window to AI tooling, and labels its churn HIGH.");
    expect(byId(artifact, "M3-AIPROV-src/b.ts")!.evidence).toBe("git history attributes 1 of the 2 change(s) to src/b.ts in its churn window to AI tooling and labels its churn HIGH.");
    expect(byId(artifact, "M3-AIPROV-src/c.ts")).toBeUndefined();
    // The availability row reads AI provenance as examined, in commits, and the module stays ran.
    expect(artifact.availability.aiProvenance).toMatchObject({ status: "examined", unitsExamined: 4 });
    expect(m3Of(artifact.findings).status).toBe("ran");
  });

  it("(a) with no hook log at all: the history alone supplies the result, where the hook-log result was optional-scope", () => {
    const target = repository([{ file: "src/b.ts", message: "Add b\n\nClaude-Session: https://claude.ai/code/session_X" }]);
    const { artifact } = runCli(target, []);
    expect(byId(artifact, "M3-AIPROV-src/b.ts")).toBeDefined();
    expect(artifact.availability.aiProvenance.status).toBe("examined");
    expect(byId(artifact, "M3-AVAILABILITY-00")!.evidence).toContain("AI provenance: examined; 2 unit(s) examined; unit = commit examined in git history; 1 commit(s) carry AI attribution");
  });

  it("(b) the history read in full with no attribution: a method limit stating it, not not-assessed and not not-applicable", () => {
    const target = repository([{ file: "src/b.ts", message: "Human change" }, { file: "src/c.ts", message: "Bump", author: "dependabot[bot] <1+dependabot[bot]@users.noreply.github.com>" }]);
    const { artifact } = runCli(target, []);
    const row = byId(artifact, "M3-AIAUTHOR-00")!;
    expect(row).toMatchObject({ coverageClass: "method-limit", confidence: "Confirmed" });
    expect(row.evidence).toContain("read in full; 3 commit(s) examined");
    expect(row.evidence).toContain("No commit carries AI attribution.");
    expect(row.evidence).toContain("does not show that no AI tool was used");
    expect(row.evidence).toContain("1 commit(s); they are not counted");
    expect(artifact.findings.some((finding) => finding.id.startsWith("M3-AIPROV-"))).toBe(false);
    expect(artifact.availability.aiProvenance).toMatchObject({ status: "examined", unitsExamined: 3 });
    expect(byId(artifact, "M3-AVAILABILITY-00")!.evidence).not.toContain("AI provenance: not-assessed");
    expect(m3Of(artifact.findings).status).toBe("ran");
  });

  it("(c) a target with no git history: core-not-run, stating which, and M3 reads partial", () => {
    const target = scratch("harvey-ai-cli-plain-");
    mkdirSync(join(target, "src"));
    for (const file of ["a", "b", "c"]) writeFileSync(join(target, "src", `${file}.ts`), `export const ${file} = 0;\n`);
    const { artifact } = runCli(target, []);
    const row = byId(artifact, "M3-AIAUTHOR-00")!;
    expect(row).toMatchObject({ coverageClass: "core-not-run", confidence: "N/A" });
    expect(row.evidence).toContain("not read");
    expect(row.evidence).toContain("the target is not inside a git repository, so it was delivered without its history");
    expect(artifact.availability.aiProvenance.status).toBe("failed");
    expect(byId(artifact, "M3-AVAILABILITY-00")!.coverageClass).toBe("core-not-run");
    const partial = m3Of(artifact.findings);
    expect(partial.status).toBe("partial");
    expect(partial.reason).toContain("M3-AIAUTHOR-00");
  });

  it("(c) a shallow clone", () => {
    const source = repository([{ file: "src/b.ts", message: "Human change" }, { file: "src/c.ts", message: "Another" }]);
    const parent = scratch("harvey-ai-cli-shallow-");
    execFileSync("git", ["clone", "-q", "--depth", "1", `file://${source}`, join(parent, "clone")], { stdio: "ignore", env: { PATH: process.env.PATH, HOME: parent, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } });
    const { artifact } = runCli(join(parent, "clone"), []);
    const row = byId(artifact, "M3-AIAUTHOR-00")!;
    expect(row.coverageClass).toBe("optional-scope");
    expect(row.evidence).toContain("shallow clone: only 1 commit(s) delivered");
    expect(artifact.availability.aiProvenance.status).toBe("not-assessed");
    // M3 stays assessed, as on main, with the item listed as not assessed in this run.
    expect(m3Of(artifact.findings).status).toBe("ran");
  });

  it("a pre-captured --report reads the target's history exactly as a live run does (166-R1-3), and M3 keeps the status it had", () => {
    const target = repository([{ file: "src/b.ts", message: "Add b\n\nCo-Authored-By: Claude Opus 5 <noreply@anthropic.com>" }]);
    const report = scratch("harvey-ai-cli-report-");
    const reportPath = join(report, "report.json");
    writeFileSync(reportPath, vitalsReport([]));
    const out = join(report, "M3.json");
    execFileSync("node_modules/.bin/tsx", [CLI, target, "--report", reportPath, "--out", out], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: report } });
    const artifact = JSON.parse(readFileSync(out, "utf8")) as Artifact;
    const row = byId(artifact, "M3-AIAUTHOR-00")!;
    expect(row.coverageClass).toBe("method-limit");
    expect(row.evidence).toContain("read in full; 2 commit(s) examined");
    expect(row.evidence).toContain("1 commit(s) carry AI attribution (Claude 1");
    expect(row.fix).not.toContain("Deliver the full git history");
    expect(byId(artifact, "M3-AIPROV-src/b.ts")).toBeDefined();
    expect(m3Of(artifact.findings).status).toBe("ran");
  });

  it("a --report over a target with no history is outcome (c), as a live run is", () => {
    const target = scratch("harvey-ai-cli-nohistory-");
    const report = scratch("harvey-ai-cli-report-");
    writeFileSync(join(report, "report.json"), vitalsReport([]));
    const out = join(report, "M3.json");
    execFileSync("node_modules/.bin/tsx", [CLI, target, "--report", join(report, "report.json"), "--out", out], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: report } });
    const artifact = JSON.parse(readFileSync(out, "utf8")) as Artifact;
    expect(byId(artifact, "M3-AIAUTHOR-00")).toMatchObject({ coverageClass: "core-not-run" });
    expect(m3Of(artifact.findings).status).toBe("partial");
  });

  it("joins the history and the report on a folder inside a larger repository by repository path (166-R1-1)", () => {
    const root = scratch("harvey-ai-cli-mono-");
    git(root, ["init", "-q"]);
    mkdirSync(join(root, "apps/web/src"), { recursive: true });
    for (const file of ["a", "b", "c"]) writeFileSync(join(root, "apps/web/src", `${file}.ts`), `export const ${file} = 0;\n`);
    git(root, ["add", "-A"]);
    git(root, ["commit", "-q", "-m", "Initial commit"]);
    writeFileSync(join(root, "apps/web/src/b.ts"), "export const b = 1;\n");
    writeFileSync(join(root, "apps/web/src/c.ts"), "export const c = 1;\n");
    git(root, ["add", "-A"]);
    git(root, ["commit", "-q", "-m", "AI\n\nCo-Authored-By: Claude Opus 5 <noreply@anthropic.com>"]);
    const report = JSON.parse(vitalsReport(["apps/web/src/a.ts", "apps/web/src/b.ts"])) as { hotspots: Array<{ file_path: string }>; file_health: Record<string, number> };
    report.hotspots = report.hotspots.map((row) => ({ ...row, file_path: `apps/web/${row.file_path}` }));
    const dir = scratch("harvey-ai-cli-report-");
    writeFileSync(join(dir, "report.json"), JSON.stringify(report));
    const out = join(dir, "M3.json");
    const cli = (env: NodeJS.ProcessEnv): Artifact => {
      execFileSync("node_modules/.bin/tsx", [CLI, join(root, "apps/web"), "--report", join(dir, "report.json"), "--out", out], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: dir, ...env } });
      return JSON.parse(readFileSync(out, "utf8")) as Artifact;
    };
    // GitLab #3114: the repository above the folder is read only when the run names it; un-named, no row comes from its history.
    const unnamed = cli({ HARVEY_REVIEWED_REPOSITORY: undefined });
    expect(byId(unnamed, "M3-AIPROV-apps/web/src/c.ts")).toBeUndefined();
    expect(JSON.stringify(unnamed.findings)).toContain("the audited folder is inside a git repository that starts above it");
    const artifact = cli({ HARVEY_REVIEWED_REPOSITORY: root });
    // a is named by the hook log alone, b by both and c by history alone: a history-only file produces the row on a subfolder target.
    expect(byId(artifact, "M3-AIPROV-apps/web/src/c.ts")!.evidence).toContain("git history attributes 1 of the 2 change(s) to apps/web/src/c.ts");
    expect(byId(artifact, "M3-AIPROV-apps/web/src/b.ts")!.evidence).toContain("vitals provenance log attributes apps/web/src/b.ts");
    expect(byId(artifact, "M3-AIPROV-apps/web/src/b.ts")!.evidence).toContain("git history attributes 1 of the 2 change(s) to apps/web/src/b.ts");
    expect(byId(artifact, "M3-AIPROV-apps/web/src/a.ts")).toBeDefined();
    expect(byId(artifact, "M3-AIAUTHOR-00")!.evidence).toContain("2 file(s) from the hook log, 2 from git history, 1 in both, 3 distinct");
  });
});
