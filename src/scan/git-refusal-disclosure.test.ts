import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { renderReport } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredSecretsEngines } from "./mechanical-secrets-registry.js";
import { resolveScanScope } from "./scan-scope.js";

// The whole mechanical scan (src/scan/mechanical.ts) is too heavy for the light suite's budget; this
// follows the same scope -> secrets-phase hand-off it makes, then the delivered report.
// GitLab #1663: git refusing to read a repository (here, git's own dubious-ownership test hook) is
// not "not a repository". The scan must still complete, and the report must say the scope fell back
// to the working tree. Followed through to the rendered HTML: an internal finding is not delivery.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-11-08", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

const dirs: string[] = [];
const hook = process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
afterEach(() => {
  if (hook === undefined) delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
  else process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = hook;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function scanAndRender(refuse: boolean): Promise<{ ids: string[]; reason: string | undefined; html: string }> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-git-refusal-"));
  dirs.push(dir);
  execFileSync("git", ["init", "-q", dir]);
  writeFileSync(join(dir, "app.js"), "export const answer = 42;\n");
  if (refuse) process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = "1";
  // The mechanical scan's own two steps: resolve the scope, then hand its refusal to the secrets phase.
  const scope = resolveScanScope(dir);
  const context = new MechanicalScanContext(scope.scanDir);
  let findings;
  try {
    findings = runRegisteredSecretsEngines({
      scanDir: scope.scanDir, originalDir: dir, scopeGitRefusal: scope.gitRefusal, skipBundleScan: true,
      secretCandidateIdentity: "git-refusal-test", unitsExamined: context.paths.length, context,
    }).findings;
  } finally { scope.cleanup(); }
  const result = { findings };
  const row = result.findings.find((finding) => finding.id === "SEC-TH-GH-00");
  const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, result.findings, META);
  const htmlPath = join(dir, "report.html");
  await renderReport(document, { htmlPath });
  return { ids: result.findings.map((finding) => finding.id), reason: row?.evidence, html: readFileSync(htmlPath, "utf8") };
}

describe("a git refusal is a disclosed scope condition, not an abort (#1663)", () => {
  it("completes the scan and delivers the working-tree fallback in the rendered report", async () => {
    const refused = await scanAndRender(true);
    expect(refused.reason).toMatch(/git refused to read the repository \(.*dubious ownership.*\); the scan scope fell back from tracked files to the working tree, so untracked files may be included/);
    expect(refused.reason).not.toContain(tmpdir());
    expect(refused.html).toContain("fell back from tracked files to the working tree");
    expect(refused.html).toContain("dubious ownership");
  });

  it("says nothing of the kind when git answers normally", async () => {
    const normal = await scanAndRender(false);
    expect(normal.html).not.toContain("fell back from tracked files");
    expect(normal.reason ?? "").not.toContain("git refused");
  });
});
