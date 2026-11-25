import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderReport } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredSecretsEngines } from "./mechanical-secrets-registry.js";
import { resolveScanScope } from "./scan-scope.js";

// GitLab #1993, followed from the secrets phase to the rendered report: the phase builds the framework
// evidence from the scan's own context, a configured route tree keeps its credential's severity, and
// the benign twin's Low row says why, both naming files relative to the target. gitleaks is replaced by
// a stand-in that reports every line carrying a postgresql:// credential, in gitleaks' report shape, so
// the test does not depend on the binary; everything after the tool's report is production code.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFileSync: vi.fn((bin: string, args: string[], opts?: unknown) => {
      if (bin !== "gitleaks") return actual.execFileSync(bin, args, opts as never);
      const dir = args[args.indexOf("-s") + 1]!;
      const rows = readRecursiveSafe(dir).flatMap((rel) => {
        let text: string;
        try {
          text = readFileSync(join(dir, rel), "utf8");
        } catch {
          return [];
        }
        return text.split("\n").flatMap((line, i) => {
          const match = /postgresql:\/\/[^"'\s]+/.exec(line)?.[0];
          return match === undefined ? [] : [{ RuleID: "harvey-db-uri-credentials", Description: "Database URI with credentials", File: join(dir, rel), StartLine: i + 1, Match: match, Secret: match }];
        });
      });
      writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(rows));
      return "";
    }),
  };
});

const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-11-25", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};
const CRED = (pw: string): string => `export const url = "postgresql://svc:${pw}@db.internal:5432/app";\n`;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("route-tree framework evidence reaches the delivered report (GitLab #1993)", () => {
  it("raises the configured tree to Critical and keeps the twin Low with its reason, in the rendered HTML", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-route-tree-delivery-"));
    dirs.push(dir);
    const files: Record<string, string> = {
      "site/vercel.json": "{}",
      "site/api/scripts/cron.ts": CRED("Vq8sitePw2x"),
      "twin/api/scripts/cron.ts": CRED("Tw4twinPw7y"),
    };
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    execFileSync("git", ["init", "-q", dir]);
    execFileSync("git", ["-C", dir, "add", "-A"]);
    const scope = resolveScanScope(dir);
    const context = new MechanicalScanContext(scope.scanDir);
    let findings;
    try {
      findings = runRegisteredSecretsEngines({ originalDir: dir, skipBundleScan: true, secretCandidateIdentity: "route-tree-delivery-test", unitsExamined: context.paths.length, context }).findings
        .map((f) => ({ ...f, location: f.location.replace(`${scope.scanDir}/`, "") }));
    } finally {
      context.dispose();
      scope.cleanup();
    }
    const site = findings.find((f) => f.location.includes("site/api/scripts/cron.ts") && !f.location.includes("twin/"));
    const twin = findings.find((f) => f.location.includes("twin/api/scripts/cron.ts"));
    expect(site?.severity).toBe("Critical");
    expect(site?.evidence).toContain("site/api/scripts/cron.ts is a Vercel function: Vercel deploys every source file under site/api/ as a function, and site/vercel.json configures site as a Vercel project.");
    expect(twin?.severity).toBe("Low");
    expect(twin?.evidence).toContain("could not be established: no vercel.json or .vercel/project.json in twin (GitLab #1993).");
    for (const f of [site, twin]) {
      expect(f?.evidence).not.toContain(tmpdir());
      expect(f?.evidence).not.toContain(scope.scanDir);
      expect(f?.evidence).not.toMatch(/sitePw|twinPw/);
    }

    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
    const htmlPath = join(dir, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("is a Vercel function: Vercel deploys every source file under site/api/ as a function");
    expect(html).toContain("whether the framework serves it could not be established: no vercel.json or .vercel/project.json in twin");
    expect(html).not.toContain(scope.scanDir);
    expect(html).not.toMatch(/sitePw|twinPw/);
  });
});
