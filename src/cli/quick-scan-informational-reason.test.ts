// GitLab #1835: the text report's "Informational — not graded" section prints each row's reason, and
// the JSON, HTML and text deliverables carry the same reason for the same row.
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { parseGitleaksFindings } from "../scan/secrets.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { render } from "./quick-scan.js";

const meta = {
  client: "Acme", subtitle: "q", date: "2026-11-22", commit: "abc1234", auditor: "Harvey", confidential: true,
  overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
const row = (file: string, line: number, extra: Record<string, string> = {}) =>
  parseGitleaksFindings([{ RuleID: "private-key", Description: "Private Key", File: file, StartLine: line, Match: "-----BEGIN EC PRIVATE KEY-----", ...extra }], "source");

const docRow = row("contrib/deploying/docker-compose.prod.yml", 7);
const toolingRow = row("scripts/deploy.js", 9);
const flat = (text: string) => text.replace(/\s+/g, " ");
const htmlText = (html: string) => flat(html.replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " "));

describe("informational rows print their reason in the text report (GitLab #1835)", () => {
  it("prints the doc-context reason and the non-shipping reason under their rows", () => {
    expect(docRow).toHaveLength(1);
    expect(toolingRow).toHaveLength(1);
    const text = flat(render(buildQuickScanReport([...docRow, ...toolingRow])));
    expect(text).toContain("Why not graded:");
    expect(text).toContain("Reclassified from Critical (GitLab #546)");
    expect(text).toContain("Reclassified from Critical (GitLab #1715)");
    expect(text).toContain("scripts/deploy.js");
  });

  it("limits 'near-certainly placeholders' to the docs/example class and names the #1715 class", () => {
    const text = flat(render(buildQuickScanReport([...toolingRow])));
    expect(text).toContain("near-certainly placeholders), credentials in test files");
    expect(text).toContain("confirm whether real");
  });

  it("the JSON, HTML and text deliverables carry the same reason for the same row", () => {
    for (const rows of [docRow, toolingRow]) {
      const reason = rows[0]!.evidence;
      const json = JSON.parse(JSON.stringify(buildQuickScanReport(rows)));
      expect(json.informational[0].evidence).toBe(reason);
      expect(htmlText(buildHtml({ meta, findings: rows }))).toContain(flat(reason));
      expect(flat(render(buildQuickScanReport(rows)))).toContain(flat(reason));
    }
  });
});
