import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { esc } from "../report-template/sections.mjs";
import { affectedRangeSentence, describeAffectedRange } from "./affected-range.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { validateFindings, type AffectedRange, type Finding, type ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { findingToTicket } from "./trackers/findings-to-tickets.js";

// GitLab #1576 item 3: an advisory's affected range is a structured Finding field, rendered in ONE notation
// wherever the finding reaches a client: the paid report, SARIF help text and a filed ticket.
const RANGE: AffectedRange = { package: "next-auth", intervals: [{ to: "4.24.12" }, { from: "5.0.0-beta.0", to: "5.0.0-beta.30" }], versions: ["4.30.0"] };
const SENTENCE = "Affected range for next-auth: < 4.24.12 or >= 5.0.0-beta.0 < 5.0.0-beta.30 or exactly 4.30.0.";

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "DEP-OSV-GHSA-x-next-auth@4.19.0", title: "next-auth@4.19.0: advisory", severity: "High", confidence: "Confirmed",
  category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json (next-auth@4.19.0)", status: "Open",
  evidence: "OSV-Scanner matched GHSA-x against next-auth@4.19.0.", impact: "advisory impact",
  fix: "Upgrade next-auth from 4.19.0 to 4.24.12 (4.x line), or to a later line's fix: 5.0.0-beta.30 (5.x line).", value: 3, ease: 4, safety: 4,
  dependency: "next-auth", affectedRange: RANGE, ...over,
});

const meta: ReportMeta = {
  client: "Acme", subtitle: "Dependency review", date: "2026-11-09", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};

describe("describeAffectedRange (#1576)", () => {
  it("writes one notation: comparison terms, joined by 'or', explicit versions last", () => {
    expect(describeAffectedRange(RANGE)).toBe("< 4.24.12 or >= 5.0.0-beta.0 < 5.0.0-beta.30 or exactly 4.30.0");
    expect(describeAffectedRange({ package: "p", intervals: [{ from: "1.0.0", to: "2.0.0", inclusive: true }, {}], versions: [] })).toBe(">= 1.0.0 <= 2.0.0 or every version");
  });

  it("is empty for a finding that carries no range", () => {
    expect(affectedRangeSentence({})).toBe("");
  });
});

describe("the affected range reaches every client-facing seam in that notation (#1576)", () => {
  it("renders it in the paid report, once, with no machine brace notation", () => {
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding()], meta);
    const html = buildHtml(document);
    expect(html.split(esc(SENTENCE))).toHaveLength(2);
    expect(html).not.toMatch(/Affected SEMVER|\{[<>]/);
  });

  it("renders it in SARIF help text after the fix", () => {
    const sarif = toSarif([finding()], { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as unknown as { runs: { tool: { driver: { rules: { help?: { text: string } }[] } } }[] };
    const help = sarif.runs[0]!.tool.driver.rules[0]!.help!.text;
    expect(help).toBe(`${finding().fix} ${SENTENCE}`);
  });

  it("renders it in the ticket body after the fix", () => {
    expect(findingToTicket(finding(), { paid: true }).body).toContain(`**Fix:** ${finding().fix}\n\n${SENTENCE}`);
  });

  it("adds nothing at any seam for a finding without a range", () => {
    const bare = finding();
    delete bare.affectedRange;
    expect(findingToTicket(bare, { paid: true }).body).not.toContain("Affected range");
    const sarif = toSarif([bare], { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as unknown as { runs: { tool: { driver: { rules: { help?: { text: string } }[] } } }[] };
    expect(sarif.runs[0]!.tool.driver.rules[0]!.help!.text).toBe(bare.fix);
  });
});

describe("admission of the affected range (#1576)", () => {
  const admit = (affectedRange: unknown) => validateFindings({ meta, findings: [{ ...finding(), affectedRange } as Finding] }).errors.filter((error) => error.includes("affectedRange"));

  it("admits a well-formed range", () => {
    expect(admit(RANGE)).toEqual([]);
  });

  it.each([
    ["an empty range", { package: "p", intervals: [], versions: [] }],
    ["a scalar", "< 4.24.12"],
    ["an inclusive interval with no end", { package: "p", intervals: [{ from: "1.0.0", inclusive: true }], versions: [] }],
    ["an unknown interval key", { package: "p", intervals: [{ from: "1.0.0", before: "2.0.0" }], versions: [] }],
    ["a missing package", { intervals: [{ to: "1.0.0" }], versions: [] }],
  ])("refuses %s", (_label, value) => {
    expect(admit(value)).toHaveLength(1);
  });
});
