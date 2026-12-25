import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type ReportMeta } from "../findings.js";
import { toSarif } from "../sarif.js";
import { checkNonRegistryDependencies, checkUnpinnedDependencies } from "./supply-chain.js";

// The operator accepted that some real camel-case branch names print as `redacted`. The finding's own evidence says why, so the
// findings document, the HTML and SARIF carry it.
const NOTICE = 'A part shown as "redacted" is withheld because the audit could not rule out that it is a credential, so a harmless name can be hidden too.';
const NOTICE_IN_JSON = JSON.stringify(NOTICE).slice(1, -1);
const meta: ReportMeta = {
  client: "Acme", subtitle: "Dependency review", date: "2026-12-14", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// Built at run time: a camel-case word run the printer hides (a two-letter hump inside a long word).
const hiddenBranch = ["fixing", "No", "Update", "On", "SettingChange"].join("");
const source = (branch: string) => `git+https://github.com/example-org/left-pad.git#${branch}`;
const deps = (branch: string) => [{ manifest: "package.json", name: "left-pad", range: source(branch) }];

describe("the report says why a source part prints as redacted", () => {
  it("adds one sentence to the finding when a range is redacted, saying why", () => {
    const [finding] = checkNonRegistryDependencies(deps(hiddenBranch));
    expect(finding!.dependencyRangeEvidence!.edges[0]).toMatchObject({ redacted: true });
    expect(finding!.evidence).toContain("#redacted");
    expect(finding!.evidence.split(NOTICE)).toHaveLength(2);
    expect(finding!.evidence.endsWith(` ${NOTICE}`)).toBe(true);
    expect(finding!.evidence).toContain("left-pad@git+https://github.com/example-org/left-pad.git#redacted");
    expect(finding!.location).toBe("package.json");
    expect(finding!.evidence).not.toMatch(/GitLab|#\d/);
    expect(finding!.evidence).not.toContain(hiddenBranch);
  });

  it("adds nothing when no range is redacted", () => {
    const [finding] = checkNonRegistryDependencies(deps("main"));
    expect(finding!.dependencyRangeEvidence!.edges[0]).toMatchObject({ redacted: false });
    expect(finding!.evidence).not.toContain(NOTICE);
    const cut = checkNonRegistryDependencies(deps(["0123456789ab", "cdef0123456789abcdef0123456789abcdef0123"].join("")));
    expect(cut[0]!.evidence).not.toContain(NOTICE);
    expect(checkUnpinnedDependencies([{ manifest: "package.json", name: "left-pad", range: "^1.0.0" }])[0]!.evidence).not.toContain(NOTICE);
  });

  it("reaches the findings document, the HTML and SARIF, and only when a range is redacted", () => {
    for (const [branch, expected] of [[hiddenBranch, true], ["main", false]] as const) {
      const findings = checkNonRegistryDependencies(deps(branch));
      const document = assembleEngagementDocument([{ module: "M5", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
      expect(validateFindings(document).errors).toEqual([]);
      expect(JSON.stringify(document.findings).includes(NOTICE_IN_JSON)).toBe(expected);
      expect(buildHtml(document).includes(esc(findings[0]!.evidence))).toBe(true);
      expect(buildHtml(document).includes(esc(NOTICE))).toBe(expected);
      const sarif = JSON.stringify(toSarif(document.findings, { coverage: [{ module: "M5", name: "Dependencies", status: "ran" }] }));
      expect(sarif.includes(NOTICE_IN_JSON)).toBe(expected);
    }
  });
});
