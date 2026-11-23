// GitLab #1866: every mechanical finding located at a line carries a redacted excerpt, not only Semgrep's, and
// a credential that any producer reports is never quoted in an excerpt or trace, in the report or the SARIF.
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { mechanicalFinding } from "./common.js";
import { attachSourceExcerpts, WITHHELD_LINE } from "./source-excerpt.js";

// A literal the repository's secret redaction does not recognise: only the credential mask can keep it out.
const PLANTED = "Zx9qLm2Pw7Rt4Vb8Nc6Hd3Jf";
const FILES: Record<string, string> = {
  "lib/admin.ts": [
    "import { createClient } from \"@supabase/supabase-js\";",
    `const key = "${PLANTED}";`,
    "export const admin = createClient(url, key);",
    "export function rows() {",
    "  return admin.from(\"t\").select(\"*\");",
    "}",
    "",
  ].join("\n"),
  "app/api/x/route.ts": "export async function GET(req: Request) {\n  const q = new URL(req.url).searchParams;\n  return Response.json(await load(q.get(\"id\")));\n}\n",
};
const read = (path: string): string | undefined => FILES[path];

const row = (id: string, location: string, extra: Partial<Finding> = {}): Finding => ({
  ...mechanicalFinding({ id, title: id, severity: "High", category: "Broken access control", taxonomy: "Fixture taxonomy", location, evidence: "e", impact: "i", fix: "f", precisionTier: "review" }),
  ...extra,
});
const credential = row("SEC-SRL-lib-admin-ts", "lib/admin.ts:2", { category: "Secret exposure", taxonomy: "Service-role key in source", cwe: ["CWE-798: Use of Hard-coded Credentials"] });

describe("attachSourceExcerpts (GitLab #1866)", () => {
  it("gives a non-Semgrep finding at path:line the bounded excerpt around that line", () => {
    const [located] = attachSourceExcerpts([row("AUTH-x", "app/api/x/route.ts:3")], read);
    expect(located!.sourceSnippet).toEqual({ startLine: 1, highlight: 3, lines: [
      "export async function GET(req: Request) {",
      "  const q = new URL(req.url).searchParams;",
      "  return Response.json(await load(q.get(\"id\")));",
      "}",
      "",
    ] });
  });

  it("gives none to a repo-wide row, a file the context does not admit, a line past the end, or a binary file", () => {
    const binary = (path: string) => (path === "bin.ts" ? "a\0b" : read(path));
    const rows = attachSourceExcerpts([row("A", "(repo-wide)"), row("B", "declined.ts:1"), row("C", "app/api/x/route.ts:99"), row("D", "bin.ts:1")], binary);
    expect(rows.map((finding) => finding.sourceSnippet)).toEqual([undefined, undefined, undefined, undefined]);
  });

  it("withholds the credential's own line in its excerpt, and that line in every other finding's excerpt in the file", () => {
    const [own, neighbour] = attachSourceExcerpts([credential, row("M5-x", "lib/admin.ts:3", { category: "Maintainability", taxonomy: "Fixture" })], read);
    expect(own!.sourceSnippet!.lines[1]).toBe(WITHHELD_LINE);
    expect(neighbour!.sourceSnippet!.lines.filter((line) => line === WITHHELD_LINE)).toHaveLength(1);
    expect(JSON.stringify([own, neighbour])).not.toContain(PLANTED);
  });

  it("masks a Semgrep excerpt and trace with a credential line that only another producer reported", () => {
    const semgrep = row("SEM-1", "lib/admin.ts:3", {
      sourceSnippet: { startLine: 1, highlight: 3, lines: FILES["lib/admin.ts"]!.split("\n").slice(0, 5) },
      taintTrace: { source: { line: 2, text: `const key = "${PLANTED}";` }, intermediates: [], sink: { line: 3, text: "export const admin = createClient(url, key);" } },
    });
    const [masked] = attachSourceExcerpts([semgrep, credential], read);
    expect(JSON.stringify(masked)).not.toContain(PLANTED);
    expect(masked!.taintTrace!.source.text).toBe(WITHHELD_LINE);
    expect(masked!.taintTrace!.sink.text).toBe("export const admin = createClient(url, key);");
  });

  it("returns the same finding object when there is nothing to add, and the same bytes on a second run", () => {
    const unlocated = row("A", "(repo-wide)");
    expect(attachSourceExcerpts([unlocated], read)[0]).toBe(unlocated);
    const input = [credential, row("AUTH-x", "app/api/x/route.ts:3")];
    expect(JSON.stringify(attachSourceExcerpts(input, read))).toBe(JSON.stringify(attachSourceExcerpts(input, read)));
  });
});

describe("a planted credential stays out of the delivered report and SARIF (GitLab #1866)", () => {
  const META = {
    client: "Excerpt fixture", subtitle: "Client report", date: "2026-11-22", commit: "abc1234", auditor: "Harvey",
    confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Excerpts",
    scope: "controlled fixture", methodology: "producer through report assembly", outOfScope: "No live target",
  };

  it("shows the excerpt with the credential line withheld in the HTML and the SARIF region", () => {
    const findings = attachSourceExcerpts([credential, row("M5-x", "lib/admin.ts:3", { category: "Maintainability", taxonomy: "Fixture" })], read);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: [] }, {}));
    expect(html).toContain("excerpt read at scan time");
    expect(html).toContain("export const admin = createClient(url, key);");
    expect(html).toContain("[withheld: this line carries a credential");
    expect(sarif).toContain("[withheld: this line carries a credential");
    expect(html).not.toContain(PLANTED);
    expect(sarif).not.toContain(PLANTED);
  });
});
