// GitLab #1866: every mechanical finding located at a line carries a redacted excerpt, not only Semgrep's, and
// a credential that any producer reports is never quoted in an excerpt or trace, in the report or the SARIF.
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { mechanicalFinding } from "./common.js";
import { redactSecrets } from "../secret-redact.js";
import { parseGitleaksFindings, parseTruffleHogFindings } from "./secrets.js";
import { attachSourceExcerpts, redactedLines, WITHHELD_LINE } from "./source-excerpt.js";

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

// GitLab #1866 fix round 2 (306-R1-1, 306-S1-1): the secret scanners print `[<scope>] <path>:<line>`, and
// TruffleHog prints its Filesystem path as the tool gave it. The rows here come from the real parsers.
describe("the credential mask reads the secret scanners' own location shapes", () => {
  const ROOT = "/scan/root";
  const SLACK = "https://hooks.slack.com/services/T0ABCDEFG/B0HIJKLMN/abcdefghijklmnopqrstuvwx";
  const notify = ["import x from 'y';", "// config", `const hook = "${SLACK}";`, "export const url = 'https://api.example.com/v1';", "export default hook;", ""].join("\n");
  const readNotify = (path: string): string | undefined => (path === "lib/notify.js" ? notify : undefined);
  const neighbour = row("M5-x", "lib/notify.js:4", { category: "Maintainability", taxonomy: "Hardcoded endpoint" });
  const gitleaks = (file: string, line?: number, commit?: string) => parseGitleaksFindings([{ RuleID: "slack-webhook-url", Description: "Slack Webhook", File: file, ...(line ? { StartLine: line } : {}), ...(commit ? { Commit: commit } : {}), Match: SLACK, Secret: SLACK }], commit ? "git-history" : "source")[0]!;
  const truffle = (file: string, line?: number) => parseTruffleHogFindings([{ Verified: true, DetectorName: "SlackWebhook", SourceMetadata: { Data: { Filesystem: { file, ...(line ? { line } : {}) } } } }], "source")[0]!;
  const leaks = (credential: Finding, root?: string): boolean => JSON.stringify(attachSourceExcerpts([credential, neighbour], readNotify, root)).includes(SLACK);

  it("the planted webhook is one the secret redaction leaves in place, so only the mask can hide it", () => {
    expect(redactSecrets(notify)).toContain(SLACK);
  });

  it("masks the line of a gitleaks source row in a neighbouring finding's excerpt, and in the row's own", () => {
    const credential = gitleaks("lib/notify.js", 3);
    expect(credential.location).toBe("[source] lib/notify.js:3");
    const [own, next] = attachSourceExcerpts([credential, neighbour], readNotify);
    expect(next!.sourceSnippet!.lines[1]).toBe(WITHHELD_LINE);
    expect(own!.sourceSnippet!.lines[2]).toBe(WITHHELD_LINE);
    expect(JSON.stringify([own, next])).not.toContain(SLACK);
  });

  it("masks a TruffleHog Filesystem row whether its path is relative, absolute under the scan root or under the scan-scope scratch directory", () => {
    expect(leaks(truffle("lib/notify.js", 3))).toBe(false);
    expect(leaks(truffle(`${ROOT}/lib/notify.js`, 3), ROOT)).toBe(false);
    expect(leaks(truffle("/var/folders/x/T/harvey-scan-scope-abc123/lib/notify.js", 3))).toBe(false);
    // Placed, not merely withheld: the neighbour keeps its excerpt with only line 3 hidden.
    const [, next] = attachSourceExcerpts([truffle(`${ROOT}/lib/notify.js`, 3), neighbour], readNotify, ROOT);
    expect(next!.sourceSnippet!.lines.filter((line) => line === WITHHELD_LINE)).toHaveLength(1);
  });

  it("fails closed: a credential row with no line, or a path the root does not place, withholds the whole file", () => {
    expect(truffle("lib/notify.js").location).toBe("[source] lib/notify.js:?");
    for (const credential of [truffle("lib/notify.js"), gitleaks("lib/notify.js"), truffle("/elsewhere/checkout/lib/notify.js", 3)]) {
      const [, next] = attachSourceExcerpts([credential, neighbour], readNotify, ROOT);
      expect(next!.sourceSnippet).toBeUndefined();
    }
  });

  it("reads a history row as no line of the current file: it neither masks nor gets an excerpt", () => {
    const history = gitleaks("lib/notify.js", 3, "0123456789abcdef");
    expect(history.location).toBe("[git-history] lib/notify.js:3 (commit 0123456789ab)");
    const [own, next] = attachSourceExcerpts([history, neighbour], readNotify);
    expect(own!.sourceSnippet).toBeUndefined();
    expect(next!.sourceSnippet!.lines.includes(WITHHELD_LINE)).toBe(false);
  });

  it("keeps the webhook out of the HTML report and the SARIF built from those findings", () => {
    const findings = attachSourceExcerpts([gitleaks("lib/notify.js", 3), truffle(`${ROOT}/lib/notify.js`, 3), neighbour], readNotify, ROOT);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, {
      client: "Mask fixture", subtitle: "Client report", date: "2026-11-22", commit: "abc1234", auditor: "Harvey",
      confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Mask",
      scope: "controlled fixture", methodology: "producer through report assembly", outOfScope: "No live target",
    }, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    expect(html).toContain("excerpt read at scan time");
    expect(html).not.toContain("hooks.slack.com/services/T0ABCDEFG");
    expect(JSON.stringify(toSarif(document.findings, { coverage: [] }, {}))).not.toContain("hooks.slack.com/services/T0ABCDEFG");
  });
});

// 306-S1-2: the line-for-line PEM blanking pairs a BEGIN only with an END of the same label.
describe("redactedLines on malformed PEM blocks", () => {
  it("blanks a private key interrupted by a foreign END line through its own END", () => {
    const text = "-----BEGIN RSA PRIVATE KEY-----\nAAAAkeyline1\n-----END CERTIFICATE-----\nBBBBkeyline2\n-----END RSA PRIVATE KEY-----\nz";
    const lines = redactedLines(text);
    expect(JSON.stringify(lines)).not.toContain("BBBBkeyline2");
    expect(JSON.stringify(lines)).not.toContain("AAAAkeyline1");
  });

  it("gives no excerpt for a truncated private key followed by a certificate, as before the PEM blanking", () => {
    const text = "-----BEGIN RSA PRIVATE KEY-----\nAAAAkeyline1\n-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\nconst x = `MIIEsecretcontinuation`;\ntail";
    expect(redactedLines(text)).toBeUndefined();
  });

  it("still blanks a well-formed key line for line", () => {
    expect(redactedLines("-----BEGIN RSA PRIVATE KEY-----\nAAAAkeyline1\n-----END RSA PRIVATE KEY-----\nz")).toEqual(["[REDACTED]", "[REDACTED]", "[REDACTED]", "z"]);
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
