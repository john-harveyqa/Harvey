// GitLab #1866: every mechanical finding located at a line carries a redacted excerpt, not only Semgrep's, and
// a credential that any producer reports is never quoted in an excerpt or trace, in the report or the SARIF.
import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { TRACE_TEXT_LIMIT, validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { mechanicalFinding } from "./common.js";
import { redactSecrets } from "../secret-redact.js";
import { classifyLeftoverAuth } from "./leftover-auth.js";
import { parseGitleaksFindings, parseTruffleHogFindings } from "./secrets.js";
import { attachSourceExcerpts, clip, redactedLines, WITHHELD_LINE } from "./source-excerpt.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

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

  // GitLab #2153: the migration-SQL producers write `path:line (qualifier)`, a qualifier that can hold parentheses.
  it.each([
    ["app/api/x/route.ts:3 (public.profiles.profiles_select_self)"],
    ["app/api/x/route.ts:3 (public.issue_refund(order_id, amount))"],
    ["app/api/x/route.ts:3 (public.nocode_all_invoices())"],
  ])("gives the excerpt to a finding at %s, and masks a credential row of that shape", (location) => {
    const [located] = attachSourceExcerpts([row("SB-x", location)], read);
    expect(located!.sourceSnippet).toMatchObject({ startLine: 1, highlight: 3 });
    const qualified = row("SEC-SRL-lib-admin-ts", location.replace("app/api/x/route.ts:3", "lib/admin.ts:2"), { category: "Secret exposure", taxonomy: "Service-role key in source", cwe: ["CWE-798: Use of Hard-coded Credentials"] });
    const [, neighbour] = attachSourceExcerpts([qualified, row("M5-x", "lib/admin.ts:3", { category: "Maintainability", taxonomy: "Fixture" })], read);
    expect(neighbour!.sourceSnippet!.lines[1]).toBe(WITHHELD_LINE);
    expect(JSON.stringify(neighbour)).not.toContain(PLANTED);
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
  const WEBHOOK = "https://chat.example.com/hooks/T0ABCDEFG/B0HIJKLMN/abcdefghijklmnopqrstuvwx";
  const notify = ["import x from 'y';", "// config", `const hook = "${WEBHOOK}";`, "export const url = 'https://api.example.com/v1';", "export default hook;", ""].join("\n");
  const readNotify = (path: string): string | undefined => (path === "lib/notify.js" ? notify : undefined);
  const neighbour = row("M5-x", "lib/notify.js:4", { category: "Maintainability", taxonomy: "Hardcoded endpoint" });
  const gitleaks = (file: string, line?: number, commit?: string) => parseGitleaksFindings([{ RuleID: "slack-webhook-url", Description: "Slack Webhook", File: file, ...(line ? { StartLine: line } : {}), ...(commit ? { Commit: commit } : {}), Match: WEBHOOK, Secret: WEBHOOK }], commit ? "git-history" : "source")[0]!;
  const truffle = (file: string, line?: number) => parseTruffleHogFindings([{ Verified: true, DetectorName: "SlackWebhook", SourceMetadata: { Data: { Filesystem: { file, ...(line ? { line } : {}) } } } }], "source")[0]!;
  const leaks = (credential: Finding, root?: string): boolean => JSON.stringify(attachSourceExcerpts([credential, neighbour], readNotify, root)).includes(WEBHOOK);

  it("the planted webhook is one the secret redaction leaves in place, so only the mask can hide it", () => {
    expect(redactSecrets(notify)).toContain(WEBHOOK);
  });

  it("masks the line of a gitleaks source row in a neighbouring finding's excerpt, and in the row's own", () => {
    const credential = gitleaks("lib/notify.js", 3);
    expect(credential.location).toBe("[source] lib/notify.js:3");
    const [own, next] = attachSourceExcerpts([credential, neighbour], readNotify);
    expect(next!.sourceSnippet!.lines[1]).toBe(WITHHELD_LINE);
    expect(own!.sourceSnippet!.lines[2]).toBe(WITHHELD_LINE);
    expect(JSON.stringify([own, next])).not.toContain(WEBHOOK);
  });

  it("masks a TruffleHog Filesystem row whether its path is relative, absolute under the scan root or under the scan-scope scratch directory", () => {
    expect(leaks(truffle("lib/notify.js", 3))).toBe(false);
    expect(leaks(truffle(`${ROOT}/lib/notify.js`, 3), ROOT)).toBe(false);
    expect(leaks(truffle("/var/folders/x/T/harvey-scan-scope-abc123/lib/notify.js", 3))).toBe(false);
    // Placed, not merely withheld: the neighbour keeps its excerpt with only line 3 hidden.
    const [, next] = attachSourceExcerpts([truffle(`${ROOT}/lib/notify.js`, 3), neighbour], readNotify, ROOT);
    expect(next!.sourceSnippet!.lines.filter((line) => line === WITHHELD_LINE)).toHaveLength(1);
  });

  // GitLab#2887: with no root at all an absolute path is placed nowhere, and the file is withheld just as when a root does not hold it.
  it("fails closed when no root is given and a credential row names an absolute path", () => {
    const [own, next] = attachSourceExcerpts([truffle("/elsewhere/checkout/lib/notify.js", 3), neighbour], readNotify);
    expect(own!.sourceSnippet).toBeUndefined();
    expect(next!.sourceSnippet).toBeUndefined();
    expect(JSON.stringify([own, next])).not.toContain(WEBHOOK);
  });

  it("fails closed: a credential row with no line, or a path the root does not place, withholds the whole file", () => {
    expect(truffle("lib/notify.js").location).toBe("[source] lib/notify.js:?");
    for (const credential of [truffle("lib/notify.js"), gitleaks("lib/notify.js"), truffle("/elsewhere/checkout/lib/notify.js", 3)]) {
      const [, next] = attachSourceExcerpts([credential, neighbour], readNotify, ROOT);
      expect(next!.sourceSnippet).toBeUndefined();
    }
  });

  // GitLab#2875: the row above leaves a neighbour with no excerpt to begin with. A Semgrep row arrives with its own excerpt and trace, and in a withheld file
  // the excerpt is dropped from the finding, not left as the producer wrote it, and every trace line is replaced.
  it("drops the excerpt a producer attached, and hides every trace line, when the whole file is withheld", () => {
    const attached = row("SEM-9", "lib/notify.js:4", {
      category: "Code injection",
      sourceSnippet: { startLine: 1, highlight: 4, lines: notify.split("\n").slice(0, 5) },
      taintTrace: { source: { line: 3, text: `const hook = "${WEBHOOK}";` }, intermediates: [{ line: 2, text: "// config" }], sink: { line: 4, text: "export const url = 'https://api.example.com/v1';" } },
    });
    const [, next] = attachSourceExcerpts([truffle("lib/notify.js"), attached], readNotify);
    expect("sourceSnippet" in next!).toBe(false);
    expect(next!.taintTrace).toEqual({ source: { line: 3, text: WITHHELD_LINE }, intermediates: [{ line: 2, text: WITHHELD_LINE }], sink: { line: 4, text: WITHHELD_LINE } });
    expect(JSON.stringify(next)).not.toContain(WEBHOOK);
    // The same row in a file nothing withheld keeps the excerpt it came with.
    const [kept] = attachSourceExcerpts([attached], readNotify);
    expect(kept!.sourceSnippet).toEqual(attached.sourceSnippet);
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
    expect(html).not.toContain("chat.example.com/hooks/T0ABCDEFG");
    expect(JSON.stringify(toSarif(document.findings, { coverage: [] }, {}))).not.toContain("chat.example.com/hooks/T0ABCDEFG");
  });
});

// GitLab #1866 fix round 3 (306-R2-1): only a row that reports a credential it does not place withholds a
// whole file. A whole-file row from another detector names no line to protect.
describe("whole-file withholding is kept to credentials the scan could not place", () => {
  const path = "pages/api/profile/update.js";
  const content = [
    "import { pool } from '../../../lib/db';",
    "export default async function handler(req, res) {",
    "  const id = req.query.id;",
    "  await pool.query(\"UPDATE profiles SET plan = 'free'\");",
    "  eval(req.body.code);",
    "  res.json({ ok: true });",
    "}",
  ].join("\n");
  const read = (p: string): string | undefined => (p === path ? content : undefined);
  const semgrep = row("SEM-x", `${path}:5`, { category: "Code injection", taxonomy: "eval of request input", sourceSnippet: { startLine: 3, highlight: 5, lines: content.split("\n").slice(2, 7) } });
  const m4 = row("M4-x", `${path}:3`, { category: "Duplication", taxonomy: "Duplicate block" });
  const unscopedWrite = classifyLeftoverAuth({ path, content }).filter((finding) => finding.id.startsWith("AUTH-unscoped-write"));

  it("the real leftover-auth row is a bare-path, line-less row the credential test matches", () => {
    expect(unscopedWrite).toHaveLength(1);
    expect(unscopedWrite[0]!.location).toBe(path);
    expect(unscopedWrite[0]!.taxonomy).toMatch(/service-role/i);
  });

  it("keeps the Semgrep excerpt and the M4 excerpt beside an unscoped service-role write row", () => {
    const out = attachSourceExcerpts([semgrep, m4, ...unscopedWrite], read, "/scan");
    expect(out.find((finding) => finding.id === "SEM-x")!.sourceSnippet).toEqual(semgrep.sourceSnippet);
    expect(out.find((finding) => finding.id === "M4-x")!.sourceSnippet?.highlight).toBe(3);
  });

  it("still withholds the file for a line-less Secret exposure row, and a scoped row withholds only its own path", () => {
    const exposure = row("SEC-SRL-x", path, { category: "Secret exposure", taxonomy: "Service-role key in source" });
    expect(attachSourceExcerpts([m4, exposure], read, "/scan")[0]!.sourceSnippet).toBeUndefined();
    const sameName = parseTruffleHogFindings([{ Verified: true, DetectorName: "Custom", SourceMetadata: { Data: { Filesystem: { file: "update.js" } } } }], "source")[0]!;
    expect(sameName.location).toBe("[source] update.js:?");
    expect(attachSourceExcerpts([m4, sameName], read, "/scan")[0]!.sourceSnippet?.highlight).toBe(3);
  });
});

// GitLab #1866 fix round 3 (306-R2-2, 306-S2-1): gitleaks reports a private-key block from BEGIN to END; the
// mask covers that whole span. GitLab #2149: the secret redaction now hides a PGP block too, so the body is hidden
// twice over, and a file no secret scanner flagged keeps it out of the excerpt by the redaction alone.
describe("the mask covers a multi-line gitleaks match", () => {
  const ci = ".github/workflows/ci.yml";
  const pgp = ["name: ci", "on: push", "jobs:", "  x:", "    env:", "      KEY: |", "        -----BEGIN PGP PRIVATE KEY BLOCK-----", "", "        lQOYBF0SECRETBODYLINEONEabcdefghijklmnopqrstuvwxyz", "        SECRETBODYLINETWOabcdefghijklmnopqrstuvwxyzABCDEF", "        SECRETBODYLINETHREEabcdefghijklmnopqrstuvwxyzABCD", "        =SECR", "        -----END PGP PRIVATE KEY BLOCK-----", "    steps: []"].join("\n");
  const read = (p: string): string | undefined => (p === ci ? pgp : undefined);
  const key = parseGitleaksFindings([{ RuleID: "private-key", Description: "Private Key", File: ci, StartLine: 7, EndLine: 13, Secret: "x", Match: "-----BEGIN PGP PRIVATE KEY BLOCK-----" }], "source")[0]!;
  const inside = row("CI-x", `${ci}:10`, { category: "CI/CD pipeline hygiene", taxonomy: "CI config" });

  it("prints the span in the location, and the redaction alone hides the body (GitLab #2149)", () => {
    expect(key.location).toBe(`[source] ${ci}:7-13`);
    expect(redactSecrets(pgp)).not.toMatch(/SECRETBODYLINE|lQOYBF0|=SECR/);
  });

  it("withholds every body line in the key row's excerpt and a neighbour's inside the block", () => {
    const out = attachSourceExcerpts([key, inside], read, "/scan");
    expect(out.every((finding) => finding.sourceSnippet !== undefined)).toBe(true);
    expect(JSON.stringify(out)).not.toMatch(/SECRETBODYLINE|lQOYBF0|=SECR/);
  });

  // GitLab #2149 criterion 2: with no secret scanner's row to mask it, a neighbour's excerpt in findings.json,
  // the delivered HTML report and the SARIF hold no line of the PGP body: the redaction blanks the block line for
  // line, and the file keeps its excerpt.
  it("keeps a PGP body that no scanner reported out of the excerpt, the report and the SARIF", () => {
    const findings = attachSourceExcerpts([inside], read, "/scan");
    expect(findings[0]!.sourceSnippet!.lines).toEqual(["[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]"]);
    const meta = {
      client: "Excerpt fixture", subtitle: "Client report", date: "2026-11-23", commit: "abc1234", auditor: "Harvey",
      confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Excerpts",
      scope: "controlled fixture", methodology: "producer through report assembly", outOfScope: "No live target",
    };
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, meta, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    expect(html).toContain("excerpt read at scan time");
    for (const text of [JSON.stringify(findings), html, JSON.stringify(toSarif(document.findings, { coverage: [] }, {}))]) expect(text).not.toMatch(/SECRETBODYLINE|lQOYBF0|=SECR/);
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

  // 461-R3-1: the quoted values are hidden on top of the cut line, and a hidden 8-character value (or a cut-off
  // `[REDACTE…`) is written as the 10-character marker; a 301-character line made the whole document invalid.
  it.each([
    ["a multi-word quoted value at the cut", 263, "ab cd ef"],
    ["a single-token value the redaction hides, cut inside its marker", 267, "Zq9wX7vB3nK2LmPq"],
  ])("keeps every excerpt line within the bound and the document valid: %s", (_label, pad, value) => {
    const line = `x = { n: "${"n".repeat(pad)}", password: "${value}" };`;
    const file = `a\n${line}\nb\n`;
    const [located] = attachSourceExcerpts([row("M5-long", "src/long.ts:2", { category: "Maintainability", taxonomy: "Fixture" })], (path) => (path === "src/long.ts" ? file : undefined));
    const lengths = located!.sourceSnippet!.lines.map((entry) => entry.length);
    expect(Math.max(...lengths, clip(line).length)).toBeLessThanOrEqual(TRACE_TEXT_LIMIT);
    expect(JSON.stringify(located!.sourceSnippet)).not.toContain(value);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [located!], META, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
  });
});

// 461-R3-2: with a PEM block blanked line for line, the quoted values are read in the blanked text, and the offset steps
// through that text's lines; stepped through the original lines, every range after the block landed off.
describe("redactedLines hides a quoted value after a PEM block at its own place", () => {
  const KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx7vB3nK2LmPqRsTu\n-----END RSA PRIVATE KEY-----";
  const GREETING = `const greeting = "Welcome back to the Acme customer portal, please sign in below";`;

  it("on the same line as ordinary text, which prints whole", () => {
    const lines = redactedLines(`${KEY}\n${GREETING} const db = { password: "ab cd efgh ijkl" };`)!;
    expect(lines.slice(0, 3)).toEqual(["[REDACTED]", "[REDACTED]", "[REDACTED]"]);
    expect(lines[3]).toBe(`${GREETING} const db = { password: "[REDACTED]" };`);
  });

  it("on the line after an ordinary line, which prints whole", () => {
    const lines = redactedLines(`${KEY}\n${GREETING}\nconst db = { password: "ab cd efgh ijkl" };`)!;
    expect(lines[3]).toBe(GREETING);
    expect(lines[4]).toBe(`const db = { password: "[REDACTED]" };`);
  });
});

// GitLab#2887: a reference the redactor hid is put back only when the line, read with each of its references shown or hidden, comes out as the redacted line.
describe("redactedLines puts back references only where the redacted line is reproduced exactly (GitLab#2887)", () => {
  const FIRST = "STRIPE_API_" + "KEY";
  const SECOND = "MAILER_API_" + "KEY";

  it("puts back a line of two references of which the redactor hid one, so that one is shown beside the other", () => {
    const line = `password = env(${FIRST}) other = env(${SECOND})`;
    expect(redactSecrets(line), "the redactor hides the first reference and leaves the second").toContain(`other = env(${SECOND})`);
    expect(redactSecrets(line)).not.toContain(`env(${FIRST})`);
    expect(redactedLines(line)).toEqual([line]);
  });

  it("leaves a reference hidden when the redactor rewrote text before the first hidden place, which no choice of shown references reproduces", () => {
    const rewritten = `https://h.example/x#a password = env(${FIRST})`;
    expect(redactedLines(rewritten)).toEqual([`https://h.example/x?[REDACTED] password = [REDACTED]`]);
    // The same line without the fragment is put back.
    expect(redactedLines(`https://h.example/x password = env(${FIRST})`)).toEqual([`https://h.example/x password = env(${FIRST})`]);
  });
});
