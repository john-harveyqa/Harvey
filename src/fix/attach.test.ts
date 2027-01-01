import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { FIX_WITHHELD_NOTE } from "../trackers/fix-diff.js";
import { attachAll, attachSuggestedFix, verificationSentence, type AttachInput } from "./attach.js";
import { filingEligibility, findingToTicket } from "../trackers/findings-to-tickets.js";
import { validateFindings, type Confidence, type Finding, type ReportMeta, type Severity } from "../findings.js";
import type { CommandRun, VerificationEvidence } from "./verify.js";

const DIFF = `--- a/app/route.ts\n+++ b/app/route.ts\n@@ -1,2 +1,2 @@\n-export async function GET(request: Request) {\n+export async function GET() {\n`;

const check = (over: Partial<CommandRun> = {}): CommandRun => ({
  command: "npm run test",
  cwd: ".",
  exitCode: 0,
  durationMs: 90,
  outputTail: "ok",
  ...over,
});

const evidence = (over: Partial<VerificationEvidence> = {}): VerificationEvidence => ({
  findingId: "F-1",
  worktreeCommit: "abc123",
  baselineCommit: "abc123",
  detectorBefore: { detectorId: "M5 — Unused parameter", fired: true, output: "" },
  detectorAfter: { detectorId: "M5 — Unused parameter", fired: false, output: "" },
  clientChecks: [check()],
  green: true,
  attempts: 1,
  ...over,
});

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "F-1",
  title: "Unused parameter",
  severity: "Low",
  confidence: "Confirmed",
  category: "Maintainability",
  taxonomy: "M5 — Unused parameter",
  location: "app/route.ts:1",
  status: "Open",
  evidence: "GET(request) never reads request",
  impact: "Dead parameter",
  fix: "Drop the unread parameter.",
  value: 2,
  ease: 5,
  safety: 5,
  ...over,
});

const proposal = (over: Partial<AttachInput> = {}): AttachInput => ({
  finding: finding(),
  diff: DIFF,
  green: true,
  evidence: evidence(),
  ...over,
});

describe("#825 — a verified diff reaches Finding.suggestedFix", () => {
  it("attaches a green diff on a paid engagement, marked verified", () => {
    const out = attachSuggestedFix(proposal(), { paid: true });
    expect(out.attached).toBe(true);
    expect(out.finding.suggestedFix?.diff).toBe(DIFF);
    expect(out.finding.suggestedFix?.verified).toBe(true);
  });

  it("puts the attached diff into the ticket body under the prose fix — the criterion's actual claim", () => {
    // The whole point of the seam: not "a field was set" but "a client reads the patch in the ticket".
    const out = attachSuggestedFix(proposal(), { paid: true });
    const body = findingToTicket(out.finding, { paid: true }).body;
    expect(body).toContain("**Fix:** Drop the unread parameter.");
    expect(body).toContain("```diff");
    expect(body).toContain("+export async function GET() {");
    expect(body).toContain("Mechanically verified");
    expect(body.indexOf("**Fix:**")).toBeLessThan(body.indexOf("```diff"));
  });

  it("states what was actually checked, not a bare 'verified'", () => {
    const sentence = verificationSentence(evidence());
    expect(sentence).toContain("applies cleanly");
    expect(sentence).toContain("M5 — Unused parameter");
    expect(sentence).toContain("npm run test");
  });

  it("names skipped client checks rather than counting them as passes", () => {
    const sentence = verificationSentence(evidence({ clientChecks: [check(), check({ command: "npm run e2e", skipped: "needs-ci" })] }));
    expect(sentence).toContain("1 check(s) were skipped");
    expect(sentence).toContain("needs-ci");
  });
});

describe("#825 — a diff that is not verified is never filed", () => {
  it("REFUSES a non-green diff and carries the upstream's reason verbatim", () => {
    const out = attachSuggestedFix(proposal({ green: false, rejectReason: "detector M5 — Unused parameter still fires after the fix" }), { paid: true });
    expect(out.attached).toBe(false);
    expect(out.finding.suggestedFix).toBeUndefined();
    expect(out.reason).toContain("still fires");
  });

  it("leaves the ticket body on prose only when the diff was refused — no empty fence, no half-fix", () => {
    const out = attachSuggestedFix(proposal({ green: false, rejectReason: "client checks FAIL after the fix" }), { paid: true });
    const body = findingToTicket(out.finding, { paid: true }).body;
    expect(body).toContain("**Fix:** Drop the unread parameter.");
    expect(body).not.toContain("```diff");
  });

  it("refuses a green verdict over an empty diff rather than filing an empty patch", () => {
    const out = attachSuggestedFix(proposal({ diff: "   \n" }), { paid: true });
    expect(out.attached).toBe(false);
    expect(out.reason).toContain("diff is empty");
  });

  it("never re-decides green — a refusal reason cannot rescue a false, and a green is taken verbatim", () => {
    // computeGreen upstream owns the verdict. If this module could second-guess it, the #1272 class
    // of vacuous pass would have a second place to hide.
    expect(attachSuggestedFix(proposal({ green: false }), { paid: true }).attached).toBe(false);
    expect(attachSuggestedFix(proposal({ green: false }), { paid: true }).reason).toContain("no reason was recorded");
  });
});

describe("#825 — no diff for free-tier or Info/Review findings", () => {
  it("attaches nothing on a free-tier engagement, even for a Confirmed Critical", () => {
    const out = attachSuggestedFix(proposal({ finding: finding({ severity: "Critical" }) }), { paid: false });
    expect(out.attached).toBe(false);
    expect(out.reason).toContain("free-tier");
    expect(out.finding.suggestedFix).toBeUndefined();
  });

  it.each<[Severity | Confidence, Partial<Finding>]>([
    ["Info", { severity: "Info" }],
    ["Watch", { severity: "Watch" }],
    ["Review", { confidence: "Review" }],
    ["N/A", { confidence: "N/A" }],
  ])("attaches nothing to a %s finding", (_label, over) => {
    const out = attachSuggestedFix(proposal({ finding: finding(over) }), { paid: true });
    expect(out.attached).toBe(false);
    expect(out.finding.suggestedFix).toBeUndefined();
  });

  it("never offers a diff to a finding the ticket filer would itself exclude", () => {
    // The two floors are written independently on purpose (a diff must never be MORE permissive than
    // the filer). This test is what keeps them from silently diverging.
    const cases = [finding({ severity: "Info" }), finding({ severity: "Watch" }), finding({ confidence: "Review" }), finding({ confidence: "N/A" })];
    for (const f of cases) {
      expect(filingEligibility([f], true).fileable, `${f.severity}/${f.confidence} is fileable but gets no diff`).toEqual([]);
      expect(attachSuggestedFix(proposal({ finding: f }), { paid: true }).attached).toBe(false);
    }
    // …and the converse: a finding the filer accepts is one the seam will attach to.
    expect(filingEligibility([finding()], true).fileable).toHaveLength(1);
    expect(attachSuggestedFix(proposal(), { paid: true }).attached).toBe(true);
  });
});

describe("#825 — the batch form accounts for every proposal", () => {
  it("attaches only the findings a diff was proposed for, and leaves the rest untouched", () => {
    const docFindings = [finding(), finding({ id: "F-2" })];
    const ledger = attachAll(docFindings, new Map([["F-1", proposal()]]), { paid: true });
    expect(ledger.attached.map((a) => a.findingId)).toEqual(["F-1"]);
    expect(ledger.refused).toEqual([]);
    expect(ledger.findings.find((f) => f.id === "F-1")?.suggestedFix).toBeDefined();
    expect(ledger.findings.find((f) => f.id === "F-2")?.suggestedFix).toBeUndefined();
  });

  it("records a refusal as a ROW WITH A REASON — never a silent drop", () => {
    const ledger = attachAll([finding()], new Map([["F-1", proposal({ green: false, rejectReason: "did not apply" })]]), { paid: true });
    expect(ledger.attached).toEqual([]);
    expect(ledger.refused).toHaveLength(1);
    expect(ledger.refused[0]!.reason).toContain("did not apply");
  });

  it("throws on a diff written against a finding that is not in the document", () => {
    // A stale finding id is exactly how a fix silently applies to the wrong thing. Fail loud.
    expect(() => attachAll([finding()], new Map([["F-GHOST", proposal({ finding: finding({ id: "F-GHOST" }) })]]), { paid: true })).toThrow(/not in the document/);
  });
});

// GitLab #3846: check commands and patch lines are client text. Every value here is made up.
describe("no client credential reaches the suggested fix", () => {
  const PASSWORD = "made-up-fake-password";
  const HELD = "madeupheldvalue-zzqq-not-real";
  const meta: ReportMeta = {
    client: "Acme", subtitle: "Fix delivery", date: "2026-12-30", commit: "abc1234", auditor: "Harvey", confidential: false,
    overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const delivered = (f: Finding): { report: string; ticket: string } => {
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, [f], meta);
    expect(validateFindings(document).errors).toEqual([]);
    return { report: buildHtml(document), ticket: findingToTicket(f, { paid: true }).body };
  };
  const patch = (...body: string[]): string => ["--- a/app/route.ts", "+++ b/app/route.ts", "@@ -1,3 +1,3 @@", ...body, ""].join("\n");

  afterEach(() => vi.unstubAllEnvs());

  it("redacts a password written in a check command and a held value in a skipped one", () => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", HELD);
    const checks = [
      check({ command: `DATABASE_URL=postgres://app:${PASSWORD}@db.example.test/app npm run test` }),
      check({ command: `echo ${HELD}` }),
      check({ command: `PGPASSWORD=${PASSWORD} npm run e2e`, skipped: "needs-ci" }),
    ];
    const out = attachSuggestedFix(proposal({ evidence: evidence({ clientChecks: checks }) }), { paid: true });
    const { report, ticket } = delivered(out.finding);
    expect(out.attached).toBe(true);
    for (const text of [out.finding.suggestedFix!.verification!, out.reason, report, ticket]) {
      expect(text).toContain("npm run test");
      expect(text).not.toContain(PASSWORD);
      expect(text).not.toContain(HELD);
    }
  });

  it.each([
    ["a context line", patch(` const apiKey = "${PASSWORD}";`, "-const a = 1;", "+const a = 2;")],
    ["a removed line", patch(`-const password = "${PASSWORD}";`, "+const password = process.env.DB_PASSWORD;")],
    ["a removed line under its label", patch("-const password =", `-  "${PASSWORD}";`, "+const password = process.env.DB_PASSWORD;")],
    ["a context line under an added label", patch("+const password =", `   "${PASSWORD}";`)],
    ["a held value in a hunk header", patch("-const a = 1;", "+const a = 2;").replace("@@ -1,3 +1,3 @@", `@@ -1,3 +1,3 @@ connect("${HELD}")`)],
    ["a password split by a terminal control", patch(` const apiKey = "made-up-\x1b[0mfake-password";`, "-const a = 1;", "+const a = 2;")],
  ])("does not attach a patch that holds a credential in %s, and says why in the report and the ticket", (_where, diff) => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", HELD);
    const ledger = attachAll([finding()], new Map([["F-1", proposal({ diff })]]), { paid: true });
    expect(ledger.attached).toEqual([]);
    expect(ledger.refused).toEqual([{ findingId: "F-1", reason: FIX_WITHHELD_NOTE }]);
    const out = ledger.findings[0]!;
    expect(out.suggestedFix).toBeUndefined();
    const { report, ticket } = delivered(out);
    expect(report).toContain(esc(FIX_WITHHELD_NOTE));
    expect(ticket).toContain(FIX_WITHHELD_NOTE);
    for (const text of [report, ticket]) {
      expect(text).not.toContain("fake-password");
      expect(text).not.toContain(HELD);
    }
  });

  it("attaches a patch with CRLF lines and terminal controls that hold no credential", () => {
    const diff = patch(" const a = 1;\r", "-const b = 1;\r", "+const b = \"\x1b[0m\";\r");
    expect(attachSuggestedFix(proposal({ diff }), { paid: true }).finding.suggestedFix?.diff).toBe(diff);
  });

  it.each([
    ["keeps the note written before it", "On a hotspot.", FIX_WITHHELD_NOTE, "On a hotspot."],
    ["keeps the notes on both sides of it", "On a hotspot.", `${FIX_WITHHELD_NOTE} Seen again.`, "On a hotspot. Seen again."],
    ["keeps the note written after it", undefined, `${FIX_WITHHELD_NOTE} Seen again.`, "Seen again."],
    ["drops a note that held only the sentence", undefined, FIX_WITHHELD_NOTE, undefined],
  ])("removes the withheld sentence when a later patch is attached, and %s", (_what, before, after, expected) => {
    const withheld = attachSuggestedFix(proposal({ finding: finding({ note: before }), diff: patch(`-const password = "${PASSWORD}";`, "+const a = 2;") }), { paid: true }).finding;
    expect(withheld.note).toContain(FIX_WITHHELD_NOTE);
    const stored = JSON.parse(JSON.stringify({ ...withheld, note: withheld.note!.replace(FIX_WITHHELD_NOTE, after) })) as Finding;
    const out = attachSuggestedFix(proposal({ finding: stored, diff: DIFF }), { paid: true }).finding;
    expect(out.note).toBe(expected);
    expect("note" in out).toBe(expected !== undefined);
    const { report, ticket } = delivered(out);
    for (const text of [report, ticket]) expect(text).not.toContain(FIX_WITHHELD_NOTE);
    expect(report).not.toContain(esc(FIX_WITHHELD_NOTE));
    expect(report).toContain(esc("export async function GET() {"));
    expect(ticket).toContain("export async function GET() {");
    if (expected) expect(report).toContain(esc(expected));
  });

  it("keeps an earlier note, drops an earlier patch, and does not say the sentence twice", () => {
    const diff = patch(`-const password = "${PASSWORD}";`, "+const a = 2;");
    const earlier = finding({ note: "On a hotspot.", suggestedFix: { diff, verified: true } });
    const once = attachSuggestedFix(proposal({ finding: earlier, diff }), { paid: true }).finding;
    expect(once.note).toBe(`On a hotspot. ${FIX_WITHHELD_NOTE}`);
    expect(once.suggestedFix).toBeUndefined();
    expect(attachSuggestedFix(proposal({ finding: once, diff }), { paid: true }).finding.note).toBe(once.note);
    expect(findingToTicket(once, { paid: true }).body).not.toContain("On a hotspot.");
  });
});

// GitLab #4051: the redaction also hides code beside a credential word. Every value here is made up.
describe("a patch whose only hidden text holds no credential is attached", () => {
  const FAKE = "made-up-fake-password";
  const SHAPES = [
    `const password = formData.get("password");`,
    "function check(secret: string): boolean {",
    "  headers: { Authorization: `Bearer ${token}` },",
  ];
  const patch = (...body: string[]): string => ["--- a/app/route.ts", "+++ b/app/route.ts", "@@ -1,3 +1,3 @@", ...body, "-const a = 1;", "+const a = 2;", ""].join("\n");
  const attach = (diff: string) => attachSuggestedFix(proposal({ diff }), { paid: true });

  it.each(SHAPES.flatMap((line) => [[" ", line], ["-", line], ["+", line]]))("attaches a patch with the '%s' line %s", (column, line) => {
    const diff = patch(column + line);
    const out = attach(diff);
    expect(out.attached).toBe(true);
    expect(out.finding.suggestedFix?.diff).toBe(diff);
    expect(findingToTicket(out.finding, { paid: true }).body).toContain(column + line);
  });

  it.each([["in order", SHAPES], ["reversed", [...SHAPES].reverse()]])("attaches one patch holding all three shapes, %s, with CRLF too", (_order, lines) => {
    const body = [...lines.map((l) => ` ${l}`), ...lines.map((l) => `-${l}`), ...lines.map((l) => `+${l}`)];
    expect(attach(patch(...body)).attached).toBe(true);
    expect(attach(patch(...body.map((l) => `${l}\r`))).attached).toBe(true);
  });

  it.each([
    ["a fallback value after the field read", [`+const password = formData.get("password") ?? "${FAKE}";`]],
    ["a fallback value on the next line", [`+const password = formData.get("password")`, `+  || "${FAKE}";`]],
    ["a value passed as the field name", [`+const password = vault.get("${FAKE}");`]],
    ["a parameter default", [`+function check(secret: string = "${FAKE}"): boolean {`]],
    ["a literal Bearer value", [`+  headers: { Authorization: \`Bearer ${FAKE}\` },`]],
    ["a value after the interpolation", [`+  headers: { Authorization: \`Bearer \${token}${FAKE}\` },`]],
    ["a value joined to the header", [`+  headers: { Authorization: \`Bearer \${token}\` + "${FAKE}" },`]],
    ["a credential on another line", [`+${SHAPES[0]}`, `+const apiKey = "${FAKE}";`]],
    ["a credential under its label", [`+${SHAPES[2]}`, "+const password =", `+  "${FAKE}";`]],
    ["a shape split by a terminal control", [`+const password = formData.get("pass\x1b[0mword");`]],
    ["a shape on a line over the length read", [`+${SHAPES[0]}${" ".repeat(200)}`]],
  ])("still withholds %s", (_what, lines) => {
    const out = attach(patch(...lines));
    expect(out.attached).toBe(false);
    expect(out.reason).toBe(FIX_WITHHELD_NOTE);
  });

  const HEADER = "  headers: { Authorization: `Bearer ${token}` }";
  it.each(
    [
      ["a joined value on the next line", [`${HEADER}`, `  + "${FAKE}"`]],
      ["a logical-or value on the next line", [`${HEADER}`, `  || "${FAKE}"`]],
      ["a nullish value on the next line", [`${HEADER}`, `  ?? "${FAKE}"`]],
      ["a concat call on the next line", [`${HEADER}`, `  .concat("${FAKE}")`]],
      ["a closed header continued with another object", [`${HEADER}`, `  || { Authorization: "${FAKE}" }`]],
      ["a closed header with a nullish object", [`${HEADER}`, `  ?? { value: "${FAKE}" }`]],
    ].flatMap(([what, lines]) => [" ", "-", "+"].map((column) => [what as string, column, lines as string[]] as const)),
  )("still withholds %s in the '%s' column", (_what, column, lines) => {
    expect(attach(patch(...lines.map((line) => column + line))).reason).toBe(FIX_WITHHELD_NOTE);
  });

  it.each([
    ["a header ending in a bare comma", "  Authorization: `Bearer ${token}`,"],
    ["a header ending in closers and a semicolon", "  headers: { Authorization: `Bearer ${token}` } }); "],
  ])("attaches %s", (_what, line) => {
    expect(attach(patch(`+${line}`)).attached).toBe(true);
  });

  const [READ, SIGNATURE, HEADER_LINE] = SHAPES as [string, string, string];
  const QUERY = `const secret = url.searchParams.get("secret");`;
  it.each([
    ["a signature and a not-equal comparison", [` ${SIGNATURE}`, `-  if (secret !== "${FAKE}") return false;`, "+  if (secret !== config.value) return false;"]],
    ["a signature and a literal-first equality", [` ${SIGNATURE}`, `-  return "${FAKE}" === secret;`]],
    ["a signature and a compare call", [` ${SIGNATURE}`, `-  return compare(secret, "${FAKE}");`]],
    ["a signature and a timing-safe compare call", [` ${SIGNATURE}`, `-  return timingSafeEqual(Buffer.from(secret), Buffer.from("${FAKE}"));`]],
    ["a signature and a literal on the line after the operator", [` ${SIGNATURE}`, "-  if (secret !==", `-    "${FAKE}") return false;`]],
    ["a signature and a literal on the line after a comma", [` ${SIGNATURE}`, "-  return compare(secret,", `-    "${FAKE}");`]],
    ["a signature and an operator opening the next line", [` ${SIGNATURE}`, "-  return secret", `-    === "${FAKE}";`]],
    ["a field read and a not-equal comparison", [` ${READ}`, `-if (password !== "${FAKE}") return;`]],
    ["a comparison of another parameter of the signature", [` function check(given: string, secret: string): boolean {`, `-  return given !== "${FAKE}";`]],
    ["a field read and a fallback statement", [` ${READ}`, `-const expected = process.env.ADMIN_PASSWORD ?? "${FAKE}";`]],
    ["a header and a fallback on another line", [` ${HEADER_LINE}`, `-const apiKey = env.API_KEY || "${FAKE}";`]],
    ["a header and a second header with a fallback in its template", [` ${HEADER_LINE}`, `-  headers: { Authorization: \`Bearer \${process.env.OTHER ?? "${FAKE}"}\` },`]],
    ["a header and a quoted key with a template fallback", [` ${HEADER_LINE}`, `-  "Authorization": \`Bearer \${other ?? "${FAKE}"}\`,`]],
    ["a query-string read and a not-equal comparison", [` ${QUERY}`, `-if (secret !== "${FAKE}") return;`]],
    ["a shape in one hunk and a comparison in a hunk header", [` ${READ}`, `@@ -9,2 +9,2 @@ if (password !== "${FAKE}") {`]],
    ["a shape and an unread line", [` ${READ}`, ` const a = 1; ${" ".repeat(2000)}x`]],
  ])("still withholds %s", (_what, lines) => {
    const out = attach(patch(...lines));
    expect(out.attached).toBe(false);
    expect(out.reason).toBe(FIX_WITHHELD_NOTE);
  });

  it.each([
    ["a typeof guard", `+if (typeof password !== "string") return;`],
    ["an empty-string comparison", `+if (password === "") return;`],
    ["a literal on a line naming no credential", `+const label = "Log out";`],
    ["a message that only quotes a credential word", `+return fail("Unauthorized");`],
  ])("attaches a shape beside %s", (_what, line) => {
    for (const shape of SHAPES) expect(attach(patch(` ${shape}`, line)).attached).toBe(true);
  });

  it("still withholds a held value written where a shape has a name", () => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", "madeupheldvalue");
    try {
      for (const line of [`+const password = madeupheldvalue.get("password");`, "+  headers: { Authorization: `Bearer ${madeupheldvalue}` },"]) {
        expect(attach(patch(line)).attached).toBe(false);
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
