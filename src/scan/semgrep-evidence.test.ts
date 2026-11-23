// GitLab #1708: the snippet and taint trace a Semgrep finding carries, from the scanner's own output to the
// rendered client report and the SARIF export. Semgrep is stubbed with output recorded from the pinned
// 1.173.0; the real binary's reading of the calibration fixtures is proven in src/cli/quick-scan.test.ts.
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";

const stub = vi.hoisted(() => ({ calls: [] as string[][], output: undefined as string | undefined, failure: false }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return {
    ...actual,
    execSemgrep: vi.fn((argv: string[]) => {
      stub.calls.push(argv);
      return stub.failure ? { failure: "semgrep run did not complete (exited with code 2)", enoent: false } : { out: stub.output ?? "" };
    }),
  };
});
const { annotateSemgrepResults, parseDataflowText } = await import("./semgrep-evidence.js");
const { parseSemgrepFindings } = await import("./semgrep.js");

// `semgrep scan --dataflow-traces` text output for the one-rule fixture in the MR body, semgrep 1.173.0.
const RECORDED = `
┌─────────────────┐
│ 2 Code Findings │
└─────────────────┘

    a.ts
    ❯❱ harvey-sql-injection
          ❰❰ Blocking ❱❱
          Untrusted input reaches a SQL query.

            4┆ return db.query(q);


          Taint comes from:

            2┆ const id = req.query.id;


          Taint flows through these intermediate variables:

            2┆ const id = req.query.id;

            3┆ const q = "select * from t where id=" + id;


                This is how taint reaches the sink:

            4┆ return db.query(q);

    b.ts
    ❯❱ harvey-sql-injection
          ❰❰ Blocking ❱❱
          Untrusted input reaches a SQL query.

            3┆ return db.query(\`select \${raw}\`);


          Taint comes from:

            2┆ const raw = req.query.x;


          This is how taint reaches the sink:

            3┆ return db.query(\`select \${raw}\`);

    c.ts
    ❯❱ harvey-not-a-taint-rule
          ❰❰ Blocking ❱❱
          pattern only

            1┆ eval(x);
`;

const A_TS = "export function h(req: any, db: any) {\n  const id = req.query.id;\n  const q = \"select * from t where id=\" + id;\n  return db.query(q);\n}\n";
const B_TS = "export function g(req: any, db: any) {\n  const raw = req.query.x;\n  return db.query(`select ${raw}`);\n}\n";

describe("parseDataflowText (GitLab #1708)", () => {
  it("keys each trace by path, rule and the line the match starts on, and keeps the intermediate steps", () => {
    const traces = parseDataflowText(RECORDED);
    expect([...traces.keys()].sort()).toEqual(["a.ts\0harvey-sql-injection\x004", "b.ts\0harvey-sql-injection\x003"]);
    const a = traces.get("a.ts\0harvey-sql-injection\x004")!;
    expect(a.source).toEqual([{ line: 2, texts: ["const id = req.query.id;"] }]);
    expect(a.intermediates.map((entry) => entry.line)).toEqual([2, 3]);
    expect(a.sink).toEqual([{ line: 4, texts: ["return db.query(q);"] }]);
    expect(traces.get("b.ts\0harvey-sql-injection\x003")!.intermediates).toEqual([]);
  });

  it("reads consecutive numbered rows as one multi-line step, and a blank row as the end of it", () => {
    const text = RECORDED.replace("            2┆ const id = req.query.id;\n\n\n          Taint flows", "            2┆ const id = req.query.id;\n            3┆ continued;\n\n\n          Taint flows");
    const a = parseDataflowText(text).get("a.ts\0harvey-sql-injection\x004")!;
    expect(a.source).toEqual([{ line: 2, texts: ["const id = req.query.id;", "continued;"] }]);
    expect(a.intermediates.map((entry) => entry.line)).toEqual([2, 3]);
  });

  // GitLab #1866: recorded from semgrep 1.173.0 on targets/calibration/lib/lib-guarded-runner.js with the
  // registry's detect-child-process rule (severity ERROR), trimmed to two of its four matches.
  const ERROR_RULE_TWO_MATCHES = [
    "    lib/lib-guarded-runner.js",
    "   ❯❯❱ javascript.lang.security.detect-child-process.detect-child-process",
    "          ❰❰ Blocking ❱❱",
    "          Detected calls to child_process from a function argument `name`.",
    "",
    "           12┆ return execSync(`/usr/local/bin/report ${name}`).toString();",
    "",
    "",
    "          Taint comes from:",
    "",
    "           10┆ export function runInline(name) {",
    "",
    "",
    "          Taint flows through these intermediate variables:",
    "",
    "           10┆ export function runInline(name) {",
    "",
    "",
    "                This is how taint reaches the sink:",
    "",
    "           12┆ return execSync(`/usr/local/bin/report ${name}`).toString();",
    "",
    "",
    "            ⋮┆----------------------------------------",
    "           18┆ return execSync(`/usr/local/bin/report ${name}`).toString();",
    "",
    "",
    "          Taint comes from:",
    "",
    "           16┆ export function runHoisted(name) {",
    "",
    "",
    "                This is how taint reaches the sink:",
    "",
    "           18┆ return execSync(`/usr/local/bin/report ${name}`).toString();",
    "",
  ].join("\n");

  it("reads an ERROR-severity rule line and keeps each match after a separator row as its own trace", () => {
    const rule = "javascript.lang.security.detect-child-process.detect-child-process";
    const traces = parseDataflowText(ERROR_RULE_TWO_MATCHES);
    expect([...traces.keys()].sort()).toEqual([`lib/lib-guarded-runner.js\0${rule}\x0012`, `lib/lib-guarded-runner.js\0${rule}\x0018`]);
    expect(traces.get(`lib/lib-guarded-runner.js\0${rule}\x0012`)!.source).toEqual([{ line: 10, texts: ["export function runInline(name) {"] }]);
    expect(traces.get(`lib/lib-guarded-runner.js\0${rule}\x0018`)!.source).toEqual([{ line: 16, texts: ["export function runHoisted(name) {"] }]);
    expect(traces.get(`lib/lib-guarded-runner.js\0${rule}\x0018`)!.sink).toEqual([{ line: 18, texts: ["return execSync(`/usr/local/bin/report ${name}`).toString();"] }]);
  });

  it("drops a block that has no trace sections, and tolerates ANSI colour codes", () => {
    expect(parseDataflowText(RECORDED).size).toBe(2);
    expect(parseDataflowText(RECORDED.replace(/❯❱/g, "\x1b[31m❯❱\x1b[0m").replace(/Taint comes from:/g, "\x1b[1mTaint comes from:\x1b[0m")).size).toBe(2);
  });
});

describe("annotateSemgrepResults (GitLab #1708)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-evidence-"));
    writeFileSync(join(dir, "a.ts"), A_TS);
    writeFileSync(join(dir, "b.ts"), B_TS);
    stub.calls.length = 0;
    stub.output = RECORDED;
    stub.failure = false;
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const result = (rule: string, file: string, line: number) => ({ check_id: `src.scan.rules.semgrep.${rule}`, path: join(dir, file), start: { line, col: 3 } });

  it("re-runs only the taint-mode rules that have a result, over only the files that have one, and attaches the trace and a bounded snippet", () => {
    stub.output = RECORDED.replaceAll("harvey-sql-injection", "harvey-idor-param");
    const [first, second] = annotateSemgrepResults(dir, [result("harvey-idor-param", "a.ts", 4), result("harvey-idor-param", "b.ts", 3)]);
    expect(stub.calls).toHaveLength(1);
    const argv = stub.calls[0]!;
    expect(argv).toEqual(expect.arrayContaining(["--dataflow-traces", "--no-rewrite-rule-ids", "--x-parmap", "-j", "1"]));
    expect(argv.slice(-2)).toEqual(["a.ts", "b.ts"]);
    expect(first!.harvey!.taintTrace).toEqual({
      source: { line: 2, text: "const id = req.query.id;" },
      // Semgrep also lists the source line itself under "intermediate variables"; it is shown once, as the source.
      intermediates: [{ line: 3, text: "const q = \"select * from t where id=\" + id;" }],
      sink: { line: 4, text: "return db.query(q);" },
    });
    expect(first!.harvey!.sourceSnippet).toEqual({ startLine: 2, highlight: 4, lines: ["  const id = req.query.id;", "  const q = \"select * from t where id=\" + id;", "  return db.query(q);", "}", ""] });
    expect(second!.harvey!.taintTrace!.intermediates).toEqual([]);
  });

  it("is deterministic: the same results annotate to the same bytes on two runs", () => {
    stub.output = RECORDED.replaceAll("harvey-sql-injection", "harvey-idor-param");
    const input = [result("harvey-idor-param", "b.ts", 3), result("harvey-idor-param", "a.ts", 4)];
    expect(JSON.stringify(annotateSemgrepResults(dir, input))).toBe(JSON.stringify(annotateSemgrepResults(dir, input)));
  });

  it("gives a snippet but spawns no Semgrep for a result of a rule that is not a Harvey taint rule", () => {
    const [one] = annotateSemgrepResults(dir, [{ check_id: "javascript.lang.security.some-registry-rule", path: join(dir, "a.ts"), start: { line: 2 } }]);
    expect(stub.calls).toHaveLength(0);
    expect(one!.harvey).toEqual({ sourceSnippet: expect.objectContaining({ highlight: 2, startLine: 1 }) });
    expect(one!.harvey).not.toHaveProperty("taintTrace");
  });

  // GitLab #1866: a registry pack's taint rule is traced like a Harvey rule when the scan hands over the
  // materialized pack files; a pattern rule in the same pack is not re-run.
  it("traces a registry pack's taint-mode rule from the materialized pack files, keyed by its full id", () => {
    const registryRule = "javascript.express.security.audit.xss.direct-response-write.direct-response-write";
    const pack = join(dir, "0-p-javascript.yml");
    writeFileSync(pack, [
      "rules:",
      `- id: ${registryRule}`,
      "  mode: taint",
      "  languages: [typescript]",
      "  severity: WARNING",
      "  message: m",
      "  pattern-sources: [{ pattern: req.query.$X }]",
      "  pattern-sinks: [{ pattern: $DB.query(...) }]",
      "- id: javascript.lang.security.detect-eval-with-expression.detect-eval-with-expression",
      "  languages: [typescript]",
      "  severity: WARNING",
      "  message: m",
      "  pattern: eval($X)",
      "",
    ].join("\n"));
    stub.output = RECORDED.replaceAll("harvey-sql-injection", registryRule);
    const input = [{ check_id: registryRule, path: join(dir, "a.ts"), start: { line: 4, col: 3 } }];
    const [traced] = annotateSemgrepResults(dir, input, [pack]);
    expect(stub.calls).toHaveLength(1);
    expect(traced!.harvey!.taintTrace).toEqual({
      source: { line: 2, text: "const id = req.query.id;" },
      intermediates: [{ line: 3, text: "const q = \"select * from t where id=\" + id;" }],
      sink: { line: 4, text: "return db.query(q);" },
    });
    // Without the pack files the rule is unknown: an excerpt, no re-run, no trace.
    stub.calls.length = 0;
    const [untraced] = annotateSemgrepResults(dir, input);
    expect(stub.calls).toHaveLength(0);
    expect(untraced!.harvey).toEqual({ sourceSnippet: expect.any(Object) });
  });

  it("keeps a finding without a trace, rather than inventing one, when the trace run fails or does not print it", () => {
    stub.failure = true;
    const [failed] = annotateSemgrepResults(dir, [result("harvey-idor-param", "a.ts", 4)]);
    expect(failed!.harvey).toEqual({ sourceSnippet: expect.any(Object) });
    stub.failure = false;
    stub.output = "";
    const [silent] = annotateSemgrepResults(dir, [result("harvey-idor-param", "a.ts", 4)]);
    expect(silent!.harvey).toEqual({ sourceSnippet: expect.any(Object) });
  });

  it("redacts a credential on a quoted line before it is stored, and bounds a long line", () => {
    writeFileSync(join(dir, "k.ts"), `const a = 1;\nconst apiKey = "sk_live_abcdefghijklmnopqrstuvwx";\nconst b = "${"x".repeat(900)}";\n`);
    const [secret, long] = annotateSemgrepResults(dir, [
      { check_id: "other.rule", path: join(dir, "k.ts"), start: { line: 2 } },
      { check_id: "other.rule", path: join(dir, "k.ts"), start: { line: 3 } },
    ]);
    const text = secret!.harvey!.sourceSnippet!.lines.join("\n");
    expect(text).toContain("[REDACTED]");
    expect(text).not.toContain("sk_live_abcdefghijklmnopqrstuvwx");
    expect(Math.max(...long!.harvey!.sourceSnippet!.lines.map((line) => line.length))).toBeLessThanOrEqual(300);
  });

  it("never quotes a PEM block, however the finding is classed, and withholds the excerpt of a credential finding", () => {
    const pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ9Qm2vXcW8rNp\nKdLhGfYsAe4Uo1Bx6Vt0Zi7Ny5Mw3Qr8Kp2Ld6Hj4Gg1Fa9Sc0Rb5Tn3Uv8Wm2X\n-----END PRIVATE KEY-----\n";
    writeFileSync(join(dir, "key.pem"), pem);
    writeFileSync(join(dir, "sign.js"), 'export const sign = () => createHmac("sha256", "s3cr3t-hmac-signing-key-do-not-share");\n');
    const [onHeader, onBody, secretRule, hmac] = annotateSemgrepResults(dir, [
      { check_id: "other.rule", path: join(dir, "key.pem"), start: { line: 1 } },
      { check_id: "other.rule", path: join(dir, "key.pem"), start: { line: 3 } },
      { check_id: "generic.secrets.security.detected-private-key.detected-private-key", path: join(dir, "key.pem"), start: { line: 1 } },
      { check_id: "src.scan.rules.semgrep.harvey-hardcoded-hmac", path: join(dir, "sign.js"), start: { line: 1 } },
    ]);
    // GitLab #1866: the PEM block is hidden line for line, so the excerpt keeps its line numbers and quotes no key.
    // Line 1 is also flagged by the private-key rule below, so it is withheld rather than shown redacted.
    expect(onHeader!.harvey!.sourceSnippet).toEqual({ startLine: 1, highlight: 1, lines: ["[withheld: this line carries a credential reported as its own finding]", "[REDACTED]", "[REDACTED]"] });
    expect(onBody!.harvey!.sourceSnippet!.lines.every((line) => line.startsWith("[withheld:") || line === "[REDACTED]" || line === "")).toBe(true);
    expect(secretRule!.harvey).toBeUndefined();
    expect(hmac!.harvey).toBeUndefined();
    expect(JSON.stringify([onHeader, onBody, secretRule, hmac])).not.toContain("MIIEvQIBADANBgkq");
    expect(JSON.stringify(hmac)).not.toContain("s3cr3t-hmac");
  });

  it("masks a credential line in the excerpt and the trace of a DIFFERENT rule's finding on the same line", () => {
    writeFileSync(join(dir, "a.ts"), A_TS.replace("const id = req.query.id;", 'const id = req.query.id || "literal-secret-fallback";'));
    stub.output = RECORDED.replaceAll("harvey-sql-injection", "harvey-idor-param");
    const [sameLine, credential, otherFile] = annotateSemgrepResults(dir, [
      result("harvey-idor-param", "a.ts", 4),
      { ...result("harvey-node-secret-fallback", "a.ts", 2), end: { line: 2 } },
      result("harvey-idor-param", "b.ts", 3),
    ]);
    expect(credential!.harvey).toBeUndefined();
    const text = JSON.stringify(sameLine!.harvey);
    expect(text).not.toContain("literal-secret-fallback");
    expect(sameLine!.harvey!.sourceSnippet!.lines.filter((line) => line.startsWith("[withheld:"))).toHaveLength(1);
    expect(sameLine!.harvey!.taintTrace!.source.text).toContain("[withheld:");
    // The other lines of the excerpt, and a file with no credential finding, are untouched.
    expect(sameLine!.harvey!.taintTrace!.sink.text).toBe("return db.query(q);");
    expect(otherFile!.harvey!.sourceSnippet!.lines.some((line) => line.startsWith("[withheld:"))).toBe(false);
  });

  it("withholds only credential-class rules: a token or jwt rule that is not about a credential keeps its excerpt", () => {
    const [random, jwtSecret] = annotateSemgrepResults(dir, [
      { check_id: "src.scan.rules.semgrep.harvey-insecure-random-token", path: join(dir, "a.ts"), start: { line: 2 } },
      { check_id: "src.scan.rules.semgrep.harvey-hardcoded-jwt-secret", path: join(dir, "a.ts"), start: { line: 2 } },
    ]);
    expect(random!.harvey?.sourceSnippet).toBeDefined();
    expect(jwtSecret!.harvey).toBeUndefined();
  });

  it("reads nothing through a symlink out of the target, from a binary file or from a missing file", () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-evidence-outside-"));
    try {
      writeFileSync(join(outside, "secret.ts"), "const outsideSecret = 1;\n");
      symlinkSync(join(outside, "secret.ts"), join(dir, "link.ts"));
      mkdirSync(join(dir, "sub"));
      writeFileSync(join(dir, "bin.ts"), Buffer.from([0x63, 0x00, 0x0a, 0x63]));
      const rows = annotateSemgrepResults(dir, ["link.ts", "bin.ts", "missing.ts"].map((file) => ({ check_id: "other.rule", path: join(dir, file), start: { line: 1 } })));
      expect(rows.map((row) => row.harvey)).toEqual([undefined, undefined, undefined]);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe("the evidence reaches the delivered artifacts (GitLab #1708)", () => {
  const trace = { source: { line: 2, text: "const id = req.query.id;" }, intermediates: [{ line: 3, text: "const q = id;" }], sink: { line: 4, text: "return db.query(q);" } };
  const snippet = { startLine: 2, highlight: 4, lines: ["  const id = req.query.id;", "  const q = id;", "  return db.query(q);"] };
  const META = {
    client: "Semgrep evidence fixture", subtitle: "Client report", date: "2026-11-09", commit: "abc1234", auditor: "Harvey",
    confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Evidence",
    scope: "controlled fixture", methodology: "producer through report assembly", outOfScope: "No live target",
  };

  function delivered(withEvidence: boolean): { finding: Finding; html: string; sarif: { runs: { results: { properties: { harveyId: string }; codeFlows: { threadFlows: { locations: { location: { message: { text: string } } }[] }[] }[]; locations: { physicalLocation: { region: { snippet: { text: string } } } }[] }[] }[] } } {
    const [finding] = parseSemgrepFindings({ results: [{
      check_id: "src.scan.rules.semgrep.harvey-idor-param", path: "app/api/route.ts", start: { line: 4 },
      extra: { message: "m", severity: "WARNING", metadata: { cwe: ["CWE-639"] } },
      ...(withEvidence ? { harvey: { taintTrace: trace, sourceSnippet: snippet } } : {}),
    }] });
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [finding!], META, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    return { finding: document.findings[0]!, html: buildHtml(document), sarif: toSarif(document.findings, { coverage: [] }, {}) as never };
  }

  it("carries the trace and snippet from the Semgrep result through validation into the report and the SARIF", () => {
    const { finding, html, sarif } = delivered(true);
    expect(finding.taintTrace).toEqual(trace);
    expect(finding.sourceSnippet).toEqual(snippet);
    expect(html).toContain("Taint trace");
    expect(html).toContain("const id = req.query.id;");
    expect(html).toContain("const q = id;");
    expect(html).toContain("return db.query(q);");
    expect(html).toContain("excerpt read at scan time");
    const result = sarif.runs[0]!.results.find((row) => row.properties.harveyId === finding.id)!;
    expect(result.codeFlows[0]!.threadFlows[0]!.locations.map((entry) => entry.location.message.text)).toEqual([
      "source: const id = req.query.id;", "intermediate: const q = id;", "sink: return db.query(q);",
    ]);
    expect(result.locations[0]!.physicalLocation.region.snippet.text).toBe("  return db.query(q);");
  });

  it("drops nothing and adds nothing for a finding that carries no evidence", () => {
    const { finding, html, sarif } = delivered(false);
    expect(finding).not.toHaveProperty("taintTrace");
    expect(finding).not.toHaveProperty("sourceSnippet");
    expect(html).not.toContain("Taint trace");
    expect(html).not.toContain("excerpt read at scan time");
    expect(JSON.stringify(sarif)).not.toContain("codeFlows");
  });

  it("does not rekey a finding when the excerpt around it changes", async () => {
    const { contentIdentity } = await import("../../report-template/dispositions.mjs");
    const base = delivered(true).finding;
    expect(contentIdentity({ ...base, sourceSnippet: { ...snippet, lines: ["different", "lines", "here"] }, taintTrace: undefined }))
      .toBe(contentIdentity(base));
  });

  it("refuses a malformed trace or snippet at admission", () => {
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, delivered(true).finding ? [delivered(true).finding] : [], META, [], {});
    const refused = (patch: Record<string, unknown>) => validateFindings({ ...document, findings: [{ ...document.findings[0]!, ...patch }] }).errors.map((error) => error.split(":")[0]);
    expect(refused({ taintTrace: { source: { line: 0, text: "x" }, intermediates: [], sink: { line: 1, text: "x" } } })).toContain("findings[0].taintTrace");
    expect(refused({ taintTrace: { source: { line: 1, text: "x" }, intermediates: Array.from({ length: 13 }, () => ({ line: 1, text: "x" })), sink: { line: 1, text: "x" } } })).toContain("findings[0].taintTrace");
    expect(refused({ sourceSnippet: { startLine: 5, highlight: 4, lines: ["a"] } })).toContain("findings[0].sourceSnippet");
    expect(refused({ sourceSnippet: { startLine: 1, highlight: 1, lines: Array.from({ length: 10 }, () => "a") } })).toContain("findings[0].sourceSnippet");
    expect(refused({ taintTrace: trace, sourceSnippet: snippet })).toEqual([]);
  });
});
