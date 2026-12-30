// GitLab#3921 (operator ruling 2026-12-29): one credential is reported once. Semgrep's row for a credential the free
// report already lists is left out of the lower-confidence count, and every other row stays in it.

import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { render } from "../cli/quick-scan.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { listedCredentialMatcher, scanSecrets, type ListedCredentials } from "./secrets.js";
import { listedCredentialResult } from "./semgrep-evidence.js";
import { parseSemgrepFindings, type SemgrepResult } from "./semgrep.js";

// Assembled from parts so no credential-shaped literal is committed.
const key = (fill: string, length = 24): string => ["sk", "live", fill.repeat(length)].join("_");
const [A, B, C] = [key("a"), key("b"), key("c")];
const LONG = key("d", 99);
const PEM = [["-----BEGIN RSA", "PRIVATE KEY-----"].join(" "), "e".repeat(64), ["-----END RSA", "PRIVATE KEY-----"].join(" ")].join("\n");

const FILES: Record<string, string> = {
  "pay.js": `const a = "${A}";\nconst b = "${B}";\n`,
  "line.js": `const two = ["${A}", "${B}"];\n`,
  "copy.js": `const a = "${A}";\n`,
  "long.js": `const k = "${LONG}";\n`,
  "key.js": `const pem = \`${PEM}\n\`;\n`,
  "gl.js": `const g = "${C}";\n`,
  // One private key in three shapes whose bytes are not TruffleHog's spelling of it.
  "tpl.js": `const pem = \`${PEM}\`;\n`,
  "indent.yml": `key: |\n  ${PEM.split("\n").join("\n  ")}\n`,
  "crlf.pem": `${PEM.split("\n").join("\r\n")}\r\n`,
  // A test identity-provider marker in a workflow file puts gitleaks' private-key row at review tier.
  ".github/workflows/ci.yml": `key: |\n  ${PEM.split("\n").join("\n  ")}\n`,
};
const WORKFLOW = ".github/workflows/ci.yml";

// The file, the line its key starts on, and the key as the file holds it, which is what gitleaks reports.
const SHAPES: [string, number, string][] = [
  ["tpl.js", 1, PEM],
  ["indent.yml", 2, PEM.split("\n").join("\n  ")],
  ["crlf.pem", 1, PEM.split("\n").join("\r\n")],
];

const root = mkdtempSync(join(tmpdir(), "harvey-listed-repeat-"));
const target = join(root, "target");
const listed: ListedCredentials = new Map();
let secretRows: Finding[] = [];
const previousPath = process.env.PATH;

// Stand-in scanners: TruffleHog lists A (pay.js:1, line.js:1) and the long key; gitleaks alone lists the private key
// (high precision, so graded) and reports C at review tier, which the report does not list.
beforeAll(() => {
  const bin = join(root, "bin");
  mkdirSync(bin);
  mkdirSync(target);
  mkdirSync(join(target, ".github", "workflows"), { recursive: true });
  for (const [name, text] of Object.entries(FILES)) writeFileSync(join(target, name), text);
  // TruffleHog rewrites a private key: LF line ends, no indentation, a newline after the last line.
  const hits = [["pay.js", "Stripe", 1, A], ["line.js", "Stripe", 1, A], ["long.js", "Stripe", 1, LONG], ...SHAPES.map(([file, line]) => [file, "PrivateKey", line, `${PEM}\n`]), [WORKFLOW, "PrivateKey", 2, `${PEM}\n`]];
  writeFileSync(join(bin, "trufflehog"), `#!${process.execPath}
const argv = process.argv.slice(2);
if (argv.includes("filesystem")) for (const [file, DetectorName, line, Raw] of ${JSON.stringify(hits)}) console.log(JSON.stringify({ DetectorName, Raw, SourceMetadata: { Data: { Filesystem: { file: argv.at(-1) + "/" + file, line } } } }));
`);
  const leaks = [["private-key", "key.js", 1, PEM], ["generic-api-key", "gl.js", 1, C], ["generic-api-key", "long.js", 1, LONG], ...SHAPES.map(([file, line, secret]) => ["private-key", file, line, secret]), ["harvey-test-idp-marker", WORKFLOW, 1, "marker"], ["private-key", WORKFLOW, 2, PEM.split("\n").join("\n  ")]];
  writeFileSync(join(bin, "gitleaks"), `#!${process.execPath}
const argv = process.argv.slice(2);
const after = (flag) => argv[argv.indexOf(flag) + 1];
require("node:fs").writeFileSync(after("--report-path"), JSON.stringify(${JSON.stringify(leaks)}.map(([RuleID, file, StartLine, Secret]) => ({ RuleID, File: after("-s") + "/" + file, StartLine, Secret }))));
`);
  chmodSync(join(bin, "trufflehog"), 0o755);
  chmodSync(join(bin, "gitleaks"), 0o755);
  process.env.PATH = `${bin}${delimiter}${previousPath}`;
  secretRows = scanSecrets(target, target, undefined, { listedCredentials: listed });
});

afterAll(() => {
  process.env.PATH = previousPath;
  rmSync(root, { recursive: true, force: true });
});

const STRIPE_RULE = "generic.secrets.security.detected-stripe-api-key.detected-stripe-api-key";

/** A Semgrep result spanning `match` (its `nth` occurrence) in a file, with the offsets and position Semgrep reports. */
function result(file: string, match: string, rule = STRIPE_RULE, nth = 0): SemgrepResult {
  const text = FILES[file]!;
  let at = -1;
  for (let i = 0; i <= nth; i++) at = text.indexOf(match, at + 1);
  expect(at).toBeGreaterThanOrEqual(0);
  const line = text.slice(0, at).split("\n").length;
  const col = at - text.lastIndexOf("\n", at);
  return { check_id: rule, path: join(target, file), start: { line, col, offset: at }, end: { line, col: col + match.length, offset: at + match.length }, extra: { severity: "WARNING", message: "match" } };
}

const semgrepRows = (results: SemgrepResult[]): Finding[] => parseSemgrepFindings({ results }, undefined, listedCredentialResult(listed, target));
const marked = (results: SemgrepResult[]): boolean[] => semgrepRows(results).map((row) => row.repeatsListedRow === true);

describe("a Semgrep row for a listed credential (GitLab#3921)", () => {
  it.each<[string, () => SemgrepResult]>([
    ["the same value at the same place", () => result("pay.js", A)],
    ["a match that takes the quotes with it", () => result("pay.js", `"${A}"`)],
    ["a fixed-length pattern on a longer key", () => result("long.js", LONG.slice(0, 32))],
    ["a private key matched on its first line, listed by gitleaks alone", () => result("key.js", PEM.split("\n")[0]!)],
    ["the listed one of two values on one line", () => result("line.js", A)],
  ])("is marked for %s", (_name, make) => {
    expect(marked([make()])).toEqual([true]);
  });

  it.each(SHAPES)("is marked for a private key both scanners list, in %s", (file, line) => {
    expect(secretRows.filter((row) => row.location.startsWith(`[source] ${join(target, file)}:${line}`)).map((row) => row.id.split("-source-")[0]).sort()).toEqual(["SEC-GL", "SEC-TH-UNTESTED"]);
    expect(marked([result(file, PEM.split("\n")[0]!)])).toEqual([true]);
  });

  it("is marked for a key whose gitleaks row is review tier and repeats the listed one", () => {
    const gitleaks = secretRows.find((row) => row.id.startsWith("SEC-GL-") && row.location.startsWith(`[source] ${join(target, WORKFLOW)}:2`));
    expect([gitleaks?.precisionTier, gitleaks?.repeatsListedRow]).toEqual(["review", true]);
    expect(marked([result(WORKFLOW, PEM.split("\n")[0]!)])).toEqual([true]);
  });

  it.each<[string, () => SemgrepResult]>([
    ["a different key on the next line", () => result("pay.js", B)],
    ["a different key on the same line", () => result("line.js", B)],
    ["the same key in a file where nothing lists it", () => result("copy.js", A)],
    ["a rule that is not about a credential, on the same match", () => result("pay.js", A, "javascript.browser.security.insecure-document-method")],
    ["a value only a review-tier gitleaks row reports, which the report does not list", () => result("gl.js", C)],
    ["a match wider than the value, which may hold something else", () => result("pay.js", `a = "${A}`)],
  ])("is left counted for %s", (_name, make) => {
    expect(marked([make()])).toEqual([false]);
  });

  it("judges each row by itself when one run holds several, in either order", () => {
    const results = [result("pay.js", A), result("pay.js", B), result("line.js", B), result("line.js", A), result("copy.js", A)];
    expect(marked(results)).toEqual([true, false, false, true, false]);
    expect(marked([...results].reverse())).toEqual([false, true, false, false, true]);
  });

  it("leaves the count, and every review-tier row is counted, shown elsewhere or a repeat", () => {
    const rows = [...secretRows, ...semgrepRows([result("pay.js", A), result("long.js", LONG.slice(0, 32)), result("pay.js", B), result("copy.js", A)])];
    const report = buildQuickScanReport(rows);
    const signals = rows.filter((row) => row.precisionTier === "review" && row.confidence !== "N/A" && row.category !== "Coverage");
    // Counted: the two Semgrep rows with no listed counterpart and gitleaks' own review-tier row. Repeats: the other two
    // Semgrep rows and gitleaks' rows for the long key and the workflow file's key (GitLab#3470).
    expect([report.reviewTierExcluded, report.reviewTierRepeats, signals.length]).toEqual([3, 4, 7]);
    // The control: the same rows with the Semgrep marks taken off count all of them again.
    const unmarked = rows.map((row) => (row.id.startsWith("SEM-") ? { ...row, repeatsListedRow: undefined } : row));
    expect(buildQuickScanReport(unmarked).reviewTierExcluded).toBe(5);
    const text = render(report);
    expect(text).toContain("(3 lower-confidence signals were found and deliberately left out of your grade");
    expect(text).toContain("(4 more lower-confidence rows are a second scanner's reports of a credential listed above. One credential is reported once, so it is not counted again.)");
    const one = render(buildQuickScanReport([...secretRows, ...semgrepRows([result("pay.js", B)])].filter((row) => !row.repeatsListedRow || row.location.endsWith("long.js:1"))));
    expect(one).toContain("(1 more lower-confidence row is a second scanner's report of a credential listed above.");
    expect(JSON.stringify([rows, report, text])).not.toMatch(/a{24}|b{24}|c{24}|d{32}|e{32}/);
  });

  it("compares a match once per value length on its line, however many values the line holds", () => {
    const file = join(target, "pay.js");
    const many: ListedCredentials = new Map(Array.from({ length: 2000 }, (_, i) => [`${file}:1\0v${i}`, new Set([key("z")])]));
    const match = listedCredentialMatcher(many);
    const subarray = vi.spyOn(Buffer.prototype, "subarray");
    try {
      const at = FILES["pay.js"]!.indexOf(A);
      expect(match(file, 1, at, at + A.length)).toBe(false);
      expect(subarray).toHaveBeenCalledTimes(1);
    } finally {
      subarray.mockRestore();
    }
  });
});
