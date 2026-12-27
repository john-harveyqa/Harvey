import { describe, expect, it } from "vitest";
import { classifyTask, flattenPlaywrightReport, parseFrameworkReport, redactJsonReport } from "./journey-run-report.js";
import { parseVitestJsonReport, parseVitestVerboseOrder } from "./journey-run-report-vitest.js";
import type { JourneyRunTaskV1 } from "./journey-run-schema.js";
import { SecretRegistry } from "./secret-argv.js";
import { redactSecrets } from "./secret-redact.js";

const ROOT = "/work/target";
// Trimmed from a MEASURED 2026-11-04 vitest 3.2.7 browser run with `--retry 2` (see journey-run-report-vitest.ts).
const STACK = "AssertionError: expected 1 to be 2\n    at http://localhost:63315/work/target/e2e/a.browser.test.ts?import&browserv=1793851134193:7:15\n    at http://localhost:63315/node_modules/@vitest/runner/dist/chunk-hooks.js?v=6df97f38:155:11";
const REPORT = JSON.stringify({
  numTotalTests: 4,
  testResults: [{
    name: `${ROOT}/e2e/a.browser.test.ts`, status: "failed", message: "",
    assertionResults: [
      { ancestorTitles: ["checkout"], title: "passes", status: "passed", failureMessages: [] },
      { ancestorTitles: ["checkout"], title: "fails", status: "failed", failureMessages: [STACK, STACK, STACK] },
      { ancestorTitles: ["checkout"], title: "flaky", status: "passed", failureMessages: [STACK] },
      { ancestorTitles: ["checkout", "nested"], title: "later", status: "skipped", failureMessages: [] },
    ],
  }],
});

describe("Vitest report translation (#1434 5a)", () => {
  it("recovers the attempt sequence: failures first, a pass last, so flaky and failing stay distinguishable", () => {
    const parsed = parseVitestJsonReport(REPORT, ROOT);
    if (!parsed.ok) throw new Error(parsed.problem);
    const rows = flattenPlaywrightReport(parsed.report, ROOT);
    const by = Object.fromEntries(rows.map((row) => [row.titlePath.join(" > "), row.results.map((result) => `${result.retry}:${result.status}`)]));
    expect(by).toEqual({
      "checkout > passes": ["0:passed"],
      "checkout > fails": ["0:failed", "1:failed", "2:failed"],
      "checkout > flaky": ["0:failed", "1:passed"],
      "checkout > nested > later": ["0:skipped"],
    });
    expect(rows.every((row) => row.path === "e2e/a.browser.test.ts" && row.projectName === "")).toBe(true);
    expect(parsed.report.stats).toEqual({ expected: 1, unexpected: 1, flaky: 1, skipped: 1 });
  });

  it("turns a file that failed to load into a report-level error rather than a clean empty run", () => {
    const text = JSON.stringify({ numTotalTests: 0, testResults: [{ name: `${ROOT}/e2e/a.browser.test.ts`, status: "failed", message: "Failed to resolve import ./missing", assertionResults: [] }] });
    const parsed = parseVitestJsonReport(text, ROOT);
    expect(parsed).toMatchObject({ ok: true, report: { errors: [{ message: "Failed to resolve import ./missing" }] } });
  });

  it("refuses a truncated or foreign document with a typed problem", () => {
    expect(parseVitestJsonReport("{", ROOT)).toMatchObject({ ok: false, problem: expect.stringContaining("not valid JSON") });
    expect(parseVitestJsonReport("{}", ROOT)).toMatchObject({ ok: false, problem: expect.stringContaining("testResults") });
    expect(parseVitestJsonReport(JSON.stringify({ numTotalTests: 1, testResults: [{ name: "x", status: "passed", assertionResults: [{ title: "t", ancestorTitles: [], status: "weird", failureMessages: [] }] }] }), ROOT)).toMatchObject({ ok: false });
    expect(parseFrameworkReport("vitest-json", "[]", ROOT)).toMatchObject({ ok: false });
  });

  it("classifies a report with a file but zero assertions plus a launch error as missing-browser, never as a pass", () => {
    const parsed = parseVitestJsonReport(JSON.stringify({ numTotalTests: 0, testResults: [{ name: `${ROOT}/e2e/a.browser.test.ts`, status: "passed", message: "", assertionResults: [] }] }), ROOT);
    if (!parsed.ok) throw new Error(parsed.problem);
    const task = { adapterId: "vitest-browser", argv: ["npm", "run", "test:e2e"] } as unknown as JourneyRunTaskV1;
    const verdict = classifyTask({ task, state: "exited", exitCode: 1, signal: null, outputText: "error during close browserType.launch: Executable doesn't exist at /x/chrome-headless-shell", report: { status: "parsed", value: parsed.report }, timeoutMs: 1000, redact: String });
    expect(verdict).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser" } });
    const clean = classifyTask({ task, state: "exited", exitCode: 0, signal: null, outputText: "", report: { status: "parsed", value: parsed.report }, timeoutMs: 1000, redact: String });
    expect(clean.reason?.reasonCode, "without the launch error the same report is a no-tests finding").toBe("no-tests-found");
  });
});

describe("Vitest shuffle order evidence (#1434 5b)", () => {
  // MEASURED 2026-11-04 (NO_COLOR=1, seed 7): completion order differs from declaration order; the
  // retried failing test prints once, and sub-millisecond tests print no duration.
  const OUTPUT = [
    " × |chromium| e2e/checkout.browser.test.ts > checkout > rejects an expired coupon 80ms",
    " ✓ |chromium| e2e/checkout.browser.test.ts > checkout > renders the page body 0ms",
    " ✓ |chromium| e2e/checkout.browser.test.ts > checkout > totals the cart",
    " ✓ |chromium| e2e/checkout.browser.test.ts > checkout > recovers on retry 65ms",
    " FAIL  |chromium| e2e/checkout.browser.test.ts > checkout > rejects an expired coupon",
    "AssertionError: expected 2 to be 3",
  ].join("\n");

  it("reads the order tests finished from the verbose reporter and ignores failure detail lines", () => {
    expect(parseVitestVerboseOrder(OUTPUT)).toEqual([
      "e2e/checkout.browser.test.ts::checkout > rejects an expired coupon",
      "e2e/checkout.browser.test.ts::checkout > renders the page body",
      "e2e/checkout.browser.test.ts::checkout > totals the cart",
      "e2e/checkout.browser.test.ts::checkout > recovers on retry",
    ]);
    expect(parseVitestVerboseOrder("no verbose lines here")).toEqual([]);
  });
});

describe("report redaction (#1434 5a)", () => {
  it("keeps a report parseable when the redactor would swallow a JSON escape: the raw-text path corrupts it, the value path does not", () => {
    const text = REPORT;
    const rawRedacted = redactSecrets(text);
    expect(() => JSON.parse(rawRedacted), "this is the measured defect: redacting raw bytes breaks the document").toThrow();
    const viaValues = redactJsonReport(text, redactSecrets);
    expect(() => JSON.parse(viaValues)).not.toThrow();
    expect(parseVitestJsonReport(viaValues, ROOT)).toMatchObject({ ok: true });
  });

  it("still redacts a secret inside a string value and leaves untouched JSON byte-identical", () => {
    const secret = JSON.stringify({ message: "token=abcdef0123456789SECRETVALUE" });
    const redacted = redactJsonReport(secret, (value) => value.replace(/SECRETVALUE/g, "[REDACTED]"));
    expect(JSON.parse(redacted).message).toBe("token=abcdef0123456789[REDACTED]");
    const clean = '{ "a" : 1 }';
    expect(redactJsonReport(clean, (value) => value)).toBe(clean);
    expect(redactJsonReport("not json SECRET", (value) => value.replace("SECRET", "[R]"))).toBe("not json [R]");
  });

  // GitLab #1732: approved values reach a report as an object key (Playwright config.metadata, a
  // Vitest test's meta) or as a JSON number (a value cast with Number()), not only inside strings.
  // The redactor is composed exactly as executeJourneyRun composes it.
  const KEY = "tenant-7f3a9c2e";
  const PIN = "73915824";
  const WIDE = "12345678901234567890";
  function production(...values: string[]): (text: string) => string {
    const secrets = new SecretRegistry({ includeShortValues: true });
    secrets.register(...values);
    return (text) => redactSecrets(secrets.redact(text));
  }
  const reports = {
    "playwright-json": (meta: string) => `{"config":{"rootDir":"${ROOT}/e2e","metadata":${meta},"projects":[{"id":"","name":"","outputDir":"${ROOT}/test-results"}]},"suites":[],"errors":[],"stats":{"expected":0,"unexpected":0,"flaky":0,"skipped":0}}`,
    "vitest-json": (meta: string) => `{"numTotalTests":1,"testResults":[{"name":"${ROOT}/e2e/a.browser.test.ts","status":"passed","message":"","assertionResults":[{"ancestorTitles":[],"title":"t","status":"passed","failureMessages":[],"meta":${meta}}]}]}`,
  } as const;
  const shapes = {
    key: { meta: `{"${KEY}":true}`, value: KEY },
    number: { meta: `{"pin":${PIN}}`, value: PIN },
    "number wider than a double": { meta: `{"account":${WIDE}}`, value: WIDE },
  } as const;
  const cases = (Object.keys(reports) as (keyof typeof reports)[]).flatMap((kind) => (Object.keys(shapes) as (keyof typeof shapes)[]).map((shape) => [kind, shape] as const));

  it.each(cases)("%s: redacts an approved value held as a JSON %s and the report still parses", (kind, shape) => {
    const { meta, value } = shapes[shape];
    const text = reports[kind](meta);
    expect(parseFrameworkReport(kind, text, ROOT), "the unredacted fixture is a valid report").toMatchObject({ ok: true });
    const redacted = redactJsonReport(text, production(value));
    expect(redacted).not.toContain(value);
    expect(redacted).toContain("[REDACTED]");
    expect(parseFrameworkReport(kind, redacted, ROOT)).toMatchObject({ ok: true });
  });

  it("keeps every entry when two keys differ only by the redacted value, and leaves untouched numbers byte-exact", () => {
    const text = `{"metadata":{"a-${KEY}":1,"a-${KEY.toUpperCase()}":2,"a-[REDACTED]":3},"big":${WIDE},"float":1.0,"note":"${KEY}"}`;
    const redacted = redactJsonReport(text, production(KEY, KEY.toUpperCase()));
    expect(Object.values(JSON.parse(redacted).metadata as Record<string, number>).sort()).toEqual([1, 2, 3]);
    expect(redacted).toContain(`"big":${WIDE}`);
    expect(redacted).toContain('"float":1.0');
    expect(redacted).not.toContain(KEY);
  });
});
