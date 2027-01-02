import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDirectorySafe } from "../fs-walk.js";
import type { Finding, ReportMeta } from "../findings.js";
import { afterEach, describe, expect, it, vi } from "vitest";

// #950: trufflehog/gitleaks absent from PATH must degrade to a disclosed coverage gap, not an
// uncaught ENOENT crash (mirrors the osv-scanner pattern, #512). Only those two binary names are
// faked here — every other execFileSync call (notably "git", used both by isGitRepoRoot and by
// this file's own test setup below) passes through to the real implementation untouched.
// #1754: trufflehog moved to spawnSync (the exit status and signal are what classify a run, and
// execFileSync only reports them through a thrown error), so the fake has to cover both entry
// points — otherwise this suite silently runs the REAL trufflehog on any machine that has it and
// stops testing the degradation path at all.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFileSync: vi.fn((bin: string, args: string[], opts?: unknown) => {
      if (bin === "trufflehog" || bin === "gitleaks") {
        const err = new Error(`spawnSync ${bin} ENOENT`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      }
      return actual.execFileSync(bin, args, opts as never);
    }),
    spawnSync: vi.fn((bin: string, args: string[], opts?: unknown) => {
      if (bin === "trufflehog" || bin === "gitleaks") {
        const err = new Error(`spawnSync ${bin} ENOENT`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        return { error: err, status: null, signal: null, stdout: null, stderr: null, pid: 0, output: [] };
      }
      return actual.spawnSync(bin, args, opts as never);
    }),
  };
});

vi.mock("../client-run-sync.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../client-run-sync.js")>();
  const { spawnSync } = await import("node:child_process");
  // GitLab #4258: TruffleHog starts through ownedRunSync; its runs are answered by this file's spawnSync stand-in.
  const ownedRunSync = (file: string, args: readonly string[], options: Parameters<typeof actual.ownedRunSync>[2]): unknown => {
    if (file !== "trufflehog") return actual.ownedRunSync(file, args, options);
    const run = spawnSync(file, [...args], options as never) as unknown as { status: number | null; signal: NodeJS.Signals | null; error?: NodeJS.ErrnoException; stdout: string | null; stderr: string | null };
    return { status: run.status, signal: run.signal, ...(run.error === undefined ? {} : { errorCode: run.error.code }), stdout: run.stdout ?? "", stderr: run.stderr ?? "", end: { state: "none" } };
  };
  return { ...actual, ownedRunSync };
});

import {
  DOC_CONTEXT_CREDENTIAL_TAXONOMY,
  gitHistorySecretsUnavailableFinding,
  gitleaksAllowlistDisclosure,
  gitleaksSuppression,
  gitleaksUnavailableFinding,
  isDocExamplePath,
  isGitRepoRoot,
  NON_SHIPPING_CREDENTIAL_TAXONOMY,
  parseGitleaksFindings,
  parseTruffleHogFindings,
  parseUntestedTruffleHogFindings,
  placeholderMarker,
  reportedUriCredentialLines,
  untestedHitLines,
  bundleScanSkippedFinding,
  resolveBundleScan,
  sameSpelling,
  scanSecrets,
  secretScanScopeFinding,
  deterministicSecretCandidateScopeFinding,
  truffleHogUnavailableFinding,
  type GitleaksResult,
  type TruffleHogResult,
} from "./secrets.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { buildQuickScanReport, selectGradedFindings } from "../quick-scan.js";
import { connectToHostDetectors, freeScanCredentialTesting } from "./trufflehog-verification-policy.js";
import { routeTreeFramework } from "./route-tree-evidence.js";
import { egressSentences, egressSnapshot, resetEgress } from "./egress.js";
import { render } from "../cli/quick-scan.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { buildHealthScorecard } from "../health-scorecard.js";
import { buildHtml } from "../../report-template/render.mjs";

// Real `gitleaks 8.30.1` output against Harvey's OWN custom ruleset, captured from a planted-secret
// corpus — NOT hand-written. See __fixtures__/gitleaks/PROVENANCE.md for the command, the builder,
// the single disclosed transform (File relativized, as production's relativizeScanScope does), and
// the dropped fields. Retires the row-9 inline literals (#1156, closes #1150 row 9).
const GITLEAKS_CORPUS: GitleaksResult[] = JSON.parse(
  readFileSync(new URL("./__fixtures__/gitleaks/gitleaks-8.30.1-corpus.json", import.meta.url), "utf8"),
) as GitleaksResult[];

/** Whether an argv is the run over made-up credentials (GitLab#3519): the only one that asks for every result. */
const isCanaryRun = (args: readonly string[]): boolean => args.includes("--results=verified,unverified,unknown");
/** What TruffleHog prints for that run: one record per made-up credential, verified for the detectors named. */
const canaryOutput = (accepts: readonly string[], reports: readonly string[] = ["Github", "Gitlab"], errors: readonly string[] = []): string =>
  reports.map((DetectorName) => `${JSON.stringify({ DetectorName, Verified: accepts.includes(DetectorName), ...(errors.includes(DetectorName) ? { VerificationError: "unexpected HTTP response status 429" } : {}) })}\n`).join("");

// Every captured record whose File basename matches — throws (never silently empty) if a re-capture
// drops a file a test relies on.
function capturedFor(fileBasename: string): GitleaksResult[] {
  const rows = GITLEAKS_CORPUS.filter((r) => r.File.endsWith(fileBasename));
  if (rows.length === 0) throw new Error(`no captured gitleaks records for file "${fileBasename}" — re-run build-corpus.mjs`);
  return rows;
}
const capturedRule = (fileBasename: string, ruleId: string): GitleaksResult => {
  const r = capturedFor(fileBasename).find((x) => x.RuleID === ruleId);
  if (!r) throw new Error(`no captured gitleaks "${ruleId}" record in "${fileBasename}"`);
  return r;
};

describe("parseTruffleHogFindings", () => {
  it("drops unverified hits — only a live-verified secret is ~100% precision", () => {
    const results: TruffleHogResult[] = [
      { DetectorName: "Stripe", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "lib/pay.ts", line: 12 } } } },
      { DetectorName: "Generic", Verified: false, SourceMetadata: { Data: { Filesystem: { file: "lib/noise.ts", line: 3 } } } },
    ];
    const findings = parseTruffleHogFindings(results, "source");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("Stripe");
    expect(findings[0]?.precisionTier).toBe("high");
    expect(findings[0]?.severity).toBe("Critical");
    expect(findings[0]?.mechanical).toBe(true);
  });

  // #1099: real trufflehog v3 emits `"Redacted": ""` for most detectors (populated only where a
  // detector implements redaction), and `"" ?? "(redacted)"` is `""` — the fallback never fired,
  // so the evidence string rendered with a dangling "...against the live provider: .".
  it("falls back to '(redacted)' when trufflehog reports an EMPTY Redacted string, not just a missing one", () => {
    const results: TruffleHogResult[] = [
      { DetectorName: "Generic", Verified: true, Redacted: "", SourceMetadata: { Data: { Filesystem: { file: "lib/pay.ts", line: 12 } } } },
    ];
    const [finding] = parseTruffleHogFindings(results, "source");
    expect(finding?.evidence).toContain("against the live provider: (redacted).");
    expect(finding?.evidence).not.toContain("provider: .");
  });

  it("prefixes location with the scan scope so source/history/bundle hits aren't confused", () => {
    const results: TruffleHogResult[] = [
      { DetectorName: "Supabase", Verified: true, SourceMetadata: { Data: { Git: { file: "seed.ts", line: 5, commit: "abcdef0123456789" } } } },
    ];
    const findings = parseTruffleHogFindings(results, "git-history");
    expect(findings[0]?.location).toBe("[git-history] seed.ts:5 (commit abcdef012345)");
  });
});

// Every case feeds parseGitleaksFindings REAL captured records (GITLEAKS_CORPUS above). lib/admin.ts
// carries a real (non-demo) service-role JWT; supabase/seed.sql the demo key whose decoded body fires
// BOTH the service-role and demo-marker rules on one line; .github/workflows/saml-test.yml a
// private-key + test-IdP marker; certs/idp-key.pem the same pair OUTSIDE a workflow.
describe("parseGitleaksFindings", () => {
  it("tags the decoded service-role rule as high precision / Critical", () => {
    const findings = parseGitleaksFindings([capturedRule("lib/admin.ts", "supabase-service-role-jwt")], "source");
    expect(findings[0]?.precisionTier).toBe("high");
    expect(findings[0]?.severity).toBe("Critical");
    expect(findings[0]?.confidence).toBe("Confirmed");
  });

  it("tags generic gitleaks rules as review precision — regex/entropy alone isn't proof", () => {
    const findings = parseGitleaksFindings([capturedRule("lib/config.ts", "generic-api-key")], "source");
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.confidence).toBe("Review");
  });

  it("assigns stable, distinct ids per scope so source/bundle passes don't collide", () => {
    const results = [capturedRule("lib/config.ts", "generic-api-key")];
    expect(parseGitleaksFindings(results, "source")[0]?.id).not.toBe(parseGitleaksFindings(results, "bundle")[0]?.id);
  });

  it("gives private-key its own impact text, not the JWT-specific sentence (#211)", () => {
    const findings = parseGitleaksFindings([capturedRule("certs/key.pem", "private-key")], "source");
    expect(findings[0]?.impact).not.toContain("Decoded JWT role claim");
  });

  it("clears a high-precision hit co-located with the decoded supabase-demo iss claim (#210)", () => {
    const seed = capturedFor("supabase/seed.sql"); // the real demo key: both rules on the same File:StartLine
    expect(new Set(seed.map((r) => r.RuleID))).toEqual(new Set(["supabase-service-role-jwt", "supabase-demo-key-marker"]));
    expect(parseGitleaksFindings(seed, "source")).toHaveLength(0);
  });

  it("still flags a real (non-demo) service-role JWT with no demo marker present", () => {
    const findings = parseGitleaksFindings([capturedRule("lib/admin.ts", "supabase-service-role-jwt")], "source");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("down-ranks a private-key hit sharing a CI workflow file with a test IdP marker, but doesn't drop it (#211)", () => {
    const workflow = capturedFor(".github/workflows/saml-test.yml"); // private-key + harvey-test-idp-marker
    const findings = parseGitleaksFindings(workflow, "source");
    expect(findings).toHaveLength(1); // the test-idp-marker is a correlation marker, never surfaced
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.severity).toBe("High");
    expect(findings[0]?.evidence).toContain("Down-ranked from Critical");
  });

  it("leaves a private-key hit outside a CI workflow at high, even with a test IdP marker elsewhere", () => {
    const findings = parseGitleaksFindings(capturedFor("certs/idp-key.pem"), "source");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("assigns the same ids to the same findings regardless of input order (#302)", () => {
    const a = capturedRule("lib/config.ts", "generic-api-key");
    const b = capturedRule("lib/pay.ts", "stripe-access-token");
    const c = capturedRule("certs/key.pem", "private-key");
    const byId = (findings: ReturnType<typeof parseGitleaksFindings>) => new Map(findings.map((f) => [f.location, f.id]));
    const run1 = byId(parseGitleaksFindings([a, b, c], "source"));
    expect(byId(parseGitleaksFindings([c, a, b], "source"))).toEqual(run1);
    expect(byId(parseGitleaksFindings([b, c, a], "source"))).toEqual(run1);
  });

  it("redacts a matched secret value so a real-shaped credential never reaches evidence (#308)", () => {
    const stripe = capturedRule("lib/pay.ts", "stripe-access-token");
    const secret = stripe.Match ?? "";
    const evidence = parseGitleaksFindings([stripe], "source")[0]?.evidence ?? "";
    expect(evidence).not.toContain(secret);
    expect(evidence).toContain(`[redacted, ${secret.length} chars]`);
    expect(evidence).toContain("sk_test_51Qm"); // a short prefix survives so triage can distinguish two hits
  });

  it("redacts the password inside a matched connection-string URI (#308)", () => {
    const uri = capturedRule("supabase/migrations/001.sql", "harvey-db-uri-credentials");
    const evidence = parseGitleaksFindings([uri], "source")[0]?.evidence ?? "";
    expect(evidence).not.toContain("S3cr3tP4ssZ9Qm2vXc");
    expect(evidence).not.toContain(uri.Match ?? "");
  });

  it("keeps the structural service_role claim verbatim — it is not a secret (#308)", () => {
    const evidence = parseGitleaksFindings([capturedRule("lib/admin.ts", "supabase-service-role-jwt")], "source")[0]?.evidence ?? "";
    expect(evidence).toContain('"role":"service_role"');
    expect(evidence).not.toContain("[redacted");
  });

  it("never surfaces the internal correlation marker rules as findings themselves", () => {
    const markers = [capturedRule("supabase/seed.sql", "supabase-demo-key-marker"), capturedRule(".github/workflows/saml-test.yml", "harvey-test-idp-marker")];
    expect(parseGitleaksFindings(markers, "source")).toHaveLength(0);
  });

  it("keeps generated P-256 test keys visible but removes the false Critical credential claim (#2130)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-generated-key-"));
    try {
      const path = join(dir, "push.test.ts");
      writeFileSync(path, readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8"));
      const raw: GitleaksResult = { RuleID: "private-key", Description: "Private Key", File: path, StartLine: 9, Match: readFileSync(path, "utf8").split("`")[1] };
      const [finding] = parseGitleaksFindings([raw], "source");
      expect(finding?.severity).toBe("Low");
      expect(finding?.precisionTier).toBe("review");
      expect(finding?.evidence).toContain("generateKey(ECDSA/P-256) -> exportKey(pkcs8");
      expect(finding?.evidence).toContain("test paths alone never suppress a credential");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Operator ruling 2026-11-10 on GitLab #1715 ("both halves Low"): path context lowers a committed
  // PEM in a test file like every other credential class. #1300's acceptance text ("a real committed
  // credential in an unimported/test file must remain reportable") is met by a Low row reported in
  // full with its reason, which this twin pins; it is no longer a Critical.
  it("broken twin: replacing runtime generation with a committed PEM is reported at Low with the reason, not as generated (#2130, #1715)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-committed-key-"));
    try {
      const path = join(dir, "push.test.ts");
      writeFileSync(path, readFileSync(new URL("./__fixtures__/source-precision/committed-private-key.test.ts.txt", import.meta.url), "utf8"));
      const raw: GitleaksResult = { RuleID: "private-key", Description: "Private Key", File: path, StartLine: 2, Match: "-----BEGIN PRIVATE KEY-----" };
      const [finding] = parseGitleaksFindings([raw], "source");
      expect(finding?.severity).toBe("Low");
      expect(finding?.taxonomy).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
      expect(finding?.precisionTier).toBe("high");
      expect(finding?.evidence).not.toContain("Down-ranked from Critical with source-bound provenance");
      expect(finding?.evidence).toContain("Reclassified from Critical (GitLab #1715)");
      expect(finding?.evidence).toContain("committed private key: confirm it is a throwaway test key");
      expect(finding?.evidence).toContain('gitleaks rule "private-key" matched');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("preserves raw/disposition conservation when generated and committed keys coexist (#2130)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-key-conservation-"));
    try {
      const generated = join(dir, "generated.test.ts");
      const committed = join(dir, "committed.test.ts");
      writeFileSync(generated, readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8"));
      writeFileSync(committed, readFileSync(new URL("./__fixtures__/source-precision/committed-private-key.test.ts.txt", import.meta.url), "utf8"));
      const raw: GitleaksResult[] = [
        { RuleID: "private-key", File: generated, StartLine: 9, Match: readFileSync(generated, "utf8").split("`")[1] },
        { RuleID: "private-key", File: committed, StartLine: 2, Match: "-----BEGIN PRIVATE KEY-----" },
      ];
      const findings = parseGitleaksFindings(raw, "source");
      expect(findings).toHaveLength(raw.length);
      // Both are Low by path now; what still tells them apart is the stated reason.
      expect(findings.map((finding) => finding.severity)).toEqual(["Low", "Low"]);
      expect(findings.filter((finding) => finding.evidence.includes("Down-ranked from Critical with source-bound provenance"))).toHaveLength(1);
      expect(findings.filter((finding) => finding.evidence.includes("Reclassified from Critical (GitLab #1715)"))).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it.each([
    ["unrelated generated key", (text: string) => text.replace("const keyPair = await", "const unusedKeyPair = await").replace("  const pkcs8", "  const keyPair = loadProductionKeyPair();\n  const pkcs8")],
    ["mutated generated binding", (text: string) => text.replace("  const pkcs8", "  keyPair.privateKey = loadProductionKey();\n  const pkcs8")],
    ["unproved encoder", (text: string) => text.replace("  let binary = '';", "  return loadProductionPem();\n  let binary = '';")],
    ["static contribution", (text: string) => text.replace("${base64UrlFromBytes", "AAAA${base64UrlFromBytes")],
    ["shadowed crypto", (text: string) => text.replace('  const keyPair', '  const crypto = untrustedCrypto;\n  const keyPair')],
  ])("does not certify %s as an ephemeral key (#2130)", (_label, transform) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-unproved-key-"));
    try {
      const path = join(dir, "push.test.ts");
      const text = transform(readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8"));
      writeFileSync(path, text);
      const matched = text.split("`")[1]!;
      const raw: GitleaksResult = { RuleID: "private-key", File: path, StartLine: text.slice(0, text.indexOf("-----BEGIN")).split("\n").length, Match: matched };
      const [finding] = parseGitleaksFindings([raw], "source");
      expect(finding?.severity).toBe("Low");
      expect(finding?.precisionTier).toBe("review");
      expect(finding?.evidence).toContain("provenance was not proved");
      expect(finding?.evidence).not.toContain("Down-ranked from Critical with source-bound provenance");
      expect(finding?.fix).not.toContain("No rotation");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("binds each exact credential when committed and generated PEMs share a test function (#2130)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-mixed-key-"));
    try {
      const path = join(dir, "push.test.ts");
      const committed = readFileSync(new URL("./__fixtures__/source-precision/committed-private-key.test.ts.txt", import.meta.url), "utf8").split("`")[1]!;
      const generated = readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8");
      const text = generated.replace("  const keyPair", "  const committedPem = `" + committed + "`;\n  const keyPair");
      writeFileSync(path, text);
      const rows = [committed, generated.split("`")[1]!].map((Match) => ({ RuleID: "private-key", File: path, Match, StartLine: text.slice(0, text.indexOf(Match)).split("\n").length }));
      const findings = parseGitleaksFindings(rows, "source");
      expect(findings).toHaveLength(rows.length);
      expect(findings.map((finding) => finding.severity)).toEqual(["Low", "Low"]);
      expect(findings.map((finding) => finding.evidence.includes("Down-ranked from Critical with source-bound provenance"))).toEqual([false, true]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("resolves the actual byte encoder and real Gitleaks span without trusting column offsets (#2130)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-imported-key-"));
    try {
      const path = join(dir, "push.test.ts");
      const fixture = readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8");
      const start = fixture.indexOf('it("signs');
      writeFileSync(join(dir, "encoder.ts"), "export " + fixture.slice(0, start));
      const text = 'import { base64UrlFromBytes } from "./encoder";\n' + fixture.slice(start);
      writeFileSync(path, text);
      const [finding] = parseGitleaksFindings([{ RuleID: "private-key", File: path, Match: text.split("`")[1], StartLine: 5, StartColumn: 17 }], "source");
      expect(finding?.severity).toBe("Low");
      expect(finding?.evidence).toContain("exact matched PEM interpolation");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("cannot explain a historical private key using the working-tree fixture (#2130)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-history-key-"));
    try {
      const path = join(dir, "push.test.ts");
      const text = readFileSync(new URL("./__fixtures__/source-precision/generated-private-key.test.ts.txt", import.meta.url), "utf8");
      writeFileSync(path, text);
      const [finding] = parseGitleaksFindings([{ RuleID: "private-key", File: path, StartLine: 9, Match: text.split("`")[1], Commit: "fixture-old-revision" }], "git-history");
      expect(finding?.severity).toBe("Low");
      expect(finding?.evidence).not.toContain("Down-ranked from Critical with source-bound provenance");
      expect(finding?.fix).not.toContain("No rotation");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

});

// #1078: the line-level allowlist deleted a real secret that merely shared a line with a public
// key. MEASURED 2026-07-26 (gitleaks 8.30.1) against Harvey's own config: `sk_live_…` alone was
// detected; the same secret with `pk_test_…` or `NEXT_PUBLIC_SUPABASE_ANON_KEY` on the line, or in
// a `config.template` file, was reported NOWHERE — 3 of 4 fixtures silently suppressed.
describe("allowlist suppressions are scoped to the value and counted (#1078)", () => {
  // Fake, structure-only Supabase JWTs (header.payload.sig). The two differ ONLY in the decoded
  // role claim — which is exactly why keying on line co-location could never separate them.
  const ANON_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0.sig";
  const SERVICE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUifQ.sig";
  // Defanged: the live-shaped key used against the real binary during the measurement above trips
  // GitHub push protection, and these tests exercise parseGitleaksFindings, not the gitleaks regex.
  const STRIPE_SECRET = "sk_live_FAKE_calibration_not_a_real_key_a9xZ3";

  it("keeps a real secret that shares a line with a publishable key or the anon key", () => {
    const results: GitleaksResult[] = [
      { RuleID: "stripe-access-token", File: "lib/pay.ts", StartLine: 4, Match: STRIPE_SECRET },
      { RuleID: "generic-api-key", File: "lib/pay.ts", StartLine: 4, Match: "pk_test_FAKEcalibrationPublishableKey01" },
      { RuleID: "jwt", File: ".env.local", StartLine: 8, Match: ANON_JWT },
    ];
    const findings = parseGitleaksFindings(results, "source");
    expect(findings.map((f) => f.location)).toEqual(["[source] lib/pay.ts:4"]);
  });

  it("clears the anon key by its DECODED role claim and never the service_role sibling", () => {
    expect(gitleaksSuppression({ RuleID: "jwt", File: "a.ts", Match: ANON_JWT })?.reason).toBe("public-key");
    expect(gitleaksSuppression({ RuleID: "jwt", File: "a.ts", Match: SERVICE_JWT })).toBeUndefined();
  });

  it("does not grade a sample/template match, but counts it — a real value in a template is a leak class", () => {
    const results: GitleaksResult[] = [
      { RuleID: "stripe-access-token", File: "config.template", StartLine: 2, Match: STRIPE_SECRET },
      { RuleID: "stripe-access-token", File: ".env.example", StartLine: 1, Match: STRIPE_SECRET },
    ];
    expect(parseGitleaksFindings(results, "source")).toHaveLength(0);
    const row = gitleaksAllowlistDisclosure(results.map((r) => gitleaksSuppression(r)!));
    expect(row?.id).toBe("SEC-GL-ALLOW-00");
    expect(row?.evidence).toContain("2 credential-shaped match(es) in sample/template files");
    expect(row?.evidence).toContain("config.template:2");
  });

  it("emits no row when nothing was suppressed — the disclosure must not become background noise", () => {
    expect(gitleaksAllowlistDisclosure([])).toBeUndefined();
  });

  // #1104: gitleaks reports File absolute, under the per-run mkdtemp scan-scope copy. Because this
  // row carries its paths in `evidence` (not `location`, which the CLI seams relativize) it shipped
  // the auditor's temp-dir layout into a client-facing report and made the committed artifact
  // unreproducible on any other machine.
  it("reports paths target-relative, never the mkdtemp scan-scope root", () => {
    const row = gitleaksAllowlistDisclosure([
      { file: "/var/folders/vp/T/harvey-scan-scope-tzwLR3/.env.local", line: 8, rule: "jwt", reason: "public-key" },
      { file: "/tmp/harvey-scan-scope-Hv172Z/src/lib/anon.ts", line: 6, rule: "jwt", reason: "public-key" },
    ]);
    expect(row?.evidence).toContain(".env.local:8 (jwt)");
    expect(row?.evidence).toContain("src/lib/anon.ts:6 (jwt)");
    expect(row?.evidence).not.toContain("harvey-scan-scope-");
    expect(row?.evidence).not.toContain("/var/folders");
  });
});

// #1078: the sweep is a VERIFIED-credential sweep plus a working-tree pattern pass, and said so
// nowhere. MEASURED 2026-07-26 on a throwaway repo (trufflehog 3.96.0): a fake GitHub PAT added
// then removed is recovered by `--no-verification --results=unverified` (1 result) and by
// `--only-verified` (0 results) — production's flags cannot see it.
describe("secretScanScopeFinding (#1078)", () => {
  it("names both halves of the gap: verified-only, and history is not pattern-scanned", () => {
    const f = secretScanScopeFinding("paid");
    expect(f.severity).toBe("Info");
    expect(f.evidence).toContain("--only-verified");
    expect(f.evidence).toContain("--no-git");
    expect(f.impact).toContain("only in git history");
    expect(f.fix).toContain("--results=unverified");
  });

  // GitLab #2909: the free scan's sweep tests fewer credentials and reports more, and the scope row says which.
  it("free: names the connection credentials that are found and not tested, and why", () => {
    const f = secretScanScopeFinding("free");
    expect(f.title).toContain("found but not tested");
    expect(f.evidence).toContain("--no-verification");
    expect(f.evidence).toContain("does not contact hosts named in your code");
    expect(f.evidence).not.toContain("--only-verified on all three passes");
    expect(f.evidence).toContain("--no-git");
    for (const group of freeScanCredentialTesting().reportedFoundNotTested) expect(f.evidence).toContain(group.label);
  });
});

// GitLab #2909 (operator ruling 2026-12-13): the free scan reports database-style credentials as found, not tested,
// and never lets TruffleHog connect to a host the scanned code names. The fake below answers each TruffleHog run by
// its argv: a run with --no-verification is the connect-to-host run, and returns one PostgreSQL hit.
describe("free-scan credential testing (GitLab #2909)", () => {
  const URI_LINE = 3;
  const truffleHogCalls = (): string[][] => vi.mocked(spawnSync).mock.calls.filter(([bin]) => bin === "trufflehog").map(([, args]) => [...(args as string[])]);
  const postgresHit = (file: string): TruffleHogResult => ({
    DetectorName: "Postgres",
    Verified: false,
    Redacted: "",
    Raw: "SENTINEL-RAW-VALUE",
    SourceMetadata: { Data: { Filesystem: { file, line: URI_LINE } } },
  });
  // `hits` replaces the one Postgres hit the untested run reports; it gets the tree's directory and its server/db.js.
  const withTree = (run: (dir: string, file: string) => void, hits?: (dir: string, file: string) => TruffleHogResult[]): void => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secrets-untested-"));
    const file = join(dir, "server", "db.js");
    mkdirSync(join(dir, "server"));
    writeFileSync(file, ["const { Pool } = require(\"pg\");", "", "const url = process.env.DB_URL;", ""].join("\n"));
    const reported = hits?.(dir, file) ?? [postgresHit(file)];
    const moduleFake = vi.mocked(spawnSync).getMockImplementation()!;
    vi.mocked(spawnSync).mockClear();
    vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
      if (bin !== "trufflehog") return moduleFake(bin, args, opts as never);
      const stdout = args.includes("--no-verification") ? reported.map((r) => `${JSON.stringify(r)}\n`).join("") : "";
      return { status: 0, signal: null, stdout, stderr: "", pid: 1, output: [] };
    }) as never);
    try {
      run(dir, file);
    } finally {
      vi.mocked(spawnSync).mockImplementation(moduleFake);
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("an agreed free run: no verifying TruffleHog run includes a connect-to-host detector", () => {
    withTree((dir) => {
      scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      const connect = new Set(connectToHostDetectors());
      const calls = truffleHogCalls();
      expect(calls.length).toBeGreaterThan(0);
      for (const args of calls.filter((a) => !a.includes("--no-verification"))) {
        const include = args.find((a) => a.startsWith("--include-detectors="));
        expect(include, args.slice(0, 3).join(" ")).toBeDefined();
        expect(include!.slice("--include-detectors=".length).split(",").filter((name) => connect.has(name))).toEqual([]);
      }
    });
  });

  // GitLab #2898: without the client's agreement nothing is verified, so nothing credential-related leaves the machine.
  it.each([["names no tier", undefined], ["names an unknown tier", "PAID"]])("a scan that %s verifies nothing and reports each hit as not tested", (_label, verificationTier) => {
    withTree((dir) => {
      resetEgress();
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: verificationTier as never });
      expect(truffleHogCalls()).toEqual([["--no-update", "filesystem", "--no-verification", "--results=unverified", "--json", dir]]);
      expect(egressSnapshot()["credential-test"]).toEqual([]);
      const row = findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1");
      expect(row?.evidence).toContain("Found, not tested: credential testing was not switched on for this run");
      expect(row?.evidence).toContain("It is unverified");
      expect(findings.find((f) => f.id === "SEC-SCOPE-00")?.evidence).toContain("no credential it found was sent to any service");
      expect(JSON.stringify(findings)).not.toContain("SENTINEL-RAW-VALUE");
    });
  });

  it("without agreement a vendor key is listed by its detector's name and a publishable or anon key is only counted", () => {
    const publishable = ["pk", "live", "51Habcdefgh12345678"].join("_");
    withTree((dir) => {
      const findings = scanSecrets(dir, dir);
      expect(findings.filter((f) => f.id.startsWith("SEC-TH-UNTESTED-")).map((f) => f.title)).toEqual(["Credential found, not tested: Stripe"]);
      expect(findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence).toContain("(TruffleHog Stripe, not tested)");
    }, (dir, file) => [
      { ...postgresHit(file), DetectorName: "Stripe", Raw: ["sk", "live", "notarealkeyvalue"].join("_") },
      { ...postgresHit(join(dir, "server", "public.js")), DetectorName: "Stripe", Raw: publishable },
    ]);
  });

  // Review 313-S1-1: a publishable key inside a private value does not make the value public.
  it.each([
    ["as its user name", ["https", "://", "pk_live_" + "0".repeat(24), ":", "x".repeat(12), "@", "db.example.test/x"].join("")],
    ["at the end of its password", ["postgres", "://", "app", ":", "x".repeat(8) + "-", "pk_live_" + "0".repeat(24), "@", "db.example.test:5432/app"].join("")],
    ["beside a second part TruffleHog reports", "pk_live_" + "0".repeat(24)],
  ])("without agreement a value that carries a publishable key %s is not called public", (shape, raw) => {
    const hit = (file: string): TruffleHogResult => ({ ...postgresHit(file), DetectorName: "URI", Raw: raw, ...(shape.startsWith("beside") ? { RawV2: `${raw}:${"x".repeat(12)}` } : {}) });
    withTree((dir) => {
      const findings = scanSecrets(dir, dir);
      const allow = findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence;
      expect(allow).toContain("1 credential-shaped match(es) in sample/template files were NOT graded");
      expect(allow).not.toContain("public-by-design");
      expect(findings.filter((f) => f.id.startsWith("SEC-TH-UNTESTED-")).map((f) => f.location)).toEqual([`[source] ${join(dir, "server", "db.js")}:${URI_LINE}`]);
    }, (dir, file) => [hit(join(dir, "config", "db.env.template")), hit(file)]);
  });

  it("without agreement a whole anonymous-role token is still counted as public", () => {
    const part = (claims: object): string => Buffer.from(JSON.stringify(claims)).toString("base64url");
    const token = [part({ alg: "ES256" }), part({ role: "anon" }), "x".repeat(43)].join(".");
    withTree((dir) => {
      const findings = scanSecrets(dir, dir);
      expect(findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence).toContain("1 match(es) were recognized as public-by-design credentials");
    }, (_dir, file) => [{ ...postgresHit(file), DetectorName: "JWT", Raw: token }]);
  });

  // GitLab #2898, review 286-R1-1: a keyword-near-a-hash match is listed, not graded, and nothing calls it verified.
  it.each([
    ["a lockfile integrity hash", "Circle", "yarn.lock"],
    ["a workflow action pinned to a commit", "Circle", join(".github", "workflows", "ci.yml")],
    ["an md5 in a lockfile", "Box", "yarn.lock"],
    ["a keyword-only GitHub match", "Github", "yarn.lock"],
  ])("without agreement %s (%s) leaves the grade at A and stays listed", (_shape, detector, path) => {
    withTree((dir) => {
      const findings = scanSecrets(dir, dir);
      const report = buildQuickScanReport(findings);
      expect(report).toMatchObject({ grade: "A", score: 100, total: 0, reviewTierExcluded: 0 });
      expect(report.informational.map((row) => row.title)).toContain(`Credential found, not tested: ${detector}`);
      expect(report.informational.find((row) => row.title.endsWith(detector))?.evidence).toContain("Not graded:");
      const text = render(report);
      expect(text).toContain(`Credential found, not tested: ${detector}`);
      expect(text).not.toMatch(/verified hygiene|we verified/);
    }, (dir) => [{ ...postgresHit(join(dir, path)), DetectorName: detector, Raw: "0123456789abcdef".repeat(2) + "01234567" }]);
  });

  it("without agreement a match carrying the issuer's prefix is graded, and the headline does not call it verified", () => {
    withTree((dir) => {
      const report = buildQuickScanReport(scanSecrets(dir, dir));
      expect(report.findings.map((row) => row.title)).toEqual(["Credential found, not tested: Github"]);
      expect(render(report)).toContain("1 hygiene issue: 1 High");
    }, (_dir, file) => [{ ...postgresHit(file), DetectorName: "Github", Raw: ["ghp", "a1B2".repeat(9)].join("_") }]);
  });

  // Review 286-R1-3: the account says what the run did, whether it matched nothing, never started or confirmed a match.
  it.each([
    ["ran and matched nothing", { status: 0, signal: null, stdout: "" }, ["any API key or token the testing tool matched", "This run confirmed none as working."]],
    ["did not start", { status: null, signal: null, stdout: "", error: Object.assign(new Error("spawn EACCES"), { code: "EACCES" }) }, ["the testing tool was not started, so nothing found in your code was sent"]],
    ["started and was killed", { status: null, signal: "SIGKILL", stdout: "" }, ["any API key or token the testing tool matched", "A testing run did not finish"]],
    ["confirmed a match", { status: 0, signal: null, stdout: `${JSON.stringify({ DetectorName: "Stripe", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "a.js", line: 1 } } } })}\n` }, ["This run confirmed 1 match as working."]],
  ])("an agreed run that %s says so", (_label, verifying, sentences) => {
    withTree((dir) => {
      const inner = vi.mocked(spawnSync).getMockImplementation()!;
      vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) =>
        bin === "trufflehog" && args.includes("--only-verified") ? { pid: 1, output: [], stderr: "", ...verifying } : inner(bin, args, opts as never)) as never);
      resetEgress();
      scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      const sent = egressSentences(egressSnapshot(), true)[0]!;
      for (const sentence of sentences) expect(sent).toContain(sentence);
    });
  });

  // Review 286-R2-1: the confirmed count is the count of verified rows, two keys on one line included, in both passes.
  it.each(["free", "paid"] as const)("an agreed %s run counts confirmed matches as it counts verified rows", (verificationTier) => {
    withTree((dir) => {
      execFileSync("git", ["init", "-q", dir]);
      const inner = vi.mocked(spawnSync).getMockImplementation()!;
      vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "trufflehog" || !args.includes("--only-verified")) return inner(bin, args, opts as never);
        const at = { file: "bundle.min.js", line: 1 };
        const data = args.includes("git") ? { Git: { ...at, commit: "abc123" } } : { Filesystem: at };
        const hits = ["first", "second"].map((Raw) => JSON.stringify({ DetectorName: "Stripe", Verified: true, Raw, SourceMetadata: { Data: data } }));
        return { status: 0, signal: null, stdout: `${hits.join("\n")}\n`, stderr: "", pid: 1, output: [] };
      }) as never);
      resetEgress();
      const rows = scanSecrets(dir, dir, undefined, { verificationTier }).filter((f) => f.title.startsWith("Verified secret:"));
      expect(rows.map((f) => f.location.split("]")[0])).toEqual(["[source", "[source", "[git-history", "[git-history"]);
      expect(egressSentences(egressSnapshot(), true)[0]).toContain(`This run confirmed ${rows.length} matches as working.`);
    });
  });

  it("only an explicit \"paid\" verifies connect-to-host detectors", () => {
    withTree((dir) => {
      resetEgress();
      vi.mocked(spawnSync).mockClear();
      scanSecrets(dir, dir, undefined, { verificationTier: "paid" });
      expect(truffleHogCalls().filter((args) => !isCanaryRun(args))).toEqual([["--no-update", "filesystem", "--only-verified", "--json", dir]]);
      expect(egressSnapshot()["credential-test"]).toEqual(["paid"]);
    });
  });

  it("free: a connect-to-host hit is a labelled found-not-tested finding that never quotes the raw value", () => {
    withTree((dir, file) => {
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      const row = findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1");
      expect(row?.title).toBe("Credential found, not tested: Postgres");
      expect(row?.severity).toBe("High");
      expect(row?.precisionTier).toBe("high");
      expect(row?.taxonomy).toBe("Committed credential");
      expect(row?.location).toBe(`[source] ${file}:${URI_LINE}`);
      expect(row?.evidence).toContain("Found, not tested: the free scan does not contact hosts named in your code");
      expect(row?.evidence).toContain("TruffleHog's Postgres detector found a credential here (value withheld)");
      expect(row?.evidence).toContain("neither confirmed live nor confirmed dead");
      expect(row?.evidence).not.toContain("verified");
      expect(JSON.stringify(row)).not.toContain("SENTINEL-RAW-VALUE");
      // Delivered, not only produced: the free report grades it under the title that says it was not tested.
      const free = buildQuickScanReport(findings);
      expect(free.findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1")).toMatchObject({ title: "Credential found, not tested: Postgres", severity: "High" });
      expect(JSON.stringify(free)).not.toContain("SENTINEL-RAW-VALUE");
    });
  });

  it("paid: the same tree produces no found-not-tested row", () => {
    withTree((dir) => {
      expect(scanSecrets(dir, dir, undefined, { verificationTier: "paid" }).some((f) => f.id.startsWith("SEC-TH-UNTESTED-"))).toBe(false);
    });
  });

  // Defect review 108-R1-1: the shapes main's gitleaks connection-URI rules do not grade are counted in SEC-GL-ALLOW-00,
  // not graded as found-not-tested rows. Every URL is assembled from parts so no credential-shaped literal is committed.
  const url = (scheme: string, user: string, password: string, host: string): string => [scheme, "://", user, ":", password, "@", host].join("");
  const shaped = (file: string, detector: string, raw: string): TruffleHogResult => ({ ...postgresHit(file), DetectorName: detector, Raw: raw });
  it.each([
    ["a loopback MongoDB host", "MongoDB", url("mongodb", "root", "root" + "password", "localhost:27017/app"), "local-only host"],
    ["a loopback URL login", "URI", url("http", "admin", "admin" + "secret", "127.0.0.1:8080"), "local-only host"],
    ["a password under 6 characters", "Postgres", url("postgres", "user", "pa" + "ss", "db:5432/app"), "shorter than 6 characters"],
  ])("free: %s is counted in SEC-GL-ALLOW-00, not graded", (_shape, detector, raw, sentence) => {
    withTree((dir) => {
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      expect(findings.filter((f) => f.id.startsWith("SEC-TH-UNTESTED-"))).toEqual([]);
      const allow = findings.find((f) => f.id === "SEC-GL-ALLOW-00");
      expect(allow?.evidence).toContain(sentence);
      expect(allow?.evidence).toContain(`db.js:${URI_LINE} (TruffleHog ${detector}, not tested)`);
      expect(JSON.stringify(findings)).not.toContain(raw);
    }, (_dir, file) => [shaped(file, detector, raw)]);
  });

  // GitLab #3484: a placeholder webhook on the gitleaks and the TruffleHog path, and its benign twin's inverse.
  const webhook = (...parts: string[]): string => ["https://hooks.slack.com", ...parts].join("/");
  const zeros = "0".repeat(8);
  const fakeSecret = "FAKE" + "xX".repeat(10);
  const webhookReport = (raw: string) => {
    let result: { findings: Finding[]; report: ReturnType<typeof buildQuickScanReport> } | undefined;
    const moduleFake = vi.mocked(execFileSync).getMockImplementation()!;
    withTree((dir, file) => {
      vi.mocked(execFileSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "gitleaks") return moduleFake(bin, args, opts as never);
        const report: GitleaksResult[] = [{ RuleID: "slack-webhook-url", Description: "Slack Webhook", File: file, StartLine: URI_LINE, Match: raw, Secret: raw }];
        writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(report));
        return "";
      }) as never);
      try {
        const findings = scanSecrets(dir, dir);
        result = { findings, report: buildQuickScanReport(findings) };
      } finally { vi.mocked(execFileSync).mockImplementation(moduleFake); }
    }, (_dir, file) => [shaped(file, "SlackWebhook", raw)]);
    return result!;
  };

  it.each([
    ["ids of zeros and a repeated-X final part", webhook("services", `T${zeros}`, `B${zeros}`, "X".repeat(24))],
    ["ids of zeros alone", webhook("services", `T${zeros}`, `B${zeros}`, fakeSecret)],
    ["a repeated-X final part alone", webhook("services", "T0FAKE000", "B0FAKE000", "X".repeat(24))],
  ])("a Slack webhook with %s is counted as a placeholder on both paths and leaves the grade at A", (_shape, raw) => {
    const { findings, report } = webhookReport(raw);
    expect(report).toMatchObject({ grade: "A", score: 100, total: 0 });
    expect(findings.filter((f) => /^SEC-(GL|TH-UNTESTED)-source-/.test(f.id))).toEqual([]);
    const allow = findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence;
    expect(allow).toContain("Slack webhook URLs written as placeholders");
    expect(allow).toContain(`db.js:${URI_LINE} (slack-webhook-url)`);
    // GitLab #3540: the scope row's list of what was left ungraded names this exception.
    expect(findings.find((f) => f.id === "SEC-SCOPE-00")?.evidence).toContain("a publishable key or anonymous-role token, a Slack webhook URL written as a placeholder, or in a sample/template file, which is counted in SEC-GL-ALLOW-00 instead");
    expect(JSON.stringify(findings)).not.toContain(raw);
  });

  // GitLab #3541: a git repository reports a match from the history pass (path from the repository root), the working
  // tree pass (path in the scanned copy) and gitleaks. Several matches share the run, so no one of them can stand for all.
  it("one match at one file and line is counted once, whichever scanners and passes report it", () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-3541-repo-"));
    const copy = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    const hook = webhook("services", `T${zeros}`, `B${zeros}`, "X".repeat(24));
    const publishable = ["pk", "live", "51Habcdefgh12345678"].join("_");
    const local = url("http", "admin", "admin" + "secret", "127.0.0.1:8080");
    // [file, line, detector, value, the gitleaks rule when gitleaks reports the line too]
    const matches: [string, number, string, string, string?][] = [
      ["hooks.env", 1, "SlackWebhook", hook, "slack-webhook-url"],
      ["hooks.env", 2, "SlackWebhook", hook, "slack-webhook-url"],
      ["keys.env.template", 1, "Stripe", publishable, "stripe-access-token"],
      ["local.env", 1, "URI", local],
    ];
    const moduleSpawn = vi.mocked(spawnSync).getMockImplementation()!;
    const moduleExec = vi.mocked(execFileSync).getMockImplementation()!;
    try {
      execFileSync("git", ["init", "-q", repo]);
      vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "trufflehog") return moduleSpawn(bin, args, opts as never);
        const stdout = matches.map(([file, line, DetectorName, Raw]) => {
          const Data = args.includes("git") ? { Git: { file, line, commit: "abc123" } } : { Filesystem: { file: join(copy, file), line } };
          return `${JSON.stringify({ DetectorName, Raw, SourceMetadata: { Data } })}\n`;
        }).join("");
        return { status: 0, signal: null, stdout, stderr: "", pid: 1, output: [] };
      }) as never);
      vi.mocked(execFileSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "gitleaks") return moduleExec(bin, args, opts as never);
        const report = matches.flatMap(([file, line, , raw, rule]): GitleaksResult[] => rule ? [{ RuleID: rule, Description: rule, File: join(copy, file), StartLine: line, Match: raw, Secret: raw }] : []);
        writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(report));
        return "";
      }) as never);
      const evidence = scanSecrets(copy, repo).find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence;
      expect(evidence).toContain("2 match(es) are Slack webhook URLs written as placeholders");
      expect(evidence).toContain("hooks.env:1 (slack-webhook-url), hooks.env:2 (slack-webhook-url).");
      expect(evidence).toContain("1 match(es) were recognized as public-by-design credentials");
      expect(evidence).toContain("keys.env.template:1 (stripe-access-token).");
      expect(evidence).not.toContain("in sample/template files were NOT graded");
      expect(evidence).toContain("1 connection credential(s) found and not tested name a local-only host");
      expect(evidence).toContain("local.env:1 (TruffleHog URI, not tested).");
    } finally {
      vi.mocked(spawnSync).mockImplementation(moduleSpawn);
      vi.mocked(execFileSync).mockImplementation(moduleExec);
      rmSync(repo, { recursive: true, force: true });
      rmSync(copy, { recursive: true, force: true });
    }
  });

  it("a Slack webhook with neither placeholder shape stays graded on both paths", () => {
    const { findings, report } = webhookReport(webhook("services", "T0FAKE000", "B0FAKE000", fakeSecret));
    expect(findings.find((f) => f.id === "SEC-GL-source-1")).toMatchObject({ severity: "Critical", taxonomy: "Committed credential" });
    expect(findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1")).toMatchObject({ severity: "High", taxonomy: "Committed credential" });
    expect(findings.some((f) => f.id === "SEC-GL-ALLOW-00")).toBe(false);
    expect(report.grade).toBe("F");
  });

  // Review 313-R1-1: the history pass reads values the working tree no longer holds, so file and line do not identify one.
  it("values that differ at one file and line are each counted, and the history ones are listed as git history", () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-3541-history-"));
    const copy = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    const dbUrl = (host: string): string => url("postgres", "app", "x".repeat(12), host);
    const [now, before, older] = ["db.example.test", "old.example.test", "older.example.test"].map(dbUrl) as [string, string, string];
    const hit = (Raw: string, Git?: { commit: string }, line = 1): string => {
      const Data = Git ? { Git: { file: "db.env.template", line, ...Git } } : { Filesystem: { file: join(copy, "db.env.template"), line } };
      return `${JSON.stringify({ DetectorName: "Postgres", Raw: `${Raw}:5432`, SourceMetadata: { Data } })}\n`;
    };
    const moduleSpawn = vi.mocked(spawnSync).getMockImplementation()!;
    const moduleExec = vi.mocked(execFileSync).getMockImplementation()!;
    try {
      execFileSync("git", ["init", "-q", repo]);
      vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "trufflehog") return moduleSpawn(bin, args, opts as never);
        // Two commits hold `before`, one holds `older` and one `now`; line 4 held a value the tree has dropped.
        const stdout = args.includes("git")
          ? hit(before, { commit: "bbbb" }) + hit(older, { commit: "aaaa" }) + hit(now, { commit: "cccc" }) + hit(before, { commit: "dddd" }) + hit(older, { commit: "aaaa" }, 4)
          : hit(now);
        return { status: 0, signal: null, stdout, stderr: "", pid: 1, output: [] };
      }) as never);
      vi.mocked(execFileSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "gitleaks") return moduleExec(bin, args, opts as never);
        const report: GitleaksResult[] = [{ RuleID: "harvey-db-uri-credentials", Description: "Database URI", File: join(copy, "db.env.template"), StartLine: 1, Match: now, Secret: now }];
        writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(report));
        return "";
      }) as never);
      const findings = scanSecrets(copy, repo);
      const evidence = findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence;
      expect(evidence).toContain("4 credential-shaped match(es) in sample/template files");
      expect(evidence).toContain("db.env.template:1 (TruffleHog Postgres, not tested, git history commit aaaa), db.env.template:1 (TruffleHog Postgres, not tested, git history commit bbbb), db.env.template:1 (harvey-db-uri-credentials), db.env.template:4 (TruffleHog Postgres, not tested, git history commit aaaa).");
      for (const value of [now, before, older]) expect(JSON.stringify(findings)).not.toContain(value);
    } finally {
      vi.mocked(spawnSync).mockImplementation(moduleSpawn);
      vi.mocked(execFileSync).mockImplementation(moduleExec);
      rmSync(repo, { recursive: true, force: true });
      rmSync(copy, { recursive: true, force: true });
    }
  });

  // Reviews 313-R2-1 and 313-R2-2. \`tree\` and \`history\` are what TruffleHog reports from each pass; \`gitleaks\` is the
  // tree's match. Every file's line 1 is its own case, all in one run.
  interface Case {
    file: string;
    tree: [string, string, string?][];
    history: [string, string, string?][];
    gitleaks?: [string, string];
  }
  const allowRow = (cases: Case[]): { evidence: string; findings: Finding[] } => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-3541-spelling-"));
    const copy = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    const moduleSpawn = vi.mocked(spawnSync).getMockImplementation()!;
    const moduleExec = vi.mocked(execFileSync).getMockImplementation()!;
    try {
      execFileSync("git", ["init", "-q", repo]);
      vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "trufflehog") return moduleSpawn(bin, args, opts as never);
        const git = args.includes("git");
        const stdout = cases.flatMap((c) => (git ? c.history : c.tree).map(([DetectorName, Raw, RawV2]) => {
          const Data = git ? { Git: { file: c.file, line: 1, commit: "abc123" } } : { Filesystem: { file: join(copy, c.file), line: 1 } };
          return `${JSON.stringify({ DetectorName, Raw, RawV2, SourceMetadata: { Data } })}\n`;
        })).join("");
        return { status: 0, signal: null, stdout, stderr: "", pid: 1, output: [] };
      }) as never);
      vi.mocked(execFileSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
        if (bin !== "gitleaks") return moduleExec(bin, args, opts as never);
        const report = cases.flatMap((c): GitleaksResult[] => c.gitleaks ? [{ RuleID: c.gitleaks[0], Description: c.gitleaks[0], File: join(copy, c.file), StartLine: 1, Match: c.gitleaks[1], Secret: c.gitleaks[1] }] : []);
        writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(report));
        return "";
      }) as never);
      const findings = scanSecrets(copy, repo);
      return { evidence: findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence ?? "", findings };
    } finally {
      vi.mocked(spawnSync).mockImplementation(moduleSpawn);
      vi.mocked(execFileSync).mockImplementation(moduleExec);
      rmSync(repo, { recursive: true, force: true });
      rmSync(copy, { recursive: true, force: true });
    }
  };

  it("a replaced private half is listed from history although the public half stays on the line", () => {
    const id = "AKIA" + "Q".repeat(16);
    const pair = (half: string): [string, string, string] => ["AWS", id, `${id}:${half.repeat(40)}`];
    const { evidence } = allowRow([
      { file: "rotated.env.template", tree: [pair("b")], history: [pair("a"), pair("b")], gitleaks: ["aws-access-token", id] },
      { file: "gone.env.template", tree: [], history: [pair("a")], gitleaks: ["aws-access-token", id] },
      { file: "same.env.template", tree: [pair("b")], history: [pair("b")], gitleaks: ["aws-access-token", id] },
    ]);
    expect(evidence).toContain("5 credential-shaped match(es)");
    for (const file of ["rotated", "gone"]) expect(evidence).toContain(`${file}.env.template:1 (TruffleHog AWS, not tested, git history commit abc123)`);
    expect(evidence).not.toContain("same.env.template:1 (TruffleHog");
  });

  it("one credential the scanners spell differently is counted once", () => {
    const body = ["M".repeat(64), "Q".repeat(64)];
    const pemLines = ["-----BEGIN " + "PRIVATE KEY-----", ...body, "-----END " + "PRIVATE KEY-----"];
    const [pem, crlf, written] = [pemLines.join("\n"), pemLines.join("\r\n"), pemLines.join("\\n")];
    const secret = "x".repeat(12);
    const db = url("postgresql", "app", secret, "db.example.test");
    const short = url("postgresql", "app", "abcd", "db.example.test:5432");
    const encoded = url("postgres", "app", "xxxx%40yyyyyyyy", "db.example.test");
    const decoded = url("postgres", "app", "xxxx@yyyyyyyy", "db.example.test:5432");
    const same = (detector: string, raw: string): Pick<Case, "tree" | "history"> => ({ tree: [[detector, raw]], history: [[detector, raw]] });
    const cases: Case[] = [
      { file: "key.pem.sample", ...same("PrivateKey", `${pem}\n`), gitleaks: ["private-key", pem] },
      { file: "indented.yaml.sample", ...same("PrivateKey", `${pem}\n`), gitleaks: ["private-key", pemLines.join("\n  ")] },
      { file: "crlf.pem.sample", ...same("PrivateKey", `${pem}\n`), gitleaks: ["private-key", crlf] },
      { file: "oneline.env.template", ...same("PrivateKey", `${pem}\n`), gitleaks: ["private-key", written] },
      { file: "jdbc.env.template", ...same("JDBC", `jdbc:${db}:5432/app`), gitleaks: ["harvey-db-uri-credentials", db] },
      { file: "encoded.env.template", ...same("Postgres", decoded), gitleaks: ["harvey-db-uri-credentials", encoded] },
      // No gitleaks match on a short password: the two TruffleHog detectors are compared with each other.
      { file: "short.env.template", tree: [["JDBC", `jdbc:${short}/app`], ["Postgres", short]], history: [["JDBC", `jdbc:${short}/app`], ["Postgres", short]] },
    ];
    const { evidence, findings } = allowRow(cases);
    expect(evidence).toContain("7 credential-shaped match(es)");
    expect(evidence).not.toContain("git history");
    expect(evidence).not.toContain("not tested), crlf");
    for (const value of [body[0]!, secret, "xxxx"]) expect(JSON.stringify(findings)).not.toContain(value);
  });

  // These values reach Harvey as written. A scanner that decodes one first is not stood in for here (GitLab #3599).
  it("values that reach Harvey differing by more than spelling stay two", () => {
    const secret = "x".repeat(12);
    const db = (user: string, password: string): string => url("postgres", user, password, "db.example.test");
    const pemOf = (letter: string): string => ["-----BEGIN " + "PRIVATE KEY-----", letter.repeat(64), "-----END " + "PRIVATE KEY-----"].join("\n");
    const { evidence } = allowRow([
      // An encoded colon belongs to the user name in one and the colon after it starts the password in the other.
      { file: "colon.env.template", tree: [["Postgres", db("app%3Ax", secret)]], history: [["Postgres", db("app", `x%3A${secret}`)]], gitleaks: ["harvey-db-uri-credentials", db("app%3Ax", secret)] },
      { file: "percent.env.template", tree: [["Postgres", db("app", `${secret}%2540`)]], history: [["Postgres", db("app", `${secret}%40`)]], gitleaks: ["harvey-db-uri-credentials", db("app", `${secret}%2540`)] },
      { file: "key.pem.sample", tree: [["PrivateKey", pemOf("M")]], history: [["PrivateKey", pemOf("Q")]], gitleaks: ["private-key", pemOf("M")] },
    ]);
    expect(evidence).toContain("6 credential-shaped match(es)");
  });

  it("free: a hit in a sample/template file is counted in SEC-GL-ALLOW-00, not graded", () => {
    withTree((dir) => {
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      expect(findings.filter((f) => f.id.startsWith("SEC-TH-UNTESTED-"))).toEqual([]);
      expect(findings.find((f) => f.id === "SEC-GL-ALLOW-00")?.evidence).toContain(`database.env.template:${URI_LINE} (TruffleHog Postgres, not tested)`);
    }, (dir) => [shaped(join(dir, "config", "database.env.template"), "Postgres", url("postgres", "app", "long" + "enough" + "value", "db.example.test:5432/app"))]);
  });

  it("free: a remote host with a 6-character password, outside a template file, stays a graded found-not-tested row", () => {
    withTree((dir) => {
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      expect(findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1")).toMatchObject({ severity: "High", taxonomy: "Committed credential" });
      expect(findings.some((f) => f.id === "SEC-GL-ALLOW-00")).toBe(false);
    }, (_dir, file) => [shaped(file, "Postgres", url("postgres", "app", "six" + "chr", "db.example.test:5432/app"))]);
  });

  // Security review 108-S2-1: a loopback-looking string that also names a remote host, or whose secret's end is
  // ambiguous, is not provably simple and keeps its graded row. The remote host is a reserved `.test` name.
  const remote = ["db2", "example", "test"].join(".");
  it.each([
    ["a multi-host list that starts at localhost", "MongoDB", url("mongodb", "app", "long" + "enough" + "value", `localhost:27017,${remote}:27017/app?replicaSet=rs0`)],
    ["a multi-host list of a bare localhost and a remote host", "Postgres", url("postgresql", "app", "long" + "enough" + "value", `localhost,${remote}:5432`)],
    ["a second @ after localhost", "Postgres", url("postgres", "app", "long" + "enough" + "value", `localhost:5432@${remote}:5432`)],
    ["a host named localhost.<remote>", "Postgres", url("postgres", "app", "long" + "enough" + "value", `localhost.${remote}:5432/app`)],
    ["a host query parameter naming a remote server", "Postgres", url("postgres", "app", "long" + "enough" + "value", `localhost/app?host=${remote}`)],
    ["a short password followed by a second @", "Postgres", url("postgres", "app", "ab", `cd@${remote}:5432/app`)],
  ])("free: %s keeps its graded found-not-tested row", (_shape, detector, raw) => {
    withTree((dir) => {
      const findings = scanSecrets(dir, dir, undefined, { verificationTier: "free" });
      expect(findings.find((f) => f.id === "SEC-TH-UNTESTED-source-1")).toMatchObject({ severity: "High", taxonomy: "Committed credential" });
      expect(findings.some((f) => f.id === "SEC-GL-ALLOW-00")).toBe(false);
    }, (_dir, file) => [shaped(file, detector, raw)]);
  });

  it("free: a match that is not a user:password@host URL keeps its row (fail-safe)", () => {
    withTree((dir) => {
      expect(scanSecrets(dir, dir, undefined, { verificationTier: "free" }).find((f) => f.id === "SEC-TH-UNTESTED-source-1")).toMatchObject({ severity: "High" });
    }, (_dir, file) => [shaped(file, "JDBC", ["jdbc:postgresql", "://localhost:5432/app?user=app&password=", "x"].join(""))]);
  });
});

// GitLab#3519 (operator ruling 2026-12-25): a machine whose network signs requests in makes TruffleHog call any string
// live, so a run that tests credentials first tests made-up ones. The fake answers three kinds of TruffleHog run: the
// made-up credentials, the verifying run over the client's tree, and the run that tests nothing.
describe("credential testing is checked with made-up credentials before it is trusted (GitLab#3519)", () => {
  const RAW: Record<string, string> = {
    Gitlab: ["glpat", "Q7r2".repeat(5)].join("-"),
    Github: ["ghp", "a1B2".repeat(9)].join("_"),
    Stripe: ["sk", "live", "a1B2".repeat(6)].join("_"),
  };
  type Answer = "accepted" | "refused" | "errored" | "unreported";
  interface Setup { accepts: string[]; reports?: string[]; errors?: string[]; answer?: (detector: string, n: number) => Answer; canaryStatus?: number; hits: [detector: string, file: string, raw?: string][]; tier?: "none" | "free" | "paid"; git?: boolean; bundle?: boolean }
  interface Ran { findings: Finding[]; argvs: string[][]; canaries: Record<string, string[]>[]; dir: string; canaryDirs: string[] }

  const scan = ({ accepts, reports = ["Github", "Gitlab"], errors = [], answer, canaryStatus = 0, hits, tier = "free", git = false, bundle = false }: Setup): Ran => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-canary-test-"));
    const bundleDir = join(dir, "dist");
    mkdirSync(bundleDir);
    if (git) execFileSync("git", ["init", "-q", dir]);
    const argvs: string[][] = [];
    const canaries: Record<string, string[]>[] = [];
    const canaryDirs: string[] = [];
    const moduleFake = vi.mocked(spawnSync).getMockImplementation()!;
    vi.mocked(spawnSync).mockImplementation(((bin: string, args: string[], opts?: unknown) => {
      if (bin !== "trufflehog") return moduleFake(bin, args, opts as never);
      argvs.push([...args]);
      const reply = (stdout: string, status = 0) => ({ status, signal: null, stdout, stderr: "", pid: 1, output: [] });
      if (isCanaryRun(args)) {
        canaryDirs.push(args.at(-1)!);
        const sent: Record<string, string[]> = { Github: [], Gitlab: [] };
        for (const [name, values] of Object.entries(sent)) {
          for (let n = 1; existsSync(join(args.at(-1)!, `${name}-${n}.txt`)); n++) values.push(readFileSync(join(args.at(-1)!, `${name}-${n}.txt`), "utf8").trim().split(" = ")[1]!);
        }
        canaries.push(sent);
        const usual = (name: string): Answer => !reports.includes(name) ? "unreported" : accepts.includes(name) ? "accepted" : errors.includes(name) ? "errored" : "refused";
        return reply(Object.entries(sent).flatMap(([name, values]) => values.map((_, at) => {
          const said = answer?.(name, at + 1) ?? usual(name);
          return said === "unreported" ? "" : canaryOutput(said === "accepted" ? [name] : [], [name], said === "errored" ? [name] : []);
        })).join(""), canaryStatus);
      }
      if (args.includes("--no-verification")) return reply("");
      const root = args.at(-1)!;
      return reply(hits.map(([DetectorName, file, Raw = RAW[DetectorName]], at) => {
        const place = { file: args.includes("git") ? file : join(root, file), line: at + 1 };
        return `${JSON.stringify({ DetectorName, Verified: true, Redacted: "", Raw, SourceMetadata: { Data: args.includes("git") ? { Git: { ...place, commit: "abc123" } } : { Filesystem: place } } })}\n`;
      }).join(""));
    }) as never);
    try {
      resetEgress();
      const findings = scanSecrets(dir, dir, bundle ? bundleDir : undefined, { verificationTier: tier });
      return { findings, argvs, canaries, canaryDirs, dir };
    } finally {
      vi.mocked(spawnSync).mockImplementation(moduleFake);
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const row = (findings: Finding[]): Finding | undefined => findings.find((f) => f.id === "SEC-TH-CANARY-00");
  const titles = (findings: Finding[]): string[] => findings.filter((f) => /^(Verified secret|Credential found, not tested):/.test(f.title)).map((f) => `${f.location.split("]")[0]!.slice(1)} ${f.title}`).sort();
  const meta: ReportMeta = {
    client: "C", subtitle: "s", date: "2026-12-25", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
    tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
  };

  it.each(["free", "paid"] as const)("%s: a machine that accepts a made-up credential delivers the hit as found, not tested, with the reason in both reports", (tier) => {
    const { findings, canaries } = scan({ accepts: ["Gitlab"], hits: [["Gitlab", "app.js"]], tier });
    expect(titles(findings)).toEqual(["source Credential found, not tested: Gitlab"]);
    const hit = findings.find((f) => f.title.endsWith(": Gitlab"))!;
    expect(hit).toMatchObject({ severity: "High", taxonomy: "Committed credential" });
    expect(hit.evidence).toContain("the scanning machine's Gitlab test did not refuse a made-up credential");
    expect(row(findings)?.evidence).toContain("1 match called working by a test that could not be trusted is reported as found, not tested, instead of verified.");
    expect(row(findings)?.evidence).toContain("For Github, a made-up credential was refused, as expected.");
    expect(egressSentences(egressSnapshot(), true)[0]).toContain("This run confirmed none as working.");

    const report = buildQuickScanReport(findings);
    const scorecard = buildHealthScorecard({ m1: { grade: report.grade, score: report.score, gradedCount: report.total, indicatorCount: 0, findings: selectGradedFindings(findings), coverageRows: findings.filter((f) => f.confidence === "N/A") }, sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0 });
    const free = render(report, scorecard).replace(/\s+/g, " ");
    expect(free).toContain("Credential found, not tested: Gitlab");
    expect(free).toContain("Credential testing could not be trusted on the scanning machine for Gitlab");
    const doc = assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` })), { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(doc.coverage!.find((entry) => entry.module === "M1")).toMatchObject({ status: "partial" });
    const paid = buildHtml(doc);
    expect(paid).toContain("Credential found, not tested: Gitlab");
    expect(paid).toContain("The scanning machine reported a made-up Gitlab credential as working.");
    for (const text of [free, paid, JSON.stringify(findings)]) {
      expect(text).not.toContain("Verified secret: Gitlab");
      for (const value of [...Object.values(canaries[0]!).flat(), RAW.Gitlab!]) expect(text).not.toContain(value);
    }
  });

  it("a machine that refuses every made-up credential reports what it reported before, with no added row", () => {
    const { findings } = scan({ accepts: [], hits: [["Gitlab", "app.js"], ["Github", "b.js"], ["Stripe", "c.js"]] });
    expect(titles(findings)).toEqual(["source Verified secret: Github", "source Verified secret: Gitlab", "source Verified secret: Stripe"]);
    expect(findings.filter((f) => f.title.startsWith("Verified")).every((f) => f.severity === "Critical")).toBe(true);
    expect(row(findings)).toBeUndefined();
    expect(egressSentences(egressSnapshot(), true)[0]).toContain("This run confirmed 3 matches as working.");
  });

  it("with credential testing off, no made-up credential is sent", () => {
    const { argvs, findings } = scan({ accepts: ["Gitlab", "Github"], hits: [], tier: "none" });
    expect(argvs.length).toBeGreaterThan(0);
    expect(argvs.every((args) => args.includes("--no-verification"))).toBe(true);
    expect(row(findings)).toBeUndefined();
    vi.mocked(spawnSync).mockClear();
    const dir = mkdtempSync(join(tmpdir(), "harvey-canary-candidates-"));
    try {
      scanSecrets(dir, dir, undefined, { providerVerification: "deterministic-candidates", candidateIdentity: "id", verificationTier: "paid" });
      expect(vi.mocked(spawnSync).mock.calls.some(([bin]) => bin === "trufflehog")).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Several detectors and all three passes in one run, in both orders: only the affected detector's hits move, and every hit is delivered once.
  it.each([["affected first", ["Gitlab", "Stripe", "Github", "Gitlab"]], ["affected last", ["Github", "Stripe", "Gitlab", "Gitlab"]]])("moves only the affected detector's hits across the source, history and bundle passes (%s)", (_label, order) => {
    const { findings, argvs } = scan({ accepts: ["Gitlab"], hits: order.map((name, at) => [name, `f${at}.js`]), git: true, bundle: true });
    const expected = ["bundle", "git-history", "source"].flatMap((scope) => [
      ...Array<string>(2).fill(`${scope} Credential found, not tested: Gitlab`), `${scope} Verified secret: Github`, `${scope} Verified secret: Stripe`,
    ]);
    expect(titles(findings)).toEqual(expected.sort());
    expect(findings.filter((f) => f.id === "SEC-TH-CANARY-00")).toHaveLength(1);
    expect(row(findings)?.evidence).toContain("6 matches called working by a test that could not be trusted are reported as found, not tested");
    expect(row(findings)?.evidence).toContain("Tests for every other service were not checked this way, including the ones behind the verified Stripe matches in this report.");
    expect(argvs.filter(isCanaryRun)).toHaveLength(1);
    expect(isCanaryRun(argvs[0]!)).toBe(true);
  });

  it("does not grade a keyword-only match whose answer was discarded, and still delivers one in a template file", () => {
    const { findings } = scan({ accepts: ["Gitlab"], hits: [["Gitlab", "yarn.lock", "0123456789abcdef0123"], ["Gitlab", "deploy.template"]] });
    const hits = findings.filter((f) => f.title === "Credential found, not tested: Gitlab");
    expect(hits.map((f) => [f.severity, f.precisionTier]).sort()).toEqual([["Low", "high"], ["Medium", "review"]]);
    expect(findings.some((f) => f.id === "SEC-GL-ALLOW-00")).toBe(false);
  });

  // MEASURED 2026-12-25 in a cloud session: GitLab answered the check with HTTP 429, then the scan's request with 200.
  it.each([
    ["the check run failed", { accepts: ["Gitlab"], canaryStatus: 1 }],
    ["the provider answered the made-up credential with an error", { accepts: [], errors: ["Gitlab"] }],
    ["TruffleHog did not report the made-up credential back", { accepts: [], reports: ["Github"] }],
  ])("does not trust a verified answer when %s, and adds no row when nothing depended on it", (_label, setup) => {
    const { findings } = scan({ ...setup, hits: [["Gitlab", "app.js"], ["Stripe", "b.js"]] });
    expect(titles(findings)).toEqual(["source Credential found, not tested: Gitlab", "source Verified secret: Stripe"]);
    expect(row(findings)?.title).toBe("Credential testing could not be trusted on the scanning machine for Gitlab");
    expect(row(findings)?.evidence).toMatch(/The check did not finish for (Github and )?Gitlab/);
    expect(row(findings)?.evidence).not.toContain("reported a made-up");
    const clean = scan({ ...setup, hits: [["Stripe", "app.js"]] }).findings;
    expect(titles(clean)).toEqual(["source Verified secret: Stripe"]);
    expect(row(clean)).toBeUndefined();
  });

  const oneValue = (which: number, said: Answer, otherwise: Answer) => (_detector: string, n: number): Answer => n === which ? said : otherwise;
  it.each([
    ["TruffleHog leaves the first value of each service out", oneValue(1, "unreported", "refused")],
    ["only one value of each service is answered and the rest are rate limited", oneValue(3, "refused", "errored")],
  ])("trusts a test that refused a made-up credential when %s", (_label, answer) => {
    const { findings } = scan({ accepts: [], answer, hits: [["Gitlab", "app.js"], ["Github", "b.js"]] });
    expect(titles(findings)).toEqual(["source Verified secret: Github", "source Verified secret: Gitlab"]);
    expect(row(findings)).toBeUndefined();
  });

  it("does not trust a test that accepted any one of the made-up credentials", () => {
    const { findings } = scan({ accepts: [], answer: (name, n) => name === "Gitlab" && n === 3 ? "accepted" : "refused", hits: [["Gitlab", "app.js"]] });
    expect(titles(findings)).toEqual(["source Credential found, not tested: Gitlab"]);
    expect(row(findings)?.evidence).toContain("reported a made-up Gitlab credential as working");
  });

  it("makes new values each run, keeps them out of the argv, and removes them", () => {
    const [a, b] = [scan({ accepts: [], hits: [] }), scan({ accepts: [], hits: [] })];
    expect(a.canaries[0]!.Gitlab).toHaveLength(3);
    expect(a.canaries[0]!.Github).toHaveLength(3);
    for (const value of a.canaries[0]!.Gitlab!) expect(value).toMatch(/^glpat-[A-Za-z0-9]{20}$/);
    for (const value of a.canaries[0]!.Github!) expect(value).toMatch(/^ghp_[A-Za-z0-9]{36}$/);
    const values = [a, b].flatMap((ran) => Object.values(ran.canaries[0]!).flat());
    expect(new Set(values).size).toBe(12);
    for (const value of values) expect(JSON.stringify([a.argvs, a.findings])).not.toContain(value);
    expect([...a.canaryDirs, ...b.canaryDirs].filter((dir) => isDirectorySafe(dir))).toEqual([]);
  });
});

describe("found-not-tested rows and gitleaks connection-URI rows report one string once (GitLab #2909)", () => {
  const hit = (file: string, line: number, detector = "Postgres"): TruffleHogResult => ({ DetectorName: detector, Redacted: "", SourceMetadata: { Data: { Filesystem: { file, line } } } });
  const uriRow = (file: string, line: number, rule = "harvey-db-uri-credentials"): GitleaksResult => ({ RuleID: rule, Description: "Database URI with credentials", File: file, StartLine: line, Match: "postgres://app:[secret]@db.example.test/app", Secret: "[secret]" });

  it("drops the TruffleHog row on a line a gitleaks URI row reports, and that row carries the note", () => {
    const untested = [hit("/t/a.js", 4), hit("/t/a.js", 9, "URI")];
    const gitleaks = [uriRow("/t/a.js", 4)];
    const glRows = parseGitleaksFindings(gitleaks, "source", "/t", undefined, untestedHitLines(untested));
    const thRows = parseUntestedTruffleHogFindings(untested, "source", reportedUriCredentialLines(gitleaks));
    expect(glRows[0]?.evidence).toContain("Found, not tested: a TruffleHog connection-credential detector also matched this line");
    expect(thRows.map((r) => r.location)).toEqual(["[source] /t/a.js:9"]);
  });

  it("keeps both on different lines, and a non-URI gitleaks rule on the same line merges nothing", () => {
    const untested = [hit("/t/a.js", 4)];
    const gitleaks = [{ ...uriRow("/t/a.js", 4), RuleID: "generic-api-key" }];
    expect(parseUntestedTruffleHogFindings(untested, "source", reportedUriCredentialLines(gitleaks))).toHaveLength(1);
    expect(parseGitleaksFindings(gitleaks, "source", "/t", undefined, untestedHitLines(untested))[0]?.evidence).not.toContain("Found, not tested");
  });

  it("numbers rows in location order whatever order TruffleHog streamed them in", () => {
    const rows = parseUntestedTruffleHogFindings([hit("/t/b.js", 2), hit("/t/a.js", 10), hit("/t/a.js", 9)], "source", undefined);
    expect(rows.map((r) => `${r.id} ${r.location}`)).toEqual(["SEC-TH-UNTESTED-source-1 [source] /t/a.js:9", "SEC-TH-UNTESTED-source-2 [source] /t/a.js:10", "SEC-TH-UNTESTED-source-3 [source] /t/b.js:2"]);
  });

  it("with no gitleaks result to merge into (gitleaks did not run), every hit is its own row", () => {
    expect(parseUntestedTruffleHogFindings([hit("/t/a.js", 4), hit("/t/b.js", 4)], "source", undefined)).toHaveLength(2);
  });

  it("lowers a hit in test code to Low, as a gitleaks match there is", () => {
    const [row] = parseUntestedTruffleHogFindings([hit("test/fixtures/db.js", 2)], "source", undefined);
    expect(row?.severity).toBe("Low");
    expect(row?.taxonomy).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
  });

  it("names only a detector on the reviewed list, and quotes neither the value nor TruffleHog's redacted form", () => {
    const [row] = parseUntestedTruffleHogFindings([{ ...hit("app/db.js", 2, "SomethingNew"), Redacted: "SENTINEL-REDACTED-FORM", Raw: "SENTINEL-RAW" }], "source", undefined);
    expect(row?.title).toBe("Credential found, not tested: connection-credential");
    expect(JSON.stringify(row)).not.toMatch(/SENTINEL|SomethingNew/);
  });
});

describe("corpus-only deterministic secret candidates (#1876)", () => {
  it("does not contact TruffleHog providers and names the exact candidate identity", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secret-candidates-"));
    try {
      vi.mocked(spawnSync).mockClear();
      const findings = scanSecrets(dir, dir, undefined, { providerVerification: "deterministic-candidates", candidateIdentity: "candidate-sha256" });
      expect(vi.mocked(spawnSync).mock.calls.some(([binary]) => binary === "trufflehog")).toBe(false);
      expect(findings.find((finding) => finding.id === "SEC-CI-CANDIDATE-00")?.evidence).toContain("candidate-sha256");
      expect(findings.some((finding) => finding.id === "SEC-TH-00")).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps TruffleHog running on the client/default path, which names no candidate identity", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secret-live-default-"));
    try {
      vi.mocked(spawnSync).mockClear();
      const findings = scanSecrets(dir, dir);
      expect(vi.mocked(spawnSync).mock.calls.some(([binary]) => binary === "trufflehog")).toBe(true);
      expect(vi.mocked(spawnSync).mock.calls.filter(([binary]) => binary === "trufflehog").every(([, args]) => args?.[0] === "--no-update")).toBe(true);
      expect(findings.some((finding) => finding.id === "SEC-CI-CANDIDATE-00")).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses candidate mode without reproducible identity", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secret-no-identity-"));
    try {
      expect(() => scanSecrets(dir, dir, undefined, { providerVerification: "deterministic-candidates" })).toThrow("requires an exact candidate identity");
      expect(deterministicSecretCandidateScopeFinding("digest").impact).toContain("not a client audit limitation");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #1078/#1146: TruffleHog ships the provider's own rotation procedure and the commit provenance
// with every result, and Harvey discarded both on a Critical finding whose entire remediation IS
// rotation. The record is loaded from a COMMITTED CAPTURE — real `trufflehog git --no-verification
// --results=unverified --json` output on trufflehog 3.96.0 (see
// __fixtures__/trufflehog/PROVENANCE.md for version, command, and the dropped fields), not a
// hand-built literal (conservation invariant 3, #1130). Every field the parser reads —
// ExtraData.rotation_guide, SourceMetadata.Data.Git.email/timestamp/commit/line, DecoderName —
// comes from the tool.
const capturedTruffleHog = JSON.parse(
  readFileSync(new URL("./__fixtures__/trufflehog/trufflehog-3.97.0-git-unverified.json", import.meta.url), "utf8"),
) as TruffleHogResult[];

describe("TruffleHog rotation guidance and commit provenance reach the finding (#1078)", () => {
  // The ONE field not from the tool: `Verified` is flipped true so the record reaches the grading
  // path (parseTruffleHogFindings drops unverified hits). An offline capture cannot produce
  // Verified:true — verification is a live provider call against a real, revocable secret — so the
  // override is disclosed here rather than baked into the committed artifact (which stays honestly
  // Verified:false). The impossibility is recorded as a falsifiable REASON block in
  // __fixtures__/trufflehog/PROVENANCE.md, whose falsifier fires once a live-verified capture is
  // committed and this override can be dropped.
  const captured: TruffleHogResult = { ...capturedTruffleHog[0]!, Verified: true };

  it("appends the provider rotation guide to the fix and the author/date to the evidence", () => {
    const f = parseTruffleHogFindings([captured], "git-history")[0];
    expect(f?.fix).toContain("https://howtorotate.com/docs/tutorials/github/");
    expect(f?.evidence).toContain("Harvey Calibration <calibration@harvey.test>");
    expect(f?.evidence).toContain("2026-08-20 04:55:59 +0000");
  });

  it("reports a non-PLAIN decoder — a base64-buried secret is a different finding and a different search", () => {
    const f = parseTruffleHogFindings([{ ...captured, DecoderName: "BASE64" }], "source")[0];
    expect(f?.evidence).toContain("BASE64 decoder");
    const plain = parseTruffleHogFindings([captured], "source")[0];
    expect(plain?.evidence).not.toContain("decoder");
  });
});

// #934: the carbon shape — placeholder/default credentials in documentation and example-deployment
// paths reclassified to Low + the doc-context taxonomy (routed non-grading by quick-scan), never
// dropped and never a graded Critical. The four paths below are carbon's own four hit surfaces.
describe("doc/example-context credential reclassification (#934)", () => {
  const carbonStylePaths = [
    "packages/dev/docker/docker-compose.dev.yml", // *.dev.yml compose
    "contrib/deploying/simple-docker-caddy/docker-compose.prod.yml", // contrib/** (even a .prod.yml)
    "docs/content/docs/platform/self-hosting/docker-caddy.mdx", // docs/** + .mdx
    ".claude/skills/agent-browser/references/proxy-support.md", // vendored reference doc (.md)
  ];

  it("reclassifies a high-precision rule hit in every carbon-style doc/example path: Low, doc-context taxonomy, stated reason", () => {
    for (const file of carbonStylePaths) {
      const results: GitleaksResult[] = [
        { RuleID: "supabase-default-jwt-secret", File: file, StartLine: 5, Match: "your-super-secret-jwt-token-with-at-least-32-characters-long" },
      ];
      const f = parseGitleaksFindings(results, "source")[0];
      expect(f?.severity, file).toBe("Low");
      expect(f?.taxonomy, file).toBe(DOC_CONTEXT_CREDENTIAL_TAXONOMY);
      expect(f?.evidence, file).toContain("Reclassified from Critical");
      // Still a fact-precise match — it stays visible in the free report, not review-buried.
      expect(f?.precisionTier, file).toBe("high");
    }
  });

  it("leaves the same rule at Critical in application source — the rule keys on path context, not the rule id", () => {
    const results: GitleaksResult[] = [
      { RuleID: "supabase-default-jwt-secret", File: "supabase/docker-compose.yml", StartLine: 5, Match: "your-super-secret-jwt-token-with-at-least-32-characters-long" },
      { RuleID: "harvey-db-uri-credentials", File: "apps/erp/app/lib/db.server.ts", StartLine: 3, Match: "postgres://app:realpassword@db.internal" },
    ];
    const findings = parseGitleaksFindings(results, "source");
    for (const f of findings) {
      expect(f.severity).toBe("Critical");
      expect(f.taxonomy).toBe("Committed credential");
    }
  });

  it("does not touch review-tier rules — they are already outside the free grade", () => {
    const results: GitleaksResult[] = [
      { RuleID: "generic-api-key", File: "docs/setup.md", StartLine: 2, Match: "apikey=abc123" },
    ];
    const f = parseGitleaksFindings(results, "source")[0];
    expect(f?.precisionTier).toBe("review");
    expect(f?.taxonomy).toBe("Possible committed credential");
  });

  it("a TruffleHog live-VERIFIED secret in docs still grades Critical — verification outranks the path prior", () => {
    const results: TruffleHogResult[] = [
      { DetectorName: "Stripe", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "docs/setup.md", line: 12 } } } },
    ];
    const f = parseTruffleHogFindings(results, "source")[0];
    expect(f?.severity).toBe("Critical");
    expect(f?.taxonomy).toBe("Committed credential");
  });
});

// GitLab #1715: Langfuse @ 0ca8994 had 18 Critical secret rows, every one in a test file, a patch, or
// a compose default marked `# CHANGEME`. Each twin below differs by the one fact the rule keys on.
describe("test, dev-tooling and marked-placeholder credential reclassification (#1715)", () => {
  const db = "postgresql://postgres:postgres@localhost:5432/postgres";

  it("reports a high-precision hit in non-shipping code at Low, with the new taxonomy and the reason", () => {
    for (const [rule, file] of [
      ["harvey-db-uri-credentials", "packages/shared/src/server/postgresApplicationName.test.ts"],
      ["harvey-http-authorization-bearer", "web/src/__tests__/server/scores-api-v1.servertest.ts"],
      ["harvey-uri-credentials", "ai-gateway/src/resolution/tests.rs"],
    ] as const) {
      const f = parseGitleaksFindings([{ RuleID: rule, File: file, StartLine: 3, Match: db }], "source")[0];
      expect(f?.severity, file).toBe("Low");
      expect(f?.taxonomy, file).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
      expect(f?.evidence, file).toContain(`Reclassified from Critical (GitLab #1715): ${file} is test, fixture, seed or dev-tooling code`);
      expect(f?.precisionTier, file).toBe("high");
    }
  });

  it("lowers a committed private key there to Low like every other class, reported in full (ruling 2026-11-10; Langfuse rows)", () => {
    for (const [file, line] of [
      ["web/src/features/ai-gateway/server/auth/ingestionTokenVerifier.servertest.ts", 13],
      ["scripts/docker/nodejs-rpm/0004-tls-CVE-2026-106069-reject-non-canonical-ip.patch", 162],
    ] as const) {
      const f = parseGitleaksFindings([{ RuleID: "private-key", File: file, StartLine: line, Match: "-----BEGIN EC PRIVATE KEY-----" }], "source")[0];
      expect(f?.severity, file).toBe("Low");
      expect(f?.taxonomy, file).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
      expect(f?.location, file).toContain(`${file}:${line}`);
      expect(f?.evidence, file).toContain(`Reclassified from Critical (GitLab #1715): ${file} is test, fixture, seed or dev-tooling code`);
      expect(f?.evidence, file).toContain("rotate it if it was ever used");
    }
  });

  it("keeps a committed private key in shipping source Critical (twin of the test-path row above)", () => {
    const f = parseGitleaksFindings([{ RuleID: "private-key", File: "web/src/server/auth/signing-key.ts", StartLine: 4, Match: "-----BEGIN EC PRIVATE KEY-----" }], "source")[0];
    expect(f?.severity).toBe("Critical");
    expect(f?.taxonomy).toBe("Committed credential");
    expect(f?.evidence).not.toContain("GitLab #1715");
    const bundle = parseGitleaksFindings([{ RuleID: "private-key", File: "tests/chunk.js", StartLine: 4, Match: "-----BEGIN EC PRIVATE KEY-----" }], "bundle")[0];
    expect(bundle?.severity).toBe("Critical");
  });

  it("downgrades a review-tier hit there too, saying it was High", () => {
    const f = parseGitleaksFindings([{ RuleID: "generic-api-key", File: "web/src/__tests__/server/llm-api-key.servertest.ts", StartLine: 9, Match: "apiKey=abc" }], "source")[0];
    expect(f?.severity).toBe("Low");
    expect(f?.precisionTier).toBe("review");
    expect(f?.evidence).toContain("Reclassified from High (GitLab #1715)");
  });

  it("keeps the same hit Critical in shipping source, in a built bundle, and when only a parent of the scan root looks non-shipping", () => {
    expect(parseGitleaksFindings([{ RuleID: "harvey-db-uri-credentials", File: "packages/shared/src/server/db.ts", StartLine: 3, Match: db }], "source")[0]?.severity).toBe("Critical");
    expect(parseGitleaksFindings([{ RuleID: "harvey-db-uri-credentials", File: "tests/chunk.js", StartLine: 3, Match: db }], "bundle")[0]?.severity).toBe("Critical");
    const root = "/work/tests/app";
    expect(parseGitleaksFindings([{ RuleID: "harvey-db-uri-credentials", File: `${root}/src/db.ts`, StartLine: 3, Match: db }], "source", root)[0]?.severity).toBe("Critical");
    expect(parseGitleaksFindings([{ RuleID: "harvey-db-uri-credentials", File: `${root}/tests/db.ts`, StartLine: 3, Match: db }], "source", root)[0]?.severity).toBe("Low");
  });

  it("reads the matched line and reclassifies a value its own line marks CHANGEME; the unmarked twin stays Critical", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-placeholder-"));
    try {
      const compose = join(dir, "docker-compose.yml");
      writeFileSync(compose, [
        "services:",
        `  DATABASE_URL: \${DATABASE_URL:-${db}} # CHANGEME`,
        `  REPLICA_URL: \${REPLICA_URL:-${db}}`,
        `  OTHER_URL: ${db.replace("localhost", "db.example.com")}`,
      ].join("\n"));
      const results: GitleaksResult[] = [2, 3, 4].map((line) => ({ RuleID: "harvey-db-uri-credentials", File: compose, StartLine: line, Match: db }));
      const [marked, unmarked, exampleHost] = parseGitleaksFindings(results, "source", dir);
      expect(marked?.severity).toBe("Low");
      expect(marked?.taxonomy).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
      expect(marked?.evidence).toContain('marks the value as a placeholder to replace ("CHANGEME")');
      expect(unmarked?.severity).toBe("Critical");
      expect(exampleHost?.severity).toBe("Critical");
      // A history finding's line belongs to another revision and is never read from the working tree.
      expect(parseGitleaksFindings([{ ...results[0]!, Commit: "abc123def4567890" }], "source", dir)[0]?.severity).toBe("Critical");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("recognises a marker only as the comment's first word or as the value itself", () => {
    expect(placeholderMarker("PASSWORD=hunter2 # changeme")).toBe("changeme");
    expect(placeholderMarker("  SALT: ${SALT:-mysalt} # CHANGEME: generate via openssl")).toBe("CHANGEME");
    expect(placeholderMarker("KEY: replace-me", "replace-me")).toBe("replace-me");
    expect(placeholderMarker("TOKEN=abc // example value")).toBe("example");
    expect(placeholderMarker("SECRET=abc # placeholder")).toBe("placeholder");
    expect(placeholderMarker("URL=postgres://u:p@db.example.com/x", "postgres://u:p@db.example.com")).toBeUndefined();
    expect(placeholderMarker("PASSWORD=changemenow", "changemenow")).toBeUndefined();
    // Fix round of GitLab #1715: the verifier's two probe shapes, both real credentials.
    expect(placeholderMarker('const db = "postgres://app:Pr0dPw@prod-db.internal/app"; // see example in README')).toBeUndefined();
    expect(placeholderMarker("DATABASE_URL=postgres://app:Pr0dPw@db.example.com/app # example.com mirror")).toBeUndefined();
  });

  it("keeps a prod URI Critical when its comment merely mentions an example", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-placeholder-probe-"));
    try {
      const file = join(dir, "db.ts");
      writeFileSync(file, 'export const db = "postgres://app:Pr0dPw@prod-db.internal/app"; // see example in README\n');
      const f = parseGitleaksFindings([{ RuleID: "harvey-db-uri-credentials", File: file, StartLine: 1, Match: "postgres://app:Pr0dPw@prod-db.internal" }], "source", dir)[0];
      expect(f?.severity).toBe("Critical");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps a TruffleHog live-verified secret in a test file Critical, and says why", () => {
    const f = parseTruffleHogFindings([{ DetectorName: "Postgres", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "web/src/__tests__/db.servertest.ts", line: 4 } } } }], "source")[0];
    expect(f?.severity).toBe("Critical");
    expect(f?.evidence).toContain("stays Critical because the credential was verified live");
    const shipping = parseTruffleHogFindings([{ DetectorName: "Postgres", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "web/src/db.ts", line: 4 } } } }], "source")[0];
    expect(shipping?.evidence).not.toContain("verified live.");
  });
});

// GitLab #1871: a folder name that reads as test or tooling is not proof the code does not ship. A
// framework route tree serves the file by its path, CI and deployment configuration runs with real
// credentials, and a patch a manifest declares is applied into the installed dependency on every
// install. Each keeps the producer's own severity; each twin still reads Low.
describe("non-shipping downgrade refusals in the secrets producer (GitLab #1871)", () => {
  const db = "postgresql://app:Pr0dPw0rd@db.internal:5432/app";
  const hit = (File: string, rule = "harvey-db-uri-credentials"): GitleaksResult => ({ RuleID: rule, File, StartLine: 2, Match: db });
  const withTree = (files: Record<string, string>, run: (root: string) => void): void => {
    const root = mkdtempSync(join(tmpdir(), "harvey-1871-"));
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(root, rel, ".."), { recursive: true });
        writeFileSync(join(root, rel), text);
      }
      run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const severityAt = (root: string, rel: string, rule?: string): string | undefined => parseGitleaksFindings([hit(join(root, rel), rule)], "source", root)[0]?.severity;

  it("reads a credential in a framework convention file at full severity, with the reason and never the credential", () => {
    for (const file of ["app/scripts/route.ts", "src/app/fixtures/[id]/route.ts", "apps/api/app/scripts/route.ts", "pages/api/scripts/sign.ts", "src/routes/seed/+server.ts", "supabase/functions/seed/index.ts"]) {
      const [f] = parseGitleaksFindings([hit(file)], "source");
      expect(f?.severity, file).toBe("Critical");
      expect(f?.taxonomy, file).toBe("Committed credential");
      expect(f?.evidence, file).toContain(`Kept at full severity (GitLab #1871): although a folder or file name reads as test or tooling code, ${file} is a framework convention file that its route tree serves by its path`);
      expect(f?.evidence, file).not.toContain("Pr0dPw0rd");
    }
    // Review-tier rules keep High the same way.
    expect(parseGitleaksFindings([hit("app/scripts/route.ts", "generic-api-key")], "source")[0]?.severity).toBe("High");
  });

  // MR !260 round 2 (260-R2-4): a test- or fixture-named file under a routes/ or server/ tree whose
  // framework the path does not show keeps main's Low; the path is no evidence the file is served.
  it("keeps main's Low for test files and folders under routes/ and server/ trees", () => {
    for (const file of ["app/routes/admin.test.tsx", "server/routes/users.test.js", "server/routes/__tests__/auth.test.js", "server/api/test/helpers.ts", "src/routes/api/users/server.test.ts", "server/api/fixtures/key.ts"]) {
      const [f] = parseGitleaksFindings([hit(file)], "source");
      expect(f?.severity, file).toBe("Low");
      expect(f?.evidence, file).not.toContain("GitLab #1871");
    }
  });

  it("still lowers a test file colocated in an App Router tree (rallly's route.test.ts) and a test script outside any route tree", () => {
    for (const file of ["apps/web/src/app/api/private/[...route]/route.test.ts", "src/scripts/sign-token.test.ts", "web/src/__tests__/server/llm-api-key.servertest.ts"]) {
      const [f] = parseGitleaksFindings([hit(file)], "source");
      expect(f?.severity, file).toBe("Low");
      expect(f?.taxonomy, file).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
      expect(f?.evidence, file).not.toContain("GitLab #1871");
    }
  });

  // GitLab #1993: the scan context's framework evidence decides the route trees the path alone does not.
  it("reads a route-tree credential at full severity on the scan's framework evidence, and its twin at Low saying why", () => {
    const files = {
      "api/scripts/cron.ts": "x",
      "functions/test/x.ts": "export async function onRequest() { return new Response('ok'); }\n",
      "app/scripts/helper.ts": "export const url = '';\n",
      "app/scripts/route.ts": "import { url } from './helper';\nexport async function GET() { return new Response(url); }\n",
      "twin/app/scripts/helper.ts": "export const url = '';\n",
      "twin/app/scripts/route.ts": "import { url } from './helper';\nexport async function GET() { return new Response(url); }\n",
    };
    withTree({ ...files, "vercel.json": "{}", "package.json": JSON.stringify({ dependencies: { next: "14.2.35" } }) }, (root) => {
      const context = new MechanicalScanContext(root);
      try {
        const routeTrees = routeTreeFramework(context);
        const row = (rel: string): Finding | undefined => parseGitleaksFindings([hit(join(root, rel))], "source", root, routeTrees)[0];
        // api/ beside vercel.json, in a project whose package.json declares next: a Next.js project's root api/ is not read as functions.
        expect(row("api/scripts/cron.ts")?.severity).toBe("Low");
        expect(row("api/scripts/cron.ts")?.evidence).toContain("could not be established: package.json (dependency next) makes the scan root a Next.js project");
        const helper = row("app/scripts/helper.ts");
        expect(helper?.severity).toBe("Critical");
        expect(helper?.taxonomy).toBe("Committed credential");
        expect(helper?.evidence).toContain("Kept at full severity (GitLab #1993): although a folder name reads as test or tooling code, app/scripts/helper.ts ships with the deployed application: the served file app/scripts/route.ts imports it");
        expect(helper?.evidence).not.toContain("Pr0dPw0rd");
        expect(helper?.evidence).not.toContain(root);
        const twin = row("twin/app/scripts/helper.ts");
        expect(twin?.severity).toBe("Low");
        expect(twin?.taxonomy).toBe(NON_SHIPPING_CREDENTIAL_TAXONOMY);
        expect(twin?.evidence).toContain("The file sits in a folder named like a Next.js App Router app/ tree (twin/app/), but whether a framework serves it could not be established: no next.config file and no next runtime dependency (dependencies or optionalDependencies) in twin (GitLab #1993).");
        expect(twin?.evidence).not.toContain(root);
        // Without the evidence (a parse with no scan context), main's Low and no #1993 sentence.
        const bare = parseGitleaksFindings([hit(join(root, "app/scripts/helper.ts"))], "source", root)[0];
        expect(bare?.severity).toBe("Low");
        expect(bare?.evidence).not.toContain("GitLab #1993");
        // A verified TruffleHog hit is Critical either way; the evidence drops the test-code sentence once the file is served.
        const th = parseTruffleHogFindings([{ DetectorName: "Postgres", Verified: true, SourceMetadata: { Data: { Filesystem: { file: "app/scripts/helper.ts", line: 1 } } } }], "source", routeTrees)[0];
        expect(th?.evidence).not.toContain("normally reported at Low");
      } finally {
        context.dispose();
      }
    });
    withTree({ ...files, "wrangler.toml": "pages_build_output_dir = \"dist\"\n" }, (root) => {
      const context = new MechanicalScanContext(root);
      try {
        const [f] = parseGitleaksFindings([hit(join(root, "functions/test/x.ts"))], "source", root, routeTreeFramework(context));
        expect(f?.severity).toBe("Critical");
        expect(f?.evidence).toContain("is a Cloudflare Pages Function: Pages routes every file under functions/ that exports an onRequest handler, as this one does, and wrangler.toml configures the scan root as a Pages project");
        expect(parseGitleaksFindings([hit(join(root, "api/scripts/cron.ts"))], "source", root, routeTreeFramework(context))[0]?.evidence).toContain("no vercel.json or .vercel/project.json in the scan root");
      } finally {
        context.dispose();
      }
    });
  });

  it("reads .circleci/, .github/, .gitlab-ci.yml and deploy*/ in one class: full severity", () => {
    const rows = [".circleci/config.yml", ".github/workflows/deploy.yml", ".github/scripts/release.sh", ".gitlab-ci.yml", ".gitlab/ci/deploy.yml", "deploy/k8s/migrate.yaml", "infra/deployment/values.yaml"].map((file) => parseGitleaksFindings([hit(file)], "source")[0]);
    expect(new Set(rows.map((f) => f?.severity))).toEqual(new Set(["Critical"]));
    expect(rows[0]?.evidence).toContain("is CI or deployment configuration");
    // Tooling or test folders ABOVE a deploy directory still read as tooling.
    expect(parseGitleaksFindings([hit("scripts/deploy/push.sh")], "source")[0]?.severity).toBe("Low");
    expect(parseGitleaksFindings([hit("test/fixtures/deploy/values.yaml")], "source")[0]?.severity).toBe("Low");
    // ... and so do test, fixture or tooling folders BELOW one (MR !260 260-R1-4).
    expect(parseGitleaksFindings([hit("deploy/test/fixtures/fake.pem")], "source")[0]?.severity).toBe("Low");
    expect(parseGitleaksFindings([hit("app/api/__tests__/fixtures.ts")], "source")[0]?.severity).toBe("Low");
  });

  it("reads a patch-package patch at full severity, and a .patch under test/fixtures/ in the same project at Low", () => {
    withTree({
      "package.json": JSON.stringify({ scripts: { postinstall: "patch-package" } }),
      "patches/left-pad+1.3.0.patch": "x",
      "patches/@scope/nested+1.0.0.patch": "x",
      "test/fixtures/upstream.patch": "x",
      "vendor/other.patch": "x",
    }, (root) => {
      expect(severityAt(root, "patches/left-pad+1.3.0.patch")).toBe("Critical");
      expect(severityAt(root, "patches/@scope/nested+1.0.0.patch")).toBe("Critical");
      const [f] = parseGitleaksFindings([hit(join(root, "patches/left-pad+1.3.0.patch"))], "source", root);
      expect(f?.evidence).toContain("is a patch a manifest applies to an installed dependency on every install");
      expect(f?.evidence).not.toContain("Pr0dPw0rd");
      expect(severityAt(root, "test/fixtures/upstream.patch")).toBe("Low");
      expect(severityAt(root, "vendor/other.patch")).toBe("Low");
      // documenso's shape: a private-key match with template interpolation in an applied patch keeps
      // its review-tier High, and says both why it is unproven and why it is not Low.
      const [template] = parseGitleaksFindings([{ RuleID: "private-key", File: join(root, "patches/left-pad+1.3.0.patch"), StartLine: 9, Match: "-----BEGIN PRIVATE KEY-----${body}-----END PRIVATE KEY-----" }], "source", root);
      expect(template?.severity).toBe("High");
      expect(template?.evidence).toContain("template interpolation");
      expect(template?.evidence).toContain("Kept at full severity (GitLab #1871)");
    });
  });

  it("recognises patch-package as a dependency and its --patch-dir, in a workspace package", () => {
    withTree({
      "apps/web/package.json": JSON.stringify({ devDependencies: { "patch-package": "8.0.0" } }),
      "apps/web/patches/react+18.3.1.patch": "x",
      "apps/api/package.json": JSON.stringify({ scripts: { prepare: "patch-package --patch-dir ./upstream-fixes" } }),
      "apps/api/upstream-fixes/pg+8.12.0.patch": "x",
      "apps/api/patches/pg+8.12.0.patch": "x",
    }, (root) => {
      expect(severityAt(root, "apps/web/patches/react+18.3.1.patch")).toBe("Critical");
      expect(severityAt(root, "apps/api/upstream-fixes/pg+8.12.0.patch")).toBe("Critical");
      expect(severityAt(root, "apps/api/patches/pg+8.12.0.patch")).toBe("Low");
    });
  });

  it("reads the paths pnpm, bun and Yarn declare, and nothing else", () => {
    withTree({
      "package.json": JSON.stringify({
        pnpm: { patchedDependencies: { "left-pad@1.3.0": "patches/left-pad@1.3.0.patch" } },
        patchedDependencies: { "lodash@4.17.11": "bun-patches/lodash.patch" },
        resolutions: { zod: "patch:zod@npm%3A3.23.8#./.yarn/patches/zod-npm-3.23.8.patch" },
      }),
      "pnpm-workspace.yaml": "packages:\n  - apps/*\npatchedDependencies:\n  '@radix-ui/react-roving-focus@1.1.11': patches/@radix-ui__react-roving-focus@1.1.11.patch\n",
      "patches/left-pad@1.3.0.patch": "x",
      "patches/@radix-ui__react-roving-focus@1.1.11.patch": "x",
      "patches/undeclared.patch": "x",
      "bun-patches/lodash.patch": "x",
      ".yarn/patches/zod-npm-3.23.8.patch": "x",
    }, (root) => {
      for (const rel of ["patches/left-pad@1.3.0.patch", "patches/@radix-ui__react-roving-focus@1.1.11.patch", "bun-patches/lodash.patch", ".yarn/patches/zod-npm-3.23.8.patch"]) {
        expect(severityAt(root, rel), rel).toBe("Critical");
      }
      expect(severityAt(root, "patches/undeclared.patch")).toBe("Low");
    });
  });

  it("keeps a fixture project's own patches Low, and ignores a manifest that does not parse", () => {
    withTree({
      "fixtures/app/package.json": JSON.stringify({ scripts: { postinstall: "patch-package" } }),
      "fixtures/app/patches/x+1.0.0.patch": "x",
      "broken/package.json": "{ not json",
      "broken/patches/y+1.0.0.patch": "x",
    }, (root) => {
      expect(severityAt(root, "fixtures/app/patches/x+1.0.0.patch")).toBe("Low");
      expect(severityAt(root, "broken/patches/y+1.0.0.patch")).toBe("Low");
    });
  });

  it("reads Langfuse's docker build patch, which no manifest declares, at Low as before", () => {
    withTree({
      "package.json": JSON.stringify({ name: "langfuse" }),
      "pnpm-workspace.yaml": "patchedDependencies:\n  'a@1.0.0': patches/a@1.0.0.patch\n",
      "scripts/docker/nodejs-rpm/0004-tls.patch": "x",
    }, (root) => {
      expect(severityAt(root, "scripts/docker/nodejs-rpm/0004-tls.patch", "private-key")).toBe("Low");
    });
  });
});

describe("isDocExamplePath (#934)", () => {
  it.each([
    ["docs/self-hosting/setup.md", true],
    ["README.mdx", true],
    ["contrib/deploying/bin/secrets-entrypoint.sh", true],
    ["examples/full-stack/compose.yml", true],
    ["packages/dev/docker/docker-compose.dev.yml", true],
    ["config/docker-compose.example.yml", true],
    ["apps/erp/app/lib/db.server.ts", false],
    ["docker-compose.yml", false], // a repo-root compose is the deployed shape, not an example
    ["supabase/config.toml", false],
    ["src/documents/render.ts", false], // "documents" is not the docs/ segment
  ])("%s -> %s", (path, expected) => {
    expect(isDocExamplePath(path)).toBe(expected);
  });
});

// #528: previously the isGitRepoRoot guard just made the git-history pass return [] with no
// disclosure — a cold engagement delivered as an archive/subdirectory had that tier silently
// unassessed. isGitRepoRoot is what scanSecrets branches on to decide whether to emit
// gitHistorySecretsUnavailableFinding, so exercising it directly proves the fail-loud contract
// without depending on the trufflehog binary itself.
describe("isGitRepoRoot (#528)", () => {
  const scratchDirs: string[] = [];
  afterEach(() => {
    for (const dir of scratchDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("is false for a non-git directory — the disclosure tier fires", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secrets-nongit-"));
    scratchDirs.push(dir);
    expect(isGitRepoRoot(dir)).toBe(false);
  });

  it("is true for a real git repo root — no disclosure, behaves as today", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secrets-gitroot-"));
    scratchDirs.push(dir);
    execFileSync("git", ["init", "-q"], { cwd: dir });
    expect(isGitRepoRoot(dir)).toBe(true);
  });

  it("is false for a SUBDIRECTORY of a git repo — the disclosure tier fires, matching #55's original guard", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-secrets-gitsub-"));
    scratchDirs.push(dir);
    execFileSync("git", ["init", "-q"], { cwd: dir });
    const sub = join(dir, "target");
    mkdirSync(sub);
    expect(isGitRepoRoot(sub)).toBe(false);
  });

  // #619: on a case-insensitive filesystem (macOS default) git reports the toplevel in the case
  // it recorded for the work tree, which can differ from the case the caller passes. The old
  // realpath-string-equality check false-negated a valid repo root and silently skipped the
  // git-history secret scan. Filesystem (dev+ino) identity is case-insensitive, so it stays true.
  it("is true when the passed dir differs only in CASE from git's recorded toplevel (#619)", () => {
    const parent = mkdtempSync(join(tmpdir(), "harvey-secrets-case-"));
    scratchDirs.push(parent);
    const real = join(parent, "RepoDir");
    mkdirSync(real);
    execFileSync("git", ["init", "-q"], { cwd: real });
    const variant = join(parent, "repodir");
    // Only manifests on a case-insensitive FS — on a case-sensitive FS `variant` doesn't exist
    // and the bug cannot occur, so there is nothing to assert.
    const caseInsensitive = isDirectorySafe(variant);
    if (!caseInsensitive) return;
    expect(isGitRepoRoot(variant)).toBe(true);
  });
});

describe("gitHistorySecretsUnavailableFinding (#528)", () => {
  it("discloses the coverage gap without claiming zero secrets, and never quotes a secret value (#308)", () => {
    const finding = gitHistorySecretsUnavailableFinding("/some/path is not a git repository root");
    expect(finding.id).toBe("SEC-TH-GH-00");
    expect(finding.severity).toBe("Info");
    expect(finding.evidence).not.toMatch(/ghp_|sk_|service_role/);
    expect(finding.impact).toContain("not a finding of zero secrets");
  });
});

describe("resolveBundleScan (#588)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function mkTarget(...bundleRels: string[]): string {
    root = mkdtempSync(join(tmpdir(), "harvey-bundle-"));
    // Each build folder holds one asset: a folder with nothing in it is not a build that can be scanned (GitLab#3119).
    for (const rel of bundleRels) {
      mkdirSync(join(root, rel), { recursive: true });
      writeFileSync(join(root, rel, "asset.js"), "console.log(1);\n");
    }
    return root;
  }

  it("auto-detects a Vite dist/ build output when no explicit bundle is passed", () => {
    const dir = mkTarget("dist", "dist/assets");
    const r = resolveBundleScan(dir);
    expect(r.bundleDir).toBe(join(dir, "dist"));
    expect(r.disclosure).toBeUndefined();
  });

  it("prefers Next .next/static over dist/ when both exist", () => {
    const dir = mkTarget("dist", ".next/static");
    expect(resolveBundleScan(dir).bundleDir).toBe(join(dir, ".next", "static"));
  });

  it("discloses (never silently skips) when no recognized build output exists", () => {
    const dir = mkTarget("src");
    const r = resolveBundleScan(dir);
    expect(r.bundleDir).toBeUndefined();
    expect(r.disclosure?.id).toBe("SEC-BUNDLE-00");
    expect(r.disclosure?.severity).toBe("Info");
    expect(r.disclosure?.impact).toContain("not a finding of zero secrets");
    // GitLab#3119: no build output supplied or found is a tier that was not requested, and the row says how to supply one.
    expect(r.disclosure?.coverageClass).toBe("optional-scope");
    expect(r.disclosure?.fix).toContain("--bundle <dir>");
  });

  it("honours an explicit bundle path, and discloses when the explicit path is missing", () => {
    const dir = mkTarget("build/out");
    expect(resolveBundleScan(dir, join(dir, "build", "out")).bundleDir).toBe(join(dir, "build", "out"));
    const missing = resolveBundleScan(dir, join(dir, "nope")).disclosure;
    expect([missing?.id, missing?.coverageClass]).toEqual(["SEC-BUNDLE-00", "core-not-run"]);
  });

  it("reads a build that was supplied or found and cannot be scanned as a step that did not run (GitLab#3119)", () => {
    const dir = mkTarget("src");
    const outside = mkTarget("real");
    writeFileSync(join(dir, "plain-file"), "x\n");
    symlinkSync(outside, join(dir, "dist"));
    const classes = [
      ["found dist is a link", resolveBundleScan(dir).disclosure],
      ["supplied path is a file", resolveBundleScan(dir, join(dir, "plain-file")).disclosure],
      ["supplied path missing", resolveBundleScan(dir, join(dir, "nope")).disclosure],
    ] as const;
    expect(classes.map(([label, row]) => [label, row?.coverageClass])).toEqual(classes.map(([label]) => [label, "core-not-run"]));
    expect(classes[0][1]?.evidence).toContain("dist is or lies behind a symbolic link");
    expect(classes[1][1]?.evidence).toContain("is not a directory");
    // The same layout with a real folder is scanned (an empty one too, as on main), and the same run with no build at all is the other class.
    const real = mkTarget("src");
    mkdirSync(join(real, "dist"));
    expect(resolveBundleScan(real)).toEqual({ bundleDir: join(real, "dist") });
    expect(resolveBundleScan(mkTarget("src")).disclosure?.coverageClass).toBe("optional-scope");
  });

  it("gives the dry-run's pinned-off row the class of a run that was given no build", () => {
    expect(bundleScanSkippedFinding().coverageClass).toBe("optional-scope");
    expect(bundleScanSkippedFinding().evidence).toContain("no build output was looked for");
    expect(bundleScanSkippedFinding().evidence).not.toContain("none was found");
  });
});

// #950: previously scanSecrets threw the raw ENOENT from runJson/runGitleaks, which propagated
// uncaught to quick-scan's main().catch() and hard-exited the CLI instead of degrading like
// osv-scanner already does (#512). Both binaries are faked absent (see the module mock above),
// so this exercises the real scanSecrets control flow end-to-end, not just the pure disclosure
// finding shape.
describe("scanSecrets degrades when trufflehog/gitleaks are absent from PATH (#950)", () => {
  let dir: string;
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("does not throw, and discloses one coverage-gap finding per missing tool", () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-secrets-missing-bin-"));
    execFileSync("git", ["init", "-q"], { cwd: dir });

    const findings = scanSecrets(dir, dir);

    const th = findings.find((f) => f.id === "SEC-TH-00");
    expect(th).toBeDefined();
    expect(th?.evidence).toContain("trufflehog not found on PATH");

    const gl = findings.find((f) => f.id === "SEC-GL-00");
    expect(gl).toBeDefined();
    expect(gl?.evidence).toContain("gitleaks not found on PATH");

    // Exactly one disclosure per tool, not one per pass (filesystem + git-history for
    // TruffleHog) — the redundant second invocation is skipped once the first fails.
    expect(findings.filter((f) => f.id === "SEC-TH-00")).toHaveLength(1);
    expect(findings.filter((f) => f.id === "SEC-GL-00")).toHaveLength(1);
  });
});

// #1754 — the crashed-scan classification. The stdout in every case below is the SAME real
// captured trufflehog output, re-serialised to the NDJSON the tool actually streams: identical
// bytes, and the only thing that separates "a complete report with 2 secrets in it" from "a scan
// that died after emitting 2 of them" is the exit status. That is the whole defect — line-wise
// NDJSON parsing means a truncated stream has no syntax error to trip over.
//
// MEASURED 2026-07-31 (trufflehog 3.96.0, production argv `filesystem --only-verified --json`, a
// 152 MB tree with 500 planted credentials verified against a local endpoint; a complete run yields
// 253-268 records). Each shape below is a real spawnSync result from that probe:
//   SIGTERM mid-scan   status 255, error ETIMEDOUT   73,802 bytes, 116/116 records parsed clean
//   SIGKILL mid-scan   status null, signal SIGKILL   160,166 bytes, 252/252 records parsed clean
//   maxBuffer overflow status 255, error ENOBUFS      20,299 bytes,  32/32 records parsed clean
describe("an incomplete trufflehog run is never a complete secret report (#1754)", () => {
  // The one field not from the tool, disclosed for the same reason the #1078 block above discloses
  // it: an offline capture carries Verified:false, and parseTruffleHogFindings keeps only hits the
  // tool confirmed live — so without the override the "accepted" direction would report zero
  // findings for a reason unrelated to this change, and every assertion below would be vacuous.
  const ndjson = capturedTruffleHog.map((r) => JSON.stringify({ ...r, Verified: true })).join("\n") + "\n";
  const err = (code: string): NodeJS.ErrnoException => Object.assign(new Error(`spawnSync trufflehog ${code}`), { code });

  /** Runs scanSecrets against a throwaway (non-git) dir with trufflehog's FIRST pass over it faked. */
  const scanWith = async (result: Record<string, unknown>): Promise<Finding[]> => {
    const cp = await import("node:child_process");
    // The run over made-up credentials comes first (GitLab#3519); here it finds nothing wrong with the machine.
    vi.mocked(cp.spawnSync).mockImplementationOnce((() => ({ status: 0, signal: null, stdout: canaryOutput([]), stderr: "", pid: 1, output: [] })) as never);
    vi.mocked(cp.spawnSync).mockImplementationOnce(((bin: string) => {
      expect(bin).toBe("trufflehog");
      return { stderr: "", pid: 1, output: [], ...result };
    }) as never);
    const dir = mkdtempSync(join(tmpdir(), "harvey-secrets-crash-"));
    try {
      // GitLab #2909: the paid argv is the one-run argv these shapes were measured with; the free scan's second
      // run would meet the module's absent-binary fake and add its own SEC-TH-00.
      return scanSecrets(dir, dir, undefined, { verificationTier: "paid" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const secrets = (findings: Finding[]): Finding[] =>
    findings.filter((f) => f.category === "Secret exposure" && f.confidence !== "N/A");

  it("the fixture is not vacuous — with status 0, these same bytes DO deliver secret findings", async () => {
    const findings = await scanWith({ status: 0, signal: null, stdout: ndjson });
    expect(secrets(findings).length).toBe(capturedTruffleHog.length);
    expect(secrets(findings).length).toBeGreaterThan(0);
    expect(findings.find((f) => f.id === "SEC-TH-00")).toBeUndefined();
  });

  // Each case below hands scanSecrets the SAME bytes as the pass above and only changes the exit
  // status — which is the defect in one line: a truncated NDJSON stream is byte-for-byte a shorter
  // complete one, so the exit status is the only thing that can tell them apart.
  it.each([
    ["SIGTERM mid-scan (116/116 records parsed clean)", { status: 255, signal: null, error: err("ETIMEDOUT") }, "exited with code 255"],
    ["SIGKILL mid-scan (252/252 records parsed clean)", { status: null, signal: "SIGKILL", error: err("ETIMEDOUT") }, "killed by signal SIGKILL"],
    ["maxBuffer overflow (32/32 records parsed clean)", { status: 255, signal: null, error: err("ENOBUFS") }, "exceeded the 64 MiB stdout cap"],
  ])("%s is disclosed as SEC-TH-00, and its records are not delivered", async (_name, shape, reason) => {
    const findings = await scanWith({ ...shape, stdout: ndjson });
    expect(findings.find((f) => f.id === "SEC-TH-00")?.evidence).toContain(reason);
    expect(secrets(findings)).toEqual([]);
  });

  it("still reports a missing binary as a missing binary, not as a crash (#950)", async () => {
    const findings = await scanWith({ status: null, signal: null, stdout: null, error: err("ENOENT") });
    expect(findings.find((f) => f.id === "SEC-TH-00")?.evidence).toContain("trufflehog not found on PATH");
  });

  it("degrades rather than throwing when an exit-0 stream is not JSON", async () => {
    const findings = await scanWith({ status: 0, signal: null, stdout: "<ERROR: missing output>" });
    expect(findings.find((f) => f.id === "SEC-TH-00")?.evidence).toContain("did not parse");
    expect(secrets(findings)).toEqual([]);
  });

  it("CONTROL — the shipped predicate, reconstructed, accepts all three crashed streams", async () => {
    // `if (typeof e.stdout === "string" && e.stdout.length > 0) out = e.stdout;` — the exact line
    // this change replaces, applied to the same bytes the three cases above are refused on. It
    // yields a full record set every time, which is what reached the deliverable as a secret report.
    const shipped = (stdout: string): TruffleHogResult[] =>
      stdout.split("\n").filter(Boolean).map((l) => JSON.parse(l) as TruffleHogResult);
    expect(shipped(ndjson).length).toBe(capturedTruffleHog.length);
    expect(shipped(ndjson).every((r) => r.Verified)).toBe(true);
  });
});

describe("truffleHogUnavailableFinding / gitleaksUnavailableFinding (#950)", () => {
  it("truffleHogUnavailableFinding discloses the coverage gap without claiming zero secrets", () => {
    const finding = truffleHogUnavailableFinding("trufflehog not found on PATH");
    expect(finding.id).toBe("SEC-TH-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.impact).toContain("not a finding of zero secrets");
  });

  it("gitleaksUnavailableFinding discloses the coverage gap without claiming zero secrets", () => {
    const finding = gitleaksUnavailableFinding("gitleaks not found on PATH");
    expect(finding.id).toBe("SEC-GL-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.impact).toContain("not a finding of zero secrets");
  });
});

// GitLab#3470, security review 439-S1-1: matches are now respelled on every scan that lists an untested match.
describe("sameSpelling — the text two scanners' values are compared as", () => {
  // The line-break respelling as it was, a pattern whose time grows with the square of a run of blanks.
  const before = (text: string): string => text.replace(/\\r|\r/g, "").replace(/\\n/g, "\n").replace(/[ \t]*\n[ \t]*/g, "\n").trim();

  it("spells every short text around a line break as before", () => {
    const pieces = [" ", "\t", "\n", "\r", "\\n", "\\r", "a", "\u00a0"];
    let texts = [""];
    for (let length = 0; length < 5; length++) texts = ["", ...texts.flatMap((text) => pieces.map((piece) => text + piece))];
    for (const text of texts) {
      const key = `PRIVATE KEY${text}PRIVATE KEY`;
      for (const input of [key, `${text}PRIVATE KEY`, `PRIVATE KEY${text}`]) if (sameSpelling(input) !== before(input)) expect.fail(`differs on ${JSON.stringify(input)}`);
    }
  });

  it.each(["  -----BEGIN PRIVATE KEY-----  \r\n\tbody \t\r\n\r\n  -----END PRIVATE KEY-----\t ", "PRIVATE KEY\n \t \n \t\n", " \t \n \t PRIVATE KEY", "   ", ""])("spells %j as before", (text) => {
    expect(sameSpelling(text)).toBe(before(text));
  });

  // Linear by construction: the line breaks are trimmed by character, so no pattern over the text starts with a run of blanks.
  it("runs no other pattern over a private key than the four that read each character a bounded number of times", () => {
    const original = RegExp.prototype[Symbol.replace];
    const ran: string[] = [];
    RegExp.prototype[Symbol.replace] = function (this: RegExp, ...args: Parameters<typeof original>) {
      ran.push(this.source);
      return original.apply(this, args);
    } as typeof original;
    try {
      sameSpelling(`PRIVATE KEY${" ".repeat(50)}x\n y`);
    } finally {
      RegExp.prototype[Symbol.replace] = original;
    }
    expect(ran).toEqual([String.raw`\bjdbc:(?=[a-z0-9+]+:\/\/)`, String.raw`\\r|\r`, String.raw`\\n`, String.raw`:\/\/([^\s/?#"'`+"`"+String.raw`:]*):([^\s/?#"'`+"`"+String.raw`]*)@`]);
  });

  it.each([[0, new Set<string>()], [1, new Set(["another row"])]])("respells a gitleaks match %i time(s) when the listed set is %o", (times, listed) => {
    const original = RegExp.prototype[Symbol.replace];
    let respelled = 0;
    RegExp.prototype[Symbol.replace] = function (this: RegExp, ...args: Parameters<typeof original>) {
      if (this.source.startsWith(String.raw`\bjdbc:`)) respelled++;
      return original.apply(this, args);
    } as typeof original;
    try {
      parseGitleaksFindings([{ RuleID: "generic-api-key", File: "a.ts", StartLine: 1, Secret: "value" }], "source", undefined, undefined, undefined, undefined, "none", listed);
    } finally {
      RegExp.prototype[Symbol.replace] = original;
    }
    expect(respelled).toBe(times);
  });
});
