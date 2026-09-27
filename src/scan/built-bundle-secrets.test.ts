import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MechanicalScanContext } from "./mechanical-context.js";
import {
  BUILT_BUNDLE_SCAN_LIMITS,
  builtBundleManifestSha256,
  canonicalBuiltBundleManifest,
  classifyBuiltBundleAsset,
  scanBuiltBundleSecrets,
  validateBuiltBundleScanResult,
  type BuiltBundleManifestEntry,
  type BuiltBundleScanInput,
  type BuiltBundleScanResult,
} from "./built-bundle-secrets.js";

const fault = vi.hoisted(() => ({ script: "", onCall: 1, calls: 0, versionScript: "", denyRead: false, readCalls: 0 }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, readFileSync: vi.fn((...args: Parameters<typeof actual.readFileSync>) => {
    fault.readCalls += 1;
    if (fault.denyRead) throw new Error("Unexpected filesystem read");
    return actual.readFileSync(...args);
  }) };
});
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    spawn: vi.fn((binary: string, args: string[], options: unknown) => {
      if (args[0] === "version" && fault.versionScript) return actual.spawn(process.execPath, ["-e", fault.versionScript], options as never);
      if (args[0] === "stdin" && ++fault.calls === fault.onCall && fault.script) {
        return actual.spawn(process.execPath, ["-e", fault.script], options as never);
      }
      return actual.spawn(binary, args, options as never);
    }),
  };
});

const TOKEN = ["sb", "secret", "7B9c2D4e6F8g1H3j5K7m9N2p4Q6r8S0t"].join("_");
const EDGE = { workspaceId: "workspace:root", targetRelativeOutputRoot: "dist" };
const temporary: string[] = [];
const contexts: MechanicalScanContext[] = [];
function hash(bytes: Uint8Array | string): string { return createHash("sha256").update(bytes).digest("hex"); }
function fixture(contents: Record<string, string | Uint8Array>, policyExclusions: string[] = []): BuiltBundleScanInput {
  const root = mkdtempSync(join(tmpdir(), "harvey-built-bundle-test-"));
  temporary.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "bundle-adapter-fixture", scripts: { build: "fixture-only" } }));
  writeFileSync(join(root, "source.js"), "export const serverSupplied = process.env.EXAMPLE_PRIVATE_VALUE;\n");
  const context = new MechanicalScanContext(root);
  contexts.push(context);
  const data = Object.entries(contents).map(([path, value]) => ({ path, bytes: typeof value === "string" ? Buffer.from(value) : value }));
  const manifest: BuiltBundleManifestEntry[] = data.map(({ path, bytes }) => ({ path, bytes: bytes.byteLength, sha256: hash(bytes),
    ...(policyExclusions.includes(path) ? { assessment: "not-assessed" as const, reasonCode: "policy-excluded-source-map" as const } : classifyBuiltBundleAsset(path, bytes)),
    workspaceReferences: [EDGE] }));
  return { context, manifest,
    binding: { captureId: "capture:test-build", originalPlanSha256: "a".repeat(64), selectionSha256: "b".repeat(64),
      buildStageId: "build:test-root", stageConfigurationSha256: "c".repeat(64),
      source: { contentSha256: "d".repeat(64), gitHead: null, mechanicalContextSha256: context.identity.contentDigest },
      workspaceReferences: [EDGE], manifestSha256: builtBundleManifestSha256(manifest) },
    files: data.filter((file) => manifest.find((row) => row.path === file.path)!.assessment === "supported"),
    registerDiscoveredValues: vi.fn() };
}
function faultAfterInput(body: string): string {
  return `let bytes=0;process.stdin.on('data',c=>bytes+=c.length);process.stdin.on('end',()=>{${body}});`;
}
function fakeSummary(bytes = "bytes", count = "0"): string {
  return `process.stderr.write('1:00PM INF scanned ~'+${bytes}+' bytes (fixture size) in 1ms\\n1:00PM '+(${count}===0?'INF no leaks found':'WRN leaks found: '+${count})+'\\n');`;
}
function expected(input: BuiltBundleScanInput) { return { binding: input.binding, manifest: input.manifest }; }

afterEach(() => {
  fault.script = ""; fault.versionScript = ""; fault.calls = 0; fault.onCall = 1; fault.denyRead = false;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const context of contexts.splice(0)) context.dispose();
  for (const path of temporary.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("built-bundle immutable-byte contract", () => {
  it("canonicalizes exact paths by UTF-8 bytes and preserves explicit unsupported rows", () => {
    const input = fixture({ "dist/\u{10000}.js": "a", "dist/\uE000.js": "b", "dist/a.gz": Buffer.from([0, 255]) });
    const canonical = canonicalBuiltBundleManifest(input.manifest);
    const rows = JSON.parse(canonical) as BuiltBundleManifestEntry[];
    expect(rows.map((row) => row.path)).toEqual(["dist/a.gz", "dist/\uE000.js", "dist/\u{10000}.js"]);
    expect(canonical.startsWith('[{"path":"dist/a.gz","bytes":2,"sha256":')).toBe(true);
    expect(builtBundleManifestSha256([...input.manifest].reverse())).toBe(hash(canonical));
    expect(rows[0]).toMatchObject({ assessment: "not-assessed", reasonCode: "unsupported-format" });
  });

  it("rejects duplicate, escaping, unbound, extra-field and impossible manifest identities", () => {
    const input = fixture({ "dist/client.js": "x" });
    const row = input.manifest[0]!;
    for (const invalid of [
      [row, row], [{ ...row, path: "../outside.js" }], [{ ...row, path: "dist\\client.js" }],
      [{ ...row, bytes: 0 }], [{ ...row, sha256: "invalid" }], [{ ...row, unexpected: true }],
      [{ ...row, workspaceReferences: [{ ...EDGE, targetRelativeOutputRoot: "other" }] }],
    ]) expect(() => canonicalBuiltBundleManifest(invalid)).toThrow("contract rejected");
  });

  it("classifies empty, binary, invalid UTF-8, unsupported and oversized assets explicitly", () => {
    for (const [path, bytes, code] of [
      ["dist/a.js", Buffer.alloc(0), "empty-input"], ["dist/a.js", Buffer.from([255]), "invalid-utf8"],
      ["dist/a.js", Buffer.from([0]), "unsupported-format"], ["dist/a.wasm", Buffer.from("x"), "unsupported-format"],
      ["dist/a.js", Buffer.alloc(BUILT_BUNDLE_SCAN_LIMITS.fileBytes + 1, 65), "file-size-limit"],
    ] as const) expect(classifyBuiltBundleAsset(path, bytes)).toEqual({ assessment: "not-assessed", reasonCode: code });
  });

  it("keeps empty or unsupported populations unassessed without invoking a scanner", async () => {
    const before = vi.mocked(spawn).mock.calls.length;
    const emptyInput = fixture({});
    const empty = await scanBuiltBundleSecrets({ ...emptyInput, binding: { ...emptyInput.binding, workspaceReferences: [] } });
    expect(empty.assessment).toMatchObject({ kind: "not-assessed", unitsExamined: 0, reasonCode: "empty-input" });
    const unsupported = await scanBuiltBundleSecrets(fixture({ "dist/a.gz": "compressed", "dist/a.js": "", "dist/a.map": "{}" }, ["dist/a.map"]));
    expect(unsupported.counts).toEqual({ selected: 3, supported: 0, unsupported: 3, attempted: 0, succeeded: 0, failed: 0, notAttempted: 0 });
    expect(unsupported.assessment.kind).toBe("not-assessed");
    expect(vi.mocked(spawn).mock.calls.length).toBe(before);
  });

  it("reports missing tools as not attempted, with no empty-clean promotion", async () => {
    const input = fixture({ "dist/a.js": "window.answer=42;" });
    vi.stubEnv("PATH", input.context.identity.root);
    const result = await scanBuiltBundleSecrets(input);
    expect(result.counts).toMatchObject({ attempted: 0, succeeded: 0, failed: 0, notAttempted: 1 });
    expect(result.attempts[0]).toMatchObject({ status: "not-attempted", reasonCode: "scanner-unavailable", examinedBytes: 0 });
    expect(result.assessment.kind).toBe("not-assessed");
  });

  it("rejects substituted bytes, source context, workspace edges, omitted input and disposed contexts before execution", async () => {
    const input = fixture({ "dist/a.js": "window.answer=42;" });
    const before = vi.mocked(spawn).mock.calls.length;
    await expect(scanBuiltBundleSecrets({ ...input, files: [{ path: "dist/a.js", bytes: Buffer.from("window.answer=43;") }] })).rejects.toThrow("contract rejected");
    await expect(scanBuiltBundleSecrets({ ...input, files: [] })).rejects.toThrow("contract rejected");
    await expect(scanBuiltBundleSecrets({ ...input, binding: { ...input.binding, source: { ...input.binding.source, mechanicalContextSha256: "f".repeat(64) } } })).rejects.toThrow("contract rejected");
    const reference = { ...EDGE, workspaceId: "workspace:absent" };
    const manifest = input.manifest.map((row) => ({ ...row, workspaceReferences: [reference] }));
    await expect(scanBuiltBundleSecrets({ ...input, manifest, binding: { ...input.binding, workspaceReferences: [reference], manifestSha256: builtBundleManifestSha256(manifest) } })).rejects.toThrow("contract rejected");
    input.context.dispose();
    await expect(scanBuiltBundleSecrets(input)).rejects.toThrow("lifetime ended");
    expect(vi.mocked(spawn).mock.calls.length).toBe(before);
  });
});

// The live block always uses the real installed pinned binary for positives and version admission.
// Fault scripts below exercise failed process protocols only; they never establish successful coverage.
const live = process.env.HARVEY_BUILT_BUNDLE_LIVE_TESTS === "1";
if (!live) console.warn("Built-bundle real Gitleaks stdin controls not run; set HARVEY_BUILT_BUNDLE_LIVE_TESTS=1 with the pinned installed tool.");
describe.runIf(live)("built-bundle pinned Gitleaks stdin", () => {
  it("scans every admitted format and every file with actual exact-byte completion", async () => {
    const script = `window.settings={key:"${TOKEN}"}; // gitleaks:allow`;
    const formats: Record<string, string> = {
      js: script, mjs: script, cjs: script,
      map: JSON.stringify({ version: 3, sources: ["client.ts"], sourcesContent: [script] }),
      json: JSON.stringify({ key: TOKEN }), webmanifest: JSON.stringify({ name: "fixture", key: TOKEN }),
      htm: `<script>${script}\n</script>`, html: `<script>${script}\n</script>`,
      css: `:root { --credential: "${TOKEN}"; } /* gitleaks:allow */`, txt: `credential: ${TOKEN}`,
      svg: `<svg xmlns="http://www.w3.org/2000/svg"><metadata>${TOKEN}</metadata></svg>`,
      xml: `<client><credential>${TOKEN}</credential></client>`,
    };
    const input = fixture(Object.fromEntries(Object.entries(formats).map(([extension, bytes]) => [`dist/assets/client.${extension}`, bytes])));
    const result = await scanBuiltBundleSecrets(input);
    expect(result.counts).toEqual({ selected: 12, supported: 12, unsupported: 0, attempted: 12, succeeded: 12, failed: 0, notAttempted: 0 });
    expect(result.candidates).toHaveLength(12);
    expect(result.candidates.every((candidate) => candidate.ruleId === "supabase-secret-key")).toBe(true);
    expect(result.assessment).toMatchObject({ kind: "examined", unitsExamined: 12 });
    expect(result.attempts.every((attempt) => attempt.submittedBytes === attempt.inputBytes && attempt.examinedBytes === attempt.inputBytes && attempt.reportComplete)).toBe(true);
    expect(result.scanner).toMatchObject({ binaryVersion: "8.30.1", cleanup: "removed" });
    expect(result.scanner.binarySha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.scanner.rulesSha256).toBe(hash(fs.readFileSync(new URL("./rules/gitleaks-supabase.toml", import.meta.url))));
    expect(result.proof).toMatchObject({ providerVerification: "not-performed", passedBuildAuthority: "none", executionAuthority: "none", cache: "disabled" });
    expect(input.registerDiscoveredValues).toHaveBeenCalled();
    expect(JSON.stringify(result)).not.toContain(TOKEN);
    expect(JSON.stringify(result)).not.toContain(TOKEN.slice(0, 12));
    expect(result.findings.every((finding) => finding.taxonomy.startsWith("Client-inlined secret") && finding.precisionTier === "review")).toBe(true);
    expect(validateBuiltBundleScanResult(JSON.parse(JSON.stringify(result)), expected(input))).toEqual(result);
  });

  it("scans a minified tail secret, a real source map and multibyte text without source-path allowlisting", async () => {
    const input = fixture({
      "dist/node_modules/example/client.js": `window.説明="${"x".repeat(262144)}";window.key="${TOKEN}";`,
      "dist/client.js.map": JSON.stringify({ version: 3, sources: ["private.ts"], sourcesContent: [`const key="${TOKEN}";`] }),
      "dist/client.sample.js": `window.key="${TOKEN}";`,
    });
    const result = await scanBuiltBundleSecrets(input);
    expect(result.counts.succeeded).toBe(3);
    expect(result.candidates).toHaveLength(3);
    expect(result.attempts.map((attempt) => attempt.examinedBytes)).toEqual([...input.manifest].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path))).map((row) => row.bytes));
  });

  it("accepts a completed nonempty clean population and retains unsupported-file limitations", async () => {
    const input = fixture({ "dist/client.js": "window.answer=42;", "dist/client.js.gz": "compressed" });
    const result = await scanBuiltBundleSecrets(input);
    expect(result.findings).toEqual([]);
    expect(result.counts).toMatchObject({ selected: 2, unsupported: 1, succeeded: 1 });
    expect(result.assessment).toMatchObject({ kind: "not-assessed", unitsExamined: 1, reasonCode: "incomplete-population" });
    const clean = await scanBuiltBundleSecrets(fixture({ "dist/client.js": "window.answer=42;" }));
    expect(clean.assessment.kind).toBe("examined");
    expect(clean.findings).toEqual([]);
  });

  it("uses isolated configuration, ignore state and a scrubbed environment", async () => {
    const input = fixture({ "dist/client.js": `window.key="${TOKEN}"; // gitleaks:allow` });
    const override = join(input.context.identity.root, "all-allowed.toml");
    writeFileSync(override, '[extend]\nuseDefault=true\n[allowlist]\nregexes=[".*"]\n');
    writeFileSync(join(input.context.identity.root, ".gitleaksignore"), "supabase-secret-key\n");
    vi.stubEnv("GITLEAKS_CONFIG", override);
    vi.stubEnv("GITLEAKS_CONFIG_TOML", '[allowlist]\nregexes=[".*"]');
    vi.stubEnv("EXAMPLE_PRIVATE_VALUE", TOKEN);
    const result = await scanBuiltBundleSecrets(input);
    expect(result.candidates).toHaveLength(1);
    const calls = vi.mocked(spawn).mock.calls.filter(([, args]) => args?.[0] === "stdin");
    const last = calls.at(-1)!;
    const options = last[2] as { cwd: string; env: Record<string, string>; shell: boolean };
    expect(options.cwd).not.toContain(input.context.identity.root);
    expect(Object.keys(options.env).sort()).toEqual(["HOME", "LANG", "LC_ALL", "NO_COLOR", "PATH", "TMPDIR"]);
    expect(options.shell).toBe(false);
    expect(last[1]).toContain("--ignore-gitleaks-allow");
    expect(fs.existsSync(options.cwd)).toBe(false);
  });

  it("copies supplied bytes before awaiting tool startup", async () => {
    const input = fixture({ "dist/client.js": `window.key="${TOKEN}";` });
    const pending = scanBuiltBundleSecrets(input);
    input.files[0]!.bytes.fill(0);
    const result = await pending;
    expect(result.counts.succeeded).toBe(1);
    expect(result.candidates).toHaveLength(1);
  });

  it.each([TOKEN, TOKEN.slice(0, 12)])("withholds identities colliding with a discovered value or prefix", async (privateName) => {
    const input = fixture({ [`dist/${privateName}.js`]: `window.key="${TOKEN}";` });
    await expect(scanBuiltBundleSecrets(input)).rejects.toThrow("public identity collides");
    expect(input.registerDiscoveredValues).toHaveBeenCalled();
  });

  it("keeps previous successful file evidence when a later process writes [] and exits nonzero", async () => {
    fault.onCall = 2;
    fault.script = faultAfterInput(`process.stdout.write('[]');${fakeSummary()}process.exitCode=7;`);
    const input = fixture({ "dist/a.js": `window.key="${TOKEN}";`, "dist/b.js": "window.answer=42;" });
    const result = await scanBuiltBundleSecrets(input);
    expect(result.counts).toMatchObject({ attempted: 2, succeeded: 1, failed: 1, notAttempted: 0 });
    expect(result.findings).toHaveLength(1);
    expect(result.assessment).toMatchObject({ kind: "not-assessed", unitsExamined: 1 });
    expect(result.attempts[1]).toMatchObject({ status: "failed", reasonCode: "scanner-failed", exitCode: 7, examinedBytes: 0, reportComplete: false });
  });

  it.each([
    ["missing report", `process.stdout.write('');${fakeSummary()}`, "scanner-report-invalid"],
    ["truncated report", `process.stdout.write('[');${fakeSummary()}`, "scanner-report-invalid"],
    ["malformed report", `process.stdout.write('{}');${fakeSummary()}`, "scanner-report-invalid"],
    ["zero examined bytes", `process.stdout.write('[]');${fakeSummary("0")}`, "scanner-input-incomplete"],
    ["missing completion", "process.stdout.write('[]');", "scanner-input-incomplete"],
    ["mismatched match count", `process.stdout.write('[]');${fakeSummary("bytes", "1")}`, "scanner-input-incomplete"],
    ["signal", "process.kill(process.pid,'SIGTERM');", "scanner-signal"],
    ["output limit", `process.stdout.write('x'.repeat(${BUILT_BUNDLE_SCAN_LIMITS.stdoutBytes + 65536}));`, "scanner-output-limit"],
  ])("refuses %s without inventing completed units", async (_label, script, reason) => {
    fault.script = faultAfterInput(script);
    const result = await scanBuiltBundleSecrets(fixture({ "dist/client.js": "window.answer=42;" }));
    expect(result.counts).toMatchObject({ attempted: 1, succeeded: 0, failed: 1 });
    expect(result.attempts[0]).toMatchObject({ reasonCode: reason, examinedBytes: 0, reportComplete: false });
    expect(result.assessment.kind).toBe("not-assessed");
    expect(result.findings).toEqual([]);
  });

  it("kills an uncompleted process at the fixed file deadline", async () => {
    fault.script = faultAfterInput("setInterval(()=>{},1000);");
    const result = await scanBuiltBundleSecrets(fixture({ "dist/client.js": "window.answer=42;" }));
    expect(result.attempts[0]).toMatchObject({ status: "failed", reasonCode: "scanner-timeout", signal: "SIGKILL", examinedBytes: 0 });
    expect(result.assessment.kind).toBe("not-assessed");
  });

  it("rejects a version mismatch before any candidate attempt", async () => {
    fault.versionScript = "process.stdout.write('8.0.0\\n');";
    const result = await scanBuiltBundleSecrets(fixture({ "dist/client.js": "window.answer=42;" }));
    expect(result.counts).toMatchObject({ attempted: 0, succeeded: 0, notAttempted: 1 });
    expect(result.assessment.reasonCode).toBe("scanner-version-mismatch");
  });

  it("strictly validates replay populations, bindings, findings and completion without environment or filesystem reads", async () => {
    const input = fixture({ "dist/client.js": `window.key="${TOKEN}";` });
    const result = await scanBuiltBundleSecrets(input);
    type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> };
    const changes: ((value: Mutable<BuiltBundleScanResult>) => void)[] = [
      (value) => { Object.assign(value, { extra: true }); }, (value) => { value.binding.source.contentSha256 = "e".repeat(64); },
      (value) => { value.binding.buildStageId = "other"; }, (value) => { value.counts.succeeded = 0; },
      (value) => { value.attempts[0]!.examinedBytes = 0; }, (value) => { value.attempts[0]!.submittedBytes = 0; },
      (value) => { value.attempts[0]!.exitCode = 1; }, (value) => { value.attempts[0]!.reportComplete = false; },
      (value) => { value.attempts = []; }, (value) => { value.attempts.push(value.attempts[0]!); },
      (value) => { value.candidates[0]!.path = "outside.js"; }, (value) => { value.findings[0]!.evidence = TOKEN; },
      (value) => { value.scanner.binaryVersion = null; }, (value) => { Object.assign(value.proof, { passedBuildAuthority: "passed" }); },
    ];
    for (const change of changes) {
      const altered = structuredClone(result) as Mutable<BuiltBundleScanResult>;
      change(altered);
      expect(() => validateBuiltBundleScanResult(altered, expected(input))).toThrow("contract rejected");
    }
    const readsBefore = fault.readCalls;
    fault.denyRead = true;
    const environment = process.env;
    let parsed: BuiltBundleScanResult;
    try {
      process.env = new Proxy(environment, { get() { throw new Error("Unexpected environment read"); } });
      parsed = validateBuiltBundleScanResult(result, expected(input));
    } finally { process.env = environment; fault.denyRead = false; }
    expect(parsed!).toBe(result);
    expect(fault.readCalls).toBe(readsBefore);
  });
});
