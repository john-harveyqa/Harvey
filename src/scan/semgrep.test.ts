import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { readNamesSafe, readRecursiveSafe } from "../fs-walk.js";
import { collectPathAliases } from "../detectors/app-router.js";
import { conservationLedger } from "../conservation-ledger.js";
import type { Finding } from "../findings.js";
import {
  checkMissingCsp,
  checkPublicDirSensitive,
  CI_PIPELINE_CATEGORY,
  declareSemgrepIntake,
  CORS_BARE_WILDCARD_TAXONOMY,
  materializeRegistryPacks,
  measurePinnedRuleAdmission,
  parseSemgrepFindings,
  pinnedRuleAdmissionVerdict,
  partitionGuardTokenSuppressed,
  partitionMarkerSuppressed,
  POSTMESSAGE_WILDCARD_TAXONOMY,
  REGISTRY_PACK_FETCH_POLICY,
  runRegistrySnapshotOnFile,
  runSemgrep,
  crossFileGuardListUnreadFinding,
  crossFilePathBuilderUncheckedFinding,
  runCrossFileGuardListPass,
  runCrossFilePathBuilderPass,
  runSemgrepPartitioned,
  runViteConfigExplicitPass,
  withExplicitPassResults,
  semgrepExecutionPlanReceipt,
  semgrepApplicabilityFindings,
  semgrepErrorFinding,
  semgrepScopeFinding,
  semgrepSuppressionFinding,
  semgrepTaintNotAssessedFindings,
  semgrepUnavailableFinding,
  semgrepUndecodableNameFinding,
  stripCommentsAndStrings,
  validateRegistryPackConfigs,
  validatorBudget,
  type SemgrepOutput,
  type SemgrepResult,
} from "./semgrep.js";
import { assertSemgrepExecutionOutcomeReceipt, assertSuccessfulSemgrepExecutionReceipt, comparePosixRelativePaths, semgrepRoutedCapsuleIdentity, type SemgrepExecutionPlanReceipt } from "./semgrep-family-cache.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredSemgrepEngines } from "./mechanical-semgrep-registry.js";
import { executeMechanicalPhase } from "./mechanical-phase-cache.js";
import { isNonShippingPath } from "./shipping-path.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { buildHtml } from "../../report-template/render.mjs";
import { findingIdAttribute } from "../../report-template/navigation.mjs";
import { esc } from "../../report-template/sections.mjs";
import { isTenantScopingNotice } from "../../report-template/tenant-scoping.mjs";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const CACHE_REGISTRY_PACKS = ["p/typescript", "p/react", "p/nextjs", "p/owasp-top-ten", "p/secrets", "p/security-audit"];

function stableReceipt(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableReceipt).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stableReceipt(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function seedRegistrySnapshot(cacheDir: string): { identity: string; files: string[] } {
  const bodies = CACHE_REGISTRY_PACKS.map((pack, index) => ({
    pack,
    body: `rules:\n  - id: fixture-registry-${index}-${pack.replaceAll("/", "-")}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n${index === 0 ? "    mode: taint\n    pattern-sources: [{ pattern: $SOURCE }]\n    pattern-sinks: [{ pattern: $SINK }]\n" : "    pattern: $X\n"}${index === 0 || index === 3 ? "  - id: fixture-overlapping-registry-rule\n    message: overlap\n    severity: WARNING\n    languages: [typescript]\n    pattern: $OVERLAP\n" : ""}`,
  }));
  const hash = createHash("sha256");
  for (const { pack, body } of bodies) hash.update(pack).update("\0").update(body);
  const identity = hash.digest("hex");
  const dir = join(cacheDir, "registry-packs", identity);
  mkdirSync(dir, { recursive: true });
  const files = bodies.map(({ pack, body }, index) => {
    const path = join(dir, `${index}-${pack.replaceAll("/", "-")}.yml`);
    writeFileSync(path, body);
    return path;
  });
  writeFileSync(join(cacheDir, "registry-packs", "current.json"), `${JSON.stringify({ schema: 1, identity })}\n`);
  return { identity, files };
}

function runSemgrepWithFixture(dir?: string) {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-run-registry-"));
  try {
    const target = dir ?? join(root, "target");
    if (!existsSync(target)) {
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "a.ts"), "export {};\n");
    }
    return runSemgrep(target, seedRegistrySnapshot(root).files);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("Semgrep registry snapshot reuse (#1864)", () => {
  it("reuses and revalidates the exact restored bytes without contacting the live registry", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-reuse-"));
    try {
      const seeded = seedRegistrySnapshot(dir);
      expect(withRegistryConfigValidator(() => materializeRegistryPacks(dir, "reuse"))).toEqual(seeded);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a retry snapshot whose bytes no longer match its manifest identity", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-corrupt-"));
    try {
      const seeded = seedRegistrySnapshot(dir);
      writeFileSync(seeded.files[0]!, "rules: [changed]\n");
      const result = withRegistryConfigValidator(() => materializeRegistryPacks(dir, "reuse"));
      expect(result.identity).toBeUndefined();
      expect(result.failure).toContain("restored Semgrep registry snapshot required on CI retry but is invalid");
      expect(result.failure).toContain("snapshot bytes hash to");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not return a memoized identity after the canonical selector is deleted", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-memo-"));
    try {
      const seeded = seedRegistrySnapshot(dir);
      expect(withRegistryConfigValidator(() => materializeRegistryPacks(dir, "reuse")).identity).toBe(seeded.identity);
      rmSync(join(dir, "registry-packs", "current.json"));
      const result = withRegistryConfigValidator(() => materializeRegistryPacks(dir, "reuse"));
      expect(result.identity).toBeUndefined();
      expect(result.files).toBeUndefined();
      expect(result.failure).toContain("current.json is missing");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Real `semgrep 1.173.0` output, captured from a purpose-built corpus — NOT hand-written. See
// __fixtures__/semgrep/PROVENANCE.md for the exact command, builder, and tracked canonicalization.
// The old inline `SemgrepOutput` literals fed to parseSemgrepFindings were the #1063 fiction class in
// Harvey's core detector; two invented shapes (a no-cwe harvey rule, a fabricated bare-string-cwe
// rule) were corrected against this capture (#1156, closes #1150 row 7).
const CORPUS: SemgrepOutput = JSON.parse(
  readFileSync(new URL("./__fixtures__/semgrep/semgrep-1.173.0-corpus.json", import.meta.url), "utf8"),
) as SemgrepOutput;

// The captured record whose rule id ends with `suffix` — throws (never silently skips) if the
// re-capture ever drops the rule a test relies on.
function captured(suffix: string): SemgrepResult {
  const r = (CORPUS.results ?? []).find((x) => x.check_id.endsWith(suffix));
  if (!r) throw new Error(`no captured semgrep record for rule ending "${suffix}" — re-run build-corpus.mjs`);
  return r;
}

// #950: semgrep absent from PATH must degrade to a disclosed coverage gap, not an uncaught
// ENOENT crash (mirrors the osv-scanner pattern, #512). Only "semgrep" is faked here — every
// other execFileSync call (there are none elsewhere in this file) would pass through untouched.
// #1710: the thrown code is hoisted state so the invocation-pin tests below can exercise a
// non-ENOENT failure too; every test leaves it at "ENOENT".
const semgrepMock = vi.hoisted(() => ({
  errCode: "ENOENT",
  outputs: [] as string[],
  handler: undefined as undefined | ((args: string[], opts: unknown) => string | undefined),
}));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFile: vi.fn((bin: string, args: string[], opts: unknown, callback: (err: Error | null, stdout: string, stderr: string) => void) => {
      if (bin === "semgrep") {
        const err = new Error(`spawn semgrep ${semgrepMock.errCode}`) as NodeJS.ErrnoException;
        err.code = semgrepMock.errCode;
        queueMicrotask(() => callback(err, "", ""));
        return {} as never;
      }
      return actual.execFile(bin as never, args as never, opts as never, callback as never);
    }),
    execFileSync: vi.fn((bin: string, args: string[], opts?: unknown) => {
      if (bin === "semgrep") {
        const handled = semgrepMock.handler?.(args, opts);
        if (handled !== undefined) return handled;
        const output = semgrepMock.outputs.shift();
        if (output !== undefined) return output;
        const err = new Error(`spawnSync semgrep ${semgrepMock.errCode}`) as NodeJS.ErrnoException;
        err.code = semgrepMock.errCode;
        throw err;
      }
      return actual.execFileSync(bin, args, opts as never);
    }),
  };
});

// #1397: host load is hoisted state so the validator budget is deterministic here; every test
// leaves it idle (load 0 on 10 CPUs, i.e. the unscaled base budget).
const hostMock = vi.hoisted(() => ({ load: 0, cpus: 10 }));
vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, loadavg: () => [hostMock.load, hostMock.load, hostMock.load], availableParallelism: () => hostMock.cpus };
});

function withRegistryConfigValidator<T>(run: () => T): T {
  const previous = semgrepMock.handler;
  semgrepMock.handler = (args, opts) => {
    if (args.includes("--version")) {
      expect(args).toEqual(["--version", "--disable-version-check"]);
      expect(opts).toMatchObject({ timeout: REGISTRY_PACK_FETCH_POLICY.validatorIdentityBudgetMs });
      return "1.173.0\n";
    }
    if (args[0] === "scan" && args.includes("--strict")) {
      const files = args.flatMap((arg, index) => arg === "--config" ? [args[index + 1]!] : []);
      expect(files).toHaveLength(6);
      expect(files.every(isAbsolute)).toBe(true);
      const target = args.at(-1)!;
      expect(args).toEqual(["scan", ...files.flatMap((path) => ["--config", path]), "--json", "--strict", "--metrics", "off", "--disable-version-check", target]);
      expect(opts).toMatchObject({ cwd: target, timeout: REGISTRY_PACK_FETCH_POLICY.validationBudgetMs });
      expect(readNamesSafe(target)).toEqual([]);
      return JSON.stringify({ errors: [], paths: { scanned: [] }, skipped_rules: [] });
    }
    return previous?.(args, opts);
  };
  try {
    return run();
  } finally {
    semgrepMock.handler = previous;
  }
}

describe("local Semgrep registry validation (#2171)", () => {
  it("validates all six exact configs in an empty temporary target and cleans it up", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-command-"));
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# command control\n`);
      const before = vi.mocked(execFileSync).mock.calls.length;
      withRegistryConfigValidator(() => validateRegistryPackConfigs(seeded.files.map((path) => relative(process.cwd(), path))));
      const calls = vi.mocked(execFileSync).mock.calls.slice(before);
      const validation = calls.find(([, args]) => args?.[0] === "scan")!;
      expect(validation).toBeDefined();
      const args = validation[1] as string[];
      expect(args.filter((_, index) => args[index - 1] === "--config")).toEqual(seeded.files);
      expect(existsSync(args.at(-1)!)).toBe(false);
      const after = vi.mocked(execFileSync).mock.calls.length;
      withRegistryConfigValidator(() => validateRegistryPackConfigs(seeded.files));
      expect(vi.mocked(execFileSync).mock.calls.length).toBe(after);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# changed exact bytes\n`);
      withRegistryConfigValidator(() => validateRegistryPackConfigs(seeded.files));
      expect(vi.mocked(execFileSync).mock.calls.length).toBe(after + 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("cleans the empty target and does not memoize failed validation", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-failure-"));
    const previous = semgrepMock.handler;
    const targets: string[] = [];
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# failure control\n`);
      semgrepMock.handler = (args, opts) => {
        if (args.includes("--version")) return "1.173.0\n";
        const target = args.at(-1)!;
        targets.push(target);
        expect(realpathSync(target)).toBe(realpathSync((opts as { cwd: string }).cwd));
        expect(readNamesSafe(target)).toEqual([]);
        throw Object.assign(new Error("malformed pattern"), { status: 2 });
      };
      for (let attempt = 0; attempt < 2; attempt += 1) {
        expect(() => validateRegistryPackConfigs(seeded.files)).toThrow("semgrep validator exited with code 2");
      }
      expect(targets).toHaveLength(2);
      expect(new Set(targets).size).toBe(2);
      expect(targets.some(existsSync)).toBe(false);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("registry validator budget under host load (#1397)", () => {
  // MEASURED 2026-10-16 (semgrep 1.164.0, the six real packs): 13.6s wall at load 13 on 10 CPUs;
  // the issue's hand run took 34s at load 46, 1.7x over the old fixed 20s budget.
  const SLOW_VALIDATOR_MS = 34_000;
  // A real child killed by a real spawnSync timeout (the mock passes non-semgrep binaries
  // through), so the error shape under test is Node's, not one this file invented.
  const genuineTimeout = (): unknown => {
    try {
      execFileSync("sleep", ["5"], { timeout: 50 });
    } catch (error) {
      return error;
    }
    throw new Error("sleep 5 was not killed by a 50ms timeout");
  };

  function withHost<T>(load: number, cpus: number, run: () => T): T {
    const previous = { ...hostMock };
    Object.assign(hostMock, { load, cpus });
    try { return run(); } finally { Object.assign(hostMock, previous); }
  }

  it("scales the base budget by load per CPU, never below the base nor above the cap", () => {
    expect(validatorBudget(20_000, 3, 10)).toMatchObject({ ms: 20_000, factor: 1 });
    expect(validatorBudget(20_000, 46, 10)).toMatchObject({ ms: 92_000, factor: 4.6 });
    expect(validatorBudget(20_000, 1_000, 10)).toMatchObject({ ms: 20_000 * REGISTRY_PACK_FETCH_POLICY.maxValidatorLoadFactor });
    expect(validatorBudget(10_000, 46, 0).ms).toBe(10_000 * REGISTRY_PACK_FETCH_POLICY.maxValidatorLoadFactor);
  });

  it("lets a slow-but-working validator on a loaded host finish instead of becoming SEM-00", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-load-"));
    const previous = semgrepMock.handler;
    const budgets: number[] = [];
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# slow validator control\n`);
      semgrepMock.handler = (args, opts) => {
        if (args.includes("--version")) return "1.164.0\n";
        const { timeout } = opts as { timeout: number };
        budgets.push(timeout);
        if (timeout < SLOW_VALIDATOR_MS) throw genuineTimeout();
        return JSON.stringify({ errors: [], paths: { scanned: [] }, skipped_rules: [] });
      };
      withHost(46, 10, () => expect(() => validateRegistryPackConfigs(seeded.files)).not.toThrow());
      expect(budgets).toEqual([92_000]);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });

  // #1397 REOPENED: the 2026-10-21 recurrence. A verifier hit whole-tree SEM-00 at load 14.3 on a
  // 10-CPU host because the validator outran its 28.613s scaled budget. Modelled here as a validator
  // that needs 35s of wall time at that load: the first attempt must time out, the retry must pass.
  it("retries a validator that outruns its load-scaled budget instead of turning it into SEM-00", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-retry-"));
    const previous = semgrepMock.handler;
    const budgets: number[] = [];
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# retry control\n`);
      semgrepMock.handler = (args, opts) => {
        if (args.includes("--version")) return "1.173.0\n";
        const { timeout } = opts as { timeout: number };
        budgets.push(timeout);
        if (timeout < 35_000) throw genuineTimeout();
        return JSON.stringify({ errors: [], paths: { scanned: [] }, skipped_rules: [] });
      };
      withHost(14.3, 10, () => expect(() => validateRegistryPackConfigs(seeded.files, "fresh Semgrep registry snapshot")).not.toThrow());
      expect(budgets).toEqual([28_600, 57_200]);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not retry a validator that REJECTS the pack: only a timeout is load-shaped", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-noretry-"));
    const previous = semgrepMock.handler;
    let scans = 0;
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# no-retry control\n`);
      semgrepMock.handler = (args) => {
        if (args.includes("--version")) return "1.173.0\n";
        scans += 1;
        throw Object.assign(new Error("invalid rule"), { status: 7 });
      };
      expect(() => withHost(14.3, 10, () => validateRegistryPackConfigs(seeded.files))).toThrow(/is not loadable by Semgrep .*: semgrep validator exited with code 7$/);
      expect(scans).toBe(1);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("still kills a stuck validator within the capped budget and discloses it as a timeout, not a bad pack", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-validation-stuck-"));
    const previous = semgrepMock.handler;
    const budgets: number[] = [];
    try {
      const seeded = seedRegistrySnapshot(root);
      writeFileSync(seeded.files[5]!, `${readFileSync(seeded.files[5]!, "utf8")}# stuck validator control\n`);
      semgrepMock.handler = (args, opts) => {
        if (args.includes("--version")) return "1.164.0\n";
        budgets.push((opts as { timeout: number }).timeout);
        throw genuineTimeout();
      };
      let failure: unknown;
      try {
        withHost(1_000, 10, () => validateRegistryPackConfigs(seeded.files, "fresh Semgrep registry snapshot"));
      } catch (error) {
        failure = error;
      }
      const message = (failure as Error | undefined)?.message ?? "";
      expect(message).toMatch(/^fresh Semgrep registry snapshot could not be validated in time by Semgrep /);
      expect(message).toContain("exceeded its 480s budget and was killed by signal SIGTERM (base 80s x6.00 for load average 1000.0 on 10 CPUs; attempt 3 of 3");
      expect(message).not.toMatch(/is not loadable/);
      // #1397: bounded, not open-ended. Exactly validatorAttempts tries, each base doubled, each capped.
      expect(budgets).toEqual([120_000, 240_000, 480_000]);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("scales the validator identity query too, and discloses its timeout", async () => {
    vi.resetModules();
    const fresh = await import("./semgrep.js");
    const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-identity-load-"));
    const previous = semgrepMock.handler;
    const budgets: number[] = [];
    try {
      const seeded = seedRegistrySnapshot(root);
      semgrepMock.handler = (args, opts) => {
        if (!args.includes("--version")) return undefined;
        budgets.push((opts as { timeout: number }).timeout);
        throw genuineTimeout();
      };
      expect(() => withHost(46, 10, () => fresh.validateRegistryPackConfigs(seeded.files))).toThrow(
        "Semgrep registry pack cannot be validated: semgrep validator exceeded its 184s budget and was killed by signal SIGTERM",
      );
      expect(budgets).toEqual([46_000, 92_000, 184_000]);
    } finally {
      semgrepMock.handler = previous;
      rmSync(root, { recursive: true, force: true });
    }
  });
});

const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CALIBRATION_ROOT = join(REPO_ROOT, "targets/calibration");
const SEMGREP_RULE_ROOT = join(REPO_ROOT, "src/scan/rules/semgrep");
const SQL_TEMPLATE_TAXONOMY = "src.scan.rules.semgrep.harvey-sql-injection-template";
const SQL_TEMPLATE_LITERAL = "$1 placeholders";
const SQL_TEMPLATE_MESSAGE =
  "Untrusted request input is interpolated into a raw SQL string reaching .query(). Use " +
  "parameterized queries ($1 placeholders with a params array), never string interpolation.";

// The base artifact had two result identities at each location because Semgrep 1.173 expanded
// the request-source regex's unnamed capture in the rule message. The stale member of each pair
// is removed; the survivor is the same raw match with the literal SQL placeholder intact.
const SQL_TEMPLATE_DUPLICATE_LINEAGE = {
  schema: 1,
  taxonomy: SQL_TEMPLATE_TAXONOMY,
  reason: "Semgrep 1.173 unnamed-capture message expansion; retain the literal-message identity",
  evidenceSha256: "a99574f1c232c46eb904310f6d03fac0bf28bee0adb1ecf59ab8d9d1c1c4c09b",
  rows: [
    ["lib/header-gateway-tenant.js:9", ["SEM-410", "SEM-411"], "SEM-389"],
    ["pages/api/cookie-report.js:10", ["SEM-370", "SEM-371"], "SEM-369"],
    ["pages/api/destructure-sql.js:9", ["SEM-406", "SEM-407"], "SEM-387"],
    ["pages/api/multihop-sql.js:11", ["SEM-376", "SEM-377"], "SEM-372"],
    ["pages/api/search.js:11", ["SEM-372", "SEM-373"], "SEM-370"],
    ["pages/api/sqli-const-denylist-guard.js:14", ["SEM-390", "SEM-391"], "SEM-379"],
    ["pages/api/sqli-const-guard-throw-swallowed.js:17", ["SEM-404", "SEM-405"], "SEM-386"],
    ["pages/api/sqli-const-unanchored-guard.js:14", ["SEM-394", "SEM-395"], "SEM-381"],
    ["pages/api/sqli-denylist-guard-braceless.js:12", ["SEM-384", "SEM-385"], "SEM-376"],
    ["pages/api/sqli-denylist-guard-throw.js:11", ["SEM-374", "SEM-375"], "SEM-371"],
    ["pages/api/sqli-denylist-guard.js:15", ["SEM-396", "SEM-397"], "SEM-382"],
    ["pages/api/sqli-enum-guard-throw-finally.js:15", ["SEM-408", "SEM-409"], "SEM-388"],
    ["pages/api/sqli-guard-braceless-no-return.js:14", ["SEM-392", "SEM-393"], "SEM-380"],
    ["pages/api/sqli-guard-no-return.js:13", ["SEM-386", "SEM-387"], "SEM-377"],
    ["pages/api/sqli-mflag-guard-braceless.js:11", ["SEM-382", "SEM-383"], "SEM-375"],
    ["pages/api/sqli-mflag-guard-throw.js:11", ["SEM-380", "SEM-381"], "SEM-374"],
    ["pages/api/sqli-mflag-guard.js:15", ["SEM-398", "SEM-399"], "SEM-383"],
    ["pages/api/sqli-reassigned-guard.js:17", ["SEM-402", "SEM-403"], "SEM-385"],
    ["pages/api/sqli-regex-guard-throw-swallowed.js:16", ["SEM-400", "SEM-401"], "SEM-384"],
    ["pages/api/sqli-unanchored-guard-braceless.js:10", ["SEM-368", "SEM-369"], "SEM-368"],
    ["pages/api/sqli-unanchored-guard-throw.js:11", ["SEM-378", "SEM-379"], "SEM-373"],
    ["pages/api/sqli-unanchored-guard.js:14", ["SEM-388", "SEM-389"], "SEM-378"],
  ],
} as const;
const SQL_TEMPLATE_DUPLICATE_LINEAGE_SHA256 = "d88ce40e6b5d2996f718b70d647b33bb1c849b91aaed4b67a701145f6bce1028";

function sqlTemplateLocation(result: SemgrepResult): string {
  const normalized = result.path.replaceAll("\\", "/");
  const marker = "targets/calibration/";
  const index = normalized.lastIndexOf(marker);
  const path = index >= 0 ? normalized.slice(index + marker.length) : normalized;
  return `${path}:${result.start?.line ?? 0}`;
}

function sqlTemplateResults(output: SemgrepOutput): SemgrepResult[] {
  return (output.results ?? []).filter((result) => result.check_id.endsWith("harvey-sql-injection-template"));
}

// The 22 lineage rows, the App Router fixture, and (GitLab #1640, !195) the Hono query-string read in
// framework-handlers/hono-sql.ts. !195 moved the artifact test below to 24 but not these live controls,
// which no merge-request pipeline runs; GitLab #2154 found the drift.
const SQL_TEMPLATE_LIVE_LOCATIONS = [
  "app/api/ar-src-sql/route.ts:8",
  "framework-handlers/hono-sql.ts:11",
  ...SQL_TEMPLATE_DUPLICATE_LINEAGE.rows.map(([location]) => location),
].sort();

function assertSqlTemplateMessages(output: SemgrepOutput, raw: string, label: string): void {
  const results = sqlTemplateResults(output);
  const locations = results.map(sqlTemplateLocation).sort();
  const expected = SQL_TEMPLATE_LIVE_LOCATIONS.length;
  // Substitutions are checked before the count: a restored capture also gives the multihop fixture a
  // second, substituted identity beside its literal one (the stale-duplicate shape #1954 removed), and
  // that is the failure the control names.
  const substitutions = results.filter((result) => result.extra?.message !== `${SQL_TEMPLATE_MESSAGE}\n`);
  if (substitutions.length > 0) {
    throw new Error(`${label}: ${substitutions.length} SQL-template message substitutions`);
  }
  if (results.length !== expected || new Set(locations).size !== expected || JSON.stringify(locations) !== JSON.stringify(SQL_TEMPLATE_LIVE_LOCATIONS)) {
    throw new Error(`${label}: expected exactly ${expected} SQL-template findings at ${expected} frozen locations; received ${results.length}/${new Set(locations).size}`);
  }
  expect(raw.match(/\$1 placeholders/g)).toHaveLength(expected);
  expect(raw).not.toContain("imp placeholders");
  expect(raw).not.toContain("// placeholders");

  const findings = parseSemgrepFindings({ ...output, results });
  for (const finding of findings) {
    expect(finding.title).toContain(SQL_TEMPLATE_LITERAL);
    expect(finding.evidence).toContain(SQL_TEMPLATE_LITERAL);
    expect(finding.impact).toContain(SQL_TEMPLATE_LITERAL);
    expect(JSON.stringify(finding)).not.toContain("imp placeholders");
    expect(JSON.stringify(finding)).not.toContain("// placeholders");
  }
}

function runSemgrep173(config: string): { raw: string; output: SemgrepOutput } {
  const binary = execFileSync("/usr/bin/env", ["sh", "-c", "command -v semgrep"], { encoding: "utf8" }).trim();
  expect(execFileSync(binary, ["--version"], { encoding: "utf8" }).trim()).toBe("1.173.0");
  const raw = execFileSync(binary, [
    "scan", "--json", "--metrics=off", "--disable-version-check", "--timeout", "0", "--jobs", "1",
    "--no-git-ignore", "--config", config, CALIBRATION_ROOT,
  ], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { raw, output: JSON.parse(raw) as SemgrepOutput };
}

describe("Semgrep 1.173 SQL-template message identity (#1954)", () => {
  it("freezes the exact 22-location stale-duplicate lineage receipt", () => {
    expect(SQL_TEMPLATE_DUPLICATE_LINEAGE.rows).toHaveLength(22);
    expect(new Set(SQL_TEMPLATE_DUPLICATE_LINEAGE.rows.map(([location]) => location)).size).toBe(22);
    expect(createHash("sha256").update(JSON.stringify(SQL_TEMPLATE_DUPLICATE_LINEAGE)).digest("hex"))
      .toBe(SQL_TEMPLATE_DUPLICATE_LINEAGE_SHA256);
  });

  it("keeps generated finding and report messages literal at all 24 locations", () => {
    const findings = JSON.parse(readFileSync(join(REPO_ROOT, "dry-run/findings.json"), "utf8")) as Array<Record<string, unknown>>;
    const report = JSON.parse(readFileSync(join(REPO_ROOT, "dry-run/findings-report.json"), "utf8")) as { findings: Array<Record<string, unknown>> };
    const assertArtifact = (rows: Array<Record<string, unknown>>, label: string): void => {
      const sqlRows = rows.filter((row) => row.taxonomy === SQL_TEMPLATE_TAXONOMY);
      expect(sqlRows, label).toHaveLength(24);
      expect(new Set(sqlRows.map((row) => row.location)), label).toEqual(new Set(SQL_TEMPLATE_LIVE_LOCATIONS));
      for (const row of sqlRows) {
        expect(JSON.stringify(row), label).toContain(SQL_TEMPLATE_LITERAL);
        expect(JSON.stringify(row), label).not.toContain("imp placeholders");
        expect(JSON.stringify(row), label).not.toContain("// placeholders");
      }
    };
    assertArtifact(findings, "findings");
    assertArtifact(report.findings, "report");
    expect(report.findings).toEqual(findings);
  });

  describe.runIf(process.env.HARVEY_SEMGREP_LIVE_TESTS === "1")("live binary controls", () => {
    it("preserves the literal message in the base family and all-local monolith", () => {
      for (const [label, config] of [["base family", join(SEMGREP_RULE_ROOT, "base.yml")], ["all-local monolith", SEMGREP_RULE_ROOT]] as const) {
        const { raw, output } = runSemgrep173(config);
        assertSqlTemplateMessages(output, raw, label);
      }
    });

    it("fails exactly 22 rows when the request-source capture is physically restored", () => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-sql-message-red-"));
      try {
        const source = readFileSync(join(SEMGREP_RULE_ROOT, "base.yml"), "utf8");
        const reverted = source.replace(
          "regex: ^_?(?:req|request|nextReq|nextRequest|httpReq|incoming)$",
          "regex: ^_?(req|request|nextReq|nextRequest|httpReq|incoming)$",
        );
        expect(reverted).not.toBe(source);
        const config = join(dir, "base.yml");
        writeFileSync(config, reverted);
        const { raw, output } = runSemgrep173(config);
        expect(() => assertSqlTemplateMessages(output, raw, "physical unescaped reversion"))
          .toThrow("physical unescaped reversion: 22 SQL-template message substitutions");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it("fails closed when one surviving SQL-template result is deleted", () => {
      const { raw, output } = runSemgrep173(join(SEMGREP_RULE_ROOT, "base.yml"));
      const deleted = { ...output, results: (output.results ?? []).filter((result) => result !== sqlTemplateResults(output)[0]) };
      expect(() => assertSqlTemplateMessages(deleted, raw, "physical survivor deletion"))
        .toThrow("physical survivor deletion: expected exactly 24 SQL-template findings at 24 frozen locations; received 23/23");
    });
  });

  // GitLab #2154: the live controls run in no merge-request pipeline, so `pnpm semgrep-live-controls` is
  // the one command that runs every one of them; a live-gated file it does not list is never run by it.
  it("lists every live-gated Semgrep test file in pnpm semgrep-live-controls", () => {
    const script = (JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> })
      .scripts["semgrep-live-controls"] ?? "";
    expect(script.startsWith("HARVEY_SEMGREP_LIVE_TESTS=1 vitest run ")).toBe(true);
    const listed = script.split(" ").filter((word) => word.endsWith(".test.ts")).sort();
    const gated = readRecursiveSafe(join(REPO_ROOT, "src"))
      .filter((file) => file.endsWith(".test.ts"))
      .map((file) => `src/${file.replaceAll("\\", "/")}`)
      .filter((file) => readFileSync(join(REPO_ROOT, file), "utf8").includes("process.env.HARVEY_SEMGREP_LIVE_TESTS"))
      .sort();
    expect(gated.length).toBeGreaterThan(0);
    expect(listed).toEqual(gated);
  });
});

// Every case below feeds parseSemgrepFindings a REAL captured record (see CORPUS above), except the
// two labelled synthetic negative-controls whose shapes no real rule emits (PROVENANCE.md).
describe("parseSemgrepFindings", () => {
  it("tags a real ERROR+HIGH non-audit rule (harvey-service-role-in-client) as high precision", () => {
    const findings = parseSemgrepFindings({ results: [captured("harvey-service-role-in-client")] });
    expect(findings[0]?.precisionTier).toBe("high");
    expect(findings[0]?.severity).toBe("Critical"); // harveySeverity override, as the real rule ships it
  });

  it("routes a real .audit. rule to review even at ERROR+HIGH (code-string-concat) — audit rules are excluded from the trusted count", () => {
    const audit = captured("audit.code-string-concat.code-string-concat");
    expect(audit.extra?.severity).toBe("ERROR"); // guard: the routing is only meaningful because this really is ERROR+HIGH
    expect(audit.extra?.metadata?.confidence).toBe("HIGH");
    expect(parseSemgrepFindings({ results: [audit] })[0]?.precisionTier).toBe("review");
  });

  it("routes a real WARNING/MEDIUM rule (harvey-open-redirect) to review", () => {
    const findings = parseSemgrepFindings({ results: [captured("harvey-open-redirect")] });
    expect(findings[0]?.precisionTier).toBe("review");
    expect(findings[0]?.severity).toBe("Medium");
  });

  it("#455: threads a real registry rule's cwe/owasp arrays onto the finding (cors-misconfiguration)", () => {
    const findings = parseSemgrepFindings({ results: [captured("cors-misconfiguration.cors-misconfiguration")] });
    expect(findings[0]?.cwe).toEqual(["CWE-346: Origin Validation Error"]);
    expect(findings[0]?.owasp).toEqual(["A07:2021 - Identification and Authentication Failures", "A07:2025 - Authentication Failures"]);
  });

  // Synthetic negative-control: MEASURED 2026-07-26, every rule across the six packs Harvey loads
  // ships cwe, so a no-cwe match cannot be captured (PROVENANCE.md). The parser must still add
  // neither field when the metadata omits it — the shape a future cwe-less rule would produce.
  it("#455: a finding whose rule carries no cwe/owasp metadata gets neither field — never invented", () => {
    const output: SemgrepOutput = {
      results: [{ check_id: "harvey-no-cwe-synthetic", path: "app/x.ts", extra: { message: "m", severity: "ERROR", metadata: { confidence: "HIGH" } } }],
    };
    const findings = parseSemgrepFindings(output);
    expect(findings[0]?.cwe).toBeUndefined();
    expect(findings[0]?.owasp).toBeUndefined();
  });

  it("#996: routes a real workflow-file finding (run-shell-injection) to the CI/CD pipeline category with the routing reason", () => {
    const shell = captured("run-shell-injection.run-shell-injection");
    expect(shell.path).toContain(".github/workflows/"); // guard: the routing keys on this path
    const f = parseSemgrepFindings({ results: [shell] })[0];
    expect(f?.category).toBe(CI_PIPELINE_CATEGORY);
    expect(f?.severity).toBe("High"); // ERROR kept — the section is non-grading, the finding is not softened
    expect(f?.precisionTier).toBe("high"); // ERROR+HIGH still reaches the free report
    expect(f?.impact).toContain("outside the app-hygiene grade");
  });

  // GitLab #1715: 13 of 13 High harvey-lib-path-traversal rows on Langfuse @ 0ca8994 sat in dev and
  // seed scripts. Each twin differs by the one fact the routing keys on.
  it("#1715: lowers a path-traversal row in non-shipping code that starts no server, and keeps every twin", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const write = (rel: string, text: string): string => {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), text);
        return join(scope, rel);
      };
      const fn = "export function load(p) { return fs.readFileSync(p); }\n";
      const server = 'http.createServer((req, res) => { fs.readFile("./" + req.url, (e, d) => res.end(d)); });\n';
      const hit = (path: string, rule = "src.scan.rules.semgrep.harvey-lib-path-traversal"): SemgrepResult => ({
        check_id: rule, path, start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
        extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
      });
      const [script, seeder, request, served, shipping, otherRule, unreadable] = parseSemgrepFindings({ results: [
        hit(write("web/scripts/build-worker.mjs", fn)),
        hit(write("packages/shared/scripts/seeder/seed-postgres.ts", fn), "src.scan.rules.semgrep.harvey-path-traversal"),
        hit(write(".agents/skills/x/scripts/validate.mjs", fn)),
        hit(write(".claude/hooks/claude-http-file-server.mjs", server)),
        hit(write("lib/lib-file-reader.js", fn)),
        hit(write("web/scripts/other.mjs", fn), "src.scan.rules.semgrep.harvey-command-injection"),
        hit(join(scope, "web/scripts/missing.mjs")),
      ] });
      for (const f of [script, seeder, request]) {
        expect(f?.severity, f?.location).toBe("Low");
        expect(f?.precisionTier, f?.location).toBe("review");
        expect(f?.impact, f?.location).toContain("Reported at Low (GitLab #1715)");
      }
      for (const f of [served, shipping, otherRule, unreadable]) {
        expect(f?.severity, f?.location).toBe("High");
        expect(f?.impact, f?.location).not.toContain("GitLab #1715");
      }
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // GitLab #1715 fix round: a file-routed handler never calls createServer or listen, so a `docs`,
  // `examples`, `seed` or `samples` segment inside a route tree must not lower it. These four shapes
  // dropped to Low on the first version of the downgrade.
  it("#1715: a path-traversal row in a framework route tree keeps its severity whatever segment the route has", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const route = 'import { readFileSync } from "node:fs";\nexport default function Page({ params }) { return readFileSync(`content/${params.slug}.mdx`, "utf8"); }\n';
      const rows = ["app/docs/[slug]/page.tsx", "app/api/seed/route.ts", "pages/api/examples/download.ts", "src/app/[group]/samples/[f]/route.ts", "apps/web/server/api/fixtures/[f].ts"].map((rel) => {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), route);
        return {
          check_id: "src.scan.rules.semgrep.harvey-path-traversal", path: join(scope, rel), start: { line: 2, col: 1 }, end: { line: 2, col: 9 },
          extra: { message: "Request input is joined into a filesystem path", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
        } satisfies SemgrepResult;
      });
      for (const f of parseSemgrepFindings({ results: rows })) {
        expect(f.severity, f.location).toBe("High");
        expect(f.impact, f.location).not.toContain("GitLab #1715");
      }
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // GitLab #1844: the folder name alone does not decide it. Each kept row is a request entry mounted by code;
  // each twin differs by the one fact the routing keys on and stays Low.
  it("#1844: keeps a path-traversal row in a code-mounted handler at the rule's severity, with the reason", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const write = (rel: string, text: string): string => {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), text);
        return join(scope, rel);
      };
      const fn = "export function load(p) { return fs.readFileSync(p); }\n";
      const mount = 'import express from "express";\nexport const docsRouter = express.Router();\ndocsRouter.get("/docs/:slug", (req, res) => res.send(fs.readFileSync(req.params.slug)));\n';
      const lambda = "export const handler = async (event) => fs.readFileSync(event.pathParameters.slug);\n";
      const hit = (path: string): SemgrepResult => ({
        check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path, start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
        extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
      });
      const kept = parseSemgrepFindings({ results: [
        hit(write("src/server/docs/handler.ts", fn)),
        hit(write("lambda/docs/handler.ts", fn)),
        hit(write("src/handlers/examples/download.ts", fn)),
        hit(write("scripts/docs-preview.mjs", mount)),
        hit(write("examples/lambda-docs/index.mjs", lambda)),
        // A receiver with any name, when the first argument is a route path and a handler follows.
        hit(write("scripts/preview-any-receiver.mjs", 'export const p = express.Router();\np.get("/docs/:slug", (req, res) => res.json(fs.readFileSync(req.params.slug)));\n')),
      ] });
      for (const f of kept) {
        expect(f.severity, f.location).toBe("High");
        expect(f.impact, f.location).toContain("Kept at the rule's severity (GitLab #1844)");
        expect(f.impact, f.location).not.toContain("Reported at Low");
      }
      expect(kept[0]?.impact).toContain("handler tree that is mounted by code");
      expect(kept[3]?.impact).toContain("registers a route on an app or router, or exports a serverless handler");
      const lowered = parseSemgrepFindings({ results: [
        hit(write("src/server/test/fixtures/handler.ts", fn)),
        hit(write("lambda/docs/handler.test.ts", fn)),
        hit(write("scripts/docs-build.mjs", fn)),
        hit(write("scripts/__tests__/preview.mjs", mount)),
        hit(write("examples/lambda-docs/notes.mjs", "export const handlerName = 'x';\n" + fn)),
        // A lookup keyed by a path, with no handler argument, is not a route registration.
        hit(write("scripts/cache-read.mjs", 'const index = cache.get("/docs/index");\n' + fn)),
        // MR !287 round 2, 287-R1-2: outbound HTTP client calls pass an object or a value after the path, not a
        // handler; a yargs command module exports `handler` taking argv; neither takes requests.
        hit(write("scripts/fetch-docs.mjs", 'const api = axios.create({ baseURL: "https://cms" });\nexport const pull = (file) => api.get("/v1/docs", { params: { file } });\n' + fn)),
        hit(write("scripts/post.mjs", 'export const push = (body) => client.post("/v1/export", body);\n' + fn)),
        hit(write("scripts/commands/sync.js", 'exports.command = "sync <file>";\nexports.handler = (argv) => fs.readFileSync(argv.file);\n')),
        hit(write("scripts/commands/plain-handler.js", "exports.handler = (argv) => fs.readFileSync(argv.file);\n")),
        // The `exports.command` export decides, whatever the handler's parameter is called.
        hit(write("scripts/commands/request-named.js", 'exports.command = "fetch <file>";\nexports.handler = (request) => fs.readFileSync(request.file);\n')),
      ] });
      for (const f of lowered) {
        expect(f.severity, f.location).toBe("Low");
        expect(f.impact, f.location).toContain("Reported at Low (GitLab #1715)");
      }
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // GitLab #2099 (from !287 287-R2-2): request entries the narrowed recognisers missed. A router is told from an
  // HTTP client by what the file creates; a serverless handler by exporting a function of any parameter shape, or
  // a call wrapping one, unless it takes `argv` or the file exports `command`.
  it("#2099: keeps named-handler routers, Fastify option routes and wrapped or destructured Lambda handlers at the rule's severity", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const write = (rel: string, text: string): string => {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), text);
        return join(scope, rel);
      };
      const read = "function serveDoc(req, res) { res.send(fs.readFileSync(req.params.slug)); }\n";
      const hit = (path: string): SemgrepResult => ({
        check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path, start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
        extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
      });
      const kept = {
        namedHandler: write("scripts/preview-named.mjs", `import express from "express";\nexport const docsPreview = express.Router();\ndocsPreview.get("/docs/:slug", serveDoc);\n${read}`),
        namedWithMiddleware: write("scripts/preview-middleware.mjs", `import { Router } from "express";\nexport const docsPreview = Router();\ndocsPreview.get("/docs/:slug", requireAuth, serveDoc);\n${read}`),
        fastifyOptions: write("scripts/fastify-docs.mjs", `export default async function docs(fastify, opts) {\n  fastify.get("/docs/:slug", { schema }, serveDoc);\n}\n${read}`),
        fastifyInstance: write("scripts/fastify-app.mjs", `import Fastify from "fastify";\nconst api = Fastify();\napi.get("/docs/:slug", { schema }, serveDoc);\n${read}`),
        honoNamed: write("scripts/hono-docs.mjs", `import { Hono } from "hono";\nexport const docs = new Hono();\ndocs.get("/docs/:slug", serveDoc);\n${read}`),
        destructuredLambda: write("scripts/lambda-destructured.mjs", "export const handler = async ({ pathParameters }) => fs.readFileSync(pathParameters.slug);\n"),
        shortParamLambda: write("scripts/lambda-e.mjs", "export const handler = async (e) => fs.readFileSync(e.pathParameters.slug);\n"),
        middyLambda: write("scripts/lambda-middy.mjs", "const base = async (event) => fs.readFileSync(event.pathParameters.slug);\nexport const handler = middy(base).use(jsonBodyParser());\n"),
        exportsFunction: write("scripts/lambda-exports.js", "exports.handler = function (evt, context) { return fs.readFileSync(evt.pathParameters.slug); };\n"),
      };
      const rows = parseSemgrepFindings({ results: Object.values(kept).map(hit) });
      Object.keys(kept).forEach((name, i) => {
        expect(rows[i]?.severity, name).toBe("High");
        expect(rows[i]?.impact, name).toContain("Kept at the rule's severity (GitLab #1844)");
      });
      const lowered = {
        callbackClient: write("scripts/callback-client.mjs", `export function pull(file) {\n  api.get("/v1/docs", (err, data) => fs.writeFileSync(file, data));\n}\n`),
        callbackClientError: write("scripts/callback-client-error.mjs", `export function pull(file) {\n  client.get("/v1/docs", function (error, data) { fs.writeFileSync(file, data); });\n}\n`),
        clientWithNamedCallback: write("scripts/client-named.mjs", `const api = axios.create({ baseURL: "https://cms" });\nexport const pull = () => api.get("/v1/docs", onDone);\n${read}`),
        yargsPlain: write("scripts/commands/plain.js", "exports.handler = (argv) => fs.readFileSync(argv.file);\n"),
        yargsAsync: write("scripts/commands/async.mjs", "export const handler = async (argv) => fs.readFileSync(argv.file);\n"),
      };
      const low = parseSemgrepFindings({ results: Object.values(lowered).map(hit) });
      Object.keys(lowered).forEach((name, i) => {
        expect(low[i]?.severity, name).toBe("Low");
        expect(low[i]?.impact, name).toContain("Reported at Low (GitLab #1715)");
      });
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // GitLab #2099 hostile-input rows for the router, route-call and handler patterns: three sizes of each shape, the
  // largest at most 8x the smallest plus a 250 ms floor, so host load scales every size alike.
  it("#2099: reads the router, route-call and handler patterns in linear time (hostile input)", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const shapes: Record<string, (n: number) => string> = {
        handlerChain: (n) => `export const handler = ${"a.".repeat(n)}\n`,
        routeCallNoComma: (n) => `const r = Router();\nr.get("/${"x".repeat(n)}"\n`,
        fastifyParens: (n) => `${"(".repeat(n)}fastify\n`,
        handlerTypeRun: (n) => `export const handler: ${"A".repeat(n)}\n`,
      };
      for (const [name, shape] of Object.entries(shapes)) {
        const runs = [20_000, 40_000, 80_000].map((size) => {
          const rel = `scripts/hostile-2099-${name}-${size}.mjs`;
          mkdirSync(join(scope, "scripts"), { recursive: true });
          writeFileSync(join(scope, rel), `export function load(p) { return fs.readFileSync(p); }\n${shape(size)}`);
          const result = {
            check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path: join(scope, rel), start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
            extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
          } satisfies SemgrepResult;
          const started = performance.now();
          parseSemgrepFindings({ results: [result] });
          return performance.now() - started;
        });
        expect(runs[2]! <= 8 * runs[0]! + 250, `${name}: ${runs.map((ms) => `${ms.toFixed(0)} ms`).join(", ")}`).toBe(true);
      }
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // MR !287 fix round 2 (287-S1-1(b)): the route-registration pattern runs over client source. A long `a$a$...` run
  // made the round-1 pattern's leading `\b[\w$]*` backtrack quadratically. Three sizes; the largest may take at most
  // 8x the smallest plus a 250 ms floor (the unfixed pattern grows 16x), so host load scales every size alike.
  it("#1844: reads a path-traversal row's file in linear time however long its identifier runs are (287-S1-1(b))", () => {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const runs = [20_000, 40_000, 80_000].map((pairs) => {
        const rel = `scripts/hostile-${pairs}.mjs`;
        mkdirSync(join(scope, "scripts"), { recursive: true });
        writeFileSync(join(scope, rel), `export function load(p) { return fs.readFileSync(p); }\nconst x = ${"a$".repeat(pairs)};\n`);
        const result = {
          check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path: join(scope, rel), start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
          extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
        } satisfies SemgrepResult;
        const started = performance.now();
        const [finding] = parseSemgrepFindings({ results: [result] });
        return { severity: finding?.severity, ms: performance.now() - started };
      });
      expect(runs.map((run) => run.severity)).toEqual(["Low", "Low", "Low"]);
      expect(runs[2]!.ms <= 8 * runs[0]!.ms + 250, runs.map((run) => `${run.ms.toFixed(0)} ms`).join(", ")).toBe(true);
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  // GitLab #1844: the import-graph arm, through parseSemgrepFindings as the mechanical registry calls it. Every
  // file is written to disk (an unreadable one would read as a server), and the graph is the scan-relative map
  // the mechanical context builds.
  function graphScan(files: Record<string, string>, edges: Record<string, string[]>, hits: string[]): { findings: Finding[]; withoutGraph: Finding[]; walks: number } {
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), text);
      }
      const results = hits.map((rel) => ({
        check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path: join(scope, rel), start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
        extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
      }) satisfies SemgrepResult);
      const sources = Object.entries(files).map(([path, text]) => ({ path, text }));
      let walks = 0;
      const graph = { scanDir: scope, sources, importGraph: () => { walks += 1; return new Map(Object.entries(edges)); } };
      const findings = parseSemgrepFindings({ results }, graph);
      return { findings, withoutGraph: parseSemgrepFindings({ results }), walks };
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  }
  const readsItsArgument = "export function readDoc(p) { return fs.readFileSync(p); }\n";

  it("#1844: keeps a tooling-named file a shipping module imports, and says the graph was read when it lowers one", () => {
    const { findings: [imported, tool], withoutGraph, walks } = graphScan(
      { "app/api/docs/route.ts": 'import { readDoc } from "../../../src/lib/scripts/read-doc";\n', "src/lib/scripts/read-doc.ts": readsItsArgument, "scripts/render-docs.mjs": readsItsArgument },
      { "app/api/docs/route.ts": ["src/lib/scripts/read-doc.ts"] },
      ["src/lib/scripts/read-doc.ts", "scripts/render-docs.mjs"],
    );
    expect(walks, "the graph is built once for every row that asks").toBe(1);
    expect(imported?.severity).toBe("High");
    expect(imported?.impact).toContain("is imported by the shipping module app/api/docs/route.ts");
    expect(tool?.severity).toBe("Low");
    expect(tool?.impact).toContain("Reported at Low (GitLab #1715, GitLab #1844)");
    expect(tool?.impact).toContain("no shipping module of the scan imports it");
    // MR !287 round 3 (287-R2-2): the text says what the scan looked for, never that the file mounts no route.
    expect(tool?.impact).toContain("no route registration and no serverless handler export that it recognises in this file");
    expect(tool?.impact).toContain("treat it at the rule's own severity");
    expect(tool?.impact).not.toMatch(/mounts no route|exports no serverless handler/);
    // Without the graph the old wording stays, which does not claim the imports were read.
    expect(withoutGraph.map((f) => f.severity)).toEqual(["Low", "Low"]);
    expect(withoutGraph[1]?.impact).not.toContain("no shipping module of the scan imports it");
  });

  it("#1844: walks the import graph from shipping modules and request entries only, transitively", () => {
    const files = {
      "app/api/docs/route.ts": "", "src/lib/scripts/read-doc.ts": "", "scripts/util.mjs": readsItsArgument,
      "scripts/build.mjs": readsItsArgument, "src/lib/x.ts": "",
      "test/docs.test.ts": "", "scripts/helper.mjs": readsItsArgument,
      "next.config.js": "", "scripts/cfg.mjs": readsItsArgument,
      "docs/preview-server.ts": "server.listen(3000);\n", "docs/preview-helper.ts": readsItsArgument,
      "scripts/mount.mjs": 'router.get("/x", h);\n', "scripts/mount-impl.mjs": readsItsArgument,
      // MR !287 round 2, 287-R1-2: test-runner setup and support files are test code, never shipping roots.
      "vitest.setup.ts": "", "jest.setup.js": "", "src/setupTests.ts": "", "cypress/support/e2e.ts": "",
      // MR !287 round 3, 287-R1-2: a test word with setup or teardown in the name, or a test-framework import.
      "src/test-setup.ts": "", "playwright/global-setup.ts": "", "jest-setup.ts": "", "vitest.global-setup.ts": "",
      "src/test.ts": 'import { beforeAll } from "vitest";\n', "src/setup-tests.ts": "",
      "scripts/nx-helper.mjs": readsItsArgument, "scripts/pw-helper.mjs": readsItsArgument, "scripts/js-helper.mjs": readsItsArgument,
      "scripts/vg-helper.mjs": readsItsArgument, "scripts/ng-helper.mjs": readsItsArgument, "scripts/st-helper.mjs": readsItsArgument,
      "scripts/vitest-helper.mjs": readsItsArgument, "scripts/jest-helper.mjs": readsItsArgument,
      "scripts/cra-helper.mjs": readsItsArgument, "scripts/cypress-helper.mjs": readsItsArgument,
    };
    const edges = {
      "app/api/docs/route.ts": ["src/lib/scripts/read-doc.ts"], "src/lib/scripts/read-doc.ts": ["scripts/util.mjs"],
      "scripts/build.mjs": ["src/lib/x.ts"], "test/docs.test.ts": ["scripts/helper.mjs"], "next.config.js": ["scripts/cfg.mjs"],
      "docs/preview-server.ts": ["docs/preview-helper.ts"], "scripts/mount.mjs": ["scripts/mount-impl.mjs"],
      "vitest.setup.ts": ["scripts/vitest-helper.mjs"], "jest.setup.js": ["scripts/jest-helper.mjs"],
      "src/setupTests.ts": ["scripts/cra-helper.mjs"], "cypress/support/e2e.ts": ["scripts/cypress-helper.mjs"],
      "src/test-setup.ts": ["scripts/nx-helper.mjs"], "playwright/global-setup.ts": ["scripts/pw-helper.mjs"], "jest-setup.ts": ["scripts/js-helper.mjs"],
      "vitest.global-setup.ts": ["scripts/vg-helper.mjs"], "src/test.ts": ["scripts/ng-helper.mjs"], "src/setup-tests.ts": ["scripts/st-helper.mjs"],
    };
    const setupHelpers = ["scripts/vitest-helper.mjs", "scripts/jest-helper.mjs", "scripts/cra-helper.mjs", "scripts/cypress-helper.mjs", "scripts/nx-helper.mjs", "scripts/pw-helper.mjs", "scripts/js-helper.mjs", "scripts/vg-helper.mjs", "scripts/ng-helper.mjs", "scripts/st-helper.mjs"];
    const hits = ["scripts/util.mjs", "docs/preview-helper.ts", "scripts/mount-impl.mjs", "scripts/build.mjs", "scripts/helper.mjs", "scripts/cfg.mjs", ...setupHelpers];
    const { findings } = graphScan(files, edges, hits);
    const at = (rel: string): Finding | undefined => findings[hits.indexOf(rel)];
    expect(at("scripts/util.mjs")?.impact).toContain("is imported by the shipping module app/api/docs/route.ts");
    expect(at("docs/preview-helper.ts")?.impact).toContain("is imported by the shipping module docs/preview-server.ts");
    expect(at("scripts/mount-impl.mjs")?.impact).toContain("is imported by the shipping module scripts/mount.mjs");
    for (const rel of ["scripts/util.mjs", "docs/preview-helper.ts", "scripts/mount-impl.mjs"]) expect(at(rel)?.severity, rel).toBe("High");
    // A dev tool that imports shipping code does not ship; neither does what a test or a build config imports.
    for (const rel of ["scripts/build.mjs", "scripts/helper.mjs", "scripts/cfg.mjs", ...setupHelpers]) expect(at(rel)?.severity, rel).toBe("Low");
  });

  // MR !287 round 3 (287-R1-2), hostile-input row for the test-root patterns: every shipping-path source is read
  // by them, so a long run of near-matches (`from "vites`, a long setup-ish name) must cost linear time.
  it("#1844: reads test-framework imports and setup names in linear time (287-R1-2 hostile input)", () => {
    const runs = [20_000, 40_000, 80_000].map((pairs) => {
      const started = performance.now();
      const { findings } = graphScan(
        { [`app/${"globalsetupteardown".repeat(10)}.ts`]: 'from "vites import "jes require("cypres '.repeat(pairs), "scripts/h.mjs": readsItsArgument },
        {},
        ["scripts/h.mjs"],
      );
      return { severity: findings[0]?.severity, ms: performance.now() - started };
    });
    expect(runs.map((run) => run.severity)).toEqual(["Low", "Low", "Low"]);
    expect(runs[2]!.ms <= 8 * runs[0]!.ms + 250, runs.map((run) => `${run.ms.toFixed(0)} ms`).join(", ")).toBe(true);
  });

  // MR !260 round 2 (260-S2-1, 260-R2-3): the path-traversal rules keep main's rule, so no path reads
  // lower than it did before GitLab #1871. The union of the reviewers' probe paths (rounds 1 and 2),
  // each asserted against main's expression, so an edit that lowers any of them fails here.
  it("path traversal keeps main's rule on every reviewer probe path: Low only off a route tree", () => {
    const MAIN_ROUTE_TREE = /(^|\/)(app|pages|routes|api|functions)\//;
    const paths = [
      "app/scripts/route.ts", "apps/api/app/scripts/route.ts", "apps/api/app/seed/route.ts", "functions/app/scripts/route.ts", "app/api/email/test/route.ts", "app/docs/middleware.ts",
      "app/reports/[id]/route.test.ts", "apps/web/src/app/api/private/[...route]/route.test.ts", "app/api/__tests__/fixtures.ts", "app/src/test/java/com/acme/ApiClientTest.java",
      "pages/api/reports.test.ts", "pages/api/examples/download.ts", "apps/api/v1/pages/api/seed/[id].ts", "packages/site/apps/web/pages/docs/x.tsx",
      "app/routes/api.test.ts", "app/routes/admin.test.tsx", "app/routes/files.spec.$name.tsx", "app/routes/docs/$slug.tsx", "app/routes/docs/index.tsx",
      "src/routes/foo.test.ts", "src/routes/__fixtures__/token.ts", "src/routes/api/example/deploy.ts", "server/api/files.test.ts", "server/routes/users.test.js", "server/api/test/helpers.ts",
      "api/seed/run.ts", "api/examples/download.ts", "api/docs/[slug].ts", "api/tests/conftest.py", "functions/api/docs/[slug].ts", "functions/docs/[[path]].ts", "functions/test/helpers.js",
      "apps/api/src/app/endpoints/benchmarks/benchmarks.controller.ts", "apps/api/src/services/benchmark/benchmark.service.ts", "netlify/functions/scripts/index.ts",
      ".github/scripts/release.mjs", "deploy/test/fixtures/fake.mjs", "test/fixtures/app/scripts/route.ts", "web/scripts/build-worker.mjs", "lib/lib-file-reader.js",
    ];
    const scope = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    try {
      const fn = "export function load(p) { return fs.readFileSync(p); }\n";
      const findings = parseSemgrepFindings({ results: paths.map((rel) => {
        mkdirSync(join(scope, rel, ".."), { recursive: true });
        writeFileSync(join(scope, rel), fn);
        return {
          check_id: "src.scan.rules.semgrep.harvey-lib-path-traversal", path: join(scope, rel), start: { line: 1, col: 1 }, end: { line: 1, col: 9 },
          extra: { message: "A library entry-point parameter reaches a filesystem read", severity: "WARNING", metadata: { confidence: "MEDIUM", harveySeverity: "High" } },
        } satisfies SemgrepResult;
      }) });
      paths.forEach((rel, i) => {
        const mainLowers = isNonShippingPath(rel) && !MAIN_ROUTE_TREE.test(rel);
        expect(findings[i]?.severity, rel).toBe(mainLowers ? "Low" : "High");
      });
      // The reviewers' named regressions read the rule's severity again (round 2), and the R1-7 flat-routes cases stay.
      for (const rel of ["api/seed/run.ts", "api/docs/[slug].ts", "src/routes/api/example/deploy.ts", "app/routes/docs/$slug.tsx", "apps/api/app/seed/route.ts", "apps/api/v1/pages/api/seed/[id].ts", "apps/api/src/app/endpoints/benchmarks/benchmarks.controller.ts", "app/routes/api.test.ts"]) {
        expect(findings[paths.indexOf(rel)]?.severity, rel).toBe("High");
      }
    } finally {
      rmSync(scope, { recursive: true, force: true });
    }
  });

  it("#996: a real non-workflow finding (harvey-permissive-cors) keeps the app category untouched", () => {
    expect(parseSemgrepFindings({ results: [captured("harvey-permissive-cors")] })[0]?.category).toBe("Next.js/web footgun");
  });

  it("#996: a real rule's metadata.harveyTaxonomy overrides the path-prefixed check_id (harvey-permissive-cors-bare)", () => {
    const bare = captured("harvey-permissive-cors-bare");
    expect(bare.extra?.metadata?.harveyTaxonomy).toBe(CORS_BARE_WILDCARD_TAXONOMY); // guard: the real rule still declares it
    const f = parseSemgrepFindings({ results: [bare] })[0];
    expect(f?.taxonomy).toBe(CORS_BARE_WILDCARD_TAXONOMY);
    expect(f?.severity).toBe("Low");
    expect(f?.precisionTier).toBe("high");
  });

  it("#976: normalizes a real registry rule's bare-STRING cwe/owasp to an array (bypass-tls-verification ships both as strings)", () => {
    const tls = captured("bypass-tls-verification.bypass-tls-verification");
    expect(typeof tls.extra?.metadata?.cwe).toBe("string"); // guard: this is the real bare-string carrier a string once reached .cwe.map() from (#976)
    const findings = parseSemgrepFindings({ results: [tls] });
    expect(findings[0]?.cwe).toEqual(["CWE-319: Cleartext Transmission of Sensitive Information"]);
    expect(findings[0]?.owasp).toEqual(["A03:2017 - Sensitive Data Exposure"]);
  });

  // #1077: dropping metadata.references left a real deliverable's findings carrying the identical
  // generic placeholder one line after the rule's own guidance was discarded. npm-missing-minimum-
  // release-age is a real registry rule that ships references + source.
  it("#1077: composes the fix from a real rule's own references + source, instead of the generic placeholder", () => {
    const [finding] = parseSemgrepFindings({ results: [captured("npm-missing-minimum-release-age.npm-missing-minimum-release-age")] });
    expect(finding?.references).toEqual([
      "https://github.blog/changelog/2026-02-18-npm-bulk-trusted-publishing-config-and-script-security-now-generally-available/",
      "https://github.com/npm/cli/pull/8965",
    ]);
    expect(finding?.fix).toContain("https://github.blog/changelog/2026-02-18-npm-bulk-trusted-publishing-config-and-script-security-now-generally-available/");
    expect(finding?.fix).toContain("https://semgrep.dev/r/package_managers.npm.npm-missing-minimum-release-age");
    expect(finding?.fix).not.toBe("Review the matched code path against the rule's remediation guidance.");
  });

  it("#1077: a real rule with no references/source (harvey-open-redirect, like every harvey-* rule today) keeps the generic placeholder fix", () => {
    const [finding] = parseSemgrepFindings({ results: [captured("harvey-open-redirect")] });
    expect(finding?.references).toBeUndefined();
    expect(finding?.fix).toBe("Review the matched code path against the rule's remediation guidance.");
  });

  // Synthetic negative-control: no rule across the six packs emits a bare-STRING references value
  // (bare-string cwe/owasp DO occur — see the #976 case above — bare-string references does not,
  // MEASURED 2026-07-26, PROVENANCE.md). The parser must still normalize it, same as cwe/owasp.
  it("#1077: a bare-STRING references value normalizes to an array, same as cwe/owasp (#976)", () => {
    const output: SemgrepOutput = {
      results: [
        {
          check_id: "some.rule.synthetic-bare-references",
          path: "app/x.ts",
          // eslint-disable-next-line @typescript-eslint/no-explicit-any -- proving the runtime shape the JSON type admits, which no captured rule exercises
          extra: { message: "m", severity: "ERROR", metadata: { references: "https://example.com/one-link" } as any },
        },
      ],
    };
    const [finding] = parseSemgrepFindings(output);
    expect(finding?.references).toEqual(["https://example.com/one-link"]);
    expect(finding?.fix).toContain("https://example.com/one-link");
  });
});

// #1517: parseSemgrepFindings folds harvey-jsx-prop-allowlist-admits-type into
// harvey-jsx-prop-spread-injection where both match ONE <input> element. The spans below are
// synthetic but shaped exactly as semgrep 1.164.0 emits them for these rules (focus on the spread's
// value; line/col 1-based, offset a 0-based UTF-8 byte offset; MEASURED 2026-10-23 on the #1517
// verifier's h01-sameline.tsx), computed from the source written here so they track it.
describe("parseSemgrepFindings folds a subsumed prop-spread finding per element (#1517)", () => {
  const INJECTION = "src.scan.rules.semgrep.harvey-jsx-prop-spread-injection";
  const ADMITS_TYPE = "src.scan.rules.semgrep.harvey-jsx-prop-allowlist-admits-type";
  const NOTE = "harvey-jsx-prop-allowlist-admits-type also matched";
  const SOURCE = [
    "export function SameLineTwoElements() {",
    "  return <div><input {...raw} /><input {...safe} /></div>;",
    "}",
    "export function MultiLineOneElement() {",
    "  return (",
    "    <input",
    "      {...safe}",
    '      title="a > b"',
    "      onChange={(e) => { if (e.x > 1) go(); }}",
    "      {...raw}",
    "    />",
    "  );",
    "}",
    "export function SingleLineOneElement() {",
    "  return <input {...safe} {...raw} />;",
    "}",
    "export function Merged() {",
    "  return <input {...props} />;",
    "}",
    "export function OtherRuleSameElement() {",
    "  return <input {...raw} dangerouslySetInnerHTML={{ __html: raw.h }} />;",
    "}",
    // Lines 23-42: the #1517 round-3 verifier's f02.tsx and r01.tsx shapes. A regex literal sits
    // between spreads on DIFFERENT elements: `\/\//` reads as a line comment and `/'/` as an open
    // string to a walk that does not know regex literals, which then crosses the tag end.
    "export function RegexLineComment() {",
    "  return (",
    "    <div>",
    "      <input",
    "        {...raw}",
    String.raw`        onBlur={(e) => ok(/^https?:\/\//.test(e.target.value))}`,
    "      />",
    "      <input {...safe} />",
    "    </div>",
    "  );",
    "}",
    "export function RegexQuote() {",
    "  return <div><input {...raw} onBlur={(e) => ok(/'/.test(e.target.value))} /><input {...safe} /></div>;",
    "}",
    "export function UrlField() {",
    String.raw`  return <input {...raw} onBlur={(e) => ok(/^https?:\/\//.test(e.target.value))} />;`,
    "}",
    "export function ProfileForm() {",
    "  return <form><input {...safe} /></form>;",
    "}",
    "export function BackToBackAcrossLines() {",
    "  return (",
    "    <input",
    "      {...safe}",
    "      {...raw}",
    "    />",
    "  );",
    "}",
    "",
  ].join("\n");

  type Span = Pick<SemgrepResult, "start" | "end">;
  function withSource(run: (file: string, at: (needle: string, line: number, nth?: number) => Span) => void): void {
    // The scan-scope prefix production paths carry: Semgrep reports runMechanicalScan's mkdtemp copy.
    const dir = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
    const file = join(dir, "fields.tsx");
    writeFileSync(file, SOURCE);
    const lines = SOURCE.split("\n");
    const at = (needle: string, line: number, nth = 0): Span => {
      let col = -1;
      for (let i = 0; i <= nth; i++) col = lines[line - 1]!.indexOf(needle, col + 1);
      if (col < 0) throw new Error(`fixture drift: ${needle} not on line ${line}`);
      const offset = Buffer.byteLength(lines.slice(0, line - 1).map((l) => `${l}\n`).join("")) + col;
      return { start: { line, col: col + 1, offset }, end: { line, col: col + 1 + needle.length, offset: offset + needle.length } };
    };
    try {
      run(file, at);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const result = (checkId: string, file: string, span: Span): SemgrepResult =>
    ({ check_id: checkId, path: file, ...span, extra: { message: `${checkId} matched.`, severity: "WARNING", metadata: { confidence: "MEDIUM" } } });

  it("keeps two DIFFERENT elements on one line apart: no fold, no note", () => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(INJECTION, file, at("raw", 2)),
        result(ADMITS_TYPE, file, at("safe", 2)),
      ] });
      expect(findings.map((f) => f.title.split(":")[0])).toEqual([INJECTION, ADMITS_TYPE]);
      expect(findings.some((f) => f.evidence.includes(NOTE))).toBe(false);
    });
  });

  it.each([
    ["`\\/\\//` then a sibling on the next lines (f02.tsx:29/32)", 27, 30],
    ["`/'/` then a sibling on the same line (f02.tsx:39)", 35, 35],
    ["`\\/\\//` then an element in the NEXT function (r01.tsx)", 38, 41],
  ])("never folds across a regex literal onto a different element: %s", (_shape, raw, safe) => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(INJECTION, file, at("raw", raw)),
        result(ADMITS_TYPE, file, at("safe", safe)),
      ] });
      expect(findings.map((f) => `${f.title.split(":")[0]} ${f.location}`)).toEqual([`${INJECTION} ${file}:${raw}`, `${ADMITS_TYPE} ${file}:${safe}`]);
      expect(findings.some((f) => f.evidence.includes(NOTE))).toBe(false);
    });
  });

  it("folds two back-to-back spreads of ONE element across lines, and names the folded spread's line", () => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(ADMITS_TYPE, file, at("safe", 46)),
        result(INJECTION, file, at("raw", 47)),
      ] });
      expect(findings).toHaveLength(1);
      expect(findings[0]?.location).toBe(`${file}:47`);
      expect(findings[0]?.evidence).toContain("On this same <input> element (its spread at line 46)");
    });
  });

  // GitLab #1551: the folded result is DECLARED on the kept finding, so the conservation ledger
  // counts it (as deduped) instead of never seeing it. Exactly one declaration per folded result,
  // naming the folded rule and location, with the same client-legible sentence as the evidence.
  it("declares each folded result on the kept finding for the conservation ledger", () => {
    withSource((file, at) => {
      const [kept] = parseSemgrepFindings({ results: [
        result(ADMITS_TYPE, file, at("safe", 46)),
        result(INJECTION, file, at("raw", 47)),
      ] });
      expect(kept?.absorbed).toEqual([{
        ruleId: ADMITS_TYPE,
        // Target-relative, never the per-run temp path (it rekeyed the finding and leaked to the client).
        location: "fields.tsx:46",
        disposition: "deduped",
        reason: expect.stringContaining("On this same <input> element (its spread at line 46)"),
        by: "foldSubsumedResults (src/scan/semgrep.ts)",
      }]);
      const ledger = conservationLedger([kept!], [kept!]);
      expect(ledger).toMatchObject({ ok: true, produced: 2, deliveredFromProduced: 1, deduped: 1, unaccounted: 0 });
    });
  });

  it("declares nothing on a finding that absorbed nothing", () => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(INJECTION, file, at("raw", 2)),
        result(ADMITS_TYPE, file, at("safe", 2)),
      ] });
      expect(findings.map((f) => f.absorbed)).toEqual([undefined, undefined]);
    });
  });

  it("keeps both findings when one element's spreads are not back to back: a duplicate, never a drop", () => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(ADMITS_TYPE, file, at("safe", 7)),
        result(INJECTION, file, at("raw", 10)),
      ] });
      expect(findings.map((f) => f.title.split(":")[0])).toEqual([ADMITS_TYPE, INJECTION]);
      expect(findings.some((f) => f.evidence.includes(NOTE))).toBe(false);
    });
  });

  it("folds two spreads of one element on one line, and the identical span of a merged value", () => {
    withSource((file, at) => {
      const findings = parseSemgrepFindings({ results: [
        result(INJECTION, file, at("raw", 15)),
        result(ADMITS_TYPE, file, at("safe", 15)),
        result(INJECTION, file, at("props", 18)),
        result(ADMITS_TYPE, file, at("props", 18)),
      ] });
      expect(findings.map((f) => f.location)).toEqual([`${file}:15`, `${file}:18`]);
      expect(findings.every((f) => f.title.startsWith(INJECTION) && f.evidence.includes(NOTE))).toBe(true);
    });
  });

  it("folds ONLY allowlist-admits-type: another rule on the same element, even at the same span, is kept", () => {
    withSource((file, at) => {
      const raw = at("raw", 21);
      const findings = parseSemgrepFindings({ results: [
        result(INJECTION, file, raw),
        result("src.scan.rules.semgrep.harvey-dangerously-set-inner-html-prop", file, raw),
        result("src.scan.rules.semgrep.harvey-dangerously-set-inner-html-prop", file, at("raw", 21, 1)),
      ] });
      expect(findings).toHaveLength(3);
      expect(findings.some((f) => f.evidence.includes(NOTE))).toBe(false);
    });
  });

  it("without a readable source folds only an identical start line and column", () => {
    const missing = join(tmpdir(), "harvey-fold-missing", "gone.tsx");
    const span = (col: number): Span => ({ start: { line: 4, col, offset: 90 + col }, end: { line: 4, col: col + 3, offset: 93 + col } });
    const apart = parseSemgrepFindings({ results: [result(INJECTION, missing, span(10)), result(ADMITS_TYPE, missing, span(30))] });
    expect(apart).toHaveLength(2);
    const same = parseSemgrepFindings({ results: [result(INJECTION, missing, span(10)), result(ADMITS_TYPE, missing, span(10))] });
    expect(same).toHaveLength(1);
    expect(same[0]?.evidence).toContain(NOTE);
  });
});

// #1166: semgrep 1.164 emits its new 4-level taxonomy (MEASURED live: MEDIUM appears in the JSON;
// CRITICAL/HIGH are the same taxonomy's upper bands). A registry rule with no harveySeverity override
// must deliver at the mapped band, not fall through to the old Medium default — a Critical shipping
// Medium was the bug. An unrecognised severity string fails loud instead of vanishing into a default.
describe("#1166: semgrep new-taxonomy severity strings map correctly, unknowns fail loud", () => {
  const registryResult = (severity: string): SemgrepOutput => ({
    results: [{ check_id: "registry.some-rule", path: "app/x.ts", extra: { message: "m", severity } }],
  });

  it("maps a CRITICAL registry rule (no override) to Critical, not Medium", () => {
    expect(parseSemgrepFindings(registryResult("CRITICAL"))[0]?.severity).toBe("Critical");
  });

  it("maps a HIGH registry rule (no override) to High, not Medium", () => {
    expect(parseSemgrepFindings(registryResult("HIGH"))[0]?.severity).toBe("High");
  });

  it("maps MEDIUM to Medium and LOW to Low", () => {
    expect(parseSemgrepFindings(registryResult("MEDIUM"))[0]?.severity).toBe("Medium");
    expect(parseSemgrepFindings(registryResult("LOW"))[0]?.severity).toBe("Low");
  });

  it("still maps the legacy ERROR/WARNING/INFO taxonomy", () => {
    expect(parseSemgrepFindings(registryResult("ERROR"))[0]?.severity).toBe("High");
    expect(parseSemgrepFindings(registryResult("WARNING"))[0]?.severity).toBe("Medium");
    expect(parseSemgrepFindings(registryResult("INFO"))[0]?.severity).toBe("Low");
  });

  it("negative control: an unmapped severity string throws rather than defaulting to Medium", () => {
    expect(() => parseSemgrepFindings(registryResult("SEVERE"))).toThrow(/Unmapped semgrep severity "SEVERE"/);
  });

  it("a harveySeverity override still wins over the semgrep severity", () => {
    const output: SemgrepOutput = {
      results: [{ check_id: "harvey-x", path: "app/x.ts", extra: { message: "m", severity: "MEDIUM", metadata: { harveySeverity: "Critical" } } }],
    };
    expect(parseSemgrepFindings(output)[0]?.severity).toBe("Critical");
  });
});

// #996: the canonical non-grading taxonomies live twice — as exported constants (what
// NON_GRADING_TAXONOMIES keys on) and as metadata.harveyTaxonomy in the rule YAML (what the
// findings actually carry). A drift between them silently re-grades the class, so pin the sync.
describe("#996: rule YAML harveyTaxonomy stays in sync with the exported constants", () => {
  const ruleDir = fileURLToPath(new URL("./rules/semgrep/", import.meta.url));

  it("harvey-permissive-cors-bare declares CORS_BARE_WILDCARD_TAXONOMY", () => {
    expect(readFileSync(join(ruleDir, "base.yml"), "utf8")).toContain(`harveyTaxonomy: "${CORS_BARE_WILDCARD_TAXONOMY}"`);
  });

  it("harvey-postmessage-wildcard declares POSTMESSAGE_WILDCARD_TAXONOMY", () => {
    expect(readFileSync(join(ruleDir, "xss.yml"), "utf8")).toContain(`harveyTaxonomy: "${POSTMESSAGE_WILDCARD_TAXONOMY}"`);
  });
});

describe("checkMissingCsp", () => {
  function withDir(files: Record<string, string>, fn: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "harvey-csp-"));
    try {
      for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
      fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("flags a next.config with no CSP (P-NO-CSP) at review tier", () => {
    withDir({ "next.config.js": `module.exports = { reactStrictMode: true };` }, (dir) => {
      const findings = checkMissingCsp(dir);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.precisionTier).toBe("review");
    });
  });

  it("does not flag when a CSP is present in next.config", () => {
    withDir({ "next.config.js": `headers: [{ key: "Content-Security-Policy", value: "default-src 'self'" }]` }, (dir) => {
      expect(checkMissingCsp(dir)).toEqual([]);
    });
  });

  it("does not flag when CSP lives in middleware instead of next.config", () => {
    withDir({
      "next.config.js": `module.exports = {};`,
      "middleware.ts": `res.headers.set("Content-Security-Policy", "default-src 'self'");`,
    }, (dir) => {
      expect(checkMissingCsp(dir)).toEqual([]);
    });
  });

  it("does not flag a directory with no Next config to assert against", () => {
    withDir({ "readme.md": "hi" }, (dir) => {
      expect(checkMissingCsp(dir)).toEqual([]);
    });
  });
});

describe("checkPublicDirSensitive", () => {
  function withPublic(files: string[], fn: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "harvey-public-"));
    try {
      for (const rel of files) {
        const full = join(dir, "public", rel);
        mkdirSync(full.slice(0, full.lastIndexOf("/")), { recursive: true });
        writeFileSync(full, "x");
      }
      fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("flags sensitive files (.env*, SQL dumps, keys) served from public/ at high tier", () => {
    withPublic([".env.production", "backup.sql", "certs/server.pem", "nested/id_rsa"], (dir) => {
      const findings = checkPublicDirSensitive(dir);
      expect(findings).toHaveLength(4);
      expect(findings.every((f) => f.precisionTier === "high")).toBe(true);
      expect(findings.map((f) => f.location).sort()).toEqual(
        ["public/.env.production", "public/backup.sql", "public/certs/server.pem", "public/nested/id_rsa"].sort(),
      );
    });
  });

  it("does not flag benign web assets (favicon, fonts, robots, images)", () => {
    withPublic(["favicon.ico", "fonts/inter.woff2", "robots.txt", "img/logo.png", "site.webmanifest"], (dir) => {
      expect(checkPublicDirSensitive(dir)).toEqual([]);
    });
  });

  it("returns nothing when there is no public/ directory", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-nopublic-"));
    try {
      expect(checkPublicDirSensitive(dir)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #950: previously runSemgrep threw the raw ENOENT, which propagated uncaught to quick-scan's
// main().catch() and hard-exited the CLI instead of degrading like every other mechanical tool.
describe("runSemgrep degrades on a missing binary (#950)", () => {
  it("returns a failure reason instead of throwing when semgrep is absent from PATH", () => {
    const { result, failure } = runSemgrepWithFixture();
    expect(failure).toBe("semgrep not found on PATH");
    expect(result).toEqual({});
  });
});

// #1710: both whole-tree execution paths share the measured parmap worker topology. The tests hold
// the contract and the failure direction; repeated real Carbon executions remain its falsifier.
describe("runSemgrep pins the deterministic invocation (#1710)", () => {
  const semgrepArgvs = (): string[][] =>
    vi
      .mocked(execFileSync)
      .mock.calls.filter((c) => c[0] === "semgrep")
      .map((c) => c[1] as string[]);

  const injectionRuleIds = [...readFileSync(new URL("./rules/semgrep/injection.yml", import.meta.url), "utf8").matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].map((match) => match[1]!);
  const complementRuleIds = injectionRuleIds.filter((id) => id !== "harvey-log-injection");
  const xssRuleIds = [...readFileSync(new URL("./rules/semgrep/xss.yml", import.meta.url), "utf8").matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].map((match) => match[1]!);
  const fixtureTypescriptRuleIds = ["fixture-overlapping-registry-rule", "fixture-registry-0-p-typescript"].sort();
  const injectionOutput = (ruleIds: readonly string[], results: SemgrepResult[] = []): SemgrepOutput => ({
    version: "1.173.0", results, errors: [], skipped_rules: [],
    paths: { scanned: ["/some/target/a.ts"], skipped: [] },
    time: { rules: [...ruleIds], fixpoint_timeouts: [] },
  });
  const queueMonolithicInjection = (options: {
    monolithic?: SemgrepOutput;
    firstLog?: SemgrepOutput;
    firstComplement?: SemgrepOutput;
    secondLog?: SemgrepOutput;
    secondComplement?: SemgrepOutput;
    firstXss?: SemgrepOutput;
    secondXss?: SemgrepOutput;
  } = {}): void => {
    const log = injectionOutput(["harvey-log-injection"]);
    const complement = injectionOutput(complementRuleIds);
    const xss = injectionOutput(xssRuleIds);
    const typescript = injectionOutput(fixtureTypescriptRuleIds);
    semgrepMock.outputs.push(...[
      options.monolithic ?? injectionOutput(["registry.other"], [{ check_id: "registry.other", path: "/some/target/a.ts", start: { line: 1 } }]),
      typescript,
      typescript,
      options.firstLog ?? log,
      options.firstComplement ?? complement,
      options.secondLog ?? log,
      options.secondComplement ?? complement,
      options.firstXss ?? xss,
      options.secondXss ?? xss,
    ].map((output) => JSON.stringify(output)));
  };

  it("pins the measured nine-worker parmap topology with the per-rule timeout disabled", () => {
    vi.mocked(execFileSync).mockClear();
    runSemgrepWithFixture();
    const argvs = semgrepArgvs();
    expect(argvs).toHaveLength(1); // ENOENT: binary absent, so no second attempt
    expect(argvs[0]?.slice(0, 4)).toEqual(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "9"]);
    expect(argvs[0]?.join(" ")).toContain("--timeout 0");
  });

  it("fails closed without retrying through the unproved non-parmap topology", () => {
    semgrepMock.errCode = "EPERM";
    try {
      vi.mocked(execFileSync).mockClear();
      const result = runSemgrepWithFixture();
      const argvs = semgrepArgvs();
      expect(argvs).toHaveLength(1);
      expect(result.failure).toContain("semgrep run did not complete");
      expect(result.result).toEqual({});
    } finally {
      semgrepMock.errCode = "ENOENT";
    }
  });

  it("binds local-injection and YAML taint ownership to the schema-10 execution plan", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-plan-"));
    try {
      const target = join(dir, "target");
      mkdirSync(join(target, "src"), { recursive: true });
      writeFileSync(join(target, "src", "lower.ts"), Buffer.alloc(81_920));
      writeFileSync(join(target, "src", "selected-a.ts"), Buffer.alloc(81_921, "a"));
      writeFileSync(join(target, "src", "selected-b.js"), Buffer.alloc(999_999, "b"));
      writeFileSync(join(target, "src", "upper.ts"), Buffer.alloc(1_000_000));
      mkdirSync(join(target, "src", "directory.ts"));
      mkdirSync(join(target, ".git"));
      mkdirSync(join(target, "node_modules"));
      writeFileSync(join(target, ".git", "hidden.ts"), Buffer.alloc(90_000));
      writeFileSync(join(target, "node_modules", "hidden.ts"), Buffer.alloc(90_000));
      const receipt = semgrepExecutionPlanReceipt(seedRegistrySnapshot(dir).files, target);
      expect(receipt.schema).toBe(10);
      expect(receipt.timeoutPolicy).toBe("fixpoint-family-not-assessed-v1");
      const injection = receipt.families.find((family) => family.id === "local-injection");
      expect(injection?.topology).toBe("rule-and-size-routed-file-capsule-v2");
      expect(injection?.mergeAlgorithm).toBe("canonical-routed-semgrep-family-output-v1");
      expect(injection?.verification).toBe("paired-topology-exact");
      expect(injection?.selector).toEqual({ extensions: ["js", "jsx", "ts", "tsx"], lowerExclusiveBytes: 81920, upperExclusiveBytes: 1000000, excludedDirectories: [".git", "node_modules"], order: "posix-relative-path" });
      expect(injection?.routingManifest?.entries.map(({ ordinal, path, type, bytes, component }) => ({ ordinal, path, type, bytes, component }))).toEqual([
        { ordinal: 0, path: "src/selected-a.ts", type: "ts", bytes: 81_921, component: "log-file-001" },
        { ordinal: 1, path: "src/selected-b.js", type: "js", bytes: 999_999, component: "log-file-002" },
      ]);
      expect(injection?.routingManifest?.entries.map((entry) => entry.contentSha256)).toEqual([
        createHash("sha256").update(Buffer.alloc(81_921, "a")).digest("hex"),
        createHash("sha256").update(Buffer.alloc(999_999, "b")).digest("hex"),
      ]);
      expect(injection?.partitions.map((partition) => ({ id: partition.id, ordinal: partition.ordinal, component: partition.component, target: partition.target, count: partition.ownedRuleIds.length }))).toEqual([
        { id: "log-remainder", ordinal: 0, component: "log-remainder", target: "<SEMGREP_ROUTING_VIEW:remainder>", count: 1 },
        { id: "log-file-001", ordinal: 1, component: "log-isolated-file", target: "<SEMGREP_TARGET_ROOT>/src/selected-a.ts", count: 1 },
        { id: "log-file-002", ordinal: 2, component: "log-isolated-file", target: "<SEMGREP_TARGET_ROOT>/src/selected-b.js", count: 1 },
        { id: "complement", ordinal: 3, component: "complement", target: "<SEMGREP_TARGET_ROOT>", count: 29 },
      ]);
      const isolated = injection!.partitions.filter((partition) => partition.component === "log-isolated-file");
      expect(isolated.every((partition) => partition.capsule?.policy === "content-addressed-target-config-v1"
        && partition.capsule.identitySha256 === semgrepRoutedCapsuleIdentity(partition.configSha256, partition.route!)
        && partition.argv.includes(partition.capsule.config)
        && partition.argv.includes(partition.capsule.target))).toBe(true);
      expect(injection?.partitions.filter((partition) => partition.component !== "log-isolated-file").every((partition) => partition.capsule === undefined)).toBe(true);
      expect(semgrepRoutedCapsuleIdentity(isolated[0]!.configSha256, isolated[0]!.route!))
        .not.toBe(semgrepRoutedCapsuleIdentity("f".repeat(64), isolated[0]!.route!));
      expect(semgrepRoutedCapsuleIdentity(isolated[0]!.configSha256, isolated[0]!.route!))
        .not.toBe(semgrepRoutedCapsuleIdentity(isolated[0]!.configSha256, { ...isolated[0]!.route!, contentSha256: "f".repeat(64) }));
      expect(injection?.partitions[0]?.ownedRuleIds).toEqual(["harvey-log-injection"]);
      expect([...new Set(injection?.partitions.flatMap((partition) => partition.ownedRuleIds))].sort()).toEqual(injection?.ownedRuleIds);
      expect(injection?.partitions.every((partition) => partition.argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1" && partition.argv.join(" ").includes("--timeout 0") && !partition.argv.includes("--exclude"))).toBe(true);
      expect(injection).toMatchObject({ familyId: "local-injection", sourceKind: "local-config", sourceId: "injection.yml" });
      expect(injection?.ruleIds).toContain("harvey-log-injection");
      const owner = receipt.families.find((family) => family.id === "registry-0-p-typescript");
      const excluded = receipt.families.find((family) => family.id === "registry-3-p-owasp-top-ten");
      expect(owner?.ownedRuleIds).toContain("fixture-overlapping-registry-rule");
      expect(owner?.ownedTaintRuleIds).toEqual(["fixture-registry-0-p-typescript"]);
      expect(owner).toMatchObject({
        sourceKind: "registry-pack",
        sourceId: "p/typescript",
        verification: "paired-cold-exact",
      });
      expect(owner?.argv.slice(0, 4)).toEqual(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1"]);
      expect(excluded?.ownedRuleIds).not.toContain("fixture-overlapping-registry-rule");
      expect(excluded?.excludedRuleIds).toContain("fixture-overlapping-registry-rule");
      expect(receipt.families.flatMap((family) => family.ownedRuleIds).filter((id) => id === "fixture-overlapping-registry-rule")).toHaveLength(1);
      // 41 since GitLab #1514 added harvey-unvalidated-resource-origin (xss.yml, mode: taint); 42 since GitLab #1882 added harvey-route-revalidate-no-caller-check (headers.yml, mode: taint).
      expect(receipt.families.filter((family) => family.sourceKind === "local-config").flatMap((family) => family.ownedTaintRuleIds)).toHaveLength(42);
      const implementation = readFileSync(new URL("./semgrep.ts", import.meta.url), "utf8");
      expect(implementation).toContain("2720a80865498f7a782b59d616a91789fee17aaa852102bc1430316a25c9f49f");
      expect(implementation).toContain('const LOCAL_INJECTION_FAMILY = "local-injection"');
      expect(implementation).toContain('const LOCAL_XSS_FAMILY = "local-xss"');
      const xss = receipt.families.find((family) => family.id === "local-xss");
      expect(xss).toMatchObject({
        familyId: "local-xss",
        sourceKind: "local-config",
        sourceId: "xss.yml",
        topology: "single-command-v1",
        mergeAlgorithm: "single-command-v1",
        verification: "paired-cold-exact",
        partitions: [],
      });
      // 15 since GitLab #1513/#1514 added harvey-json-state-injection and harvey-unvalidated-resource-origin.
      expect(xss?.ownedRuleIds).toHaveLength(15);
      expect(xss?.argv.slice(0, 4)).toEqual(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1"]);
      expect(receipt.families.filter((family) => family.id !== "local-injection").every((family) =>
        (["registry-0-p-typescript", "local-xss", "registry-singleton-direct-response-write"].includes(family.id) && family.verification === "paired-cold-exact" && family.argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1")
        || (family.verification === "single" && family.argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 9")
      )).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives byte-identical isolated target and config argv to unrelated producer and replay roots", () => {
    const producer = mkdtempSync(join(tmpdir(), "harvey-semgrep-producer-root-"));
    const replay = mkdtempSync(join(tmpdir(), "harvey-semgrep-replay-root-"));
    const relativePath = "packages/database/supabase/functions/post-shipment/index.ts";
    const calls: Array<{ argv: string[]; cwd?: string }> = [];
    const seedTarget = (parent: string): { target: string; registry: string[] } => {
      const target = join(parent, "target");
      mkdirSync(dirname(join(target, relativePath)), { recursive: true });
      writeFileSync(join(target, relativePath), Buffer.alloc(113_846, "x"));
      return { target, registry: seedRegistrySnapshot(parent).files };
    };
    const left = seedTarget(producer);
    const right = seedTarget(replay);
    semgrepMock.handler = (argv, opts) => {
      const target = argv.at(-1)!;
      const configPaths = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
      const ruleIds = [...new Set(configPaths.flatMap((config) => [...readFileSync(config, "utf8").matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].map((match) => match[1]!)))].sort();
      const isolated = target.includes("harvey-semgrep-routed-capsules-v1") && /\.(?:js|jsx|ts|tsx)$/.test(target);
      if (isolated) calls.push({ argv: [...argv], cwd: (opts as { cwd?: string } | undefined)?.cwd });
      const lines = isolated ? (target.includes("replay-root") ? [1] : [1, 2]) : [];
      const scannedTarget = isolated ? target : join(target, relativePath);
      return JSON.stringify({
        version: "1.173.0",
        results: lines.map((line) => ({ check_id: "harvey-log-injection", path: target, start: { line } })),
        errors: isolated ? [{ type: "Syntax error", path: target, message: `diagnostic target ${target}; config ${configPaths[0]}` }] : [],
        skipped_rules: [],
        paths: { scanned: [scannedTarget], skipped: isolated ? [{ path: target, reason: `config ${configPaths[0]}` }] : [] },
        time: { rules: ruleIds, fixpoint_timeouts: [] },
      });
    };
    try {
      const producerRun = runSemgrep(left.target, left.registry);
      expect(producerRun.failure).toBeUndefined();
      expect(() => assertSuccessfulSemgrepExecutionReceipt(producerRun.executionPlan)).not.toThrow();
      const tamperedCapsule = structuredClone(producerRun.executionPlan!);
      tamperedCapsule.families.find((family) => family.id === "local-injection")!.partitions
        .find((partition) => partition.component === "log-isolated-file")!.capsule!.identitySha256 = "f".repeat(64);
      expect(() => assertSuccessfulSemgrepExecutionReceipt(tamperedCapsule)).toThrow(/malformed/);
      const legacyTopology = structuredClone(producerRun.executionPlan!) as unknown as { families: Array<{ id: string; topology: string }> };
      legacyTopology.families.find((family) => family.id === "local-injection")!.topology = "rule-and-size-routed-file-isolation-v1";
      expect(() => assertSuccessfulSemgrepExecutionReceipt(legacyTopology)).toThrow(/malformed/);
      expect(calls).toHaveLength(2);
      const stagedConfig = calls[0]!.argv[calls[0]!.argv.indexOf("--config") + 1]!;
      const stagedTarget = calls[0]!.argv.at(-1)!;
      expect(calls[0]).toEqual(calls[1]);
      expect(calls[0]!.cwd).toBe(dirname(stagedConfig));
      expect(JSON.stringify(producerRun)).not.toContain("harvey-semgrep-routed-capsules-v1");

      writeFileSync(stagedConfig, "corrupt\n");
      writeFileSync(stagedTarget, "corrupt\n");
      const replayRun = runSemgrep(right.target, right.registry);
      expect(replayRun.failure).toBeUndefined();
      expect(calls).toHaveLength(4);
      expect(calls.slice(0, 2)).toEqual(calls.slice(2, 4));
      expect(createHash("sha256").update(readFileSync(stagedTarget)).digest("hex"))
        .toBe(createHash("sha256").update(readFileSync(join(left.target, relativePath))).digest("hex"));
      expect(createHash("sha256").update(readFileSync(stagedConfig)).digest("hex"))
        .toBe(producerRun.executionPlan?.families.find((family) => family.id === "local-injection")?.partitions.find((partition) => partition.component === "log-isolated-file")?.configSha256);
      expect(stableReceipt(producerRun.executionPlan)).toBe(stableReceipt(replayRun.executionPlan));
      expect(JSON.stringify(replayRun)).not.toContain("harvey-semgrep-routed-capsules-v1");

      const changed = readFileSync(join(right.target, relativePath));
      changed[0] = "y".charCodeAt(0);
      writeFileSync(join(right.target, relativePath), changed);
      const changedRun = runSemgrep(right.target, right.registry);
      expect(changedRun.failure).toBeUndefined();
      expect(calls).toHaveLength(6);
      expect(calls[4]!.argv.at(-1)).not.toBe(stagedTarget);
      expect(calls[4]!.argv[calls[4]!.argv.indexOf("--config") + 1]).not.toBe(stagedConfig);
    } finally {
      semgrepMock.handler = undefined;
      semgrepMock.outputs.length = 0;
      rmSync(producer, { recursive: true, force: true });
      rmSync(replay, { recursive: true, force: true });
    }
  });

  it("changes the routed manifest for path, byte, or content changes and never caps the selected population", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-routing-identity-"));
    try {
      const target = join(dir, "target");
      mkdirSync(target);
      for (let index = 0; index < 21; index += 1) {
        writeFileSync(join(target, `selected-${String(index).padStart(2, "0")}.ts`), Buffer.alloc(81_921, String(index % 10)));
      }
      const registry = seedRegistrySnapshot(dir).files;
      const manifest = () => semgrepExecutionPlanReceipt(registry, target).families.find((family) => family.id === "local-injection")!.routingManifest!;
      const initial = manifest();
      expect(initial.entries).toHaveLength(21);
      expect(initial.entries.map((entry) => entry.path)).toEqual([...initial.entries.map((entry) => entry.path)].sort());

      writeFileSync(join(target, "selected-00.ts"), Buffer.alloc(81_921, "x"));
      const contentChanged = manifest();
      expect(contentChanged.entries[0]?.bytes).toBe(initial.entries[0]?.bytes);
      expect(contentChanged.entries[0]?.contentSha256).not.toBe(initial.entries[0]?.contentSha256);
      expect(contentChanged.sha256).not.toBe(initial.sha256);

      writeFileSync(join(target, "selected-00.ts"), Buffer.alloc(81_922, "x"));
      const bytesChanged = manifest();
      expect(bytesChanged.entries[0]?.bytes).toBe(81_922);
      expect(bytesChanged.sha256).not.toBe(contentChanged.sha256);

      rmSync(join(target, "selected-00.ts"));
      writeFileSync(join(target, "renamed.ts"), Buffer.alloc(81_922, "x"));
      const pathChanged = manifest();
      expect(pathChanged.entries.some((entry) => entry.path === "renamed.ts")).toBe(true);
      expect(pathChanged.sha256).not.toBe(bytesChanged.sha256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uses one explicit POSIX path order for routed manifest construction and validation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-routing-order-"));
    const lowerPath = "src/components/npm-stats/NPMStatsChart.tsx";
    const upperPath = "src/components/SearchModal.tsx";
    const bmpPath = "src/components/\uE000.ts";
    const nonBmpPath = "src/components/\u{1F600}.ts";
    const deterministicOrder = [upperPath, lowerPath, bmpPath, nonBmpPath];
    const originalLocaleCompare = String.prototype.localeCompare;
    const localeCompare = vi.spyOn(String.prototype, "localeCompare").mockImplementation(function (this: string, other, ...args) {
      const left = String(this);
      const right = String(other);
      if (left === lowerPath && right === upperPath) return -1;
      if (left === upperPath && right === lowerPath) return 1;
      return originalLocaleCompare.call(left, right, ...args);
    });
    try {
      const target = join(dir, "target");
      mkdirSync(join(target, "src", "components", "npm-stats"), { recursive: true });
      writeFileSync(join(target, upperPath), Buffer.alloc(81_921, "a"));
      writeFileSync(join(target, lowerPath), Buffer.alloc(81_921, "b"));
      writeFileSync(join(target, bmpPath), Buffer.alloc(81_921, "c"));
      writeFileSync(join(target, nonBmpPath), Buffer.alloc(81_921, "d"));
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const injection = plan.families.find((family) => family.id === "local-injection")!;
      expect([lowerPath, nonBmpPath, upperPath, bmpPath].sort(comparePosixRelativePaths)).toEqual(deterministicOrder);
      expect([bmpPath, nonBmpPath].sort()).toEqual([nonBmpPath, bmpPath]);
      expect(injection.routingManifest?.entries.map((entry) => entry.path)).toEqual(deterministicOrder);

      const output = (ruleIds: string[]): string => JSON.stringify({
        version: "1.173.0", results: [], errors: [], paths: { scanned: [join(target, upperPath)], skipped: [] }, time: { rules: ruleIds, fixpoint_timeouts: [] },
      });
      for (const family of plan.families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(output(partition.ownedRuleIds));
        } else {
          const envelope = output(family.ruleIds);
          semgrepMock.outputs.push(envelope, ...(family.verification === "paired-cold-exact" ? [envelope] : []));
        }
      }
      const run = await runSemgrepPartitioned(target, registry, {
        dir: join(dir, "cache"), mode: "off", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(run.failure).toBeUndefined();
      localeCompare.mockRestore();

      const originalSort = Array.prototype.sort;
      const implicitSort = vi.spyOn(Array.prototype, "sort").mockImplementation(function (this: unknown[], compareFn) {
        if (compareFn === undefined && this.includes(bmpPath) && this.includes(nonBmpPath)) {
          throw new Error("routed manifest validation used implicit default ordering");
        }
        return originalSort.call(this, compareFn as ((left: unknown, right: unknown) => number) | undefined);
      });
      try {
        expect(() => assertSuccessfulSemgrepExecutionReceipt(run.executionPlan)).not.toThrow();
      } finally {
        implicitSort.mockRestore();
      }
    } finally {
      localeCompare.mockRestore();
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("recomputes a cached family whose execution is valid alone but differs from the fresh plan", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-partitioned-fresh-plan-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const envelope = (ruleIds: readonly string[]): string => JSON.stringify({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [join(target, "a.ts")], skipped: [] }, time: { rules: [...ruleIds], fixpoint_timeouts: [] },
      });
      const queue = (families: readonly typeof plan.families[number][]): void => {
        for (const family of families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
            for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(envelope(partition.ownedRuleIds));
          } else {
            const value = envelope(family.ruleIds);
            semgrepMock.outputs.push(value, ...(family.verification === "paired-cold-exact" ? [value] : []));
          }
        }
      };
      const events: string[] = [];
      const options = {
        dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" }, onEvent: (event: string) => events.push(event),
      };
      queue(plan.families);
      const seeded = await runSemgrepPartitioned(target, registry, options);
      expect(seeded.failure).toBeUndefined();
      const victim = seeded.records[0]!;
      const artifactPath = join(cache, "semgrep-families", victim.family, `${victim.key}.json`);
      const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as {
        output: SemgrepOutput;
        unitsExamined: number;
        execution: SemgrepExecutionPlanReceipt["families"][number];
        payloadDigest: string;
      };
      artifact.execution.sourceConfigSha256 = "f".repeat(64);
      artifact.payloadDigest = createHash("sha256").update(stableReceipt({ output: artifact.output, unitsExamined: artifact.unitsExamined, execution: artifact.execution })).digest("hex");
      writeFileSync(artifactPath, JSON.stringify(artifact));

      semgrepMock.outputs.length = 0;
      queue([plan.families[0]!]);
      const callsBefore = semgrepArgvs().length;
      const repaired = await runSemgrepPartitioned(target, registry, options);
      expect(repaired.failure).toBeUndefined();
      expect(() => assertSuccessfulSemgrepExecutionReceipt(repaired.executionPlan)).not.toThrow();
      expect(repaired.records[0]).toMatchObject({ family: victim.family, cache: "miss" });
      expect(semgrepArgvs().length).toBeGreaterThan(callsBefore);
      expect(events).toContainEqual(expect.stringContaining("semantic execution differs from its fresh planned family receipt"));
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("replaces monolithic injection output only after two exact cold one-worker executions", () => {
    const row = (line: number): SemgrepResult => ({
      check_id: "src.scan.rules.semgrep.harvey-log-injection", path: "/some/target/a.ts", start: { line },
      extra: { message: `line ${line}`, severity: "WARNING", metadata: { confidence: "MEDIUM" } },
    });
    const other: SemgrepResult = { check_id: "registry.other", path: "/some/target/a.ts", start: { line: 1 } };
    queueMonolithicInjection({
      monolithic: injectionOutput(["registry.other"], [other, row(10)]),
      firstLog: injectionOutput(["harvey-log-injection"], [row(10), row(20)]),
      secondLog: injectionOutput(["harvey-log-injection"], [row(20), row(10)]),
    });
    vi.mocked(execFileSync).mockClear();
    try {
      const run = runSemgrepWithFixture();
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(run.executionPlan?.status).toBe("partial");
      expect(run.executionPlan?.families.find((family) => family.id === "local-injection")?.status).toBe("succeeded");
      expect(run.result.results?.map((result) => `${result.check_id}:${result.start?.line}`)).toEqual([
        "registry.other:1",
        "src.scan.rules.semgrep.harvey-log-injection:10",
        "src.scan.rules.semgrep.harvey-log-injection:20",
      ]);
      const argvs = semgrepArgvs();
      expect(argvs).toHaveLength(9);
      expect(argvs[0]?.slice(0, 4)).toEqual(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "9"]);
      expect(argvs.slice(1).every((argv) => argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1")).toBe(true);
      expect(argvs.slice(1).filter((argv) => argv.some((arg) => arg.includes("local-injection-"))).map((argv) => argv.find((arg) => arg.includes("local-injection-"))?.match(/local-injection-(log|complement)-/)?.[1])).toEqual(["log", "complement", "log", "complement"]);
      const xssCalls = argvs.filter((argv) => argv.some((arg) => arg.endsWith("/xss.yml")));
      expect(xssCalls).toHaveLength(2);
      expect(xssCalls[0]).toEqual(xssCalls[1]);
      const monolithicReceipt = run.executionPlan?.families.find((family) => family.verification === "single");
      expect(monolithicReceipt?.argv.filter((arg) => arg === "--config")).toHaveLength(argvs[0]!.filter((arg) => arg === "--config").length);
      expect(monolithicReceipt?.argv).toEqual(monolithicReceipt?.attempts[0]?.argv);
      expect(monolithicReceipt?.argv.every((arg) => !arg.includes("/private/tmp/"))).toBe(true);
    } finally {
      semgrepMock.outputs.length = 0;
    }
  });

  it("fails monolithic delivery when a paired injection component differs", () => {
    const row = (line: number): SemgrepResult => ({ check_id: "harvey-log-injection", path: "/some/target/a.ts", start: { line } });
    queueMonolithicInjection({
      firstLog: injectionOutput(["harvey-log-injection"], [row(10)]),
      secondLog: injectionOutput(["harvey-log-injection"], [row(10), row(20)]),
    });
    try {
      const run = runSemgrepWithFixture();
      expect(run.result).toEqual({});
      expect(run.failure).toMatch(/paired routed.*local-injection.*log-remainder\.(?:resultsSha256|semanticSha256)/i);
    } finally {
      semgrepMock.outputs.length = 0;
    }
  });

  it.each([
    ["finding", (output: SemgrepOutput) => { output.results!.push({ check_id: "src.scan.rules.semgrep.harvey-log-injection", path: "/some/target/a.ts", start: { line: 20 } }); }],
    ["scanned path", (output: SemgrepOutput) => { output.paths!.scanned!.push("/some/target/b.ts"); }],
    ["skipped path", (output: SemgrepOutput) => { output.paths!.skipped!.push({ path: "/some/target/b.ts", reason: "analysis_failed_parser_or_internal_error" }); }],
    ["skipped rule", (output: SemgrepOutput) => { (output.skipped_rules ??= []).push({ rule_id: "src.scan.rules.semgrep.harvey-log-injection", reason: "analysis_failed_parser_or_internal_error" }); }],
    ["error", (output: SemgrepOutput) => { output.errors!.push({ type: "Syntax error", path: "/some/target/b.ts", message: "unexpected token" }); }],
    ["executed rule", (output: SemgrepOutput) => { (output.time!.rules ??= []).push("src.scan.rules.semgrep.harvey-log-injection-second"); }],
    ["fixpoint timeout", (output: SemgrepOutput) => { (output.time!.fixpoint_timeouts ??= []).push({
      error_type: "Fixpoint timeout", severity: "warn",
      message: "Fixpoint timeout while performing taint analysis at /some/target/b.ts:1:0 [rules: 1, first: src.scan.rules.semgrep.harvey-log-injection]",
      location: { path: "/some/target/b.ts", start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
    }); }],
  ] as const)("fails paired-cold delivery when only the second run changes its semantic %s population", (_name, mutate) => {
    const base: SemgrepOutput = {
      version: "1.173.0",
      results: [{ check_id: "src.scan.rules.semgrep.harvey-log-injection", path: "/some/target/a.ts", start: { line: 10 } }],
      errors: [],
      paths: { scanned: ["/some/target/a.ts"], skipped: [] },
      time: { rules: ["src.scan.rules.semgrep.harvey-log-injection"], fixpoint_timeouts: [] },
    };
    const changed = structuredClone(base);
    mutate(changed);
    queueMonolithicInjection({ firstLog: base, secondLog: changed });
    try {
      const run = runSemgrepWithFixture();
      expect(run.result).toEqual({});
      expect(run.failure).toMatch(/paired routed.*local-injection.*differ|executed rule.*absent/i);
    } finally {
      semgrepMock.outputs.length = 0;
    }
  });

  it("fails paired-cold delivery when the second run substitutes the old line-74 parser diagnostic", () => {
    const path = "/some/target/apps/erp/app/modules/inventory/ui/Traceability/TraceabilityGraph.tsx";
    const diagnostic = (line: 74 | 79): SemgrepOutput => {
      const old = line === 74;
      const start = { line, col: old ? 18 : 1, offset: 0 };
      const end = { line, col: old ? 53 : 2, offset: old ? 35 : 1 };
      const token = old ? 'import("./utils").IssueContainment' : "}";
      return {
        version: "1.173.0",
        results: [],
        errors: [{
          code: 3,
          level: "warn",
          type: ["PartialParsing", [{ path, start, end }]],
          message: `Syntax error at line ${path}:${line}:\n \`${token}\` was unexpected`,
          path,
          spans: [{ file: path, start, end }],
        }],
        paths: { scanned: [path], skipped: [{ path, reason: "analysis_failed_parser_or_internal_error" }] },
        time: { rules: ["src.scan.rules.semgrep.harvey-log-injection"], fixpoint_timeouts: [] },
      };
    };
    const line79 = diagnostic(79);
    queueMonolithicInjection({ firstLog: line79, secondLog: diagnostic(74) });
    try {
      const run = runSemgrepWithFixture();
      expect(run.result).toEqual({});
      expect(run.failure).toMatch(/paired routed.*local-injection.*differ/i);
    } finally {
      semgrepMock.outputs.length = 0;
    }
  });

  it("executes measured paired families as two byte-identical whole-family j1 commands", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-partitioned-policy-"));
    try {
      const target = join(dir, "target");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), Buffer.alloc(81_921, "a"));
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const output = (ruleIds: string[]): string => JSON.stringify({
        version: "1.173.0", results: [], errors: [], paths: { scanned: [join(target, "a.ts")], skipped: [] }, time: { rules: ruleIds, fixpoint_timeouts: [] },
      });
      for (const family of plan.families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(output(partition.ownedRuleIds));
        } else {
          const envelope = output(family.ruleIds);
          semgrepMock.outputs.push(envelope, ...(family.verification === "paired-cold-exact" ? [envelope] : []));
        }
      }
      vi.mocked(execFileSync).mockClear();
      const run = await runSemgrepPartitioned(target, registry, {
        dir: join(dir, "cache"), mode: "off", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(run.failure).toBeUndefined();
      expect(run.executionPlan).toMatchObject({ schema: 10, status: "succeeded", strategy: plan.strategy, ownershipSha256: plan.ownershipSha256 });
      expect(run.executionPlan?.families.map((family) => Object.fromEntries(Object.entries(family).filter(([key]) => !["loadedRuleIds", "loadedTaintRuleIds", "taintCoverage", "status", "attempts"].includes(key))))).toEqual(plan.families);
      expect(plan.families.find((family) => family.id === "local-injection")?.partitions.map((partition) => partition.ownedRuleIds.length)).toEqual([1, 1, 29]);
      const calls = semgrepArgvs();
      const injection = calls.filter((argv) => argv.some((arg) => arg.includes("local-injection-") || arg.includes("harvey-semgrep-routed-capsules-v1")));
      expect(injection).toHaveLength(6);
      expect(injection.every((argv) => argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1" && !argv.includes("--exclude"))).toBe(true);
      expect(injection.map((argv) => argv.some((arg) => arg.includes("harvey-semgrep-routed-capsules-v1")) ? "log" : argv.find((arg) => arg.includes("local-injection-"))?.match(/local-injection-(log|complement)-/)?.[1])).toEqual(["log", "log", "complement", "log", "log", "complement"]);
      const isolated = injection.filter((argv) => argv.at(-1)?.endsWith("/target/a.ts"));
      expect(isolated).toHaveLength(2);
      expect(isolated[0]).toEqual(isolated[1]);
      expect(isolated[0]?.[isolated[0]!.indexOf("--config") + 1]).toBe(isolated[1]?.[isolated[1]!.indexOf("--config") + 1]);
      const xss = calls.filter((argv) => argv.some((arg) => arg.endsWith("/xss.yml")));
      expect(xss).toHaveLength(2);
      expect(xss[0]).toEqual(xss[1]);
      expect(xss.every((argv) => argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1")).toBe(true);
      const typescript = calls.filter((argv) => argv.some((arg) => /registry-0-[a-f0-9]{64}\.yml$/.test(arg)));
      expect(typescript).toHaveLength(2);
      expect(typescript[0]).toEqual(typescript[1]);
      const typescriptConfig = typescript[0]![typescript[0]!.indexOf("--config") + 1]!;
      expect(createHash("sha256").update(readFileSync(typescriptConfig)).digest("hex"))
        .toBe(plan.families.find((family) => family.sourceId === "p/typescript")?.configSha256);
      expect(typescript.every((argv) => argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 1")).toBe(true);
      expect(calls.filter((argv) => !argv.some((arg) => arg.includes("local-injection-") || arg.includes("harvey-semgrep-routed-capsules-v1") || arg.endsWith("/xss.yml") || /registry-0-[a-f0-9]{64}\.yml$/.test(arg))).every((argv) =>
        argv.slice(0, 4).join(" ") === "--x-ignore-semgrepignore-files --x-parmap -j 9"
      )).toBe(true);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each([
    ["finding", (output: SemgrepOutput, ruleId: string, target: string) => { output.results!.push({ check_id: ruleId, path: join(target, "a.ts"), start: { line: 2 } }); }],
    ["error", (output: SemgrepOutput, _ruleId: string, target: string) => { output.errors!.push({ type: "Syntax error", path: join(target, "b.ts"), message: "unexpected token" }); }],
    ["scanned path", (output: SemgrepOutput, _ruleId: string, target: string) => { output.paths!.scanned!.push(join(target, "b.ts")); }],
    ["skipped path", (output: SemgrepOutput, _ruleId: string, target: string) => { output.paths!.skipped!.push({ path: join(target, "b.ts"), reason: "analysis_failed_parser_or_internal_error" }); }],
    ["skipped rule", (output: SemgrepOutput, ruleId: string) => { output.skipped_rules!.push({ rule_id: ruleId, reason: "analysis_failed_parser_or_internal_error" }); }],
    ["loaded rule", (output: SemgrepOutput) => { output.time!.rules = output.time!.rules!.slice(1); }],
    ["fixpoint timeout", (output: SemgrepOutput, ruleId: string, target: string) => { output.time!.fixpoint_timeouts!.push({
      error_type: "Fixpoint timeout", severity: "warn",
      message: `Fixpoint timeout while performing taint analysis at ${join(target, "b.ts")}:1:0 [rules: 1, first: ${ruleId}]`,
      location: { path: join(target, "b.ts"), start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
    }); }],
  ] as const)("rejects local-xss before output/cache when only command two changes its semantic %s population", async (_name, mutate) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-xss-drift-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const envelope = (ruleIds: readonly string[]): SemgrepOutput => ({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [join(target, "a.ts")], skipped: [] },
        time: { rules: [...ruleIds], fixpoint_timeouts: [] },
      });
      for (const family of plan.families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(JSON.stringify(envelope(partition.ownedRuleIds)));
          continue;
        }
        const first = envelope(family.ruleIds);
        semgrepMock.outputs.push(JSON.stringify(first));
        if (family.verification === "paired-cold-exact") {
          const second = structuredClone(first);
          if (family.id === "local-xss") mutate(second, family.ruleIds[0]!, target);
          semgrepMock.outputs.push(JSON.stringify(second));
        }
      }
      const run = await runSemgrepPartitioned(target, registry, {
        dir: cache, mode: "read-write", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(run.result).toEqual({});
      expect(run.executionPlan).toBeUndefined();
      expect(run.failure).toMatch(/paired cold.*local-xss.*differ/i);
      expect(existsSync(join(cache, "semgrep-families", "local-xss"))).toBe(false);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("retains a local-xss drift only as non-reusable evidence and executes the same key twice again", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-xss-failure-evidence-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const xss = plan.families.find((family) => family.id === "local-xss")!;
      const envelope = (ruleIds: readonly string[]): SemgrepOutput => ({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [join(target, "a.ts")], skipped: [] },
        time: { rules: [...ruleIds], fixpoint_timeouts: [] },
      });
      for (const family of plan.families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(JSON.stringify(envelope(partition.ownedRuleIds)));
          continue;
        }
        const first = envelope(family.ruleIds);
        semgrepMock.outputs.push(JSON.stringify(first));
        if (family.verification === "paired-cold-exact") {
          const second = structuredClone(first);
          if (family.id === "local-xss") second.time!.fixpoint_timeouts!.push({
            error_type: "Fixpoint timeout", severity: "warn",
            message: `Fixpoint timeout while performing taint analysis at ${join(target, "b.ts")}:1:0 [rules: 1, first: ${family.ruleIds[0]!}]`,
            location: { path: join(target, "b.ts"), start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
          });
          semgrepMock.outputs.push(JSON.stringify(second));
        }
      }
      const options = {
        dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      };
      const failed = await runSemgrepPartitioned(target, registry, options);
      expect(failed.failure).toMatch(/paired cold.*local-xss.*taintCoverage/i);
      expect(existsSync(join(cache, "semgrep-families", "local-xss"))).toBe(false);
      const failureKeyDirs = readNamesSafe(join(cache, "semgrep-family-failures", "local-xss"));
      expect(failureKeyDirs).toHaveLength(1);
      const failureFiles = readNamesSafe(join(cache, "semgrep-family-failures", "local-xss", failureKeyDirs[0]!));
      expect(failureFiles).toHaveLength(1);
      const evidence = JSON.parse(readFileSync(join(cache, "semgrep-family-failures", "local-xss", failureKeyDirs[0]!, failureFiles[0]!), "utf8")) as {
        reusable: boolean;
        failure: { mismatchFields: string[]; timeoutTelemetry: Array<{ components: Array<{ fixpointTimeouts: unknown[] }> }>; attempts: Array<{ attempt: number; components: unknown[] }> };
      };
      expect(evidence).toMatchObject({
        reusable: false,
        failure: {
          mismatchFields: expect.arrayContaining(["taintCoverage", "diagnosticCensus"]),
          attempts: [{ attempt: 1, components: [] }, { attempt: 2, components: [] }],
        },
      });
      expect(evidence.failure.timeoutTelemetry.map((attempt) => attempt.components[0]!.fixpointTimeouts.length)).toEqual([0, 1]);

      semgrepMock.outputs.length = 0;
      const stable = JSON.stringify(envelope(xss.ruleIds));
      semgrepMock.outputs.push(stable, stable);
      const callsBeforeRerun = semgrepArgvs().length;
      const rerun = await runSemgrepPartitioned(target, registry, options);
      expect(rerun.failure).toBeUndefined();
      expect(rerun.records.find((record) => record.family === "local-xss")?.cache).toBe("miss");
      expect(semgrepArgvs().length - callsBeforeRerun).toBe(2);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects p/typescript timeout drift before cache admission and retains both raw attempts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-typescript-drift-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const typescript = plan.families.find((family) => family.sourceId === "p/typescript")!;
      expect(typescript).toMatchObject({ verification: "paired-cold-exact" });
      const envelope = (ruleIds: readonly string[]): SemgrepOutput => ({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [join(target, "a.ts")], skipped: [] },
        time: { rules: [...ruleIds], fixpoint_timeouts: [] },
      });
      for (const family of plan.families) {
        if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(JSON.stringify(envelope(partition.ownedRuleIds)));
          continue;
        }
        const first = envelope(family.ruleIds);
        semgrepMock.outputs.push(JSON.stringify(first));
        if (family.verification === "paired-cold-exact") {
          const second = structuredClone(first);
          if (family.sourceId === "p/typescript") second.time!.fixpoint_timeouts!.push({
            error_type: "Fixpoint timeout", severity: "warn",
            message: `Fixpoint timeout while performing taint analysis at ${join(target, "a.ts")}:1:0 [rules: 1, first: ${family.ownedTaintRuleIds[0]!}]`,
            location: { path: join(target, "a.ts"), start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
          });
          semgrepMock.outputs.push(JSON.stringify(second));
        }
      }
      const options = {
        dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      };
      const failed = await runSemgrepPartitioned(target, registry, options);
      expect(failed.result).toEqual({});
      expect(failed.executionPlan).toBeUndefined();
      expect(failed.failure).toMatch(/paired cold.*registry-0-p-typescript.*taintCoverage.*diagnosticCensus/i);
      expect(existsSync(join(cache, "semgrep-families", typescript.id))).toBe(false);
      const failureKeyDirs = readNamesSafe(join(cache, "semgrep-family-failures", typescript.id));
      expect(failureKeyDirs).toHaveLength(1);
      const failureFiles = readNamesSafe(join(cache, "semgrep-family-failures", typescript.id, failureKeyDirs[0]!));
      expect(failureFiles).toHaveLength(1);
      const evidence = JSON.parse(readFileSync(join(cache, "semgrep-family-failures", typescript.id, failureKeyDirs[0]!, failureFiles[0]!), "utf8")) as {
        reusable: boolean;
        failure: { mismatchFields: string[]; timeoutTelemetry: Array<{ components: Array<{ fixpointTimeouts: unknown[] }> }>; attempts: Array<{ attempt: number; merged: { receipt: { taintCoverage: string; semanticSha256: string } } }> };
      };
      expect(evidence).toMatchObject({
        reusable: false,
        failure: {
          mismatchFields: expect.arrayContaining(["taintCoverage", "diagnosticCensus"]),
          attempts: [
            { attempt: 1, merged: { receipt: { taintCoverage: "no-timeout-observed" } } },
            { attempt: 2, merged: { receipt: { taintCoverage: "not-assessed" } } },
          ],
        },
      });
      expect(evidence.failure.attempts[0]!.merged.receipt.semanticSha256)
        .not.toBe(evidence.failure.attempts[1]!.merged.receipt.semanticSha256);
      expect(evidence.failure.timeoutTelemetry.map((attempt) => attempt.components[0]!.fixpointTimeouts.length)).toEqual([0, 1]);

    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("retains malformed raw timeout evidence as non-reusable schema-9 failure and re-executes the same key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-timeout-failure-evidence-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const envelope = (ruleIds: readonly string[]): SemgrepOutput => ({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [join(target, "a.ts")], skipped: [] },
        time: { rules: [...ruleIds], fixpoint_timeouts: [] },
      });
      const invalid = (ruleId: string): SemgrepOutput => ({
        ...envelope([ruleId]),
        time: { rules: [ruleId], fixpoint_timeouts: [{
          error_type: "Fixpoint timeout", severity: "warn", message: "unclassified timeout format", future: true,
          location: { path: join(target, "a.ts"), start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
        }] },
      });
      const xss = plan.families.find((family) => family.id === "local-xss")!;
      for (const family of plan.families) {
          if (family.topology === "rule-and-size-routed-file-capsule-v2") {
          for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of family.partitions) semgrepMock.outputs.push(JSON.stringify(envelope(partition.ownedRuleIds)));
        } else {
          const first = JSON.stringify(family.id === "local-xss" ? invalid(family.ruleIds[0]!) : envelope(family.ruleIds));
          semgrepMock.outputs.push(first, ...(family.id !== "local-xss" && family.verification === "paired-cold-exact" ? [first] : []));
        }
        if (family.id === "local-xss") break;
      }
      const options = {
        dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      };
      const failed = await runSemgrepPartitioned(target, registry, options);
      expect(failed.failure).toMatch(/fixpoint timeout row contains an unknown or missing key/i);
      expect(existsSync(join(cache, "semgrep-families", "local-xss"))).toBe(false);
      const keyDirs = readNamesSafe(join(cache, "semgrep-family-failures", "local-xss"));
      expect(keyDirs).toHaveLength(1);
      const evidenceFiles = readNamesSafe(join(cache, "semgrep-family-failures", "local-xss", keyDirs[0]!));
      expect(evidenceFiles).toHaveLength(1);
      const artifact = JSON.parse(readFileSync(join(cache, "semgrep-family-failures", "local-xss", keyDirs[0]!, evidenceFiles[0]!), "utf8")) as {
        schema: number; reusable: boolean; failure: { rawEvidence: { message: string }; attempts: unknown[] };
      };
      expect(artifact).toMatchObject({ schema: 10, reusable: false, failure: { rawEvidence: { message: "unclassified timeout format", future: true }, attempts: [] } });

      semgrepMock.outputs.push(JSON.stringify(invalid(xss.ruleIds[0]!)));
      const callsBefore = semgrepArgvs().length;
      const failedAgain = await runSemgrepPartitioned(target, registry, options);
      expect(failedAgain.failure).toMatch(/fixpoint timeout row contains an unknown or missing key/i);
      expect(semgrepArgvs().length - callsBefore).toBe(1);
      expect(readNamesSafe(join(cache, "semgrep-family-failures", "local-xss"))).toEqual(keyDirs);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("has a physical failing direction when the local-xss paired policy is reverted", () => {
    const source = readFileSync(new URL("./semgrep.ts", import.meta.url), "utf8");
    const assertPolicy = (implementation: string): void => {
      expect(implementation).toContain('const LOCAL_XSS_FAMILY = "local-xss"');
      expect(implementation).toContain("new Set([LOCAL_XSS_FAMILY");
    };
    expect(() => assertPolicy(source)).not.toThrow();
    const reverted = source.replace('const LOCAL_XSS_FAMILY = "local-xss"', 'const LOCAL_XSS_FAMILY = "local-xss-reverted"');
    expect(reverted).not.toBe(source);
    expect(() => assertPolicy(reverted)).toThrow();
  });

  it("has a physical failing direction when the p/typescript source policy is neutralized", () => {
    const source = readFileSync(new URL("./semgrep.ts", import.meta.url), "utf8");
    const assertPolicy = (implementation: string): void => {
      expect(implementation).toContain('const SEMGREP_PAIRED_SOURCE_IDENTITIES = new Set(["p/typescript"])');
      expect(implementation).toContain("SEMGREP_PAIRED_SOURCE_IDENTITIES.has(family.sourceId)");
    };
    expect(() => assertPolicy(source)).not.toThrow();
    const reverted = source.replace('new Set(["p/typescript"])', "new Set([])");
    expect(reverted).not.toBe(source);
    expect(() => assertPolicy(reverted)).toThrow();
  });

  it("rejects an executed rule that is absent from the bound family config receipt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-partitioned-unknown-rule-"));
    try {
      const target = join(dir, "target");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const output = (ruleIds: string[]): string => JSON.stringify({
        version: "1.173.0", results: [], errors: [], paths: { scanned: [join(target, "a.ts")], skipped: [] }, time: { rules: ruleIds, fixpoint_timeouts: [] },
      });
      for (const [ordinal, family] of plan.families.entries()) {
        const rules = ordinal === 0 ? [...family.ruleIds, "unregistered-runtime-rule"] : family.ruleIds;
        const envelope = output(rules);
        semgrepMock.outputs.push(envelope, ...(family.verification === "paired-cold-exact" ? [envelope] : []));
      }
      const run = await runSemgrepPartitioned(target, registry, {
        dir: join(dir, "cache"), mode: "off", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(plan.families).not.toHaveLength(0);
      expect(run.executionPlan).toBeUndefined();
      expect(run.failure).toMatch(/executed rule.*absent from the bound config receipt.*unregistered-runtime-rule/i);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("retains every family as nonreusable NotAssessed when scanned candidates have an empty loaded-rule envelope", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-empty-loaded-rules-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      const path = join(target, "a.ts");
      writeFileSync(path, "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const emptyLoaded = JSON.stringify({
        version: "1.173.0", results: [], errors: [], skipped_rules: [],
        paths: { scanned: [path], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] },
      });
      const options = {
        dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      };
      const before = semgrepArgvs().length;
      semgrepMock.outputs.push(...Array.from({ length: 64 }, () => emptyLoaded));
      const first = await runSemgrepPartitioned(target, registry, options);
      const afterFirst = semgrepArgvs().length;
      semgrepMock.outputs.push(...Array.from({ length: 64 }, () => emptyLoaded));
      const second = await runSemgrepPartitioned(target, registry, options);
      expect(first.failure).toBeUndefined();
      expect(second.failure).toBeUndefined();
      expect(first.executionPlan?.status).toBe("partial");
      expect(second.executionPlan?.status).toBe("partial");
      expect(first.records).toHaveLength(semgrepExecutionPlanReceipt(registry, target).families.length);
      expect(first.records.every((record) => record.unitsExamined === 0 && record.execution?.status === "not-assessed")).toBe(true);
      expect(second.records.every((record) => record.unitsExamined === 0 && record.execution?.status === "not-assessed")).toBe(true);
      expect(afterFirst - before).toBeGreaterThan(first.records.length);
      expect(semgrepArgvs().length - afterFirst).toBe(afterFirst - before);
      expect(existsSync(join(cache, "semgrep-families", "registry-0-p-typescript"))).toBe(false);
      expect(existsSync(join(cache, "semgrep-family-assessments", "registry-0-p-typescript"))).toBe(true);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("delivers every all-empty candidate-bearing family as NotAssessed through the shipping registry and repeats the engine work", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-shipping-empty-envelope-"));
    const target = join(dir, "target");
    const cache = join(dir, "cache");
    mkdirSync(target);
    writeFileSync(join(target, "a.ts"), "export {};\n");
    const registry = seedRegistrySnapshot(dir).files;
    writeFileSync(registry[5]!, "rules:\n  - id: fixture-registry-xml\n    message: fixture\n    severity: WARNING\n    languages: [xml]\n    pattern: <root>$X</root>\n");
    const context = new MechanicalScanContext(target);
    const repeatedContext = new MechanicalScanContext(target);
    const emptyLoaded = JSON.stringify({ version: "1.173.0", results: [], errors: [], skipped_rules: [], paths: { scanned: [join(target, "a.ts")], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } });
    const phaseCache = { dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree", implementation: { semgrep: "implementation" }, externalInputs: { semgrep: { semgrep: "1.173.0" } }, materializedInputs: { semgrep: registry }, semgrepFamilies: { dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree", implementation: "implementation", externalInputs: { semgrep: "1.173.0" } } };
    try {
      semgrepMock.outputs.push(...Array.from({ length: 64 }, () => emptyLoaded));
      const before = semgrepArgvs().length;
      const cold = await runRegisteredSemgrepEngines({ context, unitsExamined: context.paths.length, phaseCache });
      const afterCold = semgrepArgvs().length;
      semgrepMock.outputs.push(...Array.from({ length: 64 }, () => emptyLoaded));
      const repeated = await runRegisteredSemgrepEngines({ context: repeatedContext, unitsExamined: repeatedContext.paths.length, phaseCache });
      expect(cold.executionPlan?.status).toBe("partial");
      expect(repeated.executionPlan?.status).toBe("partial");
      expect(cold.executionPlan?.families.every((family) => family.status === "not-assessed")).toBe(true);
      expect(cold.findings.filter((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-"))).toHaveLength(cold.executionPlan!.families.length);
      expect(cold.records).toMatchObject([{ status: "not-assessed", unitsExamined: 0, notAssessed: { inventory: { selectedUnits: 0 } } }]);
      expect(cold.records[0]!.findings).toBe(cold.findings.length);
      const xml = cold.findings.find((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-REGISTRY-5-"));
      expect(xml?.assessment?.reason).toBe("Rule language selection is unresolved for: xml.");
      const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, cold.findings, {
        client: "Shipping Semgrep XML reason fixture", subtitle: "Client report", date: "2026-09-26", commit: "f19515bf", auditor: "Harvey",
        confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Controlled registry envelope",
        scope: "controlled source fixture", methodology: "shipping registry through report assembly", outOfScope: "No live target or browser export",
      }, [], {});
      const html = buildHtml(document);
      // GitLab #1461 — NotAssessed rows are disclosures and render in full rather than rolling up.
      expect(html).not.toContain("more Info finding(s) of this shape are not individually rendered");
      // GitLab #3157: each row declares a coverage class, so it is listed once under that class's heading with its own reason,
      // whatever population its producer counts it in; a scope row there shows its reason and impact, not its taxonomy.
      for (const finding of cold.findings) {
        expect(html.split(`data-finding-id="${findingIdAttribute(finding.id)}"`).length - 1, finding.id).toBe(1);
        expect(html, finding.id).toContain(esc(finding.evidence));
      }
      expect(html).toContain("Rule language selection is unresolved for: xml.");
      expect(html).toContain(xml!.id);
      expect(semgrepArgvs().length - afterCold).toBe(afterCold - before);
    } finally {
      semgrepMock.outputs.length = 0;
      context.dispose();
      repeatedContext.dispose();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not copy a monolithic YAML family result or scanned path into no-applicable families", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-monolithic-family-projection-"));
    const target = join(dir, "target");
    mkdirSync(target);
    writeFileSync(join(target, "config.yaml"), "control: yes\n");
    const registry = CACHE_REGISTRY_PACKS.map((pack, index) => {
      const path = join(dir, `registry-${index}.yml`);
      writeFileSync(path, `rules:\n  - id: acceptance-${index}\n    message: control\n    severity: WARNING\n    languages: [${index === 1 ? "yaml" : "typescript"}]\n    pattern: $X\n`);
      return path;
    });
    semgrepMock.handler = (argv) => {
      const targetRoot = argv.at(-1)!;
      const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
      const yaml = configs.some((config) => readFileSync(config, "utf8").includes("acceptance-1"));
      const path = join(targetRoot, "config.yaml");
      return JSON.stringify({
        version: "1.173.0",
        results: yaml ? [{ check_id: "acceptance-1", path, start: { line: 1 } }] : [],
        errors: [], skipped_rules: [],
        paths: { scanned: yaml ? [path] : [], skipped: [] },
        time: { rules: yaml ? ["acceptance-1"] : [], fixpoint_timeouts: [] },
      });
    };
    try {
      const run = runSemgrep(target, registry);
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(run.result.results).toHaveLength(1);
      const yaml = run.executionPlan!.families.find((family) => family.sourceId === "p/react")!;
      expect(yaml).toMatchObject({ status: "succeeded", attempts: [{ scanned: ["<SEMGREP_TARGET_ROOT>/config.yaml"], resultCount: 1 }] });
      const noApplicable = run.executionPlan!.families.filter((family) => family.status === "not-applicable");
      expect(noApplicable.length).toBeGreaterThan(10);
      expect(noApplicable.every((family) => family.attempts.every((attempt) => attempt.scanned.length === 0 && attempt.resultCount === 0))).toBe(true);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #3037: a pack run in the shared command keeps only the paths of its own results in its receipt, so one that found
  // nothing has none; the shared command's own count, returned by runSemgrep, is what its notice's class reads.
  it("returns the shared command's own scanned count, and reads method-limit for an unresolved pack that found nothing", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-monolithic-scanned-count-"));
    const target = join(dir, "target");
    mkdirSync(target);
    writeFileSync(join(target, "a.ts"), "export const x = 1;\n");
    const registry = CACHE_REGISTRY_PACKS.map((_pack, index) => {
      const path = join(dir, `registry-${index}.yml`);
      const extra = index === 3 || index === 5 ? `  - id: unresolved-${index}\n    message: m\n    severity: WARNING\n    languages: [fixture-unresolved-language]\n    pattern: $X\n` : "";
      writeFileSync(path, `rules:\n  - id: fixture-${index}\n    message: m\n    severity: WARNING\n    languages: [typescript]\n    pattern: eval($X)\n${extra}`);
      return path;
    });
    // Every rule loads, the command scans the one file and finds nothing.
    let scanned = [join(target, "a.ts")];
    semgrepMock.handler = (argv) => {
      const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
      const loaded = configs.flatMap((config) => [...readFileSync(config, "utf8").matchAll(/^\s*-\s+id: (.+)$/gm)].map((match) => match[1]!));
      return JSON.stringify({ version: "1.173.0", results: [], errors: [], skipped_rules: [], paths: { scanned: scanned.map((path) => path.replace(target, argv.at(-1)!)), skipped: [] }, time: { rules: loaded, fixpoint_timeouts: [] } });
    };
    try {
      const run = runSemgrep(target, registry);
      expect(run.failure).toBeUndefined();
      expect(run.monolithicScanned).toBeGreaterThan(0);
      const unresolved = run.executionPlan!.families.filter((family) => family.status === "not-assessed" && family.verification === "single");
      expect(unresolved.length).toBeGreaterThanOrEqual(2);
      // The family's own receipt has no scanned path: the defect this count answers.
      expect(unresolved.every((family) => family.attempts.every((attempt) => attempt.scanned.length === 0 && attempt.resultCount === 0))).toBe(true);
      const rows = semgrepApplicabilityFindings(run.executionPlan!, run.monolithicScanned).filter((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-"));
      expect(rows.length).toBeGreaterThanOrEqual(2);
      expect(rows.map((row) => row.coverageClass)).toEqual(rows.map(() => "method-limit"));
      // The same receipt without the command's count reads core-not-run: the count is what carries the decision.
      expect(semgrepApplicabilityFindings(run.executionPlan!).filter((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-")).every((row) => row.coverageClass === "core-not-run")).toBe(true);
      // A command that scanned nothing returns zero.
      scanned = [];
      expect(runSemgrep(target, registry).monolithicScanned).toBe(0);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab#3697: the shared command reports a taint timeout by file only, and a family whose rules are not taint rules read it as
  // its own, which threw and discarded every result.
  describe("a taint timeout in the shared command (GitLab#3697)", () => {
    const TAINT = "mode: taint\n    pattern-sources: [{pattern: source($X)}]\n    pattern-sinks: [{pattern: sink($X)}]";
    /** Two files, one finding in each from the p/react fixture (not a taint rule), and a timeout on every path in `timeouts`. */
    const runWithTimeouts = (timeouts: string[], options: { taintLoaded?: boolean; unresolvedTaint?: boolean; script?: { path: string; text?: string; mode?: number }; onlyScript?: boolean } = {}): ReturnType<typeof runSemgrep> => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-shared-timeout-"));
      const target = join(dir, "target");
      mkdirSync(target);
      const sources = options.onlyScript ? [] : ["a.ts", "b.ts"];
      for (const name of sources) writeFileSync(join(target, name), "x\n");
      if (options.script) {
        const path = join(target, options.script.path);
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, options.script.text ?? "#!/usr/bin/env node\nx\n");
        chmodSync(path, options.script.mode ?? 0o755);
      }
      const registry = CACHE_REGISTRY_PACKS.map((_pack, index) => {
        const path = join(dir, `registry-${index}.yml`);
        const extra = options.unresolvedTaint && index === 3 ? `  - id: unresolved-taint\n    message: m\n    severity: WARNING\n    languages: [fixture-unresolved-language]\n    ${TAINT}\n` : "";
        writeFileSync(path, `rules:\n  - id: fixture-${index}\n    message: m\n    severity: WARNING\n    languages: [typescript]\n    pattern: eval($X)\n${extra}`);
        return path;
      });
      semgrepMock.handler = (argv) => {
        const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
        const rules = configs.flatMap((config) => (parseYaml(readFileSync(config, "utf8")) as { rules: Array<{ id: string; mode?: string }> }).rules);
        const shared = rules.some((rule) => rule.id === "fixture-1");
        const loaded = rules.filter((rule) => !shared || options.taintLoaded !== false || rule.mode !== "taint").map((rule) => rule.id);
        const at = (name: string): string => join(target, name);
        return JSON.stringify({
          version: "1.173.0", errors: [], skipped_rules: [],
          results: shared ? sources.map((name) => ({ check_id: "fixture-1", path: at(name), start: { line: 1 } })) : [],
          paths: { scanned: [...sources, ...(options.script ? [options.script.path] : [])].map(at), skipped: [] },
          time: { rules: loaded, fixpoint_timeouts: shared ? timeouts.map((name) => ({
            error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout while performing taint analysis",
            location: { path: at(name), start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
          })) : [] },
        });
      };
      try {
        return runSemgrep(target, registry);
      } finally {
        semgrepMock.handler = undefined;
        rmSync(dir, { recursive: true, force: true });
      }
    };
    const timedOut = (run: ReturnType<typeof runSemgrep>): string[] => run.executionPlan!.families.filter((family) => family.taintCoverage === "not-assessed").map((family) => family.id);

    it.each([[["a.ts"]], [["b.ts"]], [["a.ts", "b.ts"]], [["b.ts", "a.ts", "a.ts"]]])("keeps every result and discloses the timeout only for families with a loaded taint rule: %j", (timeouts) => {
      const run = runWithTimeouts(timeouts);
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(run.result.results).toHaveLength(2);
      const expected = run.executionPlan!.families.filter((family) => family.verification === "single" && family.loadedTaintRuleIds.length > 0).map((family) => family.id);
      expect(expected).toContain("local-auth");
      expect(expected.some((id) => id.startsWith("registry-1"))).toBe(false);
      expect(timedOut(run)).toEqual(expected);
      const paths = [...new Set(timeouts)].sort().map((name) => `<SEMGREP_TARGET_ROOT>/${name}`);
      const auth = run.executionPlan!.families.find((family) => family.id === "local-auth")!;
      expect(auth.attempts[0]!.diagnosticCensus.fixpointTimeoutRecords).toHaveLength(timeouts.length);
      const rows = semgrepTaintNotAssessedFindings(run.executionPlan!);
      expect(rows.map((row) => row.id)).toEqual(expected.map((id) => `SEM-TAINT-NA-${id}`));
      for (const row of rows) expect(row.evidence).toContain(`[${paths.join(", ")}]`);
    });

    it("reports no taint gap when nothing timed out", () => {
      const run = runWithTimeouts([]);
      expect(run.result.results).toHaveLength(2);
      expect(timedOut(run)).toEqual([]);
      expect(semgrepTaintNotAssessedFindings(run.executionPlan!)).toEqual([]);
    });

    it("fails loudly on a timeout that no loaded taint family covers", () => {
      const reason = "Semgrep reported a fixpoint timeout that belongs to no loaded taint family: ";
      expect(runWithTimeouts(["a.ts"], { taintLoaded: false }).failure).toBe(`${reason}a.ts`);
      const script = { path: "bin/run" };
      expect(runWithTimeouts(["bin/run", "a.ts"], { taintLoaded: false, script }).failure).toBe(`${reason}a.ts, bin/run`);
      expect(runWithTimeouts(["odd\u001b\nname.ts"], { taintLoaded: false }).failure).toBe(`${reason}odd%1B%0Aname.ts`);
    });

    // 365-R1-1: Semgrep runs JavaScript rules on an executable file that starts with a node shebang line, whatever its extension
    // (measured on 1.173.0), and Harvey's candidate lists go by extension. A family that lists every file (local-headers) must not
    // settle the timeout for the others.
    const taintFamilies = (run: ReturnType<typeof runSemgrep>): string[] => run.executionPlan!.families.filter((family) => family.verification === "single" && family.loadedTaintRuleIds.length > 0).map((family) => family.id);
    const local = ["local-auth", "local-base", "local-headers", "local-library-taint"];

    it.each([
      ["bin/run", ["bin/run"]], ["bin/run.py", ["bin/run.py"]], ["bin/run", ["a.ts", "bin/run"]], ["bin/run", ["bin/run", "a.ts"]],
    ])("gives a timeout on the executable script %s to every loaded taint family: %j", (path, timeouts) => {
      for (const unresolvedTaint of [false, true]) {
        const run = runWithTimeouts(timeouts, { script: { path }, unresolvedTaint });
        expect(run.failure).toBeUndefined();
        expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
        expect(run.result.results).toHaveLength(2);
        expect(timedOut(run)).toEqual(taintFamilies(run));
        expect(timedOut(run)).toEqual(unresolvedTaint ? [expect.stringMatching(/^registry-3-/), ...local] : local);
        const auth = semgrepTaintNotAssessedFindings(run.executionPlan!).find((row) => row.id === "SEM-TAINT-NA-local-auth");
        expect(auth!.evidence).toContain(`<SEMGREP_TARGET_ROOT>/${path}`);
      }
    });

    it.each([
      ["not executable", { path: "run.py", mode: 0o644 }],
      ["no shebang line", { path: "run.py", text: "x\n" }],
    ])("leaves a timeout on another language's file with the families that list it: %s", (_label, script) => {
      expect(timedOut(runWithTimeouts(["run.py"], { script }))).toEqual(["local-headers"]);
    });

    it("discloses the timeout for a family that listed no file at all", () => {
      const run = runWithTimeouts(["bin/run"], { script: { path: "bin/run", text: "#!/opt/acme/run\nx\n" }, onlyScript: true });
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      const rows = semgrepTaintNotAssessedFindings(run.executionPlan!);
      expect(rows.map((row) => row.id)).toEqual(local.map((id) => `SEM-TAINT-NA-${id}`));
      expect(rows[0]!.evidence).toContain("Examined scope: not established for this family");
      // GitLab#3721: a node script is on the list of every JavaScript family, so its scope is known.
      const listed = runWithTimeouts(["bin/run"], { script: { path: "bin/run" }, onlyScript: true });
      const listedRows = semgrepTaintNotAssessedFindings(listed.executionPlan!);
      expect(listedRows.map((row) => row.id)).toEqual(local.map((id) => `SEM-TAINT-NA-${id}`));
      for (const row of listedRows) expect(row.evidence).toContain("Examined scope: 1 scanned path(s)");
    });

    it.each([false, true])("gives a timeout on a path no resolved family lists to every loaded taint family (unresolved family present: %s)", (unresolvedTaint) => {
      const run = runWithTimeouts(["node_modules/c.ts"], { unresolvedTaint });
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(run.result.results).toHaveLength(2);
      expect(timedOut(run)).toEqual(unresolvedTaint ? [expect.stringMatching(/^registry-3-/), ...local] : local);
      if (!unresolvedTaint) return;
      const [row] = semgrepTaintNotAssessedFindings(run.executionPlan!);
      expect(row).toMatchObject({ id: `SEM-TAINT-NA-${timedOut(run)[0]}`, coverageClass: "core-not-run" });
      expect(row!.evidence).toContain("[<SEMGREP_TARGET_ROOT>/node_modules/c.ts]");
      expect(row!.evidence).toContain("Examined scope: not established for this family");
    });
  });

  // GitLab#3721: Semgrep picks a script by its first line as well as by its extension. A result in one that no candidate list held
  // failed the pass and discarded every result.
  describe("a script Semgrep selects by its first line (GitLab#3721)", () => {
    type Script = { path: string; text?: string; mode?: number };
    const LANGUAGE_BY_PACK = ["typescript", "javascript", "python", "bash", "ruby", "php"];
    const NODE = "#!/usr/bin/env node\nx\n";
    /** One rule per language, each in its own family; `check` reads the target while it exists. */
    const inTarget = <T,>(scripts: readonly Script[], check: (target: string, registry: string[]) => T, languages: readonly string[] = LANGUAGE_BY_PACK): T => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-shebang-"));
      const target = join(dir, "target");
      try {
        for (const script of scripts) {
          const path = join(target, script.path);
          mkdirSync(dirname(path), { recursive: true });
          writeFileSync(path, script.text ?? NODE);
          chmodSync(path, script.mode ?? 0o755);
        }
        const registry = CACHE_REGISTRY_PACKS.map((_pack, index) => {
          const path = join(dir, `registry-${index}.yml`);
          writeFileSync(path, `rules:\n  - id: fixture-${index}\n    message: m\n    severity: WARNING\n    languages: [${languages[index]}]\n    pattern: eval($X)\n`);
          return path;
        });
        return check(target, registry);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };
    const population = (families: readonly { sourceId: string; applicabilityPopulation: { candidatePaths: string[]; sha256: string } }[], language: string): { candidatePaths: string[]; sha256: string } =>
      families.find((family) => family.sourceId === CACHE_REGISTRY_PACKS[LANGUAGE_BY_PACK.indexOf(language)])!.applicabilityPopulation;
    const languagesOf = (script: Omit<Script, "path">, path = "bin/run", languages: readonly string[] = LANGUAGE_BY_PACK): string[] => inTarget([{ path, ...script }], (target, registry) => {
      const { families } = semgrepExecutionPlanReceipt(registry, target);
      return languages.filter((_language, index) => families[index]!.applicabilityPopulation.candidatePaths.includes(path));
    }, languages);
    /** A finding of `fixture-<index>` in each named file, from the shared command. */
    const scan = (scripts: readonly Script[], findings: readonly (readonly [string, number])[]): ReturnType<typeof runSemgrep> => inTarget(scripts, (target, registry) => {
      semgrepMock.handler = (argv) => {
        const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
        const rules = configs.flatMap((config) => (parseYaml(readFileSync(config, "utf8")) as { rules: Array<{ id: string }> }).rules.map((rule) => rule.id));
        return JSON.stringify({
          version: "1.173.0", errors: [], skipped_rules: [],
          results: findings.filter(([, index]) => rules.includes(`fixture-${index}`)).map(([path, index]) => ({ check_id: `fixture-${index}`, path: join(target, path), start: { line: 2 } })),
          paths: { scanned: scripts.map((script) => join(target, script.path)), skipped: [] },
          time: { rules, fixpoint_timeouts: [] },
        });
      };
      try {
        return runSemgrep(target, registry);
      } finally {
        semgrepMock.handler = undefined;
      }
    });

    it.each([
      ["bin/run first", ["bin/run", "src/a.js", "tool.py"]],
      ["bin/run last", ["tool.py", "src/a.js", "bin/run"]],
    ])("keeps every result when executable node scripts hold a finding: %s", (_label, order) => {
      const run = scan(order.map((path) => ({ path })), order.map((path) => [path, 1] as const));
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(parseSemgrepFindings(run.result).map((finding) => finding.location.replace(/^.*\/target\//, "")).sort()).toEqual(["bin/run:2", "src/a.js:2", "tool.py:2"]);
      const family = run.executionPlan!.families.find((row) => row.sourceId === CACHE_REGISTRY_PACKS[1])!;
      expect(family.status).toBe("succeeded");
      expect(family.applicabilityPopulation.candidatePaths).toEqual(["bin/run", "src/a.js", "tool.py"]);
      expect(family.attempts[0]).toMatchObject({ resultCount: 3, scanned: ["bin/run", "src/a.js", "tool.py"].map((path) => `<SEMGREP_TARGET_ROOT>/${path}`) });
      // The python family lists tool.py by its extension and no node script; the ruby family still has nothing to read.
      expect(population(run.executionPlan!.families, "python").candidatePaths).toEqual(["tool.py"]);
      expect(population(run.executionPlan!.families, "ruby").candidatePaths).toEqual([]);
    });

    it("counts a target whose only JavaScript is such a script as read, not as having no applicable file", () => {
      const run = scan([{ path: "bin/run" }], []);
      const rows = semgrepApplicabilityFindings(run.executionPlan!, run.monolithicScanned).filter((row) => row.title.includes("had no applicable target files")).map((row) => row.title);
      expect(rows.some((title) => title.includes("registry-1-"))).toBe(false);
      expect(rows.some((title) => title.includes("registry-4-"))).toBe(true);
    });

    // Each row was measured against Semgrep 1.173.0 with one rule per language: an interpreter's name anywhere in the first line
    // selects the file when a space or the end of the line follows it.
    it.each([
      ["#!/usr/bin/env node", ["javascript"]],
      ["#!/usr/bin/env -S node --flag", ["javascript"]],
      ["#!/usr/bin/env -Snode", ["javascript"]],
      ["#! /usr/local/bin/node", ["javascript"]],
      ["#!/usr/bin/env node\r", ["javascript"]],
      ["#!/usr/bin/env\tnodejs", ["javascript"]],
      ["#!/usr/bin/env -S bun tool.mjs", ["javascript"]],
      ["#!/usr/bin/env ts-node", ["typescript", "javascript"]],
      ["#!/bin/sh", ["bash"]],
      ["#!/bin/zsh -e", ["bash"]],
      ["#!/usr/bin/python3", ["python"]],
      ["#!/usr/bin/env python2", ["python"]],
      ["#!/usr/bin/env jruby", ["ruby"]],
      ["#!/usr/bin/php", ["php"]],
      ["#!/usr/bin/env -S node python", ["javascript", "python"]],
      ["#!/bin/sh\n# run with node", ["bash"]],
      [`#!${" ".repeat(249)}node`, ["javascript"]],
      [`#!${" ".repeat(250)}node`, []],
      // Semgrep counts characters, not bytes, and a character outside the basic plane is one.
      [`#!/${"\u00e9".repeat(200)}/node`, ["javascript"]],
      [`#!/${"\u{1F600}".repeat(240)}/node`, ["javascript"]],
      [`#!${"\u00e9".repeat(249)}node`, ["javascript"]],
      [`#!${"\u00e9".repeat(250)}node`, []],
      ["#!/usr/bin/env node\tx", []],
      ["#!/usr/bin/env node\u00a0 ", ["javascript"]],
      ["#!/usr/bin/env node\uFEFF", []],
      ["#!/usr/bin/env node\r# python", ["javascript"]],
      ["#!/usr/bin/env node22", []],
      ["#!/usr/bin/env Node", []],
      ["#!/usr/bin/env -S 'node' x", []],
      ["#!/usr/bin/env node;", []],
      ["#!/usr/bin/env node\u00a0x", []],
      ["#!/usr/bin/env python3.11", []],
      ["#!/usr/bin/env bun", []],
      ["#!/usr/bin/env\nnode", []],
      ["// node", []],
      [" #!/usr/bin/env node", []],
      ["\uFEFF#!/usr/bin/env node", []],
      ["\n#!/usr/bin/env node", []],
    ])("lists an executable file under the languages Semgrep runs on it: %j", (line, languages) => {
      expect(languagesOf({ text: `${line}\nx\n` })).toEqual(languages);
    });

    // Semgrep strips what Python calls white space from the end of the line; the four control bytes and U+0085 are not in JavaScript's set.
    it.each([
      "\t", "\v", "\f", " ", "\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\xa0", "\u1680", "\u2000", "\u2003", "\u200a", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000",
    ].map((character) => [character.codePointAt(0)!.toString(16), character]))("lists a script whose first line ends in the white space character U+%s", (_code, character) => {
      expect(languagesOf({ text: `#!/usr/bin/env node${character}\nx\n` })).toEqual(["javascript"]);
      expect(languagesOf({ text: `#!/usr/bin/env node${character}${character}` })).toEqual(["javascript"]);
    });

    it("keeps the result of a script whose first line ends in a no-break space", () => {
      const run = scan([{ path: "bin/run", text: "#!/usr/bin/env node\u00a0\nx\n" }], [["bin/run", 1]]);
      expect(run.failure).toBeUndefined();
      expect(run.result.results).toHaveLength(1);
    });

    it.each([[0o755, true], [0o744, true], [0o500, true], [0o644, false], [0o655, false], [0o611, false], [0o100, false]])("requires the owner's read and execute permission: %o", (mode, listed) => {
      expect(languagesOf({ mode })).toEqual(listed ? ["javascript"] : []);
    });

    // Measured the same way: what Semgrep selects by name.
    it.each([
      ["a.ts", ["typescript", "javascript"]], ["a.tsx", ["typescript", "javascript"]], ["a.mjs", ["javascript"]], ["a.mts", []],
      [".js", ["javascript"]], ["ajs", []], ["a.phtml", ["php"]], ["a.tpl", ["php"]], ["a.pyi", ["python"]],
      ["a.ipynb", ["json"]], ["api.Dockerfile", ["dockerfile"]], ["Dockerfile", ["dockerfile"]], ["Dockerfile.dev", []],
      ["prod-Dockerfile", ["dockerfile"]], ["Dockerfile/a.txt", []], ["a.C", ["cpp"]], ["a.c", []],
      ["a.ktm", ["kotlin"]], ["a.hcl", ["terraform"]], ["a.tofu", ["terraform"]], ["a.hxx", ["cpp"]], ["a.tpp", ["cpp"]],
    ])("lists a file under the languages Semgrep runs on its name: %s", (path, expected) => {
      const file = { text: "x\n", mode: 0o644 };
      expect([...languagesOf(file, path), ...languagesOf(file, path, ["json", "dockerfile", "kotlin", "terraform", "cpp", "go"])]).toEqual(expected);
    });

    it("adds the first line's languages to the extension's", () => {
      expect(languagesOf({}, "tool.py")).toEqual(["javascript", "python"]);
    });

    it.each([
      ["not executable", { path: "bin/run", mode: 0o644 }],
      ["no first line that names an interpreter", { path: "bin/run", text: "x\n" }],
      ["another language's interpreter", { path: "bin/run", text: "#!/usr/bin/env python3\nx\n" }],
    ])("still fails loudly on a result in a file no selection explains: %s", (_label, script) => {
      const run = scan([{ path: "a.js" }, script], [["a.js", 1], ["bin/run", 1]]);
      expect(run.result).toEqual({});
      expect(run.failure).toMatch(/^registry-1-p-react: Semgrep result falls outside its independently selected target population: bin\/run$/);
    });

    it("leaves the population and its digest as they were when no file is selected by its first line", () => {
      const digest = (scripts: readonly Script[]): string => inTarget(scripts, (target, registry) => population(semgrepExecutionPlanReceipt(registry, target).families, "javascript").sha256);
      const alone = digest([{ path: "a.js" }]);
      expect(digest([{ path: "a.js" }, { path: "bin/run", mode: 0o644 }, { path: "notes", text: "x\n" }, { path: "build", text: "#!/bin/sh\nx\n" }])).toBe(alone);
      expect(digest([{ path: "a.js" }, { path: "bin/run" }])).not.toBe(alone);
    });
  });

  // GitLab#3740: one oddly named entry in the target failed the pass and discarded every result. Each case was first measured
  // end to end against Semgrep 1.173.0 on made-up trees; the replies below are what it returned there.
  describe("names that discarded every result (GitLab#3740)", () => {
    const LANGUAGES = ["typescript", "javascript", "python", "bash", "generic", "php"];
    type Reply = { results?: readonly (readonly [string, number])[]; scanned?: readonly string[]; skipped?: readonly (readonly [string, string])[]; /** false: the command loaded no rule, as Semgrep reports when no file of its languages has a name it can decode. */ loaded?: boolean; /** Messages of the error records the command reports. */ errors?: readonly string[] };
    /** `shared`: the command holds the JavaScript fixture rule, so it is the shared command or that rule's own family command. */
    type Command = { argv: string[]; rules: string[]; shared: boolean; excluded: string[] };
    /** A made-up target and one rule per language in its own family; the target is removed once `check` has settled. */
    const inTarget = <T,>(make: (target: string) => void, check: (target: string, registry: string[], dir: string) => T): T => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-odd-names-"));
      const target = join(dir, "target");
      const done = (): void => {
        semgrepMock.handler = undefined;
        rmSync(dir, { recursive: true, force: true });
      };
      let pending = false;
      try {
        mkdirSync(target);
        make(target);
        const registry = LANGUAGES.map((language, index) => {
          const path = join(dir, `registry-${index}.yml`);
          writeFileSync(path, `rules:\n  - id: fixture-${index}\n    message: m\n    severity: WARNING\n    languages: [${language}]\n    pattern: eval($X)\n`);
          return path;
        });
        const result = check(target, registry, dir);
        pending = result instanceof Promise;
        return (pending ? (result as Promise<unknown>).finally(done) : result) as T;
      } finally {
        if (!pending) done();
      }
    };
    const answer = (target: string, reply: (command: Command) => Reply, seen: Command[] = []): void => {
      semgrepMock.handler = (argv) => {
        const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
        const rules = configs.flatMap((config) => (parseYaml(readFileSync(config, "utf8")) as { rules: Array<{ id: string }> }).rules.map((rule) => rule.id));
        const command = { argv, rules, shared: rules.includes("fixture-1"), excluded: argv.flatMap((arg, index) => arg === "--exclude" ? [argv[index + 1]!] : []) };
        seen.push(command);
        const { results = [], scanned = [], skipped = [], loaded = true, errors = [] } = reply(command);
        return JSON.stringify({
          version: "1.173.0", errors: errors.map((message) => ({ code: 2, level: "error", type: "Internal error", message })), skipped_rules: [],
          results: results.filter(([, index]) => rules.includes(`fixture-${index}`)).map(([path, index]) => ({ check_id: `fixture-${index}`, path: join(target, path), start: { line: 1 } })),
          paths: { scanned: scanned.map((path) => join(target, path)), skipped: skipped.map(([path, reason]) => ({ path: join(target, path), reason })) },
          time: { rules: loaded ? rules : [], fixpoint_timeouts: [] },
        });
      };
    };
    const write = (target: string, paths: readonly string[]): void => {
      for (const path of paths) {
        mkdirSync(dirname(join(target, path)), { recursive: true });
        writeFileSync(join(target, path), "eval(a)\n");
      }
    };
    const locations = (run: ReturnType<typeof runSemgrep>): string[] => parseSemgrepFindings(run.result).map((finding) => finding.location.replace(/^.*\/target\//, "")).sort();
    const candidates = (run: ReturnType<typeof runSemgrep>, language: string): string[] => run.executionPlan!.families.find((family) => family.sourceId === CACHE_REGISTRY_PACKS[LANGUAGES.indexOf(language)])!.applicabilityPopulation.candidatePaths;
    const partitionedOptions = (dir: string) => ({ dir: join(dir, "cache"), mode: "off" as const, targetRevision: "revision", targetTree: "tree", implementation: "implementation", externalInputs: { semgrep: "1.173.0" } });

    it.each([
      [["src/a.js", "we\\ird/b\\c.js"]],
      [["we\\ird/b\\c.js", "src/a.js", "a\\b.js"]],
      [["\\.js"]],
    ])("keeps every result when a file or folder name holds a backslash: %j", (paths) => {
      const run = inTarget((target) => write(target, paths), (target, registry) => {
        answer(target, ({ shared }) => ({ results: shared ? paths.map((path) => [path, 1] as const) : [], scanned: paths }));
        return runSemgrep(target, registry);
      });
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(locations(run)).toEqual(paths.map((path) => `${path}:1`).sort());
      expect(candidates(run, "javascript")).toEqual([...paths].sort(comparePosixRelativePaths));
    });

    it("names a result no list holds without letting the file name shape the message", () => {
      const odd = "notes\n\u001b[31m registry-9: ok.txt";
      const run = inTarget((target) => write(target, ["a.js", odd]), (target, registry) => {
        answer(target, ({ shared }) => ({ results: shared ? [["a.js", 1], [odd, 1]] : [], scanned: ["a.js", odd] }));
        return runSemgrep(target, registry);
      });
      expect(run.result).toEqual({});
      expect(run.failure).toBe("registry-1-p-react: Semgrep result falls outside its independently selected target population: notes%0A%1B[31m%20registry-9:%20ok.txt");
    });

    // Semgrep reads a `.git` below the root of a target it does not take for a Git checkout. The reply is the one it gives:
    // with the flag, nothing under the name and one skipped row for it. (A `.git` at the root is refused before Semgrep starts.)
    const GIT_TREES: [string, string[], string[]][] = [
      ["a nested folder and a nested file", ["vendor/.git/hooks/h.js", "pkg/.git"], ["vendor/.git", "pkg/.git"]],
      ["a folder three levels down", ["a/b/c/.git/hooks/h.js", "a/b/c/.git/config"], ["a/b/c/.git"]],
      ["a nested folder first in the walk", [".a/.git/h.js", "z/.git/h.js"], [".a/.git", "z/.git"]],
    ];
    const gitReply = (inside: string[], entries: string[]) => ({ shared, excluded }: Command): Reply => excluded.includes(".git")
      ? { results: shared ? [["src/a.js", 1], ["src/b.js", 1]] : [], scanned: ["src/a.js", "src/b.js"], skipped: excluded.length > 0 ? entries.map((entry) => [entry, "cli_exclude_flags_match"] as const) : [] }
      : { results: shared ? [["src/a.js", 1], ["src/b.js", 1], ...inside.filter((path) => path.endsWith(".js")).map((path) => [path, 1] as const)] : [], scanned: ["src/a.js", "src/b.js", ...inside] };

    it.each(GIT_TREES)("keeps every result when the target holds .git as %s", (_label, inside, entries) => {
      const { run, passedOver } = inTarget((target) => write(target, ["src/a.js", "src/b.js", ...inside]), (target, registry) => {
        answer(target, gitReply(inside, entries));
        const run = runSemgrep(target, registry);
        return { run, passedOver: run.failure ? undefined : semgrepErrorFinding(target, run.result)[0]?.evidence };
      });
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      expect(locations(run)).toEqual(["src/a.js:1", "src/b.js:1"]);
      expect(candidates(run, "javascript")).toEqual(["src/a.js", "src/b.js"]);
      expect(candidates(run, "generic")).toEqual(["src/a.js", "src/b.js"]);
      // The exclusion is disclosed by the row that lists what Semgrep passed over.
      for (const entry of entries) expect(passedOver).toContain(`${entry} (skipped: cli_exclude_flags_match)`);
    });

    it.each(GIT_TREES)("keeps every result of the per-family commands when the target holds .git as %s", async (_label, inside, entries) => {
      const run = await inTarget((target) => write(target, ["src/a.js", "src/b.js", ...inside]), (target, registry, dir) => {
        answer(target, gitReply(inside, entries));
        return runSemgrepPartitioned(target, registry, partitionedOptions(dir));
      });
      expect(run.failure).toBeUndefined();
      expect([...new Set(parseSemgrepFindings(run.result).map((finding) => finding.location.replace(/^.*\/target\//, "")))].sort()).toEqual(["src/a.js:1", "src/b.js:1"]);
    });

    // The routed injection family's own whole-tree command carries no flag yet: GitLab #3747.
    it("gives every whole-tree command but the routed one an exclude flag per name the walk leaves out", () => {
      const seen: Command[] = [];
      const plan = inTarget((target) => write(target, ["src/a.js"]), (target, registry) => {
        answer(target, () => ({ scanned: ["src/a.js"] }), seen);
        expect(runSemgrep(target, registry).failure).toBeUndefined();
        return semgrepExecutionPlanReceipt(registry, target);
      });
      const wholeTree = seen.filter((command) => command.argv.at(-1)!.endsWith("/target"));
      const routedWholeTree = wholeTree.filter((command) => command.argv.some((arg) => arg.includes("local-injection-complement")));
      expect(wholeTree.length).toBeGreaterThan(3);
      expect(routedWholeTree).toHaveLength(2);
      for (const command of wholeTree.filter((row) => !routedWholeTree.includes(row))) expect(command.excluded).toEqual([".git", "node_modules"]);
      expect(seen.filter((command) => !wholeTree.includes(command) || routedWholeTree.includes(command)).flatMap((command) => command.excluded)).toEqual([]);
      const routed = plan.families.find((family) => family.topology !== "single-command-v1")!;
      expect(routed.selector!.excludedDirectories).toEqual([".git", "node_modules"]);
      for (const family of plan.families.filter((row) => row !== routed)) {
        expect(family.argv.flatMap((arg, index) => arg === "--exclude" ? [family.argv[index + 1]] : []), family.id).toEqual(routed.selector!.excludedDirectories);
      }
    });

    // MEASURED on main 2026-12-26: a node_modules folder in a target that is not a Git checkout, beside a family with no file of
    // its languages, failed the pass with "Semgrep reported examined output without scanned-path evidence".
    describe("a command that scanned nothing and names only what its exclude flags passed over", () => {
      const tree = ["notes.txt", "sub/node_modules/n.js", "vendor/.git/h.js"];
      const passedOver = [["sub/node_modules", "cli_exclude_flags_match"], ["vendor/.git", "cli_exclude_flags_match"]] as const;
      // Only a command that holds the rule for every file reads notes.txt.
      const reply = (extra: readonly (readonly [string, string])[] = []) => ({ rules, excluded }: Command): Reply => {
        const reads = rules.includes("fixture-4");
        return { scanned: reads ? ["notes.txt"] : [], skipped: excluded.length > 0 ? [...passedOver, ...(reads ? [] : extra)] : [] };
      };

      it("is a family with no applicable file, in the shared run and in the per-family run", async () => {
        const run = inTarget((target) => write(target, tree), (target, registry) => {
          answer(target, reply());
          return runSemgrep(target, registry);
        });
        expect(run.failure).toBeUndefined();
        expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
        expect(run.executionPlan!.families.find((family) => family.id === "registry-0-p-typescript")).toMatchObject({ status: "not-applicable", verification: "paired-cold-exact" });
        const partitioned = await inTarget((target) => write(target, tree), (target, registry, dir) => {
          answer(target, reply());
          return runSemgrepPartitioned(target, registry, partitionedOptions(dir));
        });
        expect(partitioned.failure).toBeUndefined();
        expect(partitioned.executionPlan!.families.filter((family) => family.status === "not-applicable").length).toBeGreaterThan(2);
      });

      it("still fails loudly when such a command also names a file it skipped for another reason", () => {
        const run = inTarget((target) => write(target, tree), (target, registry) => {
          answer(target, reply([["notes.txt", "too_big"]]));
          return runSemgrep(target, registry);
        });
        expect(run.failure).toMatch(/Semgrep reported examined output without scanned-path evidence$/);
      });
    });

    // GitLab#3769. MEASURED 2026-12-26 with Semgrep 1.173.0 and the six registry packs, before the change, in the shared run
    // and in the per-family run: `app/main.py` beside a 1.5 MB `logo.png` failed the whole pass with 0 results
    // ("registry-0-p-typescript: Semgrep reported examined output without scanned-path evidence"), and so did a Go file beside
    // the image, a Python file beside a 1.5 MB `.ts` or `.py`, and a lone 1.5 MB `.py`. The same trees with one `.ts` or `.js`
    // file completed. The replies below are the ones Semgrep gave: every command names the oversized file as skipped, whatever
    // its rules cover, and scans the files of its own languages.
    describe("a file over Semgrep's size limit beside a family that scanned nothing (GitLab#3769)", () => {
      const READS: Record<string, (path: string) => boolean> = {
        typescript: (path) => path.endsWith(".ts"), javascript: (path) => path.endsWith(".js"), python: (path) => path.endsWith(".py"),
        bash: (path) => path.endsWith(".sh"), generic: () => true, php: (path) => path.endsWith(".php"),
      };
      const sized = (tree: readonly string[], big: readonly string[], found: readonly (readonly [string, number])[], extra: readonly (readonly [string, string])[] = []) => ({ rules }: Command): Reply => {
        const languages = LANGUAGES.filter((_language, index) => rules.includes(`fixture-${index}`));
        const scanned = tree.filter((path) => !big.includes(path) && languages.some((language) => READS[language]!(path)));
        return { results: found.filter(([path]) => scanned.includes(path)), scanned, skipped: [...big.map((path) => [path, "exceeded_size_limit"] as const), ...(scanned.length === 0 ? extra : [])] };
      };
      const family = (run: { executionPlan?: ReturnType<typeof runSemgrep>["executionPlan"] }, language: string) => run.executionPlan!.families.find((row) => row.sourceId === CACHE_REGISTRY_PACKS[LANGUAGES.indexOf(language)])!;
      const both = async (tree: readonly string[], big: readonly string[], found: readonly (readonly [string, number])[], extra: readonly (readonly [string, string])[] = [], prepare: (registry: string[]) => void = () => {}) => {
        const shared = inTarget((target) => write(target, tree), (target, registry) => {
          prepare(registry);
          answer(target, sized(tree, big, found, extra));
          const run = runSemgrep(target, registry);
          return { run, passedOver: run.failure ? undefined : semgrepErrorFinding(target, run.result)[0] };
        });
        const partitioned = await inTarget((target) => write(target, tree), async (target, registry, dir) => {
          prepare(registry);
          answer(target, sized(tree, big, found, extra));
          const run = await runSemgrepPartitioned(target, registry, partitionedOptions(dir));
          return { run, passedOver: run.failure ? undefined : semgrepErrorFinding(target, run.result)[0] };
        });
        return [shared, partitioned] as const;
      };
      const found = (run: { result: ReturnType<typeof runSemgrep>["result"] }): string[] => [...new Set(parseSemgrepFindings(run.result).map((finding) => finding.location.replace(/^.*\/target\//, "")))].sort();

      it.each([
        ["an image", "logo.png"],
        ["a source file of a language the tree has no rule family for", "vendor/big.rb"],
      ])("keeps every result of the other families when the oversized file is %s, in both runs", async (_label, big) => {
        const tree = ["app/main.py", big];
        for (const { run, passedOver } of await both(tree, [big], [["app/main.py", 2]])) {
          expect(run.failure).toBeUndefined();
          expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
          expect(found(run)).toEqual(["app/main.py:1"]);
          // The paired family has no file of its language: no applicable file, and the image is no evidence about it.
          expect(family(run, "typescript")).toMatchObject({ id: "registry-0-p-typescript", status: "not-applicable", verification: "paired-cold-exact" });
          expect(family(run, "python").status).toBe("succeeded");
          // The file is still named, by the families whose commands scanned something.
          expect(passedOver?.evidence).toContain(`${big} (skipped: exceeded_size_limit)`);
        }
      });

      it("reads a family as not assessed, never as clean, when the oversized file is its only candidate, and the client reads both rows", async () => {
        const tree = ["app/main.py", "src/big.ts", "lib/big.php"];
        for (const { run, passedOver } of await both(tree, ["src/big.ts", "lib/big.php"], [["app/main.py", 2]])) {
          expect(run.failure).toBeUndefined();
          expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
          expect(found(run)).toEqual(["app/main.py:1"]);
          for (const language of ["typescript", "php"]) {
            expect(family(run, language)).toMatchObject({ status: "not-assessed", reusable: false, applicability: { status: "not-assessed", evidence: "engine-empty-with-candidates" } });
          }
          expect(family(run, "typescript").applicabilityPopulation.candidatePaths).toEqual(["src/big.ts"]);
          expect(passedOver?.id).toBe("SEM-ERR-00");
          expect(passedOver?.evidence).toContain("src/big.ts (skipped: exceeded_size_limit)");
          expect(passedOver?.evidence).toContain("lib/big.php (skipped: exceeded_size_limit)");
          const notAssessed = semgrepApplicabilityFindings(run.executionPlan!).filter((row) => row.title === "Semgrep family registry-0-p-typescript applicability was not assessed");
          expect(notAssessed).toHaveLength(1);
          expect(notAssessed[0]).toMatchObject({ coverageClass: "core-not-run" });
          expect(notAssessed[0]!.evidence).toContain("Candidate paths: src/big.ts");
          const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [passedOver!, notAssessed[0]!], {
            client: "Semgrep size fixture", subtitle: "Client report", date: "2026-12-27", commit: "0a1b2c3d", auditor: "Harvey",
            confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Controlled sizes",
            scope: "controlled source fixture", methodology: "producer through report assembly", outOfScope: "No live target or browser export",
          }, [], {});
          const html = buildHtml(document);
          for (const row of [passedOver!, notAssessed[0]!]) {
            expect(html.split(`data-finding-id="${findingIdAttribute(row.id)}"`).length - 1).toBe(1);
            expect(html).toContain(esc(row.evidence));
          }
        }
      });

      // With these one-rule families the tree failed before the change too (the Python, shell and PHP families have no file).
      it("gives a JavaScript and TypeScript tree the same results and family outcomes with the oversized file as without it", async () => {
        const outcomes = (run: { executionPlan?: ReturnType<typeof runSemgrep>["executionPlan"] }) => run.executionPlan!.families.map((row) => `${row.id}:${row.status}`);
        const without = await both(["src/a.js", "src/b.ts"], [], [["src/a.js", 1], ["src/b.ts", 0]]);
        const withImage = await both(["src/a.js", "src/b.ts", "logo.png"], ["logo.png"], [["src/a.js", 1], ["src/b.ts", 0]]);
        for (const [index, { run }] of withImage.entries()) {
          expect(run.failure).toBeUndefined();
          expect(found(run)).toEqual(["src/a.js:1", "src/b.ts:1"]);
          expect(found(run)).toEqual(found(without[index]!.run));
          expect(outcomes(run)).toEqual(outcomes(without[index]!.run));
        }
      });

      it.each([
        ["a file it skipped for a reason other than its size", [["notes.bin", "binary_or_unreadable"]] as const],
        ["an oversized file and a file skipped for another reason", [["logo.png", "too_big"]] as const],
      ])("still fails loudly when a command that scanned nothing also names %s, in both runs", async (_label, extra) => {
        const [shared, partitioned] = await both(["app/main.py", "logo.png", "notes.bin"], ["logo.png"], [["app/main.py", 2]], extra);
        expect(shared.run.result).toEqual({});
        expect(shared.run.failure).toMatch(/Semgrep reported examined output without scanned-path evidence$/);
        expect(partitioned.run.result).toEqual({});
        expect(partitioned.run.failure).toMatch(/^partitioned Semgrep did not complete: .*Semgrep reported examined output without scanned-path evidence$/);
      });

      // The real `p/typescript` pack names its languages `js` and `ts`, which Harvey's language table does not resolve, so the
      // family has no candidate list and its size-skip rows stay in its reply. A skip row is not a scanned file: the family's
      // row must say it was not assessed, never that it ran.
      describe("a family whose language selection Harvey's table does not resolve", () => {
        const asRealPack = (registry: string[]): void => writeFileSync(registry[0]!, "rules:\n  - id: fixture-0\n    message: m\n    severity: WARNING\n    languages: [js, ts]\n    pattern: eval($X)\n");
        const row = (run: ReturnType<typeof runSemgrep>): Finding => {
          const rows = semgrepApplicabilityFindings(run.executionPlan!, run.monolithicScanned).filter((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-REGISTRY-0-P-TYPESCRIPT-"));
          expect(rows).toHaveLength(1);
          return rows[0]!;
        };

        it.each([
          ["an image beside a Python file", ["app/main.py", "logo.png"], ["logo.png"]],
          ["its only TypeScript file", ["app/main.py", "src/big.ts"], ["src/big.ts"]],
          ["every file of the tree", ["app/main.py", "src/big.ts", "src/view.tsx"], ["app/main.py", "src/big.ts", "src/view.tsx"]],
        ])("reads not assessed when its command scanned nothing and named %s as oversized, in both runs", async (_label, tree, big) => {
          for (const { run } of await both(tree, big, [["app/main.py", 2]], [], asRealPack)) {
            expect(run.failure).toBeUndefined();
            const family = run.executionPlan!.families.find((candidate) => candidate.id === "registry-0-p-typescript")!;
            expect(family).toMatchObject({ status: "not-assessed", applicability: { status: "not-assessed", evidence: "selection-semantics-unresolved" } });
            expect(family.applicabilityPopulation.resolution).toBe("unresolved");
            expect(family.attempts!.map((attempt) => attempt.scanned.length)).toEqual(family.attempts!.map(() => 0));
            expect(row(run)).toMatchObject({ coverageClass: "core-not-run", title: "Semgrep family registry-0-p-typescript applicability was not assessed" });
          }
        });

        it("still reads as a method note when its command scanned a file, with or without an oversized one, in both runs", async () => {
          for (const big of [[], ["logo.png"]]) {
            for (const { run } of await both(["app/main.py", "src/a.ts", ...big], big, [["app/main.py", 2]], [], asRealPack)) {
              expect(run.failure).toBeUndefined();
              expect(row(run).coverageClass).toBe("method-limit");
              expect(row(run).title).toMatch(/^Semgrep family registry-0-p-typescript ran; /);
            }
          }
        });
      });

      // The oversized file is a candidate of the family, so its skip row stays in the reply beside the error.
      it("still fails loudly when a command that scanned nothing names its oversized candidate and reports an error, in both runs", async () => {
        const tree = ["app/main.py", "src/big.ts"];
        const failing = (command: Command): Reply => {
          const reply = sized(tree, ["src/big.ts"], [["app/main.py", 2]])(command);
          return (reply.scanned ?? []).length === 0 ? { ...reply, errors: ["Internal matching error: made-up failure"] } : reply;
        };
        const shared = inTarget((target) => write(target, tree), (target, registry) => {
          answer(target, failing);
          return runSemgrep(target, registry);
        });
        const partitioned = await inTarget((target) => write(target, tree), async (target, registry, dir) => {
          answer(target, failing);
          return runSemgrepPartitioned(target, registry, partitionedOptions(dir));
        });
        expect(shared.result).toEqual({});
        expect(shared.failure).toMatch(/Semgrep reported examined output without scanned-path evidence$/);
        expect(partitioned.result).toEqual({});
        expect(partitioned.failure).toMatch(/^partitioned Semgrep did not complete: .*Semgrep reported examined output without scanned-path evidence$/);
      });
    });

    // A file system that holds names as bytes (Linux) takes these; one that requires UTF-8 (macOS) refuses to create them.
    const bytes = (target: string, name: Buffer): Buffer => Buffer.concat([Buffer.from(`${target}/`), name]);
    const BAD_FILE = Buffer.from([0x62, 0x61, 0x64, 0xff, 0x2e, 0x6a, 0x73]);
    const BAD_FOLDER = Buffer.from([0x64, 0xfe]);
    const undecodableNamesRefused = ((): boolean => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-name-bytes-"));
      try {
        writeFileSync(bytes(dir, BAD_FILE), "x\n");
        return false;
      } catch {
        return true;
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    })();

    describe.skipIf(undecodableNamesRefused)("a name that is not valid UTF-8", () => {
      const plant = (target: string, options: { folder?: boolean; real?: boolean; others?: number } = {}): void => {
        write(target, ["src/a.js", ...Array.from({ length: options.others ?? 0 }, (_unused, index) => `more/f${index}.js`)]);
        writeFileSync(bytes(target, Buffer.concat([Buffer.from("src/"), BAD_FILE])), "eval(a)\n");
        if (options.real) write(target, ["src/bad\uFFFD.js"]);
        if (options.folder) {
          mkdirSync(bytes(target, BAD_FOLDER));
          writeFileSync(Buffer.concat([bytes(target, BAD_FOLDER), Buffer.from("/ok.js")]), "eval(a)\n");
        }
      };
      // Semgrep lists the file under the name as it reads, and reports nothing in it.
      const listed = (options: { folder?: boolean; real?: boolean }): string[] => ["src/a.js", "src/bad\uFFFD.js", ...(options.folder ? ["d\uFFFD/ok.js"] : [])];

      it.each([
        ["a file", {}], ["a file and a folder", { folder: true }], ["a file beside one whose name holds a real U+FFFD", { real: true }],
      ])("keeps every result and leaves the entry off every list: %s", async (_label, options) => {
        const found: (readonly [string, number])[] = [["src/a.js", 1], ...("real" in options ? [["src/bad\uFFFD.js", 1] as const] : [])];
        const run = inTarget((target) => plant(target, options), (target, registry) => {
          answer(target, ({ shared }) => ({ results: shared ? found : [], scanned: listed(options) }));
          return runSemgrep(target, registry);
        });
        expect(run.failure).toBeUndefined();
        expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
        expect(locations(run)).toEqual(found.map(([path]) => `${path}:1`));
        expect(candidates(run, "javascript")).toEqual(found.map(([path]) => path));
        const partitioned = await inTarget((target) => plant(target, options), (target, registry, dir) => {
          answer(target, ({ shared }) => ({ results: shared ? found : [], scanned: listed(options) }));
          return runSemgrepPartitioned(target, registry, partitionedOptions(dir));
        });
        expect(partitioned.failure).toBeUndefined();
      });

      // Semgrep lists the file as scanned and loads no rule for it (MEASURED 2026-12-26, Semgrep 1.173.0). The family then has
      // a scanned path and no candidate, which its receipt refuses unless the path is left out with the file.
      it.each([["python", 2, "py"], ["typescript", 0, "ts"]] as const)("keeps every result when the entry is the only file of its language: %s", async (language, index, extension) => {
        const lone = `bad\uFFFD.${extension}`;
        const plantLone = (target: string): void => {
          write(target, ["src/a.js", "c.js"]);
          writeFileSync(bytes(target, Buffer.concat([Buffer.from("bad"), Buffer.from([0xff]), Buffer.from(`.${extension}`)])), "eval(a)\n");
        };
        const found: (readonly [string, number])[] = [["c.js", 1], ["src/a.js", 1]];
        // A command that holds the JavaScript rule reads the two readable files; one that holds only this language's rule reads the entry alone.
        const reply = ({ rules, shared }: Command): Reply => shared
          ? { results: found, scanned: ["c.js", "src/a.js", lone] }
          : rules.includes(`fixture-${index}`) ? { scanned: [lone], loaded: false } : {};
        const { run, row } = inTarget(plantLone, (target, registry) => {
          answer(target, reply);
          return { run: runSemgrep(target, registry), row: semgrepUndecodableNameFinding(target)[0] };
        });
        expect(run.failure).toBeUndefined();
        expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
        expect(locations(run)).toEqual(found.map(([path]) => `${path}:1`));
        expect(candidates(run, language)).toEqual([]);
        expect(row).toMatchObject({ id: "SEM-SCOPE-02" });
        expect(row!.evidence).toContain(lone);
        const partitioned = await inTarget(plantLone, (target, registry, dir) => {
          answer(target, reply);
          return runSemgrepPartitioned(target, registry, partitionedOptions(dir));
        });
        expect(partitioned.failure).toBeUndefined();
        expect(() => assertSemgrepExecutionOutcomeReceipt(partitioned.executionPlan)).not.toThrow();
        expect(locations(partitioned)).toEqual(found.map(([path]) => `${path}:1`));
      });

      it("discloses the entries, as partly not run when a folder is among them and as a limit when they are a few files of many", () => {
        const rows = (options: Parameters<typeof plant>[1]): Finding[] => inTarget((target) => plant(target, options), (target) => {
          // The scope row's own walk met the folder under a name that opens nothing.
          expect(() => semgrepScopeFinding(target, { paths: { scanned: [] } })).not.toThrow();
          return semgrepUndecodableNameFinding(target);
        });
        const [withFolder] = rows({ folder: true, real: true });
        expect(withFolder).toMatchObject({ id: "SEM-SCOPE-02", category: "Coverage", taxonomy: "Coverage — source files semgrep did not scan", coverageClass: "core-not-run" });
        expect(withFolder!.title).toBe("2 file or folder names semgrep could not read (not valid UTF-8)");
        expect(withFolder!.evidence).toContain("(1 file(s) and 1 folder(s), each shown with U+FFFD where a byte does not decode): d\uFFFD/, src/bad\uFFFD.js. ");
        expect(withFolder!.evidence).toContain("is not known on this run");
        const [fewOfMany] = rows({ others: 30 });
        expect(fewOfMany).toMatchObject({ id: "SEM-SCOPE-02", coverageClass: "method-limit" });
        // A limit of the method says what the pass did; src/method-limit-wording.test.ts reads this producer's text only as written.
        expect([fewOfMany!.title, fewOfMany!.evidence, fewOfMany!.impact, fewOfMany!.fix].join(" ")).not.toMatch(/not[- ]assessed|not (?:been )?run\b|not examined|could not be/i);
        expect(fewOfMany!.impact).toContain("recorded as a limit of the pass");
        expect(fewOfMany!.evidence).toContain("1 of the 32 files in the scanned tree outside .git and node_modules (3.1%)");
        expect(rows({})[0]).toMatchObject({ coverageClass: "core-not-run" });
        expect(isTenantScopingNotice("SEM-SCOPE-02")).toBe(true);
      });

      it("prints a name with control characters as one plain word, and nothing for a tree without such a name", () => {
        const [row] = inTarget((target) => {
          write(target, ["a.js"]);
          writeFileSync(bytes(target, Buffer.concat([Buffer.from("x\n\u001b[31m SEM-00: ok `"), Buffer.from([0xff])])), "x\n");
        }, (target) => semgrepUndecodableNameFinding(target));
        expect(row!.evidence).toContain("decode): x%0A%1B[31m%20SEM-00:%20ok%20%60\uFFFD. Semgrep counts");
        expect(inTarget((target) => write(target, ["a.js", "bad\uFFFD.js", ".git/x", "node_modules/y"]), (target) => semgrepUndecodableNameFinding(target))).toEqual([]);
        // An entry under a name the walk leaves out is not counted.
        expect(inTarget((target) => {
          write(target, ["a.js", "node_modules/y"]);
          writeFileSync(bytes(target, Buffer.concat([Buffer.from("node_modules/"), BAD_FILE])), "x\n");
        }, (target) => semgrepUndecodableNameFinding(target))).toEqual([]);
      });

      it("reaches the rendered report with its evidence", () => {
        const [finding] = inTarget((target) => plant(target, { folder: true }), (target) => semgrepUndecodableNameFinding(target));
        const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [finding!], {
          client: "Semgrep name fixture", subtitle: "Client report", date: "2026-12-26", commit: "0a1b2c3d", auditor: "Harvey",
          confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Controlled names",
          scope: "controlled source fixture", methodology: "producer through report assembly", outOfScope: "No live target or browser export",
        }, [], {});
        const html = buildHtml(document);
        expect(html.split(`data-finding-id="${findingIdAttribute(finding!.id)}"`).length - 1).toBe(1);
        expect(html).toContain(esc(finding!.evidence));
      });
    });

    it("leaves the lists and their digests as they were for a tree with none of these names", () => {
      const digests = (paths: readonly string[]): string[] => inTarget((target) => write(target, paths), (target, registry) => semgrepExecutionPlanReceipt(registry, target).families.map((family) => family.applicabilityPopulation.sha256));
      const plain = digests(["src/a.js", "b.py"]);
      expect(digests(["src/a.js", "b.py", ".git/hooks/h.js", "vendor/.git/h.js", "pkg/.git", "sub/node_modules/n.js"])).toEqual(plain);
      expect(digests(["src/a.js", "b.py", "c\\d.js"])).not.toEqual(plain);
    });
  });

  it("counts monolithic diagnostic paths once across raw and portable family censuses", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-monolithic-path-census-"));
    const target = join(dir, "target");
    mkdirSync(target);
    const paths = ["broken.ts", "broken.tsx", "invalid-template.ts"].map((name) => join(target, name));
    for (const path of paths) writeFileSync(path, "export {};\n");
    const registry = seedRegistrySnapshot(dir).files;
    semgrepMock.handler = (argv) => {
      const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
      const loaded = configs.flatMap((config) => [...readFileSync(config, "utf8").matchAll(/^-?\s*- id: (.+)$/gm)].map((match) => match[1]!));
      return JSON.stringify({
        version: "1.173.0", results: [], skipped_rules: [],
        errors: paths.map((path) => ({ path, type: "ParseError", message: "syntax control" })),
        paths: { scanned: paths, skipped: paths.map((path) => ({ path, reason: "analysis_failed_parser_or_internal_error" })) },
        time: { rules: loaded, fixpoint_timeouts: [] },
      });
    };
    try {
      const run = runSemgrep(target, registry);
      expect(run.failure).toBeUndefined();
      expect(() => assertSemgrepExecutionOutcomeReceipt(run.executionPlan)).not.toThrow();
      const census = run.result.family_census!;
      expect(census.errorRecords).toBeGreaterThan(paths.length);
      expect(census.skippedRecords).toBeGreaterThan(paths.length);
      const portablePaths = paths.map((path) => `<SEMGREP_TARGET_ROOT>/${relative(target, path)}`).sort();
      expect(census.errorPaths).toEqual(portablePaths);
      expect(census.skippedPaths).toEqual(portablePaths);
      expect(run.result.errors).toHaveLength(paths.length);
      expect(run.result.paths?.skipped).toHaveLength(paths.length);
      const disclosure = semgrepErrorFinding(target, run.result)[0]!;
      expect(disclosure.evidence).toContain(`across ${paths.length} unique path(s)`);
      expect(disclosure.evidence).toContain(`${census.errorRecords} raw per-family error record(s) and ${census.skippedRecords} raw per-family skip record(s)`);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("carries unresolved XML selection through the shipping registry and phase as a nonempty NotAssessed disclosure", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-unresolved-language-"));
    const target = join(dir, "target");
    const cache = join(dir, "cache");
    mkdirSync(target);
    writeFileSync(join(target, "file.xml"), "<root>control</root>\n");
    const registry = CACHE_REGISTRY_PACKS.map((pack, index) => {
      const path = join(dir, `registry-${index}.yml`);
      writeFileSync(path, `rules:\n  - id: acceptance-xml-${index}\n    message: control\n    severity: WARNING\n    languages: [${index === 1 ? "xml" : "typescript"}]\n    pattern: ${index === 1 ? "<root>$X</root>" : "$X"}\n`);
      return path;
    });
    semgrepMock.handler = (argv) => {
      const targetRoot = argv.at(-1)!;
      const configs = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : []);
      const xml = configs.some((config) => readFileSync(config, "utf8").includes("acceptance-xml-1"));
      const path = join(targetRoot, "file.xml");
      return JSON.stringify({
        version: "1.173.0",
        results: xml ? [{ check_id: "acceptance-xml-1", path, start: { line: 1 } }] : [],
        errors: [], skipped_rules: [], paths: { scanned: xml ? [path] : [], skipped: [] },
        time: { rules: xml ? ["acceptance-xml-1"] : [], fixpoint_timeouts: [] },
      });
    };
    const context = new MechanicalScanContext(target);
    const familyCache = { dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree", implementation: "implementation", externalInputs: { semgrep: "1.173.0" } };
    const phaseCache = { ...familyCache, implementation: { semgrep: familyCache.implementation }, externalInputs: { semgrep: familyCache.externalInputs }, materializedInputs: { semgrep: registry }, semgrepFamilies: familyCache };
    try {
      const run = await runRegisteredSemgrepEngines({ context, unitsExamined: context.paths.length, phaseCache });
      const xml = run.executionPlan!.families.find((family) => family.sourceId === "p/react")!;
      expect(xml).toMatchObject({ status: "not-assessed", applicability: { status: "not-assessed", evidence: "selection-semantics-unresolved" } });
      expect(run.records).toMatchObject([{ status: "not-assessed", unitsExamined: 0, notAssessed: { inventory: { broadUnits: 1, selectedUnits: 0 } } }]);
      expect(run.findings.some((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-"))).toBe(true);
      // GitLab #1551: the shipping engine stamps its intake receipt on the result it emitted.
      expect(run.findings.filter((finding) => finding.intake).map((finding) => [finding.title.split(":")[0], finding.intake!.received, finding.intake!.fromResult])).toEqual([["acceptance-xml-1", 1, true]]);
      const phase = await executeMechanicalPhase("semgrep", phaseCache, () => ({
        findings: run.findings,
        scope: { unitsExamined: context.paths.length, description: "complete tracked target population" },
        producers: run.records,
        evidence: { semgrepDiagnostics: run.diagnostics, semgrepExecution: run.executionPlan! },
      }));
      expect(phase.cache).toBe("non-cacheable");
    } finally {
      semgrepMock.handler = undefined;
      context.dispose();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects a metadata-planned family whose runtime command never completes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-partitioned-missing-family-"));
    try {
      const target = join(dir, "target");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), "export {};\n");
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const run = await runSemgrepPartitioned(target, registry, {
        dir: join(dir, "cache"), mode: "off", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(plan.families[0]!.ruleIds).not.toHaveLength(0);
      expect(run.executionPlan).toBeUndefined();
      expect(run.failure).toMatch(/partitioned Semgrep did not complete.*registry-0.*(?:unavailable|not found)/i);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects an isolated-file get-method row loss, retains non-reusable schema-9 evidence, and re-executes the same key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-partitioned-mismatch-"));
    try {
      const target = join(dir, "target");
      const cache = join(dir, "cache");
      mkdirSync(target);
      writeFileSync(join(target, "a.ts"), Buffer.alloc(81_921, "a"));
      const registry = seedRegistrySnapshot(dir).files;
      const plan = semgrepExecutionPlanReceipt(registry, target);
      const output = (rule: string, lines: number[], ruleIds: readonly string[] = [rule]): string => JSON.stringify({
        version: "1.173.0",
        results: lines.map((line) => ({ check_id: rule, path: join(target, "a.ts"), start: { line } })),
        errors: [], paths: { scanned: [join(target, "a.ts")], skipped: [] }, time: { rules: ruleIds, fixpoint_timeouts: [] },
      });
      const injectionIndex = plan.families.findIndex((family) => family.id === "local-injection");
      for (const family of plan.families) {
        if (family.id === "local-injection") {
          for (let attempt = 1; attempt <= 2; attempt += 1) for (const partition of family.partitions) {
            const lines = partition.component === "log-remainder" ? [10]
              : partition.component === "log-isolated-file" ? (attempt === 1 ? [4276, 4279] : [4276])
                : [];
            semgrepMock.outputs.push(output(partition.ownedRuleIds[0]!, lines, partition.ownedRuleIds));
          }
        } else {
          const envelope = output(family.ruleIds[0]!, [], family.ruleIds);
          semgrepMock.outputs.push(envelope, ...(family.verification === "paired-cold-exact" ? [envelope] : []));
        }
      }
      const run = await runSemgrepPartitioned(target, registry, {
        dir: cache, mode: "read-write", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(run.result).toEqual({});
      expect(run.failure).toMatch(/paired routed.*local-injection.*log-file-001\.(?:resultCount|resultsSha256|semanticSha256)/i);
      expect(existsSync(join(cache, "semgrep-families", "local-injection"))).toBe(false);
      const failureKeyDirs = readNamesSafe(join(cache, "semgrep-family-failures", "local-injection"));
      expect(failureKeyDirs).toHaveLength(1);
      const failureFiles = readNamesSafe(join(cache, "semgrep-family-failures", "local-injection", failureKeyDirs[0]!));
      expect(failureFiles).toHaveLength(1);
      const failedArtifact = JSON.parse(readFileSync(join(cache, "semgrep-family-failures", "local-injection", failureKeyDirs[0]!, failureFiles[0]!), "utf8")) as {
        schema: number;
        reusable: boolean;
        failure: { attempts: Array<{ attempt: number; components: Array<{ plan: { id: string }; output: SemgrepOutput }> }> };
      };
      expect(failedArtifact).toMatchObject({ schema: 10, reusable: false, failure: { attempts: [{ attempt: 1 }, { attempt: 2 }] } });
      const isolatedRows = failedArtifact.failure.attempts.map((attempt) => attempt.components.find((component) => component.plan.id === "log-file-001")!.output.results!.map((row) => row.start?.line));
      expect(isolatedRows).toEqual([[4276, 4279], [4276]]);

      semgrepMock.outputs.length = 0;
      const injection = plan.families[injectionIndex]!;
      for (let attempt = 0; attempt < 2; attempt += 1) for (const partition of injection.partitions) {
        semgrepMock.outputs.push(output(partition.ownedRuleIds[0]!, partition.component === "log-remainder" ? [10] : partition.component === "log-isolated-file" ? [4276, 4279] : [], partition.ownedRuleIds));
      }
      for (const family of plan.families.slice(injectionIndex + 1)) {
        const envelope = output(family.ruleIds[0]!, [], family.ruleIds);
        semgrepMock.outputs.push(envelope, ...(family.verification === "paired-cold-exact" ? [envelope] : []));
      }
      const callsBeforeRerun = semgrepArgvs().length;
      const rerun = await runSemgrepPartitioned(target, registry, {
        dir: cache, mode: "read-write", targetRevision: "revision", targetTree: "tree",
        implementation: "implementation", externalInputs: { semgrep: "1.173.0" },
      });
      expect(rerun.failure).toBeUndefined();
      expect(rerun.records.find((record) => record.family === "local-injection")?.cache).toBe("miss");
      expect(semgrepArgvs().length - callsBeforeRerun).toBeGreaterThanOrEqual(6);
    } finally {
      semgrepMock.outputs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #1365: the fix-verification registry replay (src/fix/detector-rerun.ts) runs the original scan's
// rule-pack bytes. It must degrade to a disclosed failure exactly like runSemgrep — never a false
// clean — and it reads the snapshot's own rule ids offline, so a missing rule is distinguishable.
describe("runRegistrySnapshotOnFile degrades on failure, never a false clean (#1365)", () => {
  it("returns a failure reason instead of throwing when semgrep is unavailable", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-snapshot-replay-"));
    try {
      const config = join(dir, "0-p-typescript.yml");
      writeFileSync(config, "rules:\n- id: example.rule.id\n  pattern: eval(...)\n  message: m\n  languages: [js]\n  severity: ERROR\n");
      const { result, snapshotRuleIds, failure } = await runRegistrySnapshotOnFile(join(dir, "file.js"), dir, [config]);
      expect(failure).toBe("semgrep not found on PATH");
      expect(result).toEqual({});
      expect([...snapshotRuleIds]).toEqual(["example.rule.id"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("semgrepUnavailableFinding (#950)", () => {
  it("discloses the coverage gap without claiming zero footguns found", () => {
    const finding = semgrepUnavailableFinding("semgrep not found on PATH");
    expect(finding.id).toBe("SEM-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.evidence).toContain("semgrep not found on PATH");
    expect(finding.impact).toContain("not a finding of zero footguns");
  });
});

// #1066: `--disable-nosem` makes semgrep report the matches a `nosem` marker would have hidden,
// but the OSS JSON does not say WHICH ones they were, so Harvey re-derives the marker. The point
// of the exercise is the count — a suppression the deliverable never mentions is one the audited
// party made on the auditor's behalf.
describe("partitionMarkerSuppressed (#1066)", () => {
  const withSource = (lines: string[]): { dir: string; file: string } => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-nosem-"));
    const file = join(dir, "Bio.tsx");
    writeFileSync(file, lines.join("\n"));
    return { dir, file };
  };

  it("routes a match to `suppressed` when the marker is on the matched line or the line above", () => {
    const { dir, file } = withSource([
      "export function A({ bio }) {",
      "  // nosemgrep",
      "  return <div dangerouslySetInnerHTML={{ __html: bio }} />;",
      "}",
      "export function B({ bio }) {",
      "  return <div dangerouslySetInnerHTML={{ __html: bio }} />; // nosem",
      "}",
      "export function C({ bio }) {",
      "  return <div dangerouslySetInnerHTML={{ __html: bio }} />;",
      "}",
    ]);
    try {
      const { reported, suppressed } = partitionMarkerSuppressed({
        results: [
          { check_id: "harvey-x", path: file, start: { line: 3 } },
          { check_id: "harvey-x", path: file, start: { line: 6 } },
          { check_id: "harvey-x", path: file, start: { line: 9 } },
        ],
      });
      expect(suppressed.map((r) => r.start?.line)).toEqual([3, 6]);
      expect(reported.map((r) => r.start?.line)).toEqual([9]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names every suppressed location and its rule in SEM-SUPPRESS-00, and stays silent when there are none", () => {
    expect(semgrepSuppressionFinding([], "/target")).toEqual([]);
    const [finding] = semgrepSuppressionFinding(
      [{ check_id: "harvey-dangerously-set-inner-html", path: "/target/app/Bio.tsx", start: { line: 12 } }],
      "/target",
    );
    expect(finding?.id).toBe("SEM-SUPPRESS-00");
    expect(finding?.confidence).toBe("N/A");
    expect(finding?.title).toContain("1 semgrep finding suppressed");
    expect(finding?.evidence).toContain("app/Bio.tsx:12 (harvey-dangerously-set-inner-html)");
  });

  // GitLab #1551: every withheld match is declared on SEM-SUPPRESS-00, so the conservation ledger
  // counts it as produced and suppressed.
  it("declares every withheld match on SEM-SUPPRESS-00 for the conservation ledger", () => {
    const [finding] = semgrepSuppressionFinding(
      [
        { check_id: "harvey-dangerously-set-inner-html", path: "/target/app/Bio.tsx", start: { line: 12 } },
        { check_id: "harvey-open-redirect", path: "/target/app/go.ts", start: { line: 4 } },
      ],
      "/target",
    );
    expect(finding?.absorbed?.map((a) => [a.ruleId, a.location, a.disposition])).toEqual([
      ["harvey-dangerously-set-inner-html", "app/Bio.tsx:12", "suppressed"],
      ["harvey-open-redirect", "app/go.ts:4", "suppressed"],
    ]);
    expect(finding?.absorbed?.[0]?.reason).toMatch(/nosemgrep marker withheld it/);
    const ledger = conservationLedger([finding!], [finding!]);
    expect(ledger).toMatchObject({ ok: true, produced: 3, deliveredFromProduced: 1, suppressed: 2, unaccounted: 0 });
  });

  // GitLab #1551 criterion 2: every result the probe took in comes out as a finding or a declaration.
  describe("declareSemgrepIntake (#1551)", () => {
    const at = (check_id: string, path: string, line: number): SemgrepResult => ({ check_id, path, start: { line, col: 1 }, extra: { message: "m", severity: "WARNING" } });
    const received = [at("harvey-a", "/target/app/a.tsx", 1), at("harvey-b", "/target/app/b.tsx", 2), at("harvey-c", "/target/app/c.tsx", 3)];

    it("stamps one receipt on every carrier, and the ledger balances it", () => {
      const out = declareSemgrepIntake(received, "/target", parseSemgrepFindings({ results: received.slice(0, 2) }), semgrepSuppressionFinding(received.slice(2), "/target"));
      expect(out.map((f) => [f.id, f.intake?.received, f.intake?.fromResult])).toEqual([["SEM-1", 3, true], ["SEM-2", 3, true], ["SEM-SUPPRESS-00", 3, false]]);
      expect(new Set(out.map((f) => f.intake?.batch)).size).toBe(1);
      expect(conservationLedger(out, out)).toMatchObject({ ok: true, produced: 4, suppressed: 1, unaccounted: 0 });
    });

    // SEED: the planted silent drop, a result filtered out between intake and emission.
    it("FAILS the probe on a result taken in and neither emitted nor declared", () => {
      expect(() => declareSemgrepIntake(received, "/target", parseSemgrepFindings({ results: received.slice(0, 1) }), semgrepSuppressionFinding(received.slice(2), "/target")))
        .toThrow(/took in 3 result\(s\) but emitted 1 finding\(s\) and declared 1 absorbed, so 1 result\(s\) were dropped/);
    });

    it("keys the batch on the results, not on how the scan root was spelled", () => {
      const relativeSpelling = received.map((r) => ({ ...r, path: r.path.replace("/target/", "") }));
      const batch = (rs: SemgrepResult[]) => declareSemgrepIntake(rs, "/target", parseSemgrepFindings({ results: rs }), [])[0]!.intake!.batch;
      expect(batch(relativeSpelling)).toBe(batch(received));
      // Two runs' mkdtemp scan-scope copies of the same target hash to one batch (a committed artifact).
      const scoped = (run: string) => received.map((r) => ({ ...r, path: r.path.replace("/target/", `/tmp/harvey-scan-scope-${run}/`) }));
      expect(batch(scoped("AAAAAA"))).toBe(batch(scoped("BBBBBB")));
      expect(batch(received.slice(0, 2))).not.toBe(batch(received));
    });

    it("stamps nothing when the probe took nothing in", () => {
      expect(declareSemgrepIntake([], "/target", [], [])).toEqual([]);
    });
  });

  // #1093 (part 2): semgrep's own `// nosemgrep: rule-id` form scopes a marker to ONLY the named
  // rule(s) — the re-derivation above used to ignore that scoping and withhold ANY finding on the
  // marked line, moving an unrelated rule's match into `suppressed` instead of `reported`.
  it("scopes a `nosemgrep: rule-id` marker to only the named rule, leaving an unrelated rule's match on the same line reported", () => {
    const { dir, file } = withSource(["export function A() {", "  doDangerousThing(); // nosemgrep: harvey-a", "}"]);
    try {
      const { reported, suppressed } = partitionMarkerSuppressed({
        results: [
          { check_id: "harvey-a", path: file, start: { line: 2 } },
          { check_id: "harvey-b", path: file, start: { line: 2 } },
        ],
      });
      expect(suppressed.map((r) => r.check_id)).toEqual(["harvey-a"]);
      expect(reported.map((r) => r.check_id)).toEqual(["harvey-b"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a bare `nosemgrep` marker (no rule-id scope) still suppresses every rule on the line", () => {
    const { dir, file } = withSource(["export function A() {", "  doDangerousThing(); // nosemgrep", "}"]);
    try {
      const { reported, suppressed } = partitionMarkerSuppressed({
        results: [
          { check_id: "harvey-a", path: file, start: { line: 2 } },
          { check_id: "harvey-b", path: file, start: { line: 2 } },
        ],
      });
      expect(suppressed.map((r) => r.check_id).sort()).toEqual(["harvey-a", "harvey-b"]);
      expect(reported).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a scoped marker naming a DIFFERENT rule does not suppress the rule that actually matched", () => {
    const { dir, file } = withSource(["export function A() {", "  doDangerousThing(); // nosemgrep: harvey-unrelated", "}"]);
    try {
      const { reported, suppressed } = partitionMarkerSuppressed({
        results: [{ check_id: "harvey-a", path: file, start: { line: 2 } }],
      });
      expect(suppressed).toEqual([]);
      expect(reported.map((r) => r.check_id)).toEqual(["harvey-a"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #1093 (part 1): both rules used to end in a `pattern-not-regex` LINE_PREFIX text search
// (#1066) with no cross-line "am I inside a block comment" state — a multi-line block comment
// whose interior lines didn't start with `*` still reached a guard-shaped token and cleared a
// genuinely unguarded route. Both rules now match unconditionally in auth.yml and this
// re-derives the check on the WHOLE matched span via a real comment/string state machine.
describe("stripCommentsAndStrings (#1093)", () => {
  it("blanks out //, /* multi-line */, and string/template literal contents while preserving line count", () => {
    const src = [
      "function f() {",
      "  // requireAdmin() in a line comment",
      "  /*",
      "  requireAdmin()",
      "  */",
      '  const s = "requireAdmin()";',
      "  doTheThing();",
      "}",
    ].join("\n");
    const stripped = stripCommentsAndStrings(src);
    expect(stripped.split("\n")).toHaveLength(src.split("\n").length);
    expect(stripped).not.toMatch(/requireAdmin/);
    expect(stripped).toMatch(/doTheThing\(\)/);
  });
});

describe("partitionGuardTokenSuppressed (#1093)", () => {
  const withSource = (lines: string[]): { dir: string; file: string } => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-guard-token-"));
    const file = join(dir, "route.ts");
    writeFileSync(file, lines.join("\n"));
    return { dir, file };
  };

  it("a fake guard call wrapped in a MULTI-LINE block comment does not clear harvey-route-noauth (the block-comment hole)", () => {
    const { dir, file } = withSource([
      "export default async function handler(req, res) {",
      "  /*",
      "  requireAdmin()",
      "  */",
      '  await admin.from("settings").delete().eq("key", req.body.key);',
      "}",
    ]);
    try {
      const { reported, guarded } = partitionGuardTokenSuppressed({
        results: [{ check_id: "harvey-route-noauth", path: file, start: { line: 1 }, end: { line: 6 } }],
      });
      expect(guarded).toEqual([]);
      expect(reported).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a real guard call in actual code still clears harvey-route-noauth", () => {
    const { dir, file } = withSource([
      "export default async function handler(req, res) {",
      "  requireAdmin(req);",
      '  await admin.from("settings").delete().eq("key", req.body.key);',
      "}",
    ]);
    try {
      const { reported, guarded } = partitionGuardTokenSuppressed({
        results: [{ check_id: "harvey-route-noauth", path: file, start: { line: 1 }, end: { line: 4 } }],
      });
      expect(reported).toEqual([]);
      expect(guarded).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a rule this mechanism does not own passes through untouched", () => {
    const { dir, file } = withSource(["export function f() { doTheThing(); }"]);
    try {
      const { reported, guarded } = partitionGuardTokenSuppressed({
        results: [{ check_id: "harvey-something-else", path: file, start: { line: 1 }, end: { line: 1 } }],
      });
      expect(guarded).toEqual([]);
      expect(reported).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// #1066: derived from paths.scanned, not from the flags we passed — so a semgrep default ignore, a
// target-shipped .semgrepignore, or the [INTERNAL] override disappearing all read the same way.
describe("semgrepScopeFinding (#1066)", () => {
  it("counts and names JS/TS files semgrep never analysed, and stays silent when it analysed them all", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-scope-"));
    try {
      mkdirSync(join(dir, "vendor"), { recursive: true });
      mkdirSync(join(dir, "node_modules"), { recursive: true });
      writeFileSync(join(dir, "app.ts"), "export const a = 1;\n");
      writeFileSync(join(dir, "vendor", "lib.js"), "module.exports = 1;\n");
      writeFileSync(join(dir, "node_modules", "dep.js"), "module.exports = 1;\n");
      writeFileSync(join(dir, "README.md"), "not source\n");

      const [finding] = semgrepScopeFinding(dir, { paths: { scanned: [join(dir, "app.ts")] } });
      expect(finding?.id).toBe("SEM-SCOPE-00");
      expect(finding?.title).toContain("1 JS/TS source file");
      expect(finding?.evidence).toContain("vendor/lib.js");
      // node_modules is excluded by argv on purpose (osv-scanner owns dependencies), and a .md
      // file is not something the semgrep rules could have analysed — neither is a coverage gap.
      expect(finding?.evidence).not.toContain("node_modules");
      expect(finding?.evidence).not.toContain("README.md");

      expect(semgrepScopeFinding(dir, { paths: { scanned: [join(dir, "app.ts"), join(dir, "vendor", "lib.js")] } })).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #1628: a directory walk never lists .mts/.cts, so the explicit-target pass is the only reader
// and SEM-SCOPE-00 is the only disclosure of a config it did not read. semgrep is faked in this file;
// the real binary's reading of these files is proven end to end by the calibration scan in
// src/cli/quick-scan.test.ts ("reads .mts and .cts configs").
describe("runViteConfigExplicitPass (#1628)", () => {
  const RULE = "src.scan.rules.semgrep.harvey-vite-config-env-exposure";
  function withTree<T>(body: (dir: string) => T): T {
    const dir = mkdtempSync(join(tmpdir(), "harvey-vite-explicit-"));
    try {
      writeFileSync(join(dir, "vite.config.mts"), "x\n");
      writeFileSync(join(dir, "vite.config.cts"), "x\n");
      writeFileSync(join(dir, "other.mts"), "x\n");
      return body(dir);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("passes only the .mts/.cts Vite configs as explicit targets, keeps only the Vite rule's results, and clears them from SEM-SCOPE-00", () => withTree((dir) => {
    let argv: string[] = [];
    semgrepMock.handler = (args) => {
      argv = args;
      return JSON.stringify({
        results: [
          { check_id: RULE, path: join(dir, "vite.config.mts"), start: { line: 3 } },
          { check_id: "src.scan.rules.semgrep.harvey-other-secrets-rule", path: join(dir, "vite.config.cts"), start: { line: 4 } },
        ],
        errors: [],
        paths: { scanned: [join(dir, "vite.config.mts"), join(dir, "vite.config.cts")] },
      });
    };
    const pass = runViteConfigExplicitPass(dir);
    expect(argv).toContain("--scan-unknown-extensions");
    expect(argv.slice(argv.indexOf("--quiet") + 1).map((path) => relative(dir, path)).sort()).toEqual(["vite.config.cts", "vite.config.mts"]);
    expect(pass.results.map((r) => r.check_id)).toEqual([RULE]);
    // The realistic directory scan: a generic-language registry rule lists the .mts/.cts as scanned without
    // parsing them as TypeScript, so only the explicit pass's own list can say they were read.
    const directoryListsThem = { paths: { scanned: [join(dir, "vite.config.mts"), join(dir, "vite.config.cts")] } };
    const [before] = semgrepScopeFinding(dir, directoryListsThem);
    expect(before?.evidence).toContain("vite.config.mts");
    expect(before?.evidence).toContain("vite.config.cts");
    expect(before?.evidence).not.toContain("other.mts");
    const merged = withExplicitPassResults({ results: [], paths: { scanned: [] } }, pass);
    expect(merged.results).toHaveLength(1);
    expect(semgrepScopeFinding(dir, merged, pass.scanned)).toEqual([]);
    expect(before?.fix).not.toContain("--x-ignore-semgrepignore-files");
  }));

  it("leaves a config it could not read to SEM-SCOPE-00: a failed run, or a file that errored, is never read as clean", () => withTree((dir) => {
    semgrepMock.handler = () => undefined;
    semgrepMock.outputs.length = 0;
    expect(runViteConfigExplicitPass(dir)).toEqual({ results: [], scanned: [] });
    semgrepMock.handler = () => JSON.stringify({
      results: [],
      errors: [{ path: join(dir, "vite.config.cts"), type: "SyntaxError" }],
      paths: { scanned: [join(dir, "vite.config.mts"), join(dir, "vite.config.cts")] },
    });
    const pass = runViteConfigExplicitPass(dir);
    expect(pass.scanned).toEqual([join(dir, "vite.config.mts")]);
    const listed = { paths: { scanned: [join(dir, "vite.config.mts"), join(dir, "vite.config.cts")] } };
    const [row] = semgrepScopeFinding(dir, withExplicitPassResults(listed, pass), pass.scanned);
    expect(row?.evidence).toContain("vite.config.cts");
    expect(row?.evidence).not.toContain("vite.config.mts");
    // A failed run reads nothing, and the directory scan listing the files must not make that read as clean.
    const [failed] = semgrepScopeFinding(dir, listed, []);
    expect(failed?.evidence).toContain("vite.config.mts");
    expect(failed?.evidence).toContain("vite.config.cts");
  }));

  it("does not spawn semgrep when the tree has no .mts/.cts Vite config", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-vite-explicit-none-"));
    try {
      writeFileSync(join(dir, "vite.config.ts"), "x\n");
      semgrepMock.handler = () => { throw new Error("semgrep must not run"); };
      expect(runViteConfigExplicitPass(dir)).toEqual({ results: [], scanned: [] });
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #1678: semgrep is faked here; the rule's real reading of the scratch copy is proven by the
// calibration scan in src/cli/quick-scan.test.ts (exported-list fixture reported once, its twin silent).
describe("runCrossFileGuardListPass (#1678)", () => {
  const RULE = "src.scan.rules.semgrep.harvey-jsx-prop-allowlist-admits-type";
  function tree(plugin: string, body: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "harvey-cross-file-"));
    try {
      writeFileSync(join(dir, "list.tsx"), 'export const FIELD_TYPES = new Set(["text"]);\nexport const C = 1;\n');
      writeFileSync(join(dir, "plugin.ts"), plugin);
      body(dir);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("re-runs the rule on a scratch copy of the exporter with the synthetic mutation, and reports against the original file", () => tree('import { FIELD_TYPES } from "./list";\nFIELD_TYPES.add("image");\n', (dir) => {
    let copyText = "";
    let argv: string[] = [];
    semgrepMock.handler = (args) => {
      argv = args;
      const copy = args.at(-1)!;
      copyText = readFileSync(copy, "utf8");
      return JSON.stringify({ results: [
        { check_id: RULE, path: copy, start: { line: 2, col: 1 } },
        { check_id: RULE, path: copy, start: { line: 99, col: 1 } },
        { check_id: "src.scan.rules.semgrep.harvey-other", path: copy, start: { line: 1, col: 1 } },
      ] });
    };
    const pass = runCrossFileGuardListPass(dir);
    expect(copyText).toContain('FIELD_TYPES.add("__harvey_cross_file_mutation__");');
    expect(argv).toEqual(expect.arrayContaining(["--x-parmap", "-j", "1"]));
    expect(pass.results.map((r) => [relative(dir, r.path), r.start?.line])).toEqual([["list.tsx", 2]]);
    expect(pass.scanned).toEqual([]);
    // The original is untouched, and a result the directory scan already reported is not doubled.
    expect(readFileSync(join(dir, "list.tsx"), "utf8")).not.toContain("__harvey_cross_file_mutation__");
    expect(withExplicitPassResults({ results: [pass.results[0]!] }, pass).results).toHaveLength(1);
    expect(withExplicitPassResults({ results: [] }, pass).results).toHaveLength(1);
  }));

  it("does not run semgrep when no importer mutates the exported list", () => tree('import { FIELD_TYPES } from "./list";\nexport const ok = FIELD_TYPES.has("x");\n', (dir) => {
    semgrepMock.handler = () => { throw new Error("semgrep must not run"); };
    expect(runCrossFileGuardListPass(dir)).toEqual({ results: [], scanned: [] });
  }));

  it("adds no result when semgrep fails, and names the exporting file in a coverage row instead of reading clean", () => tree('import { FIELD_TYPES } from "./list";\nFIELD_TYPES.add("image");\n', (dir) => {
    semgrepMock.handler = () => undefined;
    semgrepMock.outputs.length = 0;
    const pass = runCrossFileGuardListPass(dir);
    expect(pass).toEqual({ results: [], scanned: [], unread: ["list.tsx"] });
    const [row] = crossFileGuardListUnreadFinding(pass.unread ?? []);
    expect(row).toMatchObject({ id: "SEM-SCOPE-01", confidence: "N/A", category: "Coverage", taxonomy: "Coverage — source files semgrep did not scan" });
    expect(row?.evidence).toContain("list.tsx");
    expect(crossFileGuardListUnreadFinding([])).toEqual([]);
  }));
});

// GitLab #1746: semgrep is faked here; the generated sanitizers' real reading is proven by the calibration
// scan in src/cli/quick-scan.test.ts (each N-REDIRECT-BUILDER-* twin cleared, each P-REDIRECT-BUILDER-* kept).
describe("runCrossFilePathBuilderPass (#1746)", () => {
  const RULE = "src.scan.rules.semgrep.harvey-open-redirect";
  const BUILDERS = 'export const path = { to: { a: (id: string) => `/x/${id}`, b: (t: string) => t } };\n';
  const row = (dir: string, file: string, line: number): SemgrepResult => ({ check_id: RULE, path: join(dir, file), start: { line, col: 9 }, end: { line, col: 30 } });
  function tree(files: Record<string, string>, body: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "harvey-cross-file-builder-"));
    try {
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, file)), { recursive: true });
        writeFileSync(join(dir, file), text);
      }
      body(dir);
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const USE = 'import { path } from "./paths";\nexport const go = (v: string) => [path.to.a(v), path.to.b(v)];\n';

  it("re-runs the rule with a sanitizer for each same-origin builder only, and clears what the re-run no longer reports", () => tree({ "paths.ts": BUILDERS, "use.ts": USE }, (dir) => {
    let config = "";
    let argv: string[] = [];
    semgrepMock.handler = (args) => {
      argv = args;
      config = readFileSync(args[args.indexOf("--config") + 1]!, "utf8");
      return JSON.stringify({ results: [{ check_id: "tmp.harvey-open-redirect", path: join(dir, "use.ts"), start: { line: 2, col: 9 }, end: { line: 2, col: 30 } }] });
    };
    const output = { results: [row(dir, "use.ts", 1), row(dir, "use.ts", 2), { check_id: "src.scan.rules.semgrep.harvey-other", path: join(dir, "use.ts"), start: { line: 1, col: 9 } }] };
    const pass = runCrossFilePathBuilderPass(dir, output, []);
    const [rule] = (parseYaml(config) as { rules: { id: string; "pattern-sanitizers": unknown[] }[] }).rules;
    expect(rule?.id).toBe("harvey-open-redirect");
    expect(JSON.stringify(rule?.["pattern-sanitizers"])).toContain('"path.to.a(...)"');
    expect(JSON.stringify(rule?.["pattern-sanitizers"])).toContain('"path.to.a(...) + $HARVEYBUILDERREST0"');
    expect(JSON.stringify(rule?.["pattern-sanitizers"])).not.toContain("path.to.b");
    expect(argv).toEqual(expect.arrayContaining(["--x-parmap", "-j", "1", join(dir, "use.ts")]));
    expect(argv).not.toContain(join(dir, "paths.ts"));
    expect(pass.cleared?.map((r) => r.start?.line)).toEqual([1]);
    // The cleared row leaves the envelope; the row the re-run still reports and the other rule's row stay.
    expect(withExplicitPassResults(output, pass).results?.map((r) => [r.check_id, r.start?.line])).toEqual([[RULE, 2], ["src.scan.rules.semgrep.harvey-other", 1]]);
  }));

  it("does not run semgrep when the scan reported no open redirect, or none in a file naming a same-origin builder", () => tree({ "paths.ts": BUILDERS, "use.ts": USE, "other.ts": 'import { path } from "./paths";\nexport const go = (v: string) => path.to.b(v);\n' }, (dir) => {
    semgrepMock.handler = () => { throw new Error("semgrep must not run"); };
    expect(runCrossFilePathBuilderPass(dir, { results: [] }, [])).toEqual({ results: [], scanned: [] });
    expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "other.ts", 2)] }, [])).toEqual({ results: [], scanned: [] });
  }));

  it("leaves a builder whose name holds `$` unread, since the generated pattern would read it as a metavariable", () => tree({
    "paths.ts": 'export const $path = { to: { a: (id: string) => `/x/${id}` } };\n',
    "use.ts": 'import { $path } from "./paths";\nexport const go = (v: string) => $path.to.a(v);\n',
  }, (dir) => {
    semgrepMock.handler = () => { throw new Error("semgrep must not run"); };
    expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2)] }, [])).toEqual({ results: [], scanned: [] });
  }));

  it("clears nothing when the re-run fails or errors on the file, so the rows stay reported", () => tree({ "paths.ts": BUILDERS, "use.ts": USE }, (dir) => {
    semgrepMock.handler = () => undefined;
    semgrepMock.outputs.length = 0;
    expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2)] }, []).cleared).toEqual([]);
    semgrepMock.handler = () => JSON.stringify({ results: [], errors: [{ path: join(dir, "use.ts"), message: "parse" }] });
    expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2)] }, []).cleared).toEqual([]);
  }));

  // GitLab #2483: a re-check that did not complete leaves the open redirects reported, and names the files.
  it("returns the files whose re-check did not complete, for a failed run and for an errored file, and none for a completed one", () => tree({ "paths.ts": BUILDERS, "use.ts": USE }, (dir) => {
    const output = { results: [row(dir, "use.ts", 1), row(dir, "use.ts", 2)] };
    semgrepMock.handler = () => undefined;
    semgrepMock.outputs.length = 0;
    const failed = runCrossFilePathBuilderPass(dir, output, []);
    expect(failed.unchecked).toEqual({ files: ["use.ts"], reasons: ["semgrep not found on PATH"], reported: 2 });
    semgrepMock.handler = () => JSON.stringify({ results: [], errors: [{ path: join(dir, "use.ts"), message: "parse" }] });
    expect(runCrossFilePathBuilderPass(dir, output, []).unchecked).toEqual({ files: ["use.ts"], reasons: ["semgrep reported an error while reading the file"], reported: 2 });
    semgrepMock.handler = () => JSON.stringify({ results: [] });
    expect(runCrossFilePathBuilderPass(dir, output, []).unchecked).toBeUndefined();
    const [rowFor] = crossFilePathBuilderUncheckedFinding(failed.unchecked);
    expect(rowFor).toMatchObject({ id: "SEM-SCOPE-02", confidence: "N/A", category: "Coverage", severity: "Info" });
    expect(rowFor?.evidence).toContain("use.ts");
    expect(rowFor?.evidence).toContain("2 open-redirect findings");
    expect(rowFor?.okWhen).toBeTruthy();
    expect(rowFor?.notOkWhen).toBeTruthy();
    expect(crossFilePathBuilderUncheckedFinding(undefined)).toEqual([]);
  }));

  it("names only the files of the failed pool when pools are run in more than one order", () => tree({
    "paths.ts": BUILDERS,
    "use.ts": USE,
    "other-paths.ts": 'export const path = { to: { a: (t: string) => t, c: (id: string) => `/y/${id}` } };\n',
    "other.ts": 'import { path } from "./other-paths";\nexport const go = (v: string) => [path.to.a(v), path.to.c(v)];\n',
  }, (dir) => {
    const output = { results: [row(dir, "use.ts", 2), row(dir, "other.ts", 2)] };
    for (const failing of ["use.ts", "other.ts"]) {
      semgrepMock.handler = (args) => {
        if (args.includes(join(dir, failing))) return undefined;
        return JSON.stringify({ results: [] });
      };
      semgrepMock.outputs.length = 0;
      const pass = runCrossFilePathBuilderPass(dir, output, []);
      expect(pass.unchecked?.files).toEqual([failing]);
      expect(pass.unchecked?.reported).toBe(1);
    }
  }));

  it("runs files apart when a chain is a same-origin builder in one and something else in the other", () => tree({
    "paths.ts": BUILDERS,
    "use.ts": USE,
    "local.ts": 'import { path } from "./paths";\nexport function go(v: string) { const path = { to: { a: (t: string) => t } }; return path.to.a(v); }\n',
  }, (dir) => {
    const runs: { files: string[]; config: string }[] = [];
    semgrepMock.handler = (args) => {
      runs.push({ files: args.filter((arg) => arg.endsWith(".ts")), config: readFileSync(args[args.indexOf("--config") + 1]!, "utf8") });
      return JSON.stringify({ results: [] });
    };
    const pass = runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2), row(dir, "local.ts", 2)] }, []);
    // local.ts rebinds `path`, so none of its chains is a sanitizer and it is not re-run at all.
    expect(runs.map((run) => run.files.map((file) => relative(dir, file)))).toEqual([["use.ts"]]);
    expect(pass.cleared?.map((r) => relative(dir, r.path))).toEqual(["use.ts"]);
  }));

  it("pools files only when no chain conflicts", () => tree({
    "erp/utils/path.ts": BUILDERS,
    "mes/utils/path.ts": 'export const path = { to: { a: (t: string) => t, c: (id: string) => `/m/${id}` } };\n',
    "erp/routes/a.ts": 'import { path } from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n',
    "erp/routes/b.ts": 'import { path } from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n',
    "mes/routes/c.ts": 'import { path } from "../utils/path";\nexport const go = (v: string) => [path.to.a(v), path.to.c(v)];\n',
  }, (dir) => {
    const runs: string[][] = [];
    semgrepMock.handler = (args) => {
      runs.push(args.filter((arg) => arg.endsWith(".ts")).map((file) => relative(dir, file)));
      return JSON.stringify({ results: [] });
    };
    runCrossFilePathBuilderPass(dir, { results: [row(dir, "erp/routes/a.ts", 2), row(dir, "erp/routes/b.ts", 2), row(dir, "mes/routes/c.ts", 2)] }, []);
    expect(runs).toEqual([["erp/routes/a.ts", "erp/routes/b.ts"], ["mes/routes/c.ts"]]);
  }));

  // GitLab #1891: a file whose chains are all unread has nothing to gain from the re-run, and a re-run that
  // differs from the directory scan would clear its rows. Its chain agrees with use.ts's verdicts, so only the
  // early skip keeps it out of use.ts's pool.
  it("never re-runs a file none of whose chains is a same-origin builder, even one that would pool cleanly", () => tree({
    "paths.ts": BUILDERS,
    "use.ts": USE,
    "other.ts": 'import { path } from "./paths";\nexport const go = (v: string) => path.to.b(v);\n',
  }, (dir) => {
    const runs: string[][] = [];
    semgrepMock.handler = (args) => {
      runs.push(args.filter((arg) => arg.endsWith(".ts")).map((file) => relative(dir, file)));
      return JSON.stringify({ results: [] });
    };
    const pass = runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2), row(dir, "other.ts", 2)] }, []);
    expect(runs).toEqual([["use.ts"]]);
    expect(pass.cleared?.map((r) => relative(dir, r.path))).toEqual(["use.ts"]);
  }));

  // GitLab #1891: the builder module is over the 1 MB read cap, so the import that names it is unresolved even
  // though another file of the scan, in the same project, ends the same way and holds a same-origin builder.
  // MR !287 round 3 (287-S1-1(c)), hostile input: many imported builder names against a large filler file. The
  // write-through check once tested every name against every file's text (names x bytes); the identifier index
  // makes the cost grow with the bytes once and with the names by lookup. Ten times the names may cost at most 4x
  // plus a 250 ms floor, and twice the filler likewise, so host load scales every run alike.
  it("checks writes through many imported builders in time that does not grow as names x bytes (287-S1-1(c))", () => {
    const run = (names: number, megabytes: number): number => {
      let ms = 0;
      const ids = Array.from({ length: names }, (_, i) => `b${i}`);
      tree({
        "paths.ts": ids.map((id) => `export const ${id} = (t: string) => t;\n`).join(""),
        "use.ts": `import { ${ids.join(", ")} } from "./paths";\nexport const go = (v: string) => [${ids.map((id) => `${id}(v)`).join(", ")}];\n`,
        "filler.ts": `// ${"b".repeat(megabytes * 900_000)}\n`,
      }, (dir) => {
        semgrepMock.handler = () => { throw new Error("semgrep must not run: every builder returns its argument"); };
        const started = performance.now();
        expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "use.ts", 2)] }, [])).toEqual({ results: [], scanned: [] });
        ms = performance.now() - started;
      });
      return ms;
    };
    const [few, many, manyLarge] = [run(50, 1), run(500, 1), run(500, 2)];
    const shown = `${few.toFixed(0)} ms (50 names, 1 MB), ${many.toFixed(0)} ms (500, 1 MB), ${manyLarge.toFixed(0)} ms (500, 2 MB)`;
    expect(many <= 4 * few + 250, shown).toBe(true);
    expect(manyLarge <= 4 * many + 250, shown).toBe(true);
  });

  // GitLab #2086: the alias is placed by the tsconfig's `paths`, at the skipped file, so the twin under lib/ is not read.
  it("leaves an import unresolved when the file it names was skipped for its size", () => tree({
    "apps/erp/tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "~/*": ["./app/*"] } } }),
    "apps/erp/app/utils/path.ts": `${BUILDERS}// ${"x".repeat(1_000_001)}\n`,
    "apps/erp/app/lib/utils/path.ts": BUILDERS,
    "apps/erp/app/routes/use.ts": 'import { path } from "~/utils/path";\nexport const go = (v: string) => path.to.a(v);\n',
  }, (dir) => {
    const ALIASES = collectPathAliases([{ path: "apps/erp/tsconfig.json", text: readFileSync(join(dir, "apps/erp/tsconfig.json"), "utf8") }]);
    semgrepMock.handler = () => { throw new Error("semgrep must not run"); };
    expect(runCrossFilePathBuilderPass(dir, { results: [row(dir, "apps/erp/app/routes/use.ts", 2)] }, ALIASES)).toEqual({ results: [], scanned: [] });
  }));
});

// #1077: MEASURED 2026-07-25 (semgrep 1.164.0) — a file with a syntax error still appears in
// paths.scanned (so semgrepScopeFinding's diff above can't catch it) while contributing zero
// findings, indistinguishable from a clean file. The repo already states the principle this
// violates, verbatim, at runSemgrepOnFile's guard below — this closes the gap on the whole-tree
// engagement path, which never read `errors[]` at all.
describe("semgrepErrorFinding (#1077)", () => {
  it("names a per-file parse error, even though the file is also in paths.scanned", () => {
    const findings = semgrepErrorFinding("/target", {
      errors: [{ type: "Syntax error", message: "Syntax error at line /target/app/broken.tsx:1:\nsomething unexpected", path: "/target/app/broken.tsx" }],
      paths: { scanned: ["/target/app/broken.tsx"] },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: "SEM-ERR-00", confidence: "N/A", severity: "Info", category: "Coverage" });
    expect(findings[0]?.evidence).toContain("app/broken.tsx (Syntax error: Syntax error at line <target>/app/broken.tsx:1:)");
    expect(findings[0]?.evidence).not.toContain("/target/");
  });

  // MEASURED 2026-07-25: semgrep emits errors[].type as a bare string for a whole-file syntax
  // error but as an array (e.g. ["PartialParsing", [...]]) for a partial-parse warning.
  it("handles errors[].type as an array without crashing or printing [object Object]", () => {
    const findings = semgrepErrorFinding("/target", {
      errors: [{ type: ["PartialParsing", ["some-detail"]], path: "/target/app/partial.ts" }],
    });
    expect(findings[0]?.evidence).toContain("PartialParsing");
    expect(findings[0]?.evidence).not.toContain("[object Object]");
  });

  it("delivers conditional parser and skip guidance to the client artifact without classifying source syntax", () => {
    const [finding] = semgrepErrorFinding("/target", {
      errors: [
        { type: ["PartialParsing", ["scanner detail"]], message: "unexpected supported construct", path: "/target/app/native-valid.tsx" },
        { type: "ParseError", message: "parser stopped", path: "/target/app/needs-validation.ts" },
      ],
      paths: { scanned: ["/target/app/native-valid.tsx", "/target/app/needs-validation.ts"], skipped: [{ path: "/target/app/large.ts", reason: "too_big" }] },
    });
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [finding!], {
      client: "Semgrep diagnostic guidance fixture", subtitle: "Client report", date: "2026-09-26", commit: "85500759", auditor: "Harvey",
      confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Controlled parser diagnostics",
      scope: "controlled source fixture", methodology: "producer through report assembly", outOfScope: "No live target or browser export",
    }, [], {});
    const html = buildHtml(document);

    expect(html).toContain("native-valid.tsx (PartialParsing/[\"scanner detail\"]: unexpected supported construct)");
    expect(html).toContain("needs-validation.ts (ParseError: parser stopped)");
    expect(html).toContain("large.ts (skipped: too_big)");
    expect(html).toContain("Semgrep parser and skip diagnostics alone do not prove the target source is invalid");
    expect(html).toContain("If it is invalid, fix the source and rerun");
    expect(html).toContain("If it is native-valid but Semgrep cannot parse supported syntax, upgrade Semgrep or use a validated supported engine/invocation with same-unit rule coverage");
    expect(html).toContain("bounded retry or control-scope review without dropping units or rules or blindly raising budgets");
  });

  // #1954, measured with the current paired-cold production topology over carbon@92e19c0. Each
  // Semgrep 1.173.0 run keeps 87 findings / 4,152 scanned paths / 30 top-level rules, 32 skips,
  // 26 raw→26 canonical errors, and six timeout-only records on six paths. The client-visible
  // PartialParsing span is 79:1–79:2. The client disclosure names that line while the separate raw
  // diagnostic receipt remains intact for strict producer↔replay comparison.
  it("preserves the current paired-cold Semgrep 1.173.0 line-79 PartialParsing evidence in SEM-ERR-00", () => {
    const path = "/target/apps/erp/app/modules/inventory/ui/Traceability/TraceabilityGraph.tsx";
    const point = { line: 79, col: 1, offset: 0 };
    const [finding] = semgrepErrorFinding("/target", {
      version: "1.173.0",
      errors: [
        {
          code: 3,
          level: "warn",
          type: ["PartialParsing", [{ path, start: point, end: { line: 79, col: 2, offset: 1 } }]],
          message: `Syntax error at line ${path}:79:\n \`}\` was unexpected`,
          path,
          spans: [{ file: path, start: point, end: { line: 79, col: 2, offset: 1 } }],
        },
      ],
      paths: { scanned: [path], skipped: [{ path, reason: "analysis_failed_parser_or_internal_error" }] },
    });
    expect(finding).toMatchObject({ id: "SEM-ERR-00", title: "2 analysis records semgrep could not fully evaluate" });
    expect(finding?.evidence).toContain("TraceabilityGraph.tsx:79");
    expect(finding?.evidence).toContain('"line":79');
    expect(finding?.evidence).not.toContain("IssueContainment");
    expect(finding?.evidence).not.toContain(":74");
  });

  it("names a file semgrep chose to skip (paths.skipped, only populated at --verbose) alongside any errors", () => {
    const findings = semgrepErrorFinding("/target", {
      paths: { scanned: [], skipped: [{ path: "/target/vendor/huge.js", reason: "too_big" }] },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("vendor/huge.js (skipped: too_big)");
  });

  it("does not mix experimental timeout telemetry into SEM-ERR-00", () => {
    const path = "/target/app/timeout-only.ts";
    const findings = semgrepErrorFinding("/target", {
      errors: [], paths: { scanned: [path], skipped: [] },
      time: { rules: ["harvey-taint"], fixpoint_timeouts: [{
        error_type: "Fixpoint timeout", severity: "warn",
        message: "Fixpoint timeout while performing taint analysis",
        location: { path, start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
      }] },
    });
    expect(findings).toEqual([]);
  });

  it("keeps the deterministic Carbon SEM-ERR population at 31 errors plus 37 skips", () => {
    const timeout = {
      error_type: "Fixpoint timeout", severity: "warn", message: "Fixpoint timeout while performing taint analysis",
      location: { path: "/target/app/timeout.ts", start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } },
    };
    const findings = semgrepErrorFinding("/target", {
      errors: Array.from({ length: 31 }, (_, index) => ({ type: "ParseError", path: `/target/app/error-${index}.ts`, message: "parse error" })),
      paths: { scanned: [], skipped: Array.from({ length: 37 }, (_, index) => ({ path: `/target/app/skipped-${index}.ts`, reason: "analysis_failed_parser_or_internal_error" })) },
      time: { rules: ["harvey-taint"], fixpoint_timeouts: Array.from({ length: 35 }, () => structuredClone(timeout)) },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: "SEM-ERR-00", title: "68 analysis records semgrep could not fully evaluate" });
    expect(findings[0]?.evidence).not.toContain("fixpoint timeout");
  });

  it("delivers raw family records, unique paths, and candidate-only attribution from the final census", () => {
    const path = "/private/work/target/app/broken.ts";
    const error = { type: "ParseError", path, message: `parse failed in ${path}` };
    const [finding] = semgrepErrorFinding("/private/work/target", {
      errors: [error], paths: { scanned: [path], skipped: [] },
      family_census: {
        errorRecords: 2, errorPaths: [path], skippedRecords: 1, skippedPaths: [path], fixpointTimeoutRecords: 0, fixpointTimeoutPaths: [],
        families: [{ family: "registry-typescript", errorRecords: 2, errorPaths: [path], errors: [error, error], skippedRecords: 1, skippedPaths: [path], skipped: [{ path, reason: "parser" }], fixpointTimeoutRecords: 0, fixpointTimeoutPaths: [], fixpointTimeouts: [], loadedRuleCandidates: ["typescript.rule-a", "typescript.rule-b"], loadedTaintRuleCandidates: [], ruleAttribution: "unavailable-family-candidates-only", timeoutAssessment: "no-timeout-observed" }],
      },
    });
    expect(finding?.title).toBe("3 analysis records semgrep could not fully evaluate");
    expect(finding?.evidence).toContain("2 raw per-family error record(s) and 1 raw per-family skip record(s) across 1 unique path(s)");
    expect(finding?.evidence).toContain("loaded rule candidates [typescript.rule-a, typescript.rule-b] (candidate family only; exact rule attribution unavailable)");
    expect(finding?.evidence).not.toContain("/private/work/target");
  });

  it("stays silent when there are no errors and nothing was skipped", () => {
    expect(semgrepErrorFinding("/target", { paths: { scanned: ["/target/app/ok.ts"] } })).toEqual([]);
  });
});

describe("semgrepTaintNotAssessedFindings schema-10 delivery", () => {
  const execution = (ids: string[]): SemgrepExecutionPlanReceipt => ({
    schema: 10,
    timeoutPolicy: "fixpoint-family-not-assessed-v1",
    status: "succeeded",
    strategy: "globally-owned-partitioned-families",
    ownershipSha256: "a".repeat(64),
    families: ids.map((id, ordinal) => {
      const body = { policy: "owned-rule-language-extension-candidates-v1" as const, configSha256: "b".repeat(64), ownedRuleIds: [`${id}-taint`], rules: [{ ruleId: `${id}-taint`, languages: ["typescript"] }], candidatePaths: ["a.ts"], unresolvedLanguages: [], resolution: "resolved" as const };
      const applicabilityPopulation = { ...body, sha256: createHash("sha256").update(stableReceipt(body)).digest("hex") };
      return {
      ordinal, id, familyId: id, sourceKind: "local-config", sourceId: `${id}.yml`,
      configSha256: "b".repeat(64), sourceConfigSha256: "b".repeat(64),
      ruleIds: [`${id}-taint`], ownedRuleIds: [`${id}-taint`], ownedTaintRuleIds: [`${id}-taint`],
      loadedRuleIds: [`${id}-taint`], loadedTaintRuleIds: [`${id}-taint`], excludedRuleIds: [], applicabilityPopulation,
      taintCoverage: "not-assessed", argv: ["--x-parmap", "-j", "1"], topology: "single-command-v1",
      mergeAlgorithm: "single-command-v1", partitions: [], verification: "single", status: "succeeded",
      attempts: [{ status: "succeeded", attempt: 1, argv: ["--x-parmap", "-j", "1"], loadedRuleIds: [`${id}-taint`],
        loadedTaintRuleIds: [`${id}-taint`], taintCoverage: "not-assessed", resultCount: 0, resultsSha256: "c".repeat(64),
        scanned: ["<SEMGREP_TARGET_ROOT>/a.ts"], skipped: [], skippedRules: [], errors: [],
        applicability: { status: "examined", evidence: "loaded-rules-and-scanned-paths", population: applicabilityPopulation },
        diagnosticCensus: {
          errorRecords: [], errorPaths: [], skippedRecords: [], skippedPaths: [],
          fixpointTimeoutRecords: [{ error_type: "Fixpoint timeout", severity: "warn", message: "timeout", location: { path: "<SEMGREP_TARGET_ROOT>/a.ts", start: { line: 1, col: 1, offset: 0 }, end: { line: 1, col: 2, offset: 1 } } }],
          fixpointTimeoutPaths: ["<SEMGREP_TARGET_ROOT>/a.ts"], loadedRuleCandidates: [`${id}-taint`], loadedTaintRuleCandidates: [`${id}-taint`], ruleAttribution: "unavailable-family-candidates-only",
        }, semanticSha256: "d".repeat(64) }],
      };
    }),
  });

  it("emits one collision-free family row with candidate rules and exact scope identity", () => {
    const findings = semgrepTaintNotAssessedFindings(execution(["local-auth", "local-base"]));
    expect(findings.map((finding) => finding.id)).toEqual(["SEM-TAINT-NA-local-auth", "SEM-TAINT-NA-local-base"]);
    expect(new Set(findings.map((finding) => finding.id)).size).toBe(2);
    expect(findings[0]).toMatchObject({ taxonomy: "Next.js/web footgun — coverage not assessed", location: "(repo-wide)", mechanical: true });
    expect(findings[0]?.evidence).toContain("not assertions that each timed out");
    expect(findings.map((finding) => finding.coverageClass)).toEqual(["core-not-run", "core-not-run"]);
    expect(findings[0]?.evidence).toMatch(/exact scope SHA-256 [a-f0-9]{64}/);
  });

  it("fails closed when a NotAssessed family has no loaded taint candidate", () => {
    const receipt = execution(["local-auth"]);
    receipt.families[0]!.loadedTaintRuleIds = [];
    expect(() => semgrepTaintNotAssessedFindings(receipt)).toThrow(/no loaded taint-mode candidates/);
  });
});

// #1394: one upstream edit to the pinned direct-response-write object used to throw inside family
// planning, so the whole Semgrep phase became SEM-00 and every local harvey-* family went with it.
describe("a changed pinned special-case registry rule is excluded and disclosed, not fatal (#1394)", () => {
  const SPECIAL = "javascript.express.security.audit.xss.direct-response-write.direct-response-write";
  const ADMITTED = ["2720a80865498f7a782b59d616a91789fee17aaa852102bc1430316a25c9f49f", "2277d17e1bf83c0eeab62b110efd9d3cd88f77ed703ea84c98c91881c24eac20"];
  const pinnedObject = (): Record<string, unknown> => {
    const receipt = JSON.parse(readFileSync(new URL("./__fixtures__/dry-run-semgrep-registry-receipt.json", import.meta.url), "utf8")) as { files: Array<{ bodyBase64: string }> };
    const rules = (parseYaml(Buffer.from(receipt.files[0]!.bodyBase64, "base64").toString("utf8")) as { rules: Array<Record<string, unknown>> }).rules;
    return rules.find((rule) => rule.id === SPECIAL)!;
  };

  async function scanWith(special: Record<string, unknown>, files: Record<string, string> = {}) {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-pinned-exclusion-"));
    const target = join(dir, "target");
    const cache = join(dir, "cache");
    mkdirSync(target);
    writeFileSync(join(target, "a.ts"), "export const client = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\n");
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    // A valid six-pack snapshot: the special rule is duplicated in p/typescript and p/owasp-top-ten
    // exactly as upstream ships it, beside one ordinary rule per pack.
    const registry = CACHE_REGISTRY_PACKS.map((pack, index) => {
      const path = join(dir, `${index}-${pack.replaceAll("/", "-")}.yml`);
      const rules = [{ id: `fixture-unaffected-${index}`, message: "fixture", severity: "WARNING", languages: ["typescript"], pattern: "$X" }, ...(index === 0 || index === 3 ? [special] : [])];
      writeFileSync(path, stringifyYaml({ rules }));
      return path;
    });
    const ran: string[][] = [];
    semgrepMock.handler = (argv) => {
      const targetRoot = argv.at(-1)!;
      const ids = argv.flatMap((arg, index) => arg === "--config" ? [argv[index + 1]!] : [])
        .flatMap((config) => (parseYaml(readFileSync(config, "utf8")) as { rules: Array<{ id: string }> }).rules.map((rule) => rule.id));
      ran.push(ids);
      const path = join(targetRoot, "a.ts");
      const local = ids.includes("harvey-service-role-in-client");
      return JSON.stringify({
        version: "1.173.0",
        results: local ? [{ check_id: "harvey-service-role-in-client", path, start: { line: 1, col: 1 }, end: { line: 1, col: 10 }, extra: { message: "service role in client", severity: "ERROR", metadata: { confidence: "HIGH" } } }] : [],
        errors: [], skipped_rules: [], paths: { scanned: [path], skipped: [] },
        time: { rules: ids, fixpoint_timeouts: [] },
      });
    };
    const context = new MechanicalScanContext(target);
    const familyCache = { dir: cache, mode: "read-write" as const, targetRevision: "revision", targetTree: "tree", implementation: "implementation", externalInputs: { semgrep: "1.173.0" } };
    const phaseCache = { ...familyCache, implementation: { semgrep: familyCache.implementation }, externalInputs: { semgrep: familyCache.externalInputs }, materializedInputs: { semgrep: registry }, semgrepFamilies: familyCache };
    try {
      const run = await runRegisteredSemgrepEngines({ context, unitsExamined: context.paths.length, phaseCache });
      return { run, ran: ran.flat() };
    } finally {
      semgrepMock.handler = undefined;
      context.dispose();
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("runs the local families and unaffected registry rules, and names expected and observed hashes", async () => {
    const mutated = { ...pinnedObject(), message: "upstream rewrote this rule" };
    const observed = createHash("sha256").update(JSON.stringify(mutated)).digest("hex");
    expect(ADMITTED).not.toContain(observed);
    const { run, ran } = await scanWith(mutated);
    expect(run.findings.filter((finding) => finding.id === "SEM-00")).toEqual([]);
    expect(run.findings.filter((finding) => finding.taxonomy?.endsWith("harvey-service-role-in-client")).map((finding) => finding.location.split("/").at(-1))).toEqual(["a.ts:1"]);
    const disclosure = run.findings.filter((finding) => finding.id === "SEM-PIN-00");
    expect(disclosure).toHaveLength(1);
    expect(disclosure[0]).toMatchObject({ confidence: "N/A", severity: "Info", category: "Coverage", title: "1 pinned Semgrep registry rule was excluded because the upstream rule changed" });
    for (const hash of [...ADMITTED, observed]) expect(disclosure[0]!.evidence).toContain(hash);
    expect(disclosure[0]!.evidence).toContain("p/typescript, p/owasp-top-ten");
    // #1398: the row may not vouch for the rest of the pass — a sibling family that failed on the
    // same pass would make an unconditional "everything else ran" false.
    expect(disclosure[0]!.evidence).not.toMatch(/every other[^.]*\bran\b/i);
    expect(disclosure[0]!.evidence).toContain("not a statement that the rest of the Semgrep pass completed");
    expect(ran).not.toContain(SPECIAL);
    for (const index of CACHE_REGISTRY_PACKS.keys()) expect(ran).toContain(`fixture-unaffected-${index}`);
    expect(run.executionPlan?.families.map((family) => family.id)).not.toContain("registry-singleton-direct-response-write");
    expect(run.executionPlan?.families.filter((family) => family.sourceKind === "registry-pack" && ["p/typescript", "p/owasp-top-ten"].includes(family.sourceId)).every((family) => family.excludedRuleIds.includes(SPECIAL))).toBe(true);
  });

  // #1398: the admission measurement is committed code, not a scratchpad harness.
  function registryWith(dir: string, special: Record<string, unknown>): string[] {
    return CACHE_REGISTRY_PACKS.map((pack, index) => {
      const path = join(dir, `${index}-${pack.replaceAll("/", "-")}.yml`);
      writeFileSync(path, stringifyYaml({ rules: [{ id: `fixture-unaffected-${index}`, message: "fixture", severity: "WARNING", languages: ["typescript"], pattern: "$X" }, ...(index === 0 || index === 3 ? [special] : [])] }));
      return path;
    });
  }

  function measureWith(special: Record<string, unknown>, lineFor: (call: number) => number) {
    const dir = mkdtempSync(join(tmpdir(), "harvey-semgrep-pin-admission-"));
    const target = join(dir, "target");
    mkdirSync(target);
    writeFileSync(join(target, "a.ts"), "res.send(req.query.name);\n");
    const calls: string[][] = [];
    semgrepMock.handler = (argv) => {
      calls.push(argv);
      const path = join(argv.at(-1)!, "a.ts");
      const line = lineFor(calls.length);
      return JSON.stringify({
        version: "1.173.0",
        results: [{ check_id: SPECIAL, path, start: { line, col: 1 }, end: { line, col: 10 }, extra: { message: "direct response write", severity: "WARNING", metadata: { "semgrep.dev": { rule: { path: "fixture" } } } } }],
        errors: [], skipped_rules: [], paths: { scanned: [path], skipped: [] },
        time: { rules: [SPECIAL], fixpoint_timeouts: [] },
      });
    };
    try {
      return { measurement: measurePinnedRuleAdmission(registryWith(dir, special), target), calls };
    } finally {
      semgrepMock.handler = undefined;
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("measures an UNADMITTED object through the production singleton: paired cold -j 1, metadata-free strict output", () => {
    const mutated = { ...pinnedObject(), metadata: { ...(pinnedObject().metadata as Record<string, unknown>), "semgrep.dev": { rule: { path: "upstream/added" } } } };
    const candidate = measureWith(mutated, () => 1);
    expect(candidate.measurement).toMatchObject({ ruleId: SPECIAL, alreadyAdmitted: false, status: "paired-exact", resultCount: 1, scanned: 1, errors: 0, fixpointTimeoutRecords: 0 });
    expect(candidate.calls).toHaveLength(2);
    for (const argv of candidate.calls) expect(argv.slice(0, 4)).toEqual(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1"]);
    const baseline = measureWith(pinnedObject(), () => 1);
    expect(baseline.measurement).toMatchObject({ alreadyAdmitted: true, status: "paired-exact", semanticSha256: ADMITTED[0] });
    expect(pinnedRuleAdmissionVerdict(baseline.measurement, candidate.measurement)).toEqual({ admissible: true, reasons: [] });
  });

  it("CONTROL: a pair that disagrees, or an object whose output moved, is not admissible", () => {
    const flaky = measureWith(pinnedObject(), (call) => call);
    expect(flaky.measurement.status).toBe("paired-mismatch");
    const moved = measureWith({ ...pinnedObject(), message: "rewritten" }, () => 2);
    const baseline = measureWith(pinnedObject(), () => 1);
    expect(pinnedRuleAdmissionVerdict(baseline.measurement, moved.measurement).reasons).toEqual([expect.stringMatching(/^strictResultsSha256: baseline [a-f0-9]{64} != candidate [a-f0-9]{64}$/)]);
    expect(pinnedRuleAdmissionVerdict(baseline.measurement, flaky.measurement).admissible).toBe(false);
  });

  it("no planner returns families without their exclusions — the shape that would drop SEM-PIN-00 (#1398)", () => {
    const source = readFileSync(new URL("./semgrep.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\)\s*:\s*OwnedSemgrepFamily\[\]\s*\{/);
    expect(source).toMatch(/function planOwnedSemgrepFamilies\([\s\S]*?\): \{ families: OwnedSemgrepFamily\[\]; exclusions: SemgrepPinnedRuleExclusion\[\] \}/);
  });

  it("control: the admitted pinned object still runs in its paired singleton with no disclosure", async () => {
    const { run, ran } = await scanWith(pinnedObject());
    expect(run.findings.filter((finding) => finding.id === "SEM-00" || finding.id === "SEM-PIN-00")).toEqual([]);
    expect(ran).toContain(SPECIAL);
    expect(run.executionPlan?.families.find((family) => family.id === "registry-singleton-direct-response-write")).toMatchObject({ status: "succeeded", semanticObjectSha256: ADMITTED[0] });
  });

  // GitLab #1889 (MR !295, 295-R2-1, 295-R2-2): the Dockerfile half of harvey-next-dev-production-command is
  // decided in code, not by Semgrep, so this full-engine scaffold (Semgrep faked to report nothing) is where its
  // result is shown to reach the phase's findings, as the rule's own review-tier Medium row, final stage only.
  it("reports a Dockerfile whose final stage runs next dev through the Semgrep engine, and not one whose dev stage does", async () => {
    const { run } = await scanWith(pinnedObject(), {
      "web/Dockerfile": 'FROM node:20\nCMD ["npx", "next", "dev"]\nHEALTHCHECK --interval=5s \\\n  CMD curl -f localhost\n',
      "api/Dockerfile": 'FROM node:20 AS dev\nCMD ["npx", "next", "dev"]\nFROM node:20\nCMD ["npx", "next", "start"]\n',
    });
    const rows = run.findings.filter((finding) => finding.taxonomy === "src.scan.rules.semgrep.harvey-next-dev-production-command");
    expect(rows.map((finding) => [finding.location.split("/").slice(-2).join("/"), finding.severity, finding.precisionTier])).toEqual([["web/Dockerfile:2", "Medium", "review"]]);
  });
});
