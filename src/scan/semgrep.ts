// Next.js/web footguns via Semgrep OSS: dangerouslySetInnerHTML, permissive CORS,
// service-role-in-client, open redirects, injection family (custom rules — the directory
// src/scan/rules/semgrep/, one file per security batch) layered on the registry security packs.
//
// Semgrep is an external CLI binary, not an npm dependency. Install: `pip install semgrep`
// or `brew install semgrep` (https://semgrep.dev/docs/getting-started/). `--config p/*`
// packs are fetched from the Semgrep registry over the network on first run (cached after).
//
// Invocation (maintained registry packs from mechanical-toolchain.md §2 + our custom rules):
//   semgrep --config p/typescript --config p/react --config p/nextjs --config p/owasp-top-ten \
//     --config p/secrets --config p/security-audit \
//     --config src/scan/rules/semgrep/ --exclude node_modules --json <dir>
//
// Trust boundary: severity ERROR + metadata.confidence HIGH + not a `.audit.`-suffixed rule
// is "high" precision (docs/design/mechanical-toolchain.md §2/§7) — the free count; everything
// else (MEDIUM/LOW confidence, WARNING/INFO, `.audit.*`) is "review" tier.
//
// Missing CSP is checked separately below (checkMissingCsp) — it's a config-presence check
// across next.config/middleware/vercel.json, not something a Semgrep AST pattern expresses.

import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, loadavg, tmpdir } from "node:os";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { isDirectorySafe, readCitedTextInside, readEntriesLstatSafe, readEntriesSafe, readNamesSafe, statSafe, type UndecodableEntry, WalkedFolders } from "../fs-walk.js";
import { printedTreeName } from "../client-path-text.js";
import type { AbsorbedResult, Finding, ProbeIntake, Severity, SourceSnippet, TaintTrace } from "../findings.js";
import { mechanicalFinding, proportionateGap } from "./common.js";
import { PLATFORM_HEADER_IMPACT_SUFFIX, platformHeaderTrusted } from "./header-trust.js";
import { relativizeScanScope } from "./scan-scope.js";
import { hideDottedPasswdThrough, redactSecrets } from "../secret-redact.js";
import { relativizeRunPaths } from "../terminal-text.js";
import { scannerChildEnv, scannerPathRefusal, singleFileScanRoot } from "./scanner-root.js";
import { CODE_HANDLER_TREE, FRAMEWORK_ROUTE_PATH, isNonShippingPath, isTestPath } from "./shipping-path.js";
import {
  assertSemgrepFamilyPlan,
  assertSemgrepFamilyVerification,
  buildSemgrepCommandSemanticReceipt,
  canonicalizeOwnedSemgrepOutput,
  canonicalizeSemgrepOutput,
  comparableSemanticReceipt,
  comparePosixRelativePaths,
  discoverLocalSemgrepFamilies,
  executeSemgrepFamily,
  inspectSemgrepFamilySeed,
  localSemgrepConfigYardstick,
  mergeSemgrepFamilyOutputs,
  rejectUnregisteredSemgrepFamilyArtifacts,
  semgrepRoutedCapsuleIdentity,
  type SemgrepFamily,
  type SemgrepFamilyCacheOptions,
  type SemgrepPlannedExecutionReceipt,
  type SemgrepPlannedFamilyReceipt,
  type SemgrepCommandSemanticReceipt,
  type SemgrepPartitionPlanReceipt,
  type SemgrepPartitionSemanticReceipt,
  type SemgrepRoutingManifestEntry,
  type SemgrepRoutingManifestReceipt,
  type SemgrepRoutingSelectorReceipt,
  type SemgrepRoutedCapsuleReceipt,
  type SemgrepFamilyExecutionFailure,
  type SemgrepFamilyRecord,
  type SemgrepFamilyTimeoutTelemetry,
  type SemgrepApplicabilityPopulationReceipt,
  type SemgrepExecutionOutcomeReceipt,
  type SemgrepFamilyOutcomeReceipt,
  type SemgrepFamilyAssessmentReceipt,
} from "./semgrep-family-cache.js";
import { AUTHED_NO_ROLE_CHECK_GUARD_RE, ROUTE_NOAUTH_GUARD_RE } from "./guard-vocabulary.js";
import { crossFileMutatedGuardLists, crossFilePathBuilders, type GuardListSource } from "./cross-file-guard-lists.js";
import { finalStageCommands } from "./dockerfile-stages.js";
import { canonicalizeSemgrepTime, SEMGREP_TIMEOUT_POLICY, SemgrepTimeoutTelemetryError, type SemgrepFixpointTimeout } from "./semgrep-time.js";
import type { CorpusCacheSeedReadiness } from "../corpus-cache-preflight.js";
import type { PathAlias } from "../detectors/app-router.js";
import type { ProducedFinding } from "./source-excerpt.js";


// The whole custom-rule directory is loaded as one --config; each security batch adds its own
// `<batch>.yml` here (no shared file → conflict-free parallel batches).
const CUSTOM_RULES = new URL("./rules/semgrep/", import.meta.url).pathname;
export const semgrepCustomRulesDir = (): string => CUSTOM_RULES;

// The maintained registry packs every real engagement scan fetches (runSemgrep below).
export const REGISTRY_PACKS = ["p/typescript", "p/react", "p/nextjs", "p/owasp-top-ten", "p/secrets", "p/security-audit"] as const;
export const REGISTRY_PACK_FETCH_POLICY = {
  name: "bounded-public-registry-v1",
  maxAttempts: 3,
  http403Attempts: 2,
  perPackBudgetMs: 60_000,
  attemptBudgetMs: 20_000,
  maxResponseBytes: 32 * 1024 * 1024,
  validatorIdentityBudgetMs: 10_000,
  validationBudgetMs: 20_000,
  maxValidatorLoadFactor: 6,
  validatorAttempts: 3,
  backoffMs: [250, 750] as const,
} as const;

export interface RegistryPackTransportProvenance {
  policy: typeof REGISTRY_PACK_FETCH_POLICY.name;
  totalAttempts: number;
  packs: Array<{ pack: typeof REGISTRY_PACKS[number]; attempts: number; retries: string[] }>;
}

interface MaterializedRegistrySnapshot {
  identity?: string;
  files?: string[];
  failure?: string;
  transport?: RegistryPackTransportProvenance;
}

const materializedRegistryMemo = new Map<string, MaterializedRegistrySnapshot>();
const validatedRegistryConfigs = new Set<string>();
let semgrepValidatorIdentity: string | undefined;

interface RegistryPackSnapshotManifest {
  schema: 1;
  identity: string;
}

export function registryPackIdentity(bodies: readonly { pack: string; body: string }[]): string {
  const hash = createHash("sha256");
  for (const { pack, body } of bodies) {
    hash.update(pack);
    hash.update("\0");
    hash.update(body);
  }
  return hash.digest("hex");
}

function registryPackFiles(cacheDir: string, identity: string): string[] {
  const dir = join(cacheDir, "registry-packs", identity);
  return REGISTRY_PACKS.map((pack, index) => join(dir, `${index}-${pack.replaceAll("/", "-")}.yml`));
}

function readRestoredRegistrySnapshot(cacheDir: string): MaterializedRegistrySnapshot {
  const manifestPath = join(cacheDir, "registry-packs", "current.json");
  try {
    if (!existsSync(manifestPath)) throw new Error("current.json is missing");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Partial<RegistryPackSnapshotManifest>;
    if (manifest.schema !== 1 || typeof manifest.identity !== "string" || !/^[a-f0-9]{64}$/.test(manifest.identity)) {
      throw new Error("current.json has an invalid schema or identity");
    }
    const files = registryPackFiles(cacheDir, manifest.identity);
    const bodies = files.map((path, index) => {
      if (!existsSync(path)) throw new Error(`${relative(cacheDir, path)} is missing`);
      return { pack: REGISTRY_PACKS[index]!, body: readFileSync(path, "utf8") };
    });
    const actual = registryPackIdentity(bodies);
    if (actual !== manifest.identity) throw new Error(`snapshot bytes hash to ${actual}, not ${manifest.identity}`);
    return { identity: actual, files };
  } catch (error) {
    return { failure: `restored Semgrep registry snapshot required on CI retry but is invalid: ${error instanceof Error ? error.message : String(error)}` };
  }
}

type RegistryFetchFailure = { reason: string; retryable: boolean; maxAttempts: number };

function classifyRegistryHttpFailure(status: number): RegistryFetchFailure {
  // This endpoint is public and this request deliberately carries no credentials. A lone 403 is
  // therefore treated as an edge/provider refusal and retried once; a second 403 is still a hard
  // denial. Credential-bearing authorization failures (401/407) and other stable 4xx responses are
  // never retried.
  if (status === 403) return { reason: "http-403", retryable: true, maxAttempts: REGISTRY_PACK_FETCH_POLICY.http403Attempts };
  if (status === 408 || status === 425 || status === 429 || status >= 500) {
    return { reason: `http-${status}`, retryable: true, maxAttempts: REGISTRY_PACK_FETCH_POLICY.maxAttempts };
  }
  return { reason: `http-${status}`, retryable: false, maxAttempts: 1 };
}

function classifyRegistryTransportFailure(error: unknown): RegistryFetchFailure {
  const failure = error as { code?: string; status?: number };
  if (failure.code === "ENOENT") return { reason: "curl-not-found", retryable: false, maxAttempts: 1 };
  if (failure.code === "ETIMEDOUT") return { reason: "transport-timeout", retryable: true, maxAttempts: REGISTRY_PACK_FETCH_POLICY.maxAttempts };
  const status = failure.status;
  if (status === 63) return { reason: "response-too-large", retryable: false, maxAttempts: 1 };
  const transientCurlExit = status !== undefined && [5, 6, 7, 18, 28, 35, 52, 55, 56, 92, 95].includes(status);
  return {
    reason: status === undefined ? "transport-failure" : `curl-exit-${status}`,
    retryable: transientCurlExit,
    maxAttempts: transientCurlExit ? REGISTRY_PACK_FETCH_POLICY.maxAttempts : 1,
  };
}

function waitForRegistryRetry(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// #1397: the validator is CPU-bound (MEASURED 2026-10-16, semgrep 1.164.0, six real packs, 10 CPUs:
// 13.6s wall / 10.1s CPU at load average 13; the issue recorded 34s wall at load 46), so a fixed
// wall budget measured how busy the host was and turned that into whole-tree SEM-00. The budget
// therefore scales with run-queue oversubscription (1-minute load average per available CPU),
// never below its base and never above `maxValidatorLoadFactor` times it, so a validator that is
// genuinely stuck is still killed within a bounded time and the kill is disclosed with the budget
// and load it was judged against.
interface ValidatorBudget { ms: number; baseMs: number; factor: number; load: number; cpus: number }

export function validatorBudget(baseMs: number, load = loadavg()[0] ?? 0, cpus = availableParallelism()): ValidatorBudget {
  const factor = Math.min(REGISTRY_PACK_FETCH_POLICY.maxValidatorLoadFactor, Math.max(1, load / Math.max(1, cpus)));
  return { ms: Math.round(baseMs * factor), baseMs, factor, load, cpus };
}

// #1397, REOPENED 2026-10-21: load scaling alone still lost the race. An acceptance verifier
// reproduced whole-tree SEM-00 at 1-minute load 14.3 against a 28.6s scaled budget: the load average
// lags the burst the validator actually runs in, so one sample taken before the child starts can
// undershoot by more than the margin. A TIMEOUT is therefore retried, re-reading load and doubling
// the base each time, up to `validatorAttempts`. Nothing else is retried: a pack Semgrep rejects or
// a missing binary fails on the first attempt, exactly as before. A stuck validator is still killed,
// within a finite, disclosed bound: the last attempt's capped budget.
function validatorAttemptBudget(baseMs: number, attempt: number): ValidatorBudget {
  return validatorBudget(baseMs * 2 ** (attempt - 1));
}

function retryValidatorTimeout(error: unknown, attempt: number): boolean {
  return (error as { code?: unknown }).code === "ETIMEDOUT" && attempt < REGISTRY_PACK_FETCH_POLICY.validatorAttempts;
}

function semgrepValidationFailure(error: unknown, budget: ValidatorBudget, attempt = 1): string {
  const failure = error as { code?: string | number; status?: number | null; signal?: string | null };
  if (failure.code === "ENOENT") return "semgrep validator not found on PATH";
  if (failure.code === "ETIMEDOUT") {
    return `semgrep validator exceeded its ${budget.ms / 1000}s budget and was killed by signal ${failure.signal ?? "unknown"} `
      + `(base ${budget.baseMs / 1000}s x${budget.factor.toFixed(2)} for load average ${budget.load.toFixed(1)} on ${budget.cpus} CPUs; `
      + `attempt ${attempt} of ${REGISTRY_PACK_FETCH_POLICY.validatorAttempts}, each retry doubling the base; `
      + `the scale is capped at x${REGISTRY_PACK_FETCH_POLICY.maxValidatorLoadFactor}, so a validator still running at the cap is treated as stuck)`;
  }
  const status = failure.status ?? (typeof failure.code === "number" ? failure.code : undefined);
  return failure.signal ? `semgrep validator was killed by signal ${failure.signal}` : `semgrep validator exited with code ${status ?? "unknown"}`;
}

/** Validate the exact local files with Semgrep's own versioned rule parser. */
export function validateRegistryPackConfigs(files: readonly string[], source = "Semgrep registry pack"): void {
  if (files.length !== REGISTRY_PACKS.length) throw new Error(`${source} contains ${files.length} configs, expected ${REGISTRY_PACKS.length}`);
  for (let attempt = 1; !semgrepValidatorIdentity; attempt += 1) {
    const identityBudget = validatorAttemptBudget(REGISTRY_PACK_FETCH_POLICY.validatorIdentityBudgetMs, attempt);
    try {
      semgrepValidatorIdentity = execFileSync("semgrep", ["--version", "--disable-version-check"], {
        encoding: "utf8",
        maxBuffer: 1024 * 1024,
        timeout: identityBudget.ms,
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
      break;
    } catch (error) {
      if (retryValidatorTimeout(error, attempt)) continue;
      throw new Error(`${source} cannot be validated: ${semgrepValidationFailure(error, identityBudget, attempt)}`);
    }
  }
  const exactBytes = registryPackIdentity(files.map((path, index) => {
    const stats = statSafe(path);
    if (!stats?.isFile()) throw new Error(`${source} config ${index} is not a readable file`);
    if (stats.size > REGISTRY_PACK_FETCH_POLICY.maxResponseBytes) {
      throw new Error(`${source} config ${index} exceeds ${REGISTRY_PACK_FETCH_POLICY.maxResponseBytes} bytes`);
    }
    return { pack: REGISTRY_PACKS[index]!, body: readFileSync(path, "utf8") };
  }));
  const validationKey = createHash("sha256").update(semgrepValidatorIdentity).update("\0").update(exactBytes).digest("hex");
  if (validatedRegistryConfigs.has(validationKey)) return;
  // --validate fetches p/semgrep-rule-lints even for local configs. A strict scan parses every
  // rule and pattern without that mutable input; the empty cwd/target excludes project content.
  const validationTarget = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-validation-"));
  try {
    for (let attempt = 1; ; attempt += 1) {
      const validationBudget = validatorAttemptBudget(REGISTRY_PACK_FETCH_POLICY.validationBudgetMs, attempt);
      try {
        execFileSync("semgrep", [
          "scan",
          ...files.flatMap((path) => ["--config", resolve(path)]),
          "--json", "--strict",
          "--metrics", "off",
          "--disable-version-check",
          validationTarget,
        ], {
          cwd: validationTarget,
          encoding: "utf8",
          maxBuffer: 1024 * 1024,
          timeout: validationBudget.ms,
          stdio: ["ignore", "pipe", "pipe"],
        });
        break;
      } catch (error) {
        if (retryValidatorTimeout(error, attempt)) continue;
        // A timeout says nothing about the bytes, so it must not read as a defective pack or carrier.
        const verdict = (error as { code?: unknown }).code === "ETIMEDOUT" ? "could not be validated in time by" : "is not loadable by";
        throw new Error(`${source} ${verdict} Semgrep ${semgrepValidatorIdentity}: ${semgrepValidationFailure(error, validationBudget, attempt)}`);
      }
    }
  } finally {
    rmSync(validationTarget, { recursive: true, force: true });
  }
  validatedRegistryConfigs.add(validationKey);
}

function fetchRegistryPack(pack: typeof REGISTRY_PACKS[number]): { body?: string; attempts: number; retries: string[]; failure?: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-registry-fetch-"));
  const output = join(root, "pack.yml");
  const retries: string[] = [];
  const deadline = Date.now() + REGISTRY_PACK_FETCH_POLICY.perPackBudgetMs;
  let attempts = 0;
  try {
    while (attempts < REGISTRY_PACK_FETCH_POLICY.maxAttempts) {
      attempts += 1;
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) return { attempts, retries, failure: "transport-time-budget" };
      rmSync(output, { force: true });
      let failure: RegistryFetchFailure | undefined;
      try {
        const attemptMs = Math.min(REGISTRY_PACK_FETCH_POLICY.attemptBudgetMs, remainingMs);
        const statusText = execFileSync("curl", [
          "-sS", "-L", "--proto", "=https",
          "--output", output,
          "--max-filesize", String(REGISTRY_PACK_FETCH_POLICY.maxResponseBytes),
          "--write-out", "%{http_code}",
          "--connect-timeout", "10",
          "--max-time", String(Math.max(1, Math.floor(attemptMs / 1_000))),
          `https://semgrep.dev/c/${pack}`,
        ], {
          encoding: "utf8",
          maxBuffer: 1024 * 1024,
          timeout: remainingMs,
          stdio: ["ignore", "pipe", "pipe"],
        });
        const status = Number(statusText.trim());
        if (Number.isInteger(status) && status >= 200 && status < 300 && existsSync(output)) {
          const stats = statSafe(output);
          if (!stats?.isFile()) return { attempts, retries, failure: "response-file-missing" };
          if (stats.size > REGISTRY_PACK_FETCH_POLICY.maxResponseBytes) {
            return { attempts, retries, failure: "response-too-large" };
          }
          return { body: readFileSync(output, "utf8"), attempts, retries };
        }
        failure = classifyRegistryHttpFailure(status);
      } catch (error) {
        failure = classifyRegistryTransportFailure(error);
      }
      if (!failure.retryable || attempts >= failure.maxAttempts) {
        return { attempts, retries, failure: failure.reason };
      }
      retries.push(failure.reason);
      const delay = REGISTRY_PACK_FETCH_POLICY.backoffMs[Math.min(attempts - 1, REGISTRY_PACK_FETCH_POLICY.backoffMs.length - 1)]!;
      if (Date.now() + delay >= deadline) return { attempts, retries, failure: "transport-time-budget" };
      waitForRegistryRetry(delay);
    }
    return { attempts, retries, failure: "retry-budget-exhausted" };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export function materializeRegistryPacks(cacheDir: string, mode: "refresh" | "reuse" = "refresh"): MaterializedRegistrySnapshot {
  const canonicalCacheDir = resolve(cacheDir);
  const memoKey = `${mode}:${canonicalCacheDir}`;
  const memo = materializedRegistryMemo.get(memoKey);
  if (memo?.failure && mode === "refresh") return memo;
  if (memo?.failure) materializedRegistryMemo.delete(memoKey);
  if (memo?.identity) {
    const current = readRestoredRegistrySnapshot(cacheDir);
    if (current.identity === memo.identity && current.files) {
      try {
        validateRegistryPackConfigs(current.files, "memoized Semgrep registry snapshot");
        return { ...memo, files: current.files };
      } catch {
        // Fall through and invalidate the memo. Reuse returns the detailed fresh read failure;
        // refresh performs a new bounded fetch rather than trusting stale in-memory identity.
      }
    }
    materializedRegistryMemo.delete(memoKey);
  }
  if (mode === "reuse") {
    const result = readRestoredRegistrySnapshot(cacheDir);
    if (result.files) {
      try {
        validateRegistryPackConfigs(result.files, "restored Semgrep registry snapshot");
      } catch (error) {
        result.identity = undefined;
        result.files = undefined;
        result.failure = error instanceof Error ? error.message : String(error);
      }
    }
    materializedRegistryMemo.set(memoKey, result);
    return result;
  }
  materializedRegistryMemo.delete(`reuse:${canonicalCacheDir}`);
  const registryRoot = join(cacheDir, "registry-packs");
  const manifestPath = join(registryRoot, "current.json");
  const bodies: { pack: typeof REGISTRY_PACKS[number]; body: string }[] = [];
  const transport: RegistryPackTransportProvenance = { policy: REGISTRY_PACK_FETCH_POLICY.name, totalAttempts: 0, packs: [] };
  // A refresh failure must invalidate an older canonical selector before any network work starts.
  // Identity directories may remain for diagnosis, but no consumer can select them without this
  // manifest and the shipping CLI also removes its receipt before entering this function.
  rmSync(manifestPath, { force: true });
  try {
    for (const pack of REGISTRY_PACKS) {
      const fetched = fetchRegistryPack(pack);
      transport.totalAttempts += fetched.attempts;
      transport.packs.push({ pack, attempts: fetched.attempts, retries: fetched.retries });
      if (fetched.failure || fetched.body === undefined) {
        throw new Error(`${pack} failed after ${fetched.attempts} attempt(s): ${fetched.failure ?? "empty response"}`);
      }
      bodies.push({ pack, body: fetched.body });
    }
    const identity = registryPackIdentity(bodies);
    mkdirSync(cacheDir, { recursive: true });
    const stagedRoot = mkdtempSync(join(cacheDir, ".registry-packs-"));
    try {
      const stagedDir = join(stagedRoot, identity);
      mkdirSync(stagedDir, { recursive: true });
      const stagedFiles = bodies.map(({ pack, body }, index) => {
        const path = join(stagedDir, `${index}-${pack.replaceAll("/", "-")}.yml`);
        writeFileSync(path, body);
        return path;
      });
      validateRegistryPackConfigs(stagedFiles, "fresh Semgrep registry snapshot");
      writeFileSync(join(stagedRoot, "current.json"), `${JSON.stringify({ schema: 1, identity } satisfies RegistryPackSnapshotManifest, null, 2)}\n`);
      rmSync(registryRoot, { recursive: true, force: true });
      renameSync(stagedRoot, registryRoot);
    } finally {
      rmSync(stagedRoot, { recursive: true, force: true });
    }
    const files = registryPackFiles(cacheDir, identity);
    const result = { identity, files, transport };
    materializedRegistryMemo.set(memoKey, result);
    return result;
  } catch (error) {
    rmSync(manifestPath, { force: true });
    const message = error instanceof Error ? error.message : "registry fetch failed";
    const result = { failure: `Semgrep registry packs could not be reproducibly materialized: ${message}`, transport };
    materializedRegistryMemo.set(memoKey, result);
    return result;
  }
}

export interface SemgrepResult {
  check_id: string;
  path: string;
  // GitLab #1708: Harvey-side evidence attached AFTER the scan by src/scan/semgrep-evidence.ts. Never part of
  // Semgrep's own envelope, so the strict raw-output boundary does not see it.
  harvey?: { taintTrace?: TaintTrace; sourceSnippet?: SourceSnippet; credentialEndLine?: number };
  // col/offset (#1517): foldSubsumedResults keys on the matched span, not the line. offset is a
  // UTF-8 byte offset into the file.
  start?: { line?: number; col?: number; offset?: number };
  // #1093: partitionGuardTokenSuppressed reads [start.line, end.line] to re-scan the whole matched
  // function span, so it needs the match's end, not just its start.
  end?: { line?: number; col?: number; offset?: number };
  extra?: {
    message?: string;
    severity?: string; // legacy ERROR|WARNING|INFO or new CRITICAL|HIGH|MEDIUM|LOW (#1166)
    // cwe/owasp (#455): carried by both the registry p/owasp-top-ten pack and, where added, our
    // harvey-* custom rules — see each rule's `metadata:` block in ./rules/semgrep/*.yml. A registry
    // rule may declare `cwe`/`owasp` as a bare STRING rather than a list, so the type admits both and
    // `strList` below normalizes it (a string reached downstream `.cwe.map()` and threw — #975/#976).
    // harveyTaxonomy (#996): a rule's canonical taxonomy override — how a rule that stays exact
    // about the FACT (ERROR + HIGH → free report) declares itself non-grading: the string is keyed
    // in NON_GRADING_TAXONOMIES (src/quick-scan.ts), the same routing the doc-context credential
    // reclassification (#934) uses. Also stable across environments, unlike the path-prefixed
    // check_id the taxonomy otherwise carries.
    // #1077: references/likelihood/impact/source are the rule's own remediation metadata — MEASURED
    // 2026-07-25 (semgrep 1.164.0) on all six registry packs Harvey loads: 915/915 rules carry
    // `references`, 638 carry likelihood+impact. Dropping these left 224/386 (58%) of a real
    // deliverable's findings carrying an identical placeholder fix string one line after the rule's
    // own guidance was discarded.
    metadata?: {
      confidence?: string;
      harveySeverity?: string;
      harveyTaxonomy?: string;
      cwe?: string[] | string;
      owasp?: string[] | string;
      references?: string[] | string;
      likelihood?: string;
      impact?: string;
      source?: string;
    };
  };
}

export interface SemgrepOutput {
  version?: string;
  results?: SemgrepResult[];
  // Per-path problems semgrep reports WITHOUT failing the run (a syntax error in one file, an
  // unreadable scanning root). Empty results next to an error on the scanned path means the rules
  // never evaluated that file — load-bearing for the fix pipeline's re-run (#1012), which must not
  // read "no match" off a file semgrep could not parse. #1077: `type` is a bare string for a
  // whole-file syntax error (MEASURED 2026-07-25) but semgrep also emits it as an array (e.g.
  // ["PartialParsing", [...]]) for a partial-parse warning — typed to admit both rather than assume.
  errors?: Array<{
    code?: number;
    level?: string;
    type?: string | unknown[];
    message?: string;
    path?: string;
    spans?: Array<{
      file?: string;
      start?: { line?: number; col?: number; offset?: number };
      end?: { line?: number; col?: number; offset?: number };
      [key: string]: unknown;
    }>;
    [key: string]: unknown;
  }>;
  // Absolute paths semgrep actually analysed. #1021 — the single-file re-run narrows a rooted scan
  // with --include, and a narrowing that matched nothing is indistinguishable from a clean file
  // unless this is read. #1077: `skipped` (files semgrep chose not to analyse — size limit,
  // semgrepignore, minified) is only populated at `--verbose`; runSemgrep now passes it instead of
  // `--quiet` (mutually exclusive) so this is never silently empty.
  paths?: { scanned?: string[]; skipped?: { path?: string; reason?: string }[] };
  skipped_rules?: unknown[];
  // #1368: `--time`'s exhaustive list of rule ids semgrep actually loaded and considered for the
  // scan, present regardless of match. This is the only offline-unavailable way to tell "a registry
  // rule id that was evaluated and found nothing" from "not a rule id this scan ever ran at all" —
  // registry packs carry no local file a re-run can read the id list from the way harvey-* rules do.
  time?: { rules?: string[]; fixpoint_timeouts?: unknown[]; [key: string]: unknown };
  // Harvey-owned census assembled from the complete family records before exact cross-family
  // deduplication. Semgrep itself never emits this field. Rule ids are candidates loaded alongside
  // the diagnostic, not proof that one specific rule caused a parser/skip record.
  family_census?: SemgrepFamilyDiagnosticCensus;
}

export interface SemgrepFamilyDiagnosticCensusRow {
  family: string;
  errorRecords: number;
  errorPaths: string[];
  errors: NonNullable<SemgrepOutput["errors"]>;
  skippedRecords: number;
  skippedPaths: string[];
  skipped: NonNullable<NonNullable<SemgrepOutput["paths"]>["skipped"]>;
  fixpointTimeoutRecords: number;
  fixpointTimeoutPaths: string[];
  fixpointTimeouts: SemgrepFixpointTimeout[];
  loadedRuleCandidates: string[];
  loadedTaintRuleCandidates: string[];
  ruleAttribution: "unavailable-family-candidates-only";
  timeoutAssessment: "not-assessed" | "no-timeout-observed";
}

export interface SemgrepFamilyDiagnosticCensus {
  errorRecords: number;
  errorPaths: string[];
  skippedRecords: number;
  skippedPaths: string[];
  fixpointTimeoutRecords: number;
  fixpointTimeoutPaths: string[];
  families: SemgrepFamilyDiagnosticCensusRow[];
}

export type { SemgrepExecutionOutcomeReceipt, SemgrepExecutionPlanReceipt, SemgrepPlannedExecutionReceipt } from "./semgrep-family-cache.js";

// #1166: semgrep 1.164 emits its NEW 4-level taxonomy (CRITICAL/HIGH/MEDIUM/LOW) alongside the
// legacy 3-level one (ERROR/WARNING/INFO) — MEASURED 2026-07-26 (semgrep 1.164.0): a live six-pack
// scan produced MEDIUM as an `extra.severity` string (e.g. npm-missing-minimum-release-age). Mapping
// only the legacy three meant a HIGH/CRITICAL registry rule with no harveySeverity override fell to
// the old `?? "Medium"` default — a real Critical shipped Medium (the #1063 mis-rating class at the
// semgrep→Finding severity seam). Both taxonomies are mapped; an unrecognised string FAILS LOUD
// (severityFromSemgrep throws) rather than vanishing into a silent default.
const SEVERITY_FROM_SEMGREP: Record<string, Severity> = {
  ERROR: "High",
  WARNING: "Medium",
  INFO: "Low",
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};

function severityFromSemgrep(raw: string | undefined): Severity {
  const key = raw ?? "WARNING";
  const mapped = SEVERITY_FROM_SEMGREP[key];
  if (mapped === undefined) {
    throw new Error(
      `Unmapped semgrep severity "${key}" — semgrep may have changed its severity taxonomy; ` +
        `add it to SEVERITY_FROM_SEMGREP (src/scan/semgrep.ts, #1166) rather than let it default to Medium.`,
    );
  }
  return mapped;
}

// #996: canonical taxonomies for the two demoted-to-informational rules. Each is declared as
// metadata.harveyTaxonomy on its rule (base.yml harvey-permissive-cors-bare, xss.yml
// harvey-postmessage-wildcard) — semgrep.test.ts pins the YAML strings to these constants —
// and keyed in NON_GRADING_TAXONOMIES (src/quick-scan.ts): reported in full, never graded.
export const CORS_BARE_WILDCARD_TAXONOMY = "Permissive CORS — wildcard without credentials (confirm intent)";
export const POSTMESSAGE_WILDCARD_TAXONOMY = "postMessage to any origin — a leak only if the data is sensitive (confirm)";

// #996 (operator decision, mirroring the Dependency-CVE mechanism): findings in GitHub Actions
// workflow files are real and fully reported — never "not assessed" — but they grade CI/CD
// pipeline hygiene, not the application's code, and their exploitability hinges on repository/
// trigger settings the scan cannot see (who can open PRs, which events fire the workflow). They
// land in their own category, keyed in NON_GRADING_CATEGORIES (src/quick-scan.ts), rendered as a
// distinct section of the free report. CI config is deliberately NOT part of the #903
// infrastructure not-assessed disclosure: Harvey DID assess these files and found things.
export const CI_PIPELINE_CATEGORY = "CI/CD pipeline hygiene";
const CI_WORKFLOW_PATH = /(^|\/)\.github\/workflows\//;
// GitLab #1715: a path-traversal sink in test, seed or dev-tooling code reads a path its operator
// chose, not one a request supplies. On Langfuse @ 0ca8994 all 13 High harvey-lib-path-traversal rows
// were in web/scripts, .agents/skills, .design-sync, the seeder and the ClickHouse scripts (MEASURED
// 2026-11-03), none request-reachable. Such a row is kept, at Low and review tier, with this reason.
// A non-shipping file that starts its own server still takes requests (GitLab #1300's .claude/.codex
// HTTP file-server controls: folder names confer no trust), so it keeps the rule's severity, as does
// a file this pass could not read and a file under a framework route tree (FRAMEWORK_ROUTE_PATH), which
// is served by its path without ever calling createServer.
//
// GitLab #1844: the folder name alone does not decide it. A file keeps the rule's severity when a shipping
// module imports it, directly or through other modules (the shared import graph of `import` statements,
// tsconfig paths and workspace packages included; `require`, `import()` and re-exports are not edges in
// it), and when it is a request entry mounted by code: it sits under a
// CODE_HANDLER_TREE, registers a route on an app or router (`app.get("/docs/:slug", ...)`,
// `router.use(...)`), or exports a serverless `handler`. A shipping module is a file whose path does not
// read as non-shipping, a framework route file, or such a request entry; test code and `*.config.*` files
// are never one, so a test or a build config that imports a helper does not make the helper ship.
const PATH_TRAVERSAL_RULES = ["harvey-path-traversal", "harvey-lib-path-traversal"];
const STARTS_A_SERVER = /\bcreateServer\s*\(|\.listen\s*\(/;
// A route registration (MR !287 fix round 2, 287-R1-2 and 287-S1-1(b)): a method call on a receiver whose name
// ends in app, router or server, or, on any receiver, a path literal followed (after up to four middleware
// names) by a function literal handler: `docsPreview.get("/docs/:slug", (req, res) => ...)`. An HTTP client
// call such as `api.get("/v1/docs", { params })` or `client.post("/v1/export", body)` passes an object or a
// value, not a function, and is not a route. No unbounded run precedes a literal, so the match is linear in the
// text: the round-1 `\b[\w$]*` prefix backtracked quadratically on a long `a$a$...` run.
// GitLab #2099: a function literal whose first parameter is `err` or `error` is a Node-style client callback
// (`api.get("/v1/docs", (err, data) => ...)`), not a route handler, so it does not count.
const MOUNTS_A_ROUTE = /(?:app|router|server)\s*\.\s*(?:get|post|put|patch|delete|options|head|all|use|route)\s*\(|\.\s*(?:get|post|put|patch|delete|options|head|all|use|route)\s*\(\s*["'`]\/[^"'`\s]*["'`](?:\s*,\s*[\w$.]+){0,4}\s*,\s*(?:async\s+)?(?:function\s*[\w$]*\s*\((?!\s*(?:err|error)\b)|\((?!\s*(?:err|error)\b)[^()]*\)\s*(?::[^=()]*)?=>|(?!(?:err|error)\b)[\w$]+\s*=>)/i;
// GitLab #2099 (from !287 287-R2-2): a router is told from an HTTP client by what the file creates, not by how
// its handler is spelled. In a file that creates a router or an app (`express.Router()`, `Router()`, `new Hono()`,
// `new Koa()`, `express()`, `Fastify()`) or is a Fastify plugin (a `fastify` parameter, `fastify.register(...)`),
// a method call with a path literal and any argument after it registers a route: a named handler
// (`docsPreview.get("/docs/:slug", requireAuth, serveDoc)`) or a route-options object
// (`fastify.get("/docs/:slug", { schema }, serveDoc)`). An HTTP client file creates none of these. Linear: no
// nested quantifiers, and no unbounded run precedes a literal.
const CREATES_A_ROUTER = /\bRouter\s*\(|\bnew\s+(?:Hono|Koa|Elysia)\s*\(|\bexpress\s*\(\s*\)|\bFastify\s*\(|\(\s*fastify\s*[:,)]|\bfastify\s*\.\s*register\s*\(/;
const PATH_ROUTE_CALL = /\.\s*(?:get|post|put|patch|delete|options|head|all|use|route)\s*\(\s*["'`]\/[^"'`\s]*["'`]\s*,/i;
// A serverless handler (287-R1-2, GitLab #2099): an exported `handler` that is a function of any parameter shape
// (`async (event) => ...`, `async ({ pathParameters }) => ...`, `(e) => ...`, `function (event, context)`) or a
// call that wraps one (`export const handler = middy(base)`). A yargs command module also exports `handler`,
// taking `argv`; it is a CLI command, not a request entry, so a first parameter named `argv` does not count, and
// a file that exports `command` is never read as serverless.
const HANDLER_VALUE = String.raw`(?:(?:async\s+)?(?:function\s*[\w$]*\s*)?\(\s*(?!argv\b)|(?:async\s+)?(?!argv\b)[\w$]+\s*=>|(?!(?:async|function)\b)[\w$][\w$.]*\s*\()`;
const SERVERLESS_HANDLER = new RegExp(String.raw`\bexport\s+(?:async\s+)?function\s+handler\s*\(\s*(?!argv\b)|\bexport\s+(?:const|let|var)\s+handler\b[^=\n]{0,200}=\s*${HANDLER_VALUE}|\b(?:module\s*\.\s*)?exports\s*\.\s*handler\s*=\s*${HANDLER_VALUE}`);
const YARGS_COMMAND_MODULE = /\b(?:(?:module\s*\.\s*)?exports\s*\.\s*command\s*=|export\s+(?:const|let|var)\s+command\b)/;
const BUILD_CONFIG_FILE = /(^|\/)[^/]+\.config\.[cm]?[jt]s$/;
// Test-runner setup and support files (287-R1-2): test code that the runner loads, never a shipping root.
const TEST_RUNNER_SETUP = /(^|\/)(?:(?:vitest|jest)\.setup(?:\.[\w-]+)?\.[cm]?[jt]sx?|setupTests\.[cm]?[jt]sx?)$|(^|\/)cypress\/support\//;
// MR !287 fix round 3 (287-R1-2): a root is test code when it imports a test framework, or when its file name
// pairs a test word with setup or teardown, in either order with any separator (src/test-setup.ts,
// playwright/global-setup.ts, jest-setup.ts, vitest.global-setup.ts, src/setup-tests.ts). This only removes a
// file from the shipping roots, so its worst case is main's Low. Flat alternations, no nested quantifiers.
const TEST_FRAMEWORK_IMPORT = /(?:\bfrom|\brequire\s*\(|\bimport)\s*["'](?:vitest|jest|@jest\/globals|@playwright\/test|cypress|mocha|@testing-library\/[\w.-]+|@angular\/core\/testing)["']/;
const TEST_WORD = /test|jest|vitest|playwright|cypress|global/i;
const SETUP_WORD = /setup|teardown/i;
function isTestRunnerRoot(path: string, text: string): boolean {
  const name = path.slice(path.lastIndexOf("/") + 1);
  return (TEST_WORD.test(name) && SETUP_WORD.test(name)) || TEST_FRAMEWORK_IMPORT.test(text);
}
const NON_SHIPPING_PATH_TRAVERSAL_SUFFIX =
  " Reported at Low (GitLab #1715): this file is test, seed or dev-tooling code that does not ship in the " +
  "deployed application and starts no server, so the path reaches the sink from whoever runs the tool, not from a request. " +
  "If this code is imported by a shipping module or exposed by a route, treat it at the rule's own severity.";
const NON_SHIPPING_PATH_TRAVERSAL_GRAPH_SUFFIX =
  " Reported at Low (GitLab #1715, GitLab #1844): this file is test, seed or dev-tooling code that does not ship in the " +
  "deployed application. The scan found no server start, no route registration and no serverless handler export that it " +
  "recognises in this file, and no shipping module of the scan imports it, so it reads the path as reaching the sink from " +
  "whoever runs the tool, not from a request. The recognisers are narrow: a route registered with a named handler on a " +
  "router or app this file does not create itself (one passed in as a parameter) is not recognised, and a `handler` export " +
  "whose first parameter is `argv` is read as a command-line command. The import graph follows " +
  "`import` statements only: a `require` call, a dynamic `import()`, a re-export (`export ... from`) or a loader alias the " +
  "scan could not resolve is not seen. If this file takes requests in a shape the scan does not recognise, or a shipping " +
  "module loads it in a way the graph does not follow, treat it at the rule's own severity.";

/** A file that takes requests by code: under a code-mounted handler tree, registering a route, or exporting a serverless handler. */
function isCodeMountedEntry(path: string, text: string | undefined): boolean {
  if (isTestPath(path)) return false;
  return CODE_HANDLER_TREE.test(path) || (text !== undefined && (MOUNTS_A_ROUTE.test(text) || (CREATES_A_ROUTER.test(text) && PATH_ROUTE_CALL.test(text)) || (SERVERLESS_HANDLER.test(text) && !YARGS_COMMAND_MODULE.test(text))));
}

/**
 * GitLab #1844: every file a shipping module reaches through the import graph, mapped to the shipping module
 * it was first reached from (itself for a shipping module). Paths are scan-relative, as the graph's.
 */
function shippingImporters(sources: readonly { path: string; text: string }[], importGraph: ReadonlyMap<string, readonly string[]>): Map<string, string> {
  const reached = new Map<string, string>();
  const queue: string[] = [];
  for (const { path, text } of sources) {
    if (BUILD_CONFIG_FILE.test(path) || TEST_RUNNER_SETUP.test(path) || isTestPath(path) || isTestRunnerRoot(path, text)) continue;
    if (!isNonShippingPath(path) || FRAMEWORK_ROUTE_PATH.test(path) || STARTS_A_SERVER.test(text) || isCodeMountedEntry(path, text)) {
      reached.set(path, path);
      queue.push(path);
    }
  }
  for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
    for (const imported of importGraph.get(next) ?? []) {
      if (reached.has(imported)) continue;
      reached.set(imported, reached.get(next)!);
      queue.push(imported);
    }
  }
  return reached;
}

const CI_PIPELINE_IMPACT_SUFFIX =
  " Reported in full as CI/CD pipeline hygiene, outside the app-hygiene grade: exploitability " +
  "depends on repository and workflow-trigger settings this scan cannot see.";

function isAuditRule(checkId: string): boolean {
  return checkId.includes(".audit.") || checkId.endsWith(".audit");
}

// A semgrep rule's metadata.cwe/owasp is usually a list but some registry rules declare a bare
// string; normalize to a non-empty string[] (or undefined) so a finding's cwe/owasp is always an array.
function strList(v: string[] | string | undefined): string[] | undefined {
  if (Array.isArray(v)) return v.length ? v : undefined;
  return v ? [v] : undefined;
}

const GENERIC_FIX = "Review the matched code path against the rule's remediation guidance.";

// #1077: compose the fix from the rule's OWN remediation links when it declared any — the generic
// placeholder was showing on 224/386 (58%) of a real deliverable's findings one line after this
// exact metadata was discarded. Falls back to the placeholder only when the rule (e.g. every one of
// Harvey's own harvey-* custom rules today, MEASURED 2026-07-25) declares no references/source.
function composeFix(references: string[] | undefined, source: string | undefined): string {
  const links = [...(references ?? []), ...(source ? [source] : [])];
  if (links.length === 0) return GENERIC_FIX;
  return `Review the matched code path against the rule's remediation guidance: ${links.join(", ")}.`;
}

// #1517: ONE SPREAD, ONE FINDING where both prop-spread rules see the same <input> spread. A value
// that merges an unfiltered path with a `type`-admitting allow-list (`cond ? safe : raw`, `let p =
// raw; if (s) p = filtered`) satisfies both rules at one spread, and an element that spreads both
// back to back (`<input {...safe} {...raw} />`, on one line or several) satisfies them at two
// adjacent spreads. The unfiltered spread already lets the caller set every prop, `type` included,
// so the narrower finding is folded into the broader one: dropped as a finding, and named, with its
// line, in the kept finding's evidence so the client still reads that it matched. Only the pair
// listed here folds; any other rule matching the same element is untouched.
//
// The fold fails CLOSED. A missed fold costs a duplicate finding on one element; a wrong fold drops
// a real finding on another. So it folds only on positive proof, never on a walk that has to parse
// the source between two matches (round 3's walk read the regex literal `/^https?:\/\//` as a line
// comment and folded findings on different elements). Both rules report the spread VALUE inside an
// `<input>` spread attribute (MEASURED, semgrep 1.164.0), and two results fold only when:
// - their reported ranges are identical: one spread value, hence one element; or
// - the bytes between them are exactly `}`, optional whitespace, `{...`: the first spread
//   attribute's closing brace and the second's opening. Two different elements always have a `>`
//   between them, and anything else between the spreads (an attribute, a comment, a handler) fails
//   the match.
// So two DIFFERENT elements are never folded. One element whose two spreads are NOT back to back
// keeps both findings, and the type rule's message says so. With no offsets or no readable source,
// only identical ranges fold. The rule-side alternative was measured and left gaps; xss.yml's
// harvey-jsx-prop-allowlist-admits-type header records why.
const SUBSUMED_BY: readonly { ruleId: string; by: string; note: (line: string) => string }[] = [
  {
    ruleId: "harvey-jsx-prop-allowlist-admits-type",
    by: "harvey-jsx-prop-spread-injection",
    note: (line) =>
      `On this same <input> element (its spread at line ${line}) harvey-jsx-prop-allowlist-admits-type also matched: an allow-list that admits "type" reaches the element as well. ` +
      "It is folded into this finding rather than reported separately, because the unfiltered spread already lets the caller set every prop, type included (GitLab #1517).",
  },
];

const BACK_TO_BACK_SPREADS = /^\}\s*\{\.\.\.$/;

// GitLab #1551: each folded result is also DECLARED on the finding that absorbed it (`absorbed`), so
// the conservation ledger counts it as produced and deduped. Before, the fold ran upstream of the
// ledger's produce→assemble seam and the folded result was never counted at all.
function foldSubsumedResults(results: SemgrepResult[]): { kept: SemgrepResult[]; notes: Map<SemgrepResult, string[]>; absorbed: Map<SemgrepResult, AbsorbedResult[]> } {
  const sources = new Map<string, Buffer | undefined>();
  const source = (path: string): Buffer | undefined => {
    if (!sources.has(path)) {
      try {
        sources.set(path, readFileSync(path));
      } catch {
        sources.set(path, undefined);
      }
    }
    return sources.get(path);
  };
  const range = (r: SemgrepResult): string | undefined =>
    [r.start?.line, r.start?.col, r.end?.line, r.end?.col].some((n) => n === undefined)
      ? undefined
      : `${r.start!.line}:${r.start!.col}-${r.end!.line}:${r.end!.col}`;
  const sameElement = (a: SemgrepResult, b: SemgrepResult): boolean => {
    if (a.path !== b.path) return false;
    if (range(a) !== undefined && range(a) === range(b)) return true;
    const [first, second] = (a.start?.offset ?? 0) <= (b.start?.offset ?? 0) ? [a, b] : [b, a];
    const from = first.end?.offset;
    const to = second.start?.offset;
    const bytes = source(a.path);
    if (from === undefined || to === undefined || bytes === undefined || to <= from) return false;
    return BACK_TO_BACK_SPREADS.test(bytes.subarray(from, to).toString("utf8"));
  };
  const notes = new Map<SemgrepResult, string[]>();
  const absorbed = new Map<SemgrepResult, AbsorbedResult[]>();
  const folded = new Set<SemgrepResult>();
  for (const { ruleId, by, note } of SUBSUMED_BY) {
    const keepers = results.filter((r) => ruleIdMatches(r.check_id, by));
    for (const r of results.filter((x) => ruleIdMatches(x.check_id, ruleId))) {
      const owners = keepers.filter((k) => sameElement(k, r));
      if (owners.length === 0) continue;
      folded.add(r);
      const text = note(String(r.start?.line ?? "?"));
      for (const owner of owners) {
        const kept = notes.get(owner) ?? [];
        if (!kept.includes(text)) notes.set(owner, [...kept, text]);
      }
      // Declared on ONE owner, so a result is counted once however many keepers share its element.
      const owner = owners[0]!;
      absorbed.set(owner, [...(absorbed.get(owner) ?? []), {
        ruleId: r.check_id,
        // Target-relative, the form every consumer gives the finding's own `location`: Semgrep reports
        // the per-run mkdtemp scan-scope path, which would rekey the absorbing finding on every scan
        // and ship a host temp path to the client.
        location: relativizeScanScope(`${r.path}${r.start?.line ? `:${r.start.line}` : ""}`),
        disposition: "deduped",
        reason: text,
        by: "foldSubsumedResults (src/scan/semgrep.ts)",
      }]);
    }
  }
  return { kept: results.filter((r) => !folded.has(r)), notes, absorbed };
}

/** The scan's import graph, as the mechanical context holds it, for the GitLab #1844 decision. */
interface ShippingGraph {
  scanDir: string;
  sources: readonly { path: string; text: string }[];
  importGraph(): ReadonlyMap<string, readonly string[]>;
}

/**
 * `graph`, when given, lets a path-traversal row in a test- or tooling-named file keep the rule's severity
 * because a shipping module imports it (GitLab #1844); the graph is walked only when such a row asks.
 * `repeatsListed` says a result is a credential the report already lists, which marks a review-tier row (GitLab#3921);
 * `repeatsCounted` says it is one a review-tier gitleaks row already counts, which marks the rest (GitLab#4003).
 */
export function parseSemgrepFindings(output: SemgrepOutput, graph?: ShippingGraph, repeatsListed?: (result: SemgrepResult) => boolean, repeatsCounted?: (result: SemgrepResult) => boolean): Finding[] {
  const { kept: results, notes, absorbed } = foldSubsumedResults(output.results ?? []);
  // #1295: #984's unbuilt half — a free-count tier that rests entirely on trusting a platform-set
  // header lands at review tier instead, with the routing reason stated on the finding.
  const headerRouted = platformHeaderTrusted(results);
  const texts = new Map<string, string | undefined>();
  const textOf = (path: string): string | undefined => {
    if (!texts.has(path)) {
      try {
        texts.set(path, readFileSync(path, "utf8"));
      } catch {
        texts.set(path, undefined);
      }
    }
    return texts.get(path);
  };
  const startsAServer = (path: string): boolean => {
    const text = textOf(path);
    return text === undefined || STARTS_A_SERVER.test(text);
  };
  // GitLab #1844: why a path-traversal row in a test- or tooling-named file keeps the rule's severity anyway.
  let importers: Map<string, string> | undefined;
  const shipsAnyway = (path: string, relPath: string): string | undefined => {
    if (isCodeMountedEntry(relPath, textOf(path))) {
      return CODE_HANDLER_TREE.test(relPath)
        ? "sits under a handler tree that is mounted by code (server/, lambda/ or handlers/)"
        : "registers a route on an app or router, or exports a serverless handler, so it takes requests";
    }
    if (graph === undefined) return undefined;
    importers ??= shippingImporters(graph.sources, graph.importGraph());
    const importer = importers.get(relativizeScanScope(relative(graph.scanDir, resolve(graph.scanDir, path))).split(sep).join("/"));
    return importer === undefined ? undefined : `is imported by the shipping module ${importer}, directly or through other modules`;
  };
  return results.map((r, i) => {
    const meta = r.extra?.metadata;
    const severity = (meta?.harveySeverity as Severity | undefined) ?? severityFromSemgrep(r.extra?.severity);
    const trustedHeader = headerRouted.has(r);
    const high =
      r.extra?.severity === "ERROR" && meta?.confidence === "HIGH" && !isAuditRule(r.check_id) && !trustedHeader;
    const message = r.extra?.message?.trim().split("\n")[0] ?? "Semgrep match";
    // #996: a workflow-file finding is a fact about the CI pipeline, not the app — its own
    // fully-reported non-grading category, with the routing reason stated on the finding.
    const ciWorkflow = CI_WORKFLOW_PATH.test(r.path);
    const relPath = relativizeScanScope(r.path);
    const toolingNamed = PATH_TRAVERSAL_RULES.some((id) => ruleIdMatches(r.check_id, id)) && isNonShippingPath(relPath) && !FRAMEWORK_ROUTE_PATH.test(relPath) && !startsAServer(r.path);
    const shipping = toolingNamed ? shipsAnyway(r.path, relPath) : undefined;
    const devTooling = toolingNamed && shipping === undefined;
    const base = r.extra?.message ?? "See the rule's message for the specific risk.";
    const downgrade = devTooling ? (graph ? NON_SHIPPING_PATH_TRAVERSAL_GRAPH_SUFFIX : NON_SHIPPING_PATH_TRAVERSAL_SUFFIX) : "";
    const kept = shipping ? ` Kept at the rule's severity (GitLab #1844): although its folder reads as test or tooling code, this file ${shipping}.` : "";
    const impact = (trustedHeader ? base + PLATFORM_HEADER_IMPACT_SUFFIX : base) + downgrade + kept;
    const references = strList(meta?.references);
    const folded = notes.get(r);
    const absorbedHere = absorbed.get(r);
    const finding = mechanicalFinding({
      id: `SEM-${i + 1}`,
      title: `${r.check_id}: ${message}`,
      severity: devTooling ? "Low" : severity,
      category: ciWorkflow ? CI_PIPELINE_CATEGORY : "Next.js/web footgun",
      taxonomy: meta?.harveyTaxonomy ?? r.check_id,
      location: `${r.path}${r.start?.line ? `:${r.start.line}` : ""}`,
      evidence: folded ? [(r.extra?.message ?? "").trimEnd(), ...folded].join(" ") : r.extra?.message ?? `Semgrep rule ${r.check_id} matched.`,
      impact: ciWorkflow ? impact + CI_PIPELINE_IMPACT_SUFFIX : impact,
      fix: composeFix(references, meta?.source),
      precisionTier: high && !devTooling ? "high" : "review",
      // #455 — populate only from the rule's own declared metadata, never invented here.
      cwe: strList(meta?.cwe),
      owasp: strList(meta?.owasp),
      references,
    });
    const withEvidence: ProducedFinding = {
      ...finding,
      ...(r.harvey?.taintTrace ? { taintTrace: r.harvey.taintTrace } : {}),
      ...(r.harvey?.sourceSnippet ? { sourceSnippet: r.harvey.sourceSnippet } : {}),
      ...(r.harvey?.credentialEndLine ? { credentialEndLine: r.harvey.credentialEndLine } : {}),
    };
    const repeat = withEvidence.precisionTier !== "review" ? undefined
      : repeatsListed?.(r) ? { repeatsListedRow: true }
      : repeatsCounted?.(r) ? { repeatsCountedRow: true }
      : undefined;
    const marked = repeat ? { ...withEvidence, ...repeat } : withEvidence;
    return absorbedHere ? { ...marked, absorbed: absorbedHere } : marked;
  });
}

// CSP presence check across the places a Next app can set it: next.config.{js,mjs,ts},
// middleware.{ts,js} (also under src/), and vercel.json. Flags when a Next config exists but
// none of them declares a Content-Security-Policy. Always "review" tier — CSP can legitimately
// be set at the CDN/hosting layer this repo scan can't see.
const CSP_CONFIG_FILES = [
  "next.config.js", "next.config.mjs", "next.config.ts",
  "middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js",
  "vercel.json",
];

export function checkMissingCsp(dir: string): Finding[] {
  const present = CSP_CONFIG_FILES.map((f) => join(dir, f)).filter(existsSync);
  if (present.length === 0) return [];
  const hasCsp = present.some((p) => /content-security-policy/i.test(readFileSync(p, "utf8")));
  if (hasCsp) return [];
  return [
    mechanicalFinding({
      id: "SEM-CSP-1",
      title: "No Content-Security-Policy configured",
      severity: "Medium",
      category: "Next.js/web footgun",
      taxonomy: "Missing security headers",
      location: present[0]!.slice(dir.length + 1),
      evidence: `No Content-Security-Policy found in ${present.map((p) => p.slice(dir.length + 1)).join(", ")}.`,
      impact: "No CSP leaves XSS sinks (e.g. dangerouslySetInnerHTML) without a defense-in-depth mitigation.",
      fix: "Add a Content-Security-Policy header (in next.config headers(), middleware, or the hosting platform config).",
      precisionTier: "review",
    }),
  ];
}

// Sensitive files served from the public/ directory (B12, #71). Next.js serves everything under
// public/ verbatim at the site root, so a committed .env / DB dump / private key / backup there is
// world-readable — a config/secret leak a Semgrep AST rule can't express (it's a filesystem-presence
// fact, not a code pattern). Fires `high`: the file is unambiguously sensitive AND unambiguously
// web-served. Benign assets (favicon, fonts, images, robots.txt, manifests) don't match.
// A file with one of these extensions is a credential or database file whatever its name.
const SECRET_FILE_EXTENSION = /^(?:sql|pem|key|bak|sqlite3?|db|p12|pfx|keystore|kdbx)$/;
// The archive, export, encryption and configuration extensions a backup, dump or database file carries.
// With SECRET_FILE_EXTENSION it is the one list of dump extensions: an extension in either, before a
// document or media one (`backup-2026.pgdump.txt`, `database-prod.env.txt`), keeps the name a dump. GitLab
// #2159: the list GitLab #1767 kept beside the exemption was a second, narrower copy, so a hyphenated name
// with an inner `pgdump`, `gpg`, `env` or `php` extension went silent. Regex literals, not string arrays:
// src/psql-no-psqlrc.test.ts reads a "psql" string in an array literal as a psql argv element.
const DUMP_EXTENSION =
  /^(?:dump|dmp|pgdump|psql|mongo|archive|hprof|jpa|tar|tgz|gz|gzip|bz2|xz|zst|lz4|zip|7z|rar|wpress|gpg|enc|sqlitedb|bson|rdb|mdb|accdb|dat|bin|parquet|xlsx|csv|tsv|ndjson|jsonl?|ya?ml|xml|env|php|ini|conf)$/;
const DOCUMENT_OR_MEDIA_EXTENSION = /^(?:txt|md|markdown|pdf|html?|png|jpe?g|gif|webp|svg|ico|css|docx?|rtf)$/;
// GitLab !333 (333-R1-2): the web assets a site serves from public/, none of them a dump format: scripts, source
// maps, WebAssembly, fonts, images, audio, video and the web app manifest. Once the stem is read anywhere in the
// name, a vendored `firebase-database.js` or a `how-to-backup.mp4` would otherwise read as a dump.
const WEB_ASSET_EXTENSION = /^(?:[cm]?js|map|wasm|woff2?|ttf|otf|eot|avif|bmp|mp4|webm|mp3|wav|ogg|webmanifest)$/;
const isDumpExtension = (extension: string): boolean => SECRET_FILE_EXTENSION.test(extension) || DUMP_EXTENSION.test(extension);

// GitLab #2159: the stem is a token anywhere in the name, bounded on each side by the start, the end or any
// character that is not a letter, plural included (`backup_2026.tar.gz`, `site-backup.tar.gz`, `db_backup.zip`,
// `backups.zip`, `backup (1).zip`, `backup copy.tar.gz`, `dump~.rdb`). The earlier `^stem\b` form needed the
// stem first and a regex word boundary after it, and `_` and digits are word characters, so a timestamped or
// prefixed archive drew no finding. Only a letter joins the stem to a longer word (`dumpster.png`, `mybackup.zip`).
const BACKUP_STEM_TOKEN = /(?:^|[^a-z])(?:backups?|dumps?|databases?|db[-_]?dumps?)(?=$|[^a-z])/i;
const BARE_BACKUP_STEM = /^(?:backup|dump|database|db[-_]?dump)$/i;
// The name rule before GitLab #2159, exactly: a singular stem first, then a regex word boundary. Every such name
// with a web-asset extension was reported then (that rule exempted only document and media names), so the
// web-asset exemption does not reach it (GitLab !333, 333-R2-1): `database-dump.js`, `backup-2026.js` and
// `backup (1).js` still fire.
const STEM_FIRST_BEFORE_2159 = /^(?:backup|dump|database|db[-_]?dump)\b/i;
// GitLab #2225 (operator ruling 2026-11-24): a plain-text or Markdown file named with the stem first and joined
// to the rest by a space or one of `(` `~` `+` `,` `@` `#` is reported, as main reported it before GitLab !333:
// these are the names an operating system gives a duplicated file (`backup copy.txt`, `backup (1).txt`), and a
// text file can hold a plain-text data export. A PDF, image, HTML or stylesheet of that shape stays silent
// (`Backup Policy.pdf`, `backup (1).html`, `dump@2026.png`). The ruling is about these joins only: a document
// name joined by `-` or `_` (`backup-policy.txt`, `backup-2026.txt`, `database-notes.md`) stays silent, as main
// left it before !333, so a space-joined text name fires where its hyphenated twin does not.
const TEXT_DOCUMENT_EXTENSION = /^(?:txt|md|markdown)$/;
const STEM_FIRST_SPACE_OR_PUNCTUATION_JOIN = /^(?:backup|dump|database|db[-_]?dump)[ (~+,@#]/i;

// A backup/dump/database name fires with any extension (`database.json`, `backup.wpress` and `backup.sql.gpg`
// are dumps), and an unknown extension fails closed (reported). It stays silent only when the part before the
// first `.` is more than the bare singular stem (`backup-policy.pdf`, `database-notes.md`, `backups.html`,
// `site-backup-guide.txt`, and, joined by a space, `Backup Policy.pdf`; but not a stem-first text name joined by
// a space or punctuation, `backup copy.txt`, GitLab #2225) AND the final
// extension is a document or media type, or a web-asset type on a name the rule before GitLab #2159 did not
// report (`firebase-database.js`, `how-to-backup.mp4`), AND no extension before it is a dump extension
// (`backup-2026-11-22.sql.txt`, `backup-2026.tar.gz.txt` and `backup-2026.sql.js` are dumps). A bare stem fires
// whatever its extension, as it did before GitLab #2159: `backup.html` and `database.js` are reported, since a
// file named only for a backup or a database is not shown to be an ordinary page or script.
function isBackupOrDumpName(base: string): boolean {
  if (!BACKUP_STEM_TOKEN.test(base)) return false;
  const [stem = "", ...extensions] = base.toLowerCase().split(".");
  const last = extensions.at(-1);
  if (last !== undefined && TEXT_DOCUMENT_EXTENSION.test(last) && STEM_FIRST_SPACE_OR_PUNCTUATION_JOIN.test(base)) return true;
  const exempt = last !== undefined && (DOCUMENT_OR_MEDIA_EXTENSION.test(last) || (WEB_ASSET_EXTENSION.test(last) && !STEM_FIRST_BEFORE_2159.test(base)));
  if (BARE_BACKUP_STEM.test(stem) || !exempt) return true;
  return extensions.slice(0, -1).some(isDumpExtension);
}

const PUBLIC_SENSITIVE = [
  /^\.env(\.|$)/i, // .env, .env.local, .env.production, ...
  { test: (base: string): boolean => base.includes(".") && SECRET_FILE_EXTENSION.test(base.slice(base.lastIndexOf(".") + 1).toLowerCase()) },
  { test: isBackupOrDumpName },
  /^id_(rsa|ed25519|ecdsa|dsa)$/i,
  /\.(env|secrets?)\.(json|ya?ml)$/i,
];

function walkFiles(dir: string, walked: WalkedFolders = new WalkedFolders(dir)): string[] {
  const out: string[] = [];
  for (const entry of readEntriesSafe(dir).entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory) { if (walked.enter(entry)) out.push(...walkFiles(full, walked)); }
    else out.push(full);
  }
  return out;
}

export function checkPublicDirSensitive(dir: string): Finding[] {
  const publicDir = join(dir, "public");
  if (!isDirectorySafe(publicDir)) return [];
  const findings: Finding[] = [];
  for (const file of walkFiles(publicDir)) {
    const base = file.slice(file.lastIndexOf("/") + 1);
    if (!PUBLIC_SENSITIVE.some((re) => re.test(base))) continue;
    const rel = relative(dir, file);
    findings.push(
      mechanicalFinding({
        id: `SEM-PUBLIC-${findings.length + 1}`,
        title: `Sensitive file served from public/: ${rel}`,
        severity: "High",
        category: "Next.js/web footgun",
        taxonomy: "Sensitive file in public/ directory",
        location: rel,
        evidence: `${rel} sits under public/, which Next.js serves verbatim at /${rel.replace(/^public\//, "")}.`,
        impact: "Anyone can download this file over the web — it may expose credentials, database contents, or private keys.",
        fix: "Move the file out of public/ (into a server-only location or .gitignore), and rotate any secret it exposed.",
        precisionTier: "high",
      }),
    );
  }
  return findings;
}

// #950: mirrors the osv-scanner pattern (#512, src/scan/dependencies.ts) — a missing/crashing
// semgrep binary must degrade to a disclosed coverage gap, never an uncaught ENOENT that hard-
// exits the whole quick-scan CLI. `failure` set ⇒ the caller substitutes semgrepUnavailableFinding.
//
// #1066 — the two scope flags are an AUDIT-INTEGRITY requirement, not a tuning knob. Without them
// the audited party controls what Harvey sees (MEASURED 2026-07-25, semgrep 1.164.0):
//   --disable-nosem                 a bare `// nosemgrep` above a sink removed the finding while
//                                   the file still appeared in paths.scanned — scanned-and-clean.
//                                   Harvey re-applies the marker itself (partitionMarkerSuppressed)
//                                   so every suppressed match is COUNTED in SEM-SUPPRESS-00.
//   --x-ignore-semgrepignore-files  a committed .semgrepignore travels into the scan copy with the
//                                   rest of the git-tracked files (scan-scope.ts) and applied;
//                                   semgrep's BUILT-IN default set also dropped tests/, test/,
//                                   vendor/, dist/, build/ — 5 of 8 probed directories, vendor/
//                                   being real shipped code. With the flag: 8 of 8 scanned.
// The flag is marked [INTERNAL] by semgrep, so a version that drops it would otherwise take the
// whole footgun scan down; fall back to a run without it. That degradation is not silent — the
// files it re-drops then show up in SEM-SCOPE-00, which is derived from paths.scanned, not from
// which flags we passed.
// #1664: whether a non-zero exit can be benign — MEASURED 2026-07-31, semgrep 1.164.0. A COMPLETED
// run of these invocations exits 0 in every benign case probed: findings are non-blocking without
// `--error` (392 findings → exit 0), and a per-file syntax error exits 0 with an `errors[]` entry at
// level "warn". The incomplete runs all exit non-zero or die on a signal: `--config /dev/null`
// exits 7 with a valid empty envelope (results: [], errors[] at level "error"); killing semgrep-core
// with SIGBUS once is survived (respawn, exit 0, a genuinely complete scan); killing every respawn
// makes the wrapper exit 2 with stdout `<ERROR: missing output>` — non-empty but NOT JSON. The
// previous shape of this catch treated ANY non-empty stdout as success, so a crashed run's
// empty/partial envelope scored as a CLEAN scan — the live `semgrep-core exited with -10!` crash
// behind #1664 made validate-calibration read "113 rules have never been shown to work" off a scan
// that never ran. There is no benign non-zero exit to spare, so every one is INCOMPLETE, named by
// its observed exit code or signal.
// #1756: exported for `src/cli/validate-secbench.ts`, which invoked semgrep raw with the pre-#1664
// swallow — copy-pasting the classifier is how the two drift apart. `maxBufferMb` is a parameter for
// the same reason: that gate scans ~600 SecBench entries in one pass and had already raised its own
// cap to 256 MB, and silently halving it here would turn a working run into a disclosed failure.
type SemgrepExec = { out: string } | { failure: string; enoent: boolean };

interface SemgrepExecError {
  stdout?: string;
  code?: string | number;
  status?: number | null;
  signal?: string | null;
}

function semgrepFailure(err: SemgrepExecError): SemgrepExec {
  if (err.code === "ENOENT") return { failure: "semgrep not found on PATH", enoent: true };
  const status = err.status ?? (typeof err.code === "number" ? err.code : undefined);
  const how = err.signal ? `killed by signal ${err.signal}` : `exited with code ${status ?? "unknown"}`;
  return { failure: `semgrep run did not complete (${how})${envelopeErrorSummary(err.stdout)}`, enoent: false };
}

let liveAsyncSemgrepCommands = 0;
let peakAsyncSemgrepCommands = 0;
export const observedSemgrepCommandConcurrency = (): number => peakAsyncSemgrepCommands;

// GitLab #2422: both helpers refuse a path inside a git checkout that is not Harvey's own, and build the child's
// environment (src/scan/scanner-root.ts).
export function execSemgrep(argv: string[], maxBufferMb = 128, cwd?: string): SemgrepExec {
  const refusal = scannerPathRefusal(argv, cwd);
  if (refusal !== undefined) return { failure: refusal, enoent: false };
  try {
    return { out: execFileSync("semgrep", argv, { encoding: "utf8", env: scannerChildEnv(), maxBuffer: 1024 * 1024 * maxBufferMb, ...(cwd ? { cwd } : {}) }) };
  } catch (err) {
    return semgrepFailure(err as SemgrepExecError);
  }
}

function execSemgrepAsync(argv: string[], maxBufferMb = 128): Promise<SemgrepExec> {
  const refusal = scannerPathRefusal(argv);
  if (refusal !== undefined) return Promise.resolve({ failure: refusal, enoent: false });
  liveAsyncSemgrepCommands++;
  peakAsyncSemgrepCommands = Math.max(peakAsyncSemgrepCommands, liveAsyncSemgrepCommands);
  return new Promise((resolve) => {
    execFile("semgrep", argv, { encoding: "utf8", env: scannerChildEnv(), maxBuffer: 1024 * 1024 * maxBufferMb }, (err, stdout) => {
      liveAsyncSemgrepCommands--;
      if (err) {
        resolve(semgrepFailure({ ...(err as SemgrepExecError), stdout }));
        return;
      }
      resolve({ out: stdout });
    });
  });
}

// The crash's own explanation, when the wrapper still emitted its JSON envelope on the way down
// (the exit-7 shape carries "invalid configuration file found" there; the SIGBUS shape emits no
// JSON at all, so a parse failure here is expected, not exceptional).
function envelopeErrorSummary(stdout: string | undefined): string {
  if (!stdout) return "";
  try {
    const errors = (JSON.parse(stdout) as SemgrepOutput).errors ?? [];
    const msgs = errors.map((e) => e.message?.trim().split("\n")[0]).filter(Boolean).slice(0, 3);
    return msgs.length ? `: ${msgs.join("; ")}` : "";
  } catch {
    return "";
  }
}

function parseEnvelope(out: string): { result: SemgrepOutput; failure?: string } {
  try {
    return { result: JSON.parse(out) as SemgrepOutput };
  } catch {
    // Measured adjacent shape (#1664): a crashed run can leave literal `<ERROR: missing output>` on
    // stdout (observed at exit 2, not at exit 0). Whatever the exit, unparseable scanner output
    // degrades to a disclosed failure rather than an uncaught SyntaxError or a false clean.
    return { result: {}, failure: "semgrep exited 0 but printed something other than its JSON envelope — treated as an incomplete run, never as a clean scan" };
  }
}

// #1710 — the invocation is PINNED for determinism and recall, because semgrep 1.164.0's default
// mode silently loses findings. MEASURED 2026-07-31 (semgrep 1.164.0, the version
// .github/actions/mechanical-binaries pins — full tables in docs/design/semgrep-determinism.md):
//   * default (shared-memory threads, -j 9, --timeout 5): EVERY one of 10 full scans of the pinned
//     carbon tree was missing 17-29 of the 530 findings the single-threaded run produces — all
//     taint-mode rows (harvey-log-injection, harvey-unchecked-mutation) on 1500+-line files, and
//     most of the losses left NO trace in errors[], paths.skipped or stderr. Not jitter around a
//     mean: a silent recall loss. The 5s per-rule-per-file timeout adds a second, load-dependent
//     loss mode on top (which rules cross 5s varies run to run; those ARE recorded in errors[]).
//   * Nine-worker parmap remains the measured fast topology for every family except local-injection
//     and local-xss.
//     Two separate hosted producer/replay runs later falsified it for that family: each silently
//     omitted one different harvey-log-injection row from the same exact Carbon bytes while the
//     Semgrep diagnostics stayed equal. Two local j9 repeats happened to agree, so a j9 replay is
//     not itself a sufficient guard.
//   * The local-injection family uses the routed topology: harvey-log-injection over a
//     byte-faithful remainder view, then once per sorted 81,920 < bytes < 1,000,000 JS/TS file,
//     then the other 29 rules over the whole root. Each complete attempt runs every component in
//     that order and must agree component-by-component and after merge before admission.
//   * `-j 1` without parmap is not the measured alternative and is not a safe fallback: 1 of 3
//     historical runs dropped a row. Because
//     --x-parmap is internal, a future Semgrep that rejects it must disclose SEM-00/incomplete
//     coverage rather than silently switch to an unproved execution engine.
// Stability remains a falsifiable corpus property, not something these flags prove by themselves.
// #1954: RE-VALIDATED 2026-08-20 with Semgrep 1.173.0 over the identical pinned Carbon tree and
// the routed paired-cold topology: each merged local-injection attempt retained 87 findings,
// 4,152 scanned paths, 30 top-level rules, 32 skips, 26 unique errors, and ten distinct content-
// bearing fixpoint timeout records. Those timeout measurements are historical producer evidence,
// not stable semantic identity. The remainder contributed 52 findings/1 error/2 timeouts; the
// 20 isolated files aggregate to 26 findings/0 errors/2 timeouts; the 29-rule complement contributes
// 9 findings/26 errors/6 timeouts. The
// 1.173.0 PartialParsing record in TraceabilityGraph.tsx is 79:1–79:2 on the unexpected `}`; the
// older line-74 `import("./utils").IssueContainment` record is not accepted. Both complete strict
// component and merged projections must agree before output can be returned or cached. Schema 8
// reduces raw timeout rows only to a family-level present/absent assessment: both nonempty attempts
// may differ in row text, span, order, or multiplicity, while empty/nonempty remains a hard failure.
// Exact raw rows survive only in non-reusable content-addressed telemetry sidecars. A strict mismatch
// is retained only as non-reusable diagnostic evidence outside the cache-hit namespace.
//   * A fixed 42-invocation Semgrep 1.173.0 isolation census traced a later hosted 9-vs-8 fixpoint-
//     timeout mismatch to local-xss's j9 single-run policy. All 12 singleton triples, the 11-rule
//     complement triple, and the unchanged 12-rule whole-family j1 triple were exact. Therefore
//     local-xss runs exactly two cold whole-family j1 commands and requires exact strict semantic
//     equality plus equal timeout presence; it is deliberately not partitioned, retried, unioned,
//     timeout-normalized, or suppressed.
//   * `p/typescript` has the same measured boundary. On inbox-zero@2b78f2b, a hosted producer and
//     cold replay disagreed only on fixpoint-timeout presence for this source identity. Three local
//     Semgrep 1.173.0 whole-family j1 cold runs over the same 2,345 paths then agreed exactly: one
//     result, 21 diagnostics, 24 skips, 73 loaded rules, zero timeout rows, results SHA-256
//     e36627b9aa6f7e9435e52b7f1fce35f084504ca1bf6a77b5ddbf8955fb85dbae, and semantic SHA-256
//     20626682eda38912af6fa77300c211e6fd956c5c234de43acd8a2965e483c66c with all 46 loaded taint
//     rule identities bound. Therefore the stable
//     registry source identity, rather than its incidental ordinal, gets the same fixed paired-j1
//     admission policy. Either attempt may disclose a timeout; empty/nonempty disagreement fails
//     before reusable cache admission and retains both raw telemetry rows as non-reusable evidence.
const SEMGREP_PINNED_PREFIX = ["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "9"] as const;
const SEMGREP_VERIFIED_PREFIX = ["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1"] as const;
const LOCAL_INJECTION_FAMILY = "local-injection";
const LOCAL_XSS_FAMILY = "local-xss";
const SEMGREP_PAIRED_FAMILIES = new Set([LOCAL_XSS_FAMILY, "registry-singleton-direct-response-write"]);
const SEMGREP_PAIRED_SOURCE_IDENTITIES = new Set(["p/typescript"]);
const LOG_INJECTION_RULE = "harvey-log-injection";
const DIRECT_RESPONSE_WRITE_RULE = "javascript.express.security.audit.xss.direct-response-write.direct-response-write";
const DIRECT_RESPONSE_WRITE_FAMILY = "registry-singleton-direct-response-write";
// #1394: the paired-j1 singleton is admitted only for a semantic object whose determinism was
// measured. Any other object is EXCLUDED from the run and disclosed in SEM-PIN-00 — it no longer
// aborts the whole Semgrep phase, which used to take every local harvey-* family down with it.
//   * 2720a808… — MEASURED 2026-08-22 (#1640/#1812), Semgrep 1.173.0, pinned Carbon tree.
//   * 2277d17e… — MEASURED 2026-10-15 (#1394), Semgrep 1.164.0. Upstream added only
//     `metadata.semgrep.dev.rule.path`; paired cold j1 runs of the new object were exact and equal
//     to the old object's strict output on Carbon@92e19c04, AoP@956f1990 and targets/calibration.
// Re-pin procedure (refs #1398 — the 2026-10-15 harness lived only in a scratchpad): materialize the
// current registry, then measure the observed object against the committed one on each target —
//   tools/harvey-tsx src/cli/materialize-current-semgrep.ts --dir .harvey-current-semgrep
//   tools/harvey-tsx src/cli/semgrep-pin-admission.ts --candidate .harvey-current-semgrep/receipt.json \
//     --target <dir> [--target <dir> ...] --out pin-admission.json
// It runs `measurePinnedRuleAdmission` below: the production singleton family, paired cold `-j 1`,
// for both objects. Exit 0 = admissible; only then add the printed SHA-256 to this list.
const DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256: readonly string[] = [
  "2720a80865498f7a782b59d616a91789fee17aaa852102bc1430316a25c9f49f",
  "2277d17e1bf83c0eeab62b110efd9d3cd88f77ed703ea84c98c91881c24eac20",
];

/** A pinned special-case registry rule whose upstream semantic object no longer matches its pin. */
export interface SemgrepPinnedRuleExclusion {
  ruleId: string;
  family: string;
  packs: string[];
  admittedSemanticSha256: string[];
  observedSemanticSha256: string;
}

interface OwnedSemgrepFamily extends SemgrepFamily {
  sourceKind: "registry-pack" | "local-config";
  sourceId: string;
  sourceConfigSha256: string;
  configSha256: string;
  ownedRuleIds: string[];
  ownedTaintRuleIds: string[];
  excludedRuleIds: string[];
  applicabilityPopulation?: SemgrepApplicabilityPopulationReceipt;
  semanticObjectSha256?: string;
  partitions?: Array<SemgrepPartitionPlanReceipt & { configPath: string }>;
  selector?: SemgrepRoutingSelectorReceipt;
  routingManifest?: SemgrepRoutingManifestReceipt;
}

// GitLab#3721: held to what Semgrep 1.173.0 selects (MEASURED 2026-12-26, one rule per language over every extension it knows),
// except that the comparison here ignores case and lists a few files Semgrep passes over. ".C" is compared as written.
const SEMGREP_LANGUAGE_EXTENSIONS: Readonly<Record<string, readonly string[]>> = {
  apex: [".cls", ".trigger"], bash: [".bash", ".sh"], c: [".c", ".h"], cpp: [".C", ".c++", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".pcc", ".tpp"],
  csharp: [".cs"], dockerfile: ["dockerfile"], elixir: [".ex", ".exs"], go: [".go"], html: [".htm", ".html"], java: [".java"],
  javascript: [".cjs", ".js", ".jsx", ".mjs", ".ts", ".tsx"], json: [".ipynb", ".json"], kotlin: [".kt", ".ktm", ".kts"], ocaml: [".ml", ".mli"],
  php: [".php", ".phtml", ".tpl"], python: [".py", ".pyi"], r: [".r"], ruby: [".rb"], rust: [".rs"], scala: [".scala"],
  solidity: [".sol"], swift: [".swift"], terraform: [".hcl", ".tf", ".tfvars", ".tofu"], typescript: [".ts", ".tsx"], yaml: [".yaml", ".yml"],
};
const SEMGREP_ALL_FILE_LANGUAGES = new Set(["generic", "regex"]);
const SEMGREP_BASENAME_LANGUAGES: Readonly<Record<string, readonly string[]>> = { dockerfile: ["containerfile"] };
// GitLab#3721: whatever its name, Semgrep also runs a language on a file whose owner may read and execute it and whose first line
// starts with "#!" and holds one of these names with a space or the end of the line after it (get_shebang_line in Semgrep
// 1.173.0's target_manager.py: 255 characters, cut at a line feed or carriage return, Python's white space stripped from the end).
const SEMGREP_LANGUAGE_INTERPRETERS: Readonly<Record<string, RegExp>> = {
  bash: /sh(?: |$)/, javascript: /(?:node|js)(?: |$)/, ocaml: /ocaml(?:script)?(?: |$)/, php: /php(?: |$)/, python: /python[23]?(?: |$)/,
  ruby: /ruby(?: |$)/, rust: /run-cargo-script(?: |$)/, scala: /scala(?: |$)/, typescript: /ts-node(?: |$)/,
};
const SEMGREP_SHEBANG_CHARACTERS = 255;
// What Python's str.rstrip removes. trimEnd leaves U+001C to U+001F and U+0085, and removes U+FEFF, which Python keeps.
// eslint-disable-next-line no-control-regex -- the control characters are the ones to strip
const PYTHON_WHITE_SPACE_END = /[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/;

/** The languages Semgrep runs on the file because of its first line. Semgrep skips a file over 1,000,000 bytes, so one is not read. */
function shebangLanguages(targetRoot: string, path: string): string[] {
  if (((statSafe(join(targetRoot, path))?.mode ?? 0) & 0o500) !== 0o500) return [];
  const text = readCitedTextInside(targetRoot, path, 1_000_000) ?? "";
  if (!text.startsWith("#!")) return [];
  // A character outside the basic plane is two code units, so twice the limit holds every character that counts.
  const head = [...text.slice(0, 2 * SEMGREP_SHEBANG_CHARACTERS)].slice(0, SEMGREP_SHEBANG_CHARACTERS).join("");
  const line = head.split(/[\r\n]/, 1)[0]!.replace(PYTHON_WHITE_SPACE_END, "");
  return Object.entries(SEMGREP_LANGUAGE_INTERPRETERS).filter(([, interpreter]) => interpreter.test(line)).map(([language]) => language);
}

function applicabilityPopulation(family: OwnedSemgrepFamily, files: readonly { relative: string; shebangLanguages: readonly string[] }[]): SemgrepApplicabilityPopulationReceipt {
  const document = parseYaml(readFileSync(family.configPath, "utf8")) as { rules?: unknown };
  if (!Array.isArray(document.rules)) throw new Error(`${family.id}: applicability population has no rules array`);
  const owned = new Set(family.ownedRuleIds);
  const rules = document.rules.filter((rule): rule is Record<string, unknown> => !!rule && typeof rule === "object" && owned.has(String((rule as { id?: unknown }).id)))
    .map((rule) => {
      const ruleId = String(rule.id);
      const languages = Array.isArray(rule.languages)
        ? [...new Set(rule.languages.filter((language): language is string => typeof language === "string").map((language) => language.toLowerCase()))].sort()
        : [];
      return { ruleId, languages };
    }).sort((left, right) => left.ruleId.localeCompare(right.ruleId));
  if (stable(rules.map((rule) => rule.ruleId)) !== stable([...family.ownedRuleIds].sort())) {
    throw new Error(`${family.id}: applicability rules differ from owned rule population`);
  }
  const languages = [...new Set(rules.flatMap((rule) => rule.languages))].sort();
  const unresolvedLanguages = languages.filter((language) => !(language in SEMGREP_LANGUAGE_EXTENSIONS)
    && !(language in SEMGREP_BASENAME_LANGUAGES) && !SEMGREP_ALL_FILE_LANGUAGES.has(language));
  if (rules.some((rule) => rule.languages.length === 0)) unresolvedLanguages.push("<missing>");
  const candidatePaths = files.filter((file) => languages.some((language) => {
    if (SEMGREP_ALL_FILE_LANGUAGES.has(language) || file.shebangLanguages.includes(language)) return true;
    const name = file.relative.toLowerCase();
    if (SEMGREP_LANGUAGE_EXTENSIONS[language]?.some((extension) => name.endsWith(extension) || file.relative.endsWith(extension))) return true;
    const basenames = SEMGREP_BASENAME_LANGUAGES[language];
    return basenames?.includes(name.split("/").at(-1)!) ?? false;
  })).map((file) => file.relative).sort(comparePosixRelativePaths);
  const body = {
    policy: "owned-rule-language-extension-candidates-v1" as const,
    configSha256: family.configSha256,
    ownedRuleIds: [...family.ownedRuleIds],
    rules,
    candidatePaths,
    unresolvedLanguages: [...new Set(unresolvedLanguages)].sort(),
    resolution: (unresolvedLanguages.length === 0 ? "resolved" : "unresolved") as "resolved" | "unresolved",
  };
  return { ...body, sha256: sha256(stable(body)) };
}

function semgrepFamilyPolicy(family: OwnedSemgrepFamily): {
  prefix: readonly string[];
  verification: "single" | "paired-cold-exact" | "paired-topology-exact";
} {
  if (family.id === LOCAL_INJECTION_FAMILY) return { prefix: SEMGREP_VERIFIED_PREFIX, verification: "paired-topology-exact" };
  return SEMGREP_PAIRED_FAMILIES.has(family.id) || SEMGREP_PAIRED_SOURCE_IDENTITIES.has(family.sourceId)
    ? { prefix: SEMGREP_VERIFIED_PREFIX, verification: "paired-cold-exact" }
    : { prefix: SEMGREP_PINNED_PREFIX, verification: "single" };
}

function declaredFamilyRuleIds(configPath: string): string[] {
  return [...new Set([...readFileSync(configPath, "utf8").matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].map((match) => match[1]!))].sort();
}

function declaredFamilyTaintRuleIds(configPath: string): string[] {
  const document = parseYaml(readFileSync(configPath, "utf8")) as { rules?: unknown };
  if (!Array.isArray(document.rules) || document.rules.some((rule) => !rule || typeof rule !== "object" || typeof (rule as { id?: unknown }).id !== "string")) {
    throw new Error(`Semgrep config ${configPath} has no valid rules population`);
  }
  return document.rules
    .filter((rule) => (rule as { mode?: unknown }).mode === "taint")
    .map((rule) => (rule as { id: string }).id)
    .sort();
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}`;
  return JSON.stringify(value) ?? "undefined";
}

const LOCAL_INJECTION_SELECTOR: SemgrepRoutingSelectorReceipt = {
  extensions: ["js", "jsx", "ts", "tsx"],
  lowerExclusiveBytes: 81_920,
  upperExclusiveBytes: 1_000_000,
  excludedDirectories: [".git", "node_modules"],
  order: "posix-relative-path",
};
// #1883: producer and independent replay once returned 2/2 versus 1/1 findings for the same
// Carbon log-injection component. Their logical receipts were identical, but the actual target
// and derived-config argv lived under different random roots. Give every isolated component one
// immutable absolute identity derived only from its config, relative path, and content. This
// removes that hidden input without retrying, unioning, or weakening the strict comparison.
// GitLab#3740: the whole-tree commands leave out exactly the names the walk above leaves out, at any depth, file or folder.
// Semgrep reads a `.git` below the root of a target that is not a Git checkout (MEASURED 2026-12-26, Semgrep 1.173.0 with
// --x-ignore-semgrepignore-files), and a result there is in no candidate list.
const SEMGREP_WALK_EXCLUSIONS = LOCAL_INJECTION_SELECTOR.excludedDirectories.flatMap((name) => ["--exclude", name]);
const SEMGREP_ROUTED_CAPSULE_TOKEN = "<SEMGREP_ROUTED_CAPSULE>";
const SEMGREP_ROUTED_CAPSULE_ROOT = join("/tmp", "harvey-semgrep-routed-capsules-v1");

function materializeExactCapsuleFile(path: string, body: Buffer, expectedSha256: string): void {
  const exact = (): boolean => existsSync(path) && sha256(readFileSync(path)) === expectedSha256;
  if (exact()) return;
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${process.pid}.${sha256(path).slice(0, 12)}.tmp`;
  try {
    writeFileSync(temporary, body, { mode: 0o600 });
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
  if (!exact()) throw new Error("content-addressed Semgrep capsule failed exact byte verification");
}

function materializeRoutedCapsule(
  targetRoot: string,
  partition: NonNullable<OwnedSemgrepFamily["partitions"]>[number],
): { root: string; targetRoot: string; target: string; config: string } {
  if (!partition.route || !partition.capsule) throw new Error(`${partition.id}: routed capsule identity is missing`);
  const sourceTarget = join(targetRoot, partition.route.path);
  const targetBody = readFileSync(sourceTarget);
  if (targetBody.length !== partition.route.bytes || sha256(targetBody) !== partition.route.contentSha256) {
    throw new Error(`${partition.id}: routed source bytes changed before capsule materialization`);
  }
  const configBody = readFileSync(partition.configPath);
  if (sha256(configBody) !== partition.configSha256
    || partition.capsule.identitySha256 !== semgrepRoutedCapsuleIdentity(partition.configSha256, partition.route)) {
    throw new Error(`${partition.id}: routed config or capsule identity changed before materialization`);
  }
  const root = join(SEMGREP_ROUTED_CAPSULE_ROOT, partition.capsule.identitySha256);
  const stagedTargetRoot = join(root, "target");
  const target = join(stagedTargetRoot, partition.route.path);
  const config = join(root, "config.yml");
  materializeExactCapsuleFile(config, configBody, partition.configSha256);
  materializeExactCapsuleFile(target, targetBody, partition.route.contentSha256);
  return { root, targetRoot: stagedTargetRoot, target, config };
}

/**
 * `undecodable` (GitLab#3740) takes each entry whose name is not valid UTF-8, named as it reads below the root. Such an entry is
 * left out: Semgrep 1.173.0 lists such a file as scanned and reports nothing in it (MEASURED 2026-12-26), so no result names it.
 */
function regularFilesOutsideRoutingExclusions(root: string, undecodable: UndecodableEntry[] = []): Array<{ path: string; relative: string; bytes: number }> {
  const files: Array<{ path: string; relative: string; bytes: number }> = [];
  const walk = (dir: string, prefix: string): void => {
    const unread: UndecodableEntry[] = [];
    const entries = readEntriesLstatSafe(dir, unread);
    undecodable.push(...unread.map((entry) => ({ ...entry, name: prefix ? `${prefix}/${entry.name}` : entry.name })));
    for (const entry of entries) {
      if (LOCAL_INJECTION_SELECTOR.excludedDirectories.includes(entry.name as ".git" | "node_modules")) continue;
      const relativePath = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory) walk(entry.path, relativePath);
      else if (entry.isFile) files.push({ path: entry.path, relative: relativePath, bytes: entry.size });
    }
  };
  walk(root, "");
  return files.sort((left, right) => comparePosixRelativePaths(left.relative, right.relative));
}

function localInjectionRoutingManifest(root: string): SemgrepRoutingManifestReceipt {
  const entries: SemgrepRoutingManifestEntry[] = regularFilesOutsideRoutingExclusions(root)
    .filter((file) => {
      const type = extname(file.relative).slice(1).toLowerCase();
      return LOCAL_INJECTION_SELECTOR.extensions.includes(type as "js" | "jsx" | "ts" | "tsx")
        && file.bytes > LOCAL_INJECTION_SELECTOR.lowerExclusiveBytes
        && file.bytes < LOCAL_INJECTION_SELECTOR.upperExclusiveBytes;
    })
    .map((file, ordinal) => ({
      ordinal,
      path: file.relative,
      type: extname(file.relative).slice(1).toLowerCase() as SemgrepRoutingManifestEntry["type"],
      bytes: file.bytes,
      contentSha256: sha256(readFileSync(file.path)),
      component: `log-file-${String(ordinal + 1).padStart(3, "0")}`,
    }));
  return { entries, sha256: sha256(stable({ selector: LOCAL_INJECTION_SELECTOR, entries })) };
}

function materializeLocalInjectionRemainderView(root: string, manifest: SemgrepRoutingManifestReceipt): string {
  const view = mkdtempSync(join(tmpdir(), "harvey-semgrep-injection-remainder-"));
  const selected = new Set(manifest.entries.map((entry) => entry.path));
  for (const file of regularFilesOutsideRoutingExclusions(root)) {
    if (selected.has(file.relative)) continue;
    const destination = join(view, file.relative);
    mkdirSync(dirname(destination), { recursive: true });
    copyFileSync(file.path, destination);
  }
  return view;
}

function replaceRoot<T>(value: T, from: string, to: string): T {
  if (typeof value === "string") return value.replaceAll(from, () => to) as T;
  if (Array.isArray(value)) return value.map((item) => replaceRoot(item, from, to)) as T;
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, replaceRoot(item, from, to)])) as T;
  return value;
}

function writeOwnedConfig(root: string, name: string, document: Record<string, unknown>, rules: Record<string, unknown>[]): { path: string; sha256: string } {
  const body = stringifyYaml({ ...document, rules });
  const identity = sha256(body);
  const path = join(root, `${name}-${identity}.yml`);
  mkdirSync(root, { recursive: true });
  if (!existsSync(path) || readFileSync(path, "utf8") !== body) writeFileSync(path, body);
  return { path, sha256: identity };
}

// refs #1398: the ONLY family planner. It returns exclusions beside families on purpose — the old
// `prepareOwnedSemgrepFamilies` wrapper returned families alone, so any finding producer built on it
// would have dropped SEM-PIN-00 silently. A caller that does not deliver findings reads `.families`
// next to a comment saying so; semgrep.test.ts fails if a families-only planner reappears.
function planOwnedSemgrepFamilies(
  registryConfigs: readonly string[],
  derivedRoot: string,
  targetRoot: string,
  admit: (semanticSha256: string) => boolean = (semanticSha256) => DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256.includes(semanticSha256),
): { families: OwnedSemgrepFamily[]; exclusions: SemgrepPinnedRuleExclusion[] } {
  if (registryConfigs.length !== REGISTRY_PACKS.length || registryConfigs.some((path) => !existsSync(path))) {
    throw new Error(`Semgrep global ownership requires ${REGISTRY_PACKS.length} pinned materialized registry files`);
  }
  const parsed = registryConfigs.map((configPath, ordinal) => {
    const body = readFileSync(configPath, "utf8");
    const document = parseYaml(body) as Record<string, unknown>;
    const rules = document.rules;
    if (!Array.isArray(rules) || rules.some((rule) => !rule || typeof rule !== "object" || typeof (rule as { id?: unknown }).id !== "string")) {
      throw new Error(`Semgrep registry ${REGISTRY_PACKS[ordinal]} has no valid rules population`);
    }
    return { ordinal, configPath, body, document, rules: rules as Array<Record<string, unknown> & { id: string }> };
  });
  const occurrences = new Map<string, Array<{ ordinal: number; rule: Record<string, unknown> & { id: string } }>>();
  for (const pack of parsed) for (const rule of pack.rules) {
    const rows = occurrences.get(rule.id) ?? [];
    rows.push({ ordinal: pack.ordinal, rule });
    occurrences.set(rule.id, rows);
  }
  for (const [id, rows] of occurrences) {
    if (new Set(rows.map(({ rule }) => JSON.stringify(rule))).size !== 1) {
      throw new Error(`overlapping Semgrep registry rule ${id} has conflicting semantic objects`);
    }
  }
  const exclusions: SemgrepPinnedRuleExclusion[] = [];
  const pinned = occurrences.get(DIRECT_RESPONSE_WRITE_RULE);
  const specialSha = pinned ? sha256(JSON.stringify(pinned[0]!.rule)) : undefined;
  const special = pinned && admit(specialSha!) ? pinned : undefined;
  if (pinned && !special) {
    exclusions.push({
      ruleId: DIRECT_RESPONSE_WRITE_RULE,
      family: DIRECT_RESPONSE_WRITE_FAMILY,
      packs: [...new Set(pinned.map((row) => REGISTRY_PACKS[row.ordinal]!))],
      admittedSemanticSha256: [...DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256],
      observedSemanticSha256: specialSha!,
    });
  }
  const owner = new Map([...occurrences].map(([id, rows]) => [id, id === DIRECT_RESPONSE_WRITE_RULE ? -1 : Math.min(...rows.map((row) => row.ordinal))]));
  const registry = parsed.map((pack) => {
    const owned = pack.rules.filter((rule) => owner.get(rule.id) === pack.ordinal);
    const excluded = pack.rules.filter((rule) => owner.get(rule.id) !== pack.ordinal).map((rule) => rule.id).sort();
    const derived = writeOwnedConfig(derivedRoot, `registry-${pack.ordinal}`, pack.document, owned);
    return {
      id: `registry-${pack.ordinal}-${REGISTRY_PACKS[pack.ordinal]!.replaceAll("/", "-")}`,
      configPath: derived.path,
      sourceKind: "registry-pack" as const,
      sourceId: REGISTRY_PACKS[pack.ordinal]!,
      sourceConfigSha256: sha256(pack.body),
      configSha256: derived.sha256,
      ownedRuleIds: owned.map((rule) => rule.id).sort(),
      ownedTaintRuleIds: owned.filter((rule) => rule.mode === "taint").map((rule) => rule.id).sort(),
      excludedRuleIds: excluded,
    };
  });
  const singleton: OwnedSemgrepFamily[] = special ? (() => {
    const derived = writeOwnedConfig(derivedRoot, DIRECT_RESPONSE_WRITE_FAMILY, parsed[special[0]!.ordinal]!.document, [special[0]!.rule]);
    return [{
      id: DIRECT_RESPONSE_WRITE_FAMILY,
      configPath: derived.path,
      sourceKind: "registry-pack",
      sourceId: DIRECT_RESPONSE_WRITE_RULE,
      sourceConfigSha256: sha256(parsed[special[0]!.ordinal]!.body),
      configSha256: derived.sha256,
      ownedRuleIds: [DIRECT_RESPONSE_WRITE_RULE],
      ownedTaintRuleIds: special[0]!.rule.mode === "taint" ? [DIRECT_RESPONSE_WRITE_RULE] : [],
      excludedRuleIds: [],
      semanticObjectSha256: specialSha!,
    }];
  })() : [];
  const discoveredLocal = discoverLocalSemgrepFamilies(CUSTOM_RULES);
  assertSemgrepFamilyPlan(discoveredLocal, localSemgrepConfigYardstick(CUSTOM_RULES));
  const local = discoveredLocal.map((family): OwnedSemgrepFamily => {
    const configSha256 = sha256(readFileSync(family.configPath));
    let partitions: OwnedSemgrepFamily["partitions"];
    let selector: SemgrepRoutingSelectorReceipt | undefined;
    let routingManifest: SemgrepRoutingManifestReceipt | undefined;
    if (family.id === LOCAL_INJECTION_FAMILY) {
      const document = parseYaml(readFileSync(family.configPath, "utf8")) as Record<string, unknown>;
      const rules = document.rules;
      if (!Array.isArray(rules) || rules.some((rule) => !rule || typeof rule !== "object" || typeof (rule as { id?: unknown }).id !== "string")) {
        throw new Error("local-injection topology requires a valid rules population");
      }
      const typed = rules as Array<Record<string, unknown> & { id: string }>;
      const log = typed.filter((rule) => rule.id === LOG_INJECTION_RULE);
      const complement = typed.filter((rule) => rule.id !== LOG_INJECTION_RULE);
      if (log.length !== 1 || complement.length !== 29 || new Set(typed.map((rule) => rule.id)).size !== 30) {
        throw new Error(`local-injection topology ownership is incomplete or non-disjoint: log=${log.length}, complement=${complement.length}, total=${typed.length}`);
      }
      selector = LOCAL_INJECTION_SELECTOR;
      routingManifest = localInjectionRoutingManifest(targetRoot);
      const logConfig = writeOwnedConfig(derivedRoot, "local-injection-log", document, log);
      const complementConfig = writeOwnedConfig(derivedRoot, "local-injection-complement", document, complement);
      const component = (input: Omit<SemgrepPartitionPlanReceipt, "ordinal" | "argv"> & { configPath: string }, ordinal: number): NonNullable<OwnedSemgrepFamily["partitions"]>[number] => ({
        ...input,
        ordinal,
        argv: [...SEMGREP_VERIFIED_PREFIX, "--config", input.capsule?.config ?? `<SEMGREP_CONFIG_SHA256:${input.configSha256}>`, ...SEMGREP_ROUTED_FAMILY_TAIL, input.capsule?.target ?? input.target],
      });
      partitions = [
        component({ id: "log-remainder", component: "log-remainder", target: "<SEMGREP_ROUTING_VIEW:remainder>", configPath: logConfig.path, configSha256: logConfig.sha256, ownedRuleIds: [LOG_INJECTION_RULE], ownedTaintRuleIds: log.filter((rule) => rule.mode === "taint").map((rule) => rule.id) }, 0),
        ...routingManifest.entries.map((route, index) => component({
          id: route.component,
          component: "log-isolated-file",
          target: `<SEMGREP_TARGET_ROOT>/${route.path}`,
          configPath: logConfig.path,
          configSha256: logConfig.sha256,
          ownedRuleIds: [LOG_INJECTION_RULE],
          ownedTaintRuleIds: log.filter((rule) => rule.mode === "taint").map((rule) => rule.id),
          route,
          capsule: {
            policy: "content-addressed-target-config-v1",
            identitySha256: semgrepRoutedCapsuleIdentity(logConfig.sha256, route),
            config: `${SEMGREP_ROUTED_CAPSULE_TOKEN}/config.yml` as SemgrepRoutedCapsuleReceipt["config"],
            target: `${SEMGREP_ROUTED_CAPSULE_TOKEN}/target/${route.path}`,
          },
        }, index + 1)),
        component({
          id: "complement",
          component: "complement",
          target: "<SEMGREP_TARGET_ROOT>",
          configPath: complementConfig.path,
          configSha256: complementConfig.sha256,
          ownedRuleIds: complement.map((rule) => rule.id).sort(),
          ownedTaintRuleIds: complement.filter((rule) => rule.mode === "taint").map((rule) => rule.id).sort(),
        }, routingManifest.entries.length + 1),
      ];
    }
    return {
      ...family,
      sourceKind: "local-config",
      sourceId: relative(CUSTOM_RULES, family.configPath).replaceAll("\\", "/"),
      sourceConfigSha256: configSha256,
      configSha256,
      ...(routingManifest ? { cacheIdentity: routingManifest.sha256 } : {}),
      ownedRuleIds: declaredFamilyRuleIds(family.configPath),
      ownedTaintRuleIds: declaredFamilyTaintRuleIds(family.configPath),
      excludedRuleIds: [],
      ...(partitions ? { partitions } : {}),
      ...(selector ? { selector } : {}),
      ...(routingManifest ? { routingManifest } : {}),
    };
  });
  const families = [...registry, ...singleton, ...local];
  assertSemgrepFamilyPlan(families, families.map((family) => family.configPath));
  const allOwned = families.flatMap((family) => family.ownedRuleIds);
  const duplicates = allOwned.filter((id, index) => allOwned.indexOf(id) !== index);
  if (duplicates.length > 0) throw new Error(`Semgrep global execution ownership is not unique: ${[...new Set(duplicates)].sort().join(", ")}`);
  const registryOwned = new Set([...owner].filter(([, ordinal]) => ordinal >= 0).map(([id]) => id));
  if (special) registryOwned.add(DIRECT_RESPONSE_WRITE_RULE);
  const disclosed = new Set(exclusions.map((exclusion) => exclusion.ruleId));
  const missing = [...occurrences.keys()].filter((id) => !registryOwned.has(id) && !disclosed.has(id));
  if (missing.length > 0) throw new Error(`Semgrep global execution ownership omitted registry rule(s): ${missing.join(", ")}`);
  const files = regularFilesOutsideRoutingExclusions(targetRoot).map((file) => ({ relative: file.relative, shebangLanguages: shebangLanguages(targetRoot, file.relative) }));
  return { families: families.map((family) => ({ ...family, applicabilityPopulation: applicabilityPopulation(family, files) })), exclusions };
}

function plannedFamilyReceipt(family: OwnedSemgrepFamily, ordinal: number): SemgrepPlannedFamilyReceipt {
  const policy = semgrepFamilyPolicy(family);
  return {
    ordinal,
    id: family.id,
    familyId: family.id,
    sourceKind: family.sourceKind,
    sourceId: family.sourceId,
    sourceConfigSha256: family.sourceConfigSha256,
    configSha256: family.configSha256,
    ruleIds: family.ownedRuleIds,
    ownedRuleIds: family.ownedRuleIds,
    ownedTaintRuleIds: family.ownedTaintRuleIds,
    excludedRuleIds: family.excludedRuleIds,
    applicabilityPopulation: family.applicabilityPopulation!,
    ...(family.semanticObjectSha256 ? { semanticObjectSha256: family.semanticObjectSha256 } : {}),
    ...(family.selector ? { selector: family.selector } : {}),
    ...(family.routingManifest ? { routingManifest: family.routingManifest } : {}),
    argv: family.partitions
      ? [`<SEMGREP_ROUTED_SEQUENCE:${family.partitions.map((partition) => partition.id).join(",")}>`, "<SEMGREP_MERGE:canonical-routed-semgrep-family-output-v1>"]
      : [...policy.prefix, "--config", `<SEMGREP_CONFIG_SHA256:${family.configSha256}>`, ...SEMGREP_FAMILY_TAIL, "<SEMGREP_TARGET_ROOT>"],
    topology: family.partitions ? "rule-and-size-routed-file-capsule-v2" : "single-command-v1",
    mergeAlgorithm: family.partitions ? "canonical-routed-semgrep-family-output-v1" : "single-command-v1",
    partitions: (family.partitions ?? []).map(({ ordinal: partitionOrdinal, id, component, target, configSha256, ownedRuleIds, ownedTaintRuleIds, argv, route, capsule }) => ({ ordinal: partitionOrdinal, id, component, target, configSha256, ownedRuleIds, ownedTaintRuleIds, argv, ...(route ? { route } : {}), ...(capsule ? { capsule } : {}) })),
    verification: policy.verification,
  };
}

function ownershipDigest(families: readonly SemgrepPlannedFamilyReceipt[]): string {
  return sha256(stable(families.map(({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }) => ({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }))));
}

function plannedExecutionReceipt(families: readonly OwnedSemgrepFamily[]): SemgrepPlannedExecutionReceipt {
  const rows = families.map(plannedFamilyReceipt);
  return { schema: 10, timeoutPolicy: SEMGREP_TIMEOUT_POLICY, strategy: "globally-owned-partitioned-families", ownershipSha256: ownershipDigest(rows), families: rows };
}

function relativeMonolithicPath(targetRoot: string, path: string): string {
  if (path.startsWith("<SEMGREP_TARGET_ROOT>/")) return path.slice("<SEMGREP_TARGET_ROOT>/".length);
  const absolute = path.startsWith("/") ? path : resolve(targetRoot, path);
  // GitLab#3740: a backslash is a separator only where the system's separator is one. Elsewhere it is a character of the name.
  return relative(resolve(targetRoot), absolute).split(sep).join("/");
}

/**
 * Whether Semgrep may have picked the file by its first line (GitLab#3697): it runs a language's rules on an executable file whose
 * shebang line names that language's interpreter, whatever its extension. One that is not read counts as such a file.
 */
function mayBeShebangSelected(targetRoot: string, path: string): boolean {
  const stats = statSafe(join(targetRoot, path));
  return !!stats?.isFile() && (stats.mode & 0o100) !== 0 && (readCitedTextInside(targetRoot, path, 1_000_000) ?? "#!").startsWith("#!");
}

/**
 * GitLab#3740: Semgrep lists a file whose name is not valid UTF-8 as scanned, under a name with U+FFFD in it, and the walk sets
 * that file aside. A family whose only file is such a file then had no candidate and a scanned path, which its receipt refuses.
 * A scanned path with U+FFFD that names no file the walk lists is such a file, or lies under such a folder, and is left out
 * here; SEM-SCOPE-02 names it. A file whose name really holds U+FFFD is listed, so it stays.
 */
function leaveOutUndecodableScanned(targetRoot: string, output: SemgrepOutput): void {
  const scanned = output.paths?.scanned;
  if (!scanned?.some((path) => path.includes("\uFFFD"))) return;
  const listed = new Set(regularFilesOutsideRoutingExclusions(targetRoot).map((file) => file.relative));
  output.paths!.scanned = scanned.filter((path) => !path.includes("\uFFFD") || listed.has(relativeMonolithicPath(targetRoot, path)));
}

/**
 * GitLab#3769: Semgrep names a file over its size limit as skipped in every command, whatever languages the command's rules
 * cover. From a command that scanned nothing, such a row for a file that is no candidate of the family says nothing about the
 * family (MEASURED 2026-12-26 with the registry packs: a Python-only tree with a 1.5 MB image failed the whole pass at
 * registry-0-p-typescript). A row for a candidate stays: the receipt then reads the family as not assessed, and SEM-ERR-00
 * names the file. A family whose language selection is unresolved has no list to judge by, so its rows stay.
 */
function leaveOutSizeSkipsOutsidePopulation(targetRoot: string, output: SemgrepOutput, population: SemgrepApplicabilityPopulationReceipt): void {
  if (!output.paths?.skipped || (output.paths.scanned ?? []).length > 0 || population.resolution !== "resolved") return;
  const candidates = new Set(population.candidatePaths);
  output.paths.skipped = output.paths.skipped.filter((row) => row.reason !== "exceeded_size_limit" || (typeof row.path === "string" && candidates.has(relativeMonolithicPath(targetRoot, row.path))));
}

/** A shared monolithic command proves global diagnostics; family receipts retain only independently attributable rows. */
function monolithicFamilyOutput(output: SemgrepOutput, targetRoot: string, family: SemgrepPlannedFamilyReceipt, loadedRuleIds: readonly string[], unplacedTimeouts: ReadonlySet<string>): SemgrepOutput {
  const candidates = new Set(family.applicabilityPopulation.candidatePaths);
  const ownsRule = (checkId: string): boolean => family.ownedRuleIds.some((ruleId) => ruleIdMatches(checkId, ruleId));
  const results = (output.results ?? []).filter((result) => ownsRule(result.check_id));
  if (family.applicabilityPopulation.resolution === "resolved") {
    const outside = results.map((result) => relativeMonolithicPath(targetRoot, result.path)).filter((path) => !candidates.has(path));
    if (outside.length > 0) throw new Error(`${family.id}: Semgrep result falls outside its independently selected target population: ${[...new Set(outside)].sort().map((path) => printedTreeName(path, [])).join(", ")}`);
  }
  const attributablePaths = family.applicabilityPopulation.resolution === "resolved"
    ? candidates
    : new Set(results.map((result) => relativeMonolithicPath(targetRoot, result.path)));
  const attributable = (path: string | undefined): boolean => typeof path === "string" && attributablePaths.has(relativeMonolithicPath(targetRoot, path));
  const containsOwnedRule = (value: unknown): boolean => {
    if (typeof value === "string") return ownsRule(value);
    if (Array.isArray(value)) return value.some(containsOwnedRule);
    return !!value && typeof value === "object" && Object.values(value as Record<string, unknown>).some(containsOwnedRule);
  };
  // GitLab#3697: a timeout belongs only to families that loaded a taint rule. One whose language selection is
  // unresolved may cover any file, so it takes every timeout, and every such family takes one the candidate lists do not place.
  const loadedTaintRule = family.ownedTaintRuleIds.some((ruleId) => loadedRuleIds.includes(ruleId));
  const ownsTimeout = (path: string): boolean => loadedTaintRule && (family.applicabilityPopulation.resolution === "unresolved" || attributable(path) || unplacedTimeouts.has(path));
  const time = canonicalizeSemgrepTime(output.time);
  return {
    ...(output.version === undefined ? {} : { version: output.version }),
    results,
    errors: (output.errors ?? []).filter((error) => attributable(error.path)),
    skipped_rules: (output.skipped_rules ?? []).filter(containsOwnedRule),
    paths: {
      scanned: (output.paths?.scanned ?? []).filter((path) => attributable(path)),
      skipped: (output.paths?.skipped ?? []).filter((row) => attributable(row.path)),
    },
    time: {
      rules: time.rules.filter((checkId) => loadedRuleIds.some((ruleId) => ruleIdMatches(checkId, ruleId))),
      fixpoint_timeouts: time.fixpoint_timeouts.filter((row) => ownsTimeout(row.location.path)),
    },
  };
}

/**
 * `materializeInto` (GitLab #1866): with no `registryConfigs`, fetch the packs into this caller-owned directory,
 * left in place and named in `registryFiles`, so the caller can still read the rules after the run (the taint
 * trace re-run needs them). Without it the packs go to a directory removed before this returns.
 */
export function runSemgrep(dir: string, registryConfigs?: readonly string[], materializeInto?: string): { result: SemgrepOutput; executionPlan?: SemgrepExecutionOutcomeReceipt; pinnedExclusions?: SemgrepPinnedRuleExclusion[]; registryFiles?: readonly string[]; monolithicScanned?: number; failure?: string } {
  const materializedRoot = registryConfigs || materializeInto ? undefined : mkdtempSync(join(tmpdir(), "harvey-semgrep-monolithic-registry-"));
  const ownedRoot = mkdtempSync(join(tmpdir(), "harvey-semgrep-monolithic-owned-"));
  try {
    const resolved = registryConfigs ?? (() => {
      const materialized = materializeRegistryPacks(materializeInto ?? materializedRoot!, "refresh");
      if (materialized.failure || !materialized.files) throw new Error(materialized.failure ?? "Semgrep registry materialization returned no files");
      return materialized.files;
    })();
    const { families, exclusions } = planOwnedSemgrepFamilies(resolved, ownedRoot, dir);
    const single = families.filter((family) => semgrepFamilyPolicy(family).verification === "single");
    const verified = families.filter((family) => semgrepFamilyPolicy(family).verification !== "single");
    const args = [
      ...single.flatMap((family) => ["--config", family.configPath]),
    ...SEMGREP_WALK_EXCLUSIONS,
    "--disable-nosem",
    // #1710: no per-rule-per-file 5s wall-clock kill — a timed-out rule is a silent per-file recall
    // gap that varies with machine load (and at --timeout-threshold 3 starts skipping whole files).
    "--timeout", "0",
    "--time",
    "--json",
    // #1077: --verbose (not --quiet — the two are mutually exclusive) so paths.skipped is
    // populated; the extra diagnostic text it also prints goes to stderr, which this call never
    // reads, so stdout stays pure JSON.
    "--verbose",
      dir,
    ];
    const monolithicArgv = [
      ...SEMGREP_PINNED_PREFIX,
      ...single.flatMap((family) => ["--config", `<SEMGREP_CONFIG_SHA256:${family.configSha256}>`]),
      ...SEMGREP_WALK_EXCLUSIONS, "--disable-nosem", "--timeout", "0", "--time", "--json", "--verbose", "<SEMGREP_TARGET_ROOT>",
    ];
    const run = execSemgrep([...SEMGREP_PINNED_PREFIX, ...args]);
    if ("failure" in run) return { result: {}, failure: run.failure };
    const parsed = parseEnvelope(run.out);
    if (parsed.failure) return parsed;
    const singleOwnedRuleIds = single.flatMap((family) => family.ownedRuleIds);
    const monolithicOutput = canonicalizeOwnedSemgrepOutput(parsed.result, singleOwnedRuleIds);
    const records: SemgrepFamilyRecord[] = [{ family: "monolithic-global-owners", output: monolithicOutput, cache: "recomputed", key: "direct-execution", unitsExamined: new Set(parsed.result.paths?.scanned ?? []).size }];
    const executions: SemgrepFamilyOutcomeReceipt[] = [];
    for (const family of verified) {
      const ordinal = families.indexOf(family);
      const familyRun = runSemgrepFamily(dir, family, plannedFamilyReceipt(family, ordinal));
      if (familyRun.failure || !familyRun.execution) return { result: {}, failure: familyRun.failure ?? `${family.id}: successful execution receipt is missing` };
      records.push({ family: family.id, output: familyRun.result, cache: "recomputed", key: "direct-execution", unitsExamined: new Set(familyRun.result.paths?.scanned ?? []).size, execution: familyRun.execution });
      executions.push(familyRun.execution);
    }
    const planned = plannedExecutionReceipt(families);
    const sharedTime = canonicalizeSemgrepTime(parsed.result.time);
    const loaded = new Set(sharedTime.rules);
    const unownedTimeoutPaths = new Set(sharedTime.fixpoint_timeouts.map((row) => row.location.path));
    const listed = new Set(planned.families.filter((family) => family.applicabilityPopulation.resolution === "resolved").flatMap((family) => family.applicabilityPopulation.candidatePaths));
    const unplacedTimeouts = new Set([...unownedTimeoutPaths].filter((path) => {
      const relativePath = relativeMonolithicPath(dir, path);
      return !listed.has(relativePath) || mayBeShebangSelected(dir, relativePath);
    }));
    for (const [ordinal, family] of families.entries()) {
      if (semgrepFamilyPolicy(family).verification !== "single") continue;
      const plan = planned.families[ordinal]!;
      const ownedLoaded = plan.ownedRuleIds.filter((ruleId) => [...loaded].some((id) => ruleIdMatches(id, ruleId))).sort();
      const familyOutput = monolithicFamilyOutput(parsed.result, dir, plan, ownedLoaded, unplacedTimeouts);
      for (const row of canonicalizeSemgrepTime(familyOutput.time).fixpoint_timeouts) unownedTimeoutPaths.delete(row.location.path);
      const attempt = semanticAttemptReceipt(familyOutput, dir, monolithicArgv, 1, ownedLoaded, plan.ownedTaintRuleIds, plan.applicabilityPopulation);
      executions.push(familyOutcome({ ...plan, argv: monolithicArgv }, [attempt]));
    }
    if (unownedTimeoutPaths.size > 0) {
      throw new Error(`Semgrep reported a fixpoint timeout that belongs to no loaded taint family: ${[...unownedTimeoutPaths].map((path) => printedTreeName(relativeMonolithicPath(dir, path), [])).sort().join(", ")}`);
    }
    executions.sort((a, b) => a.ordinal - b.ordinal);
    return {
      result: mergeSemgrepFamilyOutputs(records, resolve(dir)),
      pinnedExclusions: exclusions,
      // How many paths the shared command itself scanned, from its own raw output (a family receipt keeps only the paths
      // attributable to the family, which for an unresolved language selection are the paths of its own results).
      monolithicScanned: new Set(parsed.result.paths?.scanned ?? []).size,
      ...(materializeInto && !registryConfigs ? { registryFiles: resolved } : {}),
      executionPlan: { schema: 10, timeoutPolicy: SEMGREP_TIMEOUT_POLICY, status: executions.every((family) => family.status === "succeeded") ? "succeeded" : "partial", strategy: planned.strategy, ownershipSha256: planned.ownershipSha256, families: executions } as SemgrepExecutionOutcomeReceipt,
    };
  } catch (error) {
    return { result: {}, failure: error instanceof Error ? error.message : String(error) };
  } finally {
    rmSync(ownedRoot, { recursive: true, force: true });
    if (materializedRoot) rmSync(materializedRoot, { recursive: true, force: true });
  }
}

const SEMGREP_FAMILY_TAIL = [
  ...SEMGREP_WALK_EXCLUSIONS,
  "--disable-nosem",
  "--timeout", "0",
  "--json",
  "--verbose",
  "--time",
] as const;

// The routed topology omits large files by construction from its byte-faithful remainder view.
// No `--exclude` is admitted: it would manufacture paths.skipped rows rather than route ownership.
const SEMGREP_ROUTED_FAMILY_TAIL = [
  "--disable-nosem",
  "--timeout", "0",
  "--json",
  "--verbose",
  "--time",
] as const;

/** Semantic plan receipt built from the same constants and family registry execution consumes. */
export function semgrepExecutionPlanReceipt(registryConfigs: readonly string[], targetRoot = process.cwd()): SemgrepPlannedExecutionReceipt {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-plan-"));
  try {
    // A plan receipt, not a finding producer: SEM-PIN-00 is delivered by runSemgrep/runSemgrepPartitioned.
    return plannedExecutionReceipt(planOwnedSemgrepFamilies(registryConfigs, root, targetRoot).families);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export function inspectSemgrepFamilySeeds(dir: string, registryConfigs: readonly string[], cache: SemgrepFamilyCacheOptions): CorpusCacheSeedReadiness[] {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-seed-plan-"));
  try {
    // Seed readiness, not a finding producer: SEM-PIN-00 is delivered by runSemgrep/runSemgrepPartitioned.
    const { families } = planOwnedSemgrepFamilies(registryConfigs, root, dir);
    const planned = plannedExecutionReceipt(families);
    return families.map((family, ordinal) => inspectSemgrepFamilySeed(family, { ...cache, pathRoot: dir }, planned.families[ordinal]!));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** #1398: one admission measurement of the pinned singleton's observed object on one target. */
export interface PinnedRuleAdmissionMeasurement {
  ruleId: string;
  semanticSha256: string;
  alreadyAdmitted: boolean;
  status: "paired-exact" | "paired-mismatch" | "failed";
  reason?: string;
  mismatchFields?: string[];
  /** check_id/path/start/end/message of every result — metadata-free, so two objects compare. */
  strictResultsSha256?: string;
  resultCount?: number;
  scanned?: number;
  errors?: number;
  fixpointTimeoutRecords?: number;
}

/**
 * Runs the production `registry-singleton-direct-response-write` family — same planner, same argv,
 * same paired cold `-j 1` comparison — for whatever object `registryConfigs` carries, admitted or
 * not. This is the measurement behind DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256; it never
 * changes that list.
 */
export function measurePinnedRuleAdmission(registryConfigs: readonly string[], targetDir: string): PinnedRuleAdmissionMeasurement {
  const root = mkdtempSync(join(tmpdir(), "harvey-semgrep-pin-admission-"));
  try {
    const { families } = planOwnedSemgrepFamilies(registryConfigs, root, targetDir, () => true);
    const ordinal = families.findIndex((family) => family.id === DIRECT_RESPONSE_WRITE_FAMILY);
    const family = families[ordinal];
    if (!family?.semanticObjectSha256) throw new Error(`${DIRECT_RESPONSE_WRITE_RULE} is absent from the registry snapshot — there is no pinned object to measure`);
    const base = {
      ruleId: DIRECT_RESPONSE_WRITE_RULE,
      semanticSha256: family.semanticObjectSha256,
      alreadyAdmitted: DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256.includes(family.semanticObjectSha256),
    };
    const run = runSemgrepFamily(targetDir, family, plannedExecutionReceipt(families).families[ordinal]!);
    if (run.failure || !run.execution) {
      const mismatchFields = run.failedExecution?.mismatchFields ?? [];
      return { ...base, status: mismatchFields.length ? "paired-mismatch" : "failed", reason: run.failure ?? "no execution receipt", ...(mismatchFields.length ? { mismatchFields } : {}) };
    }
    const strict = (run.result.results ?? [])
      .map((result) => ({ check_id: result.check_id.split(".").at(-1), path: relative(resolve(targetDir), resolve(targetDir, result.path)), start: result.start, end: result.end, message: result.extra?.message }))
      .sort((left, right) => stable(left).localeCompare(stable(right)));
    const attempt = run.execution.attempts[0]!;
    return {
      ...base,
      status: "paired-exact",
      strictResultsSha256: sha256(stable(strict)),
      resultCount: strict.length,
      scanned: attempt.scanned.length,
      errors: attempt.errors.length,
      fixpointTimeoutRecords: attempt.diagnosticCensus.fixpointTimeoutRecords.length,
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Admissible only when both objects ran paired-exact and produced the same strict output. */
export function pinnedRuleAdmissionVerdict(baseline: PinnedRuleAdmissionMeasurement, candidate: PinnedRuleAdmissionMeasurement): { admissible: boolean; reasons: string[] } {
  const reasons: string[] = [];
  for (const [label, row] of [["baseline", baseline], ["candidate", candidate]] as const) {
    if (row.status !== "paired-exact") reasons.push(`${label} ${row.semanticSha256}: ${row.status}${row.reason ? ` (${row.reason})` : ""}`);
  }
  if (reasons.length === 0) {
    for (const field of ["strictResultsSha256", "resultCount", "scanned", "errors", "fixpointTimeoutRecords"] as const) {
      if (baseline[field] !== candidate[field]) reasons.push(`${field}: baseline ${String(baseline[field])} != candidate ${String(candidate[field])}`);
    }
  }
  return { admissible: reasons.length === 0, reasons };
}

function executedRuleIds(family: SemgrepPlannedFamilyReceipt, output: SemgrepOutput): string[] {
  const actual = canonicalizeSemgrepTime(output.time).rules;
  const matched = actual.map((checkId) => ({ checkId, declared: family.ownedRuleIds.filter((ruleId) => ruleIdMatches(checkId, ruleId)) }));
  const unknown = matched.filter(({ declared }) => declared.length === 0).map(({ checkId }) => checkId);
  if (unknown.length > 0) throw new Error(`${family.familyId}: Semgrep executed rule(s) absent from the bound config receipt: ${unknown.join(", ")}`);
  const ambiguous = matched.filter(({ declared }) => declared.length > 1);
  if (ambiguous.length > 0) throw new Error(`${family.familyId}: Semgrep executed rule identity matched multiple config declarations: ${ambiguous.map(({ checkId }) => checkId).join(", ")}`);
  return [...new Set(matched.map(({ declared }) => declared[0]!))].sort();
}

function semanticAttemptReceipt(
  output: SemgrepOutput,
  dir: string,
  argv: string[],
  attempt: number,
  loadedRuleIds: string[] | undefined,
  ownedTaintRuleIds: readonly string[],
  applicabilityPopulation: SemgrepApplicabilityPopulationReceipt,
): SemgrepCommandSemanticReceipt {
  return buildSemgrepCommandSemanticReceipt(output, dir, argv, attempt, loadedRuleIds, undefined, "raw", ownedTaintRuleIds, undefined, undefined, applicabilityPopulation);
}

type FamilyRun = { result: SemgrepOutput; execution?: SemgrepFamilyOutcomeReceipt; telemetry?: SemgrepFamilyTimeoutTelemetry[]; failure?: string; failedExecution?: SemgrepFamilyExecutionFailure };

function familyOutcome(
  planned: SemgrepPlannedFamilyReceipt,
  attempts: SemgrepCommandSemanticReceipt[],
): SemgrepFamilyOutcomeReceipt {
  const first = attempts[0];
  if (!first || attempts.some((attempt) => stable(attempt.applicability) !== stable(first.applicability))) {
    throw new Error(`${planned.familyId}: attempt applicability outcomes differ`);
  }
  const common = {
    ...planned,
    loadedRuleIds: first.loadedRuleIds,
    loadedTaintRuleIds: first.loadedTaintRuleIds,
    taintCoverage: first.taintCoverage,
    attempts,
  };
  if (first.applicability.status === "examined") return { ...common, status: "succeeded" };
  return {
    ...common,
    status: first.applicability.status === "proven-no-applicable-targets" ? "not-applicable" : "not-assessed",
    reusable: first.applicability.status === "proven-no-applicable-targets",
    applicability: first.applicability,
  };
}

function timeoutTelemetryFailure(family: string, error: unknown): SemgrepFamilyExecutionFailure | undefined {
  if (!(error instanceof SemgrepTimeoutTelemetryError)) return undefined;
  const reason = `${family}: ${error.message}`;
  return {
    schema: 10,
    status: "failed",
    reusable: false,
    family,
    reason,
    mismatchFields: ["rawFixpointTimeoutTelemetry"],
    rawEvidence: error.rawEvidence,
    attempts: [],
  };
}

function runRoutedLocalInjection(
  dir: string,
  family: OwnedSemgrepFamily,
  planned: SemgrepPlannedFamilyReceipt,
): FamilyRun {
  if (!family.partitions || !family.selector || !family.routingManifest
    || family.partitions.length !== family.routingManifest.entries.length + 2
    || planned.topology !== "rule-and-size-routed-file-capsule-v2") {
    return { result: {}, failure: `${family.id}: routed topology is missing` };
  }
  const routingManifest = family.routingManifest;
  type AttemptEvidence = SemgrepFamilyExecutionFailure["attempts"][number];
  type RoutedAttempt = AttemptEvidence & { telemetry: SemgrepFamilyTimeoutTelemetry };
  const once = (attempt: number): RoutedAttempt | { failure: string; failedExecution?: SemgrepFamilyExecutionFailure } => {
    const components: AttemptEvidence["components"] = [];
    const records: SemgrepFamilyRecord[] = [];
    const telemetry: SemgrepFamilyTimeoutTelemetry = { attempt, components: [] };
    let remainderView: string | undefined;
    try {
      const currentManifest = localInjectionRoutingManifest(dir);
      if (stable(currentManifest) !== stable(routingManifest)) return { failure: `${family.id}: routed manifest changed before attempt ${attempt}` };
      remainderView = materializeLocalInjectionRemainderView(dir, routingManifest);
      for (const [ordinal, partition] of family.partitions!.entries()) {
        const plan = planned.partitions[ordinal]!;
        const capsule = partition.component === "log-isolated-file" ? materializeRoutedCapsule(dir, partition) : undefined;
        const target = partition.component === "log-remainder" ? remainderView : capsule?.target ?? dir;
        const config = capsule?.config ?? partition.configPath;
        const args = ["--config", config, ...SEMGREP_ROUTED_FAMILY_TAIL, target];
        const run = execSemgrep([...SEMGREP_VERIFIED_PREFIX, ...args], 128, capsule?.root);
        if ("failure" in run) return { failure: `${family.id}/${partition.id}: ${run.failure}` };
        const parsed = parseEnvelope(run.out);
        if (parsed.failure) return { failure: `${family.id}/${partition.id}: ${parsed.failure}` };
        let routed = partition.component === "log-remainder" ? replaceRoot(parsed.result, remainderView, dir) : parsed.result;
        if (capsule) {
          routed = replaceRoot(routed, capsule.targetRoot, dir);
          routed = replaceRoot(routed, capsule.config, `<SEMGREP_CONFIG_SHA256:${partition.configSha256}>`);
          routed = replaceRoot(routed, capsule.root, dir);
        }
        routed.results ??= [];
        routed.errors ??= [];
        routed.paths ??= {};
        routed.paths.scanned ??= [];
        routed.paths.skipped ??= [];
        leaveOutUndecodableScanned(dir, routed);
        leaveOutSizeSkipsOutsidePopulation(dir, routed, planned.applicabilityPopulation);
        try {
          const rawTimeouts = canonicalizeSemgrepTime(routed.time).fixpoint_timeouts;
          telemetry.components.push({ id: partition.id, fixpointTimeouts: rawTimeouts });
          const scopedPlan = { ...planned, familyId: `${family.id}/${partition.id}`, ownedRuleIds: plan.ownedRuleIds };
          const loadedRuleIds = executedRuleIds(scopedPlan, routed);
          const base = semanticAttemptReceipt(routed, dir, plan.argv, attempt, loadedRuleIds, plan.ownedTaintRuleIds, planned.applicabilityPopulation);
          const partitionSemantic = {
            argv: base.argv,
            loadedRuleIds: base.loadedRuleIds,
            resultCount: base.resultCount,
            resultsSha256: base.resultsSha256,
            scanned: base.scanned,
            skipped: base.skipped,
            skippedRules: base.skippedRules,
            errors: base.errors,
            applicability: base.applicability,
            diagnosticCensus: base.diagnosticCensus,
          };
          const receipt: SemgrepPartitionSemanticReceipt = {
            ordinal,
            id: partition.id,
            component: partition.component,
            target: partition.target,
            configSha256: partition.configSha256,
            ownedRuleIds: partition.ownedRuleIds,
            ownedTaintRuleIds: partition.ownedTaintRuleIds,
            ...(partition.route ? { route: partition.route } : {}),
            ...(partition.capsule ? { capsule: partition.capsule } : {}),
            status: base.status,
            ...partitionSemantic,
            semanticSha256: sha256(stable(partitionSemantic)),
          };
          const output = canonicalizeOwnedSemgrepOutput(routed, plan.ownedRuleIds);
          components.push({ plan, output, receipt });
          records.push({ family: `${family.id}-${partition.id}`, output, cache: "recomputed", key: `attempt-${attempt}`, unitsExamined: output.paths?.scanned?.length ?? 0 });
        } catch (error) {
          const failedExecution = timeoutTelemetryFailure(family.id, error);
          return { failure: `${family.id}/${partition.id}: ${error instanceof Error ? error.message : String(error)}`, ...(failedExecution ? { failedExecution } : {}) };
        }
      }
    } finally {
      if (remainderView) rmSync(remainderView, { recursive: true, force: true });
    }
    const output = mergeSemgrepFamilyOutputs(records, resolve(dir));
    const loadedRuleIds = [...new Set(components.flatMap((component) => component.receipt.loadedRuleIds))].sort();
    const coverage = telemetry.components.some((component) => component.fixpointTimeouts.length > 0) ? "not-assessed" : "no-timeout-observed";
    const receipt = buildSemgrepCommandSemanticReceipt(output, dir, planned.argv, attempt, loadedRuleIds, components.map((component) => component.receipt), "canonical", planned.ownedTaintRuleIds, coverage, telemetry.components.flatMap((component) => component.fixpointTimeouts), planned.applicabilityPopulation);
    return { attempt, components, merged: { output, receipt }, telemetry };
  };
  const first = once(1);
  if ("failure" in first) return { result: {}, failure: first.failure, ...(first.failedExecution ? { failedExecution: first.failedExecution } : {}) };
  const second = once(2);
  if ("failure" in second) return { result: {}, failure: second.failure, ...(second.failedExecution ? { failedExecution: second.failedExecution } : {}) };
  const mismatchFields: string[] = [];
  for (const ordinal of family.partitions.keys()) {
    const left = comparableSemanticReceipt(first.components[ordinal]!.receipt) as Record<string, unknown>;
    const right = comparableSemanticReceipt(second.components[ordinal]!.receipt) as Record<string, unknown>;
    for (const field of Object.keys(left)) if (stable(left[field]) !== stable(right[field])) mismatchFields.push(`${first.components[ordinal]!.plan.id}.${field}`);
  }
  const left = comparableSemanticReceipt(first.merged.receipt) as Record<string, unknown>;
  const right = comparableSemanticReceipt(second.merged.receipt) as Record<string, unknown>;
  for (const field of Object.keys(left)) if (stable(left[field]) !== stable(right[field])) mismatchFields.push(`merged.${field}`);
  if (mismatchFields.length > 0) {
    const reason = `paired routed Semgrep executions for ${family.id} differ: ${mismatchFields.join(", ")}`;
    return {
      result: {},
      failure: reason,
      failedExecution: { schema: 10, status: "failed", reusable: false, family: family.id, reason, mismatchFields, timeoutTelemetry: [first.telemetry, second.telemetry], attempts: [first, second] },
    };
  }
  return {
    result: first.merged.output,
    execution: familyOutcome(planned, [first.merged.receipt, second.merged.receipt]),
    telemetry: [first.telemetry, second.telemetry],
  };
}

function runSemgrepFamily(dir: string, family: OwnedSemgrepFamily, planned: SemgrepPlannedFamilyReceipt): FamilyRun {
  if (family.id === LOCAL_INJECTION_FAMILY) return runRoutedLocalInjection(dir, family, planned);
  const policy = semgrepFamilyPolicy(family);
  const args = [
    "--config", family.configPath,
    ...SEMGREP_FAMILY_TAIL,
    dir,
  ];
  const once = (attempt: number): { result: SemgrepOutput; receipt?: SemgrepCommandSemanticReceipt; telemetry?: SemgrepFamilyTimeoutTelemetry; failure?: string; failedExecution?: SemgrepFamilyExecutionFailure } => {
    const run = execSemgrep([...policy.prefix, ...args]);
    if ("failure" in run) return { result: {}, failure: `${family.id}: ${run.failure}` };
    const parsed = parseEnvelope(run.out);
    if (parsed.failure) return { result: {}, failure: `${family.id}: ${parsed.failure}` };
    parsed.result.results ??= [];
    parsed.result.errors ??= [];
    parsed.result.paths ??= {};
    parsed.result.paths.scanned ??= [];
    parsed.result.paths.skipped ??= [];
    leaveOutUndecodableScanned(dir, parsed.result);
    // GitLab#3740: Semgrep names what an --exclude flag passed over as skipped. From a command that scanned nothing that is the
    // whole output, and the receipt read it as output with no scanned path, which failed the pass (MEASURED 2026-12-26: a
    // node_modules folder in a target that is not a Git checkout, beside a family with no file of its languages).
    if (parsed.result.paths.scanned.length === 0) parsed.result.paths.skipped = parsed.result.paths.skipped.filter((row) => row.reason !== "cli_exclude_flags_match");
    leaveOutSizeSkipsOutsidePopulation(dir, parsed.result, planned.applicabilityPopulation);
    try {
      const rawTimeouts = canonicalizeSemgrepTime(parsed.result.time).fixpoint_timeouts;
      const loadedRuleIds = executedRuleIds(planned, parsed.result);
      const receipt = semanticAttemptReceipt(parsed.result, dir, planned.argv, attempt, loadedRuleIds, planned.ownedTaintRuleIds, planned.applicabilityPopulation);
      const result = canonicalizeOwnedSemgrepOutput(parsed.result, planned.ownedRuleIds);
      return { result, receipt, telemetry: { attempt, components: [{ id: family.id, fixpointTimeouts: rawTimeouts }] } };
    } catch (error) {
      const failedExecution = timeoutTelemetryFailure(family.id, error);
      return { result: {}, failure: `${family.id}: ${error instanceof Error ? error.message : String(error)}`, ...(failedExecution ? { failedExecution } : {}) };
    }
  };
  const first = once(1);
  if (first.failure || !first.receipt) return { result: first.result, failure: first.failure, ...(first.failedExecution ? { failedExecution: first.failedExecution } : {}) };
  if (policy.verification === "single") return {
    result: first.result,
    execution: familyOutcome(planned, [first.receipt]),
    telemetry: first.telemetry ? [first.telemetry] : [],
  };
  const second = once(2);
  if (second.failure) return { result: second.result, failure: second.failure, ...(second.failedExecution ? { failedExecution: second.failedExecution } : {}) };
  if (!second.receipt) return { result: {}, failure: `${family.id}: second successful semantic execution receipt is missing` };
  const firstComparable = comparableSemanticReceipt(first.receipt) as Record<string, unknown>;
  const secondComparable = comparableSemanticReceipt(second.receipt) as Record<string, unknown>;
  if (stable(firstComparable) !== stable(secondComparable)) {
    const mismatchFields = Object.keys(firstComparable).filter((field) => stable(firstComparable[field]) !== stable(secondComparable[field]));
    const reason = `paired cold Semgrep executions for ${family.id} differ in findings, diagnostics, or examined scope: ${mismatchFields.join(", ")}`;
    return {
      result: {},
      failure: reason,
      failedExecution: {
        schema: 10,
        status: "failed",
        reusable: false,
        family: family.id,
        reason,
        mismatchFields,
        timeoutTelemetry: [first.telemetry!, second.telemetry!],
        attempts: [
          { attempt: 1, components: [], merged: { output: first.result, receipt: first.receipt } },
          { attempt: 2, components: [], merged: { output: second.result, receipt: second.receipt } },
        ],
      },
    };
  }
  return {
    result: canonicalizeSemgrepOutput(first.result, "canonical"),
    execution: familyOutcome(planned, [first.receipt, second.receipt]),
    telemetry: [first.telemetry!, second.telemetry!],
  };
}

export async function runSemgrepPartitioned(
  dir: string,
  registryConfigs: readonly string[],
  cache: SemgrepFamilyCacheOptions,
): Promise<{ result: SemgrepOutput; records: SemgrepFamilyRecord[]; executionPlan?: SemgrepExecutionOutcomeReceipt; pinnedExclusions?: SemgrepPinnedRuleExclusion[]; failure?: string }> {
  const { families, exclusions } = planOwnedSemgrepFamilies(registryConfigs, join(cache.dir, "semgrep-owned-configs"), dir);
  const planned = plannedExecutionReceipt(families);
  const portableCache = { ...cache, pathRoot: dir };
  rejectUnregisteredSemgrepFamilyArtifacts(portableCache, new Set(families.map((family) => family.id)));
  const records: SemgrepFamilyRecord[] = [];
  for (const [ordinal, family] of families.entries()) {
    let failure: string | undefined;
    const record = await executeSemgrepFamily(family, portableCache, () => {
      const run = runSemgrepFamily(dir, family, planned.families[ordinal]!);
      failure = run.failure;
      if (run.failedExecution) return { failure: run.failedExecution };
      if (!run.execution) throw new Error(run.failure ?? `${family.id}: successful semantic execution receipt is missing`);
      return { output: run.result, execution: run.execution, telemetry: run.telemetry, outputMode: "canonical" as const };
    }, planned.families[ordinal]!).catch((error) => {
      failure ??= error instanceof Error ? error.message : String(error);
      cache.onEvent?.(`SEMGREP FAMILY VERIFY FAIL ${family.id}: ${failure}`);
      return undefined;
    });
    if (!record) return { result: {}, records, failure: `partitioned Semgrep did not complete: ${failure}` };
    if (!record.execution) return { result: {}, records, failure: `partitioned Semgrep did not complete: ${family.id} successful semantic execution receipt is missing` };
    records.push(record);
  }
  assertSemgrepFamilyVerification(records, families, cache.mode);
  const outcomes = records.map((record) => record.execution!);
  const executionPlan: SemgrepExecutionOutcomeReceipt = {
    schema: 10,
    timeoutPolicy: SEMGREP_TIMEOUT_POLICY,
    status: outcomes.every((family) => family.status === "succeeded") ? "succeeded" : "partial",
    strategy: "globally-owned-partitioned-families",
    ownershipSha256: planned.ownershipSha256,
    families: outcomes,
  } as SemgrepExecutionOutcomeReceipt;
  return { result: mergeSemgrepFamilyOutputs(records, resolve(dir)), records, executionPlan, pinnedExclusions: exclusions };
}

// A bare rule id (e.g. "harvey-route-noauth") matched against a JSON check_id, which carries a
// path-derived namespace prefix (e.g. "src.scan.rules.semgrep.harvey-route-noauth") — exact match,
// or the bare id as the final dotted segment.
function ruleIdMatches(checkId: string, bareId: string): boolean {
  return checkId === bareId || checkId.endsWith(`.${bareId}`);
}

// semgrep's own nosem semantics: a `nosem`/`nosemgrep` marker at the end of the matched line, or on
// the line immediately above it. `--disable-nosem` reports those matches but does NOT flag them in
// the OSS JSON (extra.is_ignored is absent — MEASURED 2026-07-25), so re-derive the marker here.
// #1093: a bare marker suppresses every rule matching that line, but semgrep's own
// `// nosemgrep: rule-id-a, rule-id-b` form scopes the suppression to ONLY the named rule(s) —
// Harvey's re-derivation used to ignore that scoping and withhold ANY finding on a marked line,
// moving an unrelated rule's match into the suppressed bucket instead of reporting it. Every
// withheld match is still counted in SEM-SUPPRESS-00, so nothing was silently hidden — this only
// fixes which bucket a withheld match lands in.
const NOSEM_MARKER = /\bnosem(?:grep)?\b(?:\s*:\s*(?<ids>.*))?/i;

// True when `idsText` (the text after `nosemgrep:`) names `checkId`, comma/whitespace-separated —
// an empty/unparseable list (a bare trailing colon) is treated as unscoped, matching semgrep's own
// "malformed scope suppresses everything" leniency.
function nosemScopeMatches(checkId: string, idsText: string): boolean {
  const ids = idsText
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return ids.length === 0 || ids.some((id) => ruleIdMatches(checkId, id));
}

function markerSuppresses(line: string | undefined, checkId: string): boolean {
  if (!line) return false;
  const m = NOSEM_MARKER.exec(line);
  if (!m) return false;
  const ids = m.groups?.ids?.trim();
  return ids ? nosemScopeMatches(checkId, ids) : true;
}

export function partitionMarkerSuppressed(output: SemgrepOutput): { reported: SemgrepResult[]; suppressed: SemgrepResult[] } {
  const reported: SemgrepResult[] = [];
  const suppressed: SemgrepResult[] = [];
  const lines = new Map<string, string[]>();
  for (const r of output.results ?? []) {
    const line = r.start?.line;
    if (line === undefined) {
      reported.push(r);
      continue;
    }
    let src = lines.get(r.path);
    if (src === undefined) {
      try {
        src = readFileSync(r.path, "utf8").split("\n");
      } catch {
        src = [];
      }
      lines.set(r.path, src);
    }
    const marked = markerSuppresses(src[line - 1], r.check_id) || markerSuppresses(src[line - 2], r.check_id);
    (marked ? suppressed : reported).push(r);
  }
  return { reported, suppressed };
}

// #1093 (part 1): comment/string-aware code stripper. Replaces the CONTENTS of `//` line comments,
// `/* */` block comments (including multi-line — the LINE_PREFIX regex the two rules below used to
// carry, #1066, had no cross-line "am I inside a block comment" state, so a block comment whose
// interior lines didn't start with `*` still reached a guard-shaped token, MEASURED 2026-07-26) and
// string/template literals with spaces (newlines preserved), so a token search over the result can
// never mistake a guard-shaped word inside a comment or string for a real call.
export function stripCommentsAndStrings(text: string): string {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const two = text.slice(i, i + 2);
    if (two === "//") {
      while (i < n && text[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }
    if (two === "/*") {
      out += "  ";
      i += 2;
      while (i < n && text.slice(i, i + 2) !== "*/") {
        out += text[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < n) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") {
      out += " ";
      i++;
      while (i < n && text[i] !== c) {
        if (text[i] === "\\" && i + 1 < n) {
          out += text[i] === "\n" ? "\n" : " ";
          out += text[i + 1] === "\n" ? "\n" : " ";
          i += 2;
          continue;
        }
        out += text[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < n) {
        out += " ";
        i++;
      }
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

// #1093 (part 1): the guard/role-check text searches auth.yml's harvey-route-noauth and
// harvey-authed-no-role-check used to run AS a semgrep `pattern-not-regex`, LINE_PREFIX-anchored so
// it couldn't see comments/strings on the matched line — but LINE_PREFIX has no memory of an
// unclosed block comment from a PRIOR line, so both rules went dark on a multi-line block comment
// wrapping a fake guard call (P-NOAUTH-BLOCK-COMMENT-GUARD). Both rules now match unconditionally
// in the YAML (see auth.yml) and this re-derives the same check itself, over the WHOLE matched
// function span (comment/string-stripped by the state machine above, not a per-line regex) — the
// same "re-derive it ourselves" shape partitionMarkerSuppressed already uses for nosem. The two
// expressions live in ./guard-vocabulary.ts, shared with the M4 diverged-clone pass (#1400).
const GUARD_TOKEN_RULES: { ruleId: string; tokenRe: RegExp }[] = [
  { ruleId: "harvey-route-noauth", tokenRe: ROUTE_NOAUTH_GUARD_RE },
  { ruleId: "harvey-authed-no-role-check", tokenRe: AUTHED_NO_ROLE_CHECK_GUARD_RE },
];

function isGuardedByToken(r: SemgrepResult, tokenRe: RegExp): boolean {
  const startLine = r.start?.line;
  const endLine = r.end?.line ?? startLine;
  if (startLine === undefined || endLine === undefined) return false;
  let span: string;
  try {
    span = readFileSync(r.path, "utf8").split("\n").slice(startLine - 1, endLine).join("\n");
  } catch {
    return false;
  }
  return tokenRe.test(stripCommentsAndStrings(span));
}

// #1300 / #126 option (1)+(2): guard helper names that belong to THIS target — discovered from its
// own source by discoverAuthGuards, plus any supplied per engagement via --auth-guards. Both regexes
// above are name lists, and a house style outside them (`mustBeOwner()`) produced a false positive
// on a genuinely guarded route (MEASURED 2026-07-30, pages/api/widgets/delete.js:4-8). Anchored on
// both sides so a supplied `auth` leaves `authorHistory(` alone.
// The negative lookbehind is load-bearing, not defensive: without it `\bhandler\s*\(` matches the
// DECLARATION `export default async function handler(req, res)`, so a route whose own entry point
// was mistaken for a guard cleared ITSELF. MEASURED 2026-07-31 — that plus the unfiltered discovery
// dropped 26 rows from the committed dry-run artifact, two of them planted positives.
function projectGuardRe(names: readonly string[]): RegExp | undefined {
  const safe = names.filter((n) => /^[A-Za-z_$][\w$]*$/.test(n));
  return safe.length === 0 ? undefined : new RegExp(`(?<!\\bfunction\\s)(?<!\\bclass\\s)\\b(?:${safe.join("|")})\\s*\\(`);
}

export function partitionGuardTokenSuppressed(
  output: SemgrepOutput,
  projectGuards: readonly string[] = [],
): { reported: SemgrepResult[]; guarded: SemgrepResult[] } {
  const reported: SemgrepResult[] = [];
  const guarded: SemgrepResult[] = [];
  const projectRe = projectGuardRe(projectGuards);
  for (const r of output.results ?? []) {
    const rule = GUARD_TOKEN_RULES.find((g) => ruleIdMatches(r.check_id, g.ruleId));
    const cleared =
      rule !== undefined &&
      (isGuardedByToken(r, rule.tokenRe) || (projectRe !== undefined && isGuardedByToken(r, projectRe)));
    (cleared ? guarded : reported).push(r);
  }
  return { reported, guarded };
}

// The disclosure half of --disable-nosem: the marker still removes the match from the finding list,
// but the deliverable now STATES that it happened and names every one (docs/design/
// mechanical-toolchain.md §2, which #1066 rewrote — it used to RECOMMEND nosemgrep as an FP
// control). An in-repo marker the report never mentions is a suppression the client is paying not
// to hear about.
//
// GitLab #1551: every withheld match is also DECLARED on this row (`absorbed`, disposition
// `suppressed`), so the conservation ledger counts it as produced and suppressed rather than never
// seeing it; the row's own evidence is the client-legible half.
export function semgrepSuppressionFinding(suppressed: SemgrepResult[], dir: string): Finding[] {
  if (suppressed.length === 0) return [];
  const where = (r: SemgrepResult): string => `${relative(dir, r.path)}${r.start?.line ? `:${r.start.line}` : ""}`;
  const at = suppressed.map((r) => `${where(r)} (${r.check_id})`);
  const absorbed: AbsorbedResult[] = suppressed.map((r) => ({
    ruleId: r.check_id,
    location: where(r),
    disposition: "suppressed",
    reason: `Semgrep rule ${r.check_id} matched at ${where(r)} and an in-repo nosemgrep marker withheld it from the finding list.`,
    by: "partitionMarkerSuppressed (src/scan/semgrep.ts)",
  }));
  return [
    {
      id: "SEM-SUPPRESS-00",
      title: `${suppressed.length} semgrep finding${suppressed.length === 1 ? "" : "s"} suppressed by in-repo nosemgrep markers`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — findings suppressed by an in-repo marker",
      // Semgrep ran and matched; an in-repo marker withheld the match, which is a limit of the method (GitLab#3042).
      coverageClass: "method-limit",
      location: "(repo-wide)",
      status: "Open",
      evidence: `Semgrep matched at these locations, and each was withheld from the finding list by a \`nosem\`/\`nosemgrep\` marker committed in the codebase: ${at.join("; ")}.`,
      impact:
        "Each marker is a decision made inside the audited codebase, not by this audit, to keep a match out of the report. Some are legitimate false-positive suppressions; a marker can equally hide a real defect. Counted and named here so the number is never zero-by-silence.",
      fix: "Review each location against the named rule and confirm the suppression is still justified; remove any marker that is hiding a live defect.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
      absorbed,
    },
  ];
}

// Files semgrep did not analyse, derived from paths.scanned rather than from the flags we passed —
// so a semgrep default, a target-shipped ignore file, or the [INTERNAL] flag above disappearing all
// surface the same way instead of reading as "scanned and clean".
const SEMGREP_ANALYSABLE = /\.(js|jsx|mjs|cjs|ts|tsx)$/;
const SCOPE_SKIP_DIR = /^(node_modules|\.git)$/;
// GitLab #1628: Semgrep's directory walk does not parse .mts/.cts, but an explicit target with
// --scan-unknown-extensions is read (MEASURED 2026-11-09, semgrep 1.173.0, .mts and .cts both).
// A Vite config in either extension is therefore read by `runViteConfigExplicitPass`, and counted
// in SEM-SCOPE-00 when that pass did not read it.
const VITE_CONFIG_EXPLICIT = /^vite\.config.*\.[mc]ts$/;
const VITE_CONFIG_RULE = "harvey-vite-config-env-exposure";

function analysableFiles(dir: string, walked: WalkedFolders = new WalkedFolders(dir)): string[] {
  const out: string[] = [];
  // A name that is not valid UTF-8 is left to SEM-SCOPE-02: as it reads it opens nothing, or a sibling (GitLab#3740).
  for (const entry of readEntriesSafe(dir, []).entries) {
    if (entry.isDirectory) {
      if (!SCOPE_SKIP_DIR.test(entry.name) && walked.enter(entry)) out.push(...analysableFiles(join(dir, entry.name), walked));
    } else if (SEMGREP_ANALYSABLE.test(entry.name) || VITE_CONFIG_EXPLICIT.test(entry.name)) {
      out.push(join(dir, entry.name));
    }
  }
  return out;
}

/**
 * Read `vite.config*.mts`/`.cts` through an explicit-target Semgrep run and return only the Vite rule's
 * results. A failed run adds nothing to `scanned`, so SEM-SCOPE-00 names the files it did not read.
 */
export function runViteConfigExplicitPass(dir: string): { results: SemgrepResult[]; scanned: string[] } {
  const targets = analysableFiles(dir).filter((file) => VITE_CONFIG_EXPLICIT.test(basename(file)));
  if (targets.length === 0) return { results: [], scanned: [] };
  const run = execSemgrep([
    "--config", join(CUSTOM_RULES, "secrets.yml"), "--scan-unknown-extensions", "--metrics=off",
    "--disable-version-check", "--disable-nosem", "--timeout", "0", "--json", "--quiet", ...targets,
  ]);
  if ("failure" in run) return { results: [], scanned: [] };
  const parsed = parseEnvelope(run.out);
  if (parsed.failure) return { results: [], scanned: [] };
  const scanned = (parsed.result.paths?.scanned ?? []).filter((path) => targets.includes(path));
  // A file that errored did not complete: leave it out of `scanned` so it is disclosed, not read as clean.
  const errored = new Set((parsed.result.errors ?? []).flatMap((error) => error.path ? [error.path] : []));
  return {
    results: (parsed.result.results ?? []).filter((result) => result.check_id.endsWith(VITE_CONFIG_RULE) && targets.includes(result.path)),
    scanned: scanned.filter((path) => !errored.has(path)),
  };
}

// `cleared` (GitLab #1746) names directory-scan results a cross-file re-run with a generated sanitizer no
// longer reports; they leave the envelope before intake, as a result an in-file sanitizer clears never enters it.
// `unchecked` (GitLab #2483) names the files whose cross-file re-check did not complete, so the open redirects the
// directory scan reported there were not narrowed by it.
type UncheckedRecheck = { files: string[]; reasons: string[]; reported: number };
type ExplicitPass = { results: SemgrepResult[]; scanned: string[]; unread?: string[]; cleared?: SemgrepResult[]; unchecked?: UncheckedRecheck };

/**
 * Fold an explicit-target pass into the directory scan's envelope before intake and scope accounting.
 * A result the directory scan already reported (same rule, path and span) is not added a second time.
 */
export function withExplicitPassResults(output: SemgrepOutput, pass: ExplicitPass): SemgrepOutput {
  const key = (result: SemgrepResult): string => [result.check_id, result.path, result.start?.line, result.start?.col].join("\0");
  const cleared = new Set((pass.cleared ?? []).map(key));
  const kept = cleared.size === 0 ? output.results ?? [] : (output.results ?? []).filter((result) => !cleared.has(key(result)));
  const seen = new Set(kept.map(key));
  const added = pass.results.filter((result) => !seen.has(key(result)));
  if (pass.scanned.length === 0 && added.length === 0 && cleared.size === 0) return output;
  return {
    ...output,
    results: [...kept, ...added],
    paths: { ...output.paths, scanned: [...(output.paths?.scanned ?? []), ...pass.scanned] },
  };
}

// GitLab #1889 (MR !295, 295-R1-1, 295-R2-1, 295-R2-2): the Dockerfile spelling of
// harvey-next-dev-production-command. Which CMD or ENTRYPOINT a built image runs depends on build stages,
// line continuations and heredoc bodies, which a regex rule could only approximate (a dev stage reported as
// production, a continued HEALTHCHECK hiding the real command, a quadratic lookahead). The rule in
// headers.yml keeps the other spellings; here each Dockerfile the rule would have read is parsed once by
// finalStageCommands, and a result is added for the effective final-stage CMD or ENTRYPOINT that runs
// `next dev`, under the rule's own id, message and metadata, so the finding is the one the rule produced.
const NEXT_DEV_COMMAND_RULE = "harvey-next-dev-production-command";
// The same words the rule's regex ends with: `next` (or `next.js`) then `dev`, also inside exec form.
const NEXT_DEV_WORDS = /\bnext(?:\.js)?\b[ \t"',]+dev\b/;
// The rule's former Dockerfile include and exclude globs, and its exclusions that apply to every path.
const NEXT_DEV_DOCKERFILE = /^(?:Dockerfile(?:\..+)?|.+\.Dockerfile)$/;
const NEXT_DEV_DOCKERFILE_FOR_DEVELOPMENT = /^(?:Dockerfile\.(?:dev|local).*|.+\.dev\.Dockerfile)$/;
const NEXT_DEV_EXCLUDED_SEGMENT = (segment: string): boolean => segment === "node_modules" || segment.includes("development");

/** Results of the Dockerfile half of harvey-next-dev-production-command over the admitted `paths`. */
export function runNextDevDockerfilePass(dir: string, paths: readonly string[], read: (path: string) => string | undefined): ExplicitPass {
  const results: SemgrepResult[] = [];
  let extra: SemgrepResult["extra"];
  for (const path of paths) {
    const segments = path.split("/");
    const name = segments.at(-1)!;
    if (!NEXT_DEV_DOCKERFILE.test(name) || NEXT_DEV_DOCKERFILE_FOR_DEVELOPMENT.test(name) || segments.some(NEXT_DEV_EXCLUDED_SEGMENT)) continue;
    const text = read(path);
    if (text === undefined) continue;
    const { cmd, entrypoint } = finalStageCommands(text);
    const running = [entrypoint, cmd].filter((instruction): instruction is NonNullable<typeof instruction> => instruction !== undefined && NEXT_DEV_WORDS.test(instruction.args));
    if (running.length === 0) continue;
    if (!extra) {
      const document = parseYaml(readFileSync(join(CUSTOM_RULES, "headers.yml"), "utf8"), { maxAliasCount: -1 }) as { rules: { id: string; message: string; severity: string; metadata: NonNullable<SemgrepResult["extra"]>["metadata"] }[] };
      const rule = document.rules.find((candidate) => candidate.id === NEXT_DEV_COMMAND_RULE)!;
      extra = { message: rule.message, severity: rule.severity, metadata: rule.metadata };
    }
    // Semgrep's span convention: 1-based line and column, UTF-8 byte offsets, the end just past the last character.
    const lines = text.split("\n");
    for (const instruction of running.sort((a, b) => a.line - b.line)) {
      const offset = Buffer.byteLength(lines.slice(0, instruction.line - 1).join("\n")) + (instruction.line > 1 ? 1 : 0);
      const last = lines[instruction.endLine - 1]!.replace(/\r$/, "");
      const span = [...lines.slice(instruction.line - 1, instruction.endLine - 1), last].join("\n");
      results.push({
        check_id: `src.scan.rules.semgrep.${NEXT_DEV_COMMAND_RULE}`,
        path: join(dir, ...segments),
        start: { line: instruction.line, col: 1, offset },
        end: { line: instruction.endLine, col: last.length + 1, offset: offset + Buffer.byteLength(span) },
        extra,
      });
    }
  }
  return { results, scanned: [] };
}

// GitLab #1678: a guard list exported by one file and widened by another. Each exporting file is copied
// to a scratch directory with a synthetic `NAME.add(...)` appended, which is the rule's own "not a fixed
// list" arm, and the one rule is re-run on the copy. A result that sits inside the original file is
// reported against the original path; one on the appended line (there are none for this rule, whose sink
// is the spread) is dropped. The run is single-threaded: the pinned prefix's note on taint losses under
// parallel workers applies to a taint rule here as it does to the main scan.
const GUARD_LIST_RULE = "harvey-jsx-prop-allowlist-admits-type";
const CROSS_FILE_MUTATION_MARKER = "__harvey_cross_file_mutation__";
const CROSS_FILE_SOURCE_BYTES = 1_000_000;

/** The scan's source files; a file over the size cap or unreadable is named in `skipped` when one is passed. */
function crossFileSources(dir: string, skipped?: string[]): GuardListSource[] {
  const sources: GuardListSource[] = [];
  for (const file of analysableFiles(dir)) {
    const path = relative(dir, file).split(sep).join("/");
    let stats: ReturnType<typeof statSafe>;
    try {
      stats = statSafe(file);
    } catch (error) {
      // A file listed in a folder that opens can have a path of its own that does not (GitLab #4106).
      if ((error as NodeJS.ErrnoException).code !== "ENAMETOOLONG") throw error;
      skipped?.push(path);
      continue;
    }
    if (!stats?.isFile()) continue;
    if (stats.size > CROSS_FILE_SOURCE_BYTES) {
      skipped?.push(path);
      continue;
    }
    try {
      sources.push({ path, text: readFileSync(file, "utf8") });
    } catch {
      skipped?.push(path);
    }
  }
  return sources;
}

export function runCrossFileGuardListPass(dir: string): ExplicitPass {
  const sources = crossFileSources(dir);
  const affected = crossFileMutatedGuardLists(sources);
  if (affected.size === 0) return { results: [], scanned: [] };
  const scratch = mkdtempSync(join(tmpdir(), "harvey-cross-file-guard-"));
  try {
    const copies = [...affected].map(([path, names], index) => {
      const copy = join(scratch, String(index), basename(path));
      mkdirSync(dirname(copy), { recursive: true });
      const original = sources.find((source) => source.path === path)!.text;
      writeFileSync(copy, `${original}\n${names.map((name) => `${name}.add("${CROSS_FILE_MUTATION_MARKER}");`).join("\n")}\n`);
      return { copy, original: join(dir, ...path.split("/")), lines: original.split("\n").length };
    });
    const run = execSemgrep([
      "--x-parmap", "-j", "1", "--config", join(CUSTOM_RULES, "xss.yml"), "--metrics=off",
      "--disable-version-check", "--disable-nosem", "--timeout", "0", "--json", "--quiet", ...copies.map((entry) => entry.copy),
    ]);
    // A failed run leaves the guard cleared, so the exporting files are returned as unread for disclosure.
    const unread = copies.map((entry) => relative(dir, entry.original).split(sep).join("/"));
    if ("failure" in run) return { results: [], scanned: [], unread };
    const parsed = parseEnvelope(run.out);
    if (parsed.failure) return { results: [], scanned: [], unread };
    const results = (parsed.result.results ?? []).flatMap((result) => {
      const entry = copies.find((candidate) => candidate.copy === result.path);
      if (!entry || !result.check_id.endsWith(GUARD_LIST_RULE) || (result.start?.line ?? 0) > entry.lines) return [];
      return [{ ...result, path: entry.original }];
    });
    return { results, scanned: [] };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// GitLab #1746: harvey-open-redirect reads a path builder another module defines. The cross-file reader
// (src/scan/cross-file-guard-lists.ts) resolves each builder an importing file names; every importing file
// the directory scan reported is re-run with the rule plus one generated sanitizer per same-origin builder,
// and a result the re-run no longer reports is cleared. Files are pooled into one run only when no chain
// means one thing in one file and another in the next (two apps' `path` objects, a local `path`), so a
// sanitizer never reaches a file whose chain resolved differently. A failed run clears nothing: the rows
// stay reported, the safe direction. Single-threaded for the same taint reason as the pass above.
const OPEN_REDIRECT_RULE = "harvey-open-redirect";
const BUILDER_CONCAT_OPERANDS = 3;

const builderChainRegex = (chain: string): string => chain.split(".").join("\\s*\\.\\s*");

function pathBuilderSanitizers(heads: readonly string[]): Record<string, unknown>[] {
  const calls = heads.filter((head) => head.startsWith("call:")).map((head) => head.slice(5)).sort();
  const values = heads.filter((head) => head.startsWith("value:")).map((head) => head.slice(6)).sort();
  const concat = (base: string): string[] => Array.from({ length: BUILDER_CONCAT_OPERANDS }, (_, n) => [base, ...Array.from({ length: n + 1 }, (_, i) => `$HARVEYBUILDERREST${i}`)].join(" + "));
  const patterns = [
    ...calls.flatMap((chain) => [`${chain}(...)`, ...concat(`${chain}(...)`)]),
    ...values.flatMap((chain) => concat(chain)),
  ];
  // A template whose first piece is a builder: the template regex of the in-file arm, with the head
  // replaced by the builder. A called builder must be the whole first interpolation (balanced
  // parentheses, no backtick inside); a value builder must be followed by the interpolation's `}`.
  const templateHeads = [
    ...(calls.length ? [`(?:${calls.map(builderChainRegex).join("|")})\\s*(?<harveyargs>\\((?:[^()\`]|(?&harveyargs))*\\))\\s*(?:\\}[^\`]*)?`] : []),
    ...(values.length ? [`(?:${values.map(builderChainRegex).join("|")})\\s*\\}[^\`]*`] : []),
  ];
  return [
    { "pattern-either": patterns.map((pattern) => ({ pattern })) },
    { patterns: [{ pattern: "$HARVEYBUILDERTPL" }, { "metavariable-regex": { metavariable: "$HARVEYBUILDERTPL", regex: `^\`\\$\\{\\s*(?:${templateHeads.join("|")})$` } }] },
  ];
}

/** Importing files pooled so that no chain is a sanitizer in one file and something else in another. */
function poolBuilderFiles(verdicts: ReadonlyMap<string, ReadonlyMap<string, boolean>>): { files: string[]; heads: string[] }[] {
  const pools: { files: string[]; verdicts: Map<string, boolean> }[] = [];
  for (const [file, own] of [...verdicts].sort(([a], [b]) => a.localeCompare(b))) {
    if (![...own.values()].some(Boolean)) continue;
    const pool = pools.find((candidate) => [...own].every(([chain, verdict]) => (candidate.verdicts.get(chain) ?? verdict) === verdict));
    if (pool) {
      pool.files.push(file);
      for (const [chain, verdict] of own) pool.verdicts.set(chain, verdict);
    } else {
      pools.push({ files: [file], verdicts: new Map(own) });
    }
  }
  // A `$` in a name would read as a Semgrep metavariable in the generated pattern, so that builder stays unread.
  return pools
    .map((pool) => ({ files: pool.files, heads: [...pool.verdicts].filter(([chain, verdict]) => verdict && !chain.includes("$")).map(([chain]) => chain) }))
    .filter((pool) => pool.heads.length > 0);
}

// `aliases` is the scan's own path-alias inventory (MechanicalScanContext.pathAliases): the builder reader places
// each import with it, the way the rest of the scanner does (GitLab #2086).
export function runCrossFilePathBuilderPass(dir: string, output: SemgrepOutput, aliases: readonly PathAlias[]): ExplicitPass {
  const relativePath = (path: string): string => relative(dir, resolve(dir, path)).split(sep).join("/");
  const reported = (output.results ?? []).filter((result) => result.check_id.endsWith(OPEN_REDIRECT_RULE));
  if (reported.length === 0) return { results: [], scanned: [] };
  const importers = [...new Set(reported.map((result) => relativePath(result.path)))];
  const skipped: string[] = [];
  const sources = crossFileSources(dir, skipped);
  const pools = poolBuilderFiles(crossFilePathBuilders(sources, importers, skipped, undefined, aliases));
  if (pools.length === 0) return { results: [], scanned: [] };
  const document = parseYaml(readFileSync(join(CUSTOM_RULES, "base.yml"), "utf8"), { maxAliasCount: -1 }) as { rules: Record<string, unknown>[] };
  const rule = document.rules.find((candidate) => candidate.id === OPEN_REDIRECT_RULE)!;
  const scratch = mkdtempSync(join(tmpdir(), "harvey-cross-file-builder-"));
  const cleared: SemgrepResult[] = [];
  const unchecked = new Map<string, string>();
  const spanKey = (result: SemgrepResult): string => [relativePath(result.path), result.start?.line, result.start?.col, result.end?.line, result.end?.col].join("\0");
  try {
    pools.forEach((pool, index) => {
      const config = join(scratch, `builders-${index}.yml`);
      writeFileSync(config, stringifyYaml({ rules: [{ ...rule, "pattern-sanitizers": [...(rule["pattern-sanitizers"] as unknown[]), ...pathBuilderSanitizers(pool.heads)] }] }, { aliasDuplicateObjects: false }));
      const run = execSemgrep([
        "--x-parmap", "-j", "1", "--config", config, "--metrics=off", "--disable-version-check", "--disable-nosem",
        "--timeout", "0", "--json", "--quiet", ...pool.files.map((file) => join(dir, ...file.split("/"))),
      ]);
      const parsed = "failure" in run ? { result: {} as SemgrepOutput, failure: run.failure } : parseEnvelope(run.out);
      if (parsed.failure !== undefined) {
        for (const file of pool.files) unchecked.set(file, clientFailureText(parsed.failure, dir));
        return;
      }
      const errored = new Set((parsed.result.errors ?? []).flatMap((error) => error.path ? [relativePath(error.path)] : []));
      for (const file of pool.files) if (errored.has(file)) unchecked.set(file, "semgrep reported an error while reading the file");
      const still = new Set((parsed.result.results ?? []).filter((result) => result.check_id.endsWith(OPEN_REDIRECT_RULE)).map(spanKey));
      const pooled = new Set(pool.files.filter((file) => !errored.has(file)));
      cleared.push(...reported.filter((result) => pooled.has(relativePath(result.path)) && !still.has(spanKey(result))));
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  if (unchecked.size === 0) return { results: [], scanned: [], cleared };
  const files = [...unchecked.keys()].sort();
  const stillReported = reported.filter((result) => unchecked.has(relativePath(result.path))).length;
  return { results: [], scanned: [], cleared, unchecked: { files, reasons: [...new Set(unchecked.values())].sort(), reported: stillReported } };
}

/**
 * GitLab #2483: the cross-file path-builder re-check that did not run. The open redirects the directory scan reported
 * in these files stay reported, so nothing is dropped; what the client is told is that the re-check which would have
 * narrowed them did not complete.
 */
export function crossFilePathBuilderUncheckedFinding(unchecked: UncheckedRecheck | undefined): Finding[] {
  if (unchecked === undefined || unchecked.files.length === 0) return [];
  const shown = unchecked.files.slice(0, 25);
  return [
    {
      id: "SEM-SCOPE-02",
      // Operator ruling 2026-12-19 (GitLab#3165): method-limit, worded as what this row measured: the open-redirect findings stand, and
      // the re-check, which can only remove a finding, did not finish for the files named. Which files the scan covered is not this
      // row's measurement (SEM-SCOPE-00 and SEM-ERR-00 state it), so it claims nothing about every file (review 181-R2-1).
      title: `Open-redirect findings delivered; the cross-file re-check did not finish for ${unchecked.files.length} file${unchecked.files.length === 1 ? "" : "s"}, so ${unchecked.reported} finding${unchecked.reported === 1 ? "" : "s"} in ${unchecked.files.length === 1 ? "it" : "those files"} may be false positives`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — source files semgrep did not scan",
      // The re-check only removes false positives and every open redirect it could not re-check is still reported, so nothing is dropped: a limit of a step that ran (GitLab#3042).
      coverageClass: "method-limit",
      location: "(repo-wide)",
      status: "Open",
      evidence: `The open-redirect rule's findings are delivered. The cross-file re-check, which can only remove a finding, did not finish for ${unchecked.files.length} file${unchecked.files.length === 1 ? "" : "s"}: ${shown.join(", ")}${unchecked.files.length > shown.length ? `, and ${unchecked.files.length - shown.length} more` : ""}. Reason: ${unchecked.reasons.join("; ")}. Provenance: the second Semgrep run of runCrossFilePathBuilderPass (src/scan/semgrep.ts), which re-reads each importing file with the same-origin path builders it imports treated as sanitizers. The ${unchecked.reported} open-redirect finding${unchecked.reported === 1 ? "" : "s"} the directory scan reported in these files stay${unchecked.reported === 1 ? "s" : ""} reported, not narrowed.`,
      impact: "An open redirect whose target is built by an imported helper that only returns same-origin paths may be reported here as if the helper were unknown, because the re-check that would have cleared it did not finish, so some of these findings may be false positives.",
      fix: "Re-run the scan, or read each listed finding's redirect target and the helper that builds it by hand.",
      okWhen: "A re-run completes the cross-file re-check for each listed file with no Semgrep failure or per-file error.",
      notOkWhen: "The re-check fails or errors on any listed file again, or Semgrep is refused or unavailable for it.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

/**
 * GitLab #1678: the guard-list findings that could not be checked. A guard list exported by one file and widened
 * by another is only found by the cross-file pass, so when its Semgrep run fails the finding reverts to cleared;
 * this row says so instead of leaving it to read as clean.
 */
export function crossFileGuardListUnreadFinding(unread: readonly string[]): Finding[] {
  if (unread.length === 0) return [];
  const shown = unread.slice(0, 25);
  return [
    {
      id: "SEM-SCOPE-01",
      title: `${unread.length} prop allow-list guard${unread.length === 1 ? "" : "s"} not checked against lists another file widens`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — source files semgrep did not scan",
      // Emitted only for guard lists the cross-file check could not read: a step that did not run (GitLab#3042).
      coverageClass: "core-not-run",
      location: "(repo-wide)",
      status: "Open",
      evidence: `These files export a list that another file imports and mutates, so a prop allow-list guard over it is not a fixed list. The cross-file check that re-reads them did not complete, so a spread they clear was not examined for that: ${shown.join(", ")}${unread.length > shown.length ? `, and ${unread.length - shown.length} more` : ""}.`,
      impact: "A prop spread onto a native input that is guarded by such a list may reach an unconstrained input type; the absence of a finding there means the check did not run, not that nothing is there.",
      fix: "Re-run the scan, or review each listed file's exported guard list and the file that widens it by hand.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// GitLab #1551: the probe's own conservation check, and the receipt the ledger re-checks. `received`
// is every result the probe took in after its EXEMPT guard partition (src/conservation-ledger.ts says
// why that one is exempt); `fromResults` are the findings emitted one-per-result and `absorbers` the
// rows that only declare what they withheld. Every received result must come out as one finding or
// one `absorbed` declaration, so a filter added between intake and emission that drops a result
// without declaring it fails HERE, loud, instead of thinning the report. The receipt stamped on each
// carrier lets the ledger catch the same loss anywhere after this point, up to the deliverable.
const SEMGREP_INTAKE_PRODUCER = "semgrep probe (src/scan/mechanical-semgrep-registry.ts)";

export function declareSemgrepIntake(received: SemgrepResult[], dir: string, fromResults: Finding[], absorbers: Finding[]): Finding[] {
  const absorbed = [...fromResults, ...absorbers].reduce((n, f) => n + (f.absorbed?.length ?? 0), 0);
  if (fromResults.length + absorbed !== received.length) {
    throw new Error(`Semgrep probe conservation (GitLab #1551): took in ${received.length} result(s) but emitted ${fromResults.length} finding(s) and declared ${absorbed} absorbed, so ${received.length - fromResults.length - absorbed} result(s) were dropped or invented inside the probe with no declaration`);
  }
  if (received.length === 0) return [...fromResults, ...absorbers];
  const batch = createHash("sha256")
    .update(JSON.stringify(received.map((r) => [r.check_id, relativizeScanScope(relative(dir, resolve(dir, r.path))), r.start?.line ?? 0, r.start?.col ?? 0]).sort()))
    .digest("hex").slice(0, 16);
  const stamp = (fromResult: boolean) => (f: Finding): Finding => {
    const intake: ProbeIntake = { producer: SEMGREP_INTAKE_PRODUCER, batch, received: received.length, fromResult };
    return { ...f, intake };
  };
  return [...fromResults.map(stamp(true)), ...absorbers.map(stamp(false))];
}

export function semgrepScopeFinding(dir: string, output: SemgrepOutput, explicitRead: readonly string[] = []): Finding[] {
  const scanned = new Set(output.paths?.scanned ?? []);
  const read = new Set(explicitRead);
  // A Vite .mts/.cts config is judged only by the explicit-target pass: a generic-language registry rule lists it
  // in the directory scan's paths.scanned without parsing it as TypeScript, so that list does not show it was read.
  const analysable = analysableFiles(dir);
  const unscannedFiles = analysable.filter((f) => (VITE_CONFIG_EXPLICIT.test(basename(f)) ? !read.has(f) : !scanned.has(f)));
  const unscanned = unscannedFiles.map((f) => relative(dir, f));
  if (unscanned.length === 0) return [];
  const gap = proportionateGap(unscanned.length, analysable.length, "JS/TS source files the pass targeted");
  const shown = unscanned.slice(0, 25);
  const viteOnly = unscannedFiles.every((f) => VITE_CONFIG_EXPLICIT.test(basename(f)));
  const viteFix = "Review each unread Vite config by hand for an empty or broad envPrefix and a define of the whole environment, or re-run the scan where `semgrep scan --scan-unknown-extensions <file>` can read it.";
  const semgrepFix = "Re-run the scan on a machine whose semgrep accepts --x-ignore-semgrepignore-files, or review these files by hand for the classes the semgrep rules cover.";
  return [
    {
      id: "SEM-SCOPE-00",
      title: `${unscanned.length} JS/TS source file${unscanned.length === 1 ? "" : "s"} semgrep did not scan`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — source files semgrep did not scan",
      // At least one analysable file is absent from paths.scanned; the share of the targeted files decides the class (GitLab#3054).
      coverageClass: gap.coverageClass,
      location: "(repo-wide)",
      status: "Open",
      evidence: `These files are in the scanned tree and carry a JS/TS extension the semgrep rules can analyse, but semgrep did not list them in paths.scanned${unscannedFiles.some((f) => VITE_CONFIG_EXPLICIT.test(basename(f))) ? " (a Vite .mts or .cts config counts only when the explicit-target pass read it)" : ""}: ${shown.join(", ")}${unscanned.length > shown.length ? `, and ${unscanned.length - shown.length} more` : ""}. ${gap.sentence}`,
      impact: gap.coverageClass === "core-not-run"
        ? "No semgrep rule ran against this code, so the absence of footgun findings in these files means nothing was looked for — not that nothing is there. Recorded so the gap reads as 'not assessed' rather than clean."
        : "No semgrep rule ran against these few files, so the absence of footgun findings in them means nothing was looked for there. The pass ran and scanned every other targeted file, so this is recorded as a limit of the pass.",
      fix: viteOnly ? viteFix : unscannedFiles.some((f) => VITE_CONFIG_EXPLICIT.test(basename(f))) ? `${semgrepFix} ${viteFix}` : semgrepFix,
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

/**
 * GitLab#3740: the files and folders whose name is not valid UTF-8. Semgrep's own list counts such a file as scanned, so without
 * this row the file reads as scanned and clean.
 */
export function semgrepUndecodableNameFinding(dir: string): Finding[] {
  const undecodable: UndecodableEntry[] = [];
  const listed = regularFilesOutsideRoutingExclusions(dir, undecodable).length;
  if (undecodable.length === 0) return [];
  const folders = undecodable.filter((entry) => entry.isDirectory).length;
  // What a folder holds was not listed, so with one the number of files is not known.
  const gap = proportionateGap(undecodable.length, folders > 0 ? undefined : listed + undecodable.length, "files in the scanned tree outside .git and node_modules");
  const shown = undecodable.slice(0, 25).map((entry) => `${printedTreeName(entry.name, [])}${entry.isDirectory ? "/" : ""}`);
  return [
    {
      id: "SEM-SCOPE-02",
      title: `${undecodable.length} file or folder name${undecodable.length === 1 ? "" : "s"} semgrep could not read (not valid UTF-8)`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — source files semgrep did not scan",
      coverageClass: gap.coverageClass,
      location: "(repo-wide)",
      status: "Open",
      evidence: `These names in the scanned tree are not valid UTF-8 text (${undecodable.length - folders} file(s) and ${folders} folder(s), each shown with U+FFFD where a byte does not decode): ${shown.join(", ")}${undecodable.length > shown.length ? `, and ${undecodable.length - shown.length} more` : ""}. Semgrep counts such a file as scanned and reports nothing in it (measured on Semgrep 1.173.0), so no semgrep result covers these files or anything inside these folders. ${gap.sentence}`,
      impact: gap.coverageClass === "core-not-run"
        ? "No semgrep rule produced a result for this code, so the absence of footgun findings there means nothing was looked for, not that nothing is there. Recorded so the gap reads as 'not assessed' rather than clean."
        : "No semgrep rule produced a result for these few files, so the absence of footgun findings in them means nothing was looked for there. The pass ran and scanned every other file, so this is recorded as a limit of the pass.",
      fix: "Rename the listed files and folders to valid UTF-8 names and re-run the scan, or review them by hand for the classes the semgrep rules cover.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// #1077: `type` is a bare string for a whole-file syntax error but an array (e.g.
// ["PartialParsing", [...]]) for a partial-parse warning — normalize either shape to one line
// rather than let an array interpolate as "[object Object]" or similar.
function describeErrorType(type: string | unknown[] | undefined): string {
  if (Array.isArray(type)) return type.map((t) => (typeof t === "string" ? t : JSON.stringify(t))).join("/") || "unknown";
  return type ?? "unknown";
}

/**
 * A Semgrep failure's text made fit for a client row (GitLab #2483, 452-S1-1): its own error line can name the scan
 * copy or a generated config under the temporary folder, or quote a credential after a label. The pattern redactor
 * reads the raw text first so every label is intact; the paths are shortened after.
 */
export function clientFailureText(text: string, dir?: string): string {
  return hideDottedPasswdThrough(() => {
    const redacted = redactSecrets(text);
    return relativizeRunPaths(dir === undefined ? redacted : normalizeDiagnosticText(dir, redacted), dir);
  }, (shown) => shown, redactSecrets);
}

function normalizeDiagnosticText(dir: string, text: string): string {
  const roots = [...new Set([dir, resolve(dir)])].sort((left, right) => right.length - left.length);
  return roots.reduce((value, root) => value.replaceAll(root, "<target>"), text);
}

// #1077: the repo already states the principle this violates, verbatim, at runSemgrepOnFile below —
// "no match on a file the rules never evaluated must never be read as clean" — but only applied it
// on the fix pipeline's single-file re-run. The whole-tree engagement path discarded `errors[]`
// entirely: MEASURED 2026-07-25, a file with a syntax error still appears in `paths.scanned` (so
// semgrepScopeFinding's diff doesn't catch it either) while contributing zero findings —
// indistinguishable from a clean file. `paths.skipped` (files semgrep chose not to analyse for size/
// ignore/minified reasons, only populated at --verbose) is the same class of silence and reported
// alongside it, same contract as SEM-00/SEM-SCOPE-00: a counted, named row, never an absence.
export function semgrepErrorFinding(dir: string, output: SemgrepOutput): Finding[] {
  const errors = output.errors ?? [];
  const skipped = (output.paths?.skipped ?? []).filter((s) => s.path);
  if (errors.length === 0 && skipped.length === 0) return [];
  const errorLines = errors.map((e) => {
    const rel = e.path ? relative(dir, e.path) : "(unknown path)";
    const detail = e.message?.trim().split("\n")[0];
    return normalizeDiagnosticText(dir, `${rel} (${describeErrorType(e.type)}${detail ? `: ${detail}` : ""})`);
  });
  const skippedLines = skipped.map((s) => normalizeDiagnosticText(dir, `${relative(dir, s.path!)} (skipped: ${s.reason ?? "unspecified reason"})`));
  const all = [...errorLines, ...skippedLines];
  const census = output.family_census;
  const rawErrors = census?.errorRecords ?? errors.length;
  const rawSkipped = census?.skippedRecords ?? skipped.length;
  const totalRecords = rawErrors + rawSkipped;
  const uniquePaths = [...new Set([...(census?.errorPaths ?? errors.flatMap((row) => row.path ? [row.path] : [])), ...(census?.skippedPaths ?? skipped.map((row) => row.path!))])];
  const familySummary = census?.families.filter((row) => row.errorRecords > 0 || row.skippedRecords > 0)
    .map((row) => `${row.family}: ${row.errorRecords} error/${row.skippedRecords} skip record(s), ${new Set([...row.errorPaths, ...row.skippedPaths]).size} unique path(s), loaded rule candidates [${row.loadedRuleCandidates.join(", ") || "none"}] (candidate family only; exact rule attribution unavailable)`)
    .join("; ");
  const shown = all.slice(0, 25);
  // Error records that name no path are not countable as files, and a pass that listed no scanned paths has no denominator.
  const unattributed = errors.some((row) => !row.path) || (census !== undefined && census.errorRecords > 0 && census.errorPaths.length === 0);
  // paths.scanned and the error and skip records of a merged run write a path differently: the first as the target's absolute
  // path, the census with a placeholder for the target root. One form, or each affected file is counted twice in the denominator.
  const targetRoot = resolve(dir);
  const absolute = (path: string): string => (path.startsWith("<SEMGREP_TARGET_ROOT>/") ? join(targetRoot, path.slice("<SEMGREP_TARGET_ROOT>/".length)) : path);
  const affectedFiles = new Set(uniquePaths.map(absolute));
  const targeted = output.paths?.scanned === undefined ? undefined : new Set([...output.paths.scanned.map(absolute), ...skipped.map((row) => absolute(row.path!)), ...affectedFiles]).size;
  const gap = unattributed ? { coverageClass: "core-not-run" as const, sentence: "At least one error record names no file, so the share of the files the pass scanned cannot be computed and the module reads partial." } : proportionateGap(affectedFiles.size, targeted, "files semgrep scanned (the pass's own list, any language)");
  const guidance = "Semgrep parser and skip diagnostics alone do not prove the target source is invalid. Validate each exact affected unit with the target-native parser or compiler. If it is invalid, fix the source and rerun. If it is native-valid but Semgrep cannot parse supported syntax, upgrade Semgrep or use a validated supported engine/invocation with same-unit rule coverage; otherwise retain explicit review or partial-coverage disclosure. For size, timeout, or skip controls, use a bounded retry or control-scope review without dropping units or rules or blindly raising budgets.";
  return [
    {
      id: "SEM-ERR-00",
      title: `${totalRecords} analysis record${totalRecords === 1 ? "" : "s"} semgrep could not fully evaluate`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — files semgrep errored on or skipped",
      // Semgrep reported an error or skip record; the share of the targeted files decides the class (GitLab#3054).
      coverageClass: gap.coverageClass,
      location: "(repo-wide)",
      status: "Open",
      evidence: `Semgrep reported ${rawErrors} raw per-family error record(s) and ${rawSkipped} raw per-family skip record(s) across ${uniquePaths.length} unique path(s)${census ? ` and ${census.families.filter((row) => row.errorRecords > 0 || row.skippedRecords > 0).length} affected family/families` : ""}. Exact cross-family duplicates remain counted in this census; the displayed identities are deduplicated for readability. These paths can still count as scanned while analysis did not complete and would otherwise read as clean: ${shown.join("; ")}${all.length > shown.length ? `, and ${all.length - shown.length} more identities` : ""}. ${gap.sentence} ${guidance}${familySummary ? ` Family census: ${familySummary}.` : ""}`,
      impact: "A file semgrep could not parse or chose not to analyse can contribute incomplete findings — absence there does not prove the covered footguns are absent. Native-valid target syntax may be unsupported by the scanner, while genuinely invalid source still requires repair.",
      fix: guidance,
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

/** Convert one-way fixpoint telemetry into stable, family-level client disclosure. */
export function semgrepTaintNotAssessedFindings(execution: SemgrepExecutionOutcomeReceipt): Finding[] {
  return execution.families
    .filter((family) => family.taintCoverage === "not-assessed")
    .map((family) => {
      if (family.loadedTaintRuleIds.length === 0) throw new Error(`${family.id}: taint NotAssessed receipt has no loaded taint-mode candidates`);
      const scanned = family.attempts[0]!.scanned;
      // The shared command does not say which files each family read, and this family's own file list is incomplete or empty.
      const scope = family.status !== "succeeded" && family.verification === "single"
        ? "not established for this family, because Harvey's own list of its files does not cover every file its rules can run on"
        : `${scanned.length} scanned path(s), exact scope SHA-256 ${sha256(stable(scanned))}`;
      const timeoutCensus = family.attempts.map((attempt) => {
        const census = attempt.diagnosticCensus;
        return `attempt ${attempt.attempt}: ${census.fixpointTimeoutRecords.length} raw fixpoint record(s) across ${census.fixpointTimeoutPaths.length} unique path(s) [${census.fixpointTimeoutPaths.join(", ") || "none"}]`;
      }).join("; ");
      return {
        id: `SEM-TAINT-NA-${family.id}`,
        title: `Semgrep taint coverage was not fully assessed for ${family.id}`,
        severity: "Info",
        confidence: "N/A",
        category: "Coverage",
        taxonomy: "Next.js/web footgun — coverage not assessed",
        // Emitted only for a family whose taint receipt is not-assessed: taint rules did not complete (GitLab#3042).
        coverageClass: "core-not-run",
        location: "(repo-wide)",
        status: "Open",
        evidence: `Semgrep reported fixpoint timeout telemetry while running family ${family.id}: ${timeoutCensus}. One or more taint rules in this family did not complete. Bound candidate taint rule IDs (not assertions that each timed out): ${family.loadedTaintRuleIds.join(", ")}; exact rule attribution is unavailable. Examined scope: ${scope}. Emitted findings remain valid; absence of additional taint matches is not clearance.`,
        impact: "Taint-mode analysis was incomplete for at least one bound rule in this family, so this run cannot clear the family merely because no additional matches were emitted.",
        fix: `Re-run the same pinned family until it reports no fixpoint timeout telemetry; then confirm the strict finding, diagnostic, path, rule, argv, and topology receipts still match.`,
        okWhen: `A same-input run of family ${family.id} reports no fixpoint timeout telemetry and all strict semantic receipts remain valid.`,
        notOkWhen: "Any fixpoint timeout telemetry remains, or a strict semantic receipt changes.",
        value: 1,
        ease: 4,
        safety: 5,
        mechanical: true,
      } satisfies Finding;
    });
}

/** #1394: one counted row for every pinned special-case registry rule excluded from this pass. */
export function semgrepPinnedRuleExclusionFindings(exclusions: readonly SemgrepPinnedRuleExclusion[]): Finding[] {
  if (exclusions.length === 0) return [];
  const rows = exclusions.map((row) => `${row.ruleId} (family ${row.family}, packs ${row.packs.join(", ")}): admitted semantic SHA-256 ${row.admittedSemanticSha256.join(" or ")}, observed ${row.observedSemanticSha256}`);
  return [{
    id: "SEM-PIN-00",
    title: `${exclusions.length} pinned Semgrep registry rule${exclusions.length === 1 ? " was" : "s were"} excluded because the upstream rule changed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Next.js/web footgun — coverage not assessed",
    // Emitted only for a pinned rule that was excluded and not run (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The fetched registry carries a semantic object for these pinned rules that Harvey has not measured, so they were not run against any file on this pass: ${rows.join("; ")}. This row speaks only for the excluded rule(s); it is not a statement that the rest of the Semgrep pass completed — any other family that did not complete is disclosed in its own row.`,
    impact: "No finding from the excluded rule(s) means the rule was not run, not that the code is clean for the class it covers.",
    fix: "Re-measure paired cold -j 1 determinism for the observed rule object with src/cli/semgrep-pin-admission.ts (procedure above DIRECT_RESPONSE_WRITE_ADMITTED_SEMANTIC_SHA256 in src/scan/semgrep.ts); if it exits 0, add the printed SHA-256 to that admitted set and re-run the scan.",
    okWhen: "The observed semantic SHA-256 of each pinned rule is in its admitted set, so the rule runs in its paired singleton family.",
    notOkWhen: "A pinned rule's observed semantic SHA-256 is outside its admitted set.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}

/**
 * Whether the family's rules loaded and the command that ran it scanned paths. A family run in its own command reads that
 * command's output from its receipt. A family run in the shared monolithic command (verification "single") has only the
 * paths attributable to it in its receipt, so the shared command's own count is passed in (`monolithicScanned`).
 */
const familyExaminedOutput = (family: SemgrepFamilyAssessmentReceipt, monolithicScanned: number | undefined): boolean => {
  if (family.loadedRuleIds.length === 0) return false;
  if (monolithicScanned !== undefined && family.verification === "single") return monolithicScanned > 0;
  // GitLab#3769: only a scanned path shows the command read a file. A file Semgrep passed over for its size is named as
  // skipped by a command that scanned nothing, and is no evidence that the family ran.
  return (family.attempts ?? []).some((attempt) => attempt.scanned.length > 0);
};

/** Surface every family that did not produce an examined execution receipt. */
export function semgrepApplicabilityFindings(execution: SemgrepExecutionOutcomeReceipt, monolithicScanned?: number): Finding[] {
  const assessments = execution.families.filter((family) => family.status !== "succeeded") as SemgrepFamilyAssessmentReceipt[];
  return assessments.map((family) => {
      const population = family.applicability.population;
      const shown = population.candidatePaths.slice(0, 25);
      const identity = `${family.id.replace(/[^A-Za-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").toUpperCase()}-${sha256(family.id).slice(0, 8).toUpperCase()}`;
      if (family.status === "not-applicable") {
        // Operator ruling 2026-12-19, corrected (GitLab#3165, review 181-R2-2): a family that owns no rule of its own (each rule it
        // carries is owned by the family of the lowest-ordinal pack that carries it, so the React and Next.js packs' rules run under
        // the TypeScript pack) is a method note naming where its rules run; a family that owns rules and finds no candidate file is
        // not applicable to the target. The owning family is read from the families' own ownership lists, never guessed.
        const carried = new Set(family.excludedRuleIds ?? []);
        if (population.ownedRuleIds.length === 0) {
          const owners = execution.families.filter((other) => other.id !== family.id && (other.ownedRuleIds ?? []).some((ruleId) => carried.has(ruleId))).map((other) => other.id).sort();
          const runUnder = owners.length > 0 ? `the ${owners.length === 1 ? "family" : "families"} ${owners.join(", ")}` : "the families that own them";
          // A pack that loaded with no rule at all carries none to run elsewhere, and says so rather than naming an owner.
          const reason = carried.size === 0
            ? `Family ${family.id} owns no rules of its own: the pack as loaded for this run carries no rule, so the family runs nothing and has nothing to run under another family.`
            : `Family ${family.id} owns no rules of its own: each rule it carries is owned by another family of the run (a registry rule by the family of the lowest-ordinal pack that carries it), and runs under ${runUnder}.`;
          return {
            id: `SEM-APPLICABILITY-NA-${identity}`,
            coverageClass: "method-limit",
            title: carried.size === 0 ? `Semgrep family ${family.id} owns no rules of its own; its pack carries none` : `Semgrep family ${family.id} owns no rules of its own; its rules run under ${runUnder}`,
            severity: "Info",
            confidence: "N/A",
            category: "Coverage",
            taxonomy: "Next.js/web footgun — not applicable",
            location: "(repo-wide)",
            status: "Open",
            assessment: { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "current", reason },
            evidence: `${reason} ${carried.size} carried rule(s) ${carried.size === 1 ? "is" : "are"} owned elsewhere; with no rule of its own the independent selection policy ${population.policy} has no rule language to select files for, and enumerated zero candidates. Population SHA-256 ${population.sha256}; config SHA-256 ${population.configSha256}. Provenance: the families' rule ownership lists and the owned Semgrep config digest.`,
            impact: carried.size === 0
              ? "This family runs no rule and reports nothing; no rule of this pack's set is left to any other family either."
              : "This family runs no rule of its own, so it reports nothing itself: the findings of the rules it carries are reported by the family that owns them.",
            fix: carried.size === 0 ? "None: the pack carries no rule on this run." : "None: the rules this family carries run, and their findings are reported, under the family that owns them.",
            okWhen: carried.size === 0 ? "The pack carries no rule." : `Every rule this family carries is owned by a family that ran (${runUnder}).`,
            notOkWhen: "A rule this family carries is owned by no family of the run.",
            value: 1, ease: 5, safety: 5, mechanical: true,
          } satisfies Finding;
        }
        const reason = `Independent rule-language selection found no applicable target files for family ${family.id}.`;
        const provenance = "Owned Semgrep config digest and independently enumerated target candidate paths.";
        const falsifier = "Add an admitted target-language file or change the owned rule-language population, then rerun.";
        return {
          id: `SEM-APPLICABILITY-NA-${identity}`,
          // The family owns rules and no target file is in their languages: the layer is absent from the target (operator ruling
          // 2026-12-19, GitLab#3165).
          coverageClass: "not-applicable",
          title: `Semgrep family ${family.id} had no applicable target files`,
          severity: "Info",
          confidence: "N/A",
          category: "Coverage",
          taxonomy: "Next.js/web footgun — not applicable",
          location: "(repo-wide)",
          status: "Open",
          assessment: { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "current", reason },
          evidence: `${reason} Independent selection policy ${population.policy} enumerated zero candidates for ${population.ownedRuleIds.length} owned rule(s). Population SHA-256 ${population.sha256}; config SHA-256 ${population.configSha256}. Provenance: ${provenance}.`,
          impact: "This family made no clean or vulnerable claim because the target contained no file admitted by its bound rule-language population.",
          fix: falsifier,
          okWhen: falsifier,
          notOkWhen: "The target gains an admitted file while this row still reports no applicable target file.",
          value: 1, ease: 5, safety: 5, mechanical: true,
        } satisfies Finding;
      }
      if (family.applicability.status !== "not-assessed") throw new Error(`${family.id}: not-assessed family lacks a matching applicability receipt`);
      const unresolved = family.applicability;
      const ran = unresolved.evidence === "selection-semantics-unresolved" && familyExaminedOutput(family, monolithicScanned);
      const selectors = population.unresolvedLanguages.length > 0 ? population.unresolvedLanguages.join(", ") : "its rules";
      return {
        id: `SEM-APPLICABILITY-UNRESOLVED-${identity}`,
        // The class follows what the run measured, not the status word (GitLab #3037). An unresolved language selection
        // is a gap in Harvey's own language table (GitLab#3049): when the family's owned rules loaded and the command that
        // ran it scanned paths, the notice states a method limit, whether or not the family found anything. When its rules
        // did not load, the command scanned nothing, or the engine returned nothing for candidates, the step did not run.
        // GitLab#3165: the title and impact say the same thing as the class, so a method note never reads "not assessed".
        coverageClass: ran ? "method-limit" : "core-not-run",
        title: ran
          ? `Semgrep family ${family.id} ran; Harvey's language table does not resolve its selector(s) ${selectors}`
          : `Semgrep family ${family.id} applicability was not assessed`,
        severity: "Info",
        confidence: "N/A",
        category: "Coverage",
        taxonomy: "Next.js/web footgun — coverage not assessed",
        location: "(repo-wide)",
        status: "Open",
        assessment: { disposition: "inventory", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "current", reason: unresolved.reason },
        evidence: `${unresolved.reason} Independent selection policy ${population.policy} identified ${population.candidatePaths.length} candidate path(s) for ${population.ownedRuleIds.length} owned rule(s)${population.unresolvedLanguages.length > 0 ? ` with unresolved language selector(s): ${population.unresolvedLanguages.join(", ")}` : ""}. Candidate paths: ${shown.join(", ") || "none"}${population.candidatePaths.length > shown.length ? `, and ${population.candidatePaths.length - shown.length} more` : ""}. Population SHA-256 ${population.sha256}; config SHA-256 ${population.configSha256}. Provenance: ${unresolved.provenance.join("; ")}.`,
        impact: ran
          ? `The family's owned rules loaded and its command scanned files, so the findings it reports stand. Harvey's own language table does not resolve the selector(s) ${selectors}, so it does not independently confirm that the command scanned every candidate file those rules apply to: the absence of a finding from this family is a statement about the files it scanned, not a clean result for every candidate path listed.`
          : "No successful execution receipt exists for this family, so absence of its findings cannot be read as a clean result.",
        fix: unresolved.falsifier,
        okWhen: unresolved.falsifier,
        notOkWhen: "The same population still lacks a successful examined receipt.",
        value: 1, ease: 4, safety: 5, mechanical: true,
      } satisfies Finding;
  });
}

// #1012 — the fix pipeline's detector re-run replays ONE finding's rule against ONE fixed file
// (src/fix/detector-rerun.ts). These are the harvey-* rule ids that CAN be replayed offline — read
// from the rule files themselves, so a renamed or deleted rule stops resolving (a rule that no
// longer exists would otherwise "not fire" and read as a fixed bug). A `p/*` REGISTRY-pack rule is a
// separate path (runRegistrySnapshotOnFile below): since #1365 it replays the original scan's recorded
// rule-pack bytes rather than a live fetch, because an unchanged rule id does not prove unchanged rules.
export function harveyRuleIds(): Set<string> {
  const ids = new Set<string>();
  for (const file of readNamesSafe(CUSTOM_RULES)) {
    if (!file.endsWith(".yml")) continue;
    for (const m of readFileSync(join(CUSTOM_RULES, file), "utf8").matchAll(/^\s*-\s*id:\s*(harvey-[\w-]+)\s*$/gm)) {
      ids.add(m[1] as string);
    }
  }
  return ids;
}

// Run the custom rules against a single file. A per-path semgrep error (unparseable source, missing
// scanning root) is returned as `failure`, NOT as an empty result set: semgrep exits 0 having scanned
// nothing, and "no match on a file the rules never evaluated" must never be read as "clean".
//
// #1021: the scan is ROOTED at the target dir and narrowed to the one file with --include, rather
// than pointed straight at the file. A rule's own `paths:` filter is matched against the path
// RELATIVE TO THE SCANNING ROOT, so with the file itself as the root that path collapses to a bare
// basename and every path-filtered rule (auth.yml's harvey-authed-no-role-check, silent-failure.yml's
// harvey-void-async) silently matched nothing — a false clean, which computeGreen would have read as
// a fixed bug. `paths.scanned` is then checked so the narrowing itself can't reintroduce the same
// silence: a file the run never reached is a failure, not a clean detector.
//
// GitLab #2422: the scan is rooted at a copy of that one file (singleFileScanRoot), at the same relative path and with
// the ignore files on its way, never at the client's checkout, where Semgrep's own git ran the checkout's configured
// commands. The returned result names the target's paths again, as it did when the scan was rooted there. The copy holds
// only that file, so nothing narrows the run any more: --include is a pattern to Semgrep, and a Next.js dynamic segment
// (`app/[id]/route.ts`) matched nothing, so every finding there was unverifiable (defect review 403-R1-2).
export async function runSemgrepOnFile(absFile: string, root: string): Promise<{ result: SemgrepOutput; failure?: string }> {
  const rel = relative(root, absFile);
  const copy = singleFileScanRoot(absFile, root);
  if ("failure" in copy) return { result: {}, failure: copy.failure };
  try {
    // #1664: same completeness classification as runSemgrep — a non-zero exit or a signal means the
    // run did not complete (see execSemgrep's measurement), and its partial output must not feed the
    // pathError/paths.scanned checks below as if it were a finished scan.
    const run = await execSemgrepAsync(["--config", CUSTOM_RULES, "--exclude", "node_modules", "--json", "--quiet", copy.root]);
    if ("failure" in run) return { result: {}, failure: run.failure };
    const parsed = parseEnvelope(run.out);
    if (parsed.failure) return { result: {}, failure: parsed.failure };
    const result = replaceRoot(parsed.result, copy.root, resolve(root));
    const pathError = (parsed.result.errors ?? []).find((e) => e.path === copy.file);
    if (pathError) return { result, failure: `semgrep could not scan the file: ${pathError.message ?? pathError.type ?? "unknown error"}` };
    if (!(parsed.result.paths?.scanned ?? []).includes(copy.file)) {
      return { result, failure: `semgrep did not scan ${rel} under ${root} (ignored by .semgrepignore, or an unrecognised extension)` };
    }
    return { result };
  } finally {
    copy.cleanup();
  }
}

// #1365: WHY a snapshot replay did not produce a usable scan of the file, as a closed set rather
// than only prose — the fix receipt records it for each side so a failed side stays distinguishable
// (semgrep never completed vs. it completed but could not parse the source vs. it never reached it).
export type RegistrySnapshotFailureKind = "semgrep-run-incomplete" | "envelope-unparseable" | "file-unparseable" | "file-not-scanned";

export interface RegistrySnapshotFileRun {
  result: SemgrepOutput;
  /** Rule ids the snapshot's own YAML defines — known offline, independent of what fired. */
  snapshotRuleIds: Set<string>;
  semgrepVersion: string;
  failure?: string;
  failureKind?: RegistrySnapshotFailureKind;
}

// #1365: the fix-verification replay of a registry rule runs the ORIGINAL scan's recorded rule-pack
// bytes, never a fresh `p/*` fetch. Same completeness classification as runSemgrepOnFile.
export async function runRegistrySnapshotOnFile(absFile: string, root: string, configFiles: readonly string[]): Promise<RegistrySnapshotFileRun> {
  const snapshotRuleIds = new Set(configFiles.flatMap((path) => {
    const rules = (parseYaml(readFileSync(path, "utf8")) as { rules?: Array<{ id?: unknown }> } | null)?.rules ?? [];
    return rules.flatMap((rule) => (typeof rule.id === "string" ? [rule.id] : []));
  }));
  const failed = (result: SemgrepOutput, semgrepVersion: string, failureKind: RegistrySnapshotFailureKind, failure: string): RegistrySnapshotFileRun =>
    ({ result, snapshotRuleIds, semgrepVersion, failure, failureKind });
  const version = await execSemgrepAsync(["--version", "--disable-version-check"], 1);
  if ("failure" in version) return failed({}, "unknown", "semgrep-run-incomplete", version.failure);
  const semgrepVersion = version.out.trim();
  const rel = relative(root, absFile);
  const configArgs = configFiles.flatMap((path) => ["--config", path]);
  // GitLab #2422: rooted at a copy of the one file, as runSemgrepOnFile is.
  const copy = singleFileScanRoot(absFile, root);
  if ("failure" in copy) return failed({}, semgrepVersion, "file-not-scanned", copy.failure);
  try {
    const run = await execSemgrepAsync([...configArgs, "--metrics=off", "--disable-version-check", "--exclude", "node_modules", "--json", "--quiet", copy.root]);
    if ("failure" in run) return failed({}, semgrepVersion, "semgrep-run-incomplete", run.failure);
    const parsed = parseEnvelope(run.out);
    if (parsed.failure) return failed({}, semgrepVersion, "envelope-unparseable", parsed.failure);
    const result = replaceRoot(parsed.result, copy.root, resolve(root));
    const pathError = (parsed.result.errors ?? []).find((e) => e.path === copy.file);
    if (pathError) return failed(result, semgrepVersion, "file-unparseable", `semgrep could not scan the file: ${pathError.message ?? pathError.type ?? "unknown error"}`);
    if (!(parsed.result.paths?.scanned ?? []).includes(copy.file)) {
      return failed(result, semgrepVersion, "file-not-scanned", `semgrep did not scan ${rel} under ${root} (ignored by .semgrepignore, or an unrecognised extension)`);
    }
    return { result, snapshotRuleIds, semgrepVersion };
  } finally {
    copy.cleanup();
  }
}

// Same disclosure contract as DEP-OSV-00/SEC-TH-GH-00/SEC-BUNDLE-00: a visible not-assessed row,
// never a silent skip — a missing semgrep binary must not read as "zero footguns found". #1664
// widened it from "binary missing" to any run that did not COMPLETE (a semgrep-core crash returning
// exit -10 used to reach the deliverable as a zero-finding clean scan); the reason names the
// observed exit code or signal, and the whole footgun pass is what was not scanned — partial output
// from a crashed run is discarded rather than delivered as if it covered the tree.
export function semgrepUnavailableFinding(reason: string): Finding {
  return {
    id: "SEM-00",
    title: "Semgrep footgun scan did not run to completion",
    severity: "Info",
    confidence: "N/A",
    category: "Next.js/web footgun",
    taxonomy: "Next.js/web footgun — coverage not assessed",
    // The Semgrep pass did not run to completion; never a method limit (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Semgrep failed to run: ${clientFailureText(reason)}. No file in this tree was semgrep-scanned on this pass.`,
    impact: "Semgrep footgun coverage for this engagement is incomplete for this pass — a disclosed coverage gap, not a finding of zero footguns.",
    fix: "Install semgrep on the scanning machine (see this file's header) — or, if the evidence names an exit code or signal, investigate the crash — and re-run the scan.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}
