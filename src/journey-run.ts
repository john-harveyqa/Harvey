// M8 Journey Coverage — run orchestration (GitLab #1159).
//
// Plan -> admit -> run each admitted task serially in its own process group -> retain complete
// framework output, the machine report and the framework's own artifacts -> bind results back to
// the discovery identities -> close the artifact over every suite/project/test exactly once. One
// task's failure never cancels a sibling; the aggregate is computed only after every task settled.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { readEntriesSafe, statSafe } from "./fs-walk.js";
import { admitJourneyTasks, type JourneyAdmittedTask, type JourneyAuthorizationInput } from "./journey-run-admission.js";
import { renderCapturedStream, spawnBoundedJourneyTask, type BoundedSpawnObservation } from "./journey-run-exec.js";
import { planJourneyRun } from "./journey-run-plan.js";
import { executionProfileFor } from "./journey-run-registry.js";
import { buildHealthRows, classifyTask, flattenPlaywrightReport, parseFrameworkReport, quotedFromReport, redactJsonReport, reportOutputDirs, reportRepetitionAndRetries, type ParsedTaskReport, type PlaywrightJsonReport } from "./journey-run-report.js";
import {
  serializeJourneyRunArtifactV1,
  sha256Text,
  type JourneyHealthState,
  type JourneyRunArtifactFile,
  type JourneyRunArtifactV1,
  type JourneyRunLimitsV1,
  type JourneyRunPlanV1,
  type JourneyRunReason,
  type JourneyRunTaskPlanV1,
  type JourneyRunTaskV1,
  type JourneyTaskExecution,
} from "./journey-run-schema.js";
import type { JourneyInventoryV2 } from "./journey-schema.js";
import { createCommandExecutionReceipt, type CommandExecutionReceipt } from "./producer-execution-receipt.js";
import { hideQuotedValuesJoined, redactSecrets, redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import type { TerminalRedactor } from "./terminal-controls.js";

interface JourneyRunOptions {
  inventory: JourneyInventoryV2;
  /** The exact inventory bytes; the authorization binds to their sha256. */
  inventoryText: string;
  root: string;
  outDir: string;
  authorization: JourneyAuthorizationInput;
  environment: Readonly<Record<string, string | undefined>>;
  repeatEach: number;
  shuffleSeed?: number;
  timeoutMs: number;
  killGraceMs?: number;
  /** Override the retained-artifact budgets; the defaults are the operating limits, the override exists so tests can cross them. */
  artifactBudgets?: { bytes?: number; files?: number };
}

interface JourneyRunResult {
  plan: JourneyRunPlanV1;
  artifact: JourneyRunArtifactV1;
  artifactPath: string;
  planPath: string;
}

const DEFAULT_LIMITS = { killGraceMs: 2_000, outputRetainBytes: 16 * 1024 * 1024, artifactByteBudget: 64 * 1024 * 1024, artifactFileBudget: 2_000, reportReadBytes: 64 * 1024 * 1024 } as const;
const CONTAINMENT: JourneyRunArtifactV1["containment"] = {
  kind: "native-process-group",
  descendantOwnership: "unproven",
  networkEnforcement: "declared-origin-admission-only",
  sourceTree: "in-place",
  reason: "Tasks run as detached native process groups inside the target's own checkout: Harvey signals the group it owns, admits only declared loopback or operator-reviewed origins before spawning, and does not observe descendants that re-parent or requests the suite makes at runtime.",
  falsifier: "grep -q 'docker-pid-namespace' src/journey-run.ts",
};

const SUITE_PRIORITY: readonly JourneyHealthState[] = ["crashed", "timed-out", "failing", "flaky", "passing", "not-assessed", "present-unrun"];

function worstSuiteHealth(states: readonly JourneyHealthState[]): JourneyHealthState | undefined {
  return SUITE_PRIORITY.find((state) => states.includes(state));
}

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
}

function sha256Bytes(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function healthFromAdmission(task: JourneyAdmittedTask): { health: JourneyHealthState; reason: JourneyRunReason } {
  const reason: JourneyRunReason = { reasonCode: task.admission.reasonCode, reason: task.admission.reason, falsifier: task.admission.falsifier };
  return { health: task.admission.reasonCode === "dependencies-not-installed" ? "present-unrun" : "not-assessed", reason };
}

const TEXT_ARTIFACT = /\.(?:md|txt|json|log|html|xml|csv|yaml|yml)$/i;

// An output folder is read when it is inside the checkout (an adapter Harvey gives no output folder) or inside the
// Harvey-owned folder the framework was told to write to (GitLab #2497); a folder anywhere else is not copied.
function collectArtifacts(root: string, outputDirs: readonly string[], ownedOutputDir: string, taskDir: string, limits: Pick<JourneyRunLimitsV1, "artifactByteBudget" | "artifactFileBudget">, redact: (text: string) => string): JourneyTaskExecution["artifacts"] {
  const files: JourneyRunArtifactFile[] = [];
  let totalBytes = 0;
  let truncated = false;
  const copyRoot = join(taskDir, "artifacts");
  const realRoot = realpathSync.native(root);
  let realOwned: string | undefined;
  try { realOwned = realpathSync.native(ownedOutputDir); } catch { realOwned = undefined; }
  for (const dir of outputDirs) {
    let physical: string;
    try { physical = realpathSync.native(dir); } catch { continue; }
    const base = within(realRoot, physical) ? realRoot : realOwned !== undefined && within(realOwned, physical) ? realpathSync.native(taskDir) : undefined;
    if (base === undefined) { truncated = true; continue; }
    const walk = (directory: string): void => {
      for (const entry of readEntriesSafe(directory).entries.sort((a, b) => a.name.localeCompare(b.name))) {
        if (files.length >= limits.artifactFileBudget) { truncated = true; return; }
        if (entry.isDirectory) { walk(entry.path); continue; }
        const stat = statSafe(entry.path);
        if (!stat) continue;
        const size = stat.size;
        const copy = totalBytes + size <= limits.artifactByteBudget;
        const rel = relative(physical, entry.path);
        const destination = join(copyRoot, relative(base, physical), rel);
        // Text artifacts (error context, traces' metadata, reporter output) carry client test output
        // and are copied through the redactor; binaries are copied byte-for-byte. The digest covers
        // the retained copy, which is the file the deliverable can reach.
        let retained = readFileSync(entry.path);
        if (TEXT_ARTIFACT.test(entry.name)) retained = Buffer.from(redact(retained.toString("utf8")), "utf8");
        if (copy) {
          mkdirSync(dirname(destination), { recursive: true });
          if (TEXT_ARTIFACT.test(entry.name)) writeFileSync(destination, retained);
          else copyFileSync(entry.path, destination);
          totalBytes += retained.length;
        } else truncated = true;
        files.push({ path: copy ? relative(taskDir, destination) : entry.path, bytes: retained.length, sha256: sha256Bytes(retained), copied: copy });
      }
    };
    walk(physical);
  }
  return { outputDirs: [...outputDirs], files, truncated, totalBytes };
}

function removeRawOutput(dir: string): JourneyRunTaskV1["rawOutputLeft"] {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    return undefined;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "error";
    return { path: dir, reason: `Harvey could not remove the framework's raw output folder (${code}); it was left at this path and may hold unredacted test output. Delete it once nothing is writing there.` };
  }
}

function orderEvidence(tests: string[]): NonNullable<JourneyTaskExecution["order"]> {
  return tests.length > 0
    ? { source: "verbose-reporter-stdout", tests }
    : { source: "unavailable", tests: [], reason: "A shuffle was requested but the retained stdout held no test completion lines, so the order the run used is not observed." };
}

function receiptOutcome(observation: BoundedSpawnObservation): CommandExecutionReceipt["outcome"] {
  switch (observation.state) {
    case "exited": return { state: "exited", exitCode: observation.exitCode ?? 0, signal: null };
    case "signaled": return { state: "signaled", exitCode: null, signal: observation.signal ?? "SIGTERM" };
    case "timed-out": return { state: "timed-out", exitCode: null, signal: observation.signal, errorCode: "ETIMEDOUT", ...(observation.signal === null && observation.exitCode !== null ? { observedExitCode: observation.exitCode } : {}) };
    default: return { state: "spawn-failed", exitCode: null, signal: null, errorCode: observation.errorCode ?? "ESPAWN" };
  }
}

export async function executeJourneyRun(options: JourneyRunOptions): Promise<JourneyRunResult> {
  const startedAt = new Date().toISOString();
  const started = performance.now();
  const root = realpathSync.native(options.root);
  const outDir = resolve(options.outDir);
  mkdirSync(join(outDir, "tasks"), { recursive: true });
  const plan = planJourneyRun(options.inventory, { root, repeatEach: options.repeatEach, ...(options.shuffleSeed !== undefined ? { shuffleSeed: options.shuffleSeed } : {}) });
  const inventorySha256 = sha256Text(options.inventoryText);
  const taskDirs = new Map<string, string>();
  const taskDirFor = (task: JourneyRunTaskPlanV1): string => {
    const existing = taskDirs.get(task.id);
    if (existing) return existing;
    const dir = join(outDir, "tasks", `${String(taskDirs.size + 1).padStart(2, "0")}-${task.id.slice("journey-task:".length, "journey-task:".length + 12)}`);
    taskDirs.set(task.id, dir);
    return dir;
  };
  const admission = admitJourneyTasks({ plan, inventorySha256, authorization: options.authorization, environment: options.environment, root, taskDirFor });
  const limits: JourneyRunLimitsV1 = {
    timeoutMs: options.authorization.status === "bound" && options.authorization.value.timeoutMs ? options.authorization.value.timeoutMs : options.timeoutMs,
    killGraceMs: options.killGraceMs ?? DEFAULT_LIMITS.killGraceMs,
    outputRetainBytes: DEFAULT_LIMITS.outputRetainBytes,
    artifactByteBudget: options.artifactBudgets?.bytes ?? DEFAULT_LIMITS.artifactByteBudget,
    artifactFileBudget: options.artifactBudgets?.files ?? DEFAULT_LIMITS.artifactFileBudget,
    concurrency: 1,
  };
  // GitLab #2495 (461-S2-1's rule): main's redaction (the quoted-value pass off), since the journey report cuts what it
  // returns (`.slice(0, 512)`, `.slice(0, 300)`) and a cut on a redaction that hides more is made at another place.
  const redact = (text: string): string => redactSecretsWithoutQuotedValues(admission.secrets.redact(text));
  const later = (text: string): string => redactSecrets(admission.secrets.redact(text));
  const reportRedactor: TerminalRedactor = { redact, read: (text) => redactSecretsWithoutQuotedValues(admission.spelledSecrets.redact(text)), later: [later, (text) => hideQuotedValuesJoined(later(text))] };
  const parsedReports = new Map<string, ParsedTaskReport>();
  const tasks: JourneyRunTaskV1[] = [];

  for (const admitted of admission.tasks) {
    const base: Omit<JourneyRunTaskV1, "health" | "healthReason" | "execution"> = { ...admitted.task, origins: admitted.origins, admission: admitted.admission };
    if (!admitted.request) {
      const { health, reason } = healthFromAdmission(admitted);
      tasks.push({ ...base, execution: null, health, healthReason: reason });
      continue;
    }
    const taskDir = taskDirFor(admitted.task);
    mkdirSync(join(taskDir, "tmp"), { recursive: true });
    try {
      const observation = await spawnBoundedJourneyTask(admitted.request, { timeoutMs: limits.timeoutMs, killGraceMs: limits.killGraceMs, retainBytes: limits.outputRetainBytes });
      const stdoutLog = join(taskDir, "stdout.log");
      const stderrLog = join(taskDir, "stderr.log");
      const stdoutText = redact(renderCapturedStream(observation.stdout).toString("utf8"));
      const stderrText = redact(renderCapturedStream(observation.stderr).toString("utf8"));
      writeFileSync(stdoutLog, stdoutText);
      writeFileSync(stderrLog, stderrText);
      let report: JourneyTaskExecution["report"] = { status: "not-expected", path: null, bytes: null, sha256: null };
      let parsed: PlaywrightJsonReport | undefined;
      let classificationReport: Parameters<typeof classifyTask>[0]["report"] = { status: "not-expected" };
      if (admitted.request.reportPath) {
        const path = admitted.request.reportPath;
        if (!existsSync(path)) { report = { status: "absent", path, bytes: null, sha256: null }; classificationReport = { status: "absent" }; }
        else {
          let bytes = readFileSync(path);
          if (bytes.length > DEFAULT_LIMITS.reportReadBytes) {
            report = { status: "unreadable", path, bytes: bytes.length, sha256: sha256Bytes(bytes), problem: `report exceeds ${DEFAULT_LIMITS.reportReadBytes} bytes` };
            classificationReport = { status: "unreadable", problem: report.problem! };
          } else {
            // The framework wrote the report with raw test stdout/stderr inside; retain it redacted.
            const written = bytes.toString("utf8");
            const redactedReport = redactJsonReport(written, reportRedactor);
            if (redactedReport !== written) { bytes = Buffer.from(redactedReport, "utf8"); writeFileSync(path, bytes); }
            // What is read from it is redacted once and left at the length that gives it: each part a row or a reason quotes
            // goes through reportRedactor where it is cut.
            const kind = admitted.task.report.kind;
            const result = kind === "none" ? { ok: false as const, problem: "no report parser is bound for this task" } : parseFrameworkReport(kind, redactJsonReport(written, redact), root);
            if (result.ok) { parsed = result.report; report = { status: "parsed", path, bytes: bytes.length, sha256: sha256Bytes(bytes) }; classificationReport = { status: "parsed", value: parsed }; }
            else {
              const problem = quotedFromReport(result.problem, reportRedactor);
              report = { status: "unreadable", path, bytes: bytes.length, sha256: sha256Bytes(bytes), problem };
              classificationReport = { status: "unreadable", problem };
            }
          }
        }
      }
      const readOrder = admitted.task.shuffle.mechanism === "sequence-shuffle" ? executionProfileFor(admitted.task.adapterId).executionOrder : undefined;
      const artifacts = collectArtifacts(root, parsed ? reportOutputDirs(parsed) : [], admitted.request.outputDir, taskDir, limits, redact);
      const receipt = createCommandExecutionReceipt({
        invocationId: `${admitted.task.id}:1`,
        command: { executable: admitted.request.bin, argv: [...admitted.request.args], cwd: admitted.request.cwd },
        target: { identity: `journey task ${admitted.task.id}`, value: { suiteIds: admitted.task.suiteIds, cwd: admitted.task.cwd, inventorySha256 } },
        toolchain: [{ name: "node", version: process.version }, ...admitted.task.dependencies.packages.map((pkg) => ({ name: pkg.name, version: pkg.version ?? "unknown" }))],
        configuration: { identity: "journey run plan", value: { harveyArgs: admitted.task.harveyArgs, repetition: admitted.task.repetition, shuffle: admitted.task.shuffle, limits } },
        startedAt: observation.startedAt,
        finishedAt: observation.endedAt,
        outcome: receiptOutcome(observation),
        timeoutPolicy: { timeoutMs: limits.timeoutMs, killSignal: "SIGTERM" },
        stdout: observation.stdout.head,
        stderr: observation.stderr.head,
        outputCompleteness: { stdout: observation.stdout.truncated ? "truncated" : "complete", stderr: observation.stderr.truncated ? "truncated" : "complete" },
        artifacts: [
          ...(report.path && report.status !== "absent" ? [{ role: "report" as const, path: report.path }] : []),
          { role: "stdout" as const, path: stdoutLog },
          { role: "stderr" as const, path: stderrLog },
        ],
      });
      const classification = classifyTask({
        task: { ...base, execution: null, health: "not-assessed", healthReason: null },
        state: observation.state, exitCode: observation.exitCode, signal: observation.signal, ...(observation.errorCode ? { errorCode: observation.errorCode } : {}),
        outputText: `${stdoutText}\n${stderrText}`, report: classificationReport, timeoutMs: limits.timeoutMs, redact: reportRedactor,
      });
      const execution: JourneyTaskExecution = {
        receipt,
        state: observation.state,
        exitCode: observation.exitCode,
        signal: observation.signal,
        startedAt: observation.startedAt,
        firstByteAt: observation.firstByteAt,
        endedAt: observation.endedAt,
        durationMs: observation.durationMs,
        fromFirstByteMs: observation.fromFirstByteMs,
        termination: observation.termination,
        logs: { stdout: relative(taskDir, stdoutLog), stderr: relative(taskDir, stderrLog), stdoutTruncated: observation.stdout.truncated, stderrTruncated: observation.stderr.truncated },
        report,
        artifacts,
        classification: { evidence: classification.evidence, matched: classification.matched },
        ...(readOrder ? { order: orderEvidence(readOrder(stdoutText)) } : {}),
      };
      if (parsed && classification.health !== "crashed" && classification.health !== "timed-out" && classification.health !== "present-unrun") {
        parsedReports.set(admitted.task.id, { taskId: admitted.task.id, specs: flattenPlaywrightReport(parsed, root), ...reportRepetitionAndRetries(parsed) });
      }
      tasks.push({ ...base, execution, health: classification.health, healthReason: classification.reason });
    } catch (error) {
      tasks.push({
        ...base, execution: null, health: "crashed",
        healthReason: { reasonCode: "runner-error", reason: `Harvey's runner failed for this task: ${redact(error instanceof Error ? error.message : String(error)).slice(0, 300)}`, falsifier: "Rerun the task; the runner must settle with a receipt on success and failure alike." },
      });
    } finally {
      // The framework wrote its raw output into Harvey's own folder (GitLab #2497). collectArtifacts kept a copy of each file
      // within the budget, its text redacted and anything else (traces, screenshots, videos) byte for byte; the raw folder
      // holds unredacted text, so it is removed. A removal that fails (a folder the suite made read-only, a process still
      // writing) is recorded on this task, never thrown: one task's leftovers must not cost the run its other verdicts.
      const left = removeRawOutput(admitted.request.outputDir);
      if (left) {
        tasks[tasks.length - 1]!.rawOutputLeft = left;
        console.error(`⚠ journey task ${admitted.task.id}: ${left.reason}`);
      }
    }
  }

  const rows = buildHealthRows(options.inventory, tasks, parsedReports, reportRedactor);
  // A parsed report refines the task verdict through per-test binding; the suite rows carry it back.
  for (const task of tasks) {
    if (!parsedReports.has(task.id)) continue;
    const own = rows.suites.filter((row) => task.suiteIds.includes(row.id));
    const health = worstSuiteHealth(own.map((row) => row.health));
    if (!health) continue;
    task.health = health;
    task.healthReason = own.find((row) => row.health === health)?.reason ?? null;
  }
  const endedAt = new Date().toISOString();
  const artifact: JourneyRunArtifactV1 = {
    schemaVersion: 1,
    kind: "harvey-journey-run",
    startedAt, endedAt, durationMs: performance.now() - started,
    controller: { node: process.version, platform: process.platform, arch: process.arch },
    target: { root, packageManager: plan.tasks.find((task) => task.declared)?.declared?.bin ?? null },
    inventory: { sha256: inventorySha256, summary: options.inventory.summary },
    authorization: admission.authorization,
    limits,
    containment: CONTAINMENT,
    environment: admission.environment,
    tasks,
    suites: rows.suites,
    projects: rows.projects,
    tests: rows.tests,
    reportOnlyTests: rows.reportOnlyTests,
    conservation: rows.conservation,
    summary: {
      ...rows.summary,
      tasks: {
        planned: tasks.filter((task) => task.status === "planned").length,
        rejected: tasks.filter((task) => task.status === "rejected").length,
        admitted: tasks.filter((task) => task.admission.decision === "admitted").length,
        refused: tasks.filter((task) => task.admission.decision === "refused").length,
        executed: tasks.filter((task) => task.execution !== null).length,
      },
    },
  };
  const artifactJson = serializeJourneyRunArtifactV1(artifact, options.inventory);
  const artifactPath = join(outDir, "journey-run.json");
  const planPath = join(outDir, "plan.json");
  writeFileSync(planPath, `${JSON.stringify(plan, null, 2)}\n`);
  writeFileSync(join(outDir, "inventory.json"), options.inventoryText);
  writeFileSync(artifactPath, artifactJson);
  return { plan, artifact, artifactPath, planPath };
}
