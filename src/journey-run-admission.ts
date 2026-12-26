// M8 Journey Coverage — target and environment admission (GitLab #1159).
//
// Every refusal here happens BEFORE a process exists. The operator file carries names and reviewed
// effects only; values are read for approved names, registered with the redactor, and handed to the
// child through its environment — never through argv. A non-loopback origin is production-class or
// otherwise unauthorized until the operator admits that exact origin as reviewed non-production.
import { existsSync, realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, join, relative, sep } from "node:path";
import { validateReadinessEnvironmentNames } from "./audit-readiness-authority.js";
import type { JourneyRunAuthorizationStateV1, JourneyRunAuthorizationV1, JourneyRunOrigin, JourneyRunPlanV1, JourneyRunTaskPlanV1, JourneyTaskAdmission } from "./journey-run-schema.js";
import { normalizeOrigin } from "./journey-run-schema.js";
import { executionProfileFor, OUTPUT_DIR_PLACEHOLDER, REPORT_PATH_PLACEHOLDER } from "./journey-run-registry.js";
import { isWatchableSecret, SecretRegistry } from "./secret-argv.js";
import { heldSpellings } from "./terminal-controls.js";

export type JourneyAuthorizationInput =
  | { status: "bound"; value: JourneyRunAuthorizationV1; sha256: string }
  | { status: "absent" }
  | { status: "invalid"; problems: string[] };

export interface JourneyAdmissionOptions {
  plan: JourneyRunPlanV1;
  inventorySha256: string;
  authorization: JourneyAuthorizationInput;
  /** Only values whose names the operator approved are read from this object. */
  environment: Readonly<Record<string, string | undefined>>;
  /** Absolute target root. */
  root: string;
  /** Absolute per-task scratch directory; the child's TMPDIR and report file live under it. */
  taskDirFor: (task: JourneyRunTaskPlanV1) => string;
}

/** Never serialize this object: `env` carries approved values. The artifact records names only. */
export interface JourneySpawnRequest {
  readonly bin: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
  readonly reportPath: string | null;
  /** The Harvey-owned folder the framework writes its default output to instead of the checkout (GitLab #2497); read for artifacts, then removed. */
  readonly outputDir: string;
}

export interface JourneyAdmittedTask {
  task: JourneyRunTaskPlanV1;
  origins: JourneyRunOrigin[];
  admission: JourneyTaskAdmission;
  request: JourneySpawnRequest | null;
}

interface JourneyAdmissionResult {
  tasks: JourneyAdmittedTask[];
  secrets: SecretRegistry;
  /** `secrets` and each of its values without its own terminal controls, for reading a text that lost them. */
  spelledSecrets: SecretRegistry;
  authorization: JourneyRunAuthorizationStateV1;
  environment: { toolchainPath: string[]; passthroughNames: string[]; approvedNames: string[]; harveyNames: string[]; fixedNames: string[] };
}

/** Browser caches live under the controller's home; these names are forwarded verbatim when set. */
const PASSTHROUGH_NAMES = ["HOME", "PLAYWRIGHT_BROWSERS_PATH", "CYPRESS_CACHE_FOLDER", "XDG_CACHE_HOME"] as const;
const FIXED_NAMES = ["PATH", "TMPDIR", "TMP", "TEMP", "CI", "NO_COLOR", "FORCE_COLOR", "LANG", "LC_ALL", "npm_config_update_notifier"] as const;

function refusal(reasonCode: string, reason: string, falsifier: string, authority: JourneyTaskAdmission["authority"]): JourneyTaskAdmission {
  return { decision: "refused", reasonCode, reason, falsifier, authority };
}

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
}

function decideOrigins(
  origins: readonly JourneyRunOrigin[],
  admitted: readonly JourneyRunAuthorizationV1["admittedOrigins"][number][],
  approvedNames: readonly string[],
  values: Readonly<Record<string, string>>,
): { origins: JourneyRunOrigin[]; refusal: { reasonCode: string; reason: string; falsifier: string } | null } {
  const decided: JourneyRunOrigin[] = [];
  let first: { reasonCode: string; reason: string; falsifier: string } | null = null;
  const refuse = (row: JourneyRunOrigin, reasonCode: string, reason: string, falsifier: string): JourneyRunOrigin => {
    first ??= { reasonCode, reason, falsifier };
    return { ...row, decision: "refused", decisionReason: reason };
  };
  const admittedByOrigin = new Map(admitted.map((row) => [row.origin, row]));
  for (const row of origins) {
    if (row.classification === "loopback") { decided.push({ ...row, decision: "admitted", decisionReason: "loopback origins are local by construction" }); continue; }
    if (row.source.kind === "environment" && row.source.envName) {
      const name = row.source.envName;
      if (!approvedNames.includes(name) || !Object.hasOwn(values, name)) {
        decided.push(refuse(row, "origin-unresolved", `The base URL is read from ${name} at runtime and that name is not approved and present, so the target origin cannot be classified before the first request.`, `Approve ${name} in authorization.approvedEnvNames and export it, or declare a literal loopback base URL, then rerun.`));
        continue;
      }
      const resolved = normalizeOrigin(values[name]!);
      if (!resolved) {
        decided.push(refuse(row, "origin-unresolved", `${name} does not hold an absolute http(s) origin, so the target origin cannot be classified before the first request.`, `Set ${name} to an absolute http(s) URL, then rerun.`));
        continue;
      }
      if (resolved.classification === "loopback") { decided.push({ ...row, classification: "loopback", decision: "admitted", decisionReason: `${name} resolves to a loopback origin` }); continue; }
      const grant = admittedByOrigin.get(resolved.origin);
      if (grant) { decided.push({ ...row, origin: resolved.origin, classification: resolved.classification, decision: "admitted", decisionReason: `operator admitted this non-production origin (${grant.source})` }); continue; }
      decided.push(refuse({ ...row, classification: resolved.classification }, resolved.classification === "public" ? "origin-production-class" : "origin-unauthorized", `${name} resolves to a ${resolved.classification} origin that no operator review admitted as non-production; refused before the first request.`, `Add that exact origin to authorization.admittedOrigins with classification non-production and a review source, or point ${name} at a loopback origin, then rerun.`));
      continue;
    }
    if (row.classification === "unresolved" || row.origin === null) {
      decided.push(refuse(row, "origin-unresolved", `${row.source.path ?? "the config"} computes its base URL at runtime from a non-literal expression, so the target origin cannot be classified before the first request.`, "Declare the base URL as a string literal or route it through one approved environment name, rerun discovery, then rerun."));
      continue;
    }
    const grant = admittedByOrigin.get(row.origin);
    if (grant) { decided.push({ ...row, decision: "admitted", decisionReason: `operator admitted this non-production origin (${grant.source})` }); continue; }
    decided.push(refuse(row, row.classification === "public" ? "origin-production-class" : "origin-unauthorized", `${row.origin} (${row.source.kind} ${row.source.path ?? ""}${row.source.pointer ?? ""}) is a ${row.classification} origin that no operator review admitted as non-production; refused before the first request.`, `Add ${row.origin} to authorization.admittedOrigins with classification non-production and a review source, or change the declared URL to a loopback origin, then rerun.`));
  }
  return { origins: decided, refusal: first };
}

function authorizationState(input: JourneyAuthorizationInput, inventorySha256: string): JourneyRunAuthorizationStateV1 {
  if (input.status === "absent") return {
    status: "absent",
    reason: "No operator authorization file was supplied; every planned task is reported not-assessed and no target process was started.",
    falsifier: `Write a JourneyRunAuthorizationV1 file with inventorySha256 ${inventorySha256} and one taskAuthorization per suite, then rerun with --authorization <file>.`,
  };
  if (input.status === "invalid") return { status: "invalid", problems: input.problems, falsifier: "Correct the listed authorization problems and rerun with the same inventory." };
  return { status: "bound", sha256: input.sha256, taskAuthorizations: input.value.taskAuthorizations.length, admittedOrigins: input.value.admittedOrigins.length, approvedEnvNames: [...input.value.approvedEnvNames].sort() };
}

export function admitJourneyTasks(options: JourneyAdmissionOptions): JourneyAdmissionResult {
  const secrets = new SecretRegistry({ includeShortValues: true });
  const spelledSecrets = new SecretRegistry({ includeShortValues: true });
  const toolchainRaw = options.authorization.status === "bound" && options.authorization.value.toolchainPath
    ? options.authorization.value.toolchainPath
    : [dirname(process.execPath), "/usr/local/bin", "/usr/bin", "/bin"].join(delimiter);
  const toolchainDirs = [...new Set(toolchainRaw.split(delimiter).filter(Boolean))];
  const bound = options.authorization.status === "bound" ? options.authorization.value : null;
  let approvedNames: string[] = [];
  let authorization = authorizationState(options.authorization, options.inventorySha256);
  if (bound) {
    try { approvedNames = validateReadinessEnvironmentNames(bound.approvedEnvNames); }
    catch (error) {
      authorization = { status: "invalid", problems: [error instanceof Error ? error.message : String(error)], falsifier: "Approve only application environment names outside the reserved runtime/toolchain namespaces, then rerun." };
    }
    if (authorization.status === "bound" && bound.inventorySha256 !== options.inventorySha256) {
      authorization = { status: "invalid", problems: [`authorization.inventorySha256 ${bound.inventorySha256} does not match the inventory ${options.inventorySha256}`], falsifier: "Bind the authorization to the exact inventory bytes being executed (sha256 of the inventory file), then rerun." };
    }
  }
  const values: Record<string, string> = Object.create(null) as Record<string, string>;
  if (authorization.status === "bound") {
    for (const name of approvedNames) {
      const value = Object.hasOwn(options.environment, name) ? options.environment[name] : undefined;
      if (value === undefined || value === "" || value.includes("\0")) continue;
      values[name] = value;
      secrets.register(value);
      spelledSecrets.register(...heldSpellings([value]));
    }
  }
  const passthroughNames = PASSTHROUGH_NAMES.filter((name) => typeof options.environment[name] === "string" && options.environment[name] !== "");
  const fixedNames = [...FIXED_NAMES];
  const admitted = bound && authorization.status === "bound" ? bound : null;
  const grantBySuite = new Map((admitted?.taskAuthorizations ?? []).map((row) => [row.suiteId, row]));
  const toolchainValid = toolchainDirs.every((dir) => isAbsolute(dir) && !dir.includes("\0") && existsSync(dir));
  const toolchainPath = toolchainDirs.join(delimiter);
  const harveyNames = new Set<string>();

  const tasks: JourneyAdmittedTask[] = options.plan.tasks.map((task): JourneyAdmittedTask => {
    if (task.status === "rejected" || !task.declared) {
      const rejection = task.rejection ?? { reasonCode: "plan-rejected", reason: "The planner rejected this task.", falsifier: "Inspect the plan rejection and rerun." };
      return { task, origins: task.origins, admission: { decision: "rejected", reasonCode: rejection.reasonCode, reason: rejection.reason, falsifier: rejection.falsifier, authority: null }, request: null };
    }
    if (authorization.status === "absent") {
      return { task, origins: task.origins, admission: refusal("authority-missing", authorization.reason, authorization.falsifier, null), request: null };
    }
    if (authorization.status === "invalid") {
      return { task, origins: task.origins, admission: refusal("authorization-invalid", `The authorization file could not be bound: ${authorization.problems.join("; ")}`, authorization.falsifier, null), request: null };
    }
    const missingGrants = task.suiteIds.filter((suiteId) => !grantBySuite.has(suiteId));
    if (missingGrants.length > 0) {
      return { task, origins: task.origins, admission: refusal("authority-missing", `No operator authorization names suite(s) ${missingGrants.join(", ")}; the declared command was not started.`, `Add a taskAuthorization with effect local-browser-run for ${missingGrants.join(", ")} after reviewing the declared script, then rerun.`, null), request: null };
    }
    const grant = grantBySuite.get(task.suiteIds[0]!)!;
    const authority = { source: grant.source, reason: grant.reason, falsifier: grant.falsifier };
    const originDecision = decideOrigins(task.origins, admitted!.admittedOrigins, approvedNames, values);
    if (originDecision.refusal) {
      return { task, origins: originDecision.origins, admission: refusal(originDecision.refusal.reasonCode, originDecision.refusal.reason, originDecision.refusal.falsifier, authority), request: null };
    }
    const satisfiedByHarvey = new Set<string>([...FIXED_NAMES, ...passthroughNames]);
    const protectedNames = task.requiredEnvNames.filter((name) => !satisfiedByHarvey.has(name) && !approvedNames.includes(name) && (() => { try { validateReadinessEnvironmentNames([name]); return false; } catch { return true; } })());
    if (protectedNames.length > 0) {
      return { task, origins: originDecision.origins, admission: refusal("required-environment-protected", `The suite reads reserved runtime/toolchain environment name(s) ${protectedNames.join(", ")} that Harvey does not set and an operator may not approve.`, "Rename the application variable outside the reserved NODE_*/toolchain namespaces, rerun discovery, then rerun.", authority), request: null };
    }
    const missing = task.requiredEnvNames.filter((name) => !satisfiedByHarvey.has(name) && (!approvedNames.includes(name) || !Object.hasOwn(values, name)));
    if (missing.length > 0) {
      return { task, origins: originDecision.origins, admission: refusal("required-environment-missing", `The suite's config or script references environment name(s) ${missing.join(", ")} that are not approved and present; running without them would confuse missing provisioning with product failure.`, `Approve ${missing.join(", ")} in authorization.approvedEnvNames and export non-empty values, then rerun.`, authority), request: null };
    }
    if (!toolchainValid) {
      return { task, origins: originDecision.origins, admission: refusal("toolchain-path-invalid", "The toolchain PATH contains a relative, missing or unsafe directory; no process is started with an unverified PATH.", "Provide absolute existing toolchain directories in authorization.toolchainPath (or omit it for the controller's Node bin directory plus /usr/local/bin:/usr/bin:/bin), then rerun.", authority), request: null };
    }
    // The declared command carries the target's own script name, so it is screened at every length.
    const declaredArgv = [task.declared.bin, ...task.declared.args];
    try {
      secrets.assertArgvClean("journey admission", declaredArgv);
      if (Object.values(values).some((value) => declaredArgv.some((arg) => arg.includes(value)))) throw new Error("approved value appears in argv");
    } catch {
      return { task, origins: originDecision.origins, admission: refusal("unsafe-argv", "The declared command line contains an approved environment value; it cannot be spawned without exposing it.", "Keep approved values exclusively in the child environment and retain only clean tokenized argv.", authority), request: null };
    }
    const cwdAbsolute = join(options.root, ...task.cwd.split("/"));
    let cwd: string;
    try { cwd = realpathSync.native(cwdAbsolute); } catch { cwd = ""; }
    if (!cwd || !within(realpathSync.native(options.root), cwd)) {
      return { task, origins: originDecision.origins, admission: refusal("cwd-outside-target", `The declared command directory ${task.cwd} does not resolve inside the target root.`, "Restore the workspace directory inside the target, rerun discovery, then rerun.", authority), request: null };
    }
    const taskDir = options.taskDirFor(task);
    const profile = executionProfileFor(task.adapterId);
    const reportPath = task.report.parser === "implemented" ? join(taskDir, "report.json") : null;
    const outputDir = join(taskDir, "test-results");
    const reportEnv = reportPath ? profile.report(reportPath, outputDir).env : {};
    for (const name of Object.keys(reportEnv)) harveyNames.add(name);
    const env: Record<string, string> = Object.assign(Object.create(null) as Record<string, string>, {
      PATH: toolchainPath,
      TMPDIR: join(taskDir, "tmp"),
      TMP: join(taskDir, "tmp"),
      TEMP: join(taskDir, "tmp"),
      CI: "1",
      NO_COLOR: "1",
      FORCE_COLOR: "0",
      LANG: "C.UTF-8",
      LC_ALL: "C.UTF-8",
      npm_config_update_notifier: "false",
    });
    for (const name of passthroughNames) env[name] = options.environment[name]!;
    Object.assign(env, values, reportEnv);
    const [bin, ...argvRest] = task.argv;
    const args = argvRest.map((token) => (reportPath ? token.split(REPORT_PATH_PLACEHOLDER).join(reportPath) : token).split(OUTPUT_DIR_PLACEHOLDER).join(outputDir));
    // Beside the declared tokens (already clean at every length), args holds Harvey's flags and the substituted report path.
    // REASON: The tokens Harvey composes (its safety, observation, repetition and shuffle flags and the substituted report path) are screened only for approved values Harvey watches as secrets everywhere else (isWatchableSecret: eight or more characters, not a placeholder), because they hold only Harvey's constants, the operator's repeat count and seed, the operator's out-dir and a hash-named task directory, so a shorter value found there is a coincidental collision that exposes nothing; the declared command above stays screened at every length.
    // KIND: decisional
    // PROVENANCE: MEASURED 2026-11-05 — the approved value "1" refused a clean Vitest Browser task whose task directory name held a 1, and "3" refused a Playwright task planned with --repeat-each 3 (src/journey-run-admission.test.ts, "only collides with" cases).
    // OWNER: Harvey supervisor
    // DECISION: GitLab #1732 — its acceptance admits a minimum value length, recorded, in place of comparing only task-controlled path components.
    if (Object.values(values).filter(isWatchableSecret).some((value) => args.some((arg) => arg.includes(value)))) {
      return { task, origins: originDecision.origins, admission: refusal("unsafe-argv", "An argument Harvey composed (one of its flags, the substituted report path or the output folder) contains an approved environment value; it cannot be spawned without exposing it.", "Keep approved values exclusively in the child environment and retain only clean tokenized argv.", authority), request: null };
    }
    const request: JourneySpawnRequest = { bin: bin!, args: Object.freeze(args), cwd, env: Object.freeze(env), reportPath, outputDir };
    return { task, origins: originDecision.origins, admission: { decision: "admitted", reasonCode: "local-browser-run-authorized", reason: grant.reason, falsifier: grant.falsifier, authority }, request };
  });

  return {
    tasks,
    secrets,
    spelledSecrets,
    authorization,
    environment: { toolchainPath: toolchainDirs, passthroughNames: [...passthroughNames], approvedNames: approvedNames, harveyNames: [...harveyNames].sort(), fixedNames },
  };
}
