import { createHash, randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readlinkSync, realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AUDIT_MODULES, printedTreeName, type AuditModule } from "./audit-coverage.js";
import type { ProbeReport } from "./audit-runner.js";
import { auditTargetId } from "./audit-diff.js";
import { pathSpellings, relativizeRunPaths } from "./terminal-text.js";
import type { AuditContext } from "./findings.js";
import { isSpecialFile, readEntriesLstatSafe, readRegularFileText } from "./fs-walk.js";
import type { CommandExecutionReceipt, ProducerExecutionReceipt } from "./producer-execution-receipt.js";
import { redactHeldKeepingNamesMarked } from "./audit-runners.js";
import { environmentCredentialValues, heldCredentials, redactSecrets, redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import { boundedSourceGaps } from "./mutation-scan.js";
import { productSourceInventoryForTarget } from "./source-inventory.js";

const sha = (value: string | Buffer): string => createHash("sha256").update(value).digest("hex");
const canonical = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  return JSON.stringify(value) ?? "null";
};

/** The same digest binds the original fresh context to retained, verified raw artifacts. */
export const auditContextDigest = (value: unknown): string => sha(canonical(value));

interface Snapshot { contentSha256: string; complete: boolean; gaps: string[] }
const outside = (path: string): boolean => path === ".." || path.startsWith(`../`) || isAbsolute(path);

function snapshot(root: string, paths = ["."], product = false, skipStores = true): Snapshot {
  const entries: unknown[] = [];
  const gaps: string[] = [];
  let exclusion: ((path: string) => boolean) | undefined;
  if (product) {
    try {
      const inventory = productSourceInventoryForTarget(root);
      exclusion = (path) => Boolean(inventory.excludedDirectoryFor(path));
      const { named, unnamed } = boundedSourceGaps(inventory.unresolvedConfigurations);
      gaps.push(...named.map((gap) => `Source configuration ${gap.path} is unresolved: ${gap.reason}`), ...unnamed);
    } catch { gaps.push("Product-source configuration could not be inventoried."); }
  }
  const walk = (path: string, label: string, ancestors: Set<string>): void => {
    try {
      if ((skipStores && label.split(/[\\/]/).some((part) => [".git", "node_modules", ".pnpm-store"].includes(part))) || exclusion?.(label)) return;
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) {
        entries.push([label, "link", sha(readlinkSync(path))]);
        const destination = realpathSync.native(path);
        if (outside(relative(root, destination))) { gaps.push(`Source alias ${label} leaves the observed tree.`); return; }
        walk(destination, label, ancestors);
      } else if (stat.isDirectory()) {
        const real = realpathSync.native(path);
        if (ancestors.has(real)) { gaps.push(`Source alias ${label} forms a directory cycle.`); return; }
        const next = new Set([...ancestors, real]);
        for (const entry of readEntriesLstatSafe(path).sort((a, b) => a.name.localeCompare(b.name))) walk(entry.path, label === "." ? entry.name : `${label}/${entry.name}`, next);
      } else if (stat.isFile()) entries.push([label, sha(readFileSync(path)), stat.mode & 0o111]);
      else gaps.push(`Unsupported source object ${label}.`);
    } catch { gaps.push(`Source input ${label} could not be read completely.`); }
  };
  for (const path of paths) walk(resolve(root, path), path, new Set());
  return { contentSha256: auditContextDigest(entries), complete: gaps.length === 0, gaps };
}

/** `special` names the git metadata entry that stopped the read because it is not a regular file (GitLab #4029). */
function gitRevision(root: string): { revision?: string; special?: string } {
  const marker = join(root, ".git");
  let asked = { path: marker, name: ".git" };
  try {
    const git = lstatSync(marker).isDirectory() ? marker : undefined;
    const read = (path: string, name: string): string => {
      asked = { path, name };
      return readRegularFileText(path);
    };
    const gitDir = git ?? resolve(root, read(marker, ".git").trim().replace(/^gitdir:\s*/, ""));
    const inGit = (name: string): string => (git ? `.git/${name}` : `${name} in the Git directory that .git names`);
    const common = existsSync(join(gitDir, "commondir")) ? resolve(gitDir, read(join(gitDir, "commondir"), inGit("commondir")).trim()) : gitDir;
    const head = read(join(gitDir, "HEAD"), inGit("HEAD")).trim();
    if (/^[a-f0-9]{40,64}$/.test(head)) return { revision: head };
    const ref = head.replace(/^ref:\s*/, "");
    if (!ref.startsWith("refs/") || ref.split("/").includes("..")) return {};
    for (const dir of [gitDir, common]) if (existsSync(join(dir, ref))) {
      const value = read(join(dir, ref), "the file of the checked-out Git ref").trim();
      if (/^[a-f0-9]{40,64}$/.test(value)) return { revision: value };
    }
    const value = read(join(common, "packed-refs"), inGit("packed-refs")).split(/\r?\n/).find((line) => line.endsWith(` ${ref}`))?.split(" ")[0];
    return value && /^[a-f0-9]{40,64}$/.test(value) ? { revision: value } : {};
  } catch {
    try {
      return isSpecialFile(asked.path) ? { special: asked.name } : {};
    } catch {
      return {};
    }
  }
}

type Input = { role: string; path: string; historical?: boolean };
type Observation = NonNullable<AuditContext["provenance"]>["moduleObservations"][number];

/** Observe fresh execution without imposing retained replay's materialized-tree contract. */
export function beginFreshAuditContext(options: {
  target: string; configuration: Record<string, unknown>; inputs?: Input[]; engineRoot?: string;
  retainedBinding?: unknown;
  /** The client checkout that holds the target (run-audit `--checkout-root`), written `<checkout>` wherever the context quotes it. */
  checkoutRoot?: string;
}) {
  const target = realpathSync.native(options.target);
  const engine = options.engineRoot ?? resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const enginePaths = ["src", "tools", "report-template", "briefs", "package.json", "pnpm-lock.yaml"].filter((path) => existsSync(join(engine, path)));
  const before = snapshot(target, ["."], true);
  const beforeRevision = gitRevision(target);
  const engineBefore = snapshot(engine, enginePaths);
  const configurationSha256 = auditContextDigest(options.configuration);
  const inputs = (options.inputs ?? []).map((input) => ({ ...input, before: snapshot(dirname(resolve(input.path)), [resolve(input.path)], false, false) }));
  const engagementId = `fresh:${randomUUID()}`;
  const observations: Observation[] = [];
  const observedScopes: [string, string][] = [];
  const receipts: string[] = [];
  const tools = new Map<string, Set<string>>();
  const commandGaps = new Set<string>();
  // GitLab #1848: and every value the CLI boundary and child excerpts redact (engagement sessions, DATABASE_URL, AUTH).
  const secretValues = [
    ...Object.entries(process.env).filter(([key, value]) => /secret|token|password|(?:^|_)api_?key|(?:^|_)db_url(?:_|$)/i.test(key) && value).map(([, value]) => value!),
    ...environmentCredentialValues(process.env),
  ];
  const safe = (value: string): string => redactSecrets(value, secretValues);
  // GitLab #2466: probe reasons reach the context already redacted by the runner, which keeps the project's own names
  // (#2433); the plain redactor here blanked them again, so one report read the name in one place and not in another.
  // The runner's own rule applies, over the values it holds. A value only this capture holds (a secret-named variable
  // shorter than a held credential) is not covered by that rule, so a text that holds one takes the plain redactor.
  // The runner applies the same function to the excerpts it quotes (GitLab #2502), so a reason it wrote reads the same
  // here. A text whose root did not come out whole is not trusted: the plain redactor reads the original, as before.
  // GitLab #2538, #2303: every text the context quotes (a probe's reason or scope, a limitation) is client text, as the
  // coverage rows are (clientText in audit-runner.ts): the target and the checkout are written `<target>` and `<checkout>`.
  // Every spelling the target and the checkout were handed over by, not only the target's real path (GitLab #2538).
  const targetPaths = [...new Set([...pathSpellings(options.target), target])];
  const checkoutPaths = options.checkoutRoot === undefined ? undefined : pathSpellings(options.checkoutRoot);
  const withClientPaths = (report: ProbeReport): ProbeReport => {
    const written: Record<string, unknown> = { ...report };
    for (const key of ["reason", "scope"]) if (typeof written[key] === "string") written[key] = relativizeRunPaths(written[key], targetPaths, checkoutPaths);
    return written as unknown as ProbeReport;
  };
  const keepingNames = (value: string): string => redactHeldKeepingNamesMarked(value, target) ?? safe(value);
  const safeKeepingNames = (value: string): string => {
    const held = new Set(heldCredentials());
    const extra = secretValues.filter((secret) => !held.has(secret));
    // GitLab #2495: asked of main's redaction (the quoted-value pass off), so a value that pass hides inside a quoted
    // credential still takes the plain redactor, as it did; each redactor hides the quoted values on top of its output.
    return extra.length > 0 && redactSecretsWithoutQuotedValues(value, extra) !== redactSecretsWithoutQuotedValues(value, []) ? safe(value) : keepingNames(value);
  };
  const retainedBindingSha256 = options.retainedBinding ? auditContextDigest(options.retainedBinding) : undefined;
  return {
    engagementId,
    retainedBindingSha256,
    observeModule(module: AuditModule, reports: readonly ProbeReport[]): void {
      for (const given of reports) {
        const report = withClientPaths(given);
        observedScopes.push([module, report.instance ?? "."]);
        const typed = "kind" in report;
        observations.push({ module,
          instance: printedTreeName(report.instance ?? ".", [...heldCredentials(), ...secretValues]),
          status: typed ? report.kind : "legacy", unitsExamined: typed && report.kind === "examined" ? report.unitsExamined : 0, scope: typed && report.kind === "examined" ? safeKeepingNames(report.scope) : "No measured population", ...("reason" in report && report.reason ? { reason: safeKeepingNames(report.reason) } : !typed ? { reason: "Legacy probe lacks measured population evidence." } : {}) });
      }
    },
    observeCommand(command: string, receipt: CommandExecutionReceipt | undefined, environment = process.env): void {
      if (receipt) receipts.push(receipt.sha256);
      else commandGaps.add("A child command has no completed execution receipt.");
      const identity = safe(command);
      try {
        const path = command.includes("/") ? resolve(receipt?.command.cwd ?? process.cwd(), command) : (environment.PATH ?? "").split(delimiter).map((dir) => join(dir, command)).find((candidate) => existsSync(candidate));
        if (!path) throw new Error("unresolved executable");
        const versions = tools.get(identity) ?? new Set<string>();
        versions.add(sha(readFileSync(realpathSync.native(path))));
        tools.set(identity, versions);
      } catch { commandGaps.add(`Executable identity for ${identity} could not be observed.`); }
      commandGaps.add("Child-command receipts bind the launcher and its result, but do not attest every nested scanner, runtime dependency, rule pack, ambient setting or mutable provider response. Their actual identities remain unproved.");
    },
    finish(producers: readonly ProducerExecutionReceipt[]): AuditContext {
      const after = snapshot(target, ["."], true);
      const engineAfter = snapshot(engine, enginePaths);
      const targetStable = before.contentSha256 === after.contentSha256;
      const engineStable = engineBefore.contentSha256 === engineAfter.contentSha256;
      const limitations = [...before.gaps, ...after.gaps, ...engineBefore.gaps.map((gap) => `Engine: ${gap}`), ...engineAfter.gaps.map((gap) => `Engine: ${gap}`), ...commandGaps];
      if (!targetStable) limitations.push("Target inputs changed during execution; the final findings do not establish one stable source revision.");
      if (!engineStable) limitations.push("Harvey implementation inputs changed during execution; producer identity is unstable.");
      if (configurationSha256 !== auditContextDigest(options.configuration)) limitations.push("Effective audit configuration changed during execution.");
      if (beforeRevision.special) limitations.push(`The Git revision was not read: ${beforeRevision.special} is not a regular file (a FIFO, socket or device).`);
      if (beforeRevision.revision !== gitRevision(target).revision) limitations.push("The Git revision pointer changed during execution; only the separately observed source bytes are bound.");
      const inputBindings = inputs.map((input) => {
        const afterInput = snapshot(dirname(resolve(input.path)), [resolve(input.path)], false, false);
        const complete = input.before.complete && afterInput.complete && input.before.contentSha256 === afterInput.contentSha256 && !input.historical;
        if (!complete) limitations.push(`${input.role} input is historical, unavailable or changed during execution; current-target applicability is unproved.`);
        return { role: input.role, identity: sha(resolve(input.path)), sha256: input.before.contentSha256, complete };
      });
      for (const module of AUDIT_MODULES) if (!observations.some((row) => row.module === module)) limitations.push(`${module} has no observed probe result.`);
      for (const row of observations) if (row.status !== "examined" || row.reason) limitations.push(`${row.module} (${row.instance}): ${row.reason ?? "No measured population was assessed."}`);
      if (options.configuration.connected || options.configuration.dynamic || options.configuration.llm) limitations.push("Live, dynamic or model inputs were requested; a local source digest does not bind their mutable external state.");
      const producerVersions: Record<string, string> = { engine: engineBefore.contentSha256, node: process.version };
      for (const [name, versions] of tools) producerVersions[`launcher:${name}`] = auditContextDigest([...versions].sort());
      for (const producer of producers) producerVersions[JSON.stringify([producer.producerId, producer.implementationId])] = producer.implementationId;
      const scopeKey = (row: Observation): string => JSON.stringify([row.module, row.instance, row.status, row.scope]);
      const producerAssignments: Record<string, string[]> = {};
      let assignmentsComplete = true;
      for (const row of observations) {
        const identities = [JSON.stringify(["engine", engineBefore.contentSha256]), JSON.stringify(["node", process.version])];
        const moduleProducers = producers.filter((producer) => producer.module === row.module);
        if (observations.filter((candidate) => candidate.module === row.module).length === 1) {
          identities.push(...moduleProducers.map((producer) => JSON.stringify([producer.producerId, producer.implementationId])));
        } else if (moduleProducers.length) {
          assignmentsComplete = false;
          limitations.push(`${row.module}: observed producer receipts identify the module but not each workspace; only the common runner implementation is assigned to sibling scopes.`);
        }
        producerAssignments[scopeKey(row)] = [...new Set(identities)].sort();
      }
      const producerIdentityComplete = assignmentsComplete && commandGaps.size === 0 && ![options.configuration.connected, options.configuration.dynamic, options.configuration.llm].some(Boolean);
      const revision = beforeRevision.revision;
      const scopeComplete = limitations.length === 0 && producerIdentityComplete && before.complete && after.complete && targetStable && engineBefore.complete && engineAfter.complete && engineStable && inputBindings.every((input) => input.complete);
      return {
        engagementId, kind: "client-audit", target: { id: auditTargetId(target), revision: `content:${before.contentSha256}` }, producerVersions,
        schemaVersion: "finding-dispositions/1", assessedScope: observations.map(scopeKey).sort(), scopeComplete, producerAssignments,
        limitations: [...new Set(limitations.map(safeKeepingNames))],
        provenance: {
          schema: 1, kind: "fresh-execution", target: { contentSha256: before.contentSha256, ...(revision ? { gitRevision: revision } : {}), complete: before.complete && after.complete, stable: targetStable },
          engine: { contentSha256: engineBefore.contentSha256, complete: engineBefore.complete && engineAfter.complete, stable: engineStable },
          configurationSha256, inputBindings, moduleObservations: observations, observedScopesSha256: auditContextDigest(observedScopes.sort()),
          commandReceiptSha256: [...new Set(receipts)].sort(), producerIdentityComplete,
          ...(retainedBindingSha256 ? { retainedBindingSha256 } : {}),
        },
      };
    },
  };
}
