// GitLab #1413: compare two retained `run-audit --retain-artifacts` runs module by module.
//
// The sync -> async probe migration (1700ed46) must not change any M1-M10 outcome. A run is reduced
// to what a module invocation actually produced: per module its status/scope/reason, examined
// units and finding identities, and per command its executable, argv, terminal outcome, timeout
// policy and stdout/stderr byte counts and digests; plus the coverage ledger and the findings
// export. Fields that differ between runs by construction are removed and named in
// NORMALIZED_OUT. Every remaining difference is attributed against same-revision reruns (see
// comparePairedAuditRuns); anything not explained there is a candidate regression to read.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { readNamesSafe } from "./fs-walk.js";

const MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const;

export const NORMALIZED_OUT: readonly { readonly field: string; readonly reason: string }[] = [
  { field: "commandExecutionReceipts[].invocationId", reason: "randomUUID per invocation" },
  { field: "commandExecutionReceipts[].startedAt/finishedAt", reason: "wall clock" },
  { field: "commandExecutionReceipts[].toolchain[].version", reason: "set to the replay engine SHA-256, which is the revision under comparison" },
  { field: "commandExecutionReceipts[].sha256 and configuration.sha256", reason: "digests over the fields above and over per-run capture paths" },
  { field: "commandExecutionReceipts[].artifacts[]", reason: "mkdtemp capture paths and the bytes written there; the module result and findings they carry are compared directly" },
  { field: "receipt.generatedAt/bindingSha256/id/rawArtifacts", reason: "per-run retention identities" },
  { field: "freshExecution/auditContext", reason: "binds the engine revision and per-run capture digests by design" },
  { field: "finding evidence/impact/fix text", reason: "compared by identity (id, taxonomy, severity, location, module); text can carry planted calibration secrets" },
  { field: "absolute paths", reason: "the audited worktree, run output directory, mkdtemp directories and home directory are replaced by <repo>, <out>, <tmp>/<prefix> and <home>" },
];

interface PathContext { readonly root: string; readonly runDir: string }

function normalizePaths(text: string, context: PathContext): string {
  return text
    .split(context.runDir).join("<out>")
    .split(context.root).join("<repo>")
    .replace(/(?:\/private)?\/var\/folders\/[^/\s"]+\/[^/\s"]+\/T\/([A-Za-z][A-Za-z-]*?)-?[A-Za-z0-9]{6}(?=[/\s"]|$)/g, "<tmp>/$1")
    .replace(/(?:\/private)?\/tmp\/([A-Za-z][A-Za-z-]*?)-?[A-Za-z0-9]{6}(?=[/\s"]|$)/g, "<tmp>/$1")
    .replace(/\/(?:Users|home)\/[^/\s"]+/g, "<home>");
}

/** Absolute or home-bearing text that normalization failed to remove. */
export function residualLocalPaths(text: string): string[] {
  return [...new Set(text.match(/(?:\/Users\/|\/home\/|\/var\/folders\/|\/private\/tmp\/)[^\s"]*/g) ?? [])];
}

interface NormalizedCommand {
  readonly executable: string;
  readonly argv: readonly string[];
  readonly state: string;
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly timeoutPolicy: unknown;
  readonly stdout: { readonly bytes: number; readonly sha256: string; readonly completeness: string };
  readonly stderr: { readonly bytes: number; readonly sha256: string; readonly completeness: string };
}

interface NormalizedModule {
  readonly status: string;
  readonly unitsExamined: number | null;
  readonly result: Readonly<Record<string, string | number | boolean | null>>;
  readonly findings: readonly string[];
  readonly commands: readonly NormalizedCommand[];
}

export interface NormalizedAuditRun {
  readonly schema: 1;
  readonly modules: Readonly<Record<string, NormalizedModule>>;
  readonly ledger: readonly Readonly<Record<string, unknown>>[];
  readonly findings: { readonly count: number; readonly identities: readonly string[]; readonly populations: unknown; readonly conservation: Readonly<Record<string, unknown>> };
}

type Json = Record<string, unknown>;
const record = (value: unknown): Json => (value && typeof value === "object" && !Array.isArray(value) ? value as Json : {});
const readJson = (path: string): unknown => JSON.parse(readFileSync(path, "utf8"));

function findingIdentity(finding: unknown, context: PathContext): string {
  const f = record(finding);
  return normalizePaths([f.module ?? "", f.id, f.taxonomy, f.severity, f.location].map((part) => String(part ?? "")).join(" | "), context);
}

function command(receipt: unknown, context: PathContext): NormalizedCommand {
  const r = record(receipt);
  const cmd = record(r.command);
  const outcome = record(r.outcome);
  const stream = (value: unknown) => {
    const s = record(value);
    return { bytes: Number(s.bytes), sha256: String(s.sha256), completeness: String(s.completeness) };
  };
  return {
    executable: normalizePaths(String(cmd.executable), context),
    argv: (Array.isArray(cmd.argv) ? cmd.argv : []).map((arg) => normalizePaths(String(arg), context).replace(/\.invocation-\d+\./, ".invocation-N.")),
    state: String(outcome.state),
    exitCode: typeof outcome.exitCode === "number" ? outcome.exitCode : null,
    signal: typeof outcome.signal === "string" ? outcome.signal : null,
    timeoutPolicy: r.timeoutPolicy ?? null,
    stdout: stream(r.stdout),
    stderr: stream(r.stderr),
  };
}

const commandKey = (c: NormalizedCommand): string => JSON.stringify([c.executable, c.argv]);

/** Read one retained run: `<runDir>/coverage.json`, `<runDir>/findings.json`, `<runDir>/retain/`. */
export function normalizeAuditRun(runDir: string, root: string): NormalizedAuditRun {
  const context = { root, runDir };
  const retain = join(runDir, "retain");
  const modules: Record<string, NormalizedModule> = {};
  for (const name of readNamesSafe(retain).filter((entry) => /^M\d+-[a-f0-9]{64}\.receipt\.json$/.test(entry)).sort()) {
    const module = name.split("-")[0]!;
    if (modules[module]) throw new Error(`${module}: more than one retained module receipt; per-app comparison is not implemented`);
    const receipt = record(readJson(join(retain, name)));
    const result = record(receipt.result);
    const scalars: Record<string, string | number | boolean | null> = {};
    for (const [key, value] of Object.entries(result).sort(([a], [b]) => a.localeCompare(b))) {
      if (key === "findings" || key === "kind" || key === "unitsExamined") continue;
      if (value === null || ["string", "number", "boolean"].includes(typeof value)) scalars[key] = typeof value === "string" ? normalizePaths(value, context) : value as number | boolean | null;
      else scalars[key] = normalizePaths(JSON.stringify(value), context);
    }
    const commands: NormalizedCommand[] = [];
    for (const raw of Array.isArray(receipt.rawArtifacts) ? receipt.rawArtifacts : []) {
      const artifact = record(raw);
      if (!String(artifact.sourcePath).endsWith(`/${module}-owning-run.json`)) continue;
      const owning = record(readJson(join(retain, String(artifact.path))));
      for (const item of Array.isArray(owning.commandExecutionReceipts) ? owning.commandExecutionReceipts : []) commands.push(command(item, context));
    }
    modules[module] = {
      status: String(result.kind),
      unitsExamined: typeof result.unitsExamined === "number" ? result.unitsExamined : null,
      result: scalars,
      findings: (Array.isArray(result.findings) ? result.findings : []).map((finding) => findingIdentity(finding, context)).sort(),
      commands: commands.sort((a, b) => commandKey(a).localeCompare(commandKey(b))),
    };
  }
  const missing = MODULES.filter((module) => !modules[module]);
  if (missing.length > 0) throw new Error(`${runDir}: no retained receipt for ${missing.join(", ")}`);
  const ledger = (readJson(join(runDir, "coverage.json")) as unknown[]).map((row) => JSON.parse(normalizePaths(JSON.stringify(row), context)) as Json);
  const document = record(readJson(join(runDir, "findings.json")));
  const conservation = Object.fromEntries(Object.entries(record(document.conservation)).filter(([, value]) => typeof value !== "object" || value === null));
  const run: NormalizedAuditRun = {
    schema: 1,
    modules: Object.fromEntries(MODULES.map((module) => [module, modules[module]!])),
    ledger,
    findings: {
      count: Array.isArray(document.findings) ? document.findings.length : 0,
      identities: (Array.isArray(document.findings) ? document.findings : []).map((finding) => findingIdentity(finding, context)).sort(),
      populations: document.populations ?? null,
      conservation,
    },
  };
  const residual = residualLocalPaths(JSON.stringify(run));
  if (residual.length > 0) throw new Error(`${runDir}: normalization left local paths: ${residual.slice(0, 5).join(", ")}`);
  return run;
}

interface Difference {
  readonly path: string;
  readonly before: unknown;
  readonly after: unknown;
}

/** Leaf-level differences; arrays of strings are compared as multisets and reported as added/removed. */
function diffRuns(before: unknown, after: unknown, path = ""): Difference[] {
  if (Array.isArray(before) && Array.isArray(after) && [...before, ...after].every((item) => typeof item === "string")) {
    const count = (items: readonly string[]) => items.reduce((map, item) => map.set(item, (map.get(item) ?? 0) + 1), new Map<string, number>());
    const a = count(before as string[]);
    const b = count(after as string[]);
    const removed = [...a].flatMap(([item, n]) => Array(Math.max(0, n - (b.get(item) ?? 0))).fill(item) as string[]);
    const added = [...b].flatMap(([item, n]) => Array(Math.max(0, n - (a.get(item) ?? 0))).fill(item) as string[]);
    return removed.length || added.length ? [{ path, before: removed, after: added }] : [];
  }
  if (Array.isArray(before) && Array.isArray(after)) {
    const differences: Difference[] = [];
    for (let index = 0; index < Math.max(before.length, after.length); index += 1) differences.push(...diffRuns(before[index], after[index], `${path}[${index}]`));
    return differences;
  }
  if (before && after && typeof before === "object" && typeof after === "object") {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    return keys.flatMap((key) => diffRuns((before as Json)[key], (after as Json)[key], path ? `${path}.${key}` : key));
  }
  return JSON.stringify(before) === JSON.stringify(after) ? [] : [{ path, before: before ?? null, after: after ?? null }];
}

type DifferenceCause = "tool-nondeterminism" | "candidate-regression";

interface PairedComparison {
  readonly schema: 1;
  readonly modules: readonly string[];
  readonly differences: readonly (Difference & { readonly cause: DifferenceCause })[];
  readonly controls: { readonly beforeRerun: readonly string[]; readonly afterRerun: readonly string[] };
  readonly summary: Readonly<Record<DifferenceCause, number>>;
}

function valueAt(value: unknown, path: string): string {
  let current: unknown = value;
  for (const [, key, index] of path.matchAll(/\.?([^.[\]]+)|\[(\d+)\]/g)) {
    current = current && typeof current === "object" ? (current as Json)[key ?? index!] : undefined;
  }
  return JSON.stringify(Array.isArray(current) && current.every((item) => typeof item === "string") ? [...current].sort() : current ?? null);
}

/**
 * Attribute every before/after difference against the same-revision reruns. A field is tool
 * nondeterminism when it varies within BOTH revisions, or when every value the after revision
 * produced was already observed at the before revision. A value only the after revision produced
 * is a candidate regression even if it appeared in just one of its runs: an awaited migration that
 * introduces instability is exactly what this comparison exists to catch.
 */
export function comparePairedAuditRuns(runs: {
  readonly before: NormalizedAuditRun;
  readonly after: NormalizedAuditRun;
  readonly beforeRerun: NormalizedAuditRun;
  readonly afterRerun: NormalizedAuditRun;
}): PairedComparison {
  const beforeRerun = diffRuns(runs.before, runs.beforeRerun).map((d) => d.path);
  const afterRerun = diffRuns(runs.after, runs.afterRerun).map((d) => d.path);
  const cause = (path: string): DifferenceCause => {
    const before = new Set([valueAt(runs.before, path), valueAt(runs.beforeRerun, path)]);
    const after = new Set([valueAt(runs.after, path), valueAt(runs.afterRerun, path)]);
    const explained = (before.size > 1 && after.size > 1) || (before.size > 1 && [...after].every((value) => before.has(value)));
    return explained ? "tool-nondeterminism" : "candidate-regression";
  };
  const differences = diffRuns(runs.before, runs.after).map((difference) => ({ ...difference, cause: cause(difference.path) }));
  return {
    schema: 1,
    modules: MODULES.filter((module) => runs.before.modules[module] && runs.after.modules[module]),
    differences,
    controls: { beforeRerun, afterRerun },
    summary: {
      "tool-nondeterminism": differences.filter((d) => d.cause === "tool-nondeterminism").length,
      "candidate-regression": differences.filter((d) => d.cause === "candidate-regression").length,
    },
  };
}
