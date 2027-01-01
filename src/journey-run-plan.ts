// M8 Journey Coverage — execution planner (GitLab #1159).
//
// Turns a schema-valid JourneyInventoryV2 into an explicit execution plan built ONLY from what the
// target declared: its package scripts (already tokenized by discovery as `<pm> run <script>`), its
// framework config (static literals only — the planner never evaluates target code), its workspace
// layout and the environment names those files reference. Where a suite declares no runnable
// command the planner records the default it WOULD have invented and rejects it, so the artifact
// shows the gap instead of a confident run of a command nobody wrote.
//
// REASON: Suites run in the target's own checkout rather than a disposable copy, because the E2E dependency tree (node_modules, browser caches, pnpm symlink layouts) is what the suite's declared environment IS; readiness's copy deliberately excludes it and reinstalls under containment, which is #1107's envelope, not this one.
// KIND: decisional
// PROVENANCE: TRIED 2026-10-20 — captureSourceSentinel/createDisposableTarget hash the whole tree including node_modules and refuse over 250k entries, so an in-place run with a before/after sentinel was not viable on a target that has its dependencies installed.
// OWNER: Harvey supervisor
// DECISION: GitLab #1159 — the run artifact discloses `containment.sourceTree: "in-place"` with a falsifier instead of claiming a mutation-free run.
// TOUCHES: src/journey-run-plan.ts src/journey-run.ts src/disposable-target.ts
import { existsSync } from "node:fs";
import { join, posix } from "node:path";
import { isCostlyLink, isSpecialFile, readRegularFileText } from "./fs-walk.js";
import { adapterById } from "./journey-adapter-registry.js";
import { parseStaticConfig, type StaticValue } from "./journey-discovery.js";
import type { JourneyCommand, JourneyInventoryV2, JourneyProjectId, JourneySuite, JourneySuiteId, JourneyTestId } from "./journey-schema.js";
import { executionProfileFor, OUTPUT_DIR_PLACEHOLDER, REPORT_PATH_PLACEHOLDER } from "./journey-run-registry.js";
import {
  journeyTaskId,
  normalizeOrigin,
  sha256Text,
  type JourneyRunCommandSelection,
  type JourneyRunOrigin,
  type JourneyRunPlanV1,
  type JourneyRunService,
  type JourneyRunTaskPlanV1,
} from "./journey-run-schema.js";
import type { PackageManager } from "./package-manager.js";

interface JourneyRunPlanOptions {
  /** Absolute target root the inventory was discovered from. */
  root: string;
  repeatEach: number;
  shuffleSeed?: number;
}

const ENV_REFERENCE = /(?:\b(?:process\.env\.|import\.meta\.env\.)([A-Z][A-Z0-9_]*)|process\.env\[['"]([A-Z][A-Z0-9_]*)['"]\]|\$\{([A-Z][A-Z0-9_]*)\}|\$([A-Z][A-Z0-9_]*)|%([A-Z][A-Z0-9_]*)%)/g;
const URL_ENV_NAME = /(URL|ORIGIN|HOST|BASE|ENDPOINT|SERVER)/;
const ROUTE_URL_LITERAL = /(?:\.(?:goto|visit|url|get|post|put|patch|delete|fetch|request|open|navigate)|\bfetch)\(\s*['"`](https?:\/\/[^'"`\s]+)/g;
const INVENTED_DEFAULTS: Record<JourneySuite["adapterId"], { bin: string; args: string[] }> = {
  playwright: { bin: "npx", args: ["playwright", "test"] },
  cypress: { bin: "npx", args: ["cypress", "run"] },
  webdriverio: { bin: "npx", args: ["wdio", "run"] },
  "vitest-browser": { bin: "npx", args: ["vitest", "run", "--browser"] },
};
const FRAMEWORK_SCRIPT_TOKEN: Record<JourneySuite["adapterId"], RegExp> = {
  playwright: /(^|[:_-])(playwright|pw)([:_-]|$)/i,
  cypress: /(^|[:_-])(cypress|cy)([:_-]|$)/i,
  webdriverio: /(^|[:_-])(wdio|webdriverio)([:_-]|$)/i,
  "vitest-browser": /(^|[:_-])(vitest-browser|browser)([:_-]|$)/i,
};

function record(value: StaticValue | undefined): Record<string, StaticValue> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;
}

function array(value: StaticValue | undefined): StaticValue[] {
  return Array.isArray(value) ? value : [];
}

function at(value: StaticValue | undefined, ...path: string[]): StaticValue | undefined {
  let current = value;
  for (const segment of path) {
    const object = record(current);
    if (!object) return undefined;
    current = object[segment];
  }
  return current;
}

function envNames(texts: readonly string[]): string[] {
  const names = new Set<string>();
  for (const text of texts) {
    ENV_REFERENCE.lastIndex = 0;
    for (let match = ENV_REFERENCE.exec(text); match; match = ENV_REFERENCE.exec(text)) {
      const name = match.slice(1).find((candidate): candidate is string => typeof candidate === "string");
      if (name) names.add(name);
    }
  }
  return [...names].sort();
}

function readText(root: string, relative: string): string | undefined {
  try { return readRegularFileText(join(root, ...relative.split("/"))); }
  catch { return undefined; }
}

function decodePointerSegment(segment: string): string {
  return segment.replaceAll("~1", "/").replaceAll("~0", "~");
}

function scriptBody(root: string, command: JourneyCommand): string | undefined {
  for (const evidence of command.evidence) {
    if (evidence.kind !== "package-script" || !evidence.pointer?.startsWith("/scripts/")) continue;
    const text = readText(root, evidence.path);
    if (!text) continue;
    try {
      const manifest = JSON.parse(text) as { scripts?: Record<string, unknown> };
      const body = manifest.scripts?.[decodePointerSegment(evidence.pointer.slice("/scripts/".length))];
      if (typeof body === "string") return body;
    } catch { /* an unreadable manifest contributes no environment names; discovery already disclosed it */ }
  }
  return undefined;
}

function originRow(value: string, source: JourneyRunOrigin["source"]): JourneyRunOrigin | undefined {
  const normalized = normalizeOrigin(value);
  if (!normalized) return undefined;
  return { origin: normalized.origin, classification: normalized.classification, source, decision: "pending", decisionReason: "awaiting admission" };
}

interface ConfigAnalysis {
  origins: JourneyRunOrigin[];
  services: JourneyRunService[];
  browsers: string[];
  envNames: string[];
}

function analyzeConfig(root: string, suite: JourneySuite): ConfigAnalysis {
  const analysis: ConfigAnalysis = { origins: [], services: [], browsers: [], envNames: [] };
  if (suite.configFamilyId.endsWith(":script-only")) return analysis;
  const text = readText(root, suite.configPath);
  if (text === undefined) return analysis;
  analysis.envNames = envNames([text]);
  const parsed = parseStaticConfig(suite.configPath, text);
  const value = parsed.value;
  const path = suite.configPath;
  const pushOrigin = (candidate: StaticValue | undefined, pointer: string): void => {
    if (typeof candidate !== "string") return;
    const row = originRow(candidate, { kind: "config", path, pointer });
    if (row) analysis.origins.push(row);
  };
  const mentionsBaseUrl = /\bbase(?:URL|Url)\s*:/.test(text);
  if (suite.adapterId === "playwright") {
    pushOrigin(at(value, "use", "baseURL"), "/use/baseURL");
    for (const [index, project] of array(at(value, "projects")).entries()) {
      pushOrigin(at(project, "use", "baseURL"), `/projects/${index}/use/baseURL`);
      const browser = at(project, "use", "browserName") ?? at(project, "use", "defaultBrowserType");
      if (typeof browser === "string") analysis.browsers.push(browser);
    }
    const rootBrowser = at(value, "use", "browserName");
    if (typeof rootBrowser === "string") analysis.browsers.push(rootBrowser);
    const webServer = at(value, "webServer");
    const servers = Array.isArray(webServer) ? webServer : webServer === undefined ? [] : [webServer];
    for (const [index, server] of servers.entries()) {
      const pointer = Array.isArray(webServer) ? `/webServer/${index}` : "/webServer";
      const url = at(server, "url");
      const port = at(server, "port");
      analysis.services.push({ kind: "web-server", ...(typeof url === "string" ? { url } : {}), ...(typeof port === "number" ? { port } : {}), source: { path, pointer } });
      pushOrigin(url, `${pointer}/url`);
    }
    if (/\bwebServer\s*:/.test(text) && servers.length === 0) analysis.services.push({ kind: "web-server", source: { path, pointer: "/webServer" } });
  } else if (suite.adapterId === "cypress") {
    pushOrigin(at(value, "baseUrl"), "/baseUrl");
    pushOrigin(at(value, "e2e", "baseUrl"), "/e2e/baseUrl");
  } else if (suite.adapterId === "webdriverio") {
    pushOrigin(at(value, "baseUrl"), "/baseUrl");
    const hostname = at(value, "hostname");
    if (typeof hostname === "string") {
      const port = at(value, "port");
      const protocol = at(value, "protocol");
      const url = `${typeof protocol === "string" ? protocol : "http"}://${hostname}${typeof port === "number" ? `:${port}` : ""}`;
      analysis.services.push({ kind: "remote-driver", url, ...(typeof port === "number" ? { port } : {}), source: { path, pointer: "/hostname" } });
      pushOrigin(url, "/hostname");
    }
    for (const capability of array(at(value, "capabilities"))) {
      const browser = at(capability, "browserName");
      if (typeof browser === "string") analysis.browsers.push(browser);
    }
  } else {
    const browser = at(value, "test", "browser") ?? at(value, "browser");
    for (const instance of array(at(browser, "instances"))) {
      const name = at(instance, "browser") ?? at(instance, "name");
      if (typeof name === "string") analysis.browsers.push(name);
    }
    const name = at(browser, "name");
    if (typeof name === "string") analysis.browsers.push(name);
  }
  // Every `baseURL:` key the text declares must resolve to a static origin row; a shortfall means at
  // least one base URL is computed at runtime (a project literal elsewhere must not hide it).
  const declaredBaseUrls = (text.match(/\bbase(?:URL|Url)\s*:/g) ?? []).length;
  const resolvedBaseUrls = analysis.origins.filter((row) => /base(?:url)$/i.test(row.source.pointer ?? "")).length;
  if (mentionsBaseUrl && declaredBaseUrls > resolvedBaseUrls) {
    const urlNames = analysis.envNames.filter((name) => URL_ENV_NAME.test(name));
    if (urlNames.length > 0) {
      for (const envName of urlNames) analysis.origins.push({ origin: null, classification: "unresolved", source: { kind: "environment", path, envName }, decision: "pending", decisionReason: `the base URL is read from ${envName} at runtime` });
    } else {
      analysis.origins.push({ origin: null, classification: "unresolved", source: { kind: "config", path, pointer: "/baseURL" }, decision: "pending", decisionReason: "the base URL is computed at runtime from a non-literal expression" });
    }
  }
  analysis.browsers = [...new Set(analysis.browsers)].sort();
  return analysis;
}

function testSourceOrigins(root: string, paths: readonly string[]): JourneyRunOrigin[] {
  const rows: JourneyRunOrigin[] = [];
  for (const path of paths) {
    const text = readText(root, path);
    if (!text) continue;
    ROUTE_URL_LITERAL.lastIndex = 0;
    for (let match = ROUTE_URL_LITERAL.exec(text); match; match = ROUTE_URL_LITERAL.exec(text)) {
      const row = originRow(match[1]!, { kind: "test-source", path });
      if (row) rows.push(row);
    }
  }
  return rows;
}

function dedupeOrigins(rows: readonly JourneyRunOrigin[]): JourneyRunOrigin[] {
  return [...new Map(rows.map((row) => [JSON.stringify([row.origin, row.source]), row])).values()]
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}

function dependencyCheck(root: string, cwd: string, adapterId: JourneySuite["adapterId"], workspaceId: JourneyRunTaskPlanV1["workspaceId"]): JourneyRunTaskPlanV1["dependencies"] {
  const profile = executionProfileFor(adapterId);
  const directories: string[] = [];
  let current = cwd === "." ? "" : cwd;
  for (;;) {
    directories.push(current);
    if (current === "") break;
    current = posix.dirname(current) === "." ? "" : posix.dirname(current);
  }
  const packages: JourneyRunTaskPlanV1["dependencies"]["packages"] = [];
  const checked: string[] = [];
  for (const directory of directories) {
    for (const name of profile.dependencyPackages) {
      const relative = posix.join(directory, "node_modules", name, "package.json");
      checked.push(relative);
      const absolute = join(root, ...relative.split("/"));
      // GitLab #4000: a FIFO here is not an installed package, as the `test -f` falsifier below also has it; nor is a link too long to follow.
      if (!existsSync(absolute) || isSpecialFile(absolute)) continue;
      let version: string | null = null;
      try { version = String((JSON.parse(readRegularFileText(absolute)) as { version?: unknown }).version ?? "") || null; } catch { version = null; }
      packages.push({ name, version, path: relative });
    }
  }
  return {
    status: packages.length > 0 ? "installed" : "missing",
    packages,
    checked,
    // Exits 0 exactly when the check above would find a package: any one manifest it looked for.
    falsifier: [...new Set(checked)].map((path) => {
      const quoted = `'${path.replace(/'/g, "'\\''")}'`;
      // A link too long to follow is not read (GitLab#4079), so only a file in its place counts.
      return isCostlyLink(join(root, ...path.split("/"))) ? `{ test -f ${quoted} && ! test -L ${quoted}; }` : `test -f ${quoted}`;
    }).join(" || "),
    readinessStageId: `stage:${workspaceId}:install`,
  };
}

function selectCommand(suite: JourneySuite, commands: ReadonlyMap<string, JourneyCommand>): JourneyRunCommandSelection {
  const rows = suite.commandIds.map((id) => commands.get(id)).filter((row): row is JourneyCommand => row !== undefined);
  const candidates = rows.filter((row) => row.kind === "package-script" && row.scope === "full").sort((a, b) => a.id.localeCompare(b.id));
  const ciEvidence = rows.filter((row) => row.kind === "ci-literal").map((row) => row.id).sort();
  if (candidates.length === 0) return { candidateCommandIds: [], selectedCommandId: null, rule: "no declared full package script; nothing is invented", ciEvidenceCommandIds: ciEvidence };
  const token = FRAMEWORK_SCRIPT_TOKEN[suite.adapterId];
  const preferred = candidates.filter((row) => token.test(row.args[1] ?? ""));
  const pool = preferred.length > 0 ? preferred : candidates;
  const selected = [...pool].sort((a, b) => (a.args[1] ?? "").localeCompare(b.args[1] ?? "") || a.id.localeCompare(b.id))[0]!;
  const rule = candidates.length === 1
    ? "the only declared full package script"
    : preferred.length > 0
      ? "declared full scripts whose name carries the framework token, then lexically smallest script name"
      : "no script name carries the framework token; lexically smallest declared full script name";
  return { candidateCommandIds: candidates.map((row) => row.id), selectedCommandId: selected.id, rule, ciEvidenceCommandIds: ciEvidence };
}

function composeArgv(bin: PackageManager, declaredArgs: readonly string[], harvey: JourneyRunTaskPlanV1["harveyArgs"]): string[] {
  const extra = [...harvey.observation, ...harvey.repetition, ...harvey.shuffle];
  return [bin, ...harvey.safety, ...declaredArgs, ...(harvey.forwarding === "double-dash" && extra.length > 0 ? ["--"] : []), ...extra];
}

/**
 * Package-manager forwarding and safety, MEASURED 2026-10-20 on this host: pnpm 11.1.3 passes a
 * literal `--` through to the script (so Harvey appends flags directly) and runs `pnpm install`
 * before `run` when node_modules disagrees with the lockfile unless `--config.verify-deps-before-run=false`
 * precedes `run` (the .npmrc and npm_config_* forms did not take effect); npm 11.17.0 needs `--`
 * and strips it; yarn 1.22.22 forwards directly with or without `--`.
 */
function harveyArgsFor(bin: PackageManager, observation: string[], repetition: string[], shuffle: string[]): JourneyRunTaskPlanV1["harveyArgs"] {
  return {
    safety: bin === "pnpm" ? ["--config.verify-deps-before-run=false"] : [],
    forwarding: bin === "npm" ? "double-dash" : "direct",
    observation,
    repetition,
    shuffle,
  };
}

export function planJourneyRun(inventory: JourneyInventoryV2, options: JourneyRunPlanOptions): JourneyRunPlanV1 {
  if (!Number.isSafeInteger(options.repeatEach) || options.repeatEach < 1 || options.repeatEach > 100) throw new Error("repeatEach must be an integer from 1 to 100");
  if (options.shuffleSeed !== undefined && !Number.isSafeInteger(options.shuffleSeed)) throw new Error("shuffleSeed must be a safe integer");
  const commands = new Map(inventory.commands.map((row) => [row.id, row]));
  const projectsBySuite = new Map<JourneySuiteId, JourneyProjectId[]>();
  for (const project of inventory.projects) projectsBySuite.set(project.suiteId, [...(projectsBySuite.get(project.suiteId) ?? []), project.id]);
  const testsBySuite = new Map<JourneySuiteId, JourneyTestId[]>();
  for (const test of inventory.tests) testsBySuite.set(test.suiteId, [...(testsBySuite.get(test.suiteId) ?? []), test.id]);
  const testPaths = new Map(inventory.tests.map((row) => [row.id, row.location.path]));

  const groups = new Map<string, { suites: JourneySuite[]; selection: JourneyRunCommandSelection; command: JourneyCommand | null }>();
  for (const suite of [...inventory.suites].sort((a, b) => a.id.localeCompare(b.id))) {
    const selection = selectCommand(suite, commands);
    const command = selection.selectedCommandId ? commands.get(selection.selectedCommandId) ?? null : null;
    const key = command ? `${suite.workspaceId}\0${suite.adapterId}\0${command.id}` : `${suite.id}\0none`;
    const existing = groups.get(key);
    if (existing) {
      existing.suites.push(suite);
      existing.selection = {
        candidateCommandIds: [...new Set([...existing.selection.candidateCommandIds, ...selection.candidateCommandIds])].sort(),
        selectedCommandId: existing.selection.selectedCommandId,
        rule: existing.selection.rule,
        ciEvidenceCommandIds: [...new Set([...existing.selection.ciEvidenceCommandIds, ...selection.ciEvidenceCommandIds])].sort(),
      };
    } else groups.set(key, { suites: [suite], selection, command });
  }

  const tasks: JourneyRunTaskPlanV1[] = [];
  for (const group of groups.values()) {
    const first = group.suites[0]!;
    const adapter = adapterById(first.adapterId);
    const profile = executionProfileFor(first.adapterId);
    const suiteIds = group.suites.map((suite) => suite.id).sort();
    const projectIds = [...new Set(group.suites.flatMap((suite) => projectsBySuite.get(suite.id) ?? []))].sort();
    const testIds = [...new Set(group.suites.flatMap((suite) => testsBySuite.get(suite.id) ?? []))].sort();
    const cwd = group.command?.cwd ?? (first.configPath.includes("/") ? posix.dirname(first.configPath) : ".");
    const workspaceId = group.command?.workspaceId ?? first.workspaceId;
    const analyses = group.suites.map((suite) => analyzeConfig(options.root, suite));
    const sourceOrigins = testSourceOrigins(options.root, [...new Set(testIds.map((id) => testPaths.get(id)!).filter(Boolean))]);
    const origins = dedupeOrigins([...analyses.flatMap((row) => row.origins), ...sourceOrigins]);
    const requiredEnvNames = [...new Set([...analyses.flatMap((row) => row.envNames), ...envNames(group.command ? [scriptBody(options.root, group.command) ?? ""] : [])])].sort();
    const report = profile.report(REPORT_PATH_PLACEHOLDER, OUTPUT_DIR_PLACEHOLDER);
    const repetition = profile.repetition(options.repeatEach);
    const shuffle = profile.shuffle(options.shuffleSeed);
    const dependencies = dependencyCheck(options.root, cwd, first.adapterId, workspaceId);
    const harveyArgs = group.command ? harveyArgsFor(group.command.bin, report.args, repetition.args, shuffle.args) : { safety: [], forwarding: "direct" as const, observation: [], repetition: [], shuffle: [] };
    const base: Omit<JourneyRunTaskPlanV1, "status" | "rejection"> = {
      id: journeyTaskId(workspaceId, first.adapterId, group.command?.id ?? null, suiteIds),
      suiteIds, projectIds, testIds,
      adapterId: first.adapterId,
      workspaceId,
      cwd,
      selection: group.selection,
      declared: group.command ? { bin: group.command.bin, args: [...group.command.args] } : null,
      harveyArgs,
      argv: group.command ? composeArgv(group.command.bin, group.command.args, harveyArgs) : [],
      requiredEnvNames,
      browsers: [...new Set(analyses.flatMap((row) => row.browsers))].sort(),
      services: analyses.flatMap((row) => row.services),
      origins,
      report: report.expectation,
      repetition: { requested: options.repeatEach, mechanism: repetition.mechanism, applied: repetition.applied, ...(repetition.falsifier ? { falsifier: repetition.falsifier } : {}) },
      shuffle: { requested: options.shuffleSeed !== undefined, mechanism: shuffle.mechanism, ...(options.shuffleSeed !== undefined ? { seed: options.shuffleSeed } : {}), ...(shuffle.falsifier ? { falsifier: shuffle.falsifier } : {}) },
      dependencies,
    };
    if (!group.command) {
      tasks.push({
        ...base, status: "rejected",
        rejection: {
          reasonCode: "no-declared-command",
          reason: `${adapter.framework} suite ${first.configPath} declares no full package script matching ${adapter.scriptNamePattern}; Harvey records the default it would have invented and refuses to run it.`,
          falsifier: `Declare a package script whose name identifies ${adapter.framework} verification in ${first.workspaceId === "workspace:root" ? "package.json" : `${cwd}/package.json`}, rerun discovery, then rerun the journey plan.`,
          inventedDefault: INVENTED_DEFAULTS[first.adapterId],
        },
      });
      continue;
    }
    if (dependencies.status === "missing") {
      tasks.push({
        ...base, status: "rejected",
        rejection: {
          reasonCode: "dependencies-not-installed",
          reason: `${adapter.framework} is declared but none of ${profile.dependencyPackages.join(", ")} is installed under ${cwd === "." ? "node_modules" : `${cwd}/node_modules`} or above; the suite is present but cannot run. Install prerequisites belong to readiness stage ${dependencies.readinessStageId}.`,
          falsifier: dependencies.falsifier,
        },
      });
      continue;
    }
    tasks.push({ ...base, status: "planned" });
  }
  tasks.sort((a, b) => a.id.localeCompare(b.id));
  const coveredSuites = new Set(tasks.flatMap((task) => task.suiteIds));
  const coveredTests = new Set(tasks.flatMap((task) => task.testIds));
  if (coveredSuites.size !== inventory.suites.length) throw new Error("Journey plan does not cover every inventory suite exactly once");
  return {
    schemaVersion: 1,
    kind: "harvey-journey-run-plan",
    inventorySha256: sha256Text(JSON.stringify(inventory)),
    tasks,
    summary: {
      tasks: tasks.length,
      planned: tasks.filter((task) => task.status === "planned").length,
      rejected: tasks.filter((task) => task.status === "rejected").length,
      suitesCovered: coveredSuites.size,
      testsCovered: coveredTests.size,
    },
  };
}
