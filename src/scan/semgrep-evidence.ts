// GitLab #1708: the evidence a reviewer needs to see why a Semgrep line was flagged, without redoing the
// analysis, read at scan time and carried on the finding.
//
//   * sourceSnippet: a few lines of the target around the match, redacted by the repository's secret
//     redaction before they are stored.
//   * taintTrace: the source -> intermediate variables -> sink path of a taint-mode Harvey rule.
//
// MEASURED 2026-11-09 (semgrep 1.173.0, the CI pin): `--json --dataflow-traces` does NOT carry the trace
// for a local rule. `extra.dataflow_trace` is absent from the JSON and `codeFlows` from `--sarif`, while the
// same run in text mode prints it ("Taint comes from:" / "Taint flows through these intermediate
// variables:" / "This is how taint reaches the sink:"). The JSON also carries `extra.lines: "requires login"`,
// and the installed formatter hands field filtering to a login-aware step; whether the trace is one of the
// fields it drops was not isolated. So the trace is recovered from the text channel: one extra run, over only
// the files that have a taint-mode rule result (Harvey's own, or since GitLab #1866 a registry pack's), with
// only those rules, keyed back to the JSON result by path, rule id and the line the match starts on. A result
// Semgrep prints no trace for (a rule the re-run does not reproduce) leaves that finding without one; nothing
// is invented. GitLab #1866 carries the falsifier for "the JSON never carries it" (1 while it does not, 127
// when semgrep is absent).

import { lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { readNamesSafe } from "../fs-walk.js";
import { TRACE_STEP_LIMIT, type TaintTrace, type TaintTraceStep } from "../findings.js";
import { execSemgrep, semgrepCustomRulesDir, type SemgrepResult } from "./semgrep.js";
import { listedCredentialMatcher } from "./secrets.js";
import { clip, redactedLines, snippetFor, SOURCE_BYTES, WITHHELD_LINE } from "./source-excerpt.js";

const TRACE_FILE_LIMIT = 2_000;

/** The file `result.path` names, only when it is a regular file inside `dir` (a symlink out of the target is never read). */
function readableTargetFile(dir: string, path: string): string | undefined {
  try {
    const file = isAbsolute(path) ? path : resolve(dir, path);
    if (!lstatSync(file).isFile()) return undefined;
    const root = realpathSync.native(dir);
    const real = realpathSync.native(file);
    return real === root || real.startsWith(`${root}${sep}`) ? real : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A result about a credential or key: its excerpt would quote the very secret the finding reports, so it
 * carries no excerpt and no trace (GitLab #1708 fix round). Read off the rule's CWE and its id.
 */
const SECRET_CWE = /CWE-(?:798|259|321|312|522|256|532)\b/;
// `token`, `jwt` and `hardcoded` alone are not here: they name non-credential rules too (harvey-insecure-random-token),
// and a real hardcoded credential carries CWE-798 or one of the words below.
const SECRET_RULE = /secret|credential|password|passwd|private-key|api-key|apikey|bcrypt|hmac|signing-key|access-key/i;
function isSecretClassResult(result: SemgrepResult): boolean {
  const cwe = result.extra?.metadata?.cwe;
  return SECRET_RULE.test(result.check_id) || (Array.isArray(cwe) ? cwe : cwe ? [cwe] : []).some((entry) => SECRET_CWE.test(entry));
}

/** GitLab#3921: whether a result is a credential-class match on one of the secret scan's values in `listed` (listedCredentialMatcher). */
export function listedCredentialResult(listed: ReadonlyMap<string, ReadonlySet<string>>, dir: string): (result: SemgrepResult) => boolean {
  const listedAt = listedCredentialMatcher(listed);
  return (result) => {
    const { line } = result.start ?? {};
    const from = result.start?.offset;
    const to = result.end?.offset;
    return isSecretClassResult(result) && line !== undefined && from !== undefined && to !== undefined && listedAt(resolve(dir, result.path), line, from, to);
  };
}

/**
 * Lines a credential-class result flags, by file. A finding of any other rule on the same line quotes the same
 * literal in its excerpt (a hardcoded fallback beside a read of the same variable), so those lines are masked
 * for every result in the file, whatever rule carries the excerpt.
 */
function credentialLines(dir: string, results: readonly SemgrepResult[]): Map<string, Set<number>> {
  const flagged = new Map<string, Set<number>>();
  for (const result of results) {
    const first = result.start?.line;
    if (!first || !isSecretClassResult(result)) continue;
    const file = relative(dir, isAbsolute(result.path) ? result.path : resolve(dir, result.path));
    const lines = flagged.get(file) ?? new Set<number>();
    for (let line = first; line <= Math.max(first, result.end?.line ?? first); line += 1) lines.add(line);
    flagged.set(file, lines);
  }
  return flagged;
}

interface HarvestedRule { id: string; body: Record<string, unknown> }

let tracedRulesMemo: Map<string, HarvestedRule> | undefined;
let registryRulesMemo: { key: string; rules: Map<string, HarvestedRule> } | undefined;

function harvestTaintRules(files: readonly string[], into: Map<string, HarvestedRule>): void {
  for (const file of files) {
    const parsed = parseYaml(readFileSync(file, "utf8")) as { rules?: Record<string, unknown>[] } | null;
    for (const rule of parsed?.rules ?? []) {
      if (rule.mode === "taint" && typeof rule.id === "string" && !into.has(rule.id)) into.set(rule.id, { id: rule.id, body: rule });
    }
  }
}

/**
 * The taint-mode rules a result can be traced with, by id: Harvey's own (the shipped rule files) and, since
 * GitLab #1866, those of the registry packs the scan ran (`registryConfigs`, the materialized pack files).
 * A registry rule's id is the full dotted id Semgrep reports as the result's check_id.
 */
function taintRules(registryConfigs: readonly string[]): Map<string, HarvestedRule> {
  if (!tracedRulesMemo) {
    const dir = semgrepCustomRulesDir();
    tracedRulesMemo = new Map();
    harvestTaintRules(readNamesSafe(dir).filter((entry) => entry.endsWith(".yml")).sort().map((name) => join(dir, name)), tracedRulesMemo);
  }
  if (registryConfigs.length === 0) return tracedRulesMemo;
  // One entry: a scan annotates against one materialized pack set, and a long corpus run must not keep every one.
  const key = registryConfigs.join("\0");
  if (registryRulesMemo?.key !== key) {
    const rules = new Map<string, HarvestedRule>();
    harvestTaintRules(registryConfigs, rules);
    registryRulesMemo = { key, rules };
  }
  return new Map([...registryRulesMemo.rules, ...tracedRulesMemo]);
}

function shortRuleId(checkId: string, known: ReadonlyMap<string, HarvestedRule>): string | undefined {
  return [...known.keys()].find((id) => checkId === id || checkId.endsWith(`.${id}`));
}

type StepList = { line: number; texts: string[] }[];

interface ParsedTrace { source?: StepList; intermediates: StepList; sink?: StepList }

const ANSI = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");
const NUMBERED = /^\s+(\d+)┆ ?(.*)$/;

/**
 * Read the per-finding blocks of `semgrep scan --dataflow-traces` text output into traces keyed by
 * `path`, rule id and the line the match starts on. A block is a 4-space path line, a 4-space `❯❱ <rule>`
 * line, the message, the matched lines, then the three trace sections when the match has a trace.
 */
export function parseDataflowText(output: string): Map<string, ParsedTrace> {
  const traces = new Map<string, ParsedTrace>();
  let path: string | undefined;
  let rule: string | undefined;
  let section: "match" | "source" | "intermediates" | "sink" = "match";
  let matchLine: number | undefined;
  let current: ParsedTrace | undefined;
  // Semgrep prints a blank row between two trace steps, so a step that spans lines is the numbered rows with none between them.
  let previousWasNumbered = false;
  const flush = (): void => {
    if (path && rule && matchLine !== undefined && current?.source && current.sink) traces.set(`${path}\0${rule}\0${matchLine}`, current);
    current = undefined;
  };
  for (const raw of output.replace(ANSI, "").split("\n")) {
    // The severity glyph varies: `❯❱` for a WARNING rule, `❯❯❱` for an ERROR one (most registry taint rules,
    // GitLab #1866), which Semgrep prints one column further left.
    const rulePrefix = /^ {3,5}❯*❱ (\S+)\s*$/.exec(raw);
    if (rulePrefix) {
      flush();
      rule = rulePrefix[1]!;
      section = "match";
      matchLine = undefined;
      current = { intermediates: [] };
      continue;
    }
    // A second match of the same rule in the same file follows a `⋮┆----` row, with no new rule line. Before
    // GitLab #1866 it was read into the first match's trace: its source replaced the first one's, under the
    // first match's line.
    if (/^\s+⋮┆-+\s*$/.test(raw)) {
      flush();
      section = "match";
      matchLine = undefined;
      current = rule ? { intermediates: [] } : undefined;
      previousWasNumbered = false;
      continue;
    }
    const pathLine = /^ {4}([^\s❯❰┌│└─][\s\S]*)$/.exec(raw);
    if (pathLine) {
      flush();
      path = pathLine[1]!.trimEnd();
      rule = undefined;
      continue;
    }
    if (!current) continue;
    if (/^\s+Taint comes from:\s*$/.test(raw)) { section = "source"; current.source = []; continue; }
    if (/^\s+Taint flows through these intermediate variables:\s*$/.test(raw)) { section = "intermediates"; continue; }
    if (/^\s+This is how taint reaches the sink:\s*$/.test(raw)) { section = "sink"; current.sink = []; continue; }
    const numbered = NUMBERED.exec(raw);
    const continuing = previousWasNumbered;
    previousWasNumbered = numbered !== null;
    if (!numbered) continue;
    const line = Number(numbered[1]);
    const text = numbered[2]!;
    if (section === "match") {
      matchLine ??= line;
    } else {
      const list = section === "source" ? current.source! : section === "sink" ? current.sink! : current.intermediates;
      const last = list.at(-1);
      // A step that spans lines prints one numbered row per line; consecutive numbers continue the step.
      if (continuing && last && line === last.line + last.texts.length) last.texts.push(text);
      else list.push({ line, texts: [text] });
    }
  }
  flush();
  return traces;
}

const step = (entry: { line: number; texts: string[] }): TaintTraceStep => ({ line: entry.line, text: clip(entry.texts.join("\n")) });

function toTrace(parsed: ParsedTrace): TaintTrace | undefined {
  const source = parsed.source?.[0];
  const sink = parsed.sink?.[0];
  if (!source || !sink) return undefined;
  // Semgrep lists the source line and each assignment again under "intermediate variables" (and a variable
  // read twice twice), so a step that repeats the source, the sink or an earlier step is dropped.
  const seen = new Set([step(source), step(sink)].map((entry) => `${entry.line}\0${entry.text}`));
  const intermediates = parsed.intermediates.map(step).filter((entry) => {
    const key = `${entry.line}\0${entry.text}`;
    return seen.has(key) ? false : (seen.add(key), true);
  });
  return { source: step(source), intermediates: intermediates.slice(0, TRACE_STEP_LIMIT), sink: step(sink) };
}

function traceRun(dir: string, files: string[], rules: HarvestedRule[]): Map<string, ParsedTrace> {
  const scratch = mkdtempSync(join(tmpdir(), "harvey-semgrep-trace-"));
  try {
    const config = join(scratch, "taint-rules.yml");
    writeFileSync(config, stringifyYaml({ rules: rules.map((rule) => rule.body) }));
    const run = execSemgrep([
      "--x-parmap", "-j", "1", "--config", config, "--dataflow-traces", "--metrics=off", "--disable-version-check",
      "--disable-nosem", "--timeout", "0", "--no-rewrite-rule-ids", "--quiet", "--max-lines-per-finding", "0", "--max-chars-per-line", "1000",
      ...files,
    ], 128, dir);
    return "failure" in run ? new Map() : parseDataflowText(run.out);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/**
 * Attach `harvey.sourceSnippet` to every result whose file can be read, and `harvey.taintTrace` to every
 * result of a taint-mode rule (Harvey's, or a registry pack's in `registryConfigs`) whose trace Semgrep
 * prints, and `harvey.credentialEndLine` to every credential-class result whose match runs over several lines:
 * the finding's location names only the first (GitLab #3147). Results come back in their input order; the input is not mutated.
 */
export function annotateSemgrepResults(dir: string, results: readonly SemgrepResult[], registryConfigs: readonly string[] = []): SemgrepResult[] {
  const texts = new Map<string, string[] | undefined>();
  const textOf = (path: string): string[] | undefined => {
    if (!texts.has(path)) {
      const file = readableTargetFile(dir, path);
      let text: string[] | undefined;
      if (file) {
        try {
          const content = readFileSync(file);
          text = content.length <= SOURCE_BYTES && !content.includes(0) ? redactedLines(content.toString("utf8")) : undefined;
        } catch {
          text = undefined;
        }
      }
      texts.set(path, text);
    }
    return texts.get(path);
  };
  const known = taintRules(registryConfigs);
  const flagged = credentialLines(dir, results);
  const traceable = results.flatMap((result, index) => {
    const id = shortRuleId(result.check_id, known);
    return id && result.start?.line && !isSecretClassResult(result) ? [{ index, id, path: relative(dir, isAbsolute(result.path) ? result.path : resolve(dir, result.path)) }] : [];
  });
  const traceableByIndex = new Map(traceable.map((entry) => [entry.index, entry]));
  const files = [...new Set(traceable.map((entry) => entry.path))].sort();
  const traces = files.length > 0 && files.length <= TRACE_FILE_LIMIT
    ? traceRun(dir, files, [...new Set(traceable.map((entry) => entry.id))].sort().map((id) => known.get(id)!))
    : new Map<string, ParsedTrace>();
  return results.map((result, index) => {
    const line = result.start?.line;
    const endLine = result.end?.line;
    if (isSecretClassResult(result)) return line && endLine && endLine > line ? { ...result, harvey: { credentialEndLine: endLine } } : result;
    const text = line ? textOf(result.path) : undefined;
    const masked = flagged.get(relative(dir, isAbsolute(result.path) ? result.path : resolve(dir, result.path)));
    const snippet = text !== undefined && line ? snippetFor(text, line) : undefined;
    const sourceSnippet = snippet && masked ? { ...snippet, lines: snippet.lines.map((entry, i) => masked.has(snippet.startLine + i) ? WITHHELD_LINE : entry) } : snippet;
    const entry = traceableByIndex.get(index);
    const parsed = entry ? traces.get(`${entry.path}\0${entry.id}\0${line}`) : undefined;
    const trace = parsed ? toTrace(parsed) : undefined;
    const hide = (stepEntry: TaintTraceStep): TaintTraceStep => (masked?.has(stepEntry.line) ? { line: stepEntry.line, text: WITHHELD_LINE } : stepEntry);
    const taintTrace = trace && masked ? { source: hide(trace.source), intermediates: trace.intermediates.map(hide), sink: hide(trace.sink) } : trace;
    return sourceSnippet || taintTrace
      ? { ...result, harvey: { ...(taintTrace ? { taintTrace } : {}), ...(sourceSnippet ? { sourceSnippet } : {}) } }
      : result;
  });
}
