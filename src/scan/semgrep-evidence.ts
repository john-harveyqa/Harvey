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
// variables:" / "This is how taint reaches the sink:"). The pysemgrep JSON formatter hands the match to its
// OCaml side with `is_logged_in` false, which is also why `extra.lines` reads "requires login". So the trace
// is recovered from the text channel: one extra run, over only the files that have a taint-mode Harvey rule
// result, with only those rules, keyed back to the JSON result by path, rule id and sink line. A trace
// Semgrep does not print for a result (a registry rule, a rule the re-run does not reproduce) leaves that
// finding without one; nothing is invented. Falsifier for "the JSON never carries it" (exits 0 once it
// does, 1 while it does not, 127 when semgrep is absent):
//   command -v semgrep >/dev/null || exit 127; d=$(mktemp -d) || exit 127; ... (see the MR body for the
//   exact command and its two exit codes).

import { lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { readNamesSafe } from "../fs-walk.js";
import { redactSecrets } from "../secret-redact.js";
import { SNIPPET_LINE_LIMIT, TRACE_STEP_LIMIT, TRACE_TEXT_LIMIT, type SourceSnippet, type TaintTrace, type TaintTraceStep } from "../findings.js";
import { execSemgrep, semgrepCustomRulesDir, type SemgrepResult } from "./semgrep.js";

const SNIPPET_CONTEXT = 2;
const SOURCE_BYTES = 2_000_000;
const TRACE_FILE_LIMIT = 2_000;

const clip = (text: string): string => {
  const redacted = redactSecrets(text.replace(/\s+$/, ""));
  return redacted.length > TRACE_TEXT_LIMIT ? `${redacted.slice(0, TRACE_TEXT_LIMIT - 1)}…` : redacted;
};

/** The file `result.path` names, only when it is a regular file inside `dir` (a symlink out of the target is never read). */
function readableTargetFile(dir: string, path: string): string | undefined {
  try {
    const file = isAbsolute(path) ? path : resolve(dir, path);
    if (!lstatSync(file).isFile()) return undefined;
    const root = realpathSync(dir);
    const real = realpathSync(file);
    return real === root || real.startsWith(`${root}${sep}`) ? real : undefined;
  } catch {
    return undefined;
  }
}

function snippetFor(text: string, line: number): SourceSnippet | undefined {
  const lines = text.split("\n");
  if (line < 1 || line > lines.length) return undefined;
  const start = Math.max(1, line - SNIPPET_CONTEXT);
  const end = Math.min(lines.length, line + SNIPPET_CONTEXT, start + SNIPPET_LINE_LIMIT - 1);
  return { startLine: start, highlight: line, lines: lines.slice(start - 1, end).map((entry) => clip(entry.replace(/\r$/, ""))) };
}

interface HarvestedRule { id: string; body: Record<string, unknown> }

let tracedRulesMemo: Map<string, HarvestedRule> | undefined;

/** Harvey's own taint-mode rules, by id, read from the shipped rule files. */
function taintRules(): Map<string, HarvestedRule> {
  if (tracedRulesMemo) return tracedRulesMemo;
  const rules = new Map<string, HarvestedRule>();
  const dir = semgrepCustomRulesDir();
  for (const name of readNamesSafe(dir).filter((entry) => entry.endsWith(".yml")).sort()) {
    const parsed = parseYaml(readFileSync(join(dir, name), "utf8")) as { rules?: Record<string, unknown>[] } | null;
    for (const rule of parsed?.rules ?? []) {
      if (rule.mode === "taint" && typeof rule.id === "string") rules.set(rule.id, { id: rule.id, body: rule });
    }
  }
  tracedRulesMemo = rules;
  return rules;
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
    const rulePrefix = /^ {4}❯❱ (\S+)\s*$/.exec(raw);
    if (rulePrefix) {
      flush();
      rule = rulePrefix[1]!;
      section = "match";
      matchLine = undefined;
      current = { intermediates: [] };
      continue;
    }
    const pathLine = /^ {4}([^\s❯❰┌│└─].*?)\s*$/.exec(raw);
    if (pathLine) {
      flush();
      path = pathLine[1]!;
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
 * result of a taint-mode Harvey rule whose trace Semgrep prints. Results come back in their input order;
 * the input is not mutated.
 */
export function annotateSemgrepResults(dir: string, results: readonly SemgrepResult[]): SemgrepResult[] {
  const texts = new Map<string, string | undefined>();
  const textOf = (path: string): string | undefined => {
    if (!texts.has(path)) {
      const file = readableTargetFile(dir, path);
      let text: string | undefined;
      if (file) {
        try {
          const content = readFileSync(file);
          text = content.length <= SOURCE_BYTES && !content.includes(0) ? content.toString("utf8") : undefined;
        } catch {
          text = undefined;
        }
      }
      texts.set(path, text);
    }
    return texts.get(path);
  };
  const known = taintRules();
  const traceable = results.flatMap((result, index) => {
    const id = shortRuleId(result.check_id, known);
    return id && result.start?.line ? [{ index, id, path: relative(dir, isAbsolute(result.path) ? result.path : resolve(dir, result.path)) }] : [];
  });
  const traceableByIndex = new Map(traceable.map((entry) => [entry.index, entry]));
  const files = [...new Set(traceable.map((entry) => entry.path))].sort();
  const traces = files.length > 0 && files.length <= TRACE_FILE_LIMIT
    ? traceRun(dir, files, [...new Set(traceable.map((entry) => entry.id))].sort().map((id) => known.get(id)!))
    : new Map<string, ParsedTrace>();
  return results.map((result, index) => {
    const line = result.start?.line;
    const text = line ? textOf(result.path) : undefined;
    const sourceSnippet = text !== undefined && line ? snippetFor(text, line) : undefined;
    const entry = traceableByIndex.get(index);
    const parsed = entry ? traces.get(`${entry.path}\0${entry.id}\0${line}`) : undefined;
    const taintTrace = parsed ? toTrace(parsed) : undefined;
    return sourceSnippet || taintTrace
      ? { ...result, harvey: { ...(taintTrace ? { taintTrace } : {}), ...(sourceSnippet ? { sourceSnippet } : {}) } }
      : result;
  });
}
