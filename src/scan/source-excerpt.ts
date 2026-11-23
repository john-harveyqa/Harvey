// GitLab #1708 / #1866: the few lines of the target around a finding, read at scan time and carried on the
// finding as `sourceSnippet`, so a reviewer sees why the line was flagged without opening the repository.
//
// Semgrep results get theirs in semgrep-evidence.ts. attachSourceExcerpts gives one to every other mechanical
// finding located at `path:line`, through the same helpers, after every producer has run. It also applies one
// credential mask to every excerpt and trace: a line that any credential-class finding flags, from whichever
// producer (the committed-credential and service-role detectors, TruffleHog, gitleaks, Semgrep's secret rules),
// is withheld in every finding's excerpt, its own included. Before #1866 the mask saw only Semgrep's own
// credential results, so a secret that only another producer reported could be quoted in a Semgrep excerpt.

import { SNIPPET_LINE_LIMIT, TRACE_TEXT_LIMIT, type Finding, type SourceSnippet, type TaintTraceStep } from "../findings.js";
import { redactSecrets } from "../secret-redact.js";

const SNIPPET_CONTEXT = 2;
/** A file larger than this, or one holding a NUL byte, gets no excerpt. */
export const SOURCE_BYTES = 2_000_000;

/** Shown where an excerpt or trace line carries a credential that a finding reports (GitLab #1708 fix round 2). */
export const WITHHELD_LINE = "[withheld: this line carries a credential reported as its own finding]";

/** One line of evidence text: trailing space trimmed, secrets redacted, bounded. */
export function clip(text: string): string {
  const redacted = redactSecrets(text.replace(/\s+$/, ""));
  return redacted.length > TRACE_TEXT_LIMIT ? `${redacted.slice(0, TRACE_TEXT_LIMIT - 1)}…` : redacted;
}

const PEM_BLOCK = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;

/**
 * The file text with secrets redacted, or undefined when redaction changed the line count. Redaction runs on
 * the WHOLE text, because a multi-line pattern (a PEM block, GitLab #1711) is defeated by redacting line by
 * line; a redaction that collapses lines would shift every line number. GitLab #1866: a PEM block, the
 * measured case, is first replaced line for line by the redaction marker, so its file keeps an excerpt with
 * every line of the block hidden. Any other collapse still gets no excerpt.
 */
export function redactedLines(text: string): string[] | undefined {
  const lines = text.split("\n");
  const redacted = redactSecrets(text).split("\n");
  if (redacted.length === lines.length) return redacted;
  const blanked = redactSecrets(text.replace(PEM_BLOCK, (block) => block.split("\n").map(() => "[REDACTED]").join("\n"))).split("\n");
  return blanked.length === lines.length ? blanked : undefined;
}

export function snippetFor(lines: readonly string[], line: number): SourceSnippet | undefined {
  if (line < 1 || line > lines.length) return undefined;
  const start = Math.max(1, line - SNIPPET_CONTEXT);
  const end = Math.min(lines.length, line + SNIPPET_CONTEXT, start + SNIPPET_LINE_LIMIT - 1);
  return { startLine: start, highlight: line, lines: lines.slice(start - 1, end).map((entry) => clip(entry.replace(/\r$/, ""))) };
}

const CREDENTIAL_CWE = /CWE-(?:798|259|321|312|522|256|532)\b/;
const CREDENTIAL_WORDS = /secret|credential|password|passwd|private[- ]?key|api[- ]?key|signing[- ]?key|access[- ]?key|service[- ]role/i;

/** A finding about a credential or key, read off its CWE, category and taxonomy. Erring wide only masks more lines. */
function isCredentialFinding(finding: Finding): boolean {
  const cwe = finding.cwe ?? [];
  return cwe.some((entry) => CREDENTIAL_CWE.test(entry)) || CREDENTIAL_WORDS.test(finding.category) || CREDENTIAL_WORDS.test(finding.taxonomy);
}

const LOCATED = /^(.+):(\d+)(?:-(\d+))?$/;

function locate(location: string): { path: string; first: number; last: number } | undefined {
  const match = LOCATED.exec(location);
  if (!match || match[1]!.startsWith("(")) return undefined;
  const first = Number(match[2]);
  const last = match[3] === undefined ? first : Math.max(first, Number(match[3]));
  return first >= 1 ? { path: match[1]!, first, last } : undefined;
}

/**
 * Every mechanical finding located at `path:line` carries a redacted, bounded excerpt read from the scan copy
 * through `read` (the scan context's admitted text, so a declined or unreadable file yields none), and no
 * excerpt or trace quotes a line a credential-class finding flags. Order and every other field are unchanged.
 */
export function attachSourceExcerpts(findings: readonly Finding[], read: (path: string) => string | undefined): Finding[] {
  const credentialLines = new Map<string, Set<number>>();
  for (const finding of findings) {
    const at = isCredentialFinding(finding) ? locate(finding.location) : undefined;
    if (!at) continue;
    const lines = credentialLines.get(at.path) ?? new Set<number>();
    for (let line = at.first; line <= at.last; line += 1) lines.add(line);
    credentialLines.set(at.path, lines);
  }
  const texts = new Map<string, string[] | undefined>();
  const linesOf = (path: string): string[] | undefined => {
    if (!texts.has(path)) {
      const text = read(path);
      texts.set(path, text !== undefined && Buffer.byteLength(text) <= SOURCE_BYTES && !text.includes("\0") ? redactedLines(text) : undefined);
    }
    return texts.get(path);
  };
  return findings.map((finding) => {
    const at = locate(finding.location);
    if (!at) return finding;
    const masked = credentialLines.get(at.path);
    const lines = finding.sourceSnippet ? undefined : linesOf(at.path);
    const snippet = finding.sourceSnippet ?? (lines ? snippetFor(lines, at.first) : undefined);
    const sourceSnippet = snippet && masked ? { ...snippet, lines: snippet.lines.map((entry, i) => masked.has(snippet.startLine + i) ? WITHHELD_LINE : entry) } : snippet;
    const hide = (step: TaintTraceStep): TaintTraceStep => (masked?.has(step.line) ? { line: step.line, text: WITHHELD_LINE } : step);
    const trace = finding.taintTrace;
    const taintTrace = trace && masked ? { source: hide(trace.source), intermediates: trace.intermediates.map(hide), sink: hide(trace.sink) } : trace;
    if (JSON.stringify([sourceSnippet, taintTrace]) === JSON.stringify([finding.sourceSnippet, finding.taintTrace])) return finding;
    return { ...finding, ...(sourceSnippet ? { sourceSnippet } : {}), ...(taintTrace ? { taintTrace } : {}) };
  });
}
