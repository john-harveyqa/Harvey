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
import { isAbsolute, relative, sep } from "node:path";
import { hideQuotedValues, redactSecrets, redactSecretsThen, redactSecretsWithoutQuotedValues } from "../secret-redact.js";
import { relativizeScanScope } from "./scan-scope.js";

const SNIPPET_CONTEXT = 2;
/** A file larger than this, or one holding a NUL byte, gets no excerpt. */
export const SOURCE_BYTES = 2_000_000;

/** Shown where an excerpt or trace line carries a credential that a finding reports (GitLab #1708 fix round 2). */
export const WITHHELD_LINE = "[withheld: this line carries a credential reported as its own finding]";

/** One line of evidence text: trailing space trimmed, secrets redacted, bounded. */
// GitLab #2495 (461-S2-1's rule): the cut is made on main's redaction (the quoted-value pass off); the quoted values the
// clipped line holds are hidden on top of it. 461-R3-1: a hidden value can come out longer than it was (an 8-character
// value becomes the 10-character marker), so the bound is applied again; cutting hidden text only removes characters.
const bounded = (text: string): string => (text.length > TRACE_TEXT_LIMIT ? `${text.slice(0, TRACE_TEXT_LIMIT - 1)}…` : text);
export function clip(text: string): string {
  return clipAs(text, false);
}
// `restore` is true only for a line redactedLines restored with the whole file in view (restoredLines): a caller with no
// file, such as a taint-trace step, restores nothing and reads as main does.
function clipAs(text: string, restore: boolean): string {
  const raw = text.trimEnd();
  const redacted = redactSecretsThen(raw, [], bounded);
  return bounded(restore ? showReferences(redacted, raw) : redacted);
}

// GitLab #2767: a reference to a credential, not a credential: `env(NAME)` (quoted or not), read narrowly so that no
// credential is shown. An angle-bracket placeholder is not restored: it stays hidden as the redactor leaves it (GitLab
// #2851). The name is two or more words of capitals joined by `_`; a word is letters only, or at most 3 characters starting with a letter that may
// hold digits (`S3`); and at least one word is one of REFERENCE_WORDS. A run of random capitals and digits, however it is
// chunked, is none of these. Even then it is put back only where
// - the redactor, run on the name and on the whole reference alone, leaves them as written;
// - the name occurs nowhere else in the text the line is read in, outside a reference of the same form (a credential
//   hidden on another line, `password = <that name>`, would print as `password = env(<that name>)`);
// - the redacted line IS the raw line with the marker in place of exactly such a reference (and the `,`, `;` or closing
//   bracket that ended its token, which the redactor takes with it), character for character everywhere else.
// A line the redactor cut, merged or hid more of than the reference stays hidden. Several references in one line: every
// combination of the first REFERENCE_LIMIT is tried; more are left hidden.
const REFERENCE_WORDS = new Set(["KEY", "KEYS", "SECRET", "TOKEN", "PASSWORD", "PASS", "PWD", "AUTH", "API", "ACCESS", "CREDENTIAL", "CREDENTIALS", "PRIVATE", "CLIENT", "ID"]);
const NAME_WORD = String.raw`(?:[A-Z]+|[A-Z][A-Z0-9]{1,2})`;
const REFERENCE = new RegExp(String.raw`(?<=^|[\s"'\`=:(,])(env\((["']?)(${NAME_WORD}(?:_${NAME_WORD})+)\2\))([,;)\]}]{0,3})`, "g");
const nameOf = (match: RegExpMatchArray): string => match[3]!;
const standsAsWritten = (match: RegExpMatchArray): boolean =>
  nameOf(match).split(/[_-]/).some((word) => REFERENCE_WORDS.has(word)) && redactSecrets(match[1]!) === match[1] && redactSecrets(nameOf(match)) === nameOf(match);
// The name with case and the separators `_` and `-` set aside: `SENDGRID_API_KEY`, `sendgrid-api-key` and `SendgridApiKey` read the same.
// Accents are taken off, compatibility forms (full-width letters) are mapped, and the look-alike letters below are mapped
// to the ASCII letter they pass for, so that a swapped letter does not part a hidden value from the name.
const LOOKALIKES: Record<string, string> = { "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j", "\u0131": "i", "\u03bf": "o", "\u03b1": "a" };
const fold = (text: string): string =>
  text.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase().replace(/[\u0131\u03b1\u03bf\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0455\u0458]/g, (c) => LOOKALIKES[c]!).replace(/[01345]/g, (c) => LEET[c]!).replace(/[^a-z0-9]/g, "");
/** What the whole-file redaction hid: the folded runs, and whether some line with hidden text could not be placed in its raw line. */
interface Hidden {
  runs: string[];
  unplaced: boolean;
  verdicts?: Map<string, boolean>;
}
// Digits that stand in for a letter (leet) are read as that letter, in the name and in what was hidden alike.
const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s" };
// Within two edits (a letter dropped, added or swapped) of `b`: a plain table that stops at the first row whose least cell is over two.
const withinTwoEdits = (a: string, b: string): boolean => {
  if (Math.abs(a.length - b.length) > 2) return false;
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    let least = i;
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min(previous[j]! + 1, row[j - 1]! + 1, previous[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
      least = Math.min(least, row[j]!);
    }
    if (least > 2) return false;
    previous = row;
  }
  return previous[b.length]! <= 2;
};
// A hidden run spells the name when it is a piece of it (3 or more characters) or holds it; shares a stretch of at least
// max(4, min(8, (n-1)/2)) with it, whatever else the redactor hid around it (a URL's user part, a query parameter's name,
// a prefix); or holds a stretch of about its length within two edits of it. A name with two edits has one of its three
// parts whole, so only the places where a part occurs are measured.
const ANCHORS = 64;
const overlapsName = (key: string, run: string): boolean => {
  if ((run.length >= 3 && key.includes(run)) || run.includes(key)) return true;
  const length = Math.max(4, Math.min(8, Math.floor((key.length - 1) / 2)));
  for (let at = 0; at + length <= key.length; at++) if (run.includes(key.slice(at, at + length))) return true;
  // A name of 4 or fewer characters is left to the two checks above; two edits are half of it.
  if (key.length <= 4) return false;
  const third = Math.max(2, Math.floor(key.length / 3));
  const tried = new Set<number>();
  let anchors = 0;
  for (const start of [0, third, 2 * third]) {
    const part = key.slice(start, start + third);
    if (part === "") continue;
    for (let found = run.indexOf(part); found >= 0 && found < run.length; found = run.indexOf(part, found + 1)) {
      // Past ANCHORS places the run is taken as spelling the name: the reference stays hidden.
      if (++anchors > ANCHORS) return true;
      for (let from = found - start - 2; from <= found - start + 2; from++) {
        if (from < 0 || tried.has(from)) continue;
        tried.add(from);
        for (let size = key.length - 2; size <= key.length + 2; size++) {
          if (from + size <= run.length && withinTwoEdits(run.slice(from, from + size), key)) return true;
        }
      }
    }
  }
  return false;
};
const spelledByHidden = (key: string, hidden: Hidden): boolean => {
  hidden.verdicts ??= new Map();
  let verdict = hidden.verdicts.get(key);
  if (verdict === undefined) {
    verdict = hidden.runs.some((run) => overlapsName(key, run));
    hidden.verdicts.set(key, verdict);
  }
  return verdict;
};
// How often each folded name is written as a reference in `context`, read once per context.
const referencesRead: { context?: string; counts?: Map<string, number>; tokens?: Set<string>; folded?: string } = {};
// The name occurs nowhere in `context`, case and separators set aside, as a plain substring (inside a longer token too),
// except inside a reference of the same form and in the one self-referential form, `NAME: env(NAME)` or `NAME = <NAME>`,
// where the first NAME is the key at the start of its line. A credential hidden elsewhere that is the name in any
// spelling, or the name with a few characters added, is a substring of it; one with a few characters taken off is a token
// of the text that the name holds. `hidden` holds the folded text of every run the whole-file redaction hid: one that
// overlaps the name (overlapsName) spells it, so the name is not free; and when a line with hidden text was not placed in
// its raw line, nothing in the file is shown.
function nameIsFree(name: string, context: string, hidden: Hidden): boolean {
  const key = fold(name);
  if (hidden.unplaced || spelledByHidden(key, hidden)) return false;
  if (referencesRead.context !== context || referencesRead.counts === undefined) {
    const counts = new Map<string, number>();
    for (const match of context.matchAll(REFERENCE)) counts.set(fold(nameOf(match)), (counts.get(fold(nameOf(match))) ?? 0) + 1);
    referencesRead.counts = counts;
    referencesRead.tokens = new Set(context.match(/[A-Z0-9_-]{6,}/g));
    referencesRead.folded = fold(context);
    referencesRead.context = context;
  }
  // A token in capitals that is part of the name (the name with a few characters taken off) is as telling; a lower-case
  // `password` key is a word of the name's own kind and is not one.
  for (const token of referencesRead.tokens!) if (token !== name && name.includes(token)) return false;
  let occurrences = 0;
  for (let at = referencesRead.folded!.indexOf(key); at >= 0; at = referencesRead.folded!.indexOf(key, at + 1)) occurrences++;
  const self = new RegExp(String.raw`^[ \t]*${name}[ \t]*[:=][ \t]*["']?env\((["']?)${name}\1\)`, "gim");
  return occurrences === (referencesRead.counts.get(key) ?? 0) + [...context.matchAll(self)].length;
}
// The folded runs of `raw` that `rendered` hides: the characters outside the visible pieces, placed both as early and as
// late as the pieces fit, so that a piece which also occurs inside a hidden value leaves the run whole. A line whose
// pieces do not fit (a URL fragment the redactor rewrote) is reported as unplaced. A reference the redactor took is not a
// value and is set aside.
function hiddenRuns(rendered: string, raw: string): Hidden {
  if (!rendered.includes(HIDDEN)) return { runs: [], unplaced: false };
  const pieces = rendered.split(HIDDEN);
  const first = pieces[0]!;
  const last = pieces[pieces.length - 1]!;
  const masks: boolean[][] = [];
  if (raw.startsWith(first) && raw.endsWith(last) && first.length + last.length <= raw.length) {
    for (const early of [true, false]) {
      const mask: boolean[] = new Array<boolean>(raw.length).fill(true);
      const keep = (from: number, to: number): void => { for (let i = from; i < to; i++) mask[i] = false; };
      keep(0, first.length);
      keep(raw.length - last.length, raw.length);
      let ok = true;
      if (early) {
        let at = first.length;
        for (let i = 1; i < pieces.length - 1 && ok; i++) {
          const found = raw.indexOf(pieces[i]!, at);
          if (found < 0 || found + pieces[i]!.length > raw.length - last.length) ok = false;
          else { keep(found, found + pieces[i]!.length); at = found + pieces[i]!.length; }
        }
      } else {
        let end = raw.length - last.length;
        for (let i = pieces.length - 2; i >= 1 && ok; i--) {
          const found = raw.lastIndexOf(pieces[i]!, end - pieces[i]!.length);
          if (found < first.length || end - pieces[i]!.length < 0) ok = false;
          else { keep(found, found + pieces[i]!.length); end = found; }
        }
      }
      if (ok) masks.push(mask);
    }
  }
  if (masks.length < 2) return { runs: [], unplaced: true };
  const runs: string[] = [];
  for (const mask of masks) {
    let at = 0;
    while (at < raw.length) {
      if (!mask[at]) { at++; continue; }
      let end = at;
      while (end < raw.length && mask[end]) end++;
      const run = fold(raw.slice(at, end).replace(/env\(["']?[A-Za-z0-9_-]+["']?\)/g, ""));
      if (run.length > 0) runs.push(run);
      at = end;
    }
  }
  return { runs, unplaced: false };
}
const REFERENCE_LIMIT = 6;
const HIDDEN = "[REDACTED]";
function showReferences(rendered: string, raw: string, context = raw, hiddenRunsOf: () => Hidden = () => hiddenRuns(rendered, raw)): string {
  // A line that holds neither shape is not read again: a 100 kB line is held to 100 ms in src/secret-redact-wide-shapes.test.ts.
  if (!rendered.includes(HIDDEN) || raw.includes("\n") || (!raw.includes("env(") && !raw.includes("<"))) return rendered;
  const found = [...raw.matchAll(REFERENCE)].filter((match) => standsAsWritten(match) && nameIsFree(nameOf(match), context, hiddenRunsOf()));
  if (found.length === 0 || found.length > REFERENCE_LIMIT) return rendered;
  // Each reference is shown (0), hidden alone (1) or hidden with the punctuation after it (2).
  for (let combination = 3 ** found.length - 1; combination > 0; combination--) {
    let at = 0;
    let candidate = "";
    let rest = combination;
    for (const match of found) {
      const state = rest % 3;
      rest = Math.floor(rest / 3);
      const [whole, reference = ""] = match;
      candidate += raw.slice(at, match.index) + (state === 0 ? whole : state === 1 ? HIDDEN + whole.slice(reference.length) : HIDDEN);
      at = match.index + whole.length;
    }
    if (candidate + raw.slice(at) === rendered) return raw;
  }
  return rendered;
}

// The END label must be the BEGIN label (306-S1-2): a block cut short by a foreign END is left to the
// whole-text redaction, whose collapse keeps the file's excerpt withheld.
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;

/**
 * The file text with secrets redacted, or undefined when redaction changed the line count. Redaction runs on
 * the WHOLE text, because a multi-line pattern (a PEM block, GitLab #1711) is defeated by redacting line by
 * line; a redaction that collapses lines would shift every line number. GitLab #1866: a PEM block, the
 * measured case, is first replaced line for line by the redaction marker, so its file keeps an excerpt with
 * every line of the block hidden. Any other collapse still gets no excerpt.
 */
// The lines of each result of redactedLines that showed a reference, by array: snippetFor restores those and no other.
const restoredLines = new WeakMap<readonly string[], Set<number>>();
export function redactedLines(text: string): string[] | undefined {
  const lines = text.split("\n");
  const restored = new Set<number>();
  // GitLab #2495 (461-S2-1's rule): the line count is judged on main's redaction (the quoted-value pass off); the quoted
  // values are then hidden on top of each line, read in the whole text (a value can open on the line before).
  // 461-R3-2: each line is a redaction of `source`'s line, and the offset steps through `source`, the text the values are
  // read in: after a PEM block blanked to shorter marker lines, the original lines' lengths put every range off.
  const quoted = (redacted: string[], source: string): string[] => {
    const sourceLines = source.split("\n");
    let at = 0;
    const offsets = sourceLines.map((raw) => {
      const start = at;
      at += raw.length + 1;
      return start;
    });
    const hiddenRows = redacted.map((line, i) => hideQuotedValues(line, sourceLines[i]!, source, offsets[i]!));
    let hiddenAll: Hidden | undefined;
    const runsOf = (): Hidden => {
      if (hiddenAll === undefined) {
        const rows = hiddenRows.map((row, i) => hiddenRuns(row, sourceLines[i]!));
        hiddenAll = { runs: rows.flatMap((row) => row.runs), unplaced: rows.some((row) => row.unplaced) };
      }
      return hiddenAll;
    };
    return hiddenRows.map((hidden, i) => {
      const out = showReferences(hidden, sourceLines[i]!, source, runsOf);
      if (out !== hidden) restored.add(i);
      return out;
    });
  };
  const done = (rows: string[]): string[] => {
    restoredLines.set(rows, restored);
    return rows;
  };
  const redacted = redactSecretsWithoutQuotedValues(text).split("\n");
  if (redacted.length === lines.length) return done(quoted(redacted, text));
  const pemBlanked = text.replace(PEM_BLOCK, (block) => block.split("\n").map(() => "[REDACTED]").join("\n"));
  const blanked = redactSecretsWithoutQuotedValues(pemBlanked).split("\n");
  return blanked.length === lines.length ? done(quoted(blanked, pemBlanked)) : undefined;
}

export function snippetFor(lines: readonly string[], line: number): SourceSnippet | undefined {
  if (line < 1 || line > lines.length) return undefined;
  const start = Math.max(1, line - SNIPPET_CONTEXT);
  const end = Math.min(lines.length, line + SNIPPET_CONTEXT, start + SNIPPET_LINE_LIMIT - 1);
  const restored = restoredLines.get(lines);
  return { startLine: start, highlight: line, lines: lines.slice(start - 1, end).map((entry, i) => clipAs(entry.replace(/\r$/, ""), restored?.has(start - 1 + i) ?? false)) };
}

const CREDENTIAL_CWE = /CWE-(?:798|259|321|312|522|256|532)\b/;
const CREDENTIAL_WORDS = /secret|credential|password|passwd|private[- ]?key|api[- ]?key|signing[- ]?key|access[- ]?key|service[- ]role/i;

/** A finding about a credential or key, read off its CWE, category and taxonomy. Erring wide only masks more lines. */
function isCredentialFinding(finding: Finding): boolean {
  const cwe = finding.cwe ?? [];
  return cwe.some((entry) => CREDENTIAL_CWE.test(entry)) || CREDENTIAL_WORDS.test(finding.category) || CREDENTIAL_WORDS.test(finding.taxonomy);
}

/**
 * Where a finding points, as far as an excerpt is concerned: not a line of the current tree (a git-history
 * commit or a built bundle), or a file of it. `placed` is false for an absolute path outside the scan root;
 * `lines` is absent when the location states none (TruffleHog prints `?`, gitleaks may omit it, and many
 * detectors locate a whole file); `scoped` marks a secret scanner's `[<scope>] ` row.
 */
type Located =
  | { kind: "elsewhere" }
  | { kind: "tree"; path: string; placed: boolean; scoped: boolean; lines?: { first: number; last: number } };

const SCOPE_LABEL = /^\[([a-z-]+)\] /;
const HISTORY_SUFFIX = / \(commit [^)]*\)$/;
// GitLab #2153: the migration-SQL producers name the object after the line (`rls.sql:6 (public.profiles.select_self)`,
// `schema.sql:97 (public.set_role(target_user_id, new_role))`), so a trailing qualifier with one level of parentheses
// inside it is read past.
const LINE_SUFFIX = /^(.+?):(\d+|\?)(?:-(\d+))?(?: \((?:[^()]|\([^()]*\))*\))?$/;
const BARE_PATH = /^[^\s()]+$/;
const SECRET_EXPOSURE = "Secret exposure";

/**
 * GitLab #1866 fix round 2 (306-R1-1, 306-S1-1): the one reader of a finding location for excerpts and for
 * the credential mask. It knows the producers' display shapes: a secret scanner's leading `[<scope>] `
 * (src/scan/secrets.ts: `source`, `git-history`, `bundle`), a history row's trailing ` (commit …)`, a
 * TruffleHog Filesystem path printed as the tool gave it (absolute, or under the scan-scope scratch
 * directory), an unknown line (`:?`) and a line range (`:5-13`, which gitleaks prints for a multi-line match
 * since fix round 3). Undefined for a location that names no file (`(repo-wide)`).
 */
function locateFinding(location: string, root: string | undefined): Located | undefined {
  let rest = location;
  const scope = SCOPE_LABEL.exec(rest);
  if (scope) rest = rest.slice(scope[0].length);
  if (HISTORY_SUFFIX.test(rest) || (scope && scope[1] !== "source")) return { kind: "elsewhere" };
  const match = LINE_SUFFIX.exec(rest);
  const rawPath = match ? match[1]! : BARE_PATH.test(rest) ? rest : undefined;
  if (rawPath === undefined || rawPath.startsWith("(")) return undefined;
  let path = relativizeScanScope(rawPath).replace(/^\.\//, "");
  let placed = true;
  if (isAbsolute(path)) {
    const inside = root === undefined ? undefined : relative(root, path);
    if (inside === undefined || inside === "" || inside.startsWith("..") || isAbsolute(inside)) placed = false;
    else path = inside.split(sep).join("/");
  }
  const first = match && match[2] !== "?" ? Number(match[2]) : 0;
  const last = match?.[3] === undefined ? first : Math.max(first, Number(match[3]));
  return { kind: "tree", path, placed, scoped: scope !== null, ...(first >= 1 ? { lines: { first, last } } : {}) };
}

/**
 * Every mechanical finding located at `path:line` carries a redacted, bounded excerpt read from the scan copy
 * through `read` (the scan context's admitted text, so a declined or unreadable file yields none), and no
 * excerpt or trace quotes a line a credential-class finding flags. Order and every other field are unchanged.
 *
 * Fail closed where a credential line is known to exist but is not placed (fix round 3, 306-R2-1): a secret
 * scanner row or a `Secret exposure` row with no stated line, and a line-located credential row whose path is
 * outside the root or does not read, withhold every excerpt and trace line of that file. A whole-file row from
 * another detector (an unscoped service-role write, a sensitive console log) names no line to protect and
 * withholds nothing. A path outside the root matches the scan-relative path it ends with; a scan-relative
 * path matches only itself.
 */
export function attachSourceExcerpts(findings: readonly Finding[], read: (path: string) => string | undefined, root?: string): Finding[] {
  const credentialLines = new Map<string, Set<number>>();
  const withheldPaths = new Set<string>();
  for (const finding of findings) {
    if (!isCredentialFinding(finding)) continue;
    const at = locateFinding(finding.location, root);
    if (!at || at.kind === "elsewhere") continue;
    if (!at.lines) {
      if (at.scoped || finding.category === SECRET_EXPOSURE) withheldPaths.add(at.path);
      continue;
    }
    if (!at.placed || read(at.path) === undefined) {
      withheldPaths.add(at.path);
      continue;
    }
    const lines = credentialLines.get(at.path) ?? new Set<number>();
    for (let line = at.lines.first; line <= at.lines.last; line += 1) lines.add(line);
    credentialLines.set(at.path, lines);
  }
  const fullyWithheld = (path: string): boolean => [...withheldPaths].some((named) => named === path || (isAbsolute(named) && named.endsWith(`/${path}`)));
  const texts = new Map<string, string[] | undefined>();
  const linesOf = (path: string): string[] | undefined => {
    if (!texts.has(path)) {
      const text = read(path);
      texts.set(path, text !== undefined && Buffer.byteLength(text) <= SOURCE_BYTES && !text.includes("\0") ? redactedLines(text) : undefined);
    }
    return texts.get(path);
  };
  return findings.map((finding) => {
    const at = locateFinding(finding.location, root);
    if (!at || at.kind === "elsewhere") return finding;
    const withheld = fullyWithheld(at.path);
    const masked = credentialLines.get(at.path);
    const hidden = (line: number): boolean => withheld || masked?.has(line) === true;
    const firstLine = at.placed ? at.lines?.first : undefined;
    const lines = finding.sourceSnippet || withheld || firstLine === undefined ? undefined : linesOf(at.path);
    const snippet = withheld ? undefined : finding.sourceSnippet ?? (lines && firstLine !== undefined ? snippetFor(lines, firstLine) : undefined);
    const sourceSnippet = snippet && masked ? { ...snippet, lines: snippet.lines.map((entry, i) => masked.has(snippet.startLine + i) ? WITHHELD_LINE : entry) } : snippet;
    const hide = (step: TaintTraceStep): TaintTraceStep => (hidden(step.line) ? { line: step.line, text: WITHHELD_LINE } : step);
    const trace = finding.taintTrace;
    const taintTrace = trace && (masked || withheld) ? { source: hide(trace.source), intermediates: trace.intermediates.map(hide), sink: hide(trace.sink) } : trace;
    if (JSON.stringify([sourceSnippet, taintTrace]) === JSON.stringify([finding.sourceSnippet, finding.taintTrace])) return finding;
    const next: Finding = { ...finding, ...(taintTrace ? { taintTrace } : {}) };
    if (sourceSnippet) next.sourceSnippet = sourceSnippet;
    else delete next.sourceSnippet;
    return next;
  });
}
