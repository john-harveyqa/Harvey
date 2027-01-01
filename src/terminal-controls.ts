// GitLab #1593: text a child process wrote for a TERMINAL reached the client's Module coverage table. Kept apart from
// src/terminal-text.ts, whose module setup reads the temporary folder, so a module that only strips escapes (the git
// launcher's push summary, GitLab #2504) imports nothing that runs at load.

import { heldCredentials, hideDottedPasswdThrough, hideQuotedValuesJoined, redactSecrets } from "./secret-redact.js";

// CSI (`ESC [ … final`), OSC (`ESC ] … BEL|ST`) and the two-byte escapes, then CSI and OSC from their 8-bit openers. An
// 8-bit OSC counts only with its end on the same line: without one, what follows it is kept as text (GitLab #4025).
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const ANSI_ESCAPE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])|\x9b[0-?]*[@-~]|\x9d[^\x07\x1b\x9c\x9d\n]*(?:\x07|\x1b\\|\x9c)/g;
// Every other C0 and C1 control except tab and newline, plus DEL. `\r` goes too: a progress bar redraws
// a line with it, and a report cell is not a terminal.
// eslint-disable-next-line no-control-regex -- matching control characters is this module's job
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;

/** Remove terminal escape sequences and control characters; keep the words. */
export function stripTerminalControls(text: string): string {
  return text.replace(ANSI_ESCAPE, "").replace(CONTROL, "");
}

// Every sequence a terminal reads, for the readings below: CSI and OSC, the strings DCS, SOS, PM and APC start where their
// terminator is there, character-set selections, the two-byte escapes, their 8-bit forms, and each control on its own. No
// payload holds what opens another string, so a run of openers is read once.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const SEQUENCE = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x90\x98\x9c\x9e\x9f]*(?:\x07|\x1b\\|\x9c)|\x1b[ -/]+[0-~]|\x1b[0-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
// The sequences whose own letters may be the text's: every one but CSI and OSC.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const LETTERS_AFTER = /^\x1b(?![[\]])[ -~]/;
const withoutSequences = (text: string): string => text.replace(SEQUENCE, "");

/** The fewest characters a held value may keep once its own controls are out for that spelling to be searched for. */
const MIN_SPELLING = 8;
/** Every held value as it is held and with its own terminal controls removed, for a search of text that lost them. */
export function heldSpellings(held: readonly string[]): string[] {
  // A value holding a NUL is one the redactor composed for its own search, never a text.
  const plain = held.filter((value) => !value.includes("\0")).flatMap((value) => [stripTerminalControls(value), withoutSequences(value)]);
  return [...new Set([...held, ...plain.filter((value) => value.length >= MIN_SPELLING)])];
}

// What Node's stripVTControlCharacters removes from a line, on any Node line Harvey runs on, as a pattern: the function gives
// no positions, and 24.24's takes other sequences than 22.22's and 24.19's do. Every sequence one of them takes whole is taken
// (GitLab #4174). Left out: a title that holds a line end, which 24.24 takes with the lines in it, and a title with more than
// 8 further openers inside it, a bound without which a long run of openers is read again from each of them.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const NODE_SEQUENCE = /\x1b\][^\x07\x1b\x9c\n]*(?:\x1b(?![\]\x5c])[^\x07\x1b\x9c\n]*)*(?:\x1b\][^\x07\x1b\x9c\n]*(?:\x1b(?![\]\x5c])[^\x07\x1b\x9c\n]*)*){0,8}(?:\x07|\x1b\x5c|\x9c)|[\x1b\x9b](?=([[\]()#;?]*))\1(?:(?:[a-zA-Z\d]+(?:;[-a-zA-Z\d/#&.:=?%@~_]*)*)?(?:\x07|\x1b\x5c|\x9c)|(?:(?:\d{1,4}(?:[;:]\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~])|(?<=;[#?]*)[-a-zA-Z\d/#&.:=?%@~_]+(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*(?:\x07|\x1b\x5c|\x9c))/g;

/** What a site takes out of a text before it redacts it: each pattern in turn, from what the one before it left. */
type Removal = readonly RegExp[];
const REMOVED: Removal = [ANSI_ESCAPE, CONTROL];
/** For a site that removes nothing before it redacts. */
export const NOTHING_REMOVED: Removal = [];
/** stripTerminalControls run on each line by itself: a link's text does not carry over a line end. */
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
export const REMOVED_BY_LINE: Removal = [/\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[@-Z\\-_])|\x9b[0-?]*[@-~]|\x9d[^\x07\x1b\x9c\x9d\n]*(?:\x07|\x1b\\|\x9c)/g, CONTROL];
/** What Node's stripVTControlCharacters removes, on each Node line. */
export const NODE_REMOVED: Removal = [NODE_SEQUENCE];

// The removals as they were before they took more (GitLab #4025, #4174). They are still read, and only to hide: a label in a
// part that is taken out now stood before the value after it.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const FORMER_REMOVED: Removal = [/\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g, /[\x00-\x08\x0b-\x1f\x7f]/g];
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const FORMER_NODE_SEQUENCE = /[\x1b\x9b][[\]()#;?]{0,16}(?:(?:(?:(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*|[a-zA-Z\d]+(?:;[-a-zA-Z\d/#&.:=?%@~_]*)*)?(?:\x07|\x1b\x5c|\x9c))|(?:(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-ntqry=><~]))/g;
/** REMOVED_BY_LINE as it was, which left the 8-bit controls in a line. */
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
export const FORMER_REMOVED_BY_LINE: Removal = [/\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g, FORMER_REMOVED[1]!];
/** Part of what Node's function removes. The M8 detail compares its two readings through it (src/mutation-scan.ts). */
export const NODE_PARTLY_REMOVED: Removal = [FORMER_NODE_SEQUENCE];
// A title the pattern above did not take the opener of, and all after it.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const LEFT_TITLE = /\x1b\][\s\S]*/g;

/** A site's redaction of a text, and the one its other readings are given. */
export interface TerminalRedactor {
  redact: (text: string) => string;
  read: (text: string) => string;
  /** The redactions a later step can make of the result, where they are not those with the values this process holds. */
  later?: readonly ((text: string) => string)[];
}
const laterWith = (held: readonly string[]): readonly ((text: string) => string)[] => [(text) => redactSecrets(text, held), (text) => hideQuotedValuesJoined(redactSecrets(text, held))];
const laterThan = (redactor: TerminalRedactor): readonly ((text: string) => string)[] => redactor.later ?? laterWith(heldCredentials());
/** `redact` with the held values as they are held, and for the readings with every spelling of them. */
export function heldRedactor(held: readonly string[], redact: (text: string, held: readonly string[]) => string): TerminalRedactor {
  const spelled = heldSpellings(held);
  const own = (text: string): string => redact(text, held);
  return { redact: own, read: spelled.length === new Set(held).size ? own : (text) => redact(text, spelled), later: laterWith(held) };
}

/** The steps a site takes, in this order. Each result is the one it had before other readings were made. */
interface TerminalSite {
  /** What is taken out first; stripTerminalControls' removal without it. */
  removes?: Removal;
  /** The redaction `rewrite` or a later step makes by itself, for a site whose `redact` leaves the text as it is. */
  within?: (text: string) => string;
  /** A rewrite of the redacted text that reads each line by itself and keeps the number of lines (its local paths). */
  rewrite?: (text: string) => string;
  /** What is kept of the rewritten text: a cut, its lines joined. */
  cut?: (text: string) => string;
  /** What is hidden on top of `cut`'s result: `shown` gives that, made once and only when it is asked for, `text` is what
   *  was redacted and `redacted` its redaction. */
  finish?: (shown: () => string, text: string, redacted: string) => string;
  /** For a site whose result is redacted again: that redaction. Its steps then run inside hideDottedPasswdThrough. */
  again?: (shown: string) => string;
  /** The caller cuts or reads the result again: what is hidden is written `*`, one for each character. */
  sameLength?: boolean;
  /** Only the first or last few thousand characters are ever printed, by `cut` or by the caller's own cut, so only those of a
   *  long text are read again. */
  ends?: boolean;
  /** Only the readings made before GitLab #4025 are made, and an 8-bit opener's link is left in the text: for a caller that
   *  prints nothing new where those readings let it print nothing. */
  asBefore?: boolean;
}

// One reading of a text: its characters, and for each the place it has in the text (-1 for one the reading put in).
interface Reading { text: string; at: Int32Array }
const wholeReading = (text: string): Reading => ({ text, at: Int32Array.from({ length: text.length }, (_, i) => i) });
function without(source: Reading, sequences: RegExp, instead?: (sequence: string, index: number) => { text: string; from?: number }): Reading {
  const parts: string[] = [];
  let at = new Int32Array(source.text.length);
  let length = 0;
  let from = 0;
  const copy = (to: number): void => {
    if (to === from) return;
    parts.push(source.text.slice(from, to));
    at.set(source.at.subarray(from, to), length);
    length += to - from;
  };
  for (const match of source.text.matchAll(sequences)) {
    copy(match.index);
    const put = instead?.(match[0], match.index);
    if (put) {
      parts.push(put.text);
      // What is put in can be longer than what it stands for.
      if (length + put.text.length + source.text.length - match.index > at.length) {
        const larger = new Int32Array(2 * at.length + 16);
        larger.set(at);
        at = larger;
      }
      for (let k = 0; k < put.text.length; k++) at[length++] = put.from === undefined ? -1 : source.at[match.index + put.from + k]!;
    }
    from = match.index + match[0].length;
  }
  if (from === 0) return source;
  copy(source.text.length);
  return { text: parts.join(""), at: at.subarray(0, length) };
}
const removedFrom = (whole: Reading, removes: Removal): Reading => removes.reduce((left, sequences) => without(left, sequences), whole);

/** The part of `raw` that `removes` leaves as the characters `from` to `to` of what it leaves, the controls inside it kept,
 *  and with `beside` those right before and after it: what they take there can be a value's first or last characters. */
export function withControls(raw: string, removes: Removal, from: number, to: number, beside: boolean): string {
  const { at } = removedFrom(wholeReading(raw), removes);
  if (to <= from) return "";
  return beside ? raw.slice(from > 0 ? at[from - 1]! + 1 : 0, to < at.length ? at[to] : raw.length) : raw.slice(at[from]!, at[to - 1]! + 1);
}

// A word the controls cut into three or more parts can hold a value that starts at one of them and ends at another. Each
// stretch of its parts is read on a line of its own; the whole word and each part alone are in the other readings.
const MAX_PARTS = 16;
function stretches(joined: Reading): Reading {
  const parts: string[] = [];
  const at: number[] = [];
  let budget = 4 * joined.text.length + 4_096;
  for (const { 0: run, index } of joined.text.matchAll(/\S+/g)) {
    const bounds = [0];
    for (let i = 1; i < run.length; i++) if (joined.at[index + i]! !== joined.at[index + i - 1]! + 1) bounds.push(i);
    if (bounds.length < 3 || bounds.length > MAX_PARTS) continue;
    bounds.push(run.length);
    for (let a = 0; a < bounds.length - 1; a++) {
      for (let b = a + 2; b < bounds.length; b++) {
        if (a === 0 && b === bounds.length - 1) continue;
        const stretch = run.slice(bounds[a], bounds[b]);
        if (stretch.length < MIN_SPELLING || (budget -= stretch.length + 3) < 0) continue;
        parts.push(stretch, "\n;\n");
        for (let i = bounds[a]!; i < bounds[b]!; i++) at.push(joined.at[index + i]!);
        at.push(-1, -1, -1);
      }
    }
  }
  return { text: parts.join(""), at: Int32Array.from(at) };
}

/**
 * Where `run` starts, reading `text` from the boundary `from` forward (1) or back (-1) to its first occurrence, or -1.
 * Knuth-Morris-Pratt, so each placement above reads the text once: indexOf and lastIndexOf compare a long repetitive run
 * again from each start, which is quadratic when a hidden stretch repeats it (review 335-S1-1).
 */
export function findRun(text: string, run: string, from: number, step: 1 | -1): number {
  if (run.length === 0) return from;
  const first = step === 1 ? 0 : run.length - 1;
  const border = new Int32Array(run.length);
  for (let index = 1, matched = 0; index < run.length; index++) {
    const unit = run.charCodeAt(first + step * index);
    while (matched > 0 && unit !== run.charCodeAt(first + step * matched)) matched = border[matched - 1]!;
    if (unit === run.charCodeAt(first + step * matched)) matched++;
    border[index] = matched;
  }
  for (let at = step === 1 ? from : from - 1, matched = 0; at >= 0 && at < text.length; at += step) {
    const unit = text.charCodeAt(at);
    while (matched > 0 && unit !== run.charCodeAt(first + step * matched)) matched = border[matched - 1]!;
    if (unit === run.charCodeAt(first + step * matched)) matched++;
    if (matched === run.length) return step === 1 ? at + 1 - run.length : at;
  }
  return -1;
}

const MARKER = "[REDACTED]";
const alike = (text: string): string => text.replaceAll("#", "?");
// Where each stretch `redacted` shows of `text` can stand: from its first possible place (`left`) to its last (`right`), in
// order, the first at the start and the last at the end. An http query's `#` is written `?`. `open`: `redacted` is only an
// end of the whole text's redaction, so its first (or, for a start, its last) stretch stands anywhere.
interface Placed { pieces: string[]; left: number[]; right: number[]; shownFrom: number[] }
function placed(text: string, redacted: string, open?: "start" | "end"): Placed | undefined {
  const plain = alike(text);
  const pieces = alike(redacted).split(MARKER);
  const last = pieces.length - 1;
  const left: number[] = [];
  const right = new Array<number>(pieces.length);
  if (open !== "start" && !plain.startsWith(pieces[0]!)) return undefined;
  if (open !== "end" && !plain.endsWith(pieces[last]!)) return undefined;
  if (last === 0 && open === undefined && plain.length !== pieces[0]!.length) return undefined;
  for (let i = 0, from = 0; i <= last; i++) {
    if (i === last && open !== "end") left.push(plain.length - pieces[i]!.length);
    else left.push(i === 0 && open !== "start" ? 0 : findRun(plain, pieces[i]!, from, 1));
    if (left[i]! < from) return undefined;
    from = left[i]! + pieces[i]!.length;
  }
  for (let i = last, to = plain.length; i >= 0; i--) {
    if (i === 0 && open !== "start") right[i] = 0;
    else right[i] = i === last && open !== "end" ? left[i]! : pieces[i] === "" ? to : findRun(plain, pieces[i]!, to, -1);
    if (right[i]! < left[i]!) return undefined;
    to = right[i]!;
  }
  let shown = 0;
  const shownFrom = pieces.map((piece) => { const at = shown; shown += piece.length + MARKER.length; return at; });
  return { pieces, left, right, shownFrom };
}
// 1 for each character of `text` a stretch covers wherever it stands (`surely`), or wherever it can stand.
function shownIn(length: number, places: Placed, surely: boolean): Uint8Array {
  const shown = new Uint8Array(length);
  places.pieces.forEach(({ length: size }, i) => {
    if (size > 0) shown.fill(1, surely ? places.right[i]! : places.left[i]!, Math.max(0, (surely ? places.left[i]! : places.right[i]!) + size));
  });
  return shown;
}
// Which characters of `text` its redaction may hide. With no place for what it shows, all but the ends the two share.
function mayHide(text: string, redacted: string): Uint8Array {
  const places = placed(text, redacted);
  if (places) return shownIn(text.length, places, true).map((shown) => 1 - shown);
  const [from, to] = differs(text, redacted);
  return new Uint8Array(text.length).fill(1, from, to);
}
// The stretch of `text` that is not at the start or the end of `other` too.
function differs(text: string, other: string): [number, number] {
  const shorter = Math.min(text.length, other.length);
  let from = 0;
  while (from < shorter && text[from] === other[from]) from++;
  let end = 0;
  while (end < shorter - from && text.at(-1 - end) === other.at(-1 - end)) end++;
  return [from, text.length - end];
}
// For each character of `redacted`, whether any place it can have in `text` is marked in `hidden`.
function carried(redacted: string, places: Placed, hidden: Uint8Array): Uint8Array {
  const out = new Uint8Array(redacted.length);
  const upTo = new Int32Array(hidden.length + 1);
  for (let i = 0; i < hidden.length; i++) upTo[i + 1] = upTo[i]! + hidden[i]!;
  if (upTo[hidden.length] === 0) return out;
  places.pieces.forEach(({ length }, i) => {
    for (let k = 0; k < length; k++) if (upTo[places.right[i]! + k + 1]! > upTo[places.left[i]! + k]!) out[places.shownFrom[i]! + k] = 1;
  });
  return out;
}

// Stands for one hidden character while a site's later steps run: a private-use character, which none of them reads as white
// space, a letter or a mark. White space, controls, format characters and box drawing (src/terminal-text.ts drops a line
// that holds one) stay, so the steps find the same lines, words and sequences.
const HIDDEN = "\ue000";
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const FRAME = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-_]?/g;
const STAYS = /[\s\p{Cc}\p{Cf}\u2500-\u25ff]/u;
function standIn(text: string, hidden: Uint8Array): string {
  const frames = new Uint8Array(text.length);
  for (const { 0: frame, index } of text.matchAll(FRAME)) frames.fill(1, index, index + frame.length);
  const parts: string[] = [];
  let from = 0;
  for (let i = hidden.indexOf(1); i >= 0; i = hidden.indexOf(1, i + 1)) {
    if (frames[i] || STAYS.test(text[i]!)) continue;
    parts.push(text.slice(from, i), HIDDEN);
    from = i + 1;
  }
  return parts.join("") + text.slice(from);
}
// Where the stand-ins came out, when `other` is `text` but for them.
function standing(text: string, other: string): Uint8Array | undefined {
  if (text.length !== other.length) return undefined;
  const hidden = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    if (other[i] === HIDDEN) hidden[i] = 1;
    else if (other[i] !== text[i]) return undefined;
  }
  return hidden;
}

// `hidden`, marks on `text`, carried through `rewrite` to its result `rewritten`. A line whose stand-ins change what the
// rewrite does is read once for each marked run, and everything that run changes is hidden.
const MAX_RUNS = 32;
// Each run of marks in `hidden`, alone. Undefined where there are more than `most`, which is known before any is made.
function runsOf(hidden: Uint8Array, most: number): Uint8Array[] | undefined {
  const runs: [number, number][] = [];
  for (let from = hidden.indexOf(1); from >= 0;) {
    if (runs.length === most) return undefined;
    const end = hidden.indexOf(0, from);
    const to = end < 0 ? hidden.length : end;
    runs.push([from, to]);
    from = hidden.indexOf(1, to);
  }
  return runs.map(([from, to]) => new Uint8Array(hidden.length).fill(1, from, to));
}
function rewrittenMarks(text: string, hidden: Uint8Array, rewrite: (text: string) => string, rewritten: string): Uint8Array | undefined {
  const out = new Uint8Array(rewritten.length);
  const [lines, after] = [text.split("\n"), rewritten.split("\n")];
  if (lines.length !== after.length) return undefined;
  const marked: { line: string; hidden: Uint8Array; to: string; at: number }[] = [];
  for (let i = 0, from = 0, to = 0; i < lines.length; i++) {
    const own = hidden.subarray(from, from + lines[i]!.length);
    if (own.includes(1)) marked.push({ line: lines[i]!, hidden: own, to: after[i]!, at: to });
    from += lines[i]!.length + 1;
    to += after[i]!.length + 1;
  }
  if (marked.length === 0) return out;
  const each = (read: string[]): string[] => rewrite(read.join("\n")).split("\n");
  const [again, stood] = [each(marked.map(({ line }) => line)), each(marked.map((one) => standIn(one.line, one.hidden)))];
  if (again.length !== marked.length || stood.length !== marked.length) return undefined;
  const alone: { line: (typeof marked)[number]; text: string }[] = [];
  marked.forEach((one, i) => {
    const whole = again[i] === one.to ? standing(one.to, stood[i]!) : new Uint8Array(one.to.length).fill(1);
    if (whole) return out.set(whole, one.at);
    for (const run of runsOf(one.hidden, MAX_RUNS) ?? [one.hidden]) alone.push({ line: one, text: standIn(one.line, run) });
  });
  if (alone.length === 0) return out;
  const results = each(alone.map((run) => run.text));
  if (results.length !== alone.length) return undefined;
  alone.forEach(({ line }, i) => {
    const run = standing(line.to, results[i]!);
    if (run) run.forEach((mark, k) => { if (mark) out[line.at + k] = 1; });
    else out.fill(1, ...(differs(line.to, results[i]!).map((k) => line.at + k) as [number, number]));
  });
  return out;
}

// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const GAP = /(?:(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|[^\S\n]|\p{Cf}|(?!\n)\p{Cc})+/gu;
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const OPENER = /(?:\x1b\[?|\x9b)[0-?]*/g;
// `text` with its marked characters hidden, and for each character of it the place it has in `text` (-1 for a mark's own).
function written(text: string, hidden: Uint8Array, sameLength: boolean): Reading {
  const marks = hidden.slice();
  // What starts a sequence just before a mark goes with it: the mark's own characters would end the sequence. So do blanks
  // and controls between two hidden words.
  for (const { 0: opener, index } of text.matchAll(OPENER)) if (marks[index + opener.length] === 1) marks.fill(1, index, index + opener.length);
  for (const { 0: gap, index } of text.matchAll(GAP)) if (index > 0 && marks[index - 1] && marks[index + gap.length] === 1) marks.fill(1, index, index + gap.length);
  for (const { index } of text.matchAll(/[\ud800-\udbff][\udc00-\udfff]/g)) if (marks[index] !== marks[index + 1]) marks.fill(1, index, index + 2);
  if (sameLength) return { text: Array.from(marks, (mark, i) => (mark ? "*" : text[i]!)).join(""), at: Int32Array.from(marks, (mark, i) => (mark ? -1 : i)) };
  const parts: string[] = [];
  const at: number[] = [];
  for (let i = 0; i < text.length;) {
    let end = i;
    while (end < text.length && marks[end] === marks[i]) end++;
    if (marks[i]) {
      if (parts.at(-1)?.endsWith(MARKER) !== true && !text.startsWith(MARKER, end)) {
        parts.push(MARKER);
        for (let k = 0; k < MARKER.length; k++) at.push(-1);
      }
    } else {
      parts.push(text.slice(i, end));
      for (let k = i; k < end; k++) at.push(k);
    }
    i = end;
  }
  return { text: parts.join(""), at: Int32Array.from(at) };
}

// Later steps read a result with its lines apart, or joined as childOutputExcerpt joins them (src/terminal-text.ts).
const asReadLater = (result: Reading): Reading[] => {
  const plain = removedFrom(result, REMOVED);
  return plain.text.includes("\n") ? [plain, without(plain, /(?<!\s)\s+/g, (blank) => (blank.includes("\n") ? { text: " | " } : { text: blank, from: 0 }))] : [plain];
};
// A later redaction finds a value by the label or the quote before it, and one of those can stand in what is hidden here.
// So it is run on the result with and without what is hidden, and what only the second one hides is hidden too: the marks
// grow until the later step hides, of what is left, all it hid before. What it hides in both is left to it. Where the marks
// still grow in the last round, all the later step hides is hidden.
const MAX_ROUNDS = 8;
function closedOver(text: string, hidden: Uint8Array, laters: readonly ((text: string) => string)[], sameLength: boolean): boolean {
  if (!hidden.includes(1)) return false;
  const own = markersIn(text);
  const before = asReadLater(wholeReading(text)).flatMap((one, which) => laters.map((later) => ({ which, later, at: one.at, may: mayHide(one.text, later(one.text)) }))).filter(({ may }) => may.includes(1));
  let grew = false;
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const after = asReadLater(written(text, hidden, sameLength));
    let added = false;
    for (const { which, later, at, may } of before) {
      // The marks can leave one line of several, which reads the same joined.
      const one = after[which] ?? after[0]!;
      const places = round < MAX_ROUNDS - 1 ? placed(one.text, later(one.text)) : undefined;
      const shown = places && shownIn(one.text.length, places, false);
      // A character a mark took out of the reading, by hiding the end of a sequence before it, still counts as left.
      const left = Uint8Array.from(hidden, (mark) => (mark ? 0 : 1));
      one.at.forEach((place, i) => { if (place >= 0 && shown && !shown[i]) left[place] = 0; });
      may.forEach((hides, i) => {
        const place = at[i]!;
        if (!hides || place < 0 || !left[place] || own[place] || STAYS.test(text[place]!)) return;
        hidden[place] = 1;
        added = true;
      });
    }
    if (!added) return grew;
    grew = true;
  }
  return grew;
}
const markersIn = (text: string): Uint8Array => {
  const own = new Uint8Array(text.length);
  for (let at = text.indexOf(MARKER); at >= 0; at = text.indexOf(MARKER, at + 1)) own.fill(1, at, at + MARKER.length);
  return own;
};
// A caller that cuts the result keeps one end of it, so the later redaction is made on each end it can keep: a label the cut
// leaves out finds nothing. The cuts in the tree are at round numbers up to 600, and the M2 record's at 1500.
const CUTS = [4_000, 2_000, 1_500, 1_000, 950, 900, 850, 800, 750, 700, 650, 600, 550, 500, 450, 400, 350, 300, 250, 200, 150, 100, 50];
function closedOverCuts(text: string, hidden: Uint8Array, laters: readonly ((text: string) => string)[]): void {
  const kept = CUTS.filter((size) => size < text.length).flatMap((size): [number, number][] => [[text.length - size, text.length], [0, size]]);
  if (text.length <= CUTS[0]!) kept.unshift([0, text.length]);
  for (let pass = 0; pass < MAX_ROUNDS; pass++) {
    const grew = kept.map(([from, to]) => closedOver(text.slice(from, to), hidden.subarray(from, to), laters, true));
    if (!grew.includes(true)) return;
  }
  for (const [from, to] of kept) hidden.fill(1, from, to);
}

// An introducer and its parameters, each other control, and no, one or two of the letters and digits after the introducer:
// one of them can end the sequence or be a value's first, and a provider's key is not seen behind a glued one (GitLab #4025).
// A whole colour code is taken as one: its letter is no part of the text. A value can still print in part where a sequence's
// own parameter stands right before a digit of it, or its next letter ends the code: nothing says which of the two it is.
const INTRODUCERS = [
  // eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
  /\x1b\[[\d:;]*m|(?:\x1b[PX^_]?|[\x90\x98\x9b\x9d-\x9f])[[\]()#;?]*(?:[\d:][\d:;]*)?|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g,
  // eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
  /\x1b\[[\d:;]*m|(?:\x1b[PX^_]?|[\x90\x98\x9b\x9d-\x9f])[[\]()#;?]*(?:[\d:][\d:;]*)?[ -/]?[A-Za-z\d]|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g,
  // eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
  /\x1b\[[\d:;]*m|(?:\x1b[PX^_]?|[\x90\x98\x9b\x9d-\x9f])[[\]()#;?]*(?:[\d:][\d:;]*)?[ -/]?[A-Za-z\d]{2}|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g,
];
// An introducer without its parameters, which can be a value's own digits.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const OPENERS = /\x1b\[[\d:;]*m|(?:\x1b[PX^_]?|[\x90\x98\x9b\x9d-\x9f])[[\]()#;?]*|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
// A title's opener and its end alone, which keeps every character of its own text.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const TITLE_MARKS = /\x1b\]|\x9d|\x07|\x1b\x5c|\x9c/g;
// A hyperlink's opener and address, with what ends them.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const HYPERLINK = /(?:\x1b\]|\x9d)8;[^\x07\x1b\x9c\x9d\n]*(?:\x07|\x1b\x5c|\x9c)/g;
// Joined to an address that has a query or a fragment, the first linked word reads as the end of its last value, which is
// hidden (GitLab #4034), so the readings below part the two. They stay joined where the word can be a value: after an address
// that asks for one, with a space or with a parameter named like a credential.
const ASKS_FOR_VALUE = /(?:^|[\s=:])$|(?:pass|pwd|secret|token|key|auth|cred|sig|session|cookie|code|bearer|basic)(?:$|[^=:]{0,64}[=:])/i;
const partsFromText = (link: string): boolean => {
  const address = link.slice(0, link.endsWith("\x1b\\") ? -2 : -1);
  return /[?#]/.test(address) && !ASKS_FOR_VALUE.test(address.slice(Math.max(address.lastIndexOf("?"), address.lastIndexOf("#"), address.lastIndexOf("&")) + 1));
};
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const LINK_END = /^(?:\x1b\]|\x9d)8;;(?:\x07|\x1b\x5c|\x9c)$/;
/** `whole` with a space for each link that parts from its text, and without the links' ends. */
const withoutLinks = (whole: Reading): Reading => without(whole, HYPERLINK, (link) => (partsFromText(link) ? { text: " " } : LINK_END.test(link) ? { text: "" } : { text: link, from: 0 }));
// The former removals kept the address of a link an 8-bit opener starts, and so hid its first word. Such a link is left out
// before any reading where that word is an ordinary one: no control cuts it but a colour or the link's end, and it is neither
// long nor a mix of letters and digits, which can be a key, nor a credential's name with a colon or an equals sign after it.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const LINKED_WORD = /^(?:[^\s\x00-\x1f\x7f-\x9f]|\x1b\[[\d;]*m|(?:\x1b\]|\x9d)8;;(?:\x07|\x1b\x5c|\x9c))*(?=[ \t\n]|$)/;
const LIKE_A_KEY = /(?=[\w+/=-]{0,255}\d)(?=[\w+/=-]{0,255}[A-Za-z])[\w+/=-]{8}|[\w+/=-]{16}/;
const MAX_WORD = 256;
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const STRAY_OPENER = /[\x1b\x9b][^\x1b\x9b]?[[\]()#;?]*$/;
const withoutEightBitLinks = (text: string): string => text.replace(HYPERLINK, (link: string, index: number) => {
  if (link.startsWith("\x9d") && LINK_END.test(link)) return "";
  // A stray opener right before the link would take the word's first letter instead.
  if (!link.startsWith("\x9d") || !partsFromText(link) || STRAY_OPENER.test(text.slice(Math.max(0, index - 16), index))) return link;
  const word = LINKED_WORD.exec(text.slice(index + link.length, index + link.length + MAX_WORD))?.[0];
  if (!word || word.length === MAX_WORD) return link;
  const plain = withoutSequences(word);
  // The character put after the word keeps its own last colon from counting as an address that asks for a value.
  return LIKE_A_KEY.test(plain) || ASKS_FOR_VALUE.test(`${plain}.`) ? link : "";
});

// What the other readings of `raw` hide of it: the controls read as a space between words, as nothing, as each of the
// removals takes them, with the letters after them kept, with a title's text kept, and in stretches of a word they cut into
// several parts.
function hiddenInReadings(raw: string, own: Reading, read: (text: string) => string, former: readonly Reading[], asBefore: boolean): Uint8Array {
  const whole = wholeReading(raw);
  const space = (): { text: string } => ({ text: " " });
  const joined = without(whole, SEQUENCE);
  const readings = [
    own, ...former, without(whole, SEQUENCE, space), stretches(joined), joined,
    removedFrom(whole, FORMER_REMOVED), removedFrom(whole, [FORMER_NODE_SEQUENCE, ...FORMER_REMOVED]),
  ];
  // A site that removes nothing prints what stands inside an unfinished sequence too.
  if (own.text === raw) readings.push(without(whole, FORMER_REMOVED[1]!));
  readings.push(without(without(whole, SEQUENCE, (sequence) => (LETTERS_AFTER.test(sequence) ? { text: sequence.slice(1), from: 1 } : { text: "" })), FORMER_REMOVED[1]!));
  const linked = withoutLinks(whole);
  if (!asBefore) readings.push(
    ...INTRODUCERS.map((introducer) => without(linked, introducer, space)),
    without(linked, INTRODUCERS[0]!),
    without(linked, OPENERS),
    removedFrom(without(linked, TITLE_MARKS), REMOVED),
  );

  const hidden = new Uint8Array(raw.length);
  for (const one of new Map(readings.map((each) => [each.text, each])).values()) {
    const redacted = read(one.text);
    if (redacted === one.text) continue;
    // A run is hidden with whatever stands between its characters in the text, up to a line end the reading put in.
    let before = -1;
    mayHide(one.text, redacted).forEach((hides, i) => {
      const place = one.at[i]!;
      if (!hides || (place < 0 && one.text[i] === "\n")) before = -1;
      else if (place >= 0) {
        hidden.fill(1, before >= 0 && before < place ? before : place, place + 1);
        before = place;
      }
    });
  }
  return hidden;
}

// The texts of one site: what is left of the raw text, its redaction, and that rewritten.
interface Steps { raw: string; own: string; redacted: string; rewritten: string }
interface Marked { from: number; text: string; hidden: Uint8Array }
/** What the other readings hide, as marks on the rewritten text or on one end of it. Undefined where they have no place. */
function marksOn({ raw, own, redacted, rewritten }: Steps, redactor: TerminalRedactor, site: TerminalSite, end?: "start" | "end"): Marked | undefined {
  const rawPart = end === undefined ? raw : end === "start" ? raw.slice(0, lineBefore(raw, READ_AGAIN)) : raw.slice(lineAfter(raw, raw.length - READ_AGAIN));
  const part = end === undefined ? redacted : end === "start" ? redacted.slice(0, lineBefore(redacted, PRINTED)) : redacted.slice(lineAfter(redacted, redacted.length - PRINTED));
  const left = removedFrom(wholeReading(rawPart), site.removes ?? REMOVED);
  const text = end === undefined ? rewritten : site.rewrite ? site.rewrite(part) : part;
  // An end is read by itself only where each step leaves it as it leaves the whole.
  if (end === undefined ? left.text !== own : !(end === "start" ? own.startsWith(left.text) && rewritten.startsWith(text) : own.endsWith(left.text) && rewritten.endsWith(text))) return undefined;
  const places = placed(left.text, part, end === undefined ? undefined : end === "start" ? "end" : "start");
  if (!places) return undefined;
  // This removal took less before, and then ends a title where the former one dropped the rest of the line: that rest stays out.
  const former = site.removes === NODE_REMOVED ? [removedFrom(wholeReading(rawPart), [FORMER_NODE_SEQUENCE])] : [];
  // Its result was read once more as a line (redactTerminalLine), with each control left in it as a space.
  const asLine = former.map((one) => without(one, SEQUENCE, () => ({ text: " " })));
  const inRaw = hiddenInReadings(rawPart, left, redactor.read, [...former, ...asLine], site.asBefore === true);
  for (const one of former) {
    const kept = new Set(removedFrom(one, [LEFT_TITLE, ...FORMER_REMOVED]).at);
    for (const place of left.at) if (!kept.has(place)) inRaw[place] = 1;
  }
  // What the site hides by itself is no other reading's to hide.
  const shown = [shownIn(left.text.length, places, false)];
  const itself = site.within ?? (site.again && redactor.redact);
  if (itself) {
    const within = placed(left.text, itself(left.text));
    if (within) shown.push(shownIn(left.text.length, within, false));
  }
  const marker = markersIn(left.text);
  const hidden = Uint8Array.from(left.at, (place, i) => (inRaw[place] && !marker[i] && shown.every((one) => one[i]) ? 1 : 0));
  const onPart = carried(part, places, hidden);
  const marks = site.rewrite ? rewrittenMarks(part, onPart, site.rewrite, text) : onPart;
  return marks && { from: end === "end" ? rewritten.length - text.length : 0, text, hidden: marks };
}
// How much of each end of a long text is read again, and how much of its redaction can be printed.
const READ_AGAIN = 262_144;
const PRINTED = 32_768;
// The count childOutputExcerpt (src/terminal-text.ts) writes before a tail.
const ELIDED = /^\[\d+ earlier characters elided\] …/;
const lineBefore = (text: string, at: number): number => text.lastIndexOf("\n", at) + 1 || at;
const lineAfter = (text: string, at: number): number => {
  const line = text.indexOf("\n", at) + 1;
  return line > 0 && line < text.length - (text.length - at) / 2 ? line : at;
};

function once(make: () => string): () => string {
  let made: string | undefined;
  return () => (made ??= make());
}

// eslint-disable-next-line no-control-regex -- matching control characters is this module's job
export const HOLDS_CONTROL = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/;

/**
 * What the site prints of a text that can hold terminal controls: its own result, every step in it made as it always was,
 * less what any other reading of the text hides. `redactor.read` is run on each reading, and what it hides is marked by its
 * place in the raw text. The marks are carried to the result place by place, never by comparing what is written there; a
 * character that can come from more than one place is hidden when one of them is marked. The result is the site's own with
 * characters hidden, so it never shows more, and closedOver keeps a later redaction from showing more of it.
 */
export function redactTerminalText(given: string, redactor: TerminalRedactor, site: TerminalSite = {}): string {
  const raw = site.asBefore ? given : withoutEightBitLinks(given);
  const own = (site.removes ?? REMOVED).reduce((text, sequences) => text.replace(sequences, ""), raw);
  // Made where hideDottedPasswdThrough first asks for it, which decides what it reads.
  const redacting = once(() => redactor.redact(own));
  const rewriting = once(() => (site.rewrite ? site.rewrite(redacting()) : redacting()));
  const cutOf = (text: string): string => (site.cut ? site.cut(text) : text);
  const cutting = once(() => cutOf(rewriting()));
  const printed = site.again ? hideDottedPasswdThrough(rewriting, (text) => (text === rewriting() ? cutting() : cutOf(text)), site.again)
    : site.finish ? site.finish(cutting, own, redacting()) : cutting();
  if (printed === "" || (!HOLDS_CONTROL.test(raw) && redactor.read === redactor.redact)) return printed;

  const redacted = redacting();
  const rewritten = rewriting();
  const cut = cutting();
  const steps = { raw, own, redacted, rewritten };
  const laters = laterThan(redactor);
  const withheld = (): string => (site.sameLength ? printed.replace(/\S/g, "*") : MARKER);
  const long = site.ends === true && raw.length > 2 * READ_AGAIN;
  let parts: (Marked | undefined)[] = long ? [marksOn(steps, redactor, site, "start"), marksOn(steps, redactor, site, "end")] : [];
  // What a cut keeps of a long text must stand in the ends that are read again.
  const ends = parts.map((part) => part?.text ?? "").join("\n");
  if (!long || parts.includes(undefined) || (site.cut && site.cut(ends).replace(ELIDED, "") !== cut.replace(ELIDED, ""))) parts = [marksOn(steps, redactor, site)];
  const marked = parts.filter((part) => part !== undefined);
  if (marked.length !== parts.length) return withheld();
  if (!marked.some(({ hidden }) => hidden.includes(1))) return printed;
  const spliced = (written: (part: Marked) => string): string => {
    let out = "";
    let at = 0;
    for (const part of marked) {
      out += rewritten.slice(at, part.from) + written(part);
      at = part.from + part.text.length;
    }
    return out + rewritten.slice(at);
  };
  if (!site.cut && !site.finish && site.ends) {
    return spliced(({ text, hidden }) => {
      closedOverCuts(text, hidden, laters);
      return written(text, hidden, true).text;
    });
  }
  const onCut = standing(cut, site.cut ? site.cut(spliced(({ text, hidden }) => standIn(text, hidden))) : spliced(({ text, hidden }) => standIn(text, hidden)));
  const places = onCut && placed(cut, printed);
  if (!places) return withheld();
  const hidden = carried(printed, places, onCut);
  closedOver(printed, hidden, laters, site.sameLength === true);
  return written(printed, hidden, site.sameLength === true).text;
}

/**
 * A finding id, or other short text built from a client's names, as a line of the operator's terminal prints it: read as
 * any client text, then kept on that line. The reader keeps line breaks, tabs and here the 8-bit controls, each a space.
 */
export function redactTerminalLine(raw: string, held: readonly string[] = heldCredentials()): string {
  return redactTerminalText(raw, heldRedactor(held, redactSecrets), { removes: FORMER_REMOVED }).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
}

/**
 * redactTerminalText for a site that builds a document from another, and removes and redacts itself: `convert`'s own result,
 * less what another reading of a string of `document` hides. The conversion is made again with those characters marked, which
 * finds where each one stands in the result. Where a text comes out otherwise for the marks, each marked run is converted
 * alone, and all that differs for it is hidden.
 */
export function redactTerminalDocument<T, R>(document: T, redactor: TerminalRedactor, convert: (document: T) => R): R {
  const plain = { ...redactor, redact: (text: string): string => text };
  const found: Uint8Array[] = [];
  const strings: string[] = [];
  eachText(document, (raw) => {
    const own = stripTerminalControls(raw);
    const read = HOLDS_CONTROL.test(raw) || redactor.read !== redactor.redact;
    strings.push(own);
    found.push(!read ? new Uint8Array(own.length) : marksOn({ raw, own, redacted: own, rewritten: own }, plain, { within: redactor.redact })?.hidden ?? new Uint8Array(own.length).fill(1));
    return raw;
  });
  const result = convert(document);
  if (!found.some((marks) => marks.includes(1))) return result;

  const texts: string[] = [];
  eachText(result, (text) => { texts.push(text); return text; });
  const convertedWith = (marksOf: (nth: number) => Uint8Array | undefined): string[] | undefined => {
    let nth = 0;
    const others: string[] = [];
    eachText(convert(eachText(document, (text) => { const at = nth++; const marks = marksOf(at); return marks?.includes(1) ? standIn(strings[at]!, marks) : text; })), (text) => { others.push(text); return text; });
    return others.length === texts.length ? others : undefined;
  };
  const hidden = texts.map((text) => new Uint8Array(text.length));
  const whole = convertedWith((nth) => found[nth]);
  const places = texts.map((text, i) => (whole ? standing(text, whole[i]!) : undefined));
  places.forEach((marks, i) => { if (marks) hidden[i]!.set(marks); });
  const hideIn = (others: string[] | undefined): void => texts.forEach((text, i) => {
    if (places[i]) return;
    const stood = others && standing(text, others[i]!);
    if (stood) stood.forEach((mark, k) => { if (mark) hidden[i]![k] = 1; });
    else hidden[i]!.fill(1, ...(others ? differs(text, others[i]!) : [0, text.length] as const));
  });
  if (places.includes(undefined)) {
    // The runs of the whole document are counted before any is converted alone, and converted one at a time.
    const alone: { nth: number; run: Uint8Array }[] = [];
    const few = found.every((marks, nth) => {
      const runs = runsOf(marks, MAX_RUNS - alone.length);
      runs?.forEach((run) => alone.push({ nth, run }));
      return runs !== undefined;
    });
    if (few) for (const { nth, run } of alone) hideIn(convertedWith((at) => (at === nth ? run : undefined)));
    else hideIn(whole);
  }
  let at = 0;
  return eachText(result, (text) => {
    const marks = hidden[at++]!;
    if (!marks.includes(1)) return text;
    closedOver(text, marks, laterThan(redactor), true);
    return written(text, marks, true).text;
  });
}
function eachText<T>(document: T, one: (text: string) => string): T {
  const each = (value: unknown): unknown => {
    if (typeof value === "string") return one(value);
    if (Array.isArray(value)) return value.map(each);
    return typeof value === "object" && value !== null ? Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, each(entry)])) : value;
  };
  return each(document) as T;
}
