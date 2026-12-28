// GitLab #1708 / #1866: the few lines of the target around a finding, read at scan time and carried on the
// finding as `sourceSnippet`, so a reviewer sees why the line was flagged without opening the repository.
//
// Semgrep results get theirs in semgrep-evidence.ts. attachSourceExcerpts gives one to every other mechanical
// finding located at `path:line`, through the same helpers, after every producer has run. It also applies one
// credential mask to every excerpt and trace: a line that any credential-class finding flags, from whichever
// producer (the committed-credential and service-role detectors, TruffleHog, gitleaks, Semgrep's secret rules),
// is withheld in every finding's excerpt, its own included, with every other line of the value it belongs to
// (credential-value-lines.ts, GitLab #3147). Before #1866 the mask saw only Semgrep's own credential results,
// so a secret that only another producer reported could be quoted in a Semgrep excerpt.

import { SNIPPET_LINE_LIMIT, TRACE_TEXT_LIMIT, type Finding, type SourceSnippet, type TaintTraceStep } from "../findings.js";
import { isAbsolute, relative, sep } from "node:path";
import { hideQuotedValues, redactSecrets, redactSecretsThen, redactSecretsWithoutQuotedValues } from "../secret-redact.js";
import { credentialValueLines, wholePropertyLines } from "./credential-value-lines.js";
import { relativizeScanScope } from "./scan-scope.js";

const SNIPPET_CONTEXT = 2;
/** A file larger than this, or one holding a NUL byte, gets no excerpt. */
export const SOURCE_BYTES = 2_000_000;

/** Shown where an excerpt or trace line carries a credential that a finding reports (GitLab #1708 fix round 2). */
export const WITHHELD_LINE = "[withheld: this line carries a credential reported as its own finding]";
/** Shown for the other lines of the value a reported line belongs to (GitLab #3147). */
const WITHHELD_VALUE_LINE = "[withheld: this line may continue a credential reported as its own finding]";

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
  index?: HiddenIndex | null;
  edits?: number;
  handed?: number;
}
// Digits that stand in for a letter (leet) are read as that letter, in the name and in what was hidden alike.
const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s" };
// Within two edits (a letter dropped, added or swapped) of `b`: a table of the cells within two of the diagonal, which an
// alignment of two edits stays within, that stops at the first row whose least cell is over two. Cells over two read as 3.
// The two rows are scratch space shared by every call: the check is made for many starts in many runs.
const OUT = 3;
const scratch: [Int32Array, Int32Array] = [new Int32Array(64), new Int32Array(64)];
const withinTwoEdits = (a: string, b: string): boolean => {
  if (Math.abs(a.length - b.length) > 2) return false;
  if (b.length + 1 > scratch[0].length) {
    scratch[0] = new Int32Array(b.length + 1);
    scratch[1] = new Int32Array(b.length + 1);
  }
  let [previous, row] = scratch;
  previous.fill(OUT, 0, b.length + 1);
  for (let j = 0; j <= Math.min(2, b.length); j++) previous[j] = j;
  for (let i = 1; i <= a.length; i++) {
    const low = Math.max(1, i - 2);
    const high = Math.min(b.length, i + 2);
    let least = OUT;
    if (i <= 2) {
      row[0] = i;
      least = i;
    } else row[low - 1] = OUT;
    for (let j = low; j <= high; j++) {
      const value = Math.min(previous[j]! + 1, row[j - 1]! + 1, previous[j - 1]! + (a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1), OUT);
      row[j] = value;
      if (value < least) least = value;
    }
    if (high < b.length) row[high + 1] = OUT;
    if (least > 2) return false;
    [previous, row] = [row, previous];
  }
  return previous[b.length]! <= 2;
};
// A hidden run spells the name when it is a piece of it (3 or more characters) or holds it; shares a stretch of at least
// max(4, min(8, (n-1)/2)) with it, whatever else the redactor hid around it (a URL's user part, a query parameter's name,
// a prefix); or holds a stretch of about its length within two edits of it. A name with two edits has one of its three
// parts whole, so only the places where a part occurs are measured.
const ANCHORS = 64;
const sharedLength = (key: string): number => Math.max(4, Math.min(8, Math.floor((key.length - 1) / 2)));
const thirdOf = (key: string): number => Math.max(2, Math.floor(key.length / 3));
const overlapsName = (key: string, run: string): boolean => {
  if ((run.length >= 3 && key.includes(run)) || run.includes(key)) return true;
  const length = sharedLength(key);
  for (let at = 0; at + length <= key.length; at++) if (run.includes(key.slice(at, at + length))) return true;
  // A name of 4 or fewer characters is left to the two checks above; two edits are half of it.
  if (key.length <= 4) return false;
  const third = thirdOf(key);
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
// GitLab #2861: the checks below run once per name in a file of many references, so each reads an index built once per
// file instead of the whole file. A name longer than MAX_NAME characters, a name the index does not know, and a name whose
// candidate hidden runs pass RUN_LIMIT are left hidden: a shortcut that does not decide hides the reference.
const MAX_NAME = 200;
const RUN_LIMIT = 1024;
// The characters a trie may hold: the folded names of a file, and the pieces of those names. Past either, the file's
// references are left hidden and no trie is built. A name of 195 characters in each of 9,500 lines is the shape that sets them.
const NAME_CHARS = 1_000_000;
const PIECE_CHARS = 1_500_000;
// With this few hidden runs, and names times the characters of the runs under DIRECT_WORK, each name is read against each run as overlapsName always did.
const DIRECT_RUNS = 16;
const DIRECT_WORK = 2_000_000;
// The numbers (runs and places) the index of one file may hold in all; a third that does not fit is left over, and the names that need it stay hidden.
const POSITION_CAP = 1_500_000;
// What one file may spend, past which a name stays hidden: the numbers of the lists handed to names (HANDED), and the two-edit checks made on them.
// The checks are held to EDIT_PER_CHAR for each character of the hidden runs they read (GitLab #2889), never under EDIT_FLOOR and never over EDIT_CHECKS.
const HANDED = 20_000_000;
const EDIT_CHECKS = 7_500_000;
const EDIT_PER_CHAR = 16;
const EDIT_FLOOR = 100_000;
const CODES = 65536;

// Aho-Corasick over distinct non-empty patterns: `scan` reports every pattern that ends at each position, overlaps included.
class Matcher {
  private readonly step = new Map<number, number>();
  private readonly fail: number[] = [0];
  private readonly end: number[] = [-1];
  private readonly link: number[] = [0];
  private readonly order: Int32Array;

  constructor(patterns: readonly string[]) {
    const parent: number[] = [0];
    const code: number[] = [0];
    const depth: number[] = [0];
    patterns.forEach((pattern, id) => {
      let node = 0;
      for (let i = 0; i < pattern.length; i++) {
        const at = node * CODES + pattern.charCodeAt(i);
        let child = this.step.get(at);
        if (child === undefined) {
          child = this.fail.length;
          this.step.set(at, child);
          this.fail.push(0);
          this.end.push(-1);
          this.link.push(0);
          parent.push(node);
          code.push(pattern.charCodeAt(i));
          depth.push(depth[node]! + 1);
        }
        node = child;
      }
      this.end[node] = id;
    });
    // Shallow nodes first, so that the failure of a node's parent is known when its own is read.
    const levels: number[][] = [];
    for (let node = 1; node < depth.length; node++) (levels[depth[node]!] ??= []).push(node);
    const order = levels.flat();
    this.order = Int32Array.from(order);
    for (const node of order) {
      const above = parent[node]!;
      if (above !== 0) {
        let from = this.fail[above]!;
        for (;;) {
          const found = this.step.get(from * CODES + code[node]!);
          if (found !== undefined) { this.fail[node] = found; break; }
          if (from === 0) break;
          from = this.fail[from]!;
        }
      }
      const via = this.fail[node]!;
      this.link[node] = this.end[via]! >= 0 ? via : this.link[via]!;
    }
  }

  scan(text: string, found: (id: number, end: number) => void): void {
    let node = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      let next = this.step.get(node * CODES + c);
      while (next === undefined && node !== 0) {
        node = this.fail[node]!;
        next = this.step.get(node * CODES + c);
      }
      node = next ?? 0;
      for (let hit = this.end[node]! >= 0 ? node : this.link[node]!; hit !== 0; hit = this.link[hit]!) found(this.end[hit]!, i);
    }
  }

  // How often each pattern occurs in `text`, overlaps included: the visits of each node are summed up the failure links
  // once, so a text over nested patterns (each a suffix of the next) costs its length and not its length times the nesting.
  counts(text: string): Int32Array {
    const visits = new Int32Array(this.fail.length);
    let node = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      let next = this.step.get(node * CODES + c);
      while (next === undefined && node !== 0) {
        node = this.fail[node]!;
        next = this.step.get(node * CODES + c);
      }
      node = next ?? 0;
      visits[node]!++;
    }
    for (let k = this.order.length - 1; k >= 0; k--) {
      const at = this.order[k]!;
      visits[this.fail[at]!]! += visits[at]!;
    }
    const total = new Int32Array(this.end.reduce((most, id) => Math.max(most, id + 1), 0));
    for (let at = 1; at < this.end.length; at++) if (this.end[at]! >= 0) total[this.end[at]!] = visits[at]!;
    return total;
  }
}

// What a name needs from the hidden runs, read once per file. Each of the four branches of overlapsName needs a piece of the
// name in the run: the run is a piece (runSet), the name or a window of sharedLength of it is in the run (a window hit decides
// at once, `hit`), or a third of it is in the run, and then the two-edit check is made only at the places the matcher
// recorded for that third (`spots`), never over the whole run.
interface HiddenIndex {
  runs: string[];
  runSet: Set<string>;
  lengths: number[];
  pieces: Map<string, { windows: number[]; thirds: number[] }>;
  hit: Uint8Array;
  // Per third, as [run, count, end, end, ...] entries: the end of at most ANCHORS + 1 of its occurrences in each run.
  spots: (number[] | undefined)[];
  // A third that occurs in more than RUN_LIMIT runs, or whose places the file's POSITION_CAP could not hold.
  over: Uint8Array;
  // The numbers a third's list holds.
  placed: Int32Array;
  // The two-edit checks the file may make.
  editBudget: number;
}
function indexHidden(hidden: Hidden, names: readonly string[]): HiddenIndex | null {
  const runs = [...new Set(hidden.runs)];
  const ids = new Map<string, number>();
  const patterns: string[] = [];
  const isThird: number[] = [];
  let chars = 0;
  const idOf = (piece: string, third: boolean): number => {
    let id = ids.get(piece);
    if (id === undefined) {
      chars += piece.length;
      id = patterns.length;
      ids.set(piece, id);
      patterns.push(piece);
    }
    if (third) isThird[id] = 1;
    return id;
  };
  const pieces = new Map<string, { windows: number[]; thirds: number[] }>();
  for (const key of names) {
    if (key.length < 2 || key.length > MAX_NAME) continue;
    if (chars > PIECE_CHARS) return null;
    const length = sharedLength(key);
    const windows = new Set<number>();
    // A name shorter than its window is a piece of a run only whole.
    if (key.length < length) windows.add(idOf(key, false));
    for (let at = 0; at + length <= key.length; at++) windows.add(idOf(key.slice(at, at + length), false));
    const thirds: number[] = [];
    if (key.length > 4) {
      const third = thirdOf(key);
      for (const start of [0, third, 2 * third]) {
        const part = key.slice(start, start + third);
        thirds.push(part === "" ? -1 : idOf(part, true));
      }
    }
    pieces.set(key, { windows: [...windows], thirds });
  }
  if (chars > PIECE_CHARS) return null;
  const hit = new Uint8Array(patterns.length);
  const over = new Uint8Array(patterns.length);
  const spots: (number[] | undefined)[] = new Array<number[] | undefined>(patterns.length);
  const last = new Int32Array(patterns.length).fill(-1);
  const head = new Int32Array(patterns.length);
  const runsHit = new Int32Array(patterns.length);
  const placed = new Int32Array(patterns.length);
  let recorded = 0;
  const matcher = new Matcher(patterns);
  runs.forEach((run, at) =>
    matcher.scan(run, (id, end) => {
      hit[id] = 1;
      if (isThird[id] !== 1 || over[id] === 1) return;
      const list = (spots[id] ??= []);
      if (last[id] !== at) {
        if (runsHit[id]! >= RUN_LIMIT || recorded + 2 > POSITION_CAP) {
          over[id] = 1;
          spots[id] = undefined;
          return;
        }
        runsHit[id] = runsHit[id]! + 1;
        last[id] = at;
        head[id] = list.length;
        list.push(at, 0);
        recorded += 2;
        placed[id] = placed[id]! + 2;
      }
      const place = head[id]!;
      if (list[place + 1]! <= ANCHORS) {
        if (recorded + 1 > POSITION_CAP) {
          over[id] = 1;
          spots[id] = undefined;
          return;
        }
        list.push(end);
        list[place + 1] = list[place + 1]! + 1;
        recorded++;
        placed[id] = placed[id]! + 1;
      }
    }),
  );
  const lengths = [...new Set(runs.filter((run) => run.length >= 3 && run.length <= MAX_NAME).map((run) => run.length))].sort((a, b) => a - b);
  const editBudget = Math.min(EDIT_CHECKS, Math.max(EDIT_FLOOR, EDIT_PER_CHAR * runs.reduce((total, run) => total + run.length, 0)));
  return { runs, runSet: new Set(runs), lengths, pieces, hit, spots, over, placed, editBudget };
}
const spelledByHidden = (key: string, hidden: Hidden, info: ContextInfo): boolean => {
  hidden.verdicts ??= new Map();
  let verdict = hidden.verdicts.get(key);
  if (verdict === undefined) {
    verdict = spelled(key, hidden, info);
    hidden.verdicts.set(key, verdict);
  }
  return verdict;
};
function spelled(key: string, hidden: Hidden, info: ContextInfo): boolean {
  if (hidden.runs.length === 0) return false;
  if (hidden.runs.length <= DIRECT_RUNS && info.names.length * hidden.runs.reduce((total, run) => total + run.length, 0) <= DIRECT_WORK) return hidden.runs.some((run) => overlapsName(key, run));
  if (hidden.index === undefined) hidden.index = indexHidden(hidden, info.names);
  const index = hidden.index;
  if (index === null) return true;
  const mine = index.pieces.get(key);
  if (mine === undefined) return true;
  // A run of 3 or more characters that is a piece of the name.
  for (const length of index.lengths) {
    if (length > key.length) break;
    for (let at = 0; at + length <= key.length; at++) if (index.runSet.has(key.slice(at, at + length))) return true;
  }
  for (const id of mine.windows) if (index.hit[id] === 1) return true;
  if (mine.thirds.length === 0) return false;
  // The runs and places read for each name are charged to the file's editBudget, past which the name stays hidden.
  if (mine.thirds.some((id) => id >= 0 && index.over[id] === 1)) return true;
  for (const id of mine.thirds) if (id >= 0) hidden.handed = (hidden.handed ?? 0) + index.placed[id]!;
  if ((hidden.handed ?? 0) > HANDED) return true;
  // The places where a third of the name occurs, by run.
  const third = thirdOf(key);
  const byRun = new Map<number, { anchors: number; places: { start: number; part: string; ends: number[] }[] }>();
  mine.thirds.forEach((id, which) => {
    if (id < 0) return;
    const start = which * third;
    const part = key.slice(start, start + third);
    const list = index.spots[id];
    if (list === undefined) return;
    for (let at = 0; at < list.length; at += 2 + list[at + 1]!) {
      const found = byRun.get(list[at]!) ?? { anchors: 0, places: [] };
      found.anchors += list[at + 1]!;
      found.places.push({ start, part, ends: list.slice(at + 2, at + 2 + list[at + 1]!) });
      byRun.set(list[at]!, found);
    }
  });
  if (byRun.size > RUN_LIMIT) return true;
  for (const [at, found] of byRun) {
    // Past ANCHORS places the run is taken as spelling the name, as overlapsName takes it.
    if (found.anchors > ANCHORS) return true;
    const run = index.runs[at]!;
    const tried = new Set<number>();
    for (const { start, part, ends } of found.places) {
      for (const end of ends) {
        const place = end - part.length + 1;
        for (let from = place - start - 2; from <= place - start + 2; from++) {
          if (from < 0 || tried.has(from)) continue;
          tried.add(from);
          for (let size = key.length - 2; size <= key.length + 2; size++) {
            if (from + size > run.length) continue;
            if ((hidden.edits = (hidden.edits ?? 0) + 1) > index.editBudget || withinTwoEdits(run.slice(from, from + size), key)) return true;
          }
        }
      }
    }
  }
  return false;
}

/** What one context holds, read once: how often each folded name is written as a reference, the capital tokens, how often each folded name occurs, and the self-referential forms. */
interface ContextInfo {
  names: string[];
  written: Map<string, number>;
  occurrences: Map<string, number>;
  selfForms: Map<string, number>;
  tokens: Set<string>;
  tokenLengths: number[];
  keys: Map<string, string>;
  stands: Map<string, boolean>;
}
// The one self-referential form, `NAME: env(NAME)` or `NAME = <NAME>`-style at the start of a line: the key and the name inside the reference are the same.
const SELF_FORM = /^[ \t]*([A-Za-z0-9_]+)[ \t]*[:=][ \t]*["']?env\((["']?)\1\2\)/gim;
const TOKEN = /[A-Z0-9_-]{6,}/g;
const referencesRead: { context?: string; info?: ContextInfo } = {};
function readContext(context: string): ContextInfo {
  if (referencesRead.context === context && referencesRead.info !== undefined) return referencesRead.info;
  const written = new Map<string, number>();
  const keys = new Map<string, string>();
  for (const match of context.matchAll(REFERENCE)) {
    const name = nameOf(match);
    let key = keys.get(name);
    if (key === undefined) keys.set(name, (key = fold(name)));
    written.set(key, (written.get(key) ?? 0) + 1);
  }
  const names = [...written.keys()].filter((key) => key !== "");
  const occurrences = new Map<string, number>();
  if (names.length > 0 && names.reduce((total, key) => total + key.length, 0) <= NAME_CHARS) {
    const counts = new Matcher(names).counts(fold(context));
    names.forEach((key, id) => occurrences.set(key, counts[id] ?? 0));
  }
  const selfForms = new Map<string, number>();
  for (const match of context.matchAll(SELF_FORM)) {
    const key = match[1]!.toUpperCase();
    selfForms.set(key, (selfForms.get(key) ?? 0) + 1);
  }
  const tokens = new Set(context.match(TOKEN));
  const tokenLengths = [...new Set([...tokens].map((token) => token.length))].sort((a, b) => a - b);
  referencesRead.info = { names, written, occurrences, selfForms, tokens, tokenLengths, keys, stands: new Map() };
  referencesRead.context = context;
  return referencesRead.info;
}
// The name occurs nowhere in `context`, case and separators set aside, as a plain substring (inside a longer token too),
// except inside a reference of the same form and in the one self-referential form, `NAME: env(NAME)` or `NAME = <NAME>`,
// where the first NAME is the key at the start of its line. A credential hidden elsewhere that is the name in any
// spelling, or the name with a few characters added, is a substring of it; one with a few characters taken off is a token
// of the text that the name holds. `hidden` holds the folded text of every run the whole-file redaction hid: one that
// overlaps the name (overlapsName) spells it, so the name is not free; and when a line with hidden text was not placed in
// its raw line, nothing in the file is shown.
function nameIsFree(name: string, context: string, hidden: Hidden): boolean {
  if (hidden.unplaced || name.length > MAX_NAME || !/^[A-Z0-9_]+$/.test(name)) return false;
  const info = readContext(context);
  const key = info.keys.get(name) ?? fold(name);
  const occurrences = info.occurrences.get(key);
  if (occurrences === undefined || spelledByHidden(key, hidden, info)) return false;
  // A token in capitals that is part of the name (the name with a few characters taken off) is as telling; a lower-case
  // `password` key is a word of the name's own kind and is not one. A token as long as the name is the name.
  for (const length of info.tokenLengths) {
    if (length >= name.length) break;
    for (let at = 0; at + length <= name.length; at++) if (info.tokens.has(name.slice(at, at + length))) return false;
  }
  return occurrences === (info.written.get(key) ?? 0) + (info.selfForms.get(name) ?? 0);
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
  const matches = [...raw.matchAll(REFERENCE)];
  const stands = matches.length === 0 ? undefined : readContext(context).stands;
  // A reference is the same string wherever it is written, so what the redactor does to it is asked once per context.
  const standing = (match: RegExpMatchArray): boolean => {
    let verdict = stands!.get(match[1]!);
    if (verdict === undefined) stands!.set(match[1]!, (verdict = standsAsWritten(match)));
    return verdict;
  };
  const found = matches.filter((match) => standing(match) && nameIsFree(nameOf(match), context, hiddenRunsOf()));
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

/**
 * A finding as a producer hands it to attachSourceExcerpts, with the last line of a credential match that runs over several
 * (GitLab #3147). Not a field of a delivered finding: it is removed here, and the findings boundary refuses it.
 */
export interface ProducedFinding extends Finding {
  credentialEndLine?: number;
}

/** A finding about a credential or key, read off its CWE, category and taxonomy. Erring wide only masks more lines. */
function isCredentialFinding(finding: Finding): boolean {
  const cwe = finding.cwe ?? [];
  return cwe.some((entry) => CREDENTIAL_CWE.test(entry)) || CREDENTIAL_WORDS.test(finding.category) || CREDENTIAL_WORDS.test(finding.taxonomy);
}

// GitLab #3695: a match that covers a whole object literal also covers the option the finding is about
// (`dangerouslyAllowBrowser: true`). Such a line prints in the finding's own excerpt when what is printed is only a name and
// `true`, `false` or the redaction marker, and the finding's evidence already says that name in words ("the API key" for
// `apiKey`). The evidence is read redacted, so a name a rule copied from the source and the redactor hides does not count.
const PRINTED_OPTION = /^[ \t]*([A-Za-z]+): (?:true|false|\[REDACTED\]),?$/;
const wordsOf = (text: string): string => ` ${(text.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+/g) ?? []).join(" ").toLowerCase()} `;
function saysOnlyWhatTheFindingSays(printed: string, finding: Finding): boolean {
  const name = PRINTED_OPTION.exec(printed)?.[1];
  return name !== undefined && wordsOf(redactSecrets(finding.evidence)).includes(wordsOf(name));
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
 * excerpt or trace quotes a line a credential-class finding flags, except an option line of the finding's own match
 * (PRINTED_OPTION) that no finding names. Order and every other field are unchanged.
 *
 * Fail closed where a credential line is known to exist but is not placed (fix round 3, 306-R2-1): a secret
 * scanner row or a `Secret exposure` row with no stated line, and a line-located credential row whose path is
 * outside the root or does not read, withhold every excerpt and trace line of that file. A whole-file row from
 * another detector (an unscoped service-role write, a sensitive console log) names no line to protect and
 * withholds nothing. A path outside the root matches the scan-relative path it ends with; a scan-relative
 * path matches only itself.
 */
export function attachSourceExcerpts(produced: readonly ProducedFinding[], read: (path: string) => string | undefined, root?: string): Finding[] {
  const credentialLines = new Map<string, Set<number>>();
  // The lines a location names, without the later lines of a match.
  const namedLines = new Map<string, Set<number>>();
  const withheldPaths = new Set<string>();
  const findings = produced.map((finding): Finding => {
    if (finding.credentialEndLine === undefined) return finding;
    const delivered = { ...finding };
    delete delivered.credentialEndLine;
    return delivered;
  });
  for (const finding of produced) {
    if (finding.credentialEndLine === undefined && !isCredentialFinding(finding)) continue;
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
    // Semgrep's rows are located by the first line of the match; a literal wrapped below it is on the others.
    for (let line = at.lines.first; line <= Math.max(at.lines.last, finding.credentialEndLine ?? 0); line += 1) lines.add(line);
    credentialLines.set(at.path, lines);
    const named = namedLines.get(at.path) ?? new Set<number>();
    for (let line = at.lines.first; line <= at.lines.last; line += 1) named.add(line);
    namedLines.set(at.path, named);
  }
  // GitLab #3147: a scanner names one line of a value written over several, so the mask takes the value's other lines too.
  const valueLines = new Map<string, Set<number>>();
  for (const [path, reported] of credentialLines) {
    const text = read(path)!;
    if (Buffer.byteLength(text) > SOURCE_BYTES || text.includes("\0")) withheldPaths.add(path);
    else valueLines.set(path, credentialValueLines(path, text, reported));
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
  const propertyLines = new Map<string, Set<number>>();
  const holdsOneProperty = (path: string, line: number): boolean => {
    let lines = propertyLines.get(path);
    if (lines === undefined) propertyLines.set(path, (lines = wholePropertyLines(path, read(path)!)));
    return lines.has(line);
  };
  return findings.map((finding, index) => {
    const at = locateFinding(finding.location, root);
    if (!at || at.kind === "elsewhere") return finding;
    const withheld = fullyWithheld(at.path);
    const masked = credentialLines.get(at.path);
    const continued = valueLines.get(at.path);
    const maskOf = (line: number): string | undefined => (withheld || masked?.has(line) ? WITHHELD_LINE : continued?.has(line) ? WITHHELD_VALUE_LINE : undefined);
    const firstLine = at.placed ? at.lines?.first : undefined;
    const lines = finding.sourceSnippet || withheld || firstLine === undefined ? undefined : linesOf(at.path);
    const snippet = withheld ? undefined : finding.sourceSnippet ?? (lines && firstLine !== undefined ? snippetFor(lines, firstLine) : undefined);
    const matchEnd = produced[index]!.credentialEndLine ?? 0;
    const isOwnOption = (line: number, printed: string): boolean =>
      firstLine !== undefined && line > firstLine && line <= matchEnd && !namedLines.get(at.path)?.has(line) && saysOnlyWhatTheFindingSays(printed, finding) && holdsOneProperty(at.path, line);
    const sourceSnippet = snippet && masked ? { ...snippet, lines: snippet.lines.map((entry, i) => (isOwnOption(snippet.startLine + i, entry) ? entry : maskOf(snippet.startLine + i) ?? entry)) } : snippet;
    // A step quotes every line of its expression, from step.line down.
    const hide = (step: TaintTraceStep): TaintTraceStep => {
      const rows = step.text.split("\n").length;
      let mark: string | undefined;
      for (let i = 0; i < rows && mark === undefined; i += 1) mark = maskOf(step.line + i);
      return mark === undefined ? step : { line: step.line, text: mark };
    };
    const trace = finding.taintTrace;
    const taintTrace = trace && (masked || withheld) ? { source: hide(trace.source), intermediates: trace.intermediates.map(hide), sink: hide(trace.sink) } : trace;
    if (JSON.stringify([sourceSnippet, taintTrace]) === JSON.stringify([finding.sourceSnippet, finding.taintTrace])) return finding;
    const next: Finding = { ...finding, ...(taintTrace ? { taintTrace } : {}) };
    if (sourceSnippet) next.sourceSnippet = sourceSnippet;
    else delete next.sourceSnippet;
    return next;
  });
}
