// What the public-egress check (`publishable`, src/review-threads-github.ts) may read as prose
// (GitLab #3355). Six reviewer verdicts holding no credential were refused in one night, and each was
// reworded by hand, so the posted text was no longer the reviewer's own.
//
// The rule for everything here: text is excused only where the shape itself leaves no room for a
// secret (a closed list of placeholders and words, or an identifier whose alphabet rules out a random
// token). Anything else stays refused, and a person may lift a context rule for one named phrase,
// which is recorded in what is posted.

// Every word a placeholder may be made of: `<token>`, `<your-api-key>`, `{id_token}`. A closed list,
// because `<hunter2>` has the same brackets and is not a placeholder.
const SLOT = "(?:your|my|the|a|api|access|auth|service|role|anon|session|client|refresh|id|token|key|secret|password|credentials?|jwt|value|redacted|placeholder|here)";
const SLOTS = `${SLOT}(?:[-_ ]${SLOT}){0,5}`;
const PLACEHOLDER = `(?:<${SLOTS}>|\\{${SLOTS}\\}|\\.\\.\\.|…|\\*{3,}|\\[(?:REDACTED|redacted|hidden)\\])`;
// The construct ends its line, or is closed by a quote, backtick or bracket. Text that runs on after a
// placeholder might be its value, so it is read as before.
// One to three closing marks, so the `'"` of a quoted header inside a quoted string still counts.
const CLOSER = "[`\"')\\]]{1,3}(?:$|[\\s.,;:)\\]}])";
// The next line may not be indented: that would fold into the header.
const CLOSED = `(?=[.,;:]?(?:$|\\r?\\n(?![ \\t]))|${CLOSER})`;
const NAME = "[A-Za-z][\\w.-]{0,60}";

// Group 1 of each is what gets blanked: the operator and what follows, never the name in front of it,
// so a name that is itself a key-shaped run is still read.
const PROSE: readonly RegExp[] = [
  // An example request header: name, colon, scheme word and a placeholder. Without the scheme word a
  // placeholder after a name stays refused, as it has since pull request 519's review.
  new RegExp(`(?<![\\w.-])(?:Proxy-)?Authorization([ \\t]?:[ \\t]*(?:Bearer|Basic|Token|Digest)[ \\t]+${PLACEHOLDER})${CLOSED}`, "dgi"),
  // A query parameter with no value: `?token=`, `&api_key=`.
  new RegExp(`(?<=[?&])${NAME}(=)(?=$|\\r?\\n(?![ \\t])|&${NAME}=|${CLOSER})`, "dg"),
  // `access_token= parameter`: the word after the equals sign says what the thing is.
  new RegExp(`(?<![\\w.-])${NAME}(=)(?=[ \\t]+(?:query[ \\t]+)?(?:parameters?|params?)(?![\\w-]))`, "dg"),
  // `secret redaction`, `secret: prefixes, JWT, PEM`: the word `secret` followed by a word about handling one.
  /(?<![A-Za-z])secrets?((?::[ \t]+|[ \t]+)(?:redaction|detection|scanning|scrubbing|rotation|handling|prefixes|patterns|exposure|disclosure|comparison|validation|management|material))(?![\w-])(?![ \t]*[:=])(?=$|[\r\n.,;:)\]`"']|[ \t]+(?:[A-Za-z(]|\d{1,5}-[RS]\d{1,2}-\d))/dgi,
  // `token prefixes, JWT`: the one list of kinds a posted verdict opened with `token` (operator ruling on
  // GitLab #3355). No other words after `token`, and no other credential word before `prefixes`.
  /(?<![\w.-])token([ \t]+prefixes)(?=,[ \t]+(?:JWT|PEM)(?![\w-]))/dg,
];

// `the first pass: "every criterion is met"`: a named review pass and a quoted sentence of plain words,
// at least four of them and one a function word. An article names no pass, and `auth: { pass: "..." }`
// does not either.
const REVIEW_PASS = /(?<![\w-])(?:defect|security|acceptance|confirm|confirmation|review|first|second|third)[ \t]+pass(:[ \t]*(["'`])((?:[A-Za-z]{1,24}(?:[-'][A-Za-z]{1,24}){0,3}[,;]?[ \t]+){3,60}[A-Za-z]{1,24}(?:[-'][A-Za-z]{1,24}){0,3}[.!?]?)\2)(?![\w+])/dgi;
const FUNCTION_WORD = /(?:^|\s)(?:is|are|was|were|the|of|to|and|not|no|every|all|with|that|when)(?:\s|$)/i;

// What may follow an excused construct (253-S1-1, 253-S2-1). Blanking takes away the name that made a
// value beside it refusable, so the place where that value would stand is still read: the first four
// words after the construct on its line, and, when the line ends there, the next line that holds a letter
// or digit. Four because `= query params: <value>` puts a value third, and a linking word makes it
// fourth. A word is a whitespace-free run with a letter or digit in it, so separators cost nothing.
// Later words on the same line are read only for a random-looking one (253-S3-1): 12 characters or more,
// past `GitLab#3355` and shorter than a generated token, holding lower case, upper case and a digit, which
// a camel-case name, a commit range, a finding id, a lower-case path or a row id does not hold together.
const WINDOW = 4;
const TAIL_TOKEN = /[^\s"'`()[\]{}<>,;:+|=&?#\\/]+/g;
const EDGE_MARKS = /^[.!*_…-]+|[.!*_…-]+$/g;
const PLAIN_PIECE = /^(?:[a-z]{1,24}|[A-Z][a-z]{1,23}|[A-Z]{1,24})$/;
const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{7,12})$/;
const NUMBER = /^(?:\d{1,12}|\d{1,6}[.,]\d{1,6})%?$/;
// Words a review uses that mix case or digits: a closed list. Other camelCase names are left off it on
// purpose: a mixed-case secret has the same shape.
const REVIEW_PIECE = /^(?:GitHub|GitLab|TypeScript|JavaScript|macOS|base64(?:url)?|sha256|sha512|(?:CLI|PR|MR|ID|API|URL|SHA)s|M(?:1[01]|[1-9])|P[0-4])$/;
// A number is prose only as the whole token (253-S3-2): joined to a word or to more numbers it is how a
// passphrase or a recovery code is written.
const REVIEW_TOKEN = /^(?:\d{1,5}-[RS]\d{1,2}-\d{1,3}|20\d\d-[01]\d-[0-3]\d|\d{1,4}(?:\.\d{1,3})?(?:ms|s|m|h|x|K|KB|MB|GB))$/;
function isPlainToken(raw: string): boolean {
  if (!/[\p{L}\p{N}]/u.test(raw)) return raw.length <= 3 || /^(?:[.*…-])+$/.test(raw);
  const token = raw.replace(EDGE_MARKS, "");
  return NUMBER.test(token) || SHA.test(token) || REVIEW_TOKEN.test(token) || isCapitalIdentifier(token)
    || token.split(/[-_.]/).every((part) => PLAIN_PIECE.test(part) || REVIEW_PIECE.test(part));
}

const LINE_BREAK = /[\n\r\u2028\u2029]/g;
const LETTER_OR_DIGIT = /[\p{L}\p{N}]/gu;

// Marks at either end are not counted: a laid-out verdict closes a string with a quote and a comma.
// The lookbehind starts the closing match only after a letter or digit, so a long run of marks is read once.
const EDGES = /^[^\p{L}\p{Nd}]+|(?<=[\p{L}\p{Nd}])[^\p{L}\p{Nd}]+$/gu;
function looksRandom(run: string): boolean {
  const word = run.replace(EDGES, "");
  return word.length >= 12 && /\p{Ll}/u.test(word) && /\p{Lu}/u.test(word) && /\p{Nd}/u.test(word);
}

// The first `limit` words of text[from, to), and where the last of them ends.
function words(text: string, from: number, to: number, limit: number): { found: string[]; end: number } {
  const found: string[] = [];
  let end = from;
  const re = /\S+/g;
  re.lastIndex = from;
  for (let m = re.exec(text); m && m.index < to && found.length < limit; m = re.exec(text)) {
    const word = m[0].slice(0, to - m.index);
    if (!/[\p{L}\p{N}]/u.test(word)) continue;
    found.push(word);
    end = m.index + word.length;
  }
  return { found, end };
}

const lineEndAt = (text: string, from: number): number => {
  LINE_BREAK.lastIndex = from;
  return LINE_BREAK.exec(text)?.index ?? text.length;
};

const plainWords = (found: readonly string[]): boolean => found.every((word) => (word.match(TAIL_TOKEN) ?? []).every(isPlainToken));

// Whether what follows a construct that ends at `end` holds no value. `text` has every candidate
// construct spaced out, so one construct standing after another is not counted against it. A line holding
// one word and nothing else is where a wrapped value lands, whatever its alphabet, so it is never prose.
// `below` is off for a laid-out verdict, whose next line is the next field: each string was read alone.
function plainAfter(text: string, random: readonly number[], end: number, below: boolean): boolean {
  const lineEnd = lineEndAt(text, end);
  let readTo = lineEnd;
  let { found, end: windowEnd } = words(text, end, lineEnd, WINDOW);
  if (!found.length && below) {
    LETTER_OR_DIGIT.lastIndex = lineEnd;
    const next = LETTER_OR_DIGIT.exec(text);
    if (next) {
      let start = next.index;
      while (start > lineEnd && !/[\n\r\u2028\u2029]/.test(text[start - 1]!)) start--;
      readTo = lineEndAt(text, next.index);
      ({ found, end: windowEnd } = words(text, start, readTo, WINDOW));
      if (found.length === 1) return false;
    }
  }
  // A sha standing where the value would, first after the construct, is not taken as a git sha.
  const first = found[0]?.match(TAIL_TOKEN)?.[0]?.replace(EDGE_MARKS, "") ?? "";
  return plainWords(found) && !(SHA.test(first) && /\d/.test(first)) && !random.some((at) => at >= windowEnd && at < readTo);
}

// GitLab #3402 (operator ruling 2026-12-23): `src/secret-spawn-policy.json: read the diff only` names a
// file, not a key and its value. A repository file is recognised by its spelling alone, with no read of the
// disk: path segments of letters, digits, `_`, `-` and `.`, ending in one of these source, config, doc or
// data extensions. `.env`, key and certificate extensions are absent, and so is a backslash or a drive
// letter. The name must open the text or follow a space, a bracket or a quote, so no part of a URL counts.
const FILE_TYPE = "(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|json|jsonl|ndjson|md|mdx|yml|yaml|toml|txt|csv|sql|sh|py|rb|go|rs|java|kt|cs|php|swift|html|css|scss|xml|tf|vue|svelte|astro|prisma|snap|lock|svg)";
const SEGMENT = "\\.?[A-Za-z0-9_][\\w-]*(?:\\.[\\w-]+)*";
const FILE_COLON = new RegExp(`(?<![^\\s("'\`\\[])((?:${SEGMENT}/)*${SEGMENT}\\.${FILE_TYPE})(:)(?=[ \\t\\r\\n]|$)`, "dg");
const DOTENV = /(?:^|[/.])env(?:[/.]|$)/i;
// A longer remainder is left refused, which also keeps one long line of many names linear.
const LONGEST_REMAINDER = 4000;

// A sentence, not a value: it opens on a word, its first four words are plain and hold a function word, and
// nothing on the rest of the line is spelled the way a password or a token is.
function isSentence(line: string): boolean {
  const { found } = words(line, 0, line.length, WINDOW);
  const first = found[0] ?? "";
  return found.length === WINDOW && /^[A-Za-z]/.test(first) && !(SHA.test(first) && /\d/.test(first))
    && FUNCTION_WORD.test(found.join(" ")) && plainWords(found) && readsAsProse(line) && !line.split(/\s+/).some(looksRandom);
}

// Whether the line after a released sentence holds no value: a YAML block or a wrapped value shows as an
// indented line, a line of one word, a line that is not prose or a random-looking word.
const mayFollow = (line: string): boolean => !/^[ \t]/.test(line) && words(line, 0, line.length, 2).found.length !== 1
  && readsAsProse(line) && !line.split(/\s+/).some(looksRandom);

// Whether the text from `from`, just past a file name's colon, is a sentence or nothing. When the colon ends
// its line, the sentence is the next line holding a letter or digit. The next such line after the sentence
// is read too, whichever line held it. A line cut off by the look-ahead is never judged: it refuses, as does
// a following line that lies beyond the look-ahead.
function saysProse(text: string, from: number, below: boolean): boolean {
  const ahead = text.slice(from, from + LONGEST_REMAINDER + 1);
  const cut = ahead.length > LONGEST_REMAINDER;
  const lines = ahead.split(/\r\n|[\n\r\u2028\u2029]/);
  if (cut) lines.pop();
  if (!lines.length) return false;
  const lettered = (after: number): number => lines.findIndex((l, i) => i > after && /[\p{L}\p{N}]/u.test(l));
  const at = lines[0]!.trim() ? 0 : lettered(0);
  if (at < 0) return !cut;
  if (!isSentence(lines[at]!) || (at > 0 && /^[ \t]/.test(lines[at]!))) return false;
  if (!below) return true;
  const next = lettered(at);
  return next < 0 ? !cut : mayFollow(lines[next]!);
}

// The colon of each file name that a sentence follows. A name that opens an indented line reads as a key
// in a quoted block, so it stays refused.
function fileColons(text: string, below: boolean): [number, number][] {
  return [...text.matchAll(FILE_COLON)].flatMap((m) => {
    const [from, to] = m.indices![2]!;
    let start = m.index;
    while (start > 0 && (text[start - 1] === " " || text[start - 1] === "\t")) start--;
    const indentedKey = start < m.index && (start === 0 ? false : /[\n\r\u2028\u2029]/.test(text[start - 1]!));
    return !DOTENV.test(m[1]!) && !indentedKey && saysProse(text, to, below) ? [[from, to] as [number, number]] : [];
  });
}

// GitLab #3466: what is still looked for past the words the tests below judge. A setting is an equals sign
// after a name, spaced or not, before a word holding a letter or digit; a comparison, an arrow and
// `token= parameter` are not one.
const SETTING = /(?<=[\w\])"'`+:][ \t]{0,16})=(?![=>])(?![ \t]{1,16}(?:query[ \t]+)?(?:parameters?|params?)(?![\w-]))(?=[ \t]{0,16}[^\s\p{L}\p{N}]{0,8}[\p{L}\p{N}])/gu;
const FENCE_LINE = /^[ \t>]*(?:```|~~~)/;

// Where each setting and each random-looking word starts, in order. Found once, so many names stay linear.
function suspects(text: string): number[] {
  const random = [...text.matchAll(/\S+/g)].filter((m) => looksRandom(m[0]));
  return [...text.matchAll(SETTING), ...random].map((m) => m.index).sort((a, b) => a - b);
}

const firstFrom = (sorted: readonly number[], from: number): number => {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (sorted[mid]! < from) low = mid + 1;
    else high = mid;
  }
  return sorted[low] ?? Infinity;
};

// The end of the next line after `lineEnd` that holds a letter or digit and does not open a code fence.
function nextLineEnd(text: string, lineEnd: number): number {
  let end = lineEnd;
  // At most two opening fences are passed over, so a long run of them is not read from each name.
  for (let passed = 0; ; passed++) {
    LETTER_OR_DIGIT.lastIndex = end;
    const next = LETTER_OR_DIGIT.exec(text);
    if (!next) return end;
    let start = next.index;
    while (start > end && !/[\n\r\u2028\u2029]/.test(text[start - 1]!)) start--;
    end = lineEndAt(text, next.index);
    if (passed === 2 || !FENCE_LINE.test(text.slice(start, end))) return end;
  }
}

// GitLab #3414: a dotenv file holds the values, so what follows its name and a colon is read as one. Released
// only where it is a sentence (saysProse, the ruling on GitLab #3402) or a line number attached to the name;
// after a line number with no second colon, the first word must be plain. `=` counts when it touches the name,
// as a dotenv line is written. `process.env` and its kin are code, not files, and are left to the other rules.
const NAME_RUN = /(?<![\w.*-])[\w.*-]+/g;
const DOTENV_NAME = /\.env(?:rc)?(?![A-Za-z0-9])/i;
const CODE_ENV = /^[*_]*(?:process|import\.meta|Deno)\.env(?![A-Za-z0-9_-])/;
// Closing quotes and brackets, `:line` and `:column`, closing marks again, then the operator.
const AFTER_NAME = /[`"'*_)\]}>\\]{0,4}((?::\d{1,6}(?![A-Za-z0-9])(?:-\d{1,6}(?![A-Za-z0-9]))?){0,2})[`"'*_)\]}>\\]{0,4}([ \t]*:|=(?![=>]))?/y;
// In a laid-out verdict the colon may close its string: the next line is the next field, read on its own.
const STRING_END = /^["'][\]}, \t]{0,8}(?:\r?\n|$)/;

// The unbroken run from `from`: where it ends, and where its last lower-case letter, upper-case letter, digit
// and letter or digit end (0 where it has none). Read once, so many names joined in one run stay linear.
function unbrokenRun(text: string, from: number): { from: number; to: number; lower: number; upper: number; digit: number; last: number } {
  const re = /\S*/y;
  re.lastIndex = from;
  const run = re.exec(text)![0];
  const lastEnd = (upTo: RegExp): number => {
    const found = upTo.exec(run);
    return found ? from + found[0].length : 0;
  };
  return { from, to: from + run.length, lower: lastEnd(/^.*\p{Ll}/u), upper: lastEnd(/^.*\p{Lu}/u), digit: lastEnd(/^.*\p{Nd}/u), last: lastEnd(/^.*[\p{L}\p{Nd}]/u) };
}

/**
 * Each value written after a dotenv file name: where it starts, where its first word ends and where the last
 * line that refused it ends. Names on a line whose value was refused are skipped.
 *
 * A released sentence or line number is still refused for a setting or a random-looking word (looksRandom)
 * anywhere after it on its line, or on the next line holding a letter or digit, passing over at most two
 * opening code fences (GitLab #3466). Where the colon ends its line, the sentence's line stands for "its line".
 *
 * A setting is SETTING's shape, on one line: an equals sign whose character before it, past at most 16 spaces
 * or tabs, is an ASCII letter, digit or underscore, `]`, `)`, a quote, a backtick, `+` or `:`; then at most 16
 * spaces or tabs, at most eight marks with no blank among them, and a letter or digit.
 *
 * What this rule still sends (the other rules of `publishable` may refuse it):
 * - on a released sentence's line and the line below it, any word readsAsProse accepts and looksRandom does
 *   not match: a word of letters, a run of digits, a short hex run, five or fewer mixed characters;
 * - as the first word after a line number, any plain word as isPlainToken reads one: a dictionary word, a
 *   long lower-case run (24 letters at most), up to 12 digits, a short hex run;
 * - on a line number's line past its first word, and on the line below it, any word looksRandom does not
 *   match (under 12 characters, or lacking lower case, upper case or a digit), of any other make-up;
 * - in both, a `name: value` pair, and an equals sign that is not a setting (a comparison, an arrow,
 *   `token= parameter`, or anything outside the bounds above). That includes a setting whose name is in
 *   asterisk bold or closed by a brace, whose quoted or bracketed value opens with a blank, or whose value
 *   starts on the next line (GitLab #3465);
 * - everything from the second following line with text on, or past two opening fences; with `below` off,
 *   every following line; and everything after a dotenv name with no colon, touching `=` or line number.
 */
export function dotenvValues(text: string, below = true): { from: number; core: number; to: number; name: number }[] {
  const out: { from: number; core: number; to: number; name: number }[] = [];
  let taken = 0;
  let found: number[] | undefined;
  let read = { line: -1, to: -1 };
  // The line end of the last place asked about, so many names on one long line search it once. The line a
  // reading starts on and the line a hit ends on are kept apart, or each would push the other out.
  const lineEnds = (): ((at: number) => number) => {
    let near = { from: 0, to: -1 };
    return (at) => {
      if (at < near.from || at > near.to) near = { from: at, to: lineEndAt(text, at) };
      return near.to;
    };
  };
  const [startLine, hitLine] = [lineEnds(), lineEnds()];
  let run = { from: 0, to: -1, lower: 0, upper: 0, digit: 0, last: 0 };
  const runAt = (at: number): typeof run => (at < run.from || at > run.to ? (run = unbrokenRun(text, at)) : run);
  // looksRandom of what is left of the run at `at`, answered from the positions kept for the whole run.
  const randomFrom = (at: number): boolean => {
    const { lower, upper, digit, last } = runAt(at);
    if (Math.min(lower, upper, digit) <= at) return false;
    LETTER_OR_DIGIT.lastIndex = at;
    return last - LETTER_OR_DIGIT.exec(text)!.index >= 12;
  };
  for (const m of text.matchAll(NAME_RUN)) {
    if (m.index < taken || !DOTENV_NAME.test(m[0]) || (CODE_ENV.test(m[0]) && !/[/\\]/.test(text[m.index - 1] ?? ""))) continue;
    AFTER_NAME.lastIndex = m.index + m[0].length;
    const after = AFTER_NAME.exec(text)!;
    const end = AFTER_NAME.lastIndex;
    const colon = after[2] !== undefined;
    if (!colon && !after[1]) continue;
    if (colon && !below && STRING_END.test(text.slice(end, end + 16))) continue;
    let refused: boolean;
    if (colon) refused = !saysProse(text, end, below);
    else {
      const rest = text.slice(end, end + LONGEST_REMAINDER).split(/[\n\r\u2028\u2029]/)[0]!;
      const first = words(rest, 0, rest.length, 1).found;
      refused = !plainWords(first) || first.some(looksRandom);
    }
    // The line the reading starts on: past a colon that ends its line, the sentence's line.
    let start = end;
    if (colon) {
      LETTER_OR_DIGIT.lastIndex = end;
      start = LETTER_OR_DIGIT.exec(text)?.index ?? text.length;
    }
    if (start > read.line) {
      const line = startLine(start);
      read = { line, to: below ? nextLineEnd(text, line) : line };
    }
    found ??= suspects(text);
    // A word the name runs into is judged from `end`, so the name itself is not counted.
    const later = randomFrom(end) ? end : firstFrom(found, end);
    if (!refused && later >= read.to) continue;
    const value = /\S/g;
    value.lastIndex = end;
    const word = value.exec(text)?.index;
    const from = word ?? end - 1;
    // Only a value the tests above refuse takes its line: a later name on a line refused for a setting or a
    // random word is still judged, so an override has to answer for it too.
    if (refused) taken = hitLine(from);
    const to = refused ? taken : hitLine(Math.max(from, later));
    out.push({ from, core: word === undefined ? end : runAt(word).to, to, name: m.index });
  }
  return out;
}

const blank = (text: string, spans: readonly (readonly [number, number])[], filler: string): string =>
  spans.reduce((out, [from, to]) => out.slice(0, from) + filler.repeat(to - from) + out.slice(to), text);

// GitLab #3976: the redactor reads a `#fragment` as it reads a query, so a link to a section of a page was
// refused. A fragment is excused only when it is spelled like a section or a line anchor: words of one case
// pattern, short numbers, or a comment id of this host. Anything with `=`, `&`, `%`,
// `@`, a slash, mixed case inside a word or other letters joined to digits stays with the redactor. Still sent:
// a secret written as hyphen-joined plain words, as it already is in a URL path.
// GitLab #4017: letters join digits only in the names listed here; any other such word is how a password is spelled.
const NAMED_WITH_DIGITS = "(?:oauth[12]|utf(?:8|16|32)|sha(?:1|256|384|512)|md5|base(?:32|64)|ipv[46]|http[23]|s3|ec2|es6|2fa|a11y|i18n|k8s|(?:step|section|part|chapter|phase)\\d{1,2})";
const SECTION_WORD = `(?:${NAMED_WITH_DIGITS}|[a-z]{1,24}|[A-Z][a-z]{1,23}|L\\d{1,6}(?:C\\d{1,4})?)`;
// A number, a dotted section number (`10.12`) or a version (`v2`, `v1.4.0`): no digit may follow it across hyphens
// or underscores. A listed name, `L` or `v` may still stand between two numbers.
const SECTION_NUMBER = "(?:v\\d{1,2}(?:\\.\\d{1,2}){0,2}|\\d{1,2}(?:\\.\\d{1,2}){1,2}|\\d{1,4})(?![-_]+\\d)";
const SECTION_PART = `(?:${SECTION_WORD}|${SECTION_NUMBER})`;
const COMMENT_ID = "(?:(?:issuecomment-|pullrequestreview-|commitcomment-|discussion_r|note_)\\d{1,12}|r\\d{6,12}|discussion-diff-\\d{1,12}[LR]\\d{1,6})";
// A number of three or four digits alone is not excused: with no word beside it, it reads as a code.
const SECTION = new RegExp(`^(?:${COMMENT_ID}|(?!\\d{3,4}(?![-_.]*[A-Za-z0-9]))${SECTION_PART}(?:(?:_|-{1,3})${SECTION_PART})*)[)\\]}>"'\`.,;:!?*_]*$`);
const LONGEST_SECTION = 100;
// 527-S1-1, 527-S2-1: a login value can hold a number sign, so its tail reads as an anchor when the value stands in an
// address or is joined on after one. So all of the run in front of the `#` has to be one address and nothing else:
// opening marks or the end of a Markdown link's text, the scheme, a host, and a path of the characters listed. A port
// needs a slash behind it and a host that a user name is not spelled like: dotted, `localhost` or bracketed.
// The marks in front of a link's text are capped, or one long run of them is read over once for each mark.
const OPENING = "(?:[(<*_\"'`~]{0,20}!?\\[?[\\w.`*-]*\\]\\()?[(\\[<*_\"'`~]*";
const IPV6 = "\\[[0-9A-Fa-f:.]+\\]";
const HOST = `(?:(?:${IPV6}|localhost|[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+):\\d{1,5}/|(?:${IPV6}|[A-Za-z0-9.-]+)(?:/|$))`;
const ONE_ADDRESS = new RegExp(`^${OPENING}https?://${HOST}[A-Za-z0-9./_~%+@-]*$`, "i");
// 487-S1-1: a link may itself be the name in a name and value (`"…#auth": <value>`), and no rule reads a name that
// stands behind a `#` and in front of a closing quote. So a link is not excused when a colon or an equals sign follows
// its words with no letter or digit in between: past any closing quote or bracket, punctuation, spaces and line
// breaks. That covers every operator ending or opening in one, and their full-width forms.
const SIGN = ":=\\uFF1A\\uFF1D\\uFE13\\uFE55\\uFE66\\u2236\\u2254\\uA789";
const ASSIGNED_AFTER = new RegExp(`[^\\p{L}\\p{N}${SIGN}]*[${SIGN}]`, "uy");

/**
 * `text` with the `#` of each such link written as a space, at the same length. Only the redactor reads this, so it
 * still reads the section's words, as ordinary words and not as part of a path. Each unbroken run is read once: its first
 * URL, that URL's first `?` or `#`, what stands in front of it, and at most LONGEST_SECTION characters after it; a longer one is not excused.
 * What follows a section's words is read up to the next letter or digit, which every later link starts with.
 */
export function sectionLinksAsWords(text: string): string {
  return text.replace(/\S+/g, (run: string, at: number) => {
    const scheme = /https?:\/\//i.exec(run);
    if (!scheme) return run;
    const separator = /[?#]/g;
    separator.lastIndex = scheme.index + scheme[0].length + 1;
    const found = separator.exec(run);
    if (found?.[0] !== "#" || run.length - found.index - 1 > LONGEST_SECTION) return run;
    const section = run.slice(found.index + 1);
    if (!SECTION.test(section)) return run;
    // 527-R3-1: the text of a Markdown link is not judged. Where one link opens right before the first scheme, the
    // address is judged alone.
    const opening = run.indexOf("](");
    if (!ONE_ADDRESS.test(run.slice(opening >= 0 && opening === scheme.index - 2 ? scheme.index : 0, found.index))) return run;
    ASSIGNED_AFTER.lastIndex = at + found.index + 1 + section.replace(/[^A-Za-z0-9]+$/, "").length;
    if (ASSIGNED_AFTER.test(text)) return run;
    return `${run.slice(0, found.index)} ${run.slice(found.index + 1)}`;
  });
}

/**
 * `text` with each provably valueless construct blanked, at the same length so offsets still line up.
 * Only the rules that judge text by the words around it read this; the rules that judge a run by its
 * own shape read the text as written.
 */
export function blankProse(text: string, below = true): string {
  const spans: [number, number][] = [];
  for (const re of PROSE) for (const m of text.matchAll(re)) spans.push([...m.indices![1]!]);
  for (const m of text.matchAll(REVIEW_PASS)) if (FUNCTION_WORD.test(m[3]!)) spans.push([...m.indices![1]!]);
  const colons = fileColons(text, below);
  if (!spans.length) return blank(text, colons, ".");
  const spaced = blank(text, spans, " ");
  // Found once, since one long line may hold many constructs.
  const random = [...spaced.matchAll(/\S+/g)].filter((m) => looksRandom(m[0])).map((m) => m.index);
  return blank(text, [...spans.filter(([, to]) => plainAfter(spaced, random, to, below)), ...colons], ".");
}

// An answer-key row id (`P-SECRET-ROUTE-CONFIG-NUXT-SERVER-NOCONFIG-LOW`): capitals in words of
// unequal length, joined by hyphens, with at most two short letter-and-digit codes. base64 and
// base64url draw on lower case too, so a random token of 32 has no lower-case letter about once in ten
// million, before the segment rules are asked; a grouped key code has segments of one length.
const ID_WORD = /^[A-Z]{1,16}$/;
const ID_CODE = /^(?:[A-Z]{1,2}\d{1,3}[A-Z]{0,4}|\d{1,3}[A-Z]{0,2})$/;
export function isCapitalIdentifier(run: string): boolean {
  const parts = run.split("-");
  const codes = parts.filter((p) => !ID_WORD.test(p));
  return parts.length >= 3 && codes.length <= 2 && codes.every((p) => ID_CODE.test(p)) && new Set(parts.map((p) => p.length)).size > 1
    && parts.filter((p) => p.length >= 4 && ID_WORD.test(p) && /[AEIOUY]/.test(p)).length >= 2;
}

/** A person's decision that named phrases are prose. `by` is recorded with each phrase in the posted text. */
export interface EgressOverride { by: string; phrases: readonly string[] }

/** `--allow-phrase` (repeatable) with `--allowed-by`, as both review CLIs read them. */
export function overrideFromArgv(argv: readonly string[]): EgressOverride | undefined {
  const values = (flag: string): string[] => argv.flatMap((token, i) => (token === flag && argv[i + 1] !== undefined ? [argv[i + 1]!] : []));
  const phrases = values("--allow-phrase");
  const [by] = values("--allowed-by");
  if ((phrases.length > 0) !== (by !== undefined)) throw new Error("--allow-phrase and --allowed-by go together: the post records who released which words");
  return by === undefined ? undefined : { by, phrases };
}

// Shapes no override lifts: a provider key prefix with a body, a JWT, a PEM private-key marker.
const NEVER_LIFTED = /(?<![A-Za-z0-9])(?:(?:sk-|sk_live_|sk_test_|rk_live_|rk_test_|whsec_|sb_secret_|gh[pousr]_|github_pat_|gl(?:pat|dt|rt|ptt|cbt|imt|ft|oas|soat|agent)-|xox[abeoprs]-|xapp-|npm_|AKIA|ASIA|AIza|SG\.|AGE-SECRET-KEY-)[A-Za-z0-9_.-]{8,}|eyJ[A-Za-z0-9_-]{8,})|-----BEGIN [A-Z0-9 ]*PRIVATE KEY/;
export const holdsKnownCredential = (text: string): boolean => NEVER_LIFTED.test(text);

// Two tests for a released phrase. The matched value itself takes only words as people and code write
// them, short codes and small numbers. The rest of a named phrase may also cite evidence: a short sha, a
// run id, a percentage, a row id, the name of a hash, or a link into this repository. A run mixing
// letters and digits past five characters is what a password looks like, a token with two such pieces
// is a grouped key code, and 40 hex characters beside a credential name may be the credential.
const PROSE_WORD = /^(?:[a-z]+|[A-Z]?[a-z]{2,}|[A-Z]{2,}|[A-Z])(?:[A-Z][a-z]{2,}|[A-Z]{2,})*$/;
const PROSE_TOKEN = /^(?:[A-Za-z0-9]{1,5}|\d{1,6}|[^A-Za-z0-9]{1,3})$/;
const EVIDENCE_TOKEN = /^(?:\d{1,12}|\d{1,6}(?:\.\d{1,6})?%|[0-9a-f]{7,12}|base64(?:url)?|sha256|sha512)$/;
const REPOSITORY_LINK = /https:\/\/github\.com\/john-harveyqa\/Harvey(?:\/(?:pull|issues|commit|actions|runs|job|files|\d{1,12}|[0-9a-f]{40}|[0-9a-f]{7,12}))*(?![\w/-])/g;
const MIXED = /(?=.*[A-Za-z])(?=.*\d)/;
export function readsAsProse(text: string, allow: "value" | "evidence" = "evidence"): boolean {
  const evidence = allow === "evidence";
  return (evidence ? text.replace(REPOSITORY_LINK, " ") : text).split(/[\s"'`(){}[\],;:=<>|\\#]+/).every((raw) => {
    const token = raw.replace(/^[.!?*_-]+|[.!?*_-]+$/g, "");
    if (token === "" || (evidence && (EVIDENCE_TOKEN.test(token) || isCapitalIdentifier(token)))) return true;
    const parts = token.split(/[-_'./]+/).filter(Boolean);
    return parts.filter((part) => MIXED.test(part)).length <= 1
      && parts.every((part) => part.length < 32 && (PROSE_WORD.test(part) || PROSE_TOKEN.test(part) || (evidence && EVIDENCE_TOKEN.test(part))));
  });
}

/** One line per occurrence an override released: who said so, and the exact words released. */
export function overrideRecord(by: string, phrases: readonly string[]): string {
  return phrases.map((p) => `EGRESS OVERRIDE by ${by}: the publish check was told this phrase is prose: ${JSON.stringify(p)}`).join("\n");
}
