// GitLab #2006 / #1973: the one placeholder an M1 evidence label prints in place of source text it
// does not spell out. A label built from syntax may print identifier names and fixed vocabulary
// only: never a string literal, a template, a comment or any other text copied from the target's
// source, because report evidence reaches the client deliverable without passing the redaction
// that scanned lines get (a planted `req.headers["x-sk_live_…"]` key was printed verbatim).
//
// Truncation policy: none. Every part of a label is an identifier or this placeholder, so its
// length is bounded by the access chain it names, and a truncated label could merge two different
// chains into one string.
import ts from "typescript";
import { entryNamesUnder } from "../fs-walk.js";
import { heldCredentials, isOrdinaryHeld, redactSecrets } from "../secret-redact.js";
import { mayDeclareWithinBudget } from "../audit-completeness.js";
import { encodedTargetPath } from "./target-path-identity.js";

export const EVIDENCE_PLACEHOLDER = "[…]";

// A literal token whose text the target wrote: never printed (GitLab #2063).
function isWrittenText(node: ts.Node): boolean {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node)
    || ts.isTemplateTail(node) || ts.isRegularExpressionLiteral(node) || ts.isJsxText(node);
}

// GitLab #1959: a string literal the caller names (a cookie or header name, a fetch path, a table)
// may print as written. It prints only when its source text is exactly a quote, the plain name and the
// same quote (no escape or line continuation, 475-S1-2), and the name is a plain name the shared
// credential patterns leave alone. Any other literal, a `sk_live_…` key in a name position included,
// prints as the placeholder. A key with no recognisable shape that matches PLAIN_NAME in a name
// position still prints; outside the `names` set every literal is the placeholder.
const PLAIN_NAME = /^[\w.:@/-]{1,64}$/;
function plainName(node: ts.Node, sf: ts.SourceFile, names: ReadonlySet<ts.Node>): string | undefined {
  if (!names.has(node) || !ts.isStringLiteralLike(node)) return undefined;
  const raw = node.getText(sf);
  const quote = raw[0];
  if ((quote !== '"' && quote !== "'" && quote !== "`") || raw !== `${quote}${node.text}${quote}`) return undefined;
  return PLAIN_NAME.test(node.text) && redactSecrets(raw) === raw && redactSecrets(node.text) === node.text ? raw : undefined;
}

interface Token { text: string; spaced: boolean; written: boolean; name?: string }

const render = (tokens: readonly Token[], withNames: boolean): string =>
  tokens.map((t, i) => `${i > 0 && t.spaced ? " " : ""}${t.written ? (withNames && t.name !== undefined ? t.name : EVIDENCE_PLACEHOLDER) : t.text}`).join("");

// The tokens of `root` that start inside [from, to), rebuilt by the rule redactedSourceText states.
// Names are placed last and checked again as they print: a run of names joined by `+` is read by the
// shared credential patterns as one string ("sk_live_" + "…"), and the whole rebuilt quote is read
// once more; when either pass would hide anything, the literals it covers print as the placeholder.
function redactedTokens(root: ts.Node, sf: ts.SourceFile, max: number, from: number, to: number, names: ReadonlySet<ts.Node>): string {
  const tokens: Token[] = [];
  let length = 0;
  const stack: ts.Node[] = [root];
  for (let current = stack.pop(); current !== undefined && length <= max; current = stack.pop()) {
    if (current.kind >= ts.SyntaxKind.FirstJSDocNode && current.kind <= ts.SyntaxKind.LastJSDocNode) continue;
    if (current.end <= from || current.pos >= to) continue;
    const written = isWrittenText(current);
    const children = written ? [] : current.getChildren(sf);
    if (children.length > 0) {
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
      continue;
    }
    const start = current.getStart(sf);
    if (start < from || start >= to) continue;
    const text = written ? EVIDENCE_PLACEHOLDER : current.getText(sf);
    if (text.length === 0) continue;
    const spaced = tokens.length > 0 && start > current.pos;
    tokens.push({ text, spaced, written, name: written ? plainName(current, sf, names) : undefined });
    length += text.length + (spaced ? 1 : 0);
  }
  // A run of names that only `+` separates is one string to the reader.
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i]!.name === undefined) continue;
    const run = [i];
    for (let j = i + 1; j + 1 < tokens.length && tokens[j]!.text === "+" && !tokens[j]!.written && tokens[j + 1]!.name !== undefined; j += 2) run.push(j + 1);
    const joined = run.map((k) => tokens[k]!.name!.slice(1, -1)).join("");
    if (run.length > 1 && redactSecrets(joined) !== joined) for (const k of run) tokens[k]!.name = undefined;
    i = run[run.length - 1]!;
  }
  let out = render(tokens, false);
  if (tokens.some((t) => t.name !== undefined)) {
    const named = render(tokens, true);
    if (redactSecrets(named) === named) out = named;
  }
  return out.length > max ? `${out.slice(0, max)}…` : out;
}

// GitLab #2063: the shared step for evidence that quotes an expression's source text (a call, a key
// expression, an initializer). The text is rebuilt from the node's tokens: identifiers, keywords,
// punctuation and numbers print as written; every string, template part, regular expression and JSX
// text prints as the placeholder; comments are trivia, not tokens, so they never print. Whitespace
// between tokens collapses to one space. Truncated at `max` characters with an ellipsis. The secret is
// hidden before the cut, so a cut never leaves part of one. `names` lists the string literals that
// name what the finding is about; each prints as written only by the rule in plainName.
export function redactedSourceText(node: ts.Node, sf: ts.SourceFile, max: number, names: ReadonlySet<ts.Node> = new Set()): string {
  return redactedTokens(node, sf, max, node.getStart(sf), node.end, names);
}

// The nodes among `candidates` that are themselves string literals (seen through parentheses): the
// `names` set for a quote whose own operand or element is the name (GitLab #1959, 475-S1-1). Never
// the literals nested inside a call, loop, attribute or element.
export function ownLiterals(...candidates: readonly (ts.Node | undefined)[]): Set<ts.Node> {
  const found = new Set<ts.Node>();
  for (let node of candidates) {
    while (node && ts.isParenthesizedExpression(node)) node = node.expression;
    if (node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) found.add(node);
  }
  return found;
}

// GitLab #1959: the same step for one source line (0-based), for evidence that quotes a line rather
// than a node: the tokens that start on that line, by the same rule.
export function redactedSourceLine(sf: ts.SourceFile, line: number, max: number): string {
  const starts = sf.getLineStarts();
  if (line < 0 || line >= starts.length) return "";
  return redactedTokens(sf, sf, max, starts[line]!, line + 1 < starts.length ? starts[line + 1]! : sf.end, new Set());
}

// The held values a path is read for: not one shaped like an ordinary word (redactedPath).
const pathValues = (): string[] => heldCredentials().filter((value) => !isOrdinaryHeld(value));

// The shared step for a target file's path named in a coverage row: a folder or file name shaped
// like a credential is masked, and so is one that holds a value the engagement holds (GitLab #4084). A held
// value shaped like an ordinary word stays (GitLab #2416: `postgres` would blank the client's own file names).
// Held values are those of the printing process.
export function redactedPath(path: string): string {
  // A name a producer already printed stays as it is, its number included: a second pass would take the number for the value.
  const unnumbered = path.includes("[REDACTED]") ? path.replace(/~\d+(?=\/|$)/g, "") : path;
  const masked = redactSecrets(unnumbered, pathValues());
  return masked === unnumbered ? path : masked;
}

// GitLab #2800: the shared step for a path a row prints percent-encoded. Masked before and after encoding: the encoder
// turns the separator of `word=value` into an escape the assignment rules do not read, and only the encoded form shows a
// key that sat next to a character the encoder changed.
export function printedPath(path: string): string {
  return redactedPath(encodedTargetPath(redactedPath(path)));
}

// Two files whose names differ only inside the masked part print the same text. Where a list or an id has to keep them
// apart, the later ones (in the order given) carry a number.
const numbered = (shown: string, count: number): string =>
  count === 1 ? shown : shown.endsWith("/") ? `${shown.slice(0, -1)}~${count}/` : `${shown}~${count}`;

export function distinctPrinted(names: readonly string[], print: (name: string) => string): string[] {
  const seen = new Map<string, number>();
  return names.map((name) => {
    const shown = print(name);
    const count = (seen.get(shown) ?? 0) + 1;
    seen.set(shown, count);
    return numbered(shown, count);
  });
}

// distinctPrinted's numbering kept for the whole run, for names printed by parts that never see one another's lists: a name
// prints the same way everywhere, and two names never print alike, so counting and de-duplicating printed names is safe.
const runNames = new Map<string, Map<string, number>>();
export function runPrinted(name: string, print: (name: string) => string): string {
  const shown = print(name);
  if (shown === name) return shown;
  let alike = runNames.get(shown);
  if (!alike) runNames.set(shown, (alike = new Map()));
  let count = alike.get(name);
  if (count === undefined) alike.set(name, (count = alike.size + 1));
  return numbered(shown, count);
}

// A line, range or column after a file name. Only after an extension, so digits that are a credential's value stay in the masked part.
const LINE_SUFFIX = /(?<=\.[A-Za-z][A-Za-z0-9]{0,7})(?::\d+(?:-\d+)?){1,2}$/;

// A location may name two files or more (`a.ts:1-2 \u2194 b.ts:3-4` or `a.ts, b.ts`, then a count of the ones not listed).
const BETWEEN_PLACES = /( \u2194 |, )/;
const MORE_PLACES = / \(\+\d+ more\)$/;
const lineOf = (place: string): string => LINE_SUFFIX.exec(place)?.[0] ?? "";
const pathOf = (place: string): string => place.slice(0, place.length - lineOf(place).length);

// The places a list names, at the even indexes, with the separators between them. A separator may also be part of one name (a
// quoted or held value), so the list is cut only where each place, masked alone, is found in order in the whole list masked:
// cutting then leaves nothing showing that masking the whole would hide. Otherwise the list is read as one place.
function cutPlaces(list: string): string[] {
  const parts = list.split(BETWEEN_PLACES);
  if (parts.length === 1) return parts;
  const whole = redactedPath(parts.map((part, i) => (i % 2 ? part : pathOf(part))).join(""));
  let from = 0;
  for (let i = 0; i < parts.length; i += 2) {
    const alone = redactedPath(pathOf(parts[i]!));
    const at = whole.indexOf(alone, from);
    if (at < 0) return [list];
    from = at + alone.length;
  }
  return parts;
}
const placesIn = (location: string): string[] => cutPlaces(location.replace(MORE_PLACES, "")).filter((_, i) => i % 2 === 0);
// Each place keeps its line, and two that mask alike print apart.
export const printedList = (list: string): string =>
  cutPlaces(list).map((place, i) => (i % 2 ? place : `${runPrinted(pathOf(place), redactedPath)}${lineOf(place)}`)).join("");

// GitLab #3970: a row's location as the report prints it. A stored row keeps the real location, which excerpts, SARIF and fix
// execution read. The line is set aside first, because an assignment rule takes it with the value. A location that holds a
// URL (an endpoint, or `GET /route at http://…`) is no path in the client's tree, so it prints as recorded. Each file a
// location names is printed on its own, so each keeps its line and two that mask alike print apart (GitLab #4065).
export function printedLocation(location: string): string {
  if (location.includes("://") || redactedPath(location) === location) return location;
  const more = MORE_PLACES.exec(location)?.[0] ?? "";
  return `${printedList(location.slice(0, location.length - more.length))}${more}`;
}

interface NamedRow { location?: unknown; absorbed?: readonly { location?: unknown; reason?: string }[]; reachability?: { files?: readonly unknown[] }; intake?: { producer?: unknown } }

// The rows one findings document's name step reads: its findings and its baseline's. The page, its checks and its tickets all
// build the step from this set, or a sentence prints one way in one of them and another way in the next.
export const documentRows = <T>(findings: readonly T[], baseline?: { resolved?: readonly T[]; unresolved?: readonly T[] }): T[] =>
  [...findings, ...(baseline?.resolved ?? []), ...(baseline?.unresolved ?? [])];

// A name whose extension a sentence may leave off.
const EXTENSION = /\.[A-Za-z][A-Za-z0-9]{0,7}$/;
// How a producer spells a path inside a row's id. Shorter forms are too likely to be part of another word to replace.
const idForm = (name: string): string => name.replace(/[^a-zA-Z0-9]+/g, "-").replace(/^-|-$/g, "");
const MIN_ID_FORM = 8;

// A run of a sentence reads as a path when it holds a `/` or ends in a source or settings file's extension. The runs are cut
// first and judged after, so a long run with neither is read once.
const RUN_IN_TEXT = /[^\s"'`()<>,;]+/g;
const FILE_AT_END = /\.(?:[cm]?[jt]sx?|json|ya?ml|sql|toml|prisma|py|vue|svelte|s?css|md|env)(?::\d+(?:-\d+)?){0,2}$/;
const END_PUNCTUATION = /(?<![.:])[.:]+$/;

// GitLab #4095: a sentence does not say where a name in it starts or ends, when the name holds a space or has neither a slash nor
// a listed extension. The run that can list the client's tree marks each credential-shaped or held name it holds where a finding's
// sentences give it. The name stays as written inside the marks; printedNames reads the marks, masks the name and drops them.
const MARKED = String.raw`⟨([^⟨⟩]*)⟩`;
const MARKS = /[⟨⟩]/g;
const MARKED_FIELDS = ["title", "evidence", "impact", "fix", "note"] as const;

type SentenceRow = Partial<Record<(typeof MARKED_FIELDS)[number], string>> & { absorbed?: readonly { reason: string }[] };

const alternatives = (names: Iterable<string>): string =>
  [...names].sort((a, b) => b.length - a.length).map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");

// The step that marks those names in finding rows. A tree that holds none, which is the usual one, gets its rows back as they were.
export function treeNameMarker(roots: readonly string[], warn: (message: string) => void = console.error, limit?: number): <T extends object>(rows: readonly T[]) => T[] {
  const held = new Set<string>();
  const judged = new Set<string>();
  // Read once: asking for them again for every name in a large tree takes ten times as long as the rest of the listing.
  const values = pathValues();
  const judge = (name: string): void => {
    if (!name || judged.has(name)) return;
    judged.add(name);
    if (redactSecrets(name, values) !== name) held.add(name);
  };
  for (const root of roots) {
    const { names, stopped } = entryNamesUnder(root, limit);
    if (stopped) warn("⚠ NAME MASKING incomplete: the tree holds more entries than the name listing reads, so a credential-shaped name among the rest can print where only a finding's sentence gives it. Check the report's sentences by hand.");
    for (const name of names) {
      judge(name);
      judge(name.replace(EXTENSION, ""));
    }
  }
  if (held.size === 0) return <T extends object>(rows: readonly T[]): T[] => rows as T[];
  const unmarked = new RegExp(`${MARKED}|${alternatives(held)}`, "g");
  const mark = (text: string): string => text.replace(unmarked, (found) => (found.startsWith("⟨") ? found : `⟨${found}⟩`));
  return <T extends object>(rows: readonly T[]): T[] => rows.map((row) => {
    const sentences = row as SentenceRow;
    const marked: SentenceRow = {};
    for (const field of MARKED_FIELDS) {
      const value = sentences[field];
      if (typeof value === "string" && mark(value) !== value) marked[field] = mark(value);
    }
    if (sentences.absorbed?.some((part) => mark(part.reason) !== part.reason)) marked.absorbed = sentences.absorbed.map((part) => ({ ...part, reason: mark(part.reason) }));
    return Object.keys(marked).length === 0 ? row : { ...row, ...marked };
  });
}

// GitLab #4065: the paths a report's rows sit at also reach their titles, sentences and ids. This finds each path, folder and
// file name among those rows, and among the paths their own sentences name, that prints masked, and returns the step that prints a text, or a value holding texts, with each
// occurrence of one replaced, as written or as an id spells it. A text that names none of them is returned as it is, so
// ordinary names print as they did. Ids are masked here, at printing, so the stored row keeps the id other files match it by.
export function printedNames(rows: readonly NamedRow[]): <T>(value: T) => T {
  const shown = new Map<string, string>();
  const seen = new Set<string>();
  const set = (name: string, printed: string): void => {
    shown.set(name, printed);
    const spelled = idForm(name);
    if (spelled !== name && spelled.length >= MIN_ID_FORM && !shown.has(spelled)) shown.set(spelled, idForm(printed));
  };
  // Each folder and file name of a path, and the file name without its extension.
  const split = new Set<string>();
  const read = new Set<string>();
  const addNames = (path: string): void => {
    if (split.has(path)) return;
    split.add(path);
    for (const name of path.split("/")) {
      const printed = add(name);
      const stem = name.replace(EXTENSION, "");
      if (stem !== name && !shown.has(stem) && redactedPath(stem) !== stem) set(stem, printed);
    }
  };
  const add = (name: string): string => {
    if (!seen.has(name)) {
      seen.add(name);
      const printed = runPrinted(name, redactedPath);
      if (printed !== name) set(name, printed);
    }
    return shown.get(name) ?? name;
  };
  const marked = new RegExp(MARKED, "g");
  for (const row of rows) {
    for (const part of row.absorbed ?? []) for (const [, name] of (part.reason ?? "").matchAll(marked)) addNames(name!);
    // A budget measurement's absorbed rows name routes, which its producer redacted: read as paths, the word after a route such
    // as /resetPassword would be hidden everywhere (GitLab #2192). A dependency row also lists the files that import the package.
    const absorbed = mayDeclareWithinBudget(row) ? [] : (row.absorbed ?? []);
    for (const location of [row.location, ...absorbed.map((part) => part.location), ...(row.reachability?.files ?? [])]) {
      if (typeof location !== "string" || location.includes("://") || read.has(location)) continue;
      read.add(location);
      for (const path of placesIn(location).map(pathOf)) {
        if (split.has(path)) continue;
        add(path);
        addNames(path);
      }
    }
    // A sentence can name a file no row sits at (an importer, a second manifest, a list of unread files).
    for (const [key, value] of Object.entries(row)) {
      if (key === "id" || key === "location" || key === "absorbed" || typeof value !== "string") continue;
      for (const [, name] of value.matchAll(marked)) addNames(name!);
      for (const [run] of value.replace(MARKS, "").matchAll(RUN_IN_TEXT)) {
        const path = run.replace(END_PUNCTUATION, "");
        if (!path.includes("://") && (path.includes("/") || FILE_AT_END.test(path))) addNames(pathOf(path));
      }
    }
  }
  shown.delete("");
  if (shown.size === 0) return <T>(value: T): T => value;
  // One pass over each text, longest name first, so a masked name is never read again.
  const names = new RegExp(alternatives(shown.keys()), "g");
  const masked = (text: string): string => text.replace(names, (name) => shown.get(name)!);
  const marksOrNames = new RegExp(`${MARKED}|${names.source}`, "g");
  // The marks leave with the masked name. A pair around text that names nothing is the client's own and stays.
  const printText = (text: string): string => text.replace(marksOrNames, (found, name: string | undefined) => {
    if (name === undefined) return shown.get(found)!;
    const printed = masked(name);
    return printed === name ? found : printed;
  });
  const print = (value: unknown): unknown => {
    if (typeof value === "string") return printText(value);
    if (value === null || typeof value !== "object") return value;
    const entries = Object.entries(value);
    const printed = entries.map(([key, entry]) => [key, print(entry)] as const);
    if (printed.every(([, entry], i) => entry === entries[i]![1])) return value;
    return Array.isArray(value) ? printed.map(([, entry]) => entry) : Object.fromEntries(printed);
  };
  return <T>(value: T): T => print(value) as T;
}

// The rows as a person reads them: each location printed, and each id, title and sentence that names one of their paths.
// A malformed row with no location passes through for the validator to judge.
export function printedLocations<T extends { location: string }>(rows: readonly T[], print = printedNames(rows)): T[] {
  return rows.map((row) => {
    const location: unknown = row.location;
    const changed = Object.entries(row).flatMap(([key, value]) => {
      // The accounting section reads `absorbed` as recorded and prints it itself (render.mjs printedLedger).
      const printed = key === "location" && typeof location === "string" ? printedLocation(location) : key === "location" || key === "absorbed" ? value : print(value);
      return printed === value ? [] : [[key, printed] as const];
    });
    return changed.length === 0 ? row : { ...row, ...Object.fromEntries(changed) };
  });
}

// GitLab #3845: the shared step for SQL a finding quotes whole, which has no syntax tree here. Only the shared
// credential patterns are hidden, so the statements and role names a reviewer has to judge print as written.
export function redactedSqlText(sql: string): string {
  return redactSecrets(sql);
}

// The printable names of a property/element-access chain rooted at an identifier, outermost last,
// or undefined when the chain does not bottom out in one. Every element key, literal or computed,
// prints as the placeholder; property names and the root identifier print as written.
export function accessChainLabel(node: ts.Expression): string[] | undefined {
  const names: string[] = [];
  let current: ts.Expression = node;
  for (;;) {
    if (ts.isPropertyAccessExpression(current)) {
      names.unshift(current.name.text);
      current = current.expression;
    } else if (ts.isElementAccessExpression(current)) {
      names.unshift(EVIDENCE_PLACEHOLDER);
      current = current.expression;
    } else if (ts.isIdentifier(current)) {
      names.unshift(current.text);
      return names;
    } else {
      return undefined;
    }
  }
}
