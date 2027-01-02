// GitLab #2006 / #1973: the one placeholder an M1 evidence label prints in place of source text it
// does not spell out. A label built from syntax may print identifier names and fixed vocabulary
// only: never a string literal, a template, a comment or any other text copied from the target's
// source, because report evidence reaches the client deliverable without passing the redaction
// that scanned lines get (a planted `req.headers["x-sk_live_…"]` key was printed verbatim).
//
// Truncation policy: none. Every part of a label is an identifier or this placeholder, so its
// length is bounded by the access chain it names, and a truncated label could merge two different
// chains into one string.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { DIRECTORY_ENTRY_LIMIT, entryNamesUnder, readNamesBounded } from "../fs-walk.js";
import { heldCredentials, isOrdinaryHeld, redactSecrets } from "../secret-redact.js";
import { heldRedactor, redactTerminalText } from "../terminal-controls.js";
import { printedTreeName } from "../client-path-text.js";
import { mayDeclareWithinBudget } from "../audit-completeness.js";
import type { CarriedName, MaskedName } from "../findings.js";
import { encodedTargetPath, isMaskedForm, MASK_PLACEHOLDER } from "./target-path-identity.js";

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

// GitLab#4210: the shared step for a text a row is about to cut short. run-audit's pass over a coverage reason drops
// terminal controls, reads more shapes than redactedPath and hides a held word in a long name, and a value split by a cut
// no longer matches any of them, so this pass comes first.
export function redactedBeforeCut(text: string): string {
  return redactTerminalText(text, heldRedactor(heldCredentials(), (value, held) => redactSecrets(value, held)));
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

interface NamedRow { location?: unknown; absorbed?: readonly { location?: unknown }[]; reachability?: { files?: readonly unknown[] }; intake?: { producer?: unknown } }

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

// GitLab#4095: a sentence does not say where a name in it starts or ends, when the name holds a space or has neither a slash nor
// a listed extension. The run that can list the client's tree records, once for the document, each credential-shaped or held name
// of that tree the document holds, with the form it prints in (FindingsDocument.maskedNames). Stored text is not changed. Printing
// replaces each recorded name wherever its characters occur, inside a longer word too, because they are then readable there; it
// is not judged again, so a process that does not hold the credential masks it all the same.
const alternatives = (names: Iterable<string>): string =>
  [...names].sort((a, b) => b.length - a.length).map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");

// A name as written, as a JSON string holds it, and percent-encoded.
function spellings(name: string): string[] {
  const found = [name, JSON.stringify(name).slice(1, -1)];
  // A name that is not well-formed text has no percent-encoded spelling.
  if (!/\p{Surrogate}/u.test(name)) found.push(encodeURIComponent(name), encodeURI(name), encodedTargetPath(name));
  return [...new Set(found)];
}

// Each spelling of each recorded name, with the text that replaces it. Two names that print alike are numbered, as runPrinted
// numbers the names of paths.
function replacements(listed: readonly MaskedName[]): Map<string, string> {
  const found = new Map<string, string>();
  const entries = listed.filter((entry) => typeof entry?.name === "string" && entry.name !== "" && typeof entry.shown === "string");
  for (const { name, shown } of entries) {
    const printed = runPrinted(name, () => shown);
    for (const spelling of spellings(name)) found.set(spelling, printed);
    const inId = idForm(name);
    if (inId !== name && inId.length >= MIN_ID_FORM && !found.has(inId)) found.set(inId, idForm(printed));
  }
  return found;
}

function replacer(found: ReadonlyMap<string, string>): (text: string) => string {
  if (found.size === 0) return (text) => text;
  const names = new RegExp(alternatives(found.keys()), "g");
  return (text) => text.replace(names, (name) => found.get(name)!);
}

// How many recorded names a finished HTML page still spells, as written or as the page escapes it. The page is only read:
// rewriting markup here could turn an escaped quote back into one that ends an attribute. A spelling that is one of
// Harvey's closed values, stands in a module beside the renderer or in one of `labels` (the src/ tables the page prints
// without the name step) is Harvey's own word, so it is not counted, whichever run recorded the name: the name step still
// masks it in client text, but a section that skipped that step is not caught for it here.
// The anchors Harvey computes from finding ids are left out of what is read, for the same reason.
export function survivingRecordedNames(html: string, listed: readonly MaskedName[] = [], labels: readonly string[] = []): number {
  const escaped = (text: string): string => text.replace(/[&<>]/g, (c) => (c === "&" ? "&amp;" : c === "<" ? "&lt;" : "&gt;"));
  const quoted = (text: string): string => escaped(text).replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const owner = new Map<string, string>();
  const harveys = writtenIn(pageFiles, labels);
  for (const entry of listed.filter((each) => !each?.priorRowsOnly)) {
    for (const spelling of replacements([entry]).keys()) {
      for (const form of [spelling, escaped(spelling), quoted(spelling)]) if (!harveys(form)) owner.set(form, entry.name);
    }
  }
  if (owner.size === 0) return 0;
  // Only inside a tag: every `<` of client text is escaped, so it opens none.
  const read = html.replace(/<[^>]*>/g, (tag) => tag.replace(/ (?:id|href)="#?finding-[0-9a-f]+"/g, ""));
  return new Set([...read.matchAll(new RegExp(alternatives(owner.keys()), "g"))].map(([found]) => owner.get(found)!)).size;
}

// The folder a name sits in, empty at a tree's root, and whether the entry is a folder.
interface Place { parent: string; folder: boolean }

// The credential-shaped or held names of the trees, each with the form it prints in, where each sits, and what the listing did not reach.
export function treeSecretNames(roots: readonly string[], limit?: number): { names: Map<string, string>; places: Map<string, Place[]>; entries: Set<string>; stopped: boolean; unreadable: string[] } {
  const names = new Map<string, string>();
  const places = new Map<string, Place[]>();
  const placed = new Set<string>();
  const judged = new Set<string>();
  const unreadable = new Set<string>();
  let stopped = false;
  // Read once: asking for them again for every name in a large tree takes ten times as long as the rest of the listing.
  const values = pathValues();
  const judge = (name: string): void => {
    if (!name || judged.has(name)) return;
    judged.add(name);
    if (redactSecrets(name, values) !== name) names.set(name, redactedPath(name));
  };
  for (const root of new Set(roots)) {
    const found = entryNamesUnder(root, limit, (name, parent, folder) => {
      judge(name);
      judge(name.replace(EXTENSION, ""));
      const key = `${parent}/${name}/${folder}`;
      if (!names.has(name) || placed.has(key)) return;
      placed.add(key);
      const at = places.get(name);
      if (at) at.push({ parent, folder });
      else places.set(name, [{ parent, folder }]);
    });
    stopped ||= found.stopped;
    for (const path of found.unreadable) unreadable.add(path);
  }
  return { names, places, entries: judged, stopped, unreadable: [...unreadable].sort() };
}

// GitLab#4371: how a producer spells a name it masked before it stored its row: as a path's part (redactedPath), percent-encoded
// (printedPath) or as a tree name a sentence quotes (printedTreeName).
const producerSpellings = (name: string): string[] => [redactedPath(name), printedPath(name), printedTreeName(name, pathValues())].filter((spelled) => spelled !== name);
const encodedMask = (text: string): string => text.replaceAll(MASK_PLACEHOLDER, encodedTargetPath(MASK_PLACEHOLDER));
const isWholeMask = (text: string): boolean => text === MASK_PLACEHOLDER || text === encodedTargetPath(MASK_PLACEHOLDER);
const holdsMask = (text: string): boolean => text.includes(MASK_PLACEHOLDER) || text.includes(encodedTargetPath(MASK_PLACEHOLDER));

// Every text a value holds, the two name lists aside.
function textsOf(document: object): string[] {
  const texts: string[] = [];
  const pending: unknown[] = Object.entries(document).filter(([key]) => key !== "maskedNames" && key !== "carriedNames").map(([, value]) => value);
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === "string") texts.push(value);
    else if (value !== null && typeof value === "object") for (const entry of Object.values(value)) pending.push(entry);
  }
  return texts;
}

// Where a path starts: the text's start, or after a space, a quote or a bracket.
const PATH_START = "(?<![^\\s\"'`(])";

// GitLab#4371: the candidate names a producer masked in `document`, which therefore no longer spells them. A name counts where
// the masked form stands at the place the tree holds it, under its folder's name. A whole placeholder with no folder above it
// counts only where it starts a path (a folder) or stands alone (a file), so any other hidden value does not bring in the name.
function maskedMentions(document: object, candidates: ReadonlyMap<string, string>, places: ReadonlyMap<string, readonly Place[]>): Set<string> {
  const mentioned = new Set<string>();
  if (places.size === 0) return mentioned;
  const text = textsOf(document).filter(holdsMask).join("\n");
  if (!text) return mentioned;
  for (const [name, form] of candidates) {
    const at = places.get(name);
    if (!at) continue;
    const spelled = [...new Set([...producerSpellings(name), form, encodedMask(form)])].filter(holdsMask);
    const stands = ({ parent, folder }: Place): boolean => spelled.some((shown) => {
      if (parent) return [parent, ...producerSpellings(parent)].some((above) => text.includes(`${above}/${shown}`));
      if (!isWholeMask(shown)) return text.includes(shown);
      return new RegExp(`${PATH_START}${alternatives([shown])}${folder ? "/" : "(?![\\w/~-]|\\.\\w)"}`).test(text);
    });
    if (at.some(stands)) {
      mentioned.add(name);
      const stem = name.replace(EXTENSION, "");
      if (candidates.has(stem)) mentioned.add(stem);
    }
  }
  return mentioned;
}

// The keys that hold Harvey's own vocabulary, and that vocabulary. A key alone says nothing about its value: a mutation
// table's `module` is a client folder. So a name step leaves a text as written only when both match; any other value of
// such a key is read like every other text.
const FIXED_FIELDS = new Set(["severity", "status", "confidence", "module", "taxonomy", "class", "coverageClass", "category", "disposition", "evidenceKind", "reviewStatus", "baselineStatus", "tier"]);
const FIXED_VALUES = new Set([
  "Critical", "High", "Medium", "Low", "Perf", "Info", "Watch",
  "Confirmed", "Likely", "Review", "N/A", "Open",
  "ran", "partial", "requires-live-run", "examined", "not-assessed", "legacy",
  "new", "persistent", "resolved", "unresolved", "checkpoint", "tool-change", "scope-change", "incompatible",
  "method-limit", "optional-scope", "core-not-run", "not-applicable",
  "actionable", "confirmed", "pending-review", "false-positive", "inventory", "superseded",
  "scanner", "source-review", "runtime", "historical", "scope", "unreviewed", "reviewed",
  "Security", "Coverage",
  "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10", "M11",
]);

// Text Harvey itself writes on a page: every module of the renderer's folder, and the rows about these names.
const PAGE_FOLDER = "../../report-template/";
const pageFiles = (): string[] => readNamesBounded(fileURLToPath(new URL(PAGE_FOLDER, import.meta.url)), DIRECTORY_ENTRY_LIMIT, () => new Error("The report renderer's folder holds too many entries to read."))
  .filter((name) => name.endsWith(".mjs")).map((name) => `${PAGE_FOLDER}${name}`);
const ownTextFiles = (): string[] => [...pageFiles(), "./path-identity-coverage.ts"];

// Whether a text is one of the closed values, or part of `files` or of `more`. The files are listed and read at the first question.
function writtenIn(files: () => readonly string[], more: readonly string[] = []): (form: string) => boolean {
  let text: string | undefined;
  return (form) => {
    text ??= [...files().map((file) => readFileSync(new URL(file, import.meta.url), "utf8")), ...more].join("\n");
    return FIXED_VALUES.has(form) || text.includes(form);
  };
}

// Whether `name` is text Harvey writes: a vocabulary value, part of its page or row text, or part of a fixed field of a row
// this run holds. No name step rewrites those, so a name taken on a prior document's word is not used when it stands there.
function harveyWrites(rows: readonly object[]): (name: string) => boolean {
  const writes = writtenIn(ownTextFiles, rows.flatMap((row) => Object.entries(row).flatMap(([key, value]) => (FIXED_FIELDS.has(key) && typeof value === "string" ? [value] : []))));
  return (name) => FIXED_VALUES.has(name) || [...replacements([{ name, shown: MASK_PLACEHOLDER }]).keys()].some(writes);
}

// Words and numbers only: a title, a sentence, a severity or a status, never a value the tree's listing would hide.
const PROSE_TOKEN = /^[("'`[]*(?:\p{Lu}?\p{Ll}*|\p{Lu}+|\p{N}+)(?:['’-]\p{Ll}+)*[)\]"'`.,:;!?]*$/u;
const readsAsProse = (name: string): boolean => name.trim().split(/\s+/).every((token) => PROSE_TOKEN.test(token));
// A held value shorter than this is not one a name is judged by.
const CARRIED_NAME_MIN = 4;

// GitLab#4216: every name a prior document holds, printed by it (maskedNames) or not (carriedNames). A field that is no list
// stands as one malformed entry.
export function priorNameEntries(document: { maskedNames?: unknown; carriedNames?: unknown } | undefined): unknown[] {
  return [document?.maskedNames, document?.carriedNames].flatMap((list) => (list === undefined ? [] : Array.isArray(list) ? (list as unknown[]) : [null]));
}

// GitLab#4360: where neither form is a masked form of the other, each prints text the other hides, as when one name holds two
// credential values and no run holds both, so the whole name is hidden.
function hidingBoth(current: string, prior: string): string {
  if (current === prior || isMaskedForm(prior, current)) return current;
  return isMaskedForm(current, prior) ? prior : MASK_PLACEHOLDER;
}

// GitLab#4371: rows are masked by their producer with this run's values, and an earlier audit's rows with that audit's. Where
// the form decided for a name (priorMaskedNames) hides more than either, this replaces the weaker spelling in `value`, which
// no later step can do: the spelling no longer holds the name.
export function hideWeakerForms(names: ReadonlyMap<string, string>, prior: readonly unknown[]): <T>(value: T) => T {
  const found = new Map<string, string>();
  for (const entry of prior as readonly (Partial<MaskedName> | null)[]) {
    const { name, shown } = entry ?? {};
    const form = isMaskedForm(name, shown) ? names.get(name!) : undefined;
    if (form === undefined) continue;
    for (const weaker of [...producerSpellings(name!), shown!, encodedMask(shown!)]) {
      if (weaker === form || weaker === encodedMask(form) || !holdsMask(weaker) || isWholeMask(weaker)) continue;
      found.set(weaker, hidingBoth(found.get(weaker) ?? form, form));
    }
  }
  return overTexts(replacer(found));
}

// The names a prior document recorded, read as untrusted input. An entry must be a masked form of an entry name
// (isMaskedForm). A name this run judges secret prints as hidingBoth gives it from the two forms. A name it does not judge
// (a held value this process does not hold) keeps the prior form only when it does not read as prose and is not text Harvey
// writes, and reaches current rows only when the current tree holds that name. Each kind of refusal is counted apart. `rows`
// are the finding rows the report will hold. `ownRecord` says `prior` is the list of the document being rewritten, which
// already prints every entry of it, so a name read as prose stays listed (GitLab#4202). Of a prior audit's list such a name
// is returned in `unjudgedNames`, for refuseUnmaskedNames.
export interface PriorNameRefusals { malformed: number; unjudged: number; ownText: number }
export function priorMaskedNames(prior: unknown, tree: ReturnType<typeof treeSecretNames>, rows: readonly object[] = [], { ownRecord = false } = {}): { names: Map<string, string>; priorRowsOnly: Set<string>; refused: PriorNameRefusals; onPriorWord: number; unjudgedNames: string[] } {
  const unjudgedNames: string[] = [];
  const names = new Map(tree.names);
  const priorRowsOnly = new Set<string>();
  const refused: PriorNameRefusals = { malformed: prior === undefined || Array.isArray(prior) ? 0 : 1, unjudged: 0, ownText: 0 };
  const harveys = harveyWrites(rows);
  let onPriorWord = 0;
  const values = pathValues();
  for (const entry of Array.isArray(prior) ? (prior as Partial<MaskedName>[]) : []) {
    const { name, shown } = entry ?? {};
    if (!isMaskedForm(name, shown)) {
      refused.malformed++;
      continue;
    }
    const current = tree.names.get(name!) ?? (redactSecrets(name!, values) !== name ? redactedPath(name!) : undefined);
    if (current !== undefined) names.set(name!, hidingBoth(current, shown!));
    else if (name!.length < CARRIED_NAME_MIN || readsAsProse(name!)) {
      if (ownRecord) names.set(name!, shown!);
      else if (name!.length < CARRIED_NAME_MIN) refused.unjudged++;
      else unjudgedNames.push(name!);
    }
    else if (harveys(name!)) refused.ownText++;
    else {
      names.set(name!, shown!);
      onPriorWord++;
      if (!tree.entries.has(name!)) priorRowsOnly.add(name!);
    }
  }
  refused.unjudged += unjudgedNames.length;
  return { names, priorRowsOnly, refused, onPriorWord, unjudgedNames };
}

// What ends an escape, so the letter or digit there is no part of a word: a backslash with one letter, or with u and four hex
// digits, and a percent escape, encoded again or not (%2F, %252F). At most 8 repeats of "25" are walked back over, so the work
// at a position is bounded; behind 8 or more a name counts as a word.
const AFTER_ESCAPE = String.raw`(?<=\\[A-Za-z]|\\u[0-9A-Fa-f]{4}|%(?:25){0,8}[0-9A-Fa-f]{2}|(?:25){8}[0-9A-Fa-f]{2})`;

// The names among `candidates` (name to printed form) that a text of `document` holds. Only those are recorded: a tree name the
// document does not mention is not copied into it. One pass over the texts. With `asWord`, a name counts only where no letter
// or digit touches it (an escape before it aside), and a fixed field holding Harvey's own value is not read. `masked` are the
// candidates the document holds only in masked form.
function listedNames(document: object, candidates: ReadonlyMap<string, string>, asWord = false, masked: ReadonlySet<string> = new Set()): MaskedName[] {
  if (candidates.size === 0) return [];
  const owner = new Map<string, string>();
  for (const name of candidates.keys()) {
    for (const spelling of spellings(name)) owner.set(spelling, name);
    const inId = idForm(name);
    if (inId !== name && inId.length >= MIN_ID_FORM && !owner.has(inId)) owner.set(inId, name);
  }
  const any = alternatives(owner.keys());
  const names = asWord ? new RegExp(`(?:(?<![\\p{L}\\p{N}])|${AFTER_ESCAPE})(?:${any})(?![\\p{L}\\p{N}])`, "gu") : new RegExp(any, "g");
  const held = new Set<string>(masked);
  const pending: unknown[] = Object.entries(document).filter(([key]) => key !== "maskedNames" && key !== "carriedNames").map(([, value]) => value);
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === "string") for (const [found] of value.matchAll(names)) held.add(owner.get(found)!);
    else if (value !== null && typeof value === "object") {
      for (const [key, entry] of Object.entries(value)) if (!(asWord && FIXED_FIELDS.has(key) && typeof entry === "string" && FIXED_VALUES.has(entry))) pending.push(entry);
    }
  }
  return [...held].sort().flatMap((name) => {
    const shown = candidates.get(name)!;
    // A name past the entry-name limit is none of a tree's; a form masking did not make by hiding parts hides the whole name.
    const form = isMaskedForm(name, shown) ? shown : MASK_PLACEHOLDER;
    return isMaskedForm(name, form) ? [{ name, shown: form }] : [];
  });
}

// GitLab#4202: a name the prior audit masked, which reads as prose and which this run does not judge secret, is not listed, since a
// list entry is blanked wherever its characters occur. A document that would print one as a word is therefore not delivered.
// The text is judged as it prints: the recorded names leave it first, those held for prior evidence only from the two
// comparisons with the prior audit alone (the baseline and the readiness comparison, which keeps the prior workspaces). The
// message names none of them.
export function refuseUnmaskedNames(document: { maskedNames?: MaskedName[]; baseline?: unknown; readinessDiff?: unknown }, unjudgedNames: readonly string[]): void {
  if (unjudgedNames.length === 0) return;
  const recorded = document.maskedNames ?? [];
  const current = overTexts(replacer(replacements(recorded.filter((entry) => !entry.priorRowsOnly))));
  const prior = overTexts(replacer(replacements(recorded)));
  const { baseline, readinessDiff, ...rest } = document;
  const held = listedNames({ ...current(rest), ...prior({ baseline, readinessDiff }) }, new Map(unjudgedNames.map((name) => [name, MASK_PLACEHOLDER])), true).length;
  if (held > 0) throw new Error(`Delivery refused: ${held} name(s) that an earlier audit masked would print readable. Each reads as ordinary words or numbers, this run does not hold the credential that made it secret, and this report's text holds it. Run again in a process holding the engagement credentials the earlier runs held, with the prior findings document unedited.`);
}

// Records on an assembled document the candidate names it holds; a document that holds none has no field. GitLab#4216: each
// other well-formed entry of `prior` is kept in carriedNames, which nothing prints, so that the audit after this one still
// has it. One entry per name and no cap: a dropped entry is a name a later report prints readable. `places`, from the tree's
// listing, also records a name a producer masked before it stored its row (GitLab#4371).
export function recordMaskedNames(document: { maskedNames?: MaskedName[]; carriedNames?: CarriedName[] }, candidates: ReadonlyMap<string, string>, priorRowsOnly: ReadonlySet<string> = new Set(), prior: readonly unknown[] = [], places: ReadonlyMap<string, readonly Place[]> = new Map()): void {
  const listed = listedNames(document, candidates, false, maskedMentions(document, candidates, places)).map((entry): MaskedName => (priorRowsOnly.has(entry.name) ? { ...entry, priorRowsOnly: true } : entry));
  if (listed.length > 0) document.maskedNames = listed;
  else delete document.maskedNames;
  const printed = new Set(listed.map((entry) => entry.name));
  const carried = new Map<string, string>();
  for (const entry of prior as readonly (Partial<CarriedName> | null)[]) {
    const { name, shown } = entry ?? {};
    if (!isMaskedForm(name, shown) || printed.has(name!) || carried.has(name!)) continue;
    // For a name this run judges secret, priorMaskedNames gives a form that hides all the prior one did (hidingBoth).
    const form = candidates.get(name!);
    carried.set(name!, isMaskedForm(name, form) ? form! : shown!);
  }
  if (carried.size > 0) document.carriedNames = [...carried.keys()].sort().map((name) => ({ name, shown: carried.get(name)! }));
  else delete document.carriedNames;
}

// GitLab #4065: the paths a report's rows sit at also reach their titles, sentences and ids. This finds each path, folder and
// file name among those rows, and among the paths their own sentences name, that prints masked, and returns the step that prints a text, or a value holding texts, with each
// occurrence of one replaced, as written or as an id spells it. A text that names none of them is returned as it is, so
// ordinary names print as they did. Ids are masked here, at printing, so the stored row keeps the id other files match it by.
// The name step of one document. `listed` is its maskedNames; `step.listed` applies only those, for a text that another rule
// prints next (a location). `step.prior` applies them and the ones held for prior evidence only. `step.surviving` counts the
// recorded names a finished page still spells.
type NameStep = (<T>(value: T) => T) & { listed?: (text: string) => string; prior?: <T>(value: T) => T; surviving?: (html: string, labels: readonly string[]) => number };

// `replace` over every text a value holds; a value none of whose texts changes is returned as it is.
function overTexts(replace: (text: string) => string): <T>(value: T) => T {
  const print = (value: unknown): unknown => {
    if (typeof value === "string") return replace(value);
    if (value === null || typeof value !== "object") return value;
    const entries = Object.entries(value);
    const printed = entries.map(([key, entry]) => [key, typeof entry === "string" && FIXED_FIELDS.has(key) && FIXED_VALUES.has(entry) ? entry : print(entry)] as const);
    if (printed.every(([, entry], i) => entry === entries[i]![1])) return value;
    return Array.isArray(value) ? printed.map(([, entry]) => entry) : Object.fromEntries(printed);
  };
  return <T>(value: T): T => print(value) as T;
}

export function printedNames(rows: readonly NamedRow[], listed: readonly MaskedName[] = []): NameStep {
  const recorded = replacements(listed.filter((entry) => !entry?.priorRowsOnly));
  const listedOnly = replacer(recorded);
  const prior = overTexts(replacer(replacements(listed)));
  const shown = nameTable(rows, recorded, (name) => runPrinted(name, (path) => redactedPath(listedOnly(path))));
  const surviving = (html: string, labels: readonly string[]): number => survivingRecordedNames(html, listed, labels);
  if (shown.size === 0) return Object.assign(<T>(value: T): T => value, { listed: listedOnly, prior, surviving });
  // One pass over each text, longest name first, so a masked name is never read again.
  const names = new RegExp(alternatives(shown.keys()), "g");
  return Object.assign(overTexts((text) => text.replace(names, (name) => shown.get(name)!)), { listed: listedOnly, prior, surviving });
}

// GitLab #4088: where the step above, with no recorded names, would mask `text`, a sentence of a row of its own: each name's place and
// what prints there. Nothing is numbered, so asking does not change how a report prints.
export function maskedPlaces(text: string): { from: number; to: number; printed: string }[] {
  const shown = nameTable([{ text }], new Map(), redactedPath);
  if (shown.size === 0) return [];
  return [...text.matchAll(new RegExp(alternatives(shown.keys()), "g"))].map((name) => ({ from: name.index, to: name.index + name[0].length, printed: shown.get(name[0])! }));
}

// Each name to mask among `rows`, with what prints for it. `recorded` are names already decided; `print` judges every other one.
function nameTable(rows: readonly (NamedRow & { text?: string })[], recorded: ReadonlyMap<string, string>, print: (name: string) => string): Map<string, string> {
  const shown = new Map<string, string>(recorded);
  const seen = new Set<string>(recorded.keys());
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
      const printed = print(name);
      if (printed !== name) set(name, printed);
    }
    return shown.get(name) ?? name;
  };
  for (const row of rows) {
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
      for (const [run] of value.matchAll(RUN_IN_TEXT)) {
        const path = run.replace(END_PUNCTUATION, "");
        if (!path.includes("://") && (path.includes("/") || FILE_AT_END.test(path))) addNames(pathOf(path));
      }
    }
  }
  shown.delete("");
  return shown;
}

// The rows as a person reads them: each location printed, and each id, title and sentence that names one of their paths.
// A malformed row with no location passes through for the validator to judge.
export function printedLocations<T extends { location: string }>(rows: readonly T[], print: NameStep = printedNames(rows)): T[] {
  return rows.map((row) => {
    const location: unknown = row.location;
    const changed = Object.entries(row).flatMap(([key, value]) => {
      // The accounting section reads `absorbed` as recorded and prints it itself (render.mjs printedLedger).
      const printed = key === "location" && typeof location === "string" ? printedLocation(print.listed?.(location) ?? location) : key === "location" || key === "absorbed" || (typeof value === "string" && FIXED_FIELDS.has(key) && FIXED_VALUES.has(value)) ? value : print(value);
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

const MARKER = "[REDACTED]";

// Which characters of `text` its redaction certainly shows (1), or undefined when the shown pieces have no place in it.
// A piece that could lie in more than one place shows only the characters every placement covers. The redaction may write
// an http query's `#` as `?`, so both read as one.
function certainlyShown(text: string, redacted: string): Uint8Array | undefined {
  const plain = text.replaceAll("#", "?");
  const pieces = redacted.replaceAll("#", "?").split(MARKER);
  const last = pieces.length - 1;
  const shown = new Uint8Array(text.length);
  if (last === 0) return plain === pieces[0] ? shown.fill(1) : undefined;
  if (!plain.startsWith(pieces[0]!) || !plain.endsWith(pieces[last]!)) return undefined;
  const tail = plain.length - pieces[last]!.length;
  const left = [0];
  let at = pieces[0]!.length;
  for (let i = 1; i < last; i++) {
    const from = plain.indexOf(pieces[i]!, at);
    if (from < 0) return undefined;
    left.push(from);
    at = from + pieces[i]!.length;
  }
  if (at > tail) return undefined;
  shown.fill(1, 0, pieces[0]!.length);
  shown.fill(1, tail);
  // The forward search placed every piece before `tail`, so the backward one finds each too.
  for (let i = last - 1, end = tail; i >= 1; i--) {
    const right = plain.lastIndexOf(pieces[i]!, end - pieces[i]!.length);
    const leftEnd = left[i]! + pieces[i]!.length;
    if (right < leftEnd) shown.fill(1, right, leftEnd);
    end = right;
  }
  return shown;
}

// GitLab #3853: the shared step for SQL whose line comments are blanked before it prints. `blanked` is `source` with
// spaces in place of what was taken out, position for position. A key's BEGIN line or a connection string can hold the
// dashes that start a comment, so the credentials are read on the text as written; they are read on the blanked text too,
// because a comment can stand between a label and its value. What either reading hides is hidden, and what was blanked
// stays blank. A reading with no placement in its text withholds all of it.
export function redactedSqlBlanked(source: string, blanked: string): string {
  const asWritten = redactSecrets(source);
  if (source === blanked || asWritten === source) return redactedSqlText(blanked.trim());
  const first = certainlyShown(source, asWritten);
  const second = certainlyShown(blanked, redactSecrets(blanked));
  if (source.length !== blanked.length || !first || !second) return MARKER;
  let out = "";
  for (let i = 0; i < source.length;) {
    const from = i;
    while (i < source.length && !(first[i] && second[i])) i++;
    const hidden = blanked.slice(from, i);
    out += hidden.trim() === "" ? hidden : MARKER;
    if (i < source.length) out += blanked[i++]!;
  }
  return out.trim();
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
