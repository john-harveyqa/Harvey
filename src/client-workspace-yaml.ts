// GitLab#3801: the one parser for a client's pnpm-workspace.yaml. The file is the client's to write, and the YAML
// library's own `parse` spends the square of its length on aliases, repeated keys and error text, and about the fourth
// power of the depth on a mapping key that is itself a mapping (1.5 KB held it for 0.8 s, 55 KB of anchors for 2.8 s).
// Here the library only builds the node tree, with every one of those steps off; the repeated-key check, the aliases and
// the conversion to values are done below, each in one pass. Nothing is written to stderr.
import { Composer, Document, isAlias, isMap, isScalar, isSeq, LineCounter, Parser, visit, type Alias, type CST, type Node, type ParsedNode, type Scalar, type YAMLMap } from "yaml";

/** A caller that reads the file with a tighter bound keeps it; this one holds for a caller that has none. */
export const WORKSPACE_YAML_MAX_CHARS = 2 * 1024 * 1024;
/** Collections inside one another. A real declaration has four or five. */
export const WORKSPACE_YAML_MAX_DEPTH = 64;
/** Values read through aliases, all wanted entries together. */
export const WORKSPACE_YAML_MAX_ALIASED = 10_000;
/**
 * Characters of the scalars and key names read through aliases, all wanted entries together: 26 for each of the values
 * above, and a quarter of what a root declaration may hold itself (1 MiB). What a caller walks is never more than the
 * file's own values and characters and these two bounds (412-S1-1).
 */
export const WORKSPACE_YAML_MAX_ALIASED_CHARS = 256 * 1024;

export type WorkspaceYaml =
  | {
      refused?: undefined;
      /** The wanted top-level entries the file holds, `{}` for an empty file, undefined where it is not a mapping. */
      entries: Record<string, unknown> | undefined;
      /** Whether an alias stands anywhere in the file. */
      aliased: boolean;
    }
  | {
      /** `key`: a mapping key inside a wanted entry is itself a list or a mapping. */
      refused: "size" | "syntax" | "depth" | "aliases" | "key";
      /** The YAML library's own words, where it has any for this. */
      cause?: string;
    };

class Refusal extends Error {
  constructor(readonly refused: NonNullable<WorkspaceYaml["refused"]>, cause?: string) {
    super(cause);
  }
}

type Member = { value: Node | null; aliased: boolean };

const MERGE_KEY = "<<";
const tooManyAliased = () => new Refusal("aliases", "Excessive alias count indicates a resource exhaustion attack");

function tooDeep(document: CST.Document): boolean {
  let level: CST.Token[] = document.value ? [document.value] : [];
  for (let depth = 0; level.length > 0; depth += 1) {
    if (depth > WORKSPACE_YAML_MAX_DEPTH) return true;
    level = level.flatMap((token) => ("items" in token ? token.items.flatMap((item) => [item.key, item.value]) : []))
      .filter((token): token is CST.Token => !!token && "items" in token);
  }
  return false;
}

// Composing recurses, and rescans a key once per level it is nested, so the depth is settled on the tokens first.
function* shallowTokens(tokens: Iterable<CST.Token>): Generator<CST.Token> {
  for (const token of tokens) {
    if (token.type === "document" && tooDeep(token)) throw new Refusal("depth");
    yield token;
  }
}

function compose(text: string) {
  const lines = new LineCounter();
  const syntax = (message: string, offset: number): Refusal => {
    const { line, col } = lines.linePos(offset);
    return new Refusal("syntax", `${message} at line ${line}, column ${col}`);
  };
  // `schema` holds a `%YAML 1.1` file to the same rules, and an unknown tag is read as the plain value it stands before.
  const composer = new Composer<ParsedNode>({ schema: "core", resolveKnownTags: false, uniqueKeys: false });
  return { documents: composer.compose(shallowTokens(new Parser(lines.addNewLine).parse(text)), true, text.length), syntax };
}

/** What aliases have expanded to so far, shared by every document read from one text. */
type Spent = { values: number; chars: number };

/** One composed document: its anchors and merge keys surveyed, and the readers that resolve them within `spent`. */
function resolver(contents: Node | null, syntax: ReturnType<typeof compose>["syntax"], spent: Spent) {
  const anchors = new Map<string, Node>();
  const targets = new Map<Alias, Node>();
  const isMergeKey = (key: unknown): boolean => isScalar(key) && key.type === "PLAIN" && key.value === MERGE_KEY;

  let merged = false;

  // In document order, so an alias takes the last anchor of its name before it.
  const survey = (node: unknown): void => {
    if (isAlias(node)) {
      const target = anchors.get(node.source);
      if (!target) throw new Refusal("syntax", `Unresolved alias (the anchor must be set before the alias): ${node.source}`);
      targets.set(node, target);
      return;
    }
    if ((isScalar(node) || isMap(node) || isSeq(node)) && node.anchor) anchors.set(node.anchor, node);
    if (isSeq(node)) for (const item of node.items) survey(item);
    if (!isMap(node)) return;
    const keys = new Set<unknown>();
    for (const { key, value } of node.items) {
      merged ||= isMergeKey(key);
      if (isScalar(key) && !isMergeKey(key)) {
        if (keys.has(key.value)) throw syntax("Map keys must be unique", key.range![0]);
        keys.add(key.value);
      }
      survey(key);
      survey(value);
    }
  };
  survey(contents);

  const spend = (aliased: boolean, text = ""): void => {
    if (!aliased) return;
    spent.values += 1;
    spent.chars += text.length;
    if (spent.values > WORKSPACE_YAML_MAX_ALIASED || spent.chars > WORKSPACE_YAML_MAX_ALIASED_CHARS) throw tooManyAliased();
  };
  const textOf = (scalar: Scalar): string => String(scalar.value ?? "");
  const follow = ({ value, aliased }: Member): Member => (isAlias(value) ? { value: targets.get(value)!, aliased: true } : { value, aliased });
  // A mapping's entries by name; every key that is a list or a mapping is under `undefined`.
  const members = (map: YAMLMap, aliased: boolean, depth: number): Map<string | undefined, Member> => {
    if (depth > WORKSPACE_YAML_MAX_DEPTH) throw tooManyAliased();
    const found = new Map<string | undefined, Member>();
    for (const pair of map.items) {
      const { value: key, aliased: named } = follow({ value: pair.key as Node | null, aliased });
      const name = key === null ? "" : isScalar(key) ? textOf(key) : undefined;
      spend(named, name);
      const own: Member = { value: pair.value as Node | null, aliased };
      if (isMergeKey(pair.key)) {
        const from = follow(own);
        for (const item of isSeq(from.value) ? from.value.items : [from.value]) {
          const source = follow({ value: item as Node, aliased: from.aliased });
          spend(source.aliased);
          if (!isMap(source.value)) throw new Refusal("syntax", "Merge sources must be maps or map aliases");
          for (const [taken, member] of members(source.value, source.aliased, depth + 1)) if (!found.has(taken)) found.set(taken, member);
        }
        continue;
      }
      found.set(name, own);
    }
    return found;
  };
  const read = (member: Member, depth: number): unknown => {
    const { value, aliased } = follow(member);
    spend(aliased, isScalar(value) ? textOf(value) : "");
    // The file itself is no deeper than this, so only aliases within aliases get here.
    if (depth > WORKSPACE_YAML_MAX_DEPTH) throw tooManyAliased();
    if (isScalar(value)) return value.value;
    if (isSeq(value)) return value.items.map((item) => read({ value: item as Node, aliased }, depth + 1));
    if (!isMap(value)) return null;
    const entries = members(value, aliased, depth);
    if (entries.has(undefined)) throw new Refusal("key");
    return Object.fromEntries([...entries].map(([name, entry]) => [name, read(entry, depth + 1)]));
  };

  return { aliased: targets.size > 0, merged, members, read };
}

function readEntries(text: string, wanted: readonly string[]): WorkspaceYaml {
  const { documents, syntax } = compose(text);
  const [document, second] = documents;
  const [error] = document!.errors;
  if (error) throw syntax(error.message, error.pos[0]);
  if (second) throw syntax("Source contains multiple documents; please use YAML.parseAllDocuments()", second.range[0]);
  const { contents } = document!;
  const { aliased, members, read } = resolver(contents, syntax, { values: 0, chars: 0 });
  if (contents === null || (isScalar(contents) && contents.value === null)) return { entries: {}, aliased };
  if (!isMap(contents)) return { entries: undefined, aliased };
  const top = members(contents, false, 0);
  return { entries: Object.fromEntries(wanted.filter((name) => top.has(name)).map((name) => [name, read(top.get(name)!, 0)])), aliased };
}

/**
 * The `wanted` top-level entries of a client's pnpm-workspace.yaml as plain values, or why the file was refused. The time
 * grows with the length of `text` and with nothing else in it, and it never throws. What stands outside the wanted
 * entries is checked as YAML and otherwise ignored. Entries a `<<` key brings in are taken, as pnpm does (GitLab#3901): a
 * reader that left them out would take a declaration pnpm follows for settings only.
 */
export function readWorkspaceYaml(text: string, wanted: readonly string[]): WorkspaceYaml {
  if (text.length > WORKSPACE_YAML_MAX_CHARS) return { refused: "size" };
  // The library makes one Error per mistake or odd tag, up to one per character, and most of that time is stack traces.
  const { stackTraceLimit } = Error;
  Error.stackTraceLimit = 0;
  try {
    return readEntries(text, wanted);
  } catch (error) {
    if (!(error instanceof Refusal)) return { refused: "syntax", cause: error instanceof Error ? error.message : String(error) };
    return { refused: error.refused, ...(error.message ? { cause: error.message } : {}) };
  } finally {
    Error.stackTraceLimit = stackTraceLimit;
  }
}

/**
 * 563-S1-1: whether the aliases in a parsed pnpm lockfile's documents expand past the bounds a merge-key rewrite is
 * held to. A walk that fails part-way has not measured them, so it answers true. It never throws.
 */
export function pnpmAliasesPastBounds(documents: readonly { contents: unknown }[]): boolean {
  const spent: Spent = { values: 0, chars: 0 };
  try {
    for (const { contents } of documents) {
      const { aliased, read } = resolver(contents as Node | null, () => new Refusal("syntax"), spent);
      if (aliased) read({ value: contents as Node | null, aliased: false }, -1);
    }
    return false;
  } catch {
    return true;
  }
}

// Written as pnpm writes a lockfile, block style with `resolution` on one line, because some readers go line by line.
function lockfileText(value: unknown): string {
  const document = new Document(value, { aliasDuplicateObjects: false });
  visit(document, { Pair: (_key, pair) => { if (isScalar(pair.key) && pair.key.value === "resolution" && isMap(pair.value)) pair.value.flow = true; } });
  return document.toString({ lineWidth: 0, singleQuote: true });
}

/**
 * GitLab#3986: a pnpm-lock.yaml with every `<<` merge key resolved, as pnpm's reader (js-yaml) does, so no reader leaves
 * out an entry pnpm installs. A text with no merge key is returned as given; one that is not YAML too, for its reader to
 * fail on. `""`, which every reader takes for a lockfile it could not read, where the merges are not all maps, nest past
 * the depth bound, or expand past the alias bounds above. It never throws.
 */
export function resolvePnpmLockfileMerges(text: string): string {
  if (!text.includes(MERGE_KEY)) return text;
  const { stackTraceLimit } = Error;
  Error.stackTraceLimit = 0;
  let merged = false;
  try {
    const { documents, syntax } = compose(text);
    const composed = [...documents];
    if (composed.some((document) => document.errors.length > 0)) return text;
    const spent: Spent = { values: 0, chars: 0 };
    const resolved = composed.map((document) => ({ contents: document.contents, ...resolver(document.contents, syntax, spent) }));
    merged = resolved.some((document) => document.merged);
    if (!merged) return text;
    const written = resolved.map(({ contents, read }) => lockfileText(read({ value: contents, aliased: false }, -1)));
    return written.length === 1 ? written[0]! : written.map((document) => `---\n${document}`).join("");
  } catch (error) {
    return merged || (error instanceof Refusal && error.refused === "depth") ? "" : text;
  } finally {
    Error.stackTraceLimit = stackTraceLimit;
  }
}
