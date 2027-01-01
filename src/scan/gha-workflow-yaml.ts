// GitLab #3500: a GitHub Actions file as a tree of values that each know their line. The file is the audited project's
// to write, so the size, the nesting and the nodes an alias expands to are all bounded, and a file past a bound is
// returned as a reason instead of a partial tree.

import { isAlias, isMap, isScalar, isSeq, LineCounter, parseDocument, visit, type Document, type Node as YamlNode } from "yaml";
import { firstRepeatedKey, ORDERED_MAP } from "./compose-config.js";

export interface WorkflowValue {
  line: number;
  /** Line of the key this value was written under; the same as `line` for a list item. */
  keyLine: number;
  map?: Map<string, WorkflowValue>;
  items?: WorkflowValue[];
  text?: string;
  /** Whether the text is a `|` block, whose lines are the file's, from the one after `line`. A `>` block folds them. */
  block?: boolean;
}

export const MAX_WORKFLOW_BYTES = 1024 * 1024;
const MAX_NODES = 50_000;
const MAX_DEPTH = 64;

class PastBound extends Error {}

/** What each alias names: the last anchor of that name written before it. Read in one walk, not one per alias. */
function aliasTargets(doc: Document): ReadonlyMap<unknown, unknown> {
  const anchors = new Map<string, unknown>();
  const targets = new Map<unknown, unknown>();
  visit(doc, {
    Node: (_key, node) => {
      if (isAlias(node)) targets.set(node, anchors.get(node.source));
      else if (node.anchor) anchors.set(node.anchor, node);
    },
  });
  return targets;
}

export function parseWorkflowYaml(text: string): WorkflowValue | { problem: string } {
  if (text.length > MAX_WORKFLOW_BYTES) return { problem: `larger than ${MAX_WORKFLOW_BYTES} bytes` };
  try {
    const counter = new LineCounter();
    // The library's own repeated-key check compares each key with every earlier one (GitLab #3147), so it is off.
    const doc = parseDocument(text, { lineCounter: counter, prettyErrors: false, uniqueKeys: false, customTags: (tags) => [ORDERED_MAP, ...tags] });
    const wrongAt = [...doc.errors.slice(0, 1).map((error) => error.pos[0]), firstRepeatedKey(doc)].filter((at) => at !== undefined);
    if (wrongAt.length > 0) return { problem: `a YAML syntax error at line ${counter.linePos(Math.min(...wrongAt)).line}` };
    const targets = aliasTargets(doc);
    let nodes = 0;
    let keys = 0;
    // One string for each node, however many aliases expand it: a long binary or collection would be built every time.
    const texts = new Map<unknown, string>();
    const textOf = (node: { value: unknown }): string => {
      let text = texts.get(node);
      if (text === undefined) texts.set(node, (text = String(node.value)));
      return text;
    };
    // A key that is not a single value names nothing this check looks up, so it is given a short name of its own.
    const keyOf = (key: unknown): string => {
      const node = isAlias(key) ? targets.get(key) : key;
      return isScalar(node) ? textOf(node) : `(collection key ${++keys})`;
    };
    const lineOf = (node: unknown): number => counter.linePos((node as YamlNode | null)?.range?.[0] ?? 0).line;
    const convert = (node: unknown, depth: number): WorkflowValue => {
      if (++nodes > MAX_NODES || depth > MAX_DEPTH) throw new PastBound();
      if (isAlias(node)) return convert(targets.get(node), depth + 1);
      const line = lineOf(node);
      const at = { line, keyLine: line };
      if (isMap(node)) {
        const map = new Map<string, WorkflowValue>();
        for (const { key, value } of node.items) {
          const keyLine = lineOf(key);
          const converted = value === null ? { line: keyLine, keyLine } : convert(value, depth + 1);
          map.set(keyOf(key), { ...converted, keyLine });
        }
        return { ...at, map };
      }
      if (isSeq(node)) return { ...at, items: node.items.map((item) => convert(item, depth + 1)) };
      if (!isScalar(node) || node.value === null) return at;
      return { ...at, text: textOf(node), block: node.type === "BLOCK_LITERAL" };
    };
    return convert(doc.contents, 0);
  } catch (error) {
    // The library's own recursion ends in a RangeError on a file nested thousands of levels deep.
    if (error instanceof PastBound || error instanceof RangeError) return { problem: "nested or repeated past the bound this check reads" };
    throw error;
  }
}
