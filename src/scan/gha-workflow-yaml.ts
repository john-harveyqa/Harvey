// GitLab #3500: a GitHub Actions file as a tree of values that each know their line. The file is the audited project's
// to write, so the size, the nesting and the nodes an alias expands to are all bounded, and a file past a bound is
// returned as a reason instead of a partial tree.

import { isAlias, isMap, isScalar, isSeq, LineCounter, parseDocument, type Node as YamlNode } from "yaml";

export interface WorkflowValue {
  line: number;
  /** Line of the key this value was written under; the same as `line` for a list item. */
  keyLine: number;
  map?: Map<string, WorkflowValue>;
  items?: WorkflowValue[];
  text?: string;
  /** Whether the text is a `|` or `>` block, whose first line is the one after `line`. */
  block?: boolean;
}

export const MAX_WORKFLOW_BYTES = 1024 * 1024;
const MAX_NODES = 50_000;
const MAX_DEPTH = 64;

class PastBound extends Error {}

export function parseWorkflowYaml(text: string): WorkflowValue | { problem: string } {
  if (text.length > MAX_WORKFLOW_BYTES) return { problem: `larger than ${MAX_WORKFLOW_BYTES} bytes` };
  try {
    const counter = new LineCounter();
    const doc = parseDocument(text, { lineCounter: counter, prettyErrors: false });
    if (doc.errors.length > 0) return { problem: `a YAML syntax error at line ${counter.linePos(doc.errors[0]!.pos[0]).line}` };
    let nodes = 0;
    const lineOf = (node: unknown): number => counter.linePos((node as YamlNode | null)?.range?.[0] ?? 0).line;
    const convert = (node: unknown, depth: number): WorkflowValue => {
      if (++nodes > MAX_NODES || depth > MAX_DEPTH) throw new PastBound();
      if (isAlias(node)) return convert(node.resolve(doc), depth + 1);
      const line = lineOf(node);
      const at = { line, keyLine: line };
      if (isMap(node)) {
        const map = new Map<string, WorkflowValue>();
        for (const { key, value } of node.items) {
          const keyLine = lineOf(key);
          const converted = value === null ? { line: keyLine, keyLine } : convert(value, depth + 1);
          map.set(isScalar(key) ? String(key.value) : String(key), { ...converted, keyLine });
        }
        return { ...at, map };
      }
      if (isSeq(node)) return { ...at, items: node.items.map((item) => convert(item, depth + 1)) };
      if (!isScalar(node) || node.value === null) return at;
      return { ...at, text: String(node.value), block: node.type === "BLOCK_LITERAL" || node.type === "BLOCK_FOLDED" };
    };
    return convert(doc.contents, 0);
  } catch (error) {
    // The library's own recursion ends in a RangeError on a file nested thousands of levels deep.
    if (error instanceof PastBound || error instanceof RangeError) return { problem: "nested or repeated past the bound this check reads" };
    throw error;
  }
}
