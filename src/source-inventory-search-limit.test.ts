// GitLab #3908: a test may lower the limit on the inventory's search for shorter names. Nothing a client sends may set it, so
// no caller outside the tests gives that argument.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const NAME = "productSourceInventory";

/** The number of arguments each call gives, or a name for a use that could give more unseen. */
function uses(path: string, text: string): Array<number | string> {
  const found: Array<number | string> = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportSpecifier(node) && node.propertyName?.text === NAME) found.push("renamed");
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (name === NAME) found.push(node.arguments.some(ts.isSpreadElement) ? "spread" : node.arguments.length);
      else if (ts.isPropertyAccessExpression(callee) && callee.expression.getText().endsWith(NAME) && ["apply", "bind", "call"].includes(callee.name.text)) found.push(callee.name.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true));
  return found;
}

describe("the limit on the inventory's search (GitLab #3908)", () => {
  it("is given by no caller outside the tests", () => {
    const production = readRecursiveSafe(import.meta.dirname).filter((path) => /\.m?[jt]s$/.test(path) && !/\.test\.ts$/.test(path)).sort();
    const calls = production.flatMap((path) => {
      const text = readFileSync(join(import.meta.dirname, path), "utf8");
      const found = text.includes(NAME) ? uses(path, text) : [];
      return found.length > 0 ? [[path, ...found]] : [];
    });

    // The fourth argument is the limit.
    expect(calls).toEqual([["scan/codebase-size.ts", 1], ["scan/mechanical-context.ts", 3], ["source-inventory-superset.ts", 1]]);
  });

  it.each([
    ["productSourceInventory(root, [], [], limit);", [4]],
    ["inventory.productSourceInventory(...given);", ["spread"]],
    ["productSourceInventory.apply(undefined, given);", ["apply"]],
    ['import { productSourceInventory as build } from "./source-inventory.js";', ["renamed"]],
  ])("sees %s", (text, expected) => {
    expect(uses("a.ts", text)).toEqual(expected);
  });
});
