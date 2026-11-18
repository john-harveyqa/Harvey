import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { NORMALIZATION_ENGINES } from "./mechanical-normalization-registry.js";

// GitLab #1799 criterion 3: the normalization phase runs after every producer, over the composed finding set, and
// it used to read the target a second time with an unguarded readFileSync, so one unreadable file lost reachability
// and the review queue undisclosed. It now consumes the shared context's sources. This ratchet holds that: every
// file the registry names as a normalization implementation, plus the registry itself (where the phase's one
// remaining target read, the lockfile, lives), may call a filesystem read only inside a try that has a catch.
// The files come from NORMALIZATION_ENGINES, so a new implementation is covered the day it is registered.
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FS_READS = new Set(["readFileSync", "readdirSync", "statSync", "lstatSync", "existsSync", "opendirSync", "readEntriesSafe", "readRecursiveSafe", "readNamesBounded"]);

export function unguardedReads(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node, guarded: boolean): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
      if (FS_READS.has(name) && !guarded) found.push(`${path}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1} ${name}`);
    }
    if (ts.isTryStatement(node)) {
      visit(node.tryBlock, guarded || node.catchClause !== undefined);
      if (node.catchClause) visit(node.catchClause, guarded);
      if (node.finallyBlock) visit(node.finallyBlock, guarded);
      return;
    }
    ts.forEachChild(node, (child) => visit(child, guarded));
  };
  visit(sf, false);
  return found;
}

describe("normalization-phase files read the target only inside a guard (#1799)", () => {
  it("finds a read outside a try-with-catch and ignores one inside", () => {
    expect(unguardedReads("a.ts", 'import { readFileSync } from "node:fs"; export const f = (p: string) => readFileSync(p, "utf8");')).toEqual(["a.ts:1 readFileSync"]);
    expect(unguardedReads("a.ts", "export function f(p: string) { try { return readFileSync(p, 'utf8'); } catch { return undefined; } }")).toEqual([]);
    expect(unguardedReads("a.ts", "export function f(p: string) { try { return readFileSync(p, 'utf8'); } finally { done(); } }")).toEqual(["a.ts:1 readFileSync"]);
    expect(unguardedReads("a.ts", "export function f(d: string) { return readRecursiveSafe(d); }")).toEqual(["a.ts:1 readRecursiveSafe"]);
  });

  it("every registered normalization implementation, and the registry, reads nothing unguarded", () => {
    const files = [...new Set([...NORMALIZATION_ENGINES.flatMap((engine) => engine.implementations.map((implementation) => implementation.file)), "src/scan/mechanical-normalization-registry.ts"])];
    expect(files.length).toBeGreaterThanOrEqual(4);
    const breaches = files.flatMap((file) => unguardedReads(file, readFileSync(join(REPO, file), "utf8")));
    expect(breaches).toEqual([]);
  });

  it("the registry's one guarded read is the lockfile", () => {
    const text = readFileSync(join(REPO, "src/scan/mechanical-normalization-registry.ts"), "utf8");
    expect([...text.matchAll(/\breadFileSync\(/g)]).toHaveLength(1);
  });
});
