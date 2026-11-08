import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { gitRefusalOf } from "../scan/git-probe.js";

// GitLab #1663: run-audit.ts is a script whose RunContext is built at module top level, so its
// wiring cannot be exercised without running a whole audit (the heavy tier). The M1 probe's
// git-history note reads ctx.gitRefusal; if run-audit stops supplying it, a refusal is again reported
// as "not a git repository root". This pins the one property that carries the fact: the context
// literal binds `gitRefusal` to the `gitRefusalOf` imported from the git probe module.
const SOURCE = readFileSync(new URL("./run-audit.ts", import.meta.url), "utf8");
const file = ts.createSourceFile("run-audit.ts", SOURCE, ts.ScriptTarget.Latest, true);

function contextLiteral(): ts.ObjectLiteralExpression {
  let found: ts.ObjectLiteralExpression | undefined;
  file.forEachChild(function visit(node): void {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === "ctx"
      && node.initializer && ts.isObjectLiteralExpression(node.initializer)) found = node.initializer;
    node.forEachChild(visit);
  });
  if (!found) throw new Error("run-audit.ts no longer builds its RunContext as `const ctx = { ... }`; update this guard");
  return found;
}

describe("run-audit supplies the git refusal to the M1 probe (#1663)", () => {
  it("binds ctx.gitRefusal to gitRefusalOf from the git probe module", () => {
    const property = contextLiteral().properties.find((p) => p.name && ts.isIdentifier(p.name) && p.name.text === "gitRefusal");
    expect(property, "ctx has no gitRefusal property").toBeDefined();
    expect(ts.isPropertyAssignment(property!) && ts.isIdentifier(property.initializer) && property.initializer.text).toBe("gitRefusalOf");
    const imported = file.statements.some((s) => ts.isImportDeclaration(s)
      && ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text === "../scan/git-probe.js"
      && s.importClause?.namedBindings !== undefined && ts.isNamedImports(s.importClause.namedBindings)
      && s.importClause.namedBindings.elements.some((e) => e.name.text === "gitRefusalOf"));
    expect(imported).toBe(true);
  });

  it("gitRefusalOf is the real function, answering undefined for a directory git can read as a non-repository", () => {
    expect(typeof gitRefusalOf).toBe("function");
    expect(gitRefusalOf("/")).toBeUndefined();
  });
});
