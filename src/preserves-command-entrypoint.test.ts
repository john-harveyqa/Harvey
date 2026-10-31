// GitLab #1472: src/effectiveness-route-graph.ts admits an argv transform between a wrapper and its
// native call only when the transform's declaration carries `@preservesCommandEntrypoint`. The tag is
// a trusted claim, so each one must name the property test that proves it:
//   @preservesCommandEntrypoint tested-by <test file>#<test name>
// The named test must exist as a plain `it`/`test` call, not skipped, todo or inside a skipped
// describe. Tagged functions are DISCOVERED from every source file under src/, not listed here.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TAG = "preservesCommandEntrypoint";
const TESTED_BY = /^tested-by (\S+\.test\.tsx?)#(.+)$/;

interface Tagged { readonly at: string; readonly declaration: boolean; readonly claim: string }

function taggedDeclarations(path: string, text: string): Tagged[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: Tagged[] = [];
  const visit = (node: ts.Node): void => {
    for (const tag of ts.getJSDocTags(node)) {
      if (tag.tagName.text !== TAG) continue;
      const declaration = ts.isFunctionDeclaration(node);
      found.push({ at: `${path}#${declaration ? node.name?.text : `<${ts.SyntaxKind[node.kind]}>`}`, declaration, claim: (ts.getTextOfJSDocComment(tag.comment) ?? "").trim() });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

const SKIPPING = new Set(["skip", "todo", "fails", "skipIf", "runIf", "only"]);
// `describe.skip(…)`, and the curried `describe.skipIf(c)(…)` / `describe.runIf(c)(…)`: either way the
// callee is, or is a call of, describe.<skipping modifier>. A conditional describe may not run, so it
// counts as skipped.
const skippingDescribe = (callee: ts.Expression): boolean => {
  const target = ts.isCallExpression(callee) ? callee.expression : callee;
  return ts.isPropertyAccessExpression(target) && ts.isIdentifier(target.expression) && target.expression.text === "describe" && SKIPPING.has(target.name.text);
};
// Names of runnable `it`/`test` calls: a string-literal first argument, the callee exactly `it` or
// `test`, and no enclosing describe that is skipped, todo or conditional.
function runnableTestNames(path: string, text: string): Set<string> {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const names = new Set<string>();
  const visit = (node: ts.Node, skipped: boolean): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const [title] = node.arguments;
      if (skippingDescribe(callee)) {
        node.arguments.forEach((argument) => visit(argument, true));
        return;
      }
      if (!skipped && ts.isIdentifier(callee) && (callee.text === "it" || callee.text === "test") && title && ts.isStringLiteralLike(title)) names.add(title.text);
    }
    ts.forEachChild(node, (child) => visit(child, skipped));
  };
  visit(source, false);
  return names;
}

function violations(sources: ReadonlyMap<string, string>, readTest: (path: string) => string | undefined): { tagged: Tagged[]; errors: string[] } {
  const tagged = [...sources].flatMap(([path, text]) => text.includes(`@${TAG}`) ? taggedDeclarations(path, text) : []);
  const errors: string[] = [];
  for (const { at, declaration, claim } of tagged) {
    if (!declaration) { errors.push(`${at}: the route graph honours the tag only on a function declaration`); continue; }
    const match = TESTED_BY.exec(claim);
    if (!match) { errors.push(`${at}: tag must read "@${TAG} tested-by <test file>#<test name>", found ${JSON.stringify(claim)}`); continue; }
    const [, testPath, testName] = match;
    const test = readTest(testPath!);
    if (test === undefined) errors.push(`${at}: named test file ${testPath} does not exist`);
    else if (!runnableTestNames(testPath!, test).has(testName!)) errors.push(`${at}: ${testPath} has no runnable it/test named ${JSON.stringify(testName)}`);
  }
  return { tagged, errors };
}

const readRepo = (path: string): string | undefined => {
  try {
    return readFileSync(join(ROOT, path), "utf8");
  } catch {
    return undefined;
  }
};

describe("@preservesCommandEntrypoint names a runnable property test (GitLab #1472)", () => {
  it("every tagged declaration under src/ names an existing, runnable test", () => {
    const sources = new Map(readRecursiveSafe(join(ROOT, "src"))
      .filter((path) => /\.(ts|tsx|mts)$/.test(path) && !/\.test\.tsx?$/.test(path) && !path.includes("__fixtures__"))
      .map((path) => [`src/${path}`, readFileSync(join(ROOT, "src", path), "utf8")] as const));
    const { tagged, errors } = violations(sources, readRepo);
    expect(errors).toEqual([]);
    // Discovery found the two transforms the route graph trusts at the time of writing; a third
    // must arrive with its own test, and this floor stops a broken walk from passing on zero.
    expect(tagged.map(({ at }) => at)).toEqual(expect.arrayContaining(["src/captured-output-paths.ts#rewriteCapturedOutputPaths", "src/cli/run-audit.ts#invocationOutputPaths"]));
  });

  // Failing direction, on synthetic sources driven through the same function.
  const test = 'describe("d", () => { it("proves it", () => {}); it.skip("skipped one", () => {}); test.todo("todo one"); });\ndescribe.skip("off", () => { it("inside skip", () => {}); });\ndescribe.skipIf(true)("off if", () => { it("inside skipIf", () => {}); });\ndescribe.runIf(false)("on if", () => { it("inside runIf", () => {}); });';
  const readSynthetic = (path: string): string | undefined => path === "src/x.test.ts" ? test : undefined;
  it.each([
    ["an untested tag", "/** @preservesCommandEntrypoint */\nexport function f(a: string[]) { return [...a]; }", /tag must read/],
    ["a free-text tag", "/** @preservesCommandEntrypoint a verbatim copy (tested there). */\nfunction f(a: string[]) { return [...a]; }", /tag must read/],
    ["a missing test file", "/** @preservesCommandEntrypoint tested-by src/gone.test.ts#proves it */\nfunction f(a: string[]) { return [...a]; }", /does not exist/],
    ["a missing test name", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#nothing */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a skipped test", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#skipped one */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a todo test", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#todo one */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a test in a skipped describe", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#inside skip */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a test in a describe.skipIf(c)(…)", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#inside skipIf */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a test in a describe.runIf(c)(…)", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#inside runIf */\nfunction f(a: string[]) { return [...a]; }", /no runnable it\/test/],
    ["a tag on a non-declaration", "const f = /** @preservesCommandEntrypoint tested-by src/x.test.ts#proves it */ (a: string[]) => [...a];", /function declaration/],
  ])("rejects %s", (_case, source, error) => {
    const { tagged, errors } = violations(new Map([["src/f.ts", source]]), readSynthetic);
    // TypeScript attaches a JSDoc on an initializer to both the arrow and its statement: each is reported.
    expect(errors).toHaveLength(tagged.length);
    expect(errors.length).toBeGreaterThan(0);
    for (const message of errors) expect(message).toMatch(error);
  });

  it("accepts a tag naming a runnable test", () => {
    const { tagged, errors } = violations(new Map([["src/f.ts", "/** @preservesCommandEntrypoint tested-by src/x.test.ts#proves it */\nfunction f(a: string[]) { return [...a]; }"]]), readSynthetic);
    expect(tagged).toHaveLength(1);
    expect(errors).toEqual([]);
  });
});
