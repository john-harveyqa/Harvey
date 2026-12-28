// How a test or suite call states its title (GitLab #1918). Discovery makes one inventory row per
// source call from this reading and the grader re-reads the call with it, so each form is pinned here.
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { matchesGeneratedTitlePath } from "./journey-schema.js";
import { journeyCalleeShape, journeyCallTitle } from "./journey-title.js";

function firstCall(text: string): ts.CallExpression {
  const source = ts.createSourceFile("a.spec.ts", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  let found: ts.CallExpression | undefined;
  const visit = (node: ts.Node): void => {
    if (found) return;
    if (ts.isCallExpression(node)) { found = node; return; }
    ts.forEachChild(node, visit);
  };
  visit(source);
  if (!found) throw new Error(`no call in ${text}`);
  return found;
}

describe("the title a call states", () => {
  it.each([
    ["a literal", "it('signs in', () => {})", { text: "signs in", pieces: ["signs in"], table: false }],
    ["a template with no computed part", "it(`signs in`, () => {})", { text: "signs in", pieces: ["signs in"], table: false }],
    ["a template computed from a name", "test(`adds ${n}`, () => {})", { text: "adds ${n}", pieces: ["adds ", ""], table: false }],
    ["a template computed from a property", "test(`as ${user.role} sees ${page}`, () => {})", { text: "as ${user.role} sees ${page}", pieces: ["as ", " sees ", ""], table: false }],
    ["a concatenation", "it('adds ' + n + ' items', () => {})", { text: "adds ${n} items", pieces: ["adds ", " items"], table: false }],
    ["a variable", "it(title, () => {})", { text: "${title}", pieces: ["", ""], table: false }],
    ["two computed parts side by side", "it(`${a}${b} done`, () => {})", { text: "${a}${b} done", pieces: ["", " done"], table: false }],
    ["a table call with a printf token", "it.each([1, 2])('adds %i', () => {})", { text: "adds %i", pieces: ["adds ", ""], table: true }],
    ["a table call with key placeholders", "test.each(rows)('row $a sums to $sum.total now', () => {})", { text: "row $a sums to $sum.total now", pieces: ["row ", " sums to ", " now"], table: true }],
    ["a table call with no placeholder", "it.each(rows)('same title', () => {})", { text: "same title", pieces: ["same title"], table: true }],
    ["a tagged table", "test.each`\n a | b\n ${1} | ${2}\n`('tagged $a then $b', () => {})", { text: "tagged $a then $b", pieces: ["tagged ", " then ", ""], table: true }],
    ["a for table", "test.for(rows)('case %s', () => {})", { text: "case %s", pieces: ["case ", ""], table: true }],
    ["a conditional registrar", "it.skipIf(isCi)('runs locally', () => {})", { text: "runs locally", pieces: ["runs locally"], table: false }],
  ])("%s", (_name, text, expected) => {
    expect(journeyCallTitle(firstCall(text))).toEqual(expected);
  });

  it("shows a computed part by name only, never the expression's own text", () => {
    // An expression can hold text of the target's that an inventory must not copy out.
    expect(journeyCallTitle(firstCall("it(`uses ${process.env.TOKEN ?? 'sk_live_fixture'}`, () => {})"))?.text).toBe("uses ${…}");
    expect(journeyCallTitle(firstCall("it(`case ${names.join(', ')}`, () => {})"))?.text).toBe("case ${…}");
  });

  it.each([
    ["a condition callback", "test.skip(({ browserName }) => browserName === 'webkit', 'why')"],
    ["a comparison", "test.skip(browserName === 'webkit', 'why')"],
    ["a negation", "test.fixme(!ready, 'why')"],
    ["an options object", "test.use({ locale: 'en-GB' })"],
    ["a boolean", "test.skip(true, 'why')"],
    ["no argument", "test.slow()"],
    ["a call on a call that is neither a table nor a condition", "it.extend(base)('title', () => {})"],
  ])("%s in the title position is not a title", (_name, text) => {
    expect(journeyCallTitle(firstCall(text))).toBeUndefined();
  });

  it("names the registrar under a table or condition call, and a plain callee as written", () => {
    expect(journeyCalleeShape(firstCall("test.skip.each(rows)('x %s', () => {})"))).toEqual({ name: "test.skip", table: true });
    expect(journeyCalleeShape(firstCall("describe.each(rows)('x %s', () => {})"))).toEqual({ name: "describe", table: true });
    expect(journeyCalleeShape(firstCall("it.runIf(ok)('x', () => {})"))).toEqual({ name: "it", table: false });
    expect(journeyCalleeShape(firstCall("test.describe.serial('x', () => {})"))).toEqual({ name: "test.describe.serial", table: false });
    expect(journeyCalleeShape(firstCall("makeTest()('x', () => {})"))).toBeUndefined();
  });
});

describe("matching a reported title path to a parametrised test's pieces", () => {
  it("fits exactly the titles the pieces can generate", () => {
    const pieces = [["checkout"], ["adds ", " items"]];
    expect(matchesGeneratedTitlePath(pieces, ["checkout", "adds 1 items"])).toBe(true);
    expect(matchesGeneratedTitlePath(pieces, ["checkout", "adds  items"])).toBe(true);
    expect(matchesGeneratedTitlePath(pieces, ["checkout", "adds 1 item"])).toBe(false);
    expect(matchesGeneratedTitlePath(pieces, ["Checkout", "adds 1 items"])).toBe(false);
    expect(matchesGeneratedTitlePath(pieces, ["adds 1 items"])).toBe(false);
    expect(matchesGeneratedTitlePath(pieces, ["checkout", "adds 1 items", "extra"])).toBe(false);
  });

  it("does not let the fixed start and end share text, and keeps middle pieces in order", () => {
    // "aba" must hold "ab" then "ba" without overlap, so it is too short.
    expect(matchesGeneratedTitlePath([["ab", "ba"]], ["aba"])).toBe(false);
    expect(matchesGeneratedTitlePath([["ab", "ba"]], ["abba"])).toBe(true);
    expect(matchesGeneratedTitlePath([["row ", " sums to ", " now"]], ["row 1 sums to 2 now"])).toBe(true);
    expect(matchesGeneratedTitlePath([["row ", " sums to ", " now"]], ["row 1 now sums to"])).toBe(false);
    // The middle piece may not be found inside the fixed end.
    expect(matchesGeneratedTitlePath([["a", "x", "x"]], ["a-x"])).toBe(false);
    expect(matchesGeneratedTitlePath([["a", "x", "x"]], ["a-x-x"])).toBe(true);
  });

  it("a wholly computed segment fits any title, and no pieces fit none", () => {
    expect(matchesGeneratedTitlePath([["", ""]], ["anything at all"])).toBe(true);
    expect(matchesGeneratedTitlePath([["", ""]], [""])).toBe(true);
    expect(matchesGeneratedTitlePath([[]], ["x"])).toBe(false);
  });
});
