// GitLab #2526: a test that needs the sandbox's denial reports carries the title marker below, and
// ci/gitlab/run-macos-sandbox-tests.sh selects the marked tests by it (they run apart, and are reported NOT RUN, by name,
// on a host whose account may not read the reports). Whether an arbitrary test depends on the reports is undecided by its
// source alone; what is decided from source is checked here. A test that reaches the real report stream (the default runner of
// runBaseline and ingestFixDiff, a fix CLI the file starts, watchSandboxDenials) and expects an outcome only an attached
// stream produces (a client-code or sandbox-denial cause, a pre-existing failure on the baseline, a named denial) must be
// marked. A dependent test this misses is not silent: unmarked, it fails the script's first run on a host refused the report
// stream, so the guard against drift is that run, not this list.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const MARKER = "(needs sandbox reports)";
const ROOT = join(import.meta.dirname, "..");
const SCRIPT = readFileSync(join(ROOT, "ci/gitlab/run-macos-sandbox-tests.sh"), "utf8");
const OUTCOME = /"client-code"|"sandbox-denial"|pre-existing-failure-on-baseline|"denied"/;

/** A title written as a string or as a template (the form of a loop's rows): its fixed text, a substitution shown as `${}`. */
const titleOf = (node: ts.Node | undefined): string | undefined => {
  if (node === undefined) return undefined;
  if (ts.isStringLiteralLike(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text + node.templateSpans.map((span) => "${}" + span.literal.text).join("");
  return undefined;
};
/** A test registered skipped or todo runs nothing, and the macOS job fails on one that is marked (GitLab #2579). */
const isSkipped = (callee: ts.Expression): boolean => /\.(skip|todo)$/.test(callee.getText());

const isFunction = (node: ts.Node): node is ts.ArrowFunction | ts.FunctionExpression => ts.isArrowFunction(node) || ts.isFunctionExpression(node);

/** The titles (with line) of the tests in `source` that need the report stream and do not say so. */
function unmarkedReportTests(source: string, name: string): string[] {
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  const locals = new Map<string, ts.Node>();
  for (const statement of file.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name) locals.set(statement.name.text, statement);
    if (ts.isVariableStatement(statement)) for (const d of statement.declarationList.declarations) if (ts.isIdentifier(d.name) && d.initializer && isFunction(d.initializer)) locals.set(d.name.text, d.initializer);
  }
  // A file that starts the fix CLIs reaches the stream from every test that runs one.
  const startsCli = /src\/cli\/fix-(execute|interactive)\.ts/.test(source);
  /** What a piece of code reaches: the real stream itself, or a runner that default-watches a failing baseline. */
  const reaches = (node: ts.Node, seen: Set<string>): { stream: boolean; runner: boolean } => {
    const found = { stream: false, runner: false };
    const walk = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
        const callee = n.expression.text;
        if (callee === "watchSandboxDenials" && n.arguments.length <= 2) found.stream = true;
        if (callee === "ingestFixDiff" || (callee === "runBaseline" && n.arguments.length <= 2)) found.runner = true;
        const local = locals.get(callee);
        if (local && !seen.has(callee)) {
          seen.add(callee);
          const inner = reaches(local, seen);
          found.stream ||= inner.stream;
          found.runner ||= inner.runner;
        }
      }
      ts.forEachChild(n, walk);
    };
    walk(node);
    return found;
  };
  const named: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      let callee: ts.Expression = node.expression;
      // it.runIf(x)("title", fn) and it.skipIf(x)(...): the outer call's callee is itself a call.
      while (ts.isCallExpression(callee)) callee = callee.expression;
      const [title, fn] = node.arguments;
      const text = titleOf(title);
      if (["it", "test"].includes(callee.getText().split(".")[0]!) && text !== undefined && fn && isFunction(fn) && !text.includes(MARKER) && !isSkipped(callee)) {
        const reached = reaches(fn, new Set());
        if (reached.stream || ((reached.runner || startsCli) && OUTCOME.test(fn.getText()))) named.push(`${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${text}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return named;
}

/**
 * 460-R2-1: a registration that depends on whether a tool is installed (`if (!available(x)) continue;` before the test, or the
 * test inside `if (available(x)) { ... }`) lets the macOS job pass without running the row and say nothing. The row is
 * registered always and fails by name inside its body when the tool is missing.
 */
function leftUnregisteredWithoutTool(test: ts.Node): boolean {
  const gate = /\bavailable\(/;
  for (let child: ts.Node = test, parent = test.parent; parent; child = parent, parent = parent.parent) {
    if (ts.isIfStatement(parent) && child === parent.thenStatement && gate.test(parent.expression.getText())) return true;
    if (ts.isBlock(parent) || ts.isSourceFile(parent)) {
      for (const sibling of parent.statements) {
        if (sibling === child || sibling.pos >= child.pos) break;
        if (ts.isIfStatement(sibling) && gate.test(sibling.expression.getText()) && /\b(continue|return)\b/.test(sibling.thenStatement.getText())) return true;
      }
    }
  }
  return false;
}

/**
 * GitLab #2579: the titles (with line) of the marked tests in `source` that do not ask the report stream first. On a host
 * refused the stream the product answers `unknown`, so such a test would fail on an assertion the script does not accept;
 * the first statement must be `await requireSandboxReports()`, or the test must read the stream's refusal itself
 * (`"unobserved" in watch`, as src/sandbox-denials.test.ts does).
 */
function markedWithoutReportsCheck(source: string, name: string): string[] {
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  const named: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      let callee: ts.Expression = node.expression;
      while (ts.isCallExpression(callee)) callee = callee.expression;
      const [title, fn] = node.arguments;
      const text = titleOf(title);
      if (["it", "test"].includes(callee.getText().split(".")[0]!) && text !== undefined && text.includes(MARKER) && fn && isFunction(fn)) {
        const line = `${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${text}`;
        if (isSkipped(callee)) named.push(`${line} [skipped or todo]`);
        // A runIf on whether a tool is installed registers a row the runner may skip: register it only where it can run.
        if (ts.isCallExpression(node.expression) && /\.runIf$/.test(node.expression.expression.getText()) && node.expression.arguments.some((arg) => /\bavailable\(/.test(arg.getText()))) named.push(`${line} [skipped where a tool is missing]`);
        if (leftUnregisteredWithoutTool(node)) named.push(`${line} [not registered where a tool is missing]`);
        const first = ts.isBlock(fn.body) ? fn.body.statements[0] : undefined;
        const asksFirst = first !== undefined && ts.isExpressionStatement(first) && /^await requireSandboxReports\(\)$/.test(first.expression.getText());
        if (!asksFirst && !fn.getText().includes('"unobserved" in')) named.push(line);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return named;
}

const testFiles = readRecursiveSafe(join(ROOT, "src")).filter((p) => p.endsWith(".test.ts"));

describe("tests that need the sandbox's reports are marked (GitLab #2526)", () => {
  it("names a report-dependent test that lacks the marker, and only that", () => {
    const dependent = 'it("a baseline failure is the client\'s own", async () => { const r = await ingestFixDiff(x); expect(r.cause).toEqual({ cause: "client-code" }); });';
    expect(unmarkedReportTests(dependent, "a.ts")).toEqual(["a.ts:1 a baseline failure is the client's own"]);
    expect(unmarkedReportTests(dependent.replace("a baseline", `a baseline ${MARKER}`), "a.ts")).toEqual([]);
    // An outcome no attached stream is needed for.
    expect(unmarkedReportTests('it("refuses", async () => { await ingestFixDiff(x); expect(r.skipped).toBe("not-verified-in-sandbox"); });', "a.ts")).toEqual([]);
    // The real stream, and a stand-in program for it.
    expect(unmarkedReportTests('it("w", async () => { const w = await watchSandboxDenials(tag, 60_000); w.cancel(); });', "a.ts")).toHaveLength(1);
    expect(unmarkedReportTests('it("w", async () => { const w = await watchSandboxDenials(tag, 1000, stub); w.cancel(); });', "a.ts")).toEqual([]);
    // A runner given by the test is not the default one; the default is.
    expect(unmarkedReportTests('it("r", async () => { await runBaseline(c, root, fake); expect(x).toBe("pre-existing-failure-on-baseline"); });', "a.ts")).toEqual([]);
    expect(unmarkedReportTests('it("r", async () => { await runBaseline(c, root); expect(x).toBe("pre-existing-failure-on-baseline"); });', "a.ts")).toHaveLength(1);
    // Through a helper the file defines, and through a CLI the file starts.
    expect(unmarkedReportTests('const go = () => ingestFixDiff(x);\nit("h", async () => { await go(); expect(c).toEqual(["pre-existing-failure-on-baseline"]); });', "a.ts")).toHaveLength(1);
    expect(unmarkedReportTests('const CLI = "src/cli/fix-execute.ts";\nit("c", async () => { await run(); expect(a).toEqual(["pre-existing-failure-on-baseline"]); });', "a.ts")).toHaveLength(1);
    expect(unmarkedReportTests('it.runIf(ok)("c", async () => { await ingestFixDiff(x); expect(a).toHaveProperty("denied"); });', "a.ts")).toHaveLength(1);
    // Two tests in one file: only the unmarked one is named.
    expect(unmarkedReportTests(`${dependent}\n${dependent.replace("a baseline", `b baseline ${MARKER}`)}`, "a.ts")).toHaveLength(1);
  });

  it("leaves no test file of the tree with such a test unmarked", () => {
    expect(testFiles.length).toBeGreaterThan(100);
    const unmarked = testFiles.filter((path) => path !== "sandbox-reports-marker.test.ts").flatMap((path) => unmarkedReportTests(readFileSync(join(ROOT, "src", path), "utf8"), `src/${path}`));
    expect(unmarked).toEqual([]);
  });

  it("names a marked test that does not ask the report stream first, and only that (GitLab #2579)", () => {
    const asks = `it("a (needs sandbox reports)", async () => { await requireSandboxReports(); expect(x).toBe(1); });`;
    expect(markedWithoutReportsCheck(asks, "a.ts")).toEqual([]);
    expect(markedWithoutReportsCheck(asks.replace("await requireSandboxReports(); ", ""), "a.ts")).toEqual(["a.ts:1 a (needs sandbox reports)"]);
    // Asked, but not first: work before it can fail on the refused host with another message.
    expect(markedWithoutReportsCheck(asks.replace("await requireSandboxReports(); expect(x).toBe(1);", "expect(x).toBe(1); await requireSandboxReports();"), "a.ts")).toHaveLength(1);
    // A conditional marked test is held to it too.
    expect(markedWithoutReportsCheck(asks.replace("it(", "it.runIf(ok)(").replace("await requireSandboxReports(); ", ""), "a.ts")).toHaveLength(1);
    // GitLab #2579, 460-R1-1: a marked test registered skipped or todo is refused even when it asks first, because the macOS
    // job reads a skipped marked test as a failure; an unmarked skipped one needs no marker.
    for (const form of ["it.skip(", "test.skip(", "it.todo("]) expect(markedWithoutReportsCheck(asks.replace("it(", form), "a.ts"), form).toEqual(["a.ts:1 a (needs sandbox reports) [skipped or todo]"]);
    expect(markedWithoutReportsCheck(asks.replace("it(", "it.skip(").replace(" (needs sandbox reports)", ""), "a.ts")).toEqual([]);
    expect(markedWithoutReportsCheck(asks.replace("it(", "it.runIf(seatbelt && available(tool))("), "a.ts")).toEqual(["a.ts:1 a (needs sandbox reports) [skipped where a tool is missing]"]);
    // 460-R2-1: left unregistered by a tool check, in the forms readable from source; the same row registered always is clean.
    const row = 'it("a (needs sandbox reports)", async () => { await requireSandboxReports(); requireTool("yarn", "x"); });';
    expect(markedWithoutReportsCheck(`for (const r of rs) { ${row} }`, "a.ts")).toEqual([]);
    expect(markedWithoutReportsCheck(`for (const r of rs) { if (!available(r)) continue; ${row} }`, "a.ts")).toEqual(["a.ts:1 a (needs sandbox reports) [not registered where a tool is missing]"]);
    expect(markedWithoutReportsCheck(`for (const r of rs) { if (available(r)) { ${row} } }`, "a.ts")).toHaveLength(1);
    expect(markedWithoutReportsCheck(`if (!available("yarn")) return;\n${row}`, "a.ts")).toHaveLength(1);
    // A tool check after another row, or one that guards something else, does not count against this row.
    expect(markedWithoutReportsCheck(`${row}\nfor (const r of rs) { if (!available(r)) continue; other(r); }`, "a.ts")).toEqual([]);
    expect(markedWithoutReportsCheck(`for (const r of rs) { if (!ready(r)) continue; ${row} }`, "a.ts")).toEqual([]);
    // 460-R1-2: a template title is read too, a substitution standing as \`\${}\`.
    const templated = "for (const n of names) it(`${n}: a denied read (needs sandbox reports)`, async () => { await requireSandboxReports(); expect(x).toBe(1); });";
    expect(markedWithoutReportsCheck(templated, "a.ts")).toEqual([]);
    expect(markedWithoutReportsCheck(templated.replace("await requireSandboxReports(); ", ""), "a.ts")).toEqual(["a.ts:1 ${}: a denied read (needs sandbox reports)"]);
    expect(markedWithoutReportsCheck(templated.replace("it(", "it.skip("), "a.ts")).toEqual(["a.ts:1 ${}: a denied read (needs sandbox reports) [skipped or todo]"]);
    expect(markedWithoutReportsCheck(templated.replace("for (const n of names) it(", "for (const n of names) it.runIf(ok)(").replace("await requireSandboxReports(); ", ""), "a.ts")).toHaveLength(1);
    // The marking rule reads template titles as well, and leaves a skipped test alone.
    const unmarkedTemplate = "it(`${n}: a baseline failure is the client's own`, async () => { await ingestFixDiff(x); expect(r.cause).toEqual({ cause: \"client-code\" }); });";
    expect(unmarkedReportTests(unmarkedTemplate, "a.ts")).toHaveLength(1);
    expect(unmarkedReportTests(unmarkedTemplate.replace("it(", "it.skip("), "a.ts")).toEqual([]);
    expect(unmarkedReportTests(unmarkedTemplate.replace("a baseline", "a baseline (needs sandbox reports)"), "a.ts")).toEqual([]);
    // The precedent: the test reads the stream's refusal itself.
    expect(markedWithoutReportsCheck('it("w (needs sandbox reports)", async () => { const w = await watchSandboxDenials(t, 1); if ("unobserved" in w) throw new Error(w.unobserved); });', "a.ts")).toEqual([]);
    // An unmarked test is not asked to.
    expect(markedWithoutReportsCheck('it("plain", async () => { expect(1).toBe(1); });', "a.ts")).toEqual([]);
    // Two tests in one file, in either order: only the one that does not ask is named.
    const bare = asks.replace("await requireSandboxReports(); ", "").replace("a (needs", "b (needs");
    expect(markedWithoutReportsCheck(`${asks}\n${bare}`, "a.ts")).toEqual(["a.ts:2 b (needs sandbox reports)"]);
    expect(markedWithoutReportsCheck(`${bare}\n${asks}`, "a.ts")).toEqual(["a.ts:1 b (needs sandbox reports)"]);
  });

  it("leaves no marked test of the tree that does not ask the report stream first (GitLab #2579)", () => {
    const missing = testFiles.filter((path) => path !== "sandbox-reports-marker.test.ts").flatMap((path) => markedWithoutReportsCheck(readFileSync(join(ROOT, "src", path), "utf8"), `src/${path}`));
    expect(missing).toEqual([]);
  });

  it("marks only tests of files the macOS job runs, and the job selects them by this marker", () => {
    const runFiles = (SCRIPT.match(/^named="([^"]*)"/m)?.[1] ?? "").split(" ");
    const discover = new RegExp(SCRIPT.match(/^discover='([^']*)'/m)?.[1] ?? "(?!)");
    const marked = testFiles.filter((path) => path !== "sandbox-reports-marker.test.ts").map((path) => `src/${path}`).filter((path) => readFileSync(join(ROOT, path), "utf8").includes(`${MARKER}"`));
    expect(marked.length).toBeGreaterThan(0);
    for (const path of marked) expect(runFiles.includes(path) || discover.test(readFileSync(join(ROOT, path), "utf8")), `${path} is not a file the macOS sandbox job runs`).toBe(true);
    expect(SCRIPT).toContain(`marker='${MARKER}'`);
  });
});
