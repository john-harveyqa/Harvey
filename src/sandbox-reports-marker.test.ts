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
      if (["it", "test"].includes(callee.getText().split(".")[0]!) && title && fn && ts.isStringLiteralLike(title) && isFunction(fn) && !title.text.includes(MARKER)) {
        const reached = reaches(fn, new Set());
        if (reached.stream || ((reached.runner || startsCli) && OUTCOME.test(fn.getText()))) named.push(`${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${title.text}`);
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

  it("marks only tests of files the macOS job runs, and the job selects them by this marker", () => {
    const runFiles = (SCRIPT.match(/^named="([^"]*)"/m)?.[1] ?? "").split(" ");
    const discover = new RegExp(SCRIPT.match(/^discover='([^']*)'/m)?.[1] ?? "(?!)");
    const marked = testFiles.filter((path) => path !== "sandbox-reports-marker.test.ts").map((path) => `src/${path}`).filter((path) => readFileSync(join(ROOT, path), "utf8").includes(`${MARKER}"`));
    expect(marked.length).toBeGreaterThan(0);
    for (const path of marked) expect(runFiles.includes(path) || discover.test(readFileSync(join(ROOT, path), "utf8")), `${path} is not a file the macOS sandbox job runs`).toBe(true);
    expect(SCRIPT).toContain(`marker='${MARKER}'`);
  });
});
