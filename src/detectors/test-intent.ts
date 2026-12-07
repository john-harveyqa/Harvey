// M8 (test intent) — mechanical detectors over TEST files for tests that are structurally
// unable to fail, the free/source-tier complement to the Stryker mutation scan
// (src/mutation-scan.ts). Stryker proves a test is WEAK (surviving mutants) but needs a fully
// configured target; these catch tests that are DEAD by construction from source alone (#372):
//
//   • MOCK-OF-SUBJECT   — vi.mock()/jest.mock() of the very module the test exercises, so the
//                         assertion checks the mock's canned return, not the real code.
//   • ASSERTION-FREE    — a test body that calls code but never asserts (coverage padding).
//   • TAUTOLOGICAL      — expect(x).toBe(x): the asserted value IS the expected value.
//   • SNAPSHOT-ONLY     — toMatchSnapshot() as the only assertion; "update snapshots" silently
//                         absorbs any regression it would ever catch (#372 comment).
//   • CALL-COUNT-ONLY   — toHaveBeenCalled/Times() as the only assertion; call count stands in
//                         for any claim about behavior (#372 comment).
//   • SHAPE-ONLY        — a test that parses a response body but asserts only incidental facts
//                         (success status / nonzero count / existence), never a business value
//                         from the data — "asserts WHAT, not WHY" mechanized (#821).
//
// Method mirrors src/detectors/slop.ts: TypeScript compiler API over SourceInput[], Finding[]
// out, every class gated by a positive+negative fixture pair (test-intent.test.ts, the #61
// discipline). Complements — does not replace — the mutation scan: surviving mutants (#319)
// remain the ground truth for tests that are merely weak rather than structurally dead.

import { posix } from "node:path";
import ts from "typescript";
import type { Finding } from "../findings.js";
import { ownLiterals, redactedSourceText } from "../scan/evidence-label.js";
import type { PathScopedClass } from "../scan/path-scope.js";
import { parse, type NextId, type SourceInput } from "./common.js";

export function isTestFile(path: string): boolean {
  return /\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)__tests__\//.test(path);
}

const PARSEABLE = /\.([cm]?[jt]s|[jt]sx)$/;

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function makeFinding(
  nextId: NextId,
  input: {
    title: string;
    severity: Finding["severity"];
    confidence: Finding["confidence"];
    taxonomy: string;
    location: string;
    evidence: string;
    impact: string;
    fix: string;
    value: number;
    ease: number;
    safety: number;
  },
): Finding {
  // Every class here is a heuristic — review is the conservative precision floor, and a finding
  // reaching a calibration scorer untiered silently mis-scores (#327, same default as perf-code).
  return { id: nextId(), status: "Open", category: "Test quality", precisionTier: "review", ...input };
}

// --- test-block and assertion plumbing ---------------------------------------

// `it("...", fn)` / `test.each(rows)("...", fn)` / `describe("...", fn)` — the callable heads
// vitest/jest expose. skip/todo registrations can't fail by design, so they are exempt.
interface CallHead {
  base: string;
  mod?: string;
}

function callHead(node: ts.CallExpression): CallHead | undefined {
  const callee = node.expression;
  if (ts.isIdentifier(callee)) return { base: callee.text };
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    return { base: callee.expression.text, mod: callee.name.text };
  }
  // it.each(table)("name", fn) — the registration call's callee is itself a call.
  if (ts.isCallExpression(callee)) return callHead(callee);
  return undefined;
}

// Modifier ALLOWLISTS, not a skip-blocklist: Playwright hangs its whole API off `test`
// (`test.beforeEach`, `test.use`, `test.step`, `test.setTimeout`, …), and treating those as
// test registrations flagged every boxyhq E2E hook as an assertion-free test (corpus FP,
// 2026-07-16). Only the modifiers that REGISTER a runnable test/suite qualify; skip/todo/fixme
// registrations can't fail by design, so their whole subtree is exempt.
const EXEMPT_MODS = new Set(["skip", "todo", "fixme"]);
const TEST_MODS = new Set(["only", "each", "for", "concurrent", "sequential", "fails", "failing", "runIf", "skipIf"]);
const DESCRIBE_MODS = new Set(["only", "each", "for", "concurrent", "sequential", "shuffle", "runIf", "skipIf"]);
const TEST_HEADS = new Set(["it", "test"]);

// GitLab #1959 (475-R1-1): classification (TENANT_CLAIM, DENIAL_NAME) reads the title as written;
// only the printed title goes through the shared redaction step, so redaction never changes which
// findings fire.
function titleOf(node: ts.CallExpression, sf: ts.SourceFile): string {
  const arg = node.arguments[0];
  if (!arg) return "";
  if (ts.isStringLiteralLike(arg)) return arg.text;
  return arg.getText(sf);
}

function shownTitleOf(node: ts.CallExpression, sf: ts.SourceFile): string {
  const arg = node.arguments[0];
  if (!arg) return "";
  if (ts.isStringLiteralLike(arg)) return arg.text;
  return redactedSourceText(arg, sf, 120);
}

function callbackOf(node: ts.CallExpression): ts.FunctionLikeDeclaration | undefined {
  for (const arg of node.arguments) {
    if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) return arg;
  }
  return undefined;
}

interface TestBlock {
  name: string; // the title as written, for classification only
  fullName: string; // enclosing describe titles + own title, as written, for classification only
  shownName: string; // the title as the report prints it
  shownFullName: string;
  node: ts.CallExpression;
  fn: ts.FunctionLikeDeclaration;
  assertions: Assertion[];
}

interface Assertion {
  kind: "expect" | "assert" | "should";
  // Final matcher name of an expect chain (`toBe` in expect(x).not.toBe(y)); undefined for a
  // bare expect(x) that never invokes a matcher.
  matcher?: string;
  chain: string[]; // every property name in the chain (not, rejects, resolves, soft, ...)
  meta: boolean; // expect.assertions()/hasAssertions() — counting plumbing, not a value claim
  expectArg?: ts.Expression;
  matcherArg?: ts.Expression;
  node: ts.Node;
}

// expect roots are `expect(...)` and `expect.soft/poll/assertions/hasAssertions(...)` — a
// chained matcher call's callee is a CallExpression, not an identifier, so chains aren't
// double-counted.
function expectRoot(node: ts.CallExpression): { meta: boolean } | undefined {
  const callee = node.expression;
  if (ts.isIdentifier(callee) && callee.text === "expect") return { meta: false };
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "expect") {
    return { meta: callee.name.text === "assertions" || callee.name.text === "hasAssertions" };
  }
  return undefined;
}

function buildExpectAssertion(root: ts.CallExpression, meta: boolean): Assertion {
  const chain: string[] = [];
  let matcher: string | undefined;
  let matcherArg: ts.Expression | undefined;
  let cur: ts.Node = root;
  let last: ts.Node = root;
  for (;;) {
    const parent: ts.Node | undefined = cur.parent;
    if (parent && ts.isPropertyAccessExpression(parent) && parent.expression === cur) {
      chain.push(parent.name.text);
      cur = parent;
    } else if (parent && ts.isCallExpression(parent) && parent.expression === cur) {
      matcher = chain[chain.length - 1];
      matcherArg = parent.arguments[0];
      cur = parent;
      last = parent;
    } else {
      break;
    }
  }
  return { kind: "expect", matcher, chain, meta, expectArg: root.arguments[0], matcherArg, node: last };
}

function collectAssertions(scope: ts.Node): Assertion[] {
  const out: Assertion[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const root = expectRoot(node);
      if (root) out.push(buildExpectAssertion(node, root.meta));
      const callee = node.expression;
      if (
        (ts.isIdentifier(callee) && callee.text === "assert") ||
        (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "assert")
      ) {
        out.push({ kind: "assert", chain: [], meta: false, node });
      }
    }
    // chai's `value.should.equal(x)` — any .should property access is an assertion.
    if (ts.isPropertyAccessExpression(node) && node.name.text === "should") {
      out.push({ kind: "should", chain: [], meta: false, node });
    }
    ts.forEachChild(node, visit);
  };
  visit(scope);
  return out;
}

function collectTestBlocks(sf: ts.SourceFile): TestBlock[] {
  const blocks: TestBlock[] = [];
  const describeStack: string[] = [];
  const shownDescribeStack: string[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const head = callHead(node);
      if (head) {
        const isDescribe = head.base === "describe";
        const isTest = TEST_HEADS.has(head.base);
        if ((isDescribe || isTest) && EXEMPT_MODS.has(head.mod ?? "")) return; // skipped subtree can't fail by design
        if (isDescribe && (head.mod === undefined || DESCRIBE_MODS.has(head.mod))) {
          const fn = callbackOf(node);
          if (fn && fn.body) {
            describeStack.push(titleOf(node, sf));
            shownDescribeStack.push(shownTitleOf(node, sf));
            visit(fn.body);
            describeStack.pop();
            shownDescribeStack.pop();
            return;
          }
        }
        if (isTest && (head.mod === undefined || TEST_MODS.has(head.mod))) {
          const fn = callbackOf(node);
          if (fn && fn.body) {
            const name = titleOf(node, sf);
            const shownName = shownTitleOf(node, sf);
            blocks.push({
              name,
              fullName: [...describeStack, name].filter(Boolean).join(" "),
              shownName,
              shownFullName: [...shownDescribeStack, shownName].filter(Boolean).join(" "),
              node,
              fn,
              assertions: collectAssertions(fn.body),
            });
            return;
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return blocks;
}

// --- imports / mock plumbing --------------------------------------------------

interface ImportInfo {
  specifier: string;
  named: string[]; // default + named bindings
  namespace?: string; // `* as api`
}

function collectImports(sf: ts.SourceFile): ImportInfo[] {
  const out: ImportInfo[] = [];
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteralLike(stmt.moduleSpecifier)) continue;
    const info: ImportInfo = { specifier: stmt.moduleSpecifier.text, named: [] };
    const clause = stmt.importClause;
    if (clause?.name) info.named.push(clause.name.text);
    if (clause?.namedBindings) {
      if (ts.isNamespaceImport(clause.namedBindings)) info.namespace = clause.namedBindings.name.text;
      else for (const el of clause.namedBindings.elements) info.named.push(el.name.text);
    }
    out.push(info);
  }
  return out;
}

interface MockCall {
  specifier: string;
  node: ts.CallExpression;
  // A factory that re-imports the real module (importActual/requireActual) is a partial mock —
  // the real code still runs, so it is exempt from every mock-based class here.
  partial: boolean;
}

function collectModuleMocks(sf: ts.SourceFile): MockCall[] {
  const out: MockCall[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const { expression: obj, name } = node.expression;
      if (ts.isIdentifier(obj) && (obj.text === "vi" || obj.text === "jest") && (name.text === "mock" || name.text === "doMock")) {
        const arg = node.arguments[0];
        if (arg && ts.isStringLiteralLike(arg)) {
          const factory = node.arguments[1];
          out.push({ specifier: arg.text, node, partial: !!factory && /importActual|requireActual|importOriginal/.test(factory.getText(sf)) });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function stripExt(p: string): string {
  return p.replace(/\.([cm]?[jt]s|[jt]sx)$/, "");
}

function subjectBasename(testPath: string): string {
  return stripExt(posix.basename(testPath)).replace(/\.(test|spec)$/, "");
}

// Resolves a relative or `@/`-alias import specifier to a file in the scanned source set.
// Bare package specifiers return undefined — they aren't in the set.
export function resolveModule(fromPath: string, specifier: string, byPath: ReadonlyMap<string, SourceInput>): SourceInput | undefined {
  let candidate: string;
  if (specifier.startsWith(".")) candidate = posix.normalize(posix.join(posix.dirname(fromPath), specifier));
  else if (specifier.startsWith("@/") || specifier.startsWith("~/")) candidate = specifier.slice(2);
  else return undefined;
  const base = stripExt(candidate);
  for (const p of [candidate, base, `${base}.ts`, `${base}.tsx`, `${base}.js`, `${base}.jsx`, `${base}.mjs`, `${base}/index.ts`, `${base}/index.tsx`]) {
    const hit = byPath.get(p);
    if (hit) return hit;
  }
  return undefined;
}

// --- per-file context ----------------------------------------------------------

interface TestFileContext {
  file: SourceInput;
  sf: ts.SourceFile;
  blocks: TestBlock[];
  imports: ImportInfo[];
  mocks: MockCall[];
}

function contextFor(file: SourceInput): TestFileContext {
  const sf = parse(file.path, file.text);
  return { file, sf, blocks: collectTestBlocks(sf), imports: collectImports(sf), mocks: collectModuleMocks(sf) };
}

// --- MOCK-OF-SUBJECT (#372) -----------------------------------------------------

const MOCK_CONFIG_METHOD = /^mock/;

// The bindings a mock's module contributed that a test body actually INVOKES. Configuring the
// mock (`fn.mockReturnValue(...)`, `vi.mocked(fn)`) uses the binding as a receiver or argument,
// never as a direct call — so dependency mocks stay silent (the FP class #384 points out).
function invokesMockedBinding(ctx: TestFileContext, mock: MockCall): string | undefined {
  const imp = ctx.imports.find((i) => i.specifier === mock.specifier);
  if (!imp) return undefined;
  const named = new Set(imp.named);
  let hit: string | undefined;
  for (const block of ctx.blocks) {
    const visit = (node: ts.Node) => {
      if (hit) return;
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee) && named.has(callee.text)) hit = callee.text;
        else if (
          imp.namespace &&
          ts.isPropertyAccessExpression(callee) &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === imp.namespace &&
          !MOCK_CONFIG_METHOD.test(callee.name.text)
        ) {
          hit = `${imp.namespace}.${callee.name.text}`;
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(block.fn.body!);
    if (hit) break;
  }
  return hit;
}

function detectMockOfSubject(ctx: TestFileContext, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  const subject = subjectBasename(ctx.file.path);
  for (const mock of ctx.mocks) {
    if (mock.partial) continue;
    const mockedBase = stripExt(posix.basename(mock.specifier));
    const basenameMatch = mockedBase === subject;
    const invoked = invokesMockedBinding(ctx, mock);
    if (!basenameMatch && !invoked) continue;
    findings.push(
      makeFinding(nextId, {
        title: "Test mocks the module it is testing",
        severity: "Medium",
        confidence: "Likely",
        taxonomy: "M8 — Mock of the subject under test",
        location: `${ctx.file.path}:${lineOf(ctx.sf, mock.node)}`,
        evidence: basenameMatch
          ? `\`mock("${mock.specifier}")\` mocks the module this test file is named after (\`${subject}\`) — every assertion checks the mock's canned return, not the real code.`
          : `\`mock("${mock.specifier}")\` is mocked, yet the test invokes \`${invoked}\` from that same module — the call hits the mock, so the assertion can never observe the real implementation.`,
        impact: "The test passes no matter what the real implementation does — false confidence with full coverage credit.",
        fix: "Un-mock the subject and mock only its dependencies (or use importActual for a partial mock of the parts that must stay real).",
        value: 4,
        ease: 3,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- ASSERTION-FREE (#372) -------------------------------------------------------

// A zero-assertion body that delegates to a local helper containing assertions (or to anything
// named like one) is NOT assertion-free — the classic FP class for this check. Matched against
// the callee's FINAL name segment as a substring, not a prefix: the boxyhq corpus's page-object
// methods (`loggedInCheck`, `checkNoApiKeys`) hold real expects behind both shapes (2026-07-16).
const ASSERTION_HELPER_NAME = /assert|check|verify|expect|ensure|validate/i;

// Browser-E2E specs (Playwright) keep assertions inside page-object fixtures the spec file
// never syntactically shows — every boxyhq tests/e2e spec flagged in the corpus run was this
// shape, so the ASSERTION-FREE class (only) is unreliable there and stays silent. The other
// classes (tautological, snapshot-only, rls-mocked-db, …) still run on these files.
const BROWSER_E2E_MODULE = /^@playwright\/test$|^playwright(\/|$)/;

function localAssertionHelpers(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && collectAssertions(stmt.body).length > 0) {
      names.add(stmt.name.text);
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer)) &&
          decl.initializer.body &&
          collectAssertions(decl.initializer.body).length > 0
        ) {
          names.add(decl.name.text);
        }
      }
    }
  }
  return names;
}

function bodyCalls(block: TestBlock): { text: string; lastName: string }[] {
  const calls: { text: string; lastName: string }[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      if (ts.isIdentifier(node.expression)) calls.push({ text: node.expression.text, lastName: node.expression.text });
      else if (ts.isPropertyAccessExpression(node.expression)) calls.push({ text: node.expression.getText(), lastName: node.expression.name.text });
      else calls.push({ text: node.expression.getText(), lastName: "" });
    }
    ts.forEachChild(node, visit);
  };
  visit(block.fn.body!);
  return calls;
}

function detectAssertionFree(ctx: TestFileContext, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  if (ctx.imports.some((i) => BROWSER_E2E_MODULE.test(i.specifier))) return findings;
  const helpers = localAssertionHelpers(ctx.sf);
  for (const block of ctx.blocks) {
    if (block.assertions.length > 0) continue;
    const calls = bodyCalls(block);
    if (calls.length === 0) continue; // empty body — dead weight, but it exercises nothing to miscredit
    if (calls.some((c) => helpers.has(c.lastName) || ASSERTION_HELPER_NAME.test(c.lastName))) continue;
    findings.push(
      makeFinding(nextId, {
        title: `Assertion-free test: "${block.shownName || "(unnamed)"}"`,
        severity: "Medium",
        confidence: "Likely",
        taxonomy: "M8 — Assertion-free test",
        location: `${ctx.file.path}:${lineOf(ctx.sf, block.node)}`,
        evidence: `The test body calls \`${calls[0]?.text}\` but contains no expect/assert/should — it can only fail if the code throws, so it pads coverage while asserting nothing.`,
        impact: "Coverage numbers count this test, but no behavior regression short of a crash can ever fail it.",
        fix: "Assert on the call's observable result (return value, state change, emitted call args) — or delete the test.",
        value: 3,
        ease: 4,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- TAUTOLOGICAL / SNAPSHOT-ONLY / CALL-COUNT-ONLY (#372 + comment) ---------------

const EQUALITY_MATCHERS = new Set(["toBe", "toEqual", "toStrictEqual"]);
const SNAPSHOT_MATCHERS = new Set([
  "toMatchSnapshot",
  "toMatchInlineSnapshot",
  "toMatchFileSnapshot",
  "toThrowErrorMatchingSnapshot",
  "toThrowErrorMatchingInlineSnapshot",
]);
// Deliberately excludes toHaveBeenCalledWith and friends — asserting on call ARGUMENTS is a
// real behavioral claim; bare call-count is not.
const CALL_COUNT_MATCHERS = new Set(["toHaveBeenCalled", "toHaveBeenCalledTimes", "toBeCalled", "toBeCalledTimes", "toHaveBeenCalledOnce"]);

function isStableReference(e: ts.Expression | undefined): boolean {
  return !!e && (ts.isIdentifier(e) || ts.isPropertyAccessExpression(e));
}

function detectTautological(ctx: TestFileContext, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const block of ctx.blocks) {
    for (const a of block.assertions) {
      if (a.kind !== "expect" || !a.matcher || !EQUALITY_MATCHERS.has(a.matcher) || a.chain.includes("not")) continue;
      if (!isStableReference(a.expectArg) || !isStableReference(a.matcherArg)) continue;
      if (a.expectArg!.getText(ctx.sf) !== a.matcherArg!.getText(ctx.sf)) continue;
      const actual = redactedSourceText(a.expectArg!, ctx.sf, 120, ownLiterals(a.expectArg));
      findings.push(
        makeFinding(nextId, {
          title: `Tautological assertion: \`expect(${actual}).${a.matcher}(${actual})\``,
          severity: "Medium",
          confidence: "Likely",
          taxonomy: "M8 — Tautological assertion",
          location: `${ctx.file.path}:${lineOf(ctx.sf, a.node)}`,
          evidence: `The asserted value and the expected value are the same expression (\`${actual}\`) — the comparison is true by definition and cannot fail.`,
          impact: "The test asserts nothing about the code under test; any regression passes.",
          fix: "Compare the actual result against an independently stated expected value (a literal or separately computed expectation).",
          value: 3,
          ease: 4,
          safety: 5,
        }),
      );
    }
  }
  return findings;
}

// SNAPSHOT-ONLY and CALL-COUNT-ONLY share one shape: every substantive assertion in the body
// belongs to one weak matcher family. A single value assertion alongside clears the test.
function detectOnlyClass(
  ctx: TestFileContext,
  nextId: NextId,
  matchers: ReadonlySet<string>,
  meta: { taxonomy: string; title: (t: string) => string; evidence: string; impact: string; fix: string; severity: Finding["severity"] },
): Finding[] {
  const findings: Finding[] = [];
  for (const block of ctx.blocks) {
    const substantive = block.assertions.filter((a) => !a.meta);
    if (substantive.length === 0) continue;
    if (!substantive.every((a) => a.kind === "expect" && !!a.matcher && matchers.has(a.matcher))) continue;
    findings.push(
      makeFinding(nextId, {
        title: meta.title(block.shownName || "(unnamed)"),
        severity: meta.severity,
        confidence: "Review",
        taxonomy: meta.taxonomy,
        location: `${ctx.file.path}:${lineOf(ctx.sf, block.node)}`,
        evidence: `Every assertion in the test is \`${substantive[0]?.matcher}\`-family. ${meta.evidence}`,
        impact: meta.impact,
        fix: meta.fix,
        value: 2,
        ease: 4,
        safety: 5,
      }),
    );
  }
  return findings;
}

function detectSnapshotOnly(ctx: TestFileContext, nextId: NextId): Finding[] {
  return detectOnlyClass(ctx, nextId, SNAPSHOT_MATCHERS, {
    taxonomy: "M8 — Snapshot-only test",
    title: (t) => `Snapshot-only test: "${t}"`,
    severity: "Low",
    evidence: "A snapshot pins WHAT the output was, not WHY it is correct — and `--update-snapshots` re-approves any regression wholesale.",
    impact: "Real regressions are silently absorbed the first time someone updates snapshots without reading the diff.",
    fix: "Add at least one specific assertion on the fields/behavior that matter; keep the snapshot as a supplement, not the proof.",
  });
}

function detectCallCountOnly(ctx: TestFileContext, nextId: NextId): Finding[] {
  return detectOnlyClass(ctx, nextId, CALL_COUNT_MATCHERS, {
    taxonomy: "M8 — Call-count-only test",
    title: (t) => `Call-count-only test: "${t}"`,
    severity: "Low",
    evidence: "Call count stands in for a claim about behavior — the test passes whatever the calls computed or returned.",
    impact: "Any regression that keeps the same call shape (wrong values, wrong branch, corrupted data) passes.",
    fix: "Assert on the call's arguments (`toHaveBeenCalledWith`) or on the observable result, not just that a call happened.",
  });
}

// --- RLS / tenant-isolation tests that mock the DB client (#384) --------------------

// Deliberately narrow (the issue's own allowlist): only tests that CLAIM tenant-isolation/RLS
// coverage by name are eligible — the finding's force is that the name promises exactly what
// the mock makes structurally impossible, so a keyword miss is a silent skip, not an FP.
const TENANT_CLAIM = /tenant|\brls\b|isolation|row[- ]?level/i;

const SUPABASE_CLIENT_FACTORY = /\bcreate(Server|Browser|Route|Middleware)?Client\s*\(/;

// Distinct from #372's mock-of-subject: here the mocked module is a legitimately-mocked-looking
// DEPENDENCY (the Supabase client or a local wrapper around it), which is precisely why RLS —
// enforced by Postgres, not by application code — can never be observed through it.
function dbClientMockDescription(mock: MockCall, ctx: TestFileContext, byPath: ReadonlyMap<string, SourceInput>): string | undefined {
  const spec = mock.specifier;
  if (spec.startsWith("@supabase/")) return `the Supabase client package \`${spec}\``;
  if (/supabase/i.test(spec)) return `\`${spec}\` (a Supabase client module by name)`;
  const resolved = resolveModule(ctx.file.path, spec, byPath);
  if (resolved && (/@supabase\//.test(resolved.text) || SUPABASE_CLIENT_FACTORY.test(resolved.text))) {
    return `\`${spec}\`, which wraps the Supabase client (${resolved.path})`;
  }
  return undefined;
}

function detectRlsMockedDb(ctx: TestFileContext, byPath: ReadonlyMap<string, SourceInput>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  const dbMock = ctx.mocks.filter((m) => !m.partial).map((m) => dbClientMockDescription(m, ctx, byPath)).find(Boolean);
  if (!dbMock) return findings;
  for (const block of ctx.blocks) {
    if (!TENANT_CLAIM.test(block.fullName)) continue;
    findings.push(
      makeFinding(nextId, {
        title: `Tenant-isolation test cannot observe RLS: "${block.shownName || "(unnamed)"}"`,
        severity: "High",
        confidence: "Likely",
        taxonomy: "M8 — Tenant-isolation test mocks the DB client",
        location: `${ctx.file.path}:${lineOf(ctx.sf, block.node)}`,
        evidence: `"${block.shownFullName}" claims tenant-isolation/RLS coverage, but this file mocks ${dbMock} — no query ever reaches Postgres, where RLS is enforced.`,
        impact: "Provably false confidence by construction: an RLS policy regression (or its outright removal) passes this test unchanged, on the highest-stakes path a multi-tenant app has.",
        fix: "Run the test against a real local stack (`supabase start`, two seeded tenants) with anon/second-tenant credentials, and assert the cross-tenant query returns nothing.",
        value: 5,
        ease: 3,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- SHAPE-ONLY response assertions — "asserts WHAT, not WHY" (#821) ----------------

// Category 3 of the intent brief (briefs/quality-extras.txt via docs/m8-test-quality.md §4):
// a test that PARSES a response body and then asserts only incidental facts about it — a
// success status, a nonzero count, mere existence — never a business VALUE from the data it
// read. "Returns 200 with 2 rows" passes even when the rows belong to the wrong tenant.
// Mechanized STRUCTURALLY, not by keyword: the trigger is "body consumed + every assertion
// incidental", classified from the assertion's subject and matcher shape, so it works on any
// route/handler test regardless of naming. Two deliberate boundaries keep denial tests silent:
//   • a specific ERROR status (`toBe(403)`, `toBe(false)` on res.ok, `.not` chains) is the
//     business claim of a denial path — substantive, never incidental;
//   • emptiness (`toHaveLength(0)`, `.length === 0`) is a business claim ("the other tenant
//     sees nothing") — only NONZERO counts are incidental.
// A test that never touches the body (a pure status smoke test) is a legitimate health check
// and is out of scope — the class is specifically "the data was in hand and went unexamined".

const STATUS_PROPS = new Set(["status", "statusCode", "ok"]);
const EXISTENCE_MATCHERS = new Set(["toBeTruthy", "toBeDefined", "toBeInstanceOf"]);
const NEGATED_EXISTENCE_MATCHERS = new Set(["toBeNull", "toBeUndefined", "toBeFalsy"]);

// Final property name of an assertion subject: `res.status` → "status", `rows.length` →
// "length", `res.status()` (call form) → "status".
function subjectName(e: ts.Expression | undefined): string | undefined {
  if (!e) return undefined;
  if (ts.isPropertyAccessExpression(e)) return e.name.text;
  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) return e.expression.name.text;
  return undefined;
}

function incidentalKind(a: Assertion): "status" | "count" | "existence" | undefined {
  if (a.kind !== "expect") return undefined; // assert/should bodies aren't classifiable — treat as substantive
  const negated = a.chain.includes("not");
  const subject = subjectName(a.expectArg);
  if (subject !== undefined && STATUS_PROPS.has(subject)) {
    const arg = a.matcherArg;
    if (arg && ts.isNumericLiteral(arg) && Number(arg.text) >= 400) return undefined; // a specific error status IS the denial claim
    if (arg && arg.kind === ts.SyntaxKind.FalseKeyword) return undefined; // expect(res.ok).toBe(false) — denial
    if (negated) return undefined; // .not on a status is a denial-shaped claim
    return "status";
  }
  if (a.matcher === "toHaveLength" || (subject === "length" && a.matcher !== undefined && EQUALITY_MATCHERS.has(a.matcher))) {
    const arg = a.matcherArg;
    if (arg && ts.isNumericLiteral(arg) && Number(arg.text) > 0 && !negated) return "count";
    return undefined; // toHaveLength(0)/length===0 asserts EMPTINESS — a business (denial) claim
  }
  if (a.matcher === undefined) return "existence"; // bare expect(x) with no matcher claims nothing
  if (!negated && EXISTENCE_MATCHERS.has(a.matcher)) return "existence";
  if (negated && NEGATED_EXISTENCE_MATCHERS.has(a.matcher)) return "existence";
  return undefined;
}

// The block read the response's data: a zero-arg `.json()` call (fetch/Next Response — the
// arg'd form is response CONSTRUCTION, `NextResponse.json({...})`), or a `.body` access on a
// receiver that also has a status property read in the block (the supertest/express response
// signature — structural, so `document.body` never matches).
function consumesResponseBody(block: TestBlock): boolean {
  let jsonCall = false;
  const bodyReceivers = new Set<string>();
  const statusReceivers = new Set<string>();
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "json" && n.arguments.length === 0) {
      jsonCall = true;
    }
    if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression)) {
      if (n.name.text === "body") bodyReceivers.add(n.expression.text);
      if (STATUS_PROPS.has(n.name.text)) statusReceivers.add(n.expression.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(block.fn.body!);
  return jsonCall || [...bodyReceivers].some((r) => statusReceivers.has(r));
}

function detectShapeOnlyAssertions(ctx: TestFileContext, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  // Page-object indirection hides the real assertions from this file — same exemption (and
  // rationale) as ASSERTION-FREE.
  if (ctx.imports.some((i) => BROWSER_E2E_MODULE.test(i.specifier))) return findings;
  for (const block of ctx.blocks) {
    const substantive = block.assertions.filter((a) => !a.meta);
    if (substantive.length === 0) continue;
    if (!consumesResponseBody(block)) continue;
    const kinds = substantive.map(incidentalKind);
    if (kinds.includes(undefined)) continue; // at least one business-value assertion — cleared
    if (!kinds.includes("status") && !kinds.includes("count")) continue; // anchor on a status/count claim
    const shapes = [...new Set(kinds)].join(" + ");
    findings.push(
      makeFinding(nextId, {
        title: `Asserts response shape, not business values: "${block.shownName || "(unnamed)"}"`,
        severity: "Medium",
        confidence: "Review",
        taxonomy: "M8 — Asserts response shape, not business values",
        location: `${ctx.file.path}:${lineOf(ctx.sf, block.node)}`,
        evidence: `The test reads the response body, but every assertion is incidental (${shapes}) — nothing checks a value FROM the data it parsed.`,
        impact: `"Returns a success status with N items" still passes when the items are wrong — wrong tenant's rows, corrupted fields, or an unfiltered query. The WHAT (a response came back) is asserted; the WHY (it is the RIGHT response) is not.`,
        fix: "Assert at least one business value from the parsed body — e.g. that every returned row belongs to the requesting user/tenant, or that a known seeded record's fields come back exactly.",
        value: 4,
        ease: 4,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- Happy-path-only coverage on security/money-critical code (#386, layer 1) -------

// The issue's own keyword list (auth, tenant, rls, payment, price, discount, refund) applied
// to filename WORDS, not substrings — `author.ts` must not match `auth`, while `authorize.ts`
// and `authentication.ts` must.
const CRITICAL_WORDS = new Set(["auth", "authz", "authn", "rls", "tenant", "tenants", "payment", "payments", "price", "prices", "pricing", "discount", "discounts", "refund", "refunds"]);
const CRITICAL_PREFIXES = ["authoriz", "authentic", "permission"];

function pathWords(path: string): string[] {
  const base = stripExt(posix.basename(path)).replace(/\.(test|spec)$/, "");
  return base
    .split(/[^a-zA-Z0-9]+|(?<=[a-z0-9])(?=[A-Z])/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

function isSecurityCritical(path: string): boolean {
  return pathWords(path).some((w) => CRITICAL_WORDS.has(w) || CRITICAL_PREFIXES.some((p) => w.startsWith(p)));
}

/** Production path population shared by the seven per-test-file intent families. */
export function staticTestIntentFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => PARSEABLE.test(file.path) && isTestFile(file.path));
}

/** Production source population for the happy-path-only critical-code family. */
export function securityCriticalSourceFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => PARSEABLE.test(file.path) && !isTestFile(file.path) && isSecurityCritical(file.path));
}

const testIntentClass = (rowId: string, classId: string, classes: string): PathScopedClass => ({
  rowId,
  detector: "test-intent",
  classId,
  ownerFile: "src/detectors/test-intent.ts",
  selectorSymbol: "staticTestIntentFiles",
  convention: "parseable `*.test.*`, `*.spec.*`, and `__tests__/**` modules",
  select: staticTestIntentFiles,
  classes,
});

export const TEST_INTENT_PATH_SCOPE_CLASSES: readonly PathScopedClass[] = [
  testIntentClass("M1-PATHSCOPE-M8-MOCK-SUBJECT-00", "M8 — Mock of the subject under test", "a test that replaces the subject it claims to exercise"),
  testIntentClass("M1-PATHSCOPE-M8-ASSERTION-FREE-00", "M8 — Assertion-free test", "a test body that exercises code but asserts no observable behavior"),
  testIntentClass("M1-PATHSCOPE-M8-TAUTOLOGICAL-00", "M8 — Tautological assertion", "an assertion comparing a stable expression with itself"),
  testIntentClass("M1-PATHSCOPE-M8-SNAPSHOT-ONLY-00", "M8 — Snapshot-only test", "a test whose only substantive assertions are snapshots"),
  testIntentClass("M1-PATHSCOPE-M8-CALL-COUNT-ONLY-00", "M8 — Call-count-only test", "a test that asserts only that a call happened, not its arguments or result"),
  testIntentClass("M1-PATHSCOPE-M8-SHAPE-ONLY-00", "M8 — Asserts response shape, not business values", "a response test that consumes data but asserts only status, existence, or nonzero shape"),
  testIntentClass("M1-PATHSCOPE-M8-RLS-MOCKED-DB-00", "M8 — Tenant-isolation test mocks the DB client", "an RLS or tenant-isolation test that cannot reach the database policy it claims to prove"),
  {
    rowId: "M1-PATHSCOPE-M8-HAPPY-PATH-ONLY-00",
    detector: "test-intent",
    classId: "M8 — Happy-path-only tests on security-critical code",
    ownerFile: "src/detectors/test-intent.ts",
    selectorSymbol: "securityCriticalSourceFiles",
    convention: "parseable non-test modules whose path words name auth/authz/authn, authorization/authentication/permission, RLS, tenant, payment, price/pricing, discount, or refund",
    select: securityCriticalSourceFiles,
    classes: "security- or money-critical source covered only by allowed/happy-path tests",
  },
];

const DENIAL_NAME = /\bden(y|ies|ied|ial)\b|reject|unauthori[sz]ed|forbid|\bthrows?\b|invalid|\bnegative\b|boundar|\bedge\b|non-?member|\berrors?\b|\bfails?\b|disallow/i;
const DENIAL_ARGS = new Set(["false", "null", "undefined"]);
const DENIAL_MATCHERS = new Set(["toBeNull", "toBeUndefined", "toBeFalsy"]);

// Denial-path evidence is EITHER a denial/boundary keyword in a test name (the issue's cheap
// heuristic) OR a denial-shaped assertion (toThrow/rejects/toBe(false)/toBeNull) — so a test
// named "handles a bad total" that asserts a throw still clears its subject.
function hasDenialEvidence(ctx: TestFileContext): boolean {
  for (const block of ctx.blocks) {
    if (DENIAL_NAME.test(block.fullName)) return true;
    for (const a of block.assertions) {
      if (a.kind !== "expect" || a.chain.includes("not")) continue;
      if (a.matcher?.startsWith("toThrow") || a.chain.includes("rejects")) return true;
      if (a.matcher && DENIAL_MATCHERS.has(a.matcher)) return true;
      if (a.matcher && EQUALITY_MATCHERS.has(a.matcher) && a.matcherArg && DENIAL_ARGS.has(a.matcherArg.getText(ctx.sf))) return true;
    }
  }
  return false;
}

function coveringTestContexts(sourcePath: string, testCtxs: TestFileContext[], byPath: ReadonlyMap<string, SourceInput>): TestFileContext[] {
  return testCtxs.filter((ctx) => {
    if (posix.dirname(ctx.file.path) === posix.dirname(sourcePath) && subjectBasename(ctx.file.path) === stripExt(posix.basename(sourcePath))) return true;
    return ctx.imports.some((i) => resolveModule(ctx.file.path, i.specifier, byPath)?.path === sourcePath);
  });
}

// A critical file with NO covering tests is deliberately not flagged here — that is a coverage
// gap the mutation scan's NoCoverage count (and #224's no-suite finding) already owns; this
// class is specifically "tests exist and every one of them is a happy path".
function detectHappyPathOnly(files: SourceInput[], testCtxs: TestFileContext[], byPath: ReadonlyMap<string, SourceInput>, nextId: NextId): Finding[] {
  const findings: Finding[] = [];
  for (const src of files) {
    const covering = coveringTestContexts(src.path, testCtxs, byPath);
    if (covering.length === 0) continue;
    if (covering.some((ctx) => hasDenialEvidence(ctx))) continue;
    findings.push(
      makeFinding(nextId, {
        title: `Happy-path-only tests on security/money-critical \`${posix.basename(src.path)}\``,
        severity: "Medium",
        confidence: "Review",
        taxonomy: "M8 — Happy-path-only tests on security-critical code",
        location: `${src.path}:1`,
        evidence: `Covered by ${covering.map((c) => `\`${c.file.path}\``).join(", ")}, but no test name mentions a denial/negative/boundary case and no assertion checks a denial shape (throw/rejects/false/null).`,
        impact: "For authz/tenant/money paths the DENIAL case is the one that matters — a suite that only proves the allowed path passes while a broken guard lets everything through.",
        fix: "Add the denial-path tests (wrong role, wrong tenant, negative/boundary amounts) and assert the operation is refused; confirm against a mutation run when available.",
        value: 4,
        ease: 3,
        safety: 5,
      }),
    );
  }
  return findings;
}

// --- orchestrator ------------------------------------------------------------------

/**
 * Runs the mechanical M8 test-intent checks over the given source set (pass BOTH test and
 * non-test files — cross-file classes resolve test imports against the rest of the set) and
 * returns Finding[] with taxonomy `M8 — …`, ids TESTINT-*.
 */
export function detectTestIntentFindings(files: SourceInput[]): Finding[] {
  let n = 0;
  const nextId: NextId = () => `TESTINT-${String(++n).padStart(2, "0")}`;
  const parseable = files.filter((f) => PARSEABLE.test(f.path));
  const byPath = new Map(parseable.map((f) => [f.path, f]));
  const findings: Finding[] = [];
  const testCtxs: TestFileContext[] = [];
  for (const file of staticTestIntentFiles(parseable)) {
    const ctx = contextFor(file);
    testCtxs.push(ctx);
    findings.push(
      ...detectMockOfSubject(ctx, nextId),
      ...detectAssertionFree(ctx, nextId),
      ...detectTautological(ctx, nextId),
      ...detectSnapshotOnly(ctx, nextId),
      ...detectCallCountOnly(ctx, nextId),
      ...detectShapeOnlyAssertions(ctx, nextId),
      ...detectRlsMockedDb(ctx, byPath, nextId),
    );
  }
  findings.push(...detectHappyPathOnly(securityCriticalSourceFiles(parseable), testCtxs, byPath, nextId));
  return findings;
}
