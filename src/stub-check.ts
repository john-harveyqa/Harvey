// M8 stub-check (#373) — the cheap "would this test survive the implementation being deleted?"
// pre-Stryker instrument. Whole-function deletion is a single-mutant special case of mutation
// testing: O(exported functions) suite runs instead of O(all mutants), so it works as a fast
// triage pass (or fallback) where full Stryker setup isn't available. It only proves the WORST
// case — the suite passes with the body gone entirely; partial mutant survival stays Stryker's
// ground truth (#319).
//
// Pure transforms live here (stub generation, covering-test resolution, verdict → Finding);
// the test-runner side effect is injected (StubTestRunner) so the logic is testable without a
// child process — src/cli/mutation-scan.ts --stub-check wires the real one (write stub, run
// the target's test command, restore).

import { isBuiltin } from "node:module";
import { posix } from "node:path";
import ts from "typescript";
import type { Finding } from "./findings.js";
import type { CommandTerminalState } from "./producer-execution-receipt.js";
import { parse, type SourceInput } from "./detectors/common.js";
import { isTestFile, resolveModule } from "./detectors/test-intent.js";
import { encodedNames } from "./mutation-sandbox.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";

const PARSEABLE = /\.([cm]?[jt]s|[jt]sx)$/;

function stripExt(p: string): string {
  return p.replace(/\.([cm]?[jt]s|[jt]sx)$/, "");
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

// Not exported (mirrors mutation-scan.ts's convention): callers get these shapes as the
// fully-typed inferred returns of stubExportedFunctions/runStubCheck.
interface StubVariant {
  exportName: string;
  line: number;
  // The whole file with ONLY this export's body replaced by `return undefined` — the
  // "implementation deleted" variant the covering suite is re-run against.
  stubbedText: string;
}

export function stubExportedFunctions(file: SourceInput): StubVariant[] {
  const sf = parse(file.path, file.text);
  const out: StubVariant[] = [];
  const splice = (start: number, end: number, replacement: string) => file.text.slice(0, start) + replacement + file.text.slice(end);
  const stubbed = new Set<ts.Node>();
  const stub = (exportName: string, at: ts.Node, fn: ts.FunctionLikeDeclaration): void => {
    const body = fn.body;
    if (!body || stubbed.has(body)) return;
    stubbed.add(body);
    out.push({ exportName, line: lineOf(sf, at), stubbedText: splice(body.getStart(sf), body.end, ts.isBlock(body) ? "{ return undefined; }" : "(undefined)") });
  };
  for (const stmt of sf.statements) {
    const exported = ts.canHaveModifiers(stmt) && ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    if (!exported) continue;
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      stubbed.add(stmt.body);
      out.push({ exportName: stmt.name.text, line: lineOf(sf, stmt), stubbedText: splice(stmt.body.getStart(sf), stmt.body.end, "{ return undefined; }") });
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
        const init = decl.initializer;
        if (!ts.isArrowFunction(init) && !ts.isFunctionExpression(init)) continue;
        const replacement = ts.isBlock(init.body) ? "{ return undefined; }" : "(undefined)";
        stubbed.add(init.body);
        out.push({ exportName: decl.name.text, line: lineOf(sf, decl), stubbedText: splice(init.body.getStart(sf), init.body.end, replacement) });
      }
    }
  }
  stubCommonJsExports(sf, stub);
  return out;
}

// GitLab #3311: an export is named only by an identifier, or a string literal that spells one; a computed key, or any
// other, is the project's free text and is not stubbed under it.
const IDENTIFIER = /^[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*$/u;
const exportKey = (key: ts.PropertyName | undefined): string | undefined =>
  key && (ts.isIdentifier(key) || ts.isStringLiteral(key)) && IDENTIFIER.test(key.text) ? key.text : undefined;

const isModuleExports = (e: ts.Expression): boolean => ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "module" && e.name.text === "exports";

// GitLab #3311: the CommonJS export shapes, at the top level of a file: `module.exports = { ... }`, `module.exports = fn`
// and `module.exports.name =` / `exports.name =`, each holding a function or naming one the file declares.
function stubCommonJsExports(sf: ts.SourceFile, stub: (exportName: string, at: ts.Node, fn: ts.FunctionLikeDeclaration) => void): void {
  const local = new Map<string, { at: ts.Node; fn: ts.FunctionLikeDeclaration }>();
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name) local.set(stmt.name.text, { at: stmt, fn: stmt });
    if (!ts.isVariableStatement(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer;
      if (ts.isIdentifier(decl.name) && init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) local.set(decl.name.text, { at: decl, fn: init });
    }
  }
  const exportValue = (name: string, value: ts.Expression): void => {
    if (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) stub(name, value, value);
    else if (ts.isIdentifier(value)) {
      const declared = local.get(value.text);
      if (declared) stub(name, declared.at, declared.fn);
    }
  };
  for (const stmt of sf.statements) {
    // `const api = module.exports = { ... }` and `exports = module.exports = { ... }` assign in a chain.
    let value: ts.Expression | undefined = ts.isExpressionStatement(stmt) ? stmt.expression : ts.isVariableStatement(stmt) ? stmt.declarationList.declarations[0]?.initializer : undefined;
    const targets: ts.Expression[] = [];
    while (value && ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      targets.push(value.left);
      value = value.right;
    }
    if (!value) continue;
    if (targets.some(isModuleExports)) {
      if (ts.isObjectLiteralExpression(value)) {
        for (const property of value.properties) {
          const name = exportKey(property.name);
          if (name === undefined) continue;
          if (ts.isMethodDeclaration(property)) stub(name, property, property);
          else if (ts.isPropertyAssignment(property)) exportValue(name, property.initializer);
          else if (ts.isShorthandPropertyAssignment(property)) exportValue(name, property.name);
        }
      } else exportValue(ts.isFunctionExpression(value) && value.name ? value.name.text : "module.exports", value);
    }
    for (const target of targets) {
      if (!ts.isPropertyAccessExpression(target)) continue;
      const base = target.expression;
      if (isModuleExports(base) || (ts.isIdentifier(base) && base.text === "exports")) exportValue(target.name.text, value);
    }
  }
}

// The specifier of each `require("...")` anywhere in a file, inside a test body too.
function requiredSpecifiers(sf: ts.SourceFile): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require") {
      const argument = node.arguments[0];
      if (argument && ts.isStringLiteralLike(argument)) found.push(argument.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

// resolveModule, and the CommonJS files a `require` path can name.
function resolveSource(fromPath: string, specifier: string, byPath: ReadonlyMap<string, SourceInput>): SourceInput | undefined {
  const hit = resolveModule(fromPath, specifier, byPath);
  if (hit || !specifier.startsWith(".")) return hit;
  const base = posix.join(posix.dirname(fromPath), specifier);
  return [`${base}.cjs`, posix.join(base, "index.js"), posix.join(base, "index.cjs"), posix.join(base, "index.mjs")].map((path) => byPath.get(path)).find(Boolean);
}

// Which test files cover a subject: co-located `foo.test.ts` next to `foo.ts`, plus any test
// file whose imports resolve to the subject — the coarse equivalent of Stryker's `coveredBy`
// when per-test coverage isn't wired.
export function coveringTests(subjectPath: string, files: SourceInput[]): string[] {
  const byPath: ReadonlyMap<string, SourceInput> = new Map(files.filter((f) => PARSEABLE.test(f.path)).map((f) => [f.path, f]));
  const subjectBase = stripExt(posix.basename(subjectPath));
  const out: string[] = [];
  for (const f of files) {
    if (!isTestFile(f.path) || !PARSEABLE.test(f.path)) continue;
    const testBase = stripExt(posix.basename(f.path)).replace(/\.(test|spec)$/, "");
    if (posix.dirname(f.path) === posix.dirname(subjectPath) && testBase === subjectBase) {
      out.push(f.path);
      continue;
    }
    const sf = parse(f.path, f.text);
    const specifiers = sf.statements
      .filter(ts.isImportDeclaration)
      .map((s) => s.moduleSpecifier)
      .filter(ts.isStringLiteralLike)
      .map((s) => s.text)
      .concat(requiredSpecifiers(sf));
    if (specifiers.some((spec) => resolveSource(f.path, spec, byPath)?.path === subjectPath)) out.push(f.path);
  }
  return out;
}

// #1357: the stubbed child's native terminal receipt. Before this, the runner returned a bare
// boolean (`true` only on exit 0), so a child killed by a signal, timed out, or cut off at the
// output limit collapsed into "the suite failed" — which stubSurvivalFindings reads as "the test
// caught the deletion". A SIGKILL mid-run then printed FULL deletion coverage having measured
// nothing (reproduced on #2215's acceptance review). Only `exited` is a completed test run.
export interface StubRunReceipt {
  state: CommandTerminalState;
  exitCode: number | null;
  signal: string | null;
  errorCode?: string;
  // The first line that names an error and the last few lines of each stream the child wrote to — the client-legible
  // "what did it say".
  stderrTail?: string;
  stdoutTail?: string;
}

// survived = the covering suite completed AND passed with the body deleted (the M8-01 verdict);
// caught = it completed and failed (the deletion was noticed); interrupted = it never finished,
// which proves nothing either way and must not be counted on either side.
// GitLab #3316: unresolved = it passed, but may have run the original code through a link to source the copy left out.
type StubRunVerdict = "survived" | "caught" | "interrupted" | "unresolved";

export function stubRunVerdict(receipt: StubRunReceipt): StubRunVerdict {
  if (receipt.state !== "exited" || receipt.exitCode === null) return "interrupted";
  return receipt.exitCode === 0 ? "survived" : "caught";
}

// GitLab #3331: node:test prints its closing summary last, so the line that names the cause is above the last four.
const ERROR_LINE = /\b(?:[A-Z][A-Za-z]*)?Error(?::| \[)|\bERR_[A-Z_]+|\bCannot find (?:module|package)\b|\bMODULE_NOT_FOUND\b/;

export const STDOUT_NOT_QUOTED = "(the suite wrote to stdout, but the end of it is not quoted: a line too long to quote, or part of a key block)";

/**
 * 239-S1-1: the text of the window read from the end of a suite's stdout file. `cutAtStart`: the window does not start at
 * the file's first byte, so its first line is a fragment whose credential label, or the start of a held value, may be
 * before the cut where no redactor can find it. That fragment is dropped, and so are the lines of a key block whose
 * BEGIN line is before the cut, through its END line. 239-R2-4: when nothing is left, a fixed sentence says output
 * existed, so the receipt never reads as "no output" for a suite that printed.
 */
export function stdoutWindowText(window: Buffer, cutAtStart: boolean): string {
  const text = window.toString("utf8");
  if (!cutAtStart) return text;
  const firstBreak = text.indexOf("\n");
  let rest = firstBreak < 0 ? "" : text.slice(firstBreak + 1);
  const end = rest.indexOf("-----END ");
  const begin = rest.indexOf("-----BEGIN ");
  if (end >= 0 && (begin < 0 || end < begin)) {
    const afterEnd = rest.indexOf("\n", end);
    rest = afterEnd < 0 ? "" : rest.slice(afterEnd + 1);
  }
  return rest.trim() ? rest : STDOUT_NOT_QUOTED;
}

// Classifies a spawnSync result the way the Stryker rung classifies its child (src/cli/mutation-scan.ts):
// an error code names the parent-side interruption; otherwise a numeric status is a completed run
// and a signal is not.
export function stubRunReceipt(child: { status: number | null; signal: string | null; error?: NodeJS.ErrnoException; stderr?: string | Buffer | null; stdout?: string | Buffer | null }): StubRunReceipt {
  const errorCode = child.error?.code;
  // #1357 review: redacted here, before the tail reaches the receipt, the CLI artifact or the M8
  // note — the same redactor as the Stryker rung's diagnostics. Redacted while still newline-joined
  // so a credential label and its value on adjacent lines are still recognised as a pair.
  // 239-S1-1, 239-S2-1: the whole text goes through the full redactor first and is cut second, so a credential whose
  // label is above the last four lines or before the length cap, a quoted or assigned value among them, and a key block
  // longer than four lines are found whole. redactSecretsThen is not used: it reads quoted values after its cut, which
  // is safe only for a cut that keeps the start of the text.
  const tailOf = (text: string | Buffer | null | undefined): string => {
    const raw = text?.toString() ?? "";
    if (!raw.trim()) return "";
    const lines = redactSecrets(raw, heldCredentials()).trim().split("\n").filter(Boolean);
    const named = lines.slice(0, -4).find((line) => ERROR_LINE.test(line))?.slice(0, 1_024);
    const last = lines.slice(-4).join("\n").slice(named === undefined ? -4_096 : named.length + 1 - 4_096);
    return [...(named === undefined ? [] : [named]), ...last.split("\n")].join(" | ");
  };
  const tail = tailOf(child.stderr);
  // GitLab #3307: node:test and npm report a failing suite on stdout. #3331: a warning on stderr does not hide it.
  const outTail = tailOf(child.stdout);
  const stderrTail = { ...(tail ? { stderrTail: tail } : {}), ...(outTail ? { stdoutTail: outTail } : {}) };
  if (errorCode === "ENOBUFS") return { state: "output-limit-exceeded", exitCode: null, signal: child.signal, errorCode, ...stderrTail };
  if (errorCode === "ETIMEDOUT") return { state: "timed-out", exitCode: null, signal: child.signal, errorCode, ...stderrTail };
  if (child.error) return { state: "spawn-failed", exitCode: null, signal: child.signal, ...(errorCode ? { errorCode } : {}), ...stderrTail };
  if (child.status !== null) return { state: "exited", exitCode: child.status, signal: null, ...stderrTail };
  if (child.signal) return { state: "signaled", exitCode: null, signal: child.signal, ...stderrTail };
  return { state: "unknown-exit", exitCode: null, signal: null, ...stderrTail };
}

interface StubCheckRun {
  file: string;
  exportName: string;
  line: number;
  coveringTests: string[];
  receipt: StubRunReceipt;
  verdict: StubRunVerdict;
  // GitLab #3316: the left-out member links a covering test can reach, on a run whose suite passed with the body deleted.
  unresolvedLinks?: string[];
  // true = the covering suite COMPLETED and still passed with the body deleted — the survival
  // verdict. Kept alongside `verdict` because retained artifacts and their readers key on it.
  suitePassed: boolean;
}

export type StubTestRunner = (stub: { file: string; exportName: string; stubbedText: string }, coveringTests: string[]) => StubRunReceipt;

// Every covered exported function is stubbed and re-run — a file with NO covering tests is
// skipped, not failed: "nothing covers this" is the mutation scan's NoCoverage / #224 signal,
// while this instrument's question is "the covering tests exist; do they notice deletion?".
// All runs are returned (not just survivals) so the caller can account for what was checked.
export function runStubCheck(files: SourceInput[], runTests: StubTestRunner, linksReachedBy: (tests: string[]) => string[] = () => []): StubCheckRun[] {
  const runs: StubCheckRun[] = [];
  const reached = new Map<string, string[]>();
  const linksOf = (tests: string[]): string[] => {
    const key = tests.join("\n");
    const links = reached.get(key) ?? linksReachedBy(tests);
    reached.set(key, links);
    return links;
  };
  for (const file of files) {
    if (!PARSEABLE.test(file.path) || isTestFile(file.path)) continue;
    const tests = coveringTests(file.path, files);
    if (tests.length === 0) continue;
    for (const v of stubExportedFunctions(file)) {
      const receipt = runTests({ file: file.path, exportName: v.exportName, stubbedText: v.stubbedText }, tests);
      const completed = stubRunVerdict(receipt);
      const links = completed === "survived" ? linksOf(tests) : [];
      const verdict = links.length ? "unresolved" : completed;
      runs.push({ file: file.path, exportName: v.exportName, line: v.line, coveringTests: tests, receipt, verdict, suitePassed: verdict === "survived", ...(links.length ? { unresolvedLinks: links } : {}) });
    }
  }
  return runs;
}

function describeReceipt(receipt: StubRunReceipt): string {
  return [
    `state ${receipt.state}`,
    `exit ${receipt.exitCode ?? "null"}`,
    `signal ${receipt.signal ?? "null"}`,
    ...(receipt.errorCode ? [`error ${receipt.errorCode}`] : []),
    ...(receipt.stderrTail ? [`stderr: ${receipt.stderrTail}`] : []),
    ...(receipt.stdoutTail ? [`stdout: ${receipt.stdoutTail}`] : []),
  ].join(", ");
}

// #1357: the stub-check tier's not-assessed record for interrupted children. The baseline phase
// (`phase: "baseline"`) voids the whole measurement, exactly like a baseline that completed red
// (#1067, stubCheckBaselineModuleRecord) — but the wording must not claim the suite FAILED when it
// never finished. The stubbed phase keeps the completed runs' verdicts and names the ones that
// prove nothing. Undefined when every stubbed run completed.
export function stubCheckInterruptedModuleRecord(
  input: { phase: "baseline"; receipt: StubRunReceipt; testCmd: string } | { phase: "stubbed"; runs: StubCheckRun[]; testCmd: string },
): { status: "partial"; note: string } | undefined {
  const provenance = `[MEASURED from the test child's native exit receipt (state/exit/signal) under \`${input.testCmd}\`; falsifier: re-run \`pnpm mutation-scan <target> --stub-check --test-cmd "${input.testCmd}"\` and observe every run end in state \`exited\` with a numeric status — then this record is not emitted.]`;
  if (input.phase === "baseline") {
    return {
      status: "partial",
      note: `M8 stub-check did not run: the target suite's UNMUTATED baseline under \`${input.testCmd}\` was INTERRUPTED (${describeReceipt(input.receipt)}) — it neither passed nor failed, so no deletion-survival result is reported. ${provenance}`,
    };
  }
  const interrupted = input.runs.filter((r) => r.verdict === "interrupted");
  if (interrupted.length === 0) return undefined;
  const caught = input.runs.filter((r) => r.verdict === "caught").length;
  const survived = input.runs.filter((r) => r.verdict === "survived").length;
  const named = interrupted.slice(0, 5).map((r) => `\`${r.exportName}\` (${r.file}:${r.line}: ${describeReceipt(r.receipt)})`).join("; ");
  const more = interrupted.length > 5 ? `; +${interrupted.length - 5} more` : "";
  return {
    status: "partial",
    note: `M8 stub-check is PARTIAL: ${interrupted.length} of ${input.runs.length} stubbed run(s) did not complete — the test child was interrupted instead of finishing: ${named}${more}. An interrupted run proves nothing about whether the covering tests would have caught the deletion, so these are reported as not assessed, NOT as caught. Of the completed runs, ${caught} failed their covering tests (deletion caught) and ${survived} still passed (M8-01 findings). ${provenance}`,
  };
}

// GitLab #3316: M8's partial record for runs that passed but are not findings. Undefined when there are none.
export function stubCheckUnresolvedModuleRecord(runs: StubCheckRun[], testCmd: string): { status: "partial"; note: string } | undefined {
  const unresolved = runs.filter((r) => r.verdict === "unresolved");
  if (unresolved.length === 0) return undefined;
  const named = unresolved.slice(0, 5).map((r) => `\`${r.exportName}\` (${encodedTargetPath(r.file)}:${r.line})`).join("; ");
  const more = unresolved.length > 5 ? `; +${unresolved.length - 5} more` : "";
  const links = encodedNames([...new Set(unresolved.flatMap((r) => r.unresolvedLinks ?? []))]);
  return {
    status: "partial",
    note: `M8 stub-check is PARTIAL: ${unresolved.length} of ${runs.length} stubbed run(s) passed their covering tests and are reported as unresolved, not as M8-01 findings: ${named}${more}. The disposable copy leaves out the source a workspace member's node_modules link leads to (${links}), and Harvey could not rule out from the test command and the covering tests' imports that the suite reached it, so it may have run the original code in place of the stub. [MEASURED that the copy leaves the linked source out; reach is not measured: a run is counted as unable to reach it only when the test command and every import followed from its covering tests are of a form Harvey reads in full; falsifier: point the link at source the copy holds, or remove it, re-run \`pnpm mutation-scan <target> --stub-check --test-cmd "${testCmd}"\` and observe no run reported unresolved.]`,
  };
}

// GitLab #3316: "not reached" has to be proven. Everything below is what Harvey reads in full; any other command, runner
// file, import or way of loading counts every left-out link as reached.
const RUNNERS: Record<string, { args: Set<string>; settings?: RegExp; manifestKeys: string[] }> = {
  node: { args: new Set(["--test"]), manifestKeys: [] },
  vitest: { args: new Set(["run", "--run", "--silent", "--passWithNoTests"]), settings: /(^|\/)(vite|vitest)\.(config|workspace)\b|(^|\/)__mocks__\//, manifestKeys: [] },
  jest: { args: new Set(["--ci", "--silent", "--runInBand", "--passWithNoTests"]), settings: /(^|\/)(jest\.(config|preset|setup)|jest-preset\.|babel\.config\.|\.babelrc)|(^|\/)__mocks__\//, manifestKeys: ["jest", "babel"] },
  mocha: { args: new Set(["--exit"]), settings: /(^|\/)\.mocharc/, manifestKeys: ["mocha"] },
};
const SAFE_BUILTIN = /^(?:node:)?(?:assert|assert\/strict|test|path|util|events|url|os|buffer|crypto|querystring|string_decoder|timers|stream|fs|fs\/promises)$/;
const SAFE_PACKAGES = new Set(["vitest", "@jest/globals", "chai"]);
// An import of one of these is data.
const ASSET = /\.(?:json|css|s[ac]ss|less|svg|png|jpe?g|gif|webp|txt|md)$/i;
const SOURCE_SUFFIXES = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"];
const MOCK_LOADS = new Set(["mock", "doMock", "unmock", "importActual", "importMock", "requireActual", "requireMock"]);
const MOCK_ONLY = new Set(["fn", "spyOn", "mocked", "clearAllMocks", "resetAllMocks", "restoreAllMocks", "useFakeTimers", "useRealTimers", "advanceTimersByTime"]);
const PROCESS_DATA = new Set(["env", "argv", "cwd", "platform", "nextTick"]);

interface ReachProject {
  // The test command's words, the program first, and the root manifest, whose script an npm command runs.
  testCommand: string[];
  manifest: Record<string, unknown> | undefined;
  // Every file of the target outside node_modules, by its path from the root.
  paths: string[];
  // Whether the package of this name, as resolved from this folder, is an installed third-party package.
  thirdParty: (fromFolder: string, packageName: string) => boolean;
}

/** The runner the test command is proven to start and nothing else, with the settings files of that runner absent. */
function provenRunner(project: ReachProject): boolean {
  let words = project.testCommand;
  const managed = /^(?:npm|pnpm|yarn)$/.test(words[0] ?? "");
  if (managed) {
    const [, verb, ...rest] = words;
    const script = verb === "run" ? rest.shift() : verb === "test" || verb === "t" ? "test" : undefined;
    const scripts = (project.manifest?.scripts ?? {}) as Record<string, unknown>;
    const body = script === undefined ? undefined : scripts[script];
    if (typeof body !== "string" || scripts[`pre${script}`] !== undefined || scripts[`post${script}`] !== undefined || rest.join(" ").replace(/^--$/, "")) return false;
    words = body.trim().split(/\s+/);
  }
  const [program = "", ...args] = words;
  const runner = Object.hasOwn(RUNNERS, program) ? RUNNERS[program] : undefined;
  if (!runner || !args.every((arg) => runner.args.has(arg))) return false;
  if (runner.manifestKeys.some((key) => project.manifest?.[key] !== undefined)) return false;
  // npm reads node options from .npmrc.
  return !project.paths.some((path) => runner.settings?.test(path) || (managed && /(^|\/)\.npmrc$/.test(path)));
}

/** Whether every file the tests load is read, and no load in them is of a form that is not followed. */
function loadsOnlyReadCode(tests: string[], files: SourceInput[], project: ReachProject): boolean {
  const byPath: ReadonlyMap<string, SourceInput> = new Map(files.filter((f) => PARSEABLE.test(f.path)).map((f) => [f.path, f]));
  const manifests = new Set(project.paths.filter((path) => posix.basename(path) === "package.json").map((path) => posix.dirname(path)));
  const queue = [...tests];
  const seen = new Set<string>();
  let proven = true;
  const follow = (from: string, specifier: string): void => {
    if (isBuiltin(specifier)) {
      proven &&= SAFE_BUILTIN.test(specifier);
      return;
    }
    if (!/^\.\.?(?:\/|$)/.test(specifier)) {
      const packageName = specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join("/");
      proven &&= SAFE_PACKAGES.has(packageName) && project.thirdParty(posix.dirname(from), packageName);
      return;
    }
    const base = posix.join(posix.dirname(from), specifier).replace(/\/$/, "");
    const typed = base.replace(/\.([cm]?)js(x?)$/, ".$1ts$2");
    const candidates = [base, typed, ...SOURCE_SUFFIXES.flatMap((suffix) => [`${base}${suffix}`, posix.join(base, `index${suffix}`)])];
    const hits = [...new Set(candidates)].filter((path) => byPath.has(path));
    // A folder with its own manifest can name any file as its entry.
    if (specifier.split("/").includes("node_modules") || manifests.has(base) || (hits.length === 0 && !ASSET.test(specifier))) proven = false;
    queue.push(...hits);
  };
  const literal = (from: string, argument: ts.Node | undefined): void => {
    if (argument && ts.isStringLiteralLike(argument)) follow(from, argument.text);
    else proven = false;
  };
  const visit = (from: string, node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) literal(from, node.moduleSpecifier);
    if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) literal(from, node.moduleReference.expression);
    if (ts.isImportSpecifier(node) && node.propertyName && /^(?:vi|jest)$/.test(node.propertyName.text)) proven = false;
    if (ts.isMetaProperty(node)) proven = false;
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) literal(from, node.arguments[0]);
    if (ts.isIdentifier(node)) {
      const parent = node.parent;
      const member = ts.isPropertyAccessExpression(parent) && parent.expression === node ? parent : undefined;
      // node:test's `run` starts files in processes of their own.
      if (node.text === "run" && (ts.isImportSpecifier(parent) || ts.isBindingElement(parent) || ts.isPropertyAccessExpression(parent)) && /["'](?:node:)?test["']/.test(node.getSourceFile().text)) proven = false;
      const call = (callee: ts.Node): ts.CallExpression | undefined => ts.isCallExpression(callee.parent) && callee.parent.expression === callee ? callee.parent : undefined;
      if (node.text === "require") {
        const load = call(node) ?? (member?.name.text === "resolve" ? call(member) : undefined);
        literal(from, load?.arguments[0]);
      } else if (node.text === "vi" || node.text === "jest") {
        if (member && MOCK_LOADS.has(member.name.text)) literal(from, call(member)?.arguments[0]);
        else if (!(member && MOCK_ONLY.has(member.name.text)) && !ts.isImportSpecifier(parent)) proven = false;
      } else if (node.text === "module") proven &&= member?.name.text === "exports";
      else if (node.text === "process") proven &&= member !== undefined && PROCESS_DATA.has(member.name.text);
      else if (/^(?:eval|Function|global|globalThis)$/.test(node.text)) proven = false;
    }
    ts.forEachChild(node, (child) => visit(from, child));
  };
  for (let path = queue.pop(); proven && path !== undefined; path = queue.pop()) {
    if (seen.has(path)) continue;
    seen.add(path);
    const file = byPath.get(path);
    if (!file || /@(?:jest|vitest)-environment/.test(file.text)) return false;
    visit(path, parse(file.path, file.text));
  }
  return proven;
}

/**
 * GitLab #3316: which of `links` (workspace members' node_modules links to source the copy leaves out) a run of `tests`
 * may reach. None only when that is proven from the test command, the runner's settings and every import followed from
 * the tests; otherwise all of them.
 */
export function linksReachedByTests(tests: string[], files: SourceInput[], links: string[], project: ReachProject): string[] {
  return provenRunner(project) && loadsOnlyReadCode(tests, files, project) ? [] : links;
}

// GitLab #3316: M8-01 is published beside a left-out link on a reading of the source, and the record says so.
export function stubCheckReachLimitModuleRecord(runs: StubCheckRun[], links: string[]): { status: "partial"; note: string } | undefined {
  const survived = runs.filter((r) => r.verdict === "survived").length;
  if (survived === 0 || links.length === 0) return undefined;
  return {
    status: "partial",
    note: `M8 stub-check reports ${survived} M8-01 finding(s) although the disposable copy leaves out the source of ${links.length} workspace member link(s) (${encodedNames(links)}). The suite was judged unable to reach them by reading the test command and the covering tests' imports, not by watching what it loaded: a setting or loader outside what that reading covers, for example a bundler alias or a loader set in the environment, could have run the original code in place of the stub. [MEASURED that the copy leaves the linked source out; reach is read from source, not measured; falsifier: point the links at source the copy holds, or remove them, re-run the stub check and observe the same M8-01 findings.]`,
  };
}

// Distinct taxonomy/id family from a genuine Stryker survived-mutant (M8-00 is #224's
// no-suite finding): M8-01-* marks a dynamically PROVEN deletion survival.
export function stubSurvivalFindings(runs: StubCheckRun[]): Finding[] {
  let n = 0;
  return runs
    .filter((r) => r.verdict === "survived")
    .map((r) => ({
      id: `M8-01-${String(++n).padStart(2, "0")}`,
      status: "Open",
      category: "Test quality",
      title: `Covering tests pass with \`${r.exportName}\` deleted`,
      severity: "Medium" as const,
      confidence: "Confirmed" as const,
      taxonomy: "M8 — Survives implementation deletion",
      location: `${r.file}:${r.line}`,
      evidence: `With \`${r.exportName}\`'s body replaced by \`return undefined\`, its covering test file(s) — ${r.coveringTests.join(", ")} — still passed. Executed, not inferred.`,
      impact: "The most extreme form of false test confidence: the function's entire behavior can vanish and the suite stays green, so no regression in it will ever be caught.",
      fix: "Assert on the function's observable output/effects in the covering tests; confirm the fix by re-running the stub check (and Stryker, where configured).",
      value: 4,
      ease: 3,
      safety: 5,
    }));
}
