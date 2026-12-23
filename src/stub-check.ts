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

import { posix } from "node:path";
import ts from "typescript";
import type { Finding } from "./findings.js";
import type { CommandTerminalState } from "./producer-execution-receipt.js";
import { parse, type SourceInput } from "./detectors/common.js";
import { isTestFile, resolveModule } from "./detectors/test-intent.js";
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
  for (const stmt of sf.statements) {
    const exported = ts.canHaveModifiers(stmt) && ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    if (!exported) continue;
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      out.push({ exportName: stmt.name.text, line: lineOf(sf, stmt), stubbedText: splice(stmt.body.getStart(sf), stmt.body.end, "{ return undefined; }") });
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
        const init = decl.initializer;
        if (!ts.isArrowFunction(init) && !ts.isFunctionExpression(init)) continue;
        const replacement = ts.isBlock(init.body) ? "{ return undefined; }" : "(undefined)";
        out.push({ exportName: decl.name.text, line: lineOf(sf, decl), stubbedText: splice(init.body.getStart(sf), init.body.end, replacement) });
      }
    }
  }
  return out;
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
      .map((s) => s.text);
    if (specifiers.some((spec) => resolveModule(f.path, spec, byPath)?.path === subjectPath)) out.push(f.path);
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
  // Last few stderr lines, when the child wrote any — the client-legible "what did it say".
  stderrTail?: string;
  stdoutTail?: string;
}

// survived = the covering suite completed AND passed with the body deleted (the M8-01 verdict);
// caught = it completed and failed (the deletion was noticed); interrupted = it never finished,
// which proves nothing either way and must not be counted on either side.
type StubRunVerdict = "survived" | "caught" | "interrupted";

export function stubRunVerdict(receipt: StubRunReceipt): StubRunVerdict {
  if (receipt.state !== "exited" || receipt.exitCode === null) return "interrupted";
  return receipt.exitCode === 0 ? "survived" : "caught";
}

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
    return redactSecrets(raw, heldCredentials()).trim().split("\n").filter(Boolean).slice(-4).join("\n").slice(-4_096).split("\n").join(" | ");
  };
  const tail = tailOf(child.stderr);
  // GitLab #3307: node:test and npm report a failing suite on stdout, so a silent stderr left "no output".
  const outTail = tail ? "" : tailOf(child.stdout);
  const stderrTail = tail ? { stderrTail: tail } : outTail ? { stdoutTail: outTail } : {};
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
  // true = the covering suite COMPLETED and still passed with the body deleted — the survival
  // verdict. Kept alongside `verdict` because retained artifacts and their readers key on it.
  suitePassed: boolean;
}

export type StubTestRunner = (stub: { file: string; exportName: string; stubbedText: string }, coveringTests: string[]) => StubRunReceipt;

// Every covered exported function is stubbed and re-run — a file with NO covering tests is
// skipped, not failed: "nothing covers this" is the mutation scan's NoCoverage / #224 signal,
// while this instrument's question is "the covering tests exist; do they notice deletion?".
// All runs are returned (not just survivals) so the caller can account for what was checked.
export function runStubCheck(files: SourceInput[], runTests: StubTestRunner): StubCheckRun[] {
  const runs: StubCheckRun[] = [];
  for (const file of files) {
    if (!PARSEABLE.test(file.path) || isTestFile(file.path)) continue;
    const tests = coveringTests(file.path, files);
    if (tests.length === 0) continue;
    for (const v of stubExportedFunctions(file)) {
      const receipt = runTests({ file: file.path, exportName: v.exportName, stubbedText: v.stubbedText }, tests);
      const verdict = stubRunVerdict(receipt);
      runs.push({ file: file.path, exportName: v.exportName, line: v.line, coveringTests: tests, receipt, verdict, suitePassed: verdict === "survived" });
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
