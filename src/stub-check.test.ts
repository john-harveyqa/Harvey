import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { coveringTests, runStubCheck, STDOUT_NOT_QUOTED, stdoutWindowText, stubCheckInterruptedModuleRecord, stubExportedFunctions, stubRunReceipt, stubRunVerdict, stubSurvivalFindings, type StubRunReceipt, type StubTestRunner } from "./stub-check.js";
import type { SourceInput } from "./detectors/common.js";

// A COMPLETED child run: the only receipt shape that carries a verdict (#1357).
const exited = (exitCode: number): StubRunReceipt => ({ state: "exited", exitCode, signal: null });
const completed = (survived: boolean): StubRunReceipt => exited(survived ? 0 : 1);

const calc: SourceInput = {
  path: "src/calc.ts",
  text: `export function add(a: number, b: number): number {
  return a + b;
}

function helper(x: number): number {
  return x * 2;
}

export const double = (x: number): number => helper(x);

export const triple = (x: number): number => {
  return x * 3;
};

export declare function typed(): void;

export const LIMIT = 100;
`,
};

describe("stubExportedFunctions", () => {
  const variants = stubExportedFunctions(calc);

  it("stubs every exported function shape (declaration, concise arrow, block arrow) and nothing else", () => {
    // helper (not exported), typed (no body), LIMIT (not a function) are all skipped.
    expect(variants.map((v) => v.exportName)).toEqual(["add", "double", "triple"]);
  });

  it("replaces ONLY the named export's body, leaving the rest of the file byte-identical", () => {
    const add = variants.find((v) => v.exportName === "add")!;
    expect(add.stubbedText).toContain("export function add(a: number, b: number): number { return undefined; }");
    expect(add.stubbedText).not.toContain("return a + b");
    expect(add.stubbedText).toContain("return x * 2"); // helper untouched
    expect(add.stubbedText).toContain("=> helper(x)"); // double untouched
  });

  it("replaces a concise arrow body with (undefined)", () => {
    const dbl = variants.find((v) => v.exportName === "double")!;
    expect(dbl.stubbedText).toContain("export const double = (x: number): number => (undefined);");
    expect(dbl.stubbedText).toContain("return a + b"); // add untouched
  });
});

describe("coveringTests", () => {
  const files: SourceInput[] = [
    calc,
    { path: "src/calc.test.ts", text: `import { add } from "./calc.js";` },
    { path: "tests/calc-int.spec.ts", text: `import { double } from "../src/calc.js";` },
    { path: "src/other.test.ts", text: `import { other } from "./other.js";` },
  ];

  it("finds the co-located basename test AND an import-resolved test elsewhere, not unrelated tests", () => {
    expect(coveringTests("src/calc.ts", files)).toEqual(["src/calc.test.ts", "tests/calc-int.spec.ts"]);
  });
});

describe("runStubCheck / stubSurvivalFindings", () => {
  const files: SourceInput[] = [calc, { path: "src/calc.test.ts", text: `import { add } from "./calc.js";` }, { path: "src/uncovered.ts", text: "export function lonely(): number {\n  return 1;\n}\n" }];

  it("re-runs the covering suite once per stubbed export and skips files with no covering tests", () => {
    const seen: string[] = [];
    const runner: StubTestRunner = (stub, tests) => {
      seen.push(stub.exportName);
      expect(stub.stubbedText).not.toBe(calc.text); // the runner must receive the STUB, not the original
      expect(tests).toEqual(["src/calc.test.ts"]);
      return completed(stub.exportName === "add");
    };
    const runs = runStubCheck(files, runner);
    expect(seen).toEqual(["add", "double", "triple"]);
    expect(runs.filter((r) => r.file === "src/uncovered.ts")).toHaveLength(0); // NoCoverage territory, not survival
    expect(runs.map((r) => [r.exportName, r.suitePassed])).toEqual([
      ["add", true],
      ["double", false],
      ["triple", false],
    ]);
  });

  it("emits a Confirmed M8-01-* finding per survival, distinct from Stryker/M8-00 output", () => {
    const runs = runStubCheck(files, (stub) => completed(stub.exportName === "add"));
    const findings = stubSurvivalFindings(runs);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      id: "M8-01-01",
      taxonomy: "M8 — Survives implementation deletion",
      category: "Test quality",
      severity: "Medium",
      confidence: "Confirmed",
      location: "src/calc.ts:1",
    });
    expect(findings[0]?.evidence).toContain("src/calc.test.ts");
  });
});

// #1357: a stubbed child killed by a signal, timed out, or cut off at the output limit never
// finished its run, so it proves nothing about deletion coverage. Before this it read as
// "failed" and therefore as "the deletion was caught".
describe("interrupted stubbed runs are not caught deletions (#1357)", () => {
  const files: SourceInput[] = [calc, { path: "src/calc.test.ts", text: `import { add } from "./calc.js";` }];
  const signaled: StubRunReceipt = { state: "signaled", exitCode: null, signal: "SIGKILL", stderrTail: "RUNS src/calc.test.ts | collected 3 tests" };

  it("classifies the receipt: only a completed child carries a verdict", () => {
    expect(stubRunVerdict(exited(0))).toBe("survived");
    expect(stubRunVerdict(exited(1))).toBe("caught");
    expect(stubRunVerdict(exited(17))).toBe("caught");
    expect(stubRunVerdict(signaled)).toBe("interrupted");
    expect(stubRunVerdict({ state: "timed-out", exitCode: null, signal: "SIGTERM", errorCode: "ETIMEDOUT" })).toBe("interrupted");
    expect(stubRunVerdict({ state: "output-limit-exceeded", exitCode: null, signal: null, errorCode: "ENOBUFS" })).toBe("interrupted");
    expect(stubRunVerdict({ state: "spawn-failed", exitCode: null, signal: null, errorCode: "ENOENT" })).toBe("interrupted");
  });

  it("builds the receipt from a spawnSync result the way the Stryker rung does, keeping the stderr tail", () => {
    expect(stubRunReceipt({ status: 1, signal: null, stderr: "a\nb\nc\nd\ne\n" })).toEqual({ state: "exited", exitCode: 1, signal: null, stderrTail: "b | c | d | e" });
    // GitLab #3307: a runner that reports its failure on stdout (node:test, npm) leaves stderr empty; stdout is the fallback, never both.
    expect(stubRunReceipt({ status: 1, signal: null, stderr: "", stdout: "x\nnot ok 1\n" })).toEqual({ state: "exited", exitCode: 1, signal: null, stdoutTail: "x | not ok 1" });
    expect(stubRunReceipt({ status: 1, signal: null, stderr: "boom\n", stdout: "chatter\n" })).toEqual({ state: "exited", exitCode: 1, signal: null, stderrTail: "boom" });
    expect(stubRunReceipt({ status: null, signal: "SIGKILL", stderr: "" })).toEqual({ state: "signaled", exitCode: null, signal: "SIGKILL" });
    expect(stubRunReceipt({ status: null, signal: "SIGTERM", error: Object.assign(new Error("t"), { code: "ETIMEDOUT" }) })).toMatchObject({ state: "timed-out", errorCode: "ETIMEDOUT", signal: "SIGTERM" });
    expect(stubRunReceipt({ status: 0, signal: null, error: Object.assign(new Error("b"), { code: "ENOBUFS" }) })).toMatchObject({ state: "output-limit-exceeded", exitCode: null });
    expect(stubRunReceipt({ status: null, signal: null, error: Object.assign(new Error("x"), { code: "ENOENT" }) })).toMatchObject({ state: "spawn-failed", errorCode: "ENOENT" });
  });

  // #1357 review: the tail reaches the persisted receipt and the client-rendered M8 note, so a
  // credential the target's tests print must be redacted here, by the Stryker rung's redactor.
  it("redacts secret-shaped values from the stderr tail before it enters the receipt, keeping the diagnostic", () => {
    const token = "gh" + "p_" + "Q7".repeat(12);
    const labelled = "s3cr3t" + "Value99";
    const receipt = stubRunReceipt({ status: 1, signal: null, stderr: `FAIL src/api.test.ts > fetches\nAuthorization: Bearer ${token}\npassword:\n${labelled}\n` });
    expect(receipt.stderrTail).not.toContain(token);
    expect(receipt.stderrTail).not.toContain(labelled);
    expect(receipt.stderrTail).toContain("FAIL src/api.test.ts > fetches");
    expect(receipt.stderrTail).toBe("FAIL src/api.test.ts > fetches | Authorization: Bearer [REDACTED] | password: | [REDACTED]");
  });

  // 239-S1-1: the cut to the last four lines used to come first, so a label above the cut left its value unhidden and a
  // key block longer than four lines printed its body.
  it("redacts the whole output before cutting it to its last lines", () => {
    const labelled = "s3cr3t" + "Value99";
    const fifthLast = stubRunReceipt({ status: 1, signal: null, stderr: `password:\n${labelled}\na\nb\nc\n` });
    expect(fifthLast.stderrTail).not.toContain(labelled);
    expect(fifthLast.stderrTail).toMatch(/ \| a \| b \| c$/);
    const body = Array.from({ length: 6 }, (_, i) => `MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${i}abcdefghijklmnopqrstuvwxyzABCDEF`);
    const key = ["-----BEGIN " + "PRIVATE KEY-----", ...body, "-----END " + "PRIVATE KEY-----"].join("\n");
    const block = stubRunReceipt({ status: 1, signal: null, stderr: "", stdout: `failing\n${key}\n` });
    for (const line of body) expect(block.stdoutTail).not.toContain(line);
  });

  // 239-S2-1: a cut that keeps the END of the text removes a label and keeps its value, so every rule, the quoted and
  // assigned value rules among them, must have read the whole text before the cut.
  it("hides a quoted or assigned value whose label the length cap or the four-line cut removes", () => {
    const words = "correct horse" + " battery staple";
    const token = "Zx9" + "Kq7Lm2Pw4Rt6Vb8Nc1";
    for (const line of [`{"password": "${words}"}`, `DB_PASS=${token}`, `passphrase: '${token}'`]) {
      for (let pad = 4_050; pad < 4_100; pad += 7) {
        const tail = stubRunReceipt({ status: 1, signal: null, stderr: `${line}${"x".repeat(pad)}\n` }).stderrTail ?? "";
        for (const part of [...words.split(" "), token]) expect(tail).not.toContain(part);
      }
    }
    const nextLine = stubRunReceipt({ status: 1, signal: null, stderr: "", stdout: `password:\n"${words}"\na\nb\nc\n` });
    expect(nextLine.stdoutTail).not.toContain("battery");
  });

  it("drops what a stdout window cut at its start cannot be trusted to show", () => {
    expect(stdoutWindowText(Buffer.from("whole\nlines\n"), false)).toBe("whole\nlines\n");
    expect(stdoutWindowText(Buffer.from("ue-of-a-token\nnot ok 1\n"), true)).toBe("not ok 1\n");
    expect(stdoutWindowText(Buffer.from("one-long-line-with-no-break"), true)).toBe(STDOUT_NOT_QUOTED);
    expect(stdoutWindowText(Buffer.from("one-long-line-ending-in-a-break\n"), true)).toBe(STDOUT_NOT_QUOTED);
    expect(stdoutWindowText(Buffer.from("keybody\n-----END " + "PRIVATE KEY-----\n"), true)).toBe(STDOUT_NOT_QUOTED);
    expect(stdoutWindowText(Buffer.from("frag\nkeybody1\nkeybody2\n-----END " + "PRIVATE KEY-----\nnot ok 2\n"), true)).toBe("not ok 2\n");
    expect(stdoutWindowText(Buffer.from("frag\n-----BEGIN X-----\nb\n-----END X-----\nok\n"), true)).toBe("-----BEGIN X-----\nb\n-----END X-----\nok\n");
  });

  it("an interrupted run is neither a survival nor a catch, and emits no finding", () => {
    const runs = runStubCheck(files, (stub) => (stub.exportName === "double" ? signaled : completed(stub.exportName === "add")));
    expect(runs.map((r) => [r.exportName, r.verdict, r.suitePassed])).toEqual([
      ["add", "survived", true],
      ["double", "interrupted", false],
      ["triple", "caught", false],
    ]);
    expect(runs[1]?.receipt).toEqual(signaled);
    expect(stubSurvivalFindings(runs).map((f) => f.title)).toEqual(["Covering tests pass with `add` deleted"]);
  });

  it("names the interrupted exports, their receipts, provenance and a falsifier in a partial record — and nothing when every run completed", () => {
    const runs = runStubCheck(files, (stub) => (stub.exportName === "double" ? signaled : completed(false)));
    const record = stubCheckInterruptedModuleRecord({ phase: "stubbed", runs, testCmd: "npm test --" });
    expect(record?.status).toBe("partial");
    expect(record?.note).toMatch(/1 of 3 stubbed run\(s\) did not complete/);
    expect(record?.note).toMatch(/`double` \(src\/calc\.ts:\d+: state signaled, exit null, signal SIGKILL, stderr: RUNS src\/calc\.test\.ts \| collected 3 tests\)/);
    expect(record?.note).toMatch(/NOT as caught/);
    expect(record?.note).toMatch(/2 failed their covering tests \(deletion caught\) and 0 still passed/);
    expect(record?.note).toMatch(/\[MEASURED from the test child's native exit receipt/);
    expect(record?.note).toMatch(/falsifier: re-run `pnpm mutation-scan <target> --stub-check --test-cmd "npm test --"`/);
    expect(stubCheckInterruptedModuleRecord({ phase: "stubbed", runs: runStubCheck(files, () => completed(false)), testCmd: "npm test --" })).toBeUndefined();
  });

  it("an interrupted BASELINE voids the measurement without claiming the suite failed", () => {
    const record = stubCheckInterruptedModuleRecord({ phase: "baseline", receipt: signaled, testCmd: "npm test --" });
    expect(record?.status).toBe("partial");
    expect(record?.note).toMatch(/UNMUTATED baseline under `npm test --` was INTERRUPTED \(state signaled, exit null, signal SIGKILL/);
    expect(record?.note).toMatch(/neither passed nor failed/);
    expect(record?.note).not.toMatch(/FAILED/);
    expect(record?.note).toMatch(/falsifier:/);
  });
});

// --- executed calibration proof (#373 acceptance) ------------------------------------
// The planted pair (audit-log.ts / audit-log.deletion-surviving.test.ts) is proven to survive
// deletion by actually EXECUTING the covering test against the real and stubbed source —
// transpiled with the repo's own TypeScript and run under a minimal describe/it/expect shim —
// not by asserting the answer from the fixture's comments. discount.tautological.test.ts is
// the executed contrast: weak (Stryker leaves survivors on it) but NOT deletion-surviving,
// because its single assertion does check a return value.

const FIXTURES = fileURLToPath(new URL("../targets/calibration/test-quality/", import.meta.url));

function load(name: string): SourceInput {
  return { path: name, text: readFileSync(`${FIXTURES}${name}`, "utf8") };
}

function execModule(source: string, requireShim: (spec: string) => unknown): Record<string, unknown> {
  const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const mod = { exports: {} as Record<string, unknown> };
  new Function("require", "module", "exports", js)(requireShim, mod, mod.exports);
  return mod.exports;
}

function runSuite(testSource: string, subjectExports: Record<string, unknown>): { passed: number; failed: number } {
  const counts = { passed: 0, failed: 0 };
  const shim = {
    describe: (_name: string, fn: () => void) => fn(),
    it: (_name: string, fn: () => unknown) => {
      try {
        fn();
        counts.passed++;
      } catch {
        counts.failed++;
      }
    },
    expect: (actual: unknown) => ({
      toBe(expected: unknown) {
        if (actual !== expected) throw new Error(`expected ${String(actual)} to be ${String(expected)}`);
      },
    }),
  };
  execModule(testSource, (spec) => {
    if (spec === "vitest") return shim;
    return subjectExports;
  });
  return counts;
}

describe("M8-P-DELETION-SURVIVING calibration pair (executed, not recorded)", () => {
  const auditLog = load("audit-log.ts");
  const auditLogTest = load("audit-log.deletion-surviving.test.ts");
  const discount = load("discount.ts");
  const discountTest = load("discount.tautological.test.ts");

  it("the planted test passes against the real implementation (it is a live, green test)", () => {
    expect(runSuite(auditLogTest.text, execModule(auditLog.text, () => ({})))).toEqual({ passed: 1, failed: 0 });
  });

  it("the planted test STILL passes with logAuditEvent's body deleted — survival proven by execution", () => {
    const stub = stubExportedFunctions(auditLog).find((v) => v.exportName === "logAuditEvent")!;
    expect(runSuite(auditLogTest.text, execModule(stub.stubbedText, () => ({})))).toEqual({ passed: 1, failed: 0 });
  });

  it("contrast: discount's weak test does NOT survive deletion (weak per Stryker, but assertion-backed)", () => {
    expect(runSuite(discountTest.text, execModule(discount.text, () => ({})))).toEqual({ passed: 1, failed: 0 });
    const stub = stubExportedFunctions(discount).find((v) => v.exportName === "applyDiscount")!;
    expect(runSuite(discountTest.text, execModule(stub.stubbedText, () => ({})))).toEqual({ passed: 0, failed: 1 });
  });

  it("the full pipeline flags exactly logAuditEvent when the runner executes the suites for real", () => {
    const files = [auditLog, auditLogTest, discount, discountTest];
    const bySubject = new Map([
      [auditLog.path, auditLogTest],
      [discount.path, discountTest],
    ]);
    const runner: StubTestRunner = (stub) => {
      const test = bySubject.get(stub.file)!;
      return completed(runSuite(test.text, execModule(stub.stubbedText, () => ({}))).failed === 0);
    };
    const findings = stubSurvivalFindings(runStubCheck(files, runner));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toMatch(/^audit-log\.ts:\d+$/);
    expect(findings[0]?.title).toContain("logAuditEvent");
  });
});
