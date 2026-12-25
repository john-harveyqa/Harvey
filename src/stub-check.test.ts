import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { coveringTests, linksReachedByTests, runStubCheck, STDOUT_NOT_QUOTED, stdoutWindowText, stubCheckInterruptedModuleRecord, stubCheckReachLimitModuleRecord, stubCheckUncheckedModuleRecord, stubCheckUnresolvedModuleRecord, stubExportedFunctions, stubRunReceipt, stubRunVerdict, stubSurvivalFindings, type StubRunReceipt, type StubTestRunner } from "./stub-check.js";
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
  const variants = stubExportedFunctions(calc).variants;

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

  it("re-runs the covering suite once per stubbed export and skips files with no covering tests", async () => {
    const seen: string[] = [];
    const runner: StubTestRunner = (stub, tests) => {
      seen.push(stub.exportName);
      expect(stub.stubbedText).not.toBe(calc.text); // the runner must receive the STUB, not the original
      expect(tests).toEqual(["src/calc.test.ts"]);
      return completed(stub.exportName === "add");
    };
    const runs = (await runStubCheck(files, runner)).runs;
    expect(seen).toEqual(["add", "double", "triple"]);
    expect(runs.filter((r) => r.file === "src/uncovered.ts")).toHaveLength(0); // NoCoverage territory, not survival
    expect(runs.map((r) => [r.exportName, r.suitePassed])).toEqual([
      ["add", true],
      ["double", false],
      ["triple", false],
    ]);
  });

  it("emits a Confirmed M8-01-* finding per survival, distinct from Stryker/M8-00 output", async () => {
    const runs = (await runStubCheck(files, (stub) => completed(stub.exportName === "add"))).runs;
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
    // GitLab #3307: a runner that reports its failure on stdout (node:test, npm) leaves stderr empty.
    expect(stubRunReceipt({ status: 1, signal: null, stderr: "", stdout: "x\nnot ok 1\n" })).toEqual({ state: "exited", exitCode: 1, signal: null, stdoutTail: "x | not ok 1" });
    expect(stubRunReceipt({ status: 1, signal: null, stderr: "boom\n", stdout: "chatter\n" })).toEqual({ state: "exited", exitCode: 1, signal: null, stderrTail: "boom", stdoutTail: "chatter" });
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

  it("an interrupted run is neither a survival nor a catch, and emits no finding", async () => {
    const runs = (await runStubCheck(files, (stub) => (stub.exportName === "double" ? signaled : completed(stub.exportName === "add")))).runs;
    expect(runs.map((r) => [r.exportName, r.verdict, r.suitePassed])).toEqual([
      ["add", "survived", true],
      ["double", "interrupted", false],
      ["triple", "caught", false],
    ]);
    expect(runs[1]?.receipt).toEqual(signaled);
    expect(stubSurvivalFindings(runs).map((f) => f.title)).toEqual(["Covering tests pass with `add` deleted"]);
  });

  it("names the interrupted exports, their receipts, provenance and a falsifier in a partial record — and nothing when every run completed", async () => {
    const runs = (await runStubCheck(files, (stub) => (stub.exportName === "double" ? signaled : completed(false)))).runs;
    const record = stubCheckInterruptedModuleRecord({ phase: "stubbed", runs, testCmd: "npm test --" });
    expect(record?.status).toBe("partial");
    expect(record?.note).toMatch(/1 of 3 stubbed run\(s\) did not complete/);
    expect(record?.note).toMatch(/`double` \(src\/calc\.ts:\d+: state signaled, exit null, signal SIGKILL, stderr: RUNS src\/calc\.test\.ts \| collected 3 tests\)/);
    expect(record?.note).toMatch(/NOT as caught/);
    expect(record?.note).toMatch(/2 failed their covering tests \(deletion caught\) and 0 still passed/);
    expect(record?.note).toMatch(/\[MEASURED from the test child's native exit receipt/);
    expect(record?.note).toMatch(/falsifier: re-run `pnpm mutation-scan <target> --stub-check --test-cmd "npm test --"`/);
    expect(stubCheckInterruptedModuleRecord({ phase: "stubbed", runs: (await runStubCheck(files, () => completed(false))).runs, testCmd: "npm test --" })).toBeUndefined();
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
    const stub = stubExportedFunctions(auditLog).variants.find((v) => v.exportName === "logAuditEvent")!;
    expect(runSuite(auditLogTest.text, execModule(stub.stubbedText, () => ({})))).toEqual({ passed: 1, failed: 0 });
  });

  it("contrast: discount's weak test does NOT survive deletion (weak per Stryker, but assertion-backed)", () => {
    expect(runSuite(discountTest.text, execModule(discount.text, () => ({})))).toEqual({ passed: 1, failed: 0 });
    const stub = stubExportedFunctions(discount).variants.find((v) => v.exportName === "applyDiscount")!;
    expect(runSuite(discountTest.text, execModule(stub.stubbedText, () => ({})))).toEqual({ passed: 0, failed: 1 });
  });

  it("the full pipeline flags exactly logAuditEvent when the runner executes the suites for real", async () => {
    const files = [auditLog, auditLogTest, discount, discountTest];
    const bySubject = new Map([
      [auditLog.path, auditLogTest],
      [discount.path, discountTest],
    ]);
    const runner: StubTestRunner = (stub) => {
      const test = bySubject.get(stub.file)!;
      return completed(runSuite(test.text, execModule(stub.stubbedText, () => ({}))).failed === 0);
    };
    const findings = stubSurvivalFindings((await runStubCheck(files, runner)).runs);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toMatch(/^audit-log\.ts:\d+$/);
    expect(findings[0]?.title).toContain("logAuditEvent");
  });
});

// GitLab #3331: the two measured shapes of a failed baseline whose cause the last four lines did not hold.
describe("a failed run's tail names its cause (#3331)", () => {
  it("keeps the error line node:test prints above its closing summary", () => {
    const stdout = ["node:internal/modules/cjs/loader:1228", "  throw err;", "Error: Cannot find module '../engine'", "    at Module._resolveFilename", "  code: 'MODULE_NOT_FOUND',", "✖ a.test.js", "ℹ tests 1", "ℹ suites 0", "ℹ pass 0", "✖ test failed"].join("\n");
    expect(stubRunReceipt({ status: 1, signal: null, stdout }).stdoutTail).toBe("Error: Cannot find module '../engine' | ℹ tests 1 | ℹ suites 0 | ℹ pass 0 | ✖ test failed");
  });

  it("keeps stdout's cause beside a warning on stderr", () => {
    const receipt = stubRunReceipt({ status: 1, signal: null, stderr: "(node:1) [DEP0040] DeprecationWarning: punycode\n", stdout: "TypeError: x is not a function\na\nb\nc\nd\n" });
    expect(receipt).toMatchObject({ stderrTail: "(node:1) [DEP0040] DeprecationWarning: punycode", stdoutTail: "TypeError: x is not a function | a | b | c | d" });
  });

  it("holds the size limit and the redaction with an error line added", () => {
    const token = `ghp_${"a1B2".repeat(9)}`;
    const tail = stubRunReceipt({ status: 1, signal: null, stderr: `Error: refused ${token} ${"x".repeat(5_000)}\n${"y".repeat(5_000)}\nb\nc\nd\ne\n` }).stderrTail!;
    expect(tail.startsWith("Error: refused ")).toBe(true);
    expect(tail).not.toContain(token);
    expect(tail.length).toBeLessThanOrEqual(4_096 + 16);
  });
});

// GitLab #3311.
describe("CommonJS subjects (#3311)", () => {
  const engine: SourceInput = {
    path: "src/engine.js",
    text: `function run(a) { return a; }
const stop = () => 1;
function hidden() { return 2; }
module.exports = { run, halt: stop, go: function () { return 3; }, async wait() { return 4; }, VERSION: "1" };
module.exports.later = (x) => x + 1;
module.exports.again = run;
`,
  };

  it("stubs what module.exports and exports.name hand out, each body once, and nothing private", () => {
    const variants = stubExportedFunctions(engine).variants;
    expect(variants.map((v) => v.exportName)).toEqual(["run", "halt", "go", "wait", "later"]);
    expect(variants[0]!.stubbedText).toContain("function run(a) { return undefined; }");
    expect(variants[4]!.stubbedText).toContain("exports.later = (x) => (undefined);");
    expect(stubExportedFunctions({ path: "one.cjs", text: "module.exports = function one() { return 1; };" }).variants.map((v) => v.exportName)).toEqual(["one"]);
    expect(stubExportedFunctions({ path: "chain.js", text: "function f() { return 1; }\nexports = module.exports = { f };" }).variants.map((v) => v.exportName)).toEqual(["f"]);
  });

  it("counts a __tests__ file as covering through its require path, at the top or inside a test", () => {
    const files: SourceInput[] = [
      engine,
      { path: "src/__tests__/top.js", text: `const { run } = require("../engine");` },
      { path: "src/__tests__/inside.js", text: `test("x", () => { require("../engine").run(1); });` },
      { path: "src/__tests__/other.js", text: `require("../other");` },
    ];
    expect(coveringTests("src/engine.js", files)).toEqual(["src/__tests__/top.js", "src/__tests__/inside.js"]);
    expect(coveringTests("lib/index.cjs", [{ path: "lib/index.cjs", text: "" }, { path: "__tests__/a.js", text: `require("../lib");` }])).toEqual(["__tests__/a.js"]);
  });
});

// GitLab #3316: which left-out member links count as reached.
describe("reach of a left-out member link (#3316)", () => {
  const link = "packages/web/node_modules/@repo/ui";
  const add: SourceInput = { path: "src/add.ts", text: `export const add = () => 1;` };
  // The root script is here so that a reading which follows a manager into its script would answer "not reached".
  const project = { testCommand: ["node", "--test"], manifest: { scripts: { test: "node --test" } }, paths: ["package.json", "src/add.ts", "src/add.test.ts"], thirdParty: (_: string, name: string) => name === "chai" || name === "proxyquire" };
  const reach = (test: string, over: Partial<typeof project> = {}, extra: SourceInput[] = []) =>
    linksReachedByTests(["src/add.test.ts"], [add, { path: "src/add.test.ts", text: test }, ...extra], [link], { ...project, ...over });

  it("is not reached when node is run directly and every import is of a form read in full", () => {
    const test = `import { expect } from "chai"; import assert from "node:assert"; import data from "./x.json"; const { add } = require("./add.js"); module.exports = process.env.X;`;
    expect(reach(test)).toEqual([]);
    expect(reach(test, { testCommand: ["node"] })).toEqual([]);
  });

  it.each([
    ["a package by name", `import "@repo/web";`],
    ["a package not on the read list", `import proxyquire from "proxyquire";`],
    ["a child process", `import { execSync } from "node:child_process";`],
    ["a computed require", `require(process.env.WHICH);`],
    ["require under another name", `const load = require; load("./add");`],
    ["module.require", `module.require("./add");`],
    ["node:test's run", `const { run } = require("node:test"); run({ files: ["x"] });`],
    ["an import-equals of a package", `import web = require("@repo/web");`],
    ["import.meta.glob", `const all = import.meta.glob("./*.ts");`],
    ["an alias path", `import "@/add";`],
    ["a relative import that is not read", `require("../packages/web/page");`],
    ["a path through node_modules", `require("../packages/web/node_modules/@repo/ui");`],
    ["an environment comment", `// @vitest-environment ./env.ts`],
  ])("is reached through %s", (_, test) => {
    expect(reach(test)).toEqual([link]);
  });

  it("is reached through a load in a file the test imports", () => {
    expect(reach(`require("./helper");`, {}, [{ path: "src/helper.ts", text: `require("@repo/web");` }])).toEqual([link]);
  });

  it.each([
    ["pnpm with a workspace settings file", ["pnpm", "test"], "pnpm-workspace.yaml"],
    ["yarn with an environment file", ["yarn", "test"], ".env.yarn"],
    ["mocha with its old options file", ["mocha"], "test/mocha.opts"],
    ["npm with no settings file", ["npm", "test", "--"], "package.json"],
    ["corepack", ["corepack", "pnpm", "test"], "package.json"],
    ["bun", ["bun", "test"], "bunfig.toml"],
    ["a runner that is not node", ["vitest", "run"], "package.json"],
    ["a preload flag", ["node", "--require=./boot", "--test"], "package.json"],
  ])("is reached under %s", (_, testCommand, settings) => {
    expect(reach(`const { add } = require("./add");`, { testCommand, paths: ["package.json", settings] })).toEqual([link]);
  });

  const files: SourceInput[] = [calc, { path: "src/calc.test.ts", text: `import { add } from "./calc.js";` }];

  it("reports a passing run that reaches a link as unresolved, never as an M8-01 finding, and keeps a failing one as caught", async () => {
    const runs = (await runStubCheck(files, (stub) => completed(stub.exportName !== "add"), () => [link])).runs;
    expect(runs.map((r) => `${r.exportName} ${r.verdict}`)).toEqual(["add caught", "double unresolved", "triple unresolved"]);
    expect(stubSurvivalFindings(runs)).toEqual([]);
    const record = stubCheckUnresolvedModuleRecord(runs, "npm test --")!;
    expect(record.status).toBe("partial");
    expect(record.note).toContain("2 of 3 stubbed run(s) passed their covering tests and are reported as unresolved");
    expect(record.note).toContain("packages/web/node_modules/%40repo/ui");
    expect(stubCheckUnresolvedModuleRecord((await runStubCheck(files, () => completed(true))).runs, "npm test --")).toBeUndefined();
  });

  it("states the limit of the reading beside any M8-01 published with a link left out", async () => {
    const runs = (await runStubCheck(files, () => completed(true))).runs;
    expect(stubCheckReachLimitModuleRecord(runs, [link])).toMatchObject({ status: "partial", note: expect.stringContaining("for example a loader set in the environment") });
    expect(stubCheckReachLimitModuleRecord(runs, [])).toBeUndefined();
    expect(stubCheckReachLimitModuleRecord((await runStubCheck(files, () => completed(false))).runs, [link])).toBeUndefined();
  });

  it("encodes client-chosen names in the records and names five links", async () => {
    const names = ["a\nb", "c\u001bd", "e f", "g", "h", "i"];
    const runs = (await runStubCheck(files, () => completed(true), () => names)).runs;
    const notes = [stubCheckUnresolvedModuleRecord(runs, "npm test --")!.note, stubCheckReachLimitModuleRecord((await runStubCheck(files, () => completed(true))).runs, names)!.note];
    for (const note of notes) {
      expect(note).toContain("a%0Ab, c%1Bd, e%20f, g, h, and 1 more");
      expect(note).not.toContain("\n");
      expect(note).not.toContain("\u001b");
    }
  });
});

describe("CommonJS export names (#3311)", () => {
  it("takes a name only from an identifier or a string literal that spells one", () => {
    const text = `module.exports = { "plain": () => 1, "two words": () => 2, "line\\nbreak": () => 3, ["computed"]: () => 4, [\`t\`]: () => 5, 7: () => 6, ok() { return 7; } };`;
    expect(stubExportedFunctions({ path: "names.js", text }).variants.map((v) => v.exportName)).toEqual(["plain", "ok"]);
  });
});

// GitLab #3451: a covered file the check does not read in full is returned beside the runs.
describe("covered files the stub check does not read in full", () => {
  const check = async (...sources: string[]) => {
    const files = sources.map((text, i) => ({ path: `src/s${i}.js`, text }));
    return await runStubCheck(
      [...files, { path: "src/all.test.js", text: files.map((_, i) => `require("./s${i}");`).join("\n") }],
      () => ({ state: "exited", exitCode: 1, signal: null }),
    );
  };

  it.each([
    ["an alias of module.exports extended afterwards", "var app = exports = module.exports = {}; app.init = function () {}"],
    ["Object.assign onto module.exports", "Object.assign(module.exports, { run() {} })"],
    ["an exported class", "export class Api { run() {} }"],
    ["an ES export list", "function a() {}\nfunction b() {}\nexport { a, b }"],
    ["a re-export", "export * from './other.js'"],
    ["a computed or non-identifier key", "module.exports = { [name]() {}, 3: function () {}, 'GET /x': () => 1 }"],
    ["a required module handed on", "module.exports = require('./impl')"],
    ["a call result under an ES export", "export const handler = withAuth(async () => 1)"],
    ["a member replaced after the object is declared", "const api = { run() {} }; api.run = () => 1; module.exports = api"],
    ["an object passed on before it is exported", "const api = { run() {} }; patch(api); module.exports = api"],
    ["a second assignment of module.exports", "const api = { run() {} }; module.exports = api; if (x) module.exports = other"],
    ["no export at all", "start();"],
    ["a member assigned again through module.exports", "const api = { run() {} }; module.exports = api; module.exports.run = function () {}"],
    ["a member assigned again through exports", "exports = module.exports = { run() {} }; exports.run = function () {}; exports.run = 1"],
    ["a member of an inline object assigned again", "module.exports = { run() {} }; module.exports.run = 2"],
    ["a key repeated in the exported object", "module.exports = { run() {}, run: 1 }"],
    ["a spread after the only method", "module.exports = { run() {}, ...rest }"],
    ["a computed key after the only method", "module.exports = { run() {}, [name]: 1 }"],
    ["a member assigned twice", "exports.run = function () {}; exports.run = function () {}"],
    ["a member deleted", "exports.run = function () {}; delete exports.run"],
    ["a member assigned by destructuring", "exports.run = function () {}; [exports.run] = others"],
    ["a member written under a computed name", "exports.run = function () {}; exports[name] = other"],
    ["a member on exports left behind", "module.exports = make(); exports.run = function () {}"],
    ["a member written before module.exports is replaced", "module.exports.run = function () {}; module.exports = make()"],
    ["a rebound exports", "exports = {}; exports.run = function () {}"],
    ["module.exports assigned twice", "module.exports = function one() {}; module.exports = function two() {}"],
    ["module reached by a computed member", "exports.run = function () {}; module['exports'].run = other"],
    ["a reassigned local function", "function run() {}\nrun = other; module.exports = { run }"],
    ["a function declared twice", "function run() {}\nvar run = () => 2; exports.run = run"],
    ["a reassigned ES export", "export let run = () => 1; run = wrap(run)"],
    ["a reassigned exported declaration", "export function run() {}\nrun = other"],
    ["a local function reassigned from inside another", "function run() {}\nfunction swap() { run = other; }\nmodule.exports = { run }"],
    ["a local function reassigned by destructuring", "function run() {}\n[run] = others; module.exports = { run }"],
    ["a member replaced through this", "exports.run = function () {}; this.run = other"],
    ["a member replaced by a method of the exported object", "module.exports = { run() {}, init() { this.run = 1; this.init = 2; } }"],
  ])("returns a file with %s as unchecked, with nothing stubbed", async (_shape, source) => {
    const { runs, unchecked } = await check(source);
    expect(runs).toEqual([]);
    expect(unchecked).toEqual([{ file: "src/s0.js", stubbed: 0 }]);
  });

  it.each([
    ["a non-identifier key beside a read one", "module.exports = { 'kebab-case': () => 1, ok() { return 1 } }"],
    ["a bracketed export beside a dotted one", "exports['GET /x'] = function () {}; exports.ok = function () {}"],
    ["a member of an export member", "exports.ok = function () {}; module.exports.ns.run = function () {}"],
    ["a helper added to an exported function", "function ok() {}\nok.help = () => 1; module.exports = ok"],
    ["a class beside a function", "export function ok() {}\nexport class Api {}"],
    ["a spread into the exported object", "module.exports = { ...rest, ok() {} }"],
    ["a member assigned again beside another", "const api = { run() {}, ok() {} }; module.exports = api; module.exports.run = function () {}"],
  ])("returns a file with %s as checked only in part", async (_shape, source) => {
    const { runs, unchecked } = await check(source);
    expect(runs).toHaveLength(1);
    expect(unchecked).toEqual([{ file: "src/s0.js", stubbed: 1 }]);
  });

  it.each([
    ["an export default of a stubbed function", "export const ok = () => 1;\nexport default ok;"],
    ["exported data and types beside a function", "export const limit = 10; export const names = ['a']; export function ok() {}"],
    ["a self-read of module.exports", "exports.ok = function () { return module.exports.ok; }"],
    ["a local of the export's name written inside it", "export function total(items) { let total = 0; for (const i of items) total += i; return total; }"],
    ["a local of the export's name written in another function", "export const ok = () => 1;\nfunction other() { let ok; ok = 2; return ok; }"],
    ["a parameter of the export's name written in a callback", "function ok() {}\n[1].map((ok) => (ok = 2)); module.exports = { ok }"],
    ["a function export also handed to a caller", "function ok() {}\nregister(ok); module.exports = ok"],
  ])("reads %s in full", async (_shape, source) => {
    const { runs, unchecked } = await check(source);
    expect(runs).toHaveLength(1);
    expect(unchecked).toEqual([]);
  });

  it("stubs an object literal or a function bound to the name assigned to module.exports", async () => {
    const { runs, unchecked } = await check(
      "const api = { run(a) { return a; }, stop: () => 2 };\nmodule.exports = api;",
      "const go = function () { return 1; };\nmodule.exports = go;",
    );
    expect(runs.map((r) => `${r.file} ${r.exportName}`)).toEqual(["src/s0.js run", "src/s0.js stop", "src/s1.js module.exports"]);
    expect(unchecked).toEqual([]);
  });

  it("does not stub a method that a capitalised sibling replaces through this", async () => {
    const { runs, unchecked } = await check("const api = { run() { return 1; }, Init };\nfunction Init() { this.run = function () { return 2; }; }\nmodule.exports = api;");
    expect(runs.map((r) => r.exportName)).toEqual(["Init"]);
    expect(unchecked).toEqual([{ file: "src/s0.js", stubbed: 1 }]);
  });

  it("reads a very long expression, and checks the other files", async () => {
    const long = `export const run = () => 1;\nconst joined = ${Array.from({ length: 12000 }, () => "'a'").join(" + ")};`;
    const { runs, unchecked } = await check(long);
    expect(runs.map((r) => r.exportName)).toEqual(["run"]);
    expect(unchecked).toEqual([]);
  });

  it("names a file the parser cannot finish and still checks the next one", async () => {
    const deep = `module.exports = ${"[".repeat(20000)}${"]".repeat(20000)};`;
    const { runs, unchecked } = await check(deep, "exports.ok = function () {};");
    expect(runs.map((r) => r.exportName)).toEqual(["ok"]);
    expect(unchecked).toEqual([{ file: "src/s0.js", stubbed: 0 }]);
  });

  it("walks a file a fixed number of times however many names it exports", () => {
    const visits = (names: number): number => {
      const text = Array.from({ length: names }, (_, i) => `const a${i} = exports.b${i} = 1;`).join("\n");
      // Every node the reader walks is asked for its children through this one method.
      const spy = vi.spyOn(Object.getPrototypeOf(ts.createSourceFile("a.js", "x;", ts.ScriptTarget.Latest).statements[0]) as ts.Node, "forEachChild");
      try {
        stubExportedFunctions({ path: "many.js", text });
        return spy.mock.calls.length;
      } finally {
        spy.mockRestore();
      }
    };
    const [small, large] = [visits(100), visits(400)];
    expect(small).toBeGreaterThan(100);
    expect(large / small).toBeLessThan(5);
  });

  it("names the unchecked files, encoded and capped, with their two counts, a reason and a falsifier", () => {
    const none = ["a b.js", "c.js", "d.js", "e.js", "f.js", "g.js"].map((file) => ({ file: `src/${file}`, stubbed: 0 }));
    const record = stubCheckUncheckedModuleRecord([...none, { file: "src/part.js", stubbed: 1 }], "npm test --")!;
    expect(record.status).toBe("partial");
    expect(record.note).toContain("7 source file(s)");
    expect(record.note).toContain("6 with no function stubbed (src/a%20b.js, src/c.js, src/d.js, src/e.js, src/f.js, and 1 more)");
    expect(record.note).toContain("1 with only part of their exports stubbed (src/part.js)");
    expect(record.note).toContain("[MEASURED by reading the export statements of each covered file; falsifier:");
    expect(stubCheckUncheckedModuleRecord([], "npm test --")).toBeUndefined();
  });
});
