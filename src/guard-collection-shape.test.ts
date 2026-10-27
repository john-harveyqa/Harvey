// #1490 — no test that covers a declared guard may evaluate production code while it is being collected.
//
// The ratchet below is discovery-backed: the covering set is every test file whose import closure reaches a
// GUARD_SET member, and the offending shape is read from the AST. The fixtures prove the scanner fires on each
// shape that matters and stays quiet on the hook form, so a scanner that went blind would turn them red.
//
// A file-level beforeAll is a shape that matters although vitest runs it after collection: Stryker's Vitest runner
// reads a hook failure off a test's enclosing describe, so a failing top-level beforeAll leaves every test Skipped
// and the mutant Survived (MEASURED, Stryker 9.6.1). Fixture "j" holds that, and fixture "h" holds the allowed forms.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { GUARD_SET } from "./guard-mutation-census.js";
import { scanCoveringTests } from "./guard-collection-shape.js";
import { suiteRoots } from "./suite-scope.js";

const SRC = new URL(".", import.meta.url).pathname;
const ROOT = join(SRC, "..");


describe("covering guard tests do not read production code at collection time (#1490)", () => {
  it("every covering test of every GUARD_SET member keeps its production reads in hooks or test bodies", () => {
    const { covering, reads, roots } = scanCoveringTests(ROOT, GUARD_SET);
    // The scanner's roots are the suite's collection roots; a new root in SUITE_INCLUDE must be scanned too.
    expect(roots).toEqual(suiteRoots());
    // A scan over nothing is a guess, not a pass.
    expect(covering.length).toBeGreaterThan(GUARD_SET.length);
    for (const guard of GUARD_SET) {
      const own = guard.replace(/\.ts$/, ".test.ts");
      expect(covering, `${guard} has no covering test named ${own}`).toContain(own);
    }
    expect(
      reads.map((r) => `${r.file}:${r.line} ${r.call}`),
      "a throw while collecting leaves no test to fail, so the guard census scores the mutant Survived. Move the read into a test body, a file-level beforeEach, or a beforeAll inside a describe (never a top-level beforeAll: Stryker reads hook failures off the enclosing describe).",
    ).toEqual([]);
  });
});

describe("the scanner fires on the shapes that cause the blind spot and not on the hook form", () => {
  const root = mkdtempSync(join(tmpdir(), "harvey-collection-shape-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const write = (file: string, text: string): void => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), text);
  };

  write("src/guard.ts", "export const load = () => [1, 2];\nexport const K = 1;\n");
  write("src/helper.ts", 'import { load } from "./guard.js";\nexport const viaHelper = () => load();\n');
  write("src/data.ts", "export const rows = [1, 2];\n");
  let previous: string | undefined;
  const scan = (name: string, body: string, dir = "src") => {
    // Only the file under test may sit in the tree, since the scan walks every suite root.
    if (previous) rmSync(join(root, previous));
    previous = `${dir}/${name}.test.ts`;
    write(previous, body);
    return scanCoveringTests(root, ["src/guard.ts"]);
  };
  const head = 'import { afterAll, beforeAll, beforeEach, describe, it } from "vitest";\nimport { load, K } from "./guard.js";\nimport { viaHelper } from "./helper.js";\n';

  it("flags a module-level call, a describe-level call, and a describe-level it.each argument", () => {
    expect(scan("a", `${head}const x = load();\n`).reads).toHaveLength(1);
    expect(scan("b", `${head}describe("d", () => { const x = load(); it("t", () => {}); });\n`).reads).toHaveLength(1);
    expect(scan("c", `${head}describe("d", () => { it.each(load().map((n) => [n]))("t %s", () => {}); });\n`).reads.length).toBeGreaterThan(0);
  });

  it("follows a helper that reaches the guard transitively, and a local wrapper around either", () => {
    expect(scan("d", `${head}const x = viaHelper();\n`).reads).toHaveLength(1);
    expect(scan("e", `${head}const wrap = () => load();\ndescribe("d", () => { const x = wrap(); });\n`).reads).toHaveLength(1);
  });

  it("flags an immediately-invoked function and an iterator callback run during collection", () => {
    expect(scan("f", `${head}(() => load())();\n`).reads.length).toBeGreaterThan(0);
    expect(scan("g", `${head}[1].forEach(() => load());\n`).reads.length).toBeGreaterThan(0);
  });

  it("stays quiet when the read is in a file-level beforeEach, a describe-level hook, a test body, a deferred closure, or is not a call", () => {
    const quiet = scan(
      "h",
      `${head}let x: number[];\nconst deferred = () => load();\nbeforeEach(() => { x = load(); });\ndescribe("d", () => {\n  beforeAll(() => { x = viaHelper(); });\n  afterAll(() => { x = load(); });\n  it("t", () => { load(); deferred(); });\n  it.each([1])("t", () => { load(); });\n});\nconst k = K;\n`,
    );
    expect(quiet.reads).toEqual([]);
    expect(quiet.covering).toEqual(["src/h.test.ts"]);
  });

  it("flags a file-level beforeAll or afterAll that reaches a guard, directly, through a helper, or by reference", () => {
    expect(scan("j1", `${head}let x: number[];\nbeforeAll(() => { x = load(); });\n`).reads).toHaveLength(1);
    expect(scan("j2", `${head}afterAll(() => { viaHelper(); });\n`).reads).toHaveLength(1);
    expect(scan("j3", `${head}const ensure = () => load();\nbeforeAll(ensure);\n`).reads.length).toBeGreaterThan(0);
    expect(scan("j4", `${head}beforeAll(load);\n`).reads).toHaveLength(1);
    expect(scan("j5", `${head}beforeAll(async () => { if (K) { await Promise.resolve(load()); } });\n`).reads).toHaveLength(1);
  });

  it("keeps a file-level beforeAll that touches nothing production-bound quiet", () => {
    expect(scan("j6", `${head}let x = 0;\nbeforeAll(() => { x = 1 + 1; });\n`).reads).toEqual([]);
  });

  it("flags a describe body passed by reference, as a function declaration or a const arrow", () => {
    expect(scan("k1", `${head}function body() { const x = load(); it("t", () => {}); }\ndescribe("d", body);\n`).reads).toHaveLength(1);
    expect(scan("k2", `${head}const body = () => { const x = viaHelper(); };\ndescribe("d", body);\n`).reads).toHaveLength(1);
    expect(scan("k3", `${head}function body() { beforeAll(() => { load(); }); it("t", () => { load(); }); }\ndescribe("d", body);\n`).reads).toEqual([]);
  });

  it("flags find, some, every, findIndex, sort and Array.from callbacks, and a production function given to an iterator", () => {
    for (const [i, call] of ["[1].find(() => load())", "[1].some(() => load())", "[1].every(() => load())", "[1].findIndex(() => load())", "[1].sort(() => load()[0])", "Array.from([1], () => load())"].entries()) {
      expect(scan(`l${i}`, `${head}${call};\n`).reads.length, call).toBeGreaterThan(0);
    }
    expect(scan("l9", `${head}[1].map(load);\n`).reads).toHaveLength(1);
    expect(scan("l10", `${head}const each = () => load();\n[1].map(each);\n`).reads.length).toBeGreaterThan(0);
  });

  it("binds names from await import() and flags their calls at collection, and only for guard-reaching modules", () => {
    const hd = 'import { it } from "vitest";\nimport { K } from "./guard.js";\n';
    expect(scan("m1", `${hd}const { load } = await import("./guard.js");\nconst x = load();\n`).reads).toHaveLength(1);
    expect(scan("m2", `${hd}const { load: renamed } = await import("./guard.js");\nrenamed();\n`).reads).toHaveLength(1);
    expect(scan("m3", `${hd}const mod = await import("./helper.js");\nconst x = mod.viaHelper();\n`).reads).toHaveLength(1);
    expect(scan("m4", `${hd}const { load } = await import("./guard.js");\nit("t", () => { load(); });\n`).reads).toEqual([]);
    expect(scan("m5", `${hd}const { rows } = await import("./data.js");\nrows.map((r) => r);\n`).reads).toEqual([]);
  });

  it("follows a call-through alias of a production binding, a namespace member, a bound function, or a local wrapper", () => {
    expect(scan("n1", `${head}const f = load;\nf();\n`).reads).toHaveLength(1);
    expect(scan("n2", `${head}import * as ns from "./guard.js";\nconst g = ns.load;\ng();\n`).reads.length).toBeGreaterThan(0);
    expect(scan("n3", `${head}const b = load.bind(null);\nb();\n`).reads.map((r) => r.call)).toContain("b");
    expect(scan("n4", `${head}const wrap = () => load();\nconst w2 = wrap;\ndescribe("d", () => { w2(); });\n`).reads.length).toBeGreaterThan(0);
    expect(scan("n5", `${head}import * as ns from "./guard.js";\nconst { load: l2 } = ns;\nl2();\n`).reads.length).toBeGreaterThan(0);
    expect(scan("n6", `${head}const f = load;\nit("t", () => { f(); });\n`).reads).toEqual([]);
  });

  it("scans every suite root, not only src", () => {
    const cross = 'import { load } from "../src/guard.js";\nconst x = load();\n';
    const tools = scan("o1", cross, "tools");
    expect(tools.covering).toEqual(["tools/o1.test.ts"]);
    expect(tools.reads).toHaveLength(1);
    expect(scan("o2", cross, "site").reads).toHaveLength(1);
  });

  it("does not treat a test that never reaches a guard as covering", () => {
    const { covering, reads } = scan("i", 'import { rows } from "./data.js";\nconst x = rows.map((r) => r);\n');
    expect(covering).not.toContain("src/i.test.ts");
    expect(reads).toEqual([]);
  });
});
