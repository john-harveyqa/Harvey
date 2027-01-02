// GitLab #4272: two patterns of leftover-auth.ts were replaced by reads that move forward through the file once. These
// rows hold what the reads must still answer, mostly with several comments or declarations in one file.
import { describe, expect, it, vi } from "vitest";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { prologueDirective, parse } from "../detectors/common.js";
import { classifyLeftoverAuth } from "./leftover-auth.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const taxonomies = (path: string, content: string): string[] => classifyLeftoverAuth({ path, content }).map((finding) => finding.taxonomy);

const GATE = "export function P(user) { if (user.role !== 'admin') return null; return 1; }\n";
const REPORTED = ["Client-side authorization decision"];

describe("a directive is read past leading comments only (GitLab #4272)", () => {
  it.each([
    ["block comments", "/* a */\n/** b **/\r\n/*\n * c\n */ 'use server';\n"],
    ["line comments and a byte order mark", "\ufeff// a\r\n// b\n\n\t\"use server\"\n"],
    ["a comment that holds another opener", "/* a /* b */'use server'\n"],
  ])("treats a file as server code with its directive below %s", (_name, head) => {
    expect(taxonomies("src/panel.tsx", head + GATE)).toEqual([]);
  });

  it.each([
    ["below a statement that sits between two comments", "/* a */\nconst x = 1;\n/* b */\n'use server';\n"],
    ["inside a comment that never closes", "/* a\n'use server';\n"],
    ["inside a line comment that ends the head", "// 'use server'\n"],
  ])("does not take a directive %s", (_name, head) => {
    expect(taxonomies("src/panel.tsx", head + GATE)).toEqual(REPORTED);
  });

  it("keeps 'use client' over a server-only path, and reads none from after code", () => {
    expect(taxonomies("app/x/route.ts", `/* a */\n// b\n'use client';\n${GATE}`)).toEqual(REPORTED);
    expect(taxonomies("app/x/route.ts", `/* a */\nconst x = 1;\n/* b */\n'use client';\n${GATE}`)).toEqual([]);
  });
});

describe("a directive holds anywhere in the directive prologue (GitLab #4325)", () => {
  it.each([
    ["bare", "'use strict';\n'use server';\n"],
    ["without semicolons", "'use strict'\n'use server'\n"],
    ["with comments between", "/* a */\n'use strict';\n// b\n/* c */\n'use server';\n"],
    ["after an unknown directive too", "'use asm';\n'use strict';\n'use server';\n"],
  ])("treats a file as server code with 'use server' after another directive, %s", (_name, head) => {
    expect(taxonomies("src/panel.tsx", head + GATE)).toEqual([]);
  });

  it.each([
    ["bare", "'use strict';\n'use client';\n"],
    ["with comments between", "/* a */\n'use strict'; /* b */\n// c\n'use client';\n"],
  ])("keeps a 'use client' after 'use strict' over a server-only path, %s", (_name, head) => {
    expect(taxonomies("app/x/route.ts", head + GATE)).toEqual(REPORTED);
  });

  it.each([
    ["a statement that is no directive", "'use strict';\nconst x = 1;\n'use server';\n"],
    ["a parenthesized string", "('use strict');\n'use server';\n"],
    ["a string that is part of a longer expression", "'use strict'.length;\n'use server';\n"],
  ])("ends the prologue at %s", (_name, head) => {
    expect(taxonomies("src/panel.tsx", head + GATE)).toEqual(REPORTED);
  });

  it("reads no statement past the first one that is not a directive", () => {
    const { statements } = parse("a.ts", `'use strict';\nconst x = 1;\n${"'use server';\n".repeat(1_000)}`);
    let reads = 0;
    const counted = new Proxy([...statements], {
      get: (target, property) => {
        if (typeof property === "string" && /^\d+$/.test(property)) reads += 1;
        return Reflect.get(target, property) as unknown;
      },
    });
    expect(prologueDirective(counted, "use server")).toBeUndefined();
    expect(reads).toBe(2);
  });
});

const LIMIT = "if (attempts > 5) respond(429);\n";
const LIMITER = ["In-memory rate limiter (per-instance, resets on cold start)"];
const OTHER_TYPE = "const a = new Map<string>;\n";
const STORE = "const b = new Map<string>();\n";

describe("a module-scope store is found among several declarations (GitLab #4272)", () => {
  it.each([
    ["after a declaration that is not constructed", OTHER_TYPE + STORE],
    ["before a declaration that is not constructed", STORE + OTHER_TYPE],
    ["indented on the line after a class name with no call", "const a = Registry;\nconst b = new Map\n  const c = {};\n"],
    ["sharing its closing mark with an unclosed one above it", "const a = new Map<\nconst b = new Map<string>();\n"],
    ["with its type argument over several lines", "const a = new Map<\n  string,\n  number\n>\n();\n"],
    ["with a type argument of 10,000 characters", `const a = new Map<{ ${"k: string; ".repeat(1_000)}}>();\n`],
  ])("reports a store %s", (_name, declarations) => {
    expect(taxonomies("src/a.ts", declarations + LIMIT)).toEqual(LIMITER);
  });

  it.each([
    ["two declarations that are not constructed", OTHER_TYPE + OTHER_TYPE],
    ["type arguments that never close", "const a = new Map<\n".repeat(3)],
    ["a class whose name only starts with Map", "const a = new MapView();\n"],
  ])("reports none for %s", (_name, declarations) => {
    expect(taxonomies("src/a.ts", declarations + LIMIT)).toEqual([]);
  });

  // The blank run after the one `>` is read once for all the declarations that share it, not once for each.
  it("reads 20,000 declarations that share one closing mark before a long blank run under 1000 ms of CPU", () => {
    const content = `${"const a = new Map<\n".repeat(20_000)}>${" ".repeat(200_000)};\n${LIMIT}`;
    let found: string[] = [""];
    expect(cpuMsPerPass(() => (found = taxonomies("src/a.ts", content)))).toBeLessThan(1_000);
    expect(found).toEqual([]);
  });
});

const LIMITED_STORE = "const m = new Map();\nconst hits = 1;\n";

describe("the admission gate reads a digit run once (GitLab #4326)", () => {
  // A clock and not a work count, for the same reason as src/blank-run-patterns.test.ts: the cost is inside one
  // regular-expression execution. MEASURED 2027-01-02 on Linux: 80,000 digits took 7.8 s with `\d+`.
  it("reads 80,000 digits with no comparison under 1000 ms of CPU", () => {
    let found: string[] = [""];
    expect(cpuMsPerPass(() => (found = taxonomies("src/a.ts", `${LIMITED_STORE}const big = ${"1".repeat(80_000)};\n`)))).toBeLessThan(1_000);
    expect(found).toEqual([]);
  });

  // Every string of up to four of these characters, against the pattern as it was.
  it("reports the same generated texts as the pattern that read whole digit runs", () => {
    const before = /(\b429\b|too.?many.?requests|[<>]=?\s*\d+|\d+\s*[<>]=?)/i;
    let texts = [""];
    for (let length = 1; length <= 4; length++) texts = ["", ...texts.flatMap((text) => ["1", " ", "\n", "<", ">", "=", "x"].map((c) => text + c))];
    texts.push("a >= 10", "10\n\n<= a", "1234 > b", "b < \r\n 1234");
    const differing = texts.filter((text) => (taxonomies("src/a.ts", LIMITED_STORE + text).length > 0) !== before.test(LIMITED_STORE + text));
    expect(differing).toEqual([]);
    expect(texts.filter((text) => before.test(text)).length).toBeGreaterThan(100);
  });
});
