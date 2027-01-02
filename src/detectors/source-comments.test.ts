import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { commentLines } from "../entries-header-drift.js";
import { parseFresh } from "./common.js";
import { detectM1ExceptionFlowFindings, detectM5ExceptionFlowFindings } from "./m5-exception-flow.js";
import { detectM5TypeEscapeFindings } from "./m5-type-escape.js";
import { detectSlopFindings } from "./slop.js";
import { sourceComments } from "./source-comments.js";

vi.mock("./common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const read = (text: string, path = "a.ts"): string[] => sourceComments(parseFresh(path, text)).map((c) => c.text);

describe("sourceComments (GitLab #2162)", () => {
  it.each([
    ["a backtick in a regular expression", "a.ts", "const r = s.replace(/[`]/g, \"\"); // after"],
    ["a quote and a brace in a regex inside a substitution", "a.ts", "const r = `${s.replace(/[\"}]/g, \"\")}`; // after"],
    ["a template with a substitution", "a.ts", "const r = `v ${x}`;\n// after"],
    ["an apostrophe in JSX text", "a.tsx", "const p = <p>We've sent it</p>; // after"],
    ["a backtick in JSX text", "a.tsx", "const p = <p>run `npm</p>;\n// after"],
    ["JSX in a .js file", "a.js", "const p = <p>run `npm</p>;\n// after"],
    ["a division after a parenthesis", "a.ts", "const d = (a) / 2 / b; // after"],
    ["a shebang line", "a.ts", "#!/usr/bin/env node\n// after"],
    ["a decorator", "a.ts", "@dec(`${x}`)\n// after\nclass C {}"],
  ])("reads the comment after %s", (_name, path, text) => {
    expect(read(text, path)).toEqual(["// after"]);
  });

  it("reads comments inside template substitutions and JSX expression containers and tags", () => {
    expect(read("const t = `a ${/* one */ x /* two */} b ${`${y // three\n}`} c`;")).toEqual(["/* one */", "/* two */", "// three"]);
    expect(read("const p = <div /* one */ a={1 /* two */} // three\n>{/* four */}</div>;", "a.tsx")).toEqual(["/* one */", "/* two */", "// three", "/* four */"]);
  });

  it("does not read a // inside a literal or JSX text as a comment", () => {
    expect(read("const a = `${x} // no`, b = \"/* no */\", c = /\\/*no/, d = `// no`;")).toEqual([]);
    expect(read("const p = <p>// no {x} /* no */</p>;", "a.tsx")).toEqual([]);
  });

  it("parses by the file name: an angle-bracket cast in .ts is JSX in .tsx", () => {
    const text = "const a = <string>x; // cast\nconst b = <p>// text</p>;";
    expect(read("const a = <string>x; // cast", "a.ts")).toEqual(["// cast"]);
    expect(read("const b = <p>// text</p>;", "a.tsx")).toEqual([]);
    expect(read(text, "a.ts")).toContain("// cast");
  });

  it.each([
    ["an unclosed JSX element", "a.tsx", "const p = <p>oops\n// after"],
    ["an unterminated string", "a.ts", "const s = 'oops\n// after"],
    ["an angle-bracket cast read as .tsx", "a.tsx", "const a = <string>x;\n// after"],
    ["a missing brace", "a.ts", "function f( {\n// after"],
  ])("still reads the comment after %s in a broken file", (_name, path, text) => {
    expect(read(text, path)).toContain("// after");
  });

  it("reads a .js file with a Flow generic arrow from a parse without JSX", () => {
    expect(read("const id = <T>(x: T): T => x;\nconst r = /[`]/g; // after", "a.js")).toEqual(["// after"]);
  });

  it("falls back to the scanner when the parse without JSX overflows the parser, and clears its state", () => {
    const text = `const id = <T>(x) => x; // after\nconst d = ${"a ? (b) : ".repeat(100_000)}`;
    expect(read(text, "a.js")).toContain("// after");
    // An arrow where the overflowing parse rejected one is what left-over state would misread.
    const next = parseFresh("b.ts", `${" ".repeat(text.indexOf("(b)"))}(x) => x;`) as ReturnType<typeof parseFresh> & { parseDiagnostics: unknown[] };
    expect(next.parseDiagnostics).toEqual([]);
  });

  // Climbing to the root from each literal took 15 s here; reading the text directly takes well under one.
  it("reads a long sum of regular expressions in linear time", () => {
    const text = `const id = <T>(x) => x;\nconst all =\n${"/x/ +\n".repeat(40_000)}/x/; // after`;
    const started = performance.now();
    expect(read(text, "a.js")).toEqual(["// after"]);
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it("returns line and block comments with their offsets, including an unclosed one", () => {
    const found = sourceComments(parseFresh("a.ts", "x; // a\r\ny; /* b\nc"));
    expect(found).toEqual([
      { pos: 3, end: 7, text: "// a", single: true },
      { pos: 12, end: 18, text: "/* b\nc", single: false },
    ]);
  });
});

const URL_LINE = 'const hook = "https://hooks.example.invalid/literal-marker"; // (TODO) rotate';
const UNCLEAN: [string, string, string][] = [
  ["a Flow generic arrow in .js", "src/flow.js", "export const id = <T>(x: T): T => x;"],
  ["an angle-bracket cast in .tsx", "src/cast.tsx", "const a = <string>x;"],
  ["an unclosed element in .tsx", "src/open.tsx", "const p = <div>;"],
];
const todoRows = (path: string, text: string): Finding[] => detectSlopFindings([{ path, text }]).filter((f) => f.taxonomy === "M5 — Orphan TODO");

describe("a file the parser recovers from (GitLab #2162, 360-R1-1 and 360-S1-1)", () => {
  it.each(UNCLEAN)("quotes the trailing comment and no string after %s", (_name, path, first) => {
    const rows = todoRows(path, `${first}\n${URL_LINE}\n`);
    expect(rows.map((f) => f.location)).toEqual([`${path}:2`]);
    expect(JSON.stringify(rows)).not.toContain("literal-marker");
  });

  it.each([
    ["inside an unterminated string", "const s = 'see https://hooks.example.invalid/literal-marker (TODO)"],
    ["after an unterminated template", `const t = \`oops\n${URL_LINE}`],
  ])("quotes no literal %s", (_name, text) => {
    expect(JSON.stringify(detectSlopFindings([{ path: "src/broken.ts", text: `${text}\n` }]))).not.toContain("literal-marker");
  });

  it.each([
    ["inside an unterminated string", "src/auth/a.ts", "const s = 'https://example.invalid/best-effort"],
    ["after an unclosed element", "src/auth/a.tsx", 'const p = <div>;\n    const u = "https://example.invalid/best-effort";'],
  ])("does not take a rationale from a string %s", (_name, path, body) => {
    const text = `export function f(g: () => void) {\n  try { g(); } catch (e) {\n    ${body}\n    return null;\n  }\n}\n`;
    expect(detectM1ExceptionFlowFindings([{ path, text }])).toHaveLength(1);
  });

  const lost = [
    ["a shebang holding a comment opener", "src/run.ts", "#!/usr/bin/env -S tsx --include ./src/*"],
    ["a Flow generic arrow and a '*/*' string", "src/api.js", "export const id = <T>(x: T): T => x;\nconst accept = '*/*';"],
    ["an unclosed element and an 'image/*' string", "src/view.tsx", "const p = <div>;\nconst accept = 'image/*';"],
  ] as const;

  it.each(lost)("reads the comments after %s", (_name, path, head) => {
    const line = head.split("\n").length + 1;
    expect(todoRows(path, `${head}\n// TODO: tidy\n`).map((f) => f.location)).toEqual([`${path}:${line}`]);
    const ignored = detectM5TypeEscapeFindings([{ path, text: `${head}\n// @ts-ignore\nexport const q = 1;\n` }]);
    expect(ignored.map((f) => f.location)).toEqual([`${path}:${line}`]);
    const caught = `${head}\nexport function f(g) {\n  try { g(); } catch (e) {\n    // best-effort\n  }\n}\n`;
    expect(detectM5ExceptionFlowFindings([{ path, text: caught }])).toEqual([]);
    expect(commentLines(`${head}\n// after`, path).map((c) => [c.line, c.text])).toContainEqual([line, "// after"]);
  });

  const FLOW = "export const id = <T>(x: T): T => x;";

  const CLOSERS = [
    ["", "</b>"],
    [" with a space before its slash", "< /b>"],
    [" with a line break before its slash", "<\n/b>"],
    [" with a comment before its slash", "</* c */ /b>"],
  ] as const;

  it.each(CLOSERS)("quotes no string that a closing tag%s, read as a regular expression, would expose", (_name, close) => {
    const rows = todoRows("src/list.js", `${FLOW}\nconst a = [<b>x${close}, "https://example.invalid/" + "//example.invalid/literal-marker (TODO)",\n];\n`);
    expect(JSON.stringify(rows)).not.toContain("literal-marker");
  });

  it.each(CLOSERS)("reads a one-word TODO after a closing tag%s", (_name, close) => {
    const line = 2 + close.split("\n").length - 1;
    expect(todoRows("src/tag.js", `${FLOW}\nconst e = <b>x${close}; // TODO\n`).map((f) => f.location)).toEqual([`src/tag.js:${line}`]);
  });

  it("holds through the detect-static CLI", async () => {
    const root = mkdtempSync(join(tmpdir(), "source-comments-"));
    const out = `${root}.json`;
    try {
      for (const [path, text] of [["src/flow.js", `${UNCLEAN[0]![2]}\n${URL_LINE}\n`], ["src/api.js", `${lost[1][2]}\n// TODO: tidy\n`], ["src/open.tsx", `${UNCLEAN[2]![2]}\n${URL_LINE}\n`]] as const) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        writeFileSync(join(root, path), text);
      }
      const repo = fileURLToPath(new URL("../..", import.meta.url));
      await promisify(execFile)(process.execPath, ["--import", "tsx", join(repo, "src/cli/static-detect.ts"), root, "--out", out], { cwd: repo, timeout: 25_000, maxBuffer: 4 * 1024 * 1024 });
      const findings = JSON.parse(readFileSync(out, "utf8")) as Finding[];
      expect(findings.filter((f) => f.taxonomy === "M5 — Orphan TODO").map((f) => f.location).sort()).toEqual(["src/api.js:3", "src/flow.js:2", "src/open.tsx:2"]);
      expect(JSON.stringify(findings)).not.toContain("literal-marker");
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(out, { force: true });
    }
  });
});
