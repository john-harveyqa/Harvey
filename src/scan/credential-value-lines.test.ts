// GitLab #3147: a secret scanner names one line of a value written over several. Every other line of that value is withheld
// from every excerpt and trace, in the findings, the SARIF and the rendered report.
//
// The scanner rows are built by the real parser from gitleaks' report shape. The line each layout's row names is the one
// gitleaks 8.30.1 with src/scan/rules/gitleaks-supabase.toml reported for it (MEASURED 2026-12-25 with a provider-shaped
// marker): the hosted light suite has no gitleaks binary to run.
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { validateFindings, type Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { mechanicalFinding } from "./common.js";
import { credentialValueLines } from "./credential-value-lines.js";
import { parseGitleaksFindings } from "./secrets.js";
import { annotateSemgrepResults } from "./semgrep-evidence.js";
import { parseSemgrepFindings, type SemgrepResult } from "./semgrep.js";
import { attachSourceExcerpts, WITHHELD_LINE } from "./source-excerpt.js";

const WITHHELD_VALUE_LINE = "[withheld: this line may continue a credential reported as its own finding]";

// Markers are built here, at run time: no token-shaped literal is in this file.
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
const marker = (seed: number, length = 34): string => {
  let state = seed * 7919 + 17;
  return Array.from({ length }, () => {
    state = (state * 48271) % 2147483647;
    return ALPHABET[state % ALPHABET.length]!;
  }).join("");
};
const A = `ghp_${marker(1, 36)}`;
const B = marker(2);
const C = marker(3);
const HELD = [A, B, C].map((value) => value.slice(5, 17));

// [file, the line the scanner names, the lines of the value, the file's lines]
type Layout = [file: string, reported: number, value: [number, number], lines: string[]];
const LAYOUTS: Layout[] = [
  ["dq/config.yml", 2, [2, 4], ["app:", `  api_key: "${A}`, `    ${B}`, `    ${C}"`, "  other: 1", "  more: 2"]],
  ["sq/config.yml", 2, [2, 4], ["app:", `  api_key: '${A}`, `    ${B}`, `    ${C}'`, "  other: 1", "  more: 2"]],
  ["plain/config.yml", 2, [2, 4], ["app:", `  api_key: ${A}`, `    ${B}`, `    ${C}`, "  other: 1", "  more: 2"]],
  ["escaped/config.yml", 2, [2, 4], ["app:", `  api_key: "${A}\\`, `    ${B}\\`, `    ${C}"`, "  other: 1", "  more: 2"]],
  ["literal/config.yml", 3, [3, 5], ["app:", "  api_key: |", `    ${A}`, `    ${B}`, `    ${C}`, "  other: 1", "  more: 2"]],
  ["folded/config.yml", 3, [3, 5], ["app:", "  api_key: >-", `    ${A}`, `    ${B}`, `    ${C}`, "  other: 1", "  more: 2"]],
  ["item/config.yml", 2, [2, 4], ["environment:", `  - API_KEY=${A}`, `    ${B}`, `    ${C}`, "  - OTHER=1", "  - MORE=2"]],
  ["folded-item/config.yml", 3, [3, 5], ["environment:", "  - >-", `    API_KEY=${A}`, `    ${B}`, `    ${C}`, "  - OTHER=1", "  - MORE=2"]],
  ["flow/config.yml", 1, [1, 3], [`app: {api_key: ${A}`, `    ${B}`, `    ${C}, other: 1}`, "next: 1", "more: 2"]],
  ["quoted/.env", 1, [1, 3], [`API_KEY="${A}`, B, `${C}"`, "OTHER=1", "MORE=2"]],
  ["wrapped/.env", 1, [1, 3], [`API_KEY=${A}`, B, C, "OTHER=1", "MORE=2"]],
  ["backslash/run.sh", 1, [1, 3], [`export API_KEY=${A}\\`, `${B}\\`, C, "echo hi", "echo ho"]],
  ["quoted/run.sh", 1, [1, 3], [`export API_KEY='${A}`, B, `${C}'`, "echo hi", "echo ho"]],
  ["option/run.sh", 2, [2, 4], ["#!/bin/sh", `deploy --api-token '${A}`, B, `${C}'`, "echo hi", "echo ho"]],
  ["option-equals/run.sh", 2, [2, 4], ["#!/bin/sh", `deploy --api-token="${A}`, B, `${C}"`, "echo hi", "echo ho"]],
  ["option-glued/run.sh", 2, [2, 4], ["#!/bin/sh", `deploy --header=x'${A}`, B, `${C}'`, "echo hi", "echo ho"]],
  ["semicolon/run.sh", 2, [2, 4], ["#!/bin/sh", `set -e ; API_KEY="${A}`, B, `${C}"`, "echo hi", "echo ho"]],
  ["option/run", 2, [2, 4], ["#!/bin/sh", `deploy --api-token "${A}`, B, `${C}"`, "echo hi", "echo ho"]],
  ["option/Dockerfile", 2, [2, 4], ["FROM x", `RUN deploy --api-token '${A}`, B, `${C}'`, "RUN y", "RUN z"]],
  ["option/Makefile", 2, [2, 4], ["all:", `\tMODE=x deploy --api-token '${A}`, B, `${C}'`, "b:", "\ttrue"]],
  ["semicolon/seed.sql", 2, [2, 4], ["select 1;", `begin ; set api_key = '${A}`, B, `${C}';`, "select 1;", "select 2;"]],
  ["or.pl", 2, [2, 4], ["use strict;", `my $api_key = $x // "${A}`, B, `${C}";`, "my $y = 1;", "my $z = 2;"]],
  ["attribute.php", 2, [2, 4], ["<?php", `#[Key("${A}`, B, `${C}")]`, "$y = 1;", "$z = 2;"]],
  ["image/Dockerfile", 2, [2, 4], ["FROM x", `ENV API_KEY=${A}\\`, `  ${B}\\`, `  ${C}`, "RUN y", "RUN z"]],
  ["app.properties", 1, [1, 3], [`api_key=${A}\\`, `  ${B}\\`, `  ${C}`, "other=1", "more=2"]],
  ["app.ini", 2, [2, 4], ["[a]", `api_key = ${A}`, `  ${B}`, `  ${C}`, "other = 1", "more = 2"]],
  ["app.toml", 1, [1, 3], [`api_key = """${A}`, B, `${C}"""`, "other = 1", "more = 2"]],
  ["template.ts", 1, [1, 3], [`const api_key = \`${A}`, B, `${C}\`;`, "export const other = 1;", "export const more = 2;"]],
  ["joined.ts", 1, [1, 3], [`const api_key = "${A}" +`, `  "${B}" +`, `  "${C}";`, "export const other = 1;", "export const more = 2;"]],
  ["backslash.js", 1, [1, 3], [`const api_key = "${A}\\`, `${B}\\`, `${C}";`, "export const other = 1;", "export const more = 2;"]],
  ["pieces.js", 1, [1, 3], [`const api_key = ["${A}",`, `  "${B}",`, `  "${C}"].join("");`, "export const other = 1;", "export const more = 2;"]],
  ["element.tsx", 1, [1, 3], [`export const E = () => <p>{"x"} ${A}`, `  ${B}`, `  ${C}</p>;`, "export const other = 1;", "export const more = 2;"]],
  ["adjacent.py", 1, [1, 3], [`api_key = ("${A}"`, `  "${B}"  # the second part`, `  "${C}")`, "other = 1", "more = 2"]],
  ["triple.py", 1, [1, 3], [`api_key = """${A}`, B, `${C}"""`, "other = 1", "more = 2"]],
  ["raw.go", 1, [1, 3], [`var apiKey = \`${A}`, B, `${C}\``, "var other = 1", "var more = 2"]],
  ["heredoc.tf", 2, [1, 5], ["api_key = <<EOT", A, B, C, "EOT", "other = 1", "more = 2"]],
  ["seed.sql", 1, [1, 3], [`set api_key = '${A}`, B, `${C}';`, "select 1;", "select 2;"]],
  ["app.xml", 2, [2, 4], ["<a>", `  <api_key>${A}`, `  ${B}`, `  ${C}</api_key>`, "  <other/>", "</a>"]],
  ["notes.md", 2, [2, 4], ["# T", `api_key: ${A}`, `  ${B}`, `  ${C}`, "done", "and done"]],
  ["chart/values.yaml.tpl", 2, [2, 4], ["app:", `  api_key: "${A}`, `    ${B}`, `    ${C}"`, "  other: {{ .V }}", "  more: 2"]],
  ["fix.patch", 1, [1, 3], [`+API_KEY="${A}`, `+${B}`, `+${C}"`, " OTHER=1", " MORE=2"]],
];
const FILES = new Map(LAYOUTS.map(([file, , , lines]) => [file, `${lines.join("\n")}\n`]));
const read = (path: string): string | undefined => FILES.get(path);

const secretRow = ([file, line]: Layout): Finding =>
  parseGitleaksFindings([{ RuleID: "github-pat", Description: "GitHub token", File: file, StartLine: line, EndLine: line, Match: A, Secret: A }], "source")[0]!;
const neighbour = (file: string, line: number): Finding =>
  mechanicalFinding({ id: `N-${file}-${line}`, title: `Neighbour ${file} ${line}`, severity: "Low", category: "Maintainability", taxonomy: `Fixture ${file} ${line}`, location: `${file}:${line}`, evidence: "e", impact: "i", fix: "f", precisionTier: "review" });
const rowsOf = (layout: Layout): Finding[] => [secretRow(layout), ...layout[3].map((_line, i) => neighbour(layout[0], i + 1))];
const leaked = (text: string): string[] => HELD.filter((fragment) => text.includes(fragment));

const META = {
  client: "Continuation fixture", subtitle: "Client report", date: "2026-12-25", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 0, tenantIsolation: "Not assessed", authModel: "Not assessed", headline: "Continuation",
  scope: "controlled fixture", methodology: "producer through report assembly", outOfScope: "No live target",
};

describe("a value written over several lines is withheld whole (GitLab #3147)", () => {
  it.each(LAYOUTS)("%s", (...layout) => {
    const [file, reported, [first, last], lines] = layout;
    const out = attachSourceExcerpts(rowsOf(layout), read);
    expect(leaked(JSON.stringify(out))).toEqual([]);
    // Every line of the value and no other: the line after the value still prints.
    const extra = [...credentialValueLines(file, read(file)!, new Set([reported]))];
    expect([...extra, reported].sort((a, b) => a - b)).toEqual(Array.from({ length: last - first + 1 }, (_, i) => first + i));
    expect(out[0]!.sourceSnippet!.lines).toContain(WITHHELD_LINE);
    expect(out.at(-1)!.sourceSnippet!.lines).toContain(lines.at(-1)!);
  });

  it.each([["in order", LAYOUTS], ["in reverse", [...LAYOUTS].reverse()]])("prints no fragment in the findings, the SARIF or the report with every layout in one run, %s", (_label, layouts) => {
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, attachSourceExcerpts(layouts.flatMap(rowsOf), read), META, [], {});
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: [] }, {}));
    for (const output of [JSON.stringify(document), html, sarif]) {
      expect(leaked(output)).toEqual([]);
      expect(output).toContain(WITHHELD_VALUE_LINE);
      expect(output).toContain("select 2;");
    }
  });

  it("covers the whole value whichever of its lines is the one reported", () => {
    for (const [file, , [first, last]] of LAYOUTS) {
      // A `[…].join()` piece, a wrapped line and the rest all lead back to the same lines.
      for (let line = first; line <= last; line += 1) {
        const held = new Set([line, ...credentialValueLines(file, read(file)!, new Set([line]))]);
        for (let i = first; i <= last; i += 1) expect(held.has(i), `${file}: line ${i} with line ${line} reported`).toBe(true);
      }
    }
  });
});

describe("a taint trace that quotes the value's later lines", () => {
  it("is withheld where a step starts on such a line, or above one it runs onto", () => {
    const layout = LAYOUTS.find(([file]) => file === "template.ts")!;
    const lines = ["// first", ...layout[3]];
    const text = lines.join("\n");
    const traced: Finding = {
      ...neighbour("t.ts", 5),
      taintTrace: { source: { line: 1, text: lines.slice(0, 4).join("\n") }, intermediates: [{ line: 3, text: lines[2]! }], sink: { line: 5, text: lines[4]! } },
    };
    const [, out] = attachSourceExcerpts([secretRow(["t.ts", 2, [2, 4], lines]), traced], () => text);
    expect(leaked(JSON.stringify(out))).toEqual([]);
    expect(out!.taintTrace).toEqual({ source: { line: 1, text: WITHHELD_LINE }, intermediates: [{ line: 3, text: WITHHELD_VALUE_LINE }], sink: { line: 5, text: lines[4] } });
  });
});

// The rule id, class and match lines are what Semgrep 1.173.0 with src/scan/rules/semgrep/secrets.yml reported for each file
// (MEASURED 2026-12-25 with run-time words): the finding is located by the first line, which holds no part of the literal.
describe("a literal wrapped below the line a Semgrep finding names", () => {
  const words = (seed: number): string => `plain words ${marker(seed, 16)}`;
  const [D, E, F] = [words(4), words(5), words(6)];
  type Wrapped = [file: string, match: [number, number], printed: string, lines: string[]];
  const WRAPPED: Wrapped[] = [
    ["next.ts", [3, 4], "export const z = 1;", ["export const one = 1;", "export const a =", "  process.env.JWT_SECRET ??", `  "${D}";`, "export const z = 1;"]],
    ["property.ts", [2, 3], "  z: 1,", ["export const c = {", "  key: process.env.JWT_SECRET ??", `    "${D}",`, "  z: 1,", "};"]],
    ["joined.ts", [1, 3], "export const z = 1;", ["const a = process.env.JWT_SECRET ||", `  ("${D}" +`, `  "${E}");`, "export const z = 1;"]],
    ["template.ts", [1, 3], "export const z = 1;", ["const a = process.env.JWT_SECRET ||", `  \`${D}`, `${E}\`;`, "export const z = 1;"]],
    // The match ends on the line where the literal starts, and the literal goes on.
    ["cut.ts", [1, 2], "export const z = 1;", ["const a = process.env.JWT_SECRET ||", `  "${D}" +`, `  "${E}" +`, `  "${F}";`, "export const z = 1;"]],
  ];
  const text = (file: string): string => WRAPPED.find(([name]) => file.endsWith(name))![3].join("\n");
  const result = ([file, [first, last]]: Wrapped): SemgrepResult => ({
    check_id: "src.scan.rules.semgrep.harvey-node-secret-fallback", path: file, start: { line: first, col: 3 }, end: { line: last, col: 9 },
    extra: { message: "A hard-coded fallback.", severity: "ERROR", metadata: { cwe: ["CWE-798: Use of Hard-coded Credentials"] } },
  });

  it.each([["in order", WRAPPED], ["in reverse", [...WRAPPED].reverse()]])("prints in no finding's excerpt or trace, %s", (_label, wrapped) => {
    const parsed = parseSemgrepFindings({ results: annotateSemgrepResults("/scan", wrapped.map(result)) });
    const near = wrapped.flatMap(([file, , , lines]) => lines.map((line, i): Finding => ({ ...neighbour(file, i + 1), taintTrace: { source: { line: i + 1, text: line }, intermediates: [], sink: { line: i + 1, text: line } } })));
    const out = attachSourceExcerpts([...parsed, ...near], text);
    const printed = JSON.stringify(out);
    for (const value of [D, E, F]) expect(printed).not.toContain(value);
    wrapped.forEach(([file, [first], after], i) => {
      // The finding still names the line it named, the line after the value prints, and the match's end is not delivered.
      expect(out[i]!.location).toBe(`${file}:${first}`);
      expect(out.filter((row) => row.location.startsWith(`${file}:`)).at(-1)!.sourceSnippet!.lines).toContain(after);
      expect(out[i]).not.toHaveProperty("credentialEndLine");
    });
  });

  it("widens nothing for a match of a rule that is not about a credential", () => {
    const [row] = attachSourceExcerpts(parseSemgrepFindings({ results: [{ ...result(WRAPPED[0]!), check_id: "other.rule", extra: { message: "m", severity: "ERROR" } }] }), text);
    expect(row!.sourceSnippet!.lines.some((line) => line.startsWith("[withheld:"))).toBe(false);
  });
});

// GitLab #3695: a rule about an option matches the whole object literal, so the option's own line is one of the match's later
// lines. It prints; every line that holds, or may hold, a value stays withheld.
describe("an option line of a credential match that holds no credential", () => {
  const [G, H] = [`plain words ${marker(7, 16)}`, `plain words ${marker(8, 16)}`];
  const OPTION = "  dangerouslyAllowBrowser: true,";
  const RULE = "src.scan.rules.semgrep.harvey-dangerously-allow-browser";
  const matchOf = (file: string, first: number, last: number): SemgrepResult => ({
    check_id: RULE, path: file, start: { line: first, col: 3 }, end: { line: last, col: 2 },
    extra: { message: "A client is constructed with dangerouslyAllowBrowser: true, which exposes the API key to every visitor.", severity: "ERROR", metadata: { cwe: ["CWE-522: Insufficiently Protected Credentials"] } },
  });
  const excerpts = (files: [file: string, lines: string[]][], ...others: Finding[]): Finding[] => {
    const texts = new Map(files.map(([file, lines]) => [file, lines.join("\n")]));
    const parsed = parseSemgrepFindings({ results: annotateSemgrepResults("/scan", files.map(([file, lines]) => matchOf(file, 1, lines.length))) });
    return attachSourceExcerpts([...parsed, ...others], (path) => texts.get(path));
  };
  const SAFE: [string, string[]][] = [
    ["key.ts", ["export const ai = new Client({", "  apiKey: import.meta.env.VITE_OPENAI_API_KEY,", OPTION, "});"]],
    ["literal.ts", ["export const ai = new Client({", `  apiKey: "${G}",`, OPTION, "});"]],
    ["last.js", ["export const ai = new Client({", OPTION, "  other: load(),", "});"]],
    ["crlf.ts", ["export const ai = new Client({\r", `${OPTION}\r`, "});"]],
  ];
  // Each file is one match from its first line to its last, and no line of it prints.
  const HELD_WHOLE: [string, string[]][] = [
    ["next-line.ts", ["export const ai = new Client({", "  apiKey:", `    "${G}",`, OPTION, "});"]],
    ["unrecognised.ts", ["export const ai = new Client({", `  phrase: "${G}",`, `  other: ["${H}"],`, OPTION, "});"]],
    ["template.ts", ["export const ai = client(`", OPTION, `${G}`, "`);"]],
    ["substitution.ts", ["export const ai = client(`${wrap({", OPTION, `})}${G}`, "`);"]],
    ["block.ts", ["export const ai = client(`", ["-----BEGIN", "PRIVATE", "KEY-----"].join(" "), marker(9, 48), ["-----END", "PRIVATE", "KEY-----"].join(" "), "`);"]],
    ["json-text.js", ["export const ai = client('{\\", `  "apiKey": "${G}",\\`, "  \"dangerouslyAllowBrowser\": true}');"]],
    ["joined.ts", ["export const ai = new Client({", `  apiKey: "${G}" +`, `    "${H}",`, OPTION, "});"]],
    ["trailing-comment.ts", ["export const ai = new Client({", `${OPTION} // ${G}`, `  apiKey: load(), // ${H}`, "});"]],
    ["comment.ts", ["export const ai = new Client({", `  // apiKey: ${G}`, `  /* ${H} */`, OPTION, "});"]],
    ["block-comment.ts", ["export const ai = new Client({ /*", OPTION, `  ${G} */`, "});"]],
    ["name.ts", ["export const ai = new Client({", `  ${marker(10, 20).replace(/\d/g, "x")}: true,`, `  "${G}": true,`, OPTION, "});"]],
    ["two-on-a-line.ts", ["export const ai = new Client({", `${OPTION} phrase: "${G}",`, "});"]],
    ["does-not-parse.ts", ["export const ai = new Client({", OPTION, `  = "${G}`, "});"]],
    ["not-a-script.txt", ["client({", OPTION, `  ${G}`, "});"]],
  ];

  it.each([["in order", [...SAFE, ...HELD_WHOLE]], ["in reverse", [...HELD_WHOLE, ...SAFE].reverse()]] as [string, [string, string[]][]][])("prints with a key's name, in the finding's own excerpt, with every file in one run, %s", (_label, files) => {
    const out = excerpts(files);
    const linesOf = (file: string): string[] => out.find((row) => row.location === `${file}:1`)!.sourceSnippet!.lines;
    expect(linesOf("key.ts")).toEqual([WITHHELD_LINE, "  apiKey: [REDACTED]", OPTION]);
    expect(linesOf("literal.ts")).toEqual([WITHHELD_LINE, WITHHELD_LINE, OPTION]);
    expect(linesOf("last.js")).toEqual([WITHHELD_LINE, OPTION, WITHHELD_LINE]);
    expect(linesOf("crlf.ts")).toEqual([WITHHELD_LINE, OPTION, WITHHELD_LINE]);
    for (const value of [G, H]) expect(JSON.stringify(out)).not.toContain(value);
  });

  it.each(HELD_WHOLE)("does not print where a value is or may be: %s", (...file) => {
    const [row] = excerpts([file]);
    expect(row!.sourceSnippet!.lines).toEqual(row!.sourceSnippet!.lines.map(() => WITHHELD_LINE));
  });

  it.each([
    ["arrays", "[", "]"], ["object literals", "{a:", "}"], ["object literals passed to calls", "f({a:", "})"], ["parentheses", "(", ")"],
  ])("stays withheld in a file whose %s nest too deep to parse, and prints in the ordinary file read after it", (_label, open, close) => {
    // Both files hold `(q)` at one place.
    const deep = ["const p = (q); export const ai = new Client({", OPTION, "});", `export const nested = ${open.repeat(20_000)}1${close.repeat(20_000)};`];
    const ordinary = ["const p = (q) => q; export const ai = new Client({", OPTION, "});"];
    const texts: Record<string, string> = { "deep.ts": deep.join("\n"), "ordinary.ts": ordinary.join("\n") };
    const parsed = parseSemgrepFindings({ results: annotateSemgrepResults("/scan", [matchOf("deep.ts", 1, 3), matchOf("ordinary.ts", 1, 3)]) });
    const out = attachSourceExcerpts(parsed, (path) => texts[path]);
    expect(out[0]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, WITHHELD_LINE, WITHHELD_LINE]);
    expect(out[1]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, OPTION, WITHHELD_LINE]);
  });

  it("stays withheld where another credential finding names the line, and in every other finding's excerpt", () => {
    const [file, lines] = SAFE[0]!;
    const named = excerpts([[file, lines]], secretRow([file, 3, [3, 3], lines]));
    expect(named[0]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, "  apiKey: [REDACTED]", WITHHELD_LINE]);
    const beside = excerpts([[file, lines]], neighbour(file, 1));
    expect(beside[1]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, WITHHELD_LINE, WITHHELD_LINE]);
  });
});

describe("a file too large to read for its values", () => {
  it("has every trace line withheld, since the end of the value is not read", () => {
    const lines = ["// first", `const api_key = \`${A}`, B, `${C}\`;`, "use(api_key);"];
    const text = `${lines.join("\n")}\n${"// filler\n".repeat(210_000)}`;
    const traced: Finding = { ...neighbour("t.ts", 5), taintTrace: { source: { line: 3, text: lines[2]! }, intermediates: [], sink: { line: 5, text: lines[4]! } } };
    const [, out] = attachSourceExcerpts([secretRow(["t.ts", 2, [2, 4], lines]), traced], () => text);
    expect(out!.sourceSnippet).toBeUndefined();
    expect(out!.taintTrace).toEqual({ source: { line: 3, text: WITHHELD_LINE }, intermediates: [], sink: { line: 5, text: WITHHELD_LINE } });
  });
});

describe("credentialValueLines keeps to the value", () => {
  const extra = (path: string, text: string, ...reported: number[]): number[] => [...credentialValueLines(path, text, new Set(reported))].sort((a, b) => a - b);

  it("adds nothing for a value that ends on its line", () => {
    expect(extra("a.ts", "const a = 1;\nconst key = \"x\";\nconst b = `m\nn`;\n", 2)).toEqual([]);
    expect(extra("a.yml", "a:\n  key: x\n  b: |\n    c\n    d\n", 2)).toEqual([]);
    expect(extra("a.env", "A=1\nKEY=x\nB=2\n", 2)).toEqual([]);
    expect(extra("a.env", "KEY=x==\nB=2\n", 1)).toEqual([]);
    expect(extra("a.py", "if ready:\n  key = \"x\"\n  run(key)\n", 2)).toEqual([]);
    expect(extra("a.json", "{\n  \"key\": \"x\",\n  \"b\": \"y\"\n}\n", 2)).toEqual([]);
    expect(extra("a.md", "# A\nThe key is x and it's the client's.\nDon't share it.\n", 2)).toEqual([]);
    expect(extra("a.sh", "KEY=x # don't commit\necho hi\n", 1)).toEqual([]);
    expect(extra("a.sh", "KEY=x # 5\" wide\necho hi\n", 1)).toEqual([]);
    expect(extra("a.sql", "set k = 1; -- 5\" wide\nselect 1;\n", 1)).toEqual([]);
    expect(extra("a.conf", "key x; # it's the client's\nb 1;\n", 1)).toEqual([]);
  });

  it("is not put out of step by a stray quote mark above the reported line", () => {
    expect(extra("a.sh", "# 5\" wide\necho it\\'s\necho '\nexport KEY='x\ny\nz'\necho hi\n", 4)).toEqual(expect.arrayContaining([5, 6]));
  });

  it("keeps a quote open after a marker the format is not known to have", () => {
    expect(extra("a.conf", "a 1;\nkey # \"x\ny\nz\";\nb 1;\n", 2)).toEqual(expect.arrayContaining([3, 4]));
  });

  it("withholds to the end of the file a quote that never closes", () => {
    expect(extra("a.env", "A=1\nKEY=\"x\ny\nz\n", 2)).toEqual([3, 4, 5]);
  });

  it("withholds from the reported line on when the file nests too deep to parse", () => {
    expect(extra("a.ts", `const a = 1;\nconst key = "x";\nconst b = ${"(".repeat(200_000)};\n`, 2)).toEqual([3, 4]);
  });

  it("a file that nests too deep leaves the reader clean for the next file", () => {
    // Both files hold `(q)` at one place.
    const deep = ["const key = `${(q)}`;", `const nested = ${"[".repeat(20_000)}1${"]".repeat(20_000)};`];
    const next = [`const key = \`\${(q) => q}${A}`, B, `${C}\`;`, "export const z = 1;"];
    const texts: Record<string, string> = { "deep.ts": deep.join("\n"), "next.ts": next.join("\n") };
    const rows = [secretRow(["deep.ts", 1, [1, 2], deep]), secretRow(["next.ts", 1, [1, 3], next]), neighbour("next.ts", 3)];
    const out = attachSourceExcerpts(rows, (path) => texts[path]);
    expect(out[1]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, WITHHELD_VALUE_LINE, WITHHELD_VALUE_LINE]);
    expect(out[2]!.sourceSnippet!.lines).toEqual([WITHHELD_LINE, WITHHELD_VALUE_LINE, WITHHELD_VALUE_LINE, "export const z = 1;"]);
  });

  it("reads a value in a run of commented-out lines", () => {
    expect(extra("a.ts", "// const key = `x\n// y\n// z`;\nconst b = 1;\n", 1)).toEqual([2, 3]);
    expect(extra("a.yml", "# key: \"x\n#   y\n#   z\"\nb: 1\n", 1)).toEqual([2, 3]);
  });
});

describe("the reader's work is in proportion to the file", () => {
  const all = (text: string): Set<number> => new Set(text.split("\n").map((_line, i) => i + 1));
  it.each([
    ["an open quote on every line", "a.env", (n: number) => "K='\n".repeat(n)],
    ["heredocs that share one end", "a.sh", (n: number) => `${"cat <<A\n".repeat(n)}A\n`],
    ["lines under one block header", "a.ini", (n: number) => `k: |\n${" abc\n".repeat(n)}`],
    ["one long line of padding", "a.ini", (n: number) => `k:\n ${"=".repeat(n * 4)}x\n`],
    ["one long element", "a.xml", (n: number) => `<a>${"x".repeat(n * 4)}<\n`],
    ["one long joined string", "a.ts", (n: number) => `const k = ${"\"a\" +\n".repeat(n)}"a";\n`],
  ])("%s, every line reported", (_label, path, make) => {
    const [small, large] = [make(4_000), make(32_000)];
    const [smallLines, largeLines] = [all(small), all(large)];
    const base = cpuMsPerPass(() => credentialValueLines(path, small, smallLines));
    const grown = cpuMsPerPass(() => credentialValueLines(path, large, largeLines));
    // Eight times the lines: about 8 when linear, 64 when quadratic.
    expect(grown).toBeLessThan(base * 24 + 20);
  });
});
