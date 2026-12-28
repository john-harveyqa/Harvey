// GitLab #2078 (from #1119 criterion 3): scoring, classification, drift explanation and free-tier
// policy live in small typed modules that hold no target and no target history. They take the
// loaded records as arguments; the registry (external-corpus.ts) and the baseline files own the
// targets.
//
// The modules are discovered, not listed: every `./corpus-*` module external-corpus.ts imports or
// re-exports from is held to the rules below unless EXEMPT names it with the reason. A new policy
// module the registry starts using is covered the day it is imported.
//
// What is checked is code, not prose: string literals, template text and identifiers. A comment
// may still name the target whose measurement motivated a rule.

import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { CORPUS_MODULE_KEYS, loadCorpusBaselines } from "./corpus-baseline-schema.js";
import { EXTERNAL_CORPUS } from "./external-corpus.js";

const EXEMPT: Record<string, string> = {
  "./corpus-baseline-schema.js": "the loader: it reads the baseline files, which is the one place file reads belong",
};
// A policy module that grows past this is no longer one concern. MEASURED 2026-12-25: the largest is 251 lines.
const MAX_LINES = 300;

const read = (name: string): string => readFileSync(new URL(name, import.meta.url), "utf8");
const parse = (name: string, text: string): ts.SourceFile => ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);

function moduleSpecifiers(source: ts.SourceFile): { specifier: string; typeOnly: boolean }[] {
  const out: { specifier: string; typeOnly: boolean }[] = [];
  for (const statement of source.statements) {
    if ((ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement)) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      const typeOnly = ts.isImportDeclaration(statement) ? statement.importClause?.isTypeOnly === true : statement.isTypeOnly;
      out.push({ specifier: statement.moduleSpecifier.text, typeOnly });
    }
  }
  return out;
}

const POLICY_MODULES = [...new Set(moduleSpecifiers(parse("external-corpus.ts", read("./external-corpus.ts"))).map((entry) => entry.specifier))]
  .filter((specifier) => specifier.startsWith("./corpus-") && !Object.hasOwn(EXEMPT, specifier))
  .map((specifier) => specifier.replace(/\.js$/, ".ts"))
  .sort();

const files = loadCorpusBaselines(EXTERNAL_CORPUS);
const identities = EXTERNAL_CORPUS.flatMap((target) => [target.slug, target.repo, target.commit, target.commit.slice(0, 12)]);
const histories = [...files.values()].flatMap((file) => [
  file.target.provenanceNote, file.target.securityVerdict, file.target.license, file.freeTier?.why ?? "",
  ...CORPUS_MODULE_KEYS.flatMap((module) => {
    const entry = file.modules[module];
    return !entry ? [] : entry.kind === "not-assessed" ? [entry.reason, entry.falsifier] : [entry.note, entry.kind === "finding-count" ? entry.floorClaimDisposition ?? "" : ""];
  }),
]);
const squash = (text: string): string => text.toLowerCase().replaceAll(/[^a-z0-9]/g, "");

/** Every way `text`, the source of the policy module `name`, holds a target or a piece of one's history. */
function policyProblems(name: string, text: string): string[] {
  const problems: string[] = [];
  const source = parse(name, text);
  for (const { specifier } of moduleSpecifiers(source)) {
    if (specifier === "./external-corpus.js") problems.push(`${name}: imports the registry (${specifier}); a policy module takes its records as arguments`);
    if (specifier === "node:fs" || specifier === "fs") problems.push(`${name}: reads files (${specifier}); the loader is the one place that does`);
  }
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      if (!(ts.isStringLiteral(node) && (ts.isImportDeclaration(node.parent) || ts.isExportDeclaration(node.parent)))) {
        for (const identity of identities) {
          if (new RegExp(`(^|[^A-Za-z0-9-])${identity.replaceAll(/[.*+?^${}()|[\]\\/]/g, "\\$&")}($|[^A-Za-z0-9-])`).test(node.text)) problems.push(`${name}: the literal ${JSON.stringify(node.text.slice(0, 60))} names ${identity}`);
        }
        if (node.text.length >= 30 && histories.some((history) => history.includes(node.text))) problems.push(`${name}: the literal ${JSON.stringify(node.text.slice(0, 60))} is text from a baseline file`);
      }
    } else if (ts.isIdentifier(node)) {
      for (const target of EXTERNAL_CORPUS) {
        if (squash(node.text).includes(squash(target.slug))) problems.push(`${name}: the identifier ${node.text} names ${target.slug}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  const lines = text.split("\n").length;
  if (lines > MAX_LINES) problems.push(`${name}: ${lines} lines, over the ${MAX_LINES} a single-concern policy module is held to`);
  return problems;
}

describe("corpus policy modules hold no target and no target history", () => {
  it("discovers the modules the registry delegates to", () => {
    expect(POLICY_MODULES).toEqual(["./corpus-drift-explanation.ts", "./corpus-free-tier.ts", "./corpus-module-classification.ts", "./corpus-records.ts", "./corpus-scoring.ts"]);
  });

  it("finds no target identity, baseline text, registry import or file read in any of them", () => {
    for (const name of POLICY_MODULES) expect(policyProblems(name, read(name)), name).toEqual([]);
  });

  // The gate has to fail when a target or its history is written into a policy module. Each row
  // appends one such line to the real source of every discovered module.
  const note = histories.find((history) => history.length > 80)!;
  const insertions: { what: string; line: string; problem: RegExp }[] = [
    { what: "a slug in a comparison", line: 'export const special = (slug: string): boolean => slug === "ghostfolio";', problem: /the literal "ghostfolio" names ghostfolio/ },
    { what: "a slug inside a message", line: "export const message = (n: number): string => `${n} rows on tanstack-com moved`;", problem: /names tanstack-com/ },
    { what: "a repository", line: `export const repo = ${JSON.stringify(EXTERNAL_CORPUS[0]!.repo)};`, problem: new RegExp(`names ${EXTERNAL_CORPUS[0]!.repo}`) },
    { what: "a pin", line: `export const pin = ${JSON.stringify(EXTERNAL_CORPUS[0]!.commit)};`, problem: /names [a-f0-9]{40}/ },
    { what: "a target-named function", line: "export function scoreCravabM4(): number { return 0; }", problem: /the identifier scoreCravabM4 names cravab/ },
    { what: "a baseline note", line: `export const history = ${JSON.stringify(note.slice(10, 70))};`, problem: /is text from a baseline file/ },
    { what: "an import of the registry", line: 'import { EXTERNAL_CORPUS } from "./external-corpus.js";', problem: /imports the registry/ },
    { what: "a file read", line: 'import { readFileSync } from "node:fs";', problem: /reads files/ },
  ];
  for (const { what, line, problem } of insertions) {
    it(`fails on ${what} written into a policy module`, () => {
      for (const name of POLICY_MODULES) {
        const problems = policyProblems(name, `${read(name)}\n${line}\n`);
        expect(problems.join("\n"), name).toMatch(problem);
      }
    });
  }

  it("fails on a module that has outgrown one concern", () => {
    const name = POLICY_MODULES[0]!;
    expect(policyProblems(name, `${read(name)}${"\n".repeat(MAX_LINES)}`).join("\n")).toMatch(/lines, over the 300/);
  });

  it("exempts only modules the registry really imports, each with its reason", () => {
    const imported = new Set(moduleSpecifiers(parse("external-corpus.ts", read("./external-corpus.ts"))).map((entry) => entry.specifier));
    for (const [specifier, reason] of Object.entries(EXEMPT)) {
      expect(imported.has(specifier), `${specifier} is exempt but no longer imported`).toBe(true);
      expect(reason.length).toBeGreaterThan(20);
    }
  });
});
