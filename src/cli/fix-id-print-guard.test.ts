// GitLab #3916: keeps the class closed. In the commands of the fix tier, a finding id that reaches a console call or a
// built string goes through one of the functions that make it safe. A source scan: it reads an expression's names, so an
// id first copied into a variable called something else is not seen.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { fixArtifactStem } from "../fix/interactive.js";
import { readEntriesLstatSafe } from "../fs-walk.js";

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const FILES = readEntriesLstatSafe(CLI_DIR)
  .map((entry) => entry.name)
  .filter((name) => /^(fix-[a-z-]+|validate-findings)\.ts$/.test(name) && !name.endsWith(".test.ts"))
  .sort();

// `quoted` joins a validator's lines, each through redactTerminalLine (audit-replay-delivery.ts, render.mjs).
const SAFE = new Set(["redactTerminalLine", "shownFindingId", "fixArtifactStem", "quoted"]);
const HOLDS_ID = /^(id|findingId|findingIds|awaitingImplementer|notApproved|unknownApprovedIds|order)$/;

// The calls that put a line on the terminal: the console, and the callbacks a command module is handed.
const PRINTS = /^(console|io)\.\w+$/;

function unsafeIds(source: string, names: RegExp = HOLDS_ID): string[] {
  const file = ts.createSourceFile("x.ts", source, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const read = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && SAFE.has(node.expression.text)) return;
    // A document written as JSON is not a line of the terminal, and its ids must stay as written.
    if (ts.isCallExpression(node) && node.expression.getText() === "JSON.stringify") return;
    // A count prints no id.
    if (ts.isPropertyAccessExpression(node) && node.name.text === "length") return;
    // shownFindingId's result, held as `id`: each of its fields is already safe.
    if (ts.isPropertyAccessExpression(node) && /^(shown|argument|note)$/.test(node.name.text)) return;
    // `ids.map((id) => redactTerminalLine(id))`: what is printed is what the callback returns.
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "map") {
      node.arguments.forEach(read);
      return;
    }
    if (ts.isArrowFunction(node)) return read(node.body);
    if (ts.isIdentifier(node) && names.test(node.text)) found.push(node.parent.getText());
    ts.forEachChild(node, read);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && PRINTS.test(node.expression.getText())) return node.arguments.forEach(read);
    // A string built outside a console call is printed by one later.
    if (ts.isTemplateExpression(node)) return node.templateSpans.forEach((span) => read(span.expression));
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

describe("finding ids printed by the fix tier's commands (GitLab #3916)", () => {
  it("reports an id printed as written and accepts one that is made safe", () => {
    expect(unsafeIds("console.log(`x ${e.finding.id}`);")).toHaveLength(1);
    expect(unsafeIds("console.log(result.notApproved.join(', '));")).toHaveLength(1);
    expect(unsafeIds("const line = `x ${findingId}.diff`;")).toHaveLength(1);
    expect(unsafeIds("console.log(order.map((id) => id).join());")).not.toHaveLength(0);
    expect(unsafeIds("console.log(order.map((id) => redactTerminalLine(id)).join(), `${id.shown} ${fixArtifactStem(finding.id)}`);")).toEqual([]);
  });

  it("finds none in any of them", () => {
    expect(FILES).toEqual(expect.arrayContaining(["fix-dry-run.ts", "fix-execute.ts", "fix-interactive.ts", "fix-plan.ts", "fix-verify.ts", "validate-findings.ts"]));
    for (const name of FILES) expect(unsafeIds(readFileSync(join(CLI_DIR, name), "utf8")), name).toEqual([]);
  });
});

// Every first-party module that validates a findings document and prints to the terminal, in a folder of src or the
// report renderer, not only the commands of src/cli.
const REPO_ROOT = join(CLI_DIR, "..", "..");
function sourcesUnder(dir: string): { name: string; source: string }[] {
  return readEntriesLstatSafe(join(REPO_ROOT, dir)).flatMap((entry) => {
    const name = `${dir}/${entry.name}`;
    if (entry.isDirectory) return sourcesUnder(name);
    return /\.(ts|mjs)$/.test(entry.name) && !entry.name.endsWith(".test.ts") ? [{ name, source: readFileSync(join(REPO_ROOT, name), "utf8") }] : [];
  });
}

// The duplicate-id error of src/findings.ts quotes the id as written, so each command makes it safe where it prints it.
describe("validation errors printed by the commands that read a findings document (GitLab #3916)", () => {
  const readers = [...sourcesUnder("src"), ...sourcesUnder("report-template")].filter(
    ({ source }) => /\b(admitStoredFindings|admitStoredReport|validateFindings)\(/.test(source) && /\b(console|io)\.\w+\(/.test(source),
  );

  it("prints none as written", () => {
    expect(readers.map((r) => r.name)).toEqual(expect.arrayContaining(["report-template/render.mjs", "src/investor-summary-command.ts", "src/cli/validate-conservation.ts", "src/cli/validate-findings.ts"]));
    for (const { name, source } of readers) {
      expect(unsafeIds(source, /^errors$/), name).toEqual([]);
      // Each loop over a list of errors names its variable, which means something only inside that loop.
      for (const [loop, variable] of source.matchAll(/for \(const (\w+) of [\w.]*(?:errors|lines)\b.*/g)) {
        expect(unsafeIds(loop, new RegExp(`^${variable}$`)), name).toEqual([]);
      }
    }
  });
});

describe("fixArtifactStem (GitLab #3915)", () => {
  it("keeps an upper-case id as written and gives every other id its own name, also on a file system that ignores case", () => {
    for (const id of ["CAL-UNUSED-PARAM", "M1-SEM-01", "M4_DUP.2"]) expect(fixArtifactStem(id)).toBe(id);
    const ids = ["SEC-GL-source-1", "SEC-GL-SOURCE-1", "sec-gl-source-1", "a/b", "a_b", "a\\b", "a b", "..", ".", "../x", "x\n", "x\x9b", "x\ud800", "x\udc00", "x\ufffd", "\u00e9", "e\u0301", `${"A".repeat(300)}1`, `${"A".repeat(300)}2`];
    const stems = ids.map(fixArtifactStem);
    expect(new Set(stems.map((s) => s.toLowerCase())).size).toBe(ids.length);
    for (const stem of stems) {
      expect(stem).toMatch(/^[A-Za-z0-9_-][A-Za-z0-9._~-]*$/);
      expect(stem.length).toBeLessThanOrEqual(113);
    }
  });
});
