import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { AUDITED_FOLDER_REFUSAL, AUDITED_FOLDER_UNRESOLVED } from "../scan/common.js";
import { gitRefusalOf } from "../scan/git-probe.js";
import { createQuickScanTestHarness } from "./quick-scan-test-support.js";

// GitLab #1663: run-audit.ts is a script whose RunContext is built at module top level, so its
// wiring is only exercised by running a whole audit (the heavy tier). The M1 probe's
// git-history note reads ctx.gitRefusal; if run-audit stops supplying it, a refusal is again reported
// as "not a git repository root". This pins the one property that carries the fact: the context
// literal binds `gitRefusal` to the `gitRefusalOf` imported from the git probe module.
const SOURCE = readFileSync(new URL("./run-audit.ts", import.meta.url), "utf8");
const file = ts.createSourceFile("run-audit.ts", SOURCE, ts.ScriptTarget.Latest, true);

function contextLiteral(): ts.ObjectLiteralExpression {
  let found: ts.ObjectLiteralExpression | undefined;
  file.forEachChild(function visit(node): void {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === "ctx"
      && node.initializer && ts.isObjectLiteralExpression(node.initializer)) found = node.initializer;
    node.forEachChild(visit);
  });
  if (!found) throw new Error("run-audit.ts no longer builds its RunContext as `const ctx = { ... }`; update this guard");
  return found;
}

describe("run-audit supplies the git refusal to the M1 probe (#1663)", () => {
  it("binds ctx.gitRefusal to gitRefusalOf from the git probe module", () => {
    const property = contextLiteral().properties.find((p) => p.name && ts.isIdentifier(p.name) && p.name.text === "gitRefusal");
    expect(property, "ctx has no gitRefusal property").toBeDefined();
    expect(ts.isPropertyAssignment(property!) && ts.isIdentifier(property.initializer) && property.initializer.text).toBe("gitRefusalOf");
    const imported = file.statements.some((s) => ts.isImportDeclaration(s)
      && ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text === "../scan/git-probe.js"
      && s.importClause?.namedBindings !== undefined && ts.isNamedImports(s.importClause.namedBindings)
      && s.importClause.namedBindings.elements.some((e) => e.name.text === "gitRefusalOf"));
    expect(imported).toBe(true);
  });

  it("gitRefusalOf is the real function, answering undefined for a directory git can read as a non-repository and that holds no `.git` entry", () => {
    expect(typeof gitRefusalOf).toBe("function");
    // Not "/": the walk for a `.git` entry reads the whole tree below the folder, and a runner's root holds its own checkout's.
    const empty = mkdtempSync(join(tmpdir(), "harvey-no-history-"));
    try {
      expect(gitRefusalOf(empty)).toBeUndefined();
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });
});

// GitLab#3163, 182-S1-1: run-audit resolves its target once and refuses, with exit 2 and no output file, a folder the two readings
// (the system's and the text's) do not name as one, or one the system fails to resolve while the text names a folder that exists.
describe("run-audit refuses a target whose readings differ or cannot be resolved (GitLab#3163)", () => {
  const { run, cleanup } = createQuickScanTestHarness({ timeoutMs: 25_000 });
  afterEach(cleanup);
  const RUN_AUDIT = new URL("./run-audit.ts", import.meta.url).pathname;

  it("derives the audited folder from the one checked resolution, and starts nothing before it", () => {
    const text = SOURCE;
    expect(text).toContain("const targetDir = \"real\" in auditedFolder ? auditedFolder.real : resolve(targetArg);");
    expect(text.indexOf("resolveAuditedFolder(targetArg)")).toBeGreaterThan(-1);
    expect(text.indexOf("resolveAuditedFolder(targetArg)")).toBeLessThan(text.indexOf("const targetDir ="));
    expect(text.match(/resolve\(targetArg\)/g)?.length).toBe(1);
  });

  const shapes: [string, (top: string) => string, string][] = [
    ["a live link and a parent step", (top) => { symlinkSync(join(top, "repo", "sub"), join(top, "link")); return join(top, "link"); }, AUDITED_FOLDER_REFUSAL],
    ["a broken link and a parent step", (top) => { symlinkSync(join(top, "gone"), join(top, "broken")); return join(top, "broken"); }, AUDITED_FOLDER_UNRESOLVED],
    ["a link that points at itself and a parent step", (top) => { symlinkSync("selfloop", join(top, "selfloop")); return join(top, "selfloop"); }, AUDITED_FOLDER_UNRESOLVED],
  ];
  it.each(shapes)("exits 2 with the one-line reason, writes no file and audits nothing for %s", async (_label, make, sentence) => {
    const top = mkdtempSync(join(tmpdir(), "harvey-audit-folder-"));
    for (const [path, text] of [["repo/package.json", "{}\n"], ["repo/sub/.keep", "\n"], ["dist/chunks/main.js", "decoy\n"], ["index.js", "decoy\n"]] as const) {
      mkdirSync(join(top, path, ".."), { recursive: true });
      writeFileSync(join(top, path), text);
    }
    const link = make(top);
    const findingsOut = join(top, "engagement.json");
    const coverageOut = join(top, "coverage.json");
    const failure = await run([RUN_AUDIT, `${link}/..`, "--findings-out", findingsOut, "--out", coverageOut]).then(() => "", (error: unknown) => String(error));
    expect(failure).toContain("exit 2");
    expect(failure).toContain(sentence);
    expect(failure).not.toContain(top);
    expect(failure).not.toContain("Full audit");
    expect(existsSync(findingsOut)).toBe(false);
    expect(existsSync(coverageOut)).toBe(false);
  });
});
