// GitLab#3367: a pnpm-lock.yaml can hold two YAML documents, and a reader that parses the text on its own takes pnpm's
// packages for the project's or fails. This finds each YAML parse in a first-party file that names the lockfile, and
// holds its argument to pnpmLockfileDocuments (src/sbom.ts) or to a reviewed reason. GitLab#3669: a file that names
// pnpm-workspace.yaml is held the same way, since readWorkspaceYaml (src/client-workspace-yaml.ts) is that file's one parser.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const REVIEWED: Record<string, string> = {
  "corpus-dependency-preparation.ts#lockfileHasInstalledPackages: parseYaml(resolvePnpmLockfileMerges(text))": "a second document makes the parse throw, and the catch answers that packages are installed",
  "corpus-dependency-preparation.ts#lockfileLifecycleReason: parseYaml(resolvePnpmLockfileMerges(text))": "a second document makes the parse throw, and the catch answers that the metadata could not be read",
  "corpus-dependency-preparation.ts#pnpmLockIsReproducible: parseYaml(resolvePnpmLockfileMerges(text))": "a second document makes the parse throw, and the catch answers not reproducible",
  "fix/verify-harness.ts#extractRunCommands: parse(yaml)": "a CI workflow file, not the lockfile",
  "quality-scan.ts#knipToFindings: parsedOnce(\"yaml\", key, yamlHoldsCatalog)": "the word names a memo and loads no module; yamlHoldsCatalog reads the text with readWorkspaceYaml",
  "review-scope.ts#parseLockfile: parseAllDocuments(text, { uniqueKeys: true, merge: false })": "parses every document and rates a file that is not exactly one as not read",
  "sbom.ts#(module): parseYaml(resolvePnpmLockfileMerges(text))": "asks whether a lockfile is empty; a second document makes the parse throw, and the caller answers that it is not proven empty",
  "sbom.ts#pnpmLockfileDocuments: parseAllDocuments(plain)": "the splitter itself",
  "sbom.ts#pnpmYaml: parseAllDocuments(text, { lineCounter: counter, schema: \"core\", resolveKnownTags: false })": "called by parsePnpmLock alone, with the splitter's two documents one at a time",
  "sbom.ts#pnpmRanges: parseYaml(text)": "called once, by parsePnpmLock, with the project document",
};

const PARSERS = new Set(["parse", "parseDocument", "parseAllDocuments"]);
const SPLITTER = "pnpmLockfileDocuments(";

/** Each parse in `text` whose argument does not come from the splitter, as `<function>: <call>`. */
function unsplitParses(text: string): string[] {
  const file = ts.createSourceFile("reader.ts", text, ts.ScriptTarget.Latest, true);
  const parsers = new Set<string>();
  const namespaces = new Set<string>();
  const out: string[] = [];
  const enclosing = (node: ts.Node): string => {
    for (let at: ts.Node | undefined = node; at; at = at.parent) if (ts.isFunctionDeclaration(at) && at.name) return at.name.text;
    return "(module)";
  };
  const report = (node: ts.Node): void => { out.push(`${enclosing(node)}: ${node.getText().replace(/\s+/g, " ")}`); };
  // Text comes from the splitter when the splitter is called in the expression, in the initializer of the variable it
  // names, or in the receiver of the method whose callback it is a parameter of.
  const fromSplitter = (argument: ts.Expression | undefined): boolean => {
    if (!argument) return false;
    const plain = ts.isNonNullExpression(argument) ? argument.expression : argument;
    if (!ts.isIdentifier(plain)) return plain.getText().includes(SPLITTER);
    const names = (binding: ts.BindingName): boolean => ts.isIdentifier(binding) ? binding.text === plain.text : binding.elements.some((element) => ts.isBindingElement(element) && names(element.name));
    for (let at: ts.Node = plain; at.parent; at = at.parent) {
      if (ts.isBlock(at)) {
        const declared = at.statements.filter(ts.isVariableStatement).flatMap((statement) => [...statement.declarationList.declarations]).find((declaration) => names(declaration.name));
        if (declared) return declared.initializer?.getText().includes(SPLITTER) ?? false;
      }
      if (ts.isFunctionLike(at) && at.parameters.some((parameter) => names(parameter.name))) {
        return ts.isCallExpression(at.parent) && ts.isPropertyAccessExpression(at.parent.expression) && at.parent.expression.expression.getText().includes(SPLITTER);
      }
    }
    return false;
  };
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      if (!ts.isStringLiteral(node.moduleSpecifier) || node.moduleSpecifier.text !== "yaml") return;
      const { name, namedBindings } = node.importClause ?? {};
      if (name) namespaces.add(name.text);
      if (namedBindings && ts.isNamespaceImport(namedBindings)) namespaces.add(namedBindings.name.text);
      if (namedBindings && ts.isNamedImports(namedBindings)) for (const element of namedBindings.elements) if (PARSERS.has((element.propertyName ?? element.name).text)) parsers.add(element.name.text);
      return;
    }
    // A module loaded at run time has no name to follow.
    if (ts.isCallExpression(node) && node.arguments.some((argument) => ts.isStringLiteralLike(argument) && argument.text === "yaml")) report(node);
    const parser = ts.isIdentifier(node) && parsers.has(node.text) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)
      || ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && namespaces.has(node.expression.text) && PARSERS.has(node.name.text);
    if (parser) {
      const call = ts.isCallExpression(node.parent) && node.parent.expression === node ? node.parent : undefined;
      if (!call || !fromSplitter(call.arguments[0])) report(call ?? node.parent);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

const root = import.meta.dirname;

describe("first-party readers of a pnpm lockfile or workspace file (GitLab#3367, GitLab#3669)", () => {
  it("each parse the splitter's documents or carry a reviewed reason", () => {
    const files = readRecursiveSafe(root).filter((path) => /\.(?:[cm]?[jt]s|tsx)$/.test(path) && !/\.test\.ts$/.test(path))
      .map((path) => ({ path, text: readFileSync(join(root, path), "utf8") })).filter(({ text }) => /pnpm-(?:lock|workspace)/.test(text) && /["'`]yaml["'`]/.test(text));
    expect(files.map(({ path }) => path)).toEqual(expect.arrayContaining(["sbom.ts", "scan/dep-review-queue.ts", "scan/importer-declarations.ts", "scan/lockfile-artifact-source.ts"]));
    const unsplit = files.flatMap(({ path, text }) => unsplitParses(text).map((parse) => `${path}#${parse}`));
    // A reviewed parse is asked for only while its file names either file, which is what brings the file in here.
    const named = new Set(files.map(({ path }) => path));
    expect(unsplit.sort()).toEqual(Object.keys(REVIEWED).filter((key) => named.has(key.slice(0, key.indexOf("#")))).sort());
  });

  const read = `function read(text: string) { const lock = `;
  it.each([
    ["beside a split one", `import { parse } from "yaml";\nfunction a(t: string) { return parse(pnpmLockfileDocuments(t)[0]); }\n${read}parse(text); }`, "read: parse(text)"],
    ["under a single-quoted import", `import { parse as y } from 'yaml';\n${read}y(text); }`, "read: y(text)"],
    ["through a namespace", `import * as YAML from "yaml";\n${read}YAML.parseDocument(text); }`, "read: YAML.parseDocument(text)"],
    ["through a default import", `import YAML from "yaml";\n${read}YAML.parse(text); }`, "read: YAML.parse(text)"],
    ["handed on as a value", `import { parse } from "yaml";\n${read}[text].map(parse); }`, "read: [text].map(parse)"],
    ["of a module loaded at run time", `${read}(await import("yaml")).parse(text); }`, "read: import(\"yaml\")"],
    ["of a variable that holds the raw text", `import { parse } from "yaml";\nfunction read(text: string) { const [project] = pnpmLockfileDocuments(text); const raw = text; return [parse(project), parse(raw)]; }`, "read: parse(raw)"],
  ])("reports a raw parse %s", (_shape, text, parse) => {
    expect(unsplitParses(text)).toEqual([parse]);
  });
});
