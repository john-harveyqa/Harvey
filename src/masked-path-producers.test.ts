// GitLab#4371: the document step records a name a producer masked by rebuilding what the shared path steps print for it
// (producerSpellings, src/scan/evidence-label.ts). A producer that masks a path any other way writes a form that step does not
// look for, so the name is not recorded and a later audit prints it. This finds the calls that hand the credential rules a
// path or a name, in every module under src/.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const SRC = fileURLToPath(new URL(".", import.meta.url));
// The shared steps themselves.
const SHARED = new Set(["scan/evidence-label.ts", "secret-redact.ts"]);
const MASKERS = /^redactSecrets/;
const PATH_LIKE = /path|file|folder|dir(?![a-z])|dirs|directory|name/i;

function sites(file: string, text: string): string[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const masker = (node: ts.Node): boolean => ts.isIdentifier(node) && MASKERS.test(node.text);
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const [first] = node.arguments;
      if (masker(node.expression) && first && PATH_LIKE.test(first.getText(source))) found.push(`${file}: ${first.getText(source)}`);
      // `paths.map(redactSecrets)`.
      else if (first && masker(first) && ts.isPropertyAccessExpression(node.expression) && PATH_LIKE.test(node.expression.expression.getText(source))) found.push(`${file}: ${node.expression.expression.getText(source)}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

// Each entry is spelled by a step producerSpellings rebuilds, or names nothing of the client's tree.
const REVIEWED = [
  // printedTreeName, which producerSpellings calls.
  "client-path-text.ts: Buffer.from(name).toString()",
  // shownPath: printedPath over the same value hidden first.
  "simplify-scan.ts: Buffer.from(path).toString()",
  // A variable name in a line of source, quoted as evidence.
  "scan/source-excerpt.ts: nameOf(match)",
  // A package's alias and version in a lockfile, not an entry of the tree.
  "scan/dependencies.ts: aliasForReport(`npm:${key.name}@${key.version}`)",
];

describe("a path is masked by a shared step", () => {
  it("finds a masking call on a path, directly or over a list", () => {
    expect(sites("x.ts", "const a = redactSecrets(filePath, held); const b = paths.map(redactSecrets); const c = redactSecrets(message);")).toEqual(["x.ts: filePath", "x.ts: paths"]);
  });

  it("has no masking call on a path outside the reviewed list", () => {
    const modules = readRecursiveSafe(SRC).filter((file) => file.endsWith(".ts") && !/\.test\.ts$|(^|\/)__fixtures__\//.test(file) && !SHARED.has(file));
    expect(modules.length).toBeGreaterThan(100);
    const found = modules.flatMap((file) => {
      const text = readFileSync(join(SRC, file), "utf8");
      return text.includes("redactSecrets") ? sites(file, text) : [];
    });
    expect(found.sort()).toEqual([...REVIEWED].sort());
  });
});
