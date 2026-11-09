import { existsSync, readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { loadHeavyRegistry, selectHeavyWorkloads, type HeavyRegistry as Registry, type HeavyWorkload as Workload } from "./heavy-test-plan.mjs";

// GitLab #1758: a heavy workload is scheduled only when a changed path is in its `paths` list, so a
// first-party module its test file imports but that the list omits can change without the file running.
// This reads the same import statements the file has, so a new import turns the check red instead of
// waiting for someone to remember the list.

// An import left out of a workload's list on purpose. `src/heavy-test-plan.test.ts` ("skips ... planner ... PRs")
// holds that a change to the planner schedules no heavy workload, and the planner's own behavior is checked in
// the light suite, so scheduling the effectiveness registry on it would only add a hosted run.
const DISCLOSED: Record<string, Record<string, string>> = {
  "effectiveness-registry": { "src/heavy-test-plan.mjs": "planner changes are held to schedule no heavy workload by src/heavy-test-plan.test.ts" },
};

const root = join(import.meta.dirname, "..");

/** Module specifiers that exist at run time: type-only imports are erased, so changing them leaves the test unchanged. */
function runtimeSpecifiers(source: string): string[] {
  const specifiers: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause;
      const bindings = clause?.namedBindings;
      const typeOnly = clause !== undefined && (clause.isTypeOnly
        || (clause.name === undefined && bindings !== undefined && ts.isNamedImports(bindings) && bindings.elements.length > 0 && bindings.elements.every((element) => element.isTypeOnly)));
      if (!typeOnly) specifiers.push(node.moduleSpecifier.text);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && !node.isTypeOnly) {
      specifiers.push(node.moduleSpecifier.text);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0])) {
      specifiers.push(node.arguments[0].text);
    }
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile("imports.ts", source, ts.ScriptTarget.Latest, true));
  return specifiers;
}

/** First-party modules a file imports directly, as repository-relative paths. Package imports are not ours to schedule. */
function firstPartyImports(file: string, read: (path: string) => string | undefined = (path) => existsSync(join(root, path)) ? readFileSync(join(root, path), "utf8") : undefined): string[] {
  const source = read(file);
  if (source === undefined) throw new Error(`cannot read ${file}`);
  const found = new Set<string>();
  for (const fileName of runtimeSpecifiers(source)) {
    if (!fileName.startsWith(".")) continue;
    const target = normalize(join(dirname(file), fileName));
    for (const candidate of [target.replace(/\.js$/, ".ts"), target.replace(/\.mjs$/, ".mts"), target, `${target}.ts`]) {
      if (read(candidate) !== undefined && /\.(?:ts|mts|mjs|js)$/.test(candidate)) { found.add(candidate); break; }
    }
  }
  return [...found].sort();
}

/** The imports of `workload.testFile` that no `paths` rule, global path or the file itself would schedule it for. */
function unscheduledImports(registry: Registry, workload: Workload, read?: (path: string) => string | undefined): string[] {
  return firstPartyImports(workload.testFile, read).filter((path) => {
    const plan = selectHeavyWorkloads(registry, [path]);
    return !plan.selected.includes(workload.id) && !registry.globalPaths.includes(path) && !(path in (DISCLOSED[workload.id] ?? {}));
  });
}

describe("heavy workload path lists cover what their test file imports (GitLab #1758)", () => {
  const registry = loadHeavyRegistry();

  it.each(registry.workloads.map((workload) => [workload.id, workload] as const))("%s schedules on a change to any first-party module its test file imports", (_id, workload) => {
    expect(unscheduledImports(registry, workload)).toEqual([]);
  });

  it("keeps every disclosed omission real: a disclosure for an import that is now listed or gone fails", () => {
    for (const [id, omissions] of Object.entries(DISCLOSED)) {
      const workload = registry.workloads.find((candidate) => candidate.id === id)!;
      for (const path of Object.keys(omissions)) {
        expect(firstPartyImports(workload.testFile), `${id} no longer imports ${path}`).toContain(path);
        expect((selectHeavyWorkloads(registry, [path])).selected, `${id} now lists ${path}`).not.toContain(id);
      }
    }
  });

  it("names the corpus-cache-preflight helpers the issue reported", () => {
    const workload = registry.workloads.find((candidate) => candidate.id === "corpus-cache-preflight")!;
    expect(firstPartyImports(workload.testFile)).toEqual(expect.arrayContaining(["src/process-group-cpu.ts", "src/fs-walk.ts", "src/cli/corpus-preflight-teardown-test-support.ts"]));
  });

  it("fails when an imported module is missing from the list (planted import)", () => {
    const workload: Workload = { id: "planted", testFile: "src/planted.test.ts", weightSeconds: 1, paths: ["src/listed.ts"] };
    const files: Record<string, string> = {
      "src/planted.test.ts": 'import "./listed.js"; import "./unlisted.js"; import "vitest"; import type { T } from "./type-only.js"; import { type U } from "./type-only.js";',
      "src/listed.ts": "", "src/unlisted.ts": "", "src/type-only.ts": "",
    };
    const planted = { workloads: [workload], globalPaths: [] } as unknown as Registry;
    expect(unscheduledImports(planted, workload, (path) => files[path])).toEqual(["src/unlisted.ts"]);
    const complete = { ...workload, paths: ["src/listed.ts", "src/unlisted.ts"] };
    expect(unscheduledImports({ ...planted, workloads: [complete] }, complete, (path) => files[path])).toEqual([]);
  });
});
