import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { classifyDryRunChanges } from "./dry-run-drift.js";

const parses = vi.hoisted(() => ({ count: 0 }));
vi.mock("typescript", async (importOriginal) => {
  const actual = await importOriginal<{ default: { createSourceFile: (...args: unknown[]) => unknown } }>();
  return { ...actual, default: { ...actual.default, createSourceFile: (...args: unknown[]) => { parses.count++; return actual.default.createSourceFile(...args); } } };
});

// The producer-graph walk is the only caller of ts.createSourceFile in dry-run-drift.ts, so counting its calls
// counts parsed modules: a memo hit parses nothing, a re-walk parses every module of the graph again (#1733).
const temporary: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const path of temporary.splice(0)) rmSync(path, { recursive: true, force: true });
});

function fixtureRepo(entry: string): string {
  const repo = mkdtempSync(join(tmpdir(), "dry-run-memo-"));
  temporary.push(repo);
  for (const directory of ["src/cli", "docs"]) mkdirSync(join(repo, directory), { recursive: true });
  writeFileSync(join(repo, "package.json"), '{"type":"module"}');
  writeFileSync(join(repo, "src/cli/dry-run.ts"), entry);
  for (const name of ["a", "b"]) writeFileSync(join(repo, `src/${name}.ts`), "export {};\n");
  return repo;
}

const parseCounter = (): (() => number) => {
  const baseline = parses.count;
  return () => parses.count - baseline;
};

describe("producer-graph walk memo (#1733)", () => {
  it("walks once for repeated calls over unchanged inputs and serves identical decisions", () => {
    const repo = fixtureRepo('import "../a.js";\n');
    const parsed = parseCounter();
    const first = classifyDryRunChanges(repo, ["src/a.ts"]);
    const afterFirst = parsed();
    expect(afterFirst).toBeGreaterThan(0);
    for (let call = 0; call < 4; call++) expect(classifyDryRunChanges(repo, ["src/a.ts"])).toEqual(first);
    expect(parsed()).toBe(afterFirst);
    expect(first).toMatchObject({ relevant: true, reason: "producer-dependency", matches: ["src/a.ts"] });
  });

  it("re-walks when a walked module's content changes, even to the same byte length", () => {
    const repo = fixtureRepo('import "../a.js";\n');
    const parsed = parseCounter();
    expect(classifyDryRunChanges(repo, ["src/b.ts"])).toMatchObject({ relevant: true, reason: "unknown" });
    const afterFirst = parsed();
    writeFileSync(join(repo, "src/cli/dry-run.ts"), 'import "../b.js";\n');
    expect(classifyDryRunChanges(repo, ["src/b.ts"])).toMatchObject({ relevant: true, reason: "producer-dependency", matches: ["src/b.ts"] });
    expect(parsed()).toBeGreaterThan(afterFirst);
  });

  it("re-walks when a previously missing import appears, clearing its unresolved edge", () => {
    const repo = fixtureRepo('import "../later.js";\n');
    const parsed = parseCounter();
    expect(classifyDryRunChanges(repo, ["src/later.ts"]).unresolved).toContain("src/cli/dry-run.ts -> ../later.js");
    const afterFirst = parsed();
    writeFileSync(join(repo, "src/later.ts"), "export {};\n");
    const after = classifyDryRunChanges(repo, ["src/later.ts"]);
    expect(after.unresolved).not.toContain("src/cli/dry-run.ts -> ../later.js");
    expect(after).toMatchObject({ reason: "producer-dependency", matches: ["src/later.ts"] });
    expect(parsed()).toBeGreaterThan(afterFirst);
  });

  it("keeps each repo root's result apart", () => {
    const one = fixtureRepo('import "../a.js";\n');
    const two = fixtureRepo('import "../b.js";\n');
    expect(classifyDryRunChanges(one, ["src/a.ts"]).reason).toBe("producer-dependency");
    expect(classifyDryRunChanges(two, ["src/a.ts"]).reason).toBe("unknown");
    expect(classifyDryRunChanges(one, ["src/a.ts"]).reason).toBe("producer-dependency");
  });

  it("does not let a caller mutate the memoized unresolved list", () => {
    const repo = fixtureRepo('import "../later.js";\n');
    const first = classifyDryRunChanges(repo, ["src/a.ts"]);
    first.unresolved.length = 0;
    expect(classifyDryRunChanges(repo, ["src/a.ts"]).unresolved.length).toBeGreaterThan(0);
  });
});
