import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { discoverTypecheckParts } from "./typecheck-memory.js";

// GitLab #2061. The typecheck runs as parts (tools/typecheck-parts.sh, one tsconfig.part-<name>.json
// each) so no single tsc process loads the whole project. Splitting must not drop anything from the
// check. These tests hold, by discovery and through the TypeScript API itself:
//  - every file tsconfig.json covers is a root of a part (a non-declaration file of exactly one),
//    and no part covers a file tsconfig.json does not, on the real tree and on a tree with every
//    file spelling the rule could miss;
//  - no part's compiler options differ from tsconfig.json's except in how it emits;
//  - the parts script runs exactly the part files on disk, each after the parts it references, and
//    passes tsc nothing that could change what it checks;
//  - every tracked TypeScript file outside tsconfig.json's include is a path reviewed below.
// A file imported from outside the include (vitest.config.ts, test-fixtures/) follows its importer
// into that importer's part, as it did into the single program.

const ROOT = join(import.meta.dirname, "..");
const SCRIPT = join(ROOT, "tools", "typecheck-parts.sh");

// Options that decide only what a part writes: the `source` part emits declarations (composite) so
// the test parts read them instead of loading all of src/ again. Any other difference fails.
const EMIT_SHAPE = new Set(["composite", "declaration", "declarationDir", "declarationMap", "emitDeclarationOnly", "incremental", "noEmit", "outDir", "rootDir", "tsBuildInfoFile", "configFilePath"]);

function parseConfig(path: string): ts.ParsedCommandLine {
  const host: ts.ParseConfigFileHost = {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: (diagnostic) => { throw new Error(ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n")); },
  };
  const parsed = ts.getParsedCommandLineOfConfigFile(path, {}, host);
  if (!parsed) throw new Error(`cannot parse ${path}`);
  if (parsed.errors.length > 0) throw new Error(`${path}: ${parsed.errors.map((error) => ts.flattenDiagnosticMessageText(error.messageText, "\n")).join("; ")}`);
  return parsed;
}

const isDeclaration = (file: string): boolean => /\.d\.[cm]?ts$/.test(file);

function partition(root: string, parts: string[]) {
  const whole = new Set(parseConfig(join(root, "tsconfig.json")).fileNames.map((file) => relative(root, file)));
  const owners = new Map<string, string[]>();
  for (const part of parts) {
    for (const file of parseConfig(join(root, `tsconfig.part-${part}.json`)).fileNames.map((name) => relative(root, name))) {
      owners.set(file, [...(owners.get(file) ?? []), part]);
    }
  }
  return {
    whole,
    missing: [...whole].filter((file) => !owners.has(file)).sort(),
    doubled: [...owners].filter(([file, by]) => by.length > 1 && !isDeclaration(file)).map(([file, by]) => `${file} (${by.join(", ")})`).sort(),
    extra: [...owners.keys()].filter((file) => !whole.has(file)).sort(),
  };
}

function optionDifferences(root: string, parts: string[]): string[] {
  const shared = parseConfig(join(root, "tsconfig.json")).options as Record<string, unknown>;
  const differences: string[] = [];
  for (const part of parts) {
    const options = parseConfig(join(root, `tsconfig.part-${part}.json`)).options as Record<string, unknown>;
    for (const key of new Set([...Object.keys(shared), ...Object.keys(options)])) {
      if (!EMIT_SHAPE.has(key) && !isDeepStrictEqual(shared[key], options[key])) differences.push(`${part}: ${key} is ${JSON.stringify(options[key])}, tsconfig.json has ${JSON.stringify(shared[key])}`);
    }
  }
  return differences.sort();
}

function scriptParts(script: string): string[] {
  const list = /^PARTS=\(([^)]*)\)$/m.exec(script)?.[1];
  if (list === undefined) throw new Error("tools/typecheck-parts.sh has no PARTS=(...) line");
  return list.trim().split(/\s+/);
}

function referenceOrderProblems(root: string, order: string[]): string[] {
  const problems: string[] = [];
  order.forEach((part, index) => {
    for (const reference of parseConfig(join(root, `tsconfig.part-${part}.json`)).projectReferences ?? []) {
      const referenced = /^tsconfig\.part-(.+)\.json$/.exec(basename(reference.path))?.[1];
      if (referenced === undefined || dirname(resolve(reference.path)) !== resolve(root)) problems.push(`${part} references ${reference.path}, which is not a part`);
      else if (!order.slice(0, index).includes(referenced)) problems.push(`${part} runs before ${referenced}, which it references`);
    }
  });
  return problems;
}

// Tracked TypeScript files outside tsconfig.json's include, by path prefix, with why. An entry that
// matches no tracked file fails, so a stale entry is reported rather than kept.
const OUTSIDE_ROOT_TYPECHECK: ReadonlyArray<{ path: string; why: string }> = [
  { path: "targets/", why: "scan targets: input data for Harvey's detectors, never compiled as Harvey's code" },
  { path: "site/", why: "its own project (site/tsconfig.json), built and typechecked by the site build" },
  { path: "epic-builder-web/", why: "its own project (epic-builder-web/tsconfig.json)" },
  { path: "report-template/", why: "declarations for the renderer's .mjs modules, read by src/ through imports (declaration files are not themselves checked: skipLibCheck)" },
  { path: "ci/gitlab/macos-gated-tests.d.mts", why: "declarations for ci/gitlab/macos-gated-tests.mjs, read by src/macos-ci-selection.test.ts through its import (GitLab #4252)" },
  { path: "test-fixtures/", why: "reached by import from src/ tests, so checked in the importing part" },
  { path: "vitest.config.ts", why: "reached by import from src/ tests, so checked in the importing part" },
  { path: "vitest.infrastructure-errors.ts", why: "reached by import from vitest.config.ts" },
  { path: "tools/", why: "not typechecked today (GitLab #2066); tools/pii-classify.d.mts is read by src/ through imports" },
  { path: "vitest.guards.config.ts", why: "not typechecked today (GitLab #2066)" },
  { path: "vitest.sync-child-bound.ts", why: "not typechecked today (GitLab #2066)" },
  { path: "vitest.test-boundary-yield.ts", why: "not typechecked today (GitLab #2066)" },
  { path: "docs/evidence/", why: "measurement scripts kept as evidence, not typechecked today (GitLab #2066)" },
];

function trackedTypeScript(): string[] {
  return execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\0")
    .filter((file) => /\.[cm]?tsx?$/.test(file));
}

describe("the typecheck parts cover what tsconfig.json covers", () => {
  const parts = discoverTypecheckParts(ROOT);

  it("finds more than one part, and every file tsconfig.json covers is in a part", () => {
    expect(parts.length).toBeGreaterThan(1);
    const { whole, missing, doubled, extra } = partition(ROOT, parts);
    expect(whole.size).toBeGreaterThan(1000);
    expect({ missing, doubled, extra }).toEqual({ missing: [], doubled: [], extra: [] });
  });

  it("checks every part under tsconfig.json's options, differing only in what it emits", () => {
    expect(optionDifferences(ROOT, parts)).toEqual([]);
  });

  it("runs exactly the part files on disk, each after the parts it references", () => {
    const order = scriptParts(readFileSync(SCRIPT, "utf8"));
    expect([...order].sort()).toEqual(parts);
    expect(referenceOrderProblems(ROOT, order)).toEqual([]);
  });

  it("passes tsc only the part's config, the heap limit and --extendedDiagnostics", () => {
    const script = readFileSync(SCRIPT, "utf8");
    const invocations = script.split("\n").filter((line) => line.includes("node_modules/typescript/bin/tsc") && !line.trimStart().startsWith("#"));
    expect(invocations.length).toBeGreaterThan(0);
    for (const line of invocations) {
      const args = (line.split(">")[0] ?? "").trim().split(/\s+/);
      expect(args, line).toEqual(expect.arrayContaining(["-p", '"tsconfig.part-$part.json"']));
      expect(args.filter((arg) => !["node", "node_modules/typescript/bin/tsc", "-p", '"tsconfig.part-$part.json"', "--extendedDiagnostics"].includes(arg) && !/^--max-old-space-size=\d+$/.test(arg)), line).toEqual([]);
    }
  });

  it("runs from the package scripts the build steps call", () => {
    const scripts = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts;
    expect(scripts.typecheck).toBe("tools/typecheck-parts.sh");
    expect(scripts["typecheck:measured"]).toBe("tools/typecheck-parts.sh --diagnostics .harvey-verify/typecheck-diagnostics");
  });

  it("leaves no tracked TypeScript file outside both the parts and the reviewed list", () => {
    const { whole } = partition(ROOT, parts);
    const outside = trackedTypeScript().filter((file) => !whole.has(file));
    const unexplained = outside.filter((file) => !OUTSIDE_ROOT_TYPECHECK.some((entry) => file === entry.path || (entry.path.endsWith("/") && file.startsWith(entry.path))));
    expect(unexplained).toEqual([]);
    const stale = OUTSIDE_ROOT_TYPECHECK.filter((entry) => !outside.some((file) => file === entry.path || (entry.path.endsWith("/") && file.startsWith(entry.path))));
    expect(stale).toEqual([]);
  });
});

describe("the part rule on file spellings it could miss", () => {
  // The real part configs over a tree holding every spelling a narrower rule would walk past.
  const SPELLINGS = [
    "src/plain.ts", "src/module.mts", "src/common.cts", "src/view.tsx", "src/ambient.d.ts", "src/module-types.d.mts",
    "src/a.test.ts", "src/b.test.mts", "src/c.test.cts", "src/d.test.tsx",
    "src/helpers/test-support.ts", "src/helpers/fixture.spec-like.ts",
    "src/brand-new-dir/deeper/still/e.test.ts", "src/brand-new-dir/deeper/f.ts", "src/__fixtures__/g.ts",
    // Both sides of the tests-top, tests-nested and source splits (GitLab #3490).
    "src/m-last.test.ts", "src/n-first.test.ts", "src/z.test.tsx", "src/Z-capital.test.ts", "src/scan/h.test.ts", "src/scan/deeper/i.test.mts",
    "src/scan/j.ts", "src/cli/k.ts", "src/fix/l.ts", "src/trackers/m.mts", "src/epic-builder/n.ts", "src/functional-proof/o.ts", "src/__tests__/p.ts",
    // The files `source` lists by name out of a folder `source-cli` includes.
    "src/cli/dry-run-scorecard.ts", "src/cli/sync-stdio.ts",
  ];

  function tree(edit?: (dir: string) => void): string {
    const dir = mkdtempSync(join(tmpdir(), "harvey-typecheck-parts-"));
    writeFileSync(join(dir, "tsconfig.json"), readFileSync(join(ROOT, "tsconfig.json")));
    for (const part of discoverTypecheckParts(ROOT)) writeFileSync(join(dir, `tsconfig.part-${part}.json`), readFileSync(join(ROOT, `tsconfig.part-${part}.json`)));
    for (const file of SPELLINGS) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), "export {};\n");
    }
    edit?.(dir);
    return dir;
  }

  it("puts every spelling in a part, and every non-declaration file in exactly one", () => {
    const dir = tree();
    try {
      const { whole, missing, doubled, extra } = partition(dir, discoverTypecheckParts(dir));
      expect([...whole].sort()).toEqual([...SPELLINGS].sort());
      expect({ missing, doubled, extra }).toEqual({ missing: [], doubled: [], extra: [] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports a file no part covers, and a part whose rule overlaps another's", () => {
    const narrowed = tree((dir) => {
      const path = join(dir, "tsconfig.part-tests-nested.json");
      const config = JSON.parse(readFileSync(path, "utf8")) as { include: string[] };
      writeFileSync(path, JSON.stringify({ ...config, include: config.include.map((glob) => glob.replace("src/*/**/*.test.*", "src/*/*.test.*")) }));
    });
    const overlapping = tree((dir) => {
      const path = join(dir, "tsconfig.part-tests-nested-scan.json");
      const config = JSON.parse(readFileSync(path, "utf8")) as { include: string[] };
      writeFileSync(path, JSON.stringify({ ...config, include: [...config.include, "src/brand-new-dir/**/*.test.*"] }));
    });
    const unbalanced = tree((dir) => {
      const path = join(dir, "tsconfig.part-tests-top.json");
      const config = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
      writeFileSync(path, JSON.stringify({ ...config, exclude: [] }));
    });
    try {
      expect(partition(narrowed, discoverTypecheckParts(narrowed)).missing).toEqual(["src/brand-new-dir/deeper/still/e.test.ts"]);
      expect(partition(overlapping, discoverTypecheckParts(overlapping)).doubled).toEqual(["src/brand-new-dir/deeper/still/e.test.ts (tests-nested, tests-nested-scan)"]);
      expect(partition(unbalanced, discoverTypecheckParts(unbalanced)).doubled).toEqual(["src/n-first.test.ts (tests-top, tests-top-n-z)", "src/z.test.tsx (tests-top, tests-top-n-z)"]);
    } finally {
      rmSync(narrowed, { recursive: true, force: true });
      rmSync(overlapping, { recursive: true, force: true });
      rmSync(unbalanced, { recursive: true, force: true });
    }
  });

  it("reports a part that weakens a check, and a part that runs before one it references", () => {
    const weakened = tree((dir) => {
      const path = join(dir, "tsconfig.part-tests-top.json");
      const config = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
      writeFileSync(path, JSON.stringify({ ...config, compilerOptions: { noUncheckedIndexedAccess: false, skipLibCheck: false } }));
    });
    try {
      expect(optionDifferences(weakened, discoverTypecheckParts(weakened))).toEqual([
        "tests-top: noUncheckedIndexedAccess is false, tsconfig.json has true",
        "tests-top: skipLibCheck is false, tsconfig.json has true",
      ]);
      expect(referenceOrderProblems(weakened, ["tests-top", "source", "source-cli", "tests-nested"])).toEqual(["tests-top runs before source, which it references", "tests-top runs before source-cli, which it references"]);
    } finally {
      rmSync(weakened, { recursive: true, force: true });
    }
  });
});
