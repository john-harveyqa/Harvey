import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import ts from "typescript";
import { digestObservedPaths } from "../corpus-scanner-scope.js";
import { parse, parseFresh, readonlySourceFile, type AstMembraneMetrics } from "../detectors/common.js";
import {
  M1_HARDCODED_TENANT_TAXONOMY,
  M5_HARDCODED_SOURCE_COVERAGE_ID,
} from "../detectors/m5-hardcoded-deployment.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const roots: string[] = [];

function fixture(): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-shared-context-"));
  roots.push(root);
  mkdirSync(join(root, "src"));
  mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "fixture", dependencies: { express: "4.21.0" } }));
  writeFileSync(join(root, "src", "repo.ts"), "export const findUserById = (id: string) => ({ id });\n");
  writeFileSync(join(root, "src", "route.ts"), "import { findUserById } from './repo';\nexport const route = (id: string) => findUserById(id);\n");
  writeFileSync(join(root, "src", "runner.mts"), "export const configured = process.env.RUN_CONFIGURED;\n");
  writeFileSync(join(root, "src", "worker.py"), "def run():\n    pass\n");
  writeFileSync(join(root, "src", "worker.go"), "package worker\n");
  writeFileSync(join(root, "src", "worker.rs"), "pub fn run() {}\n");
  writeFileSync(join(root, "src", "worker.cs"), "public class Worker {}\n");
  writeFileSync(join(root, "src", "worker.c"), "int run(void) { return 0; }\n");
  writeFileSync(join(root, "src", "worker.cpp"), "int run() { return 0; }\n");
  writeFileSync(join(root, "supabase", "migrations", "001.sql"), "create table users (id uuid primary key, tenant_id uuid);\n");
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("#1851 immutable one-scan context", () => {
  it("builds one source/workspace/dependency/schema inventory with content invalidation", () => {
    const root = fixture();
    const first = new MechanicalScanContext(root);
    expect(first.sourceFiles.map((file) => file.path)).toEqual(["src/repo.ts", "src/route.ts"]);
    expect(first.envSourceFiles.map((file) => file.path)).toEqual(["src/repo.ts", "src/route.ts", "src/runner.mts"]);
    expect(first.identifiedSourceFiles.map((file) => file.path)).toEqual([
      "src/repo.ts", "src/route.ts", "src/runner.mts", "src/worker.c", "src/worker.cpp", "src/worker.cs", "src/worker.go", "src/worker.py", "src/worker.rs",
    ]);
    expect(first.productSourceFiles).toEqual(first.identifiedSourceFiles);
    expect(Object.isFrozen(first.identifiedSourceFiles)).toBe(true);
    expect(first.workspace.manifests.map((manifest) => manifest.label)).toEqual(["package.json"]);
    expect(first.schemas.orderedMigrations.map((migration) => migration.file)).toEqual(["supabase/migrations/001.sql"]);
    expect(first.identity.lifetime).toBe("one-mechanical-scan");
    expect(Object.isFrozen(first.sourceFiles)).toBe(true);
    expect(Object.isFrozen(first.sourceFiles[0])).toBe(true);
    const digest = first.identity.contentDigest;
    first.dispose();

    writeFileSync(join(root, "src", "route.ts"), "export const route = () => 'changed';\n");
    const second = new MechanicalScanContext(root);
    expect(second.identity.contentDigest).not.toBe(digest);
    second.dispose();
  });

  it("retains the canonical in-root workspace population while rejecting physical and parent escapes", () => {
    const container = mkdtempSync(join(tmpdir(), "harvey-shared-workspace-boundary-"));
    roots.push(container);
    const root = join(container, "repo");
    const outside = join(container, "outside");
    mkdirSync(join(root, "packages", "zeta"), { recursive: true });
    mkdirSync(join(root, "packages", "alpha"), { recursive: true });
    mkdirSync(outside);
    writeFileSync(join(root, "package.json"), JSON.stringify({
      name: "root",
      workspaces: ["./packages//*", "../outside", "linked"],
    }));
    writeFileSync(join(root, "packages", "zeta", "package.json"), JSON.stringify({ name: "zeta" }));
    writeFileSync(join(root, "packages", "alpha", "package.json"), JSON.stringify({ name: "alpha" }));
    writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "escaped" }));
    symlinkSync(outside, join(root, "linked"), "dir");

    const context = new MechanicalScanContext(root);
    expect(context.workspace.manifests.map(({ label, name }) => ({ label, name }))).toEqual([
      { label: "package.json", name: "root" },
      { label: "packages/alpha/package.json", name: "alpha" },
      { label: "packages/zeta/package.json", name: "zeta" },
    ]);
    expect(context.workspace.unresolvedGlobs).toEqual(["../outside", "linked"]);
    context.dispose();
  });

  it("includes lockfile-derived dependency state in identity and freezes nested context values", () => {
    const root = fixture();
    const lockfile = join(root, "package-lock.json");
    const writeLock = (version: string) => writeFileSync(lockfile, JSON.stringify({
      name: "fixture",
      lockfileVersion: 3,
      packages: { "": { dependencies: { express: version } }, "node_modules/express": { version } },
    }));
    writeLock("1.0.0");
    const first = new MechanicalScanContext(root);
    const before = first.identity.contentDigest;
    expect(first.dependencyTree?.versions.get("express")).toBe("1.0.0");
    expect(() => (first.dependencyTree?.versions as Map<string, string>).set("express", "mutated"))
      .toThrow("mechanical scan context maps are immutable");
    expect(() => { (first.workspace.manifests[0]!.dependencies as Record<string, string>).express = "mutated"; })
      .toThrow();
    first.dispose();

    writeLock("2.0.0");
    const second = new MechanicalScanContext(root);
    expect(second.dependencyTree?.versions.get("express")).toBe("2.0.0");
    expect(second.identity.contentDigest).not.toBe(before);
    second.dispose();
  });

  it("includes pnpm workspace declarations in identity and freezes cached AST nodes and statements", () => {
    const root = fixture();
    const workspace = join(root, "pnpm-workspace.yaml");
    writeFileSync(workspace, "packages:\n  - packages/*\n");
    const first = new MechanicalScanContext(root);
    const before = first.identity.contentDigest;
    const route = first.sourceFiles.find((file) => file.path === "src/route.ts")!;
    const ast = first.withAstCache(() => parse(route.path, route.text));
    expect(() => { (ast.statements as unknown as { pop(): unknown }).pop(); }).toThrow();
    expect(() => { (ast.statements[0] as unknown as { pos: number }).pos = 99; }).toThrow();
    expect(() => { (first.pathAliases as unknown as { push(value: unknown): void }).push({}); }).toThrow();
    first.dispose();

    writeFileSync(workspace, "packages:\n  - apps/*\n");
    const second = new MechanicalScanContext(root);
    expect(second.identity.contentDigest).not.toBe(before);
    second.dispose();
  });

  it("reuses ASTs, derives the import graph, and reports before/after counters", () => {
    const context = new MechanicalScanContext(fixture());
    const route = context.sourceFiles.find((file) => file.path === "src/route.ts")!;
    const cached = context.withAstCache(() => [parse(route.path, route.text), parse(route.path, route.text)]);
    expect(cached[0]).toBe(cached[1]);
    const originalStart = cached[0]!.statements[0]!.pos;
    expect(() => { (cached[0]!.statements[0] as unknown as { pos: number }).pos = 999; })
      .toThrow("shared TypeScript AST is immutable");
    expect(() => { (cached[0]!.statements as unknown as { pop(): unknown }).pop(); })
      .toThrow("shared TypeScript AST is immutable");
    const laterConsumer = context.withAstCache(() => parse(route.path, route.text));
    expect(laterConsumer).toBe(cached[0]);
    expect(laterConsumer.statements[0]!.pos).toBe(originalStart);
    expect(laterConsumer.statements).toHaveLength(2);
    expect(context.importGraph.get("src/route.ts")).toEqual(["src/repo.ts"]);

    const execution = runRegisteredMechanicalDetectors(context);
    const metrics = context.metrics();
    expect(execution.records.map((record) => record.detector)).toEqual(MECHANICAL_DETECTORS.map((definition) => definition.id));
    expect(execution.records.every((record) => Number.isInteger(record.unitsExamined) && record.unitsExamined >= 0)).toBe(true);
    expect(execution.records.every((record) => record.examinedUnitIdentities.length === record.unitsExamined)).toBe(true);
    expect(execution.records.every((record) => record.examinedUnitIdentities.every((unit) => unit.producer === record.detector))).toBe(true);
    const defaultSurface = execution.records.find((record) => record.detector === "counter-race")!;
    const pagesRouterSurface = execution.records.find((record) => record.detector === "bola-owner")!;
    expect(defaultSurface.examinedUnitIdentities).toEqual([
      { producer: "counter-race", kind: "target-path", identity: "src/repo.ts" },
      { producer: "counter-race", kind: "target-path", identity: "src/route.ts" },
    ]);
    expect(pagesRouterSurface.examinedUnitIdentities).toEqual([]);
    expect(metrics.filesParsed).toBe(3);
    expect(metrics.astsBuilt).toBe(3);
    expect(metrics.astCacheHits).toBeGreaterThan(2);
    expect(metrics.importGraphNodes).toBe(3);
    expect(metrics.legacyEquivalentFileReads).toBeGreaterThan(metrics.filesRead);
    expect(metrics.avoidedFileReads).toBeGreaterThan(0);
    expect(metrics.aggregateRunnerMs).toBeGreaterThanOrEqual(metrics.criticalPathMs);
    expect(metrics.astMembraneObjects).toBeGreaterThan(metrics.astsBuilt);
    expect(metrics.astMembraneMethodWrappers).toBeGreaterThan(0);
    // An array method runs on the protected array itself, so its callback needs no wrapper (GitLab #4268).
    expect(metrics.astMembraneCallbacks).toBe(0);
    expect(metrics.astMembraneIteratorResults).toBeGreaterThanOrEqual(0);
    context.dispose();
  });

  it("keeps producer receipts checkout-independent across two roots containing the same target", () => {
    const first = new MechanicalScanContext(fixture());
    const second = new MechanicalScanContext(fixture());
    const firstReceipts = runRegisteredMechanicalDetectors(first).records.map(({ detector, examinedUnitIdentities }) => ({ detector, examinedUnitIdentities }));
    const secondReceipts = runRegisteredMechanicalDetectors(second).records.map(({ detector, examinedUnitIdentities }) => ({ detector, examinedUnitIdentities }));
    expect(secondReceipts).toEqual(firstReceipts);
    expect(JSON.stringify(firstReceipts)).not.toContain(tmpdir());
    first.dispose();
    second.dispose();
  });

  it("routes a tenant-sensitive client literal exclusively through the live M1 registry owner", () => {
    const root = fixture();
    mkdirSync(join(root, "src", "components"));
    writeFileSync(
      join(root, "src", "components", "tenant-client.tsx"),
      `"use client"; export const tenant = new TenantClient({ tenantId: "tenant_example-4821" });\n`,
    );
    const context = new MechanicalScanContext(root);
    const execution = runRegisteredMechanicalDetectors(context);
    const tenant = execution.findings.filter((finding) => finding.taxonomy === M1_HARDCODED_TENANT_TAXONOMY);
    expect(tenant).toHaveLength(1);
    expect(tenant[0]?.id).toMatch(/^M1-HARDCODED-TENANT-/);
    expect(execution.findings.filter((finding) => finding.id.startsWith("M5-HARDCODED-IDENTIFIER-") && finding.location.includes("tenant-client"))).toEqual([]);
    expect(execution.records.find((record) => record.detector === "m1-hardcoded-tenant")).toMatchObject({
      module: "M1",
      status: "ran",
      findings: 1,
    });
    context.dispose();
  });

  it("records and emits typed M5 NotAssessed when broad product source is nonempty but the exact selector admits zero files", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m5-zero-selector-"));
    roots.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "polyglot-only" }));
    writeFileSync(join(root, "src", "worker.py"), "def run():\n    return 1\n");
    const context = new MechanicalScanContext(root);
    expect(context.productSourceFiles.map((file) => file.path)).toEqual(["src/worker.py"]);
    const execution = runRegisteredMechanicalDetectors(context);
    const record = execution.records.find((candidate) => candidate.detector === "m5-hardcoded-deployment");
    expect(record).toMatchObject({
      module: "M5",
      unitsExamined: 0,
      findings: 1,
      status: "not-assessed",
      notAssessed: {
        reason: expect.stringContaining("No source admitted by the exact M5 hardcoded-deployment JavaScript/TypeScript selector was examined"),
        provenance: expect.stringMatching(/loadSourceInventory.*isM5HardcodedDeploymentSource/),
        falsifier: "Add or identify an admitted JavaScript/TypeScript source, or extend the selector, then rerun.",
        inventory: {
          broadUnits: 1,
          selectedUnits: 0,
          pathSetDigest: digestObservedPaths(["src/worker.py"]),
          scope: expect.stringContaining("tracked non-test product-source paths"),
        },
      },
    });
    const disclosure = execution.findings.find((finding) => finding.id === M5_HARDCODED_SOURCE_COVERAGE_ID);
    expect(disclosure?.coverageClass).toBe("method-limit");
    expect(disclosure?.evidence).toContain(digestObservedPaths(["src/worker.py"]));
    expect(disclosure?.evidence).toContain("It read 0 such file(s) in this run. The product source also holds 1 file(s) of other languages, outside the files it reads (Python 1).");
    context.dispose();
  });

  it("names, on the mechanical path, the row that really names a wide directory, for both M5 rows (184-R1-1, 184-R2-1)", () => {
    for (const wide of [[], [{ path: "gen/wide/", reason: "wider than the per-directory enumeration bound" }]] as const) {
      const root = mkdtempSync(join(tmpdir(), "harvey-m5-wide-registry-"));
      roots.push(root);
      mkdirSync(join(root, "src"));
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "mixed" }));
      writeFileSync(join(root, "src", "worker.py"), "def run():\n    return 1\n");
      writeFileSync(join(root, "src", "index.ts"), "export const v = 1;\n");
      const context = new MechanicalScanContext(root, { wideDirectories: wide });
      const output = [...runRegisteredMechanicalDetectors(context).findings, ...runRegisteredConfigurationDetectors({ context }).findings];
      const rows = [
        output.find((finding) => finding.id === M5_HARDCODED_SOURCE_COVERAGE_ID),
        output.find((finding) => finding.id === "M5-SOURCE-COVERAGE-PYTHON"),
      ];
      for (const row of rows) expect(row, "both rows are produced").toBeDefined();
      const text = rows.map((row) => `${row!.evidence} ${row!.impact}`).join(" ");
      if (wide.length === 0) {
        expect(text).not.toMatch(/left out of the copy|M1-WIDE/);
        expect(output.some((finding) => /^M1-WIDE/.test(finding.id))).toBe(false);
      } else {
        expect(rows[0]!.evidence).toContain("1 directory wider than the per-directory enumeration bound was left out of the copy (M1-WIDE-00 names it)");
        expect(rows[1]!.impact).toContain("are reported by M1-WIDE-00 and keep M5 partial");
        expect(text.match(/M1-WIDE[A-Z-]*-00/g)!.every((id) => id === "M1-WIDE-00")).toBe(true);
        const named = output.find((finding) => finding.id === "M1-WIDE-00");
        expect(named, "the row the caveat points to is in the same output").toBeDefined();
        expect(named!.evidence).toContain("gen/wide/");
      }
      context.dispose();
    }
  });

  it("keeps a truly empty product-source target silent and records the M5 selector as not applicable", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m5-empty-target-"));
    roots.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "empty" }));
    const context = new MechanicalScanContext(root);
    expect(context.productSourceFiles).toEqual([]);
    const execution = runRegisteredMechanicalDetectors(context);
    expect(execution.findings.some((finding) => finding.id === M5_HARDCODED_SOURCE_COVERAGE_ID)).toBe(false);
    expect(execution.records.find((record) => record.detector === "m5-hardcoded-deployment")).toMatchObject({
      unitsExamined: 0,
      findings: 0,
      status: "not-applicable",
    });
    context.dispose();
  });

  it("never exposes mutable AST nodes through callbacks, iterators, methods, or nested arrays", () => {
    const context = new MechanicalScanContext(fixture());
    const route = context.sourceFiles.find((file) => file.path === "src/route.ts")!;
    const sourceFile = context.withAstCache(() => parse(route.path, route.text));
    const original = sourceFile.statements.map((statement) => statement.pos);
    const mutate = (node: { pos: number }): boolean => { node.pos = 777; return true; };
    for (const run of [
      () => sourceFile.statements.forEach(mutate),
      () => sourceFile.statements.map(mutate),
      () => sourceFile.statements.find(mutate),
      () => sourceFile.statements.filter(mutate),
      () => sourceFile.statements.reduce((_prior, node) => mutate(node), false),
      () => sourceFile.statements.some(mutate),
      () => sourceFile.statements.every(mutate),
    ]) expect(run).toThrow("shared TypeScript AST is immutable");

    const iterated = sourceFile.statements.values().next().value!;
    expect(() => { (iterated as unknown as { pos: number }).pos = 777; }).toThrow("shared TypeScript AST is immutable");
    const entry = sourceFile.statements.entries().next().value!;
    expect(() => { (entry[1] as unknown as { pos: number }).pos = 777; }).toThrow("shared TypeScript AST is immutable");
    const spread = [...sourceFile.statements];
    expect(() => { (spread[0] as unknown as { pos: number }).pos = 777; }).toThrow("shared TypeScript AST is immutable");

    const children = sourceFile.getChildren();
    expect(children[0]!.getSourceFile()).toBe(sourceFile);
    expect(() => { (children[0] as unknown as { pos: number }).pos = 777; }).toThrow("shared TypeScript AST is immutable");
    const variable = sourceFile.statements.find((statement) => "declarationList" in statement) as unknown as { declarationList?: { declarations: readonly { pos: number }[] } };
    const nested = variable.declarationList?.declarations[0];
    expect(nested).toBeDefined();
    expect(() => { nested!.pos = 777; }).toThrow("shared TypeScript AST is immutable");

    const later = context.withAstCache(() => parse(route.path, route.text));
    expect(later).toBe(sourceFile);
    expect(later.statements.map((statement) => statement.pos)).toEqual(original);
    expect(later.statements).toHaveLength(2);
    context.dispose();
  });

  it("keeps uncached large-population parses consumer-local while retaining a bounded shared set", () => {
    const root = fixture();
    for (let index = 0; index < 300; index++) {
      writeFileSync(join(root, "src", `overflow-${String(index).padStart(3, "0")}.ts`), `export const value${index} = ${index};\n`);
    }
    const context = new MechanicalScanContext(root);
    void context.importGraph;
    const overflow = context.sourceFiles.find((file) => file.path === "src/overflow-299.ts")!;
    const first = context.withAstCache(() => parse(overflow.path, overflow.text));
    const original = first.statements[0]!.pos;
    (first.statements[0] as unknown as { pos: number }).pos = 777;
    const later = context.withAstCache(() => parse(overflow.path, overflow.text));
    expect(later).not.toBe(first);
    expect(later.statements[0]!.pos).toBe(original);
    expect(context.metrics().astCacheRejectedEntries).toBeGreaterThan(0);
    context.dispose();
  });

  it("wraps Map/Set callbacks, descriptors, callable values, and iterator results with stable identities", () => {
    const raw = parseFresh("fixture.ts", "export const value = 1;\n");
    const firstRaw = raw.statements[0]!;
    Object.defineProperties(raw, {
      detectorMap: { configurable: true, enumerable: true, writable: true, value: new Map([["node", firstRaw]]) },
      detectorSet: { configurable: true, enumerable: true, writable: true, value: new Set([firstRaw]) },
      detectorCallback: { configurable: true, enumerable: true, writable: true, value: () => firstRaw },
      detectorConstructorFactory: { configurable: true, enumerable: true, writable: true, value: () => function NodeConstructor() { return firstRaw; } },
    });
    const counters: AstMembraneMetrics = {
      objectsWrapped: 0,
      methodWrappersCreated: 0,
      callbacksWrapped: 0,
      iteratorResultsWrapped: 0,
      rejectedMutations: 0,
    };
    const source = readonlySourceFile(raw, counters) as ts.SourceFile & {
      detectorMap: Map<string, ts.Node>;
      detectorSet: Set<ts.Node>;
      detectorCallback: () => ts.Node;
      detectorConstructorFactory: () => new () => ts.Node;
    };
    const node = source.statements[0]!;
    expect(source.statements[Symbol.iterator]).toBe(source.statements[Symbol.iterator]);
    expect(source.getChildren).toBe(source.getChildren);
    expect(source.detectorMap.get("node")).toBe(node);
    expect(source.detectorSet.values().next().value).toBe(node);
    expect(source.detectorMap.entries().next().value?.[1]).toBe(node);
    expect(source.detectorCallback()).toBe(node);
    const constructed = new (source.detectorConstructorFactory())();
    expect(constructed).toBe(node);
    expect(() => { (constructed as unknown as { pos: number }).pos = 902; }).toThrow("shared TypeScript AST is immutable");
    expect(source.statements.indexOf(node)).toBe(0);
    expect(node.parent).toBe(source);
    expect(node.getSourceFile()).toBe(source);
    expect(Object.getOwnPropertyDescriptor(source, "statements")?.value).toBe(source.statements);

    let callbackOwner: unknown;
    expect(() => source.detectorMap.forEach((value, _key, owner) => {
      callbackOwner = owner;
      (value as unknown as { pos: number }).pos = 900;
    })).toThrow("shared TypeScript AST is immutable");
    expect(callbackOwner).toBe(source.detectorMap);
    expect(() => source.detectorSet.forEach((value, duplicate, owner) => {
      expect(duplicate).toBe(value);
      callbackOwner = owner;
      (value as unknown as { pos: number }).pos = 901;
    })).toThrow("shared TypeScript AST is immutable");
    expect(callbackOwner).toBe(source.detectorSet);
    expect(() => source.detectorMap.set("other", node)).toThrow("shared TypeScript AST is immutable");
    expect(() => source.detectorSet.add(node)).toThrow("shared TypeScript AST is immutable");
    expect(counters.objectsWrapped).toBeGreaterThan(5);
    expect(counters.methodWrappersCreated).toBeGreaterThan(5);
    expect(counters.callbacksWrapped).toBe(2);
    expect(counters.iteratorResultsWrapped).toBeGreaterThanOrEqual(2);
    expect(counters.rejectedMutations).toBe(5);
  });

  // GitLab #4268: a detector compares its own objects by identity (`p === EVERY_KEY`, a Set of constants). One that
  // came back from a method of the shared tree as a proxy is equal to none of them.
  it("returns a detector's own objects from every method of the tree as they are, and the tree's nodes protected", () => {
    const source = readonlySourceFile(parseFresh("fixture.ts", "export const a = 1;\nexport const b = 2;\n"));
    const other = readonlySourceFile(parseFresh("other.ts", "export const c = 3;\n"));
    const MARK = { mark: true };
    const { statements } = source;
    const own: Record<string, unknown> = {
      map: statements.map(() => MARK)[0],
      "map, one level down": statements.map(() => ({ part: MARK }))[1]!.part,
      flatMap: statements.flatMap(() => [MARK])[1],
      "map then flat": statements.map(() => [MARK]).flat()[1],
      "reduce's first value": [statements.reduce((prior) => prior, MARK)][0],
      "reduceRight's first value, one level down": statements.reduceRight((rest) => ({ part: rest.part }), { part: MARK }).part,
      concat: (statements as readonly unknown[]).concat([MARK])[2],
      "a callback of a node's own method": source.forEachChild(() => MARK),
    };
    for (const [name, value] of Object.entries(own)) expect.soft(value === MARK, name).toBe(true);
    expect(new Set([MARK]).has(statements.map(() => MARK)[0]!)).toBe(true);
    // A function a callback returns is the detector's too.
    const made = (): number => 1;
    expect(source.forEachChild(() => made)).toBe(made);

    const first = statements[0]!;
    const nodes: Record<string, unknown> = {
      map: statements.map((s) => s)[0],
      filter: statements.filter(() => true)[0],
      find: statements.find(() => true),
      slice: statements.slice(0, 1)[0],
      at: statements.at(0),
      concat: statements.concat(other.statements)[0],
      entries: [...statements.entries()][0]![1],
      "a node's own method": source.forEachChild((n) => n),
      "a node inside a detector's object": statements.map((node) => ({ node }))[0]!.node,
    };
    for (const [name, value] of Object.entries(nodes)) expect.soft(value === first, name).toBe(true);
    expect(statements.concat(other.statements)[2]).toBe(other.statements[0]);
    expect([statements.includes(first), statements.indexOf(first), statements.lastIndexOf(first)]).toEqual([true, 0, 0]);
    expect(() => statements.forEach((_s, _i, owner) => { (owner as ts.Statement[])[0] = first; })).toThrow("shared TypeScript AST is immutable");
    expect(() => Array.prototype.push.call(statements, first)).toThrow("shared TypeScript AST is immutable");
  });

  // TypeScript writes a node's modifier flags on first use, and builds `getModifiers` of a decorated class with a push
  // on a slice. Either write met the membrane and ended the whole scan (found with GitLab #4268).
  it("answers the TypeScript queries detectors make of any node, as on an ordinary tree", () => {
    const text = [
      "@Injectable() export class A { @Input() static readonly a = 1; private async m(@Inject() readonly p: string) {} }",
      "export const wrapped = withStaff(async () => 1), { b, ...rest } = wrapped;",
      "/** @deprecated */ export default async function f() {}",
      "declare enum E { One }",
    ].join("\n");
    const js = "/** @private @readonly */\nexport const a = 1;\nclass B { /** @protected */ m() {} }\n";
    const queries: Record<string, (node: ts.Node) => unknown> = {
      getCombinedModifierFlags: (node) => ts.getCombinedModifierFlags(node as ts.Declaration),
      getCombinedNodeFlags: (node) => ts.getCombinedNodeFlags(node),
      getModifiers: (node) => ts.canHaveModifiers(node) && ts.getModifiers(node)?.map((m) => m.kind),
      getDecorators: (node) => ts.canHaveDecorators(node) && ts.getDecorators(node)?.map((m) => m.kind),
      getJSDocCommentsAndTags: (node) => ts.getJSDocCommentsAndTags(node).map((m) => m.kind),
    };
    for (const [name, query] of Object.entries(queries)) {
      for (const create of [() => parseFresh("fixture.ts", text), () => ts.createSourceFile("fixture.js", js, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS)]) {
        const answers = (root: ts.Node): unknown[] => {
          const out: unknown[] = [];
          const visit = (node: ts.Node): void => { out.push(query(node)); ts.forEachChild(node, visit); };
          visit(root);
          return out;
        };
        expect.soft(answers(readonlySourceFile(create())), name).toEqual(answers(create()));
      }
    }
  });

  it("finishes a scan of a route exported through a wrapper of another file", () => {
    const root = fixture();
    mkdirSync(join(root, "lib"));
    mkdirSync(join(root, "app", "api", "admin"), { recursive: true });
    writeFileSync(join(root, "lib", "guard.ts"), "export const withStaff = (handler) => async (req) => {\n  const { data } = await client().auth.getUser();\n  return data.user ? handler(req) : new Response(null, { status: 401 });\n};\n");
    writeFileSync(join(root, "app", "api", "admin", "route.ts"), `import { createServerClient } from "@supabase/ssr";\nimport { withStaff } from "../../../lib/guard";\nexport const GET = withStaff(async () => {\n  const supabase = createServerClient("u", "k", { cookies: {} });\n  return Response.json(await supabase.from("t").select());\n});\n`);
    const context = new MechanicalScanContext(root);
    const { records } = runRegisteredMechanicalDetectors(context);
    expect(records.map((record) => record.detector)).toContain("leftover-auth");
    context.dispose();
  });

  // GitLab #4253: the membrane re-wrapped its own proxies once per statement, so each loop line doubled the work and
  // quick-scan did not finish on 30. The count is of the membrane's own reads; past the budget it throws, so a
  // regression fails here instead of running for hours. Two files share the one run.
  it("reads functions of 30 and 60 loop lines in work proportional to their length", () => {
    const loops = (lines: number): string => {
      const body = Array.from({ length: lines }, (_, i) => `  for (const row of rows) { if (row.code === 'c${i}') sum += row.amount * 3 - 7; }`);
      return ["export function total(rows: { code: string; amount: number }[]) {", "  let sum = 0;", ...body, "  return sum;", "}", ""].join("\n");
    };
    const BUDGET_PER_LINE = 3_000; // about 1,400 measured, per line and file
    const reads = (lines: number): number => {
      const context = new MechanicalScanContext(fixture());
      const { get, getOwnPropertyDescriptor } = Reflect;
      let count = 0;
      const read = (): void => {
        if (++count > 2 * lines * BUDGET_PER_LINE) throw new Error(`membrane reads passed ${BUDGET_PER_LINE} a line at ${lines} lines`);
      };
      const spies = [
        vi.spyOn(Reflect, "get").mockImplementation((target, property, receiver) => {
          read();
          return get(target, property, receiver ?? target) as unknown;
        }),
        vi.spyOn(Reflect, "getOwnPropertyDescriptor").mockImplementation((target, property) => {
          read();
          return getOwnPropertyDescriptor(target, property);
        }),
      ];
      try {
        context.withAstCache(() => detectPrismaTenantScopeFindings(["src/a.ts", "src/b.ts"].map((path) => ({ path, text: loops(lines) }))));
      } finally {
        for (const spy of spies) spy.mockRestore();
        context.dispose();
      }
      return count;
    };
    const thirty = reads(30);
    expect(thirty).toBeGreaterThan(30);
    expect(reads(60)).toBeLessThan(2.5 * thirty);
  });

  it("owns tool results once and refuses use after explicit disposal", () => {
    const context = new MechanicalScanContext(fixture());
    context.recordToolResult("semgrep", { findings: 2 });
    expect(context.toolResult("semgrep")).toEqual({ findings: 2 });
    expect(() => { (context.toolResult<{ findings: number }>("semgrep")!).findings = 3; }).toThrow();
    expect(() => context.recordToolResult("semgrep", { findings: 3 })).toThrow("recorded twice");
    context.dispose();
    expect(() => context.metrics()).toThrow("used after its scan lifetime ended");
  });

  it("preserves Vite-aware env-schema findings through the registry invocation", () => {
    const root = fixture();
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "fixture", devDependencies: { vite: "7.0.0" } }));
    writeFileSync(join(root, "src", "env.ts"), `import { z } from "zod";
export const env = z.object({ VITE_API_URL: z.string() }).parse(import.meta.env);
`);
    writeFileSync(join(root, "src", "analytics.ts"), "export const api = import.meta.env.VITE_API_URL;\nexport const analytics = import.meta.env.VITE_ANALYTICS_ID;\n");
    const context = new MechanicalScanContext(root);
    expect(context.framework).toBe("vite");
    const ids = runRegisteredMechanicalDetectors(context).findings.map((finding) => finding.id);
    expect(ids).toContain("ENV-undeclared-read-VITE_ANALYTICS_ID");
    expect(ids).not.toContain("ENV-unused-declaration-VITE_API_URL");
    context.dispose();
  });

  it("accepts the live M6IND finding prefix through runtime ownership", () => {
    const root = fixture();
    writeFileSync(join(root, "src", "token.ts"), "export const requestId = () => Math.random().toString(36).slice(2, 10);\n");
    const context = new MechanicalScanContext(root);
    const execution = runRegisteredMechanicalDetectors(context, { handrolledIndicators: true });
    const indicator = execution.findings.find((finding) => finding.taxonomy === "M6 — Indicator: random-string id");
    expect(indicator?.id).toMatch(/^M6IND-/);
    expect(execution.records.find((record) => record.detector === "handrolled-indicators")?.findings).toBe(1);
    context.dispose();
  });
});
