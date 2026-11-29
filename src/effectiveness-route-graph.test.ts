import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverEffectivenessRouteGraph, discoverEffectivenessRouteGraphs, discoverEffectivenessVenueRouteGraphs, symlinkedNodeModulesNote } from "./effectiveness-route-graph.js";
import { createProducerExecutionReceipt, PRODUCER_ROUTE_EDGE_KINDS } from "./producer-execution-receipt.js";

const roots: string[] = [];
afterEach(async () => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
  await new Promise<void>((resolve) => setImmediate(resolve));
});

function fixture(rootBody: string): string {
  const root = mkdtempSync(join(tmpdir(), "effectiveness-route-v3-"));
  roots.push(root);
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module" }));
  writeFileSync(join(root, "src", "producer.ts"), "export interface Finding { id: string; taxonomy: string }\nexport function produce(): Finding[] { return [] }\n");
  writeFileSync(join(root, "src", "root.ts"), rootBody);
  return root;
}

function nodeCommandFixture(args: readonly string[]): string {
  const root = fixture("export {};\n");
  symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
  mkdirSync(join(root, "src", "cli"));
  writeFileSync(join(root, "src", "cli", "run-audit.ts"), "export {};\n");
  writeFileSync(join(root, "src", "preload.ts"), "export {};\n");
  writeFileSync(join(root, "preload.cjs"), "module.exports = {};\n");
  writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.ts"; produce(); console.log("PRODUCER_EXECUTED");\n');
  writeFileSync(join(root, "src", "venue.ts"), `import { execFileSync } from "node:child_process"; execFileSync("node", ${JSON.stringify(args)});\n`);
  return root;
}

// pnpm 11 runs a dependency-status check before `run` and `exec` unless pnpm_config_verify_deps_before_run
// says otherwise, and it sets that to false only in children pnpm itself launches. Under any other
// launcher (npx, an IDE, node_modules/.bin/vitest) the check ran `pnpm install` in these fixtures,
// whose node_modules is a symlink to the repo's install, and aborted with
// ERR_PNPM_ABORTED_REMOVE_MODULES_DIR_NO_TTY on stdout; `--silent` left exit 1 and an empty stderr
// (GitLab #1387, MEASURED 2026-10-22 with pnpm 11.1.3).
function runPnpm(root: string, args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  return spawnSync("pnpm", [...args], { cwd: root, encoding: "utf8", timeout: 10_000, env: { ...process.env, pnpm_config_verify_deps_before_run: "false" } });
}

function runNode(root: string, args: readonly string[]): { status: number | null; executed: boolean } {
  const run = spawnSync(process.execPath, args, { cwd: root, encoding: "utf8", timeout: 10_000 });
  return { status: run.status, executed: run.stdout.includes("PRODUCER_EXECUTED") };
}

const implementation = { producerId: "one", file: "src/producer.ts", symbol: "produce", kind: "function" as const, deliveryKind: "registry-dispatch" as const };

describe("schema-v3 route graph", () => {
  it("does not manufacture liveness from a registry declaration or reachable file", () => {
    const root = fixture('import { produce } from "./producer.js"; void produce;\n');
    expect(discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]).routes).toEqual([]);
  });

  it("records a real semantic invocation and loses it when the invocation is deleted", () => {
    const root = fixture('import { produce } from "./producer.js"; export const findings = produce();\n');
    const live = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]);
    expect(live.routes).toHaveLength(1);
    writeFileSync(join(root, "src", "root.ts"), 'import { produce } from "./producer.js"; void produce;\n');
    expect(discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]).routes).toEqual([]);
  });

  it("preserves producer identity through direct, import and bounded local aliases with an execution oracle", () => {
    const root = fixture("export {};\n");
    writeFileSync(join(root, "src", "producer.mjs"), "export function produce() { console.log('PRODUCER_EXECUTED'); return [{ id: 'executed', taxonomy: 'test', severity: 'Low', location: 'fixture' }]; }\n");
    const cases = {
      direct: "import { produce } from './producer.mjs'; export const findings = produce();\n",
      "import-alias": "import { produce as alias } from './producer.mjs'; export const findings = alias();\n",
      "local-alias": "import { produce } from './producer.mjs'; const alias = produce; export const findings = alias();\n",
      "multi-hop": "import { produce } from './producer.mjs'; const first = produce; const second = first; const third = second; export const findings = third();\n",
    };
    const aliasImplementation = { ...implementation, file: "src/producer.mjs" };

    for (const [name, source] of Object.entries(cases)) {
      const file = join(root, "src", `${name}.mjs`);
      writeFileSync(file, source);
      const graph = discoverEffectivenessRouteGraph(root, [aliasImplementation], [`src/${name}.mjs`]);
      expect(graph.routes, name).toHaveLength(1);
      expect(graph.routes[0]?.implementationId, name).toBe("src/producer.mjs#produce");
      expect(runNode(root, [`src/${name}.mjs`]), name).toEqual({ status: 0, executed: true });
    }
  });

  it("discloses ambiguous aliases and suppresses guessed routes in venue mode", () => {
    const cases = {
      "const through mutable": {
        source: "import { produce } from './producer.ts'; let first = produce; const alias = first; alias();\n",
        executed: true,
        diagnostic: "mutable local alias first",
      },
      "over alias limit": {
        source: "import { produce } from './producer.ts'; const a0=produce; const a1=a0; const a2=a1; const a3=a2; const a4=a3; const a5=a4; const a6=a5; const a7=a6; const a8=a7; a8();\n",
        executed: true,
        diagnostic: "exceeds the 8-hop resolution limit",
      },
      "reassigned property": {
        source: "import { produce, type Finding } from './producer.ts'; const obj={run:produce}; obj.run=(): Finding[]=>[]; const alias=obj.run; alias();\n",
        executed: false,
        diagnostic: "mutable property alias run",
      },
    };
    for (const [name, testCase] of Object.entries(cases)) {
      const root = fixture(testCase.source);
      writeFileSync(join(root, "src", "producer.ts"), "export interface Finding { id:string; taxonomy:string; severity:string; location:string }\nexport function produce(): Finding[] { console.log('PRODUCER_EXECUTED'); return [{id:'x',taxonomy:'x',severity:'Low',location:'x'}]; }\n");
      const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]);
      expect(runNode(root, ["src/root.ts"]).executed, name).toBe(testCase.executed);
      expect(graph.routes, name).toEqual([]);
      expect(graph.unresolvedFindingDispatches.join("\n"), name).toContain(testCase.diagnostic);
      const venueGraph = discoverEffectivenessVenueRouteGraphs(root, [implementation], ["src/root.ts"])[0]!;
      expect(venueGraph.routes, `${name}: venue`).toEqual([]);
      expect(venueGraph.unresolvedFindingDispatches.join("\n"), `${name}: venue ambiguity disclosed`).toContain(testCase.diagnostic);
    }
  });

  it("applies property-alias provenance to reachable calls and callback registry receipts", () => {
    const producer = "export interface Finding { id:string; taxonomy:string; severity:string; location:string }\nexport function produce(): Finding[] { console.log('PRODUCER_EXECUTED'); return [{id:'x',taxonomy:'x',severity:'Low',location:'x'}]; }\n";
    const reassignedCall = "import { produce, type Finding } from './producer.ts'; const obj={run:produce}; obj.run=(): Finding[]=>[]; const alias=obj.run; alias();\n";
    const reachableRoot = fixture("import './consumer.ts';\n");
    writeFileSync(join(reachableRoot, "src", "producer.ts"), producer);
    writeFileSync(join(reachableRoot, "src", "consumer.ts"), reassignedCall);
    expect(runNode(reachableRoot, ["src/root.ts"]).executed).toBe(false);
    for (const detectUnknown of [true, false]) {
      const graph = discoverEffectivenessRouteGraph(reachableRoot, [implementation], ["src/root.ts"], { detectUnknown });
      expect(graph.routes, `reachable reassigned call, detectUnknown=${detectUnknown}`).toEqual([]);
      expect(graph.unresolvedFindingDispatches.join("\n")).toContain("ambiguous producer identity");
    }

    const callbacks = {
      immutable: {
        source: "import { produce, type Finding } from './producer.ts'; const obj={run:produce}; function invoke(fn:()=>Finding[]){fn();} invoke(obj.run);\n",
        executed: true,
        routes: 1,
      },
      reassigned: {
        source: "import { produce, type Finding } from './producer.ts'; const obj={run:produce}; obj.run=(): Finding[]=>[]; function invoke(fn:()=>Finding[]){fn();} invoke(obj.run);\n",
        executed: false,
        routes: 0,
      },
    };
    for (const [name, testCase] of Object.entries(callbacks)) {
      const root = fixture(testCase.source);
      writeFileSync(join(root, "src", "producer.ts"), producer);
      expect(runNode(root, ["src/root.ts"]).executed, `${name}: execution`).toBe(testCase.executed);
      const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]);
      expect(graph.routes, `${name}: production`).toHaveLength(testCase.routes);
      const venueGraph = discoverEffectivenessVenueRouteGraphs(root, [implementation], ["src/root.ts"])[0]!;
      expect(venueGraph.routes, `${name}: venue`).toHaveLength(testCase.routes);
      if (name === "reassigned") {
        expect(graph.unresolvedFindingDispatches.join("\n")).toContain("finding-bearing registry reference has ambiguous producer identity");
        expect(venueGraph.unresolvedFindingDispatches.join("\n")).toContain("finding-bearing registry reference has ambiguous producer identity");
      }
    }
  });

  it("distinguishes native container methods from producer aliases while disclosing overridden methods", () => {
    for (const member of [".filter", '["filter"]']) {
      for (const override of [false, true]) {
        const root = fixture("import './consumer.ts';");
        writeFileSync(join(root, "src", "consumer.ts"), `import { produce } from './producer.ts'; let findings = produce(); const index = 0; findings[index] = findings[0]; ${override ? 'findings.filter = () => [];' : ''} findings${member}(item => item.id);`);
        writeFileSync(join(root, "src", "producer.ts"), "export function produce() { console.log('PRODUCER_EXECUTED'); return [{id:'one',taxonomy:'test',severity:'Low',location:'fixture'}]; }");
        expect(runNode(root, ["src/root.ts"])).toEqual({ status: 0, executed: true });
        for (const detectUnknown of [true, false]) {
          const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"], { detectUnknown });
          expect(graph.routes).toHaveLength(1);
          if (override) expect(graph.unresolvedFindingDispatches.join("\n")).toContain("mutable property alias filter");
          else expect(graph.unresolvedFindingDispatches).toEqual([]);
        }
      }
    }
  });

  it("tracks imported property reassignment in the reachable consumer before aliases or callbacks", () => {
    for (const callback of [false, true]) {
      for (const reassigned of [false, true]) {
        const root = fixture("import './consumer.ts';");
        writeFileSync(join(root, "src", "producer.ts"), "export function produce() { console.log('PRODUCER_EXECUTED'); return [{id:'one',taxonomy:'test',severity:'Low',location:'fixture'}]; } export const registry = {run: produce};");
        writeFileSync(join(root, "src", "consumer.ts"), `import {registry} from './producer.ts'; ${reassigned ? 'registry.run = () => [];' : ''} ${callback ? 'function invoke(fn) { fn(); } invoke(registry.run);' : 'const alias = registry.run; alias();'}`);
        expect(runNode(root, ["src/root.ts"])).toEqual({status: 0, executed: !reassigned});
        for (const detectUnknown of [true, false]) {
          const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"], {detectUnknown});
          expect(graph.routes).toHaveLength(reassigned ? 0 : 1);
          if (reassigned) expect(graph.unresolvedFindingDispatches.join("\n")).toContain("mutable property alias run");
          else expect(graph.unresolvedFindingDispatches).toEqual([]);
        }
      }
    }
  });

  it("discloses constant and unresolved string-key writes to imported producer properties", () => {
    for (const key of ['"run"', "key", '["r", "un"].join("")']) {
      const root = fixture(`import {registry} from './producer.ts'; const key = "run"; registry[${key}] = () => []; const alias = registry.run; alias();`);
      writeFileSync(join(root, "src", "producer.ts"), "export function produce() { console.log('PRODUCER_EXECUTED'); return [{id:'one',taxonomy:'test',severity:'Low',location:'fixture'}]; } export const registry = {run: produce};");
      expect(runNode(root, ["src/root.ts"])).toEqual({status: 0, executed: false});
      for (const detectUnknown of [true, false]) {
        const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"], {detectUnknown});
        expect(graph.routes).toEqual([]);
        expect(graph.unresolvedFindingDispatches.join("\n")).toContain("mutable property alias run");
      }
    }
  });

  it("does not invent routes for unused, unrelated, shadowed or mutable aliases", () => {
    const cases = {
      unused: "import { produce } from './producer.js'; const alias = produce; void alias;\n",
      unrelated: "import { produce } from './producer.js'; function alias() { return []; } alias(); void produce;\n",
      "same-name unrelated": "function produce() { return []; } produce();\n",
      shadowed: "import { produce } from './producer.js'; function run(produce: () => unknown[]) { produce(); } run(() => []);\n",
      reassigned: "import { produce, type Finding } from './producer.js'; const unrelated = (): Finding[] => []; let alias = produce; alias = unrelated; alias();\n",
    };
    for (const [name, source] of Object.entries(cases)) {
      const root = fixture(source);
      writeFileSync(join(root, "src", "producer.ts"), "export interface Finding { id: string; taxonomy: string; severity: string; location: string }\nexport function produce(): Finding[] { return []; }\n");
      const graph = discoverEffectivenessRouteGraph(root, [implementation], ["src/root.ts"]);
      expect(graph.routes, name).toEqual([]);
      if (name === "reassigned") {
        expect(graph.unresolvedFindingDispatches.join("\n")).toContain("mutable local alias");
      }
    }
  });

  it("reports the underlying producer when a local alias calls an unregistered implementation", () => {
    const root = fixture('import { produce } from "./producer.js"; const alias = produce; alias();\n');
    writeFileSync(join(root, "src", "producer.ts"), "export interface Finding { id: string; taxonomy: string; severity: string; location: string }\nexport function produce(): Finding[] { return []; }\n");
    const graph = discoverEffectivenessRouteGraph(root, [], ["src/root.ts"]);
    expect(graph.routes).toEqual([]);
    expect(graph.unresolvedFindingDispatches).toContain(
      "src/root.ts#produce: finding-bearing call target src/producer.ts#produce is unregistered",
    );
  });

  // #1564: declaration files under node_modules are parsed once per process. The graph must still follow
  // a declaration that changes between calls, or a cached parse would answer for a tree that is gone.
  it("follows a node_modules declaration that changes between calls despite the shared declaration parse", () => {
    // The declaration re-exports the repo's producer, so the call target maps back into the source set
    // whatever the platform; a root behind a symlinked tmpdir (macOS /var) would not map, hence realpath.
    const root = realpathSync(fixture('import { make } from "dep"; export const x = make();\n'));
    writeFileSync(join(root, "src", "producer.ts"), "export interface Finding { id: string; taxonomy: string; severity: string; location: string }\nexport function produce(): Finding[] { return []; }\n");
    mkdirSync(join(root, "node_modules", "dep"), { recursive: true });
    writeFileSync(join(root, "node_modules", "dep", "package.json"), JSON.stringify({ name: "dep", version: "1.0.0", types: "index.d.ts", main: "index.js" }));
    const declaration = join(root, "node_modules", "dep", "index.d.ts");
    writeFileSync(declaration, 'export { produce as make } from "../../src/producer.js";\n');
    expect(discoverEffectivenessRouteGraph(root, [], ["src/root.ts"]).unresolvedFindingDispatches).toEqual(["src/root.ts#produce: finding-bearing call target src/producer.ts#produce is unregistered"]);
    writeFileSync(declaration, "export declare function make(): number;\n");
    expect(discoverEffectivenessRouteGraph(root, [], ["src/root.ts"]).unresolvedFindingDispatches).toEqual([]);
  });

  it("batches separate root and venue reachability without retaining stale source", () => {
    const root = fixture('import { produce } from "./producer.js"; export const findings = produce();\n');
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { produce } from "../producer.js"; export const findings = produce();\n');
    writeFileSync(join(root, "src", "venue-a.ts"), 'import { produce } from "./producer.js"; export const findings = produce();\n');
    writeFileSync(join(root, "src", "venue-b.ts"), 'import { produce } from "./producer.js"; void produce;\n');
    const venueRoots = ["src/venue-a.ts", "src/venue-b.ts"];
    const independentImplementation = { ...implementation, producerId: "independent" };
    const first = discoverEffectivenessRouteGraphs(root, [implementation], venueRoots, [independentImplementation]);
    expect(first.production).toEqual(discoverEffectivenessRouteGraph(root, [implementation]));
    for (const [index, venueRoot] of venueRoots.entries()) {
      expect(first.venues[index]).toEqual(discoverEffectivenessRouteGraph(root, [implementation], [venueRoot], { detectUnknown: false }));
    }
    expect(first.venues[0]!.routes).toHaveLength(1);
    expect(first.venues[1]!.routes).toEqual([]);
    expect(first.venues[0]!.routes[0]!.rootId).toBe("src/venue-a.ts");
    expect(first.independentVenues?.[0]?.routes.map((route) => route.producerId)).toEqual(["independent"]);
    expect(first.independentVenues?.[1]?.routes).toEqual([]);
    writeFileSync(join(root, "src", "venue-a.ts"), 'import { produce } from "./producer.js"; void produce;\n');
    writeFileSync(join(root, "src", "venue-b.ts"), 'import { produce } from "./producer.js"; export const findings = produce();\n');
    const changed = discoverEffectivenessRouteGraphs(root, [implementation], venueRoots);
    expect(changed.venues[0]!.routes).toEqual([]);
    expect(changed.venues[1]!.routes).toHaveLength(1);
    expect(changed.venues[1]!.routes[0]!.rootId).toBe("src/venue-b.ts");
  });

  it("does not borrow a typed command executor from another venue", () => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), "export {};\n");
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    writeFileSync(join(root, "src", "invoke.ts"), 'export interface Runner { run: (bin: string, args: string[]) => unknown; }\nexport function invoke(runner: Runner) { runner.run("node", ["src/child.ts"]); }\n');
    writeFileSync(join(root, "src", "venue-a.ts"), 'import { execFileSync } from "node:child_process";\nimport { invoke, type Runner } from "./invoke.js";\nconst runner: Runner = { run: execFileSync };\ninvoke(runner);\n');
    writeFileSync(join(root, "src", "venue-b.ts"), 'import { invoke, type Runner } from "./invoke.js";\nconst runner: Runner = { run: () => [] };\ninvoke(runner);\n');
    const venueRoots = ["src/venue-a.ts", "src/venue-b.ts"];
    const batch = discoverEffectivenessRouteGraphs(root, [implementation], venueRoots);
    for (const [index, venueRoot] of venueRoots.entries()) {
      expect(batch.venues[index]).toEqual(discoverEffectivenessRouteGraph(root, [implementation], [venueRoot], { detectUnknown: false }));
    }
    expect(batch.venues.map((graph) => graph.routes.length)).toEqual([1, 0]);
    expect(batch.venues[0]!.calls.map((call) => call.id)).toContain("command:src/invoke.ts->src/child.ts");
    expect(batch.venues[1]!.calls.map((call) => call.id)).not.toContain("command:src/invoke.ts->src/child.ts");
  });

  it.each([
    { name: "typed arrow property", typed: true, member: "exec: (command, args) => execFileSync(command, args)" },
    { name: "typed async arrow property", typed: true, member: "exec: async (command, args) => execFileSync(command, args)" },
    { name: "typed method property", typed: true, member: "exec(command, args) { return execFileSync(command, args); }" },
    { name: "inferred arrow property", typed: false, member: "exec: (command: string, args: string[]) => execFileSync(command, args)" },
    { name: "inferred async arrow property", typed: false, member: "exec: async (command: string, args: string[]) => execFileSync(command, args)" },
    { name: "inferred method property", typed: false, member: "exec(command: string, args: string[]) { return execFileSync(command, args); }" },
    { name: "typed quoted arrow property", typed: true, member: '"exec": (command, args) => execFileSync(command, args)' },
    { name: "typed quoted method property", typed: true, member: '"exec"(command, args) { return execFileSync(command, args); }' },
    { name: "typed computed arrow property", typed: true, member: '["exec"]: (command, args) => execFileSync(command, args)' },
    { name: "inferred function-expression property", typed: false, member: "exec: function (command: string, args: string[]) { return execFileSync(command, args); }" },
    { name: "typed function-expression property", typed: true, member: "exec: function (command, args) { return execFileSync(command, args); }" },
  ])("retains command provenance through an anonymous $name executor wrapper", ({ member, typed }) => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    const invocation = typed
      ? 'function run(context: Context) { context.exec("node", ["src/child.ts"]); }\nrun(ctx);'
      : 'ctx.exec("node", ["src/child.ts"]);';
    const wrapped = `import { execFileSync } from "node:child_process";\ninterface Context { exec: (command: string, args: string[]) => unknown }\nconst ctx${typed ? ": Context" : ""} = { ${member} };\n${invocation}\n`;
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), wrapped);

    const live = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(live.calls.map((call) => call.id)).toContain("command:src/cli/run-audit.ts->src/child.ts");
    expect(live.routes).toEqual([
      expect.objectContaining({
        producerId: "one",
        rootId: "src/cli/run-audit.ts",
        callReceiptIds: expect.arrayContaining([
          "command:src/cli/run-audit.ts->src/child.ts",
          "call:src/child.ts->src/producer.ts#produce",
        ]),
      }),
    ]);

    writeFileSync(join(root, "src", "cli", "run-audit.ts"), wrapped.replace("execFileSync(command, args)", "[]"));
    expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
  });

  it("attributes native execution through an anonymous Promise executor to its nearest named callable", () => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    const runner = (invokeOwned = true): string => `import { execFileSync } from "node:child_process";
export function executeChild(command: string, args: string[]) {
  return new Promise((resolve) => { resolve(execFileSync(command, args)); });
}
export async function probeExec(command: string, args: string[]) {
  ${invokeOwned ? "return executeChild(command, args);" : "return [];"}
}
export function unrelatedOuter(command: string, args: string[]) {
  const neverCalled = () => execFileSync(command, args);
  void neverCalled;
}
`;
    writeFileSync(join(root, "src", "runner.ts"), runner());
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { probeExec, unrelatedOuter } from "../runner.js"; probeExec("node", ["src/child.ts"]); unrelatedOuter("node", ["src/child.ts"]);\n');

    const live = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(live.calls.map((call) => call.id)).toContain("command:src/cli/run-audit.ts->src/child.ts");
    expect(live.routes).toEqual([
      expect.objectContaining({
        producerId: "one",
        rootId: "src/cli/run-audit.ts",
        callReceiptIds: expect.arrayContaining([
          "command:src/cli/run-audit.ts->src/child.ts",
          "call:src/child.ts->src/producer.ts#produce",
        ]),
      }),
    ]);

    // The native call remains in a defined-but-never-called nested function, but removing the
    // executeChild edge from probeExec must physically break the shipping command route.
    writeFileSync(join(root, "src", "runner.ts"), runner(false));
    expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
  });

  const anonymousOwnerCases = [
    {
      name: "intrinsic Promise executor",
      executed: true,
      source: 'export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "nested intrinsic Promise executors",
      executed: true,
      source: 'export function runner(command: string, args: string[]) { return new Promise((resolve) => new Promise((inner) => inner(execFileSync(command, args))).then(resolve)); }',
    },
    {
      name: "direct IIFE",
      executed: true,
      source: 'export function runner(command: string, args: string[]) { return (() => execFileSync(command, args))(); }',
    },
    {
      name: "renamed forwarded arguments",
      executed: true,
      source: 'export function runner(cmd: string, argv: string[]) { return new Promise((resolve) => resolve(execFileSync(cmd, argv))); }',
    },
    {
      name: "returned callback",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return () => execFileSync(command, args); }',
    },
    {
      name: "ignored callback",
      executed: false,
      source: 'function ignore(_callback: () => unknown) {} export function runner(command: string, args: string[]) { ignore(() => execFileSync(command, args)); }',
    },
    {
      name: "local shadowed Promise",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { class Promise { constructor(_callback: unknown) {} } return new Promise((resolve: (value: unknown) => void) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "parameter shadowed Promise",
      executed: false,
      source: 'class Deferred { constructor(_callback: unknown) {} } export function runner(command: string, args: string[], Promise = Deferred) { return new Promise((resolve: (value: unknown) => void) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "import shadowed Promise",
      executed: false,
      extra: { "src/lazy-promise.ts": "export class Promise { constructor(_callback: unknown) {} }\n" },
      source: 'import { Promise } from "./lazy-promise.ts"; export function runner(command: string, args: string[]) { return new Promise((resolve: (value: unknown) => void) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "returned generator callback",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return function* () { execFileSync(command, args); }; }',
    },
    {
      name: "empty map callback",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return [].map(() => execFileSync(command, args)); }',
    },
    {
      name: "unresolved then callback",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return new Promise(() => {}).then(() => execFileSync(command, args)); }',
    },
    {
      name: "intrinsic Promise generator executor",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return new Promise(function* () { execFileSync(command, args); }); }',
    },
    {
      name: "intrinsic Promise async-generator executor",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return new Promise(async function* () { execFileSync(command, args); }); }',
    },
    {
      name: "named generator wrapping an intrinsic Promise executor",
      executed: false,
      source: 'export function* runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "named async generator wrapping an intrinsic Promise executor",
      executed: false,
      source: 'export async function* runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "direct IIFE inside a named generator",
      executed: false,
      source: 'export function* runner(command: string, args: string[]) { return (() => execFileSync(command, args))(); }',
    },
    {
      name: "visibly reassigned global Promise constructor",
      executed: false,
      source: 'globalThis.Promise = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "visibly reassigned computed global Promise constructor",
      executed: false,
      source: 'globalThis["Promise"] = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "visibly reassigned template-key global Promise constructor",
      executed: false,
      source: 'globalThis[`Promise`] = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "visibly reassigned bare intrinsic Promise constructor",
      executed: false,
      source: 'Promise = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "shadowed globalThis Promise property",
      executed: true,
      source: 'const globalThis = { Promise }; globalThis.Promise = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "unrelated object Promise property",
      executed: true,
      source: 'const object = { Promise }; object.Promise = class { constructor(_callback: unknown) {} } as any; export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(execFileSync(command, args))); }',
    },
    {
      name: "callback returned by an intrinsic Promise executor",
      executed: false,
      source: 'export function runner(command: string, args: string[]) { return new Promise((resolve) => resolve(() => execFileSync(command, args))); }',
    },
  ];

  it.each(anonymousOwnerCases)("requires proven invocation semantics for a $name", ({ source, extra, executed }) => {
    const root = fixture("export {};\n");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "producer.ts"), "export function produce() { return []; }\n");
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.ts"; produce(); console.log("PRODUCER_EXECUTED");\n');
    writeFileSync(join(root, "src", "runner.ts"), `import { execFileSync } from "node:child_process"; ${source}\n`);
    for (const [path, body] of Object.entries(extra ?? {})) {
      writeFileSync(join(root, path), body);
    }
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { runner } from "../runner.ts"; Promise.resolve(runner("node", ["src/child.ts"])).then((value) => console.log(String(value)));\n');

    expect(runNode(root, ["src/cli/run-audit.ts"]).executed).toBe(executed);
    const graph = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(graph.routes).toHaveLength(executed ? 1 : 0);
    expect(graph.calls.filter((call) => call.id === "command:src/cli/run-audit.ts->src/child.ts")).toHaveLength(executed ? 1 : 0);
  });

  // GitLab #1367: a requested child proves nothing about a wrapper that does not forward it. The
  // native oracle runs each fixture; `routed` is what the static graph may claim. Every unrouted
  // case must carry its concrete reason instead of vanishing.
  const argvForwardingCases = [
    { name: "forwarded executable and argv", executed: true, routed: true, source: "export function runner(command: string, args: string[]) { return execFileSync(command, args); }" },
    { name: "renamed parameters", executed: true, routed: true, source: "export function runner(bin: string, argv: string[]) { return execFileSync(bin, argv); }" },
    { name: "swapped parameter order", executed: true, routed: true, call: 'runner(["src/child.ts"], "node")', source: "export function runner(args: string[], command: string) { return execFileSync(command, args); }" },
    { name: "defensive spread copy", executed: true, routed: true, source: "export function runner(command: string, args: string[]) { const copy = [...args]; return execFileSync(command, copy); }" },
    { name: "forwarding call beside an unrelated literal command", executed: true, routed: true, source: 'export function runner(command: string, args: string[]) { execFileSync("echo", ["probe"]); return execFileSync(command, args); }' },
    { name: "two-hop forwarding chain", executed: true, routed: true, source: "function inner(bin: string, argv: string[]) { return execFileSync(bin, argv); } export function runner(command: string, args: string[]) { return inner(command, [...args]); }" },
    { name: "declared entrypoint-preserving transform", executed: true, routed: true, source: "\n/** @preservesCommandEntrypoint */\nfunction keep(argv: string[]) { return [...argv]; } export function runner(command: string, args: string[]) { return execFileSync(command, keep(args)); }" },
    { name: "undeclared transform", executed: true, routed: false, reason: "does not forward a parameter unchanged as its argv (`keep(args)`)", source: "function keep(argv: string[]) { return [...argv]; } export function runner(command: string, args: string[]) { return execFileSync(command, keep(args)); }" },
    { name: "ignored executable and argv", executed: false, routed: false, reason: "does not forward a parameter as its executable (`process.execPath`)", source: 'export function runner(_command: string, _args: string[]) { return execFileSync(process.execPath, ["-e", "console.log(123)"]); }' },
    { name: "ignored executable", executed: false, routed: false, reason: "does not forward a parameter as its executable (`\"echo\"`)", source: 'export function runner(_command: string, args: string[]) { return execFileSync("echo", args); }' },
    { name: "replaced argv", executed: false, routed: false, reason: "does not forward a parameter unchanged as its argv", source: 'export function runner(command: string, _args: string[]) { return execFileSync(command, ["-e", "console.log(123)"]); }' },
    { name: "reordered argv copy", executed: false, routed: false, reason: "(`args.slice().reverse()`)", source: "export function runner(command: string, args: string[]) { return execFileSync(command, args.slice().reverse()); }" },
    { name: "argv reordered in place", executed: false, routed: false, reason: "does not forward a parameter unchanged as its argv (`args`)", source: "export function runner(command: string, args: string[]) { args.reverse(); return execFileSync(command, args); }" },
    { name: "filtered argv", executed: false, routed: false, reason: "does not forward a parameter unchanged as its argv", source: 'export function runner(command: string, args: string[]) { return execFileSync(command, args.filter((arg) => !arg.endsWith(".ts"))); }' },
    { name: "element-picked argv", executed: false, routed: false, reason: "does not forward a parameter unchanged as its argv (`[args[1]!]`)", source: "export function runner(command: string, args: string[]) { return execFileSync(command, [args[1]!]); }" },
    { name: "chain through a non-forwarding inner wrapper", executed: false, routed: false, reason: "calls an executor whose forwarding is unproven", source: 'function inner(_bin: string, _argv: string[]) { return execFileSync("echo", ["inner"]); } export function runner(command: string, args: string[]) { return inner(command, args); }' },
  ];

  it.each(argvForwardingCases)("attributes a command route only through proven argv forwarding: $name", ({ source, call, executed, routed, reason }) => {
    const root = fixture("export {};\n");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "producer.ts"), "export function produce() { return []; }\n");
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.ts"; produce(); console.log("PRODUCER_EXECUTED");\n');
    writeFileSync(join(root, "src", "runner.ts"), `import { execFileSync } from "node:child_process"; ${source}\n`);
    // `--version` after the entrypoint is the child's own argument; moved first, node prints its version.
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), `import { runner } from "../runner.ts"; console.log(String(${call ?? 'runner("node", ["src/child.ts", "--version"])'}));\n`);

    expect(runNode(root, ["src/cli/run-audit.ts"]).executed).toBe(executed);
    const graph = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(graph.routes).toHaveLength(routed ? 1 : 0);
    expect(graph.calls.filter((item) => item.id === "command:src/cli/run-audit.ts->src/child.ts")).toHaveLength(routed ? 1 : 0);
    if (routed) {
      expect(graph.unresolvedFindingDispatches).toEqual([]);
    } else {
      expect(graph.unresolvedFindingDispatches).toEqual([expect.stringContaining("src/cli/run-audit.ts#runner: command route to src/child.ts is unproven: ")]);
      expect(graph.unresolvedFindingDispatches[0]).toContain(reason);
      expect(graph.examinedFiles).not.toContain("src/child.ts");
    }
  });

  const transparentWrappers = [
    { name: "parenthesized", wrap: (body: string) => `(${body})` },
    { name: "as expression", wrap: (body: string) => `(${body}) as Context["exec"]` },
    { name: "type assertion", wrap: (body: string) => `<Context["exec"]>(${body})` },
    { name: "satisfies expression", wrap: (body: string) => `(${body}) satisfies Context["exec"]` },
    { name: "non-null expression", wrap: (body: string) => `(${body})!` },
    { name: "nested transparent expressions", wrap: (body: string) => `(((${body})!) as Context["exec"]) satisfies Context["exec"]` },
  ];
  const transparentWrapperCases = transparentWrappers.flatMap(({ name, wrap }) => [
    { name: `typed ${name} arrow`, typed: true, member: wrap("(command, args) => execFileSync(command, args)") },
    { name: `inferred ${name} arrow`, typed: false, member: wrap("(command: string, args: string[]) => execFileSync(command, args)") },
    { name: `typed ${name} function expression`, typed: true, member: wrap("function (command, args) { return execFileSync(command, args); }") },
    { name: `inferred ${name} function expression`, typed: false, member: wrap("function (command: string, args: string[]) { return execFileSync(command, args); }") },
  ]);

  it.each(transparentWrapperCases)("retains command provenance through a $name", ({ member, typed }) => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    const invocation = typed
      ? 'function run(context: Context) { context.exec("node", ["src/child.ts"]); }\nrun(ctx);'
      : 'ctx.exec("node", ["src/child.ts"]);';
    const wrapped = `import { execFileSync } from "node:child_process";\ninterface Context { exec: (command: string, args: string[]) => unknown }\nconst ctx${typed ? ": Context" : ""} = { exec: ${member} };\n${invocation}\n`;
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), wrapped);

    const live = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(live.calls.map((call) => call.id)).toContain("command:src/cli/run-audit.ts->src/child.ts");
    expect(live.routes).toEqual([
      expect.objectContaining({
        producerId: "one",
        rootId: "src/cli/run-audit.ts",
        callReceiptIds: expect.arrayContaining([
          "command:src/cli/run-audit.ts->src/child.ts",
          "call:src/child.ts->src/producer.ts#produce",
        ]),
      }),
    ]);

    writeFileSync(join(root, "src", "cli", "run-audit.ts"), wrapped.replace("execFileSync(command, args)", "[]"));
    expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
  });

  const transparentOwnerCases = transparentWrappers.flatMap(({ name, wrap }) => [
    { name: `${name} named arrow owner`, wrap, functionKind: "arrow" as const },
    { name: `${name} named function-expression owner`, wrap, functionKind: "function" as const },
  ]);

  it.each(transparentOwnerCases)("retains command provenance through a $name", ({ wrap, functionKind }) => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    const source = (native: boolean): string => {
      const result = native ? "execFileSync(command, args)" : "[]";
      const executor = functionKind === "arrow"
        ? `(command: string, args: string[]) => ${result}`
        : `function (command: string, args: string[]) { return ${result}; }`;
      return `import { execFileSync } from "node:child_process";\ninterface Context { exec: (command: string, args: string[]) => unknown }\nconst execute = ${wrap(executor)};\nexecute("node", ["src/child.ts"]);\n`;
    };
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), source(true));

    const live = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(live.calls.map((call) => call.id)).toContain("command:src/cli/run-audit.ts->src/child.ts");
    expect(live.routes).toHaveLength(1);

    writeFileSync(join(root, "src", "cli", "run-audit.ts"), source(false));
    expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
  });

  const transparentSymbolCases = transparentWrappers.flatMap(({ name, wrap }) => [
    ...(["native executor", "named wrapper", "typed member", "own member"] as const).map((symbolKind) => ({
      name: `${name} alias of ${symbolKind}`,
      wrap,
      symbolKind,
      direct: false,
    })),
    ...(["native executor", "named wrapper", "typed member", "own member"] as const).map((symbolKind) => ({
      name: `${name} direct ${symbolKind} callee`,
      wrap,
      symbolKind,
      direct: true,
    })),
  ]);

  it.each(transparentSymbolCases)("retains command provenance through a $name", ({ wrap, symbolKind, direct }) => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    const source = (native: boolean): string => {
      const result = native ? "execFileSync(command, args)" : "[]";
      const setup = symbolKind === "native executor"
        ? ""
        : symbolKind === "named wrapper"
          ? `function executeNamed(command: string, args: string[]) { return ${result}; }\n`
          : symbolKind === "typed member"
            ? `const ctx: Context = { exec: (command, args) => ${result} };\n`
            : `const ctx = { exec: (command: string, args: string[]) => ${result} };\n`;
      const symbol = symbolKind === "native executor"
        ? native ? "execFileSync" : "((command: string, args: string[]) => [])"
        : symbolKind === "named wrapper"
          ? "executeNamed"
          : "ctx.exec";
      const invocation = direct
        ? `(${wrap(symbol)})("node", ["src/child.ts"]);`
        : `const execute = ${wrap(symbol)};\nexecute("node", ["src/child.ts"]);`;
      return `import { execFileSync } from "node:child_process";\ninterface Context { exec: (command: string, args: string[]) => unknown }\n${setup}${invocation}\n`;
    };
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), source(true));

    const live = discoverEffectivenessRouteGraph(root, [implementation]);
    expect(live.calls.map((call) => call.id)).toContain("command:src/cli/run-audit.ts->src/child.ts");
    expect(live.routes).toHaveLength(1);

    writeFileSync(join(root, "src", "cli", "run-audit.ts"), source(false));
    expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
  });

  it.each([
    { name: "separate import", args: ["--import", "tsx", "src/child.ts"] },
    { name: "equals import", args: ["--import=tsx", "src/child.ts"] },
    { name: "source preload", args: ["--import", "./src/preload.ts", "src/child.ts"] },
    { name: "equals source preload", args: ["--import=./src/preload.ts", "src/child.ts"] },
    { name: "short require", args: ["-r", "./preload.cjs", "src/child.ts"] },
    { name: "long require", args: ["--require", "./preload.cjs", "src/child.ts"] },
    { name: "equals long require", args: ["--require=./preload.cjs", "src/child.ts"] },
    { name: "short condition", args: ["-C", "development", "src/child.ts"] },
    { name: "separate condition", args: ["--conditions", "development", "src/child.ts"] },
    { name: "equals condition", args: ["--conditions=development", "src/child.ts"] },
    { name: "boolean flag", args: ["--no-warnings", "src/child.ts"] },
    { name: "second boolean flag", args: ["--trace-warnings", "src/child.ts"] },
    { name: "mixed supported options", args: ["--conditions", "development", "--import", "tsx", "--no-warnings", "src/child.ts"] },
    { name: "option terminator", args: ["--", "src/child.ts"] },
    { name: "script argument after entry", args: ["src/child.ts", "--harvey-script-flag"] },
  ])("preserves execution and invocation provenance for $name", ({ args }) => {
    const root = nodeCommandFixture(args);
    expect(runNode(root, args)).toEqual({ status: 0, executed: true });
    const single = discoverEffectivenessRouteGraph(root, [implementation], ["src/venue.ts"], { detectUnknown: false });
    const graph = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(graph).toEqual(single);
    expect(graph.calls.map((call) => call.id)).toContain("command:src/venue.ts->src/child.ts");
    expect(graph.routes).toEqual([
      expect.objectContaining({
        producerId: "one",
        rootId: "src/venue.ts",
        callReceiptIds: expect.arrayContaining([
          "command:src/venue.ts->src/child.ts",
          "call:src/child.ts->src/producer.ts#produce",
        ]),
      }),
    ]);
  });

  it.each([
    { name: "missing import value", args: ["--import"] },
    { name: "missing import value before terminator", args: ["--import", "--", "src/child.ts"] },
    { name: "missing import value before flag", args: ["--import", "--no-warnings", "src/child.ts"] },
    { name: "empty equals import", args: ["--import=", "src/child.ts"] },
    { name: "attached short require", args: ["-r./preload.cjs", "src/child.ts"] },
    { name: "attached short condition", args: ["-Cdevelopment", "src/child.ts"] },
    { name: "eval mode", args: ["--eval", "console.log('not a file')", "src/child.ts"] },
    { name: "attached eval mode", args: ["-econsole.log('not a file')", "src/child.ts"] },
    { name: "check-only mode", args: ["--check", "src/child.ts"] },
    { name: "help mode", args: ["--help", "src/child.ts"] },
    { name: "version mode", args: ["--version", "src/child.ts"] },
    { name: "unknown option", args: ["--harvey-unsupported-flag", "src/child.ts"] },
    { name: "input type with file", args: ["--input-type=module", "src/child.ts"] },
    { name: "snapshot-building mode", args: ["--experimental-sea-config=missing.json", "src/child.ts"] },
    { name: "unsupported extension", args: ["src/child.txt"] },
  ])("does not claim execution for $name", ({ args }) => {
    const root = nodeCommandFixture(args);
    writeFileSync(join(root, "src", "child.txt"), "not executable source\n");
    expect(runNode(root, args).executed).toBe(false);
    const graph = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(graph.calls).toEqual([]);
    expect(graph.routes).toEqual([]);
  });

  it.each([
    ["implicit script", ["--silent", "launch"]],
    ["explicit run", ["--silent", "run", "launch"]],
    ["explicit exec", ["--silent", "exec", "node", "src/child.ts"]],
  ] as const)("retains the actual pnpm silent %s command route", (_name, args) => {
    const root = nodeCommandFixture([]);
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module", packageManager: "pnpm@11.1.3", scripts: { launch: "node src/child.ts" } }));
    writeFileSync(join(root, "src", "venue.ts"), `import { execFileSync } from "node:child_process"; execFileSync("pnpm", ${JSON.stringify(args)});\n`);
    const actual = runPnpm(root, args);
    expect(actual.status, `${actual.stdout}${actual.stderr}`).toBe(0);
    expect(actual.stdout).toContain("PRODUCER_EXECUTED");
    const graph = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(graph.calls.map((call) => call.id)).toContain("command:src/venue.ts->src/child.ts");
    expect(graph.routes).toEqual([expect.objectContaining({
      producerId: "one",
      callReceiptIds: ["command:src/venue.ts->src/child.ts", "call:src/child.ts->src/producer.ts#produce"],
    })]);
  });

  it("resolves a pnpm script on the tools/harvey-tsx launcher (GitLab #1359) to its tsx entrypoint", () => {
    const root = nodeCommandFixture([]);
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module", packageManager: "pnpm@11.1.3", scripts: { launch: "tools/harvey-tsx src/child.ts" } }));
    writeFileSync(join(root, "src", "venue.ts"), 'import { execFileSync } from "node:child_process"; execFileSync("pnpm", ["--silent", "launch"]);\n');
    const graph = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(graph.calls.map((call) => call.id)).toContain("command:src/venue.ts->src/child.ts");
    expect(graph.routes).toEqual([expect.objectContaining({ producerId: "one" })]);
  });

  // Each case names pnpm's own refusal, so a pnpm that dies for an unrelated reason (the #1387
  // dependency check, a missing binary) no longer passes as "did not execute".
  it.each([
    ["unknown global option", ["--harvey-unsupported-option", "launch"], /Unknown option: 'harvey-unsupported-option'/],
    ["unknown option after silent", ["--silent", "--harvey-unsupported-option", "launch"], /Unknown option: 'harvey-unsupported-option'/],
    ["missing script", ["--silent"], /Usage: pnpm \[command\]/],
  ] as const)("does not invent a pnpm route for %s", (_name, args, refusal) => {
    const root = nodeCommandFixture([]);
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module", packageManager: "pnpm@11.1.3", scripts: { launch: "node src/child.ts" } }));
    writeFileSync(join(root, "src", "venue.ts"), `import { execFileSync } from "node:child_process"; execFileSync("pnpm", ${JSON.stringify(args)});\n`);
    const actual = runPnpm(root, args);
    expect(actual.status).toBe(1);
    expect(`${actual.stdout}${actual.stderr}`).toMatch(refusal);
    expect(actual.stdout).not.toContain("PRODUCER_EXECUTED");
    const graph = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(graph.calls).toEqual([]);
    expect(graph.routes).toEqual([]);
  });

  it("keeps compiler-resolved package imports in a venue's executor scope", () => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module", imports: { "#runner": "./src/runner.ts" } }));
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), "export {};\n");
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    writeFileSync(join(root, "src", "runner.ts"), 'import { execFileSync } from "node:child_process"; export function run(bin: string, args: string[]) { return execFileSync(bin, args); }\n');
    writeFileSync(join(root, "src", "venue.ts"), 'import { run } from "#runner"; run("node", ["src/child.ts"]);\n');
    const single = discoverEffectivenessRouteGraph(root, [implementation], ["src/venue.ts"], { detectUnknown: false });
    const batch = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(batch).toEqual(single);
    expect(batch.routes).toHaveLength(1);
    expect(batch.calls.map((call) => call.id)).toContain("command:src/venue.ts->src/child.ts");
  });

  it.each([
    { name: "named package re-export", packageType: "module", index: 'export { run } from "#runner";\n', venue: 'import { run } from "./index.js"; run("node", ["src/child.ts"]);\n' },
    { name: "star package re-export", packageType: "module", index: 'export * from "#runner";\n', venue: 'import { run } from "./index.js"; run("node", ["src/child.ts"]);\n' },
    { name: "dynamic import", packageType: "module", index: "", venue: 'const runner = await import("./runner.js"); runner.run("node", ["src/child.ts"]); export {};\n' },
    { name: "import-equals", packageType: "commonjs", index: "", venue: 'import runner = require("./runner"); runner.run("node", ["src/child.ts"]);\n' },
  ])("preserves $name command evidence", ({ packageType, index, venue }) => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: packageType, imports: { "#runner": "./src/runner.ts" } }));
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), "export {};\n");
    writeFileSync(join(root, "src", "child.ts"), 'import { produce } from "./producer.js"; produce();\n');
    writeFileSync(join(root, "src", "runner.ts"), 'import { execFileSync } from "node:child_process"; export function run(bin: string, args: string[]) { return execFileSync(bin, args); }\n');
    if (index) writeFileSync(join(root, "src", "index.ts"), index);
    writeFileSync(join(root, "src", "venue.ts"), venue);
    const single = discoverEffectivenessRouteGraph(root, [implementation], ["src/venue.ts"], { detectUnknown: false });
    const batch = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]).venues[0]!;
    expect(batch).toEqual(single);
    expect(batch.routes).toHaveLength(1);
    expect(batch.calls.map((call) => call.id)).toContain("command:src/venue.ts->src/child.ts");
  });

  it("does not borrow a venue-only type augmentation for production inference", () => {
    const root = fixture("export {};\n");
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { getOutput } from "../base.js"; getOutput();\n');
    writeFileSync(join(root, "src", "base.ts"), 'export interface Data { id: string; severity: string; location: string; } export function getOutput(): Data { return { id: "x", severity: "info", location: "x" }; }\n');
    writeFileSync(join(root, "src", "augmentation.ts"), 'import "./base.js"; declare module "./base.js" { interface Data { taxonomy?: string; } }\n');
    writeFileSync(join(root, "src", "venue.ts"), 'import "./augmentation.js"; export {};\n');
    const single = discoverEffectivenessRouteGraph(root, [implementation]);
    const batch = discoverEffectivenessRouteGraphs(root, [implementation], ["src/venue.ts"]);
    expect(batch.production).toEqual(single);
    expect(batch.production.unresolvedFindingDispatches).toEqual([]);
  });

  it("rebuilds command routes after package scripts change between invocations", () => {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    const manifest = (target: string): string => JSON.stringify({ type: "module", packageManager: "pnpm@11.1.3", scripts: { launch: `node ${target}` } });
    writeFileSync(join(root, "package.json"), manifest("src/child-a.ts"));
    mkdirSync(join(root, "src", "cli"));
    writeFileSync(join(root, "src", "cli", "run-audit.ts"), "export {};\n");
    for (const suffix of ["a", "b"]) {
      writeFileSync(join(root, "src", `producer-${suffix}.ts`), `export function produce() { return ["${suffix}"]; }\n`);
      writeFileSync(join(root, "src", `child-${suffix}.ts`), `import { produce } from "./producer-${suffix}.js"; produce();\n`);
    }
    writeFileSync(join(root, "src", "venue.ts"), 'import { execFileSync } from "node:child_process"; execFileSync("pnpm", ["launch"]);\n');
    const implementations = ["a", "b"].map((suffix) => ({ ...implementation, producerId: suffix, file: `src/producer-${suffix}.ts` }));
    const first = discoverEffectivenessRouteGraphs(root, implementations, ["src/venue.ts"]).venues[0]!;
    writeFileSync(join(root, "package.json"), manifest("src/child-b.ts"));
    const changed = discoverEffectivenessRouteGraphs(root, implementations, ["src/venue.ts"]).venues[0]!;
    expect(first.routes.map((route) => route.producerId)).toEqual(["a"]);
    expect(changed.routes.map((route) => route.producerId)).toEqual(["b"]);
    expect(changed).toEqual(discoverEffectivenessRouteGraph(root, implementations, ["src/venue.ts"], { detectUnknown: false }));
  });

  it("accepts every frozen ordered runtime edge kind without collapsing them", () => {
    const edges = PRODUCER_ROUTE_EDGE_KINDS.map((kind, ordinal) => ({ kind, from: `n${ordinal}`, to: `n${ordinal + 1}` }));
    const receipt = createProducerExecutionReceipt({ executionId: "all-edges", producerId: "one", implementationId: "src/producer.ts#produce", module: "M1", tier: "free", findingFamilyIds: ["ONE"], findingIds: [], edges });
    expect(receipt.edges.map((edge) => edge.kind)).toEqual(PRODUCER_ROUTE_EDGE_KINDS);
  });
});

describe("the M5 knip calibration venue reaches quality:knip (#1605)", () => {
  // The REAL src/scan/knip-calibration.ts is copied into a fixture root beside stubs for everything it imports, so the
  // spawn that binds quality:knip to validate-calibration is read from production text, not re-typed here.
  const knipSource = readFileSync(new URL("./scan/knip-calibration.ts", import.meta.url), "utf8");
  const LITERAL_SPAWN = 'execFileSync("tools/harvey-tsx", ["src/cli/quality-scan.ts", target, "--trusted-checkout", "--out", out], { cwd: repoRoot,';
  const COMPUTED_SPAWN = 'execFileSync(join(repoRoot, "tools", "harvey-tsx"), [join(repoRoot, "src", "cli", "quality-scan.ts"), target, "--out", out], {';
  const knip = { producerId: "quality:knip", file: "src/quality-scan.ts", symbol: "knipToFindings", kind: "function" as const, deliveryKind: "registry-dispatch" as const };

  function knipFixture(calibrationSource: string, validateSource: string): string {
    const root = fixture("export {};\n");
    symlinkSync(join(process.cwd(), "node_modules"), join(root, "node_modules"), "dir");
    for (const dir of ["cli", "scan"]) mkdirSync(join(root, "src", dir));
    writeFileSync(join(root, "src", "quality-scan.ts"), "export interface Finding { id: string; taxonomy: string }\nexport function knipToFindings(): Finding[] { return [] }\n");
    writeFileSync(join(root, "src", "cli", "quality-scan.ts"), 'import { knipToFindings } from "../quality-scan.ts"; knipToFindings();\n');
    writeFileSync(join(root, "src", "findings.ts"), "export interface Finding { id: string }\n");
    writeFileSync(join(root, "src", "scan", "calibration.ts"), "export interface CorpusEntry { id: string }\nexport interface CoverageMatrix { rows: unknown[] }\nexport function buildCoverageMatrix(_f: unknown[], _r: unknown[]): CoverageMatrix { return { rows: [] } }\n");
    writeFileSync(join(root, "src", "scan", "knip-calibration.ts"), calibrationSource);
    writeFileSync(join(root, "src", "cli", "validate-calibration.ts"), validateSource);
    return root;
  }

  const CALLS_KNIP_BLOCK = 'import { scoreKnipCalibration } from "../scan/knip-calibration.js"; scoreKnipCalibration(process.cwd(), [], false);\n';
  const routedProducers = (root: string): string[] => discoverEffectivenessVenueRouteGraphs(root, [knip], ["src/cli/validate-calibration.ts"])[0]!.routes.map((route) => route.producerId);

  it("routes validate-calibration to quality:knip through the literal quality-scan spawn, and loses the route in both failing directions", () => {
    expect(knipSource, "production source no longer spawns the literal launcher, so the venue route would vanish").toContain(LITERAL_SPAWN);
    expect(routedProducers(knipFixture(knipSource, CALLS_KNIP_BLOCK))).toEqual(["quality:knip"]);
    // The knip block removed from validate-calibration.
    expect(routedProducers(knipFixture(knipSource, "export {};\n"))).toEqual([]);
    // The spawn rewritten to the computed form the route graph does not follow.
    expect(routedProducers(knipFixture(knipSource.replace(LITERAL_SPAWN, COMPUTED_SPAWN), CALLS_KNIP_BLOCK))).toEqual([]);
  });

  it("the REAL src/cli/validate-calibration.ts text reaches quality:knip, and loses the route without its import", () => {
    // The real file is copied into the small fixture beside the real knip-calibration.ts; its other imports are left
    // unresolved, which the route graph tolerates, so the graph covers a handful of files instead of the repository.
    const validateSource = readFileSync(new URL("./cli/validate-calibration.ts", import.meta.url), "utf8");
    const IMPORT = 'import { scoreKnipCalibration } from "../scan/knip-calibration.js";\n';
    const CALL = "scoreKnipCalibration(repoRoot, CORPUS, seedDarkKnip)";
    expect(validateSource).toContain(IMPORT);
    expect(validateSource).toContain(CALL);
    expect(routedProducers(knipFixture(knipSource, validateSource))).toEqual(["quality:knip"]);
    // The graph follows the import, so the call itself is held by the text assertion above.
    expect(routedProducers(knipFixture(knipSource, validateSource.replace(IMPORT, "")))).toEqual([]);
  });
});

describe("symlinked node_modules is named as the cause of unresolved dispatches (#1508)", () => {
  it("says so when node_modules is a symlink, and is silent for a real directory or an absent one", () => {
    const real = fixture("export {};\n");
    expect(symlinkedNodeModulesNote(real)).toBe("");
    mkdirSync(join(real, "node_modules"));
    expect(symlinkedNodeModulesNote(real)).toBe("");
    const elsewhere = mkdtempSync(join(tmpdir(), "effectiveness-route-install-"));
    roots.push(elsewhere);
    const linked = fixture("export {};\n");
    symlinkSync(elsewhere, join(linked, "node_modules"));
    const note = symlinkedNodeModulesNote(linked);
    expect(note).toContain("is a symlink to");
    expect(note).toContain("environment problem, not a source defect");
    expect(note).toContain("pnpm install");
  });
});
