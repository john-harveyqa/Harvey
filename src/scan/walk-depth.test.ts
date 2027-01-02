// GitLab #2020: one file nested past what the host stack holds aborted the whole structural-AST phase.
// The inventory now measures each file's tree depth before any detector sees it; a file too deep for
// the in-process walks is in no source view and is named in MECH-DEEP-NESTING-00, and the rest of the
// scan completes.
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { loadSources, loadSourcesScreened } from "../detectors/load-sources.js";
import { productSourceInventoryForTarget } from "../source-inventory.js";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { ProducerReplay } from "../fix/detector-rerun.js";
import { buildHealthScorecard } from "../health-scorecard.js";
import type { ReportMeta } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";
import { detectUnwalkableSourceFindings, unwalkableReason } from "./walk-depth.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// A file past TypeScript's own parser limit (nested blocks), and one TypeScript parses at any length but
// whose tree is as deep as it is long (a concatenation). Both took the registry down before #2020.
const NESTED = `export function deep() {\n${"{".repeat(2500)}\nreturn 1;\n${"}".repeat(2500)}\n}\n`;
const CONCAT = `export const total = ${Array.from({ length: 20000 }, () => "1").join(" + ")};\n`;
// The known finding beside them: a by-id Prisma read in a route handler with no tenant predicate.
const ROUTE = `import { prisma } from "@/lib/db";\nexport async function GET(_req: Request, { params }: { params: { id: string } }) {\n  return Response.json(await prisma.task.findUnique({ where: { id: params.id } }));\n}\n`;

const roots: string[] = [];
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

function target(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-2020-"));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(root, dirname(path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const reportMeta: ReportMeta = {
  client: "deep nesting control",
  subtitle: "delivery control",
  date: "2026-11-23",
  commit: "test",
  auditor: "Harvey",
  confidential: true,
  overallHealth: 100,
  tenantIsolation: "not relevant",
  authModel: "not relevant",
  headline: "delivery control",
  scope: "fixture",
  methodology: "mechanical registry",
  outOfScope: "none",
};

describe("unwalkableReason (GitLab #2020)", () => {
  it("names each shape and leaves ordinary code alone", () => {
    expect(unwalkableReason({ path: "a.ts", text: NESTED })).toContain("parser");
    expect(unwalkableReason({ path: "b.ts", text: CONCAT })).toContain("more than 1000 levels deep");
    expect(unwalkableReason({ path: "c.ts", text: ROUTE })).toBeUndefined();
    expect(unwalkableReason({ path: "d.ts", text: `export const t = ${Array.from({ length: 900 }, () => "1").join(" + ")};\n` })).toBeUndefined();
  });
});

describe("a deeply nested file next to a file with a finding (GitLab #2020)", () => {
  for (const [shape, text] of Object.entries({ "past TypeScript's nesting limit": NESTED, "a long concatenation TypeScript parses": CONCAT })) {
    it(`${shape}: the full registry and the import graph complete, disclose the file, and deliver the finding`, () => {
      const context = new MechanicalScanContext(target({ "app/api/tasks/[id]/route.ts": ROUTE, "src/gen/deep.ts": text }));
      try {
        expect(context.importGraph.has("src/gen/deep.ts")).toBe(false);
        const { findings, records } = runRegisteredMechanicalDetectors(context);
        const disclosure = findings.filter((f) => f.id === "MECH-DEEP-NESTING-00");
        expect(disclosure).toHaveLength(1);
        expect(disclosure[0]!.location).toBe("src/gen/deep.ts");
        expect(disclosure[0]!.evidence).toContain("No in-process structural detector");
        expect(disclosure[0]!.evidence).toMatch(/Provenance: .*Falsifier: /);
        expect(findings.some((f) => f.id.startsWith("AUTH-prisma-tenant-scope-") && f.location.startsWith("app/api/tasks/[id]/route.ts:"))).toBe(true);
        // A file that was not parsed is not an examined unit of any content detector.
        for (const record of records.filter((r) => r.detector !== "unwalkable-source-disclosure")) {
          expect(record.examinedUnitIdentities.some((unit) => JSON.stringify(unit).includes("src/gen/deep.ts")), record.detector).toBe(false);
        }
        const disclosed = records.find((r) => r.detector === "unwalkable-source-disclosure")!;
        expect([disclosed.status, disclosed.findings]).toEqual(["ran", 1]);

        // The row reaches the rendered client document, and conservation accounts for it.
        const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: false, dynamic: false, llm: false }, findings, reportMeta, undefined, {});
        expect(document.findings.filter((f) => f.id === "MECH-DEEP-NESTING-00")).toHaveLength(1);
        const html = buildHtml(document);
        expect(html).toContain(esc("MECH-DEEP-NESTING-00"));
        expect(html).toContain(esc(disclosure[0]!.evidence));
        expect(conservationLedger(findings, document.findings, { M1: findings }).ok).toBe(true);
      } finally {
        context.dispose();
      }
    });
  }

  it("emits no row when every file can be walked", () => {
    const context = new MechanicalScanContext(target({ "app/api/tasks/[id]/route.ts": ROUTE }));
    try {
      expect(context.unwalkableSources).toEqual([]);
      expect(runRegisteredMechanicalDetectors(context).findings.some((f) => f.id === "MECH-DEEP-NESTING-00")).toBe(false);
    } finally {
      context.dispose();
    }
  });

  it("names every file and caps the list it prints", () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ path: `gen/f${i}.ts`, text: "", reason: "its syntax tree is too deep" }));
    const [row] = detectUnwalkableSourceFindings(many);
    expect(row!.title).toContain("12 source files");
    expect(row!.location).toBe("(multiple files)");
    expect(row!.evidence).toContain("gen/f9.ts");
    expect(row!.evidence).toContain("and 2 more");
  });
});

// GitLab !324 324-R1-1 (fix round 2): the screen missed two populations that are walked later. Each file
// below is MULTI-LINE (one term or block per line), so the loader's generated-file rule (a line over 1000
// characters) does not drop it: the single-line shapes above never reached the loader's detectors.
const MULTI_LINE_SUM = `export const total =\n${Array.from({ length: 3000 }, () => "  1").join(" +\n")};\n`;
const MULTI_LINE_BLOCKS = `export function deep() {\n${Array.from({ length: 2500 }, () => "{").join("\n")}\nreturn 1;\n${Array.from({ length: 2500 }, () => "}").join("\n")}\n}\n`;
const REPO_ROOT = fileURLToPath(new URL("../../", import.meta.url));

describe("committed node_modules/ and .git/ files are screened too (324-R1-1, path A)", () => {
  for (const path of ["node_modules/pkg/deep.js", ".git/hooks/deep.js"]) {
    it(`${path}: the registry run discloses it, keeps it out of serviceRoleSources, and delivers the route finding`, () => {
      const context = new MechanicalScanContext(target({ "app/api/tasks/[id]/route.ts": ROUTE, [path]: MULTI_LINE_SUM }));
      try {
        expect(context.serviceRoleSources.some((file) => file.path === path)).toBe(false);
        const { findings } = runRegisteredMechanicalDetectors(context);
        expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-00")?.evidence).toContain(path);
        expect(findings.some((f) => f.id.startsWith("AUTH-prisma-tenant-scope-") && f.location.startsWith("app/api/tasks/[id]/route.ts:"))).toBe(true);
      } finally {
        context.dispose();
      }
    });
  }
});

describe("the source loader screens its population (324-R1-1, path B)", () => {
  for (const [shape, text] of Object.entries({ "multi-line 3000-term sum": MULTI_LINE_SUM, "2500 nested blocks, one per line": MULTI_LINE_BLOCKS })) {
    it(`${shape}: loadSourcesScreened leaves it out and reports it; the scorecard walks the rest and says what it did not read`, () => {
      const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, "src/lib/concat.ts": text, "package.json": "{\"name\":\"deep\"}\n" });
      const { sources, unwalkable } = loadSourcesScreened(root);
      expect(sources.map((file) => file.path)).not.toContain("src/lib/concat.ts");
      expect(sources.map((file) => file.path)).toContain("app/api/tasks/[id]/route.ts");
      expect(unwalkable.map((file) => file.path)).toEqual(["src/lib/concat.ts"]);
      expect(loadSources(root).map((file) => file.path)).not.toContain("src/lib/concat.ts");
      const scorecard = buildHealthScorecard({ m1: { grade: "B", score: 80, gradedCount: 0, indicatorCount: 0 }, sources, kloc: 1, handrolledClasses: 0, handrolledTotal: 0, unwalkableSources: unwalkable });
      for (const module of ["M5", "M7", "M9"]) {
        expect(scorecard.dimensions.find((d) => d.module === module)?.scope, module).toContain("src/lib/concat.ts");
      }
    });
  }

  // GitLab !324 324-R2-1: CONFIG_FILE entries are parsed too (app-router parses every loaded source; the
  // path-alias reader parses jsconfig/tsconfig), so a deep JS config and a deep JSON config are screened like
  // any source. A deep package.json or tsconfig.json used to fail earlier, outside the loader (GitLab #2205, below).
  const DEEP_JSON = `{"x":${"[".repeat(3000)}${"]".repeat(3000)}}\n`;
  const CONFIG_ROWS: Record<string, string> = {
    "next.config.js": `module.exports = { env: { T: String(${MULTI_LINE_SUM.replace("export const total =\n", "").replace(/;\n$/, "")}) } };\n`,
    "next.config.mjs": `export default { env: { T: String(${MULTI_LINE_SUM.replace("export const total =\n", "").replace(/;\n$/, "")}) } };\n`,
    "next.config.ts": `export default { env: { T: String(${MULTI_LINE_SUM.replace("export const total =\n", "").replace(/;\n$/, "")}) } };\n`,
    "babel.config.js": `module.exports = { env: { T: String(${MULTI_LINE_SUM.replace("export const total =\n", "").replace(/;\n$/, "")}) } };\n`,
    "babel.config.cjs": `module.exports = { env: { T: String(${MULTI_LINE_SUM.replace("export const total =\n", "").replace(/;\n$/, "")}) } };\n`,
    ".babelrc": DEEP_JSON,
    "babel.config.json": DEEP_JSON,
    "jsconfig.json": DEEP_JSON,
  };
  for (const [name, text] of Object.entries(CONFIG_ROWS)) {
    it(`a deep ${name} is screened: left out, reported, and the M5/M7/M9 walks and scorecard complete (324-R2-1)`, () => {
      const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, [name]: text, "package.json": "{\"name\":\"deep\"}\n" });
      const { sources, unwalkable } = loadSourcesScreened(root);
      expect(unwalkable.map((file) => file.path)).toEqual([name]);
      expect(sources.map((file) => file.path)).not.toContain(name);
      expect(sources.map((file) => file.path)).toContain("app/api/tasks/[id]/route.ts");
      expect(() => detectPerfCodeFindings(sources, "next")).not.toThrow();
      expect(() => detectAppRouterFindings(sources, "next")).not.toThrow();
      expect(() => detectSlopFindings(sources)).not.toThrow();
      const scorecard = buildHealthScorecard({ m1: { grade: "B", score: 80, gradedCount: 0, indicatorCount: 0 }, sources, kloc: 1, handrolledClasses: 0, handrolledTotal: 0, unwalkableSources: unwalkable });
      for (const module of ["M5", "M7", "M9"]) expect(scorecard.dimensions.find((d) => d.module === module)?.scope, module).toContain(name);
    });
  }

  for (const [deep, text] of [["src/lib/concat.ts", MULTI_LINE_SUM], ["next.config.js", CONFIG_ROWS["next.config.js"]!]] as const) {
    it(`detect-static runs its detector set over such a target and writes the disclosure row (${deep})`, async () => {
      const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, [deep]: text, "package.json": "{\"name\":\"deep\"}\n" });
      const out = join(root, "..", `${root.split("/").pop()}-static.json`);
      roots.push(out);
      await promisify(execFile)(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src", "cli", "static-detect.ts"), root, "--out", out], {
        cwd: REPO_ROOT,
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
      });
      const findings = JSON.parse(readFileSync(out, "utf8")) as { id: string; location: string; evidence: string }[];
      expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-STATIC-00")).toMatchObject({ location: deep, evidence: expect.stringContaining("M7, M8 and M9") });
    });
  }

  // GitLab #2203: on a Prisma target detect-static's Prisma app-code pass walked the tree itself, outside the screened
  // loader, and the same multi-line file ended the run with RangeError and no output.
  it("detect-static on a Prisma target completes, keeps the Prisma findings and names the deep file (GitLab #2203)", async () => {
    const root = target({
      "prisma/schema.prisma": "model Task {\n  id String @id\n  status String\n}\n",
      "src/lib/tasks.ts": "import { prisma } from \"./db\";\nexport async function load(ids: string[]) {\n  for (const id of ids) await prisma.task.findUnique({ where: { id } });\n}\n",
      "src/lib/db.ts": "export const prisma: any = {};\n",
      "src/lib/concat.ts": MULTI_LINE_SUM,
      "package.json": "{\"name\":\"deep\",\"dependencies\":{\"@prisma/client\":\"5.0.0\"}}\n",
    });
    const out = join(root, "..", `${root.split("/").pop()}-static.json`);
    roots.push(out);
    await promisify(execFile)(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src", "cli", "static-detect.ts"), root, "--out", out], {
      cwd: REPO_ROOT,
      timeout: 30_000,
      maxBuffer: 4 * 1024 * 1024,
    });
    const findings = JSON.parse(readFileSync(out, "utf8")) as { id: string; location: string; evidence: string }[];
    expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-STATIC-00")?.location).toBe("src/lib/concat.ts");
    expect(findings.some((f) => f.id.startsWith("PRISMA-M7-N1-task-"))).toBe(true);
  });

  // GitLab !324 324-R3-1: the polyglot inventory (loadSourceInventory) is case-insensitive and reaches files the
  // JS/TS loader does not. Its screen leaves a deep one out, and detect-static now names it in the same row:
  // (a) an upper-case extension, which the inventory alone reads, so without the row the M5 unused-CSS check
  // reports `.hero` unused with nothing saying the file referencing it was not read; (b) a `.mjsx` test file,
  // which the M8 vacuous-assertion check parses from the inventory and would overflow on unscreened.
  const sumOf = (terms: number): string => Array.from({ length: terms }, () => "  1").join(" +\n");
  const INVENTORY_ROWS: Array<[string, Record<string, string>]> = [
    ["src/Hero.TSX", {
      "src/styles/app.css": ".hero { color: red; }\n.used { color: blue; }\n",
      "src/main.tsx": "export const Main = () => <div className=\"used\" />;\n",
      "src/Hero.TSX": `export const Hero = () => <div className="hero">{String(${sumOf(3000)})}</div>;\n`,
    }],
    ["src/a.test.mjsx", { "src/a.test.mjsx": `import { expect, it } from "vitest";\nit("adds", () => { expect(${sumOf(8000)}).toBe(8000); });\n` }],
  ];
  for (const [deep, files] of INVENTORY_ROWS) {
    it(`detect-static names a deep ${deep} that only the polyglot inventory reads (324-R3-1)`, async () => {
      const root = target({ ...files, "package.json": "{\"name\":\"deep\"}\n" });
      const out = join(root, "..", `${root.split("/").pop()}-static.json`);
      roots.push(out);
      await promisify(execFile)(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src", "cli", "static-detect.ts"), root, "--out", out], {
        cwd: REPO_ROOT,
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
      });
      const findings = JSON.parse(readFileSync(out, "utf8")) as { id: string; location: string; evidence: string }[];
      expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-STATIC-00")?.evidence).toContain(deep);
    });
  }
});

describe("the stack-overflow backstop at the per-detector boundary (324-R1-1, step 4)", () => {
  const throwing = (error: Error) => MECHANICAL_DETECTORS.map((definition) => definition.id === "counter-race"
    ? Object.freeze({ ...definition, invoke: () => { throw error; } })
    : definition);

  it("records an overflowing detector as not assessed, with its row, and runs every other detector", () => {
    const context = new MechanicalScanContext(target({ "app/api/tasks/[id]/route.ts": ROUTE }));
    try {
      const { findings, records } = runRegisteredMechanicalDetectors(context, {}, throwing(new RangeError("Maximum call stack size exceeded")));
      const record = records.find((r) => r.detector === "counter-race")!;
      expect([record.status, record.findings, record.unitsExamined]).toEqual(["not-assessed", 1, 0]);
      expect(record.notAssessed).toMatchObject({ reason: expect.stringContaining("overflowed"), provenance: expect.stringContaining("backstop"), falsifier: expect.stringContaining("Rerun") });
      expect(findings.find((f) => f.id === "MECH-DEEP-NESTING-counter-race-00")?.evidence).toContain("counter-race");
      expect(findings.some((f) => f.id.startsWith("AUTH-prisma-tenant-scope-"))).toBe(true);
    } finally {
      context.dispose();
    }
  });

  it("lets any other error propagate", () => {
    const context = new MechanicalScanContext(target({ "app/api/tasks/[id]/route.ts": ROUTE }));
    try {
      expect(() => runRegisteredMechanicalDetectors(context, {}, throwing(new TypeError("boom")))).toThrow("boom");
      expect(() => runRegisteredMechanicalDetectors(context, {}, throwing(new RangeError("Invalid array length")))).toThrow("Invalid array length");
    } finally {
      context.dispose();
    }
  });

  it("fix-verify's ProducerReplay marks every file of an overflowing producer unexamined instead of throwing", () => {
    const replay = new ProducerReplay(target({ "app/api/tasks/[id]/route.ts": ROUTE }));
    try {
      const definition = throwing(new RangeError("Maximum call stack size exceeded")).find((d) => d.id === "counter-race")!;
      const run = replay.run(definition);
      expect(run.findings).toEqual([]);
      expect(run.examined.size).toBe(0);
      expect(run.unexamined.get("app/api/tasks/[id]/route.ts")).toContain("overflowed the call stack");
    } finally {
      replay.dispose();
    }
    const second = new ProducerReplay(target({ "app/x.ts": "export const x = 1;\n" }));
    try {
      expect(() => second.run(throwing(new TypeError("boom")).find((d) => d.id === "counter-race")!)).toThrow("boom");
    } finally {
      second.dispose();
    }
  });

  // GitLab #2117: fix-verify used to call a replayed producer outside the context's producer scope, where the context
  // hands the target root to whoever asks. It now runs it as a scan does, so the producer is refused.
  it("fix-verify's ProducerReplay refuses the target root to the producer it replays, on the context and on a rewritten view of it", () => {
    const replay = new ProducerReplay(target({ "app/x.ts": "export const x = 1;\n" }));
    try {
      const asking = (id: string, ask: (context: MechanicalScanContext) => unknown) => Object.freeze({ ...MECHANICAL_DETECTORS.find((d) => d.id === "counter-race")!, id, invoke: (context: MechanicalScanContext) => { ask(context); return []; } });
      const byGrant = asking("asks-by-grant", (context) => context.legacyAdapterRoot());
      const byIdentity = asking("asks-by-identity", (context) => context.identity.root);
      expect(() => replay.run(byGrant)).toThrow(`${byGrant.id}: producer asked for the target root (legacyAdapterRoot)`);
      expect(() => replay.invoke(byGrant, [])).toThrow(`${byGrant.id}: producer asked for the target root (legacyAdapterRoot)`);
      expect(() => replay.invoke(byIdentity, [], new Map())).toThrow(`${byIdentity.id}: producer asked for the target root (identity.root)`);
      expect(replay.run(MECHANICAL_DETECTORS.find((d) => d.id === "counter-race")!).findings).toEqual([]);
    } finally {
      replay.dispose();
    }
  });
});

// GitLab #2205: a deep tsconfig.json threw out of the source inventory's TypeScript configuration parse, and a deep
// package.json out of the scan context's recursive freeze of the workspace manifests, both before any screen ran.
describe("a deeply nested tsconfig.json or package.json (GitLab #2205)", () => {
  const deepJson = `{"name":"deep","x":${"{\"a\":".repeat(3000)}1${"}".repeat(3000)}}\n`;
  for (const manifest of ["tsconfig.json", "package.json"]) {
    it(`${manifest}: the inventory and the context complete, the registry names it in MECH-DEEP-NESTING-00 and delivers the route finding`, () => {
      const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, "package.json": "{\"name\":\"deep\"}\n", [manifest]: deepJson });
      const inventory = productSourceInventoryForTarget(root);
      if (manifest === "tsconfig.json") {
        expect(inventory.unresolvedConfigurations.map((gap) => `${gap.path}: ${gap.reason}`).join("\n")).toContain("tsconfig.json: TypeScript effective configuration is incomplete: not read, because it nests more than 200 levels deep");
      }
      expect(loadSourcesScreened(root).unwalkable.map((file) => file.path)).toEqual([manifest]);
      const context = new MechanicalScanContext(root);
      try {
        expect(context.unwalkableSources.map((file) => file.path)).toEqual([manifest]);
        const { findings } = runRegisteredMechanicalDetectors(context);
        const row = findings.find((f) => f.id === "MECH-DEEP-NESTING-00");
        expect(row?.location).toBe(manifest);
        expect(row?.evidence).toContain(`${manifest} (it nests more than 200 levels deep`);
        expect(findings.some((f) => f.id.startsWith("AUTH-prisma-tenant-scope-") && f.location.startsWith("app/api/tasks/[id]/route.ts:"))).toBe(true);
      } finally {
        context.dispose();
      }
    });
  }

  // Between the two limits: 600 levels is past what TypeScript's configuration parser survives (MEASURED: 500 threw)
  // but under the source walks' 1000-level screen, so only the JSON screen leaves it out.
  it("a tsconfig.json nested 600 levels deep is left out by the loader's JSON screen, not only by the source screen", () => {
    const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, "package.json": "{\"name\":\"deep\"}\n", "tsconfig.json": `{"x":${"{\"a\":".repeat(600)}1${"}".repeat(600)}}\n` });
    const { unwalkable } = loadSourcesScreened(root);
    expect(unwalkable.map((file) => `${file.path}: ${file.reason}`)).toEqual(["tsconfig.json: it nests more than 200 levels deep, past what the TypeScript configuration parser (which recurses once per level) is measured to survive"]);
  });

  it("a manifest at the limit is read, and the context's freeze still makes it immutable", () => {
    const atLimit = `{"name":"ok","x":${"{\"a\":".repeat(199)}1${"}".repeat(199)}}\n`;
    const root = target({ "app/api/tasks/[id]/route.ts": ROUTE, "package.json": atLimit, "tsconfig.json": atLimit });
    expect(productSourceInventoryForTarget(root).unresolvedConfigurations).toEqual([]);
    const context = new MechanicalScanContext(root);
    try {
      expect(context.unwalkableSources).toEqual([]);
      expect(Object.isFrozen(context.workspace.manifests)).toBe(true);
      expect(Object.isFrozen(context.workspace.manifests[0])).toBe(true);
    } finally {
      context.dispose();
    }
  });
});
