// GitLab #2020: one file nested past what the host stack holds aborted the whole structural-AST phase.
// The inventory now measures each file's tree depth before any detector sees it; a file too deep for
// the in-process walks is in no source view and is named in MECH-DEEP-NESTING-00, and the rest of the
// scan completes.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import type { ReportMeta } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";
import { detectUnwalkableSourceFindings, MAX_WALK_DEPTH, unwalkableReason } from "./walk-depth.js";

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
    expect(unwalkableReason({ path: "b.ts", text: CONCAT })).toContain(`more than ${MAX_WALK_DEPTH} levels`);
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
