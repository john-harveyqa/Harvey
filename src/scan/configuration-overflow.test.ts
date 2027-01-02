// GitLab #4138: a call-stack overflow in one configuration detector used to end the scan with nothing written.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { buildHealthScorecard } from "../health-scorecard.js";
import { isPipelineFinding, pipelineWorkflowPopulation } from "../pipeline-security.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runMechanicalScanDetailed } from "./mechanical.js";
import { CI_PIPELINE_CATEGORY } from "./semgrep.js";

// Each named function throws in place of its work, or returns its rows many times over; every other one runs for real.
const broken = vi.hoisted(() => ({ throws: new Map<string, () => never>(), repeats: new Map<string, number>() }));
const breakable = vi.hoisted(() => <A extends unknown[], R>(name: string, real: (...args: A) => R) => (...args: A): R => {
  broken.throws.get(name)?.();
  const result = real(...args);
  const times = broken.repeats.get(name);
  return times === undefined ? result : Array.from({ length: times }, () => (result as unknown[])[0]) as R;
});

vi.mock("./supabase-static.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./supabase-static.js")>();
  return { ...real, checkMigrationRlsStatic: breakable("checkMigrationRlsStatic", real.checkMigrationRlsStatic) };
});
vi.mock("./gha-permissions.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./gha-permissions.js")>();
  return { ...real, checkWorkflowPermissions: breakable("checkWorkflowPermissions", real.checkWorkflowPermissions) };
});
vi.mock("./compose-config.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./compose-config.js")>();
  return { ...real, composeFilePaths: breakable("composeFilePaths", real.composeFilePaths) };
});

// A real overflow, so the message is the one this runtime writes.
const overflow = (): never => overflow();

const FILES: Record<string, string> = {
  "package.json": JSON.stringify({ name: "t", dependencies: { "@supabase/supabase-js": "2.45.0" } }),
  "supabase/migrations/20260101000000_init.sql": "create table public.notes (id uuid primary key, owner uuid);\ncreate role reporting bypassrls;\n",
  ".github/workflows/ci.yml": "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n",
  "compose.yaml": "services:\n  web:\n    image: nginx:1.27.0\n    privileged: true\n",
};

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-cfg-overflow-"));
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
});
afterEach(() => {
  broken.throws.clear();
  broken.repeats.clear();
  rmSync(dir, { recursive: true, force: true });
});

function run() {
  const context = new MechanicalScanContext(dir);
  try {
    return runRegisteredConfigurationDetectors({ context });
  } finally {
    context.dispose();
  }
}

const STOPPED = ["migration-rls-static", "compose-misconfiguration", "workflow-permissions"];
const rowId = (detector: string): string => `MECH-DEEP-NESTING-${detector}-00`;

describe("a call-stack overflow in a configuration detector (GitLab #4138)", () => {
  it("costs that detector only, for several detectors in one run, including one that overflows selecting its files", () => {
    const whole = run();
    for (const name of ["checkMigrationRlsStatic", "composeFilePaths", "checkWorkflowPermissions"]) broken.throws.set(name, overflow);
    const short = run();

    const owned = new Set(whole.records.filter((record) => STOPPED.includes(record.detector)).map((record) => record.findings));
    expect([...owned].every((count) => count > 0)).toBe(true);
    const others = (records: typeof whole.records) => records.filter((record) => !STOPPED.includes(record.detector)).map((record) => [record.detector, record.status, record.findings]);
    expect(others(short.records)).toEqual(others(whole.records));
    expect(short.records.filter((record) => STOPPED.includes(record.detector)).map((record) => [record.detector, record.status, record.unitsExamined, record.findings, record.notAssessed?.inventory.broadUnits]))
      .toEqual([["migration-rls-static", "not-assessed", 0, 1, 1], ["compose-misconfiguration", "not-assessed", 0, 1, 0], ["workflow-permissions", "not-assessed", 0, 1, 1]]);
    expect(short.findings.map((finding) => finding.id).filter((id) => id.startsWith("MECH-"))).toEqual(STOPPED.map(rowId));
    expect(short.records.reduce((sum, record) => sum + record.findings, 0)).toBe(short.findings.length);
    expect(short.findings.filter((finding) => finding.category === CI_PIPELINE_CATEGORY).map((finding) => finding.id)).toEqual([rowId("workflow-permissions")]);
  });

  it("finishes the scan and says so in the rendered report, with the cover lowered and no claim that there were no workflows", async () => {
    broken.throws.set("checkMigrationRlsStatic", overflow);
    broken.throws.set("checkWorkflowPermissions", overflow);
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const ran: ModuleCoverage[] = AUDIT_MODULES.map((module) => ({ module, status: "ran", detail: "ok" }));
    const document = assembleEngagementDocument(ran, { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2027-01-01", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Verified — tenants isolated", authModel: "Unmeasured", headline: "h", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);

    expect(html).toContain("The migration-rls-static check stopped: the call stack overflowed");
    expect(html).toContain("The workflow-permissions check stopped: the call stack overflowed");
    expect(html).toMatch(new RegExp(`M1 tenant-scoping step not run \\([^)]*${rowId("migration-rls-static")}`));
    expect(scan.findings.some((finding) => finding.taxonomy === "Role with BYPASSRLS defeats row-level security (static)")).toBe(true);
    expect(pipelineWorkflowPopulation(scan)).toBeUndefined();
    const free = buildHealthScorecard({ m1: { gradedCount: 0, indicatorCount: 0 }, sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0, pipelineRows: scan.findings.filter(isPipelineFinding) });
    expect(free.dimensions.find((row) => row.module === "M11")).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("The workflow-permissions check stopped") });
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
  });

  // Far past the number of arguments one call can take on the default stack.
  it("keeps every row of a detector that returns a very long list, and reads it as run", async () => {
    const rows = 140_000;
    broken.repeats.set("checkMigrationRlsStatic", rows);
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });

    expect(scan.detectors.find((record) => record.detector === "migration-rls-static")).toMatchObject({ status: "ran", findings: rows });
    expect(scan.findings.filter((finding) => finding.taxonomy === "Migration table without RLS (static)")).toHaveLength(rows);
    expect(scan.findings.filter((finding) => finding.id === rowId("migration-rls-static"))).toEqual([]);
  });

  it.each([
    ["another error", new Error("boom")],
    ["a RangeError that is not a stack overflow", new RangeError("Invalid array length")],
  ])("still ends the scan on %s", (_name, error) => {
    broken.throws.set("checkMigrationRlsStatic", () => { throw error; });
    expect(run).toThrow(error);
  });
});
