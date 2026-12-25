// #1064 (4)+(5). The CLI proves the WIRING against the real fixture (it needs the mechanical
// binaries, so it is not part of `pnpm verify`); this file proves the LOGIC, by seeding each
// violation shape and asserting the gate fails on it. A gate nobody has watched fail is not
// evidence that it can — #350's guard was true of the code and could never fire for nine months.

import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CALIBRATION_PLANTS, checkConservation, conservationRunProblems, formatConservation, plantName, UNEXERCISED } from "./audit-conservation.js";
import { AUDIT_MODULES, type AuditModule, type ModuleCoverage } from "./audit-coverage.js";
import type { Finding } from "./findings.js";
import { checkOutsiderChain } from "./scan/gha-outsider-chain.js";
import { checkWorkflowPermissions } from "./scan/gha-permissions.js";

const M7_PLANT = CALIBRATION_PLANTS.find((p) => p.module === "M7")!;

function planted(plant: { taxonomy: string; location: string }, id = "F-1"): Finding {
  return {
    id, title: "planted", severity: "Medium", confidence: "Confirmed", category: "Performance",
    taxonomy: plant.taxonomy, location: `${plant.location}:14`, status: "Open",
    evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
  };
}

// Every module produces and delivers its plant — the shape a healthy run has.
function healthy(): { findingsByModule: Partial<Record<AuditModule, Finding[]>>; recorded: ModuleCoverage[]; delivered: Finding[] } {
  const findingsByModule: Partial<Record<AuditModule, Finding[]>> = {};
  const delivered: Finding[] = [];
  for (const plant of CALIBRATION_PLANTS) {
    const f = planted(plant, `${plantName(plant)}-plant`);
    findingsByModule[plant.module] = [...(findingsByModule[plant.module] ?? []), f];
    delivered.push(f);
  }
  return { findingsByModule, recorded: AUDIT_MODULES.map((module) => ({ module, status: "ran", detail: "probe ran" })), delivered };
}

describe("conservation gate — the registry cannot silently omit a module", () => {
  it("accounts for every module as either planted or explicitly unexercised", () => {
    const covered = [...new Set([...CALIBRATION_PLANTS.map((p) => p.module), ...UNEXERCISED.map((u) => u.module)])].sort();
    expect(covered).toEqual([...AUDIT_MODULES].sort());
    expect(new Set(CALIBRATION_PLANTS.map(plantName)).size).toBe(CALIBRATION_PLANTS.length);
  });

  it("names an executable falsifier for every unexercised module, so the excuse can expire", () => {
    for (const u of UNEXERCISED) expect(u.reason).toMatch(/validate-conservation\.ts --require/);
  });
});

// GitLab #3499: M11's plant is a workflow in the calibration target. The signature here is held to the row the real
// token-permission pass writes for that file, and the gate counts it only when M11's own probe produced it.
describe("conservation gate — the M11 plant", () => {
  const plant = CALIBRATION_PLANTS.find((entry) => plantName(entry) === "M11")!;
  const produced = checkWorkflowPermissions(join(import.meta.dirname, "..", "targets", "calibration")).filter((finding) => finding.taxonomy.startsWith(plant.taxonomy) && finding.location.includes(plant.location));

  it("is the row the real workflow pass writes for the planted file", () => {
    expect(produced.map((finding) => finding.id)).toEqual(["CI-GHA-WRITE-ALL-token-write-all.yml"]);
  });

  it("passes when M11's probe produced the plant and the deliverable carries it", () => {
    const input = healthy();
    input.findingsByModule.M11 = produced;
    input.delivered = [...input.delivered.filter((finding) => finding.id !== "M11-plant"), ...produced];
    expect(checkConservation(input).rows.find((row) => row.module === "M11")).toMatchObject({ verdict: "delivered", produced: 1, delivered: 1 });
  });

  // The #1062 shape: the row is in the deliverable, but M1's capture carried it and M11 produced nothing.
  it("FAILS when the plant was delivered by M1's capture and M11 produced nothing", () => {
    const input = healthy();
    input.findingsByModule.M1 = [...(input.findingsByModule.M1 ?? []), ...produced];
    input.findingsByModule.M11 = [];
    input.delivered = [...input.delivered.filter((finding) => finding.id !== "M11-plant"), ...produced];
    const report = checkConservation(input);
    expect(report.ok).toBe(false);
    expect(report.rows.find((row) => row.module === "M11")).toMatchObject({ verdict: "not-produced", produced: 0, delivered: 1 });
  });

  it("FAILS when M11 produced the plant and the deliverable lost it", () => {
    const input = healthy();
    input.findingsByModule.M11 = produced;
    input.delivered = input.delivered.filter((finding) => finding.id !== "M11-plant");
    expect(checkConservation(input).rows.find((row) => row.module === "M11")?.verdict).toBe("lost-in-assembly");
  });
});

// GitLab #3500: M11 has a second plant, for its second producer. Each is judged on its own, so the token row alone does
// not stand for the chain.
describe("conservation gate — the M11 outsider-chain plant", () => {
  const plant = CALIBRATION_PLANTS.find((entry) => plantName(entry) === "M11:outsider-chain")!;
  const produced = checkOutsiderChain(join(import.meta.dirname, "..", "targets", "calibration"));
  const m11 = (input: ReturnType<typeof healthy>) => checkConservation(input).rows.filter((row) => row.module === "M11").map(({ verdict }) => verdict);
  const without = (rows: Finding[]): Finding[] => rows.filter((finding) => finding.id !== "M11:outsider-chain-plant");

  it("is a row the real check writes for the calibration target, whose benign twin stays silent", () => {
    expect(produced.map(({ id }) => id)).toEqual(["CI-GHA-OUTSIDER-CHAIN-outsider-comment-chain.yml-preview", "CI-GHA-OUTSIDER-SECRETS-outsider-comment-secrets.yml-preview"]);
    expect(produced[0]!.taxonomy.startsWith(plant.taxonomy) && produced[0]!.location.includes(plant.location)).toBe(true);
  });

  it("FAILS when only the token row was produced, and when the deliverable lost the chain", () => {
    const input = healthy();
    expect(m11(input)).toEqual(["delivered", "delivered"]);
    const lost = { ...input, delivered: without(input.delivered) };
    expect(m11(lost)).toEqual(["delivered", "lost-in-assembly"]);
    const gone = { ...lost, findingsByModule: { ...input.findingsByModule, M11: without(input.findingsByModule.M11!) } };
    expect(m11(gone)).toEqual(["delivered", "not-produced"]);
    expect(checkConservation(gone).ok).toBe(false);
  });
});

describe("conservation gate — seeded violations", () => {
  it("passes when every module's plant is produced and delivered", () => {
    const report = checkConservation(healthy());
    expect(report.ok).toBe(true);
    expect(report.rows.filter((r) => r.verdict === "delivered")).toHaveLength(CALIBRATION_PLANTS.length);
    expect(report.rows.filter((r) => r.verdict === "unexercised").map((r) => r.module)).toEqual(UNEXERCISED.map((u) => u.module));
  });

  it("FAILS when a module produced its plant and the deliverable carries none (#1040/#1061 — lost in assembly)", () => {
    const input = healthy();
    input.delivered = input.delivered.filter((f) => f.id !== "M7-plant");
    const report = checkConservation(input);
    expect(report.ok).toBe(false);
    expect(report.rows.find((r) => r.module === "M7")?.verdict).toBe("lost-in-assembly");
    expect(formatConservation(report)).toContain("GATE FAIL — M7 produced 1 finding(s)");
  });

  it("FAILS when a module produced nothing for its plant, even though the fixture plants one (#1064 (5) — zero is suspicious)", () => {
    const input = healthy();
    input.findingsByModule.M5 = [];
    input.delivered = input.delivered.filter((f) => f.id !== "M5-plant");
    input.recorded = input.recorded.map((r) => (r.module === "M5" ? { module: "M5", status: "partial", detail: "knip ran", reason: "no node_modules" } : r));
    const report = checkConservation(input);
    expect(report.ok).toBe(false);
    const row = report.rows.find((r) => r.module === "M5");
    expect(row?.verdict).toBe("not-produced");
    // The probe's own words travel with the failure, so the row says WHY rather than only WHAT.
    expect(formatConservation(report)).toContain("no node_modules");
  });

  // GitLab #1634: the M1 probe stopped at the 1 MiB output cap recorded requires-live-run, and the
  // gate printed "GONE M1 … produced NOTHING here", the claim that a scan ran and found nothing.
  it("FAILS a module whose probe did not run as NOT RUN, under the probe's own reason, never as GONE (GitLab #1634)", () => {
    const input = healthy();
    input.findingsByModule.M1 = [];
    input.delivered = input.delivered.filter((f) => f.id !== "M1-plant");
    const stopped = "pnpm quick-scan did not run to completion (output-limit-exceeded): the probe stopped it";
    input.recorded = input.recorded.map((r) => (r.module === "M1" ? { module: "M1", status: "requires-live-run", reason: stopped } : r));
    const report = checkConservation(input);
    expect(report.ok).toBe(false);
    expect(report.rows.find((r) => r.module === "M1")).toMatchObject({ verdict: "not-run", produced: 0, delivered: 0 });
    const text = formatConservation(report);
    expect(text).toMatch(/NRUN {2}M1 {3}produced=0/);
    expect(text).toContain("GATE FAIL — M1 DID NOT RUN here");
    expect(text).toContain(stopped);
    expect(text).not.toMatch(/GONE {2}M1/);
    expect(text).not.toContain("M1 produced NOTHING");
  });

  // GitLab #1699: the row read `partial` because another tier ran, while the tier that carried the plant
  // was stopped at the cap. That is not-run too, and the same words that make it so are not-produced
  // when the reason names no stopped child.
  it("reads a PARTIAL row whose reason names a child stopped by the probe as NOT RUN, and an ordinary partial as GONE (GitLab #1699)", () => {
    const run = (reason: string) => {
      const input = healthy();
      input.findingsByModule.M5 = [];
      input.delivered = input.delivered.filter((f) => f.id !== "M5-plant");
      input.recorded = input.recorded.map((r) => (r.module === "M5" ? { module: "M5", status: "partial", detail: "knip ran", reason } : r));
      return { report: checkConservation(input), problems: conservationRunProblems({ recorded: input.recorded, findingsByModule: input.findingsByModule }) };
    };
    const stopped = run("M5 source tier: pnpm detect-static did not run to completion (output-limit-exceeded): the probe stopped it");
    expect(stopped.report.rows.find((r) => r.module === "M5")?.verdict).toBe("not-run");
    expect(formatConservation(stopped.report)).toMatch(/NRUN {2}M5 /);
    expect(formatConservation(stopped.report)).toContain("the probe recorded partial");
    expect(stopped.problems.join("\n")).toMatch(/M5 probe did not run here \(partial: M5 source tier/);
    const ordinary = run("no node_modules");
    expect(ordinary.report.rows.find((r) => r.module === "M5")?.verdict).toBe("not-produced");
    expect(ordinary.problems.join("\n")).toMatch(/M5 probe launched but produced no findings/);
  });

  it("FAILS a module that produced nothing even when another probe's unfiltered capture delivers the identical row (#1062)", () => {
    // The exact shape that hid #1062: M9 captures detect-static unfiltered, so M7's rows are in the
    // deliverable whether or not M7 itself captured anything. A deliverable-only check passes here.
    const input = healthy();
    input.findingsByModule.M7 = [];
    const report = checkConservation(input);
    expect(report.ok).toBe(false);
    const row = report.rows.find((r) => r.module === "M7");
    expect(row).toMatchObject({ verdict: "not-produced", produced: 0, delivered: 1 });
  });

  it("does not accept a same-class finding from somewhere else as the plant", () => {
    const input = healthy();
    const elsewhere = planted({ taxonomy: M7_PLANT.taxonomy, location: "some/other/file.tsx" }, "M7-elsewhere");
    input.findingsByModule.M7 = [elsewhere];
    input.delivered = [...input.delivered.filter((f) => f.id !== "M7-plant"), elsewhere];
    expect(checkConservation(input).rows.find((r) => r.module === "M7")?.verdict).toBe("not-produced");
  });

  it("M2's UNEXERCISED reason expired — it is now planted and delivers offline (#1155)", () => {
    // M2 used to be the one UNEXERCISED module, falsifier `--require M2`. #1155 planted the offline
    // half of the M2 delivery path (the #416 dynamic-pass-artifact consume→assemble seam), so M2
    // now produces + delivers its plant in a healthy run with no --require, and UNEXERCISED is empty.
    expect(UNEXERCISED).toHaveLength(0);
    expect(checkConservation(healthy()).rows.find((r) => r.module === "M2")?.verdict).toBe("delivered");

    // --require stays wired for a future UNEXERCISED module; on an already-planted module it is a
    // harmless no-op (still held to the plant signature), and a required module that produces
    // nothing still fails not-produced — the property that makes an UNEXERCISED excuse falsifiable.
    expect(checkConservation({ ...healthy(), required: ["M2"] }).ok).toBe(true);
    const empty = healthy();
    empty.findingsByModule.M2 = [];
    empty.delivered = empty.delivered.filter((f) => f.id !== "M2-plant");
    const held = checkConservation({ ...empty, required: ["M2"] });
    expect(held.ok).toBe(false);
    expect(held.rows.find((r) => r.module === "M2")?.verdict).toBe("not-produced");
  });

  it("emits conservation evidence only for a plant actually consumed at the accounting boundary", () => {
    const report = checkConservation(healthy());
    expect(report.producerExecutionReceipts).toHaveLength(CALIBRATION_PLANTS.length);
    expect(report.producerExecutionReceipts.map((receipt) => receipt.producerId)).toContain("plant:M11");
    expect(report.producerExecutionReceipts.find((receipt) => receipt.producerId === "plant:M7")?.edges[0]?.kind).toBe("conservation-consume");

    const missing = healthy();
    missing.findingsByModule.M7 = [];
    expect(checkConservation(missing).producerExecutionReceipts.some((receipt) => receipt.producerId === "plant:M7")).toBe(false);
  });
});

// GitLab #1649: in a worktree whose node_modules is a symlink, `pnpm <script>` refused to start, every
// probe failed to launch, the run produced one finding, and the ledger printed LEDGER PASS over it.
describe("conservation gate — probes that never launched cannot read as a pass (#1649)", () => {
  it("has no problem on a healthy run", () => {
    const { recorded, findingsByModule } = healthy();
    expect(conservationRunProblems({ recorded, findingsByModule })).toEqual([]);
  });

  it("names every planted module whose probe failed to launch, with the probe's own reason", () => {
    const { recorded, findingsByModule } = healthy();
    const failed = recorded.map((r) => (r.module === "M5" || r.module === "M9" ? { ...r, status: "requires-live-run" as const, reason: "ERR_PNPM_ABORTED_REMOVE_MODULES_DIR_NO_TTY" } : r));
    const problems = conservationRunProblems({ recorded: failed, findingsByModule });
    expect(problems).toHaveLength(2);
    expect(problems.join("\n")).toMatch(/M5 probe did not run.*ERR_PNPM_ABORTED_REMOVE_MODULES_DIR_NO_TTY/);
    expect(problems.join("\n")).toMatch(/M9 probe did not run/);
  });

  it("flags each planted module whose probe launched but produced nothing, however many findings the others produced", () => {
    const { recorded, findingsByModule } = healthy();
    findingsByModule.M7 = [];
    findingsByModule.M4 = [planted(CALIBRATION_PLANTS[0]!, "x1"), planted(CALIBRATION_PLANTS[0]!, "x2")];
    const problems = conservationRunProblems({ recorded, findingsByModule });
    expect(problems).toEqual([expect.stringContaining("M7 probe launched but produced no findings")]);
    const alone = conservationRunProblems({ recorded, findingsByModule: { M1: [planted(CALIBRATION_PLANTS[0]!)] } });
    expect(alone).toHaveLength(AUDIT_MODULES.length - 1);
  });
});
