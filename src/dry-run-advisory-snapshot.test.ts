// GitLab #1036: the pinned lockfile-OSV input of the calibration dry-run. The loader must refuse
// every way a stale or foreign capture could reach an artifact, and the committed snapshot must
// still describe the lockfiles the calibration target has today.
import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CALIBRATION_DRY_RUN_OSV_SNAPSHOT,
  DRY_RUN_ADVISORY_MAX_STALENESS_DAYS,
  committedDryRunAdvisorySnapshotPath,
  describeDryRunAdvisoryDrift,
  loadDryRunAdvisorySnapshot,
  parseDryRunAdvisorySnapshotManifest,
  writeDryRunAdvisorySnapshot,
  type DryRunAdvisorySnapshotManifest,
} from "./dry-run-advisory-snapshot.js";
import { compareCorpusAdvisoryState } from "./corpus-advisory-snapshot.js";
import { inventoryOsvInputs, runOsvScanner, type OsvAssessment, type OsvExecutionReceipt, type OsvScanResult } from "./scan/dependencies.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import type { Finding } from "./findings.js";

const DAY = 86_400_000;

// The provider answers with the one resolved package each fixture lockfile holds, so the real
// runner builds a real inventory, assessment and execution receipt around it.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], options: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, options as never);
    return JSON.stringify({ results: [{ source: { path: args.at(-1) }, packages: [{ package: { name: "chosen", version: "1.0.0", ecosystem: "npm" } }] }] });
  }) };
});

function capture(dir: string): { result: OsvScanResult; assessment: OsvAssessment; execution: OsvExecutionReceipt } {
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture", dependencies: { chosen: "1.0.0" } }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/chosen": { version: "1.0.0" } } }));
  const run = runOsvScanner(dir);
  if (run.failure) throw new Error(run.failure);
  return { result: run.result, assessment: run.assessment, execution: run.execution };
}

describe("dry-run advisory snapshot (GitLab #1036)", () => {
  const dirs: string[] = [];
  afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));
  const fixture = (): { manifestPath: string; manifest: DryRunAdvisorySnapshotManifest; capturedAt: Date; target: string } => {
    const root = mkdtempSync(join(tmpdir(), "harvey-dry-run-osv-"));
    dirs.push(root);
    const target = join(root, "target");
    const manifestPath = join(root, "snapshot", "calibration-snapshot.json");
    mkdirSync(target, { recursive: true });
    const captured = capture(target);
    const capturedAt = new Date("2026-10-29T12:00:00.000Z");
    const manifest = writeDryRunAdvisorySnapshot(manifestPath, { target: "fixture", ...captured, osvScannerVersion: "osv-scanner version: 2.3.8", capturedAt });
    return { manifestPath, manifest, capturedAt, target };
  };

  it("writes a digest-named payload with the policy expiry and loads it back with its execution receipt", () => {
    const { manifestPath, manifest, capturedAt } = fixture();
    expect(manifest.file).toBe(`calibration-snapshot.${manifest.sha256}.osv.json.gz`);
    expect(Date.parse(manifest.expiresAt) - capturedAt.getTime()).toBe(DRY_RUN_ADVISORY_MAX_STALENESS_DAYS * DAY);
    expect(createHash("sha256").update(readFileSync(join(dirname(manifestPath), manifest.file))).digest("hex")).toBe(manifest.sha256);
    const loaded = loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt });
    expect(loaded.digest).toBe(manifest.sha256);
    expect(loaded.subject.inventorySha256).toBe(loaded.assessment.inventory.sha256);
    expect(loaded.execution.inputs.map((input) => input.status)).toEqual(["completed"]);
    expect(loaded.result.results?.[0]?.packages?.[0]?.package?.name).toBe("chosen");
  });

  it("refuses a capture whose live call failed instead of writing a hole", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-dry-run-osv-"));
    dirs.push(root);
    const captured = capture(root);
    captured.execution.inputs[0]!.status = "failed";
    captured.execution.inputs[0]!.reason = "osv-scanner exited 2";
    expect(() => writeDryRunAdvisorySnapshot(join(root, "s.json"), { target: "fixture", ...captured, osvScannerVersion: "x", capturedAt: new Date() })).toThrow(/failed live calls.*osv-scanner exited 2/);
  });

  it("refuses an expired snapshot, naming the bound and the recapture command", () => {
    const { manifestPath, manifest } = fixture();
    const justAfter = new Date(Date.parse(manifest.expiresAt) + 1);
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: justAfter })).toThrow(/expired at .*30 days.*dry-run-advisory-snapshot\.ts/);
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: new Date(Date.parse(manifest.expiresAt)) })).not.toThrow();
  });

  it("refuses a manifest that claims a window longer than the staleness bound", () => {
    const { manifestPath, manifest, capturedAt } = fixture();
    writeFileSync(manifestPath, JSON.stringify({ ...manifest, expiresAt: new Date(capturedAt.getTime() + (DRY_RUN_ADVISORY_MAX_STALENESS_DAYS + 1) * DAY).toISOString() }));
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt })).toThrow(/longer than the 30-day staleness bound/);
  });

  it("refuses a payload whose bytes do not hash to the manifest digest", () => {
    const { manifestPath, manifest, capturedAt } = fixture();
    const payloadPath = join(dirname(manifestPath), manifest.file);
    const payload = JSON.parse(gunzipSync(readFileSync(payloadPath)).toString("utf8")) as { result: OsvScanResult };
    payload.result.results![0]!.packages![0]!.vulnerabilities = [{ id: "GHSA-aaaa-bbbb-cccc" }];
    writeFileSync(payloadPath, gzipSync(JSON.stringify(payload)));
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt })).toThrow(/hashes to .* not /);
  });

  it("refuses a payload without the execution receipt or with a foreign inventory", () => {
    const { manifestPath, manifest, capturedAt } = fixture();
    const payloadPath = join(dirname(manifestPath), manifest.file);
    const original = JSON.parse(gunzipSync(readFileSync(payloadPath)).toString("utf8")) as Record<string, unknown>;
    const rewrite = (payload: Record<string, unknown>): void => {
      const bytes = gzipSync(JSON.stringify(payload));
      writeFileSync(payloadPath, bytes);
      writeFileSync(manifestPath, JSON.stringify({ ...manifest, sha256: createHash("sha256").update(bytes).digest("hex") }));
    };
    rewrite({ ...original, execution: undefined });
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt })).toThrow(/lacks result, assessment or execution receipt/);
    rewrite({ ...original, execution: { ...(original.execution as OsvExecutionReceipt), inventorySha256: "f".repeat(64) } });
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt })).toThrow(/belongs to another inventory/);
  });

  it("refuses missing files and malformed manifests", () => {
    const { manifestPath, manifest, capturedAt } = fixture();
    expect(() => loadDryRunAdvisorySnapshot(join(dirname(manifestPath), "absent.json"))).toThrow(/manifest is missing/);
    rmSync(join(dirname(manifestPath), manifest.file));
    expect(() => loadDryRunAdvisorySnapshot(manifestPath, { now: capturedAt })).toThrow(/payload is missing/);
    expect(() => parseDryRunAdvisorySnapshotManifest({ ...manifest, schema: 2 })).toThrow(/unsupported or incomplete schema/);
    expect(() => parseDryRunAdvisorySnapshotManifest({ ...manifest, file: "../elsewhere.gz" })).toThrow(/beside its manifest/);
    expect(() => parseDryRunAdvisorySnapshotManifest({ ...manifest, sha256: "nope" })).toThrow(/invalid digest/);
    expect(() => parseDryRunAdvisorySnapshotManifest({ ...manifest, subject: { target: "x" } })).toThrow(/subject has an invalid inventorySha256/);
  });

  it("names every delivered row the live database would change", () => {
    const before: Finding = { id: "DEP-OSV-GHSA-1", title: "a", evidence: "e", severity: "High", confidence: "Confirmed", category: "Security", taxonomy: "M1", location: "l", status: "Open", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 };
    const raw: OsvScanResult = { results: [] };
    const equal = compareCorpusAdvisoryState({ liveRaw: raw, snapshotRaw: raw, liveFindings: [before], snapshotFindings: [before] });
    expect(describeDryRunAdvisoryDrift(equal)).toMatch(/equals the committed snapshot/);
    const moved = compareCorpusAdvisoryState({ liveRaw: raw, snapshotRaw: raw, liveFindings: [{ ...before, title: "b" }, { ...before, id: "DEP-OSV-GHSA-2" }], snapshotFindings: [before] });
    expect(moved.status).toBe("finding-change");
    expect(describeDryRunAdvisoryDrift(moved)).toMatch(/1 added \(DEP-OSV-GHSA-2\); 0 removed \(none\); 1 changed \(DEP-OSV-GHSA-1 \[title\]\)/);
  });
});

describe("committed calibration dry-run advisory snapshot", () => {
  it("is where dry-run.ts looks for it", () => {
    expect(committedDryRunAdvisorySnapshotPath()).toBe(resolve(import.meta.dirname, "..", CALIBRATION_DRY_RUN_OSV_SNAPSHOT));
  });

  // A lockfile edit under targets/calibration without a recapture would make the dry-run refuse the
  // snapshot at scan time; this catches it in the light suite, with the historical clock so the
  // integrity check does not depend on today's date (expiry is enforced where artifacts are built).
  it("validates, carries a completed execution receipt, and still describes the calibration lockfile population", () => {
    const manifestPath = committedDryRunAdvisorySnapshotPath();
    const manifest = parseDryRunAdvisorySnapshotManifest(JSON.parse(readFileSync(manifestPath, "utf8")));
    const loaded = loadDryRunAdvisorySnapshot(manifestPath, { now: new Date(manifest.capturedAt) });
    expect(manifest.subject.target).toBe("targets/calibration");
    expect(loaded.execution.inputs.some((input) => input.status === "failed")).toBe(false);
    expect(loaded.execution.inputs.filter((input) => input.status === "completed").length).toBeGreaterThan(0);
    const target = resolve(import.meta.dirname, "../targets/calibration");
    const context = new MechanicalScanContext(target);
    try {
      expect(inventoryOsvInputs(target, context.paths).sha256).toBe(manifest.subject.inventorySha256);
    } finally {
      context.dispose();
    }
  });
});
