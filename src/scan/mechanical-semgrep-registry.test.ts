import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runMechanicalScanDetailed } from "./mechanical.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { MECHANICAL_PHASES, type MechanicalPhaseCacheOptions } from "./mechanical-phase-cache.js";
import { REGISTRY_PACKS } from "./semgrep.js";

const binary = vi.hoisted(() => ({ unavailable: false, calls: 0, tracked: undefined as string[] | undefined }));
vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFileSync: vi.fn((file: string, args: string[]) => {
    if (file === "git" && binary.tracked) {
      if (args.includes("rev-parse")) return "true\n";
      if (args.includes("ls-files")) return binary.tracked.join("\0");
    }
    if (file !== "semgrep" || binary.unavailable) throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
    if (args.includes("--version")) return "1.173.0";
    binary.calls += 1;
    return JSON.stringify({ version: "1.173.0", results: [], errors: [], skipped_rules: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } });
  }),
}));
// The regression is in scope and receipt composition. Keep the actual Semgrep command,
// family selection, disclosure, registry, and phase consumers; replace only binary I/O.
vi.mock("./secrets.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./secrets.js")>(),
  scanSecrets: () => [],
}));

const temporary: string[] = [];
const pathDigest = (paths: string[]) => createHash("sha256").update(JSON.stringify([...paths].sort())).digest("hex");
afterEach(() => {
  binary.unavailable = false;
  binary.calls = 0;
  binary.tracked = undefined;
  temporary.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true }));
});

function excludedWorkspace(): { app: string; cache: MechanicalPhaseCacheOptions } {
  const root = mkdtempSync(join(tmpdir(), "harvey-empty-semgrep-registry-"));
  temporary.push(root);
  const app = join(root, "apps/web");
  mkdirSync(app, { recursive: true });
  writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
  writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "apps" } }));
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "generated", private: true }));
  writeFileSync(join(app, "generated.ts"), "export const generated = true;\n");
  const files = REGISTRY_PACKS.map((_pack, ordinal) => {
    const path = join(root, `registry-${ordinal}.yml`);
    // A synthetic selector outside the supported extension policy exercises unresolved
    // applicability independently of mutable registry-pack contents.
    const language = ordinal === 0 ? "fixture-unresolved-language" : "typescript";
    writeFileSync(path, `rules:\n  - id: fixture-${ordinal}\n    message: fixture\n    severity: WARNING\n    languages: [${language}]\n    pattern: $X\n`);
    return path;
  });
  return {
    app,
    cache: {
      dir: join(root, "cache"), mode: "read-write", targetRevision: "empty-workspace", targetTree: "empty-workspace",
      implementation: Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, "empty-workspace-fixture"])),
      externalInputs: {}, materializedInputs: { semgrep: files },
    },
  };
}

describe("zero-source mechanical phase delivery (#2241)", () => {
  it.each([false, true])("counts only the nested admitted regular file, tracked=%s", async (tracked) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-file-"));
    temporary.push(root);
    mkdirSync(join(root, "src", "empty"), { recursive: true });
    writeFileSync(join(root, "src", "app.ts"), "export const authored = true;\n");
    binary.tracked = tracked ? ["src/app.ts"] : undefined;

    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });
    expect(scan.context.filesPresent).toBeGreaterThan(1);
    expect(scan.sourcePopulation.admitted).toEqual({ files: 1, pathsSha256: pathDigest(["src/app.ts"]) });
    expect(scan.sourcePopulation.productJsTs).toEqual({ files: 1, pathsSha256: pathDigest(["src/app.ts"]) });
  });

  it("assigns no admitted file units to retained nested empty directories", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-empty-"));
    temporary.push(root);
    mkdirSync(join(root, "src", "empty"), { recursive: true });

    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });
    expect(scan.context.filesPresent).toBe(2);
    expect(scan.sourcePopulation.admitted).toEqual({ files: 0, pathsSha256: pathDigest([]) });
    expect(scan.sourcePopulation.productJsTs).toEqual({ files: 0, pathsSha256: pathDigest([]) });
  });

  it.each([false, true])("retains admitted file and directory aliases as distinct file paths, tracked=%s", async (tracked) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-aliases-"));
    temporary.push(root);
    mkdirSync(join(root, "src", "empty"), { recursive: true });
    writeFileSync(join(root, "src", "app.ts"), "export const authored = true;\n");
    writeFileSync(join(root, "data.bin"), Buffer.from([0, 1, 2]));
    symlinkSync("src/app.ts", join(root, "file-alias.ts"), "file");
    symlinkSync("src", join(root, "directory-alias"), "dir");
    symlinkSync("missing.ts", join(root, "dangling.ts"), "file");
    binary.tracked = tracked ? ["src/app.ts", "data.bin", "file-alias.ts", "directory-alias", "dangling.ts"] : undefined;

    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });
    const sourcePaths = ["directory-alias/app.ts", "file-alias.ts", "src/app.ts"];
    const admittedPaths = [...sourcePaths, "data.bin"];
    expect(scan.context.filesPresent).toBeGreaterThan(admittedPaths.length);
    expect(scan.sourcePopulation.admitted).toEqual({ files: admittedPaths.length, pathsSha256: pathDigest(admittedPaths) });
    expect(scan.sourcePopulation.productJsTs).toEqual({ files: sourcePaths.length, pathsSha256: pathDigest(sourcePaths) });
  });

  it("does not admit an untracked target through a tracked file alias", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-tracked-"));
    temporary.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "app.ts"), "export const authored = true;\n");
    writeFileSync(join(root, "untracked.ts"), "export const local = true;\n");
    symlinkSync("untracked.ts", join(root, "file-alias.ts"), "file");
    binary.tracked = ["src/app.ts", "file-alias.ts"];

    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });
    expect(scan.sourcePopulation.admitted).toEqual({ files: 1, pathsSha256: pathDigest(["src/app.ts"]) });
    expect(scan.sourcePopulation.productJsTs).toEqual({ files: 1, pathsSha256: pathDigest(["src/app.ts"]) });
  });

  it.skipIf(sep !== "/")("refuses a literal POSIX backslash before declaring a successful mechanical population", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-backslash-"));
    temporary.push(root);
    mkdirSync(join(root, "src"));
    const path = "src/literal\\name.ts";
    writeFileSync(join(root, path), "export const authored = true;\n");
    binary.tracked = [path];

    // Producer identities currently support canonical slash-separated paths only. Keep that
    // refusal explicit rather than weakening the global identity guard for this receipt fix.
    await expect(runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true }))
      .rejects.toThrow(/secrets-history: producer execution receipts are malformed: secrets-history-bundle: examined-unit identity \d+ is not a canonical target-relative path/);
  });

  it.each([false, true])("retains exact zero work through every phase when Semgrep unavailable=%s", async (unavailable) => {
    const { app, cache } = excludedWorkspace();
    binary.unavailable = unavailable;
    const scan = await runMechanicalScanDetailed({ dir: app, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    const emptyDigest = createHash("sha256").update("[]").digest("hex");
    expect(scan.sourcePopulation).toMatchObject({
      schema: 1,
      namespace: "mechanical-context/target-relative-posix-paths/v1",
      admitted: { files: 0, pathsSha256: emptyDigest },
      productJsTs: { files: 0, pathsSha256: emptyDigest },
    });
    expect(buildQuickScanReport(scan.findings, { m1SourcePopulation: scan.sourcePopulation })).toMatchObject({
      gradeScope: expect.stringContaining("NOT ASSESSED"),
      riskDisclosure: expect.stringContaining("No M1 hygiene grade was assigned"),
    });
    expect(buildQuickScanReport(scan.findings, { m1SourcePopulation: scan.sourcePopulation }).grade).toBeUndefined();
    expect(scan.phases.map((phase) => phase.phase).sort()).toEqual([...MECHANICAL_PHASES].sort());
    for (const name of ["secrets-history", "semgrep", "configuration", "structural-ast"]) {
      const phase = scan.phases.find((candidate) => candidate.phase === name)!;
      expect(phase, name).toMatchObject({ cache: "non-cacheable", scope: { unitsExamined: 0 } });
      expect(phase.scope.notAssessed, name).toMatchObject({
        reason: expect.stringContaining("no admitted input or producer-selected units"),
        provenance: expect.stringContaining("exact per-producer examined-unit identities"),
        falsifier: expect.stringContaining("Admit an applicable target input"),
      });
      expect(phase.producers?.every((producer) => producer.unitsExamined === 0 && producer.examinedUnitIdentities.length === 0), name).toBe(true);
    }
    const semgrep = scan.phases.find((phase) => phase.phase === "semgrep")!;
    expect(semgrep.producers).toHaveLength(1);
    expect(semgrep.producers![0]).toMatchObject({
      detector: "semgrep-and-companion-config", status: "not-assessed", unitsExamined: 0, examinedUnitIdentities: [],
      findings: semgrep.findings.length,
      notAssessed: { inventory: { broadUnits: 0, selectedUnits: 0, pathSetDigest: createHash("sha256").update("[]").digest("hex") } },
    });
    if (unavailable) {
      expect(semgrep.findings.some((finding) => finding.id === "SEM-00")).toBe(true);
      expect(scan.semgrepOutcome).toBeUndefined();
    } else {
      expect(binary.calls).toBeGreaterThan(0);
      expect(scan.semgrepOutcome?.status).toBe("partial");
      expect(scan.semgrepOutcome?.families.some((family) => family.status === "not-assessed"
        && family.applicabilityPopulation.resolution === "unresolved"
        && family.applicabilityPopulation.candidatePaths.length === 0)).toBe(true);
      expect(semgrep.findings.some((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-"))).toBe(true);
    }
    const dependency = scan.phases.find((phase) => phase.phase === "dependency-advisory")!;
    const units = dependency.producers!.flatMap((producer) => producer.examinedUnitIdentities);
    expect(units.some((unit) => unit.kind === "semantic-check")).toBe(true);
    expect(dependency.scope.unitsExamined).toBe(new Set(units.map(({ kind, identity }) => JSON.stringify([kind, identity]))).size);
    expect(dependency.scope.description).toContain("Exact producer-selected units by kind (semantic-check)");
    expect(existsSync(cache.dir)).toBe(false);
  });

  it.each([false, true])("binds product input to the owned context after tracked membership, empty=%s", async (empty) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-population-"));
    temporary.push(root);
    const inputs: Record<string, string> = {
      "package.json": JSON.stringify({ name: "population", private: true }),
      "next.config.js": "export default {};\n",
      "authored.ts": "export const authored = true;\n",
      "module.cts": "export const included = true;\n",
      "authored.test.ts": "export const test = true;\n",
      "worker.py": "def work():\n    return 1\n",
      "generated.min.js": "var machineGenerated=true;\n",
    };
    Object.entries(inputs).forEach(([path, content]) => writeFileSync(join(root, path), content));
    binary.tracked = empty ? [] : Object.keys(inputs);
    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });
    const digest = (paths: string[]) => createHash("sha256").update(JSON.stringify(paths.sort())).digest("hex");
    expect(scan.sourcePopulation).toMatchObject({
      admitted: { files: empty ? 0 : 7, pathsSha256: digest(empty ? [] : Object.keys(inputs)) },
      productJsTs: { files: empty ? 0 : 2, pathsSha256: digest(empty ? [] : ["authored.ts", "module.cts"]) },
      provenance: expect.stringContaining("Git-tracked membership"),
      falsifier: expect.stringContaining("Supply authored JS/TS product source"),
    });
    const report = buildQuickScanReport(scan.findings, { m1SourcePopulation: scan.sourcePopulation });
    expect(report.m1SourcePopulation).toEqual(scan.sourcePopulation);
    if (empty) {
      expect(report.grade).toBeUndefined();
      expect(report.score).toBeUndefined();
    } else {
      expect(report.grade).toBeDefined();
      expect(report.score).toBeDefined();
    }
  });
});
