import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runMechanicalScanDetailed } from "./mechanical.js";
import type { Finding } from "../findings.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { MECHANICAL_PHASES, type MechanicalPhaseCacheOptions } from "./mechanical-phase-cache.js";
import { REGISTRY_PACKS } from "./semgrep.js";
import { WITHHELD_LINE } from "./source-excerpt.js";
import { toSarif } from "../sarif.js";
import { diffAgainstBaseline } from "../audit-diff.js";

const binary = vi.hoisted(() => ({ unavailable: false, calls: 0, tracked: undefined as string[] | undefined, respond: undefined as ((args: string[]) => string | undefined) | undefined }));
vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFileSync: vi.fn((file: string, args: string[], options?: { cwd?: string }) => {
    // src/client-git.ts first checks the git it will start (its version, and the override channel read back), once per
    // process, then lists the keys the checkout's configuration names (none here) before each command (GitLab #2348).
    // Answered whatever `binary.tracked` is: the launcher keeps its first answer for the rest of the file.
    if (file === "git" && args[0] === "version") return "git version 2.54.0\n";
    if (file === "git" && args.includes("core.hooksPath")) return "/dev/null\n";
    if (file === "git" && args.includes("config")) return "";
    if (file === "git" && binary.tracked) {
      // GitLab #3763: the launcher first asks where the repository is kept, and reads its list only from the folder's own.
      const root = options!.cwd!;
      if (args.includes("--absolute-git-dir")) return `${root}\n${root}\nfalse\nfalse\n${root}\n`;
      if (args.includes("--show-toplevel")) return `${root}\n`;
      if (args.includes("count-objects")) return "count: 0\n";
      if (args.includes("rev-parse")) return "true\n";
      if (args.includes("ls-files")) return binary.tracked.join("\0");
    }
    // The shape a real launch of a missing binary throws (GitLab #2439 reads the syscall to tell it from another ENOENT).
    if (file !== "semgrep" || binary.unavailable) throw Object.assign(new Error("offline fixture"), { code: "ENOENT", syscall: `spawnSync ${file}`, path: file });
    if (args.includes("--version")) return "1.173.0";
    binary.calls += 1;
    return binary.respond?.(args) ?? JSON.stringify({ version: "1.173.0", results: [], errors: [], skipped_rules: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } });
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
  binary.respond = undefined;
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

  // GitLab #1373: one target-path identity contract from admission through phase evidence and the
  // client export. A literal backslash is a filename byte, distinct from the "/" separator.
  it.skipIf(sep !== "/")("scans a literal POSIX backslash filename end to end and discloses a refused path instead of refusing the scan", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-mechanical-admitted-backslash-"));
    temporary.push(root);
    mkdirSync(join(root, "src", "nested"), { recursive: true });
    mkdirSync(join(root, "src", "literal"));
    const backslash = "src/literal\\name.ts";
    const lookalike = "src/literal/name.ts";
    const nested = "src/nested/ok.ts";
    const refused = "src/bad\nname.ts";
    const escape = "export function read(value: unknown) { return (value as any).field; }\n";
    for (const path of [backslash, lookalike, nested, refused]) writeFileSync(join(root, path), escape);
    binary.tracked = [backslash, lookalike, nested, refused];

    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true });

    const admitted = [backslash, lookalike, nested];
    expect(scan.sourcePopulation.admitted).toEqual({ files: admitted.length, pathsSha256: pathDigest(admitted) });
    const units = (detector: string) => scan.phases.flatMap((phase) => phase.producers ?? [])
      .filter((producer) => producer.detector === detector)
      .flatMap((producer) => producer.examinedUnitIdentities);
    expect(units("secrets-history-bundle").map((unit) => unit.identity)).toEqual(expect.arrayContaining(admitted));
    expect(units("secrets-history-bundle").map((unit) => unit.identity)).not.toContain(refused);
    expect(units("path-identity-coverage")).toEqual([{ producer: "path-identity-coverage", kind: "encoded-target-path", identity: "src/bad%0Aname.ts" }]);

    // Findings from the assessable paths survive, each under its own identity.
    const locations = scan.findings.map((finding) => finding.location);
    for (const path of [backslash, lookalike, nested]) expect(locations.some((location) => location.startsWith(`${path}:`)), path).toBe(true);
    expect(locations.some((location) => location.includes("bad\nname"))).toBe(false);
    const disclosure = scan.findings.filter((finding) => finding.id === "M1-PATH-00");
    expect(disclosure).toHaveLength(1);
    expect(disclosure[0]!.evidence).toContain("src/bad%0Aname.ts (contains a control character)");

    const sarif = toSarif(scan.findings, { coverage: [] }, { baseUri: root }) as { runs: { results: { ruleId: string; partialFingerprints: Record<string, string>; locations?: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] };
    const uris = new Set(sarif.runs[0]!.results.flatMap((result) => result.locations ?? []).map((location) => location.physicalLocation.artifactLocation.uri));
    expect(uris).toContain("src/literal%5Cname.ts");
    expect(uris).toContain("src/literal/name.ts");
    expect(uris).toContain("src/nested/ok.ts");

    // GitLab #1471: the same finding in the two files is two identities in the export (version 2 gave them one).
    const at = (uri: string) => sarif.runs[0]!.results.filter((result) => result.locations?.[0]?.physicalLocation.artifactLocation.uri === uri);
    const literalResults = at("src/literal%5Cname.ts");
    expect(literalResults.length).toBeGreaterThan(0);
    for (const literal of literalResults) {
      const twins = at("src/literal/name.ts").filter((result) => result.ruleId === literal.ruleId);
      expect(twins.length, literal.ruleId).toBeGreaterThan(0);
      for (const twin of twins) expect(twin.partialFingerprints["harveySemanticIdentity/v3"], literal.ruleId).not.toBe(literal.partialFingerprints["harveySemanticIdentity/v3"]);
    }
    const literalFinding = scan.findings.find((finding) => finding.location.startsWith(`${backslash}:`))!;
    const lookalikeFinding = scan.findings.find((finding) => finding.location.startsWith(`${lookalike}:`) && finding.taxonomy === literalFinding.taxonomy)!;
    const compared = diffAgainstBaseline([lookalikeFinding], [literalFinding], { root });
    expect(compared.counts.persistent).toBe(0);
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

// GitLab #2153: a registry pack's taint rule is traced only when the Semgrep engine hands the materialized pack files to
// annotateSemgrepResults; dropping them left every unit test green (semgrep-evidence.test.ts calls the helper directly).
// Through the shipping engine, with Semgrep's binary I/O replaced: the scan reports one match of a registry taint rule,
// and the trace run prints its dataflow text only for a config that holds that rule.
describe("a registry taint rule's trace reaches the finding through the Semgrep engine (GitLab #2153)", () => {
  const RULE = "javascript.fixture.registry-taint";
  const APP = "export function h(req: any, db: any) {\n  const id = req.query.id;\n  const q = \"select * from t where id=\" + id;\n  return db.query(q);\n}\n";
  const TRACE = [
    "    src/app.ts",
    `    ❯❱ ${RULE}`,
    "          ❰❰ Blocking ❱❱",
    "          Untrusted input reaches a query.",
    "",
    "            4┆ return db.query(q);",
    "",
    "",
    "          Taint comes from:",
    "",
    "            2┆ const id = req.query.id;",
    "",
    "",
    "                This is how taint reaches the sink:",
    "",
    "            4┆ return db.query(q);",
    "",
  ].join("\n");

  it("carries the registry rule's trace onto its finding", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-registry-trace-"));
    temporary.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "app.ts"), APP);
    const files = REGISTRY_PACKS.map((_pack, ordinal) => {
      const path = join(root, `registry-${ordinal}.yml`);
      writeFileSync(path, ordinal === 0
        ? `rules:\n  - id: ${RULE}\n    mode: taint\n    message: Untrusted input reaches a query.\n    severity: ERROR\n    languages: [typescript]\n    pattern-sources: [{ pattern: req.query.$X }]\n    pattern-sinks: [{ pattern: $DB.query(...) }]\n`
        : `rules:\n  - id: fixture-${ordinal}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n`);
      return path;
    });
    const traceRuns: string[][] = [];
    // Whether a `--config` this command names holds the registry rule (a family runs a config of its own rules).
    const holdsRule = (args: string[]): boolean => args.some((arg, i) => {
      if (args[i - 1] !== "--config") return false;
      try {
        return readFileSync(arg, "utf8").includes(`id: ${RULE}`);
      } catch {
        return false;
      }
    });
    binary.respond = (args) => {
      if (args.includes("--dataflow-traces")) {
        traceRuns.push(args);
        return holdsRule(args) ? TRACE : "";
      }
      if (!holdsRule(args)) return undefined;
      // The scan copy Semgrep is pointed at is its last argument.
      const app = join(args.at(-1)!, "src", "app.ts");
      const result = { check_id: RULE, path: app, start: { line: 4, col: 3, offset: 0 }, end: { line: 4, col: 21, offset: 0 }, extra: { message: "Untrusted input reaches a query.", severity: "ERROR", metadata: {}, lines: "  return db.query(q);" } };
      return JSON.stringify({ version: "1.173.0", results: [result], errors: [], skipped_rules: [], paths: { scanned: [app], skipped: [] }, time: { rules: [RULE], fixpoint_timeouts: [] } });
    };
    const cache: MechanicalPhaseCacheOptions = {
      dir: join(root, "cache"), mode: "off", targetRevision: "registry-trace", targetTree: "registry-trace",
      implementation: Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, "registry-trace-fixture"])),
      externalInputs: {}, materializedInputs: { semgrep: files },
    };
    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    const finding = scan.findings.find((entry) => entry.location.startsWith("src/app.ts:4") && entry.taxonomy.includes("registry-taint"));
    expect(finding, JSON.stringify(scan.findings.filter((entry) => entry.id.startsWith("SEM")).map((entry) => [entry.id, entry.location]))).toBeDefined();
    expect(traceRuns).toHaveLength(1);
    expect(finding!.taintTrace).toEqual({ source: { line: 2, text: "const id = req.query.id;" }, intermediates: [], sink: { line: 4, text: "return db.query(q);" } });
  });
});

// GitLab #3037: a registry pack run in the shared monolithic command keeps, in its own receipt, only the paths of its own
// results, so an unresolved-selection pack that found nothing has no scanned path there. The class of its notice reads the
// shared command's own scanned count, which runSemgrep returns and this engine passes on.
describe("the class of an unresolved Semgrep pack's notice through the engine (GitLab #3037)", () => {
  const unresolvedPacks = (shared: boolean) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-unresolved-pack-class-"));
    temporary.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "app.ts"), "export const authored = true;\n");
    const files = REGISTRY_PACKS.map((_pack, ordinal) => {
      const path = join(root, `registry-${ordinal}.yml`);
      // p/owasp-top-ten and p/security-audit run in the shared command; the second rule names a language the selection policy lacks.
      const extra = ordinal === 3 || ordinal === 5 ? "  - id: fixture-unresolved-" + ordinal + "\n    message: fixture\n    severity: WARNING\n    languages: [fixture-unresolved-language]\n    pattern: $X\n" : "";
      writeFileSync(path, `rules:\n  - id: fixture-${ordinal}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n${extra}`);
      return path;
    });
    const cache: MechanicalPhaseCacheOptions = {
      dir: join(root, "cache"), mode: "off", targetRevision: "unresolved-pack", targetTree: "unresolved-pack",
      implementation: Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, "unresolved-pack-fixture"])),
      externalInputs: {}, materializedInputs: { semgrep: files },
    };
    // Every rule loads; the command scans the one source file and finds nothing, or scans nothing.
    binary.respond = (args) => {
      if (args[0] === "scan" && args.includes("--strict")) return undefined;
      const loaded = args.flatMap((arg, index) => (arg === "--config" ? [...readFileSync(args[index + 1]!, "utf8").matchAll(/^\s*-\s+id: (.+)$/gm)].map((match) => match[1]!) : []));
      return JSON.stringify({ version: "1.173.0", results: [], errors: [], skipped_rules: [], paths: { scanned: shared ? [join(args.at(-1)!, "src", "app.ts")] : [], skipped: [] }, time: { rules: loaded, fixpoint_timeouts: [] } });
    };
    return { root, cache };
  };
  const unresolvedRows = (findings: { id: string; coverageClass?: string }[]) => findings.filter((finding) => finding.id.startsWith("SEM-APPLICABILITY-UNRESOLVED-") && /OWASP-TOP-TEN|SECURITY-AUDIT/.test(finding.id));

  it("reads method-limit for packs whose rules loaded and whose shared command scanned a file and found nothing", async () => {
    const { root, cache } = unresolvedPacks(true);
    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    const rows = unresolvedRows(scan.findings);
    expect(rows).toHaveLength(2);
    expect(rows.map((row) => row.coverageClass)).toEqual(["method-limit", "method-limit"]);
  });

  it("reads core-not-run for the same packs when the shared command scanned nothing", async () => {
    const { root, cache } = unresolvedPacks(false);
    const scan = await runMechanicalScanDetailed({ dir: root, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    const rows = unresolvedRows(scan.findings);
    expect(rows).toHaveLength(2);
    expect(rows.map((row) => row.coverageClass)).toEqual(["core-not-run", "core-not-run"]);
  });
});

// GitLab #3147: two matches of one rule can start at one place and end on different lines. The engine annotates each result
// once, so the memo must tell them apart, or the longer match's last line is lost and the literal on it prints.
describe("a credential match's last line reaches the excerpt mask through the Semgrep engine", () => {
  const RULE = "harvey-node-secret-fallback";

  const wrapped = (ends: number[][]): { target: string; words: string[]; cache: MechanicalPhaseCacheOptions } => {
    const root = mkdtempSync(join(tmpdir(), "harvey-credential-end-"));
    temporary.push(root);
    const words = [1, 2].map((part) => `plain words ${createHash("sha256").update(`${root}${part}`).digest("hex").slice(0, 16)}`);
    // The cache and the rule files lie outside the target, so a later run reads the same tree.
    const target = join(root, "target");
    mkdirSync(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "generated", private: true }));
    writeFileSync(join(target, "app.ts"), ["export const one = 1;", "export const two = 2;", "", "export const a = process.env.JWT_SECRET ||", `  "${words[0]}" ||`, `  "${words[1]}";`, "export const z = 1;", ""].join("\n"));
    binary.respond = (args) => {
      const app = join(args.at(-1)!, "app.ts");
      if (!existsSync(app)) return undefined;
      // Every rule of the command loads and the file is scanned: the phase cache stores no partial outcome.
      const rules = args.flatMap((arg, i) => (args[i - 1] === "--config" && existsSync(arg) ? [...readFileSync(arg, "utf8").matchAll(/^\s*-\s+id: (.+)$/gm)].map((match) => match[1]!) : []));
      const results = (rules.includes(RULE) ? ends : []).map(([line, col]) => ({ check_id: RULE, path: app, start: { line: 4, col: 18, offset: 0 }, end: { line, col, offset: 0 }, extra: { message: "A hard-coded fallback.", severity: "ERROR", metadata: { cwe: ["CWE-798: Use of Hard-coded Credentials"] }, lines: "" } }));
      return JSON.stringify({ version: "1.173.0", results, errors: [], skipped_rules: [], paths: { scanned: [app], skipped: [] }, time: { rules, fixpoint_timeouts: [] } });
    };
    const files = REGISTRY_PACKS.map((_pack, ordinal) => {
      const path = join(root, `registry-${ordinal}.yml`);
      writeFileSync(path, `rules:\n  - id: fixture-${ordinal}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n`);
      return path;
    });
    const cache: MechanicalPhaseCacheOptions = {
      dir: join(root, "cache"), mode: "off", targetRevision: "credential-end", targetTree: "credential-end",
      implementation: Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, "credential-end-fixture"])),
      externalInputs: Object.fromEntries(MECHANICAL_PHASES.map((phase) => [phase, { fixture: "credential-end" }])),
      materializedInputs: { semgrep: files },
    };
    return { target, words, cache };
  };
  const expectWithheld = (findings: Finding[], words: string[]): void => {
    const rows = findings.filter((entry) => entry.taxonomy.endsWith(RULE));
    expect(rows).toHaveLength(2);
    expect(rows[0]!.sourceSnippet!.lines[2]).toContain("[withheld:");
    for (const value of words) expect(JSON.stringify(findings)).not.toContain(value);
    expect(findings.some((entry) => "credentialEndLine" in entry)).toBe(false);
  };

  // The engine sorts results by their text, in which the end column comes before the end line.
  it.each([["the longer match first", [[6, 2], [5, 9]]], ["the longer match last", [[5, 2], [6, 9]]]])("%s", async (_label, ends) => {
    const { target, words, cache } = wrapped(ends);
    const { findings } = await runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    expectWithheld(findings, words);
  });

  // GitLab #3695: the option line is read by a parse of its own, which must not end the scan.
  it("completes, withholds the match and discloses the file when it nests too deep to parse", async () => {
    const { target, cache } = wrapped([[6, 3]]);
    writeFileSync(join(target, "app.ts"), ["export const one = 1;", "export const two = 2;", "", "export const a = wrap({", "  fallback: true,", "});", `export const nested = ${"[".repeat(20_000)}1${"]".repeat(20_000)};`, ""].join("\n"));
    const { findings } = await runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, phaseCache: cache });
    const lines = findings.find((entry) => entry.taxonomy.endsWith(RULE))!.sourceSnippet!.lines;
    expect(lines.slice(2)).toEqual([WITHHELD_LINE, WITHHELD_LINE, WITHHELD_LINE]);
    expect(findings.find((entry) => entry.id === "MECH-DEEP-NESTING-00")?.evidence).toContain("app.ts");
  });

  it("withholds the literal on a phase cache miss, on a hit and in a forced-cold comparison", async () => {
    const { target, words, cache } = wrapped([[6, 2], [5, 9]]);
    const documents: Finding[][] = [];
    for (const [mode, status] of [["read-write", "miss"], ["read-write", "hit"], ["verify", "recomputed"]] as const) {
      const scan = await runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, skipBundleScan: true, phaseCache: { ...cache, mode } });
      expect(scan.phases.find((phase) => phase.phase === "semgrep")!.cache).toBe(status);
      expectWithheld(scan.findings, words);
      documents.push(scan.findings);
    }
    expect(documents[1]).toEqual(documents[0]);
    expect(documents[2]).toEqual(documents[0]);
  });
});
