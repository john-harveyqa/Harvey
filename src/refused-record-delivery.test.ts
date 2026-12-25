// GitLab #3479, #3486: a record the orchestrator refuses is named on the module's row, in every delivered document, without
// any folder of the operator's machine: the folder the record was made for can name another client. The paths go to the
// operator's console. Every module's real probe runs, with its child processes answering nothing.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { buildPassArtifact, writeNotAssessedRecord, writePassArtifact } from "./audit-pass-artifact.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { renderReport } from "../report-template/render.mjs";

const MARKER = "zqoperator";
const NOW = Date.parse("2026-12-24T12:00:00.000Z");
const AT = new Date(NOW).toISOString();
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-24", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

const dirs: string[] = [];
const scratch = (prefix: string): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), prefix))); dirs.push(d); return d; };

let console_: string[] = [];
beforeEach(() => {
  console_ = [];
  vi.spyOn(console, "error").mockImplementation((line: unknown) => { console_.push(String(line)); });
});
afterEach(() => {
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function folders(): { target: string; artifacts: string; other: string } {
  // The audited folder carries no marker: run-audit's own rewriting of it happens after runAudit, outside this test.
  const target = scratch("audited-");
  writeFileSync(join(target, "package.json"), JSON.stringify({ dependencies: { next: "14.0.0" } }));
  mkdirSync(join(target, "app"));
  writeFileSync(join(target, "app", "page.tsx"), "export default function Page() { return null; }\n");
  return { target, artifacts: scratch(`${MARKER}-artifacts-`), other: scratch(`${MARKER}-other-client-`) };
}

const record = (artifacts: string, module: AuditModule, target: string, generatedAt = AT): void => {
  writePassArtifact(artifacts, { ...buildPassArtifact({ module, target, pass: "dynamic", generatedAt: AT, ...(module === "M3" ? { rankedCount: 1 } : {}) }), generatedAt });
};
const notAssessed = (artifacts: string, target: string): void => {
  writeNotAssessedRecord(artifacts, { module: "M2", target, generatedAt: AT, reason: "the app did not build", provenance: "MEASURED", falsifier: "npm run build" });
};

// M1's row names a refused pass only once its mechanical scan has said which source it admitted.
const population = { files: 1, pathsSha256: "a".repeat(64) };
const M1_REPORT = JSON.stringify({ m1SourcePopulation: { schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1", admitted: population, productJsTs: population, provenance: "test input", falsifier: "rerun quick-scan" } });
const exec: RunContext["exec"] = async (_command, argv) => {
  if (argv.includes("quick-scan")) writeFileSync(argv[argv.indexOf("--out") + 1]!, M1_REPORT);
  return { ok: true, output: "" };
};

const readRecordFile = (path: string): unknown => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined);

// Returns each module's coverage rows as the client reads them, after checking no delivered document holds the marker.
async function deliver(target: string, artifacts: string, modules: readonly AuditModule[] = AUDIT_MODULES, over: Partial<RunContext> = {}, saysRejected = true): Promise<(module: AuditModule) => string> {
  const ctx: RunContext = {
    targetDir: target,
    env: { connected: false, dynamic: false, llm: false },
    exec,
    exists: existsSync,
    now: NOW,
    artifactsDir: artifacts,
    readArtifact: readRecordFile,
    ...over,
  };
  const runners = AUDIT_RUNNERS.map((runner) => (modules.includes(runner.module) ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stood in" }) }));
  const result = await runAudit(runners, ctx);
  const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta);
  const htmlPath = join(scratch("report-"), "report.html");
  await renderReport(document, { htmlPath });
  const delivered = {
    findings: JSON.stringify(document.findings),
    coverage: JSON.stringify(document.coverage),
    sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
    html: readFileSync(htmlPath, "utf8"),
  };
  for (const [name, text] of Object.entries(delivered)) {
    const at = text.indexOf(MARKER);
    expect(at < 0 ? undefined : `${name}: …${text.slice(Math.max(0, at - 200), at + 100)}…`).toBeUndefined();
  }
  return (module) => {
    const rows = document.coverage!.filter((row) => row.module === module).map((row) => `${row.detail ?? ""} ${row.reason ?? ""}`).join(" ");
    if (saysRejected) expect(delivered.html).toContain("was found but rejected");
    return rows;
  };
}

describe("a refused record is named on its row without any folder (GitLab #3479)", () => {
  it("one recorded for another folder, on every module at once", async () => {
    const { target, artifacts, other } = folders();
    for (const module of AUDIT_MODULES) record(artifacts, module, other);
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) expect(row(module)).toContain(`A pass artifact was found but rejected: pass artifact for ${module} covers a different folder from the audited one`);
    const told = console_.join("\n");
    for (const module of AUDIT_MODULES) expect(told).toContain(join(artifacts, `${module}.pass.json`));
    expect(told).toContain(other);
    expect(told).toContain("record it again");
  });

  it.each([
    ["no timestamp", "not a date", "has no valid generatedAt timestamp"],
    ["a stale date with a path beside it", `1 January 2020 (/srv/${MARKER}-other-client)`, "is stale (generated 2020-"],
    ["a future date with a path beside it", `1 January 2031 (/srv/${MARKER}-other-client)`, "is future-dated (generated 203"],
  ])("one with %s", async (_name, generatedAt, said) => {
    const { target, artifacts } = folders();
    record(artifacts, "M5", target, generatedAt);
    expect((await deliver(target, artifacts, ["M5"]))("M5")).toContain(`pass artifact for M5 ${said}`);
  });
});

describe("a refused M2 not-assessed record is named on the M2 row (GitLab #3486)", () => {
  const rejected = "A not-assessed record was found but rejected: not-assessed record for M2 ";

  it("with no pass recorded", async () => {
    const { target, artifacts, other } = folders();
    notAssessed(artifacts, other);
    expect((await deliver(target, artifacts, ["M2"]))("M2")).toContain(`${rejected}covers a different folder from the audited one`);
    expect(console_.join("\n")).toContain(join(artifacts, "M2.not-assessed.json"));
  });

  it("beside a fresh pass", async () => {
    const { target, artifacts, other } = folders();
    record(artifacts, "M2", target);
    notAssessed(artifacts, other);
    expect((await deliver(target, artifacts, ["M2"]))("M2")).toContain(`${rejected}covers a different folder from the audited one`);
  });

  it("beside a refused pass, both", async () => {
    const { target, artifacts, other } = folders();
    record(artifacts, "M2", other);
    notAssessed(artifacts, other);
    const row = (await deliver(target, artifacts, ["M2"]))("M2");
    expect(row).toContain("A pass artifact was found but rejected: pass artifact for M2 covers a different folder");
    expect(row).toContain(`${rejected}covers a different folder from the audited one`);
  });
});

// GitLab #3527: a record file that fails to open or to parse is refused on its row. Before, the module failed with the
// parser's or the filesystem's own words, which quote the file and its folder.
describe("a record file that cannot be read or parsed is refused like any other (GitLab #3527)", () => {
  // The parser quotes what it choked on, so the marker is what it chokes on.
  const unparsable = `{"t": ${MARKER}}`;
  const unreadable = (module: AuditModule): string => `pass artifact for ${module} could not be read or is not valid JSON — cannot derive ${module} ran`;
  // A test run as root reads a mode-000 file, so the permission error is raised by the reader itself, in Node's own wording.
  const denied = (name: string): Partial<RunContext> => ({
    readArtifact: (path) => {
      if (path.endsWith(name)) throw new Error(`EACCES: permission denied, open '${path}'`);
      return readRecordFile(path);
    },
  });

  it("an unparsable file and a folder in the record's place, on every module at once", async () => {
    const { target, artifacts } = folders();
    AUDIT_MODULES.forEach((module, i) => {
      const path = join(artifacts, `${module}.pass.json`);
      if (i % 2) mkdirSync(path);
      else writeFileSync(path, unparsable);
    });
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) {
      expect(row(module)).toContain(`A pass artifact was found but rejected: ${unreadable(module)}`);
      expect(row(module)).not.toContain("runner failed");
      expect(console_.join("\n")).toContain(`Refused the pass artifact at ${join(artifacts, `${module}.pass.json`)}: `);
    }
  });

  it("a file the reader is not permitted to open", async () => {
    const { target, artifacts } = folders();
    record(artifacts, "M5", target);
    const row = await deliver(target, artifacts, ["M5"], denied("M5.pass.json"));
    expect(row("M5")).toContain(unreadable("M5"));
    expect(row("M5")).not.toContain("EACCES");
  });

  it.each([
    ["is not JSON", (path: string) => writeFileSync(path, unparsable)],
    ["is a folder", (path: string) => mkdirSync(path)],
  ])("keeps a fresh M2 pass beside a not-assessed record that %s", async (_name, make) => {
    const { target, artifacts } = folders();
    record(artifacts, "M2", target);
    make(join(artifacts, "M2.not-assessed.json"));
    const row = (await deliver(target, artifacts, ["M2"]))("M2");
    expect(row).toContain("pnpm exec tsx src/cli/pentest.ts (dynamic) + dynamic pass");
    expect(row).toContain("A not-assessed record was found but rejected: not-assessed record for M2 could not be read or is not valid JSON");
    expect(row).not.toContain("runner failed");
  });
});

describe("M1 and M6 name a refused pass on every return (GitLab #3514)", () => {
  const rejected = (module: AuditModule): string => `A pass artifact was found but rejected: pass artifact for ${module} covers a different folder from the audited one`;
  const quickScan = (ok: boolean, report?: string): Partial<RunContext> => ({
    exec: async (_command, argv) => {
      if (report !== undefined && argv.includes("quick-scan")) writeFileSync(argv[argv.indexOf("--out") + 1]!, report);
      return { ok, output: "" };
    },
  });

  it.each([
    ["quick-scan fails", quickScan(false), "pnpm quick-scan"],
    ["quick-scan gives no source-population receipt", quickScan(true), "no valid mechanical source-population receipt"],
    ["quick-scan admits no application source file", quickScan(true, M1_REPORT.replaceAll('"files":1', '"files":0').replaceAll(population.pathsSha256, createHash("sha256").update("[]").digest("hex"))), "admitted 0 application source files"],
  ])("M1 when %s", async (_name, over, said) => {
    const { target, artifacts, other } = folders();
    record(artifacts, "M1", other);
    const row = (await deliver(target, artifacts, ["M1"], over))("M1");
    expect(row).toContain(said);
    expect(row).toContain(rejected("M1"));
  });

  it("M6 when simplify-scan is blocked and the indicator layer could not scan either", async () => {
    const { target, artifacts, other } = folders();
    record(artifacts, "M6", other);
    const row = (await deliver(target, artifacts, ["M6"], { ...quickScan(false), env: { connected: false, dynamic: false, llm: true } }))("M6");
    expect(row).toContain("simplify-scan blocked and the free indicator layer could not scan either");
    expect(row).toContain(rejected("M6"));
  });
});

describe("a stored timestamp is printed normalised, never as written (GitLab #2139)", () => {
  const trailing = `1 December 2026 12:00:00 GMT (/srv/${MARKER}-other-client)`;
  const older = (artifacts: string, module: AuditModule, target: string, generatedAt: string): void => {
    writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ module, target, pass: "dynamic", generatedAt: AT, priorPasses: [{ module, target, pass: "semantic", generatedAt, findings: [] }] }));
  };

  it.each([
    ["stale", `1 January 2020 (/srv/${MARKER}-other-client)`, "semantic pass (2020-01-01T"],
    ["not a date", `/srv/${MARKER}-other-client`, "semantic pass (no valid timestamp) [invalid timestamp]"],
  ])("an older pass in a slot that is %s, on M2 and M5", async (_name, generatedAt, said) => {
    const { target, artifacts } = folders();
    older(artifacts, "M2", target, generatedAt);
    older(artifacts, "M5", target, generatedAt);
    const row = await deliver(target, artifacts, ["M2", "M5"], {}, false);
    expect(row("M2")).toContain(said);
    expect(row("M5")).toContain(said);
  });

  it("both timestamps where a newer not-assessed record outranks a pass", async () => {
    const { target, artifacts } = folders();
    record(artifacts, "M2", target, trailing);
    notAssessed(artifacts, target);
    const row = (await deliver(target, artifacts, ["M2"], {}, false))("M2");
    expect(row).toContain("A fresh M2 pass recorded 2026-12-01T12:00:00.000Z was NOT used");
    expect(row).toContain(`generated ${AT}, is newer`);
  });

  it("the date an M6 verdict was recorded", async () => {
    const { target, artifacts } = folders();
    record(artifacts, "M6", target, trailing);
    expect((await deliver(target, artifacts, ["M6"], {}, false))("M6")).toContain("dynamic pass (2026-12-01T12:00:00.000Z)");
  });
});
