// GitLab #3479, #3486: a record the orchestrator refuses is named on the module's row, in every delivered document, without
// any folder of the operator's machine: the folder the record was made for can name another client. The paths go to the
// operator's console. Every module's real probe runs, with its child processes answering nothing.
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

// Returns each module's coverage rows as the client reads them, after checking no delivered document holds the marker.
async function deliver(target: string, artifacts: string, modules: readonly AuditModule[] = AUDIT_MODULES): Promise<(module: AuditModule) => string> {
  const ctx: RunContext = {
    targetDir: target,
    env: { connected: false, dynamic: false, llm: false },
    exec,
    exists: existsSync,
    now: NOW,
    artifactsDir: artifacts,
    readArtifact: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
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
    expect(delivered.html).toContain("was found but rejected");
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
