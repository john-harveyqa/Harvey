// GitLab #3479, #3486: a record the orchestrator refuses is named on the module's row, in every delivered document, without
// any folder of the operator's machine: the folder the record was made for can name another client. The paths go to the
// operator's console. Every module's real probe runs, with its child processes answering nothing.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { buildPassArtifact, writeNotAssessedRecord, writePassArtifact } from "./audit-pass-artifact.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { type Finding, type ReportMeta, validateFindings } from "./findings.js";
import { runStorageProbe } from "./pentest/storage-probe.js";
import type { HttpClient } from "./pentest/types.js";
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
async function deliver(target: string, artifacts: string, modules: readonly AuditModule[] = AUDIT_MODULES, over: Partial<RunContext> = {}, says: string | false = "was found but rejected", alsoHidden: readonly string[] = []): Promise<(module: AuditModule) => string> {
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
  const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta, result.hotspots, result.dataMap, result.testQuality);
  // run-audit exports nothing from a document this rejects.
  expect(validateFindings(document).errors).toEqual([]);
  const htmlPath = join(scratch("report-"), "report.html");
  await renderReport(document, { htmlPath });
  const delivered = {
    findings: JSON.stringify(document.findings),
    coverage: JSON.stringify(document.coverage),
    sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
    html: readFileSync(htmlPath, "utf8"),
  };
  for (const [name, text] of Object.entries(delivered)) {
    for (const hidden of [MARKER, ...alsoHidden]) {
      const at = text.indexOf(hidden);
      expect(at < 0 ? undefined : `${name}: …${text.slice(Math.max(0, at - 200), at + 100)}…`).toBeUndefined();
    }
  }
  return (module) => {
    const rows = document.coverage!.filter((row) => row.module === module).map((row) => `${row.detail ?? ""} ${row.reason ?? ""}`).join(" ");
    if (says) expect(delivered.html).toContain(says);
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

describe("a record whose lists are the wrong shape is refused on its row (GitLab #3543)", () => {
  const shapes: Record<string, object> = {
    "a null finding": { findings: [null] },
    "findings that are not a list": { findings: 5 },
    "a finding that is a list": { findings: [[]] },
    "earlier passes that are not a list": { priorPasses: "semantic" },
    "a null earlier pass": { priorPasses: [null] },
    "an earlier pass with a null finding": { priorPasses: [{ pass: "live", generatedAt: AT, findings: [null] }] },
  };
  const write = (artifacts: string, module: AuditModule, target: string, shape: object): void =>
    writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ module, target, pass: "dynamic", generatedAt: AT, ...shape }));
  const malformed = (module: AuditModule): string => `pass artifact for ${module} is malformed: its findings or earlier passes are not a list of objects`;

  it("every module at once, each shape in turn, and the run completes", async () => {
    const { target, artifacts } = folders();
    const all = Object.values(shapes);
    AUDIT_MODULES.forEach((module, i) => write(artifacts, module, target, all[i % all.length]!));
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) {
      expect(row(module)).toContain(`A pass artifact was found but rejected: ${malformed(module)}`);
      expect(row(module)).not.toContain("runner failed");
    }
  });

  it.each(Object.entries(shapes))("%s", async (_name, shape) => {
    const { target, artifacts } = folders();
    write(artifacts, "M9", target, shape);
    expect((await deliver(target, artifacts, ["M9"]))("M9")).toContain(malformed("M9"));
  });

  it("the recorder refuses to add a pass to such a record, which would have the new one refused too", () => {
    const { target, artifacts } = folders();
    write(artifacts, "M9", target, { findings: [null] });
    expect(() => record(artifacts, "M9", target)).toThrow("findings or earlier passes that are not a list of objects");
    expect(readFileSync(join(artifacts, "M9.pass.json"), "utf8")).toContain("[null]");
  });
});

// GitLab #3544: a record behind a broken link or a denied lookup is named, unlike a missing one.
describe("a record path that cannot be examined is named on its row (GitLab #3544)", () => {
  const link = "is a link that could not be followed to a file";

  it.each([
    ["to itself", (path: string) => symlinkSync(path, path)],
    ["to a file that is not there", (path: string) => symlinkSync(`${path}.gone`, path)],
  ])("a link %s, on every module at once", async (_name, make) => {
    const { target, artifacts } = folders();
    for (const module of AUDIT_MODULES) make(join(artifacts, `${module}.pass.json`));
    make(join(artifacts, "M2.not-assessed.json"));
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) expect(row(module)).toContain(`A pass artifact was found but rejected: pass artifact for ${module} ${link}`);
    expect(row("M2")).toContain(`A not-assessed record was found but rejected: not-assessed record for M2 ${link}`);
    expect(console_.join("\n")).toContain(join(artifacts, "M5.pass.json"));
  });

  // A test run as root searches a mode-000 folder, so a file in the folder's place raises the lookup error.
  it("an artifacts path that cannot be searched says it is not known whether a record is there", async () => {
    const { target, artifacts } = folders();
    const blocked = join(artifacts, "not-a-folder");
    writeFileSync(blocked, "");
    const row = await deliver(target, blocked, AUDIT_MODULES, {}, "its path could not be examined");
    for (const module of AUDIT_MODULES) {
      expect(row(module)).toContain(`Whether a pass artifact for ${module} was recorded is not known: its path could not be examined`);
      expect(row(module)).not.toContain("found but rejected");
    }
    expect(console_.join("\n")).toContain("Error code: ENOTDIR.");
  });

  it("says nothing where there is no record", async () => {
    const { target, artifacts } = folders();
    const row = await deliver(target, join(artifacts, "never-made"), AUDIT_MODULES, {}, false);
    for (const module of AUDIT_MODULES) expect(row(module)).not.toMatch(/found but rejected|is not known: its path/);
  });
});

describe("a fresh pass a row does not use is named there with why (GitLab #3544)", () => {
  // The title carries the marker, so `deliver` also checks that no document holds the finding the row calls absent.
  const TITLE = `${MARKER} recorded semantic defect`;
  const finding: Finding = { id: "SEM-REC-1", title: TITLE, severity: "High", confidence: "Likely", category: "Auth", taxonomy: "M1 — Test", location: "app/page.tsx:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 };
  const semantic = (artifacts: string, target: string): void => {
    writePassArtifact(artifacts, buildPassArtifact({ module: "M1", target, pass: "semantic", generatedAt: AT, findings: [finding] }));
  };
  const none = createHash("sha256").update("[]").digest("hex");
  const scan = (ok: boolean, report?: string): Partial<RunContext> => ({
    exec: async (_command, argv) => {
      if (report !== undefined && argv.includes("quick-scan")) writeFileSync(argv[argv.indexOf("--out") + 1]!, report);
      return { ok, output: "" };
    },
  });

  it.each([
    ["quick-scan fails", scan(false), "pnpm quick-scan"],
    ["quick-scan gives no source-population receipt", scan(true), "no valid mechanical source-population receipt"],
    ["quick-scan admits no application source file", scan(true, M1_REPORT.replaceAll('"files":1', '"files":0').replaceAll(population.pathsSha256, none)), "admitted 0 application source files"],
  ])("M1 when %s", async (_name, over, said) => {
    const { target, artifacts } = folders();
    semantic(artifacts, target);
    const row = (await deliver(target, artifacts, ["M1"], over, "was found and NOT used"))("M1");
    expect(row).toContain(said);
    expect(row).toContain(`A fresh recorded pass was found and NOT used: semantic pass (${AT}). The 1 finding(s) recorded there are not in this report, because this run did not establish which application source M1's mechanical scan covered`);
  });

  it("M1 with a fresh pass that has no findings list, beside a stale one", async () => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M1.pass.json"), JSON.stringify({ module: "M1", target, pass: "semantic", generatedAt: AT, priorPasses: [{ module: "M1", target, pass: "live", generatedAt: "2020-01-01T00:00:00.000Z", findings: [finding] }] }));
    const row = (await deliver(target, artifacts, ["M1"], scan(false), "was found and NOT used"))("M1");
    expect(row).toContain("The recorded semantic pass has no findings list");
    expect(row).toContain("Also recorded, but stale and therefore NOT collected: live pass (2020-01-01T00:00:00.000Z) [stale beyond 30-day window]");
  });

  it("M3 when this run's own capture ranked 0 files", async () => {
    const { target, artifacts } = folders();
    record(artifacts, "M3", target);
    const over: Partial<RunContext> = { exec: async () => ({ ok: true, output: "M3 hotspot table — churn (0 files)" }) };
    const row = (await deliver(target, artifacts, ["M3"], over, "was found and NOT used"))("M3");
    expect(row).toContain(`A fresh recorded pass was found and NOT used: dynamic pass (${AT})`);
    expect(row).toContain("because this run's own vitals capture ranked 0 files");
  });
});

describe("the console never quotes a refused record (GitLab #3552)", () => {
  const SECRET = "zqsecretvalue";

  it.each([
    ["a pass artifact", "M2.pass.json"],
    ["a not-assessed record", "M2.not-assessed.json"],
  ])("%s with a syntax error beside a value", async (_name, file) => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, file), `{"t": ${SECRET}}`);
    await deliver(target, artifacts, ["M2"]);
    const told = console_.join("\n");
    expect(told).toContain(`${join(artifacts, file)}: `);
    expect(told).toContain("The file is not valid JSON.");
    expect(told).not.toContain(SECRET.slice(0, 6));
  });

  it("the recorder's own refusal", () => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M5.pass.json"), `{"t": ${SECRET}}`);
    expect(() => record(artifacts, "M5", target)).toThrow(/exists but could not be read or is not valid JSON\. The file is not valid JSON\./);
    expect(() => record(artifacts, "M5", target)).not.toThrow(new RegExp(SECRET.slice(0, 6)));
  });
});

// Stored free text in a record. The key is assembled here so that no key-shaped literal is in the source.
describe("a pass's stored name and summary do not carry a credential or a folder into a document", () => {
  const KEY = ["ghp", "_", "Ab3dE6gH9j".repeat(4).slice(0, 36)].join("");
  const summary = `reviewed with ${KEY} from /home/${MARKER}-other-client/app`;
  const scanFails: Partial<RunContext> = { exec: async () => ({ ok: false, output: "" }) };
  const ranksNothing: Partial<RunContext> = { exec: async () => ({ ok: true, output: "M3 hotspot table — churn (0 files)" }) };
  const slot = (artifacts: string, module: AuditModule, target: string): void => {
    const stale = { module, target, pass: `live ${KEY}`, generatedAt: "2020-01-01T00:00:00.000Z", summary };
    writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ module, target, pass: `semantic ${KEY}`, generatedAt: AT, summary, findings: [], rankedCount: 1, priorPasses: [stale] }));
  };

  // `deliver` checks the marker, so the summary's folder is in no document.
  it.each([
    ["M1", scanFails],
    ["M3", ranksNothing],
  ] as const)("on the %s row that does not use the pass", async (module, over) => {
    const { target, artifacts } = folders();
    slot(artifacts, module, target);
    const row = (await deliver(target, artifacts, [module], over, "was found and NOT used", [KEY]))(module);
    expect(row).toContain(`pass (${AT}). The 0 finding(s)`);
    expect(row).not.toContain(KEY);
    expect(row).not.toContain("reviewed with");
  });

  it("on a row that does use it, where the label keeps the summary with the key hidden", async () => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M5.pass.json"), JSON.stringify({ module: "M5", target, pass: `dynamic ${KEY}`, generatedAt: AT, summary: `reviewed with ${KEY}` }));
    const row = (await deliver(target, artifacts, ["M5"], {}, false, [KEY]))("M5");
    expect(row).toContain("reviewed with");
    expect(row).not.toContain(KEY);
  });
});

describe("a pass name that is missing or not text leaves the row its measured reason", () => {
  const measured = {
    M1: ["pnpm quick-scan", { exec: async () => ({ ok: false, output: "" }) }],
    M3: ["ranked 0 files", { exec: async () => ({ ok: true, output: "M3 hotspot table — churn (0 files)" }) }],
  } as const;
  const names: [string, object][] = [["missing", {}], ["null", { pass: null }], ["a number", { pass: 5 }], ["an object", { pass: { toString: 1 } }], ["a list", { pass: ["a"] }]];

  it.each(["M1", "M3"] as const)("%s, on the newest pass and on an earlier one", async (module) => {
    const [reason, over] = measured[module];
    for (const [, name] of names) {
      for (const slot of [name, { pass: "semantic", priorPasses: [{ generatedAt: AT, ...name }] }]) {
        const { target, artifacts } = folders();
        writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ module, target, generatedAt: AT, rankedCount: 1, ...slot }));
        const row = (await deliver(target, artifacts, [module], over, "was found and NOT used"))(module);
        expect(row).toContain(reason);
        expect(row).toContain(`unnamed pass (${AT})`);
        expect(row).not.toContain("runner failed");
      }
    }
  });

  it("M1 after a scan that succeeds lists the recorded names with a key hidden", async () => {
    const KEY = ["ghp", "_", "Ab3dE6gH9j".repeat(4).slice(0, 36)].join("");
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M1.pass.json"), JSON.stringify({ module: "M1", target, pass: `extra ${KEY}`, generatedAt: AT, findings: [], priorPasses: [{ generatedAt: AT, findings: [] }] }));
    const row = (await deliver(target, artifacts, ["M1"], {}, false, [KEY]))("M1");
    expect(row).toContain("Recorded here: extra ");
    expect(row).toContain(", unnamed. ");
  });
});

// GitLab#3555: a record whose fields are the wrong type or missing used to stop the run, or to have the whole document
// refused, so no findings file was written for any module.
describe("a record holding what the report cannot carry is refused on its row (GitLab#3555)", () => {
  const VALUE = "zqrecordvalue";
  const whole: Finding = { id: "REC-1", title: "recorded", severity: "High", confidence: "Likely", category: "Auth", taxonomy: "M1 — Test", location: "app/page.tsx:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 };
  const without = (field: keyof Finding): object => Object.fromEntries(Object.entries(whole).filter(([key]) => key !== field));
  const unprintable = { toString: VALUE };
  const badFinding = "one of its findings does not fit the report's finding format";
  const write = (artifacts: string, module: AuditModule, target: string, fields: object): void =>
    writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ module, target, pass: "dynamic", generatedAt: AT, rankedCount: 1, ...fields }));

  const findings: [string, object][] = [
    ["only an id", { id: VALUE }],
    ...Object.keys(whole).map((field): [string, object] => [`no ${field}`, without(field as keyof Finding)]),
    ["a severity outside the list", { ...whole, severity: VALUE }],
    ["a taxonomy that is not text", { ...whole, taxonomy: 5 }],
    ["a title that cannot be printed", { ...whole, title: unprintable }],
    ["a module that cannot be printed", { ...whole, module: unprintable }],
    ["an assessment that is not one", { ...whole, assessment: 5 }],
    ["a taint trace that is not one", { ...whole, taintTrace: 5 }],
    ["an origin whose producer is not text", { ...whole, origin: { producerId: 5 } }],
    ["a field the report does not declare", { ...whole, [VALUE]: 1 }],
  ];

  it.each(findings)("a finding with %s", async (_name, finding) => {
    const { target, artifacts } = folders();
    write(artifacts, "M9", target, { findings: [finding] });
    const row = (await deliver(target, artifacts, ["M9"], {}, "was found but rejected", [VALUE]))("M9");
    expect(row).toContain(`pass artifact for M9 is malformed: ${badFinding}`);
    expect(row).not.toContain("runner failed");
    expect(console_.join("\n")).toContain("Fields that do not fit: ");
    expect(console_.join("\n")).not.toContain(VALUE);
  });

  it("on every module at once, and in a fresh earlier pass", async () => {
    const { target, artifacts } = folders();
    AUDIT_MODULES.forEach((module, i) => write(artifacts, module, target, i % 2 ? { priorPasses: [{ pass: "live", generatedAt: AT, findings: [{ id: "x" }] }] } : { findings: [{ id: "x" }] }));
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) expect(row(module)).toContain(`pass artifact for ${module} is malformed: ${badFinding}`);
  });

  it("keeps a fresh pass whose stale earlier pass holds a partial finding, and an origin assembly writes again", async () => {
    const { target, artifacts } = folders();
    write(artifacts, "M9", target, { findings: [{ ...whole, origin: 5 }], priorPasses: [{ pass: "live", generatedAt: "2020-01-01T00:00:00.000Z", findings: [{ id: "x" }] }] });
    const row = (await deliver(target, artifacts, ["M9"], {}, false))("M9");
    expect(row).not.toContain("was found but rejected");
    expect(row).toContain("contributed 1 finding(s)");
  });

  const table = { mutationScore: 50, coveredScope: ["app"], wholeRepo: false, scopeNote: "scoped", rows: [], lineCoverage: { status: "ran" }, survivors: [], survivorTotal: 0 };
  const receipts = "its producer execution receipts are not valid";
  const badTable = "its test-quality table does not fit the report's format";

  it.each([
    ["a test-quality table that is a number", { testQuality: 5 }, badTable],
    ["a test-quality table with one field", { testQuality: { mutationScore: 1 } }, badTable],
    ["a test-quality table with a null survivor", { testQuality: { ...table, survivors: [null], survivorTotal: 1 } }, badTable],
    ["a test-quality scope that cannot be printed", { testQuality: { ...table, coveredScope: [unprintable] } }, badTable],
    ["a test-quality table in an earlier pass", { priorPasses: [{ pass: "mutation", generatedAt: AT, testQuality: 5 }] }, badTable],
    ["an empty receipt", { producerExecutionReceipts: [{}] }, receipts],
    ["receipts that are text", { producerExecutionReceipts: VALUE }, receipts],
  ])("%s, on every module that folds it in", async (_name, fields, said) => {
    const { target, artifacts } = folders();
    const folded: AuditModule[] = ["M4", "M5", "M8", "M9", "M10", "M11"];
    for (const module of folded) write(artifacts, module, target, fields);
    const row = await deliver(target, artifacts, folded);
    for (const module of folded) {
      expect(row(module)).toContain(`pass artifact for ${module} is malformed: ${said}`);
      expect(row(module)).not.toContain("runner failed");
    }
  });

  it("delivers a test-quality table that does fit", async () => {
    const { target, artifacts } = folders();
    write(artifacts, "M9", target, { testQuality: table });
    expect((await deliver(target, artifacts, ["M9"], {}, false))("M9")).not.toContain("was found but rejected");
  });

  it.each([
    ["a hotspot list that is text", { hotspots: "app/page.tsx" }, "its hotspot list is not a list of file paths"],
    ["a hotspot that is not text", { hotspots: [unprintable] }, "its hotspot list is not a list of file paths"],
    ["a ranked-file count that is not a number", { rankedCount: unprintable }, "its ranked-file count is not a number"],
  ])("M3 with %s", async (_name, fields, said) => {
    const { target, artifacts } = folders();
    write(artifacts, "M3", target, fields);
    expect((await deliver(target, artifacts, ["M3"], {}, "was found but rejected", [VALUE]))("M3")).toContain(`pass artifact for M3 is malformed: ${said}`);
  });

  it("a stored time that cannot be printed, on the newest pass, on every module at once", async () => {
    const { target, artifacts } = folders();
    for (const module of AUDIT_MODULES) write(artifacts, module, target, { generatedAt: unprintable });
    const row = await deliver(target, artifacts);
    for (const module of AUDIT_MODULES) {
      expect(row(module)).toContain(`pass artifact for ${module} has no valid generatedAt timestamp`);
      expect(row(module)).not.toContain("runner failed");
    }
  });

  it("a stored time or summary that cannot be printed, on an earlier or a newest pass that is used", async () => {
    const { target, artifacts } = folders();
    for (const module of AUDIT_MODULES) write(artifacts, module, target, { summary: unprintable, priorPasses: [{ pass: "live", generatedAt: unprintable, findings: [] }] });
    const row = await deliver(target, artifacts, AUDIT_MODULES, {}, false, [VALUE]);
    for (const module of AUDIT_MODULES) expect(row(module)).not.toContain("runner failed");
    expect(row("M5")).toContain(`dynamic pass (${AT})`);
    expect(row("M5")).toContain("live pass (no valid timestamp) [invalid timestamp]");
  });

  it.each(["generatedAt", "provenance", "falsifier"])("a not-assessed record whose %s cannot be printed", async (field) => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M2.not-assessed.json"), JSON.stringify({ module: "M2", target, generatedAt: AT, reason: "r", provenance: "MEASURED", falsifier: "npm run build", [field]: unprintable }));
    const row = (await deliver(target, artifacts, ["M2"], {}, "was found but rejected", [VALUE]))("M2");
    expect(row).toContain("A not-assessed record was found but rejected: not-assessed record for M2 ");
    expect(row).not.toContain("runner failed");
  });
});

describe("the recorder writes nothing run-audit would refuse (GitLab#3562, GitLab#3565)", () => {
  it("an incoming pass with a partial finding, leaving the recorded pass as it was", () => {
    const { target, artifacts } = folders();
    record(artifacts, "M9", target);
    const before = readFileSync(join(artifacts, "M9.pass.json"), "utf8");
    expect(() => writePassArtifact(artifacts, buildPassArtifact({ module: "M9", target, pass: "semantic", generatedAt: AT, findings: [{ id: "x" } as Finding] }))).toThrow("Fields that do not fit: title, ");
    expect(readFileSync(join(artifacts, "M9.pass.json"), "utf8")).toBe(before);
  });

  it("a pass beside an earlier one run-audit refuses", () => {
    const { target, artifacts } = folders();
    const path = join(artifacts, "M9.pass.json");
    writeFileSync(path, JSON.stringify({ module: "M9", target, pass: "semantic", generatedAt: AT, findings: [{ id: "x" }] }));
    const before = readFileSync(path, "utf8");
    expect(() => record(artifacts, "M9", target)).toThrow("holds an earlier pass run-audit refuses");
    expect(readFileSync(path, "utf8")).toBe(before);
    // Recording the same tier again replaces the bad pass, so it is allowed.
    writePassArtifact(artifacts, buildPassArtifact({ module: "M9", target, pass: "semantic", generatedAt: AT }));
  });

  it.each([
    ["a pass", "M2.pass.json", (dir: string, target: string) => record(dir, "M2", target)],
    ["a not-assessed record", "M2.not-assessed.json", notAssessed],
  ])("%s through a link that leads nowhere", (_name, file, write) => {
    const { target, artifacts, other } = folders();
    const destination = join(other, "outside.json");
    symlinkSync(destination, join(artifacts, file));
    expect(() => write(artifacts, target)).toThrow("is a link that could not be followed to a file");
    expect(existsSync(destination)).toBe(false);
  });
});

describe("a recorded finding whose id the report cannot use is refused (GitLab#3855)", () => {
  const finding = (id: string): Finding => ({ id, title: "t", severity: "High", confidence: "Likely", category: "Auth", taxonomy: "M1 — Test", location: "app/page.tsx:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 });
  const pass = (target: string, ids: string[]) => buildPassArtifact({ module: "M9", target, pass: "semantic", generatedAt: AT, findings: ids.map(finding) });
  const refused: [string, string[]][] = [
    ["empty", [""]],
    ["a space", [" "]],
    ["a line break", ["\n"]],
    ["only whitespace and line breaks", [" \r\n\u2028\u2029\t"]],
    ["an unpaired surrogate", ["\ud800"]],
    ["two unpaired surrogates, which share a link target", ["\ud800", "\udc00"]],
  ];

  it.each(refused)("run-audit refuses an id that is %s on its row, and the report renders", async (_name, ids) => {
    const { target, artifacts } = folders();
    writeFileSync(join(artifacts, "M9.pass.json"), JSON.stringify(pass(target, ids)));
    expect((await deliver(target, artifacts, ["M9"]))("M9")).toContain("pass artifact for M9 is malformed: one of its findings does not fit the report's finding format");
    expect(console_.join("\n")).toContain("Fields that do not fit: id.");
  });

  it.each(refused)("the recorder refuses an id that is %s and writes nothing", (_name, ids) => {
    const { target, artifacts } = folders();
    expect(() => writePassArtifact(artifacts, pass(target, ids))).toThrow("Fields that do not fit: id. Nothing was written.");
    expect(existsSync(join(artifacts, "M9.pass.json"))).toBe(false);
  });

  it("refuses unpaired surrogates that would share a link target from two modules' records", async () => {
    const { target, artifacts } = folders();
    for (const [module, id] of [["M5", "\ud800"], ["M9", "\udc00"]] as const) {
      writeFileSync(join(artifacts, `${module}.pass.json`), JSON.stringify({ ...pass(target, [id]), module }));
    }
    const row = await deliver(target, artifacts, ["M5", "M9"]);
    for (const module of ["M5", "M9"] as const) expect(row(module)).toContain(`pass artifact for ${module} is malformed: one of its findings does not fit`);
  });

  it.each([
    ["spaces around text", [" SEM 1 "]],
    ["quotes and angle brackets", ['SEM-"<2>']],
    ["a paired surrogate", ["SEM-\ud83d\ude00"]],
    ["a line feed inside text", ["SEM-1\nSEM-2"]],
    ["a carriage return inside text", ["SEM-1\rSEM-2"]],
    ["a line separator after text", ["SEM-1\u2028"]],
  ])("records and renders an id with %s", async (_name, ids) => {
    const { target, artifacts } = folders();
    writePassArtifact(artifacts, pass(target, ids));
    const row = (await deliver(target, artifacts, ["M9"], {}, false))("M9");
    expect(row).not.toContain("found but rejected");
  });

  // Finding 433-R1-1: the producer copies the bucket's name into the id as the database holds it.
  it("keeps an M2 pass whose storage bucket name holds a line feed, with its other findings", async () => {
    const buckets = [{ name: "docs\narchive", public: true }, { name: "payroll", public: false }];
    const client: HttpClient = {
      send: async (request) => ({ status: 200, headers: {}, body: request.method === "GET" ? buckets : [{ name: "file.png", id: "obj-1" }] }),
    };
    const findings = await runStorageProbe(client, {
      apiUrl: "http://127.0.0.1:54321",
      oracleHeaders: { Authorization: "Bearer service" },
      attackers: [{ label: "anon", headers: {} }],
      safeScope: { allowDestructive: true },
    });
    const ids = ["M2-STORAGE-PUBLIC-docs\narchive", "M2-STORAGE-BOLA-payroll-anon"];
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(ids));
    const { target, artifacts } = folders();
    writePassArtifact(artifacts, buildPassArtifact({ module: "M2", target, pass: "dynamic", generatedAt: AT, findings }));
    // `says` holds the report itself to the pass's other finding.
    const row = (await deliver(target, artifacts, ["M2"], {}, "M2-STORAGE-BOLA-payroll-anon"))("M2");
    expect(row).not.toContain("found but rejected");
  });
});
