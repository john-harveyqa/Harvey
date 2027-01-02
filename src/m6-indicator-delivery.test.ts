import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { renderReport } from "../report-template/render.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { heldContentChanges, packetDigest, packetPopulation, type PacketContents, type PacketOmissions, unheldByPacket, declarationDigest, heldManifestChanges } from "./simplify-scan.js";

// GitLab #3018: a paid report whose M6 verdict is recorded also runs M6's indicator layer and lists its rows beside the verdict.
// The M6 runner is the shipping one; the other nine modules are stand-ins and `pnpm detect-static` is a double.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-16", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};
const RUNNERS: ModuleRunner[] = AUDIT_MODULES.map((module) =>
  module === "M6" ? AUDIT_RUNNERS.find((runner) => runner.module === "M6")! : { module, producers: [], run: () => ({ status: "ran", detail: `stand-in for ${module}` }) });

const finding = (id: string, taxonomy: string, location: string): Finding => ({
  id, title: `${taxonomy} at ${location}`, severity: "Info", confidence: "Review", category: "Maintainability", taxonomy, location, status: "Open",
  evidence: "e", impact: "i", fix: "f", value: 2, ease: 3, safety: 4,
});
const VERDICT = finding("M6VER-01", "M6 — Verdict: hand-rolled reinvention", "src/a.ts");
const INDICATORS = [
  finding("M6IND-01", "M6 — Indicator: JSON deep-equal", "src/a.ts"),
  finding("M6IND-02", "M6 — Indicator: cookie parsing", "src/b.ts"),
];

const scratch: string[] = [];
afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratchDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-m6-indicator-"));
  scratch.push(dir);
  return dir;
};

const EXAMINED = ["src/a.ts", "src/b.ts"];
// Each file's text is its own path, so a test says what changed by giving another digest.
const population = (files: string[]) => packetPopulation(files, files.map((path) => ({ path, source: path })), []);
const unchanged = (files: string[]): PacketContents => ({ files: files.map((path) => [path, packetDigest(path)]), unlisted: [], taken: files, declarations: [], unresolved: [] });
// A packet that held `packaged` of the `total` files it found: `files` first, then made-up names that are gone now.
const packetOf = (packaged: number, total: number, files: string[] = ["src/a.ts", "src/b.ts"]) => {
  const found = [...files, ...Array.from({ length: Math.max(0, total - files.length) }, (_, i) => `src/filler${i}.ts`)];
  return { scope: { packaged, total }, population: { ...population(found.slice(0, packaged)), files: packetPopulation(found).files } };
};
const NOTHING_LEFT_OUT: PacketOmissions = { unreadable: [], notRegular: [], outsideTarget: [], unresolved: [], ...packetOf(12, 12) };

// Each entry of `passes` is one recorded verdict pass: its packet's omission lists, or undefined for one recorded without them.
async function deliver(withVerdict: boolean, detectStaticOk = true, detectOutput = "loaded 12 source files (10 product source, 1 config, 1 test/story) from /audited", passes: (PacketOmissions | undefined)[] = [NOTHING_LEFT_OUT], examined: string[] | null = EXAMINED, contents: PacketContents | "failed" = unchanged(EXAMINED)) {
  const artifactsDir = scratchDir();
  if (withVerdict) passes.forEach((packetOmissions, i) => writePassArtifact(artifactsDir, buildPassArtifact({ module: "M6", target: "/audited", pass: i === 0 ? "verdict" : `verdict-${i}`, generatedAt: new Date().toISOString(), findings: i === 0 ? [VERDICT] : [], packetOmissions })));
  const context: RunContext = {
    targetDir: "/audited",
    env: { connected: false, dynamic: false, llm: false },
    exec: async (_command, argv) => {
      if (argv[0] === "simplify-scan") return { ok: contents !== "failed", output: contents === "failed" ? "simplify-scan: crashed" : "" };
      return detectStaticOk ? { ok: true, output: detectOutput } : { ok: false, output: "detect-static: crashed" };
    },
    exists: (path) => existsSync(path),
    readArtifact: (path) => (path.endsWith("M6.contents.json") ? contents : path.endsWith("M6.examined.json") ? (examined ?? undefined) : existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as unknown) : undefined),
    readFindings: (path) => (path.endsWith("M6.json") ? INDICATORS : []),
    captureDir: "/cap",
    artifactsDir,
  };
  const audit = await runAudit(RUNNERS, context);
  const document = assembleEngagementDocument(audit.recorded, context.env, audit.findings, META);
  const htmlPath = join(scratchDir(), "report.html");
  await renderReport(document, { htmlPath });
  const html = readFileSync(htmlPath, "utf8");
  return { document, html, m6: /<tr><td class="b">M6<\/td>[\s\S]*?<\/tr>/.exec(html)?.[0] ?? "" };
}

describe("M6 indicator rows sit beside a recorded verdict in the delivered report (GitLab #3018)", () => {
  it("a fresh recorded verdict and the indicator layer both reach the rendered report, and the ledger balances", async () => {
    const { document, html, m6 } = await deliver(true);
    const m6Ids = document.findings.filter((f) => f.id.startsWith("M6")).map((f) => f.id);
    expect(m6Ids).toEqual(["M6VER-01", "M6IND-01", "M6IND-02"]);
    for (const id of m6Ids) expect(html).toContain(`data-finding-id="${id}"`);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("ran");
    expect(m6).toContain("examined 10 product source files (indicator layer) and the recorded M6 verdict artifact");
    expect(m6).toContain("The M6 — Indicator rows are this run's mechanical candidates for hand-rolled reinvention.");
    expect(m6).toContain("recorded judgment over a review packet of the target's JavaScript/TypeScript source, recorded at 20");
    expect(m6).toContain("and were not built from these indicator rows. An indicator row with no verdict row at its file is neither a reviewer's confirmation nor a clearance.");
    expect(m6).not.toContain("based on");
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it("with no recorded verdict the M6 section is the indicator rows alone, as before", async () => {
    const { document, m6 } = await deliver(false);
    expect(document.findings.filter((f) => f.id.startsWith("M6")).map((f) => f.id)).toEqual(["M6IND-01", "M6IND-02"]);
    expect(m6).not.toContain("beside");
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
  });

  it("when the indicator layer cannot scan, the verdict stays and the row says the indicators are missing instead of reading as a full run", async () => {
    const { document, m6 } = await deliver(true, false);
    expect(document.findings.filter((f) => f.id.startsWith("M6")).map((f) => f.id)).toEqual(["M6VER-01"]);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).toContain("no indicator rows sit beside the recorded verdict this run");
  });

  it("when the indicator layer reports a source population it did not fully examine, the row is partial with that gap and keeps both kinds of rows", async () => {
    const receipt = JSON.stringify({ schema: 1, module: "M6", populations: [{
      language: "javascript/typescript", identified: { count: 12, pathsDigest: "a".repeat(64) }, examined: { count: 10, pathsDigest: "b".repeat(64) },
      status: "partial", reason: "two files were not readable", provenance: "test receipt", falsifier: "give the layer every file",
    }] });
    const output = `loaded 12 source files (10 product source, 1 config, 1 test/story) from /audited\nHARVEY_SOURCE_POPULATION M6 ${receipt}\n`;
    const { document, m6 } = await deliver(true, true, output);
    expect(document.findings.filter((f) => f.id.startsWith("M6")).map((f) => f.id)).toEqual(["M6VER-01", "M6IND-01", "M6IND-02"]);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).toContain("javascript/typescript partial (10/12 examined; two files were not readable)");
  });

  // GitLab#3076 (operator ruling 2026-12-18): files in a language M6 has no classifier for are proportionate, the same rule the
  // M6 source-coverage rows declare, so the row's status and the notice's class agree.
  it.each([
    ["2 Python files of 40 (5%, the share boundary)", 38, 2, "ran"],
    ["3 Python files of 40 (7.5%)", 37, 3, "partial"],
  ] as const)("a language with no M6 classifier: %s leaves the row %s", async (_label, typescript, python, expected) => {
    const population = (count: number, language: string, status: string, examined: number) => ({
      language, identified: { count, pathsDigest: "a".repeat(64) }, examined: { count: examined, pathsDigest: "b".repeat(64) },
      status, reason: `M6 has no calibrated ${language} source classifier`, provenance: "test receipt", falsifier: "add a classifier",
    });
    const receipt = JSON.stringify({ schema: 1, module: "M6", populations: [population(typescript, "javascript/typescript", "examined", typescript), population(python, "python", "not-assessed", 0)] });
    const output = `loaded ${typescript + python} source files (${typescript + python} product source, 0 config, 0 test/story) from /audited\nHARVEY_SOURCE_POPULATION M6 ${receipt}\n`;
    const { document } = await deliver(true, true, output);
    const row = document.coverage?.find((r) => r.module === "M6");
    expect(row?.status).toBe(expected);
    if (expected === "partial") expect(row?.reason).toContain("python not-assessed (0/3 examined");
    else expect(row?.reason).toBeUndefined();
  });
});

describe("a recorded M6 verdict carries what its review packet left out (GitLab#2942)", () => {
  const LEFT: PacketOmissions = { ...NOTHING_LEFT_OUT, unreadable: ["locked/"], notRegular: ["src/pipe.ts"], outsideTarget: ["src/out.ts"], unresolved: ["src/gone.ts"] };
  const IDS = ["M6-UNREAD-00", "M6-UNREAD-01", "M6-ALIAS-00", "M6-ALIAS-01"];
  const UNKNOWN = "a recorded M6 verdict carries no list of what its review packet left out";

  it("names each left-out path in the row reason and as a finding, and the row is partial", async () => {
    const { document, html, m6 } = await deliver(true, true, undefined, [LEFT]);
    for (const name of ["locked/", "src/pipe.ts", "src/out.ts", "src/gone.ts"]) expect(m6).toContain(name);
    for (const id of IDS) {
      expect(m6).toContain(`(${id})`);
      expect(html).toContain(`data-finding-id="${id}"`);
    }
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).not.toContain(UNKNOWN);
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it("keeps the lists when the indicator layer cannot scan", async () => {
    const { document, m6 } = await deliver(true, false, undefined, [LEFT]);
    expect(m6).toContain("no indicator rows sit beside the recorded verdict this run");
    expect(m6).toContain("src/pipe.ts");
    expect(document.findings.map((f) => f.id)).toEqual(expect.arrayContaining(IDS));
  });

  it("says the lists are unknown for a verdict recorded without them", async () => {
    const { document, m6 } = await deliver(true, true, undefined, [undefined]);
    expect(m6).toContain(UNKNOWN);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(document.findings.filter((f) => IDS.includes(f.id))).toEqual([]);
  });

  const OTHER: PacketOmissions = { ...NOTHING_LEFT_OUT, notRegular: ["src/other.ts"] };
  it.each([
    ["the listed pass first", [LEFT, OTHER, undefined]],
    ["the unlisted pass first", [undefined, OTHER, LEFT]],
  ])("joins the lists of several recorded passes and keeps the unknown one: %s", async (_label, passes) => {
    const { m6 } = await deliver(true, true, undefined, passes);
    expect(m6).toContain("src/other.ts");
    expect(m6).toContain("src/pipe.ts");
    expect(m6).toContain("src/out.ts");
    expect(m6).toContain(UNKNOWN);
  });
});

describe("a recorded M6 verdict on a packet scoped to part of the target (GitLab#3424)", () => {
  const scoped = (packaged: number, total: number): PacketOmissions => ({ ...NOTHING_LEFT_OUT, ...packetOf(packaged, total) });
  const UNSCOPED_RECORD: PacketOmissions = { unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] };
  const UNRECORDED = "a recorded M6 verdict does not say how many of the source files its review packet covered";
  const partOf = (packaged: number, total: number) => `covered ${packaged} of ${total} source files`;

  it("names how many of how many source files the packet covered, and the row is partial", async () => {
    const { document, m6 } = await deliver(true, true, undefined, [scoped(1, 4)]);
    expect(m6).toContain("was scoped to M3 hotspots and covered 1 of 4 source files, so the other 3 were not put before those reviewers");
    expect(m6).toContain("over a review packet of part of the target");
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it("keeps the scope when the indicator layer cannot scan", async () => {
    const { m6 } = await deliver(true, false, undefined, [scoped(1, 4)]);
    expect(m6).toContain(partOf(1, 4));
  });

  it("leaves a packet that held every source file as it was", async () => {
    const { document, m6 } = await deliver(true, true, undefined, [scoped(4, 4)]);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("ran");
    expect(m6).not.toContain("Not assessed");
    expect(m6).toContain("over a review packet of the target");
  });

  it("says the scope is unknown for a verdict recorded before the scope was", async () => {
    const { document, m6 } = await deliver(true, true, undefined, [UNSCOPED_RECORD]);
    expect(m6).toContain(UNRECORDED);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
  });

  it.each([
    ["scoped first", [scoped(1, 4), scoped(4, 4), UNSCOPED_RECORD, scoped(2, 5)]],
    ["scoped last", [scoped(2, 5), UNSCOPED_RECORD, scoped(4, 4), scoped(1, 4)]],
  ])("names every scoped packet among several recorded passes, and the unrecorded one: %s", async (_label, passes) => {
    const { m6 } = await deliver(true, true, undefined, passes);
    expect(m6).toContain(partOf(1, 4));
    expect(m6).toContain(partOf(2, 5));
    expect(m6).not.toContain(partOf(4, 4));
    expect(m6).toContain(UNRECORDED);
  });

  it("names at most ten left-out paths in the reason sentence and counts the rest, as the coverage row does", async () => {
    const paths = Array.from({ length: 13 }, (_, i) => `src/pipe${String(i).padStart(2, "0")}.ts`);
    const { document } = await deliver(true, true, undefined, [{ ...NOTHING_LEFT_OUT, notRegular: paths }]);
    const reason = document.coverage?.find((row) => row.module === "M6")?.reason ?? "";
    expect(reason).toContain("13 files (");
    expect(reason).toContain("src/pipe09.ts, and 3 more)");
    expect(reason).not.toContain("src/pipe10.ts");
  });
});

describe("a recorded M6 verdict is compared with what the indicator layer examined (GitLab#3998)", () => {
  const OLDER = "was built under an older file rule, or its record does not say which rule built it";
  const ADDED = "that the review packet behind a recorded M6 verdict neither held nor listed as left out";
  const RULELESS: PacketOmissions = { ...NOTHING_LEFT_OUT, population: undefined };
  const examinedNow = (examined: string[] | null, passes: PacketOmissions[] = [NOTHING_LEFT_OUT]) => deliver(true, true, undefined, passes, examined);

  it.each([
    ["no rule named", RULELESS],
    ["an older rule", { ...NOTHING_LEFT_OUT, population: { rule: 1, files: NOTHING_LEFT_OUT.population!.files } }],
  ])("a packet with %s leaves the row partial, with the reason in the rendered report", async (_label, record) => {
    const { document, m6 } = await examinedNow(EXAMINED, [record]);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).toContain(OLDER);
    expect(m6).not.toContain(ADDED);
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it("a file the packet neither held nor named leaves the row partial and named in the rendered report", async () => {
    const { document, m6 } = await examinedNow([...EXAMINED, "src/later.ts"]);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).toContain("examined 1 source file (src/later.ts)");
    expect(m6).toContain(ADDED);
    expect(m6).toContain("over a review packet of part of the target");
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
  });

  it("a file the packet named as left out is not reported a second time as unseen", async () => {
    const named = { ...NOTHING_LEFT_OUT, unreadable: ["locked/", "src/shut.ts"], notRegular: ["src/pipe.ts"], outsideTarget: ["linked/"], unresolved: ["src/gone.ts"] };
    const { m6 } = await examinedNow([...EXAMINED, "locked/deep/x.ts", "src/shut.ts", "src/pipe.ts", "linked/y.ts", "src/gone.ts"], [named]);
    expect(m6).not.toContain(ADDED);
    expect(m6).toContain("M6-UNREAD-00");
  });

  it.each([
    ["the pass that held it first", ["src/later.ts", "src/a.ts"], ["src/a.ts"]],
    ["the pass that held it last", ["src/a.ts"], ["src/later.ts", "src/a.ts"]],
  ])("judges each of several recorded packets by itself: %s", async (_label, first, second) => {
    const pass = (files: string[]): PacketOmissions => ({ ...NOTHING_LEFT_OUT, population: packetPopulation(files) });
    const { m6 } = await examinedNow(["src/a.ts", "src/later.ts"], [pass(first), pass(second)]);
    expect(m6).toContain("examined 1 source file (src/later.ts)");
  });

  it("names at most ten unseen files and counts the rest", async () => {
    const { document } = await examinedNow(Array.from({ length: 13 }, (_, i) => `src/new${String(i).padStart(2, "0")}.ts`));
    const reason = document.coverage?.find((row) => row.module === "M6")?.reason ?? "";
    expect(reason).toContain("examined 13 source files (");
    expect(reason).toContain("src/new09.ts, and 3 more)");
    expect(reason).not.toContain("src/new10.ts");
  });

  it("is partial when the indicator layer gives no list of what it examined", async () => {
    const { document, m6 } = await examinedNow(null);
    expect(document.coverage?.find((row) => row.module === "M6")?.status).toBe("partial");
    expect(m6).toContain("gave no readable list of the files it examined");
  });

  // Made-up values, joined here so that the file holds no credential-shaped literal.
  it.each([
    ["an assignment", ["pass", "word=", "Zq8vLm2RtK9xWp4n"]],
    ["a provider access key", ["AKIA", "QWERTYUIOPASDFGH"]],
  ])("prints a file name shaped like %s redacted, in the reason, the rows and the rendered report", async (_label, parts) => {
    const value = parts.at(-1)!;
    const name = `${parts.join("")}.ts`;
    const left = { ...NOTHING_LEFT_OUT, notRegular: [`src/pipe/${name}`], outsideTarget: [`src/out/${name}`], unresolved: [`src/gone/${name}`] };
    const { document, html } = await examinedNow([...EXAMINED, `src/later/${name}`], [left]);
    const reason = document.coverage?.find((row) => row.module === "M6")?.reason ?? "";
    for (const folder of ["src/later/", "src/pipe/", "src/out/", "src/gone/"]) expect(reason).toContain(folder);
    for (const id of ["M6-UNREAD-01", "M6-ALIAS-00", "M6-ALIAS-01"]) expect(document.findings.find((f) => f.id === id)?.evidence).toMatch(/src\/(pipe|out|gone)\//);
    for (const delivered of [reason, JSON.stringify(document), html]) expect(delivered).not.toContain(value);
  });

  it("reads each left-out name once, however many files were examined", () => {
    let reads = 0;
    const counted = (names: string[]) => new Proxy(names, { get: (target, key) => { if (typeof key === "string" && /^\d+$/.test(key)) reads++; return Reflect.get(target, key) as unknown; } });
    const names = Array.from({ length: 200 }, (_, i) => `gone/${i}.ts`);
    const left = { unreadable: counted(names), notRegular: [], outsideTarget: [], unresolved: [], population: packetPopulation([]) };
    expect(unheldByPacket(Array.from({ length: 500 }, (_, i) => `src/deep/er/${i}.ts`), left)).toHaveLength(500);
    expect(reads).toBe(names.length);
  });
});

describe("a recorded M6 verdict is compared with the text of the files its packet held (GitLab#4006)", () => {
  const CHANGED = "held has different content now";
  const UNRECORDED = "does not record the content of the files its review packet held";
  const now = (contents: PacketContents | "failed", passes: PacketOmissions[] = [NOTHING_LEFT_OUT], detectStaticOk = true) => deliver(true, detectStaticOk, undefined, passes, EXAMINED, contents);
  const rewritten = (...paths: string[]): PacketContents => ({ files: EXAMINED.map((path) => [path, packetDigest(paths.includes(path) ? `${path} rewritten` : path)]), unlisted: [], taken: EXAMINED, declarations: [], unresolved: [] });
  const status = (document: Awaited<ReturnType<typeof deliver>>["document"]) => document.coverage?.find((row) => row.module === "M6")?.status;

  it("a held file with different text leaves the row partial and named in the rendered report", async () => {
    const { document, m6 } = await now(rewritten("src/b.ts"));
    expect(status(document)).toBe("partial");
    expect(m6).toContain("1 source file (src/b.ts)");
    expect(m6).toContain(CHANGED);
    expect(m6).toContain("over a review packet of part of the target");
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it("says so when the indicator layer cannot scan", async () => {
    const { m6 } = await now(rewritten("src/b.ts"), undefined, false);
    expect(m6).toContain(CHANGED);
  });

  it("a file the packet did not hold, or one that is gone, has no different content", async () => {
    const { document } = await now({ files: [["src/a.ts", packetDigest("src/a.ts")], ["src/other.test.ts", packetDigest("new")]], unlisted: [], taken: ["src/a.ts"], declarations: [], unresolved: [] });
    expect(status(document)).toBe("ran");
  });

  const UNTAKEN = "that a review packet built now would take";

  it.each([
    ["the packet that lacks it first", ["src/a.ts"], ["src/a.ts", "src/new.ts"]],
    ["the packet that lacks it last", ["src/a.ts", "src/new.ts"], ["src/a.ts"]],
  ])("names once a source file one of several recorded packets does not hold (GitLab#4093): %s", async (_label, first, second) => {
    const pass = (files: string[]): PacketOmissions => ({ ...NOTHING_LEFT_OUT, ...packetOf(files.length, files.length, files) });
    const { document, m6 } = await now(unchanged(["src/a.ts", "src/new.ts"]), [pass(first), pass(second)]);
    expect(status(document)).toBe("partial");
    expect(m6).toContain(`1 source file (src/new.ts) ${UNTAKEN}`);
    expect(m6).toContain("over a review packet of part of the target");
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
  });

  it("does not name twice a file the indicator layer also examined (GitLab#4093)", async () => {
    const { m6 } = await deliver(true, true, undefined, [NOTHING_LEFT_OUT], [...EXAMINED, "src/new.ts"], unchanged([...EXAMINED, "src/new.ts", "src/other.ts"]));
    expect(m6).toContain("examined 1 source file (src/new.ts)");
    expect(m6).toContain(`1 source file (src/other.ts) ${UNTAKEN}`);
  });

  it("looks for an unheld file when the record holds no content digests (GitLab#4093)", async () => {
    const { m6 } = await now(unchanged([...EXAMINED, "src/new.ts"]), [{ ...NOTHING_LEFT_OUT, population: packetPopulation(EXAMINED) }]);
    expect(m6).toContain(`1 source file (src/new.ts) ${UNTAKEN}`);
  });

  it("is partial for a record that holds no content digests", async () => {
    const { document, m6 } = await now(unchanged(EXAMINED), [{ ...NOTHING_LEFT_OUT, population: packetPopulation(EXAMINED) }]);
    expect(status(document)).toBe("partial");
    expect(m6).toContain(UNRECORDED);
    expect(m6).not.toContain(CHANGED);
  });

  it.each([
    ["the changed file's packet first", ["src/a.ts"], ["src/b.ts"]],
    ["the changed file's packet last", ["src/b.ts"], ["src/a.ts"]],
  ])("judges each of several recorded packets by what it held: %s", async (_label, first, second) => {
    const pass = (files: string[]): PacketOmissions => ({ ...NOTHING_LEFT_OUT, ...packetOf(files.length, files.length, files) });
    const { document } = await now(rewritten("src/a.ts"), [pass(first), pass(second)]);
    const reason = document.coverage?.find((row) => row.module === "M6")?.reason ?? "";
    expect(reason).toContain("1 source file (src/a.ts)");
    expect(reason).toContain(CHANGED);
  });

  it("is partial for a held file that cannot be read now, or a folder that cannot be listed", async () => {
    const { document, m6 } = await now({ files: [["src/a.ts", null], ["src/b.ts", packetDigest("src/b.ts")]], unlisted: ["src/shut/"], taken: EXAMINED, declarations: [], unresolved: [] });
    expect(status(document)).toBe("partial");
    expect(m6).toContain("1 file (src/a.ts) that the review packet behind a recorded M6 verdict held could not be read now");
    expect(m6).toContain("did not list or follow 1 folder (src/shut/) now");
  });

  it("does not report again a folder the record already names as left out", async () => {
    const { document } = await now({ ...unchanged(EXAMINED), unlisted: ["locked/"] }, [{ ...NOTHING_LEFT_OUT, unreadable: ["locked/"] }]);
    expect(document.coverage?.find((row) => row.module === "M6")?.reason).not.toContain("did not list or follow");
  });

  it("is partial when the current files cannot be read", async () => {
    const { document, m6 } = await now("failed");
    expect(status(document)).toBe("partial");
    expect(m6).toContain("files could not be read (pnpm simplify-scan");
  });

  it("looks each current file up once, whatever the record holds", () => {
    let reads = 0;
    const files = new Proxy(unchanged(Array.from({ length: 500 }, (_, i) => `src/${i}.ts`)).files, { get: (target, key) => { if (typeof key === "string" && /^\d+$/.test(key)) reads++; return Reflect.get(target, key) as unknown; } });
    expect(heldContentChanges({ files, unlisted: [], taken: [], unresolved: [], declarations: [] }, population(["src/1.ts"]).contents!)).toEqual({ changed: [], unread: [] });
    expect(reads).toBe(500);
  });
});

describe("a recorded M6 verdict is compared with what the package.json files in its packet declared (GitLab#4086)", () => {
  const declaring = (...names: string[]): string => JSON.stringify({ dependencies: Object.fromEntries(names.map((name) => [name, "^1.0.0"])) });
  // A manifest's path and the text it had when the packet was built.
  const held = (manifests: Record<string, string>): PacketOmissions => ({ ...NOTHING_LEFT_OUT, population: packetPopulation(EXAMINED, EXAMINED.map((path) => ({ path, source: path })), Object.entries(manifests).map(([path, source]) => ({ path, source }))), scope: { packaged: 2, total: 2 } });
  const there = (manifests: Record<string, string | null>): PacketContents => ({ ...unchanged(EXAMINED), declarations: Object.entries(manifests).map(([path, text]) => [path, text === null ? null : declarationDigest(text)]) });
  const now = (contents: PacketContents | "failed", passes: PacketOmissions[]) => deliver(true, true, undefined, passes, EXAMINED, contents);
  const row = (document: Awaited<ReturnType<typeof deliver>>["document"]) => document.coverage?.find((entry) => entry.module === "M6");
  const ROOT = { "package.json": declaring("zod") };
  const DIFFERENT = "different dependencies now";

  it("reads the same declarations in another order, layout or beside other fields as unchanged", async () => {
    const before = JSON.stringify({ version: "1", dependencies: { a: "1", b: "2" } });
    const after = `\uFEFF${JSON.stringify({ scripts: { t: "x" }, dependencies: { b: "2", a: "1" }, devDependencies: {}, version: "2" }, null, 2)}`;
    const { document } = await now(there({ "package.json": after }), [held({ "package.json": before })]);
    expect(row(document)?.reason).toBeUndefined();
    expect(row(document)?.status).toBe("ran");
  });

  it.each([
    ["a version", JSON.stringify({ dependencies: { zod: "^2.0.0" } })],
    ["a move to devDependencies", JSON.stringify({ devDependencies: { zod: "^1.0.0" } })],
    ["every dependency removed", "{}"],
    ["a file emptied", ""],
  ])("is partial, in the rendered report, for a change of %s", async (_label, after) => {
    const { document, m6 } = await now(there({ "package.json": after }), [held(ROOT)]);
    expect(row(document)?.status).toBe("partial");
    expect(m6).toContain("1 package.json manifest (package.json) that the review packet behind a recorded M6 verdict held declares");
    expect(m6).toContain(DIFFERENT);
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
  });

  it.each([
    ["first", false],
    ["last", true],
  ])("judges each of several manifests and recorded packets, the changed one %s", async (_label, reversed) => {
    const passes = [held({ "a/package.json": declaring("a") }), held({ "b/package.json": declaring("b"), "a/package.json": declaring("a") })];
    const manifests = { "a/package.json": declaring("a"), "b/package.json": declaring("b", "c") };
    const { document } = await now(there(Object.fromEntries(reversed ? Object.entries(manifests).reverse() : Object.entries(manifests))), reversed ? [...passes].reverse() : passes);
    const reason = row(document)?.reason ?? "";
    expect(reason).toContain("1 package.json manifest (b/package.json) that the review packet behind a recorded M6 verdict held declares different dependencies now");
    expect(reason).toContain("1 package.json manifest (b/package.json) that declares dependencies now was neither held");
    expect(reason).not.toContain("(a/package.json)");
  });

  it("names a new manifest that declares dependencies, and not one that declares none or was named as left out", async () => {
    const record = { ...held(ROOT), unreadable: ["locked/"] };
    const { document } = await now(there({ ...ROOT, "new/package.json": declaring("x"), "empty/package.json": "{}", "locked/package.json": declaring("y") }), [record]);
    const reason = row(document)?.reason ?? "";
    expect(reason).toContain("1 package.json manifest (new/package.json) that declares dependencies now");
    expect(reason).not.toContain("empty/package.json");
    expect(reason).not.toContain("locked/package.json");
  });

  it.each([
    ["the first", false],
    ["the last", true],
  ])("counts once each manifest that is gone, over several packets, %s first", async (_label, reversed) => {
    const passes = [held({ "a/package.json": declaring("a"), "none/package.json": "{}" }), held({ "a/package.json": declaring("a"), "b/package.json": declaring("b") })];
    const { document, m6 } = await now(there({}), reversed ? [...passes].reverse() : passes);
    expect(row(document)?.status).toBe("partial");
    expect(m6).toContain("2 package.json manifests that declared dependencies");
  });

  it("says a manifest that cannot be read now is not known, whether or not the walk could take it", async () => {
    const both = held({ "a/package.json": declaring("a"), "b/package.json": declaring("b") });
    const { document } = await now({ ...there({ "a/package.json": null }), files: [...unchanged(EXAMINED).files, ["b/package.json", null]] }, [both]);
    const reason = row(document)?.reason ?? "";
    expect(reason).toContain("2 package.json manifests (a/package.json, b/package.json) could not be read now");
    expect(reason).not.toContain("are not found where");
  });

  // 605-R1-1: a text that is not valid JSON declares nothing the audit can read, so no sentence claims it does.
  const TEMPLATE = '{ "name": "<%= name %>", "scripts": { "a": "<%= a %>" }, <%= more %> }';
  const CLAIMS = ["declares different dependencies now", "declares dependencies now", "that declared dependencies"];
  it.each([
    ["a new empty manifest", ROOT, { ...ROOT, "fx/package.json": "" }, undefined],
    ["an unchanged unparseable manifest", { "fx/package.json": TEMPLATE }, { "fx/package.json": TEMPLATE }, undefined],
    ["a deleted empty manifest", { ...ROOT, "fx/package.json": "" }, ROOT, undefined],
    ["a new broken manifest", ROOT, { ...ROOT, "fx/package.json": "{" }, "1 package.json manifest (fx/package.json) that is not valid JSON was neither held nor listed as left out by the review packet behind a recorded M6 verdict, so whether it declares dependencies is not known."],
    ["a script-only edit of an unparseable held manifest", { "fx/package.json": TEMPLATE }, { "fx/package.json": TEMPLATE.replace("<%= a %>", "<%= b %>") }, "1 package.json manifest (fx/package.json) that the review packet behind a recorded M6 verdict held has different text now, and the text was not valid JSON then or is not now, so whether the dependencies declared there differ is not known."],
    ["a parseable manifest that stops parsing", ROOT, { "package.json": "{" }, "1 package.json manifest (package.json) that the review packet behind a recorded M6 verdict held has different text now, and the text was not valid JSON then or is not now"],
    ["a deleted unparseable manifest", { ...ROOT, "fx/package.json": TEMPLATE }, ROOT, "1 package.json manifest that was not valid JSON in the review packet behind a recorded M6 verdict is not found where it was, so whether dependencies the reviewers judged against are gone is not known."],
  ])("claims no declaration for %s (605-R1-1)", async (_label, before: Record<string, string>, after: Record<string, string>, said) => {
    const { document, m6 } = await now(there(after), [held(before)]);
    const reason = row(document)?.reason ?? "";
    for (const claim of CLAIMS) expect(reason).not.toContain(claim);
    if (said === undefined) {
      expect(reason).toBe("");
      expect(row(document)?.status).toBe("ran");
    } else {
      expect(reason).toContain(said);
      expect(m6).toContain("not valid JSON");
      expect(row(document)?.status).toBe("partial");
    }
  });

  it("is partial for a record that does not hold what the manifests declared", async () => {
    const { document, m6 } = await now(there(ROOT), [{ ...NOTHING_LEFT_OUT, population: packetPopulation(EXAMINED, EXAMINED.map((path) => ({ path, source: path }))), scope: { packaged: 2, total: 2 } }]);
    expect(row(document)?.status).toBe("partial");
    expect(m6).toContain("does not record what the package.json manifests in its review packet declared");
  });

  it("is partial for a record whose manifest digests are damaged", async () => {
    const record = held(ROOT);
    const { document } = await now(there(ROOT), [{ ...record, population: { ...record.population!, declared: { junk: "junk" } } }]);
    expect(row(document)?.reason).toContain("does not record what the package.json manifests");
  });

  it("is partial when the current manifests cannot be read", async () => {
    const { m6 } = await now("failed", [held(ROOT)]);
    expect(m6).toContain("package.json manifests declare different dependencies now than a recorded M6 verdict");
  });

  it("looks each current manifest up once, whatever the record holds", () => {
    let reads = 0;
    const paths = Array.from({ length: 500 }, (_, i) => `${i}/package.json`);
    const declarations = new Proxy(there(Object.fromEntries(paths.map((path) => [path, declaring("z")]))).declarations, { get: (target, key) => { if (typeof key === "string" && /^\d+$/.test(key)) reads++; return Reflect.get(target, key) as unknown; } });
    const record = held(Object.fromEntries(paths.map((path) => [path, declaring("z")])));
    expect(heldManifestChanges({ files: [], unlisted: [], taken: [], unresolved: [], declarations }, { ...record, population: record.population! })).toEqual({ changed: [], added: [], gone: [], unparsedChanged: [], unparsedAdded: [], unparsedGone: [], unread: [] });
    expect(reads).toBe(500);
  });
});
