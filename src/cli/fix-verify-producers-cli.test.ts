// #1482: fix-verify must not turn "my engine never emits this taxonomy" into "the detector no longer
// fires". Before the fix every `M5 —` finding was re-run through the slop detector alone, so a type
// escape, an empty catch or a hardcoded endpoint on an UNFIXED checkout came back `resolved` and the
// write-back planned to close its ticket.
//
// The findings are produced by the real registered producers over the unfixed checkout (never
// hand-written), then the real CLI is spawned against the unfixed checkout and against a fixed copy,
// and the assertions read what a client sees: the status of each row and the ticket write-back plan.
import { spawn } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import type { GateReport } from "../fix/gate.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { loadSources } from "../detectors/load-sources.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const dir = mkdtempSync(join(tmpdir(), "harvey-fix-verify-producers-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const unfixed = join(dir, "unfixed");
const fixed = join(dir, "fixed");
const findingsPath = join(dir, "findings.json");

// A language no M5 classifier covers: the producer discloses it as not assessed (a Coverage row).
const UNCLASSIFIED = { "src/Program.cs": "class Program { static void Main() { } }\n" };

const UNFIXED: Record<string, string> = {
  ...UNCLASSIFIED,
  "src/unsafe.ts": [
    "interface Account { id: string }",
    "declare const raw: unknown;",
    "export const uncheckedAny = raw as any as Account;",
    "// @ts-ignore",
    "export const silentlySuppressed: number = raw;",
    "",
  ].join("\n"),
  "src/swallow.ts": [
    "declare function loadOrder(): Promise<void>;",
    "export async function emptyCatch(): Promise<void> {",
    "  try {",
    "    await loadOrder();",
    "  } catch (error) {",
    "  }",
    "}",
    "",
  ].join("\n"),
  "lib/admin.js": [
    'import { createClient } from "@supabase/supabase-js";',
    "",
    'export const admin = createClient("https://calibrationref01.supabase.co", process.env.SUPABASE_KEY);',
    "",
  ].join("\n"),
};

// The same checkout after the three problems are genuinely fixed.
const FIXED: Record<string, string> = {
  ...UNCLASSIFIED,
  "src/unsafe.ts": [
    "interface Account { id: string }",
    "declare const raw: unknown;",
    "const isAccount = (value: unknown): value is Account => typeof value === 'object' && value !== null && 'id' in value;",
    "export const checkedAccount = isAccount(raw) ? raw : undefined;",
    "export const silentlySuppressed: number = 0;",
    "",
  ].join("\n"),
  "src/swallow.ts": [
    "declare function loadOrder(): Promise<void>;",
    "export async function emptyCatch(): Promise<void> {",
    "  try {",
    "    await loadOrder();",
    "  } catch (error) {",
    '    throw new Error("order load failed", { cause: error });',
    "  }",
    "}",
    "",
  ].join("\n"),
  "lib/admin.js": [
    'import { createClient } from "@supabase/supabase-js";',
    "",
    "export const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);",
    "",
  ].join("\n"),
};

function plant(root: string, files: Record<string, string>): void {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
}

function runCli(args: string[]): Promise<{ out: string; code: number }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn("node", ["--import", "tsx", join(REPO_ROOT, "src/cli/fix-verify.ts"), ...args], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => (stdout += chunk));
    child.stderr.on("data", (chunk: string) => (stderr += chunk));
    child.once("error", rejectRun);
    child.once("close", (code) => resolveRun({ out: `${stdout}${stderr}`, code: code ?? 1 }));
  });
}

const verified = new Map<string, Promise<{ out: string; report: GateReport }>>();
function verify(target: string, findings = findingsPath): Promise<{ out: string; report: GateReport }> {
  const key = `${findings}\0${target}`;
  const cached = verified.get(key);
  if (cached) return cached;
  const outPath = join(dir, `${verified.size}.json`);
  const run = runCli([findings, "--target", target, "--tracker", "jira", "--engagement", "x", "--out", outPath]).then(({ out, code }) => {
    expect(code, out).toBe(0);
    return { out, report: JSON.parse(readFileSync(outPath, "utf8")) as GateReport };
  });
  verified.set(key, run);
  return run;
}

let reproduced: Finding[] = [];
let disclosures: Finding[] = [];
const FORGED_ID = "FORGED-M5";

beforeAll(() => {
  plant(unfixed, UNFIXED);
  plant(fixed, FIXED);
  const context = new MechanicalScanContext(unfixed);
  try {
    const m5 = runRegisteredMechanicalDetectors(context).findings.filter((f) => /^M5 — /.test(f.taxonomy));
    reproduced = m5.filter((f) => f.category !== "Coverage");
    disclosures = m5.filter((f) => f.category === "Coverage");
  } finally {
    context.dispose();
  }
  // A taxonomy no producer emits, sharing the `M5 —` prefix the old resolver keyed on.
  const forged: Finding = { ...reproduced[0]!, id: FORGED_ID, taxonomy: "M5 — A taxonomy no producer emits", location: "src/unsafe.ts:3" };
  const meta = {
    client: "Acme", subtitle: "Fix verification", date: "2026-10-21", commit: "abc1234", auditor: "Harvey",
    confidential: true, overallHealth: 8, tenantIsolation: "n/a", authModel: "n/a", headline: "n/a",
    scope: "n/a", methodology: "n/a", outOfScope: "n/a",
  };
  writeFileSync(findingsPath, JSON.stringify({ meta, findings: [...reproduced, ...disclosures, forged] }));
});

describe("fix-verify on a checkout where the M5 findings are still present (#1482)", () => {
  it("the real producers reproduce a type escape, an exception-flow row and a hardcoded endpoint", () => {
    const taxonomies = new Set(reproduced.map((f) => f.taxonomy));
    expect([...taxonomies].some((t) => t.startsWith("M5 — Type escape") || t === "M5 — Unexplained @ts-ignore")).toBe(true);
    expect(taxonomies.has("M5 — Empty catch")).toBe(true);
    expect(taxonomies.has("M5 — Hardcoded deployment endpoint")).toBe(true);
  });

  it("scores every re-run producer's finding persistent and plans no ticket close for any row", async () => {
    const { out, report } = await verify(unfixed);
    const byId = new Map(report.results.map((r) => [r.findingId, r]));
    for (const f of reproduced) expect(byId.get(f.id)?.status, `${f.id} ${f.taxonomy}: ${byId.get(f.id)?.detail}`).toBe("persistent");
    expect(report.counts.resolved).toBe(0);
    expect(out).not.toContain("close  ticket");
  });

  it("scores a coverage disclosure unverifiable, naming its producer, and never plans its close", async () => {
    expect(disclosures.length).toBeGreaterThan(0);
    const { out, report } = await verify(unfixed);
    for (const f of disclosures) {
      const row = report.results.find((r) => r.findingId === f.id);
      expect(row?.status, f.taxonomy).toBe("unverifiable");
      expect(row?.detail, f.taxonomy).toContain("m5-polyglot-quality");
      expect(out).not.toContain(`close  ticket of ${f.id}`);
    }
  });

  it("scores a taxonomy no producer emits unverifiable with a reason naming the gap, and never plans its close", async () => {
    const { out, report } = await verify(unfixed);
    const row = report.results.find((r) => r.findingId === FORGED_ID);
    expect(row?.status).toBe("unverifiable");
    expect(row?.detail).toContain("No producer known to fix-verify owns this taxonomy");
    expect(out).not.toContain(`close  ticket of ${FORGED_ID}`);
  });
});

describe("fix-verify on a fixed copy of the same checkout (#1482)", () => {
  it("scores each re-run producer's finding resolved and plans exactly those ticket closes", async () => {
    const { out, report } = await verify(fixed);
    for (const f of reproduced) {
      const row = report.results.find((r) => r.findingId === f.id);
      expect(row?.status, `${f.id} ${f.taxonomy}: ${row?.detail}`).toBe("resolved");
      expect(row?.detail).toContain("re-run over");
      expect(out).toContain(`close  ticket of ${f.id}`);
    }
  });

  it("still never closes a disclosure row or the taxonomy no producer emits, even where the checkout is fixed", async () => {
    const { out, report } = await verify(fixed);
    for (const f of disclosures) {
      expect(report.results.find((r) => r.findingId === f.id)?.status, f.taxonomy).toBe("unverifiable");
      expect(out).not.toContain(`close  ticket of ${f.id}`);
    }
    expect(report.results.find((r) => r.findingId === FORGED_ID)?.status).toBe("unverifiable");
    expect(out).not.toContain(`close  ticket of ${FORGED_ID}`);
  });
});

// The same claim against the repo's own calibration target and its committed dry-run findings (the
// reproduction in #1482), so the verdicts are not only a property of the small planted checkout above.
describe("fix-verify on targets/calibration and a fixed copy of it (#1482)", () => {
  const calibration = join(REPO_ROOT, "targets/calibration");
  const calibrationFixed = join(dir, "calibration-fixed");
  const calibrationFindings = join(dir, "calibration-findings.json");
  const FIXED_FILES = ["src/m5-type-escape/unsafe.ts", "lib/admin.js"];
  let delivered: Finding[] = [];

  beforeAll(() => {
    const report = JSON.parse(readFileSync(join(REPO_ROOT, "dry-run/findings-report.json"), "utf8")) as { meta: unknown; findings: Finding[] };
    delivered = report.findings.filter((f) => /^M[568] — /.test(f.taxonomy) && f.category !== "Coverage");
    writeFileSync(calibrationFindings, JSON.stringify({ meta: report.meta, findings: delivered }));
    cpSync(calibration, calibrationFixed, { recursive: true, filter: (src) => !src.includes("node_modules") });
    plant(calibrationFixed, { "src/m5-type-escape/unsafe.ts": FIXED["src/unsafe.ts"]!, "lib/admin.js": FIXED["lib/admin.js"]! });
  });

  const fileOf = (f: Finding): string => f.location.replace(/:\d+$/, "");

  it("scores every re-run M5, M6 and M8 finding persistent on the unfixed calibration target and plans no close", async () => {
    expect(delivered.length).toBeGreaterThan(20);
    const { out, report } = await verify(calibration, calibrationFindings);
    for (const f of delivered) {
      const row = report.results.find((r) => r.findingId === f.id);
      expect(row?.status, `${f.id} ${f.taxonomy} @ ${f.location}: ${row?.detail}`).toBe("persistent");
    }
    expect(out).not.toContain("close  ticket");
  });

  it("resolves exactly the findings in the files that were fixed and leaves every other row persistent", async () => {
    const { out, report } = await verify(calibrationFixed, calibrationFindings);
    const planted = delivered.filter((f) => FIXED_FILES.includes(fileOf(f)));
    expect(planted.map((f) => f.taxonomy)).toEqual(expect.arrayContaining(["M5 — Unexplained @ts-ignore", "M5 — Hardcoded deployment endpoint"]));
    for (const f of delivered) {
      const row = report.results.find((r) => r.findingId === f.id);
      const expected = FIXED_FILES.includes(fileOf(f)) ? "resolved" : "persistent";
      expect(row?.status, `${f.id} ${f.taxonomy} @ ${f.location}: ${row?.detail}`).toBe(expected);
      expect(out.includes(`close  ticket of ${f.id}`), f.id).toBe(expected === "resolved");
    }
  });
});

// "No finding at this file" is a clean verdict only for a file the detector examined. Each shape below
// reads as zero hits to a naive re-run yet nothing was examined, so the gate must score the row
// unverifiable (naming the file and why) and plan no ticket close. Every finding is produced by the
// real detectors over a planted checkout, then the real CLI is spawned against a DIFFERENT target.
describe("fix-verify never scores an unexamined file resolved", () => {
    const planted = (name: string, files: Record<string, string>): string => {
    const root = join(dir, name);
    plant(root, files);
    return root;
  };
  const producerFindings = (root: string, taxonomy: RegExp): Finding[] => {
    const context = new MechanicalScanContext(root);
    try {
      return runRegisteredMechanicalDetectors(context).findings.filter((f) => taxonomy.test(f.taxonomy) && f.category !== "Coverage");
    } finally {
      context.dispose();
    }
  };
  const write = (name: string, findings: Finding[]): string => {
    const path = join(dir, `${name}-findings.json`);
    writeFileSync(path, JSON.stringify({ meta: JSON.parse(readFileSync(findingsPath, "utf8")).meta as unknown, findings }));
    return path;
  };
  // The report a client reads: every row's status and detail, and the ticket write-back plan.
  const expectNothingClosed = async (target: string, findings: Finding[], reason: RegExp): Promise<void> => {
    expect(findings.length).toBeGreaterThan(0);
    const { out, report } = await verify(target, write(`u${verified.size}`, findings));
    expect(report.counts.resolved, out).toBe(0);
    for (const f of findings) {
      const row = report.results.find((r) => r.findingId === f.id);
      expect(row?.status, `${f.id} ${f.taxonomy}: ${row?.detail}`).toBe("unverifiable");
      expect(row?.detail, f.id).toMatch(reason);
      expect(out).not.toContain(`close  ticket of ${f.id}`);
    }
  };

  const typeEscape = /^M5 — (Type escape|Unexplained @ts-ignore)/;
  const unsafe = { "src/unsafe.ts": UNFIXED["src/unsafe.ts"]! };

  it("an empty target is unverifiable for every row, with no close planned", async () => {
    const empty = planted("empty", {});
    mkdirSync(empty, { recursive: true });
    await expectNothingClosed(empty, reproduced, /does not exist under/);
  });

  it("a target rooted one directory too deep is unverifiable for every row, with no close planned", async () => {
    await expectNothingClosed(join(unfixed, "src"), reproduced, /does not exist under/);
  });

  it("an unfixed file that carries one very long data line (skipped as generated) is unverifiable, not resolved", async () => {
    const original = planted("long-orig", unsafe);
    const findings = producerFindings(original, typeEscape);
    const longLine = `export const table = "${"0123456789abcdef".repeat(80)}";`;
    expect(longLine.length).toBeGreaterThan(1000);
    const target = planted("long-target", { "src/unsafe.ts": `${UNFIXED["src/unsafe.ts"]}${longLine}\n` });
    await expectNothingClosed(target, findings, /skipped as generated or minified source/);
  });

  it("an unfixed stylesheet that cannot be parsed is unverifiable, not resolved", async () => {
    const consumer = { "src/index.ts": "export const used = 'live-class';\n" };
    const original = planted("css-orig", { ...consumer, "src/app.css": ".live-class { color: red; }\n.dead-class { color: blue; }\n" });
    const findings = producerFindings(original, /^M5 — Unused CSS selector$/);
    expect(findings.map((f) => f.location.replace(/:\d+$/, ""))).toEqual(["src/app.css"]);
    const broken = planted("css-broken", { ...consumer, "src/app.css": ".live-class { color: red; }\n.dead-class { color: blue;\n" });
    await expectNothingClosed(broken, findings, /could not be parsed/);
    // The same gate does resolve the stylesheet once the dead selector is genuinely removed.
    const cleaned = planted("css-fixed", { ...consumer, "src/app.css": ".live-class { color: red; }\n" });
    const { out, report } = await verify(cleaned, write("css-fixed", findings));
    expect(report.results.map((r) => r.status), out).toEqual(findings.map(() => "resolved"));
  });

  it("an unfixed stylesheet with no source or markup left to judge it against is unverifiable, not resolved", async () => {
    const css = ".live-class { color: red; }\n.dead-class { color: blue; }\n";
    const original = planted("css-gap-orig", { "src/index.ts": "export const used = 'live-class';\n", "src/app.css": css });
    const findings = producerFindings(original, /^M5 — Unused CSS selector$/);
    expect(findings.length).toBeGreaterThan(0);
    // Same stylesheet, but the consumers are gone: the producer emits its not-assessed row and no defect rows.
    await expectNothingClosed(planted("css-gap-target", { "src/app.css": css }), findings, /nothing to judge|no source or markup/);
  });

  it("an engine finding (slop) at a file absent from the target is unverifiable, not resolved", async () => {
    const original = planted("slop-orig", { "src/handler.ts": "export async function GET(request: Request) {\n  return new Response('x');\n}\n" });
    const findings = detectSlopFindings(loadSources(original)).filter((f) => f.taxonomy === "M5 — Unused parameter");
    expect(findings.length).toBeGreaterThan(0);
    const wrongRoot = planted("slop-target", { "elsewhere/handler.ts": "export async function GET() {\n  return new Response('x');\n}\n" });
    await expectNothingClosed(wrongRoot, findings, /does not exist under/);
    // Control: where the file IS present and fixed, the same engine path still resolves it.
    const fixedTarget = planted("slop-fixed", { "src/handler.ts": "export async function GET() {\n  return new Response('x');\n}\n" });
    const { report } = await verify(fixedTarget, write("slop-fixed", findings));
    expect(report.results.map((r) => r.status)).toEqual(findings.map(() => "resolved"));
  });
});
