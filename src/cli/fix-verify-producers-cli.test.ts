// #1482: fix-verify must not turn "my engine never emits this taxonomy" into "the detector no longer
// fires". Before the fix every `M5 —` finding was re-run through the slop detector alone, so a type
// escape, an empty catch or a hardcoded endpoint on an UNFIXED checkout came back `resolved` and the
// write-back planned to close its ticket.
//
// The findings are produced by the real registered producers over the unfixed checkout (never
// hand-written), then the real CLI is spawned against the unfixed checkout and against a fixed copy,
// and the assertions read what a client sees: the status of each row and the ticket write-back plan.
import { spawn } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import type { GateReport } from "../fix/gate.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { loadSources } from "../detectors/load-sources.js";
import { M5_HARDCODED_SOURCE_COVERAGE_ID } from "../detectors/m5-hardcoded-deployment.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";
import { REPLAYED_M1_PRODUCERS, rerunOwner } from "../fix/rerun-engines.js";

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

// `tools` picks the PATH the CLI sees: undefined inherits this process's, a directory is searched first,
// and "none" leaves only an empty directory, so no Go, Rust or Python checker is installed (#1621).
function runCli(args: string[], tools?: string): Promise<{ out: string; code: number }> {
  return new Promise((resolveRun, rejectRun) => {
    const path = tools === undefined ? process.env.PATH : tools === "none" ? join(dir, "empty-bin") : `${tools}:${process.env.PATH}`;
    mkdirSync(join(dir, "empty-bin"), { recursive: true });
    const child = spawn(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/fix-verify.ts"), ...args], { cwd: REPO_ROOT, env: { ...process.env, PATH: path }, stdio: ["ignore", "pipe", "pipe"] });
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
function verify(target: string, findings = findingsPath, tools?: string): Promise<{ out: string; report: GateReport }> {
  const key = `${findings}\0${target}\0${tools ?? ""}`;
  const cached = verified.get(key);
  if (cached) return cached;
  const outPath = join(dir, `${verified.size}.json`);
  const run = runCli([findings, "--target", target, "--tracker", "jira", "--engagement", "x", "--out", outPath], tools).then(({ out, code }) => {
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
      expect(row?.detail, f.taxonomy).toContain(f.id === M5_HARDCODED_SOURCE_COVERAGE_ID ? "m5-hardcoded-deployment" : "m5-polyglot-quality");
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
  const producerFindings = (root: string, taxonomy: RegExp, options: Parameters<typeof runRegisteredMechanicalDetectors>[1] = {}): Finding[] => {
    const context = new MechanicalScanContext(root);
    try {
      return runRegisteredMechanicalDetectors(context, options).findings.filter((f) => taxonomy.test(f.taxonomy) && f.category !== "Coverage");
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
  const expectNothingClosed = async (target: string, findings: Finding[], reason: RegExp, tools?: string): Promise<void> => {
    expect(findings.length).toBeGreaterThan(0);
    const { out, report } = await verify(target, write(`u${verified.size}`, findings), tools);
    expect(report.counts.resolved, out).toBe(0);
    expect(out, "a reason names a path in Harvey's own checkout").not.toContain(REPO_ROOT);
    for (const f of findings) {
      const row = report.results.find((r) => r.findingId === f.id);
      expect(row?.status, `${f.id} ${f.taxonomy}: ${row?.detail}`).toBe("unverifiable");
      expect(row?.detail, f.id).toMatch(reason);
      // 424-S2-1: the reason reaches the client handoff, so it names no local path of the checkout.
      expect(row?.detail, f.id).not.toContain(resolve(target));
      expect(out).not.toContain(`close  ticket of ${f.id}`);
    }
  };

  const typeEscape = /^M5 — (Type escape|Unexplained @ts-ignore)/;
  const unsafe = { "src/unsafe.ts": UNFIXED["src/unsafe.ts"]! };

  it("an empty target is unverifiable for every row, with no close planned", async () => {
    const empty = planted("empty", {});
    mkdirSync(empty, { recursive: true });
    await expectNothingClosed(empty, reproduced, /does not exist in the checkout/);
  });

  it("a target rooted one directory too deep is unverifiable for every row, with no close planned", async () => {
    await expectNothingClosed(join(unfixed, "src"), reproduced, /does not exist in the checkout/);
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
    // The reason names the client's path, not one resolved against Harvey's working directory, and
    // keeps postcss's whole parse error (GitLab #1496).
    await expectNothingClosed(broken, findings, /the stylesheet could not be parsed \(src\/app\.css:2:1: Unclosed block\)/);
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

  // GitLab #1496: a parser that recovers instead of throwing turns a syntax error into an empty tree,
  // so the producer reports nothing and the row read as `resolved` with a planned close.
  it("an unfixed file with a stray backtick (the parser recovers to a template string) is unverifiable, not resolved", async () => {
    const findings = producerFindings(planted("parse-orig", unsafe), typeEscape);
    const target = planted("parse-broken", { "src/unsafe.ts": `\`\n${UNFIXED["src/unsafe.ts"]}` });
    const directive = findings.filter((f) => f.taxonomy === "M5 — Unexplained @ts-ignore");
    await expectNothingClosed(target, findings.filter((f) => !directive.includes(f)), /src\/unsafe\.ts no longer parses \(line \d+: Unterminated template literal\.\)/);
    // GitLab #2162: the directive is still in the broken file and is still read, so its row stays open.
    const { out, report } = await verify(target, write("parse-directive", directive));
    expect(report.results.map((r) => r.status), out).toEqual(["persistent"]);
    expect(out).not.toContain(`close  ticket of ${directive[0]!.id}`);
  });

  it("the same guard covers the exception-flow, hardcoded-deployment, M6 indicator and M8 producers, JS/TS and Python", async () => {
    const tests = {
      "src/orders.test.ts": "import { expect, it } from 'vitest';\nit('works', () => {\n  expect(true).toBe(true);\n});\n",
      "tests/test_orders.py": "def test_works():\n    assert True\n",
    };
    const equal = "export const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);\n";
    const original = planted("parse-multi-orig", { ...UNFIXED, ...tests, "src/equal.ts": equal });
    const findings = producerFindings(original, /^(M5 — (Empty catch|Hardcoded deployment endpoint)|M6 — Indicator: JSON deep-equal|M8 — )/, { handrolledIndicators: true });
    expect(new Set(findings.map((f) => f.location.replace(/:\d+$/, "")))).toEqual(new Set(["src/swallow.ts", "lib/admin.js", "src/equal.ts", "src/orders.test.ts", "tests/test_orders.py"]));
    const broken = planted("parse-multi-broken", {
      ...UNFIXED,
      "src/equal.ts": `\`${equal}`,
      "src/swallow.ts": `/* ${UNFIXED["src/swallow.ts"]}`,
      "lib/admin.js": `/* ${UNFIXED["lib/admin.js"]}`,
      "src/orders.test.ts": `\`${tests["src/orders.test.ts"]}`,
      "tests/test_orders.py": `"""\n${tests["tests/test_orders.py"]}`,
    });
    await expectNothingClosed(broken, findings, /no longer parses \((line \d+: |unterminated string literal opened at line 1)/);
  });

  // GitLab #1621 / #1633: the Python/Go/Rust producers are regexes with no parser, so a "fix" that leaves
  // the file uncompilable read as resolved. Each language is tested both ways: broken stays open, genuinely
  // fixed still resolves.
  const POLYGLOT = {
    "pkg/lib.go": 'package lib\n\nfunc Load() error {\n\tpanic("bad")\n}\n',
    "src/lib.rs": 'pub fn load(p: *const u8) {\n    unsafe { { let q = p.read(); Some(q).unwrap() } };\n    todo!("later");\n}\n',
    "src/handler.py": "def run():\n    try:\n        work()\n    except ValueError:\n        pass\n",
  };
  // A stub checker on PATH stands in for gofmt/rustfmt, which are not installed on every host: it fails any
  // file containing INVALID and passes the rest, so the plumbing is exercised without the real compiler.
  const stubChecker = (tool: string): string => {
    const bin = join(dir, `${tool}-stub-bin`);
    mkdirSync(bin, { recursive: true });
    // rustfmt is given its source on stdin, gofmt a path.
    // Not `< /dev/stdin`: on Linux that fails to reopen the socket Node hands a child as stdin.
    writeFileSync(join(bin, tool), '#!/bin/sh\nfor last; do :; done\nlabel="<stdin>"\n[ -f "$last" ] && label=$last\nbad=0\nscan() { while IFS= read -r l; do case "$l" in *INVALID*) bad=1;; esac; done; }\nif [ "$label" = "$last" ]; then scan < "$last"; else scan; fi\nif [ "$bad" = 1 ]; then echo "$label:3:1: stub syntax error" >&2; exit 2; fi\nexit 0\n');
    chmodSync(join(bin, tool), 0o755);
    return bin;
  };
  const LANGUAGES = [
    { name: "Go", file: "pkg/lib.go", taxonomy: /^M5 — Go library/, tool: "gofmt", stub: true,
      unbalanced: 'package lib\n\nfunc Load() error {\n\treturn errors.New("bad"\n', unbalancedReason: /pkg\/lib\.go no longer parses \(line \d: `[({]` is never closed/,
      invalid: "package lib\n\nINVALID\n", invalidReason: /pkg\/lib\.go no longer parses \(gofmt: pkg\/lib\.go:3:1: stub syntax error\)/,
      fixed: 'package lib\n\nimport "errors"\n\nfunc Load() error {\n\treturn errors.New("bad")\n}\n' },
    { name: "Rust", file: "src/lib.rs", taxonomy: /^M5 — Rust/, tool: "rustfmt", stub: true,
      unbalanced: 'pub fn load(p: *const u8) {\n    unsafe { { let q = p.read(); q.checked() } ;\n}\n', unbalancedReason: /src\/lib\.rs no longer parses \(line \d: `\{` is never closed/,
      invalid: "pub fn load() {\n    INVALID\n}\n", invalidReason: /src\/lib\.rs no longer parses \(rustfmt: src\/lib\.rs:3:1: stub syntax error\)/,
      fixed: "pub fn load(p: *const u8) -> Option<u8> {\n    Some(unsafe { p.read() })\n}\n" },
    { name: "Python", file: "src/handler.py", taxonomy: /^M5 — Python/, tool: "python3", stub: false,
      unbalanced: "def run():\n    try:\n        work(\n    except ValueError as error:\n        raise RuntimeError() from error\n", unbalancedReason: /src\/handler\.py no longer parses \(line \d: /,
      invalid: "def run()\n    try:\n        work()\n    except ValueError as error:\n        raise RuntimeError() from error\n", invalidReason: /src\/handler\.py no longer parses \(python3: line 1: /,
      fixed: "def run():\n    try:\n        work()\n    except ValueError as error:\n        raise RuntimeError() from error\n" },
  ];
  describe.each(LANGUAGES)("$name regex-scored finding", ({ name, file, taxonomy, tool, stub, unbalanced, unbalancedReason, invalid, invalidReason, fixed }) => {
    const slug = name.toLowerCase();
    const original = (): Finding[] => producerFindings(planted(`${slug}-poly-orig`, POLYGLOT), taxonomy).filter((f) => f.location.startsWith(`${file}:`));
    const tools = (): string | undefined => (stub ? stubChecker(tool) : undefined);

    it("is unverifiable when the file's delimiters no longer balance", async () => {
      await expectNothingClosed(planted(`${slug}-poly-unbalanced`, { ...POLYGLOT, [file]: unbalanced }), original(), unbalancedReason, "none");
    });

    it("is unverifiable when the delimiters balance but the language's checker rejects the file", async () => {
      await expectNothingClosed(planted(`${slug}-poly-invalid`, { ...POLYGLOT, [file]: invalid }), original(), invalidReason, tools());
    });

    it("resolves a genuinely fixed file when the checker is present", async () => {
      const findings = original();
      expect(findings.length).toBeGreaterThan(0);
      const { out, report } = await verify(planted(`${slug}-poly-fixed`, { ...POLYGLOT, [file]: fixed }), write(`${slug}-poly-fixed`, findings), tools());
      expect(report.results.map((r) => r.status), out).toEqual(findings.map(() => "resolved"));
    });

    it("is unverifiable, naming the missing checker, when it is not installed, even for a fixed file", async () => {
      await expectNothingClosed(planted(`${slug}-poly-absent`, { ...POLYGLOT, [file]: fixed }), original(), new RegExp(`could not be confirmed to parse \\(${name} checker \\(${tool}\\) not installed on the audit host; a file that compiles cannot be confirmed\\)`), "none");
    });
  });

  it("an engine finding (slop) in a file that no longer parses is unverifiable, not resolved", async () => {
    const handler = "export async function GET(request: Request) {\n  return new Response('x');\n}\n";
    const findings = detectSlopFindings(loadSources(planted("slop-parse-orig", { "src/handler.ts": handler }))).filter((f) => f.taxonomy === "M5 — Unused parameter");
    expect(findings.length).toBeGreaterThan(0);
    await expectNothingClosed(planted("slop-parse-broken", { "src/handler.ts": `\`\n${handler}` }), findings, /no longer parses \(line \d+: Unterminated template literal\.\)/);
  });

  it("an engine finding (slop) at a file absent from the target is unverifiable, not resolved", async () => {
    const original = planted("slop-orig", { "src/handler.ts": "export async function GET(request: Request) {\n  return new Response('x');\n}\n" });
    const findings = detectSlopFindings(loadSources(original)).filter((f) => f.taxonomy === "M5 — Unused parameter");
    expect(findings.length).toBeGreaterThan(0);
    const wrongRoot = planted("slop-target", { "elsewhere/handler.ts": "export async function GET() {\n  return new Response('x');\n}\n" });
    await expectNothingClosed(wrongRoot, findings, /does not exist in the checkout/);
    // Control: where the file IS present and fixed, the same engine path still resolves it.
    const fixedTarget = planted("slop-fixed", { "src/handler.ts": "export async function GET() {\n  return new Response('x');\n}\n" });
    const { report } = await verify(fixedTarget, write("slop-fixed", findings));
    expect(report.results.map((r) => r.status)).toEqual(findings.map(() => "resolved"));
  });

});

// GitLab #1493, under the GitLab #1620 operator ruling (c): the M1 registry producers are replayed,
// and an M1 row is judged against the whole producer output. Each producer has a measured pair (the
// unfixed checkout scores `persistent`, a fixed one `resolved`), and a defect moved to another file,
// or a file the producer's own disclosure says it did not judge, plans no close.
describe("fix-verify replays the M1 registry producers (#1493, #1620 ruling (c))", () => {
  const meta = (): unknown => JSON.parse(readFileSync(findingsPath, "utf8")).meta;
  const writeFindings = (name: string, findings: Finding[]): string => {
    const path = join(dir, `${name}-findings.json`);
    writeFileSync(path, JSON.stringify({ meta: meta(), findings }));
    return path;
  };
  const m1Rows = (root: string): Finding[] => {
    const context = new MechanicalScanContext(root);
    try {
      return runRegisteredMechanicalDetectors(context).findings.filter((f) => {
        const owner = rerunOwner(f);
        return owner.kind === "producer" && owner.producer.module === "M1";
      });
    } finally {
      context.dispose();
    }
  };
  const producerOf = (f: Finding): string => {
    const owner = rerunOwner(f);
    return owner.kind === "producer" ? owner.producer.id : "";
  };
  const plantAt = (name: string, files: Record<string, string>): string => {
    const root = join(dir, name);
    plant(root, files);
    return root;
  };

  describe("on targets/calibration and a copy with each finding's file emptied", () => {
    const calibration = join(REPO_ROOT, "targets/calibration");
    const emptied = join(dir, "m1-calibration-emptied");
    let rows: Finding[] = [];
    let rowsPath = "";

    beforeAll(() => {
      // The delivered rows come from the committed dry-run report (as in the #1482 block above), not a
      // fresh registry run: that is seconds of synchronous CPU, which overran this hook's window under load.
      const report = JSON.parse(readFileSync(join(REPO_ROOT, "dry-run/findings-report.json"), "utf8")) as { findings: Finding[] };
      rows = report.findings.filter((f) => {
        const owner = rerunOwner(f);
        return owner.kind === "producer" && owner.producer.module === "M1";
      });
      rowsPath = writeFindings("m1-calibration", rows);
      cpSync(calibration, emptied, { recursive: true, filter: (src) => !src.includes("node_modules") });
      for (const file of new Set(rows.map((f) => f.location.replace(/:\d+$/, "")))) {
        writeFileSync(join(emptied, file), /\.[cm]?[jt]sx?$/.test(file) ? "export {};\n" : "");
      }
    });

    it("every replayed M1 producer but env-schema has a row here, and every row is persistent unfixed with no close planned", async () => {
      const producers = new Set(rows.map(producerOf));
      expect([...REPLAYED_M1_PRODUCERS].filter((id) => !producers.has(id))).toEqual(["env-schema"]);
      const { out, report } = await verify(calibration, rowsPath);
      for (const f of rows) {
        const row = report.results.find((r) => r.findingId === f.id);
        expect(row?.status, `${f.id} ${producerOf(f)} @ ${f.location}: ${row?.detail}`).toBe("persistent");
      }
      expect(out).not.toContain("close  ticket");
    });

    it("each producer's rows resolve once the file is emptied; only leftover-auth's path-keyed rows stay persistent, and none is unverifiable", async () => {
      const { out, report } = await verify(emptied, rowsPath);
      const resolvedBy = new Set<string>();
      for (const f of rows) {
        const row = report.results.find((r) => r.findingId === f.id);
        const detail = `${f.id} ${producerOf(f)} @ ${f.location}: ${row?.detail}`;
        expect(row?.status, detail).not.toBe("unverifiable");
        if (row?.status === "persistent") {
          expect(producerOf(f), detail).toBe("leftover-auth");
          expect(row.detail, detail).toContain("still firing");
        } else {
          expect(row?.status, detail).toBe("resolved");
          expect(out, detail).toContain(`close  ticket of ${f.id}`);
          resolvedBy.add(producerOf(f));
        }
      }
      expect([...REPLAYED_M1_PRODUCERS].filter((id) => !resolvedBy.has(id))).toEqual(["env-schema"]);
    });
  });

  const app = 'import express from "express";\nconst app = express();\napp.get("/", (_q, r) => r.send("ok"));\nexport default app;\n';

  it("express-powered-by: a genuine fix resolves and plans the close", async () => {
    const findings = m1Rows(plantAt("m1-app-orig", { "src/app.ts": app })).filter((f) => producerOf(f) === "express-powered-by");
    expect(findings.map((f) => f.id)).toEqual([expect.stringMatching(/^SEC-POWERED-BY-/)]);
    const fixedApp = plantAt("m1-app-fixed", { "src/app.ts": app.replace("const app = express();\n", 'const app = express();\napp.disable("x-powered-by");\n') });
    const { out, report } = await verify(fixedApp, writeFindings("m1-app", findings));
    expect(report.results.map((r) => r.status), out).toEqual(["resolved"]);
    expect(out).toContain(`close  ticket of ${findings[0]!.id}`);
  });

  it("express-powered-by: the same defect moved to another file is unverifiable, naming where it now fires, and plans no close", async () => {
    const findings = m1Rows(plantAt("m1-move-orig", { "src/app.ts": app })).filter((f) => producerOf(f) === "express-powered-by");
    const moved = plantAt("m1-move-target", { "src/app.ts": 'export { default } from "./server";\n', "src/server.ts": app });
    const { out, report } = await verify(moved, writeFindings("m1-move", findings));
    expect(report.results.map((r) => r.status), out).toEqual(["unverifiable"]);
    expect(report.results[0]?.detail).toMatch(/no longer fires at src\/app\.ts, but producer express-powered-by now reports this class at src\/server\.ts \(1 now, 0 delivered\)/);
    expect(out).not.toContain("close  ticket");
  });

  // The whole-output comparison counts per file against what was DELIVERED there: another delivered
  // row of the class still open elsewhere does not block a close, and a defect moved into a file that
  // already had one does.
  it("express-powered-by: with two delivered apps, fixing one closes it while the other stays open", async () => {
    const admin = app.replace("const app", "const adminApp").replace(/app\.get/, "adminApp.get").replace("export default app", "export const adminServer = adminApp");
    const original = { "src/app.ts": app, "src/admin.ts": admin };
    const findings = m1Rows(plantAt("m1-two-orig", original)).filter((f) => producerOf(f) === "express-powered-by");
    expect(findings.map((f) => f.location.replace(/:\d+$/, "")).sort()).toEqual(["src/admin.ts", "src/app.ts"]);
    const fixedOne = await verify(plantAt("m1-two-fixed", { ...original, "src/app.ts": app.replace("const app = express();\n", 'const app = express();\napp.disable("x-powered-by");\n') }), writeFindings("m1-two", findings));
    const status = (file: string) => fixedOne.report.results.find((r) => r.location.startsWith(file))?.status;
    expect([status("src/app.ts"), status("src/admin.ts")], fixedOne.out).toEqual(["resolved", "persistent"]);
  });

  // A producer that reports each call (prisma-tenant-scope) shows a defect moved into a file that
  // already had a delivered one as a higher count there. A producer that reports once per file
  // (express-powered-by) shows the same count there, which is the bound of the ruling's own rule ("a file where no
  // delivered finding of that taxonomy sits").
  it("prisma-tenant-scope: a call moved into a file that already had a delivered one plans no close", async () => {
    const call = (fn: string) => `export async function ${fn}(id: string) {\n  return prisma.task.findUnique({ where: { id } });\n}\n`;
    const head = 'import { prisma } from "./client";\n';
    const original = { "src/db/a.ts": head + call("getA"), "src/db/b.ts": head + call("getB") };
    const findings = m1Rows(plantAt("m1-prisma-two-orig", original)).filter((f) => producerOf(f) === "prisma-tenant-scope");
    expect(findings.map((f) => f.location.replace(/:\d+$/, "")).sort()).toEqual(["src/db/a.ts", "src/db/b.ts"]);
    const movedIn = await verify(plantAt("m1-prisma-two-moved", { "src/db/a.ts": "export {};\n", "src/db/b.ts": head + call("getB") + call("getA") }), writeFindings("m1-prisma-two", findings));
    const row = (file: string) => movedIn.report.results.find((r) => r.location.startsWith(file));
    expect([row("src/db/a.ts")?.status, row("src/db/b.ts")?.status], movedIn.out).toEqual(["unverifiable", "persistent"]);
    expect(row("src/db/a.ts")?.detail).toContain("src/db/b.ts (2 now, 1 delivered)");
    expect(movedIn.out).not.toContain("close  ticket");
  });

  // env-schema has no row on the calibration target, so its pair is measured on a planted schema/read
  // pair. Its fix sits in ANOTHER file (the schema), which the whole-tree replay scores correctly.
  const schema = 'import { createEnv } from "@t3-oss/env-nextjs";\nimport { z } from "zod";\nexport const env = createEnv({\n  server: { DATABASE_URL: z.string().url() },\n  runtimeEnv: { DATABASE_URL: process.env.DATABASE_URL },\n});\n';
  const reads = "export const config = () => ({ db: process.env.DATABASE_URL, mail: process.env.SENDGRID_API_KEY });\n";

  it("env-schema: unfixed persistent, fixed in the schema file resolved, and a read moved to another file unverifiable", async () => {
    const original = { "src/lib/env.ts": schema, "src/app/config.ts": reads };
    const findings = m1Rows(plantAt("m1-env-orig", original)).filter((f) => producerOf(f) === "env-schema");
    expect(findings.map((f) => f.id)).toEqual(["ENV-undeclared-read-SENDGRID_API_KEY"]);
    const path = writeFindings("m1-env", findings);
    expect((await verify(plantAt("m1-env-unfixed", original), path)).report.results.map((r) => r.status)).toEqual(["persistent"]);
    const declared = plantAt("m1-env-fixed", { ...original, "src/lib/env.ts": schema.replace("DATABASE_URL: z.string().url() }", "DATABASE_URL: z.string().url(), SENDGRID_API_KEY: z.string() }").replace("runtimeEnv: { DATABASE_URL: process.env.DATABASE_URL }", "runtimeEnv: { DATABASE_URL: process.env.DATABASE_URL, SENDGRID_API_KEY: process.env.SENDGRID_API_KEY }") });
    const fixed = await verify(declared, path);
    expect(fixed.report.results.map((r) => r.status), fixed.out).toEqual(["resolved"]);
    const moved = plantAt("m1-env-moved", { ...original, "src/app/config.ts": "export const config = () => ({ db: process.env.DATABASE_URL });\n", "src/app/mail.ts": "export const mailKey = () => process.env.SENDGRID_API_KEY;\n" });
    const after = await verify(moved, path);
    expect(after.report.results.map((r) => r.status), after.out).toEqual(["unverifiable"]);
    expect(after.report.results[0]?.detail).toContain("now reports this class at src/app/mail.ts");
    expect(after.out).not.toContain("close  ticket");
  });

  // prisma-tenant-scope is gated off wholesale by a tenant-scoping wrapper dependency, which turns every
  // call site into a line of its M1-WRAPPER-00 disclosure. A manifest change alone is not a fix.
  const repo = 'import { prisma } from "./client";\nexport async function getTask(id: string) {\n  return prisma.task.findUnique({ where: { id } });\n}\n';

  it("prisma-tenant-scope: a wrapper dependency added to package.json is unverifiable (not judged), a scoped where resolves", async () => {
    const original = { "package.json": '{"name":"app"}\n', "src/db/task-repo.ts": repo };
    const findings = m1Rows(plantAt("m1-prisma-orig", original)).filter((f) => producerOf(f) === "prisma-tenant-scope");
    expect(findings).toHaveLength(1);
    const path = writeFindings("m1-prisma", findings);
    const gated = await verify(plantAt("m1-prisma-gated", { ...original, "package.json": '{"name":"app","dependencies":{"prisma-rls":"^1.0.0"}}\n' }), path);
    expect(gated.report.results.map((r) => r.status), gated.out).toEqual(["unverifiable"]);
    expect(gated.report.results[0]?.detail).toMatch(/producer prisma-tenant-scope did not judge src\/db\/task-repo\.ts on this run \(M1-WRAPPER-00/);
    expect(gated.out).not.toContain("close  ticket");
    const scoped = await verify(plantAt("m1-prisma-fixed", { ...original, "src/db/task-repo.ts": repo.replace("getTask(id: string)", "getTask(id: string, organizationId: string)").replace("findUnique({ where: { id } })", "findFirst({ where: { id, organizationId } })") }), path);
    expect(scoped.report.results.map((r) => r.status), scoped.out).toEqual(["resolved"]);
  });

  it("every M1 registry producer is in exactly one of the replayed and withheld tables", () => {
    const m1 = MECHANICAL_DETECTORS.filter((d) => d.module === "M1").map((d) => d.id);
    expect(m1.filter((id) => !REPLAYED_M1_PRODUCERS.has(id))).toEqual(["path-scope-disclosure", "unwalkable-source-disclosure"]);
  });
});

// GitLab #1620, the non-M1 half of ruling (c): outside M1 a close is withheld only when the replay
// reports a row of the same class at another file whose evidence matches the delivered one, so the
// moved defect is caught and a new, different instance elsewhere does not block a genuine fix.
describe("fix-verify withholds a close when a non-M1 defect moved to another file (GitLab #1620)", () => {
  const writeFindings = (name: string, findings: Finding[]): string => {
    const path = join(dir, `${name}-findings.json`);
    writeFileSync(path, JSON.stringify({ meta: JSON.parse(readFileSync(findingsPath, "utf8")).meta, findings }));
    return path;
  };
  const plantAt = (name: string, files: Record<string, string>): string => {
    const root = join(dir, name);
    plant(root, files);
    return root;
  };
  const typeEscapes = (): Finding[] => reproduced.filter((f) => f.location.startsWith("src/unsafe.ts:"));

  it("producer m5-type-escape: the same type escapes moved to another file are unverifiable and plan no close", async () => {
    const rows = typeEscapes();
    expect(rows.length).toBeGreaterThanOrEqual(2);
    const moved = plantAt("m5-moved", { "src/unsafe.ts": "export {};\n", "src/unsafe-moved.ts": UNFIXED["src/unsafe.ts"]! });
    const { out, report } = await verify(moved, writeFindings("m5-moved", rows));
    for (const r of report.results) {
      expect(r.status, `${r.findingId}: ${r.detail}`).toBe("unverifiable");
      expect(r.detail).toContain("producer m5-type-escape now reports this class with the same evidence at src/unsafe-moved.ts");
    }
    expect(out).not.toContain("close  ticket");
  });

  it("producer m5-type-escape: a genuine fix next to a different type escape elsewhere still resolves and plans the close", async () => {
    const rows = typeEscapes();
    const other = "declare const win: unknown;\nexport const handle = win as any as { id: string };\n// @ts-ignore\nexport const flag: number = win;\n";
    const target = plantAt("m5-fixed-other", { "src/unsafe.ts": FIXED["src/unsafe.ts"]!, "src/other.ts": other });
    const { out, report } = await verify(target, writeFindings("m5-fixed-other", rows));
    for (const r of report.results) {
      expect(r.status, `${r.findingId}: ${r.detail}`).toBe("resolved");
      expect(out).toContain(`close  ticket of ${r.findingId}`);
    }
  });

  it("engine slop: an unused parameter whose function moved to another file is unverifiable and plans no close", async () => {
    const handler = "export function handle(request: Request, tenantId: string) {\n  return new Response(request.url);\n}\n";
    const original = plantAt("slop-orig", { "src/handler.ts": handler });
    const rows = detectSlopFindings(loadSources(original)).filter((f) => f.taxonomy === "M5 — Unused parameter");
    expect(rows.map((f) => f.location)).toEqual(["src/handler.ts:1"]);
    const path = writeFindings("slop-moved", rows);
    const moved = await verify(plantAt("slop-moved", { "src/handler.ts": "export {};\n", "src/routes/handler.ts": handler }), path);
    expect(moved.report.results.map((r) => r.status), moved.out).toEqual(["unverifiable"]);
    expect(moved.report.results[0]?.detail).toContain("engine slop now reports this class with the same evidence at src/routes/handler.ts");
    expect(moved.out).not.toContain("close  ticket");
    const fixedHandler = await verify(plantAt("slop-fixed", { "src/handler.ts": handler.replace(", tenantId: string", "") }), path);
    expect(fixedHandler.report.results.map((r) => r.status), fixedHandler.out).toEqual(["resolved"]);
  });
});
