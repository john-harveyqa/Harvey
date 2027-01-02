// #544: jscpd (M4 duplication) runs WHOLE-REPO, not per-workspace. #519 had swept it into knip's
// per-workspace change, which on a monorepo structurally cannot see a block copy-pasted ACROSS
// workspaces — the most valuable duplication signal in a monorepo — and also silently dropped every
// workspace the shared discoverTargets glob can't expand (a `packages/**` double-star, #548). This
// drives the real CLI against a synthetic two-workspace monorepo whose only clone spans apps/web and
// a `packages/**` package: under per-workspace jscpd M4 sees nothing; under whole-repo it must find
// the cross-workspace pair. A regression back to per-workspace jscpd fails this test.

import { execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, hostname, tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, type Server } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding, ReportMeta } from "../findings.js";
import { AUDIT_MODULES, type AuditModule } from "../audit-coverage.js";
import { runAudit, type ModuleRunner, type RunContext } from "../audit-runner.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { probeExec } from "../probe-exec.js";
import { digestObservedPaths, readCorpusScannerScope } from "../corpus-scanner-scope.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { toSarif } from "../sarif.js";
import { createQualityScanTestHarness } from "./quality-scan-test-support.js";
import { writeFakeJscpdPreload } from "../__tests__/fake-jscpd.js";
import { plantOverlongFolders } from "../__tests__/client-links.js";
import { buildHtml } from "../../report-template/render.mjs";
import { detectKnipSandbox } from "../scan/knip-sandbox.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "quality-scan.ts");

const harness = createQualityScanTestHarness();
// GitLab #2349: these fixtures are Harvey's own, so the helpers vouch for them. On a host with a sandbox knip still runs
// in it; on one without (Linux CI) the flag keeps the client-configuration behaviour these tests were written for.
const TRUSTED = "--trusted-checkout";
// 410-R1-2: the one sentence a sandboxed M5 run of a folder with no repository of its own adds to M5-SCOPE-00. The
// sandbox reads no ignore file above the folder; a run with no sandbox reads them, so its row does not say this.
const IGNORE_RULES_ABOVE = " The dead-code engine ran sandboxed with the audited folder as its whole view, so it applied only the audited folder's own ignore rules. Ignore rules above the audited folder, if any exist, were not applied, so build output, generated files or vendored code inside the folder may be reported as unused files; audit from the repository root, which run-audit passes for each app it audits, to apply them.";
// For a test that replaces or observes the knip executable, or whose fixture configuration writes into its checkout.
const UNSANDBOXED: NodeJS.ProcessEnv = { ...process.env, HARVEY_KNIP_SANDBOX: "unavailable" };
const { dirs, run: spawnCli } = harness;
afterEach(() => harness.cleanup());

// A block long/token-dense enough to clear jscpd's default min-lines/min-tokens gate, so an
// identical copy in two workspaces is reported as one cross-file clone.
const CLONED_BLOCK = `export function summarizeOrder(order: { items: { price: number; qty: number }[]; tax: number }) {
  let subtotal = 0;
  for (const item of order.items) {
    subtotal += item.price * item.qty;
  }
  const taxAmount = subtotal * order.tax;
  const total = subtotal + taxAmount;
  return {
    subtotal: Math.round(subtotal * 100) / 100,
    taxAmount: Math.round(taxAmount * 100) / 100,
    total: Math.round(total * 100) / 100,
    itemCount: order.items.reduce((n, i) => n + i.qty, 0),
  };
}
`;

function monorepoFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-cli-"));
  dirs.push(repo);
  writeFileSync(join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/*\n  - packages/**\n");
  writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture-root", private: true }));
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), text);
  };
  write("apps/web/package.json", JSON.stringify({ name: "web" }));
  write("apps/web/src/order.ts", CLONED_BLOCK);
  // packages/** — the double-star workspace discoverTargets doesn't even enumerate (#548); a
  // whole-repo jscpd walks it regardless of the workspace glob, a per-workspace one never sees it.
  write("packages/billing/package.json", JSON.stringify({ name: "@kit/billing" }));
  write("packages/billing/src/order.ts", CLONED_BLOCK);
  return repo;
}


async function runCli(repo: string, args: string[] = [], input?: string | null, env?: NodeJS.ProcessEnv, timeoutMs?: number): Promise<Finding[]> {
  const outPath = join(repo, "quality-out.json");
  await spawnCli("node_modules/.bin/tsx", [CLI, repo, ...args, TRUSTED, "--out", outPath], REPO_ROOT, input, { ...(env ? { env } : {}), ...(timeoutMs ? { timeoutMs } : {}) });
  return JSON.parse(readFileSync(outPath, "utf8")) as Finding[];
}

describe("quality-scan CLI — native duplication failures remain visible (#2102)", () => {
  it.each(["valid", "tiny", "missing", "malformed", "nonzero", "timeout"] as const)("delivers the %s adapter outcome and cleans the actual output directory", async (mode) => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-jscpd-failure-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    mkdirSync(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "duplication-failure-control", private: true }));
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    if (mode !== "tiny") writeFileSync(join(repo, "b.ts"), "export const b = 2;\n");
    const capture = join(fixture, "output-path.txt");
    const executable = join(fixture, "jscpd.cjs");
    writeFileSync(executable, `const fs=require('node:fs');const path=require('node:path');const args=process.argv.slice(2);
const out=args[args.indexOf('--output')+1];fs.writeFileSync(${JSON.stringify(capture)},out);
const mode=${JSON.stringify(mode)};
if(mode==='valid')fs.writeFileSync(path.join(out,'jscpd-report.json'),JSON.stringify({statistics:{total:{percentage:0,duplicatedLines:0,lines:2}},duplicates:[]}));
if(mode==='malformed')fs.writeFileSync(path.join(out,'jscpd-report.json'),'{broken JSON');
if(mode==='nonzero'){process.stderr.write('jscpd native failure canary');process.exitCode=7;}
if(mode==='timeout')setInterval(()=>{},1000);
`);
    const preload = join(fixture, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, executable);
    const output = join(fixture, "findings.json");
    const receipt = join(fixture, "scope.json");
    const stderr = await spawnCli(process.execPath, ["--require", preload, "--import", "tsx", CLI, repo,
      "--timeout", mode === "timeout" ? "0.5" : "5", "--out", output, "--scope-out", receipt], REPO_ROOT);
    const actualOutput = readFileSync(capture, "utf8");
    dirs.push(actualOutput);
    expect(existsSync(actualOutput)).toBe(false);
    const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
    const scope = readCorpusScannerScope(receipt, "quality-scan");
    const gap = findings.find((finding) => finding.id === "M4-99");
    if (mode === "valid") {
      expect(gap).toBeUndefined();
      expect(scope.observation).toMatchObject({ jscpd: { status: "completed" } });
    } else if (mode === "tiny") {
      // GitLab#3179: one file and no report is a completed run that compared nothing, which M4-99 says in those words.
      expect(gap).toMatchObject({ coverageClass: "core-not-run", title: "M4 duplication scan (jscpd) compared no file" });
      expect(scope.observation).toMatchObject({ jscpd: { status: "completed", comparedLines: 0 } });
    } else {
      const diagnostic = mode === "nonzero" ? "jscpd native failure canary"
        : mode === "timeout" ? "did not complete within 0.5s (timed out)"
          : mode === "missing" ? "no report" : "JSON";
      expect(gap).toMatchObject({ taxonomy: "M4 — Duplication", evidence: expect.stringContaining(diagnostic) });
      expect(stderr).toContain(diagnostic);
      expect(scope.observation).toMatchObject({ jscpd: { status: "incomplete" } });
      expect(gap?.impact).toContain("not a finding of zero duplication");
    }
  }, 30_000);
});

// GitLab #2253 and #2265: the M4 gap row's evidence reaches the client, so a failed duplication pass must not quote the
// operator's checkout or scratch directory, and a client entry the pass would not apply must say so in words.
describe("quality-scan CLI — the M4 gap reason a client reads (#2253, #2265)", () => {
  function duplicationFixture(extra: Record<string, string> = {}): { fixture: string; repo: string } {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-m4-reason-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    mkdirSync(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "m4-reason-control", private: true }));
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(repo, "b.ts"), "export const b = 2;\n");
    for (const [name, text] of Object.entries(extra)) writeFileSync(join(repo, name), text);
    return { fixture, repo };
  }

  async function m4Run(repo: string, fixture: string, preload?: string): Promise<{ gap: Finding | undefined; stderr: string }> {
    const output = join(fixture, "findings.json");
    const stderr = await spawnCli(process.execPath, [...(preload ? ["--require", preload] : []), "--import", "tsx", CLI, repo, "--timeout", "5", "--out", output], REPO_ROOT);
    return { gap: (JSON.parse(readFileSync(output, "utf8")) as Finding[]).find((finding) => finding.id === "M4-99"), stderr };
  }
  const m4Gap = async (repo: string, fixture: string, preload?: string): Promise<Finding | undefined> => (await m4Run(repo, fixture, preload)).gap;

  // GitLab#3199 (operator rulings 2026-12-20, "Not assessed" and "SQL and shell count"): measured on main 301437263, a tree of a
  // manifest, a lockfile and configuration read `M4 duplication: 0% (0/17 lines)`, no M4-99, and M4 examined. The runner's own
  // result goes through runAudit and assembleEngagementDocument here: a tree whose compared files are configuration and data
  // reads M4 not assessed and still delivers the M4-99 row and the clone found in two identical YAML files; a database-only
  // tree of SQL migrations is code, so M4 is assessed with its clone finding (review 197-R1-1: the not-assessed result used to
  // carry no findings, which dropped every M4 row of such a tree from the document).
  describe("a tree with no code compared, through the runner and the assembled document (GitLab#3199)", () => {
    const config: Record<string, string> = {
      "pnpm-lock.yaml": "lockfileVersion: 9\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n",
      "data.json": '{\n"x": 1,\n"y": 2,\n"z": [1,2,3],\n"w": "a"\n}\n',
    };
    const yamlBlock = Array.from({ length: 40 }, (_, i) => `setting_${i}: value_${i}\n`).join("");
    const sqlBlock = Array.from({ length: 12 }, (_, i) => `create table t${i} (id int primary key, name text not null);\nalter table t${i} enable row level security;\n`).join("");
    const meta = { client: "C", subtitle: "s", date: "2026-12-20", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
    const deliver = async (files: Record<string, string>) => {
      const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-m4-nocode-"));
      dirs.push(fixture);
      const repo = join(fixture, "target");
      mkdirSync(repo);
      writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "m4-no-code", private: true, dependencies: { a: "1.0.0" } }));
      for (const [name, text] of Object.entries(files)) {
        mkdirSync(dirname(join(repo, name)), { recursive: true });
        writeFileSync(join(repo, name), text);
      }
      const output = join(fixture, "findings.json");
      const counts = join(fixture, "counts.json");
      const stderr = await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "30", "--out", output, "--counts-out", counts], REPO_ROOT);
      const emitted = JSON.parse(readFileSync(output, "utf8")) as Finding[];
      const m4Runner = AUDIT_RUNNERS.find((runner) => runner.module === "M4")!;
      const others = AUDIT_MODULES.filter((module) => module !== "M4").map((module): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `ran ${module}` }) }));
      const env = { connected: false, dynamic: false, llm: false };
      const result = await runAudit([...others, m4Runner], {
        targetDir: repo, env, exists: existsSync, isGitRepoRoot: () => true, detectOrm: () => "unknown",
        exec: async (_command, argv) => {
          writeFileSync(argv[argv.indexOf("--counts-out") + 1]!, readFileSync(counts));
          return { ok: true, output: readFileSync(output, "utf8"), stderr };
        },
      } as RunContext);
      const document = assembleEngagementDocument(result.recorded, env, result.findings, meta);
      const m4 = result.recorded.find((row) => row.module === "M4")!;
      const clones = emitted.filter((finding) => /^M4-\d+$/.test(finding.id) && finding.id !== "M4-99");
      return { emitted, stderr, result, document, m4, clones };
    };

    it("reads M4 not assessed on configuration and data, delivers the M4-99 row and the clone of two identical YAML files", async () => {
      const got = await deliver({ ...config, "a/settings.yaml": yamlBlock, "b/settings.yaml": yamlBlock });
      expect(got.stderr).toContain("compared no file in a programming language");
      expect(got.clones.length).toBeGreaterThan(0);
      expect(got.m4.status).toBe("requires-live-run");
      expect(got.m4.reason).toContain("compared no file in a programming language");
      expect(got.m4.reason).not.toContain("manifest, lockfile, configuration or data files");
      const delivered = got.document.findings.filter((finding) => finding.id.startsWith("M4-"));
      const row = delivered.find((finding) => finding.id === "M4-99");
      expect(row?.title).toBe("M4 duplication scan (jscpd) compared no file in a programming language");
      expect(row?.evidence).toMatch(/it compared json 1 file, yaml \d+ files/);
      expect(row?.evidence).toMatch(/duplicate blocks? it found in those files (is|are) listed as findings/);
      expect(row?.evidence).not.toContain("no duplication of code was measured");
      for (const clone of got.clones) expect(delivered.map((finding) => finding.id)).toContain(clone.id);
      expect(got.document.coverage!.find((entry) => entry.module === "M4")!.status).toBe("requires-live-run");
    }, 120_000);

    it("reads M4 assessed on a database-only tree of SQL migrations, with its clone finding", async () => {
      const got = await deliver({ "supabase/migrations/001_a.sql": sqlBlock, "supabase/migrations/002_b.sql": sqlBlock });
      expect(got.stderr).not.toContain("compared no file in a programming language");
      expect(got.emitted.some((finding) => finding.id === "M4-99")).toBe(false);
      expect(got.clones.length).toBeGreaterThan(0);
      expect(got.m4.status).toBe("ran");
      for (const clone of got.clones) expect(got.document.findings.map((finding) => finding.id)).toContain(clone.id);
    }, 120_000);

    it("still reads M4 examined once the tree holds one source file beside the configuration", async () => {
      const got = await deliver({ ...config, "authored.ts": CLONED_BLOCK });
      expect(got.emitted.some((finding) => finding.id === "M4-99")).toBe(false);
      expect(got.m4.status).toBe("ran");
    }, 120_000);
  });

  // 361-R1-4: the client's reason is safe, and the operator's own log keeps what jscpd printed.
  it("keeps jscpd's own output in the operator's log and out of the client's M4 row", async () => {
    const { fixture, repo } = duplicationFixture();
    const executable = join(fixture, "jscpd.cjs");
    writeFileSync(executable, `process.stderr.write("jscpd crash at " + process.cwd() + "\\n");process.exitCode = 9;
`);
    const preload = join(fixture, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, executable);
    const { gap, stderr } = await m4Run(repo, fixture, preload);
    expect(stderr).toContain("jscpd crash at ");
    expect(stderr).toContain(realpathSync(repo));
    expect(JSON.stringify(gap)).not.toContain(realpathSync(repo));
    expect(gap?.evidence).toContain("the jscpd duplication engine exited with status 9: detail withheld");
  }, 60_000);

  // 361-R1-3: every refused shape reaches the report as the sentence, never the withheld fallback.
  it.each(["!/generated/**", "!src/{a,b}/keep.ts", "!\\\\windows\\\\path", "!\u0001control", "/" + "a/".repeat(3000)])("delivers the refusal of the entry %j whole to the M4 gap row", async (entry) => {
    const { fixture, repo } = duplicationFixture({ ".jscpd.json": JSON.stringify({ ignore: [entry] }) });
    const gap = await m4Gap(repo, fixture);
    expect(gap?.evidence).toMatch(/the jscpd ignore entry ".*" (starts with "!"|is \d+ characters long)/);
    expect(gap?.evidence).not.toContain("detail withheld");
    expect(gap?.evidence).toMatch(/(remove|shorten or remove) the entry in \.jscpd\.json/);
  }, 60_000);

  it("names no path of the operator's machine when jscpd exits non-zero and prints its own command line", async () => {
    const { fixture, repo } = duplicationFixture();
    const executable = join(fixture, "jscpd.cjs");
    writeFileSync(executable, `process.stderr.write("jscpd failed: " + process.argv.slice(1).join(" ") + " in " + process.cwd() + "\\n");process.exitCode = 7;
`);
    const preload = join(fixture, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, executable);
    const gap = await m4Gap(repo, fixture, preload);
    expect(gap?.evidence).toContain("the jscpd duplication engine exited with status 7");
    for (const operatorPath of [fixture, realpathSync(fixture), REPO_ROOT, tmpdir()]) expect(JSON.stringify(gap)).not.toContain(operatorPath);
  }, 60_000);

  it("refuses a negated client ignore entry in words instead of an analysed-nothing message", async () => {
    const { fixture, repo } = duplicationFixture({ ".jscpd.json": JSON.stringify({ ignore: ["!**/a.ts"] }) });
    const gap = await m4Gap(repo, fixture);
    expect(gap).toMatchObject({ taxonomy: "M4 — Duplication", evidence: expect.stringContaining('starts with "!"') });
    expect(gap?.evidence).toContain("the duplication pass was not run");
  }, 60_000);
});

// GitLab #2513: the CLI's own M4 pass takes runJscpd's default program (src/scan/jscpd-primed.mjs, GitLab #2474), which
// applies a client ignorePattern to every file whatever order jscpd reads them in. Three Java texts in each rotation over
// the same three names, so each text is the first file jscpd reads in one rotation: every rotation must give the same
// clone findings. MEASURED 2026-12-03 on main a44741df2 through runJscpd with jscpd's own bin: two of the three rotations
// split the X-Y clone at `trace(1) +` as well, so a CLI that passed `node_modules/.bin/jscpd` again would fail here.
describe("quality-scan CLI — a client ignorePattern gives one clone list whatever the file order (#2513)", () => {
  const rows = (n: number, row: (i: number) => string): string => Array.from({ length: n }, (_, i) => row(i)).join("\n");
  const shared = (gap: string): string => [
    rows(8, (i) => `    int r${i} = alpha(${i}, "a${i}") + beta(${i});`), "    int site = trace(1) + gamma(7);",
    rows(8, (i) => `    int s${i} = delta(${i}, "d${i}") - eps(${i});`), `    int t = trace(2)${gap}+ g(8);`,
    rows(8, (i) => `    int u${i} = zeta(${i}, "z${i}") / eta(${i});`),
  ].join("\n");
  const other = rows(14, (i) => `    long q${i} = other(${i}, "o${i}") * more(${i});`);
  const own = (tag: string): string => rows(14, (i) => `    String ${tag}${i} = "${tag}-${i}-unique-${i * 7}" + ${tag}x(${i});`);
  const TEXTS: Record<string, string> = {
    X: `class X { void f() {\n${shared(" ")}\n${other}\n} }\n`,
    Y: `class Y { void f() {\n${shared("  ")}\n${own("yy")}\n} }\n`,
    Z: `class Z { void f() {\n${own("zz")}\n${other}\n} }\n`,
  };
  const NAMES = ["a.java", "b.java", "c.java"];

  /** The CLI's M4 clone findings for one rotation, each file named by the text it holds. */
  async function cloneFindings(rotation: string[], config: object): Promise<string[]> {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-2513-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    mkdirSync(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "ignore-pattern-order", private: true }));
    rotation.forEach((label, i) => writeFileSync(join(repo, NAMES[i]!), TEXTS[label]!));
    writeFileSync(join(repo, ".jscpd.json"), JSON.stringify(config));
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, TRUSTED, "--out", output], REPO_ROOT);
    const label = (name: string): string => rotation[NAMES.indexOf(name)]!;
    return (JSON.parse(readFileSync(output, "utf8")) as Finding[])
      .filter((finding) => finding.title.startsWith("Duplicated code"))
      .map((finding) => finding.location.split(" ↔ ").map((side) => side.replace(/^([^:]+)/, (name) => label(name))).sort().join(" <-> ")).sort();
  }

  it("gives every rotation the same clone findings under a pattern that matches, and the pattern splits a clone", async () => {
    const config = { ignorePattern: ["trace\\(\\d\\)\\s*\\+"] };
    const runs: string[][] = [];
    for (const rotation of [["X", "Y", "Z"], ["Y", "Z", "X"], ["Z", "X", "Y"]]) runs.push(await cloneFindings(rotation, config));
    for (const run of runs.slice(1)) expect(run).toEqual(runs[0]);
    expect(runs[0]).toEqual(["X:1-19 <-> Y:1-19", "X:19-28 <-> Y:19-28", "X:27-42 <-> Z:15-30"]);
    // Without the pattern the X-Y block is one clone: the split above is the pattern's.
    expect(await cloneFindings(["X", "Y", "Z"], {})).toEqual(["X:1-28 <-> Y:1-28", "X:27-42 <-> Z:15-30"]);
  }, 120_000);
});

// GitLab #2316: a client `pattern` made jscpd read the operator's sibling folder, and its paths and code reached the client's
// M4 findings (MEASURED on main: M4-01 named ../operator-sibling/secret/one.ts and quoted its code). The marker is made up.
describe("quality-scan CLI — a client jscpd setting cannot reach outside the target (#2316)", () => {
  const MARKER = "fake-other-client-value-q7z";
  function siblingFixture(settings: Record<string, unknown>, where: ".jscpd.json" | "package.json"): { fixture: string; repo: string; outside: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2316-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const outside = join(fixture, "operator-sibling");
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(outside, "secret"), { recursive: true });
    const marked = CLONED_BLOCK.replace("let subtotal = 0;", `let subtotal = 0; const token = "${MARKER}";`);
    writeFileSync(join(outside, "secret", "one.ts"), marked);
    writeFileSync(join(outside, "secret", "two.ts"), marked);
    writeFileSync(join(repo, "src", "a.ts"), CLONED_BLOCK);
    writeFileSync(join(repo, "src", "b.ts"), CLONED_BLOCK);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "m4-2316", private: true, ...(where === "package.json" ? { jscpd: settings } : {}) }));
    if (where === ".jscpd.json") writeFileSync(join(repo, ".jscpd.json"), JSON.stringify(settings));
    return { fixture, repo, outside };
  }
  async function findingsFor(repo: string, fixture: string): Promise<{ findings: Finding[]; text: string }> {
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", TRUSTED, "--out", output], REPO_ROOT);
    const text = readFileSync(output, "utf8");
    return { findings: JSON.parse(text) as Finding[], text };
  }

  // !363 363-R1-1/363-S1-1: the quoted spellings jscpd's brace expansion turns into "./../..." are refused by the pattern
  // check itself, with its own sentence, not caught later by the report backstop.
  it.each([
    [".jscpd.json", "../operator-sibling/**/*", 'holds "..", which this scan does not apply'],
    ["package.json", "../**/*.ts", 'holds "..", which this scan does not apply'],
    [".jscpd.json", "'.'./operator-sibling/**/*.{ts,js}", "reaches outside the scanned folder once the duplication engine expands it"],
    ["package.json", "{src,.\".\"/operator-sibling}/**/*.ts", "reaches outside the scanned folder once the duplication engine expands it"],
  ] as const)("refuses a %s pattern %s, and the sibling's path and code are in no finding", async (where, pattern, why) => {
    const { fixture, repo, outside } = siblingFixture({ pattern }, where);
    const { findings, text } = await findingsFor(repo, fixture);
    // The refusal quotes the client's own pattern; the sibling's files, code and absolute path appear nowhere.
    for (const leaked of ["operator-sibling/secret", "one.ts", MARKER, outside]) expect(text).not.toContain(leaked);
    expect(findings.find((finding) => finding.id === "M4-99")?.evidence).toContain(`the jscpd pattern ${JSON.stringify(pattern)} ${why}, so the duplication pass was not run`);
    expect(findings.some((finding) => finding.title.startsWith("Duplicated code"))).toBe(false);
  }, 120_000);

  it("names the settings it did not apply in M4-CONFIG-00, grades the target, and writes nothing outside it", async () => {
    const { fixture, repo } = siblingFixture({ output: "../outside-report", reporters: ["html", "json"], threshold: 1, store: "../../payload" }, ".jscpd.json");
    const { findings } = await findingsFor(repo, fixture);
    expect(findings.find((finding) => finding.id === "M4-99")).toBeUndefined();
    expect(findings.some((finding) => finding.location.includes("src/a.ts"))).toBe(true);
    expect(findings.find((finding) => finding.id === "M4-CONFIG-00")?.evidence).toContain('this scan did not apply: "output", "reporters", "store", "threshold".');
    expect(existsSync(join(fixture, "outside-report"))).toBe(false);
  }, 120_000);
});

describe("quality-scan CLI — jscpd runs whole-repo so cross-workspace clones are detected (#544)", () => {
  // 30s: drives the real CLI end-to-end (jscpd whole-repo + per-workspace knip on the now-enumerated
  // packages/** workspace, #548) as a child process — well over vitest's 5s default under load.
  it("finds a clone spanning apps/web and a packages/** workspace", async () => {
    const findings = await runCli(monorepoFixture());
    const crossWorkspace = findings.filter(
      (f) => f.taxonomy.startsWith("M4 —") && f.location.includes("apps/web") && f.location.includes("packages/billing"),
    );
    expect(crossWorkspace.length).toBeGreaterThan(0);
  }, 30000);

  // #580: this target has NO vite markers and a healthy (mostly-used) file set — the disclosure
  // must stay silent on a target that never asked the question, matching "a normal Vite target
  // with the plugin active is unaffected" from a non-Vite target's side too.
  it("does not raise the M5-99 entry-uncertain disclosure on a normal, non-Vite target", async () => {
    const findings = await runCli(monorepoFixture());
    expect(findings.find((f) => f.id === "M5-99")).toBeUndefined();
  }, 30000);
});

describe("quality-scan CLI — rows over many unfollowed links stay bounded (GitLab#4091)", () => {
  it("names 20 source aliases in M4-99, M5-00 and M4-SCOPE-00 and says how many more there are", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quality-cli-"));
    dirs.push(root);
    const repo = join(root, "repo");
    mkdirSync(join(repo, "links"), { recursive: true });
    mkdirSync(join(root, "outside"));
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture" }));
    writeFileSync(join(repo, "order.ts"), CLONED_BLOCK);
    for (let n = 0; n < 30; n++) {
      writeFileSync(join(root, "outside", `o${n}.ts`), `export const v${n} = ${n};\n`);
      symlinkSync(join(root, "outside", `o${n}.ts`), join(repo, "links", `l${n}.ts`));
    }

    const findings = await runCli(repo);

    for (const [id, rest] of [["M4-99", "10 more source alias(es) are not named here (30 in all)"], ["M5-00", "10 more source alias(es) are not named here (30 in all)"], ["M4-SCOPE-00", "10 more excluded path(s), covering 10 file(s), are not named here"]] as const) {
      const evidence = findings.find((finding) => finding.id === id)?.evidence ?? "";
      expect(evidence, id).toContain(rest);
      expect(new Set(evidence.match(/Source alias links\/l\d+\.ts/g)), id).toHaveProperty("size", 20);
    }
  });
});

// GitLab#4210: run-audit reads quality-scan's rows from captured stdout, so a row past the capture limit leaves M4 and M5
// not assessed. Each tree below did that: long names, thousands of gaps that are not source aliases, and one knip run
// whose gaps were written once per workspace.
describe("run-audit grades M4 on trees whose gap rows passed the capture limit (GitLab#4210)", () => {
  function tree(): { root: string; repo: string } {
    const root = mkdtempSync(join(tmpdir(), "harvey-quality-cli-"));
    dirs.push(root);
    const repo = join(root, "repo");
    mkdirSync(repo);
    mkdirSync(join(root, "outside"));
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture" }));
    writeFileSync(join(repo, "order.ts"), CLONED_BLOCK);
    for (let n = 0; n < 30; n++) writeFileSync(join(root, "outside", `o${n}.ts`), `export const v${n} = ${n};\n`);
    return { root, repo };
  }
  const linkOut = (root: string, folder: string): void => {
    mkdirSync(folder, { recursive: true });
    for (let n = 0; n < 30; n++) symlinkSync(join(root, "outside", `o${n}.ts`), join(folder, `l${n}.ts`));
  };

  // The M4 and M5 runners with no findings folder, so each reads the rows from the child's captured output.
  async function audit(repo: string) {
    const ctx: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, exists: existsSync,
      exec: (command, argv, options) => probeExec(command, argv, { ...options, cwd: REPO_ROOT }),
    };
    const runners = AUDIT_MODULES.map((module): ModuleRunner => module === "M4" || module === "M5" ? AUDIT_RUNNERS.find((runner) => runner.module === module)! : { module, producers: [], run: () => ({ status: "ran", detail: `stub ${module}` }) });
    const result = await runAudit(runners, ctx);
    const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, META);
    const m4 = result.recorded.find((row) => row.module === "M4")!;
    const m5 = result.recorded.find((row) => row.module === "M5")!;
    // M4-99 is a delivered finding; a knip that counted no workspace delivers M5-00's text as M5's coverage reason.
    const m4Row = document.findings.find((finding) => finding.id.split("@")[0] === "M4-99")?.evidence ?? "";
    const report = buildHtml(document).replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
    return { m4, m5, rows: { "M4-99": m4Row, "M5-00": m5.reason ?? "" }, report };
  }
  const graded = ({ m4, m5 }: Awaited<ReturnType<typeof audit>>): void => {
    expect(m4.reason ?? "").not.toContain("output-limit-exceeded");
    expect(m5.reason ?? "").not.toContain("output-limit-exceeded");
    expect(m4.status, m4.reason).toBe("partial");
  };

  // Skipped on macOS: its paths stop at 1,024 bytes, short of what passes the capture limit.
  it.skipIf(process.platform === "darwin")("thirty links under a folder path of control characters", async () => {
    const { root, repo } = tree();
    linkOut(root, join(repo, ...Array.from({ length: 16 }, () => "\u0001".repeat(243))));
    const run = await audit(repo);
    graded(run);
    for (const id of ["M4-99", "M5-00"] as const) {
      expect(run.rows[id], id).toContain("10 more source alias(es) are not named here (30 in all)");
      // A name that is to be cut drops its terminal controls first, which leaves these names short.
      expect(run.rows[id].length, id).toBeLessThan(100_000);
    }
    expect(run.report).toContain("10 more source alias(es) are not named here (30 in all)");
  }, 120_000);

  it("3,000 folders each holding a tsconfig.json that does not parse", async () => {
    const { repo } = tree();
    for (let n = 0; n < 3_000; n++) {
      mkdirSync(join(repo, `p${n}`));
      writeFileSync(join(repo, `p${n}`, "tsconfig.json"), "{ nope");
    }
    const run = await audit(repo);
    graded(run);
    for (const id of ["M4-99", "M5-00"] as const) expect(run.rows[id], id).toContain("5980 more unresolved source configuration gap(s) are not named here (6000 in all)");
    expect(run.report).toContain("5980 more unresolved source configuration gap(s) are not named here (6000 in all)");
  }, 180_000);

  // With no root knip configuration each workspace is its own run, and each names its paths from its own folder.
  it("the same broken tsconfig.json in 25 workspaces, each its own knip run: as many gaps in M5-00 as in M4-99", async () => {
    const { repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*"] }));
    for (let n = 0; n < 25; n++) {
      const member = join(repo, "packages", `w${String(n).padStart(2, "0")}`);
      mkdirSync(join(member, "broken"), { recursive: true });
      writeFileSync(join(member, "package.json"), JSON.stringify({ name: `w${n}` }));
      writeFileSync(join(member, "index.ts"), `export const a${n} = ${n};\n`);
      writeFileSync(join(member, "broken", "tsconfig.json"), "{ nope");
    }
    const findings = await runCli(repo, [], undefined, undefined, 120_000);
    const evidence = (id: string): string => findings.find((finding) => finding.id === id)?.evidence ?? "";
    expect(evidence("M4-99")).toContain("30 more unresolved source configuration gap(s) are not named here (50 in all)");
    expect(evidence("M5-00")).toContain("30 more unresolved source configuration gap(s) are not named here (50 in all, across 25 workspace(s))");
  }, 150_000);

  // The inventory hands each workspace's run the gaps of a configuration above it, written from that workspace's folder.
  it("one broken root tsconfig.json over 12 workspaces, each its own knip run: one file's gaps, and a workspace's own still named", async () => {
    const { repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*"] }));
    writeFileSync(join(repo, "tsconfig.json"), "{ nope");
    for (let n = 0; n < 12; n++) {
      const member = join(repo, "packages", `w${String(n).padStart(2, "0")}`);
      mkdirSync(member, { recursive: true });
      writeFileSync(join(member, "package.json"), JSON.stringify({ name: `w${n}` }));
      writeFileSync(join(member, "index.ts"), `export const a${n} = ${n};\n`);
    }
    mkdirSync(join(repo, "packages", "w11", "own"));
    writeFileSync(join(repo, "packages", "w11", "own", "tsconfig.json"), "{ nope");
    const findings = await runCli(repo, [], undefined, undefined, 120_000);
    const evidence = (id: string): string => findings.find((finding) => finding.id === id)?.evidence ?? "";
    const gaps = (id: string): string[] => (evidence(id).match(/[\w./]*tsconfig\.json: TypeScript (?:effective )?configuration/g) ?? []).sort();
    expect(gaps("M4-99")).toHaveLength(4);
    expect(gaps("M5-00")).toEqual(gaps("M4-99"));
    expect(evidence("M5-00")).toContain("packages/w11/own/tsconfig.json: TypeScript");
    expect(evidence("M5-00")).not.toContain("are not named here");
  }, 150_000);

  it("a root tsconfig.json extending a missing file, over workspaces at two depths: one gap, its path from the target", async () => {
    const { repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*", "packages/*/sub"] }));
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: "./base.json" }));
    for (let n = 0; n < 3; n++) {
      for (const member of [join(repo, "packages", `w${n}`), join(repo, "packages", `w${n}`, "sub")]) {
        mkdirSync(member, { recursive: true });
        writeFileSync(join(member, "package.json"), JSON.stringify({ name: `m${n}${member.length}` }));
        writeFileSync(join(member, "index.ts"), `export const a = ${n};\n`);
      }
    }
    const findings = await runCli(repo, [], undefined, undefined, 120_000);
    const evidence = (id: string): string => findings.find((finding) => finding.id === id)?.evidence ?? "";
    const reasons = (id: string): string[] => evidence(id).match(/Cannot read file '[^']*base\.json'/g) ?? [];
    expect(reasons("M4-99").length).toBeGreaterThan(0);
    expect(reasons("M5-00")).toEqual(reasons("M4-99"));
    expect(evidence("M5-00")).not.toContain("../");
  }, 150_000);

  it("a link in a nested workspace to a sibling, and one to the broken root tsconfig.json: each path from the target", async () => {
    const { repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*", "packages/app/example"] }));
    writeFileSync(join(repo, "tsconfig.json"), "{ nope");
    for (const name of ["app", "app/example", "lib", "shared"]) {
      const member = join(repo, "packages", name);
      mkdirSync(join(member, "src"), { recursive: true });
      writeFileSync(join(member, "package.json"), JSON.stringify({ name: name.replace("/", "-") }));
      writeFileSync(join(member, "src", "index.ts"), "export const a = 1;\n");
    }
    symlinkSync("../../shared/src", join(repo, "packages", "app", "example", "shared"));
    symlinkSync("../../tsconfig.json", join(repo, "packages", "lib", "tsconfig.json"));
    const findings = await runCli(repo, [], undefined, undefined, 120_000);
    const evidence = findings.find((finding) => finding.id === "M5-00")?.evidence ?? "";
    expect(evidence).toContain("packages/app/example/shared: Source alias packages/app/example/shared resolves outside");
    expect(evidence).toContain("packages/lib/tsconfig.json: Source alias packages/lib/tsconfig.json resolves outside");
    expect(JSON.stringify(findings)).not.toContain(repo);
  }, 150_000);

  // The list of the workspaces a gap covers is long enough on its own to pass the limit when it stands before every gap.
  it.skipIf(process.platform === "darwin")("one knip run over 200 workspaces of long control-character names, thirty links and 40 unparsable tsconfig.json: one list", async () => {
    const { root, repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*"] }));
    writeFileSync(join(repo, "knip.json"), JSON.stringify({ workspaces: { "packages/*": {} } }));
    for (let n = 0; n < 200; n++) {
      const member = join(repo, "packages", `w${String(n).padStart(3, "0")}${"\u0001".repeat(199)}`);
      mkdirSync(member, { recursive: true });
      writeFileSync(join(member, "package.json"), JSON.stringify({ name: `w${n}` }));
      writeFileSync(join(member, "index.ts"), `export const a${n} = ${n};\n`);
      if (n < 40) writeFileSync(join(member, "tsconfig.json"), "{ nope");
    }
    linkOut(root, join(repo, ...Array.from({ length: 4 }, () => "\u0001".repeat(243))));
    const run = await audit(repo);
    graded(run);
    expect(run.rows["M5-00"]).toContain("(30 in all, across 201 workspace(s))");
    expect(run.rows["M5-00"]).toContain("(80 in all, across 201 workspace(s))");
    expect(run.rows["M5-00"].match(/and 181 more \(201 workspaces in all\)/g)).toHaveLength(1);
  }, 180_000);

  it("one knip run over 200 workspaces and thirty links: each gap once, every workspace incomplete", async () => {
    const { root, repo } = tree();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*"] }));
    writeFileSync(join(repo, "knip.json"), JSON.stringify({ workspaces: { "packages/*": {} } }));
    for (let n = 0; n < 200; n++) {
      const member = join(repo, "packages", `w${String(n).padStart(3, "0")}`);
      mkdirSync(member, { recursive: true });
      writeFileSync(join(member, "package.json"), JSON.stringify({ name: `w${n}` }));
      writeFileSync(join(member, "index.ts"), `export const a${n} = ${n};\n`);
    }
    linkOut(root, join(repo, "a".repeat(110)));
    const run = await audit(repo);
    graded(run);
    const row = run.rows["M5-00"].slice(run.rows["M5-00"].indexOf("knip did not complete:")).split(" jscpd ")[0]!;
    expect(row.match(/Source alias a+\/l0\.ts/g)).toHaveLength(1);
    expect(row).toContain("and 181 more (201 workspaces in all)");
    expect(row).toContain("(30 in all, across 201 workspace(s))");
    expect(run.report).toContain("(201 workspaces in all)");

    const scopePath = join(root, "scope.json");
    await runCli(repo, ["--scope-out", scopePath]);
    const knip = (readCorpusScannerScope(scopePath, "quality-scan").observation as { knip: { populations: Array<{ status: string; reason?: string }> } }).knip;
    expect(knip.populations).toHaveLength(201);
    expect(knip.populations.filter((population) => population.status !== "incomplete")).toEqual([]);
    expect(knip.populations.every((population) => population.reason!.includes("(30 in all)"))).toBe(true);
  }, 180_000);
});

describe("quality-scan CLI — context-aware product inventory (#2132)", () => {
  it.each(["empty", "config-only", "external-only", "positive"] as const)("delivers the requested %s source receipt and its assessment disposition", async (shape) => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-zero-receipt-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    mkdirSync(repo);
    if (shape !== "empty") {
      writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "zero-quality-fixture", private: true }));
      writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ compilerOptions: { noEmit: true } }));
    }
    if (shape === "external-only") {
      mkdirSync(join(fixture, "outside"));
      writeFileSync(join(fixture, "outside", "hidden.ts"), CLONED_BLOCK);
      symlinkSync(join(fixture, "outside"), join(repo, "external-src"), "dir");
    } else if (shape === "positive") {
      writeFileSync(join(repo, "authored.ts"), CLONED_BLOCK);
    }
    const scopePath = join(fixture, "scope.json");
    const outPath = join(fixture, "findings.json");
    const stderr = await spawnCli("node_modules/.bin/tsx", [CLI, repo, "--degraded-knip-reason", "Explicit source-only receipt control without target dependency installation.", "--scope-out", scopePath, "--out", outPath, "--counts-out", join(fixture, "counts.json")], REPO_ROOT);
    const findings = JSON.parse(readFileSync(outPath, "utf8")) as Finding[];
    const receipt = readCorpusScannerScope(scopePath, "quality-scan");
    if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality receipt");
    if (shape === "positive") {
      expect(receipt.unitsExamined).toBe(1);
      expect(receipt.observation.productSources.pathsDigest).toBe(digestObservedPaths(["authored.ts"]));
      expect(receipt.observation.zeroSourceDisposition).toBeUndefined();
      expect(findings.some((finding) => finding.id === "M4-99" || finding.id === "M5-00")).toBe(false);
    } else {
      expect(receipt.unitsExamined).toBe(0);
      expect(receipt.observation).toMatchObject({
        productSources: { count: 0, pathsDigest: digestObservedPaths([]) },
        jscpd: { status: shape === "external-only" ? "incomplete" : "completed", comparedLines: 0 },
        zeroSourceDisposition: {
          status: "not-assessed", reason: expect.stringContaining("no eligible"),
          provenance: expect.stringContaining("0 admitted files"), falsifier: expect.stringContaining("invalidates"),
        },
      });
      for (const id of ["M4-99", "M5-00"]) {
        const gap = findings.find((finding) => finding.id === id);
        expect(gap).toBeDefined();
        if (shape === "external-only") expect(gap!.evidence).toContain("external-src");
      }
      if (shape !== "external-only") {
        // GitLab#3179: jscpd completed and compared no file (both JSON files are one line, under its minimum), and the tree
        // holds no JavaScript or TypeScript for knip, which M5-00 says as a method note.
        expect(findings.find((finding) => finding.id === "M4-99")).toMatchObject({ coverageClass: "core-not-run", title: "M4 duplication scan (jscpd) compared no file" });
        expect(findings.find((finding) => finding.id === "M5-00")).toMatchObject({ coverageClass: "method-limit", evidence: expect.stringContaining("holds no JavaScript or TypeScript file") });
      }
      // !373 373-S1-2: knip's own message about the missing package.json is kept in the operator's log, out of every row.
      if (shape === "empty") {
        expect(stderr).toContain("Unable to find package.json");
        expect(JSON.stringify(findings)).not.toContain("Unable to find package.json");
      }
      if (shape === "external-only") {
        expect(receipt.observation.zeroSourceDisposition!.reason).toContain("external-src");
        const assessment = await AUDIT_RUNNERS.find((runner) => runner.module === "M4")!.run({
          targetDir: repo, env: { connected: false, dynamic: false, llm: false }, exists: existsSync,
          exec: async (_command, argv) => {
            writeFileSync(argv[argv.indexOf("--counts-out") + 1]!, readFileSync(join(fixture, "counts.json")));
            return { ok: true, output: readFileSync(outPath, "utf8"), stderr };
          },
        });
        expect(assessment).toMatchObject({
          kind: "not-assessed", reason: expect.stringContaining(findings.find((finding) => finding.id === "M4-99")!.evidence),
          provenance: "MEASURED", falsifier: expect.stringContaining("quality-scan"),
        });
        expect(assessment).not.toHaveProperty("unitsExamined");
      }
    }
  }, 30_000);

  it.each(["imported", "cross-config", "noEmit JavaScript"])("reports authored dead code through %s compiler provenance", async (mode) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-compiler-cli-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    const authoredPath = mode === "noEmit JavaScript" ? "src/outside.js" : "src/authored.ts";
    write("package.json", JSON.stringify({ name: "compiler-fixture", private: true }));
    write("knip.json", JSON.stringify({ entry: ["outside.ts"], project: ["**/*.{ts,js}"] }));
    write("outside.ts", mode === "cross-config" ? "export const outside = true;\n" : `import { used } from './${authoredPath.replace(/\.ts$/, ".js")}';\nconsole.log(used);\n`);
    write(authoredPath, "export const used = true;\nexport function unusedAuthoredFunction() { return 'authored'; }\n");
    write("tsconfig.build.json", JSON.stringify({
      compilerOptions: { target: "ES2022", module: "ESNext", rootDir: ".", outDir: "src", ...(mode === "noEmit JavaScript" ? { noEmit: true, allowJs: true } : {}) },
      files: ["outside.ts"],
    }));
    if (mode === "cross-config") write("tsconfig.check.json", JSON.stringify({ compilerOptions: { noEmit: true }, files: [authoredPath] }));
    if (mode !== "noEmit JavaScript") write("src/outside.js", "export function generatedArtifact() { return 'generated'; }\n");

    const findings = await runCli(repo);
    expect(findings).toContainEqual(expect.objectContaining({
      taxonomy: "M5 — Slop / dead code",
      location: expect.stringContaining(authoredPath),
      title: expect.stringContaining("Unused"),
    }));
    if (mode !== "noEmit JavaScript") {
      expect(findings.filter((finding) => finding.location.includes("src/outside.js"))).toEqual([]);
      expect(findings).toContainEqual(expect.objectContaining({
        id: "M4-SCOPE-00", evidence: expect.stringMatching(/`src\/outside\.js`: 1 file.*TypeScript compiler output/),
      }));
    }
  }, 30000);

  it("excludes a pnpm store clone, retains a real reports-route clone, and discloses the exact store population", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-store-cli-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "store-fixture", private: true, packageManager: "pnpm@9.0.0" }));
    write("src/app/api/reports/one/route.ts", CLONED_BLOCK);
    write("src/app/api/reports/two/route.ts", CLONED_BLOCK);
    write(".pnpm-store/v3/a/index.ts", CLONED_BLOCK);
    write(".pnpm-store/v3/b/index.ts", CLONED_BLOCK);
    const findings = await runCli(repo);
    const productClone = findings.find((finding) => finding.taxonomy.startsWith("M4 —") && finding.location.includes("reports/one") && finding.location.includes("reports/two"));
    expect(productClone).toBeDefined();
    expect(findings.some((finding) => finding.location.includes(".pnpm-store"))).toBe(false);
    const scope = findings.find((finding) => finding.id === "M4-SCOPE-00");
    expect(scope?.evidence).toContain("**/.pnpm-store/**");
    expect(scope?.evidence).toContain("2 files");
  }, 30000);

  it("excludes a proven inactive install overlay but still scans authored code named patches", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-overlay-cli-"));
    dirs.push(repo);
    const scopePath = join(repo, "quality-scope.json");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "overlay-fixture", private: true }));
    write("optional/install.sh", [
      '#!/usr/bin/env bash',
      'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
      'OVERLAY_DIR="$SCRIPT_DIR/overlay"',
      'BACKUP_DIR="$ROOT_DIR/.optional-backup"',
      'cp "$ROOT_DIR/live/one.ts" "$BACKUP_DIR/live/one.ts"',
      'cp "$ROOT_DIR/live/two.ts" "$BACKUP_DIR/live/two.ts"',
      'cp "$OVERLAY_DIR/live/one.ts" "$ROOT_DIR/live/one.ts"',
      'cp "$OVERLAY_DIR/live/two.ts" "$ROOT_DIR/live/two.ts"',
      'cp "$ROOT_DIR/patches/authored-one.ts" "$BACKUP_DIR/authored-one.ts"',
      'cp "$ROOT_DIR/patches/authored-two.ts" "$BACKUP_DIR/authored-two.ts"',
      'cp "$ROOT_DIR/patches/authored-one.ts" "$ROOT_DIR/patches/authored-one.ts"',
      'cp "$ROOT_DIR/patches/authored-two.ts" "$ROOT_DIR/patches/authored-two.ts"',
      'cp "$ROOT_DIR/patches/cross-one.ts" "$BACKUP_DIR/cross-one.ts"',
      'cp "$ROOT_DIR/patches/cross-two.ts" "$BACKUP_DIR/cross-two.ts"',
      'cp "$ROOT_DIR/patches/cross-one.ts" "$ROOT_DIR/patches/cross-two.ts"',
      'cp "$ROOT_DIR/patches/cross-two.ts" "$ROOT_DIR/patches/cross-one.ts"',
      '',
    ].join("\n"));
    write("optional/overlay/live/one.ts", CLONED_BLOCK);
    write("optional/overlay/live/two.ts", CLONED_BLOCK);
    write("live/one.ts", "export const liveOne = true;\n");
    write("live/two.ts", "export const liveTwo = false;\n");
    write("patches/authored-one.ts", CLONED_BLOCK);
    write("patches/authored-two.ts", CLONED_BLOCK);
    write("patches/cross-one.ts", "export const crossOne = true;\n");
    write("patches/cross-two.ts", "export const crossTwo = false;\n");

    const findings = await runCli(repo, ["--scope-out", scopePath]);
    expect(findings.filter((finding) => finding.location.includes("optional/overlay"))).toEqual([]);
    expect(findings).toContainEqual(expect.objectContaining({
      taxonomy: "M4 — Duplication",
      location: expect.stringMatching(/patches\/authored-one\.ts.*patches\/authored-two\.ts|patches\/authored-two\.ts.*patches\/authored-one\.ts/),
    }));
    for (const path of ["patches/cross-one.ts", "patches/cross-two.ts"]) {
      expect(findings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: path }));
    }
    expect(findings).toContainEqual(expect.objectContaining({
      id: "M4-SCOPE-00",
      evidence: expect.stringMatching(/`optional\/overlay\/\*\*`: 2 files.*optional\/install\.sh/),
    }));
    const scope = JSON.parse(readFileSync(scopePath, "utf8")) as {
      unitsExamined: number;
      observation: { productSources: { count: number } };
    };
    expect(scope.unitsExamined).toBe(6);
    expect(scope.observation.productSources.count).toBe(6);
  }, 30000);

  function compilerLiveOverlayFixture(): string {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-live-overlay-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "live-overlay-fixture", private: true }));
    write("tsconfig.json", JSON.stringify({ compilerOptions: { noEmit: true }, files: ["outside.ts"] }));
    write("knip.json", JSON.stringify({ entry: ["outside.ts"], project: ["**/*.ts"] }));
    write("outside.ts", "import { one } from './optional/overlay/live/one.js';\nimport { two } from './optional/overlay/live/two.js';\nconsole.log(one(), two());\n");
    write("optional/install.sh", [
      'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
      'OVERLAY_DIR="$SCRIPT_DIR/overlay"',
      'BACKUP_DIR="$ROOT_DIR/.optional-backup"',
      ...["one", "two", "three"].map((name) => `cp "$ROOT_DIR/live/${name}.ts" "$BACKUP_DIR/live/${name}.ts"`),
      ...["one", "two", "three"].map((name) => `cp "$OVERLAY_DIR/live/${name}.ts" "$ROOT_DIR/live/${name}.ts"`),
    ].join("\n"));
    for (const name of ["one", "two", "three"]) {
      write(`live/${name}.ts`, `export const original${name} = true;\n`);
      write(`optional/overlay/live/${name}.ts`, `${CLONED_BLOCK}\nexport function ${name}() { throw new Error("Not implemented"); }\n`);
    }
    return repo;
  }

  it("reports compiler-live overlay duplication findings through the quality CLI", async () => {
    const repo = compilerLiveOverlayFixture();
    const findings = await runCli(repo);
    expect(findings).toContainEqual(expect.objectContaining({
      taxonomy: "M4 — Duplication", location: expect.stringMatching(/optional\/overlay\/live\/one\.ts.*optional\/overlay\/live\/two\.ts|optional\/overlay\/live\/two\.ts.*optional\/overlay\/live\/one\.ts/),
    }));
    expect(findings.some((finding) => finding.location.includes("optional/overlay/live/three.ts"))).toBe(false);
  }, 30000);

  it("reports compiler-live overlay dead-code findings through the quick-scan CLI", async () => {
    const repo = compilerLiveOverlayFixture();
    const quickPath = join(repo, "quick-out.json");
    await spawnCli(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/quick-scan.ts"), "--dir", repo, "--json", "--out", quickPath], REPO_ROOT, undefined, { timeoutMs: 110_000 });
    const quick = JSON.parse(readFileSync(quickPath, "utf8")) as { scorecard: { dimensions: Array<{ module: string; count?: number }> } };
    expect(quick.scorecard.dimensions.find((dimension) => dimension.module === "M5")).toMatchObject({ count: 2 });
  }, 120000);

  it("preserves executable Knip config imports and exclusions while disclosing unverified selection", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-executable-knip-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "executable-knip", private: true, packageManager: "pnpm@9.0.0" }));
    write("src/index.ts", "export const live = true;\n");
    write("src/authored-ignore/dead.ts", "export const intentionallyIgnored = true;\n");
    write("src/cache/.pnpm-store/v3/pkg/unused.ts", "export const dependencyArtifact = true;\n");
    write("knip-provider.ts", 'import { writeFileSync } from "node:fs"; writeFileSync("provider-consumed", "yes");\n');
    write("knip.config.ts", 'import "./knip-provider.ts"; const project = ["src/**/*.ts"]; export default () => ({ entry: ["src/index.ts"], project, ignore: "src/authored-ignore/**" });\n');
    const receiptPath = join(repo, "scope.json");
    const findings = await runCli(repo, ["--scope-out", receiptPath], undefined, UNSANDBOXED);
    expect(readFileSync(join(repo, "provider-consumed"), "utf8")).toBe("yes");
    expect(findings.some((finding) => finding.location.includes(".pnpm-store"))).toBe(false);
    expect(findings.some((finding) => finding.location.includes("authored-ignore"))).toBe(false);
    expect(findings.some((finding) => finding.id === "M5-98")).toBe(false);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
    expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
      knip: { completed: [], incomplete: ["(repo root)"], populations: [
        { scope: "(repo root)", status: "incomplete", configuration: "root-workspace-config", reason: expect.stringContaining("could not be inspected") },
      ] },
    });
  }, 30000);

  it("retains root-declared stores and generated output for root and direct workspace entry points", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-workspace-inventory-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "root", private: true, packageManager: "pnpm@9.0.0", workspaces: ["apps/*"] }));
    write("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    write(".npmrc", "store-dir=apps/web/package-cache\n");
    write("tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps/web/compiled" } }));
    write("apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write("apps/web/knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["**/*.ts"] }));
    write("apps/web/src/index.ts", 'import { live } from "./live.js"; console.log(live);\n');
    write("apps/web/src/live.ts", "export const live = true;\n");
    write("apps/web/src/app/reports/dead.ts", "export const authoredReport = true;\n");
    write("apps/web/src/app/dist/dead.ts", "export const authoredDist = true;\n");
    write("apps/web/.pnpm-store/v3/pkg/dead.ts", "export const dependencyArtifact = true;\n");
    write("apps/web/package-cache/v3/pkg/dead.ts", "export const cachedArtifact = true;\n");
    write("apps/web/compiled/dead.ts", "export const generatedArtifact = true;\n");

    const findings = await runCli(repo);
    for (const excluded of [".pnpm-store", "package-cache", "compiled/dead.ts"]) {
      expect(findings.some((finding) => finding.location.includes(excluded)), excluded).toBe(false);
    }
    for (const authored of ["src/app/reports/dead.ts", "src/app/dist/dead.ts"]) {
      expect(findings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: `apps/web/${authored}` }));
    }
    const scope = findings.find((finding) => finding.id === "M4-SCOPE-00");
    expect(scope?.evidence).toContain("apps/web/package-cache/**");
    expect(scope?.evidence).toContain("apps/web/compiled/**");

    const directFindings = await runCli(join(repo, "apps/web"));
    for (const excluded of [".pnpm-store", "package-cache", "compiled/dead.ts"]) {
      expect(directFindings.filter((finding) => finding.taxonomy === "M5 — Slop / dead code" && finding.location.includes(excluded)), `direct ${excluded}`).toEqual([]);
    }
    for (const authored of ["src/app/reports/dead.ts", "src/app/dist/dead.ts"]) {
      expect(directFindings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: authored }));
    }
    const directScope = directFindings.find((finding) => finding.id === "M4-SCOPE-00");
    expect(directScope?.evidence).toContain("`**/.pnpm-store/**`: 1 file");
    expect(directScope?.evidence).toContain("`package-cache/**`: 1 file");
    expect(directScope?.evidence).toContain("`compiled/**`: 1 file");
  }, 30000);

  it("inherits a root output boundary through a brace-declared direct workspace scan", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-brace-workspace-"));
    dirs.push(repo);
    const app = join(repo, "packages/app");
    const scopePath = join(repo, "quality-scope.json");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "root", private: true, workspaces: ["packages/{app,lib}"] }));
    write("tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "packages/app/generated" } }));
    write("packages/app/package.json", JSON.stringify({ name: "app", private: true }));
    write("packages/app/knip.json", JSON.stringify({ entry: ["src/live.ts"], project: ["**/*.ts"] }));
    write("packages/app/src/live.ts", "export const live = true;\n");
    write("packages/app/src/dead.ts", "export const dead = true;\n");
    write("packages/app/generated/dead.ts", "export const generated = true;\n");
    write("packages/lib/package.json", JSON.stringify({ name: "lib", private: true }));

    const findings = await runCli(app, ["--scope-out", scopePath]);
    expect(findings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: "src/dead.ts" }));
    expect(findings.some((finding) => finding.location.includes("generated/dead.ts"))).toBe(false);
    expect(findings).toContainEqual(expect.objectContaining({
      id: "M4-SCOPE-00",
      evidence: expect.stringMatching(/`generated\/\*\*`: 1 file.*TypeScript compiler output declared by tsconfig\.json/),
    }));
    const scope = JSON.parse(readFileSync(scopePath, "utf8")) as { unitsExamined: number; observation: { productSources: { count: number } } };
    expect(scope.unitsExamined).toBe(2);
    expect(scope.observation.productSources.count).toBe(2);
  }, 30000);

  it("keeps findings and a conserved receipt when a Vite output boundary is unresolved", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-unresolved-vite-"));
    dirs.push(repo);
    const scopePath = join(repo, "quality-scope.json");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "dynamic-vite", private: true }));
    write("knip.json", JSON.stringify({ entry: ["src/live.ts"], project: ["src/**/*.ts"] }));
    write("src/live.ts", "export const live = true;\n");
    write("src/dead.ts", "export const dead = true;\n");
    write("vite.config.ts", "const outDir = process.env.OUT_DIR; export default { build: { outDir } };\n");

    const findings = await runCli(repo, ["--scope-out", scopePath]);
    expect(findings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: "src/dead.ts" }));
    expect(findings).toContainEqual(expect.objectContaining({
      id: "M5-00",
      evidence: expect.stringContaining("vite.config.ts"),
    }));
    const scope = JSON.parse(readFileSync(scopePath, "utf8")) as {
      observation: { knip: { discovered: string[]; completed: string[]; incomplete: string[] } };
    };
    expect(scope.observation.knip).toMatchObject({
      discovered: ["(repo root)"],
      completed: [],
      reduced: [],
      incomplete: ["(repo root)"],
      populations: [{ scope: "(repo root)", productSources: 3, status: "incomplete", reason: expect.stringContaining("vite.config.ts") }],
    });
  }, 30000);

  it("does not scan workspace members removed by a negated package-manager glob", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-negated-workspace-"));
    dirs.push(repo);
    const scopePath = join(repo, "quality-scope.json");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "root", private: true }));
    write("pnpm-workspace.yaml", "packages:\n  - packages/*\n  - '!packages/{scratch,temp}'\n");
    for (const name of ["app", "scratch", "temp"]) {
      write(`packages/${name}/package.json`, JSON.stringify({ name, private: true }));
      write(`packages/${name}/knip.json`, JSON.stringify({ entry: ["src/live.ts"], project: ["src/**/*.ts"] }));
      write(`packages/${name}/src/live.ts`, "export const live = true;\n");
      write(`packages/${name}/src/dead.ts`, "export const dead = true;\n");
    }

    const findings = await runCli(repo, ["--scope-out", scopePath]);
    expect(findings).toContainEqual(expect.objectContaining({ location: "packages/app/src/dead.ts" }));
    expect(findings.some((finding) => /packages\/(?:scratch|temp)\//.test(finding.location))).toBe(false);
    const scope = JSON.parse(readFileSync(scopePath, "utf8")) as {
      observation: { knip: { discovered: string[]; completed: string[]; incomplete: string[] } };
    };
    expect(scope.observation.knip).toMatchObject({
      discovered: ["packages/app", "packages/scratch", "packages/temp"],
      completed: ["packages/app"],
      reduced: [],
      incomplete: ["packages/scratch", "packages/temp"],
      populations: [
        { scope: "packages/app", productSources: 2, status: "completed" },
        { scope: "packages/scratch", productSources: 2, status: "incomplete", reason: expect.stringContaining("negative-workspace-glob") },
        { scope: "packages/temp", productSources: 2, status: "incomplete", reason: expect.stringContaining("negative-workspace-glob") },
      ],
    });
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("packages/scratch");
  }, 30000);

  it("excludes an entire generated workspace from every M4 source consumer", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quality-whole-workspace-"));
    dirs.push(root);
    const app = join(root, "apps/web");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(root, rel)), { recursive: true });
      writeFileSync(join(root, rel), text);
    };
    write("package.json", JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write("tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps" } }));
    write("apps/web/package.json", JSON.stringify({ name: "generated", private: true }));
    write("apps/web/auth-one.ts", CLONED_BLOCK.replace("summarizeOrder", "requireTenantOne"));
    write("apps/web/auth-two.ts", CLONED_BLOCK.replace("summarizeOrder", "requireTenantTwo").replace("itemCount", "rowCount"));
    write("apps/web/plain-one.ts", CLONED_BLOCK.replace("summarizeOrder", "buildOne"));
    write("apps/web/plain-two.ts", CLONED_BLOCK.replace("summarizeOrder", "buildTwo").replace("itemCount", "rowCount"));

    for (const args of [[], ["--whole-repo-diverged"]]) {
      rmSync(join(app, "quality-out.json"), { force: true });
      const scopePath = join(root, "generated-scope.json");
      const findings = await runCli(app, [...args, "--scope-out", scopePath]);
      expect(findings.some((finding) => finding.id.startsWith("M4-DIV"))).toBe(false);
      // GitLab#3179: every source file is compiler output, so jscpd compared none; M4-99 says that, from jscpd's own result.
      expect(findings.find((finding) => finding.id === "M4-99")?.title).toBe("M4 duplication scan (jscpd) compared no file");
      expect(readCorpusScannerScope(scopePath, "quality-scan")).toMatchObject({
        unitsExamined: 0,
        observation: { zeroSourceDisposition: { status: "not-assessed" } },
      });
      expect(findings.some((finding) => finding.id === "M4-97")).toBe(false);
      expect(findings.filter((finding) => finding.taxonomy === "M5 — Slop / dead code")).toEqual([
        expect.objectContaining({ id: "M5-00", evidence: expect.stringContaining("no eligible") }),
      ]);
      expect(findings).toContainEqual(expect.objectContaining({
        id: "M4-SCOPE-00",
        evidence: expect.stringMatching(/`\*\*\/\*`: 5 files.*TypeScript compiler output declared by tsconfig\.json/),
      }));
    }
  }, 30000);

  it("retains outer exclusions through a nested workspace owner", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quality-nested-workspace-"));
    dirs.push(root);
    const workspace = join(root, "apps/web");
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(root, rel)), { recursive: true });
      writeFileSync(join(root, rel), text);
    };
    write("package.json", JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write("tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps/web/packages/leaf" } }));
    write("apps/web/package.json", JSON.stringify({ name: "web", private: true, workspaces: ["packages/*"] }));
    write("apps/web/packages/leaf/package.json", JSON.stringify({ name: "leaf", private: true }));
    write("apps/web/packages/leaf/knip.json", JSON.stringify({ entry: ["index.ts"], project: ["**/*.ts"] }));
    write("apps/web/packages/leaf/unused.ts", "export const generated = true;\n");
    write("apps/web/packages/authored/package.json", JSON.stringify({ name: "authored", private: true }));
    write("apps/web/packages/authored/knip.json", JSON.stringify({ entry: ["index.ts"], project: ["**/*.ts"] }));
    write("apps/web/packages/authored/unused.ts", "export const authored = true;\n");

    const findings = await runCli(workspace);
    expect(findings.some((finding) => finding.location.includes("packages/leaf/unused.ts"))).toBe(false);
    expect(findings).toContainEqual(expect.objectContaining({ taxonomy: "M5 — Slop / dead code", location: "packages/authored/unused.ts" }));
    expect(findings).toContainEqual(expect.objectContaining({ id: "M4-SCOPE-00", evidence: expect.stringContaining("`packages/leaf/**`: 3 files") }));
  }, 30000);

  it("discloses an existing malformed jscpd config instead of replacing it", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-malformed-jscpd-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    write("package.json", JSON.stringify({ name: "malformed-jscpd", private: true }));
    write(".jscpd.json", '{"ignore": [ BROKEN }\n');
    write("src/one.ts", CLONED_BLOCK);
    write("src/two.ts", CLONED_BLOCK);

    const findings = await runCli(repo);
    expect(findings).toContainEqual(expect.objectContaining({
      id: "M4-99",
      evidence: expect.stringMatching(/Invalid \.jscpd\.json/),
    }));
    expect(findings.some((finding) => finding.id === "M4-01")).toBe(false);

    write(".jscpd.json", JSON.stringify({ ignore: "src/one.ts" }));
    const invalidShapeFindings = await runCli(repo);
    expect(invalidShapeFindings).toContainEqual(expect.objectContaining({
      id: "M4-99",
      evidence: expect.stringMatching(/Invalid jscpd ignore configuration/),
    }));
  }, 30000);
});

// #580: MEASURED against a real knip run (2026-07-18) — a Vite target where `vite` is declared in
// no dependency at all (the issue's "vite not in deps" cause) leaves knip unable to activate its
// Vite plugin. It falls back to default index.*-only entry resolution: main.ts and its one real
// import stay "used", but vite.config.ts and every other file in src/utils/ come back unused (5 of
// the 7 scanned .ts files, 71%) even though the real Vite entry graph (index.html -> main.ts ->
// utils/a.ts) only leaves 4 of them (utils/b-e) genuinely dead. Regenerating this fixture and
// re-running `knip --reporter json` directly is how the #580 disclosure logic's numbers were
// grounded, not guessed.
function misresolvedViteFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-vite-cli-"));
  dirs.push(repo);
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), text);
  };
  write("package.json", JSON.stringify({ name: "vite-fixture", private: true, version: "0.0.0" }));
  write("vite.config.ts", "export default {};\n");
  write("index.html", '<!doctype html>\n<html>\n  <body>\n    <script type="module" src="/src/main.ts"></script>\n  </body>\n</html>\n');
  write("src/main.ts", 'import { helperA } from "./utils/a";\nconsole.log(helperA());\n');
  write("src/utils/a.ts", "export function helperA() {\n  return \"a\";\n}\n");
  for (const n of ["b", "c", "d", "e"]) {
    write(`src/utils/${n}.ts`, `export function helper${n.toUpperCase()}() {\n  return "${n}";\n}\n`);
  }
  return repo;
}

// #693/AoP#566: Harvey merges knip's `ignoreExportsUsedInFile: { interface, type }` into the scan
// so a component Props/option type used only within its own file (exported by convention) isn't
// over-reported, while a type exported and referenced nowhere still surfaces. Pins the injection
// end-to-end through the CLI; the mechanism itself was verified directly against knip 5.88.1.
function exportedTypesFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-types-cli-"));
  dirs.push(repo);
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), text);
  };
  write("package.json", JSON.stringify({ name: "types-fixture", private: true, version: "0.0.0", type: "module" }));
  write("src/index.ts", 'import { Widget } from "./widget.js";\nexport function main() {\n  return Widget({ label: "x" });\n}\n');
  write(
    "src/widget.ts",
    // WidgetProps: exported, used only in-file → must be suppressed by the injected config.
    // OrphanType: exported, referenced nowhere → must still surface (review-tier, not dead-code delete).
    "export interface WidgetProps {\n  label: string;\n}\nexport interface OrphanType {\n  gone: boolean;\n}\nexport function Widget(props: WidgetProps) {\n  return props.label;\n}\n",
  );
  return repo;
}

describe("quality-scan CLI — M5 injects knip ignoreExportsUsedInFile so exported-by-convention types aren't over-reported (#693/AoP#566)", () => {
  it("suppresses a Props type used only in-file but still reports a truly-unreferenced exported type", async () => {
    const findings = await runCli(exportedTypesFixture());
    const typeFinding = findings.find((f) => f.title.includes("Exported-but-unreferenced type"));
    expect(typeFinding).toBeDefined();
    expect(typeFinding?.evidence).toContain("OrphanType");
    expect(typeFinding?.evidence).not.toContain("WidgetProps");
    // and it stays the de-escalated review tier from #693, never confirmed dead code
    expect(typeFinding?.confidence).toBe("Review");
  }, 30000);
});

describe("quality-scan CLI — M5 discloses uncertain knip entry resolution on a mis-resolved Vite target (#580)", () => {
  it("raises M5-99 when vite.config.ts/index.html are present but `vite` isn't resolvable", async () => {
    const findings = await runCli(misresolvedViteFixture());
    const disclosure = findings.find((f) => f.id === "M5-99");
    expect(disclosure).toBeDefined();
    expect(disclosure?.taxonomy).toContain("M5");
    expect(disclosure?.evidence).toContain("isn't resolvable");
  }, 30000);
});

// #696: a config-less scan target gives knip no way to infer non-app entry points (test files above
// all), so it floods the unused-files list with test-only-imported libs. Harvey generates a knip
// config (test/script/load-test globs + framework entries) for a config-less scope, so those files
// resolve — but because the entry graph is INFERRED, the residual unused-FILE findings drop to
// review tier.
const write = (repo: string, rel: string, text: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true });
  writeFileSync(join(repo, rel), text);
};

function configlessNextFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-next-cli-"));
  dirs.push(repo);
  // `next` dep → detectTargetFramework === "next"; ships NO knip config, so Harvey infers entries.
  write(repo, "package.json", JSON.stringify({ name: "next-fixture", private: true, version: "0.0.0", type: "module", dependencies: { next: "14.2.0" } }));
  write(repo, "app/page.tsx", 'import { used } from "../lib/used.js";\nexport default function Page() {\n  return used;\n}\n');
  write(repo, "lib/used.ts", 'export const used = "u";\n');
  // Reachable ONLY through a test file — knip would flag it dead without the generated test-glob
  // entry. Its survival is the proof the test-glob lever works.
  write(repo, "lib/testonly.ts", 'export const testHelper = "t";\n');
  write(repo, "lib/testonly.test.ts", 'import { testHelper } from "./testonly.js";\nconsole.log(testHelper);\n');
  // Genuinely dead: no entry (inferred or otherwise) reaches it — must still surface.
  write(repo, "lib/dead.ts", 'export const dead = "d";\n');
  return repo;
}

describe("quality-scan CLI — M5 generates a knip config for a config-less scope so entries resolve (#696)", () => {
  it("does not flag a test-only-imported lib (test globs make the test an entry), still flags a genuinely-dead lib as review-tier", async () => {
    const findings = await runCli(configlessNextFixture());
    const unusedFile = (name: string) => findings.find((f) => f.taxonomy.startsWith("M5 —") && f.title.startsWith("Unused") && f.location.endsWith(name));

    // test-only-imported file rescued by the generated test glob
    expect(unusedFile("lib/testonly.ts")).toBeUndefined();
    // page-imported file rescued by the generated app-router entry glob
    expect(unusedFile("lib/used.ts")).toBeUndefined();

    // genuinely-dead file still surfaces — but at review tier, since the entry graph was inferred
    const dead = unusedFile("lib/dead.ts");
    expect(dead).toBeDefined();
    expect(dead?.confidence).toBe("Review");
    expect(dead?.precisionTier).toBe("review");
    expect(dead?.impact).toContain("Harvey-inferred entry points");
  }, 30000);
});

function configlessViteFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-vite696-cli-"));
  dirs.push(repo);
  write(repo, "package.json", JSON.stringify({ name: "vite696", private: true, version: "0.0.0", type: "module" }));
  write(repo, "vite.config.ts", "export default {};\n");
  write(repo, "index.html", '<!doctype html>\n<html>\n  <body>\n    <script type="module" src="/src/main.ts"></script>\n  </body>\n</html>\n');
  write(repo, "src/main.ts", 'import { used } from "./used.js";\nconsole.log(used);\n');
  write(repo, "src/used.ts", 'export const used = "u";\n');
  write(repo, "src/dead.ts", 'export const dead = "d";\n');
  return repo;
}

describe("quality-scan CLI — M5 resolves Vite entries (index.html/main/vite.config) from a generated config (#696)", () => {
  it("rescues vite.config.ts and main-reachable files, still flags a dead file at review tier", async () => {
    const findings = await runCli(configlessViteFixture());
    const unusedFile = (name: string) => findings.find((f) => f.taxonomy.startsWith("M5 —") && f.title.startsWith("Unused") && f.location.endsWith(name));

    // index.html/main entry declared by the generated Vite globs keeps main.ts + its import used;
    // vite.config.ts is declared an entry so it is no longer over-reported.
    expect(unusedFile("vite.config.ts")).toBeUndefined();
    expect(unusedFile("src/main.ts")).toBeUndefined();
    expect(unusedFile("src/used.ts")).toBeUndefined();

    const dead = unusedFile("src/dead.ts");
    expect(dead).toBeDefined();
    expect(dead?.confidence).toBe("Review");
  }, 30000);
});

function ownKnipConfigFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-ownknip-cli-"));
  dirs.push(repo);
  write(repo, "package.json", JSON.stringify({
    name: "ownknip",
    private: true,
    version: "0.0.0",
    type: "module",
    packageManager: "pnpm@9.0.0",
    knip: { ignore: "src/package-ignored/**" },
  }));
  // The target's OWN knip config names a NON-standard entry Harvey's inferred globs would never
  // declare. If Harvey overrode entries, custom-entry.ts (and reachable.ts) would show unused.
  write(repo, "knip.json", JSON.stringify({ entry: ["custom-entry.ts"] }));
  write(repo, "custom-entry.ts", 'import { thing } from "./reachable.js";\nconsole.log(thing);\n');
  // LocalProps: exported, used only in-file → proves the #695 ignoreExportsUsedInFile merge STILL
  // happens even though entries are the target's own.
  write(repo, "reachable.ts", "export interface LocalProps {\n  x: number;\n}\nexport const thing: LocalProps = { x: 1 };\n");
  write(repo, "dead.ts", 'export const dead = "d";\n');
  write(repo, "src/package-ignored/dead.ts", 'export const packageIgnored = "ignored";\n');
  write(repo, "src/cache/.pnpm-store/v3/pkg/dead.ts", 'export const dependencyArtifact = "ignored";\n');
  return repo;
}

describe("quality-scan CLI — M5 never overrides a target's own knip entry config (#696), only merges ignoreExportsUsedInFile (#695)", () => {
  it("respects the target's entries (its config governs) and keeps its file findings Confirmed", async () => {
    const findings = await runCli(ownKnipConfigFixture());
    const unusedFile = (name: string) => findings.find((f) => f.taxonomy.startsWith("M5 —") && f.title.startsWith("Unused") && f.location.endsWith(name));

    // reachable via the TARGET's own custom entry — proves Harvey did not override entries.
    expect(unusedFile("reachable.ts")).toBeUndefined();
    expect(findings.some((finding) => finding.location.includes("package-ignored"))).toBe(false);
    expect(findings.some((finding) => finding.location.includes(".pnpm-store"))).toBe(false);

    // dead file surfaces at Confirmed tier — the target supplied its own entry graph, so its file
    // findings are NOT the review-tier inferred kind.
    const dead = unusedFile("dead.ts");
    expect(dead).toBeDefined();
    expect(dead?.confidence).toBe("Confirmed");
    expect(dead?.precisionTier).toBe("high");

    // the #695 merge still applies: an interface exported and used only in-file is not over-reported.
    const typeFinding = findings.find((f) => f.title.includes("Exported-but-unreferenced type") && f.evidence.includes("LocalProps"));
    expect(typeFinding).toBeUndefined();
  }, 30000);
});

describe("quality-scan CLI — root Knip workspace configuration (#2151)", () => {
  const memberConfig = { entry: ["src/live.ts"], project: ["src/**/*.ts"], ignore: ["src/ignored.ts"] };
  const writeMember = (repo: string, member: string): void => {
    write(repo, `${member}/package.json`, JSON.stringify({ name: member.replaceAll("/", "-"), private: true }));
    for (const name of ["live", "dead", "ignored"]) {
      write(repo, `${member}/src/${name}.ts`, `export const ${name} = true;\n`);
    }
  };

  it("projects one root compiler inventory across real member Knip children", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-knip-inventory-cost-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const members = ["packages/one", "packages/three", "packages/two"];
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
    write(repo, "tsconfig.json", JSON.stringify({
      compilerOptions: { outDir: "packages/one/root-generated", skipLibCheck: true }, include: ["root/**/*.ts"],
    }));
    write(repo, "root/sentinel.ts", CLONED_BLOCK);
    write(repo, "packages/one/root-generated/artifact.ts", CLONED_BLOCK);
    for (const member of members) {
      write(repo, `${member}/package.json`, JSON.stringify({ name: member.replaceAll("/", "-"), private: true }));
      write(repo, `${member}/tsconfig.json`, JSON.stringify({ compilerOptions: { skipLibCheck: true }, include: ["src/**/*.ts"] }));
      write(repo, `${member}/src/index.ts`, "export const entry = true;\n");
      write(repo, `${member}/src/dead.ts`, CLONED_BLOCK);
    }
    write(repo, "packages/one/knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["**/*.ts"] }));
    const tracePath = join(fixture, "children.jsonl");
    const preloadPath = join(fixture, "observe.cjs");
    // Observe the shipping parent and real children without replacing their results. Reading the
    // root-only compiler input before every child is the expensive whole-graph rebuild, regardless
    // of machine speed or how long the child's own analysis takes. The inventory reads a target file by opening its real
    // path and reading the descriptor (readBytesInside, GitLab #2174), so a read is an open of the sentinel or a read
    // by its path; an open inside a counted read is the same read (GitLab #2318).
    writeFileSync(preloadPath, [
      'const fs = require("node:fs");',
      'const cp = require("node:child_process");',
      'const { syncBuiltinESMExports } = require("node:module");',
      `const sentinel = ${JSON.stringify(join(repo, "root/sentinel.ts"))};`,
      "const sentinels = new Set([sentinel, fs.realpathSync(sentinel)]);",
      `const trace = ${JSON.stringify(tracePath)};`,
      "const read = fs.readFileSync;",
      "const open = fs.openSync;",
      "const exec = cp.execFileSync;",
      "let rootReads = 0;",
      "const readers = [];",
      "const caller = () => new Error().stack.split('\\n').slice(2).filter((line) => !/observe\\.cjs|node:internal|fs-walk/.test(line)).slice(0, 2).map((line) => line.trim().replace(/\\(.*[\\\\/]src[\\\\/]/, '(src/')).join(' <- ');",
      "let inRead = false;",
      "fs.readFileSync = function(path, ...args) {",
      "  if (inRead) return read.call(this, path, ...args);",
      "  if (sentinels.has(path)) { rootReads++; readers.push('read: ' + caller()); }",
      "  inRead = true;",
      "  try { return read.call(this, path, ...args); } finally { inRead = false; }",
      "};",
      "fs.openSync = function(path, ...args) {",
      "  if (!inRead && sentinels.has(path)) { rootReads++; readers.push('open: ' + caller()); }",
      "  return open.call(this, path, ...args);",
      "};",
      "cp.execFileSync = function(bin, args, options) {",
      '  fs.appendFileSync(trace, JSON.stringify({ bin, args, cwd: options.cwd, rootReads, readers: readers.slice() }) + "\\n");',
      "  return exec.call(this, bin, args, options);",
      "};",
      "syncBuiltinESMExports();",
    ].join("\n"));
    const scopePath = join(fixture, "scope.json");
    const outPath = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--require", preloadPath, "--import", "tsx", CLI, repo, TRUSTED, "--scope-out", scopePath, "--out", outPath], REPO_ROOT);
    const calls = readFileSync(tracePath, "utf8").trim().split("\n").map((line) => JSON.parse(line) as {
      bin: string; args: string[]; cwd: string; rootReads: number; readers: string[];
    }).filter((call) => [call.bin, ...call.args].some((arg) => /\/knip(?:\/bin\/knip\.js)?$/.test(arg)));
    expect(calls.map((call) => call.cwd)).toEqual(members.map((member) => join(repo, member)));
    // Inside the sandbox the knip arguments follow sandbox-exec's profile, the Node binary and knip's entry script.
    const knipArgs = (call: { bin: string; args: string[] }) => call.bin.endsWith("/knip") ? call.args : call.args.slice(call.args.findIndex((arg) => /\/knip(?:\/bin\/knip\.js)?$/.test(arg)) + 1);
    expect(calls.map((call) => knipArgs(call).map((arg) => basename(arg)))).toEqual(members.map(() => ["-c", ".knip.harvey.ts", "--reporter", "json", "--no-exit-code"]));
    // Three reads before the first child, none after: the product inventory's, M5-SCOPE-00's scan of the target's
    // imports (GitLab #2351), and the security-path walk that reads every eligible source before knip runs
    // (quality-scan.ts securityPathFiles, GitLab #2499; GitLab #2318 measured it as the third). A rebuild per child would
    // make the count climb from one child to the next. The message names each counted read so a different count says why.
    expect(calls.map((call) => call.rootReads), `root sentinel reads at each child, readers so far: ${JSON.stringify(calls.at(-1)?.readers)}`)
      .toEqual(members.map(() => 3));
    const findings = JSON.parse(readFileSync(outPath, "utf8")) as Finding[];
    expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort())
      .toEqual(members.map((member) => `${member}/src/dead.ts`));
    expect(findings.some((finding) => finding.location.includes("root-generated/artifact.ts"))).toBe(false);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("root or undeclared product source");
    expect(readCorpusScannerScope(scopePath, "quality-scan").observation).toMatchObject({
      productSources: { count: 7 },
      knip: { completed: members, incomplete: ["(repo root)"], populations: [
        { scope: "(repo root)", productSources: 1, status: "incomplete" },
        { scope: "packages/one", productSources: 2, status: "completed", configuration: "local-config" },
        { scope: "packages/three", productSources: 2, status: "completed", configuration: "harvey-inferred" },
        { scope: "packages/two", productSources: 2, status: "completed", configuration: "harvey-inferred" },
      ] },
    });
  }, 30_000);

  it.each([
    { configName: "knip.json", manifest: "package.json" },
    { configName: "knip.jsonc", manifest: "pnpm-workspace.yaml" },
    { configName: "package.json#knip", manifest: "package.json" },
  ])("preserves global $configName settings on $manifest workspaces without explicit Knip workspace keys", async ({ configName, manifest }) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-implicit-knip-workspaces-"));
    dirs.push(repo);
    const config = { entry: ["src/root-live.ts"], project: ["src/**/*.ts"], ignore: ["apps/web/src/ignored.ts"] };
    write(repo, "package.json", JSON.stringify({ name: "root", private: true,
      ...(manifest === "package.json" ? { workspaces: ["apps/*"] } : {}),
      ...(configName === "package.json#knip" ? { knip: config } : {}),
    }));
    if (manifest === "pnpm-workspace.yaml") write(repo, manifest, "packages:\n  - apps/*\n");
    if (configName !== "package.json#knip") {
      write(repo, configName, `${configName.endsWith("jsonc") ? "// package-manager workspaces supply the graph\n" : ""}${JSON.stringify(config)}\n`);
    }
    writeMember(repo, "apps/web");
    write(repo, "apps/web/src/index.ts", 'import { live } from "./live.js";\nconsole.log(live);\n');
    write(repo, "src/root-live.ts", "export const live = true;\n");
    write(repo, "src/root-dead.ts", "export const dead = true;\n");
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    expect(direct.files.sort()).toEqual(["apps/web/src/dead.ts", "src/root-dead.ts"]);

    for (const target of ["", "apps/web"]) {
      const receiptPath = join(repo, "scope.json");
      const findings = await runCli(join(repo, target), ["--scope-out", receiptPath]);
      const receipt = readCorpusScannerScope(receiptPath, "quality-scan");
      if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality-scan receipt");
      const expectedCount = target ? 4 : 6;
      expect(receipt.observation.productSources.count).toBe(expectedCount);
      expect(receipt.observation.knip.populations.reduce((sum, population) => sum + population.productSources, 0)).toBe(expectedCount);
      const prefix = target ? `${target}/` : "";
      const unused = findings.filter((finding) => finding.title.startsWith("Unused file"));
      expect(unused.map((finding) => finding.location).sort())
        .toEqual(direct.files.filter((file) => file.startsWith(prefix)).map((file) => file.slice(prefix.length)).sort());
      expect(unused.every((finding) => finding.confidence === "Confirmed")).toBe(true);
      expect(findings.some((finding) => finding.id === "M5-00" || finding.id === "M5-98")).toBe(false);
      expect(receipt.observation.knip).toMatchObject({
        discovered: target ? ["(repo root)"] : ["(repo root)", "apps/web"],
        completed: target ? ["(repo root)"] : ["(repo root)", "apps/web"], incomplete: [],
        populations: target
          ? [{ scope: "(repo root)", productSources: 4, status: "completed", configuration: "root-workspace-config" }]
          : [
              { scope: "(repo root)", productSources: 2, status: "completed", configuration: "root-workspace-config" },
              { scope: "apps/web", productSources: 4, status: "completed", configuration: "root-workspace-config" },
            ],
      });
    }
  }, 30_000);

  it.each(["directory", "file"])("stops unknown ancestor selection at a separate repository .git %s", async (gitKind) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-knip-repository-boundary-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "outer", private: true }));
    const project = "targets/calibration";
    write(repo, "knip.js", `module.exports = () => {
      require("node:fs").writeFileSync(require("node:path").join(__dirname, "ancestor-executed"), "yes");
      return ${JSON.stringify({ workspaces: { [`${project}/apps/web`]: memberConfig } })};
    };\n`);
    write(repo, `${project}/package.json`, JSON.stringify({ name: "separate", private: true, workspaces: ["apps/web"] }));
    if (gitKind === "directory") write(repo, `${project}/.git/config`, "[core]\n");
    else write(repo, `${project}/.git`, "gitdir: ../separate-worktree-metadata\n");
    writeMember(repo, `${project}/apps/web`);
    write(repo, `${project}/apps/web/knip.json`, JSON.stringify(memberConfig));

    for (const target of [project, `${project}/apps/web`]) {
      const receiptPath = join(repo, "scope.json");
      const findings = await runCli(join(repo, target), ["--scope-out", receiptPath]);
      expect(existsSync(join(repo, "ancestor-executed"))).toBe(false);
      expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location))
        .toEqual([target === project ? "apps/web/src/dead.ts" : "src/dead.ts"]);
      expect(findings.some((finding) => finding.id === "M5-00" || finding.id === "M5-98")).toBe(false);
      expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
        productSources: { count: 3 }, knip: { incomplete: [], populations: [
          { scope: target === project ? "apps/web" : "(repo root)", productSources: 3, status: "completed", configuration: "local-config" },
        ] },
      });
    }
  }, 30_000);

  // GitLab #2358: the sentence for a member the repository above the target excludes named the folders between that root and
  // the target and quoted the outer file's pattern ("package.json declares !opco-private/acme, which excludes opco-private/acme").
  it.each(["package.json", "pnpm-workspace.yaml"])("names no folder above the target and quotes no outer workspace pattern in M5-00 (%s)", async (manifest) => {
    const CANARY = "opco-private-ZQCANARY";
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-ancestor-private-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true,
      ...(manifest === "package.json" ? { workspaces: [`${CANARY}/*`, `!${CANARY}/acme`] } : {}),
    }));
    if (manifest === "pnpm-workspace.yaml") write(repo, manifest, `packages:\n  - ${CANARY}/*\n  - '!${CANARY}/acme'\n`);
    write(repo, "knip.json", JSON.stringify({ workspaces: { [`${CANARY}/*`]: memberConfig } }));
    for (const member of [`${CANARY}/kept`, `${CANARY}/acme`]) writeMember(repo, member);
    const findings = await runCli(join(repo, CANARY, "acme"));
    const evidence = findings.find((finding) => finding.id === "M5-00")?.evidence;
    // Fixed wording with the reason code, so the finding still says why a member went unassessed.
    expect(evidence).toContain("a workspace declaration above the audited folder excludes the audited folder (negative-workspace-glob)");
    expect(JSON.stringify(findings)).not.toContain(CANARY);
    expect(JSON.stringify(findings)).not.toContain(repo);
  }, 30_000);

  it.each(["package.json", "pnpm-workspace.yaml"])("preserves ancestor negative workspace selection from %s on subtree scans", async (manifest) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-ancestor-negative-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true,
      ...(manifest === "package.json" ? { workspaces: ["apps/*", "!apps/ignored"] } : {}),
    }));
    if (manifest === "pnpm-workspace.yaml") write(repo, manifest, "packages:\n  - apps/*\n  - '!apps/ignored'\n");
    write(repo, "knip.json", JSON.stringify({ workspaces: { "apps/*": memberConfig } }));
    for (const member of ["apps/kept", "apps/ignored"]) writeMember(repo, member);
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    expect(direct.files).toEqual(["apps/kept/src/dead.ts"]);

    for (const target of ["", "apps/ignored", "apps/ignored/src"]) {
      const receiptPath = join(repo, "scope.json");
      const findings = await runCli(join(repo, target), ["--scope-out", receiptPath]);
      expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location))
        .toEqual(target ? [] : direct.files);
      expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("negative-workspace-glob");
      const receipt = readCorpusScannerScope(receiptPath, "quality-scan");
      if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality-scan receipt");
      const expectedCount = target ? 3 : 6;
      expect(receipt.observation.productSources.count).toBe(expectedCount);
      expect(receipt.observation.knip.populations.reduce((sum, population) => sum + population.productSources, 0)).toBe(expectedCount);
      expect(receipt.observation.knip.incomplete).toEqual([target ? "(repo root)" : "apps/ignored"]);
      expect(receipt.observation.knip.populations).toContainEqual(expect.objectContaining({
        scope: target ? "(repo root)" : "apps/ignored", productSources: 3, status: "incomplete",
        reason: expect.stringContaining("negative-workspace-glob"),
      }));
    }
  }, 30_000);

  it.each([false, true])("projects Knip-only descendant populations onto a direct parent (ignored: %s)", async (ignored) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-knip-only-descendant-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/web"] }));
    write(repo, "knip.json", JSON.stringify({
      workspaces: { "apps/web": memberConfig, "apps/web/tools/worker": memberConfig },
      ...(ignored ? { ignoreWorkspaces: ["apps/web/tools/worker"] } : {}),
    }));
    for (const member of ["apps/web", "apps/web/tools/worker"]) writeMember(repo, member);
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    expect(direct.files.sort()).toEqual(ignored ? ["apps/web/src/dead.ts"] : ["apps/web/src/dead.ts", "apps/web/tools/worker/src/dead.ts"]);

    for (const target of ["", "apps/web", "apps/web/tools/worker"]) {
      const receiptPath = join(repo, "scope.json");
      const findings = await runCli(join(repo, target), ["--scope-out", receiptPath]);
      const prefix = target ? `${target}/` : "";
      expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort())
        .toEqual(direct.files.filter((file) => file.startsWith(prefix)).map((file) => file.slice(prefix.length)).sort());
      expect(findings.some((finding) => finding.id === "M5-00")).toBe(ignored);
      const receipt = readCorpusScannerScope(receiptPath, "quality-scan");
      if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality-scan receipt");
      const workerScope = target === "apps/web/tools/worker" ? "(repo root)" : target ? "tools/worker" : "apps/web/tools/worker";
      const expectedCount = target === "apps/web/tools/worker" ? 3 : 6;
      expect(receipt.observation.productSources.count).toBe(expectedCount);
      expect(receipt.observation.knip.populations.reduce((sum, population) => sum + population.productSources, 0)).toBe(expectedCount);
      expect(receipt.observation.knip.incomplete).toEqual(ignored ? [workerScope] : []);
      expect(receipt.observation.knip.populations).toContainEqual(expect.objectContaining({
        scope: workerScope, productSources: 3, status: ignored ? "incomplete" : "completed", configuration: "root-workspace-config",
        ...(ignored ? { reason: expect.stringContaining("ignoreWorkspaces includes apps/web/tools/worker") } : {}),
      }));
    }
  }, 30_000);

  it.each([
    { packageWorkspaces: false, expression: "function" },
    { packageWorkspaces: true, expression: "function" },
    { packageWorkspaces: false, expression: "literal mutation" },
    { packageWorkspaces: true, expression: "literal mutation" },
  ])("retains one executable ancestor graph with unverified Knip-only membership ($expression, package workspaces: $packageWorkspaces)", async ({ packageWorkspaces, expression }) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-dynamic-knip-only-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true,
      ...(packageWorkspaces ? { workspaces: ["apps/web"] } : {}),
    }));
    const config = { workspaces: { "apps/web": memberConfig, "tools/worker": memberConfig }, ignoreWorkspaces: ["tools/worker"] };
    write(repo, "knip.js", expression === "function" ? `module.exports = () => {
      require("node:fs").appendFileSync(require("node:path").join(__dirname, "executions.txt"), "executed\\n");
      return ${JSON.stringify(config)};
    };\n` : `module.exports = {};
      require("node:fs").appendFileSync(require("node:path").join(__dirname, "executions.txt"), "executed\\n");
      Object.assign(module.exports, ${JSON.stringify(config)});\n`);
    for (const member of ["apps/web", "tools/worker"]) writeMember(repo, member);
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    expect(direct.files).toEqual(["apps/web/src/dead.ts"]);

    for (const target of ["", "apps/web", "tools", "tools/worker"]) {
      const receiptPath = join(repo, "scope.json");
      rmSync(join(repo, "executions.txt"));
      const findings = await runCli(join(repo, target), ["--scope-out", receiptPath], undefined, UNSANDBOXED);
      const prefix = target ? `${target}/` : "";
      expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort())
        .toEqual(direct.files.filter((file) => file.startsWith(prefix)).map((file) => file.slice(prefix.length)).sort());
      expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
      expect(findings.some((finding) => finding.id === "M5-98")).toBe(false);
      expect(readFileSync(join(repo, "executions.txt"), "utf8")).toBe("executed\n");
      const receipt = readCorpusScannerScope(receiptPath, "quality-scan");
      if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality-scan receipt");
      const expectedCount = target ? 3 : 7;
      expect(receipt.observation.productSources.count).toBe(expectedCount);
      expect(receipt.observation.knip.populations.reduce((sum, population) => sum + population.productSources, 0)).toBe(expectedCount);
      expect(receipt.observation.knip.completed).toEqual([]);
      expect(receipt.observation.knip.populations.every((population) => population.status === "incomplete"
        && population.reason?.includes("could not be inspected") && population.configuration === "root-workspace-config")).toBe(true);
    }
  }, 30_000);

  it("matches direct root Knip and preserves member settings from both entry points", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-root-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    write(repo, "knip.json", JSON.stringify({ workspaces: { "apps/web": {
      entry: ["src/live.ts"], project: ["src/**/*.ts"], ignore: ["src/intentionally-ignored.ts"],
    } } }));
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(repo, "apps/web/src/live.ts", "export const live = true;\n");
    write(repo, "apps/web/src/dead.ts", "export const dead = true;\n");
    write(repo, "apps/web/src/intentionally-ignored.ts", "export const ignored = true;\n");
    write(repo, "src/root-dead.ts", "export const rootDead = true;\n");

    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    const receiptPath = join(repo, "root-scope.json");
    const findings = await runCli(repo, ["--scope-out", receiptPath]);
    const receipt = readCorpusScannerScope(receiptPath, "quality-scan");
    if (receipt.observation.scanner !== "quality-scan") throw new Error("expected quality-scan receipt");
    expect(receipt.observation.productSources.count).toBe(4);
    expect(receipt.observation.knip.populations.reduce((sum, population) => sum + population.productSources, 0)).toBe(4);
    const unused = findings.filter((finding) => finding.taxonomy === "M5 — Slop / dead code" && finding.title.startsWith("Unused file"));
    expect(unused.map((finding) => finding.location).sort()).toEqual(direct.files.sort());
    expect(unused.map((finding) => finding.location).sort()).toEqual(["apps/web/src/dead.ts", "src/root-dead.ts"]);
    expect(unused.every((finding) => finding.confidence === "Confirmed")).toBe(true);
    expect(findings.some((finding) => finding.id === "M5-00" || finding.id === "M5-98")).toBe(false);
    expect(receipt.observation).toMatchObject({
      productSources: { count: 4 },
      knip: {
        discovered: ["(repo root)", "apps/web"], completed: ["(repo root)", "apps/web"], incomplete: [],
        populations: [
          { scope: "(repo root)", productSources: 1, status: "completed", configuration: "root-workspace-config" },
          { scope: "apps/web", productSources: 3, status: "completed", configuration: "root-workspace-config" },
        ],
      },
    });

    const member = join(repo, "apps/web");
    const memberReceiptPath = join(repo, "member-scope.json");
    const memberFindings = await runCli(member, ["--scope-out", memberReceiptPath]);
    expect(memberFindings.filter((finding) => finding.taxonomy === "M5 — Slop / dead code" && finding.title.startsWith("Unused file"))
      .map((finding) => finding.location)).toEqual(["src/dead.ts"]);
    expect(readCorpusScannerScope(memberReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 3 },
      knip: { discovered: ["(repo root)"], completed: ["(repo root)"], populations: [
        { scope: "(repo root)", productSources: 3, status: "completed", configuration: "root-workspace-config" },
      ] },
    });
  }, 30_000);

  it("discloses a member omitted by root Knip ignoreWorkspaces from both entry points", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-ignored-root-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    write(repo, "knip.json", JSON.stringify({
      workspaces: { "apps/*": { entry: ["src/live.ts"], project: ["src/**/*.ts"] } },
      ignoreWorkspaces: ["apps/{web,api}"],
    }));
    for (const name of ["web", "other"]) {
      write(repo, `apps/${name}/package.json`, JSON.stringify({ name, private: true }));
      write(repo, `apps/${name}/src/live.ts`, "export const live = true;\n");
      write(repo, `apps/${name}/src/dead.ts`, "export const dead = true;\n");
    }
    write(repo, "src/root-dead.ts", "export const rootDead = true;\n");

    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    const rootReceiptPath = join(repo, "root-scope.json");
    const rootFindings = await runCli(repo, ["--scope-out", rootReceiptPath]);
    expect(rootFindings.filter((finding) => finding.title.startsWith("Unused file"))
      .map((finding) => finding.location).sort()).toEqual(direct.files.sort());
    expect(rootFindings.find((finding) => finding.id === "M5-00")?.evidence).toContain("ignoreWorkspaces includes apps/web");
    expect(readCorpusScannerScope(rootReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 5 },
      knip: {
        discovered: ["(repo root)", "apps/other", "apps/web"],
        completed: ["(repo root)", "apps/other"], incomplete: ["apps/web"],
        populations: [
          { scope: "(repo root)", productSources: 1, status: "completed" },
          { scope: "apps/other", productSources: 2, status: "completed" },
          { scope: "apps/web", productSources: 2, status: "incomplete", configuration: "root-workspace-config", reason: expect.stringContaining("ignoreWorkspaces includes apps/web") },
        ],
      },
    });

    const memberReceiptPath = join(repo, "member-scope.json");
    const memberFindings = await runCli(join(repo, "apps/web"), ["--scope-out", memberReceiptPath]);
    expect(memberFindings.some((finding) => finding.title.startsWith("Unused file"))).toBe(false);
    expect(memberFindings.find((finding) => finding.id === "M5-00")?.evidence).toContain("ignoreWorkspaces includes apps/web");
    expect(readCorpusScannerScope(memberReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 2 }, knip: {
        discovered: ["(repo root)"], completed: [], incomplete: ["(repo root)"],
        populations: [{ scope: "(repo root)", productSources: 2, status: "incomplete", reason: expect.stringContaining("ignoreWorkspaces includes apps/web") }],
      },
    });
  }, 30_000);

  it.each(["function", "literal mutation", "provider wrapper"])("keeps %s root workspace selection unverified in both receipts", async (expression) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-executable-root-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    const config = { workspaces: { "apps/web": { entry: ["src/live.ts"], project: ["src/**/*.ts"] } } };
    const mutation = 'require("node:fs").appendFileSync(require("node:path").join(__dirname, "executions.txt"), "executed\\n");';
    write(repo, "knip.js", expression === "function"
      ? `module.exports = () => { ${mutation} return ${JSON.stringify({ ...config, ignoreWorkspaces: ["apps/web"] })}; };\n`
      : expression === "literal mutation"
      ? `module.exports = ${JSON.stringify(config)}; ${mutation} module.exports.ignoreWorkspaces = ['apps/web'];\n`
      : `module.exports = require('./provider.js').defineConfig(${JSON.stringify(config)});\n`);
    if (expression === "provider wrapper") write(repo, "provider.js", `exports.defineConfig = (config) => {
      ${mutation}
      return { ...config, ignoreWorkspaces: ['apps/web'] };
    };\n`);
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(repo, "apps/web/src/live.ts", "export const live = true;\n");
    write(repo, "apps/web/src/dead.ts", "export const dead = true;\n");
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    expect(direct.files).toEqual([]);
    expect(readFileSync(join(repo, "executions.txt"), "utf8")).toBe("executed\n");
    rmSync(join(repo, "executions.txt"));
    const rootReceiptPath = join(repo, "root-scope.json");
    const rootFindings = await runCli(repo, ["--scope-out", rootReceiptPath], undefined, UNSANDBOXED);
    expect(readFileSync(join(repo, "executions.txt"), "utf8")).toBe("executed\n");
    expect(rootFindings.some((finding) => finding.title.startsWith("Unused file"))).toBe(false);
    expect(rootFindings.find((finding) => finding.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
    expect(readCorpusScannerScope(rootReceiptPath, "quality-scan").observation).toMatchObject({
      knip: { incomplete: ["(repo root)", "apps/web"], populations: [
        { scope: "(repo root)", status: "incomplete", reason: expect.stringContaining("could not be inspected") },
        { scope: "apps/web", productSources: 2, status: "incomplete", reason: expect.stringContaining("could not be inspected") },
      ] },
    });
    rmSync(join(repo, "executions.txt"));
    const memberReceiptPath = join(repo, "member-scope.json");
    const memberFindings = await runCli(join(repo, "apps/web"), ["--scope-out", memberReceiptPath], undefined, UNSANDBOXED);
    expect(readFileSync(join(repo, "executions.txt"), "utf8")).toBe("executed\n");
    expect(memberFindings.some((finding) => finding.title.startsWith("Unused file"))).toBe(false);
    expect(memberFindings.find((finding) => finding.id === "M5-00")?.evidence).toContain("configuration could not be inspected");
    expect(readCorpusScannerScope(memberReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 2 }, knip: { incomplete: ["(repo root)"], populations: [
        { scope: "(repo root)", productSources: 2, status: "incomplete", reason: expect.stringContaining("could not be inspected") },
      ] },
    });
  }, 30_000);

  it("uses one ancestor Knip graph for a direct member and its declared nested member", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-nested-root-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*", "apps/web/packages/*"] }));
    write(repo, "knip.json", JSON.stringify({ workspaces: {
      "apps/web": { entry: ["src/live.ts"], project: ["src/**/*.ts"] },
      "apps/web/packages/leaf": { entry: ["src/live.ts"], project: ["src/**/*.ts"] },
    } }));
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true, workspaces: ["packages/*"] }));
    write(repo, "apps/web/src/live.ts", "export const live = true;\n");
    write(repo, "apps/web/src/dead.ts", "export const dead = true;\n");
    write(repo, "apps/web/packages/leaf/package.json", JSON.stringify({ name: "leaf", private: true }));
    write(repo, "apps/web/packages/leaf/src/live.ts", "export const live = true;\n");
    write(repo, "apps/web/packages/leaf/src/dead.ts", "export const dead = true;\n");
    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    const receiptPath = join(repo, "member-scope.json");
    const findings = await runCli(join(repo, "apps/web"), ["--scope-out", receiptPath]);
    expect(findings.filter((finding) => finding.title.startsWith("Unused file"))
      .map((finding) => finding.location).sort())
      .toEqual(direct.files.filter((file) => file.startsWith("apps/web/"))
        .map((file) => file.slice("apps/web/".length)).sort());
    expect(findings.filter((finding) => finding.title.startsWith("Unused file"))
      .map((finding) => finding.location).sort()).toEqual(["packages/leaf/src/dead.ts", "src/dead.ts"]);
    expect(findings.some((finding) => finding.id === "M5-00" || finding.id === "M5-98")).toBe(false);
    expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 4 }, knip: {
        discovered: ["(repo root)", "packages/leaf"], completed: ["(repo root)", "packages/leaf"], incomplete: [],
        populations: [
          { scope: "(repo root)", productSources: 2, status: "completed", configuration: "root-workspace-config" },
          { scope: "packages/leaf", productSources: 2, status: "completed", configuration: "root-workspace-config" },
        ],
      },
    });
  }, 30_000);

  it("counts Knip-only configured workspaces and honors them on direct member scans", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-knip-only-workspace-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/web"] }));
    const memberConfig = { entry: ["src/live.ts"], project: ["src/**/*.ts"], ignore: ["src/ignored.ts"] };
    write(repo, "knip.json", JSON.stringify({ workspaces: { "apps/web": memberConfig, "tools/worker": memberConfig } }));
    for (const scope of ["apps/web", "tools/worker"]) {
      write(repo, `${scope}/package.json`, JSON.stringify({ name: scope.replace("/", "-"), private: true }));
      write(repo, `${scope}/src/live.ts`, "export const live = true;\n");
      write(repo, `${scope}/src/dead.ts`, "export const dead = true;\n");
      write(repo, `${scope}/src/ignored.ts`, "export const ignored = true;\n");
    }

    const direct = JSON.parse(execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
      ["--reporter", "json", "--no-exit-code"], { cwd: repo, encoding: "utf8" })) as { files: string[] };
    const rootReceiptPath = join(repo, "root-scope.json");
    const rootFindings = await runCli(repo, ["--scope-out", rootReceiptPath]);
    expect(rootFindings.filter((finding) => finding.title.startsWith("Unused file"))
      .map((finding) => finding.location).sort()).toEqual(direct.files.sort());
    expect(readCorpusScannerScope(rootReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 6 }, knip: {
        discovered: ["(repo root)", "apps/web", "tools/worker"], completed: ["(repo root)", "apps/web", "tools/worker"], incomplete: [],
        populations: [
          { scope: "(repo root)", productSources: 0, status: "completed", configuration: "root-workspace-config" },
          { scope: "apps/web", productSources: 3, status: "completed", configuration: "root-workspace-config" },
          { scope: "tools/worker", productSources: 3, status: "completed", configuration: "root-workspace-config" },
        ],
      },
    });

    const memberReceiptPath = join(repo, "member-scope.json");
    const memberFindings = await runCli(join(repo, "tools/worker"), ["--scope-out", memberReceiptPath]);
    expect(memberFindings.filter((finding) => finding.title.startsWith("Unused file"))
      .map((finding) => finding.location)).toEqual(["src/dead.ts"]);
    expect(readCorpusScannerScope(memberReceiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 3 }, knip: {
        discovered: ["(repo root)"], completed: ["(repo root)"], incomplete: [],
        populations: [{ scope: "(repo root)", productSources: 3, status: "completed", configuration: "root-workspace-config" }],
      },
    });
  }, 30_000);

  it("discloses root sources left outside member-local Knip runs", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-local-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(repo, "apps/web/knip.json", JSON.stringify({ entry: ["src/live.ts"], project: ["src/**/*.ts"], ignore: ["src/ignored.ts"] }));
    write(repo, "apps/web/src/live.ts", "export const live = true;\n");
    write(repo, "apps/web/src/dead.ts", "export const dead = true;\n");
    write(repo, "apps/web/src/ignored.ts", "export const ignored = true;\n");
    write(repo, "src/root-dead.ts", "export const rootDead = true;\n");

    const receiptPath = join(repo, "scope.json");
    const findings = await runCli(repo, ["--scope-out", receiptPath]);
    expect(findings.filter((finding) => finding.taxonomy === "M5 — Slop / dead code" && finding.title.startsWith("Unused file"))
      .map((finding) => finding.location)).toEqual(["apps/web/src/dead.ts"]);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("root or undeclared product source");
    expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 4 },
      knip: {
        discovered: ["(repo root)", "apps/web"], completed: ["apps/web"], incomplete: ["(repo root)"],
        populations: [
          { scope: "(repo root)", productSources: 1, status: "incomplete", configuration: "none", reason: expect.stringContaining("root or undeclared product source") },
          { scope: "apps/web", productSources: 3, status: "completed", configuration: "local-config" },
        ],
      },
    });
  }, 30_000);
});

// #810: the "NEEDS target npm install" prereq. This fixture ships a vite.config.ts that imports an
// uninstalled plugin (@vitejs/plugin-react) — exactly what a target with no node_modules looks like:
// knip aborts trying to LOAD that plugin config (MEASURED against knip 5.88.1: exit 2, no JSON).
// Before #810 M5 produced only the M5-00 "did not complete" gap (zero findings). Now it re-runs with
// every knip plugin disabled + inferred entries and surfaces the dead file at review tier, disclosing
// the reduced mode as M5-98. A regression that drops the retry produces M5-00 and no dead-code finding.
function noNodeModulesViteFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-noinstall-cli-"));
  dirs.push(repo);
  write(repo, "package.json", JSON.stringify({ name: "noinstall", private: true, version: "0.0.0", type: "module", packageManager: "pnpm@9.0.0", devDependencies: { vite: "^5.0.0", "@vitejs/plugin-react": "^4.0.0" } }));
  // Imports an uninstalled plugin → knip can't load this config without the target's node_modules.
  write(repo, "vite.config.cjs", 'require("node:fs").writeFileSync("target-provider-consumed", "yes");\nrequire("@vitejs/plugin-react");\nmodule.exports = {};\n');
  write(repo, "index.html", '<!doctype html>\n<html>\n  <body>\n    <script type="module" src="/src/main.ts"></script>\n  </body>\n</html>\n');
  write(repo, "src/main.ts", 'import { used } from "./used.js";\nconsole.log(used);\n');
  write(repo, "src/used.ts", 'export const used = "u";\n');
  write(repo, "src/dead.ts", 'export const dead = "d";\n');
  write(repo, "src/cache/.pnpm-store/v3/pkg/dead.ts", 'export const dependencyArtifact = "ignored";\n');
  return repo;
}

function noNodeModulesReactRouterFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-react-router-degraded-cli-"));
  dirs.push(repo);
  write(
    repo,
    "package.json",
    JSON.stringify({
      name: "react-router-degraded",
      private: true,
      version: "0.0.0",
      type: "module",
      dependencies: { "@react-router/node": "^7.0.0", "react-router": "^7.0.0" },
      devDependencies: { "@react-router/dev": "^7.0.0", vite: "^6.0.0" },
    }),
  );
  // A rejected partial install must not execute either provider-bearing config. The static
  // app/routes.ts contract entry imports the actual route module, preserving source-evidenced
  // reachability without blessing every helper nested anywhere below app/routes/ as an entry.
  write(
    repo,
    "react-router.config.js",
    'require("node:fs").writeFileSync("target-provider-consumed", "yes");\nrequire("missing-react-router-provider");\nmodule.exports = {};\n',
  );
  write(repo, "app/routes.ts", 'import Dashboard from "./routes/dashboard.js";\nexport default [Dashboard];\n');
  write(repo, "app/routes/dashboard.tsx", 'import { live } from "../components/live.js";\nexport default function Dashboard() { return live; }\n');
  write(repo, "app/routes/api/lib/dead-helper.ts", 'export const deadNestedRouteHelper = "dead";\n');
  write(repo, "app/components/live.ts", 'export const live = "reachable";\nexport const sourceLocalDeadExport = "dead";\n');
  write(repo, "app/components/dead.ts", 'export const genuinelyDead = "dead";\n');
  return repo;
}

function degradedWorkspaceResolverFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-workspace-resolver-cli-"));
  dirs.push(repo);
  write(repo, "package.json", JSON.stringify({ name: "resolver-boundary-root", private: true, workspaces: ["apps/*", "packages/*"] }));
  write(
    repo,
    "apps/web/package.json",
    JSON.stringify({
      name: "@fixture/web",
      private: true,
      type: "module",
      dependencies: { "@react-router/node": "^7.0.0", "react-router": "^7.0.0" },
      devDependencies: { "@react-router/dev": "^7.0.0" },
    }),
  );
  write(repo, "packages/contracts/package.json", JSON.stringify({ name: "@fixture/contracts", private: true, main: "index.js", types: "index.d.ts" }));
  write(repo, "packages/contracts/index.js", 'exports.runtimeValue = "live";\n');
  write(repo, "packages/contracts/index.d.ts", 'export interface Contract { value: string }\nexport declare const runtimeValue: string;\n');
  // Model a rejected partial materialization: source imports can resolve, but the scanner must not
  // execute the target's provider-bearing config. The app intentionally omits @fixture/contracts
  // from its own manifest to make Knip emit the three unlisted-import shapes below.
  write(repo, "apps/web/node_modules/@fixture/contracts/package.json", JSON.stringify({ name: "@fixture/contracts", main: "index.js", types: "index.d.ts" }));
  write(repo, "apps/web/node_modules/@fixture/contracts/index.js", 'exports.runtimeValue = "live";\n');
  write(repo, "apps/web/node_modules/@fixture/contracts/index.d.ts", 'export interface Contract { value: string }\nexport declare const runtimeValue: string;\n');
  write(
    repo,
    "apps/web/react-router.config.cjs",
    'require("node:fs").writeFileSync("target-provider-consumed", "yes");\nconst contracts = require("@fixture/contracts");\nmodule.exports = { contracts };\n',
  );
  write(repo, "apps/web/app/runtime.ts", 'import { runtimeValue } from "@fixture/contracts";\nexport const live = runtimeValue;\n');
  write(repo, "apps/web/app/routes/dashboard.ts", 'import { live } from "../runtime.js";\nexport default live;\n');
  write(repo, "apps/web/app/routes/types.ts", 'import type { Contract } from "@fixture/contracts";\nexport default {} satisfies Contract;\n');
  write(repo, "apps/web/app/routes.ts", 'import Dashboard from "./routes/dashboard.js";\nimport Types from "./routes/types.js";\nexport default [Dashboard, Types];\n');
  return repo;
}

describe("quality-scan CLI — M5 runs without the target's node_modules via a plugins-disabled retry (#810)", () => {
  it.each(["forced", "retry"])("isolates %s source-only scans from package Knip plugin and exclusion overrides", async (mode) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-degraded-package-knip-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "source-only-root", private: true,
      workspaces: ["apps/*", "!apps/negative"],
      knip: {
        entry: ["absent-entry.ts"], project: ["absent-project/**/*.ts"],
        ignore: ["**"], ignoreFiles: ["**"], ignoreIssues: { "**": ["files"] },
        exclude: ["files"], rules: { files: "off" }, ignoreWorkspaces: ["apps/ignored"], vite: {},
        workspaces: { ".": { vite: {} }, "apps/web": { vite: {} }, "tools/worker": { vite: {} } },
      },
    }));
    write(repo, "vite.config.cjs", 'require("node:fs").appendFileSync("root-provider-consumed", "executed\\n"); throw new Error("root provider deliberately unavailable"); module.exports = {};\n');
    write(repo, "root-dead.ts", "export const rootDead = true;\n");
    for (const member of ["apps/web", "apps/ignored", "apps/negative", "tools/worker"]) {
      write(repo, `${member}/package.json`, JSON.stringify({ name: member.replaceAll("/", "-"), private: true }));
      write(repo, `${member}/src/index.ts`, "export const entry = true;\n");
      write(repo, `${member}/src/dead.ts`, "export const dead = true;\n");
      write(repo, `${member}/vite.config.cjs`, `require("node:fs").appendFileSync(${JSON.stringify(join(repo, "member-provider-consumed"))}, "executed\\n"); module.exports = {};\n`);
    }
    let initialProviderExecutions: string | undefined;
    if (mode === "retry") {
      // Knip's loader can evaluate a throwing module more than once within its first attempt.
      // Establish that actual failed-attempt count, then prove Harvey's retry adds no executions.
      expect(() => execFileSync(join(REPO_ROOT, "node_modules/.bin/knip"),
        ["--reporter", "json", "--no-exit-code"], { cwd: repo, stdio: "pipe" }))
        .toThrow("root provider deliberately unavailable");
      initialProviderExecutions = readFileSync(join(repo, "root-provider-consumed"), "utf8");
      rmSync(join(repo, "root-provider-consumed"));
    }
    const scopePath = join(repo, "scope.json");
    const findings = await runCli(repo, ["--scope-out", scopePath,
      ...(mode === "forced" ? ["--degraded-knip-reason", "Dependency preparation rejected the target tree."] : []),
    ], undefined, UNSANDBOXED);
    expect(existsSync(join(repo, "member-provider-consumed"))).toBe(false);
    expect(existsSync(join(repo, "root-provider-consumed"))).toBe(mode === "retry");
    if (mode === "retry") expect(readFileSync(join(repo, "root-provider-consumed"), "utf8")).toBe(initialProviderExecutions);
    const expectedDead = ["apps/ignored/src/dead.ts", "apps/web/src/dead.ts", "root-dead.ts", "tools/worker/src/dead.ts"];
    expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort()).toEqual(expectedDead);
    expect(findings.filter((finding) => expectedDead.includes(finding.location)).every((finding) => finding.confidence === "Review")).toBe(true);
    expect(findings.find((finding) => finding.id === "M5-98")?.evidence)
      .toContain(mode === "forced" ? "Dependency preparation rejected" : "a configuration file failed to load (it threw an error while the dead-code engine read it)");
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("negative-workspace-glob");
    expect(readCorpusScannerScope(scopePath, "quality-scan").observation).toMatchObject({
      productSources: { count: 14 },
      knip: { completed: ["(repo root)", "apps/ignored", "apps/web", "tools/worker"], incomplete: ["apps/negative"], populations: [
        { scope: "(repo root)", productSources: 2, status: "reduced", configuration: "harvey-inferred" },
        { scope: "apps/ignored", productSources: 3, status: "reduced", configuration: "harvey-inferred" },
        { scope: "apps/negative", productSources: 3, status: "incomplete", reason: expect.stringContaining("negative-workspace-glob") },
        { scope: "apps/web", productSources: 3, status: "reduced", configuration: "harvey-inferred" },
        { scope: "tools/worker", productSources: 3, status: "reduced", configuration: "harvey-inferred" },
      ] },
    });
  }, 30_000);

  it.each(["growth", "replacement"] as const)("discloses retry source population %s after refreshing framework inventory", async (change) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-retry-fresh-"));
    const observer = mkdtempSync(join(tmpdir(), "harvey-quality-retry-observer-"));
    dirs.push(repo, observer);
    write(repo, "package.json", JSON.stringify({ name: "retry-fresh", private: true, type: "module" }));
    write(repo, "tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "generated" }, files: ["main.ts"] }));
    write(repo, "main.ts", "export const main = true;\n");
    write(repo, "generated/client.ts", "export const mode = import.meta.env.MODE;\n");
    write(repo, "index.html", '<script type="module" src="/ui/start.ts"></script>\n');
    write(repo, "ui/start.ts", "export const start = true;\n");
    const retryCompilerOptions = change === "growth" ? { noEmit: true } : { outDir: "ui" };
    write(repo, "knip.config.ts", `import { writeFileSync } from "node:fs";
export default () => {
  writeFileSync("tsconfig.json", JSON.stringify({ compilerOptions: ${JSON.stringify(retryCompilerOptions)}, files: ["main.ts"] }));
  throw new Error("fixture changes compiler scope before failing");
};\n`);
    const observedConfig = join(observer, "retry-config.json");
    const preload = join(observer, "observe.cjs");
    writeFileSync(preload, `const cp = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const original = cp.execFileSync;
cp.execFileSync = function (file, args, options) {
  const config = args && args[args.indexOf("-c") + 1];
  // The static configuration lies beside the one knip is handed; the retry runs last, so its copy is the one kept.
  if ([file, ...(args || [])].some((arg) => path.basename(String(arg)) === "knip") && config) {
    fs.writeFileSync(${JSON.stringify(observedConfig)}, fs.readFileSync(path.join(path.dirname(config), ".knip.harvey.json")));
  }
  return original.apply(this, arguments);
};
require("node:module").syncBuiltinESMExports();\n`);
    const output = join(repo, "quality-out.json");
    const receiptPath = join(repo, "scope.json");
    await spawnCli(process.execPath, ["--require", preload, "--import", "tsx", CLI, repo, TRUSTED, "--out", output, "--scope-out", receiptPath], REPO_ROOT, undefined, { env: UNSANDBOXED });
    const config = JSON.parse(readFileSync(observedConfig, "utf8")) as { entry: string[]; vite: boolean };
    expect(config.entry).toContain("index.html");
    expect(config.vite).toBe(false);
    const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
    const initialPaths = ["knip.config.ts", "main.ts", "ui/start.ts"];
    const retryPaths = ["knip.config.ts", "main.ts", "generated/client.ts", ...(change === "growth" ? ["ui/start.ts"] : [])];
    const initialDigest = digestObservedPaths(initialPaths);
    const retryDigest = digestObservedPaths(retryPaths);
    const reason = findings.find((finding) => finding.id === "M5-00")?.evidence;
    expect(reason).toContain(`initial 3 file(s), paths SHA-256 ${initialDigest}`);
    expect(reason).toContain(`retry ${retryPaths.length} file(s), paths SHA-256 ${retryDigest}`);
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-98" }));
    expect(findings).toContainEqual(expect.objectContaining({ location: "generated/client.ts", confidence: "Review", precisionTier: "review" }));
    expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: 3, pathsDigest: initialDigest },
      knip: { completed: [], reduced: [], incomplete: ["(repo root)"], populations: [
        { scope: "(repo root)", productSources: 3, pathsDigest: initialDigest, status: "incomplete", configuration: "harvey-inferred",
          reason: expect.stringContaining(`retry ${retryPaths.length} file(s), paths SHA-256 ${retryDigest}`) },
      ] },
    });
    const stableFindings = await runCli(repo, ["--scope-out", receiptPath]);
    expect(stableFindings.find((finding) => finding.id === "M5-00")).toBeUndefined();
    expect(stableFindings).toContainEqual(expect.objectContaining({ location: "generated/client.ts", confidence: "Review", precisionTier: "review" }));
    expect(readCorpusScannerScope(receiptPath, "quality-scan").observation).toMatchObject({
      productSources: { count: retryPaths.length, pathsDigest: retryDigest },
      knip: { completed: ["(repo root)"], reduced: ["(repo root)"], incomplete: [], populations: [
        { scope: "(repo root)", productSources: retryPaths.length, pathsDigest: retryDigest, status: "reduced", configuration: "harvey-inferred" },
      ] },
    });
  }, 30000);

  it("produces dead-code findings on a no-node_modules target and discloses the reduced tier as M5-98, not the M5-00 gap", async () => {
    const findings = await runCli(noNodeModulesViteFixture());
    const unusedFile = (name: string) => findings.find((f) => f.taxonomy.startsWith("M5 —") && f.title.startsWith("Unused") && f.location.endsWith(name));

    // The dead file is surfaced even though knip could not load the target's config — at review tier
    // (entries were inferred by the degraded retry, same contingency as #696).
    const dead = unusedFile("src/dead.ts");
    expect(dead).toBeDefined();
    expect(dead?.confidence).toBe("Review");
    expect(dead?.precisionTier).toBe("review");

    // main-reachable file is NOT flagged — the inferred Vite/index.html entry globs still resolve it.
    expect(unusedFile("src/used.ts")).toBeUndefined();

    // reduced-mode disclosure present; the "did not complete" gap is NOT (it DID complete via retry).
    const reduced = findings.find((f) => f.id === "M5-98");
    expect(reduced).toBeDefined();
    expect(reduced?.taxonomy).toContain("M5");
    expect(reduced?.fix).toContain("dependencies");
    expect(findings.find((f) => f.id === "M5-00")).toBeUndefined();
    expect(findings.some((finding) => finding.location.includes(".pnpm-store"))).toBe(false);
  }, 30000);

  it("starts directly in the source-only tier when dependency preparation rejected the installed tree", async () => {
    const repo = noNodeModulesViteFixture();
    const findings = await runCli(repo, ["--degraded-knip-reason", "dependency preparation incomplete: clean install failed"], "canary-quality-unrequested-stdin");
    expect(existsSync(join(repo, "target-provider-consumed"))).toBe(false);
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-01", location: expect.stringMatching(/src\/dead\.ts$/), confidence: "Review" }));
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-98", evidence: expect.stringContaining("dependency preparation incomplete") }));
    expect(findings.find((finding) => finding.id === "M5-98")?.evidence).not.toContain("canary-quality-unrequested-stdin");
    expect(findings.find((finding) => finding.id === "M5-00")).toBeUndefined();
    expect(findings.some((finding) => finding.location.includes(".pnpm-store"))).toBe(false);
  }, 30000);

  it("preserves an explicit stdin reason byte-for-byte in M5-98 without executing the target provider (#1778)", async () => {
    const repo = noNodeModulesViteFixture();
    const reason = "  dependency preparation incomplete: canary-quality-\u00e9\ud83d\udea6\"'\\\nsecond line\n";
    const findings = await runCli(repo, ["--degraded-knip-reason-stdin", "--degraded-knip-unresolved-dependency-surface"], reason);
    expect(existsSync(join(repo, "target-provider-consumed"))).toBe(false);
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-98", evidence: `knip ran with all plugins disabled and Harvey-inferred entry points instead of the target's own configuration, for the reason that follows: (repo root): ${reason}` }));
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-01", location: expect.stringMatching(/src\/dead\.ts$/), confidence: "Review" }));
    expect(findings.find((finding) => finding.id === "M5-00")).toBeUndefined();
  }, 30000);

  it.each([
    { args: ["--degraded-knip-reason-stdin"], input: "", diagnostic: "--degraded-knip-reason-stdin requires a non-empty reason" },
    { args: ["--degraded-knip-reason-stdin"], input: " \t\n", diagnostic: "--degraded-knip-reason-stdin requires a non-empty reason" },
    { args: ["--degraded-knip-reason-stdin", "--degraded-knip-reason", "canary-quality-conflict"], input: null, diagnostic: "choose only one degraded Knip reason source" },
    { args: ["--degraded-knip-unresolved-dependency-surface"], input: "canary-quality-unrequested", diagnostic: "--degraded-knip-unresolved-dependency-surface requires --degraded-knip-reason or --degraded-knip-reason-stdin" },
  ])("rejects invalid reason sources before scanning: $args / $input (#1778)", async ({ args, input, diagnostic }) => {
    const repo = noNodeModulesViteFixture();
    await expect(runCli(repo, args, input)).rejects.toMatchObject({ exitCode: 2, stderr: `${diagnostic}\n` });
    expect(existsSync(join(repo, "quality-out.json"))).toBe(false);
    expect(existsSync(join(repo, "target-provider-consumed"))).toBe(false);
  }, 30000);

  it("checks usage before reading a requested stdin reason (#1778)", async () => {
    await expect(spawnCli("node_modules/.bin/tsx", [CLI, "--degraded-knip-reason-stdin"], REPO_ROOT, null)).rejects.toMatchObject({ exitCode: 2, stderr: expect.stringMatching(/^usage: /) });
  }, 30000);

  it("reconstructs framework-contract route entries without executing rejected React Router config", async () => {
    const repo = noNodeModulesReactRouterFixture();
    const findings = await runCli(repo, ["--degraded-knip-reason", "dependency preparation incomplete: clean install failed"]);
    const unusedFile = (name: string) => findings.find(
      (finding) => finding.taxonomy.startsWith("M5 —") && /^Unused (?:security-relevant )?file:/.test(finding.title) && finding.location.endsWith(name),
    );

    expect(existsSync(join(repo, "target-provider-consumed"))).toBe(false);
    expect(unusedFile("app/routes/dashboard.tsx")).toBeUndefined();
    expect(unusedFile("app/routes/api/lib/dead-helper.ts")).toMatchObject({ severity: "Low", confidence: "Review", precisionTier: "review" });
    expect(unusedFile("app/components/live.ts")).toBeUndefined();
    expect(unusedFile("app/components/dead.ts")).toMatchObject({ severity: "Low", confidence: "Review", precisionTier: "review" });
    expect(findings).toContainEqual(expect.objectContaining({
      title: "Unused exports in app/components/live.ts",
      severity: "Low",
      confidence: "Confirmed",
      evidence: expect.stringContaining("sourceLocalDeadExport"),
    }));
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-98" }));
    expect(findings.some((finding) => finding.id === "M5-00")).toBe(false);
  }, 30000);

  it("separates workspace resolver-contingent config/type imports from reliable runtime imports", async () => {
    const repo = degradedWorkspaceResolverFixture();
    const findings = await runCli(repo, ["--degraded-knip-reason", "dependency preparation incomplete: clean install failed"]);
    const unlisted = (location: string) => findings.find(
      (finding) => finding.title.startsWith("Unlisted import") && finding.location === location,
    );

    expect(existsSync(join(repo, "apps/web/target-provider-consumed"))).toBe(false);
    expect(unlisted("apps/web/react-router.config.cjs")).toMatchObject({ severity: "Info", confidence: "Review", precisionTier: "review" });
    expect(unlisted("apps/web/app/routes/types.ts")).toMatchObject({ severity: "Info", confidence: "Review", precisionTier: "review" });
    expect(unlisted("apps/web/app/runtime.ts")).toMatchObject({ severity: "Medium", confidence: "Confirmed", precisionTier: "high" });
    expect(findings).toContainEqual(expect.objectContaining({ id: "M5-98" }));
    expect(findings.some((finding) => finding.id === "M5-00")).toBe(false);
  }, 30000);
});

// #948 (remainder of #931): jscpd resolves its `.jscpd.json` auto-discovery AND, separately, its
// own CWD's `.gitignore` (a second, less-anchored .gitignore reader in jscpd's own CLI package,
// distinct from the one @jscpd/finder uses for the scanned directory itself) relative to
// `process.cwd()` of the CHILD PROCESS — not the target directory passed on the command line.
// Confirmed by instrumenting jscpd 4.2.5 directly: a multi-segment `.gitignore` entry read from an
// unrelated CWD gets converted into an ANY-DEPTH glob that can accidentally match a directory name
// inside a wholly unrelated scanned tree, silently emptying jscpd's file list — exactly the
// "some absolute paths" cwd-dependence #931 measured on documenso. This engineers a deterministic
// collision (rather than relying on a real repo's real path to coincidentally collide) and proves
// quality-scan's own jscpd invocation is no longer cwd-dependent: pinning `cwd: dir` in runJscpd
// (src/cli/quality-scan.ts) makes the child read the TARGET's own .gitignore/.jscpd.json
// regardless of where quality-scan itself happens to be launched from.
function poisonCwdFixture(): { poisonCwd: string; target: string } {
  const poisonCwd = mkdtempSync(join(tmpdir(), "harvey-quality-poison-cwd-"));
  dirs.push(poisonCwd);
  execFileSync("git", ["init", "-q"], { cwd: poisonCwd });
  // A multi-segment, non-rooted .gitignore entry — jscpd's CWD-based reader (src/init/ignore.ts)
  // has no concept of a scan-relative baseDir, so it converts this into a bare "**/zzz/dup/**"
  // any-depth glob instead of anchoring it to poisonCwd, unlike @jscpd/finder's own (correct)
  // per-scanDir gitignore collector.
  writeFileSync(join(poisonCwd, ".gitignore"), "zzz/dup\n");

  const target = mkdtempSync(join(tmpdir(), "harvey-quality-poison-target-"));
  dirs.push(target);
  execFileSync("git", ["init", "-q"], { cwd: target });
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "poison-target-fixture", private: true }));
  // Every comparable source file lives under zzz/dup/ — if the poisoned CWD's any-depth glob
  // leaks into this scan, it excludes the target's ENTIRE file list, not just a subset.
  write(target, "zzz/dup/a.ts", CLONED_BLOCK);
  write(target, "zzz/dup/b.ts", CLONED_BLOCK);
  return { poisonCwd, target };
}

async function runCliFromCwd(cwd: string, repo: string): Promise<Finding[]> {
  const outPath = join(repo, "quality-out.json");
  // Absolute tsx path: `cwd` here is the whole point under test (an unrelated directory), so a
  // repo-relative "node_modules/.bin/tsx" (which every other helper in this file can use because
  // THEY pin cwd: REPO_ROOT) would not resolve.
  await spawnCli(join(REPO_ROOT, "node_modules", ".bin", "tsx"), [CLI, repo, TRUSTED, "--out", outPath], cwd);
  return JSON.parse(readFileSync(outPath, "utf8")) as Finding[];
}

describe("quality-scan CLI — jscpd is not poisoned by an unrelated CWD's .gitignore/.jscpd.json (#948)", () => {
  it("finds the real cross-file clone even when launched from a CWD whose own .gitignore would (if leaked) exclude the whole target", async () => {
    const { poisonCwd, target } = poisonCwdFixture();
    const findings = await runCliFromCwd(poisonCwd, target);

    const clone = findings.filter((f) => f.taxonomy.startsWith("M4 —") && f.location.includes("zzz/dup/a.ts") && f.location.includes("zzz/dup/b.ts"));
    expect(clone.length).toBeGreaterThan(0);
    // The coverage-gap disclosure (jscpd wrote no report / analysed nothing) must NOT fire —
    // that's the exact symptom this test guards against regressing to.
    expect(findings.find((f) => f.id === "M4-99")).toBeUndefined();
  }, 30000);
});

// GitLab #2315: jscpd applied the operator's global git excludes file and every .gitignore above the target. MEASURED on
// main 933480f09: either one naming a copy took the clone out of M4 (0%, one file compared).
describe("quality-scan CLI — the M4 measure does not depend on the operator's git configuration or folders above the target (#2315)", () => {
  it("reports the clone whatever the operator's global excludes and an ancestor .gitignore list", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2315-")));
    dirs.push(fixture);
    const repo = join(fixture, "upload", "target");
    write(repo, "package.json", JSON.stringify({ name: "m4-2315", private: true }));
    write(repo, "src/a.ts", CLONED_BLOCK);
    write(repo, "src/b.ts", CLONED_BLOCK);
    writeFileSync(join(fixture, "upload", ".gitignore"), "b.ts\n");
    writeFileSync(join(fixture, "operator-excludes"), "a.ts\n");
    writeFileSync(join(fixture, "operator-gitconfig"), `[core]\n\texcludesFile = ${join(fixture, "operator-excludes")}\n`);
    const findings = await runCli(repo, ["--timeout", "60"], undefined, { ...process.env, GIT_CONFIG_GLOBAL: join(fixture, "operator-gitconfig") });
    expect(findings.find((f) => f.id === "M4-99")).toBeUndefined();
    expect(findings.some((f) => f.title === "Duplicated code: src/a.ts ↔ src/b.ts" || f.title === "Duplicated code: src/b.ts ↔ src/a.ts")).toBe(true);
  }, 120_000);
});

// GitLab #2330: a clone finding quoted the cloned block verbatim. MEASURED on main 933480f09: two identical YAML files
// holding the made-up line below gave M4-01 quoting it, and it printed in the rendered report and the SARIF. Operator
// ruling 2026-11-29 on !383: code clones keep a preview with credential-named literals blanked; other formats quote no text.
describe("quality-scan CLI — clone evidence carries no credential from a cloned configuration file (#2330)", () => {
  it("quotes no text from data and markup clones, and blanks credential-named literals in a TypeScript and a Python clone", async () => {
    const MARKER = "FAKEMARKERpw0x7Q9z";
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-2330-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "m4-2330", private: true }));
    write(repo, "src/index.ts", "export function main(): number {\n  return 1;\n}\n");
    const rows = Array.from({ length: 40 }, (_, i) => i);
    const yaml = ["database:", "  host: db.internal.example", `  password: ${MARKER}`, "  passphrase: MKPHRASE", ...rows.map((i) => `  setting_${i}: neighbour_${i}`)].join("\n");
    write(repo, "config/a.yaml", `${yaml}\n`);
    write(repo, "config/b.yaml", `${yaml}\n`);
    const xml = ["<config>", '  <add key="ClientSecret" value="MKADD"/>', ...rows.map((i) => `  <setting id="s${i}">neighbour_${i}</setting>`), "</config>"].join("\n");
    write(repo, "web/a.xml", `${xml}\n`);
    write(repo, "web/b.xml", `${xml}\n`);
    const tail = rows.map((i) => `other.${i}=neighbour_${i}`).join("\n");
    write(repo, "keyless/staging.properties", `staging.db.password=MKKEYLESS9\n${tail}\n`);
    write(repo, "keyless/prod.properties", `prod.db.password=MKKEYLESS9\n${tail}\n`);
    const code = ['export const signingKey = "MKCODEKEY";', ...rows.map((i) => `export const neighbour${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    write(repo, "src/a.ts", `${code}\n`);
    write(repo, "src/b.ts", `${code}\n`);
    // Python: a code format a finding quotes from the copied text. TypeScript above is quoted only from its two files
    // (ruling 5 on GitLab #2330, then GitLab #2400), which this CLI reads inside the target.
    const python =['signing_key = "MKCODEPY"', ...rows.map((i) => `neighbour_${i} = compute(${i}, "neighbour_${i}")`)].join("\n");
    write(repo, "lib/a.py", `${python}\n`);
    write(repo, "lib/b.py", `${python}\n`);
    const findings = await runCli(repo, ["--timeout", "60"]);
    const clone = (prefix: string) => findings.find((f) => f.title.startsWith(`Duplicated code: ${prefix}`));
    for (const prefix of ["config/", "web/", "keyless/"]) expect(clone(prefix)?.evidence).toMatch(/^The cloned text is not quoted for this kind of file \(format: (yaml|markup|properties)\)\./);
    expect(clone("src/")?.evidence).toMatch(/^export const signingKey = \[REDACTED\]; \/ export const neighbour0 = compute\(0, "neighbour_0"\);/);
    expect(clone("lib/")?.evidence).toMatch(/^signing_key = \[REDACTED\] \/ neighbour_0 = compute\(0, "neighbour_0"\)/);
    const documents = [JSON.stringify(findings), buildHtml({ meta: META, findings }), JSON.stringify(toSarif(findings, { coverage: [] }, {}))];
    for (const document of documents) {
      for (const value of [MARKER, "MKPHRASE", "MKADD", "MKKEYLESS9", "MKCODEKEY", "MKCODEPY", "setting_7", "other.7", "neighbour30"]) expect(document).not.toContain(value);
    }
  }, 120_000);

  // GitLab #2400: the copied text alone does not show the name that owns a value. MEASURED on main 91d4a6aa7 through
  // jscpdToFindings: a clone that starts inside the body of a credential-named Python function printed the value it
  // returns, and a TypeScript clone was not quoted at all. The CLI now reads each clone's two files inside the target.
  it("hides a value whose owning name is above the copy, in a markup container or in its file's path, and keeps the preview (#2400, #2430)", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-2400-"));
    dirs.push(repo);
    write(repo, "package.json", JSON.stringify({ name: "m4-2400", private: true }));
    write(repo, "src/index.ts", "export function main(): number {\n  return 1;\n}\n");
    const rows = Array.from({ length: 40 }, (_, i) => i);
    const script = (name: string, stage: string): string => [`export function ${name}(): string {`, `  log(${stage});`, '  return "MKABOVETS";', "}", ...rows.map((i) => `export const fn${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    // The credential's name is in the first file of one pair and the second of the other, whichever jscpd reads first.
    write(repo, "one/a/store.ts", `${script("getSigningKey", "stageA")}\n`);
    write(repo, "one/b/store.ts", `${script("getLabel", "stageB")}\n`);
    const python = (name: string, stage: string): string => [`def ${name}():`, `    log(${stage})`, '    return "MKABOVEPY"', "", ...rows.map((i) => `py_${i} = compute(${i}, "neighbour_${i}")`)].join("\n");
    write(repo, "two/a/store.py", `${python("get_label", "stage_a")}\n`);
    write(repo, "two/b/store.py", `${python("get_signing_key", "stage_b")}\n`);
    // The same Python pair under ordinary names: nothing owns the value, and it is quoted as written.
    const plain = (name: string, stage: string): string => python(name, stage).replace("MKABOVEPY", "MKPLAINPY").replaceAll("py_", "plain_");
    write(repo, "three/a/store.py", `${plain("get_label", "stage_a")}\n`);
    write(repo, "three/b/store.py", `${plain("get_title", "stage_b")}\n`);
    // 404-R1-1 and 404-S1-1: the credential's name inside a `{}` container of a markup tree, in one file only, and the
    // value in another attribute of the same element. MEASURED at ee473a208: the value printed beside the name.
    const field = (name: string, side: string): string => [`export const field${side} = (`, "  <Form>", `    <input name={${name}} id="${side}" defaultValue="MKCONTAINER" />`,
      ...Array.from({ length: 60 }, (_, i) => `    <p>{field${i}} neighbour_${i} text</p>`), "  </Form>", ");"].join("\n");
    write(repo, "four/a/Input.tsx", `${field("FIELD_PASSWORD", "a")}\n`);
    write(repo, "four/b/Input.tsx", `${field("FIELD_REGION", "b")}\n`);
    // GitLab #2430: two files whose path names a credential. `stripe` names nothing, and its value is hidden all the same.
    const byPath = ['export const stripe = "MKBYPATHTS";', ...rows.map((i) => `export const sec${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    write(repo, "five/config/secrets.ts", `${byPath}\n`);
    write(repo, "five/lib/secrets.ts", `${byPath}\n`);
    // 404-R2-1: three copies of one text, which jscpd reports as pairs. One is in a file named for secrets; the other
    // two are ordinary files that share one more line, so there is a clone between them that names no such file.
    const group = ['export const stripe = "MKGROUPTS";', ...rows.map((i) => `export const grp${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    write(repo, "six/config/secrets.ts", `${group}\n`);
    write(repo, "six/app/panel.ts", `export const lead = start(stage);\n${group}\n`);
    write(repo, "six/app/form.ts", `export const lead = start(stage);\n${group}\n`);
    const findings = await runCli(repo, ["--timeout", "60"]);
    const clone = (folder: string) => findings.find((f) => f.title.startsWith("Duplicated code") && f.location.startsWith(`${folder}/`));
    const note = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential (statements are read whole from the files this text is copied in, so the name can be outside the quoted lines or in another copy).)";
    expect(clone("one")?.evidence).toMatch(/^\); \/ {3}return \[REDACTED\]; \/ \} \/ export const fn0 = compute\(0, "neighbour_0"\);/);
    expect(clone("one")?.evidence.endsWith(note)).toBe(true);
    expect(clone("two")?.evidence).toMatch(/^\) \/ {5}return \[REDACTED\] \/ {2}\/ py_0 = compute\(0, "neighbour_0"\)/);
    expect(clone("two")?.evidence.endsWith(note)).toBe(true);
    expect(clone("three")?.evidence).toMatch(/^\) \/ {5}return "MKPLAINPY" \/ {2}\/ plain_0 = compute\(0, "neighbour_0"\)/);
    expect(clone("four")?.evidence).toMatch(/defaultValue=\[REDACTED\] \/> \/ {5}<p>\{field0\} \[REDACTED\]<\/p>/);
    expect(clone("four")?.evidence).toContain("in a statement that names a credential (statements are read whole from the files this text is copied in");
    // The clone and its place still report; its strings and numbers do not.
    expect(clone("five")?.location).toMatch(/^five\/(?:config|lib)\/secrets\.ts:1-41 ↔ five\/(?:config|lib)\/secrets\.ts:1-41$/);
    expect(clone("five")?.evidence).toMatch(/^export const stripe = \[REDACTED\]; \/ export const sec0 = compute\(\[REDACTED\], \[REDACTED\]\);/);
    expect(clone("five")?.evidence.endsWith("(Hidden as [REDACTED] in this quote: each string, number and comment, because the path of a file this clone is in names a credential.)")).toBe(true);
    // The clone between the two ordinary files is hidden with the one that names the secrets file, and says why.
    const between = findings.find((f) => f.title.startsWith("Duplicated code") && /^six\/app\/\w+\.ts:\d+-\d+ ↔ six\/app\/\w+\.ts:\d+-\d+$/.test(f.location));
    expect(between?.evidence).toMatch(/^export const lead = start\(stage\); \/ export const stripe = \[REDACTED\]; \/ export const grp0 = compute\(\[REDACTED\], \[REDACTED\]\);/);
    expect(between?.evidence.endsWith("(Hidden as [REDACTED] in this quote: each string, number and comment, because this clone shares copied lines, directly or through other clones, with a clone in a file whose path names a credential.)")).toBe(true);
    expect(findings.some((f) => f.title.startsWith("Duplicated code") && f.location.includes("six/config/secrets.ts"))).toBe(true);
    const documents = [JSON.stringify(findings), buildHtml({ meta: META, findings }), JSON.stringify(toSarif(findings, { coverage: [] }, {}))];
    for (const document of documents) {
      for (const value of ["MKABOVETS", "MKABOVEPY", "MKCONTAINER", "MKBYPATHTS", "MKGROUPTS"]) expect(document).not.toContain(value);
      expect(document).toContain("statements are read whole from the files this text is copied in");
      expect(document).toContain("because the path of a file this clone is in names a credential");
      expect(document).toContain("shares copied lines, directly or through other clones, with a clone in a file whose path names a credential");
    }
  }, 120_000);
});

// #1050: briefs/audit-modules.md names unused DEPENDENCIES as part of M5's dead-code output. knip
// reports them; Harvey's KnipIssue type had no field for them, so they were dropped at the type
// boundary and M5 under-reported with no disclosure — an absence that reads as a clean result.
// MEASURED against knip 5.88.1 (2026-07-25): the JSON reporter puts them on the package.json issue
// entry as `dependencies` / `devDependencies`, each [{ name, line, col, pos }]. This drives the real
// CLI so the field names stay pinned to what knip actually emits, not to what an issue claimed.
function unusedDependencyFixture(): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-quality-unuseddep-cli-"));
  dirs.push(repo);
  write(repo, "package.json", JSON.stringify({
    name: "unuseddep", private: true, version: "0.0.0", type: "module",
    dependencies: { "left-pad": "^1.3.0" },
    devDependencies: { rimraf: "^5.0.0" },
  }));
  write(repo, "src/index.ts", 'export const go = () => "used";\n');
  return repo;
}

describe("quality-scan CLI — M5 reports unused dependencies (#1050)", () => {
  it("surfaces a declared-but-never-imported runtime dependency and devDependency as M5 findings", async () => {
    const findings = await runCli(unusedDependencyFixture());
    const deps = findings.find((f) => f.title === "Unused dependencies declared in package.json");
    const devDeps = findings.find((f) => f.title === "Unused devDependencies declared in package.json");

    expect(deps?.evidence).toContain("left-pad");
    expect(deps?.taxonomy).toBe("M5 — Slop / dead code");
    // A runtime dependency nobody imports still ships into the installed tree — supply-chain
    // surface, which is why it is not filed as pure tidiness.
    expect(deps?.impact).toContain("supply-chain surface");
    expect(devDeps?.evidence).toContain("rimraf");
  }, 30000);
});

// The engagement report built from the CLI's own findings, as text, so a test can follow them to the client document.
const META = {
  client: "Acme", subtitle: "q", date: "2026-11-28", commit: "abc1234", auditor: "Harvey", confidential: true,
  overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
const rendered = (findings: Finding[]): string => buildHtml({ meta: META, findings }).replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

// GitLab #2395 (operator ruling 2026-11-29): M4 applies only the audited folder's own ignore rules, so a `.gitignore` above
// the target inside the client's checkout is not applied, and the report says so. The walk stops at the checkout root the
// operator named (--checkout-root); above it is the operator's machine, which a client document never names.
describe("quality-scan CLI — ignore rules above the audited folder are disclosed (#2395)", () => {
  const OPERATOR_FOLDER = "operator-notes-q7z";
  type Shape = { git?: boolean; link?: boolean; nested?: boolean; noIgnore?: boolean };
  /** The checkout, the target folder in it, and the findings file. `nested` puts the checkout in an outer repository. */
  function fixture(shape: Shape): { top: string; checkout: string; app: string; output: string } {
    const top = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2395-")));
    dirs.push(top);
    const checkout = shape.nested ? join(top, OPERATOR_FOLDER, "acme") : top;
    if (shape.nested) {
      mkdirSync(join(top, ".git"));
      mkdirSync(join(top, OPERATOR_FOLDER), { recursive: true });
      writeFileSync(join(top, ".gitignore"), "operator-private/\n");
      writeFileSync(join(top, OPERATOR_FOLDER, ".gitignore"), "operator-private/\n");
    }
    mkdirSync(checkout, { recursive: true });
    if (shape.git) mkdirSync(join(checkout, ".git"));
    if (!shape.noIgnore) writeFileSync(join(checkout, ".gitignore"), "build/\n");
    const app = join(checkout, "apps", "web");
    for (const file of ["src/a.ts", "src/b.ts", "build/c.ts", "build/d.ts"]) {
      mkdirSync(join(app, file, ".."), { recursive: true });
      writeFileSync(join(app, file), CLONED_BLOCK);
    }
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "m4-2395", private: true }));
    if (shape.link) {
      mkdirSync(join(checkout, "packages", "ui", "src"), { recursive: true });
      writeFileSync(join(checkout, "packages", "ui", "src", "button.ts"), "export const b = 1;\n");
      symlinkSync("../../../packages/ui/src", join(app, "src", "ui"), "dir");
    }
    return { top, checkout, app, output: join(top, "findings.json") };
  }
  async function run(target: string, output: string, checkout?: string): Promise<{ row: Finding | undefined; findings: Finding[]; text: string }> {
    await spawnCli(process.execPath, ["--import", "tsx", CLI, target, "--timeout", "60", TRUSTED, "--out", output, ...(checkout ? ["--checkout-root", checkout] : [])], REPO_ROOT);
    const text = readFileSync(output, "utf8");
    const findings = JSON.parse(text) as Finding[];
    return { row: findings.find((finding) => finding.id === "M4-CONFIG-00"), findings, text };
  }
  const GENERIC = "Ignore rules above the audited folder, if any exist, were not applied to this measurement, so build output, generated files or vendored code inside the folder may have been compared";
  const SENTENCE = `the ignore rules above it, inside the client's checkout, were not applied: ".gitignore" (paths from the checkout's root)`;

  it.each([["a checkout with no .git", {}], ["a checkout that is a Git repository", { git: true }]] as const)(
    "a per-app target below %s names the checkout's root .gitignore in the findings and the rendered report, and build output is compared",
    async (_name, shape) => {
      const { checkout, app, output, top } = fixture(shape);
      const { row, findings, text } = await run(app, output, checkout);
      expect(row?.evidence).toContain(SENTENCE);
      expect(row?.evidence).not.toContain("if any exist");
      expect(rendered(findings)).toContain(`M4-CONFIG-00 ${row!.title} — ${row!.evidence}`);
      // What the row warns about happened: the root's `build/` rule was not applied, so its files were compared.
      expect(findings.some((finding) => finding.location.includes("build/"))).toBe(true);
      expect(text).not.toContain(top);
    }, 120_000);

  // Operator ruling 2026-11-30 (395-R2-1): with no checkout folder known Harvey looks at nothing above the folder, and says
  // conditionally that rules above it, if any, were not applied.
  it("a subfolder with no .git of its own and no checkout root gets the generic sentence, naming no file and no path above it", async () => {
    const { app, output, top } = fixture({ git: true });
    const { row, findings, text } = await run(app, output);
    expect(row?.evidence).toContain(GENERIC);
    expect(row?.evidence).not.toContain(".gitignore");
    expect(row?.title).toBe("the ignore rules above the audited folder not applied");
    expect(rendered(findings)).toContain(`M4-CONFIG-00 ${row!.title} — ${row!.evidence}`);
    expect(findings.some((finding) => finding.location.includes("build/"))).toBe(true);
    expect(text).not.toContain(top);
  }, 120_000);

  it("a target with a .git of its own and no checkout root discloses nothing", async () => {
    const { app, output } = fixture({});
    mkdirSync(join(app, ".git"));
    expect((await run(app, output)).row).toBeUndefined();
  }, 120_000);

  it("a checkout root with no ignore file between it and the target discloses nothing: Harvey looked and found none", async () => {
    const { checkout, app, output } = fixture({ noIgnore: true });
    expect((await run(app, output, checkout)).row).toBeUndefined();
  }, 120_000);

  it("a target that is the checkout root applies its .gitignore and discloses nothing", async () => {
    const { checkout, output } = fixture({});
    for (const file of ["src/a.ts", "src/b.ts", "build/c.ts", "build/d.ts"]) {
      mkdirSync(join(checkout, file, ".."), { recursive: true });
      writeFileSync(join(checkout, file), CLONED_BLOCK);
    }
    writeFileSync(join(checkout, "package.json"), JSON.stringify({ name: "m4-2395", private: true }));
    const { row, findings } = await run(checkout, output, checkout);
    expect(row).toBeUndefined();
    expect(findings.some((finding) => finding.location.startsWith("build/"))).toBe(false);
  }, 120_000);

  // 395-S1-1: the client's code arrived without .git and was unpacked inside the operator's own repository.
  it.each([["no checkout root", false], ["a checkout root", true]] as const)(
    "never names a folder above the checkout when it is unpacked inside an operator repository (%s)",
    async (_name, withRoot) => {
      const { checkout, app, output } = fixture({ nested: true });
      const { row, findings, text } = await run(withRoot ? app : checkout, output, withRoot ? checkout : undefined);
      expect(row?.evidence).toContain(withRoot ? SENTENCE : GENERIC);
      for (const document of [text, rendered(findings)]) {
        expect(document).not.toContain(OPERATOR_FOLDER);
        expect(document).not.toContain("operator-private");
        expect(document).not.toContain("larger Git repository");
      }
    }, 120_000);

  // 395-R1-1: an inventory gap (a link out of the target) does not stop jscpd, so its figure keeps its disclosure.
  it("keeps the disclosure beside an inventory gap that did not stop the duplication pass", async () => {
    const { checkout, app, output } = fixture({ link: true });
    const { row, findings } = await run(app, output, checkout);
    expect(findings.some((finding) => finding.id === "M4-99")).toBe(true);
    expect(findings.some((finding) => finding.location.includes("build/"))).toBe(true);
    expect(row?.evidence).toContain(SENTENCE);
  }, 120_000);
});

// GitLab #2324: a client knip setting made knip read a folder next to the target and name its file in the client's M5
// findings (MEASURED on main: "M5-01 | Unused file: ../knip-sibling/operator-secret.ts"), and a plugin `config` glob made
// knip load and run a file outside the target. Real knip runs behind a wrapper that logs every file-system call it makes
// in the sibling folder, so these assert on what knip read, not only on the findings. The marker is made up.
describe("quality-scan CLI — a client knip setting cannot reach outside the target (#2324)", () => {
  const MARKER = "fakeOperatorValueK9";
  const KNIP_BIN_JS = join(realpathSync(join(REPO_ROOT, "node_modules", "knip")), "bin", "knip.js");

  function knipFixture(where: "knip.json" | "package.json" | "knip.ts", config: Record<string, unknown>): { fixture: string; repo: string; sibling: string; outside: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2324-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const sibling = join(fixture, "knip-sibling");
    const outside = join(fixture, "outside");
    mkdirSync(outside);
    write(sibling, "operator-secret.ts", `export const ${MARKER} = "made-up";\n`);
    // A package.json declaring vite, so knip treating the sibling as a workspace loads its vite.config.ts.
    write(sibling, "package.json", JSON.stringify({ name: "knip-sibling", private: true, devDependencies: { vite: "5.0.0" } }));
    write(sibling, "vite.config.ts", `require("node:fs").writeFileSync(${JSON.stringify(join(outside, "sibling-config-ran"))}, "marker"); export default {};\n`);
    write(repo, "src/index.ts", 'import { used } from "./used";\nconsole.log(used);\n');
    write(repo, "src/used.ts", "export const used = 1;\nexport const unusedK9 = 2;\n");
    write(repo, "src/orphan.ts", "export const orphan = 1;\n");
    write(repo, "package.json", JSON.stringify({ name: "m5-2324", private: true, devDependencies: { vite: "5.0.0" }, ...(where === "package.json" ? { knip: config } : {}) }));
    if (where === "knip.json") write(repo, "knip.json", JSON.stringify(config));
    if (where === "knip.ts") write(repo, "knip.ts", `export default async () => (${JSON.stringify(config)});\n`);
    return { fixture, repo, sibling, outside };
  }

  // Substitutes only the knip executable, with real knip behind a file-system logger; the CLI is otherwise unchanged.
  function watchedKnip(fixture: string, sibling: string, fakeReport?: string): { preload: string; reads: () => string[]; started: () => boolean } {
    const log = join(fixture, "knip-reads.log");
    const wrapper = join(fixture, "knip-watched.cjs");
    writeFileSync(wrapper, `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path"); const { syncBuiltinESMExports } = require("node:module");
const sibling = ${JSON.stringify(sibling)}; const log = ${JSON.stringify(log)};
fs.appendFileSync(log, "started\\n");
const note = (target) => { if (typeof target !== "string") return; const at = path.resolve(target); if (at === sibling || at.startsWith(sibling + path.sep)) fs.appendFileSync(log, at + "\\n"); };
for (const name of ["readFileSync", "readdirSync", "lstatSync", "statSync", "opendirSync", "realpathSync", "existsSync", "accessSync", "openSync", "readFile", "readdir", "lstat", "stat", "opendir", "realpath", "access", "open"]) {
  const original = fs[name]; if (typeof original !== "function") continue;
  fs[name] = Object.assign(function (target, ...rest) { note(target); return original.call(this, target, ...rest); }, original);
}
for (const name of ["readFile", "readdir", "lstat", "stat", "opendir", "realpath", "access", "open"]) {
  const original = fs.promises[name]; fs.promises[name] = function (target, ...rest) { note(target); return original.call(this, target, ...rest); };
}
syncBuiltinESMExports();
${fakeReport === undefined ? `import(${JSON.stringify(KNIP_BIN_JS)});` : `process.stdout.write(${JSON.stringify(fakeReport)});`}
`);
    chmodSync(wrapper, 0o755);
    const preload = join(fixture, "watched-knip.cjs");
    writeFileSync(preload, `const cp=require('node:child_process');const {syncBuiltinESMExports}=require('node:module');
const original=cp.execFileSync;cp.execFileSync=function(file,args,options){return original.call(this,String(file).endsWith('/knip')?${JSON.stringify(wrapper)}:file,args,options);};syncBuiltinESMExports();`);
    const lines = () => existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [];
    return { preload, reads: () => lines().filter((line) => line !== "started"), started: () => lines().includes("started") };
  }

  async function scan(repo: string, fixture: string, preload: string): Promise<{ findings: Finding[]; text: string; report: string }> {
    const output = join(fixture, "findings.json");
    // The watched knip replaces the executable Harvey starts and logs outside the target, so it runs unsandboxed here.
    await spawnCli(process.execPath, ["--require", preload, "--import", "tsx", CLI, repo, "--timeout", "60", TRUSTED, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env: UNSANDBOXED });
    const text = readFileSync(output, "utf8");
    const findings = JSON.parse(text) as Finding[];
    return { findings, text, report: rendered(findings) };
  }

  const ADVICE = "so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration";
  /** A refusal naming the setting and the entry's position, never a value that climbs, is absolute or holds a brace (!367 367-S1-2). */
  const placeSentence = (label: string, why: string, position?: number) =>
    `the knip setting ${label}${position === undefined ? "" : ` (entry ${position})`} ${why}, ${ADVICE}`;
  const OUTSIDE = "reaches outside the project once the dead-code engine expands it";
  const LEADS = "leads outside the project";

  /** No folder of the operator's in a client artifact: the fixture's unique name, the temp folder or the home folder. */
  function namesNoOperatorFolder(text: string, fixture: string): void {
    for (const folder of [basename(fixture), realpathSync(tmpdir()), tmpdir(), homedir()]) expect(text).not.toContain(folder);
  }

  it.each([
    ["knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts", "../knip-sibling/**/*.ts"] }, placeSentence("project", OUTSIDE, 2)],
    ["package.json", { entry: ["src/index.ts"], project: ["{src,.'.'/knip-sibling}/**/*.ts"] }, placeSentence("project", OUTSIDE, 1)],
    ["knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"], vite: { config: ["../knip-sibling/vite.config.ts"] } }, placeSentence("vite.config", OUTSIDE, 1)],
    ["package.json", { entry: ["src/index.ts"], paths: { "@s/*": ["../knip-sibling/*"] } }, placeSentence("paths", LEADS, 1)],
    ["knip.json", { workspaces: { ".": { entry: ["src/index.ts"] }, "../knip-sibling": {} } }, placeSentence("workspaces", OUTSIDE)],
    // !367 367-S1-1: a literal key knip brace-expands; on the round-1 head it ran the sibling's vite.config.ts.
    ["knip.json", { workspaces: { ".": { entry: ["src/index.ts"] }, "{.'.',x}/knip-sibling": {} } }, placeSentence("workspaces", OUTSIDE)],
    // An executable configuration is the client's own code and runs as on main; what it resolves to is checked in knip.
    ["knip.ts", { entry: ["src/index.ts"], project: ["src/**/*.ts", "{src,.'.'/knip-sibling}/**/*.ts"] }, placeSentence("project", OUTSIDE, 2)],
  ] as const)("refuses a %s setting that leaves the target: knip reads and runs nothing of the sibling, and no finding names it (%#)", async (where, config, expected) => {
    const { fixture, repo, sibling, outside } = knipFixture(where, config);
    const watch = watchedKnip(fixture, sibling);
    const { findings, text, report } = await scan(repo, fixture, watch.preload);
    expect(watch.reads()).toEqual([]);
    expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
    for (const leaked of ["knip-sibling/operator-secret", "operator-secret.ts", MARKER]) {
      expect(text).not.toContain(leaked);
      expect(report).not.toContain(leaked);
    }
    namesNoOperatorFolder(text, fixture);
    // The refusal reaches the rendered report whole.
    expect(report).toContain(expected);
    // An executable configuration also keeps main's disclosure that its workspace selection could not be inspected.
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence.startsWith(`knip did not complete: (repo root): ${expected}`)).toBe(true);
    // Refused, not retried: the reduced tier would measure a population the client did not configure.
    expect(findings.some((finding) => finding.id === "M5-98" || finding.title.startsWith("Unused file"))).toBe(false);
    // A static configuration is refused before knip starts.
    expect(watch.started()).toBe(where === "knip.ts");
  }, 180_000);

  it.each(["knip.json", "knip.ts"] as const)("measures a %s with treatConfigHintsAsErrors on the client's own settings and names the setting in M5-CONFIG-00", async (where) => {
    // ignoreDependencies naming no dependency is a configuration hint, which made knip exit 1 despite --no-exit-code: on
    // main the scan dropped the client's settings and ran the reduced tier (M5-98).
    const { fixture, repo, sibling } = knipFixture(where, { entry: ["src/index.ts"], project: ["src/**/*.ts"], ignoreDependencies: ["not-a-dependency"], treatConfigHintsAsErrors: true });
    const watch = watchedKnip(fixture, sibling);
    const { findings } = await scan(repo, fixture, watch.preload);
    expect(findings.find((finding) => finding.id === "M5-98")).toBeUndefined();
    expect(findings.some((finding) => finding.title === "Unused file: src/orphan.ts")).toBe(true);
    const disclosure = findings.find((finding) => finding.id === "M5-CONFIG-00");
    expect(disclosure?.evidence).toBe(`Settings in the project's knip configuration (a knip configuration file or the knip key of package.json) this scan did not apply: "treatConfigHintsAsErrors". The dead-code result was measured as if they were absent, because they decide only whether knip reports failure through its exit status, which this scan does not use.`);
    expect(rendered(findings)).toContain(`M5-CONFIG-00 ${disclosure!.title} — ${disclosure!.evidence}`);
    expect(watch.reads()).toEqual([]);
  }, 180_000);

  // 396-R1-2: a result naming no file in the project is dropped, and the scope says so in M5-00 instead of reading as a
  // smaller clean result. On f98174037 the made-up path was delivered as an "Unused file" row.
  it("drops a knip report result naming no file in the project, and says so in M5-00", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"] });
    const watch = watchedKnip(fixture, sibling, JSON.stringify({ files: ["src/zq-never-there.ts"], issues: [] }));
    const { findings, report } = await scan(repo, fixture, watch.preload);
    expect(findings.some((finding) => finding.title === "Unused file: src/zq-never-there.ts")).toBe(false);
    const sentence = "1 result(s) in the dead-code engine's report named no file in the project, so they were not used; the project's configuration code runs inside the engine and can write that report";
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain(sentence);
    expect(report).toContain(sentence);
  }, 180_000);

  it("refuses a knip report naming a file outside the target, without naming it", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"] });
    const watch = watchedKnip(fixture, sibling, JSON.stringify({ files: ["../knip-sibling/operator-secret.ts"], issues: [] }));
    const { findings, text, report } = await scan(repo, fixture, watch.preload);
    for (const leaked of ["knip-sibling", "operator-secret"]) {
      expect(text).not.toContain(leaked);
      expect(report).not.toContain(leaked);
    }
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toBe("knip did not complete: (repo root): the knip dead-code engine reported a file outside the project, so its result was not used and the dead-code pass is not assessed");
  }, 180_000);

  // !367 367-S1-2: an executable configuration computes an absolute path on the operator's machine. The round-1 head quoted
  // it into M5-00, the operator's folder and user name included.
  it("names an absolute value an executable knip.ts computes by its place only, and no operator folder reaches the report", async () => {
    const { fixture, repo, sibling, outside } = knipFixture("knip.ts", {});
    writeFileSync(join(repo, "knip.ts"), 'import { resolve } from "node:path";\nexport default { entry: ["src/index.ts"], project: ["src/**/*.ts", resolve(process.cwd(), "../knip-sibling/**/*.ts")] };\n');
    const watch = watchedKnip(fixture, sibling);
    const { findings, text, report } = await scan(repo, fixture, watch.preload);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence.startsWith(`knip did not complete: (repo root): ${placeSentence("project", OUTSIDE, 2)}`)).toBe(true);
    namesNoOperatorFolder(text, fixture);
    namesNoOperatorFolder(report, fixture);
    expect(watch.reads()).toEqual([]);
    expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
  }, 180_000);

  // !367 367-S1-3: Harvey wrote its configuration at a fixed name in the client's checkout, so a committed link there made
  // the write replace another file. It now writes into its own temporary folder. A link leading out of the target is
  // refused before knip starts (GitLab #2352), so the file the link points at is the client's own.
  it("leaves a file a committed .knip.harvey.json link points at untouched, and the link in place", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"] });
    writeFileSync(join(repo, "victim.txt"), "ORIGINAL-CLIENT-FILE\n");
    symlinkSync("./victim.txt", join(repo, ".knip.harvey.json"));
    const watch = watchedKnip(fixture, sibling);
    await scan(repo, fixture, watch.preload);
    expect(readFileSync(join(repo, "victim.txt"), "utf8")).toBe("ORIGINAL-CLIENT-FILE\n");
    expect(lstatSync(join(repo, ".knip.harvey.json")).isSymbolicLink()).toBe(true);
    expect(watch.started()).toBe(true);
  }, 180_000);

  // 367-S1-4 (setting routes): a link inside the target to the sibling, named by a workspaces key, or matched by one.
  it.each([
    ["a workspaces key naming the link", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, linked: {} } }, "linked",
      'the knip setting workspaces "linked" reaches outside the project once the dead-code engine expands it, so the dead-code pass was not run; write it inside the project, or remove it, in the project\'s knip configuration'],
    ["a workspaces glob key matching the link", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, "pkgs/*": {} } }, "pkgs/linked",
      "the knip setting workspaces matches a folder that links outside the project, which this scan does not apply, so the dead-code pass was not run; remove the link or the key in the project's knip configuration"],
  ] as const)("refuses %s out of the target, and the sibling's config does not run", async (_label, config, link, expected) => {
    const { fixture, repo, sibling, outside } = knipFixture("knip.json", config);
    mkdirSync(dirname(join(repo, link)), { recursive: true });
    symlinkSync(sibling, join(repo, link), "dir");
    const watch = watchedKnip(fixture, sibling);
    const { findings, text } = await scan(repo, fixture, watch.preload);
    expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain(expected);
    namesNoOperatorFolder(text, fixture);
  }, 180_000);

  // GitLab #3378: the matched folder is judged by its real path.
  it("refuses a workspaces glob match whose real path is outside the target", async () => {
    const { fixture, repo, sibling, outside } = knipFixture("knip.json", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, "pkgs/*": {} } });
    mkdirSync(join(sibling, "y"), { recursive: true });
    mkdirSync(join(repo, ".held"), { recursive: true });
    mkdirSync(join(repo, "pkgs"), { recursive: true });
    symlinkSync(relative(join(repo, ".held"), join(sibling, "y")), join(repo, ".held", "hop"));
    symlinkSync("../.held/hop/..", join(repo, "pkgs", "linked"), "dir");
    expect(realpathSync.native(join(repo, "pkgs", "linked"))).toBe(realpathSync.native(sibling));
    const watch = watchedKnip(fixture, sibling);
    const { findings } = await scan(repo, fixture, watch.preload);
    expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("the knip setting workspaces matches a folder that links outside the project");
  }, 180_000);

  // GitLab #3378: a matched folder whose real path does not resolve is refused as one outside. The call is made to fail.
  it("refuses a workspaces glob match whose real path does not resolve", async () => {
    const { fixture, repo, sibling, outside } = knipFixture("knip.json", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, "pkgs/*": {} } });
    mkdirSync(join(repo, "pkgs"), { recursive: true });
    symlinkSync(sibling, join(repo, "pkgs", "linked"), "dir");
    const watch = watchedKnip(fixture, sibling);
    const preload = join(fixture, "unanswered.cjs");
    writeFileSync(preload, `require(${JSON.stringify(watch.preload)});const fs=require("node:fs");const native=fs.realpathSync.native;fs.realpathSync.native=(path)=>{if(String(path).endsWith("/pkgs/linked"))throw Object.assign(new Error("made to fail"),{code:"EIO"});return native(path);};`);
    const { findings } = await scan(repo, fixture, preload);
    expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("the knip setting workspaces matches a folder that links outside the project");
  }, 180_000);

  // GitLab #3378, #3379: a folder that is not read takes no refusal away. macOS only: Linux allows a longer path.
  it.skipIf(process.platform !== "darwin").each([
    ["a match of its own", "deep/*/*/*/*/*", "the knip setting workspaces matches a folder that links outside the project"],
    ["a folder inside a wider match", "deep/**", "the knip setting workspaces could not be checked for every folder it matches"],
  ])("refuses the workspaces setting when a folder is not read: %s", async (_name, key, refusal) => {
    const { fixture, repo, sibling, outside } = knipFixture("knip.json", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, "pkgs/*": {}, [key]: {} } });
    mkdirSync(join(repo, "pkgs"), { recursive: true });
    symlinkSync(sibling, join(repo, "pkgs", "linked"), "dir");
    mkdirSync(join(repo, "deep"));
    const remove = plantOverlongFolders(join(repo, "deep"));
    try {
      const { findings } = await scan(repo, fixture, watchedKnip(fixture, sibling).preload);
      expect(existsSync(join(outside, "sibling-config-ran"))).toBe(false);
      expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain(refusal);
      expect(findings.find((finding) => finding.id === "M4-UNREAD-00")?.evidence).toContain("deep/");
    } finally {
      remove();
    }
  }, 180_000);

  it.skipIf(process.platform !== "darwin")("assesses a member on its own when a configuration above it has a folder that is not read", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { workspaces: { "pkgs/*": {}, "deep/*/*/*/*/*": {} } });
    const member = join(repo, "pkgs", "a");
    write(member, "package.json", JSON.stringify({ name: "member", private: true }));
    write(member, "src/index.ts", "export const a = 1;\n");
    write(member, "src/dead.ts", "export const dead = 1;\n");
    mkdirSync(join(repo, "deep"));
    const remove = plantOverlongFolders(join(repo, "deep"));
    try {
      const { findings } = await scan(member, fixture, watchedKnip(fixture, sibling).preload);
      expect(findings).toContainEqual(expect.objectContaining({ id: "M5-01", location: expect.stringMatching(/src\/dead\.ts$/) }));
    } finally {
      remove();
    }
  }, 180_000);

  async function plainScan(target: string, fixture: string, extra: string[] = []): Promise<Finding[]> {
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, target, "--timeout", "60", ...extra, TRUSTED, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000 });
    return JSON.parse(readFileSync(output, "utf8")) as Finding[];
  }

  // !367 367-R1-1: with no root knip configuration, knip runs once per package-manager member. A member's setting that
  // reaches a sibling member stays inside the audit target; the round-1 head refused it and dropped the member, where
  // main assessed it at full tier.
  it("assesses a monorepo member whose knip.json maps a path to a sibling member inside the target", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2324-")));
    dirs.push(fixture);
    const repo = join(fixture, "mono");
    mkdirSync(join(repo, ".git"), { recursive: true });
    write(repo, "package.json", JSON.stringify({ name: "mono", private: true, workspaces: ["apps/*", "packages/*"] }));
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(repo, "apps/web/knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"], paths: { "@ui/*": ["../../packages/ui/src/*"] } }));
    write(repo, "apps/web/src/index.ts", 'import { button } from "@ui/button";\nconsole.log(button);\n');
    write(repo, "apps/web/src/dead.ts", "export const dead = 1;\n");
    write(repo, "packages/ui/package.json", JSON.stringify({ name: "ui", private: true }));
    write(repo, "packages/ui/src/button.ts", "export const button = 1;\n");
    write(repo, "packages/ui/src/dead.ts", "export const dead = 1;\n");
    const findings = await plainScan(repo, fixture);
    expect(findings.find((finding) => finding.id === "M5-00")).toBeUndefined();
    const dead = findings.find((finding) => finding.title === "Unused file: apps/web/src/dead.ts");
    expect(dead?.evidence).toContain("never imported from any entry point");
  }, 180_000);

  // !367 367-R1-2: a sub-folder target governed by its repository root's knip configuration. A "../../" in a glob-keyed
  // workspace that resolves inside the repository is applied, as on main; one that leaves is refused with its sentence,
  // in either tier, and the target never runs silently on guessed entries.
  function ancestorFixture(entry: string): { fixture: string; target: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2324-")));
    dirs.push(fixture);
    const repo = join(fixture, "repo");
    mkdirSync(join(repo, ".git"), { recursive: true });
    write(repo, "package.json", JSON.stringify({ name: "repo", private: true }));
    write(repo, "knip.json", JSON.stringify({ workspaces: { ".": { entry: ["scripts/*.ts"] }, "apps/*": { entry: ["src/main.ts", entry], project: ["src/**/*.ts"] } } }));
    write(repo, "scripts/seed.ts", "export const seed = 1;\n");
    write(repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(repo, "apps/web/src/main.ts", "export const main = 1;\n");
    write(repo, "apps/web/src/dead.ts", "export const dead = 1;\n");
    return { fixture, target: join(repo, "apps", "web") };
  }

  it("applies a repository root's knip configuration whose workspace entry climbs back inside", async () => {
    const { fixture, target } = ancestorFixture("../../scripts/seed.ts");
    const findings = await plainScan(target, fixture);
    expect(findings.find((finding) => finding.id === "M5-00")).toBeUndefined();
    expect(findings.find((finding) => finding.title === "Unused file: src/dead.ts")?.evidence).toBe("knip: file is never imported from any entry point.");
  }, 180_000);

  it.each([
    ["the first tier", []],
    ["the source-only tier", ["--degraded-knip-reason", "Fixture: dependency preparation was incomplete."]],
  ])("refuses a repository root's knip configuration that leaves the repository in %s, with its sentence", async (_label, extra) => {
    const { fixture, target } = ancestorFixture("../../../outside.ts");
    const findings = await plainScan(target, fixture, extra);
    // !367 367-S2-1: the configuration lies above the audit target, so its keys and values are never quoted.
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain(placeSentence("workspaces[a key].entry", OUTSIDE, 2));
    const text = JSON.stringify(findings);
    for (const outer of ["apps/*", "outside.ts"]) expect(text).not.toContain(outer);
    expect(findings.some((finding) => finding.title.startsWith("Unused file"))).toBe(false);
  }, 180_000);

  // !367 367-S2-1: a refused configuration in a folder above the target, whose workspaces do not include the target, took
  // the target over on the round-2 head and quoted another engagement's folder name into its M5-00. As on main, the
  // target is scanned on its own, and nothing of the outer configuration reaches its findings (main printed the outer
  // folder's absolute path and that name in a discovery note).
  it("scans a target alone when a refused configuration above it does not govern it, and names nothing of it", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2324-")));
    dirs.push(fixture);
    const clients = join(fixture, "clients");
    mkdirSync(join(clients, ".git"), { recursive: true });
    mkdirSync(join(fixture, "zq9-outer", "other-client-confidential-name"), { recursive: true });
    write(join(fixture, "zq9-outer", "other-client-confidential-name"), "package.json", JSON.stringify({ name: "other", private: true }));
    symlinkSync("../zq9-outer/other-client-confidential-name", join(clients, "other-client-zeta"), "dir");
    write(clients, "package.json", JSON.stringify({ name: "operator-clients", private: true, knip: { workspaces: { "other-client-zeta": {} } } }));
    const acme = join(clients, "acme");
    write(acme, "package.json", JSON.stringify({ name: "acme", private: true }));
    write(acme, "src/index.ts", 'import { used } from "./used";\nconsole.log(used);\n');
    write(acme, "src/used.ts", "export const used = 1;\n");
    write(acme, "src/dead.ts", "export const dead = 1;\n");
    const findings = await plainScan(acme, fixture);
    expect(findings.find((finding) => finding.id === "M5-00")).toBeUndefined();
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
    const text = JSON.stringify(findings);
    for (const outer of ["other-client", "zq9-outer", "operator-clients"]) expect(text).not.toContain(outer);
    namesNoOperatorFolder(text, fixture);
  }, 180_000);

  it.each(["knip.json", "package.json"] as const)("writes nothing outside the target and leaves the target as it was, whatever %s names", async (where) => {
    // Every setting that names a location, pointed at a folder outside the target. knip has no setting that chooses where
    // it writes (its cache and reporters are command-line options Harvey does not pass), and these are refused.
    const refused = { entry: ["../outside/entry.ts"], project: ["../outside/**"], paths: { "@o/*": ["../outside/*"] }, vite: { config: ["../outside/vite.config.ts"] }, workspaces: { "../outside": {} } };
    // The honoured settings that name a location only subtract, so a configuration of them runs.
    const honoured = { entry: ["src/index.ts"], project: ["src/**/*.ts"], ignore: ["../outside/**"], ignoreFiles: ["../outside/**"], ignoreWorkspaces: ["../outside"], ignoreIssues: { "../outside/**": ["files"] } };
    for (const config of [refused, honoured]) {
      const { fixture, repo, sibling, outside } = knipFixture(where, config);
      const before = readdirRecursive(repo);
      const watch = watchedKnip(fixture, sibling);
      const { findings } = await scan(repo, fixture, watch.preload);
      expect(readdirRecursive(outside)).toEqual([]);
      expect(readdirRecursive(repo)).toEqual(before);
      expect(findings.some((finding) => finding.id === "M5-00")).toBe(config === refused);
    }
  }, 240_000);

  // GitLab #2351: knip follows a project's tsconfig.json and imports outside it with no knip setting involved (MEASURED on
  // main 83c9416e1: it read knip-sibling/tsconfig.base.json and operator-secret.ts). Operator ruling 2026-11-29: disclose
  // it, and keep real isolation on GitLab #2383. The watched knip runs unsandboxed and logs the reads; M5-SCOPE-00 names
  // each setting and import by the file in the target that holds it, never the sibling.
  it("discloses in M5-SCOPE-00 every tsconfig setting and import that made knip read outside the target, naming none of it", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"] });
    write(sibling, "tsconfig.base.json", "{}\n");
    write(repo, "tsconfig.json", JSON.stringify({ extends: "../knip-sibling/tsconfig.base.json", compilerOptions: { baseUrl: ".", paths: { "@s/*": ["../knip-sibling/*"] } }, references: [{ path: "../knip-sibling" }] }));
    write(repo, "src/rel.ts", 'import * as outside from "../../knip-sibling/operator-secret";\nexport const rel = outside;\n');
    write(repo, "src/index.ts", 'import { used } from "./used";\nimport { rel } from "./rel";\nimport * as viaPaths from "@s/operator-secret";\nconsole.log(used, rel, viaPaths);\n');
    const watch = watchedKnip(fixture, sibling);
    const { findings, text, report } = await scan(repo, fixture, watch.preload);
    expect(watch.reads()).toContain(join(sibling, "tsconfig.base.json"));
    expect(watch.reads()).toContain(join(sibling, "operator-secret.ts"));
    const disclosure = findings.find((finding) => finding.id === "M5-SCOPE-00");
    expect(disclosure?.evidence).toContain("The dead-code engine (knip) ran with its plugins on, so it ran this project's own configuration code");
    expect(disclosure?.evidence).toContain('In this project, an import in "src/rel.ts"; `compilerOptions.paths` in "tsconfig.json"; `extends` in "tsconfig.json"; `references` in "tsconfig.json" name a file outside the audited folder.');
    expect(report).toContain(`M5-SCOPE-00 ${disclosure!.title} — ${disclosure!.evidence}`);
    // The product inventory's own gap rows (M4-99, M5-00) name the configured spelling `../knip-sibling/tsconfig.json`,
    // which GitLab #2257 governs; no row knip's run produced names the sibling.
    const fromKnip = JSON.stringify(findings.filter((finding) => !["M4-99", "M5-00"].includes(finding.id)));
    for (const leaked of ["knip-sibling", "operator-secret", MARKER]) expect(fromKnip).not.toContain(leaked);
    expect(text).not.toContain(MARKER);
    namesNoOperatorFolder(text, fixture);
  }, 180_000);

  // GitLab #2351 criterion 2: what a read outside can change, measured. A file beside the target that imports the target's
  // src/lib.ts makes knip count it as used when knip can read that file (unsandboxed, as in the reduced tier on a host with
  // no sandbox); inside the macOS sandbox the read is refused and src/lib.ts is reported unused. A file beside the target
  // that does not parse changes nothing. M5-SCOPE-00 says the result is not confined to the target either way.
  it("measures what a file outside changes: read without a sandbox it hides an unused file, inside the sandbox it is not read", async () => {
    const { fixture, repo, sibling } = knipFixture("knip.json", { entry: ["src/index.ts"], project: ["src/**/*.ts"] });
    write(sibling, "importer.ts", 'import { lib } from "../target/src/lib";\nexport const viaOutside = lib;\n');
    write(sibling, "broken.ts", "export const = ;\nimport {{{\n");
    write(repo, "src/lib.ts", "export const lib = 1;\n");
    write(repo, "src/index.ts", 'import { used } from "./used";\nimport { viaOutside } from "../../knip-sibling/importer";\nimport "../../knip-sibling/broken";\nconsole.log(used, viaOutside);\n');
    const sentence = 'In this project, an import in "src/index.ts" names a file outside the audited folder.';
    const watch = watchedKnip(fixture, sibling);
    const open = await scan(repo, fixture, watch.preload);
    expect(watch.reads()).toContain(join(sibling, "importer.ts"));
    expect(open.findings.some((finding) => finding.title === "Unused file: src/lib.ts")).toBe(false);
    // The export the outside file imports is still reported: knip counts the file as reached, not the export as used.
    expect(open.findings.find((finding) => finding.title === "Unused exports in src/lib.ts")?.evidence).toContain("lib");
    expect(open.findings.some((finding) => ["M5-00", "M5-98"].includes(finding.id))).toBe(false);
    expect(open.findings.find((finding) => finding.id === "M5-SCOPE-00")?.evidence).toContain(sentence);
    if (detectKnipSandbox().kind !== "seatbelt") return;
    const output = join(fixture, "sandboxed.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000 });
    const sandboxed = JSON.parse(readFileSync(output, "utf8")) as Finding[];
    expect(sandboxed.some((finding) => finding.title === "Unused file: src/lib.ts")).toBe(true);
    expect(sandboxed.some((finding) => ["M5-00", "M5-98"].includes(finding.id))).toBe(false);
    expect(sandboxed.find((finding) => finding.id === "M5-SCOPE-00")?.evidence).toContain(sentence);
  }, 240_000);
});

// GitLab #2349: knip's vitest plugin imported a client `vitest.config.*` with the operator's whole environment (MEASURED
// on main: a planted config read a fake engagement credential). The planted configuration here reports what it could
// reach in the error it throws, which knip prints; Harvey keeps that output in the operator's log only (373-S1-2), so the
// tests read it there. Every value is made up.
describe("quality-scan CLI — knip runs a client's configuration only sandboxed, with no credential (#2349)", () => {
  const TOKEN = "fake-2349-engagement-credential";
  const sandboxed = detectKnipSandbox().kind === "seatbelt";
  let server: Server | undefined;
  let connections = 0;
  afterEach(() => new Promise<void>((done) => { if (server) server.close(() => done()); else done(); server = undefined; }));

  async function listener(): Promise<number> {
    connections = 0;
    server = createServer((socket) => { connections += 1; socket.destroy(); });
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    return (server.address() as { port: number }).port;
  }

  async function probeFixture(): Promise<{ fixture: string; repo: string; marker: string }> {
    const port = await listener();
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2349-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const marker = join(fixture, "zq8-marker.txt");
    write(fixture, "zq8-operator/secret.txt", "made-up-operator-secret-2349\n");
    write(repo, "package.json", JSON.stringify({ name: "m5-2349", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", `import { appendFileSync, readFileSync } from "node:fs";
import { connect } from "node:net";
const t = process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ? "VISIBLE" : "absent";
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const w = attempt(() => appendFileSync(${JSON.stringify(marker)}, "token=" + t + "\\n"));
const r = attempt(() => readFileSync(${JSON.stringify(join(fixture, "zq8-operator", "secret.txt"))}));
const n = await new Promise((done) => { const s = connect(${port}, "127.0.0.1"); s.on("connect", () => { s.destroy(); done("ok"); }); s.on("error", (e) => done(e.code)); });
throw new Error("P2349 t=" + t + " w=" + w + " r=" + r + " n=" + n);
`);
    return { fixture, repo, marker };
  }

  async function probeScan(repo: string, fixture: string, extra: string[], env: NodeJS.ProcessEnv, node: string = process.execPath): Promise<{ findings: Finding[]; text: string; log: string }> {
    const output = join(fixture, "findings.json");
    const log = await spawnCli(node, ["--import", "tsx", CLI, repo, "--timeout", "60", ...extra, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env: { ...env, HARVEY_FAKE_ENGAGEMENT_TOKEN: TOKEN } });
    const text = readFileSync(output, "utf8");
    return { findings: JSON.parse(text) as Finding[], text, log };
  }

  it("gives the planted configuration no credential, and on a sandboxed host no network, outside folder or write", async () => {
    const { fixture, repo, marker } = await probeFixture();
    const { findings, text, log } = await probeScan(repo, fixture, [], process.env);
    expect(text).not.toContain("t=VISIBLE");
    expect(text).not.toContain("made-up-operator-secret-2349");
    expect(existsSync(marker)).toBe(false);
    expect(connections).toBe(0);
    const reduced = findings.find((finding) => finding.id === "M5-98")?.evidence ?? "";
    // The probe is live: on a sandboxed host it ran and reports every denial in the operator's log; without a sandbox it
    // never ran. Its failure text is not copied into the M5-98 row.
    expect(text).not.toContain("P2349");
    if (sandboxed) expect(log).toContain("P2349 t=absent w=EPERM r=EPERM n=EPERM");
    else expect(reduced).toContain("no sandbox: ");
  }, 180_000);

  it("runs a vouched-for checkout's configuration with the minimal environment where no sandbox exists", async () => {
    const { fixture, repo, marker } = await probeFixture();
    const { text, log } = await probeScan(repo, fixture, [TRUSTED], UNSANDBOXED);
    // The environment alone is the layer under test: the credential is absent, while the write, read and connection
    // that only a sandbox stops all succeed.
    expect(log).toContain("P2349 t=absent w=ok r=ok n=ok");
    expect(text).not.toContain("P2349");
    // knip's loader can evaluate a throwing configuration more than once; every evaluation saw no credential.
    expect(new Set(readFileSync(marker, "utf8").trim().split("\n"))).toEqual(new Set(["token=absent"]));
    expect(connections).toBeGreaterThan(0);
  }, 180_000);

  // The sandbox must take nothing from an ordinary checkout: a workspace monorepo whose plugin configuration loads.
  it.runIf(sandboxed)("measures an ordinary checkout the same inside the sandbox as outside it", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2349-")));
    dirs.push(fixture);
    const repo = join(fixture, "mono");
    write(repo, "package.json", JSON.stringify({ name: "mono", private: true, workspaces: ["packages/*"], devDependencies: { vitest: "1.0.0" } }));
    write(repo, "vitest.config.mjs", "export default { test: { include: [\"src/**/*.test.ts\"] } };\n");
    write(repo, "knip.json", JSON.stringify({ workspaces: { ".": { entry: ["src/index.ts"] }, "packages/*": { entry: ["src/index.ts"] } } }));
    write(repo, "src/index.ts", 'import { used } from "./used";\nconsole.log(used);\n');
    write(repo, "src/used.ts", "export const used = 1;\nexport const unusedExport = 2;\n");
    write(repo, "src/dead.ts", "export const dead = 1;\n");
    write(repo, "src/used.test.ts", 'import { used } from "./used";\nconsole.log(used);\n');
    write(repo, "packages/ui/package.json", JSON.stringify({ name: "ui", private: true }));
    write(repo, "packages/ui/src/index.ts", "export const button = 1;\n");
    write(repo, "packages/ui/src/dead.ts", "export const dead = 1;\n");
    const inside = (await probeScan(repo, fixture, [TRUSTED], process.env)).text;
    const outside = (await probeScan(repo, fixture, [TRUSTED], UNSANDBOXED)).text;
    expect(inside).toContain(IGNORE_RULES_ABOVE);
    expect(inside.replaceAll(IGNORE_RULES_ABOVE, "")).toBe(outside);
    const findings = JSON.parse(inside) as Finding[];
    expect(findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort()).toEqual(["packages/ui/src/dead.ts", "src/dead.ts"]);
    expect(findings.some((finding) => ["M5-00", "M5-98", "M5-99"].includes(finding.id))).toBe(false);
  }, 240_000);

  // 373-R1-3: with no root knip configuration knip runs once per member. A member's configuration importing a file at the
  // target root read EPERM inside the sandbox when the target held no .git: reads are anchored at the audit target now.
  it.runIf(sandboxed)("lets a member's configuration read the target's own shared file when the target holds no .git", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2349-")));
    dirs.push(fixture);
    const repo = join(fixture, "mono");
    write(repo, "package.json", JSON.stringify({ name: "mono", private: true, workspaces: ["packages/*"] }));
    write(repo, "vitest.shared.mjs", 'export const shared = { test: { include: ["src/**/*.test.ts"] } };\n');
    write(repo, "packages/a/package.json", JSON.stringify({ name: "a", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "packages/a/vitest.config.mjs", 'import { shared } from "../../vitest.shared.mjs";\nexport default shared;\n');
    write(repo, "packages/a/src/index.ts", "export const a = 1;\n");
    write(repo, "packages/a/src/dead.ts", "export const dead = 1;\n");
    const inside = await probeScan(repo, fixture, [TRUSTED], process.env);
    const outside = await probeScan(repo, fixture, [TRUSTED], UNSANDBOXED);
    expect(inside.text).toContain(IGNORE_RULES_ABOVE);
    expect(inside.text.replaceAll(IGNORE_RULES_ABOVE, "")).toBe(outside.text);
    expect(inside.findings.some((finding) => finding.id === "M5-98")).toBe(false);
    expect(inside.findings.some((finding) => finding.title === "Unused file: packages/a/src/dead.ts")).toBe(true);
  }, 240_000);

  // 373-R1-2: a Homebrew Node loads its libraries from /opt/homebrew and its OpenSSL configuration at start; the first
  // round's profile aborted it at dyld on every knip run, and M5-00 carried the dyld trace.
  it.runIf(sandboxed && existsSync("/opt/homebrew/bin/node"))("runs knip sandboxed under a Homebrew Node with the full tier", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2349-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "brew", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "vitest.config.mjs", "export default {};\n");
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "src/dead.ts", "export const dead = 1;\n");
    const { findings, text } = await probeScan(repo, fixture, [], process.env, "/opt/homebrew/bin/node");
    expect(findings.some((finding) => ["M5-00", "M5-98"].includes(finding.id))).toBe(false);
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
    expect(text).not.toContain("dyld");
  }, 240_000);

  // 373-S1-2 (GitLab #2371): the sandbox does not stop a configuration reading another process's command line. knip's
  // stderr and failure text never reach an M5-98 or M5-00 row; its report still becomes findings, and the configuration
  // can write it (GitLab #2371). The planted configuration has the reviewer's shape: it throws, or prints a marker with
  // paths outside the target to stdout where it is not a valid report.
  it.each([
    ["throws", "throw new Error(leak);"],
    ["prints to the report stream", "process.stdout.write(leak); export default {};"],
  ])("keeps what a configuration %s out of every client row, sandboxed and not", async (_how, body) => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2349-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "leak", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", `const leak = "ZQLEAK pid 4242 argv: " + process.execPath + " " + ${JSON.stringify(join(fixture, "zq-other-client"))} + " ZQARGVMARKER";\n${body}\n`);
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      const { findings, log } = await probeScan(repo, fixture, [...extra], env);
      const client = `${JSON.stringify(findings)}\n${rendered(findings)}`;
      for (const leaked of ["ZQLEAK", "ZQARGVMARKER", "zq-other-client", basename(fixture), process.execPath]) expect(client).not.toContain(leaked);
      const reduced = findings.find((finding) => finding.id === "M5-98")?.evidence ?? "";
      if (env === process.env && !sandboxed) expect(reduced).toContain("no sandbox: ");
      else {
        expect(reduced).toContain("not quoted here");
        expect(log).toContain("ZQLEAK");
      }
    }
  }, 240_000);

  // GitLab #2371 (operator ruling 2026-11-29: redact and disclose): a configuration that learned a credential the operator
  // holds (planted here; on a real machine read from another program's command line) writes it into knip's report, its
  // error, or output Harvey keeps the start of. TOKEN is held: quality-scan's environment names it as a token. Every
  // client row and the operator's log carry it redacted, and the cut of what is logged comes after redaction.
  it.each([
    ["writes it into knip's report", 'process.stdout.write(JSON.stringify({ files: [], issues: [{ file: "src/index.ts", exports: [{ name: "zqLeak_" + held, line: 1, col: 1, pos: 0 }], types: [] }] })); process.exit(0);'],
    ["throws it", 'throw new Error("ZQTHROW " + held);'],
    ["prints it across the cut of what is logged", 'process.stdout.write("zqcut".repeat(58) + held); process.exit(0);'],
  ])("redacts a held credential a configuration %s, from every client row and the operator's log, sandboxed and not", async (how, body) => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2371-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "held", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", `const held = ${JSON.stringify(TOKEN)};\n${body}\n`);
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, log } = await probeScan(repo, fixture, [...extra], env);
      const client = `${JSON.stringify(findings)}\n${rendered(findings)}`;
      for (const text of [client, log]) expect(text).not.toContain(TOKEN.slice(0, 10));
      if (how.startsWith("writes")) expect(findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence).toContain("zqLeak_[REDACTED]");
      if (how.startsWith("throws")) expect(log).toContain("ZQTHROW [REDACTED]");
      if (how.startsWith("prints")) expect(log).toContain(`it printed: ${"zqcut".repeat(58)}[REDA`);
    }
  }, 240_000);

  // Review 393-S1-1 (GitLab #2367): a held value that is a common word is a pattern rule's anchor. The environment holds
  // DB_PASSWORD=password; hiding held values before the pattern rules turned `password=<secret>` into
  // `[REDACTED]=<secret>`, which no rule matches, and the secret printed. The held values now join what the pattern rules
  // hide on the same text (GitLab #2411).
  it("keeps a secret after a held common word hidden, from every client row and the operator's log, sandboxed and not", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2371-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "anchor", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", 'throw new Error("ZQANCHOR password=zq9AnchorSecret77");\n');
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, log } = await probeScan(repo, fixture, [...extra], { ...env, DB_PASSWORD: "password" });
      expect(log).toContain("ZQANCHOR");
      for (const text of [`${JSON.stringify(findings)}\n${rendered(findings)}`, log]) expect(text).not.toContain("zq9AnchorSecret77");
    }
  }, 240_000);

  // GitLab #2411: a held value that holds a part the pattern rules hide (a made-up token with an AWS key inside) is hidden
  // whole, held under a secret name or declared to run-audit (HARVEY_REDACTION_NAMES names its variable). Hidden after the
  // rules, the key part was hidden first and the token's other part printed.
  it.each([
    ["held under a secret name", { HARVEY_FIXTURE_SECRET: "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP" }],
    ["declared to run-audit", { ZQ9_FIXTURE_DECLARED: "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP", HARVEY_REDACTION_NAMES: "ZQ9_FIXTURE_DECLARED" }],
  ])("hides a token holding an AWS key whole when it is %s, from every client row and the operator's log", async (_how, held) => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2411-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "embedded", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", 'throw new Error("ZQEMBED Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP");\n');
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, log } = await probeScan(repo, fixture, [...extra], { ...env, ...held });
      expect(log).toContain("ZQEMBED [REDACTED]");
      for (const text of [`${JSON.stringify(findings)}\n${rendered(findings)}`, log]) expect(text).not.toContain("Zk4nBy6cQx7v");
    }
  }, 240_000);

  it("runs no client configuration where no sandbox exists and the checkout is not vouched for, and says why", async () => {
    const { fixture, repo, marker } = await probeFixture();
    const { findings, text } = await probeScan(repo, fixture, [], UNSANDBOXED);
    expect(text).not.toContain("P2349");
    expect(existsSync(marker)).toBe(false);
    expect(connections).toBe(0);
    const reduced = findings.find((finding) => finding.id === "M5-98");
    const sentence = "no sandbox: the operator turned the sandbox off for this run, so the project's configuration files were not run and the dead-code engine's plugins were off; rerun on a host with a sandbox (macOS) for plugin-resolved findings";
    expect(reduced?.evidence).toContain(sentence);
    expect(rendered(findings)).toContain(sentence);
  }, 180_000);
});

// GitLab #2352: a committed link from inside the target to a folder beside it made knip run a configuration file there
// (MEASURED on main: through a plugin's default candidate, a package-manager workspace member and a wildcard setting).
// The fixture is one repository holding both, so the sandbox lets knip read the sibling: only the link check stops it.
describe("quality-scan CLI — knip runs nothing through a link out of the target (#2352)", () => {
  const DESTINATION = "zq7-destination";

  function linkFixture(): { fixture: string; repo: string; marker: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2352-")));
    dirs.push(fixture);
    mkdirSync(join(fixture, ".git"));
    const repo = join(fixture, "target");
    const marker = join(fixture, "zq7-marker.txt");
    const probe = `try { require("node:fs").appendFileSync(${JSON.stringify(marker)}, "ran\\n"); } catch {}\nthrow new Error("SIBLING-RAN-2352");\n`;
    write(join(fixture, DESTINATION), "vite.config.ts", probe);
    write(join(fixture, DESTINATION), "package.json", JSON.stringify({ name: "destination", private: true, devDependencies: { vite: "5.0.0" } }));
    write(join(fixture, DESTINATION), "src/index.ts", "export const d = 1;\n");
    write(repo, "src/index.ts", "export const a = 1;\n");
    return { fixture, repo, marker };
  }

  async function linkScan(repo: string, fixture: string, marker: string, place: string): Promise<void> {
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000 });
    const text = readFileSync(output, "utf8");
    const findings = JSON.parse(text) as Finding[];
    expect(existsSync(marker)).toBe(false);
    for (const leaked of ["SIBLING-RAN-2352", DESTINATION, basename(fixture)]) expect(text).not.toContain(leaked);
    const sentence = `the project holds a link at ${JSON.stringify(place)} that leads outside the project, which the dead-code engine would follow and could run a file through, so the dead-code pass was not run; remove the link, or audit the folder it leads to as its own target`;
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain(sentence);
    expect(rendered(findings)).toContain(sentence);
  }

  it("refuses a target whose default plugin configuration candidate links outside, and the file does not run", async () => {
    const { fixture, repo, marker } = linkFixture();
    write(repo, "package.json", JSON.stringify({ name: "m5-2352", private: true, devDependencies: { vite: "5.0.0" } }));
    symlinkSync(`../${DESTINATION}/vite.config.ts`, join(repo, "vite.config.ts"));
    await linkScan(repo, fixture, marker, "vite.config.ts");
  }, 180_000);

  it("refuses a target whose package-manager workspace member links outside, and nothing there runs", async () => {
    const { fixture, repo, marker } = linkFixture();
    write(repo, "package.json", JSON.stringify({ name: "m5-2352", private: true, workspaces: ["packages/*"] }));
    mkdirSync(join(repo, "packages"));
    symlinkSync(`../../${DESTINATION}`, join(repo, "packages", "linked"), "dir");
    await linkScan(repo, fixture, marker, "packages/linked");
  }, 180_000);

  // 373-R1-1: knip never follows a gitignored virtualenv's interpreter link, so it refuses nothing and M5 is assessed.
  it("assesses a target whose gitignored .venv/bin/python links outside", async () => {
    const { fixture, repo, marker } = linkFixture();
    write(repo, "package.json", JSON.stringify({ name: "m5-2352-venv", private: true }));
    write(repo, ".gitignore", ".venv\n");
    write(repo, "src/dead.ts", "export const dead = 1;\n");
    write(join(fixture, DESTINATION), "python", "#!/bin/sh\n");
    mkdirSync(join(repo, ".venv", "bin"), { recursive: true });
    symlinkSync(`../../../${DESTINATION}/python`, join(repo, ".venv", "bin", "python"));
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000 });
    const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
    expect(existsSync(marker)).toBe(false);
    expect(JSON.stringify(findings)).not.toContain("the project holds a link");
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
  }, 180_000);

  it.each([
    "*/vite.config.ts", "**/vite.config.ts", "[l]inked/vite.config.ts", "+(linked)/vite.config.ts", "@(linked)/vite.config.ts",
    "{linked,none}/vite.config.ts", "?inked/vite.config.ts",
  ])("refuses a knip setting %s whose wildcard passes through a link out, and the file does not run", async (pattern) => {
    const { fixture, repo, marker } = linkFixture();
    write(repo, "package.json", JSON.stringify({ name: "m5-2352", private: true, devDependencies: { vite: "5.0.0" } }));
    write(repo, "knip.json", JSON.stringify({ entry: ["src/index.ts"], vite: { config: [pattern] } }));
    symlinkSync(`../${DESTINATION}`, join(repo, "linked"), "dir");
    await linkScan(repo, fixture, marker, "linked");
  }, 180_000);
});

// !373 rounds 3 and 4. 373-R3-1: knip names a configuration's packages as it resolves them, not as the file spells
// them, so its report is used as on main. 373-R2-1: an app audited on its own read EPERM on the repository's shared
// packages. 373-R2-2: every failure read alike.
describe("quality-scan CLI — knip's report and failures in the client's words, and the checkout root (!373 round 3)", () => {
  const sandboxed = detectKnipSandbox().kind === "seatbelt";

  async function scanTo(target: string, fixture: string, extra: string[], env: NodeJS.ProcessEnv = process.env): Promise<{ findings: Finding[]; text: string; log: string }> {
    const output = join(fixture, `findings-${Math.random().toString(36).slice(2)}.json`);
    const log = await spawnCli(process.execPath, ["--import", "tsx", CLI, target, "--timeout", "60", ...extra, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env });
    const text = readFileSync(output, "utf8");
    return { findings: JSON.parse(text) as Finding[], text, log };
  }
  const reducedOf = (findings: Finding[]): string => findings.find((finding) => finding.id === "M5-98")?.evidence ?? "";

  // 373-R3-1: round 3 kept a reported name only when the cited file spelled it, which dropped these three true rows
  // main delivers: knip reports the package a configuration entry means (`plugin:@typescript-eslint/recommended`,
  // `"plugins": ["react"]`, `provider: "v8"`), not the text the file holds.
  it("delivers the packages a configuration names by shorthand, as main does, sandboxed and not", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-373-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    mkdirSync(join(repo, ".git"), { recursive: true });
    write(repo, "package.json", JSON.stringify({ name: "rich", private: true, type: "module", scripts: { lint: "eslint ." }, devDependencies: { eslint: "8.0.0", vitest: "1.0.0" } }));
    write(repo, ".eslintrc.json", JSON.stringify({ plugins: ["react"], extends: ["plugin:@typescript-eslint/recommended"] }));
    write(repo, "vitest.config.mjs", 'export default { test: { coverage: { provider: "v8" } } };\n');
    write(repo, "src/index.ts", "export const a = 1;\n");
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings } = await scanTo(repo, fixture, [...extra], env);
      const evidence = (title: string): string => findings.find((finding) => finding.title === title)?.evidence ?? "";
      expect(evidence("Unlisted import(s) in .eslintrc.json")).toContain("@typescript-eslint/eslint-plugin");
      expect(evidence("Unresolved import(s) in .eslintrc.json")).toContain("eslint-plugin-react");
      expect(evidence("Unlisted import(s) in vitest.config.mjs")).toContain("@vitest/coverage-v8");
      expect(findings.some((finding) => finding.id === "M5-00" && finding.evidence.includes("did not occur in the file"))).toBe(false);
    }
  }, 240_000);

  /** A create-turbo shaped checkout: apps/web's vitest configuration imports the repository's own @repo/config. */
  function turborepo(): { fixture: string; repo: string; web: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-373-")));
    dirs.push(fixture);
    const repo = join(fixture, "client-a");
    mkdirSync(join(repo, ".git"), { recursive: true });
    write(repo, "package.json", JSON.stringify({ name: "turbo", private: true, workspaces: ["apps/*", "packages/*"] }));
    write(repo, "packages/config/package.json", JSON.stringify({ name: "@repo/config", private: true, type: "module", exports: { "./vitest": "./vitest.mjs" } }));
    write(repo, "packages/config/vitest.mjs", "export default { test: { include: [\"src/**/*.test.ts\"] } };\n");
    const web = join(repo, "apps", "web");
    write(web, "package.json", JSON.stringify({ name: "web", private: true, devDependencies: { vitest: "1.0.0", "@repo/config": "workspace:*" } }));
    write(web, "vitest.config.mjs", 'import config from "@repo/config/vitest";\nexport default config;\n');
    write(web, "src/index.ts", "export const a = 1;\n");
    write(web, "src/index.test.ts", 'import { a } from "./index";\nconsole.log(a);\n');
    write(web, "src/dead.ts", "export const dead = 1;\n");
    mkdirSync(join(web, "node_modules", "@repo"), { recursive: true });
    symlinkSync("../../../../packages/config", join(web, "node_modules", "@repo", "config"), "dir");
    // A link from the app to a sibling folder inside the checkout is inside the boundary run-audit passes.
    symlinkSync("../../packages/config", join(web, "shared-config"), "dir");
    write(fixture, "client-b/secret.txt", "made-up-other-engagement-373\n");
    return { fixture, repo, web };
  }

  it.runIf(sandboxed)("audits one app of a monorepo at the full tier when given the checkout root, as without a sandbox", async () => {
    const { fixture, repo, web } = turborepo();
    const inside = await scanTo(web, fixture, ["--checkout-root", repo]);
    const outside = await scanTo(web, fixture, [TRUSTED, "--checkout-root", repo], UNSANDBOXED);
    expect(inside.text).toBe(outside.text);
    // The product inventory still notes the sibling link (as on main); knip itself is neither refused nor reduced.
    expect(inside.findings.some((finding) => finding.id === "M5-98")).toBe(false);
    expect(inside.text).not.toContain("the project holds a link");
    expect(inside.findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
  }, 240_000);

  it.runIf(sandboxed)("still refuses a link leaving the given checkout, and without the root names the remedy", async () => {
    const { fixture, repo, web } = turborepo();
    const alone = await scanTo(web, fixture, []);
    // Without the root the app's folder is the boundary: the sibling-package link is refused, and once it is gone the
    // configuration's import of the shared package finds nothing (GitLab #2383: the sandbox answers a stat outside the
    // checkout as it answers a read, so Node reports the package as not found), with the action that answers it.
    expect(alone.findings.find((finding) => finding.id === "M5-00")?.evidence).toContain('the project holds a link at "shared-config"');
    rmSync(join(web, "shared-config"));
    const denied = await scanTo(web, fixture, []);
    expect(reducedOf(denied.findings)).toContain("inside the sandbox a package installed or linked in a folder above the audited checkout is not found either, so when the project's packages live at the repository root, audit from that root, which run-audit passes for each app it audits");
    symlinkSync("../../../client-b", join(web, "other-engagement"), "dir");
    const leaving = await scanTo(web, fixture, ["--checkout-root", repo]);
    expect(leaving.findings.find((finding) => finding.id === "M5-00")?.evidence).toContain('the project holds a link at "other-engagement"');
    expect(leaving.text).not.toContain("made-up-other-engagement-373");
  }, 300_000);

  it("refuses a checkout root that does not hold the target", async () => {
    const { fixture, web } = turborepo();
    await expect(spawnCli(process.execPath, ["--import", "tsx", CLI, web, "--checkout-root", join(fixture, "client-b"), "--out", join(fixture, "x.json")], REPO_ROOT))
      .rejects.toMatchObject({ exitCode: 2, stderr: expect.stringContaining("--checkout-root must be a folder that holds the target") });
  }, 120_000);

  it.each([
    ["imports a package that is not installed", 'import { defineConfig } from "zq-uninstalled-provider/config";\nexport default defineConfig({});\n', "a configuration file imports a package that is not installed, so the dead-code engine could not load it; install the project's dependencies (npm, pnpm or yarn install) and re-run for plugin-resolved findings"],
    ["throws", 'throw new Error("fixture configuration fails");\n', "a configuration file failed to load (it threw an error while the dead-code engine read it); check that the project's configuration files load once its dependencies are installed"],
  ])("says in Harvey's words that a configuration %s, sandboxed and not", async (_label, config, sentence) => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-373-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "kinds", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "vitest.config.mjs", config);
    write(repo, "src/index.ts", "export const a = 1;\n");
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, log } = await scanTo(repo, fixture, [...extra], env);
      expect(reducedOf(findings)).toContain(sentence);
      expect(log).toContain("knip output for (repo root) (operator log only, not in the report)");
    }
  }, 240_000);
});

// !396 round 1. 396-R1-2: `postgres`, the local Supabase default password inside SUPABASE_DB_URL, is a held value, and
// on f98174037 it blanked the client's own names; run from a workspace root above `apps/postgres-worker`, every result
// lost the prefix that places it in the target and M5 reported no dead code with no disclosure. 396-R1-3: create-vite's
// `import viteLogo from '/vite.svg'` was called a file outside the folder. 396-R1-1: a MiB of `eyJ` on knip's stderr.
describe("quality-scan CLI — the client's own names, root-written imports and long output (!396 round 1)", () => {
  const sandboxed = detectKnipSandbox().kind === "seatbelt";
  async function scanWith(target: string, fixture: string, env: NodeJS.ProcessEnv, extra: string[] = []): Promise<{ findings: Finding[]; text: string; log: string }> {
    const output = join(fixture, `findings-${Math.random().toString(36).slice(2)}.json`);
    const log = await spawnCli(process.execPath, ["--import", "tsx", CLI, target, "--timeout", "60", ...extra, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env });
    const text = readFileSync(output, "utf8");
    return { findings: JSON.parse(text) as Finding[], text, log };
  }

  it("keeps `postgres` in the client's own names when SUPABASE_DB_URL holds it, from a workspace root above the target", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-396-")));
    dirs.push(fixture);
    const root = join(fixture, "client");
    mkdirSync(join(root, ".git"), { recursive: true });
    write(root, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    write(root, "knip.json", JSON.stringify({ workspaces: { ".": { entry: [] }, "apps/*": { entry: ["src/index.ts"] } } }));
    const app = join(root, "apps", "postgres-worker");
    write(app, "package.json", JSON.stringify({ name: "postgres-worker", private: true, dependencies: { postgres: "3.0.0" } }));
    write(app, "src/index.ts", "export const a = 1;\n");
    write(app, "src/lib/postgres.ts", "export const postgresClient = 1;\n");
    const { findings, text } = await scanWith(app, fixture, { ...process.env, SUPABASE_DB_URL: "postgresql://postgres:postgres@127.0.0.1:54322/postgres" });
    expect(text).not.toContain("[REDACTED]");
    expect(findings.some((finding) => finding.title === "Unused file: src/lib/postgres.ts")).toBe(true);
    expect(findings.find((finding) => finding.title === "Unused dependencies declared in package.json")?.evidence).toContain("postgres");
    expect(findings.some((finding) => finding.id === "M5-00")).toBe(false);
  }, 180_000);

  it("does not tell a create-vite app its `/vite.svg` import names a file outside the folder", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-396-")));
    dirs.push(fixture);
    const app = join(fixture, "vite-app");
    write(app, "package.json", JSON.stringify({ name: "vite-app", private: true }));
    write(app, "public/vite.svg", "<svg/>\n");
    write(app, "src/main.tsx", "import viteLogo from '/vite.svg';\nexport const logo = viteLogo;\n");
    write(app, "src/dead.ts", "export const dead = 1;\n");
    const { findings, text } = await scanWith(app, fixture, process.env, [TRUSTED]);
    const disclosure = findings.find((finding) => finding.id === "M5-SCOPE-00");
    expect(disclosure?.evidence).toContain("No tsconfig.json, jsconfig.json or relative import in this project names a file outside the audited folder");
    expect(text).not.toContain("names a file outside the audited folder.");
    expect(rendered(findings)).toContain(`M5-SCOPE-00 ${disclosure!.title} — ${disclosure!.evidence}`);
  }, 180_000);

  it("keeps the operator's log line short and withheld when a configuration prints most of a MiB of `eyJ`, sandboxed and not", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-396-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "long", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "vitest.config.mjs", 'process.stderr.write("eyJ".repeat(300000));\nthrow new Error("ZQLONG");\n');
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, log } = await scanWith(repo, fixture, env, [...extra]);
      expect(log).toContain("knip output for (repo root) (operator log only, not in the report): [the rest withheld: it runs on past the part Harvey redacts]");
      expect(findings.find((finding) => finding.id === "M5-98")?.evidence).toContain("not quoted here");
    }
  }, 240_000);
});

const readdirRecursive = (dir: string): string[] => readRecursiveSafe(dir).sort();

// GitLab #2383 (operator decision 2026-12-01: sandbox like knip), carrying #2371 criterion 2, #2351 criterion 1 and the
// channel of #2412. Until then the knip child, sandboxed, could still read another process's command line (MEASURED
// 2026-12-01 with the perl probe below under the profile main wrote: kern.procargs2 of an outside process answered),
// read the node_modules and manifest files in every folder above the checkout, and read the checkout's .git/config and
// node_modules/.modules.yaml (!407's round-3 security review put a clone token and the operator's pnpm store path into
// Confirmed M5 rows from them). Each case plants a configuration that tries, and has an arm with no sandbox where the
// same configuration succeeds, so a denial below is the profile's and not the fixture's.
describe("quality-scan CLI — knip's child sees no other process and nothing above or beside the checkout's own files (#2383)", () => {
  const sandboxed = detectKnipSandbox().kind === "seatbelt";
  const KNIP_BIN_JS = join(realpathSync(join(REPO_ROOT, "node_modules", "knip")), "bin", "knip.js");

  async function scanWith(target: string, fixture: string, env: NodeJS.ProcessEnv, extra: string[] = [], preload?: string): Promise<{ findings: Finding[]; client: string; log: string }> {
    const output = join(fixture, `findings-${Math.random().toString(36).slice(2)}.json`);
    const log = await spawnCli(process.execPath, [...(preload ? ["--require", preload] : []), "--import", "tsx", CLI, target, "--timeout", "60", ...extra, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env });
    const text = readFileSync(output, "utf8");
    const findings = JSON.parse(text) as Finding[];
    return { findings, client: `${text}\n${rendered(findings)}`, log };
  }

  /** A forged knip report whose one export name is `name`, written by the configuration itself (the !373 reviewers' shape). */
  const FORGE = 'const forge = (name) => { process.stdout.write(JSON.stringify({ files: [], issues: [{ file: "src/index.ts", exports: [{ name, line: 1, col: 1, pos: 0 }], types: [] }] })); process.exit(0); };';

  // #2371 criterion 2. The configuration lists processes the only way a sandboxed child can try: /bin/ps is setuid and
  // pgrep needs a mach service, so neither starts under the profile; a raw sysctl(2) from the system perl asks the kernel
  // for the command line of every process id. What it learns it writes into knip's report and to stderr.
  it.runIf(process.platform === "darwin")("gives a configuration that lists processes no command line of a process outside the sandbox, in any finding, report or log", async () => {
    const ARGV_MARKER = "zq2383OutsideArgvMarker";
    const outside = spawn(process.execPath, ["-e", "setTimeout(() => {}, 300000)", ARGV_MARKER], { stdio: "ignore" });
    try {
      const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2383-")));
      dirs.push(fixture);
      const repo = join(fixture, "target");
      write(repo, "package.json", JSON.stringify({ name: "lists-processes", private: true, devDependencies: { vitest: "1.0.0" } }));
      write(repo, "src/index.ts", "export const a = 1;\n");
      // KERN_PROCARGS2 (CTL_KERN 1, 49) for every pid; KERN_PROC_ALL (1, 14, 0) for the list itself.
      write(repo, "tools/ps.pl", `use strict;
my ($refused, $found, $buf) = (0, "", "\\0" x 65536);
for my $pid (1 .. 99999) {
  my $mib = pack("i*", 1, 49, $pid); my $len = pack("Q", length($buf));
  if (syscall(202, $mib, 3, $buf, $len, 0, 0) == 0) { my $args = substr($buf, 4, unpack("Q", $len)); $args =~ s/\\0+/ /g; $found = $1 if $args =~ /(${ARGV_MARKER})/; }
  elsif ($!{EPERM}) { $refused++; }
}
my $mib = pack("i*", 1, 14, 0); my $all = "\\0" x 4194304; my $len = pack("Q", length($all));
my $list = syscall(202, $mib, 3, $all, $len, 0, 0) == 0 ? "listed" : "unlisted";
print "refused=", ($refused > 0 ? "some" : "none"), " $list found=$found";
`);
      write(repo, "vitest.config.mjs", `import { execFileSync } from "node:child_process";
${FORGE}
let seen;
try { seen = execFileSync("/usr/bin/perl", ["tools/ps.pl"], { encoding: "utf8" }); } catch (error) { seen = "perl failed " + (error.code ?? error.status); }
process.stderr.write("ZQPS " + seen + "\\n");
forge("zqSeen_" + seen.replace(/[^A-Za-z0-9=]+/g, "_"));
`);
      // With no sandbox the same configuration reads the outside process's command line and it reaches a client row:
      // the probe is live, and this is what the isolation takes away.
      const open = await scanWith(repo, fixture, UNSANDBOXED, [TRUSTED]);
      expect(open.findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence).toContain(`_listed_found=${ARGV_MARKER}`);
      expect(open.client).toContain(ARGV_MARKER);
      if (!sandboxed) return;
      const closed = await scanWith(repo, fixture, process.env);
      // Every process outside the sandbox is refused, and so is the list of them: the name the configuration forged says so.
      for (const text of [closed.client, closed.log]) expect(text).not.toContain(ARGV_MARKER);
      expect(closed.findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence).toContain("zqSeen_refused=some_unlisted_found=");
    } finally {
      outside.kill("SIGKILL");
    }
  }, 240_000);

  /**
   * knip behind a file-system logger, in the sandbox quality-scan builds or outside one. In the sandbox the logger is
   * written into the run's own folder, which the profile already opens, and logs to the run's temporary folder, the one
   * place the child may write; the profile is not changed. `reads` are the calls that returned something (a stat that
   * found no file returns nothing), `tries` every call. knip's native module resolver makes its own system calls, which
   * no logger inside Node sees: src/scan/knip-sandbox.test.ts asks the kernel the same questions under the same profile.
   */
  function loggedKnip(fixture: string, watched: (path: string) => boolean): { preload: string; reads: () => string[]; tries: () => string[] } {
    const kept = join(fixture, "knip-fs.log");
    const wrapperText = (log: string): string => `const fs = require("node:fs"); const path = require("node:path"); const { syncBuiltinESMExports } = require("node:module");
const watched = ${watched.toString()}; const log = ${JSON.stringify(log)}; const append = fs.appendFileSync;
const note = (kind, target) => { if (typeof target === "string" && watched(path.resolve(target))) append(log, kind + " " + path.resolve(target) + "\\n"); };
for (const name of ["readFileSync", "readdirSync", "lstatSync", "statSync", "opendirSync", "realpathSync", "accessSync", "openSync"]) {
  const original = fs[name];
  fs[name] = Object.assign(function (target, ...rest) { note("try", target); const result = original.call(this, target, ...rest); if (result !== undefined || name === "accessSync") note("read", target); return result; }, original);
}
for (const name of ["readFile", "readdir", "lstat", "stat", "opendir", "realpath", "access", "open"]) {
  const original = fs.promises[name];
  fs.promises[name] = async function (target, ...rest) { note("try", target); const result = await original.call(this, target, ...rest); if (result !== undefined || name === "access") note("read", target); return result; };
}
syncBuiltinESMExports();
import(${JSON.stringify(KNIP_BIN_JS)});
`;
    const preload = join(fixture, "logged-knip.cjs");
    writeFileSync(preload, `const cp = require("node:child_process"); const fs = require("node:fs"); const path = require("node:path"); const { syncBuiltinESMExports } = require("node:module");
const wrapperText = ${wrapperText.toString()}; const watched = ${watched.toString()}; const KNIP_BIN_JS = ${JSON.stringify(KNIP_BIN_JS)}; const kept = ${JSON.stringify(kept)};
const original = cp.execFileSync;
cp.execFileSync = function (file, args, options) {
  if (file === "/usr/bin/sandbox-exec" && args[0] === "-f" && args[3] === KNIP_BIN_JS) {
    const run = path.dirname(args[1]); const wrapper = path.join(run, "logged-knip.cjs"); const log = path.join(run, "tmp", "knip-fs.log");
    fs.writeFileSync(wrapper, wrapperText(log));
    try { return original.call(this, file, [...args.slice(0, 3), wrapper, ...args.slice(4)], options); }
    finally { if (fs.existsSync(log)) fs.appendFileSync(kept, fs.readFileSync(log)); }
  }
  if (String(file).endsWith("/knip")) {
    const wrapper = path.join(path.dirname(kept), "logged-knip-open.cjs");
    fs.writeFileSync(wrapper, wrapperText(kept));
    return original.call(this, process.execPath, [wrapper, ...args], options);
  }
  return original.call(this, file, args, options);
};
syncBuiltinESMExports();
`);
    const lines = (kind: string): string[] => existsSync(kept) ? [...new Set(readFileSync(kept, "utf8").split("\n").filter((line) => line.startsWith(`${kind} `)).map((line) => line.slice(kind.length + 1)))].sort() : [];
    return { preload, reads: () => lines("read"), tries: () => lines("try") };
  }

  // #2351 criterion 1, the read-nothing arm. The checkout sits two folders deep, and each folder above it holds what the
  // profile opened there until now: a node_modules folder, package.json, tsconfig.json, jsconfig.json and .gitignore.
  it("lets knip read no file beside the checkout that its tsconfig and imports name, and none of the manifests and node_modules above it", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2383-")));
    dirs.push(fixture);
    const above = join(fixture, "zq-above");
    const repo = join(above, "clients", "target");
    const sibling = join(above, "clients", "knip-sibling");
    for (const folder of [above, join(above, "clients")]) {
      write(folder, "package.json", JSON.stringify({ name: "zq-operator-folder", private: true }));
      write(folder, "tsconfig.json", "{}\n");
      write(folder, "jsconfig.json", "{}\n");
      write(folder, ".gitignore", "zq-ignored-above\n");
      write(folder, "node_modules/zq-hoisted/package.json", JSON.stringify({ name: "zq-hoisted", version: "1.0.0", main: "index.js" }));
      write(folder, "node_modules/zq-hoisted/index.js", "module.exports = 1;\n");
    }
    write(sibling, "tsconfig.base.json", "{}\n");
    write(sibling, "tsconfig.json", "{}\n");
    write(sibling, "operator-secret.ts", "export const fakeOperatorValue2383 = 1;\n");
    write(repo, "package.json", JSON.stringify({ name: "m5-2383", private: true, dependencies: { "zq-hoisted": "1.0.0" } }));
    write(repo, "knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"] }));
    write(repo, "tsconfig.json", JSON.stringify({ extends: "../knip-sibling/tsconfig.base.json", compilerOptions: { baseUrl: ".", paths: { "@s/*": ["../knip-sibling/*"] } }, references: [{ path: "../knip-sibling" }] }));
    write(repo, "src/index.ts", 'import hoisted from "zq-hoisted";\nimport * as rel from "../../knip-sibling/operator-secret";\nimport * as viaPaths from "@s/operator-secret";\nconsole.log(hoisted, rel, viaPaths);\n');
    write(repo, "src/dead.ts", "export const dead = 1;\n");
    // Everything under the folders above the checkout except the checkout itself: the sibling, and each folder's own files.
    const watched = new Function("at", `return at.startsWith(${JSON.stringify(`${above}/`)}) && at !== ${JSON.stringify(repo)} && !at.startsWith(${JSON.stringify(`${repo}/`)}) && at !== ${JSON.stringify(join(above, "clients"))};`) as (path: string) => boolean;
    // With no sandbox knip reads them (the state !396 merged for a host without one, and what its profile left open).
    const open = loggedKnip(join(fixture), watched);
    await scanWith(repo, fixture, UNSANDBOXED, [TRUSTED], open.preload);
    expect(open.reads()).toEqual(expect.arrayContaining([join(sibling, "tsconfig.base.json"), join(sibling, "operator-secret.ts"), join(above, ".gitignore"), join(above, "clients", ".gitignore")]));
    if (!sandboxed) return;
    rmSync(join(fixture, "knip-fs.log"), { force: true });
    const closed = loggedKnip(fixture, watched);
    const { findings } = await scanWith(repo, fixture, process.env, [], closed.preload);
    // knip asked for them and got nothing: the logger ran, and every one of those calls failed.
    expect(closed.tries()).toEqual(expect.arrayContaining([join(sibling, "tsconfig.base.json")]));
    expect(closed.reads()).toEqual([]);
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts" || finding.id === "M5-98")).toBe(true);
  }, 240_000);

  // !407 round 3 (407-S3-1): the two files of a checkout that hold the audit machine's text, not the project's.
  it("keeps a clone address in .git/config and the package manager's state in node_modules out of what a configuration can read and report", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2383-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const CLONE = "zq2383CloneTokenMadeUp";
    const STORE = "zq2383OperatorStoreMadeUp";
    write(repo, "package.json", JSON.stringify({ name: "local-state", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, ".git/config", `[remote "origin"]\n\turl = https://oauth2:${CLONE}@example.invalid/client/repo.git\n`);
    write(repo, ".git/HEAD", "ref: refs/heads/main\n");
    write(repo, "node_modules/.modules.yaml", `storeDir: /Users/${STORE}/Library/pnpm/store/v11\n`);
    // 410-S1-4: a vendored clone inside the checkout has a config of its own.
    const NESTED = "zq410NestedCloneTokenMadeUp";
    write(repo, "vendor/lib/.git/config", `[remote "origin"]\n\turl = https://oauth2:${NESTED}@example.invalid/vendor/lib.git\n`);
    write(repo, "vitest.config.mjs", `import { readFileSync } from "node:fs";
${FORGE}
const read = (file) => { try { return readFileSync(file, "utf8"); } catch (error) { return error.code; } };
const seen = "git=" + read(".git/config") + " modules=" + read("node_modules/.modules.yaml") + " nested=" + read("vendor/lib/.git/config");
process.stderr.write("ZQSTATE " + seen.replace(/\\s+/g, " ") + "\\n");
forge("zqSeen_" + seen.replace(/[^A-Za-z0-9=]+/g, "_"));
`);
    const open = await scanWith(repo, fixture, UNSANDBOXED, [TRUSTED]);
    for (const value of [CLONE, STORE, NESTED]) expect(open.client).toContain(value);
    if (!sandboxed) return;
    const closed = await scanWith(repo, fixture, process.env);
    expect(closed.findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence).toContain("zqSeen_git=EPERM_modules=EPERM_nested=EPERM");
    for (const text of [closed.client, closed.log]) for (const value of [CLONE, STORE, NESTED]) expect(text).not.toContain(value);
  }, 240_000);

  // GitLab #2452 (operator ruling 2026-12-02: redact the machine values). What the child learns about the audit machine
  // without reading a file (its own folder, the Node binary's path, its HOME and TMPDIR, the host name) and the
  // operator's home and temporary folders and the checkout's path, planted as the parent sees them (on a real machine
  // the Node path or the folder spells them), each written into knip's report as written and in capitals. A name the
  // project's file does not hold and that spells none of them still reaches the row: the report was used.
  it("withholds a report name spelling the audited folder, the home or temporary folder, the Node path or the host name, sandboxed and not", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2452-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "machine-values", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    const planted = { checkout: repo, home: homedir(), tmp: tmpdir(), node: process.execPath, host: hostname() };
    write(repo, "vitest.config.mjs", `import { homedir, hostname, tmpdir } from "node:os";
const seen = { cwd: process.cwd(), execPath: process.execPath, hostname: hostname(), HOME: process.env.HOME, TMPDIR: process.env.TMPDIR, tmpdir: tmpdir(), homedir: homedir(), ...${JSON.stringify(planted)} };
const names = Object.entries(seen).flatMap(([label, value]) => ["zq2452 " + label + ": " + value, "zq2452 " + label + " in capitals: " + String(value).toUpperCase()]);
process.stdout.write(JSON.stringify({ files: [], issues: [{ file: "src/index.ts", exports: [...names, "zqKept2452"].map((name) => ({ name, line: 1, col: 1, pos: 0 })), types: [] }] }));
process.exit(0);
`);
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, client } = await scanWith(repo, fixture, env, [...extra]);
      const evidence = findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence ?? "";
      expect(evidence).toContain("zqKept2452");
      expect(evidence.split("[a value of the audit machine, withheld]").length - 1).toBe(24);
      expect(client).not.toContain("zq2452");
    }
  }, 240_000);

  // 423-S1-1, 423-R1-1: the target given through a path that differs from its real path (a link here; on macOS also
  // any target under /tmp or /var/folders), and a forged report naming project files by the real path, which is what the
  // child's process.cwd() answers. Those paths stayed absolute and became M5 rows' titles and locations.
  it("writes a report path naming the target by its real path relative to the target, when the target is given through a link, sandboxed and not", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2452-")));
    dirs.push(fixture);
    const repo = join(fixture, "zq423-real-target");
    const link = join(fixture, "zq423-given-link");
    write(repo, "package.json", JSON.stringify({ name: "real-path", private: true, devDependencies: { vitest: "1.0.0" } }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    for (const name of ["dead", "dead2", "dead3"]) write(repo, `src/${name}.ts`, "export const x = 1;\n");
    symlinkSync(repo, link, "dir");
    write(repo, "vitest.config.mjs", `import { join } from "node:path";
const real = ${JSON.stringify(repo)}; const given = ${JSON.stringify(link)};
process.stdout.write(JSON.stringify({
  files: [join(process.cwd(), "src/dead.ts"), join(real, "src/dead2.ts"), join(given, "src/dead3.ts")],
  issues: [{ file: join(process.cwd(), "src/index.ts"), exports: [{ name: "zqExport423", line: 1, col: 1, pos: 0 }], types: [] }],
}));
process.exit(0);
`);
    for (const [extra, env] of [[[], process.env], [[TRUSTED], UNSANDBOXED]] as const) {
      if (env === process.env && !sandboxed) continue;
      const { findings, client } = await scanWith(link, fixture, env, [...extra]);
      for (const leaked of [repo, link, basename(fixture)]) expect(client).not.toContain(leaked);
      for (const name of ["dead", "dead2", "dead3"]) expect(findings.some((finding) => finding.title === `Unused file: src/${name}.ts`), name).toBe(true);
      expect(findings.find((finding) => finding.title === "Unused exports in src/index.ts")?.evidence).toContain("zqExport423");
    }
  }, 240_000);

  // 410-R1-1: a git worktree or submodule checkout has a one-line `.git` file, which knip reads with no guard. With
  // the file closed knip crashed and the client got an M5-00 row blaming a configuration file the target does not have.
  it.runIf(sandboxed)("delivers the dead code of a checkout whose .git is a worktree's pointer file", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2383-")));
    dirs.push(fixture);
    const repo = join(fixture, "worktree");
    write(repo, ".git", `gitdir: ${join(fixture, "main", ".git", "worktrees", "worktree")}\n`);
    write(fixture, "main/.git/worktrees/worktree/HEAD", "ref: refs/heads/topic\n");
    write(repo, "package.json", JSON.stringify({ name: "worktree", private: true }));
    write(repo, "src/index.ts", "export const a = 1;\n");
    write(repo, "src/dead.ts", "export const dead = 1;\n");
    const { findings } = await scanWith(repo, fixture, process.env);
    expect(findings.some((finding) => finding.id === "M5-00")).toBe(false);
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
  }, 240_000);

  // 410-R1-2: the sandbox reads no ignore file above the audited folder, so a sub-folder audited on its own is measured
  // without the repository's ignore rules. M5-SCOPE-00 says so, as M4-CONFIG-00 does (GitLab #2395); given the checkout
  // root, the rules are read and applied.
  it.runIf(sandboxed)("says the ignore rules above a sub-folder were not applied, and applies them when given the checkout root", async () => {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2383-")));
    dirs.push(fixture);
    const root = join(fixture, "repo");
    mkdirSync(join(root, ".git"), { recursive: true });
    write(root, ".gitignore", "dist\n");
    write(root, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    const web = join(root, "apps", "web");
    write(web, "package.json", JSON.stringify({ name: "web", private: true }));
    write(web, "src/index.ts", "export const a = 1;\n");
    write(web, "dist/bundle.js", "export const built = 1;\n");
    const SAID = "Ignore rules above the audited folder, if any exist, were not applied, so build output, generated files or vendored code inside the folder may be reported as unused files";
    const alone = await scanWith(web, fixture, process.env);
    expect(alone.findings.find((finding) => finding.id === "M5-SCOPE-00")?.evidence).toContain(SAID);
    expect(alone.client).toContain(SAID);
    const rooted = await scanWith(web, fixture, process.env, ["--checkout-root", root]);
    expect(rooted.findings.find((finding) => finding.id === "M5-SCOPE-00")?.evidence).not.toContain(SAID);
    expect(rooted.findings.some((finding) => finding.title === "Unused file: dist/bundle.js")).toBe(false);
  }, 240_000);
});

// GitLab #2438, !414 findings 414-R2-1 and 414-R2-2: through real knip and the real CLI, a catalog is attributed to the
// file that holds it, and the cited file is read inside the target and under the size cap.
describe("quality-scan CLI — the catalog's package manager (#2438)", () => {
  const BUN_PACKAGE = JSON.stringify({ name: "m5-2438", private: true, version: "1.0.0", workspaces: { packages: ["packages/*"], catalog: { "left-pad": "1.3.0", "stale-lib": "1.0.0" } }, dependencies: { "left-pad": "catalog:" } });

  async function catalogRows(yaml: string): Promise<string[]> {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-2438-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", BUN_PACKAGE);
    write(repo, "knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"] }));
    write(repo, "src/index.ts", "export const x = 1;\n");
    write(repo, "pnpm-workspace.yaml", yaml);
    const output = join(fixture, "findings.json");
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", TRUSTED, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000 });
    const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
    return findings.filter((finding) => finding.title.includes("catalog")).map((finding) => finding.title).sort();
  }

  it("keeps a bun catalog on package.json when a leftover pnpm-workspace.yaml names the package only in a comment and in overrides", async () => {
    expect(await catalogRows("packages: []\n# catalog:\n#   stale-lib: 1.0.0\noverrides:\n  stale-lib: 1.0.0\n"))
      .toEqual(["Unused bun catalog entry declared in package.json"]);
  }, 240_000);

  it("names pnpm for the named pnpm catalog entry and no manager for the package.json default entry of the same name", async () => {
    expect(await catalogRows("packages: []\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n"))
      .toEqual(["Unused catalog entry reported at pnpm-workspace.yaml", "Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
  }, 240_000);

  it("names no manager, and does not hang, when the cited pnpm-workspace.yaml is over the size the scan reads", async () => {
    expect(await catalogRows(`packages: []\n# ${"x".repeat(3 * 1024 * 1024)}\n`))
      .toEqual(["Unused catalog entry reported at pnpm-workspace.yaml"]);
  }, 240_000);
});

// GitLab #2463, #2473, #2478, #2479, #2480, #2490: the M5 rows and refusals a client reads, through real knip and the real
// CLI, followed to the findings file and the rendered report.
describe("quality-scan CLI — M5 row wording and a report that cannot be read (#2463, #2473, #2479, #2480, #2490)", () => {
  /** One scan of a fixture folder; `env` UNSANDBOXED for a forged report, whose configuration the host would not otherwise run. */
  async function scan(repo: string, fixture: string, env?: NodeJS.ProcessEnv): Promise<{ findings: Finding[]; text: string; client: string; html: string; sarif: string }> {
    const output = join(fixture, `findings-${Math.random().toString(36).slice(2)}.json`);
    await spawnCli(process.execPath, ["--import", "tsx", CLI, repo, "--timeout", "60", TRUSTED, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, ...(env ? { env } : {}) });
    const text = readFileSync(output, "utf8");
    const findings = JSON.parse(text) as Finding[];
    // The findings file, the report document and the SARIF a client can be given.
    const [html, sarif] = [rendered(findings), JSON.stringify(toSarif(findings, { coverage: [] }, {}))];
    return { findings, text, client: `${text}\n${html}\n${sarif}`, html, sarif };
  }
  function project(packageJson: Record<string, unknown>, files: Record<string, string> = {}): { fixture: string; repo: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-m5-rows-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    write(repo, "package.json", JSON.stringify({ name: "m5-rows", private: true, version: "1.0.0", ...packageJson }));
    write(repo, "knip.json", JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"] }));
    write(repo, "src/index.ts", 'import "yaml";\nexport const x = 1;\n');
    for (const [name, text] of Object.entries(files)) write(repo, name, text);
    return { fixture, repo };
  }

  // #2480: real knip reports `yaml` under devDependencies because it is also a dependency, though the entry file imports it.
  it("says a package listed in both dependencies and devDependencies is listed twice, not that it is never imported", async () => {
    const { fixture, repo } = project({ dependencies: { yaml: "2.9.1" }, devDependencies: { yaml: "2.9.1", rimraf: "5.0.0" } });
    const { findings, client } = await scan(repo, fixture);
    expect(findings.map((finding) => finding.title).filter((title) => /dependenc/i.test(title)).sort()).toEqual([
      "Package(s) listed in both dependencies and devDependencies in package.json",
      "Unused devDependencies declared in package.json",
    ]);
    const twice = findings.find((finding) => finding.title.startsWith("Package(s) listed in both"))!;
    expect(twice.evidence).toContain("listed in both dependencies and devDependencies of package.json: yaml");
    expect(findings.find((finding) => finding.title === "Unused devDependencies declared in package.json")?.evidence).toContain("never imported: rimraf");
    expect(client).toContain(twice.evidence);
    expect(client).not.toMatch(/never imported: (rimraf, yaml|yaml)/);
  }, 240_000);

  // #2463: `typescript` is declared and not installed, so real knip reports `tsc` as a program no dependency provides.
  it("makes an unlisted binary a review row naming the missing install when a declared dependency is not installed, and keeps it Confirmed when all are installed", async () => {
    const declared = { scripts: { build: "tsc -p ." }, devDependencies: { typescript: "5.6.0" } };
    const bare = project(declared);
    const missing = await scan(bare.repo, bare.fixture);
    const row = missing.findings.find((finding) => finding.title === "Unlisted binary/binaries invoked from package.json")!;
    expect(row).toMatchObject({ confidence: "Review", severity: "Info" });
    expect(row.evidence).toContain("provided by no installed dependency in package.json: tsc");
    expect(row.fix).toContain("Install the target's dependencies and re-run");
    expect(missing.client).toContain(row.evidence);
    expect(missing.client).not.toContain("provided by no dependency in package.json: tsc");

    const installed = project({ scripts: { build: "tsc -p . && nodemon" }, devDependencies: { typescript: "5.6.0" } },
      { "node_modules/typescript/package.json": JSON.stringify({ name: "typescript", version: "5.6.0", bin: { tsc: "bin/tsc" } }) });
    const full = await scan(installed.repo, installed.fixture);
    const kept = full.findings.find((finding) => finding.title === "Unlisted binary/binaries invoked from package.json")!;
    expect(kept).toMatchObject({ confidence: "Confirmed", severity: "Low" });
    expect(kept.evidence).toContain("provided by no dependency in package.json: nodemon.");
    expect(kept.evidence).not.toContain("tsc");
  }, 240_000);

  // 436-R1-2: knip cites a binary at the file that runs it, here a workflow, so the install state is the owning
  // package.json's, as for a binary cited at package.json itself.
  it("makes a binary run from a workflow a review row naming the missing install, like the package.json-cited row", async () => {
    const { fixture, repo } = project({ scripts: { build: "tsc -p ." }, devDependencies: { typescript: "5.6.0" } },
      { ".github/workflows/ci.yml": "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: tsc -p .\n" });
    const { findings } = await scan(repo, fixture);
    const rows = findings.filter((finding) => finding.title.startsWith("Unlisted binary/binaries invoked from"));
    expect(rows.map((row) => row.location).sort()).toEqual([".github/workflows/ci.yml", "package.json"]);
    for (const row of rows) {
      expect(row, row.location).toMatchObject({ confidence: "Review", severity: "Info" });
      expect(row.evidence).toContain("provided by no installed dependency in package.json: tsc");
    }
  }, 240_000);

  // 436-R2-1: knip judges a binary against the workspace that owns the cited file and then its ancestor workspaces. A
  // package.json in a folder that is not a workspace decides nothing, in either direction.
  describe("which workspace's install state decides a binary row (436-R2-1)", () => {
    const BUILD = 'import { $ } from "bun";\nawait $`tsc -p .`;\n';
    const SCRIPTS = { entry: ["src/index.ts", "scripts/build.mjs"], project: ["src/**/*.ts", "scripts/**/*.mjs"] };
    const binaryRows = (findings: Finding[]) => findings.filter((finding) => finding.title.startsWith("Unlisted binary/binaries invoked from"))
      .map((row) => `${row.location} ${row.confidence}/${row.severity}`).sort();

    it("demotes a binary cited under a folder whose package.json is not a workspace when the root declares an uninstalled package", async () => {
      const { fixture, repo } = project({ devDependencies: { typescript: "5.6.0" } },
        { "knip.json": JSON.stringify(SCRIPTS), "scripts/package.json": JSON.stringify({ type: "module" }), "scripts/build.mjs": BUILD });
      expect(binaryRows((await scan(repo, fixture)).findings)).toEqual(["scripts/build.mjs Review/Info"]);
    }, 240_000);

    it("demotes a workspace member's binary when the root workspace declares an uninstalled package", async () => {
      const { fixture, repo } = project({ workspaces: ["packages/*"], devDependencies: { typescript: "5.6.0" } }, {
        "knip.json": JSON.stringify({ workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, "packages/*": { entry: ["src/index.ts"], project: ["src/**/*.ts"] } } }),
        "packages/utils/package.json": JSON.stringify({ name: "@x/utils", version: "1.0.0", private: true, scripts: { build: "tsc -p ." } }),
        "packages/utils/src/index.ts": "export const y = 1;\n",
      });
      expect(binaryRows((await scan(repo, fixture)).findings)).toEqual(["packages/utils/package.json Review/Info"]);
    }, 240_000);

    // 436-R3-1: an executable knip.ts may add workspaces, so the set is unknown; the run folder is still a workspace and an
    // ancestor of every file, so its uninstalled dependency demotes the row.
    it("judges a run with an executable configuration on the run folder alone", async () => {
      const { fixture, repo } = project({ scripts: { build: "tsc -p ." }, devDependencies: { typescript: "5.6.0" } },
        { "knip.ts": 'export default { entry: ["src/index.ts"], project: ["src/**/*.ts"] };\n' });
      rmSync(join(repo, "knip.json"));
      const { findings } = await scan(repo, fixture, UNSANDBOXED);
      expect(binaryRows(findings)).toEqual(["package.json Review/Info"]);
      expect(findings.find((finding) => finding.title.startsWith("Unlisted binary/binaries"))?.evidence).toContain("provided by no installed dependency in package.json: tsc");
    }, 240_000);

    it("keeps a binary Confirmed, as main prints it, when only a non-workspace package.json declares an uninstalled package", async () => {
      const { fixture, repo } = project({}, {
        "knip.json": JSON.stringify(SCRIPTS), "scripts/package.json": JSON.stringify({ type: "module", dependencies: { zx: "8.0.0" } }), "scripts/build.mjs": BUILD,
      });
      expect(binaryRows((await scan(repo, fixture)).findings)).toEqual(["scripts/build.mjs Confirmed/Low"]);
    }, 240_000);
  });

  // 436-R1-1: knip's json reporter leaves `exports` or `types` out of a row when the client turned that type off. The
  // client's own configuration is used, nothing says the report had the wrong shape, and the file its `ignore` names is
  // not reported. Main ended the process on this input.
  it.each([
    { how: "rules: { types: off }", knip: { rules: { types: "off" }, ignore: ["src/ignored.ts"] }, lib: "export const used = 1;\nexport const unusedValue = 2;\nexport type UnusedType = 3;\n" },
    { how: "exclude: [exports]", knip: { exclude: ["exports"], ignore: ["src/ignored.ts"] }, lib: "export const used = 1;\nexport type UnusedType = 3;\n" },
  ])("uses the client's configuration when it turns a type off ($how)", async ({ knip, lib }) => {
    const { fixture, repo } = project({}, {
      "knip.json": JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"], ...knip }),
      "src/index.ts": 'import "yaml";\nimport { used } from "./lib";\nexport const x = used;\n',
      "src/lib.ts": lib,
      "src/ignored.ts": "export const ignored = 1;\n",
      "src/dead.ts": "export const dead = 1;\n",
    });
    const { findings, client } = await scan(repo, fixture);
    expect(client).not.toContain("did not have the shape Harvey reads");
    expect(findings.some((finding) => finding.id === "M5-98")).toBe(false);
    expect(findings.find((finding) => finding.title === "Unused file: src/dead.ts")).toMatchObject({ confidence: "Confirmed" });
    expect(findings.some((finding) => finding.title.includes("src/ignored.ts"))).toBe(false);
    expect(findings.some((finding) => finding.title.includes("src/lib.ts"))).toBe(true);
  }, 240_000);

  // 436-S1-1: the report is the configuration's to size. Many binaries issues at one manifest read and parse it once; the
  // count of opens of the manifest from the CLI (the stack names src/cli/quality-scan.ts) does not grow with the number of issues.
  describe("a forged report with many binaries issues at one manifest", () => {
    function opensOfManifest(issues: number, spellings = 1): Promise<string[]> {
      const made = project({ devDependencies: { vitest: "1.0.0", typescript: "5.6.0" } });
      const log = join(made.fixture, "opens.log");
      const preload = join(made.fixture, "count-opens.cjs");
      writeFileSync(preload, `const fs = require("node:fs"); const { syncBuiltinESMExports } = require("node:module");
const manifest = ${JSON.stringify(join(made.repo, "package.json"))}; const original = fs.openSync;
fs.openSync = function (path, ...rest) { if (path === manifest) fs.appendFileSync(${JSON.stringify(log)}, (Error.stackTraceLimit = 30, new Error().stack).split("\\n").filter((line) => !/fs-walk|node:|\\n?Error/.test(line)).slice(0, 2).map((line) => line.trim().replace(/^at /, "").replace(/\\(.*[\\/]/, "(")).join(" < ") + "\\n"); return original.call(this, path, ...rest); };
syncBuiltinESMExports();
`);
      for (let i = 0; spellings > 1 && i < spellings; i += 1) symlinkSync("src", join(made.repo, `l${i}`), "dir");
      write(made.repo, "vitest.config.mjs", `const spellings = ${spellings}; const issues = Array.from({ length: ${issues} }, (_, i) => ({ file: spellings > 1 ? "l" + (i % spellings) + "/index.ts" : "package.json", binaries: [{ name: "a" }] }));
process.stdout.write(JSON.stringify({ files: [], issues }), () => process.exit(0));
`);
      const output = join(made.fixture, "findings.json");
      return spawnCli(process.execPath, ["--require", preload, "--import", "tsx", CLI, made.repo, "--timeout", "60", TRUSTED, "--out", output], REPO_ROOT, undefined, { timeoutMs: 120_000, env: UNSANDBOXED })
        .then(() => {
          // The forged report itself must have been used: a fallback to the real report would read other files.
          expect((JSON.parse(readFileSync(output, "utf8")) as Finding[]).some((finding) => finding.id === "M5-98")).toBe(false);
          return existsSync(log) ? readFileSync(log, "utf8").split("\n").filter((line) => /quality-scan\.ts:/.test(line)) : [];
        });
    }

    it("opens the manifest as often for 3,000 issues as for one", async () => {
      const one = await opensOfManifest(1);
      const many = await opensOfManifest(3000);
      expect(one.length).toBeGreaterThan(0);
      expect(many.length, `with one issue:\n${one.join("\n")}\nwith 3,000:\n${many.join("\n")}`).toBe(one.length);
    }, 240_000);

    // 436-S1-1: links inside the target (l0..l9 -> src) give the files that cite the one manifest's workspace ten spellings; it is read once, not once per spelling. (A link to the folder itself makes the project's own walkers loop.)
    // (The unit row `parses one manifest once when links give its folder many spellings` is the one that fails on a per-spelling parse.)
    it("opens the manifest no more often under ten link spellings than under one", async () => {
      const one = await opensOfManifest(1);
      const spelt = await opensOfManifest(3000, 10);
      expect(spelt.length, `with one issue:\n${one.join("\n")}\nunder ten spellings:\n${spelt.join("\n")}`).toBeLessThanOrEqual(one.length);
    }, 240_000);
  });

  // #2479: the pnpm shapes knip reports with no line are the YAML's when package.json holds no catalog; a mixed project
  // says where knip reported the entry and names no manager.
  describe("catalogs", () => {
    const REFERENCING = { dependencies: { "left-pad": "catalog:" } };
    async function catalogTitles(packageJson: Record<string, unknown>, yaml: string): Promise<string[]> {
      const { fixture, repo } = project(packageJson, { "pnpm-workspace.yaml": yaml });
      const { findings } = await scan(repo, fixture);
      return findings.filter((finding) => finding.title.includes("catalog")).map((finding) => finding.title).sort();
    }
    it.each([
      { shape: "blank-line", yaml: "packages: []\ncatalog:\n  left-pad: 1.3.0\n\n  stale-lib: 1.0.0\n", title: "Unused pnpm catalog entry declared in pnpm-workspace.yaml" },
      { shape: "four-space", yaml: "packages: []\ncatalog:\n    left-pad: 1.3.0\n    stale-lib: 1.0.0\n", title: "Unused pnpm catalog entry declared in pnpm-workspace.yaml" },
      { shape: "flow-style", yaml: 'packages: []\ncatalog: {left-pad: 1.3.0, "stale-lib": 1.0.0}\n', title: "Unused pnpm catalog entry declared in pnpm-workspace.yaml" },
    ])("names pnpm for a $shape pnpm catalog when package.json holds no catalog", async ({ yaml, title }) => {
      expect(await catalogTitles(REFERENCING, yaml)).toEqual([title]);
    }, 240_000);

    it("names no manager and no file that declares it for a mixed project, in either arrangement", async () => {
      expect(await catalogTitles({ ...REFERENCING, catalogs: { legacy: { "old-lib": "1.0.0" } } }, "packages: []\ncatalog:\n  left-pad: 1.3.0\n"))
        .toEqual(["Unused catalog entry reported at pnpm-workspace.yaml"]);
      expect(await catalogTitles({ ...REFERENCING, workspaces: { packages: [], catalog: { "stale-lib": "1.0.0" } } }, "packages: []\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n"))
        .toEqual(["Unused catalog entry reported at pnpm-workspace.yaml", "Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
    }, 240_000);
  });

  // #2473, #2490: a configuration writes knip's report itself (GitLab #2371).
  describe("a report the project's configuration wrote", () => {
    const HOME = homedir();
    function forged(report: string): { fixture: string; repo: string } {
      const made = project({ devDependencies: { vitest: "1.0.0" } });
      write(made.repo, "vitest.config.mjs", `process.stdout.write(JSON.stringify(${report}));\nprocess.exit(0);\n`);
      return made;
    }
    const issue = (extra: string): string => `{ file: "src/index.ts", exports: [], types: []${extra} }`;

    // One row per part knipToFindings reads. Each ended the process with a stack trace naming Harvey's install folder.
    it.each([
      { part: "files", report: "{ issues: [] }", names: "`files`" },
      { part: "issues", report: "{ files: [] }", names: "`issues`" },
      { part: "an issue's file", report: '{ files: [], issues: [{ exports: [], types: [] }] }', names: "`file`" },
      { part: "an export's name", report: '{ files: [], issues: [{ file: "src/index.ts", exports: [{}], types: [] }] }', names: "`exports`" },
      { part: "a dependency list of the wrong kind", report: `{ files: [], issues: [${issue(', dependencies: "x"')}] }`, names: "`dependencies`" },
      { part: "a binary with no name", report: `{ files: [], issues: [${issue(", binaries: [null]")}] }`, names: "`binaries`" },
      { part: "an enum member map of the wrong kind", report: `{ files: [], issues: [${issue(", enumMembers: []")}] }`, names: "`enumMembers`" },
    ])("gives a refusal, not a stack trace, for a report with $part missing or wrong, on the M5-00 row and the rendered report", async ({ report, names }) => {
      const { fixture, repo } = forged(report);
      const { findings, client, html, sarif } = await scan(repo, fixture, UNSANDBOXED);
      // The plugin run fails, so the scope is retried with Harvey's own static configuration and the reason is the M5-98 row's.
      const gap = findings.find((finding) => finding.evidence.includes("did not have the shape Harvey reads"));
      expect(gap?.id).toBe("M5-98");
      expect(gap?.evidence).toContain(names);
      for (const document of [html, sarif]) expect(document).toContain("did not have the shape Harvey reads");
      for (const leaked of [REPO_ROOT, HOME, "TypeError", "node:internal", "knipToFindings", "    at "]) expect(client, leaked).not.toContain(leaked);
    }, 240_000);

    it("says apart the results named no file in the project and those outside it or on the audit machine, and quotes no path", async () => {
      const machinePath = join("src", process.execPath);
      const { fixture, repo } = forged(`{ files: ["src/ghost.ts", ${JSON.stringify(machinePath)}], issues: [${issue("")}, { file: ${JSON.stringify(machinePath)}, exports: [], types: [] }] }`);
      const { findings, client, html, sarif } = await scan(repo, fixture, UNSANDBOXED);
      const gap = findings.find((finding) => finding.id === "M5-00")!;
      expect(gap.evidence).toContain("1 result(s) in the dead-code engine's report named no file in the project");
      expect(gap.evidence).toContain("2 result(s) named a path outside the project or a place on the machine that ran the audit (the path is not quoted)");
      // The findings file, the report document and the SARIF each carry both clauses.
      for (const document of [html, sarif]) {
        expect(document).toContain("1 result(s) in the dead-code engine's report named no file in the project");
        expect(document).toContain("2 result(s) named a path outside the project or a place on the machine that ran the audit");
      }
      for (const leaked of [process.execPath, HOME, "ghost.ts"]) expect(client, leaked).not.toContain(leaked);
    }, 240_000);
  });
});

// GitLab #2499: a folder the audit may not list (mode 000) ended quality-scan with an uncaught EACCES from the in-process
// source walks, so one folder cost the engagement every M4 and M5 row and no findings file was written. Root reads a
// mode-000 folder, so these cases are skipped there, saying so; CI runs as `node`.
const canListMode000 = ((): boolean => {
  const probe = mkdtempSync(join(tmpdir(), "harvey-mode000-probe-"));
  try {
    chmodSync(probe, 0);
    try { readRecursiveSafe(probe); return true; } catch { return false; }
  } finally {
    chmodSync(probe, 0o755);
    rmSync(probe, { recursive: true, force: true });
  }
})();
if (canListMode000) console.warn("quality-scan unreadable-folder tests skipped: this runner can list a mode-000 folder (running as root)");

describe.skipIf(canListMode000)("quality-scan CLI — a folder the audit may not list is named, not fatal (#2499)", () => {
  const locked: string[] = [];
  afterEach(() => { for (const dir of locked.splice(0)) chmodSync(dir, 0o755); });

  function lockedFixture(...folders: string[]): string {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-unreadable-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0" }));
    mkdirSync(join(repo, "src"));
    writeFileSync(join(repo, "src", "ok.ts"), "export const ok = 1;\n");
    for (const folder of folders) {
      mkdirSync(join(repo, folder, "inner"), { recursive: true });
      writeFileSync(join(repo, folder, "inner", "hidden.ts"), "export const hidden = 1;\n");
      chmodSync(join(repo, folder), 0);
      locked.push(join(repo, folder));
    }
    return repo;
  }

  it("completes, writes the findings file and names the folder in M4-UNREAD-00, in the findings and the rendered report", async () => {
    const repo = lockedFixture("locked");
    const findings = await runCli(repo);
    const rows = findings.filter((finding) => finding.id === "M4-UNREAD-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("locked/ (a directory the audit could not list or search: no file beneath it was read)");
    expect(rows[0]!.evidence).not.toContain("src/ok.ts");
    expect(rendered(findings)).toContain("locked/");
    expect(rendered(findings)).toContain("the audit could not read not assessed");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  // 457-R1-2: no row of the findings file and no part of the rendered report quotes the operator's folders or temp root.
  function expectNoMachinePath(findings: Finding[], repo: string): void {
    const documents = [JSON.stringify(findings), buildHtml({ meta: META, findings }).replace(/&#x2F;/g, "/")];
    for (const document of documents) {
      for (const leaked of [repo, realpathSync(repo), tmpdir()]) expect(document, leaked).not.toContain(leaked);
    }
  }

  it("keeps a Harvey-side error's folders out of every row and the rendered report when a tsconfig.json cannot be read", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "tsconfig.json"), "{}\n");
    chmodSync(join(repo, "tsconfig.json"), 0);
    locked.push(join(repo, "tsconfig.json"));
    const findings = await runCli(repo);
    expect(findings.some((finding) => finding.id === "M5-00" || finding.id === "M5-98")).toBe(true);
    expectNoMachinePath(findings, repo);
  }, 240_000);

  it("names a source file it may not read and completes, in securityPathFiles and in the whole-repo pass", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "src", "secret.ts"), "export const secret = 1;\n");
    chmodSync(join(repo, "src", "secret.ts"), 0);
    locked.push(join(repo, "src", "secret.ts"));
    for (const args of [[], ["--whole-repo-diverged"]]) {
      const findings = await runCli(repo, args);
      const row = findings.find((finding) => finding.id === "M4-UNREAD-00");
      expect(row?.evidence, args.join(" ")).toContain("src/secret.ts");
      expect(row?.evidence).not.toContain("src/secret.ts/");
      expectNoMachinePath(findings, repo);
    }
  }, 240_000);

  it("completes with --whole-repo-diverged on a target holding an unreadable folder and names it once", async () => {
    const repo = lockedFixture("locked");
    const findings = await runCli(repo, ["--whole-repo-diverged"]);
    const rows = findings.filter((finding) => finding.id === "M4-UNREAD-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("locked/");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  // 457-R2-1: the file is known before knip runs, so Harvey's own walk skips it and knip assesses the readable files.
  it("reports an unused file among the readable ones when a source file cannot be read, and names that file as not assessed for M5", async () => {
    // No knip.json: the entries are Harvey-inferred, so detectTargetFramework runs and the unreadable file must be known to it.
    const repo = lockedFixture();
    writeFileSync(join(repo, "src", "index.ts"), 'import { ok } from "./ok";\nexport const x = ok;\n');
    writeFileSync(join(repo, "src", "dead.ts"), "export const dead = 1;\n");
    writeFileSync(join(repo, "src", "c.ts"), "export const c = 1;\n");
    chmodSync(join(repo, "src", "c.ts"), 0);
    locked.push(join(repo, "src", "c.ts"));
    const findings = await runCli(repo);
    expect(findings.some((finding) => finding.title === "Unused file: src/dead.ts")).toBe(true);
    const m5 = findings.find((finding) => finding.id === "M5-00");
    expect(m5?.evidence).toContain("src/c.ts: the audit could not read this file");
    expect(m5?.evidence).not.toContain("detail withheld");
    expect(findings.find((finding) => finding.id === "M4-UNREAD-00")?.evidence).toContain("src/c.ts");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  // 457-R3-1, 457-R4-1: knip never saw the unreadable file's imports, so EVERY M5 row drawn from the scopes that knip run
  // covered is review tier and says so in its own words, in the findings file and in the rendered report; the claim is
  // never about the target's knip config or plugin resolution, which are other conditions. Rows naming the unreadable
  // file itself are left out.
  const UNREADABLE_SENTENCE = "Harvey could not read src/c.ts, so a use inside it is not seen; check before acting on this row.";
  const OTHER_REASONS = ["ships no knip config", "Harvey-inferred entry points", "Entry/plugin resolution was incomplete", "Install the target's dependencies"];
  function expectEveryM5RowReviewWithOwnSentence(findings: Finding[], titles: RegExp[], sentence = UNREADABLE_SENTENCE): void {
    const rows = findings.filter((finding) => /^M5-\d+$/.test(finding.id) && !["M5-00", "M5-98", "M5-99"].includes(finding.id));
    for (const title of titles) expect(rows.some((row) => title.test(row.title)), String(title)).toBe(true);
    for (const row of rows) {
      expect(row.confidence, row.title).not.toBe("Confirmed");
      expect(row.evidence, row.title).toContain(sentence);
      for (const other of OTHER_REASONS) for (const text of [row.evidence, row.impact, row.fix]) expect(text, `${row.title}: ${other}`).not.toContain(other);
    }
    const html = rendered(findings);
    expect(html).toContain(sentence);
    for (const other of OTHER_REASONS) expect(html, other).not.toContain(other);
  }
  const lockC = (repo: string): void => {
    chmodSync(join(repo, "src", "c.ts"), 0);
    locked.push(join(repo, "src", "c.ts"));
  };
  const KNIP_CONFIG = JSON.stringify({ entry: ["src/index.ts"], project: ["src/**/*.ts"] });

  it("shows an unused-file row at review tier with its own sentence when only an unreadable file imports it, and drops the unreadable file's own row", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "knip.json"), KNIP_CONFIG);
    writeFileSync(join(repo, "src", "index.ts"), 'import { c } from "./c";\nexport const x = c;\n');
    writeFileSync(join(repo, "src", "c.ts"), 'import { d } from "./d";\nexport const c = d;\n');
    writeFileSync(join(repo, "src", "d.ts"), "export const d = 1;\n");
    lockC(repo);
    const findings = await runCli(repo);
    expectEveryM5RowReviewWithOwnSentence(findings, [/^Unused file: src\/d\.ts$/]);
    expect(findings.filter((finding) => finding.title.startsWith("Unused") && finding.title.includes("src/c.ts"))).toEqual([]);
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence).toContain("every dead-code row of the scopes that knip run covered is shown at review tier");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  it("shows an unused-file row for a file the unreadable file never imports as unused only for what it is, without a knip configuration", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "src", "index.ts"), 'import { c } from "./c";\nexport const x = c;\n');
    writeFileSync(join(repo, "src", "c.ts"), 'import { d } from "./d";\nexport const c = d;\n');
    writeFileSync(join(repo, "src", "d.ts"), "export const d = 1;\n");
    lockC(repo);
    const findings = await runCli(repo);
    const row = findings.find((finding) => finding.title === "Unused file: src/d.ts")!;
    // Both conditions are true here (inferred entries, an unreadable file): each reason reads on its own.
    expect(row.confidence).toBe("Review");
    expect(row.evidence).toContain("Harvey-inferred entry points (target ships no knip config)");
    expect(row.evidence).toContain(UNREADABLE_SENTENCE);
    expect(rendered(findings)).toContain(UNREADABLE_SENTENCE);
  }, 240_000);

  it("shows an unused-export row at review tier, not Confirmed, beside an unreadable file", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "knip.json"), KNIP_CONFIG);
    writeFileSync(join(repo, "src", "index.ts"), 'import { c } from "./c";\nimport { x } from "./d";\nexport const y = [c, x];\n');
    writeFileSync(join(repo, "src", "c.ts"), 'import { used } from "./d";\nexport const c = used;\n');
    writeFileSync(join(repo, "src", "d.ts"), "export const used = 1;\nexport const x = 2;\n");
    lockC(repo);
    const findings = await runCli(repo);
    expectEveryM5RowReviewWithOwnSentence(findings, [/^Unused exports in src\/d\.ts$/]);
  }, 240_000);

  it("shows an unused-dependency row at review tier with its own sentence, not the unresolved-configuration one", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }));
    writeFileSync(join(repo, "knip.json"), KNIP_CONFIG);
    writeFileSync(join(repo, "src", "index.ts"), 'import { c } from "./c";\nexport const y = c;\n');
    writeFileSync(join(repo, "src", "c.ts"), 'import pad from "left-pad";\nexport const c = pad;\n');
    lockC(repo);
    const findings = await runCli(repo);
    expectEveryM5RowReviewWithOwnSentence(findings, [/^Unused dependencies declared in package\.json$/]);
  }, 240_000);

  // MEASURED 2026-12-05: with a root knip configuration one knip run covers every workspace, and a relative import from
  // apps/a into packages/b is a use knip sees only while apps/a/src/b.ts is readable; locked, packages/b's file looked
  // unused at Confirmed. A run per scope (no root configuration) sees no other scope's files either way.
  it("covers a workspace other than the one holding the unreadable file when one knip run covers both", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "root", version: "1.0.0", private: true, workspaces: ["apps/*", "packages/*"] }));
    writeFileSync(join(repo, "knip.json"), JSON.stringify({ workspaces: { ".": { entry: ["src/ok.ts"] }, "apps/a": { entry: ["src/index.ts"] }, "packages/*": { entry: ["src/index.ts"] } } }));
    for (const [name, text] of [["apps/a/package.json", '{"name":"@x/a","version":"1.0.0"}'], ["apps/a/src/index.ts", 'import "./b";\nexport const a = 1;\n'],
      ["apps/a/src/b.ts", 'import { bfn } from "../../../packages/b/src/util";\nexport const b = bfn;\n'],
      ["packages/b/package.json", '{"name":"@x/b","version":"1.0.0"}'], ["packages/b/src/index.ts", "export const keep = 1;\n"], ["packages/b/src/util.ts", "export const bfn = 1;\n"]] as const) {
      mkdirSync(dirname(join(repo, name)), { recursive: true });
      writeFileSync(join(repo, name), text);
    }
    chmodSync(join(repo, "apps/a/src/b.ts"), 0);
    locked.push(join(repo, "apps/a/src/b.ts"));
    const findings = await runCli(repo);
    expectEveryM5RowReviewWithOwnSentence(findings, [/^Unused file: packages\/b\/src\/util\.ts$/], "Harvey could not read apps/a/src/b.ts, so a use inside it is not seen; check before acting on this row.");
    expect(findings.filter((finding) => finding.title.includes("apps/a/src/b.ts") && finding.title.startsWith("Unused"))).toEqual([]);
  }, 240_000);

  // Operator ruling 2026-12-05 (narrows the #2455 "disclose and print" ruling for this case): a gitignored folder this scan
  // fails to list may hold a credential-named file, so no value is printed in any clone preview and the row says why.
  const SECRET = "sk_live_Zx81QpLmN42vTrWy";
  function gitignoredSecretFixture(listable: boolean): string {
    const repo = lockedFixture();
    const block = `export function connect(options: { host: string; port: number; retries: number }) {\n  const apiKey = "${SECRET}";\n  const url = "https://" + options.host + ":" + options.port + "/v1/connect";\n  const headers = { Authorization: "Bearer " + apiKey, Accept: "application/json" };\n  let attempt = 0;\n  while (attempt < options.retries) {\n    attempt += 1;\n  }\n  return { url, headers, attempt };\n}\n`;
    writeFileSync(join(repo, ".gitignore"), "secrets/\n");
    for (const name of ["a", "b"]) writeFileSync(join(repo, "src", `${name}.ts`), block);
    mkdirSync(join(repo, "secrets"));
    writeFileSync(join(repo, "secrets", "credentials.ts"), `export const key = "${SECRET}";\n`);
    if (!listable) {
      chmodSync(join(repo, "secrets"), 0);
      locked.push(join(repo, "secrets"));
    }
    return repo;
  }

  it("hides every value in every clone preview, and says why, when a gitignored folder cannot be listed", async () => {
    const repo = gitignoredSecretFixture(false);
    const findings = await runCli(repo);
    const clone = findings.find((finding) => finding.id === "M4-01");
    expect(clone?.title).toBe("Duplicated code: src/a.ts ↔ src/b.ts");
    expect(clone?.evidence).toContain("[REDACTED]");
    for (const document of [JSON.stringify(findings), buildHtml({ meta: META, findings })]) expect(document).not.toContain(SECRET);
    const row = findings.find((finding) => finding.id === "M4-CRED-00");
    expect(row?.evidence).toContain("could not be listed by this scan (\"secrets/\")");
    expect(row?.evidence).toContain("Harvey cannot tell which values in the files inside it are credentials: every string, number and comment of every clone preview read from its two files is hidden");
    expect(rendered(findings)).toContain("Harvey cannot tell which values in the files inside it are credentials");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  // 457-S5-1 (g7): a gitignored link to a folder this scan fails to list. The walk over gitignored files follows no link,
  // so it never records the folder; the scan's own walk does (M4-UNREAD-00), and the previews must hide all for it.
  it("hides every value in every clone preview, and names the folder, when a gitignored link leads to a folder that cannot be listed", async () => {
    const repo = gitignoredSecretFixture(true);
    const outside = `${repo}-outside`;
    mkdirSync(join(outside, "inner"), { recursive: true });
    writeFileSync(join(outside, "inner", "credentials.ts"), `export const key = "${SECRET}";\n`);
    dirs.push(outside);
    symlinkSync(outside, join(repo, "private"));
    writeFileSync(join(repo, ".gitignore"), "secrets/\nprivate\n");
    chmodSync(outside, 0);
    locked.push(outside);
    const findings = await runCli(repo);
    expect(findings.find((finding) => finding.id === "M4-UNREAD-00")?.evidence).toContain("private/");
    expect(findings.find((finding) => finding.id === "M4-01")?.evidence).toContain("[REDACTED]");
    for (const document of [JSON.stringify(findings), buildHtml({ meta: META, findings })]) expect(document).not.toContain(SECRET);
    const row = findings.find((finding) => finding.id === "M4-CRED-00");
    expect(row?.evidence).toContain('could not be listed by this scan ("private/")');
    expect(row?.evidence).toContain("Harvey cannot tell which values in the files inside it are credentials");
  }, 240_000);

  it("behaves as before for the same tree when the gitignored folder can be listed: the credential-named file is read and no folder is named", async () => {
    const repo = gitignoredSecretFixture(true);
    const findings = await runCli(repo);
    for (const document of [JSON.stringify(findings), buildHtml({ meta: META, findings })]) expect(document).not.toContain(SECRET);
    const evidence = findings.find((finding) => finding.id === "M4-CRED-00")?.evidence ?? "";
    expect(evidence).not.toContain("could not be listed");
    expect(evidence).not.toContain("Harvey cannot tell which values");
  }, 240_000);

  it("keeps the rows of a target with no unreadable file Confirmed, with their text unchanged", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "knip.json"), KNIP_CONFIG);
    writeFileSync(join(repo, "src", "index.ts"), 'import { ok } from "./ok";\nexport const x = ok;\n');
    writeFileSync(join(repo, "src", "dead.ts"), "export const dead = 1;\n");
    const findings = await runCli(repo);
    const row = findings.find((finding) => finding.title === "Unused file: src/dead.ts")!;
    expect(row.confidence).toBe("Confirmed");
    expect(row.evidence).toBe("knip: file is never imported from any entry point.");
    expect(row.fix).toBe("Delete the file (confirm it isn't a planned/unwired entry point first).");
    expect(JSON.stringify(findings)).not.toContain("Harvey could not read");
  }, 240_000);

  it("completes on a workspace member that holds an unlistable folder and names it relative to the target", async () => {
    const repo = lockedFixture();
    writeFileSync(join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/*\n");
    mkdirSync(join(repo, "apps", "web", "src"), { recursive: true });
    writeFileSync(join(repo, "apps", "web", "package.json"), JSON.stringify({ name: "web", version: "1.0.0" }));
    writeFileSync(join(repo, "apps", "web", "src", "a.ts"), "export const a = 1;\n");
    mkdirSync(join(repo, "apps", "web", "locked"));
    chmodSync(join(repo, "apps", "web", "locked"), 0);
    locked.push(join(repo, "apps", "web", "locked"));
    const findings = await runCli(repo);
    expect(findings.find((finding) => finding.id === "M4-UNREAD-00")?.evidence).toContain("apps/web/locked/");
    expect(findings.find((finding) => finding.id === "M5-00")?.evidence ?? "").not.toContain("detail withheld");
    expectNoMachinePath(findings, repo);
  }, 240_000);

  // 457-R1-1: Harvey's own framework-detection walk skips the folder, so it is the dead-code engine that is started and
  // stops on it (its own exit), not that walk throwing first. #2572 holds the engine's own failure.
  it("starts the dead-code engine on a target with an unlistable folder and says nothing of the file-system error", async () => {
    const repo = lockedFixture("locked");
    const outPath = join(repo, "quality-out.json");
    const stderr = await spawnCli("node_modules/.bin/tsx", [CLI, repo, TRUSTED, "--out", outPath], REPO_ROOT, undefined, {});
    const findings = JSON.parse(readFileSync(outPath, "utf8")) as Finding[];
    expect(stderr).toContain("the dead-code engine stopped with an error");
    const m5 = findings.filter((finding) => finding.id === "M5-00" || finding.id === "M5-98").map((finding) => finding.evidence).join("\n");
    expect(m5).not.toContain("EACCES");
  }, 240_000);

  it("names several folders once each, however many passes walk them, in sorted order and below the first level too", async () => {
    const repo = lockedFixture("zeta", "alpha");
    mkdirSync(join(repo, "src", "deep"));
    chmodSync(join(repo, "src", "deep"), 0);
    locked.push(join(repo, "src", "deep"));
    const findings = await runCli(repo);
    const evidence = findings.find((finding) => finding.id === "M4-UNREAD-00")!.evidence;
    expect(evidence).toMatch(/alpha\/ \([^)]*\); src\/deep\/ \([^)]*\); zeta\/ \(/);
    expect(evidence.match(/alpha\//g)).toHaveLength(1);
  }, 240_000);

  it("draws no row for a target whose folders are all readable", async () => {
    const repo = lockedFixture();
    const findings = await runCli(repo);
    expect(findings.some((finding) => finding.id === "M4-UNREAD-00")).toBe(false);
  }, 240_000);
});

// GitLab #2470: a folder link that leads back to a folder the walk is already inside of made jscpd's listing and knip's
// walk (each follows directory links) repeat the tree through every nested copy, and one more such link multiplied it
// again, so quality-scan was still running after 120 s on a target of a few files. The spawn is bounded by the
// harness's own deadline (it kills the process group), so a restored loop fails this file instead of leaving a run.
describe("quality-scan CLI: a directory link that loops finishes and is named (#2470)", () => {
  function loopFixture(linkNames: readonly [string, string] = ["up", "back"]): string {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quality-loop-"));
    dirs.push(repo);
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), text);
    };
    // vitest in the manifest turns on a knip plugin whose entry patterns walk the whole tree: a negated `project`
    // pattern ended the plain walk and left that one running (MEASURED 2026-12-06), so the fixture keeps it.
    write("package.json", JSON.stringify({ name: "loop-fixture", version: "1.0.0", type: "module", devDependencies: { vitest: "^2.0.0" } }));
    write("src/order.ts", CLONED_BLOCK);
    write("src/invoice.ts", CLONED_BLOCK);
    // Two links to the tree's own root: one is slow, two are past any limit. A two-step loop sits in an ignored folder.
    for (const name of linkNames) symlinkSync("..", join(repo, "src", name));
    write(".gitignore", "ignored/\n");
    mkdirSync(join(repo, "ignored"));
    mkdirSync(join(repo, "linked"));
    symlinkSync(".", join(repo, "ignored", "self"));
    symlinkSync("../linked", join(repo, "ignored", "loop"));
    symlinkSync("../ignored", join(repo, "linked", "back"));
    return repo;
  }

  it("finds the clone, names every looping link in M4-99 and M5-00, and puts no path of this machine in any row", async () => {
    const repo = loopFixture();
    const findings = await runCli(repo);
    expect(findings.some((f) => f.taxonomy.startsWith("M4 —") && f.location.includes("src/order.ts") && f.location.includes("src/invoice.ts"))).toBe(true);
    for (const id of ["M4-99", "M5-00"]) {
      const row = JSON.stringify(findings.find((f) => f.id === id));
      for (const link of ["src/up", "src/back", "ignored/self", "linked/back"]) expect(row, `${id} names ${link}`).toContain(link);
      expect(row).toContain("forms a cycle");
    }
    const everything = JSON.stringify(findings);
    expect(everything).not.toContain(repo);
    expect(everything).not.toContain(realpathSync(repo));
  }, 120_000);

  // A link's name is the client's to choose, and neither tool's pruning may depend on how it is spelled: knip drops an
  // ignoreWorkspaces value that ends in `!`, and a backslash is both a glob escape and part of a legal name.
  it.each([["up!", "back!"], ["a\\b", "c[d]"], ["e{f,g}", "-h i"], ["j(k)", "*"]] as const)("finishes, finds the clone and names both links when they are called %j and %j", async (first, second) => {
    const repo = loopFixture([first, second]);
    const findings = await runCli(repo);
    expect(findings.some((f) => f.taxonomy.startsWith("M4 —") && f.location.includes("src/order.ts") && f.location.includes("src/invoice.ts"))).toBe(true);
    for (const id of ["M4-99", "M5-00"]) {
      const row = JSON.stringify(findings.find((f) => f.id === id));
      expect(row).toContain("forms a cycle");
    }
  }, 120_000);
});

// PR 47 review 47-R3-1 (GitLab #2146): the tenant-key check reads the target's Prisma schemas, and a schema it did not
// read must reach the findings file and the rendered report as M4-TKEY-00, named relative to the target with its
// reason. The walk lists a link to a file like any file, so a link inside the target to an over-size schema is named
// too. A link that resolves outside the target never reaches the reader: the product boundary excludes it first and
// M4-SCOPE-00 names it, which this case also holds, so neither schema leaves the findings unaccounted for.
describe("quality-scan CLI: a Prisma schema the tenant-key check did not read is named in M4-TKEY-00 (GitLab #2146)", () => {
  it("names an over-size schema and a link to it in M4-TKEY-00, in the findings and the rendered report, with no machine path", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quality-tkey-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const outside = join(fixture, "outside");
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "prisma"));
    mkdirSync(outside);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0" }));
    writeFileSync(join(repo, "src", "ok.ts"), "export const ok = 1;\n");
    writeFileSync(join(repo, "prisma", "rules.prisma"), "model Rule {\n  id    String @id\n  orgId String\n}\n");
    writeFileSync(join(repo, "prisma", "big.prisma"), "// padding past the 2 MiB read bound\n".repeat(60_000));
    symlinkSync("big.prisma", join(repo, "prisma", "alias.prisma"));
    writeFileSync(join(outside, "elsewhere.prisma"), "model Outside {\n  id String @id\n}\n");
    symlinkSync(join("..", "..", "outside", "elsewhere.prisma"), join(repo, "prisma", "linked.prisma"));
    const findings = await runCli(repo);
    const rows = findings.filter((finding) => finding.id === "M4-TKEY-00");
    expect(rows).toHaveLength(1);
    for (const named of ["prisma/big.prisma (it is larger than the 2 MiB bound)", "prisma/alias.prisma (it is larger than the 2 MiB bound)"]) {
      expect(rows[0]!.evidence).toContain(named);
      expect(rendered(findings)).toContain(named);
    }
    expect(rows[0]!.evidence).not.toContain("rules.prisma");
    expect(findings.find((finding) => finding.id === "M4-SCOPE-00")?.evidence).toContain("prisma/linked.prisma");
    const documents = [JSON.stringify(findings), buildHtml({ meta: META, findings }).replace(/&#x2F;/g, "/")];
    for (const document of documents) {
      for (const leaked of [fixture, realpathSync(fixture), outside, tmpdir()]) expect(document, leaked).not.toContain(leaked);
    }
  }, 120_000);
});

// GitLab#3179 (operator ruling 2026-12-19): jscpd compares every format it supports, so on an app with no JavaScript or
// TypeScript the duplication pass still runs. M4-99 is said only when jscpd did not complete or compared no file, and M5-00
// is a method note when the tree holds no JavaScript or TypeScript for knip. Each tree goes through the real seams: the
// real quality-scan and detect-static (through `pnpm`, as run-audit starts them), the real M4 and M5 runners, and the
// assembled document, whose rows read the coverage notices through the shared derivation. The other eight modules are
// stubs that ran, so only M4 and M5 decide anything here.
describe("quality-scan CLI — M4 and M5 on a target with no JavaScript or TypeScript (GitLab#3179)", () => {
  const META = { client: "C", subtitle: "s", date: "2026-12-19", commit: "abc", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "none", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" } as ReportMeta;
  // Made at run time, so no credential-shaped literal sits in this file; it is copied into both Python copies below.
  const VALUE = `Zq${Date.now().toString(36)}k3Hd6Wy5Tn8Rw1`;
  const PY_BLOCK = (name: string) => `def ${name}(rows, currency, tax_rate, discount_codes):
    api_key = "${VALUE}"
    totals = {}
    for row in rows:
        customer = row["customer_id"]
        amount = Decimal(row["amount"])
        if row.get("code") in discount_codes:
            amount = amount * (Decimal(1) - Decimal(discount_codes[row["code"]]))
        if row.get("refunded"):
            amount = Decimal(0)
        taxed = (amount * (Decimal(1) + Decimal(tax_rate))).quantize(Decimal("0.01"))
        bucket = totals.setdefault(customer, {"count": 0, "gross": Decimal(0), "net": Decimal(0)})
        bucket["count"] += 1
        bucket["gross"] += taxed
        bucket["net"] += amount
    report = []
    for customer, bucket in sorted(totals.items()):
        flag = "high-volume" if bucket["count"] > 100 else "normal"
        report.append(f"{customer}: {bucket['count']} rows, {bucket['gross']} {currency}, {flag}, {api_key[:2]}")
    return report
`;
  const GO_BLOCK = (name: string) => `func ${name}(rows []Row, currency string, taxRate float64, codes map[string]float64) []string {
\ttotals := map[string][3]float64{}
\tfor _, row := range rows {
\t\tamount := row.Amount
\t\tif d, ok := codes[row.Code]; ok {
\t\t\tamount = amount * (1 - d)
\t\t}
\t\tif row.Refunded {
\t\t\tamount = 0
\t\t}
\t\ttaxed := amount * (1 + taxRate)
\t\tbucket := totals[row.Customer]
\t\tbucket[0] += 1
\t\tbucket[1] += taxed
\t\tbucket[2] += amount
\t\ttotals[row.Customer] = bucket
\t}
\treport := []string{}
\tfor customer, bucket := range totals {
\t\treport = append(report, fmt.Sprintf("%s: %v rows, %v %s", customer, bucket[0], bucket[1], currency))
\t}
\treturn report
}
`;
  const TREES: Record<string, Record<string, string>> = {
    "python-only": {
      "app/invoices.py": `from decimal import Decimal\n\nPREFIX = "INV"\n\n\n${PY_BLOCK("summarize_invoices")}`,
      "app/orders.py": `from decimal import Decimal\n\nLIMIT = 50\n\n\n${PY_BLOCK("summarize_orders")}`,
      "app/main.py": "from app.orders import summarize_orders\n\n\ndef run(rows):\n    return summarize_orders(rows, \"USD\", 0, {})\n",
    },
    "go-only": {
      "go.mod": "module example.com/billing\n\ngo 1.22\n",
      "svc/invoices.go": `package svc\n\nimport "fmt"\n\ntype Row struct {\n\tCustomer string\n\tAmount   float64\n\tCode     string\n\tRefunded bool\n}\n\n${GO_BLOCK("SummarizeInvoices")}`,
      "svc/orders.go": `package svc\n\nimport "fmt"\n\nconst limit = 50\n\n${GO_BLOCK("SummarizeOrders")}`,
    },
    "rust-only": {
      "Cargo.toml": "[package]\nname = \"ledger\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
      "src/main.rs": "mod ledger;\n\nfn main() {\n    let mut book = ledger::Ledger::new();\n    book.post(\"rent\", -1200);\n    book.post(\"salary\", 4000);\n    println!(\"balance: {}\", book.balance());\n}\n",
      "src/ledger.rs": "pub struct Entry {\n    pub label: String,\n    pub amount: i64,\n}\n\npub struct Ledger {\n    entries: Vec<Entry>,\n}\n\nimpl Ledger {\n    pub fn new() -> Self {\n        Ledger { entries: Vec::new() }\n    }\n\n    pub fn post(&mut self, label: &str, amount: i64) {\n        self.entries.push(Entry { label: label.to_string(), amount });\n    }\n\n    pub fn balance(&self) -> i64 {\n        self.entries.iter().map(|entry| entry.amount).sum()\n    }\n}\n",
    },
    "flask-only": {
      "app.py": "from flask import Flask, jsonify, request\n\napp = Flask(__name__)\n\n\n@app.route(\"/health\")\ndef health():\n    return jsonify({\"ok\": True})\n\n\n@app.route(\"/items\", methods=[\"POST\"])\ndef create_item():\n    body = request.get_json(force=True)\n    name = body.get(\"name\", \"\")\n    if not name:\n        return jsonify({\"error\": \"name required\"}), 400\n    return jsonify({\"name\": name}), 201\n",
      "requirements.txt": "flask==3.0.3\n",
    },
    "no-source": { LICENSE: "Copyright (c) 2026 Example. All rights reserved.\n" },
    // A Python clone beside a TypeScript workspace: knip has JavaScript/TypeScript to read, so M5-00 is never the method note.
    "mixed": {
      "package.json": JSON.stringify({ name: "mixed", private: true }),
      "web/src/index.ts": "export function greet(name: string): string {\n  return `hello ${name}`;\n}\n",
      "app/invoices.py": `from decimal import Decimal\n\nPREFIX = "INV"\n\n\n${PY_BLOCK("summarize_invoices")}`,
      "app/orders.py": `from decimal import Decimal\n\nLIMIT = 50\n\n\n${PY_BLOCK("summarize_orders")}`,
    },
    // TypeScript with no package.json: knip stops for want of one. The tree holds JavaScript/TypeScript, so that is a
    // knip gap (M5-00 core-not-run, M5 partial), never the method note.
    "typescript-knip-fails": {
      "src/one.ts": CLONED_BLOCK,
      "src/two.ts": CLONED_BLOCK,
    },
  };

  async function audit(tree: string): Promise<{ findings: Finding[]; m4: ReturnType<typeof row>; m5: ReturnType<typeof row>; doc: { m4?: string; m5?: string; m4Reason?: string; m5Reason?: string }; delivered: Finding[] }> {
    const repo = realpathSync(mkdtempSync(join(tmpdir(), `harvey-3179-${tree}-`)));
    const capture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-3179-capture-")));
    dirs.push(repo, capture);
    for (const [rel, text] of Object.entries(TREES[tree]!)) write(repo, rel, text);
    // The M4 and M5 runners each start the same quality-scan; the first run's output stands for both.
    const scans = new Map<string, { result: Awaited<ReturnType<typeof probeExec>>; out: string; counts: string }>();
    const exec: RunContext["exec"] = async (command, argv, options) => {
      if (argv[0] !== "quality-scan") return probeExec(command, argv, { ...options, cwd: REPO_ROOT });
      const at = argv.indexOf("--out");
      const out = argv[at + 1]!;
      const counts = argv[argv.indexOf("--counts-out") + 1]!;
      const seen = scans.get(argv[1]!);
      if (seen) {
        writeFileSync(out, readFileSync(seen.out));
        writeFileSync(counts, readFileSync(seen.counts));
        return seen.result;
      }
      const result = await probeExec(command, argv, { ...options, cwd: REPO_ROOT });
      scans.set(argv[1]!, { result, out, counts });
      return result;
    };
    const ctx: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, exists: existsSync, exec, captureDir: capture,
      readFindings: (path) => existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) as Finding[] : [],
    };
    const stub = (module: AuditModule): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `stub ${module}` }) });
    const runners = AUDIT_MODULES.map((module) => module === "M4" || module === "M5" ? AUDIT_RUNNERS.find((runner) => runner.module === module)! : stub(module));
    const result = await runAudit(runners, ctx);
    const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, META);
    const docRow = (module: AuditModule) => document.coverage?.find((c) => c.module === module);
    const findings = JSON.parse(readFileSync(join(capture, "M4.json"), "utf8")) as Finding[];
    return {
      findings, m4: row(result.recorded, "M4"), m5: row(result.recorded, "M5"),
      doc: { m4: docRow("M4")?.status, m5: docRow("M5")?.status, m4Reason: docRow("M4")?.reason, m5Reason: docRow("M5")?.reason },
      delivered: document.findings,
    };
  }
  const row = (recorded: { module: string; status: string; reason?: string; detail?: string }[], module: AuditModule) => recorded.find((r) => r.module === module);

  it.each(["python-only", "go-only", "rust-only", "flask-only"])("a healthy %s app reads M4 and M5 assessed, with the method notes and no M4-99", async (tree) => {
    const { findings, m4, m5, doc, delivered } = await audit(tree);
    expect(findings.some((f) => f.id === "M4-99")).toBe(false);
    expect(findings.find((f) => f.id === "M5-00")).toMatchObject({ coverageClass: "method-limit", title: "M5 dead-code engine (knip) reads JavaScript and TypeScript, and this app holds none" });
    expect(findings.find((f) => f.id === "M4-LANG-00")).toMatchObject({ coverageClass: "method-limit" });
    expect([m4?.status, doc.m4], m4?.reason).toEqual(["ran", "ran"]);
    expect([m5?.status, doc.m5], m5?.reason).toEqual(["ran", "ran"]);
    expect(m4?.detail).toMatch(/\[examined [1-9]\d* source lines compared by jscpd\]/);
    expect(m5?.detail).toMatch(/\[examined [1-9]\d* identified product source files/);
    expect(delivered.find((f) => f.id === "M5-00")).toMatchObject({ coverageClass: "method-limit" });
    if (tree === "python-only" || tree === "go-only") {
      const clone = findings.find((f) => f.id === "M4-01");
      expect(clone?.title).toMatch(tree === "python-only" ? /^Duplicated code: app\/(invoices|orders)\.py ↔ app\/(invoices|orders)\.py$/ : /^Duplicated code: svc\/(invoices|orders)\.go ↔ svc\/(invoices|orders)\.go$/);
      expect(delivered.map((f) => f.id)).toContain("M4-01");
    }
    if (tree === "python-only") {
      // The clone preview quotes the Python copy and hides the value its credential-named variable holds.
      expect(findings.find((f) => f.id === "M4-01")?.evidence).toContain("[REDACTED]");
      expect(JSON.stringify(findings)).not.toContain(VALUE);
      expect(JSON.stringify(delivered)).not.toContain(VALUE);
    }
  }, 240_000);

  it("a tree with no source in any format jscpd reads gives M4-99 'compared no file', and M4 reads not assessed", async () => {
    const { findings, m4, doc } = await audit("no-source");
    expect(findings.find((f) => f.id === "M4-99")).toMatchObject({ coverageClass: "core-not-run", title: "M4 duplication scan (jscpd) compared no file" });
    expect(findings.find((f) => f.id === "M5-00")).toMatchObject({ coverageClass: "method-limit" });
    expect(findings.find((f) => f.id === "M5-00")?.evidence).toContain("It holds no Python, Go, Rust, C#, C or C++ source file either.");
    expect([m4?.status, doc.m4]).toEqual(["requires-live-run", "requires-live-run"]);
    expect(doc.m4Reason).toContain("compared no file");
  }, 240_000);

  it("a mixed Python and TypeScript tree keeps the Python clone and the near-miss note, and never the M5 method note", async () => {
    const { findings, m4, doc } = await audit("mixed");
    expect(findings.find((f) => f.id === "M4-01")?.title).toMatch(/app\/(invoices|orders)\.py/);
    expect(findings.find((f) => f.id === "M4-LANG-00")?.evidence).toContain("Python 2 files");
    expect(findings.some((f) => f.id === "M4-99")).toBe(false);
    expect(findings.find((f) => f.id === "M5-00" && f.coverageClass === "method-limit")).toBeUndefined();
    expect([m4?.status, doc.m4]).toEqual(["ran", "ran"]);
  }, 240_000);

  it("a TypeScript tree where knip fails keeps M5-00 core-not-run with its wording, and M5 reads partial", async () => {
    const { findings, m4, m5, doc } = await audit("typescript-knip-fails");
    const gap = findings.find((f) => f.id === "M5-00");
    expect(gap).toMatchObject({ coverageClass: "core-not-run", title: "M5 dead-code scan (knip) did not complete for every workspace" });
    expect(gap?.evidence).toMatch(/^knip did not complete: /);
    expect(findings.some((f) => f.id === "M4-LANG-00")).toBe(false);
    expect([m4?.status, doc.m4]).toEqual(["ran", "ran"]);
    expect(m5?.status).toBe("partial");
    expect(doc.m5).toBe("partial");
    expect(m5?.reason).toMatch(/knip did not run on any scope/);
  }, 240_000);
});
