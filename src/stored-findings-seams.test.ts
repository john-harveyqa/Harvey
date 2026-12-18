// GitLab #2807 (49-R1-2): every command that reads a findings document from disk loads it through the stored-document seam
// (admitStoredFindings, admitStoredReport, reprintStoredFindings), and the renderer and a fix command do so as real processes.
// A seam turned back into a plain validateFindings call fails the ratchet below; the spawns show what a client run sees.

import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { quotedDeclaration, redactDependencyRange, type Finding, type FindingsDocument } from "./findings.js";
import { readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
import { checkNonRegistryDependencies, type DeclaredDependency } from "./scan/supply-chain.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SEAM_FUNCTIONS = ["validateFindings", "admitStoredFindings", "admitStoredReport", "reprintStoredFindings", "reprintBaselineFindings", "readBaselinePrior"] as const;
type SeamFunction = (typeof SEAM_FUNCTIONS)[number];

/** Calls of each seam function in one source text, following an import renamed with `as`. */
function seamCalls(path: string, text: string): Partial<Record<SeamFunction, number>> {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, path.endsWith(".ts") ? ts.ScriptKind.TS : ts.ScriptKind.JS);
  const local = new Map<string, SeamFunction>(SEAM_FUNCTIONS.map((name) => [name, name]));
  const counts: Partial<Record<SeamFunction, number>> = {};
  const visit = (node: ts.Node): void => {
    if (ts.isImportSpecifier(node) && node.propertyName && (SEAM_FUNCTIONS as readonly string[]).includes(node.propertyName.text)) local.set(node.name.text, node.propertyName.text as SeamFunction);
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      const seam = name === undefined ? undefined : local.get(name);
      if (seam) counts[seam] = (counts[seam] ?? 0) + 1;
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return counts;
}

function productionSources(): string[] {
  const under = (dir: string, pattern: RegExp): string[] => readRecursiveSafe(join(REPO_ROOT, dir)).map((path) => `${dir}/${path}`).filter((path) => pattern.test(path) && !/\.test\.ts$/.test(path) && !path.includes("__fixtures__"));
  return [...under("src", /\.(?:ts|mts|mjs)$/), ...under("report-template", /\.mjs$/), ...under("tools", /\.mjs$/)].sort();
}

// Every production call of validateFindings, and why that document needs no printing again: Harvey wrote it in the same run,
// it is a cache refused into a rescan, or it is the admission step itself.
const VALIDATES_AS_WRITTEN: Record<string, { calls: number; reason: string }> = {
  "src/audit-readiness-corpus.ts": { calls: 1, reason: "a readiness corpus carrier, byte-bound to its descriptor and execution pair" },
  "src/audit-replay-delivery.ts": { calls: 2, reason: "the document this replay assembled and the JSON it wrote, after reprintStoredFindings printed the retained findings and the baseline again" },
  "src/cli/residual-scope.ts": { calls: 1, reason: "the document this command writes, after admitStoredFindings admitted the one supplied" },
  "src/cli/run-audit.ts": { calls: 1, reason: "the document this run assembled" },
  "src/cli/validate-conservation.ts": { calls: 1, reason: "the document this gate assembled" },
  "src/corpus-scanner-cache.ts": { calls: 1, reason: "a cached scanner artifact: a refused entry is scanned again in the current form" },
  "src/dry-run-artifacts.ts": { calls: 1, reason: "the strict path of validateDryRunFamily, used by the dry-run writer and the drift gate" },
  "src/findings.ts": { calls: 2, reason: "admitStoredFindings itself" },
  "src/sample-report.ts": { calls: 1, reason: "the sample document its generation step built, which `capture` and `generate` both check before writing" },
  "src/scan/mechanical-phase-cache.ts": { calls: 1, reason: "a cached phase value: a refused entry is scanned again" },
  "tools/mutation-workspace-acceptance.mjs": { calls: 1, reason: "findings this tool produced in the same run" },
};

// Every reader of a stored findings document and the seam calls it loads through. render.mjs defines admitStoredReport over
// admitStoredFindings; audit-replay-delivery.ts defines readBaselinePrior over reprintBaselineFindings, and run-audit reads its
// --baseline with it before the audit starts. The investor summary (GitLab #2900) reads its document as the renderer does and
// takes no baseline of its own.
const STORED_SEAMS: Record<string, Partial<Record<Exclude<SeamFunction, "validateFindings">, number>>> = {
  "src/investor-summary-command.ts": { admitStoredReport: 1 },
  "report-template/render.mjs": { admitStoredFindings: 1, admitStoredReport: 1 },
  "src/cli/validate-findings.ts": { admitStoredFindings: 1 },
  "src/dry-run-artifacts.ts": { admitStoredFindings: 1 },
  "src/cli/fix-dry-run.ts": { admitStoredFindings: 1 },
  "src/cli/fix-plan.ts": { admitStoredFindings: 1 },
  "src/cli/fix-execute.ts": { admitStoredFindings: 1 },
  "src/cli/fix-interactive.ts": { admitStoredFindings: 1 },
  "src/cli/fix-verify.ts": { admitStoredFindings: 1 },
  "src/cli/residual-scope.ts": { admitStoredFindings: 1 },
  "src/cli/corpus-aggregate.ts": { admitStoredFindings: 1 },
  "src/audit-replay-delivery.ts": { reprintStoredFindings: 1, reprintBaselineFindings: 1, readBaselinePrior: 1 },
  "src/cli/run-audit.ts": { readBaselinePrior: 1 },
};

describe("every stored findings document is loaded through the stored-document seam (GitLab #2807)", () => {
  const discovered = new Map(productionSources().map((path) => [path, seamCalls(path, readFileSync(join(REPO_ROOT, path), "utf8"))]));

  it("lists every production call of validateFindings with the reason its document needs no printing again", () => {
    const calls = Object.fromEntries([...discovered].flatMap(([path, counts]) => counts.validateFindings ? [[path, counts.validateFindings]] : []));
    expect(calls).toEqual(Object.fromEntries(Object.entries(VALIDATES_AS_WRITTEN).map(([path, row]) => [path, row.calls])));
  });

  it("loads each listed reader through its seam, and no other file calls one", () => {
    const seams = Object.fromEntries([...discovered].flatMap(([path, counts]) => {
      const seamCounts = Object.fromEntries(Object.entries(counts).filter(([fn]) => fn !== "validateFindings"));
      return Object.keys(seamCounts).length > 0 ? [[path, seamCounts]] : [];
    }));
    expect(seams).toEqual(STORED_SEAMS);
  });

  it("NEGATIVE CONTROL: finds a seam turned back into validateFindings, also through a renamed import", () => {
    const reverted = `import { validateFindings as check } from "../findings.js";\nconst doc = JSON.parse(readFileSync(path, "utf8"));\nconst { ok } = check(doc);\n`;
    expect(seamCalls("src/cli/fix-plan.ts", reverted)).toEqual({ validateFindings: 1 });
    const fixPlan = readFileSync(join(REPO_ROOT, "src/cli/fix-plan.ts"), "utf8");
    expect(seamCalls("src/cli/fix-plan.ts", fixPlan.replace("admitStoredFindings(JSON.parse(", "validateFindings(JSON.parse("))).toEqual({ validateFindings: 1 });
  });
});

// The real processes: the renderer (HTML only, so no browser starts; src/report-render-entry.test.ts runs the browser path)
// and fix-dry-run, on the committed pre-PR-22 extract and on documents carrying a token the current printer hides.
const FIXTURE = join(REPO_ROOT, "src/__fixtures__/stored-findings-2807/pre-pr22-dry-run-extract.json");
const OLDER = JSON.parse(readFileSync(FIXTURE, "utf8")) as FindingsDocument;
const CANARY = ["pathsegment", "tokenvalue"].join("");
// No 8-character piece of the canary, in any case, may reach an output (49-S2-2).
const holdsPiece = (text: string): boolean => Array.from({ length: CANARY.length - 7 }, (_, at) => CANARY.slice(at, at + 8)).some((piece) => text.toLowerCase().includes(piece));
const PATH_DEP: DeclaredDependency = { manifest: "package.json", name: "path-pkg", range: `https://npm-proxy.fury.io/${CANARY}/acme/path-pkg/-/path-pkg-1.0.0.tgz` };

// The finding the producer wrote before PR 22 for PATH_DEP (see olderFrom in src/stored-findings.test.ts).
function olderNonRegistry(): Finding {
  const [fresh] = checkNonRegistryDependencies([PATH_DEP]);
  const evidence = fresh!.evidence.split(quotedDeclaration(`path-pkg@${redactDependencyRange(PATH_DEP.range)}`)).join(quotedDeclaration(`path-pkg@${PATH_DEP.range}`));
  return { ...fresh!, evidence, dependencyRangeEvidence: { ...fresh!.dependencyRangeEvidence!, edges: fresh!.dependencyRangeEvidence!.edges.map((edge) => ({ ...edge, range: PATH_DEP.range, redacted: false })) } };
}
const ADMITTED_CANARY: FindingsDocument = { meta: OLDER.meta, findings: [olderNonRegistry()] };
// The older row's id quotes the cut source too, as a license row's id quotes its coordinate (49-S2-2).
const REFUSED_CANARY: FindingsDocument = { meta: OLDER.meta, findings: [olderNonRegistry(), { id: `SUP-LICENSE-UNKNOWN-path-pkg@${PATH_DEP.range.slice(0, 50)}`, title: "t", severity: "Info", confidence: "N/A", category: "Supply chain", taxonomy: "Lockfile drift", location: "package-lock.json", status: "Open", evidence: `drift on ${PATH_DEP.range.slice(0, 50)}…`, impact: "i", fix: "f", value: 1, ease: 1, safety: 1 }] };

const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });
function staged(document: FindingsDocument): { dir: string; input: string } {
  const dir = mkdtempSync(join(tmpdir(), "harvey-stored-findings-"));
  roots.push(dir);
  const input = join(dir, "findings.json");
  writeFileSync(input, JSON.stringify(document));
  return { dir, input };
}

interface ChildResult { code: number | null; stdout: string; stderr: string }
const CHILD_KILL_MS = 25_000;
function run(args: string[]): Promise<ChildResult> {
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, args, { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => child.kill("SIGKILL"), CHILD_KILL_MS);
    child.on("error", reject);
    child.on("close", (code) => { clearTimeout(timer); done({ code, stdout, stderr }); });
  });
}
const writtenFiles = (dir: string): string[] => existsSync(dir) ? readNamesSafe(dir).map((name) => join(dir, name)) : [];
const render = (input: string, out: string) => run([join(REPO_ROOT, "report-template/render.mjs"), input, out, "--html-only"]);

describe("the renderer and fix-dry-run load an older document as a client run does (GitLab #2807)", () => {
  it("renders the committed pre-PR-22 extract with the source masked, says it normalised it, and leaves the input unchanged", async () => {
    const { dir, input } = staged(OLDER);
    cpSync(FIXTURE, input);
    const before = readFileSync(input, "utf8");
    const out = join(dir, "out");
    const result = await render(input, out);
    const detail = `exit ${result.code}\nstderr: ${result.stderr}`;
    expect(result.code, detail).toBe(0);
    expect(result.stderr).toMatch(/NORMALISED: 1 stored value\(s\)/);
    expect(readFileSync(join(out, "report.html"), "utf8")).toContain("minimist@https://example.com/…/minimist-1.2.5-patched.tgz");
    for (const file of writtenFiles(out)) expect(readFileSync(file, "utf8"), file).not.toContain("forks/minimist");
    expect(existsSync(join(out, "report.pdf"))).toBe(false);
    expect(readFileSync(input, "utf8")).toBe(before);
  });

  it("renders a document whose only copy of a token is the stored range without the token, and refuses one where an older row still holds it", async () => {
    const admitted = staged(ADMITTED_CANARY);
    const refused = staged(REFUSED_CANARY);
    const [ok, no] = await Promise.all([render(admitted.input, join(admitted.dir, "out")), render(refused.input, join(refused.dir, "out"))]);
    expect(ok.code, ok.stderr).toBe(0);
    expect(ok.stderr).toMatch(/NORMALISED: 1 stored value\(s\)/);
    expect(writtenFiles(join(admitted.dir, "out")).length).toBeGreaterThan(0);
    for (const file of writtenFiles(join(admitted.dir, "out"))) expect(readFileSync(file, "utf8").includes(CANARY), file).toBe(false);
    expect(no.code).toBe(1);
    expect(no.stderr).toMatch(/findings\[1\]\.id: still holds a part of findings\[0\]\.dependencyRangeEvidence\.edges\[0\]\.range that the current printer hides; .*run the audit again at that revision/);
    expect(no.stderr).toMatch(/REFUSED: /);
    expect(holdsPiece(`${no.stdout}${no.stderr}`)).toBe(false);
    expect(writtenFiles(join(refused.dir, "out"))).toEqual([]);
  });

  it("runs fix-dry-run on each: the older extract and the canary it admits load, the one it refuses stops, and no output holds the token", async () => {
    const dryRun = (input: string, manifest: string) => run(["--import", "tsx", join(REPO_ROOT, "src/cli/fix-dry-run.ts"), input, manifest]);
    const cases = [staged(OLDER), staged(ADMITTED_CANARY), staged(REFUSED_CANARY)];
    const manifests = cases.map(({ dir }, index) => {
      const manifest = join(dir, "manifest.json");
      writeFileSync(manifest, JSON.stringify({ client: "probe", baselineCommit: OLDER.meta.commit, approvedFindingIds: [[...OLDER.findings], ADMITTED_CANARY.findings, REFUSED_CANARY.findings][index]!.map((f) => f.id), enabledCategories: ["Supply chain"], allowlist: ["package.json"], operator: "probe" }));
      return manifest;
    });
    const [older, admitted, refused] = await Promise.all(cases.map(({ input }, index) => dryRun(input, manifests[index]!)));
    expect(older!.code, older!.stderr).toBe(0);
    expect(older!.stderr).toMatch(/NORMALISED: 1 stored value\(s\)/);
    expect(older!.stdout).toContain("Fix dry-run — probe");
    expect(`${older!.stdout}${older!.stderr}`).not.toContain("forks/minimist");
    expect(admitted!.code, admitted!.stderr).toBe(0);
    expect(admitted!.stdout).toContain("SUP-NON-REGISTRY");
    expect(refused!.code).toBe(1);
    expect(refused!.stderr).toMatch(/is not a valid findings document/);
    for (const result of [admitted!, refused!]) expect(holdsPiece(`${result.stdout}${result.stderr}`)).toBe(false);
  });
});
