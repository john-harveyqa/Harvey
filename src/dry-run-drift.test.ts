import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import { setImmediate } from "node:timers/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildDryRunFamily, DETERMINISTIC_DRY_RUN_FILES, publishDryRunFamily } from "./dry-run-artifacts.js";
import { classifyDryRunChanges, compareDryRunFamilies } from "./dry-run-drift.js";
import type { Finding } from "./findings.js";
import { REGISTRY_PACKS, registryPackIdentity } from "./scan/semgrep.js";

const ROOT = resolve(import.meta.dirname, "..");
const temporary: string[] = [];
const execFileAsync = promisify(execFile);
afterEach(async () => {
  for (const path of temporary.splice(0)) rmSync(path, { recursive: true, force: true });
  await setImmediate();
});

describe("dry-run PR relevance", () => {
  it("discovers the real entrypoint's transitive imports, including the historically omitted producers", () => {
    // ONE walk of the real producer graph (#1497): this test used to repeat it once per path, seven
    // walks in all, and timed out at 30 s on the CI runner. `matches` is the production filter over
    // the discovered closure, so listing all six paths in one call still checks each one.
    const producers = ["tools/pii-classify.mjs", "src/definer-classifier.ts", "src/grant-classifier.ts", "src/migration-sql-parse.ts", "src/cwe-map.ts", "src/dry-run-artifacts.ts"];
    const decision = classifyDryRunChanges(ROOT, producers);
    expect(decision).toMatchObject({ relevant: true, reason: "producer-dependency", matches: producers });
    expect(decision.unresolved.some((edge) => edge.includes("runtime inputs") || edge.includes("computed"))).toBe(true);
  });

  // Split in two (#1536): each call walks the real producer graph, so one test holding both took 16 s
  // at 3.4x load; each walk is now its own test and its own timeout budget.
  it("selects literal data inputs", () => {
    expect(classifyDryRunChanges(ROOT, ["src/scan/rules/semgrep/auth.yml"])).toMatchObject({ relevant: true, reason: "producer-data" });
  });

  it("fails closed on unknown paths", () => {
    expect(classifyDryRunChanges(ROOT, ["new-producer-shape.bin"])).toMatchObject({ relevant: true, reason: "unknown" });
  });

  it("selects regeneration when the discovered producer graph has an unresolved edge", () => {
    const repo = mkdtempSync(join(tmpdir(), "dry-run-unresolved-"));
    temporary.push(repo);
    mkdirSync(join(repo, "src/cli"), { recursive: true });
    writeFileSync(join(repo, "src/cli/dry-run.ts"), 'import "../missing-producer.js";\n');
    const result = classifyDryRunChanges(repo, ["docs/runbooks/example.md"]);
    expect(result).toMatchObject({ relevant: true, reason: "unknown" });
    expect(result.unresolved).toEqual(["src/cli/dry-run.ts -> ../missing-producer.js"]);
  });

  it("preserves a proved unrelated documentation no-op", () => {
    expect(selectorDecision("export {};\n", "docs/input.md")).toMatchObject({ relevant: false, reason: "proved-unrelated-docs" });
  });

  it.each([
    'import { readFileSync } from "node:fs"; console.log(readFileSync("docs/input.md", "utf8"));',
    'import { readFileSync } from "node:fs"; console.log(readFileSync("tools/input-link.md", "utf8"));',
    'import { readFileSync as read } from "node:fs"; const input = "docs/input.md"; console.log(read(input, "utf8"));',
    'import { readFileSync } from "node:fs"; const read = readFileSync; console.log(read("docs/input.md", "utf8"));',
    'import * as fs from "node:fs"; const read = fs.readFileSync.bind(fs); console.log(read("docs/input.md", "utf8"));',
    'const fs = await import("node:fs"); const method = "readFileSync"; console.log(fs[method]("docs/input.md", "utf8"));',
    'const module = process.env.PRODUCER; await import(module);',
    'import { execFileSync as launch } from "node:child_process"; console.log(launch(process.execPath, ["tools/producer.mjs"], { encoding: "utf8" }));',
  ])("executes the shipping selector for data input %s", async (source) => {
    const result = await runShippingFilter(source, "docs/input.md");
    expect(result.before.trim(), source).toBe("before");
    expect(result.after.trim(), source).toBe("after");
    expect(result.decision.relevant, source).toBe(true);
  });

  it("does not certify operating docs when the current producer has unresolved runtime inputs", () => {
    const decision = classifyDryRunChanges(ROOT, ["docs/runbooks/example.md"]);
    expect(decision).toMatchObject({ relevant: true, reason: "unknown" });
    expect(decision.unresolved.length).toBeGreaterThan(0);
  });

  it("tracks a literal directory read across a newly added documentation member", async () => {
    const result = await runShippingFilter('import { readdirSync } from "node:fs"; console.log(readdirSync("docs").sort().join(","));', "docs/new.md");
    expect(result.before.trim()).toBe("input.md");
    expect(result.after.trim()).toBe("input.md,new.md");
    expect(result.decision.relevant).toBe(true);
  });

  it.each(["statSync", "lstatSync"])("regenerates for filesystem metadata from %s", async (api) => {
    const result = await runShippingFilter(`import { ${api} as inspect } from "node:fs"; console.log(inspect("docs/input.md").size);`, "docs/input.md");
    expect(result.before.trim()).toBe("7");
    expect(result.after.trim()).toBe("6");
    expect(result.decision.relevant, api).toBe(true);
  });

  it.each([
    'import { existsSync as present } from "node:fs"; console.log(present("docs/new.md"));',
    'import * as fs from "node:fs"; console.log(fs.existsSync("docs/new.md"));',
    'import * as fs from "node:fs"; console.log(fs["existsSync"]("docs/new.md"));',
  ])("regenerates for filesystem existence input %s", async (source) => {
    const result = await runShippingFilter(source, "docs/new.md");
    expect(result.before.trim()).toBe("false");
    expect(result.after.trim()).toBe("true");
    expect(result.decision.relevant).toBe(true);
  });

  it("selects regeneration for known producer and unknown-path changes", () => {
    expect(selectorDecision('import "../producer.ts";', "src/producer.ts")).toMatchObject({ relevant: true, reason: "producer-dependency" });
    expect(selectorDecision("export {};", "unclassified.bin")).toMatchObject({ relevant: true, reason: "unknown" });
  });

  // The ONE end-to-end case (#1536): the shipping CLI, a real git diff between two commits, and the
  // tsx loader. Every selector decision above is the same function in-process, so spawning a child
  // per case only re-measured process startup under load.
  it("runs the shipping CLI over a real git diff for a docs no-op and a producer change", async () => {
    let workerYielded = false;
    const heartbeat = setImmediate().then(() => { workerYielded = true; });
    const repo = fixtureRepo("export {};\n");
    const git = async (args: string[]): Promise<string> => (await execFileAsync("git", args, { cwd: repo, encoding: "utf8" })).stdout.trim();
    const identity = ["-c", "user.email=fixture@example.test", "-c", "user.name=Fixture"];
    for (const args of [["init", "-q"], ["add", "."], [...identity, "commit", "-qm", "base"]]) await git(args);
    const commit = async (changed: string): Promise<{ base: string; head: string }> => {
      const base = await git(["rev-parse", "HEAD"]);
      applyChange(repo, changed);
      await git(["add", "."]); await git([...identity, "commit", "-qm", `change ${changed}`]);
      return { base, head: await git(["rev-parse", "HEAD"]) };
    };
    const loader = join(ROOT, "node_modules/tsx/dist/loader.mjs");
    // #1480: the selector is the shipping CLI's `relevance` command, run as the GitHub dry-run-drift
    // workflow's filter step ran it (`--base <PR base> --head HEAD`); that workflow went with the
    // GitHub tree. With no GITHUB_OUTPUT the CLI prints its `key=value` outputs on stdout.
    const env = { ...process.env };
    delete env.GITHUB_OUTPUT;
    const relevance = async (range: { base: string; head: string }): Promise<string> => (await execFileAsync(process.execPath, ["--import", loader, join(ROOT, "src/cli/dry-run-drift.ts"), "relevance", "--base", range.base, "--head", range.head], { cwd: repo, encoding: "utf8", env })).stdout;
    const docs = await relevance(await commit("docs/input.md"));
    expect(workerYielded, "shipping child execution must service the worker event loop").toBe(true);
    await heartbeat;
    expect(docs).toContain("relevant=false\n");
    expect(docs).toContain("reason=proved-unrelated-docs\n");
    expect(await relevance(await commit("src/producer.ts"))).toContain("relevant=true\n");
  });
});

function fixtureRepo(source: string): string {
  const repo = mkdtempSync(join(tmpdir(), "dry-run-shipping-filter-"));
  temporary.push(repo);
  for (const directory of ["src/cli", "tools", "docs"]) mkdirSync(join(repo, directory), { recursive: true });
  writeFileSync(join(repo, "package.json"), '{"type":"module"}');
  writeFileSync(join(repo, "src/cli/dry-run.ts"), source);
  writeFileSync(join(repo, "src/producer.ts"), "export {};\n");
  writeFileSync(join(repo, "tools/producer.mjs"), 'import { readFileSync } from "node:fs"; console.log(readFileSync("docs/input.md", "utf8"));');
  writeFileSync(join(repo, "docs/input.md"), "before\n");
  symlinkSync("../docs/input.md", join(repo, "tools/input-link.md"));
  writeFileSync(join(repo, "unclassified.bin"), "before\n");
  return repo;
}

function applyChange(repo: string, changed: string): void {
  writeFileSync(join(repo, changed), changed.endsWith(".ts") ? "export const changed = true;\n" : "after\n");
}

/** The shipping selector's own function over a fixture tree: no git and no child, the CLI is a thin wrapper over it. */
function selectorDecision(source: string, changed: string): ReturnType<typeof classifyDryRunChanges> {
  return classifyDryRunChanges(fixtureRepo(source), [changed]);
}

/**
 * Runs the fixture producer before and after the change, then asks the selector about it. The
 * producer is executed by Node's native TypeScript stripping (engines >=24), not the tsx loader, so
 * each execution is one cheap child; the tsx path is exercised once, by the end-to-end test.
 */
async function runShippingFilter(source: string, changed: string): Promise<{ decision: ReturnType<typeof classifyDryRunChanges>; before: string; after: string }> {
  const repo = fixtureRepo(source);
  const producer = async (): Promise<string> => (await execFileAsync(process.execPath, [join(repo, "src/cli/dry-run.ts")], {
    cwd: repo, encoding: "utf8", env: { ...process.env, PRODUCER: join(repo, "tools/producer.mjs") },
  })).stdout;
  const before = await producer();
  applyChange(repo, changed);
  const after = await producer();
  return { decision: classifyDryRunChanges(repo, [changed]), before, after };
}

function family(dir: string, id = "F-1"): void {
  const findings: Finding[] = [{ id, title: "finding", severity: "Low", confidence: "Confirmed", category: "test", taxonomy: "M1-TEST", location: "a.ts:1", evidence: "e", status: "Open", impact: "impact", fix: "f", value: 3, ease: 3, safety: 3 }];
  const registryBody = "rules:\n  - id: fixture-rule\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n";
  const registryIdentity = registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body: registryBody })));
  const semgrepRegistry = { schema: 1 as const, identity: registryIdentity, receipt: { schema: 1 as const, aggregateSha256: registryIdentity, files: REGISTRY_PACKS.map((pack, ordinal) => ({ ordinal, name: `${ordinal}-${pack.replaceAll("/", "-")}.yml`, bytes: Buffer.byteLength(registryBody), sha256: createHash("sha256").update(registryBody).digest("hex"), bodyBase64: Buffer.from(registryBody).toString("base64") })) } };
  publishDryRunFamily(dir, buildDryRunFamily(findings, { public: ["email"] }, { target: "targets/calibration", targetTree: "a".repeat(40), semgrepRegistry }), [{ phase: "test", ms: Math.random() }]);
}

describe("complete deterministic dry-run family comparison", () => {
  it("derives membership from the owning contract and excludes timing observations", () => {
    const left = mkdtempSync(join(tmpdir(), "dry-run-left-"));
    const right = mkdtempSync(join(tmpdir(), "dry-run-right-"));
    temporary.push(left, right);
    family(left); family(right);
    const result = compareDryRunFamilies(left, right);
    expect(result.ok).toBe(true);
    expect(result.members).toBe(DETERMINISTIC_DRY_RUN_FILES);
    expect(result.members).not.toContain("timing.json");
    expect(readFileSync(join(left, "timing.json"), "utf8")).not.toBe(readFileSync(join(right, "timing.json"), "utf8"));
  });

  // GitLab #1223: the failure the operator reads in heavy:dry-run-drift's log is this CLI's stderr.
  // It must name the owning regeneration command and EVERY family member, or a two-file commit
  // follows and the family guard rejects it.
  it("tells the operator to regenerate and commit the complete family when the shipping compare fails", async () => {
    const committed = mkdtempSync(join(tmpdir(), "dry-run-cli-committed-"));
    const fresh = mkdtempSync(join(tmpdir(), "dry-run-cli-fresh-"));
    temporary.push(committed, fresh);
    family(committed); family(fresh, "F-2");
    const loader = join(ROOT, "node_modules/tsx/dist/loader.mjs");
    const failure = await execFileAsync(process.execPath, ["--import", loader, join(ROOT, "src/cli/dry-run-drift.ts"), "compare", "--committed", committed, "--fresh", fresh], { cwd: ROOT, encoding: "utf8" })
      .then(() => null, (error: { code?: number; stderr?: string }) => error);
    expect(failure?.code).toBe(1);
    expect(failure?.stderr).toContain("Dry-run family drift:");
    expect(failure?.stderr).toContain("`tools/harvey-tsx src/cli/dry-run.ts --target targets/calibration --out dry-run`");
    for (const member of DETERMINISTIC_DRY_RUN_FILES) expect(failure?.stderr).toContain(`dry-run/${member}`);
    expect(failure?.stderr).toContain("timing.json remains untracked");
  });

  it("fails on derived-only drift even when raw findings and PII are unchanged", () => {
    const committed = mkdtempSync(join(tmpdir(), "dry-run-committed-"));
    const fresh = mkdtempSync(join(tmpdir(), "dry-run-fresh-"));
    temporary.push(committed, fresh);
    family(committed); family(fresh);
    const reportPath = join(fresh, "findings-report.json");
    const report = JSON.parse(readFileSync(reportPath, "utf8")) as { findings: unknown[] };
    report.findings = [];
    writeFileSync(reportPath, JSON.stringify(report));
    const result = compareDryRunFamilies(committed, fresh);
    expect(result.ok).toBe(false);
    expect(result.differences.join("\n")).toContain("fresh family violates its semantic/provenance contract");
    expect(result.differences).toContain("findings-report.json differs");
  });
});
