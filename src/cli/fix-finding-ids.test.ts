// GitLab #3915 and #3916: a finding id can be built from a client's file and object names. The fix tier names files
// after it and several CLIs print it, so each is driven here as a real child process over an id that holds a path,
// a line break and terminal controls.

import { describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import type { Finding } from "../findings.js";
import { readEntriesLstatSafe } from "../fs-walk.js";
import { fixArtifactStem } from "../fix/interactive.js";
import { fixBranch } from "../fix/result.js";
import { capturePatch, disposeCorpus, materialize, readCalibration, type MaterializedCorpus } from "../fix/materialize-calibration.js";

const execFileAsync = promisify(execFile);
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const M5_FILE = "app/api/ar-cors-reflected-safe/route.ts";

// What a terminal must never receive, and the one line the id is shown as.
const ID = "BAD\nGREEN\x1b[2K\x9b";
const SHOWN = "BAD GREEN ";

// A green ingest makes the fix commit, which needs an operator's git identity; a CI runner has none configured.
const IDENTITY = { GIT_AUTHOR_NAME: "Operator", GIT_AUTHOR_EMAIL: "operator@example.invalid", GIT_COMMITTER_NAME: "Operator", GIT_COMMITTER_EMAIL: "operator@example.invalid" };

async function cli(script: string, args: string[]): Promise<{ code: number; out: string }> {
  try {
    const { stdout, stderr } = await execFileAsync("node_modules/.bin/tsx", [script, ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, ...IDENTITY } });
    return { code: 0, out: `${stdout}${stderr}` };
  } catch (e) {
    const err = e as { code: number; stdout: string; stderr: string };
    return { code: err.code, out: `${err.stdout}${err.stderr}` };
  }
}

const namesIn = (dir: string): string[] => readEntriesLstatSafe(dir).map((entry) => entry.name).sort();

function expectClean(out: string): void {
  expect(out).not.toContain("\x1b");
  expect(out).not.toContain("\x9b");
  expect(out).not.toMatch(/^\s*GREEN\x20*(\[|$)/m);
  expect(out).not.toContain("BAD\n");
}

const finding = (id: string, file: string, extra: Partial<Finding> = {}): Finding => ({
  id, title: "Unused\nparameter\x1b[2K", severity: "Low", confidence: "Confirmed", category: "Maintainability",
  taxonomy: "M5 — Unused parameter", location: `${file}:1`, status: "Open",
  evidence: "e", impact: "i", fix: "f", value: 3, ease: 5, safety: 5, ...extra,
});

const clientRepo = (files: Record<string, string>): MaterializedCorpus =>
  materialize({
    ...files,
    "package.json": `${JSON.stringify({ name: "client", private: true, scripts: { test: "node client-test.js" } }, null, 2)}\n`,
    "client-test.js": "console.log('client suite ok');\n",
  });

function engagement(corpus: MaterializedCorpus, findings: Finding[], extraApproved: string[] = [], name = ".harvey"): { dir: string; doc: string; manifest: string; out: string } {
  const dir = join(corpus.dir, name);
  mkdirSync(dir, { recursive: true });
  const doc = join(dir, "findings.json");
  const manifest = join(dir, "manifest.json");
  writeFileSync(doc, JSON.stringify({
    meta: {
      client: "cal", subtitle: "s", date: "2026-07-28", commit: corpus.commit, auditor: "a",
      confidential: false, overallHealth: 7, tenantIsolation: "n/a", authModel: "n/a",
      headline: "n/a", scope: "n/a", methodology: "n/a", outOfScope: "n/a",
    },
    findings,
  }));
  writeFileSync(manifest, JSON.stringify({
    client: "cal", baselineCommit: corpus.commit, approvedFindingIds: [...new Set(findings.map((f) => f.id)), ...extraApproved],
    enabledCategories: ["Maintainability"], allowlist: ["app/**"], operator: "t",
  }));
  return { dir, doc, manifest, out: join(dir, "out") };
}

const patch = (name: string, also?: string) =>
  [name, ...(also === undefined ? [] : [also])]
    .flatMap((n) => [`--- a/app/${n}.ts`, `+++ b/app/${n}.ts`, "@@ -1 +1 @@", `-const ${n} = 0;`, `+const ${n} = 1;`])
    .join("\n") + "\n";

const AWKWARD = ["M4-src/a.ts", "a/../../escaped", "CTL\n\x1b[2K\x9b"];

describe("fix tier file names (GitLab #3915)", () => {
  it("fix-execute writes every diff inside --out for ids holding a slash, ../ and controls", async () => {
    const names = ["a", "b", "c"];
    const c = clientRepo(Object.fromEntries(names.map((n) => [`app/${n}.ts`, `const ${n} = 0;\n`])));
    try {
      const e = engagement(c, AWKWARD.map((id, i) => finding(id, `app/${names[i]}.ts`, { suggestedFix: { diff: patch(names[i]!), verified: false } })));
      const r = await cli("src/cli/fix-execute.ts", [e.doc, e.manifest, "--target", c.dir, "--out", e.out]);
      expect(r.out).toContain("Handoff: ");
      expect(namesIn(e.out)).toEqual([...AWKWARD.map((id) => `${fixArtifactStem(id)}.diff`), "fix-execution.json", "fix-handoff.json"].sort());
      expect(namesIn(e.dir)).toEqual(["findings.json", "manifest.json", "out"]);
    } finally {
      disposeCorpus(c);
    }
  });

  // GitLab #3923: the last four are ids git refuses as a branch name under the old `harvey/fix/<id>`: a line break, a tab,
  // an escape, a C1 control, a space, a colon, a parent-folder step, a bracketed route folder and a dot folder.
  it("fix-interactive writes the prompt, the ingest record and the findings document inside --out for awkward ids", async () => {
    const source = readCalibration(M5_FILE);
    const c = clientRepo({ [M5_FILE]: source });
    try {
      const diff = join(c.dir, "good.diff");
      writeFileSync(diff, capturePatch(c, M5_FILE, source.replace("export async function GET(request: Request) {", "export async function GET() {")));
      const ids = ["a/../../escaped", "BAD/GREEN\x9b", ID, "M4-app/[id]: a\tb/.hidden"];
      const e = engagement(c, ids.map((id) => finding(id, M5_FILE, { location: `${M5_FILE}:8` })));
      const written: string[] = [];
      for (const [i, id] of ids.entries()) {
        const emitted = await cli("src/cli/fix-interactive.ts", [e.doc, e.manifest, "--target", c.dir, "--finding", id, "--interactive", "--out", e.out]);
        expect(emitted.code, emitted.out).toBe(0);
        const prompt = join(e.out, `${fixArtifactStem(id)}.fix-prompt.md`);
        expect(emitted.out).toContain(`Written: ${prompt}\n`);
        expect(readFileSync(prompt, "utf8")).toContain("- **title**: Unused parameter\n");

        const document = join(e.out, `findings-${i}.json`);
        const green = await cli("src/cli/fix-interactive.ts", [e.doc, e.manifest, "--target", c.dir, "--finding", id, "--apply-diff", diff, "--out", e.out, "--findings-out", document, "--paid"]);
        expect(green.code, green.out).toBe(0);
        expect(green.out).toContain(`branch: ${fixBranch(id)}\n`);
        expectClean(green.out);
        const record = JSON.parse(readFileSync(join(e.out, `${fixArtifactStem(id)}.fix-ingest.json`), "utf8")) as { findingId: string; branch: string };
        expect(record).toMatchObject({ findingId: id, branch: fixBranch(id) });
        const out = JSON.parse(readFileSync(document, "utf8")) as { findings: Finding[] };
        expect(out.findings.filter((f) => f.suggestedFix !== undefined).map((f) => f.id)).toEqual([id]);
        written.push(`${fixArtifactStem(id)}.fix-prompt.md`, `${fixArtifactStem(id)}.fix-ingest.json`, `findings-${i}.json`);
      }
      expect(namesIn(e.out)).toEqual(written.sort());
      expect(namesIn(e.dir)).toEqual(["findings.json", "manifest.json", "out"]);
    } finally {
      disposeCorpus(c);
    }
  }, 240_000);
});

describe("fix tier and validation CLIs print a finding id on one line without controls (GitLab #3916)", () => {
  it("fix-dry-run: the listing and the unknown approved ids", async () => {
    const c = clientRepo({ "app/a.ts": "const a = 0;\n" });
    try {
      const e = engagement(c, [finding(ID, "app/a.ts")], [`ABSENT-${ID}`]);
      const r = await cli("src/cli/fix-dry-run.ts", [e.doc, e.manifest]);
      expect(r.code, r.out).toBe(0);
      expect(r.out).toMatch(new RegExp(`  ${SHOWN}  \\[\\w+\\]  Low/Maintainability  — Unused parameter`));
      expect(r.out).toContain(`absent from findings doc: ABSENT-${SHOWN}`);
      expectClean(r.out);
    } finally {
      disposeCorpus(c);
    }
  });

  it("fix-plan and fix-verify: their result rows", async () => {
    const c = clientRepo({ "app/a.ts": "const a = 0;\n" });
    try {
      const e = engagement(c, [finding(ID, "app/a.ts")]);
      const plan = await cli("src/cli/fix-plan.ts", [e.doc, e.manifest, "--target", c.dir, "--out", e.out]);
      expect(plan.code, plan.out).toBe(0);
      expect(plan.out).toContain(` ${SHOWN}  [`);
      expectClean(plan.out);
      const verify = await cli("src/cli/fix-verify.ts", [e.doc, "--target", c.dir, "--out", join(e.dir, "verify.json")]);
      expect(verify.out).toContain(` ${SHOWN}  [`);
      expectClean(verify.out);
    } finally {
      disposeCorpus(c);
    }
  });

  it("fix-execute: result rows, awaiting implementer, late conflicts and merge order", async () => {
    const c = clientRepo(Object.fromEntries(["a", "b", "d"].map((n) => [`app/${n}.ts`, `const ${n} = 0;\n`])));
    try {
      const e = engagement(c, [
        finding(`ONE-${ID}`, "app/a.ts", { suggestedFix: { diff: patch("a"), verified: false } }),
        finding(`TWO-${ID}`, "app/b.ts", { suggestedFix: { diff: patch("b", "a"), verified: false } }),
        finding(`WAIT-${ID}`, "app/d.ts"),
      ]);
      const r = await cli("src/cli/fix-execute.ts", [e.doc, e.manifest, "--target", c.dir, "--out", e.out]);
      expect(r.code, r.out).toBe(0);
      expect(r.out).toContain(`✓ ONE-${SHOWN}  [verified-inert]`);
      expect(r.out).toContain(`no suggestedFix.diff supplied: WAIT-${SHOWN}\n`);
      expect(r.out).toContain("late conflict: ");
      expect(r.out).toContain("Recommended merge order: ");
      expectClean(r.out);
    } finally {
      disposeCorpus(c);
    }
  });

  it("every command that refuses a document with a duplicated id", async () => {
    const c = clientRepo({ "app/a.ts": "const a = 0;\n" });
    try {
      const e = engagement(c, [finding(ID, "app/a.ts"), finding(ID, "app/a.ts")]);
      const runs: [string, string[]][] = [
        ["src/cli/fix-dry-run.ts", [e.doc, e.manifest]],
        ["src/cli/fix-plan.ts", [e.doc, e.manifest, "--target", c.dir, "--out", e.out]],
        ["src/cli/fix-execute.ts", [e.doc, e.manifest, "--target", c.dir, "--out", e.out]],
        ["src/cli/fix-verify.ts", [e.doc, "--target", c.dir, "--out", join(e.dir, "verify.json")]],
        ["src/cli/validate-findings.ts", [e.doc]],
        ["src/cli/corpus-aggregate.ts", [e.doc]],
        ["src/cli/residual-scope.ts", ["--target", c.dir, "--revision", c.commit, "--out", join(e.dir, "scope.json"), "--findings", e.doc]],
        ["report-template/render.mjs", [e.doc, join(e.dir, "render"), "--html-only"]],
        ["src/cli/investor-summary.ts", [e.doc, join(e.dir, "summary"), "--connected", "--dynamic", "--html-only"]],
      ];
      const results = await Promise.all(runs.map(async ([script, args]) => ({ script, ...(await cli(script, args)) })));
      for (const r of results) {
        expect(r.code, `${r.script}: ${r.out}`).toBe(1);
        expect(r.out, r.script).toContain(`duplicate id "${SHOWN}"`);
        expectClean(r.out);
      }
    } finally {
      disposeCorpus(c);
    }
  });
});
