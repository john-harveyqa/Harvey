// GitLab #1769. The bola-owner and job-tenant-scope baselines are scored on a scheduled run only (operator
// ruling, option B). Held here:
//   - no ordinary run scores them, and a scheduled run scores exactly them, on every pinned target;
//   - NEGATIVE CONTROL: with either detector's registration or taxonomy mapping gone, the score fails,
//     and restored it passes. Most rows count 0, so this is what makes a 0 evidence of anything;
//   - a target the detector read nothing on keeps its M1-PATHSCOPE-* disclosure row.
// The detectors run through the production registry over a physical tree, not over hand-written findings.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { SCHEDULED_ONLY_MODULES, moduleMatches } from "./corpus-module-classification.js";
import type { ExternalTarget } from "./corpus-records.js";
import { EXTERNAL_CORPUS, isMutationBaseline, isNotRun, scoreExternalBaseline, scoreTargetRun } from "./external-corpus.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";

const BOLA = "M1-bola-owner";
const JOB = "M1-job-tenant-scope";
const scheduledKeys = Object.keys(SCHEDULED_ONLY_MODULES);
const trees: string[] = [];
afterAll(() => trees.forEach((dir) => rmSync(dir, { recursive: true, force: true })));

const PLAIN = { "src/lib/plain.ts": "export const value = 1;\n" };
const UNSAFE = {
  "pages/api/invoice.js": `import { admin } from "../../lib/supabaseAdmin";
import { getServerSession } from "next-auth";
export default async function handler(req, res) {
  const session = await getServerSession(req);
  if (!session) return res.status(401).json({ error: "unauthorized" });
  const { data } = await admin.from("invoices").select("*").eq("tenant_id", req.body.tenantId);
  res.status(200).json({ invoice: data });
}
`,
  "src/inngest/import.ts": `import { admin } from "../lib/supabaseAdmin";
export const run = inngest.createFunction({ id: "import" }, { event: "mail" }, async () => {
  const { data } = await admin.from("messages").select("*");
  return data;
});
`,
};

const relevant = MECHANICAL_DETECTORS.filter((entry) => [...Object.values(SCHEDULED_ONLY_MODULES), "path-scope-disclosure"].includes(entry.id));

function scan(files: Record<string, string>, registry: typeof MECHANICAL_DETECTORS = relevant) {
  const root = mkdtempSync(join(tmpdir(), "harvey-scheduled-baseline-"));
  trees.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  const { findings, records } = runRegisteredMechanicalDetectors(new MechanicalScanContext(root), {}, registry);
  return { findings, detectors: records };
}

const target = (counted: number, total: number, unitsExamined: number): ExternalTarget => ({
  ...EXTERNAL_CORPUS[0]!,
  slug: "fixture",
  modules: Object.fromEntries([...scheduledKeys.map((key) => [key, { counted, total, unitsExamined, note: "fixture" }]), ["M4", { counted: 0, total: 0, note: "fixture" }]]),
});
const score = (pinned: ExternalTarget, run: ReturnType<typeof scan>) =>
  Object.fromEntries(scoreExternalBaseline(pinned, run.findings, { detectors: run.detectors }).map((row) => [row.module, row]));

describe("scheduled-only baselines (GitLab #1769)", () => {
  it("an ordinary run scores every other module and neither of these, on every pinned target", () => {
    for (const pinned of EXTERNAL_CORPUS) {
      const scored = scoreExternalBaseline(pinned, []).map((row) => row.module);
      const others = Object.entries(pinned.modules).filter(([module, row]) => !isNotRun(row) && !isMutationBaseline(row) && !scheduledKeys.includes(module)).map(([module]) => module);
      expect(scored, pinned.slug).toEqual(others);
    }
  });

  it("a scheduled run scores exactly these keys on every pinned target, and an empty scan passes none of them", () => {
    expect(EXTERNAL_CORPUS.length).toBeGreaterThan(10);
    for (const pinned of EXTERNAL_CORPUS) {
      const rows = scoreExternalBaseline(pinned, [], { detectors: [] });
      expect(rows.map((row) => row.module), pinned.slug).toEqual([BOLA, JOB]);
      expect(rows.map((row) => row.pass), pinned.slug).toEqual([false, false]);
    }
  });

  it("every pin a detector read nothing on expects its not-assessed row, and no other pin does", () => {
    let zero = 0;
    for (const pinned of EXTERNAL_CORPUS) {
      for (const key of [BOLA, JOB] as const) {
        const row = pinned.modules[key]!;
        if (isNotRun(row)) throw new Error(`${pinned.slug}:${key} must be measured`);
        // GitLab #3704: job-tenant-scope has a second Info row, for job files outside its path
        // convention, and a pin that expects it says so in its note.
        const outsideRow = key === JOB && row.note.includes("M1-JOBPATH-00") ? 1 : 0;
        expect(row.total - row.counted, `${pinned.slug}:${key}`).toBe((row.unitsExamined === 0 ? 1 : 0) + outsideRow);
        if (row.unitsExamined === 0) {
          zero++;
          expect(row.note).toContain("NOT ASSESSED here, not clean");
        }
      }
    }
    expect(zero).toBeGreaterThan(0);
  });

  it("maps every taxonomy the two detectors register, and no other registered detector's", () => {
    for (const [module, id] of Object.entries(SCHEDULED_ONLY_MODULES)) {
      expect(MECHANICAL_DETECTORS.filter((entry) => entry.id === id)).toHaveLength(1);
      for (const entry of MECHANICAL_DETECTORS) {
        for (const taxonomy of entry.taxonomies) expect(moduleMatches(taxonomy, module), `${module} / ${entry.id}: ${taxonomy}`).toBe(entry.id === id);
      }
    }
  });

  it("NEGATIVE CONTROL: fails when either registration is deleted, and passes restored", () => {
    const pinned = target(1, 1, 1);
    expect(score(pinned, scan(UNSAFE))).toMatchObject({ [BOLA]: { pass: true, actual: 1 }, [JOB]: { pass: true, actual: 1 } });
    for (const [module, id] of Object.entries(SCHEDULED_ONLY_MODULES)) {
      const rows = score(pinned, scan(UNSAFE, relevant.filter((entry) => entry.id !== id)));
      expect(rows[module]).toMatchObject({ pass: false, actual: 0 });
      expect(rows[module]!.detail).toContain(`${id} left no execution record`);
      expect(Object.values(rows).filter((row) => row.pass)).toHaveLength(1);
    }
    expect(Object.values(score(pinned, scan(UNSAFE))).every((row) => row.pass)).toBe(true);
  });

  it("NEGATIVE CONTROL: a deleted registration fails a pin whose expected count is 0", () => {
    const zero = target(0, 1, 0);
    expect(Object.values(score(zero, scan(PLAIN))).map((row) => row.pass)).toEqual([true, true]);
    for (const [module, id] of Object.entries(SCHEDULED_ONLY_MODULES)) {
      const row = score(zero, scan(PLAIN, relevant.filter((entry) => entry.id !== id)))[module]!;
      expect(row).toMatchObject({ pass: false, drift: 0 });
      expect(row.detail).toContain(`${id} left no execution record`);
    }
  });

  it("NEGATIVE CONTROL: fails when a finding's taxonomy no longer maps to its key", () => {
    const run = scan(UNSAFE);
    const renamed = run.findings.map((finding) => ({ ...finding, taxonomy: `${finding.taxonomy} (renamed)` }));
    expect(Object.values(score(target(1, 1, 1), { ...run, findings: renamed })).map((row) => row.pass)).toEqual([false, false]);
  });

  it("fails when the not-assessed disclosure is lost, or the detector reads another number of files", () => {
    const silent = score(target(0, 1, 0), scan(PLAIN, relevant.filter((entry) => entry.id !== "path-scope-disclosure")));
    for (const row of Object.values(silent)) expect(row).toMatchObject({ pass: false, detail: expect.stringContaining("0 coverage row(s), expected 1") });
    const moved = score(target(1, 1, 2), scan(UNSAFE));
    for (const row of Object.values(moved)) expect(row).toMatchObject({ pass: false, detail: expect.stringContaining("read 1 file(s), expected 2") });
  });

  // GitLab #3704: a pin with job files both inside and outside the path convention. The outside
  // file is an Info row of this key and is not an examined unit.
  it("scores the outside-file row of a pin with job files inside and outside the convention", () => {
    const mixed = {
      ...UNSAFE,
      "src/tasks/sync.ts": 'import { Queue } from "bullmq";\nexport const queue = new Queue("sync");\n',
    };
    const job = (pinned: ExternalTarget, files: Record<string, string>) => score(pinned, scan(files))[JOB]!;
    const withRow: ExternalTarget = { ...target(1, 1, 1), modules: { ...target(1, 1, 1).modules, [JOB]: { counted: 1, total: 2, unitsExamined: 1, note: "fixture" } } };
    expect(job(withRow, mixed)).toMatchObject({ pass: true, actual: 1 });
    expect(job(target(1, 1, 1), mixed)).toMatchObject({ pass: false, detail: expect.stringContaining("1 coverage row(s), expected 0") });
    expect(job(withRow, UNSAFE)).toMatchObject({ pass: false, detail: expect.stringContaining("0 coverage row(s), expected 1") });
  });

  it("fails when the detector stopped part way and judged none of its files", () => {
    const run = scan(PLAIN);
    const stopped = run.detectors.map((record) => ({ ...record, status: "not-assessed" as const }));
    for (const row of Object.values(score(target(0, 1, 0), { ...run, detectors: stopped }))) expect(row).toMatchObject({ pass: false, detail: expect.stringContaining("did not finish") });
  });
});

// GitLab #3705: the tests above call the scorer; these hold the corpus-drift command's use of it. The command clones a
// pin and runs every scanner before it scores, so it is not started here: its one scoring call (scoreTargetRun) is run
// on a made-up target and a tree this file writes, and the command's own lines that make and use that call are read
// from its source, comments removed.
describe("corpus-drift --scheduled adds the scheduled-only rows to the scorecard (GitLab #3705)", () => {
  const pinned = target(1, 1, 1);
  const sourceTier = [{ ...scan(UNSAFE).findings[0]!, taxonomy: "M4 — fixture" }];

  it("without the mechanical scan it scores the other modules only, and prints no scheduled line", () => {
    const run = scoreTargetRun(pinned, sourceTier, scoreExternalBaseline(pinned, sourceTier));
    expect(run.scored.map((row) => row.module)).toEqual(["M4"]);
    expect(run.findings).toEqual(sourceTier);
    expect(run.scheduledLine).toBeUndefined();
  });

  it("with the scheduled run's mechanical scan it adds both keys' rows and findings, and the line names each key and its result", () => {
    const mechanical = scan(UNSAFE);
    const run = scoreTargetRun(pinned, sourceTier, scoreExternalBaseline(pinned, sourceTier), mechanical);
    expect(run.scored.map((row) => [row.module, row.pass, row.actual])).toEqual([["M4", false, 1], [BOLA, true, 1], [JOB, true, 1]]);
    expect(run.findings.slice(0, sourceTier.length)).toEqual(sourceTier);
    for (const key of [BOLA, JOB]) expect(run.findings.slice(sourceTier.length).filter((finding) => moduleMatches(finding.taxonomy, key)), key).toHaveLength(1);
    expect(run.findings).toHaveLength(sourceTier.length + 2);
    expect(run.scheduledLine).toBe(`  fixture: SCORED scheduled-only baselines (GitLab #1769): ${BOLA} pass, ${JOB} pass`);
  });

  it("the line says FAIL for a key that drifted, and NOT SCORED for a key the target has no measured baseline for", () => {
    expect(scoreTargetRun(target(0, 0, 1), [], [], scan(UNSAFE)).scheduledLine).toContain(`${BOLA} FAIL, ${JOB} FAIL`);
    const unmeasured = { ...pinned, modules: { ...pinned.modules, [JOB]: { reason: "fixture: not measured", falsifier: "exit 1" } } };
    const run = scoreTargetRun(unmeasured, [], scoreExternalBaseline(unmeasured, []), scan(UNSAFE));
    expect(run.scored.map((row) => row.module)).toEqual(["M4", BOLA]);
    expect(run.scheduledLine).toContain(`${BOLA} pass, ${JOB} NOT SCORED (no measured baseline on this target)`);
  });

  it("the command makes that one call with the mechanical scan only under --scheduled, scores every row it returns, and prints the line", () => {
    const source = readFileSync(new URL("../cli/corpus-drift.ts", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
    const calls = [...source.matchAll(/\b(?:scoreTargetRun|scoreExternalBaseline)\(([^;]*)\);/g)].map((match) => match[0]);
    expect(calls).toEqual(["scoreTargetRun(target, findings, scoreExternalBaseline(target, findings), scheduled ? mechanicalRun! : undefined);"]);
    expect(source).toContain('const scheduled = args.includes("--scheduled");');
    expect(source).toContain("const { scored, findings: kept, scheduledLine } = scoreTargetRun(");
    expect(source).toContain("findingsBySlug[target.slug] = kept;");
    expect(source).toContain("if (scheduledLine) console.error(scheduledLine);");
    expect(source).toMatch(/for \(const row of scored\) \{\s*rows\.push\(\{ slug: row\.slug, check: `\$\{row\.module\} baseline`, pass: row\.pass/);
  });
});
