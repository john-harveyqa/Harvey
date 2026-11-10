// Shared inputs for the journey-grade tests (GitLab #1160). Every artifact here starts from the
// production seams: real discovery over a materialized Harvey-owned fixture and the real runner in
// its plan-only mode, which starts no target process. `withVerdicts` then rewrites named test rows
// to an executed state and recomputes the artifact's own arithmetic, so a status mapping can be
// driven row by row; journey-grade.e2e.test.ts covers the same mappings from a run that executed.
import { cpSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readEntriesSafe } from "../fs-walk.js";
import { discoverJourneyInventory } from "../journey-discovery.js";
import type { JourneyGradeV1 } from "../journey-grade-schema.js";
import { gradeJourneys } from "../journey-grade.js";
import { executeJourneyRun } from "../journey-run.js";
import { emptyEvidence, emptyHealthCounts, validateJourneyRunArtifactV1, type JourneyHealthEvidence, type JourneyHealthState, type JourneyRunArtifactV1, type JourneyRunReason } from "../journey-run-schema.js";
import { serializeJourneyInventoryV1, type JourneyInventoryV1 } from "../journey-schema.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FIXTURES = join(REPO_ROOT, "src", "__fixtures__", "journey-run");
const temporary: string[] = [];

export function removeJourneyScratch(): void {
  for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true });
}

export function journeyScratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-grade-${prefix}-`));
  temporary.push(dir);
  return dir;
}

/** Copy a fixture and restore its real file names; the tree keeps `.txt` suffixes so this repo's own tooling ignores it. */
export function materializeJourneyFixture(fixture: string): string {
  const dir = journeyScratch(fixture);
  cpSync(join(FIXTURES, fixture), dir, { recursive: true });
  const walk = (directory: string): void => {
    for (const entry of readEntriesSafe(directory).entries) {
      if (entry.isDirectory) walk(entry.path);
      else if (entry.name.endsWith(".txt")) renameSync(entry.path, entry.path.slice(0, -4));
    }
  };
  walk(dir);
  return dir;
}

export interface JourneyRunFixture {
  target: string;
  runDir: string;
  inventory: JourneyInventoryV1;
  inventoryText: string;
  run: JourneyRunArtifactV1;
  runText: string;
}

/** Real discovery plus the real runner with no authorization: every suite is planned and none is started. */
export async function planOnlyJourneyRun(target: string): Promise<JourneyRunFixture> {
  const inventory = discoverJourneyInventory(target);
  const inventoryText = serializeJourneyInventoryV1(inventory);
  const runDir = journeyScratch("run");
  const { artifact } = await executeJourneyRun({ inventory, inventoryText, root: target, outDir: runDir, authorization: { status: "absent" }, environment: {}, repeatEach: 1, timeoutMs: 5_000 });
  return { target, runDir, inventory, inventoryText, run: artifact, runText: `${JSON.stringify(artifact, null, 2)}\n` };
}

/**
 * What M8's journey tier reads on a target with no end-to-end suite: real discovery, the real
 * plan-only runner and the real grader over an empty package. It is the tier's "clean run", a
 * complete answer that adds nothing to M8's verdict, for probe doubles whose subject is another tier.
 */
export async function noSuiteJourneyGrade(): Promise<JourneyGradeV1> {
  const target = journeyScratch("no-suite");
  writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "no-e2e", private: true })}\n`);
  const run = await planOnlyJourneyRun(target);
  return gradeJourneys({ inventoryText: run.inventoryText, runText: run.runText });
}

export interface Verdict { health: JourneyHealthState; evidence?: Partial<JourneyHealthEvidence>; reason?: JourneyRunReason }

/**
 * Rewrite the named test rows to the given run state and recompute the summary and conservation
 * blocks, then hold the result to the runner's own validator so the rewritten artifact is one the
 * grader would accept from a real run.
 */
export function withVerdicts(fixture: JourneyRunFixture, verdicts: Readonly<Record<string, Verdict>>): JourneyRunFixture {
  const run = structuredClone(fixture.run);
  for (const row of run.tests) {
    const verdict = verdicts[row.id];
    if (!verdict) continue;
    const executed = verdict.health === "passing" || verdict.health === "failing" || verdict.health === "flaky";
    row.health = verdict.health;
    row.reason = executed ? null : verdict.reason ?? row.reason;
    row.evidence = executed
      ? { ...emptyEvidence(), denominator: 1, passed: verdict.health === "passing" ? 1 : 0, failed: verdict.health === "failing" ? 1 : 0, mechanism: "single-run", ...verdict.evidence }
      : { ...emptyEvidence(), ...verdict.evidence };
  }
  const counts = emptyHealthCounts();
  for (const row of run.tests) counts[row.health] += 1;
  run.summary.tests = counts;
  run.conservation.tests.bound = run.tests.filter((row) => row.taskId !== null && row.reason?.reasonCode !== "not-observed" && (row.health === "passing" || row.health === "failing" || row.health === "flaky")).length;
  run.conservation.tests.notObserved = run.tests.filter((row) => row.reason?.reasonCode === "not-observed").length;
  const problems = validateJourneyRunArtifactV1(run, fixture.inventory);
  if (problems.length > 0) throw new Error(`withVerdicts produced an artifact the runner's validator refuses:\n${problems.join("\n")}`);
  return { ...fixture, run, runText: `${JSON.stringify(run, null, 2)}\n` };
}
