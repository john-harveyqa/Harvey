import "./sync-stdio.js";
// M8 Journey Coverage — grade a journey run against the client's confirmed journeys (GitLab #1160).
//
//   tools/harvey-tsx src/cli/grade-journeys.ts --run <run-dir> [--confirmation <file>]
//       [--test-intent <detect-static findings.json>] [--out <journey-grade.json>]
//   tools/harvey-tsx src/cli/grade-journeys.ts --target <dir> --run-out <run-dir> [--authorization <file>]
//       [--repeat-each <N>] [--shuffle-seed <N>] [--timeout-ms <N>] [--confirmation ...] [--test-intent ...] [--out ...]
//
// The grader converts artifacts; it discovers and runs nothing itself. `--run` names a directory
// run-journeys already wrote. `--target` calls the production run-journeys entry point first (plan-only
// without --authorization, so no target process starts) and then grades the bytes that run wrote to
// --run-out, exactly as `--run` would.
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { JOURNEY_GRADE_STATUSES } from "../journey-grade-schema.js";
import { JourneyGradeInputError, gradeJourneys, serializeJourneyGradeV1 } from "../journey-grade.js";
import { arg, assertKnownFlags } from "./args.js";
import { main as runJourneys } from "./run-journeys.js";

const RUN_FLAGS = ["--authorization", "--repeat-each", "--shuffle-seed", "--timeout-ms"] as const;

function readInput(path: string, label: string): string {
  try { return readFileSync(resolve(path), "utf8"); }
  catch { throw new JourneyGradeInputError([`${label}: could not be read at ${path}`]); }
}

export async function main(argv: string[] = process.argv, environment: Readonly<Record<string, string | undefined>> = process.env): Promise<void> {
  assertKnownFlags(["--run", "--target", "--run-out", "--confirmation", "--test-intent", "--out", ...RUN_FLAGS], argv.slice(2));
  const target = arg("--target", argv);
  const runFlag = arg("--run", argv);
  const runOut = arg("--run-out", argv);
  if ((target === undefined) === (runFlag === undefined)) throw new Error("exactly one of --run <run-dir> or --target <dir> is required");
  if (target !== undefined && runOut === undefined) throw new Error("--target requires --run-out <dir>: the run artifacts the grade is converted from are written there");
  if (target === undefined && (runOut !== undefined || RUN_FLAGS.some((flag) => arg(flag, argv) !== undefined))) throw new Error("--run grades an existing run; --run-out and the run flags apply only with --target");
  if (target !== undefined) {
    const forwarded = RUN_FLAGS.flatMap((flag) => { const value = arg(flag, argv); return value === undefined ? [] : [flag, value]; });
    await runJourneys([argv[0] ?? "node", "run-journeys", "--target", target, "--out", runOut!, ...forwarded], environment);
  }
  const runDir = resolve(runFlag ?? runOut!);
  const confirmation = arg("--confirmation", argv);
  const testIntent = arg("--test-intent", argv);
  const runText = readInput(join(runDir, "journey-run.json"), "run artifact");
  // Test bodies are read from --target, or from the checkout the run recorded when it still exists.
  let sourceRoot = target;
  if (sourceRoot === undefined) {
    try { const root = (JSON.parse(runText) as { target?: { root?: unknown } }).target?.root; if (typeof root === "string") sourceRoot = root; }
    catch { sourceRoot = undefined; }
  }
  const grade = gradeJourneys({
    inventoryText: readInput(join(runDir, "inventory.json"), "inventory"),
    runText,
    readSource: (path) => { if (sourceRoot === undefined) return undefined; try { return readFileSync(join(resolve(sourceRoot), path), "utf8"); } catch { return undefined; } },
    ...(confirmation === undefined ? {} : { confirmationText: readInput(confirmation, "confirmation") }),
    ...(testIntent === undefined ? {} : { testIntentText: readInput(testIntent, "test-intent findings") }),
  });
  const serialized = serializeJourneyGradeV1(grade);
  const out = arg("--out", argv);
  if (out === undefined) process.stdout.write(serialized);
  else writeFileSync(resolve(out), serialized, "utf8");
  const counts = JOURNEY_GRADE_STATUSES.map((status) => [status, grade.tests.filter((test) => test.status === status).length] as const).filter(([, count]) => count > 0).map(([status, count]) => `${status} ${count}`).join(", ") || "none";
  console.error(`M8 journey grade: tier ${grade.tier.execution}; ${grade.tests.length} discovered test(s) — ${counts}; ${grade.journeys.length} client-confirmed journey(s), confirmation ${grade.confirmation.state}`);
  if (out !== undefined) console.error(`Grade: ${resolve(out)}`);
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((error: unknown) => {
    console.error(`Journey grading failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  });
}
