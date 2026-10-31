import "./sync-stdio.js";
// M8 Journey Coverage — run discovered E2E suites under explicit authorization (GitLab #1159).
//
//   tools/harvey-tsx src/cli/run-journeys.ts --target <dir> --out <dir> [--authorization <file>]
//       [--inventory <journeys.json>] [--repeat-each <N>] [--shuffle-seed <N>] [--timeout-ms <N>]
//
// Without --authorization the run is plan-only: the artifact closes over every suite/project/test
// as not-assessed (authority-missing) and no target process is started. The authorization file is
// JourneyRunAuthorizationV1 bound to the sha256 of the exact inventory bytes being executed; the
// plan-only run prints that digest so the operator can author the grant.
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { captureReadinessAuthorization, installCliConsoleRedaction } from "../audit-readiness-cli-boundary.js";
import { discoverJourneyInventoryFromCliTarget } from "../journey-discovery.js";
import { executeJourneyRun } from "../journey-run.js";
import type { JourneyAuthorizationInput } from "../journey-run-admission.js";
import { JOURNEY_HEALTH_STATES, parseJourneyRunAuthorizationV1, sha256Text } from "../journey-run-schema.js";
import { parseJourneyInventoryV1, serializeJourneyInventoryV1 } from "../journey-schema.js";
import { arg, assertKnownFlags, targetDir } from "./args.js";

const DEFAULT_TIMEOUT_MS = 600_000;

function integerFlag(name: string, value: string | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return parsed;
}

function loadAuthorization(path: string | undefined): JourneyAuthorizationInput {
  if (!path) return { status: "absent" };
  let text: string;
  try { text = readFileSync(resolve(path), "utf8"); }
  catch { return { status: "invalid", problems: [`authorization file could not be read: ${path}`] }; }
  let value: unknown;
  try { value = JSON.parse(text); }
  catch { return { status: "invalid", problems: ["authorization file is not valid JSON"] }; }
  const parsed = parseJourneyRunAuthorizationV1(value);
  return parsed.ok ? { status: "bound", value: parsed.authorization, sha256: sha256Text(text) } : { status: "invalid", problems: parsed.problems };
}

export async function main(argv: string[] = process.argv, environment: Readonly<Record<string, string | undefined>> = process.env): Promise<void> {
  assertKnownFlags(["--dir", "--target", "--out", "--inventory", "--authorization", "--repeat-each", "--shuffle-seed", "--timeout-ms"], argv.slice(2));
  const out = arg("--out", argv);
  if (!out) throw new Error("--out <dir> is required: the run artifact, plan and per-task logs are written there");
  const target = resolve(targetDir(argv));
  if (!existsSync(target)) throw new Error(`Journey target does not exist: ${target}`);
  const inventoryFlag = arg("--inventory", argv);
  const inventoryText = inventoryFlag ? readFileSync(resolve(inventoryFlag), "utf8") : serializeJourneyInventoryV1(discoverJourneyInventoryFromCliTarget(target));
  const inventory = parseJourneyInventoryV1(inventoryText);
  const authorizationPath = arg("--authorization", argv);
  const redaction = captureReadinessAuthorization(authorizationPath, environment);
  installCliConsoleRedaction(redaction.redactionValues);
  const authorization = loadAuthorization(authorizationPath);
  const repeatEach = integerFlag("--repeat-each", arg("--repeat-each", argv), 1, 1, 100);
  const shuffleSeedRaw = arg("--shuffle-seed", argv);
  const shuffleSeed = shuffleSeedRaw === undefined ? undefined : integerFlag("--shuffle-seed", shuffleSeedRaw, 0, 0, Number.MAX_SAFE_INTEGER);
  const timeoutMs = integerFlag("--timeout-ms", arg("--timeout-ms", argv), DEFAULT_TIMEOUT_MS, 1_000, 3_600_000);
  const result = await executeJourneyRun({
    inventory, inventoryText, root: target, outDir: resolve(out), authorization, environment,
    repeatEach, ...(shuffleSeed !== undefined ? { shuffleSeed } : {}), timeoutMs,
  });
  const suites = result.artifact.summary.suites;
  const tests = result.artifact.summary.tests;
  const line = (counts: typeof suites): string => JOURNEY_HEALTH_STATES.filter((state) => counts[state] > 0).map((state) => `${state} ${counts[state]}`).join(", ") || "none";
  console.error(`M8 journey run: ${result.artifact.tasks.length} task(s), ${result.artifact.summary.tasks.executed} executed — suites: ${line(suites)}; tests: ${line(tests)}`);
  if (result.artifact.authorization.status !== "bound") console.error(`No target process was started (${result.artifact.authorization.status} authorization). Inventory sha256 for the grant: ${result.artifact.inventory.sha256}`);
  console.error(`Artifact: ${result.artifactPath}`);
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((error: unknown) => {
    console.error(`Journey run failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  });
}
