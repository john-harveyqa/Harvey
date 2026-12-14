import "./sync-stdio.js";
// Coverage receipts and the measured coverage ratchet for Harvey's own suites (GitLab #1121).
//
//   coverage-ratchet census                      classify every tracked code file; exit 1 on an unclassified or stale rule
//   coverage-ratchet receipt --consumer <name>   turn coverage/<name>/ plus coverage/<name>.vitest.json into receipt.json + map.json
//   coverage-ratchet check   --consumer <name> [--receipt <file>] [--seed regression|denominator-deletion]
//                                                compare that receipt with coverage.baseline.json; exit 1 on any failing finding.
//                                                --seed perturbs the receipt in memory (a CI negative control: it must exit 1;
//                                                exit 3 means nothing was seedable)
//   coverage-ratchet update  --consumer <name> [--receipt <file>] [--accept-regressions <reason>]
//                                                rewrite that consumer's baseline row; every regression and every per-file or
//                                                aggregate decrease (edited files included) is listed and refused without a reason
//   coverage-ratchet union   --consumer <name> --expect a,b --input <dir> ...
//                                                merge producer receipts of one head into a union receipt
//
// The light consumer is produced by the same root Vitest selection `pnpm test` runs, with coverage on
// (`pnpm coverage:light`):
//
//   pnpm exec vitest run --passWithNoTests --coverage --maxWorkers=50% --reporter=default --reporter=json --outputFile.json=coverage/light.vitest.json
//
// --maxWorkers=50% (GitLab #1916): the CI job container holds 3 GiB and sees 4 CPUs, so Vitest's default
// of CPUs - 1 starts 3 workers. MEASURED 2026-11-22 on main 60d125a33 (job 18258400870): with 3 workers
// the container sampled 2.61 GiB at 5 s intervals and the run was killed, exit 137, 7 minutes in, as on
// 2026-11-18. On a 10-core laptop (9 workers) the uncapped main process peaked at 1936 MiB and each
// worker at 767 MiB, its 768 MiB heap cap. Half the CPUs is 2 workers on CI.
//
// Why the gate rules are what they are, and where it runs: docs/design/coverage-ratchets.md.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  censusProblems, classifyCandidates, coverageConfigDigest, coverageOptions, gitHead, measuredPaths, modifiedTrackedPaths, trackedFiles, typeOnlyDetector, type CoverageConsumer,
} from "../coverage-census.js";
import {
  assembleUnion, baselineJson, baselineProblems, buildReceipt, compareToBaseline, display, METRICS, parseBaseline, parseReceipt, planUpdate, sha256,
  seedReceipt, type CoverageBaseline, type CoverageReceiptV1, type Finding, type IstanbulMap, type SeedKind, type VitestReport,
} from "../coverage-ratchet.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const BASELINE = "coverage.baseline.json";
const GENERATOR = "tools/harvey-tsx src/cli/coverage-ratchet.ts update --consumer <name>";

interface Options {
  command: string;
  consumer?: string;
  baseline: string;
  /** Read the receipt from here instead of coverage/<consumer>/receipt.json (the CLI test's synthetic receipts). */
  receipt?: string;
  accept?: string;
  expect: string[];
  inputs: string[];
  seed?: SeedKind;
}

function parseArgs(argv: string[]): Options {
  const [command, ...rest] = argv;
  if (!command || command.startsWith("--")) throw new Error("usage: coverage-ratchet <census|receipt|check|update|union> [options]");
  const options: Options = { command, baseline: join(ROOT, BASELINE), expect: [], inputs: [] };
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    const value = rest[i + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
    i++;
    if (flag === "--consumer") options.consumer = value;
    else if (flag === "--baseline") options.baseline = resolve(value);
    else if (flag === "--receipt") options.receipt = resolve(value);
    else if (flag === "--accept-regressions") options.accept = value;
    else if (flag === "--expect") options.expect = value.split(",").filter(Boolean);
    else if (flag === "--input") options.inputs.push(resolve(value));
    else if (flag === "--seed") {
      if (value !== "regression" && value !== "denominator-deletion") throw new Error(`--seed takes regression or denominator-deletion, not ${value}`);
      options.seed = value;
    }
    else throw new Error(`unknown argument ${flag}`);
  }
  return options;
}

const readJson = <T>(path: string): T => JSON.parse(readFileSync(path, "utf8")) as T;

function census() {
  const result = classifyCandidates(trackedFiles(ROOT), undefined, typeOnlyDetector(ROOT));
  return { result, problems: censusProblems(result) };
}

function runCensus(): number {
  const { result, problems } = census();
  const tally = new Map<string, number>();
  for (const row of result.rows) {
    const d = row.disposition;
    const key = d.kind === "measured" ? `measured (${d.consumers.join(", ")})` : d.kind === "excluded" ? `excluded: ${d.category}` : `not-assessed: ${d.reason} [${d.followUp}]`;
    tally.set(key, (tally.get(key) ?? 0) + 1);
  }
  console.log(`coverage census: ${result.rows.length} tracked code candidates`);
  for (const [key, n] of [...tally].sort()) console.log(`  ${String(n).padStart(5)}  ${key}`);
  const { include, exclude } = coverageOptions("");
  console.log(`coverage include: ${include.join(" ")}\ncoverage exclude: ${exclude.join(" ")}`);
  for (const p of problems) console.error(`coverage census: ${p}`);
  return problems.length === 0 ? 0 : 1;
}

function packageVersion(name: string): string {
  return readJson<{ version: string }>(join(ROOT, "node_modules", name, "package.json")).version;
}

const consumerBase = (consumer: string): CoverageConsumer => (consumer === "light" ? "light" : "heavy");

function runReceipt(consumer: string): number {
  if (consumer !== "light" && !/^heavy-shard-\d+$/.test(consumer)) throw new Error(`receipt builds a producer (light or heavy-shard-<n>), not ${consumer}`);
  const { result, problems: censusIssues } = census();
  const dir = join(ROOT, "coverage", consumer);
  const inputs = { final: join(dir, "coverage-final.json"), summary: join(dir, "coverage-summary.json"), tests: join(ROOT, "coverage", `${consumer}.vitest.json`) };
  const missing = Object.values(inputs).filter((p) => !existsSync(p));
  if (missing.length > 0) {
    console.error(`coverage receipt: missing raw input(s): ${missing.join(", ")}`);
    return 1;
  }
  const measured = measuredPaths(result, consumerBase(consumer));
  const modified = new Set(modifiedTrackedPaths(ROOT));
  const dirty = measured.filter((p) => modified.has(p));
  const built = buildReceipt({
    consumer,
    root: ROOT,
    map: readJson<IstanbulMap>(inputs.final),
    summary: readJson(inputs.summary),
    report: readJson<VitestReport>(inputs.tests),
    census: result,
    measured,
    head: gitHead(ROOT),
    platform: `${process.platform}-${process.arch}`,
    tools: { node: process.version, vitest: packageVersion("vitest"), provider: packageVersion("@vitest/coverage-istanbul") },
    configDigest: coverageConfigDigest(),
    rawInputs: Object.entries(inputs).map(([name, path]) => ({ name, sha256: sha256(readFileSync(path)) })),
  });
  const problems = [...censusIssues, ...dirty.map((p) => `working tree differs from HEAD for measured file ${p}; the receipt would not describe HEAD`), ...("problems" in built ? built.problems : [])];
  if (problems.length > 0 || !("receipt" in built)) {
    for (const p of problems) console.error(`coverage receipt: ${p}`);
    return 1;
  }
  writeFileSync(join(dir, "receipt.json"), `${JSON.stringify(built.receipt, null, 2)}\n`);
  writeFileSync(join(dir, "map.json"), JSON.stringify(built.map));
  printTotals(built.receipt);
  return 0;
}

function printTotals(receipt: CoverageReceiptV1): void {
  console.log(`coverage receipt ${receipt.consumer} at ${receipt.head} on ${receipt.platform}: ${Object.keys(receipt.files).length} files, ${receipt.tests.files.length} test files, ${receipt.tests.total} tests`);
  for (const metric of METRICS) console.log(`  ${metric.padEnd(10)} ${display(receipt.totals[metric])}`);
}

function loadReceipt(consumer: string, path = join(ROOT, "coverage", consumer, "receipt.json")): CoverageReceiptV1 {
  // No receipt means the run or the receipt step failed first: say so, so exit 2 is not read as a coverage loss (GitLab#2940).
  if (!existsSync(path)) throw new Error(`coverage ratchet: NOT EVALUATED: no ${consumer} receipt at ${path}; the coverage run or the receipt step usually failed before producing one, which is a failed run and not a coverage regression`);
  const receipt = parseReceipt(readFileSync(path, "utf8"));
  // The baseline row is keyed by --consumer and the comparison by the receipt's own name; they must agree.
  if (receipt.consumer !== consumer) throw new Error(`${path} is a ${receipt.consumer} receipt, not ${consumer}`);
  return receipt;
}

function loadBaseline(path: string): CoverageBaseline {
  return existsSync(path) ? parseBaseline(readFileSync(path, "utf8")) : { version: 1, generator: GENERATOR, controlPlane: {}, consumers: {} };
}

function isTracked(): (path: string) => boolean {
  const tracked = new Set(trackedFiles(ROOT).map((f) => f.path));
  return (p) => tracked.has(p);
}

function printFindings(findings: Finding[]): void {
  const failing = findings.filter((f) => f.failing);
  const improved = findings.filter((f) => f.kind === "improved");
  const edited = findings.filter((f) => !f.failing && f.kind !== "improved");
  for (const f of failing) console.error(`coverage ratchet: ${f.kind.toUpperCase()}: ${f.message}`);
  for (const f of improved) console.log(`coverage ratchet: IMPROVED: ${f.message}`);
  console.log(`coverage ratchet: ${failing.length} failing finding(s); ${improved.length} improvement(s) reported (non-failing); ${edited.length} file(s) edited or added since the baseline (reported, held by the aggregate floor)`);
}

function runCheck(consumer: string, baselinePath: string, receiptPath: string | undefined, seed: SeedKind | undefined): number {
  let receipt = loadReceipt(consumer, receiptPath);
  const baseline = loadBaseline(baselinePath);
  let seededFile: string | undefined;
  if (seed) {
    const seeded = seedReceipt(receipt, baseline, seed);
    if (!seeded) {
      console.error(`coverage ratchet: no ${seed} seedable: no ${consumer} row is unchanged since the baseline, so the control would observe nothing`);
      return 3;
    }
    console.log(`coverage ratchet: SEEDED ${seed} on ${seeded.file}; this run must fail`);
    receipt = seeded.receipt;
    seededFile = seeded.file;
  }
  const findings = compareToBaseline(receipt, baseline, isTracked());
  const problems = [...census().problems, ...baselineProblems(baseline)];
  if (!seed) writeFileSync(join(receiptPath ? dirname(receiptPath) : join(ROOT, "coverage", consumer), "ratchet.json"), `${JSON.stringify({ consumer, head: receipt.head, problems, findings }, null, 2)}\n`);
  printTotals(receipt);
  for (const p of problems) console.error(`coverage ratchet: ${p}`);
  printFindings(findings);
  // A seeded run that fails for some other reason (an identity change returns before any row is
  // compared) proves nothing about the rule it seeded, so it must not satisfy the negative control.
  if (seededFile && !findings.some((f) => f.failing && f.kind === "regression" && f.file === seededFile)) {
    console.error(`coverage ratchet: the seeded ${seed} on ${seededFile} produced no regression finding for that file; the control is not live`);
    return 3;
  }
  return problems.length === 0 && findings.every((f) => !f.failing) ? 0 : 1;
}

function runUpdate(consumer: string, baselinePath: string, receiptPath: string | undefined, accept: string | undefined): number {
  const receipt = loadReceipt(consumer, receiptPath);
  const baseline = loadBaseline(baselinePath);
  const old = baseline.consumers[consumer];
  const plan = planUpdate(receipt, baseline, isTracked(), accept, GENERATOR);
  printFindings(plan.findings);
  if ("refused" in plan) {
    for (const item of plan.refused) console.error(`coverage ratchet: would accept: ${item}`);
    console.error(`coverage ratchet: refusing to update: ${plan.refused.length} regression(s), identity change(s) or decrease(s) above. Fix them, or pass --accept-regressions "<reason>" to record each as accepted in the baseline.`);
    return 1;
  }
  const problems = baselineProblems(plan.baseline);
  if (problems.length > 0) {
    for (const p of problems) console.error(`coverage ratchet: ${p}`);
    return 1;
  }
  writeFileSync(baselinePath, baselineJson(plan.baseline));
  const before = new Set(Object.keys(old?.files ?? {}));
  const after = new Set(Object.keys(receipt.files));
  console.log(`coverage ratchet: wrote ${baselinePath} for ${consumer} at ${receipt.head}`);
  for (const metric of METRICS) console.log(`  ${metric.padEnd(10)} ${old ? display(old.totals[metric]) : "(none)"} -> ${display(receipt.totals[metric])}`);
  console.log(`  test files: ${old ? old.testFileCount : "(none)"} -> ${receipt.tests.files.length}`);
  const added = [...after].filter((p) => !before.has(p));
  const removed = [...before].filter((p) => !after.has(p));
  console.log(`  files: +${added.length} -${removed.length}; tightened ${plan.findings.filter((f) => f.kind === "improved").length} row metric(s); accepted ${plan.accepted.length} regression(s) or decrease(s)`);
  for (const p of added) console.log(`  added: ${p}`);
  for (const p of removed) console.log(`  removed: ${p}`);
  for (const item of plan.accepted) console.log(`  accepted: ${item}`);
  return 0;
}

function runUnion(consumer: string, expected: string[], inputDirs: string[]): number {
  const inputs = inputDirs.map((dir) => ({ receipt: parseReceipt(readFileSync(join(dir, "receipt.json"), "utf8")), map: readJson<IstanbulMap>(join(dir, "map.json")) }));
  const result = assembleUnion(consumer, expected, inputs);
  if ("problems" in result) {
    for (const p of result.problems) console.error(`coverage union: ${p}`);
    return 1;
  }
  const out = join(ROOT, "coverage", consumer);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "receipt.json"), `${JSON.stringify(result.receipt, null, 2)}\n`);
  writeFileSync(join(out, "map.json"), JSON.stringify(result.map));
  printTotals(result.receipt);
  return 0;
}

function main(argv: string[]): number {
  const options = parseArgs(argv);
  if (options.command === "census") return runCensus();
  const consumer = options.consumer;
  if (!consumer || !/^[a-z0-9-]+$/.test(consumer)) throw new Error(`${options.command} needs --consumer <name> (lowercase letters, digits, dashes)`);
  if (options.command === "receipt") return runReceipt(consumer);
  if (options.command === "check") return runCheck(consumer, options.baseline, options.receipt, options.seed);
  if (options.command === "update") return runUpdate(consumer, options.baseline, options.receipt, options.accept);
  if (options.command === "union") {
    if (options.expect.length === 0 || options.inputs.length === 0) throw new Error("union needs --expect a,b,... and one --input <dir> per producer");
    return runUnion(consumer, options.expect, options.inputs);
  }
  throw new Error(`unknown command ${options.command}`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 2;
}
