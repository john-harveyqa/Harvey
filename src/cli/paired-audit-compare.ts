// GitLab #1413: normalize and compare paired `run-audit --retain-artifacts` runs.
//
//   Record:  tools/harvey-tsx src/cli/paired-audit-compare.ts --root <audited worktree>
//              --before <run> --after <run> --before-rerun <run> --after-rerun <run> --out-dir <dir>
//   Replay:  tools/harvey-tsx src/cli/paired-audit-compare.ts --replay <dir>
//
// A <run> directory holds coverage.json, findings.json and retain/ from one
//   run-audit targets/calibration --out <run>/coverage.json --findings-out <run>/findings.json --retain-artifacts <run>/retain
// and, optionally, a meta.txt of key=value lines (revision, binary versions, uptime, exit).
// Record writes the four normalized runs and comparison.json; replay recomputes the comparison
// from those committed normalized runs and exits 1 if it no longer matches. Either mode exits 1
// when a before/after difference is not explained by a same-revision rerun.

import "./sync-stdio.js";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { comparePairedAuditRuns, NORMALIZED_OUT, normalizeAuditRun, residualLocalPaths, type NormalizedAuditRun } from "../paired-audit-comparison.js";

const LABELS = { before: "--before", after: "--after", beforeRerun: "--before-rerun", afterRerun: "--after-rerun" } as const;
type Label = keyof typeof LABELS;

assertKnownFlags(["--root", ...Object.values(LABELS), "--out-dir", "--replay"]);
const replay = arg("--replay");

function meta(runDir: string): Record<string, string> {
  const path = join(runDir, "meta.txt");
  if (!existsSync(path)) return {};
  return Object.fromEntries(readFileSync(path, "utf8").split("\n").filter((line) => line.includes("="))
    .map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1).trim()]));
}

function document(runs: Record<Label, NormalizedAuditRun>, runMeta: Record<Label, Record<string, string>>): string {
  const comparison = comparePairedAuditRuns(runs);
  const body = {
    issue: "GitLab #1413 (remainder of #1358): sync -> async probe migration, 1ac8d19d -> 1700ed46",
    runs: runMeta,
    normalizedOut: NORMALIZED_OUT,
    limitations: [
      "A stdout/stderr digest that also differs between two runs of the same revision has no discriminating power on its own; the module result, examined units and finding identities parsed from those streams are compared directly.",
      "Rendered client disclosures (--assemble --html-out) are outside this comparison by the recorded operator default (receipts + findings + ledger).",
    ],
    ...comparison,
  };
  const text = `${JSON.stringify(body, null, 2)}\n`;
  const residual = residualLocalPaths(text);
  if (residual.length > 0) throw new Error(`comparison would commit local paths: ${residual.slice(0, 5).join(", ")}`);
  return text;
}

const labels = Object.keys(LABELS) as Label[];
let text: string;
let outDir: string;
if (replay) {
  outDir = resolve(replay);
  const runs = Object.fromEntries(labels.map((label) => [label, JSON.parse(readFileSync(join(outDir, `${label}.json`), "utf8")) as NormalizedAuditRun])) as Record<Label, NormalizedAuditRun>;
  const committed = JSON.parse(readFileSync(join(outDir, "comparison.json"), "utf8")) as { runs: Record<Label, Record<string, string>> };
  text = document(runs, committed.runs);
  if (text !== readFileSync(join(outDir, "comparison.json"), "utf8")) {
    console.error(`REPLAY MISMATCH — ${join(outDir, "comparison.json")} no longer follows from the committed normalized runs.`);
    process.exit(1);
  }
} else {
  const root = arg("--root");
  outDir = resolve(arg("--out-dir") ?? "");
  const dirs = Object.fromEntries(labels.map((label) => [label, arg(LABELS[label])])) as Record<Label, string | undefined>;
  if (!root || !arg("--out-dir") || labels.some((label) => !dirs[label])) {
    console.error("usage: paired-audit-compare.ts --root <worktree> --before <run> --after <run> --before-rerun <run> --after-rerun <run> --out-dir <dir> | --replay <dir>");
    process.exit(2);
  }
  const runs = Object.fromEntries(labels.map((label) => [label, normalizeAuditRun(resolve(dirs[label]!), resolve(root))])) as Record<Label, NormalizedAuditRun>;
  const runMeta = Object.fromEntries(labels.map((label) => [label, meta(resolve(dirs[label]!))])) as Record<Label, Record<string, string>>;
  text = document(runs, runMeta);
  mkdirSync(outDir, { recursive: true });
  for (const label of labels) writeFileSync(join(outDir, `${label}.json`), `${JSON.stringify(runs[label], null, 2)}\n`);
  writeFileSync(join(outDir, "comparison.json"), text);
}

const result = JSON.parse(text) as ReturnType<typeof comparePairedAuditRuns>;
console.log(`${result.modules.length} modules compared; ${result.differences.length} before/after difference(s): ${result.summary["tool-nondeterminism"]} tool nondeterminism, ${result.summary["candidate-regression"]} candidate regression.`);
for (const difference of result.differences.filter((d) => d.cause === "candidate-regression")) {
  console.error(`CANDIDATE REGRESSION ${difference.path}: ${JSON.stringify(difference.before)} -> ${JSON.stringify(difference.after)}`);
}
if (result.modules.length !== 10 || result.summary["candidate-regression"] > 0) process.exit(1);
