// tools/harvey-tsx src/cli/push-time-gates.ts <mode> [file] — GitLab #2595, the helper of the light:push-gates job.
//
//   files                  print the light-suite test files the job runs, one per line (notes on stderr); exit 1
//                          when the list is unusable: a required file missing, a duplicate, or nothing to run
//   heavy-files            print the listed files that heavy-test-workloads.json registers (the light suite
//                          leaves them out; the job runs them with HARVEY_HEAVY_CLI_TESTS=1); same exit rule
//   digest-plan [changed]  print `run <reason>` or `skip <reason>`; `changed` is a file of changed paths,
//                          one per line, and its absence means the paths are unknown, which runs the digest
//   digest-check <stdout>  compare the sha256 of the census command's saved stdout with the pin; exit 1 on a mismatch
import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { assertKnownFlags, positionalArgs } from "./args.js";
import { checkDigest, decideDigest, loadPushTimeGates, planFiles } from "../push-time-gates.js";

assertKnownFlags([], process.argv.slice(2), { positionals: 2 });
const [mode, file] = positionalArgs([]);
const root = process.cwd();
const gates = loadPushTimeGates(root);

if (mode === "files" || mode === "heavy-files") {
  const { plan, problems } = planFiles(gates, root);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`push-time gates: ${problem}`);
    process.exit(1);
  }
  if (mode === "files") for (const absent of plan.absentOptional) console.error(`push-time gates: ${absent.path} is not in this tree and is not run: ${absent.absentBecause}`);
  const heavy = new Set(plan.heavy);
  for (const path of plan.run) if (heavy.has(path) === (mode === "heavy-files")) console.log(path);
} else if (mode === "digest-plan") {
  const changed = file === undefined ? undefined : readFileSync(file, "utf8").split("\n");
  const decision = decideDigest(gates.effectivenessDigest, changed);
  console.log(`${decision.action} ${decision.reason}`);
} else if (mode === "digest-check") {
  if (file === undefined) {
    console.error("digest-check needs the file the census command's stdout was saved to");
    process.exit(2);
  }
  const verdict = checkDigest(gates.effectivenessDigest, readFileSync(file), readFileSync(join(root, gates.effectivenessDigest.pin), "utf8"));
  console.log(`push-time gates: ${verdict.message}`);
  if (!verdict.ok) process.exit(1);
} else {
  console.error("usage: push-time-gates.ts files | heavy-files | digest-plan [changed-paths-file] | digest-check <census-stdout-file>");
  process.exit(2);
}
