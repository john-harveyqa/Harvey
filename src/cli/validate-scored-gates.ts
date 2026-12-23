// pnpm validate-scored-gates [--seed-missing-script | --seed-broken-cadence | --seed-unclassified | --seed-dead-venue]
//
// #1288: prints where every SCORED gate runs, and fails when one of them runs nowhere.
//
// Offline and sub-second — its logic is locked into `pnpm verify` by src/scored-gates.test.ts, so
// this CLI is the human-readable view plus the negative controls. Each --seed flag corrupts one
// input and the run MUST go red, so the failing direction is exercised rather than assumed.

import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import {
  MEASURED_OUTSIDE_DISCOVERY,
  NOT_SCORED,
  SCORED_GATES,
  admittedScheduleKinds,
  checkScoredGates,
  describeCadence,
  loadGateInputs,
  seedDeadVenue,
  startsOnDemand,
  type ScoredGate,
} from "../scored-gates.js";

const SEEDS = ["--seed-missing-script", "--seed-broken-cadence", "--seed-unclassified", "--seed-dead-venue"] as const;
assertKnownFlags(SEEDS);

let inputs = loadGateInputs();
const gates = SCORED_GATES;

// Negative control 1: the state #1288 found — a scored gate with no package.json script, so nobody
// could discover it, let alone run it.
if (process.argv.includes("--seed-missing-script")) {
  const scripts = { ...inputs.scripts };
  delete scripts["validate:precision"];
  inputs = { ...inputs, scripts };
}

// Negative control 2: the cadence silently removed again — the calibration step deleted from the
// helper the GitLab heavy:calibration-and-recall job runs.
if (process.argv.includes("--seed-broken-cadence")) {
  const workflows = { ...inputs.workflows };
  const helper = "ci/gitlab/run-scored-source-gates.sh";
  const before = workflows[helper] ?? "";
  workflows[helper] = before.replace(/^gate calibration-gate pnpm validate:calibration$/m, "");
  // A seed that matches nothing leaves the run green for the wrong reason (#1510 item 4).
  if (workflows[helper] === before) seedDidNotApply("--seed-broken-cadence", `${helper} has no \`gate calibration-gate pnpm validate:calibration\` line to remove`);
  inputs = { ...inputs, workflows };
}

// Negative control 3: a sixth scored gate lands in src/cli and is classified nowhere.
if (process.argv.includes("--seed-unclassified")) {
  inputs = { ...inputs, discovered: [...inputs.discovered, "validate-brand-new-recall"] };
}

// Negative control 4 (#1420): the job still names the gate, but nothing starts it — the state three
// venues sat in for three weeks after the GitHub suspension while this printed PASS. The job's rules
// become a single `when: never`, set on the parsed job (#1510 item 4) so rewording a rule does not
// turn the seed into a silent no-op.
if (process.argv.includes("--seed-dead-venue")) {
  const pipeline = ".gitlab-ci.yml";
  const job = "heavy:calibration-and-recall";
  const seeded = seedDeadVenue(inputs.workflows[pipeline] ?? "", job);
  if (seeded === undefined) seedDidNotApply("--seed-dead-venue", `${pipeline} does not parse or does not define ${job}`);
  inputs = { ...inputs, workflows: { ...inputs.workflows, [pipeline]: seeded } };
}

function seedDidNotApply(seed: string, why: string): never {
  console.error(`${seed} did not apply: ${why}. A negative control that changes nothing proves nothing.`);
  process.exit(2);
}

const violations = checkScoredGates(inputs, gates);
const where = (gate: ScoredGate): string => `${describeCadence(gate.cadence)}  [pnpm ${gate.script}]`;

console.log(`Scored gates — where each recall/precision number is re-measured:\n`);
for (const gate of gates) {
  console.log(`  ${gate.id.padEnd(24)} ${gate.measures}`);
  console.log(`  ${" ".repeat(24)} ${where(gate)}`);
}
console.log(`\nClassified as not scored (structural or schema checks, no recall/precision number): ${NOT_SCORED.length}`);

// #1691 — this gate's population is `src/cli/validate-*.ts`, and a measured number produced by a
// CLI named anything else was invisible here for no reason but its filename. Said out loud, with
// each venue held to the same cadence check above.
console.log(`\nSCOPE — this gate discovers \`src/cli/validate-*.ts\`. ${MEASURED_OUTSIDE_DISCOVERY.length} measured-number CLI(s) fall outside that predicate and are disclosed, not skipped:`);
for (const gate of MEASURED_OUTSIDE_DISCOVERY) {
  console.log(`  ${gate.id.padEnd(24)} ${gate.measures}`);
  console.log(`  ${" ".repeat(24)} ${where(gate)}`);
}

const noCadence = gates.filter((g) => g.cadence.kind === "none");
if (noCadence.length) {
  console.log(
    `\nDISCLOSED GAP — ${noCadence.length} of ${gates.length} scored gates run on no cadence: ` +
      noCadence.map((g) => `${g.id} (#${g.cadence.kind === "none" ? g.cadence.issue : ""})`).join(", ") +
      `\nThe reason each one gives is a recorded REASON block in src/scored-gates.ts, re-tested by \`pnpm validate-reasons --revalidate\`.`,
  );
}

// A manual job is a venue, not a cadence (#1416's operator caveat): it runs when a person starts it.
// Derived from each job's rules, not from the row's own `when`.
const onDemand = gates.flatMap((g) => (g.cadence.kind === "workflow" && startsOnDemand(inputs.workflows, g.cadence) ? [{ id: g.id, job: g.cadence.job, kinds: admittedScheduleKinds(inputs.workflows, g.cadence) }] : []));
// GitLab #1592: a job that a pipeline schedule also starts was printed as running "only when a Maintainer
// starts" it, which was wrong for heavy:secbench and heavy:free-recall and is wrong for heavy:connected.
const onDemandOnly = onDemand.filter((g) => g.kinds.length === 0);
const alsoScheduled = onDemand.filter((g) => g.kinds.length > 0);
if (onDemandOnly.length) {
  console.log(
    `\nON DEMAND ONLY — ${onDemandOnly.length} of ${gates.length} scored gates have a GitLab job but no automatic cadence; each runs only when a Maintainer starts a web or API pipeline with its HARVEY_RUN_JOB selector: ` +
      onDemandOnly.map((g) => `${g.id} (${g.job})`).join(", "),
  );
}
if (alsoScheduled.length) {
  console.log(
    `\nON DEMAND, AND ON A PIPELINE SCHEDULE — ${alsoScheduled.length} of ${gates.length} scored gates have a GitLab job that a Maintainer can start and that a pipeline schedule of the named kind also starts: ` +
      alsoScheduled.map((g) => `${g.id} (${g.job}, ${g.kinds.map((kind) => (kind ? `HARVEY_SCHEDULE_KIND=${kind}` : "any schedule")).join(" or ")})`).join(", ") +
      `\nA schedule is a project setting, not a file in this tree: this gate reads the rule that admits it, not whether the schedule exists, is active or last ran green. Read that with \`glab api projects/87481294/pipeline_schedules\`.`,
  );
}

if (violations.length) {
  console.log(`\nGATE FAIL — ${violations.length} violation(s):`);
  for (const v of violations) console.log(`  - ${v}`);
  process.exit(1);
}
console.log(`\nGATE PASS — every scored gate is discoverable by a script, every declared cadence venue is a GitLab job that still invokes it, and each row's start mode matches the job's rules. That is not a claim the jobs ran: the on-demand ones above run only when started.`);
