// Functional Proof plan gate (#1169, child of #1110/#1844).
//
//   tools/harvey-tsx src/cli/functional-proof-plan.ts --plan <journey.json> [--env <name>] [--mutate]
//                                                   [--json]
//
// The production seam for the FunctionalJourneyV1 contract. It validates a client-approved journey
// plan, admits it for a named environment (consuming the distinct business-intent and mutation
// authority receipts), and — on success — prints the deterministic normalized plan the runner child
// (#1170) will consume. It does NOT run a browser or claim a journey outcome. Exit 1 on a rejected
// or inadmissible plan; exit 2 on usage error.

import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import {
  admitJourneyForExecution,
  assertNoSecurityTaxonomy,
  normalizeJourneyPlan,
  validateFunctionalJourney,
} from "../functional-proof/journey-schema.js";

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const has = (name: string): boolean => args.includes(name);

const planPath = flag("--plan");
const json = has("--json");
if (!planPath) {
  console.error("usage: functional-proof-plan --plan <journey.json> [--env <name>] [--mutate] [--json]");
  process.exit(2);
}

let raw: unknown;
try {
  raw = JSON.parse(readFileSync(planPath, "utf8"));
} catch (err) {
  console.error(`cannot read/parse ${planPath}: ${(err as Error).message}`);
  process.exit(2);
}

const result = validateFunctionalJourney(raw);
if (!result.ok) {
  if (json) console.log(JSON.stringify({ ok: false, issues: result.issues }, null, 2));
  else {
    console.error(`REJECTED ${planPath} — ${result.issues.length} issue(s):`);
    for (const issue of result.issues) console.error(`  [${issue.rule}] ${issue.path || "(root)"}: ${issue.message}`);
  }
  process.exit(1);
}

const normalized = normalizeJourneyPlan(result.journey);
// The normalized plan is a Functional Proof artifact; it must never carry an M2 taxonomy/severity.
assertNoSecurityTaxonomy(normalized as unknown as Record<string, unknown>, "normalized plan");

const envName = flag("--env");
if (envName) {
  const admission = admitJourneyForExecution(result.journey, { environment: envName, willMutate: has("--mutate") });
  if (!admission.admitted) {
    if (json) console.log(JSON.stringify({ ok: false, admitted: false, reasons: admission.reasons }, null, 2));
    else {
      console.error(`NOT ADMITTED for env "${envName}":`);
      for (const reason of admission.reasons) console.error(`  - ${reason}`);
    }
    process.exit(1);
  }
}

if (json) console.log(JSON.stringify({ ok: true, admitted: Boolean(envName), plan: normalized }, null, 2));
else {
  console.log(`ACCEPTED ${result.journey.journeyId} (${normalized.stepOrder.length} step(s), auth=${normalized.authMethod})`);
  if (envName) console.log(`ADMITTED for env "${envName}"`);
}
