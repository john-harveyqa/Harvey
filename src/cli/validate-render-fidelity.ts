// tools/harvey-tsx src/cli/validate-render-fidelity.ts <findings.json> [--seed-loss]
//
// #1435 — run the render-seam check against a REAL engagement deliverable, not only the fixture the
// test suite carries. `src/render-fidelity.test.ts` is the standing gate (it rides inside
// `pnpm verify`, no browser needed); this is the same check pointed at whatever findings document is
// about to be rendered for a client, because the fixture proves the renderer keeps ITS rows and says
// nothing about the rows a particular engagement produced.
//
// Renders through the real `buildHtml` — the same function report-template/render.mjs writes
// report.html from, and it runs before `chromium.launch()`, so no Chromium is required here either.
//
// VENUE (GitLab #1041): the .gitlab-ci.yml job heavy:render-fidelity runs `run-audit` over
// targets/calibration with the mechanical binaries installed, scores the assembled findings.json
// here, and then runs this CLI again with --seed-loss under ci/gitlab/expect-failure.sh. It starts
// on demand (HARVEY_RUN_JOB=render-fidelity) and nightly on main from the HARVEY_SCHEDULE_KIND=heavy
// pipeline schedule; no merge-request pipeline runs it, so it reports and does not block a merge.
// Whether it should block is an operator question recorded on #1041.
//
// --seed-loss is the venue's failing direction: the rendered report with one coverage row's own
// words removed (src/render-fidelity.ts seedRenderLoss), scored by the same check. It exits 1 only
// when the seeded loss is caught; a document with nothing to seed, or a seed the check misses, exits
// 0 with a message, so the expect-failure wrapper turns the control red rather than letting an
// inapplicable seed pass as a caught one.
//
// Exit 1 on any breach: a finding whose own words did not reach the rendered report and whose
// omission is not disclosed and counted.

import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { buildHtml } from "../../report-template/render.mjs";
import { renderFidelityBreaches, sarifNotAssessedCweBreaches, seedRenderLoss } from "../render-fidelity.js";
import { toSarif } from "../sarif.js";
import { assertKnownFlags } from "./args.js";
import type { FindingsDocument } from "../findings.js";

const FLAGS = ["--seed-loss"] as const;
assertKnownFlags(FLAGS, process.argv.slice(2), { positionals: 1 });

const path = process.argv.slice(2).find((a) => !a.startsWith("--"));
if (!path) {
  console.error("usage: tools/harvey-tsx src/cli/validate-render-fidelity.ts <findings.json> [--seed-loss]");
  process.exit(1);
}

const doc = JSON.parse(readFileSync(path, "utf8")) as FindingsDocument;
const html = buildHtml(doc);

if (process.argv.includes("--seed-loss")) {
  const seeded = seedRenderLoss(doc, html);
  if (!seeded) {
    console.log(`SEED NOT APPLIED — ${path} carries no coverage-row text the report renders, so there is nothing to drop; this control cannot fire here (exit 0, which expect-failure.sh reports as a control that did not fire).`);
    process.exit(0);
  }
  const caught = renderFidelityBreaches(doc, seeded.html).filter((b) => b.kind === "coverage-text-dropped" && b.id.startsWith(seeded.module));
  console.log(`Seeded render-seam loss (#1041) over ${path}: removed ${seeded.module}'s coverage text "${seeded.dropped.slice(0, 80)}" from the rendered report.`);
  if (caught.length === 0) {
    console.log("SEED MISSED — the check did not report the dropped row (exit 0, so the control goes red).");
    process.exit(0);
  }
  console.error(`GATE FAIL (seeded, as required) — ${caught.map((b) => `${b.kind} ${b.id}`).join("; ")}`);
  process.exit(1);
}

// #1417: the SARIF venue gets the same not-assessed-CWE check as the report, from the same document.
const sarif = toSarif(doc.findings, doc.coverage ? { coverage: doc.coverage } : { coverageAbsent: "validate-render-fidelity: the document carries no coverage ledger" }, { auditContext: doc.auditContext, baseline: doc.baseline, conservation: doc.conservation, readiness: doc.readiness, readinessDiff: doc.readinessDiff });
const breaches = [...renderFidelityBreaches(doc, html), ...sarifNotAssessedCweBreaches(doc, sarif)];

console.log(`Render-seam fidelity (#1435) over ${path}: ${doc.findings.length} finding(s), ${doc.findings.filter((f) => f.confidence === "N/A").length} of them not-assessed rows, and ${doc.coverage?.length ?? 0} coverage-ledger row(s) (#1555).`);
if (breaches.length === 0) {
  console.log("GATE PASS — every finding's and coverage row's own words reach the rendered report, or the omission is disclosed with the right count.");
  process.exit(0);
}
console.error(`\nGATE FAIL — ${breaches.length} row(s) lost content at the render seam:`);
for (const b of breaches) console.error(`  ${b.kind.toUpperCase()}  ${b.id} — ${b.detail}`);
process.exit(1);
