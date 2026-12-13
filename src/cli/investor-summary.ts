// The investor-ready summary of a Full engagement (GitLab #2900). See src/investor-summary.ts for the design.
//
//   tools/harvey-tsx src/cli/investor-summary.ts <findings.json> [outDir] --connected --dynamic [--html-only]
//        -> investor-summary.html, investor-summary.pdf and investor-summary.figures.json in outDir, beside the full
//           report that `node report-template/render.mjs <findings.json> [outDir]` writes there
//
//   tools/harvey-tsx src/cli/investor-summary.ts sample            regenerate the committed synthetic sample
//   tools/harvey-tsx src/cli/investor-summary.ts sample --check    exit 1 when the committed sample has drifted
//
// The tier flags are run-audit's and declare the engagement's tier. Without both, nothing is read and nothing is written:
// a lower tier is refused with the reason. The resolved / persistent / new section is printed when the findings document
// carries the comparison `run-audit --baseline` wrote into it; this command takes no `--baseline` of its own and refuses one.

import "./sync-stdio.js";
import { resolve } from "node:path";
import { runInvestorSummary } from "../investor-summary-command.js";

process.exit(await runInvestorSummary(process.argv.slice(2), {
  root: resolve(import.meta.dirname, "../.."),
  log: (line) => console.log(line),
  error: (line) => console.error(line),
}));
