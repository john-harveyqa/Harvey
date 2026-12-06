// GitLab #2617: a target whose directory links form a loop (`ignored/loop -> ../linked` with `linked/back -> ../ignored`)
// made the scan scope copy refuse, and quick-scan exited 1 with no output, so the client got no diagnosis at all.
//
// Operator ruling 2026-12-06 (criterion 3 of that issue): the refusal is kept and disclosed; no link is dropped. !477 tried
// leaving one link of each loop out of the copy, and in four review rounds every rule for choosing that link let product
// code leave the mechanical scan while the report called it assessed. So the copy is not built, the mechanical scan and
// every pass inside it are recorded as not assessed with the looping links named, and the passes that read the target in
// place (src/cli/quick-scan.ts) run as they do for any other target. Only quick-scan opts in: every other caller of the
// copy still refuses.

import { createHash } from "node:crypto";
import type { Finding } from "../findings.js";
import { SourceCopyError } from "../source-copy.js";
import { runMechanicalScanDetailed, type MechanicalSourcePopulation } from "./mechanical.js";
import { encodedTargetPath } from "./target-path-identity.js";

const SHOWN_IN_ROW = 10;
const SHOWN_IN_REASON = 5;

const shownLinks = (links: readonly string[], shown: number): string =>
  links.slice(0, shown).map(encodedTargetPath).join(", ") + (links.length > shown ? `, and ${links.length - shown} more` : "");

/** What quick-scan reads from a mechanical scan, when the scan did not run because its scope copy met a link loop. */
interface UnstagedMechanicalScan {
  readonly findings: Finding[];
  readonly sourcePopulation: MechanicalSourcePopulation;
  readonly unreadablePaths: readonly string[];
  readonly unassessedAliases: readonly [];
  readonly unadmittedPaths: readonly string[];
  /** The M1 dimension's not-assessed reason and what answers it; the M5 and M6 rows say which of their passes it stopped. */
  readonly notAssessed: { readonly reason: string; readonly needs: string; readonly m5Note: string; readonly m6Reason: string };
}

function unstagedMechanicalScan(links: readonly string[]): UnstagedMechanicalScan {
  const count = `${links.length} directory link${links.length === 1 ? "" : "s"}`;
  const reason = `The mechanical (M1) scan did not run: ${count} in the target form a loop (${shownLinks(links, SHOWN_IN_REASON)}), so the scratch copy that scan reads was not built and no file was admitted to it. M1-LOOP-00 names each link.`;
  const empty = createHash("sha256").update(JSON.stringify([])).digest("hex");
  const row: Finding = {
    id: "M1-LOOP-00",
    title: `Mechanical (M1) scan not run: ${count} in the target form a loop`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — mechanical scan not run: directory links in the target form a loop",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey's mechanical scan reads a scratch copy of the target that keeps each directory link as a link. Each of these directory links leads back, directly or through the others, into a folder it sits in, so a copy holding them would hold a loop that a tool walking it could follow without end: ${shownLinks(links, SHOWN_IN_ROW)}. `
      + "The copy was not built and no link was left out to make one, so the mechanical scan did not run and none of its passes read any file of this target: "
      + "M1's secret (Git history included), dependency advisory, supply-chain, Semgrep, configuration and source-rule checks, the M5 review-tier source rules, the M6 hand-rolled indicators and other-language coverage check, and the M8 vacuous-assertion check. "
      + "The passes that read the target in place are not stopped by this loop, and each reports its own result in its own row: duplication (M4), the M5 density grade, performance (M7), the test-file census (M8), framework boundaries (M9) and the schema inventory (M10).",
    impact: "M1 has no hygiene grade for this run and produced no mechanical finding, so an absence of M1 findings here is not assessed, not clean. The same holds for the M5 review-tier signals, the M6 indicators and the M8 vacuous-assertion signals.",
    fix: "Remove the loop: delete one of the named links, or point it at a folder outside the loop, then rerun the scan.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
  return {
    findings: [row],
    sourcePopulation: {
      schema: 1,
      namespace: "mechanical-context/target-relative-posix-paths/v1",
      admitted: { files: 0, pathsSha256: empty },
      productJsTs: { files: 0, pathsSha256: empty },
      provenance: "MEASURED in this run: the scan scope copy refused to stage the target because the named directory links lead back into a folder they sit in, directly or through each other. The mechanical scan context was never built, so its source population is empty.",
      falsifier: "Remove the loop (delete one of the named links, or point it at a folder outside the loop), rerun quick-scan, and the mechanical source-population receipt counts the admitted files.",
    },
    unreadablePaths: [],
    unassessedAliases: [],
    unadmittedPaths: [],
    notAssessed: {
      reason,
      needs: "remove the directory-link loop M1-LOOP-00 names (delete one of its links, or point it outside the loop), then rerun the scan",
      m5Note: `In this run only the density rules read these files, in place: the M5 review-tier rules (exception flow, type escapes, hard-coded deployment values, unused CSS and the other-language rules) run inside the mechanical scan, which did not run (${count} in the target form a loop; M1-LOOP-00 names each), so an absence of review-tier signals is not assessed.`,
      m6Reason: `The M6 indicators run inside the mechanical scan, which did not run: ${count} in the target form a loop (${shownLinks(links, SHOWN_IN_REASON)}); M1-LOOP-00 names each link.`,
    },
  };
}

/**
 * quick-scan's mechanical scan. A scope copy refused for a directory-link loop becomes a not-assessed result naming the
 * looping links, where it used to end the run with exit 1 and no output; any other failure still ends the run.
 */
export async function runMechanicalScanOrDiscloseLoop(
  options: Parameters<typeof runMechanicalScanDetailed>[0],
): Promise<Awaited<ReturnType<typeof runMechanicalScanDetailed>> | UnstagedMechanicalScan> {
  try {
    return await runMechanicalScanDetailed(options);
  } catch (error) {
    if (!(error instanceof SourceCopyError) || error.loopLinks === undefined) throw error;
    return unstagedMechanicalScan(error.loopLinks);
  }
}
