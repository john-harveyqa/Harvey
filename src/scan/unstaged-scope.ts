// GitLab #2617: a target whose directory links form a loop (`ignored/loop -> ../linked` with `linked/back -> ../ignored`)
// made the scan scope copy refuse, and quick-scan exited 1 with no output, so the client got no diagnosis at all.
//
// Operator ruling 2026-12-06 (criterion 3 of that issue): the refusal is kept and disclosed; no link is dropped. !477 tried
// leaving one link of each loop out of the copy, and in four review rounds every rule for choosing that link let product
// code leave the mechanical scan while the report called it assessed. So the copy is not built, the mechanical scan and
// every pass inside it are recorded as not assessed with the looping links named, and the passes that read the target in
// place (src/cli/quick-scan.ts) run as they do for any other target, unless the loop makes the target's logical tree too
// large for them (below). Only quick-scan opts in: every other caller of the copy still refuses.

import { createHash } from "node:crypto";
import type { Finding } from "../findings.js";
import { readEntriesSafe, statSafe, WalkedFolders } from "../fs-walk.js";
import { SourceCopyError } from "../source-copy.js";
import { runMechanicalScanDetailed, type MechanicalSourcePopulation } from "./mechanical.js";

const SHOWN_IN_REASON = 5;

// GitLab !481 481-S1-2: on main the refusal ended quick-scan before any in-place pass, and those passes follow directory
// links, so a link mesh multiplies every file (a 6-folder mesh: a 4.2 GB out-of-memory abort with no output; a 5-folder
// mesh: 6 files counted as 327). They run only while a walk that follows links the way they do (WalkedFolders, `.git` and
// `node_modules` skipped) stays within LOGICAL_PER_DISTINCT logical entries per distinct file or folder, plus
// LOGICAL_SLACK; the walk stops at the first entry past that, so its own cost is bounded by the same budget.
// MEASURED 2026-12-06 (logical / distinct entries): the issue's tree 16/8, the !477 shapes 11/5, 14/5 and 9/4, 400
// two-link loops among 400 decoys 5200/2400, 1000 of them 13000/6000, ordinary aliases at most 1.4 per entry; link meshes
// of 3, 4, 5, 6 and 7 folders 49/7, 261/9, 1631/11, 11743/13 and 95901/15. A ring of k links (three files a folder) reads
// about k + 0.25 per entry (rings of 2 to 6: 18/8, 39/12, 68/16, 105/20, 150/24), so a ring of three links stays within the
// budget at any size and a ring of four only while its folders are small. The slack keeps a tree of a few entries from
// tripping on its own links.
const LOGICAL_PER_DISTINCT = 4;
const LOGICAL_SLACK = 16;

/** The walk's counts where it passed the budget, or undefined when the whole logical tree stays within it. */
function logicalTreeOverBudget(root: string): { logical: number; distinct: number } | undefined {
  const walked = new WalkedFolders(root);
  const distinct = new Set<string>();
  let logical = 0;
  let over = false;
  const walk = (dir: string): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(dir);
    } catch {
      return; // A folder the audit may not list is the in-place passes' to name (M1-UNREAD-00).
    }
    for (const entry of listing.entries) {
      if (over) return;
      if (entry.name === ".git" || entry.name === "node_modules") continue;
      logical++;
      const info = statSafe(entry.path);
      distinct.add(info ? `${info.dev}:${info.ino}` : entry.path);
      if (logical > LOGICAL_PER_DISTINCT * distinct.size + LOGICAL_SLACK) {
        over = true;
        return;
      }
      if (entry.isDirectory && walked.enter(entry)) walk(entry.path);
    }
  };
  walk(root);
  return over ? { logical, distinct: distinct.size } : undefined;
}

/** What quick-scan reads from a mechanical scan, when the scan did not run because its scope copy met a link loop. */
interface UnstagedMechanicalScan {
  readonly findings: Finding[];
  readonly sourcePopulation: MechanicalSourcePopulation;
  readonly unreadablePaths: readonly string[];
  readonly unassessedAliases: readonly [];
  readonly unadmittedPaths: readonly string[];
  /**
   * The M1 dimension's not-assessed reason and what answers it; the M5 and M6 rows say which of their passes it stopped.
   * `inPlace` is set when the in-place passes must not run either, with the reason their rows carry.
   */
  readonly notAssessed: { readonly reason: string; readonly needs: string; readonly m5Note: string; readonly m6Reason: string; readonly inPlace?: string };
}

/** `links` arrive masked and encoded (SourceCopyError.loopLinks), so they are joined as they are. */
function unstagedMechanicalScan(links: readonly string[], overBudget: { logical: number; distinct: number } | undefined): UnstagedMechanicalScan {
  const count = `${links.length} directory link${links.length === 1 ? "" : "s"}`;
  const all = `M1-LOOP-00 names all ${links.length}`;
  const shown = links.length > SHOWN_IN_REASON ? `the first ${SHOWN_IN_REASON}: ${links.slice(0, SHOWN_IN_REASON).join(", ")}` : links.join(", ");
  const reason = `The mechanical (M1) scan did not run: ${count} in the target form a loop (${shown}), so the scratch copy that scan reads was not built and no file was admitted to it. ${all}.`;
  const inPlace = overBudget && `The passes that read the target in place did not run either. Following its directory links, which form a loop (${all}), a walk of the target reached ${overBudget.logical} files and folders that are only ${overBudget.distinct} distinct ones (.git and node_modules not counted), and stopped there: the budget is ${LOGICAL_PER_DISTINCT} per distinct file or folder plus ${LOGICAL_SLACK}. Read in place, each file would be read and counted many times over, so duplication (M4), the source rules (M5), performance (M7), the test-file census (M8), framework boundaries (M9), the schema inventory (M10) and the codebase size are not assessed, rather than reported on inflated counts.`;
  const empty = createHash("sha256").update(JSON.stringify([])).digest("hex");
  const row: Finding = {
    id: "M1-LOOP-00",
    title: `Mechanical (M1) scan not run: ${count} in the target form a loop`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — mechanical scan not run: directory links in the target form a loop",
    // The mechanical scan did not run (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey's mechanical scan reads a scratch copy of the target that keeps each directory link as a link. Each of these ${count} leads back, directly or through the others, into a folder it sits in, so a copy holding them would hold a loop that a tool walking it could follow without end: ${links.join(", ")}. `
      + "The copy was not built and no link was left out to make one, so the mechanical scan did not run and none of its passes read any file of this target: "
      + "M1's secret (Git history included), dependency advisory, supply-chain, Semgrep, configuration and source-rule checks, the M5 review-tier source rules, the M6 hand-rolled indicators and other-language coverage check, the M8 vacuous-assertion check, and the M11 read of the GitHub Actions workflow files. "
      + (inPlace || "The passes that read the target in place are not stopped by this loop, and each reports its own result in its own row: duplication (M4), the M5 density grade, performance (M7), the test-file census (M8), framework boundaries (M9) and the schema inventory (M10)."),
    impact: inPlace
      ? "No module produced a result for this target in this run, so an absence of findings anywhere in it is not assessed, not clean."
      : "M1 has no hygiene grade for this run and produced no mechanical finding, so an absence of M1 findings here is not assessed, not clean. The same holds for the M5 review-tier signals, the M6 indicators and the M8 vacuous-assertion signals.",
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
      m5Note: `In this run only the graded dead-code checks read these files, in place. The checks for lower-confidence findings (exception flow, type escapes, hard-coded deployment values, unused CSS and other languages) did not run, because the main scan did not run (${count} in the target form a loop; ${all}). Listing no such finding does not mean there is none.`,
      m6Reason: `The M6 indicators run inside the mechanical scan, which did not run: ${count} in the target form a loop (${shown}). ${all}.`,
      ...(inPlace ? { inPlace } : {}),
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
    return unstagedMechanicalScan(error.loopLinks, logicalTreeOverBudget(options.dir));
  }
}
