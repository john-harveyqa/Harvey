import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { suiteAbsenceFindings } from "./mutation-workspace-runner.js";
import { buildCoverageMatrix, CORPUS, type CorpusEntry } from "./scan/calibration.js";
import { digestTree, moduleRows, tierFromConfidence } from "./scan/module-corpora.js";

// Kept outside src/scan: an import of the workspace runner from a producer file brings the whole mutation
// runner into the source-text walk (src/evidence-source-text.test.ts).
const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));

// ---------------------------------------------------------------------------------------------
// M8 — suite absence over planted project trees. Each tree is scored against its own row alone, so
// an entry's location is read relative to its tree and no finding is relabelled.
// ---------------------------------------------------------------------------------------------
const SUITE_ABSENCE_ROOT = "src/scan/__fixtures__/m8-suite-absence";

export function scoreM8SuiteAbsenceCorpus(tier: "free" | "connected", corpus: readonly CorpusEntry[] = CORPUS) {
  const prefix = `m8-suite-absence/${tier}/`;
  const root = `${SUITE_ABSENCE_ROOT}/${tier}`;
  const pairs = moduleRows(corpus, "M8").filter((e) => e.location.startsWith(prefix)).map((e) => {
    const [tree, ...inTree] = e.location.slice(prefix.length).split("/");
    return { findings: tierFromConfidence(suiteAbsenceFindings(join(REPO_ROOT, root, tree!))), entries: [{ ...e, location: inTree.join("/") }] };
  });
  return {
    id: "m8-suite-absence",
    rows: pairs.flatMap((pair) => buildCoverageMatrix(pair.findings, pair.entries).rows),
    pairs,
    inputs: [digestTree(root)],
    producer: "src/mutation-workspace-runner.ts#suiteAbsenceFindings over src/mutation-scan.ts#noTestSuiteFinding",
    tool: "Harvey's suite-absence check at this revision (no test is run)",
  };
}
