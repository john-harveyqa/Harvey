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
// REASON: no planted lookalike scores the guard for suites in child workspaces. A full run of a repository with a child workspace takes the per-workspace path, which this scorer mirrors and which does not call that guard; the command reaches it only under --detect-only, --stub-check or --single-workspace.
// KIND: empirical
// PROVENANCE: MEASURED 2026-12-25 — a planted root with a tested child package planned two workspaces, and its lookalike passed with the guard removed from the decision
// FALSIFIER: test -f src/mutation-workspace-runner.ts || exit 127; grep -q "detectWorkspaceTestSuites" src/mutation-workspace-runner.ts
// TOUCHES: src/m8-suite-absence-corpus.ts, src/mutation-workspace-runner.ts
// A tree scanned at a folder inside it: the rest of the tree is what surrounds the target in its repository.
const SCANNED_FOLDER: Readonly<Record<string, string>> = { "root-suite-app": "apps/web/" };

export function scoreM8SuiteAbsenceCorpus(tier: "free" | "connected", corpus: readonly CorpusEntry[] = CORPUS) {
  const prefix = `m8-suite-absence/${tier}/`;
  const root = `${SUITE_ABSENCE_ROOT}/${tier}`;
  const pairs = moduleRows(corpus, "M8").filter((e) => e.location.startsWith(prefix)).map((e) => {
    const [tree, ...inTree] = e.location.slice(prefix.length).split("/");
    const folder = join(REPO_ROOT, root, tree!);
    const scanned = SCANNED_FOLDER[tree!] ?? "";
    return { findings: tierFromConfidence(suiteAbsenceFindings(join(folder, scanned), folder)), entries: [{ ...e, location: inTree.join("/").slice(scanned.length) }] };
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
