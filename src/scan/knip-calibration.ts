// #1448 — the venue that scores the five M5 knip answer-key rows (M5-P-DEAD-EXPORT, M5-P-DEAD-FILE,
// M5-N-NEXT-MAGIC, M5-N-DYNAMIC-REF, M5-N-PUBLIC-API). src/cli/dry-run.ts runs no knip, so the committed
// artifact holds none of their findings, and src/cli/quality-scan.test.ts runs knip only over repositories
// it writes itself (a runner proof, not a scoring of these rows). Here the real quality-scan CLI runs
// over the `dead/` + `pages/` fixture subtree of targets/calibration, copied to a scratch directory so
// the scan can also be run over a copy with the planted export deleted: that deletion is the dark control.
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildCoverageMatrix, type CorpusEntry, type CoverageMatrix } from "./calibration.js";
import type { Finding } from "../findings.js";

/** The taxonomy knipToFindings stamps on every finding these rows score; the effectiveness inventory binds the rows to quality:knip through it (#1605). */
export const KNIP_FINDING_TAXONOMY = "M5 — Slop / dead code";
const KNIP_ROW_IDS: readonly string[] = ["M5-P-DEAD-EXPORT", "M5-P-DEAD-FILE", "M5-N-NEXT-MAGIC", "M5-N-DYNAMIC-REF", "M5-N-PUBLIC-API"];
// The subtree knip needs to reproduce the rows: its own config, the package.json whose `exports` makes
// dead/index.ts a public entry, the dead/ fixtures, and the Next pages/ convention file.
const FIXTURE_ENTRIES = ["dead", "pages", "knip.json", "package.json"] as const;
const PLANTED_EXPORT = /\n\/\/ PLANTED \(M5-P-DEAD-EXPORT\)[\s\S]*$/;

export function knipCalibrationRows(corpus: readonly CorpusEntry[]): CorpusEntry[] {
  return corpus.filter((e) => KNIP_ROW_IDS.includes(e.id));
}

/** Runs quality-scan over the knip fixture subtree and scores the knip rows; `darkenPlantedExport` deletes dead/orphan.ts's dead export first. */
export function scoreKnipCalibration(repoRoot: string, corpus: readonly CorpusEntry[], darkenPlantedExport: boolean): CoverageMatrix {
  const rows = knipCalibrationRows(corpus);
  const scratch = mkdtempSync(join(tmpdir(), "harvey-knip-calibration-"));
  try {
    const target = join(scratch, "target");
    for (const entry of FIXTURE_ENTRIES) cpSync(join(repoRoot, "targets", "calibration", entry), join(target, entry), { recursive: true });
    if (darkenPlantedExport) {
      const orphan = join(target, "dead", "orphan.ts");
      const source = readFileSync(orphan, "utf8");
      if (!PLANTED_EXPORT.test(source)) throw new Error("dead/orphan.ts no longer carries the planted M5-P-DEAD-EXPORT block, so the dark control has nothing to delete");
      writeFileSync(orphan, source.replace(PLANTED_EXPORT, "\n"));
    }
    const out = join(scratch, "quality.json");
    // Literal launcher and entry, run from repoRoot: the effectiveness route graph follows a spawn only when the
    // executable and the entry script are literals, and that is what binds quality:knip to this venue (#1605).
    // GitLab #2349, 373-R1-4: Harvey's own calibration fixture is vouched for, so the five M5 knip rows are scored at the
    // full tier on a host with no sandbox (Linux CI) as well; on macOS knip still runs in the sandbox.
    execFileSync("tools/harvey-tsx", ["src/cli/quality-scan.ts", target, "--trusted-checkout", "--out", out], { cwd: repoRoot, stdio: ["ignore", "ignore", "pipe"], timeout: 10 * 60_000 });
    const scanned = JSON.parse(readFileSync(out, "utf8")) as Finding[];
    return buildCoverageMatrix(scanned, rows);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
