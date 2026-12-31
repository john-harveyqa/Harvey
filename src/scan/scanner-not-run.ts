// GitLab #1655: one definition of "a scanner this gate scores did not run", shared by every gate that
// SCORES findings. A not-run row is the disclosure that the pass never completed, never evidence that
// it found nothing; scoring it produces misses that read as a detector regression (#1475: CI printed
// "0/39" over a Semgrep pass that never started). On the engagement path the row is the correct
// deliverable; on a measurement path it invalidates the measurement, so the gate exits 2 (could not
// measure, not "measured and failed") before it prints a score.
//
// Only rows that mean "the scanner did not complete" belong here. Scope and coverage disclosures that
// share the `-00` suffix (M1-LANG-00, SUP-SCOPE-00, ...) describe what a completed scan could not
// assess, so refusing on them would halt every gate on a legitimate run.
import type { Finding } from "../findings.js";

export const SCANNER_NOT_RUN_IDS: readonly string[] = ["SEM-00", "SEC-TH-00", "SEC-GL-00"];

export function scannerNotRunRows(findings: readonly Finding[]): Finding[] {
  return findings.filter((f) => SCANNER_NOT_RUN_IDS.includes(f.id));
}

/**
 * GitLab#3519: the message for a gate whose run carries the scan's own warning about this machine's credential testing.
 * The scan ran, so this is no not-run row: the machine is at fault, not a detector.
 */
export function untrustedCredentialTesting(findings: readonly Finding[]): string | undefined {
  const row = findings.find((f) => f.id === "SEC-TH-CANARY-00");
  return row && `ENVIRONMENTAL: this host's credential verification is untrustworthy, so its credential rows are not a detector result (GitLab #3519). ${row.id}: ${row.evidence}`;
}

/** Exit 2 naming every not-run row; returns normally only when every scored scanner ran. */
export function haltIfScannerDidNotRun(findings: readonly Finding[], gate: string, scope?: string): void {
  const notRun = scannerNotRunRows(findings);
  if (!notRun.length) return;
  console.error(`\n✗ THE SCAN DID NOT RUN${scope ? ` (${scope})` : ""} — ${gate} measured nothing, so no score follows (GitLab #1655).`);
  for (const f of notRun) console.error(`  ${f.id}: ${f.evidence}`);
  console.error("  Fix the named failure (exit code / signal / missing binary / registry fetch) and re-run this gate.");
  process.exit(2);
}
