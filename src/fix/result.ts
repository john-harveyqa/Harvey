// Fix outcome record + PR rendering. The PR is the unit of delivery, so its
// body is generated deterministically from the result. See
// docs/design/fix-implementation.md §5 (FixResult) and §7 (PR conventions).

import { createHash } from "node:crypto";
import { leftoversNote } from "../client-run-group.js";
import type { Finding, MaskedName } from "../findings.js";
import { printedNames } from "../scan/evidence-label.js";
import { heldCredentials, redactSecrets } from "../secret-redact.js";
import { heldRedactor, redactTerminalLine, redactTerminalText } from "../terminal-controls.js";
import type { EscalationTier, FixPlan } from "./plan.js";
import { checkPushRef } from "./rails.js";
import type { CommandRun, VerificationEvidence } from "./verify.js";

export type FixOutcome = "pr-opened" | "recommend-only" | "aborted";

export interface FixResult {
  findingId: string;
  outcome: FixOutcome;
  plan: FixPlan;
  branch?: string; // fixBranch(findingId)
  prUrl?: string; // draft PR
  evidence?: VerificationEvidence;
  tiersUsed: EscalationTier[]; // e.g. ["cheap","standard"] — cost/quality telemetry
  flagshipReview?: { verdict: "approved" | "rejected"; notes: string }; // Security category only
  downgradeOrAbortReason?: string;
  railEvents: string[]; // any rail checks that fired, even non-fatal ones
}

// The name, without its extension, of a file the fix tier writes for a finding (GitLab #3915). An id in Harvey's plain
// upper-case shape names its file as before. Any other id can hold a path separator, `..`, a control or a second spelling
// that differs only by case (one file on macOS), so it keeps a readable part and takes a hash of the id as written.
const PLAIN_ARTIFACT_ID = /^[A-Z0-9]+(?:[._-][A-Z0-9]+)*$/;
const MAX_ID_IN_FILE_NAME = 80;
export function fixArtifactStem(id: string): string {
  const shown = redactTerminalLine(id);
  if (shown === id && id.length <= MAX_ID_IN_FILE_NAME && PLAIN_ARTIFACT_ID.test(id)) return id;
  const readable = shown.slice(0, MAX_ID_IN_FILE_NAME).replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "_");
  // `~` is in no plain id, so the two forms never meet. UTF-16 keeps apart ids UTF-8 would not (a lone surrogate).
  return `${readable}~${createHash("sha256").update(Buffer.from(id, "utf16le")).digest("hex").slice(0, 32)}`;
}

// GitLab #3923: by operator ruling an id keeps `harvey/fix/<id>`, slash or not, wherever git and the push rail take that
// name. So two ids differing only by letter case are one branch on a file system that ignores case, and of `a` and `a/b`
// only one branch can exist: git refuses the second push. Every other id is hashed: one already written as a hashed name
// ends (it would take another id's branch), one that is not well-formed text, and one too long to be a ref's file name.
const HASHED_TAIL = /\+[0-9a-f]{32}$/i;
// A ref is a file, and git writes `<name>.lock` beside it: a file name's 255 bytes, less the suffix.
const MAX_REF_NAME_BYTES = 250;
export function fixBranch(findingId: string): string {
  const written = `harvey/fix/${findingId}`;
  const bytes = Buffer.from(findingId);
  // A lone surrogate reaches git as U+FFFD, which is another id's branch.
  const reachesGit = bytes.length <= MAX_REF_NAME_BYTES && bytes.toString() === findingId;
  if (reachesGit && !HASHED_TAIL.test(findingId) && checkPushRef(written).ok) return written;
  return `harvey/fix/${fixArtifactStem(findingId).replace("~", "+").replace(/\.{2,}/g, "_")}`;
}

/** The fix commit's message (GitLab #2442): fixed by the finding, so the live push rebuilds the commit the evidence names. */
export function fixCommitMessage(findingId: string): string {
  return `Fix Harvey finding ${redactTerminalLine(findingId)}\n`;
}

// GitLab #3846: these leave for the client's repository host. redactTerminalLine also keeps each field on one line.
export function prTitle(finding: Finding, summary: string, maskedNames: readonly MaskedName[] = []): string {
  const posted = printedNames([], maskedNames)({ id: finding.id, summary });
  return `[${redactTerminalLine(posted.id)}] ${redactTerminalLine(posted.summary)}`;
}

/** Client text for a document: the shared credential redaction with held values, terminal controls out, lines kept. */
export function redactClientText(text: string): string {
  return redactTerminalText(text, heldRedactor(heldCredentials(), redactSecrets));
}

function clientCheckRow(c: CommandRun): string {
  const command = redactClientText(c.command);
  const note = leftoversNote(c.leftovers ?? []);
  const left = note === undefined ? "" : `. ${redactTerminalLine(note)}`;
  if (c.skipped) return `| \`${command}\` | skipped — ${c.skipped}${left} |`;
  const status = c.exitCode === 0 ? "exit 0" : `exit ${c.exitCode}`;
  return `| \`${command}\` | ${status}, ${Math.round(c.durationMs / 1000)}s${left} |`;
}

// §7 PR body template, filled from the result. The rollback paragraph is
// mandatory and must be true — it's the enforcement mirror of rail 3.1(6).
export function renderPrBody(held: FixResult, heldFinding: Finding, operator: string, maskedNames: readonly MaskedName[] = []): string {
  // GitLab#4095: the body is posted on the client's repository host. The recorded names leave the inputs first, so the
  // credential redaction below never cuts one in half.
  const { result, finding } = printedNames([], maskedNames)({ result: held, finding: heldFinding });
  const ev = result.evidence;
  const { plan } = result;
  const filesTouched = [...plan.blastRadius.files, ...plan.blastRadius.createdFiles].map((file) => redactTerminalLine(file)).join(", ") || "(none recorded)";

  const preExisting = ev?.clientChecks
    .filter((c) => c.skipped === "pre-existing-failure-on-baseline")
    .map((c) => `\`${redactClientText(c.command)}\``);

  const verificationTable = ev
    ? [
        "| Check | Result |",
        "|---|---|",
        `| Detector \`${redactTerminalLine(ev.detectorBefore.detectorId)}\` before | FIRED |`,
        `| Detector \`${redactTerminalLine(ev.detectorAfter.detectorId)}\` after | ${ev.detectorAfter.fired ? "STILL FIRING" : "clean"} |`,
        ...ev.clientChecks.map(clientCheckRow),
      ].join("\n")
    : "_No verification evidence (fix not implemented)._";

  return `## Fixes finding ${redactTerminalLine(finding.id)} — ${redactTerminalLine(finding.title)}
Severity: ${finding.severity} · Category: ${redactTerminalLine(finding.category)} · Confidence: ${finding.confidence}
Engagement commit: ${ev?.baselineCommit ?? "(unpinned)"}${ev?.fixCommitDate !== undefined ? `\nFix commit: ${ev.worktreeCommit}` : ""}

### What was wrong
${redactClientText(finding.evidence).trim()} — ${redactClientText(finding.impact).trim()}

### What this PR does
${redactClientText(plan.approach)}
Files touched: ${filesTouched}

### Verification
${verificationTable}
Pre-existing failures on baseline (not caused here): ${preExisting && preExisting.length ? preExisting.join(", ") : "none"}
New regression test: ${ev?.newTestAdded === undefined ? "n/a" : redactTerminalLine(ev.newTestAdded)}

### Rollback
Close this PR / revert this single commit. No migrations, no dependency changes,
no config changes are included; reverting restores the exact prior behavior.

---
Generated by Harvey fix-implementation · reviewed by ${operator} before leaving draft.`;
}
