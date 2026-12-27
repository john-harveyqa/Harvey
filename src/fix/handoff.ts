// Client handoff section (design §1.5). The engagement report's fix summary: every approved finding as
// a row — PR'd, delivered-inert-pending-transport, awaiting an implementer, downgraded, blocked, or
// aborted — never an omission. A downgraded fix is a ROW WITH A REASON, not a silent drop (CLAUDE.md:
// silent omission is worse than a wrong status). It carries the merge-order advisory (§4) alongside, so
// the client gets finding id → status → PR link → verification → recommended merge order in one place.

import { withholdReportMachinePaths } from "../machine-paths.js";
import type { HANDOFF_STATUSES, Severity } from "../findings.js";
import { emitMergeOrder, scheduleFixes, type MergeOrder, type ScheduleNode } from "./schedule.js";

// The delivery/decision state of one approved fix: HANDOFF_STATUSES in ../findings.ts, where findings
// admission reads it without pulling this module into the scanner's import closure.
export type HandoffStatus = (typeof HANDOFF_STATUSES)[number];

// Statuses that will become a PR — the ones the merge order sequences.
const DELIVERABLE: ReadonlySet<HandoffStatus> = new Set(["pr-opened", "verified-inert", "awaiting-implementer"]);

interface HandoffRow {
  findingId: string;
  status: HandoffStatus;
  severity?: Severity;
  prUrl?: string;
  verification?: string; // how it was verified (or why not), verbatim
  reason?: string; // downgrade / block / abort / not-approved reason
  mergeRank?: number; // 1-based position in the merge order, deliverable rows only
}

interface FixHandoff {
  client: string;
  baselineCommit: string;
  rows: HandoffRow[];
  mergeOrder: MergeOrder;
}

// One approved finding's outcome, as the caller (the CLI, or a future transport-integrated runner)
// resolved it. `files` feeds the merge scheduler; it is only read for DELIVERABLE statuses.
export interface FixOutcomeSummary {
  findingId: string;
  severity: Severity;
  bftb: number;
  files: string[];
  status: HandoffStatus;
  prUrl?: string;
  verification?: string;
  reason?: string;
}

interface HandoffInputs {
  client: string;
  baselineCommit: string;
  outcomes: FixOutcomeSummary[]; // every approved finding, each already resolved to a status
  notApproved?: string[]; // findings present but not client-approved — listed for transparency
  targetDir?: string; // the audited tree: a path inside it is written from its root
}

export function assembleHandoff(input: HandoffInputs): FixHandoff {
  const deliverable = input.outcomes.filter((o) => DELIVERABLE.has(o.status) && o.files.length > 0);
  const nodes: ScheduleNode[] = deliverable.map((o) => ({ findingId: o.findingId, severity: o.severity, bftb: o.bftb, files: o.files }));
  const mergeOrder = emitMergeOrder(scheduleFixes(nodes), nodes);
  const rankOf = new Map(mergeOrder.order.map((id, i) => [id, i + 1]));

  const rows: HandoffRow[] = input.outcomes.map((o) => ({
    findingId: o.findingId,
    status: o.status,
    severity: o.severity,
    prUrl: o.prUrl,
    verification: o.verification,
    reason: o.reason,
    mergeRank: rankOf.get(o.findingId),
  }));
  for (const id of input.notApproved ?? []) {
    rows.push({ findingId: id, status: "not-approved", reason: "present in findings but not client-approved for this engagement" });
  }
  const fixHandoff: FixHandoff = { client: input.client, baselineCommit: input.baselineCommit, rows, mergeOrder };
  // GitLab #3536: the handoff is the client's document, so it takes the report's machine-path policy.
  const cleaned = withholdReportMachinePaths({ fixHandoff }, { treeRoots: input.targetDir ? [input.targetDir] : [] }).document.fixHandoff;
  // The ids stay as the findings document holds them: this is folded into that document, and the report's pass then
  // rewrites a finding and every row that names it in one call. Rewritten here alone, the two could differ.
  return { ...cleaned, rows: cleaned.rows.map((row, i) => ({ ...row, findingId: rows[i]!.findingId })), mergeOrder: { ...cleaned.mergeOrder, order: mergeOrder.order } };
}
