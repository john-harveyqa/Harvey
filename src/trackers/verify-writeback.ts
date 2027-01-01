// Ticket write-back for the fix-verification gate (#883). Consumes a GateReport (src/fix/gate.ts)
// and closes the loop on the tickets findings-to-tickets filed: a verified-resolved finding's
// ticket gets a verification comment and is closed; a regressed finding's ticket is reopened with
// a reintroduction comment. Everything else is a disclosed no-op — in particular an `unverifiable`
// row NEVER closes a ticket (an unrun detector is not a clean detector), and a `persistent` row
// leaves its ticket open without spamming a comment per run.
//
// Structure mirrors findings-to-tickets: planWriteback is PURE (no tracker), so a dry-run provably
// cannot touch the network; writeBackVerification is the only path that writes, goes through the
// same pacer, and records a per-finding outcome — a tracker failure on one ticket is captured and
// disclosed, never silently swallowed and never allowed to abort the rest of the batch unseen.

import { createHash } from "node:crypto";
import type { GateReport, GateResult } from "../fix/gate.js";
import type { MaskedName } from "../findings.js";
import { printedLocations, printedNames } from "../scan/evidence-label.js";
import { legacyClass, mentionsClass } from "./findings-to-tickets.js";
import { makePacer, type Pacer } from "./rate-limit.js";
import type { CreatedRef, TicketState, TicketWriteback, Tracker } from "./types.js";

type WritebackIntent = TicketState | "none";

interface PlannedWriteback {
  findingId: string;
  marker: string;
  legacyMarker?: string; // GitLab #1851: the pre-#1411 marker, looked up when no ticket carries `marker`
  intent: WritebackIntent;
  reason: string;
  comment?: string; // the verification note, present iff intent !== "none"
}

interface WritebackRecord {
  findingId: string;
  marker: string;
  action: WritebackIntent;
  reason: string;
  ticket?: CreatedRef;
  commentCompleted?: boolean;
  error?: string; // the tracker call failed; the batch continued, the failure is disclosed here
}

interface WritebackResult {
  records: WritebackRecord[];
  closed: number;
  reopened: number;
  failed: number;
}

function resolvedComment(r: GateResult, report: GateReport): string {
  return [
    `**Harvey fix-verification: resolved** (${r.findingId})`,
    "",
    `The detector that produced this finding (\`${r.taxonomy}\`) no longer fires at \`${r.location}\` — verified against commit \`${report.commit}\`.`,
    "",
    `Detector re-run: ${r.detail}`,
  ].join("\n");
}

function regressedComment(r: GateResult, report: GateReport): string {
  return [
    `**Harvey fix-verification: reintroduced** (${r.findingId})`,
    "",
    `A prior run verified this finding resolved, but its detector (\`${r.taxonomy}\`) fires again at \`${r.location}\` as of commit \`${report.commit}\`. Reopening.`,
    "",
    `Detector re-run: ${r.detail}`,
  ].join("\n");
}

// Pure: what the gate report implies for each ticket, with a reason for every no-op. Write-back
// acts only on TRANSITIONS — a finding already verified resolved by the prior run is not re-closed,
// so repeated gate runs don't churn tickets.
export function planWriteback(report: GateReport, maskedNames: readonly MaskedName[] = []): PlannedWriteback[] {
  // GitLab #4065: a comment is read in the client's tracker, and its id and detector detail name the path as its location
  // does. All of it prints from one masked copy of the rows; markers and lookups read the rows as held.
  const shown = printedLocations(report.results, printedNames(report.results, maskedNames));
  return report.results.map((r, i): PlannedWriteback => {
    const base = { findingId: r.findingId, marker: r.marker, ...(r.legacyMarker ? { legacyMarker: r.legacyMarker } : {}) };
    switch (r.status) {
      case "resolved":
        return r.previousStatus === "resolved"
          ? { ...base, intent: "none", reason: "already verified resolved by the prior gate run" }
          : { ...base, intent: "closed", reason: "detector no longer fires — verified resolved", comment: resolvedComment(shown[i]!, report) };
      case "regressed":
        return { ...base, intent: "reopened", reason: "previously verified resolved; detector fires again", comment: regressedComment(shown[i]!, report) };
      case "persistent":
        return { ...base, intent: "none", reason: "still detected — ticket stays open" };
      case "unverifiable":
        return { ...base, intent: "none", reason: `cannot be mechanically verified, never closed on faith: ${r.detail}` };
    }
  });
}

export async function writeBackVerification(
  tracker: TicketWriteback & Pick<Tracker, "readBody">,
  report: GateReport,
  opts: { pacer?: Pacer; maskedNames?: readonly MaskedName[] } = {},
): Promise<WritebackResult> {
  const pacer = opts.pacer ?? makePacer();
  const call = <T>(fn: () => Promise<T>) => pacer.run(fn);
  const result: WritebackResult = { records: [], closed: 0, reopened: 0, failed: 0 };
  const bodies = new Map<string, string | undefined>();

  // GitLab #1851: a ticket filed before the per-class M2 taxonomy (#1411) carries only the legacy marker,
  // which every class at one location shares. It is this finding's ticket only when its text names the
  // finding's own class (fileFindings' legacyCovers rule), and it is not closed while another class it
  // names is still open in this report: closing a ticket that tracks a live defect loses the client's record.
  const legacyTicket = async (planned: PlannedWriteback, legacyMarker: string): Promise<{ ticket: CreatedRef } | { leftAlone: string } | undefined> => {
    const hit = await call(() => tracker.findByMarker(legacyMarker));
    if (!hit) return undefined;
    const cls = legacyClass(planned.findingId);
    const shared = `ticket ${hit.id} carries the marker an earlier Harvey version stamped for every class at this location`;
    if (!tracker.readBody) return { leftAlone: `${shared}, and this tracker's ticket text could not be read to check that it names ${cls}, so it was left alone` };
    if (!bodies.has(hit.id)) bodies.set(hit.id, await call(() => tracker.readBody!(hit.id)));
    const body = bodies.get(hit.id);
    if (body === undefined || !mentionsClass(body, cls)) return { leftAlone: `${shared}, but its text does not name ${cls}, so it belongs to another class and was left alone` };
    if (planned.intent === "closed") {
      const open = report.results.filter((o) => o.legacyMarker === legacyMarker && o.status !== "resolved" && legacyClass(o.findingId) !== cls && mentionsClass(body, legacyClass(o.findingId)));
      if (open.length > 0) {
        return { leftAlone: `${shared}, and it also tracks ${open.map((o) => `${legacyClass(o.findingId)} (${o.status})`).join(", ")}, so it was not closed while that class is open` };
      }
    }
    return { ticket: hit };
  };

  for (const planned of planWriteback(report, opts.maskedNames)) {
    if (planned.intent === "none") {
      result.records.push({ findingId: planned.findingId, marker: planned.marker, action: "none", reason: planned.reason });
      continue;
    }
    let ticket: CreatedRef | null = null;
    let commentCompleted = false;
    try {
      ticket = await call(() => tracker.findByMarker(planned.marker));
      let reason = planned.reason;
      if (!ticket && planned.legacyMarker !== undefined) {
        const legacy = await legacyTicket(planned, planned.legacyMarker);
        if (legacy && "leftAlone" in legacy) {
          result.records.push({ findingId: planned.findingId, marker: planned.marker, action: "none", reason: `${planned.reason} — but no ticket found for its marker; ${legacy.leftAlone}` });
          continue;
        }
        if (legacy) {
          ticket = legacy.ticket;
          reason = `${planned.reason} (ticket found by the earlier Harvey version's marker; its text names ${legacyClass(planned.findingId)})`;
        }
      }
      if (!ticket) {
        // No ticket carries this finding's marker — it was never filed (or filed under a different
        // --engagement namespace). Disclosed, not an error: the gate report still records the
        // verification even when there is no ticket to write it to.
        result.records.push({
          findingId: planned.findingId,
          marker: planned.marker,
          action: "none",
          reason: `${planned.reason} — but no ticket found for its marker (not filed, or a different --engagement namespace)`,
        });
        continue;
      }
      const known = ticket;
      const operation = createHash("sha256").update(JSON.stringify([report.engagement, report.commit, planned.marker, planned.intent, planned.comment])).digest("hex");
      const comment = `${planned.comment}\n\n<!-- harvey-writeback:${operation} -->`;
      await call(() => tracker.addComment(known.id, comment));
      commentCompleted = true;
      await call(() => tracker.transitionState(known.id, planned.intent as TicketState));
      result.records.push({ findingId: planned.findingId, marker: planned.marker, action: planned.intent, reason, ticket, commentCompleted });
      if (planned.intent === "closed") result.closed++;
      else result.reopened++;
    } catch (err) {
      result.failed++;
      result.records.push({
        findingId: planned.findingId,
        marker: planned.marker,
        action: "none",
        reason: planned.reason,
        ...(ticket ? { ticket } : {}),
        commentCompleted,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return result;
}
