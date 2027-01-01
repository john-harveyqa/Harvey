// Findings -> tickets orchestration (#736, remainder of #733). Turns a Harvey audit's `Finding[]`
// (src/findings.ts, the shape run-audit --findings-out emits) into tracker items through the
// tracker-agnostic `Tracker` interface (src/trackers/types.ts). The adapters are dumb transport;
// this module owns the mapping, grouping, and idempotency — one place, so every tracker files the
// same content.
//
// Three bounded pieces (the split-off tail — rate-limiting, scoped-token auth intake, a full CLI —
// is tracked separately; see the PR):
//   1. Mapping (findingToTicket): Finding -> title/body/labels. Single source of truth. The body
//      leads with the report's severity/confidence framing — the coverage-honesty brand guardrail:
//      a "Review"-confidence finding must never read as a confirmed one.
//   2. Grouping (planTickets): "flat" = one issue per finding; "grouped" = one epic per finding
//      CATEGORY with each finding a story under it (findings carry no M1–M10 module tag, so
//      `category` is the grouping field that actually exists on a Finding).
//   3. Dedup (fileFindings): every created item is stamped with a STABLE marker derived from the
//      #457 finding-identity model (src/audit-diff.ts), so a re-audit's findByMarker lookup finds
//      the prior ticket and SKIPS it instead of filing a duplicate.
//
// Dry-run is structural, not a flag: planTickets is a PURE function that takes no Tracker, so a
// preview provably cannot touch the network. fileFindings is the only path that writes.

import { withholdReportMachinePaths } from "../machine-paths.js";
import { PartialTrackerWriteError } from "./recovery.js";
import { createHash } from "node:crypto";
import type { Confidence, Finding, Severity, MaskedName } from "../findings.js";
import { findingIdentity, legacyFindingIdentity, type FindingIdentityOptions } from "../audit-diff.js";
import { FIX_WITHHELD_NOTE, renderFixSection } from "./fix-diff.js";
import { makePacer, type Pacer } from "./rate-limit.js";
import { affectedRangeSentence } from "../affected-range.js";
import { printedLocations, printedNames } from "../scan/evidence-label.js";
import type { CreatedRef, ItemInput, Tracker } from "./types.js";

export type Grouping = "flat" | "grouped";

export interface FileOptions extends FindingIdentityOptions {
  grouping?: Grouping; // default "grouped"
  // Disambiguates markers across engagements sharing one tracker (e.g. two clients' audits filed to
  // the same Jira project). Folded into every marker's hash. Default "harvey".
  engagement?: string;
  // #824: the ticket-filing add-on is a PAID-tier product. `paid` is the engagement's tier signal
  // (run-audit's --connected; CLAUDE.md: "paid = a connected engagement"). Default FALSE — fail
  // closed: unless the caller asserts a paid engagement, nothing is filed at all, so a misconfigured
  // free run can never dump indicators into a client's tracker.
  paid?: boolean;
  // #747: when a finding was already filed by a prior run, UPDATE its ticket body/labels instead of
  // skipping it. Default false (the safe re-audit default — never clobber a client's edits/comments
  // unless the operator opts in).
  update?: boolean;
  // #747: rate-limiter for the bulk write. Default paces nothing but backs off on a 429; a caller can
  // pass a configured pacer (spacing/interval) for a large audit against a strict tracker quota.
  pacer?: Pacer;
  // GitLab #4065: the findings document's other rows (documentRows), whose paths a filed finding's sentences may name.
  documentRows?: readonly Finding[];
  // GitLab#4095: the findings document's maskedNames, masked in everything posted.
  maskedNames?: readonly MaskedName[];
}

// One name step for every ticket of a plan, over the same rows the report reads.
const ticketNames = (findings: readonly Finding[], opts: FileOptions): ReturnType<typeof printedNames> =>
  printedNames(withholdReportMachinePaths({ findings: [...findings, ...(opts.documentRows ?? [])] }).document.findings, opts.maskedNames);

// #824: filing eligibility. Free-tier output is Info-severity / Review-confidence *indicators* (M6
// hand-rolled hints, jscpd small-clones, perf heuristics) — too noisy to file into a client's own
// tracker. Two guards, both fail-loud (a dropped finding is returned with a reason, never silently
// discarded):
//   - Content filter (primary): a finding below the filing threshold is excluded whatever the tier.
//   - Availability guard (secondary): on a free-tier engagement the add-on is unavailable — every
//     finding is excluded, even a Confirmed/Critical one.
const NON_FILEABLE_SEVERITIES: readonly Severity[] = ["Info", "Watch"];
const NON_FILEABLE_CONFIDENCES: readonly Confidence[] = ["Review", "N/A"];

interface Exclusion {
  finding: Finding;
  reason: string;
}

// Partition findings into what may be filed and what is held back (with a per-finding reason for
// disclosure). A finding is fileworthy only on a paid engagement AND when its severity is actionable
// (not Info/Watch) AND its confidence is triage-worthy (not Review/N/A).
export function filingEligibility(findings: Finding[], paid: boolean): { fileable: Finding[]; excluded: Exclusion[] } {
  const fileable: Finding[] = [];
  const excluded: Exclusion[] = [];
  for (const f of findings) {
    if (!paid) {
      excluded.push({ finding: f, reason: "free-tier engagement — ticket filing is a paid-tier add-on" });
    } else if (NON_FILEABLE_SEVERITIES.includes(f.severity)) {
      excluded.push({ finding: f, reason: `${f.severity}-severity indicator, below the paid-tier filing threshold` });
    } else if (NON_FILEABLE_CONFIDENCES.includes(f.confidence)) {
      excluded.push({ finding: f, reason: `${f.confidence}-confidence indicator, below the paid-tier filing threshold` });
    } else {
      fileable.push(f);
    }
  }
  return { fileable, excluded };
}

// A single finding mapped to what a tracker item should contain. `marker` is also embedded at the
// end of `body`; it is surfaced separately so the orchestrator can look it up without re-parsing.
interface PlannedTicket {
  finding: Finding;
  shown: Finding; // the finding as a ticket prints it
  title: string;
  body: string; // markdown, marker appended
  labels: string[];
  marker: string;
  // The marker pre-#1411 code stamped on this finding's ticket (shared M2 app-route taxonomy), so a
  // re-audit finds a ticket filed before the rename instead of filing a duplicate. Only M2-APP/EXT rows.
  legacyMarker?: string;
  group: string; // the finding's category; "" in flat mode
}

// A category epic to create in grouped mode (its own dedup marker so a re-audit reuses it).
interface PlannedEpic {
  category: string;
  title: string;
  body: string;
  marker: string;
}

interface TicketPlan {
  grouping: Grouping;
  epics: PlannedEpic[]; // [] in flat mode
  tickets: PlannedTicket[];
  excluded: Exclusion[]; // #824: findings held back by the paid-tier / content gate, with reasons
}

interface FileResult {
  created: { marker: string; ref: CreatedRef }[];
  skipped: { marker: string; ref: CreatedRef }[]; // already filed by a prior run (default re-audit behavior)
  // GitLab #1464: tickets found only by the marker an earlier Harvey version stamped (before M2
  // app-route rows got a per-class taxonomy). The legacy marker carries no class, so one such ticket
  // can be claimed by several current rows. Without --update it only gets a labelled note appended;
  // with --update its body is rewritten like any other already-filed ticket.
  legacyMatched: { marker: string; legacyMarker: string; ref: CreatedRef; action: "appended" | "updated" }[];
  updated: { marker: string; ref: CreatedRef }[]; // #747: already-filed tickets patched under --update
  excluded: Exclusion[]; // #824: findings the gate held back (disclosed, never silently dropped)
  failed: { marker: string; ref?: CreatedRef; stage: string; error: string }[];
  epicsCreated: number;
  epicsReused: number;
  epics: { marker: string; ref: CreatedRef; status: "created" | "reused" }[];
}

// A compact, searchable dedup token. The #457 identity string carries spaces and "::"/"/"
// separators that make a phrase search fragile across GitHub in:body, Jira `text ~`, and Azure
// WIQL CONTAINS; a short hex hash of it is stable across runs (identity is) and clean to search.
function markerFor(prefix: string, key: string): string {
  const hash = createHash("sha1").update(key).digest("hex").slice(0, 12);
  return `<!-- harvey-${prefix}:${hash} -->`;
}

export function findingMarker(
  f: Finding,
  engagement = "harvey",
  identityOptions: FindingIdentityOptions = {},
): string {
  return markerFor("finding", `${engagement}::${findingIdentity(f, identityOptions)}`);
}

// The marker pre-#1411 code stamped on this finding's ticket (the shared M2 app-route taxonomy), or
// undefined for a row that never carried it. fileFindings and fix-verify write-back both look it up.
export function legacyFindingMarker(
  f: Finding,
  engagement = "harvey",
  identityOptions: FindingIdentityOptions = {},
): string | undefined {
  const legacyIdentity = legacyFindingIdentity(f, identityOptions);
  return legacyIdentity ? markerFor("finding", `${engagement}::${legacyIdentity}`) : undefined;
}

function epicMarker(category: string, engagement: string): string {
  return markerFor("epic", `${engagement}::${category}`);
}

// Severity/confidence labels are lowercased and namespaced so a client can filter/triage by them
// and tell Harvey-filed tickets from their own. `needs-triage` on anything not Confirmed keeps the
// confidence framing visible in the label set too, not just the body.
export function ticketLabels(f: Finding): string[] {
  const labels = ["harvey", `harvey:severity:${f.severity.toLowerCase()}`, `harvey:confidence:${f.confidence.toLowerCase()}`];
  if (f.confidence !== "Confirmed") labels.push("harvey:needs-triage");
  return labels;
}

function ticketBody(f: Finding, marker: string, paid: boolean): string {
  const lines: string[] = [`**Severity:** ${f.severity} · **Confidence:** ${f.confidence}`, ""];
  if (f.impact) lines.push(`**Impact:** ${f.impact}`, "");
  lines.push(`**Location:** \`${f.location}\``, "");
  if (f.evidence) lines.push("**Evidence:**", "", f.evidence, "");
  if (f.fix) lines.push("**Fix:** " + f.fix, "");
  if (f.affectedRange) lines.push(affectedRangeSentence(f), "");
  // #825: on a paid engagement, surface the applicable diff under the prose fix — but only if it was
  // mechanically verified (applies cleanly + effect confirmed). An unverified proposal is never filed.
  if (paid && f.suggestedFix?.verified && f.suggestedFix.diff.trim()) lines.push(...renderFixSection(f.suggestedFix));
  // GitLab #3846: only this note goes in a ticket; the report prints every note.
  if (f.note?.includes(FIX_WITHHELD_NOTE)) lines.push(FIX_WITHHELD_NOTE, "");
  const meta: string[] = [];
  if (f.taxonomy) meta.push(`taxonomy: ${f.taxonomy}`);
  if (f.category) meta.push(`category: ${f.category}`);
  if (f.cwe?.length) meta.push(`CWE: ${f.cwe.join(", ")}`);
  if (f.owasp?.length) meta.push(`OWASP: ${f.owasp.join(", ")}`);
  if (meta.length) lines.push("---", meta.join(" · "), "");
  lines.push(marker);
  return lines.join("\n");
}

// Finding -> tracker item. The single source of truth for what a filed ticket says.
export function findingToTicket(f: Finding, opts: FileOptions = {}, names = ticketNames([f], opts)): PlannedTicket {
  const engagement = opts.engagement ?? "harvey";
  const marker = findingMarker(f, engagement, opts);
  const legacyMarker = legacyFindingMarker(f, engagement, opts);
  // GitLab #3536: a ticket is read in the client's tracker. The markers above come from the finding as held.
  // GitLab #4065: and a credential-shaped or held name in one of its paths is masked, as the report masks it.
  const shown = printedLocations(withholdReportMachinePaths({ findings: [f] }).document.findings, names)[0]!;
  return {
    finding: f,
    shown,
    title: `[${shown.severity}] ${shown.title}`,
    body: ticketBody(shown, marker, opts.paid ?? false),
    labels: ticketLabels(f),
    marker,
    ...(legacyMarker ? { legacyMarker } : {}),
    group: opts.grouping === "flat" ? "" : shown.category,
  };
}

// Pure preview: the whole plan, computed without a Tracker — a dry-run cannot make an API call
// because there is nothing here to call it with.
export function planTickets(findings: Finding[], opts: FileOptions = {}): TicketPlan {
  const grouping: Grouping = opts.grouping ?? "grouped";
  const engagement = opts.engagement ?? "harvey";
  // #824: only fileworthy findings are planned; the rest are carried as `excluded` (with reasons) so
  // a preview/confirm can disclose "N not filed, why" rather than silently dropping them.
  const { fileable, excluded } = filingEligibility(findings, opts.paid ?? false);
  const names = ticketNames(findings, opts);
  const tickets = fileable.map((f) => findingToTicket(f, { ...opts, grouping }, names));

  if (grouping === "flat") return { grouping, epics: [], tickets, excluded };

  const epics: PlannedEpic[] = [];
  const seen = new Set<string>();
  for (const t of tickets) {
    const category = t.group || "Uncategorized";
    if (seen.has(category)) continue;
    seen.add(category);
    const marker = epicMarker(category, engagement);
    epics.push({
      category,
      title: `Harvey findings: ${category}`,
      body: `Audit findings in category **${category}**, filed by Harvey.\n\n${marker}`,
      marker,
    });
  }
  return { grouping, epics, tickets, excluded };
}

// The CLI's one-line outcome. A legacy match is named so a note appended to (or a rewrite of) a
// ticket the client already has is visible without opening the --out file.
export function ticketSummaryLine(res: FileResult, update: boolean): string {
  const tickets = new Set(res.legacyMatched.map((m) => m.ref.id)).size;
  const legacy = res.legacyMatched.length
    ? `, matched-legacy ${res.legacyMatched.length} (${update ? `${tickets} existing ticket(s) rewritten under --update` : `a re-audit note was appended to ${tickets} existing ticket(s)`})`
    : "";
  return `filed ${res.created.length}${legacy}, ${update ? `updated ${res.updated.length}` : `skipped ${res.skipped.length}`} already-present; epics: ${res.epicsCreated} created, ${res.epicsReused} reused.`;
}

// The class a legacy M2 app-route ticket would have named: the finding id's suffix (`M2-APP-NO-RATE-LIMIT`).
export function legacyClass(findingId: string): string {
  return findingId.replace(/^M2-(APP|EXT)-/, "");
}

// Whole-token match, so `RATE-LIMIT` is not read out of `NO-RATE-LIMIT`. The legacy marker is shared by
// every class at one location, so a legacy ticket is a finding's own only when its body names that class.
export function mentionsClass(body: string, cls: string): boolean {
  const escaped = cls.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^A-Za-z0-9-])${escaped}($|[^A-Za-z0-9-])`).test(body);
}

// The note appended to a ticket an earlier audit opened, in the client's terms.
function legacyNote(t: PlannedTicket): string {
  const cls = legacyClass(t.finding.id);
  return [
    "", "---",
    `**Re-audit note: ${cls}.** An earlier Harvey audit opened this ticket. The latest audit reports the same weakness class (${cls}) at the same location, so Harvey recorded it here instead of opening a duplicate. The marker below lets the next re-audit find this ticket directly.`,
    "", t.title, `**Location:** \`${t.shown.location}\``,
    ...(t.shown.impact ? ["", `**Impact:** ${t.shown.impact}`] : []),
    "", t.marker,
  ].join("\n");
}

// File the plan through a tracker, skipping anything a prior run already filed (dedup via the
// stable marker). This is the ONLY path that writes — callers gate it behind explicit
// authorization. Grouped mode creates/reuses a category epic before filing its stories under it.
export async function fileFindings(tracker: Tracker, findings: Finding[], opts: FileOptions = {}): Promise<FileResult> {
  const plan = planTickets(findings, opts);
  const result: FileResult = { created: [], skipped: [], legacyMatched: [], updated: [], failed: [], excluded: plan.excluded, epicsCreated: 0, epicsReused: 0, epics: [] };
  // #747: every tracker call goes through the pacer — spacing + backoff-and-retry on a rate limit.
  const pacer = opts.pacer ?? makePacer();
  const call = <T>(fn: () => Promise<T>) => pacer.run(fn);

  const epicIdByCategory = new Map<string, string>();
  const failedEpicCategories = new Set<string>();
  for (const epic of plan.epics) {
    let stage = "epic lookup";
    try {
      const existing = await call(() => tracker.findByMarker(epic.marker));
      stage = "epic create";
      const ref = existing ?? await call(() => tracker.createEpic({ title: epic.title, description: epic.body }));
      epicIdByCategory.set(epic.category, ref.id);
      result.epics.push({ marker: epic.marker, ref, status: existing ? "reused" : "created" });
      if (existing) result.epicsReused++;
      else result.epicsCreated++;
    } catch (error) {
      failedEpicCategories.add(epic.category);
      const ref = error instanceof PartialTrackerWriteError ? error.ref : undefined;
      if (ref) {
        result.epics.push({ marker: epic.marker, ref, status: "created" });
        result.epicsCreated++;
      }
      result.failed.push({ marker: epic.marker, ...(ref ? { ref } : {}), stage: error instanceof PartialTrackerWriteError ? error.stage : stage, error: error instanceof Error ? error.message : String(error) });
    }
  }

  // Bodies read once per legacy ticket; undefined when the adapter returns none.
  const legacyBodies = new Map<string, string | undefined>();
  const legacyCovers = async (hit: CreatedRef, t: PlannedTicket): Promise<boolean> => {
    // No readBody means the ticket's class is unknown: file the row (as before the rename) rather than
    // claim a ticket whose class was never checked.
    if (!tracker.readBody) return false;
    if (!legacyBodies.has(hit.id)) legacyBodies.set(hit.id, await call(() => tracker.readBody!(hit.id)));
    const body = legacyBodies.get(hit.id);
    return body !== undefined && mentionsClass(body, legacyClass(t.finding.id));
  };
  const legacyTickets = new Map<string, { ref: CreatedRef; tickets: PlannedTicket[] }>();
  for (const t of plan.tickets) {
    if (failedEpicCategories.has(t.group || "Uncategorized")) {
      result.failed.push({ marker: t.marker, stage: "epic prerequisite", error: `Category epic for ${t.group || "Uncategorized"} was not confirmed; story creation deferred` });
      continue;
    }
    let ref: CreatedRef | undefined;
    let stage = "lookup";
    try {
      let existing = await call(() => tracker.findByMarker(t.marker));
      let viaLegacy = false;
      if (!existing && t.legacyMarker) {
        const hit = await call(() => tracker.findByMarker(t.legacyMarker!));
        if (hit && await legacyCovers(hit, t)) { existing = hit; viaLegacy = true; }
      }
      const input: ItemInput = { title: t.title, description: t.body };
      const epicId = plan.grouping === "grouped" ? epicIdByCategory.get(t.group || "Uncategorized") : undefined;
      ref = existing ?? undefined;
      if (!ref) {
        stage = "create";
        ref = epicId ? await call(() => tracker.createStory(input, epicId)) : await call(() => tracker.createEpic(input));
        result.created.push({ marker: t.marker, ref });
      }
      const known = ref;
      stage = "metadata";
      // A legacy-matched ticket is the client's: leave its labels alone unless --update is set.
      if (!viaLegacy || opts.update) {
        if (tracker.completeStory) await call(() => tracker.completeStory!(known.id, input, t.labels, epicId));
        else if (!existing) await call(() => tracker.setLabels(known.id, t.labels));
      }
      if (existing && viaLegacy) {
        const group = legacyTickets.get(existing.id) ?? { ref: existing, tickets: [] };
        group.tickets.push(t);
        legacyTickets.set(existing.id, group);
      } else if (existing) {
        if (opts.update) {
          stage = "update";
          await call(() => tracker.updateStory(existing.id, { body: t.body, labels: t.labels }));
          result.updated.push({ marker: t.marker, ref: existing });
        } else result.skipped.push({ marker: t.marker, ref: existing });
      }
    } catch (error) {
      if (error instanceof PartialTrackerWriteError) {
        ref = error.ref; stage = error.stage;
        result.created.push({ marker: t.marker, ref });
      }
      result.failed.push({ marker: t.marker, ...(ref ? { ref } : {}), stage, error: error instanceof Error ? error.message : String(error) });
    }
  }

  // One write per legacy ticket, after every row that claims it is known. Its text then holds each
  // class's current marker, so the next re-audit matches by the per-class marker directly.
  for (const { ref, tickets } of legacyTickets.values()) {
    const [first, ...rest] = tickets as [PlannedTicket, ...PlannedTicket[]];
    const sections = (list: PlannedTicket[]) => list.map(legacyNote).join("\n");
    try {
      if (opts.update) await call(() => tracker.updateStory(ref.id, { body: [first.body, sections(rest)].filter(Boolean).join("\n"), labels: first.labels }));
      else await call(() => tracker.updateStory(ref.id, { appendBody: sections(tickets) }));
      for (const t of tickets) {
        result.legacyMatched.push({ marker: t.marker, legacyMarker: t.legacyMarker!, ref, action: opts.update ? "updated" : "appended" });
        if (opts.update) result.updated.push({ marker: t.marker, ref });
      }
    } catch (error) {
      for (const t of tickets) result.failed.push({ marker: t.marker, ref, stage: "legacy note", error: error instanceof Error ? error.message : String(error) });
    }
  }

  return result;
}
