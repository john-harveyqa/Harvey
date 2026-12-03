// Fix-verification gate (#883) — closes the findings → tickets → re-audit loop. Takes the
// engagement's delivered findings.json as the ONLY scope (it never speaks about code we did not
// already report on), re-runs each finding's own detector against the client's current checkout,
// and classifies every finding:
//
//   resolved     — the detector that produced the finding no longer fires at its location.
//   persistent   — it still fires. The ticket stays open; nothing is written back.
//   regressed    — a prior gate run verified it resolved and it fires again (reintroduced).
//   unverifiable — the detector could not be re-run (no resolver owns its taxonomy, its producer
//                  is one fix-verify does not re-run, engine unavailable). NEVER treated as
//                  resolved: an unrun detector is not a clean
//                  detector (src/fix/verify.ts computeGreen), and a ticket is never closed on
//                  faith — the row is disclosed with its reason instead (coverage doctrine:
//                  silent omission is worse than a wrong status).
//
// The accumulated report IS the self-serve re-audit: each run carries the prior run via --prior,
// matched on the #457 stable finding identity (taxonomy+location — positional ids reshuffle), so
// "this change resolves F-07" and "this change reintroduces F-12" fall out of the status deltas.
// Ticket write-back lives in src/trackers/verify-writeback.ts, keyed on the same marker
// findings-to-tickets stamped when it filed the ticket.

import { runClientGit } from "../client-git.js";
import { gitProbeRefusal } from "../scan/git-probe.js";
import { gitRefusalSummary } from "../scan/git-refusal.js";
import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { loadSources } from "../detectors/load-sources.js";
import { findingIdentity, legacyFindingIdentity, type FindingIdentityOptions } from "../audit-diff.js";
import { findingMarker, legacyFindingMarker } from "../trackers/findings-to-tickets.js";
import { ProducerReplay, rerunDetector, type RegistryReplay } from "./detector-rerun.js";
import type { DetectorRun, RegistryReplayReceipt } from "./verify.js";

export type GateStatus = "resolved" | "persistent" | "regressed" | "unverifiable";

export interface GateResult {
  findingId: string;
  identity: string; // #457 stable key — how this finding is matched across gate runs
  marker: string; // the dedup marker findings-to-tickets stamped into the filed ticket
  // GitLab #1851: the marker a pre-#1411 ticket carries for a per-class M2 row, which write-back looks up
  // when no ticket carries `marker`. Shared by every class at one location; absent for every other row.
  legacyMarker?: string;
  title: string;
  taxonomy: string;
  location: string;
  status: GateStatus;
  detail: string; // detector output, or the notRun reason for an unverifiable row
  previousStatus?: GateStatus; // from the prior gate run, when one was supplied
  receipt?: RegistryReplayReceipt; // #1365: both replayed states of a registry-pack finding
}

export interface GateReport {
  engagement: string;
  targetDir: string;
  commit: string; // HEAD of the verified checkout, or a stated reason it has none
  generatedAt: string;
  results: GateResult[];
  counts: Record<GateStatus, number>;
}

interface GateOptions extends Pick<FindingIdentityOptions, "caseSensitive"> {
  // Marker namespace — must match the --engagement the tickets were filed under, or write-back
  // lookups will miss. Default "harvey", same as findings-to-tickets.
  engagement?: string;
  prior?: GateReport; // previous gate run; enables regressed detection
  // Injection points for tests. rerun defaults to the real detector re-run (src/fix/detector-rerun);
  // sources defaults to one loadSources walk shared across all findings.
  rerun?: (finding: Finding, targetDir: string, sources?: SourceInput[]) => DetectorRun | Promise<DetectorRun>;
  sources?: SourceInput[];
  // #1365: the original scan's registry rule-pack snapshot plus the pre-fix baseline checkout. Absent,
  // every registry-pack finding is unverifiable: a no-hit from a live fetch is not attributed to the fix.
  registry?: RegistryReplay;
}

// GitLab #2418: "not a git repository" (or no git) is an answer; any other failure is git or the launcher refusing to
// read the target, named with its own reason and no machine-local path.
function targetCommit(targetDir: string): string {
  try {
    return runClientGit(targetDir, ["rev-parse", "HEAD"]).trim();
  } catch (error) {
    const refusal = gitProbeRefusal(error);
    return refusal === undefined ? "unknown (target is not a git checkout)" : `unknown (git refused to read the target: ${gitRefusalSummary(refusal, targetDir)})`;
  }
}

export async function runGate(findings: Finding[], targetDir: string, opts: GateOptions = {}): Promise<GateReport> {
  const engagement = opts.engagement ?? "harvey";
  // #1482: registry producers are replayed over one shared scan context for the whole run.
  const replay = new ProducerReplay(targetDir);
  const rerun = opts.rerun ?? ((f: Finding, dir: string, s?: SourceInput[]) => rerunDetector(f, dir, s, { registry: opts.registry, replay, delivered: findings }));
  const sources = opts.sources ?? loadSources(targetDir);
  const priorByIdentity = new Map<string, GateStatus>();
  for (const r of opts.prior?.results ?? []) priorByIdentity.set(r.identity, r.status);

  const results: GateResult[] = [];
  const counts: Record<GateStatus, number> = { resolved: 0, persistent: 0, regressed: 0, unverifiable: 0 };

  for (const f of findings) {
    const identityOptions = { root: targetDir, caseSensitive: opts.caseSensitive };
    const identity = findingIdentity(f, identityOptions);
    // GitLab #1751: a prior gate report stores the identity text the code of its day computed. A
    // per-class M2 row (#1411) therefore misses its pre-rename record, so the legacy identity is the
    // second lookup, as the ticket tracker does for its stored markers (#1464).
    const legacyIdentity = legacyFindingIdentity(f, identityOptions);
    const previousStatus = priorByIdentity.get(identity) ?? (legacyIdentity ? priorByIdentity.get(legacyIdentity) : undefined);
    const run = await rerun(f, targetDir, sources);

    let status: GateStatus;
    if (run.notRun !== undefined) status = "unverifiable";
    else if (run.fired) status = previousStatus === "resolved" ? "regressed" : "persistent";
    else status = "resolved";

    counts[status]++;
    const legacyMarker = legacyFindingMarker(f, engagement, identityOptions);
    results.push({
      findingId: f.id,
      identity,
      marker: findingMarker(f, engagement, identityOptions),
      ...(legacyMarker ? { legacyMarker } : {}),
      title: f.title,
      taxonomy: f.taxonomy,
      location: f.location,
      status,
      detail: run.notRun ?? run.output,
      ...(run.receipt ? { receipt: run.receipt } : {}),
      ...(previousStatus !== undefined ? { previousStatus } : {}),
    });
  }
  replay.dispose();

  return {
    engagement,
    targetDir,
    commit: targetCommit(targetDir),
    generatedAt: new Date().toISOString(),
    results,
    counts,
  };
}
