// The audit-level coverage gate (issue #229). Harvey's deliverable is EVERY module (M1–M11 since GitLab #3499),
// not a security subset — an engagement that quietly runs M1/M4/M7/M9 and drops the rest is a
// coverage FAILURE, not a scan. That has happened; this module is the guard.
//
// It lifts the discipline that already existed one level down — assertComplete (src/pentest/
// targets.ts) fails loud on an enumerated-but-untested M2 target, and coverage-scorecard.ts's
// moduleRan never guesses that a module executed — from "every target within M2" up to "every
// module of the audit".
//
// The rule it enforces: a module that cannot run is recorded `partial`/`requires-live-run` WITH
// THE REASON. Never silently omitted, never assumed to have run. An unaccounted-for module is an
// error, and a reason-less excuse is itself unaccounted for.
//
// This is the pure ledger + gate. Executing the runners is the caller's job (they span
// separate CLIs, tiers, and prereqs — see CLAUDE.md's module table); the caller records what it
// actually did here, and assertAuditComplete decides whether that constitutes an audit.
//
// #288: this was one of TWO coverage guards. src/audit/module-coverage.ts enumerated nine modules
// while this one enumerated ten, and nothing reconciled them — which is how #275 ("M10 is
// invisible") was possible. Two answers to "did every module run?" makes the guarantee
// unenforceable, so the dead guard was deleted and its distinctive parts merged here: the
// MODULES_NEVER_EXECUTED ledger, the needs/freeTier metadata, and env-gated gap annotation.

import { neverExecutedModules, readExecutionLog } from "./audit-execution-log.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";

// The modules of the audit, eleven since GitLab #3499 added M11. Authoritative scope: briefs/audit-modules.md — audit-coverage.test.ts
// reads that file and asserts this list matches it, so the doc cannot drift from the code (#275).
export const AUDIT_MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10", "M11"] as const;

export type AuditModule = (typeof AUDIT_MODULES)[number];

/**
 * The modules a delivered coverage ledger was assembled against. M11 became a module with GitLab #3499. A ledger that
 * holds rows and none for M11 was assembled before that, and a reader of it (the investor summary, the sample's PDF
 * check) holds it to the ten modules it was audited for, so an earlier engagement keeps the completeness statement it
 * was delivered with. Any other missing row is still a module that was not examined. A ledger assembled today always
 * holds an M11 row, because buildAuditCoverage emits a row for every module.
 */
export function modulesOfLedger(rows: readonly { module: string }[]): AuditModule[] {
  return rows.length === 0 || rows.some((row) => row.module === "M11") ? [...AUDIT_MODULES] : AUDIT_MODULES.filter((module) => module !== "M11");
}

// The minimum environment a module requires — a TECHNICAL requirement only, and since #1415 nothing
// more. It lets the gate tell a legitimate environment-gated skip (e.g. M2 with no running app in
// scope) from a silent omission: it annotates the gap with what was missing rather than excusing it.
// This is the MINIMUM: M7 runs its code-level detectors on source alone (#170) and M10 classifies
// columns straight out of migration SQL (#250); without a live DB each loses a layer, so each
// records "partial", not a skip.
//
// It deliberately says NOTHING about price. #1296 briefly derived `freeTier` from this field, which
// made the commercial boundary a consequence of an engineering fact and cost the product a lever.
//
// REASON: `needs` describes only what a module technically requires to execute; the free/paid split is `freeTier`, and the two are deliberately allowed to disagree.
// KIND: decisional
// PROVENANCE: MEASURED 2026-07-31 — over the committed dry-run/findings.json (638 rows), the free set is 140 both before and after freeTier became the gate, so wiring it changed no client's current output; it made the boundary editable.
// OWNER: operator
// DECISION: #1296 (2026-07-28) — "The free/paid line is a commercial decision, not merely a technical one. Harvey may later put a source-only module behind the paywall, or include a paid-LLM module free as an acquisition hook. freeTier becomes the authoritative field for that; needs describes only the technical requirement." Carried into #1415, which wired it and removed the invariant that forbade the divergence.
type ModuleNeed = "source" | "connected" | "dynamic" | "llm";

// `freeTier`: whether the free source-only scan DELIVERS this module's findings to the client. It is
// the authoritative commercial flag (operator ruling above) and the one `selectFreeFindings`
// (src/quick-scan.ts) reads — flipping it here changes what a free-tier client receives, with no
// other code change.
//
// docs/free-tier-scope.md remains the source of truth for the VALUES, enforced rather than asserted
// since #1071: audit-coverage.test.ts derives the split from that document's "What the free scan
// delivers" table and fails on any disagreement. It had drifted — M3/M5/M6 were marked paid-only
// here while the doc AND the site advertise all three as free — and nothing read the field, so
// nothing surfaced it. Changing the split therefore means editing the doc and this table together;
// that is the intended friction, because the doc is what a client was promised.
export const MODULES: Record<AuditModule, { name: string; needs: ModuleNeed; freeTier: boolean }> = {
  M1: { name: "Multi-tenant security", needs: "source", freeTier: true },
  M2: { name: "Local pen-test (dynamic)", needs: "dynamic", freeTier: false },
  M3: { name: "Hotspot analysis", needs: "source", freeTier: true },
  M4: { name: "Duplication", needs: "source", freeTier: true },
  M5: { name: "Slop / dead code", needs: "source", freeTier: true },
  // #1296: was needs:"llm" — wrong. audit-runners.ts's M6 runner (m6, ~line 626) runs the free
  // indicator layer (handrolled.ts) on source alone and reports `examined`/partial with real
  // findings when the LLM tier is out of scope; it only needs "llm" for the triage VERDICT layer,
  // same shape as M7's code tier vs. its DB advisors. "source" is the correct minimum.
  M6: { name: "Simplification / maintainability", needs: "source", freeTier: true },
  M7: { name: "Performance", needs: "source", freeTier: true },
  M8: { name: "Test quality", needs: "source", freeTier: true },
  M9: { name: "App Router boundary/rendering", needs: "source", freeTier: true },
  M10: { name: "Data classification (PII/PHI/PCI)", needs: "source", freeTier: true },
  // GitLab #3499. `freeTier` is false because docs/free-tier-scope.md, the source of truth for this column, has no M11
  // row yet and its wording needs the operator's approval (the test below reads that document). It changes nothing a
  // free-scan client receives today: selectFreeFindings (src/quick-scan.ts) splits by taxonomy prefix, a
  // delivery-pipeline row has none, and so it is still delivered in the free report's own ungraded section as before.
  M11: { name: "Delivery pipeline security", needs: "source", freeTier: false },
};

// #1296 shipped a load-time invariant here that threw whenever `freeTier !== (needs === "source")`.
// #1415 REMOVED it under the operator ruling above: `freeTier: true, needs: "llm"` (a paid-LLM
// module given away as an acquisition hook) and `freeTier: false, needs: "source"` (a source-only
// module moved behind the paywall) are both legal, and an invariant forbidding them is the product
// lever being asserted away as an engineering fact. Nothing replaces it — the doc↔code parity test
// in audit-coverage.test.ts still pins every VALUE against docs/free-tier-scope.md, which is the
// check that was actually catching drift.

/** The module a finding rolls up to, for the free/paid split. */
export function moduleOfFinding(taxonomy: string): AuditModule {
  // An explicit "M<n> — …" taxonomy always wins. quick-scan's UN-prefixed rows (semgrep security
  // rules, secrets, dependency CVEs, dangerous config) fall back to M1, the mechanical tier
  // quick-scan leads — the same convention src/cli/breadth-sweep.ts's moduleOf uses.
  const m = /^M(\d+)\b/.exec(taxonomy);
  const id = m ? `M${m[1]}` : "M1";
  return (id in MODULES ? id : "M1") as AuditModule;
}

// Modules with no execution record in ANY engagement, ever. This is a repo-level ledger, not a
// per-engagement one: a reason answers "why not THIS time," and for a module whose environment is
// absent by default every time (M6 needs the paid LLM tier), the answer is legitimately "no" at
// every individual moment while the module has never executed once. Each reason was correct; the
// series was a permanent silence. That is the quietest possible failure of "fail loud", so a
// never-executed module is surfaced regardless of tier and blocks `complete` — an engagement
// cannot claim full module coverage on the strength of a module that has never produced output.
//
// #284: this was a hand-kept Set — someone had to remember to delete "M6" the first time M6 ran,
// and (the worse half) to ADD any future module that had never run, or it would silently never get
// the loud treatment M6 got. It is now DERIVED: the complement of audit-execution-log.json, which
// #229's orchestrator appends to when a probe reports a module actually ran. A module is never-run
// because no execution record claims it ran — not because a human curated it. The default for an
// unknown module is never-run, which is the fail-loud direction.
//
// M6 is the one module absent from the log: defined 2026-07-09 (#72), still zero output. It has a
// runner (`pnpm simplify-scan`, #266); its entry appears the first time it runs against a real
// target. The #265 eval was against our own calibration fixtures and was contaminated
// (docs/design/m6-simplification-eval.md §3.1) — not an execution record.
export const MODULES_NEVER_EXECUTED: ReadonlySet<AuditModule> = neverExecutedModules(AUDIT_MODULES, readExecutionLog());

// "ran": the module executed against the target.
// "partial": it executed but couldn't cover its full scope (e.g. M7 code tier without the DB
//   advisors) — the audit still ships, with the shortfall named.
// "requires-live-run": a prereq was absent, so it could not execute (no live DB, no test suite,
//   no local stack). Mirrors coverage-scorecard.ts's status of the same name.
export type ModuleStatus = "ran" | "partial" | "requires-live-run";

// #682: distinguishes a `partial` caused by a BLOCKED sub-step (crashed/could not run) whose
// sibling sub-step still ran and surfaced findings, from a partial that produced nothing. Mirrors
// findings.ts's SubStatus (the report schema keeps its own copy, as CoverageStatus already does).
export type ModuleSubStatus = "sub-step-blocked";

export interface ModuleCoverage {
  module: AuditModule;
  status: ModuleStatus;
  // Why the module fell short. Required for anything but a clean "ran": an unexplained gap is
  // indistinguishable from a silent skip, which is the failure this gate exists to catch.
  reason?: string;
  // What actually executed (command, tier). Free-text provenance for the report's coverage line.
  detail?: string;
  // GitLab #2983: limits of the method, rendered beside the row. They never change the status: a tier that
  // did not execute or a population not fully examined goes in `reason`, which makes the row partial.
  notes?: string[];
  // #506: on a monorepo, a per-app/per-DB tier records one row per enumerated instance; this labels
  // WHICH app or Supabase project the row covers. Absent ⇒ a single-instance (whole-target) row.
  instance?: string;
  // #682: on a `partial` row, marks that a sub-step was blocked while a sibling sub-step ran and
  // surfaced findings — the deliverable badges it apart from a partial that produced nothing.
  subStatus?: ModuleSubStatus;
}

// Which environments the engagement actually has. Optional: when supplied, a gap is annotated with
// the environment it was missing, which turns "we didn't have a live DB" into a recorded decision
// instead of an unexplained hole. It never excuses the gap — the caller still must record a reason.
export interface EngagementEnv {
  connected: boolean; // a live/read-only database was provided
  dynamic: boolean; // a running app / self-hosted clone is available for probing
  llm: boolean; // the paid LLM tier is in scope
}

const isPlaceholder = (reason: string | undefined): boolean => /^todo\b/i.test(reason ?? "");

const envGated = (module: AuditModule, env: EngagementEnv | undefined): boolean => {
  if (!env) return false;
  const needs = MODULES[module].needs;
  return (needs === "connected" && !env.connected) || (needs === "dynamic" && !env.dynamic) || (needs === "llm" && !env.llm);
};

interface AuditCoverageGap {
  module: AuditModule;
  problem: string;
}

interface AuditCoverageReport {
  rows: (ModuleCoverage & { name: string })[];
  gaps: AuditCoverageGap[];
  // Modules that have never executed in ANY engagement and didn't execute here either. Distinct
  // from a gap: a gap is a reasonless omission this engagement, which the caller can fix by
  // recording a reason. This cannot be fixed by a reason; only by running the module.
  neverRun: AuditModule[];
  complete: boolean;
  ranCount: number;
}

// Builds the coverage matrix over EVERY module from what the caller recorded. A module absent
// from `recorded` is a gap — the point of the gate: we never infer that an unmentioned module ran.
// #506: a per-app/per-DB tier records ONE entry per enumerated instance, so a module may legitimately
// appear more than once — keyed by (module, instance). Two entries with the SAME (module, instance),
// though, are still the broken-bookkeeping case they always were.
// `neverExecuted` defaults to the live ledger derived from audit-execution-log.json. It is a
// parameter, not a hard reference, so the fail-loud wiring (never-run ⇒ not a gap ⇒ blocks
// `complete` ⇒ throws) can be exercised with a synthetic set once every real module has executed and
// the live ledger is empty (#283 cleared M6, the last holdout) — the behavior must stay tested even
// when no module currently triggers it.
export function buildAuditCoverage(recorded: ModuleCoverage[], env?: EngagementEnv, neverExecuted: ReadonlySet<AuditModule> = MODULES_NEVER_EXECUTED): AuditCoverageReport {
  const byModule = new Map<AuditModule, ModuleCoverage[]>();
  const gaps: AuditCoverageGap[] = [];

  for (const entry of recorded) {
    const list = byModule.get(entry.module) ?? [];
    if (list.some((e) => (e.instance ?? "") === (entry.instance ?? ""))) {
      // Two conflicting verdicts for one (module, instance) means the caller's bookkeeping is broken;
      // we can't know which is true, so refuse to pick rather than let a "ran" mask a gap.
      const where = entry.instance ? `${entry.module} (instance ${printedTreeName(entry.instance, heldCredentials())})` : entry.module;
      gaps.push({ module: entry.module, problem: `recorded twice — ambiguous coverage for ${where}` });
      continue;
    }
    list.push(entry);
    byModule.set(entry.module, list);
  }

  const rows: (ModuleCoverage & { name: string })[] = [];
  for (const module of AUDIT_MODULES) {
    const entries = byModule.get(module);
    if (!entries || !entries.length) {
      const gated = envGated(module, env) ? ` (needs ${MODULES[module].needs}: record it requires-live-run with that reason)` : "";
      gaps.push({ module, problem: `never accounted for — no run, and no reason given for skipping it${gated}` });
      rows.push({ module, name: MODULES[module].name, status: "requires-live-run", reason: "not accounted for in this engagement" });
      continue;
    }
    for (const entry of entries) {
      const reason = entry.reason?.trim();
      const at = entry.instance ? `${module} (${printedTreeName(entry.instance, heldCredentials())})` : module;
      if (entry.status !== "ran" && !reason) {
        gaps.push({ module, problem: `${at} recorded "${entry.status}" with no reason — a gap without a reason is a silent skip` });
      } else if (entry.status !== "ran" && isPlaceholder(reason)) {
        // An unfilled --template row. The gate can't judge whether a reason is TRUE, but it can
        // refuse the one reason that is definitionally not an accounting: the prompt to write one.
        gaps.push({ module, problem: `${at} reason is still the "${reason}" placeholder — record why it could not run` });
      }
      rows.push({ ...entry, name: MODULES[module].name });
    }
  }

  // A module in the never-executed ledger that also didn't run here (on ANY instance) stays loud no
  // matter how well reasoned its excuse — that reason is exactly what has kept it invisible before.
  const ranAny = new Set(rows.filter((r) => r.status === "ran").map((r) => r.module));
  const neverRun = [...neverExecuted].filter((module) => !ranAny.has(module));
  // "ran in full" is stricter than "ran on some instance": a module counts only when EVERY one of
  // its recorded instances ran — a monorepo where one app ran and another is partial has not.
  const ranCount = AUDIT_MODULES.filter((m) => {
    const es = byModule.get(m);
    return !!es && es.length > 0 && es.every((e) => e.status === "ran");
  }).length;

  return {
    rows,
    gaps,
    neverRun,
    complete: gaps.length === 0 && neverRun.length === 0,
    ranCount,
  };
}

// The fail-loud half, mirroring assertComplete's contract: throw, naming every unaccounted-for
// module, so a partial audit can never be reported as a complete one.
//
// Why never-run throws rather than warns (#266): a warning is what M6 has effectively had — every
// engagement recorded a correct, well-reasoned excuse and nobody noticed the module had never
// produced a single finding while briefs/audit-modules.md sold it as a product wedge. A status that
// doesn't stop anything is the same silence with better paperwork. It is deliberately unsatisfiable
// by reason-writing: the only way to clear it is to run the module once and drop it from
// MODULES_NEVER_EXECUTED.
export function assertAuditComplete(recorded: ModuleCoverage[], env?: EngagementEnv, neverExecuted: ReadonlySet<AuditModule> = MODULES_NEVER_EXECUTED): void {
  const { gaps, neverRun } = buildAuditCoverage(recorded, env, neverExecuted);
  if (gaps.length) {
    const detail = gaps.map((g) => `${g.module} (${MODULES[g.module].name}): ${g.problem}`).join("; ");
    throw new Error(`Incomplete audit coverage — ${gaps.length} of ${AUDIT_MODULES.length} module(s) unaccounted for: ${detail}`);
  }
  if (neverRun.length) {
    throw new Error(
      `Module(s) ${neverRun.join(", ")} have NEVER executed in any engagement — no output, ever. This is not a per-engagement excuse: no reason clears it, only running the module does (see MODULES_NEVER_EXECUTED). Run it (M6: \`pnpm simplify-scan <target>\`) or remove the product claim.`,
    );
  }
}

// Controls, invisible and format characters, every kind of space, `%` (so the encoding reads one way) and the backtick
// rows quote a name with. Everything else, `@` and `[` included, is printed as written so a quoted command still runs.
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cn}\p{Co}\p{Z}\p{Default_Ignorable_Code_Point}\s%`]/gu;

/**
 * A folder, app or pattern name the audited repository chose, as a row or console line prints it: redacted first, then
 * encoded, so it stays one plain word (GitLab#3369). The raw name stays the key rows are matched by.
 */
export function printedTreeName(name: string, held: readonly string[]): string {
  // Encoding throws on half of a surrogate pair, which a manifest string can hold.
  return redactSecrets(Buffer.from(name).toString(), held).replace(UNPRINTABLE, (char) => encodeURIComponent(char));
}

// The coverage matrix as report/console lines: one per module, every gap visible.
export function formatAuditCoverage(report: AuditCoverageReport): string {
  const held = heldCredentials();
  const mark = (r: AuditCoverageReport["rows"][number]): string =>
    r.status === "ran" ? "RAN " : r.status === "partial" ? "PART" : "LIVE";
  const lines = report.rows.map((r) => {
    // #1556, applying #1555's ruling to the CONSOLE ledger: this printed `reason` OR `detail`, so a
    // partial row's `detail` — what the module DID run, and since #1556 which tiers do not apply to
    // this architecture at all — never reached the operator reading the run. The report renders both
    // side by side; so does this, detail first (what ran) then the reason it fell short.
    const suffix = [r.detail, r.reason, ...(r.notes ?? [])].filter((t) => t && t.trim()).map((t) => ` — ${t}`).join("");
    const label = r.instance ? `${r.name} [${printedTreeName(r.instance, held)}]` : r.name;
    return `  ${mark(r)}  ${r.module.padEnd(3)} ${label.padEnd(34)}${suffix}`;
  });
  lines.push("", `${report.ranCount}/${AUDIT_MODULES.length} modules ran in full.`);
  if (report.gaps.length) {
    lines.push("", `COVERAGE FAIL — ${report.gaps.length} module(s) unaccounted for:`);
    for (const g of report.gaps) lines.push(`  ${g.module}: ${g.problem}`);
  }
  if (report.neverRun.length) {
    lines.push("", `COVERAGE FAIL — module(s) that have NEVER executed in any engagement: ${report.neverRun.join(", ")}`);
  }
  return lines.join("\n");
}
