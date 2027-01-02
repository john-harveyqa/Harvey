// The orchestrator half of #229 — the piece the gate has been missing.
//
// src/audit-coverage.ts answers "does this ledger constitute an audit?" but takes the ledger from
// the CALLER, so it cannot tell that you skipped M5: a caller that never mentions a module and a
// caller that lies about it are indistinguishable to a gate reading only what it was handed. This
// module removes the caller from the loop. Every row it produces is the RETURN VALUE of a probe
// that actually ran; there is no parameter through which a caller can assert "M5 ran".
//
// The three properties that make the ledger derived rather than asserted:
//   1. runAudit takes runners + context, never a ModuleCoverage[]. Nothing to forge.
//   2. A module with no registered runner is a hard throw (assertRegistryComplete) — the "silently
//      skipped" case of #229 becomes structurally impossible rather than merely discouraged.
//   3. A probe that throws is NOT recorded as an environment gap. A crashed scanner produced no
//      output for a reason that is a bug, not a tier — laundering it into "requires-live-run" would
//      hand back the exact silent pass the gate exists to prevent. It goes in `failures`, which
//      fails loud on its own.

import { join, relative, resolve, sep } from "node:path";
import { AUDIT_MODULES, type AuditModule, type EngagementEnv, type ModuleCoverage, type ModuleSubStatus, MODULES, printedTreeName } from "./audit-coverage.js";
import type { DataClassMap } from "./data-class-escalation.js";
import type { ProductionProducerBinding } from "./effectiveness-schema.js";
import { assertUniqueProducerExecutionReceipts, type CommandExecutionReceipt, type ProducerExecutionReceipt } from "./producer-execution-receipt.js";
import type { Finding, TestQuality } from "./findings.js";
import type { JourneyCoverageV1 } from "./journey-grade-schema.js";
import { declarationNotUsed, findUndeclaredPackages, leftOutFolderNames, printedSearchGap, treeSearchSentences } from "./workspaces.js";
import type { TargetOrm } from "./scan/framework-detect.js";
import type { ValidatedSemgrepRegistryInput } from "./semgrep-registry-input.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";
import { heldRedactor, redactTerminalText, redactTerminalLine } from "./terminal-controls.js";
import { pathSpellings, relativizeRunPaths } from "./terminal-text.js";
import { findFreshPass, type PassArtifact, passSlotCensus, recordedFor, type RecordedPass, shownPassName, UNKNOWN_RECORD } from "./audit-pass-artifact.js";
import { otherStepsFinding } from "./scan/egress.js";

// What a probe reports about its OWN execution. It is deliberately not ModuleCoverage: a probe may
// only describe what it did, and cannot claim a status for a module it isn't registered under.
// `findings` (#312): the report-schema Finding[] the module's CLI emitted, when the probe captured
// it. A requires-live-run probe produced no output, so it carries none.
// `instance` (#506): on a monorepo, a per-app/per-DB tier runs once per enumerated app or Supabase
// project; the label names WHICH instance this outcome covers so the ledger records one row per
// (module × instance). Absent ⇒ a single-instance target (the common case) — unchanged.
// `hotspots` (#515): M3's worst-first top-K hotspot file list, surfaced so the assembler can enrich
// EVERY module's findings with an onHotspot/hotspotRank tag. Only the M3 probe sets it.
// #682: `subStatus: "sub-step-blocked"` on a partial says a sub-step was BLOCKED while a sibling
// sub-step ran and surfaced `findings` — so a blocked Stryker run never discards the test-intent
// tier's findings by degrading without retaining its explicit review/scope evidence.
// `dataMap` (#1049): M10's table→PII/PHI/PCI classification, surfaced so the assembler can weight
// EVERY module's severities by the sensitivity of the data they touch. Only the M10 probe sets it.
// `testQuality` (#1045): M8's per-module §3b measurement is a module-level TABLE, not findings, so
// it needs its own channel out of the probe — without one the orchestrator dropped it, and the
// renderer's test-quality section was unreachable for its whole life.
// `journeyCoverage` (GitLab #1160): M8's graded end-to-end evidence is rows of status and reason, not
// findings, so it rides its own channel too. It is carried on EVERY outcome, a requires-live-run one
// included: the journey tier's record must reach the report whether or not the rest of M8 ran.
export type ProbeOutcome =
  | { status: "ran"; detail: string; notes?: string[]; findings?: Finding[]; instance?: string; hotspots?: string[]; dataMap?: DataClassMap; testQuality?: TestQuality; journeyCoverage?: JourneyCoverageV1; producerExecutionReceipts?: ProducerExecutionReceipt[] }
  | { status: "partial"; detail: string; reason: string; notes?: string[]; findings?: Finding[]; instance?: string; hotspots?: string[]; dataMap?: DataClassMap; subStatus?: ModuleSubStatus; testQuality?: TestQuality; journeyCoverage?: JourneyCoverageV1; producerExecutionReceipts?: ProducerExecutionReceipt[] }
  | { status: "requires-live-run"; reason: string; instance?: string; findings?: Finding[]; journeyCoverage?: JourneyCoverageV1 };

// ---- #1096 invariant (2): the typed non-empty result ----
//
// The bad state ProbeOutcome permits, and permitted for its whole life: `{ status: "ran", detail,
// findings: [] }` — "the module ran and found nothing", with no statement of what was looked at.
// That sentence is indistinguishable from "the probe passed no --out and captured nothing" (#1062),
// "the scan loaded 0 product source files and exited 0" (#1065) and "the tool ran clean". Three
// different claims, one silence, and the report ships the reassuring one.
//
// Examined makes the reassuring reading unrepresentable: a probe that says it examined something
// must say HOW MUCH and OF WHAT, in the same object as the findings. `unitsExamined: 0` is rejected
// at normalization — a probe that examined nothing did not run, and must say so as NotAssessed.
//
// NotAssessed carries the #1033 reason contract at the TYPE level: a not-run reason without a
// provenance tag and a falsifier is the shape four blockers were written in on 2026-07-24, all four
// false. Here it will not compile.
export interface Examined {
  kind: "examined";
  /** The count that makes "0 findings" checkable: source files read, tables classified, tests parsed. */
  unitsExamined: number;
  /** The units, named — "product source files", "database tables", "recorded pass artifacts". */
  scope: string;
  /** The command/tier that ran, for the ledger row. */
  detail: string;
  /** Required, and may be empty — but only in the company of unitsExamined and scope. */
  findings: Finding[];
  /** Present ⇒ the module ran PARTIALLY and this is why. Absent ⇒ a full `ran`. */
  reason?: string;
  /** GitLab #2983: limits of the METHOD, stated beside the row. Every applicable tier executed and every
   *  population was examined, so these never make a row partial; a tier that did not run or a population
   *  left unexamined belongs in `reason`. */
  notes?: string[];
  subStatus?: ModuleSubStatus;
  instance?: string;
  hotspots?: string[];
  dataMap?: DataClassMap;
  testQuality?: TestQuality;
  journeyCoverage?: JourneyCoverageV1;
  producerExecutionReceipts?: ProducerExecutionReceipt[];
}

export interface NotAssessed {
  kind: "not-assessed";
  /** Preserve produced scope/review rows without claiming any examined units. */
  findings?: Finding[];
  /** The journey tier's own record survives a module that otherwise assessed nothing. */
  journeyCoverage?: JourneyCoverageV1;
  reason: string;
  /** MEASURED = a command was run and this is what it did. TRIED = attempted, this happened.
   *  ASSUMED = inferred, never tested. The four blockers falsified on 2026-07-24 were ASSUMED
   *  written in MEASURED's register; the tag is what makes that distinguishable in the ledger. */
  provenance: "MEASURED" | "TRIED" | "ASSUMED";
  /** The command that exits 0 the day this reason stops being true. A reason with no falsifier is
   *  unfalsifiable and therefore permanent. */
  falsifier: string;
  instance?: string;
}

export type ProbeResult = Examined | NotAssessed;
/** What a probe may hand back mid-migration: the typed union, or the legacy shape. */
export type ProbeReport = ProbeOutcome | ProbeResult;

const isTyped = (r: ProbeReport): r is ProbeResult => "kind" in r;

// The migration ledger for invariant (2). A module is in exactly one list, checked at module load,
// for the same reason CALIBRATION_PLANTS/UNEXERCISED are: a half-migration nobody wrote down is
// indistinguishable from a finished one, and "which probes are typed?" would become a grep instead
// of a fact. Moving a module from UNTYPED to TYPED is the whole of the remaining work.
// #1109 completed the migration: every probe returns Examined | NotAssessed. UNTYPED_PROBES stays
// (empty, and asserted empty-or-explained by the exhaustiveness check below) because it is the slot a
// NEW module's probe lands in — a module added to AUDIT_MODULES without a typed probe has to be
// written down here rather than quietly rejoining the untyped shape. M11 (GitLab #3499) arrived typed.
export const TYPED_PROBES: AuditModule[] = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10", "M11"];

export const UNTYPED_PROBES: { module: AuditModule; reason: string }[] = [];

{
  const covered = new Set<AuditModule>([...TYPED_PROBES, ...UNTYPED_PROBES.map((u) => u.module)]);
  const missing = AUDIT_MODULES.filter((m) => !covered.has(m));
  if (missing.length) {
    throw new Error(
      `The typed-result migration ledger does not account for ${missing.join(", ")} — every module of ${AUDIT_MODULES[0]}–${AUDIT_MODULES.at(-1)} belongs in TYPED_PROBES or UNTYPED_PROBES with the reason it is not migrated yet (#1096). A module in neither is a half-migration nobody can see.`,
    );
  }
  const both = TYPED_PROBES.filter((m) => UNTYPED_PROBES.some((u) => u.module === m));
  if (both.length) throw new Error(`The typed-result migration ledger both types and excuses ${both.join(", ")} — two answers to "is this probe migrated".`);
}

// Normalizes a typed result onto the transport the ledger and assembler already speak. The two
// assertions are where the type's promise becomes a runtime one:
//   - an Examined that examined nothing is a contradiction, not a clean scan (#1065's exact shape);
//   - a module declared TYPED that hands back a legacy outcome has been laundered by a helper
//     somewhere, and the compile-time guarantee is worthless if that passes silently.
export function toOutcome(result: ProbeResult): ProbeOutcome {
  const instance = result.instance ? { instance: result.instance } : {};
  if (result.kind === "not-assessed") {
    return { status: "requires-live-run", reason: `${result.reason} [${result.provenance}; falsifier: ${result.falsifier}]`, ...(result.findings !== undefined ? { findings: result.findings } : {}), ...(result.journeyCoverage ? { journeyCoverage: result.journeyCoverage } : {}), ...instance };
  }
  if (result.unitsExamined <= 0) {
    throw new Error(
      `A probe reported Examined with unitsExamined=${result.unitsExamined} (${result.scope}) — examining nothing is not a clean scan, it is a NotAssessed with a reason (#1065/#1096). Detail: ${result.detail}`,
    );
  }
  const carried = {
    ...(result.notes?.length ? { notes: result.notes } : {}),
    findings: result.findings,
    ...instance,
    ...(result.hotspots ? { hotspots: result.hotspots } : {}),
    ...(result.dataMap ? { dataMap: result.dataMap } : {}),
    ...(result.testQuality ? { testQuality: result.testQuality } : {}),
    ...(result.journeyCoverage ? { journeyCoverage: result.journeyCoverage } : {}),
    ...(result.producerExecutionReceipts ? { producerExecutionReceipts: result.producerExecutionReceipts } : {}),
  };
  // The unit count rides on the ledger's own detail string, so the deliverable's coverage row says
  // what was looked at — a "ran, 0 findings" row that names 0 units read is no longer possible, and
  // one that names 412 files is a claim the client can check.
  const detail = `${result.detail} [examined ${result.unitsExamined} ${result.scope}]`;
  return result.reason
    ? { status: "partial", detail, reason: result.reason, ...(result.subStatus ? { subStatus: result.subStatus } : {}), ...carried }
    : { status: "ran", detail, ...carried };
}

// GitLab#3308: the rows that say a folder was not enumerated. M4, M9 and M10 fan out over the enumerated apps, so no
// pass of theirs had the folder as its target. M2's target list is the same enumeration; what a live probe reached is not
// known here.
const FOLDED_PACKAGE_MODULES: readonly AuditModule[] = ["M2", "M4", "M5", "M8", "M9", "M10"];
const PER_APP_MODULES: readonly AuditModule[] = ["M4", "M9", "M10"];
const NAMES_LISTED = 5;

// The modules whose pass over the audited root reads the folders the other passes read; the wording is operator-approved.
const ROOT_REPEAT_SENTENCES: Partial<Record<AuditModule, string>> = {
  M4: "The `root` pass also reads the other targets' folders, so a duplicate inside one of them can be listed twice: under an id ending `@root` and under one ending `@` and that folder's name.",
  M5: "The `root` pass also reads the other targets' folders, so a finding inside one of them can be listed more than once: under an id ending `@root` and under one ending `@` and that folder's name.",
};

// `failed` is a search that ended on an error, whose text is not printed: it can quote the audited repository.
type FoldedRow = ReturnType<typeof findUndeclaredPackages>["packages"][number] & { parent?: string };
type FoldedPackages = Omit<ReturnType<typeof findUndeclaredPackages>, "packages" | "leftOut"> & { packages: FoldedRow[]; leftOut?: FoldedRow[]; failed?: true; rootPass?: string };

function listed<T>(items: readonly T[], shown: (item: T) => string): string {
  return `${items.slice(0, NAMES_LISTED).map(shown).join(", ")}${items.length > NAMES_LISTED ? `, and ${items.length - NAMES_LISTED} more` : ""}`;
}

// findEntriesNamed stops with `<folder>: <why>`; the folder is the repository's text.
function stoppedAt(stopped: string, held: readonly string[]): string {
  const { folder, why } = printedSearchGap(stopped, (name) => printedTreeName(name, held));
  return `(it stopped at \`${folder}\`: ${why})`;
}

const PATTERN_SHOWN = 120;

// The sentences for one row, and whether it has a step that did not run or may not have. What knip and the mutation
// tier were configured to reach is not read here: M5 and M8 say so for every folded package.
function foldedPackageText(module: AuditModule, rows: readonly FoldedRow[], leftOut: readonly FoldedRow[], folded: FoldedPackages, held: readonly string[]): { text: string; downgrades: boolean } {
  const sentences: string[] = [];
  let downgrades = false;
  const entry = (pkg: FoldedRow): string => {
    const into = pkg.parent === undefined ? "inside no enumerated package" : `folded into ${pkg.parent === "root" ? "the root package" : `\`${printedTreeName(pkg.parent, held)}\``}`;
    return `\`${printedTreeName(pkg.dir, held)}/\` (${pkg.lockfile}, ${into})`;
  };
  // GitLab#3428: a declaration that was not used says nothing about what it includes.
  if (folded.declarationUnread) {
    const notUsed = declarationNotUsed(folded.treeSearch);
    sentences.push(`${notUsed.charAt(0).toUpperCase()}${notUsed.slice(1)}.`);
    if (folded.treeSearch) sentences.push(...treeSearchSentences(folded.searchGaps, (name) => printedTreeName(name, held)).map((sentence) => `${sentence}.`));
    downgrades = true;
  }
  if (rows.length) {
    const own = folded.declarationUnread
      ? `${rows.length === 1 ? "a target of its own, although it has" : "targets of their own, although each has"} its own package.json and lockfile`
      : `${rows.length === 1 ? "a target of its own, because it has" : "targets of their own, because each has"} its own package.json and lockfile and the workspace declaration Harvey reads at the audited root (pnpm-workspace.yaml, otherwise package.json) does not include it`;
    sentences.push(`Not enumerated as ${own}: ${listed(rows, entry)}.`);
  }
  if (leftOut.length) {
    sentences.push(`Not enumerated as ${leftOut.length === 1 ? "a target of its own, although it has" : "targets of their own, although each has"} its own package.json and lockfile, because Harvey's search for undeclared packages leaves out, by name, the folders ${leftOutFolderNames().join(", ")} and any folder whose name starts with a dot: ${listed(leftOut, entry)}.`);
  }
  const total = rows.length + leftOut.length;
  const one = total === 1;
  if (total) {
    if (PER_APP_MODULES.includes(module)) sentences.push(`No separate ${module} pass was run on ${one ? "it" : "any of them"}.`);
    if (module === "M5") {
      sentences.push(`${one ? "Unless" : "For each of them: unless"} the project's knip configuration, or a workspace declaration in a package that contains it, lists it as a workspace, no knip workspace scope was taken from its package.json, so its own dependencies and entry points may not have been assessed.`);
      downgrades = true;
    }
    if (module === "M8") {
      sentences.push(`Not run for ${one ? "it" : "any of them"}: mutation-testing runner detection from its package.json. A mutation run started from ${one ? "its folder" : "one of their folders"} only if a multi-workspace mutation plan selected a Stryker configuration there.`);
      downgrades = true;
    }
  }
  const patterns = folded.unreadPatterns ?? [];
  if (patterns.length) {
    const shown = ({ glob, reason }: (typeof patterns)[number]): string => {
      const printed = printedTreeName(glob, held);
      return `\`${printed.slice(0, PATTERN_SHOWN)}${printed.length > PATTERN_SHOWN ? "…" : ""}\`: ${reason}`;
    };
    sentences.push(`${patterns.length === 1 ? "A workspace pattern declared at the audited root was not expanded" : "Workspace patterns declared at the audited root were not expanded"} (${listed(patterns, shown)}), so the packages enumerated may differ from the ones the declaration names.`);
    downgrades = true;
  }
  if (folded.failed) {
    sentences.push("The search for undeclared nested packages did not finish, so there may be more that were not enumerated.");
    downgrades = true;
  }
  if (folded.stopped) {
    sentences.push(`The search for undeclared nested packages did not finish ${stoppedAt(folded.stopped, held)}, so there may be more that were not enumerated.`);
    downgrades = true;
  }
  if (folded.leftOutStopped) {
    sentences.push(`The search inside the folders left out by name did not finish ${stoppedAt(folded.leftOutStopped, held)}, so there may be more packages under them.`);
    downgrades = true;
  }
  return { text: sentences.join(" "), downgrades };
}

function discloseFoldedPackages(module: AuditModule, report: ProbeReport, folded: FoldedPackages): ProbeReport {
  if (!FOLDED_PACKAGE_MODULES.includes(module) || !isTyped(report)) return report;
  const onThisRow = (pkg: FoldedRow): boolean => report.instance === undefined || pkg.parent === undefined || pkg.parent === report.instance;
  const gaps = foldedPackageText(module, folded.packages.filter(onThisRow), (folded.leftOut ?? []).filter(onThisRow), folded, heldCredentials());
  const { downgrades } = gaps;
  // GitLab#3554, GitLab#3678: the two passes are both delivered, so the row says why one result can repeat.
  const repeat = ROOT_REPEAT_SENTENCES[module];
  const twice = repeat && (report.kind === "examined" || Boolean(report.findings?.length)) && folded.rootPass !== undefined && report.instance === folded.rootPass ? repeat : "";
  const text = [gaps.text, twice].filter(Boolean).join(" ");
  if (!text) return report;
  if (report.kind === "not-assessed") return { ...report, reason: `${report.reason} ${text}` };
  return downgrades
    ? { ...report, reason: [report.reason, text].filter(Boolean).join(" ") }
    : { ...report, notes: [...(report.notes ?? []), text] };
}

// Retained evidence already carries the sentences of the run that recorded it, so a replay adds none.
function foldedPackagesOf(ctx: RunContext): FoldedPackages {
  if (ctx.retainedEvidence) return { packages: [] };
  try {
    const found = findUndeclaredPackages(ctx.targetDir);
    // Each package's parent is the same on every row, so it is worked out once.
    const apps = (ctx.apps ?? [])
      .map((app) => ({ name: app.name, dir: relative(resolve(ctx.targetDir), app.path).split(sep).join("/") }))
      .sort((a, b) => b.dir.length - a.dir.length);
    const placed = (pkg: FoldedRow): FoldedRow => ({ ...pkg, parent: apps.find((app) => app.dir === "" || pkg.dir.startsWith(`${app.dir}/`))?.name });
    const rootPass = apps.length > 1 ? apps.find((app) => app.dir === "")?.name : undefined;
    return { ...found, packages: found.packages.map(placed), leftOut: found.leftOut?.map(placed), rootPass };
  } catch {
    // It runs before the first module, outside the per-module catch: an error here must not end the audit.
    return { packages: [], failed: true };
  }
}

// The seam that keeps this engine testable and offline: probes reach the outside world only through
// ctx, so a test drives real orchestration logic against fake tooling rather than a mocked runAudit.
export interface RunContext {
  targetDir: string;
  /** GitLab #2538: the spellings of the target and the checkout a retained run recorded; a replay writes them like the run did. */
  recordedClientPaths?: { target: readonly string[]; checkout: readonly string[] };
  /**
   * GitLab #2349, !373 373-R2-1: the client checkout that holds the target: the folder named to run-audit with
   * `--checkout-root` (438-R6-1), else, when a probe runs once per app (perApp), the target the apps were enumerated
   * from. An operator-named folder is the outer limit for every module that uses one: quality-scan's knip sandbox reads
   * inside it, and M8's --install copy never reaches above it (mutation-scan --checkout-root).
   */
  checkoutRoot?: string;
  env: EngagementEnv;
  /** Set by replay: the runners return retained assessments, which already hold the disclosures of the run that recorded them. */
  retainedEvidence?: boolean;
  /** An explicitly admitted registry snapshot for the M1 mechanical child. */
  semgrepRegistry?: ValidatedSemgrepRegistryInput;
  /** GitLab #2898: the client agreed to live testing of the credentials found. Without it none is tested. */
  verifyCredentials?: boolean;
  // Runs a module's CLI. `ok` requires exit 0 and all declared artifacts; the engine never parses `output` — a module's
  // own runner decides what its output means. `opts.env` (#520) overlays extra variables onto the
  // child's inherited environment, so the M10 live tier can point pii-classify at a different
  // SUPABASE_DB_URL per enumerated project; absent ⇒ the child inherits the parent env unchanged.
  // `stderr` (#1109): the child's error stream, kept SEPARATE from `output` because several probes
  // parse stdout as JSON. It is a log: what a child examined is read from a file the child writes
  // (quality-scan's --counts-out), not from here.
  exec: (command: string, args: string[], opts?: {
    env?: Record<string, string>;
    cwd?: string;
    timeoutMs?: number;
    // REASON: The audit execution contract permits cancellation before start only; a later abort does not change a real child outcome.
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-09-26 — a delayed child exits 7 after a late AbortController callback, retaining its exited receipt and pre-start-only policy.
    // FALSIFIER: test -f src/probe-exec.ts && test -d node_modules/tsx || exit 127; node --import tsx --input-type=module -e 'try { const {probeExec}=await import("./src/probe-exec.ts"); const c=new AbortController(); setTimeout(()=>c.abort(),1); const r=await probeExec(process.execPath,["-e","setTimeout(()=>process.exit(7),100)"],{signal:c.signal}); process.exit(r.receipt?.outcome.state==="cancelled"?0:1); } catch { process.exit(127); }'
    // TOUCHES: src/probe-exec.ts, src/audit-runner.ts
    signal?: AbortSignal;
    receipt?: {
      invocationId?: string;
      attempt?: number;
      target?: { identity: string; value: unknown };
      toolchain?: readonly { name: string; version: string; sha256?: string }[];
      configuration?: { identity: string; value: unknown };
      artifacts?: readonly { role: "report" | "stdout" | "stderr" | "raw-output" | "other"; path: string }[];
      measurements?: { completedTests?: number; testsDiscovered?: number; suiteLoadErrors?: number };
      secretValues?: readonly string[];
      policyAllowed?: boolean;
      policyReason?: string;
      now?: () => string;
    };
  }) => Promise<{ ok: boolean; output: string; stderr?: string; receipt?: CommandExecutionReceipt; /** How far the stop of the child's descendants was measured to reach: every one the audit found ended ("complete"), those that could be found ended ("partial"), or the process table was unreadable (src/process-tree.ts). */ descendantEnd?: "complete" | "partial" | "not-enumerated" }>;
  // Prereq probing (target node_modules, a test suite, migrations). Injected for the same reason.
  exists: (path: string) => boolean;
  // #312 findings assembly. When both are set, an emitter probe writes its Finding[] to a file in
  // captureDir and reads it back, so run-audit can assemble one engagement findings.json. Absent
  // (the default) means no capture — coverage-only runs keep their prior behaviour.
  captureDir?: string;
  readFindings?: (path: string) => Finding[];
  // #420: some module CLIs write an OBJECT artifact to --out (M3's { findings, ... }, M8's
  // { finding, moduleRecord } | { summary, ... }) rather than the bare Finding[] readFindings
  // demands. readArtifact parses that object without the array assertion so the probe can pull the
  // report-schema Finding[] it embeds — and, for M8, read the verdict --out diverts off stdout.
  readArtifact?: (path: string) => unknown;
  // #416: where the out-of-orchestrator passes (M1 semantic/live, M2 dynamic, M3 vitals, M6 verdict)
  // leave their durable results artifact. When set, a probe checks for a fresh, target-matching
  // artifact and DERIVES `ran` from it (src/audit-pass-artifact.ts). Absent ⇒ those probes keep
  // their honest partial/requires-live-run — no artifacts dir, no way to prove the pass ran.
  artifactsDir?: string;
  // #416: injected clock (epoch ms) for pass-artifact freshness. Injected so tests can pin "now";
  // the real driver sets Date.now(). Absent ⇒ findFreshPass falls back to Date.now().
  now?: number;
  // #434: the connected Supabase project ref for M7's DB advisor tier (`pnpm perf-scan <ref>`).
  // SUPABASE_ACCESS_TOKEN travels via the inherited process env, not this context — perf-scan reads
  // it itself. Absent ⇒ the advisor tier has no ref to call with, so M7 stays partial even when
  // --connected is set (a flag alone was never evidence — same rule #311/#356 apply to the ref).
  supabaseRef?: string;
  // #506: the enumerated apps and Supabase projects of a monorepo target. `apps` (>1 entry) makes
  // the per-app tiers (M4/M5/M9, M10 schema) fan out — one probe run per app dir, one ledger row
  // per app. `supabaseRefs` (>1 entry) makes M7's advisor tier fan out per project. Absent or a
  // single entry ⇒ single-instance behaviour, exactly as before. An enumerated instance that is
  // never covered must surface as an explicit partial/requires-live-run row — never absent (#506).
  apps?: { name: string; path: string }[];
  supabaseRefs?: string[];
  // #529: an operator-supplied schema location for M10's schema tier (run-audit --schema <path>),
  // tried ahead of the conventional-location probe (supabase/migrations, prisma/migrations,
  // drizzle, …), on a SINGLE-target run. Absent ⇒ probe the conventional locations only.
  schemaHint?: string;
  // #538: per-app schema locations for a MONOREPO, keyed by the app name in `apps` below (run-audit
  // --schema <app>=<path>, repeatable — one pair per app whose layout the conventional-location
  // probe would not find). schemaHint (above) is a single path and only ever applies to a
  // single-target run; on a monorepo fan-out, each app's hint (if any) comes from this map instead,
  // so an app with an unconventional layout still gets real M10 schema classification instead of
  // being limited to the conventional-location probe alone. Absent ⇒ no per-app hints supplied.
  schemaHints?: Record<string, string>;
  // #770: real-filesystem discovery for the schema tier, tried after the hint and the conventional-
  // location probe both miss — a bounded, CREATE-TABLE-filtered search for schema DDL living
  // somewhere neither recognizes (a root-level or nested schema.sql under an unconventional name,
  // e.g. launch-mvp's `initial_supabase_table_schema.sql`, nocode-rescue's `before/schema.sql`).
  // Wired to dynamic-validate.ts's discoverSchemaFiles (already built and tested for M2's stand-up
  // probe) in the real driver. Absent ⇒ the probe keeps its prior conventional-location-only
  // behaviour — no regression for a caller (or test double) that hasn't wired it.
  discoverSchemaFiles?: (dir: string) => { files: string[]; probed: string[] };
  // #520: per-Supabase-project DB connection URLs for M10's live tier, keyed by project ref. On a
  // multi-project connected run the M10 probe classifies each ref whose URL is present here and
  // records requires-live-run for any ref without one — so each enumerated project is either
  // live-classified or carries its own honest not-run row. Built by run-audit from
  // SUPABASE_DB_URL_<ref> env vars (the first ref also falling back to plain SUPABASE_DB_URL).
  // Absent ⇒ no per-DB URLs supplied.
  supabaseDbUrls?: Record<string, string>;
  // #523: operator consent for the M8 mutation tier to provision missing Stryker packages into the
  // target via `npm install --no-save` (which executes the target's npm lifecycle scripts — a real
  // trust-boundary decision). When set, the M8 probe passes `--install` to mutation-scan so the
  // scaffolded full-mutation rung is reachable under the orchestrator; absent (the default) it stays
  // off and a cold target degrades to the loud "re-run with --install" partial. Consent unlocks the
  // attempt; the status is still derived from what actually ran.
  allowTargetInstall?: boolean;
  /** GitLab #3459: run-audit --stub-check. M8 then runs the stub check, with `testCmd` in place of `npm test --` when given. */
  stubCheck?: { testCmd?: string };
  // #537: whether ctx.targetDir is a git repository ROOT — the same signal quick-scan's mechanical
  // scan uses internally (src/scan/secrets.ts's isGitRepoRoot, exported in #533) to decide whether
  // the git-history secrets tier can run at all. Checking it directly lets the M1 probe disclose that
  // sub-gap on every run, not only a capturing one with a raw findings feed to read back (#528's
  // original fix only fired when ctx.captureDir was set). Absent ⇒ the probe cannot tell and stays
  // silent on this sub-gap.
  isGitRepoRoot?: (dir: string) => boolean;
  // #1663: the one-line reason when git REFUSED to say whether ctx.targetDir is a repository root
  // (dubious ownership, a corrupt .git), which is not the same fact as "not a repository root".
  gitRefusal?: (dir: string) => string | undefined;
  // #1556: the target's data layer, as `detectOrm` resolves it — the same routing that gates the
  // Supabase RLS detectors off and emits the M1-ARCH-<LAYER> row. The M1 probe reads it to tell an
  // out-of-orchestrator tier that DID NOT RUN from one that does not apply to this architecture at
  // all. Absent ⇒ the probe calls the real `detectOrm` on ctx.targetDir; injected so a probe test
  // can pin an architecture without standing up a target tree.
  detectOrm?: (dir: string) => TargetOrm;
  // GitLab#3249: whether a Supabase project may sit anywhere in the tree, which `detectOrm` (the root alone) does not say.
  // Absent ⇒ the probe calls the real `mayHoldSupabase` on ctx.targetDir; injected as `detectOrm` is.
  mayHoldSupabase?: (dir: string) => boolean;
  // GitLab #1160: inputs to M8's journey tier. `runDir` names a directory run-journeys already wrote,
  // to grade as-is. Without it the tier plans a run over ctx.targetDir itself, and starts a target
  // process only when `authorizationPath` names an operator grant bound to that run's inventory.
  // `confirmationPath` is the client's confirmed-journey file; absent ⇒ every discovered test stays
  // an unconfirmed candidate. All three absent ⇒ a plan-only run, which is the default.
  journey?: { runDir?: string; authorizationPath?: string; confirmationPath?: string };
  /** Retention observes the exact producer return before assembly; it cannot change the result. */
  retainModuleResult?: (module: AuditModule, reports: readonly ProbeReport[]) => void;
}

export interface ModuleRunner {
  module: AuditModule;
  /**
   * #1910: production producer identities delivered through this runner. Schema-v2 bindings name
   * stable declarations and their dispatch kind; the effectiveness graph derives live routes from
   * those declarations. Mechanical producers remain owned by their phase registries and are joined
   * by the exporter rather than copied into this runner table.
   */
  producers: readonly ProductionProducerBinding[];
  // #506: a per-app/per-DB probe returns ONE outcome per instance (an array). A single-instance
  // probe returns one outcome. runAudit records one ledger row per returned outcome — so a fan-out
  // that enumerated N instances produces N rows, and an empty array is treated as a crash (a
  // fan-out with zero instances would be a silent skip, the one thing the gate exists to catch).
  // #1096: a migrated probe returns ProbeResult (Examined | NotAssessed) instead; runAudit
  // normalizes. The union is the migration seam, and `typed` is what stops it being a hole — a
  // runner that declares itself migrated is HELD to it at runtime, so a helper cannot quietly
  // launder the result back into the untyped shape while the compile-time guarantee reads as kept.
  typed?: true;
  run: (ctx: RunContext) => ProbeReport | ProbeReport[] | Promise<ProbeReport | ProbeReport[]>;
}

interface ModuleFailure {
  module: AuditModule;
  error: string;
}

export interface AuditRunResult {
  // Derived, not supplied: one row per module, each the outcome of that module's probe.
  recorded: ModuleCoverage[];
  failures: ModuleFailure[];
  // Report-schema findings captured from the module CLIs that emit them (#312). Raw and possibly
  // overlapping (shared CLIs feed two probes); assembleEngagementDocument de-duplicates.
  findings: Finding[];
  // #1064: the same findings before the merge above erases who produced them. Module attribution is
  // exactly what `findings` loses, and its loss is why #1062 was invisible from the deliverable —
  // the M7 probe captured nothing while M9's unfiltered sweep re-collected the same rows, so the
  // assembled document looked complete. The conservation gate asks "did M7 ITSELF produce its
  // planted finding", which only this map can answer.
  findingsByModule: Partial<Record<AuditModule, Finding[]>>;
  // #515: M3's top-K hotspot ranking, when the M3 probe captured one. Fed to the assembler so every
  // module's findings get the shared hotspot enrichment. Absent ⇒ M3 produced no ranking this run.
  hotspots?: string[];
  // #1049: M10's table→data-class map, when the M10 probe captured one. Fed to the assembler so
  // every module's severities are weighted by data sensitivity. Absent ⇒ M10 classified nothing this
  // run, and the assembler records that the join could not run rather than leaving it unstated.
  dataMap?: DataClassMap;
  // #1045: M8's §3b test-quality measurement, when the mutation tier produced one. Absent ⇒ no
  // mutation measurement this engagement, and M8's ledger row states why.
  testQuality?: TestQuality;
  // GitLab #1160: M8's Journey Coverage record, when the M8 probe produced one — graded, or the
  // reason the journey tier produced no grade. Absent only when the M8 runner itself crashed.
  journeyCoverage?: JourneyCoverageV1;
  // #1470: id families that collided this run and were disambiguated. Empty on a clean run; a
  // non-empty list is printed loudly by the caller, because it names a detector minting an id that
  // is not unique per finding — a real defect, just no longer one that costs the client the report.
  idCollisions: IdCollision[];
  /** Runtime-only evidence. A registered producer absent here is not live for this audit. */
  producerExecutionReceipts: ProducerExecutionReceipt[];
}

/** One finding id that arrived on two or more DIFFERENT findings, and what they were renamed to. */
interface IdCollision {
  id: string;
  /** How many distinct findings shared it (≥2). */
  count: number;
  /** The ids the 2nd..nth were given — the 1st keeps `id`. */
  renamedTo: string[];
  modules: AuditModule[];
}

// #1470 — the general guard behind the two id families proposit tripped over.
//
// MEASURED 2026-07-28 on JakeLeoDev/proposit @ 82838cef: ten modules ran, 589 findings were
// produced, the conservation ledger printed LEDGER PASS, and `--findings-out`/`--sarif-out` wrote
// NOTHING — the assembled document failed report-schema validation on two duplicate ids
// (`SB-DEFINER-AUTHZ-public.handle_new_user()`, minted from a function name that two migrations
// declare; `M4-97`, the 97th positional jscpd cluster colliding with the fixed diverged-clone scope
// sentinel of the same id). #620 and #1175 are the same class on two earlier families.
//
// Both root causes are fixed at their detectors in this change. This is the guard for the NEXT one:
// a duplicate id must never again be able to cost a client the whole deliverable. Of the three
// available dispositions —
//
//   de-duplicate  — collapses two DIFFERENT findings into one. That is the #1040 loss class, and
//                   the conservation ledger would (correctly) report it as UNACCOUNTED.
//   block         — what happens today: every finding is assembled and none is delivered.
//   disambiguate  — every finding ships, under an id that is unique.
//
// only the third keeps the two properties the audit sells: nothing is lost, and nothing is silent.
// So the distinct findings sharing an id are ordered by their serialized body, the first keeps the
// id and the rest become `<id>#2`, `<id>#3`, …, and the collision is reported to the caller to print.
// The body order, not encounter order, decides who is `#2`: GitLab #1404 measured the same two
// findings swapping ids when a producer emitted them in the other order. Byte-identical repeats are
// NOT touched — those are the shared-CLI double captures assembleEngagementDocument collapses and the
// ledger counts as `deduped`.
//
// It runs at the PRODUCE boundary (here, beside #620's per-app namespacing, which does the same job
// for a monorepo) rather than at assembly, so `findings` and `findingsByModule` carry the renamed
// rows and the conservation ledger's produced/delivered arithmetic still matches finding-for-finding.
function disambiguateFindingIds(
  findings: Finding[],
  byModule: Partial<Record<AuditModule, Finding[]>>,
): { findings: Finding[]; byModule: Partial<Record<AuditModule, Finding[]>>; collisions: IdCollision[] } {
  const distinctBodies = new Map<string, Set<string>>();
  for (const f of findings) {
    const bodies = distinctBodies.get(f.id) ?? new Set<string>();
    bodies.add(JSON.stringify(f));
    distinctBodies.set(f.id, bodies);
  }
  const collided = new Set([...distinctBodies].filter(([, bodies]) => bodies.size > 1).map(([id]) => id));
  if (!collided.size) return { findings, byModule, collisions: [] };

  // Keyed on the ORIGINAL object so both views get the same replacement — `findingsByModule` holds
  // the very objects `findings` does, and a rename applied to only one of them would make the
  // conservation gate's produced/delivered comparison disagree with itself.
  const renamed = new Map<Finding, Finding>();
  const idByBody = new Map<string, Map<string, string>>();
  const collisions = new Map<string, IdCollision>();
  for (const id of collided) {
    // A byte-identical repeat shares its body's id, so dedupe still collapses the pair at assembly.
    const ordered = [...distinctBodies.get(id)!].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const ids = new Map(ordered.map((body, index) => [body, index === 0 ? id : `${id}#${index + 1}`]));
    idByBody.set(id, ids);
    collisions.set(id, { id, count: ordered.length, renamedTo: [...ids.values()].slice(1), modules: [] });
  }
  for (const f of findings) {
    const id = idByBody.get(f.id)?.get(JSON.stringify(f));
    if (id !== undefined && id !== f.id) renamed.set(f, { ...f, id });
  }

  const remap = (list: Finding[]): Finding[] => list.map((f) => renamed.get(f) ?? f);
  const nextByModule: Partial<Record<AuditModule, Finding[]>> = {};
  for (const [module, list] of Object.entries(byModule) as [AuditModule, Finding[]][]) {
    nextByModule[module] = remap(list);
    for (const f of list) {
      const c = collisions.get(f.id);
      if (c && !c.modules.includes(module)) c.modules.push(module);
    }
  }
  return { findings: remap(findings), byModule: nextByModule, collisions: [...collisions.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)) };
}

export function formatIdCollisions(collisions: IdCollision[]): string {
  const held = heldCredentials();
  const shown = (id: string): string => redactTerminalLine(id, held);
  return [
    `⚠ ${collisions.length} finding id(s) were minted more than once this run and were disambiguated so the deliverable could still ship (#1470). A detector is deriving an id from something that is not unique per finding — fix it at the detector; the rename below is a safety net, not the answer:`,
    ...collisions.map((c) => `  ${shown(c.id)} — ${c.count} distinct findings${c.modules.length ? ` (produced by ${c.modules.join(", ")})` : ""}; renamed: ${c.renamedTo.map(shown).join(", ")}`),
  ].join("\n");
}

// A registry missing a module is the #229 defect at the source — an audit that never even tries M5
// cannot discover that it skipped M5. Checked before anything runs, so the failure arrives before
// a partial ledger exists to be mistaken for a whole one.
export function assertRegistryComplete(runners: ModuleRunner[]): void {
  const registered = new Set(runners.map((r) => r.module));
  const missing = AUDIT_MODULES.filter((module) => !registered.has(module));
  if (missing.length) {
    const detail = missing.map((m) => `${m} (${MODULES[m].name})`).join(", ");
    throw new Error(
      `Audit runner registry is incomplete — no runner for ${missing.length} module(s): ${detail}. Every module of ${AUDIT_MODULES[0]}–${AUDIT_MODULES.at(-1)} needs a runner, even one that only reports why it cannot execute; a module with no runner is a module the audit cannot know it skipped (#229).`,
    );
  }
  const duplicated = runners.map((r) => r.module).filter((m, i, all) => all.indexOf(m) !== i);
  if (duplicated.length) {
    throw new Error(`Audit runner registry registers ${[...new Set(duplicated)].join(", ")} more than once — two probes for one module means two answers to "did it run".`);
  }
}

/** Every pass a module's file holds, for a file the lookup refused; empty when none can be read out of it. */
function passesIn(ctx: RunContext, module: AuditModule): RecordedPass[] {
  try {
    const path = join(ctx.artifactsDir!, `${module}.pass.json`);
    if (!ctx.exists(path)) return [];
    const raw = ctx.readArtifact?.(path) as Partial<PassArtifact> | null | undefined;
    const earlier: unknown = raw?.priorPasses;
    return [raw, ...(Array.isArray(earlier) ? (earlier as unknown[]) : [])].filter((p): p is RecordedPass => typeof p === "object" && p !== null && "pass" in p);
  } catch {
    return [];
  }
}

// Runs every module and derives the coverage ledger from what each probe actually reported.
export async function runAudit(runners: ModuleRunner[], ctx: RunContext): Promise<AuditRunResult> {
  assertRegistryComplete(runners);

  const byModule = new Map(runners.map((r) => [r.module, r]));
  const recorded: ModuleCoverage[] = [];
  const failures: ModuleFailure[] = [];
  const findings: Finding[] = [];
  const findingsByModule: Partial<Record<AuditModule, Finding[]>> = {};
  let hotspots: string[] | undefined;
  // #1049: merged across a monorepo's per-app M10 rows — one engagement, one table→data-class view.
  // Two apps declaring the same table name collapse to the later app's classification; the join is a
  // severity weight, and both entries classify the same name, so the merge cannot invent sensitivity.
  let dataMap: DataClassMap | undefined;
  let testQuality: TestQuality | undefined;
  let journeyCoverage: JourneyCoverageV1 | undefined;
  const producerExecutionReceipts: ProducerExecutionReceipt[] = [];
  // GitLab #2195: a probe writes its re-run command and its scope into a row's reason (`pnpm detect-static <dir> exited
  // non-zero`, `scanned 0 product source files under <dir>`), and the client reads that row. The whole composed reason
  // and detail are written with the target root as `<target>` (and Harvey's checkout and temp scratch paths as
  // relativizeRunPaths writes them), here where every row is recorded, so no probe's own wording can put the operator's
  // absolute path in front of the client. The operator's console names the target once, at the start of the run.
  // Every spelling of the target and the checkout (as given, resolved, real path): a probe quotes the one it was handed and a
  // child prints the one it resolved (GitLab #2538).
  const targetPaths = [...pathSpellings(ctx.targetDir), ...(ctx.recordedClientPaths?.target ?? [])];
  const checkoutPaths = [...(ctx.checkoutRoot === undefined ? [] : pathSpellings(ctx.checkoutRoot)), ...(ctx.recordedClientPaths?.checkout ?? [])];
  const clientText = (text: string): string => relativizeRunPaths(text, targetPaths, checkoutPaths);
  const folded = foldedPackagesOf(ctx);
  // GitLab #3469: every command a module starts, so the last module can carry the run's account of them.
  const commands: (readonly string[])[] = [];
  let scanFailed = false;
  const probeCtx: RunContext = { ...ctx, exec: async (command, args, opts) => {
    commands.push(args);
    const result = await ctx.exec(command, args, opts);
    scanFailed ||= !result.ok && args.includes("quick-scan");
    return result;
  } };
  const lastModule = AUDIT_MODULES[AUDIT_MODULES.length - 1];
  // Retained evidence holds the row of the run that recorded it. The row rides on a report, so retention and replay carry it.
  const otherSteps = (module: AuditModule, own: readonly ProbeReport[]): Finding | undefined => {
    if (module !== lastModule || ctx.retainedEvidence) return undefined;
    let unreadablePassFile = false;
    let foreignPassRecord = false;
    let unknownPassFile = false;
    const passes = AUDIT_MODULES.flatMap((m) => {
      const lookup = findFreshPass(ctx, m);
      if (!lookup.fresh && !lookup.reason) return [];
      // GitLab #3544: a path that could not be examined is not a file that was found.
      if (!lookup.fresh && lookup.reason?.startsWith(UNKNOWN_RECORD)) {
        unknownPassFile = true;
        return [];
      }
      // A file refused for age or damage still records work that was done, so its passes are named too (GitLab #3469).
      const { fresh, stale } = lookup.fresh ? passSlotCensus(lookup.artifact, ctx.now ?? Date.now()) : { fresh: [], stale: passesIn(ctx, m) };
      // A record the lookup would refuse as another folder's or module's can name another client (GitLab #3479), so
      // neither its name nor its kind is taken.
      const own = [...fresh, ...stale].filter((p) => p.module === m && typeof p.target === "string" && recordedFor(p.target, ctx.targetDir));
      foreignPassRecord ||= own.length < fresh.length + stale.length;
      unreadablePassFile ||= !lookup.fresh && stale.length === 0;
      return own.map((p) => ({
        name: clientText(shownPassName(p.pass)),
        accepted: fresh.includes(p),
        ...(p.pass === "semantic" || p.pass === "verdict" ? { kind: p.pass } as const : {}),
      }));
    });
    const scanAccounted = [...findings, ...own.flatMap((r) => r.findings ?? [])].some((f) => f.id.split("@")[0] === "SEC-EGRESS-00");
    return otherStepsFinding({ commands, connected: ctx.env.connected, passes, unreadablePassFile, unknownPassFile, foreignPassRecord, scanUnaccounted: scanFailed && !scanAccounted });
  };

  // Iterate AUDIT_MODULES, not `runners`: the ledger's shape is owned by the module enumeration,
  // so a registry can never shorten the audit by reordering or under-listing itself.
  for (const module of AUDIT_MODULES) {
    const runner = byModule.get(module);
    if (!runner) continue; // unreachable — assertRegistryComplete has already thrown.
    let outcomes: ProbeOutcome[];
    try {
      const result = await runner.run(probeCtx);
      const reports = (Array.isArray(result) ? result : [result]).map((r) => discloseFoldedPackages(module, r, folded));
      // #1096: a runner that declares itself migrated and hands back a legacy outcome means a
      // helper somewhere laundered the typed result back into the untyped shape — the compile-time
      // guarantee would still read as kept while the runtime one was gone. Fail loud instead.
      if (runner.typed) {
        const legacy = reports.filter((r) => !isTyped(r));
        if (legacy.length) {
          throw new Error(
            `${module} declares itself migrated (typed: true) but returned ${legacy.length} legacy ProbeOutcome(s) — a migrated probe must return Examined | NotAssessed all the way out, or the typed contract is only decorative (#1096).`,
          );
        }
      }
      const sentRow = otherSteps(module, reports);
      if (sentRow && reports[0]) reports[0] = { ...reports[0], findings: [...(reports[0].findings ?? []), sentRow] };
      outcomes = reports.map((r) => (isTyped(r) ? toOutcome(r) : r));
      ctx.retainModuleResult?.(module, structuredClone(reports));
    } catch (err) {
      // Recorded requires-live-run because that is the honest description of the OUTPUT (there is
      // none). The reason names the crash rather than a tier, and `failures` — not this row — is
      // what stops the run: see the header, property 3.
      const message = err instanceof Error ? err.message : String(err);
      failures.push({ module, error: message });
      // GitLab #2500: the coverage row and the retained observation (the Scope limitation lines and the Module observations
      // Reason column) take one text, made once: every held value and pattern hidden on the whole message, then the run's
      // paths written relativizeRunPaths's way. A crash message is the runner's own error and can quote a child's or a
      // library's text; before, the coverage row was only path-rewritten and the observation took the message as it was.
      const reason = redactTerminalText(`runner failed: ${message}`, heldRedactor(heldCredentials(), redactSecrets), { rewrite: clientText, again: (shown) => redactSecrets(shown, heldCredentials()) });
      recorded.push({ module, status: "requires-live-run", reason });
      const sentRow = otherSteps(module, []);
      if (sentRow) {
        findings.push(sentRow);
        findingsByModule[module] = [sentRow];
      }
      try {
        ctx.retainModuleResult?.(module, [{ kind: "not-assessed", reason, provenance: "TRIED", falsifier: `repair the ${module} runner failure and retain a fresh audit` }]);
      } catch (retentionError) {
        failures.push({ module, error: `failed to retain original execution evidence: ${retentionError instanceof Error ? retentionError.message : String(retentionError)}` });
      }
      continue;
    }
    // #506: a fan-out that produced no outcome would drop the module from the ledger silently — the
    // exact omission the gate exists to prevent. Treat it as a crash, not an absence.
    if (!outcomes.length) {
      failures.push({ module, error: "runner returned no outcomes — a per-instance fan-out that enumerated nothing is a silent skip" });
      recorded.push({ module, status: "requires-live-run", reason: "runner produced no outcome for any instance" });
      continue;
    }
    for (const outcome of outcomes) {
      const instance = outcome.instance ? { instance: outcome.instance } : {};
      // GitLab#3369: a row's own text quotes its app's folder in paths under the target; it is written as the label is.
      const printed = outcome.instance ? printedTreeName(outcome.instance, heldCredentials()) : undefined;
      const rowText = (text: string): string => {
        const written = clientText(text);
        if (!outcome.instance || printed === outcome.instance || !written.includes(outcome.instance)) return written;
        return `${written.replaceAll(outcome.instance, () => printed!)} (The app folder name here is printed encoded or redacted, so a quoted command that names it does not run as written.)`;
      };
      recorded.push(
        outcome.status === "requires-live-run"
          ? { module, status: "requires-live-run", reason: rowText(outcome.reason), ...instance }
          : { module, status: outcome.status, detail: rowText(outcome.detail), ...(outcome.notes?.length ? { notes: outcome.notes.map(rowText) } : {}), ...(outcome.status === "partial" ? { reason: rowText(outcome.reason), ...(outcome.subStatus ? { subStatus: outcome.subStatus } : {}) } : {}), ...instance },
      );
      // #620: on a monorepo fan-out each app's probe emits the SAME finding ids (SLOP-01, M9-01, …),
      // so the assembled document had duplicate ids and --findings-out failed schema validation —
      // the deliverable was never written. Namespace ids by the instance they belong to so each
      // app's finding is distinct (and the location/instance still says which app it is). Only when
      // an instance is set: a single-target run keeps its ids unchanged.
      if (outcome.findings) {
        const produced = outcome.instance ? outcome.findings.map((f) => ({ ...f, id: `${f.id}@${outcome.instance}` })) : outcome.findings;
        // One at a time: a spread call overflows the stack on a very long list, outside this module's catch.
        for (const finding of produced) findings.push(finding);
        findingsByModule[module] = [...(findingsByModule[module] ?? []), ...produced];
      }
      if (outcome.status !== "requires-live-run" && outcome.hotspots?.length) hotspots = outcome.hotspots;
      if (outcome.status !== "requires-live-run" && outcome.dataMap) dataMap = { ...dataMap, ...outcome.dataMap };
      // GitLab #2448 (431-S1-3): the M8 test-quality block's reasons are client text too; a line-coverage reason names the
      // folder the coverage tool ran in.
      if (outcome.status !== "requires-live-run" && outcome.testQuality) {
        const quality = outcome.testQuality;
        testQuality = {
          ...quality,
          scopeNote: clientText(quality.scopeNote),
          lineCoverage: quality.lineCoverage.reason === undefined ? quality.lineCoverage : { ...quality.lineCoverage, reason: clientText(quality.lineCoverage.reason) },
        };
      }
      // GitLab #2243: the journey tier's not-assessed record is client text too; its re-run command names the target.
      if (outcome.journeyCoverage) {
        journeyCoverage = outcome.journeyCoverage.state === "not-assessed"
          ? { ...outcome.journeyCoverage, reason: clientText(outcome.journeyCoverage.reason), falsifier: clientText(outcome.journeyCoverage.falsifier) }
          : outcome.journeyCoverage;
      }
      if (outcome.status !== "requires-live-run" && outcome.producerExecutionReceipts) {
        assertUniqueProducerExecutionReceipts(outcome.producerExecutionReceipts);
        for (const receipt of outcome.producerExecutionReceipts) {
          if (receipt.module !== module) throw new Error(`${receipt.producerId}: execution receipt belongs to ${receipt.module}, not runner ${module}`);
          producerExecutionReceipts.push(receipt);
        }
      }
    }
  }

  const unique = disambiguateFindingIds(findings, findingsByModule);
  assertUniqueProducerExecutionReceipts(producerExecutionReceipts);
  return { recorded, failures, findings: unique.findings, findingsByModule: unique.byModule, idCollisions: unique.collisions, producerExecutionReceipts, ...(hotspots ? { hotspots } : {}), ...(dataMap ? { dataMap } : {}), ...(testQuality ? { testQuality } : {}), ...(journeyCoverage ? { journeyCoverage } : {}) };
}

export function formatFailures(failures: ModuleFailure[]): string {
  return [
    `AUDIT FAIL — ${failures.length} module runner(s) crashed. A crashed runner is a bug, not a tier:`,
    ...failures.map((f) => `  ${f.module} (${MODULES[f.module].name}): ${redactTerminalText(f.error, heldRedactor(heldCredentials(), redactSecrets))}`),
  ].join("\n");
}
