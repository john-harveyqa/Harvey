// #416 — the durable-artifact convention that lets the #229 orchestrator DERIVE `ran` for the
// passes whose real work happens outside it: M1 semantic (/vuln-scan → /triage) and live
// (detect-deeper), M2 dynamic (pentest.ts against a stood-up stack), M3 vitals (a captured report),
// and M6's reviewed verdict. Each such pass writes ONE dated results artifact at a known location;
// the probe reads it and reports `ran` ONLY when a fresh, target-matching artifact exists — else it
// keeps its honest partial/requires-live-run. This is the "derive, don't assert" rule (#229) applied
// to passes that outlive the orchestrator process: a tier flag is intent, an artifact is evidence
// (#311/#356/#351 each refused to bank `ran` off a flag for exactly this reason).

import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import type { AuditModule } from "./audit-coverage.js";
import { type Finding, recordedFindingDefects, recordedTestQualityFits, type TestQuality } from "./findings.js";
import { MAX_PASS_AGE_MS } from "./audit-pass-freshness.js";
import type { M2ScopeReceiptV1 } from "./m2-scope-receipt.js";
import type { PacketOmissions } from "./simplify-scan.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";
import { heldRedactor, redactTerminalText, stripTerminalControls } from "./terminal-controls.js";
import {
  assertProducerExecutionReceipt,
  assertUniqueProducerExecutionReceipts,
  extendProducerExecutionReceipt,
  type ProducerExecutionReceipt,
} from "./producer-execution-receipt.js";

const M3_TIERS = ["full", "reduced", "unranked"] as const;
export type M3Tier = (typeof M3_TIERS)[number];

// One recorded pass. `target` and `generatedAt` are the two fields the probe checks: it must
// describe THIS engagement's target and must not be stale. `findings` (optional) lets a pass that
// produced report-schema findings (e.g. M1's triage output, M6's written verdict) feed them into the
// deliverable the same way a captured CLI does.
export interface RecordedPass {
  module: AuditModule;
  target: string; // the engagement target this pass covered — must match the audited directory
  pass: string; // which out-of-orchestrator pass wrote it: "semantic" | "live" | "connected" | "dynamic" | "vitals" | "verdict"
  generatedAt: string; // ISO-8601; older than the freshness window ⇒ stale, cannot prove THIS audit ran
  summary?: string; // one-line human note surfaced in the ledger detail
  findings?: Finding[]; // report-schema findings the pass produced, if any
  // #502: for the M1 semantic pass, whether an M3 hotspot focus brief (scan-focus) was supplied to
  // /vuln-scan. undefined ⇒ not recorded (treated as "no focus" — an un-prioritized semantic pass
  // that must be surfaced, never silently assumed hotspot-focused).
  hotspotFocus?: boolean;
  // #530: for the M3 vitals pass, the worst-first top-K hotspot file ranking the captured report
  // produced. Surfaced by the m3 probe so the cross-module enrichment (#515) also fires when M3 ran
  // via a pass artifact (vitals off PATH during run-audit), not only the in-process capture path.
  hotspots?: string[];
  /** Number of current source files ranked by M3; pass receipts require a positive count. */
  rankedCount?: number;
  /** GitLab #3983: for an M3 vitals pass, which ranking hotspot-scan produced. Absent on a legacy or hand-recorded pass. */
  tier?: M3Tier;
  /** A measured M8 table travels with the pass, not only with a fresh mutation invocation. */
  testQuality?: TestQuality;
  /** Actual executions that produced this pass. Absence is legacy evidence, never effectiveness liveness. */
  producerExecutionReceipts?: ProducerExecutionReceipt[];
  /** Set when the findings came from a recorded input and not from a live producer. The row and its coverage text say so. */
  inputKind?: "recorded-advisor-input";
  /** GitLab #3002: for the M2 dynamic pass, which surfaces the run exercised (src/m2-scope-receipt.ts). Absent on a legacy pass. */
  m2Scope?: M2ScopeReceiptV1;
  /** GitLab #2942: for an M6 verdict, what the reviewed packet left out. Absent means that was not recorded, not that nothing was. */
  packetOmissions?: PacketOmissions;
}

// The file at <artifacts-dir>/<module>.pass.json: the most recently recorded pass, plus the tiers
// that slot already held.
//
// #1522 — why ONE accumulating slot rather than a tier-qualified filename per pass. M1 is the module
// with several out-of-orchestrator tiers (semantic, live, connected), and they contended for one
// filename: recording the connected pass DELETED a recorded semantic pass, its findings, and the
// disclosure that named the tiers still un-run — the more diligently an engagement recorded a tier,
// the quieter its M1 row got. The alternative fix, `M1.connected.pass.json` per tier, was rejected on
// two counts: (1) `pass` is a free-form string, and every reader reaches the filesystem through a
// narrowed `exists`/`readArtifact` seam with no directory listing — so a reader would have to GUESS a
// fixed set of tier names, and a pass recorded under any other name would be written to a file nobody
// ever opens, re-creating the silent-drop #1042 closed; (2) it splits one engagement's evidence
// across N files that four separate consumers would each have to re-assemble. Accumulating keeps the
// newest pass at the top level, so every existing reader is unchanged, and no tier is ever discarded.
export interface PassArtifact extends RecordedPass {
  // Passes previously recorded in this slot for the SAME module and target, newest first. Written by
  // writePassArtifact; read through passSlotCensus, which re-checks each one's own freshness.
  priorPasses?: RecordedPass[];
}

// A pass older than this describes a prior state of the target, so it cannot prove the module ran
// for THIS audit. 30 days spans a normal engagement cycle; tighten per engagement if needed.
export { MAX_PASS_AGE_MS };
// Clocks can drift slightly across the machine producing a pass and the one consuming it. Five
// minutes tolerates ordinary NTP skew without letting a far-future timestamp stay fresh forever.
export const MAX_PASS_FUTURE_SKEW_MS = 5 * 60 * 1000;

// GitLab #3423: run-audit audits the target's real path, while a recorder is handed the folder as typed, which can go
// through a link. A folder is resolved once, when the evidence is made, and stored as its real path. A stored path is
// never resolved again: it could lead elsewhere by then, and credit one folder's evidence to another.
export function realFolder(dir: string): string {
  if (!isAbsolute(dir)) return dir;
  try {
    return realpathSync.native(dir);
  } catch {
    return dir;
  }
}

// `stored` is compared exactly as written; only the folder this caller names is resolved.
export const recordedFor = (stored: string, named: string): boolean => stored === realFolder(named);

const RE_RECORD = "a record is matched on the real path of the folder it was made for, so if this is that folder, record it again";

// The conventional filename a pass writes under the engagement's artifacts dir.
const passArtifactName = (module: AuditModule): string => `${module}.pass.json`;

export type PassLookup =
  | { fresh: true; artifact: PassArtifact }
  // `reason` is set ONLY when an artifact exists but was rejected (wrong target, stale, malformed),
  // so the probe can fail loud about a rejected pass rather than silently ignoring it. Absent
  // artifact ⇒ no reason: the probe falls back to its normal not-run wording.
  | { fresh: false; reason?: string };

// The slice of the orchestrator's RunContext this lookup needs. Narrowed (#1280) so a reader
// OUTSIDE run-audit — M2's scope ledger asking whether the connected pass ran on this engagement —
// can use the same freshness/target rules without fabricating an exec/env it has no use for.
// RunContext satisfies it structurally, so every existing caller is unchanged.
interface PassArtifactSource {
  targetDir: string;
  exists: (path: string) => boolean;
  artifactsDir?: string;
  readArtifact?: (path: string) => unknown;
  now?: number;
}

// GitLab #3479: a refusal reason reaches client documents, where a record's path, its folder or the folder it was made
// for names the operator's machine and possibly another client. The paths go to the operator's console alone.
function refused(kind: string, path: string, reason: string, operatorDetail = ""): { fresh: false; reason: string } {
  console.error(stripTerminalControls(`  Refused the ${kind} at ${path}: ${reason}.${operatorDetail}`));
  return { fresh: false, reason };
}

// GitLab #3552: a parser's message quotes the file's own text, so the console gets a code or a fixed phrase, never the message.
export const failureCode = (error: unknown): string => {
  if (error instanceof SyntaxError) return "The file is not valid JSON.";
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" ? `Error code: ${code}.` : "The read failed.";
};

const unread = (kind: string, path: string, reason: string, error: unknown): { fresh: false; reason: string } =>
  refused(kind, path, reason, ` ${failureCode(error)}`);

// A refusal that starts with this word says it is not known whether a record is there, so no caller may say one was found.
export const UNKNOWN_RECORD = "Whether ";

// GitLab #3544: existsSync also answers false for a dangling or looping link and for a denied lookup.
function unexaminable(kind: string, path: string, module: AuditModule): { fresh: false; reason?: string } {
  let link = false;
  try {
    link = lstatSync(path).isSymbolicLink();
    realpathSync.native(path);
    return { fresh: false };
  } catch (error) {
    if (!link && (error as NodeJS.ErrnoException).code === "ENOENT") return { fresh: false };
    const reason = link
      ? `${kind} for ${module} is a link that could not be followed to a file`
      : `${UNKNOWN_RECORD}a ${kind} for ${module} was recorded is not known: its path could not be examined`;
    return unread(kind, path, kind === "pass artifact" ? `${reason} — cannot derive ${module} ran` : reason, error);
  }
}

// GitLab #3543: every reader takes fields from each finding and each earlier pass, so any other shape there stops the run.
const isRecordObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const absentOrObjects = (value: unknown): boolean => value === undefined || (Array.isArray(value) && value.every(isRecordObject));
const hasMalformedLists = (record: Record<string, unknown>): boolean =>
  !absentOrObjects(record.priorPasses) || [record, ...((record.priorPasses ?? []) as Record<string, unknown>[])].some((pass) => !absentOrObjects(pass.findings));

// Only a string is a stored time: Date.parse throws on an object whose own string conversion fails (GitLab#3555).
const storedTime = (value: unknown): number => (typeof value === "string" ? Date.parse(value) : Number.NaN);
const isFreshAt = (generatedAt: unknown, now: number): boolean => {
  const timestamp = storedTime(generatedAt);
  return !Number.isNaN(timestamp) && now - timestamp <= MAX_PASS_AGE_MS && timestamp - now <= MAX_PASS_FUTURE_SKEW_MS;
};

// The rows that fold a recorded pass in (foldRecordedPass, src/audit-runners.ts) are the ones that take its test-quality
// table and its execution receipts.
const FOLDED_MODULES: ReadonlySet<AuditModule> = new Set(["M4", "M5", "M8", "M9", "M10", "M11"]);

const receiptsFit = (pass: PassArtifact): boolean => {
  try {
    if (pass.producerExecutionReceipts?.length) ingestPassArtifactReceipts(pass, `audit-runner:${pass.module}`);
    return true;
  } catch {
    return false;
  }
};

// GitLab#3555: what in a record would stop the run or have the whole document refused. The reader and the writer both ask
// here. An earlier pass is judged only while it is fresh, because only then is anything in it delivered.
// `fields` names schema fields alone, for the operator's console.
function recordDefect(record: PassArtifact, module: AuditModule, now: number): { what: string; fields?: string } | undefined {
  if (hasMalformedLists(record as unknown as Record<string, unknown>)) return { what: "its findings or earlier passes are not a list of objects" };
  const delivered: RecordedPass[] = [record, ...(record.priorPasses ?? []).filter((pass) => isFreshAt(pass.generatedAt, now))];
  const defects = delivered.flatMap((pass) => (pass.findings ?? []).flatMap((finding) => recordedFindingDefects(finding as unknown as Record<string, unknown>)));
  if (defects.length) return { what: "one of its findings does not fit the report's finding format", fields: [...new Set(defects)].join(", ") };
  if (module === "M3") {
    const { hotspots, rankedCount } = record as { hotspots?: unknown; rankedCount?: unknown };
    if (hotspots !== undefined && !(Array.isArray(hotspots) && hotspots.every((path) => typeof path === "string"))) return { what: "its hotspot list is not a list of file paths" };
    if (rankedCount !== undefined && typeof rankedCount !== "number") return { what: "its ranked-file count is not a number" };
    if (delivered.some((pass) => pass.tier !== undefined && !M3_TIERS.includes(pass.tier))) return { what: "its ranking tier is not one of full, reduced or unranked" };
  }
  if (FOLDED_MODULES.has(module)) {
    if (delivered.some((pass) => pass.testQuality !== undefined && !recordedTestQualityFits(pass.testQuality))) return { what: "its test-quality table does not fit the report's format" };
    if (!receiptsFit(record)) return { what: "its producer execution receipts are not valid" };
  }
  return undefined;
}

const otherFolder = (kind: string, path: string, module: AuditModule, stored: unknown, named: string): { reason: string; operatorDetail: string } => ({
  reason: typeof stored === "string" ? `${kind} for ${module} covers a different folder from the audited one` : `${kind} for ${module} names no folder it was made for`,
  operatorDetail: ` It was made for ${typeof stored === "string" ? stored : "<none>"}; the audited folder is ${named}; ${RE_RECORD}.`,
});

// Reads the pass artifact for `module` and decides whether it is fresh evidence THIS target's pass
// ran. Reaches the filesystem only through ctx (exists/readArtifact), so it stays offline-testable.
export function findFreshPass(ctx: PassArtifactSource, module: AuditModule): PassLookup {
  if (!ctx.artifactsDir || !ctx.readArtifact) return { fresh: false };
  const path = join(ctx.artifactsDir, passArtifactName(module));
  if (!ctx.exists(path)) return unexaminable("pass artifact", path, module);

  let raw: Partial<PassArtifact> | undefined;
  try {
    raw = ctx.readArtifact(path) as Partial<PassArtifact> | undefined;
  } catch (error) {
    return unread("pass artifact", path, `pass artifact for ${module} could not be read or is not valid JSON — cannot derive ${module} ran`, error);
  }
  if (!raw || raw.module !== module) {
    return refused("pass artifact", path, `pass artifact for ${module} is missing or names a different module — cannot derive ${module} ran`);
  }
  if (typeof raw.target !== "string" || !recordedFor(raw.target, ctx.targetDir)) {
    const other = otherFolder("pass artifact", path, module, raw.target, ctx.targetDir);
    return refused("pass artifact", path, `${other.reason} — not evidence THIS target's ${module} ran`, other.operatorDetail);
  }
  const defect = recordDefect(raw as PassArtifact, module, ctx.now ?? Date.now());
  if (defect) {
    return refused("pass artifact", path, `pass artifact for ${module} is malformed: ${defect.what} — cannot derive ${module} ran`, defect.fields ? ` Fields that do not fit: ${defect.fields}.` : "");
  }
  if (module === "M3" && raw.rankedCount === 0) {
    return refused("pass artifact", path, `pass artifact for ${module} ranked 0 files — an empty capture cannot prove M3 ran`);
  }
  const rejected = timestampRejection("pass artifact", module, raw.generatedAt, ctx.now ?? Date.now());
  return rejected ? refused("pass artifact", path, rejected) : { fresh: true, artifact: raw as PassArtifact };
}

function timestampRejection(kind: string, module: AuditModule, generatedAt: unknown, now: number): string | undefined {
  const ts = storedTime(generatedAt);
  if (Number.isNaN(ts)) return `${kind} for ${module} has no valid generatedAt timestamp — cannot judge freshness`;
  // Date.parse accepts text beside a date, so the stored string is never quoted: it can hold a path (GitLab #3479).
  const generated = new Date(ts).toISOString();
  const ageDays = Math.round((now - ts) / (24 * 60 * 60 * 1000));
  if (ts - now > MAX_PASS_FUTURE_SKEW_MS) {
    return `${kind} for ${module} is future-dated (generated ${generated}, more than the ${MAX_PASS_FUTURE_SKEW_MS / 60_000}-minute clock-skew tolerance); correct the producer clock and re-run the pass`;
  }
  if (now - ts > MAX_PASS_AGE_MS) {
    return `${kind} for ${module} is stale (generated ${generated}, ${ageDays} days ago — past the ${Math.round(MAX_PASS_AGE_MS / (24 * 60 * 60 * 1000))}-day freshness window); re-run the pass`;
  }
  return undefined;
}

// GitLab #1583 — a pass that ran far enough to MEASURE why it could not assess its module, but probed
// nothing. It must not be a pass artifact: findFreshPass would turn it into an Examined `ran`, and a
// module that probed nothing must never read as assessed. Before this record existed the measured
// reason (e.g. "the app failed to build at route X, so cross-tenant BOLA did not run") reached only
// the console, and run-audit printed its generic not-run wording. It lives beside the pass slot, is
// read only when no fresh pass exists, and is held to the same target and freshness rules.
interface NotAssessedRecord {
  module: AuditModule;
  target: string;
  generatedAt: string;
  reason: string;
  provenance: "MEASURED";
  falsifier: string;
}

const notAssessedName = (module: AuditModule): string => `${module}.not-assessed.json`;

// GitLab#3565: writeFileSync follows a link and creates its destination, wherever it points.
function assertNoBrokenLink(path: string): void {
  let link = false;
  try {
    link = lstatSync(path).isSymbolicLink();
    realpathSync.native(path);
  } catch (error) {
    if (link) throw new Error(`${path} is a link that could not be followed to a file. ${failureCode(error)} Nothing was written through it. Remove the link first.`);
  }
}

export function writeNotAssessedRecord(dir: string, record: NotAssessedRecord): string {
  if (!record.target.trim() || !record.reason.trim()) throw new Error("a not-assessed record needs a target and a reason");
  if (Number.isNaN(Date.parse(record.generatedAt))) throw new Error(`not-assessed record generatedAt is not a valid ISO-8601 timestamp: ${record.generatedAt}`);
  const path = join(dir, notAssessedName(record.module));
  assertNoBrokenLink(path);
  mkdirSync(dir, { recursive: true });
  writeFileSync(path, `${JSON.stringify({ ...record, target: realFolder(record.target) }, null, 2)}\n`);
  return path;
}

export function findFreshNotAssessed(ctx: PassArtifactSource, module: AuditModule): { fresh: true; record: NotAssessedRecord } | { fresh: false; reason?: string } {
  if (!ctx.artifactsDir || !ctx.readArtifact) return { fresh: false };
  const path = join(ctx.artifactsDir, notAssessedName(module));
  if (!ctx.exists(path)) return unexaminable("not-assessed record", path, module);
  let raw: Partial<NotAssessedRecord> | undefined;
  try {
    raw = ctx.readArtifact(path) as Partial<NotAssessedRecord> | undefined;
  } catch (error) {
    return unread("not-assessed record", path, `not-assessed record for ${module} could not be read or is not valid JSON`, error);
  }
  // The row prints the provenance and falsifier too, and writeNotAssessedRecord writes both as text.
  const notText = (value: unknown): boolean => value !== undefined && typeof value !== "string";
  if (!raw || raw.module !== module || typeof raw.reason !== "string" || !raw.reason.trim() || notText(raw.provenance) || notText(raw.falsifier)) {
    return refused("not-assessed record", path, `not-assessed record for ${module} is malformed or names a different module`);
  }
  if (typeof raw.target !== "string" || !recordedFor(raw.target, ctx.targetDir)) {
    const other = otherFolder("not-assessed record", path, module, raw.target, ctx.targetDir);
    return refused("not-assessed record", path, other.reason, other.operatorDetail);
  }
  const rejected = timestampRejection("not-assessed record", module, raw.generatedAt, ctx.now ?? Date.now());
  return rejected ? refused("not-assessed record", path, rejected) : { fresh: true, record: raw as NotAssessedRecord };
}

// Every pass the slot holds, split by its OWN freshness (#1522). A superseded tier is evidence in
// exactly the same way the newest one is, and a superseded tier that has since gone stale is not
// evidence at all — but it is never dropped in silence: the probes name it on the row.
export function passSlotCensus(artifact: PassArtifact, now: number): { fresh: RecordedPass[]; stale: RecordedPass[] } {
  const { priorPasses, ...newest } = artifact;
  const all = [newest, ...(priorPasses ?? [])];
  const fresh = (pass: RecordedPass): boolean => isFreshAt(pass.generatedAt, now);
  return {
    fresh: all.filter(fresh),
    stale: all.filter((pass) => !fresh(pass)),
  };
}

// GitLab #2139: Date.parse accepts text and control characters beside a date, so a stored timestamp is never printed as written.
export const shownTimestamp = (generatedAt: string): string => {
  const timestamp = storedTime(generatedAt);
  return Number.isNaN(timestamp) ? "no valid timestamp" : new Date(timestamp).toISOString();
};

// The name and summary are stored free text and a label reaches client documents, so both are redacted here for every caller.
const shownText = (stored: string): string => redactTerminalText(String(stored), heldRedactor(heldCredentials(), redactSecrets));
// A damaged record can hold anything as a pass name, or nothing, and a row that names it must still print its own reason.
export const shownPassName = (name: unknown): string => (typeof name === "string" ? shownText(name) : "unnamed");
export const passLabel = (pass: RecordedPass): string => `${shownPassName(pass.pass)} pass (${shownTimestamp(pass.generatedAt)}${typeof pass.summary === "string" && pass.summary ? `: ${shownText(pass.summary)}` : ""})${pass.inputKind === "recorded-advisor-input" ? " [recorded advisor input, not a response from a hosted project]" : ""}`;
export const rejectedPassLabel = (pass: RecordedPass, now: number): string => {
  const timestamp = storedTime(pass.generatedAt);
  if (Number.isNaN(timestamp)) return `${passLabel(pass)} [invalid timestamp]`;
  if (timestamp - now > MAX_PASS_FUTURE_SKEW_MS) return `${passLabel(pass)} [future-dated beyond ${MAX_PASS_FUTURE_SKEW_MS / 60_000}-minute tolerance]`;
  return `${passLabel(pass)} [stale beyond ${MAX_PASS_AGE_MS / (24 * 60 * 60 * 1000)}-day window]`;
};

// GitLab #3983: a pass hotspot-scan wrote before the tier was a field states it in the summary it generated, in this exact shape.
const LEGACY_M3_SUMMARY_TIER = /^\d+ file\(s\) ranked, (reduced tier \(vitals unavailable\)|unranked \(complexity-only\)), \d+ finding\(s\)$/;
const recordedM3Tier = (pass: RecordedPass): M3Tier | undefined => {
  if (pass.tier || typeof pass.summary !== "string") return pass.tier;
  const label = LEGACY_M3_SUMMARY_TIER.exec(pass.summary)?.[1];
  return label ? (label.startsWith("reduced") ? "reduced" : "unranked") : undefined;
};

// The tier that limits what a slot's fresh M3 passes show: none when any of them holds a full ranking.
export function limitedM3Tier(artifact: PassArtifact, now: number): Exclude<M3Tier, "full"> | undefined {
  const tiers = passSlotCensus(artifact, now).fresh.map(recordedM3Tier);
  return tiers.includes("full") ? undefined : tiers.find((tier) => tier === "reduced" || tier === "unranked");
}

// The `ran` outcome a probe returns when a fresh pass artifact proves the out-of-orchestrator work
// happened. Carries the findings of EVERY fresh pass in the slot (#1522 — before the slot
// accumulated, a second recorded tier deleted the first one's findings on its way in) and names any
// stale tier it holds rather than passing over it.
export function ranFromPass(artifact: PassArtifact, mechanicalDetail: string, now = Date.now(), counts: (pass: RecordedPass) => boolean = () => true): { status: "ran"; detail: string; findings?: Finding[] } {
  const census = passSlotCensus(artifact, now);
  const fresh = census.fresh.filter(counts);
  const { stale } = census;
  const staleNote = stale.length ? ` [also recorded, but stale and therefore NOT collected: ${stale.map((pass) => rejectedPassLabel(pass, now)).join(", ")}]` : "";
  const detail = `${[mechanicalDetail, ...fresh.map(passLabel)].join(" + ")}${staleNote}`;
  const findings = fresh.flatMap((p) => p.findings ?? []);
  return findings.length ? { status: "ran", detail, findings } : { status: "ran", detail };
}

// ---- The write side (#448): passes emit the artifact findFreshPass reads. ----

// Assemble a PassArtifact from parts, validating the two fields the reader gates on (a non-empty
// target and a real ISO timestamp) at construction — so a malformed artifact fails at the emitting
// pass, not silently on the next audit. generatedAt is passed in (not stamped here) so the caller
// owns the clock; the record-pass CLI stamps `new Date().toISOString()`.
export function buildPassArtifact(parts: {
  module: AuditModule;
  target: string;
  pass: string;
  generatedAt: string;
  summary?: string;
  findings?: Finding[];
  hotspotFocus?: boolean;
  hotspots?: string[];
  rankedCount?: number;
  tier?: M3Tier;
  testQuality?: TestQuality;
  producerExecutionReceipts?: readonly ProducerExecutionReceipt[];
  inputKind?: "recorded-advisor-input";
  m2Scope?: M2ScopeReceiptV1;
  packetOmissions?: PacketOmissions;
}): PassArtifact {
  if (!parts.target.trim()) throw new Error("pass artifact needs a non-empty target (the audited directory)");
  if (!parts.pass.trim()) throw new Error("pass artifact needs a non-empty pass name (e.g. semantic, dynamic, verdict)");
  if (Number.isNaN(Date.parse(parts.generatedAt))) throw new Error(`pass artifact generatedAt is not a valid ISO-8601 timestamp: ${parts.generatedAt}`);
  if (parts.producerExecutionReceipts) assertUniqueProducerExecutionReceipts(parts.producerExecutionReceipts);
  const target = realFolder(parts.target);
  const producerExecutionReceipts = parts.producerExecutionReceipts?.map((receipt) => extendProducerExecutionReceipt(
    receipt,
    { kind: "artifact-produce", from: receipt.edges.at(-1)!.to, to: `pass-artifact:${parts.module}:${parts.pass}` },
    { module: parts.module, target, pass: parts.pass, generatedAt: parts.generatedAt },
  ));
  return {
    module: parts.module,
    target,
    pass: parts.pass,
    generatedAt: parts.generatedAt,
    ...(parts.summary ? { summary: parts.summary } : {}),
    // GitLab #3284: an M1 pass keeps an empty list, which is a clean result; no list at all means no results were attached.
    ...(parts.findings && (parts.findings.length || parts.module === "M1") ? { findings: parts.findings } : {}),
    ...(parts.hotspotFocus !== undefined ? { hotspotFocus: parts.hotspotFocus } : {}),
    ...(parts.hotspots?.length ? { hotspots: parts.hotspots } : {}),
    ...(parts.rankedCount !== undefined ? { rankedCount: parts.rankedCount } : {}),
    ...(parts.tier ? { tier: parts.tier } : {}),
    ...(parts.testQuality ? { testQuality: parts.testQuality } : {}),
    ...(producerExecutionReceipts?.length ? { producerExecutionReceipts } : {}),
    ...(parts.inputKind ? { inputKind: parts.inputKind } : {}),
    ...(parts.m2Scope ? { m2Scope: parts.m2Scope } : {}),
    ...(parts.packetOmissions ? { packetOmissions: parts.packetOmissions } : {}),
  };
}

/** Strict effectiveness read: validates producer multiplicity and witnesses this artifact's ingest. */
export function ingestPassArtifactReceipts(artifact: PassArtifact, consumerId: string): ProducerExecutionReceipt[] {
  if (!consumerId.trim()) throw new Error("pass artifact ingestion needs a non-empty consumer id");
  if (!artifact.producerExecutionReceipts?.length) throw new Error("pass artifact has no actual producer execution receipts");
  assertUniqueProducerExecutionReceipts(artifact.producerExecutionReceipts);
  return artifact.producerExecutionReceipts.map((receipt) => {
    assertProducerExecutionReceipt(receipt);
    const expectedArtifact = `pass-artifact:${artifact.module}:${artifact.pass}`;
    if (receipt.edges.at(-1)?.kind !== "artifact-produce" || receipt.edges.at(-1)?.to !== expectedArtifact) {
      throw new Error(`${receipt.producerId}: pass artifact producer edge is missing or misbound`);
    }
    return extendProducerExecutionReceipt(receipt, {
      kind: "artifact-ingest",
      from: expectedArtifact,
      to: consumerId,
    }, { artifact: { module: artifact.module, target: artifact.target, pass: artifact.pass, generatedAt: artifact.generatedAt } });
  });
}

// Fold a newly recorded pass into whatever the slot already held (#1522). The incoming pass becomes
// the top-level one (so every reader keeps seeing the most recent tier where it always was) and the
// tiers it supersedes move to priorPasses. Re-recording the SAME tier replaces that tier only — a
// re-run of the semantic pass is a correction of the semantic pass, not a second one. An existing
// artifact for a different module or a different target is not this engagement's evidence, so it is
// not carried; findFreshPass would reject it on the next audit anyway.
export function mergePassArtifact(existing: PassArtifact | undefined, incoming: PassArtifact): PassArtifact {
  if (!existing || existing.module !== incoming.module || existing.target !== incoming.target) return incoming;
  const { priorPasses, ...newest } = existing;
  const kept = [newest, ...(priorPasses ?? [])].filter((p) => p.pass !== incoming.pass);
  return kept.length ? { ...incoming, priorPasses: kept } : incoming;
}

// Write the artifact to <dir>/<module>.pass.json, creating the dir if needed. Returns the path.
// The counterpart to findFreshPass: what a pass calls so the orchestrator can later derive `ran`.
export function writePassArtifact(dir: string, artifact: PassArtifact): string {
  if (artifact.module === "M3" && artifact.rankedCount === 0) {
    throw new Error("refusing to record an M3 pass that ranked 0 files");
  }
  // GitLab#3562: run-audit would refuse this pass, and with it every pass already in its slot.
  const incoming = recordDefect(artifact, artifact.module, storedTime(artifact.generatedAt));
  if (incoming) {
    throw new Error(`refusing to record the ${artifact.module} ${artifact.pass} pass: ${incoming.what}, so run-audit would refuse the record.${incoming.fields ? ` Fields that do not fit: ${incoming.fields}.` : ""} Nothing was written.`);
  }
  const path = join(dir, passArtifactName(artifact.module));
  assertNoBrokenLink(path);
  mkdirSync(dir, { recursive: true });
  let existing: PassArtifact | undefined;
  if (existsSync(path)) {
    try {
      existing = JSON.parse(readFileSync(path, "utf8")) as PassArtifact;
    } catch (err) {
      // Overwriting would discard whatever tiers this slot holds, unread. Refuse loudly instead.
      throw new Error(`${path} exists but could not be read or is not valid JSON. ${failureCode(err)} Recording ${artifact.pass} would discard the passes it holds. Move or delete it first.`);
    }
    // GitLab #3543: merged in, a malformed list would have the new pass refused along with the old ones.
    if (isRecordObject(existing) && hasMalformedLists(existing)) {
      throw new Error(`${path} holds findings or earlier passes that are not a list of objects, so run-audit refuses it. Recording ${artifact.pass} into it is refused. Repair, move or delete it first.`);
    }
  }
  const merged = mergePassArtifact(existing, artifact);
  const held = recordDefect(merged, artifact.module, storedTime(artifact.generatedAt));
  if (held) {
    throw new Error(`${path} holds an earlier pass run-audit refuses: ${held.what}.${held.fields ? ` Fields that do not fit: ${held.fields}.` : ""} Recording ${artifact.pass} into it is refused. Repair, move or delete it first.`);
  }
  // GitLab #3423: a slot recorded under another spelling of a folder is not carried, so the recorder says which tiers went.
  if (existing?.module === artifact.module && existing.target !== artifact.target) {
    const dropped = [existing, ...(existing.priorPasses ?? [])].map((p) => `${p.pass} (${p.generatedAt})`).join(", ");
    console.error(`  Dropped from the ${artifact.module} slot: ${dropped}. It was recorded under a different folder path (a link's spelling or another folder). Record each again if it was for this folder.`);
  }
  writeFileSync(path, `${JSON.stringify(merged, null, 2)}\n`);
  return path;
}
