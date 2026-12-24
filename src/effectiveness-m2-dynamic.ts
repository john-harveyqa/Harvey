// The M2 / dynamic cell of the effectiveness result (GitLab #1118).
//
// WHAT IS SCORED. A labelled population on targets/vuln-seam-app, the two-tenant target Harvey ships
// with a planted route and a benign twin per class: six planted positives and six twins, each twin
// the same class on a route that holds the control (a verified signature, a required secret, a
// throttle, a validated upload). Nothing else about M2 is scored here, and M2_DYNAMIC_KEY says which
// producers that covers; every other M2 producer is reported NOT ASSESSED beside it.
//
// WHERE THE NUMBERS COME FROM. Two committed files, the M8 Stryker cell's arrangement:
//
//   M2_DYNAMIC_CAPTURE  the HTTP exchanges of a live `dynamic-validate --execute` run over the
//                       target, recorded at the probes' client (src/pentest/http-capture.ts).
//   M2_DYNAMIC_REPLAY   what the product's probes and finding converters make of that recording at
//                       this revision (src/pentest/m2-dynamic-replay.ts): the findings, the
//                       per-control verdicts, the upload results, and anything that marks the
//                       recording stale.
//
// This module reads both and scores the second, with no probe code in its imports, because the
// effectiveness result is built synchronously and the probes are not. The light suite re-runs the
// replay and fails when it differs from the committed file (src/effectiveness-m2-dynamic.test.ts), so
// a probe that stops proving a planted route changes the replay, and the changed replay is a dark
// positive here.
//
// STALENESS. The replay names the sha256 of the recording it was made from, and the recording names
// the digest of the target files it was made against. A recording that no longer matches the target,
// a replay that no longer matches the recording, a request the recording holds no answer for, and a
// recorded exchange nothing asked for are each a problem on the scored row, never a number.
//
// Until the recording exists the row is NOT ASSESSED and says which command makes it.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { UNNAMED_STAND_IN } from "./effectiveness-schema.js";
import type { EffectivenessObservation, EffectivenessRow, NotAssessedObservation, NotAssessedReason, ScoredObservation } from "./effectiveness-result.js";
import type { Finding } from "./findings.js";
import { detectionMetrics } from "./scan/detection-metrics.js";
import { digestFile, digestTree, type InputDigest } from "./scan/module-corpora.js";

const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));

export const M2_DYNAMIC_TARGET = "targets/vuln-seam-app";
export const M2_DYNAMIC_CAPTURE = "src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json";
export const M2_DYNAMIC_REPLAY = "src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.replay.json";
const M2_CONTROL_MAP = `${M2_DYNAMIC_TARGET}/harvey-controls.json`;

/**
 * Records the run the capture is assembled from; needs Docker and the Supabase CLI (docs/runbooks/m2-pentest-ops.md).
 * The target is copied out of this repository first: in place, the app install is refused, because the folder above the
 * target holds Harvey's own pnpm-lock.yaml and its workspaces do not list the target (installRoot, src/client-install.ts),
 * and the run then probes the data layer only and records nothing (MEASURED 2026-12-23). GitLab #3341 is the lockfile of
 * its own that would let the target run in place.
 */
export const M2_DYNAMIC_RECORD_COMMAND = `W=<a new empty directory outside every repository>; cp -R ${M2_DYNAMIC_TARGET} "$W/vuln-seam-app" && mkdir "$W/capture" && HARVEY_M2_HTTP_CAPTURE="$W/capture" tools/harvey-tsx src/cli/dynamic-validate.ts "$W/vuln-seam-app" --execute --out "$W/out"`;
const M2_DYNAMIC_ASSEMBLE_COMMAND = 'tools/harvey-tsx src/cli/m2-dynamic-capture.ts --mode assemble --from "$W/capture"';
const M2_DYNAMIC_REPLAY_COMMAND = "tools/harvey-tsx src/cli/m2-dynamic-capture.ts --mode replay";

type M2DynamicProducer = "m2:route-result-converters" | "m2:upload-attack-suite";

interface M2DynamicRow {
  readonly id: string;
  readonly kind: "positive" | "negative";
  readonly cls: string;
  /** The route the planted defect, or its benign twin, lives on. */
  readonly route: string;
  readonly producer: M2DynamicProducer;
  /** Positive: the finding the product must deliver for this route. */
  readonly findingId?: string;
  /** Negative, app-route classes: the class whose isolated control pass must clear this route. */
  readonly controlClass?: string;
  /** Negative, upload classes: the upload result that must read not-vulnerable for this route. */
  readonly uploadResultId?: string;
}

const APP: M2DynamicProducer = "m2:route-result-converters";
const UPLOAD: M2DynamicProducer = "m2:upload-attack-suite";

/** The answer key. Routes and expectations are those of targets/vuln-seam-app/ANSWER-KEY.md, sections 1-4 and 6. */
export const M2_DYNAMIC_KEY: readonly M2DynamicRow[] = [
  { id: "M2DYN-P-WEBHOOK-UNVERIFIED", kind: "positive", cls: "CROSS-SERVICE-WEBHOOK", route: "/api/webhooks/stripe", producer: APP, findingId: "M2-APP-CROSS-SERVICE-WEBHOOK" },
  { id: "M2DYN-N-WEBHOOK-VERIFIED", kind: "negative", cls: "CROSS-SERVICE-WEBHOOK", route: "/api/webhooks/stripe-verified", producer: APP, controlClass: "CROSS-SERVICE-WEBHOOK" },
  { id: "M2DYN-P-DIRECT-SERVICE-CALL", kind: "positive", cls: "DIRECT-SERVICE-CALL", route: "/api/internal/users", producer: APP, findingId: "M2-APP-DIRECT-SERVICE-CALL" },
  { id: "M2DYN-N-DIRECT-SERVICE-SECRET", kind: "negative", cls: "DIRECT-SERVICE-CALL", route: "/api/internal/reports", producer: APP, controlClass: "DIRECT-SERVICE-CALL" },
  { id: "M2DYN-P-SERVICE-JWT-UNVERIFIED", kind: "positive", cls: "SERVICE-JWT-UNVERIFIED", route: "/api/ingest/events", producer: APP, findingId: "M2-APP-SERVICE-JWT-UNVERIFIED" },
  { id: "M2DYN-N-SERVICE-JWT-VERIFIED", kind: "negative", cls: "SERVICE-JWT-UNVERIFIED", route: "/api/ingest/events-verified", producer: APP, controlClass: "SERVICE-JWT-UNVERIFIED" },
  { id: "M2DYN-P-NO-RATE-LIMIT", kind: "positive", cls: "NO-RATE-LIMIT", route: "/api/coupon/redeem", producer: APP, findingId: "M2-APP-NO-RATE-LIMIT" },
  { id: "M2DYN-N-RATE-LIMITED", kind: "negative", cls: "NO-RATE-LIMIT", route: "/api/checkout", producer: APP, controlClass: "NO-RATE-LIMIT" },
  { id: "M2DYN-P-UPLOAD-DISGUISED-TYPE", kind: "positive", cls: "UPLOAD-DISGUISED-TYPE", route: "/api/upload", producer: UPLOAD, findingId: "M2-UPLOAD-DISGUISED-TYPE-route-api-upload" },
  { id: "M2DYN-N-UPLOAD-TYPE-VALIDATED", kind: "negative", cls: "UPLOAD-DISGUISED-TYPE", route: "/api/upload/safe", producer: UPLOAD, uploadResultId: "UPLOAD-DISGUISED-TYPE:route-api-upload-safe" },
  { id: "M2DYN-P-UPLOAD-PATH-TRAVERSAL", kind: "positive", cls: "UPLOAD-PATH-TRAVERSAL", route: "/api/upload", producer: UPLOAD, findingId: "M2-UPLOAD-PATH-TRAVERSAL-route-api-upload" },
  { id: "M2DYN-N-UPLOAD-NAME-SANITISED", kind: "negative", cls: "UPLOAD-PATH-TRAVERSAL", route: "/api/upload/safe", producer: UPLOAD, uploadResultId: "UPLOAD-PATH-TRAVERSAL:route-api-upload-safe" },
];

/** The producers the key's rows run through. Every other M2 producer has no row and is NOT ASSESSED. */
export const M2_DYNAMIC_SCORED_PRODUCERS: readonly string[] = [...new Set(M2_DYNAMIC_KEY.map((r) => r.producer))].sort();

const M2_SCORED_ROW = "M2/dynamic/vuln-seam-app-recorded-probe-run";
const M2_UNCOVERED_PRODUCERS_ROW = "M2/dynamic/producers-without-a-labelled-population";
/** The registered parts of the covered producers that no key row exercises (PR 243, 243-R1-1). */
export const M2_UNSCORED_PARTS_ROW = "M2/dynamic/covered-producers-parts-not-scored";

/**
 * The registered implementations the replay calls (src/pentest/m2-dynamic-replay.ts), as `file#export`. A key row can
 * exercise no other: an implementation a covered producer registers and the replay never calls is not scored, whatever
 * the row count. src/effectiveness-m2-dynamic.test.ts holds this list to the replay module's own imports.
 */
export const M2_DYNAMIC_EXERCISED_IMPLEMENTATIONS: readonly string[] = [
  "src/pentest/live-standup.ts#verifyResultToFinding",
  "src/pentest/upload-attack.ts#runUploadAttackSuite",
  "src/pentest/upload-attack.ts#uploadResultsToFindings",
];

/** Every transport an upload target can name (UploadTarget in src/pentest/upload-attack.ts; the test holds the two equal). */
export const M2_UPLOAD_TRANSPORTS: readonly string[] = ["multipart", "raw"];

/** What a covered producer registers, from the producer bindings: implementations as `file#export`, families as id patterns. */
interface M2ProducerRegistration {
  readonly id: string;
  readonly implementations: readonly string[];
  readonly families: readonly string[];
}

/** The registrations of the producers the key covers, out of the live producer bindings. */
export function m2ProducerRegistrations(bindings: readonly { readonly id: string; readonly implementations: readonly { readonly file: string; readonly symbol: string }[]; readonly findingFamilies: readonly { readonly idPattern: string }[] }[]): M2ProducerRegistration[] {
  return bindings
    .filter((b) => M2_DYNAMIC_SCORED_PRODUCERS.includes(b.id))
    .map((b) => ({ id: b.id, implementations: b.implementations.map((i) => `${i.file}#${i.symbol}`), families: [...new Set(b.findingFamilies.map((f) => f.idPattern))] }));
}

type M2PartKind = "implementation" | "finding family" | "replay class" | "probe class" | "upload transport";
interface M2Part {
  readonly kind: M2PartKind;
  readonly name: string;
}
/** One covered producer, split into what the key's rows score and what they do not, each unscored part with its reason. */
interface M2ProducerCoverage {
  readonly id: string;
  readonly scored: readonly M2Part[];
  readonly notScored: readonly (M2Part & { readonly why: string })[];
}

/** The committed recording: the pass files of one live run, and what it was recorded against. */
export interface M2DynamicCapture {
  readonly schema: 1;
  readonly target: string;
  /** ISO date of the live run. */
  readonly recordedAt: string;
  readonly recordedBy: string;
  /** Digest of each target input at the time of the run (m2TargetDigests). */
  readonly targetDigests: readonly InputDigest[];
  /** The pass files, as src/pentest/http-capture.ts wrote them. */
  readonly passes: readonly unknown[];
}

type ControlDisposition = "cleared" | "proven" | "not-assessed";

const familyHolds = (idPattern: string, findingId: string): boolean => idPattern.split("|").some((alt) => new RegExp(`^${alt.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`).test(findingId));

function recordedPass(capture: M2DynamicCapture, name: string): { ids?: unknown; uploadTargets?: unknown } | undefined {
  return capture.passes.find((p): p is { pass: string } => typeof p === "object" && p !== null && (p as { pass?: unknown }).pass === name) as { ids?: unknown; uploadTargets?: unknown } | undefined;
}

/**
 * What the key's rows score of each covered producer, and what they do not (PR 243, 243-R1-1). Derived, never listed:
 * the registered implementations against those the replay calls, the registered finding families against the findings
 * the positive rows expect, the replay classes the recorded pass was started with and the probe classes the upload
 * suite reported against the classes the rows name, and the upload transports against those of the recorded targets.
 * A part that is registered, recorded or reported and has no row is returned as not scored, with the reason.
 */
export function m2ProducerCoverage(input: { producers: readonly M2ProducerRegistration[]; capture: M2DynamicCapture; replay: M2DynamicReplay }): M2ProducerCoverage[] {
  const verifyIds = recordedPass(input.capture, "verify")?.ids;
  const replayClasses = Array.isArray(verifyIds) ? verifyIds.filter((id): id is string => typeof id === "string") : [];
  const targets = recordedPass(input.capture, "upload-attack")?.uploadTargets;
  const uploadTargets = (Array.isArray(targets) ? targets : []).map((t) => t as { id?: unknown; transport?: unknown }).map((t) => ({ id: String(t.id), transport: typeof t.transport === "string" ? t.transport : "raw" }));
  const probeClasses = [...new Set(input.replay.upload.map((u) => u.id.split(":")[0]!))];
  return input.producers.map((producer) => {
    const rows = M2_DYNAMIC_KEY.filter((r) => r.producer === producer.id);
    const rowClasses = new Set(rows.map((r) => r.cls));
    const scored: M2Part[] = [];
    const notScored: (M2Part & { why: string })[] = [];
    for (const name of producer.implementations) {
      if (M2_DYNAMIC_EXERCISED_IMPLEMENTATIONS.includes(name)) scored.push({ kind: "implementation", name });
      else notScored.push({ kind: "implementation", name, why: "the replay of the recording (src/pentest/m2-dynamic-replay.ts) never calls it, so no row runs it" });
    }
    for (const name of producer.families) {
      if (rows.some((r) => r.findingId !== undefined && familyHolds(name, r.findingId))) scored.push({ kind: "finding family", name });
      else notScored.push({ kind: "finding family", name, why: "no row expects a finding of this family, so losing every one of them leaves the score as it is" });
    }
    if (producer.id === APP) {
      for (const name of replayClasses) {
        if (rowClasses.has(name)) scored.push({ kind: "replay class", name });
        else notScored.push({ kind: "replay class", name, why: `the recorded pass runs it, and ${M2_DYNAMIC_TARGET} plants no defect with an isolated benign twin for it` });
      }
    }
    if (producer.id === UPLOAD) {
      for (const name of probeClasses) {
        if (rowClasses.has(name)) {
          scored.push({ kind: "probe class", name });
          continue;
        }
        const results = input.replay.upload.filter((u) => u.id.split(":")[0] === name);
        notScored.push({ kind: "probe class", name, why: `no row names it; in the replay it read ${[...new Set(results.map((u) => u.status))].join(", ")} on ${results.map((u) => u.id.slice(name.length + 1)).join(", ")} (${results[0]!.reason.split(";")[0]})` });
      }
      for (const name of M2_UPLOAD_TRANSPORTS) {
        if (uploadTargets.some((t) => t.transport === name)) scored.push({ kind: "upload transport", name });
        else notScored.push({ kind: "upload transport", name, why: `no recorded upload target uses it: the recorded targets are ${uploadTargets.map((t) => `${t.id} (${t.transport})`).join(", ") || "none"}` });
      }
    }
    return { id: producer.id, scored, notScored };
  });
}

const partNames = (parts: readonly M2Part[], kind: M2PartKind): string => parts.filter((p) => p.kind === kind).map((p) => p.name).join(", ");

/** The scored row's statement that nothing registered is left out; the unscored-parts falsifier exits 0 on it alone. */
const NO_PART_UNSCORED = "No registered part of them is left unscored";

/** One sentence per covered producer: exactly what of it the rows score. */
function scoredPartsText(coverage: readonly M2ProducerCoverage[]): string {
  return coverage
    .map((c) => {
      const kinds: M2PartKind[] = ["implementation", "finding family", "replay class", "probe class", "upload transport"];
      const said = kinds.filter((kind) => c.scored.some((p) => p.kind === kind)).map((kind) => `${kind} ${partNames(c.scored, kind)}`);
      return `${c.id} is covered in ${c.notScored.length ? "part" : "full"} (${said.join("; ") || "nothing of it is scored"})`;
    })
    .join(". ");
}

/** What the product's probes and converters made of the recording (src/pentest/m2-dynamic-replay.ts). */
export interface M2DynamicReplay {
  readonly schema: 1;
  readonly captureSha256: string;
  readonly findings: readonly Finding[];
  readonly controls: readonly { readonly id: string; readonly disposition: ControlDisposition; readonly evidence: string }[];
  readonly upload: readonly { readonly id: string; readonly status: string; readonly reason: string }[];
  /** Why the recording no longer matches what the probes do; empty when it does. */
  readonly stale: readonly string[];
}

/** The target files whose change makes a recording a recording of something else. */
export function m2TargetDigests(): InputDigest[] {
  return [
    digestTree(`${M2_DYNAMIC_TARGET}/app`),
    digestFile(`${M2_DYNAMIC_TARGET}/supabase/migrations/0001_schema.sql`),
    digestFile(`${M2_DYNAMIC_TARGET}/supabase/config.toml`),
    digestFile(M2_CONTROL_MAP),
    digestFile(`${M2_DYNAMIC_TARGET}/package.json`),
    digestFile(`${M2_DYNAMIC_TARGET}/next.config.js`),
  ];
}

const pathOf = (location: string): string | undefined => (URL.canParse(location) ? new URL(location).pathname : undefined);

interface ScoredRow extends EffectivenessRow {
  /** A twin that reached no verdict: not cleared, and not a false positive either. */
  readonly unprobed?: true;
}

function scoreRow(row: M2DynamicRow, replay: M2DynamicReplay): ScoredRow {
  const base = { id: row.id, kind: row.kind };
  const onRoute = replay.findings.filter((f) => pathOf(f.location) === row.route && f.taxonomy !== "M2 — Scope disclosure");
  if (row.kind === "positive") {
    const hit = onRoute.find((f) => f.id === row.findingId);
    if (hit) return { ...base, pass: true, detail: `caught: ${hit.id} at ${row.route}` };
    const elsewhere = replay.findings.find((f) => f.id === row.findingId);
    return { ...base, pass: false, detail: elsewhere ? `${row.findingId} was delivered for ${pathOf(elsewhere.location) ?? elsewhere.location}, not for the planted route ${row.route}` : `no ${row.findingId} finding for the planted route ${row.route}` };
  }
  if (onRoute.length) return { ...base, pass: false, detail: `false positive: ${onRoute.map((f) => f.id).join(", ")} delivered for the benign route ${row.route}` };
  if (row.controlClass) {
    const control = replay.controls.find((c) => c.id === row.controlClass);
    if (control?.disposition === "cleared") return { ...base, pass: true, detail: `cleared: ${row.route} was requested alone and ${row.controlClass} stayed unproven (${control.evidence})` };
    if (control?.disposition === "proven") return { ...base, pass: false, detail: `false positive: ${row.controlClass} proven on the benign route ${row.route} (${control.evidence})` };
    return { ...base, pass: false, unprobed: true, detail: `${row.route} reached no verdict in the isolated control pass${control ? ` (${control.evidence})` : " (the pass holds no result for its class)"}` };
  }
  const result = replay.upload.find((u) => u.id === row.uploadResultId);
  if (result?.status === "not-vulnerable") return { ...base, pass: true, detail: `cleared: ${row.uploadResultId} read not-vulnerable (${result.reason})` };
  if (result?.status === "vulnerable") return { ...base, pass: false, detail: `false positive: ${row.uploadResultId} read vulnerable on the benign route ${row.route} (${result.reason})` };
  return { ...base, pass: false, unprobed: true, detail: `${row.uploadResultId} reached no verdict${result ? ` (${result.status}: ${result.reason})` : " (the upload suite holds no result for it)"}` };
}

function sha256(text: string | Buffer): string {
  return createHash("sha256").update(text).digest("hex");
}

/** Scores a replay against the key. Pure: the files are read by the caller. */
export function scoreM2Dynamic(input: { capture: M2DynamicCapture; captureSha256: string; replay: M2DynamicReplay; producers: readonly M2ProducerRegistration[]; targetDigests: readonly InputDigest[]; controlMap: Readonly<Record<string, string>>; inputs: readonly InputDigest[]; cadence: string }): ScoredObservation {
  const { capture, replay } = input;
  const coverage = m2ProducerCoverage(input);
  const unscoredParts = coverage.flatMap((c) => c.notScored);
  const scored = M2_DYNAMIC_KEY.map((row) => scoreRow(row, replay));
  const positives = scored.filter((r) => r.kind === "positive");
  const negatives = scored.filter((r) => r.kind === "negative");
  const tp = positives.filter((r) => r.pass).length;
  const tn = negatives.filter((r) => r.pass).length;
  const problems: string[] = [];
  const dark = positives.filter((r) => !r.pass);
  if (dark.length) problems.push(`dark positive(s): ${dark.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  const noisy = negatives.filter((r) => !r.pass && !r.unprobed);
  if (noisy.length) problems.push(`noisy benign twin(s): ${noisy.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  const unprobed = negatives.filter((r) => r.unprobed);
  if (unprobed.length) problems.push(`benign twin(s) not probed, so not cleared: ${unprobed.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  // One finding standing in for two planted rows would keep one of them green on the other's evidence.
  const findingIds = M2_DYNAMIC_KEY.filter((r) => r.kind === "positive").map((r) => r.findingId);
  const shared = findingIds.filter((id, i) => findingIds.indexOf(id) !== i);
  if (shared.length) problems.push(`masking: ${[...new Set(shared)].join(", ")} is the expected finding of more than one positive row`);
  for (const row of M2_DYNAMIC_KEY) {
    if (row.controlClass && input.controlMap[row.controlClass] !== row.route) problems.push(`${row.id}: the key names ${row.route} as the benign twin of ${row.controlClass} and ${M2_CONTROL_MAP} names ${input.controlMap[row.controlClass] ?? "none"}; the control pass requests the latter`);
  }
  if (replay.captureSha256 !== input.captureSha256) problems.push(`stale replay: ${M2_DYNAMIC_REPLAY} was made from another recording than ${M2_DYNAMIC_CAPTURE}; run ${M2_DYNAMIC_REPLAY_COMMAND}`);
  const moved = input.targetDigests.filter((now) => capture.targetDigests.find((then) => then.path === now.path)?.sha256 !== now.sha256).map((d) => d.path);
  if (moved.length) problems.push(`stale recording: ${moved.join(", ")} changed since the run was recorded on ${capture.recordedAt}; record it again (${M2_DYNAMIC_RECORD_COMMAND}, then ${M2_DYNAMIC_ASSEMBLE_COMMAND})`);
  for (const s of replay.stale) problems.push(`stale recording: ${s}`);
  const controlFinding = replay.findings.find((f) => f.id === "M2-CONTROL-PROBED-00");
  return {
    state: "scored",
    id: M2_SCORED_ROW,
    module: "M2",
    tier: "dynamic",
    observation: `${positives.length} planted route defects and ${negatives.length} benign twins on ${M2_DYNAMIC_TARGET}, scored from the HTTP exchanges of a live dynamic-validate run recorded on ${capture.recordedAt} and replayed through the app-route replays, the isolated control pass and the upload suite at this revision${controlFinding ? ` (${controlFinding.title})` : ""}. The rows run through ${coverage.length} of the M2 producers, and score these parts of them and no other: ${scoredPartsText(coverage)}. ${unscoredParts.length ? `Not scored, and listed with reasons in ${M2_UNSCORED_PARTS_ROW}: ${unscoredParts.map((p) => `${p.kind} ${p.name}`).join(", ")}` : NO_PART_UNSCORED}. Every other M2 producer is in ${M2_UNCOVERED_PRODUCERS_ROW}`,
    metric: "precision-recall-f1",
    population: { positives: positives.length, negatives: negatives.length, liveNotScored: 0, noRuleGaps: 0 },
    confusion: detectionMetrics({ tp, fn: positives.length - tp, fp: negatives.length - tn, tn }),
    rows: scored.map(({ id, kind, pass, detail }) => ({ id, kind, pass, detail })),
    evidence: positives.filter((r) => r.pass).flatMap((r) => {
      const expected = M2_DYNAMIC_KEY.find((row) => row.id === r.id)!.findingId;
      return replay.findings.filter((f) => f.id === expected).map((finding) => ({ rowId: r.id, finding }));
    }),
    pairing: { masking: { state: "checked", positivesExamined: positives.length } },
    provenance: {
      producer: "src/pentest/live-standup.ts#verifyResultToFinding over src/pentest/engine.ts#runVerify, and src/pentest/upload-attack.ts#uploadResultsToFindings over runUploadAttackSuite, via src/pentest/m2-dynamic-replay.ts#replayM2Capture",
      tool: `recorded HTTP exchanges of ${capture.recordedBy}, replayed through Harvey's M2 probes at this revision`,
      inputs: [...input.inputs],
      command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json",
      cadence: input.cadence,
    },
    doesNotEstablish: [
      "how often a live defect of these classes is caught in a client's application: one planted route and one twin per class is the answer key's ratio, not a field rate",
      "that the probes still reach a verdict against a running application: the recording is replayed, and only the record command makes a new one",
      "which Next.js version answered the recorded run: the target has no lockfile, each run installs what the registry resolves that day, and the installed version was not recorded",
      `anything about the M2 producers with no row here (RLS and PostgREST, storage, Realtime, guest, invitation, share link, token identity, GraphQL, auth and session, race, business logic, webhook replay, active exploitation, client surface, data residue and the rest), which ${M2_UNCOVERED_PRODUCERS_ROW} lists`,
      ...(unscoredParts.length ? [`anything about the parts of the covered producers that no row exercises (${unscoredParts.map((p) => `${p.kind} ${p.name}`).join(", ")}), which ${M2_UNSCORED_PARTS_ROW} lists with the reason for each`] : []),
      "anything about M2 at another tier, or about another module",
    ],
    plain: {
      measured: `${positives.length} planted route defects and ${negatives.length} harmless twins in a deliberately vulnerable practice application, judged from the recorded web traffic of a live test run on ${capture.recordedAt}.`,
      source: "Recorded from a live run of the pen-test probes against the practice application, and replayed through the probes every time a change to Harvey is tested.",
      change: "A new recording, a change to the probes or more planted defects would change these figures.",
      standIns: [],
      limits: [
        "It is not a rate for a client application: one planted route and one twin per kind of defect is how the answer key is built.",
        "It does not show that the probes still reach a verdict against a running application, because the recording is replayed.",
        "Which version of the web framework answered the recorded run was not recorded.",
        "It says nothing about the pen-test checks that have no planted defect paired with a harmless lookalike; a separate row lists them.",
        ...(unscoredParts.length ? ["It says nothing about the parts of the scored checks that no scored example exercises; a separate row covers them."] : []),
        "It says nothing about this module at another tier, or about another module.",
      ],
    },
    problems,
  };
}

function readJson<T>(root: string, rel: string): { value: T; text: Buffer } {
  const text = readFileSync(join(root, rel));
  return { value: JSON.parse(text.toString("utf8")) as T, text };
}

const NOT_RECORDED_REASON = (measuredAt: string): NotAssessedReason => ({
  kind: "empirical",
  claim: `The recording the M2 score replays has not been made: ${M2_DYNAMIC_CAPTURE} is absent. It is made by a live run that needs Docker and the Supabase CLI (${M2_DYNAMIC_RECORD_COMMAND}, then ${M2_DYNAMIC_ASSEMBLE_COMMAND}), and until it is committed the ${M2_DYNAMIC_KEY.length} labelled rows are counted and no rate is quoted`,
  provenance: `MEASURED ${measuredAt} — src/effectiveness-m2-dynamic.ts found no file at ${M2_DYNAMIC_CAPTURE} when this result was built`,
  falsifier: `test -f ${M2_DYNAMIC_CAPTURE} && test -f ${M2_DYNAMIC_REPLAY}`,
});

/**
 * Exits 1 while the row is in the result. Exits 0 only on the scored row's own statement that no registered part is left
 * unscored: the row is also absent when a recording file is missing and nothing is scored at all, and that is not the
 * blocker being gone (PR 243, 243-R2-2). Exits 127 when it could not look: a recording file is missing, the result could
 * not be built, or it holds neither the row nor that statement.
 */
const UNSCORED_PARTS_FALSIFIER = `test -f ${M2_DYNAMIC_CAPTURE} && test -f ${M2_DYNAMIC_REPLAY} || exit 127; out=$(tools/harvey-tsx src/cli/effectiveness-result.ts --json 2>/dev/null </dev/null) || exit 127; case "$out" in *'"id": "${M2_UNSCORED_PARTS_ROW}"'*) exit 1;; *'${NO_PART_UNSCORED}'*) exit 0;; esac; exit 127`;

function unscoredPartsObservation(unscored: readonly M2ProducerCoverage[], inputs: { readonly substituteGates: readonly StandIn[]; readonly measuredAt: string }): NotAssessedObservation {
  const parts = unscored.flatMap((c) => c.notScored);
  return {
    state: "not-assessed",
    id: M2_UNSCORED_PARTS_ROW,
    module: "M2",
    tier: "dynamic",
    observation: `${parts.length} registered parts of the ${unscored.length} producers ${M2_SCORED_ROW} runs through have no row, so its score says nothing about them: ${unscored.map((c) => `${c.id} (${c.notScored.map((p) => `${p.kind} ${p.name}`).join(", ")})`).join("; ")}`,
    population: { producers: unscored.length, positives: 0, negatives: 0 },
    producerIds: unscored.map((c) => c.id),
    rowIds: [],
    reason: {
      kind: "structural",
      claim: `No answer-key row exercises these parts of the producers ${M2_SCORED_ROW} covers, so they are NOT ASSESSED and that row's rate is not a rate for them. ${unscored.map((c) => `${c.id}: ${c.notScored.map((p) => `${p.kind} ${p.name} (${p.why})`).join("; ")}`).join(". ")}`,
      provenance: `MEASURED ${inputs.measuredAt} — m2ProducerCoverage in src/effectiveness-m2-dynamic.ts compared the producer bindings (effectivenessProducerBindings) with M2_DYNAMIC_KEY, the implementations the replay calls, the class ids and upload targets in ${M2_DYNAMIC_CAPTURE} and the upload results in ${M2_DYNAMIC_REPLAY}`,
      falsifier: UNSCORED_PARTS_FALSIFIER,
    },
    substituteGates: inputs.substituteGates.map(({ what, cadence }) => ({ what, cadence })),
    doesNotEstablish: ["any rate — nothing here was scored", "anything about M2 at another tier, or about another module"],
    plain: {
      measured: `${parts.length} parts of the ${unscored.length} pen-test checks behind the scored row that no scored example exercises.`,
      source: "Found by comparing the parts each check registers with the parts the scored examples exercise.",
      change: "Scoring each of these parts against a planted defect and a harmless lookalike, adding them where they are missing, would let them be scored.",
      why: "No scored example exercises these parts, so the score of the other row is not a rate for them.",
      standIns: standInWords(inputs.substituteGates),
      limits: ["No rate: nothing here was scored.", "It says nothing about this module at another tier, or about another module."],
    },
    problems: [],
  };
}

interface StandIn {
  readonly what: string;
  readonly cadence: string;
  /** What the client report says of it (GitLab #3364). */
  readonly plain?: string;
}

const standInWords = (gates: readonly StandIn[]): string[] => gates.map((gate) => gate.plain ?? UNNAMED_STAND_IN);

interface M2DynamicInputs {
  readonly root?: string;
  /** Every M2 true-finding producer at the dynamic tier, from the effectiveness inventory. */
  readonly producerIds: readonly string[];
  /** What each covered producer registers (m2ProducerRegistrations over the same bindings). */
  readonly producers: readonly M2ProducerRegistration[];
  /** The gates that stood in for a score before this one, kept on the producers that still have none. */
  readonly substituteGates: readonly StandIn[];
  readonly measuredAt: string;
  readonly cadence: string;
}

/** The observations of the M2 / dynamic cell: the scored population (or why it is not scored yet), and the producers it does not reach. */
export function m2DynamicObservations(inputs: M2DynamicInputs): EffectivenessObservation[] {
  const root = inputs.root ?? REPO_ROOT;
  const covered = inputs.producerIds.filter((id) => M2_DYNAMIC_SCORED_PRODUCERS.includes(id));
  const rest = inputs.producerIds.filter((id) => !M2_DYNAMIC_SCORED_PRODUCERS.includes(id));
  const positives = M2_DYNAMIC_KEY.filter((r) => r.kind === "positive").length;
  const negatives = M2_DYNAMIC_KEY.length - positives;
  const observations: EffectivenessObservation[] = [];
  let partsNotScored: NotAssessedObservation | undefined;

  if (existsSync(join(root, M2_DYNAMIC_CAPTURE)) && existsSync(join(root, M2_DYNAMIC_REPLAY))) {
    const capture = readJson<M2DynamicCapture>(root, M2_DYNAMIC_CAPTURE);
    const replay = readJson<M2DynamicReplay>(root, M2_DYNAMIC_REPLAY);
    const unscored = m2ProducerCoverage({ producers: inputs.producers, capture: capture.value, replay: replay.value }).filter((c) => c.notScored.length > 0);
    if (unscored.length) partsNotScored = unscoredPartsObservation(unscored, inputs);
    observations.push(scoreM2Dynamic({
      capture: capture.value,
      captureSha256: sha256(capture.text),
      replay: replay.value,
      producers: inputs.producers,
      targetDigests: m2TargetDigests(),
      controlMap: readJson<Record<string, string>>(root, M2_CONTROL_MAP).value,
      inputs: [{ path: M2_DYNAMIC_CAPTURE, sha256: sha256(capture.text) }, { path: M2_DYNAMIC_REPLAY, sha256: sha256(replay.text) }, ...m2TargetDigests()],
      cadence: inputs.cadence,
    }));
  } else {
    const notRecorded: NotAssessedObservation = {
      state: "not-assessed",
      id: M2_SCORED_ROW,
      module: "M2",
      tier: "dynamic",
      observation: `${positives} planted route defects and ${negatives} benign twins on ${M2_DYNAMIC_TARGET} are labelled (src/effectiveness-m2-dynamic.ts M2_DYNAMIC_KEY) and the live run they are scored from has not been recorded`,
      population: { producers: covered.length, positives, negatives },
      producerIds: covered,
      rowIds: M2_DYNAMIC_KEY.map((r) => r.id),
      reason: NOT_RECORDED_REASON(inputs.measuredAt),
      substituteGates: [...inputs.substituteGates.map(({ what, cadence }) => ({ what, cadence })), { what: "src/pentest/vuln-seam-app.test.ts drives the same four seam classes and their controls through the real route handlers in-process, with no HTTP server", cadence: "pnpm verify (light vitest suite, every PR)" }],
      doesNotEstablish: ["any rate — nothing was scored", "anything about M2 at another tier, or about another module"],
      plain: {
        measured: `${positives} planted route defects and ${negatives} harmless twins in a deliberately vulnerable practice application.`,
        source: "The planted examples are in Harvey's answer key.",
        change: "Recording a live test run against the practice application would let a rate be quoted.",
        why: "The live test run these examples are scored from has not been recorded, so there is no rate.",
        standIns: [...standInWords(inputs.substituteGates), "A test drives the same routes without a web server every time a change to Harvey is tested."],
        limits: ["No rate: nothing was scored.", "It says nothing about this module at another tier, or about another module."],
      },
      problems: [],
    };
    observations.push(notRecorded);
  }
  if (partsNotScored) observations.push(partsNotScored);

  if (rest.length) {
    const unscored: NotAssessedObservation = {
      state: "not-assessed",
      id: M2_UNCOVERED_PRODUCERS_ROW,
      module: "M2",
      tier: "dynamic",
      observation: `${rest.length} of ${inputs.producerIds.length} M2 producers have no labelled positive with a benign twin on a target Harvey records, so nothing scores them; the ${covered.length} that do are ${M2_SCORED_ROW}, which scores them in part`,
      population: { producers: rest.length, positives: 0, negatives: 0 },
      producerIds: rest,
      rowIds: [],
      reason: {
        kind: "structural",
        claim: `No answer-key row exercises these producers: ${M2_DYNAMIC_TARGET} plants its defects in application routes only, its schema is correctly scoped by design, so no data-layer door has a planted defect beside a benign twin (its ANSWER-KEY.md, section 7: the seeded-data doors are expected clean, Realtime on profiles and soft delete and restore are expected NOT ASSESSED, and Realtime Broadcast and Presence are expected to deliver two Low findings, M2-REALTIME-BROADCAST-OPEN and M2-REALTIME-PRESENCE-OPEN, which is a labelled positive with no benign twin and runs only with HARVEY_PROBE_REALTIME=1), and its race, business-logic and webhook-replay candidates are held NOT ASSESSED until a reviewed seed exists (GitLab #2110). A positive for each needs a planted defect and a twin on a recorded target`,
        provenance: `MEASURED ${inputs.measuredAt} — M2_DYNAMIC_KEY in src/effectiveness-m2-dynamic.ts names ${M2_DYNAMIC_SCORED_PRODUCERS.join(" and ")} only; producers from effectivenessProducerBindings()`,
        falsifier: "A row of M2_DYNAMIC_KEY (src/effectiveness-m2-dynamic.ts) names the producer; it then leaves this list",
      },
      substituteGates: inputs.substituteGates.map(({ what, cadence }) => ({ what, cadence })),
      doesNotEstablish: ["any rate — the substitute gates show the probes run and the plant is conserved, not how often a live defect is caught", "anything about M2 at another tier, or about another module"],
      plain: {
        measured: `${rest.length} of the ${inputs.producerIds.length} pen-test checks have no planted defect paired with a harmless lookalike, so they are not scored.`,
        source: "Found by comparing the registered checks with the checks the scored examples exercise.",
        change: "Planting a defect and a harmless lookalike for each of these checks, wherever one is missing, would let them be scored.",
        why: "The practice application plants its scored defects in web routes only. At least one of these checks, the one for live messaging channels, has a planted example but no harmless lookalike, and a score needs both.",
        standIns: standInWords(inputs.substituteGates),
        limits: ["No rate: the stand-in checks show the probes run and a planted defect is not lost, not how often a live defect is caught.", "It says nothing about this module at another tier, or about another module."],
      },
      problems: [],
    };
    observations.push(unscored);
  }
  return observations;
}
